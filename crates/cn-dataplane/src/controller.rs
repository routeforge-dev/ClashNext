//! Loopback Clash-compatible HTTP/1.1 REST controller with constant-time Bearer `secret` auth.

use crate::{outbound::SelectionError, prober::ProbeError, runtime::ProxyRuntime};
use cn_ir::{
    clash::import_clash_yaml, model::RoutingMode, singbox::import_singbox_json,
    surge::import_surge_conf,
};
use percent_encoding::percent_decode_str;
use ring::constant_time::verify_slices_are_equal;
use serde_json::{json, Value};
use std::{
    fs::File,
    future::Future,
    io::{self, Read as _},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(32);

#[derive(Clone, Debug, Default)]
pub struct ControllerConfig {
    /// Optional Bearer secret; when `Some`, every request must present
    /// `Authorization: Bearer <secret>` verified in constant time.
    pub secret: Option<String>,
    /// Session-local host grant. A profile-provided secret is not a grant.
    pub allow_rewrite_control: bool,
    /// A separate host grant. Do not infer permission from a subscription secret.
    pub private_request_control: bool,
    /// Explicit host grant, independent of the HTTP request log and profile secret.
    pub allow_tun_capture: bool,
    /// Grant revision-bound guard and automatic probe control to this private session.
    pub allow_network_control: bool,
    /// Optional default profile file path reloaded on `PUT /configs` when inline `payload` is omitted.
    pub default_profile_path: Option<PathBuf>,
    /// Default profile format (`"clash"`, `"singbox"`, `"surge"`) for `default_profile_path`.
    pub default_format: String,
    /// Host-owned; never sourced from a control request.
    pub settings: cn_client::runtime_config::SettingsFiles,
    /// Provider cache for the host's default source only.
    pub state_dir: Option<PathBuf>,
    pub mode_store: Option<Arc<dyn ModeStore>>,
    pub selection_store: Option<Arc<dyn SelectionStore>>,
}

/// Host capability: requests have no access to filenames or arbitrary settings.
pub trait ModeStore: std::fmt::Debug + Send + Sync {
    fn query(&self) -> Result<Value, ModeStoreError>;
    fn commit(&self, runtime: &ProxyRuntime, mode: RoutingMode, revision: String)
        -> Result<Value, ModeStoreError>;
}

pub enum ModeStoreError { Conflict, Unavailable }

pub trait SelectionStore: std::fmt::Debug + Send + Sync {
    fn revision(&self, runtime: &ProxyRuntime) -> Result<String, ModeStoreError>;
    fn save(&self, runtime: &ProxyRuntime, group: &str, member: &str, expected: &str)
        -> Result<String, ModeStoreError>;
}

impl From<SelectionError> for ModeStoreError {
    fn from(_: SelectionError) -> Self { Self::Conflict }
}

pub struct HttpControllerServer {
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    config: Arc<ControllerConfig>,
}

impl HttpControllerServer {
    pub async fn bind(
        addr: SocketAddr,
        runtime: Arc<ProxyRuntime>,
        mut config: ControllerConfig,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP controller requires a loopback address",
            ));
        }
        if config.secret.as_deref().is_some_and(str::is_empty) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP controller secret must not be empty when configured",
            ));
        }
        if config.default_format.is_empty() {
            config.default_format = "clash".to_string();
        }
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            runtime,
            config: Arc::new(config),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let Self {
            listener,
            runtime,
            config,
        } = self;
        let mut jobs = JoinSet::new();
        tokio::pin!(shutdown);
        let res = loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                _ = jobs.join_next(), if !jobs.is_empty() => {},
                accepted = listener.accept(), if jobs.len() < 64 => {
                    match accepted {
                        Ok((stream, peer)) if peer.ip().is_loopback() => {
                            jobs.spawn(handle_connection(
                                stream,
                                Arc::clone(&runtime),
                                Arc::clone(&config),
                            ));
                        }
                        Ok(_) => {},
                        Err(err) => break Err(err),
                    }
                }
            }
        };
        drop(listener);
        jobs.shutdown().await;
        res
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    auth_header: Option<String>,
    body: Vec<u8>,
}

async fn handle_connection(
    mut stream: TcpStream,
    runtime: Arc<ProxyRuntime>,
    config: Arc<ControllerConfig>,
) {
    let _ = timeout(REQUEST_TIMEOUT, async {
        let req = match read_http_request(&mut stream).await {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(status) => {
                let _ = write_json_response(&mut stream, status, Some(&json!({"message": status})))
                    .await;
                return;
            }
        };

        if let Some(expected_secret) = &config.secret {
            if !verify_bearer(req.auth_header.as_deref(), expected_secret.as_bytes()) {
                let _ = write_json_response(
                    &mut stream,
                    "401 Unauthorized",
                    Some(&json!({"message": "Unauthorized"})),
                )
                .await;
                return;
            }
        }

        let (status, body) = dispatch_request(&req, &runtime, &config).await;
        let _ = write_json_response(&mut stream, status, body.as_ref()).await;
    })
    .await;
}

fn verify_bearer(header: Option<&str>, expected: &[u8]) -> bool {
    let Some(raw) = header else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return false;
    }
    let token = trimmed[7..].trim().as_bytes();
    verify_slices_are_equal(token, expected).is_ok()
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, &'static str> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("431 Request Header Fields Too Large");
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| "400 Bad Request")?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("400 Bad Request");
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "400 Bad Request")?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or("400 Bad Request")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("400 Bad Request")?.to_ascii_uppercase();
    let raw_target = parts.next().ok_or("400 Bad Request")?;
    let version = parts.next().ok_or("400 Bad Request")?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err("400 Bad Request");
    }

    let mut content_length: usize = 0;
    let mut auth_header = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or("400 Bad Request")?;
        let kt = k.trim();
        let vt = v.trim();
        if kt.eq_ignore_ascii_case("content-length") {
            content_length = vt.parse::<usize>().map_err(|_| "400 Bad Request")?;
            if content_length > MAX_BODY_BYTES {
                return Err("413 Payload Too Large");
            }
        } else if kt.eq_ignore_ascii_case("authorization") {
            auth_header = Some(vt.to_owned());
        } else if kt.eq_ignore_ascii_case("transfer-encoding") {
            return Err("501 Not Implemented");
        }
    }

    let mut body = buf[header_end..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    } else {
        while body.len() < content_length {
            let need = (content_length - body.len()).min(chunk.len());
            let n = stream
                .read(&mut chunk[..need])
                .await
                .map_err(|_| "400 Bad Request")?;
            if n == 0 {
                return Err("400 Bad Request");
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }

    let (path_part, query_part) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (raw_target.to_owned(), None),
    };
    Ok(Some(HttpRequest {
        method,
        path: path_part,
        query: query_part,
        auth_header,
        body,
    }))
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: &'static str,
    body: Option<&Value>,
) -> io::Result<()> {
    match body {
        None => {
            let head =
                format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            stream.write_all(head.as_bytes()).await?;
        }
        Some(val) => {
            let serialized = val.to_string();
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                serialized.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(serialized.as_bytes()).await?;
        }
    }
    stream.flush().await?;
    stream.shutdown().await
}

fn parse_query_params(raw: Option<&str>) -> (Option<String>, Option<u64>) {
    let Some(qs) = raw else {
        return (None, None);
    };
    let mut url_param = None;
    let mut timeout_ms = None;
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == "url" {
            if let Ok(decoded) = percent_decode_str(v).decode_utf8() {
                if !decoded.is_empty() {
                    url_param = Some(decoded.into_owned());
                }
            }
        } else if k == "timeout" {
            if let Ok(ms) = v.parse::<u64>() {
                timeout_ms = Some(ms.clamp(50, 30_000));
            }
        }
    }
    (url_param, timeout_ms)
}

async fn dispatch_request(
    req: &HttpRequest,
    runtime: &Arc<ProxyRuntime>,
    config: &ControllerConfig,
) -> (&'static str, Option<Value>) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/version") => (
            "200 OK",
            Some(json!({
                "name": "ClashNext",
                "version": env!("CARGO_PKG_VERSION"),
            })),
        ),
        ("GET", "/proxies") => (
            "200 OK",
            Some(json!({
                "proxies": runtime.proxies_json(),
            })),
        ),
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            let inner = &p["/proxies/".len()..p.len() - "/delay".len()];
            if inner.is_empty() {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Missing proxy name"})),
                );
            }
            let Ok(name) = percent_decode_str(inner).decode_utf8() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid proxy name"})),
                );
            };
            let (url_opt, timeout_opt) = parse_query_params(req.query.as_deref());
            let probe_url =
                url_opt.unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
            let timeout_ms = timeout_opt.unwrap_or(5_000);
            match runtime
                .probe_delay(&name, &probe_url, Duration::from_millis(timeout_ms))
                .await
            {
                Ok(ms) => ("200 OK", Some(json!({ "delay": ms }))),
                Err(ProbeError::UnknownTarget(_)) => (
                    "404 Not Found",
                    Some(json!({ "message": "Proxy not found" })),
                ),
                Err(ProbeError::InvalidUrl(reason)) => {
                    ("400 Bad Request", Some(json!({ "message": reason })))
                }
                Err(ProbeError::TimedOut) => (
                    "504 Gateway Timeout",
                    Some(json!({ "message": "Request Timeout" })),
                ),
                Err(err) => (
                    "502 Bad Gateway",
                    Some(json!({ "message": err.to_string() })),
                ),
            }
        }
        ("GET", p) if p.starts_with("/proxies/") => {
            let raw_name = &p["/proxies/".len()..];
            let Ok(name) = percent_decode_str(raw_name).decode_utf8() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid proxy name"})),
                );
            };
            let mut map = runtime.proxies_json();
            match map.remove(name.as_ref()) {
                Some(entry) => ("200 OK", Some(entry)),
                None => ("404 Not Found", Some(json!({"message": "Proxy not found"}))),
            }
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let raw_name = &p["/proxies/".len()..];
            let Ok(group_name) = percent_decode_str(raw_name).decode_utf8() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid group name"})),
                );
            };
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Selection {
                name: String,
                #[serde(default)]
                persist: bool,
                #[serde(default)]
                expect_revision: String,
            }
            let invalid = || ("400 Bad Request", Some(json!({"message":"invalid selection"})));
            if req.body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') { return invalid(); }
            let Ok(change) = serde_json::from_slice::<Selection>(&req.body) else { return invalid(); };
            if change.persist {
                if change.expect_revision.len() != 64 || !change.expect_revision.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return invalid();
                }
                let (Some(_), Some(store)) = (&config.secret, config.selection_store.clone()) else {
                    return ("403 Forbidden", None);
                };
                let group = group_name.into_owned();
                let runtime = Arc::clone(runtime);
                return match tokio::task::spawn_blocking(move || store.save(&runtime, &group, &change.name, &change.expect_revision)).await {
                    Ok(Ok(revision)) => ("200 OK", Some(json!({"status":"saved", "revision":revision}))),
                    Ok(Err(ModeStoreError::Conflict)) => ("409 Conflict", Some(json!({"message":"selection conflict"}))),
                    _ => ("500 Internal Server Error", None),
                };
            }
            if !change.expect_revision.is_empty() { return invalid(); }
            let member = change.name.as_str();
            match runtime.select_group(&group_name, member) {
                Ok(()) => ("204 No Content", None),
                Err(SelectionError::UnknownGroup(_)) => (
                    "404 Not Found",
                    Some(json!({"message": "Unknown proxy group"})),
                ),
                Err(err) => ("400 Bad Request", Some(json!({"message": err.to_string()}))),
            }
        }
        ("GET", "/rules") => {
            let rules = runtime.rules();
            let hdr = rules.header();
            (
                "200 OK",
                Some(json!({
                    "rule_count": hdr.rule_count,
                    "payload_bytes": hdr.payload_len,
                    "sha256": hdr.sha256_hex(),
                })),
            )
        }
        ("GET", "/traffic") => {
            let snap = runtime.snapshot();
            let win = runtime.sample_traffic();
            (
                "200 OK",
                Some(json!({
                    "up": win.up_bps,
                    "down": win.down_bps,
                    "uploadTotal": snap.bytes_uploaded,
                    "downloadTotal": snap.bytes_downloaded,
                    "activeConnections": snap.active_connections,
                    "totalConnections": snap.total_connections,
                    "rejectedConnections": snap.rejected_connections,
                    "history": win.history,
                })),
            )
        }
        ("GET", "/connections") => {
            let _ = runtime.telemetry().refresh_traffic_rates();
            let snap = runtime.snapshot();
            let conns: Vec<Value> = runtime
                .active_connections()
                .into_iter()
                .map(|c| {
                    json!({
                        "id": c.id.to_string(),
                        "upload": c.upload,
                        "download": c.download,
                        "uploadBps": c.upload_bps,
                        "downloadBps": c.download_bps,
                        "start": c.started_unix_ms,
                        "chains": c.chains,
                        "rule": c.rule,
                        "metadata": {
                            "network": c.network,
                            "host": c.host,
                            "destinationIP": c.destination_ip.unwrap_or_default(),
                            "destinationPort": c.destination_port.to_string(),
                            "sourcePort": c.source_port.to_string(),
                        },
                    })
                })
                .collect();
            (
                "200 OK",
                Some(json!({
                    "uploadTotal": snap.bytes_uploaded,
                    "downloadTotal": snap.bytes_downloaded,
                    "activeConnections": snap.active_connections,
                    "totalConnections": snap.total_connections,
                    "rejectedConnections": snap.rejected_connections,
                    "connections": conns,
                })),
            )
        }
        ("DELETE", "/connections") => {
            runtime.close_all_connections();
            ("204 No Content", None)
        }
        ("DELETE", p) if p.starts_with("/connections/") => {
            let id_raw = &p["/connections/".len()..];
            let Ok(id) = id_raw.parse::<u64>() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid connection ID"})),
                );
            };
            if runtime.close_connection(id) {
                ("204 No Content", None)
            } else {
                (
                    "404 Not Found",
                    Some(json!({"message": "Connection not found"})),
                )
            }
        }
        ("GET", "/configs") => (
            "200 OK",
            Some(json!({
                "mode": routing_mode_str(runtime.routing_mode()),
                "allow-lan": false,
                "engine": runtime.engine_backend(),
            })),
        ),
        ("GET", "/v2/selections") => {
            let (Some(_), Some(store)) = (&config.secret, config.selection_store.clone()) else {
                return ("403 Forbidden", None);
            };
            let runtime = Arc::clone(runtime);
            match tokio::task::spawn_blocking(move || store.revision(&runtime)).await {
                Ok(Ok(revision)) => ("200 OK", Some(json!({"status":"ok", "revision":revision}))),
                _ => ("500 Internal Server Error", None),
            }
        }
        ("GET", "/v2/dns/cache") | ("POST", "/v2/dns/cache/clear-upstreams") => {
            if config.secret.is_none() { return ("403 Forbidden", None); }
            if !req.body.is_empty() { return ("400 Bad Request", None); }
            let Some(dns) = runtime.dns() else { return ("409 Conflict", None); };
            let clear = req.method == "POST";
            if clear { dns.network_changed(); }
            let [v4, cap4, v6, cap6] = dns.fake_pool_usage();
            ("200 OK", Some(json!({"upstreams_cleared":clear,
                "ipv4":{"used":v4,"capacity":cap4},"ipv6":{"used":v6,"capacity":cap6}})))
        }
        ("POST", "/v2/dns/query") => {
            if config.secret.is_none() { return ("403 Forbidden", None); }
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Query { name: String, #[serde(rename = "type")] kind: String }
            if req.body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
                return ("400 Bad Request", None);
            }
            let Ok(query) = serde_json::from_slice::<Query>(&req.body) else { return ("400 Bad Request", None); };
            let report = runtime.dns_report(&query.name, &query.kind).await;
            let status = match report["status"].as_str() {
                Some("invalid_query") => "400 Bad Request",
                Some("dns_unavailable") => "409 Conflict",
                Some("timeout") => "504 Gateway Timeout",
                Some("resolution_failed") => "502 Bad Gateway",
                _ => "200 OK",
            };
            (status, Some(report))
        }
        ("GET", "/v2/settings") => mode_transaction(config, None).await,
        ("PATCH", "/configs") => handle_patch_configs(&req.body, runtime, config).await,
        ("PUT", "/configs") => handle_reload_configs(&req.body, runtime, config),
        ("POST", "/memory-warning") => {
            let evicted = runtime.on_memory_warning();
            ("200 OK", Some(json!({ "evicted": evicted })))
        }
        ("GET", "/v2/snapshot") => ("200 OK", Some(runtime.snapshot_v2(false))),
        ("POST", "/v2/network-controls" | "/v2/measurements") => {
            if !config.allow_network_control || config.secret.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return ("403 Forbidden", None);
            }
            let executor = tokio::runtime::Handle::current();
            let reply = if req.path == "/v2/measurements" {
                runtime.measurements(&req.body, &executor)
            } else {
                runtime.network_controls(&req.body, &executor)
            };
            let code = match reply["status"].as_str() {
                Some("ok") => "200 OK",
                Some("conflict" | "unavailable" | "ineligible") => "409 Conflict",
                _ => "400 Bad Request",
            };
            (code, Some(reply))
        }
        ("POST", "/v2/tun-capture") => {
            if !config.allow_tun_capture || config.secret.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return ("403 Forbidden", None);
            }
            let reply = runtime.packet_capture(&req.body);
            let code = match reply["status"].as_str() {
                Some("invalid") => "400 Bad Request",
                Some("unavailable" | "conflict") => "409 Conflict",
                Some("clock") => "503 Service Unavailable",
                _ => "200 OK",
            };
            (code, Some(reply))
        }
        ("PATCH", "/v2/request-capture") => {
            if !config.private_request_control || config.secret.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return ("403 Forbidden", None);
            }
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Capture { enabled: bool }
            if req.query.is_some() || req.body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
                return ("400 Bad Request", None);
            }
            let Ok(capture) = serde_json::from_slice::<Capture>(&req.body) else {
                return ("400 Bad Request", None);
            };
            runtime.set_private_request_capture(capture.enabled);
            ("200 OK", Some(json!({"enabled":runtime.telemetry().request_log_enabled()})))
        }
        ("GET" | "PATCH", "/v2/rewrite") => {
            if !config.allow_rewrite_control || config.secret.is_none() {
                return ("403 Forbidden", None);
            }
            if req.query.is_some() { return ("400 Bad Request", None); }
            let report = if req.method == "GET" {
                if !req.body.is_empty() { return ("400 Bad Request", None); }
                runtime.rewrite_status()
            } else {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Change { enabled: bool, generation: u64 }
                if req.body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
                    return ("400 Bad Request", None);
                }
                let Ok(change) = serde_json::from_slice::<Change>(&req.body) else {
                    return ("400 Bad Request", None);
                };
                runtime.toggle_rewrites(change.generation, change.enabled)
            };
            match report {
                Some(value) => ("200 OK", Some(value)),
                None => ("409 Conflict", Some(json!({"message":"rewrite session unavailable or changed"}))),
            }
        }
        ("GET", "/v2/trace") => handle_v2_trace(req.query.as_deref(), runtime),
        ("POST", "/v2/probe") => handle_v2_probe(&req.body, runtime).await,
        ("GET", "/v2/network-context") => (
            "200 OK",
            Some(json!({ "network_context": runtime.network_context().as_deref() })),
        ),
        ("PUT", "/v2/network-context") => handle_network_context(&req.body, runtime),
        ("GET", "/v2/kill-switch") => kill_switch_status(runtime, None),
        ("PUT", "/v2/kill-switch") => handle_kill_switch(&req.body, runtime, config.allow_network_control),
        ("POST", "/v2/mitm/exclude") => {
            if config.secret.as_deref().is_none_or(|s| s.trim().is_empty()) { return ("403 Forbidden", None); }
            #[derive(serde::Deserialize)]
            #[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
            enum Operation { Preview { host: String }, Exclude { host: String, revision: String } }
            if req.body.len() > 1024 { return ("400 Bad Request", None); }
            let (host, revision) = match serde_json::from_slice(&req.body) {
                Ok(Operation::Preview { host }) => (host, None),
                Ok(Operation::Exclude { host, revision }) => (host, Some(revision)),
                Err(_) => return ("400 Bad Request", None),
            };
            match runtime.mitm_authority().and_then(|a| a.exclude(&host, revision.as_deref())) {
                Some(summary) => ("200 OK", Some(summary)),
                None => ("409 Conflict", Some(json!({"status":"unavailable"}))),
            }
        }
        ("GET" | "PUT", "/v2/mitm") if config.secret.as_deref().is_none_or(|s| s.trim().is_empty()) =>
            ("403 Forbidden", None),
        ("GET", "/v2/mitm") => handle_get_mitm(runtime),
        ("PUT", "/v2/mitm") => handle_put_mitm(&req.body, runtime),
        _ => ("404 Not Found", Some(json!({"message": "Not Found"}))),
    }
}

fn handle_v2_trace(
    raw_query: Option<&str>,
    runtime: &ProxyRuntime,
) -> (&'static str, Option<Value>) {
    let mut target: Option<String> = None;
    let mut ip: Option<IpAddr> = None;
    let mut port: Option<u16> = None;
    let mut network: Option<String> = None;
    let mut process: Option<String> = None;
    let mut conn_id: Option<u64> = None;

    if let Some(qs) = raw_query {
        for pair in qs.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let Ok(decoded) = percent_decode_str(v).decode_utf8() else {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid UTF-8 query parameter"})),
                );
            };
            let val = decoded.as_ref();
            if val.is_empty() {
                continue;
            }
            match k {
                "target" => target = Some(val.to_owned()),
                "ip" => match val.parse::<IpAddr>() {
                    Ok(parsed) => ip = Some(parsed),
                    Err(_) => {
                        return (
                            "400 Bad Request",
                            Some(json!({"message": "Invalid IP parameter"})),
                        )
                    }
                },
                "port" => match val.parse::<u16>() {
                    Ok(parsed) if parsed > 0 => port = Some(parsed),
                    _ => {
                        return (
                            "400 Bad Request",
                            Some(json!({"message": "Invalid port parameter"})),
                        )
                    }
                },
                "network" => network = Some(val.to_owned()),
                "process" => process = Some(val.to_owned()),
                "id" => match val.parse::<u64>() {
                    Ok(parsed) => conn_id = Some(parsed),
                    Err(_) => {
                        return (
                            "400 Bad Request",
                            Some(json!({"message": "Invalid connection id parameter"})),
                        )
                    }
                },
                _ => {}
            }
        }
    }

    if target.is_none() && conn_id.is_none() {
        return (
            "400 Bad Request",
            Some(json!({"message": "Provide `target` or `id` query parameter"})),
        );
    }

    let trace = runtime.trace_live(
        target.as_deref().unwrap_or(""),
        ip,
        port,
        network.as_deref(),
        process.as_deref(),
        conn_id,
    );
    ("200 OK", Some(trace))
}

async fn handle_v2_probe(raw_body: &[u8], runtime: &ProxyRuntime) -> (&'static str, Option<Value>) {
    let body: Value = if raw_body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(raw_body) {
            Ok(v) if v.is_object() => v,
            _ => {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid JSON object body"})),
                )
            }
        }
    };

    let target = body
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let url_str = body
        .get("url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://www.gstatic.com/generate_204");
    let exit_url = body
        .get("exit_url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let timeout_ms = body
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(5_000)
        .clamp(50, 30_000);

    let report = runtime
        .probe_targets_v2(target, url_str, exit_url, Duration::from_millis(timeout_ms))
        .await;
    ("200 OK", Some(report))
}

fn read_bounded_utf8(path: &Path) -> Result<String, &'static str> {
    let file = File::open(path).map_err(|_| "cannot open profile")?;
    let mut bytes = Vec::new();
    file.take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read profile")?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err("profile exceeds 8 MiB");
    }
    String::from_utf8(bytes).map_err(|_| "profile is not UTF-8")
}

fn routing_mode_str(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    }
}

fn parse_routing_mode(raw: &str) -> Option<RoutingMode> {
    if raw.eq_ignore_ascii_case("rule") {
        Some(RoutingMode::Rule)
    } else if raw.eq_ignore_ascii_case("global") {
        Some(RoutingMode::Global)
    } else if raw.eq_ignore_ascii_case("direct") {
        Some(RoutingMode::Direct)
    } else {
        None
    }
}

type ModeChange = (Arc<ProxyRuntime>, RoutingMode, String);

async fn mode_transaction(config: &ControllerConfig, change: Option<ModeChange>)
    -> (&'static str, Option<Value>) {
    let (Some(_), Some(store)) = (&config.secret, config.mode_store.clone()) else {
        return ("403 Forbidden", Some(json!({"message":"mode persistence disabled"})));
    };
    match tokio::task::spawn_blocking(move || match change {
        None => store.query(),
        Some((runtime, mode, revision)) => store.commit(&runtime, mode, revision),
    }).await {
        Ok(Ok(mut report)) => {
            if !config.allow_network_control {
                if let Some(object) = report.as_object_mut() { object.remove("network_settings"); }
            }
            ("200 OK", Some(report))
        }
        Ok(Err(ModeStoreError::Conflict)) => ("409 Conflict", Some(json!({"message":"settings conflict"}))),
        _ => ("500 Internal Server Error", Some(json!({"message":"cannot confirm settings"}))),
    }
}

async fn handle_patch_configs(raw_body: &[u8], runtime: &Arc<ProxyRuntime>, config: &ControllerConfig)
    -> (&'static str, Option<Value>) {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Patch {
        mode: String,
        #[serde(default)]
        persist: bool,
        #[serde(default)]
        expect_revision: String,
    }
    let invalid = || ("400 Bad Request", Some(json!({"message":"invalid mode request"})));
    // Struct deserialization also accepts positional arrays; require a named object.
    if raw_body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') { return invalid(); }
    let Ok(patch) = serde_json::from_slice::<Patch>(raw_body) else { return invalid(); };
    let Some(mode) = parse_routing_mode(&patch.mode) else { return invalid(); };
    let token = patch.expect_revision;
    if patch.persist {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return invalid();
        }
        return mode_transaction(config, Some((Arc::clone(runtime), mode, token))).await;
    }
    if !token.is_empty() { return invalid(); }
    runtime.set_routing_mode(mode);
    ("204 No Content", None)
}

/// `PUT /v2/network-context` with `{"ssid":..,"bssid":..,"router":..,"kind":..}`,
/// or `null` / `{}` to mark the network unknown.
fn handle_network_context(
    raw_body: &[u8],
    runtime: &ProxyRuntime,
) -> (&'static str, Option<Value>) {
    let parsed = match serde_json::from_slice::<Option<cn_ir::network::NetworkContext>>(raw_body) {
        Ok(context) => context,
        Err(_) => {
            return (
                "400 Bad Request",
                Some(json!({"message": "Invalid network context JSON"})),
            )
        }
    };
    runtime.set_network_context(parsed);
    ("204 No Content", None)
}

fn kill_switch_status(runtime: &ProxyRuntime, closed: Option<usize>) -> (&'static str, Option<Value>) {
    let (enabled, tripped) = runtime.kill_switch_state();
    let mut status = json!({"enabled": enabled, "tripped": tripped});
    if let Some(count) = closed {
        status["closed"] = json!(count);
    }
    ("200 OK", Some(status))
}

fn handle_kill_switch(
    raw_body: &[u8],
    runtime: &ProxyRuntime,
    reviewed: bool,
) -> (&'static str, Option<Value>) {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct KillSwitchRequest {
        enabled: Option<bool>,
        action: Option<String>,
        reason: Option<String>,
    }
    let invalid = || ("400 Bad Request", Some(json!({"message": "Invalid kill-switch request"})));
    if raw_body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return invalid();
    }
    let Ok(req) = serde_json::from_slice::<KillSwitchRequest>(raw_body) else {
        return invalid();
    };
    // Host fault notifications and disconnects remain possible; a stale
    // unversioned client must never re-enable forwarding after a fault.
    if reviewed && (req.enabled.is_some() || req.action.as_deref() == Some("reset")) {
        return ("403 Forbidden", None);
    }
    match (req.enabled, req.action.as_deref()) {
        (Some(enabled), None) if req.reason.is_none() => {
            runtime.set_kill_switch(enabled);
            kill_switch_status(runtime, None)
        }
        (None, Some("trip")) => {
            let reason = req.reason.as_deref().unwrap_or("fault");
            if reason.is_empty()
                || reason.len() > 64
                || !reason.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            {
                return invalid();
            }
            let Some(closed) = runtime.try_trip_kill_switch(reason) else {
                return ("409 Conflict", Some(json!({"message": "Kill switch is not armed"})));
            };
            (
                "200 OK",
                Some(json!({
                    "enabled": true,
                    "tripped": true,
                    "closed": closed,
                })),
            )
        }
        (None, Some("reset")) if req.reason.is_none() => {
            runtime.reset_kill_switch();
            kill_switch_status(runtime, None)
        }
        (None, Some("disconnect")) if req.reason.is_none() => {
            let closed = runtime.voluntary_disconnect();
            kill_switch_status(runtime, Some(closed))
        }
        _ => invalid(),
    }
}

fn handle_get_mitm(runtime: &ProxyRuntime) -> (&'static str, Option<Value>) {
    match runtime.mitm_authority() {
        Some(auth) => ("200 OK", Some(auth.status())),
        None => (
            "200 OK",
            Some(json!({
                "configured": false,
                "enabled": false,
                "hosts": [],
            })),
        ),
    }
}

fn handle_put_mitm(raw_body: &[u8], runtime: &ProxyRuntime) -> (&'static str, Option<Value>) {
    let Some(auth) = runtime.mitm_authority() else {
        return ("409 Conflict", Some(json!({"message": "MITM CA is not configured"})));
    };
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MitmUpdate {
        enabled: Option<bool>,
        hosts: Option<Vec<String>>,
    }
    let invalid = || ("400 Bad Request", Some(json!({"message": "Invalid MITM update"})));
    if raw_body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return invalid();
    }
    let Ok(update) = serde_json::from_slice::<MitmUpdate>(raw_body) else {
        return invalid();
    };
    if update.enabled.is_none() && update.hosts.is_none() {
        return invalid();
    }
    if auth.update(update.enabled, update.hosts).is_err() { return invalid(); }
    handle_get_mitm(runtime)
}

fn handle_reload_configs(
    raw_body: &[u8],
    runtime: &ProxyRuntime,
    config: &ControllerConfig,
) -> (&'static str, Option<Value>) {
    let body: Value = if raw_body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(raw_body) {
            Ok(v) => v,
            Err(_) => {
                return (
                    "400 Bad Request",
                    Some(json!({"message": "Invalid JSON body"})),
                )
            }
        }
    };

    // A durable selection ID belongs to the host source, never an inline replacement.
    if config.selection_store.is_some() && !body.as_object().is_some_and(|fields| fields.is_empty()) {
        return ("400 Bad Request", Some(json!({"message":"selection scope requires host profile reload"})));
    }

    let format = body
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or(config.default_format.as_str());

    let text = if let Some(inline) = body.get("payload").and_then(Value::as_str) {
        inline.to_owned()
    } else if let Some(path_str) = body.get("path").and_then(Value::as_str) {
        match read_bounded_utf8(Path::new(path_str)) {
            Ok(t) => t,
            Err(reason) => return ("400 Bad Request", Some(json!({"message": reason}))),
        }
    } else if let Some(default_path) = &config.default_profile_path {
        match read_bounded_utf8(default_path) {
            Ok(t) => t,
            Err(reason) => return ("400 Bad Request", Some(json!({"message": reason}))),
        }
    } else {
        return (
            "400 Bad Request",
            Some(json!({"message": "Provide `payload` or `path`"})),
        );
    };

    let mut explicit_listener = false;
    let ir = match config.settings.read() {
        Err(error) => Err(error),
        Ok(Some(local)) => {
            explicit_listener = local.get("dns.listen").is_some();
            let host_source = body.get("payload").is_none() && body.get("path").is_none();
            let (base, state) = if host_source {
                (config.default_profile_path.as_deref().and_then(Path::parent), config.state_dir.as_deref())
            } else {
                (None, None)
            };
            cn_client::runtime_config::compose_with_state(format, text.as_bytes(), &local, base, state)
                .map(|cfg| cfg.ir)
        }
        Ok(None) => match format {
        "clash" => import_clash_yaml(&text).map_err(|e| e.to_string()),
        "singbox" => import_singbox_json(&text).map_err(|e| e.to_string()),
        "surge" => import_surge_conf(&text).map_err(|e| e.to_string()),
        _ => Err("unsupported profile format".to_string()),
    } };
    let mut ir = match ir {
        Ok(p) => p,
        Err(msg) => return ("400 Bad Request", Some(json!({"message": msg}))),
    };
    // The sing-box importer has no DNS listener setting. Do not interpret its
    // implicit default as a request to rebind a live host listener.
    if format == "singbox" && !explicit_listener {
        if let Some(dns) = runtime.dns() {
            ir.dns.listen = dns.configured_listen();
        }
    }

    let res = if let Some(cnrb_path) = body.get("cnrb_path").and_then(Value::as_str) {
        runtime.reload_profile_and_cnrb_mmap(&ir, Path::new(cnrb_path), true)
    } else {
        runtime.reload_profile(&ir)
    };
    match res {
        Ok(()) => ("204 No Content", None),
        Err(err) => ("400 Bad Request", Some(json!({"message": err.to_string()}))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_dns::{configured::SharedDns, IpFamily};
    use std::net::Ipv4Addr;
    use tokio::sync::oneshot;

    #[test]
    fn stale_armed_observation_cannot_turn_a_rejected_trip_into_an_empty_success() {
        let profile = import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let put = |body: &[u8]| handle_kill_switch(body, &runtime, false);
        let trip = br#"{"action":"trip"}"#;
        runtime.set_kill_switch(true);
        assert_eq!(runtime.kill_switch_state(), (true, false));
        runtime.set_kill_switch(false);
        assert_eq!(runtime.try_trip_kill_switch("fault"), None);
        assert_eq!(put(trip).0, "409 Conflict");
        assert_eq!(runtime.snapshot_v2(false)["takeover"]["kill_switch_tripped"], false);

        runtime.set_kill_switch(true);
        let blocked = json!({"enabled":true, "tripped":true, "closed":0});
        assert_eq!(put(trip), ("200 OK", Some(blocked.clone())));
        assert_eq!(put(br#"{"action":"disconnect"}"#).1, Some(blocked));
        assert_eq!(put(br#"{"action":"reset"}"#).1, Some(json!({"enabled":true, "tripped":false})));
        assert_eq!(runtime.snapshot_v2(false)["takeover"]["kill_switch_tripped"], false);
    }

    #[tokio::test]
    async fn network_controls_require_both_host_and_secret_and_forbid_blind_resets() {
        let rt = ProxyRuntime::from_profile(&import_clash_yaml("rules: ['MATCH,REJECT']").unwrap()).unwrap();
        let mut config = ControllerConfig { allow_tun_capture: true, ..Default::default() };
        let req = HttpRequest { method: "POST".into(), path: "/v2/network-controls".into(), auth_header: None,
            query: None, body: br#"{"op":"status"}"#.to_vec() };
        config.allow_network_control = true;
        assert_eq!(dispatch_request(&req, &rt, &config).await.0, "403 Forbidden");
        config.allow_network_control = false;
        config.secret = Some("fixture".into());
        assert_eq!(dispatch_request(&req, &rt, &config).await.0, "403 Forbidden");
        config.allow_network_control = true;
        assert_eq!(dispatch_request(&req, &rt, &config).await.0, "409 Conflict");
        rt.set_kill_switch(true);
        assert_eq!(handle_kill_switch(br#"{"action":"trip"}"#, &rt, true).0, "200 OK");
        let reset = HttpRequest { method: "PUT".into(), path: "/v2/kill-switch".into(),
            body: br#"{"action":"reset"}"#.to_vec(), ..req };
        assert_eq!(dispatch_request(&reset, &rt, &config).await.0, "403 Forbidden");
        assert!(rt.kill_switch_tripped());
    }

    #[tokio::test]
    async fn tun_capture_requires_a_separate_grant_and_a_live_engine() {
        let rt = ProxyRuntime::from_profile(&import_clash_yaml("rules: ['MATCH,REJECT']").unwrap()).unwrap();
        let mut config = ControllerConfig { private_request_control: true, ..Default::default() };
        let req = HttpRequest { method: "POST".into(), path: "/v2/tun-capture".into(), auth_header: None,
            query: None, body: br#"{"op":"status"}"#.to_vec() };
        config.allow_tun_capture = true;
        assert_eq!(dispatch_request(&req, &rt, &config).await.0, "403 Forbidden");
        config.allow_tun_capture = false;
        config.secret = Some("fixture".into());
        assert_eq!(dispatch_request(&req, &rt, &config).await.0, "403 Forbidden");
        config.allow_tun_capture = true;
        assert_eq!(dispatch_request(&req, &rt, &config).await.0, "409 Conflict");
    }

    #[tokio::test]
    async fn private_request_control_needs_both_host_and_secret_and_expires_on_reload() {
        let profile = import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let mut config = ControllerConfig::default();
        let mut req = HttpRequest { method: "PATCH".into(), path: "/v2/request-capture".into(),
            auth_header: None, query: None, body: br#"{"enabled":true}"#.to_vec() };
        config.private_request_control = true;
        assert_eq!(dispatch_request(&req, &runtime, &config).await.0, "403 Forbidden");
        config.private_request_control = false;
        config.secret = Some("test".into());
        assert_eq!(dispatch_request(&req, &runtime, &config).await.0, "403 Forbidden");
        config.private_request_control = true;
        for invalid in [r#"{"enabled":true,"url":true}"#, r#"{"enabled":true,"enabled":false}"#, "[true]"] {
            req.body = invalid.as_bytes().to_vec();
            assert_eq!(dispatch_request(&req, &runtime, &config).await.0, "400 Bad Request");
        }
        assert_eq!(runtime.snapshot_v2(false)["capabilities"]["requests"], false);
        req.body = br#"{"enabled":true}"#.to_vec();
        assert_eq!(dispatch_request(&req, &runtime, &config).await.1.unwrap()["enabled"], true);
        let mut invalid = profile.clone();
        invalid.allow_lan = true;
        assert!(runtime.reload_profile(&invalid).is_err());
        assert_eq!(runtime.snapshot_v2(false)["capabilities"]["requests"], true);
        runtime.reload_profile(&profile).unwrap();
        assert_eq!(runtime.snapshot_v2(false)["capabilities"]["requests"], false);
    }

    #[tokio::test]
    async fn unconfigured_mitm_cannot_be_enabled_by_the_controller() {
        let profile = import_clash_yaml("rules: ['MATCH,REJECT']").unwrap();
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let mut config = ControllerConfig::default();
        let mut req = HttpRequest { method: "GET".into(), path: "/v2/mitm".into(), query: None,
            auth_header: None, body: br#"{"enabled":true}"#.to_vec() };
        assert_eq!(dispatch_request(&req, &runtime, &config).await.0, "403 Forbidden");
        req.method = "PUT".into();
        assert_eq!(dispatch_request(&req, &runtime, &config).await.0, "403 Forbidden");
        config.secret = Some("local-control".into());
        assert_eq!(dispatch_request(&req, &runtime, &config).await.0, "409 Conflict");
        req.method = "GET".into();
        assert_eq!(dispatch_request(&req, &runtime, &config).await.1.unwrap(), json!({"configured":false,"enabled":false,"hosts":[]}));
        assert_eq!(runtime.snapshot_v2(false)["capabilities"]["mitm"], false);
    }

    async fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        json_body: Option<&Value>,
    ) -> (u16, Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let body_str = json_body.map(Value::to_string).unwrap_or_default();
        let auth_line = bearer
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_line}Content-Length: {}\r\n\r\n{body_str}",
            body_str.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let parsed = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body).unwrap()
        };
        (code, parsed)
    }

    #[tokio::test]
    async fn enforces_bearer_secret_and_serves_proxies_rules_reload_and_memory_warning() {
        let yaml = "\
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - {name: node-a, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: node-b, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - {name: 'Main Group', type: select, proxies: [node-a, node-b, DIRECT]}
rules:
  - DOMAIN,example.org,Main Group
  - MATCH,REJECT
";
        let mut ir = import_clash_yaml(yaml).unwrap();
        ir.dns.ipv6 = false;
        ir.dns.hosts.insert("cached.example".into(), "192.0.2.44".into());
        let dns = SharedDns::from_config(&ir.dns).unwrap();
        let mapped = dns
            .allocate_fake_ip("cached.example", IpFamily::V4)
            .unwrap();
        let runtime = ProxyRuntime::from_profile_with_dns(&ir, dns).unwrap();

        // Non-loopback bind must fail closed
        assert!(HttpControllerServer::bind(
            SocketAddr::from(([192, 0, 2, 1], 9090)),
            Arc::clone(&runtime),
            ControllerConfig::default(),
        )
        .await
        .is_err());

        let srv = HttpControllerServer::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Arc::clone(&runtime),
            ControllerConfig {
                secret: Some("s3cr3t-token".to_string()),
                allow_rewrite_control: false,
                private_request_control: false,
                allow_tun_capture: false,
                allow_network_control: false,
                settings: Default::default(),
                state_dir: None,
                mode_store: None,
                selection_store: None,
                default_profile_path: None,
                default_format: "clash".to_string(),
            },
        )
        .await
        .unwrap();
        let addr = srv.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(srv.serve(async move {
            let _ = stop_rx.await;
        }));

        // Unauthenticated & wrong token -> 401
        assert_eq!(http_call(addr, "GET", "/version", None, None).await.0, 401);
        assert_eq!(
            http_call(addr, "GET", "/version", Some("wrong"), None)
                .await
                .0,
            401
        );

        let path = "/v2/dns/query";
        let auth = Some("s3cr3t-token");
        let query = json!({"name":"cached.example", "type":"A"});
        assert_eq!(http_call(addr, "POST", path, None, Some(&query)).await.0, 401);
        let (code, report) = http_call(addr, "POST", path, auth, Some(&query)).await;
        assert_eq!(code, 200);
        assert_eq!(report["addresses"], json!(["192.0.2.44"]));
        assert_eq!(report["fake_ip"], mapped.to_string());
        assert_eq!(report["source"], "local");
        assert!(report["ttl"].is_null());
        let reverse = json!({"name":mapped.to_string(),"type":"reverse"});
        let cache = "/v2/dns/cache";
        let clear = "/v2/dns/cache/clear-upstreams";
        assert_eq!(http_call(addr, "POST", clear, None, None).await.0, 401);
        assert_eq!(http_call(addr, "POST", clear, auth, Some(&query)).await.0, 400);
        let (code, usage) = http_call(addr, "GET", cache, auth, None).await;
        assert_eq!(code, 200);
        assert_eq!(usage["upstreams_cleared"], false);
        assert_eq!(usage["ipv4"]["used"], 1);
        assert_eq!(usage["ipv6"]["used"], 0);
        let (code, cleared) = http_call(addr, "POST", clear, auth, None).await;
        assert_eq!(code, 200);
        assert_eq!(cleared["upstreams_cleared"], true);
        assert_eq!(cleared["ipv4"], usage["ipv4"]);
        assert_eq!(http_call(addr, "POST", path, auth, Some(&reverse)).await.1["domain"], "cached.example");
        let blocked = json!({"name":"blocked.example", "type":"AAAA"});
        assert_eq!(http_call(addr, "POST", path, auth, Some(&blocked)).await.1["status"], "blocked");
        let injected = json!({"name":"blocked.example", "type":"A", "resolver":"127.0.0.1:53"});
        assert_eq!(http_call(addr, "POST", path, auth, Some(&injected)).await.0, 400);
        assert_eq!(runtime.dns().unwrap().fake_ip_count(), 1);

        // Authenticated /version & /rules
        let (code, ver) = http_call(addr, "GET", "/version", Some("s3cr3t-token"), None).await;
        assert_eq!(code, 200);
        assert_eq!(ver["name"], "ClashNext");

        let (code, rules) = http_call(addr, "GET", "/rules", Some("s3cr3t-token"), None).await;
        assert_eq!(code, 200);
        assert_eq!(rules["rule_count"], 2);

        let direct = json!({"format":"singbox", "payload":r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}],"route":{"rules":[],"final":"DIRECT"}}"#});
        let auth = Some("s3cr3t-token");
        let (code, response) = http_call(addr, "PUT", "/configs", auth, Some(&direct)).await;
        assert_eq!(code, 204, "{response}");
        assert_eq!(runtime.rules().header().rule_count, 1);
        let (code, response) = http_call(addr, "PUT", "/configs", auth, Some(&json!({"payload":yaml}))).await;
        assert_eq!(code, 204, "{response}");

        // Percent-encoded group lookup & selection update (`Main%20Group`)
        let (code, _) = http_call(
            addr,
            "PUT",
            "/proxies/Main%20Group",
            Some("s3cr3t-token"),
            Some(&json!({"name": "node-b"})),
        )
        .await;
        assert_eq!(code, 204);

        let (code, grp) = http_call(
            addr,
            "GET",
            "/proxies/Main%20Group",
            Some("s3cr3t-token"),
            None,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(grp["now"], "node-b");

        // Invalid config reload -> 400 and preserves previous rules/selections
        let (code, _) = http_call(
            addr,
            "PUT",
            "/configs",
            Some("s3cr3t-token"),
            Some(&json!({"payload": "allow-lan: true\nrules: ['MATCH,DIRECT']"})),
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(runtime.rules().header().rule_count, 2);

        // A syntactically valid replacement must not silently discard the pin for DIRECT.
        let (code, response) = http_call(addr, "PUT", "/configs", auth, Some(&direct)).await;
        assert_eq!(code, 400);
        assert!(response["message"].as_str().unwrap().contains("manual selection invalidated"));
        assert_eq!(runtime.proxies_json()["Main Group"]["now"], "node-b");
        assert_eq!(runtime.rules().header().rule_count, 2);

        // Rule mode compiles reachable groups only. Keep the selector on the default path.
        let compatible = json!({"outbounds":[
            {"type":"direct","tag":"DIRECT"},
            {"type":"socks","tag":"node-b","server":"127.0.0.1","server_port":1082},
            {"type":"selector","tag":"Main Group","outbounds":["DIRECT","node-b"]}
        ],"route":{"rules":[{"domain":["example.org"],"outbound":"DIRECT"}],"final":"Main Group"}});
        let (code, response) = http_call(addr, "PUT", "/configs", auth,
            Some(&json!({"format":"singbox", "payload":compatible.to_string()}))).await;
        assert_eq!(code, 204, "{response}");
        assert_eq!(runtime.proxies_json()["Main Group"]["now"], "node-b");
        assert_eq!(runtime.rules().header().rule_count, 2);

        // Memory-warning hook evicts the Fake-IP entry
        let (code, mem) =
            http_call(addr, "POST", "/memory-warning", Some("s3cr3t-token"), None).await;
        assert_eq!(code, 200);
        assert_eq!(mem["evicted"], 1);

        // Verify Contract v3 endpoints (`/v2/snapshot`, `/v2/trace`, `/v2/probe`)
        let (v2_snap_code, v2_snap) =
            http_call(addr, "GET", "/v2/snapshot", Some("s3cr3t-token"), None).await;
        assert_eq!(v2_snap_code, 200);
        assert_eq!(v2_snap["schema_version"], 3);
        assert_eq!(v2_snap["capabilities"]["traffic_history"], true);
        assert_eq!(v2_snap["capabilities"]["takeover"]["tun"], false);
        assert_eq!(v2_snap["origin"], "live_runtime");

        let (v2_trace_code, v2_trace) = http_call(
            addr,
            "GET",
            "/v2/trace?target=example.org&port=443&network=tcp",
            Some("s3cr3t-token"),
            None,
        )
        .await;
        assert_eq!(v2_trace_code, 200);
        assert_eq!(v2_trace["schema_version"], 3);
        assert_eq!(v2_trace["final_action"], "direct");

        let (v2_probe_code, v2_probe) = http_call(
            addr,
            "POST",
            "/v2/probe",
            Some("s3cr3t-token"),
            Some(&json!({"target": "DIRECT", "url": "http://127.0.0.1:1/", "timeout_ms": 200})),
        )
        .await;
        assert_eq!(v2_probe_code, 200);
        assert_eq!(v2_probe["schema_version"], 3);
        assert!(v2_probe["results"]["DIRECT"].is_object());
        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn configs_mode_switching_global_selector_and_supervised_outbound_lock() {
        let yaml = "\
proxies:
  - {name: node-a, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: node-b, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - {name: Main, type: select, proxies: [node-a, node-b, DIRECT]}
rules:
  - MATCH,Main
";
        let ir = import_clash_yaml(yaml).unwrap();
        let runtime = ProxyRuntime::from_profile(&ir).unwrap();
        let srv = HttpControllerServer::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Arc::clone(&runtime),
            ControllerConfig {
                secret: Some("mode-secret".to_string()),
                allow_rewrite_control: false,
                private_request_control: false,
                allow_tun_capture: false,
                allow_network_control: false,
                settings: Default::default(),
                state_dir: None,
                mode_store: None,
                selection_store: None,
                default_profile_path: None,
                default_format: "clash".to_string(),
            },
        )
        .await
        .unwrap();
        let addr = srv.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(srv.serve(async move {
            let _ = stop_rx.await;
        }));

        let (code, cfg) = http_call(addr, "GET", "/configs", Some("mode-secret"), None).await;
        assert_eq!(code, 200);
        assert_eq!(
            cfg,
            json!({"mode": "rule", "allow-lan": false, "engine": "rust-native"})
        );

        for (raw, expected, expected_str) in [
            ("Global", RoutingMode::Global, "global"),
            ("DIRECT", RoutingMode::Direct, "direct"),
            ("RuLe", RoutingMode::Rule, "rule"),
        ] {
            let (code, _) = http_call(
                addr,
                "PATCH",
                "/configs",
                Some("mode-secret"),
                Some(&json!({"mode": raw})),
            )
            .await;
            assert_eq!(code, 204);
            assert_eq!(runtime.routing_mode(), expected);
            let (code, cfg) = http_call(addr, "GET", "/configs", Some("mode-secret"), None).await;
            assert_eq!(code, 200);
            assert_eq!(
                cfg,
                json!({"mode": expected_str, "allow-lan": false, "engine": "rust-native"})
            );
        }

        // Missing or invalid mode on PATCH /configs -> 400 Bad Request
        for bad in [json!({}), json!({"mode": "script"}), json!(["global"])] {
            let (code, _) =
                http_call(addr, "PATCH", "/configs", Some("mode-secret"), Some(&bad)).await;
            assert_eq!(code, 400);
        }
        assert_eq!(runtime.routing_mode(), RoutingMode::Rule);

        // Synthesized GLOBAL selector allows switching between groups, leaf nodes, and DIRECT/REJECT
        let (code, global_doc) =
            http_call(addr, "GET", "/proxies/GLOBAL", Some("mode-secret"), None).await;
        assert_eq!(code, 200);
        assert_eq!(global_doc["now"], "Main");
        assert_eq!(
            global_doc["all"],
            json!(["Main", "node-a", "node-b", "DIRECT", "REJECT"])
        );

        let (code, _) = http_call(
            addr,
            "PUT",
            "/proxies/GLOBAL",
            Some("mode-secret"),
            Some(&json!({"name": "node-b"})),
        )
        .await;
        assert_eq!(code, 204);
        let (_, global_doc) =
            http_call(addr, "GET", "/proxies/GLOBAL", Some("mode-secret"), None).await;
        assert_eq!(global_doc["now"], "node-b");

        // Locking supervised outbounds blocks PUT /configs while keeping PATCH /configs + PUT /proxies/GLOBAL live
        runtime.lock_supervised_outbounds();
        let (put_code, put_err) = http_call(
            addr,
            "PUT",
            "/configs",
            Some("mode-secret"),
            Some(&json!({"payload": "rules: ['MATCH,DIRECT']"})),
        )
        .await;
        assert_eq!(put_code, 400);
        assert!(put_err["message"]
            .as_str()
            .unwrap()
            .contains("supervised external workers"));

        let (patch_code, _) = http_call(
            addr,
            "PATCH",
            "/configs",
            Some("mode-secret"),
            Some(&json!({"mode": "global"})),
        )
        .await;
        assert_eq!(patch_code, 204);
        assert_eq!(runtime.routing_mode(), RoutingMode::Global);

        let (sel_code, _) = http_call(
            addr,
            "PUT",
            "/proxies/GLOBAL",
            Some("mode-secret"),
            Some(&json!({"name": "DIRECT"})),
        )
        .await;
        assert_eq!(sel_code, 204);
        let (_, global_doc) =
            http_call(addr, "GET", "/proxies/GLOBAL", Some("mode-secret"), None).await;
        assert_eq!(global_doc["now"], "DIRECT");

        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();
    }
}
