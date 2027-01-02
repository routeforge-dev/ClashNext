use crate::tui::TitleInk;
use crate::{load_ir, load_root_store, profile_bytes, read_profile, Format};
use clap::ValueEnum;
use cn_client::{DailyTraffic, RuntimeGuard};
use cn_dataplane::runtime::ProxyRuntime;
use cn_rules::Query;
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    io::{self, IsTerminal, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

#[path = "batch.rs"]
pub(crate) mod batch;
const MAX_CTRL_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_CTRL_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct ControllerArgs {
    /// Loopback JSON-line control socket (`127.0.0.1:<port>`).
    #[arg(long, value_name = "IP:PORT", conflicts_with = "http_controller")]
    pub control: Option<SocketAddr>,
    /// Loopback HTTP REST controller (`127.0.0.1:<port>` or `http://127.0.0.1:<port>`).
    #[arg(long, value_name = "ADDR_OR_URL", conflicts_with = "control")]
    pub http_controller: Option<String>,
    /// Optional Bearer secret for `--http-controller`.
    #[arg(long, value_name = "TOKEN")]
    pub secret: Option<String>,
}

#[derive(clap::Args)]
pub(crate) struct TraceArgs {
    /// Target hostname or IP literal to trace (optional when `--id` is supplied in live mode).
    pub target: Option<String>,
    /// Trace an active live connection by numeric session ID.
    #[arg(long, value_name = "CONN_ID", conflicts_with = "profile")]
    pub id: Option<u64>,
    /// Offline static profile path (`origin: "offline_profile"`).
    #[arg(
        long,
        conflicts_with_all = ["control", "http_controller", "secret", "id"]
    )]
    pub profile: Option<PathBuf>,
    #[arg(long, requires = "profile")]
    pub state_dir: Option<PathBuf>,
    #[arg(long, default_value = "clash")]
    pub format: String,
    #[command(flatten)]
    pub controller: ControllerArgs,
    #[arg(long)]
    pub ip: Option<IpAddr>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long, requires = "profile")]
    pub src_ip: Option<IpAddr>,
    #[arg(long, requires = "profile")]
    pub in_port: Option<u16>,
    #[arg(long, requires = "profile")]
    pub asn: Option<u32>,
    #[arg(long)]
    pub network: Option<String>,
    #[arg(long)]
    pub process: Option<String>,
    /// Optional base directory for local `rule-providers` files (offline mode).
    #[arg(long, value_name = "DIR")]
    pub rule_set_dir: Option<PathBuf>,
    /// Optional GeoIP CIDR dataset (`.json` or `.yaml`, offline mode).
    #[arg(long, value_name = "FILE")]
    pub geoip: Option<PathBuf>,
    /// Optional Geosite domain dataset (`.json` or `.yaml`, offline mode).
    #[arg(long, value_name = "FILE")]
    pub geosite: Option<PathBuf>,
    /// Emit structured Contract v3 JSON instead of human-readable instrument output.
    #[arg(long)]
    pub json: bool,
    /// Return only a shareable rule outcome, without the target, names, addresses, or connection ID.
    #[arg(long, conflicts_with = "json")]
    pub redacted: bool,
}

#[derive(clap::Args)]
pub(crate) struct StatusArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit full Contract v3 runtime snapshot JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ModeArgs {
    /// Target routing mode (`rule`, `global`, or `direct`); prints current mode when omitted.
    pub mode: Option<String>,
    /// Save and apply the mode using the revision from --settings.
    #[arg(long, requires_all = ["mode", "expect_revision", "http_controller", "secret"])]
    pub persist: bool,
    /// Expected settings revision (64 lowercase hexadecimal digits).
    #[arg(long, value_name = "TOKEN", requires = "persist")]
    pub expect_revision: Option<String>,
    /// Read the configured mode, its source and revision without applying changes.
    #[arg(long, requires_all = ["http_controller", "secret"], conflicts_with_all = ["mode", "persist", "expect_revision"])]
    pub settings: bool,
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct GroupsArgs {
    /// Review the saved selection revision without changing a group.
    #[arg(long, conflicts_with_all = ["select", "group", "persist", "expect_revision"])]
    pub settings: bool,
    /// Save this selection for the current subscription.
    #[arg(long, requires_all = ["expect_revision", "select"])]
    pub persist: bool,
    #[arg(long, requires = "persist")]
    pub expect_revision: Option<String>,
    /// Target policy group name when paired with `--select <MEMBER>`.
    #[arg(long)]
    pub group: Option<String>,
    /// Switch group selection (`--select <GROUP> <MEMBER>` or `--group <GROUP> --select <MEMBER>`).
    #[arg(long, num_args = 1..=2, value_names = ["GROUP_OR_MEMBER", "MEMBER"])]
    pub select: Option<Vec<String>>,
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct NodesArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Show current probe timeouts, conflicting exit regions or unconfirmed regions.
    #[arg(long, value_enum, default_value_t = NodeFilter::All)]
    pub filter: NodeFilter,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum ConnectionSort {
    #[default]
    Rate,
    Download,
    Upload,
    Age,
}

#[derive(clap::Args)]
pub(crate) struct ConnectionsArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Case-insensitive substring filter over host, IP, rule, protocol, or chain.
    #[arg(long)]
    pub filter: Option<String>,
    /// Sort order for active connections.
    #[arg(long, value_enum, default_value_t = ConnectionSort::Rate)]
    pub sort: ConnectionSort,
    /// Terminate a single active connection by ID.
    #[arg(long, value_name = "ID", conflicts_with = "close_all")]
    pub close: Option<u64>,
    /// Terminate all active connections.
    #[arg(long, conflicts_with = "close")]
    pub close_all: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct RequestsArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Case-insensitive substring filter over URL, method, protocol, User-Agent, rule, node, or policy chain.
    #[arg(long)]
    pub filter: Option<String>,
    /// Restrict to one protocol (`http` or `https`).
    #[arg(long, value_parser = ["http", "https"])]
    pub protocol: Option<String>,
    /// Restrict to an exact observed HTTP status code (e.g. 200, 404, 502).
    #[arg(long)]
    pub status: Option<u16>,
    /// Show only failed or unanswered requests (HTTP status >= 400 or no status observed).
    #[arg(long)]
    pub failed: bool,
    /// Only observed HTTP errors (status >= 400).
    #[arg(long, conflicts_with = "unanswered")]
    pub http_error: bool,
    /// Only requests without an observed status, including pending requests.
    #[arg(long, conflicts_with = "status")]
    pub unanswered: bool,
    /// Show at most this many of the most recent matching requests.
    #[arg(long, default_value_t = 50)]
    pub limit: usize,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct TrafficArgs {
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ProfileDiffArgs {
    #[arg(long, value_name = "PATH")]
    pub old: PathBuf,
    #[arg(long, value_name = "PATH")]
    pub new: PathBuf,
    #[arg(long, default_value = "clash")]
    pub old_format: String,
    #[arg(long, default_value = "clash")]
    pub new_format: String,
    /// Sample destination hostnames or IPs to compare across both profiles (repeatable).
    #[arg(long = "target", value_name = "HOST_OR_IP")]
    pub target: Vec<String>,
    /// Emit structured Contract v3 JSON diff.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args)]
pub(crate) struct LatencyArgs {
    /// Static profile path (when omitted, probes through `--control` or `--http-controller`).
    #[arg(long, conflicts_with_all = ["control", "http_controller", "secret"])]
    pub profile: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "clash")]
    pub format: Format,
    #[command(flatten)]
    pub controller: ControllerArgs,
    /// Specific proxy node or group name; probes all proxy nodes when omitted.
    #[arg(long)]
    pub proxy: Option<String>,
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub url: String,
    /// Optional HTTP(S) endpoint returning exit IP / country / ASN metadata through the target.
    #[arg(long)]
    pub exit_url: Option<String>,
    #[arg(long, default_value_t = 5000)]
    pub timeout_ms: u64,
    #[arg(long)]
    pub tls_ca_cert: Option<PathBuf>,
    /// Format output as an aligned human-readable table instead of default JSON.
    #[arg(long, conflicts_with = "json")]
    pub human: bool,
    /// Explicitly request JSON output (default when `--human` is omitted).
    #[arg(long, conflicts_with = "human")]
    pub json: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum LiveClient {
    ControlSocket(SocketAddr),
    HttpController {
        addr: SocketAddr,
        secret: Option<String>,
    },
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse_http_controller_endpoint(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty --http-controller address".into());
    }
    let without_scheme = if trimmed.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://")) {
        &trimmed[7..]
    } else if trimmed.contains("://") {
        return Err("--http-controller only supports loopback http:// or IP:PORT".into());
    } else {
        trimmed
    };
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err("HTTP controller requires a loopback address and non-zero port".into());
        }
        return Ok(addr);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
                }
            }
        }
    }
    Err(
        "invalid --http-controller endpoint; expected loopback IP:PORT or http://127.0.0.1:PORT"
            .into(),
    )
}

impl LiveClient {
    pub(crate) fn from_args(args: &ControllerArgs) -> Result<Self, String> {
        match (args.control, args.http_controller.as_deref()) {
            (Some(addr), None) => {
                if !addr.ip().is_loopback() || addr.port() == 0 {
                    return Err(
                        "control socket requires a loopback address and non-zero port".into(),
                    );
                }
                Ok(Self::ControlSocket(addr))
            }
            (None, Some(raw)) => {
                let addr = parse_http_controller_endpoint(raw)?;
                if args.secret.as_deref().is_some_and(|token| token.chars().any(char::is_control)) {
                    return Err("invalid controller secret".into());
                }
                Ok(Self::HttpController {
                    addr,
                    secret: args.secret.clone(),
                })
            }
            (Some(_), Some(_)) => {
                Err("specify either --control or --http-controller, not both".into())
            }
            (None, None) => Err(
                "live runtime command requires --control <IP:PORT> or --http-controller <ADDR>"
                    .into(),
            ),
        }
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) fn endpoint_label(&self) -> String {
        match self {
            Self::ControlSocket(addr) => format!("ctrl://{addr}"),
            Self::HttpController { addr, .. } => format!("http://{addr}"),
        }
    }

    async fn control_call(
        addr: SocketAddr,
        payload: &Value,
        wait: Duration,
    ) -> Result<Value, String> {
        timeout(wait, async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("cannot connect to control socket {addr}: {e}"))?;
            let (reader, mut writer) = stream.into_split();
            let mut line = payload.to_string();
            line.push('\n');
            writer
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("control socket write failed: {e}"))?;
            let _ = writer.shutdown().await;

            let mut bytes = Vec::new();
            BufReader::new(reader.take(MAX_CTRL_RESPONSE_BYTES + 1))
                .read_until(b'\n', &mut bytes)
                .await
                .map_err(|e| format!("control socket read failed: {e}"))?;
            if bytes.is_empty() {
                return Err("control socket closed without response".into());
            }
            if bytes.len() as u64 > MAX_CTRL_RESPONSE_BYTES {
                return Err("control socket response exceeded size limit".into());
            }
            serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid JSON from control socket: {e}"))
        })
        .await
        .map_err(|_| "control socket request timed out".to_string())?
    }

    async fn http_call(
        addr: SocketAddr,
        secret: Option<&str>,
        method: &str,
        path_and_query: &str,
        body: Option<&Value>,
        wait: Duration,
    ) -> Result<(u16, Value), String> {
        timeout(wait, async move {
            let mut stream = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("cannot connect to HTTP controller {addr}: {e}"))?;
            let body_str = body.map(Value::to_string).unwrap_or_default();
            let auth_hdr = match secret {
                Some(tok) if !tok.is_empty() => format!("Authorization: Bearer {tok}\r\n"),
                _ => String::new(),
            };
            let content_type = if body.is_some() {
                "Content-Type: application/json\r\n"
            } else {
                ""
            };
            let req = format!(
                "{method} {path_and_query} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}{content_type}Connection: close\r\nContent-Length: {}\r\n\r\n{body_str}",
                body_str.len()
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("HTTP controller write failed: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("HTTP controller flush failed: {e}"))?;

            let mut raw = Vec::new();
            (&mut stream)
                .take(MAX_CTRL_RESPONSE_BYTES + 1)
                .read_to_end(&mut raw)
                .await
                .map_err(|e| format!("HTTP controller read failed: {e}"))?;
            if raw.len() as u64 > MAX_CTRL_RESPONSE_BYTES {
                return Err("HTTP controller response exceeded size limit".into());
            }
            let text = std::str::from_utf8(&raw)
                .map_err(|_| "HTTP controller returned non-UTF-8 response".to_string())?;
            let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
                return Err("malformed HTTP controller response".into());
            };
            let status_line = head.lines().next().unwrap_or_default();
            let code: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse().ok())
                .ok_or_else(|| "invalid HTTP status line from controller".to_string())?;
            let parsed = if resp_body.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str(resp_body)
                    .map_err(|e| format!("invalid JSON from HTTP controller: {e}"))?
            };
            if code == 401 {
                return Err("HTTP controller returned 401 Unauthorized (check --secret)".into());
            }
            Ok((code, parsed))
        })
        .await
        .map_err(|_| "HTTP controller request timed out".to_string())?
    }

    /// Never route a capture command (including clear) over the JSON-line socket.
    pub(crate) fn tun_capture(&self, body: &Value) -> Result<(u16, Value), crate::capture::Error> {
        use crate::capture::Error;
        let (addr, secret) = settings_controller(self).map_err(|_| Error::Denied)?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(Error::Denied);
        }
        block_on_cli(Self::http_call(
            addr, Some(secret), "POST", "/v2/tun-capture", Some(body), DEFAULT_CTRL_TIMEOUT,
        ))
        .map_err(|_| Error::Unconfirmed)?
        .map_err(|_| Error::Unconfirmed)
    }

    pub(crate) async fn snapshot_value_with_timeout(
        &self,
        wait: Duration,
    ) -> Result<Value, String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(*addr, &json!({"op": "snapshot"}), wait).await?;
                if resp.get("ok") == Some(&Value::Bool(false)) {
                    let msg = resp["error"].as_str().unwrap_or("snapshot failed");
                    return Err(msg.to_owned());
                }
                Ok(resp)
            }
            Self::HttpController { addr, secret } => {
                let (code, body) =
                    Self::http_call(*addr, secret.as_deref(), "GET", "/v2/snapshot", None, wait)
                        .await?;
                if code != 200 {
                    let msg = body["message"].as_str().unwrap_or("unexpected HTTP status");
                    return Err(format!("GET /v2/snapshot failed ({code}): {msg}"));
                }
                Ok(body)
            }
        }
    }

    pub(crate) async fn snapshot(&self) -> Result<Value, String> {
        self.snapshot_value_with_timeout(DEFAULT_CTRL_TIMEOUT).await
    }

    pub(crate) async fn trace(
        &self,
        target: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        network: Option<&str>,
        process: Option<&str>,
        conn_id: Option<u64>,
    ) -> Result<Value, String> {
        match self {
            Self::ControlSocket(addr) => {
                let payload = json!({
                    "op": "trace",
                    "target": target.unwrap_or(""),
                    "ip": ip.map(|v| v.to_string()),
                    "port": port,
                    "network": network,
                    "process": process,
                    "id": conn_id,
                });
                Self::control_call(*addr, &payload, DEFAULT_CTRL_TIMEOUT).await
            }
            Self::HttpController { addr, secret } => {
                let mut params = Vec::new();
                if let Some(t) = target {
                    if !t.is_empty() {
                        params.push(format!("target={}", percent_encode_component(t)));
                    }
                }
                if let Some(addr_ip) = ip {
                    params.push(format!(
                        "ip={}",
                        percent_encode_component(&addr_ip.to_string())
                    ));
                }
                if let Some(p) = port {
                    params.push(format!("port={p}"));
                }
                if let Some(net) = network {
                    params.push(format!("network={}", percent_encode_component(net)));
                }
                if let Some(proc_name) = process {
                    params.push(format!("process={}", percent_encode_component(proc_name)));
                }
                if let Some(id) = conn_id {
                    params.push(format!("id={id}"));
                }
                let path = if params.is_empty() {
                    "/v2/trace".to_string()
                } else {
                    format!("/v2/trace?{}", params.join("&"))
                };
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "GET",
                    &path,
                    None,
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 200 {
                    let msg = body["message"].as_str().unwrap_or("trace request failed");
                    return Err(format!("GET /v2/trace failed ({code}): {msg}"));
                }
                Ok(body)
            }
        }
    }

    #[cfg_attr(target_os = "ios", allow(dead_code))]
    pub(crate) async fn trace_typed(
        &self,
        target: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        network: Option<&str>,
        process: Option<&str>,
        conn_id: Option<u64>,
    ) -> Result<cn_client::RouteTraceV2, String> {
        let val = self
            .trace(target, ip, port, network, process, conn_id)
            .await?;
        serde_json::from_value(val).map_err(|e| format!("invalid RouteTraceV2 payload: {e}"))
    }

    pub(crate) async fn set_mode(&self, mode: &str) -> Result<(), String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(
                    *addr,
                    &json!({"op": "set_mode", "mode": mode}),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if resp["ok"] != true {
                    return Err(resp["error"]
                        .as_str()
                        .unwrap_or("failed to switch mode")
                        .to_owned());
                }
                Ok(())
            }
            Self::HttpController { addr, secret } => {
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "PATCH",
                    "/configs",
                    Some(&json!({"mode": mode})),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 204 && code != 200 {
                    let msg = body["message"].as_str().unwrap_or("failed to switch mode");
                    return Err(format!("PATCH /configs failed ({code}): {msg}"));
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn select_group(&self, group: &str, member: &str) -> Result<(), String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(
                    *addr,
                    &json!({"op": "select", "group": group, "member": member}),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if resp["ok"] != true {
                    return Err(resp["error"]
                        .as_str()
                        .unwrap_or("failed to select group member")
                        .to_owned());
                }
                Ok(())
            }
            Self::HttpController { addr, secret } => {
                let path = format!("/proxies/{}", percent_encode_component(group));
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "PUT",
                    &path,
                    Some(&json!({"name": member})),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 204 && code != 200 {
                    let msg = body["message"]
                        .as_str()
                        .unwrap_or("failed to select group member");
                    return Err(format!("PUT {path} failed ({code}): {msg}"));
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn close_connection(&self, id: u64) -> Result<(), String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(
                    *addr,
                    &json!({"op": "close_connection", "id": id}),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if resp["ok"] != true {
                    return Err(resp["error"]
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("connection {id} not found")));
                }
                Ok(())
            }
            Self::HttpController { addr, secret } => {
                let path = format!("/connections/{id}");
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "DELETE",
                    &path,
                    None,
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 204 && code != 200 {
                    let msg = body["message"].as_str().unwrap_or("connection not found");
                    return Err(format!("DELETE {path} failed ({code}): {msg}"));
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn close_all_connections(&self) -> Result<Option<u64>, String> {
        match self {
            Self::ControlSocket(addr) => {
                let resp = Self::control_call(
                    *addr,
                    &json!({"op": "close_connection", "all": true}),
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if resp["ok"] != true {
                    return Err(resp["error"]
                        .as_str()
                        .unwrap_or("failed to close connections")
                        .to_owned());
                }
                Ok(resp["closed"].as_u64())
            }
            Self::HttpController { addr, secret } => {
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "DELETE",
                    "/connections",
                    None,
                    DEFAULT_CTRL_TIMEOUT,
                )
                .await?;
                if code != 204 && code != 200 {
                    let msg = body["message"]
                        .as_str()
                        .unwrap_or("failed to close connections");
                    return Err(format!("DELETE /connections failed ({code}): {msg}"));
                }
                Ok(None)
            }
        }
    }

    pub(crate) async fn probe(
        &self,
        target: Option<&str>,
        url: &str,
        exit_url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let wait = Duration::from_millis(timeout_ms.saturating_mul(4).max(12_000));
        match self {
            Self::ControlSocket(addr) => {
                let payload = json!({
                    "op": "probe",
                    "target": target,
                    "url": url,
                    "exit_url": exit_url,
                    "timeout_ms": timeout_ms,
                });
                Self::control_call(*addr, &payload, wait).await
            }
            Self::HttpController { addr, secret } => {
                let payload = json!({
                    "target": target,
                    "url": url,
                    "exit_url": exit_url,
                    "timeout_ms": timeout_ms,
                });
                let (code, body) = Self::http_call(
                    *addr,
                    secret.as_deref(),
                    "POST",
                    "/v2/probe",
                    Some(&payload),
                    wait,
                )
                .await?;
                if code != 200 {
                    let msg = body["message"].as_str().unwrap_or("probe failed");
                    return Err(format!("POST /v2/probe failed ({code}): {msg}"));
                }
                Ok(body)
            }
        }
    }
}

/// One JSON-line request to a loopback `--control` socket.
pub(crate) async fn control_request(
    addr: SocketAddr,
    payload: &Value,
    wait: Duration,
) -> Result<Value, String> {
    LiveClient::control_call(addr, payload, wait).await
}

pub(crate) fn block_on_cli<F: std::future::Future>(fut: F) -> Result<F::Output, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
        .map(|rt| rt.block_on(fut))
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    format_total(bytes.into())
}

pub(crate) fn format_total(bytes: u128) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", b / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", b / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

pub(crate) fn format_age_ms(age_ms: u64) -> String {
    if age_ms < 1_000 {
        format!("{age_ms}ms")
    } else if age_ms < 60_000 {
        format!("{:.1}s", (age_ms as f64) / 1000.0)
    } else if age_ms < 3_600_000 {
        format!("{}m{}s", age_ms / 60_000, (age_ms % 60_000) / 1000)
    } else {
        format!("{}h{}m", age_ms / 3_600_000, (age_ms % 3_600_000) / 60_000)
    }
}

pub(crate) const UNSAMPLED: &str = "未采样";

// A timeout leaves the last successful timing in the wire snapshot. It is not
// the result of the failed probe. Exit verification has its own failure clock.
pub(crate) fn probe_reading(ms: Option<u64>, error: Option<&str>, missing: &str) -> String {
    if error == Some("timed_out") {
        return "超时".into();
    }
    ms.map_or_else(|| missing.into(), |n| format!("{n}ms"))
}

#[cfg(not(target_os = "ios"))]
pub(crate) fn probe_note(report: &Value, target: &str) -> String {
    // The controller envelope can succeed even when this particular probe failed.
    let result = &report["results"][target];
    match (result["ok"].as_bool(), result["delay_ms"].as_u64()) {
        (Some(true), Some(ms)) => {
            let handshake = probe_reading(result["handshake_rtt_ms"].as_u64(), None, UNSAMPLED);
            format!("测速完成 │ HTTP {ms}ms │ 握手 {handshake}")
        }
        (Some(false), _) => "测速失败，未获得本次延迟。".into(),
        _ => "未取得有效的测速结果。".into(),
    }
}

pub(crate) fn sample_age(now: u64, at: Option<u64>, missing: &str) -> String {
    at.and_then(|ts| now.checked_sub(ts))
        .map_or_else(|| missing.into(), format_age_ms)
}

pub(crate) fn success_rate(ppm: Option<u32>) -> String {
    ppm.filter(|&v| v <= 1_000_000)
        .map(|v| format!("{:.1}%", f64::from(v) / 10_000.0))
        .unwrap_or_else(|| UNSAMPLED.into())
}

pub(crate) fn optional_count(n: Option<u64>) -> String {
    n.map_or_else(|| UNSAMPLED.into(), |n| n.to_string())
}

use cn_ir::node_list::recipe::region_hint;

fn measured_country(code: &str) -> Option<Cow<'_, str>> {
    let code = code.trim();
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic())
        || code.eq_ignore_ascii_case("XX") || code.eq_ignore_ascii_case("ZZ")
    {
        return None;
    }
    Some(if code.bytes().any(|b| b.is_ascii_lowercase()) {
        Cow::Owned(code.to_ascii_uppercase())
    } else {
        Cow::Borrowed(code)
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum NodeFilter {
    #[default]
    All,
    Timeout,
    Mismatch,
    Unverified,
}

impl NodeFilter {
    pub(crate) fn matches(self, name: &str, node: &Value, sampled: u64) -> bool {
        match self {
            Self::All => true,
            // A group can also contain policies and built-in actions, not just nodes.
            _ if !node.is_object() => false,
            Self::Timeout => node["last_error"] == "timed_out",
            Self::Mismatch => node_exit(node, sampled).mismatch(name) == Some(true),
            Self::Unverified => node_exit(node, sampled).country().is_none(),
        }
    }

    #[cfg(not(target_os = "ios"))]
    pub(crate) fn next(self) -> Self {
        match self {
            Self::All => Self::Timeout,
            Self::Timeout => Self::Mismatch,
            Self::Mismatch => Self::Unverified,
            Self::Unverified => Self::All,
        }
    }

    #[cfg(not(target_os = "ios"))]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Timeout => "超时",
            Self::Mismatch => "出口不符",
            Self::Unverified => "出口未确认",
        }
    }
}

pub(crate) struct NodeExit<'a> {
    pub status: &'static str,
    pub current: Option<CurrentExit<'a>>,
}

pub(crate) struct CurrentExit<'a> {
    pub ip: &'a str,
    pub country: Option<Cow<'a, str>>,
    pub asn: Option<&'a str>,
    pub observed: u64,
}

impl NodeExit<'_> {
    pub fn country(&self) -> Option<&str> {
        self.current.as_ref()?.country.as_deref()
    }

    pub fn mismatch(&self, name: &str) -> Option<bool> {
        let measured = self.country()?;
        Some(region_hint(name)? != measured)
    }

    pub fn region_label(&self, mismatch: Option<bool>) -> Cow<'_, str> {
        match (self.country(), mismatch) {
            (Some(cc), Some(true)) => Cow::Owned(format!("出口不符 {cc}")),
            (Some(cc), Some(false)) => Cow::Owned(format!("出口匹配 {cc}")),
            (Some(cc), None) => Cow::Borrowed(cc),
            (None, _) if self.status == "已核验" => Cow::Borrowed("地区未确认"),
            _ => Cow::Borrowed(self.status),
        }
    }
}

impl std::fmt::Display for CurrentExit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.ip)?;
        if let Some(cc) = &self.country {
            write!(f, " [{cc}]")?;
        }
        if let Some(asn) = self.asn {
            write!(f, " {asn}")?;
        }
        Ok(())
    }
}

// Only node views use the poll clock. Connection and traffic observations are historical.
pub(crate) fn node_exit(node: &Value, sampled: u64) -> NodeExit<'_> {
    let unavailable = |status| NodeExit { status, current: None };
    let obs = &node["exit_observation"];
    let ip = obs["exit_ip"].as_str().map(str::trim).filter(|s| !s.is_empty());
    let observed = obs["observed_unix_ms"].as_u64();
    let current = ip.zip(observed).filter(|&(_, t)| t <= sampled);
    let failed = node["exit_failed_unix_ms"].as_u64();
    if failed.is_some_and(|t| t <= sampled && current.is_none_or(|(_, at)| t >= at)) {
        return unavailable("核验失败");
    }
    // An untimed controller status can restrict a result, but cannot make an old IP current.
    let status = node["exit_status"].as_str().or_else(|| obs["status"].as_str());
    if failed.is_none() && (matches!(status, Some("failed" | "error" | "核验失败"))
        || [&node["exit_error"], &obs["error"]].iter().any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())))
    {
        return unavailable("核验失败");
    }
    if observed.is_some_and(|t| t > sampled) || matches!(status, Some("unverified" | "未核验")) {
        return unavailable("未核验");
    }
    let expires = obs["expires_unix_ms"].as_u64();
    if matches!(status, Some("expired" | "stale" | "已过期"))
        || expires.is_some_and(|t| sampled >= t)
        || current.is_some_and(|(_, t)| sampled - t >= 86_400_000)
    {
        return unavailable("已过期");
    }
    let Some((ip, observed)) = current else {
        return unavailable(if matches!(status, Some("verified" | "valid" | "已核验"))
            || (ip.is_some() && expires.is_some())
        {
            "已核验"
        } else if obs.is_null() {
            "未核验"
        } else {
            UNSAMPLED
        });
    };
    NodeExit {
        status: "已核验",
        current: Some(CurrentExit {
            ip,
            country: obs["country_code"].as_str().and_then(measured_country),
            asn: obs["asn"].as_str().map(str::trim).filter(|s| !s.is_empty()),
            observed,
        }),
    }
}

pub(crate) fn share(count: u128, total: u128) -> String {
    if total == 0 {
        return "—".into();
    }
    format!("{:.1}%", 100.0 * count as f64 / total as f64)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Breakdown {
    Policy,
    Node,
    Exit,
}

impl Breakdown {
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Policy => "今日按策略",
            Self::Node => "今日按实际节点",
            Self::Exit => "今日按实测出口",
        }
    }

    #[cfg(not(target_os = "ios"))]
    pub(crate) fn series(self, label: &str, country: Option<&str>) -> usize {
        use cn_client::series;
        match self {
            Self::Policy => series::policy(label),
            Self::Node if label == "DIRECT" => series::SAND,
            Self::Node | Self::Exit => country.map_or(series::SLATE, series::region),
        }
    }

    pub(crate) fn rows(self, daily: &DailyTraffic) -> Vec<(&str, u128, Option<&str>)> {
        let mut sums = BTreeMap::new();
        for r in &daily.routes {
            let bytes = u128::from(r.uploaded) + u128::from(r.downloaded);
            if bytes == 0 {
                continue;
            }
            let label = match self {
                Self::Policy => r.policy.as_deref().unwrap_or("其他策略"),
                Self::Node => r.node.as_deref().unwrap_or("其他节点"),
                Self::Exit => r.country_code.as_deref().unwrap_or("出口未确认"),
            };
            // Only tint a node by country if every byte was observed in that country.
            let country = r.country_code.as_deref();
            let (sum, known) = sums.entry(label).or_insert((0u128, country));
            *sum += bytes;
            if *known != country {
                *known = None;
            }
        }
        let mut rows: Vec<_> = sums.into_iter().map(|(name, (n, cc))| (name, n, cc)).collect();
        rows.sort_by_key(|&(_, bytes, _)| std::cmp::Reverse(bytes));
        rows
    }
}

// Pad the visible label, not its ANSI representation. The CLI never paints
// the terminal background except for the command banner and selection.
struct CliLabel<'a> {
    text: &'a str,
    #[cfg(not(target_os = "ios"))]
    fg: Option<crossterm::style::Color>,
}

impl std::fmt::Display for CliLabel<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(not(target_os = "ios"))]
        if let Some(color) = self.fg {
            use crossterm::style::{Color, SetForegroundColor};
            write!(f, "{}", SetForegroundColor(color))?;
            f.pad(self.text)?;
            return write!(f, "{}", SetForegroundColor(Color::Reset));
        }
        f.pad(self.text)
    }
}

struct CliTheme {
    #[cfg(not(target_os = "ios"))]
    palette: Option<crate::tui::terminal_ui::Palette<crossterm::style::Color>>,
}

impl CliTheme {
    fn detect() -> Self {
        #[cfg(not(target_os = "ios"))]
        let palette = {
            use crate::tui::terminal_ui::Palette;
            use crossterm::style::Color;
            if std::io::stdout().is_terminal() {
                Palette::detect(|r, g, b| Color::Rgb { r, g, b }, Color::AnsiValue)
            } else {
                None
            }
        };
        Self {
            #[cfg(not(target_os = "ios"))]
            palette,
        }
    }

    fn label<'a>(&self, _ink: TitleInk, text: &'a str) -> CliLabel<'a> {
        CliLabel {
            text,
            #[cfg(not(target_os = "ios"))]
            fg: self.palette.as_ref().map(|p| p.title[_ink as usize]),
        }
    }

    fn node_exit_detail(&self, name: &str, exit: &NodeExit<'_>) -> String {
        let Some(current) = &exit.current else {
            return if exit.status == "已核验" { "地区未确认".into() } else { "-".into() };
        };
        match exit.mismatch(name) {
            Some(true) => {
                let warning = CliLabel {
                    text: "!",
                    #[cfg(not(target_os = "ios"))]
                    fg: self.palette.as_ref().map(|p| p.data[cn_client::series::ORANGE]),
                };
                format!("{current} │ {warning} 出口不符")
            }
            Some(false) => format!("{current} │ 出口匹配"),
            None if current.country.is_none() => format!("{current} │ 地区未确认"),
            None => current.to_string(),
        }
    }

    fn combined_traffic(&self) -> String {
        format!("{}+{}", self.label(TitleInk::UPLOAD, "上传"), self.label(TitleInk::DOWNLOAD, "下载"))
    }

    fn daily_summary(&self, daily: Option<&DailyTraffic>) -> String {
        let heading = self.label(TitleInk::Requests, "今日流量");
        match daily {
            Some(d) => format!("{heading} {}{} {}{}", self.label(TitleInk::UPLOAD, "↑"),
                format_bytes(d.uploaded), self.label(TitleInk::DOWNLOAD, "↓"), format_bytes(d.downloaded)),
            None => format!("{heading} {UNSAMPLED}"),
        }
    }
}

pub(crate) const UNSAVED_TRAFFIC: &str = "最新流量统计未保存";

pub(crate) struct DailyWindow {
    pub label: String,
    covered: [bool; 24],
}

pub(crate) fn daily_window(d: &DailyTraffic, sampled_ms: Option<u64>) -> DailyWindow {
    use chrono::{Local, TimeZone, Timelike};
    let date = d.date.parse::<chrono::NaiveDate>().ok();
    let local = |ms: u64| {
        let t = chrono::DateTime::from_timestamp_millis(i64::try_from(ms).ok()?)?.with_timezone(&Local);
        (Some(t.date_naive()) == date).then_some(t)
    };
    let start = local(d.from_unix_ms);
    let end = sampled_ms.filter(|&ms| ms >= d.from_unix_ms).and_then(local);
    let mut covered = [false; 24];
    if let Some(mask) = d.observed_hours {
        covered = std::array::from_fn(|h| mask & (1 << h) != 0);
    } else if let (Some(a), Some(b)) = (start, end) {
        for hour in a.hour()..=b.hour() {
            // Local clock hours can be skipped when the UTC offset changes.
            covered[hour as usize] = a.offset() == b.offset() || hour == a.hour() || hour == b.hour()
                || (0..60).any(|minute| {
                    let wall = a.date_naive().and_hms_opt(hour, minute, 0).unwrap();
                    Local.from_local_datetime(&wall).earliest().is_some()
                });
        }
    }
    let time = |t: Option<chrono::DateTime<Local>>| t.map(|t| t.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| UNSAMPLED.into());
    DailyWindow { label: format!("{} {}–{}", d.date, time(start), time(end)), covered }
}

pub(crate) fn traffic_chart(d: &DailyTraffic, window: &DailyWindow, week: bool) -> Vec<String> {
    if week && d.days.is_empty() {
        return vec![format!("近 7 天 │ {UNSAMPLED}")];
    }
    if week {
        let bytes = |day: &cn_client::TrafficDay| u128::from(day.uploaded) + u128::from(day.downloaded);
        let peak = d.days.iter().map(bytes).max().unwrap_or(0);
        let sum = d.days.iter().map(bytes).sum();
        let mut rows = vec![format!("近 7 天 │ 已记录 {} 天 │ 合计 {}", d.days.len(), format_total(sum))];
        for day in &d.days {
            let total = bytes(day);
            let bars = if peak > 0 { (total * 16).div_ceil(peak) as usize } else { 0 };
            rows.push(format!("{}  {:>10}  {}", day.date, format_total(total), "█".repeat(bars)));
        }
        return rows;
    }
    let hours = d.hourly.map(|h| u128::from(h.uploaded) + u128::from(h.downloaded));
    let peak = hours.iter().copied().max().unwrap_or(0);
    let bars: String = hours.iter().enumerate().map(|(i, &n)| {
        if n > 0 {
            ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][((n * 8).div_ceil(peak) - 1) as usize]
        } else if window.covered[i] {
            '·'
        } else {
            '-'
        }
    }).collect();
    let mut rows = vec![format!("00 {bars} 23"), "- 未采样 │ · 0 B".into()];
    if peak > 0 {
        let hour = hours.iter().position(|&n| n == peak).unwrap();
        rows.push(format!("峰值 {hour:02}:00 │ {}", format_total(peak)));
    }
    rows
}

pub(crate) type DnsCounts = BTreeMap<String, BTreeMap<String, u64>>;

pub(crate) struct DnsReport {
    pub table: Vec<String>,
    pub legend: Vec<String>,
    pub results: [Option<u128>; 6],
}

pub(crate) fn dns_report(counts: Option<&DnsCounts>, cache: Option<u64>, cols: usize) -> DnsReport {
    let mut table = vec![format!("DNS 缓存条目 {}", optional_count(cache))];
    let mut results = [None; 6];
    let mut legend = Vec::new();
    let Some(counts) = counts else {
        table.push(format!("今日 DNS {UNSAMPLED}"));
        return DnsReport { table, legend, results };
    };
    let columns = ["fake_ip", "cache", "upstream", "local", "blocked", "failed"];
    let titles = ["Fake-IP", "缓存", "上游", "本地", "拦截", "失败"];
    let digits = counts.values().flat_map(|row| row.values()).max()
        .map_or(1, |n| n.checked_ilog10().unwrap_or(0) as usize + 1);
    let width = (digits + 2).max(6);
    let narrow = cols < 11 + width * 7;
    if !narrow {
        let mut header = format!("路由   {:>w$}", titles[0], w = width + 3);
        for title in titles[1..].iter().chain(["合计"].iter()) {
            header.push_str(&format!("{:>w$}", title, w = width - 2));
        }
        table.push(header);
    }
    for (key, label) in [("proxy", "代理   "), ("direct", "直连   "), ("tailnet", "Tailnet")] {
        let mut row = label.to_string();
        let mut sum = None;
        for (i, col) in columns.iter().enumerate() {
            let value = counts.get(key).and_then(|r| r.get(*col)).copied();
            if let Some(n) = value {
                *results[i].get_or_insert(0u128) += u128::from(n);
                *sum.get_or_insert(0u128) += u128::from(n);
            }
            let cell = value.map_or_else(|| "—".into(), |n| n.to_string());
            if narrow {
                table.push(format!("{label} {} {cell}", titles[i]));
            } else {
                let w = if i == 0 { width + 3 } else { width };
                row.push_str(&format!("{cell:>w$}"));
            }
        }
        let subtotal = sum.map_or_else(|| "—".into(), |n| n.to_string());
        if narrow {
            row.push_str(&format!(" 合计 {subtotal}"));
        } else {
            row.push_str(&format!("{subtotal:>width$}"));
        }
        table.push(row);
    }
    let total = results.iter().flatten().sum();
    table.push(format!("今日 DNS {total} 次 │ 每次只计最终结果 │ — 不适用"));
    for (label, sum) in titles.into_iter().zip(results) {
        if let Some(n) = sum {
            let title = if label == "缓存" { "缓存命中率" } else { label };
            legend.push(format!("{title} {} │ {n} 次", share(n, total)));
        }
    }
    DnsReport { table, legend, results }
}

fn opt_ms(v: &Value) -> String {
    match v.as_u64() {
        Some(ms) => format!("{ms}ms"),
        None => "-".to_string(),
    }
}

pub(crate) fn sparkline(values: &[u64]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.is_empty() {
        return "(no samples yet)".to_string();
    }
    let max = values.iter().copied().max().unwrap_or(0);
    if max == 0 {
        return std::iter::repeat('▁').take(values.len()).collect();
    }
    values
        .iter()
        .map(|&v| {
            let idx = ((v.saturating_mul(7)) / max) as usize;
            BARS[idx.min(7)]
        })
        .collect()
}

pub(crate) fn write_stdout(text: &str) -> Result<(), String> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

pub(crate) fn run_trace(args: TraceArgs) -> Result<Option<Value>, String> {
    if args.redacted {
        // Errors may contain user-supplied paths or controller messages. Keep
        // those private too, not just the successful report.
        let live = args.profile.is_none();
        let observed = args.id.is_some();
        let result = trace_inner(TraceArgs { json: true, ..args }).ok().flatten()
            .and_then(|doc| cn_client::redacted_route(&doc, live, observed));
        return result.map(Some).ok_or_else(|| "unable to verify the redacted route report".into());
    }
    trace_inner(args)
}

fn trace_inner(args: TraceArgs) -> Result<Option<Value>, String> {
    let has_live = args.controller.control.is_some() || args.controller.http_controller.is_some();
    if !has_live && args.profile.is_none() {
        return Err(
            "specify either --profile <PATH> (offline) or --control / --http-controller (live)"
                .into(),
        );
    }

    let doc = if let Some(profile_path) = &args.profile {
        let Some(dest) = args.target.as_deref() else {
            return Err("offline `cn trace --profile` requires <TARGET>".into());
        };
        let literal = dest.parse::<IpAddr>().ok();
        if literal.is_some() && args.ip.is_some() && literal != args.ip {
            let err_doc = json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "offline_profile",
                "status": "error",
                "error": { "category": "invalid_query" }
            });
            if args.json {
                return Ok(Some(err_doc));
            }
            return Err("conflicting destination IP addresses".into());
        }
        let q = Query {
            domain: literal.is_none().then_some(dest),
            destination: literal.or(args.ip),
            dst_port: args.port,
            src_ip: args.src_ip,
            in_port: args.in_port,
            asn: args.asn,
            process_name: args.process.as_deref(),
            network: args.network.as_deref(),
            ..Query::default()
        };
        let bytes = profile_bytes(profile_path)?;
        let base = crate::profile_dir(profile_path);
        cn_client::trace_offline_cached(
            &args.format,
            &bytes,
            &q,
            args.rule_set_dir.as_deref(),
            args.geoip.as_deref(),
            args.geosite.as_deref(),
            Some((base, args.state_dir.as_deref().unwrap_or(base))),
        )
    } else {
        if args.target.is_none() && args.id.is_none() {
            return Err("live `cn trace` requires <TARGET> or `--id <CONN_ID>`".into());
        }
        let client = LiveClient::from_args(&args.controller)?;
        block_on_cli(client.trace(
            args.target.as_deref(),
            args.ip,
            args.port,
            args.network.as_deref(),
            args.process.as_deref(),
            args.id,
        ))??
    };

    if doc["status"] == "ok" && has_live {
        let id = &doc["input"]["connection_id"];
        let same_query = match args.id {
            Some(expected) => id.as_u64() == Some(expected),
            None => id.is_null(),
        };
        if doc["origin"] != "live_runtime" || !same_query {
            return Err("controller returned a different trace source".into());
        }
    }
    if args.json {
        return Ok(Some(doc));
    }
    if doc["status"] == "error" {
        let cat = doc["error"]["category"].as_str().unwrap_or("trace_failed");
        return Err(format!("trace failed: {cat}"));
    }

    let origin = doc["origin"].as_str().unwrap_or("offline_profile");
    let badge = if origin == "live_runtime" && args.id.is_some() {
        "[OBSERVED / 已观测]"
    } else {
        "[ESTIMATED / 预计]"
    };

    let mut buf = String::new();
    let theme = CliTheme::detect();
    let protocol = terminal_formatter(cn_client::series::protocol_label);
    let metric = terminal_formatter(metric_label);
    buf.push_str(&format!("{} {badge}\n", theme.label(TitleInk::Trace, "Route Trace")));
    let step_label = terminal_formatter(cn_client::series::trace_step_label);
    let origin_label = terminal_formatter(|slug| match slug {
        "live_runtime" => "运行中配置", "offline_profile" => "离线配置", _ => slug,
    });
    buf.push_str(&format!("  {:<16} {}\n", "Origin:", origin_label(origin)));
    if let Some(pid) = doc["profile_id"].as_str() {
        let short = &pid[..12.min(pid.len())];
        buf.push_str(&format!("  {:<16} {short}...\n", "Profile SHA256:"));
    }
    let input = &doc["input"];
    let mut target_desc = input["target"].as_str().unwrap_or("-").to_owned();
    if let Some(p) = input["port"].as_u64() {
        target_desc.push_str(&format!(":{p}"));
    }
    if let Some(net) = input["network"].as_str() {
        target_desc.push_str(&format!(" ({})", protocol(net)));
    }
    if let Some(cid) = input["connection_id"].as_u64() {
        target_desc.push_str(&format!(" [conn #{cid}]"));
    }
    buf.push_str(&format!("  {:<16} {target_desc}\n", "Input:"));
    buf.push_str(&format!(
        "  {:<16} {}\n",
        "Routing Mode:",
        mode_label(doc["mode"].as_str().unwrap_or("-"))
    ));

    let dns = &doc["dns_step"];
    let mut dns_desc = step_label(dns["status"].as_str().unwrap_or("-")).to_owned();
    if let Some(rec) = dns["recovered_domain"].as_str() {
        dns_desc.push_str(&format!(" (recovered={rec})"));
    }
    if let Some(fip) = dns["mapped_fake_ip"].as_str() {
        dns_desc.push_str(&format!(" (fake_ip={fip})"));
    }
    if let Some(rip) = dns["resolved_ip"].as_str() {
        dns_desc.push_str(&format!(" (ip={rip})"));
    }
    buf.push_str(&format!("  {:<16} {dns_desc}\n", theme.label(TitleInk::Dns, "DNS Step:")));

    let rule = &doc["rule_step"];
    let rule_status = rule["status"].as_str().unwrap_or("-");
    let rule_desc = match rule_status {
        "matched" => format!(
            "{}[{}] -> {}",
            rule["kind"].as_str().unwrap_or("RULE"),
            rule["rule_index"]
                .as_u64()
                .map(|i| i.to_string())
                .unwrap_or_else(|| "?".into()),
            rule["target"].as_str().unwrap_or("-")
        ),
        "needs_address" => format!(
            "{} at rule #{}", step_label(rule_status),
            rule["rule_index"].as_u64().unwrap_or(0)
        ),
        "bypassed_by_mode" => format!(
            "{} -> {}", step_label(rule_status), rule["target"].as_str().unwrap_or("-")
        ),
        other => step_label(other).to_owned(),
    };
    buf.push_str(&format!("  {:<16} {rule_desc}\n", theme.label(TitleInk::Rules, "Rule Step:")));
    if let Some(steps) = rule["sub_rules"].as_array() {
        for step in steps.iter().filter_map(Value::as_str) {
            buf.push_str(&format!("    Sub-rule: {step}\n"));
        }
    }

    if let Some(ghops) = doc["group_hops"].as_array() {
        let group_kind = terminal_formatter(cn_client::series::group_kind_label);
        if ghops.is_empty() {
            buf.push_str(&format!("  {:<16} (direct target)\n", "Group Hops:"));
        } else {
            let formatted: Vec<String> = ghops
                .iter()
                .map(|g| {
                    let members = g["members"]
                        .as_array()
                        .map(|names| {
                            format!(
                                " members: {}",
                                names
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        })
                        .unwrap_or_default();
                    format!(
                        "{} ({}) -> {}{members}",
                        g["group"].as_str().unwrap_or("?"),
                        group_kind(g["kind"].as_str().unwrap_or("?")),
                        g["selected"].as_str().unwrap_or("?")
                    )
                })
                .collect();
            buf.push_str(&format!(
                "  {:<16} {}\n",
                "Group Hops:",
                formatted.join(" => ")
            ));
        }
    }

    if let Some(ochain) = doc["outbound_chain"].as_array() {
        if ochain.is_empty() {
            buf.push_str(&format!("  {:<16} (none)\n", "Outbound Chain:"));
        } else {
            let hops: Vec<String> = ochain
                .iter()
                .map(|h| {
                    let name = h["node"].as_str().unwrap_or("?");
                    let proto = h["protocol"].as_str().unwrap_or("?");
                    let mut extras = Vec::new();
                    extras.push(protocol(proto).to_owned());
                    if let Some(healthy) = h["healthy"].as_bool() {
                        extras.push(metric(if healthy { "healthy" } else { "unhealthy" }).to_owned());
                    } else if origin == "live_runtime" {
                        extras.push(UNSAMPLED.to_owned());
                    }
                    if let Some(rtt) = h["rtt_ms"].as_u64() {
                        extras.push(format!("{}={rtt}ms", metric("rtt")));
                    }
                    format!("{name} [{}]", extras.join(", "))
                })
                .collect();
            buf.push_str(&format!(
                "  {:<16} {}\n",
                "Outbound Chain:",
                hops.join(" -> ")
            ));
        }
    }

    let action = terminal_formatter(|slug| if slug == "reject_drop" { "REJECT-DROP" } else { slug });
    let action = action(doc["final_action"].as_str().unwrap_or("unresolved"));
    buf.push_str(&format!("  {:<16} {}\n", "Final Action:", action.to_ascii_uppercase()));

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn dns_mode_label(enabled: Option<bool>, mode: Option<&str>) -> &'static str {
    match (enabled, mode) {
        (Some(false), _) => "未启用",
        (Some(true), Some("fake-ip")) => "Fake-IP",
        (Some(true), Some("redir-host")) => "Redir-Host",
        _ => "未确认",
    }
}

pub(crate) fn enabled_label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "已启用",
        Some(false) => "未启用",
        None => "未确认",
    }
}

pub(crate) fn setting_label(key: &str, value: &Value) -> &'static str {
    if key == "dns.enhanced-mode" { dns_mode_label(Some(true), value.as_str()) }
    else { enabled_label(value.as_bool()) }
}

pub(crate) fn saved_network_label(settings: &Value, key: &str, current: &str) -> String {
    let setting = &settings[key];
    let source = match setting["source"].as_str() {
        Some("local") => "已保存",
        Some("global") => "继承全局",
        Some("inherited") => "继承配置",
        _ => return "未确认".into(),
    };
    let label = setting_label(key, &setting["value"]);
    let pending = current != "未确认" && label != current &&
        !(key == "dns.enhanced-mode" && current == "未启用");
    format!("{source} {label}{}", if pending { " │ 待重启" } else { "" })
}

fn runtime_guard(snapshot: &Value) -> RuntimeGuard {
    let takeover = &snapshot["takeover"];
    RuntimeGuard::from_flags(takeover["kill_switch"].as_bool(), takeover["kill_switch_tripped"].as_bool())
}

#[test]
fn runtime_guard_requires_two_consistent_observations() {
    for input in [json!({}), json!({"kill_switch":true}), json!({"kill_switch_tripped":true}),
        json!({"kill_switch":false, "kill_switch_tripped":true}),
        json!({"kill_switch":"true", "kill_switch_tripped":false})] {
        assert_eq!(runtime_guard(&json!({"takeover":input})).label(), "阻断状态未确认");
    }
}

pub(crate) fn run_status(args: StatusArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    let mut snap = block_on_cli(client.snapshot())??;
    if args.json {
        return Ok(Some(snap));
    }

    let sampled = snap["sampled_unix_ms"].as_u64().unwrap_or(0);
    let takeover = &snap["takeover"];
    let traffic = &snap["traffic"];
    let counts = &snap["counts"];

    let metric = terminal_formatter(metric_label);
    let listen_desc = if takeover["proxy_listening"] == true {
        takeover["listen_addr"].as_str().unwrap_or_else(|| metric("listening"))
    } else {
        metric("off")
    };
    // Align the second column even when the listener has a five-digit port or IPv6 address.
    let value_width = if io::stdout().is_terminal() { listen_desc.len().max(14) } else { 14 };
    let tun_desc = if takeover["tun_active"] == true {
        "active"
    } else {
        "off"
    };
    let dns_desc = match takeover["dns_enabled"].as_bool() {
        Some(true) => "enabled",
        Some(false) => "off",
        None => "unknown",
    };
    let dns = dns_mode_label(takeover["dns_enabled"].as_bool(), takeover["dns_mode"].as_str());
    let sniff = enabled_label(takeover["sniff_enabled"].as_bool());
    let probes = enabled_label(snap["capabilities"]["health_probes"].as_bool());
    let fake_desc = if let Some(pool) = takeover["fake_ip_pool"].as_object() {
        format!(
            "v4 {}/{} | v6 {}/{}",
            pool.get("ipv4_used").and_then(Value::as_u64).unwrap_or(0),
            pool.get("ipv4_capacity")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            pool.get("ipv6_used").and_then(Value::as_u64).unwrap_or(0),
            pool.get("ipv6_capacity")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        )
    } else {
        "disabled".to_string()
    };

    let theme = CliTheme::detect();
    let mut buf = String::new();
    #[cfg(not(target_os = "ios"))]
    if let Some(p) = &theme.palette {
        use crossterm::style::Stylize;
        let brand = " // CLASHNEXT ".with(p.command_text).on(p.command).bold();
        let page = " [STATUS] ".with(p.signal_text).on(p.signal).bold();
        buf.push_str(&format!("{brand}{page}  "));
    }
    if buf.is_empty() {
        buf.push_str("ClashNext ");
    }
    buf.push_str(&format!("{} [OBSERVED / 已观测]\n", theme.label(TitleInk::Requests, "Runtime Status")));
    buf.push_str(&format!(
        "  {:<16} {:<value_width$} {:<14} {}\n",
        theme.label(TitleInk::Policies, "Mode:"),
        mode_label(snap["mode"].as_str().unwrap_or("-")),
        theme.label(TitleInk::Diagnostics, "Engine:"),
        snap["engine"].as_str().unwrap_or("-")
    ));
    buf.push_str(&format!(
        "  {:<16} {:<value_width$} {:<14} {}\n",
        theme.label(TitleInk::Diagnostics, "Proxy Listener:"), listen_desc,
        theme.label(TitleInk::Diagnostics, "TUN Stack:"), metric(tun_desc)
    ));
    buf.push_str(&format!(
        "  {:<16} {:<value_width$} {:<14} {}\n",
        theme.label(TitleInk::Dns, "DNS Takeover:"),
        metric(dns_desc),
        theme.label(TitleInk::Diagnostics, "Scope:"),
        terminal_formatter(network_scope_label)(takeover["network_scope"].as_str().unwrap_or("-"))
    ));
    buf.push_str(&format!(
        "  {:<16} {:<value_width$} {:<14} {}\n",
        theme.label(TitleInk::Rules, "Rules Loaded:"),
        snap["rule_count"].as_u64().unwrap_or(0),
        theme.label(TitleInk::Dns, "Fake-IP Pool:"),
        metric(&fake_desc)
    ));
    buf.push_str(&format!("  当前 DNS │ {dns}   嗅探 │ {sniff}   自动组测速 │ {probes}\n"));
    if let Some(settings) = client.network_settings() {
        buf.push_str(&format!("  下次启动 │ DNS {}   模式 {}   嗅探 {}\n",
            saved_network_label(&settings, "dns.enable", enabled_label(takeover["dns_enabled"].as_bool())),
            saved_network_label(&settings, "dns.enhanced-mode", dns),
            saved_network_label(&settings, "sniffer.enable", sniff)));
    }
    let guard = runtime_guard(&snap);
    let scope = if guard == RuntimeGuard::Blocked {
        "仅此内核，含直连；核对故障后通过控制器重置"
    } else {
        "仅此内核，不是系统防火墙"
    };
    buf.push_str(&format!("  {:<16} {} │ {scope}\n", theme.label(TitleInk::Diagnostics, "Kill Switch:"), guard.label()));
    buf.push_str(&format!(
        "  {:<16} {} {:<11} {} {:<11} (total {} {} / {} {})\n",
        theme.label(TitleInk::Requests, "Traffic:"),
        theme.label(TitleInk::UPLOAD, metric("up")),
        format_rate(traffic["up_bps"].as_u64().unwrap_or(0)),
        theme.label(TitleInk::DOWNLOAD, metric("down")),
        format_rate(traffic["down_bps"].as_u64().unwrap_or(0)),
        theme.label(TitleInk::UPLOAD, "↑"),
        format_bytes(traffic["bytes_uploaded"].as_u64().unwrap_or(0)),
        theme.label(TitleInk::DOWNLOAD, "↓"),
        format_bytes(traffic["bytes_downloaded"].as_u64().unwrap_or(0)),
    ));
    buf.push_str(&format!(
        "  {:<16} active={} total={} direct={} proxied={} rejected={}\n",
        theme.label(TitleInk::Requests, "Connections:"),
        counts["active_connections"].as_u64().unwrap_or(0),
        counts["total_connections"].as_u64().unwrap_or(0),
        counts["direct_connections"].as_u64().unwrap_or(0),
        counts["proxied_connections"].as_u64().unwrap_or(0),
        counts["rejected_connections"].as_u64().unwrap_or(0),
    ));

    let daily: Option<DailyTraffic> = serde_json::from_value(snap["traffic"]["daily"].take())
        .map_err(|e| e.to_string())?;
    buf.push_str(&format!("  {}\n", theme.daily_summary(daily.as_ref())));
    let dns: Option<DnsCounts> = serde_json::from_value(snap["dns_today"].take())
        .map_err(|e| e.to_string())?;
    let report = dns_report(dns.as_ref(), snap["dns_cache_entries"].as_u64(), usize::MAX);
    for row in report.table.into_iter().chain(report.legend) {
        if row.starts_with("DNS ") || row.starts_with("今日 DNS ") {
            buf.push_str(&format!("  {}\n", theme.label(TitleInk::Dns, &row)));
        } else {
            buf.push_str(&format!("  {row}\n"));
        }
    }
    let rules = theme.label(TitleInk::Rules, "规则命中");
    if let Some(hits) = snap["rule_hits"].as_object() {
        let total: u128 = hits.values().filter_map(Value::as_u64).map(u128::from).sum();
        buf.push_str(&format!("  {rules} {total} 次（本次规则集加载以来）"));
        if let Some((index, n)) = hits.iter().filter_map(|(i, n)| Some((i.parse::<usize>().ok()?, n.as_u64()?)))
            .max_by_key(|&(i, n)| (n, std::cmp::Reverse(i))) {
            buf.push_str(&format!(" │ 最多 No.{:04} {n} 次", index + 1));
        }
        buf.push('\n');
    } else {
        buf.push_str(&format!("  {rules} 未采样\n"));
    }
    if let Some(events) = snap["events"].as_array() {
        if !events.is_empty() {
            buf.push_str(&format!("\n{}\n", theme.label(TitleInk::Diagnostics, "Recent Events:")));
            buf.push_str(&format!(
                "  {:<6} {:<10} {:<18} {:<20} {}\n",
                "SEQ", "AGE", "KIND", "SUBJECT", "DETAIL"
            ));
            let start = events.len().saturating_sub(10);
            for ev in &events[start..] {
                let seq = ev["seq"].as_u64().unwrap_or(0);
                let ts = ev["unix_ms"].as_u64().unwrap_or(sampled);
                let age = format_age_ms(sampled.saturating_sub(ts));
                let kind = ev["kind"].as_str().unwrap_or("-");
                let subj = ev["subject"].as_str().unwrap_or("-");
                let detail = ev["detail"].as_str().unwrap_or("-");
                buf.push_str(&format!(
                    "  {:<6} {:<10} {:<18} {:<20} {}\n",
                    seq, age, kind, subj, detail
                ));
            }
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

// Display only: never rewrite controller values, setting sources or proxy names.
pub(crate) fn mode_label(mode: &str) -> &str {
    if mode.eq_ignore_ascii_case("rule") {
        "RULE"
    } else if mode.eq_ignore_ascii_case("global") {
        "GLOBAL"
    } else if mode.eq_ignore_ascii_case("direct") {
        "DIRECT"
    } else {
        mode
    }
}

pub(crate) fn network_scope_label(scope: &str) -> &str {
    match scope {
        "loopback_sandbox" => "Loopback sandbox",
        "standard" => "Standard",
        _ if scope.eq_ignore_ascii_case("tun") => "TUN",
        _ => scope,
    }
}

// Only instrument readings use these labels. User names, keys and units are not codes.
fn metric_label(value: &str) -> &str {
    match value {
        "up" | "healthy" => "UP",
        "down" | "unhealthy" => "DOWN",
        "rtt" => "RTT",
        "active" => "ACTIVE",
        "listening" => "LISTENING",
        "off" => "OFF",
        "enabled" => "ENABLED",
        "disabled" => "DISABLED",
        _ => value,
    }
}

// Select once per command, not per row, and keep machine-readable output stable.
fn terminal_formatter(display: fn(&str) -> &str) -> fn(&str) -> &str {
    if io::stdout().is_terminal() { display } else { |slug| slug }
}

// Unlike dashboard labels, `cn mode` plain output is also consumed by scripts.
fn command_mode_label(mode: &str) -> &str {
    terminal_formatter(mode_label)(mode)
}

fn verified_mode<'a>(snapshot: &'a Value, requested: Option<&str>) -> Result<&'a str, String> {
    match snapshot["mode"].as_str() {
        Some(actual @ ("rule" | "global" | "direct")) => {
            if requested.is_some_and(|mode| mode != actual) {
                return Err(format!("routing mode not confirmed; current mode: {}", command_mode_label(actual)));
            }
            Ok(actual)
        }
        _ => Err("missing or invalid routing mode in runtime snapshot".into()),
    }
}

#[test]
fn mode_readback_never_substitutes_the_requested_mode() {
    for invalid in [json!({}), json!({"mode":false}), json!({"mode":"unknown"})] {
        assert!(verified_mode(&invalid, None).is_err());
        assert!(verified_mode(&invalid, Some("direct")).is_err());
    }
    let actual = json!({"mode":"rule"});
    assert!(verified_mode(&actual, Some("direct")).is_err());
    assert_eq!(verified_mode(&actual, Some("rule")).unwrap(), "rule");
}

fn valid_mode_revision(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_controller_secret(secret: &str) -> bool {
    !secret.trim().is_empty() && !secret.chars().any(char::is_control)
}

pub(crate) fn authenticated_http_request(
    endpoint: &str,
    secret: &str,
    method: &'static str,
    path: &'static str,
    body: Option<&Value>,
) -> Result<(u16, Value), String> {
    let addr = parse_http_controller_endpoint(endpoint)?;
    if !valid_controller_secret(secret) {
        return Err("expected a non-empty --secret without control characters".into());
    }
    block_on_cli(LiveClient::http_call(
        addr, Some(secret), method, path, body, DEFAULT_CTRL_TIMEOUT,
    ))?
}

pub(crate) enum Exclusion {
    Review(String),
    Removed(u64),
}

/// Only narrow an existing session. Do not expose controller messages, raw hosts
/// or the authorization ticket in an interactive terminal.
pub(crate) fn exclude_host(endpoint: &str, secret: &str, raw: &str, expected: Option<&str>) -> Result<Exclusion, &'static str> {
    let unavailable = "exclusion unavailable or review changed";
    if raw.len() > 256 { return Err("invalid host input"); }
    let host = cn_dataplane::mitm::normalize_mitm_pattern(raw).map_err(|_| "invalid host input")?;
    if host.contains('*') { return Err("one exact host required"); }
    let request = match expected {
        None => json!({"op":"preview","host":host}),
        Some(revision) if network_revision(revision) => json!({"op":"exclude","host":host,"revision":revision}),
        _ => return Err(unavailable),
    };
    let (code, reply) = authenticated_http_request(endpoint, secret, "POST", "/v2/mitm/exclude", Some(&request))
        .map_err(|_| unavailable)?;
    match (code, expected, reply["status"].as_str()) {
        (200, None, Some("preview")) if reply["lifetime_seconds"] == 60 => reply["revision"].as_str()
            .filter(|v| network_revision(v)).map(|v| Exclusion::Review(v.to_owned())).ok_or(unavailable),
        (200, Some(_), Some("excluded")) => reply["excluded_count"].as_u64().filter(|v| (1..=1024).contains(v))
            .map(Exclusion::Removed).ok_or(unavailable),
        _ => Err(unavailable),
    }
}

fn settings_controller(client: &LiveClient) -> Result<(SocketAddr, &str), String> {
    match client {
        LiveClient::HttpController { addr, secret: Some(secret) }
            if addr.ip().is_loopback() && addr.port() != 0 && valid_controller_secret(secret) =>
        {
            Ok((*addr, secret))
        }
        _ => Err("mode settings require --http-controller and a non-empty --secret".into()),
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct NetworkState {
    pub(crate) revision: String,
    pub(crate) guard: RuntimeGuard,
    pub(crate) health_probes: bool,
    pub(crate) dns_enabled: bool,
    pub(crate) dns_mode: Option<&'static str>,
    pub(crate) sniff_enabled: bool,
}

const INVALID_NETWORK: &str = "网络状态未确认，请刷新";
const DENIED_NETWORK: &str = "需认证 HTTP 连接及 --allow-network-control";
const STALE_NETWORK: &str = "连接或状态已变化，请重新确认";

fn network_revision(token: &str) -> bool {
    token.len() == 36 && token.bytes().enumerate().all(|(i, b)| {
        if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
    }) && token.bytes().any(|b| b != b'-' && b != b'0')
}

fn network_reply(code: u16, mut body: Value) -> Result<NetworkState, &'static str> {
    match (code, body["status"].as_str()) {
        (200, Some("ok")) => (),
        (401 | 403, _) => return Err(DENIED_NETWORK),
        (_, Some("conflict")) => return Err(STALE_NETWORK),
        (_, Some("ineligible")) => return Err("请检查自动组、测速地址和阻断状态"),
        (_, Some("unavailable")) => return Err("当前连接不可用，请刷新"),
        _ => return Err(INVALID_NETWORK),
    }
    let Some(Value::String(revision)) = body.get_mut("revision").map(Value::take) else { return Err(INVALID_NETWORK) };
    let guard = RuntimeGuard::from_flags(body["kill_switch"].as_bool(), body["kill_switch_tripped"].as_bool());
    let health_probes = body["health_probes"].as_bool().ok_or(INVALID_NETWORK)?;
    let dns_enabled = body["dns_enabled"].as_bool().ok_or(INVALID_NETWORK)?;
    let sniff_enabled = body["sniff_enabled"].as_bool().ok_or(INVALID_NETWORK)?;
    let dns_mode = match body.get("dns_mode") {
        Some(Value::Null) => None,
        Some(Value::String(mode)) if mode == "fake-ip" => Some("fake-ip"),
        Some(Value::String(mode)) if mode == "redir-host" => Some("redir-host"),
        _ => return Err(INVALID_NETWORK),
    };
    if !network_revision(&revision) || guard == RuntimeGuard::Unknown || (guard == RuntimeGuard::Blocked && health_probes) {
        return Err(INVALID_NETWORK);
    }
    Ok(NetworkState { revision, guard, health_probes, dns_enabled, dns_mode, sniff_enabled })
}

async fn network_request(addr: SocketAddr, secret: &str, body: &Value) -> Result<NetworkState, &'static str> {
    let (code, reply) = LiveClient::http_call(addr, Some(secret), "POST", "/v2/network-controls", Some(body), DEFAULT_CTRL_TIMEOUT)
        .await.map_err(|_| INVALID_NETWORK)?;
    network_reply(code, reply)
}

impl LiveClient {
    pub(crate) fn network_controls(&self, op: &str, revision: Option<&str>) -> Result<NetworkState, &'static str> {
        let (addr, secret) = settings_controller(self).map_err(|_| DENIED_NETWORK)?;
        let body = match (op, revision) {
            ("status", None) => json!({"op":"status"}),
            ("arm" | "disarm" | "reset" | "start" | "stop", Some(token)) if network_revision(token) =>
                json!({"op":op,"revision":token}),
            _ => return Err(INVALID_NETWORK),
        };
        block_on_cli(async {
            let state = network_request(addr, secret, &body).await?;
            let Some(old) = revision else { return Ok(state) };
            let confirmed = match op {
                "arm" | "reset" => state.guard == RuntimeGuard::Armed,
                "disarm" => state.guard == RuntimeGuard::Off,
                "start" => state.health_probes,
                "stop" => !state.health_probes,
                _ => false,
            };
            if !confirmed || state.revision.eq_ignore_ascii_case(old) { return Err(INVALID_NETWORK); }
            if network_request(addr, secret, &json!({"op":"status"})).await? != state { return Err(STALE_NETWORK); }
            Ok(state)
        }).map_err(|_| INVALID_NETWORK)?
    }

    pub(crate) fn network_settings(&self) -> Option<Value> {
        self.network_settings_review().map(|(_, settings)| settings)
    }

    pub(crate) fn network_settings_review(&self) -> Option<(String, Value)> {
        settings_controller(self).ok()?;
        let mut body = block_on_cli(read_mode_settings(self)).ok()?.ok()?;
        checked_mode_settings(200, &body).ok()?;
        let mut settings = json!({});
        for key in crate::settings::NETWORK_KEYS {
            let entry = &body["network_settings"][key];
            let source = entry["source"].as_str().filter(|s| matches!(*s, "local" | "global" | "inherited"))?;
            if setting_label(key, &entry["value"]) == "未确认" { return None; }
            settings[key] = json!({"source":source,"value":entry["value"]});
        }
        let Value::String(revision) = body["revision"].take() else { return None };
        Some((revision, settings))
    }
}

fn checked_mode_settings(code: u16, body: &Value) -> Result<(&str, &str, &str), String> {
    let mode = &body["settings"]["mode"];
    match (body["revision"].as_str(), mode["source"].as_str(), mode["value"].as_str()) {
        (Some(revision), Some(source @ ("local" | "global" | "inherited")), Some(value @ ("rule" | "global" | "direct")))
            if code == 200 && body["status"] == "ok" && body["applied"] == false
                && valid_mode_revision(revision) => Ok((revision, source, value)),
        _ => Err("GET /v2/settings did not confirm mode settings".into()),
    }
}

fn checked_mode_save<'a>(code: u16, body: &'a Value, requested: &str) -> Result<&'a str, String> {
    if code == 409 {
        return Err("settings conflict; refresh with --settings".into());
    }
    if code != 200 || body["status"] != "saved" || body["applied"] != true {
        return Err("PATCH /configs did not confirm a saved and applied mode".into());
    }
    verified_mode(body, Some(requested)).map_err(|_| "saved mode not confirmed")?;
    body["revision"]
        .as_str()
        .filter(|token| valid_mode_revision(token))
        .ok_or_else(|| "invalid saved settings revision".into())
}

async fn read_mode_settings(client: &LiveClient) -> Result<Value, String> {
    let (addr, secret) = settings_controller(client)?;
    let (code, body) = LiveClient::http_call(
        addr, Some(secret), "GET", "/v2/settings", None, DEFAULT_CTRL_TIMEOUT,
    )
    .await
    .map_err(|_| "GET /v2/settings failed")?;
    if code != 200 {
        return Err("mode settings unavailable; check host authorization".into());
    }
    Ok(body)
}

async fn apply_mode(client: &LiveClient, mode: &str, token: Option<&str>) -> Result<(Value, Option<String>), String> {
    let revision = if let Some(token) = token {
        let (addr, secret) = settings_controller(client)?;
        let patch = json!({"mode": mode, "persist": true, "expect_revision": token});
        let (code, body) = LiveClient::http_call(
            addr, Some(secret), "PATCH", "/configs", Some(&patch), DEFAULT_CTRL_TIMEOUT,
        )
        .await
        .map_err(|_| "PATCH /configs failed; save not confirmed")?;
        Some(checked_mode_save(code, &body, mode)?.to_owned())
    } else {
        client.set_mode(mode).await.map_err(|_| "failed to switch mode")?;
        None
    };
    let after = client.snapshot().await.map_err(|_| "cannot verify runtime mode")?;
    verified_mode(&after, Some(mode))?;
    Ok((after, revision))
}

#[cfg(not(target_os = "ios"))]
pub(crate) struct ModePreview {
    mode: String,
    revision: String,
}

#[cfg(not(target_os = "ios"))]
impl ModePreview {
    pub(crate) fn handle_key(
        pending: &mut Option<Self>, key: crossterm::event::KeyEvent, client: &LiveClient,
        mode: &str, note: &mut String, allow_cycle_letter: bool,
    ) -> Option<Option<Value>> {
        use crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};
        if key.kind != KeyEventKind::Press {
            return pending.as_ref().map(|_| None);
        }
        let result = if let Some(preview) = pending.take() {
            if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C')) {
                return None;
            }
            if key.code != KeyCode::Char('y') || !key.modifiers.is_empty() {
                *note = "Save cancelled".into();
                return Some(None);
            }
            block_on_cli(preview.confirm(client)).and_then(|r| r)
        } else if key.code == KeyCode::F(7) {
            match block_on_cli(Self::load(client, mode)).and_then(|r| r) {
                Ok((preview, prompt)) => {
                    *pending = Some(preview);
                    *note = prompt;
                }
                Err(e) => *note = e,
            }
            return Some(None);
        } else if key.code == KeyCode::F(6) || (allow_cycle_letter && matches!(key.code, KeyCode::Char('m' | 'M'))) {
            block_on_cli(cycle_mode(client, mode)).and_then(|r| r)
        } else {
            return None;
        };
        Some(match result {
            Ok((snapshot, message)) => {
                *note = message;
                Some(snapshot)
            }
            Err(e) => {
                *note = e;
                None
            }
        })
    }

    pub(crate) async fn load(client: &LiveClient, mode: &str) -> Result<(Self, String), String> {
        let body = read_mode_settings(client).await?;
        let (revision, source, value) = checked_mode_settings(200, &body)?;
        let live = client.snapshot().await.map_err(|_| "cannot read runtime mode")?;
        verified_mode(&live, Some(mode))?;
        let prompt = format!(
            "Save {}? [y/Esc] Configured: {} ({source})",
            mode_label(mode), mode_label(value)
        );
        Ok((Self { mode: mode.into(), revision: revision.into() }, prompt))
    }

    pub(crate) async fn confirm(self, client: &LiveClient) -> Result<(Value, String), String> {
        let live = client.snapshot().await.map_err(|_| "cannot read runtime mode")?;
        verified_mode(&live, Some(&self.mode))?;
        let (after, _) = apply_mode(client, &self.mode, Some(&self.revision)).await?;
        Ok((after, format!("Saved mode: {}", mode_label(&self.mode))))
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) async fn cycle_mode(client: &LiveClient, mode: &str) -> Result<(Value, String), String> {
    let next = match mode {
        "rule" => "global",
        "global" => "direct",
        "direct" => "rule",
        _ => return Err("unknown runtime mode".into()),
    };
    let (after, _) = apply_mode(client, next, None).await?;
    Ok((after, format!("Temporary mode: {}", mode_label(next))))
}

pub(crate) fn run_mode(args: ModeArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    if args.settings && (args.mode.is_some() || args.persist || args.expect_revision.is_some()) {
        return Err("--settings is read-only and cannot be combined with a mode or save flags".into());
    }
    if args.persist != args.expect_revision.is_some() || (args.persist && args.mode.is_none()) {
        return Err("saving requires a mode, --persist and --expect-revision together".into());
    }
    if let Some(token) = args.expect_revision.as_deref() {
        if !valid_mode_revision(token) {
            return Err("--expect-revision requires 64 lowercase hexadecimal digits".into());
        }
        settings_controller(&client)?;
    }
    block_on_cli(async {
        if args.settings {
            let body = read_mode_settings(&client).await?;
            let (revision, source, value) = checked_mode_settings(200, &body)?;
            if args.json {
                return Ok(Some(json!({
                    "status": "ok", "revision": revision, "applied": false,
                    "settings": {"mode": {"source": source, "value": value}},
                })));
            }
            write_stdout(&format!(
                "Configured Mode: {} ({source})\nRevision: {revision}\n",
                command_mode_label(value)
            ))?;
            return Ok(None);
        }
        let before = client.snapshot().await.map_err(|_| "cannot read runtime mode")?;
        let prev_mode = verified_mode(&before, None)?;
        let Some(raw_next) = args.mode.as_deref() else {
            if args.json {
                return Ok(Some(json!({
                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                    "origin": "live_runtime",
                    "status": "ok",
                    "mode": prev_mode,
                    "changed": false,
                })));
            }
            write_stdout(&format!("Routing Mode: {}\n", command_mode_label(prev_mode)))?;
            return Ok(None);
        };

        let normalized = if raw_next.eq_ignore_ascii_case("rule") {
            "rule"
        } else if raw_next.eq_ignore_ascii_case("global") {
            "global"
        } else if raw_next.eq_ignore_ascii_case("direct") {
            "direct"
        } else {
            return Err("unsupported mode; expected `rule`, `global`, or `direct`".into());
        };

        let (_after, saved_revision) = apply_mode(&client, normalized, args.expect_revision.as_deref()).await?;
        let cur_mode = normalized;
        if let Some(revision) = saved_revision {
            if args.json {
                return Ok(Some(json!({
                    "status": "saved", "revision": revision, "applied": true, "mode": cur_mode,
                })));
            }
            write_stdout(&format!(
                "Routing Mode: {} -> {} (saved)\nRevision: {revision}\n",
                command_mode_label(prev_mode), command_mode_label(cur_mode)
            ))?;
            return Ok(None);
        }
        if args.json {
            return Ok(Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "live_runtime",
                "status": "ok",
                "previous_mode": prev_mode,
                "mode": cur_mode,
                "changed": prev_mode != cur_mode,
            })));
        }
        write_stdout(&format!(
            "Routing Mode: {} -> {}\n",
            command_mode_label(prev_mode), command_mode_label(cur_mode)
        ))?;
        Ok(None)
    })?
}

impl LiveClient {
    async fn selection_revision(&self) -> Result<String, String> {
        let (addr, secret) = settings_controller(self)?;
        let (code, body) = Self::http_call(addr, Some(secret), "GET", "/v2/selections", None, DEFAULT_CTRL_TIMEOUT)
            .await.map_err(|_| "cannot read saved selections")?;
        body["revision"].as_str().filter(|r| valid_mode_revision(r) && code == 200 && body["status"] == "ok")
            .map(str::to_owned).ok_or_else(|| "selection settings unavailable".into())
    }

    async fn save_selection(&self, group: &str, member: &str, token: &str) -> Result<String, String> {
        let (addr, secret) = settings_controller(self)?;
        let path = format!("/proxies/{}", percent_encode_component(group));
        let patch = json!({"name":member, "persist":true, "expect_revision":token});
        let (code, body) = Self::http_call(addr, Some(secret), "PUT", &path, Some(&patch), DEFAULT_CTRL_TIMEOUT)
            .await.map_err(|_| "selection save not confirmed")?;
        if code == 409 { return Err("selection conflict; review saved selections".into()); }
        body["revision"].as_str().filter(|r| valid_mode_revision(r) && code == 200 && body["status"] == "saved")
            .map(str::to_owned).ok_or_else(|| "selection save not confirmed".into())
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) struct GroupPreview {
    group: String,
    member: String,
    token: String,
}

#[cfg(not(target_os = "ios"))]
impl GroupPreview {
    pub(crate) fn review(client: &LiveClient, group: String, member: String, note: &mut String) -> Option<Self> {
        match block_on_cli(client.selection_revision()).and_then(|r| r) {
            Ok(token) => {
                *note = format!("Save selection? [y/Esc] {group} -> {member}");
                Some(Self { group, member, token })
            }
            Err(error) => { *note = error; None }
        }
    }

    pub(crate) fn finish(self, key: crossterm::event::KeyEvent, client: &LiveClient, note: &mut String) -> Option<Value> {
        if key.code != crossterm::event::KeyCode::Char('y') || !key.modifiers.is_empty() {
            *note = "Selection save cancelled".into();
            return None;
        }
        let result = block_on_cli(async {
            client.save_selection(&self.group, &self.member, &self.token).await?;
            let snap = client.snapshot().await?;
            if snap["groups"][&self.group]["now"].as_str() != Some(self.member.as_str()) {
                return Err("runtime selection not confirmed".to_owned());
            }
            Ok(snap)
        }).and_then(|r| r);
        match result {
            Ok(snap) => {
                *note = format!("Saved selection: {} -> {}", self.group, self.member);
                Some(snap)
            }
            Err(error) => { *note = error; None }
        }
    }
}

#[cfg(not(target_os = "ios"))]
pub(crate) enum ControllerPreview {
    Selection(GroupPreview),
    DnsCache,
}

#[cfg(not(target_os = "ios"))]
impl ControllerPreview {
    pub(crate) fn dns(client: &LiveClient, note: &mut String) -> Option<Self> {
        match dns_cache_report(client, false) {
            Ok(report) => {
                *note = format!("仅清空上游 DNS 缓存？保留现有连接及 Fake-IP 映射。IPv4 {}/{}，IPv6 {}/{}。",
                    report["ipv4"]["used"], report["ipv4"]["capacity"], report["ipv6"]["used"], report["ipv6"]["capacity"]);
                Some(Self::DnsCache)
            }
            Err(error) => { *note = error; None }
        }
    }

    pub(crate) fn labels(review: Option<&Self>) -> (&'static str, &'static str) {
        if matches!(review, Some(Self::DnsCache)) {
            (" // DNS CACHE │ 上游缓存", " [y] 清空   [Esc] 取消")
        } else {
            (" // REVIEW │ 确认保存", " [y] 保存   [Esc] 取消")
        }
    }

    pub(crate) fn finish(self, key: crossterm::event::KeyEvent, client: &LiveClient, note: &mut String) -> Option<Value> {
        if let Self::Selection(group) = self { return group.finish(key, client, note); }
        if key.code != crossterm::event::KeyCode::Char('y') || !key.modifiers.is_empty() {
            *note = "已取消清空 DNS 缓存".into();
            return None;
        }
        *note = match dns_cache_report(client, true) {
            Ok(report) => format!("已清空上游 DNS 缓存 │ Fake-IP IPv4 {} / IPv6 {}", report["ipv4"]["used"], report["ipv6"]["used"]),
            Err(error) => format!("DNS 清空未确认：{error}"),
        };
        None
    }
}

pub(crate) fn run_dns_cache(args: &ControllerArgs, clear: bool) -> Result<Option<Value>, String> {
    dns_cache_report(&LiveClient::from_args(args)?, clear).map(Some)
}

fn dns_cache_report(client: &LiveClient, clear: bool) -> Result<Value, String> {
    let (addr, secret) = settings_controller(client)
        .map_err(|_| "DNS cache requires --http-controller and --secret")?;
    let (method, path) = if clear { ("POST", "/v2/dns/cache/clear-upstreams") } else { ("GET", "/v2/dns/cache") };
    let (code, body) = block_on_cli(LiveClient::http_call(
        addr, Some(secret), method, path, None, DEFAULT_CTRL_TIMEOUT,
    ))?.map_err(|_| "DNS controller unavailable")?;
    match code {
        200 if body["upstreams_cleared"] == clear => {
            let mut report = json!({"upstreams_cleared":clear});
            for family in ["ipv4", "ipv6"] {
                let used = body[family]["used"].as_u64().ok_or("invalid DNS cache report")?;
                let capacity = body[family]["capacity"].as_u64().ok_or("invalid DNS cache report")?;
                if used > capacity { return Err("invalid DNS cache report".into()); }
                report[family] = json!({"used":used,"capacity":capacity});
            }
            Ok(report)
        }
        401 | 403 => Err("DNS controller authorization required".into()),
        409 => Err("no active DNS policy".into()),
        _ => Err("DNS cache request failed".into()),
    }
}

pub(crate) fn run_dns_query(args: &ControllerArgs, name: &str, kind: &str) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(args)?;
    let (addr, secret) = settings_controller(&client)?;
    let ty = if kind == "reverse" { "reverse" } else if kind.eq_ignore_ascii_case("a") { "A" } else { "AAAA" };
    let request = json!({"name":name, "type":ty});
    let (code, body) = block_on_cli(LiveClient::http_call(
        addr, Some(secret), "POST", "/v2/dns/query", Some(&request), DEFAULT_CTRL_TIMEOUT,
    ))?.map_err(|_| "DNS controller unavailable")?;
    match code {
        200 if ty == "reverse" && body["status"] == "ok" && body["source"] == "fake_ip_pool" =>
            Ok(Some(json!({"status":"ok", "source":"fake_ip_pool", "domain":body["domain"]}))),
        200 if body["type"] == ty && body["addresses"].is_array()
            && matches!(body["status"].as_str(), Some("ok" | "blocked" | "no_records")) =>
            Ok(Some(json!({"name":name, "type":ty, "status":body["status"], "source":body["source"],
                "addresses":body["addresses"], "ttl":body["ttl"], "elapsed_ms":body["elapsed_ms"], "fake_ip":body["fake_ip"]}))),
        401 | 403 => Err("DNS controller authorization required".into()),
        409 => Err("no active DNS policy".into()),
        504 => Err("DNS query timed out".into()),
        _ => Err("DNS query failed".into()),
    }
}

pub(crate) fn run_groups(args: GroupsArgs) -> Result<Option<Value>, String> {
    let selection_pair: Option<(String, String)> = match (&args.group, &args.select) {
        (None, None) => None,
        (Some(_), None) => {
            return Err("--group requires --select <MEMBER>".into());
        }
        (Some(g), Some(vals)) if vals.len() == 1 => Some((g.clone(), vals[0].clone())),
        (None, Some(vals)) if vals.len() == 2 => Some((vals[0].clone(), vals[1].clone())),
        _ => {
            return Err(
                "use either `--select <GROUP> <MEMBER>` or `--group <GROUP> --select <MEMBER>`"
                    .into(),
            );
        }
    };

    let client = LiveClient::from_args(&args.controller)?;
    block_on_cli(async {
        if args.settings {
            let revision = client.selection_revision().await?;
            if args.json { return Ok(Some(json!({"status":"ok", "revision":revision}))); }
            write_stdout(&format!("Selection revision: {revision}\n"))?;
            return Ok(None);
        }
        let mut revision = None;
        let selected_group = if let Some((ref grp, ref mem)) = selection_pair {
            if args.persist {
                let token = args.expect_revision.as_deref().filter(|r| valid_mode_revision(r)).ok_or("invalid selection revision")?;
                revision = Some(client.save_selection(grp, mem, token).await?);
            } else {
                client.select_group(grp, mem).await?;
            }
            Some(grp.clone())
        } else {
            None
        };

        let snap = client.snapshot().await?;
        let groups_obj = snap["groups"].clone();
        if let Some((group, member)) = &selection_pair {
            if groups_obj.get(group).and_then(|entry| entry["now"].as_str()) != Some(member.as_str()) {
                return Err("runtime selection not confirmed".into());
            }
        }
        let order: Vec<String> = snap["group_order"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_else(|| {
                groups_obj
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default()
            });

        if args.json {
            let selected_info = selected_group
                .as_deref()
                .and_then(|g| groups_obj.get(g).cloned());
            return Ok(Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "live_runtime",
                "status": "ok",
                "selected": selected_info,
                "saved_revision":revision,
                "group_order": order,
                "groups": groups_obj,
            })));
        }

        let mut buf = String::new();
        if let Some(token) = revision { buf.push_str(&format!("Saved revision: {token}\n")); }
        if let Some(ref gname) = selected_group {
            let now = groups_obj
                .get(gname)
                .and_then(|g| g["now"].as_str())
                .unwrap_or("-");
            buf.push_str(&format!("Selected: {gname} -> {now}\n\n"));
        }
        buf.push_str(&format!(
            "{:<22} {:<14} {:<22} {:<8} {}\n",
            "GROUP", "KIND", "SELECTED (NOW)", "MEMBERS", "PROXIES"
        ));
        let group_kind = terminal_formatter(cn_client::series::group_kind_label);
        for gname in &order {
            let Some(g) = groups_obj.get(gname) else {
                continue;
            };
            let kind = group_kind(g["kind"].as_str().unwrap_or("-"));
            let now = g["now"].as_str().unwrap_or("-");
            let all_vec: Vec<&str> = g["all"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            buf.push_str(&format!(
                "{:<22} {:<14} {:<22} {:<8} {}\n",
                gname,
                kind,
                now,
                all_vec.len(),
                all_vec.join(", ")
            ));
        }
        write_stdout(&buf)?;
        Ok(None)
    })?
}

const NODE_FIELDS: [(&str, TitleInk); 13] = [
    ("NODE", TitleInk::Nodes), ("PROTO", TitleInk::Policies), ("HEALTH", TitleInk::Nodes),
    ("HS_RTT", TitleInk::Nodes), ("PROBE_RTT", TitleInk::Nodes), ("EWMA_RTT", TitleInk::Nodes),
    ("OK/FAIL", TitleInk::Diagnostics), ("LAST_ERR", TitleInk::Diagnostics), ("AGE", TitleInk::Diagnostics),
    ("SUCCESS_EWMA", TitleInk::Trace), ("DISCONNECTS", TitleInk::Trace),
    ("EXIT_STATUS", TitleInk::Trace), ("EXIT_IP / ASN", TitleInk::Trace),
];

fn node_cells(s: &str) -> usize {
    #[cfg(not(target_os = "ios"))]
    { ratatui::text::Span::raw(s).width() }
    #[cfg(target_os = "ios")]
    { s.chars().count() }
}

struct NodeLayout {
    // Width of each cell including its trailing gutter. Zero means unpadded.
    widths: [usize; NODE_FIELDS.len()],
    columns: Option<usize>,
    detail_col: usize,
}

impl NodeLayout {
    fn new(names: usize, columns: Option<usize>) -> Self {
        let mut widths = [names.clamp(18, 48) + 1, 11, 9, 10, 11, 10, 10, 19, 10, 14, 13, 13, 0];
        if let Some(cols) = columns {
            // Reserve the final cell to avoid terminals that immediately wrap there.
            let tail = NODE_FIELDS.last().unwrap().0.len();
            if widths.iter().sum::<usize>() + tail >= cols {
                widths = [widths[0], 11, 9, 8, 10, 9, 9, 11, 8, 13, 12, 12, 0];
            }
        }
        Self { widths, columns, detail_col: widths.iter().sum() }
    }

    fn table(&self) -> bool {
        self.columns.is_none_or(|cols| self.detail_col + NODE_FIELDS.last().unwrap().0.len() < cols)
    }

    fn header(&self, buf: &mut String, theme: &CliTheme) {
        use std::fmt::Write;
        if !self.table() { return; }
        for ((label, role), width) in NODE_FIELDS.into_iter().zip(self.widths) {
            write!(buf, "{:<width$}", theme.label(role, label)).unwrap();
        }
        buf.push('\n');
    }

    fn row(&self, buf: &mut String, theme: &CliTheme, values: [&str; NODE_FIELDS.len()]) {
        use std::fmt::Write;
        let cells = values.map(node_cells);
        if let Some(cols) = self.columns {
            // A long name, error or IPv6/ASN must not shift the following columns.
            // Preserve every reading in labeled lines rather than clipping identifiers.
            if !self.table() || self.detail_col + cells[12] >= cols
                || self.widths.iter().zip(cells).any(|(&width, used)| width != 0 && used >= width) {
                let mut used = 0;
                for (i, ((label, role), value)) in NODE_FIELDS.into_iter().zip(values).enumerate() {
                    let size = label.len() + 1 + cells[i];
                    if used > 0 {
                        if i == 1 || used + 3 + size >= cols {
                            buf.push_str("\n  ");
                            used = 2;
                        } else {
                            buf.push_str(" │ ");
                            used += 3;
                        }
                    }
                    write!(buf, "{}=", theme.label(role, label)).unwrap();
                    used += label.len() + 1;
                    if used + cells[i] >= cols {
                        buf.push_str("\n  ");
                        used = 2;
                    }
                    buf.push_str(value);
                    used += cells[i];
                }
                buf.push('\n');
                return;
            }
        }
        for (i, (value, width)) in values.into_iter().zip(self.widths).enumerate() {
            buf.push_str(value);
            // Preserve the original two-space separator in redirected output.
            if self.columns.is_none() && i == 11 { buf.push_str("  "); }
            else if width > 0 { buf.extend(std::iter::repeat_n(' ', width.saturating_sub(cells[i]).max(1))); }
        }
        buf.push('\n');
    }
}

pub(crate) fn run_nodes(args: NodesArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    let mut snap = block_on_cli(client.snapshot())??;
    let sampled_ms = snap["sampled_unix_ms"].as_u64().unwrap_or(0);
    if args.filter != NodeFilter::All {
        if let Some(nodes) = snap["nodes"].as_object_mut() {
            nodes.retain(|name, node| args.filter.matches(name, node, sampled_ms));
        }
    }

    if args.json {
        return Ok(Some(json!({
            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "live_runtime",
            "status": "ok",
            "sampled_unix_ms": sampled_ms,
            "nodes": snap["nodes"],
        })));
    }

    let theme = CliTheme::detect();
    let protocol = terminal_formatter(cn_client::series::protocol_label);
    let metric = terminal_formatter(metric_label);
    let nodes = snap["nodes"].as_object();
    let names = nodes.into_iter().flat_map(|m| m.keys()).map(|s| node_cells(s)).max().unwrap_or(0);
    #[cfg(not(target_os = "ios"))]
    let columns = io::stdout().is_terminal().then(|| crossterm::terminal::size().ok())
        .flatten().map(|(width, _)| usize::from(width)).filter(|&cols| cols > 0);
    #[cfg(target_os = "ios")]
    let columns = None;
    let layout = NodeLayout::new(names, columns);
    let mut buf = String::new();
    if nodes.is_none_or(|m| m.is_empty()) && columns.is_some() {
        let empty = if args.filter == NodeFilter::All { "未配置节点" } else { "没有匹配的节点" };
        buf.push_str(&format!("{}  {empty}\n", theme.label(TitleInk::Nodes, "NODE")));
    } else { layout.header(&mut buf, &theme); }
    if let Some(nodes_map) = nodes {
        for (name, n) in nodes_map {
            let proto = protocol(n["protocol"].as_str().unwrap_or("-"));
            let ok = n["success_count"].as_u64();
            let fail = n["failure_count"].as_u64();
            let rtt = n["probe_rtt_ms"].as_u64().or_else(|| n["last_rtt_ms"].as_u64());
            let health = match n["healthy"].as_bool().and_then(|flag| {
                cn_client::observed_node_health(flag, rtt, ok.unwrap_or(0), fail.unwrap_or(0))
            }) {
                Some(true) => metric("up"),
                Some(false) => metric("down"),
                None => UNSAMPLED,
            };
            let hs = opt_ms(&n["handshake_rtt_ms"]);
            let probe = probe_reading(n["probe_rtt_ms"].as_u64(), n["last_error"].as_str(), "-");
            let ewma = opt_ms(&n["ewma_rtt_ms"]);
            let ok_fail = match (ok, fail) {
                (Some(ok), Some(fail)) if ok > 0 || fail > 0 => format!("{ok}/{fail}"),
                _ => UNSAMPLED.into(),
            };
            let success = success_rate(n["success_ewma_ppm"].as_u64().and_then(|v| v.try_into().ok()));
            let drops = optional_count(n["disconnect_count"].as_u64());
            let exit = node_exit(n, sampled_ms);
            let verification = exit.status;
            let last_err = n["last_error"].as_str().unwrap_or("-");
            let age = sample_age(sampled_ms, n["last_sample_unix_ms"].as_u64(), "-");
            let exit_desc = theme.node_exit_detail(name, &exit);

            layout.row(&mut buf, &theme, [name, proto, health, &hs, &probe, &ewma, &ok_fail,
                last_err, &age, &success, &drops, verification, &exit_desc]);
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn run_connections(args: ConnectionsArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    block_on_cli(async {
        if let Some(close_id) = args.close {
            client.close_connection(close_id).await?;
            if args.json {
                return Ok(Some(json!({
                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                    "origin": "live_runtime",
                    "status": "ok",
                    "ok": true,
                    "closed_id": close_id,
                })));
            }
            write_stdout(&format!("Closed connection #{close_id}\n"))?;
            return Ok(None);
        }

        if args.close_all {
            let count = client.close_all_connections().await?;
            if args.json {
                return Ok(Some(json!({
                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                    "origin": "live_runtime",
                    "status": "ok",
                    "ok": true,
                    "closed_all": true,
                    "closed_count": count,
                })));
            }
            match count {
                Some(n) => write_stdout(&format!("Closed {n} active connection(s)\n"))?,
                None => write_stdout("Closed all active connections\n")?,
            }
            return Ok(None);
        }

        let snap = client.snapshot().await?;
        let sampled_ms = snap["sampled_unix_ms"].as_u64().unwrap_or(0);
        let mut conns: Vec<Value> = snap["connections"].as_array().cloned().unwrap_or_default();
        let total_active = conns.len();

        if let Some(ref needle_raw) = args.filter {
            let needle = needle_raw.to_ascii_lowercase();
            conns.retain(|c| {
                let id_str = c["id"].as_u64().unwrap_or(0).to_string();
                let host = c["host"].as_str().unwrap_or("").to_ascii_lowercase();
                let dip = c["destination_ip"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let rule = c["rule"].as_str().unwrap_or("").to_ascii_lowercase();
                let net = c["network"].as_str().unwrap_or("").to_ascii_lowercase();
                let chains: String = c["chains"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ")
                            .to_ascii_lowercase()
                    })
                    .unwrap_or_default();
                id_str.contains(&needle)
                    || host.contains(&needle)
                    || dip.contains(&needle)
                    || rule.contains(&needle)
                    || net.contains(&needle)
                    || chains.contains(&needle)
                    || c["selected_node"].as_str().is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
            });
        }

        conns.sort_by(|a, b| {
            let a_id = a["id"].as_u64().unwrap_or(0);
            let b_id = b["id"].as_u64().unwrap_or(0);
            match args.sort {
                ConnectionSort::Rate => {
                    let a_rate = a["upload_bps"]
                        .as_u64()
                        .unwrap_or(0)
                        .saturating_add(a["download_bps"].as_u64().unwrap_or(0));
                    let b_rate = b["upload_bps"]
                        .as_u64()
                        .unwrap_or(0)
                        .saturating_add(b["download_bps"].as_u64().unwrap_or(0));
                    b_rate.cmp(&a_rate).then_with(|| a_id.cmp(&b_id))
                }
                ConnectionSort::Download => {
                    let a_dl = a["download"].as_u64().unwrap_or(0);
                    let b_dl = b["download"].as_u64().unwrap_or(0);
                    b_dl.cmp(&a_dl).then_with(|| a_id.cmp(&b_id))
                }
                ConnectionSort::Upload => {
                    let a_ul = a["upload"].as_u64().unwrap_or(0);
                    let b_ul = b["upload"].as_u64().unwrap_or(0);
                    b_ul.cmp(&a_ul).then_with(|| a_id.cmp(&b_id))
                }
                ConnectionSort::Age => {
                    let a_start = a["started_unix_ms"].as_u64().unwrap_or(u64::MAX);
                    let b_start = b["started_unix_ms"].as_u64().unwrap_or(u64::MAX);
                    a_start.cmp(&b_start).then_with(|| a_id.cmp(&b_id))
                }
            }
        });

        if args.json {
            return Ok(Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "live_runtime",
                "status": "ok",
                "sampled_unix_ms": sampled_ms,
                "total_active": total_active,
                "connections": conns,
            })));
        }

        let mut buf = String::new();
        buf.push_str(&format!(
            "{:<6} {:<5} {:<28} {:<18} {:<20} {:<12} {:<12} {:<10} {:<10} {}\n",
            "ID",
            "NET",
            "DESTINATION",
            "RULE",
            "CHAIN",
            "UP_RATE",
            "DOWN_RATE",
            "UP_BYTES",
            "DOWN_BYTES",
            "AGE"
        ));
        let protocol = terminal_formatter(cn_client::series::protocol_label);
        let interactive = io::stdout().is_terminal();
        let mut chain = String::new();
        for c in &conns {
            let id = c["id"].as_u64().unwrap_or(0);
            let net = protocol(c["network"].as_str().unwrap_or("tcp"));
            let host = c["host"].as_str().unwrap_or("");
            let dip = c["destination_ip"].as_str().unwrap_or("");
            let dport = c["destination_port"].as_u64().unwrap_or(0);
            let target_host = if !host.is_empty() { host } else { dip };
            let dest = format!("{target_host}:{dport}");
            let rule = c["rule"].as_str().unwrap_or("-");
            chain.clear();
            if let Some(hops) = c["chains"].as_array() {
                let mut names = hops.iter().filter_map(Value::as_str);
                let sep = if interactive { " › " } else { " <- " };
                while let Some(name) = if interactive { names.next_back() } else { names.next() } {
                    if !chain.is_empty() { chain.push_str(sep); }
                    chain.push_str(name);
                }
            }
            let up_rate = format_rate(c["upload_bps"].as_u64().unwrap_or(0));
            let down_rate = format_rate(c["download_bps"].as_u64().unwrap_or(0));
            let up_tot = format_bytes(c["upload"].as_u64().unwrap_or(0));
            let down_tot = format_bytes(c["download"].as_u64().unwrap_or(0));
            let started = c["started_unix_ms"].as_u64().unwrap_or(sampled_ms);
            let age = format_age_ms(sampled_ms.saturating_sub(started));

            buf.push_str(&format!(
                "{:<6} {:<5} {:<28} {:<18} {:<20} {:<12} {:<12} {:<10} {:<10} {}\n",
                id, net, dest, rule, chain, up_rate, down_rate, up_tot, down_tot, age
            ));
            buf.push_str(&format!(
                "       选中 {} │ 实际 {} │ 回退 {} │ 实测出口 {} {}\n",
                c["selected_node"].as_str().unwrap_or(UNSAMPLED),
                c["chains"][0].as_str().unwrap_or(UNSAMPLED),
                c["fallback_reason"].as_str().unwrap_or("—"),
                c["exit_observation"]["exit_ip"].as_str().unwrap_or(UNSAMPLED),
                c["exit_observation"]["country_code"].as_str().unwrap_or("出口未确认")
            ));
        }

        write_stdout(&buf)?;
        Ok(None)
    })?
}

fn request_matches(entry: &Value, args: &RequestsArgs, needle: Option<&str>) -> bool {
    if let Some(proto) = args.protocol.as_deref() {
        if !entry["protocol"]
            .as_str()
            .is_some_and(|p| p.eq_ignore_ascii_case(proto))
        {
            return false;
        }
    }
    let status = entry["status"].as_u64();
    if args.status.is_some_and(|code| status != Some(u64::from(code)))
        || (args.failed && status.is_some_and(|c| c < 400))
        || (args.http_error && !status.is_some_and(|c| c >= 400))
        || (args.unanswered && status.is_some())
    {
        return false;
    }
    if let Some(needle) = needle {
        let hit = ["url", "method", "protocol", "user_agent", "rule", "node"]
            .into_iter()
            .any(|k| {
                entry[k]
                    .as_str()
                    .is_some_and(|v| v.to_ascii_lowercase().contains(needle))
            })
            || entry["chains"].as_array().is_some_and(|chains| {
                chains.iter().any(|c| {
                    c.as_str()
                        .is_some_and(|v| v.to_ascii_lowercase().contains(needle))
                })
            });
        if !hit {
            return false;
        }
    }
    true
}

pub(crate) fn run_requests(args: RequestsArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    let snap = block_on_cli(client.snapshot())??;
    let supported = snap["capabilities"]["requests"].as_bool().unwrap_or(false);
    let all = snap["requests"].as_array().cloned().unwrap_or_default();
    let total = all.len();
    let needle = args
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    // Newest first, filtered and bounded by --limit.
    let filtered: Vec<Value> = all
        .into_iter()
        .rev()
        .filter(|entry| request_matches(entry, &args, needle.as_deref()))
        .collect();
    let matched = filtered.len();
    let requests: Vec<Value> = filtered.into_iter().take(args.limit).collect();

    if args.json {
        return Ok(Some(json!({
            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "live_runtime",
            "status": "ok",
            "supported": supported,
            "total": total,
            "matched": matched,
            "requests": requests,
        })));
    }

    let mut buf = String::new();
    buf.push_str("ClashNext Live Requests [OBSERVED / 已观测]\n");
    if !supported {
        buf.push_str(
            "  The runtime does not keep a request log (capabilities.requests = false).\n",
        );
    } else if requests.is_empty() {
        buf.push_str("  No requests recorded yet.\n");
    } else {
        buf.push_str(&format!(
            "  {:<8} {:<7} {:<5} {:<44} {:<18} {}\n",
            "SEQ", "METHOD", "CODE", "URL", "RULE", "POLICY"
        ));
        let protocol = terminal_formatter(cn_client::series::protocol_label);
        for r in &requests {
            let method = r["method"].as_str().unwrap_or_else(|| protocol(r["protocol"].as_str().unwrap_or("-")));
            let code = r["status"]
                .as_u64()
                .map_or_else(|| "-".to_string(), |c| c.to_string());
            let chain = r["chains"]
                .as_array()
                .map(|c| {
                    c.iter()
                        .rev()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" -> ")
                })
                .unwrap_or_default();
            buf.push_str(&format!(
                "  {:<8} {:<7} {:<5} {:<44} {:<18} {}\n",
                r["seq"].as_u64().unwrap_or(0),
                method,
                code,
                truncate_cell(r["url"].as_str().unwrap_or(""), 44),
                truncate_cell(r["rule"].as_str().unwrap_or(""), 18),
                chain,
            ));
            if r["status"].is_null() {
                let reason = match r["failure"].as_str() {
                    Some("upstream_reset") => Some("upstream connection reset"),
                    Some("upstream_timeout") => Some("upstream timed out"),
                    Some("upstream_io") => Some("upstream I/O error"),
                    _ => None,
                };
                if let Some(reason) = reason {
                    buf.push_str(&format!("           Failure: {reason}\n"));
                }
            }
            if let Some(ua) = r["user_agent"].as_str() {
                buf.push_str(&format!("           UA: {}\n", truncate_cell(ua, 96)));
            }
        }
    }
    write_stdout(&buf)?;
    Ok(None)
}

fn truncate_cell(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub(crate) fn run_traffic(args: TrafficArgs) -> Result<Option<Value>, String> {
    let client = LiveClient::from_args(&args.controller)?;
    let mut snap = block_on_cli(client.snapshot())??;
    let history_available = snap["capabilities"]["traffic_history"] == true;
    let sampled_ms = snap["sampled_unix_ms"].as_u64();
    let t = &mut snap["traffic"];
    let up_bps = t["up_bps"].as_u64().unwrap_or(0);
    let down_bps = t["down_bps"].as_u64().unwrap_or(0);
    let up_tot = t["bytes_uploaded"].as_u64().unwrap_or(0);
    let down_tot = t["bytes_downloaded"].as_u64().unwrap_or(0);
    let daily = t["daily"].take();
    let history = t["history"].as_array().map(Vec::as_slice).unwrap_or_default();

    if args.json {
        return Ok(Some(json!({
            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "live_runtime",
            "status": "ok",
            "up_bps": up_bps,
            "down_bps": down_bps,
            "bytes_uploaded": up_tot,
            "bytes_downloaded": down_tot,
            "history": history,
            "daily": daily,
        })));
    }

    let up_series: Vec<u64> = history
        .iter()
        .map(|s| s["up_bps"].as_u64().unwrap_or(0))
        .collect();
    let down_series: Vec<u64> = history
        .iter()
        .map(|s| s["down_bps"].as_u64().unwrap_or(0))
        .collect();

    let theme = CliTheme::detect();
    let mut buf = format!("{} [OBSERVED / 已观测]\n", theme.label(TitleInk::Requests, "ClashNext Live Traffic"));
    buf.push_str(&format!(
        "  {:<18} {} ({up_bps} B/s)\n",
        theme.label(TitleInk::UPLOAD, "Upload Rate:"),
        format_rate(up_bps)
    ));
    buf.push_str(&format!(
        "  {:<18} {} ({down_bps} B/s)\n",
        theme.label(TitleInk::DOWNLOAD, "Download Rate:"),
        format_rate(down_bps)
    ));
    buf.push_str(&format!(
        "  {:<18} {} ({up_tot} B)\n",
        theme.label(TitleInk::UPLOAD, "Total Uploaded:"),
        format_bytes(up_tot)
    ));
    buf.push_str(&format!(
        "  {:<18} {} ({down_tot} B)\n",
        theme.label(TitleInk::DOWNLOAD, "Total Downloaded:"),
        format_bytes(down_tot)
    ));
    buf.push_str(&format!(
        "  {:<18} {}\n",
        theme.label(TitleInk::UPLOAD, "60s Up Sparkline:"),
        sparkline(&up_series)
    ));
    buf.push_str(&format!(
        "  {:<18} {}\n",
        theme.label(TitleInk::DOWNLOAD, "60s Down Spark:"),
        sparkline(&down_series)
    ));

    let daily: Option<DailyTraffic> = serde_json::from_value(daily).map_err(|e| e.to_string())?;
    buf.push_str(&format!("\n{}\n", theme.daily_summary(daily.as_ref())));
    if let Some(d) = daily {
        let total = u128::from(d.uploaded) + u128::from(d.downloaded);
        let combined = theme.combined_traffic();
        let window = daily_window(&d, sampled_ms);
        buf.push_str(&format!("{} │ {combined} {}\n", window.label, format_total(total)));
        if !d.persisted {
            buf.push_str(&format!("  {UNSAVED_TRAFFIC}\n"));
        }
        if history_available {
            buf.push_str(&format!("  {} │ {combined}\n", theme.label(TitleInk::Requests, "今日每小时")));
            for week in [false, true] {
                for (index, row) in traffic_chart(&d, &window, week).into_iter().enumerate() {
                    if week && index == 0 {
                        buf.push_str(&format!("  {}\n", theme.label(TitleInk::Requests, &row)));
                    } else {
                        buf.push_str(&format!("  {row}\n"));
                    }
                }
            }
        }
        if total != 0 {
            for by in [Breakdown::Policy, Breakdown::Node, Breakdown::Exit] {
                buf.push_str(&format!("{} │ 分母 {total} B\n", theme.label(TitleInk::breakdown(by), by.title())));
                for (label, n, _country) in by.rows(&d) {
                    #[cfg(not(target_os = "ios"))]
                    if let Some(p) = &theme.palette {
                        use crossterm::style::Stylize;
                        let index = by.series(label, _country);
                        buf.push_str(&format!(" {}", "▪".with(p.data[index])));
                    }
                    buf.push_str(&format!("  {}  {}  {label}\n", share(n, total), format_total(n)));
                }
            }
        }
    }
    if !history.is_empty() {
        buf.push_str(&format!("\n{}\n", theme.label(TitleInk::Requests, "Recent Samples:")));
        buf.push_str(&format!(
            "  {:<14} {:<16} {}\n",
            "UNIX_SEC", theme.label(TitleInk::UPLOAD, "UP_RATE"), theme.label(TitleInk::DOWNLOAD, "DOWN_RATE")
        ));
        let start = history.len().saturating_sub(10);
        for s in &history[start..] {
            buf.push_str(&format!(
                "  {:<14} {:<16} {}\n",
                s["unix_sec"].as_u64().unwrap_or(0),
                format_rate(s["up_bps"].as_u64().unwrap_or(0)),
                format_rate(s["down_bps"].as_u64().unwrap_or(0)),
            ));
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn run_profile_diff(args: ProfileDiffArgs) -> Result<Option<Value>, String> {
    let old_bytes = profile_bytes(&args.old)?;
    let new_bytes = profile_bytes(&args.new)?;
    let doc = cn_client::diff_profiles(
        &args.old_format,
        &old_bytes,
        &args.new_format,
        &new_bytes,
        &args.target,
    );

    if args.json {
        return Ok(Some(doc));
    }
    if doc["status"] == "error" {
        let cat = doc["error"]["category"].as_str().unwrap_or("diff_failed");
        return Err(format!("profile diff failed: {cat}"));
    }

    let old_id = doc["old_profile_id"].as_str().unwrap_or("-");
    let new_id = doc["new_profile_id"].as_str().unwrap_or("-");
    let old_short = &old_id[..12.min(old_id.len())];
    let new_short = &new_id[..12.min(new_id.len())];

    let mut buf = String::new();
    buf.push_str("Profile Diff [ESTIMATED / 预计]\n");
    let range = &doc["source_range"];
    if let Some(start) = range["first_line"].as_u64() {
        buf.push_str(&format!("  {:<16} 第 {start} 行起，范围 {} 行 → {} 行\n", "原文对照:", range["old_span"], range["new_span"]));
    } else if range.is_object() {
        buf.push_str("  原文对照:       原文一致\n");
    }
    buf.push_str(&format!(
        "  {:<16} {old_short}... -> {new_short}...\n",
        "Profile SHA256:"
    ));
    buf.push_str(&format!(
        "  {:<16} {} -> {}{}\n",
        "Routing Mode:",
        mode_label(doc["old_mode"].as_str().unwrap_or("-")),
        mode_label(doc["new_mode"].as_str().unwrap_or("-")),
        if doc["mode_changed"] == true {
            " (CHANGED)"
        } else {
            ""
        }
    ));

    let nodes = &doc["nodes"];
    let n_add = nodes["added"].as_array().map(Vec::len).unwrap_or(0);
    let n_rem = nodes["removed"].as_array().map(Vec::len).unwrap_or(0);
    let n_chg = nodes["changed"].as_array().map(Vec::len).unwrap_or(0);
    let n_unc = nodes["unchanged_count"].as_u64().unwrap_or(0);
    buf.push_str(&format!(
        "  {:<16} +{n_add} added, -{n_rem} removed, ~{n_chg} changed, ={n_unc} unchanged\n",
        "Nodes:"
    ));

    let groups = &doc["groups"];
    let g_add = groups["added"].as_array().map(Vec::len).unwrap_or(0);
    let g_rem = groups["removed"].as_array().map(Vec::len).unwrap_or(0);
    let g_chg = groups["changed"].as_array().map(Vec::len).unwrap_or(0);
    let g_unc = groups["unchanged_count"].as_u64().unwrap_or(0);
    buf.push_str(&format!(
        "  {:<16} +{g_add} added, -{g_rem} removed, ~{g_chg} changed, ={g_unc} unchanged\n",
        "Groups:"
    ));

    let rules = &doc["rules"];
    let edited = ["added_lines", "removed_lines"].iter()
        .any(|key| rules[*key].as_array().is_some_and(|lines| !lines.is_empty()));
    buf.push_str(&format!(
        "  {:<16} {} -> {} (equal={}, order_changed={}, content_changed={edited})\n",
        "Rules:",
        rules["old_count"].as_u64().unwrap_or(0),
        rules["new_count"].as_u64().unwrap_or(0),
        rules["equal"].as_bool().unwrap_or(false),
        rules["order_changed"].as_bool().unwrap_or(false),
    ));

    if let Some(changes) = doc["target_changes"].as_array() {
        buf.push_str(&format!(
            "\nSample Target Changes ({} changed / {} evaluated):\n",
            changes.len(),
            doc["evaluated_targets"].as_u64().unwrap_or(0)
        ));
        if !changes.is_empty() {
            buf.push_str(&format!(
                "  {:<24} {:<28} {}\n",
                "TARGET", "OLD ROUTE", "NEW ROUTE"
            ));
            for ch in changes {
                let target = ch["target"].as_str().unwrap_or("-");
                let old_act = ch["old_final_action"].as_str().unwrap_or("none");
                let new_act = ch["new_final_action"].as_str().unwrap_or("none");
                let old_chain = ch["old_outbound_chain"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("->")
                    })
                    .unwrap_or_default();
                let new_chain = ch["new_outbound_chain"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("->")
                    })
                    .unwrap_or_default();
                let old_desc = if old_chain.is_empty() {
                    old_act.to_owned()
                } else {
                    format!("{old_act} ({old_chain})")
                };
                let new_desc = if new_chain.is_empty() {
                    new_act.to_owned()
                } else {
                    format!("{new_act} ({new_chain})")
                };
                buf.push_str(&format!("  {:<24} {:<28} {}\n", target, old_desc, new_desc));
            }
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

pub(crate) fn run_latency(args: LatencyArgs) -> Result<Option<Value>, String> {
    let timeout_ms = args.timeout_ms.clamp(50, 30_000);
    let doc = if let Some(ref profile_path) = args.profile {
        let ir = load_ir(args.format, &read_profile(profile_path)?, profile_path)?;
        let roots = load_root_store(args.tls_ca_cert.as_deref())?;
        let runtime =
            ProxyRuntime::from_profile_with_roots(&ir, roots).map_err(|e| e.to_string())?;
        let timeout_dur = Duration::from_millis(timeout_ms);
        let targets: Vec<String> = match &args.proxy {
            Some(name) => vec![name.clone()],
            None => {
                let non_builtin: Vec<String> = ir
                    .nodes
                    .iter()
                    .filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
                    .map(|n| n.name.clone())
                    .collect();
                if non_builtin.is_empty() {
                    ir.nodes.iter().map(|n| n.name.clone()).collect()
                } else {
                    non_builtin
                }
            }
        };
        let results = block_on_cli(async {
            let mut map = serde_json::Map::new();
            for name in targets {
                match runtime
                    .probe_target_detailed(&name, &args.url, args.exit_url.as_deref(), timeout_dur)
                    .await
                {
                    Ok(rep) => {
                        map.insert(
                            name.clone(),
                            json!({
                                "name": name,
                                "ok": true,
                                "delay_ms": rep.end_to_end_rtt_ms,
                                "handshake_rtt_ms": rep.handshake_rtt_ms,
                                "resolved_leaf": rep.resolved_leaf,
                                "exit": rep.exit_observation,
                            }),
                        );
                    }
                    Err(err) => {
                        map.insert(
                            name.clone(),
                            json!({
                                "name": name,
                                "ok": false,
                                "error": err.to_string(),
                            }),
                        );
                    }
                }
            }
            map
        })?;
        json!({ "results": results })
    } else {
        let client = LiveClient::from_args(&args.controller)?;
        block_on_cli(client.probe(
            args.proxy.as_deref(),
            &args.url,
            args.exit_url.as_deref(),
            timeout_ms,
        ))??
    };

    if !args.human {
        return Ok(Some(doc));
    }

    let mut buf = String::new();
    buf.push_str(&format!(
        "{:<20} {:<8} {:<10} {:<10} {}\n",
        "TARGET", "STATUS", "HS_RTT", "HTTP_RTT", "EXIT / DETAIL"
    ));
    if let Some(results) = doc["results"].as_object() {
        for (name, entry) in results {
            if entry["ok"] == true {
                let hs = opt_ms(&entry["handshake_rtt_ms"]);
                let e2e = opt_ms(&entry["delay_ms"]);
                let exit_detail = if let Some(obs) = entry["exit"].as_object() {
                    let ip = obs.get("exit_ip").and_then(Value::as_str).unwrap_or("-");
                    let cc = obs
                        .get("country_code")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let asn = obs.get("asn").and_then(Value::as_str).unwrap_or("");
                    format!("{ip} {cc} {asn}").trim().to_owned()
                } else {
                    entry["resolved_leaf"].as_str().unwrap_or("-").to_owned()
                };
                buf.push_str(&format!(
                    "{:<20} {:<8} {:<10} {:<10} {}\n",
                    name, "ok", hs, e2e, exit_detail
                ));
            } else {
                let err = entry["error"].as_str().unwrap_or("probe failed");
                buf.push_str(&format!(
                    "{:<20} {:<8} {:<10} {:<10} {}\n",
                    name, "error", "-", "-", err
                ));
            }
        }
    }

    write_stdout(&buf)?;
    Ok(None)
}

#[cfg(test)]
mod daily_window_tests {
    use super::*;
    use chrono::{Local, TimeZone};

    fn sample(day: u32, hour: u32, minute: u32) -> u64 {
        Local.with_ymd_and_hms(2026, 12, day, hour, minute, 17).single().unwrap().timestamp_millis() as u64
    }

    fn daily() -> DailyTraffic {
        DailyTraffic {
            persisted: false, date: "2026-12-23".into(), from_unix_ms: sample(23, 9, 58),
            uploaded: 0, downloaded: 0, hourly: [cn_client::TrafficAmount::default(); 24],
            observed_hours: None, days: vec![], routes: vec![],
        }
    }

    #[test]
    fn partial_hours_include_both_endpoints_and_keep_observed_zero() {
        let mut d = daily();
        let window = daily_window(&d, Some(sample(23, 11, 0)));
        assert_eq!(window.label, "2026-12-23 09:58:17–11:00:17");
        assert_eq!(traffic_chart(&d, &window, false)[0], "00 ---------···------------ 23");
        assert_eq!(traffic_chart(&d, &window, true)[0], "近 7 天 │ 未采样");
        d.hourly[10].downloaded = 1;
        d.downloaded = 1;
        let chart = traffic_chart(&d, &window, false);
        assert_eq!(chart[0], "00 ---------·█·------------ 23");
        assert!(chart.iter().any(|row| row == "峰值 10:00 │ 1 B"));
    }

    #[test]
    fn a_restarted_runtime_reports_its_gap_even_between_valid_endpoints() {
        let mut d = daily();
        d.observed_hours = Some((1 << 9) | (1 << 11));
        let w = daily_window(&d, Some(sample(23, 11, 0)));
        assert_eq!(traffic_chart(&d, &w, false)[0], "00 ---------·-·------------ 23");
        d.observed_hours = Some(0);
        d.hourly[9].uploaded = 7;
        let w = daily_window(&d, None);
        assert_eq!(traffic_chart(&d, &w, false)[0], "00 ---------█-------------- 23");
    }

    #[test]
    fn missing_reversed_or_cross_day_poll_does_not_hide_real_buckets_or_invent_zeros() {
        let mut d = daily();
        d.hourly[23].uploaded = 7;
        d.uploaded = 7;
        for poll in [None, Some(sample(23, 9, 57)), Some(sample(24, 0, 0)), Some(u64::MAX)] {
            let window = daily_window(&d, poll);
            assert_eq!(window.label, "2026-12-23 09:58:17–未采样");
            assert_eq!(traffic_chart(&d, &window, false)[0], "00 -----------------------█ 23");
        }
        d.from_unix_ms = sample(22, 23, 59);
        let window = daily_window(&d, Some(sample(23, 0, 1)));
        assert_eq!(window.label, "2026-12-23 未采样–00:01:17");
        assert_eq!(traffic_chart(&d, &window, false)[0], "00 -----------------------█ 23");
    }
}

#[cfg(test)]
mod node_exit_tests {
    use super::*;

    fn measured() -> Value {
        json!({"exit_observation": {
            "observed_unix_ms": 7, "exit_ip": "192.0.2.1", "country_code": " fr ", "asn": "AS123"
        }})
    }

    #[cfg(not(target_os = "ios"))]
    #[test]
    fn node_layout_keeps_wide_names_and_long_verified_exits_in_their_own_fields() {
        let theme = CliTheme { palette: None };
        let name = "s1-alpha-节点节点节点节点节点";
        let detail = "2001:db8:1:2:3:4:5:6 [JP] AS2516 KDDI";
        for cols in [48, 80, 120, 160, 200] {
            let layout = NodeLayout::new(node_cells(name), Some(cols));
            let mut output = String::new();
            layout.header(&mut output, &theme);
            layout.row(&mut output, &theme, [name, "SOCKS5", "DOWN", "0ms", "超时", "2ms", "4/1",
                "timed_out", "未采样", "100.0%", "0", "已核验", detail]);
            assert!(output.lines().all(|s| node_cells(s) < cols), "{output}");
            assert!(output.contains(name) && output.contains(detail));
            if cols < 200 {
                assert!(output.contains("PROBE_RTT=超时") && output.contains("EXIT_STATUS=已核验"));
            } else {
                let (header, row) = output.trim_end().split_once('\n').unwrap();
                assert_eq!(node_cells(row.split_once(detail).unwrap().0), header.find("EXIT_IP").unwrap());
            }
        }
    }

    #[test]
    fn node_filters_distinguish_timeout_from_failed_or_outdated_exits() {
        let mut node = measured();
        node["probe_rtt_ms"] = json!(0);
        assert!(!NodeFilter::Timeout.matches("日本 01", &node, 7));
        node["last_error"] = json!("timed_out");
        assert!(NodeFilter::Timeout.matches("日本 01", &node, 7));
        assert!(NodeFilter::Mismatch.matches("日本 01", &node, 7));
        assert!(!NodeFilter::Mismatch.matches("edge", &node, 7));
        assert!(!NodeFilter::Unverified.matches("edge", &node, 7));
        for at in [6, 86_400_007] {
            assert!(!NodeFilter::Mismatch.matches("日本 01", &node, at));
            assert!(NodeFilter::Unverified.matches("日本 01", &node, at));
        }
        node["last_error"] = Value::Null;
        node["exit_failed_unix_ms"] = json!(7);
        assert!(!NodeFilter::Timeout.matches("日本 01", &node, 7));
        assert!(NodeFilter::Unverified.matches("日本 01", &node, 7));
        assert!(!NodeFilter::Mismatch.matches("日本 01", &node, 7));
        assert!(!NodeFilter::Unverified.matches("DIRECT", &Value::Null, 7));
    }

    #[test]
    fn node_exit_uses_poll_time_and_orders_failure_against_valid_evidence() {
        let theme = CliTheme {
            #[cfg(not(target_os = "ios"))]
            palette: None,
        };
        let mut node = measured();
        for (sample, failed, status) in [
            (6, None, "未核验"), (6, Some(7), "未核验"), (6, Some(5), "核验失败"),
            (7, Some(6), "已核验"), (7, Some(8), "已核验"), (7, Some(7), "核验失败"),
            (8, Some(8), "核验失败"), (86_400_006, None, "已核验"),
            (86_400_007, None, "已过期"), (86_400_008, Some(6), "已过期"),
            (86_400_008, Some(7), "核验失败"),
        ] {
            node["exit_failed_unix_ms"] = json!(failed);
            let exit = node_exit(&node, sample);
            assert_eq!(exit.status, status, "sample={sample}, failed={failed:?}");
            let text = theme.node_exit_detail("日本 01", &exit);
            if status == "已核验" {
                assert_eq!(text, "192.0.2.1 [FR] AS123 │ ! 出口不符");
            } else {
                assert_eq!(text, "-");
                assert_eq!(exit.mismatch("日本 01"), None);
            }
        }
        node["exit_observation"]["exit_ip"] = json!("  ");
        node["exit_failed_unix_ms"] = json!(6);
        assert_eq!(node_exit(&node, 8).status, "核验失败");
    }

    #[test]
    fn explicit_controller_state_does_not_revive_old_or_undated_observations() {
        for (node, status) in [
            (json!({"exit_status":"verified"}), "已核验"),
            (json!({"exit_observation":{"expires_unix_ms":7}}), "已过期"),
            (json!({"exit_error":"timeout"}), "核验失败"),
            (json!({"last_error":"timeout"}), "未核验"),
            (json!({"exit_failed_unix_ms":7}), "核验失败"),
            (json!({"exit_failed_unix_ms":9}), "未核验"),
            (json!({"exit_observation":{"exit_ip":"192.0.2.1"}}), UNSAMPLED),
            (json!({"exit_observation":{"exit_ip":"192.0.2.1", "expires_unix_ms":9}}), "已核验"),
        ] {
            let exit = node_exit(&node, 8);
            assert_eq!(exit.status, status);
            assert!(exit.current.is_none());
        }
        let mut node = measured();
        node["exit_observation"]["status"] = json!("failed");
        assert_eq!(node_exit(&node, 8).status, "核验失败");
        node["exit_status"] = json!("verified");
        node["exit_observation"]["expires_unix_ms"] = json!(86_400_008);
        assert_eq!(node_exit(&node, 6).status, "未核验");
        assert_eq!(node_exit(&node, 86_400_007).status, "已过期");
        node["exit_observation"]["expires_unix_ms"] = json!(8);
        assert_eq!(node_exit(&node, 7).country(), Some("FR"));
        assert_eq!(node_exit(&node, 8).status, "已过期");
    }

    #[test]
    fn region_comparison_requires_one_hint_and_a_measured_country() {
        for (name, cc) in [
            ("香港", "HK"), ("台湾", "TW"), ("日本", "JP"), ("韩国", "KR"), ("新加坡", "SG"),
            ("美国", "US"), ("英国", "GB"), ("德国", "DE"), ("中国大陆", "CN"),
            ("hk01 Hong Kong", "HK"), ("狮城", "SG"), ("東京 jp", "JP"), ("UK", "GB"),
        ] {
            assert_eq!(region_hint(name), Some(cc));
        }
        let mut node = measured();
        let exit = node_exit(&node, 7);
        assert_eq!(exit.mismatch("法国 01"), Some(false));
        assert_eq!(exit.mismatch("中国大陆 01"), Some(true));
        for name in ["US → SG", "日本经香港", "RUSSIA", "自动"] {
            assert_eq!(exit.mismatch(name), None);
        }
        for code in ["", "xx", " Zz ", "é", "1A", "USA"] {
            node["exit_observation"]["country_code"] = json!(code);
            let exit = node_exit(&node, 8);
            assert_eq!(exit.status, "已核验");
            assert_eq!(exit.country(), None);
            assert_eq!(exit.mismatch("日本 01"), None);
            assert_eq!(exit.current.unwrap().to_string(), "192.0.2.1 AS123");
        }
    }
}

#[cfg(test)]
mod mode_settings_tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: ModeArgs,
    }

    #[test]
    fn mode_flags_require_complete_and_exclusive_operations() {
        let http = ["mode", "--http-controller", "127.0.0.1:1", "--secret", "test"];
        let parse = |tail: &[&str]| Cli::try_parse_from(http.iter().chain(tail).copied());
        let token = "a".repeat(64);
        assert!(parse(&["--settings"]).is_ok());
        assert!(parse(&["rule", "--persist", "--expect-revision", &token]).is_ok());
        assert!(parse(&["rule", "--settings"]).is_err());
        assert!(parse(&["rule", "--persist"]).is_err());
        assert!(parse(&["rule", "--expect-revision", &token]).is_err());
        assert!(parse(&["--persist", "--expect-revision", &token]).is_err());
        assert!(Cli::try_parse_from(["mode", "--control", "127.0.0.1:1", "direct"]).is_ok());
        assert!(Cli::try_parse_from(["mode", "--http-controller", "127.0.0.1:1", "--settings"]).is_err());
    }

    #[test]
    fn settings_require_authenticated_http_and_lowercase_revision() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        assert!(settings_controller(&LiveClient::ControlSocket(addr)).is_err());
        for secret in [None, Some(""), Some(" "), Some("test\r\nheader")] {
            let client = LiveClient::HttpController { addr, secret: secret.map(str::to_owned) };
            assert!(settings_controller(&client).is_err());
        }
        assert!(valid_mode_revision(&"0abcdef9".repeat(8)));
        for invalid in ["0".repeat(63), "a".repeat(65), "A".repeat(64), "g".repeat(64)] {
            assert!(!valid_mode_revision(&invalid));
        }
    }

    #[test]
    fn configured_mode_only_accepts_known_fields() {
        let token = "0".repeat(64);
        let mut body = json!({"status":"ok", "revision":token, "applied":false,
            "settings":{"mode":{"source":"inherited", "value":"global"}}, "message":"private"});
        assert_eq!(checked_mode_settings(200, &body).unwrap(), (token.as_str(), "inherited", "global"));
        assert!(checked_mode_settings(201, &body).is_err());
        for path in ["/settings/mode/source", "/settings/mode/value", "/revision", "/status", "/applied"] {
            let mut invalid = body.clone();
            *invalid.pointer_mut(path).unwrap() = json!("private");
            assert!(!checked_mode_settings(200, &invalid).unwrap_err().contains("private"));
        }
        body["settings"]["mode"]["source"] = json!("local");
        assert!(checked_mode_settings(200, &body).is_ok());
    }

    #[test]
    fn only_matching_saved_and_applied_200_confirms_persistence() {
        let token = "f".repeat(64);
        let body = json!({"status":"saved", "revision":token, "applied":true,
            "mode":"direct", "message":"private"});
        assert_eq!(checked_mode_save(200, &body, "direct").unwrap(), token.as_str());
        assert!(checked_mode_save(200, &body, "rule").is_err());
        for code in [201, 204, 409, 500] {
            assert!(!checked_mode_save(code, &body, "direct").unwrap_err().contains("private"));
        }
        for key in ["status", "revision", "applied", "mode"] {
            let mut invalid = body.clone();
            invalid[key] = json!("private");
            assert!(!checked_mode_save(200, &invalid, "direct").unwrap_err().contains("private"));
        }
    }
}
