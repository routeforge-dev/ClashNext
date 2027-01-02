//! Active HTTP/HTTPS outbound latency & exit-IP prober (`UrlTest` / `Fallback` / `SmartEwma` / `/delay` / `/v2/probe`).

use crate::{
    outbound::{TargetAddr, TargetHost},
    protocols::BoxStream,
    runtime::{CompiledPolicy, ProxyRuntime},
    telemetry::{now_unix_ms, redact_event_text, ExitObservation, FailureKind, RuntimeEventKind},
};
use cn_dns::resolver::tls_connector_from_roots;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinHandle,
    time::timeout,
};
use url::Url;

const MAX_EXIT_HEADER_BYTES: usize = 8 * 1024;
const MAX_EXIT_BODY_BYTES: usize = 8 * 1024;

tokio::task_local! {
    // Probe and user dials use the same recursive outbound machinery. Scope
    // only this future, never the executor thread or concurrent user dials.
    pub(crate) static ACTIVE_PROBE: ();
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProbeError {
    #[error("unknown proxy or group `{0}`")]
    UnknownTarget(String),
    #[error("invalid probe URL: {0}")]
    InvalidUrl(&'static str),
    #[error("probe rejected by policy")]
    Rejected,
    #[error("probe timed out")]
    TimedOut,
    #[error("outbound connection failed")]
    ConnectFailed,
    #[error("probe TLS handshake failed")]
    TlsFailed,
    #[error("probe HTTP response invalid or error status")]
    BadHttpResponse,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailedProbeReport {
    pub target: String,
    pub resolved_leaf: Option<String>,
    pub handshake_rtt_ms: u64,
    pub end_to_end_rtt_ms: u64,
    pub exit_observation: Option<ExitObservation>,
}

#[derive(Clone, Debug)]
struct ParsedHttpTarget {
    is_https: bool,
    host_raw: String,
    parsed_ip: Option<IpAddr>,
    port: u16,
    host_header: String,
    path_and_query: String,
}

impl ParsedHttpTarget {
    fn parse(url_str: &str) -> Result<Self, ProbeError> {
        let parsed = Url::parse(url_str).map_err(|_| ProbeError::InvalidUrl("malformed URL"))?;
        let is_https = match parsed.scheme() {
            "http" => false,
            "https" => true,
            _ => {
                return Err(ProbeError::InvalidUrl(
                    "only http:// and https:// are supported",
                ))
            }
        };
        let host_raw = parsed
            .host_str()
            .ok_or(ProbeError::InvalidUrl("missing URL host"))?
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .ok_or(ProbeError::InvalidUrl("missing URL port"))?;

        let unbracketed = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw.as_str());
        let parsed_ip = unbracketed.parse::<IpAddr>().ok();

        let default_port = if is_https { 443 } else { 80 };
        let host_header = if port == default_port {
            host_raw.clone()
        } else {
            format!("{host_raw}:{port}")
        };
        let mut path_and_query = parsed.path().to_owned();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        Ok(Self {
            is_https,
            host_raw,
            parsed_ip,
            port,
            host_header,
            path_and_query,
        })
    }

    fn target_addr(&self) -> TargetAddr<'_> {
        match self.parsed_ip {
            Some(ip) => TargetAddr {
                host: TargetHost::Ip(ip),
                port: self.port,
            },
            None => TargetAddr {
                host: TargetHost::Domain(self.host_raw.as_str()),
                port: self.port,
            },
        }
    }
}

fn sanitize_country_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if (2..=8).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        Some(trimmed.to_ascii_uppercase())
    } else {
        None
    }
}

fn sanitize_asn(raw: &str) -> Option<String> {
    let redacted = redact_event_text(raw.trim());
    let trimmed = redacted.trim();
    if trimmed.is_empty() || trimmed.contains("[redacted") {
        return None;
    }
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= 64 {
            break;
        }
        if !ch.is_control() {
            out.push(ch);
        }
    }
    let final_str = out.trim().to_owned();
    (!final_str.is_empty()).then_some(final_str)
}

fn decode_chunked_bounded(raw: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        let rest = &raw[pos..];
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_token = std::str::from_utf8(&rest[..line_end])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let chunk_len = usize::from_str_radix(size_token, 16).ok()?;
        pos += line_end + 2;
        if chunk_len == 0 {
            let trailers = &raw[pos..];
            return (trailers == b"\r\n" || trailers.ends_with(b"\r\n\r\n")).then_some(out);
        }
        if chunk_len > limit - out.len() {
            return None;
        }
        let chunk = raw.get(pos..pos + chunk_len)?;
        pos += chunk_len;
        if raw.get(pos..pos + 2) != Some(b"\r\n") {
            return None;
        }
        out.extend_from_slice(chunk);
        pos += 2;
    }
    None
}

pub(crate) fn parse_exit_observation(
    body: &[u8],
    observed_unix_ms: u64,
) -> Option<ExitObservation> {
    let capped = &body[..body.len().min(MAX_EXIT_BODY_BYTES)];
    let text = std::str::from_utf8(capped).ok()?.trim();
    if text.is_empty() {
        return None;
    }

    // 1. JSON response (`{"ip": "...", "country"|"country_code": "...", "asn"|"as_org": "..."}`).
    if text.starts_with('{') {
        let val: Value = serde_json::from_str(text).ok()?;
        let ip_raw = val
            .get("ip")
            .or_else(|| val.get("query"))
            .or_else(|| val.get("origin"))
            .and_then(Value::as_str)?;
        let parsed_ip: IpAddr = ip_raw.trim().parse().ok()?;
        let country_code = val
            .get("country_code")
            .or_else(|| val.get("country"))
            .or_else(|| val.get("countryCode"))
            .and_then(Value::as_str)
            .and_then(sanitize_country_code);
        let asn = match val
            .get("asn")
            .or_else(|| val.get("as_org"))
            .or_else(|| val.get("as"))
            .or_else(|| val.get("org"))
        {
            Some(Value::String(s)) => sanitize_asn(s),
            Some(Value::Number(n)) => sanitize_asn(&format!("AS{n}")),
            _ => None,
        };
        return Some(ExitObservation {
            exit_ip: parsed_ip.to_string(),
            country_code,
            asn,
            observed_unix_ms,
        });
    }

    // 2. Key=value trace format (e.g., `ip=203.0.113.5\nloc=US`).
    if text.lines().any(|l| l.starts_with("ip=")) {
        let mut found_ip: Option<IpAddr> = None;
        let mut found_cc: Option<String> = None;
        for line in text.lines() {
            if let Some(ip_str) = line.strip_prefix("ip=") {
                found_ip = ip_str.trim().parse::<IpAddr>().ok();
            } else if let Some(loc_str) = line.strip_prefix("loc=") {
                found_cc = sanitize_country_code(loc_str);
            }
        }
        let exit_ip = found_ip?;
        return Some(ExitObservation {
            exit_ip: exit_ip.to_string(),
            country_code: found_cc,
            asn: None,
            observed_unix_ms,
        });
    }

    // 3. Plain-text single IP line (`203.0.113.5` or `2001:db8::1`).
    let first_line = text.lines().find(|l| !l.trim().is_empty())?.trim();
    let parsed_ip: IpAddr = first_line.parse().ok()?;
    Some(ExitObservation {
        exit_ip: parsed_ip.to_string(),
        country_code: None,
        asn: None,
        observed_unix_ms,
    })
}

/// Dropping a grant aborts any in-flight dial as well as the interval. Neither
/// the timer nor the queued targets own the runtime while the task sleeps.
pub(crate) struct SessionProbes {
    task: JoinHandle<()>,
    _grant: Arc<()>,
}

impl SessionProbes {
    pub(crate) fn start(runtime: &Arc<ProxyRuntime>, executor: &tokio::runtime::Handle) -> Option<Self> {
        let targets = runtime.policy_arc().outbounds.auto_probe_targets();
        if targets.is_empty() || targets.values().any(|url| ParsedHttpTarget::parse(url).is_err()) {
            return None;
        }
        let stop = runtime.traffic_guard();
        let runtime = Arc::downgrade(runtime);
        let grant = Arc::new(());
        let current = Arc::downgrade(&grant);
        let task = executor.spawn(async move {
            loop {
                for (name, url) in &targets {
                    let Some(rt) = runtime.upgrade() else { return; };
                    // Load policy first: revocation precedes publishing a replacement.
                    let policy = rt.policy_arc();
                    if current.strong_count() == 0 { return; }
                    let _ = rt.probe_with_policy(policy, name, url, None, Duration::from_secs(5), stop.clone()).await;
                }
                tokio::time::sleep(Duration::from_secs(300)).await;
            }
        });
        Some(Self { task, _grant: grant })
    }

    pub(crate) fn active(&self) -> bool {
        !self.task.is_finished()
    }
}

impl Drop for SessionProbes {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ProxyRuntime {
    /// Measures end-to-end HTTP/HTTPS latency (`ms >= 1`) through `target_name`
    /// (node or policy group) to `url_str`, updating telemetry RTT/EWMA and health.
    pub async fn probe_delay(
        &self,
        target_name: &str,
        url_str: &str,
        timeout_dur: Duration,
    ) -> Result<u64, ProbeError> {
        let report = self
            .probe_target_detailed(target_name, url_str, None, timeout_dur)
            .await?;
        Ok(report.end_to_end_rtt_ms)
    }

    /// Measures separate transport/TLS `handshake_rtt_ms` and HTTP `end_to_end_rtt_ms`,
    /// plus optional bounded exit-IP / country / ASN observation (`exit_check_url`).
    pub async fn probe_target_detailed(
        &self,
        target_name: &str,
        url_str: &str,
        exit_check_url: Option<&str>,
        timeout_dur: Duration,
    ) -> Result<DetailedProbeReport, ProbeError> {
        let stop = self.traffic_guard();
        self.probe_with_policy(self.policy_arc(), target_name, url_str, exit_check_url, timeout_dur, stop).await
    }

    pub(crate) async fn probe_with_policy(
        &self,
        policy: Arc<CompiledPolicy>,
        target_name: &str,
        url_str: &str,
        exit_check_url: Option<&str>,
        timeout_dur: Duration,
        stop: tokio::sync::watch::Receiver<()>,
    ) -> Result<DetailedProbeReport, ProbeError> {
        if timeout_dur.is_zero() {
            return Err(ProbeError::InvalidUrl("timeout must be positive"));
        }
        let primary = ParsedHttpTarget::parse(url_str)?;
        let exit_target = match exit_check_url {
            Some(raw) => Some(ParsedHttpTarget::parse(raw)?),
            None => None,
        };

        if !policy.outbounds.has_target(target_name) {
            return Err(ProbeError::UnknownTarget(target_name.to_owned()));
        }

        let probe_fut = Box::pin(async {
            let started = Instant::now();
            let (stream, leaf_name, _leases) = self
                .dial_named_target(&policy, target_name, primary.target_addr())
                .await?;

            let mut app_stream: BoxStream = if primary.is_https {
                let connector = tls_connector_from_roots(self.tls_roots_clone())
                    .map_err(|_| ProbeError::TlsFailed)?;
                let sni = match primary.parsed_ip {
                    Some(ip) => ServerName::IpAddress(ip.into()),
                    None => ServerName::try_from(primary.host_raw.clone())
                        .map_err(|_| ProbeError::InvalidUrl("invalid TLS SNI host"))?,
                };
                match connector.connect(sni, stream).await {
                    Ok(tls) => Box::new(tls),
                    Err(_) => {
                        if let Some(leaf) = &leaf_name {
                            self.telemetry()
                                .record_node_failure(leaf, FailureKind::ProtocolError);
                        }
                        return Err(ProbeError::TlsFailed);
                    }
                }
            } else {
                stream
            };

            let hs_elapsed = started.elapsed();
            let handshake_rtt_ms = u64::try_from(hs_elapsed.as_millis())
                .unwrap_or(u64::MAX)
                .max(1);
            if let Some(leaf) = &leaf_name {
                self.telemetry().record_handshake_rtt(leaf, hs_elapsed);
            }

            let req = format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ClashNext-Probe/0.1\r\nConnection: close\r\n\r\n",
                    primary.path_and_query, primary.host_header
                );
            if app_stream.write_all(req.as_bytes()).await.is_err()
                || app_stream.flush().await.is_err()
            {
                if let Some(leaf) = &leaf_name {
                    self.telemetry()
                        .record_node_failure(leaf, FailureKind::GeneralFailure);
                }
                return Err(ProbeError::BadHttpResponse);
            }

            let mut head_buf = [0u8; 256];
            let mut filled = 0usize;
            while filled < head_buf.len() {
                match app_stream.read(&mut head_buf[filled..]).await {
                    Ok(0) => break,
                    Ok(n) => {
                        filled += n;
                        if head_buf[..filled].windows(2).any(|w| w == b"\r\n") {
                            break;
                        }
                    }
                    Err(_) => {
                        if let Some(leaf) = &leaf_name {
                            self.telemetry()
                                .record_node_failure(leaf, FailureKind::GeneralFailure);
                        }
                        return Err(ProbeError::BadHttpResponse);
                    }
                }
            }
            let _ = app_stream.shutdown().await;

            let line_end = head_buf[..filled]
                .windows(2)
                .position(|w| w == b"\r\n")
                .unwrap_or(filled);
            let status_line = std::str::from_utf8(&head_buf[..line_end])
                .map_err(|_| ProbeError::BadHttpResponse)?;
            let mut parts = status_line.split_whitespace();
            let http_ver = parts.next().unwrap_or("");
            let code: u16 = parts
                .next()
                .and_then(|c| c.parse().ok())
                .ok_or(ProbeError::BadHttpResponse)?;
            if !http_ver.starts_with("HTTP/1.") || !(100..400).contains(&code) {
                if let Some(leaf) = &leaf_name {
                    self.telemetry()
                        .record_node_failure(leaf, FailureKind::GeneralFailure);
                }
                return Err(ProbeError::BadHttpResponse);
            }

            let rtt = started.elapsed();
            if let Some(leaf) = &leaf_name {
                self.telemetry().record_probe_rtt(leaf, rtt);
            }
            let end_to_end_rtt_ms = u64::try_from(rtt.as_millis())
                .unwrap_or(u64::MAX)
                .max(1)
                .max(handshake_rtt_ms);

            let event_subject = leaf_name.as_deref().unwrap_or(target_name);
            self.telemetry().record_event(
                RuntimeEventKind::ProbeCompleted,
                event_subject,
                &format!("handshake={handshake_rtt_ms}ms probe={end_to_end_rtt_ms}ms"),
            );

            Ok(DetailedProbeReport {
                target: target_name.to_owned(),
                resolved_leaf: leaf_name,
                handshake_rtt_ms,
                end_to_end_rtt_ms,
                exit_observation: None,
            })
        });

        // The exit lookup belongs to the same operation, even after the RTT is known.
        self.run_guarded(stop, ACTIVE_PROBE.scope((), async {
            let started = tokio::time::Instant::now();
            let mut report = match timeout(timeout_dur, probe_fut).await {
                Ok(result) => result?,
                Err(_) => {
                    if let Some(leaf) = self.primary_candidate_leaf(&policy, target_name) {
                        self.telemetry().record_node_failure(&leaf, FailureKind::TimedOut);
                    }
                    return Err(ProbeError::TimedOut);
                }
            };
            let Some(exit_cfg) = exit_target else { return Ok(report) };
            // Keep one total budget, but do not turn a slow exit service into
            // a failed latency sample, or blame a newly selected group member.
            let remaining = timeout_dur.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(ProbeError::TimedOut);
            }
            let dial_target = report.resolved_leaf.as_deref().unwrap_or(target_name);
            let check = Box::pin(self.fetch_exit_observation(&policy, dial_target, &exit_cfg));
            let result = timeout(remaining, check).await;
            if let Some(leaf) = &report.resolved_leaf {
                if Arc::ptr_eq(&policy, &self.policy_arc()) {
                    match &result {
                        Ok(Some(found)) => self.telemetry().record_exit_observation(leaf, found.clone()),
                        Ok(None) | Err(_) => self.telemetry().record_exit_failure(leaf),
                    }
                }
            }
            report.exit_observation = result.map_err(|_| ProbeError::TimedOut)?;
            Ok(report)
        })).await.ok_or(ProbeError::Rejected)?
    }

    async fn fetch_exit_observation(
        &self,
        policy: &crate::runtime::CompiledPolicy,
        dial_target: &str,
        exit_cfg: &ParsedHttpTarget,
    ) -> Option<ExitObservation> {
        let (stream, _, _leases) = self
            .dial_named_target(policy, dial_target, exit_cfg.target_addr())
            .await
            .ok()?;

        let mut app_stream: BoxStream = if exit_cfg.is_https {
            let connector = tls_connector_from_roots(self.tls_roots_clone()).ok()?;
            let sni = match exit_cfg.parsed_ip {
                Some(ip) => ServerName::IpAddress(ip.into()),
                None => ServerName::try_from(exit_cfg.host_raw.clone()).ok()?,
            };
            Box::new(connector.connect(sni, stream).await.ok()?)
        } else {
            stream
        };

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ClashNext-Probe/0.1\r\nAccept: application/json, text/plain;q=0.9\r\nConnection: close\r\n\r\n",
            exit_cfg.path_and_query, exit_cfg.host_header
        );
        app_stream.write_all(req.as_bytes()).await.ok()?;
        app_stream.flush().await.ok()?;

        let max_total = MAX_EXIT_HEADER_BYTES + MAX_EXIT_BODY_BYTES;
        let mut raw = Vec::with_capacity(512);
        let mut chunk = [0u8; 1024];
        let clean_eof = loop {
            match app_stream.read(&mut chunk).await {
                Ok(0) => break true,
                Ok(n) if raw.len() + n <= max_total => raw.extend_from_slice(&chunk[..n]),
                Ok(_) => return None,
                Err(_) => break false,
            }
        };
        let _ = app_stream.shutdown().await;

        let hdr_sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        if hdr_sep > MAX_EXIT_HEADER_BYTES {
            return None;
        }
        let header_str = std::str::from_utf8(&raw[..hdr_sep]).ok()?;
        let mut lines = header_str.split("\r\n");
        let status_line = lines.next()?;
        let mut parts = status_line.split_whitespace();
        let ver = parts.next()?;
        let code: u16 = parts.next()?.parse().ok()?;
        if !ver.starts_with("HTTP/1.") || !(200..300).contains(&code) {
            return None;
        }

        let mut is_chunked = false;
        let mut content_length = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                    if !v.trim().eq_ignore_ascii_case("chunked") {
                        return None;
                    }
                    is_chunked = true;
                } else if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = Some(v.trim().parse::<usize>().ok()?);
                }
            }
        }

        // A truncated IP may itself parse as a different, valid address. Only
        // accept a complete framed body or a clean close-delimited response.
        let body = &raw[hdr_sep + 4..];
        if is_chunked {
            let decoded = decode_chunked_bounded(body, MAX_EXIT_BODY_BYTES)?;
            return parse_exit_observation(&decoded, now_unix_ms());
        }
        if body.len() > MAX_EXIT_BODY_BYTES || !content_length.map_or(clean_eof, |n| n == body.len()) {
            return None;
        }
        parse_exit_observation(body, now_unix_ms())
    }

    /// Probes a single named target or all non-built-in proxy nodes and returns
    /// the Contract v2 probe envelope (`results` map compatible with `cn latency`).
    pub async fn probe_targets_v2(
        &self,
        target: Option<&str>,
        url_str: &str,
        exit_check_url: Option<&str>,
        timeout_dur: Duration,
    ) -> Value {
        let stop = self.traffic_guard();
        let targets: Vec<String> = match target {
            Some(t) => vec![t.to_owned()],
            None => {
                let mut names: Vec<String> = self
                    .policy_arc()
                    .outbounds
                    .proxy_node_names()
                    .map(str::to_owned)
                    .collect();
                names.sort();
                names
            }
        };

        let mut results = serde_json::Map::new();
        for name in targets {
            // A reset permits new requests, not queued targets of the interrupted batch.
            let result = if stop.has_changed().unwrap_or(true) {
                Err(ProbeError::Rejected)
            } else {
                self.probe_with_policy(self.policy_arc(), &name, url_str, exit_check_url, timeout_dur, stop.clone()).await
            };
            match result {
                Ok(report) => {
                    results.insert(
                        name.clone(),
                        json!({
                            "name": name,
                            "ok": true,
                            "delay_ms": report.end_to_end_rtt_ms,
                            "handshake_rtt_ms": report.handshake_rtt_ms,
                            "resolved_leaf": report.resolved_leaf,
                            "exit": report.exit_observation,
                        }),
                    );
                }
                Err(err) => {
                    results.insert(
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

        json!({
            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "live_runtime",
            "status": "ok",
            "ok": true,
            "results": results,
        })
    }

    async fn probe_health_round(&self, override_url: Option<&str>) {
        let stop = self.traffic_guard();
        let policy = self.policy_arc();
        for (name, group_url) in policy.outbounds.auto_probe_targets() {
            // A replacement can reuse the name with a different server. Both the
            // URL and the dial must refer to the policy that created this queue.
            let current = self.policy_arc();
            if stop.has_changed().unwrap_or(true) || !Arc::ptr_eq(&policy, &current) {
                break;
            }
            let _ = self
                .probe_with_policy(
                    current,
                    &name,
                    override_url.unwrap_or(&group_url),
                    None,
                    Duration::from_secs(5),
                    stop.clone(),
                )
                .await;
        }
    }

    /// Spawns a periodic background task probing all leaf proxy nodes referenced by
    /// automated health groups (`Fallback`, `UrlTest`, `LoadBalance`, `SmartEwma`).
    pub fn spawn_health_prober(
        self: &Arc<Self>,
        interval: Duration,
        override_url: Option<String>,
    ) -> JoinHandle<()> {
        let rt = Arc::clone(self);
        let period = interval.max(Duration::from_millis(200));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            loop {
                ticker.tick().await;
                rt.probe_health_round(override_url.as_deref()).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn session_probes_require_an_active_listener_and_cancel_the_inflight_dial() {
        use cn_ir::clash::import_clash_yaml;
        use tokio::net::TcpListener;
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let profile = import_clash_yaml(&format!(
            "proxies:\n  - {{name: leaf, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: auto, type: url-test, proxies: [leaf], url: 'http://127.0.0.1:8080/check', interval: 60}}\nrules: ['MATCH,auto']\n",
            proxy.local_addr().unwrap().port()
        )).unwrap();
        let rt = ProxyRuntime::from_profile(&profile).unwrap();
        let set = |on| rt.set_session_health_probes(on, &tokio::runtime::Handle::current());
        let active = || rt.snapshot_v2_typed(false).capabilities.health_probes;
        assert!(!set(true));
        let server = crate::MixedServer::bind_runtime("127.0.0.1:0".parse().unwrap(), rt.clone(), crate::Limits::default()).await.unwrap();
        assert!(!active());
        let review = |value: Value| rt.network_controls(&serde_json::to_vec(&value).unwrap(), &tokio::runtime::Handle::current());
        let status = || review(json!({"op":"status"}));
        let decide = |op: &str, state: &Value| review(json!({"op":op, "revision":state["revision"]}));
        for stop in [true, false] {
            let initial = status();
            assert_eq!(decide("start", &initial)["health_probes"], true);
            assert_eq!(decide("stop", &initial)["status"], "conflict");
            assert!(active());
            let (mut peer, _) = timeout(Duration::from_secs(3), proxy.accept()).await.unwrap().unwrap();
            let mut greeting = [0; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            assert!(set(true));
            let mut invalid = profile.clone();
            invalid.allow_lan = true;
            assert!(rt.reload_profile(&invalid).is_err());
            assert!(active());
            let running = status();
            if stop {
                assert_eq!(decide("stop", &running)["health_probes"], false);
            } else {
                rt.reload_profile(&profile).unwrap();
            }
            assert_eq!(decide("start", &running)["status"], "conflict");
            assert!(!active());
            assert_eq!(timeout(Duration::from_secs(3), peer.read(&mut greeting)).await.unwrap().unwrap(), 0);
        }
        assert!(set(true));
        rt.set_kill_switch(true);
        rt.trip_kill_switch("lost interface");
        assert!(!active());
        assert!(!set(true));
        rt.reset_kill_switch();
        assert!(!active());
        assert!(set(true));
        rt.voluntary_disconnect();
        assert!(!rt.kill_switch_tripped() && !active());
        assert!(set(true));
        drop(server);
        assert!(!active());
    }

    #[tokio::test]
    async fn fault_cancels_pending_probe_even_if_reset_precedes_the_next_poll() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", origin.local_addr().unwrap());
        let profile = cn_ir::clash::import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
        let rt = ProxyRuntime::from_profile(&profile).unwrap();
        rt.set_kill_switch(true);
        let pending = rt.probe_delay("DIRECT", &url, Duration::from_secs(5));
        tokio::pin!(pending);
        let (mut peer, _) = tokio::select! {
            result = origin.accept() => result.unwrap(),
            result = &mut pending => panic!("unexpected probe result: {result:?}"),
        };
        rt.trip_kill_switch("network lost");
        rt.reset_kill_switch();
        assert_eq!(pending.await, Err(ProbeError::Rejected));
        let mut bytes = Vec::new();
        timeout(Duration::from_secs(2), peer.read_to_end(&mut bytes)).await.unwrap().unwrap();
        assert!(!rt.kill_switch_tripped());
    }

    #[tokio::test]
    async fn trip_and_reset_cancel_the_exit_lookup_after_a_successful_delay() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", origin.local_addr().unwrap());
        let profile = cn_ir::clash::import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
        let rt = ProxyRuntime::from_profile(&profile).unwrap();
        rt.set_kill_switch(true);
        let prepare_exit = async {
            let (mut first, _) = origin.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(first.read_u8().await.unwrap());
            }
            first.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
            origin.accept().await.unwrap().0
        };
        let pending = rt.probe_target_detailed("DIRECT", &url, Some(&url), Duration::from_secs(5));
        tokio::pin!(pending);
        let mut peer = tokio::select! {
            stream = prepare_exit => stream,
            result = &mut pending => panic!("exit request never started: {result:?}"),
        };
        rt.trip_kill_switch("interface lost");
        rt.reset_kill_switch();
        assert_eq!(pending.await, Err(ProbeError::Rejected));
        let mut bytes = Vec::new();
        timeout(Duration::from_secs(2), peer.read_to_end(&mut bytes)).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn interrupted_batch_does_not_contact_queued_nodes_after_reset() {
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let queued = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let profile = cn_ir::clash::import_clash_yaml(&format!(
            "proxies:\n  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: b, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: pick, type: select, proxies: [a, b]}}\nrules: ['MATCH,pick']\n",
            first.local_addr().unwrap().port(), queued.local_addr().unwrap().port()
        )).unwrap();
        let rt = ProxyRuntime::from_profile(&profile).unwrap();
        rt.set_kill_switch(true);
        let batch = rt.probe_targets_v2(None, "http://127.0.0.1/check", None, Duration::from_secs(5));
        tokio::pin!(batch);
        let _peer = tokio::select! {
            peer = first.accept() => peer.unwrap(),
            result = &mut batch => panic!("first probe never started: {result:?}"),
        };
        rt.trip_kill_switch("interface lost");
        rt.reset_kill_switch();
        let report = tokio::select! {
            result = &mut batch => result,
            _ = queued.accept() => panic!("interrupted batch dialed the next proxy"),
        };
        for name in ["a", "b"] {
            assert_eq!(report["results"][name]["error"], ProbeError::Rejected.to_string(), "{name}: {report}");
        }
        let fresh = rt.probe_delay("b", "http://127.0.0.1/check", Duration::from_secs(5));
        tokio::pin!(fresh);
        tokio::select! {
            peer = queued.accept() => { peer.unwrap(); },
            result = &mut fresh => panic!("new request after reset did not reach b: {result:?}"),
        }
    }

    #[tokio::test]
    async fn replacing_a_subscription_discards_queued_probes_for_reused_names() {
        use cn_ir::clash::import_clash_yaml;
        use tokio::net::TcpListener;

        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let previous = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let profile = |members: &str, path: &str, second: &TcpListener| {
            import_clash_yaml(&format!(
                "proxies:\n  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: b, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: auto, type: url-test, proxies: [{members}], url: 'http://127.0.0.1:8080/{path}', interval: 60}}\nrules: ['MATCH,auto']\n",
                first.local_addr().unwrap().port(), second.local_addr().unwrap().port()
            ))
            .unwrap()
        };
        let rt = ProxyRuntime::from_profile(&profile("a, b", "old", &previous)).unwrap();
        let round = rt.probe_health_round(None);
        tokio::pin!(round);
        let (pending, _) = tokio::select! {
            result = first.accept() => result.unwrap(),
            _ = &mut round => panic!("first proxy was never contacted"),
        };
        rt.reload_profile(&profile("b", "new", &next)).unwrap();
        drop(pending);
        tokio::select! {
            _ = &mut round => (),
            _ = previous.accept() => panic!("old schedule continued after replacement"),
            _ = next.accept() => panic!("old schedule contacted new node b"),
        }
        let fresh = rt.probe_health_round(None);
        tokio::pin!(fresh);
        let (mut peer, _) = tokio::select! {
            result = next.accept() => result.unwrap(),
            _ = &mut fresh => panic!("new schedule did not contact node b"),
        };
        let mut greeting = [0; 3];
        tokio::select! {
            result = peer.read_exact(&mut greeting) => { result.unwrap(); },
            _ = &mut fresh => panic!("new proxy handshake did not start"),
        }
        assert_eq!(greeting, [5, 1, 0]);
    }

    #[test]
    fn truncated_chunked_exit_is_not_a_verified_ip() {
        let complete = b"b\r\n203.0.113.7\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_bounded(complete, 11).unwrap(), b"203.0.113.7");
        for incomplete in [
            &b"c\r\n203.0.113.7"[..],
            &b"b\r\n203.0.113.7\r\n"[..],
            &b"b\r\n203.0.113.7\r\n0\r\n"[..],
        ] {
            assert!(decode_chunked_bounded(incomplete, MAX_EXIT_BODY_BYTES).is_none());
        }
        assert!(decode_chunked_bounded(complete, 10).is_none());
    }

    #[test]
    fn parses_valid_exit_observations_and_redacts_non_ip_bodies() {
        let json_obs = parse_exit_observation(
            br#"{"ip":"203.0.113.77","country_code":"sg","asn":"AS13335 Cloudflare"}"#,
            12345,
        )
        .unwrap();
        assert_eq!(json_obs.exit_ip, "203.0.113.77");
        assert_eq!(json_obs.country_code.as_deref(), Some("SG"));
        assert_eq!(json_obs.asn.as_deref(), Some("AS13335 Cloudflare"));
        assert_eq!(json_obs.observed_unix_ms, 12345);

        let plain_obs = parse_exit_observation(b"2001:db8::42\n", 999).unwrap();
        assert_eq!(plain_obs.exit_ip, "2001:db8::42");
        assert!(plain_obs.country_code.is_none());

        let trace_obs = parse_exit_observation(b"fl=1f\nip=198.51.100.8\nloc=jp\n", 555).unwrap();
        assert_eq!(trace_obs.exit_ip, "198.51.100.8");
        assert_eq!(trace_obs.country_code.as_deref(), Some("JP"));

        // Non-IP or HTML/token responses must never be accepted or echoed.
        assert!(parse_exit_observation(b"<html>rate limited secret-token</html>", 1).is_none());
        assert!(
            parse_exit_observation(br#"{"ip":"not-an-ip-secret","country":"US"}"#, 1).is_none()
        );
    }
}
