//! One explicit manual test per live runtime. Independent of the automatic
//! group timer, the traffic guard and packet capture. Reports never serialize
//! a target, URL, resolver answer, IP, credential, group or free-form error.
use super::{CompiledPolicy, ProxyRuntime};
use crate::prober::ProbeError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio::{runtime::Handle, task::JoinHandle};
use url::Url;
use uuid::Uuid;

#[cfg(test)]
mod tests;

const LIMIT: usize = 256;
const PAGE: usize = 8;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Status { #[serde(default)] offset: usize },
    Begin { revision: Uuid, url: String, target: Option<String>, targets: Option<Vec<String>>, #[serde(default)] all: bool,
            exit_url: Option<String>, timeout_ms: Option<u64> },
    Cancel { revision: Uuid },
    Clear { revision: Uuid },
    Report { revision: Uuid },
}

#[derive(Default)]
pub(super) struct Batch {
    revision: Option<Uuid>,
    worker: Option<JoinHandle<()>>,
    total: usize,
    completed: Vec<Reading>,
    exit_requested: bool,
}

impl Drop for Batch {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() { worker.abort(); }
    }
}

struct Reading {
    name: String,
    result: &'static str,
    delay_ms: Option<u64>,
    handshake_ms: Option<u64>,
    exit: Option<String>,
}

impl Reading {
    fn redacted(&self, index: usize) -> Value {
        json!({"index":index, "result":self.result, "delay_ms":self.delay_ms,
            "handshake_ms":self.handshake_ms, "exit_observed":self.exit.is_some()})
    }
}

impl Batch {
    pub(super) fn revoke(&mut self) { *self = Self::default(); }

    fn phase(&self) -> &'static str {
        if self.total == 0 { "idle" }
        else if self.worker.is_some() { "running" }
        else if self.completed.len() == self.total { "complete" }
        else { "cancelled" }
    }

    fn view(&mut self, offset: usize) -> Value {
        let revision = *self.revision.get_or_insert_with(Uuid::new_v4);
        let rows: Vec<_> = self.completed.iter().enumerate().skip(offset).take(PAGE).map(|(i, row)| {
            let mut result = row.redacted(i);
            result["name"] = json!(row.name);
            result["exit_ip"] = json!(row.exit);
            result
        }).collect();
        json!({"status":"ok", "revision":revision, "phase":self.phase(), "total":self.total,
            "completed":self.completed.len(), "exit_requested":self.exit_requested, "results":rows})
    }
}

fn valid_url(text: &str) -> bool {
    if text.len() > 1024 || text.chars().any(|c| c.is_control() || c.is_whitespace()) { return false; }
    let Ok(url) = Url::parse(text) else { return false; };
    matches!(url.scheme(), "http" | "https") && url.has_host() && url.username().is_empty()
        && url.password().is_none() && url.fragment().is_none() && url.port() != Some(0)
}

impl ProxyRuntime {
    pub fn revoke_measurements(&self) {
        self.measurements.lock().revoke();
    }

    /// Host-only, after reviewing the selected node(s), URL and optional exit lookup.
    pub fn measurements(self: &Arc<Self>, raw: &[u8], executor: &Handle) -> Value {
        let invalid = || json!({"status":"invalid"});
        let conflict = || json!({"status":"conflict"});
        if raw.len() > 4096 { return invalid(); }
        let Ok(request) = serde_json::from_slice::<Request>(raw) else { return invalid(); };
        let _policy = self.selections.read();
        let listener = self.listener_addr.read();
        if listener.is_none() && !self.bootstrap.read().tun { return json!({"status":"unavailable"}); }
        let _controls = self.session_controls.read();
        let mut batch = self.measurements.lock();
        match request {
            Request::Status { offset } => {
                if offset > batch.completed.len() { return invalid(); }
                return batch.view(offset);
            }
            Request::Cancel { revision } | Request::Clear { revision } |
            Request::Begin { revision, .. } | Request::Report { revision }
                if Some(revision) != batch.revision => return conflict(),
            Request::Clear { .. } => batch.revoke(),
            Request::Cancel { .. } => {
                let Some(worker) = batch.worker.take() else { return conflict(); };
                worker.abort();
                batch.revision = None;
            }
            Request::Report { .. } => {
                if batch.worker.is_some() || batch.completed.is_empty() { return conflict(); }
                let samples: Vec<_> = batch.completed.iter().enumerate().map(|(i, row)| row.redacted(i)).collect();
                return json!({"status":"ok", "report":{"schema_version":1, "kind":"latency",
                    "phase":batch.phase(), "total":batch.total, "completed":samples.len(),
                    "exit_requested":batch.exit_requested, "samples":samples}});
            }
            Request::Begin { url, target, targets, all, exit_url, timeout_ms, .. } => {
                if batch.worker.is_some() || self.kill_switch_tripped() { return conflict(); }
                let ms = timeout_ms.unwrap_or(5000);
                if !(50..=30000).contains(&ms) || !valid_url(&url) || exit_url.as_deref().is_some_and(|s| !valid_url(s)) {
                    return invalid();
                }
                let policy = self.policy_arc();
                let names = match (target, targets, all) {
                    (Some(name), None, false) if !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
                        && policy.outbounds.has_target(&name) => vec![name],
                    (None, Some(names), false) if (1..=LIMIT).contains(&names.len()) => {
                        let mut seen = std::collections::HashSet::new();
                        if names.iter().any(|n| n.len() > 256 || n.chars().any(char::is_control)
                            || !seen.insert(n) || policy.outbounds.node_upstream_endpoint(n).is_none()) { return invalid(); }
                        names
                    }
                    (None, None, true) => {
                        let mut names: Vec<_> = policy.outbounds.proxy_node_names().take(LIMIT + 1).map(str::to_owned).collect();
                        if names.is_empty() { return json!({"status":"empty"}); }
                        if names.len() > LIMIT || names.iter().any(|n| n.len() > 256 || n.chars().any(char::is_control)) {
                            return json!({"status":"limit"});
                        }
                        names.sort_unstable();
                        names
                    }
                    _ => return invalid(),
                };
                let id = Uuid::new_v4();
                batch.revoke();
                batch.revision = Some(id);
                batch.total = names.len();
                batch.exit_requested = exit_url.is_some();
                let weak = Arc::downgrade(self);
                let stop = self.traffic_guard();
                batch.worker = Some(executor.spawn(async move {
                    for name in names {
                        let Some(runtime) = weak.upgrade() else { return; };
                        if runtime.measurements.lock().revision != Some(id) { return; }
                        let reading = runtime.measure_one(policy.clone(), name, &url, exit_url.as_deref(), Duration::from_millis(ms), stop.clone()).await;
                        let mut batch = runtime.measurements.lock();
                        if batch.revision != Some(id) { return; }
                        batch.completed.push(reading);
                        if batch.completed.len() == batch.total { batch.worker = None; }
                    }
                }));
            }
        }
        batch.view(0)
    }

    async fn measure_one(&self, policy: Arc<CompiledPolicy>, name: String, url: &str, exit: Option<&str>,
                         timeout: Duration, stop: tokio::sync::watch::Receiver<()>) -> Reading {
        match self.probe_with_policy(policy, &name, url, exit, timeout, stop).await {
            Ok(v) => Reading { name, result:"ok", delay_ms:Some(v.end_to_end_rtt_ms),
                handshake_ms:Some(v.handshake_rtt_ms), exit:v.exit_observation.map(|v| v.exit_ip) },
            Err(e) => Reading { name, result:match e {
                ProbeError::TimedOut => "timeout", ProbeError::Rejected => "rejected",
                ProbeError::ConnectFailed => "connect", ProbeError::TlsFailed => "tls",
                ProbeError::BadHttpResponse => "http", ProbeError::InvalidUrl(_) | ProbeError::UnknownTarget(_) => "invalid",
            }, delay_ms:None, handshake_ms:None, exit:None },
        }
    }
}
