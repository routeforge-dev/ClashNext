//! One review token covers both automatic probes and fail-closed recovery.
//! Guard faults and legacy host actions use this same lock, so a confirmation
//! cannot cross a fault, disconnect, profile replacement or another decision.
use super::ProxyRuntime;
use crate::prober::SessionProbes;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{atomic::Ordering, Arc};
use tokio::runtime::Handle;
use uuid::Uuid;

#[derive(Default)]
pub(super) struct SessionControls {
    revision: Option<Uuid>,
    probes: Option<SessionProbes>,
}

impl SessionControls {
    pub(super) fn invalidate(&mut self) {
        self.revision = None;
    }

    pub(super) fn revoke(&mut self) {
        self.probes = None;
        self.invalidate();
    }

    pub(super) fn active(&self) -> bool {
        self.probes.as_ref().is_some_and(SessionProbes::active)
    }

    pub(super) fn start(&mut self, runtime: &Arc<ProxyRuntime>, executor: &Handle) -> bool {
        if runtime.kill_switch_tripped() { return false; }
        if !self.active() {
            let Some(task) = SessionProbes::start(runtime, executor) else { return false; };
            self.probes = Some(task);
            self.invalidate();
        }
        true
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    Status {},
    Arm { revision: Uuid },
    Disarm { revision: Uuid },
    Reset { revision: Uuid },
    Start { revision: Uuid },
    Stop { revision: Uuid },
}

impl ProxyRuntime {
    /// Private host channel only. `status` never starts a probe or takes over traffic.
    pub fn network_controls(self: &Arc<Self>, raw: &[u8], executor: &Handle) -> Value {
        use Command::*;
        let invalid = || json!({"status":"invalid"});
        if raw.len() > 512 { return invalid(); }
        let Ok(command) = serde_json::from_slice::<Command>(raw) else { return invalid(); };
        let _policy = self.selections.read();
        let listener = self.listener_addr.read();
        if listener.is_none() && !self.bootstrap.read().tun {
            return json!({"status":"unavailable"});
        }
        let mut session = self.session_controls.write();
        if session.probes.is_some() && !session.active() { session.revoke(); }
        let blocked = self.kill_switch_tripped();
        let armed = self.kill_switch_enabled();
        match command {
            Status {} => (),
            Arm { revision } | Disarm { revision } | Reset { revision } |
            Start { revision } | Stop { revision } if session.revision != Some(revision) => {
                return json!({"status":"conflict"});
            }
            Arm { .. } if !armed => {
                self.kill_switch.store(true, Ordering::Release);
                session.invalidate();
            }
            Disarm { .. } if armed && !blocked => {
                self.kill_switch.store(false, Ordering::Release);
                session.invalidate();
            }
            Reset { .. } if armed && blocked => {
                self.resume_traffic();
                session.invalidate();
            }
            Start { .. } if !session.active() => {
                if !session.start(self, executor) { return json!({"status":"ineligible"}); }
            }
            Stop { .. } if session.active() => session.revoke(),
            _ => return json!({"status":"conflict"}),
        }
        let revision = *session.revision.get_or_insert_with(Uuid::new_v4);
        let mode = self.dns.read().as_ref().map(cn_dns::configured::SharedDns::enhanced_mode);
        json!({"status":"ok", "revision":revision,
            "kill_switch":self.kill_switch_enabled(), "kill_switch_tripped":self.kill_switch_tripped(),
            "health_probes":session.active(), "dns_enabled":mode.is_some(),
            "dns_mode":mode, "sniff_enabled":self.sniff_enabled()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::clash::import_clash_yaml;

    #[tokio::test]
    async fn network_controls_reject_stale_recovery_and_blind_or_cross_session_changes() {
        let profile = import_clash_yaml("rules: ['MATCH,REJECT']").unwrap();
        let rt = ProxyRuntime::from_profile(&profile).unwrap();
        let call = |v: Value| rt.network_controls(&serde_json::to_vec(&v).unwrap(), &Handle::current());
        let read = || call(json!({"op":"status"}));
        let apply = |op: &str, state: &Value| call(json!({"op":op,"revision":state["revision"]}));
        assert_eq!(read()["status"], "unavailable");
        let addr = "127.0.0.1:0".parse().unwrap();
        let server = crate::MixedServer::bind_runtime(addr, rt.clone(), crate::Limits::default()).await.unwrap();
        let first = read();
        assert_eq!(first["status"], "ok");
        assert_eq!(first["dns_enabled"], false);
        assert!(first["dns_mode"].is_null());
        assert_eq!(call(json!({"op":"arm"}))["status"], "invalid");
        assert_eq!(call(json!({"op":"status","trip":true}))["status"], "invalid");
        assert_eq!(apply("start", &first)["status"], "ineligible");
        let armed = apply("arm", &first);
        assert_eq!(armed["kill_switch"], true);
        assert_eq!(apply("disarm", &first)["status"], "conflict");
        rt.trip_kill_switch("link lost");
        assert_eq!(apply("reset", &armed)["status"], "conflict");
        let blocked = read();
        assert_eq!(apply("disarm", &blocked)["status"], "conflict");
        assert!(rt.kill_switch_tripped());
        let recovered = apply("reset", &blocked);
        assert_eq!(recovered["kill_switch_tripped"], false);
        assert!(rt.kill_switch_enabled());
        rt.reload_profile(&profile).unwrap();
        assert_eq!(apply("disarm", &recovered)["status"], "conflict");
        let prior = read();
        drop(server);
        let _next = crate::MixedServer::bind_runtime(addr, rt.clone(), crate::Limits::default()).await.unwrap();
        assert_eq!(apply("disarm", &prior)["status"], "conflict");
        assert_eq!(apply("disarm", &read())["kill_switch"], false);
    }
}
