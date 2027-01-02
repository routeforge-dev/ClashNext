//! The live reading belongs to one listener or one authenticated worker. A
//! prepared profile, a previous worker and the Fake-IP pool are not readings.
use super::{action, caption, enabled, hub, panel, title, Dashboard, Message, Page, Tone};
use cn_client::{RuntimeGuard, RuntimeSnapshotV2, TakeoverSnapshotV2};
use iced::{widget::{column, row, Column}, Alignment::Center, Length};
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Section { Takeover, Sniff, Dns }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Op { Arm, Disarm, Reset, Start, Stop }

impl Op {
    fn key(self) -> &'static str {
        match self {
            Self::Arm => "arm", Self::Disarm => "disarm", Self::Reset => "reset",
            Self::Start => "start", Self::Stop => "stop",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dns { Disabled, FakeIp, RedirHost, Unknown }

impl Dns {
    fn from_mode(enabled: bool, mode: Option<&str>) -> Self {
        if !enabled { return Self::Disabled; }
        match mode {
            Some("fake-ip") => Self::FakeIp,
            Some("redir-host") => Self::RedirHost,
            _ => Self::Unknown,
        }
    }

    fn live(t: &TakeoverSnapshotV2) -> Self { Self::from_mode(t.dns_enabled, t.dns_mode.as_deref()) }

    fn label(self) -> &'static str {
        match self {
            Self::Disabled => "未启用", Self::FakeIp => "Fake-IP",
            Self::RedirHost => "Redir-Host", Self::Unknown => "未确认",
        }
    }
}

// Never derive Debug: revision is a private compare-and-set token, not UI data.
#[derive(Clone)]
pub(super) struct Status {
    revision: String,
    guard: RuntimeGuard,
    probes: bool,
    dns: Dns,
    sniff: bool,
}

pub(super) const CHANGED: &str = "连接或配置已变化，未确认变更。请核对当前状态。";
pub(super) const UNAVAILABLE: &str = "无法读取当前连接，请检查连接与服务版本。";
pub(super) const READ: &[u8] = br#"{"op":"status"}"#;

impl Status {
    pub(super) fn parse(reply: &Value) -> Result<Self, &'static str> {
        match reply["status"].as_str() {
            Some("ok") if reply.as_object().is_some_and(|fields| fields.len() == 8) => (),
            Some("ineligible") => return Err("当前配置或连接不支持此操作，请检查自动组和阻断状态。"),
            Some("unavailable") => return Err(UNAVAILABLE),
            _ => return Err(CHANGED),
        }
        let revision = reply["revision"].as_str().ok_or(CHANGED)?;
        if revision.len() != 36 || revision == "00000000-0000-0000-0000-000000000000"
            || !revision.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
        }) { return Err(CHANGED); }
        let guard = RuntimeGuard::from_flags(reply["kill_switch"].as_bool(), reply["kill_switch_tripped"].as_bool());
        let probes = reply["health_probes"].as_bool().ok_or(CHANGED)?;
        let dns_enabled = reply["dns_enabled"].as_bool().ok_or(CHANGED)?;
        let sniff = reply["sniff_enabled"].as_bool().ok_or(CHANGED)?;
        let mode = reply.get("dns_mode").ok_or(CHANGED)?;
        if guard == RuntimeGuard::Unknown || (guard == RuntimeGuard::Blocked && probes)
            || !mode.is_null() && !matches!(mode.as_str(), Some("fake-ip" | "redir-host")) {
            return Err(CHANGED);
        }
        Ok(Self { revision: revision.to_owned(), guard, probes, dns: Dns::from_mode(dns_enabled, mode.as_str()), sniff })
    }

    pub(super) fn matches(&self, sample: &RuntimeSnapshotV2) -> bool {
        let t = &sample.takeover;
        self.guard == t.guard() && self.probes == sample.capabilities.health_probes
            && self.dns == Dns::live(t) && self.sniff == t.sniff_enabled
    }

    pub(super) fn request(&self, op: Op) -> Option<Vec<u8>> {
        let allowed = match op {
            Op::Arm => self.guard == RuntimeGuard::Off,
            Op::Disarm => self.guard == RuntimeGuard::Armed,
            Op::Reset => self.guard == RuntimeGuard::Blocked,
            Op::Start => !self.probes && self.guard != RuntimeGuard::Blocked,
            Op::Stop => self.probes,
        };
        allowed.then(|| json!({"op":op.key(), "revision":self.revision}).to_string().into_bytes())
    }

    pub(super) fn accepts(&self, op: Op, next: &Status) -> bool {
        if self.revision.eq_ignore_ascii_case(&next.revision) || self.dns != next.dns || self.sniff != next.sniff {
            return false;
        }
        match op {
            Op::Arm | Op::Reset => next.guard == RuntimeGuard::Armed && self.probes == next.probes,
            Op::Disarm => next.guard == RuntimeGuard::Off && self.probes == next.probes,
            Op::Start | Op::Stop => self.guard == next.guard && next.probes == (op == Op::Start),
        }
    }
}

impl Dashboard {
    pub(super) fn live_takeover(&self) -> Option<&TakeoverSnapshotV2> {
        let t = &self.sample.takeover;
        (self.listener_running() && !self.starting && self.handoff.idle()
            && self.proxy != super::ProxyLease::Unconfirmed && self.tun.is_some() == t.tun_active
            && (t.tun_active || t.proxy_listening)).then_some(t)
    }

    pub(super) fn dns_reading(&self) -> String {
        let (dns, sniff) = self.live_takeover().map_or((Dns::Unknown, "未确认"), |t| {
            (Dns::live(t), enabled(t.sniff_enabled))
        });
        format!("当前 DNS  {} │ 嗅探  {sniff}", dns.label())
    }

    fn next_reading(&self) -> String {
        let origin = |key| if self.settings.local(key).is_some() { "已保存" } else { "跟随订阅" };
        let mode = if self.config.fake_ip { Dns::FakeIp } else { Dns::RedirHost };
        let next = if self.config.dns_enabled { mode } else { Dns::Disabled };
        let pending = self.live_takeover().is_some_and(|t| {
            let live = Dns::live(t);
            (live != Dns::Unknown && live != next) || t.sniff_enabled != self.config.sniff_enabled
        });
        format!("下次启动 │ DNS {}（{}） / {}（{}） │ 嗅探 {}（{}）{}",
            enabled(self.config.dns_enabled), origin("dns.enable"), mode.label(), origin("dns.enhanced-mode"),
            enabled(self.config.sniff_enabled), origin("sniffer.enable"), if pending { " │ 待重启" } else { "" })
    }

    pub(super) fn network_panel(&self) -> Column<'_, Message> {
        let switch = !self.reading && self.dns_draft.is_none() && !self.proxy_confirm && !self.tun_confirm;
        let tab = |label, section| action(label, Tone::PanelChoice(self.network_section == section),
            switch.then_some(Message::NetworkSection(section)));
        let current = panel(column![
            row![Page::Network.tint(title(self.dns_reading(), 18)).width(Length::Fill), hub::status_chip(self.takeover_scope(), false)]
                .spacing(8).align_y(Center),
            caption(self.next_reading()),
            row![tab("接管方式", Section::Takeover), tab("嗅探与覆写", Section::Sniff), tab("DNS 设置", Section::Dns)].spacing(8),
        ]);
        if self.network_section != Section::Takeover {
            column![current, self.dns_panel()].spacing(12)
        } else {
            column![current, self.guard_panel(), self.takeover_panel(), self.preference_panel()].spacing(12)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dns, listener::Listener, profile};
    use std::time::Duration;
    use tokio::{io::AsyncReadExt, net::TcpListener};

    #[tokio::test]
    async fn live_dns_requires_an_explicit_mode_not_a_pool() {
        assert_eq!(Dns::from_mode(false, Some("fake-ip")).label(), "未启用");
        for mode in [None, Some(""), Some("FAKE-IP"), Some("other")] {
            assert_eq!(Dns::from_mode(true, mode).label(), "未确认");
        }
        for (mode, label) in [("fake-ip", "Fake-IP"), ("redir-host", "Redir-Host")] {
            let yaml = format!("dns: {{enable: true, enhanced-mode: {mode}, nameserver: ['127.0.0.1:53']}}\nrules: ['MATCH,REJECT']\n");
            let (_, ir) = dns::Settings::default().compose("clash", yaml.as_bytes()).unwrap();
            let live = dns::local_runtime(&ir).unwrap().snapshot_v2_typed(false).takeover;
            assert!(live.fake_ip_pool.is_some());
            assert_eq!(Dns::live(&live).label(), label);
        }
    }

    #[test]
    fn mixed_controls_do_not_cross_listener_lifetimes() {
        let executor = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        executor.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let yaml = format!("proxies:\n  - {{name: loop, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: auto, type: url-test, proxies: [loop], url: 'http://127.0.0.1:8080/check', interval: 60}}\nrules: ['MATCH,auto']\n", sink.local_addr().unwrap().port());
                let ir = profile::parse("clash", yaml.as_bytes()).unwrap();
                let runtime = dns::local_runtime(&ir).unwrap();
                let mut listener = Listener::new(&executor, None, None, None).unwrap();
                let call = |bytes: &[u8]| runtime.network_controls(bytes, executor.handle());
                let apply = |status: &Status, op| {
                    let reply = call(&status.request(op).unwrap());
                    let next = Status::parse(&reply).unwrap();
                    assert!(status.accepts(op, &next));
                    assert!(next.matches(&runtime.snapshot_v2_typed(false)));
                    next
                };
                listener.commands.send(Some((runtime.clone(), 0))).await.unwrap();
                listener.state.changed().await.unwrap();
                let mut result = call(READ);
                let initial = Status::parse(&result).unwrap();
                result["revision"] = Value::Null;
                assert!(Status::parse(&result).is_err());
                assert_eq!(initial.guard, RuntimeGuard::Off);
                let armed = apply(&initial, Op::Arm);
                assert!(!initial.accepts(Op::Arm, &initial));
                assert!(!initial.accepts(Op::Start, &armed));
                assert!(call(&initial.request(Op::Start).unwrap())["status"] == "conflict");
                let active = apply(&armed, Op::Start);
                let (mut peer, _) = sink.accept().await.unwrap();
                let mut greeting = [0; 3];
                peer.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                let stopped = apply(&active, Op::Stop);
                assert_eq!(peer.read(&mut greeting).await.unwrap(), 0);
                let off = apply(&stopped, Op::Disarm);
                let armed = apply(&off, Op::Arm);
                let stale = armed.request(Op::Start).unwrap();
                listener.commands.send(None).await.unwrap();
                listener.state.changed().await.unwrap();
                listener.commands.send(Some((runtime.clone(), 0))).await.unwrap();
                listener.state.changed().await.unwrap();
                assert!(call(&stale)["status"] == "conflict");
                let fresh = Status::parse(&call(READ)).unwrap();
                assert_eq!(fresh.guard, RuntimeGuard::Off);
                assert!(!fresh.probes && fresh.matches(&runtime.snapshot_v2_typed(false)));
                listener.commands.send(None).await.unwrap();
                listener.state.changed().await.unwrap();
            }).await.unwrap();
        });
    }
}
