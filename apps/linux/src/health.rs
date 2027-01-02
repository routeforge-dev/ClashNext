//! Confirmations are scoped to the visible page and the current runtime.
//! Downloading or reviewing a subscription never grants network access.
use super::{action, caption, hub, network::{Op, Status, CHANGED, READ, UNAVAILABLE}, panel, Dashboard, Message, Page, RuntimeGuard, Tone};
use iced::{widget::{column, row}, Alignment::Center, Element, Length, Task};

#[derive(Debug, Clone, Copy)]
enum Action { Review, Cancel, Confirm, Stop, Guard(Op), ApplyGuard, Refresh }

#[derive(Clone)]
pub(super) struct Receipt {
    epoch: u64,
    op: Option<Op>,
    result: Result<Status, &'static str>,
}

impl std::fmt::Debug for Receipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("NetworkReceipt") }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Event { epoch: u64, action: Action }

#[derive(Default)]
pub(super) struct State {
    epoch: u64,
    reviewing: Option<u64>,
    guard: Option<Op>,
    status: Option<Status>,
    pending: bool,
    note: &'static str,
}

impl State {
    pub fn reset(&mut self) {
        self.cancel();
        self.pending = false;
        self.status = None;
    }

    fn cancel(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.reviewing = None;
        self.guard = None;
        self.note = "";
    }

    pub(super) fn reviewing(&self) -> bool { self.reviewing.is_some() || self.guard.is_some() }

    pub(super) fn dismiss(&mut self) { if self.reviewing() { self.cancel(); } }

    fn event(&self, action: Action) -> Event { Event { epoch: self.epoch, action } }

    fn dispatch(&mut self, event: Event, ready: bool, active: bool, generation: u64) -> Option<bool> {
        if self.epoch != event.epoch { return None; }
        match event.action {
            Action::Review if ready && !active => {
                self.cancel();
                self.reviewing = Some(generation);
            }
            Action::Cancel => self.cancel(),
            Action::Confirm => {
                let accepted = ready && !active && self.reviewing == Some(generation);
                self.cancel();
                if accepted { return Some(true); }
                self.note = "连接或配置已变化，请重新确认。";
            }
            Action::Stop if active => { self.cancel(); return Some(false); }
            _ => (),
        }
        None
    }
}

impl Dashboard {
    fn network_visible(&self) -> bool {
        matches!(self.page, Page::Tests | Page::Network) || self.page == Page::Profile && self.feeds.open
    }

    fn network_current(&self) -> bool {
        self.live_takeover().is_some() && !self.health.pending
            && self.health.status.as_ref().is_some_and(|s| s.matches(&self.sample))
    }

    fn health_ready(&self) -> bool {
        self.network_current() && self.can_start() && !self.probing && !self.proxy_confirm && !self.tun_confirm
            && self.pending_mode.is_none() && (self.tun.is_some() || self.can_choose_file())
            && self.guard_reading() != Some(RuntimeGuard::Blocked)
    }

    // A tick only reads on arrival or a changed live observation. Unsupported
    // services and transport failures require an explicit refresh, not retries.
    pub(super) fn poll_network(&mut self) -> Task<Message> {
        if !self.network_visible() || self.health.pending { return Task::none(); }
        if self.live_takeover().is_none() {
            if self.health.status.is_some() { self.health.reset(); }
            return Task::none();
        }
        if self.network_current() || self.health.status.is_none() && !self.health.note.is_empty() {
            return Task::none();
        }
        self.health.reset();
        self.send_network(None)
    }

    fn send_network(&mut self, op: Option<Op>) -> Task<Message> {
        use std::borrow::Cow;
        let request = match op {
            None => Cow::Borrowed(READ),
            Some(change) => {
                let Some(bytes) = self.health.status.as_ref().and_then(|s| s.request(change)) else {
                    self.health.reset();
                    self.health.note = CHANGED;
                    return self.send_network(None);
                };
                Cow::Owned(bytes)
            }
        };
        self.health.pending = true;
        self.health.epoch = self.health.epoch.wrapping_add(1);
        let epoch = self.health.epoch;
        if let Some(session) = &self.tun {
            let (tx, rx) = tokio::sync::oneshot::channel();
            if !session.send(crate::tun_client::Command::Network(request.into_owned(), tx)) {
                return self.network_reply(Receipt { epoch, op, result: Err(UNAVAILABLE) });
            }
            Task::perform(async move {
                let result = rx.await.map_err(|_| UNAVAILABLE).and_then(|reply| Status::parse(&reply));
                Receipt { epoch, op, result }
            }, Message::NetworkReply)
        } else {
            let result = Status::parse(&self.runtime.network_controls(&request, &self.listener.executor));
            if op.is_some() { self.accept_snapshot(self.runtime.snapshot_v2_typed(false)); }
            self.network_reply(Receipt { epoch, op, result })
        }
    }

    pub(super) fn network_reply(&mut self, receipt: Receipt) -> Task<Message> {
        if !self.health.pending || receipt.epoch != self.health.epoch { return Task::none(); }
        self.health.pending = false;
        if !self.network_visible() || self.live_takeover().is_none() {
            self.health.reset();
            return Task::none();
        }
        let previous = self.health.status.take();
        match receipt.result {
            Ok(status) if receipt.op.is_none_or(|op| previous.as_ref().is_some_and(|s| s.accepts(op, &status))) => {
                // A TUN response can precede the next snapshot. No control is
                // actionable until both agree; the UI never echoes the request.
                self.health.status = Some(status);
                return Task::none();
            }
            Ok(_) => self.health.note = CHANGED,
            Err(note) => self.health.note = note,
        }
        if receipt.op.is_some() { return self.send_network(None); }
        Task::none()
    }

    pub(super) fn health_event(&mut self, event: Event) -> Task<Message> {
        if !self.network_visible() || self.health.pending || self.health.epoch != event.epoch { return Task::none(); }
        if matches!(event.action, Action::Refresh) {
            self.health.reset();
            return self.poll_network();
        }
        if !self.network_current() {
            self.health.reset();
            return self.poll_network();
        }
        if self.page == Page::Network {
            if self.network_section != super::network::Section::Takeover || self.proxy_confirm || self.tun_confirm {
                return Task::none();
            }
            match event.action {
                Action::Guard(op) if Some(op) == self.guard_op() => {
                    self.health.cancel();
                    self.health.guard = Some(op);
                }
                Action::ApplyGuard => {
                    let op = self.health.guard.take();
                    self.health.cancel();
                    if op.is_some() && op == self.guard_op() { return self.send_network(op); }
                }
                Action::Cancel => self.health.cancel(),
                _ => (),
            }
        } else {
            let ready = self.health_ready();
            let active = self.sample.capabilities.health_probes;
            if let Some(enabled) = self.health.dispatch(event, ready, active, self.runtime.policy_generation()) {
                return self.send_network(Some(if enabled { Op::Start } else { Op::Stop }));
            }
        }
        Task::none()
    }

    fn guard_op(&self) -> Option<Op> {
        match self.guard_reading()? {
            RuntimeGuard::Off => Some(Op::Arm), RuntimeGuard::Armed => Some(Op::Disarm),
            RuntimeGuard::Blocked => Some(Op::Reset), RuntimeGuard::Unknown => None,
        }
    }

    fn network_feedback(&self) -> iced::widget::Column<'_, Message> {
        let mut feedback = column![].spacing(6);
        if !self.health.note.is_empty() { feedback = feedback.push(caption(self.health.note)); }
        if self.live_takeover().is_none() {
            feedback = feedback.push(caption("请先连接并等待接管状态确认。"));
        } else if self.health.pending || !self.network_current() && self.health.note.is_empty() {
            feedback = feedback.push(caption("正在核对当前连接…"));
        } else if !self.network_current() {
            feedback = feedback.push(action("刷新状态", Tone::Panel, Some(Message::Health(self.health.event(Action::Refresh)))));
        }
        feedback
    }

    pub(super) fn guard_panel(&self) -> Element<'_, Message> {
        let send = |a| Some(Message::Health(self.health.event(a)));
        let mut body = column![row![Page::Network.heading("FAULT GUARD", "内核故障阻断", 20).width(Length::Fill),
            hub::status_chip(self.guard_label(), self.guard_reading() == Some(RuntimeGuard::Blocked))].align_y(Center),
            caption("仅限当前内核。触发后阻断新连接（包括直连）并关闭现有连接。不是系统防火墙，断开或退出后系统可能直连。")];
        if self.tun.is_some() { body = body.push(caption("只控制当前 TUN 服务，不改变独立本地端口。")); }
        let ready = self.network_current() && !self.proxy_confirm && !self.tun_confirm;
        if let Some(op) = self.guard_op() {
            let (label, review, confirm) = match op {
                Op::Arm => ("开启故障阻断", "确认让当前内核在检测到故障时阻断流量？", "确认开启"),
                Op::Disarm => ("关闭故障阻断", "关闭后，当前内核将不再因故障阻断流量。", "确认关闭"),
                Op::Reset => ("解除阻断", "请先排除故障。解除后恢复流量，故障阻断仍保持待命。", "确认解除"),
                _ => unreachable!(),
            };
            if self.health.guard == Some(op) && ready {
                body = body.push(caption(review)).push(row![action("取消", Tone::Panel, send(Action::Cancel)),
                    action(confirm, Tone::Primary, send(Action::ApplyGuard))].spacing(8));
            } else {
                body = body.push(action(label, Tone::Panel, ready.then(|| Message::Health(self.health.event(Action::Guard(op))))));
            }
        }
        panel(body.push(self.network_feedback()))
    }

    pub(super) fn health_panel(&self) -> Element<'_, Message> {
        let active = self.live_takeover().is_some() && self.sample.capabilities.health_probes;
        let send = |a| Message::Health(self.health.event(a));
        let state = if !self.network_current() { "测速状态未确认" } else if active { "定期测速已开启" } else { "定期测速已关闭" };
        let mut body = column![
            row![Page::Tests.heading("SESSION PROBES", "本次定期测速", 20).width(Length::Fill),
                hub::status_chip(state, active)].spacing(8).align_y(Center),
            caption(format!("{} │ 只测 URL-Test、Fallback、LoadBalance 和 Smart 自动组。", self.takeover_scope())),
            caption("授权后立即访问配置指定的测速地址，每轮结束后等待 300 秒。可能访问第三方或局域网，仅对可信配置开启。离开当前连接或重载后授权失效。"),
        ];
        if active {
            body = body.push(action("停止定期测速", Tone::Primary, self.network_current().then(|| send(Action::Stop))));
        } else if self.health.reviewing.is_some() {
            body = body.push(caption("确认信任当前配置并授权本次连接定期测速？"))
                .push(row![action("取消", Tone::Panel, Some(send(Action::Cancel))),
                    action("确认本次开启", Tone::Primary, self.health_ready().then(|| send(Action::Confirm)))].spacing(8));
        } else {
            body = body.push(action("开启定期测速", Tone::Panel, self.health_ready().then(|| send(Action::Review))));
            if self.network_current() && !self.health_ready() { body = body.push(caption("请先处理故障阻断或完成待处理操作。")); }
        }
        panel(body.push(self.network_feedback()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dns, listener::Listener, profile};
    use std::time::Duration;
    use tokio::{io::AsyncReadExt, net::TcpListener};

    #[test]
    fn session_probe_confirmation_is_bound_to_policy_and_listener() {
        let mut state = State::default();
        state.dispatch(state.event(Action::Review), false, false, 1);
        assert!(state.reviewing.is_none());
        state.dispatch(state.event(Action::Review), true, false, 1);
        let stale = state.event(Action::Confirm);
        state.dispatch(state.event(Action::Cancel), true, false, 1);
        state.dispatch(state.event(Action::Review), true, false, 1);
        assert_eq!(state.dispatch(stale, true, false, 1), None);
        assert_eq!(state.dispatch(state.event(Action::Confirm), true, false, 2), None);
        state.dispatch(state.event(Action::Review), true, false, 2);
        let disconnected = state.event(Action::Confirm);
        state.reset();
        assert_eq!(state.dispatch(disconnected, true, false, 2), None);
        state.dispatch(state.event(Action::Review), true, false, 2);
        assert_eq!(state.dispatch(state.event(Action::Confirm), true, false, 2), Some(true));
        assert_eq!(state.dispatch(state.event(Action::Stop), false, true, 2), Some(false));
    }

    #[test]
    fn mixed_session_probes_contact_only_authorized_auto_group_and_stop_on_disconnect() {
        let executor = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        executor.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let yaml = format!("proxies:\n  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: auto, type: url-test, proxies: [a], url: 'http://127.0.0.1:8080/check', interval: 60}}\nrules: ['MATCH,auto']\n", proxy.local_addr().unwrap().port());
                let ir = profile::parse("clash", yaml.as_bytes()).unwrap();
                let runtime = dns::local_runtime(&ir).unwrap();
                let active = || runtime.snapshot_v2_typed(false).capabilities.health_probes;
                let mut listener = Listener::new(&executor, None, None, None).unwrap();
                for round in 0..2 {
                    listener.commands.send(Some((runtime.clone(), 0))).await.unwrap();
                    listener.state.changed().await.unwrap();
                    assert!(!active());
                    assert!(tokio::time::timeout(Duration::from_millis(60), proxy.accept()).await.is_err());
                    assert!(runtime.set_session_health_probes(true, &listener.executor));
                    assert!(active());
                    let (mut stream, _) = proxy.accept().await.unwrap();
                    let mut greeting = [0; 3];
                    stream.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting, [5, 1, 0]);
                    if round == 0 {
                        assert!(runtime.set_session_health_probes(false, &listener.executor));
                        assert!(!active());
                    }
                    listener.commands.send(None).await.unwrap();
                    listener.state.changed().await.unwrap();
                    assert!(!active());
                }
            }).await.unwrap();
        });
    }
}
