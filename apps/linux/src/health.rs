//! Periodic probes are a separate, revocable grant for the current Mixed
//! listener. Downloading or reviewing a subscription never grants it.
use super::{action, caption, panel, Dashboard, Message, Page, Tone};
use iced::{widget::{column, row}, Element};

#[derive(Debug, Clone, Copy)]
enum Action { Review, Cancel, Confirm, Stop }

#[derive(Debug, Clone, Copy)]
pub(super) struct Event { epoch: u64, action: Action }

#[derive(Default)]
pub(super) struct State {
    epoch: u64,
    reviewing: Option<u64>,
    note: &'static str,
}

impl State {
    pub fn reset(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.reviewing = None;
        self.note = "";
    }

    fn event(&self, action: Action) -> Event { Event { epoch: self.epoch, action } }

    fn dispatch(&mut self, event: Event, ready: bool, active: bool, generation: u64) -> Option<bool> {
        if self.epoch != event.epoch { return None; }
        match event.action {
            Action::Review if ready && !active => {
                self.reset();
                self.reviewing = Some(generation);
            }
            Action::Cancel => self.reset(),
            Action::Confirm => {
                let accepted = ready && !active && self.reviewing == Some(generation);
                self.reset();
                if accepted { return Some(true); }
                self.note = "连接或配置已变化，请重新确认。";
            }
            Action::Stop if active => { self.reset(); return Some(false); }
            _ => (),
        }
        None
    }
}

impl Dashboard {
    fn health_ready(&self) -> bool {
        self.can_choose_file() && self.can_start() && !self.probing && self.listener_running()
            && self.sample.takeover.proxy_listening && !self.sample.takeover.tun_active
    }

    pub(super) fn health_event(&mut self, event: Event) {
        if self.page != Page::Profile || !self.feeds.open || self.tun.is_some() { return; }
        let ready = self.health_ready();
        let active = self.sample.capabilities.health_probes;
        let Some(enabled) = self.health.dispatch(event, ready, active, self.runtime.policy_generation()) else { return; };
        let accepted = self.runtime.set_session_health_probes(enabled, &self.listener.executor);
        let mut sample = self.runtime.snapshot_v2_typed(false);
        if !accepted || sample.capabilities.health_probes != enabled {
            if enabled {
                self.runtime.set_session_health_probes(false, &self.listener.executor);
                sample = self.runtime.snapshot_v2_typed(false);
                self.health.note = "无法开启，请检查当前配置是否包含可测速的自动组。";
            } else {
                self.health.note = "未能确认停止，请断开本地端口。";
            }
        }
        self.accept_snapshot(sample);
    }

    pub(super) fn health_panel(&self) -> Element<'_, Message> {
        let active = self.tun.is_none() && self.sample.capabilities.health_probes;
        let send = |a| Message::Health(self.health.event(a));
        let mut body = column![
            Page::Speed.heading("SESSION PROBES", "本次定期测速", 20),
            caption("仅当前 Mixed 连接。只测 URL-Test、Fallback、LoadBalance 和 Smart 自动组。"),
            caption("授权后立即访问配置指定的测速地址，之后每 300 秒一次。地址可能指向第三方或局域网，仅对可信配置开启。断开或重载后需重新授权。"),
        ];
        if active {
            body = body.push(action("停止定期测速", Tone::Primary, Some(send(Action::Stop))));
        } else if self.health.reviewing.is_some() {
            body = body.push(caption("确认信任当前配置并授权本次连接定期测速？"))
                .push(row![action("取消", Tone::Panel, Some(send(Action::Cancel))),
                    action("确认本次开启", Tone::Primary, self.health_ready().then(|| send(Action::Confirm)))].spacing(8));
        } else {
            body = body.push(action("开启定期测速", Tone::Panel, self.health_ready().then(|| send(Action::Review))));
            if !self.health_ready() { body = body.push(caption("请先启动本地端口并完成待处理操作。增强模式不可用。")); }
        }
        if !self.health.note.is_empty() { body = body.push(caption(self.health.note)); }
        panel(body)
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
