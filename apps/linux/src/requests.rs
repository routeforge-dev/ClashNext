//! Ephemeral view of the running listener OR the current TUN socket, never both.
use super::{action, caption, empty, panel, record, title, Dashboard, Message, Page, Tone};
use crate::tun_client;
use cn_client::{ConnectionSnapshotV2 as Live, RequestSnapshotV2 as Request, RuntimeSnapshotV2};
use iced::widget::{column, row, Column};
use iced::{Alignment, Length};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route { All, Proxy, Direct, Reject }

pub(super) const ROUTES: [(&str, Route); 4] = [
    ("全部", Route::All), ("代理", Route::Proxy), ("直连", Route::Direct), ("拦截", Route::Reject),
];

impl Route {
    pub(super) fn matches(self, c: &Live, query: &str, rule: Option<usize>) -> bool {
        if rule.is_some() && c.rule_index != rule { return false; }
        let route = match c.chains.first().map(String::as_str) {
            Some("DIRECT") => Self::Direct,
            Some("REJECT" | "REJECT-DROP") => Self::Reject,
            Some(_) => Self::Proxy,
            None => Self::All,
        };
        (self == Self::All || route == self) && (query.is_empty() || c.host.to_lowercase().contains(query)
            || c.rule.to_lowercase().contains(query) || c.chains.iter().any(|s| s.to_lowercase().contains(query))
            || c.selected_node.as_ref().is_some_and(|s| s.to_lowercase().contains(query)))
    }
}

pub(super) fn route_line(c: &Live) -> String {
    let chain = c.chains.iter().rev().map(String::as_str).collect::<Vec<_>>().join(" › ");
    let rule = c.rule_index.map(|i| format!("No.{:02} ", i+1)).unwrap_or_default();
    format!("规则 {rule}{} │ 策略链 {}", c.rule, if chain.is_empty() { "未记录" } else { &chain })
}

pub(super) fn outcome_line(c: &Live) -> String {
    let selected = c.selected_node.as_deref().unwrap_or("未记录");
    let used = c.chains.first().map_or("未记录", String::as_str);
    let exit = c.exit_observation.as_ref().map(|o| o.country_code.as_deref().unwrap_or(&o.exit_ip)).unwrap_or("出口未确认");
    let why = match c.fallback_reason.as_deref() {
        Some("candidate_failed") => "候选失败，已回退",
        Some("selection_changed") => "之后改过选择",
        _ => "—",
    };
    format!("选中 {selected} │ 实际 {used} │ 回退 / 变更 {why} │ {exit}")
}

pub(super) fn live_detail(c: &Live) -> String {
    use std::fmt::Write;
    let t = c.started_unix_ms / 1000;
    let mut detail = format!("连接 #{} │ {:02}:{:02}:{:02} UTC\n地址 {}:{} │ {}\n解析 {}\n{}\n{}\n上传 {} B │ 下载 {} B",
        c.id, t/3600%24, t/60%60, t%60, c.host, c.destination_port, cn_client::series::protocol_label(&c.network),
        c.dns_status.as_deref().unwrap_or("未记录"), route_line(c), outcome_line(c), c.upload, c.download);
    if let Some(o) = &c.exit_observation {
        let _ = write!(detail, "\n实测出口 {} │ {} │ {}", o.exit_ip, o.country_code.as_deref().unwrap_or("地区未采样"),
            o.asn.as_deref().unwrap_or("ASN 未采样"));
    }
    if let Ok(raw) = serde_json::to_string_pretty(c) { let _ = write!(detail, "\n\n// SNAPSHOT\n{raw}"); }
    detail
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol { Http, Https }

impl Protocol {
    fn of(item: &Request) -> Option<Self> {
        match item.protocol.as_str() {
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self { Self::Http => "HTTP", Self::Https => "HTTPS" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome { Observed, Error, Unknown }

impl Outcome {
    fn of(item: &Request) -> Self {
        match item.status {
            Some(400..) => Self::Error,
            Some(100..=399) => Self::Observed,
            _ => Self::Unknown,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Observed => "已观测",
            Self::Error => "HTTP 错误",
            Self::Unknown => "未观测",
        }
    }
}

fn summary(item: &Request, protocol: Protocol) -> String {
    let method = match item.method.as_deref() {
        Some(m @ ("GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "CONNECT" | "TRACE")) => m,
        _ => "—",
    };
    let outcome = Outcome::of(item);
    let mut line = format!("#{}   {}   {method}   /   {}", item.seq, protocol.label(), outcome.label());
    if let Some(code @ 100..) = item.status {
        use std::fmt::Write;
        let _ = write!(line, " {code}");
    }
    line
}

fn rule_label(rule: &str) -> &str {
    if matches!(rule, "DIRECT" | "GLOBAL") { return rule; }
    if let Some((kind, index)) = rule.strip_suffix(']').and_then(|s| s.split_once('[')) {
        if kind.len() <= 32 && !index.is_empty() && index.len() <= 10 && index.bytes().all(|b| b.is_ascii_digit())
            && serde_json::from_value::<cn_ir::model::RuleType>(kind.into()).is_ok() {
            return rule;
        }
    }
    "未观测"
}

fn rule_index(item: &Request) -> Option<usize> {
    let (_, index) = rule_label(&item.rule).strip_suffix(']')?.split_once('[')?;
    index.parse().ok()
}

fn anonymous(label: &str) -> bool {
    matches!(label, "DIRECT" | "REJECT") || label.strip_prefix("NODE-").or_else(|| label.strip_prefix("GROUP-"))
        .is_some_and(|id| id.len() == 8 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

fn reason(item: &Request) -> Option<&'static str> {
    Some(match item.status {
        Some(400) => "请求无效",
        Some(401) => "需要认证",
        Some(403) => "拒绝访问",
        Some(404) => "未找到",
        Some(429) => "请求过多",
        Some(500) => "服务端错误",
        Some(502) => "网关错误",
        Some(503) => "服务暂不可用",
        Some(504) => "网关超时",
        Some(400..=499) => "客户端请求错误",
        Some(500..=599) => "服务端错误",
        Some(_) => return None,
        None => match item.failure.as_deref() {
            Some("upstream_reset") => "上游连接重置",
            Some("upstream_timeout") => "上游连接超时",
            Some("upstream_io") => "上游传输错误",
            _ => return None,
        },
    })
}

fn details(item: &Request) -> String {
    let chain = if !item.chains.is_empty() && item.chains.iter().all(|hop| anonymous(hop)) {
        item.chains.join(" ← ")
    } else { "未观测".into() };
    let seconds = item.unix_ms / 1000;
    let mut text = format!("连接 #{}   /   {:02}:{:02}:{:02} UTC   /   上传 {} B   /   下载 {} B\n规则 {}\n策略链（出口在前）  {chain}",
        item.connection_id, seconds / 3600 % 24, seconds / 60 % 60, seconds % 60,
        item.upload, item.download, rule_label(&item.rule));
    if let Some(reason) = reason(item) {
        use std::fmt::Write;
        if let Some(status) = item.status { let _ = write!(text, "\nHTTP {status}  {reason}"); }
        else { let _ = write!(text, "\n传输失败  /  {reason}"); }
    }
    text
}

#[derive(Debug, Clone, Copy)]
enum Action {
    Show(bool), Review, Cancel, Confirm, Stop,
    Protocol(Option<Protocol>), Outcome(Option<Outcome>), Detail(u64),
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Event {
    epoch: u64,
    action: Action,
}

#[derive(Default)]
pub(super) struct State {
    epoch: u64,
    shown: bool,
    reviewing: bool,
    pending: Option<bool>,
    protocol: Option<Protocol>,
    outcome: Option<Outcome>,
    selected: Option<u64>,
    note: &'static str,
}

impl State {
    fn reset(&mut self) {
        *self = Self { epoch: self.epoch.wrapping_add(1), shown: self.shown, ..Self::default() };
    }

    pub(super) fn drill(&mut self, index: usize, sample: &RuntimeSnapshotV2) {
        self.leave();
        self.protocol = None;
        self.outcome = None;
        self.selected = None;
        self.shown = sample.capabilities.requests && self.pending.is_none()
            && !sample.connections.iter().any(|c| c.rule_index == Some(index))
            && sample.requests.iter().any(|item| rule_index(item) == Some(index));
    }

    pub(super) fn show_live(&mut self) {
        self.leave();
        self.shown = false;
    }
    pub(super) fn leave(&mut self) {
        if self.reviewing { self.reset(); }
    }

    fn matches(&self, item: &Request) -> Option<Protocol> {
        let protocol = Protocol::of(item)?;
        if self.protocol.is_some_and(|p| p != protocol) || self.outcome.is_some_and(|o| o != Outcome::of(item)) {
            return None;
        }
        Some(protocol)
    }

    fn event(&self, action: Action) -> Event { Event { epoch: self.epoch, action } }

    fn dispatch(&mut self, event: Event, sample: &mut RuntimeSnapshotV2, ready: bool) -> Option<bool> {
        if event.epoch != self.epoch { return None; }
        let active = sample.capabilities.requests && self.pending.is_none();
        match event.action {
            Action::Show(show) => {
                self.leave();
                self.shown = show;
            }
            Action::Stop if active || self.pending == Some(true) => {
                self.reset();
                sample.requests.clear();
                self.pending = Some(false);
                return self.pending;
            }
            _ if !self.shown || self.pending.is_some() => (),
            Action::Review if ready && !active => {
                self.reset();
                self.reviewing = true;
            }
            Action::Cancel => self.leave(),
            Action::Confirm if self.reviewing && ready && !active => {
                self.reset();
                self.pending = Some(true);
                return self.pending;
            }
            Action::Protocol(filter) if active => { self.protocol = filter; self.selected = None; }
            Action::Outcome(filter) if active => { self.outcome = filter; self.selected = None; }
            Action::Detail(seq) if active => {
                self.selected = (self.selected != Some(seq)).then_some(seq);
            }
            _ => (),
        }
        None
    }

    fn apply_mixed(&mut self, runtime: &cn_dataplane::runtime::ProxyRuntime, sample: &mut RuntimeSnapshotV2, enabled: bool) {
        runtime.set_private_request_capture(enabled);
        *sample = runtime.snapshot_v2_typed(false);
        self.readback(sample);
    }

    // The socket inbox withholds pre-command polls. Mixed readback is synchronous.
    fn readback(&mut self, sample: &RuntimeSnapshotV2) {
        if self.pending.take().is_some_and(|expected| expected != sample.capabilities.requests) {
            self.reset();
            self.note = "请求摘要状态与操作不符，请检查当前连接。";
        }
        if let Some(seq) = self.selected {
            if !sample.requests.iter().any(|r| r.seq == seq && self.matches(r).is_some()) {
                self.selected = None;
            }
        }
    }

    fn rows(&self, sample: &RuntimeSnapshotV2, rule: Option<usize>) -> Column<'static, Message> {
        let send = |a| Some(Message::Requests(self.event(a)));
        let protocol = |label: &'static str, value| action(label, Tone::PanelChoice(self.protocol == value), send(Action::Protocol(value)));
        let outcome = |label: &'static str, value| action(label, Tone::PanelChoice(self.outcome == value), send(Action::Outcome(value)));
        let mut body = column![
            row![protocol("全部协议", None), protocol("HTTP", Some(Protocol::Http)), protocol("HTTPS", Some(Protocol::Https))].spacing(6),
            row![outcome("全部状态", None), outcome("已观测", Some(Outcome::Observed)), outcome("HTTP 错误", Some(Outcome::Error)),
                outcome("未观测", Some(Outcome::Unknown))].spacing(6),
            caption("已观测：状态码低于 400。HTTP 错误：400 及以上。未观测仅指没有 HTTP 状态码，明确的传输错误见详情。"),
        ].spacing(8);
        let mut matched = false;
        for item in sample.requests.iter().rev().take(64) {
            if rule.is_some() && rule_index(item) != rule { continue; }
            let Some(protocol) = self.matches(item) else { continue; };
            matched = true;
            let selected = self.selected == Some(item.seq);
            let mut entry = column![row![
                title(summary(item, protocol), 15).width(Length::Fill),
                action(if selected { "收起" } else { "详情" }, Tone::PanelChoice(selected), send(Action::Detail(item.seq))),
            ].align_y(Alignment::Center).spacing(8)].spacing(6);
            if selected { entry = entry.push(caption(details(item))); }
            body = body.push(record(entry));
        }
        if !matched {
            body = body.push(empty(if sample.requests.is_empty() { "等待新连接的首个 HTTP 请求或 HTTPS 握手。" }
                else { "没有符合筛选条件的摘要。" }));
        }
        body
    }
}

impl Dashboard {
    fn capture_ready(&self) -> bool {
        !self.starting && !self.reading && !self.tun_confirm && !self.proxy_confirm && self.listener_running()
            && self.tun.is_some() == self.sample.takeover.tun_active
            && (self.tun.is_some() || self.sample.takeover.proxy_listening)
    }

    pub(super) fn accept_snapshot(&mut self, sample: RuntimeSnapshotV2) {
        if self.sample.capabilities.requests && !sample.capabilities.requests && self.requests.pending.is_none() {
            self.requests.reset();
        }
        if self.traffic_period.is_some() || self.traffic_hover.is_some() {
            let unchanged = self.sample.traffic.daily.as_ref().zip(sample.traffic.daily.as_ref())
                .is_some_and(|(before, after)| before.date == after.date && (!self.traffic_week ||
                    before.days.iter().map(|d| &d.date).eq(after.days.iter().map(|d| &d.date))));
            if !unchanged {
                self.traffic_period = None;
                self.traffic_hover = None;
            }
        }
        self.requests.readback(&sample);
        self.sample = sample;
    }

    pub(super) fn expire_requests(&mut self) {
        self.requests.reset();
        if self.tun.is_none() && self.sample.capabilities.requests {
            self.runtime.set_private_request_capture(false);
            self.sample = self.runtime.snapshot_v2_typed(false);
        }
    }

    pub(super) fn request_event(&mut self, event: Event) {
        let ready = self.capture_ready();
        let Some(enable) = self.requests.dispatch(event, &mut self.sample, ready) else { return; };
        if let Some(session) = &self.tun {
            if !session.send(tun_client::Command::Capture(enable)) {
                // If the socket cannot accept a stop, closing it revokes the whole lease.
                if !enable { self.stop_tun(); }
                self.requests.reset();
                self.requests.note = if enable { "增强模式未接受开启请求，请检查连接。" }
                    else { "无法确认停止，已断开增强模式。" };
            }
        } else {
            self.requests.apply_mixed(&self.runtime, &mut self.sample, enable);
        }
    }

    pub(super) fn connections(&self) -> Column<'_, Message> {
        let state = &self.requests;
        let send = |a| Message::Requests(state.event(a));
        let active = self.sample.capabilities.requests;
        let tab = match state.pending {
            Some(true) => "请求摘要 / 正在开启",
            Some(false) => "请求摘要 / 正在停止",
            None if active => "请求摘要 / 记录中",
            None => "请求摘要 / 已关闭",
        };
        let mut tabs = row![
            action("实时连接", Tone::PanelChoice(!state.shown), Some(send(Action::Show(false)))),
            action(tab, Tone::PanelChoice(state.shown), Some(send(Action::Show(true)))),
        ].spacing(8);
        if state.pending.unwrap_or(active) {
            tabs = tabs.push(action("停止并清空", Tone::Primary, Some(send(Action::Stop))));
        }
        let mut page = column![tabs].spacing(12);
        if let Some(index) = self.rule_filter {
            let scope = if state.shown { "本次授权期间 │ 最近 64 条摘要" } else { "当前活动连接" };
            page = page.push(row![title(format!("规则 No.{:02} │ {scope}", index+1), 14),
                action("清除筛选", Tone::Panel, Some(Message::RuleRequests(None)))].spacing(8).align_y(Alignment::Center));
        }
        if !state.shown { return page.push(self.live_connections()); }
        let scope = if self.tun.is_some() { "增强模式" } else { "本机 Mixed 端口" };
        let mut body = column![Page::Connections.heading("RECENT REQUESTS", "最近请求", 20),
            caption(format!("{scope}  /  仅本次会话  /  内存中最多保留 64 条，最新在前。"))];
        if !state.note.is_empty() { body = body.push(caption(state.note)); }
        if state.pending.is_some() {
            body = body.push(empty("正在等待增强模式服务回读。"));
        } else if active {
            body = body.push(state.rows(&self.sample, self.rule_filter));
        } else if state.reviewing {
            body = body.push(title(format!("仅为当前{scope}记录匿名摘要？"), 16))
                .push(caption("仅记录获授权流量的协议、方法、状态、连接号、字节、规则类型与匿名策略链。不保存网址、请求头或正文，不解密 HTTPS。停止、切换配置或断开后清空。"))
                .push(row![action("取消", Tone::Panel, Some(send(Action::Cancel))),
                    action("确认本次开启", Tone::Primary, self.capture_ready().then(|| send(Action::Confirm)))].spacing(8));
        } else {
            body = body.push(caption("默认关闭。仅在连接后手动开启，不会更改代理或系统权限。"))
                .push(action("开启请求摘要", Tone::Primary, self.capture_ready().then(|| send(Action::Review))));
        }
        page.push(panel(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_dataplane::{runtime::ProxyRuntime, Limits, MixedServer};
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, sync::oneshot};

    fn runtime() -> std::sync::Arc<ProxyRuntime> {
        let ir = crate::profile::parse("clash", crate::profile::DEFAULT).unwrap();
        let runtime = crate::dns::local_runtime(&ir).unwrap();
        runtime.select_group("Local policy", "DIRECT").unwrap();
        runtime
    }

    #[tokio::test]
    async fn cancelled_or_stale_consent_cannot_authorize_another_session() {
        let mut sample = runtime().snapshot_v2_typed(false);
        let mut state = State { shown: true, ..State::default() };
        state.dispatch(state.event(Action::Review), &mut sample, false);
        assert!(!state.reviewing);
        state.dispatch(state.event(Action::Review), &mut sample, true);
        let cancelled = state.event(Action::Confirm);
        state.dispatch(state.event(Action::Cancel), &mut sample, true);
        assert_eq!(state.dispatch(cancelled, &mut sample, true), None);
        state.dispatch(state.event(Action::Review), &mut sample, true);
        let previous = state.event(Action::Confirm);
        state.reset();
        state.dispatch(state.event(Action::Review), &mut sample, true);
        assert_eq!(state.dispatch(previous, &mut sample, true), None);
        assert_eq!(state.dispatch(state.event(Action::Confirm), &mut sample, true), Some(true));
        state.readback(&sample);
        assert!(!state.note.is_empty());
        assert_eq!(state.dispatch(state.event(Action::Stop), &mut sample, true), None);
    }

    #[test]
    fn filters_intersect_and_details_never_echo_untrusted_strings() {
        let mut item: Request = serde_json::from_value(serde_json::json!({
            "seq": 4, "unix_ms": 1, "connection_id": 12, "protocol": "https", "status": null,
            "method": "private", "url": "https://private.test/secret", "user_agent": "private",
            "rule": "private[3]", "chains": ["GROUP-1234567X", "private"], "node": "private"
        })).unwrap();
        let mut state = State { protocol: Some(Protocol::Https), outcome: Some(Outcome::Unknown), ..State::default() };
        let label = summary(&item, state.matches(&item).unwrap());
        assert!(label.contains("HTTPS") && label.contains("未观测") && !label.contains("private"));
        let detail = details(&item);
        assert!(!detail.contains("private") && !detail.contains("GROUP-"));
        item.rule = "DOMAIN-SUFFIX[12]".into();
        item.chains = vec!["NODE-1abcdef0".into(), "GROUP-1234abcd".into()];
        let detail = details(&item);
        assert!(detail.contains("DOMAIN-SUFFIX[12]") && detail.contains("NODE-1abcdef0 ← GROUP-1234abcd"));
        item.protocol = "http".into();
        assert_eq!(state.matches(&item), None);
        state.protocol = Some(Protocol::Http);
        item.status = Some(399);
        assert_eq!(state.matches(&item), None);
        assert_eq!(Outcome::of(&item), Outcome::Observed);
        state.outcome = Some(Outcome::Error);
        assert_eq!(state.matches(&item), None);
        item.status = Some(400);
        assert_eq!(state.matches(&item), Some(Protocol::Http));
        item.status = None;
        assert_eq!(state.matches(&item), None);
        item.protocol = "private".into();
        assert!(State::default().matches(&item).is_none());
    }

    #[tokio::test]
    async fn drill_uses_recorded_rule_and_never_activates_capture() {
        let mut sample = runtime().snapshot_v2_typed(false);
        sample.requests.push(serde_json::from_value(serde_json::json!({
            "seq":1,"unix_ms":2,"connection_id":9,"protocol":"https","url":"","rule":"MATCH[12]"
        })).unwrap());
        let mut state = State::default();
        state.drill(12, &sample);
        assert!(!state.shown && !state.reviewing && state.pending.is_none());
        sample.capabilities.requests = true;
        state.drill(1, &sample);
        assert!(!state.shown);
        state.drill(12, &sample);
        assert!(state.shown);
        sample.requests[0].rule = "private[12]".into();
        state.drill(12, &sample);
        assert!(!state.shown);
    }

    #[test]
    fn request_reasons_require_observed_status_or_explicit_transport_evidence() {
        let mut item: Request = serde_json::from_value(serde_json::json!({
            "seq": 9, "unix_ms": 1, "connection_id": 12, "protocol": "http", "status": null,
            "method": "GET", "url": "", "rule": "MATCH[0]", "chains": ["DIRECT"], "node": "DIRECT"
        })).unwrap();
        let pending = details(&item);
        assert!(!pending.contains("失败") && !pending.contains("错误"));
        item.failure = Some("upstream_io?token=private".into());
        assert_eq!(details(&item), pending);
        for (code, label) in [("upstream_io", "传输错误"), ("upstream_timeout", "连接超时"), ("upstream_reset", "连接重置")] {
            item.failure = Some(code.into());
            assert_eq!(Outcome::of(&item), Outcome::Unknown);
            assert!(details(&item).contains(label) && !details(&item).contains(code));
        }
        for (status, label) in [(400, "请求无效"), (404, "未找到"), (418, "客户端请求错误"), (504, "网关超时"), (599, "服务端错误")] {
            item.status = Some(status);
            assert_eq!(Outcome::of(&item), Outcome::Error);
            let reason = details(&item);
            assert!(reason.contains(label) && reason.contains(&status.to_string()) && !reason.contains("连接重置"));
        }
        item.status = Some(204);
        assert_eq!(details(&item), pending);
    }

    // Read the forwarded head before inspecting status, leaving the origin reply pending.
    async fn open(proxy: std::net::SocketAddr, origin: &TcpListener) -> (TcpStream, TcpStream) {
        let addr = origin.local_addr().unwrap();
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let request = format!("GET http://{addr}/private-path?secret HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: private-agent\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let (mut peer, _) = origin.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") { head.push(peer.read_u8().await.unwrap()); }
        assert!(head.starts_with(b"GET /private-path?secret HTTP/1.1"));
        (client, peer)
    }

    async fn reply((mut client, mut peer): (TcpStream, TcpStream)) {
        let response = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        peer.write_all(response).await.unwrap();
        let mut received = [0; 64];
        client.read_exact(&mut received[..response.len()]).await.unwrap();
        assert_eq!(&received[..response.len()], response);
    }

    #[tokio::test]
    async fn mixed_opt_in_reads_live_status_and_stop_purges_rows_filters_and_late_replies() {
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            let runtime = runtime();
            let addr = crate::listener::target(None, 0);
            let origin = TcpListener::bind(addr).await.unwrap();
            let server = MixedServer::bind_runtime(addr, runtime.clone(), Limits::default()).await.unwrap();
            let proxy = server.local_addr().unwrap();
            let (stop, shutdown) = oneshot::channel();
            let task = tokio::spawn(server.serve(async move { let _ = shutdown.await; }));
            let mut state = State { shown: true, ..State::default() };
            let mut sample = runtime.snapshot_v2_typed(false);
            assert!(!sample.capabilities.requests);
            state.dispatch(state.event(Action::Review), &mut sample, true);
            state.dispatch(state.event(Action::Cancel), &mut sample, true);
            reply(open(proxy, &origin).await).await;
            assert!(runtime.snapshot_v2_typed(false).requests.is_empty());
            let start = |state: &mut State, sample: &mut RuntimeSnapshotV2| {
                state.dispatch(state.event(Action::Review), sample, true);
                let enabled = state.dispatch(state.event(Action::Confirm), sample, true).unwrap();
                state.apply_mixed(&runtime, sample, enabled);
                assert!(sample.capabilities.requests && sample.requests.is_empty());
            };
            start(&mut state, &mut sample);
            let first = open(proxy, &origin).await;
            sample = runtime.snapshot_v2_typed(false);
            assert_eq!(Outcome::of(&sample.requests[0]), Outcome::Unknown);
            reply(first).await;
            sample = runtime.snapshot_v2_typed(false);
            let item = &sample.requests[0];
            assert_eq!(item.status, Some(403));
            assert!(item.upload > 0 && item.download > 0);
            let visible = details(item);
            assert!(visible.contains("MATCH[0]") && visible.contains("DIRECT ← GROUP-"));
            assert!(visible.contains("403") && visible.contains("拒绝访问"));
            let serialized = serde_json::to_string(item).unwrap();
            for marker in ["private", "secret", "127.0.0.1", "Local policy"] {
                assert!(!serialized.contains(marker));
            }
            let seq = item.seq;
            state.dispatch(state.event(Action::Protocol(Some(Protocol::Http))), &mut sample, true);
            state.dispatch(state.event(Action::Outcome(Some(Outcome::Error))), &mut sample, true);
            state.dispatch(state.event(Action::Detail(seq)), &mut sample, true);
            assert_eq!(state.selected, Some(seq));
            let delayed = open(proxy, &origin).await;
            let enabled = state.dispatch(state.event(Action::Stop), &mut sample, false).unwrap();
            assert!(sample.requests.is_empty() && state.protocol.is_none() && state.outcome.is_none() && state.selected.is_none());
            state.apply_mixed(&runtime, &mut sample, enabled);
            assert!(!sample.capabilities.requests && sample.requests.is_empty());
            start(&mut state, &mut sample);
            reply(delayed).await;
            assert!(runtime.snapshot_v2_typed(false).requests.is_empty());
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
        }).await.unwrap();
    }
}
