//! Manual tests use the same runtime and session as Network, never a desktop
//! HTTP client. The engine owns the job; leaving the page drops the UI grant.
use super::{action, caption, code_input, figure, hub, input, ms, network::CHANGED, panel,
    private_file::Export, record, title, Dashboard, Message, Page, RuntimeGuard, Tone};
use crate::{tun_client::Command, tun_service::MEASURE_LIMIT};
use iced::{widget::{column, row, Column}, Alignment::Center, Length, Task};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fmt, net::IpAddr, path::PathBuf, sync::{Arc, Weak}, time::Instant};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "measurement_tests.rs"]
mod tests;

const PAGE: usize = 8;
const LIMIT: &str = "最多 256 个节点、请求上限 4096 字节。请缩小范围或缩短地址。";
const INVALID: &str = "请检查节点和 HTTP(S) 地址。每个地址最多 1024 字节，不能包含空格、用户信息或片段。";
const OFFLINE: &str = "请先连接，再刷新状态。增强模式需配套版本的用户服务，不会改用本地端口。";
const EXPIRED: &str = "确认已过期，请重新审阅。";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Phase { Idle, Running, Complete, Cancelled }

impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::Idle => "未测", Self::Running => "测试中", Self::Complete => "已完成", Self::Cancelled => "已取消",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome { Ok, Timeout, Tls, Rejected, Connect, Invalid, Http }

impl Outcome {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "成功", Self::Timeout => "超时", Self::Tls => "TLS 握手失败",
            Self::Rejected => "失败 / 已拒绝", Self::Connect => "连接失败",
            Self::Invalid => "失败 / 目标无效", Self::Http => "失败 / HTTP 响应异常",
        }
    }
}

// Only these closed types are serializable. Neither the envelope nor private
// per-node readings can enter the export, even if a worker changes its schema.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    index: usize,
    result: Outcome,
    #[serde(deserialize_with = "Option::deserialize")]
    delay_ms: Option<u64>,
    #[serde(deserialize_with = "Option::deserialize")]
    handshake_ms: Option<u64>,
    exit_observed: bool,
}

impl Sample {
    fn valid(&self, index: usize, exit: bool) -> bool {
        let ok = self.result == Outcome::Ok;
        self.index == index && self.delay_ms.is_some() == ok && self.handshake_ms.is_some() == ok
            && (!self.exit_observed || (exit && ok))
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind { Latency }

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema_version: u8,
    kind: Kind,
    phase: Phase,
    total: usize,
    completed: usize,
    exit_requested: bool,
    samples: Vec<Sample>,
}

#[derive(Deserialize)]
struct Reading {
    name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    exit_ip: Option<IpAddr>,
    #[serde(flatten)]
    sample: Sample,
}

#[derive(Deserialize)]
struct Status {
    revision: String,
    phase: Phase,
    total: usize,
    completed: usize,
    exit_requested: bool,
    results: Vec<Reading>,
}

fn checked(reply: Value) -> Result<Value, &'static str> {
    match reply["status"].as_str() {
        Some("ok") => Ok(reply),
        Some("invalid") => Err(INVALID),
        Some("empty") => Err("没有可测的代理节点。可选择直连。"),
        Some("limit") => Err(LIMIT),
        Some("unavailable") => Err(OFFLINE),
        Some("busy") => Err("当前内核正忙，请刷新状态。"),
        _ => Err(CHANGED),
    }
}

impl Status {
    fn parse(reply: Value, offset: usize) -> Result<Self, &'static str> {
        let s: Self = serde_json::from_value(checked(reply)?).map_err(|_| CHANGED)?;
        if s.revision.len() != 36 || s.revision == "00000000-0000-0000-0000-000000000000"
            || !s.revision.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
            }) || s.total > 256 || s.completed > s.total || offset > s.completed
            || s.results.len() != PAGE.min(s.completed - offset)
            || !match s.phase {
                Phase::Idle => s.total == 0 && !s.exit_requested,
                Phase::Running | Phase::Cancelled => s.completed < s.total,
                Phase::Complete => s.total != 0 && s.completed == s.total,
            } || !s.results.iter().enumerate().all(|(i, r)| r.sample.valid(offset + i, s.exit_requested)
                && !r.name.is_empty() && r.name.len() <= 256 && !r.name.chars().any(char::is_control)
                && r.exit_ip.is_some() == r.sample.exit_observed) { return Err(CHANGED); }
        Ok(s)
    }

    fn exportable(&self) -> bool {
        matches!(self.phase, Phase::Complete | Phase::Cancelled) && self.completed > 0
    }

    fn report(&self, reply: Value) -> Result<Report, &'static str> {
        let mut reply = checked(reply)?;
        let report: Report = serde_json::from_value(reply["report"].take()).map_err(|_| CHANGED)?;
        if !self.exportable() || report.schema_version != 1 || report.phase != self.phase
            || report.total != self.total || report.completed != self.completed || report.exit_requested != self.exit_requested
            || report.samples.len() != self.completed
            || !report.samples.iter().enumerate().all(|(i, row)| row.valid(i, self.exit_requested))
            || !self.results.iter().all(|r| report.samples.get(r.sample.index) == Some(&r.sample)) { return Err(CHANGED); }
        Ok(report)
    }
}

#[derive(Default)]
enum Target {
    #[default]
    Direct,
    Node(String),
    All,
    Group(String, Vec<String>),
}

impl Target {
    fn label(&self) -> String {
        match self {
            Self::Direct => "直连 / DIRECT".into(), Self::All => "全部代理节点（最多 256 个）".into(),
            Self::Node(name) => format!("节点 │ {name}"),
            Self::Group(group, nodes) => format!("本组 │ {group} / {} 个不同节点", nodes.len()),
        }
    }
}

#[derive(Clone)]
pub(super) enum Event {
    Open, All, Node(String), Group, Poll, Refresh, Dismiss,
    Url(String), Exit(String), ToggleExit, Direct, SelectAll, Review, Confirm(Weak<()>),
    Stop, Clear, Page(usize), Reveal, Preview, Destination(String), Save(Weak<()>),
    Reply(Weak<()>, Value), Staged(Weak<()>, Result<Arc<Export>, &'static str>),
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("ManualTest") }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op { Read(usize), Begin, Cancel, Clear, Preview, Stage, Verify }

#[derive(Default)]
pub(super) struct Form {
    target: Target,
    url: String,
    exit: Option<String>,
    review: Option<Instant>,
    ticket: Arc<()>,
    pending: Option<Op>,
    status: Option<Status>,
    offset: usize,
    reveal: bool,
    report: Option<Report>,
    destination: String,
    staged: Option<Arc<Export>>,
    note: &'static str,
    scope: Option<(&'static str, u64)>,
}

fn valid_url(text: &str) -> bool {
    if text.len() > 1024 || text.chars().any(|c| c.is_control() || c.is_whitespace()) { return false; }
    reqwest::Url::parse(text).is_ok_and(|url| matches!(url.scheme(), "http" | "https")
        && url.has_host() && url.username().is_empty() && url.password().is_none()
        && url.fragment().is_none() && url.port() != Some(0))
}

impl Form {
    fn token(&self) -> Weak<()> { Arc::downgrade(&self.ticket) }
    fn running(&self) -> bool { self.status.as_ref().is_some_and(|s| s.phase == Phase::Running) }
    fn dismiss(&mut self) {
        self.review = None;
        self.report = None;
        self.staged = None;
        self.destination.clear();
        self.pending = None;
        self.ticket = Arc::new(());
        self.note = "";
    }

    fn request(&self, op: Op) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let revision = || self.status.as_ref().map(|s| &s.revision).ok_or(CHANGED);
        let payload = match op {
            Op::Read(offset) => json!({"op":"status", "offset":offset}),
            Op::Begin => {
                if !valid_url(&self.url) || self.exit.as_deref().is_some_and(|s| !valid_url(s)) { return Err(INVALID); }
                let mut data = json!({"op":"begin", "url":self.url, "revision":revision()?, "timeout_ms":10000});
                match &self.target {
                    Target::Direct => data["target"] = json!("DIRECT"),
                    Target::Node(name) => data["target"] = json!(name),
                    Target::All => data["all"] = json!(true),
                    Target::Group(_, nodes) => {
                        if !(1..=256).contains(&nodes.len()) { return Err(LIMIT); }
                        data["targets"] = json!(nodes);
                    }
                }
                if let Some(exit) = &self.exit { data["exit_url"] = json!(exit); }
                data
            }
            Op::Clear => json!({"op":"clear", "revision":revision()?}),
            Op::Cancel => json!({"op":"cancel", "revision":revision()?}),
            Op::Preview | Op::Verify => json!({"op":"report", "revision":revision()?}),
            Op::Stage => unreachable!(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| INVALID)?);
        if bytes.len() > MEASURE_LIMIT { return Err(LIMIT); }
        Ok(bytes)
    }

    fn accept(&mut self, op: Op, reply: Value) -> Result<(), &'static str> {
        self.pending = None;
        self.note = "";
        let previous = self.status.as_ref();
        if matches!(op, Op::Preview | Op::Verify) {
            let report = previous.ok_or(CHANGED)?.report(reply)?;
            if op == Op::Preview {
                self.report = Some(report);
                self.reveal = false;
            } else {
                if self.report.as_ref() != Some(&report) { return Err(CHANGED); }
                let export = self.staged.take().ok_or(CHANGED)?;
                self.note = match export.publish() {
                    Ok(()) => { self.destination.clear(); "已新建脱敏报告。" }
                    Err(note) => note,
                };
            }
            return Ok(());
        }
        let offset = if let Op::Read(offset) = op { offset } else { 0 };
        let next = Status::parse(reply, offset)?;
        let valid = match (op, previous) {
            (Op::Read(_), None) => true,
            (Op::Read(_), Some(old)) => next.revision == old.revision && next.total == old.total
                && next.completed >= old.completed && next.exit_requested == old.exit_requested
                && (old.phase == next.phase || (old.phase == Phase::Running && next.phase == Phase::Complete)),
            (Op::Begin, Some(old)) => next.revision != old.revision && next.phase == Phase::Running
                && next.exit_requested == self.exit.is_some(),
            (Op::Cancel, Some(old)) => next.revision != old.revision && next.phase == Phase::Cancelled
                && old.phase == Phase::Running && next.total == old.total && next.completed >= old.completed
                && next.exit_requested == old.exit_requested,
            (Op::Clear, Some(old)) => next.revision != old.revision && next.phase == Phase::Idle,
            _ => false,
        };
        if !valid { return Err(CHANGED); }
        if op == Op::Clear {
            *self = Self { scope: self.scope, note: "已清空本次结果。", ..Self::default() };
        } else if op == Op::Begin {
            self.url.clear();
            self.exit = None;
            self.reveal = false;
        }
        self.status = Some(next);
        self.offset = offset;
        Ok(())
    }

    fn receive(&mut self, reply: Value) {
        if let Some(op) = self.pending {
            if let Err(note) = self.accept(op, reply) {
                self.dismiss();
                self.note = note;
                self.status = None;
                self.reveal = false;
            }
        }
    }
}

impl Dashboard {
    fn measure_scope(&self) -> Option<(&'static str, u64)> {
        self.live_takeover()?;
        if !matches!(self.guard_reading(), Some(RuntimeGuard::Off | RuntimeGuard::Armed)) { return None; }
        Some((self.takeover_scope(), self.runtime.policy_generation()))
    }

    fn can_measure(&self) -> bool {
        self.can_start() && !self.disconnect_confirm && !self.proxy_confirm && !self.tun_confirm
            && self.pending_mode.is_none() && self.measure_scope().is_some()
    }

    fn send_measure(&mut self, op: Op) -> Task<Message> {
        let form = self.manual.as_mut().unwrap();
        let request = match form.request(op) {
            Ok(request) => request,
            Err(note) => { form.note = note; return Task::none(); }
        };
        form.pending = Some(op);
        form.ticket = Arc::new(());
        form.note = "";
        if let Some(tun) = &self.tun {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let ticket = form.token();
            if !tun.send(Command::Measure(ticket.clone(), request, tx)) {
                form.receive(json!({"status":"busy"}));
                return Task::none();
            }
            Task::perform(async move {
                Event::Reply(ticket, rx.await.unwrap_or_else(|_| json!({"status":"unavailable"})))
            }, Message::Measure)
        } else {
            form.receive(self.runtime.measurements(&request, &self.listener.executor));
            Task::none()
        }
    }

    pub(super) fn measure_event(&mut self, event: Event) -> Task<Message> {
        let scope = self.measure_scope();
        let target = match &event {
            Event::Open => Some(Target::Direct), Event::All => Some(Target::All),
            Event::Node(name) if self.sample.nodes.contains_key(name) => Some(Target::Node(name.clone())),
            Event::Group => self.measurement_group().map(|group| {
                let mut seen = std::collections::BTreeSet::new();
                let nodes = group.all.iter().filter_map(|m| self.member_node(m))
                    .filter(|n| seen.insert(n.name.as_str())).take(257).map(|n| n.name.clone()).collect();
                Target::Group(group.name.clone(), nodes)
            }),
            _ => None,
        };
        if let Some(target) = target {
            let navigate = self.update(Message::Page(Page::Tests));
            self.manual = Some(Form { target, scope, ..Form::default() });
            if scope.is_none() { return navigate; }
            return Task::batch([navigate, self.send_measure(Op::Read(0))]);
        }
        let ready = self.can_measure();
        let Some(form) = self.manual.as_mut() else { return Task::none(); };
        if scope != form.scope {
            *form = Form { scope, note: CHANGED, ..Form::default() };
            return Task::none();
        }
        if scope.is_none() { return Task::none(); }
        if form.review.is_some_and(|t| t.elapsed().as_secs() >= 60) {
            form.dismiss();
            form.note = EXPIRED;
            return Task::none();
        }
        let op = match event {
            Event::Reply(token, reply) if token.ptr_eq(&form.token()) => {
                form.receive(reply);
                return Task::none();
            }
            Event::Staged(token, result) if token.ptr_eq(&form.token()) && form.pending == Some(Op::Stage) => {
                match result {
                    Ok(file) => { form.staged = Some(file); Op::Verify }
                    Err(note) => { form.pending = None; form.note = note; return Task::none(); }
                }
            }
            Event::Dismiss if form.review.is_some() || form.report.is_some() => {
                form.dismiss();
                return Task::none();
            }
            Event::Stop if form.running() && matches!(form.pending, None | Some(Op::Read(_))) => Op::Cancel,
            _ if form.pending.is_some() => return Task::none(),
            Event::Refresh => { form.dismiss(); form.status = None; Op::Read(0) }
            Event::Poll if form.running() => Op::Read(form.offset),
            Event::Page(offset) if form.status.as_ref().is_some_and(|s| offset < s.completed) => Op::Read(offset),
            Event::Clear if form.status.is_some() => { form.dismiss(); Op::Clear }
            Event::Preview if form.status.as_ref().is_some_and(Status::exportable) => Op::Preview,
            Event::Destination(path) if form.report.is_some() => {
                form.ticket = Arc::new(());
                form.destination = path;
                form.note = "";
                return Task::none();
            }
            Event::Save(token) if token.ptr_eq(&form.token()) && form.report.is_some() => {
                let report = form.report.as_ref().unwrap();
                let Ok(data) = serde_json::to_vec(report) else { form.note = CHANGED; return Task::none(); };
                let path = PathBuf::from(&form.destination);
                form.pending = Some(Op::Stage);
                form.note = "";
                form.ticket = Arc::new(());
                let ticket = form.token();
                return Task::perform(async move {
                    let result = tokio::task::spawn_blocking(move || Export::stage_headers(path, &data).map(Arc::new))
                        .await.unwrap_or(Err("未能新建报告。"));
                    Event::Staged(ticket, result)
                }, Message::Measure);
            }
            Event::Reveal => { form.reveal = !form.reveal; return Task::none(); }
            Event::Confirm(token) if form.review.is_some() && token.ptr_eq(&form.token()) => {
                form.dismiss();
                if !ready { form.note = CHANGED; return Task::none(); }
                Op::Begin
            }
            _ if form.review.is_some() || form.report.is_some() || form.running() => return Task::none(),
            Event::Review if ready && form.status.is_some() => {
                form.dismiss();
                match form.request(Op::Begin) {
                    Ok(_) => form.review = Some(Instant::now()),
                    Err(note) => form.note = note,
                }
                return hub::top();
            }
            Event::Poll | Event::Reply(..) | Event::Staged(..) => return Task::none(),
            edit => {
                form.note = "";
                match edit {
                    Event::Direct => form.target = Target::Direct,
                    Event::SelectAll => form.target = Target::All,
                    Event::Url(text) => form.url = text,
                    Event::ToggleExit => form.exit = form.exit.is_none().then(String::new),
                    Event::Exit(text) if form.exit.is_some() => form.exit = Some(text),
                    _ => (),
                }
                return Task::none();
            }
        };
        self.send_measure(op)
    }

    pub(super) fn manual_panel(&self) -> Column<'_, Message> {
        let form = self.manual.as_ref().unwrap();
        let mut body = column![
            row![Page::Tests.heading("CONNECTIVITY", "主动连通性测试", 20).width(Length::Fill),
                action("返回测试", Tone::Panel, Some(Message::Page(Page::Tests)))].align_y(Center),
            caption(format!("{} │ {} │ 离开页面后任务继续，返回可查看或停止。", self.takeover_scope(), self.guard_label())),
        ];
        if form.scope.is_none() || form.scope != self.measure_scope() {
            let note = if self.guard_reading() == Some(RuntimeGuard::Blocked) {
                "内核已阻断。请先排除故障，再在网络增强中解除阻断。"
            } else { OFFLINE };
            body = body.push(caption(note)).push(action("网络增强", Tone::Panel, Some(Message::Page(Page::Network))));
        } else {
            if !form.note.is_empty() { body = body.push(title(form.note, 15)); }
            if let Some(status) = &form.status {
                body = if form.review.is_some() {
                    body.push(form.confirmation())
                } else if let Some(report) = &form.report {
                    body.push(form.preview(report))
                } else {
                    if !form.running() && form.pending != Some(Op::Begin) {
                        body = body.push(form.controls(self.can_measure()));
                    }
                    body.push(form.readings(status))
                };
            } else if form.pending.is_none() {
                body = body.push(action("刷新状态", Tone::Panel, send(Event::Refresh)));
            }
            if form.pending.is_some() && !matches!(form.pending, Some(Op::Read(_)) if form.status.is_some()) {
                body = body.push(caption("正在核对当前连接…"));
            }
        }
        column![panel(body), panel(column![
            Page::Advanced.heading("ROUTE DETAILS", "路径与规则命中", 18),
            caption("这里不申请逐跳探测权限。节点详情仅显示已有路径；没有记录时可查看实际连接的路由或模拟规则。"),
            row![action("节点路径", Tone::Panel, Some(Message::Page(Page::Nodes))),
                action("连接路由", Tone::Panel, Some(Message::Page(Page::Connections))),
                action("路由模拟", Tone::Panel, Some(Message::Page(Page::Advanced)))].spacing(8),
        ])].spacing(16)
    }
}

fn send(event: Event) -> Option<Message> { Some(Message::Measure(event)) }

impl Form {
    fn controls(&self, ready: bool) -> Column<'_, Message> {
        let mut body = column![
            row![action("直连", Tone::PanelChoice(matches!(self.target, Target::Direct)), send(Event::Direct)),
                action("全部节点", Tone::PanelChoice(matches!(self.target, Target::All)), send(Event::SelectAll)),
                action("选择节点", Tone::Panel, Some(Message::Page(Page::Speed)))].spacing(8),
            title(self.target.label(), 15),
            caption("测速地址 │ HTTP 或 HTTPS / 每个节点限时 10 秒"),
            code_input("填写测速地址", &self.url).on_input(|s| Message::Measure(Event::Url(s))),
            row![action(if self.exit.is_none() { "检查出口" } else { "不查出口" }, Tone::Panel, send(Event::ToggleExit)),
                caption(if self.exit.is_none() { "默认不访问出口服务。" } else { "另发请求，服务会看到出口地址。请填写返回纯文本 IP 的地址。" })]
                .spacing(10).align_y(Center),
        ].spacing(8);
        if let Some(exit) = &self.exit {
            body = body.push(code_input("填写出口检查地址", exit).on_input(|s| Message::Measure(Event::Exit(s))));
        }
        if !ready { body = body.push(caption("请检查阻断状态，完成待处理操作后再测试。")); }
        let review = ready && self.pending.is_none() && !self.url.is_empty() && self.exit.as_ref().is_none_or(|s| !s.is_empty());
        body.push(action("审阅测试", Tone::Panel, review.then_some(Message::Measure(Event::Review))))
    }

    fn confirmation(&self) -> Column<'_, Message> {
        let mut body = column![title(self.target.label(), 16), caption("测速地址"), title(self.url.as_str(), 15)].spacing(8);
        if let Target::Group(_, nodes) = &self.target {
            body = body.push(caption(nodes.join(" / ")));
        }
        if let Some(exit) = &self.exit {
            body = body.push(caption("同时授权向此服务查询出口 IP，服务将收到请求并获知出口地址："))
                .push(title(exit.as_str(), 15));
        } else { body = body.push(caption("不查询出口 IP。")); }
        body.push(caption("仅授权本次连接。每个目标会实际访问上述地址，可能访问第三方或局域网，并替换上次结果。"))
            .push(row![action("取消", Tone::Panel, send(Event::Dismiss)),
                action(if self.exit.is_some() { "确认并查出口" } else { "确认测试" }, Tone::Primary, send(Event::Confirm(self.token())))].spacing(8))
    }

    fn readings<'a>(&self, s: &'a Status) -> Column<'a, Message> {
        let free = self.pending.is_none();
        let mut controls = row![].spacing(8).align_y(Center);
        if self.running() {
            controls = controls.push(action("停止测试", Tone::Primary,
                (free || matches!(self.pending, Some(Op::Read(_)))).then_some(Message::Measure(Event::Stop))));
        } else if s.exportable() {
            controls = controls.push(action("脱敏报告", Tone::Panel, free.then_some(Message::Measure(Event::Preview))));
        }
        if s.phase != Phase::Idle && !self.running() {
            controls = controls.push(action("清空结果", Tone::Panel, free.then_some(Message::Measure(Event::Clear))));
        }
        if s.exit_requested && s.completed != 0 {
            controls = controls.push(action(if self.reveal { "隐藏出口" } else { "显示出口" }, Tone::Panel, send(Event::Reveal)));
        }
        let mut body = column![
            row![Page::Tests.heading("RESULTS", "本次结果", 18).width(Length::Fill),
                figure(format!("{} / {}", s.completed, s.total)).size(22),
                title(s.phase.label(), 15)].spacing(12).align_y(Center),
        ].spacing(8);
        if s.phase == Phase::Idle { return body.push(caption("确认测试后，握手和端到端延迟将按完成顺序显示。")); }
        body = body.push(controls);
        if s.total > s.completed {
            body = body.push(caption(format!("{} 个节点{}", s.total - s.completed,
                if self.running() { "尚无结果（含正在测试）" } else { "已取消，未取得读数" })));
        }
        if s.completed > PAGE {
            let page = |offset| (free && offset < s.completed).then_some(Message::Measure(Event::Page(offset)));
            body = body.push(row![action("上一页", Tone::Panel, self.offset.checked_sub(PAGE).and_then(page)),
                figure(format!("{} / {}", self.offset / PAGE + 1, s.completed.div_ceil(PAGE))),
                action("下一页", Tone::Panel, page(self.offset + PAGE))].align_y(Center).spacing(12));
        }
        for row in &s.results {
            let sample = &row.sample;
            let mut line = column![
                row![figure(format!("{:02}", sample.index + 1)), title(row.name.as_str(), 15).width(Length::Fill),
                    title(sample.result.label(), 15)].align_y(Center).spacing(12),
                caption(format!("握手 {} │ 端到端 {}", ms(sample.handshake_ms), ms(sample.delay_ms))),
            ].spacing(5);
            if s.exit_requested {
                line = line.push(caption(match row.exit_ip {
                    Some(ip) if self.reveal => format!("私有出口 │ {ip}"),
                    Some(_) => "出口已观测，地址已隐藏".into(),
                    None => "出口未观测".into(),
                }));
            }
            if row.name != "DIRECT" {
                line = line.push(action("查看路径", Tone::Panel, Some(Message::NodeDetails(row.name.clone()))));
            }
            body = body.push(record(line));
        }
        body
    }

    fn preview<'a>(&'a self, report: &'a Report) -> Column<'a, Message> {
        let save = self.pending.is_none() && !self.destination.is_empty();
        let mut body = column![
            row![Page::Tests.heading("REPORT", "脱敏报告", 18).width(Length::Fill),
                action("返回结果", Tone::Panel, send(Event::Dismiss))].align_y(Center),
            title(format!("{} │ {} / {} │ {}", report.phase.label(), report.completed, report.total,
                if report.exit_requested { "已请求出口检查" } else { "未请求出口检查" }), 15),
            caption("只导出编号、结果、计时和出口观测标记。不含名称、地址和会话信息。"),
            caption("填写私有目录内新文件的绝对路径，不覆盖已有文件。"),
            row![input("/…/report.json", &self.destination).on_input(|s| Message::Measure(Event::Destination(s))),
                action("确认导出", Tone::Panel, save.then(|| Message::Measure(Event::Save(self.token()))))].align_y(Center).spacing(8),
        ].spacing(8);
        for sample in &report.samples {
            body = body.push(record(caption(format!("{:02} │ {} │ 握手 {} │ 端到端 {} │ {}", sample.index + 1,
                sample.result.label(), ms(sample.handshake_ms), ms(sample.delay_ms),
                if sample.exit_observed { "出口已观测" } else { "出口未观测" }))));
        }
        body
    }
}
