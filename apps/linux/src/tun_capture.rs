//! Private tool for the currently connected TUN worker. The desktop never
//! opens an adapter or forwards an endpoint to the tray or application log.
use super::{action, caption, hub, input, panel, private_file::{self, Export}, record, title, Dashboard, Message, Page, Tone};
use crate::tun_client::{Command, HeaderOp, Session};
use iced::{widget::{column, row, Column}, Alignment::Center, Length, Task};
use serde_json::Value;
use std::{fmt, net::IpAddr, path::PathBuf, sync::{Arc, Weak}};
use zeroize::Zeroizing;

const CHANGED: &str = "抓包状态已失效，未导出。请重新读取当前会话。";
const UNAVAILABLE: &str = "当前服务不支持抓包或连接已断开。请核对服务版本，也可选择隔离样例。";
const INVALID: &str = "请输入单个有效的 IPv4 或 IPv6 地址和 1–65535 的端口，不使用域名、通配符或网段。";
const SAVED: &str = "已新建抓包文件。";

#[derive(Clone, Copy)]
struct Filter {
    peer: IpAddr,
    port: u16,
    protocol: &'static str,
    direction: &'static str,
}

impl Filter {
    fn parse(peer: &str, port: &str, protocol: &'static str, direction: &'static str) -> Option<Self> {
        let peer: IpAddr = peer.parse().ok()?;
        let address = peer.to_canonical();
        if address.is_multicast() || address.is_unspecified() || matches!(address, IpAddr::V4(v) if v.is_broadcast())
            || !matches!(protocol, "tcp" | "udp") || !matches!(direction, "in" | "out" | "both")
            || port.len() > 5 || !port.bytes().all(|c| c.is_ascii_digit()) { return None; }
        let port = port.parse().ok()?;
        (port != 0).then_some(Self { peer, port, protocol, direction })
    }

    // Require the precise, truncated LINKTYPE_RAW format and the approved
    // endpoint. Do not publish extra records, options, fragments or payload.
    fn decode(self, hex: &str, packets: usize) -> Option<Zeroizing<Vec<u8>>> {
        let ip = if self.peer.is_ipv4() { 20 } else { 40 };
        let udp = self.protocol == "udp";
        let captured = ip + if udp { 8 } else { 20 };
        let length = 24 + packets * (16 + captured);
        if !(1..=256).contains(&packets) || hex.len() != 2 * length { return None; }
        let bytes = Zeroizing::new(private_file::decode_pcap(hex, length)?);
        if bytes[8..20] != [0,0,0,0,0,0,0,0,60,0,0,0] { return None; }
        for record in bytes[24..].chunks_exact(16 + captured) {
            let wire = u32::from_le_bytes(record[12..16].try_into().ok()?) as usize;
            if record[8..12] != (captured as u32).to_le_bytes() || wire < captured { return None; }
            let p = &record[16..];
            let word = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
            let (proto, src, dst) = match self.peer {
                IpAddr::V4(v) if p[0] == 0x45 && usize::from(word(2)) == wire && word(6) & !0x4000 == 0 =>
                    (p[9], p[12..16] == v.octets(), p[16..20] == v.octets()),
                IpAddr::V6(v) if p[0] >> 4 == 6 && usize::from(word(4)) + 40 == wire =>
                    (p[6], p[8..24] == v.octets(), p[24..40] == v.octets()),
                _ => return None,
            };
            if udp {
                if proto != 17 || usize::from(word(ip + 4)) != wire - ip { return None; }
            } else if proto != 6 || !(20..=wire - ip).contains(&(usize::from(p[ip + 12] >> 4) * 4)) {
                return None;
            }
            let incoming = self.direction != "out" && src && word(ip) == self.port;
            let outgoing = self.direction != "in" && dst && word(ip + 2) == self.port;
            if !incoming && !outgoing { return None; }
        }
        Some(bytes)
    }
}

fn stage_reply(mut reply: Value, filter: Filter, packets: usize, target: PathBuf, current: Weak<()>)
    -> Result<Arc<Export>, &'static str>
{
    let Some(Value::String(hex)) = reply.get_mut("pcap_hex").map(Value::take) else { return Err(CHANGED) };
    let hex = Zeroizing::new(hex);
    if current.upgrade().is_none() || reply["status"] != "exported" || reply["packets"] != packets {
        return Err(CHANGED);
    }
    let data = filter.decode(&hex, packets).ok_or(CHANGED)?;
    Export::stage_headers(target, &data).map(Arc::new)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase { Idle, Recording, Stopped }

#[derive(Clone)]
pub(super) struct Status {
    phase: Phase,
    revision: String,
    packets: usize,
    label: &'static str,
}

impl Status {
    fn parse(reply: &Value) -> Result<Self, &'static str> {
        let (phase, label) = match reply["status"].as_str() {
            Some("idle") => (Phase::Idle, "未开始"),
            Some("recording") => (Phase::Recording, "正在抓包"),
            Some("stopped") => (Phase::Stopped, match reply["reason"].as_str() {
                Some("timeout") => "已满 60 秒，自动停止",
                Some("limit") => "已满 256 包，自动停止",
                Some("user") => "已停止",
                _ => return Err(CHANGED),
            }),
            Some("unavailable") => return Err(UNAVAILABLE),
            Some("invalid") => return Err(INVALID),
            Some("clock") => return Err("系统时间异常，无法开始抓包。"),
            _ => return Err(CHANGED),
        };
        let revision = reply["revision"].as_str().ok_or(CHANGED)?;
        let packets = reply["packets"].as_u64().filter(|&n| n <= 256).ok_or(CHANGED)? as usize;
        if (phase == Phase::Idle && packets != 0) || (phase == Phase::Recording && packets == 256)
            || revision.len() != 36 || !revision.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
            }) || reply.get("pcap_hex").is_some() { return Err(CHANGED); }
        Ok(Self { phase, revision: revision.to_owned(), packets, label })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending { Read, Poll, Start, Stop, Clear, Export, Verify }

pub(super) struct Form {
    // Dropping owner also revokes a Start still in the worker queue. A ticket
    // only identifies one UI action and never extends the recording lease.
    owner: Arc<()>,
    ticket: Arc<()>,
    pending: Option<Pending>,
    status: Option<Status>,
    peer: String,
    port: String,
    protocol: &'static str,
    direction: &'static str,
    reviewed: Option<Filter>,
    reviewed_at: Option<std::time::Instant>,
    destination: String,
    staged: Option<Arc<Export>>,
    note: &'static str,
}

impl Default for Form {
    fn default() -> Self {
        Self { owner: Arc::new(()), ticket: Arc::new(()), pending: None, status: None,
            peer: String::new(), port: String::new(), protocol: "tcp", direction: "out",
            reviewed: None, reviewed_at: None, destination: String::new(), staged: None, note: "" }
    }
}

#[derive(Clone)]
pub(super) enum Event {
    Read, Poll, Sample, Cancel,
    Peer(String), Port(String), Protocol(&'static str), Direction(&'static str),
    Review, Confirm(Weak<()>), Stop, Clear,
    Destination(String), Save(Weak<()>),
    Result(Weak<()>, Result<Status, &'static str>),
    Staged(Weak<()>, Result<Arc<Export>, &'static str>),
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("TunCapture") }
}

impl Form {
    fn ticket(&self) -> Weak<()> { Arc::downgrade(&self.ticket) }
    fn phase(&self) -> Option<Phase> { self.status.as_ref().map(|s| s.phase) }
    fn exportable(&self) -> bool {
        self.reviewed.is_some() && self.status.as_ref().is_some_and(|s| s.phase == Phase::Stopped && s.packets > 0)
    }
    fn reset(&mut self, note: &'static str) { *self = Self { note, ..Self::default() }; }

    fn accept(&mut self, action: Pending, next: Status) {
        let valid = match (action, &self.status) {
            (Pending::Read, None) => next.phase == Phase::Idle,
            (Pending::Start, Some(old)) => next.phase == Phase::Recording && next.revision != old.revision,
            (Pending::Clear, Some(old)) => next.phase == Phase::Idle && next.revision != old.revision,
            (Pending::Poll | Pending::Stop | Pending::Verify, Some(old)) => {
                next.revision == old.revision && next.packets >= old.packets
                    && (next.phase == Phase::Stopped || (action == Pending::Poll && next.phase == Phase::Recording))
                    && (action != Pending::Verify || next.packets == old.packets)
            }
            _ => false,
        };
        if !valid { self.reset(CHANGED); return; }
        self.pending = None;
        self.note = match action {
            Pending::Clear => { self.reset(""); "已清除本次抓包。" }
            Pending::Verify => match self.staged.take().ok_or(CHANGED).and_then(|file| file.publish()) {
                Ok(()) => { self.destination.clear(); SAVED }
                Err(note) => note,
            },
            _ => "",
        };
        self.status = Some(next);
    }

    fn begin(&mut self, action: Pending) -> HeaderOp {
        self.pending = Some(action);
        self.note = "";
        self.ticket = Arc::new(());
        let revision = || self.status.as_ref().unwrap().revision.clone();
        match action {
            Pending::Read | Pending::Poll | Pending::Verify => HeaderOp::Status,
            Pending::Start => {
                let Filter { peer, port, protocol, direction } = self.reviewed.unwrap();
                self.peer.clear();
                self.port.clear();
                self.reviewed_at = None;
                HeaderOp::Start { revision: revision(), peer, port, protocol, direction }
            }
            Pending::Stop => HeaderOp::Stop { revision: revision() },
            Pending::Clear => HeaderOp::Clear { revision: revision() },
            Pending::Export => HeaderOp::Export { revision: revision() },
        }
    }

    fn apply(&mut self, event: Event) -> Option<HeaderOp> {
        if self.reviewed_at.is_some_and(|time| time.elapsed().as_secs() >= 60) {
            self.reset("确认已过期，请重新读取会话并审阅抓包范围。");
            return None;
        }
        let idle = self.phase() == Some(Phase::Idle);
        let active = self.phase() == Some(Phase::Recording);
        match event {
            Event::Cancel if matches!(self.pending, Some(Pending::Export | Pending::Verify)) => {
                self.ticket = Arc::new(());
                self.pending = None;
                self.staged = None;
                self.destination.clear();
                self.note = "已取消，未导出。";
            }
            Event::Cancel => {
                self.reset("已取消。");
                return Some(self.begin(Pending::Read));
            }
            Event::Result(ticket, result) if self.ticket().ptr_eq(&ticket) => {
                if let Some(action) = self.pending {
                    match result {
                        Ok(status) => self.accept(action, status),
                        Err(note) => self.reset(note),
                    }
                }
            }
            Event::Staged(ticket, result) if self.ticket().ptr_eq(&ticket) && self.pending == Some(Pending::Export) => {
                match result {
                    Ok(file) => {
                        self.staged = Some(file);
                        return Some(self.begin(Pending::Verify));
                    }
                    Err(CHANGED) => self.reset(CHANGED),
                    Err(note) => { self.pending = None; self.note = note; }
                }
            }
            Event::Stop if active && matches!(self.pending, None | Some(Pending::Poll)) => return Some(self.begin(Pending::Stop)),
            Event::Clear if (active || self.phase() == Some(Phase::Stopped)) && self.pending != Some(Pending::Clear) => {
                self.staged = None;
                self.destination.clear();
                return Some(self.begin(Pending::Clear));
            }
            _ if self.pending.is_some() => (),
            Event::Read if self.status.is_none() => return Some(self.begin(Pending::Read)),
            Event::Poll if active => return Some(self.begin(Pending::Poll)),
            Event::Review if idle && self.reviewed.is_none() => {
                self.ticket = Arc::new(());
                self.reviewed = Filter::parse(&self.peer, &self.port, self.protocol, self.direction);
                self.reviewed_at = self.reviewed.map(|_| std::time::Instant::now());
                self.note = if self.reviewed.is_none() { INVALID } else { "" };
            }
            Event::Confirm(ticket) if idle && self.reviewed.is_some() && self.ticket().ptr_eq(&ticket) => {
                return Some(self.begin(Pending::Start));
            }
            Event::Destination(path) if self.exportable() => {
                self.ticket = Arc::new(());
                self.destination = path;
                self.note = "";
            }
            Event::Save(ticket) if self.exportable() && self.ticket().ptr_eq(&ticket) => {
                if let Err(note) = private_file::check_path(self.destination.as_ref()) { self.note = note; }
                else { return Some(self.begin(Pending::Export)); }
            }
            edit if idle => {
                match edit {
                    Event::Peer(value) => self.peer = value,
                    Event::Port(value) => self.port = value,
                    Event::Protocol(value) => self.protocol = value,
                    Event::Direction(value) => self.direction = value,
                    _ => return None,
                }
                self.ticket = Arc::new(());
                self.reviewed = None;
                self.reviewed_at = None;
                self.note = "";
            }
            _ => (),
        }
        None
    }

    fn update(&mut self, event: Event, session: &Session) -> Task<Message> {
        let Some(op) = self.apply(event) else { return Task::none() };
        let ticket = self.ticket();
        let export = matches!(op, HeaderOp::Export { .. }).then(|| {
            (self.reviewed.unwrap(), self.status.as_ref().unwrap().packets, PathBuf::from(&self.destination))
        });
        let (tx, rx) = tokio::sync::oneshot::channel();
        if !session.send(Command::Headers(Arc::downgrade(&self.owner), op, tx)) {
            self.reset("服务忙或连接中断，请重新读取当前会话。");
            return Task::none();
        }
        Task::perform(async move {
            let Ok(reply) = rx.await else { return Event::Result(ticket, Err(UNAVAILABLE)) };
            if let Some((filter, packets, target)) = export {
                let current = ticket.clone();
                let result = tokio::task::spawn_blocking(move || stage_reply(reply, filter, packets, target, current))
                    .await.unwrap_or(Err(CHANGED));
                Event::Staged(ticket, result)
            } else {
                Event::Result(ticket, Status::parse(&reply))
            }
        }, Message::TunCapture)
    }

    fn view(&self, connected: bool) -> Column<'_, Message> {
        let send = |event| Some(Message::TunCapture(event));
        let mut body = column![Page::Capture.heading("TUN HEADERS", "当前 TUN 抓包", 20)];
        if !connected {
            body = body.push(title("当前没有已就绪的增强模式会话。", 16))
                .push(caption("此工具不会启动 TUN 或更改接管方式。可在下方抓取隔离样例。"));
        } else if self.pending.is_some() && self.pending != Some(Pending::Poll) {
            let text = match self.pending {
                Some(Pending::Export | Pending::Verify) => "正在核对会话并准备新文件…",
                Some(Pending::Start) => "正在请求抓包…",
                Some(Pending::Stop) => "正在停止…",
                Some(Pending::Clear) => "正在清除…",
                _ => "正在读取当前会话…",
            };
            body = body.push(title(text, 16)).push(action("取消", Tone::Panel, send(Event::Cancel)));
        } else if let Some(status) = &self.status {
            body = body.push(record(row![title(status.label, 18),
                title(format!("{} / 256 包", status.packets), 16)].spacing(16).align_y(Center)));
            if status.phase == Phase::Idle && self.reviewed.is_none() {
                let choice = |label, selected, event| action(label, Tone::PanelChoice(selected), send(event));
                body = body.push(caption("单个对端 IP 与端口（输入已遮挡）。出站从主机进入引擎，入站为返回方向。"))
                    .push(row![input("IPv4 或 IPv6 地址", &self.peer).secure(true).on_input(|s| Message::TunCapture(Event::Peer(s))),
                        input("端口 1–65535", &self.port).secure(true).width(Length::Fixed(164.0))
                            .on_input(|s| Message::TunCapture(Event::Port(s)))].spacing(8))
                    .push(row![choice("TCP", self.protocol == "tcp", Event::Protocol("tcp")),
                        choice("UDP", self.protocol == "udp", Event::Protocol("udp"))].spacing(8))
                    .push(row![choice("出站", self.direction == "out", Event::Direction("out")),
                        choice("入站", self.direction == "in", Event::Direction("in")),
                        choice("双向", self.direction == "both", Event::Direction("both"))].spacing(8))
                    .push(action("审阅抓包范围", Tone::Primary, send(Event::Review)));
            } else if status.phase == Phase::Idle {
                let direction = match self.direction { "in" => "入站", "out" => "出站", _ => "双向" };
                body = body.push(title(format!("仅所填对端 │ {} │ {direction}", self.protocol.to_ascii_uppercase()), 16))
                    .push(caption("请确认有权记录该流量。固定 IP 和传输层包头含双方 IP、端口，不含正文，不解密 TLS。"))
                    .push(caption("最多 60 秒或 256 包，先到即停。请在 60 秒内确认，离开此页将清除未保存的抓包。"))
                    .push(row![action("取消", Tone::Panel, send(Event::Cancel)),
                        action("确认开始抓包", Tone::Primary, send(Event::Confirm(self.ticket())))].spacing(8));
            } else {
                let mut actions = row![].spacing(8);
                if status.phase == Phase::Recording {
                    actions = actions.push(action("停止抓包", Tone::Primary, send(Event::Stop)));
                } else if status.packets == 0 {
                    body = body.push(caption("没有匹配的包，无法导出。请清除后重新选择范围。"));
                }
                body = body.push(actions.push(action("清除抓包", Tone::Panel, send(Event::Clear))))
                    .push(caption("只保留固定包头。离开或清除后，未保存的数据会丢失。"));
                if self.exportable() {
                    let save = (!self.destination.is_empty()).then(|| Message::TunCapture(Event::Save(self.ticket())));
                    body = body.push(caption("PCAP 含 IP 和端口。请在仅本人可访问的私有目录另存新文件，不覆盖已有文件。"))
                        .push(row![input("/…/headers.pcap", &self.destination).secure(true)
                            .on_input(|s| Message::TunCapture(Event::Destination(s))),
                            action("确认导出", Tone::Primary, save)].spacing(8).align_y(Center));
                }
            }
        } else {
            body = body.push(action("读取当前会话", Tone::Panel, send(Event::Read)));
        }
        if !self.note.is_empty() { body = body.push(title(self.note, 15)); }
        let sample = panel(column![Page::Capture.heading("ISOLATED SAMPLE", "隔离样例", 18),
            caption("抓取独立引擎中的一对 DNS 样例包，不读取当前会话。"),
            action("打开隔离样例", Tone::Panel, (self.pending.is_none() && self.reviewed.is_none())
                .then_some(Message::TunCapture(Event::Sample)))]);
        column![panel(body), sample].spacing(16)
    }
}

impl Dashboard {
    fn tun_capture_ready(&self) -> bool {
        self.tun.is_some() && self.sample.takeover.tun_active && self.handoff.idle() && self.listener_running()
    }

    pub(super) fn capture_panel(&self) -> Column<'_, Message> { self.tun_capture.view(self.tun_capture_ready()) }

    pub(super) fn capture_event(&mut self, event: Event) -> Task<Message> {
        if self.page != Page::Capture || self.dns_lab.is_some() { return Task::none(); }
        if matches!(event, Event::Sample) && self.tun_capture.pending.is_none() && self.tun_capture.reviewed.is_none() {
            self.tun_capture = Form::default();
            self.dns_lab = Some(super::dns_lab::Form::default());
            return hub::top();
        }
        if !self.tun_capture_ready() { return Task::none(); }
        self.tun_capture.update(event, self.tun.as_ref().unwrap())
    }
}

#[cfg(test)]
#[path = "tun_capture_tests.rs"]
mod tests;
