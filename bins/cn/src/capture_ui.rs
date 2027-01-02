//! F1 capture. Only the foreground panel can publish a reviewed export.
use super::{request, valid_peer, Action, Error, Phase, Reply, State};
use crate::{
    conversion_ui::{edit_text, new_file_directory, Ink},
    live_cli::LiveClient,
    sync_cli::publish_document,
    tui::{terminal_ui::{query_tail, review_rows}, TitleInk},
};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::{net::IpAddr, thread, time::Duration};

const PROTOCOLS: [&str; 2] = ["tcp", "udp"];
const DIRECTIONS: [&str; 3] = ["out", "in", "both"];

#[derive(Default)]
struct Filter {
    peer: String,
    port: String,
    protocol: usize,
    direction: usize,
    field: usize,
}

impl Filter {
    fn edit(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Tab | KeyCode::Down => self.field = (self.field + 1) % 4,
            KeyCode::BackTab | KeyCode::Up => self.field = (self.field + 3) % 4,
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if self.field >= 2 => {
                if self.field == 2 {
                    self.protocol ^= 1;
                } else {
                    self.direction = (self.direction + if key.code == KeyCode::Left { 2 } else { 1 }) % 3;
                }
            }
            _ if self.field == 0 => { edit_text(&mut self.peer, key.code, ctrl); }
            _ if self.field == 1 => { edit_text(&mut self.port, key.code, ctrl); }
            _ => (),
        }
    }

    fn endpoint(&self) -> Option<(IpAddr, u16)> {
        let peer = self.peer.parse().ok().filter(|p| valid_peer(*p))?;
        if !self.port.bytes().all(|b| b.is_ascii_digit()) { return None; }
        let port = self.port.parse().ok().filter(|&n| n != 0)?;
        Some((peer, port))
    }
}

enum Step {
    Ready,
    Filter,
    Start,
    Clear,
    Destination,
    Review([u64; 2]),
}

enum Operation { Read, Change, Save([u64; 2]) }

struct Pending {
    operation: Operation,
    worker: thread::JoinHandle<Result<Reply, Error>>,
}

struct Panel<'a> {
    client: Option<&'a LiveClient>,
    state: Option<State>,
    pending: Option<Pending>,
    step: Step,
    filter: Filter,
    output: String,
    message: &'static str,
}

enum Navigation { Stay, Sample, Back }

impl<'a> Panel<'a> {
    fn open(client: Option<&'a LiveClient>) -> Self {
        let mut panel = Self {
            client, state: None, pending: None, step: Step::Ready,
            filter: Filter::default(), output: String::new(), message: "",
        };
        panel.send(Action::Status, Operation::Read);
        panel
    }

    fn reset(&mut self, message: &'static str) {
        self.pending = None;
        self.step = Step::Ready;
        self.filter = Filter::default();
        self.output.clear();
        self.message = message;
    }

    fn fail(&mut self, error: Error) {
        self.state = None;
        self.reset(match error {
            Error::Denied => " 需认证 HTTP 连接和主机单独授权。",
            Error::Unavailable => " 当前会话未接入 TUN，可用隔离样例。",
            Error::Conflict => " 会话或抓包已变更，请刷新后重试。",
            Error::Invalid => " 请求被拒绝或响应无效，请刷新。",
            Error::Unconfirmed => " 结果未确认，请检查授权并刷新状态。",
        });
    }

    fn send(&mut self, action: Action, operation: Operation) {
        let Some(client) = self.client.cloned() else {
            self.reset(" 未连接，请使用已授权的本机 HTTP 会话。");
            return;
        };
        self.reset("");
        match thread::Builder::new().spawn(move || {
            // Export replies omit the revision. Check the same stopped recording
            // is still current after receiving the bytes, before handing them off.
            let exporting = match &action {
                Action::Export { revision, .. } => Some(revision.clone()),
                _ => None,
            };
            let reply = request(&client, action)?;
            if let (Some(id), Reply::Exported { packets, .. }) = (exporting, &reply) {
                match request(&client, Action::Status)? {
                    Reply::State(s) if s.revision == id && s.packets == *packets && matches!(s.phase, Phase::Stopped(_)) => (),
                    _ => return Err(Error::Conflict),
                }
            }
            Ok(reply)
        }) {
            Ok(worker) => self.pending = Some(Pending { operation, worker }),
            Err(_) => self.fail(Error::Unconfirmed),
        }
    }

    fn finish(&mut self) {
        let Some(Pending { operation, worker }) = self.pending.take() else { return };
        match worker.join().unwrap_or(Err(Error::Unconfirmed)) {
            Ok(Reply::State(state)) => {
                // A refresh must not silently switch an open panel to a replacement recording.
                if matches!(operation, Operation::Read) && self.state.as_ref().is_some_and(|old| old.revision != state.revision) {
                    self.fail(Error::Conflict);
                    return;
                }
                self.state = Some(state);
            }
            Ok(Reply::Exported { output, bytes, packets }) => {
                let Operation::Save(directory) = operation else { return };
                if !self.state.as_ref().is_some_and(|s| matches!(s.phase, Phase::Stopped(_)) && s.packets == packets) {
                    self.fail(Error::Conflict);
                    return;
                }
                self.message = if publish_document(&output, &bytes, directory).is_ok() {
                    " 已新建 PCAP 文件，仍可清空内存记录。"
                } else {
                    " 无法确认写入，请检查目录并换用新路径。"
                };
            }
            Err(error) => self.fail(error),
        }
    }

    fn phase(&self) -> Option<Phase> { self.state.as_ref().map(|s| s.phase) }

    fn lines(&self, w: usize, h: usize) -> (Vec<(Ink, String)>, bool) {
        let mut lines = vec![
            (Ink::Title(TitleInk::Diagnostics), " // CAPTURE │ 抓包".into()),
            (Ink::Text, " 当前 TUN │ 仅本机会话，不开启 VPN".into()),
            (Ink::Detail, " 含 IP 和端口，仅固定包头，不含正文。".into()),
            (Ink::Detail, " 最多 60 秒或 256 包，先到即停。".into()),
        ];
        if let Some(state) = &self.state {
            let name = match state.phase {
                Phase::Idle => "未开始",
                Phase::Recording => "抓包中",
                Phase::Stopped("timeout") => "已停止 / 已超时",
                Phase::Stopped("limit") => "已停止 / 已达上限",
                Phase::Stopped(_) => "已停止",
            };
            lines.push((Ink::Text, format!(" {name} │ {} / 256 包", state.packets)));
        }
        let mut fits = w >= 44 && h >= 12;
        if let Some(job) = &self.pending {
            let msg = match job.operation {
                Operation::Read => " 正在读取状态…  Esc 返回",
                Operation::Change => " 操作已提交，正在确认结果…",
                Operation::Save(_) => " 正在读取包头…  Esc 取消导出",
            };
            lines.push((Ink::Detail, msg.into()));
        } else {
            if !self.message.is_empty() { lines.push((Ink::Detail, self.message.into())); }
            match self.step {
                Step::Ready => {
                    match self.phase() {
                        Some(Phase::Idle) => lines.push((Ink::Focus, " c 设置范围并预览".into())),
                        Some(Phase::Recording) => {
                            lines.push((Ink::Focus, " p 停止  x 停止并清空".into()));
                            lines.push((Ink::Detail, " 离开不会停止，将继续至上限。".into()));
                        }
                        Some(Phase::Stopped(_)) => {
                            let text = if self.state.as_ref().is_some_and(|s| s.packets > 0) {
                                " s 另存 PCAP  x 清空"
                            } else { " 没有匹配的包，无法导出。x 清空" };
                            lines.push((Ink::Focus, text.into()));
                        }
                        None => {
                            lines.push((Ink::Detail, " 主机需允许 --allow-tun-capture。".into()));
                            lines.push((Ink::Detail, " 可返回后用 F11 进行隔离自测。".into()));
                        }
                    }
                    lines.push((Ink::Help, " d 隔离样例抓取  r 刷新状态  Esc 返回".into()));
                }
                Step::Filter => {
                    let f = &self.filter;
                    for (i, row) in [
                        format!(" 对端 IP │ 已输入 {} 字符", f.peer.chars().count()),
                        format!(" 对端端口 │ 已输入 {} 字符", f.port.chars().count()),
                        format!(" 协议 │ {}", PROTOCOLS[f.protocol]),
                        format!(" 方向 │ {}  out 主机→引擎  in 回程", DIRECTIONS[f.direction]),
                    ].into_iter().enumerate() {
                        lines.push((if i == f.field { Ink::Focus } else { Ink::Text }, row));
                    }
                    lines.push((Ink::Help, " Tab 换项  ←/→ 切换  Ctrl+U 清空".into()));
                    lines.push((Ink::Help, " 输入不回显  Enter 预览  Esc 取消".into()));
                }
                Step::Start => {
                    let f = &self.filter;
                    lines.push((Ink::Text, format!(" 单一对端（隐藏）│ {} / {}", PROTOCOLS[f.protocol], DIRECTIONS[f.direction])));
                    lines.push((Ink::Detail, " out 主机→引擎  in 回程  both 双向".into()));
                    lines.push((Ink::Detail, " 只记录你有权采集的流量。".into()));
                    lines.push((Ink::Focus, " [y] 确认开始抓包  [Esc] 取消".into()));
                }
                Step::Clear => {
                    lines.push((Ink::Text, " 停止并丢弃本次内存记录，无法恢复。".into()));
                    lines.push((Ink::Focus, " [y] 确认清空  [Esc] 取消".into()));
                }
                Step::Destination => {
                    let tail = query_tail(&self.output, w.saturating_sub(16));
                    lines.push((Ink::Focus, format!(" 新文件 │ {tail}_")));
                    lines.push((Ink::Detail, " 选择私人目录，仅新建，不覆盖。".into()));
                    lines.push((Ink::Help, " Enter 预览  Ctrl+U 清空路径  Esc 取消".into()));
                }
                Step::Review(_) => {
                    if let Some(rows) = review_rows(&format!(" 另存 PCAP │ {}", self.output), w, h.saturating_sub(lines.len() + 1)) {
                        lines.extend(rows.into_iter().map(|s| (Ink::Text, s)));
                        lines.push((Ink::Focus, " [y] 确认新建  [Esc] 取消导出".into()));
                    } else { fits = false; }
                }
            }
        }
        if !fits || lines.len() > h {
            fits = false;
            lines.truncate(1);
            lines.push((Ink::Detail, " 请扩大终端，Esc 取消".into()));
            lines.truncate(h);
        }
        (lines, fits)
    }

    fn key(&mut self, key: KeyEvent, fits: bool) -> Navigation {
        if key.kind != KeyEventKind::Press { return Navigation::Stay; }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c' | 'C')) {
            if self.pending.as_ref().is_some_and(|job| matches!(job.operation, Operation::Change)) { return Navigation::Stay; }
            return Navigation::Back;
        }
        if key.code == KeyCode::Esc {
            if let Some(job) = &self.pending {
                match job.operation {
                    Operation::Change => return Navigation::Stay,
                    Operation::Read => return Navigation::Back,
                    Operation::Save(_) => self.reset(" 已取消导出"),
                }
            } else if matches!(self.step, Step::Ready) {
                return Navigation::Back;
            } else {
                self.reset(" 已取消操作");
            }
            return Navigation::Stay;
        }
        if !fits { return Navigation::Stay; }
        if let Some(job) = &self.pending {
            // A background refresh must not swallow a user's stop/clear key.
            if matches!(job.operation, Operation::Read) && self.phase() == Some(Phase::Recording)
                && matches!(key.code, KeyCode::Char('p' | 'x')) {
                self.pending = None;
            } else { return Navigation::Stay; }
        }
        let approve = key.code == KeyCode::Char('y') && key.modifiers.is_empty();
        if matches!(self.step, Step::Ready) && key.modifiers.is_empty() {
            match key.code {
                KeyCode::Char('r') => {
                    self.send(Action::Status, Operation::Read);
                    return Navigation::Stay;
                }
                KeyCode::Char('d') => return Navigation::Sample,
                _ => (),
            }
        }
        if !approve && matches!(self.step, Step::Start | Step::Clear | Step::Review(_)) {
            self.reset(" 已取消操作");
            return Navigation::Stay;
        }
        let Some(state) = &self.state else { return Navigation::Stay };
        match self.step {
            Step::Ready if key.modifiers.is_empty() => match key.code {
                KeyCode::Char('c') if state.phase == Phase::Idle => {
                    self.step = Step::Filter;
                    self.message = " 单一数值 IP，端口 1–65535。";
                }
                KeyCode::Char('p') if state.phase == Phase::Recording => {
                    self.send(Action::Stop { revision: state.revision.clone() }, Operation::Change);
                }
                KeyCode::Char('x') if state.phase != Phase::Idle => {
                    self.message = "";
                    self.step = Step::Clear;
                }
                KeyCode::Char('s') if matches!(state.phase, Phase::Stopped(_)) && state.packets > 0 => {
                    self.step = Step::Destination;
                    self.message = " 输入新文件路径（.pcap）。";
                }
                _ => (),
            },
            Step::Filter if key.code == KeyCode::Enter => {
                if self.filter.endpoint().is_some() {
                    self.step = Step::Start;
                    self.message = "";
                } else { self.message = " 请输入单一数值 IP 和 1–65535 端口。"; }
            }
            Step::Filter => self.filter.edit(key),
            Step::Start if approve => {
                let Some((peer, port)) = self.filter.endpoint() else { return Navigation::Stay };
                self.send(Action::Start {
                    revision: state.revision.clone(), peer, port,
                    protocol: PROTOCOLS[self.filter.protocol].into(),
                    direction: DIRECTIONS[self.filter.direction].into(),
                }, Operation::Change);
            }
            Step::Clear if approve => self.send(Action::Clear { revision: state.revision.clone() }, Operation::Change),
            Step::Destination if key.code == KeyCode::Enter && !self.output.is_empty() => {
                match new_file_directory(&self.output) {
                    Ok(id) => { self.step = Step::Review(id); self.message = ""; }
                    Err(msg) => self.message = msg,
                }
            }
            Step::Destination => { edit_text(&mut self.output, key.code, ctrl); }
            Step::Review(id) if approve => {
                self.send(Action::Export { revision: state.revision.clone(), output: self.output.as_str().into() }, Operation::Save(id));
            }
            _ => (),
        }
        Navigation::Stay
    }
}

pub(crate) fn run(client: Option<&LiveClient>, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
    // Treat a multiline paste as input, never as a sequence of consent keys.
    #[cfg(unix)]
    struct PasteGuard;
    #[cfg(unix)]
    impl Drop for PasteGuard {
        fn drop(&mut self) {
            let _ = crossterm::execute!(std::io::stdout(), event::DisableBracketedPaste);
        }
    }
    #[cfg(unix)]
    let _paste = {
        crossterm::execute!(std::io::stdout(), event::EnableBracketedPaste).map_err(|e| e.to_string())?;
        PasteGuard
    };
    let mut panel = Panel::open(client);
    loop {
        let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let w = usize::from(cols.saturating_sub(1));
        let (lines, fits) = panel.lines(w, usize::from(rows.saturating_sub(1)));
        draw(&lines, w)?;
        if let Some(job) = &panel.pending {
            // Drain cancellation first, even when the reply arrived during a repaint.
            while !job.worker.is_finished() {
                if event::poll(Duration::from_millis(40)).map_err(|e| e.to_string())? { break; }
            }
            if job.worker.is_finished() && !event::poll(Duration::ZERO).map_err(|e| e.to_string())? {
                panel.finish();
                continue;
            }
        } else if matches!(panel.step, Step::Ready) && panel.phase() == Some(Phase::Recording)
            && !event::poll(Duration::from_secs(1)).map_err(|e| e.to_string())? {
            panel.send(Action::Status, Operation::Read);
            continue;
        }
        let event = event::read().map_err(|e| e.to_string())?;
        if matches!(panel.step, Step::Start | Step::Clear | Step::Review(_)) &&
            (matches!(event, Event::Resize(..) | Event::FocusLost | Event::Paste(_)) || crossterm::terminal::size().ok() != Some((cols, rows))) {
            panel.reset(" 预览已取消，请重新确认。");
            continue;
        }
        if let Event::Paste(text) = &event {
            if fits && !text.chars().any(char::is_control) {
                let dest = match panel.step {
                    Step::Filter if panel.filter.field == 0 => Some(&mut panel.filter.peer),
                    Step::Filter if panel.filter.field == 1 => Some(&mut panel.filter.port),
                    Step::Destination => Some(&mut panel.output),
                    _ => None,
                };
                if let Some(dest) = dest.filter(|s| s.len() + text.len() <= 4096) { dest.push_str(text); }
            }
            continue;
        }
        let Event::Key(key) = event else { continue };
        match panel.key(key, fits) {
            Navigation::Stay => (),
            Navigation::Back => return Ok(()),
            Navigation::Sample => {
                crate::dns_lab_ui::sample(&mut draw)?;
                panel = Panel::open(client);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_dataplane::{
        controller::{ControllerConfig, HttpControllerServer},
        runtime::ProxyRuntime,
        tun::UserspaceTunEngine,
        NetworkScope,
    };

    fn press(panel: &mut Panel<'_>, code: KeyCode) {
        panel.key(KeyEvent::new(code, KeyModifiers::NONE), true);
    }

    fn type_text(panel: &mut Panel<'_>, text: &str) {
        for c in text.chars() { press(panel, KeyCode::Char(c)); }
    }

    fn review_start(panel: &mut Panel<'_>) {
        type_text(panel, "c192.0.2.53");
        press(panel, KeyCode::Tab);
        type_text(panel, "5353");
        press(panel, KeyCode::Tab);
        press(panel, KeyCode::Right);
        press(panel, KeyCode::Enter);
        assert!(matches!(panel.step, Step::Start));
        let (lines, fits) = panel.lines(47, 15);
        let id = panel.state.as_ref().unwrap().revision.as_str();
        assert!(fits && lines.iter().any(|(_, s)| s.contains("udp / out")));
        assert!(lines.iter().all(|(_, s)| !s.contains("192.0.2.53") && !s.contains("5353") && !s.contains(id)));
        assert!(!panel.lines(30, 8).1);
    }

    fn save(panel: &mut Panel<'_>, path: &std::path::Path) {
        type_text(panel, "s");
        type_text(panel, path.to_str().unwrap());
        press(panel, KeyCode::Enter);
        assert!(matches!(panel.step, Step::Review(_)));
    }

    #[test]
    fn capture_peer_requires_a_single_numeric_address_and_nonzero_port() {
        let mut filter = Filter { port: "65535".into(), ..Filter::default() };
        for peer in ["", "host.test", "0.0.0.0", "::", "ff02::1", "::ffff:224.0.0.1", "192.0.2.1/32", "192.0.2.1:80", "255.255.255.255"] {
            filter.peer = peer.into();
            assert!(filter.endpoint().is_none());
        }
        filter.peer = "2001:db8::1".into();
        assert!(filter.endpoint().is_some());
        for port in ["", "0", "65536", " 53", "+53", "1-80"] {
            filter.port = port.into();
            assert!(filter.endpoint().is_none());
        }
    }

    #[test]
    fn capture_cannot_use_control_or_unauthenticated_http_even_for_clear() {
        let addr = "127.0.0.1:1".parse().unwrap();
        for client in [
            LiveClient::ControlSocket(addr),
            LiveClient::HttpController { addr, secret: None },
            LiveClient::HttpController { addr, secret: Some("  ".into()) },
            LiveClient::HttpController { addr, secret: Some("bad\r\nheader".into()) },
        ] {
            let mut panel = Panel::open(Some(&client));
            panel.finish();
            type_text(&mut panel, "xyscp");
            assert!(panel.state.is_none() && panel.pending.is_none() && matches!(panel.step, Step::Ready));
            let clear = Action::Clear { revision: "00000000-0000-0000-0000-000000000000".into() };
            assert!(matches!(request(&client, clear), Err(Error::Denied)));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f1_tun_consent_stop_no_clobber_cancel_clear_and_session_revocation() {
        let profile = cn_ir::clash::import_clash_yaml("rules: ['MATCH,REJECT']").unwrap();
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        runtime.set_network_scope(NetworkScope::LoopbackSandbox);
        let engine = UserspaceTunEngine::start(runtime.clone(), 1500, &tokio::runtime::Handle::current()).unwrap();
        let secret = Some("local-fixture".to_owned());
        let server = HttpControllerServer::bind("127.0.0.1:0".parse().unwrap(), runtime.clone(), ControllerConfig {
            secret: secret.clone(), allow_tun_capture: true, ..Default::default()
        }).await.unwrap();
        let client = LiveClient::HttpController { addr: server.local_addr().unwrap(), secret };
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::spawn(server.serve(async move { let _ = rx.await; }));
        let mut panel = Panel::open(Some(&client));
        panel.finish();
        assert!(panel.phase() == Some(Phase::Idle));
        review_start(&mut panel);
        press(&mut panel, KeyCode::Esc);
        type_text(&mut panel, "y");
        assert!(panel.pending.is_none());
        review_start(&mut panel);
        panel.key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL), true);
        assert!(panel.pending.is_none() && matches!(panel.step, Step::Ready));
        review_start(&mut panel);
        panel.key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE), false);
        assert!(panel.pending.is_none());
        type_text(&mut panel, "y");
        panel.finish();
        assert!(panel.phase() == Some(Phase::Recording));
        type_text(&mut panel, "p");
        panel.finish();
        type_text(&mut panel, "s");
        assert!(matches!(panel.step, Step::Ready) && panel.phase() == Some(Phase::Stopped("user")));
        type_text(&mut panel, "xy");
        panel.finish();
        assert!(panel.phase() == Some(Phase::Idle));
        review_start(&mut panel);
        type_text(&mut panel, "y");
        panel.finish();
        // Input goes only to the in-memory queue. The reject policy opens no socket.
        let mut packet = [0u8; 32];
        packet[0] = 0x45;
        packet[3] = 32;
        packet[8..10].copy_from_slice(&[64, 17]);
        packet[12..20].copy_from_slice(&[192, 0, 2, 2, 192, 0, 2, 53]);
        packet[20..26].copy_from_slice(&[0xc0, 1, 0x14, 0xe9, 0, 12]);
        packet[28..].copy_from_slice(b"body");
        let mut sum = packet[..20].chunks_exact(2).map(|p| u32::from(u16::from_be_bytes([p[0], p[1]]))).sum::<u32>();
        while sum > 65535 { sum = (sum >> 16) + (sum & 65535); }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        engine.send_packet(&packet).unwrap();
        type_text(&mut panel, "s");
        assert!(matches!(panel.step, Step::Ready));
        type_text(&mut panel, "p");
        panel.finish();
        assert!(panel.phase() == Some(Phase::Stopped("user")) && panel.state.as_ref().unwrap().packets == 1);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("headers.pcap");
        save(&mut panel, &path);
        type_text(&mut panel, "y");
        press(&mut panel, KeyCode::Esc);
        panel.finish();
        assert!(!path.exists());
        save(&mut panel, &path);
        std::fs::write(&path, b"reserved").unwrap();
        type_text(&mut panel, "y");
        panel.finish();
        assert!(std::fs::read(&path).unwrap().as_slice() == b"reserved");
        std::fs::remove_file(&path).unwrap();
        save(&mut panel, &path);
        type_text(&mut panel, "y");
        panel.finish();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() == 68 && bytes[40..] == packet[..28] && bytes[36..40] == 32u32.to_le_bytes());
        std::fs::remove_file(&path).unwrap();
        type_text(&mut panel, "x");
        press(&mut panel, KeyCode::Esc);
        save(&mut panel, &path);
        engine.on_memory_warning().unwrap();
        type_text(&mut panel, "y");
        panel.finish();
        assert!(!path.exists() && panel.state.is_none());
        type_text(&mut panel, "r");
        panel.finish();
        review_start(&mut panel);
        let replacement = UserspaceTunEngine::start(runtime.clone(), 1500, &tokio::runtime::Handle::current()).unwrap();
        type_text(&mut panel, "y");
        panel.finish();
        assert!(panel.state.is_none());
        type_text(&mut panel, "r");
        panel.finish();
        assert!(panel.phase() == Some(Phase::Idle));
        drop(replacement);
        type_text(&mut panel, "r");
        panel.finish();
        assert!(panel.state.is_none() && panel.message.contains("未接入 TUN"));
        tx.send(()).unwrap();
        worker.await.unwrap().unwrap();
    }
}
