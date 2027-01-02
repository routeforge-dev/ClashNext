//! Test tools and the isolated DNS fixture used by the separate sample recorder.
use crate::{
    conversion_ui::{edit_text, new_file_directory, Ink},
    live_cli::{block_on_cli, LiveClient},
    tui::{terminal_ui::{query_tail, review_rows, Link}, TitleInk},
};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use std::{net::Ipv4Addr, path::Path, thread, time::Duration};

struct Report {
    address: Ipv4Addr,
    elapsed_us: u64,
    packets: u64,
    pcap: Option<Vec<u8>>,
}

fn test(fake_ip: bool, capture: bool) -> Option<Report> {
    let value = cn_dataplane::dns_lab::run(fake_ip, capture);
    let mode = if fake_ip { "fake-ip" } else { "redir-host" };
    let packets = value["packets"].as_u64()?;
    let expected = if capture { 2 } else { 0 };
    if value["status"] != "ok" || value["mode"] != mode || packets != expected {
        return None;
    }
    Some(Report {
        address: value["address"].as_str()?.parse().ok()?,
        elapsed_us: value["elapsed_us"].as_u64()?,
        packets,
        pcap: if capture { Some(hex::decode(value["pcap_hex"].as_str()?).ok()?) } else { None },
    })
}

enum Step {
    Ready,
    Consent,
    Running(thread::JoinHandle<Option<Report>>),
    Destination,
    Review([u64; 2]),
}

pub(crate) fn run(client: Option<&LiveClient>, draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<Link, String> {
    panel(client, false, draw)
}

pub(crate) fn sample(draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
    panel(None, true, draw).map(|_| ())
}

fn trace(client: &LiveClient, target: &str) -> String {
    let Ok(Ok(report)) = block_on_cli(client.trace_typed(Some(target), None, Some(443), Some("tcp"), None, None)) else {
        return " 无法读取路径，请检查连接。".into();
    };
    let action = match report.final_action.as_deref() {
        Some("direct") => "直连",
        Some("proxy") => "代理",
        Some("reject" | "reject_drop") => "拒绝",
        _ => return " 无法确定路径，请检查目标。".into(),
    };
    if report.error.is_some() || report.origin != "live_runtime" { return " 路由查询失败。".into(); }
    let rule = match report.rule_step {
        Some(r) if r.status == "bypassed_by_mode" => "由模式绕过".to_owned(),
        Some(r) => match r.rule_index {
            Some(index) => {
                let kind = r.kind.as_deref().filter(|s| s.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')).unwrap_or("");
                format!("索引 {index} {kind}")
            }
            None => "未匹配".into(),
        },
        None => "未确认".into(),
    };
    format!(" 规则{rule} │ 策略组 {} 跳 │ {action}", report.group_hops.len())
}

fn panel(client: Option<&LiveClient>, sample: bool, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<Link, String> {
    let mut fake_ip = false;
    let mut step = Step::Ready;
    let mut report: Option<Report> = None;
    let mut output = String::new();
    let mut message = if sample { " 仅本次授权，默认不抓包。" } else { " 隔离自测不抓包。" };
    let mut route = None::<String>;
    let mut result = None::<String>;
    loop {
        let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let (w, h) = (usize::from(cols.saturating_sub(1)), usize::from(rows.saturating_sub(1)));
        let mut fits = w >= 42 && h >= 12;
        let modes = if fake_ip { " Redir-Host  [Fake-IP]" } else { "[Redir-Host]  Fake-IP" };
        let title = if sample { " // SAMPLE │ 隔离样例抓取" } else { " // TEST │ 测试" };
        let mut lines = vec![(Ink::Title(TitleInk::Diagnostics), title.into())];
        if let Some(target) = &mut route {
            lines.push((Ink::Text, " 路径测试 │ TCP 443 / 当前路由策略".into()));
            lines.push((Ink::Detail, " 仅查询策略，不发起实际连接。".into()));
            lines.push((Ink::Detail, " 本页不探测系统跳点。逐跳需系统授权：".into()));
            lines.push((Ink::Help, " cn test path NODE --profile FILE".into()));
            lines.push((Ink::Focus, format!(" 域名或 IP │ 已输入 {} 字符", target.chars().count())));
            if let Some(text) = &result { lines.push((Ink::Text, text.clone())); }
            lines.push((Ink::Help, " Enter 查询  Ctrl+U 清空  Esc 返回".into()));
            lines.truncate(h);
            draw(&lines, w)?;
            let Event::Key(key) = event::read().map_err(|e| e.to_string())? else { continue };
            if key.kind != KeyEventKind::Press { continue; }
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            match key.code {
                KeyCode::Esc => { route = None; result = None; }
                KeyCode::Char('c' | 'C') if ctrl => return Ok(Link::Back),
                KeyCode::Enter if fits && !target.trim().is_empty() => {
                    result = client.map(|c| trace(c, target.trim()));
                }
                _ => { if edit_text(target, key.code, ctrl) { result = None; } }
            }
            continue;
        }
        if client.is_some() {
            lines.push((Ink::Help, " b 主动连通性 │ 批量测速、出口与报告".into()));
            lines.push((Ink::Help, " t 测速当前节点或组（发送探测请求）".into()));
            lines.push((Ink::Help, " a 自动组测速 │ 查看、授权或停止".into()));
            lines.push((Ink::Help, " p 路径测试  r 查看策略规则".into()));
        } else if !sample {
            lines.push((Ink::Detail, " 连接后还可测速、查询路径和策略。".into()));
        }
        lines.push((Ink::Detail, " DNS 解析 │ 仅本地隔离自测，不改配置。".into()));
        lines.push((if matches!(step, Step::Ready) { Ink::Focus } else { Ink::Text }, format!(" 模式 │ {modes}")));
        let pcap = report.as_ref().and_then(|r| r.pcap.as_deref());
        if let Some(r) = &report {
            lines.push((Ink::Text, format!(" 解析地址 │ {}", r.address)));
            lines.push((Ink::Text, format!(" 耗时 {} µs │ 包数 {}", r.elapsed_us, r.packets)));
        }
        match step {
            Step::Ready => {
                lines.push((Ink::Detail, message.into()));
                lines.push((Ink::Help, " Tab 或 ←/→ 切换解析模式  Esc 返回".into()));
                let action = if sample { " c 抓取隔离样例" } else { " Enter 测试不抓包" };
                lines.push((Ink::Help, action.into()));
                if pcap.is_some() {
                    lines.push((Ink::Help, " s 另存 PCAP  x 清空".into()));
                } else if report.is_some() {
                    lines.push((Ink::Help, " x 清空".into()));
                }
            }
            Step::Consent => {
                lines.push((Ink::Detail, " 仅抓取隔离引擎的 DNS 请求与响应。".into()));
                lines.push((Ink::Detail, " 含样例正文，另存时才写入文件。".into()));
                lines.push((Ink::Focus, " [y] 同意抓取样例  [Esc] 取消".into()));
            }
            Step::Running(_) => {
                lines.push((Ink::Detail, " 正在进行本地自测…".into()));
                lines.push((Ink::Help, " Esc 取消  x 清空".into()));
            }
            Step::Destination => {
                let tail = query_tail(&output, w.saturating_sub(15));
                let prefix = if tail.len() < output.len() { "…" } else { "" };
                lines.push((Ink::Focus, format!(" 新文件 │ {prefix}{tail}_")));
                lines.push((Ink::Detail, message.into()));
                lines.push((Ink::Help, " Enter 预览  Ctrl+U 清空路径  Esc 取消".into()));
            }
            Step::Review(_) => {
                if let Some(parts) = review_rows(&format!(" 另存 PCAP │ {output}"), w, h.saturating_sub(lines.len() + 1)) {
                    lines.extend(parts.into_iter().map(|s| (Ink::Text, s)));
                    lines.push((Ink::Focus, " [y] 确认新建  [Esc] 取消导出".into()));
                } else {
                    fits = false;
                }
            }
        }
        if !fits {
            lines.truncate(1);
            lines.push((Ink::Detail, "请扩大终端，Esc 取消".into()));
            lines.truncate(h);
        }
        draw(&lines, w)?;

        // Only the current handle can deliver a result. Cancel drops it; even a late
        // completion cannot populate a newer test or publish a file.
        if let Step::Running(worker) = step {
            while !worker.is_finished() {
                if event::poll(Duration::from_millis(40)).map_err(|e| e.to_string())? { break; }
            }
            if worker.is_finished() {
                report = worker.join().ok().flatten();
                message = if report.is_some() { " 自测成功" } else { " 自测失败，请重试。" };
                step = Step::Ready;
                continue;
            }
            step = Step::Running(worker);
        }
        let event = event::read().map_err(|e| e.to_string())?;
        if matches!(step, Step::Review(_) | Step::Consent) && (matches!(event, Event::Resize(..) | Event::FocusLost | Event::Paste(_))
            || crossterm::terminal::size().ok() != Some((cols, rows))) {
            step = if matches!(step, Step::Review(_)) { Step::Destination } else { Step::Ready };
            message = " 预览已取消，请重新确认。";
            continue;
        }
        if let Event::Paste(text) = &event {
            if fits && matches!(step, Step::Destination) && output.len() + text.len() <= 4096 && !text.chars().any(char::is_control) {
                output.push_str(text);
            }
            continue;
        }
        let Event::Key(key) = event else { continue; };
        if key.kind != KeyEventKind::Press { continue; }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c' | 'C')) { return Ok(Link::Back); }
        if key.code == KeyCode::Esc {
            message = match step {
                Step::Ready => return Ok(Link::Back),
                Step::Running(_) => " 已取消自测",
                Step::Consent => " 已取消抓包",
                Step::Destination | Step::Review(_) => " 已取消导出",
            };
            output.clear();
            step = Step::Ready;
            continue;
        }
        if !fits { continue; }
        let approve = key.code == KeyCode::Char('y') && key.modifiers.is_empty();
        if let Some(client) = client.filter(|_| matches!(step, Step::Ready) && key.modifiers.is_empty()) {
            match key.code {
                KeyCode::Char('b') => { crate::live_cli::batch::ui::run(client, &mut draw)?; continue; }
                KeyCode::Char('a') => { crate::network_ui::run(client, None, &mut draw)?; continue; }
                KeyCode::Char('t') => return Ok(Link::Probe),
                KeyCode::Char('r') => return Ok(Link::Rules),
                KeyCode::Char('p') => { route = Some(String::new()); continue; }
                _ => (),
            }
        }
        match step {
            Step::Destination => {
                if key.code == KeyCode::Enter && !output.is_empty() {
                    match new_file_directory(&output) {
                        Ok(directory) => step = Step::Review(directory),
                        Err(error) => message = error,
                    }
                } else if edit_text(&mut output, key.code, ctrl) {
                    message = " 仅新建文件，不覆盖已有文件。";
                }
            }
            Step::Review(directory) if approve => {
                if let Some(data) = pcap {
                    if crate::sync_cli::publish_document(Path::new(&output), data, directory).is_ok() {
                        message = " 已新建 PCAP 文件";
                        output.clear();
                        step = Step::Ready;
                    } else {
                        message = " 无法确认写入，请检查目录并换用新路径。";
                        step = Step::Destination;
                    }
                }
            }
            Step::Ready | Step::Running(_) if key.code == KeyCode::Char('x') => {
                report = None;
                message = if sample { " 已清空样例抓包" } else { " 已清空自测结果" };
                step = Step::Ready;
            }
            Step::Ready if matches!(key.code, KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')) => {
                fake_ip = !fake_ip;
                report = None;
                message = if sample { " 仅本次授权，默认不抓包。" } else { " 隔离自测不抓包。" };
            }
            Step::Ready if key.code == KeyCode::Char('s') && pcap.is_some() => {
                message = " 输入新文件路径（.pcap）。";
                step = Step::Destination;
            }
            Step::Ready if sample && key.code == KeyCode::Char('c') => step = Step::Consent,
            Step::Ready | Step::Consent => {
                let capture = sample && matches!(step, Step::Consent);
                let start = if sample { capture && approve } else { key.code == KeyCode::Enter };
                if !start { continue; }
                report = None;
                step = match thread::Builder::new().spawn(move || test(fake_ip, capture)) {
                    Ok(worker) => Step::Running(worker),
                    Err(_) => {
                        message = " 无法启动自测，请重试。";
                        Step::Ready
                    }
                };
            }
            _ => {}
        }
    }
}
