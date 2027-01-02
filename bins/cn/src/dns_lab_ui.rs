//! Local DNS self-test shared by the inline picker and dashboard. No live controller is involved.
use crate::{
    conversion_ui::{edit_text, new_file_directory, Ink},
    tui::{terminal_ui::{query_tail, review_rows}, TitleInk},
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

pub(crate) fn run(mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
    let mut fake_ip = false;
    let mut step = Step::Ready;
    let mut report: Option<Report> = None;
    let mut output = String::new();
    let mut message = " 尚未测试，默认不抓包。";
    loop {
        let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let (w, h) = (usize::from(cols.saturating_sub(1)), usize::from(rows.saturating_sub(1)));
        let mut fits = w >= 42 && h >= 12;
        let modes = if fake_ip { " Redir-Host  [Fake-IP]" } else { "[Redir-Host]  Fake-IP" };
        let mut lines = vec![
            (Ink::Title(TitleInk::Dns), " // DNS │ 测试与抓包".into()),
            (Ink::Text, " 普通功能 │ 路由选择：规则 / 全局 / 直连".into()),
            (Ink::Text, " 增强功能 │ TUN 接管与 DNS 解析相互独立".into()),
            (Ink::Detail, " 仅本地隔离自测，不读取或更改当前配置。".into()),
            (Ink::Detail, " 不抓系统流量，不测试真实出口。".into()),
            (if matches!(step, Step::Ready) { Ink::Focus } else { Ink::Text },
             format!(" 增强 DNS │ {modes}")),
        ];
        let pcap = report.as_ref().and_then(|r| r.pcap.as_deref());
        if let Some(r) = &report {
            lines.push((Ink::Text, format!(" 解析地址 │ {}", r.address)));
            lines.push((Ink::Text, format!(" 耗时 {} µs │ 包数 {}", r.elapsed_us, r.packets)));
        }
        match step {
            Step::Ready => {
                lines.push((Ink::Detail, message.into()));
                lines.push((Ink::Help, " Tab 或 ←/→ 切换解析模式  Esc 返回".into()));
                lines.push((Ink::Help, " Enter 测试不抓包  c 测试并抓包".into()));
                if pcap.is_some() {
                    lines.push((Ink::Help, " s 另存 PCAP  x 清空".into()));
                } else if report.is_some() {
                    lines.push((Ink::Help, " x 清空".into()));
                }
            }
            Step::Consent => {
                lines.push((Ink::Detail, " 仅抓取本次自测的 DNS 请求与响应。".into()));
                lines.push((Ink::Detail, " 仅保存在内存，另存时才写入文件。".into()));
                lines.push((Ink::Focus, " [y] 同意抓包并测试  [Esc] 取消".into()));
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
        if matches!(step, Step::Review(_)) && (matches!(event, Event::Resize(..))
            || crossterm::terminal::size().ok() != Some((cols, rows))) {
            step = Step::Destination;
            message = " 窗口已调整，请重新预览。";
            continue;
        }
        let Event::Key(key) = event else { continue; };
        if key.kind != KeyEventKind::Press { continue; }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c' | 'C')) { return Ok(()); }
        if key.code == KeyCode::Esc {
            message = match step {
                Step::Ready => return Ok(()),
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
                message = " 已清空自测结果与抓包";
                step = Step::Ready;
            }
            Step::Ready if matches!(key.code, KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')) => {
                fake_ip = !fake_ip;
                report = None;
                message = " 尚未测试，默认不抓包。";
            }
            Step::Ready if key.code == KeyCode::Char('s') && pcap.is_some() => {
                message = " 输入新文件路径（.pcap）。";
                step = Step::Destination;
            }
            Step::Ready if key.code == KeyCode::Char('c') => step = Step::Consent,
            Step::Ready | Step::Consent => {
                let capture = matches!(step, Step::Consent);
                let start = if capture { approve } else { key.code == KeyCode::Enter };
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
