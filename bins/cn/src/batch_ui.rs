//! Shared F11 panel. Only the status response can advance progress or stop a run.
use super::{change, report, save, status, LiveClient, Page, Start, INPUT, PAGE, STALE_NETWORK};
use crate::{
    conversion_ui::{edit_text, new_file_directory, Ink},
    tui::{terminal_ui::{query_tail, review_rows}, TitleInk},
};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use serde_json::{json, Value};
use std::{path::Path, time::Duration};

type Rows = Vec<(Ink, String)>;
const LABELS: [&str; 4] = ["节点名或 DIRECT", "测试 URL", "出口 URL（可空）", "超时 ms（默认 5000）"];

enum Step {
    Ready,
    Edit(usize),
    Begin(Value),
    Clear,
    Detail(usize),
    Report(Value),
    Output,
    Publish([u64; 2]),
}

#[derive(Default)]
struct Draft {
    all: bool,
    fields: [String; 4],
    reveal: bool,
    output: String,
}

impl Draft {
    fn begin(&self, revision: &str) -> Result<Value, &'static str> {
        let [node, url, exit, timeout] = &self.fields;
        Start {
            target: (!self.all).then_some(node.as_str()),
            url,
            exit_url: (!exit.is_empty()).then_some(exit.as_str()),
            timeout_ms: if timeout.is_empty() { 5000 } else { timeout.parse().map_err(|_| INPUT)? },
        }.body(revision)
    }

    fn field(&mut self, step: &Step) -> Option<&mut String> {
        match step {
            Step::Edit(i) => Some(&mut self.fields[*i]),
            Step::Output => Some(&mut self.output),
            _ => None,
        }
    }
}

fn wrap(lines: &mut Rows, text: &str, w: usize, h: usize) -> Option<()> {
    let parts = review_rows(text, w, h.saturating_sub(lines.len()))?;
    lines.extend(parts.into_iter().map(|s| (Ink::Text, s)));
    Some(())
}

fn table(lines: &mut Rows, samples: &[Value], page: &Page) {
    let label = match page.phase {
        "complete" => "已完成", "running" => "测试中", "cancelled" => "已取消", _ => "未测",
    };
    lines.push((Ink::Focus, format!(" {label} │ {}/{} │ 未测 {}", page.completed, page.total, page.total - page.completed)));
    if samples.is_empty() { return; }
    lines.push((Ink::Detail, " 编号 │ 结果 │ 握手 / 延迟 (ms) │ 出口".into()));
    for row in samples {
        let index = row["index"].as_u64().unwrap_or_default() + 1;
        let outcome = match row["result"].as_str() {
            Some("ok") => format!("成功 │ {} / {}", row["handshake_ms"], row["delay_ms"]),
            Some("timeout") => "超时".into(),
            Some("tls") => "失败 TLS".into(),
            Some("http") => "失败 HTTP".into(),
            Some("rejected") => "失败 拒绝".into(),
            Some("connect") => "失败 连接".into(),
            _ => "失败 无效".into(),
        };
        let exit = if row["exit_observed"] == true { "已核验" }
            else if page.exit_requested && row["result"] == "ok" { "未确认" } else { "未测" };
        lines.push((Ink::Text, format!(" {index:03}  │ {outcome} │ {exit}")));
    }
}

fn rows(page: &Page, offset: usize, draft: &Draft, step: &Step, w: usize, h: usize, note: &str) -> Option<Rows> {
    let mut lines = vec![(Ink::Title(TitleInk::Trace), " // TEST │ 主动连通性".into())];
    match step {
        Step::Ready => {
            table(&mut lines, &page.rows, page);
            if page.phase == "running" {
                lines.push((Ink::Help, " c 停止测试 │ Esc 返回（继续测试）".into()));
            } else {
                lines.push((Ink::Help, " n 指定节点  a 全部节点  Esc 返回".into()));
                if page.completed != 0 { lines.push((Ink::Help, " r 脱敏报告  s 另存报告  x 清空".into())); }
                else if page.phase != "idle" { lines.push((Ink::Help, " x 清空".into())); }
            }
            if !page.rows.is_empty() {
                lines.push((Ink::Help, " ←/→ 翻页  1–8 查看本页节点与出口 IP".into()));
            } else if page.phase == "idle" {
                lines.push((Ink::Detail, " 仅当前会话。确认后才发送 HTTP(S) 请求。".into()));
            }
        }
        Step::Edit(_) | Step::Begin(_) => {
            let scope = if draft.all { "全部节点" } else { "指定节点" };
            lines.push((Ink::Text, format!(" {scope} │ HTTP(S) │ 每节点 50–30000 ms")));
            for (i, label) in LABELS.iter().enumerate().skip(usize::from(draft.all)) {
                let value = &draft.fields[i];
                let focus = matches!(step, Step::Edit(j) if *j == i);
                let prefix = format!(" {label} │ ");
                if draft.reveal && matches!(step, Step::Begin(_)) {
                    wrap(&mut lines, &format!("{prefix}{value}"), w, h)?;
                } else {
                    let text = if draft.reveal || i == 3 {
                        let tail = query_tail(value, w.saturating_sub(ratatui::text::Span::raw(&prefix).width() + 2));
                        format!("{}{tail}", if tail.len() < value.len() { "…" } else { "" })
                    } else { format!("{} 字符", value.chars().count()) };
                    lines.push((if focus { Ink::Focus } else { Ink::Text }, format!("{prefix}{text}")));
                }
            }
            lines.push((Ink::Help, " Ctrl+V 显示或隐藏私有输入".into()));
            if matches!(step, Step::Edit(_)) {
                lines.push((Ink::Help, " Tab 换行  Ctrl+U 清空  Enter 核对".into()));
                lines.push((Ink::Detail, " 出口查询另发请求，留空即不授权。Esc 返回".into()));
            } else {
                lines.push((Ink::Detail, " 将替换上次结果，并访问所填地址。".into()));
                let consent = if draft.fields[2].is_empty() { " [y] 确认开始测试  Esc 修改" } else {
                    lines.push((Ink::Detail, " 出口服务将看到每个成功目标的出口 IP。".into()));
                    " [y] 授权测试和出口查询  Esc 修改"
                };
                lines.push((Ink::Focus, consent.into()));
            }
        }
        Step::Clear => lines.push((Ink::Focus, " [y] 确认清空测试与报告  Esc 取消".into())),
        Step::Detail(i) => {
            let row = page.rows.get(*i)?;
            table(&mut lines, std::slice::from_ref(row), page);
            wrap(&mut lines, &format!(" 节点 │ {}", row["name"].as_str()?), w, h)?;
            wrap(&mut lines, &format!(" 出口 IP │ {}", row["exit_ip"].as_str().unwrap_or("无观测")), w, h)?;
            lines.push((Ink::Help, " 私有结果，请勿分享。Esc 返回".into()));
        }
        Step::Report(data) => {
            lines.push((Ink::Detail, " 脱敏报告 │ 不含节点、地址或出口 IP".into()));
            let samples = data["samples"].as_array()?;
            table(&mut lines, samples.get(offset..samples.len().min(offset + PAGE))?, page);
            lines.push((Ink::Help, " ←/→ 翻页  s 另存报告  Esc 返回".into()));
        }
        Step::Output => {
            let tail = query_tail(&draft.output, w.saturating_sub(15));
            lines.push((Ink::Focus, format!(" 新文件 │ {tail}_")));
            lines.push((Ink::Help, " Enter 核对  Ctrl+U 清空  Esc 取消".into()));
        }
        Step::Publish(_) => {
            wrap(&mut lines, &format!(" 另存脱敏报告 │ {}", draft.output), w, h)?;
            lines.push((Ink::Focus, " [y] 确认新建  Esc 取消".into()));
        }
    }
    if !note.is_empty() { lines.push((Ink::Focus, format!(" {note}"))); }
    (lines.len() <= h && lines.iter().all(|(_, text)| ratatui::text::Span::raw(text.as_str()).width() <= w)).then_some(lines)
}

pub(crate) fn run(client: &LiveClient, draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
    panel(client, None, draw)
}

// The pre-existing JSON-line shortcut has no batch grant. It may send only
// its original single request after explicit review; never fall back to it
// after a failed HTTP authorization or an expired batch revision.
pub(crate) fn quick(client: &LiveClient, target: &str, url: &str, exit: Option<&str>, timeout: u64,
    mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<bool, String> {
    if matches!(client, LiveClient::HttpController { .. }) {
        let fields = [target.to_owned(), url.to_owned(), exit.unwrap_or_default().to_owned(), timeout.to_string()];
        panel(client, Some(fields), draw)?;
        return Ok(false);
    }
    #[cfg(unix)]
    let _events = crate::network_ui::review_events()?;
    let mut reveal = false;
    loop {
        let size = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let w = usize::from(size.0.saturating_sub(1));
        let h = usize::from(size.1.saturating_sub(1));
        let mut lines = vec![
            (Ink::Title(TitleInk::Trace), " // TEST │ 单次测速".into()),
            (Ink::Text, " 经当前节点或组访问配置地址。".into()),
            (Ink::Detail, " 单次请求不能中止；可取消测试请用认证 HTTP。".into()),
            (Ink::Help, " Ctrl+V 核对私有地址  Esc 取消".into()),
        ];
        let mut fits = true;
        if reveal {
            for value in [Some(target), Some(url), exit].into_iter().flatten() {
                fits &= wrap(&mut lines, value, w, h).is_some();
            }
        }
        let action = if exit.is_some() { " [y] 授权单次测速和出口 IP 查询" } else { " [y] 确认单次测速" };
        lines.push((Ink::Focus, action.into()));
        fits &= lines.len() <= h && lines.iter().all(|(_, line)| ratatui::text::Span::raw(line.as_str()).width() <= w);
        if !fits { lines = vec![(Ink::Detail, " 请扩大终端，Esc 返回".into())]; }
        draw(&lines, w)?;
        let event = event::read().map_err(|e| e.to_string())?;
        if crossterm::terminal::size().ok() != Some(size) { return Ok(false); }
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('v' | 'V')) {
                    reveal = !reveal;
                } else { return Ok(fits && key.modifiers.is_empty() && key.code == KeyCode::Char('y')); }
            }
            Event::FocusLost | Event::Paste(_) | Event::Resize(..) => return Ok(false),
            _ => (),
        }
    }
}

fn panel(client: &LiveClient, preset: Option<[String; 4]>, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
    #[cfg(unix)]
    let _events = crate::network_ui::review_events()?;
    let mut current = status(client, 0);
    let mut step = Step::Ready;
    let mut draft = Draft::default();
    let mut offset = 0;
    let mut note = "";
    if let (Some(fields), Ok(page)) = (preset, &current) {
        if page.phase != "running" {
            draft.fields = fields;
            step = Step::Edit(1);
        }
    }
    loop {
        let size = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let w = usize::from(size.0.saturating_sub(1));
        let h = usize::from(size.1.saturating_sub(1));
        let frame = match &current {
            Ok(page) => rows(page, offset, &draft, &step, w, h, note),
            Err(error) => Some(vec![(Ink::Focus, format!(" {error}")), (Ink::Help, " f 刷新  Esc 返回".into())]),
        };
        let fits = frame.is_some();
        let lines = frame.unwrap_or_else(|| vec![(Ink::Help, " 请扩大终端，Esc 返回".into())]);
        draw(&lines[..lines.len().min(h)], w)?;
        // Never replace a revision underneath a confirmation. Poll while viewing
        // private or redacted results so a reload also dismisses either view.
        if let Ok(page) = &current {
            if matches!(step, Step::Ready | Step::Detail(_) | Step::Report(_)) {
                let interval = if page.phase == "running" { 250 } else { 1000 };
                if !event::poll(Duration::from_millis(interval)).map_err(|e| e.to_string())? {
                    current = match status(client, offset) {
                        Ok(next) if next.revision == page.revision => Ok(next),
                        _ => { step = Step::Ready; Err(STALE_NETWORK) }
                    };
                    continue;
                }
            }
        }
        let event = event::read().map_err(|e| e.to_string())?;
        let confirming = matches!(step, Step::Begin(_) | Step::Clear | Step::Publish(_));
        if matches!(event, Event::FocusLost) {
            draft.reveal = false;
            if matches!(step, Step::Detail(_)) { step = Step::Ready; }
        }
        if confirming && (matches!(event, Event::Resize(..) | Event::FocusLost | Event::Paste(_))
            || crossterm::terminal::size().ok() != Some(size)) {
            step = Step::Ready;
            draft = Draft::default();
            note = "已取消操作";
            continue;
        }
        if let Event::Paste(text) = &event {
            if let Some(field) = draft.field(&step) {
                if fits && field.len() + text.len() <= 4096 && !text.chars().any(char::is_control) { field.push_str(text); }
            }
            continue;
        }
        let Event::Key(key) = event else { continue };
        if key.kind != KeyEventKind::Press { continue; }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c' | 'C')) { return Ok(()); }
        if key.code == KeyCode::Esc {
            if matches!(step, Step::Ready) { return Ok(()); }
            if matches!(step, Step::Begin(_)) { step = Step::Edit(1); }
            else {
                step = Step::Ready;
                draft = Draft::default();
                current = status(client, offset);
            }
            note = "";
            continue;
        }
        let Ok(page) = &current else {
            if key.code == KeyCode::Char('f') { offset = 0; current = status(client, 0); note = ""; }
            continue;
        };
        if !fits { continue; }
        if ctrl && matches!(key.code, KeyCode::Char('v' | 'V')) && matches!(step, Step::Edit(_) | Step::Begin(_)) {
            draft.reveal = !draft.reveal;
            continue;
        }
        note = "";
        if let Step::Edit(i) = step {
            let first = usize::from(draft.all);
            match key.code {
                KeyCode::Tab | KeyCode::Down => step = Step::Edit(if i == 3 { first } else { i + 1 }),
                KeyCode::BackTab | KeyCode::Up => step = Step::Edit(if i == first { 3 } else { i - 1 }),
                KeyCode::Enter => match draft.begin(&page.revision) {
                    Ok(body) => step = Step::Begin(body),
                    Err(error) => note = error,
                },
                _ => { edit_text(&mut draft.fields[i], key.code, ctrl); }
            }
            continue;
        }
        if matches!(step, Step::Output) {
            if key.code == KeyCode::Enter && !draft.output.is_empty() {
                match new_file_directory(&draft.output) {
                    Ok(dir) => step = Step::Publish(dir),
                    Err(error) => note = error,
                }
            } else { edit_text(&mut draft.output, key.code, ctrl); }
            continue;
        }
        if !key.modifiers.is_empty() { continue; }
        let running = page.phase == "running";
        match (&step, key.code) {
            (Step::Ready, KeyCode::Char(ch @ ('n' | 'a'))) if !running => {
                draft = Draft { all: ch == 'a', ..Draft::default() };
                step = Step::Edit(usize::from(draft.all));
            }
            (Step::Ready, KeyCode::Char('c')) if running => {
                current = change(client, &json!({"op":"cancel","revision":page.revision}));
                offset = 0;
            }
            (Step::Ready, KeyCode::Char('x')) if !running && page.total != 0 => step = Step::Clear,
            (Step::Ready, KeyCode::Char(n @ '1'..='8')) => {
                let i = n as usize - '1' as usize;
                if i < page.rows.len() { step = Step::Detail(i); }
            }
            (Step::Ready | Step::Report(_), KeyCode::Left | KeyCode::Right) => {
                let next = if key.code == KeyCode::Left { offset.saturating_sub(PAGE) } else { offset + PAGE };
                if next != offset && next < page.completed {
                    current = match status(client, next) {
                        Ok(updated) if updated.revision == page.revision => { offset = next; Ok(updated) }
                        _ => { step = Step::Ready; Err(STALE_NETWORK) }
                    };
                }
            }
            (Step::Ready, KeyCode::Char('r')) if !running && page.completed != 0 => {
                match report(client, &page.revision) {
                    Ok(data) => step = Step::Report(data),
                    Err(error) => current = Err(error),
                }
            }
            (Step::Ready | Step::Report(_), KeyCode::Char('s')) if !running && page.completed != 0 => {
                draft.output.clear();
                step = Step::Output;
            }
            (Step::Publish(dir), KeyCode::Char('y')) => {
                note = match save(client, &page.revision, Path::new(&draft.output), *dir) {
                    Ok(()) => "已新建脱敏报告",
                    Err(error) => error,
                };
                draft = Draft::default();
                step = Step::Ready;
                offset = 0;
                current = status(client, 0);
            }
            (Step::Begin(body), KeyCode::Char('y')) => {
                current = change(client, body);
                step = Step::Ready;
                draft = Draft::default();
                offset = 0;
            }
            (Step::Clear, KeyCode::Char('y')) => {
                current = change(client, &json!({"op":"clear","revision":page.revision}));
                step = Step::Ready;
                offset = 0;
            }
            _ => (),
        }
    }
}
