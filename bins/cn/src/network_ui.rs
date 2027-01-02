//! One live review surface for the inline picker, dashboard and F11 test tools.
use crate::{
    conversion_ui::Ink,
    live_cli::{block_on_cli, dns_mode_label, enabled_label, saved_network_label, setting_label, LiveClient, NetworkState},
    settings::{NetworkEdit, NetworkFiles, NETWORK_KEYS},
    tui::{terminal_ui::Link, TitleInk},
};
use cn_client::RuntimeGuard;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use serde_json::{json, Value};

const CHANGED: &str = "连接或状态已变化，请重新确认";
const SETTINGS: [&str; 3] = ["DNS", "DNS 模式", "嗅探"];
const PROBE_NOTICE: &str = " 访问配置地址，每轮结束后等待 300 秒。";
const SESSION: &str = " 仅此连接，断开后授权失效。";
const LIMIT: &str = " 非系统防火墙，内核退出后不保护。";

struct View {
    scope: &'static str,
    can_exclude: bool,
    dns: &'static str,
    dns_enabled: Option<bool>,
    sniff: Option<bool>,
    guard: RuntimeGuard,
    probes: Option<bool>,
    controls: Result<NetworkState, &'static str>,
    saved: Option<(String, Value)>,
}

impl View {
    // Never carry a previous permit or infer DNS mode from the mapping pool.
    fn read(client: &LiveClient, settings: bool, verified: Option<Result<NetworkState, &'static str>>) -> Self {
        let snapshot = block_on_cli(client.snapshot()).ok().and_then(Result::ok)
            .filter(|s| s["status"] == "ok" && s["origin"] == "live_runtime").unwrap_or_default();
        let takeover = &snapshot["takeover"];
        let scope = match takeover["mode"].as_str() {
            _ if takeover["tun_active"] == true => "增强模式（TUN）",
            Some("tun") => "增强模式（TUN）",
            Some("local_port") => "仅本地端口",
            Some("system_proxy") => "系统代理",
            Some("off") => "未接管",
            _ => "未确认",
        };
        let dns_enabled = takeover["dns_enabled"].as_bool();
        let dns = dns_mode_label(dns_enabled, takeover["dns_mode"].as_str());
        let sniff = takeover["sniff_enabled"].as_bool();
        let guard = RuntimeGuard::from_flags(takeover["kill_switch"].as_bool(), takeover["kill_switch_tripped"].as_bool());
        let probes = snapshot["capabilities"]["health_probes"].as_bool();
        let controls = if snapshot.is_null() { Err("无法读取运行快照，请刷新") } else {
            verified.unwrap_or_else(|| client.network_controls("status", None)).and_then(|state| {
                if state.guard != guard || Some(state.health_probes) != probes || Some(state.sniff_enabled) != sniff
                    || Some(state.dns_enabled) != dns_enabled || dns_mode_label(dns_enabled, state.dns_mode) != dns { return Err(CHANGED); }
                Ok(state)
            })
        };
        let saved = if settings && controls.is_ok() { client.network_settings_review() } else { None };
        let can_exclude = snapshot["capabilities"]["mitm"] == true
            && matches!(client, LiveClient::HttpController { secret: Some(_), .. });
        Self { scope, dns, dns_enabled, sniff, guard, probes, controls, saved, can_exclude }
    }

    fn guard_action(&self) -> Option<Action> {
        match self.guard {
            RuntimeGuard::Off => Some(Action::Arm),
            RuntimeGuard::Armed => Some(Action::Disarm),
            RuntimeGuard::Blocked => Some(Action::Reset),
            RuntimeGuard::Unknown => None,
        }
    }

    fn probe_action(&self) -> Option<Action> {
        match self.probes {
            Some(true) => Some(Action::Stop),
            Some(false) if self.guard != RuntimeGuard::Blocked => Some(Action::Start),
            _ => None,
        }
    }

    fn label(&self, index: usize) -> String {
        let Some((_, values)) = &self.saved else { return "未确认".into() };
        let current = [enabled_label(self.dns_enabled), self.dns, enabled_label(self.sniff)];
        saved_network_label(values, NETWORK_KEYS[index], current[index])
    }
}

#[derive(Clone, Copy)]
enum Action { Arm, Disarm, Reset, Start, Stop }

impl Action {
    fn details(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Arm => ("arm", "启用故障阻断", "故障时阻断内核流量，含直连。"),
            Self::Disarm => ("disarm", "关闭故障阻断", "故障时不再阻断内核流量。"),
            Self::Reset => ("reset", "解除阻断并保留待命", "请先核对故障。将恢复内核流量。"),
            Self::Start => ("start", "授权启动自动组测速", "授权后立即向自动组的测试地址发请求。"),
            Self::Stop => ("stop", "停止自动组测速", "撤销本次授权，停止当前及后续轮次。"),
        }
    }
}

enum Step {
    Ready,
    Confirm(Action),
    Choose(usize),
    Save(NetworkEdit, String),
    Host(zeroize::Zeroizing<String>),
    Exclude(zeroize::Zeroizing<String>, String),
    #[cfg(target_os = "linux")]
    Desktop(u8),
}

type Rows = Vec<(Ink, String)>;

fn rows(view: &View, files: Option<&NetworkFiles>, step: &Step, note: &str) -> Rows {
    let title = if files.is_some() { " // NETWORK │ 网络增强" } else { " // TEST │ 自动组测速" };
    let mut lines = vec![(Ink::Title(TitleInk::Trace), title.into())];
    match step {
        Step::Ready => {
            if let Some(files) = files {
                lines.push((Ink::Text, format!(" 当前接管 │ {}", view.scope)));
                #[cfg(target_os = "linux")]
                lines.push((Ink::Help, " 本机桌面 F3 端口 / F4 系统代理 / F5 TUN".into()));
                lines.push((Ink::Text, format!(" 当前 DNS │ {}   嗅探 │ {}", view.dns, enabled_label(view.sniff))));
                if view.saved.is_some() {
                    lines.push((Ink::Detail, if files.supplied() { " 下次启动 │ 1–3 本机覆写或恢复继承" }
                        else { " 下次启动 │ 覆写需 --profile --settings-file" }.into()));
                    for (i, name) in SETTINGS.iter().enumerate() {
                        lines.push((Ink::Text, format!(" [{}] {name} │ {}", i + 1, view.label(i))));
                    }
                } else {
                    lines.push((Ink::Detail, " 下次启动 │ DNS 与嗅探设置未确认".into()));
                    lines.push((Ink::Detail, " 主机需 --persist-mode 才能读取设置".into()));
                }
                let action = view.guard_action().filter(|_| view.controls.is_ok()).map_or("", |a| a.details().1);
                let key = if action.is_empty() { "" } else { " │ k " };
                lines.push((Ink::Text, format!(" {}{key}{action}", view.guard.label())));
                lines.push((Ink::Detail, LIMIT.into()));
                if view.can_exclude { lines.push((Ink::Help, " x 撤销单域解密许可".into())); }
            }
            if files.is_none() && view.guard == RuntimeGuard::Blocked {
                lines.push((Ink::Detail, " 内核已阻断，请先在网络增强中核对故障。".into()));
            }
            let key = match view.probe_action().filter(|_| view.controls.is_ok()) {
                Some(Action::Stop) => " │ a 停止",
                Some(Action::Start) => " │ a 授权启动",
                _ => "",
            };
            lines.push((Ink::Text, format!(" 自动组测速 │ {}{key}", enabled_label(view.probes))));
            lines.push((Ink::Detail, PROBE_NOTICE.into()));
            lines.push((Ink::Detail, SESSION.into()));
            let status = if note.is_empty() { view.controls.as_ref().err().copied().unwrap_or("") } else { note };
            if !status.is_empty() { lines.push((Ink::Focus, format!(" {status}"))); }
            lines.push((Ink::Help, if files.is_some() { " F10 DNS 缓存  r 刷新  Esc 返回" } else { " r 刷新  Esc 返回" }.into()));
            return lines;
        }
        Step::Host(host) => {
            lines.push((Ink::Text, format!(" 精确域名 │ 已填 {} 字节，输入隐藏", host.len())));
            lines.push((Ink::Detail, " 不接受通配符。不会增加解密权限。".into()));
            lines.push((Ink::Help, " Enter 核对域名 / Esc 取消".into()));
            return lines;
        }
        Step::Exclude(host, _) => {
            lines.push((Ink::Focus, format!(" 撤销此域名许可？已核对 {} 字节", host.len())));
            lines.push((Ink::Detail, " 本次会话内不可恢复，旧连接将中断。".into()));
            lines.push((Ink::Detail, " 60 秒内确认。不更改系统信任。".into()));
        }
        Step::Confirm(action) => {
            let (_, label, detail) = action.details();
            lines.push((Ink::Text, format!(" 确认{label}？")));
            lines.push((Ink::Detail, format!(" {detail}")));
            if matches!(action, Action::Start | Action::Stop) {
                lines.push((Ink::Detail, PROBE_NOTICE.into()));
            } else {
                lines.push((Ink::Detail, LIMIT.into()));
            }
            lines.push((Ink::Detail, SESSION.into()));
        }
        Step::Choose(i) => {
            lines.push((Ink::Text, format!(" {} │ {}", SETTINGS[*i], view.label(*i))));
            lines.push((Ink::Detail, " 仅改本机覆写，不改订阅和当前连接。".into()));
            lines.push((Ink::Detail, if *i == 2 { " 启动参数 --sniff 也会开启嗅探。" }
                else { " DNS 监听还需启动参数 --enable-dns。" }.into()));
            lines.push((Ink::Focus, if *i == 1 { " f Fake-IP  r Redir-Host" } else { " e 启用  d 关闭" }.into()));
            lines.push((Ink::Help, " i 恢复继承  Esc 取消".into()));
            return lines;
        }
        Step::Save(_, summary) => {
            lines.push((Ink::Text, summary.clone()));
            lines.push((Ink::Detail, " 写入指定本机设置，下次启动使用。".into()));
            lines.push((Ink::Detail, " 不改订阅，不改变当前连接。".into()));
        }
        #[cfg(target_os = "linux")]
        Step::Desktop(n) => {
            let target = match n { 3 => "仅本地端口", 4 => "系统代理", _ => "增强模式（TUN）" };
            lines.push((Ink::Text, format!(" 请求本机桌面切换为{target}？")));
            lines.push((Ink::Detail, " 由桌面端处理，不更改控制器设置。".into()));
        }
    }
    lines.push((Ink::Focus, " [y] 确认  [Esc] 取消".into()));
    lines
}

fn preview(view: &View, files: &NetworkFiles, index: usize, key: char) -> Result<Step, &'static str> {
    let (revision, settings) = view.saved.as_ref().ok_or("请刷新设置")?;
    let name = NETWORK_KEYS[index];
    let value = match (index, key) {
        (1, 'f') => Some(json!("fake-ip")),
        (1, 'r') => Some(json!("redir-host")),
        (0 | 2, 'e') => Some(json!(true)),
        (0 | 2, 'd') => Some(json!(false)),
        (_, 'i') if settings[name]["source"] == "local" => None,
        (_, 'i') => return Err("当前已继承，无本机覆写"),
        _ => return Ok(Step::Choose(index)),
    };
    let change = if value.is_none() { "恢复继承" } else { "保存覆写" };
    let edit = files.preview(revision, name, value)?;
    let summary = format!(" {change} │ {} → {}", SETTINGS[index], setting_label(name, &edit.next));
    Ok(Step::Save(edit, summary))
}

fn save(client: &LiveClient, view: &View, edit: NetworkEdit) -> Result<String, &'static str> {
    let state = client.network_controls("status", None)?;
    if view.controls.as_ref().ok() != Some(&state) || client.network_settings_review().as_ref() != view.saved.as_ref() {
        return Err(CHANGED);
    }
    edit.save()
}

#[cfg(unix)]
pub(crate) fn review_events() -> Result<impl Drop, String> {
    struct PasteGuard;
    impl Drop for PasteGuard {
        fn drop(&mut self) {
            let _ = crossterm::execute!(std::io::stdout(), event::DisableBracketedPaste, event::DisableFocusChange);
        }
    }
    crossterm::execute!(std::io::stdout(), event::EnableBracketedPaste, event::EnableFocusChange).map_err(|e| e.to_string())?;
    Ok(PasteGuard)
}

// F11 passes no files: the test page can review the same session probes but
// cannot edit a profile, switch takeover, record packets or change the guard.
pub(crate) fn run(client: &LiveClient, files: Option<&NetworkFiles>, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<Link, String> {
    #[cfg(unix)]
    let _paste = review_events()?;
    let refresh = |verified| View::read(client, files.is_some(), verified);
    let mut view = refresh(None);
    let mut step = Step::Ready;
    let mut note = "";
    'panel: loop {
        let size = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let w = usize::from(size.0.saturating_sub(1));
        let h = usize::from(size.1.saturating_sub(1));
        let mut lines = rows(&view, files, &step, note);
        let fits = lines.len() <= h && lines.iter().all(|(_, line)| ratatui::text::Span::raw(line.as_str()).width() <= w);
        if !fits {
            lines.truncate(1);
            lines.push((Ink::Detail, " 请扩大终端，Esc 返回".into()));
            lines.truncate(h);
        }
        draw(&lines, w)?;
        // Watch only the compact grant while idle. A review always retains its
        // original revision, even if the user leaves it open across a reload.
        if matches!(step, Step::Ready) && view.controls.is_ok() {
            while !event::poll(std::time::Duration::from_secs(1)).map_err(|e| e.to_string())? {
                let latest = client.network_controls("status", None);
                if latest != view.controls {
                    view = refresh(Some(latest));
                    note = "状态已刷新";
                    continue 'panel;
                }
            }
        }
        let event = event::read().map_err(|e| e.to_string())?;
        if !matches!(step, Step::Ready) && (!fits || matches!(event, Event::Resize(..) | Event::FocusLost | Event::Paste(_))
            || crossterm::terminal::size().ok() != Some(size)) {
            step = Step::Ready;
            note = "已取消操作";
            continue;
        }
        let Event::Key(key) = event else { continue };
        if key.kind != KeyEventKind::Press { continue; }
        let quit = key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C'));
        if quit || key.code == KeyCode::Esc {
            if quit || matches!(step, Step::Ready) { return Ok(Link::Refresh); }
            step = Step::Ready;
            note = "已取消操作";
            continue;
        }
        if !fits || !key.modifiers.is_empty() { continue; }
        match step {
            Step::Ready => {
                note = "";
                match key.code {
                    KeyCode::Char('r') => view = refresh(None),
                    KeyCode::Char('x') if files.is_some() && view.can_exclude => step = Step::Host(Default::default()),
                    KeyCode::F(10) if files.is_some() => return Ok(Link::DnsCache),
                    #[cfg(target_os = "linux")]
                    KeyCode::F(n @ 3..=5) if files.is_some() => step = Step::Desktop(n),
                    _ if view.controls.is_err() => (),
                    KeyCode::Char('k') if files.is_some() => {
                        if let Some(action) = view.guard_action() { step = Step::Confirm(action); }
                    }
                    KeyCode::Char('a') => {
                        if let Some(action) = view.probe_action() { step = Step::Confirm(action); }
                    }
                    KeyCode::Char(n @ '1'..='3') if files.is_some_and(NetworkFiles::supplied) && view.saved.is_some() => {
                        step = Step::Choose(n as usize - '1' as usize);
                    }
                    _ => (),
                }
            }
            Step::Choose(index) => {
                if let (Some(files), KeyCode::Char(ch)) = (files, key.code) {
                    step = preview(&view, files, index, ch).unwrap_or_else(|error| {
                        view = refresh(None);
                        note = error;
                        Step::Ready
                    });
                }
            }
            Step::Host(mut host) => {
                if key.code != KeyCode::Enter {
                    crate::conversion_ui::edit_text(&mut host, key.code, false);
                    step = Step::Host(host);
                    continue;
                }
                let LiveClient::HttpController { addr, secret: Some(secret) } = client else { return Ok(Link::Refresh) };
                step = match crate::live_cli::exclude_host(&addr.to_string(), secret, &host, None) {
                    Ok(crate::live_cli::Exclusion::Review(revision)) => Step::Exclude(host, revision),
                    _ => { note = "未确认域名或许可，未更改"; Step::Ready }
                };
            }
            _ if key.code != KeyCode::Char('y') => (),
            Step::Exclude(host, revision) => {
                let LiveClient::HttpController { addr, secret: Some(secret) } = client else { return Ok(Link::Refresh) };
                note = match crate::live_cli::exclude_host(&addr.to_string(), secret, &host, Some(&revision)) {
                    Ok(crate::live_cli::Exclusion::Removed(_)) => "已撤销单域许可，仅本次会话",
                    _ => "撤销未确认，请重新核对",
                };
                view = refresh(None);
                step = Step::Ready;
            }
            Step::Confirm(action) => {
                let result = view.controls.as_ref().map_err(|e| *e)
                    .and_then(|state| client.network_controls(action.details().0, Some(&state.revision)));
                note = result.as_ref().err().copied().unwrap_or("已回读当前连接");
                view = refresh(result.ok().map(Ok));
                step = Step::Ready;
            }
            Step::Save(edit, _) => {
                let result = save(client, &view, edit);
                view = refresh(None);
                note = match result {
                    Ok(revision) if view.saved.as_ref().is_some_and(|(token, _)| token == &revision) => "已保存，当前连接未更改",
                    Ok(_) => "无法核对保存结果，请刷新",
                    Err(error) => error,
                };
                step = Step::Ready;
            }
            #[cfg(target_os = "linux")]
            Step::Desktop(n) => {
                let method = match n {
                    3 => crate::takeover::Method::LocalPort,
                    4 => crate::takeover::Method::SystemProxy,
                    _ => crate::takeover::Method::Tun,
                };
                note = crate::takeover::request(method).unwrap_or("无法发送请求，请检查本机桌面端");
                step = Step::Ready;
            }
        }
    }
}
