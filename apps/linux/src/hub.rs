//! The tray and Alt+1…6 use PAGES. Visual order is independent of those IDs.
use super::{action, caption, empty, figure, heading, mode_label, mono, ms, panel, record, spark, text, title, ui,
    Dashboard, Message, Page, ProxyLease, Tone};
use cn_client::series::{policy as policy_slot, region as region_slot};
use cn_client::{series, ConnectionSnapshotV2, ExitObservation, RuntimeNodeSnapshotV2};
use std::borrow::Cow;
use iced::{Alignment::Center, Border, Color, Element, Length, Padding, Task};
use iced::widget::{column, container, row, scrollable, stack, Column, Space};
use std::collections::BTreeMap;

#[path = "instruments.rs"]
mod instruments;
use instruments::{dial, hatch, icon, Segment};
#[path = "overview.rs"]
mod overview;
#[path = "inventory.rs"]
mod inventory;
#[path = "daily.rs"]
mod daily;
#[path = "resolution.rs"]
mod resolution;
#[path = "diagnostics.rs"]
mod diagnostics;
use super::requests;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum NodeFilter { All, Timeout, Mismatch, Unverified }

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum NodeView { Grid, Map, List }

const RAIL: u16 = 116;
const NAV: &[&[Page]] = &[
    &[Page::Status, Page::Connections, Page::Traffic],
    &[Page::Routing, Page::Rules, Page::Nodes],
    &[Page::Profile, Page::Subscriptions],
    &[Page::Dns, Page::Rewrite, Page::Mitm],
    &[Page::Tests, Page::Capture, Page::Diagnostics, Page::Advanced, Page::Speed],
    &[Page::Settings],
];

impl Page {
    fn label(self) -> (&'static str, &'static str) {
        match self {
            Self::Status => ("总览", "OVERVIEW"),
            Self::Connections => ("请求", "REQUESTS"),
            Self::Traffic => ("流量", "TRAFFIC"),
            Self::Routing => ("策略", "POLICIES"),
            Self::Rules => ("规则", "RULES"),
            Self::Dns => ("DNS", "DNS"),
            Self::Rewrite => ("改写", "REWRITE"),
            Self::Mitm => ("MITM", "MITM"),
            Self::Profile => ("配置文件", "PROFILES"),
            Self::Subscriptions => ("订阅", "SUBSCRIPTIONS"),
            Self::Nodes => ("节点", "NODES"),
            Self::Advanced => ("追踪", "TRACE"),
            Self::Speed => ("测速", "SPEED TEST"),
            Self::Tests => ("测试", "TESTS"),
            Self::Capture => ("抓包", "CAPTURE"),
            Self::Diagnostics => ("诊断", "DIAGNOSTICS"),
            Self::Settings => ("设置", "SETTINGS"),
            Self::Network => ("网络增强", "NETWORK"),
        }
    }
}

// Use the rail's order and labels, never a filtered menu position as a route ID.
pub(super) fn tray_routes() -> impl Iterator<Item = (usize, Page, &'static str, &'static str)> {
    NAV.iter().enumerate().flat_map(|(section, pages)| {
        pages.iter().copied().map(move |page| {
            let (label, key) = page.label();
            (section, page, label, key)
        })
    }).chain(std::iter::once({
        let (label, key) = Page::Network.label();
        (NAV.len() - 1, Page::Network, label, key)
    }))
}

pub(super) fn top() -> Task<Message> {
    scrollable::snap_to(scrollable::Id::new("dashboard-body"), scrollable::RelativeOffset::START)
}

pub(super) fn inventory_top() -> Task<Message> {
    scrollable::snap_to(scrollable::Id::new("inventory"), scrollable::RelativeOffset::START)
}

// A timed-out probe can leave a previous successful RTT in the snapshot.
// Handshake and passive EWMA have separate lifetimes.
fn timed_out(node: &RuntimeNodeSnapshotV2) -> bool {
    node.last_error.as_deref() == Some("timed_out")
}

pub(super) fn latency_order(node: &RuntimeNodeSnapshotV2) -> (bool, u64) {
    let reading = node.probe_rtt_ms.filter(|_| !timed_out(node));
    (reading.is_none(), reading.unwrap_or_default())
}

pub(super) fn probe_reading(node: &RuntimeNodeSnapshotV2) -> String {
    if timed_out(node) { "超时".into() } else { ms(node.probe_rtt_ms) }
}

fn display<'a>(value: impl Into<Cow<'a, str>>, size: u16) -> iced::widget::Text<'a> {
    figure(value).size(size)
}

fn jump(page: Page) -> Option<Message> { Some(Message::Page(page)) }

pub(super) fn route_explanation(trace: &cn_client::RouteTraceV2) -> String {
    use std::fmt::Write;
    let mut text = String::new();
    if let Some(error) = &trace.error { let _ = writeln!(text, "无法追踪 │ {}", error.category); }
    if let Some(input) = &trace.input { let _ = writeln!(text, "地址 │ {}", input.target); }
    if let Some(dns) = &trace.dns_step {
        let _ = writeln!(text, "解析 │ {}  {}", series::trace_step_label(&dns.status), dns.resolved_ip.as_deref().unwrap_or(""));
    }
    if let Some(rule) = &trace.rule_step {
        let _ = write!(text, "规则 │ ");
        if let Some(index) = rule.rule_index { let _ = write!(text, "No.{:02}  ", index+1); }
        let _ = writeln!(text, "{}  {}", rule.kind.as_deref().unwrap_or_else(|| series::trace_step_label(&rule.status)),
            rule.target.as_deref().unwrap_or(""));
        for sub in &rule.sub_rules { let _ = writeln!(text, "    {sub}"); }
    }
    for group in &trace.group_hops { let _ = writeln!(text, "策略 │ {} › {}", group.group, group.selected); }
    for hop in &trace.outbound_chain {
        let _ = writeln!(text, "节点 │ {}  {}", hop.node, series::protocol_label(&hop.protocol));
        let _ = writeln!(text, "延迟 │ RTT {}  EWMA {}", ms(hop.rtt_ms), ms(hop.ewma_rtt_ms));
    }
    if let Some(result) = &trace.final_action {
        let action = match result.as_str() {
            "direct" => "直连", "proxy" => "代理", "reject" => "拒绝", "reject_drop" => "丢弃", other => other,
        };
        let _ = writeln!(text, "结果 │ {action}");
    }
    if let Ok(raw) = serde_json::to_string_pretty(trace) { let _ = write!(text, "\n// SNAPSHOT\n{raw}"); }
    text
}

fn rate(value: u64) -> String { quantity(value, "/s") }
fn bytes(value: u64) -> String { quantity(value, "") }

fn quantity(value: u64, suffix: &str) -> String {
    match value {
        0..=999 => format!("{value} B{suffix}"),
        1_000..=999_999 => format!("{:.2} KB{suffix}", value as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.2} MB{suffix}", value as f64 / 1e6),
        1_000_000_000..=999_999_999_999 => format!("{:.2} GB{suffix}", value as f64 / 1e9),
        1_000_000_000_000..=999_999_999_999_999 => format!("{:.2} TB{suffix}", value as f64 / 1e12),
        1_000_000_000_000_000..=999_999_999_999_999_999 => format!("{:.2} PB{suffix}", value as f64 / 1e15),
        _ => format!("{:.2} EB{suffix}", value as f64 / 1e18),
    }
}

fn swatch<'a>(slot: usize) -> Element<'a, Message> {
    container(Space::new(10, 10)).style(move |theme| container::Style {
        background: Some(ui::palette(theme).data[slot].into()), ..Default::default()
    }).into()
}

pub(super) fn policy_key(name: &str) -> Element<'static, Message> { swatch(policy_slot(name)) }

fn tag<'a>(label: impl Into<Cow<'a, str>>, slot: usize) -> Element<'a, Message> {
    container(row![swatch(slot), title(label, 12)].align_y(Center).spacing(5)).padding([2,6])
        .style(|theme| container::Style {
            background: Some(ui::palette(theme).chip.into()), text_color: Some(ui::palette(theme).ink),
            ..Default::default()
        }).into()
}

pub(super) fn protocol_tag(protocol: &str) -> Element<'_, Message> {
    tag(series::protocol_label(protocol), series::protocol(protocol))
}

pub(super) fn status_chip(label: &str, warn: bool) -> Element<'_, Message> {
    container(title(label, 12)).padding([2,6]).style(move |theme| {
        let p = ui::palette(theme);
        container::Style {
            background: Some(if warn { p.signal } else { p.chip }.into()),
            text_color: Some(if warn { ui::ON_SIGNAL } else { p.ink }),
            border: Border::default().width(if warn { 1.5 } else { 1.0 }).color(if warn { ui::ON_SIGNAL } else { p.rule }),
            ..Default::default()
        }
    }).into()
}

pub(super) fn live_tag(c: &ConnectionSnapshotV2) -> Element<'_, Message> {
    let policy = c.chains.last().map_or("策略未记录", String::as_str);
    let mut tags = row![tag(policy, series::route(&c.chains))].align_y(Center).spacing(6);
    if let Some(code) = c.exit_observation.as_ref().and_then(|o| o.country_code.as_deref()) {
        tags = tags.push(tag(region(code), region_slot(code)));
    }
    match c.fallback_reason.as_deref() {
        Some("candidate_failed") => tags = tags.push(status_chip("已回退", true)),
        Some("selection_changed") => tags = tags.push(status_chip("之后改过", false)),
        _ => (),
    }
    tags.into()
}

fn mismatch_chip<'a>() -> Element<'a, Message> {
    row![swatch(series::ORANGE), status_chip("出口不符", true)].spacing(4).align_y(Center).into()
}

pub(super) fn node_tags(node: &RuntimeNodeSnapshotV2, now: u64) -> Element<'_, Message> {
    let state = Exit::of(node, now);
    let mut tags = row![protocol_tag(&node.protocol)].spacing(6).align_y(Center);
    if let Some(code) = state.country() {
        let slot = region_slot(&code);
        if differs(node, &code) == Some(true) { tags = tags.push(mismatch_chip()); }
        tags = tags.push(tag(region_name(&code).map(Cow::Borrowed).unwrap_or(code), slot));
    } else {
        tags = tags.push(status_chip(state.map_label(), matches!(state, Exit::Failed(_))));
    }
    tags.into()
}

const REGIONS: &[(&str, &str)] = &[
    ("TW", "台湾"), ("KR", "韩国"), ("HK", "香港"), ("US", "美国"), ("SG", "新加坡"),
    ("JP", "日本"), ("GB", "英国"), ("DE", "德国"), ("CN", "中国大陆"),
];

fn region_name(code: &str) -> Option<&'static str> {
    REGIONS.iter().find_map(|&(cc, name)| (cc == code).then_some(name))
}

fn region(code: &str) -> &str { region_name(code).unwrap_or(code) }

fn claim(node: &RuntimeNodeSnapshotV2) -> Option<&'static str> {
    let mut claims = REGIONS.iter().filter_map(|&(code, name)| node.name.contains(name).then_some(code));
    let first = claims.next()?;
    claims.next().is_none().then_some(first)
}

fn country_code(obs: &ExitObservation) -> Option<Cow<'_, str>> {
    let code = obs.country_code.as_deref()?.trim();
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic())
        || code.eq_ignore_ascii_case("XX") || code.eq_ignore_ascii_case("ZZ") { return None; }
    Some(if code.bytes().all(|b| b.is_ascii_uppercase()) { Cow::Borrowed(code) }
        else { Cow::Owned(code.to_ascii_uppercase()) })
}

fn differs(node: &RuntimeNodeSnapshotV2, current: &str) -> Option<bool> {
    Some(claim(node)? != current)
}

// Only the inventory uses the sample clock. Connection snapshots and traffic
// keep the country attributed when the route was recorded.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Exit<'a> { Verified(&'a ExitObservation), Stale(&'a ExitObservation), Failed(u64), None }

impl<'a> Exit<'a> {
    fn of(node: &'a RuntimeNodeSnapshotV2, now: u64) -> Self {
        let observation = node.exit_observation.as_ref().filter(|o| o.observed_unix_ms <= now);
        if let Some(time) = node.exit_failed_unix_ms.filter(|&t| t <= now && observation.is_none_or(|o| t >= o.observed_unix_ms)) {
            return Self::Failed(time);
        }
        match observation {
            Some(obs) if now - obs.observed_unix_ms >= 86_400_000 => Self::Stale(obs),
            Some(obs) => Self::Verified(obs),
            None => Self::None,
        }
    }

    fn country(self) -> Option<Cow<'a, str>> {
        match self { Self::Verified(obs) => country_code(obs), _ => None }
    }

    fn map_label(self) -> &'static str {
        match self {
            Self::Verified(_) => "地区未确认", Self::Stale(_) => "已过期",
            Self::Failed(_) => "核验失败", Self::None => "未核验",
        }
    }
}

fn mismatch(node: &RuntimeNodeSnapshotV2, now: u64) -> Option<bool> {
    differs(node, &Exit::of(node, now).country()?)
}

#[derive(Default)]
struct ExitCounts {
    verified: usize,
    stale: usize,
    failed: usize,
    missing: usize,
    confirmed_regions: usize,
    mismatches: Option<usize>,
}

impl ExitCounts {
    fn collect<'a>(nodes: impl Iterator<Item = &'a RuntimeNodeSnapshotV2>, now: u64) -> Self {
        let mut counts = Self::default();
        for node in nodes {
            match Exit::of(node, now) {
                Exit::Verified(obs) => {
                    counts.verified += 1;
                    if let Some(code) = country_code(obs) {
                        counts.confirmed_regions += 1;
                        if let Some(diff) = differs(node, &code) {
                            *counts.mismatches.get_or_insert(0) += usize::from(diff);
                        }
                    }
                }
                Exit::Stale(_) => counts.stale += 1,
                Exit::Failed(_) => counts.failed += 1,
                Exit::None => counts.missing += 1,
            }
        }
        counts
    }

    fn label(&self) -> String {
        format!("已核验 {} │ 已过期 {} │ 核验失败 {} │ 未核验 {}", self.verified, self.stale, self.failed, self.missing)
    }

    fn health(&self) -> Option<bool> {
        if self.stale != 0 || self.failed != 0 { Some(false) } else { (self.verified != 0).then_some(true) }
    }
}

pub(super) fn exit_label(node: &RuntimeNodeSnapshotV2, now: u64) -> String {
    let (state, obs, flag) = match Exit::of(node, now) {
        Exit::Verified(obs) => ("已核验", obs, if mismatch(node, now) == Some(true) { " │ 出口不符" } else { "" }),
        Exit::Stale(obs) => ("已过期 │ 历史出口", obs, ""),
        Exit::Failed(time) => return format!("核验失败 │ {}", daily::clock(time)),
        Exit::None => return "未核验".into(),
    };
    let code = country_code(obs);
    format!("{state} │ {}  {}  {} │ {}{flag}", obs.exit_ip, code.as_deref().map(region).unwrap_or("地区未确认"),
        obs.asn.as_deref().unwrap_or(""), daily::clock(obs.observed_unix_ms))
}

pub(super) fn reliability_label(node: &RuntimeNodeSnapshotV2) -> Element<'static, Message> {
    if node.success_ewma_ppm.is_some_and(|ppm| ppm < 600_000) {
        row![caption(reliability(node)), status_chip("低于 60%", true)].spacing(6).align_y(Center).into()
    } else { caption(reliability(node)).into() }
}

fn reliability(node: &RuntimeNodeSnapshotV2) -> String {
    let success = node.success_ewma_ppm.map(|ppm| format!("{:.1}%", f64::from(ppm) / 10_000.0));
    let drops = node.disconnect_count.map(|n| format!("{n} 次"));
    format!("成功率 EWMA {} │ 掉线 {}", success.as_deref().unwrap_or("未采样"), drops.as_deref().unwrap_or("未采样"))
}

fn pair_body<'a>(name: &'static str, body: Element<'a, Message>, height: f32) -> Element<'a, Message> {
    container(scrollable(body).id(scrollable::Id::new(name)).height(height).width(Length::Fill))
        .width(Length::Fill).style(ui::board).into()
}

// Show ordered group selections, not a claim about a particular request's route.
fn summary_choices(s: &cn_client::RuntimeSnapshotV2) -> impl Iterator<Item = (&str, &str)> {
    let first = match s.mode.as_str() {
        "direct" => Some(("直连", "DIRECT")),
        "global" => s.groups.get("GLOBAL").map(|g| (g.name.as_str(), g.now.as_str())),
        "rule" => s.groups.get("节点选择").map(|g| (g.name.as_str(), g.now.as_str())),
        _ => None,
    };
    let order: &[String] = if s.mode == "rule" { &s.group_order } else { &[] };
    first.into_iter().chain(order.iter()
        .filter(|key| !matches!(key.as_str(), "GLOBAL" | "节点选择"))
        .filter_map(move |key| s.groups.get(key)).map(|g| (g.name.as_str(), g.now.as_str()))).take(3)
}

impl Dashboard {
    fn main_width(&self) -> f32 { self.viewport.width - f32::from(RAIL) }
    fn wide(&self) -> bool { self.main_width() >= 900.0 }

    // The child gets only aggregate readings and current choices, never a
    // connection, request, group URL, member list or per-destination history.
    pub(super) fn tray_readings(&self) -> serde_json::Value {
        let s = &self.sample;
        let t = &s.traffic;
        let sampled = !t.history.is_empty();
        let choice = |group: &str, selected: &str| {
            // Keep untrusted profile labels on a single, bounded GTK line.
            let label = |value: &str| {
                let mut chars = value.chars().filter(|&c| !c.is_control() && !matches!(c,
                    '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'));
                let mut text: String = chars.by_ref().take(96).collect();
                if chars.next().is_some() { text.push('…'); }
                text
            };
            (policy_slot(group), label(group), label(selected))
        };
        let choices: Vec<_> = summary_choices(s).map(|(group, member)| choice(group, member)).collect();
        serde_json::json!({
            "up": sampled.then(|| bytes(t.up_bps)), "down": sampled.then(|| bytes(t.down_bps)),
            "daily": t.daily.as_ref().map(|day| {
                let total = daily::total(day);
                serde_json::json!({
                    "window": daily::window(day, s.sampled_unix_ms), "total": bytes(total),
                    "up": bytes(day.uploaded), "down": bytes(day.downloaded),
                    "share": (total != 0).then(|| day.uploaded as f64 / total as f64),
                })
            }),
            "choices": choices,
        })
    }

    pub(super) fn available(&self, page: Page) -> bool {
        match page {
            Page::Traffic => self.sample.capabilities.traffic_history,
            Page::Rewrite => self.sample.capabilities.rewrite && self.local_session(),
            Page::Mitm => self.sample.capabilities.mitm,
            // Connections also hosts the consent flow. requests means recording is
            // active, not that a user must opt in to see their live sockets.
            _ => true,
        }
    }

    pub(super) fn policy_pane<'a>(&self, id: &'static str, tools: Column<'a, Message>,
        records: Column<'a, Message>) -> Element<'a, Message> {
        if !self.wide() || self.page != Page::Routing {
            return panel(column![tools, records]);
        }
        let list = scrollable(records).id(scrollable::Id::new(id)).height(Length::Fill).width(Length::Fill);
        let body = container(column![tools, list].spacing(10)).padding([12,16]).height(Length::Fill);
        container(column![ui::tab(), body]).height((self.viewport.height - 196.0).max(492.0))
            .width(Length::Fill).style(ui::board).into()
    }

    pub(super) fn policy_columns<'a>(&self, left: Element<'a, Message>, right: Element<'a, Message>) -> Column<'a, Message> {
        if self.wide() { column![row![left, right].spacing(16)] } else { column![left, right].spacing(16) }
    }

    pub(super) fn pair<'a>(&self, left_id: &'static str, left: Element<'a, Message>,
        right_id: &'static str, right: Element<'a, Message>, height: f32) -> Column<'a, Message> {
        if !self.wide() { return column![left, right].spacing(16); }
        column![row![pair_body(left_id, left, height), pair_body(right_id, right, height)].spacing(16)]
    }

    fn rail(&self) -> Element<'_, Message> {
        let brand = column![instruments::seal(), display("CLASHNEXT", 13)].spacing(4).align_x(Center);
        let mut nav = column![container(brand).center_x(Length::Fill).center_y(75)];
        for &group in NAV {
            let mut items = group.iter().copied().filter(|&page| self.available(page)).peekable();
            if items.peek().is_none() { continue; }
            nav = nav.push(ui::rule()).push(Space::new(1, 4));
            for page in items {
                let current = if self.page == Page::Profile && self.feeds.open { Page::Subscriptions } else { self.page };
                let selected = current == page;
                let (name, _) = page.label();
                let label = page.tint(title(name, 15));
                nav = nav.push(ui::press(row![icon(page, 20), label].align_y(Center).spacing(8),
                    Tone::Destination(selected), jump(page), Length::Fill, 40));
            }
            nav = nav.push(Space::new(1, 4));
        }
        nav = nav.push(ui::rule()).push(container(caption(env!("CARGO_PKG_VERSION")).font(ui::DISPLAY)).center_x(Length::Fill).padding(8));
        container(scrollable(nav).height(Length::Fill)).width(RAIL).height(Length::Fill).style(ui::board).into()
    }

    fn dock(&self) -> Element<'_, Message> {
        let compact = self.main_width() <= 940.0;
        let expanded = self.main_width() > 1100.0;
        // Keep the focusable groups at the same tree indices across both breakpoints.
        let eyebrow = |en: &'static str, zh: &'static str| row![].push_maybe(expanded.then(|| {
            row![display(en, 11), text(zh).size(11), Space::new(5, 1)].spacing(3).align_y(Center)
        }));
        let mut tools = row![].spacing(4).align_y(Center);
        for (page, key) in [(Page::Advanced,"追"), (Page::Speed,"测"), (Page::Diagnostics,"诊"), (Page::Dns,"D")] {
            let selected = page == self.page;
            let stroke = if selected { ui::ON_SIGNAL } else { ui::COMMAND_INK };
            let badge = container(title(key, 12)).center_x(24).center_y(24).style(move |_| container::Style {
                border: Border::default().color(stroke).width(1), ..Default::default()
            });
            let mut label = row![badge].align_y(Center).spacing(4);
            let name = page.label().0;
            if !compact { label = label.push(text(name).size(12)); }
            let tone = Tone::Tool(selected, compact.then_some(name));
            tools = tools.push(ui::press(label, tone, jump(page), Length::Shrink, 36));
        }
        let status: Element<'_, Message> = if expanded {
            // Give the scope and both live rates separate lines within the 36px track.
            let state = if self.guard_reading() == Some(cn_client::RuntimeGuard::Blocked) { "内核已阻断" }
                else { self.connection_state() };
            let scope = text(format!("{state} │ {}", self.takeover_scope())).size(12);
            let t = &self.sample.traffic;
            let mut rates = row![].align_y(Center).spacing(4);
            if t.history.is_empty() {
                rates = rates.push(text("未采样").size(12));
            } else {
                for (arrow, value, ink) in [("↑", t.up_bps, ui::UPLOAD), ("↓", t.down_bps, ui::DOWNLOAD)] {
                    rates = rates.push(text(arrow).size(13).color(ink))
                        .push(display(rate(value), 12).color(ink));
                }
            }
            container(column![scope, rates].align_x(Center)).center_x(Length::Fill).into()
        } else {
            Space::new(Length::Fill, 1).into()
        };
        let gap = if expanded { Length::Fixed(12.0) } else { Length::Fill };
        let dock = row![eyebrow("MODE /", "模式"), self.mode_controls(true), Space::new(gap, 1),
            eyebrow("TOOLS /", "工具"), tools, status, eyebrow("THEME /", "外观"), self.theme_controls(true)]
            .align_y(Center);
        container(dock).width(Length::Fill)
            .padding(if compact { [8,8] } else { [12,20] }).style(ui::command).into()
    }

    pub(super) fn view(&self) -> Element<'_, Message> {
        if self.disconnect_confirm {
            let buttons = row![action("取消", Tone::Panel, Some(Message::CancelTakeover)),
                action("断开连接", Tone::Primary, Some(Message::Listener(false)))].spacing(12);
            let band = column![title("是否断开连接？", 20), caption("断开后，流量不再经过 ClashNext。"), buttons]
                .padding(32).spacing(16).align_x(Center).width(Length::Fill);
            return container(container(band).style(ui::board)).center_x(Length::Fill).center_y(Length::Fill)
                .style(ui::command).into();
        }
        let page = match self.page {
            Page::Status => self.overview(),
            Page::Routing => self.routing(),
            Page::Connections => self.connections(),
            Page::Profile | Page::Subscriptions => self.profile(),
            Page::Settings => self.service(),
            Page::Network => self.network_panel(),
            Page::Advanced => self.advanced().push(self.exit_board()),
            Page::Traffic => self.traffic(),
            Page::Rules => self.rule_book(),
            Page::Dns => self.dns_dashboard(),
            Page::Tests if self.manual.is_some() => self.manual_panel(),
            Page::Tests | Page::Capture => match &self.dns_lab {
                Some(form) if self.page == Page::Tests => form.view(self.takeover_scope(), false).push(self.health_panel()),
                Some(form) => form.view(self.takeover_scope(), true),
                None => self.capture_panel(),
            },
            Page::Nodes => self.inventory(),
            Page::Speed => column![self.measurements()],
            Page::Diagnostics => self.diagnostics(),
            Page::Rewrite => column![self.session_panel()],
            Page::Mitm => column![self.certificate.view()],
        };
        let content = if self.page == Page::Status { page } else {
            let active = if self.page == Page::Profile && self.feeds.open { Page::Subscriptions } else { self.page };
            let (zh, en) = active.label();
            let name = if en == zh { display(en, 34) } else { title(zh, 34) };
            let mut header = row![active.tint(name)].spacing(14).align_y(Center);
            if en != zh { header = header.push(active.tint(display(en, 14))); }
            let header = header.push(hatch());
            column![header, page].spacing(16).padding(if self.wide() { 24 } else { 16 })
        };
        let body = scrollable(content.width(Length::Fill)).id(scrollable::Id::new("dashboard-body"))
            .height(Length::Fill).width(Length::Fill);
        container(row![self.rail(), column![body, self.dock()].width(Length::Fill).height(Length::Fill)])
            .width(Length::Fill).height(Length::Fill).style(ui::surface).into()
    }

    fn rule_book(&self) -> Column<'_, Message> {
        const PAGE: usize = 48;
        let total = self.sample.rule_count as usize;
        let start = self.rule_offset.min(total.saturating_sub(1)) / PAGE * PAGE;
        let table = self.runtime.rules();
        let mut rows = column![
            title(format!("{total} 条规则 │ {} │ CNRB {} B", self.pins.scope.label, table.as_cnrb_bytes().len()), 17),
            caption("按编号顺序比对。命中数统计当前规则集；查看请求仅显示仍在活动或经授权保留的记录。"),
            row![action("上一页", Tone::Panel, (start > 0).then(|| Message::RuleOffset(start - PAGE))),
                action("下一页", Tone::Panel, (start + PAGE < total).then_some(Message::RuleOffset(start + PAGE))),
                action("测试一个域名", Tone::Panel, jump(Page::Advanced)),
                action("配置文件", Tone::Panel, jump(Page::Profile))].spacing(8),
        ].spacing(10);
        let hits = &self.sample.rule_hits;
        let measured = !hits.is_empty() || self.sample.traffic.daily.is_some();
        if measured {
            let mut top = Vec::with_capacity(6);
            let mut groups = BTreeMap::new();
            let mut sum = 0u64;
            for (&index, &n) in hits {
                if n == 0 { continue; }
                let target = self.sample.rule_targets.get(&index).map_or("策略未记录", String::as_str);
                sum = sum.saturating_add(n);
                let bin = groups.entry(target).or_insert(0u64);
                *bin = bin.saturating_add(n);
                let i = top.partition_point(|&(_, _, count)| count >= n);
                if i < 6 {
                    if top.len() == 6 { top.pop(); }
                    top.insert(i, (index, target, n));
                }
            }
            let mut most = column![Page::Rules.tint(title(format!("命中最多 │ 共 {sum} 次"), 16))].spacing(6).width(Length::Fill);
            let peak = top.first().map_or(0, |row| row.2);
            for (index, target, n) in top {
                let kind = self.sample.rule_kinds.get(&index).map_or("", String::as_str);
                let label = row![text(format!("No.{:02} {kind} {target}", index+1)).size(13).width(Length::Fill),
                    instruments::meter(n, peak, policy_slot(target), None), display(n.to_string(), 14)].align_y(Center).spacing(8);
                most = most.push(ui::press(label, Tone::Flat, Some(Message::RuleRequests(Some(index))), Length::Fill, 30));
            }
            let mut by_group = column![Page::Routing.tint(title("按策略", 16))].spacing(6).width(Length::Fill);
            let mut groups: Vec<_> = groups.into_iter().collect();
            groups.sort_unstable_by_key(|row| std::cmp::Reverse(row.1));
            let peak = groups.first().map_or(0, |row| row.1);
            for (target, n) in groups {
                by_group = by_group.push(row![text(target).size(14).width(Length::Fill),
                    instruments::meter(n, peak, policy_slot(target), None), display(n.to_string(), 14)].align_y(Center).spacing(8));
            }
            if sum == 0 { by_group = by_group.push(caption("当前规则集还没有命中。")); }
            rows = if self.wide() { rows.push(row![most, by_group].spacing(24)) } else { rows.push(most).push(by_group) };
        } else { rows = rows.push(caption("规则命中未采样。")); }
        let mut pair = row![].spacing(24);
        let mut paired = false;
        for (i, (kind, target)) in table.rule_targets().skip(start).take(PAGE).enumerate() {
            let index = start + i;
            let n = hits.get(&index).copied().unwrap_or(0);
            let mut entry = row![display(format!("No.{:02}", index+1), 14), swatch(policy_slot(target)),
                text(format!("{}  ›  {target}", cn_client::rule_type_slug(kind))).size(14).width(Length::Fill),
                caption(if measured { format!("命中 {n}") } else { "未采样".into() })].align_y(Center).spacing(8);
            if n > 0 || (!measured && self.sample.connections.iter().any(|c| c.rule_index == Some(index))) {
                entry = entry.push(ui::press(title("查看请求", 13), Tone::Flat, Some(Message::RuleRequests(Some(index))), Length::Shrink, 32));
            }
            pair = pair.push(container(record(entry)).width(Length::Fill));
            paired = !paired && self.wide();
            if !paired { rows = rows.push(pair); pair = row![].spacing(24); }
        }
        if paired { rows = rows.push(pair.push(Space::new(Length::Fill, 1))); }
        column![panel(rows)]
    }

    fn flow(&self) -> Element<'_, Message> {
        let t = &self.sample.traffic;
        let mut body = column![heading("THROUGHPUT", "实时速率", 20),
            row![title("运行累计", 22), display(bytes(t.bytes_uploaded.saturating_add(t.bytes_downloaded)), 22)]
                .spacing(8).align_y(Center),
            row![ui::upload(text("已上传").size(13)), ui::upload(display(format!("{} B", t.bytes_uploaded), 13)),
                ui::download(text("已下载").size(13)), ui::download(display(format!("{} B", t.bytes_downloaded), 13))].spacing(6)];
        if t.history.len() >= 2 && self.sample.capabilities.traffic_history {
            let first = t.history.len().saturating_sub(36);
            let history = &t.history[first..];
            body = body.push(caption(format!("最近 {} 个速率样本，分别按峰值缩放", history.len())))
                .push(row![ui::upload(text("上传").size(13)), ui::upload(display(rate(t.up_bps), 13))].spacing(6))
                .push(mono(spark(history.iter().map(|x| x.up_bps))).size(15))
                .push(row![ui::download(text("下载").size(13)), ui::download(display(rate(t.down_bps), 13))].spacing(6))
                .push(mono(spark(history.iter().map(|x| x.down_bps))).size(15));
        } else { body = body.push(empty("有足够的采样后将在此显示速率。")); }
        panel(body)
    }

    fn exit_counts(&self) -> ExitCounts {
        ExitCounts::collect(self.sample.nodes.values(), self.sample.sampled_unix_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn summary_follows_live_mode_and_keeps_lowercase_group_names() {
        use cn_dataplane::runtime::ProxyRuntime;
        use cn_ir::model::RoutingMode;
        let profile = "proxy-groups:\n  - {name: global, type: select, proxies: [REJECT, DIRECT]}\n  - {name: 节点选择, type: select, proxies: [DIRECT, global]}\nrules: ['MATCH,节点选择']";
        let runtime = ProxyRuntime::from_profile(&crate::profile::parse("clash", profile.as_bytes()).unwrap()).unwrap();
        let read = || {
            let snapshot = runtime.snapshot_v2_typed(false);
            summary_choices(&snapshot).map(|(a, b)| format!("{a}/{b}")).collect::<Vec<_>>()
        };
        assert_eq!(read(), ["节点选择/DIRECT", "global/REJECT"]);
        runtime.select_group("global", "DIRECT").unwrap();
        assert_eq!(read(), ["节点选择/DIRECT", "global/DIRECT"]);
        runtime.set_routing_mode(RoutingMode::Global);
        assert_eq!(read(), ["GLOBAL/global"]);
        runtime.set_routing_mode(RoutingMode::Direct);
        assert_eq!(read(), ["直连/DIRECT"]);
    }

    #[test]
    fn large_totals_and_rates_fit_the_same_decimal_scale() {
        assert_eq!(rate(0), "0 B/s");
        assert_eq!(rate(1_000_000_000_000), "1.00 TB/s");
        assert_eq!(bytes(1_500_000_000_000_000), "1.50 PB");
        assert_eq!(rate(u64::MAX), "18.45 EB/s");
    }

    #[test]
    fn route_readings_distinguish_cached_fake_ips_from_resolution_and_keep_the_snapshot() {
        let trace = serde_json::from_value(serde_json::json!({
            "schema_version":3, "origin":"live_runtime", "status":"ok",
            "dns_step":{"status":"fake_ip_cached"}, "rule_step":{"status":"needs_address"},
            "group_hops":[], "outbound_chain":[]
        })).unwrap();
        let report = route_explanation(&trace);
        let (summary, raw) = report.split_once("// SNAPSHOT\n").unwrap();
        assert!(summary.contains("解析 │ 已缓存 Fake-IP"));
        assert!(summary.contains("规则 │ 需要解析 IP"));
        assert_eq!(serde_json::from_str::<serde_json::Value>(raw).unwrap()["dns_step"]["status"], "fake_ip_cached");
    }

    #[test]
    fn exit_failure_is_not_a_latency_timeout_and_zero_is_a_real_sample() {
        let mut node: RuntimeNodeSnapshotV2 = serde_json::from_value(serde_json::json!({
            "name":"新加坡 04", "protocol":"trojan", "udp":true, "healthy":false,
            "active_connections":0, "success_count":0, "failure_count":1, "last_error":"timed_out"
        })).unwrap();
        assert_eq!(Exit::of(&node, 1), Exit::None);
        assert_eq!(mismatch(&node, 1), None);
        assert_eq!(reliability(&node).matches("未采样").count(), 2);
        node.exit_failed_unix_ms = Some(1);
        assert_eq!(Exit::of(&node, 2), Exit::Failed(1));
        node.success_ewma_ppm = Some(0);
        node.disconnect_count = Some(0);
        assert!(reliability(&node).contains("0.0% │ 掉线 0 次"));
    }

    #[test]
    fn only_current_exit_evidence_can_expose_a_conflict() {
        let mut node: RuntimeNodeSnapshotV2 = serde_json::from_value(serde_json::json!({
            "name":"新加坡 04", "protocol":"trojan", "udp":true, "healthy":true,
            "active_connections":0, "success_count":0, "failure_count":0,
            "exit_observation":{"exit_ip":"192.0.2.1", "country_code":" jp ", "observed_unix_ms":2}
        })).unwrap();
        let counts = |node: &RuntimeNodeSnapshotV2, now| ExitCounts::collect(std::iter::once(node), now);
        assert_eq!(exit_label(&node, 1), "未核验");
        assert_eq!(counts(&node, 1).health(), None);
        assert_eq!(counts(&node, 1).mismatches, None);
        node.exit_failed_unix_ms = Some(1);
        assert_eq!(Exit::of(&node, 1), Exit::Failed(1));
        assert!(exit_label(&node, 2).contains("出口不符"));
        assert_eq!(counts(&node, 86_400_001).mismatches, Some(1));
        let history = exit_label(&node, 86_400_002);
        assert!(history.contains("已过期") && history.contains("历史出口") && history.contains("日本"));
        assert!(!history.contains("出口不符"));
        assert_eq!(counts(&node, 86_400_002).mismatches, None);
        node.exit_failed_unix_ms = Some(3);
        assert_eq!(counts(&node, 2).mismatches, Some(1));
        for time in [2, 3] {
            node.exit_failed_unix_ms = Some(time);
            let label = exit_label(&node, 3);
            assert!(label.starts_with("核验失败") && !label.contains("192.0.2.1") && !label.contains("日本"));
            assert_eq!(counts(&node, 3).mismatches, None);
            assert_eq!(counts(&node, 3).health(), Some(false));
        }
        node.exit_failed_unix_ms = None;
        node.name = "新加坡 / 日本".into();
        assert_eq!(counts(&node, 3).mismatches, None);
        node.name = "日本".into();
        assert_eq!(counts(&node, 3).mismatches, Some(0));
        for code in ["XX", "zz", "", "1A", "unknown"] {
            node.exit_observation.as_mut().unwrap().country_code = Some(code.into());
            assert!(exit_label(&node, 3).contains("地区未确认"));
            assert_eq!(counts(&node, 3).mismatches, None);
        }
        node.exit_observation.as_mut().unwrap().country_code = Some("fr".into());
        assert!(exit_label(&node, 3).contains("FR"));
        assert_eq!(counts(&node, 3).mismatches, Some(1));
    }
}
