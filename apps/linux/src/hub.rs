//! The tray and Alt+1…6 use PAGES. Visual order is independent of those IDs.
use super::{action, caption, empty, figure, heading, ms, panel, record, spark, title, ui,
    Dashboard, Message, Page, ProxyLease, Tone, PAGES};
use cn_client::{ConnectionSnapshotV2, RuntimeNodeSnapshotV2};
use iced::{Alignment::Center, Border, Color, Element, Length, Padding, Task};
use iced::widget::{column, container, row, scrollable, stack, text, Column, Space};
use std::collections::BTreeMap;

#[path = "instruments.rs"]
mod instruments;
use instruments::{dial, hatch, icon, Segment};
#[path = "overview.rs"]
mod overview;
#[path = "inventory.rs"]
mod inventory;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum NodeView { Grid, Map, List }

const RAIL: u16 = 116;
const NAV: &[&[Page]] = &[
    &[Page::Status, Page::Connections, Page::Traffic],
    &[Page::Routing, Page::Rules, Page::Dns],
    &[Page::Rewrite, Page::Mitm],
    &[Page::Profile, Page::Subscriptions, Page::Nodes],
    &[Page::Advanced, Page::Speed, Page::Diagnostics],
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
            Self::Diagnostics => ("诊断", "DIAGNOSTICS"),
            Self::Settings => ("设置", "SETTINGS"),
        }
    }
}

pub(super) fn top() -> Task<Message> {
    scrollable::snap_to(scrollable::Id::new("dashboard-body"), scrollable::RelativeOffset::START)
}

fn display(value: impl Into<String>, size: u16) -> iced::widget::Text<'static> {
    text(value.into()).font(ui::DISPLAY).size(size)
}

fn jump(page: Page) -> Option<Message> { Some(Message::Page(page)) }

pub(super) fn route_explanation(trace: &cn_client::RouteTraceV2) -> String {
    use std::fmt::Write;
    let mut text = String::new();
    if let Some(error) = &trace.error { let _ = writeln!(text, "无法追踪 │ {}", error.category); }
    if let Some(input) = &trace.input { let _ = writeln!(text, "地址 │ {}", input.target); }
    if let Some(dns) = &trace.dns_step {
        let _ = writeln!(text, "解析 │ {}  {}", dns.status, dns.resolved_ip.as_deref().unwrap_or(""));
    }
    if let Some(rule) = &trace.rule_step {
        let _ = write!(text, "规则 │ ");
        if let Some(index) = rule.rule_index { let _ = write!(text, "No.{:02}  ", index+1); }
        let _ = writeln!(text, "{}  {}", rule.kind.as_deref().unwrap_or(&rule.status), rule.target.as_deref().unwrap_or(""));
        for sub in &rule.sub_rules { let _ = writeln!(text, "    {sub}"); }
    }
    for group in &trace.group_hops { let _ = writeln!(text, "策略 │ {} › {}", group.group, group.selected); }
    for hop in &trace.outbound_chain {
        let _ = writeln!(text, "节点 │ {}  {}", hop.node, hop.protocol);
        let _ = writeln!(text, "延迟 │ RTT {}  EWMA {}", ms(hop.rtt_ms), ms(hop.ewma_rtt_ms));
    }
    if let Some(result) = &trace.final_action { let _ = writeln!(text, "结果 │ {result}"); }
    if let Ok(raw) = serde_json::to_string_pretty(trace) { let _ = write!(text, "\n// SNAPSHOT\n{raw}"); }
    text
}

fn bytes(value: u64) -> String {
    match value {
        0..=999 => format!("{value} B"),
        1_000..=999_999 => format!("{:.2} KB", value as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.2} MB", value as f64 / 1e6),
        _ => format!("{:.2} GB", value as f64 / 1e9),
    }
}

fn swatch<'a>(slot: usize) -> Element<'a, Message> {
    container(Space::new(10, 10)).style(move |theme| container::Style {
        background: Some(ui::palette(theme).data[slot].into()), ..Default::default()
    }).into()
}

fn policy_slot(name: &str) -> usize {
    match name {
        "流媒体" => 0, "AI 服务" => 1, "漏网之鱼" => 2, "节点选择" => 3,
        "自动选择" => 5, "DIRECT" | "直连" => 6, _ => 7,
    }
}

fn country(node: &RuntimeNodeSnapshotV2) -> Option<&str> {
    node.exit_observation.as_ref()?.country_code.as_deref().filter(|s| !s.is_empty())
}

fn region_slot(code: &str) -> usize {
    match code {
        "TW" => 0, "KR" => 1, "HK" => 2, "US" => 3, "SG" => 4, "JP" => 5, _ => 7,
    }
}

fn region(code: &str) -> &str {
    match code {
        "TW" => "台湾", "KR" => "韩国", "HK" => "香港", "US" => "美国", "SG" => "新加坡",
        "JP" => "日本", "GB" => "英国", "DE" => "德国", "CN" => "中国大陆", _ => code,
    }
}

fn verified(node: &RuntimeNodeSnapshotV2, now: u64) -> bool {
    node.exit_observation.as_ref().is_some_and(|obs| now.saturating_sub(obs.observed_unix_ms) <= 86_400_000)
}

fn exit_label(node: &RuntimeNodeSnapshotV2, now: u64) -> String {
    let Some(obs) = &node.exit_observation else { return "未核验".into(); };
    format!("{} │ {}  {}  {}", if verified(node, now) { "已核验" } else { "已过期" },
        obs.exit_ip, country(node).map(region).unwrap_or("地区未采样"), obs.asn.as_deref().unwrap_or(""))
}

fn pair_body<'a>(name: &'static str, body: Element<'a, Message>, height: f32) -> Element<'a, Message> {
    container(scrollable(body).id(scrollable::Id::new(name)).height(height).width(Length::Fill))
        .width(Length::Fill).style(ui::board).into()
}

impl Dashboard {
    fn main_width(&self) -> f32 { self.viewport.width - f32::from(RAIL) }
    fn wide(&self) -> bool { self.main_width() >= 900.0 }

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
        let seal = container(display("CN", 19).color(ui::ON_SIGNAL)).center_x(40).center_y(31)
            .style(|theme| container::Style {
                background: Some(ui::palette(theme).signal.into()),
                border: Border::default().width(1.5).color(ui::ON_SIGNAL),
                shadow: iced::Shadow { color: ui::ON_SIGNAL, offset: iced::Vector::new(2.0, 2.0), blur_radius: 0.0 },
                ..Default::default()
            });
        let brand = column![seal, display("CLASHNEXT", 13)].spacing(4).align_x(Center);
        let mut nav = column![container(brand).center_x(Length::Fill).center_y(75)];
        for &group in NAV {
            let mut items = group.iter().copied().filter(|&page| self.available(page)).peekable();
            if items.peek().is_none() { continue; }
            nav = nav.push(ui::rule()).push(Space::new(1, 4));
            for page in items {
                let current = if self.page == Page::Profile && self.feeds.open { Page::Subscriptions } else { self.page };
                let selected = current == page;
                let (name, _) = page.label();
                let label = if selected { title(name, 14) } else { text(name).size(14) };
                nav = nav.push(ui::press(row![icon(page, selected, 20), label].align_y(Center).spacing(8),
                    Tone::Destination(selected), jump(page), Length::Fill, 40));
            }
            nav = nav.push(Space::new(1, 4));
        }
        nav = nav.push(ui::rule()).push(container(caption(env!("CARGO_PKG_VERSION"))).center_x(Length::Fill).padding(8));
        container(scrollable(nav).height(Length::Fill)).width(RAIL).height(Length::Fill).style(ui::board).into()
    }

    fn dock(&self) -> Element<'_, Message> {
        let compact = self.main_width() < 900.0;
        let labels = self.main_width() >= 1100.0;
        let eyebrow = |s| text(s).size(11).color(iced::color!(0xB4B7BF));
        let mut dock = row![].align_y(Center).spacing(if compact { 6 } else { 12 });
        if labels { dock = dock.push(eyebrow("MODE / 模式")); }
        dock = dock.push(self.mode_controls(true));
        if labels { dock = dock.push(eyebrow("TOOLS / 工具")); }
        let mut tools = row![].spacing(2).align_y(Center);
        for (page, key) in [(Page::Advanced,"追"), (Page::Speed,"测"), (Page::Diagnostics,"诊"), (Page::Dns,"D")] {
            let selected = page == self.page;
            let stroke = if selected { ui::ON_SIGNAL } else { ui::COMMAND_INK };
            let badge = container(title(key, 12)).center_x(24).center_y(24).style(move |_| container::Style {
                border: Border::default().color(stroke).width(1), ..Default::default()
            });
            let mut label = row![badge].align_y(Center).spacing(4);
            if !compact { label = label.push(text(page.label().0).size(12)); }
            tools = tools.push(ui::press(label, Tone::Tool(selected), jump(page), Length::Shrink, 36));
        }
        dock = dock.push(tools);
        if compact { dock = dock.push(Space::new(Length::Fill, 1)); }
        else {
            let t = &self.sample.traffic;
            let rates = if t.history.is_empty() { "未采样".into() }
                else { format!("↑ {}/s  ↓ {}/s", bytes(t.up_bps), bytes(t.down_bps)) };
            dock = dock.push(container(text(format!("{} │ {} │ {rates}", self.connection_state(), self.takeover_scope()))
                .size(12).color(ui::COMMAND_INK)).center_x(Length::Fill));
        }
        if labels { dock = dock.push(eyebrow("THEME / 外观")); }
        container(dock.push(self.theme_controls(true))).width(Length::Fill)
            .padding(if compact { [8,8] } else { [12,16] }).style(ui::command).into()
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
            Page::Advanced => self.advanced().push(self.exit_board()),
            Page::Traffic => self.traffic(),
            Page::Rules => self.rule_book(),
            Page::Dns => self.pair("lookup", self.query_panel(), "dns-results", panel(self.dns_results()), 380.0),
            Page::Nodes => self.inventory(),
            Page::Speed => column![self.measurements()],
            Page::Diagnostics => self.diagnostics(),
            Page::Rewrite => column![self.session_panel()],
            Page::Mitm => column![self.certificate.view()],
        };
        let content = if self.page == Page::Status { page } else {
            let active = if self.page == Page::Profile && self.feeds.open { Page::Subscriptions } else { self.page };
            let (zh, en) = active.label();
            let mut header = row![title(zh, 34), title(en, 13), hatch()].spacing(14).align_y(Center);
            if let Some((_, old, label)) = PAGES.iter().find(|entry| entry.0 == active && entry.1 != en) {
                header = header.push(caption(format!("{old} / {label}")));
            }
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
            caption("按配置顺序比对，命中第一条后使用对应策略。命中数只统计当前活动连接。"),
            row![action("上一页", Tone::Panel, (start > 0).then(|| Message::RuleOffset(start - PAGE))),
                action("下一页", Tone::Panel, (start + PAGE < total).then_some(Message::RuleOffset(start + PAGE))),
                action("测试一个域名", Tone::Panel, jump(Page::Advanced)),
                action("配置文件", Tone::Panel, jump(Page::Profile))].spacing(8),
        ].spacing(10);
        let mut hits = [0usize; PAGE];
        for c in &self.sample.connections {
            if let Some(n) = c.rule_index.and_then(|n| n.checked_sub(start)).and_then(|n| hits.get_mut(n)) { *n += 1; }
        }
        let mut pair = row![].spacing(24);
        let mut paired = false;
        for (i, (kind, target)) in table.rule_targets().skip(start).take(PAGE).enumerate() {
            let mut entry = row![display(format!("No.{:02}", start+i+1), 14), swatch(policy_slot(target)),
                text(format!("{kind:?}  ›  {target}")).size(14).width(Length::Fill)].align_y(Center).spacing(8);
            if hits[i] > 0 {
                entry = entry.push(action(format!("查看请求 {}", hits[i]), Tone::Panel, Some(Message::RuleRequests(Some(start+i)))));
            }
            pair = pair.push(container(record(entry)).width(Length::Fill));
            paired = !paired && self.wide();
            if !paired { rows = rows.push(pair); pair = row![].spacing(24); }
        }
        if paired { rows = rows.push(pair.push(Space::new(Length::Fill, 1))); }
        column![panel(rows)]
    }

    fn dns_results(&self) -> Column<'_, Message> {
        let mut results = BTreeMap::new();
        for c in &self.sample.connections {
            if let Some(status) = c.dns_status.as_deref() { *results.entry(status).or_insert(0usize) += 1; }
        }
        let mut body = column![title("DNS 查询结果", 15)].spacing(6);
        if results.is_empty() { return body.push(caption("未采样")); }
        body = body.push(caption("当前活动连接的 DNS 状态，按连接计，非查询总次数。"));
        for (label, count) in results {
            body = body.push(row![text(label).size(13).width(Length::Fill), display(count.to_string(), 15)]);
        }
        body
    }

    fn traffic(&self) -> Column<'_, Message> {
        let flow = self.flow();
        self.pair("flow", flow, "distribution", self.by_policy(), self.viewport.height - 196.0)
    }

    fn flow(&self) -> Element<'_, Message> {
        let t = &self.sample.traffic;
        let mut body = column![heading("THROUGHPUT", "实时速率", 20),
            title(format!("运行累计  {}", bytes(t.bytes_uploaded.saturating_add(t.bytes_downloaded))), 22),
            caption(format!("已上传 {} B / 已下载 {} B", t.bytes_uploaded, t.bytes_downloaded))];
        if t.history.len() >= 2 && self.sample.capabilities.traffic_history {
            let first = t.history.len().saturating_sub(36);
            let history = &t.history[first..];
            body = body.push(caption(format!("最近 {} 个速率样本，分别按峰值缩放", history.len())))
                .push(caption(format!("上传  {}/s", bytes(t.up_bps))))
                .push(figure(spark(history.iter().map(|x| x.up_bps))))
                .push(caption(format!("下载  {}/s", bytes(t.down_bps))))
                .push(figure(spark(history.iter().map(|x| x.down_bps))));
        } else { body = body.push(empty("有足够的采样后将在此显示速率。")); }
        panel(body)
    }

    fn health_checks(&self) -> [(&'static str, Option<bool>); 6] {
        let nodes = &self.sample.nodes;
        let tested = nodes.values().any(|n| n.last_sample_unix_ms.is_some());
        [ ("监听端口", self.listener.state.borrow().as_ref().map_or(Some(false), |addr| addr.map(|_| true))),
          ("接管回读", Some(self.proxy != ProxyLease::Unconfirmed && !self.sample.takeover.kill_switch_tripped)),
          ("策略手选", Some(!self.pins.blocked())),
          ("节点健康", tested.then(|| nodes.values().all(|n| n.last_sample_unix_ms.is_none() || n.healthy))),
          ("接管偏好", Some(self.preference.is_ok())),
          ("系统 DNS 接管", self.listener_running().then_some(self.sample.takeover.tun_active && self.sample.takeover.dns_enabled)) ]
    }

    fn diagnostics(&self) -> Column<'_, Message> {
        let mut checks = column![title("检查结果", 18), caption(self.takeover_scope())];
        for (label, state) in self.health_checks() {
            let state = match state { Some(true) => "正常", Some(false) => "需要看一眼", None => "未测试" };
            checks = checks.push(record(row![text(label).width(Length::Fill), title(state, 14)]));
        }
        let mut timeline = column![title("时间线", 18), caption("内核运行事件 │ UTC")];
        if self.sample.events.is_empty() { timeline = timeline.push(empty("当前没有运行事件。")); }
        for event in self.sample.events.iter().rev() {
            let t = event.unix_ms / 1000;
            timeline = timeline.push(record(row![figure(format!("{:02}:{:02}:{:02}", t/3600%24, t/60%60, t%60)),
                text(format!("{:?}", event.kind)).size(14)].spacing(12)));
        }
        self.pair("health", panel(checks), "timeline", panel(timeline), 384.0).push(self.doctor_panel()).spacing(16)
    }
}
