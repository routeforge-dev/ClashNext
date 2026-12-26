//! dNodes: the same snapshot drives the list, the compact grid and the exit map.
use super::*;
use iced::widget::column;
use super::super::input;
use cn_rules::asn::{LineClass, LineVerdict};

pub(super) fn path_summary(node: &RuntimeNodeSnapshotV2) -> Column<'_, Message> {
    let mut view = column![Page::Advanced.tint(title("网络路径", 15))].spacing(6);
    let Some(path) = &node.path else { return view.push(caption("未探测")); };
    let line = match &path.verdict {
        LineVerdict::Optimized(label) => format!("优化线路 {label}"),
        LineVerdict::Ordinary(label) => format!("普通线路 {label}"),
        LineVerdict::Subscription(label) => format!("订阅标注 {label}"),
        LineVerdict::Unknown => "线路未确认".into(),
    };
    let asns = path.segments.iter().map(|s| format!("AS{}", s.asn)).collect::<Vec<_>>().join(" › ");
    view = view.push(caption(format!("{} 跳 │ {asns} │ {line}", path.hops)));
    for group in path.segments.chunks(3) {
        let mut strip = row![].spacing(3);
        for segment in group {
            let slot = match segment.class {
                LineClass::Metro => 6, LineClass::Backbone => 3, LineClass::Premium => 0,
                LineClass::International => 5, LineClass::Unknown => 7,
            };
            let line = container(Space::new(Length::Fill, 4)).style(move |theme| container::Style {
                background: Some(ui::palette(theme).data[slot].into()), ..Default::default()
            });
            strip = strip.push(column![line, caption(format!("AS{}", segment.asn)), caption(format!("{} 跳", segment.hops))]
                .width(Length::FillPortion(u16::from(segment.hops.max(1)))));
        }
        view = view.push(strip);
    }
    if let Some(ttl) = path.silent_tail_from { view = view.push(caption(format!("第 {ttl} 跳起无响应；不代表节点故障。"))); }
    view = view.push(row![title("入口", 13), hatch(), title("加密隧道", 13), hatch(), title("出口", 13)].align_y(Center).spacing(6))
        .push(caption("节点入口之后是加密隧道，看不到中间跳。"))
        .push(title("跳 / 地址 / ASN / 网络 / 类型 / RTT", 13));
    for hop in &path.details {
        let address = hop.addr.map(|ip| ip.to_string()).unwrap_or_else(|| "* * *".into());
        let asn = hop.asn.map(|id| format!("AS{id}")).unwrap_or_default();
        let time = hop.rtt_ms.map(|ms| format!("{ms:.1} ms")).unwrap_or_default();
        let class = match hop.class {
            LineClass::Metro => "城域网", LineClass::Backbone => "骨干网", LineClass::Premium => "精品网",
            LineClass::International => "国际", LineClass::Unknown => "—",
        };
        view = view.push(caption(format!("{:02} │ {address}  {asn}  {}  {class}  {time}", hop.ttl, hop.name.as_deref().unwrap_or(""))));
    }
    view
}

impl NodeFilter {
    fn matches(self, node: &RuntimeNodeSnapshotV2, now: u64) -> bool {
        match self {
            Self::All => true,
            Self::Timeout => node.last_error.as_deref() == Some("timed_out"),
            Self::Mismatch => mismatch(node) == Some(true),
            Self::Unverified => Exit::of(node, now) != Exit::Verified,
        }
    }
}

fn cell<'a>(node: &'a RuntimeNodeSnapshotV2, selected: bool, view: NodeView, now: u64) -> Element<'a, Message> {
    let state = Exit::of(node, now);
    let code = if view == NodeView::Map { country(node) } else { claim(node) };
    let conflict = mismatch(node) == Some(true);
    let slot = if view == NodeView::Map && conflict { 2 } else { code.map(region_slot).unwrap_or(7) };
    let key = container(Space::new(Length::Fill, 5)).style(move |theme| container::Style {
        background: Some(ui::palette(theme).data[slot].into()), ..Default::default()
    });
    let output = match view {
        NodeView::List => format!("{} │ 握手 {} │ 端到端 {} │ {}\n{}", node.protocol, ms(node.handshake_rtt_ms),
            ms(node.probe_rtt_ms), reliability(node), exit_label(node, now)),
        NodeView::Grid if NodeFilter::Timeout.matches(node, now) => "超时".into(),
        NodeView::Grid => ms(node.probe_rtt_ms),
        NodeView::Map if state != Exit::Verified => state.label().into(),
        NodeView::Map => code.map(region).unwrap_or("出口未确认").to_owned(),
    };
    let mut label = column![title(node.name.as_str(), 14)].spacing(4);
    if view == NodeView::List {
        label = label.push(node_tags(node, now));
    } else if conflict {
        label = label.push(status_chip("出口不符", true));
    } else if view == NodeView::Map && state != Exit::Verified {
        label = label.push(hatch());
    } else { label = label.push(protocol_tag(&node.protocol)); }
    label = label.push(text(output).size(13));
    let tint = (view == NodeView::Map).then_some(slot);
    column![key, ui::press(label, Tone::Node { selected, tint },
        Some(Message::NodeSelect(node.name.clone())), Length::Fill, if view == NodeView::List { 90 } else { 112 })]
        .width(Length::Fill).into()
}

impl Dashboard {
    pub(in super::super) fn trace_path(&self) -> Column<'_, Message> {
        let Some(node) = self.trace_node.as_ref().filter(|_| !self.trace.is_empty()).and_then(|n| self.sample.nodes.get(n))
            else { return column![]; };
        let mut header = column![caption(format!("{} │ 最近的路径探测，并非请求时的测量", node.name))];
        if self.page == Page::Advanced { header = header.push(caption(exit_label(node, self.sample.sampled_unix_ms))); }
        header.push(path_summary(node))
    }

    pub(super) fn inventory(&self) -> Column<'_, Message> {
        let tab = |label, mode| action(label, Tone::PanelChoice(self.node_view == mode), Some(Message::NodeView(mode)));
        let controls = row![tab("列表", NodeView::List), tab("方格", NodeView::Grid), tab("出口地图", NodeView::Map),
            input("节点名称、地区或协议", &self.search).on_input(Message::Search),
            action("测速", Tone::Panel, jump(Page::Speed))].spacing(6).align_y(Center);
        let query = self.search.to_lowercase();
        let now = self.sample.sampled_unix_ms;
        let visible = |node: &RuntimeNodeSnapshotV2| self.node_filter.matches(node, now) && (query.is_empty()
            || node.name.to_lowercase().contains(&query) || node.protocol.to_lowercase().contains(&query)
            || country(node).is_some_and(|code| code.eq_ignore_ascii_case(&query) || region(code).to_lowercase().contains(&query)));
        let mut filters = row![].spacing(6).align_y(Center);
        for (mode, label) in [(NodeFilter::All, "全部"), (NodeFilter::Timeout, "超时"),
            (NodeFilter::Mismatch, "出口不符"), (NodeFilter::Unverified, "出口未确认")] {
            let n = self.sample.nodes.values().filter(|node| mode.matches(node, now)).count();
            filters = filters.push(ui::press(title(format!("{label} {n}"), 13), Tone::PanelChoice(self.node_filter == mode),
                Some(Message::NodeFilter(mode)), Length::Shrink, 36));
        }
        let test = if self.can_probe_node() && !self.sample.nodes.is_empty() { Some(Message::Probe(None)) } else { None };
        filters = filters.push(action("测试全部", Tone::Panel, test));
        let map = self.node_view == NodeView::Map;
        let mut nodes = self.sample.nodes.values().filter(|node| !map || mismatch(node) == Some(true))
            .chain(self.sample.nodes.values().take(if map { usize::MAX } else { 0 }).filter(|node| mismatch(node) != Some(true)))
            .filter(|node| visible(node)).peekable();
        let mut page = column![controls, filters, caption(self.exit_counts())].spacing(12);
        if !self.routing_note.is_empty() { page = page.push(caption(&self.routing_note)); }
        let Some(&first) = nodes.peek() else { return page.push(empty(if self.sample.nodes.is_empty() {
            "导入配置或订阅后，所有节点会列在这里。"
        } else { "没有符合条件的节点。" })); };
        let selected = self.selected_node.as_ref().and_then(|name| self.sample.nodes.get(name))
            .filter(|node| visible(node))
            .unwrap_or(first);
        let width = self.main_width() - if self.wide() { 360.0 } else { 40.0 };
        let columns = if self.node_view == NodeView::List { 1 } else { (width / 142.0).floor().max(1.0) as usize };
        let mut grid = column![].spacing(12);
        let mut line = row![].spacing(12);
        let mut col = 0;
        for node in nodes {
            line = line.push(cell(node, node.name == selected.name, self.node_view, self.sample.sampled_unix_ms));
            col += 1;
            if col == columns { grid = grid.push(line); line = row![].spacing(12); col = 0; }
        }
        if col > 0 {
            for _ in col..columns { line = line.push(Space::new(Length::Fill, 1)); }
            grid = grid.push(line);
        }
        let groups: Vec<_> = self.sample.groups.values().filter(|g| g.all.contains(&selected.name)).map(|g| g.name.as_str()).collect();
        let reading = if NodeFilter::Timeout.matches(selected, now) { "超时".into() } else { ms(selected.probe_rtt_ms) };
        let dial = stack![instruments::rtt_ticks(), container(column![caption("端到端"), title(reading, 21)]
            .align_x(Center)).center_x(148).center_y(148)];
        let mut readout = column![title(selected.name.as_str(), 20), node_tags(selected, now),
            container(dial).center_x(Length::Fill),
            caption(format!("握手 RTT  {}", ms(selected.handshake_rtt_ms))),
            caption(format!("EWMA RTT  {}", ms(selected.ewma_rtt_ms))),
            reliability_label(selected),
            caption(if selected.success_count != 0 || selected.failure_count != 0 {
                format!("成功 {} │ 失败 {}", selected.success_count, selected.failure_count)
            } else { "连接样本未采样".into() }),
            record(caption(exit_label(selected, self.sample.sampled_unix_ms))),
            caption(format!("所在策略组 │ {}", if groups.is_empty() { "没有".into() } else { groups.join(" / ") })),
            path_summary(selected)];
        if let Some(error) = &selected.last_error { readout = readout.push(caption(format!("最近错误 │ {error}"))); }
        readout = readout.push(action("测试", Tone::Panel, if self.can_probe_node() {
            Some(Message::Probe(Some(selected.name.clone())))
        } else { jump(Page::Speed) }));
        if self.wide() {
            let height = (self.viewport.height - 320.0).max(200.0);
            page = page.push(row![scrollable(grid).width(Length::Fill).height(height).id(scrollable::Id::new("inventory")),
                scrollable(panel(readout)).width(300).height(height).id(scrollable::Id::new("node-reader"))].spacing(16));
        } else { page = page.push(grid).push(panel(readout)); }
        page
    }
}
