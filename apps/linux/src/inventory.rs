//! dNodes: the same snapshot drives the list, the compact grid and the exit map.
use super::*;
use iced::widget::column;
use super::super::input;
use cn_rules::asn::{LineClass, LineVerdict};

fn path_summary(node: &RuntimeNodeSnapshotV2) -> Column<'_, Message> {
    let mut view = column![title("网络路径", 15)].spacing(6);
    let Some(path) = &node.path else { return view.push(caption("未探测")); };
    let line = match &path.verdict {
        LineVerdict::Optimized(label) => format!("优化线路 {label}"),
        LineVerdict::Ordinary(label) => format!("普通线路 {label}"),
        LineVerdict::Subscription(label) => format!("订阅标注 {label}"),
        LineVerdict::Unknown => "线路未确认".into(),
    };
    view = view.push(caption(format!("{} 跳 │ {line}", path.hops)));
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
    for hop in &path.details {
        let address = hop.addr.map(|ip| ip.to_string()).unwrap_or_else(|| "* * *".into());
        let asn = hop.asn.map(|id| format!("AS{id}")).unwrap_or_default();
        let time = hop.rtt_ms.map(|ms| format!("{ms:.1} ms")).unwrap_or_default();
        view = view.push(caption(format!("{:02} │ {address}  {asn}  {}  {time}", hop.ttl, hop.name.as_deref().unwrap_or(""))));
    }
    view.push(caption("节点入口之后是加密隧道，看不到中间跳。"))
}

fn cell<'a>(node: &'a RuntimeNodeSnapshotV2, selected: bool, view: NodeView, now: u64) -> Element<'a, Message> {
    let code = country(node);
    let slot = code.map(region_slot).unwrap_or(7);
    let key = container(Space::new(Length::Fill, 5)).style(move |theme| container::Style {
        background: Some(ui::palette(theme).data[slot].into()), ..Default::default()
    });
    let output = match view {
        NodeView::List => format!("{} │ 握手 {} │ 端到端 {} │ {}", node.protocol, ms(node.handshake_rtt_ms),
            ms(node.probe_rtt_ms), exit_label(node, now)),
        NodeView::Grid => ms(node.probe_rtt_ms),
        NodeView::Map if !verified(node, now) && node.exit_observation.is_some() => "已过期".into(),
        NodeView::Map => code.map(region).unwrap_or("出口未确认").to_owned(),
    };
    let label = column![title(node.name.as_str(), 14), text(output).size(13)].spacing(8);
    column![key, ui::press(label, if selected { Tone::Destination(true) } else { Tone::Flat },
        Some(Message::NodeSelect(node.name.clone())), Length::Fill, if view == NodeView::List { 78 } else { 106 })]
        .width(Length::Fill).into()
}

impl Dashboard {
    pub(super) fn inventory(&self) -> Column<'_, Message> {
        let tab = |label, mode| action(label, Tone::PanelChoice(self.node_view == mode), Some(Message::NodeView(mode)));
        let controls = row![tab("列表", NodeView::List), tab("方格", NodeView::Grid), tab("出口地图", NodeView::Map),
            input("节点名称或协议", &self.search).on_input(Message::Search),
            action("测速", Tone::Panel, jump(Page::Speed))].spacing(6).align_y(Center);
        let query = self.search.to_lowercase();
        let mut nodes = self.sample.nodes.values().filter(|node| query.is_empty() ||
            node.name.to_lowercase().contains(&query) || node.protocol.to_lowercase().contains(&query)).peekable();
        let mut page = column![controls].spacing(14);
        let Some(&first) = nodes.peek() else { return page.push(empty(if self.sample.nodes.is_empty() {
            "导入配置或订阅后，所有节点会列在这里。"
        } else { "没有符合条件的节点。" })); };
        let selected = self.selected_node.as_ref().and_then(|name| self.sample.nodes.get(name))
            .filter(|node| query.is_empty() || node.name.to_lowercase().contains(&query) || node.protocol.to_lowercase().contains(&query))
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
        let mut readout = column![title(selected.name.as_str(), 20), caption(selected.protocol.as_str()),
            title(format!("端到端  {}", ms(selected.probe_rtt_ms)), 21),
            caption(format!("握手 RTT  {}", ms(selected.handshake_rtt_ms))),
            caption(format!("EWMA RTT  {}", ms(selected.ewma_rtt_ms))),
            caption(if selected.last_sample_unix_ms.is_some() {
                format!("成功 {} │ 失败 {}", selected.success_count, selected.failure_count)
            } else { "成功率未采样".into() }),
            record(caption(exit_label(selected, self.sample.sampled_unix_ms))),
            caption(format!("所在策略组 │ {}", groups.join(" / "))),
            path_summary(selected)];
        if let Some(error) = &selected.last_error { readout = readout.push(caption(format!("最近错误 │ {error}"))); }
        readout = readout.push(action("测试", Tone::Panel, if self.can_probe_node() {
            Some(Message::Probe(Some(selected.name.clone())))
        } else { jump(Page::Speed) }));
        if self.wide() {
            let height = self.viewport.height - 244.0;
            page = page.push(row![scrollable(grid).width(Length::Fill).height(height).id(scrollable::Id::new("inventory")),
                scrollable(panel(readout)).width(300).height(height).id(scrollable::Id::new("node-reader"))].spacing(16));
        } else { page = page.push(grid).push(panel(readout)); }
        page
    }
}
