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
            strip = strip.push(column![line, display(format!("AS{}", segment.asn), 13), caption(format!("{} 跳", segment.hops))]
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
        view = view.push(row![display(format!("{:02}", hop.ttl), 13), mono(address).size(13), display(asn, 13),
            caption(hop.name.as_deref().unwrap_or("")), caption(class), display(time, 13)].spacing(6).align_y(Center));
    }
    view
}

impl NodeFilter {
    fn matches(self, node: &RuntimeNodeSnapshotV2, now: u64) -> bool {
        match self {
            Self::All => true,
            Self::Timeout => timed_out(node),
            Self::Mismatch => mismatch(node, now) == Some(true),
            Self::Unverified => Exit::of(node, now).country().is_none(),
        }
    }
}

fn matches_search(node: &RuntimeNodeSnapshotV2, query: &str, now: u64) -> bool {
    if query.is_empty() || node.name.to_lowercase().contains(query) || node.protocol.contains(query) { return true; }
    let label = series::protocol_label(&node.protocol);
    (!label.is_ascii() && label.to_lowercase().contains(query))
        || (query.len() == 2 && claim(node).is_some_and(|code| code.eq_ignore_ascii_case(query)))
        || Exit::of(node, now).country().is_some_and(|code| code.eq_ignore_ascii_case(query) || region(&code).contains(query))
}

fn cell<'a>(node: &'a RuntimeNodeSnapshotV2, selected: bool, view: NodeView, now: u64,
            narrow: bool, height: u16) -> Element<'a, Message> {
    let state = Exit::of(node, now);
    let current = state.country();
    let nominal = claim(node);
    let code = if view == NodeView::Map { current.as_deref() } else { nominal };
    let conflict = nominal.zip(current.as_deref()).is_some_and(|(a, b)| a != b);
    let slot = code.map_or(series::SLATE, region_slot);
    let key = container(Space::new(Length::Fill, 6)).style(move |theme| container::Style {
        background: Some(ui::palette(theme).data[slot].into()), ..Default::default()
    });
    let output = match view {
        NodeView::List => format!("握手 RTT {} │ 端到端 RTT {} │ {}\n{}", ms(node.handshake_rtt_ms),
            probe_reading(node), reliability(node), exit_label(node, now)),
        NodeView::Grid => probe_reading(node),
        NodeView::Map => code.map_or_else(|| state.map_label().to_owned(), |cc| format!("实测 {}", region(cc))),
    };
    let name_size = if view == NodeView::List { 14 } else if narrow { 12 } else { 13 };
    let mut label = column![title(node.name.as_str(), name_size)].spacing(4);
    if view == NodeView::List {
        label = label.push(node_tags(node, now));
    } else {
        if conflict { label = label.push(mismatch_chip()); }
        else if code.is_none() { label = label.push(hatch()); }
        else { label = label.push(protocol_tag(&node.protocol)); }
        if view == NodeView::Grid {
            let health = match node.observed_health() {
                Some(true) => "可用性：可用", Some(false) => "可用性：不可用", None => "可用性：未采样",
            };
            label = label.push(caption(format!("标称 {}", nominal.map(region).unwrap_or("未确认"))).size(12))
                .push(caption(health).size(12));
        }
    }
    label = if view == NodeView::List {
        label.push(text(output).size(13))
    } else {
        let size = if view == NodeView::Grid { 18 } else { 13 };
        label.push(container(display(output, size)).width(Length::Fill).align_x(iced::alignment::Horizontal::Right))
    };
    let tint = (view == NodeView::Map).then_some(slot);
    column![key, ui::press(label, Tone::Node { selected, tint },
        Some(Message::NodeSelect(node.name.clone())), Length::Fill, height - 6)]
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
        let tab = |label: &'static str, mode, glyph: Page| {
            let face = column![icon(glyph, 20), glyph.tint(title(label, 12))].spacing(4).align_x(Center);
            ui::press(face, Tone::ViewTab(self.node_view == mode), Some(Message::NodeView(mode)), Length::Shrink, 56)
        };
        let views = row![tab("列表", NodeView::List, Page::Rules), tab("方格", NodeView::Grid, Page::Status),
            tab("出口地图", NodeView::Map, Page::Dns)].spacing(4);
        let search = row![input("搜索节点名、地区或协议", &self.search).on_input(Message::Search),
            action("延迟排序", Tone::Range(self.sort), Some(Message::Sort)),
            action("测速", Tone::Panel, jump(Page::Speed))].spacing(6).align_y(Center).width(Length::Fill);
        let controls: Element<'_, Message> = if self.main_width() <= 640.0 {
            column![views, search].spacing(8).into()
        } else { row![views, search].spacing(12).align_y(Center).into() };
        let query = self.search.trim().to_lowercase();
        let now = self.sample.sampled_unix_ms;
        let visible = |node: &RuntimeNodeSnapshotV2| self.node_filter.matches(node, now) && matches_search(node, &query, now);
        let counts = self.exit_counts();
        let total = self.sample.nodes.len();
        let timeouts = self.sample.nodes.values().filter(|node| NodeFilter::Timeout.matches(node, now)).count();
        let mut filters = row![].spacing(6).align_y(Center);
        for (mode, label, count) in [(NodeFilter::All, "全部", Some(total)), (NodeFilter::Timeout, "超时", Some(timeouts)),
            (NodeFilter::Mismatch, "出口不符", counts.mismatches), (NodeFilter::Unverified, "出口未确认", Some(total - counts.confirmed_regions))] {
            let reading = count.map_or_else(|| format!("{label} —"), |n| format!("{label} {n}"));
            filters = filters.push(ui::press(title(reading, 13), Tone::Range(self.node_filter == mode),
                Some(Message::NodeFilter(mode)), Length::Shrink, 36));
        }
        let test = if self.can_probe_node() && !self.sample.nodes.is_empty() { Some(Message::Probe(None)) } else { None };
        filters = filters.push(action("测试全部", Tone::Panel, test));
        let map = self.node_view == NodeView::Map;
        let mut matches = self.sample.nodes.values().filter(|node| visible(node));
        // Stream normal name order. In map view evaluate each conflict just
        // once and keep the snapshot order within equal priority and RTT.
        let mut ordered = Vec::new();
        if self.sort || map {
            ordered.extend(matches.by_ref().map(|node| (map && mismatch(node, now) == Some(true), node)));
            ordered.sort_by_key(|&(fault, node)| (!fault, self.sort.then(|| latency_order(node))));
        }
        let mut nodes = ordered.into_iter().map(|(_, node)| node).chain(matches).peekable();
        let legend = match self.node_view {
            NodeView::Grid => "顶条表示名称中的标称地区，斜纹表示标称不明。",
            NodeView::Map => "顶条和底色表示 24 小时内的实测地区，斜纹表示地区未确认。",
            NodeView::List => "历史出口不参与比较。",
        };
        let mut page = column![controls, filters, caption(counts.label()),
            caption(format!("{legend}橙色标记表示出口不符，— 表示无法比较。"))].spacing(12);
        if !self.routing_note.is_empty() { page = page.push(caption(&self.routing_note)); }
        let Some(&first) = nodes.peek() else { return page.push(empty(if self.sample.nodes.is_empty() {
            "导入配置或订阅后，所有节点会列在这里。"
        } else if self.node_filter == NodeFilter::Mismatch && counts.mismatches.is_none() {
            "暂无同时具备明确标称地区和有效实测地区的节点。"
        } else { "没有符合条件的节点。" })); };
        let selected = self.selected_node.as_ref().and_then(|name| self.sample.nodes.get(name))
            .filter(|node| visible(node)).unwrap_or(first);
        let narrow = self.main_width() <= 1000.0;
        let content = self.main_width() - if self.wide() { 48.0 } else { 32.0 };
        let reader = (content * 0.26).max(280.0);
        let width = if self.wide() { content - reader - 20.0 } else { content };
        let minimum = if narrow { 102.0 } else { 116.0 };
        let columns = if self.node_view == NodeView::List { 1 } else {
            ((width + 12.0) / (minimum + 12.0)).floor().max(1.0) as usize
        };
        let height = match self.node_view {
            NodeView::List => 96,
            NodeView::Map => 112,
            NodeView::Grid if narrow => 108,
            NodeView::Grid => ((width + 12.0) / columns as f32 - 12.0).round() as u16,
        };
        let mut grid = column![].spacing(12);
        let mut line = row![].spacing(12);
        let mut col = 0;
        for node in nodes {
            line = line.push(cell(node, node.name == selected.name, self.node_view, now, narrow, height));
            col += 1;
            if col == columns { grid = grid.push(line); line = row![].spacing(12); col = 0; }
        }
        if col > 0 {
            for _ in col..columns { line = line.push(Space::new(Length::Fill, 1)); }
            grid = grid.push(line);
        }
        let groups: Vec<_> = self.sample.groups.values().filter(|g| g.all.contains(&selected.name)).map(|g| g.name.as_str()).collect();
        let reading = probe_reading(selected);
        let dial = stack![instruments::rtt_ticks(), container(column![caption("端到端"), display(reading, 21)]
            .align_x(Center)).center_x(148).center_y(148)];
        let mut readout = column![title(selected.name.as_str(), 20), node_tags(selected, now),
            caption(format!("标称地区 │ {}", claim(selected).map(region).unwrap_or("未确认"))),
            container(dial).center_x(Length::Fill),
            row![caption("握手 RTT"), display(ms(selected.handshake_rtt_ms), 13)].spacing(6),
            row![caption("EWMA RTT"), display(ms(selected.ewma_rtt_ms), 13)].spacing(6),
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
            let height = (self.viewport.height - 350.0).max(200.0);
            page = page.push(row![scrollable(grid).width(Length::Fill).height(height).id(scrollable::Id::new("inventory")),
                scrollable(panel(readout)).width(reader).height(height).id(scrollable::Id::new("node-reader"))].spacing(20));
        } else { page = page.push(grid).push(panel(readout)); }
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, ms: Option<u64>) -> RuntimeNodeSnapshotV2 {
        serde_json::from_value(serde_json::json!({
            "name": name, "protocol":"socks5", "udp":true, "healthy":true,
            "active_connections":0, "success_count":0, "failure_count":0, "probe_rtt_ms":ms
        })).unwrap()
    }

    #[test]
    fn sort_places_real_zero_first_and_never_reuses_a_timed_out_measurement() {
        let mut expired = node("旧读数", Some(1));
        expired.last_error = Some("timed_out".into());
        let mut rows = [node("缺测", None), node("甲", Some(20)), expired, node("零", Some(0)), node("乙", Some(20))];
        rows.sort_by_key(latency_order);
        assert_eq!(rows.each_ref().map(|n| n.name.as_str()), ["零", "甲", "乙", "缺测", "旧读数"]);
        assert_eq!(probe_reading(&rows[0]), "0 ms");
        assert_eq!(probe_reading(&rows[3]), "未采样");
        assert_eq!(probe_reading(&rows[4]), "超时");
        rows[4].last_error = None;
        rows[4].exit_failed_unix_ms = Some(123);
        assert_eq!(probe_reading(&rows[4]), "1 ms");
    }

    #[test]
    fn region_search_distinguishes_declared_and_expired_exit_evidence() {
        let mut relay = node("新加坡 01", None);
        relay.exit_observation = Some(serde_json::from_value(serde_json::json!({
            "exit_ip":"192.0.2.10", "country_code":"JP", "observed_unix_ms":7
        })).unwrap());
        assert!(matches_search(&relay, "sg", 6));
        assert!(!matches_search(&relay, "jp", 6));
        assert!(matches_search(&relay, "日本", 7));
        assert!(!matches_search(&relay, "jp", 86_400_007));
        relay.name = "新加坡 / 香港".into();
        assert!(!matches_search(&relay, "sg", 7));
    }
}
