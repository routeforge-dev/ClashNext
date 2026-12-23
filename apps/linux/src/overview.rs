//! dOverview. RuntimeSnapshotV2 has no daily ledger: do not present the live
//! connections' byte counters or the runtime lifetime as today's totals.
use super::*;
use iced::widget::column;

fn wordmark() -> Element<'static, Message> {
    // Outline the same shaped CJK glyphs with a one-pixel overprint on paper.
    let layer = |x, y, hollow| {
        container(title("控制台", 42).line_height(text::LineHeight::Relative(1.06))
            .style(move |theme| text::Style { color: Some(if hollow { ui::palette(theme).paper } else { ui::palette(theme).ink }) }))
            .padding(Padding { left: x, right: 2.0-x, top: y, bottom: 2.0-y })
    };
    column![title("工业", 42).line_height(text::LineHeight::Relative(1.06)),
        stack![layer(0.0,1.0,false), layer(1.0,0.0,false), layer(2.0,1.0,false), layer(1.0,2.0,false), layer(1.0,1.0,true)]]
        .width(Length::Fill).into()
}

fn rate(label: &'static str, value: Option<u64>) -> Element<'static, Message> {
    let val: Element<'static, Message> = match value {
        Some(n) => display(format!("{}/s", bytes(n)), 19).into(),
        None => title("未采样", 14).into(),
    };
    container(row![text(label).size(12), container(val).width(98).align_x(iced::alignment::Horizontal::Right)].spacing(8).align_y(Center))
        .padding([0,16]).center_y(40).style(|theme| container::Style {
            border: Border::default().color(Color { a: 0.78, ..Color::WHITE }).rounded(24).width(1),
            ..ui::command(theme)
        }).into()
}

fn board<'a>(label: &'static str, link: &'static str, page: Page, body: Column<'a, Message>) -> Element<'a, Message> {
    let head = row![title(label, 16).width(Length::Fill),
        ui::press(text(link).size(12), Tone::Flat, jump(page), Length::Shrink, 28)].align_y(Center);
    container(column![ui::tab(), container(column![head, ui::rule(), body].spacing(6)).padding([6,16])])
        .style(ui::board).width(Length::Fill).into()
}

fn metric(value: usize, label: &'static str) -> Column<'static, Message> {
    column![display(value.to_string(), 34), caption(label)].width(Length::Fill)
}

fn volume(c: &ConnectionSnapshotV2) -> u64 { c.upload.saturating_add(c.download) }

fn ranked<'a>(totals: BTreeMap<&'a str,u64>) -> Vec<(&'a str,u64)> {
    let mut items: Vec<_> = totals.into_iter().collect();
    items.sort_unstable_by(|a,b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    items
}

fn mismatch(node: &RuntimeNodeSnapshotV2) -> Option<bool> {
    // A name can be a claim to compare, never evidence of the exit itself.
    let observed = country(node)?;
    let mut claims = ["香港", "日本", "新加坡", "台湾", "美国", "韩国", "英国", "德国"]
        .into_iter().filter(|name| node.name.contains(*name));
    let claim = claims.next()?;
    claims.next().is_none().then(|| claim != region(observed))
}

impl Dashboard {
    fn bank(&self, east: bool) -> Element<'_, Message> {
        let s = &self.sample;
        let narrow = !self.wide();
        let compact = self.main_width() < 1100.0;
        let entries = if east {
            let measured = s.nodes.values().filter(|n| n.probe_rtt_ms.is_some()).count();
            let mut comparisons = s.nodes.values().filter_map(mismatch).peekable();
            let conflicts = comparisons.peek().is_some().then(|| comparisons.filter(|&flag| flag).count().to_string());
            [(Page::Nodes, "可用节点", (measured > 0).then(|| format!("{measured}/{}", s.nodes.len()))),
             (Page::Subscriptions, "订阅", Some(self.feeds.count().to_string())),
             (Page::Advanced, "出口不符", conflicts),
             (Page::Diagnostics, "诊断提醒", Some(self.health_checks().iter().filter(|x| x.1 == Some(false)).count().to_string()))]
        } else {
            [(Page::Routing, "策略组", Some(s.groups.len().to_string())),
             (Page::Connections, "活动请求", Some(s.counts.active_connections.to_string())),
             (Page::Rules, "规则", Some(s.rule_count.to_string())),
             (Page::Dns, "DNS 查询", None)]
        };
        let mut bank = column![].spacing(8).width(Length::Fill);
        for (i, (page, label, reading)) in entries.into_iter().enumerate() {
            let outer = i == 0 || i == 3;
            let offset = if narrow { 0.0 } else if compact { 24.0 } else { 40.0 };
            let on_left = outer != east;
            let value: Element<'_, Message> = match reading {
                Some(value) => {
                    let size = if value.len() > 7 { 15 } else if compact { 19 } else { 24 };
                    display(value, size).into()
                }
                None => text("未采样").size(13).into(),
            };
            let tag = column![title(label, 14), display(page.label().1, 11)].width(Length::Fill);
            let content = row![icon(page, false, if compact { 24 } else { 32 }), tag, value]
                .align_y(Center).spacing(if compact { 8 } else { 14 });
            let button = ui::press(content, Tone::Bank((i >= 2) != east), jump(page), Length::Fill,
                if narrow { 60 } else if compact { 66 } else { 76 });
            bank = bank.push(container(button).padding(Padding {
                left: if on_left { offset } else { 0.0 }, right: if on_left { 0.0 } else { offset },
                ..Default::default()
            }).width(Length::Fill));
        }
        bank.into()
    }

    fn exits(&self, diameter: f32) -> (Element<'_, Message>, Element<'_, Message>) {
        let s = &self.sample;
        let mut shares = BTreeMap::new();
        let mut total = 0u64;
        for c in &s.connections {
            let size = volume(c);
            if size == 0 { continue; }
            let code = c.chains.first().and_then(|name| s.nodes.get(name)).and_then(country).unwrap_or("出口未确认");
            let entry = shares.entry(code).or_insert(0u64);
            *entry = entry.saturating_add(size);
            total = total.saturating_add(size);
        }
        let known = shares.len() - usize::from(shares.contains_key("出口未确认"));
        let checked = s.nodes.values().filter(|n| verified(n, s.sampled_unix_ms)).count();
        let mut segments = Vec::with_capacity(shares.len());
        let mut key = column![].spacing(4).align_x(Center);
        if known > 0 {
            key = key.push(caption(format!("活动连接 │ 分母 {} │ 上传加下载，按最近实测出口计", bytes(total))).size(11));
            let mut line = row![].spacing(10).align_y(Center);
            for (i, (code, size)) in ranked(shares).into_iter().enumerate() {
                let share = size as f32 / total as f32;
                let slot = region_slot(code);
                segments.push(Segment { slot, share, unknown: code == "出口未确认" });
                if i > 0 && i % 3 == 0 { key = key.push(line); line = row![].spacing(10).align_y(Center); }
                line = line.push(row![swatch(slot), text(format!("{} {:.1}%", region(code), share*100.0)).size(12)]
                    .spacing(4).align_y(Center));
            }
            key = key.push(line);
        } else {
            key = key.push(caption("活动连接 │ 实测出口流量未采样").size(12))
                .push(caption("仅计已观测地区，不以节点名推断出口。").size(11));
        }
        let reading: Element<'_, Message> = if known == 0 { title("未采样", 35).into() }
            else { row![display(known.to_string(), 55), title("个地区", 22)].spacing(6).align_y(Center).into() };
        let center = column![title("实测出口", 22), reading,
            text(if s.nodes.is_empty() { "未配置节点".into() } else { format!("已核验 {checked} / {}", s.nodes.len()) }).size(17)]
            .align_x(Center).spacing(9);
        let ring = stack![dial(segments, diameter), container(center).center_x(diameter).center_y(diameter)];
        (ring.into(), container(key).center_x(Length::Fill).into())
    }

    fn switch(&self) -> Element<'_, Message> {
        let state = self.connection_state();
        let running = self.listener_running();
        let label = match state {
            "正在连接" => "正在连接…", "正在断开" => "正在断开…", "连接失败" => "重试连接",
            "已连接" => "断开连接", _ => "连接",
        };
        let can_press = !self.starting && state != "正在连接" && (running || self.can_start());
        let command = if running { Message::ReviewDisconnect } else { Message::Listener(true) };
        let button = ui::press(title(label, 20), Tone::Switch(running), can_press.then_some(command), Length::Fixed(240.0), 52);
        let mut controls = column![button, text(format!("{state} │ {} │ {}", self.takeover_scope(), self.listener_label())).size(13)]
            .align_x(Center).spacing(5);
        if self.takeover_scope() == "仅本地端口" {
            controls = controls.push(caption("仅手动填写此地址的应用经过 ClashNext。").size(12));
        }
        if self.proxy == ProxyLease::Unconfirmed { controls = controls.push(caption(&self.proxy_note)); }
        if !self.mode_note.is_empty() { controls = controls.push(caption(self.mode_note)); }
        if self.pins.blocked() { controls = controls.push(row![caption(crate::pins::INVALID),
            action("处理手选", Tone::Primary, jump(Page::Routing))].spacing(8)); }
        container(controls).center_x(Length::Fill).into()
    }

    pub(super) fn overview(&self) -> Column<'_, Message> {
        let t = &self.sample.traffic;
        let compact = self.main_width() < 1100.0;
        let wide = self.wide();
        let diameter = if compact { 368.0 } else { ((self.main_width() - 72.0) * 0.40).min(480.0) };
        let (ring, key) = self.exits(diameter);
        let sampled = !t.history.is_empty();
        let header = row![wordmark(), rate("↑ 上传", sampled.then_some(t.up_bps)),
            rate("↓ 下载", sampled.then_some(t.down_bps))].spacing(8).align_y(Center).width(Length::Fill);
        let mut hub = column![].spacing(6).width(Length::Fill);
        let confirming = self.proxy_confirm || self.tun_confirm;
        if confirming { hub = hub.push(self.takeover_panel()); }
        if self.fallback {
            hub = hub.push(row![title("该功能在当前设备不可用", 15),
                action("关闭", Tone::Panel, Some(Message::DismissFallback))].align_y(Center).spacing(10));
        }
        if wide {
            let banks = row![self.bank(false), ring, self.bank(true)].align_y(Center).width(Length::Fill);
            let inset = Padding { top: if compact { 30.0 } else { 42.0 }, ..Default::default() };
            hub = hub.push(stack![container(banks).padding(inset).width(Length::Fill), header]);
        } else {
            hub = hub.push(header).push(container(ring).center_x(Length::Fill));
        }
        hub = hub.push(self.switch());
        if !wide { hub = hub.push(row![self.bank(false), self.bank(true)].spacing(12)); }
        let name = self.pins.scope.label.split(" / ").next().unwrap_or_default();
        let profile = ui::press(row![icon(Page::Profile, false, 28), column![title(name, 15),
            text(format!("内核 {} │ {}", self.sample.engine, self.connection_state())).size(11)]]
            .align_y(Center).spacing(10), Tone::Flat, jump(Page::Profile), Length::Shrink, 60);
        let total = row![text("运行流量").size(13), display(bytes(t.bytes_uploaded.saturating_add(t.bytes_downloaded)), 22)]
            .spacing(8).align_y(Center);
        let flow: Element<'_, Message> = if self.available(Page::Traffic) {
            ui::press(total.push(text("↗").size(14)), Tone::Flat, jump(Page::Traffic), Length::Shrink, 60)
        } else { total.into() };
        hub = hub.push(ui::rule());
        hub = if wide { hub.push(row![profile, key, flow].spacing(8).align_y(Center)) }
            else { hub.push(key).push(row![profile, Space::new(Length::Fill, 1), flow].align_y(Center)) };
        let mut body = column![hub, self.summary(), self.live_boards(), self.route_boards()]
            .padding(if compact { 20 } else { 28 }).spacing(if compact { 16 } else { 36 });
        if confirming { body = body.push(self.flow()); }
        else { body = body.push(self.pair("rate-history", self.flow(), "takeover", self.takeover_panel(), 290.0)); }
        body
    }

    fn summary(&self) -> Column<'_, Message> {
        let s = &self.sample;
        let count = |network: &str| s.connections.iter().filter(|c| c.network.eq_ignore_ascii_case(network)).count();
        let active = board("活动连接", "全部请求", Page::Connections, column![
            row![metric(s.counts.active_connections, "当前连接"), metric(count("tcp"), "TCP"), metric(count("udp"), "UDP")],
            self.dns_results()].spacing(18));
        let mut picks = column![].spacing(4);
        for group in s.group_order.iter().filter_map(|name| s.groups.get(name)).take(3) {
            picks = picks.push(row![swatch(policy_slot(&group.name)), text(group.name.as_str()).size(14).width(Length::Fill),
                title(group.now.as_str(), 14)].spacing(8).align_y(Center));
            if let Some(node) = s.nodes.get(&group.now) { picks = picks.push(caption(exit_label(node, s.sampled_unix_ms))); }
            picks = picks.push(ui::rule());
        }
        if s.groups.is_empty() { picks = picks.push(empty("导入包含策略组的配置后，这里会显示当前选择。")); }
        picks = picks.push(caption(format!("路由模式 {} │ 已保存 / {}", s.mode, self.saved_mode())))
            .push(caption(format!("CNRB 映像 {} B", self.runtime.rules().as_cnrb_bytes().len())));
        self.pair("active", active, "chosen", board("当前选择", "切换", Page::Routing, picks), 248.0)
    }

    fn live_boards(&self) -> Column<'_, Message> {
        let mut recent: Vec<&ConnectionSnapshotV2> = Vec::with_capacity(8);
        for connection in &self.sample.connections {
            let order = (connection.started_unix_ms, connection.id);
            let index = recent.partition_point(|c| (c.started_unix_ms, c.id) > order);
            if index < 8 {
                if recent.len() == 8 { recent.pop(); }
                recent.insert(index, connection);
            }
        }
        let mut rows = column![].spacing(8);
        if recent.is_empty() { rows = rows.push(empty("有活动连接时，这里会按时间列出最近的连接。")); }
        for c in &recent {
            let label = column![title(c.host.as_str(), 15), caption(format!("{} │ {} │ {} │ 下行 {}",
                c.network, c.rule, c.chains.join(" ← "), bytes(c.download)))].spacing(4).width(Length::Fill);
            rows = rows.push(row![label, action("详情", Tone::Panel, Some(Message::InspectConnection(c.id)))].spacing(8)).push(ui::rule());
        }
        let height = (150.0 + 72.0 * recent.len() as f32).clamp(224.0, self.viewport.height - 176.0);
        self.pair("recent", board("实时连接", "全部请求", Page::Connections, rows), "policies", self.by_policy(), height)
    }

    pub(super) fn by_policy(&self) -> Element<'_, Message> {
        let mut policies = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        let mut total = 0u64;
        for c in &self.sample.connections {
            let value = volume(c);
            if value == 0 { continue; }
            let policy = c.chains.last().map(String::as_str).unwrap_or("未记录策略");
            let node = c.chains.first().map(String::as_str).unwrap_or("出口未确认");
            let entry = policies.entry(policy).or_insert(0u64);
            *entry = entry.saturating_add(value);
            let entry = nodes.entry(node).or_insert(0u64);
            *entry = entry.saturating_add(value);
            total = total.saturating_add(value);
        }
        let mut body = column![caption("当前活动连接 │ 上传加下载，按字节计")].spacing(8);
        if total > 0 {
            let policies = ranked(policies);
            let slices = policies.iter().map(|(name,size)| Segment {
                slot: policy_slot(name), share: *size as f32 / total as f32, unknown: false,
            }).collect();
            let center = column![caption("活动流量"), display(bytes(total), 22),
                caption(format!("{} 个策略", policies.len()))].spacing(4).align_x(Center);
            let wheel = stack![instruments::policy_wheel(slices), container(center).center_x(260).center_y(260)];
            body = body.push(container(wheel).center_x(Length::Fill));
            for (label, values) in [("按策略", policies), ("按节点", ranked(nodes))] {
                body = body.push(title(label, 15));
                for (i,(name, size)) in values.into_iter().enumerate() {
                    let slot = if label == "按节点" { self.sample.nodes.get(name).and_then(country)
                        .map(region_slot).unwrap_or_else(|| policy_slot(name)) } else { policy_slot(name) };
                    body = body.push(row![swatch(slot), display(format!("{:02}", i+1), 13),
                        text(name).size(14).width(Length::Fill), display(bytes(size), 16),
                        caption(format!("{:.1}%", 100.0 * size as f64 / total as f64))]
                        .spacing(8).align_y(Center)).push(ui::rule());
                }
            }
            body = body.push(title(format!("合计  {}", bytes(total)), 16));
        } else { body = body.push(empty("当前还没有可按策略和节点统计的流量。")); }
        if self.page == Page::Traffic || !self.available(Page::Traffic) { panel(body) }
        else { board("活动流量按策略", "流量详情", Page::Traffic, body) }
    }

    fn route_boards(&self) -> Column<'_, Message> {
        let mut route = column![].spacing(10);
        if let Some(c) = self.sample.connections.iter().max_by_key(|c| c.started_unix_ms) {
            route = route.push(title(c.host.as_str(), 16)).push(caption(format!("规则 │ {}", c.rule)))
                .push(caption(format!("策略链（出口在前） │ {}", c.chains.join(" ← "))))
                .push(action("查看路由", Tone::Panel, Some(Message::InspectConnection(c.id))));
        } else { route = route.push(empty("有活动连接时将在此显示最近的路由。")); }
        self.pair("route", board("路由说明", "追踪其他地址", Page::Advanced, route), "exits", self.exit_board(), 272.0)
    }

    pub(super) fn exit_board(&self) -> Element<'_, Message> {
        let s = &self.sample;
        let mut observed: Vec<_> = s.nodes.values().filter_map(|n| n.exit_observation.as_ref().map(|x| (n,x))).collect();
        observed.sort_unstable_by_key(|(_,obs)| std::cmp::Reverse(obs.observed_unix_ms));
        let mut body = column![caption("超过 24 小时的出口标为已过期。节点名不是实测结果。")].spacing(6);
        if observed.is_empty() { body = body.push(empty("未采样。可在测速页填写出口观测地址，手动测量。")); }
        for (node, _) in observed {
            let flag = if mismatch(node) == Some(true) { " │ 出口不符" } else { "" };
            body = body.push(record(column![title(format!("{}{flag}", node.name), 14),
                caption(exit_label(node, s.sampled_unix_ms))]));
        }
        board("出口核验", "节点测量", Page::Speed, body)
    }
}
