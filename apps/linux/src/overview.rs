//! dOverview. The exit dial uses measured countries at accounting time;
//! verification counts describe the current inventory, not today's routes.
use super::*;
use iced::widget::column;

fn capsule(label: &'static str, value: Option<u64>, ink: Color, stacked: bool) -> Element<'static, Message> {
    let val: Element<'static, Message> = match value {
        Some(n) => {
            let reading = rate(n);
            let size = if reading.len() > 10 { 13 } else { 15 };
            display(reading, size).color(ink).into()
        }
        None => title("未采样", 14).into(),
    };
    let label = text(label).size(12).color(ink);
    let content: Element<'_, Message> = if stacked {
        column![label, val].align_x(Center).into()
    } else {
        row![label, container(val).width(Length::Fill).align_x(iced::alignment::Horizontal::Right)]
            .spacing(5).align_y(Center).into()
    };
    container(content).padding([0,10]).center_x(Length::Fill).center_y(40).style(|theme| container::Style {
            border: Border::default().color(Color { a: 0.78, ..Color::WHITE }).rounded(24).width(1),
            ..ui::command(theme)
        }).into()
}

fn board<'a>(label: &'static str, category: Page, link: &'static str, page: Page, body: Column<'a, Message>) -> Element<'a, Message> {
    let head = row![category.tint(title(label, 16)).width(Length::Fill),
        ui::press(page.tint(text(link).size(12)), Tone::Flat, jump(page), Length::Shrink, 28)].align_y(Center);
    container(column![ui::tab(), container(column![head, ui::rule(), body].spacing(6)).padding([6,16])])
        .style(ui::board).width(Length::Fill).into()
}

fn metric(value: usize, label: &'static str) -> Column<'static, Message> {
    column![display(value.to_string(), 34), Page::Connections.tint(title(label, 13))].width(Length::Fill)
}

impl Dashboard {
    fn bank(&self, east: bool) -> Element<'static, Message> {
        let s = &self.sample;
        let narrow = self.main_width() <= 940.0;
        let compact = self.main_width() <= 1100.0;
        let entries = if east {
            let exits = self.exit_counts();
            let conflicts = exits.mismatches.map(|n| n.to_string());
            [(Page::Nodes, "可用节点", s.available_nodes().map(|n| format!("{n}/{}", s.nodes.len()))),
             (Page::Subscriptions, "订阅", Some(self.feeds.count().to_string())),
             (Page::Advanced, "出口不符", conflicts),
             (Page::Diagnostics, "诊断提醒", Some(self.health_checks(&exits).iter().filter(|x| x.1 == Some(false)).count().to_string()))]
        } else {
            [(Page::Routing, "策略组", Some(s.groups.len().to_string())),
             (Page::Connections, "活动请求", Some(s.counts.active_connections.to_string())),
             (Page::Rules, "规则", Some(s.rule_count.to_string())),
             (Page::Dns, "DNS 查询", self.dns_total().map(|n| n.to_string()))]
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
                None => text("未采样").size(13).style(|theme: &iced::Theme| iced::widget::text::Style {
                    color: Some(if theme.palette().text == ui::ON_SIGNAL { ui::ON_SIGNAL } else { ui::palette(theme).quiet }),
                }).into(),
            };
            let tag = column![page.tint(title(label, 15)), page.tint(display(page.label().1, 11))]
                .spacing(2).width(Length::Fill);
            let content = row![icon(page, if compact { 24 } else { 32 }), tag, value]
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
        let day = s.traffic.daily.as_ref();
        let total = day.map_or(0, daily::total);
        let checked = s.nodes.values().filter(|n| matches!(Exit::of(n, s.sampled_unix_ms), Exit::Verified(_))).count();
        let mut segments = Vec::new();
        let mut key = column![].spacing(4).align_x(Center);
        let mut known = 0;
        if let Some(day) = day {
            key = key.push(caption(format!("{} │ 分母 {} │ 上传加下载，按实测出口计", daily::window(day, s.sampled_unix_ms), bytes(total))).size(11));
            if total > 0 {
                let mut line = row![].spacing(12).align_y(Center);
                for (i, (code, amount)) in daily::ranked(day, daily::Group::Country).into_iter().enumerate() {
                    let share = amount as f32 / total as f32;
                    let slot = code.map_or(7, region_slot);
                    let label = code.map(region).unwrap_or("出口未确认");
                    if code.is_some() { known += 1; }
                    segments.push(Segment { slot, share, unknown: code.is_none(), label, amount });
                    if i > 0 && i % 3 == 0 { key = key.push(line); line = row![].spacing(12).align_y(Center); }
                    line = line.push(row![swatch(slot), text(label).size(13), display(format!("{:.1}%", share*100.0), 13)]
                        .spacing(4).align_y(Center));
                }
                key = key.push(line);
            }
        } else { key = key.push(caption("今日实测出口流量未采样。")); }
        let value = if day.is_none() { "未采样".into() } else if total == 0 { "今日暂无流量".into() }
            else if known == 0 { "出口未确认".into() } else { known.to_string() };
        let note = if s.nodes.is_empty() { "未配置节点".into() } else { format!("已核验 {checked} / {}", s.nodes.len()) };
        let label = if known > 0 { "实测出口地区数" } else { "实测出口" };
        let center = instruments::Readout { label, value, note };
        (dial(segments, diameter, center, false), container(key).center_x(Length::Fill).into())
    }

    fn switch(&self) -> Element<'_, Message> {
        let state = self.connection_state();
        let running = self.listener_running();
        let label = match state {
            "正在连接" => "正在连接…", "正在断开" => "正在断开…", "连接失败" => "重试连接",
            "已连接" => "断开连接", _ => "连接",
        };
        let can_press = self.handoff.idle() && !self.proxy_confirm && !self.tun_confirm
            && !self.starting && state != "正在连接" && (running || self.can_start());
        let command = if running { Message::ReviewDisconnect } else { Message::Listener(true) };
        let button = ui::press(title(label, 20), Tone::Switch, can_press.then_some(command), Length::Fixed(240.0), 52);
        let status = row![text(format!("{state} │ {} │", self.takeover_scope())).size(13), self.listener_row(13)]
            .spacing(4).align_y(Center);
        let network = action("网络增强", Tone::Panel, jump(Page::Network));
        let switch = row![Space::new(102, 1), button, network].spacing(8).align_y(Center);
        let mut controls = column![switch, status]
            .align_x(Center).spacing(5);
        if self.guard_reading() == Some(cn_client::RuntimeGuard::Blocked) {
            controls = controls.push(row![status_chip("内核已阻断", true),
                caption("包括直连。排除故障后请在网络增强中解除阻断。")].spacing(8).align_y(Center));
        } else if self.takeover_scope() == "仅本地端口" {
            controls = controls.push(caption("仅手动填写此地址的应用经过 ClashNext。").size(12));
        }
        if self.proxy == ProxyLease::Unconfirmed || !self.handoff.idle() {
            // Give recovery priority over an earlier mode edit. The mode receipt
            // remains available on the policy page and in the tray.
            let mut notice = column![Page::Diagnostics.tint(title(self.proxy_note.as_str(), 14))]
                .align_x(Center).spacing(6);
            if self.can_return_local() {
                let retry = if self.proxy == ProxyLease::Unconfirmed { "重试恢复" }
                    else if matches!(self.handoff, crate::dashboard::TunHandoff::Unconfirmed) { "核对退出" }
                    else { "仅本地端口" };
                notice = notice.push(action(retry, Tone::Primary, Some(Message::LocalOnly)));
            }
            controls = controls.push(container(notice).padding([8, 12]).center_x(Length::Fill).style(ui::board));
        } else if !self.mode_note.is_empty() {
            controls = controls.push(caption(self.mode_note));
        }
        if self.pins.blocked() { controls = controls.push(row![caption(crate::pins::INVALID),
            action("处理手选", Tone::Primary, jump(Page::Routing))].spacing(8)); }
        container(controls).center_x(Length::Fill).into()
    }

    pub(super) fn overview(&self) -> Column<'_, Message> {
        let t = &self.sample.traffic;
        let compact = self.main_width() <= 1100.0;
        let wide = self.main_width() > 940.0;
        let diameter = if !wide {
            // Reserve the header, switch with both status lines, four rows
            // of shortcuts and the fixed dock. Shorter windows can scroll.
            (self.viewport.height - 564.0).clamp(280.0, 368.0)
        } else if compact { 368.0 } else { ((self.main_width() - 72.0) * 0.40).min(480.0) };
        let (ring, key) = self.exits(diameter);
        let sampled = !t.history.is_empty();
        // Above 940 the two capsules share only the east bank, not the entire header.
        let pad: u16 = if compact { 20 } else { 28 };
        let stacked = wide && (self.main_width() - diameter) / 2.0 - f32::from(pad) < 352.0;
        let rates = row![capsule("↑ 上传", sampled.then_some(t.up_bps), ui::UPLOAD, stacked),
            capsule("↓ 下载", sampled.then_some(t.down_bps), ui::DOWNLOAD, stacked)]
            .spacing(8).width(Length::Fill);
        let rates = container(rates).max_width(392);
        let mut hub = column![].spacing(6).width(Length::Fill);
        let confirming = self.proxy_confirm || self.tun_confirm;
        if confirming { hub = hub.push(self.takeover_panel()); }
        if self.fallback {
            hub = hub.push(row![title("该功能在当前设备不可用", 15),
                action("关闭", Tone::Panel, Some(Message::DismissFallback))].align_y(Center).spacing(10));
        }
        if wide {
            // Give the canvas its own fixed track. A shrink-wrapped Stack in
            // the flex row can negotiate a different extent than the readout.
            let inset = if compact { 30.0 } else { 42.0 };
            let side = |header: Element<'static, Message>, east| {
                column![container(header).center_y(94).width(Length::Fill),
                    container(self.bank(east)).center_y(diameter + inset - 94.0)].width(Length::Fill)
            };
            let core = column![Space::new(1, inset), ring].width(diameter);
            hub = hub.push(row![side(instruments::wordmark(), false), core, side(rates.into(), true)].width(Length::Fill));
        } else {
            hub = hub.push(row![instruments::wordmark(), container(rates).width(Length::Fill)
                .align_x(iced::alignment::Horizontal::Right)].spacing(24).align_y(Center))
                .push(container(ring).center_x(Length::Fill));
        }
        hub = hub.push(self.switch());
        if !wide { hub = hub.push(row![self.bank(false), self.bank(true)].spacing(12)); }
        let name = self.pins.scope.label.split(" / ").next().unwrap_or_default();
        let profile = ui::press(row![icon(Page::Profile, 24), column![Page::Profile.tint(title(name, 15)),
            text(format!("内核 {} │ {}", self.sample.engine, self.connection_state())).size(11)]]
            .align_y(Center).spacing(10), Tone::Flat, jump(Page::Profile), Length::Shrink, 60);
        let value = t.daily.as_ref().map(|day| bytes(daily::total(day))).unwrap_or_else(|| "未采样".into());
        let total = row![Page::Traffic.tint(title("今日流量", 13)), display(value, 22)]
            .spacing(8).align_y(Center);
        let flow: Element<'_, Message> = if self.available(Page::Traffic) {
            ui::press(total.push(text("↗").size(14)), Tone::Flat, jump(Page::Traffic), Length::Shrink, 60)
        } else { total.into() };
        hub = hub.push(ui::rule());
        hub = if wide { hub.push(row![profile, key, flow].spacing(8).align_y(Center)) }
            else { hub.push(key).push(row![profile, Space::new(Length::Fill, 1), flow].align_y(Center)) };
        let mut body = column![hub, self.summary(), self.live_boards(), self.route_boards()]
            .padding(pad).spacing(if compact { 16 } else { 36 });
        if confirming { body = body.push(self.flow()); }
        else { body = body.push(self.pair("rate-history", self.flow(), "takeover", self.takeover_panel(), 290.0)); }
        body
    }

    fn summary(&self) -> Column<'_, Message> {
        let s = &self.sample;
        let count = |network: &str| s.connections.iter().filter(|c| c.network.eq_ignore_ascii_case(network)).count();
        let active = board("活动连接", Page::Connections, "全部请求", Page::Connections, column![
            row![metric(s.counts.active_connections, "当前连接"), metric(count("tcp"), "TCP"), metric(count("udp"), "UDP")],
            self.dns_results()].spacing(18));
        let mut picks = column![].spacing(4);
        let mut choices = summary_choices(s).peekable();
        if choices.peek().is_none() { picks = picks.push(empty("没有可显示的策略组选择。")); }
        for (name, member) in choices {
            picks = picks.push(row![swatch(policy_slot(name)), text(name).size(14).width(Length::Fill),
                title(member, 14)].spacing(8).align_y(Center));
            if let Some(node) = self.member_node(member) { picks = picks.push(caption(exit_label(node, s.sampled_unix_ms))); }
            picks = picks.push(ui::rule());
        }
        picks = picks.push(caption(format!("路由模式 {} │ 已保存 / {}", mode_label(&s.mode), mode_label(self.saved_mode()))))
            .push(caption(format!("CNRB 映像 {} B", self.runtime.rules().as_cnrb_bytes().len())));
        self.pair("active", active, "chosen", board("当前选择", Page::Routing, "切换", Page::Routing, picks), 316.0)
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
            let label = column![mono(c.host.as_str()).size(15), caption(format!("{} │ {} │ 下行 {}",
                daily::clock(c.started_unix_ms), series::protocol_label(&c.network), bytes(c.download))),
                live_tag(c), caption(requests::route_line(c)), caption(requests::outcome_line(c))].spacing(4).width(Length::Fill);
            rows = rows.push(row![label, action("详情", Tone::Panel, Some(Message::InspectConnection(c.id)))].spacing(8)).push(ui::rule());
        }
        let has_dial = self.sample.traffic.daily.as_ref().is_some_and(|d| daily::total(d) > 0);
        let height = (150.0 + 105.0 * recent.len() as f32).max(if has_dial { 440.0 } else { 300.0 })
            .min(self.viewport.height - 176.0);
        let body = self.policy_distribution();
        let policies = if self.available(Page::Traffic) { board("今日按策略", Page::Routing, "流量详情", Page::Traffic, body) }
            else { panel(column![Page::Routing.tint(title("今日按策略", 16)), body]) };
        self.pair("recent", board("实时连接", Page::Connections, "全部请求", Page::Connections, rows), "policies", policies, height)
    }

    fn route_boards(&self) -> Column<'_, Message> {
        let mut route = column![].spacing(10);
        if let Some(c) = self.sample.connections.iter().max_by_key(|c| c.started_unix_ms) {
            route = route.push(mono(c.host.as_str()).size(16)).push(caption(requests::route_line(c)))
                .push(caption(requests::outcome_line(c)))
                .push(action("查看路由", Tone::Panel, Some(Message::InspectConnection(c.id))));
            if let Some(node) = c.chains.first().and_then(|n| self.sample.nodes.get(n)) {
                route = route.push(caption("该节点最近的路径探测，非连接发生时快照。")).push(inventory::path_summary(node));
            }
        } else { route = route.push(empty("有活动连接时将在此显示最近的路由。")); }
        self.pair("route", board("路由说明", Page::Advanced, "追踪其他地址", Page::Advanced, route), "exits", self.exit_board(), 380.0)
    }

    pub(super) fn exit_board(&self) -> Element<'_, Message> {
        let s = &self.sample;
        let mut body = column![title(self.exit_counts().label(), 14),
            caption("出口观测满 24 小时即过期。节点名不是实测结果。"), self.line_mix(false)].spacing(6);
        if s.nodes.is_empty() { body = body.push(empty("导入包含节点的配置后，可在测速页手动核验出口。")); }
        for node in s.nodes.values().filter(|n| mismatch(n, s.sampled_unix_ms) == Some(true))
            .chain(s.nodes.values().filter(|n| mismatch(n, s.sampled_unix_ms) != Some(true)))
            .take(if self.page == Page::Status { 6 } else { usize::MAX }) {
            body = body.push(record(column![title(node.name.as_str(), 14), node_tags(node, s.sampled_unix_ms),
                caption(exit_label(node, s.sampled_unix_ms))].spacing(4)));
        }
        board("出口核验", Page::Advanced, "节点测量", Page::Speed, body)
    }
}
