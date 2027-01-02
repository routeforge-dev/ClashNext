//! Diagnostics use the sampled clock. Never test a node or authorize traffic
//! capture as a side effect of opening, refreshing or exporting this page.
use super::*;
use cn_client::{RuntimeEventKind, RuntimeGuard};
use cn_rules::asn::LineVerdict;
use iced::widget::column;
use std::io::{self, Write};

fn status(s: Option<bool>) -> &'static str {
    match s { Some(true) => "正常", Some(false) => "需要看一眼", None => "未测试" }
}

const LINES: [(&str, usize); 6] = [
    ("优化线路", 0), ("普通线路", 3), ("订阅标注", 5), ("探测中断", 2), ("线路未确认", 7), ("未探测", 7),
];

fn line_counts(nodes: &BTreeMap<String, RuntimeNodeSnapshotV2>) -> [u64; LINES.len()] {
    let mut counts = [0; LINES.len()];
    for node in nodes.values() {
        let i = match &node.path {
            None => 5,
            Some(path) if path.silent_tail_from.is_some() => 3,
            Some(path) => match &path.verdict {
                LineVerdict::Optimized(_) => 0,
                LineVerdict::Ordinary(_) => 1,
                LineVerdict::Subscription(_) => 2,
                LineVerdict::Unknown => 4,
            },
        };
        counts[i] += 1;
    }
    counts
}

fn save_report(report: &str) -> io::Result<std::path::PathBuf> {
    let home = std::env::var_os("HOME").ok_or(io::ErrorKind::NotFound)?;
    let mut file = tempfile::Builder::new().prefix("ClashNext-diagnostics-").suffix(".txt").tempfile_in(home)?;
    file.write_all(report.as_bytes())?;
    file.as_file().sync_all()?;
    Ok(file.keep().map_err(|e| e.error)?.1)
}

impl Dashboard {
    pub(super) fn health_checks(&self, exits: &ExitCounts) -> [(&'static str, Option<bool>); 8] {
        let s = &self.sample;
        let health = s.nodes.values().filter_map(RuntimeNodeSnapshotV2::observed_health).reduce(|a, b| a && b);
        [ ("监听端口", self.listener.state.borrow().as_ref().map_or(Some(false), |addr| addr.map(|_| true))),
          ("接管回读", self.guard_reading().map(|g| matches!(g, RuntimeGuard::Off | RuntimeGuard::Armed))),
          ("策略手选", Some(!self.pins.blocked())),
          ("已采样节点健康", health),
          ("接管偏好", Some(self.preference.is_ok())),
          ("系统 DNS 接管", s.takeover.tun_active.then_some(s.takeover.dns_enabled)),
          ("出口核验", exits.health()),
          ("出口与名称", exits.mismatches.map(|n| n == 0)) ]
    }

    pub(super) fn line_mix(&self, details: bool) -> Column<'_, Message> {
        let nodes = &self.sample.nodes;
        let mut body = column![title(format!("线路 │ {} 个节点", nodes.len()), 16)].spacing(8);
        let counts = line_counts(nodes);
        let max = counts.iter().copied().max().unwrap_or(0);
        for ((label, slot), n) in LINES.into_iter().zip(counts) {
            if n == 0 { continue; }
            body = body.push(row![text(label).size(14).width(100), instruments::meter(n, max, slot, None),
                display(n.to_string(), 15)].spacing(8).align_y(Center));
        }
        if details {
            body = body.push(caption("专线只按订阅标注。末段无响应不是节点故障。"));
            if counts[3] > 0 {
                body = body.push(title("路径中断的节点", 15));
                for node in nodes.values() {
                    if let Some(ttl) = node.path.as_ref().and_then(|p| p.silent_tail_from) {
                        body = body.push(record(caption(format!("{} │ 第 {ttl} 跳起无响应", node.name))));
                    }
                }
            }
        }
        body
    }

    fn timeline(&self) -> Element<'_, Message> {
        let s = &self.sample;
        let mut entries = Vec::with_capacity(s.events.len() + s.connections.len());
        for event in &s.events {
            let (kind, slot) = match event.kind {
                RuntimeEventKind::ModeChanged => ("模式切换", 3),
                RuntimeEventKind::GroupSelected => ("策略切换", 3),
                RuntimeEventKind::ProfileReloaded => ("配置重载", 3),
                RuntimeEventKind::RulesUpdated => ("规则更新", 3),
                RuntimeEventKind::NodeFailure => ("节点错误", 2),
                RuntimeEventKind::ProbeCompleted => ("主动测试", 0),
                RuntimeEventKind::DnsError => ("DNS 错误", 2),
                RuntimeEventKind::MemoryWarning => ("内存提醒", 2),
            };
            // DNS failures can contain a closed request's hostname. Only show
            // subjects that identify a node or group already in the inventory.
            let detail = if s.groups.contains_key(&event.subject) || s.nodes.contains_key(&event.subject) {
                format!("{} {}", event.subject, event.detail)
            } else { event.detail.clone() };
            entries.push((event.unix_ms, kind, slot, detail));
        }
        for c in &s.connections {
            entries.push((c.started_unix_ms, "路由快照", 3, format!("#{} {} │ {}", c.id, c.rule, requests::outcome_line(c))));
        }
        for node in s.nodes.values() {
            match Exit::of(node, s.sampled_unix_ms) {
                Exit::Verified(obs) => {
                    let code = country_code(obs);
                    entries.push((obs.observed_unix_ms, "出口探测", code.as_deref().map_or(series::SLATE, region_slot),
                        format!("{} │ {}", node.name, code.as_deref().map(region).unwrap_or("地区未确认"))));
                }
                Exit::Stale(obs) => entries.push((obs.observed_unix_ms, "历史出口（已过期）", series::SLATE, node.name.clone())),
                Exit::Failed(time) => entries.push((time, "核验失败", series::ORANGE, node.name.clone())),
                Exit::None => (),
            }
        }
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        let mut body = column![Page::Diagnostics.tint(title("时间线", 18)), caption("运行事件与当前连接 │ 本地时间，最新在前")];
        if entries.is_empty() { body = body.push(empty("当前没有运行事件。")); }
        for (time, kind, slot, detail) in entries {
            body = body.push(record(row![figure(daily::clock(time)), swatch(slot), title(kind, 14),
                text(detail).size(13).width(Length::Fill)].align_y(Center).spacing(8)));
        }
        panel(body)
    }

    pub(in super::super) fn export_diagnostics(&mut self) -> Task<Message> {
        use std::fmt::Write as _;
        // Positive list only. The event stream and doctor output may carry
        // host names, profile paths or other user-controlled data.
        let exits = self.exit_counts();
        let mut report = format!("ClashNext {} │ {} ms UTC\n{}\n", env!("CARGO_PKG_VERSION"),
            self.sample.sampled_unix_ms, exits.label());
        let _ = writeln!(report, "故障阻断 │ {}", self.guard_label());
        for (label, state) in self.health_checks(&exits) { let _ = writeln!(report, "{label} │ {}", status(state)); }
        for ((label, _), n) in LINES.into_iter().zip(line_counts(&self.sample.nodes)) {
            let _ = writeln!(report, "{label} │ {n}");
        }
        self.diagnostic_note = "正在保存报告…".into();
        Task::perform(async move {
            match tokio::task::spawn_blocking(move || save_report(&report)).await {
                Ok(Ok(path)) => format!("报告已保存至 {}", path.display()),
                _ => "无法保存到主目录，请检查写入权限。".into(),
            }
        }, Message::DiagnosticSaved)
    }

    pub(super) fn diagnostics(&self) -> Column<'_, Message> {
        let results = self.health_checks(&self.exit_counts());
        let alerts = results.iter().filter(|item| item.1 == Some(false)).count();
        let missing = results.iter().filter(|item| item.1.is_none()).count();
        let guard = self.guard_reading();
        let warning = matches!(guard, Some(RuntimeGuard::Blocked | RuntimeGuard::Unknown));
        let detail = match guard {
            Some(RuntimeGuard::Blocked) => "此内核已阻断流量，含直连。排除故障后请在网络增强中解除阻断。",
            Some(RuntimeGuard::Unknown) => "请核对接管状态。仅凭端口监听无法确认流量是否放行。",
            _ => "仅限当前内核。不提供系统级断网保护，退出后系统可能直连。",
        };
        let mut tools = column![row![action("重新检查", Tone::Primary, Some(Message::Tick)),
            action("导出报告", Tone::Panel, Some(Message::DiagnosticExport)),
            caption(format!("采样 {} │ {}", daily::clock(self.sample.sampled_unix_ms), self.takeover_scope()))]
            .spacing(8).align_y(Center),
            caption("报告仅含检查状态和线路统计，保存到主目录。"),
            row![status_chip(guard.map_or("内核未连接", RuntimeGuard::label), warning), caption(detail).width(Length::Fill)]
                .spacing(10).align_y(Center)].spacing(6);
        tools = tools.push(action("网络增强", Tone::Panel, jump(Page::Network)));
        if !self.diagnostic_note.is_empty() { tools = tools.push(caption(&self.diagnostic_note)); }
        let mut checks = column![Page::Diagnostics.tint(title(format!("检查结果 │ {alerts} 项需要看一眼 │ {missing} 项未测试"), 18))];
        let cols = if self.wide() { 3 } else { 1 };
        for group in results.chunks(cols) {
            let mut line = row![].spacing(18);
            for &(label, state) in group {
                let entry = row![text(label).size(14).width(Length::Fill), status_chip(status(state), state == Some(false))]
                    .spacing(6).align_y(Center);
                line = line.push(container(record(entry)).width(Length::Fill));
            }
            for _ in group.len()..cols { line = line.push(Space::new(Length::Fill, 1)); }
            checks = checks.push(line);
        }
        column![tools, panel(checks), self.pair("timeline", self.timeline(), "line-mix", panel(self.line_mix(true)), 364.0),
            self.doctor_panel()].spacing(16)
    }
}
