//! Local-day counters are independent of the live connection list and of the
//! lifetime totals. Missing calendar days are not observations of zero bytes.
use super::*;
use super::super::daily_note;
use cn_client::{DailyTraffic, TrafficAmount};
use iced::widget::{canvas::Canvas, column, mouse_area};
use instruments::{meter, Bar, Readout};

fn local_time(ms: u64) -> Option<libc::tm> {
    let t = libc::time_t::try_from(ms / 1000).ok()?;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: localtime_r initializes the caller's exclusive storage on success.
    let tm = unsafe {
        if libc::localtime_r(&t, tm.as_mut_ptr()).is_null() { return None; }
        tm.assume_init()
    };
    Some(tm)
}

fn date(tm: &libc::tm) -> String {
    format!("{:04}-{:02}-{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
}

fn time(tm: &libc::tm) -> String {
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

pub(super) fn clock(ms: u64) -> String {
    local_time(ms).as_ref().map(time).unwrap_or_else(|| format!("{ms} ms UTC"))
}

pub(super) fn window(day: &DailyTraffic, now: u64) -> String {
    let end = match local_time(now).filter(|_| now >= day.from_unix_ms) {
        Some(tm) => {
            let end_date = date(&tm);
            if end_date == day.date { time(&tm) } else { format!("{end_date} {}", time(&tm)) }
        }
        None => "未采样".into(),
    };
    let start = local_time(day.from_unix_ms).as_ref().filter(|tm| date(tm) == day.date)
        .map(time).unwrap_or_else(|| "未采样".into());
    format!("今日 {} {start}–{end}{}", day.date, daily_note(Some(day)))
}

fn observed(day: &DailyTraffic, hour: usize, size: u64, first: Option<usize>, current: Option<usize>) -> bool {
    // Only old snapshots need to infer an interval. A restart can split it.
    size > 0 || match day.observed_hours {
        Some(mask) => mask & (1 << hour) != 0,
        None => matches!((first, current), (Some(start), Some(end)) if (start..=end).contains(&hour)),
    }
}

pub(super) fn total(day: &DailyTraffic) -> u64 { day.uploaded.saturating_add(day.downloaded) }

#[derive(Clone, Copy)]
pub(super) enum Group { Policy, Node, Country }

// Keep None a separate bucket: a node may literally be called “出口未确认”.
pub(super) fn ranked(day: &DailyTraffic, group: Group) -> Vec<(Option<&str>, u64)> {
    let mut bins = BTreeMap::new();
    for route in &day.routes {
        let volume = route.uploaded.saturating_add(route.downloaded);
        if volume == 0 { continue; }
        let key = match group {
            Group::Policy => route.policy.as_deref(),
            Group::Node => route.node.as_deref(),
            Group::Country => route.country_code.as_deref(),
        };
        let value = bins.entry(key).or_insert(0u64);
        *value = value.saturating_add(volume);
    }
    let mut rows: Vec<_> = bins.into_iter().collect();
    rows.sort_unstable_by(|a,b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    rows
}

fn bar(label: String, plot: Bar, slot: usize, selected: bool) -> Element<'static, Message> {
    let click = plot.amount.map(|_| Message::TrafficPeriod(slot));
    let plot = Canvas::new(plot).width(Length::Fill).height(120);
    let contents = column![plot, display(label, 11)].spacing(4).align_x(Center).width(Length::Fill);
    let target = ui::press(contents, Tone::Period(selected), click, Length::Fill, 148);
    // Unlike Tooltip in iced 0.13, MouseArea forwards keyboard focus operations.
    mouse_area(target).on_enter(Message::TrafficHover(slot, true)).on_exit(Message::TrafficHover(slot, false)).into()
}

fn period_reading(label: String, size: u64, up: u64, down: u64) -> Element<'static, Message> {
    row![title(label, 14), display(bytes(size), 14), caption("│"),
        ui::upload(text("↑ 上传").size(13)), ui::upload(display(bytes(up), 14)),
        ui::download(text("↓ 下载").size(13)), ui::download(display(bytes(down), 14))]
        .align_y(Center).spacing(6).into()
}

fn chart(day: &DailyTraffic, week: bool, now: u64, selected: Option<usize>, hover: Option<usize>) -> Element<'static, Message> {
    // Each target includes two pixels on either side, preserving the four-pixel visual gap.
    let mut bars = row![].width(Length::Fill);
    let shown = hover.or(selected);
    let mut detail = None;
    let mut body = column![row![
        action("今日", Tone::PanelChoice(!week), Some(Message::TrafficWeek(false))),
        action("近 7 天", Tone::PanelChoice(week), Some(Message::TrafficWeek(true))),
    ].spacing(6)];
    if week {
        if day.days.is_empty() { return panel(body.push(empty("近 7 天未采样。"))); }
        let peak = day.days.iter().map(|d| d.uploaded.saturating_add(d.downloaded)).max().unwrap_or(0).max(1);
        let mut sum = 0u64;
        for (slot, d) in day.days.iter().enumerate() {
            let size = d.uploaded.saturating_add(d.downloaded);
            sum = sum.saturating_add(size);
            if shown == Some(slot) {
                detail = Some(period_reading(d.date.clone(), size, d.uploaded, d.downloaded));
            }
            let amount = Some(TrafficAmount { uploaded: d.uploaded, downloaded: d.downloaded });
            bars = bars.push(bar(d.date.get(5..).unwrap_or(&d.date).to_owned(),
                Bar { amount, peak, current: d.date == day.date }, slot, selected == Some(slot)));
        }
        body = body.push(title(format!("每天 │ 合计 {} │ 仅含有记录的 {} 天", bytes(sum), day.days.len()), 16));
    } else {
        let hour = |ms| local_time(ms).filter(|tm| date(tm) == day.date).map(|tm| tm.tm_hour as usize);
        let first = if day.observed_hours.is_none() { hour(day.from_unix_ms) } else { None };
        let current = if now >= day.from_unix_ms { hour(now) } else { None };
        let mut any = false;
        let mut peak = (0, 0u64);
        for (hour, bucket) in day.hourly.iter().enumerate() {
            let size = bucket.uploaded.saturating_add(bucket.downloaded);
            if size > peak.1 { peak = (hour, size); }
        }
        for (h, bucket) in day.hourly.iter().enumerate() {
            let size = bucket.uploaded.saturating_add(bucket.downloaded);
            let sampled = observed(day, h, size, first, current);
            any |= sampled;
            if shown == Some(h) && (sampled || hover.is_some()) {
                detail = Some(if sampled {
                    period_reading(format!("{h:02} 时"), size, bucket.uploaded, bucket.downloaded)
                } else if current.is_some_and(|now| h > now) { caption(format!("{h:02} 时，还没到")).into() }
                else { caption(format!("{h:02} 时，未采样")).into() });
            }
            let label = if h % 3 == 0 { format!("{h:02}") } else { String::new() };
            let chosen = selected == Some(h) && sampled;
            bars = bars.push(bar(label, Bar { amount: sampled.then_some(*bucket), peak: peak.1,
                current: current == Some(h) }, h, chosen));
        }
        let description = if !any { "未采样".into() } else if peak.1 == 0 { "这个时段还没有流量".into() }
            else { format!("最高 {:02} 时  {}", peak.0, bytes(peak.1)) };
        body = body.push(title(format!("每小时 │ {description} │ 虚线格为未覆盖或未来时段"), 16));
    }
    let detail: Element<'_, Message> = match detail {
        Some(note) if shown != selected => note,
        Some(note) => row![container(title("已选", 13).color(ui::ON_SIGNAL)).padding([2,8]).style(|theme| container::Style {
            background: Some(ui::palette(theme).signal.into()), ..Default::default()
        }), note].spacing(8).align_y(Center).into(),
        None => caption("选择柱条查看上传和下载。实心底线表示 0 B。").into(),
    };
    panel(body.push(bars).push(detail))
}

fn date_strip(day: &DailyTraffic) -> Element<'_, Message> {
    let mut days = row![].spacing(8);
    for d in &day.days {
        let current = d.date == day.date;
        let stripe = container(Space::new(Length::Fill, 4)).style(move |theme| {
            let p = ui::palette(theme);
            container::Style { background: Some(if current { p.data[0] } else { p.rule }.into()), ..Default::default() }
        });
        let figures = column![figure(d.date.get(5..).unwrap_or(&d.date)),
            display(bytes(d.uploaded.saturating_add(d.downloaded)), 16)].spacing(8);
        days = days.push(container(column![stripe, container(figures).padding(8)]).width(Length::Fill)
            .style(move |theme| if current { ui::command(theme) } else { ui::board(theme) }));
    }
    days.into()
}

fn distribution<'a>(day: &'a DailyTraffic, now: u64, show_dial: bool) -> Column<'a, Message> {
    let sum = total(day);
    let mut body = column![caption(format!("{} │ 分母 {} │ 按字节计，上传加下载", window(day, now), bytes(sum)))].spacing(8);
    if sum == 0 { return body.push(empty("今日尚无流量。")); }
    let policies = ranked(day, Group::Policy);
    if show_dial && !policies.is_empty() {
        let slices = policies.iter().map(|&(name, amount)| {
            let label = name.unwrap_or("策略未确认");
            Segment { slot: policy_slot(label), share: amount as f32 / sum as f32, unknown: name.is_none(), label, amount }
        }).collect();
        let center = Readout { label: "今日流量", value: bytes(sum), note: format!("{} 个策略", policies.len()) };
        let wheel = instruments::policy_wheel(slices, center);
        body = body.push(container(mouse_area(wheel).on_press(Message::Page(Page::Traffic))).center_x(Length::Fill));
    }
    for (i,(policy, size)) in policies.into_iter().enumerate() {
        let name = policy.unwrap_or("策略未确认");
        body = body.push(row![swatch(policy_slot(name)), display(format!("{:02}", i+1), 13),
            text(name).size(14).width(Length::Fill), display(bytes(size), 16),
            display(format!("{:.1}%", 100.0 * size as f64 / sum as f64), 13)].spacing(8).align_y(Center)).push(ui::rule());
    }
    body = body.push(row![title("合计", 16), display(bytes(sum), 16)].spacing(8).align_y(Center));
    let nodes = ranked(day, Group::Node);
    let peak = nodes.first().map_or(0, |n| n.1);
    body = body.push(Page::Nodes.tint(title(if show_dial { "按节点 │ 今日流量前五" } else { "按节点" }, 15)));
    for (name, amount) in nodes.into_iter().take(if show_dial { 5 } else { usize::MAX }) {
        let name = name.unwrap_or("节点未确认");
        body = body.push(row![text(name).size(14).width(Length::Fill),
            meter(amount, peak, if name == "DIRECT" { 6 } else { 3 }, None), display(bytes(amount), 14),
            display(format!("{:.1}%", 100.0 * amount as f64 / sum as f64), 13)].spacing(8).align_y(Center));
    }
    body
}

impl Dashboard {
    pub(super) fn policy_distribution(&self) -> Column<'_, Message> {
        match &self.sample.traffic.daily {
            Some(day) => distribution(day, self.sample.sampled_unix_ms, self.available(Page::Traffic)),
            None => column![empty("今日流量未采样。")],
        }
    }

    pub(super) fn traffic(&self) -> Column<'_, Message> {
        let Some(day) = &self.sample.traffic.daily else {
            return column![empty("今日和近 7 天流量未采样。"), self.flow()].spacing(16);
        };
        let now = self.sample.sampled_unix_ms;
        let sum = total(day);
        let mut split = row![title("今日", 20), display(bytes(sum), 20)].spacing(8).align_y(Center);
        if sum > 0 { split = split.push(meter(day.uploaded, sum, 3, Some(0))); }
        split = split.push(swatch(3)).push(ui::upload(text("上传").size(14))).push(ui::upload(display(bytes(day.uploaded), 14)))
            .push(swatch(0)).push(ui::download(text("下载").size(14))).push(ui::download(display(bytes(day.downloaded), 14)));
        let mut route_table = column![Page::Advanced.tint(title("按出口", 18)), caption("今日 │ 实际节点 / 来自策略 / 实测出口 / 流量")];
        for route in &day.routes {
            let size = route.uploaded.saturating_add(route.downloaded);
            if size == 0 { continue; }
            let country = route.country_code.as_deref().unwrap_or("出口未确认");
            let policy = route.policy.as_deref().unwrap_or("策略未确认");
            route_table = route_table.push(record(row![swatch(region_slot(country)),
                column![title(route.node.as_deref().unwrap_or("节点未确认"), 14),
                    row![policy_key(policy), caption(format!("{policy} │ {}", region(country)))].spacing(4).align_y(Center)]
                    .width(Length::Fill),
                display(bytes(size), 15), display(format!("{:.1}%", size as f64 * 100.0 / sum as f64), 13)].spacing(8).align_y(Center)));
        }
        route_table = route_table.push(row![title("合计", 16), display(bytes(sum), 16)].spacing(8).align_y(Center));
        let left = panel(column![Page::Routing.tint(title("按策略", 18)), distribution(day, now, false)]);
        let height = (self.viewport.height - 196.0).min(300.0 + 58.0 * day.routes.len() as f32);
        column![caption(window(day, now)), date_strip(day), split, chart(day, self.traffic_week, now, self.traffic_period, self.traffic_hover),
            self.pair("distribution", left, "egress", panel(route_table), height), self.flow()].spacing(16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hourly_zero_requires_coverage_but_real_bytes_survive_clock_changes() {
        let mut day = DailyTraffic { date: "2026-01-01".into(), from_unix_ms: 0, persisted: false,
            uploaded: 0, downloaded: 0, hourly: [TrafficAmount::default(); 24],
            observed_hours: None, days: vec![], routes: vec![] };
        assert!(!observed(&day, 7, 0, Some(8), Some(10)));
        assert!(observed(&day, 8, 0, Some(8), Some(10)));
        assert!(observed(&day, 10, 0, Some(8), Some(10)));
        assert!(!observed(&day, 11, 0, Some(8), Some(10)));
        assert!(!observed(&day, 9, 0, Some(8), None));
        assert!(observed(&day, 11, 1, Some(10), Some(8)));
        assert!(observed(&day, 7, 1, Some(8), None));
        day.observed_hours = Some((1 << 8) | (1 << 10));
        assert!(!observed(&day, 9, 0, Some(8), Some(10)));
        assert!(observed(&day, 10, 0, None, None));
        assert!(observed(&day, 9, 1, None, None));
    }

    #[tokio::test]
    async fn restored_traffic_survives_a_failed_checkpoint_and_retry() {
        use crate::profile;
        use cn_dataplane::runtime::ProxyRuntime;
        use std::fs;
        use std::os::unix::fs::DirBuilderExt;

        let runtime = ProxyRuntime::from_profile(&profile::parse("clash", profile::DEFAULT).unwrap()).unwrap();
        let sample = runtime.snapshot_v2_typed(false);
        let mut day = sample.traffic.daily.unwrap();
        assert_eq!(total(&day), 0);
        assert_eq!(daily_note(None), " │ 未采样");
        assert_eq!(daily_note(Some(&day)), " │ 最新统计未保存");
        let start = day.from_unix_ms;
        let hour = local_time(start).unwrap().tm_hour as usize;
        day.uploaded = 17;
        day.days[0].uploaded = 17;
        day.hourly[hour].uploaded = 17;
        day.routes.push(serde_json::from_value(serde_json::json!({
            "node":"DIRECT", "policy":"DIRECT", "country_code":null, "uploaded":17, "downloaded":0
        })).unwrap());
        day.persisted = true;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("history");
        let moved = root.path().join("offline");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::write(dir.join("traffic-v1.json"), serde_json::to_vec(&day).unwrap()).unwrap();
        crate::bind_history(&runtime, &dir).unwrap();
        fs::rename(&dir, &moved).unwrap();
        let failed = runtime.snapshot_v2_typed(false);
        let restored = failed.traffic.daily.unwrap();
        assert_eq!(total(&restored), 17);
        assert_eq!(restored.hourly[hour].uploaded, 17);
        let range = format!("今日 {} {}–{}", day.date, clock(start), clock(failed.sampled_unix_ms));
        assert_eq!(window(&restored, failed.sampled_unix_ms), format!("{range} │ 最新统计未保存"));
        fs::rename(&moved, &dir).unwrap();
        let saved = runtime.snapshot_v2_typed(false).traffic.daily.unwrap();
        assert_eq!(total(&saved), 17);
        assert_eq!(window(&saved, failed.sampled_unix_ms), range);
        let later = start + 48 * 3_600_000;
        let end_date = date(&local_time(later).unwrap());
        assert!(window(&saved, later).ends_with(&format!("{end_date} {}", clock(later))));
    }

    #[test]
    fn exit_ledger_uses_measured_routes_even_if_all_connections_ended() {
        let day: DailyTraffic = serde_json::from_value(serde_json::json!({
            "date":"2026-12-23", "from_unix_ms":1, "uploaded":4, "downloaded":16,
            "hourly": vec![serde_json::json!({"uploaded":0,"downloaded":0}); 24],
            "days":[{"date":"2026-12-23","uploaded":4,"downloaded":16}],
            "routes":[
                {"node":"日本","policy":"自动","country_code":"HK","uploaded":4,"downloaded":5},
                {"node":"日本","policy":"自动","country_code":null,"uploaded":0,"downloaded":7},
                {"node":"DIRECT","policy":"DIRECT","country_code":null,"uploaded":0,"downloaded":4}
            ]
        })).unwrap();
        assert_eq!(ranked(&day, Group::Country), [(None,11),(Some("HK"),9)]);
        assert_eq!(ranked(&day, Group::Node), [(Some("日本"),16),(Some("DIRECT"),4)]);
        assert_eq!(ranked(&day, Group::Policy), [(Some("自动"),16),(Some("DIRECT"),4)]);
        assert_eq!(total(&day), 20);
    }
}
