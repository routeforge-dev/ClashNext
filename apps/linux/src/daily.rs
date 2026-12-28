//! Local-day counters are independent of the live connection list and of the
//! lifetime totals. Missing calendar days are not observations of zero bytes.
use super::*;
use super::super::daily_note;
use cn_client::{DailyTraffic, TrafficAmount};
use iced::widget::{canvas::Canvas, column, mouse_area};
use instruments::{meter, Bar, Bucket, Readout};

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

struct Window {
    first: Option<usize>,
    current: Option<usize>,
}

impl Window {
    fn new(day: &DailyTraffic, now: u64) -> Self {
        let hour = |ms| local_time(ms).filter(|tm| date(tm) == day.date).map(|tm| tm.tm_hour as usize);
        Self {
            first: if day.observed_hours.is_none() { hour(day.from_unix_ms) } else { None },
            current: if now >= day.from_unix_ms { hour(now) } else { None },
        }
    }

    fn bucket(&self, day: &DailyTraffic, h: usize) -> Bucket {
        let amount = day.hourly[h];
        // Older snapshots lack a coverage mask. Real bytes survive clock changes.
        let covered = match day.observed_hours {
            Some(mask) => mask & (1 << h) != 0,
            None => matches!((self.first, self.current), (Some(start), Some(end)) if (start..=end).contains(&h)),
        };
        if covered || amount.uploaded != 0 || amount.downloaded != 0 { Bucket::Sample(amount) }
        else if self.current.is_some_and(|now| h > now) { Bucket::Future }
        else { Bucket::Missing }
    }
}

fn refreshed_slot(before: &DailyTraffic, after: &DailyTraffic, now: u64, week: bool, slot: usize) -> Option<usize> {
    if week {
        let date = &before.days.get(slot)?.date;
        after.days.iter().position(|d| &d.date == date)
    } else {
        (before.date == after.date && slot < after.hourly.len() &&
            matches!(Window::new(after, now).bucket(after, slot), Bucket::Sample(_))).then_some(slot)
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
    let click = matches!(plot.bucket, Bucket::Sample(_)).then_some(Message::TrafficPeriod(slot));
    let current = plot.current;
    let axis = container(display(label, 11)).center_x(Length::Fill).style(move |theme| {
        if current { container::Style { background: Some(ui::palette(theme).signal.into()),
            text_color: Some(ui::ON_SIGNAL), ..Default::default() } } else { container::Style::default() }
    });
    let plot = Canvas::new(plot).width(Length::Fill).height(120);
    let contents = column![plot, axis].spacing(4).align_x(Center).width(Length::Fill);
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
            let bucket = Bucket::Sample(TrafficAmount { uploaded: d.uploaded, downloaded: d.downloaded });
            bars = bars.push(bar(d.date.get(5..).unwrap_or(&d.date).to_owned(),
                Bar { bucket, peak, current: d.date == day.date }, slot, selected == Some(slot)));
        }
        // Reserve space, not buttons or dates, for days without a record.
        if day.days.len() < 7 {
            bars = bars.push(Space::new(Length::FillPortion(7 - day.days.len() as u16), 1));
        }
        body = body.push(title(format!("每天 │ 已记录 {} 天 │ 合计 {}", day.days.len(), bytes(sum)), 16));
    } else {
        let window = Window::new(day, now);
        let mut any = false;
        let mut peak = (0, 0u64);
        for (hour, bucket) in day.hourly.iter().enumerate() {
            let size = bucket.uploaded.saturating_add(bucket.downloaded);
            if size > peak.1 { peak = (hour, size); }
        }
        for h in 0..day.hourly.len() {
            let bucket = window.bucket(day, h);
            let sampled = matches!(bucket, Bucket::Sample(_));
            any |= sampled;
            if shown == Some(h) && (sampled || hover.is_some()) {
                detail = Some(match bucket {
                    Bucket::Sample(b) => period_reading(format!("{h:02} 时"), b.uploaded.saturating_add(b.downloaded), b.uploaded, b.downloaded),
                    Bucket::Future => caption(format!("{h:02} 时，未到")).into(),
                    Bucket::Missing => caption(format!("{h:02} 时，未采样")).into(),
                });
            }
            let current = window.current == Some(h);
            let label = if current || h % 3 == 0 { format!("{h:02}") } else { String::new() };
            bars = bars.push(bar(label, Bar { bucket, peak: peak.1, current }, h, selected == Some(h) && sampled));
        }
        let description = if !any { "未采样".into() } else if peak.1 == 0 { "这个时段还没有流量".into() }
            else { format!("最高 {:02} 时  {}", peak.0, bytes(peak.1)) };
        body = body.push(title(format!("每小时 │ {description} │ 虚线框为未采样，短横线为未到，实心底线为实测零。"), 16));
    }
    let detail: Element<'_, Message> = match detail {
        Some(note) if shown != selected => note,
        Some(note) => row![container(title("已选", 13).color(ui::ON_SIGNAL)).padding([2,8]).style(|theme| container::Style {
            background: Some(ui::palette(theme).signal.into()), ..Default::default()
        }), note].spacing(8).align_y(Center).into(),
        None => caption("选择柱条查看上传和下载。").into(),
    };
    panel(body.push(bars).push(detail))
}

fn date_strip(day: &DailyTraffic, width: f32) -> Element<'_, Message> {
    let columns = ((width / 110.0) as usize).clamp(1, 7);
    let mut rows = column![].spacing(8);
    for group in day.days.chunks(columns) {
        let mut days = row![].spacing(8);
        for d in group {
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
        for _ in group.len()..columns { days = days.push(Space::new(Length::Fill, 1)); }
        rows = rows.push(days);
    }
    rows.into()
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
    pub(in crate::dashboard) fn refresh_period(&mut self, sample: &cn_client::RuntimeSnapshotV2) {
        if self.traffic_period.is_none() && self.traffic_hover.is_none() { return; }
        let pair = self.sample.traffic.daily.as_ref().zip(sample.traffic.daily.as_ref());
        self.traffic_period = self.traffic_period.and_then(|slot| {
            let (before, after) = pair?;
            refreshed_slot(before, after, sample.sampled_unix_ms, self.traffic_week, slot)
        });
        // Hover is positional; never carry it to a different date under the pointer.
        if !pair.is_some_and(|(before, after)| before.date == after.date && (!self.traffic_week ||
            before.days.iter().map(|d| &d.date).eq(after.days.iter().map(|d| &d.date)))) {
            self.traffic_hover = None;
        }
    }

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
        let width = self.main_width() - if self.wide() { 48.0 } else { 32.0 };
        column![caption(window(day, now)), date_strip(day, width), split, chart(day, self.traffic_week, now, self.traffic_period, self.traffic_hover),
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
        let window = Window { first: Some(8), current: Some(10) };
        assert!(matches!(window.bucket(&day, 7), Bucket::Missing));
        assert!(matches!(window.bucket(&day, 8), Bucket::Sample(_)));
        assert!(matches!(window.bucket(&day, 10), Bucket::Sample(_)));
        assert!(matches!(window.bucket(&day, 11), Bucket::Future));
        let unknown = Window { first: Some(8), current: None };
        assert!(matches!(unknown.bucket(&day, 9), Bucket::Missing));
        day.hourly[11].uploaded = 1;
        day.hourly[7].downloaded = 1;
        assert!(matches!(Window { first: Some(10), current: Some(8) }.bucket(&day, 11), Bucket::Sample(_)));
        assert!(matches!(unknown.bucket(&day, 7), Bucket::Sample(_)));
        day.observed_hours = Some((1 << 8) | (1 << 10));
        assert!(matches!(window.bucket(&day, 9), Bucket::Missing));
        assert!(matches!(unknown.bucket(&day, 10), Bucket::Sample(_)));
        assert_eq!(refreshed_slot(&day, &day, 0, false, 9), None);
        day.hourly[9].uploaded = 1;
        assert!(matches!(window.bucket(&day, 9), Bucket::Sample(_)));
        assert_eq!(refreshed_slot(&day, &day, 0, false, 9), Some(9));
    }

    #[test]
    fn selected_day_follows_restored_history_without_reusing_an_evicted_date() {
        let day = |dates: &[&str]| serde_json::from_value::<DailyTraffic>(serde_json::json!({
            "date": dates.last().unwrap(), "from_unix_ms":1, "uploaded":0, "downloaded":0, "observed_hours":1,
            "hourly": vec![serde_json::json!({"uploaded":0,"downloaded":0}); 24], "routes":[],
            "days": dates.iter().map(|date| serde_json::json!({"date":date,"uploaded":0,"downloaded":0})).collect::<Vec<_>>()
        })).unwrap();
        let before = day(&["2026-01-02", "2026-01-04"]);
        let restored = day(&["2025-12-31", "2026-01-02", "2026-01-04"]);
        let tomorrow = day(&["2026-01-04", "2026-01-05"]);
        assert_eq!(refreshed_slot(&before, &restored, 1, true, 0), Some(1));
        assert_eq!(refreshed_slot(&before, &tomorrow, 1, true, 0), None);
        assert_eq!(refreshed_slot(&before, &tomorrow, 1, true, 1), Some(0));
        assert_eq!(refreshed_slot(&before, &tomorrow, 1, false, 0), None);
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
