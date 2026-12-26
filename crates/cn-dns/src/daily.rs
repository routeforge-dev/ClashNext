//! One completion per logical query. No names, addresses or request history.
use crate::DnsRoute;
use chrono::{Local, NaiveDate};
use cn_ir::model::DnsConfig;
use parking_lot::Mutex;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    FakeIp,
    Cache,
    Upstream,
    Local,
    Blocked,
    Failed,
}

#[derive(Default, Clone, Copy)]
struct Row {
    fake_ip: u64,
    cache: u64,
    upstream: u64,
    local: u64,
    blocked: u64,
    failed: u64,
}

#[derive(Default, Clone, Copy)]
struct Day {
    date: Option<NaiveDate>,
    proxy: Row,
    direct: Row,
    tailnet: Row,
}

impl Day {
    fn on(&mut self, date: NaiveDate) -> &mut Self {
        if self.date != Some(date) {
            *self = Self { date: Some(date), ..Self::default() };
        }
        self
    }

    fn record(&mut self, route: DnsRoute, outcome: Outcome) {
        let row = match route {
            DnsRoute::Upstream => &mut self.proxy,
            DnsRoute::Domestic => &mut self.direct,
            DnsRoute::MagicDns => &mut self.tailnet,
        };
        let cell = match outcome {
            Outcome::FakeIp => &mut row.fake_ip,
            Outcome::Cache => &mut row.cache,
            Outcome::Upstream => &mut row.upstream,
            Outcome::Local => &mut row.local,
            Outcome::Blocked => &mut row.blocked,
            Outcome::Failed => &mut row.failed,
        };
        *cell = cell.saturating_add(1);
    }
}

#[derive(Default)]
pub(crate) struct Daily(Mutex<Day>);

pub(crate) struct QueryCount<'a> {
    daily: &'a Daily,
    pub route: DnsRoute,
    pub outcome: Outcome,
}

impl Drop for QueryCount<'_> {
    fn drop(&mut self) {
        self.daily.0.lock().on(Local::now().date_naive()).record(self.route, self.outcome);
    }
}

impl Daily {
    // Arm only after parsing a real question. Early errors and cancellation
    // (including a listener deadline) finish the same observation as failed.
    pub fn start(&self, route: DnsRoute) -> QueryCount<'_> {
        QueryCount { daily: self, route, outcome: Outcome::Failed }
    }

    pub fn snapshot(
        &self,
        config: &DnsConfig,
        has_local_address: bool,
        magic_lookup: bool,
    ) -> BTreeMap<String, BTreeMap<String, u64>> {
        let day = *self.0.lock().on(Local::now().date_naive());
        let mut counts = BTreeMap::new();
        // Include supported zeroes, and keep observed cells across a policy
        // reload even if that outcome is no longer enabled. A suffix alone
        // does not establish a Tailnet resolver.
        for (name, row, remote, local, synthesize) in [
            ("proxy", day.proxy, true, false, config.fake_ip_enabled),
            ("direct", day.direct, !config.domestic_suffixes.is_empty(), has_local_address, false),
            ("tailnet", day.tailnet, config.magic_nameserver.is_some() && !magic_lookup, magic_lookup, false),
        ] {
            let mut cells = BTreeMap::new();
            for (key, value, supported) in [
                ("fake_ip", row.fake_ip, synthesize),
                ("cache", row.cache, remote),
                ("upstream", row.upstream, remote),
                ("local", row.local, local),
                ("blocked", row.blocked, !config.ipv6 && (remote || local)),
                ("failed", row.failed, remote || local),
            ] {
                if supported || value != 0 {
                    cells.insert(key.to_owned(), value);
                }
            }
            if !cells.is_empty() {
                counts.insert(name.to_owned(), cells);
            }
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_the_local_day_clears_all_routes_even_before_another_query() {
        let mut day = Day::default();
        let dec = NaiveDate::from_ymd_opt(2026, 12, 31).unwrap();
        let jan = dec.succ_opt().unwrap();
        day.on(dec).record(DnsRoute::Domestic, Outcome::Cache);
        day.on(dec).record(DnsRoute::MagicDns, Outcome::Failed);
        assert_eq!(day.on(dec).direct.cache, 1);
        assert_eq!(day.on(jan).direct.cache, 0);
        assert_eq!(day.tailnet.failed, 0);
        day.on(jan).record(DnsRoute::Upstream, Outcome::FakeIp);
        assert_eq!(day.on(jan).proxy.fake_ip, 1);
    }
}
