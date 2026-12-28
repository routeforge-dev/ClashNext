//! Calendar counters. Charge successful I/O, not client polls or connection teardown.
//! Only bucket labels and byte counts survive a closed connection.
use chrono::{Local, NaiveDate, TimeZone, Timelike};
use cn_client::{DailyTraffic, TrafficAmount, TrafficDay, TrafficRoute};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_ROUTES: usize = 1024;
const MAX_LABEL_BYTES: usize = 256;

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Route {
    policy: Option<String>,
    node: Option<String>,
    country_code: Option<String>,
}

impl Route {
    pub fn new(policy: &str, node: &str, country: Option<&str>) -> Self {
        fn label(value: &str) -> Option<String> {
            (!value.is_empty() && value.len() <= MAX_LABEL_BYTES).then(|| value.to_owned())
        }
        Self {
            policy: label(policy),
            node: label(node),
            country_code: country.filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))
                .map(str::to_ascii_uppercase),
        }
    }
}

#[derive(Debug, Default)]
struct Day {
    from_unix_ms: u64,
    total: TrafficAmount,
    hourly: [TrafficAmount; 24],
    observed_hours: u32,
    routes: BTreeMap<Arc<Route>, TrafficAmount>,
    other: TrafficAmount,
}

fn add(amount: &mut TrafficAmount, up: u64, down: u64) {
    amount.uploaded = amount.uploaded.saturating_add(up);
    amount.downloaded = amount.downloaded.saturating_add(down);
}

impl Day {
    fn record(&mut self, hour: usize, route: &Arc<Route>, up: u64, down: u64) {
        add(&mut self.total, up, down);
        add(&mut self.hourly[hour], up, down);
        let amount = if self.routes.len() < MAX_ROUTES {
            self.routes.entry(Arc::clone(route)).or_default()
        } else {
            self.routes.get_mut(route).unwrap_or(&mut self.other)
        };
        add(amount, up, down);
    }

    fn breakdown(&self) -> Vec<TrafficRoute> {
        let mut rows = Vec::with_capacity(self.routes.len() + 1);
        for (route, amount) in &self.routes {
            rows.push(TrafficRoute {
                policy: route.policy.clone(), node: route.node.clone(), country_code: route.country_code.clone(),
                uploaded: amount.uploaded, downloaded: amount.downloaded,
            });
        }
        if self.other != TrafficAmount::default() {
            rows.push(TrafficRoute { policy: None, node: None, country_code: None,
                uploaded: self.other.uploaded, downloaded: self.other.downloaded });
        }
        rows
    }
}

#[derive(Debug)]
struct Window {
    second: u64,
    date: NaiveDate,
    hour: usize,
    days: BTreeMap<NaiveDate, Day>,
    dirty: bool,
}

impl Window {
    fn new(now: u64) -> Self {
        let mut window = Self { second: u64::MAX, date: NaiveDate::MIN, hour: 0, days: BTreeMap::new(), dirty: true };
        window.advance(now);
        window
    }

    fn advance(&mut self, now: u64) {
        let second = now / 1000;
        if second == self.second { return; }
        let local = Local.timestamp_opt(second as i64, 0).single().unwrap_or_else(Local::now);
        self.second = second;
        let hour = local.hour() as usize;
        let date = local.date_naive();
        if hour == self.hour && date == self.date { return; }
        self.hour = hour;
        if date != self.date {
            // Use calendar dates rather than 24-hour durations across DST boundaries.
            self.date = date;
            self.dirty = true;
            self.days.retain(|d, _| (0..7).contains(&date.signed_duration_since(*d).num_days()));
            self.days.entry(date).or_insert_with(|| Day { from_unix_ms: now, ..Day::default() });
        }
        // Time can jump over hours during suspension, a restart or a clock change.
        // Only an actual observation establishes a zero; never interpolate the gap.
        let day = self.days.get_mut(&date).expect("current date");
        let bit = 1 << hour;
        self.dirty |= day.observed_hours & bit == 0;
        day.observed_hours |= bit;
    }

    fn record(&mut self, now: u64, route: &Arc<Route>, up: u64, down: u64) {
        self.advance(now);
        self.days.get_mut(&self.date).expect("current date").record(self.hour, route, up, down);
        self.dirty = true;
    }

    fn snapshot(&self) -> DailyTraffic {
        let day = &self.days[&self.date];
        DailyTraffic {
            persisted: false,
            date: self.date.to_string(), from_unix_ms: day.from_unix_ms,
            uploaded: day.total.uploaded, downloaded: day.total.downloaded,
            hourly: day.hourly, observed_hours: Some(day.observed_hours), routes: day.breakdown(),
            days: self.days.iter().map(|(date, data)| TrafficDay {
                date: date.to_string(), uploaded: data.total.uploaded, downloaded: data.total.downloaded,
            }).collect(),
        }
    }
}

// A stable lock protects the replace-by-rename file across local proxy and VPN
// processes. No detached writer can outlive the runtime or publish a stale day.
#[derive(Debug)]
struct Store {
    _lock: File,
    dir: PathBuf,
}

impl Store {
    fn open(dir: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(dir)?;
        if !dir.is_absolute() || !meta.is_dir() { return Err(io::ErrorKind::InvalidInput.into()); }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid has no preconditions.
            if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let lock = options.open(dir.join("traffic-v1.lock"))?;
        if !lock.metadata()?.is_file() { return Err(io::ErrorKind::InvalidData.into()); }
        fs2::FileExt::try_lock_exclusive(&lock)?;
        Ok(Self { _lock: lock, dir: dir.to_owned() })
    }

    fn load(&self) -> io::Result<Option<DailyTraffic>> {
        let path = self.dir.join("traffic-v1.json");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Ok(m) if !m.is_file() || m.len() > 4_194_304 => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) => return Err(e),
            _ => {}
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut bytes = Vec::new();
        options.open(path)?.take(4_194_305).read_to_end(&mut bytes)?;
        let saved: DailyTraffic = serde_json::from_slice(&bytes)?;
        if saved.routes.len() > MAX_ROUTES + 1 || saved.days.len() > 7 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(saved))
    }

    fn save(&self, data: &DailyTraffic) -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.dir)?;
        file.write_all(&serde_json::to_vec(data)?)?;
        file.as_file().sync_all()?;
        file.persist(self.dir.join("traffic-v1.json")).map_err(|e| e.error)?;
        Ok(())
    }
}

impl Window {
    fn restore(&mut self, saved: DailyTraffic) -> io::Result<()> {
        let date = |text: &str| text.parse::<NaiveDate>().map_err(|_| io::Error::from(io::ErrorKind::InvalidData));
        let last = date(&saved.date)?;
        let mut recovered = BTreeMap::new();
        for row in saved.days {
            let key = date(&row.date)?;
            if (1..7).contains(&self.date.signed_duration_since(key).num_days()) {
                let day = Day { total: TrafficAmount { uploaded: row.uploaded, downloaded: row.downloaded }, ..Day::default() };
                recovered.insert(key, day);
            }
        }
        if last == self.date {
            let mut totals = TrafficAmount::default();
            let mut hours = TrafficAmount::default();
            for a in &saved.hourly { add(&mut hours, a.uploaded, a.downloaded); }
            for r in &saved.routes { add(&mut totals, r.uploaded, r.downloaded); }
            if totals != hours || totals.uploaded != saved.uploaded || totals.downloaded != saved.downloaded {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let today = self.days.get_mut(&last).expect("current date");
            today.from_unix_ms = today.from_unix_ms.min(saved.from_unix_ms);
            add(&mut today.total, totals.uploaded, totals.downloaded);
            today.observed_hours |= saved.observed_hours.unwrap_or(0) & 0x00ff_ffff;
            for (hour, (current, previous)) in today.hourly.iter_mut().zip(saved.hourly).enumerate() {
                // A legacy checkpoint proves only the buckets that contain bytes.
                if previous != TrafficAmount::default() { today.observed_hours |= 1 << hour; }
                add(current, previous.uploaded, previous.downloaded);
            }
            for r in saved.routes {
                let key = Route::new(r.policy.as_deref().unwrap_or_default(), r.node.as_deref().unwrap_or_default(), r.country_code.as_deref());
                let amount = if today.routes.len() < MAX_ROUTES { today.routes.entry(Arc::new(key)).or_default() } else { &mut today.other };
                add(amount, r.uploaded, r.downloaded);
            }
        }
        self.days.append(&mut recovered);
        self.dirty = true;
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct Ledger {
    window: Mutex<Window>,
    store: Mutex<Option<Store>>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self { window: Mutex::new(Window::new(crate::telemetry::now_unix_ms())), store: Mutex::new(None) }
    }
}

impl Ledger {
    pub fn enable(&self, dir: &Path) -> io::Result<()> {
        let mut slot = self.store.lock();
        if slot.is_some() { return Err(io::ErrorKind::AlreadyExists.into()); }
        let store = Store::open(dir)?;
        if let Some(saved) = store.load()? { self.window.lock().restore(saved)?; }
        *slot = Some(store);
        Ok(())
    }

    pub fn record(&self, route: &Arc<Route>, up: u64, down: u64) {
        self.window.lock().record(crate::telemetry::now_unix_ms(), route, up, down);
    }

    pub fn checkpoint(&self) {
        // Tick even when idle or unbound. A new observed hour dirties the file
        // once, not on every one-second sample. Do not wait on a writer here.
        let dirty = {
            let mut window = self.window.lock();
            window.advance(crate::telemetry::now_unix_ms());
            window.dirty
        };
        if dirty && self.store.try_lock().is_some_and(|slot| slot.is_some()) {
            self.snapshot();
        }
    }

    pub fn snapshot(&self) -> DailyTraffic {
        let slot = self.store.lock();
        let mut window = self.window.lock();
        window.advance(crate::telemetry::now_unix_ms());
        let mut result = window.snapshot();
        if let Some(store) = slot.as_ref() {
            result.persisted = true;
            if window.dirty {
                window.dirty = false;
                drop(window); // No filesystem work under the I/O accounting lock.
                if store.save(&result).is_err() {
                    self.window.lock().dirty = true;
                    result.persisted = false;
                }
            }
        }
        result
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        if self.store.get_mut().is_some() && self.window.get_mut().dirty { self.snapshot(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(day: u32, hour: u32) -> u64 {
        Local.with_ymd_and_hms(2026, 1, day, hour, 12, 0).earliest().unwrap().timestamp_millis() as u64
    }

    #[test]
    fn continued_stream_charges_each_hour_and_each_day_exactly_once() {
        let route = Arc::new(Route::new("Media", "Japan", Some("sg")));
        let mut w = Window::new(at(1, 22));
        w.record(at(1, 22), &route, 4, 0);
        w.record(at(1, 23), &route, 0, 12);
        let first = w.snapshot();
        assert_eq!(first.hourly[22].uploaded, 4);
        assert_eq!(first.hourly[23].downloaded, 12);
        w.record(at(2, 0), &route, 2, 3);
        w.record(at(2, 0), &Arc::new(Route::new("Media", "Japan", None)), 10, 7);
        let next = w.snapshot();
        assert_eq!(next.days[0].downloaded, 12);
        assert_eq!((next.uploaded, next.downloaded), (12, 10));
        assert_eq!(next.routes.iter().find(|r| r.country_code.as_deref() == Some("SG")).unwrap().uploaded, 2);
        assert_eq!(next.routes.iter().find(|r| r.country_code.is_none()).unwrap().downloaded, 7);
        assert_eq!(w.snapshot(), next);
        w.advance(at(8, 12));
        let last = w.snapshot();
        assert_eq!(last.days.iter().map(|day| day.date.as_str()).collect::<Vec<_>>(), ["2026-01-02", "2026-01-08"]);
        assert!(last.routes.is_empty());
    }

    #[test]
    fn idle_hours_survive_restart_but_gaps_are_not_zeros() {
        let mut first = Window::new(at(1, 7));
        first.record(at(1, 8), &Arc::default(), 17, 9);
        first.dirty = false;
        first.advance(at(1, 9));
        assert!(first.dirty);
        let mut saved = serde_json::to_value(first.snapshot()).unwrap();
        let mut restarted = Window::new(at(1, 15));
        restarted.restore(serde_json::from_value(saved.clone()).unwrap()).unwrap();
        let sample = restarted.snapshot();
        assert_eq!(sample.observed_hours, Some((1 << 7) | (1 << 8) | (1 << 9) | (1 << 15)));
        assert_eq!(sample.from_unix_ms, at(1, 7));
        assert_eq!(sample.hourly[8].uploaded, 17);
        restarted.advance(at(1, 12));
        assert_eq!(restarted.snapshot().observed_hours, Some(sample.observed_hours.unwrap() | (1 << 12)));
        restarted.advance(at(2, 0));
        assert_eq!(restarted.snapshot().observed_hours, Some(1));
        assert_eq!(restarted.snapshot().days[0].downloaded, 9);

        saved.as_object_mut().unwrap().remove("observed_hours");
        let mut legacy = Window::new(at(1, 23));
        legacy.restore(serde_json::from_value(saved).unwrap()).unwrap();
        assert_eq!(legacy.snapshot().observed_hours, Some((1 << 8) | (1 << 23)));
        assert_eq!(legacy.snapshot().downloaded, 9);
    }

    #[test]
    fn private_history_survives_restart_without_recounting_or_overwriting_another_writer() {
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let first = Ledger::default();
        first.enable(root.path()).unwrap();
        first.record(&Arc::new(Route::new("P", "N", None)), 17, 29);
        assert!(first.snapshot().persisted);
        let second = Ledger::default();
        assert!(second.enable(root.path()).is_err());
        first.record(&Arc::new(Route::new("P", "N", None)), 1, 0);
        drop(first);
        second.enable(root.path()).unwrap();
        let restored = second.snapshot();
        assert_eq!((restored.uploaded, restored.downloaded), (18, 29));
        assert_eq!(restored.routes.len(), 1);
        assert_eq!(second.snapshot(), restored);
    }

    #[test]
    fn route_churn_never_drops_bytes_or_creates_an_unbounded_series() {
        let mut w = Window::new(at(1, 1));
        for i in 0..MAX_ROUTES + 20 {
            w.record(at(1, 1), &Arc::new(Route::new("policy", &i.to_string(), None)), 2, 3);
        }
        let snap = w.snapshot();
        assert_eq!(snap.routes.len(), MAX_ROUTES + 1);
        assert_eq!(snap.routes.last().unwrap().downloaded, 60);
        assert_eq!(snap.routes.iter().map(|r| r.uploaded).sum::<u64>(), snap.uploaded);
    }
}
