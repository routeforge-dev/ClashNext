use crate::{run_hosted, Error, Event, Host, HttpHandler, Schedule};
use chrono::{DateTime, Datelike, FixedOffset, Timelike};
use serde_json::Value;

/// Retain one instance per configured script. No background thread or catch-up.
pub struct CronJob {
    namespace: String,
    schedule: Schedule,
    last_attempt: Option<i64>,
}

impl CronJob {
    pub fn new(namespace: String, schedule: Schedule) -> Self {
        Self {
            namespace,
            schedule,
            last_attempt: None,
        }
    }

    /// Match local civil time, but deduplicate by absolute minute. Claim the
    /// slot before invoking JS: an HTTP callback may already have run on error.
    pub fn tick(
        &mut self,
        host: &mut impl Host,
        now: DateTime<FixedOffset>,
        source: &str,
        input: &str,
        http: Option<HttpHandler>,
    ) -> Result<Option<Value>, Error> {
        let slot = now.timestamp().div_euclid(60);
        if self.last_attempt.is_some_and(|last| slot <= last) {
            return Ok(None);
        }
        if !self.schedule.matches(
            now.minute() as u8,
            now.hour() as u8,
            now.day() as u8,
            now.month() as u8,
            now.weekday().num_days_from_sunday() as u8,
        ) {
            return Ok(None);
        }
        if !host.claim_minute(&self.namespace, slot)? {
            return Ok(None);
        }
        self.last_attempt = Some(slot);
        run_hosted(host, &self.namespace, Event::Cron, source, input, http).map(Some)
    }
}
