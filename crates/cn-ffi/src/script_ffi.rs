use crate::inspect_ffi::json_result;
use chrono::{DateTime, Datelike, Timelike};
use cn_script::{dispatch, Event, Schedule};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{ffi::c_char, slice, str};

const LIMIT: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tick {
    schedule: String,
    now: String,
    last_attempt: Option<i64>,
    input: Value,
}

fn tick(source: &str, request: &[u8]) -> Value {
    let invalid = || json!({"status":"invalid_request"});
    let Ok(req) = serde_json::from_slice::<Tick>(request) else {
        return invalid();
    };
    if req.schedule.len() > 1024 || req.now.len() > 64 || !req.input.is_object() {
        return invalid();
    }
    let (Ok(schedule), Ok(time)) = (
        Schedule::parse(&req.schedule),
        DateTime::parse_from_rfc3339(&req.now),
    ) else {
        return invalid();
    };
    let minute = time.timestamp().div_euclid(60);
    if req.last_attempt.is_some_and(|last| minute <= last) {
        return json!({"status":"already_attempted"});
    }
    if !schedule.matches(
        time.minute() as u8,
        time.hour() as u8,
        time.day() as u8,
        time.month() as u8,
        time.weekday().num_days_from_sunday() as u8,
    ) {
        return json!({"status":"not_due"});
    }
    match dispatch(Event::Cron, source, &req.input.to_string(), None) {
        Ok(effects) => json!({"status":"completed", "attempted_minute":minute, "effects":effects}),
        Err(_) => json!({"status":"script_error", "attempted_minute":minute}),
    }
}

/// # Safety
/// Both non-null pointers must be readable for their supplied lengths. The
/// caller serializes ticks and owns the schedule, state, and effect delivery.
#[no_mangle]
pub unsafe extern "C" fn cn_script_cron_tick_json(
    source: *const u8,
    source_len: usize,
    request: *const u8,
    request_len: usize,
) -> *mut c_char {
    json_result(|| {
        if source.is_null() || request.is_null() || source_len > LIMIT || request_len > LIMIT {
            return None;
        }
        let source = str::from_utf8(unsafe { slice::from_raw_parts(source, source_len) }).ok()?;
        let request = unsafe { slice::from_raw_parts(request, request_len) };
        Some(tick(source, request))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::CStr, ptr};

    fn run(source: &str, now: &str, last: Value, schedule: &str) -> Value {
        let request = json!({"schedule":schedule,"now":now,"last_attempt":last,"input":{"store":{"key":"before"}}}).to_string();
        unsafe {
            let result = cn_script_cron_tick_json(source.as_ptr(), source.len(), request.as_ptr(), request.len());
            assert!(!result.is_null());
            let bytes = CStr::from_ptr(result).to_bytes().to_vec();
            crate::cn_json_free(result);
            serde_json::from_slice(&bytes).unwrap()
        }
    }

    #[test]
    fn due_tick_returns_staged_offline_effects() {
        let source = r#"
            $httpClient.get('https://fixture.invalid', (error) => {
                if (!error || $persistentStore.read('key') !== 'before') throw Error();
                $persistentStore.write('after', 'key');
                $notification.post('Ready');
                $done({type:$script.type});
            });
        "#;
        let out = run(source, "2026-12-15T12:15:01+08:00", Value::Null, "15 12 * * *");
        assert_eq!(out["status"], "completed");
        assert_eq!(out["effects"]["writes"], json!({"key":"after"}));
        assert_eq!(out["effects"]["notifications"][0]["title"], "Ready");
        assert_eq!(out["effects"]["result"], json!({"type":"cron"}));
        let duplicate = run("throw Error()", "2026-12-15T04:15:59Z", out["attempted_minute"].clone(), "* * * * *");
        assert_eq!(duplicate, json!({"status":"already_attempted"}));
        assert_eq!(run("throw Error()", "2026-12-15T12:16:00+08:00", Value::Null, "15 12 * * *"), json!({"status":"not_due"}));
    }

    #[test]
    fn failed_tick_is_claimed_without_staged_effects() {
        let source = "$persistentStore.write('after','key'); $notification.post('no'); throw Error();";
        let now = "1970-01-01T00:01:00Z";
        let out = run(source, now, Value::Null, "* * * * *");
        assert_eq!(out, json!({"status":"script_error","attempted_minute":1}));
        assert_eq!(run("$done()", now, out["attempted_minute"].clone(), "* * * * *"), json!({"status":"already_attempted"}));
    }

    #[test]
    fn invalid_requests_and_oversize_buffers_are_rejected() {
        assert_eq!(run("$done()", "bad time", Value::Null, "* * * * *"), json!({"status":"invalid_request"}));
        let empty = b"";
        unsafe {
            assert!(cn_script_cron_tick_json(empty.as_ptr(), LIMIT + 1, empty.as_ptr(), 0).is_null());
            assert!(cn_script_cron_tick_json(ptr::null(), 0, empty.as_ptr(), 0).is_null());
        }
    }
}
