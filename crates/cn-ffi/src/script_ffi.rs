use crate::inspect_ffi::json_result;
use chrono::{DateTime, Datelike, Timelike};
use cn_script::{dispatch, Error, Event, ExactGet, Schedule};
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

fn tick(source: &str, request: &[u8], allowed: Option<&str>) -> Value {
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
    // The capability comes from the host, never from input, storage or script text.
    let policy = match allowed.map(|url| ExactGet::new(url.to_owned())).transpose() {
        Ok(policy) => policy,
        Err(_) => return json!({"status":"invalid_policy"}),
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
    let http = policy.as_ref().map(ExactGet::handler);
    match dispatch(Event::Cron, source, &req.input.to_string(), http) {
        Ok(effects) => json!({"status":"completed", "attempted_minute":minute, "effects":effects}),
        Err(error) => {
            // A guest exception may include script data or an endpoint. Only a
            // closed failure class crosses the native boundary, never its text.
            let reason = match error {
                Error::Timeout => "timeout",
                Error::Size => "size",
                Error::Execution => "execution",
                Error::InvalidInput => "invalid_input",
                Error::InvalidOutput => "invalid_output",
                Error::Storage => "storage",
            };
            json!({"status":"script_error", "attempted_minute":minute, "reason":reason})
        }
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
    unsafe { run_tick(source, source_len, request, request_len, None) }
}

/// # Safety
/// All three buffers must be readable for their supplied lengths. The caller
/// supplies the exact user-approved URL separately and runs on a blocking worker.
#[no_mangle]
pub unsafe extern "C" fn cn_script_cron_get_tick_json(
    source: *const u8,
    source_len: usize,
    request: *const u8,
    request_len: usize,
    url: *const u8,
    url_len: usize,
) -> *mut c_char {
    if url.is_null() || url_len == 0 || url_len > 8192 {
        return std::ptr::null_mut();
    }
    let Ok(allowed) = str::from_utf8(unsafe { slice::from_raw_parts(url, url_len) }) else {
        return std::ptr::null_mut();
    };
    unsafe { run_tick(source, source_len, request, request_len, Some(allowed)) }
}

unsafe fn run_tick(
    source: *const u8,
    source_len: usize,
    request: *const u8,
    request_len: usize,
    allowed: Option<&str>,
) -> *mut c_char {
    json_result(|| {
        if source.is_null() || request.is_null() || source_len > LIMIT || request_len > LIMIT {
            return None;
        }
        let source = str::from_utf8(unsafe { slice::from_raw_parts(source, source_len) }).ok()?;
        let request = unsafe { slice::from_raw_parts(request, request_len) };
        Some(tick(source, request, allowed))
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
        let now = "1970-01-01T00:01:00Z";
        for (body, reason) in [
            ("throw Error('private-guest-error')", "execution"),
            ("for (;;) {}", "timeout"),
            ("$done(['界'.repeat(50000), '界'.repeat(50000)])", "size"),
        ] {
            let source = format!("$persistentStore.write('after','key'); $notification.post('no'); {body}");
            let out = run(&source, now, Value::Null, "* * * * *");
            assert_eq!(out, json!({"status":"script_error","attempted_minute":1,"reason":reason}));
            assert_eq!(run("$done()", now, out["attempted_minute"].clone(), "* * * * *"), json!({"status":"already_attempted"}));
        }
    }

    #[test]
    fn only_the_separate_host_grant_can_enable_cron_http() {
        let source = br#"$httpClient.get('https://1.1.1.1/other', err => $done({error:err}));"#;
        let request = br#"{"schedule":"* * * * *","now":"2026-12-15T12:15:01Z","input":{"allow_get":"https://1.1.1.1/other"}}"#;
        let call = |url: &[u8]| unsafe {
            let raw = cn_script_cron_get_tick_json(source.as_ptr(), source.len(),
                request.as_ptr(), request.len(), url.as_ptr(), url.len());
            assert!(!raw.is_null());
            let reply: Value = serde_json::from_slice(CStr::from_ptr(raw).to_bytes()).unwrap();
            crate::cn_json_free(raw);
            reply
        };
        for invalid in ["http://1.1.1.1/", "https://127.0.0.1/", "https://example.org/"] {
            assert_eq!(call(invalid.as_bytes()), json!({"status":"invalid_policy"}));
        }
        let offline = tick(str::from_utf8(source).unwrap(), request, None);
        assert_eq!(offline["effects"]["result"]["error"], "HTTP unavailable");
        assert_eq!(call(b"https://1.1.1.1/approved"), offline);
        unsafe {
            assert!(cn_script_cron_get_tick_json(source.as_ptr(), source.len(),
                request.as_ptr(), request.len(), ptr::null(), 1).is_null());
            assert!(cn_script_cron_get_tick_json(source.as_ptr(), source.len(),
                request.as_ptr(), request.len(), source.as_ptr(), 8193).is_null());
        }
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
