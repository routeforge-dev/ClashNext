use crate::inspect_ffi::json_result;
use cn_script::{run_hosted, Event, FileHost, Host};
use serde_json::json;
use std::{ffi::c_char, path::Path, slice, str};

/// # Safety
/// A non-null directory must be readable for dir_len bytes within the ABI bounds.
#[no_mangle]
pub unsafe extern "C" fn cn_script_self_test_json(dir: *const u8, dir_len: usize) -> *mut c_char {
    json_result(|| {
        if dir.is_null() || !(1..=4096).contains(&dir_len) {
            return None;
        }
        let raw = unsafe { slice::from_raw_parts(dir, dir_len) };
        let root = Path::new(str::from_utf8(raw).ok()?);
        let mut delivered = 0;
        let mut host = FileHost::new(root.into(), |_, notice| {
            if notice["title"] == "fixture" {
                delivered += 1;
            }
        })
        .ok()?;
        let source = r#"
            $persistentStore.write('ready', 'status');
            $notification.post('fixture');
            $done({type: $script.type});
        "#;
        let id = "cn.builtin.self-test.v1";
        let result = run_hosted(&mut host, id, Event::Generic, source, "{}", None).ok()?;
        let store = host.load(id).ok()?;
        if result["type"] != "generic" || store.get("status")?.as_str() != "ready" || delivered != 1 {
            return None;
        }
        Some(json!({"status":"ok", "notifications":delivered, "storage":true}))
    })
}
