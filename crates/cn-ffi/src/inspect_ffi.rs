use super::{CN_FORMAT_CLASH, CN_FORMAT_SINGBOX, CN_FORMAT_SURGE, MAX_BYTES};
use cn_rules::{Decision, Query, RuleTable};
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CString},
    path::Path,
    ptr, slice, str,
};

/// One isolated test, never a grant to inspect the host's active session.
#[no_mangle]
pub extern "C" fn cn_dns_lab_json(mode: u32, capture: u32) -> *mut c_char {
    if mode > 1 || capture > 1 { return ptr::null_mut(); }
    json_result(|| Some(cn_dataplane::dns_lab::run(mode == 1, capture == 1)))
}

#[test]
fn dns_lab_requires_explicit_per_test_capture_and_rejects_invalid_flags() {
    let run = |mode, capture| {
        let raw = cn_dns_lab_json(mode, capture);
        assert!(!raw.is_null());
        unsafe {
            let value: Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
            crate::cn_json_free(raw);
            value
        }
    };
    assert!(cn_dns_lab_json(2, 0).is_null());
    assert!(cn_dns_lab_json(0, 2).is_null());
    let captured = run(1, 1);
    assert_eq!(captured["mode"], "fake-ip");
    assert_eq!(captured["packets"], 2);
    assert!(captured["pcap_hex"].as_str().unwrap().starts_with("d4c3b2a1"));
    let plain = run(0, 0);
    assert_eq!(plain["mode"], "redir-host");
    assert_eq!(plain["packets"], 0);
    assert!(plain.get("pcap_hex").is_none());
    assert_ne!(plain["address"], captured["address"]);
}

const DEFAULT_DIFF_SAMPLE_TARGETS: &[&str] = &[
    "api.anthropic.com",
    "github.com",
    "www.apple.com",
    "1.1.1.1",
    "192.168.1.1",
];

pub(crate) fn json_result(
    f: impl FnOnce() -> Option<Value> + std::panic::UnwindSafe,
) -> *mut c_char {
    std::panic::catch_unwind(|| CString::new(f()?.to_string()).ok().map(CString::into_raw))
        .ok()
        .flatten()
        .unwrap_or(ptr::null_mut())
}

/// Offline node-list review. Only the reviewed revision may return credentials.
/// # Safety
/// Non-null buffers must be readable for the indicated lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_node_list_json(
    request: *const u8, len: usize, expected: *const u8, expected_len: usize,
) -> *mut c_char {
    unsafe { reviewed_list_json(request, len, expected, expected_len, cn_client::node_list::request) }
}

/// # Safety
/// As for cn_node_list_json, temporary buffers remain readable until return.
#[no_mangle]
pub unsafe extern "C" fn cn_sub_artifact_json(
    request: *const u8, len: usize, expected: *const u8, expected_len: usize,
) -> *mut c_char {
    unsafe { reviewed_list_json(request, len, expected, expected_len, cn_client::sub_artifact::request) }
}

/// # Safety
/// Both input buffers must be readable as for cn_node_list_json. The request
/// contains a complete static profile, not a mergeable node-list document.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_conversion_json(
    request: *const u8, len: usize, expected: *const u8, expected_len: usize,
) -> *mut c_char {
    unsafe { reviewed_list_json(request, len, expected, expected_len, cn_client::profile_conversion::request) }
}

unsafe fn reviewed_list_json(
    request: *const u8, len: usize, expected: *const u8, expected_len: usize,
    process: fn(&[u8], Option<&str>) -> Value,
) -> *mut c_char {
    json_result(|| {
        if request.is_null() || !(1..=cn_client::node_list::REQUEST_LIMIT).contains(&len) { return None; }
        let revision = match (expected.is_null(), expected_len) {
            (true, 0) => None,
            (false, 64) => Some(str::from_utf8(unsafe { slice::from_raw_parts(expected, 64) }).ok()?),
            _ => return None,
        };
        Some(process(unsafe { slice::from_raw_parts(request, len) }, revision))
    })
}

#[test]
fn node_list_review_hides_secrets_and_binds_selection_and_credentials() {
    let call = |raw: &[u8], revision: Option<&str>| unsafe {
        let (p, n) = revision.map_or((ptr::null(), 0), |s| (s.as_ptr(), s.len()));
        let reply = cn_node_list_json(raw.as_ptr(), raw.len(), p, n);
        assert!(!reply.is_null());
        let value: Value = serde_json::from_slice(std::ffi::CStr::from_ptr(reply).to_bytes()).unwrap();
        cn_json_free(reply);
        value
    };
    let mixed = br#"{"from":"auto","to":"clash","inputs":["http://user:private@node.test:8080#A","B=http,second.example,8080"]}"#;
    let counts = call(mixed, None);
    assert_eq!(counts["nodes"], 2);
    assert!(counts.get("document").is_none());
    let fixed = str::from_utf8(mixed).unwrap().replace("auto", "uri-list");
    assert_eq!(call(fixed.as_bytes(), counts["revision"].as_str()), json!({"status":"conflict"}));
    assert_eq!(call(fixed.as_bytes(), None), json!({"status":"invalid","reason":"input","input":2}));
    assert_eq!(call(br#"{"from":"auto","to":"auto","inputs":["B=http,second.example,8080"]}"#, None),
        json!({"status":"invalid","reason":"request"}));
    let raw = br#"{"from":"uri-list","to":"clash","inputs":["http://user:private@node.test:8080"]}"#;
    let preview = call(raw, None);
    assert_eq!(preview["status"], "preview");
    assert_eq!(preview["nodes"], 1);
    for s in ["document", "private", "node.test", "user"] { assert!(!preview.to_string().contains(s)); }
    let revision = Some(preview["revision"].as_str().unwrap());
    let original = str::from_utf8(raw).unwrap();
    for edited in [original.replace("clash", "singbox"), original.replace("private", "changed")] {
        assert_eq!(call(edited.as_bytes(), revision), json!({"status":"conflict"}));
    }
    let rendered = call(raw, revision);
    assert_eq!(rendered["status"], "rendered");
    assert!(rendered["document"].as_str().unwrap().contains("node.test"));
    let links = original.replace("clash", "uri-list");
    assert_eq!(call(links.as_bytes(), revision), json!({"status":"conflict"}));
    let summary = call(links.as_bytes(), None);
    assert_eq!(summary["nodes"], 1);
    assert!(!summary.to_string().contains("private"));
    let links = call(links.as_bytes(), summary["revision"].as_str());
    assert!(links["document"].as_str().unwrap().starts_with("http://user:private@node.test:8080#"));
    let losses = br#"{"from":"uri-list","to":"surge-list","sort":true,"exclude":"Skip","inputs":["http://first.test#Z","\nhttp://skip.test#Skip\n\nanytls://private@hidden.test:443#A"]}"#;
    assert_eq!(call(losses, None), json!({"status":"invalid","reason":"unsupported","input":2,"node":2,"line":4}));
    // An undecodable Base64 envelope has no decoded line number. A literal
    // URI, including an unsupported scheme, has a physical source line.
    assert_eq!(call(br#"{"from":"uri-list","to":"clash","inputs":["\nwrong"]}"#, None),
        json!({"status":"invalid","reason":"input","input":1}));
    assert_eq!(call(br#"{"from":"uri-list","to":"clash","inputs":["\nunknown://private@node.test:80"]}"#, None),
        json!({"status":"invalid","reason":"link","input":1,"line":2}));
}

/// # Safety
/// Both buffers must remain readable for the supplied lengths. The host must choose
/// a dedicated private directory outside backups and subscription storage.
#[no_mangle]
pub unsafe extern "C" fn cn_ca_manage_json(
    directory: *const u8, directory_len: usize, request: *const u8, request_len: usize,
) -> *mut c_char {
    use cn_dataplane::mitm::{manage_ca, CA_REQUEST_LIMIT};
    json_result(|| {
        if directory.is_null() || request.is_null() || !(1..=4096).contains(&directory_len)
            || !(1..=CA_REQUEST_LIMIT).contains(&request_len) { return None; }
        let dir = str::from_utf8(unsafe { slice::from_raw_parts(directory, directory_len) }).ok()?;
        Some(manage_ca(Path::new(dir), unsafe { slice::from_raw_parts(request, request_len) }))
    })
}

#[test]
fn ca_management_abi_returns_only_review_metadata_and_checks_revisions() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().to_str().unwrap().as_bytes();
    let call = |request: &[u8]| unsafe {
        let p = cn_ca_manage_json(dir.as_ptr(), dir.len(), request.as_ptr(), request.len());
        assert!(!p.is_null());
        let doc: Value = serde_json::from_slice(std::ffi::CStr::from_ptr(p).to_bytes()).unwrap();
        cn_json_free(p);
        doc
    };
    let oversized = [b'x'; 513];
    assert!(unsafe { cn_ca_manage_json(dir.as_ptr(), dir.len(), oversized.as_ptr(), oversized.len()) }.is_null());
    assert_eq!(call(br#"{"op":"status","op":"init"}"#)["status"], "invalid");
    let ready = call(br#"{"op":"init"}"#);
    let hash = ready["fingerprint_sha256"].as_str().unwrap();
    assert_eq!(ready, json!({"status":"ready","identity_valid":true,"key_protected":true,"fingerprint_sha256":hash}));
    let revoke = |fp: &str| call(json!({"op":"revoke","fingerprint_sha256":fp}).to_string().as_bytes());
    assert_eq!(revoke(&"0".repeat(64))["status"], "conflict");
    assert_eq!(call(br#"{"op":"status"}"#), ready);
    assert_eq!(revoke(hash), json!({"status":"revoked","revoked_sha256":hash}));
}

/// # Safety
/// Non-null profile must be readable for len bytes within the documented limit.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_fields_json(
    profile: *const u8,
    len: usize,
    offset: usize,
) -> *mut c_char {
    json_result(|| {
        if profile.is_null() || !(1..=cn_ir::edit::EDIT_LIMIT).contains(&len) {
            return None;
        }
        let source = str::from_utf8(unsafe { slice::from_raw_parts(profile, len) }).ok()?;
        serde_json::to_value(cn_ir::edit::clash_fields(source, offset).ok()?).ok()
    })
}

/// # Safety
/// Non-null pointers within the header's bounds must be readable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_patch_json(
    profile: *const u8,
    len: usize,
    key: *const u8,
    key_len: usize,
    value: *const u8,
    value_len: usize,
) -> *mut c_char {
    json_result(|| {
        if profile.is_null() || key.is_null() || value.is_null()
            || !(1..=cn_ir::edit::EDIT_LIMIT).contains(&len)
            || !(1..=32).contains(&key_len) || !(1..=1024).contains(&value_len)
        {
            return None;
        }
        let source = str::from_utf8(unsafe { slice::from_raw_parts(profile, len) }).ok()?;
        let field = str::from_utf8(unsafe { slice::from_raw_parts(key, key_len) }).ok()?;
        let text = str::from_utf8(unsafe { slice::from_raw_parts(value, value_len) }).ok()?;
        cn_ir::edit::clash_patch_json(source, field, text).ok()
    })
}

#[test]
fn offline_patch_returns_only_a_bounded_byte_edit() {
    let source = "# 示例\r\nsecret: private\r\nmode: 'rule' # keep";
    let call = |ptr, len, key: &[u8], value: &[u8]| unsafe {
        cn_profile_patch_json(ptr, len, key.as_ptr(), key.len(), value.as_ptr(), value.len())
    };
    let ptr = source.as_ptr();
    let len = source.len();
    let page = unsafe { cn_profile_fields_json(ptr, len, 0) };
    assert!(!page.is_null());
    let fields: Value = serde_json::from_slice(unsafe { std::ffi::CStr::from_ptr(page) }.to_bytes()).unwrap();
    unsafe { cn_json_free(page) };
    assert_eq!(fields, json!({"fields":[{"path":"mode","kind":"mode"}],"next":null,"total":1}));
    assert!(unsafe { cn_profile_fields_json(ptr, len, usize::MAX) }.is_null());
    let raw = call(ptr, len, b"mode", b"global");
    assert!(!raw.is_null());
    let result = unsafe { std::ffi::CStr::from_ptr(raw) }.to_bytes();
    let patch: Value = serde_json::from_slice(result).unwrap();
    unsafe { cn_json_free(raw) };
    let start = source.find("rule").unwrap();
    assert_eq!(patch, json!({"start":start,"end":start+4,"replacement":"global"}));
    assert!(call(ptr, len, b"secret", b"other").is_null());
    assert!(call(ptr, len, b"mode", b"rule").is_null());
    assert!(call(ptr, len, b"mode", &[0xff]).is_null());
    assert!(call(ptr::null(), len, b"mode", b"global").is_null());
    assert!(call(ptr, usize::MAX, b"mode", b"global").is_null());

    let draft = "secret: private\nrules:\n  - DOMAIN,private.example,DIRECT\n  - MATCH,REJECT";
    let request = |field: &[u8], value: &[u8]| {
        let raw = call(draft.as_ptr(), draft.len(), field, value);
        assert!(!raw.is_null());
        let json: Value = serde_json::from_slice(unsafe { std::ffi::CStr::from_ptr(raw) }.to_bytes()).unwrap();
        unsafe { cn_json_free(raw) };
        assert!(!json.to_string().contains("private"));
        json
    };
    let page = request(b"rule.list", b"0");
    assert_eq!(page["total"], 2);
    assert_eq!(page["rules"][0]["start"], draft.find("DOMAIN").unwrap());
    assert_eq!(request(b"rule.delete.0", b"delete")["parts"], json!([]));
    assert_eq!(request(b"rule.move.1", b"0")["parts"][0]["start"], draft.rfind("  -").unwrap());
    assert!(call(draft.as_ptr(), draft.len(), b"rule.insert.0", b"MATCH,missing").is_null());
}

/// # Safety
/// Each non-null input must be readable for its declared length within the ABI bounds.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_save_json(
    dir: *const u8, dir_len: usize, profile: *const u8, len: usize,
    expected: *const u8, expected_len: usize,
) -> *mut c_char {
    use cn_client::profile_store::{Error, ProfileStore};
    json_result(|| {
        if dir.is_null() || profile.is_null() || !(1..=4096).contains(&dir_len)
            || !(1..=MAX_BYTES).contains(&len) || (expected.is_null() && expected_len != 0)
            || (!expected.is_null() && expected_len != 64) {
            return None;
        }
        let dir = str::from_utf8(unsafe { slice::from_raw_parts(dir, dir_len) }).ok()?;
        let bytes = unsafe { slice::from_raw_parts(profile, len) };
        let revision = if expected.is_null() { None } else {
            let raw = unsafe { slice::from_raw_parts(expected, expected_len) };
            if !raw.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) { return None; }
            Some(str::from_utf8(raw).ok()?)
        };
        Some(match ProfileStore::open(Path::new(dir)).and_then(|store| store.save(revision, bytes)) {
            Ok(hash) => json!({"status":"saved", "revision":hash}),
            Err(Error::Conflict) => json!({"status":"conflict"}),
            Err(Error::Busy) => json!({"status":"busy"}),
            Err(Error::Invalid) => json!({"status":"invalid"}),
            Err(_) => json!({"status":"io"}),
        })
    })
}

/// # Safety
/// All non-null inputs must be readable for their documented lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_module_library_json(
    dir: *const u8, dir_len: usize, profile: *const u8, len: usize,
    operation: *const u8, op_len: usize, expected: *const u8, expected_len: usize,
) -> *mut c_char {
    unsafe { module_json(dir, dir_len, profile, len, operation, op_len, expected, expected_len, false) }
}

/// # Safety
/// Same readable inputs as cn_module_library_json. Call on a worker for one explicit user request.
#[no_mangle]
pub unsafe extern "C" fn cn_module_remote_json(
    dir: *const u8, dir_len: usize, profile: *const u8, len: usize,
    operation: *const u8, op_len: usize, expected: *const u8, expected_len: usize,
) -> *mut c_char {
    unsafe { module_json(dir, dir_len, profile, len, operation, op_len, expected, expected_len, true) }
}

unsafe fn module_json(
    dir: *const u8, dir_len: usize, profile: *const u8, len: usize,
    operation: *const u8, op_len: usize, expected: *const u8, expected_len: usize, remote: bool,
) -> *mut c_char {
    use cn_client::{module_library::{request, remote_request, REQUEST_LIMIT}, profile_store::Error};
    json_result(|| {
        if dir.is_null() || profile.is_null() || operation.is_null() || !(1..=4096).contains(&dir_len)
            || !(1..=MAX_BYTES).contains(&len) || !(1..=REQUEST_LIMIT).contains(&op_len)
            || (expected.is_null() && expected_len != 0) || (!expected.is_null() && expected_len != 64) {
            return None;
        }
        let dir = str::from_utf8(unsafe { slice::from_raw_parts(dir, dir_len) }).ok()?;
        let bytes = unsafe { slice::from_raw_parts(profile, len) };
        let op = unsafe { slice::from_raw_parts(operation, op_len) };
        let revision = if expected.is_null() { None } else {
            Some(str::from_utf8(unsafe { slice::from_raw_parts(expected, expected_len) }).ok()?)
        };
        let handle = if remote { remote_request } else { request };
        Some(match handle(Path::new(dir), bytes, op, revision) {
            Ok(mut response) => {
                if let Some(profile) = response.profile { response.report["profile"] = Value::String(profile); }
                response.report
            }
            Err(Error::Busy) => json!({"status":"busy"}),
            Err(Error::Conflict) => json!({"status":"conflict"}),
            Err(Error::MissingCheckpoint) => json!({"status":"no_history"}),
            Err(Error::Io) => json!({"status":"io"}),
            Err(_) => json!({"status":"invalid"}),
        })
    })
}

#[test]
fn remote_module_abi_rejects_local_operations_and_private_urls() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().to_str().unwrap().as_bytes();
    let base = b"rules: ['MATCH,DIRECT']";
    for raw in [r#"{"op":"list"}"#, r#"{"op":"remote_add","url":"https://private.example/path?secret"}"#,
                r#"{"op":"remote_update","url":"https://127.0.0.1/file","index":0}"#] {
        let result = unsafe { cn_module_remote_json(dir.as_ptr(), dir.len(), base.as_ptr(), base.len(),
            raw.as_ptr(), raw.len(), ptr::null(), 0) };
        assert!(!result.is_null());
        let reply: Value = serde_json::from_slice(unsafe { std::ffi::CStr::from_ptr(result) }.to_bytes()).unwrap();
        unsafe { cn_json_free(result) };
        assert_eq!(reply, json!({"status":"invalid"}));
        assert!(!root.path().join("modules.json").exists());
    }
}

#[test]
fn module_library_abi_requires_review_for_writes_and_private_render() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().to_str().unwrap().as_bytes();
    let profile = b"secret: private\nrules: ['MATCH,DIRECT']";
    let call = |input: &[u8], expected: Option<&str>| {
        let (token, size) = expected.map_or((ptr::null(), 0), |s| (s.as_ptr(), s.len()));
        let result = unsafe { cn_module_library_json(dir.as_ptr(), dir.len(), profile.as_ptr(), profile.len(),
            input.as_ptr(), input.len(), token, size) };
        assert!(!result.is_null());
        let reply = serde_json::from_slice::<Value>(unsafe { std::ffi::CStr::from_ptr(result) }.to_bytes()).unwrap();
        unsafe { cn_json_free(result) };
        reply
    };
    let add = br#"{"op":"add","source":"[Rule]\nDOMAIN,private.example,REJECT"}"#;
    let preview = call(add, None);
    assert!(!preview.to_string().contains("private"));
    let token = preview["revision"].as_str();
    assert_eq!(call(add, token)["status"], "saved");
    assert_eq!(call(add, token)["status"], "conflict");
    let render = br#"{"op":"render"}"#;
    let review = call(render, None);
    assert!(review.get("profile").is_none());
    assert_eq!(call(render, review["revision"].as_str())["profile"], str::from_utf8(profile).unwrap());
    assert_eq!(call(br#"{"op":"rollback"}"#, None)["entries"], json!([]));
    assert_eq!(call(br#"{"op":"remove","index":99}"#, None)["status"], "invalid");
    let update = br#"{"op":"update","index":0,"source":"[Map Local]\n^https://private.test/ data=private-body status-code=201"}"#;
    let enable = br#"{"op":"enable","index":0,"enabled":true}"#;
    for op in [update.as_slice(), enable.as_slice()] {
        assert_eq!(call(op, call(op, None)["revision"].as_str())["status"], "saved");
    }
    let inspect = br#"{"op":"rewrite_inspect"}"#;
    let summary = call(inspect, None);
    assert_eq!(summary["counts"]["map_local"], 1);
    assert!(summary.get("match").is_none());
    assert_eq!(call(inspect, token)["status"], "invalid");
    let matched = call(br#"{"op":"rewrite_test","url":"https://private.test/a?private-input"}"#, None);
    assert_eq!(matched["match"], json!({"action":"map_local","index":0,"status":201}));
    assert_eq!(matched["applied"], false);
    assert!(!matched.to_string().contains("private"));
    assert_eq!(call(br#"{"op":"rewrite_test","url":"https://u:p@private.test"}"#, None), json!({"status":"invalid"}));
}

#[test]
fn managed_save_abi_checks_lengths_and_revisions_without_echoing_source() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().to_str().unwrap().as_bytes();
    let source = b"mode: rule\nsecret: private";
    let save = |bytes: &[u8], revision: Option<&[u8]>| {
        let (expected, len) = revision.map_or((ptr::null(), 0), |r| (r.as_ptr(), r.len()));
        let raw = unsafe {
            cn_profile_save_json(dir.as_ptr(), dir.len(), bytes.as_ptr(), bytes.len(), expected, len)
        };
        if raw.is_null() { return None; }
        let json = unsafe { std::ffi::CStr::from_ptr(raw) }.to_bytes();
        let response = serde_json::from_slice::<Value>(json).unwrap();
        unsafe { cn_json_free(raw) };
        Some(response)
    };
    assert!(unsafe {
        cn_profile_save_json(dir.as_ptr(), dir.len(), ptr::null(), 1, ptr::null(), 0)
    }.is_null());
    assert!(save(source, Some(b"")).is_none());
    assert!(save(source, Some(&[b'G'; 64])).is_none());
    assert!(!root.path().join("profile.yaml").exists());
    let first = save(source, None).unwrap();
    let rev = first["revision"].as_str().unwrap();
    assert_eq!(rev.len(), 64);
    assert_eq!(first, json!({"status":"saved", "revision":rev}));
    assert_eq!(save(source, None).unwrap(), json!({"status":"conflict"}));
    assert_eq!(save(b"rules: [", Some(rev.as_bytes())).unwrap(), json!({"status":"invalid"}));
    let next = b"mode: direct";
    assert_eq!(save(next, Some(rev.as_bytes())).unwrap()["status"], "saved");
    assert_eq!(save(source, Some(rev.as_bytes())).unwrap(), json!({"status":"conflict"}));
    assert_eq!(std::fs::read(root.path().join("profile.yaml")).unwrap(), next);
    assert!(!root.path().join("last-applied.yaml").exists());
}

fn format_slug(format: u32) -> &'static str {
    match format {
        CN_FORMAT_CLASH => "clash",
        CN_FORMAT_SURGE => "surge",
        CN_FORMAT_SINGBOX => "singbox",
        _ => "",
    }
}

fn query(host: &str) -> Query<'_> {
    let destination = host.parse().ok();
    Query {
        domain: destination.is_none().then_some(host),
        destination,
        ..Query::default()
    }
}

/// # Safety
/// Within the documented bounds, non-null pointers must be readable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_inspect_json(
    format: u32,
    profile: *const u8,
    len: usize,
    host: *const u8,
    host_len: usize,
) -> *mut c_char {
    json_result(|| {
        if (profile.is_null() && len != 0) || (host.is_null() && host_len != 0) {
            return None;
        }
        if len > MAX_BYTES {
            return Some(
                json!({"schema_version":1,"origin":"offline_profile","status":"error",
                "profile_id":null,"counts":null,"decision":null,"error":{"category":"input_too_large"}}),
            );
        }
        let bytes = if len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(profile, len) }
        };
        let format = format_slug(format);
        let q = (!host.is_null()).then(|| {
            // An explicitly empty, oversized or undecodable destination is an invalid query.
            // Pass the empty domain so inspect applies the same validation and error precedence.
            let host = if host_len > 255 {
                ""
            } else {
                str::from_utf8(unsafe { slice::from_raw_parts(host, host_len) }).unwrap_or("")
            };
            query(host)
        });
        Some(cn_client::inspect(format, bytes, q.as_ref()))
    })
}

/// # Safety
/// Within the documented bounds, non-null pointers must be readable for their lengths.
/// Release each non-null returned pointer with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_trace_json(
    format: u32,
    profile: *const u8,
    len: usize,
    destination: *const u8,
    destination_len: usize,
    port: u16,
    is_udp: i32,
) -> *mut c_char {
    json_result(|| {
        if (profile.is_null() && len != 0) || destination.is_null() || !matches!(is_udp, 0 | 1) {
            return None;
        }
        if len > MAX_BYTES {
            return Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "offline_profile",
                "status": "error",
                "profile_id": null,
                "input": null,
                "mode": null,
                "dns_step": null,
                "rule_step": null,
                "group_hops": [],
                "outbound_chain": [],
                "final_action": null,
                "error": { "category": "input_too_large" }
            }));
        }
        let bytes = if len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(profile, len) }
        };
        let host = if destination_len == 0 || destination_len > 255 {
            ""
        } else {
            str::from_utf8(unsafe { slice::from_raw_parts(destination, destination_len) })
                .unwrap_or("")
        };
        let q = Query {
            dst_port: (port != 0).then_some(port),
            network: Some(if is_udp == 1 { "udp" } else { "tcp" }),
            ..query(host)
        };
        Some(cn_client::trace_offline(format_slug(format), bytes, &q))
    })
}

/// # Safety
/// Within the documented bounds, non-null pointers must be readable for their lengths.
/// Release each non-null returned pointer with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_diff_json(
    old_format: u32,
    old_ptr: *const u8,
    old_len: usize,
    new_format: u32,
    new_ptr: *const u8,
    new_len: usize,
) -> *mut c_char {
    json_result(|| {
        if (old_ptr.is_null() && old_len != 0) || (new_ptr.is_null() && new_len != 0) {
            return None;
        }
        if old_len > MAX_BYTES || new_len > MAX_BYTES {
            return Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "offline_profile",
                "status": "error",
                "old_profile_id": null,
                "new_profile_id": null,
                "old_mode": null,
                "new_mode": null,
                "mode_changed": false,
                "nodes": null,
                "groups": null,
                "rules": null,
                "evaluated_targets": 0,
                "target_changes": [],
                "error": { "category": "input_too_large" }
            }));
        }
        let old_bytes = if old_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(old_ptr, old_len) }
        };
        let new_bytes = if new_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(new_ptr, new_len) }
        };
        let sample_targets: Vec<String> = DEFAULT_DIFF_SAMPLE_TARGETS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        Some(cn_client::diff_profiles(
            format_slug(old_format),
            old_bytes,
            format_slug(new_format),
            new_bytes,
            &sample_targets,
        ))
    })
}

/// # Safety
/// Both buffers must be readable for their in-bounds lengths. The file must remain
/// unchanged during this call, including while it is memory-mapped.
#[no_mangle]
pub unsafe extern "C" fn cn_cnrb_query_json(
    path: *const u8,
    path_len: usize,
    host: *const u8,
    host_len: usize,
    dst_port: u16,
    is_udp: i32,
) -> *mut c_char {
    json_result(|| {
        if path.is_null()
            || host.is_null()
            || !(1..=MAX_BYTES).contains(&path_len)
            || !(1..=255).contains(&host_len)
            || !matches!(is_udp, 0 | 1)
        {
            return None;
        }
        let path = str::from_utf8(unsafe { slice::from_raw_parts(path, path_len) }).ok()?;
        let host = str::from_utf8(unsafe { slice::from_raw_parts(host, host_len) }).ok()?;
        if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let q = Query {
            dst_port: (dst_port != 0).then_some(dst_port),
            network: Some(if is_udp == 1 { "udp" } else { "tcp" }),
            ..query(host)
        };
        let table = RuleTable::mmap_cnrb(Path::new(path), true).ok()?;
        Some(match table.evaluate(&q) {
            Decision::Matched {
                index,
                kind,
                target,
            } => json!({"status":"matched","rule_index":index,"kind":kind,"target":target}),
            Decision::NeedsAddress { index } => {
                json!({"status":"needs_address","rule_index":index})
            }
            Decision::NoMatch => json!({"status":"no_match"}),
        })
    })
}

/// # Safety
/// A non-null pointer must be the original, unmodified allocation returned by
/// one of the JSON ABI functions, and may only be released once.
#[no_mangle]
pub unsafe extern "C" fn cn_json_free(json: *mut c_char) {
    if !json.is_null() {
        drop(unsafe { CString::from_raw(json) });
    }
}
