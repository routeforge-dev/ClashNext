use crate::{
    json_result, parse_profile_by_format, CN_MODE_DIRECT, CN_MODE_GLOBAL, CN_MODE_RULE, MAX_BYTES,
};
use cn_dataplane::{runtime::ProxyRuntime, udp::exchange_runtime, Limits, MixedServer};
use cn_dns::configured::SharedDns;
use cn_ir::model::RoutingMode;
use std::{
    ffi::c_char,
    net::{Ipv4Addr, SocketAddr},
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    ptr, slice, str,
    sync::Arc,
    time::Duration,
};
use tokio::{
    runtime::{Builder, Runtime},
    sync::oneshot,
    task::JoinHandle,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CNRuntimeStats {
    pub total_connections: u64,
    pub rejected_connections: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub active_connections: u32,
    pub rule_count: u32,
}

pub struct CNRuntimeHandle {
    pub(crate) proxy_runtime: Arc<ProxyRuntime>,
    tokio_rt: Runtime,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<JoinHandle<std::io::Result<()>>>,
}

unsafe fn opt_utf8_path<'a>(ptr: *const u8, len: usize) -> Result<Option<&'a Path>, ()> {
    if ptr.is_null() || len == 0 {
        if ptr.is_null() && len == 0 {
            return Ok(None);
        }
        return Err(());
    }
    if len > MAX_BYTES {
        return Err(());
    }
    let s = str::from_utf8(unsafe { slice::from_raw_parts(ptr, len) }).map_err(|_| ())?;
    if s.is_empty() {
        return Err(());
    }
    Ok(Some(Path::new(s)))
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_open(
    format: u32,
    profile: *const u8,
    profile_len: usize,
    cnrb_path: *const u8,
    cnrb_path_len: usize,
    enable_dns: std::ffi::c_int,
    listen_port: u16,
    bound_port: *mut u16,
) -> *mut CNRuntimeHandle {
    unsafe { cn_runtime_open_with_selections(format, profile, profile_len, cnrb_path, cnrb_path_len,
        enable_dns, listen_port, bound_port, ptr::null(), 0) }
}

/// # Safety
/// Input buffers must be readable for their given lengths and bound_port writable if non-null.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_open_with_selections(
    format: u32, profile: *const u8, profile_len: usize, cnrb_path: *const u8, cnrb_path_len: usize,
    enable_dns: std::ffi::c_int, listen_port: u16, bound_port: *mut u16,
    selections: *const u8, selections_len: usize,
) -> *mut CNRuntimeHandle {
    if profile.is_null() || !(1..=MAX_BYTES).contains(&profile_len) {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let text = str::from_utf8(unsafe { slice::from_raw_parts(profile, profile_len) }).ok()?;
        let cnrb_opt = unsafe { opt_utf8_path(cnrb_path, cnrb_path_len) }.ok()?;
        let ir = parse_profile_by_format(format, text)?;

        let proxy_runtime = match cnrb_opt {
            Some(path) => ProxyRuntime::from_profile_and_cnrb_mmap(&ir, path, true).ok()?,
            None => ProxyRuntime::from_profile(&ir).ok()?,
        };

        unsafe { crate::restore_pins(&proxy_runtime, selections, selections_len) }?;
        if enable_dns != 0 {
            let dns = SharedDns::from_config(&ir.dns).ok()?;
            proxy_runtime.attach_dns(Some(dns));
        }
        crate::network_ffi::register_runtime(&proxy_runtime);

        let tokio_rt = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .ok()?;

        let (shutdown_tx, server_task, actual_port) = if !bound_port.is_null() {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen_port));
            let rt_clone = Arc::clone(&proxy_runtime);
            let (tx, rx) = oneshot::channel::<()>();
            let (port, task) = tokio_rt
                .block_on(async move {
                    let server =
                        MixedServer::bind_runtime(addr, rt_clone, Limits::default()).await?;
                    let actual = server.local_addr()?.port();
                    let handle = tokio::spawn(server.serve(async move {
                        let _ = rx.await;
                    }));
                    Ok::<_, std::io::Error>((actual, handle))
                })
                .ok()?;
            (Some(tx), Some(task), Some(port))
        } else {
            (None, None, None)
        };

        if let Some(port) = actual_port {
            unsafe { bound_port.write(port) };
        }

        Some(Box::into_raw(Box::new(CNRuntimeHandle {
            proxy_runtime,
            tokio_rt,
            shutdown_tx,
            server_task,
        })))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_select_group(
    handle: *const CNRuntimeHandle,
    group: *const u8,
    group_len: usize,
    member: *const u8,
    member_len: usize,
) -> u32 {
    if handle.is_null()
        || group.is_null()
        || member.is_null()
        || !(1..=MAX_BYTES).contains(&group_len)
        || !(1..=MAX_BYTES).contains(&member_len)
    {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let Ok(g) = str::from_utf8(unsafe { slice::from_raw_parts(group, group_len) }) else {
            return 1;
        };
        let Ok(m) = str::from_utf8(unsafe { slice::from_raw_parts(member, member_len) }) else {
            return 1;
        };
        if h.proxy_runtime.select_group(g, m).is_ok() {
            0
        } else {
            2
        }
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_reload(
    handle: *const CNRuntimeHandle,
    format: u32,
    profile: *const u8,
    profile_len: usize,
    cnrb_path: *const u8,
    cnrb_path_len: usize,
) -> u32 {
    unsafe { reload(handle, format, profile, profile_len, cnrb_path, cnrb_path_len, None) }
}

/// # Safety
/// The runtime must be live and all input buffers readable for their given lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_reload_with_selections(
    handle: *const CNRuntimeHandle, format: u32, profile: *const u8, profile_len: usize,
    cnrb_path: *const u8, cnrb_path_len: usize, selections: *const u8, selections_len: usize,
) -> u32 {
    unsafe { reload(handle, format, profile, profile_len, cnrb_path, cnrb_path_len, Some((selections, selections_len))) }
}

unsafe fn reload(handle: *const CNRuntimeHandle, format: u32, profile: *const u8, profile_len: usize,
                 cnrb_path: *const u8, cnrb_path_len: usize, selections: Option<(*const u8, usize)>) -> u32 {
    if handle.is_null() || profile.is_null() || !(1..=MAX_BYTES).contains(&profile_len) {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let Ok(text) = str::from_utf8(unsafe { slice::from_raw_parts(profile, profile_len) })
        else {
            return 1;
        };
        let Ok(cnrb_opt) = (unsafe { opt_utf8_path(cnrb_path, cnrb_path_len) }) else {
            return 1;
        };
        let Some(ir) = parse_profile_by_format(format, text) else {
            return 2;
        };
        let res = match (selections, cnrb_opt) {
            (Some((data, len)), path) => {
                let Some(pins) = (unsafe { crate::selection_map(data, len) }) else { return 1; };
                h.proxy_runtime.reload_subscription(&ir, path, pins)
            }
            (None, Some(path)) => h
                .proxy_runtime
                .reload_profile_and_cnrb_mmap(&ir, path, true),
            (None, None) => h.proxy_runtime.reload_profile(&ir),
        };
        if res.is_ok() {
            0
        } else {
            2
        }
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_stats(
    handle: *const CNRuntimeHandle,
    out: *mut CNRuntimeStats,
) -> u32 {
    if handle.is_null() || out.is_null() {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let snap = h.proxy_runtime.snapshot();
        let rules = h.proxy_runtime.rules();
        let stats = CNRuntimeStats {
            total_connections: snap.total_connections,
            rejected_connections: snap.rejected_connections,
            bytes_uploaded: snap.bytes_uploaded,
            bytes_downloaded: snap.bytes_downloaded,
            active_connections: u32::try_from(snap.active_connections).unwrap_or(u32::MAX),
            rule_count: rules.header().rule_count,
        };
        unsafe { out.write(stats) };
        0
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_get_mode(
    handle: *const CNRuntimeHandle,
    out_mode: *mut u32,
) -> u32 {
    if handle.is_null() || out_mode.is_null() {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let raw = match h.proxy_runtime.routing_mode() {
            RoutingMode::Rule => CN_MODE_RULE,
            RoutingMode::Global => CN_MODE_GLOBAL,
            RoutingMode::Direct => CN_MODE_DIRECT,
        };
        unsafe { out_mode.write(raw) };
        0
    }))
    .unwrap_or(2)
}

/// # Safety
/// Keep this handle live until the operation returns. Enabling requires local opt-in.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_set_request_capture(handle: *const CNRuntimeHandle, enabled: u32) -> u32 {
    if handle.is_null() || enabled > 1 { return 1; }
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { &*handle }.proxy_runtime.set_private_request_capture(enabled == 1);
        0
    })).unwrap_or(2)
}

/// # Safety
/// Keep the handle and request bytes live until return. A trusted host must confirm changes.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_network_json(handle: *const CNRuntimeHandle, request: *const u8, len: usize) -> *mut c_char {
    if handle.is_null() || request.is_null() || !(1..=512).contains(&len) { return ptr::null_mut(); }
    json_result(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let bytes = unsafe { slice::from_raw_parts(request, len) };
        Some(h.proxy_runtime.network_controls(bytes, h.tokio_rt.handle()))
    }))
}

/// # Safety
/// Keep the handle and request bytes live until return. Confirm targets and URLs before starting.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_measurements_json(handle: *const CNRuntimeHandle, request: *const u8, len: usize) -> *mut c_char {
    if handle.is_null() || request.is_null() || !(1..=4096).contains(&len) { return ptr::null_mut(); }
    json_result(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        Some(h.proxy_runtime.measurements(unsafe { slice::from_raw_parts(request, len) }, h.tokio_rt.handle()))
    }))
}

/// # Safety
/// Keep the handle live for the entire call. Only enable after explicit consent.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_set_health_probes(handle: *const CNRuntimeHandle, enabled: u32) -> u32 {
    if handle.is_null() || enabled > 1 { return 1; }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        if h.proxy_runtime.set_session_health_probes(enabled == 1, h.tokio_rt.handle()) { 0 } else { 1 }
    })).unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_set_mode(handle: *const CNRuntimeHandle, mode: u32) -> u32 {
    if handle.is_null() {
        return 1;
    }
    let parsed = match mode {
        CN_MODE_RULE => RoutingMode::Rule,
        CN_MODE_GLOBAL => RoutingMode::Global,
        CN_MODE_DIRECT => RoutingMode::Direct,
        _ => return 1,
    };
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        h.proxy_runtime.set_routing_mode(parsed);
        0
    }))
    .unwrap_or(2)
}

/// # Safety
/// `handle` must be null or a live runtime handle for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_clear_dns_cache(handle: *const CNRuntimeHandle) -> i32 {
    if handle.is_null() { return 1; }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(dns) = (unsafe { &*handle }).proxy_runtime.dns() else { return 1; };
        dns.clear_dns_cache();
        0
    })).unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_memory_warning(
    handle: *const CNRuntimeHandle,
    evicted_entries: *mut usize,
) -> u32 {
    if handle.is_null() {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let evicted = h.proxy_runtime.on_memory_warning();
        if !evicted_entries.is_null() {
            unsafe { evicted_entries.write(evicted) };
        }
        0
    }))
    .unwrap_or(2)
}

/// # Safety
/// `handle` must be null or a valid live pointer returned by `cn_runtime_open`.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_set_capabilities(
    handle: *const CNRuntimeHandle,
    flags: u32,
) -> u32 {
    if handle.is_null() || flags & !7 != 0 || flags & 6 == 4 {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        h.proxy_runtime
            .set_host_capabilities(flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
        0
    }))
    .unwrap_or(2)
}

/// # Safety
/// `handle` must be null or a valid live pointer returned by `cn_runtime_open`.
/// Release non-null returned strings with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_snapshot_json(handle: *const CNRuntimeHandle) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    json_result(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        Some(h.proxy_runtime.snapshot_v2(false))
    }))
}

/// # Safety
/// Keep the handle live and all non-empty byte slices readable until this call returns.
/// Release the owned JSON using `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_rewrite_json(
    handle: *const CNRuntimeHandle, dir: *const u8, dir_len: usize,
    profile: *const u8, profile_len: usize, operation: *const u8, operation_len: usize,
) -> *mut c_char {
    if handle.is_null() || dir_len > 4096 || profile_len > MAX_BYTES
        || (profile_len > 0 && profile.is_null()) || operation.is_null() || !(1..=1024).contains(&operation_len) {
        return ptr::null_mut();
    }
    json_result(AssertUnwindSafe(|| {
        let dir = if dir_len == 0 { None } else { unsafe { opt_utf8_path(dir, dir_len) }.ok()? };
        let profile = if profile_len == 0 { &[] } else { unsafe { slice::from_raw_parts(profile, profile_len) } };
        let op = unsafe { slice::from_raw_parts(operation, operation_len) };
        let runtime = unsafe { &(*handle).proxy_runtime };
        Some(runtime.local_rewrite(dir, profile, op))
    }))
}

#[test]
fn session_health_abi_rejects_empty_groups_and_expires_after_a_valid_reload() {
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let profile = format!("proxies:\n  - {{name: p, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: auto, type: url-test, proxies: [p], url: 'http://127.0.0.1:8080/test', interval: 60}}\nrules: ['MATCH,auto']\n", proxy.local_addr().unwrap().port());
    let plain = b"rules: ['MATCH,REJECT']";
    unsafe {
        let mut port = 0;
        let mut h = cn_runtime_open(0, profile.as_ptr(), profile.len(), ptr::null(), 0, 0, 0, &mut port);
        assert!(!h.is_null());
        let active = || {
            let raw = cn_runtime_snapshot_json(h);
            assert!(!raw.is_null());
            let doc: serde_json::Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
            crate::cn_json_free(raw);
            doc["capabilities"]["health_probes"].as_bool().unwrap()
        };
        let status = br#"{"op":"status"}"#;
        let raw = cn_runtime_network_json(h, status.as_ptr(), status.len());
        assert!(!raw.is_null());
        let review: serde_json::Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
        crate::cn_json_free(raw);
        assert_eq!(review["health_probes"], false);
        let stale = serde_json::json!({"op":"start", "revision":review["revision"]}).to_string();
        assert_ne!(cn_runtime_set_health_probes(h, 2), 0);
        assert!(!active());
        assert_eq!(cn_runtime_set_health_probes(h, 1), 0);
        assert!(active());
        assert_ne!(cn_runtime_reload(h, 0, b"[".as_ptr(), 1, ptr::null(), 0), 0);
        assert!(active());
        assert_eq!(cn_runtime_reload(h, 0, plain.as_ptr(), plain.len(), ptr::null(), 0), 0);
        let raw = cn_runtime_network_json(h, stale.as_ptr(), stale.len());
        assert!(!raw.is_null());
        let reply: serde_json::Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
        crate::cn_json_free(raw);
        assert_eq!(reply["status"], "conflict");
        assert!(!active());
        assert_ne!(cn_runtime_set_health_probes(h, 1), 0);
        assert!(!active());
        assert_eq!(cn_runtime_close(&mut h), 0);
        assert_ne!(cn_runtime_set_health_probes(h, 1), 0);
    }
}

#[test]
fn private_capture_abi_requires_a_live_handle_and_resets_on_reload() {
    let profile = b"rules: ['MATCH,REJECT']";
    let mut port = 0;
    unsafe {
        let mut h = cn_runtime_open(0, profile.as_ptr(), profile.len(), ptr::null(), 0, 0, 0, &mut port);
        assert!(!h.is_null());
        let enabled = || {
            let raw = cn_runtime_snapshot_json(h);
            assert!(!raw.is_null());
            let doc: serde_json::Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
            crate::cn_json_free(raw);
            doc["capabilities"]["requests"].as_bool().unwrap()
        };
        assert!(!enabled());
        assert_ne!(cn_runtime_set_request_capture(h, 2), 0);
        assert!(!enabled());
        assert_eq!(cn_runtime_set_request_capture(h, 1), 0);
        assert!(enabled());
        assert_eq!(cn_runtime_reload(h, 0, profile.as_ptr(), profile.len(), ptr::null(), 0), 0);
        assert!(!enabled());
        cn_runtime_close(&mut h);
        assert_ne!(cn_runtime_set_request_capture(h, 1), 0);
    }
}

#[test]
fn reviewed_rewrites_reject_stale_grants_and_expire_with_the_subscription() {
    use cn_client::module_library::request;
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().to_str().unwrap().as_bytes();
    let profile = b"rules: ['MATCH,REJECT']\n";
    let save = |op: Value| {
        let text = op.to_string();
        let preview = request(root.path(), profile, text.as_bytes(), None).unwrap();
        request(root.path(), profile, text.as_bytes(), preview.report["revision"].as_str()).unwrap();
    };
    let list = || request(root.path(), profile, br#"{"op":"list"}"#, None).unwrap().report;
    save(json!({"op":"add","source":"[Map Local]\n^http://probe.test/local data=private-result status-code=201"}));
    save(json!({"op":"enable","index":0,"enabled":true}));
    let reviewed = list();
    let mut port = 0;
    let mut handle = unsafe { cn_runtime_open(0, profile.as_ptr(), profile.len(), ptr::null(), 0, 0, 0, &mut port) };
    assert!(!handle.is_null());
    let call = |op: Value| {
        let bytes = op.to_string();
        let raw = unsafe { cn_runtime_rewrite_json(handle, dir.as_ptr(), dir.len(), profile.as_ptr(),
            profile.len(), bytes.as_ptr(), bytes.len()) };
        assert!(!raw.is_null());
        let report: Value = unsafe { serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap() };
        unsafe { crate::cn_json_free(raw) };
        assert!(!report.to_string().contains("private"));
        report
    };
    let status = || call(json!({"op":"status"}));
    let activate = |generation: &Value, list: &Value| call(json!({"op":"activate",
        "generation":generation, "revision":list["revision"]}));
    let initial = status();
    assert_eq!(initial["enabled"], false);
    let active = activate(&initial["generation"], &reviewed);
    assert_eq!(active["enabled"], true);
    assert_eq!(active["counts"]["map_local"], 1);
    assert_eq!(activate(&initial["generation"], &reviewed)["status"], "conflict");
    save(json!({"op":"update","index":0,"source":"[Map Local]\n^http://probe.test/ file=modules.json"}));
    assert_eq!(activate(&active["generation"], &reviewed)["status"], "conflict");
    assert_eq!(activate(&active["generation"], &list())["status"], "invalid");
    assert_eq!(status(), active);
    let mut client = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.write_all(b"GET http://probe.test/local HTTP/1.1\r\nHost: probe.test\r\n\r\n").unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 201 ") && reply.ends_with("private-result"));
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while status()["hits"]["map_local"] != 1 {
        assert!(std::time::Instant::now() < deadline, "missing actual map hit");
        std::thread::yield_now();
    }
    let invalid = b"allow-lan: true\nrules: ['MATCH,REJECT']";
    let reload = |data: &[u8]| unsafe { cn_runtime_reload(handle, 0, data.as_ptr(), data.len(), ptr::null(), 0) };
    assert_ne!(reload(invalid), 0);
    assert_eq!(status()["enabled"], true);
    assert_eq!(reload(profile), 0);
    let cleared = status();
    assert_eq!(cleared["enabled"], false);
    assert_eq!(cleared["hits"]["map_local"], 0);
    assert_ne!(cleared["generation"], active["generation"]);
    assert_eq!(unsafe { cn_runtime_close(&mut handle) }, 0);
}

/// # Safety
/// `handle` must be null or a valid live `CNRuntimeHandle`, and `target_ptr` must be
/// readable for `target_len` bytes when non-null. Release non-null results with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_trace_json(
    handle: *const CNRuntimeHandle,
    target_ptr: *const u8,
    target_len: usize,
    port: u16,
) -> *mut c_char {
    unsafe { cn_runtime_trace_query_json(handle, target_ptr, target_len, port, 0, 0) }
}

/// # Safety
/// Same pointer and ownership requirements as `cn_runtime_trace_json`.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_trace_query_json(
    handle: *const CNRuntimeHandle,
    target_ptr: *const u8,
    target_len: usize,
    port: u16,
    udp: u8,
    conn_id: u64,
) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    json_result(AssertUnwindSafe(|| unsafe {
        trace_query(
            &(*handle).proxy_runtime,
            target_ptr,
            target_len,
            port,
            udp,
            conn_id,
        )
    }))
}

pub(crate) unsafe fn dns_query(runtime: &ProxyRuntime, executor: &Runtime, name: *const u8,
                               len: usize, kind: u8) -> Option<serde_json::Value> {
    if name.is_null() || !(1..=255).contains(&len) { return None; }
    let name = str::from_utf8(unsafe { slice::from_raw_parts(name, len) }).ok()?;
    let ty = match kind { 1 => "A", 28 => "AAAA", 12 => "reverse", _ => return None };
    Some(executor.block_on(runtime.dns_report(name, ty)))
}

/// # Safety
/// Keep the runtime open and the input readable until return. Free results with cn_json_free.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_dns_query_json(handle: *const CNRuntimeHandle,
    name: *const u8, len: usize, kind: u8) -> *mut c_char {
    json_result(AssertUnwindSafe(|| {
        let h = unsafe { handle.as_ref() }?;
        unsafe { dns_query(&h.proxy_runtime, &h.tokio_rt, name, len, kind) }
    }))
}

pub(crate) unsafe fn trace_query(
    runtime: &ProxyRuntime,
    target_ptr: *const u8,
    target_len: usize,
    port: u16,
    udp: u8,
    conn_id: u64,
) -> Option<serde_json::Value> {
    if udp > 1 || target_len > 255 || (target_ptr.is_null() && target_len != 0) {
        return None;
    }
    let target = if target_len == 0 {
        if conn_id == 0 {
            return None;
        }
        ""
    } else {
        str::from_utf8(unsafe { slice::from_raw_parts(target_ptr, target_len) }).ok()?
    };
    if target.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(runtime.trace_live(
        target,
        None,
        (port != 0).then_some(port),
        Some(if udp == 1 { "udp" } else { "tcp" }),
        None,
        (conn_id != 0).then_some(conn_id),
    ))
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_exchange_ipv4_udp(
    handle: *const CNRuntimeHandle,
    frame: *const u8,
    frame_len: usize,
    mtu: u16,
    timeout_ms: u32,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> u32 {
    if handle.is_null()
        || frame.is_null()
        || out_buf.is_null()
        || out_len.is_null()
        || frame_len == 0
        || frame_len > usize::from(u16::MAX)
        || timeout_ms == 0
    {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let packet = unsafe { slice::from_raw_parts(frame, frame_len) };
        let deadline = Duration::from_millis(u64::from(timeout_ms));
        match h
            .tokio_rt
            .block_on(exchange_runtime(packet, &h.proxy_runtime, mtu, deadline))
        {
            Ok(reply) if reply.len() <= out_cap => {
                unsafe {
                    ptr::copy_nonoverlapping(reply.as_ptr(), out_buf, reply.len());
                    out_len.write(reply.len());
                }
                0
            }
            Ok(_) => 1,
            Err(_) => 2,
        }
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_close(owner: *mut *mut CNRuntimeHandle) -> u32 {
    if owner.is_null() {
        return 1;
    }
    let raw = unsafe { owner.replace(ptr::null_mut()) };
    if raw.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let CNRuntimeHandle {
            proxy_runtime,
            tokio_rt,
            shutdown_tx,
            server_task,
        } = *unsafe { Box::from_raw(raw) };
        if let Some(tx) = shutdown_tx {
            let _ = tx.send(());
        }
        if let Some(task) = server_task {
            let _ = tokio_rt.block_on(task);
        }
        drop(proxy_runtime);
        drop(tokio_rt);
        0
    }))
    .unwrap_or(2)
}
