//! Process-wide host network context (`cn_runtime_set_network_context`).
//!
//! The host reports the current network once; it applies to every live runtime
//! and TUN session and to those opened later. Until the host reports it, the
//! context is unknown: `SUBNET` rules never match and `ssid`/`subnet` groups use
//! their `default` policy.

use cn_dataplane::runtime::ProxyRuntime;
use cn_ir::network::NetworkContext;
use std::{
    ffi::{c_char, CStr},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, Mutex, OnceLock, Weak},
};

#[derive(Default)]
struct Registry {
    context: Option<NetworkContext>,
    runtimes: Vec<Weak<ProxyRuntime>>,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}

/// Tracks `runtime` and applies the current process-wide context to it.
pub(crate) fn register_runtime(runtime: &Arc<ProxyRuntime>) {
    let Ok(mut reg) = registry().lock() else {
        return;
    };
    reg.runtimes.retain(|weak| weak.strong_count() > 0);
    reg.runtimes.push(Arc::downgrade(runtime));
    runtime.set_network_context(reg.context.clone());
}

fn apply(context: Option<NetworkContext>) -> bool {
    let Ok(mut reg) = registry().lock() else {
        return false;
    };
    reg.runtimes.retain(|weak| weak.strong_count() > 0);
    for runtime in reg.runtimes.iter().filter_map(Weak::upgrade) {
        runtime.set_network_context(context.clone());
    }
    reg.context = context;
    true
}

/// Sets the host network for every runtime from NUL-terminated UTF-8 JSON
/// `{"ssid":"Home","bssid":"aa:bb:cc:dd:ee:ff","router":"192.168.1.1","kind":"wifi"}`
/// (`kind` is `wifi`, `wired` or `cellular`; every key is optional). Pass NULL,
/// `null` or `{}` when the network is unknown.
/// Returns 0 on success, 1 on invalid JSON, 2 on internal failure.
///
/// # Safety
/// `json` must be NULL or a valid NUL-terminated string for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_set_network_context(json: *const c_char) -> u32 {
    catch_unwind(AssertUnwindSafe(|| {
        let context = if json.is_null() {
            None
        } else {
            let raw = unsafe { CStr::from_ptr(json) };
            if raw.to_bytes().len() > 64 * 1024 {
                return 1;
            }
            let Ok(text) = raw.to_str() else {
                return 1;
            };
            match serde_json::from_str::<Option<NetworkContext>>(text) {
                Ok(context) => context,
                Err(_) => return 1,
            }
        };
        if apply(context) {
            0
        } else {
            2
        }
    }))
    .unwrap_or(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::clash::import_clash_yaml;

    #[test]
    fn context_applies_to_live_and_future_runtimes() {
        let profile = import_clash_yaml(
            "proxy-groups:\n  - name: Net\n    type: select\n    proxies: [REJECT, DIRECT]\n    x-clashnext-network: {default: REJECT, rules: [{when: 'SSID:Home', policy: DIRECT}]}\nrules: ['SUBNET,TYPE:WIFI,DIRECT', 'MATCH,Net']\n",
        )
        .unwrap();
        let live = ProxyRuntime::from_profile(&profile).unwrap();
        register_runtime(&live);
        let home = c"{\"ssid\":\"Home\",\"kind\":\"wifi\"}";
        assert_eq!(unsafe { cn_runtime_set_network_context(home.as_ptr()) }, 0);
        assert_eq!(
            live.network_context().unwrap().ssid.as_deref(),
            Some("Home")
        );
        let later = ProxyRuntime::from_profile(&profile).unwrap();
        register_runtime(&later);
        assert!(later.network_context().is_some());
        assert_eq!(
            unsafe { cn_runtime_set_network_context(c"{\"bogus\":1}".as_ptr()) },
            1
        );
        assert_eq!(
            unsafe { cn_runtime_set_network_context(std::ptr::null()) },
            0
        );
        assert!(live.network_context().is_none() && later.network_context().is_none());
    }
}
