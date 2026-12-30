#[cfg(feature = "native_scripts")]
mod script_ffi;
#[cfg(feature = "native_scripts")]
pub use script_ffi::*;
mod inspect_ffi;
pub use inspect_ffi::*;
pub mod runtime_ffi;
pub use runtime_ffi::*;
mod tun_ffi;
pub use tun_ffi::*;
mod history_ffi;
pub use history_ffi::*;
mod sync_ffi;
pub use sync_ffi::*;
mod network_ffi;
pub use network_ffi::*;

use cn_ir::{
    clash::import_clash_yaml, model::IrProfile, singbox::import_singbox_json,
    surge::import_surge_conf,
};
use cn_rules::{RuleCatalog, RuleTable};
use std::{fs, path::Path};

pub(crate) const MAX_BYTES: usize = cn_client::MAX_PROFILE_BYTES;

use std::collections::BTreeMap;

unsafe fn selection_map(data: *const u8, len: usize) -> Option<BTreeMap<String, String>> {
    use serde::de::{Deserializer, MapAccess, Visitor};
    if data.is_null() { return (len == 0).then(BTreeMap::new); }
    if !(1..=65536).contains(&len) { return None; }
    struct Pins;
    impl<'de> Visitor<'de> for Pins {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("unique group names and selected members")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
            let mut pins = BTreeMap::new();
            while let Some((group, member)) = input.next_entry::<String, String>()? {
                if group.is_empty() || member.is_empty() || pins.insert(group, member).is_some() {
                    return Err(serde::de::Error::custom("invalid selection"));
                }
            }
            Ok(pins)
        }
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let pins = de.deserialize_map(Pins).ok()?;
    de.end().ok()?;
    Some(pins)
}

unsafe fn restore_pins(runtime: &cn_dataplane::runtime::ProxyRuntime, data: *const u8, len: usize) -> Option<()> {
    for (group, member) in unsafe { selection_map(data, len) }? {
        runtime.select_group(&group, &member).ok()?;
    }
    Some(())
}

pub const CN_FORMAT_CLASH: u32 = 0;
pub const CN_FORMAT_SURGE: u32 = 1;
pub const CN_FORMAT_SINGBOX: u32 = 2;

pub const CN_MODE_RULE: u32 = 0;
pub const CN_MODE_GLOBAL: u32 = 1;
pub const CN_MODE_DIRECT: u32 = 2;

pub(crate) fn parse_profile_by_format(format: u32, input: &str) -> Option<IrProfile> {
    match format {
        CN_FORMAT_CLASH => import_clash_yaml(input).ok(),
        CN_FORMAT_SURGE => import_surge_conf(input).ok(),
        CN_FORMAT_SINGBOX => import_singbox_json(input).ok(),
        _ => None,
    }
}

/// Compose a private runtime document. The caller owns and must free the JSON.
/// # Safety
/// Both input pointers must reference readable buffers of the supplied lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_runtime_json(
    format: u32, profile: *const u8, len: usize, settings: *const u8, settings_len: usize,
) -> *mut std::ffi::c_char {
    unsafe { profile_report(format, profile, len, settings, settings_len, true) }
}

/// Return only candidate provenance, safe scalars and revisions. No disk or runtime access.
/// # Safety
/// Both input pointers must reference readable buffers of the supplied lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_settings_json(
    format: u32, profile: *const u8, len: usize, settings: *const u8, settings_len: usize,
) -> *mut std::ffi::c_char {
    unsafe { profile_report(format, profile, len, settings, settings_len, false) }
}

unsafe fn profile_report(
    format: u32, profile: *const u8, len: usize, settings: *const u8, settings_len: usize,
    private: bool,
) -> *mut std::ffi::c_char {
    use cn_client::runtime_config::{compose, parse_settings, LOSSY, SETTINGS_LIMIT};
    inspect_ffi::json_result(|| {
        if profile.is_null() || settings.is_null() || !(1..=MAX_BYTES).contains(&len)
            || !(1..=SETTINGS_LIMIT).contains(&settings_len) { return None; }
        let kind = match format {
            CN_FORMAT_CLASH => "clash",
            CN_FORMAT_SURGE => "surge",
            CN_FORMAT_SINGBOX => "singbox",
            _ => return None,
        };
        let source = unsafe { std::slice::from_raw_parts(profile, len) };
        let local = unsafe { std::slice::from_raw_parts(settings, settings_len) };
        let result = parse_settings(local).and_then(|values| {
            let config = compose(kind, source, &values)?;
            if private { Ok(config.into_private_json()) }
            else { config.settings_report(kind, source, &values, None) }
        });
        Some(result.unwrap_or_else(|error| if error == LOSSY {
            serde_json::json!({"status":"invalid", "reason":"lossy_conversion"})
        } else {
            serde_json::json!({"status":"invalid"})
        }))
    })
}

#[test]
fn settings_ffi_reports_sources_without_runtime_bytes() {
    let input = b"mode: rule\nallow-lan: true\nsecret: private-sentinel\nrules: ['MATCH,REJECT']\n";
    let call = |local: &[u8]| unsafe {
        let raw = cn_profile_settings_json(0, input.as_ptr(), input.len(), local.as_ptr(), local.len());
        assert!(!raw.is_null());
        let reply: serde_json::Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
        cn_json_free(raw);
        reply
    };
    let local = br#"{"ipv6":false,"mode":"global"}"#;
    let report = call(local);
    assert_eq!(report["settings"]["mode"]["value"], "global");
    assert_eq!(report["settings"]["ipv6"]["value"], false);
    assert_eq!(report["settings"]["ipv6"]["source"], "local");
    assert_eq!(report["settings"]["dns.ipv6"]["source"], "inherited");
    assert_eq!(report["settings"]["allow-lan"]["value"], true);
    assert_eq!(call(br#"{"allow-lan":false}"#)["settings"]["allow-lan"],
        serde_json::json!({"source":"local","value":false}));
    assert_eq!(call(br#"{"allow-lan":true}"#)["status"], "invalid");
    assert_eq!(report["applied"], false);
    assert!(report.get("profile").is_none() && !report.to_string().contains("private-sentinel"));
    let values = cn_client::runtime_config::parse_settings(local).unwrap();
    assert_eq!(report["revision"], cn_client::runtime_config::settings_revision("clash", input, &values));
    assert_eq!(call(br#"{"mode":"global","mode":"direct"}"#)["status"], "invalid");
    assert!(unsafe { cn_profile_settings_json(0, input.as_ptr(), input.len(), std::ptr::null(), 0) }.is_null());
}

#[test]
fn settings_ffi_names_only_the_lossy_conversion_refusal() {
    // HTTP transport headers with several values do not survive the Clash round trip.
    let lossy = br#"{"outbounds":[{"type":"vless","tag":"edge","server":"127.0.0.1","server_port":443,
        "uuid":"a2597bca-ffff-4aab-ae86-2a0b93d50caf","tls":{"enabled":true},
        "transport":{"type":"http","method":"POST","headers":{"x-one":"one","x-many":["one","two"]}}}],
        "route":{"final":"edge"}}"#;
    let call = |report: bool, format: u32, source: &[u8], local: &[u8]| unsafe {
        let raw = if report {
            cn_profile_settings_json(format, source.as_ptr(), source.len(), local.as_ptr(), local.len())
        } else {
            cn_profile_runtime_json(format, source.as_ptr(), source.len(), local.as_ptr(), local.len())
        };
        assert!(!raw.is_null());
        let reply: serde_json::Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
        cn_json_free(raw);
        reply
    };
    let refused = serde_json::json!({"status":"invalid", "reason":"lossy_conversion"});
    for report in [true, false] {
        assert_eq!(call(report, CN_FORMAT_SINGBOX, lossy, br#"{"mode":"direct"}"#), refused);
        // Without an override nothing is converted, so the same source is accepted.
        assert_eq!(call(report, CN_FORMAT_SINGBOX, lossy, b"{}")["status"], "ok");
        // Other refusals stay unnamed.
        assert_eq!(call(report, CN_FORMAT_SINGBOX, b"{", br#"{"mode":"direct"}"#),
            serde_json::json!({"status":"invalid"}));
        assert_eq!(call(report, CN_FORMAT_SINGBOX, lossy, br#"{"mode":"sideways"}"#),
            serde_json::json!({"status":"invalid"}));
    }
}

#[test]
fn runtime_config_ffi_rejects_invalid_settings_and_preserves_source() {
    let input = b"mode: rule\ndns: {ipv6: true}\n";
    let call = |local: &[u8]| unsafe {
        let raw = cn_profile_runtime_json(0, input.as_ptr(), input.len(), local.as_ptr(), local.len());
        assert!(!raw.is_null());
        let reply: serde_json::Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
        cn_json_free(raw);
        reply
    };
    let reply = call(br#"{"dns.ipv6":false}"#);
    assert_eq!(reply["effective"]["dns.ipv6"], false);
    assert_eq!(call(b"{}")["profile"].as_str().unwrap().as_bytes(), input);
    assert_eq!(call(br#"{"dns.ipv6":"false"}"#)["status"], "invalid");
    assert!(unsafe { cn_profile_runtime_json(0, input.as_ptr(), input.len(), input.as_ptr(), 65537) }.is_null());
}

/// Returns the shared teaching sample profile as static NUL-terminated UTF-8 Clash YAML.
/// The pointer is valid for the life of the process; do not free it.
#[no_mangle]
pub extern "C" fn cn_profile_sample() -> *const std::os::raw::c_char {
    static SAMPLE: std::sync::OnceLock<std::ffi::CString> = std::sync::OnceLock::new();
    SAMPLE
        .get_or_init(|| {
            std::ffi::CString::new(cn_client::sample_profile()).expect("sample has no NUL bytes")
        })
        .as_ptr()
}

/// # Safety
/// `profile` and `out_path` must be readable for their lengths; `rule_count` may be null or a valid writable u32.
#[no_mangle]
pub unsafe extern "C" fn cn_compile_cnrb_file(
    format: u32,
    profile: *const u8,
    profile_len: usize,
    out_path: *const u8,
    out_path_len: usize,
    rule_count: *mut u32,
) -> u32 {
    if profile.is_null()
        || out_path.is_null()
        || !(1..=MAX_BYTES).contains(&profile_len)
        || !(1..=MAX_BYTES).contains(&out_path_len)
    {
        return 1;
    }
    let outcome = std::panic::catch_unwind(|| {
        let input =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(profile, profile_len) })
                .ok()?;
        let dest =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(out_path, out_path_len) })
                .ok()?;
        if dest.is_empty() {
            return None;
        }
        let ir = parse_profile_by_format(format, input)?;
        if ir.mode != cn_ir::model::RoutingMode::Rule {
            return None;
        }
        let catalog = RuleCatalog::from_profile(&ir, None, None, None).ok()?;
        let table = RuleTable::compile_profile(&ir, &catalog).ok()?;
        fs::write(Path::new(dest), table.as_cnrb_bytes()).ok()?;
        Some(table.header().rule_count)
    });
    match outcome {
        Ok(Some(count)) => {
            if !rule_count.is_null() {
                unsafe { rule_count.write(count) };
            }
            0
        }
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_offline_trace_and_profile_diff_emit_redacted_contract_v2_json() {
        let old_yaml = b"\
proxies:
  - { name: s-old, type: socks5, server: 127.0.0.1, port: 1080, username: u, password: hidden-old-password }
proxy-groups:
  - { name: Main, type: select, proxies: [s-old, DIRECT] }
rules:
  - DOMAIN-SUFFIX,anthropic.com,Main
  - MATCH,DIRECT
";
        let new_yaml = b"\
proxies:
  - { name: s-new, type: socks5, server: 127.0.0.1, port: 2080, username: u, password: hidden-new-password }
proxy-groups:
  - { name: Main, type: select, proxies: [DIRECT, s-new] }
rules:
  - DOMAIN-SUFFIX,anthropic.com,Main
  - DOMAIN-SUFFIX,github.com,REJECT
  - MATCH,DIRECT
";
        let host = b"api.anthropic.com";
        unsafe {
            assert!(cn_profile_trace_json(
                CN_FORMAT_CLASH,
                std::ptr::null(),
                1,
                host.as_ptr(),
                4,
                0,
                0
            )
            .is_null());
            assert!(cn_profile_trace_json(
                CN_FORMAT_CLASH,
                old_yaml.as_ptr(),
                old_yaml.len(),
                std::ptr::null(),
                0,
                443,
                0
            )
            .is_null());

            let trace_raw = cn_profile_trace_json(
                CN_FORMAT_CLASH,
                old_yaml.as_ptr(),
                old_yaml.len(),
                host.as_ptr(),
                host.len(),
                443,
                0,
            );
            assert!(!trace_raw.is_null());
            let trace_text = std::ffi::CStr::from_ptr(trace_raw)
                .to_str()
                .unwrap()
                .to_owned();
            cn_json_free(trace_raw);
            assert!(!trace_text.contains("hidden-old-password"));
            let trace_val: serde_json::Value = serde_json::from_str(&trace_text).unwrap();
            assert_eq!(trace_val["schema_version"], 3);
            assert_eq!(trace_val["origin"], "offline_profile");
            assert_eq!(trace_val["status"], "ok");
            assert_eq!(trace_val["rule_step"]["target"], "Main");
            assert_eq!(trace_val["outbound_chain"][0]["node"], "s-old");
            assert_eq!(trace_val["final_action"], "proxy");

            assert!(cn_profile_diff_json(
                CN_FORMAT_CLASH,
                std::ptr::null(),
                1,
                CN_FORMAT_CLASH,
                new_yaml.as_ptr(),
                new_yaml.len(),
            )
            .is_null());

            let diff_raw = cn_profile_diff_json(
                CN_FORMAT_CLASH,
                old_yaml.as_ptr(),
                old_yaml.len(),
                CN_FORMAT_CLASH,
                new_yaml.as_ptr(),
                new_yaml.len(),
            );
            assert!(!diff_raw.is_null());
            let diff_text = std::ffi::CStr::from_ptr(diff_raw)
                .to_str()
                .unwrap()
                .to_owned();
            cn_json_free(diff_raw);
            assert!(!diff_text.contains("hidden-old-password"));
            assert!(!diff_text.contains("hidden-new-password"));
            let diff_val: serde_json::Value = serde_json::from_str(&diff_text).unwrap();
            assert_eq!(diff_val["schema_version"], 3);
            assert_eq!(diff_val["origin"], "offline_profile");
            assert_eq!(diff_val["status"], "ok");
            assert_eq!(diff_val["nodes"]["added"][0]["name"], "s-new");
            assert_eq!(diff_val["nodes"]["removed"][0]["name"], "s-old");
            assert_eq!(diff_val["evaluated_targets"], 5);
            assert!(!diff_val["target_changes"].as_array().unwrap().is_empty());
        }
    }

    #[test]
    fn ffi_rule_diff_distinguishes_replacement_from_reordering_of_nested_duplicates() {
        let a = "AND,((NETWORK,TCP),(IP-CIDR,192.0.2.0/24,no-resolve)),REJECT";
        let b = "AND,((NETWORK,TCP),(IP-CIDR,192.0.2.0/24)),REJECT";
        let old = format!("rules: ['{a}', '{a}', '{b}', 'MATCH,DIRECT']\n");
        for (head, reordered, replaced) in [
            ([a, b, b], false, true),
            ([b, a, a], true, false),
            ([b, a, b], true, true),
        ] {
            let new = format!("rules: ['{}', 'MATCH,DIRECT']\n", head.join("', '"));
            let report = unsafe {
                let raw = cn_profile_diff_json(CN_FORMAT_CLASH, old.as_ptr(), old.len(),
                    CN_FORMAT_CLASH, new.as_ptr(), new.len());
                assert!(!raw.is_null());
                let result = serde_json::from_slice::<serde_json::Value>(std::ffi::CStr::from_ptr(raw).to_bytes());
                cn_json_free(raw);
                result.unwrap()
            };
            assert_eq!(report["status"], "ok");
            let rules = &report["rules"];
            assert_eq!(rules["old_count"], 4);
            assert_eq!(rules["new_count"], 4);
            assert_eq!(rules["equal"], false);
            assert_eq!(rules["order_changed"], reordered);
            for (key, line) in [("added_lines", b), ("removed_lines", a)] {
                let expected = if replaced { serde_json::json!([line]) } else { serde_json::json!([]) };
                assert_eq!(rules[key], expected);
            }
        }
    }

    #[test]
    fn native_choices_precede_listening_and_switch_atomically() {
        use std::ptr::{null, null_mut};
        let profile = b"dns: {enable: true, nameserver: ['127.0.0.1'], direct-nameserver: ['127.0.0.1']}\nproxy-groups: [{name: Main, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,Main']\n";
        let pins = br#"{"Main":"REJECT"}"#;
        let open = |bytes: &[u8], port: &mut u16| unsafe {
            cn_runtime_open_with_selections(0, profile.as_ptr(), profile.len(), null(), 0,
                0, 0, port, bytes.as_ptr(), bytes.len())
        };
        let tunnel = |bytes: &[u8]| unsafe {
            cn_tun_open_with_protect_and_selections(profile.as_ptr(), profile.len(), null(), 0,
                1500, 0, None, null_mut(), bytes.as_ptr(), bytes.len())
        };
        let mut port = 0;
        for bad in [br#"{"Main":"gone"}"#.as_slice(), br#"{"Main":"DIRECT","Main":"REJECT"}"#,
                    br#"{"Main":"REJECT","Missing":"DIRECT"}"#, b"[]", b"{}{}", &[b' '; 65537]] {
            assert!(open(bad, &mut port).is_null());
            assert_eq!(port, 0);
            assert_eq!(tunnel(bad), 0);
        }
        let mut handle = open(pins, &mut port);
        assert!(!handle.is_null() && port != 0);
        let mut tun = tunnel(pins);
        assert_ne!(tun, 0);
        let check = |raw: *mut std::ffi::c_char, member: &str| unsafe {
            assert!(!raw.is_null());
            let value: serde_json::Value = serde_json::from_slice(std::ffi::CStr::from_ptr(raw).to_bytes()).unwrap();
            cn_json_free(raw);
            assert_eq!(value["groups"]["Main"]["now"], member);
        };
        unsafe {
            check(cn_runtime_snapshot_json(handle), "REJECT");
            check(cn_tun_snapshot_json(tun), "REJECT");
            let bad = br#"{"Main":"gone"}"#;
            assert_ne!(cn_runtime_reload_with_selections(handle, 0, profile.as_ptr(), profile.len(), null(), 0,
                bad.as_ptr(), bad.len()), 0);
            check(cn_runtime_snapshot_json(handle), "REJECT");
            assert_eq!(cn_runtime_reload_with_selections(handle, 0, profile.as_ptr(), profile.len(), null(), 0,
                null(), 0), 0);
            check(cn_runtime_snapshot_json(handle), "DIRECT");
            assert_eq!(cn_runtime_close(&mut handle), 0);
            assert_eq!(cn_tun_close(&mut tun), 0);
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn ffi_runtime_controller_handles_cnrb_mmap_l3_udp_and_memory_warning() {
        use crate::runtime_ffi::*;
        use cn_dataplane::packet::Datagram;
        use cn_dns::IpFamily;
        use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

        let cnrb_path =
            std::env::temp_dir().join(format!("clashnext-ffi-test-{}.cnrb", std::process::id()));
        let cnrb_str = cnrb_path.to_str().unwrap();

        let echo_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let echo_port = echo_udp.local_addr().unwrap().port();
        let echo_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = echo_udp.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"ffi-udp");
            echo_udp.send_to(b"ffi-ack", peer).unwrap();
        });

        let rules_yaml = b"rules:\n  - DOMAIN-SUFFIX,example.org,REJECT\n  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve\n  - MATCH,REJECT\n";
        let mut compiled_count = 0u32;
        assert_eq!(
            unsafe {
                cn_compile_cnrb_file(
                    CN_FORMAT_CLASH,
                    rules_yaml.as_ptr(),
                    rules_yaml.len(),
                    cnrb_str.as_ptr(),
                    cnrb_str.len(),
                    &mut compiled_count,
                )
            },
            0
        );
        assert_eq!(compiled_count, 3);

        let runtime_yaml = b"\
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - {name: s1, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: Main, type: select, proxies: [s1, DIRECT]}
rules: []
";
        let mut bound_port = 0u16;
        let mut handle = unsafe {
            cn_runtime_open(
                CN_FORMAT_CLASH,
                runtime_yaml.as_ptr(),
                runtime_yaml.len(),
                cnrb_str.as_ptr(),
                cnrb_str.len(),
                1,
                0,
                &mut bound_port,
            )
        };
        assert!(!handle.is_null());
        assert_ne!(bound_port, 0);

        // Select group member via FFI
        assert_eq!(
            unsafe { cn_runtime_select_group(handle, b"Main".as_ptr(), 4, b"DIRECT".as_ptr(), 6) },
            0
        );

        // Verify FFI routing mode getter/setter and error contracts
        let mut mode_out = 99u32;
        assert_eq!(
            unsafe { cn_runtime_get_mode(std::ptr::null(), &mut mode_out) },
            1
        );
        assert_eq!(
            unsafe { cn_runtime_get_mode(handle, std::ptr::null_mut()) },
            1
        );
        assert_eq!(
            unsafe { cn_runtime_set_mode(std::ptr::null(), CN_MODE_RULE) },
            1
        );
        assert_eq!(unsafe { cn_runtime_set_mode(handle, 99) }, 1);
        assert_eq!(unsafe { cn_runtime_get_mode(handle, &mut mode_out) }, 0);
        assert_eq!(mode_out, CN_MODE_RULE);
        for next_mode in [CN_MODE_GLOBAL, CN_MODE_DIRECT, CN_MODE_RULE] {
            assert_eq!(unsafe { cn_runtime_set_mode(handle, next_mode) }, 0);
            assert_eq!(unsafe { cn_runtime_get_mode(handle, &mut mode_out) }, 0);
            assert_eq!(mode_out, next_mode);
        }

        // Allocate 2 Fake-IP entries on the attached SharedDns and verify `cn_runtime_memory_warning` evicts them!
        let dns = unsafe { &*handle }.proxy_runtime.dns().unwrap();
        let mapped = dns.allocate_fake_ip("one.example", IpFamily::V4).unwrap().to_string();
        let ptr = unsafe { cn_runtime_dns_query_json(handle, mapped.as_ptr(), mapped.len(), 12) };
        assert!(!ptr.is_null());
        let report: serde_json::Value = serde_json::from_slice(unsafe { std::ffi::CStr::from_ptr(ptr) }.to_bytes()).unwrap();
        unsafe { cn_json_free(ptr) };
        assert_eq!(report["domain"], "one.example");
        assert!(unsafe { cn_runtime_dns_query_json(handle, mapped.as_ptr(), mapped.len(), 2) }.is_null());
        assert!(unsafe { cn_tun_dns_query_json(0, mapped.as_ptr(), mapped.len(), 12) }.is_null());
        let _ = dns.allocate_fake_ip("two.example", IpFamily::V6).unwrap();
        assert_eq!(dns.fake_ip_count(), 2);

        let mut evicted = 0usize;
        assert_eq!(
            unsafe { cn_runtime_memory_warning(handle, &mut evicted) },
            0
        );
        // Two Fake-IP mappings, plus a traffic sample if the listener's 1 s ticker already fired.
        assert!((2..=3).contains(&evicted), "evicted {evicted}");
        assert_eq!(dns.fake_ip_count(), 0);

        // Exchange a real L3 IPv4+UDP packet over the FFI boundary
        let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo_port);
        let src: SocketAddrV4 = "127.0.0.1:55111".parse().unwrap();
        let frame = Datagram {
            source: dst,
            destination: src,
            payload: &[],
        }
        .reply(b"ffi-udp", 1500)
        .unwrap();
        let mut out_buf = [0u8; 1500];
        let mut out_len = 0usize;
        assert_eq!(
            unsafe {
                cn_runtime_exchange_ipv4_udp(
                    handle,
                    frame.as_ptr(),
                    frame.len(),
                    1500,
                    3000,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut out_len,
                )
            },
            0
        );
        let parsed = Datagram::parse(&out_buf[..out_len]).unwrap();
        assert_eq!(parsed.payload, b"ffi-ack");
        echo_thread.join().unwrap();

        let mut stats = CNRuntimeStats::default();
        assert_eq!(unsafe { cn_runtime_stats(handle, &mut stats) }, 0);
        assert_eq!(stats.rule_count, 3);
        assert_eq!(stats.bytes_uploaded, 7);
        assert_eq!(stats.bytes_downloaded, 7);

        // Verify Contract v3 runtime snapshot & trace JSON FFI functions
        assert!(unsafe { cn_runtime_snapshot_json(std::ptr::null()) }.is_null());
        assert!(
            unsafe { cn_runtime_trace_json(std::ptr::null(), b"a.org".as_ptr(), 5, 443) }.is_null()
        );
        assert!(unsafe { cn_runtime_trace_json(handle, b"".as_ptr(), 0, 443) }.is_null());

        assert_eq!(unsafe { cn_runtime_set_capabilities(handle, 6) }, 0);
        assert_eq!(unsafe { cn_runtime_set_capabilities(handle, 4) }, 1);
        let snap_raw = unsafe { cn_runtime_snapshot_json(handle) };
        assert!(!snap_raw.is_null());
        let snap_val: serde_json::Value = serde_json::from_str(
            unsafe { std::ffi::CStr::from_ptr(snap_raw) }
                .to_str()
                .unwrap(),
        )
        .unwrap();
        unsafe { cn_json_free(snap_raw) };
        assert_eq!(snap_val["schema_version"], 3);
        assert_eq!(snap_val["takeover"]["mode"], "system_proxy");
        assert_eq!(snap_val["origin"], "live_runtime");
        assert_eq!(snap_val["takeover"]["proxy_listening"], true);
        assert_eq!(snap_val["takeover"]["tun_active"], false);
        assert_eq!(snap_val["traffic"]["bytes_uploaded"], 7);
        assert_eq!(snap_val["groups"]["Main"]["now"], "DIRECT");

        let trace_host = b"sub.example.org";
        let trace_raw =
            unsafe { cn_runtime_trace_json(handle, trace_host.as_ptr(), trace_host.len(), 443) };
        assert!(!trace_raw.is_null());
        let trace_val: serde_json::Value = serde_json::from_str(
            unsafe { std::ffi::CStr::from_ptr(trace_raw) }
                .to_str()
                .unwrap(),
        )
        .unwrap();
        unsafe { cn_json_free(trace_raw) };
        assert_eq!(trace_val["schema_version"], 3);
        assert_eq!(trace_val["origin"], "live_runtime");
        assert_eq!(trace_val["rule_step"]["rule_index"], 0);
        assert_eq!(trace_val["final_action"], "reject");
        // Close handle before removing mmap file (required on Windows!)
        assert_eq!(unsafe { cn_runtime_close(&mut handle) }, 0);
        assert!(handle.is_null());
        assert_eq!(unsafe { cn_runtime_close(&mut handle) }, 0);
        let _ = fs::remove_file(&cnrb_path);
    }
}
