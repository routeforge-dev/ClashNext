//! Compose a runtime profile from immutable subscription bytes and local preferences.
//! Only preferences belong in the settings file. Runtime bytes may contain credentials.
use crate::MAX_PROFILE_BYTES;
use cn_dns::{configured::ConfiguredDns, resolver::{parse_bootstrap_nameserver, tls_connector_from_roots, webpki_root_store, UpstreamEndpoint}};
use cn_ir::{clash::import_clash_yaml, export::export_clash_yaml, model::IrProfile, overrides::render_clash};
use ring::digest::{digest, SHA256};
use serde::de::{self, MapAccess, Visitor};
use serde::Deserializer;
use serde_json::{json, Value};
use std::{fs, io::Read, path::Path};

pub mod portable;

pub const SETTINGS_LIMIT: usize = 64 * 1024;
const INVALID: &str = "invalid application settings";
const SOURCE: &str = "invalid subscription profile";
/// Overrides are rendered as Clash YAML. A Surge or sing-box source that does
/// not survive that round trip is refused instead of dropping fields.
pub const LOSSY: &str = "profile cannot be converted without loss";

pub const SETTING_KEYS: &[&str] = &[
    "mode", "mixed-port", "allow-lan", "log-level", "ipv6", "hosts", "dns.enable", "dns.ipv6",
    "dns.listen", "dns.enhanced-mode", "dns.nameserver", "dns.direct-nameserver",
    "dns.default-nameserver", "dns.nameserver-policy", "dns.fake-ip-range",
    "dns.fake-ip-range6", "dns.fake-ip-filter", "dns.x-clashnext-exclude-simple-hostnames",
    "sniffer.enable", "sniffer.protocols", "sniffer.skip-domain",
    "tun.mtu", "tun.auto-route", "tun.auto-detect-interface", "tun.strict-route",
];

/// Include provenance: inheriting and explicitly pinning the same value differ.
pub fn settings_revision(format: &str, source: &[u8], settings: &Value) -> String {
    let mut context = ring::digest::Context::new(&SHA256);
    context.update(format.as_bytes());
    context.update(digest(&SHA256, source).as_ref());
    context.update(digest(&SHA256, settings.to_string().as_bytes()).as_ref());
    hex::encode(context.finish().as_ref())
}

pub struct RuntimeConfig {
    pub format: &'static str,
    pub bytes: Vec<u8>,
    pub effective: Value,
    pub ir: IrProfile,
}

impl RuntimeConfig {
    /// Safe candidate metadata, never the private profile or resolver endpoints.
    pub fn settings_report(&self, format: &str, source: &[u8], local: &Value,
                           filter: Option<&str>) -> Result<Value, String> {
        let mut entries = json!({});
        for &key in SETTING_KEYS {
            if filter.is_some_and(|k| k != key) { continue; }
            let source = if local.get(key).is_some() { "local" } else { "inherited" };
            entries[key] = json!({"source":source});
            if let Some(value) = self.effective.get(key) { entries[key]["value"] = value.clone(); }
        }
        if entries == json!({}) { return Err("unsupported setting".into()); }
        Ok(json!({"status":"ok", "settings":entries, "revision":settings_revision(format, source, local),
                  "runtime_revision":self.revision(), "applied":false}))
    }

    pub fn revision(&self) -> String {
        hex::encode(digest(&SHA256, &self.bytes).as_ref())
    }

    /// Explicit private host transport. Never use this for diagnostics or status.
    pub fn into_private_json(self) -> Value {
        let format = match self.format { "clash" => 0, "surge" => 1, "singbox" => 2, _ => return json!({"status":"invalid"}) };
        let revision = self.revision();
        let Ok(profile) = String::from_utf8(self.bytes) else { return json!({"status":"invalid"}); };
        json!({"status":"ok", "format":format, "profile":profile, "runtime_revision":revision,
               "effective":self.effective})
    }
}

/// Paths are selected by the host, never by a controller request.
#[derive(Clone, Debug, Default)]
pub struct SettingsFiles {
    pub global: Option<std::path::PathBuf>,
    pub local: Option<std::path::PathBuf>,
}

impl SettingsFiles {
    pub fn read(&self) -> Result<Option<Value>, String> {
        let local = self.local.as_deref().map(read_settings).transpose()?;
        match self.global.as_deref() {
            None => Ok(local),
            Some(path) => {
                let mut global = read_settings(path)?;
                if let Some(Value::Object(fields)) = local {
                    global.as_object_mut().ok_or(INVALID)?.extend(fields);
                }
                Ok(Some(global))
            }
        }
    }
}

pub fn read_settings(path: &Path) -> Result<Value, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "cannot read settings")?;
    if !meta.is_file() || meta.len() > SETTINGS_LIMIT as u64 { return Err(INVALID.into()); }
    let mut data = Vec::new();
    fs::File::open(path).and_then(|f| f.take(SETTINGS_LIMIT as u64 + 1).read_to_end(&mut data))
        .map_err(|_| "cannot read settings")?;
    parse_settings(&data)
}

struct DomainMap(Value);

impl<'de> serde::Deserialize<'de> for DomainMap {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Domains;
        impl<'de> Visitor<'de> for Domains {
            type Value = DomainMap;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a domain map with unique keys")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<DomainMap, A::Error> {
                let mut fields = serde_json::Map::new();
                while let Some((domain, value)) = input.next_entry::<String, String>()? {
                    if fields.insert(domain, Value::String(value)).is_some() {
                        return Err(de::Error::custom("duplicate domain"));
                    }
                }
                Ok(DomainMap(Value::Object(fields)))
            }
        }
        input.deserialize_map(Domains)
    }
}

pub fn parse_setting_value(key: &str, data: &str) -> Result<Value, String> {
    if data.len() > SETTINGS_LIMIT { return Err(INVALID.into()); }
    match key {
        "hosts" | "dns.nameserver-policy" => serde_json::from_str::<DomainMap>(data).map(|v| v.0),
        _ => serde_json::from_str(data),
    }.map_err(|_| INVALID.into())
}

pub fn parse_settings(data: &[u8]) -> Result<Value, String> {
    if data.len() > SETTINGS_LIMIT { return Err(INVALID.into()); }
    struct SettingsVisitor;
    impl<'de> Visitor<'de> for SettingsVisitor {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a settings object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Value, A::Error> {
            let mut fields = serde_json::Map::new();
            while let Some(key) = input.next_key::<String>()? {
                let value = match key.as_str() {
                    "hosts" | "dns.nameserver-policy" => input.next_value::<DomainMap>()?.0,
                    _ => input.next_value::<Value>()?,
                };
                if fields.insert(key, value).is_some() {
                    return Err(de::Error::custom("duplicate setting"));
                }
            }
            Ok(Value::Object(fields))
        }
    }
    let mut input = serde_json::Deserializer::from_slice(data);
    let settings = input.deserialize_map(SettingsVisitor).map_err(|_| INVALID)?;
    input.end().map_err(|_| INVALID)?;
    patch(&settings)?;
    Ok(settings)
}

#[cfg(feature = "profile-store")]
#[derive(Debug)]
pub struct SettingsLock(fs::File);

#[cfg(feature = "profile-store")]
impl Drop for SettingsLock {
    fn drop(&mut self) {
        // A forked child may still hold the same open file description until exec.
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

#[cfg(all(test, unix, feature = "profile-store"))]
#[test]
fn settings_lock_release_does_not_wait_for_an_inherited_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let guard = lock_settings(&path, None).unwrap();
    let _duplicate = guard.0.try_clone().unwrap();
    assert!(lock_settings(&path, None).is_err());
    drop(guard);
    let _next = lock_settings(&path, None).unwrap();
}

/// CLI and native editors must serialize read/validate/replace on the same sidecar.
#[cfg(feature = "profile-store")]
pub fn lock_settings(path: &Path, source: Option<&Path>) -> Result<SettingsLock, String> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let lock_path = Path::new(&name);
    if Some(lock_path) == source || fs::symlink_metadata(lock_path).is_ok_and(|m| !m.is_file()) {
        return Err("invalid settings lock".into());
    }
    let lock = fs::OpenOptions::new().create(true).read(true).write(true).truncate(false)
        .open(lock_path).map_err(|_| "cannot open settings lock")?;
    fs2::FileExt::try_lock_exclusive(&lock).map_err(|_| "settings busy")?;
    Ok(SettingsLock(lock))
}

fn valid_text(value: &Value) -> bool {
    value.as_str().is_some_and(|s| !s.trim().is_empty() && s.len() <= 2048 && !s.chars().any(char::is_control))
}

// This is a closed list of settings, not an API for replacing a subscription's
// nodes, rules or authentication data. Dotted policy domains remain literal.
fn patch(settings: &Value) -> Result<Value, String> {
    let fields = settings.as_object().ok_or(INVALID)?;
    if settings.to_string().len() > SETTINGS_LIMIT { return Err(INVALID.into()); }
    let mut result = json!({});
    for (key, value) in fields {
        let valid = match key.as_str() {
            "mode" => matches!(value.as_str(), Some("rule" | "global" | "direct")),
            "mixed-port" => value.as_u64().is_some_and(|p| (1..=65535).contains(&p)),
            // A preference may restrict an imported profile, never grant network access.
            "allow-lan" => value.as_bool() == Some(false),
            "log-level" => matches!(value.as_str(), Some("silent" | "error" | "warning" | "info" | "debug")),
            "ipv6" | "dns.enable" | "dns.ipv6" | "dns.x-clashnext-exclude-simple-hostnames"
            | "sniffer.enable" | "tun.auto-route" | "tun.auto-detect-interface" | "tun.strict-route" => value.is_boolean(),
            "tun.mtu" => value.as_u64().is_some_and(|m| (1280..=9000).contains(&m)),
            "sniffer.protocols" => value.as_array().is_some_and(|items| {
                (1..=2).contains(&items.len())
                    && items.iter().all(|v| matches!(v.as_str(), Some("tls" | "http")))
            }),
            "sniffer.skip-domain" => value.as_array().is_some_and(|items| {
                items.len() <= 128 && items.iter().all(|v| {
                    v.as_str().is_some_and(|s| !s.trim().is_empty() && s.len() <= 255 && !s.chars().any(char::is_control))
                })
            }),
            "dns.listen" => value.as_str().and_then(|s| s.parse::<std::net::SocketAddr>().ok())
                .is_some_and(|addr| addr.ip().is_loopback() && addr.port() != 0),
            "dns.fake-ip-range" | "dns.fake-ip-range6" => valid_text(value),
            "dns.enhanced-mode" => matches!(value.as_str(), Some("fake-ip" | "redir-host")),
            "dns.nameserver" | "dns.direct-nameserver" | "dns.default-nameserver" => value.as_array()
                .is_some_and(|items| (1..=32).contains(&items.len()) && items.iter().all(valid_text)),
            "dns.fake-ip-filter" => value.as_array().is_some_and(|items| items.iter().all(valid_text)),
            "dns.nameserver-policy" | "hosts" => value.as_object().is_some_and(|m| m.iter().all(|(domain, target)| {
                !domain.is_empty() && domain.len() <= 255 && !domain.chars().any(char::is_control) && valid_text(target)
            })),
            _ => false,
        };
        if !valid { return Err(format!("{INVALID}: unsupported field or value")); }
        if let Some(name) = key.strip_prefix("dns.") {
            result["dns"][name] = value.clone();
        } else if let Some(name) = key.strip_prefix("sniffer.") {
            result["sniffer"][name] = value.clone();
        } else if let Some(name) = key.strip_prefix("tun.") {
            result["tun"][name] = value.clone();
        } else {
            result[key.as_str()] = value.clone();
        }
    }
    Ok(result)
}

fn check_dns(ir: &IrProfile, settings: &Value) -> Result<(), String> {
    if !settings.as_object().ok_or(INVALID)?.keys().any(|key| key.starts_with("dns.") || key == "hosts") {
        return Ok(());
    }
    if settings.get("hosts").is_some() {
        cn_dns::configured::validate_host_overrides(&ir.dns).map_err(|_| "invalid effective DNS hosts")?;
    }
    let mut dns = ir.dns.clone();
    // Disabling DNS must be possible even when inherited upstreams are invalid.
    if !dns.enable && settings.as_object().unwrap().keys().all(|k| k == "dns.enable" || k == "dns.ipv6" || !k.starts_with("dns.")) {
        return Ok(());
    }
    dns.enable = true;
    ConfiguredDns::for_tun(&dns).map_err(|_| "invalid effective DNS configuration")?;
    let tls = tls_connector_from_roots(webpki_root_store()).map_err(|_| INVALID)?;
    let bootstrap = dns.default_nameservers.iter().map(|s| parse_bootstrap_nameserver(s))
        .collect::<Result<Vec<_>, _>>().map_err(|_| INVALID)?;
    for key in ["dns.nameserver", "dns.direct-nameserver"] {
        if let Some(servers) = settings[key].as_array() {
            let local = if bootstrap.is_empty() {
                servers.iter().skip(1).filter_map(|s| parse_bootstrap_nameserver(s.as_str()?).ok()).collect()
            } else { bootstrap.clone() };
            for server in servers {
                UpstreamEndpoint::parse_with_bootstrap(server.as_str().ok_or(INVALID)?, &tls, &local)
                    .map_err(|_| "invalid DNS upstream")?;
            }
        }
    }
    Ok(())
}

pub fn compose(format: &str, source: &[u8], settings: &Value) -> Result<RuntimeConfig, String> {
    compose_with_state(format, source, settings, None, None)
}

pub fn compose_with_state(format: &str, source: &[u8], settings: &Value, base: Option<&Path>,
                          state: Option<&Path>) -> Result<RuntimeConfig, String> {
    if source.is_empty() || source.len() > MAX_PROFILE_BYTES { return Err(SOURCE.into()); }
    let text = std::str::from_utf8(source).map_err(|_| SOURCE)?;
    let edits = patch(settings)?;
    let parse = |s: &str| match state {
        Some(dir) => cn_ir::clash::import_clash_cached(s, dir),
        None => import_clash_yaml(s),
    };
    let (kind, original) = match format {
        "clash" => ("clash", parse(text).map_err(|_| SOURCE)?),
        "surge" => ("surge", cn_ir::surge::import_surge_cached(text, base, state).map_err(|_| SOURCE)?.0),
        "singbox" => ("singbox", cn_ir::singbox::import_singbox_json(text).map_err(|_| SOURCE)?),
        _ => return Err("unsupported format".into()),
    };
    let (format, bytes, ir) = if settings.as_object().ok_or(INVALID)?.is_empty() {
        (kind, source.to_vec(), original)
    } else {
        let converted;
        let yaml = if kind == "clash" { text } else {
            converted = export_clash_yaml(&original).map_err(|_| LOSSY)?;
            let check = import_clash_yaml(&converted).map_err(|_| SOURCE)?;
            if check != original { return Err(LOSSY.into()); }
            &converted
        };
        let rendered = render_clash(yaml, &edits).map_err(|_| INVALID)?;
        if rendered.len() > MAX_PROFILE_BYTES { return Err("runtime configuration too large".into()); }
        let ir = parse(&rendered).map_err(|_| INVALID)?;
        check_dns(&ir, settings)?;
        ("clash", rendered.into_bytes(), ir)
    };
    let effective = json!({"mode":ir.mode,"ipv6":ir.ipv6,"mixed-port":ir.mixed_port,
        "allow-lan":ir.allow_lan,"log-level":ir.log_level,"dns.enable":ir.dns.enable,"dns.ipv6":ir.dns.ipv6,
        "dns.enhanced-mode":if ir.dns.fake_ip_enabled {"fake-ip"} else {"redir-host"},
        "dns.x-clashnext-exclude-simple-hostnames":ir.dns.exclude_simple_hostnames,
        "sniffer.enable":ir.sniffer.enable,"sniffer.protocols":ir.sniffer.protocols,
        "sniffer.skip-domain":ir.sniffer.skip_domain,"tun.mtu":ir.tun.mtu,
        "tun.auto-route":ir.tun.auto_route,"tun.auto-detect-interface":ir.tun.auto_detect_interface,
        "tun.strict-route":ir.tun.strict_route});
    Ok(RuntimeConfig { format, bytes, effective, ir })
}
