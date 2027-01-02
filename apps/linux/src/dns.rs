use cn_client::runtime_config::{parse_setting_value, SETTINGS_LIMIT};
use cn_dataplane::runtime::ProxyRuntime;
use cn_dns::configured::SharedDns;
use cn_ir::model::{IrProfile, RoutingMode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt}},
    path::{Path, PathBuf},
    sync::Arc,
};

const INVALID: &str = "应用设置无效，请检查覆写和当前配置。";
pub(crate) const LAN_BLOCKED: &str = "订阅要求开放局域网访问，无法启动。请在运行覆写中选择“仅本机”。";
const CONFLICT: &str = "设置版本冲突，未保存。请重新读取设置。";
const LOSSY: &str = "此配置格式无法无损套用本机设置，未保存。请改用 Clash YAML 配置，或直接编辑源文件。";
const LIMIT: u64 = SETTINGS_LIMIT as u64;

pub(crate) const LOG_LEVELS: &[(&str, &str)] = &[
    ("静默", "silent"), ("错误", "error"), ("警告", "warning"), ("信息", "info"), ("调试", "debug"),
];

pub(crate) fn log_level_label(value: &str) -> &'static str {
    LOG_LEVELS.iter().find_map(|&(label, key)| (value == key).then_some(label)).unwrap_or("其他级别")
}

// Share the profile resolver with the window's runtime. Do not bind a DNS listener.
fn resolver(ir: &IrProfile) -> Result<Option<SharedDns>, &'static str> {
    ir.dns.enable.then(|| SharedDns::from_config(&ir.dns)).transpose().map_err(|_| INVALID)
}

pub fn local_runtime(ir: &IrProfile) -> Result<Arc<ProxyRuntime>, &'static str> {
    let runtime = ProxyRuntime::from_profile(ir).map_err(|_| if ir.allow_lan { LAN_BLOCKED } else { INVALID })?;
    runtime.attach_dns(resolver(ir)?);
    Ok(runtime)
}

pub fn reload(runtime: &ProxyRuntime, ir: &IrProfile, pins: BTreeMap<String, String>) -> Result<(), &'static str> {
    // Attached resolvers reload atomically with policy, preserving mappings and
    // the kernel's restart checks. Validate a first attachment before applying.
    let attach = if runtime.dns().is_none() { resolver(ir)? } else { None };
    runtime.reload_subscription(ir, None, pins).map_err(|_| if ir.allow_lan { LAN_BLOCKED }
        else { "内核拒绝配置，请检查手选和 DNS 设置或重启后应用。" })?;
    if attach.is_some() { runtime.attach_dns(attach); }
    Ok(())
}

pub fn describe(report: &Value) -> String {
    use std::fmt::Write;
    let status = report["status"].as_str();
    let mut summary = match status {
        Some("ok") if report["source"] == "fake_ip_pool" => {
            return match report["domain"].as_str() {
                Some(domain) => format!("Fake-IP 池 / 域名 {domain}"),
                None => "Fake-IP 池 / 未找到映射".into(),
            };
        }
        Some("ok") => {
            let mut result = String::from("真实地址");
            if let Some(addresses) = report["addresses"].as_array() {
                for address in addresses.iter().filter_map(Value::as_str) {
                    let _ = write!(result, "\n{address}");
                }
            }
            result
        }
        Some("blocked") => "DNS 策略已关闭 AAAA 查询。".into(),
        Some("no_records") => "没有此类型的记录。".into(),
        Some("dns_unavailable") => return "当前运行配置未启用 DNS。".into(),
        Some("timeout") => return "DNS 查询超时。".into(),
        Some("invalid_query") => return "查询无效，请检查域名或 Fake-IP 地址。".into(),
        Some("resolution_failed") => return "解析失败，请检查当前 DNS 策略和上游连接。".into(),
        _ => return "无法读取 DNS 查询结果。".into(),
    };
    if let Some(fake) = report["fake_ip"].as_str() {
        let _ = write!(summary, "\n已有 Fake-IP / {fake}");
    }
    let source = match report["source"].as_str() {
        Some("local") => "本地记录",
        Some("cache") => "DNS 缓存",
        Some("nameserver_policy") => "域名策略",
        Some("upstream") => "默认上游",
        Some("direct") => "直连 DNS",
        Some("magic_dns") => "MagicDNS",
        Some("aaaa_disabled") => "已关闭 AAAA 解析",
        _ => "未知来源",
    };
    let _ = write!(summary, "\n{} / {source}", report["type"].as_str().unwrap_or("DNS"));
    if let Some(ms) = report["elapsed_ms"].as_u64() { let _ = write!(summary, " / {ms} ms"); }
    if let Some(ttl) = report["ttl"].as_u64() { let _ = write!(summary, " / TTL {ttl} s"); }
    summary
}

pub(crate) fn path() -> Result<PathBuf, &'static str> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))
        .filter(|p| p.is_absolute())
        .map(|p| p.join("clashnext/dns-overrides.json"))
        .ok_or("无法定位应用设置目录。")
}

#[derive(Clone, Default, PartialEq)]
pub struct Settings {
    // Distinguish an absent file from an existing empty object, including after undo.
    revision: Option<[u8; 32]>,
    values: serde_json::Map<String, Value>,
    pub mode: Option<RoutingMode>,
}

impl Settings {
    fn json(&self) -> Value {
        let mut values = Value::Object(self.values.clone());
        if let Some(mode) = self.mode { values["mode"] = json!(mode); }
        values
    }

    pub(crate) fn preference_values(&self, keys: &[String]) -> Value {
        let mut values = json!({});
        for key in keys {
            if key == "mode" {
                if let Some(mode) = self.mode { values[key] = json!(mode); }
            } else if let Some(value) = self.local(key) { values[key] = value.clone(); }
        }
        values
    }

    // Missing entries are allowed only when restoring an earlier inherited value.
    pub(crate) fn with_preferences(&self, keys: &[String], selected: &Value) -> Result<Self, &'static str> {
        let mut next = self.clone();
        for key in keys {
            let value = selected.get(key).cloned();
            if key == "mode" {
                next.mode = value.map(serde_json::from_value).transpose().map_err(|_| INVALID)?;
            } else if let Some(value) = value { next.values.insert(key.clone(), value); }
            else { next.values.remove(key); }
        }
        Ok(next)
    }

    pub(crate) fn revision(&self) -> Option<[u8; 32]> { self.revision }

    pub fn local(&self, key: &str) -> Option<&Value> {
        self.values.get(key)
    }

    pub fn editor_text(&self, key: &str) -> String {
        match self.local(key) {
            Some(Value::String(text)) => text.clone(),
            Some(value) => value.to_string(),
            None => String::new(),
        }
    }

    // Only the selected key crosses the text boundary. An empty collection is
    // an explicit override; only the separate inherit action removes a key.
    pub fn edited(&self, key: &str, input: Option<&str>) -> Result<Self, &'static str> {
        let value = input.map(|text| {
            if text.len() > SETTINGS_LIMIT || text.trim().is_empty() {
                return Err("内容不能为空或超过 64 KiB。要移除覆写，请选择跟随订阅。");
            }
            match key {
                "log-level" | "dns.listen" | "dns.fake-ip-range" | "dns.fake-ip-range6" | "dns.enhanced-mode" => {
                    Ok(Value::String(text.trim().to_owned()))
                }
                "dns.nameserver" | "dns.direct-nameserver" | "dns.default-nameserver" | "dns.fake-ip-filter"
                    if !text.trim_start().starts_with('[') || text.split(',').next()
                        .is_some_and(|item| item.trim().parse::<std::net::SocketAddr>().is_ok()) => {
                    let mut items = Vec::new();
                    for item in text.split(',').map(str::trim) {
                        if item.is_empty() { return Err("列表中不能有空项。"); }
                        items.push(Value::String(item.to_owned()));
                    }
                    Ok(Value::Array(items))
                }
                _ => parse_setting_value(key, text).map_err(|_| "请检查 JSON 格式、域名重复或值类型。"),
            }
        }).transpose()?;
        let mut candidate = self.clone();
        match value {
            Some(value) => { candidate.values.insert(key.to_owned(), value); }
            None => { candidate.values.remove(key); }
        }
        Ok(candidate)
    }

    pub fn load() -> Result<Self, &'static str> {
        Self::read(&path()?)
    }

    pub(crate) fn read(path: &Path) -> Result<Self, &'static str> {
        let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err("无法读取本机覆写。"),
        };
        if !file.metadata().map_err(|_| INVALID)?.is_file() { return Err(INVALID); }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes).map_err(|_| INVALID)?;
        if bytes.len() as u64 > LIMIT { return Err(INVALID); }
        let Value::Object(mut values) = cn_client::runtime_config::parse_settings(&bytes).map_err(|_| INVALID)?
            else { return Err(INVALID); };
        let mode = values.remove("mode").map(serde_json::from_value).transpose().map_err(|_| INVALID)?;
        Ok(Self { revision: Some(Sha256::digest(&bytes).into()), values, mode })
    }

    // Build a detached runtime first. No file or active runtime changes on rejection.
    pub fn save(&self, expected: &Self, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        self.save_checked(&path()?, expected, format, source)
    }

    pub(crate) fn restore_pins(runtime: &ProxyRuntime, pins: &BTreeMap<String, String>) -> Result<(), &'static str> {
        for (group, member) in pins {
            runtime.select_group(group, member).map_err(|_| "手选节点已失效，未切换配置。请先重新选择节点。")?;
        }
        Ok(())
    }

    pub fn reload_dns(&self, format: &str, source: &[u8], pins: &BTreeMap<String, String>) -> Result<Replacement, &'static str> {
        let next = self.read_dns(&path()?, format, source)?;
        Self::restore_pins(&next.runtime, pins)?;
        Ok(next)
    }

    fn read_dns(&self, path: &Path, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        let saved = Self::read(path)?;
        if self.mode != saved.mode {
            return Err("路由模式也已变化，请重启应用后重试。");
        }
        let (config, ir) = saved.compose(format, source)?;
        let runtime = local_runtime(&ir)?;
        Ok(Replacement { runtime, config, settings: saved })
    }

    // A live mode refresh must not adopt unrelated DNS/listener changes without applying them.
    pub fn reload_mode(&self, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        self.reload_from(&path()?, format, source)
    }

    fn reload_from(&self, path: &Path, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        let saved = Self::read(path)?;
        let mut expected = self.clone();
        expected.revision = saved.revision;
        expected.mode = saved.mode;
        if expected != saved { return Err("其他设置也已变化，请重启应用后重试。"); }
        let (config, ir) = saved.compose(format, source)?;
        let runtime = local_runtime(&ir)?;
        Ok(Replacement { runtime, config, settings: saved })
    }

    #[cfg(test)]
    fn save_to(&self, path: &Path, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        self.save_checked(path, &Self::read(path)?, format, source)
    }

    fn save_checked(&self, path: &Path, expected: &Self, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        self.save_preserving(path, expected, format, source, &BTreeMap::new())
    }

    pub fn save_dns(&self, expected: &Self, format: &str, source: &[u8],
                    pins: &BTreeMap<String, String>) -> Result<Replacement, &'static str> {
        self.save_preserving(&path()?, expected, format, source, pins)
    }

    fn save_preserving(&self, path: &Path, expected: &Self, format: &str, source: &[u8],
                       pins: &BTreeMap<String, String>) -> Result<Replacement, &'static str> {
        let staged = self.stage(path, format, source, pins)?;
        staged.publish(path, expected, || Ok(()))
    }

    pub(crate) fn stage(&self, path: &Path, format: &str, source: &[u8], pins: &BTreeMap<String, String>)
        -> Result<Staged, &'static str> {
        let dir = path.parent().ok_or(INVALID)?;
        DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|_| INVALID)?;
        let (config, runtime) = self.preview(format, source, pins)?;
        let bytes = serde_json::to_vec(&self.json()).map_err(|_| INVALID)?;
        if bytes.len() as u64 > LIMIT { return Err(INVALID); }
        let directory = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(dir).map_err(|_| INVALID)?;
        let m = directory.metadata().map_err(|_| INVALID)?;
        let location = SettingsLocation { missing: 0, device: m.dev(), inode: m.ino() };
        let bound = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let mut temp = tempfile::NamedTempFile::new_in(bound).map_err(|_| "无法暂存应用设置。")?;
        temp.write_all(&bytes).and_then(|_| temp.as_file().sync_all()).map_err(|_| "无法写入应用设置。")?;
        Ok(Staged { temp, _directory: directory, location, config, runtime, digest: Sha256::digest(&bytes).into() })
    }

    pub fn preview(&self, format: &str, source: &[u8], pins: &BTreeMap<String, String>)
        -> Result<(Config, Arc<ProxyRuntime>), &'static str> {
        let (config, ir) = self.compose(format, source)?;
        let runtime = local_runtime(&ir)?;
        if self.mode.is_some_and(|mode| runtime.routing_mode() != mode) { return Err(INVALID); }
        Self::restore_pins(&runtime, pins)?;
        Ok((config, runtime))
    }

    pub fn compose(&self, format: &str, source: &[u8]) -> Result<(Config, IrProfile), &'static str> {
        let result = cn_client::runtime_config::compose(format, source, &self.json())
            .map_err(|error| if error == cn_client::runtime_config::LOSSY { LOSSY } else { INVALID })?;
        let ir = result.ir;
        let dns = &ir.dns;
        let flag = |value| if value { "开启" } else { "关闭" };
        let summary = format!("合成配置 / DNS {} / AAAA {} / 节点 IPv6 {} / 单标签排除 {} / {}",
            flag(dns.enable), flag(dns.ipv6), flag(ir.ipv6), flag(dns.exclude_simple_hostnames),
            if dns.fake_ip_enabled { "Fake-IP" } else { "Redir-Host" });
        // Preview and reopened rows share display values, not the editable source strings.
        let mut protocols = ir.sniffer.protocols.join(" + ");
        protocols.make_ascii_uppercase();
        let count = |n: usize| format!("{n} 条");
        let readback = Arc::new(std::collections::HashMap::from([
            ("mixed-port", ir.mixed_port.to_string()),
            ("allow-lan", if ir.allow_lan { LAN_BLOCKED } else { "仅本机" }.into()),
            ("log-level", log_level_label(&ir.log_level).into()),
            ("sniffer.enable", flag(ir.sniffer.enable).into()),
            ("sniffer.protocols", protocols),
            ("sniffer.skip-domain", count(ir.sniffer.skip_domain.len())),
            ("tun.mtu", ir.tun.mtu.to_string()),
            ("tun.auto-route", flag(ir.tun.auto_route).into()),
            ("tun.auto-detect-interface", flag(ir.tun.auto_detect_interface).into()),
            ("tun.strict-route", flag(ir.tun.strict_route).into()),
            ("hosts", count(dns.hosts.len())),
            ("dns.nameserver", count(dns.proxy_nameservers.len())),
            ("dns.direct-nameserver", count(dns.direct_nameservers.len())),
            ("dns.default-nameserver", count(dns.default_nameservers.len())),
            ("dns.nameserver-policy", count(dns.nameserver_policy.len())),
            ("dns.fake-ip-filter", count(dns.fake_ip_filter.len())),
            ("dns.fake-ip-range", dns.fake_ip_range_v4.clone()),
            ("dns.fake-ip-range6", dns.fake_ip_range_v6.clone()),
            ("dns.listen", dns.listen.clone()),
        ]));
        // The Linux adapter has its own default, distinct from the IR default.
        let mtu = self.local("tun.mtu").map(|_| ir.tun.mtu);
        let tun_blocker = ir.tun.missing_route_requirement().map(crate::tun_client::route_note);
        Ok((Config { format: result.format, port: ir.mixed_port, mtu, tun_blocker, bytes: Arc::new(result.bytes),
            dns_enabled: dns.enable, fake_ip: dns.fake_ip_enabled, sniff_enabled: ir.sniffer.enable, summary, readback }, ir))
    }
}

#[derive(Clone)]
pub struct Config {
    pub port: u16,
    pub mtu: Option<u16>,
    pub tun_blocker: Option<&'static str>,
    pub format: &'static str,
    pub bytes: Arc<Vec<u8>>,
    pub dns_enabled: bool,
    pub fake_ip: bool,
    pub sniff_enabled: bool,
    pub summary: String,
    pub readback: Arc<std::collections::HashMap<&'static str, String>>,
}

// A new installation can lack the settings folder. Remember its nearest existing
// ancestor without creating anything during preview. Only staging may create it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SettingsLocation {
    missing: usize,
    device: u64,
    inode: u64,
}

impl SettingsLocation {
    pub(crate) fn capture(path: &Path) -> Result<Self, &'static str> {
        for (missing, parent) in path.ancestors().skip(1).enumerate() {
            match parent.metadata() {
                Ok(m) if m.is_dir() => return Ok(Self { missing, device: m.dev(), inode: m.ino() }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                _ => return Err(CONFLICT),
            }
        }
        Err(CONFLICT)
    }

    pub(crate) fn check(self, path: &Path) -> Result<(), &'static str> {
        let parent = path.ancestors().nth(self.missing + 1).ok_or(CONFLICT)?;
        let m = parent.metadata().map_err(|_| CONFLICT)?;
        if !m.is_dir() || m.dev() != self.device || m.ino() != self.inode { return Err(CONFLICT); }
        Ok(())
    }
}

// A worker may prepare the candidate, but a cancelled review must never publish it.
pub(crate) struct Staged {
    temp: tempfile::NamedTempFile,
    // Drop after temp: even cancellation must unlink in the original directory.
    _directory: File,
    pub(crate) location: SettingsLocation,
    config: Config,
    runtime: Arc<ProxyRuntime>,
    digest: [u8; 32],
}

impl Staged {
    pub(crate) fn publish(self, path: &Path, expected: &Settings, check: impl FnOnce() -> Result<(), &'static str>)
        -> Result<Replacement, &'static str> {
        let location = self.location;
        location.check(path)?;
        let bound = self.temp.path().with_file_name(path.file_name().ok_or(INVALID)?);
        let _lock = cn_client::runtime_config::lock_settings(&bound, None).map_err(|_| "设置文件正忙。")?;
        if &Settings::read(&bound)? != expected || Settings::read(self.temp.path())?.revision != Some(self.digest) {
            return Err(CONFLICT);
        }
        check()?;
        location.check(path)?;
        if expected.revision.is_some() {
            self.temp.persist(&bound).map_err(|_| "无法写入应用设置。")?;
        } else {
            self.temp.persist_noclobber(&bound).map_err(|_| CONFLICT)?;
        }
        let unconfirmed = "写入后无法确认设置，未切换运行配置。请重新读取设置。";
        let settings = Settings::read(&bound).map_err(|_| unconfirmed)?;
        location.check(path).map_err(|_| unconfirmed)?;
        if settings.revision != Some(self.digest) { return Err(unconfirmed); }
        Ok(Replacement { runtime: self.runtime, config: self.config, settings })
    }
}

#[derive(Clone)]
pub struct Replacement {
    pub runtime: Arc<ProxyRuntime>,
    pub config: Config,
    pub settings: Settings,
}

// Iced messages must be Debug, but never include runtime profile bytes or endpoints.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Config") }
}
impl std::fmt::Debug for Replacement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Replacement") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn local_queries_follow_reload_and_keep_existing_mappings_read_only() {
        let mut ir = profile::parse("clash", profile::DEFAULT).unwrap();
        ir.dns.enable = false;
        let runtime = local_runtime(&ir).unwrap();
        assert_eq!(runtime.dns_report("v4.test", "A").await["status"], "dns_unavailable");
        ir.dns.enable = true;
        ir.dns.ipv6 = true;
        ir.dns.hosts.insert("v4.test".into(), "192.0.2.4".into());
        ir.dns.hosts.insert("v6.test".into(), "2001:db8::6".into());
        reload(&runtime, &ir, BTreeMap::new()).unwrap();
        let dns = runtime.dns().unwrap();
        let fake = dns.allocate_fake_ip("v6.test", cn_dns::IpFamily::V6).unwrap().to_string();
        runtime.select_group("Local policy", "DIRECT").unwrap();
        let invalid = BTreeMap::from([("Local policy".to_owned(), "removed".to_owned())]);
        assert!(reload(&runtime, &ir, invalid).is_err());
        assert_eq!(runtime.manual_selections()["Local policy"], "DIRECT");
        assert_eq!(runtime.dns_report(&fake, "reverse").await["domain"], "v6.test");
        let a = describe(&runtime.dns_report("v4.test", "A").await);
        assert!(a.contains("192.0.2.4") && a.contains("本地记录") && !a.contains("TTL"));
        let aaaa = describe(&runtime.dns_report("v6.test", "AAAA").await);
        assert!(aaaa.contains("2001:db8::6") && aaaa.contains(&fake));
        assert!(describe(&runtime.dns_report("v6.test", "A").await).contains("没有此类型"));
        ir.dns.ipv6 = false;
        reload(&runtime, &ir, BTreeMap::new()).unwrap();
        let blocked = describe(&runtime.dns_report("v6.test", "AAAA").await);
        assert!(blocked.contains("关闭 AAAA") && blocked.contains(&fake));
        assert!(describe(&runtime.dns_report(&fake, "reverse").await).contains("v6.test"));
        assert!(describe(&runtime.dns_report("198.18.0.1", "reverse").await).contains("未找到"));
        assert_eq!(runtime.dns().unwrap().fake_ip_count(), 1);
        ir.dns.enable = false;
        assert!(reload(&runtime, &ir, BTreeMap::new()).is_err());
        assert_eq!(runtime.dns_report(&fake, "reverse").await["domain"], "v6.test");
    }

    #[test]
    fn report_shows_all_answers_zero_ttl_and_distinct_failures() {
        let text = describe(&json!({"status":"ok", "type":"A", "source":"nameserver_policy",
            "addresses":["192.0.2.4", "192.0.2.5"], "ttl":0, "elapsed_ms":17, "fake_ip":null}));
        assert!(text.contains("192.0.2.4\n192.0.2.5") && text.contains("域名策略"));
        assert!(text.contains("17 ms") && text.contains("TTL 0 s") && !text.contains("Fake-IP"));
        let cached = describe(&json!({"status":"ok", "type":"AAAA", "source":"cache",
            "addresses":["2001:db8::4"], "ttl":0, "elapsed_ms":0, "fake_ip":"fd00::1"}));
        assert!(cached.contains("AAAA / DNS 缓存 / 0 ms / TTL 0 s"));
        assert!(cached.contains("2001:db8::4") && cached.contains("已有 Fake-IP / fd00::1"));
        for (status, message) in [("timeout", "超时"), ("resolution_failed", "解析失败"),
                                  ("invalid_query", "无效"), ("dns_unavailable", "未启用")] {
            assert!(describe(&json!({"status":status})).contains(message));
        }
    }

    #[test]
    fn updating_a_subscription_keeps_overrides_and_reviewed_bytes_separate() {
        let settings = Settings::default().edited("dns.enable", Some("true")).unwrap()
            .edited("dns.ipv6", Some("false")).unwrap();
        let incoming = b"mode: rule\ndns:\n  enable: false\n  ipv6: true\n  nameserver: [1.1.1.1]\nrules:\n  - MATCH,DIRECT\n";
        let dir = tempfile::tempdir().unwrap();
        let store = cn_client::profile_store::ProfileStore::open(dir.path()).unwrap();
        let rev = store.save(None, profile::DEFAULT).unwrap();
        let (doc, _) = profile::Managed::open(dir.path(), rev).unwrap();
        let (config, _) = settings.compose("clash", incoming).unwrap();
        assert!(config.summary.contains("DNS 开启 / AAAA 关闭"));
        let raw = profile::parse("clash", incoming).unwrap();
        let (_, applied) = doc.commit(incoming, |verified| verified == &raw).unwrap();
        applied.unwrap();
        assert_eq!(store.saved().unwrap().unwrap().bytes(), incoming);
        assert_eq!(store.last_applied().unwrap().unwrap().bytes(), incoming);
    }

    #[tokio::test]
    async fn mode_survives_restart_and_stale_undo_cannot_replace_external_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let source = b"mode: rule\nrules: ['MATCH,REJECT']\n";
        let old = Settings::default();
        let next = Settings { mode: Some(RoutingMode::Global), ..old.clone() };
        let saved = next.save_checked(&path, &old, "clash", source).unwrap();
        assert_eq!(saved.runtime.routing_mode(), RoutingMode::Global);
        let restarted = Settings::read(&path).unwrap();
        assert_eq!(restarted.compose("clash", source).unwrap().1.mode, RoutingMode::Global);
        let restored = old.save_checked(&path, &restarted, "clash", source).unwrap();
        assert_eq!(restored.runtime.routing_mode(), RoutingMode::Rule);
        assert_eq!(restored.config.bytes.as_slice(), source);
        std::fs::write(&path, br#"{"ipv6":false}"#).unwrap();
        assert!(next.save_checked(&path, &old, "clash", source).is_err());
        assert_eq!(Settings::read(&path).unwrap().json(), json!({"ipv6":false}));
    }

    #[tokio::test]
    async fn dns_replacement_preserves_manual_reject_or_leaves_preferences_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let source = "proxy-groups: [{name: Main, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,Main']\n";
        let active = ProxyRuntime::from_profile(&profile::parse("clash", source.as_bytes()).unwrap()).unwrap();
        assert!(active.manual_selections().is_empty());
        active.select_group("Main", "REJECT").unwrap();
        let pins = active.manual_selections();
        let old = Settings::default();
        let draft = old.edited("dns.ipv6", Some("false")).unwrap();
        let removed = source.replace("DIRECT, REJECT", "DIRECT");
        assert!(draft.save_preserving(&path, &old, "clash", removed.as_bytes(), &pins).is_err());
        assert!(!path.exists());
        assert_eq!(active.manual_selections()["Main"], "REJECT");
        let next = draft.save_preserving(&path, &old, "clash", source.as_bytes(), &pins).unwrap();
        assert_eq!(next.runtime.manual_selections(), pins);
        assert_eq!(next.runtime.snapshot_v2_typed(false).groups["Main"].now, "REJECT");
        let refreshed = old.read_dns(&path, "clash", source.as_bytes()).unwrap();
        Settings::restore_pins(&refreshed.runtime, &pins).unwrap();
        assert_eq!(refreshed.runtime.snapshot_v2_typed(false).groups["Main"].now, "REJECT");
    }

    #[tokio::test]
    async fn mode_refresh_rebases_only_mode_and_undo_checks_exact_file_revision() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let source = b"mode: direct\nrules: ['MATCH,REJECT']\n";
        let external = br#"{ "mode":"global", "dns.ipv6":false, "dns.fake-ip-filter":["local.test"] }"#;
        std::fs::write(&path, external).unwrap();
        let previous = Settings::read(&path).unwrap();
        let mut inherit = previous.clone();
        inherit.mode = None;
        let applied = inherit.save_checked(&path, &previous, "clash", source).unwrap();
        assert_eq!(applied.runtime.routing_mode(), RoutingMode::Direct);
        assert_eq!(applied.settings.json(), json!({
            "dns.ipv6":false, "dns.fake-ip-filter":["local.test"]
        }));
        let replacement = br#"{ "dns.ipv6":false, "dns.fake-ip-filter":["local.test"] }"#;
        std::fs::write(&path, replacement).unwrap();
        assert_eq!(previous.save_checked(&path, &applied.settings, "clash", source).unwrap_err(), CONFLICT);
        assert_eq!(std::fs::read(&path).unwrap(), replacement);
        std::fs::write(&path, external).unwrap();
        let refreshed = applied.settings.reload_from(&path, "clash", source).unwrap();
        assert_eq!(refreshed.runtime.routing_mode(), RoutingMode::Global);
        assert_eq!(std::fs::read(&path).unwrap(), external);
        std::fs::write(&path, br#"{"ipv6":false}"#).unwrap();
        assert!(refreshed.settings.reload_from(&path, "clash", source).is_err());
        let corrupt = br#"{"mode":"global","mode":"rule"}"#;
        std::fs::write(&path, corrupt).unwrap();
        assert!(previous.save_checked(&path, &refreshed.settings, "clash", source).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), corrupt);
    }

    #[tokio::test]
    async fn lossy_source_refuses_overrides_with_its_own_notice_and_keeps_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.json");
        std::fs::write(&path, b"{}").unwrap();
        // HTTP transport headers with several values do not survive the Clash round trip.
        let lossy = br#"{"outbounds":[{"type":"vless","tag":"edge","server":"127.0.0.1","server_port":443,
            "uuid":"a2597bca-ffff-4aab-ae86-2a0b93d50caf","tls":{"enabled":true},
            "transport":{"type":"http","method":"POST","headers":{"x-one":"one","x-many":["one","two"]}}}],
            "route":{"final":"edge"}}"#;
        let old = Settings::read(&path).unwrap();
        assert!(old.compose("singbox", lossy).is_ok());
        let next = old.edited("dns.ipv6", Some("true")).unwrap();
        assert_eq!(next.save_checked(&path, &old, "singbox", lossy).err(), Some(LOSSY));
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        assert_eq!(next.save_checked(&path, &old, "singbox", b"{").err(), Some(INVALID));
    }

    #[tokio::test]
    async fn single_key_edits_preserve_other_settings_and_reject_stale_writers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.json");
        std::fs::write(&path, br#"{"mode":"rule","ipv6":false,"dns.fake-ip-filter":["local.test"]}"#).unwrap();
        let old = Settings::read(&path).unwrap();
        let next = old.edited("dns.ipv6", Some("true")).unwrap();
        next.save_checked(&path, &old, "clash", profile::DEFAULT).unwrap();
        assert!(old.save_checked(&path, &old, "clash", profile::DEFAULT).is_err());
        assert_eq!(Settings::read(&path).unwrap().json(), json!({
            "mode":"rule", "ipv6":false, "dns.ipv6":true, "dns.fake-ip-filter":["local.test"]
        }));
    }

    #[tokio::test]
    async fn advanced_edits_round_trip_one_key_at_a_time_and_restore_inherited_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let source = b"hosts: {one.test: 192.0.2.1}\ndns:\n  enable: true\n  nameserver: [192.0.2.53]\nrules: ['MATCH,REJECT']\n";
        let original = json!({"mode":"direct", "mixed-port":7891, "log-level":"info", "ipv6":false,
            "dns.ipv6":false, "dns.nameserver":["https://192.0.2.53/dns-query/private,part"]});
        std::fs::write(&path, original.to_string()).unwrap();
        let mut settings = Settings::read(&path).unwrap();
        let edits = [
            ("hosts", r#"{"one.test":"192.0.2.4"}"#),
            ("dns.direct-nameserver", r#"["192.0.2.2","192.0.2.3"]"#),
            ("dns.default-nameserver", r#"["192.0.2.53"]"#),
            ("dns.nameserver-policy", r#"{"*.policy.test":"192.0.2.54"}"#),
            ("dns.fake-ip-range", "198.18.0.0/16"),
            ("dns.fake-ip-range6", "fd00::/64"),
            ("dns.fake-ip-filter", "[]"),
            ("dns.listen", "[::1]:1153"),
            ("dns.x-clashnext-exclude-simple-hostnames", "false"),
            ("dns.enhanced-mode", "redir-host"),
        ];
        for (key, text) in edits {
            let next = settings.edited(key, Some(text)).unwrap();
            let saved = next.save_checked(&path, &settings, "clash", source).unwrap();
            assert_eq!(saved.settings.editor_text(key), text);
            assert_eq!(saved.settings.json(), next.json());
            assert_eq!(saved.config.readback["dns.nameserver"], "1 条");
            assert!(!format!("{:?} {} {:?}", saved, saved.config.summary, saved.config.readback).contains("private"));
            settings = saved.settings;
        }
        let restarted = Settings::read(&path).unwrap();
        let (config, ir) = restarted.compose("clash", source).unwrap();
        assert_eq!(config.readback["dns.listen"], "[::1]:1153");
        assert_eq!(config.readback["dns.fake-ip-filter"], "0 条");
        assert_eq!(ir.dns.direct_nameservers, ["192.0.2.2", "192.0.2.3"]);
        assert_eq!(ir.dns.default_nameservers, ["192.0.2.53"]);
        assert_eq!(ir.dns.nameserver_policy["*.policy.test"], "192.0.2.54");
        assert_eq!(ir.dns.fake_ip_range_v4, "198.18.0.0/16");
        assert_eq!(ir.dns.fake_ip_range_v6, "fd00::/64");
        assert!(!ir.dns.fake_ip_enabled && !ir.dns.exclude_simple_hostnames);
        let runtime = local_runtime(&ir).unwrap();
        assert_eq!(runtime.dns_report("one.test", "A").await["addresses"], json!(["192.0.2.4"]));
        for (key, _) in edits.into_iter().rev() {
            let next = settings.edited(key, None).unwrap();
            let saved = next.save_checked(&path, &settings, "clash", source).unwrap();
            assert!(saved.settings.local(key).is_none());
            if key == "hosts" {
                assert_eq!(saved.runtime.dns_report("one.test", "A").await["addresses"], json!(["192.0.2.1"]));
            }
            settings = saved.settings;
        }
        assert_eq!(settings.json(), original);
    }

    #[tokio::test]
    async fn invalid_advanced_values_and_stale_edits_leave_the_saved_file_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let initial = br#"{"dns.enable":false,"dns.ipv6":false}"#;
        std::fs::write(&path, initial).unwrap();
        let old = Settings::read(&path).unwrap();
        for (key, input) in [
            ("hosts", r#"{"a.test":"192.0.2.2","a.test":"192.0.2.3"}"#),
            ("hosts", r#"{"a.test":"192.0.2.2","A.test":"192.0.2.3"}"#),
            ("dns.nameserver-policy", r#"{"a.test":"192.0.2.2","a.test":"192.0.2.3"}"#),
            ("dns.nameserver-policy", r#"{"a.test":false}"#),
            ("dns.listen", "0.0.0.0:53"), ("dns.listen", "[::1]:0"),
            ("dns.fake-ip-range", "invalid"), ("dns.fake-ip-range6", "192.0.2.0/24"),
            ("dns.fake-ip-filter", r#"["bad input"]"#),
            ("dns.direct-nameserver", "http://secret.invalid/credential"),
            ("dns.default-nameserver", "resolver.invalid"),
            ("dns.nameserver", ""), ("dns.x-clashnext-exclude-simple-hostnames", "null"),
        ] {
            let error = old.edited(key, Some(input))
                .and_then(|next| next.save_checked(&path, &old, "clash", profile::DEFAULT)).unwrap_err();
            assert!(!error.contains("credential"));
            assert_eq!(std::fs::read(&path).unwrap(), initial);
        }
        let external = br#"{"dns.ipv6":false,"dns.fake-ip-filter":["*.private.test"]}"#;
        std::fs::write(&path, external).unwrap();
        let candidate = old.edited("dns.ipv6", None).unwrap();
        assert_eq!(candidate.save_checked(&path, &old, "clash", profile::DEFAULT).unwrap_err(), CONFLICT);
        let refreshed = old.read_dns(&path, "clash", profile::DEFAULT).unwrap();
        assert_eq!(refreshed.settings.editor_text("dns.fake-ip-filter"), r#"["*.private.test"]"#);
        assert_eq!(std::fs::read(&path).unwrap(), external);
        std::fs::write(&path, br#"{"mixed-port":8181,"log-level":"error"}"#).unwrap();
        let refreshed = old.read_dns(&path, "clash", profile::DEFAULT).unwrap();
        assert_eq!(refreshed.config.port, 8181);
        assert_eq!(refreshed.config.readback["log-level"], "错误");
        assert_eq!(refreshed.settings.editor_text("log-level"), "error");
        std::fs::write(&path, br#"{"mode":"direct","mixed-port":8181}"#).unwrap();
        assert!(old.read_dns(&path, "clash", profile::DEFAULT).is_err());
        let duplicate = br#"{"hosts":{"test":"192.0.2.4","test":"192.0.2.5"}}"#;
        std::fs::write(&path, duplicate).unwrap();
        assert!(old.read_dns(&path, "clash", profile::DEFAULT).is_err());
        assert!(candidate.save_checked(&path, &old, "clash", profile::DEFAULT).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), duplicate);
    }

    #[tokio::test]
    async fn runtime_overrides_preview_save_restart_and_inherit_without_replacing_dns_or_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let old = json!({"mode":"direct", "ipv6":false, "dns.ipv6":false});
        std::fs::write(&path, old.to_string()).unwrap();
        let source = b"mixed-port: 8123\nlog-level: warning\ntun: {mtu: 1600}\nsniffer: {enable: false, protocols: [tls, http], skip-domain: [private.test]}\nrules: ['MATCH,REJECT']\n";
        let mut saved = Settings::read(&path).unwrap();
        let edits = [("mixed-port", "65535"), ("log-level", "silent"), ("sniffer.enable", "true"),
            ("sniffer.protocols", r#"["http"]"#), ("sniffer.skip-domain", "[]"), ("tun.mtu", "9000"),
            ("tun.auto-route", "false"), ("tun.auto-detect-interface", "false"), ("tun.strict-route", "false")];
        for (key, input) in edits {
            let next = saved.edited(key, Some(input)).unwrap();
            let (preview, _) = next.preview("clash", source, &BTreeMap::new()).unwrap();
            assert!(Settings::read(&path).unwrap() == saved);
            let result = next.save_checked(&path, &saved, "clash", source).unwrap();
            assert_eq!(result.config.readback[key], preview.readback[key]);
            saved = Settings::read(&path).unwrap();
            assert_eq!(saved.editor_text(key), input);
        }
        let (config, runtime) = saved.preview("clash", source, &BTreeMap::new()).unwrap();
        assert_eq!((config.port, config.mtu), (65535, Some(9000)));
        assert_eq!(config.readback["log-level"], "静默");
        assert_eq!(config.readback["sniffer.protocols"], "HTTP");
        let sniffer = runtime.sniffer_config();
        assert!(sniffer.enable && sniffer.skip_domain.is_empty());
        assert_eq!(sniffer.protocols, ["http"]);
        let ir = profile::parse(config.format, &config.bytes).unwrap();
        assert!(!ir.tun.auto_route && !ir.tun.auto_detect_interface && !ir.tun.strict_route);
        assert_eq!(ir.log_level, "silent");
        let lower = saved.edited("mixed-port", Some("1")).unwrap().edited("tun.mtu", Some("1280")).unwrap();
        let first = lower.save_checked(&path, &saved, "clash", source).unwrap();
        assert_eq!((first.config.port, first.config.mtu), (1, Some(1280)));
        assert_eq!(saved.save_checked(&path, &saved, "clash", source).unwrap_err(), CONFLICT);
        saved = first.settings;
        for (key, _) in edits {
            saved = saved.edited(key, None).unwrap().save_checked(&path, &saved, "clash", source).unwrap().settings;
        }
        assert_eq!(Settings::read(&path).unwrap().json(), old);
        let (config, runtime) = saved.preview("clash", source, &BTreeMap::new()).unwrap();
        assert_eq!((config.port, config.mtu), (8123, None));
        assert_eq!(config.readback["tun.mtu"], "1600");
        assert_eq!(config.readback["log-level"], "警告");
        assert_eq!(config.readback["sniffer.protocols"], "TLS + HTTP");
        assert_eq!(runtime.sniffer_config().skip_domain, ["private.test"]);
        assert!(!format!("{:?}", config.readback).contains("private.test"));
    }

    #[tokio::test]
    async fn tun_requirements_follow_effective_overrides_without_blocking_mixed() {
        let defaults = Settings::default();
        let preview = |settings: &Settings, source: &[u8]| {
            let (config, runtime) = settings.preview("clash", source, &BTreeMap::new()).unwrap();
            assert!(!runtime.snapshot_v2_typed(false).takeover.tun_active);
            config
        };
        assert!(preview(&defaults, profile::DEFAULT).tun_blocker.is_none());
        for key in ["tun.auto-route", "tun.auto-detect-interface", "tun.strict-route"] {
            let source = format!("tun: {{{}: false}}\nrules: ['MATCH,REJECT']\n# private-marker\n", &key[4..]);
            let source = source.as_bytes();
            let blocked = preview(&defaults, source);
            let note = blocked.tun_blocker.unwrap();
            assert!(note.contains(key) && note.contains("开启") && !note.contains("private-marker"));
            let disabled = defaults.edited(key, Some("false")).unwrap();
            assert_eq!(preview(&disabled, profile::DEFAULT).tun_blocker, Some(note));
            let enabled = defaults.edited(key, Some("true")).unwrap();
            let restored = preview(&enabled, source);
            assert!(restored.tun_blocker.is_none());
            assert_eq!(profile::parse(restored.format, &restored.bytes).unwrap().tun.missing_route_requirement(), None);
            assert_eq!(preview(&enabled.edited(key, None).unwrap(), source).tun_blocker, Some(note));
            let error = crate::tun_client::Session::connect(&blocked, RoutingMode::Rule, vec![]).err().unwrap();
            assert_eq!(error.to_string(), note);
        }
    }

    #[tokio::test]
    async fn local_only_overrides_lan_on_restart_and_refuses_an_unstartable_inheritance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let source = b"allow-lan: true\nrules: ['MATCH,REJECT']\n";
        let inherited = Settings::default();
        let (blocked, ir) = inherited.compose("clash", source).unwrap();
        assert!(ir.allow_lan);
        assert!(blocked.readback["allow-lan"].contains("无法启动"));
        assert_eq!(local_runtime(&ir).err(), Some(LAN_BLOCKED));

        let local = inherited.edited("allow-lan", Some("false")).unwrap();
        let (preview, _) = local.preview("clash", source, &BTreeMap::new()).unwrap();
        assert_eq!(preview.readback["allow-lan"], "仅本机");
        assert!(!path.exists());
        local.save_checked(&path, &inherited, "clash", source).unwrap();
        let reopened = Settings::read(&path).unwrap();
        assert_eq!(reopened.json(), json!({"allow-lan": false}));
        let changed = reopened.edited("dns.ipv6", Some("false")).unwrap();
        changed.save_checked(&path, &reopened, "clash", source).unwrap();
        let saved = Settings::read(&path).unwrap();
        assert_eq!(saved.json(), json!({"allow-lan": false, "dns.ipv6": false}));
        let (config, ir) = saved.compose("clash", source).unwrap();
        assert!(!ir.allow_lan && !profile::parse(config.format, &config.bytes).unwrap().allow_lan);

        let follow = saved.edited("allow-lan", None).unwrap();
        assert_eq!(follow.preview("clash", source, &BTreeMap::new()).err(), Some(LAN_BLOCKED));
        assert_eq!(follow.save_checked(&path, &saved, "clash", source).unwrap_err(), LAN_BLOCKED);
        assert!(Settings::read(&path).unwrap() == saved);
        follow.save_checked(&path, &saved, "clash", profile::DEFAULT).unwrap();
        let restored = Settings::read(&path).unwrap();
        assert_eq!(restored.json(), json!({"dns.ipv6": false}));
        assert!(restored.compose("clash", source).unwrap().1.allow_lan);
    }

    #[tokio::test]
    async fn invalid_lan_overrides_never_replace_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let initial = br#"{"allow-lan":false,"mode":"rule"}"#;
        std::fs::write(&path, initial).unwrap();
        let saved = Settings::read(&path).unwrap();
        for input in ["true", r#""false""#, "0", "1", "null"] {
            assert!(saved.edited("allow-lan", Some(input))
                .and_then(|next| next.save_checked(&path, &saved, "clash", profile::DEFAULT)).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), initial);
        }
    }

    #[tokio::test]
    async fn invalid_runtime_edits_never_replace_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let old = br#"{"dns.ipv6":false}"#;
        std::fs::write(&path, old).unwrap();
        let saved = Settings::read(&path).unwrap();
        for (key, value) in [("mixed-port", "0"), ("mixed-port", "65536"), ("mixed-port", "1.5"),
            ("log-level", "trace"), ("tun.mtu", "1279"), ("tun.mtu", "9001"), ("tun.mtu", r#""1500""#),
            ("sniffer.enable", "1"), ("sniffer.protocols", "[]"), ("sniffer.protocols", r#"["quic"]"#),
            ("sniffer.skip-domain", r#"[""]"#), ("sniffer.skip-domain", r#"["private\ninvalid"]"#),
            ("tun.auto-route", "null"), ("tun.auto-detect-interface", "0"), ("tun.strict-route", r#""true""#)] {
            let next = saved.edited(key, Some(value)).unwrap();
            assert!(next.preview("clash", profile::DEFAULT, &BTreeMap::new()).is_err());
            assert!(next.save_checked(&path, &saved, "clash", profile::DEFAULT).is_err());
        }
        assert_eq!(std::fs::read(&path).unwrap(), old);
    }

    #[tokio::test]
    async fn overrides_are_private_sparse_and_independent_of_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dns.json");
        let original = profile::DEFAULT;
        let settings = Settings::default().edited("dns.ipv6", Some("false")).unwrap()
            .edited("dns.nameserver", Some("https://1.1.1.1/dns-query")).unwrap();
        let saved = settings.save_to(&path, "clash", original).unwrap();
        assert_eq!(saved.config.format, "clash");
        assert_ne!(saved.config.bytes.as_slice(), original);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(Settings::read(&path).unwrap().json(), json!({
            "dns.ipv6": false, "dns.nameserver": ["https://1.1.1.1/dns-query"]
        }));
        let before = std::fs::read(&path).unwrap();
        assert!(settings.edited("dns.nameserver", Some("1.1.1.1,,9.9.9.9")).is_err());
        let servers = settings.edited("dns.nameserver", Some("[::1]:5300, 192.0.2.53")).unwrap();
        assert_eq!(servers.json()["dns.nameserver"], json!(["[::1]:5300", "192.0.2.53"]));
        assert!(settings.save_to(&path, "clash", b"rules: [").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let reset = Settings::default().save_to(&path, "clash", original).unwrap();
        assert_eq!(reset.config.bytes.as_slice(), original);
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
    }
}
