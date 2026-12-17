use crate::profile;
use cn_dataplane::runtime::ProxyRuntime;
use cn_ir::model::IrProfile;
use serde_json::{json, Value};
use std::{
    fs::{DirBuilder, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

const INVALID: &str = "DNS 覆写无效，请检查上游地址和当前配置。";
const LIMIT: u64 = 65536;

fn path() -> Result<PathBuf, &'static str> {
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
    extra: serde_json::Map<String, Value>,
    pub outbound_ipv6: Option<bool>,
    pub enable: Option<bool>,
    pub ipv6: Option<bool>,
    pub upstream: String,
}

impl Settings {
    pub fn with_mode(&self, mode: cn_ir::model::RoutingMode) -> Self {
        let mut next = self.clone();
        next.extra.insert("mode".into(), json!(mode));
        next
    }

    pub fn json(&self) -> Result<Value, &'static str> {
        let mut values = Value::Object(self.extra.clone());
        if let Some(value) = self.outbound_ipv6 { values["ipv6"] = json!(value); }
        if let Some(value) = self.enable { values["dns.enable"] = json!(value); }
        if let Some(value) = self.ipv6 { values["dns.ipv6"] = json!(value); }
        if !self.upstream.trim().is_empty() {
            let list: Vec<_> = self.upstream.split(',').map(str::trim).collect();
            if list.iter().any(|v| v.is_empty()) { return Err(INVALID); }
            values["dns.nameserver"] = json!(list);
        }
        Ok(values)
    }

    pub fn load() -> Result<Self, &'static str> {
        Self::read(&path()?)
    }

    fn read(path: &Path) -> Result<Self, &'static str> {
        let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err("无法读取 DNS 覆写。"),
        };
        if !file.metadata().map_err(|_| INVALID)?.is_file() { return Err(INVALID); }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes).map_err(|_| INVALID)?;
        if bytes.len() as u64 > LIMIT { return Err(INVALID); }
        let values = cn_client::runtime_config::parse_settings(&bytes).map_err(|_| INVALID)?;
        let mut extra = values.as_object().ok_or(INVALID)?.clone();
        for key in ["ipv6", "dns.enable", "dns.ipv6", "dns.nameserver"] { extra.remove(key); }
        let upstream = match values.get("dns.nameserver") {
            None => String::new(),
            Some(list) => list.as_array().ok_or(INVALID)?.iter()
                .map(|s| s.as_str().ok_or(INVALID)).collect::<Result<Vec<_>, _>>()?.join(", "),
        };
        let settings = Self {
            extra,
            outbound_ipv6: values["ipv6"].as_bool(),
            enable: values["dns.enable"].as_bool(),
            ipv6: values["dns.ipv6"].as_bool(),
            upstream,
        };
        if settings.json()? != values { return Err(INVALID); }
        Ok(settings)
    }

    // Build a detached runtime first. No file or active runtime changes on rejection.
    pub fn save(&self, expected: &Self, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        self.save_checked(&path()?, expected, format, source)
    }

    #[cfg(test)]
    fn save_to(&self, path: &Path, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        self.save_checked(path, &Self::read(path)?, format, source)
    }

    fn save_checked(&self, path: &Path, expected: &Self, format: &str, source: &[u8]) -> Result<Replacement, &'static str> {
        let dir = path.parent().ok_or(INVALID)?;
        DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|_| INVALID)?;
        let _lock = cn_client::runtime_config::lock_settings(path, None).map_err(|_| "设置文件正忙。")?;
        if Self::read(path)?.json()? != expected.json()? {
            return Err("设置已在其他位置修改，请重新打开应用。");
        }
        let (config, ir) = self.compose(format, source)?;
        let runtime = ProxyRuntime::from_profile(&ir).map_err(|_| INVALID)?;
        let bytes = serde_json::to_vec(&self.json()?).map_err(|_| INVALID)?;
        if bytes.len() as u64 > LIMIT { return Err(INVALID); }
        let write = || -> io::Result<()> {
            // The sidecar lock covers validation through atomic replacement.
            let mut temp = tempfile::NamedTempFile::new_in(dir)?;
            temp.write_all(&bytes)?;
            temp.as_file().sync_all()?;
            temp.persist(path)?;
            Ok(())
        };
        write().map_err(|_| "无法写入应用设置。")?;
        if Self::read(path).and_then(|saved| saved.json()) != self.json() {
            return Err("写入后无法确认设置，未切换运行配置。请重新加载。");
        }
        Ok(Replacement { runtime, config })
    }

    pub fn compose(&self, format: &str, source: &[u8]) -> Result<(Config, IrProfile), &'static str> {
        let result = cn_client::runtime_config::compose(format, source, &self.json()?).map_err(|_| INVALID)?;
        let ir = profile::parse(result.format, &result.bytes)?;
        let label = |key: &str| match result.effective[key].as_bool() {
            Some(true) => "开启",
            Some(false) => "关闭",
            None => "跟随订阅",
        };
        let summary = format!("合成配置 · DNS {} / IPv6 {}", label("dns.enable"), label("dns.ipv6"));
        Ok((Config { format: result.format, port: ir.mixed_port, bytes: Arc::new(result.bytes), summary }, ir))
    }
}

#[derive(Clone)]
pub struct Config {
    pub port: u16,
    pub format: &'static str,
    pub bytes: Arc<Vec<u8>>,
    pub summary: String,
}

#[derive(Clone)]
pub struct Replacement {
    pub runtime: Arc<ProxyRuntime>,
    pub config: Config,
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
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn updating_a_subscription_keeps_overrides_and_reviewed_bytes_separate() {
        let settings = Settings { enable: Some(true), ipv6: Some(false), ..Default::default() };
        let incoming = b"mode: rule\ndns:\n  enable: false\n  ipv6: true\n  nameserver: [1.1.1.1]\nrules:\n  - MATCH,DIRECT\n";
        let dir = tempfile::tempdir().unwrap();
        let store = cn_client::profile_store::ProfileStore::open(dir.path()).unwrap();
        let rev = store.save(None, profile::DEFAULT).unwrap();
        let (doc, _) = profile::Managed::open(dir.path(), rev).unwrap();
        let (config, _) = settings.compose("clash", incoming).unwrap();
        assert!(config.summary.contains("DNS 开启 / IPv6 关闭"));
        let raw = profile::parse("clash", incoming).unwrap();
        let (_, applied) = doc.commit(incoming, |verified| verified == &raw).unwrap();
        applied.unwrap();
        assert_eq!(store.saved().unwrap().unwrap().bytes(), incoming);
        assert_eq!(store.last_applied().unwrap().unwrap().bytes(), incoming);
    }

    #[tokio::test]
    async fn mode_survives_restart_and_stale_undo_cannot_replace_external_changes() {
        use cn_ir::model::RoutingMode;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let source = b"mode: rule\nrules: ['MATCH,REJECT']\n";
        let old = Settings::default();
        let next = old.with_mode(RoutingMode::Global);
        let saved = next.save_checked(&path, &old, "clash", source).unwrap();
        assert_eq!(saved.runtime.routing_mode(), RoutingMode::Global);
        let restarted = Settings::read(&path).unwrap();
        assert_eq!(restarted.compose("clash", source).unwrap().1.mode, RoutingMode::Global);
        let restored = old.save_checked(&path, &restarted, "clash", source).unwrap();
        assert_eq!(restored.runtime.routing_mode(), RoutingMode::Rule);
        assert_eq!(restored.config.bytes.as_slice(), source);
        std::fs::write(&path, br#"{"ipv6":false}"#).unwrap();
        assert!(next.save_checked(&path, &old, "clash", source).is_err());
        assert_eq!(Settings::read(&path).unwrap().json().unwrap(), json!({"ipv6":false}));
    }

    #[tokio::test]
    async fn single_key_edits_preserve_other_settings_and_reject_stale_writers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.json");
        std::fs::write(&path, br#"{"mode":"rule","ipv6":false,"dns.fake-ip-filter":["local.test"]}"#).unwrap();
        let old = Settings::read(&path).unwrap();
        let mut next = old.clone();
        next.ipv6 = Some(true);
        next.save_checked(&path, &old, "clash", profile::DEFAULT).unwrap();
        assert!(old.save_checked(&path, &old, "clash", profile::DEFAULT).is_err());
        assert_eq!(Settings::read(&path).unwrap().json().unwrap(), json!({
            "mode":"rule", "ipv6":false, "dns.ipv6":true, "dns.fake-ip-filter":["local.test"]
        }));
    }

    #[tokio::test]
    async fn overrides_are_private_sparse_and_independent_of_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dns.json");
        let original = profile::DEFAULT;
        let settings = Settings { ipv6: Some(false), upstream: "https://1.1.1.1/dns-query".into(), ..Default::default() };
        let saved = settings.save_to(&path, "clash", original).unwrap();
        assert_eq!(saved.config.format, "clash");
        assert_ne!(saved.config.bytes.as_slice(), original);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(Settings::read(&path).unwrap().json().unwrap(), json!({
            "dns.ipv6": false, "dns.nameserver": ["https://1.1.1.1/dns-query"]
        }));
        let before = std::fs::read(&path).unwrap();
        let invalid = Settings { upstream: "1.1.1.1,,9.9.9.9".into(), ..Default::default() };
        assert!(invalid.save_to(&path, "clash", original).is_err());
        assert!(settings.save_to(&path, "clash", b"rules: [").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let reset = Settings::default().save_to(&path, "clash", original).unwrap();
        assert_eq!(reset.config.bytes.as_slice(), original);
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
    }
}
