//! Local, per-source choices. No profile bytes, paths or sync credentials in the file.
use crate::{dns, profile};
use cn_client::runtime_config::{lock_settings, SettingsLock, SETTINGS_LIMIT};
use cn_dataplane::{outbound::SelectionError, runtime::ProxyRuntime};
use cn_ir::model::{GroupKind, IrProfile};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    os::unix::{ffi::OsStrExt, fs::{DirBuilderExt, MetadataExt, OpenOptionsExt}},
    path::{Path, PathBuf},
    sync::Arc,
};

pub type Choices = BTreeMap<String, String>;
const UNAVAILABLE: &str = "无法读取手选记录，请检查设置目录和文件权限。";
const CONFLICT: &str = "手选记录版本冲突，未覆盖。请断开后重新读取或重新预览。";
const UNCONFIRMED: &str = "未能确认写入结果，请断开后重新读取手选记录。";
pub const INVALID: &str = "手选已失效，未连接。请恢复原配置，或断开后清除此来源的手选。";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Builtin, File, Managed, Sample, Subscription, Session }

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Builtin => "内置配置", Self::File => "本地文件", Self::Managed => "托管配置",
            Self::Sample => "示例配置", Self::Subscription => "同步副本", Self::Session => "会话副本",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    pub label: String,
    source: Option<PathBuf>,
    path: Option<PathBuf>,
}

impl Scope {
    pub fn session() -> Self { Self { label: Kind::Session.label().into(), source: None, path: None } }

    pub fn open(kind: Kind, source: Option<&Path>) -> Result<Self, &'static str> {
        let settings = dns::path()?;
        Self::in_dir(kind, source, settings.parent().ok_or(UNAVAILABLE)?)
    }

    fn in_dir(kind: Kind, source: Option<&Path>, dir: &Path) -> Result<Self, &'static str> {
        let namespace = match kind {
            Kind::Builtin => "builtin", Kind::File => "file", Kind::Managed => "managed",
            Kind::Sample => "sample", Kind::Subscription => "subscription", Kind::Session => return Ok(Self::session()),
        };
        let source = source.map(fs::canonicalize).transpose().map_err(|_| "无法确认配置来源。")?;
        Self::named(kind.label(), namespace, source, dir)
    }

    // Keep the original per-target pin identity, even before the first pull.
    // Sync checks its own atomic snapshot rather than a mutable input file.
    pub(crate) fn sync_target(dir: &Path, slot: &Path, file: bool) -> Result<Self, &'static str> {
        let source = slot.canonicalize().map_err(|_| UNAVAILABLE)?.join("profile.yaml");
        let label = if file { "加密文件" } else { Kind::Subscription.label() };
        let mut scope = Self::named(label, "subscription", Some(source), dir)?;
        scope.source = None;
        Ok(scope)
    }

    pub(crate) fn check_source(&self, bytes: &[u8]) -> Result<(), &'static str> {
        if self.source.is_some() && self.read_source()?.as_slice() != bytes {
            return Err("来源文件已变化，请重新载入后同步。");
        }
        Ok(())
    }

    fn named(label: &str, namespace: &str, source: Option<PathBuf>, dir: &Path) -> Result<Self, &'static str> {
        let mut hash = Sha256::new();
        hash.update(namespace.as_bytes());
        hash.update([0]);
        if let Some(path) = &source { hash.update(path.as_os_str().as_bytes()); }
        let id = format!("{:x}", hash.finalize());
        let path = dir.join(format!("selection-{id}.json"));
        if source.as_ref() == Some(&path) { return Err(UNAVAILABLE); }
        let label = format!("{label} / {}", &id[..8]);
        Ok(Self { label, source, path: Some(path) })
    }

    // HTTPS subscriptions are immutable snapshots, not editable source files.
    // Their address digest is stable across updates and independent of sync targets.
    pub(crate) fn feed(dir: &Path, id: &[u8; 32]) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"https-subscription\0");
        hash.update(id);
        let key = format!("{:x}", hash.finalize());
        Self {
            label: format!("HTTPS 订阅 / {}", &key[..8]),
            source: None,
            path: Some(dir.join(format!("selection-{key}.json"))),
        }
    }

    pub fn read_source(&self) -> Result<Vec<u8>, &'static str> {
        profile::read(self.source.as_deref().ok_or(UNAVAILABLE)?)
    }

    pub(crate) fn module_dir(&self, base: &[u8]) -> Result<PathBuf, &'static str> {
        let invalid = "模块目录必须为当前用户独占的私有目录。";
        if self.source.is_some() && self.read_source()?.as_slice() != base {
            return Err("来源已变化，请关闭模块库并重新读取配置。");
        }
        let dir = match &self.path {
            Some(path) => path.with_extension("modules"),
            None => dns::path()?.with_file_name(format!("session-{:x}.modules", Sha256::digest(base))),
        };
        DirBuilder::new().recursive(true).mode(0o700).create(&dir).map_err(|_| invalid)?;
        let meta = dir.symlink_metadata().map_err(|_| invalid)?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() }
            || self.source.as_deref().and_then(Path::parent) == Some(dir.canonicalize().map_err(|_| invalid)?.as_path()) {
            return Err(invalid);
        }
        Ok(dir)
    }

    fn lock(&self) -> Result<SettingsLock, &'static str> {
        let path = self.path.as_deref().ok_or("会话副本不能保存手选。")?;
        DirBuilder::new().recursive(true).mode(0o700).create(path.parent().ok_or(UNAVAILABLE)?)
            .map_err(|_| UNAVAILABLE)?;
        lock_settings(path, self.source.as_deref()).map_err(|_| "手选记录正忙，请稍后重试。")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Revision {
    Missing,
    Digest([u8; 32]),
    // An oversized file is never read into memory, but can still be explicitly cleared.
    Oversized(u64, u64, u64, i64, i64),
}

fn read_bytes(path: Option<&Path>) -> Result<(Revision, Vec<u8>), &'static str> {
    let empty = || Ok((Revision::Missing, Vec::new()));
    let Some(path) = path else { return empty(); };
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return empty(),
        Err(_) => return Err(UNAVAILABLE),
    };
    let meta = file.metadata().map_err(|_| UNAVAILABLE)?;
    if !meta.is_file() { return Err(UNAVAILABLE); }
    if meta.len() > SETTINGS_LIMIT as u64 {
        return Ok((Revision::Oversized(meta.dev(), meta.ino(), meta.len(), meta.ctime(), meta.ctime_nsec()), Vec::new()));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(SETTINGS_LIMIT as u64 + 1).read_to_end(&mut bytes).map_err(|_| UNAVAILABLE)?;
    if bytes.len() > SETTINGS_LIMIT { return Err(CONFLICT); }
    Ok((Revision::Digest(Sha256::digest(&bytes).into()), bytes))
}

fn read(path: Option<&Path>) -> Result<(Revision, Option<Choices>), &'static str> {
    let (revision, bytes) = read_bytes(path)?;
    if revision == Revision::Missing { return Ok((revision, Some(Choices::new()))); }
    // As in cn's selection store, require canonical bytes, rejecting duplicate keys too.
    let saved = serde_json::from_slice::<Choices>(&bytes).ok()
        .filter(|map| serde_json::to_vec(map).is_ok_and(|encoded| encoded == bytes));
    Ok((revision, saved))
}

fn available(ir: &IrProfile, choices: &Choices) -> bool {
    // The synthesized GLOBAL group exists only in compiled policy. Its members
    // are checked by restore_pins or reload_subscription before activation.
    choices.iter().all(|(name, member)| match ir.find_group(name) {
        Some(group) => matches!(group.kind, GroupKind::Select) && group.network.is_none() && group.proxies.contains(member),
        None => name == "GLOBAL",
    })
}

#[derive(Clone)]
pub struct Pins {
    pub scope: Arc<Scope>,
    revision: Revision,
    // None is blocked, not equivalent to an empty choice set.
    saved: Option<Arc<Choices>>,
}

impl std::fmt::Debug for Pins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Pins") }
}

struct SaveError(&'static str);
impl From<SelectionError> for SaveError {
    fn from(_: SelectionError) -> Self { Self(INVALID) }
}

impl Pins {
    pub fn load(scope: Arc<Scope>, ir: &IrProfile) -> Result<Self, &'static str> {
        let (revision, entries) = read(scope.path.as_deref())?;
        Ok(Self { scope, revision, saved: entries.filter(|map| available(ir, map)).map(Arc::new) })
    }

    // A group can still exist in the document after losing its last rule reference.
    // Confirm against the compiled candidate before offering to apply or clear it.
    pub fn review(scope: Arc<Scope>, ir: &IrProfile) -> Result<Self, &'static str> {
        let mut pins = Self::load(scope, ir)?;
        if let Some(choices) = pins.saved().filter(|choices| !choices.is_empty()) {
            let runtime = ProxyRuntime::from_profile(ir).map_err(|_| if ir.allow_lan { dns::LAN_BLOCKED }
                else { "内核拒绝当前配置。" })?;
            if dns::Settings::restore_pins(&runtime, choices).is_err() { pins.saved = None; }
        }
        Ok(pins)
    }

    pub fn saved(&self) -> Option<&Choices> { self.saved.as_deref() }
    pub fn blocked(&self) -> bool { self.saved.is_none() }
    pub fn persistent(&self) -> bool { self.scope.path.is_some() }
    pub fn has_file(&self) -> bool { self.revision != Revision::Missing }

    fn check_revision(&self) -> Result<(), &'static str> {
        if read_bytes(self.scope.path.as_deref())?.0 != self.revision { return Err(CONFLICT); }
        Ok(())
    }

    pub fn check_current(&self) -> Result<(), &'static str> {
        if self.blocked() { return Err(INVALID); }
        self.check_revision()
    }

    // Only a detached startup runtime can be mutated one group at a time.
    pub fn restore(&mut self, runtime: &ProxyRuntime) -> Result<(), &'static str> {
        let choices = self.saved().ok_or(INVALID)?;
        if dns::Settings::restore_pins(runtime, choices).is_err() {
            self.saved = None;
            return Err(INVALID);
        }
        Ok(())
    }

    pub fn for_review(&self, active: &Self, runtime: &ProxyRuntime, ir: &IrProfile)
        -> Result<Choices, &'static str>
    {
        self.check_current()?;
        if self.persistent() && self.scope == active.scope && !active.blocked() {
            if self.revision != active.revision { return Err(CONFLICT); }
            let current = runtime.manual_selections();
            if !available(ir, &current) { return Err("临时手选已失效，请重新选择或断开后恢复手选。"); }
            if self.saved().ok_or(INVALID)?.keys().any(|group| !current.contains_key(group)) {
                return Err("本地手选未同步，请断开后重新读取。");
            }
            return Ok(current);
        }
        Ok(self.saved().ok_or(INVALID)?.clone())
    }

    pub fn save(&self, runtime: &ProxyRuntime, source: &[u8], group: &str, member: &str)
        -> Result<Self, &'static str>
    {
        let path = self.scope.path.as_deref().ok_or("会话副本不能保存手选。")?;
        let generation = runtime.policy_generation();
        if !matches_current(&runtime.snapshot_v2_typed(false), group, member) { return Err(CONFLICT); }
        let mut entries = self.saved().ok_or(INVALID)?.clone();
        entries.insert(group.to_owned(), member.to_owned());
        let bytes = serde_json::to_vec(&entries).map_err(|_| UNAVAILABLE)?;
        if bytes.len() > SETTINGS_LIMIT { return Err("手选记录超过 64 KiB，未保存。"); }
        let _lock = self.scope.lock()?;
        self.check_revision()?;
        if self.scope.source.is_some() && self.scope.read_source()?.as_slice() != source {
            return Err("来源文件已变化，未保存手选。请重新预览配置。");
        }
        let mut tmp = tempfile::NamedTempFile::new_in(path.parent().ok_or(UNAVAILABLE)?).map_err(|_| UNAVAILABLE)?;
        tmp.write_all(&bytes).and_then(|_| tmp.as_file().sync_all()).map_err(|_| "无法写入手选记录。")?;
        let revision = Revision::Digest(Sha256::digest(&bytes).into());
        runtime.select_group_with_commit(group, member, || -> Result<(), SaveError> {
            if generation != runtime.policy_generation() { return Err(SaveError(CONFLICT)); }
            self.check_revision().map_err(SaveError)?;
            tmp.persist(path).map_err(|_| SaveError("无法写入手选记录。"))?;
            let (actual, saved) = read(Some(path)).map_err(|_| SaveError(UNCONFIRMED))?;
            if actual != revision || saved.as_ref() != Some(&entries) { return Err(SaveError(UNCONFIRMED)); }
            Ok(())
        }).map_err(|error| error.0)?;
        if !matches_current(&runtime.snapshot_v2_typed(false), group, member) { return Err(UNCONFIRMED); }
        Ok(Self { scope: self.scope.clone(), revision, saved: Some(Arc::new(entries)) })
    }

    pub fn clear(&self, source: &[u8]) -> Result<Self, &'static str> {
        let _lock = self.scope.lock()?;
        if self.scope.source.is_some() && self.scope.read_source()?.as_slice() != source {
            return Err("来源文件已变化，未清除手选。请重新预览配置。");
        }
        self.check_revision()?;
        if let Some(path) = self.scope.path.as_deref().filter(|_| self.has_file()) {
            fs::remove_file(path).map_err(|_| "无法清除手选记录。")?;
            if read_bytes(Some(path))?.0 != Revision::Missing { return Err(UNCONFIRMED); }
        }
        Ok(Self { scope: self.scope.clone(), revision: Revision::Missing, saved: Some(Arc::new(Choices::new())) })
    }
}

pub fn matches_current(sample: &cn_client::RuntimeSnapshotV2, group: &str, member: &str) -> bool {
    sample.groups.get(group).is_some_and(|entry| entry.kind == "select" && entry.now == member)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const PROFILE: &str = "proxy-groups:\n  - {name: Main, type: select, proxies: [DIRECT, REJECT]}\n  - {name: Other, type: select, proxies: [DIRECT, REJECT]}\nrules: ['DOMAIN,other.test,Other', 'MATCH,Main']\n";

    fn open(dir: &Path, name: &str, kind: Kind, ir: &IrProfile) -> Pins {
        let path = dir.join(name);
        let scope = Scope::in_dir(kind, Some(&path), dir).unwrap();
        Pins::load(Arc::new(scope), ir).unwrap()
    }

    #[test]
    fn offline_rewrite_checks_only_saved_enabled_modules_and_rejects_stale_views() {
        use crate::profile::modules::{Change, Library, Reply};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.yaml");
        let base = Arc::new(profile::DEFAULT.to_vec());
        fs::write(&path, &*base).unwrap();
        let scope = Arc::new(Scope::in_dir(Kind::File, Some(&path), dir.path()).unwrap());
        let file = scope.module_dir(&base).unwrap().join("modules.json");
        let Reply::Listed(empty) = Library::load(scope, base.clone()).unwrap() else { panic!() };
        let save = |library: Arc<Library>, change: Change, source: &str| {
            let raw = change.raw(source, "").unwrap();
            let Reply::Reviewed(review) = library.preview(change, raw).unwrap() else { panic!() };
            let Reply::Listed(next) = review.confirm().unwrap() else { panic!() };
            next
        };
        let disabled = save(empty, Change::Add, r#"[Map Local]
^https://a.test/local data="private" status-code=201
[URL Rewrite]
^https://a.test/block - reject-dict
^https://a.test/go https://b.test/private 307
^https://a.test/old https://b.test/private header
^https://a.test/start https://a.test/end header
[Header Rewrite]
http-request ^https://a.test/old header-del X-Private
http-response ^https://a.test/end header-del X-Private
[Body Rewrite]
http-response ^https://a.test/end json-del /private
"#);
        let url = "https://a.test/local?token=secret";
        let miss = disabled.rewrite(Some(url)).unwrap();
        assert!(miss.contains("已启用模块 0") && miss.contains("Map Local 0") && miss.contains("原址转发"));
        assert!(miss.contains("请求头 0") && miss.contains("响应头 0") && miss.contains("响应正文 0"));
        let active = save(disabled.clone(), Change::Enable(0, true), "");
        let before = fs::read(&file).unwrap();
        assert!(disabled.rewrite(None).is_err());
        let counts = active.rewrite(None).unwrap();
        for field in ["已启用模块 1", "Map Local 1", "URL 4", "头部 2", "正文 1"] {
            assert!(counts.contains(field));
        }
        let matched = active.rewrite(Some(url)).unwrap();
        assert!(matched.contains("命中本地映射") && matched.contains("规则索引 0") && matched.contains("状态码 201"));
        let block = active.rewrite(Some("https://a.test/block")).unwrap();
        let redirect = active.rewrite(Some("https://a.test/go")).unwrap();
        let ignored = active.rewrite(Some("https://a.test/old")).unwrap();
        let rewritten = active.rewrite(Some("https://a.test/start")).unwrap();
        assert!(block.contains("合成响应") && block.contains("状态码 200"));
        assert!(redirect.contains("重定向") && redirect.contains("状态码 307"));
        assert!(ignored.contains("忽略 URL 改写") && ignored.contains("请求头 1"));
        assert!(rewritten.contains("命中 URL 改写") && rewritten.contains("响应头 1") && rewritten.contains("响应正文 1"));
        for summary in [&miss, &counts, &matched, &block, &redirect, &ignored, &rewritten] {
            for private in ["a.test", "b.test", "local?", "token", "secret", "private", "X-Private", "status-code"] {
                assert!(!summary.contains(private));
            }
        }
        for bad in ["https://user:secret@a.test/", "file:///private", "https://a.test/ https://b.test/"] {
            let note = active.rewrite(Some(bad)).unwrap_err();
            assert!(!note.contains("secret") && !note.contains("a.test") && !note.contains("private"));
        }
        let oversized = format!("https://a.test/{}", "界".repeat(2800));
        assert!(active.rewrite(Some(&oversized)).is_err());
        assert!(fs::read(&path).unwrap() == *base);
        fs::write(&path, b"rules: []").unwrap();
        assert!(active.rewrite(Some(url)).is_err());
        assert!(fs::read(&file).unwrap() == before);
    }

    #[tokio::test]
    async fn mixed_session_rewrites_require_current_review_and_expire_on_revoke_reload_or_stop() {
        use crate::profile::modules::{Change, Library, Reply, SessionReview, SessionStatus};
        use cn_dataplane::{Limits, MixedServer};
        use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream, sync::oneshot};

        async fn request(addr: std::net::SocketAddr) -> String {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(b"GET http://127.0.0.1/private HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await.unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            response
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.yaml");
        let base = Arc::new(b"rules: ['MATCH,REJECT']\n".to_vec());
        fs::write(&path, base.as_slice()).unwrap();
        let scope = Arc::new(Scope::in_dir(Kind::File, Some(&path), dir.path()).unwrap());
        let save = |library: Arc<Library>, change: Change, source: &str| {
            let raw = change.raw(source, "").unwrap();
            let Reply::Reviewed(review) = library.preview(change, raw).unwrap() else { panic!() };
            let Reply::Listed(next) = review.confirm().unwrap() else { panic!() };
            next
        };
        let Reply::Listed(empty) = Library::load(scope.clone(), base.clone()).unwrap() else { panic!() };
        let disabled = save(empty, Change::Add, "[Map Local]\n/private$ data=original\n");
        let (_, ir) = dns::Settings::default().compose("clash", &base).unwrap();
        let runtime = dns::local_runtime(&ir).unwrap();
        let bind = || MixedServer::bind_runtime(crate::listener::target(None, 0), runtime.clone(), Limits::default());
        let status = || SessionStatus::current(&runtime).unwrap();
        let review = || SessionReview::prepare(scope.clone(), base.clone(), status().generation);

        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let server = bind().await.unwrap();
            let addr = server.local_addr().unwrap();
            let (stop, shutdown) = oneshot::channel();
            let task = tokio::spawn(server.serve(async move { let _ = shutdown.await; }));
            assert!(!status().enabled && review().is_err());
            let enabled = save(disabled, Change::Enable(0, true), "");
            let first = review().unwrap();
            assert!(first.summary.contains("Map Local 1"));
            assert!(!format!("{first:?}").contains("original"));
            assert!(request(addr).await.starts_with("HTTP/1.1 403"));
            fs::write(&path, b"rules: []\n").unwrap();
            assert!(first.activate(&runtime, &scope, &base).is_err());
            fs::write(&path, base.as_slice()).unwrap();
            assert!(!status().enabled);
            let active = review().unwrap().activate(&runtime, &scope, &base).unwrap();
            assert!(active.enabled && active.hits.contains("Map Local 0"));
            assert!(request(addr).await.ends_with("\r\n\r\noriginal"));
            assert!(status().hits.contains("Map Local 1"));
            let stale = review().unwrap();
            save(enabled, Change::Update(0), "[Map Local]\n/private$ data=replacement\n");
            assert!(stale.activate(&runtime, &scope, &base).is_err());
            assert!(request(addr).await.ends_with("\r\n\r\noriginal"));
            assert!(status().hits.contains("Map Local 2"));
            let replacement = review().unwrap().activate(&runtime, &scope, &base).unwrap();
            assert!(active.revoke(&runtime).is_err());
            assert!(request(addr).await.ends_with("\r\n\r\nreplacement"));
            let off = replacement.revoke(&runtime).unwrap();
            assert!(!off.enabled && off.hits.contains("Map Local 0"));
            assert!(request(addr).await.starts_with("HTTP/1.1 403"));

            review().unwrap().activate(&runtime, &scope, &base).unwrap();
            let old_source = review().unwrap();
            dns::reload(&runtime, &profile::parse("clash", profile::DEFAULT).unwrap(), BTreeMap::new()).unwrap();
            assert!(!status().enabled && old_source.activate(&runtime, &scope, &base).is_err());
            dns::reload(&runtime, &ir, BTreeMap::new()).unwrap();
            review().unwrap().activate(&runtime, &scope, &base).unwrap();
            let old_listener = review().unwrap();
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
            let next = bind().await.unwrap();
            assert!(!status().enabled && old_listener.activate(&runtime, &scope, &base).is_err());
            next.serve(async {}).await.unwrap();
        }).await.unwrap();
    }

    #[test]
    fn remote_module_rejection_keeps_the_saved_library_and_rollback_offline() {
        use crate::profile::modules::{Change::*, Library, Reply};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.yaml");
        let base = Arc::new(profile::DEFAULT.to_vec());
        fs::write(&path, &*base).unwrap();
        let scope = Arc::new(Scope::in_dir(Kind::File, Some(&path), dir.path()).unwrap());
        let file = scope.module_dir(&base).unwrap().join("modules.json");
        let Reply::Listed(empty) = Library::load(scope, base.clone()).unwrap() else { panic!() };
        let raw = Add.raw("[Rule]\nDOMAIN,offline.test,DIRECT", "").unwrap();
        let Reply::Reviewed(add) = empty.preview(Add, raw).unwrap() else { panic!() };
        let Reply::Listed(saved) = add.confirm().unwrap() else { panic!() };
        let before = fs::read(&file).unwrap();
        // Exercise the client boundary even if a caller bypasses the form's scheme check.
        let raw = br#"{"op":"remote_update","index":0,"url":"http://127.0.0.1/private","arguments":[["key","sensitive"]]}"#;
        let note = saved.clone().preview(RemoteUpdate(0), raw.to_vec()).unwrap_err();
        for private in ["127.0.0.1", "private", "sensitive"] { assert!(!note.contains(private)); }
        assert!(fs::read(&file).unwrap() == before);
        let Reply::Reviewed(undo) = saved.preview(Rollback, Rollback.raw("", "").unwrap()).unwrap() else { panic!() };
        let Reply::Listed(restored) = undo.confirm().unwrap() else { panic!() };
        assert!(restored.report["entries"].as_array().unwrap().is_empty());
        assert!(fs::read(path).unwrap() == *base);
    }

    #[test]
    fn remote_module_input_rejects_unsafe_urls_and_replaces_arguments() {
        use crate::profile::modules::{Change::*, URL_LIMIT};
        let url = "https://modules.test/a";
        let limit = format!("{url}{}", "a".repeat(URL_LIMIT - url.len()));
        assert!(RemoteAdd.raw(&limit, "").is_ok());
        for bad in ["http://modules.test/private", "https://modules.test/a?private", "https://modules.test/a#private",
            &format!("{limit}界")] {
            assert!(!RemoteAdd.raw(bad, "").unwrap_err().contains("private"));
        }
        assert!(!RemoteUpdate(0).raw(url, "private").unwrap_err().contains("private"));
        let add = RemoteAdd.raw(url, r#"[["policy","DIRECT"]]"#).unwrap();
        let update = RemoteUpdate(3).raw(url, "").unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&add).unwrap(),
            serde_json::json!({"op":"remote_add", "url":url, "arguments":[["policy","DIRECT"]]}));
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&update).unwrap(),
            serde_json::json!({"op":"remote_update", "index":3, "url":url, "arguments":[]}));
    }

    #[test]
    fn local_module_review_binds_source_collection_and_private_render_without_live_edits() {
        use crate::profile::modules::{Change::*, Library, Reply, Review};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.yaml");
        let base = Arc::new(b"secret: private-key\nrules: ['MATCH,REJECT']\n".to_vec());
        fs::write(&path, &*base).unwrap();
        let scope = Arc::new(Scope::in_dir(Kind::File, Some(&path), dir.path()).unwrap());
        let managed = Scope::in_dir(Kind::Managed, Some(&path), dir.path()).unwrap();
        let root = scope.module_dir(&base).unwrap();
        assert_ne!(root, managed.module_dir(&base).unwrap());
        assert_eq!(root.metadata().unwrap().mode() & 0o777, 0o700);
        let file = root.join("modules.json");
        let load = || {
            let Reply::Listed(library) = Library::load(scope.clone(), base.clone()).unwrap() else { panic!() };
            library
        };
        let preview = |library: Arc<Library>, change: crate::profile::modules::Change, source: &str, args: &str| {
            let raw = change.raw(source, args).unwrap();
            let Reply::Reviewed(review) = library.preview(change, raw).unwrap() else { panic!() };
            review
        };
        let save = |review: Arc<Review>| {
            let Reply::Listed(library) = review.confirm().unwrap() else { panic!() };
            library
        };
        let add = preview(load(), Add, "#!arguments=policy:DIRECT\n[Rule]\nDOMAIN,private.test,{{{policy}}}\n[Script]\nignored", r#"[["policy","REJECT"]]"#);
        assert!(!file.exists());
        assert!(!format!("{add:?} {}", add.report).contains("private"));
        let saved = save(add);
        assert_eq!(saved.report["entries"][0]["enabled"], false);
        assert_eq!(saved.report["entries"][0]["arguments"], 1);
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        let old = preview(saved.clone(), Remove(0), "", "");
        let active = save(preview(load(), Enable(0, true), "", ""));
        assert!(old.confirm().is_err());
        assert!(saved.preview(Remove(0), Remove(0).raw("", "").unwrap()).is_err());
        let render = preview(active, Render, "", "");
        let Reply::Rendered(approval, bytes) = render.confirm().unwrap() else { panic!() };
        assert!(std::str::from_utf8(&bytes).unwrap().contains("DOMAIN,private.test,REJECT"));
        assert!(!std::str::from_utf8(&bytes).unwrap().contains("ignored"));
        approval.check(&bytes).unwrap();
        assert!(approval.check(&base).is_err());
        let updated = save(preview(load(), Update(0), "[Rule]\nDOMAIN,new.test,DIRECT", ""));
        assert_eq!(updated.report["entries"][0]["enabled"], true);
        assert!(approval.check(&bytes).is_err());
        let second = save(preview(updated, Add, "[Rule]\nMATCH,DIRECT", ""));
        let moved = save(preview(second, Move(0, 1), "", ""));
        assert_eq!(moved.report["entries"][1]["enabled"], true);
        let removed = save(preview(moved, Remove(1), "", ""));
        assert_eq!(removed.report["entries"].as_array().unwrap().len(), 1);
        let restored = save(preview(removed, Rollback, "", ""));
        assert_eq!(restored.report["entries"][1]["enabled"], true);
        assert_eq!(fs::read(&path).unwrap(), *base);
        let pending = preview(restored, Enable(1, false), "", "");
        let before = fs::read(&file).unwrap();
        fs::write(&path, b"rules: []").unwrap();
        assert!(pending.confirm().is_err());
        assert_eq!(fs::read(&file).unwrap(), before);
    }

    #[tokio::test]
    async fn only_confirmed_groups_survive_restart_and_a_temporary_override_survives_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profile.yaml");
        fs::write(&file, PROFILE).unwrap();
        let ir = profile::parse("clash", PROFILE.as_bytes()).unwrap();
        let runtime = dns::local_runtime(&ir).unwrap();
        let initial = open(dir.path(), "profile.yaml", Kind::File, &ir);
        runtime.select_group("Main", "REJECT").unwrap();
        runtime.select_group("Other", "REJECT").unwrap();
        let path = initial.scope.path.as_ref().unwrap();
        assert!(!path.exists());
        let saved = initial.save(&runtime, PROFILE.as_bytes(), "Main", "REJECT").unwrap();
        assert_eq!(fs::read(path).unwrap(), br#"{"Main":"REJECT"}"#);
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        runtime.select_group("Main", "DIRECT").unwrap();
        let updated = format!("# updated\n{PROFILE}");
        fs::write(&file, &updated).unwrap();
        let ir = profile::parse("clash", updated.as_bytes()).unwrap();
        let mut refreshed = open(dir.path(), "./profile.yaml", Kind::File, &ir);
        let choices = refreshed.for_review(&saved, &runtime, &ir).unwrap();
        dns::reload(&runtime, &ir, choices).unwrap();
        assert_eq!(runtime.manual_selections()["Main"], "DIRECT");
        assert_eq!(runtime.manual_selections()["Other"], "REJECT");
        let restarted = dns::local_runtime(&ir).unwrap();
        refreshed.restore(&restarted).unwrap();
        assert!(matches_current(&restarted.snapshot_v2_typed(false), "Main", "REJECT"));
        assert!(matches_current(&restarted.snapshot_v2_typed(false), "Other", "DIRECT"));
        assert_eq!(restarted.manual_selections().len(), 1);
        let both = refreshed.save(&runtime, updated.as_bytes(), "Other", "REJECT").unwrap();
        assert_eq!(both.saved().unwrap()["Main"], "REJECT");
        assert_eq!(both.saved().unwrap()["Other"], "REJECT");
        assert_eq!(fs::read_to_string(file).unwrap(), updated);
    }

    #[tokio::test]
    async fn renamed_backup_and_server_scopes_restore_existing_selections_without_the_original_file() {
        let dir = tempfile::tempdir().unwrap();
        let ir = profile::parse("clash", PROFILE.as_bytes()).unwrap();
        for (slot, member) in [("backup", "REJECT"), ("server", "DIRECT")] {
            let folder = dir.path().join(slot);
            fs::create_dir(&folder).unwrap();
            let path = folder.join("profile.yaml");
            fs::write(&path, PROFILE).unwrap();
            let legacy = open(dir.path(), path.to_str().unwrap(), Kind::Subscription, &ir);
            let runtime = dns::local_runtime(&ir).unwrap();
            runtime.select_group("Main", member).unwrap();
            legacy.save(&runtime, PROFILE.as_bytes(), "Main", member).unwrap();
            fs::remove_file(path).unwrap();
        }
        for (slot, file, member) in [("backup", true, "REJECT"), ("server", false, "DIRECT")] {
            let scope = Scope::sync_target(dir.path(), &dir.path().join(slot), file).unwrap();
            let mut pins = Pins::review(Arc::new(scope), &ir).unwrap();
            let runtime = dns::local_runtime(&ir).unwrap();
            pins.restore(&runtime).unwrap();
            assert_eq!(runtime.manual_selections()["Main"], member);
        }
    }

    #[tokio::test]
    async fn synthesized_global_restores_only_compiled_members() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("profile.yaml"), PROFILE).unwrap();
        let ir = profile::parse("clash", PROFILE.as_bytes()).unwrap();
        let runtime = dns::local_runtime(&ir).unwrap();
        let initial = open(dir.path(), "profile.yaml", Kind::File, &ir);
        runtime.select_group("GLOBAL", "REJECT").unwrap();
        let saved = initial.save(&runtime, PROFILE.as_bytes(), "GLOBAL", "REJECT").unwrap();
        let mut restored = Pins::review(saved.scope.clone(), &ir).unwrap();
        let fresh = dns::local_runtime(&ir).unwrap();
        restored.restore(&fresh).unwrap();
        assert_eq!(fresh.manual_selections()["GLOBAL"], "REJECT");
        fs::write(saved.scope.path.as_ref().unwrap(), br#"{"GLOBAL":"missing"}"#).unwrap();
        assert!(Pins::review(saved.scope, &ir).unwrap().blocked());
    }

    #[tokio::test]
    async fn switching_scope_replaces_all_choices_even_when_names_and_bytes_match() {
        let dir = tempfile::tempdir().unwrap();
        let ir = profile::parse("clash", PROFILE.as_bytes()).unwrap();
        for name in ["profile.yaml", "other.yaml"] { fs::write(dir.path().join(name), PROFILE).unwrap(); }
        let runtime = dns::local_runtime(&ir).unwrap();
        let mut active = open(dir.path(), "profile.yaml", Kind::File, &ir);
        runtime.select_group("Main", "REJECT").unwrap();
        active = active.save(&runtime, PROFILE.as_bytes(), "Main", "REJECT").unwrap();
        let original = active.clone();
        for next in [
            open(dir.path(), "other.yaml", Kind::File, &ir),
            open(dir.path(), "profile.yaml", Kind::Managed, &ir),
            open(dir.path(), "profile.yaml", Kind::Subscription, &ir),
            open(dir.path(), "profile.yaml", Kind::Sample, &ir),
            Pins::load(Arc::new(Scope::in_dir(Kind::Builtin, None, dir.path()).unwrap()), &ir).unwrap(),
            Pins::load(Arc::new(Scope::session()), &ir).unwrap(),
        ] {
            runtime.select_group("Other", "REJECT").unwrap();
            dns::reload(&runtime, &ir, next.for_review(&active, &runtime, &ir).unwrap()).unwrap();
            let sample = runtime.snapshot_v2_typed(false);
            assert!(matches_current(&sample, "Main", "DIRECT") && matches_current(&sample, "Other", "DIRECT"));
            assert!(runtime.manual_selections().is_empty());
            runtime.select_group("Main", "REJECT").unwrap();
            let saved = next.save(&runtime, PROFILE.as_bytes(), "Main", "REJECT");
            active = if next.persistent() { saved.unwrap() } else { assert!(saved.is_err()); next };
        }
        dns::reload(&runtime, &ir, original.for_review(&active, &runtime, &ir).unwrap()).unwrap();
        assert!(matches_current(&runtime.snapshot_v2_typed(false), "Main", "REJECT"));
    }

    #[tokio::test]
    async fn invalid_saved_member_blocks_even_when_hidden_by_a_valid_temporary_choice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.yaml");
        fs::write(&path, PROFILE).unwrap();
        let ir = profile::parse("clash", PROFILE.as_bytes()).unwrap();
        let runtime = dns::local_runtime(&ir).unwrap();
        runtime.select_group("Main", "REJECT").unwrap();
        let save = |kind| open(dir.path(), "profile.yaml", kind, &ir)
            .save(&runtime, PROFILE.as_bytes(), "Main", "REJECT").unwrap();
        let active = save(Kind::File);
        let other = save(Kind::Subscription);
        runtime.select_group("Main", "DIRECT").unwrap();
        let removed = PROFILE.replace("DIRECT, REJECT", "DIRECT");
        fs::write(&path, &removed).unwrap();
        let changed = profile::parse("clash", removed.as_bytes()).unwrap();
        let mut candidate = open(dir.path(), "profile.yaml", Kind::File, &changed);
        let generation = runtime.policy_generation();
        assert!(candidate.for_review(&active, &runtime, &changed).is_err());
        assert_eq!(runtime.policy_generation(), generation);
        assert!(candidate.restore(&dns::local_runtime(&changed).unwrap()).is_err());
        assert!(candidate.check_current().is_err());
        assert!(candidate.clear(PROFILE.as_bytes()).is_err());
        assert_eq!(fs::read(candidate.scope.path.as_ref().unwrap()).unwrap(), br#"{"Main":"REJECT"}"#);
        let mut cleared = candidate.clear(removed.as_bytes()).unwrap();
        let fresh = dns::local_runtime(&changed).unwrap();
        cleared.restore(&fresh).unwrap();
        assert!(fresh.manual_selections().is_empty());
        assert!(matches_current(&fresh.snapshot_v2_typed(false), "Main", "DIRECT"));
        assert_eq!(fs::read_to_string(path).unwrap(), removed);
        assert_eq!(fs::read(other.scope.path.as_ref().unwrap()).unwrap(), br#"{"Main":"REJECT"}"#);
    }

    #[tokio::test]
    async fn stale_source_or_choice_and_locked_writes_never_overwrite_or_change_live_policy() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profile.yaml");
        fs::write(&file, PROFILE).unwrap();
        let ir = profile::parse("clash", PROFILE.as_bytes()).unwrap();
        let pins = open(dir.path(), "profile.yaml", Kind::File, &ir);
        let runtime = dns::local_runtime(&ir).unwrap();
        let path = pins.scope.path.as_ref().unwrap();
        let save = || pins.save(&runtime, PROFILE.as_bytes(), "Main", "DIRECT");
        assert!(pins.save(&runtime, PROFILE.as_bytes(), "Main", "REJECT").is_err());
        let lock = pins.scope.lock().unwrap();
        assert!(save().is_err());
        drop(lock);
        fs::write(&file, format!("{PROFILE}# changed")).unwrap();
        assert!(save().is_err());
        assert!(!path.exists());
        fs::write(&file, PROFILE).unwrap();
        let external = br#"{"Main":"REJECT"}"#;
        fs::write(path, external).unwrap();
        assert_eq!(save().unwrap_err(), CONFLICT);
        assert_eq!(pins.clear(PROFILE.as_bytes()).unwrap_err(), CONFLICT);
        assert!(pins.check_current().is_err());
        assert!(runtime.manual_selections().is_empty());
        assert_eq!(fs::read(path).unwrap(), external);
    }

    #[test]
    fn bad_files_require_explicit_clear_and_symlinks_are_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("private.yaml");
        fs::write(&file, PROFILE).unwrap();
        let ir = profile::parse("clash", PROFILE.as_bytes()).unwrap();
        let scope = open(dir.path(), "private.yaml", Kind::File, &ir).scope;
        let path = scope.path.as_ref().unwrap();
        for invalid in [br#"{"Main":"REJECT","Main":"DIRECT"}"#.to_vec(), b"[]".to_vec(),
                        b"{\"Main\":false}".to_vec(), vec![0; SETTINGS_LIMIT + 1]] {
            fs::write(path, &invalid).unwrap();
            let bad = Pins::load(scope.clone(), &ir).unwrap();
            assert!(bad.blocked() && bad.check_current().is_err());
            assert_eq!(fs::read(path).unwrap(), invalid);
            bad.clear(PROFILE.as_bytes()).unwrap();
            assert!(!path.exists());
        }
        symlink(&file, path).unwrap();
        assert!(Pins::load(scope.clone(), &ir).is_err());
        assert_eq!(fs::read_to_string(file).unwrap(), PROFILE);
    }
}
