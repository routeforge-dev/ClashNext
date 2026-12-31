//! Manual encrypted sync. Workers may contact the vault and prepare a private
//! snapshot, but only the window can publish it and switch the detached runtime.
#[path = "sync_file.rs"]
mod file;
#[path = "sync_store.rs"]
mod store;
#[path = "sync_preferences.rs"]
mod preferences;
#[cfg(test)]
#[path = "sync_tests.rs"]
mod tests;

use super::{compare_source, dns, feeds, Comparison, Dashboard, Draft, Message, Page, Pins, ProxyRuntime, Review, Scope, Source};
use cn_sync::{
    backend::{webpki_roots, Etag, RemoteVault, S3Client, SyncError, WebDavAuth, WebDavClient},
    profile::{sync, Action, Settings, Status},
};
use iced::Task;
use sha2::{Digest, Sha256};
use std::{cell::Cell, fmt, path::PathBuf, sync::{atomic::{AtomicBool, Ordering}, Arc}};
use store::{Snapshot, Store, PROFILE};
use zeroize::Zeroize;

const STALE: &str = "来源、会话或同步副本已变化。请重新载入并审阅，未更新本机基线。";
const INVALID: &str = "请选择有明确路由规则的 Clash YAML（最多 8 MiB），不能含内联凭据、节点网卡绑定或路由标记。";
const ADDRESS: &str = "请核对 HTTPS 目标和账户。地址不能含认证信息、查询或片段。";
const AUTH: &str = "无法认证，请核对账户、存储密钥和独立加密口令。";
const DENIED: &str = "存储服务拒绝访问。请核对账户和权限，重新填写凭据。若刚才推送，请先检查状态。";
const NETWORK: &str = "连接失败，未更新本机基线。推送可能已送达，请先检查状态再重试。";
const RECHECK_NETWORK: &str = "无法重新读取远端，未采用。请重新拉取并审阅。";
const REMOTE_CHANGED: &str = "远端版本已变化或被移除，未采用。请重新拉取并审阅。";
const FAILED: &str = "无法确认同步结果，请检查权限、配置和目标后重试。";
const CONFLICT: &str = "版本冲突，未覆盖。可对照远端；请另存本地编辑，不会自动合并或强推。";
const NO_COPY: &str = "此目标尚无对应的已确认副本。请核对目标或先拉取并确认。";

#[derive(Clone)]
pub(super) struct Field(pub String);

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("[redacted]") }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation { Inspect, Push, Pull, Compare, Reopen, Undo }

impl Operation {
    fn offline(self) -> bool { matches!(self, Self::Reopen | Self::Undo) }
    fn label(self) -> &'static str {
        match self {
            Self::Inspect => "检查状态", Self::Push => "推送当前原文", Self::Pull => "拉取并审阅",
            Self::Compare => "只读对照远端", Self::Reopen => "审阅本机副本", Self::Undo => "审阅离线回退",
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Provider {
    #[default]
    WebDav,
    S3,
    File,
}

#[derive(Clone, Default)]
struct Fields {
    values: [String; 8],
    provider: Provider,
    path_style: bool,
    #[cfg(test)]
    roots: Option<tokio_rustls::rustls::RootCertStore>,
}

impl Drop for Fields {
    fn drop(&mut self) { self.values.zeroize(); }
}

struct Target {
    id: String,
    label: String,
    settings: Settings,
}

struct Connection {
    vault: Box<dyn RemoteVault>,
    directory: Option<file::DirectoryId>,
}

impl Fields {
    fn clear_auth(&mut self) {
        for index in [1, 5, 6, 7] { self.values[index].zeroize(); }
    }

    fn change(&mut self, index: usize, value: String) {
        if self.values[index] == value { return; }
        // Includes both WebDAV username (1) and S3 Access Key ID (5).
        if index <= 5 { self.clear_auth(); }
        self.values[index].zeroize();
        self.values[index] = value;
    }

    fn target(&self) -> Result<Target, &'static str> {
        let [url, user, region, bucket, key, ..] = &self.values;
        if self.provider == Provider::File { return file::target(url); }
        let (url, user, region, bucket, key) = (url.trim(), user.trim(), region.trim(), bucket.trim(), key.trim());
        if self.values.iter().any(|v| v.len() > 8192 || v.chars().any(char::is_control))
            || url.contains(['@', '?', '#', '\\']) || url.chars().any(char::is_whitespace)
            || (!url.is_empty() && (!url.starts_with("https://") || url.starts_with("https:///")
                || reqwest::Url::parse(url).map_err(|_| ADDRESS)?.host().is_none())) { return Err(ADDRESS); }
        // Retain the destination IDs and opaque Settings written by the former
        // CLI adapter. The references are identifiers, not credential values.
        let mut args = vec![if self.provider == Provider::S3 { "s3" } else { "webdav" }];
        let (path, credential_ref, label) = if self.provider == Provider::S3 {
            if region.is_empty() || bucket.is_empty() || key.is_empty() || key.contains(['?', '#', '\\'])
                || !region.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                || !bucket.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
                return Err(ADDRESS);
            }
            args.extend(["--region", region, "--bucket", bucket, "--key", key]);
            if !url.is_empty() { args.extend(["--endpoint", url]); }
            if self.path_style { args.push("--path-style"); }
            let origin = if url.is_empty() { format!("https://s3.{region}.amazonaws.com") } else { url.to_owned() };
            let path = format!("{origin}/{bucket}/{key}");
            let label = format!("S3 · {region} · {path}");
            (path, "env:AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY", label)
        } else {
            if url.is_empty() || user.is_empty() || user.contains(':') { return Err(ADDRESS); }
            args.extend(["--target", url, "--username", user]);
            (url.to_owned(), "env:CN_WEBDAV_PASSWORD", format!("WebDAV · {url}"))
        };
        let mut hash = Sha256::new();
        for (i, part) in args.iter().enumerate() {
            if i > 0 { hash.update([0]); }
            hash.update(part.as_bytes());
        }
        Ok(Target { id: format!("{:x}", hash.finalize()), label,
            settings: Settings { provider: args[0].into(), path, enabled: true, credential_ref: credential_ref.into() } })
    }

    fn connect(&self, op: Operation) -> Result<Connection, &'static str> {
        let [url, user, region, bucket, key, id, secret, password] = &self.values;
        if !(1..=cn_sync::MAX_PASSWORD_LEN).contains(&password.len()) { return Err("请输入独立同步加密口令，最多 1024 字节。"); }
        if self.provider == Provider::File {
            let backup = file::Backup::open(url, op == Operation::Push)?;
            return Ok(Connection { directory: Some(backup.directory_id), vault: Box::new(backup) });
        }
        if secret.is_empty() { return Err(AUTH); }
        #[cfg(test)]
        let roots = self.roots.clone().unwrap_or_else(webpki_roots);
        #[cfg(not(test))]
        let roots = webpki_roots();
        let vault: Box<dyn RemoteVault> = if self.provider == Provider::S3 {
            let region = region.trim();
            let origin = if url.trim().is_empty() { format!("https://s3.{region}.amazonaws.com") } else { url.trim().to_owned() };
            let client = S3Client::with_roots(&origin, region, bucket.trim(), key.trim(), self.path_style,
                id.clone(), secret.clone(), roots).map_err(|_| ADDRESS)?;
            Box::new(client)
        } else {
            let auth = WebDavAuth::basic(user.trim(), secret).map_err(|_| AUTH)?;
            Box::new(WebDavClient::with_roots(url.trim(), Some(auth), roots).map_err(|_| ADDRESS)?)
        };
        Ok(Connection { vault, directory: None })
    }
}

#[derive(Clone)]
struct Session {
    source: Source,
    builtin: bool,
    pins: Pins,
    runtime: Arc<ProxyRuntime>,
    generation: u64,
    settings: dns::Settings,
    settings_path: PathBuf,
    cancelled: Arc<AtomicBool>,
}

impl Session {
    fn matches(&self, source: &Source, runtime: &Arc<ProxyRuntime>, pins: &Pins, settings: &dns::Settings) -> bool {
        self.source.0 == source.0 && Arc::ptr_eq(&self.source.1, &source.1) && Arc::ptr_eq(&self.runtime, runtime)
            && self.generation == runtime.policy_generation() && self.pins.scope == pins.scope && &self.settings == settings
    }

    fn check(&self) -> Result<(), &'static str> {
        if self.cancelled.load(Ordering::Acquire) { return Err(STALE); }
        self.pins.scope.check_source(&self.source.1)?;
        self.pins.check_current()?;
        if self.runtime.policy_generation() != self.generation || dns::Settings::read(&self.settings_path)? != self.settings {
            return Err(STALE);
        }
        Ok(())
    }
}

struct Transaction {
    session: Session,
    store: Store,
    before: Snapshot,
    op: Operation,
    target: Target,
}

// The core checks the scratch file for races. Also check the actual source
// and baseline after GET, immediately before authorizing a conditional PUT.
struct Checked<'a> {
    remote: &'a dyn RemoteVault,
    tx: &'a Transaction,
    pulled: Cell<Option<(Etag, [u8; 32])>>,
}

impl RemoteVault for Checked<'_> {
    fn get(&self) -> Result<Option<(Vec<u8>, Etag)>, SyncError> {
        let reply = self.remote.get()?;
        if self.tx.op == Operation::Pull {
            self.pulled.set(reply.as_ref().map(|(bytes, tag)| (tag.clone(), Sha256::digest(bytes).into())));
        }
        Ok(reply)
    }
    fn put(&self, bytes: &[u8], expected: Option<Etag>) -> Result<Etag, SyncError> {
        self.tx.check().map_err(|_| SyncError::InvalidState)?;
        self.remote.put(bytes, expected)
    }
}

pub(super) struct Candidate {
    tx: Transaction,
    next: Snapshot,
    pulled: Option<(Etag, [u8; 32])>,
}

pub(super) enum Outcome {
    Note(&'static str),
    StagedPush(Arc<Candidate>, Arc<tempfile::TempDir>),
    Preview(Arc<Candidate>, Review, Arc<Report>),
}

fn failure(error: SyncError) -> &'static str {
    match error {
        SyncError::Conflict => CONFLICT,
        SyncError::Unauthorized => DENIED,
        SyncError::Vault(_) => "无法验证远端备份，请核对独立加密口令和文件完整性。",
        SyncError::Io | SyncError::HttpStatus(408 | 429 | 500..=599) => NETWORK,
        SyncError::InvalidState => STALE,
        SyncError::InvalidProfile => INVALID,
        SyncError::NotFound => "远端没有可拉取的对象，请核对目标。",
        SyncError::Unversioned => "远端没有可靠的版本标记，已停止同步。",
        _ => FAILED,
    }
}

impl Transaction {
    fn open(session: Session, target: Target, op: Operation) -> Result<Self, &'static str> {
        let root = session.settings_path.parent().ok_or(FAILED)?;
        let store = Store::open(root, &target)?;
        let before = store.snapshot()?;
        if session.source.0 != "clash" || (session.builtin && op == Operation::Push) { return Err(INVALID); }
        if matches!(op, Operation::Push | Operation::Pull) {
            feeds::explicit_rules(&session.source.1).map_err(|_| INVALID)?;
        }
        if session.pins.scope == store.scope && before.current.as_ref() != Some(&session.source.1) { return Err(STALE); }
        session.check()?;
        Ok(Self { session, store, before, op, target })
    }

    fn check(&self) -> Result<(), &'static str> {
        self.session.check()?;
        if self.store.snapshot()? != self.before { return Err(STALE); }
        Ok(())
    }

    fn offline(self) -> Result<Outcome, &'static str> {
        let baseline = self.before.baseline.clone().ok_or(NO_COPY)?;
        let next = match self.op {
            Operation::Reopen => self.before.clone(),
            Operation::Undo => {
                let previous = self.before.previous.clone().ok_or(NO_COPY)?;
                self.before.next(previous, baseline, self.before.current.clone())
            }
            _ => return Err(FAILED),
        };
        Candidate { tx: self, next, pulled: None }.preview()
    }

    fn transfer(self, remote: &dyn RemoteVault, password: &[u8]) -> Result<Outcome, &'static str> {
        let selected = if self.session.builtin { self.before.current.as_ref() } else { Some(&self.session.source.1) };
        let action = match self.op {
            Operation::Push => Action::Push,
            Operation::Pull | Operation::Compare => Action::Pull,
            Operation::Inspect => Action::Inspect,
            _ => return Err(FAILED),
        };
        // Standalone backups never update an existing object. A restore is
        // explicitly reviewed, even when it differs from the current session.
        let file = self.target.settings.provider == "file";
        let scratch = if file {
            self.store.scratch(selected.filter(|_| self.op == Operation::Push), None)?
        } else if self.op == Operation::Compare { self.store.scratch(None, None)? }
            else { self.store.scratch(selected, self.before.baseline.as_ref())? };
        let checked = Checked { remote, tx: &self, pulled: Cell::new(None) };
        let result = sync(&checked, &scratch.path().join(PROFILE), self.target.settings.clone(),
            password, action).map_err(|error| if file { file::failure(error) } else { failure(error) })?;
        let pulled = checked.pulled.into_inner();
        self.check()?;
        if file && self.op == Operation::Push {
            return match result {
                Status::Pushed => Ok(Outcome::Note(file::SAVED)),
                Status::Conflict => Err(file::EXISTS),
                _ => Err(file::IO),
            };
        }
        match result {
            Status::Conflict => return Ok(Outcome::Note(CONFLICT)),
            Status::LocalChanged => return Ok(Outcome::Note("本地有更改，远端未变。")),
            Status::RemoteChanged => return Ok(Outcome::Note("远端有更改，请拉取并审阅。")),
            Status::Unchanged if self.op == Operation::Inspect => return Ok(Outcome::Note("本地与远端无差异。")),
            Status::Pushed | Status::Unchanged | Status::Pulled => (),
        }
        let (bytes, state) = Store::candidate(&scratch)?;
        if self.op == Operation::Push && bytes != self.session.source.1 { return Err(STALE); }
        let prior = if self.op == Operation::Push || bytes == self.session.source.1 { self.before.current.clone() }
            else { Some(selected.unwrap_or(&self.session.source.1).clone()) };
        let next = self.before.next(bytes, state, prior);
        if self.op == Operation::Push {
            let stage = Arc::new(self.store.prepare(&next)?);
            return Ok(Outcome::StagedPush(Arc::new(Candidate { tx: self, next, pulled: None }), stage));
        }
        Candidate { tx: self, next, pulled }.preview()
    }
}

pub(super) struct Report {
    destination: String,
    effective: String,
    current: Summary,
    saved: Option<Summary>,
    details: String,
}

struct Summary {
    routing: String,
    rules: String,
    inventory: String,
    settings: String,
}

impl Summary {
    fn setting<'a>(key: &str, value: &'a str) -> &'a str {
        match (key, value) {
            ("log-level", v) => dns::log_level_label(v),
            (_, "true") => "开启", (_, "false") => "关闭",
            (_, "fake-ip") => "Fake-IP", (_, "redir-host") => "Redir-Host",
            (_, v) => v,
        }
    }

    fn describe(diff: &Comparison) -> Result<Self, &'static str> {
        use std::fmt::Write;
        let data = &diff.changes;
        let old = data["old_mode"].as_str().ok_or(INVALID)?;
        let new = data["new_mode"].as_str().ok_or(INVALID)?;
        let routing = format!("原文模式：{} → {}", super::mode_label(old), super::mode_label(new));
        let mut inventory = String::new();
        for (key, label) in [("nodes", "节点"), ("groups", "\n策略组")] {
            let count = |field: &str| data[key][field].as_array().map(Vec::len).ok_or(INVALID);
            let _ = write!(inventory, "{label}：新增 {} / 移除 {} / 修改 {}", count("added")?, count("removed")?, count("changed")?);
        }
        let rules = &data["rules"];
        // The line lists are capped: they establish whether an edit occurred,
        // never how many rules changed.
        let edited = ["added_lines", "removed_lines"].iter().any(|key| rules[*key].as_array().is_some_and(|v| !v.is_empty()));
        let status = if rules["equal"] == true { "未变" }
            else if rules["order_changed"] != true { "内容有变" }
            else if edited { "内容与顺序有变" } else { "顺序有变" };
        let rules = format!("规则：{} → {} 条 / {status}", rules["old_count"].as_u64().ok_or(INVALID)?,
                            rules["new_count"].as_u64().ok_or(INVALID)?);
        let mut settings = if data["old_profile_id"] != data["new_profile_id"] {
            String::from("原文指纹不同，注释等差异未逐项列出。")
        } else { String::from("原文指纹相同。") };
        if let Some(changes) = data["setting_changes"].as_object() {
            for (key, pair) in changes {
                let _ = write!(settings, "\n{}：{} → {}", super::field_label(key),
                    Self::setting(key, pair[0].as_str().ok_or(INVALID)?), Self::setting(key, pair[1].as_str().ok_or(INVALID)?));
            }
        }
        Ok(Self { routing, rules, inventory, settings })
    }
}

impl Candidate {
    fn preview(self) -> Result<Outcome, &'static str> {
        let bytes = self.next.current.clone().ok_or(NO_COPY)?;
        feeds::explicit_rules(&bytes).map_err(|_| INVALID)?;
        let session = &self.tx.session;
        let (config, ir) = session.settings.compose("clash", &bytes)?;
        let pins = Pins::review(self.tx.store.scope.clone(), &ir)?;
        let (source, current) = compare_source(&session.source, "clash", bytes, String::new()).map_err(|_| INVALID)?;
        let flag = |on| if on { "开启" } else { "关闭" };
        let effective = format!("本机预览：{} / 端口 {} / {}\nDNS {} / AAAA {} / {}\n节点 IPv6 {} / 单标签排除 {}",
            super::mode_label(cn_client::routing_mode_slug(ir.mode)), config.port, config.readback["allow-lan"],
            flag(ir.dns.enable), flag(ir.dns.ipv6), if ir.dns.fake_ip_enabled { "Fake-IP" } else { "Redir-Host" },
            flag(ir.ipv6), flag(ir.dns.exclude_simple_hostnames));
        // Format once on the worker. Expanding a large diff never serializes
        // JSON on the window thread or duplicates it for the next frame.
        use std::fmt::Write;
        let target = &self.tx.target;
        let destination = if target.settings.provider == "file" {
            format!("加密文件 / {}", &target.id[..12])
        } else {
            let host = target.settings.path.strip_prefix("https://").ok_or(ADDRESS)?.split('/').next().ok_or(ADDRESS)?;
            let service = if target.settings.provider == "s3" { "S3" } else { "WebDAV" };
            format!("{service} / {host} / {}", &target.id[..12])
        };
        let mut details = format!("{}\n当前会话 SHA256 {}\n候选 SHA256 {}\n{current}", target.label,
            current.changes["old_profile_id"].as_str().ok_or(INVALID)?, current.changes["new_profile_id"].as_str().ok_or(INVALID)?);
        let current = Summary::describe(&current)?;
        let saved = if let Some(local) = self.tx.before.current.as_ref().filter(|v| session.builtin && *v != &session.source.1) {
            let (_, copy) = compare_source(&("clash", local.clone()), "clash", source.1.clone(), String::new())
                .map_err(|_| INVALID)?;
            let _ = write!(details, "\n本机副本 SHA256 {} → 候选\n{copy}", copy.changes["old_profile_id"].as_str().ok_or(INVALID)?);
            Some(Summary::describe(&copy)?)
        } else { None };
        let report = Arc::new(Report { destination, effective, current, saved, details });
        Ok(Outcome::Preview(Arc::new(self), Review { source, pins, pending_save: false }, report))
    }

    fn authorize(&self, review: &Review) -> Result<(), &'static str> {
        if !matches!(self.tx.op, Operation::Pull | Operation::Undo | Operation::Reopen)
            || review.pins.scope != self.tx.store.scope || review.source.0 != "clash"
            || !Arc::ptr_eq(&review.source.1, self.next.current.as_ref().ok_or(STALE)?) { return Err(STALE); }
        review.pins.check_current()
    }

    fn prepare(&self, review: &Review, remote: Option<&dyn RemoteVault>) -> Result<Prepared, &'static str> {
        self.authorize(review)?;
        self.tx.check()?;
        let session = &self.tx.session;
        let (config, ir) = session.settings.compose("clash", &review.source.1)?;
        let choices = review.pins.for_review(&session.pins, &session.runtime, &ir)?;
        let runtime = dns::local_runtime(&ir)?;
        dns::Settings::restore_pins(&runtime, &choices)?;
        if runtime.routing_mode() != ir.mode || runtime.manual_selections() != choices { return Err(FAILED); }
        if self.tx.op == Operation::Pull {
            // Compare exactly the ciphertext authenticated by the original pull. A
            // provider can reuse an ETag, or advance it without changing the bytes.
            let (tag, digest) = self.pulled.as_ref().ok_or(STALE)?;
            if session.cancelled.load(Ordering::Acquire) { return Err(STALE); }
            let file = self.tx.target.settings.provider == "file";
            let latest = remote.ok_or(STALE)?.get().map_err(|error| {
                if file { return file::failure(error); }
                match failure(error) {
                    NETWORK => RECHECK_NETWORK,
                    note => note,
                }
            })?;
            let changed = if file { file::CHANGED } else { REMOTE_CHANGED };
            let (bytes, revision) = latest.ok_or(changed)?;
            if revision != *tag || Sha256::digest(&bytes)[..] != digest[..] { return Err(changed); }
            if session.cancelled.load(Ordering::Acquire) { return Err(STALE); }
        }
        let stage = if self.tx.op == Operation::Reopen { None } else { Some(self.tx.store.prepare(&self.next)?) };
        Ok(Prepared { replacement: dns::Replacement { runtime, config, settings: session.settings.clone() }, stage })
    }

    fn commit(&self, review: &Review, prepared: &Prepared) -> Result<(), &'static str> {
        self.authorize(review)?;
        if self.tx.op == Operation::Reopen { return self.tx.check(); }
        self.tx.store.publish(&self.tx.before, &self.next, prepared.stage.as_ref().ok_or(STALE)?, || {
            self.tx.session.check()?;
            review.pins.check_current()
        })
    }
}

pub(super) struct Prepared {
    replacement: dns::Replacement,
    stage: Option<tempfile::TempDir>,
}

#[derive(Clone)]
pub(super) enum Event {
    Input(usize, Field), Provider(Provider), PathStyle(bool), Clear,
    Start(Operation), Retry,
    Preferences(preferences::Event),
    Finished(Arc<()>, Result<Arc<Outcome>, &'static str>),
    Details(Arc<()>), Confirm(Arc<()>), Prepared(Arc<()>, Result<Arc<Prepared>, &'static str>),
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("ProfileSync") }
}

struct Inspection {
    nonce: Arc<()>,
    candidate: Arc<Candidate>,
    report: Arc<Report>,
    expanded: bool,
}

#[derive(Default)]
pub(super) struct Form {
    fields: Fields,
    builtin: bool,
    generated: bool,
    note: &'static str,
    retry: Option<Operation>,
    pending: Option<(Arc<()>, Operation)>,
    cancelled: Arc<AtomicBool>,
    review: Option<Inspection>,
    preferences: preferences::Form,
}

impl Form {
    pub fn new(builtin: bool) -> Self { Self { builtin, ..Self::default() } }
    pub fn reviewing(&self) -> bool { self.review.is_some() }
    pub fn choosing_preferences(&self) -> bool { self.preferences.open }
    pub fn cancel_review(&mut self) {
        if self.review.take().is_some() { self.note = "已取消，保留本地和原同步基线。"; }
    }
    pub fn applied(&mut self, draft: Option<&Draft>) {
        self.preferences = preferences::Form::default();
        self.builtin = false;
        self.generated = matches!(draft, Some(Draft::Modules(_))) || (draft.is_some() && self.generated);
        self.retry = None;
        self.note = "";
    }
    fn reviewed(&self, nonce: &Arc<()>, review: &Review) -> Result<Arc<Candidate>, &'static str> {
        let active = self.review.as_ref().ok_or(STALE)?;
        if !Arc::ptr_eq(&active.nonce, nonce) { return Err(STALE); }
        active.candidate.authorize(review)?;
        Ok(active.candidate.clone())
    }
    fn failed(&mut self, note: &'static str, op: Operation) {
        if note == DENIED { self.fields.clear_auth(); }
        self.note = note;
        self.retry = match note {
            NETWORK => Some(op),
            RECHECK_NETWORK => Some(Operation::Pull),
            _ => None,
        };
    }
    fn finish(&mut self, nonce: &Arc<()>, result: Result<Arc<Outcome>, &'static str>) -> Option<Arc<Outcome>> {
        let (token, op) = self.pending.as_ref()?;
        if !Arc::ptr_eq(token, nonce) { return None; }
        let op = *op;
        self.pending = None;
        match result {
            Err(note) => { self.failed(note, op); None }
            Ok(reply) => Some(reply),
        }
    }
}

async fn worker<T: Send + Sync + 'static>(work: impl FnOnce() -> Result<T, &'static str> + Send + 'static)
    -> Result<Arc<T>, &'static str>
{
    // RemoteVault builds a private runtime, including for retries. A Tokio
    // blocking task still has an entered runtime, so use a plain worker.
    let (send, recv) = tokio::sync::oneshot::channel();
    std::thread::Builder::new().spawn(move || {
        let _ = send.send(work().map(Arc::new));
    }).map_err(|_| FAILED)?;
    recv.await.map_err(|_| FAILED)?
}

async fn run(session: Session, fields: Fields, op: Operation) -> Result<Arc<Outcome>, &'static str> {
    worker(move || {
        let tx = Transaction::open(session, fields.target()?, op)?;
        if op.offline() { return tx.offline(); }
        tx.transfer(&*fields.connect(op)?.vault, fields.values[7].as_bytes())
    }).await
}

#[path = "sync_ui.rs"]
mod ui;
