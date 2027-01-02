use cn_ir::{clash::import_clash_yaml, model::IrProfile, singbox, surge};
use cn_rules::Query;
use cn_client::profile_store::{Error as StoreError, ProfileStore};
use std::sync::Arc;
use std::{fs::File, io::Read, path::Path};

pub const DEFAULT: &[u8] = include_bytes!("../default.yaml");

#[derive(Clone)]
pub struct Managed {
    store: Arc<ProfileStore>,
    revision: String,
    saved: Arc<Vec<u8>>,
}

impl std::fmt::Debug for Managed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Managed") }
}

impl Managed {
    pub fn open(dir: &Path, revision: String) -> Result<(Self, Vec<u8>), &'static str> {
        let store = Arc::new(ProfileStore::open(dir).map_err(|_| "Invalid managed directory")?);
        let saved = store.saved().map_err(|_| "Invalid managed profile")?
            .ok_or("Missing managed profile")?;
        if saved.revision() != revision { return Err("Managed profile changed"); }
        let bytes = saved.bytes().to_vec();
        Ok((Self { store, revision, saved: Arc::new(bytes.clone()) }, bytes))
    }

    pub fn refreshed(mut self) -> Result<Self, &'static str> {
        let saved = self.store.saved().map_err(|_| "托管配置无效或无法读取，未开始编辑。")?
            .ok_or("托管配置已移除，未开始编辑。")?;
        if saved.revision() != self.revision {
            self.advance(saved.revision().to_owned(), Arc::new(saved.bytes().to_vec()));
        }
        Ok(self)
    }

    pub fn checkpoint(&self, ir: &IrProfile) -> Result<(), &'static str> {
        self.store.apply(&self.revision, |verified| verified == ir)
            .map_err(|_| "Cannot checkpoint managed profile")
    }

    pub fn commit(&self, bytes: &[u8], reload: impl FnOnce(&IrProfile) -> bool)
        -> Result<(String, Result<(), StoreError>), String>
    {
        let revision = self.store.save(Some(&self.revision), bytes).map_err(|err| match err {
            StoreError::Conflict => "托管文件已在外部变化，草稿未保存，也未覆盖外部内容。请放弃编辑后重新打开。",
            StoreError::Busy => "托管文件正在写入，请稍后重试。",
            _ => "保存失败，已保留草稿。",
        })?;
        let outcome = self.store.apply(&revision, reload);
        Ok((revision, outcome))
    }

    /// The durable checkpoint, read in one transaction with the saved revision.
    pub fn applied_revision(&self) -> Option<String> {
        self.store.revisions().ok().and_then(|(_, applied)| applied)
    }

    /// Restore only the checkpoint behind this session, not a newer writer's checkpoint.
    pub fn rollback(mut self, active: Arc<Vec<u8>>) -> Result<Self, &'static str> {
        let changed = "托管文件或恢复副本已变化，无法恢复。请关闭编辑后重新打开。";
        let failure = |error| match error {
            StoreError::Conflict => changed,
            StoreError::MissingCheckpoint => "没有上次生效的恢复副本，无法恢复。",
            StoreError::Busy => "托管文件正在写入，请稍后重试。",
            _ => "无法恢复托管配置，请检查文件和权限。",
        };
        let checkpoint = self.store.last_applied().map_err(failure)?
            .ok_or_else(|| failure(StoreError::MissingCheckpoint))?;
        if checkpoint.bytes() != active.as_slice() { return Err(changed); }
        let restored = self.store.rollback(&self.revision, checkpoint.revision()).map_err(failure)?;
        let unconfirmed = "无法回读确认恢复结果，请关闭编辑后重新打开。当前会话未变。";
        let (saved, applied) = self.store.revisions().map_err(|_| unconfirmed)?;
        if saved.as_ref() != Some(&restored) || applied.as_ref() != Some(&restored) {
            return Err(unconfirmed);
        }
        self.advance(restored, active);
        Ok(self)
    }

    pub fn saved_bytes(&self) -> Arc<Vec<u8>> { self.saved.clone() }

    pub fn advance(&mut self, revision: String, bytes: Arc<Vec<u8>>) {
        self.revision = revision;
        self.saved = bytes;
    }
}

pub fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = File::open(path).map_err(|_| "Cannot open profile")?;
    if !file
        .metadata()
        .map_err(|_| "Cannot stat profile")?
        .is_file()
    {
        return Err("Expected a regular profile file");
    }
    let mut bytes = Vec::new();
    file.take(cn_client::MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read profile")?;
    Ok(bytes)
}

pub fn format(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("json") => "singbox",
        Some("conf") => "surge",
        _ => "clash",
    }
}

pub fn parse(format: &str, bytes: &[u8]) -> Result<IrProfile, &'static str> {
    if bytes.len() > cn_client::MAX_PROFILE_BYTES {
        return Err("Profile exceeds 8 MiB");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Invalid profile encoding")?;
    match format {
        "clash" => import_clash_yaml(text),
        "surge" => surge::import_surge_conf(text),
        "singbox" => singbox::import_singbox_json(text),
        _ => return Err("Unsupported profile format"),
    }
    .map_err(|_| "Invalid profile")
}

// A missing first_line and an explicit null have different meanings. Keep the
// distinction at the JSON boundary and cross-check the two trimmed suffixes.
pub(crate) fn source_comparison(report: &serde_json::Value, same: bool) -> Option<String> {
    let range = report.get("source_range")?;
    let count = |key: &str| range.get(key)?.as_u64().filter(|&n| n <= cn_client::MAX_PROFILE_BYTES as u64);
    let (old, new) = (count("old_lines")?, count("new_lines")?);
    let (left, right) = (count("old_span")?, count("new_span")?);
    if old == 0 || new == 0 { return None; } // Empty profiles cannot yield a successful diff.
    let first = range.get("first_line")?;
    if first.is_null() {
        return (same && old == new && left == 0 && right == 0)
            .then(|| format!("原文对照：共 {old} 行，原文一致。"));
    }
    let first = first.as_u64()?;
    let prefix = first.checked_sub(1)?;
    if same || (left == 0 && right == 0)
        || old.checked_sub(prefix)?.checked_sub(left)? != new.checked_sub(prefix)?.checked_sub(right)? {
        return None;
    }
    Some(format!("原文对照：{old} → {new} 行 / 第 {first} 行起，范围 {left} → {right} 行"))
}

pub fn inspect(path: &Path, target: &str) -> Result<String, &'static str> {
    let bytes = read(path)?;
    let ip = target.parse().ok();
    let query = Query {
        domain: ip.is_none().then_some(target),
        destination: ip,
        network: Some("tcp"),
        ..Query::default()
    };
    let report = cn_client::inspect(format(path), &bytes, (!target.is_empty()).then_some(&query));
    serde_json::to_string_pretty(&report).map_err(|_| "Cannot display profile report")
}

pub(crate) mod modules {
    use super::{Arc, StoreError};
    use crate::pins::Scope;
    use cn_client::module_library::{remote_request, request, Response, REQUEST_LIMIT};
    use cn_dataplane::runtime::ProxyRuntime;
    use serde_json::{json, Value};

    const INVALID: &str = "请检查模块原文、参数、序号和大小，或确认内容是否有变化。";
    const CONFLICT: &str = "模块库或配置已改变，请重新读取并审阅。";
    const LIST: &[u8] = br#"{"op":"list"}"#;
    pub const URL_LIMIT: usize = 8192;
    pub const REMOTE_URL_ERROR: &str = "请输入规范的 HTTPS 公网域名地址（443 端口），不含凭据、查询或片段，最多 8192 字节。";
    const REMOTE_FAILED: &str = "无法下载或校验模块，请检查 HTTPS 地址、内容和参数，重新预览。";
    pub const URL_ERROR: &str = "请输入单个不含用户信息的 HTTP(S) 地址，最多 8192 字节。";
    const REWRITE_ERROR: &str = "无法检查重写，请核对已启用的模块并重新读取。";

    fn count_summary(counts: &Value) -> Option<String> {
        Some(format!("Map Local {} │ URL {} │ 头部 {} │ 正文 {}",
            counts["map_local"].as_u64()?, counts["url"].as_u64()?,
            counts["header"].as_u64()?, counts["body"].as_u64()?))
    }

    // Project only the protocol's numeric fields and known actions into UI text.
    fn rewrite_summary(report: &Value, test: bool) -> Option<String> {
        use std::fmt::Write;
        if report["status"] != "ok" || report["origin"] != "offline_profile" || report["applied"] != false {
            return None;
        }
        let mut summary = format!("已启用模块 {} │ {}", report["modules"].as_u64()?, count_summary(&report["counts"])?);
        if !test { return Some(summary); }
        let hit = &report["match"];
        let action = hit["action"].as_str()?;
        let label = match action {
            "map_local" => "命中本地映射（Map Local）",
            "redirect" => "命中重定向",
            "synthetic" => "命中合成响应",
            "retarget" => "命中 URL 改写",
            "ignored_retarget" => "命中但忽略 URL 改写",
            "forward" => "原址转发",
            _ => return None,
        };
        write!(summary, "\n{label}").ok()?;
        if action != "forward" {
            write!(summary, " │ 规则索引 {}", hit["index"].as_u64()?).ok()?;
        }
        if matches!(action, "map_local" | "redirect" | "synthetic") {
            write!(summary, " │ 状态码 {}", hit["status"].as_u64()?).ok()?;
        } else {
            let eligible = &hit["eligible"];
            write!(summary, "\n可匹配：请求头 {} │ 响应头 {} │ 响应正文 {}",
                eligible["request_headers"].as_array()?.len(), eligible["response_headers"].as_array()?.len(),
                eligible["response_bodies"].as_array()?.len()).ok()?;
        }
        Some(summary)
    }

    fn error(err: StoreError) -> &'static str {
        match err {
            StoreError::Conflict => CONFLICT,
            StoreError::Busy => "模块库正忙，请稍后重试。",
            StoreError::MissingCheckpoint => "没有可以回滚的模块记录。",
            StoreError::Io => "模块库读写失败，请检查权限。",
            StoreError::Rejected => "模块合成失败，请检查策略目标和 Hosts。",
            _ => INVALID,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Change {
        Add, Update(usize), RemoteAdd, RemoteUpdate(usize),
        Enable(usize, bool), Move(usize, usize), Remove(usize), Rollback, Render,
    }

    impl Change {
        pub fn label(self) -> String {
            match self {
                Self::Add => "导入模块（默认关闭）".into(),
                Self::Update(i) => format!("替换第 {} 项原文和参数", i + 1),
                Self::RemoteAdd => "远程添加（默认关闭）".into(),
                Self::RemoteUpdate(i) => format!("远程更新第 {} 项（保留启用状态）", i + 1),
                Self::Enable(i, on) => format!("{}第 {} 项", if on { "启用" } else { "停用" }, i + 1),
                Self::Move(i, to) => format!("从第 {} 项移到第 {} 项", i + 1, to + 1),
                Self::Remove(i) => format!("移除第 {} 项", i + 1),
                Self::Rollback => "回滚模块库".into(),
                Self::Render => "生成离线候选".into(),
            }
        }

        pub fn remote(self) -> bool {
            matches!(self, Self::RemoteAdd | Self::RemoteUpdate(_))
        }

        pub fn raw(self, source: &str, arguments: &str) -> Result<Vec<u8>, &'static str> {
            let pairs = || -> Result<Vec<(String, String)>, &'static str> {
                if arguments.len() > REQUEST_LIMIT { return Err(INVALID); }
                if arguments.trim().is_empty() { return Ok(vec![]); }
                serde_json::from_str(arguments).map_err(|_| "参数应为名称和值组成的 JSON 数组。")
            };
            let body = match self {
                Self::Add | Self::Update(_) => {
                    if source.len() > 1024 * 1024 { return Err(INVALID); }
                    if let Self::Update(index) = self {
                        json!({"op":"update", "index":index, "source":source, "arguments":pairs()?})
                    } else { json!({"op":"add", "source":source, "arguments":pairs()?}) }
                }
                Self::RemoteAdd | Self::RemoteUpdate(_) => {
                    // The shared downloader enforces canonical URLs and public DNS results.
                    if source.len() > URL_LIMIT || !source.starts_with("https://") || source.contains(['?', '#']) {
                        return Err(REMOTE_URL_ERROR);
                    }
                    if let Self::RemoteUpdate(index) = self {
                        json!({"op":"remote_update", "index":index, "url":source, "arguments":pairs()?})
                    } else { json!({"op":"remote_add", "url":source, "arguments":pairs()?}) }
                }
                Self::Enable(index, enabled) => json!({"op":"enable", "index":index, "enabled":enabled}),
                Self::Move(index, to) => json!({"op":"move", "index":index, "to":to}),
                Self::Remove(index) => json!({"op":"remove", "index":index}),
                Self::Rollback => json!({"op":"rollback"}),
                Self::Render => json!({"op":"render"}),
            };
            serde_json::to_vec(&body).map_err(|_| INVALID)
        }

        fn submit(self, dir: &std::path::Path, base: &[u8], raw: &[u8], revision: Option<&str>)
            -> Result<Response, &'static str>
        {
            if !self.remote() { return request(dir, base, raw, revision).map_err(error); }
            remote_request(dir, base, raw, revision).map_err(|err| match err {
                StoreError::Conflict => "远程内容、模块库或配置已变化，请重新读取并预览。",
                StoreError::Invalid => REMOTE_FAILED,
                other => error(other),
            })
        }
    }

    pub struct Library {
        pub scope: Arc<Scope>,
        pub base: Arc<Vec<u8>>,
        pub report: Value,
    }

    pub struct Review {
        pub library: Arc<Library>,
        pub change: Change,
        pub report: Value,
        raw: Vec<u8>,
    }

    impl std::fmt::Debug for Library {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("ModuleLibrary") }
    }

    impl std::fmt::Debug for Review {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("ModuleReview") }
    }

    #[derive(Clone)]
    pub enum Reply {
        Listed(Arc<Library>),
        Reviewed(Arc<Review>),
        Rendered(Arc<Review>, Arc<Vec<u8>>),
    }

    impl std::fmt::Debug for Reply {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("ModuleReply") }
    }

    impl Library {
        fn open(scope: Arc<Scope>, base: Arc<Vec<u8>>) -> Result<Self, &'static str> {
            let dir = scope.module_dir(&base)?;
            let report = request(&dir, &base, LIST, None).map_err(error)?.report;
            Ok(Self { scope, base, report })
        }

        pub fn load(scope: Arc<Scope>, base: Arc<Vec<u8>>) -> Result<Reply, &'static str> {
            Ok(Reply::Listed(Arc::new(Self::open(scope, base)?)))
        }

        fn checked_dir(&self) -> Result<std::path::PathBuf, &'static str> {
            let dir = self.scope.module_dir(&self.base)?;
            let current = request(&dir, &self.base, LIST, None).map_err(error)?;
            if current.report["revision"] != self.report["revision"] { return Err(CONFLICT); }
            Ok(dir)
        }

        fn inspect_rewrites(&self, url: Option<&str>) -> Result<Value, &'static str> {
            let raw = if let Some(url) = url {
                if url.is_empty() || url.len() > URL_LIMIT { return Err(URL_ERROR); }
                serde_json::to_vec(&json!({"op":"rewrite_test", "url":url})).map_err(|_| URL_ERROR)?
            } else {
                let revision = self.report["revision"].as_str().ok_or(CONFLICT)?;
                serde_json::to_vec(&json!({"op":"rewrite_inspect", "revision":revision})).map_err(|_| REWRITE_ERROR)?
            };
            let dir = self.scope.module_dir(&self.base)?;
            let response = request(&dir, &self.base, &raw, None).map_err(|err| match err {
                StoreError::Invalid if url.is_some() => "无法试匹配，请检查 HTTP(S) 地址、用户信息和已启用的重写规则。",
                StoreError::Invalid | StoreError::Rejected => REWRITE_ERROR,
                other => error(other),
            })?;
            // Only inspection checks the list revision in the same transaction.
            if url.is_some() { self.checked_dir()?; }
            Ok(response.report)
        }

        pub fn rewrite(&self, url: Option<&str>) -> Result<String, &'static str> {
            rewrite_summary(&self.inspect_rewrites(url)?, url.is_some()).ok_or(REWRITE_ERROR)
        }

        pub fn preview(self: Arc<Self>, change: Change, raw: Vec<u8>) -> Result<Reply, &'static str> {
            let dir = self.checked_dir()?;
            let report = change.submit(&dir, &self.base, &raw, None)?.report;
            // A download can outlive the displayed collection or source file.
            if change.remote() { self.checked_dir()?; }
            Ok(Reply::Reviewed(Arc::new(Review { library: self, change, report, raw })))
        }
    }

    const UNAVAILABLE: &str = "无法确认本地重写状态，请检查监听并刷新。";

    #[derive(Clone, Debug)]
    pub struct SessionStatus {
        pub enabled: bool,
        pub generation: u64,
        pub counts: String,
        pub hits: String,
    }

    impl SessionStatus {
        fn read(report: Value) -> Result<Self, &'static str> {
            match report["status"].as_str() {
                Some("ok") => (),
                Some("conflict") => return Err("会话、来源或模块库已变化，请重新审阅。"),
                Some("invalid") => return Err("重写未加载，请检查已启用模块和重写规则。"),
                _ => return Err(UNAVAILABLE),
            }
            let hits = &report["hits"];
            Ok(Self {
                enabled: report["enabled"].as_bool().ok_or(UNAVAILABLE)?,
                generation: report["generation"].as_u64().ok_or(UNAVAILABLE)?,
                counts: count_summary(&report["counts"]).ok_or(UNAVAILABLE)?,
                hits: format!("Map Local {} │ URL {} │ 请求头 {} │ 响应头 {} │ 响应正文 {}",
                    hits["map_local"].as_u64().ok_or(UNAVAILABLE)?, hits["url"].as_u64().ok_or(UNAVAILABLE)?,
                    hits["request_headers"].as_u64().ok_or(UNAVAILABLE)?, hits["response_headers"].as_u64().ok_or(UNAVAILABLE)?,
                    hits["response_body"].as_u64().ok_or(UNAVAILABLE)?),
            })
        }

        pub fn current(runtime: &ProxyRuntime) -> Result<Self, &'static str> {
            Self::read(runtime.local_rewrite(None, &[], br#"{"op":"status"}"#))
        }

        pub fn revoke(&self, runtime: &ProxyRuntime) -> Result<Self, &'static str> {
            let op = serde_json::to_vec(&json!({"op":"revoke", "generation":self.generation})).map_err(|_| UNAVAILABLE)?;
            Self::read(runtime.local_rewrite(None, &[], &op))
        }
    }

    #[derive(Debug)]
    pub struct SessionReview {
        library: Library,
        pub generation: u64,
        pub summary: String,
    }

    impl SessionReview {
        pub fn prepare(scope: Arc<Scope>, base: Arc<Vec<u8>>, generation: u64) -> Result<Arc<Self>, &'static str> {
            let library = Library::open(scope, base)?;
            let report = library.inspect_rewrites(None)?;
            let summary = rewrite_summary(&report, false).ok_or(REWRITE_ERROR)?;
            if ["map_local", "url", "header", "body"].iter().all(|key| report["counts"][*key] == 0) {
                return Err("已保存并启用的模块中没有重写规则。断开后可编辑本地模块。");
            }
            Ok(Arc::new(Self { library, generation, summary }))
        }

        pub fn activate(&self, runtime: &ProxyRuntime, scope: &Scope, source: &Arc<Vec<u8>>) -> Result<SessionStatus, &'static str> {
            if self.library.scope.as_ref() != scope || !Arc::ptr_eq(&self.library.base, source) { return Err(CONFLICT); }
            let dir = scope.module_dir(source)?;
            // The runtime checks the exact list revision under the module store lock.
            let revision = self.library.report["revision"].as_str().ok_or(CONFLICT)?;
            let op = serde_json::to_vec(&json!({"op":"activate", "generation":self.generation, "revision":revision}))
                .map_err(|_| UNAVAILABLE)?;
            SessionStatus::read(runtime.local_rewrite(Some(&dir), source, &op))
        }
    }

    impl Review {
        pub fn confirm(self: Arc<Self>) -> Result<Reply, &'static str> {
            let library = &self.library;
            let dir = if self.change.remote() { library.checked_dir()? } else { library.scope.module_dir(&library.base)? };
            let token = self.report["revision"].as_str().ok_or(INVALID)?;
            let result = self.change.submit(&dir, &library.base, &self.raw, Some(token))?;
            match result.profile {
                Some(text) => Ok(Reply::Rendered(self, Arc::new(text.into_bytes()))),
                None => Library::load(library.scope.clone(), library.base.clone()),
            }
        }

        pub fn check(&self, candidate: &[u8]) -> Result<(), &'static str> {
            if !matches!(self.change, Change::Render) { return Err(CONFLICT); }
            let library = &self.library;
            let dir = library.scope.module_dir(&library.base)?;
            let token = self.report["revision"].as_str().ok_or(INVALID)?;
            let result = request(&dir, &library.base, &self.raw, Some(token)).map_err(error)?;
            if result.profile.as_deref().map(str::as_bytes) != Some(candidate) { return Err(CONFLICT); }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_dataplane::runtime::ProxyRuntime;
    use cn_ir::model::RoutingMode;
    use serde_json::Value;

    #[test]
    fn managed_rejection_preserves_checkpoint_and_allows_corrected_retry() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(dir.path()).unwrap();
        let first = store.save(None, DEFAULT).unwrap();
        assert!(Managed::open(dir.path(), "stale".into()).is_err());
        let (mut doc, bytes) = Managed::open(dir.path(), first.clone()).unwrap();
        assert_eq!(bytes, DEFAULT);
        doc.checkpoint(&parse("clash", &bytes).unwrap()).unwrap();
        let (second, result) = doc.commit(b"mode: global", |_| false).unwrap();
        assert_eq!(result, Err(StoreError::Rejected));
        assert_eq!(store.last_applied().unwrap().unwrap().revision(), first);
        assert_eq!(store.saved().unwrap().unwrap().revision(), second);
        doc.advance(second, Arc::new(b"mode: global".to_vec()));
        assert_eq!(doc.saved_bytes().as_slice(), b"mode: global");
        let (third, result) = doc.commit(b"mode: direct", |ir| ir.mode == RoutingMode::Direct).unwrap();
        result.unwrap();
        assert_eq!(store.last_applied().unwrap().unwrap().revision(), third);
    }

    #[test]
    fn managed_rollback_refuses_replaced_save_checkpoint_and_missing_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(dir.path()).unwrap();
        let first = store.save(None, DEFAULT).unwrap();
        let (mut doc, bytes) = Managed::open(dir.path(), first.clone()).unwrap();
        let active = Arc::new(bytes);
        doc.checkpoint(&parse("clash", &active).unwrap()).unwrap();
        let rejected = Arc::new(b"mode: global".to_vec());
        let (pending, result) = doc.commit(&rejected, |_| false).unwrap();
        assert_eq!(result, Err(StoreError::Rejected));
        doc.advance(pending.clone(), rejected.clone());

        let external = store.save(Some(&pending), b"mode: direct").unwrap();
        assert!(doc.clone().rollback(active.clone()).is_err());
        assert_eq!(store.revisions().unwrap(), (Some(external.clone()), Some(first)));

        store.apply(&external, |_| true).unwrap();
        store.save(Some(&external), &rejected).unwrap();
        assert!(doc.clone().rollback(active.clone()).is_err());
        assert_eq!(store.revisions().unwrap(), (Some(pending.clone()), Some(external)));

        std::fs::remove_file(dir.path().join("last-applied.yaml")).unwrap();
        assert_eq!(doc.clone().rollback(active).unwrap_err(), "没有上次生效的恢复副本，无法恢复。");
        assert_eq!(store.revisions().unwrap(), (Some(pending), None));
        assert_eq!(doc.saved_bytes(), rejected);
    }

    #[test]
    fn reopening_editor_adopts_only_valid_replacements_without_rebasing_a_draft() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(dir.path()).unwrap();
        let first = store.save(None, DEFAULT).unwrap();
        let (draft, _) = Managed::open(dir.path(), first.clone()).unwrap();
        draft.checkpoint(&parse("clash", DEFAULT).unwrap()).unwrap();
        let next = store.save(Some(&first), b"mode: global").unwrap();
        let fresh = draft.clone().refreshed().unwrap();
        assert_eq!(fresh.saved_bytes().as_slice(), b"mode: global");
        assert_eq!(draft.saved_bytes().as_slice(), DEFAULT);
        assert!(draft.commit(b"mode: direct", |_| panic!()).is_err());
        assert_eq!(store.revisions().unwrap(), (Some(next), Some(first)));
        let (_, result) = fresh.commit(b"mode: direct", |ir| ir.mode == RoutingMode::Direct).unwrap();
        result.unwrap();
        let path = dir.path().join("profile.yaml");
        std::fs::write(&path, b"rules: [").unwrap();
        assert!(fresh.clone().refreshed().is_err());
        std::fs::remove_file(path).unwrap();
        assert!(fresh.refreshed().is_err());
    }

    #[test]
    fn external_changes_never_reach_reload_or_get_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(dir.path()).unwrap();
        let first = store.save(None, DEFAULT).unwrap();
        let (doc, bytes) = Managed::open(dir.path(), first.clone()).unwrap();
        assert!(doc.commit(b"rules: [", |_| panic!()).is_err());
        let next = store.save(Some(&first), b"mode: global").unwrap();
        assert!(doc.checkpoint(&parse("clash", &bytes).unwrap()).is_err());
        assert!(doc.commit(b"mode: direct", |_| panic!()).is_err());
        assert_eq!(store.saved().unwrap().unwrap().revision(), next);
        assert!(store.last_applied().unwrap().is_none());
    }

    #[tokio::test]
    async fn checking_disk_profile_does_not_change_live_selection_or_mode() {
        let runtime = ProxyRuntime::from_profile(&parse("clash", DEFAULT).unwrap()).unwrap();
        runtime.select_group("Local policy", "DIRECT").unwrap();
        runtime.set_routing_mode(RoutingMode::Direct);
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("default.yaml");
        let report: Value = serde_json::from_str(&inspect(&path, "example.test").unwrap()).unwrap();
        assert_eq!(report["origin"], "offline_profile");
        assert_eq!(report["decision"]["target"], "Local policy");
        let live = runtime.snapshot_v2_typed(false);
        assert_eq!(live.origin, "live_runtime");
        assert_eq!(live.mode, "direct");
        assert_eq!(live.groups["Local policy"].now, "DIRECT");
        assert!(live.connections.is_empty());
        let trace = runtime.trace_live("example.test", None, None, Some("tcp"), None, None);
        assert_eq!(trace["final_action"], "direct");
    }
}
