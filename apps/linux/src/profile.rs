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
