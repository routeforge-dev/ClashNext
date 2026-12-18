use cn_dataplane::{controller::{ModeStoreError as Error, SelectionStore}, runtime::ProxyRuntime};
use ring::digest::{digest, SHA256};
use std::{collections::BTreeMap, fs, io::{self, Read, Write}, path::{Path, PathBuf}, sync::Arc};

const LIMIT: usize = 65536;
struct Store { path: PathBuf, profile: PathBuf, scope: String }

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("SelectionStore") }
}

fn hash(bytes: &[u8]) -> String {
    hex_digest(digest(&SHA256, bytes))
}

fn hex_digest(value: ring::digest::Digest) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(64);
    for byte in value.as_ref() { write!(text, "{byte:02x}").unwrap(); }
    text
}

impl Store {
    fn read(&self, runtime: &ProxyRuntime) -> Result<(BTreeMap<String, String>, String), Error> {
        let mut data = Vec::new();
        let entries = match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Ok(meta) if meta.is_file() && meta.len() <= LIMIT as u64 => {
                fs::File::open(&self.path).and_then(|f| f.take(LIMIT as u64 + 1).read_to_end(&mut data))
                    .map_err(|_| Error::Unavailable)?;
                if data.len() > LIMIT { return Err(Error::Unavailable); }
                let fields: BTreeMap<String, String> = serde_json::from_slice(&data).map_err(|_| Error::Unavailable)?;
                if serde_json::to_vec(&fields).map_err(|_| Error::Unavailable)? != data { return Err(Error::Unavailable); }
                fields
            }
            _ => return Err(Error::Unavailable),
        };
        let source = super::profile_bytes(&self.profile).map_err(|_| Error::Unavailable)?;
        let token = hash(format!("{}:{}:{}:{}", self.scope, runtime.policy_generation(), hash(&source), hash(&data)).as_bytes());
        Ok((entries, token))
    }
}

impl SelectionStore for Store {
    fn revision(&self, runtime: &ProxyRuntime) -> Result<String, Error> { self.read(runtime).map(|(_, token)| token) }

    fn save(&self, runtime: &ProxyRuntime, group: &str, member: &str, expected: &str) -> Result<String, Error> {
        let _lock = cn_client::runtime_config::lock_settings(&self.path, Some(&self.profile)).map_err(|_| Error::Conflict)?;
        let (mut entries, token) = self.read(runtime)?;
        if token != expected { return Err(Error::Conflict); }
        entries.insert(group.into(), member.into());
        let data = serde_json::to_vec(&entries).map_err(|_| Error::Unavailable)?;
        if data.len() > LIMIT { return Err(Error::Unavailable); }
        let mut tmp = tempfile::NamedTempFile::new_in(self.path.parent().ok_or(Error::Unavailable)?)
            .map_err(|_| Error::Unavailable)?;
        tmp.write_all(&data).and_then(|_| tmp.as_file().sync_all()).map_err(|_| Error::Unavailable)?;
        runtime.select_group_with_commit(group, member, || -> Result<(), Error> {
            if self.revision(runtime)? != expected { return Err(Error::Conflict); }
            tmp.persist(&self.path).map_err(|_| Error::Unavailable)?;
            Ok(())
        })?;
        let (saved, revision) = self.read(runtime)?;
        if saved != entries { return Err(Error::Conflict); }
        Ok(revision)
    }
}

fn scoped(state: &Path, profile: &Path, id: &str) -> io::Result<Store> {
    if id.trim().is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
        return Err(io::Error::other("invalid subscription identifier"));
    }
    let scope = hash(id.as_bytes());
    let path = fs::canonicalize(state)?.join(format!("selection-{scope}.json"));
    let profile = fs::canonicalize(profile)?;
    if path == profile { return Err(io::Error::other("selection file conflicts with source")); }
    Ok(Store { path, profile, scope })
}

fn remove(store: &Store) -> io::Result<()> {
    match fs::symlink_metadata(&store.path) {
        Ok(meta) if meta.is_file() => fs::remove_file(&store.path),
        Ok(_) => Err(io::Error::other("invalid selection file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn clear_offline(state: &Path, profile: &Path, id: &str, expected: Option<&str>) -> io::Result<String> {
    let store = scoped(state, profile, id)?;
    let _lock = cn_client::runtime_config::lock_settings(&store.path, Some(&store.profile)).map_err(io::Error::other)?;
    // Hash raw bytes so users can recover even when the saved JSON is damaged.
    let saved = match fs::symlink_metadata(&store.path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::from("absent"),
        Ok(meta) if meta.is_file() => {
            let mut file = fs::File::open(&store.path)?;
            let mut digest = ring::digest::Context::new(&SHA256);
            let mut buf = [0; 8192];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 { break; }
                digest.update(&buf[..n]);
            }
            hex_digest(digest.finish())
        }
        _ => return Err(io::Error::other("invalid selection file")),
    };
    let source = super::profile_bytes(&store.profile).map_err(|_| io::Error::other("invalid source"))?;
    let revision = hash(format!("clear:{}:{}:{saved}", store.scope, hash(&source)).as_bytes());
    if let Some(token) = expected {
        if token != revision { return Err(io::Error::other("selection conflict")); }
        remove(&store)?;
    }
    Ok(revision)
}

pub(crate) fn open(state: &Path, profile: &Path, id: &str, runtime: &ProxyRuntime, clear: bool)
    -> io::Result<Arc<dyn SelectionStore>> {
    let store = scoped(state, profile, id)?;
    let _lock = cn_client::runtime_config::lock_settings(&store.path, Some(&store.profile)).map_err(io::Error::other)?;
    if clear {
        remove(&store)?;
    } else {
        let (entries, _) = store.read(runtime).map_err(|_| io::Error::other("invalid saved selections"))?;
        for (group, member) in entries {
            runtime.select_group(&group, &member).map_err(|_| io::Error::other(
                "saved selection is unavailable; review the profile or explicitly clear saved selections"))?;
        }
    }
    Ok(Arc::new(store))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_clear_preserves_other_subscriptions_and_source() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("profile.yaml");
        let text = "proxy-groups: [{name: Main, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,Main']\n";
        fs::write(&source, text).unwrap();
        let ir = cn_ir::clash::import_clash_yaml(text).unwrap();
        for id in ["a", "b"] {
            let engine = ProxyRuntime::from_profile(&ir).unwrap();
            let store = open(dir.path(), &source, id, &engine, false).unwrap();
            let token = store.revision(&engine).ok().unwrap();
            assert!(store.save(&engine, "Main", "REJECT", &token).is_ok());
        }
        let token = clear_offline(dir.path(), &source, "a", None).unwrap();
        assert!(clear_offline(dir.path(), &source, "b", Some(&token)).is_err());
        fs::write(&source, format!("# updated\n{text}")).unwrap();
        assert!(clear_offline(dir.path(), &source, "a", Some(&token)).is_err());
        fs::write(&source, text).unwrap();
        let path = scoped(dir.path(), &source, "a").unwrap().path;
        fs::write(&path, b"broken").unwrap();
        assert!(clear_offline(dir.path(), &source, "a", Some(&token)).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"broken");
        let latest = clear_offline(dir.path(), &source, "a", None).unwrap();
        clear_offline(dir.path(), &source, "a", Some(&latest)).unwrap();
        assert!(!path.exists());
        assert_eq!(fs::read_to_string(&source).unwrap(), text);
        for (id, expected) in [("a", "DIRECT"), ("b", "REJECT")] {
            let engine = ProxyRuntime::from_profile(&ir).unwrap();
            open(dir.path(), &source, id, &engine, false).unwrap();
            assert_eq!(engine.snapshot_v2(false)["groups"]["Main"]["now"], expected);
        }
    }

    #[test]
    fn unavailable_pin_blocks_start_until_its_scope_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("profile.yaml");
        let original = "proxy-groups:\n  - {name: Main, type: select, proxies: [DIRECT, REJECT]}\nrules: ['MATCH,Main']\n";
        let changed = original.replace("DIRECT, REJECT", "DIRECT");
        let runtime = |text: &str| ProxyRuntime::from_profile(&cn_ir::clash::import_clash_yaml(text).unwrap()).unwrap();
        fs::write(&source, original).unwrap();
        for id in ["first", "second"] {
            let engine = runtime(original);
            let store = open(dir.path(), &source, id, &engine, false).unwrap();
            let token = store.revision(&engine).ok().unwrap();
            assert!(store.save(&engine, "Main", "REJECT", &token).is_ok());
        }
        fs::write(&source, &changed).unwrap();
        for id in ["first", "second"] {
            assert!(open(dir.path(), &source, id, &runtime(&changed), false).is_err());
        }
        let cleared = runtime(&changed);
        open(dir.path(), &source, "first", &cleared, true).unwrap();
        assert!(open(dir.path(), &source, "second", &runtime(&changed), false).is_err());
        fs::write(&source, original).unwrap();
        for (id, expected) in [("first", "DIRECT"), ("second", "REJECT")] {
            let engine = runtime(original);
            open(dir.path(), &source, id, &engine, false).unwrap();
            assert_eq!(engine.snapshot_v2(false)["groups"]["Main"]["now"], expected);
        }
    }
}
