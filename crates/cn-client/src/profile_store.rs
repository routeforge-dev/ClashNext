//! Managed Clash documents in a caller-owned private directory. Cooperating writers
//! serialize on a stable lock file; an external editor must publish by atomic rename.
use crate::MAX_PROFILE_BYTES;
use cn_ir::{clash::import_clash_yaml, model::IrProfile};
use ring::digest::{digest, SHA256};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const SAVED: &str = "profile.yaml";
const APPLIED: &str = "last-applied.yaml";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Conflict,
    Busy,
    Io,
    Rejected,
    AppliedWithoutCheckpoint,
    AppliedWithExternalChange,
    MissingCheckpoint,
}

pub struct Snapshot {
    bytes: Vec<u8>,
    revision: String,
}

impl Snapshot {
    pub fn bytes(&self) -> &[u8] { &self.bytes }
    pub fn revision(&self) -> &str { &self.revision }

    fn parse(bytes: Vec<u8>) -> Result<Self, Error> {
        validate(&bytes)?;
        Ok(Self { revision: revision(&bytes), bytes })
    }
}

fn revision(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn validate(bytes: &[u8]) -> Result<IrProfile, Error> {
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_BYTES { return Err(Error::Invalid); }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    if text.trim().is_empty() { return Err(Error::Invalid); }
    import_clash_yaml(text).map_err(|_| Error::Invalid)
}

fn regular(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(Error::Invalid),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Io),
    }
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    if !regular(path)? { return Ok(None); }
    let mut bytes = Vec::new();
    File::open(path).map_err(|_| Error::Io)?.take(MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes).map_err(|_| Error::Io)?;
    if bytes.len() > MAX_PROFILE_BYTES { return Err(Error::Invalid); }
    Ok(Some(bytes))
}

/// The ranges enclose all changed lines, including comments and line endings.
/// No raw line or profile-controlled label crosses the comparison boundary.
#[derive(serde::Serialize)]
pub struct SourceReview {
    pub saved: String,
    pub last_applied: String,
    pub saved_lines: usize,
    pub applied_lines: usize,
    pub first_line: Option<usize>,
    pub saved_span: usize,
    pub applied_span: usize,
    pub saved_nodes: usize,
    pub applied_nodes: usize,
    pub saved_groups: usize,
    pub applied_groups: usize,
    pub saved_rules: usize,
    pub applied_rules: usize,
    pub settings_changed: bool,
    pub nodes_changed: bool,
    pub groups_changed: bool,
    pub rules_changed: bool,
    pub providers_changed: bool,
}

pub struct ProfileStore(PathBuf);

struct ProfileLock(File);

impl Drop for ProfileLock {
    fn drop(&mut self) {
        // A concurrent fork may retain the open file description until exec.
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

impl ProfileStore {
    pub fn open(directory: &Path) -> Result<Self, Error> {
        if !directory.is_absolute() || !fs::symlink_metadata(directory).is_ok_and(|m| m.is_dir()) {
            return Err(Error::Invalid);
        }
        Ok(Self(directory.to_owned()))
    }

    fn lock(&self) -> Result<ProfileLock, Error> {
        let path = self.0.join("profile.lock");
        regular(&path)?;
        let file = OpenOptions::new().create(true).truncate(false).read(true).write(true)
            .open(path).map_err(|_| Error::Io)?;
        fs2::FileExt::try_lock_exclusive(&file).map_err(|_| Error::Busy)?;
        Ok(ProfileLock(file))
    }

    fn stage(&self, bytes: &[u8]) -> Result<NamedTempFile, Error> {
        let mut tmp = NamedTempFile::new_in(&self.0).map_err(|_| Error::Io)?;
        tmp.write_all(bytes).and_then(|_| tmp.as_file().sync_all()).map_err(|_| Error::Io)?;
        Ok(tmp)
    }

    pub fn saved(&self) -> Result<Option<Snapshot>, Error> {
        read(&self.0.join(SAVED))?.map(Snapshot::parse).transpose()
    }

    pub fn last_applied(&self) -> Result<Option<Snapshot>, Error> {
        read(&self.0.join(APPLIED))?.map(Snapshot::parse).transpose()
    }

    pub fn review_sources(&self) -> Result<SourceReview, Error> {
        let (pending, checkpoint) = {
            let _lock = self.lock()?;
            (read(&self.0.join(SAVED))?.ok_or(Error::Invalid)?,
             read(&self.0.join(APPLIED))?.ok_or(Error::MissingCheckpoint)?)
        };
        let mut a = validate(&pending)?;
        let mut b = validate(&checkpoint)?;
        let left = pending.split_inclusive(|c| *c == b'\n');
        let right = checkpoint.split_inclusive(|c| *c == b'\n');
        let saved_lines = left.clone().count();
        let applied_lines = right.clone().count();
        let prefix = left.clone().zip(right.clone()).take_while(|(a,b)| a == b).count();
        let suffix = left.rev().zip(right.rev()).take(saved_lines.min(applied_lines) - prefix)
            .take_while(|(a,b)| a == b).count();
        let review = SourceReview {
            saved: revision(&pending), last_applied: revision(&checkpoint), saved_lines, applied_lines,
            first_line: (saved_lines != prefix || applied_lines != prefix).then_some(prefix + 1),
            saved_span: saved_lines - prefix - suffix, applied_span: applied_lines - prefix - suffix,
            saved_nodes: a.nodes.len(), applied_nodes: b.nodes.len(),
            saved_groups: a.groups.len(), applied_groups: b.groups.len(),
            saved_rules: a.rules.len(), applied_rules: b.rules.len(),
            nodes_changed: std::mem::take(&mut a.nodes) != std::mem::take(&mut b.nodes),
            groups_changed: std::mem::take(&mut a.groups) != std::mem::take(&mut b.groups),
            rules_changed: std::mem::take(&mut a.rules) != std::mem::take(&mut b.rules),
            providers_changed: (std::mem::take(&mut a.rule_providers), std::mem::take(&mut a.proxy_providers))
                != (std::mem::take(&mut b.rule_providers), std::mem::take(&mut b.proxy_providers)),
            settings_changed: a != b,
        };
        Ok(review)
    }

    /// Read both durable revisions in one transaction with cooperating writers.
    pub fn revisions(&self) -> Result<(Option<String>, Option<String>), Error> {
        let _lock = self.lock()?;
        let saved = self.saved()?.map(|snapshot| snapshot.revision);
        let applied = self.last_applied()?.map(|snapshot| snapshot.revision);
        Ok((saved, applied))
    }

    /// Export a validated checkpoint into a new file beside the managed profile.
    /// This remains usable when the live document is missing or no longer parses.
    pub fn recover_copy(&self) -> Result<(PathBuf, String), Error> {
        let _lock = self.lock()?;
        let snapshot = self.last_applied()?.ok_or(Error::MissingCheckpoint)?;
        let path = self.0.join(format!("recovered-{}.yaml", snapshot.revision()));
        self.stage(snapshot.bytes())?.persist_noclobber(&path).map_err(|e| {
            match e.error.kind() {
                ErrorKind::AlreadyExists => Error::Conflict,
                _ => Error::Io,
            }
        })?;
        Ok((path, snapshot.revision))
    }

    /// `None` is create-only. Never overwrite an imported source document.
    pub fn save(&self, expected: Option<&str>, bytes: &[u8]) -> Result<String, Error> {
        validate(bytes)?;
        let lock = self.lock()?;
        self.save_locked(&lock, expected, bytes)
    }

    /// Discard a reviewed pending save, never a newer document or checkpoint.
    pub fn rollback(&self, expected: &str, expected_applied: &str) -> Result<String, Error> {
        let lock = self.lock()?;
        let checkpoint = self.last_applied()?.ok_or(Error::MissingCheckpoint)?;
        if checkpoint.revision() != expected_applied || expected == expected_applied {
            return Err(Error::Conflict);
        }
        self.save_locked(&lock, Some(expected), checkpoint.bytes())
    }

    fn save_locked(&self, _lock: &ProfileLock, expected: Option<&str>, bytes: &[u8]) -> Result<String, Error> {
        let path = self.0.join(SAVED);
        let tmp = self.stage(bytes)?;
        if read(&path)?.as_deref().map(revision).as_deref() != expected {
            return Err(Error::Conflict);
        }
        if expected.is_some() {
            tmp.persist(&path).map_err(|_| Error::Io)?;
        } else {
            tmp.persist_noclobber(&path).map_err(|e| match e.error.kind() {
                ErrorKind::AlreadyExists => Error::Conflict,
                _ => Error::Io,
            })?;
        }
        if read(&path)?.as_deref() != Some(bytes) { return Err(Error::Conflict); }
        Ok(revision(bytes))
    }

    /// Caller must verify offline state and explicit confirmation before invoking.
    /// A failed reload leaves the last successful checkpoint untouched.
    pub fn apply(&self, expected: &str, reload: impl FnOnce(&IrProfile) -> bool) -> Result<(), Error> {
        let _lock = self.lock()?;
        let path = self.0.join(SAVED);
        let bytes = read(&path)?.ok_or(Error::Conflict)?;
        if revision(&bytes) != expected { return Err(Error::Conflict); }
        let ir = validate(&bytes)?;
        let checkpoint = self.0.join(APPLIED);
        regular(&checkpoint)?;
        let tmp = self.stage(&bytes)?;
        if read(&path)?.as_deref() != Some(bytes.as_slice()) { return Err(Error::Conflict); }
        if !reload(&ir) { return Err(Error::Rejected); }
        tmp.persist(&checkpoint).map_err(|_| Error::AppliedWithoutCheckpoint)?;
        if read(&checkpoint).map_err(|_| Error::AppliedWithoutCheckpoint)?.as_deref() != Some(bytes.as_slice()) {
            return Err(Error::AppliedWithoutCheckpoint);
        }
        if read(&path).map_err(|_| Error::AppliedWithExternalChange)?.as_deref() != Some(bytes.as_slice()) {
            return Err(Error::AppliedWithExternalChange);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_replace_during_apply_preserves_both_versions_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(dir.path()).unwrap();
        let revision = store.save(None, b"mode: rule\n").unwrap();
        let changed = store.apply(&revision, |_| {
            store.stage(b"mode: global\n").unwrap().persist(dir.path().join(SAVED)).unwrap();
            true
        });
        assert_eq!(changed, Err(Error::AppliedWithExternalChange));
        let reopened = ProfileStore::open(dir.path()).unwrap();
        assert_eq!(reopened.saved().unwrap().unwrap().bytes(), b"mode: global\n");
        assert_eq!(reopened.last_applied().unwrap().unwrap().revision(), revision);
        assert_eq!(reopened.save(Some(&revision), b"mode: direct\n"), Err(Error::Conflict));
    }

    #[test]
    fn rejection_and_restart_keep_the_last_applied_version() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(dir.path()).unwrap();
        let first = store.save(None, b"mode: rule\r\n").unwrap();
        assert!(store.last_applied().unwrap().is_none());
        store.apply(&first, |_| true).unwrap();
        let second = store.save(Some(&first), b"mode: global").unwrap();
        assert_eq!(store.apply(&second, |_| false), Err(Error::Rejected));
        let reopened = ProfileStore::open(dir.path()).unwrap();
        assert_eq!(reopened.saved().unwrap().unwrap().revision(), second);
        assert_eq!(reopened.last_applied().unwrap().unwrap().bytes(), b"mode: rule\r\n");
        assert_eq!(reopened.apply(&first, |_| panic!()), Err(Error::Conflict));
        reopened.apply(&second, |_| true).unwrap();
        assert_eq!(reopened.last_applied().unwrap().unwrap().revision(), second);
    }

    #[cfg(unix)]
    #[test]
    fn release_does_not_wait_for_an_inherited_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(dir.path()).unwrap();
        let guard = store.lock().unwrap();
        let _duplicate = guard.0.try_clone().unwrap();
        drop(guard);
        let _next = store.lock().unwrap();
    }

    #[test]
    fn invalid_external_changes_and_competing_writers_do_not_clobber_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(dir.path()).unwrap();
        let rev = store.save(None, b"mode: rule").unwrap();
        store.apply(&rev, |_| true).unwrap();
        let other = ProfileStore::open(dir.path()).unwrap();
        let guard = store.lock().unwrap();
        assert_eq!(other.save(Some(&rev), b"mode: direct"), Err(Error::Busy));
        drop(guard);
        assert_eq!(other.save(None, b"mode: direct"), Err(Error::Conflict));
        assert_eq!(other.save(Some(&rev), b"rules: ["), Err(Error::Invalid));
        let path = dir.path().join(SAVED);
        store.stage(b"mode: global").unwrap().persist(&path).unwrap();
        assert_eq!(other.save(Some(&rev), b"mode: direct"), Err(Error::Conflict));
        assert_eq!(other.saved().unwrap().unwrap().bytes(), b"mode: global");
        fs::write(&path, b"rules: [").unwrap();
        assert!(matches!(other.saved(), Err(Error::Invalid)));
        assert_eq!(other.last_applied().unwrap().unwrap().revision(), rev);
    }
}
