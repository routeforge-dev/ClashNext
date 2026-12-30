//! Blocking profile sync. The profile's sync settings and baseline are local only.
use crate::{
    backend::{Etag, RemoteVault, SyncError},
    decrypt, encrypt, MAX_PLAINTEXT_LEN,
};
use cn_ir::model::OutboundSettings;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub provider: String,
    pub path: String,
    pub enabled: bool,
    pub credential_ref: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    settings: Settings,
    etag_hex: String,
    local_sha256: String,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Action {
    Push,
    Pull,
    Status,
    /// Report conflicts without creating a decrypted sibling file.
    Inspect,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Unchanged,
    LocalChanged,
    RemoteChanged,
    Conflict,
    Pushed,
    Pulled,
}

fn read(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, SyncError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(SyncError::Io),
    };
    let mut data = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| SyncError::Io)?;
    if data.len() > limit {
        return Err(SyncError::InvalidProfile);
    }
    Ok(Some(data))
}

fn write(path: &Path, data: &[u8], replace: bool) -> Result<(), SyncError> {
    let mut tmp =
        NamedTempFile::new_in(path.parent().ok_or(SyncError::Io)?).map_err(|_| SyncError::Io)?;
    tmp.write_all(data)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|_| SyncError::Io)?;
    if replace {
        tmp.persist(path)
    } else {
        tmp.persist_noclobber(path)
    }
    .map_err(|_| SyncError::Io)?;
    Ok(())
}

// A raw profile snapshot must not include inline credentials, even inside a node.
fn sensitive(value: &serde_yaml::Value) -> bool {
    use serde_yaml::Value::*;
    match value {
        Mapping(m) => m.iter().any(|(k, v)| {
            let key = k
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .replace('_', "-");
            [
                "password",
                "passwd",
                "uuid",
                "auth",
                "auth-str",
                "authentication",
                "cookie",
                "api-key",
                "pre-shared-key",
                "preshared-key",
                "access-key",
                "access-key-id",
                "secret",
                "secret-key",
                "token",
                "authorization",
                "private-key",
            ]
            .iter()
            .any(|suffix| key.ends_with(suffix))
                || sensitive(k)
                || sensitive(v)
        }),
        Sequence(s) => s.iter().any(sensitive),
        Tagged(t) => sensitive(&t.value),
        String(s) if s.contains("://") => url::Url::parse(s).is_ok_and(|u| {
            u.password().is_some() || u.query().is_some() || !u.username().is_empty()
        }),
        _ => false,
    }
}

fn validate(data: &[u8]) -> Result<(), SyncError> {
    let text = std::str::from_utf8(data).map_err(|_| SyncError::InvalidProfile)?;
    let value = serde_yaml::from_str(text).map_err(|_| SyncError::InvalidProfile)?;
    if sensitive(&value) {
        return Err(SyncError::InvalidProfile);
    }
    drop(value);
    let profile = cn_ir::clash::import_clash_yaml(text).map_err(|_| SyncError::InvalidProfile)?;
    // These fields depend on the node type. A name, DNS host or rule provider
    // with the same spelling is not a binding or a credential.
    for node in &profile.nodes {
        if node.interface_name.is_some() || node.routing_mark.is_some() {
            return Err(SyncError::InvalidProfile);
        }
        match &node.settings {
            OutboundSettings::Snell { .. }
            | OutboundSettings::Tailscale { auth_key: Some(_), .. }
            | OutboundSettings::Ssh { private_key_passphrase: Some(_), .. } => {
                return Err(SyncError::InvalidProfile);
            }
            OutboundSettings::Hysteria { obfs: Some(key), .. } if !key.is_empty() => {
                return Err(SyncError::InvalidProfile);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Encode one portable YAML document, without creating a sync checkpoint.
pub fn encrypt_backup(data: &[u8], password: &[u8]) -> Result<Vec<u8>, SyncError> {
    if data.is_empty() || data.len() > MAX_PLAINTEXT_LEN {
        return Err(SyncError::InvalidProfile);
    }
    validate(data)?;
    Ok(encrypt(data, password)?)
}

/// A correctly authenticated vault may still contain a non-portable profile.
pub fn decrypt_backup(vault: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, SyncError> {
    let data = Zeroizing::new(decrypt(vault, password)?);
    validate(&data)?;
    Ok(data)
}

fn hash(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn conflict(path: &Path, data: &[u8], tag: &Etag) -> Result<Status, SyncError> {
    let raw = tag.as_bytes();
    let id = std::str::from_utf8(&raw[1..raw.len() - 1])
        .ok()
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 80
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .map(str::to_owned)
        .unwrap_or_else(|| hash(raw));
    let stem = path.file_stem().ok_or(SyncError::Io)?;
    // A previous copy may have been edited, or the provider may have reused a tag.
    for index in 0..=u32::MAX {
        let mut name = stem.to_owned();
        name.push(format!(".remote-{id}"));
        if index != 0 {
            name.push(format!("-{index}"));
        }
        name.push(".yaml");
        let copy = path.with_file_name(name);
        match read(&copy, MAX_PLAINTEXT_LEN)? {
            Some(previous) if previous != data => continue,
            Some(_) => {}
            None => write(&copy, data, false)?,
        }
        return Ok(Status::Conflict);
    }
    Err(SyncError::Io)
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub fn sync(
    remote: &dyn RemoteVault,
    path: &Path,
    settings: Settings,
    password: &[u8],
    action: Action,
) -> Result<Status, SyncError> {
    let state_path = beside(path, ".sync.json");
    let baseline = read(&state_path, 64 * 1024)?;
    let state = baseline.as_deref()
        .map(|data| serde_json::from_slice::<State>(data).map_err(|_| SyncError::InvalidState))
        .transpose()?;
    if !settings.enabled || state.as_ref().is_some_and(|s| s.settings != settings) {
        return Err(SyncError::InvalidState);
    }
    let expected = state
        .as_ref()
        .map(|s| {
            if s.local_sha256.len() != 64
                || !s
                    .local_sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(SyncError::InvalidState);
            }
            hex::decode(&s.etag_hex)
                .ok()
                .and_then(|b| Etag::from_bytes(&b))
                .ok_or(SyncError::InvalidState)
        })
        .transpose()?;
    let local = read(path, MAX_PLAINTEXT_LEN)?;
    if action == Action::Push {
        validate(local.as_deref().ok_or(SyncError::NotFound)?)?;
    }
    let local_hash = local.as_deref().map(hash);
    let local_changed = local_hash.as_ref() != state.as_ref().map(|s| &s.local_sha256);
    let current = remote.get()?;
    let remote_changed = current.as_ref().map(|(_, tag)| tag) != expected.as_ref();
    let plaintext = current
        .as_ref()
        .map(|(bytes, _)| decrypt_backup(bytes, password))
        .transpose()?;
    let equal = local.is_some() && local.as_deref() == plaintext.as_ref().map(|p| p.as_slice());
    // A strong tag must not identify different authenticated contents. Do not let
    // even an explicit pull promote a reused tag to a trusted write condition.
    let reused_tag = !remote_changed
        && state
            .as_ref()
            .zip(plaintext.as_ref())
            .is_some_and(|(s, data)| {
                if equal {
                    local_changed
                } else {
                    hash(data) != s.local_sha256
                }
            });
    let stale_write = remote_changed && !equal && action == Action::Push;
    let diverged = local_changed && remote_changed && !equal && local.is_some();
    // A GET can outlive the local snapshot, even when it matches the remote.
    // Check before updating the baseline, replacing a backup or issuing a PUT.
    // A second device operation can advance the ETag without changing the
    // local bytes. Never publish an older response over that newer baseline.
    let baseline_changed = || read(&state_path, 64 * 1024).map(|latest| latest != baseline);
    let local_replaced = || -> Result<bool, SyncError> {
        Ok(baseline_changed()? || read(path, MAX_PLAINTEXT_LEN)? != local)
    };
    if reused_tag
        || stale_write
        || diverged
        || (matches!(action, Action::Push | Action::Pull) && local_replaced()?)
    {
        if action == Action::Inspect {
            return Ok(Status::Conflict);
        }
        if let (Some(data), Some((_, tag))) = (&plaintext, &current) {
            return conflict(path, data, tag);
        }
        return Ok(Status::Conflict);
    }
    let save = |data: &[u8], tag: &Etag| {
        if baseline_changed()? {
            return Err(SyncError::Conflict);
        }
        let state = State {
            settings,
            etag_hex: hex::encode(tag.as_bytes()),
            local_sha256: hash(data),
        };
        write(
            &state_path,
            &serde_json::to_vec(&state).map_err(|_| SyncError::InvalidState)?,
            baseline.is_some(),
        )
    };
    match action {
        Action::Status | Action::Inspect => Ok(if equal {
            Status::Unchanged
        } else if remote_changed {
            Status::RemoteChanged
        } else if local_changed {
            Status::LocalChanged
        } else {
            Status::Unchanged
        }),
        Action::Push => {
            let data = local.as_deref().ok_or(SyncError::NotFound)?;
            if equal {
                save(data, &current.unwrap().1)?;
                return Ok(Status::Unchanged);
            }
            let bytes = encrypt(data, password)?;
            let tag = match remote.put(&bytes, expected) {
                Err(SyncError::Conflict) => {
                    let Some((winner, tag)) = remote.get()? else {
                        return Ok(Status::Conflict);
                    };
                    if winner != bytes {
                        let copy = decrypt_backup(&winner, password)?;
                        return conflict(path, &copy, &tag);
                    }
                    // The first PUT committed but its response was lost before retry.
                    tag
                }
                result => result?,
            };
            // Freshly encrypted bytes cannot have the previous strong revision.
            if current.as_ref().is_some_and(|(_, old)| old == &tag) {
                return Err(SyncError::Unversioned);
            }
            // A successful PUT confirms the uploaded snapshot, not later local edits.
            if local_replaced()? {
                return conflict(path, data, &tag);
            }
            save(data, &tag)?;
            Ok(Status::Pushed)
        }
        Action::Pull => {
            let data = plaintext.ok_or(SyncError::NotFound)?;
            let (_, tag) = current.unwrap();
            if !equal {
                if let Some(old) = &local {
                    write(&beside(path, ".bak"), old, true)?;
                    if local_replaced()? {
                        return conflict(path, &data, &tag);
                    }
                }
                write(path, &data, local.is_some())?;
            }
            save(&data, &tag)?;
            Ok(Status::Pulled)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Race {
        changed: Cell<bool>,
        winner: Vec<u8>,
    }
    impl RemoteVault for Race {
        fn get(&self) -> Result<Option<(Vec<u8>, Etag)>, SyncError> {
            Ok(self.changed.get().then(|| {
                (
                    self.winner.clone(),
                    Etag::from_bytes(b"\"../winner\"").unwrap(),
                )
            }))
        }
        fn put(&self, _: &[u8], expected: Option<Etag>) -> Result<Etag, SyncError> {
            assert!(expected.is_none());
            self.changed.set(true);
            Err(SyncError::Conflict)
        }
    }
    fn settings() -> Settings {
        Settings {
            enabled: true,
            provider: "webdav".into(),
            path: "https://example.invalid/vault".into(),
            credential_ref: "env:CN_WEBDAV_PASSWORD".into(),
        }
    }

    const REPLACEMENT: &[u8] = b"mixed-port: 5555\n";

    struct ReplaceDuringGet<'a> {
        file: &'a Path,
        remote: Cell<Option<Vec<u8>>>,
        lose_put_reply: Cell<bool>,
    }

    impl RemoteVault for ReplaceDuringGet<'_> {
        fn get(&self) -> Result<Option<(Vec<u8>, Etag)>, SyncError> {
            if self.lose_put_reply.get() {
                return Ok(None);
            }
            write(self.file, REPLACEMENT, true)?;
            Ok(self
                .remote
                .take()
                .map(|bytes| (bytes, Etag::from_bytes(b"\"v1\"").unwrap())))
        }

        fn put(&self, bytes: &[u8], _: Option<Etag>) -> Result<Etag, SyncError> {
            assert!(self.lose_put_reply.replace(false), "stale profile uploaded");
            self.remote.set(Some(bytes.to_vec()));
            Err(SyncError::Conflict)
        }
    }

    #[test]
    fn replacement_during_get_preserves_profile_backup_and_baseline() {
        let original = b"mixed-port: 1234\n";
        let edited = b"mixed-port: 4321\n";
        let vault = encrypt(original, b"pw").unwrap();
        for action in [Action::Push, Action::Pull] {
            for local in [original, edited] {
                let dir = tempfile::tempdir().unwrap();
                let file = dir.path().join("device.yaml");
                let backup = beside(&file, ".bak");
                let sidecar = beside(&file, ".sync.json");
                std::fs::write(&file, local).unwrap();
                std::fs::write(&backup, b"previous backup").unwrap();
                // Equal snapshots would establish a new baseline; differing snapshots
                // need a trusted revision to reach the normal PUT and backup paths.
                if local != original {
                    let state = State {
                        settings: settings(),
                        etag_hex: hex::encode(b"\"v1\""),
                        local_sha256: hash(original),
                    };
                    std::fs::write(&sidecar, serde_json::to_vec(&state).unwrap()).unwrap();
                }
                let baseline = read(&sidecar, 64 * 1024).unwrap();
                let remote = ReplaceDuringGet {
                    file: &file,
                    remote: Cell::new(Some(vault.clone())),
                    lose_put_reply: Cell::new(false),
                };
                assert_eq!(
                    sync(&remote, &file, settings(), b"pw", action).unwrap(),
                    Status::Conflict
                );
                assert_eq!(std::fs::read(&file).unwrap(), REPLACEMENT);
                assert_eq!(std::fs::read(&backup).unwrap(), b"previous backup");
                assert_eq!(read(&sidecar, 64 * 1024).unwrap(), baseline);
                let copy = dir.path().join("device.remote-v1.yaml");
                assert_eq!(std::fs::read(copy).unwrap(), original);
            }
        }
    }

    #[test]
    fn replacement_during_successful_put_preserves_both_versions_and_baseline() {
        struct ReplaceDuringPut<'a>(&'a Path);
        impl RemoteVault for ReplaceDuringPut<'_> {
            fn get(&self) -> Result<Option<(Vec<u8>, Etag)>, SyncError> {
                Ok(None)
            }

            fn put(&self, bytes: &[u8], expected: Option<Etag>) -> Result<Etag, SyncError> {
                assert!(expected.is_none());
                assert_eq!(decrypt(bytes, b"pw")?.as_slice(), b"mixed-port: 1234\n");
                write(self.0, REPLACEMENT, true)?;
                Ok(Etag::from_bytes(b"\"v2\"").unwrap())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        let original = b"mixed-port: 1234\n";
        std::fs::write(&file, original).unwrap();
        let remote = ReplaceDuringPut(&file);
        assert_eq!(
            sync(&remote, &file, settings(), b"pw", Action::Push).unwrap(),
            Status::Conflict
        );
        assert_eq!(std::fs::read(&file).unwrap(), REPLACEMENT);
        assert_eq!(std::fs::read(dir.path().join("device.remote-v2.yaml")).unwrap(), original);
        assert!(!beside(&file, ".sync.json").exists());
    }

    #[test]
    fn replacement_during_initial_or_recovery_get_blocks_push_baseline() {
        for lose_put_reply in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("device.yaml");
            let original = b"mixed-port: 1234\n";
            std::fs::write(&file, original).unwrap();
            let remote = ReplaceDuringGet {
                file: &file,
                remote: Cell::new(None),
                lose_put_reply: Cell::new(lose_put_reply),
            };
            assert_eq!(
                sync(&remote, &file, settings(), b"pw", Action::Push).unwrap(),
                Status::Conflict
            );
            assert_eq!(std::fs::read(&file).unwrap(), REPLACEMENT);
            assert!(!beside(&file, ".sync.json").exists());
            let copy = dir.path().join("device.remote-v1.yaml");
            if lose_put_reply {
                assert_eq!(std::fs::read(copy).unwrap(), original);
            } else {
                assert!(!copy.exists());
            }
        }
    }

    #[test]
    fn changed_sidecar_during_get_blocks_upload_and_pull_before_backup() {
        let local = b"mixed-port: 1234\n";
        let vault = encrypt(local, b"pw").unwrap();
        for action in [Action::Push, Action::Pull] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("device.yaml");
            let sidecar = beside(&file, ".sync.json");
            let previous = State {
                settings: settings(),
                etag_hex: hex::encode(b"\"v1\""),
                local_sha256: hash(local),
            };
            std::fs::write(&file, b"mixed-port: 4321\n").unwrap();
            std::fs::write(&sidecar, serde_json::to_vec(&previous).unwrap()).unwrap();
            let remote = ReplaceDuringGet {
                file: &sidecar,
                remote: Cell::new(Some(vault.clone())),
                lose_put_reply: Cell::new(false),
            };
            assert_eq!(sync(&remote, &file, settings(), b"pw", action).unwrap(), Status::Conflict);
            assert_eq!(std::fs::read(&sidecar).unwrap(), REPLACEMENT);
            assert_eq!(std::fs::read(&file).unwrap(), b"mixed-port: 4321\n");
            assert_eq!(std::fs::read(dir.path().join("device.remote-v1.yaml")).unwrap(), local);
            assert!(!beside(&file, ".bak").exists());
        }
    }

    #[test]
    fn new_baseline_during_put_or_lost_reply_is_not_overwritten() {
        struct SaveBaseline<'a> {
            path: &'a Path,
            state: &'a [u8],
            lose_reply: bool,
            sent: Cell<Option<Vec<u8>>>,
        }
        impl RemoteVault for SaveBaseline<'_> {
            fn get(&self) -> Result<Option<(Vec<u8>, Etag)>, SyncError> {
                let Some(upload) = self.sent.take() else { return Ok(None); };
                write(self.path, self.state, false)?;
                Ok(Some((upload, Etag::from_bytes(b"\"v2\"").unwrap())))
            }
            fn put(&self, bytes: &[u8], expected: Option<Etag>) -> Result<Etag, SyncError> {
                assert!(expected.is_none());
                if self.lose_reply {
                    self.sent.set(Some(bytes.to_vec()));
                    return Err(SyncError::Conflict);
                }
                write(self.path, self.state, false)?;
                Ok(Etag::from_bytes(b"\"v2\"").unwrap())
            }
        }
        let local = b"mixed-port: 1234\n";
        for lose_reply in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("device.yaml");
            let sidecar = beside(&file, ".sync.json");
            let mut config = settings();
            config.provider = "s3".into();
            let newer = serde_json::to_vec(&State {
                settings: config.clone(),
                etag_hex: hex::encode(b"\"v3\""),
                local_sha256: hash(local),
            }).unwrap();
            std::fs::write(&file, local).unwrap();
            let remote = SaveBaseline { path: &sidecar, state: &newer, lose_reply, sent: Cell::new(None) };
            assert_eq!(sync(&remote, &file, config, b"pw", Action::Push).unwrap(), Status::Conflict);
            assert_eq!(std::fs::read(&sidecar).unwrap(), newer);
            assert_eq!(std::fs::read(&file).unwrap(), local);
            assert_eq!(std::fs::read(dir.path().join("device.remote-v2.yaml")).unwrap(), local);
        }
    }

    #[test]
    fn conflict_status_does_not_materialize_remote_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        std::fs::write(&file, b"mixed-port: 1234\n").unwrap();
        let remote = Race {
            changed: Cell::new(true),
            winner: encrypt(b"mixed-port: 4321\n", b"pw").unwrap(),
        };
        assert_eq!(
            sync(&remote, &file, settings(), b"pw", Action::Inspect).unwrap(),
            Status::Conflict
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn race_preserves_both_and_sanitizes_opaque_tag() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        let data = b"mixed-port: 1234\n";
        let winner = b"mixed-port: 4321\n";
        std::fs::write(&file, data).unwrap();
        let remote = Race {
            changed: Cell::new(false),
            winner: encrypt(winner, b"pw").unwrap(),
        };
        assert_eq!(
            sync(&remote, &file, settings(), b"pw", Action::Push).unwrap(),
            Status::Conflict
        );
        assert_eq!(std::fs::read(&file).unwrap(), data);
        let digest = hash(b"\"../winner\"");
        assert_eq!(
            std::fs::read(dir.path().join(format!("device.remote-{digest}.yaml"))).unwrap(),
            winner
        );
        assert!(!beside(&file, ".sync.json").exists());
    }

    #[test]
    fn reused_revision_never_authorizes_replacement_or_destroys_review_copies() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        let initial = b"mixed-port: 1234\n";
        let winner = b"mixed-port: 4321\n";
        let mut remote = Race {
            changed: Cell::new(true),
            winner: encrypt(initial, b"pw").unwrap(),
        };
        sync(&remote, &file, settings(), b"pw", Action::Pull).unwrap();
        let sidecar = beside(&file, ".sync.json");
        let baseline = std::fs::read(&sidecar).unwrap();
        let digest = hash(b"\"../winner\"");
        let old = dir.path().join(format!("device.remote-{digest}.yaml"));
        std::fs::write(&old, b"review notes").unwrap();
        remote.winner = encrypt(winner, b"pw").unwrap();
        assert_eq!(
            sync(&remote, &file, settings(), b"pw", Action::Pull).unwrap(),
            Status::Conflict
        );
        assert_eq!(std::fs::read(&file).unwrap(), initial);
        assert!(!beside(&file, ".bak").exists());
        let edited = b"mixed-port: 5555\n";
        std::fs::write(&file, edited).unwrap();
        assert_eq!(
            sync(&remote, &file, settings(), b"pw", Action::Push).unwrap(),
            Status::Conflict
        );
        assert_eq!(std::fs::read(&file).unwrap(), edited);
        assert_eq!(std::fs::read(&sidecar).unwrap(), baseline);
        assert_eq!(std::fs::read(&old).unwrap(), b"review notes");
        let copy = dir.path().join(format!("device.remote-{digest}-1.yaml"));
        assert_eq!(std::fs::read(&copy).unwrap(), winner);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
    }

    #[test]
    fn missing_object_does_not_reset_an_existing_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        let initial = b"mixed-port: 1234\n";
        let remote = Race {
            changed: Cell::new(true),
            winner: encrypt(initial, b"pw").unwrap(),
        };
        sync(&remote, &file, settings(), b"pw", Action::Pull).unwrap();
        let sidecar = beside(&file, ".sync.json");
        let baseline = std::fs::read(&sidecar).unwrap();
        remote.changed.set(false);
        assert_eq!(
            sync(&remote, &file, settings(), b"pw", Action::Push).unwrap(),
            Status::Conflict
        );
        assert!(!remote.changed.get());
        assert_eq!(std::fs::read(&file).unwrap(), initial);
        assert_eq!(std::fs::read(&sidecar).unwrap(), baseline);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn malformed_baseline_fields_cannot_authorize_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        let data = b"mixed-port: 1234\n";
        std::fs::write(&file, data).unwrap();
        let remote = Race {
            changed: Cell::new(false),
            winner: Vec::new(),
        };
        for (tag, digest) in [
            ("W/\"one\"", hash(data)),
            ("*", hash(data)),
            ("\"one\"", "bad".into()),
        ] {
            let state = State {
                settings: settings(),
                etag_hex: hex::encode(tag),
                local_sha256: digest,
            };
            let json = serde_json::to_vec(&state).unwrap();
            let sidecar = beside(&file, ".sync.json");
            std::fs::write(&sidecar, &json).unwrap();
            assert!(matches!(
                sync(&remote, &file, settings(), b"pw", Action::Push),
                Err(SyncError::InvalidState)
            ));
            assert_eq!(std::fs::read(&sidecar).unwrap(), json);
        }
    }

    #[test]
    fn authenticated_remote_credentials_are_not_materialized_on_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        std::fs::write(&file, b"mixed-port: 1234\n").unwrap();
        let unsafe_profile = b"mixed-port: 4321\nauthentication: ['user:remote-secret']\n";
        let remote = Race {
            changed: Cell::new(true),
            winner: encrypt(unsafe_profile, b"pw").unwrap(),
        };
        let err = sync(&remote, &file, settings(), b"pw", Action::Pull).unwrap_err();
        assert!(matches!(err, SyncError::InvalidProfile));
        assert!(!format!("{err:?} {err}").contains("remote-secret"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        for key in ["uuid", "auth-str", "pre-shared-key", "api_key", "cookie"] {
            let text = format!("mixed-port: 4321\nproxies: [{{{key}: secret}}]\n");
            let value = serde_yaml::from_str(&text).unwrap();
            assert!(sensitive(&value));
        }
    }

    #[test]
    fn local_bindings_and_protocol_keys_never_reach_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        let remote = Race { changed: Cell::new(false), winner: Vec::new() };
        for node in [
            "type: http, server: edge.test, port: 80, interface-name: private-adapter",
            "type: socks5, server: edge.test, port: 1080, routing-mark: 0",
            "type: snell, server: edge.test, port: 443, psk: private-fixture",
            "type: tailscale, auth-key: private-fixture",
            "type: ssh, server: edge.test, port: 22, username: test, private-key-passphrase: private-fixture",
            "type: hysteria, server: edge.test, port: 443, obfs: private-fixture",
        ] {
            let yaml = format!("proxies: [{{name: edge, {node}}}]\nrules: ['MATCH,edge']\n");
            cn_ir::clash::import_clash_yaml(&yaml).unwrap();
            std::fs::write(&file, &yaml).unwrap();
            let err = sync(&remote, &file, settings(), b"pw", Action::Push).unwrap_err();
            assert!(matches!(err, SyncError::InvalidProfile));
            assert!(!format!("{err:?} {err}").contains("private-"));
            assert!(!remote.changed.get());
            assert_eq!(std::fs::read_to_string(&file).unwrap(), yaml);
        }
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn unportable_remote_is_not_published_even_after_a_racing_put() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device.yaml");
        let local = b"mixed-port: 1234\n";
        std::fs::write(&file, local).unwrap();
        let remote = Race {
            changed: Cell::new(false),
            winner: encrypt(b"proxies: [{name: edge, type: http, server: edge.test, port: 80, interface-name: private-adapter}]", b"pw").unwrap(),
        };
        for action in [Action::Push, Action::Pull, Action::Status, Action::Inspect] {
            assert!(matches!(
                sync(&remote, &file, settings(), b"pw", action),
                Err(SyncError::InvalidProfile)
            ));
            assert!(remote.changed.get());
            assert_eq!(std::fs::read(&file).unwrap(), local);
            assert_eq!(dir.path().read_dir().unwrap().count(), 1);
        }
    }

    #[test]
    fn invalid_authenticated_profile_leaves_no_files() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Race {
            changed: Cell::new(true),
            winner: encrypt(b"mixed-port: not-a-port", b"pw").unwrap(),
        };
        assert!(matches!(
            sync(
                &remote,
                &dir.path().join("missing.yaml"),
                settings(),
                b"pw",
                Action::Pull
            ),
            Err(SyncError::InvalidProfile)
        ));
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        assert!(validate(
            b"proxies: [{type: http, name: test, server: test, port: 80, password: secret}]"
        )
        .is_err());
    }
}
