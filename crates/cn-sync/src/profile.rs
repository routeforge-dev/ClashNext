//! Blocking profile sync. The profile's sync settings and baseline are local only.
use crate::{
    backend::{Etag, RemoteVault, SyncError},
    decrypt, encrypt, MAX_PLAINTEXT_LEN,
};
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
    cn_ir::clash::import_clash_yaml(text).map_err(|_| SyncError::InvalidProfile)?;
    Ok(())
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
    let mut name = path.file_stem().ok_or(SyncError::Io)?.to_owned();
    name.push(format!(".remote-{id}.yaml"));
    let copy = path.with_file_name(name);
    if read(&copy, MAX_PLAINTEXT_LEN)?.as_deref() != Some(data) {
        write(&copy, data, false)?;
    }
    Ok(Status::Conflict)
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
    let state = read(&state_path, 64 * 1024)?
        .map(|data| serde_json::from_slice::<State>(&data).map_err(|_| SyncError::InvalidState))
        .transpose()?;
    if !settings.enabled || state.as_ref().is_some_and(|s| s.settings != settings) {
        return Err(SyncError::InvalidState);
    }
    let expected = state
        .as_ref()
        .map(|s| {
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
        .map(|(bytes, _)| decrypt(bytes, password).map(Zeroizing::new))
        .transpose()?;
    if let Some(data) = &plaintext {
        validate(data)?;
    }
    let equal = local.is_some() && local.as_deref() == plaintext.as_ref().map(|p| p.as_slice());
    if local_changed && remote_changed && !equal && local.is_some() {
        if action == Action::Inspect {
            return Ok(Status::Conflict);
        }
        if let (Some(data), Some((_, tag))) = (&plaintext, &current) {
            return conflict(path, data, tag);
        }
        return Ok(Status::Conflict);
    }
    let save = |data: &[u8], tag: &Etag| {
        let state = State {
            settings,
            etag_hex: hex::encode(tag.as_bytes()),
            local_sha256: hash(data),
        };
        write(
            &state_path,
            &serde_json::to_vec(&state).map_err(|_| SyncError::InvalidState)?,
            true,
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
            if remote_changed {
                return Err(SyncError::Conflict);
            }
            let bytes = encrypt(data, password)?;
            let tag = match remote.put(&bytes, expected) {
                Err(SyncError::Conflict) => {
                    let (winner, tag) = remote.get()?.ok_or(SyncError::Conflict)?;
                    if winner != bytes {
                        let copy = Zeroizing::new(decrypt(&winner, password)?);
                        validate(&copy)?;
                        return conflict(path, &copy, &tag);
                    }
                    // The first PUT committed but its response was lost before retry.
                    tag
                }
                result => result?,
            };
            save(data, &tag)?;
            Ok(Status::Pushed)
        }
        Action::Pull => {
            let data = plaintext.ok_or(SyncError::NotFound)?;
            if !equal {
                if let Some(old) = &local {
                    write(&beside(path, ".bak"), old, true)?;
                }
                if read(path, MAX_PLAINTEXT_LEN)? != local {
                    return Err(SyncError::Conflict);
                }
                write(path, &data, local.is_some())?;
            }
            save(&data, &current.unwrap().1)?;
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
