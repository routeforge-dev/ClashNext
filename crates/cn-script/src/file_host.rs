use crate::{host::snapshot, Error, Host, Store, MAX_BYTES};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
use tempfile::NamedTempFile;

/// The caller owns an existing private directory, serializes calls per
/// namespace and supplies a best-effort notification sink. Data is plaintext.
pub struct FileHost<F> {
    root: PathBuf,
    notify: F,
}

impl<F: FnMut(&str, &Value)> FileHost<F> {
    pub fn new(root: PathBuf, notify: F) -> Result<Self, Error> {
        let meta = fs::symlink_metadata(&root).map_err(|_| Error::Storage)?;
        if !root.is_absolute() || !meta.is_dir() {
            return Err(Error::Storage);
        }
        Ok(Self { root, notify })
    }

    fn path(&self, namespace: &str) -> Result<PathBuf, Error> {
        if namespace.is_empty() {
            return Err(Error::InvalidInput);
        }
        let digest = Sha256::digest(namespace.as_bytes());
        Ok(self.root.join(format!("{digest:x}.json")))
    }
}

impl<F: FnMut(&str, &Value)> Host for FileHost<F> {
    fn claim_minute(&mut self, namespace: &str, slot: i64) -> Result<bool, Error> {
        let path = self.path(namespace)?.with_extension("minute");
        let lock = path.with_extension("lock");
        match fs::symlink_metadata(&lock) {
            Ok(meta) if meta.is_file() => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            _ => return Err(Error::Storage),
        }
        let guard = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock)
            .map_err(|_| Error::Storage)?;
        fs2::FileExt::try_lock_exclusive(&guard).map_err(|_| Error::Storage)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() == 8 => {
                let mut bytes = [0; 8];
                File::open(&path)
                    .and_then(|mut file| file.read_exact(&mut bytes))
                    .map_err(|_| Error::Storage)?;
                if slot <= i64::from_be_bytes(bytes) {
                    return Ok(false);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            _ => return Err(Error::Storage),
        }
        let mut tmp = NamedTempFile::new_in(&self.root).map_err(|_| Error::Storage)?;
        tmp.write_all(&slot.to_be_bytes())
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|_| Error::Storage)?;
        tmp.persist(path).map_err(|_| Error::Storage)?;
        Ok(true)
    }

    fn load(&mut self, namespace: &str) -> Result<Store, Error> {
        let path = self.path(namespace)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Store::new()),
            _ => return Err(Error::Storage),
        }
        let limit = MAX_BYTES / 2;
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
            .map_err(|_| Error::Storage)?;
        if bytes.len() > limit {
            return Err(Error::Size);
        }
        let store = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        snapshot(&store)?;
        Ok(store)
    }

    fn replace(&mut self, namespace: &str, store: &Store) -> Result<(), Error> {
        let path = self.path(namespace)?;
        let data = snapshot(store)?.to_string();
        let mut tmp = NamedTempFile::new_in(&self.root).map_err(|_| Error::Storage)?;
        tmp.write_all(data.as_bytes())
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|_| Error::Storage)?;
        tmp.persist(path).map_err(|_| Error::Storage)?;
        Ok(())
    }

    fn notify(&mut self, namespace: &str, notice: &Value) {
        (self.notify)(namespace, notice);
    }
}
