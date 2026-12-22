//! One atomic file per source holds the confirmed YAML and its predecessor.
//! URL, auto-refresh consent, errors and unconfirmed bytes never go here.
use crate::pins::Scope;
use cn_client::{runtime_config::lock_settings, MAX_PROFILE_BYTES};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions}, io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf}, sync::Arc,
};

const STORAGE: &str = "无法读写订阅私有副本，请检查目录、文件和权限。";
const CONFLICT: &str = "订阅副本已在外部变化，未覆盖。请重新打开客户端并添加原地址。";

#[derive(Clone, PartialEq)]
pub(in crate::dashboard) struct Version {
    pub bytes: Arc<Vec<u8>>,
    pub digest: String,
}

impl Version {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { digest: format!("{:x}", Sha256::digest(&bytes)), bytes: Arc::new(bytes) }
    }
}

#[derive(Clone, Default, PartialEq)]
pub(in crate::dashboard) struct History {
    pub confirmed: Option<Version>,
    pub previous: Option<Version>,
}

impl History {
    pub fn promote(&self, version: Version) -> Self {
        if self.confirmed.as_ref() == Some(&version) { return self.clone(); }
        Self { confirmed: Some(version), previous: self.confirmed.clone() }
    }
}

#[derive(Clone)]
pub(super) struct Store {
    path: PathBuf,
    pub scope: Arc<Scope>,
}

fn private(meta: &fs::Metadata) -> bool {
    meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
}

impl Store {
    pub fn new(root: &Path, address: &str) -> Self {
        let id = Sha256::digest(address.as_bytes());
        let path = root.join("subscriptions").join(format!("{id:x}.json"));
        Self { path, scope: Arc::new(Scope::feed(root, &id.into())) }
    }

    fn dir(&self) -> Result<&Path, &'static str> {
        let dir = self.path.parent().ok_or(STORAGE)?;
        if !dir.is_absolute() { return Err(STORAGE); }
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|_| STORAGE)?;
        let meta = dir.symlink_metadata().map_err(|_| STORAGE)?;
        if !meta.is_dir() || !private(&meta) { return Err(STORAGE); }
        Ok(dir)
    }

    pub fn read(&self) -> Result<History, &'static str> {
        self.dir()?;
        match Self::decode(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(History::default()),
            result => result.map_err(|_| STORAGE),
        }
    }

    fn decode(path: &Path) -> io::Result<History> {
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
        let meta = file.metadata()?;
        // Two YAML strings; JSON can expand a control byte to six characters.
        let limit = (MAX_PROFILE_BYTES * 12 + 256) as u64;
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        if !meta.is_file() || !private(&meta) || meta.nlink() != 1 || meta.len() > limit { return Err(invalid()); }
        let mut raw = Vec::new();
        file.take(limit + 1).read_to_end(&mut raw)?;
        if raw.len() as u64 > limit { return Err(invalid()); }
        type Saved = (String, String);
        let (current, previous): (Saved, Option<Saved>) = serde_json::from_slice(&raw).map_err(|_| invalid())?;
        let checked = |(digest, yaml): Saved| {
            if !(1..=MAX_PROFILE_BYTES).contains(&yaml.len()) { return Err(invalid()); }
            let version = Version::new(yaml.into_bytes());
            if version.digest != digest { return Err(invalid()); }
            Ok(version)
        };
        Ok(History { confirmed: Some(checked(current)?), previous: previous.map(checked).transpose()? })
    }

    // Compare under the same lock used for publication. Verify the staged inode
    // before rename so a failed write/readback never displaces a usable version.
    pub fn replace(&self, expected: &History, next: &History) -> Result<(), &'static str> {
        let dir = self.dir()?;
        let _lock = lock_settings(&self.path, None).map_err(|_| "订阅副本正在使用，请稍后重试。")?;
        if self.read()? != *expected { return Err(CONFLICT); }
        if next == expected { return Ok(()); }
        let Some(current) = &next.confirmed else {
            return fs::remove_file(&self.path).map_err(|_| STORAGE);
        };
        fn record(v: &Version) -> Result<(&str, &str), &'static str> {
            Ok((&v.digest, std::str::from_utf8(&v.bytes).map_err(|_| STORAGE)?))
        }
        let pair = (record(current)?, next.previous.as_ref().map(record).transpose()?);
        let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|_| STORAGE)?;
        {
            let mut writer = io::BufWriter::new(temp.as_file_mut());
            serde_json::to_writer(&mut writer, &pair).map_err(|_| STORAGE)?;
            writer.flush().map_err(|_| STORAGE)?;
        }
        temp.as_file().sync_all().map_err(|_| STORAGE)?;
        if Self::decode(temp.path()).map_err(|_| STORAGE)? != *next { return Err(STORAGE); }
        temp.persist(&self.path).map_err(|_| STORAGE)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn subscription_history_is_private_isolated_and_rejects_stale_or_corrupt_replacements() {
        let dir = tempfile::tempdir().unwrap();
        let address = "https://a.test/p?key=private";
        let a = Store::new(dir.path(), address);
        let b = Store::new(dir.path(), "https://a.test/p?key=other");
        let empty = History::default();
        let one = empty.promote(Version::new(crate::profile::DEFAULT.to_vec()));
        let two = one.promote(Version::new(b"rules: ['MATCH,REJECT']\n".to_vec()));
        a.replace(&empty, &one).unwrap();
        b.replace(&empty, &one).unwrap();
        a.replace(&one, &two).unwrap();
        assert!(a.replace(&one, &empty).is_err());
        assert!(Store::new(dir.path(), address).read().unwrap() == two && b.read().unwrap() == one);
        assert!(a.scope != b.scope && two.previous == one.confirmed);
        assert_eq!(a.path.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(a.dir().unwrap().metadata().unwrap().mode() & 0o777, 0o700);
        assert!(!fs::read_to_string(&a.path).unwrap().contains("private"));
        a.replace(&two, &empty).unwrap();
        assert!(!a.path.exists() && b.read().unwrap() == one);
        symlink(&b.path, &a.path).unwrap();
        assert!(a.read().is_err() && a.replace(&empty, &one).is_err());
        fs::set_permissions(&b.path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(b.read().is_err());
        fs::set_permissions(&b.path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&b.path, br#"[["wrong", "rules: ['MATCH,DIRECT']"],null]"#).unwrap();
        assert!(b.read().is_err() && b.replace(&one, &empty).is_err());
    }
}
