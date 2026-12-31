//! The core only sees a disposable directory. Publish all three ordinary
//! files together, so even a failed rename cannot split YAML and baseline.
use super::{Scope, Target, STALE};
use cn_client::{runtime_config::lock_settings, MAX_PROFILE_BYTES};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{ffi::OsStrExt, fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt}},
    path::{Path, PathBuf},
    sync::Arc,
};
use tempfile::TempDir;

pub(super) const PROFILE: &str = "profile.yaml";
pub(super) const STATE: &str = "profile.yaml.sync.json";
const BACKUP: &str = "profile.yaml.bak";
const STORAGE: &str = "无法安全读写同步副本，请检查私有目录的权限、内容和可用空间。";
const STATE_LIMIT: usize = 64 * 1024;

type Bytes = Arc<Vec<u8>>;

#[derive(Clone, Default, PartialEq)]
pub(super) struct Snapshot {
    pub current: Option<Bytes>,
    pub baseline: Option<Bytes>,
    pub previous: Option<Bytes>,
    published: bool,
}

impl Snapshot {
    pub fn next(&self, bytes: Bytes, baseline: Bytes, previous: Option<Bytes>) -> Self {
        let previous = previous.filter(|p| p != &bytes).or_else(|| self.previous.clone());
        Self { current: Some(bytes), baseline: Some(baseline), previous, published: true }
    }
}

#[derive(Clone)]
pub(super) struct Store {
    dir: PathBuf,
    pub scope: Arc<Scope>,
}

fn private(meta: &fs::Metadata) -> bool {
    meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
}

fn directory(path: &Path) -> Result<(), &'static str> {
    if !path.is_absolute() { return Err(STORAGE); }
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(|_| STORAGE)?;
    let meta = path.symlink_metadata().map_err(|_| STORAGE)?;
    if !meta.is_dir() || !private(&meta) { return Err(STORAGE); }
    Ok(())
}

fn read(path: &Path, limit: usize) -> Result<Option<Bytes>, &'static str> {
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(STORAGE),
    };
    let meta = file.metadata().map_err(|_| STORAGE)?;
    if !meta.is_file() || !private(&meta) || meta.nlink() != 1 || meta.len() > limit as u64 { return Err(STORAGE); }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|_| STORAGE)?;
    if bytes.is_empty() || bytes.len() > limit { return Err(STORAGE); }
    Ok(Some(Arc::new(bytes)))
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), &'static str> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join(name)).map_err(|_| STORAGE)?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|_| STORAGE)
}

impl Store {
    pub fn open(root: &Path, target: &Target) -> Result<Self, &'static str> {
        let parent = root.join("sync");
        directory(&parent)?;
        let dir = parent.join(&target.id);
        directory(&dir)?;
        let scope = Arc::new(Scope::sync_target(root, &dir, target.settings.provider == "file")?);
        Ok(Self { dir, scope })
    }

    // Read pre-review Linux slots in place. Never remove legacy conflict
    // siblings or treat an unpaired legacy upload as a confirmed baseline.
    pub fn snapshot(&self) -> Result<Snapshot, &'static str> {
        directory(self.dir.parent().ok_or(STORAGE)?)?;
        directory(&self.dir)?;
        let active = self.dir.join("active");
        match active.symlink_metadata() {
            Ok(_) => Self::decode(&active, true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::decode(&self.dir, false),
            Err(_) => Err(STORAGE),
        }
    }

    fn decode(dir: &Path, published: bool) -> Result<Snapshot, &'static str> {
        if published {
            let meta = dir.symlink_metadata().map_err(|_| STORAGE)?;
            if !meta.is_dir() || !private(&meta) { return Err(STORAGE); }
            for entry in dir.read_dir().map_err(|_| STORAGE)? {
                let name = entry.map_err(|_| STORAGE)?.file_name();
                if !matches!(name.to_str(), Some(PROFILE | STATE | BACKUP)) { return Err(STORAGE); }
            }
        }
        let current = read(&dir.join(PROFILE), MAX_PROFILE_BYTES)?;
        let baseline = read(&dir.join(STATE), STATE_LIMIT)?;
        let previous = read(&dir.join(BACKUP), MAX_PROFILE_BYTES)?;
        if (published && (current.is_none() || baseline.is_none())) || (baseline.is_some() && current.is_none()) {
            return Err(STORAGE);
        }
        Ok(Snapshot { current, baseline, previous, published })
    }

    pub fn scratch(&self, local: Option<&Bytes>, baseline: Option<&Bytes>) -> Result<TempDir, &'static str> {
        let temp = tempfile::tempdir_in(&self.dir).map_err(|_| STORAGE)?;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).map_err(|_| STORAGE)?;
        if let Some(data) = local { write(temp.path(), PROFILE, data)?; }
        if let Some(data) = baseline { write(temp.path(), STATE, data)?; }
        Ok(temp)
    }

    pub fn candidate(temp: &TempDir) -> Result<(Bytes, Bytes), &'static str> {
        Ok((read(&temp.path().join(PROFILE), MAX_PROFILE_BYTES)?.ok_or(STORAGE)?,
            read(&temp.path().join(STATE), STATE_LIMIT)?.ok_or(STORAGE)?))
    }

    pub fn prepare(&self, next: &Snapshot) -> Result<TempDir, &'static str> {
        let temp = self.scratch(next.current.as_ref(), next.baseline.as_ref())?;
        if let Some(bytes) = &next.previous { write(temp.path(), BACKUP, bytes)?; }
        File::open(temp.path()).and_then(|f| f.sync_all()).map_err(|_| STORAGE)?;
        Ok(temp)
    }

    // The window owns the final decision. A late worker can only drop its
    // private tempdir; it cannot advance an abandoned review's baseline.
    pub fn publish(&self, before: &Snapshot, next: &Snapshot, temp: &TempDir,
                   check: impl FnOnce() -> Result<(), &'static str>) -> Result<(), &'static str> {
        let active = self.dir.join("active");
        let _lock = lock_settings(&active, None).map_err(|_| "同步副本正忙，请稍后重试。")?;
        if Self::decode(temp.path(), true)? != *next || self.snapshot()? != *before { return Err(STALE); }
        check()?;
        let staged = CString::new(temp.path().as_os_str().as_bytes()).map_err(|_| STORAGE)?;
        let dest = CString::new(active.as_os_str().as_bytes()).map_err(|_| STORAGE)?;
        let flags = if before.published { libc::RENAME_EXCHANGE } else { libc::RENAME_NOREPLACE };
        // Both C strings live for the syscall. After exchange TempDir owns
        // the superseded directory, never the newly published version.
        let rc = unsafe { libc::renameat2(libc::AT_FDCWD, staged.as_ptr(), libc::AT_FDCWD, dest.as_ptr(), flags) };
        if rc != 0 { return Err(STORAGE); }
        Ok(())
    }
}
