//! User-selected, portable CNS1 snapshots. Only ciphertext crosses this boundary.
use super::{Etag, RemoteVault, SyncError, Target};
use cn_sync::{backend::verify_vault_envelope, profile::Settings, MIN_VAULT_LEN};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions}, io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::{MetadataExt, OpenOptionsExt}}, path::{Path, PathBuf},
};

const MAX_DOCUMENT: usize = cn_client::MAX_PROFILE_BYTES + MIN_VAULT_LEN;

pub(super) const PATH: &str = "请填写现有目录中的 .cns 文件绝对路径，不使用链接。";
pub(super) const EXISTS: &str = "备份文件已存在，未覆盖。请换用新文件名。";
pub(super) const SAVED: &str = "已新建加密备份，未修改原文或本机同步基线。";
pub(super) const IO: &str = "无法确认加密文件，请检查文件、目录权限和可用空间。";
pub(super) const CHANGED: &str = "加密文件已变化或被移除，未采用。请重新打开并审阅。";

pub(super) fn failure(error: SyncError) -> &'static str {
    match error {
        SyncError::Conflict => EXISTS,
        SyncError::InvalidState | SyncError::InvalidProfile => super::failure(error),
        SyncError::NotFound => "没有找到该备份文件。",
        SyncError::Vault(_) | SyncError::InvalidVault => "无法验证备份，请核对文件和独立加密口令。",
        _ => IO,
    }
}

pub(super) fn target(value: &str) -> Result<Target, &'static str> {
    let path = Path::new(value);
    if value.len() > 4096 || value.chars().any(char::is_control) || !path.is_absolute()
        || !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("cns"))
        || path.components().any(|c| c == std::path::Component::ParentDir) { return Err(PATH); }
    // A local rollback must still work with a removable drive disconnected.
    let id = format!("{:x}", Sha256::new().chain_update(b"file\0").chain_update(value.as_bytes()).finalize());
    let settings = Settings { provider: "file".into(), path: id.clone(), enabled: true,
        credential_ref: "native:session".into() };
    Ok(Target { id, label: format!("加密文件 · {value}"), settings })
}

// A review can outlive a removable drive. Do not hold its descriptor across
// the user's decision, or include host-specific IDs in the offline slot key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DirectoryId(u64, u64);

pub(super) struct Backup {
    directory: File,
    pub(super) directory_id: DirectoryId,
    parent: PathBuf,
    path: PathBuf,
    create: bool,
}

impl Backup {
    pub fn open(value: &str, create: bool) -> Result<Self, &'static str> {
        let requested = Path::new(value);
        let parent = requested.parent().ok_or(PATH)?;
        // Keep both the temporary file and publication relative to the same
        // open directory. A replaced path cannot redirect a pending operation.
        let directory = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent).map_err(|_| PATH)?;
        let base = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        if base.read_link().map_err(|_| PATH)? != parent { return Err(PATH); }
        let path = base.join(requested.file_name().ok_or(PATH)?);
        let metadata = directory.metadata().map_err(|_| PATH)?;
        let directory_id = DirectoryId(metadata.dev(), metadata.ino());
        Ok(Self { directory, directory_id, parent: parent.into(), path, create })
    }

    fn check_directory(&self) -> Result<(), SyncError> {
        let current = self.parent.symlink_metadata().map_err(|_| SyncError::Io)?;
        if !current.is_dir() || DirectoryId(current.dev(), current.ino()) != self.directory_id {
            return Err(SyncError::Io);
        }
        Ok(())
    }
}

fn revision(vault: &[u8]) -> Result<Etag, SyncError> {
    if !(MIN_VAULT_LEN + 1..=MAX_DOCUMENT).contains(&vault.len()) { return Err(SyncError::InvalidVault); }
    let digest = verify_vault_envelope(vault)?;
    Etag::from_bytes(format!("\"{digest}\"").as_bytes()).ok_or(SyncError::Unversioned)
}

impl RemoteVault for Backup {
    fn get(&self) -> Result<Option<(Vec<u8>, Etag)>, SyncError> {
        self.check_directory()?;
        if self.create {
            // Even identical contents must not turn a create into a successful update.
            return match self.path.symlink_metadata() {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Ok(_) => Err(SyncError::Conflict),
                Err(_) => Err(SyncError::Io),
            };
        }
        let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(SyncError::Io),
        };
        let meta = file.metadata().map_err(|_| SyncError::Io)?;
        if !meta.is_file() || meta.nlink() != 1 || meta.len() <= MIN_VAULT_LEN as u64 || meta.len() > MAX_DOCUMENT as u64 {
            return Err(SyncError::InvalidVault);
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(meta.len() + 1).read_to_end(&mut bytes).map_err(|_| SyncError::Io)?;
        if bytes.len() as u64 != meta.len() { return Err(SyncError::InvalidVault); }
        let tag = revision(&bytes)?;
        let current = self.path.symlink_metadata().map_err(|_| SyncError::Io)?;
        if current.dev() != meta.dev() || current.ino() != meta.ino()
            || current.ctime() != meta.ctime() || current.ctime_nsec() != meta.ctime_nsec() {
            return Err(SyncError::Io);
        }
        self.check_directory()?;
        Ok(Some((bytes, tag)))
    }

    fn put(&self, bytes: &[u8], expected: Option<Etag>) -> Result<Etag, SyncError> {
        if !self.create || expected.is_some() { return Err(SyncError::Conflict); }
        let tag = revision(bytes)?;
        self.check_directory()?;
        let parent = self.path.parent().ok_or(SyncError::Io)?;
        let mut staged = tempfile::NamedTempFile::new_in(parent).map_err(|_| SyncError::Io)?;
        staged.write_all(bytes).and_then(|_| staged.as_file().sync_all()).map_err(|_| SyncError::Io)?;
        self.check_directory()?;
        staged.persist_noclobber(&self.path).map_err(|error| match error.error.kind() {
            io::ErrorKind::AlreadyExists => SyncError::Conflict,
            _ => SyncError::Io,
        })?;
        self.directory.sync_all().map_err(|_| SyncError::Io)?;
        self.check_directory()?;
        Ok(tag)
    }
}
