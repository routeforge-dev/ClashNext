//! Stage a private local file without a visible name. Only the current UI request
//! may publish it; dropping a cancelled or stale reply discards the inode.
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
};

pub(super) const PATH: &str = "请填写本地文件的绝对路径，不使用符号链接。";
const WRITE: &str = "未能新建文件，请检查目录权限和磁盘空间。";
pub(super) const EXISTS: &str = "目标已存在，未覆盖。请换用新文件名。";

pub(super) fn check_path(path: &Path) -> Result<(), &'static str> {
    if !path.is_absolute() || path.file_name().is_none() || path.as_os_str().len() > 4096
        || path.to_string_lossy().chars().any(char::is_control)
        || path.components().any(|part| part == std::path::Component::ParentDir)
        || path.as_os_str().as_encoded_bytes().ends_with(b"/")
        || path.as_os_str().as_encoded_bytes().ends_with(b"/.") {
        return Err(PATH);
    }
    Ok(())
}

pub(super) fn descriptor(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

pub(super) struct Export {
    staged: File,
    directory: File,
    target: PathBuf,
}

impl Export {
    pub(super) fn stage(target: PathBuf, data: &[u8]) -> Result<Self, &'static str> {
        check_path(&target)?;
        let parent = target.parent().ok_or(PATH)?;
        let directory = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent).map_err(|_| PATH)?;
        let base = descriptor(&directory);
        if base.read_link().map_err(|_| PATH)? != parent { return Err(PATH); }
        let mut staged = OpenOptions::new().write(true).mode(0o600).custom_flags(libc::O_TMPFILE)
            .open(base).map_err(|err| match err.raw_os_error() {
                Some(libc::EOPNOTSUPP) => "此目录不支持匿名临时文件，请改用支持安全新建的本地目录。",
                _ => WRITE,
            })?;
        staged.write_all(data).and_then(|_| staged.sync_all()).map_err(|_| WRITE)?;
        Ok(Self { staged, directory, target })
    }

    pub(super) fn publish(&self) -> Result<(), &'static str> {
        let base = descriptor(&self.directory);
        if base.read_link().map_err(|_| PATH)? != self.target.parent().ok_or(PATH)? { return Err(PATH); }
        let source = CString::new(descriptor(&self.staged).as_os_str().as_encoded_bytes()).map_err(|_| WRITE)?;
        let name = CString::new(self.target.file_name().ok_or(PATH)?.as_encoded_bytes()).map_err(|_| PATH)?;
        // SAFETY: both descriptors and both NUL-terminated paths live through linkat.
        // Follow only our own /proc descriptor. An existing destination always fails.
        let result = unsafe { libc::linkat(libc::AT_FDCWD, source.as_ptr(), self.directory.as_raw_fd(),
            name.as_ptr(), libc::AT_SYMLINK_FOLLOW) };
        if result == 0 { return Ok(()); }
        if io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists { Err(EXISTS) } else { Err(WRITE) }
    }
}
