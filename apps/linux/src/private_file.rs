//! Stage a private local file without a visible name. Only the current UI request
//! may publish it; dropping a cancelled or stale reply discards the inode.
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::{MetadataExt, OpenOptionsExt}},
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

// Shared PCAP envelope. Each caller validates its own record count, link
// headers and wire lengths before any bytes are staged.
pub(super) fn decode_pcap(hex: &str, limit: usize) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 || hex.len() / 2 > limit || !hex.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let bytes = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i+2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    if !bytes.starts_with(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]) || bytes.get(20..24)? != 101u32.to_le_bytes() {
        return None;
    }
    Some(bytes)
}

pub(super) fn descriptor(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

pub(super) struct Export {
    staged: File,
    directory: File,
    target: PathBuf,
    private_directory: bool,
}

fn check_directory(directory: &File) -> Result<(), &'static str> {
    let metadata = directory.metadata().map_err(|_| PATH)?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err("请选择仅当前用户可访问的私有目录。");
    }
    Ok(())
}

impl Export {
    pub(super) fn stage(target: PathBuf, data: &[u8]) -> Result<Self, &'static str> {
        Self::stage_in_directory(target, data, false)
    }

    pub(super) fn stage_headers(target: PathBuf, data: &[u8]) -> Result<Self, &'static str> {
        Self::stage_in_directory(target, data, true)
    }

    fn stage_in_directory(target: PathBuf, data: &[u8], private_directory: bool) -> Result<Self, &'static str> {
        check_path(&target)?;
        let parent = target.parent().ok_or(PATH)?;
        let directory = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent).map_err(|_| PATH)?;
        if private_directory { check_directory(&directory)?; }
        let base = descriptor(&directory);
        if base.read_link().map_err(|_| PATH)? != parent { return Err(PATH); }
        let mut staged = OpenOptions::new().write(true).mode(0o600).custom_flags(libc::O_TMPFILE)
            .open(base).map_err(|err| match err.raw_os_error() {
                Some(libc::EOPNOTSUPP) => "此目录不支持匿名临时文件，请改用支持安全新建的本地目录。",
                _ => WRITE,
            })?;
        staged.write_all(data).and_then(|_| staged.sync_all()).map_err(|_| WRITE)?;
        Ok(Self { staged, directory, target, private_directory })
    }

    pub(super) fn publish(&self) -> Result<(), &'static str> {
        if self.private_directory { check_directory(&self.directory)?; }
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
