use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
};

use std::os::unix::{fs::{FileTypeExt, MetadataExt}, net::UnixDatagram};

// A preference is only a label. Only the window's confirmation flow may acquire a lease.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Preference { Local, System, Tun }

impl Preference {
    pub fn label(self) -> &'static str {
        match self { Self::Local => "仅本地端口", Self::System => "系统代理", Self::Tun => "增强模式" }
    }

    pub fn load() -> Result<Self, &'static str> {
        Self::read(&crate::dns::path()?.with_file_name("takeover-preference"))
    }

    fn read(path: &std::path::Path) -> Result<Self, &'static str> {
        use std::{fs::OpenOptions, io::{ErrorKind, Read}, os::unix::fs::OpenOptionsExt};
        let invalid = "接管偏好无效或不可读。";
        let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::Local),
            Err(_) => return Err(invalid),
        };
        if !file.metadata().map_err(|_| invalid)?.is_file() { return Err(invalid); }
        let mut value = String::new();
        file.take(16).read_to_string(&mut value).map_err(|_| invalid)?;
        match value.as_str() {
            "local-port" => Ok(Self::Local),
            "system-proxy" => Ok(Self::System),
            "tun" => Ok(Self::Tun),
            _ => Err(invalid),
        }
    }

    pub fn save(self, expected: Self) -> Result<(), &'static str> {
        self.save_to(&crate::dns::path()?.with_file_name("takeover-preference"), expected)
    }

    fn save_to(self, path: &std::path::Path, expected: Self) -> Result<(), &'static str> {
        use std::os::unix::fs::DirBuilderExt;
        let failed = "无法确认接管偏好，请重新读取。";
        let dir = path.parent().ok_or(failed)?;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|_| failed)?;
        let _lock = cn_client::runtime_config::lock_settings(path, None).map_err(|_| failed)?;
        if Self::read(path)? != expected { return Err("接管偏好已更改，请重新读取。"); }
        let value = match self { Self::Local => "local-port", Self::System => "system-proxy", Self::Tun => "tun" };
        let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|_| failed)?;
        temp.write_all(value.as_bytes()).map_err(|_| failed)?;
        temp.as_file().sync_all().map_err(|_| failed)?;
        temp.persist(path).map_err(|_| failed)?;
        if Self::read(path)? != self { return Err(failed); }
        Ok(())
    }
}

#[test]
fn preference_round_trip_and_stale_writer_do_not_touch_the_proxy_lease() {
    use Preference::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("takeover-preference");
    assert_eq!(Preference::read(&path), Ok(Local));
    System.save_to(&path, Local).unwrap();
    assert!(Tun.save_to(&path, Local).is_err());
    assert_eq!(Preference::read(&path), Ok(System));
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    Tun.save_to(&path, System).unwrap();
    assert_eq!(Preference::read(&path), Ok(Tun));
    Local.save_to(&path, Tun).unwrap();
    assert_eq!(Preference::read(&path), Ok(Local));
    std::fs::write(&path, b"system-proxy\nconfirm").unwrap();
    assert!(Preference::read(&path).is_err());
    assert!(System.save_to(&path, Local).is_err());
}

// Only the local, owner-private session directory is eligible. There is no TCP control port.
pub struct TakeoverInbox {
    socket: UnixDatagram,
    path: std::path::PathBuf,
    inode: u64,
}

impl TakeoverInbox {
    pub fn bind() -> Option<Self> {
        let dir = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
        let meta = dir.symlink_metadata().ok()?;
        let uid = std::fs::metadata("/proc/self").ok()?.uid();
        if !dir.is_absolute() || !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return None;
        }
        let path = dir.join("clashnext-takeover.sock");
        if let Ok(old) = path.symlink_metadata() {
            if !old.file_type().is_socket() || old.uid() != uid { return None; }
            let probe = UnixDatagram::unbound().ok()?;
            if probe.connect(&path).err()?.kind() != std::io::ErrorKind::ConnectionRefused { return None; }
            std::fs::remove_file(&path).ok()?;
        }
        let socket = UnixDatagram::bind(&path).ok()?;
        socket.set_nonblocking(true).ok()?;
        let inode = path.symlink_metadata().ok()?.ino();
        Some(Self { socket, path, inode })
    }

    pub fn receive(&self) -> Option<String> {
        let mut data = [0u8; 32];
        let n = self.socket.recv(&mut data).ok()?;
        match &data[..n] {
            b"local-port" => Some("local-port".into()),
            b"system-proxy" => Some("system-proxy".into()),
            b"tun" => Some("tun".into()),
            _ => None,
        }
    }
}

impl Drop for TakeoverInbox {
    fn drop(&mut self) {
        if self.path.symlink_metadata().is_ok_and(|meta| meta.ino() == self.inode) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub const DISPLAY_FONT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/Saira-Display.ttf"));
pub const UI_FONT: &[u8] = include_bytes!("../../shared/fonts/HYTangMeiRen55W.ttf");
pub const WORDMARK_FONT: &[u8] = include_bytes!("../../shared/fonts/ClashNextDisplay.ttf");

pub struct Tray {
    pub actions: Receiver<String>,
    status: SyncSender<String>,
}

impl Tray {
    pub fn start() -> Self {
        let (actions_tx, actions) = mpsc::channel();
        let (status, lines) = mpsc::sync_channel::<String>(1);
        thread::spawn(move || {
            // Asset bytes precede the JSON stream. The child owns the font
            // descriptor and standalone icon, even if the window is killed.
            let icon = std::env::current_exe().ok()
                .map(|path| path.with_file_name("clashnext.png")).filter(|path| path.is_file());
            let png: &[u8] = if icon.is_some() { &[] } else { include_bytes!("../clashnext.png") };
            let Ok(mut child) = Command::new("/usr/bin/python3")
                .args(["-I", "-u", "-c", include_str!("tray.py")])
                .arg(icon.unwrap_or_default())
                .arg(DISPLAY_FONT.len().to_string())
                .arg(UI_FONT.len().to_string())
                .arg(png.len().to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
            else {
                return;
            };
            let mut input = child.stdin.take().unwrap();
            let output = child.stdout.take().unwrap();
            thread::spawn(move || {
                for asset in [DISPLAY_FONT, UI_FONT, png] {
                    if input.write_all(asset).is_err() { return; }
                }
                for line in lines {
                    if writeln!(input, "{line}").is_err() {
                        break;
                    }
                }
            });
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if actions_tx.send(line).is_err() {
                    break;
                }
            }
            let _ = child.wait();
        });
        Self { actions, status }
    }
    pub fn publish(&self, state: String) {
        let _ = self.status.try_send(state);
    }
}

pub async fn system_dark() -> bool {
    let out = tokio::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--timeout",
            "2",
            "--dest",
            "org.freedesktop.portal.Desktop",
            "--object-path",
            "/org/freedesktop/portal/desktop",
            "--method",
            "org.freedesktop.portal.Settings.Read",
            "org.freedesktop.appearance",
            "color-scheme",
        ])
        .output()
        .await;
    out.is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("uint32 1"))
}
