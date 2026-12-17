use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
};

use std::os::unix::{fs::{FileTypeExt, MetadataExt}, net::UnixDatagram};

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

pub struct Tray {
    pub actions: Receiver<String>,
    status: SyncSender<String>,
}

impl Tray {
    pub fn start() -> Self {
        let (actions_tx, actions) = mpsc::channel();
        let (status, lines) = mpsc::sync_channel::<String>(1);
        thread::spawn(move || {
            let icon = std::env::current_exe()
                .ok()
                .map(|path| path.with_file_name("clashnext.png"));
            let Ok(mut child) = Command::new("/usr/bin/python3")
                .args(["-I", "-u", "-c", include_str!("tray.py")])
                .args(icon)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
            else {
                return;
            };
            let mut input = child.stdin.take().unwrap();
            let output = child.stdout.take().unwrap();
            thread::spawn(move || {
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
