//! Request a local desktop action, never a change on a remote controller.
use std::os::unix::{fs::MetadataExt, net::UnixDatagram};

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Method {
    LocalPort,
    SystemProxy,
    Tun,
}

pub(crate) fn request(method: Method) -> Result<&'static str, String> {
    let path = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or("没有可用的 Linux 桌面会话")?;
    let meta = path.symlink_metadata().map_err(|e| e.to_string())?;
    let uid = std::fs::metadata("/proc/self").map_err(|e| e.to_string())?.uid();
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err("桌面会话目录权限不安全".into());
    }
    let (command, note) = match method {
        Method::Tun => ("tun", "已请求桌面端确认增强模式"),
        Method::LocalPort => ("local-port", "已请求桌面端恢复为仅本地端口"),
        Method::SystemProxy => ("system-proxy", "已请求桌面端确认系统代理"),
    };
    let socket = UnixDatagram::unbound().map_err(|e| e.to_string())?;
    socket.set_nonblocking(true).map_err(|e| e.to_string())?;
    socket.send_to(command.as_bytes(), path.join("clashnext-takeover.sock"))
        .map_err(|_| "无法发送请求，请检查本机 ClashNext 桌面端是否正在运行")?;
    Ok(note)
}

pub(crate) fn shortcut(key: u8) -> String {
    request(match key { 3 => Method::LocalPort, 4 => Method::SystemProxy, 5 => Method::Tun,
        _ => return "未知接管方式".into() })
        .map(str::to_owned).unwrap_or_else(|error| error)
}
