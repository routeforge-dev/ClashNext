//! The job member owns the non-persistent adapter. Only its parent installs routes.
use clap::Parser;
use cn_dataplane::{
    runtime::ProxyRuntime,
    tun::{QueueError, UserspaceTunEngine},
};
use cn_dns::configured::ConfiguredDns;
use ring::digest::{digest, SHA256};
use std::{
    ffi::{c_void, OsString},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::PathBuf,
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};

const MTU: usize = 1500;
type Handle = *mut c_void;
type Close = unsafe extern "system" fn(Handle);
type Receive = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
type Release = unsafe extern "system" fn(Handle, *mut u8);
type Allocate = unsafe extern "system" fn(Handle, u32) -> *mut u8;

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, len: u32) -> u32;
    fn LoadLibraryExW(path: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: Handle) -> i32;
    fn IsProcessInJob(process: Handle, job: Handle, result: *mut i32) -> i32;
    fn GetCurrentProcess() -> Handle;
}

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(s: usize, level: i32, opt: i32, value: *const u32, len: i32) -> i32;
    fn getsockopt(s: usize, level: i32, opt: i32, value: *mut u32, len: *mut i32) -> i32;
    fn WSAGetLastError() -> i32;
}

fn protect(socket: u64, v4: u32, v6: u32) -> io::Result<()> {
    let s = usize::try_from(socket).map_err(|_| io::Error::other("invalid socket"))?;
    // SO_PROTOCOL_INFOW on unbound sockets; iAddressFamily is at offset 76.
    let mut info = [0u32; 160];
    let mut len = std::mem::size_of_val(&info) as i32;
    unsafe {
        if getsockopt(s, 0xffff, 0x2005, info.as_mut_ptr(), &mut len) != 0 || len < 80 {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        // IP_UNICAST_IF takes network order; IPV6_UNICAST_IF takes host order.
        let (level, index, value) = match info[19] {
            2 if v4 != 0 => (0, v4, v4.to_be()),
            23 if v6 != 0 => (41, v6, v6),
            _ => return Err(io::Error::other("no protected egress for socket")),
        };
        if setsockopt(s, level, 31, &value, 4) != 0 {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        let (mut selected, mut size) = (0, 4);
        if getsockopt(s, level, 31, &mut selected, &mut size) != 0 || size != 4 || selected != index {
            return Err(io::Error::other("protected egress mismatch"));
        }
        Ok(())
    }
}

fn from_adapter(data: &[u8]) -> bool {
    match data.first().map(|b| b >> 4) {
        Some(4) => data.len() >= 20 && data[12..16] == [192, 0, 2, 2],
        Some(6) => {
            let local = std::net::Ipv6Addr::new(0x2001, 2, 0, 1, 0, 0, 0, 2);
            data.len() >= 40 && data[8..24] == local.octets()
        }
        _ => false,
    }
}

// The Windows host holds read-only, deny-write/delete handles on both inputs
// through readiness. Reuse the CLI's loaders; do not bind a separate DNS server.
fn tun_profile() -> Result<cn_ir::model::IrProfile, String> {
    use super::{profile_bytes, profile_dir, Cli, Command, ProxyAction};
    use cn_client::runtime_config::{compose_with_state, read_settings};

    let cli = Cli::try_parse().map_err(|_| "TUN args")?;
    let Command::Proxy(ProxyAction::Serve(args)) = cli.command else {
        return Err("expected proxy serve".into());
    };
    let path = &args.profile;
    let base = profile_dir(path);
    let state = args.state_dir.as_deref().unwrap_or(base);
    if let Some(settings) = &args.settings_file {
        let config = compose_with_state(
            args.format.config_name(),
            &profile_bytes(path)?,
            &read_settings(settings)?,
            Some(base),
            Some(state),
        )?;
        Ok(config.ir)
    } else {
        let text = super::read_profile(path)?;
        if args.managed_revision.is_some() {
            cn_ir::clash::import_clash_yaml(&text).map_err(|e| e.to_string())
        } else {
            super::load_cached(args.format, &text, path, state)
        }
    }
}

struct Library(Handle);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}

impl Library {
    fn load() -> io::Result<Self> {
        let mut buf = [0u16; 32768];
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return Err(io::Error::last_os_error());
        }
        let dir = PathBuf::from(OsString::from_wide(&buf[..n]));
        let path = dir.join("wintun.dll");
        let pin = fs::read_to_string(dir.join("ClashNext-Wintun.sha256"))?;
        // Re-check the administrator-provisioned pin, denying rename/write through load.
        let mut file = OpenOptions::new().read(true).share_mode(1).open(&path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let hash: String = digest(&SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if !pin.trim().eq_ignore_ascii_case(&hash) {
            return Err(io::Error::other("Wintun pin mismatch"));
        }
        let mut wide = buf[..n].to_vec();
        wide.extend("\\wintun.dll\0".encode_utf16());
        // LOAD_LIBRARY_SEARCH_SYSTEM32 only, including transitive imports.
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), 0x800) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(module))
    }
}

pub(super) struct Session {
    _library: Library,
    adapter: Handle,
    ring: Handle,
    close: Close,
    end: Close,
    receive: Receive,
    release: Release,
    allocate: Allocate,
    send: Release,
    luid: u64,
    engine: UserspaceTunEngine,
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            if !self.ring.is_null() {
                (self.end)(self.ring);
            }
            (self.close)(self.adapter);
        }
    }
}

impl Session {
    pub(super) fn open(runtime: &Arc<ProxyRuntime>, index: u32) -> io::Result<Self> {
        let mut command = [0u8; 8];
        io::stdin().read_exact(&mut command)?;
        let v6 = u32::from_le_bytes(command[4..].try_into().unwrap());
        let sandbox = matches!(
            runtime.network_scope(),
            cn_dataplane::NetworkScope::LoopbackSandbox
        );
        let mut attached = 0;
        if &command[..4] != b"TUN2"
            || index == 0
            || (!sandbox && (v6 == 0 || std::env::var_os("GITHUB_ACTIONS").is_some()))
            || unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut attached) } == 0
            || attached == 0
        {
            return Err(io::Error::other("unsupervised TUN"));
        }
        let profile = tun_profile().map_err(io::Error::other)?;
        let dns = ConfiguredDns::for_tun(&profile.dns)?;
        runtime.set_socket_protector(Some(Arc::new(move |s| {
            if sandbox {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            protect(s, index, v6)
        })));
        runtime.attach_tun_dns(&profile, dns);
        let engine = UserspaceTunEngine::start(
            Arc::clone(runtime),
            MTU as u16,
            &tokio::runtime::Handle::current(),
        )?;
        let library = Library::load()?;
        // Resolve every required WINAPI export before allocating either handle.
        macro_rules! export {
            ($name:literal, $ty:ty) => {{
                let p = unsafe { GetProcAddress(library.0, concat!($name, "\0").as_ptr()) };
                if p.is_null() {
                    return Err(io::Error::last_os_error());
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
            }};
        }
        type Create = unsafe extern "system" fn(*const u16, *const u16, *const u8) -> Handle;
        type Start = unsafe extern "system" fn(Handle, u32) -> Handle;
        type GetLuid = unsafe extern "system" fn(Handle, *mut u64);
        let create = export!("WintunCreateAdapter", Create);
        let start = export!("WintunStartSession", Start);
        let get_luid = export!("WintunGetAdapterLUID", GetLuid);
        let close = export!("WintunCloseAdapter", Close);
        let end = export!("WintunEndSession", Close);
        let receive = export!("WintunReceivePacket", Receive);
        let release = export!("WintunReleaseReceivePacket", Release);
        let allocate = export!("WintunAllocateSendPacket", Allocate);
        let send = export!("WintunSendPacket", Release);
        let name: Vec<_> = "ClashNext\0".encode_utf16().collect();
        let adapter = unsafe { create(name.as_ptr(), name.as_ptr(), ptr::null()) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut session = Self {
            _library: library,
            adapter,
            ring: ptr::null_mut(),
            close,
            end,
            receive,
            release,
            allocate,
            send,
            luid: 0,
            engine,
        };
        unsafe { get_luid(adapter, &mut session.luid) };
        session.ring = unsafe { start(adapter, 0x400000) };
        if session.ring.is_null() || session.luid == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(session)
    }

    pub(super) fn luid(&self) -> u64 {
        self.luid
    }

    pub(super) async fn run(self) -> io::Result<()> {
        use std::sync::mpsc::{sync_channel, TryRecvError};
        let (sample, requests) = sync_channel(1);
        std::thread::spawn(move || {
            let mut command = [0];
            while io::stdin().read_exact(&mut command).is_ok() && command == [b'S'] {
                if sample.try_send(()).is_err() {
                    break;
                }
            }
        });
        let mut out = [0; MTU];
        let (mut rx, mut tx, mut drops) = (0u64, 0u64, 0u64);
        let mut report = Instant::now();
        loop {
            let mut busy = false;
            for _ in 0..64 {
                let mut len = 0;
                let packet = unsafe { (self.receive)(self.ring, &mut len) };
                if packet.is_null() {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(259) {
                        break; // ERROR_NO_MORE_ITEMS
                    }
                    return Err(err);
                }
                busy = true;
                // The engine copies before returning. Release even on queue pressure.
                let data = unsafe { std::slice::from_raw_parts(packet, len as usize) };
                let result = if from_adapter(data) {
                    self.engine.send_packet(data)
                } else {
                    Err(QueueError::Invalid)
                };
                unsafe { (self.release)(self.ring, packet) };
                match result {
                    Ok(()) => rx += 1,
                    Err(QueueError::Closed) => return Err(io::Error::other("engine closed")),
                    Err(_) => drops += 1,
                }
            }
            for _ in 0..64 {
                let n = match self.engine.recv_packet(&mut out) {
                    Ok(n) => n,
                    Err(QueueError::Again) => break,
                    Err(_) => return Err(io::Error::other("engine output unavailable")),
                };
                busy = true;
                let packet = unsafe { (self.allocate)(self.ring, n as u32) };
                if packet.is_null() {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(111) {
                        drops += 1; // ERROR_BUFFER_OVERFLOW: bounded ring full
                        continue;
                    }
                    return Err(err);
                }
                unsafe {
                    ptr::copy_nonoverlapping(out.as_ptr(), packet, n);
                    (self.send)(self.ring, packet);
                }
                tx += 1;
            }
            match requests.try_recv() {
                Ok(()) => {
                    writeln!(io::stdout(), "{rx} {tx} {drops}")?;
                    io::stdout().flush()?;
                    report = Instant::now();
                }
                Err(TryRecvError::Disconnected) => return Ok(()),
                Err(TryRecvError::Empty) if report.elapsed() > Duration::from_secs(60) => {
                    return Err(io::Error::other("TUN supervisor timeout"));
                }
                Err(TryRecvError::Empty) => {}
            }
            if busy {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, os::windows::io::AsRawSocket};

    #[test]
    fn ipv4_bypass_is_set_before_traffic_and_invalid_handles_fail() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let raw = socket.as_raw_socket();
        protect(raw as u64, 1, 0).unwrap(); // Windows loopback interface
        let (mut value, mut len) = (0, 4);
        let result = unsafe { getsockopt(raw as usize, 0, 31, &mut value, &mut len) };
        assert_eq!(result, 0);
        // Winsock returns IP_UNICAST_IF in host order, unlike the setter.
        assert_eq!(len, 4);
        assert_eq!(value, 1);
        assert!(protect(raw as u64, 0, 1).is_err());
        assert!(protect(u64::MAX, 1, 1).is_err());
    }

    #[test]
    fn ipv6_requires_its_own_verified_egress() {
        let socket = UdpSocket::bind("[::1]:0").unwrap();
        let raw = socket.as_raw_socket() as u64;
        assert!(protect(raw, 1, 0).is_err());
        protect(raw, 0, 1).unwrap();
    }

    #[test]
    fn only_full_headers_with_owned_sources_enter_the_stack() {
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[12..16].copy_from_slice(&[192, 0, 2, 2]);
        assert!(from_adapter(&v4));
        assert!(!from_adapter(&v4[..19]));
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[8..24].copy_from_slice(&0x20010002000000010000000000000002u128.to_be_bytes());
        assert!(from_adapter(&v6));
        assert!(!from_adapter(&v6[..39]));
        v6[23] = 3;
        assert!(!from_adapter(&v6));
        assert!(!from_adapter(&[]));
    }
}
