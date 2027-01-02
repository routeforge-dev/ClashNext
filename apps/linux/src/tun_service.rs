//! Socket-activated, separate-UID TUN worker. The GUI never has CAP_NET_ADMIN.
use crate::profile;
use cn_dataplane::{runtime::ProxyRuntime, tun::{QueueError, UserspaceTunEngine}};
use cn_dns::configured::SharedDns;
use cn_ir::model::RoutingMode;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::{AsRawFd, FromRawFd}, unix::{fs::{MetadataExt, OpenOptionsExt}, net::UnixStream}},
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

pub const DEFAULT_MTU: u16 = 1500;
const PREF: &str = "10901";
const TABLE: &str = "40901";
const DEVICE: &str = "cnxt0";
const FAMILIES: [(&str, &str, &str); 2] = [
    ("-4", "192.0.2.2/32", "198.51.100.1"),
    ("-6", "2001:2:0:1::2/128", "2001:db8::1"),
];
pub const VERSION: &[u8; 4] = b"CNT4";
// Unlike legacy X (close without a reply), Z requires a post-release receipt.
pub(super) const RELEASE: u8 = b'Z';
pub(super) const RELEASED: &[u8] = b"released";
// Available only inside the authenticated, running CNT4 session. No file names
// or interface selectors cross the privilege boundary.
pub(super) const HEADERS: u8 = b'P';
pub(super) const HEADER_CAPABILITY: &str = "tun-headers-v1";
pub(super) const HEADER_REQUEST_LIMIT: usize = 512;
pub(super) const HEADER_REPLY_LIMIT: usize = 40 * 1024;
pub(super) const NETWORK: u8 = b'N';
pub(super) const NETWORK_CAPABILITY: &str = "tun-network-controls-v1";
pub(super) const NETWORK_LIMIT: usize = 512;
pub(super) const MEASURE: u8 = b'B';
pub(super) const MEASURE_CAPABILITY: &str = "tun-measurements-v1";
pub(super) const MEASURE_LIMIT: usize = 4096;
pub const QUERY_LIMIT: usize = 2048;
pub const REPORT_LIMIT: usize = 256 * 1024;
pub const SETTINGS_LIMIT: usize = 1024 * 1024;
pub const SELECT_LIMIT: usize = 8192;
pub const SNAPSHOT_LIMIT: usize = 16 * 1024 * 1024;

fn ip(args: &[&str]) -> io::Result<Vec<u8>> {
    let result = Command::new("/usr/sbin/ip").env_clear().args(args).output()?;
    if !result.status.success() {
        return Err(io::Error::other("TUN network operation rejected"));
    }
    Ok(result.stdout)
}

fn rows(args: &[&str]) -> io::Result<Vec<serde_json::Value>> {
    Ok(serde_json::from_slice(&ip(args)?)?)
}

fn table(row: &serde_json::Value, id: &str) -> bool {
    row["table"] == id || row["table"].as_u64().is_some_and(|n| n.to_string() == id)
}

// Numeric output also covers locally named tables. Never override an earlier VPN
// policy, reuse a table referenced by another rule or shadow an existing subnet.
fn preflight(family: &str, addr: &str) -> io::Result<()> {
    let rules = rows(&["-N", "-j", family, "rule", "show"])?;
    let routes = rows(&["-N", "-j", family, "route", "show", "table", "all"])?;
    let overlap = rows(&["-N", "-j", family, "route", "show", "table", "all", "match", addr])?;
    if rules.iter().any(|r| {
        let priority = r["priority"].as_u64().unwrap_or(0);
        table(r, TABLE) || (priority <= 10901 && !(priority == 0 && (table(r, "255") || table(r, "local"))))
    }) || routes.iter().any(|r| table(r, TABLE))
        || overlap.iter().any(|r| !matches!(r["dst"].as_str(), Some("default" | "0.0.0.0/0" | "::/0")))
    {
        return Err(io::Error::other("TUN route slot in use"));
    }
    Ok(())
}

// systemd keeps this per-instance directory alive through ExecStopPost, including SIGKILL.
fn journal(family: &str) -> io::Result<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("RUNTIME_DIRECTORY")
        .ok_or_else(|| io::Error::other("missing service directory"))?);
    let meta = dir.symlink_metadata()?;
    if !dir.is_absolute() || !meta.is_dir() || meta.mode() & 0o077 != 0
        || meta.uid() == 0 || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(io::Error::other("unsafe service directory"));
    }
    Ok(dir.join(format!("cnxt{family}")))
}

fn release(family: &str, uid: &str) -> io::Result<()> {
    let path = journal(family)?;
    // Only delete our exact selector. The journal can predate rule insertion.
    if let Err(error) = ip(&[family, "rule", "del", "pref", PREF, "uidrange", uid,
                              "lookup", TABLE, "protocol", "221"]) {
        if !ip(&[family, "rule", "show", "pref", PREF])?.is_empty() { return Err(error); }
    }
    fs::remove_file(path)
}

fn recover(family: &str) -> io::Result<()> {
    let path = journal(family)?;
    if !path.try_exists()? { return Ok(()); }
    let mut marker = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
    let mut value = String::new();
    marker.read_to_string(&mut value)?;
    let uid = value.parse::<u32>().map_err(io::Error::other)?;
    if uid == 0 || uid == unsafe { libc::geteuid() } { return Err(io::Error::other("invalid user")); }
    release(family, &format!("{uid}-{uid}"))
}

pub fn cleanup() -> io::Result<()> {
    // Try every lease even when an individual journal is damaged.
    release_dns().and(recover("-6")).and(recover("-4"))
}

fn nft(script: &str) -> io::Result<()> {
    let mut child = Command::new("/usr/sbin/nft").env_clear().args(["-f", "-"])
        .stdin(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let written = child.stdin.take().unwrap().write_all(script.as_bytes());
    let status = child.wait()?;
    written?;
    if !status.success() { return Err(io::Error::other("DNS redirection unavailable")); }
    Ok(())
}

fn nft_output(args: &[&str]) -> io::Result<Vec<u8>> {
    let output = Command::new("/usr/sbin/nft").env_clear().args(args).output()?;
    if !output.status.success() { return Err(io::Error::other("DNS lease unavailable")); }
    Ok(output.stdout)
}

fn dns_handle(table: &str) -> io::Result<Option<u64>> {
    let listing: serde_json::Value = serde_json::from_slice(&nft_output(&["-j", "-a", "list", "tables", "inet"])?)?;
    let entries = listing["nftables"].as_array().ok_or_else(|| io::Error::other("invalid table list"))?;
    for entry in entries {
        let row = &entry["table"];
        if row["family"] == "inet" && row["name"] == table {
            return row["handle"].as_u64().map(Some).ok_or_else(|| io::Error::other("missing table handle"));
        }
    }
    Ok(None)
}

fn dns_rules(table: &str) -> io::Result<Vec<u8>> {
    // No counters or timeouts: numeric output with handles is stable across traffic.
    nft_output(&["-j", "-n", "-a", "list", "table", "inet", table])
}

fn initial_handle(table: &str, rules: &[u8], port: u16, port6: u16) -> io::Result<u64> {
    let listing: serde_json::Value = serde_json::from_slice(rules)?;
    let entries = listing["nftables"].as_array().ok_or_else(|| io::Error::other("invalid DNS table"))?;
    let mut counts = [0; 3];
    let mut destinations = [false; 2];
    let mut handle = None;
    for entry in entries {
        if entry["table"]["name"] == table && entry["table"]["family"] == "inet" {
            handle = entry["table"]["handle"].as_u64();
        }
        if let Some(rule) = entry.get("rule") {
            match rule["chain"].as_str() {
                Some("isolate") => counts[0] += 1,
                Some("stub") => {
                    counts[1] += 1;
                    let nat = rule["expr"].as_array().and_then(|expr| expr.iter().find_map(|v| v.get("dnat")))
                        .ok_or_else(|| io::Error::other("missing DNS target"))?;
                    if nat["addr"] == "127.0.0.1" && nat["port"] == port { destinations[0] = true; }
                    if nat["addr"] == "::1" && nat["port"] == port6 { destinations[1] = true; }
                }
                Some("private") => counts[2] += 1,
                _ => return Err(io::Error::other("unexpected DNS rule")),
            }
        }
    }
    handle.filter(|_| counts == [4, 2, 2] && destinations == [true, true])
        .ok_or_else(|| io::Error::other("incomplete DNS lease"))
}

fn release_dns() -> io::Result<()> {
    let marker = journal("-dns")?;
    if !marker.try_exists()? { return Ok(()); }
    let mut value = String::new();
    OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&marker)?.read_to_string(&mut value)?;
    let (suffix, handle) = match value.split_once(':') {
        Some((suffix, id)) => (suffix, Some(id.parse::<u64>().map_err(io::Error::other)?)),
        None => (value.as_str(), None),
    };
    if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("invalid DNS lease"));
    }
    let table = format!("cnxt_{suffix}");
    if let Some(current) = dns_handle(&table)? {
        // A crash between the atomic nft batch and the handle journal leaves only
        // the creation marker. Never delete a replacement table by name.
        let owned = match handle {
            Some(id) => id == current,
            None => {
                let rules = nft_output(&["-n", "list", "table", "inet", &table])?;
                String::from_utf8_lossy(&rules).contains(&format!("comment \"cnxt-{suffix}\""))
            }
        };
        if owned { nft(&format!("delete table inet handle {current}\n"))?; }
    }
    fs::remove_file(marker)
}

// Own the journal before the first nft operation, including partial startup.
struct DnsLease;

impl Drop for DnsLease {
    fn drop(&mut self) { let _ = release_dns(); }
}

struct StubDns {
    tasks: [tokio::task::JoinHandle<io::Result<()>>; 2],
    table: String,
    rules: Vec<u8>,
    _lease: DnsLease,
}

impl StubDns {
    fn start(uid: u32, dns: SharedDns, executor: &tokio::runtime::Runtime) -> io::Result<Self> {
        let marker = journal("-dns")?;
        let suffix = fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim().replace('-', "");
        if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other("invalid lease identifier"));
        }
        let tcp = executor.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let port = tcp.local_addr()?.port();
        let udp = executor.block_on(tokio::net::UdpSocket::bind(tcp.local_addr()?))?;
        let tcp6 = executor.block_on(tokio::net::TcpListener::bind("[::1]:0"))?;
        let port6 = tcp6.local_addr()?.port();
        let udp6 = executor.block_on(tokio::net::UdpSocket::bind(tcp6.local_addr()?))?;
        let table = format!("cnxt_{suffix}");
        let mut tmp = tempfile::NamedTempFile::new_in(marker.parent().unwrap())?;
        tmp.write_all(suffix.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(&marker).map_err(|e| e.error)?;
        let lease = DnsLease;
        // UDP tuples can be immediately reused by another UID. TCP handshake
        // packets may lack socket ownership, so leave TCP in its normal zone.
        let zone = u16::from_str_radix(&suffix[..4], 16).map_err(io::Error::other)?.max(1);
        let worker = unsafe { libc::geteuid() };
        nft(&format!("create table inet {table} {{ comment \"cnxt-{suffix}\"; }}\n\
            add chain inet {table} isolate {{ type filter hook output priority -300; policy accept; }}\n\
            add rule inet {table} isolate meta skuid {uid} ip daddr 127.0.0.0/8 udp dport 53 ct zone set {zone}\n\
            add rule inet {table} isolate meta skuid {uid} ip6 daddr ::1 udp dport 53 ct zone set {zone}\n\
            add rule inet {table} isolate meta skuid {worker} ip saddr 127.0.0.1 udp sport {port} ct zone set {zone}\n\
            add rule inet {table} isolate meta skuid {worker} ip6 saddr ::1 udp sport {port6} ct zone set {zone}\n\
            add chain inet {table} stub {{ type nat hook output priority -105; policy accept; }}\n\
            add rule inet {table} stub meta skuid {uid} ip daddr 127.0.0.0/8 meta l4proto {{ tcp, udp }} th dport 53 dnat ip to 127.0.0.1:{port}\n\
            add rule inet {table} stub meta skuid {uid} ip6 daddr ::1 meta l4proto {{ tcp, udp }} th dport 53 dnat ip6 to [::1]:{port6}\n\
            add chain inet {table} private {{ type filter hook output priority -5; policy accept; }}\n\
            add rule inet {table} private meta skuid != {uid} ip daddr 127.0.0.1 meta l4proto {{ tcp, udp }} th dport {port} reject\n\
            add rule inet {table} private meta skuid != {uid} ip6 daddr ::1 meta l4proto {{ tcp, udp }} th dport {port6} reject\n"))?;
        let rules = dns_rules(&table)?;
        let handle = initial_handle(&table, &rules, port, port6)?;
        let mut tmp = tempfile::NamedTempFile::new_in(marker.parent().unwrap())?;
        write!(tmp, "{suffix}:{handle}")?;
        tmp.as_file().sync_all()?;
        tmp.persist(marker).map_err(|e| e.error)?;
        Ok(Self { table, rules, _lease: lease, tasks: [
            executor.spawn(dns.clone().serve(udp, tcp)), executor.spawn(dns.serve(udp6, tcp6)),
        ] })
    }

    fn verify(&self) -> io::Result<()> {
        if self.tasks.iter().any(|t| t.is_finished()) { return Err(io::Error::other("DNS listener stopped")); }
        if dns_rules(&self.table)? != self.rules { return Err(io::Error::other("DNS lease changed")); }
        Ok(())
    }
}

impl Drop for StubDns {
    fn drop(&mut self) {
        for task in &self.tasks { task.abort(); }
    }
}

struct Routes {
    stub: Option<StubDns>,
    device: File,
    mtu: u16,
    peer: String,
    uid: String,
    families: Vec<&'static str>,
}

impl Routes {
    fn new(uid: u32, mtu: u16) -> io::Result<Self> {
        if uid == 0 || uid == unsafe { libc::geteuid() } {
            return Err(io::Error::other("worker must have a different user"));
        }
        for (family, address, _) in FAMILIES {
            if journal(family)?.try_exists()? { return Err(io::Error::other("stale TUN journal")); }
            preflight(family, address)?;
        }
        let device = OpenOptions::new().read(true).write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK).open("/dev/net/tun")?;
        // Exclusive, non-persistent TUN. Never attach to an existing adapter.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in req.ifr_name.iter_mut().zip(DEVICE.bytes()) { *dst = src as libc::c_char; }
        req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
        if unsafe { libc::ioctl(device.as_raw_fd(), libc::TUNSETIFF as _, &mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut guard = Self { stub: None, device, mtu, peer: uid.to_string(), uid: format!("{uid}-{uid}"), families: Vec::new() };
        ip(&["link", "set", "dev", DEVICE, "mtu", &mtu.to_string(), "up"])?;
        ip(&["-4", "addr", "add", FAMILIES[0].1, "dev", DEVICE, "noprefixroute"])?;
        ip(&["-6", "addr", "add", FAMILIES[1].1, "dev", DEVICE, "nodad", "noprefixroute"])?;
        for (family, _, _) in FAMILIES {
            ip(&[family, "route", "add", "default", "dev", DEVICE, "table", TABLE])?;
        }
        for (family, _, _) in FAMILIES {
            let path = journal(family)?;
            let mut marker = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
            write!(marker, "{uid}")?;
            marker.as_file().sync_all()?;
            marker.persist_noclobber(path).map_err(|e| e.error)?;
            guard.families.push(family);
            ip(&[family, "rule", "add", "pref", PREF, "uidrange", &guard.uid,
                 "lookup", TABLE, "protocol", "221"])?;
        }
        guard.verify()?;
        Ok(guard)
    }

    fn verify(&self) -> io::Result<()> {
        if let Some(stub) = &self.stub { stub.verify()?; }
        let links = rows(&["-j", "link", "show", "dev", DEVICE])?;
        if !links.first().is_some_and(|row| row["mtu"] == self.mtu) {
            return Err(io::Error::other("TUN MTU mismatch"));
        }
        for (family, _, probe) in FAMILIES {
            let result = rows(&["-N", "-j", family, "route", "get", probe, "uid", &self.peer])?;
            if !result.first().is_some_and(|row| row["dev"] == DEVICE) {
                return Err(io::Error::other("TUN route not effective"));
            }
        }
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for family in self.families.drain(..).rev() {
            let _ = release(family, &self.uid);
        }
        // Closing the last TUN file descriptor removes the interface and its routes.
    }
}

// A query owns the control stream until its one reply. Even a partial frame
// or a client that stops reading must never stall the TUN packet pump.
pub(super) fn start_query(mut socket: UnixStream, runtime: Arc<ProxyRuntime>, command: u8)
    -> std::sync::mpsc::Receiver<io::Result<()>>
{
    let (tx, rx) = std::sync::mpsc::channel();
    tokio::task::spawn_blocking(move || {
        let result = (|| -> io::Result<()> {
            if command == MEASURE {
                let request = zeroize::Zeroizing::new(read_frame(&mut socket, MEASURE_LIMIT)?);
                let reply = runtime.measurements(&request, &tokio::runtime::Handle::current());
                let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&reply)?);
                return write_frame(&mut socket, &bytes, REPORT_LIMIT);
            }
            if command == NETWORK {
                let request = read_frame(&mut socket, NETWORK_LIMIT)?;
                let report = runtime.network_controls(&request, &tokio::runtime::Handle::current());
                return write_frame(&mut socket, &serde_json::to_vec(&report)?, NETWORK_LIMIT);
            }
            if command == HEADERS {
                let request = zeroize::Zeroizing::new(read_frame(&mut socket, HEADER_REQUEST_LIMIT)?);
                // The engine's closed command schema rejects unknown operations,
                // extra fields, invalid revisions and unscoped filters.
                let mut report = runtime.packet_capture(&request);
                let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&report)?);
                if let Some(serde_json::Value::String(hex)) = report.get_mut("pcap_hex") {
                    zeroize::Zeroize::zeroize(hex);
                }
                return write_frame(&mut socket, &bytes, HEADER_REPLY_LIMIT);
            }
            let request = read_frame(&mut socket, QUERY_LIMIT)?;
            let report = match serde_json::from_slice::<(String, String)>(&request) {
                Ok((name, kind)) if name.is_empty() && kind == MEASURE_CAPABILITY => {
                    serde_json::json!({"tun_measurements":true})
                }
                Ok((name, kind)) if name.is_empty() && kind == NETWORK_CAPABILITY => {
                    serde_json::json!({"tun_network_controls":true})
                }
                Ok((name, kind)) if name.is_empty() && kind == HEADER_CAPABILITY => {
                    serde_json::json!({"tun_headers":true})
                }
                Ok((name, kind)) if name.is_empty() && kind == "clear-upstreams" => {
                    let cleared = runtime.dns().map(|dns| dns.clear_dns_cache()).is_some();
                    serde_json::json!({"upstreams_cleared": cleared})
                }
                Ok((name, kind)) => tokio::runtime::Handle::current()
                    .block_on(runtime.dns_report(&name, &kind)),
                Err(_) => serde_json::json!({"status":"invalid_query"}),
            };
            write_frame(&mut socket, &serde_json::to_vec(&report)?, REPORT_LIMIT)
        })();
        let _ = tx.send(result);
    });
    rx
}

// After a lost control socket a fresh, socket-activated worker can only check
// for residue. It has no authority to remove another instance's resources.
fn confirm_release(control: &mut UnixStream) -> io::Result<()> {
    for family in ["-4", "-6", "-dns"] {
        if journal(family)?.try_exists()? { return Err(io::Error::other("pending cleanup")); }
    }
    if rows(&["-j", "link", "show"])?.iter().any(|link| link["ifname"] == DEVICE) {
        return Err(io::Error::other("TUN still present"));
    }
    for (family, _, _) in FAMILIES {
        if rows(&["-N", "-j", family, "rule", "show"])?.iter().any(|rule| table(rule, TABLE))
            || rows(&["-N", "-j", family, "route", "show", "table", "all"])?.iter().any(|route| table(route, TABLE))
        {
            return Err(io::Error::other("TUN routing slot still in use"));
        }
    }
    let tables: serde_json::Value = serde_json::from_slice(&nft_output(&["-j", "-a", "list", "tables", "inet"])?)?;
    let entries = tables["nftables"].as_array().ok_or_else(|| io::Error::other("invalid table list"))?;
    if entries.iter().any(|entry| entry["table"]["name"].as_str()
        .and_then(|name| name.strip_prefix("cnxt_"))
        .is_some_and(|suffix| suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()))) {
        return Err(io::Error::other("DNS lease still present"));
    }
    write_frame(control, RELEASED, SNAPSHOT_LIMIT)
}

enum Stop { Close, ConfirmRelease }

fn pump(routes: &mut Routes, engine: &UserspaceTunEngine, control: &mut UnixStream,
        runtime: &Arc<ProxyRuntime>) -> io::Result<Stop> {
    let mtu = usize::from(routes.mtu);
    let mut input = vec![0u8; mtu + 1];
    let mut output = vec![0u8; mtu];
    let (mut pending, mut ready) = (0, 0);
    let mut last_poll = Instant::now();
    let mut checked = last_poll;
    let mut drain = false;
    let mut query: Option<std::sync::mpsc::Receiver<io::Result<()>>> = None;
    loop {
        if let Some(reply) = &query {
            match reply.try_recv() {
                Ok(result) => { result?; query = None; }
                Err(std::sync::mpsc::TryRecvError::Empty) => (),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return Err(io::Error::other("control task failed")),
            }
        }
        let mut fds = [
            libc::pollfd { fd: control.as_raw_fd(), events: if query.is_none() { libc::POLLIN } else { 0 }, revents: 0 },
            libc::pollfd { fd: routes.device.as_raw_fd(), events: if pending == 0 { libc::POLLIN } else { 0 }
                | if ready > 0 { libc::POLLOUT } else { 0 }, revents: 0 },
        ];
        let wait = if drain { 0 } else { 5 };
        drain = false;
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, wait) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(error);
        }
        let faults = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
        if fds[0].revents & faults != 0 { return Ok(Stop::Close); }
        if fds[1].revents & faults != 0 { return Err(io::Error::other("TUN device lost")); }
        if last_poll.elapsed() > Duration::from_secs(15) {
            return Err(io::Error::other("desktop disconnected"));
        }
        // Detect a lost lease even when the desktop is idle between snapshots.
        if checked.elapsed() >= Duration::from_secs(3) {
            routes.verify()?;
            checked = Instant::now();
        }
        if fds[0].revents & libc::POLLIN != 0 {
            last_poll = Instant::now();
            let mut command = [0u8];
            if control.read(&mut command)? == 0 { return Ok(Stop::Close); }
            match command[0] {
                b'X' => return Ok(Stop::Close),
                RELEASE => return Ok(Stop::ConfirmRelease),
                b'S' => (),
                b'+' | b'-' => runtime.set_private_request_capture(command[0] == b'+'),
                b'Q' | HEADERS | NETWORK | MEASURE => query = Some(start_query(control.try_clone()?, runtime.clone(), command[0])),
                b'R' => runtime.set_routing_mode(RoutingMode::Rule),
                b'G' => runtime.set_routing_mode(RoutingMode::Global),
                b'D' => runtime.set_routing_mode(RoutingMode::Direct),
                b'M' => {
                    let selection = read_frame(control, SELECT_LIMIT)?;
                    let (group, member): (String, String) = serde_json::from_slice(&selection)?;
                    runtime.select_group(&group, &member)
                        .map_err(|_| io::Error::other("invalid group selection"))?;
                }
                _ => return Err(io::Error::other("invalid desktop control")),
            }
            if query.is_none() { send_snapshot(control, runtime)?; }
        }
        if pending == 0 && fds[1].revents & libc::POLLIN != 0 {
            match routes.device.read(&mut input) {
                Ok(0) => return Err(io::Error::other("empty TUN packet")),
                Ok(n) => pending = n,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => (),
                Err(e) => return Err(e),
            }
        }
        if pending != 0 {
            match engine.send_packet(&input[..pending]) {
                Ok(()) | Err(QueueError::Invalid) => pending = 0,
                Err(QueueError::Again) => (),
                Err(QueueError::Closed) => return Err(io::Error::other("TUN input closed")),
            }
        }
        if ready == 0 {
            match engine.recv_packet(&mut output) {
                Ok(len) => ready = len,
                Err(QueueError::Again) => continue,
                Err(_) => return Err(io::Error::other("TUN output closed")),
            }
        }
        match routes.device.write(&output[..ready]) {
            Ok(n) if n == ready => { ready = 0; drain = true; }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => (),
            _ => return Err(io::Error::other("TUN write failed")),
        }
    }
}

fn send_snapshot(socket: &mut UnixStream, runtime: &ProxyRuntime) -> io::Result<()> {
    let data = serde_json::to_vec(&runtime.snapshot_v2_typed(true))?;
    write_frame(socket, &data, SNAPSHOT_LIMIT)
}

// SO_RCVTIMEO alone is reset on every partial read. Bound the entire frame.
fn receive(socket: &mut UnixStream, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
        socket.set_read_timeout(Some(left))?;
        match socket.read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn read_frame(socket: &mut UnixStream, max: usize) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    let deadline = Instant::now() + Duration::from_secs(8);
    receive(socket, &mut header, deadline)?;
    let size = u32::from_be_bytes(header) as usize;
    if !(1..=max).contains(&size) { return Err(io::Error::other("invalid frame length")); }
    let mut bytes = vec![0; size];
    receive(socket, &mut bytes, deadline)?;
    Ok(bytes)
}

pub fn write_frame(socket: &mut UnixStream, data: &[u8], max: usize) -> io::Result<()> {
    if !(1..=max).contains(&data.len()) { return Err(io::Error::other("invalid frame length")); }
    let deadline = Instant::now() + Duration::from_secs(3);
    let header = (data.len() as u32).to_be_bytes();
    for mut bytes in [header.as_slice(), data] {
        while !bytes.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
            socket.set_write_timeout(Some(left))?;
            match socket.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

pub fn peer_uid(socket: &UnixStream) -> io::Result<u32> {
    let fd = socket.as_raw_fd();
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED,
        (&mut peer as *mut libc::ucred).cast(), &mut size) } != 0
        || size as usize != std::mem::size_of_val(&peer) || peer.pid <= 0
    {
        return Err(io::Error::other("invalid peer"));
    }
    Ok(peer.uid)
}

pub fn serve() -> io::Result<()> {
    // systemd Accept=yes, StandardInput=socket. Own only the duplicate.
    let fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    let mut socket = unsafe { UnixStream::from_raw_fd(fd) };
    socket.set_nonblocking(false)?;
    let uid = peer_uid(&socket)?;
    let worker = unsafe { libc::geteuid() };
    if worker == 0 || uid == 0 || uid == worker { return Err(io::Error::other("invalid TUN user")); }
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.write_all(VERSION)?;
    let mut stage: &'static str = "protocol";
    let result = (|| -> io::Result<()> {
        let mut format = [0u8];
        socket.read_exact(&mut format)?;
        let kind = match format[0] {
            RELEASE => {
                stage = "network";
                return confirm_release(&mut socket);
            }
            0 => "clash", 1 => "surge", 2 => "singbox",
            _ => return Err(io::Error::other("format")),
        };
        let source = read_frame(&mut socket, cn_client::MAX_PROFILE_BYTES)?;
        let settings = read_frame(&mut socket, SETTINGS_LIMIT)?;
        let (mode, selections, local_mtu): (RoutingMode, Vec<(String, String)>, Option<u16>) = serde_json::from_slice(&settings)?;
        stage = "profile";
        let ir = profile::parse(kind, &source).map_err(io::Error::other)?;
        // Never trust a client-side eligibility check, even on the local socket.
        if let Some(key) = ir.tun.missing_route_requirement() {
            stage = key;
            return Err(io::Error::other(key));
        }
        if local_mtu.is_some_and(|value| value != ir.tun.mtu || !(1280..=9000).contains(&value)) {
            return Err(io::Error::other("invalid TUN MTU"));
        }
        let mtu = local_mtu.unwrap_or(DEFAULT_MTU);
        let dns = SharedDns::from_config(&ir.dns)?;
        let executor = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let _entered = executor.enter();
        let runtime = ProxyRuntime::from_profile(&ir)
            .map_err(|_| io::Error::other("profile rejected"))?;
        runtime.set_routing_mode(mode);
        let mut seen = std::collections::HashSet::new();
        for (group, member) in &selections {
            if !seen.insert(group) { return Err(io::Error::other("duplicate selection")); }
            runtime.select_group(group, member).map_err(|_| io::Error::other("invalid selection"))?;
        }
        crate::enable_history(&runtime, Some(uid));
        stage = "network";
        let engine = UserspaceTunEngine::start(runtime.clone(), mtu, executor.handle())?;
        let mut routes = Routes::new(uid, mtu)?;
        routes.stub = Some(StubDns::start(uid, dns.clone(), &executor)?);
        routes.verify()?;
        // A verified worker, not a configured preference, is a TUN host.
        // Resolve proxy hostnames through its direct DNS, never system DNS.
        runtime.attach_tun_dns(&ir, dns);
        stage = "session";
        send_snapshot(&mut socket, &runtime)?;
        let stop = pump(&mut routes, &engine, &mut socket, &runtime);
        // Cancel probes on EOF and route failure too, before releasing the lease.
        runtime.voluntary_disconnect();
        drop(engine);
        drop(routes);
        if let Stop::ConfirmRelease = stop? {
            // The reply authorizes a new takeover. Finish the old packet and
            // DNS tasks as well as dropping the adapter before issuing it.
            drop(_entered);
            drop(executor);
            confirm_release(&mut socket)?;
        }
        Ok(())
    })();
    // Do not send parser errors, profile data or peer details to the journal.
    result.map_err(|_| {
        let code = format!("!{stage}");
        let _ = write_frame(&mut socket, code.as_bytes(), SNAPSHOT_LIMIT);
        io::Error::other(code)
    })
}
