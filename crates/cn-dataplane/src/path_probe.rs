//! Hop-by-hop path probe to one configured node entrance (F6.1).
//!
//! The host MUST arrange a direct route for these sockets before calling (never through
//! the TUN); this module does not bind an interface or change routes. Only the visible
//! path up to the node entrance is measured — the tunnel after it is opaque.
//!
//! Linux: UDP with increasing TTL, Time Exceeded read from the socket error queue
//! (`IP_RECVERR` / `IPV6_RECVERR`, unprivileged). macOS: IPv4 UDP with an unprivileged
//! ICMP datagram socket. Fallback on both: TCP connect with increasing TTL to the node
//! port. Other platforms return `PathResult::Unsupported`.
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy)]
pub struct PathProbeConfig {
    pub max_hops: u8,
    pub per_hop_timeout: Duration,
    pub probes_per_hop: u8,
    pub port: u16,
}

impl Default for PathProbeConfig {
    fn default() -> Self {
        Self {
            max_hops: 20,
            per_hop_timeout: Duration::from_millis(800),
            probes_per_hop: 2,
            port: 443,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Hop {
    pub ttl: u8,
    pub addr: Option<IpAddr>,
    pub rtt_ms: Option<f32>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PathResult {
    Hops(Vec<Hop>),
    Unsupported { reason: String },
}

impl PathResult {
    /// TTL where the final run of three silent hops began ("第 N 跳起无响应").
    pub fn silent_from(&self) -> Option<u8> {
        match self {
            Self::Hops(rows) => silent(rows),
            Self::Unsupported { .. } => None,
        }
    }
}

fn silent(rows: &[Hop]) -> Option<u8> {
    let tail = rows.get(rows.len().checked_sub(3)?..)?;
    tail.iter().all(|h| h.addr.is_none()).then_some(tail[0].ttl)
}

fn unsupported(reason: impl ToString) -> PathResult {
    PathResult::Unsupported {
        reason: reason.to_string(),
    }
}

fn unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v) => v != Ipv4Addr::BROADCAST,
            IpAddr::V6(v) => v.to_ipv4_mapped().is_none(),
        }
}

#[derive(Debug, Clone, Copy)]
pub struct Attempt {
    pub target: IpAddr,
    pub port: u16,
    pub udp_port: u16,
    pub ttl: u8,
    pub deadline: Instant,
}

#[derive(Debug, Clone, Copy)]
pub struct Reply {
    pub addr: IpAddr,
    pub elapsed: Duration,
    pub reached: bool,
}

pub trait HopSender {
    /// `Ok(None)` = no attributable reply. `Err` = measurement unavailable, not silence.
    fn send(&mut self, a: Attempt) -> impl Future<Output = io::Result<Option<Reply>>> + Send;
}

fn best(samples: &[Reply]) -> Option<Reply> {
    samples
        .iter()
        .copied()
        .min_by_key(|r| (!r.reached, r.elapsed))
}

/// The probe loop, independent of sockets so it can be tested with a fake sender.
pub async fn probe_with<S: HopSender + Send>(
    target: IpAddr,
    cfg: PathProbeConfig,
    sender: &mut S,
) -> PathResult {
    if !unicast(target)
        || cfg.port == 0
        || !(1..=32).contains(&cfg.max_hops)
        || !(1..=3).contains(&cfg.probes_per_hop)
        || !(Duration::from_millis(30)..=Duration::from_secs(5)).contains(&cfg.per_hop_timeout)
    {
        return unsupported(
            "require one unicast IP, node port != 0, 1..32 hops, 1..3 samples, 30..5000 ms/hop",
        );
    }
    let mut rows = Vec::with_capacity(cfg.max_hops as usize);
    let mut udp_port = 33434;
    for ttl in 1..=cfg.max_hops {
        let end = Instant::now() + cfg.per_hop_timeout;
        let mut samples = Vec::with_capacity(cfg.probes_per_hop as usize);
        for left in (1..=cfg.probes_per_hop).rev() {
            let now = Instant::now();
            if now >= end {
                break;
            }
            let deadline = now + (end - now) / u32::from(left);
            let a = Attempt {
                target,
                port: cfg.port,
                udp_port,
                ttl,
                deadline,
            };
            udp_port += 1;
            match tokio::time::timeout_at(deadline.into(), sender.send(a)).await {
                Ok(Ok(Some(r)))
                    if unicast(r.addr)
                        && r.addr.is_ipv4() == target.is_ipv4()
                        && (!r.reached || r.addr == target) =>
                {
                    samples.push(r);
                    if r.reached {
                        break;
                    }
                }
                Ok(Err(e)) => return unsupported(format!("TTL {ttl}: {e}")),
                _ => {}
            }
        }
        let sample = best(&samples);
        rows.push(Hop {
            ttl,
            addr: sample.map(|s| s.addr),
            rtt_ms: sample.map(|s| s.elapsed.as_secs_f32() * 1000.0),
        });
        if sample.is_some_and(|s| s.reached) || silent(&rows).is_some() {
            break;
        }
    }
    PathResult::Hops(rows)
}

/// Whether this build has a platform path probe backend (Linux non-OHOS or macOS).
/// Even when true, a probe may still return `Unsupported` at runtime (for example when
/// sockets are sandboxed); callers report that reason instead of fabricating hops.
pub const fn supported() -> bool {
    cfg!(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos"
    ))
}

/// Probe the path to `target` with the platform backend.
pub async fn probe_path(target: IpAddr, cfg: PathProbeConfig) -> PathResult {
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos"
    ))]
    {
        let mut sender = native::System::default();
        let result = probe_with(target, cfg, &mut sender).await;
        if let PathResult::Hops(rows) = &result {
            if let Some(why) = &sender.tcp_reason {
                if rows.iter().all(|h| h.addr.is_none()) {
                    return unsupported(format!(
                        "UDP unavailable ({why}); TCP produced no attributable reply"
                    ));
                }
            }
        }
        result
    }
    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos"
    )))]
    {
        let _ = (target, cfg);
        unsupported("no supported path probe backend on this platform")
    }
}

#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "macos"
))]
mod native {
    use super::*;
    use std::{
        mem::size_of,
        net::{SocketAddr, UdpSocket},
        os::fd::{AsRawFd, RawFd},
    };
    use tokio::net::TcpSocket;

    #[derive(Default)]
    pub(super) struct System {
        pub(super) tcp_reason: Option<String>,
    }

    fn unavailable(e: &io::Error) -> bool {
        matches!(
            e.kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
        ) || matches!(
            e.raw_os_error(),
            Some(
                libc::EAFNOSUPPORT
                    | libc::EPROTONOSUPPORT
                    | libc::ENOPROTOOPT
                    | libc::ENOSYS
                    | libc::EOPNOTSUPP
            )
        )
    }

    impl HopSender for System {
        async fn send(&mut self, a: Attempt) -> io::Result<Option<Reply>> {
            if self.tcp_reason.is_none() {
                match tokio::task::spawn_blocking(move || udp(a))
                    .await
                    .map_err(io::Error::other)?
                {
                    Err(e) if unavailable(&e) => self.tcp_reason = Some(e.to_string()),
                    result => return result,
                }
            }
            tcp(a).await.map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "UDP unavailable ({}); TCP: {e}",
                        self.tcp_reason.as_deref().unwrap_or("unknown")
                    ),
                )
            })
        }
    }

    fn option(fd: RawFd, level: i32, key: i32, n: i32) -> io::Result<()> {
        // SAFETY: the descriptor is borrowed for this call; all these options take an int.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                key,
                (&n as *const i32).cast(),
                size_of::<i32>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_ttl(fd: RawFd, a: Attempt) -> io::Result<()> {
        if a.target.is_ipv4() {
            option(fd, libc::IPPROTO_IP, libc::IP_TTL, a.ttl.into())
        } else {
            option(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                a.ttl.into(),
            )
        }
    }

    fn wait(fd: RawFd, events: i16, until: Instant) -> io::Result<bool> {
        loop {
            let remain = until.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return Ok(false);
            }
            let ms = remain.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
            let mut p = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            // SAFETY: p is one live writable pollfd.
            let rc = unsafe { libc::poll(&mut p, 1, ms) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if p.revents & (libc::POLLNVAL | libc::POLLHUP) != 0 {
                return Err(io::Error::other("poll: invalid or closed probe socket"));
            }
            return Ok(rc > 0 && Instant::now() <= until);
        }
    }

    fn udp(a: Attempt) -> io::Result<Option<Reply>> {
        if Instant::now() >= a.deadline {
            return Ok(None);
        }
        let local = if a.target.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        };
        let socket = UdpSocket::bind(SocketAddr::new(local, 0))?;
        socket.set_nonblocking(true)?;
        set_ttl(socket.as_raw_fd(), a)?;
        let rx = platform::Receiver::new(&socket, a)?;
        socket.connect(SocketAddr::new(a.target, a.udp_port))?;
        let mut payload = *b"CNP1\0\0\0\0";
        payload[4..6].copy_from_slice(&socket.local_addr()?.port().to_be_bytes());
        payload[6..8].copy_from_slice(&a.udp_port.to_be_bytes());
        let start = Instant::now();
        if start >= a.deadline {
            return Ok(None);
        }
        if socket.send(&payload)? != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short UDP datagram",
            ));
        }
        let result = rx.receive(&socket, a, &payload)?;
        Ok(result.map(|(addr, reached)| Reply {
            addr,
            reached,
            elapsed: start.elapsed(),
        }))
    }

    async fn tcp(a: Attempt) -> io::Result<Option<Reply>> {
        let sock = if a.target.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        set_ttl(sock.as_raw_fd(), a)?;
        let dst = SocketAddr::new(a.target, a.port);
        #[cfg(target_os = "linux")]
        let saved = if platform::enable(sock.as_raw_fd(), a.target).is_ok() {
            // SAFETY: sock stays alive through duplication; connect consumes the original.
            let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(sock.as_raw_fd()) };
            Some(fd.try_clone_to_owned()?)
        } else {
            None
        };
        let start = Instant::now();
        if start >= a.deadline {
            return Ok(None);
        }
        // probe_with enforces the deadline. No application bytes are sent.
        match sock.connect(dst).await {
            Ok(stream) => {
                let peer = stream.peer_addr()?;
                Ok(
                    (peer.ip() == a.target && peer.port() == a.port).then(|| Reply {
                        addr: a.target,
                        reached: true,
                        elapsed: start.elapsed(),
                    }),
                )
            }
            Err(e) => {
                if unavailable(&e) {
                    return Err(e);
                }
                #[cfg(target_os = "linux")]
                if let Some(fd) = saved {
                    if let Ok(Some((addr, false))) = platform::read(fd.as_raw_fd(), dst, None) {
                        return Ok(Some(Reply {
                            addr,
                            reached: false,
                            elapsed: start.elapsed(),
                        }));
                    }
                }
                match e.raw_os_error() {
                    Some(
                        libc::ECONNREFUSED
                        | libc::ETIMEDOUT
                        | libc::EHOSTUNREACH
                        | libc::ENETUNREACH
                        | libc::ECONNRESET,
                    ) => Ok(None),
                    _ => Err(e),
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    mod platform {
        use super::*;
        use std::{mem, net::Ipv6Addr};

        fn keys(ip: IpAddr) -> (i32, i32) {
            if ip.is_ipv4() {
                (libc::IPPROTO_IP, libc::IP_RECVERR)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
            }
        }

        pub(super) fn enable(fd: RawFd, ip: IpAddr) -> io::Result<()> {
            let (level, key) = keys(ip);
            option(fd, level, key, 1)
        }

        pub(super) struct Receiver;

        impl Receiver {
            pub(super) fn new(s: &UdpSocket, a: Attempt) -> io::Result<Self> {
                enable(s.as_raw_fd(), a.target)?;
                Ok(Self)
            }

            pub(super) fn receive(
                &self,
                s: &UdpSocket,
                a: Attempt,
                payload: &[u8; 8],
            ) -> io::Result<Option<(IpAddr, bool)>> {
                let dst = SocketAddr::new(a.target, a.udp_port);
                // POLLERR is reported even when `events` is zero.
                while wait(s.as_raw_fd(), 0, a.deadline)? {
                    if let Some(hit) = read(s.as_raw_fd(), dst, Some(payload))? {
                        return Ok(Some(hit));
                    }
                    let _ = s.take_error()?;
                }
                Ok(None)
            }
        }

        // Linux sockaddr_in / sockaddr_in6: native family, BE port and address.
        fn address(b: &[u8]) -> Option<(IpAddr, u16)> {
            let family = u16::from_ne_bytes(b.get(..2)?.try_into().ok()?) as i32;
            let port = u16::from_be_bytes(b.get(2..4)?.try_into().ok()?);
            let ip = match family {
                libc::AF_INET if b.len() >= 16 => {
                    IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&b[4..8]).ok()?))
                }
                libc::AF_INET6 if b.len() >= 28 => {
                    IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).ok()?))
                }
                _ => return None,
            };
            Some((ip, port))
        }

        fn extended(b: &[u8], target: IpAddr, udp: bool) -> Option<(IpAddr, bool)> {
            // struct sock_extended_err (16 bytes), then SO_EE_OFFENDER.
            let (who, _) = address(b.get(16..)?)?;
            if !unicast(who) || who.is_ipv4() != target.is_ipv4() || b[..4] == [0; 4] {
                return None;
            }
            match (target.is_ipv4(), b[4], b[5], b[6]) {
                // ICMP Time Exceeded / ICMPv6 Time Exceeded.
                (true, 2, 11, 0) | (false, 3, 3, 0) => Some((who, false)),
                // Port unreachable from the target itself: destination reached.
                (true, 2, 3, 3) | (false, 3, 1, 4) if udp && who == target => Some((who, true)),
                _ => None,
            }
        }

        // Linux UAPI cmsghdr: native-word cmsg_len, then two native ints.
        const W: usize = size_of::<usize>();
        const HEADER: usize = W + 8;

        fn control(mut b: &[u8], target: IpAddr, udp: bool) -> Option<(IpAddr, bool)> {
            while b.len() >= HEADER {
                let n = usize::from_ne_bytes(b[..W].try_into().ok()?);
                if n < HEADER || n > b.len() {
                    return None;
                }
                let level = i32::from_ne_bytes(b[W..W + 4].try_into().ok()?);
                let key = i32::from_ne_bytes(b[W + 4..HEADER].try_into().ok()?);
                if (level, key) == keys(target) {
                    return extended(&b[HEADER..n], target, udp);
                }
                let step = n.checked_add(W - 1)? & !(W - 1);
                b = b.get(step..)?;
            }
            None
        }

        pub(super) fn read(
            fd: RawFd,
            dst: SocketAddr,
            sent: Option<&[u8; 8]>,
        ) -> io::Result<Option<(IpAddr, bool)>> {
            let mut name = [0u8; 128];
            let mut body = [0u8; 128];
            let mut aux = [0u8; 512];
            let mut iov = libc::iovec {
                iov_base: body.as_mut_ptr().cast(),
                iov_len: body.len(),
            };
            // SAFETY: an all-zero msghdr is valid; buffers and iov are writable, disjoint
            // and live through recvmsg. Only the copied lengths are parsed.
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_name = name.as_mut_ptr().cast();
            msg.msg_namelen = name.len() as _;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = aux.as_mut_ptr().cast();
            msg.msg_controllen = aux.len() as _;
            // SAFETY: see above; fd is borrowed, never transferred.
            let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
            if n < 0 {
                let e = io::Error::last_os_error();
                return match e.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
                    _ => Err(e),
                };
            }
            if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
                || msg.msg_flags & libc::MSG_ERRQUEUE == 0
                || name.get(..msg.msg_namelen as usize).and_then(address)
                    != Some((dst.ip(), dst.port()))
            {
                return Ok(None);
            }
            // The quoted payload may be truncated; it must be a prefix of what we sent.
            if let Some(sent) = sent {
                if n as usize > sent.len() || !sent.starts_with(&body[..n as usize]) {
                    return Ok(None);
                }
            }
            Ok(aux
                .get(..msg.msg_controllen as usize)
                .and_then(|b| control(b, dst.ip(), sent.is_some())))
        }

        #[cfg(test)]
        #[test]
        fn kernel_error_records() {
            for v4 in [true, false] {
                let target: IpAddr = if v4 {
                    Ipv4Addr::LOCALHOST.into()
                } else {
                    Ipv6Addr::LOCALHOST.into()
                };
                let (level, key) = keys(target);
                let mut body = vec![0u8; 16];
                body[..4].copy_from_slice(&libc::EHOSTUNREACH.to_ne_bytes());
                body[4] = if v4 { 2 } else { 3 };
                body[5] = if v4 { 11 } else { 3 };
                let mut sa = vec![0u8; if v4 { 16 } else { 28 }];
                let family = if v4 { libc::AF_INET } else { libc::AF_INET6 };
                sa[..2].copy_from_slice(&(family as u16).to_ne_bytes());
                if v4 {
                    sa[4..8].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
                } else {
                    sa[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
                }
                body.extend(sa);
                let mut msg = (HEADER + body.len()).to_ne_bytes().to_vec();
                msg.extend(level.to_ne_bytes());
                msg.extend(key.to_ne_bytes());
                msg.extend(body);
                assert_eq!(control(&msg, target, true), Some((target, false)));
                for cut in 0..msg.len() {
                    assert!(control(&msg[..cut], target, true).is_none());
                }
                msg[HEADER + 5] = if v4 { 3 } else { 1 };
                msg[HEADER + 6] = if v4 { 3 } else { 4 };
                msg[HEADER..HEADER + 4].copy_from_slice(&libc::ECONNREFUSED.to_ne_bytes());
                assert_eq!(control(&msg, target, true), Some((target, true)));
                assert_eq!(control(&msg, target, false), None);
                msg[HEADER + 4] = 1;
                assert_eq!(control(&msg, target, true), None);
                msg[..W].fill(0);
                assert_eq!(control(&msg, target, true), None);
            }
        }
    }

    /// Match an ICMPv4 reply (with or without the outer IP header) against our UDP probe.
    #[cfg(any(target_os = "macos", test))]
    pub(super) fn quote_v4(
        packet: &[u8],
        from: Ipv4Addr,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<(IpAddr, bool)> {
        fn ihl(b: &[u8]) -> Option<usize> {
            let h = usize::from(*b.first()? & 15) * 4;
            (b[0] >> 4 == 4 && h >= 20 && h <= b.len()).then_some(h)
        }
        let (SocketAddr::V4(local), SocketAddr::V4(remote)) = (src, dst) else {
            return None;
        };
        let peer = IpAddr::V4(from);
        if !unicast(peer) {
            return None;
        }
        let icmp = if packet.first()? >> 4 == 4 {
            let h = ihl(packet)?;
            if packet[9] != 1
                || packet[12..16] != from.octets()
                || packet[16..20] != local.ip().octets()
            {
                return None;
            }
            &packet[h..]
        } else {
            packet
        };
        let quoted = icmp.get(8..)?;
        let h = ihl(quoted)?;
        if quoted[9] != 17
            || (u16::from_be_bytes([quoted[6], quoted[7]]) & 0x3fff) != 0
            || quoted[12..16] != local.ip().octets()
            || quoted[16..20] != remote.ip().octets()
            || usize::from(u16::from_be_bytes([quoted[2], quoted[3]])) != h + 16
        {
            return None;
        }
        let udp = quoted.get(h..h + 8)?;
        if udp[..2] != src.port().to_be_bytes()
            || udp[2..4] != dst.port().to_be_bytes()
            || udp[4..6] != 16u16.to_be_bytes()
        {
            return None;
        }
        match (icmp[0], icmp[1]) {
            (11, 0) => Some((peer, false)),
            (3, 3) if peer == dst.ip() => Some((peer, true)),
            _ => None,
        }
    }

    #[cfg(target_os = "macos")]
    mod platform {
        use super::*;
        use std::{
            mem,
            os::fd::{FromRawFd, OwnedFd},
        };

        pub(super) struct Receiver(OwnedFd);

        impl Receiver {
            pub(super) fn new(_: &UdpSocket, a: Attempt) -> io::Result<Self> {
                if !a.target.is_ipv4() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Darwin ICMPv6 not implemented",
                    ));
                }
                // SAFETY: no pointers; we take ownership of a freshly opened fd.
                let raw =
                    unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: raw is a valid, owned descriptor.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                // SAFETY: live fd and integer flags.
                if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self(fd))
            }

            pub(super) fn receive(
                &self,
                s: &UdpSocket,
                a: Attempt,
                _: &[u8; 8],
            ) -> io::Result<Option<(IpAddr, bool)>> {
                let local = s.local_addr()?;
                let dst = SocketAddr::new(a.target, a.udp_port);
                let fd = self.0.as_raw_fd();
                let mut buf = [0u8; 2048];
                while wait(fd, libc::POLLIN, a.deadline)? {
                    // SAFETY: sockaddr_in is a zeroable C struct; both buffers are writable
                    // for the capacities passed and remain live through recvfrom.
                    let mut from: libc::sockaddr_in = unsafe { mem::zeroed() };
                    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    let n = unsafe {
                        libc::recvfrom(
                            fd,
                            buf.as_mut_ptr().cast(),
                            buf.len(),
                            libc::MSG_DONTWAIT,
                            (&mut from as *mut libc::sockaddr_in).cast(),
                            &mut len,
                        )
                    };
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) {
                            continue;
                        }
                        return Err(e);
                    }
                    if len as usize != size_of::<libc::sockaddr_in>()
                        || from.sin_family as i32 != libc::AF_INET
                    {
                        continue;
                    }
                    let ip = Ipv4Addr::from(from.sin_addr.s_addr.to_ne_bytes());
                    if let Some(hit) = quote_v4(&buf[..n as usize], ip, local, dst) {
                        return Ok(Some(hit));
                    }
                }
                Ok(None)
            }
        }
    }

    #[cfg(test)]
    pub(super) async fn test_tcp(a: Attempt) -> io::Result<Option<Reply>> {
        tcp(a).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(i: u8) -> IpAddr {
        Ipv4Addr::new(127, 0, 0, i).into()
    }

    struct Fake {
        answers: Vec<u8>,
        end: Option<u8>,
        calls: Vec<(u8, u16)>,
    }

    impl HopSender for Fake {
        async fn send(&mut self, a: Attempt) -> io::Result<Option<Reply>> {
            self.calls.push((a.ttl, a.udp_port));
            let reached = Some(a.ttl) == self.end;
            if !reached && !self.answers.contains(&a.ttl) {
                return Ok(None);
            }
            Ok(Some(Reply {
                addr: if reached { a.target } else { ip(a.ttl) },
                reached,
                elapsed: Duration::from_millis(if self.calls.len() % 2 == 1 { 9 } else { 3 }),
            }))
        }
    }

    #[tokio::test]
    async fn three_silent_hops_are_not_a_node_failure() {
        let mut f = Fake {
            answers: vec![1, 2, 3],
            end: Some(7),
            calls: vec![],
        };
        let r = probe_with(ip(99), PathProbeConfig::default(), &mut f).await;
        assert_eq!(r.silent_from(), Some(4));
        let PathResult::Hops(rows) = r else {
            panic!("expected hops")
        };
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0].addr, Some(ip(1)));
        assert!((rows[0].rtt_ms.unwrap() - 3.0).abs() < 0.001);
        assert!(rows[3..]
            .iter()
            .all(|h| h.addr.is_none() && h.rtt_ms.is_none()));
        assert_eq!(f.calls.len(), 12);
        assert_eq!(f.calls[0], (1, 33434));
        assert_eq!(f.calls[11], (6, 33445));
    }

    #[tokio::test]
    async fn stop_on_first_target_reply() {
        let mut f = Fake {
            answers: vec![1, 4],
            end: Some(6),
            calls: vec![],
        };
        let r = probe_with(ip(99), PathProbeConfig::default(), &mut f).await;
        assert_eq!(r.silent_from(), None);
        let PathResult::Hops(rows) = r else {
            panic!("expected hops")
        };
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[5].addr, Some(ip(99)));
        assert_eq!(f.calls.len(), 11);
    }

    #[tokio::test]
    async fn bounds_and_cap() {
        let mut f = Fake {
            answers: vec![],
            end: None,
            calls: vec![],
        };
        let mut c = PathProbeConfig {
            max_hops: 2,
            ..Default::default()
        };
        c.port = 0;
        assert!(matches!(
            probe_with(ip(2), c, &mut f).await,
            PathResult::Unsupported { .. }
        ));
        assert!(f.calls.is_empty());
        c.port = 443;
        let r = probe_with(ip(2), c, &mut f).await;
        assert_eq!(r.silent_from(), None);
        assert!(matches!(r, PathResult::Hops(h) if h.len() == 2));
    }

    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos"
    ))]
    #[tokio::test]
    async fn tcp_loopback_only() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let a = Attempt {
            target: addr.ip(),
            port: addr.port(),
            ttl: 1,
            udp_port: 33434,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let r = tokio::time::timeout_at(a.deadline.into(), native::test_tcp(a))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(r.reached);
        assert_eq!(r.addr, addr.ip());
    }

    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos"
    ))]
    #[test]
    fn reject_unrelated_or_truncated_quotes() {
        use native::quote_v4;
        use std::net::SocketAddr;
        let local = SocketAddr::new(ip(1), 51000);
        let dest = SocketAddr::new(ip(9), 33434);
        let via = Ipv4Addr::new(127, 0, 0, 3);
        let mut packet = [0u8; 36];
        packet[0] = 11;
        packet[8] = 0x45;
        packet[11] = 36;
        packet[17] = 17;
        packet[20..24].copy_from_slice(&[127, 0, 0, 1]);
        packet[24..28].copy_from_slice(&[127, 0, 0, 9]);
        packet[28..30].copy_from_slice(&local.port().to_be_bytes());
        packet[30..32].copy_from_slice(&dest.port().to_be_bytes());
        packet[32..34].copy_from_slice(&16u16.to_be_bytes());
        assert_eq!(
            quote_v4(&packet, via, local, dest),
            Some((via.into(), false))
        );
        assert_eq!(quote_v4(&packet[..35], via, local, dest), None);
        packet[0] = 3;
        packet[1] = 3;
        assert_eq!(quote_v4(&packet, via, local, dest), None);
        let end = Ipv4Addr::new(127, 0, 0, 9);
        assert_eq!(quote_v4(&packet, end, local, dest), Some((ip(9), true)));
        packet[31] ^= 1;
        assert_eq!(quote_v4(&packet, end, local, dest), None);
    }
}
