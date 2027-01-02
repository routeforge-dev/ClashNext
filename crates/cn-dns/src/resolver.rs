mod pool;
pub use pool::QuicUpstream;

use crate::{
    wire::{self, Action},
    DnsClassifier, DnsRoute, FakeIpAllocator,
};
use bytes::{Buf, Bytes};
pub use hickory_proto::rr::RecordType;
use hickory_proto::{
    op::{Header, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData},
    serialize::binary::{BinDecodable, BinDecoder},
};
use parking_lot::Mutex;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::TlsConnector;

pub fn webpki_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    store
}

pub fn tls_connector_from_roots(roots: RootCertStore) -> io::Result<TlsConnector> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS protocol config"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

fn invalid_input(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_BOOTSTRAP_TTL: Duration = Duration::from_secs(300);
static BOOTSTRAP_QUERY_ID: AtomicU16 = AtomicU16::new(0x6b00);

/// Where an upstream lives: a numeric socket address, or a hostname resolved
/// through IP-only `default-nameserver` bootstrap servers (never through the
/// profile's own resolvers, so lookups cannot loop).
#[derive(Clone)]
pub struct UpstreamAddr(AddrInner);

#[derive(Clone)]
enum AddrInner {
    Fixed(SocketAddr),
    Named(Arc<NamedHost>),
}

struct NamedHost {
    host: String,
    port: u16,
    bootstrap: Vec<SocketAddr>,
    ipv6: bool,
    cache: Mutex<Arc<Mutex<Option<(SocketAddr, Instant)>>>>,
}

impl UpstreamAddr {
    /// The numeric address, or `None` for a hostname upstream.
    pub fn fixed(&self) -> Option<SocketAddr> {
        match &self.0 {
            AddrInner::Fixed(addr) => Some(*addr),
            AddrInner::Named(_) => None,
        }
    }

    /// The hostname of a hostname upstream.
    pub fn hostname(&self) -> Option<&str> {
        match &self.0 {
            AddrInner::Fixed(_) => None,
            AddrInner::Named(named) => Some(&named.host),
        }
    }

    fn port(&self) -> u16 {
        match &self.0 {
            AddrInner::Fixed(addr) => addr.port(),
            AddrInner::Named(named) => named.port,
        }
    }

    async fn resolve(&self) -> io::Result<SocketAddr> {
        let named = match &self.0 {
            AddrInner::Fixed(addr) => return Ok(*addr),
            AddrInner::Named(named) => named,
        };
        let cache = named.cache.lock().clone();
        if let Some((addr, expires)) = *cache.lock() {
            if expires > Instant::now() && (named.ipv6 || addr.is_ipv4()) {
                return Ok(addr);
            }
        }
        let (ip, ttl) = bootstrap_lookup(&named.host, &named.bootstrap, named.ipv6).await?;
        let addr = SocketAddr::new(ip, named.port);
        let ttl = Duration::from_secs(u64::from(ttl)).min(MAX_BOOTSTRAP_TTL);
        *cache.lock() = Some((addr, Instant::now() + ttl));
        Ok(addr)
    }
}

// Resolves an upstream hostname through plain UDP/TCP bootstrap servers only.
async fn bootstrap_lookup(
    host: &str,
    servers: &[SocketAddr],
    ipv6: bool,
) -> io::Result<(IpAddr, u32)> {
    let mut last = io::Error::new(
        io::ErrorKind::NotFound,
        "DNS upstream hostname did not resolve through default-nameserver",
    );
    for record_type in [RecordType::A, RecordType::AAAA] {
        if record_type == RecordType::AAAA && !ipv6 {
            break;
        }
        for server in servers {
            let id = BOOTSTRAP_QUERY_ID.fetch_add(1, Ordering::Relaxed);
            let (request, wire) = encode_query(host, record_type, id)?;
            let reply = match timeout(BOOTSTRAP_TIMEOUT, exchange(*server, &wire, &request)).await {
                Ok(Ok(reply)) => reply,
                Ok(Err(err)) => {
                    last = err;
                    continue;
                }
                Err(_) => {
                    last = io::Error::new(io::ErrorKind::TimedOut, "bootstrap DNS timed out");
                    continue;
                }
            };
            let (ips, ttl) = decode_ips(&reply, record_type)?;
            if let Some(ip) = ips.into_iter().next() {
                return Ok((ip, ttl));
            }
        }
    }
    Err(last)
}

/// Parses an IP-only `default-nameserver` entry (`1.1.1.1`, `udp://1.1.1.1:53`).
pub fn parse_bootstrap_nameserver(raw: &str) -> io::Result<SocketAddr> {
    let raw = raw.trim();
    let raw = raw.strip_prefix("udp://").unwrap_or(raw);
    if raw.contains("://") {
        return Err(invalid_input(
            "default-nameserver requires numeric UDP IP addresses",
        ));
    }
    parse_numeric_endpoint(raw, 53, "default-nameserver")
}

#[derive(Clone)]
pub enum UpstreamEndpoint {
    UdpTcp(SocketAddr),
    Tls {
        addr: UpstreamAddr,
        server_name: ServerName<'static>,
        connector: TlsConnector,
    },
    Https {
        addr: UpstreamAddr,
        server_name: ServerName<'static>,
        host_header: String,
        path: String,
        connector: TlsConnector,
    },
    /// RFC 9250 DNS over dedicated QUIC connections (ALPN `doq`).
    Quic {
        addr: UpstreamAddr,
        server_name: String,
        config: QuicUpstream,
    },
    /// RFC 8484 DNS over HTTP/3 (ALPN `h3`).
    H3 {
        addr: UpstreamAddr,
        server_name: String,
        authority: String,
        path: String,
        config: QuicUpstream,
    },
}

enum Authority<'a> {
    Ip(SocketAddr),
    Name(&'a str, u16),
}

fn parse_authority<'a>(
    raw: &'a str,
    default_port: u16,
    label: &'static str,
) -> io::Result<Authority<'a>> {
    if let Ok(addr) = parse_numeric_endpoint(raw, default_port, label) {
        return Ok(Authority::Ip(addr));
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (
            host,
            port.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| invalid_input("invalid DNS upstream port"))?,
        ),
        _ => (raw, default_port),
    };
    if host.starts_with('[')
        || host.parse::<IpAddr>().is_ok()
        || crate::normalize_domain(host).is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} upstream requires a numeric IP endpoint or a valid hostname"),
        ));
    }
    Ok(Authority::Name(host, port))
}

fn upstream_addr(
    authority: Authority<'_>,
    bootstrap: &[SocketAddr],
    ipv6: bool,
) -> io::Result<UpstreamAddr> {
    match authority {
        Authority::Ip(addr) => Ok(UpstreamAddr(AddrInner::Fixed(addr))),
        Authority::Name(_, _) if bootstrap.is_empty() => Err(invalid_input(
            "DNS upstream hostname requires an IP-only default-nameserver (numeric UDP bootstrap)",
        )),
        Authority::Name(host, port) => Ok(UpstreamAddr(AddrInner::Named(Arc::new(NamedHost {
            host: host.to_ascii_lowercase(),
            port,
            bootstrap: bootstrap.to_vec(),
            ipv6,
            cache: Mutex::default(),
        })))),
    }
}

fn split_sni(rest: &str) -> (&str, Option<&str>) {
    match rest.split_once('#') {
        Some((a, s)) => (a, Some(s)),
        None => (rest, None),
    }
}

fn split_path<'a>(before_hash: &'a str, label: &'static str) -> io::Result<(&'a str, &'a str)> {
    let (authority, path) = match before_hash.find('/') {
        Some(idx) => (&before_hash[..idx], &before_hash[idx..]),
        None => (before_hash, "/dns-query"),
    };
    if authority.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} upstream requires a numeric UDP/IP authority or a hostname"),
        ));
    }
    if path.is_empty() || !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return Err(invalid_input("invalid HTTPS DNS path"));
    }
    Ok((authority, path))
}

fn host_header(addr: &UpstreamAddr, sni: Option<&str>, default_port: u16) -> String {
    let host = match (sni, addr.hostname(), addr.fixed()) {
        (Some(sni), _, _) => sni.to_owned(),
        (None, Some(name), _) => name.to_owned(),
        (None, None, Some(SocketAddr::V6(v6))) => format!("[{}]", v6.ip()),
        (None, None, Some(fixed)) => fixed.ip().to_string(),
        (None, None, None) => unreachable!("upstream is fixed or named"),
    };
    if addr.port() == default_port {
        host
    } else {
        format!("{host}:{}", addr.port())
    }
}

fn quic_config(tls_connector: &TlsConnector, alpn: &[u8]) -> io::Result<quinn::ClientConfig> {
    let mut tls = (**tls_connector.config()).clone();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let crypto = QuicClientConfig::try_from(tls)
        .map_err(|_| invalid_input("TLS configuration cannot carry QUIC"))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

impl UpstreamEndpoint {
    /// Retire sessions and bootstrap answers shared by clones of this endpoint.
    pub fn network_changed(&self) {
        let addr = match self {
            Self::UdpTcp(_) => return,
            Self::Tls { addr, .. } | Self::Https { addr, .. }
            | Self::Quic { addr, .. } | Self::H3 { addr, .. } => addr,
        };
        if let AddrInner::Named(named) = &addr.0 {
            *named.cache.lock() = Arc::default();
        }
        if let Self::Quic { config, .. } | Self::H3 { config, .. } = self {
            config.reset();
        }
    }

    /// The numeric upstream address; `None` for a hostname upstream.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::UdpTcp(addr) => Some(*addr),
            Self::Tls { addr, .. }
            | Self::Https { addr, .. }
            | Self::Quic { addr, .. }
            | Self::H3 { addr, .. } => addr.fixed(),
        }
    }

    /// Parses a numeric endpoint without hostname bootstrap. See [`Self::parse_with_bootstrap`].
    pub fn parse(raw: &str, tls_connector: &TlsConnector) -> io::Result<Self> {
        Self::parse_with_bootstrap(raw, tls_connector, &[])
    }

    /// Parses a numeric UDP/TCP endpoint (`127.0.0.1:53`, `udp://127.0.0.1:53`),
    /// DNS-over-TLS (`tls://1.1.1.1:853#cloudflare-dns.com`), RFC 8484 DNS-over-HTTPS
    /// (`https://1.1.1.1/dns-query#cloudflare-dns.com`), RFC 9250 DNS-over-QUIC
    /// (`quic://94.140.14.14:853#dns.adguard-dns.com`) or DNS-over-HTTP/3
    /// (`h3://1.1.1.1/dns-query#cloudflare-dns.com`). Encrypted endpoints may name a
    /// host (`tls://dns.example`), which is resolved through `bootstrap`, the IP-only
    /// `default-nameserver` list; without bootstrap servers a hostname is an error.
    pub fn parse_with_bootstrap(
        raw: &str,
        tls_connector: &TlsConnector,
        bootstrap: &[SocketAddr],
    ) -> io::Result<Self> {
        Self::parse_with_bootstrap_policy(raw, tls_connector, bootstrap, true)
    }

    /// Limit DNS lookups of the upstream's name, not the transport of explicit IPs.
    pub fn parse_with_bootstrap_policy(
        raw: &str,
        tls_connector: &TlsConnector,
        bootstrap: &[SocketAddr],
        ipv6: bool,
    ) -> io::Result<Self> {
        if let Some(rest) = raw.strip_prefix("tls://") {
            let (addr_part, sni_part) = split_sni(rest);
            let authority = parse_authority(addr_part, 853, "TLS DNS")?;
            let addr = upstream_addr(authority, bootstrap, ipv6)?;
            let server_name = parse_tls_server_name(&addr, sni_part)?;
            return Ok(Self::Tls {
                addr,
                server_name,
                connector: tls_connector.clone(),
            });
        }
        if let Some(rest) = raw.strip_prefix("quic://") {
            let (addr_part, sni_part) = split_sni(rest);
            let authority = parse_authority(addr_part, 853, "QUIC DNS")?;
            let addr = upstream_addr(authority, bootstrap, ipv6)?;
            let server_name = server_name_text(&parse_tls_server_name(&addr, sni_part)?);
            return Ok(Self::Quic {
                addr,
                server_name,
                config: QuicUpstream::new(quic_config(tls_connector, b"doq")?),
            });
        }
        for (scheme, label) in [("https://", "HTTPS DNS"), ("h3://", "HTTP/3 DNS")] {
            let Some(rest) = raw.strip_prefix(scheme) else {
                continue;
            };
            let (before_hash, sni_part) = split_sni(rest);
            let (authority, path) = split_path(before_hash, label)?;
            let authority = parse_authority(authority, 443, label)?;
            let addr = upstream_addr(authority, bootstrap, ipv6)?;
            let server_name = parse_tls_server_name(&addr, sni_part)?;
            let host_header = host_header(&addr, sni_part, 443);
            return Ok(if scheme == "https://" {
                Self::Https {
                    addr,
                    server_name,
                    host_header,
                    path: path.to_owned(),
                    connector: tls_connector.clone(),
                }
            } else {
                Self::H3 {
                    addr,
                    server_name: server_name_text(&server_name),
                    authority: host_header,
                    path: path.to_owned(),
                    config: QuicUpstream::new(quic_config(tls_connector, b"h3")?),
                }
            });
        }
        if raw.contains("://") && !raw.starts_with("udp://") {
            return Err(invalid_input(
                "DNS upstream requires numeric UDP, tls://, https://, quic:// or h3:// (host[:port][#sni])",
            ));
        }
        let raw = raw.strip_prefix("udp://").unwrap_or(raw);
        let addr = parse_numeric_endpoint(raw, 53, "UDP DNS")?;
        Ok(Self::UdpTcp(addr))
    }
}

fn server_name_text(name: &ServerName<'static>) -> String {
    match name {
        ServerName::DnsName(dns) => dns.as_ref().to_owned(),
        ServerName::IpAddress(ip) => IpAddr::from(*ip).to_string(),
        _ => String::new(),
    }
}

fn parse_tls_server_name(
    addr: &UpstreamAddr,
    sni_part: Option<&str>,
) -> io::Result<ServerName<'static>> {
    match (sni_part, addr.hostname(), addr.fixed()) {
        (Some(sni), _, _) => {
            if sni.is_empty() || sni.bytes().any(|b| b <= b' ' || b >= 0x7f) {
                return Err(invalid_input("empty or invalid TLS server name after '#'"));
            }
            ServerName::try_from(sni.to_owned())
                .map_err(|_| invalid_input("invalid TLS server name"))
        }
        (None, Some(host), _) => ServerName::try_from(host.to_owned())
            .map_err(|_| invalid_input("invalid TLS server name")),
        (None, None, Some(fixed)) => Ok(ServerName::IpAddress(fixed.ip().into())),
        (None, None, None) => Err(invalid_input("invalid TLS server name")),
    }
}

fn parse_numeric_endpoint(
    raw: &str,
    default_port: u16,
    label: &'static str,
) -> io::Result<SocketAddr> {
    let unbracketed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let addr = raw
        .parse::<SocketAddr>()
        .or_else(|_| {
            unbracketed
                .parse::<IpAddr>()
                .map(|ip| SocketAddr::new(ip, default_port))
        })
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} upstream requires a numeric IP endpoint"),
            )
        })?;
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS upstream address",
        ));
    }
    Ok(addr)
}

#[derive(Clone, Copy)]
pub struct UdpResolvers {
    pub magic_dns: SocketAddr,
    pub domestic: SocketAddr,
    pub upstream: SocketAddr,
}

impl UdpResolvers {
    pub async fn resolve(
        &self,
        query: &[u8],
        classifier: &DnsClassifier,
        pool: &mut FakeIpAllocator,
        synthesize: bool,
        deadline: Duration,
    ) -> io::Result<Vec<u8>> {
        let request = wire::parse_request(query)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS question"))?;
        match wire::handle_policy(query, &request, classifier, pool, synthesize)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS question"))?
        {
            Action::Reply(bytes) => Ok(bytes),
            Action::Forward(route, bytes) => {
                let endpoint = match route {
                    DnsRoute::MagicDns => self.magic_dns,
                    DnsRoute::Domestic => self.domestic,
                    DnsRoute::Upstream => self.upstream,
                };
                timeout(deadline, exchange(endpoint, bytes, &request))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "DNS resolver timed out")
                    })?
            }
        }
    }
}

/// Return the DNS wire response and any stricter HTTP cache lifetime in seconds.
pub(crate) async fn exchange_endpoint(
    endpoint: &UpstreamEndpoint,
    wire: &[u8],
    request: &Message,
) -> io::Result<(Vec<u8>, u32)> {
    match endpoint {
        UpstreamEndpoint::UdpTcp(addr) => Ok((exchange(*addr, wire, request).await?, u32::MAX)),
        UpstreamEndpoint::Tls {
            addr,
            server_name,
            connector,
        } => {
            let reply = exchange_tls(
                addr.resolve().await?,
                server_name.clone(),
                connector,
                wire,
                request,
            )
            .await?;
            Ok((reply, u32::MAX))
        }
        UpstreamEndpoint::Https {
            addr,
            server_name,
            host_header,
            path,
            connector,
        } => {
            exchange_https(
                addr.resolve().await?,
                server_name.clone(),
                host_header,
                path,
                connector,
                wire,
                request,
            )
            .await
        }
        UpstreamEndpoint::Quic {
            addr,
            server_name,
            config,
        } => Ok((exchange_quic(addr, server_name, config, wire, request).await?, u32::MAX)),
        UpstreamEndpoint::H3 {
            addr,
            server_name,
            authority,
            path,
            config,
        } => {
            exchange_h3(
                addr,
                server_name,
                authority,
                path,
                config,
                wire,
                request,
            )
            .await
        }
    }
}

pub(crate) fn encode_query(
    domain: &str,
    record_type: RecordType,
    query_id: u16,
) -> io::Result<(Message, Vec<u8>)> {
    let normalized = crate::normalize_domain(domain)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS hostname"))?;
    let fqdn = format!("{normalized}.");
    let name = Name::from_ascii(&fqdn)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS hostname"))?;

    let mut req = Message::new();
    req.set_id(query_id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, record_type));
    let wire = req
        .to_vec()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cannot encode DNS query"))?;
    Ok((req, wire))
}

pub(crate) fn decode_ips(reply_bytes: &[u8], record_type: RecordType) -> io::Result<(Vec<IpAddr>, u32)> {
    let mut decoder = BinDecoder::new(reply_bytes);
    let msg = Message::read(&mut decoder)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS response"))?;
    match msg.response_code() {
        ResponseCode::NoError => {}
        ResponseCode::NXDomain => return Ok((Vec::new(), 60)),
        code => return Err(io::Error::other(format!("DNS resolver returned {code}"))),
    }
    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for answer in msg.answers() {
        if answer.dns_class() != DNSClass::IN {
            continue;
        }
        let ip = match (record_type, answer.data()) {
            (RecordType::A, Some(RData::A(v4))) => IpAddr::V4(v4.0),
            (RecordType::AAAA, Some(RData::AAAA(v6))) => IpAddr::V6(v6.0),
            _ => continue,
        };
        if ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        if !ips.contains(&ip) {
            ips.push(ip);
        }
        let ttl = answer.ttl();
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
    }
    Ok((ips, min_ttl.unwrap_or(60)))
}

/// For an explicit static export, require exactly one directly owned answer.
/// Never choose a random record, flatten a CNAME chain, or persist a negative.
pub async fn fixed_address(resolver: SocketAddr, host: &str, ty: RecordType, id: u16) -> io::Result<IpAddr> {
    let (request, wire) = encode_query(host, ty, id)?;
    let endpoint = UpstreamEndpoint::UdpTcp(resolver);
    let (packet, _) = timeout(Duration::from_secs(3), exchange_endpoint(&endpoint, &wire, &request))
        .await.map_err(|_| io::ErrorKind::TimedOut)??;
    let reply = Message::from_vec(&packet).map_err(|_| io::ErrorKind::InvalidData)?;
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let [record] = reply.answers() else { return Err(invalid()); };
    if reply.response_code() != ResponseCode::NoError || reply.truncated() || record.name() != request.queries()[0].name()
        || record.dns_class() != DNSClass::IN || record.ttl() == 0 { return Err(invalid()); }
    let ip = match (ty, record.data()) {
        (RecordType::A, Some(RData::A(ip))) => IpAddr::V4(ip.0),
        (RecordType::AAAA, Some(RData::AAAA(ip))) => IpAddr::V6(ip.0),
        _ => return Err(invalid()),
    };
    if ip.is_unspecified() || ip.is_multicast() || ip == std::net::Ipv4Addr::BROADCAST { return Err(invalid()); }
    Ok(ip)
}

pub async fn query_ips(
    endpoint: &UpstreamEndpoint,
    domain: &str,
    record_type: RecordType,
    query_id: u16,
    deadline: Duration,
) -> io::Result<(Vec<IpAddr>, u32)> {
    let (req, wire) = encode_query(domain, record_type, query_id)?;
    let (reply_bytes, _) = timeout(deadline, exchange_endpoint(endpoint, &wire, &req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS resolver timed out"))??;
    decode_ips(&reply_bytes, record_type)
}

#[cfg(test)]
async fn query_first_ip(
    endpoint: &UpstreamEndpoint,
    domain: &str,
    record_type: RecordType,
    query_id: u16,
    deadline: Duration,
) -> io::Result<Option<IpAddr>> {
    let (ips, _) = query_ips(endpoint, domain, record_type, query_id, deadline).await?;
    Ok(ips.into_iter().next())
}

pub type DnsSocketProtector = Arc<dyn Fn(u64) -> io::Result<()> + Send + Sync>;

tokio::task_local! {
    /// Scope protection to a single TUN flow, including upstream bootstrap and retries.
    pub static TUN_PROTECTOR: Option<DnsSocketProtector>;
}

#[cfg(unix)]
fn protect(socket: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    TUN_PROTECTOR
        .try_with(|callback| match callback {
            Some(callback) => callback(socket.as_raw_fd() as u64),
            None => Ok(()),
        })
        .unwrap_or(Ok(()))
}

async fn connect_tcp(endpoint: SocketAddr) -> io::Result<TcpStream> {
    let socket = if endpoint.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    #[cfg(unix)]
    protect(&socket)?;
    socket.connect(endpoint).await
}

fn bind_udp(local: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(local)?;
    #[cfg(unix)]
    protect(&socket)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn quic_error<E>(_: E) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "QUIC DNS exchange failed")
}

async fn quic_connect(
    remote: SocketAddr,
    server_name: &str,
    config: &quinn::ClientConfig,
) -> io::Result<(quinn::Endpoint, quinn::Connection)> {
    let local = match remote {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        bind_udp(local)?,
        Arc::new(quinn::TokioRuntime),
    )?;
    let connection = endpoint
        .connect_with(config.clone(), remote, server_name)
        .map_err(quic_error)?
        .await
        .map_err(quic_error)?;
    Ok((endpoint, connection))
}

// RFC 9250 §4.2: one query per stream, 2-byte length prefix, DNS message ID 0.
async fn exchange_quic(
    addr: &UpstreamAddr,
    server_name: &str,
    config: &QuicUpstream,
    query: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let len = u16::try_from(query.len())
        .ok()
        .filter(|_| query.len() >= 12)
        .ok_or_else(|| invalid_input("invalid DoQ query length"))?;
    let session = config.acquire(addr, server_name, false).await?;
    let connection = &session.connection;
    let (mut send, mut recv) = connection.open_bi().await.map_err(quic_error)?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&[0, 0]);
    framed.extend_from_slice(&query[2..]);
    send.write_all(&framed).await.map_err(quic_error)?;
    send.finish().map_err(quic_error)?;
    let mut prefix = [0u8; 2];
    recv.read_exact(&mut prefix).await.map_err(quic_error)?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    recv.read_exact(&mut reply).await.map_err(quic_error)?;
    if reply.len() < 12 || reply[..2] != [0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DoQ DNS response",
        ));
    }
    reply[..2].copy_from_slice(&query[..2]);
    if !matches_reply(&reply, request) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DoQ DNS response",
        ));
    }
    Ok(reply)
}

// HTTP can shorten the DNS lifetime, never extend it. We don't retain
// personalized responses, revalidate, or replay an already-aged response.
fn doh_ttl_cap(name: &str, value: &str) -> u32 {
    if name.eq_ignore_ascii_case("cache-control") {
        let mut cap = u32::MAX;
        for directive in value.split(',') {
            let (key, arg) = directive.split_once('=').unwrap_or((directive, ""));
            let key = key.trim();
            if key.eq_ignore_ascii_case("max-age") || key.eq_ignore_ascii_case("s-maxage") {
                cap = cap.min(arg.trim().parse().unwrap_or(0));
            } else if key.eq_ignore_ascii_case("private") || key.eq_ignore_ascii_case("no-store")
                || key.eq_ignore_ascii_case("no-cache")
            {
                return 0;
            }
        }
        return cap;
    }
    if (name.eq_ignore_ascii_case("age") && value.trim() != "0")
        || ["vary", "set-cookie", "pragma", "expires", "trailer"]
            .iter().any(|key| name.eq_ignore_ascii_case(key))
    {
        return 0;
    }
    u32::MAX
}

// RFC 8484 POST carried over HTTP/3.
async fn exchange_h3(
    addr: &UpstreamAddr,
    server_name: &str,
    authority: &str,
    path: &str,
    config: &QuicUpstream,
    query: &[u8],
    request: &Message,
) -> io::Result<(Vec<u8>, u32)> {
    if query.is_empty() || query.len() > MAX_DOH_BODY_BYTES {
        return Err(invalid_input("invalid DoH query length"));
    }
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()
        .map_err(|_| invalid_input("invalid HTTP/3 DNS URI"))?;
    let http_request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::ACCEPT, "application/dns-message")
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::CONTENT_LENGTH, query.len())
        .body(())
        .map_err(|_| invalid_input("invalid HTTP/3 DNS request"))?;
    let session = config.acquire(addr, server_name, true).await?;
    let mut sender = session.sender.clone().ok_or_else(|| quic_error(()))?;
    let mut stream = sender
        .send_request(http_request)
        .await
        .map_err(quic_error)?;
    stream
        .send_data(Bytes::copy_from_slice(query))
        .await
        .map_err(quic_error)?;
    stream.finish().await.map_err(quic_error)?;
    let response = stream.recv_response().await.map_err(quic_error)?;
    let media_ok = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or(v)
                .trim()
                .eq_ignore_ascii_case("application/dns-message")
        });
    if response.status() != http::StatusCode::OK || !media_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH3 upstream returned a non-DNS response",
        ));
    }
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.map_err(quic_error)? {
        if body.len() + chunk.remaining() > MAX_DOH_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH body exceeds limit",
            ));
        }
        while chunk.has_remaining() {
            let part = chunk.chunk();
            body.extend_from_slice(part);
            let n = part.len();
            chunk.advance(n);
        }
    }
    if !matches_reply(&body, request) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DoH3 DNS response",
        ));
    }
    let cap = response.headers().iter().fold(u32::MAX, |cap, (name, value)| {
        cap.min(value.to_str().map_or(0, |v| doh_ttl_cap(name.as_str(), v)))
    });
    Ok((body, cap))
}

pub(crate) async fn exchange(
    endpoint: SocketAddr,
    wire: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let local = match endpoint {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::from_std(bind_udp(local)?)?;
    socket.connect(endpoint).await?;
    socket.send(wire).await?;
    let mut buf = vec![0; 65535];
    loop {
        let n = socket.recv(&mut buf).await?;
        let data = &buf[..n];
        if n < 12 || data[..2] != wire[..2] || data[2] & 0x80 == 0 || data[4..6] != [0, 1] {
            continue;
        }
        // A genuinely truncated datagram need not have a decodable answer section.
        if data[2] & 2 != 0 {
            let mut decoder = BinDecoder::new(data);
            if let Ok(header) = Header::read(&mut decoder) {
                if header.op_code() == request.op_code()
                    && Query::read(&mut decoder).ok().as_ref() == request.queries().first()
                {
                    return exchange_tcp(endpoint, wire, request).await;
                }
            }
        } else if matches_reply(data, request) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

fn matches_reply(bytes: &[u8], request: &Message) -> bool {
    let mut decoder = BinDecoder::new(bytes);
    Message::read(&mut decoder).is_ok_and(|r| {
        decoder.index() == bytes.len()
            && !r.truncated()
            && r.id() == request.id()
            && r.message_type() == MessageType::Response
            && r.op_code() == request.op_code()
            && r.queries() == request.queries()
    })
}

async fn exchange_tcp(
    endpoint: SocketAddr,
    query: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let mut stream = connect_tcp(endpoint).await?;
    exchange_framed_stream(&mut stream, query, request).await
}

async fn exchange_tls(
    endpoint: SocketAddr,
    server_name: ServerName<'static>,
    connector: &TlsConnector,
    query: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let tcp = connect_tcp(endpoint).await?;
    let mut tls = connector.connect(server_name, tcp).await?;
    let reply = exchange_framed_stream(&mut tls, query, request).await?;
    let _ = tls.shutdown().await;
    Ok(reply)
}

async fn exchange_framed_stream<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    query: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let len = u16::try_from(query.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS query exceeds u16"))?;
    stream.write_u16(len).await?;
    stream.write_all(query).await?;
    stream.flush().await?;
    let reply_len = usize::from(stream.read_u16().await?);
    let mut reply = vec![0; reply_len];
    stream.read_exact(&mut reply).await?;
    if !matches_reply(&reply, request) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid framed DNS response",
        ));
    }
    Ok(reply)
}

const MAX_DOH_HEAD_BYTES: usize = 8 * 1024;
const MAX_DOH_BODY_BYTES: usize = 65_535;

async fn exchange_https(
    endpoint: SocketAddr,
    server_name: ServerName<'static>,
    host_header: &str,
    path: &str,
    connector: &TlsConnector,
    query: &[u8],
    request: &Message,
) -> io::Result<(Vec<u8>, u32)> {
    if query.is_empty() || query.len() > MAX_DOH_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DoH query length",
        ));
    }
    let tcp = connect_tcp(endpoint).await?;
    let mut tls = connector.connect(server_name, tcp).await?;
    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    tls.write_all(req_head.as_bytes()).await?;
    tls.write_all(query).await?;
    tls.flush().await?;

    let (reply, cap) = read_doh_response(&mut tls).await?;
    let _ = tls.shutdown().await;
    if !matches_reply(&reply, request) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DoH DNS response",
        ));
    }
    Ok((reply, cap))
}

async fn read_doh_response<S: AsyncReadExt + Unpin>(stream: &mut S) -> io::Result<(Vec<u8>, u32)> {
    let mut raw = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= MAX_DOH_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH response header too large",
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "DoH response truncated before headers",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let head_str = std::str::from_utf8(&raw[..head_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DoH headers not UTF-8"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing DoH status line"))?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    let code = status_parts.next().unwrap_or("");
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || code != "200" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH upstream returned non-200 status",
        ));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut content_type_ok = false;
    let mut cap = u32::MAX;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed DoH header",
            ));
        };
        let kt = k.trim();
        let vt = v.trim();
        cap = cap.min(doh_ttl_cap(kt, vt));
        if kt.eq_ignore_ascii_case("content-type") {
            let media = vt.split(';').next().unwrap_or(vt).trim();
            if media.eq_ignore_ascii_case("application/dns-message") {
                content_type_ok = true;
            }
        } else if kt.eq_ignore_ascii_case("content-length") {
            let len = vt.parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid DoH Content-Length")
            })?;
            if len > MAX_DOH_BODY_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DoH body exceeds limit",
                ));
            }
            content_length = Some(len);
        } else if kt.eq_ignore_ascii_case("transfer-encoding")
            && vt.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    if !content_type_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH response missing application/dns-message Content-Type",
        ));
    }

    let mut body_buf = raw[head_end..].to_vec();
    if is_chunked {
        loop {
            if let Some(decoded) = try_decode_chunked(&body_buf)? {
                return Ok((decoded, cap));
            }
            if body_buf.len() > MAX_DOH_BODY_BYTES + 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DoH chunked body exceeds limit",
                ));
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated DoH chunked body",
                ));
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
    } else if let Some(expected) = content_length {
        if body_buf.len() > expected {
            body_buf.truncate(expected);
            return Ok((body_buf, 0));
        }
        while body_buf.len() < expected {
            let need = (expected - body_buf.len()).min(chunk.len());
            let n = stream.read(&mut chunk[..need]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated DoH body",
                ));
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
        Ok((body_buf, cap))
    } else {
        while body_buf.len() <= MAX_DOH_BODY_BYTES {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok((body_buf, cap));
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH body exceeds limit",
        ))
    }
}

fn try_decode_chunked(buf: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut cursor = 0usize;
    let mut out = Vec::new();
    loop {
        let Some(rel_crlf) = buf[cursor..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&buf[cursor..cursor + rel_crlf])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let hex_part = line.split(';').next().unwrap_or(line).trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        cursor += rel_crlf + 2;
        if size == 0 {
            if buf.len() < cursor + 2 {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if out.len().saturating_add(size) > MAX_DOH_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH chunked body exceeds limit",
            ));
        }
        if buf.len() < cursor + size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&buf[cursor..cursor + size]);
        if &buf[cursor + size..cursor + size + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk",
            ));
        }
        cursor += size + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::issue_localhost_chain;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn query(label: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut b = vec![0xa5, 0x31, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, label.len() as u8];
        b.extend(label);
        b.push(suffix.len() as u8);
        b.extend(suffix);
        b.extend([0, 0, 1, 0, 1]);
        b
    }
    async fn socket() -> UdpSocket {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
    }
    fn pool() -> FakeIpAllocator {
        FakeIpAllocator::new(
            "198.18.0.0/24".parse().unwrap(),
            "fc00::/120".parse().unwrap(),
            4,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn each_route_contacts_only_its_resolver_and_matches_the_question() {
        let sockets = [socket().await, socket().await, socket().await];
        let routes = UdpResolvers {
            magic_dns: sockets[0].local_addr().unwrap(),
            domestic: sockets[1].local_addr().unwrap(),
            upstream: sockets[2].local_addr().unwrap(),
        };
        let classifier = DnsClassifier::new("mesh", ["lan"]).unwrap();
        let mut mappings = pool();
        for (i, suffix) in [b"mesh".as_slice(), b"lan", b"example"]
            .into_iter()
            .enumerate()
        {
            let q = query(b"host", suffix);
            let mut expected = q.clone();
            expected[2] = 0x81;
            expected[3] = 0x83;
            let serve = async {
                let mut buf = [0; 512];
                let (n, addr) = sockets[i].recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], q.as_slice());
                for offset in [0, 13, 2] {
                    let mut wrong = expected.clone();
                    wrong[offset] ^= if offset == 2 { 128 } else { 1 };
                    sockets[i].send_to(&wrong, addr).await.unwrap();
                }
                sockets[i].send_to(&expected, addr).await.unwrap();
            };
            let (r, _) = timeout(Duration::from_secs(3), async {
                tokio::join!(
                    routes.resolve(
                        &q,
                        &classifier,
                        &mut mappings,
                        false,
                        Duration::from_secs(2)
                    ),
                    serve
                )
            })
            .await
            .unwrap();
            assert_eq!(r.unwrap(), expected);
            for s in &sockets {
                assert_eq!(
                    s.try_recv(&mut [0; 16]).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }

    #[tokio::test]
    async fn private_timeout_is_not_retried_on_another_route() {
        let private = socket().await;
        let other = socket().await;
        let public = socket().await;
        let routes = UdpResolvers {
            magic_dns: private.local_addr().unwrap(),
            domestic: other.local_addr().unwrap(),
            upstream: public.local_addr().unwrap(),
        };
        let q = query(b"host", b"mesh");
        let mut mappings = pool();
        let classifier = DnsClassifier::new("mesh", ["lan"]).unwrap();
        let err = routes
            .resolve(
                &q,
                &classifier,
                &mut mappings,
                true,
                Duration::from_millis(100),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let mut bytes = [0; 256];
        let n = timeout(Duration::from_secs(1), private.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..n], q.as_slice());
        for s in [other, public] {
            assert_eq!(
                s.try_recv(&mut bytes).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[tokio::test]
    async fn dot_tls_upstream_verifies_certificate_and_never_downgrades_to_plaintext() {
        let chain = issue_localhost_chain("dot.internal.test", [11u8; 32], [22u8; 32]);
        let acceptor = TlsAcceptor::from(chain.server_config());
        let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dot_addr = tcp_listener.local_addr().unwrap();
        let udp_trap = UdpSocket::bind(dot_addr).await.unwrap();

        let server = tokio::spawn(async move {
            // Connection 1: valid CA + matching SNI
            let (conn1, _) = tcp_listener.accept().await.unwrap();
            let mut tls1 = acceptor.accept(conn1).await.unwrap();
            let qlen = usize::from(tls1.read_u16().await.unwrap());
            let mut qbuf = vec![0u8; qlen];
            tls1.read_exact(&mut qbuf).await.unwrap();
            let mut decoder = BinDecoder::new(&qbuf);
            let req = Message::read(&mut decoder).unwrap();
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(true)
                .set_recursion_available(true)
                .add_query(req.queries()[0].clone())
                .add_answer(hickory_proto::rr::Record::from_rdata(
                    req.queries()[0].name().clone(),
                    60,
                    RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(203, 0, 113, 42))),
                ));
            let rbytes = resp.to_vec().unwrap();
            tls1.write_u16(rbytes.len() as u16).await.unwrap();
            tls1.write_all(&rbytes).await.unwrap();
            tls1.flush().await.unwrap();
            let _ = tls1.shutdown().await;

            // Connection 2: mismatched SNI must fail handshake
            let (conn2, _) = tcp_listener.accept().await.unwrap();
            let _ = acceptor.accept(conn2).await;
        });

        let connector = tls_connector_from_roots(chain.root_store()).unwrap();
        let ok_ep =
            UpstreamEndpoint::parse(&format!("tls://{dot_addr}#dot.internal.test"), &connector)
                .unwrap();
        let ip = query_first_ip(
            &ok_ep,
            "api.example.org",
            RecordType::A,
            0x1234,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))));

        let bad_ep =
            UpstreamEndpoint::parse(&format!("tls://{dot_addr}#wrong.internal.test"), &connector)
                .unwrap();
        assert!(query_first_ip(
            &bad_ep,
            "api.example.org",
            RecordType::A,
            0x1235,
            Duration::from_secs(3),
        )
        .await
        .is_err());
        // Zero plaintext UDP downgrade attempts on the same port!
        assert_eq!(
            udp_trap.try_recv(&mut [0u8; 16]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn doh_cache_lifetime_respects_http_privacy_and_freshness_headers() {
        for (headers, expected) in [
            ("Cache-Control: public, max-age=20", 20),
            ("Cache-Control: max-age=20, PRIVATE", 0),
            ("Cache-Control: no-store", 0),
            ("Cache-Control: max-age=20\r\nAge: 5", 0),
            ("Vary: Authorization", 0),
            ("Set-Cookie: session=opaque", 0),
        ] {
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n{headers}\r\nContent-Length: 1\r\n\r\nx");
            let mut stream = response.as_bytes();
            let (_, cap) = read_doh_response(&mut stream).await.unwrap();
            assert_eq!(cap, expected, "{headers}");
        }
    }

    #[tokio::test]
    async fn doh_https_upstream_verifies_certificate_and_serves_rfc8484_post() {
        let chain = issue_localhost_chain("doh.internal.test", [51u8; 32], [62u8; 32]);
        let acceptor = TlsAcceptor::from(chain.server_config());
        let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let doh_addr = tcp_listener.local_addr().unwrap();
        let udp_trap = UdpSocket::bind(doh_addr).await.unwrap();

        let server = tokio::spawn(async move {
            let (conn1, _) = tcp_listener.accept().await.unwrap();
            let mut tls1 = acceptor.accept(conn1).await.unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 512];
            let head_end = loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = tls1.read(&mut chunk).await.unwrap();
                raw.extend_from_slice(&chunk[..n]);
            };
            let head = std::str::from_utf8(&raw[..head_end]).unwrap();
            assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"));
            assert!(head
                .to_ascii_lowercase()
                .contains("content-type: application/dns-message"));
            let clen: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let mut qbuf = raw[head_end..].to_vec();
            while qbuf.len() < clen {
                let n = tls1.read(&mut chunk).await.unwrap();
                qbuf.extend_from_slice(&chunk[..n]);
            }
            let mut decoder = BinDecoder::new(&qbuf[..clen]);
            let req = Message::read(&mut decoder).unwrap();
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(true)
                .set_recursion_available(true)
                .add_query(req.queries()[0].clone())
                .add_answer(hickory_proto::rr::Record::from_rdata(
                    req.queries()[0].name().clone(),
                    60,
                    RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(198, 51, 100, 77))),
                ));
            let rbytes = resp.to_vec().unwrap();
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                rbytes.len()
            );
            tls1.write_all(resp_head.as_bytes()).await.unwrap();
            tls1.write_all(&rbytes).await.unwrap();
            tls1.flush().await.unwrap();
            let _ = tls1.shutdown().await;

            // Second connection with mismatched SNI must fail TLS verification
            let (conn2, _) = tcp_listener.accept().await.unwrap();
            let _ = acceptor.accept(conn2).await;
        });

        let connector = tls_connector_from_roots(chain.root_store()).unwrap();
        let ok_ep = UpstreamEndpoint::parse(
            &format!("https://{doh_addr}/dns-query#doh.internal.test"),
            &connector,
        )
        .unwrap();
        let ip = query_first_ip(
            &ok_ep,
            "doh.example.org",
            RecordType::A,
            0x2468,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))));

        let bad_ep = UpstreamEndpoint::parse(
            &format!("https://{doh_addr}/dns-query#wrong.internal.test"),
            &connector,
        )
        .unwrap();
        assert!(query_first_ip(
            &bad_ep,
            "doh.example.org",
            RecordType::A,
            0x2469,
            Duration::from_secs(3),
        )
        .await
        .is_err());
        assert_eq!(
            udp_trap.try_recv(&mut [0u8; 16]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        server.await.unwrap();
    }

    #[test]
    fn address_lookup_distinguishes_negative_answers_from_resolver_failures() {
        let mut reply = Message::new();
        reply.set_message_type(MessageType::Response);
        for ty in [RecordType::A, RecordType::AAAA] {
            for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
                reply.set_response_code(code);
                assert!(decode_ips(&reply.to_vec().unwrap(), ty).unwrap().0.is_empty());
            }
            for code in [ResponseCode::ServFail, ResponseCode::Refused] {
                reply.set_response_code(code);
                assert!(decode_ips(&reply.to_vec().unwrap(), ty).is_err());
            }
        }
        reply.add_answer(hickory_proto::rr::Record::from_rdata(
            Name::from_ascii("example.test.").unwrap(), 30,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::LOCALHOST)),
        ));
        reply.set_response_code(ResponseCode::ServFail);
        assert!(decode_ips(&reply.to_vec().unwrap(), RecordType::A).is_err());
        reply.set_response_code(ResponseCode::NXDomain);
        assert!(decode_ips(&reply.to_vec().unwrap(), RecordType::A).unwrap().0.is_empty());
    }
    #[tokio::test]
    async fn query_ips_filters_invalid_records_and_tracks_minimum_ttl() {
        let ns = socket().await;
        let ns_addr = ns.local_addr().unwrap();
        let serve = tokio::spawn(async move {
            for round in 0..2 {
                let mut buf = [0u8; 512];
                let (n, peer) = ns.recv_from(&mut buf).await.unwrap();
                let mut dec = BinDecoder::new(&buf[..n]);
                let req = Message::read(&mut dec).unwrap();
                let qname = req.queries()[0].name().clone();
                let mut resp = Message::new();
                resp.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_recursion_desired(true)
                    .set_recursion_available(true)
                    .add_query(req.queries()[0].clone());
                if round == 0 {
                    for (ttl, v4) in [
                        (120, Ipv4Addr::UNSPECIFIED),
                        (90, Ipv4Addr::new(224, 0, 0, 1)),
                        (180, Ipv4Addr::new(203, 0, 113, 10)),
                        (45, Ipv4Addr::new(203, 0, 113, 11)),
                    ] {
                        resp.add_answer(hickory_proto::rr::Record::from_rdata(
                            qname.clone(),
                            ttl,
                            RData::A(hickory_proto::rr::rdata::A(v4)),
                        ));
                    }
                }
                let bytes = resp.to_vec().unwrap();
                ns.send_to(&bytes, peer).await.unwrap();
            }
        });

        let ep = UpstreamEndpoint::UdpTcp(ns_addr);
        let (ips, ttl) = query_ips(
            &ep,
            "multi.example.org",
            RecordType::A,
            0x3001,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)),
            ]
        );
        assert_eq!(ttl, 45);

        let (empty, default_ttl) = query_ips(
            &ep,
            "empty.example.org",
            RecordType::A,
            0x3002,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(empty.is_empty());
        assert_eq!(default_ttl, 60);
        serve.await.unwrap();
    }

    fn answer(req: &Message, ip: Ipv4Addr) -> Vec<u8> {
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .add_query(req.queries()[0].clone())
            .add_answer(hickory_proto::rr::Record::from_rdata(
                req.queries()[0].name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(ip)),
            ));
        resp.to_vec().unwrap()
    }

    fn quic_server(chain: &crate::test_pki::TestCertChain, alpn: &[u8]) -> quinn::Endpoint {
        let mut tls = (*chain.server_config()).clone();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        quinn::Endpoint::server(config, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap()
    }

    #[tokio::test]
    async fn doq_upstream_uses_rfc9250_framing_and_verifies_certificate() {
        let chain = issue_localhost_chain("doq.internal.test", [71u8; 32], [72u8; 32]);
        let server = quic_server(&chain, b"doq");
        let addr = server.local_addr().unwrap();
        let serve = tokio::spawn(async move {
            for streams in [2, 1] {
                let conn = server.accept().await.unwrap().await.unwrap();
                for _ in 0..streams {
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    let mut prefix = [0u8; 2];
                    recv.read_exact(&mut prefix).await.unwrap();
                    let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                    recv.read_exact(&mut query).await.unwrap();
                    // RFC 9250 section 4.2.1: the DNS message ID on the wire is 0.
                    assert_eq!(&query[..2], &[0, 0]);
                    let req = Message::from_vec(&query).unwrap();
                    let reply = answer(&req, Ipv4Addr::new(192, 0, 2, 91));
                    let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    send.write_all(&framed).await.unwrap();
                    send.finish().unwrap();
                }
                let _ = conn.closed().await;
            }
            // The final connection presents the same certificate for the wrong name.
            if let Some(incoming) = server.accept().await {
                let _ = incoming.await;
            }
        });
        let connector = tls_connector_from_roots(chain.root_store()).unwrap();
        let ok = UpstreamEndpoint::parse(&format!("quic://{addr}#doq.internal.test"), &connector)
            .unwrap();
        assert_eq!(ok.socket_addr(), Some(addr));
        let ip = query_first_ip(
            &ok,
            "doq.example.org",
            RecordType::A,
            0x4321,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 91))));
        let clone = ok.clone();
        let second = query_first_ip(&clone, "second.example.org", RecordType::A, 2, Duration::from_secs(3)).await.unwrap();
        assert_eq!(second, ip);
        ok.network_changed();
        let fresh = query_first_ip(&clone, "fresh.example.org", RecordType::A, 3, Duration::from_secs(3)).await.unwrap();
        assert_eq!(fresh, ip);
        clone.network_changed();
        let bad =
            UpstreamEndpoint::parse(&format!("quic://{addr}#wrong.internal.test"), &connector)
                .unwrap();
        assert!(query_first_ip(
            &bad,
            "doq.example.org",
            RecordType::A,
            1,
            Duration::from_secs(3)
        )
        .await
        .is_err());
        serve.abort();
    }

    #[tokio::test]
    async fn doh3_upstream_posts_dns_message_over_http3() {
        let chain = issue_localhost_chain("doh3.internal.test", [81u8; 32], [82u8; 32]);
        let server = quic_server(&chain, b"h3");
        let addr = server.local_addr().unwrap();
        let serve = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut h3: h3::server::Connection<_, Bytes> = h3::server::builder()
                .build(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
            for _ in 0..2 {
                let resolver = h3.accept().await.unwrap().unwrap();
                let (request, mut stream) = resolver.resolve_request().await.unwrap();
                assert_eq!(request.method(), http::Method::POST);
                assert_eq!(request.uri().path(), "/dns-query");
                assert_eq!(request.uri().host(), Some("doh3.internal.test"));
                assert_eq!(
                    request.headers()[http::header::CONTENT_TYPE],
                    "application/dns-message"
                );
                let mut body = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let n = chunk.chunk().len();
                        body.extend_from_slice(chunk.chunk());
                        chunk.advance(n);
                    }
                }
                let req = Message::from_vec(&body).unwrap();
                let reply = answer(&req, Ipv4Addr::new(198, 51, 100, 93));
                stream
                    .send_response(
                        http::Response::builder()
                            .status(200)
                            .header(http::header::CONTENT_TYPE, "application/dns-message")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.send_data(Bytes::from(reply)).await.unwrap();
                stream.finish().await.unwrap();
            }
            while let Ok(Some(_)) = h3.accept().await {}
        });
        let connector = tls_connector_from_roots(chain.root_store()).unwrap();
        let ep = UpstreamEndpoint::parse(
            &format!("h3://{addr}/dns-query#doh3.internal.test"),
            &connector,
        )
        .unwrap();
        let ip = query_first_ip(
            &ep,
            "doh3.example.org",
            RecordType::A,
            0x2222,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 93))));
        let second = query_first_ip(&ep.clone(), "second.example.org", RecordType::A, 0x2223, Duration::from_secs(5)).await.unwrap();
        assert_eq!(second, ip);
        serve.abort();
    }

    #[tokio::test]
    async fn upstream_bootstrap_uses_aaaa_only_after_empty_a_when_enabled() {
        use hickory_proto::rr::{rdata::AAAA, Record};

        let server = socket().await;
        let mut config = cn_ir::model::DnsConfig {
            direct_nameservers: vec!["tls://resolver.test".into()],
            default_nameservers: vec![server.local_addr().unwrap().to_string()],
            ..Default::default()
        };
        let dns = crate::configured::SharedDns::from_config(&config).unwrap();
        let ip: Ipv6Addr = "2001:db8::53".parse().unwrap();
        for ipv6 in [true, false] {
            config.ipv6 = ipv6;
            dns.reload(&config).unwrap();
            let UpstreamEndpoint::Tls { addr, .. } = dns.direct_upstream() else {
                panic!("expected named TLS upstream");
            };
            let serve = async {
                let mut buf = [0; 512];
                for ty in [RecordType::A, RecordType::AAAA] {
                    let (n, peer) = server.recv_from(&mut buf).await.unwrap();
                    let mut msg = Message::from_vec(&buf[..n]).unwrap();
                    let question = msg.queries()[0].clone();
                    assert_eq!(question.name().to_ascii(), "resolver.test.");
                    assert_eq!(question.query_type(), ty);
                    msg.set_message_type(MessageType::Response);
                    if ty == RecordType::AAAA {
                        msg.add_answer(Record::from_rdata(
                            question.name().clone(), 60, RData::AAAA(AAAA(ip)),
                        ));
                    }
                    server.send_to(&msg.to_vec().unwrap(), peer).await.unwrap();
                    if !ipv6 {
                        break;
                    }
                }
            };
            let (result, ()) = timeout(Duration::from_secs(3), async {
                tokio::join!(addr.resolve(), serve)
            })
            .await
            .unwrap();
            if ipv6 {
                assert_eq!(result.unwrap(), SocketAddr::from((ip, 853)));
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
                assert!(server.try_recv_from(&mut [0; 512]).is_err());
            }
        }
    }

    #[tokio::test]
    async fn hostname_upstream_resolves_only_through_ip_bootstrap() {
        let chain = issue_localhost_chain("dns.internal.test", [91u8; 32], [92u8; 32]);
        let acceptor = TlsAcceptor::from(chain.server_config());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bootstrap = socket().await;
        let bootstrap_addr = bootstrap.local_addr().unwrap();
        let boot = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = bootstrap.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..n]).unwrap();
            assert_eq!(req.queries()[0].name().to_ascii(), "dns.internal.test.");
            bootstrap
                .send_to(&answer(&req, Ipv4Addr::LOCALHOST), peer)
                .await
                .unwrap();
        });
        let dot = tokio::spawn(async move {
            for _ in 0..2 {
                let (conn, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(conn).await.unwrap();
                let len = usize::from(tls.read_u16().await.unwrap());
                let mut q = vec![0u8; len];
                tls.read_exact(&mut q).await.unwrap();
                let reply = answer(
                    &Message::from_vec(&q).unwrap(),
                    Ipv4Addr::new(203, 0, 113, 7),
                );
                tls.write_u16(reply.len() as u16).await.unwrap();
                tls.write_all(&reply).await.unwrap();
                let _ = tls.shutdown().await;
            }
        });
        let connector = tls_connector_from_roots(chain.root_store()).unwrap();
        let raw = format!("tls://dns.internal.test:{port}");
        let err = UpstreamEndpoint::parse(&raw, &connector).err().unwrap();
        assert!(err.to_string().contains("default-nameserver"));
        assert!(parse_bootstrap_nameserver("https://1.1.1.1/dns-query").is_err());
        let ep =
            UpstreamEndpoint::parse_with_bootstrap(&raw, &connector, &[bootstrap_addr]).unwrap();
        assert_eq!(ep.socket_addr(), None);
        // The second query reuses the cached bootstrap answer.
        for id in [0x5001, 0x5002] {
            let ip = query_first_ip(
                &ep,
                "named.example.org",
                RecordType::A,
                id,
                Duration::from_secs(3),
            )
            .await
            .unwrap();
            assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
        }
        boot.await.unwrap();
        dot.await.unwrap();
        for raw in [
            "https://dns.internal.test/dns-query",
            "quic://dns.internal.test",
            "h3://dns.internal.test:8443/q",
        ] {
            assert!(
                UpstreamEndpoint::parse_with_bootstrap(raw, &connector, &[bootstrap_addr])
                    .is_ok_and(|ep| ep.socket_addr().is_none())
            );
        }
        for bad in [
            "tls://-bad-",
            "quic://dns..example",
            "udp://dns.example",
            "ftp://1.1.1.1",
        ] {
            assert!(
                UpstreamEndpoint::parse_with_bootstrap(bad, &connector, &[bootstrap_addr]).is_err()
            );
        }
    }
}
