use crate::{
    normalize_domain,
    resolver::{
        exchange_endpoint, parse_bootstrap_nameserver, query_first_ip, tls_connector_from_roots,
        webpki_root_store, UpstreamEndpoint,
    },
    wire::{self, Action},
    DnsClassifier, DnsRoute, FakeIpAllocator, InvalidDomain, IpFamily,
};
use cn_ir::model::DnsConfig;
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        rdata::{A, AAAA},
        DNSClass, RData, Record, RecordType,
    },
};
use parking_lot::{Mutex, RwLock};
use rustls::RootCertStore;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsConnector;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

/// Check an editor's host map even when DNS is off. Do not initialize upstreams.
pub fn validate_host_overrides(config: &DnsConfig) -> io::Result<()> {
    let mut entries = std::collections::BTreeMap::new();
    for (pattern, value) in &config.hosts {
        let name = normalize_domain(pattern.strip_prefix("*.").unwrap_or(pattern))
            .map_err(|_| invalid("invalid DNS host pattern"))?;
        let key = if pattern.starts_with("*.") { format!(".{name}") } else { name.into_owned() };
        let alias = if value.parse::<IpAddr>().is_ok() {
            None
        } else {
            if value.split('.').count() == 4 && value.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return Err(invalid("invalid DNS host address"));
            }
            Some(normalize_domain(value).map_err(|_| invalid("invalid DNS alias"))?)
        };
        if entries.insert(key, alias).is_some() { return Err(invalid("duplicate DNS host")); }
    }
    for pattern in config.nameserver_policy.keys() {
        let name = normalize_domain(pattern.strip_prefix("*.").unwrap_or(pattern))
            .map_err(|_| invalid("invalid DNS policy pattern"))?;
        let key = if pattern.starts_with("*.") { format!(".{name}") } else { name.into_owned() };
        if entries.insert(key, None).is_some() { return Err(invalid("conflicting DNS policy")); }
    }
    for alias in entries.values().flatten() {
        let mut target: &str = alias.as_ref();
        for depth in 1..=16 {
            if depth == 16 { return Err(invalid("cyclic or excessive DNS alias chain")); }
            let Some(Some(next)) = entries.get(target).or_else(|| target.match_indices('.')
                .find_map(|(i, _)| entries.get(&target[i..]))) else { break };
            target = next.as_ref();
        }
    }
    Ok(())
}

// The listener uses the primary server only, never falling back across routes.
fn primary(
    raw: &[String],
    tls: &TlsConnector,
    bootstrap: &[SocketAddr],
    tun: bool,
    ipv6: bool,
) -> io::Result<UpstreamEndpoint> {
    let Some(s) = raw.first() else {
        return Err(invalid("expected a DNS nameserver per route"));
    };
    // A mobile profile can pair a named encrypted primary with a numeric
    // secondary. Only bootstrap the primary's hostname on that same route;
    // never send client queries to the secondary, even after TLS failure.
    if tun && bootstrap.is_empty() && raw.len() > 1 {
        let local: Vec<_> = raw[1..]
            .iter()
            .filter_map(|entry| parse_bootstrap_nameserver(entry).ok())
            .collect();
        return UpstreamEndpoint::parse_with_bootstrap_policy(s, tls, &local, ipv6);
    }
    UpstreamEndpoint::parse_with_bootstrap_policy(s, tls, bootstrap, ipv6)
}

// A hostname upstream has no fixed address; it can only collide with the
// listener after bootstrap resolution, which never targets the listener itself.
fn targets(endpoints: &[Option<&UpstreamEndpoint>], addr: SocketAddr) -> bool {
    endpoints
        .iter()
        .flatten()
        .any(|e| e.socket_addr() == Some(addr))
}

struct Bypass {
    suffix: bool,
    labels: Vec<String>,
}

impl Bypass {
    fn parse(s: &str) -> io::Result<Self> {
        let (suffix, s) = s.strip_prefix("+.").map_or((false, s), |v| (true, v));
        let labels = s
            .trim_end_matches('.')
            .split('.')
            .map(|l| {
                if l == "*" {
                    Ok(l.to_owned())
                } else {
                    normalize_domain(l)
                        .map(|v| v.into_owned())
                        .map_err(|_| invalid("unsupported fake-ip-filter pattern"))
                }
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self { suffix, labels })
    }

    fn matches(&self, name: &str) -> bool {
        let mut actual = name.trim_end_matches('.').rsplit('.');
        for expected in self.labels.iter().rev() {
            match actual.next() {
                Some(l) if expected == "*" || l.eq_ignore_ascii_case(expected) => (),
                _ => return false,
            }
        }
        self.suffix || actual.next().is_none()
    }
}

pub struct ConfiguredDns {
    shared: SharedDns,
}

impl ConfiguredDns {
    pub fn from_config(c: &DnsConfig) -> io::Result<Self> {
        Self::from_config_with_roots(c, webpki_root_store())
    }

    pub fn from_config_with_roots(c: &DnsConfig, roots: RootCertStore) -> io::Result<Self> {
        Self::build(c, roots, false)
    }

    /// TUN intercepts packets in memory. Never expose a profile's LAN listener.
    pub fn for_tun(c: &DnsConfig) -> io::Result<SharedDns> {
        Ok(Self::build(c, webpki_root_store(), true)?.into_shared())
    }

    fn build(c: &DnsConfig, roots: RootCertStore, tun: bool) -> io::Result<Self> {
        let tls = tls_connector_from_roots(roots)?;
        let policy = Self::compile(c, &tls, tun)?;
        let pool = FakeIpAllocator::new(
            c.fake_ip_range_v4
                .parse()
                .map_err(|_| invalid("invalid IPv4 Fake-IP pool"))?,
            c.fake_ip_range_v6
                .parse()
                .map_err(|_| invalid("invalid IPv6 Fake-IP pool"))?,
            4096,
        )
        .map_err(|_| invalid("invalid Fake-IP capacity"))?;
        Ok(Self {
            shared: SharedDns(Arc::new(SharedDnsInner {
                policy: RwLock::new(Arc::new(policy)),
                tls,
                tun,
                bound: Mutex::new(None),
                pool: Mutex::new(pool),
                next_query_id: AtomicU16::new(1),
                magic_lookup: Mutex::new(None),
            })),
        })
    }

    fn compile(c: &DnsConfig, tls: &TlsConnector, tun: bool) -> io::Result<DnsPolicy> {
        if !c.enable {
            return Err(invalid("profile DNS is disabled"));
        }
        let mut hosts = std::collections::BTreeMap::new();
        let bootstrap = c
            .default_nameservers
            .iter()
            .map(|raw| parse_bootstrap_nameserver(raw))
            .collect::<io::Result<Vec<_>>>()?;
        let parse = |raw: &str| {
            UpstreamEndpoint::parse_with_bootstrap_policy(raw, tls, &bootstrap, c.ipv6)
        };
        for (pattern, value) in c.hosts.iter().chain(&c.nameserver_policy) {
            let name = normalize_domain(pattern.strip_prefix("*.").unwrap_or(pattern))
                .map_err(|_| invalid("invalid DNS host pattern"))?;
            let key = if pattern.starts_with("*.") {
                format!(".{name}")
            } else {
                name.into_owned()
            };
            let target = if c.nameserver_policy.contains_key(pattern) {
                Host::Server(Box::new(parse(value)?))
            } else {
                match value.parse::<IpAddr>() {
                    Ok(ip) => Host::Address(ip),
                    Err(_) => Host::Alias(
                        normalize_domain(value)
                            .map_err(|_| invalid("invalid DNS alias"))?
                            .into_owned(),
                    ),
                }
            };
            if hosts.insert(key, target).is_some() {
                return Err(invalid("duplicate DNS host"));
            }
        }
        let mut listen: SocketAddr = c
            .listen
            .parse()
            .map_err(|_| invalid("invalid DNS listen address"))?;
        if !listen.ip().is_loopback() {
            if !tun {
                return Err(invalid("DNS listener must be loopback"));
            }
            listen = SocketAddr::from(([127, 0, 0, 1], 0));
        }
        let upstream = primary(&c.proxy_nameservers, tls, &bootstrap, tun, c.ipv6)?;
        let domestic = primary(&c.direct_nameservers, tls, &bootstrap, tun, c.ipv6)?;
        let magic = c.magic_nameserver.as_deref().map(parse).transpose()?;
        let classifier = DnsClassifier::new(&c.tailscale_magic_domain, &c.domestic_suffixes)
            .map_err(|_| invalid("invalid DNS suffix"))?;
        let filters = c
            .fake_ip_filter
            .iter()
            .map(|p| Bypass::parse(p))
            .collect::<io::Result<_>>()?;
        let policy = DnsPolicy {
            config: c.clone(),
            hosts,
            listen,
            magic,
            domestic,
            upstream,
            classifier,
            filters,
            bootstrap,
        };
        policy.check_listener(listen)?;
        Ok(policy)
    }

    pub fn into_shared(self) -> SharedDns {
        self.shared
    }

    pub async fn resolve(&mut self, q: &[u8]) -> io::Result<Vec<u8>> {
        self.shared.resolve_packet(q, None).await
    }

    pub async fn bind(&self) -> io::Result<UdpSocket> {
        let policy = self.shared.policy();
        let socket = bind_checked(
            policy.listen,
            &policy.upstream,
            &policy.domestic,
            policy.magic.as_ref(),
        )
        .await?;
        self.shared.register_listener(socket.local_addr()?)?;
        Ok(socket)
    }

    pub async fn bind_pair(&self) -> io::Result<(UdpSocket, TcpListener)> {
        self.shared.bind_pair().await
    }

    pub async fn serve(self, udp: UdpSocket, tcp: TcpListener) -> io::Result<()> {
        self.into_shared().serve(udp, tcp).await
    }
}

/// Returns None outside the owned zone and an empty list for a missing or withdrawn name.
pub type MagicLookup = Arc<dyn Fn(&str) -> Option<Vec<IpAddr>> + Send + Sync>;

enum Host {
    Address(IpAddr),
    Alias(String),
    Server(Box<UpstreamEndpoint>),
}

struct SharedDnsInner {
    policy: RwLock<Arc<DnsPolicy>>,
    tls: TlsConnector,
    tun: bool,
    bound: Mutex<Option<SocketAddr>>,
    pool: Mutex<FakeIpAllocator>,
    next_query_id: AtomicU16,
    magic_lookup: Mutex<Option<MagicLookup>>,
}

struct DnsPolicy {
    config: DnsConfig,
    hosts: std::collections::BTreeMap<String, Host>,
    listen: SocketAddr,
    magic: Option<UpstreamEndpoint>,
    domestic: UpstreamEndpoint,
    upstream: UpstreamEndpoint,
    classifier: DnsClassifier,
    bootstrap: Vec<SocketAddr>,
    filters: Vec<Bypass>,
}

impl DnsPolicy {
    fn check_listener(&self, addr: SocketAddr) -> io::Result<()> {
        if listener_matches_upstream(addr, &self.upstream, &self.domestic, self.magic.as_ref())
            || self.bootstrap.contains(&addr)
            || self.hosts.values().any(|host| {
                matches!(host, Host::Server(endpoint) if endpoint.socket_addr() == Some(addr))
            })
        {
            return Err(invalid("DNS upstream points to listener"));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct SharedDns(Arc<SharedDnsInner>);

impl SharedDns {
    fn policy(&self) -> Arc<DnsPolicy> {
        self.0.policy.read().clone()
    }

    fn register_listener(&self, addr: SocketAddr) -> io::Result<()> {
        let policy = self.0.policy.read();
        policy.check_listener(addr)?;
        *self.0.bound.lock() = Some(addr);
        Ok(())
    }

    /// Publish a validated policy to all listeners and TUN clones. In-flight
    /// requests keep their own endpoints; no policy lock spans network I/O.
    pub fn reload(&self, config: &DnsConfig) -> io::Result<()> {
        let next = ConfiguredDns::compile(config, &self.0.tls, self.0.tun)?;
        let mut current = self.0.policy.write();
        if current.config.listen != config.listen {
            return Err(invalid("changing DNS listen address requires restart"));
        }
        if current.config.fake_ip_range_v4 != config.fake_ip_range_v4
            || current.config.fake_ip_range_v6 != config.fake_ip_range_v6
        {
            return Err(invalid("changing Fake-IP ranges requires restart"));
        }
        if let Some(bound) = *self.0.bound.lock() {
            next.check_listener(bound)?;
        }
        *current = Arc::new(next);
        Ok(())
    }

    /// Preserve the configured listener, including port 0, for formats without one.
    pub fn configured_listen(&self) -> String {
        self.policy().config.listen.clone()
    }

    pub fn direct_upstream(&self) -> UpstreamEndpoint {
        self.policy().domestic.clone()
    }

    /// Discard upstream sessions and bootstrap answers, retaining live Fake-IP mappings.
    pub fn network_changed(&self) {
        let policy = self.policy();
        policy.upstream.network_changed();
        policy.domestic.network_changed();
        if let Some(endpoint) = &policy.magic {
            endpoint.network_changed();
        }
        for host in policy.hosts.values() {
            if let Host::Server(endpoint) = host {
                endpoint.network_changed();
            }
        }
    }

    pub fn from_config(c: &DnsConfig) -> io::Result<Self> {
        Ok(ConfiguredDns::from_config(c)?.into_shared())
    }

    pub fn from_config_with_roots(c: &DnsConfig, roots: RootCertStore) -> io::Result<Self> {
        Ok(ConfiguredDns::from_config_with_roots(c, roots)?.into_shared())
    }

    /// Use live local records for an authenticated MagicDNS zone. Never forward a miss.
    pub fn set_magic_lookup(&self, lookup: MagicLookup) {
        *self.0.magic_lookup.lock() = Some(lookup);
    }

    fn magic_addresses(&self, policy: &DnsPolicy, name: &str) -> Option<Vec<IpAddr>> {
        let lookup = self.0.magic_lookup.lock().clone()?;
        lookup(name).or_else(|| {
            (policy.classifier.classify_suffix(name) == DnsRoute::MagicDns).then(Vec::new)
        })
    }

    /// Looks up the canonical hostname assigned to `ip` in the Fake-IP pool, if any.
    pub fn lookup_fake_ip_domain(&self, ip: IpAddr) -> Option<String> {
        self.0.pool.lock().lookup_domain(ip).map(str::to_owned)
    }

    /// Inspects the canonical hostname assigned to `ip` without mutating LRU recency.
    pub fn peek_fake_ip_domain(&self, ip: IpAddr) -> Option<String> {
        self.0.pool.lock().peek_domain(ip).map(str::to_owned)
    }

    /// Inspects any cached Fake-IP mapping for `domain` (preferring IPv4) without allocating.
    pub fn peek_domain_fake_ip(&self, domain: &str) -> Option<IpAddr> {
        let policy = self.policy();
        let pool = self.0.pool.lock();
        pool.peek_ip(domain, IpFamily::V4)
            .ok()
            .flatten()
            .or_else(|| {
                if policy.config.ipv6 {
                    pool.peek_ip(domain, IpFamily::V6).ok().flatten()
                } else {
                    None
                }
            })
    }

    /// Allocates or refreshes a Fake-IP mapping in the shared pool.
    pub fn allocate_fake_ip(
        &self,
        domain: &str,
        family: IpFamily,
    ) -> Result<IpAddr, InvalidDomain> {
        if family == IpFamily::V6 && !self.policy().config.ipv6 {
            return Err(InvalidDomain);
        }
        self.0.pool.lock().allocate(domain, family)
    }

    /// Returns the total number of active Fake-IPv4 and Fake-IPv6 mappings.
    pub fn fake_ip_count(&self) -> usize {
        let pool = self.0.pool.lock();
        pool.len(IpFamily::V4) + pool.len(IpFamily::V6)
    }

    /// Active mappings and capacity for IPv4 and IPv6, from one live pool snapshot.
    pub fn fake_pool_usage(&self) -> [usize; 4] {
        let pool = self.0.pool.lock();
        [
            pool.len(IpFamily::V4),
            pool.capacity(IpFamily::V4),
            pool.len(IpFamily::V6),
            pool.capacity(IpFamily::V6),
        ]
    }

    /// Releases Fake-IP heap allocations in response to an OS memory-pressure warning.
    pub fn on_memory_warning(&self) -> usize {
        self.0.pool.lock().shrink_on_memory_warning()
    }

    // Exact names take priority, then the longest wildcard suffix. Recheck
    // MagicDNS at each hop so aliases cannot leak an authenticated zone.
    fn lookup<'a>(&self, policy: &'a DnsPolicy, mut name: &'a str) -> io::Result<Lookup<'a>> {
        for _ in 0..16 {
            if let Some(ips) = self.magic_addresses(policy, name) {
                return Ok(Lookup::Local(ips));
            }
            let hosts = &policy.hosts;
            let target = hosts.get(name).or_else(|| {
                name.match_indices('.')
                    .find_map(|(i, _)| hosts.get(&name[i..]))
            });
            match target {
                Some(Host::Address(ip)) => return Ok(Lookup::Local(vec![*ip])),
                Some(Host::Alias(alias)) => name = alias,
                Some(Host::Server(endpoint)) => return Ok(Lookup::Policy(name, endpoint)),
                None => return Ok(Lookup::Remote(name)),
            }
        }
        Err(invalid("cyclic or excessive DNS alias chain"))
    }

    fn endpoint(policy: &DnsPolicy, route: DnsRoute) -> io::Result<&UpstreamEndpoint> {
        match route {
            DnsRoute::Upstream => Ok(&policy.upstream),
            DnsRoute::Domestic => Ok(&policy.domestic),
            DnsRoute::MagicDns => policy
                .magic
                .as_ref()
                .ok_or_else(|| invalid("no MagicDNS resolver configured")),
        }
    }

    /// Query real addresses without allocating Fake-IPs or touching mapping recency.
    pub async fn inspect_addresses(&self, domain: &str, ty: RecordType) -> io::Result<AddressReport> {
        let family = match ty {
            RecordType::A => IpFamily::V4,
            RecordType::AAAA => IpFamily::V6,
            _ => return Err(invalid("expected A or AAAA")),
        };
        let name = normalize_domain(domain).map_err(|_| invalid("invalid DNS hostname"))?;
        let policy = self.policy();
        let fake_ip = self.0.pool.lock().peek_ip(&name, family).map_err(|_| invalid("invalid DNS hostname"))?;
        if ty == RecordType::AAAA && !policy.config.ipv6 {
            return Ok(AddressReport { source: "aaaa_disabled", addresses: Vec::new(), ttl: None, fake_ip });
        }
        let (target, endpoint, source) = match self.lookup(&policy, &name)? {
            Lookup::Local(mut ips) => {
                ips.retain(|ip| ip.is_ipv4() == (ty == RecordType::A));
                return Ok(AddressReport { source: "local", addresses: ips, ttl: None, fake_ip });
            }
            Lookup::Policy(target, endpoint) => (target, endpoint, "nameserver_policy"),
            Lookup::Remote(target) => {
                let route = policy.classifier.classify_suffix(target);
                let source = match route {
                    DnsRoute::Upstream => "upstream",
                    DnsRoute::Domestic => "direct",
                    DnsRoute::MagicDns => "magic_dns",
                };
                (target, Self::endpoint(&policy, route)?, source)
            }
        };
        let id = self.0.next_query_id.fetch_add(1, Ordering::Relaxed);
        let (addresses, ttl) = crate::resolver::query_ips(endpoint, target, ty, id, Duration::from_secs(5)).await?;
        let ttl = (!addresses.is_empty()).then_some(ttl);
        Ok(AddressReport { source, addresses, ttl, fake_ip })
    }

    /// Resolves a hostname to a real IP address strictly through the route selected
    /// by [`DnsClassifier`], never falling back across domestic/upstream/MagicDNS routes.
    pub async fn resolve_ip_for_routing(&self, domain: &str) -> io::Result<Option<IpAddr>> {
        self.resolve_ip_observed(domain, |_, _| {}).await
    }

    /// Report the post-alias selection before network I/O, including on timeout.
    pub async fn resolve_ip_observed(
        &self,
        domain: &str,
        selected: impl FnOnce(&'static str, Option<&'static str>),
    ) -> io::Result<Option<IpAddr>> {
        let normalized = normalize_domain(domain).map_err(|_| invalid("invalid DNS hostname"))?;
        let policy = self.policy();
        let (normalized, endpoint, source) = match self.lookup(&policy, &normalized)? {
            Lookup::Local(ips) => {
                selected("local", None);
                return Ok(ips.into_iter().find(|ip| ip.is_ipv4() || policy.config.ipv6));
            }
            Lookup::Remote(name) => {
                let route = policy.classifier.classify_suffix(name);
                let label = match route {
                    DnsRoute::Domestic => "domestic",
                    DnsRoute::Upstream => "upstream",
                    DnsRoute::MagicDns => "magic",
                };
                (name, Self::endpoint(&policy, route)?, label)
            }
            Lookup::Policy(name, endpoint) => (name, endpoint, "nameserver_policy"),
        };
        selected(source, Some(match endpoint {
            UpstreamEndpoint::UdpTcp(_) => "udp_tcp",
            UpstreamEndpoint::Tls { .. } => "tls",
            UpstreamEndpoint::Https { .. } => "https",
            UpstreamEndpoint::Quic { .. } => "quic",
            UpstreamEndpoint::H3 { .. } => "h3",
        }));
        let qid_v4 = self.0.next_query_id.fetch_add(1, Ordering::Relaxed);
        if let Some(v4) = query_first_ip(
            endpoint,
            normalized,
            RecordType::A,
            qid_v4,
            Duration::from_secs(2),
        )
        .await?
        {
            return Ok(Some(v4));
        }
        if policy.config.ipv6 {
            let qid_v6 = self.0.next_query_id.fetch_add(1, Ordering::Relaxed);
            if let Some(v6) = query_first_ip(
                endpoint,
                normalized,
                RecordType::AAAA,
                qid_v6,
                Duration::from_secs(2),
            )
            .await?
            {
                return Ok(Some(v6));
            }
        }
        Ok(None)
    }

    pub async fn bind_pair(&self) -> io::Result<(UdpSocket, TcpListener)> {
        let policy = self.policy();
        let pair = bind_pair_checked(
            policy.listen,
            &policy.upstream,
            &policy.domestic,
            policy.magic.as_ref(),
        )
        .await?;
        self.register_listener(pair.0.local_addr()?)?;
        Ok(pair)
    }

    fn prepare(&self, q: &[u8]) -> io::Result<(Prepared, Message)> {
        let request = wire::parse_request(q).map_err(|_| invalid("invalid DNS request"))?;
        let question = &request.queries()[0];
        let policy = self.policy();
        let config = &policy.config;
        if !config.ipv6 && question.query_type() == RecordType::AAAA {
            let reply = local_answer(&request, Vec::new(), false, false)?;
            return Ok((Prepared::Reply(reply), request));
        }
        let name = question
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        match self.lookup(&policy, &name)? {
            Lookup::Policy(target, endpoint) => {
                let prepared = if target != name {
                    Prepared::Alias(endpoint.clone(), target.to_string(), config.ipv6)
                } else {
                    Prepared::Forward(endpoint.clone())
                };
                return Ok((prepared, request));
            }
            Lookup::Remote(target) if target != name => {
                let endpoint = Self::endpoint(&policy, policy.classifier.classify_suffix(target))?;
                return Ok((
                    Prepared::Alias(endpoint.clone(), target.to_string(), config.ipv6),
                    request,
                ));
            }
            Lookup::Remote(_) => (),
            Lookup::Local(ips) => {
                return Ok((
                    Prepared::Reply(local_answer(&request, ips, config.ipv6, true)?),
                    request,
                ))
            }
        }
        let action = {
            let mut pool = self.0.pool.lock();
            wire::handle_policy(
                q,
                &request,
                &policy.classifier,
                &mut pool,
                config.ipv6,
                |name| {
                    config.fake_ip_enabled
                        && !policy.filters.iter().any(|f| f.matches(name))
                        // Surge `exclude-simple-hostnames`: single-label names get real answers.
                        && !(config.exclude_simple_hostnames
                            && !name.trim_end_matches('.').contains('.'))
                },
            )
        }
        .map_err(|_| invalid("invalid DNS request"))?;
        match action {
            Action::Reply(r) => Ok((Prepared::Reply(r), request)),
            Action::Forward(route, _) => {
                Ok((Prepared::Forward(Self::endpoint(&policy, route)?.clone()), request))
            }
        }
    }

    /// Resolves a DNS message for an in-process transport such as TUN. A UDP
    /// caller supplies its packet payload limit so oversized answers get TC set.
    pub async fn resolve_packet(
        &self,
        query: &[u8],
        udp_limit: Option<usize>,
    ) -> io::Result<Vec<u8>> {
        let (prepared, request) = self.prepare(query)?;
        let reply = prepared.finish(query, &request).await?;
        match udp_limit {
            Some(limit) => udp_reply_with_limit(&request, reply, limit),
            None => Ok(reply),
        }
    }

    pub async fn serve(self, udp: UdpSocket, tcp: TcpListener) -> io::Result<()> {
        if !udp.local_addr()?.ip().is_loopback() || udp.local_addr()? != tcp.local_addr()? {
            return Err(invalid("expected matching loopback DNS listeners"));
        }
        self.register_listener(udp.local_addr()?)?;
        let udp = Arc::new(udp);
        let mut jobs = JoinSet::new();
        let mut buf = vec![0; 65535];
        loop {
            tokio::select! {
                Some(_) = jobs.join_next(), if !jobs.is_empty() => {},
                packet = udp.recv_from(&mut buf), if jobs.len() < 64 => {
                    let (n, client) = packet?;
                    if !client.ip().is_loopback() { continue; }
                    let query = &buf[..n];
                    let prep = self.prepare(query);
                    if let Ok((prep, request)) = prep {
                        let socket = udp.clone();
                        let query = query.to_vec();
                        jobs.spawn(async move {
                            let reply = prep.finish(&query, &request).await?;
                            socket.send_to(&udp_reply(&request, reply)?, client).await?;
                            Ok::<_, io::Error>(())
                        });
                    }
                },
                connection = tcp.accept(), if jobs.len() < 64 => {
                    let (mut stream, client) = connection?;
                    if !client.ip().is_loopback() { continue; }
                    let state = self.clone();
                    jobs.spawn(async move {
                        timeout(Duration::from_secs(5), async {
                            let n = stream.read_u16().await? as usize;
                            if !(12..=65507).contains(&n) {
                                return Err(invalid("invalid DNS frame length"));
                            }
                            let mut query = vec![0; n];
                            stream.read_exact(&mut query).await?;
                            let (prep, request) = state.prepare(&query)?;
                            let reply = prep.finish(&query, &request).await?;
                            write_frame(&mut stream, &reply).await
                        }).await.map_err(|_| io::ErrorKind::TimedOut)?
                    });
                },
            }
        }
    }
}

async fn bind_checked(
    listen: SocketAddr,
    upstream: &UpstreamEndpoint,
    domestic: &UpstreamEndpoint,
    magic: Option<&UpstreamEndpoint>,
) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind(listen).await?;
    let actual = s.local_addr()?;
    if listener_matches_upstream(actual, upstream, domestic, magic) {
        return Err(invalid("DNS upstream points to listener"));
    }
    Ok(s)
}

fn listener_matches_upstream(
    addr: SocketAddr,
    upstream: &UpstreamEndpoint,
    domestic: &UpstreamEndpoint,
    magic: Option<&UpstreamEndpoint>,
) -> bool {
    targets(&[Some(upstream), Some(domestic), magic], addr)
}

async fn bind_pair_checked(
    listen: SocketAddr,
    upstream: &UpstreamEndpoint,
    domestic: &UpstreamEndpoint,
    magic: Option<&UpstreamEndpoint>,
) -> io::Result<(UdpSocket, TcpListener)> {
    const WSAEACCES: i32 = 10013;
    if listen.port() != 0 {
        let udp = bind_checked(listen, upstream, domestic, magic).await?;
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        return Ok((udp, tcp));
    }

    // Windows can exclude a contiguous range for one transport but not the other.
    // Alternate allocators on conflicts while keeping the first socket reserved.
    let mut retries = 7;
    loop {
        if cfg!(windows) && retries % 2 == 0 {
            let udp = UdpSocket::bind(listen).await?;
            let addr = udp.local_addr()?;
            let overlap = listener_matches_upstream(addr, upstream, domestic, magic);
            if !overlap {
                match TcpListener::bind(addr).await {
                    Ok(tcp) => return Ok((udp, tcp)),
                    Err(e) if retries > 0 && (e.kind() == io::ErrorKind::AddrInUse
                        || e.raw_os_error() == Some(WSAEACCES)) => (),
                    Err(e) => return Err(e),
                }
            } else if retries == 0 {
                return Err(invalid("DNS upstream points to listener"));
            }
            retries -= 1;
            continue;
        }
        let tcp = TcpListener::bind(listen).await?;
        let addr = tcp.local_addr()?;
        let overlaps_upstream = listener_matches_upstream(addr, upstream, domestic, magic);
        let udp = if overlaps_upstream {
            Err(invalid("DNS upstream points to listener"))
        } else {
            UdpSocket::bind(addr).await
        };
        match udp {
            Ok(udp) => return Ok((udp, tcp)),
            Err(err)
                if retries > 0
                    && (overlaps_upstream
                        || err.kind() == io::ErrorKind::AddrInUse
                        || (cfg!(windows) && err.raw_os_error() == Some(WSAEACCES))) =>
            {
                retries -= 1;
            }
            Err(err) => return Err(err),
        }
    }
}

pub struct AddressReport {
    pub source: &'static str,
    pub addresses: Vec<IpAddr>,
    pub ttl: Option<u32>,
    pub fake_ip: Option<IpAddr>,
}

enum Lookup<'a> {
    Local(Vec<IpAddr>),
    Remote(&'a str),
    Policy(&'a str, &'a UpstreamEndpoint),
}

fn local_answer(
    request: &Message,
    ips: Vec<IpAddr>,
    ipv6: bool,
    authoritative: bool,
) -> io::Result<Vec<u8>> {
    let question = &request.queries()[0];
    let mut reply = Message::new();
    reply
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true)
        .add_query(question.clone());
    if ips.is_empty() && authoritative {
        reply.set_response_code(ResponseCode::NXDomain);
    }
    for ip in ips {
        let data = match (question.query_class(), question.query_type(), ip) {
            (DNSClass::IN, RecordType::A, IpAddr::V4(v)) => RData::A(A(v)),
            (DNSClass::IN, RecordType::AAAA, IpAddr::V6(v)) if ipv6 => RData::AAAA(AAAA(v)),
            _ => continue,
        };
        reply.add_answer(Record::from_rdata(question.name().clone(), 0, data));
    }
    reply
        .to_vec()
        .map_err(|_| invalid("cannot encode DNS response"))
}

enum Prepared {
    Alias(UpstreamEndpoint, String, bool),
    Reply(Vec<u8>),
    Forward(UpstreamEndpoint),
}

impl Prepared {
    async fn finish(self, query: &[u8], request: &Message) -> io::Result<Vec<u8>> {
        match self {
            Self::Reply(r) => Ok(r),
            Self::Alias(endpoint, target, ipv6) => {
                let question = &request.queries()[0];
                let ty = question.query_type();
                let ips = if question.query_class() == DNSClass::IN
                    && (ty == RecordType::A || (ipv6 && ty == RecordType::AAAA))
                {
                    crate::resolver::query_ips(
                        &endpoint,
                        &target,
                        ty,
                        request.id(),
                        Duration::from_secs(2),
                    )
                    .await?
                    .0
                } else {
                    Vec::new()
                };
                local_answer(request, ips, ipv6, false)
            }
            Self::Forward(endpoint) => timeout(
                Duration::from_secs(2),
                exchange_endpoint(&endpoint, query, request),
            )
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?,
        }
    }
}

async fn write_frame(stream: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    stream
        .write_u16(u16::try_from(bytes.len()).map_err(|_| invalid("oversized DNS response"))?)
        .await?;
    stream.write_all(bytes).await
}

fn udp_reply(request: &Message, reply: Vec<u8>) -> io::Result<Vec<u8>> {
    udp_reply_with_limit(request, reply, 65507)
}

fn udp_reply_with_limit(
    request: &Message,
    reply: Vec<u8>,
    transport_limit: usize,
) -> io::Result<Vec<u8>> {
    let limit = request
        .extensions()
        .as_ref()
        .map_or(512, |e| usize::from(e.max_payload()).clamp(512, 65507))
        .min(transport_limit);
    if reply.len() <= limit {
        return Ok(reply);
    }
    let mut tc = Message::new();
    tc.set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_truncated(true)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true)
        .add_query(request.queries()[0].clone());
    let truncated = tc
        .to_vec()
        .map_err(|_| invalid("cannot encode truncated answer"))?;
    if truncated.len() > limit {
        return Err(invalid("truncated answer exceeds transport limit"));
    }
    Ok(truncated)
}

#[cfg(test)]
mod hosts_tests {
    use super::*;
    use hickory_proto::{op::Query, rr::Name};

    fn query(name: &str, ty: RecordType) -> Vec<u8> {
        Message::new()
            .set_id(34)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), ty))
            .to_vec()
            .unwrap()
    }

    #[tokio::test]
    async fn running_listener_observes_aaaa_toggle_without_replacing_fake_pool() {
        let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = trap.local_addr().unwrap().to_string();
        let mut config = DnsConfig {
            listen: "127.0.0.1:0".into(),
            proxy_nameservers: vec![upstream.clone()],
            direct_nameservers: vec![upstream.clone()],
            nameserver_policy: [("policy.test".into(), upstream)].into(),
            hosts: [
                ("host.test".into(), "2001:db8::1".into()),
                ("alias.test".into(), "policy.test".into()),
                ("missing.test".into(), "missing.ts.net".into()),
            ]
            .into(),
            ..Default::default()
        };
        let dns = SharedDns::from_config(&config).unwrap();
        let (udp, tcp) = dns.bind_pair().await.unwrap();
        let bound = udp.local_addr().unwrap();
        let task = tokio::spawn(dns.clone().serve(udp, tcp));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(bound).await.unwrap();
        let client = &client;
        let ask = |name: &'static str| async move {
            client.send(&query(name, RecordType::AAAA)).await.unwrap();
            let mut buf = [0; 512];
            let n = timeout(Duration::from_secs(2), client.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            Message::from_vec(&buf[..n]).unwrap()
        };
        let first = ask("fake.test").await;
        let fake = dns.peek_domain_fake_ip("fake.test").unwrap();
        assert!(fake.is_ipv6());
        config.ipv6 = false;
        dns.reload(&config).unwrap();
        for name in [
            "fake.test",
            "real.lan",
            "host.test",
            "policy.test",
            "alias.test",
            "missing.test",
        ] {
            let reply = ask(name).await;
            assert_eq!(reply.response_code(), ResponseCode::NoError);
            assert!(reply.answers().is_empty());
        }
        assert!(trap.try_recv_from(&mut [0; 512]).is_err());
        assert!(dns.allocate_fake_ip("new.test", IpFamily::V6).is_err());
        assert_eq!(dns.fake_ip_count(), 1);
        assert_eq!(dns.peek_domain_fake_ip("fake.test"), None);
        assert_eq!(dns.lookup_fake_ip_domain(fake).as_deref(), Some("fake.test"));
        config.ipv6 = true;
        config.default_nameservers.push(bound.to_string());
        assert!(dns.reload(&config).is_err());
        assert!(ask("host.test").await.answers().is_empty());
        config.default_nameservers.clear();
        dns.reload(&config).unwrap();
        assert_eq!(ask("fake.test").await.answers(), first.answers());
        task.abort();
    }

    #[tokio::test]
    async fn diagnostics_obey_aaaa_and_never_allocate_a_mapping() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = DnsConfig {
            ipv6: false,
            fake_ip_enabled: true,
            nameserver_policy: [("v6.test".into(), socket.local_addr().unwrap().to_string())].into(),
            ..Default::default()
        };
        let dns = SharedDns::from_config(&config).unwrap();
        let report = dns.inspect_addresses("v6.test", RecordType::AAAA).await.unwrap();
        assert_eq!(report.source, "aaaa_disabled");
        assert_eq!(report.ttl, None);
        assert!(report.addresses.is_empty());
        assert_eq!(dns.fake_ip_count(), 0);
        assert_eq!(socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn routing_alias_uses_same_policy_for_a_then_optional_aaaa() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = DnsConfig {
            hosts: [("alias.test".into(), "v6.test".into())].into(),
            nameserver_policy: [("v6.test".into(), socket.local_addr().unwrap().to_string())]
                .into(),
            ..Default::default()
        };
        let dns = SharedDns::from_config(&config).unwrap();
        let ip: IpAddr = "2001:db8::42".parse().unwrap();
        for ipv6 in [false, true] {
            config.ipv6 = ipv6;
            dns.reload(&config).unwrap();
            let serve = async {
                let mut buf = [0; 512];
                for ty in [RecordType::A, RecordType::AAAA] {
                    let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                    let msg = Message::from_vec(&buf[..n]).unwrap();
                    assert_eq!(msg.queries()[0].name().to_ascii(), "v6.test.");
                    assert_eq!(msg.queries()[0].query_type(), ty);
                    let reply = local_answer(&msg, vec![ip], true, false).unwrap();
                    socket.send_to(&reply, peer).await.unwrap();
                    if !ipv6 {
                        break;
                    }
                }
            };
            let (result, ()) = timeout(Duration::from_secs(3), async {
                tokio::join!(dns.resolve_ip_for_routing("alias.test"), serve)
            })
            .await
            .unwrap();
            assert_eq!(result.unwrap(), ipv6.then_some(ip));
        }
    }

    #[tokio::test]
    async fn tun_numeric_secondary_only_sees_the_encrypted_resolver_hostname() {
        let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c = DnsConfig {
            listen: "0.0.0.0:1053".into(),
            fake_ip_enabled: false,
            proxy_nameservers: vec![
                "https://resolver.example/dns-query".into(),
                trap.local_addr().unwrap().to_string(),
            ],
            hosts: [("local.example".into(), "192.0.2.9".into())].into(),
            ..DnsConfig::default()
        };
        assert!(ConfiguredDns::from_config(&c).is_err());
        let dns = ConfiguredDns::for_tun(&c).unwrap();
        assert!(matches!(&dns.policy().upstream, UpstreamEndpoint::Https { .. }));
        assert_eq!(
            dns.resolve_ip_for_routing("local.example").await.unwrap(),
            Some("192.0.2.9".parse().unwrap())
        );
        let request = query("private.example", RecordType::A);
        let mut buf = [0; 512];
        tokio::select! {
            _ = dns.resolve_packet(&request, None) => panic!("unexpected DNS completion"),
            result = timeout(Duration::from_secs(1), trap.recv_from(&mut buf)) => {
                let (size, _) = result.unwrap().unwrap();
                let msg = Message::from_vec(&buf[..size]).unwrap();
                assert_eq!(msg.queries()[0].name().to_ascii(), "resolver.example.");
            }
        }
    }

    #[tokio::test]
    async fn exact_wildcard_alias_and_family_filtering() {
        let mut c = DnsConfig::default();
        c.hosts.insert("*.example".into(), "192.0.2.1".into());
        c.hosts.insert("*.sub.example".into(), "192.0.2.2".into());
        c.hosts
            .insert("V6.sub.example.".into(), "2001:db8::1".into());
        c.hosts
            .insert("alias.example".into(), "v6.sub.example".into());
        c.hosts.insert("loop.example".into(), "loop.example".into());
        let mut dns = ConfiguredDns::from_config(&c).unwrap();
        for (name, ty, expected) in [
            ("nested.a.sub.example", RecordType::A, "192.0.2.2"),
            ("sub.example", RecordType::A, "192.0.2.1"),
            ("ALIAS.example", RecordType::AAAA, "2001:db8::1"),
        ] {
            let answer = Message::from_vec(&dns.resolve(&query(name, ty)).await.unwrap()).unwrap();
            assert_eq!(answer.answers()[0].data().unwrap().to_string(), expected);
        }
        let shared = dns.into_shared();
        assert_eq!(shared.fake_ip_count(), 0);
        assert!(shared.resolve_ip_for_routing("loop.example").await.is_err());
        assert_eq!(
            shared
                .resolve_ip_for_routing("alias.example")
                .await
                .unwrap(),
            Some("2001:db8::1".parse().unwrap())
        );
        c.ipv6 = false;
        let shared = SharedDns::from_config(&c).unwrap();
        for ty in [RecordType::A, RecordType::AAAA] {
            let reply = shared
                .resolve_packet(&query("alias.example", ty), None)
                .await
                .unwrap();
            assert!(Message::from_vec(&reply).unwrap().answers().is_empty());
        }
    }

    #[tokio::test]
    async fn domain_policy_precedes_wildcard_and_fake_ip() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = DnsConfig {
            ipv6: false,
            ..Default::default()
        };
        c.hosts.insert("*.example".into(), "192.0.2.1".into());
        c.nameserver_policy.insert(
            "policy.example".into(),
            socket.local_addr().unwrap().to_string(),
        );
        let shared = SharedDns::from_config(&c).unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0; 512];
            for _ in 0..2 {
                let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                let request = Message::from_vec(&buf[..n]).unwrap();
                let response =
                    local_answer(&request, vec!["192.0.2.99".parse().unwrap()], true, true)
                        .unwrap();
                socket.send_to(&response, src).await.unwrap();
            }
        });
        let reply = shared
            .resolve_packet(&query("policy.example", RecordType::A), None)
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&reply).unwrap().answers()[0]
                .data()
                .unwrap()
                .to_string(),
            "192.0.2.99"
        );
        assert_eq!(
            shared
                .resolve_ip_for_routing("policy.example")
                .await
                .unwrap(),
            Some("192.0.2.99".parse().unwrap())
        );
        task.await.unwrap();
        let reply = shared
            .resolve_packet(&query("policy.example", RecordType::AAAA), None)
            .await
            .unwrap();
        assert!(Message::from_vec(&reply).unwrap().answers().is_empty());
        c.nameserver_policy
            .insert("policy.example".into(), c.listen.clone());
        assert!(SharedDns::from_config(&c).is_err());
    }

    #[tokio::test]
    async fn exclude_simple_hostnames_skips_fake_ip_and_hostname_upstreams_need_bootstrap() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = DnsConfig {
            ipv6: false,
            exclude_simple_hostnames: true,
            direct_nameservers: vec!["127.0.0.1:5353".into()],
            proxy_nameservers: vec![socket.local_addr().unwrap().to_string()],
            fake_ip_filter: Vec::new(),
            ..Default::default()
        };
        let shared = SharedDns::from_config(&c).unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, src) = socket.recv_from(&mut buf).await.unwrap();
            let request = Message::from_vec(&buf[..n]).unwrap();
            assert_eq!(request.queries()[0].name().to_ascii(), "printer.");
            let response =
                local_answer(&request, vec!["192.168.1.9".parse().unwrap()], true, true).unwrap();
            socket.send_to(&response, src).await.unwrap();
        });
        let reply = shared
            .resolve_packet(&query("printer", RecordType::A), None)
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&reply).unwrap().answers()[0]
                .data()
                .unwrap()
                .to_string(),
            "192.168.1.9"
        );
        task.await.unwrap();
        assert_eq!(shared.fake_ip_count(), 0);
        // Dotted names still receive Fake-IPs.
        shared
            .resolve_packet(&query("www.example.com", RecordType::A), None)
            .await
            .unwrap();
        assert_eq!(shared.fake_ip_count(), 1);

        c.proxy_nameservers = vec!["https://dns.example/dns-query".into()];
        let err = SharedDns::from_config(&c).err().unwrap();
        assert!(err.to_string().contains("default-nameserver"));
        c.default_nameservers = vec!["127.0.0.1:5354".into()];
        assert!(SharedDns::from_config(&c).is_ok());
        c.nameserver_policy
            .insert("corp.example".into(), "quic://dns.corp.example".into());
        assert!(SharedDns::from_config(&c).is_ok());
        c.default_nameservers = vec!["tls://1.1.1.1".into()];
        assert!(SharedDns::from_config(&c).is_err());
    }

    #[tokio::test]
    async fn alias_queries_target_and_preserves_original_name() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = DnsConfig {
            direct_nameservers: vec!["127.0.0.1:5353".into()],
            proxy_nameservers: vec![socket.local_addr().unwrap().to_string()],
            ..Default::default()
        };
        c.hosts
            .insert("alias.example".into(), "target.example".into());
        let shared = SharedDns::from_config(&c).unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, src) = socket.recv_from(&mut buf).await.unwrap();
            let request = Message::from_vec(&buf[..n]).unwrap();
            assert_eq!(request.queries()[0].name().to_ascii(), "target.example.");
            let response =
                local_answer(&request, vec!["192.0.2.42".parse().unwrap()], true, true).unwrap();
            socket.send_to(&response, src).await.unwrap();
        });
        let reply = shared
            .resolve_packet(&query("alias.example", RecordType::A), None)
            .await
            .unwrap();
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.answers()[0].name().to_ascii(), "alias.example.");
        assert_eq!(reply.answers()[0].data().unwrap().to_string(), "192.0.2.42");
        task.await.unwrap();
    }
}
