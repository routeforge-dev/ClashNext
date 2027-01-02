//! Opt-in TLS MITM CA lifecycle, bounded per-host leaf certificate cache, and
//! strict-verification HTTPS tunnel interception (4.4 / F3).
//!
//! Security invariants:
//! - Default OFF: requires an explicit CA directory and an explicit non-empty
//!   per-host allowlist (exact hostname or `*.suffix`, never bare `*`).
//! - Private key uses `0o600` (Unix) or a protected user-only DACL (Windows), never logged or returned over APIs,
//!   and zeroized on drop or revocation.
//! - Upstream TLS is ALWAYS verified against the runtime's `RootCertStore`;
//!   untrusted upstream certificates fail closed and never fall back to cleartext.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use lru::LruCache;
use parking_lot::Mutex;
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    ClientConfig, RootCertStore, ServerConfig,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Read, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

const CA_DER_FILE: &str = "ca.der";
const CA_PEM_FILE: &str = "ca.pem";
const CA_KEY_FILE: &str = "ca.key.der";
const REVOKED_FILE: &str = "revoked.json";
const LEAF_CACHE_CAPACITY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitmCaInfo {
    pub fingerprint_sha256: String,
    pub cert_der_path: PathBuf,
    pub cert_pem_path: PathBuf,
    pub key_protected: bool,
}

mod management;
pub use management::{manage_ca, REQUEST_LIMIT as CA_REQUEST_LIMIT};

#[cfg(windows)]
mod windows_key;

fn safe_key(file: &fs::File) -> io::Result<bool> {
    let meta = file.metadata()?;
    if !meta.is_file() { return Ok(false); }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(meta.nlink() == 1 && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0)
    }
    #[cfg(windows)]
    { windows_key::safe(file) }
    #[cfg(not(any(unix, windows)))]
    { Ok(false) }
}

fn unsafe_key() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "MITM CA private key requires exclusive owner access")
}

fn write_private_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?
    };
    #[cfg(windows)]
    let mut file = windows_key::create(path)?;
    #[cfg(not(any(unix, windows)))]
    return Err(unsafe_key());
    #[cfg(any(unix, windows))]
    {
        let result = (|| -> io::Result<()> {
            if !safe_key(&file)? { return Err(unsafe_key()); }
            file.write_all(contents)?;
            file.sync_all()
        })();
        if result.is_err() {
            drop(file);
            let _ = fs::remove_file(path);
        }
        result
    }
}

// Use the checked handle for I/O; never reopen a path after inspecting its permissions.
fn open_key(path: &Path, write: bool) -> io::Result<Option<fs::File>> {
    if !fs::symlink_metadata(path)?.is_file() { return Ok(None); }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE);
    }
    let file = opts.open(path)?;
    Ok(safe_key(&file)?.then_some(file))
}

fn der_to_pem(der: &[u8]) -> String {
    let encoded = BASE64.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

/// Validate a MITM host pattern: exact lowercase hostname (`api.example`) or
/// single-level/suffix wildcard (`*.example.com`). Bare `*` and IP literals are rejected.
pub fn normalize_mitm_pattern(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("invalid MITM hostname pattern");
    }
    if trimmed == "*" || trimmed == "*.*" {
        return Err("bare wildcard MITM pattern is forbidden");
    }
    let body = if let Some(suffix) = trimmed.strip_prefix("*.") {
        if !suffix.contains('.') {
            return Err("wildcard MITM pattern requires at least two labels");
        }
        suffix
    } else {
        trimmed.as_str()
    };
    if body.contains('*') || body.parse::<std::net::IpAddr>().is_ok() {
        return Err("invalid MITM hostname pattern");
    }
    for label in body.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid MITM hostname label");
        }
    }
    Ok(trimmed)
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.ends_with(suffix)
            && host.len() > suffix.len()
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        host == pattern
    }
}

/// Generate a fresh local Ed25519 root without replacing an existing CA.
pub fn init_ca(state_dir: &Path) -> io::Result<MitmCaInfo> {
    let _lock = management::lock(state_dir)?;
    init_locked(state_dir)
}

fn init_locked(state_dir: &Path) -> io::Result<MitmCaInfo> {
    let revoked_path = state_dir.join(REVOKED_FILE);
    let key_path = state_dir.join(CA_KEY_FILE);
    let der_path = state_dir.join(CA_DER_FILE);
    let pem_path = state_dir.join(CA_PEM_FILE);
    if management::exists(&key_path)? || management::exists(&der_path)? || management::exists(&pem_path)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "MITM CA already exists; revoke it before generating a new CA",
        ));
    }
    let replacing = management::exists(&revoked_path)?;

    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| io::Error::other("Ed25519 CA keygen failed"))?;
    let ca_key = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref())
        .map_err(|_| io::Error::other("invalid generated CA key"))?;
    let mut serial = [0u8; 8];
    rng.fill(&mut serial)
        .map_err(|_| io::Error::other("CSPRNG failed"))?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;

    let ca_der = build_ca_cert(&ca_key, &serial);
    let ca_pem = der_to_pem(&ca_der);
    let fingerprint = sha256_hex(&ca_der);

    // Publish the private key last. Keep the old veto until the entire new pair is durable.
    let mut der = fs::File::create_new(&der_path)?;
    let mut pem_created = false;
    let mut key_created = false;
    let publish = (|| -> io::Result<()> {
        der.write_all(&ca_der)?;
        der.sync_all()?;
        let mut pem = fs::File::create_new(&pem_path)?;
        pem_created = true;
        pem.write_all(ca_pem.as_bytes())?;
        pem.sync_all()?;
        write_private_new(&key_path, ca_pkcs8.as_ref())?;
        key_created = true;
        if replacing { fs::remove_file(&revoked_path)?; }
        Ok(())
    })();
    drop(der);
    if let Err(err) = publish {
        if key_created { let _ = fs::remove_file(&key_path); }
        if pem_created { let _ = fs::remove_file(&pem_path); }
        let _ = fs::remove_file(&der_path);
        return Err(err);
    }

    Ok(MitmCaInfo {
        fingerprint_sha256: fingerprint,
        cert_der_path: der_path,
        cert_pem_path: pem_path,
        key_protected: open_key(&key_path, false)?.is_some(),
    })
}

/// Inspect MITM CA state without exposing private key material.
pub fn ca_status(state_dir: &Path) -> io::Result<Value> {
    let mut doc = management::inspect(state_dir)?;
    if doc["status"] == "ready" {
        doc["cert_der_path"] = json!(state_dir.join(CA_DER_FILE).display().to_string());
        doc["cert_pem_path"] = json!(state_dir.join(CA_PEM_FILE).display().to_string());
    }
    Ok(doc)
}

/// Revoke only the reviewed public fingerprint, under the same writer lock as creation.
pub fn revoke_ca(state_dir: &Path, expected: &str) -> io::Result<Value> {
    management::revoke(state_dir, expected)
}

struct Grant {
    key: Option<Zeroizing<Vec<u8>>>,
    enabled: bool,
    hosts: Vec<String>,
    excluded: std::collections::HashSet<String>,
    review: Option<(String, uuid::Uuid, std::time::Instant)>,
    cache: LruCache<String, Arc<ServerConfig>>,
}

pub struct MitmAuthority {
    directory: PathBuf,
    validity: management::ValidityWindow,
    ca_der: Vec<u8>,
    ca_pem: String,
    fingerprint_sha256: String,
    authorized: Vec<String>,
    grant: Mutex<Grant>,
    changed: tokio::sync::watch::Sender<()>,
}

impl std::fmt::Debug for MitmAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmAuthority")
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("enabled", &self.is_enabled())
            .finish()
    }
}

impl MitmAuthority {
    /// Load a previously initialized, non-revoked MITM CA with safe key permissions.
    pub fn load(state_dir: &Path, raw_hosts: &[String]) -> io::Result<Arc<Self>> {
        let (key, ca_der, ca_pem) = management::load_pair(state_dir)?;
        let mut hosts = Vec::with_capacity(raw_hosts.len());
        for raw in raw_hosts {
            let norm = normalize_mitm_pattern(raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if !hosts.contains(&norm) {
                hosts.push(norm);
            }
        }
        if hosts.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MITM requires at least one explicit --mitm-host pattern",
            ));
        }
        let fingerprint = sha256_hex(&ca_der);
        Ok(Arc::new(Self {
            directory: state_dir.canonicalize()?,
            validity: key.validity,
            ca_der,
            ca_pem,
            fingerprint_sha256: fingerprint,
            authorized: hosts.clone(),
            grant: Mutex::new(Grant {
                key: Some(key.bytes), enabled: true, hosts,
                excluded: Default::default(), review: None,
                cache: LruCache::new(NonZeroUsize::new(LEAF_CACHE_CAPACITY).unwrap()),
            }),
            changed: tokio::sync::watch::channel(()).0,
        }))
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint_sha256
    }

    pub fn is_enabled(&self) -> bool {
        let grant = self.grant.lock();
        grant.enabled && !grant.hosts.is_empty() && self.validity.current()
    }

    pub(crate) fn status(&self) -> Value {
        let grant = self.grant.lock();
        json!({"configured":true, "enabled":grant.enabled && !grant.hosts.is_empty() && self.validity.current(),
            "revoked":grant.key.is_none(), "hosts":grant.hosts, "fingerprint_sha256":self.fingerprint()})
    }

    // Exact exclusions are monotonic until this authority is dropped. A
    // wildcard or a later selection change must not silently restore access.
    pub(crate) fn exclude(&self, host: &str, expected: Option<&str>) -> Option<Value> {
        let name = normalize_mitm_pattern(host).ok()?;
        if name.contains('*') || !self.authorized.iter().any(|p| host_matches_pattern(&name, p)) { return None; }
        let mut grant = self.grant.lock();
        if grant.key.is_none() || grant.excluded.contains(&name) || grant.excluded.len() >= 1024 { return None; }
        let Some(expected) = expected else {
            let ticket = uuid::Uuid::new_v4();
            grant.review = Some((name, ticket, std::time::Instant::now()));
            return Some(json!({"status":"preview", "revision":ticket.to_string(), "lifetime_seconds":60}));
        };
        let (reviewed, ticket, started) = grant.review.as_ref()?;
        if reviewed != &name || ticket.to_string() != expected || started.elapsed().as_secs() >= 60 { return None; }
        grant.review = None;
        grant.hosts.retain(|p| p != &name);
        grant.excluded.insert(name);
        grant.cache.clear();
        self.changed.send_replace(());
        Some(json!({"status":"excluded", "excluded_count":grant.excluded.len()}))
    }

    // A controller may suspend or restore original grants, never add another grant.
    pub(crate) fn update(&self, enabled: Option<bool>, hosts: Option<Vec<String>>) -> Result<(), &'static str> {
        let hosts = hosts.map(|raw| {
            let mut next = Vec::new();
            for pattern in raw {
                let name = normalize_mitm_pattern(&pattern)?;
                if !self.authorized.contains(&name) { return Err("host not authorized at startup"); }
                if !next.contains(&name) { next.push(name); }
            }
            Ok(next)
        }).transpose()?;
        let mut grant = self.grant.lock();
        if grant.key.is_none() { return Err("CA revoked"); }
        if !self.validity.current() { return Err("CA outside validity period"); }
        if hosts.as_ref().is_some_and(|v| v.iter().any(|h| grant.excluded.contains(h))) { return Err("host retired"); }
        let enabled = enabled.unwrap_or(grant.enabled);
        if enabled != grant.enabled || hosts.as_ref().is_some_and(|v| v != &grant.hosts) {
            grant.review = None;
            grant.enabled = enabled;
            if let Some(hosts) = hosts { grant.hosts = hosts; }
            grant.cache.clear();
            self.changed.send_replace(());
        }
        Ok(())
    }

    // This is called on a blocking worker, never from the packet path. A new
    // CA in the same directory does not inherit the old session's authorization.
    fn still_current(&self) -> io::Result<bool> {
        if !self.validity.current() || management::exists(&self.directory.join(REVOKED_FILE))? { return Ok(false); }
        let key = open_key(&self.directory.join(CA_KEY_FILE), false)?.ok_or_else(unsafe_key)?;
        let mut bytes = Zeroizing::new([0u8; 16 * 1024]);
        let size = usize::try_from(key.metadata()?.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        if size > bytes.len() { return Ok(false); }
        let mut key = key;
        key.read_exact(&mut bytes[..size])?;
        if !self.grant.lock().key.as_ref().is_some_and(|k| k.as_slice() == &bytes[..size]) {
            return Ok(false);
        }
        drop(key);
        Ok(management::matches_public(&self.directory.join(CA_DER_FILE), &self.ca_der, &mut bytes[..])?
            && management::matches_public(&self.directory.join(CA_PEM_FILE), self.ca_pem.as_bytes(), &mut bytes[..])?)
    }

    fn invalidate(&self) {
        let mut grant = self.grant.lock();
        grant.enabled = false;
        grant.hosts.clear();
        grant.excluded.clear();
        grant.review = None;
        grant.cache.clear();
        grant.key = None;
        self.changed.send_replace(());
    }

    /// One watcher per explicitly configured CLI session, including while paused.
    pub async fn watch_revocation(self: Arc<Self>) {
        loop {
            let auth = Arc::clone(&self);
            if !matches!(tokio::task::spawn_blocking(move || auth.still_current()).await, Ok(Ok(true))) {
                self.invalidate();
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    pub fn should_intercept(&self, host: &str) -> bool {
        let Ok(name) = normalize_mitm_pattern(host) else { return false; };
        let grant = self.grant.lock();
        grant.enabled && !name.contains('*') && !grant.excluded.contains(&name)
            && grant.hosts.iter().any(|pattern| host_matches_pattern(&name, pattern))
            && self.validity.current()
    }

    pub fn server_config_for(&self, host: &str) -> io::Result<Arc<ServerConfig>> {
        let norm = normalize_mitm_pattern(host).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut grant = self.grant.lock();
        if !self.validity.current() || norm.contains('*') || !grant.enabled || grant.excluded.contains(&norm)
            || !grant.hosts.iter().any(|pattern| host_matches_pattern(&norm, pattern)) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if let Some(cached) = grant.cache.get(&norm) {
            return Ok(Arc::clone(cached));
        }
        let ca_key = Ed25519KeyPair::from_pkcs8(grant.key.as_ref().ok_or_else(unsafe_key)?)
            .map_err(|_| io::Error::other("invalid MITM CA key"))?;
        let rng = SystemRandom::new();
        let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| io::Error::other("leaf keygen failed"))?;
        let leaf_key = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref())
            .map_err(|_| io::Error::other("invalid leaf key"))?;
        let mut serial = [0u8; 8];
        rng.fill(&mut serial)
            .map_err(|_| io::Error::other("CSPRNG failed"))?;
        serial[0] &= 0x7f;
        serial[0] |= 0x01;

        let leaf_der = build_leaf_cert(&ca_key, &leaf_key, &norm, &serial);
        let certs = vec![
            CertificateDer::from(leaf_der),
            CertificateDer::from(self.ca_der.clone()),
        ];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec()));
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| io::Error::other("TLS protocol versions"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_| io::Error::other("invalid MITM leaf certificate"))?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let arc = Arc::new(cfg);
        grant.cache.put(norm, Arc::clone(&arc));
        Ok(arc)
    }
}

/// Perform strict-verification MITM relay for an authorized HTTPS CONNECT tunnel.
/// Upstream certificate verification uses `roots` and never skips validation.
/// When `rewrite_plan` is supplied, executes the bounded HTTP/1.x Map Local, URL,
/// header, and body/JSON rewrite pipeline on decrypted traffic.
pub(super) async fn relay_mitm_tunnel<C, U>(
    client: C,
    upstream: U,
    host: &str,
    port: u16,
    authority: &MitmAuthority,
    roots: RootCertStore,
    rewrite_plan: Option<Arc<cn_ir::rewrite::CompiledRewritePlan>>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    // Subscribe before checking permission so even a rapid disable/re-enable
    // interrupts pending handshakes and active relays started under the old grant.
    let mut changes = authority.changed.subscribe();
    if !authority.should_intercept(host) { return Err(io::ErrorKind::PermissionDenied.into()); }
    tokio::select! {
        biased;
        _ = changes.changed() => Err(io::ErrorKind::PermissionDenied.into()),
        result = relay_under_grant(client, upstream, host, port, authority, roots, rewrite_plan) => result,
    }
}

async fn relay_under_grant<C, U>(
    client: C, upstream: U, host: &str, port: u16, authority: &MitmAuthority,
    roots: RootCertStore, rewrite_plan: Option<Arc<cn_ir::rewrite::CompiledRewritePlan>>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MITM server name"))?;

    // Step 1: Establish strictly verified upstream TLS BEFORE accepting client TLS.
    // If upstream certificate validation fails, fail closed immediately.
    let mut client_cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| io::Error::other("TLS protocol versions"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let mut upstream_tls = connector.connect(server_name, upstream).await?;

    // Step 2: Terminate client TLS with on-the-fly leaf certificate for this authorized host.
    let server_cfg = authority.server_config_for(host)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let mut client_tls = acceptor.accept(client).await?;

    if let Some(plan) = rewrite_plan {
        let _ = relay_mitm_http_rewrite(&mut client_tls, &mut upstream_tls, host, port, plan).await;
    } else {
        let _ = copy_bidirectional(&mut client_tls, &mut upstream_tls).await;
    }
    let _ = client_tls.shutdown().await;
    let _ = upstream_tls.shutdown().await;
    Ok(())
}

fn parse_same_origin_https_retarget(new_url: &str, host: &str, port: u16) -> Option<(String, String)> {
    let rest = new_url.strip_prefix("https://")?;
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, origin_path) = if let Some(idx) = without_frag.find('/') {
        (&without_frag[..idx], without_frag[idx..].to_owned())
    } else if let Some(idx) = without_frag.find('?') {
        (&without_frag[..idx], format!("/{}", &without_frag[idx..]))
    } else {
        (without_frag, "/".to_owned())
    };
    let (auth_host, auth_port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') => (h, p.parse::<u16>().ok()?),
        _ => (authority, 443),
    };
    if auth_host.eq_ignore_ascii_case(host) && auth_port == port {
        Some((authority.to_owned(), origin_path))
    } else {
        None
    }
}

async fn relay_mitm_http_rewrite<C, U>(
    client_tls: &mut C,
    upstream_tls: &mut U,
    host: &str,
    port: u16,
    plan: Arc<cn_ir::rewrite::CompiledRewritePlan>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut req_buf = Vec::with_capacity(1024);
    let mut scratch = [0u8; 1024];
    let mut header_end = None;
    while req_buf.len() < super::MAX_HTTP_HEADER_BYTES {
        let remaining = (super::MAX_HTTP_HEADER_BYTES - req_buf.len()).min(scratch.len());
        let n = client_tls.read(&mut scratch[..remaining]).await?;
        if n == 0 {
            break;
        }
        req_buf.extend_from_slice(&scratch[..n]);
        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
    }

    let Some(head_end) = header_end else {
        if !req_buf.is_empty() {
            upstream_tls.write_all(&req_buf).await?;
            upstream_tls.flush().await?;
        }
        let _ = copy_bidirectional(client_tls, upstream_tls).await;
        return Ok(());
    };

    let parsed_head = std::str::from_utf8(&req_buf[..head_end]).ok().and_then(|head_str| {
        let mut lines = head_str.split("\r\n");
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let _method = parts.next()?;
        let raw_target = parts.next()?;
        let version = parts.next()?;
        if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
            return None;
        }
        let mut host_hdr = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("host") {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        host_hdr = Some(trimmed.to_owned());
                    }
                }
            }
        }
        Some((raw_target.to_owned(), host_hdr))
    });

    let Some((raw_target, host_hdr)) = parsed_head else {
        upstream_tls.write_all(&req_buf).await?;
        upstream_tls.flush().await?;
        let _ = copy_bidirectional(client_tls, upstream_tls).await;
        return Ok(());
    };

    let default_authority = host_hdr.unwrap_or_else(|| {
        if port == 443 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        }
    });
    let mut target_url = if raw_target.starts_with("https://") || raw_target.starts_with("http://") {
        raw_target
    } else if raw_target.starts_with('/') {
        format!("https://{default_authority}{raw_target}")
    } else {
        format!("https://{default_authority}/{raw_target}")
    };

    // 1. Map Local short-circuits inside the decrypted HTTPS tunnel.
    if let Some(mapped) = plan.match_map_local(&target_url) {
        crate::rewrite_http::send_synthetic(
            client_tls,
            mapped.status,
            &mapped.content_type,
            &mapped.body,
        )
        .await?;
        return Ok(());
    }

    // 2. URL Rewrite (redirect, synthetic reject, or same-origin HTTPS path rewrite).
    let mut retarget: Option<(String, String)> = None;
    if let Some(action) = plan.match_url_rewrite(&target_url) {
        match action {
            cn_ir::rewrite::UrlAction::Redirect { status, location } => {
                crate::rewrite_http::send_redirect(client_tls, status, &location).await?;
                return Ok(());
            }
            cn_ir::rewrite::UrlAction::Synthetic { status, content_type, body } => {
                crate::rewrite_http::send_synthetic(client_tls, status, content_type, body).await?;
                return Ok(());
            }
            cn_ir::rewrite::UrlAction::RewriteUrl(new_url) => {
                if let Some((auth, path)) = parse_same_origin_https_retarget(&new_url, host, port) {
                    retarget = Some((auth, path));
                    target_url = new_url;
                }
            }
        }
    }

    // 3. Request Header Rewrite and forward to verified upstream.
    crate::rewrite_http::rewrite_request_payload(
        &plan,
        &target_url,
        retarget.as_ref().map(|(a, p)| (a.as_str(), p.as_str())),
        &mut req_buf,
    );
    upstream_tls.write_all(&req_buf).await?;
    upstream_tls.flush().await?;

    // 4. Response Header and bounded Body/JSON Rewrite.
    if plan.has_response_rewrites(&target_url) {
        crate::rewrite_http::relay_rewrite_response(client_tls, upstream_tls, plan, target_url).await?;
    } else {
        let _ = copy_bidirectional(client_tls, upstream_tls).await;
    }
    Ok(())
}

// ----- Minimal DER X.509 v3 builders (Ed25519 via ring) -----

fn build_ca_cert(ca_key: &Ed25519KeyPair, serial: &[u8; 8]) -> Vec<u8> {
    let alg_ed25519 = der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]);
    let ca_name = rdn_cn("ClashNext Local MITM Root CA");
    let validity = der_seq(&[
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x17, b"360101000000Z"),
    ]);
    let ca_spki = der_seq(&[
        alg_ed25519.clone(),
        der_bit_string(ca_key.public_key().as_ref()),
    ]);
    let ca_exts = der_tlv(
        0xa3,
        &der_seq(&[
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x13]),
                der_tlv(0x01, &[0xff]),
                der_octet_string(&der_seq(&[der_tlv(0x01, &[0xff])])),
            ]),
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x0f]),
                der_tlv(0x01, &[0xff]),
                der_octet_string(&[0x03, 0x02, 0x01, 0x06]),
            ]),
        ]),
    );
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int_bytes(&[2])),
        der_int_bytes(serial),
        alg_ed25519.clone(),
        ca_name.clone(),
        validity,
        ca_name,
        ca_spki,
        ca_exts,
    ]);
    let sig = ca_key.sign(&tbs);
    der_seq(&[tbs, alg_ed25519, der_bit_string(sig.as_ref())])
}

fn build_leaf_cert(
    ca_key: &Ed25519KeyPair,
    leaf_key: &Ed25519KeyPair,
    dns_name: &str,
    serial: &[u8; 8],
) -> Vec<u8> {
    let alg_ed25519 = der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]);
    let ca_name = rdn_cn("ClashNext Local MITM Root CA");
    let leaf_name = rdn_cn(dns_name);
    let validity = der_seq(&[
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x17, b"360101000000Z"),
    ]);
    let leaf_spki = der_seq(&[
        alg_ed25519.clone(),
        der_bit_string(leaf_key.public_key().as_ref()),
    ]);
    let san_entries = der_seq(&[der_tlv(0x82, dns_name.as_bytes())]);
    let leaf_exts = der_tlv(
        0xa3,
        &der_seq(&[
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x13]),
                der_tlv(0x01, &[0xff]),
                der_octet_string(&der_seq(&[])),
            ]),
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x0f]),
                der_tlv(0x01, &[0xff]),
                der_octet_string(&[0x03, 0x02, 0x07, 0x80]),
            ]),
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x25]),
                der_octet_string(&der_seq(&[der_oid(&[
                    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
                ])])),
            ]),
            der_seq(&[der_oid(&[0x55, 0x1d, 0x11]), der_octet_string(&san_entries)]),
        ]),
    );
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int_bytes(&[2])),
        der_int_bytes(serial),
        alg_ed25519.clone(),
        ca_name,
        validity,
        leaf_name,
        leaf_spki,
        leaf_exts,
    ]);
    let sig = ca_key.sign(&tbs);
    der_seq(&[tbs, alg_ed25519, der_bit_string(sig.as_ref())])
}

fn rdn_cn(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_tlv(0x31, &attr)])
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_oid(arc_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, arc_bytes)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_int_bytes(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
    let slice = &bytes[first..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 255 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        let len_u16 = u16::try_from(len).expect("DER length fits in u16");
        out.push(0x82);
        out.extend_from_slice(&len_u16.to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) struct TempDir(PathBuf);
    impl TempDir {
        pub(super) fn new() -> Self {
            let p = std::env::temp_dir().join(format!("clashnext-mitm-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        pub(super) fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn ca_lifecycle_enforces_private_key_permissions_and_revocation() {
        let dir = TempDir::new();
        assert_eq!(ca_status(dir.path()).unwrap()["status"], "uninitialized");

        let info = init_ca(dir.path()).unwrap();
        assert_eq!(info.fingerprint_sha256.len(), 64);
        assert!(info.key_protected);
        assert!(init_ca(dir.path()).is_err());

        let status = ca_status(dir.path()).unwrap();
        assert_eq!(status["status"], "ready");
        assert_eq!(status["fingerprint_sha256"], info.fingerprint_sha256);

        // Bare wildcard and empty host list are rejected.
        assert!(MitmAuthority::load(dir.path(), &[]).is_err());
        assert!(MitmAuthority::load(dir.path(), &["*".into()]).is_err());
        assert!(MitmAuthority::load(dir.path(), &["*.com".into()]).is_err());

        let auth = MitmAuthority::load(dir.path(), &["api.example.test".into(), "*.sub.test".into()]).unwrap();
        assert!(auth.should_intercept("api.example.test"));
        assert!(!auth.should_intercept("other.example.test"));
        assert!(auth.should_intercept("a.sub.test"));
        assert!(!auth.should_intercept("sub.test"));
        assert!(auth.server_config_for("api.example.test").is_ok());

        let revoked = revoke_ca(dir.path(), &info.fingerprint_sha256).unwrap();
        assert_eq!(revoked["status"], "revoked");
        assert_eq!(revoked["revoked_sha256"], info.fingerprint_sha256);
        assert!(!dir.path().join(CA_KEY_FILE).exists());
        assert!(MitmAuthority::load(dir.path(), &["api.example.test".into()]).is_err());
    }

    #[test]
    fn exclusion_overrides_wildcards_cached_permissions_and_stale_sessions() {
        let dir = TempDir::new();
        init_ca(dir.path()).unwrap();
        let host = "api.owned.test";
        let authorized = [host.into(), "*.owned.test".into()];
        let auth = MitmAuthority::load(dir.path(), &authorized).unwrap();
        let ticket = || auth.exclude(host, None).unwrap()["revision"].as_str().unwrap().to_owned();
        assert!(auth.exclude("*.owned.test", None).is_none());
        assert!(auth.exclude("foreign.test", None).is_none());
        let first = ticket();
        let replacement = ticket();
        assert!(auth.exclude(host, Some(&first)).is_none());
        assert!(auth.exclude("other.owned.test", Some(&replacement)).is_none());
        assert!(MitmAuthority::load(dir.path(), &authorized).unwrap().exclude(host, Some(&replacement)).is_none());
        auth.update(Some(false), None).unwrap();
        assert!(auth.exclude(host, Some(&replacement)).is_none());
        auth.update(Some(true), None).unwrap();
        let expired = ticket();
        auth.grant.lock().review.as_mut().unwrap().2 -= std::time::Duration::from_secs(60);
        assert!(auth.exclude(host, Some(&expired)).is_none());
        assert!(auth.server_config_for(host).is_ok());
        let changes = auth.changed.subscribe();
        let current = ticket();
        assert_eq!(auth.exclude("API.Owned.test.", Some(&current)).unwrap()["status"], "excluded");
        assert!(changes.has_changed().unwrap());
        assert!(auth.exclude(host, Some(&current)).is_none());
        assert!(auth.update(Some(true), Some(authorized.to_vec())).is_err());
        assert!(auth.server_config_for(host).is_err());
        assert!(!auth.should_intercept(host));
        assert!(auth.should_intercept("other.owned.test"));
        auth.update(Some(false), None).unwrap();
        auth.update(Some(true), None).unwrap();
        assert!(!auth.should_intercept(host));
    }

    #[tokio::test]
    async fn removed_grants_interrupt_pending_handshakes_and_deny_cached_leaves() {
        let dir = TempDir::new();
        init_ca(dir.path()).unwrap();
        let host = "api.owned.test";
        let auth = MitmAuthority::load(dir.path(), &[host.into(), "other.owned.test".into()]).unwrap();
        let _cached = auth.server_config_for(host).unwrap();
        let (_peer, input) = tokio::io::duplex(4096);
        let (output, mut origin) = tokio::io::duplex(4096);
        let task = Arc::clone(&auth);
        let pending = tokio::spawn(async move {
            relay_mitm_tunnel(input, output, host, 443, &task, RootCertStore::empty(), None).await
        });
        let limit = std::time::Duration::from_secs(5);
        tokio::time::timeout(limit, origin.read_u8()).await.unwrap().unwrap();
        auth.update(None, Some(vec!["other.owned.test".into()])).unwrap();
        assert!(!auth.should_intercept(host));
        assert!(auth.server_config_for(host).is_err());
        assert!(auth.should_intercept("other.owned.test"));
        assert_eq!(tokio::time::timeout(limit, pending).await.unwrap().unwrap().unwrap_err().kind(),
                   io::ErrorKind::PermissionDenied);
        auth.update(Some(false), None).unwrap();
        assert!(auth.server_config_for("other.owned.test").is_err());
    }

    #[tokio::test]
    async fn public_copy_changes_retire_active_and_paused_grants() {
        let dir = TempDir::new();
        let info = init_ca(dir.path()).unwrap();
        let original = fs::read(&info.cert_pem_path).unwrap();
        let host = "api.owned.test";
        for paused in [false, true] {
            let auth = MitmAuthority::load(dir.path(), &[host.into()]).unwrap();
            assert!(auth.still_current().unwrap());
            auth.server_config_for(host).unwrap();
            if paused {
                auth.update(Some(false), None).unwrap();
                fs::remove_file(&info.cert_pem_path).unwrap();
            } else {
                let mut altered = original.clone();
                altered[32] ^= 1;
                fs::write(&info.cert_pem_path, altered).unwrap();
            }
            tokio::time::timeout(std::time::Duration::from_secs(5), Arc::clone(&auth).watch_revocation()).await.unwrap();
            fs::write(&info.cert_pem_path, &original).unwrap();
            assert_eq!(auth.status()["revoked"], true);
            assert!(!auth.should_intercept(host));
            assert!(auth.server_config_for(host).is_err());
            assert!(auth.update(Some(true), Some(vec![host.into()])).is_err());
        }
    }

    #[tokio::test]
    async fn replacement_ca_cannot_inherit_a_running_grant() {
        let dir = TempDir::new();
        let old = init_ca(dir.path()).unwrap();
        let host = "api.owned.test";
        let auth = MitmAuthority::load(dir.path(), &[host.into()]).unwrap();
        let _cached = auth.server_config_for(host).unwrap();
        revoke_ca(dir.path(), &old.fingerprint_sha256).unwrap();
        assert_ne!(init_ca(dir.path()).unwrap().fingerprint_sha256, old.fingerprint_sha256);
        tokio::time::timeout(std::time::Duration::from_secs(5), Arc::clone(&auth).watch_revocation()).await.unwrap();
        assert!(auth.update(Some(true), Some(vec![host.into()])).is_err());
        assert!(auth.server_config_for(host).is_err());
        assert_eq!(auth.status()["revoked"], true);
    }

    #[tokio::test]
    async fn mitm_tunnel_verifies_upstream_strictly_and_signs_client_leaf() {
        let dir = TempDir::new();
        let info = init_ca(dir.path()).unwrap();
        let auth = MitmAuthority::load(dir.path(), &["api.mitm.test".into()]).unwrap();
        let origin_chain = cn_dns::test_pki::issue_localhost_chain("api.mitm.test", [1; 32], [2; 32]);

        // Client trusts ONLY the MITM CA, never the origin CA directly.
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(CertificateDer::from(fs::read(&info.cert_der_path).unwrap()))
            .unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_no_client_auth();
        let client_connector = TlsConnector::from(Arc::new(client_cfg));

        // 1. Trusted upstream root -> MITM tunnel succeeds end-to-end.
        let (client_side, proxy_client_side) = tokio::io::duplex(16 * 1024);
        let (proxy_upstream_side, origin_side) = tokio::io::duplex(16 * 1024);
        let origin_acceptor = TlsAcceptor::from(origin_chain.server_config());
        let origin_task = tokio::spawn(async move {
            let mut tls = origin_acceptor.accept(origin_side).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.unwrap();
            let _ = tls.shutdown().await;
        });
        let relay_auth = Arc::clone(&auth);
        let upstream_roots = origin_chain.root_store();
        let relay_task = tokio::spawn(async move {
            relay_mitm_tunnel(
                proxy_client_side,
                proxy_upstream_side,
                "api.mitm.test",
                443,
                &relay_auth,
                upstream_roots,
                None,
            )
            .await
        });
        let mut client_tls = client_connector
            .connect(ServerName::try_from("api.mitm.test".to_owned()).unwrap(), client_side)
            .await
            .unwrap();
        client_tls.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client_tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        let _ = client_tls.shutdown().await;
        origin_task.await.unwrap();
        relay_task.await.unwrap().unwrap();

        // 2. Untrusted upstream cert -> relay fails closed, never bypasses TLS verification.
        let (client_side2, proxy_client_side2) = tokio::io::duplex(16 * 1024);
        let (proxy_upstream_side2, origin_side2) = tokio::io::duplex(16 * 1024);
        let origin_acceptor2 = TlsAcceptor::from(origin_chain.server_config());
        let _origin_task2 = tokio::spawn(async move {
            let _ = origin_acceptor2.accept(origin_side2).await;
        });
        let empty_roots = RootCertStore::empty();
        let res = relay_mitm_tunnel(
            proxy_client_side2,
            proxy_upstream_side2,
            "api.mitm.test",
            443,
            &auth,
            empty_roots,
            None,
        )
        .await;
        assert!(res.is_err());
        drop(client_side2);
    }

    #[tokio::test]
    async fn mitm_tunnel_executes_https_map_local_url_header_and_json_rewrites() {
        let dir = TempDir::new();
        let info = init_ca(dir.path()).unwrap();
        let auth = MitmAuthority::load(dir.path(), &["api.mitm.test".into()]).unwrap();
        let origin_chain = cn_dns::test_pki::issue_localhost_chain("api.mitm.test", [3; 32], [4; 32]);

        let module_text = r#"#!name=https-mitm-rewrite
[Map Local]
^https://api\.mitm\.test/local$ data="{\"local\":true}" data-type=json status-code=200

[URL Rewrite]
^https://api\.mitm\.test/old$ https://api.mitm.test/new 302
^https://api\.mitm\.test/v1/profile$ https://api.mitm.test/v2/profile header

[Header Rewrite]
http-request ^https://api\.mitm\.test/v2/profile$ header-add X-Mitm-Req rewritten
http-response ^https://api\.mitm\.test/v2/profile$ header-add X-Mitm-Resp injected

[Body Rewrite]
http-response ^https://api\.mitm\.test/v2/profile$ json-set /pro true
http-response ^https://api\.mitm\.test/v2/profile$ json-del /ads
"#;
        let empty_args = std::collections::BTreeMap::new();
        let plan = cn_ir::rewrite::parse_rewrite_module(module_text, &empty_args).unwrap();
        let compiled = Arc::new(cn_ir::rewrite::CompiledRewritePlan::compile(&plan, None).unwrap());

        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(CertificateDer::from(fs::read(&info.cert_der_path).unwrap()))
            .unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_no_client_auth();
        let client_connector = TlsConnector::from(Arc::new(client_cfg));

        // Case 1: Map Local over verified HTTPS MITM tunnel.
        let (c1, pc1) = tokio::io::duplex(16 * 1024);
        let (pu1, o1) = tokio::io::duplex(16 * 1024);
        let acc1 = TlsAcceptor::from(origin_chain.server_config());
        let _ot1 = tokio::spawn(async move {
            let _ = acc1.accept(o1).await;
        });
        let a1 = Arc::clone(&auth);
        let p1 = Arc::clone(&compiled);
        let roots1 = origin_chain.root_store();
        let r1 = tokio::spawn(async move {
            relay_mitm_tunnel(pc1, pu1, "api.mitm.test", 443, &a1, roots1, Some(p1)).await
        });
        let mut ct1 = client_connector
            .connect(ServerName::try_from("api.mitm.test".to_owned()).unwrap(), c1)
            .await
            .unwrap();
        ct1.write_all(b"GET /local HTTP/1.1\r\nHost: api.mitm.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out1 = Vec::new();
        ct1.read_to_end(&mut out1).await.unwrap();
        let s1 = String::from_utf8_lossy(&out1);
        assert!(s1.contains("200 OK") && s1.contains(r#"{"local":true}"#), "unexpected map local: {s1}");
        r1.await.unwrap().unwrap();

        // Case 2: 302 URL Redirect over verified HTTPS MITM tunnel.
        let (c2, pc2) = tokio::io::duplex(16 * 1024);
        let (pu2, o2) = tokio::io::duplex(16 * 1024);
        let acc2 = TlsAcceptor::from(origin_chain.server_config());
        let _ot2 = tokio::spawn(async move {
            let _ = acc2.accept(o2).await;
        });
        let a2 = Arc::clone(&auth);
        let p2 = Arc::clone(&compiled);
        let roots2 = origin_chain.root_store();
        let r2 = tokio::spawn(async move {
            relay_mitm_tunnel(pc2, pu2, "api.mitm.test", 443, &a2, roots2, Some(p2)).await
        });
        let mut ct2 = client_connector
            .connect(ServerName::try_from("api.mitm.test".to_owned()).unwrap(), c2)
            .await
            .unwrap();
        ct2.write_all(b"GET /old HTTP/1.1\r\nHost: api.mitm.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out2 = Vec::new();
        ct2.read_to_end(&mut out2).await.unwrap();
        let s2 = String::from_utf8_lossy(&out2);
        assert!(s2.contains("302 Found") && s2.contains("Location: https://api.mitm.test/new"), "unexpected redirect: {s2}");
        r2.await.unwrap().unwrap();

        // Case 3: Same-origin URL path rewrite + request/response headers + JSON body rewrite.
        let (c3, pc3) = tokio::io::duplex(16 * 1024);
        let (pu3, o3) = tokio::io::duplex(16 * 1024);
        let acc3 = TlsAcceptor::from(origin_chain.server_config());
        let ot3 = tokio::spawn(async move {
            let mut tls = acc3.accept(o3).await.unwrap();
            let mut req = Vec::new();
            let mut chunk = [0u8; 512];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read(&mut chunk).await.unwrap();
                if n == 0 { break; }
                req.extend_from_slice(&chunk[..n]);
            }
            let req_s = String::from_utf8_lossy(&req);
            assert!(req_s.starts_with("GET /v2/profile HTTP/1.1\r\n"), "missing path rewrite: {req_s}");
            assert!(req_s.contains("X-Mitm-Req: rewritten"), "missing req header: {req_s}");
            let body = r#"{"pro":false,"ads":1,"keep":"ok"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            let _ = tls.shutdown().await;
        });
        let a3 = Arc::clone(&auth);
        let p3 = Arc::clone(&compiled);
        let roots3 = origin_chain.root_store();
        let r3 = tokio::spawn(async move {
            relay_mitm_tunnel(pc3, pu3, "api.mitm.test", 443, &a3, roots3, Some(p3)).await
        });
        let mut ct3 = client_connector
            .connect(ServerName::try_from("api.mitm.test".to_owned()).unwrap(), c3)
            .await
            .unwrap();
        ct3.write_all(b"GET /v1/profile HTTP/1.1\r\nHost: api.mitm.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let _ = ct3.shutdown().await;
        let mut out3 = Vec::new();
        ct3.read_to_end(&mut out3).await.unwrap();
        let s3 = String::from_utf8_lossy(&out3);
        assert!(s3.contains("X-Mitm-Resp: injected"), "missing resp header: {s3}");
        let body_json: Value = serde_json::from_str(s3.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body_json, json!({"pro": true, "keep": "ok"}));
        ot3.await.unwrap();
        r3.await.unwrap().unwrap();

        // Case 4: Untrusted upstream cert still fails closed even with Map Local configured.
        let (c4, pc4) = tokio::io::duplex(16 * 1024);
        let (pu4, o4) = tokio::io::duplex(16 * 1024);
        let acc4 = TlsAcceptor::from(origin_chain.server_config());
        let _ot4 = tokio::spawn(async move {
            let _ = acc4.accept(o4).await;
        });
        let res4 = relay_mitm_tunnel(
            pc4,
            pu4,
            "api.mitm.test",
            443,
            &auth,
            RootCertStore::empty(),
            Some(compiled),
        )
        .await;
        assert!(res4.is_err());
        drop(c4);
    }
}
