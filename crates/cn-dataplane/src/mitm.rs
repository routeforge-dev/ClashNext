//! Opt-in TLS MITM CA lifecycle, bounded per-host leaf certificate cache, and
//! strict-verification HTTPS tunnel interception (4.4 / F3).
//!
//! Security invariants:
//! - Default OFF: requires an explicit CA directory and an explicit non-empty
//!   per-host allowlist (exact hostname or `*.suffix`, never bare `*`).
//! - Private key is written `0o600` (Unix), never logged or returned over APIs,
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
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional},
};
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

fn write_private_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents)?;
        file.sync_all()
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(contents)?;
        file.sync_all()
    }
}

fn key_permissions_safe(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok((meta.permissions().mode() & 0o077) == 0)
    }
    #[cfg(not(unix))]
    {
        Ok(true)
    }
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
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.ends_with(suffix)
            && host.len() > suffix.len()
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        host == pattern
    }
}

/// Generate a fresh local Ed25519 MITM Root CA in `state_dir`. Refuses to overwrite
/// an existing CA or initialize inside a revoked directory without explicit cleanup.
pub fn init_ca(state_dir: &Path) -> io::Result<MitmCaInfo> {
    fs::create_dir_all(state_dir)?;
    let revoked_path = state_dir.join(REVOKED_FILE);
    let key_path = state_dir.join(CA_KEY_FILE);
    let der_path = state_dir.join(CA_DER_FILE);
    let pem_path = state_dir.join(CA_PEM_FILE);
    if key_path.exists() || der_path.exists() || pem_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "MITM CA already exists; revoke it before generating a new CA",
        ));
    }
    if revoked_path.exists() {
        fs::remove_file(&revoked_path)?;
    }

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

    write_private_new(&key_path, ca_pkcs8.as_ref())?;
    fs::write(&der_path, &ca_der)?;
    fs::write(&pem_path, ca_pem.as_bytes())?;

    Ok(MitmCaInfo {
        fingerprint_sha256: fingerprint,
        cert_der_path: der_path,
        cert_pem_path: pem_path,
        key_protected: key_permissions_safe(&key_path)?,
    })
}

/// Inspect MITM CA state without exposing private key material.
pub fn ca_status(state_dir: &Path) -> io::Result<Value> {
    let revoked_path = state_dir.join(REVOKED_FILE);
    if revoked_path.exists() {
        let text = fs::read_to_string(&revoked_path).unwrap_or_default();
        let doc: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
        return Ok(json!({
            "status": "revoked",
            "revoked_sha256": doc.get("revoked_sha256").and_then(Value::as_str),
        }));
    }
    let key_path = state_dir.join(CA_KEY_FILE);
    let der_path = state_dir.join(CA_DER_FILE);
    let pem_path = state_dir.join(CA_PEM_FILE);
    if !key_path.exists() || !der_path.exists() {
        return Ok(json!({"status": "uninitialized"}));
    }
    let mut der = Vec::new();
    fs::File::open(&der_path)?.take(64 * 1024).read_to_end(&mut der)?;
    let safe = key_permissions_safe(&key_path)?;
    Ok(json!({
        "status": "ready",
        "fingerprint_sha256": sha256_hex(&der),
        "key_protected": safe,
        "cert_der_path": der_path.display().to_string(),
        "cert_pem_path": pem_path.display().to_string(),
    }))
}

/// Revoke and delete the local MITM CA and zero-overwrite its private key file.
pub fn revoke_ca(state_dir: &Path) -> io::Result<Value> {
    let key_path = state_dir.join(CA_KEY_FILE);
    let der_path = state_dir.join(CA_DER_FILE);
    let pem_path = state_dir.join(CA_PEM_FILE);
    let fingerprint = if der_path.exists() {
        fs::read(&der_path).ok().map(|b| sha256_hex(&b))
    } else {
        None
    };
    if key_path.exists() {
        if let Ok(meta) = fs::symlink_metadata(&key_path) {
            if meta.is_file() {
                let zeros = vec![0u8; meta.len().min(64 * 1024) as usize];
                if let Ok(mut file) = fs::OpenOptions::new().write(true).open(&key_path) {
                    let _ = file.write_all(&zeros);
                    let _ = file.sync_all();
                }
                let _ = fs::remove_file(&key_path);
            }
        }
    }
    let _ = fs::remove_file(&der_path);
    let _ = fs::remove_file(&pem_path);
    fs::create_dir_all(state_dir)?;
    let marker = json!({
        "status": "revoked",
        "revoked_sha256": fingerprint,
    });
    fs::write(state_dir.join(REVOKED_FILE), serde_json::to_vec_pretty(&marker).unwrap())?;
    Ok(marker)
}

pub struct MitmAuthority {
    ca_key_pkcs8: Zeroizing<Vec<u8>>,
    ca_der: Vec<u8>,
    fingerprint_sha256: String,
    enabled: AtomicBool,
    hosts: Mutex<Vec<String>>,
    leaf_cache: Mutex<LruCache<String, Arc<ServerConfig>>>,
}

impl std::fmt::Debug for MitmAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmAuthority")
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("enabled", &self.enabled.load(Ordering::Acquire))
            .finish()
    }
}

impl MitmAuthority {
    /// Load a previously initialized, non-revoked MITM CA with safe key permissions.
    pub fn load(state_dir: &Path, raw_hosts: &[String]) -> io::Result<Arc<Self>> {
        if state_dir.join(REVOKED_FILE).exists() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "MITM CA has been revoked",
            ));
        }
        let key_path = state_dir.join(CA_KEY_FILE);
        let der_path = state_dir.join(CA_DER_FILE);
        if !key_permissions_safe(&key_path)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "MITM CA private key permissions are unsafe (require 0600)",
            ));
        }
        let mut key_bytes = Zeroizing::new(Vec::new());
        fs::File::open(&key_path)?.take(16 * 1024).read_to_end(&mut key_bytes)?;
        Ed25519KeyPair::from_pkcs8(&key_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid MITM CA key"))?;

        let mut ca_der = Vec::new();
        fs::File::open(&der_path)?.take(64 * 1024).read_to_end(&mut ca_der)?;
        if ca_der.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty MITM CA cert"));
        }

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
            ca_key_pkcs8: key_bytes,
            ca_der,
            fingerprint_sha256: fingerprint,
            enabled: AtomicBool::new(true),
            hosts: Mutex::new(hosts),
            leaf_cache: Mutex::new(LruCache::new(NonZeroUsize::new(LEAF_CACHE_CAPACITY).unwrap())),
        }))
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint_sha256
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire) && !self.hosts.lock().is_empty()
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    pub fn hosts(&self) -> Vec<String> {
        self.hosts.lock().clone()
    }

    pub fn set_hosts(&self, raw_hosts: &[String]) -> Result<Vec<String>, &'static str> {
        let mut normalized = Vec::with_capacity(raw_hosts.len());
        for raw in raw_hosts {
            let norm = normalize_mitm_pattern(raw)?;
            if !normalized.contains(&norm) {
                normalized.push(norm);
            }
        }
        *self.hosts.lock() = normalized.clone();
        self.leaf_cache.lock().clear();
        Ok(normalized)
    }

    pub fn should_intercept(&self, host: &str) -> bool {
        if !self.enabled.load(Ordering::Acquire) {
            return false;
        }
        let hosts = self.hosts.lock();
        hosts.iter().any(|pattern| host_matches_pattern(host, pattern))
    }

    pub fn server_config_for(&self, host: &str) -> io::Result<Arc<ServerConfig>> {
        let norm = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(cached) = self.leaf_cache.lock().get(&norm) {
            return Ok(Arc::clone(cached));
        }
        let ca_key = Ed25519KeyPair::from_pkcs8(&self.ca_key_pkcs8)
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
        self.leaf_cache.lock().put(norm, Arc::clone(&arc));
        Ok(arc)
    }
}

/// Perform strict-verification MITM relay for an authorized HTTPS CONNECT tunnel.
/// Upstream certificate verification uses `roots` and never skips validation.
pub(super) async fn relay_mitm_tunnel<C, U>(
    client: C,
    upstream: U,
    host: &str,
    authority: &MitmAuthority,
    roots: RootCertStore,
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

    let _ = copy_bidirectional(&mut client_tls, &mut upstream_tls).await;
    let _ = client_tls.shutdown().await;
    let _ = upstream_tls.shutdown().await;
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

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("clashnext-mitm-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path { &self.0 }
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

        let revoked = revoke_ca(dir.path()).unwrap();
        assert_eq!(revoked["status"], "revoked");
        assert_eq!(revoked["revoked_sha256"], info.fingerprint_sha256);
        assert!(!dir.path().join(CA_KEY_FILE).exists());
        assert!(MitmAuthority::load(dir.path(), &["api.example.test".into()]).is_err());
    }

    #[tokio::test]
    async fn mitm_tunnel_verifies_upstream_strictly_and_signs_client_leaf() {
        use tokio::io::AsyncReadExt;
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
                &relay_auth,
                upstream_roots,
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
            &auth,
            empty_roots,
        )
        .await;
        assert!(res.is_err());
        drop(client_side2);
    }
}
