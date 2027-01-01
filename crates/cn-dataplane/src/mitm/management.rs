//! Local CA management only. No trust installation, network, or live-session grant.
use super::*;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use x509_cert::{der::{asn1::ObjectIdentifier, Decode, Encode}, ext::pkix::BasicConstraints, Certificate};

pub const REQUEST_LIMIT: usize = 512;
const CERT_LIMIT: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Status {},
    Init { #[serde(default, deserialize_with = "provided")] revoked_sha256: Option<String> },
    Revoke { fingerprint_sha256: String },
}

fn provided<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn fingerprint(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn invalid() -> io::Error { io::ErrorKind::InvalidData.into() }
fn conflict() -> io::Error { io::ErrorKind::AlreadyExists.into() }

pub(super) fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(invalid()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) struct CaLock(fs::File);

impl Drop for CaLock {
    fn drop(&mut self) {
        // A forked child can retain this open file description until exec.
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

// All writers, including the CLI, hold this lock from the revision check through publication.
pub(super) fn lock(dir: &Path) -> io::Result<CaLock> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    if !fs::symlink_metadata(dir)?.is_dir() { return Err(invalid()); }
    let path = dir.join("ca.lock");
    exists(&path)?;
    let file = fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(path)?;
    fs2::FileExt::try_lock_exclusive(&file).map_err(|e| {
        if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() { io::ErrorKind::WouldBlock.into() } else { e }
    })?;
    Ok(CaLock(file))
}

#[cfg(all(test, unix))]
#[test]
fn ca_review_lock_does_not_outlive_its_transaction_in_a_duplicate_descriptor() {
    let dir = super::tests::TempDir::new();
    let guard = lock(dir.path()).unwrap();
    let _inherited = guard.0.try_clone().unwrap();
    assert_eq!(manage_ca(dir.path(), br#"{"op":"init"}"#)["status"], "busy");
    drop(guard);
    assert_eq!(manage_ca(dir.path(), br#"{"op":"init"}"#)["status"], "ready");
}

fn read_bounded(file: fs::File, limit: usize, out: &mut Vec<u8>) -> io::Result<()> {
    if file.metadata()?.len() > limit as u64 { return Err(invalid()); }
    file.take(limit as u64 + 1).read_to_end(out)?;
    if out.is_empty() || out.len() > limit { return Err(invalid()); }
    Ok(())
}

fn open_public(path: &Path) -> io::Result<fs::File> {
    if !exists(path)? { return Err(io::ErrorKind::NotFound.into()); }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() { return Err(invalid()); }
    Ok(file)
}

fn read_public(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_bounded(open_public(path)?, limit, &mut bytes)?;
    Ok(bytes)
}

pub(super) fn matches_public(path: &Path, expected: &[u8], buf: &mut [u8]) -> io::Result<bool> {
    let mut file = open_public(path)?;
    if file.metadata()?.len() != expected.len() as u64 { return Ok(false); }
    for chunk in expected.chunks(buf.len()) {
        file.read_exact(&mut buf[..chunk.len()])?;
        if chunk != &buf[..chunk.len()] { return Ok(false); }
    }
    Ok(file.read(&mut buf[..1])? == 0)
}

fn matching_pem(dir: &Path, der: &[u8]) -> io::Result<String> {
    let pem = der_to_pem(der);
    if pem.len() > CERT_LIMIT || !matches_public(&dir.join(CA_PEM_FILE), pem.as_bytes(), &mut [0; 1024])? {
        return Err(invalid());
    }
    Ok(pem)
}

pub(super) struct ValidityWindow(std::ops::RangeInclusive<u64>);

impl ValidityWindow {
    fn from_certificate(cert: &Certificate) -> Self {
        let validity = &cert.tbs_certificate.validity;
        Self(validity.not_before.to_unix_duration().as_secs()..=validity.not_after.to_unix_duration().as_secs())
    }

    fn contains(&self, now: std::time::SystemTime) -> bool {
        now.duration_since(std::time::UNIX_EPOCH).is_ok_and(|t| self.0.contains(&t.as_secs()))
    }

    pub(super) fn current(&self) -> bool { self.contains(std::time::SystemTime::now()) }
}

pub(super) struct VerifiedKey {
    pub(super) bytes: Zeroizing<Vec<u8>>,
    pub(super) validity: ValidityWindow,
}

fn verified_key(file: fs::File, der: &[u8]) -> io::Result<VerifiedKey> {
    let mut bytes = Zeroizing::new(Vec::new());
    read_bounded(file, 16 * 1024, &mut bytes)?;
    let key = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| invalid())?;
    let cert = Certificate::from_der(der).map_err(|_| invalid())?;
    let validity = ValidityWindow::from_certificate(&cert);
    if !validity.current() { return Err(invalid()); }
    let tbs = &cert.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    let ed = ObjectIdentifier::new_unwrap("1.3.101.112");
    if tbs.issuer != tbs.subject || spki.algorithm.oid != ed || spki.algorithm.parameters.is_some()
        || tbs.signature != spki.algorithm || cert.signature_algorithm != tbs.signature
        || spki.subject_public_key.as_bytes() != Some(key.public_key().as_ref())
        || !matches!(tbs.get::<BasicConstraints>(), Ok(Some((true, c))) if c.ca) {
        return Err(invalid());
    }
    UnparsedPublicKey::new(&ED25519, key.public_key().as_ref())
        .verify(&tbs.to_der().map_err(|_| invalid())?, cert.signature.as_bytes().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    Ok(VerifiedKey { bytes, validity })
}

pub(super) fn load_pair(dir: &Path) -> io::Result<(VerifiedKey, Vec<u8>, String)> {
    let _lock = lock(dir)?;
    if exists(&dir.join(REVOKED_FILE))? { return Err(io::ErrorKind::PermissionDenied.into()); }
    let file = open_key(&dir.join(CA_KEY_FILE), false)?.ok_or_else(unsafe_key)?;
    let der = read_public(&dir.join(CA_DER_FILE), CERT_LIMIT)?;
    let pem = matching_pem(dir, &der)?;
    Ok((verified_key(file, &der)?, der, pem))
}

#[cfg(test)]
#[test]
fn ca_time_limits_include_both_endpoints_and_reject_clock_rollback() {
    use std::time::{Duration, UNIX_EPOCH};
    let dir = super::tests::TempDir::new();
    let info = init_ca(dir.path()).unwrap();
    let cert = Certificate::from_der(&fs::read(info.cert_der_path).unwrap()).unwrap();
    let window = ValidityWindow::from_certificate(&cert);
    let start = UNIX_EPOCH + cert.tbs_certificate.validity.not_before.to_unix_duration();
    let end = UNIX_EPOCH + cert.tbs_certificate.validity.not_after.to_unix_duration();
    let second = Duration::from_secs(1);
    assert!(!window.contains(UNIX_EPOCH - second));
    assert!(!window.contains(start - second));
    assert!(window.contains(start));
    assert!(window.contains(end));
    assert!(!window.contains(end + second));
}

#[cfg(test)]
#[tokio::test]
async fn invalid_time_retires_cached_and_paused_grants() {
    let dir = super::tests::TempDir::new();
    init_ca(dir.path()).unwrap();
    let host = "api.owned.test";
    for paused in [false, true] {
        let mut auth = MitmAuthority::load(dir.path(), &[host.into()]).unwrap();
        auth.server_config_for(host).unwrap();
        if paused { auth.update(Some(false), None).unwrap(); }
        // Simulate crossing the signed time bound without changing the machine clock.
        Arc::get_mut(&mut auth).unwrap().validity = ValidityWindow(0..=1);
        assert!(!auth.is_enabled());
        assert_eq!(auth.status()["enabled"], false);
        assert!(!auth.should_intercept(host));
        assert!(auth.server_config_for(host).is_err());
        assert!(auth.update(Some(true), None).is_err());
        tokio::time::timeout(std::time::Duration::from_secs(5), Arc::clone(&auth).watch_revocation()).await.unwrap();
        assert_eq!(auth.status()["revoked"], true);
        assert!(auth.status()["hosts"].as_array().unwrap().is_empty());
    }
}

#[cfg(test)]
#[test]
fn expired_local_identity_cannot_load_but_can_still_be_revoked() {
    use x509_cert::der::asn1::UtcTime;
    let dir = super::tests::TempDir::new();
    let info = init_ca(dir.path()).unwrap();
    let (key, der, _) = load_pair(dir.path()).unwrap();
    let mut cert = Certificate::from_der(&der).unwrap();
    let signer = Ed25519KeyPair::from_pkcs8(&key.bytes).unwrap();
    // A valid signature and matching PEM isolate the time check from corruption.
    let utc = |seconds| x509_cert::time::Time::UtcTime(
        UtcTime::from_unix_duration(std::time::Duration::from_secs(seconds)).unwrap());
    cert.tbs_certificate.validity.not_before = utc(946684800);
    cert.tbs_certificate.validity.not_after = utc(978307200);
    let signature = signer.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = x509_cert::der::asn1::BitString::from_bytes(signature.as_ref()).unwrap();
    let expired = cert.to_der().unwrap();
    fs::write(info.cert_der_path, &expired).unwrap();
    fs::write(info.cert_pem_path, der_to_pem(&expired)).unwrap();
    let state = inspect(dir.path()).unwrap();
    assert_eq!(state["key_protected"], true);
    assert_eq!(state["identity_valid"], false);
    assert!(MitmAuthority::load(dir.path(), &["owned.test".into()]).is_err());
    assert_eq!(revoke(dir.path(), &sha256_hex(&expired)).unwrap()["status"], "revoked");
}

fn marker(dir: &Path) -> io::Result<Option<Value>> {
    let path = dir.join(REVOKED_FILE);
    if !exists(&path)? { return Ok(None); }
    let doc: Value = serde_json::from_slice(&read_public(&path, 1024)?).map_err(|_| invalid())?;
    if doc["status"] != "revoked" { return Err(invalid()); }
    let hash = doc["revoked_sha256"].as_str().filter(|s| fingerprint(s));
    Ok(Some(json!({"status":"revoked", "revoked_sha256":hash})))
}

fn status(dir: &Path) -> io::Result<Value> {
    if let Some(doc) = marker(dir)? {
        for name in [CA_KEY_FILE, CA_DER_FILE, CA_PEM_FILE] {
            if exists(&dir.join(name))? { return Err(io::Error::other("incomplete CA cleanup")); }
        }
        return Ok(doc);
    }
    let path = dir.join(CA_DER_FILE);
    let key = dir.join(CA_KEY_FILE);
    if !exists(&path)? {
        if exists(&key)? || exists(&dir.join(CA_PEM_FILE))? { return Err(invalid()); }
        return Ok(json!({"status":"uninitialized"}));
    }
    let der = read_public(&path, CERT_LIMIT)?;
    let handle = if exists(&key)? { open_key(&key, false)? } else { None };
    let protected = handle.is_some();
    let valid = handle.is_some_and(|file| verified_key(file, &der).is_ok())
        && matching_pem(dir, &der).is_ok();
    Ok(json!({"status":"ready", "fingerprint_sha256":sha256_hex(&der),
              "key_protected":protected, "identity_valid":valid}))
}

pub(super) fn inspect(dir: &Path) -> io::Result<Value> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(json!({"status":"uninitialized"})),
        Err(e) => return Err(e),
        Ok(m) if !m.is_dir() => return Err(invalid()),
        Ok(_) => (),
    }
    let _lock = lock(dir)?;
    status(dir)
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub(super) fn revoke(dir: &Path, expected: &str) -> io::Result<Value> {
    if !fingerprint(expected) { return Err(invalid()); }
    let _lock = lock(dir)?;
    let der = dir.join(CA_DER_FILE);
    let key = dir.join(CA_KEY_FILE);
    let pem = dir.join(CA_PEM_FILE);
    let previous = marker(dir)?;
    let matches = if exists(&der)? {
        sha256_hex(&read_public(&der, CERT_LIMIT)?) == expected
    } else {
        previous.is_some() && !exists(&key)?
    };
    if !matches || previous.as_ref().is_some_and(|m| m["revoked_sha256"] != expected) {
        return Err(conflict());
    }
    // Publish the veto first. A partial cleanup must not allow another load.
    let doc = json!({"status":"revoked", "revoked_sha256":expected});
    if previous.is_none() {
        let mut file = fs::File::create_new(dir.join(REVOKED_FILE))?;
        serde_json::to_writer(&mut file, &doc)?;
        file.sync_all()?;
    }
    if let Ok(Some(mut file)) = open_key(&key, true) {
        let len = file.metadata()?.len().min(16 * 1024) as usize;
        let _ = file.write_all(&[0; 16 * 1024][..len]);
        let _ = file.sync_all();
    }
    remove(&key)?;
    remove(&pem)?;
    remove(&der)?;
    Ok(doc)
}

fn run(dir: &Path, raw: &[u8]) -> io::Result<Value> {
    if !dir.is_absolute() || raw.is_empty() || raw.len() > REQUEST_LIMIT { return Err(invalid()); }
    let req: Request = serde_json::from_slice(raw).map_err(|_| invalid())?;
    match req {
        Request::Status {} => inspect(dir),
        Request::Init { revoked_sha256 } => {
            let _lock = lock(dir)?;
            match (marker(dir)?, revoked_sha256) {
                (None, None) => (),
                (Some(doc), Some(s)) if fingerprint(&s) && doc["revoked_sha256"] == s => (),
                _ => return Err(conflict()),
            }
            init_locked(dir)?;
            status(dir)
        }
        Request::Revoke { fingerprint_sha256 } => revoke(dir, &fingerprint_sha256),
    }
}

/// Blocking management of a dedicated local directory. Never return paths or credentials.
pub fn manage_ca(dir: &Path, raw: &[u8]) -> Value {
    run(dir, raw).unwrap_or_else(|e| json!({"status":match e.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => "invalid",
        io::ErrorKind::AlreadyExists => "conflict",
        io::ErrorKind::WouldBlock => "busy",
        _ => "io",
    }}))
}
