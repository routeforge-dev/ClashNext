//! Explicit subscription refresh. Hosts own the runtime and scheduling policy.
use cn_ir::{
    model::{ProxyProviderKind, ProxyProviderSpec},
    providers::{self, Cache, LIMIT},
};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Default, Serialize, Deserialize)]
pub struct Metadata {
    pub fetched_at: u64,
    pub node_count: usize,
    pub sha256: String,
    source_sha256: String,
    etag: Option<String>,
    last_modified: Option<String>,
    pub subscription_userinfo: BTreeMap<String, u64>,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
impl Metadata {
    pub fn age(&self) -> u64 {
        now().saturating_sub(self.fetched_at)
    }
    pub fn current_for(&self, spec: &ProxyProviderSpec) -> bool {
        let time = now();
        self.fetched_at != 0 && self.fetched_at <= time && self.source_sha256 == providers::fingerprint(spec)
            && self.subscription_userinfo.get("expire").is_none_or(|t| *t == 0 || *t > time)
            && (spec.interval_secs == 0 || time - self.fetched_at < spec.interval_secs)
    }
    pub fn load(state: &Path, name: &str, spec: &ProxyProviderSpec) -> Option<Self> {
        providers::validate(name, spec).ok()?;
        let dir = state.join("providers");
        let meta: Self = serde_json::from_reader(
            fs::File::open(dir.join(format!("{name}.json")))
                .ok()?
                .take(65536),
        )
        .ok()?;
        (meta.source_sha256 == providers::fingerprint(spec)
            && dir.join(format!("{name}.yaml")).is_file())
        .then_some(meta)
    }
}
fn atomic(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name))?;
    Ok(())
}
fn userinfo(raw: &str) -> BTreeMap<String, u64> {
    raw.split(';')
        .filter_map(|part| {
            let (key, v) = part.split_once('=')?;
            let k = key.trim();
            if !matches!(k, "upload" | "download" | "total" | "expire") {
                return None;
            }
            Some((k.to_owned(), v.trim().parse().ok()?))
        })
        .collect()
}

pub fn redacted_source(spec: &ProxyProviderSpec) -> String {
    spec.url
        .as_deref()
        .and_then(|s| reqwest::Url::parse(s).ok())
        .and_then(|url| {
            url.host_str()
                .map(|host| format!("{}://{host}/…", url.scheme()))
        })
        .unwrap_or_else(|| "file".to_owned())
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Network,
    Timeout,
    Http,
    File,
    TooLarge,
    InvalidPayload,
    Storage,
}

#[derive(Serialize, Deserialize)]
pub struct RefreshFailure {
    pub kind: FailureKind,
    pub at: u64,
    source_sha256: String,
}

impl RefreshFailure {
    pub fn matches(&self, meta: &Metadata) -> bool {
        self.source_sha256 == meta.source_sha256
    }
}

fn transport(error: reqwest::Error) -> FailureKind {
    if error.is_timeout() {
        FailureKind::Timeout
    } else {
        FailureKind::Network
    }
}

/// A validated private address is not permission to issue a request. The
/// host must supply the exact reviewed digest again for each download.
#[cfg(feature = "remote-modules")]
pub struct DownloadPlan {
    url: reqwest::Url,
    revision: String,
}

#[cfg(feature = "remote-modules")]
impl DownloadPlan {
    pub fn review(bytes: &[u8]) -> Result<Self, &'static str> {
        let invalid = "expected one private HTTPS subscription address";
        let raw = std::str::from_utf8(bytes).map_err(|_| invalid)?.trim_end_matches(['\r','\n']);
        let url = crate::module_library::remote::subscription_endpoint(raw).map_err(|_| invalid)?;
        let revision = hex::encode(digest(&SHA256, bytes));
        Ok(Self { url, revision })
    }

    pub fn revision(&self) -> &str { &self.revision }

    pub async fn fetch(&self, approved: &str) -> Result<String, &'static str> {
        if approved != self.revision { return Err("subscription address changed or not approved"); }
        tokio::time::timeout(Duration::from_secs(20), crate::module_library::remote::download(&self.url, true))
            .await.map_err(|_| "subscription request timed out")?.map(|v| v.text).map_err(|_| "private subscription unavailable or expired")
    }
}

/// Never propagate HTTP errors: reqwest diagnostics may include subscription credentials.
pub async fn update(
    state: &Path,
    base: &Path,
    name: &str,
    spec: &ProxyProviderSpec,
) -> Result<Metadata, &'static str> {
    commit_update(state, name, spec, fetch(base, spec), || true).await
}

/// Reviewed terminal refresh: never follow HTTP redirects or infer network
/// permission from an imported file. Re-check the source before publishing.
#[cfg(feature = "remote-modules")]
pub async fn refresh_reviewed(
    state: &Path, name: &str, spec: &ProxyProviderSpec,
    local: impl FnOnce(&Path) -> Option<Vec<u8>>, current: impl Fn() -> bool,
) -> Result<Metadata, &'static str> {
    let fetch = async {
        let mut meta = Metadata { source_sha256: providers::fingerprint(spec), ..Default::default() };
        let bytes = match spec.kind {
            ProxyProviderKind::File => {
                let path = Path::new(spec.path.as_deref().ok_or(FailureKind::File)?);
                if !path.file_name().is_some_and(|name| path.as_os_str() == name) { return Err(FailureKind::File); }
                local(&state.join(path)).ok_or(FailureKind::File)?
            }
            ProxyProviderKind::Http => {
                let raw = spec.url.as_deref().ok_or(FailureKind::Http)?;
                let url = crate::module_library::remote::subscription_endpoint(raw).map_err(|_| FailureKind::Http)?;
                let reply = tokio::time::timeout(Duration::from_secs(20), crate::module_library::remote::download(&url, true))
                    .await.map_err(|_| FailureKind::Timeout)?.map_err(|_| FailureKind::Network)?;
                meta.subscription_userinfo = userinfo(&reply.usage);
                reply.text.into_bytes()
            }
        };
        checked_payload(spec, meta, bytes)
    };
    commit_update(state, name, spec, fetch, current).await
}

async fn commit_update(
    state: &Path, name: &str, spec: &ProxyProviderSpec,
    fetch: impl std::future::Future<Output=Result<(Metadata, String), FailureKind>>, current: impl Fn() -> bool,
) -> Result<Metadata, &'static str> {
    providers::validate(name, spec).map_err(|_| "invalid provider")?;
    if !current() { return Err("profile changed before refresh"); }
    let dir = state.join("providers");
    fs::create_dir_all(&dir).map_err(|_| "cannot create provider directory")?;
    // Claim the provider before fetching so a slow response cannot replace a newer one.
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(format!("{name}.lock")))
        .map_err(|_| "cannot open provider lock")?;
    fs2::FileExt::try_lock_exclusive(&lock).map_err(|error| {
        if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() {
            "provider refresh already in progress"
        } else {
            "cannot lock provider cache"
        }
    })?;
    let result = fetch.await;
    if !current() { return Err("profile changed during refresh"); }
    let failure = format!("{name}.error");
    let result = result.and_then(|(meta, cache)| {
        publish(&dir, name, &failure, &meta, &cache).map_err(|_| FailureKind::Storage)?;
        Ok(meta)
    });
    match result {
        Ok(meta) => Ok(meta),
        Err(kind) => {
            let record = RefreshFailure {
                kind,
                at: now(),
                source_sha256: providers::fingerprint(spec),
            };
            let bytes = serde_json::to_vec(&record).map_err(|_| "cannot encode provider failure")?;
            atomic(&dir, &failure, &bytes).map_err(|_| "cannot record provider failure")?;
            Err(match kind {
                FailureKind::Network => "provider request failed",
                FailureKind::Timeout => "provider request timed out",
                FailureKind::Http => "provider HTTP error",
                FailureKind::File => "cannot read provider file",
                FailureKind::TooLarge => "provider exceeds 8 MiB",
                FailureKind::InvalidPayload => "invalid provider payload",
                FailureKind::Storage => "cannot write provider cache",
            })
        }
    }
}

async fn fetch(base: &Path, spec: &ProxyProviderSpec) -> Result<(Metadata, String), FailureKind> {
    let mut meta = Metadata {
        source_sha256: providers::fingerprint(spec),
        ..Default::default()
    };
    let mut bytes = Vec::new();
    match spec.kind {
        ProxyProviderKind::Http => {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::limited(3))
                .referer(false)
                .no_proxy()
                .build()
                .map_err(transport)?;
            let mut response = client
                .get(spec.url.as_deref().expect("validated HTTP provider"))
                .send()
                .await
                .map_err(transport)?;
            if !response.status().is_success() {
                return Err(FailureKind::Http);
            }
            let header = |key: &str| {
                response
                    .headers()
                    .get(key)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            meta.etag = header("etag");
            meta.last_modified = header("last-modified");
            meta.subscription_userinfo =
                userinfo(&header("subscription-userinfo").unwrap_or_default());
            while let Some(chunk) = response.chunk().await.map_err(transport)? {
                if bytes.len() + chunk.len() > LIMIT {
                    return Err(FailureKind::TooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
        }
        ProxyProviderKind::File => {
            let path = spec.path.as_deref().expect("validated file provider");
            let file = fs::File::open(base.join(path)).map_err(|_| FailureKind::File)?;
            if !file.metadata().is_ok_and(|m| m.is_file()) {
                return Err(FailureKind::File);
            }
            file.take(LIMIT as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| FailureKind::File)?;
            if bytes.len() > LIMIT {
                return Err(FailureKind::TooLarge);
            }
        }
    }
    checked_payload(spec, meta, bytes)
}

fn checked_payload(spec: &ProxyProviderSpec, mut meta: Metadata, bytes: Vec<u8>) -> Result<(Metadata, String), FailureKind> {
    if bytes.len() > LIMIT { return Err(FailureKind::TooLarge); }
    meta.sha256 = hex::encode(digest(&SHA256, &bytes).as_ref());
    let payload = String::from_utf8(bytes).map_err(|_| FailureKind::InvalidPayload)?;
    meta.node_count = providers::parse(spec, &payload)
        .map_err(|_| FailureKind::InvalidPayload)?
        .len();
    meta.fetched_at = now();
    let cache = Cache::encode(spec, payload).map_err(|_| FailureKind::Storage)?;
    Ok((meta, cache))
}

fn publish(
    dir: &Path,
    name: &str,
    failure: &str,
    meta: &Metadata,
    cache: &str,
) -> std::io::Result<()> {
    let json = format!("{name}.json");
    let previous = match fs::File::open(dir.join(&json)) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(65537).read_to_end(&mut bytes)?;
            if bytes.len() > 65536 {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            Some(bytes)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    match fs::remove_file(dir.join(failure)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Commit the offline reader's payload last: a failed refresh never replaces it.
    atomic(dir, &json, &serde_json::to_vec(meta)?)?;
    if let Err(error) = atomic(dir, &format!("{name}.yaml"), cache.as_bytes()) {
        match previous {
            Some(bytes) => atomic(dir, &json, &bytes)?,
            None => fs::remove_file(dir.join(json))?,
        }
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_url() {
        let spec:ProxyProviderSpec=serde_json::from_value(serde_json::json!({"type":"http","url":"https://user:pwd@example.org:443/secret?token=private#fragment"})).unwrap();
        assert_eq!(redacted_source(&spec), "https://example.org/…");
        assert!(!serde_json::to_string(&spec).unwrap().contains("secret"));
        assert!(!format!("{spec:?}").contains("private"));
    }

    #[test]
    fn subscription_userinfo_ignores_unknown_and_malformed_values() {
        let values = userinfo(
            " upload = 10; download=20; total=40; expire=1700000000; quota=9; total=-1; invalid",
        );
        assert_eq!(values.len(), 4);
        assert_eq!(values["upload"], 10);
        assert_eq!(values["download"], 20);
        assert_eq!(values["total"], 40);
        assert_eq!(values["expire"], 1700000000);
    }
}
