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

/// Never propagate HTTP errors: reqwest diagnostics may include subscription credentials.
pub async fn update(
    state: &Path,
    base: &Path,
    name: &str,
    spec: &ProxyProviderSpec,
) -> Result<Metadata, &'static str> {
    providers::validate(name, spec).map_err(|_| "invalid provider")?;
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
                .map_err(|_| "cannot initialize provider client")?;
            let mut response = client
                .get(spec.url.as_deref().ok_or("missing URL")?)
                .send()
                .await
                .map_err(|_| "provider request failed")?;
            if !response.status().is_success() {
                return Err("provider HTTP error");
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
            while let Some(chunk) = response.chunk().await.map_err(|_| "provider read failed")? {
                if bytes.len() + chunk.len() > LIMIT {
                    return Err("provider exceeds 8 MiB");
                }
                bytes.extend_from_slice(&chunk);
            }
        }
        ProxyProviderKind::File => {
            let file = fs::File::open(base.join(spec.path.as_deref().ok_or("missing file path")?))
                .map_err(|_| "cannot open provider file")?;
            if !file.metadata().is_ok_and(|m| m.is_file()) {
                return Err("expected regular provider file");
            }
            file.take(LIMIT as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read provider file")?;
            if bytes.len() > LIMIT {
                return Err("provider exceeds 8 MiB");
            }
        }
    }
    meta.sha256 = hex::encode(digest(&SHA256, &bytes).as_ref());
    let payload = String::from_utf8(bytes).map_err(|_| "invalid provider encoding")?;
    meta.node_count = providers::parse(spec, &payload)
        .map_err(|_| "invalid provider payload")?
        .len();
    meta.fetched_at = now();
    let cache = Cache::encode(spec, payload).map_err(|_| "cannot encode provider")?;
    let metadata = serde_json::to_vec(&meta).map_err(|_| "cannot encode metadata")?;
    let dir = state.join("providers");
    fs::create_dir_all(&dir).map_err(|_| "cannot create provider directory")?;
    atomic(&dir, &format!("{name}.yaml"), cache.as_bytes())
        .map_err(|_| "cannot write provider cache")?;
    atomic(&dir, &format!("{name}.json"), &metadata)
        .map_err(|_| "cannot write provider metadata")?;
    Ok(meta)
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
