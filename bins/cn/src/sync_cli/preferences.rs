//! Storage adapters for preference snapshots. Never open the profile's sync sidecar.
use super::{publish_document, read_document, secret, Provider, S3, Webdav};
use cn_client::runtime_config::portable::{Preferences, MAX_BYTES};
use cn_sync::backend::{Etag, RemoteVault, SyncError};
use ring::digest::{digest, SHA256};
use serde_json::json;
use std::{fs, io::ErrorKind, path::PathBuf};
use zeroize::Zeroizing;

const MAX_SEALED: usize = MAX_BYTES + cn_sync::MIN_VAULT_LEN;
const EXISTS: &str = "choose a new preference file; an existing file cannot be replaced";
const CHANGED: &str = "preference object changed; review again";

#[derive(clap::Subcommand)]
pub(crate) enum Destination {
    /// A new local .cns file for push, or an existing one for pull.
    File { #[arg(long)] target: PathBuf },
    /// A separate WebDAV object for the same selection on every push.
    Webdav(Network<Webdav>),
    /// A separate S3 object for the same selection on every push.
    S3(Network<S3>),
}

#[derive(clap::Args)]
pub(crate) struct Network<T: clap::Args> {
    #[arg(long)]
    tls_ca_cert: Option<PathBuf>,
    #[command(flatten)]
    provider: T,
}

enum Store {
    File(PathBuf),
    Remote(Box<dyn RemoteVault>),
}

pub(crate) struct Snapshot {
    store: Store,
    password: Zeroizing<String>,
    tag: Option<Etag>,
    pub identity: String,
    pub fingerprint: Option<String>,
    pub previous: Option<Preferences>,
}

fn sha(bytes: &[u8]) -> String { hex::encode(digest(&SHA256, bytes).as_ref()) }

fn connect<T: Provider + clap::Args>(args: Network<T>, scope: serde_json::Value)
    -> Result<(Store, serde_json::Value), String>
{
    let (roots, der) = crate::load_root_store_and_der(args.tls_ca_cert.as_deref())?;
    let (client, _) = args.provider.open(roots)?;
    Ok((Store::Remote(client), json!([scope, der.as_deref().map(sha)])))
}

impl Destination {
    pub fn read(self, push: bool) -> Result<Snapshot, String> {
        let password = Zeroizing::new(secret("CN_SYNC_PASSWORD")?);
        if password.len() > cn_sync::MAX_PASSWORD_LEN { return Err("invalid vault password length".into()); }
        let (store, scope) = match self {
            Self::File { target } => {
                if !target.extension().is_some_and(|s| s.eq_ignore_ascii_case("cns")) {
                    return Err("expected a .cns preference file".into());
                }
                let dir = fs::canonicalize(crate::profile_dir(&target)).map_err(|_| "invalid preference directory")?;
                let path = dir.join(target.file_name().ok_or("invalid target")?);
                let scope = json!(["file", sha(path.as_os_str().as_encoded_bytes())]);
                (Store::File(path), scope)
            }
            Self::Webdav(args) => {
                let scope = json!(["webdav", args.provider.target, args.provider.username]);
                connect(args, scope)?
            }
            Self::S3(args) => {
                let p = &args.provider;
                let scope = json!(["s3", p.endpoint, p.region, p.bucket, p.key, p.path_style, secret("AWS_ACCESS_KEY_ID")?]);
                connect(args, scope)?
            }
        };
        let (sealed, tag) = match &store {
            Store::File(path) if push => match fs::symlink_metadata(path) {
                Err(e) if e.kind() == ErrorKind::NotFound => (None, None),
                _ => return Err(EXISTS.into()),
            },
            Store::File(path) => (Some(read_document(path, MAX_SEALED as u64)?), None),
            Store::Remote(client) => match client.get().map_err(|e| e.to_string())? {
                Some((data, tag)) => (Some(Zeroizing::new(data)), Some(tag)),
                None => (None, None),
            },
        };
        if !push && sealed.is_none() { return Err("preference object does not exist".into()); }
        let previous = if let Some(data) = &sealed {
            if data.len() > MAX_SEALED { return Err("preference object too large".into()); }
            let clear = Zeroizing::new(cn_sync::decrypt(data, password.as_bytes()).map_err(|e| e.to_string())?);
            Some(Preferences::decode(&clear)?)
        } else { None };
        let identity = sha(json!([scope, tag.as_ref().map(|t| sha(t.as_bytes()))]).to_string().as_bytes());
        Ok(Snapshot { store, password, tag, identity, previous, fingerprint: sealed.as_ref().map(|v| sha(v)) })
    }
}

impl Snapshot {
    pub fn upload(self, selected: &Preferences, check: impl FnOnce() -> Result<(), String>) -> Result<String, String> {
        let data = Zeroizing::new(selected.encode()?);
        let sealed = cn_sync::encrypt(&data, self.password.as_bytes()).map_err(|e| e.to_string())?;
        check()?;
        match self.store {
            Store::File(path) => publish_document(&path, &sealed)?,
            Store::Remote(client) => {
                // Reconcile a lost acknowledgement only for the exact bytes we sent.
                let tag = match client.put(&sealed, self.tag.clone()) {
                    Ok(tag) => tag,
                    Err(SyncError::Conflict) => {
                        let Some((winner, tag)) = client.get().map_err(|e| e.to_string())? else { return Err(CHANGED.into()) };
                        if winner != sealed { return Err(CHANGED.into()); }
                        tag
                    }
                    Err(err) => return Err(err.to_string()),
                };
                if self.tag.as_ref() == Some(&tag) { return Err(SyncError::Unversioned.to_string()); }
            }
        }
        Ok(sha(&sealed))
    }
}
