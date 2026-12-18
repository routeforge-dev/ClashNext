use clap::{Args, Subcommand};
use cn_sync::{
    backend::{RemoteVault, S3Client, WebDavAuth, WebDavClient},
    profile::{self, Action, Settings, Status},
};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum Command<T: Args> {
    Push(Connection<T>),
    Pull(Connection<T>),
    Status(Connection<T>),
}

#[derive(Args)]
pub(crate) struct Connection<T: Args> {
    #[arg(long)]
    profile: PathBuf,
    /// Additional trusted CA certificate in DER format.
    #[arg(long)]
    tls_ca_cert: Option<PathBuf>,
    #[command(flatten)]
    provider: T,
}

#[derive(Args)]
pub(crate) struct Webdav {
    /// HTTPS object URL without credentials, query or fragment.
    #[arg(long)]
    target: String,
    #[arg(long)]
    username: String,
}

#[derive(Args)]
pub(crate) struct S3 {
    /// S3 origin, defaults to the regional AWS endpoint.
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long)]
    region: String,
    #[arg(long)]
    bucket: String,
    #[arg(long)]
    key: String,
    #[arg(long)]
    path_style: bool,
}

fn secret(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("set {name} in the environment"))
}

pub(crate) trait Provider {
    fn open(self, roots: rustls::RootCertStore)
        -> Result<(Box<dyn RemoteVault>, Settings), String>;
}

impl Provider for Webdav {
    fn open(
        self,
        roots: rustls::RootCertStore,
    ) -> Result<(Box<dyn RemoteVault>, Settings), String> {
        let auth = WebDavAuth::basic(&self.username, &secret("CN_WEBDAV_PASSWORD")?)
            .map_err(|e| e.to_string())?;
        let client =
            WebDavClient::with_roots(&self.target, Some(auth), roots).map_err(|e| e.to_string())?;
        Ok((
            Box::new(client),
            Settings {
                provider: "webdav".into(),
                path: self.target,
                enabled: true,
                credential_ref: "env:CN_WEBDAV_PASSWORD".into(),
            },
        ))
    }
}

impl Provider for S3 {
    fn open(
        self,
        roots: rustls::RootCertStore,
    ) -> Result<(Box<dyn RemoteVault>, Settings), String> {
        let endpoint = self
            .endpoint
            .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", self.region));
        let client = S3Client::with_roots(
            &endpoint,
            &self.region,
            &self.bucket,
            &self.key,
            self.path_style,
            secret("AWS_ACCESS_KEY_ID")?,
            secret("AWS_SECRET_ACCESS_KEY")?,
            roots,
        )
        .map_err(|e| e.to_string())?;
        let path = format!("{endpoint}/{}/{}", self.bucket, self.key);
        Ok((
            Box::new(client),
            Settings {
                provider: "s3".into(),
                path,
                enabled: true,
                credential_ref: "env:AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY".into(),
            },
        ))
    }
}

pub(crate) fn run<T: Provider + Args>(cmd: Command<T>) -> Result<Value, String> {
    let (action, connection) = match cmd {
        Command::Push(c) => (Action::Push, c),
        Command::Pull(c) => (Action::Pull, c),
        Command::Status(c) => (Action::Status, c),
    };
    let password = secret("CN_SYNC_PASSWORD")?;
    let roots = super::load_root_store(connection.tls_ca_cert.as_deref())?;
    let (remote, settings) = connection.provider.open(roots)?;
    let status = profile::sync(
        &*remote,
        &connection.profile,
        settings,
        password.as_bytes(),
        action,
    )
    .map_err(|e| e.to_string())?;
    if status == Status::Conflict && action != Action::Status {
        return Err(
            "sync conflict: local profile preserved; review any .remote-*.yaml copy before pulling"
                .into(),
        );
    }
    Ok(json!({"status":status}))
}
