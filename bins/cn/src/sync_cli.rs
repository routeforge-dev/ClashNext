use clap::{Args, Subcommand};
use cn_sync::{
    backend::{RemoteVault, S3Client, WebDavAuth, WebDavClient},
    profile::{self, Action, Settings, Status},
};
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) mod preferences;

#[derive(Subcommand)]
pub(crate) enum Document {
    /// Encrypt a portable Clash YAML profile to a new .cns file. No baseline is written.
    Push {
        #[command(flatten)]
        paths: DocumentPaths,
        /// Refuse to back up a different version than the one reviewed.
        #[arg(long)]
        expected: Option<String>,
    },
    /// Authenticate a .cns file and restore its original Clash YAML to a new file.
    Pull(DocumentPaths),
}

#[derive(Args)]
pub(crate) struct DocumentPaths {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long)]
    target: PathBuf,
}

pub(crate) fn read_document(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    // Refuse links and special files at open, not just in a path preflight.
    #[cfg(unix)]
    let file = {
        use rustix::fs::{open, Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        File::from(open(path, flags, Mode::empty()).map_err(|_| "cannot open source file")?)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        File::options().read(true).share_mode(1).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path).map_err(|_| "cannot open source file")?
    };
    #[cfg(not(any(unix, windows)))]
    let file = File::open(path).map_err(|_| "cannot open source file")?;
    let meta = file.metadata().map_err(|_| "cannot inspect source file")?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > limit {
        return Err("expected a regular file within the size limit".into());
    }
    let mut input = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(limit + 1).read_to_end(&mut input).map_err(|_| "cannot read source file")?;
    if input.len() as u64 != meta.len() {
        return Err("source file changed while reading".into());
    }
    Ok(input)
}

// tempfile uses mode 0600 on Unix. On Windows, explicitly protect the new
// document from permissive directory inheritance before the first byte is written.
#[cfg(windows)]
fn private_document(path: &Path) -> std::io::Result<File> {
    use std::{io, mem::size_of, os::windows::{ffi::OsStrExt, io::FromRawHandle}, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES},
        Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE},
    };
    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    if name[..name.len() - 1].contains(&0) { return Err(io::ErrorKind::InvalidInput.into()); }
    // Protected DACL, full access only for OWNER RIGHTS. Sharing deletion lets
    // persist_noclobber rename the still-open file without replacing another one.
    let acl: Vec<_> = "D:P(A;;FA;;;OW)\0".encode_utf16().collect();
    let mut sd = null_mut();
    // SAFETY: both inputs are NUL terminated, and CreateFileW consumes the
    // descriptor synchronously. Only a valid handle is transferred to File.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.as_ptr(), 1, &mut sd, null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let handle = CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_DELETE,
            &attrs, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut());
        let result = if handle == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) }
            else { Ok(File::from_raw_handle(handle)) };
        LocalFree(sd);
        result
    }
}

pub(crate) fn publish_document(path: &Path, data: &[u8], directory: [u64; 2]) -> Result<(), String> {
    let check = || crate::parent_id(path).ok() == Some(directory);
    if !check() { return Err("output directory changed; select it again".into()); }
    let mut builder = tempfile::Builder::new();
    builder.prefix(".cn-document-");
    #[cfg(windows)]
    let pending = builder.make_in(super::profile_dir(path), private_document);
    #[cfg(not(windows))]
    let pending = builder.tempfile_in(super::profile_dir(path));
    let mut pending = pending.map_err(|_| "cannot stage document output")?;
    pending.write_all(data).and_then(|_| pending.as_file().sync_all())
        .map_err(|_| "cannot write document output")?;
    if !check() { return Err("output directory changed; select it again".into()); }
    pending.persist_noclobber(path)
        .map_err(|_| "choose a new output file; existing files cannot be replaced")?;
    if !check() { return Err("document written but directory changed; check the destination".into()); }
    Ok(())
}

pub(crate) fn document(cmd: Document) -> Result<Value, String> {
    let (DocumentPaths { profile, target }, restore, expected) = match cmd {
        Document::Push { paths, expected } => (paths, false, expected),
        Document::Pull(paths) => (paths, true, None),
    };
    if !target.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("cns"))
        || !profile.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
    {
        return Err("expected a .cns target and .yaml or .yml profile".into());
    }
    let key = Zeroizing::new(secret("CN_SYNC_PASSWORD")?);
    let directory = crate::parent_id(if restore { &profile } else { &target }).map_err(|_| "invalid backup directory")?;
    let fingerprint = |bytes: &[u8]| hex::encode(digest(&SHA256, bytes).as_ref());
    let (status, profile_sha256, vault_sha256) = if restore {
        let vault = read_document(&target, super::MAX_PROFILE_BYTES + cn_sync::MIN_VAULT_LEN as u64)?;
        let data = profile::decrypt_backup(&vault, key.as_bytes()).map_err(|e| e.to_string())?;
        publish_document(&profile, &data, directory)?;
        ("pulled", fingerprint(&data), fingerprint(&vault))
    } else {
        let data = read_document(&profile, super::MAX_PROFILE_BYTES)?;
        let sha = fingerprint(&data);
        if expected.is_some_and(|previous| !previous.eq_ignore_ascii_case(&sha)) {
            return Err("reviewed profile changed".into());
        }
        let vault = profile::encrypt_backup(&data, key.as_bytes()).map_err(|e| e.to_string())?;
        publish_document(&target, &vault, directory)?;
        ("pushed", sha, fingerprint(&vault))
    };
    Ok(json!({"status":status, "profile_sha256":profile_sha256, "vault_sha256":vault_sha256}))
}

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
