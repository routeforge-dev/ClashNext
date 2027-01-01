mod dashboard;
mod desktop;
mod dns;
mod listener;
mod pins;
mod profile;
mod service;
mod system_proxy;
mod tun_service;
mod tun_client;

use cn_dataplane::{runtime::ProxyRuntime, Limits, MixedServer};
use std::{env, error::Error, fs, io, net::SocketAddr, os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf}, sync::Arc};
use tokio::signal::unix::{signal, SignalKind};

const USAGE: &str =
    "clashnext-linux [--profile PATH | --managed-dir DIR --managed-revision SHA256] [--listen 127.0.0.1:PORT] [--headless] [--dark]\nclashnext-linux --node-convert [--dark]";

fn bind_history(runtime: &ProxyRuntime, dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    // The shared store checks ownership, permissions and file type even for an existing directory.
    runtime.enable_traffic_history(dir)
}

fn enable_history(runtime: &ProxyRuntime, tun_uid: Option<u32>) {
    let absolute = |key| env::var_os(key).map(PathBuf::from).filter(|p| p.is_absolute());
    let dir = match tun_uid {
        // DynamicUser + ProtectHome: never ask the desktop for a path or share another UID's totals.
        Some(uid) => absolute("STATE_DIRECTORY").map(|root| root.join(uid.to_string())),
        None => absolute("XDG_STATE_HOME")
            .or_else(|| absolute("HOME").map(|home| home.join(".local/state")))
            .map(|root| root.join("clashnext-traffic")),
    };
    if !dir.is_some_and(|path| bind_history(runtime, &path).is_ok()) {
        eprintln!("流量历史不可用，仅统计本次会话。");
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    if env::args_os().len() == 2 {
        match env::args_os().nth(1).as_deref().and_then(|arg| arg.to_str()) {
            Some("--tun-worker") => return tun_service::serve().map_err(Into::into),
            Some("--tun-cleanup") => return tun_service::cleanup().map_err(Into::into),
            _ => ()
        }
    }
    let mut path = None;
    let mut managed_dir = None;
    let mut reviewed = None;
    let mut explicit: Option<SocketAddr> = None;
    let mut headless = false;
    let mut convert = false;
    let mut dark = false;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--headless") => headless = true,
            Some("--node-convert") => convert = true,
            Some("--dark") => dark = true,
            Some("--profile") => path = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            Some("--managed-dir") => managed_dir = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            Some("--managed-revision") => reviewed = Some(args.next().ok_or(USAGE)?.into_string().map_err(|_| USAGE)?),
            Some("--listen") => explicit = Some(args.next().ok_or(USAGE)?.to_str().ok_or(USAGE)?.parse()?),
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => return Err(USAGE.into()),
        }
    }
    // A local conversion must work even if profile loading or listener startup cannot.
    if convert {
        if headless || path.is_some() || managed_dir.is_some() || reviewed.is_some() || explicit.is_some() {
            return Err(USAGE.into());
        }
        return dashboard::convert_nodes(dark).map_err(Into::into);
    }
    let mut managed = None;
    let (format, bytes, scope) = match (managed_dir, reviewed, path.as_deref()) {
        (Some(dir), Some(revision), None) => {
            let (document, bytes) = profile::Managed::open(&dir, revision)?;
            managed = Some(document);
            ("clash", bytes, pins::Scope::open(pins::Kind::Managed, Some(&dir.join("profile.yaml")))?)
        }
        (None, None, Some(path)) => {
            let scope = pins::Scope::open(pins::Kind::File, Some(path))?;
            (profile::format(path), scope.read_source()?, scope)
        }
        (None, None, None) => ("clash", profile::DEFAULT.to_vec(), pins::Scope::open(pins::Kind::Builtin, None)?),
        _ => return Err(USAGE.into()),
    };
    let settings = dns::Settings::load()?;
    let (config, ir) = settings.compose(format, &bytes)?;
    let addr = listener::target(explicit, config.port);
    if !addr.ip().is_loopback() { return Err(USAGE.into()); }
    if !headless && ir.allow_lan {
        // No listener, checkpoint or substitute policy before explicit confirmation.
        return dashboard::recover_lan(settings, (format, Arc::new(bytes)), dark).map_err(Into::into);
    }
    let mut pins = pins::Pins::load(Arc::new(scope), &ir)?;
    // A stale desktop proxy may still target this exact port. Recover before
    // binding it, not when the first frame of the window is constructed.
    let recovery = (!headless).then(|| system_proxy::default_journal()
        .and_then(|path| system_proxy::release(&system_proxy::SystemRunner, &path)));
    let executor = tokio::runtime::Runtime::new()?;
    let (runtime, server, bind_error) = executor.block_on(async {
        let runtime = if headless {
            ProxyRuntime::from_profile(&ir).map_err(|_| io::Error::other(
                if ir.allow_lan { dns::LAN_BLOCKED } else { "Unsupported runtime profile" }))?
        } else {
            dns::local_runtime(&ir).map_err(io::Error::other)?
        };
        if pins.blocked() {
            if headless { return Err(io::Error::other(pins::INVALID)); }
            return Ok((runtime, None, None));
        }
        if let Err(error) = pins.restore(&runtime) {
            if headless { return Err(io::Error::other(error)); }
            // Show recovery controls without exposing a partially restored listener.
            return Ok((dns::local_runtime(&ir).map_err(io::Error::other)?, None, None));
        }
        pins.check_current().map_err(io::Error::other)?;
        if recovery.as_ref().is_some_and(Result::is_err) {
            return Ok((runtime, None, None));
        }
        match MixedServer::bind_runtime(addr, Arc::clone(&runtime), Limits::default()).await {
            Ok(server) => Ok((runtime, Some(server), None)),
            Err(error) if headless => Err(error),
            Err(error) => Ok((runtime, None, Some(error.to_string()))),
        }
    })?;
    if let Some(document) = managed.as_ref().filter(|_| server.is_some()) {
        // The managed revision and checkpoint always attest to the reviewed source.
        document.checkpoint(&profile::parse(format, &bytes)?)?;
    }
    enable_history(&runtime, None);
    if let Some(recovered) = recovery {
        let listener = listener::Listener::new(&executor, server, explicit, bind_error)?;
        dashboard::run(runtime, listener, path, (format, Arc::new(bytes)), dark, managed, settings, config, pins, recovered)?;
    } else {
        executor.block_on(async {
            let mut term = signal(SignalKind::terminate())?;
            let mut interrupt = signal(SignalKind::interrupt())?;
            let sample = runtime.snapshot_v2_typed(false);
            // Only startup fields belong in the journal; omit profile and session details.
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": sample.schema_version,
                    "capabilities": sample.capabilities,
                    "origin": sample.origin,
                    "mode": sample.mode,
                    "traffic_history_persisted": sample.traffic.daily.is_some_and(|daily| daily.persisted),
                    "takeover": sample.takeover,
                })
            );
            server.ok_or_else(|| io::Error::other(pins::INVALID))?
                .serve(async move {
                    tokio::select! { _ = term.recv() => {}, _ = interrupt.recv() => {} }
                })
                .await
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    #[tokio::test]
    async fn history_refuses_redirected_or_shared_storage_without_changing_permissions() {
        let ir = profile::parse("clash", profile::DEFAULT).unwrap();
        let runtime = ProxyRuntime::from_profile(&ir).unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("clashnext-traffic");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let alias = root.path().join("alias");
        symlink(&dir, &alias).unwrap();
        assert!(bind_history(&runtime, &alias).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind_history(&runtime, &dir).is_err());
        assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o755);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let own = root.path().join("state/clashnext-traffic");
        bind_history(&runtime, &own).unwrap();
        assert_eq!(own.metadata().unwrap().mode() & 0o777, 0o700);
        assert!(runtime.snapshot_v2_typed(false).traffic.daily.unwrap().persisted);
    }
}
