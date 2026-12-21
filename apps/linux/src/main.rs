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
use std::{env, error::Error, io, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::signal::unix::{signal, SignalKind};

const USAGE: &str =
    "clashnext-linux [--profile PATH | --managed-dir DIR --managed-revision SHA256] [--listen 127.0.0.1:PORT] [--headless] [--dark]";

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
    let mut dark = false;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--headless") => headless = true,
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
    if headless {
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
                    "takeover": sample.takeover,
                })
            );
            server.ok_or_else(|| io::Error::other(pins::INVALID))?
                .serve(async move {
                    tokio::select! { _ = term.recv() => {}, _ = interrupt.recv() => {} }
                })
                .await
        })?;
    } else {
        let listener = listener::Listener::new(&executor, server, explicit, bind_error)?;
        dashboard::run(runtime, listener, path, (format, Arc::new(bytes)), dark, managed, settings, config, pins)?;
    }
    Ok(())
}
