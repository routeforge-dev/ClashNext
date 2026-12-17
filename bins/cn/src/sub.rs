use super::{profile_dir, read_profile, Format};
use clap::Subcommand;
use cn_client::providers::{redacted_source, update, Metadata};
use cn_dataplane::runtime::ProxyRuntime;
use cn_ir::model::ProxyProviderSpec;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Subcommand)]
pub(crate) enum Action {
    /// Fetch subscriptions directly and atomically replace validated caches.
    Update {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, value_enum, default_value = "clash")]
        format: Format,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Report cached subscription counts, age and usage without contacting providers.
    List {
        #[arg(long)]
        state_dir: PathBuf,
    },
}

fn report(name: &str, meta: &Metadata) -> Value {
    json!({"name":name,"node_count":meta.node_count,"age_secs":meta.age(),"fetched_at":meta.fetched_at,"sha256":meta.sha256,"subscription_userinfo":meta.subscription_userinfo})
}

fn list(state: &Path) -> Result<Value, String> {
    let dir = state.join("providers");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(json!({"providers":[]})),
        Err(_) => return Err("cannot list provider cache".into()),
    };
    let mut rows = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|_| "cannot list provider cache")?;
        let path = entry.path();
        if !entry.file_type().is_ok_and(|t| t.is_file())
            || path.extension().and_then(|s| s.to_str()) != Some("json")
            || !path.with_extension("yaml").is_file()
        {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid provider name")?;
        let file = fs::File::open(&path).map_err(|_| "cannot read provider metadata")?;
        let meta =
            serde_json::from_reader(file.take(65536)).map_err(|_| "invalid provider metadata")?;
        rows.insert(name.to_owned(), report(name, &meta));
    }
    Ok(json!({"providers":rows.into_values().collect::<Vec<_>>() }))
}

pub(crate) fn run(action: Action) -> Result<Value, String> {
    match action {
        Action::List { state_dir } => list(&state_dir),
        Action::Update {
            profile,
            format,
            provider,
            state_dir,
        } => {
            let text = read_profile(&profile)?;
            let base = profile_dir(&profile);
            let ir = match format {
                Format::Clash => cn_ir::clash::import_clash_yaml(&text),
                Format::Surge => super::import_surge_with_base(&text, Some(base)).map(|p| p.0),
                Format::Singbox => {
                    return Err("subscription providers require Clash or Surge".into())
                }
            }
            .map_err(|e| e.to_string())?;
            if provider
                .as_ref()
                .is_some_and(|name| !ir.proxy_providers.contains_key(name))
            {
                return Err("unknown proxy provider".into());
            }
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let mut rows = Vec::new();
            for (name, spec) in &ir.proxy_providers {
                if provider.as_ref().is_some_and(|s| s != name) {
                    continue;
                }
                let source = redacted_source(spec);
                let meta = rt
                    .block_on(update(&state_dir, base, name, spec))
                    .map_err(|e| format!("{name} ({source}): {e}"))?;
                let mut row = report(name, &meta);
                row["source"] = json!(source);
                rows.push(row);
            }
            Ok(json!({"providers":rows}))
        }
    }
}

pub(crate) async fn follow(
    profile: PathBuf,
    format: Format,
    state: PathBuf,
    runtime: Arc<ProxyRuntime>,
    providers: BTreeMap<String, ProxyProviderSpec>,
    settings_file: Option<PathBuf>,
) {
    // Parsing and syncing caches must not stall the proxy's single-threaded reactor.
    let handle = tokio::runtime::Handle::current();
    let providers = Arc::new(providers);
    loop {
        let settings_file = settings_file.clone();
        let (profile, state, runtime, providers, handle) = (
            profile.clone(),
            state.clone(),
            runtime.clone(),
            providers.clone(),
            handle.clone(),
        );
        let result = tokio::task::spawn_blocking(move || -> Result<(), String> {
            let mut changed = false;
            for (name, spec) in providers.iter() {
                if spec.interval_secs == 0
                    || Metadata::load(&state, name, spec)
                        .is_some_and(|m| m.age() < spec.interval_secs)
                {
                    continue;
                }
                match handle.block_on(update(&state, profile_dir(&profile), name, spec)) {
                    Ok(_) => changed = true,
                    Err(e) => eprintln!("cn: {name} ({}): {e}", redacted_source(spec)),
                }
            }
            if changed {
                let ir = super::settings::load(format, &profile, &state, settings_file.as_deref())?;
                runtime.reload_profile(&ir).map_err(|e| e.to_string())?;
            }
            Ok(())
        })
        .await;
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("cn: subscription reload failed; keeping previous profile");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
