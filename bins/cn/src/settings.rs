//! App preferences are never written back to the input profile.
use super::{profile_bytes, profile_dir, Format};
use cn_client::runtime_config::{compose_with_state, parse_settings, read_settings, RuntimeConfig, SETTINGS_LIMIT};
use serde_json::{json, Value};
use std::{fs, io::{self, Read, Write}, path::{Path, PathBuf}};

impl Format {
    pub(crate) fn config_name(self) -> &'static str {
        match self { Self::Clash => "clash", Self::Surge => "surge", Self::Singbox => "singbox" }
    }
}

#[derive(clap::Args)]
pub(crate) struct RuntimeArgs {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    #[arg(long, conflicts_with = "settings_file", required_unless_present = "settings_file")]
    settings_stdin: bool,
    #[arg(long)]
    settings_file: Option<PathBuf>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct SetArgs {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    #[arg(long)]
    settings_file: PathBuf,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// A dotted setting such as dns.ipv6, mode, or dns.nameserver.
    key: String,
    /// A typed JSON value. Omit with --inherit to remove the local setting.
    #[arg(required_unless_present = "inherit", conflicts_with = "inherit")]
    value: Option<String>,
    #[arg(long)]
    inherit: bool,
}

fn candidate(format: Format, profile: &Path, state: Option<&Path>, local: &Value) -> Result<RuntimeConfig, String> {
    let parent = profile_dir(profile);
    compose_with_state(format.config_name(), &profile_bytes(profile)?, local, Some(parent), Some(state.unwrap_or(parent)))
}

pub(crate) fn load(format: Format, profile: &Path, state: &Path, settings: Option<&Path>) -> Result<cn_ir::model::IrProfile, String> {
    match settings {
        Some(path) => Ok(candidate(format, profile, Some(state), &read_settings(path)?)?.ir),
        None => super::load_cached(format, &super::read_profile(profile)?, profile, state),
    }
}

pub(crate) fn render(args: RuntimeArgs) -> Result<Value, String> {
    let settings = if args.settings_stdin {
        let mut buf = Vec::new();
        io::stdin().lock().take(SETTINGS_LIMIT as u64 + 1).read_to_end(&mut buf).map_err(|_| "cannot read settings")?;
        parse_settings(&buf)?
    } else {
        read_settings(args.settings_file.as_deref().ok_or("missing settings file")?)?
    };
    Ok(candidate(args.format, &args.profile, args.state_dir.as_deref(), &settings)?.into_private_json())
}

pub(crate) fn set(args: SetArgs) -> Result<Value, String> {
    let source = fs::canonicalize(&args.profile).map_err(|_| "cannot open profile")?;
    let dir = fs::canonicalize(profile_dir(&args.settings_file)).map_err(|_| "invalid settings directory")?;
    let path = dir.join(args.settings_file.file_name().ok_or("invalid settings path")?);
    if path == source || fs::canonicalize(&path).is_ok_and(|p| p == source) {
        return Err("settings must be separate from the subscription".into());
    }
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock_path = PathBuf::from(lock_name);
    if lock_path == source || fs::symlink_metadata(&lock_path).is_ok_and(|m| !m.is_file()) {
        return Err("invalid settings lock".into());
    }
    let lock = fs::OpenOptions::new().create(true).read(true).write(true).truncate(false)
        .open(lock_path).map_err(|_| "cannot open settings lock")?;
    fs2::FileExt::try_lock_exclusive(&lock).map_err(|_| "settings busy")?;
    let existing = path.try_exists().map_err(|_| "cannot inspect settings")?;
    let mut local = if existing { read_settings(&path)? } else { json!({}) };
    let map = local.as_object_mut().ok_or("invalid settings")?;
    if args.inherit {
        if map.remove(&args.key).is_none() {
            return Err("no override for this setting".into());
        }
    } else {
        let value = serde_json::from_str(args.value.as_deref().ok_or("missing setting value")?)
            .map_err(|_| "use a JSON value or --inherit")?;
        map.insert(args.key.clone(), value);
    }
    let result = candidate(args.format, &args.profile, args.state_dir.as_deref(), &local)?;
    let data = serde_json::to_vec(&local).map_err(|_| "invalid settings")?;
    if data.len() > SETTINGS_LIMIT { return Err("settings too large".into()); }
    let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|_| "cannot stage settings")?;
    tmp.write_all(&data).and_then(|_| tmp.as_file().sync_all()).map_err(|_| "cannot write settings")?;
    if existing {
        tmp.persist(&path).map_err(|_| "cannot replace settings")?;
    } else {
        tmp.persist_noclobber(&path).map_err(|_| "settings changed")?;
    }
    Ok(json!({"status":"saved", "key":args.key, "inherited":args.inherit,
              "runtime_revision":result.revision(), "effective":result.effective, "applied":false}))
}
