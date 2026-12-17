//! App preferences are never written back to the input profile.
use super::{profile_bytes, profile_dir, Format};
use cn_client::runtime_config::{compose_with_state, parse_settings, read_settings, RuntimeConfig, SETTINGS_LIMIT};
use cn_client::runtime_config::{settings_revision, SETTING_KEYS};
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
pub(crate) struct GetArgs {
    #[command(flatten)]
    input: Input,
    key: Option<String>,
}

#[derive(clap::Args)]
struct Input {
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    #[arg(long)]
    settings_file: PathBuf,
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct SetArgs {
    #[command(flatten)]
    input: Input,
    #[arg(long)]
    preview: bool,
    #[arg(long)]
    expect_revision: Option<String>,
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

fn local_or_empty(path: &Path) -> Result<Value, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(json!({})),
        _ => read_settings(path),
    }
}

impl Input {
    fn compose(&self, bytes: &[u8], local: &Value) -> Result<RuntimeConfig, String> {
        let parent = profile_dir(&self.profile);
        compose_with_state(self.format.config_name(), bytes, local, Some(parent),
                           Some(self.state_dir.as_deref().unwrap_or(parent)))
    }
}

pub(crate) fn get(args: GetArgs) -> Result<Value, String> {
    let input = args.input;
    let bytes = profile_bytes(&input.profile)?;
    let local = local_or_empty(&input.settings_file)?;
    let config = input.compose(&bytes, &local)?;
    let mut entries = json!({});
    for &key in SETTING_KEYS {
        if args.key.as_deref().is_some_and(|k| k != key) { continue; }
        let source = if local.get(key).is_some() { "local" } else { "inherited" };
        entries[key] = json!({"source":source});
        if let Some(value) = config.effective.get(key) { entries[key]["value"] = value.clone(); }
    }
    if entries == json!({}) { return Err("unsupported setting".into()); }
    Ok(json!({"settings":entries, "revision":settings_revision(input.format.config_name(), &bytes, &local),
              "runtime_revision":config.revision(), "applied":false}))
}

pub(crate) fn set(args: SetArgs) -> Result<Value, String> {
    let input = args.input;
    let source = fs::canonicalize(&input.profile).map_err(|_| "cannot open profile")?;
    let dir = fs::canonicalize(profile_dir(&input.settings_file)).map_err(|_| "invalid settings directory")?;
    let path = dir.join(input.settings_file.file_name().ok_or("invalid settings path")?);
    if path == source || fs::canonicalize(&path).is_ok_and(|p| p == source) {
        return Err("settings must be separate from the subscription".into());
    }
    let _lock = cn_client::runtime_config::lock_settings(&path, Some(&source))?;
    let existing = path.try_exists().map_err(|_| "cannot inspect settings")?;
    let original = local_or_empty(&path)?;
    let bytes = profile_bytes(&input.profile)?;
    let format = input.format.config_name();
    let revision = settings_revision(format, &bytes, &original);
    if args.expect_revision.as_ref().is_some_and(|token| token != &revision) {
        return Err("settings conflict: not saved".into());
    }
    let mut local = original.clone();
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
    let result = input.compose(&bytes, &local)?;
    if args.preview {
        let before = input.compose(&bytes, &original)?;
        return Ok(json!({"status":"preview", "key":args.key, "revision":revision,
            "changed":original != local, "inherited":args.inherit, "before":before.effective,
            "effective":result.effective, "runtime_revision":result.revision(), "applied":false}));
    }
    let data = serde_json::to_vec(&local).map_err(|_| "invalid settings")?;
    if data.len() > SETTINGS_LIMIT { return Err("settings too large".into()); }
    let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|_| "cannot stage settings")?;
    tmp.write_all(&data).and_then(|_| tmp.as_file().sync_all()).map_err(|_| "cannot write settings")?;
    if profile_bytes(&input.profile)? != bytes || local_or_empty(&path)? != original {
        return Err("settings conflict: not saved".into());
    }
    if existing {
        tmp.persist(&path).map_err(|_| "cannot replace settings")?;
    } else {
        tmp.persist_noclobber(&path).map_err(|_| "settings changed")?;
    }
    let saved = read_settings(&path).map_err(|_| "settings replaced; readback failed")?;
    if saved != local { return Err("settings replaced; readback mismatch".into()); }
    Ok(json!({"status":"saved", "key":args.key, "inherited":args.inherit,
              "revision":settings_revision(format, &bytes, &saved),
              "runtime_revision":result.revision(), "effective":result.effective, "applied":false}))
}
