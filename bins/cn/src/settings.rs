//! App preferences are never written back to the input profile.
use super::{profile_bytes, profile_dir, Format};
use cn_client::runtime_config::{compose_with_state, parse_settings, read_settings, RuntimeConfig, SETTINGS_LIMIT};
use cn_client::runtime_config::{settings_revision, SettingsFiles, SettingsLock};
use serde_json::{json, Value};
use std::{fs, io::{self, Read, Write}, path::{Path, PathBuf}};

pub(crate) mod preferences;

pub(crate) const NETWORK_KEYS: [&str; 3] = ["dns.enable", "dns.enhanced-mode", "sniffer.enable"];

// The controller never supplies a file path. Only the terminal's explicit
// local inputs may be used, and their revision must match the host's review.
#[cfg(not(target_os = "ios"))]
#[derive(clap::Args, Clone, Debug)]
pub(crate) struct NetworkFiles {
    /// Local profile matching the authenticated host, for Ctrl+E overrides.
    #[arg(long, requires_all = ["settings_file", "http_controller", "secret"])]
    profile: Option<PathBuf>,
    /// Local preferences file used by this host with --persist-mode.
    #[arg(long, requires = "profile")]
    settings_file: Option<PathBuf>,
    #[arg(long, requires = "profile")]
    global_settings_file: Option<PathBuf>,
    #[arg(long, requires = "profile")]
    state_dir: Option<PathBuf>,
    #[arg(long, requires = "profile", value_parser = ["clash", "surge", "singbox"])]
    format: Option<String>,
}

#[cfg(not(target_os = "ios"))]
pub(crate) struct NetworkEdit {
    args: SetArgs,
    pub(crate) next: Value,
}

#[cfg(not(target_os = "ios"))]
impl NetworkFiles {
    pub(crate) fn supplied(&self) -> bool { self.profile.is_some() && self.settings_file.is_some() }

    pub(crate) fn preview(&self, revision: &str, key: &str, value: Option<Value>) -> Result<NetworkEdit, &'static str> {
        if !NETWORK_KEYS.contains(&key) { return Err("不支持此设置"); }
        let input = Input {
            profile: self.profile.clone().ok_or("请指定 --profile")?,
            settings_file: self.settings_file.clone().ok_or("请指定 --settings-file")?,
            state_dir: self.state_dir.clone(), global_settings_file: self.global_settings_file.clone(),
            format: match self.format.as_deref() {
                Some("singbox") => Format::Singbox,
                Some("surge") => Format::Surge,
                _ => Format::Clash,
            },
        };
        let mut args = SetArgs { input, preview: true, expect_revision: Some(revision.into()), key: key.into(),
            inherit: value.is_none(), value: value.map(|v| v.to_string()) };
        let mut result = save(&args, None).map_err(|_| "无法预览，请核对本机文件与配置")?;
        if result["changed"] != true { return Err("设置未变化"); }
        args.preview = false;
        Ok(NetworkEdit { args, next: result["effective"][key].take() })
    }
}

#[cfg(not(target_os = "ios"))]
impl NetworkEdit {
    pub(crate) fn save(self) -> Result<String, &'static str> {
        let mut result = save(&self.args, None).map_err(|_| "未确认保存，请刷新并核对本机文件")?;
        let Value::String(revision) = result["revision"].take() else { return Err("保存未确认") };
        Ok(revision)
    }
}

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
    global_settings_file: Option<PathBuf>,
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
    global_settings_file: Option<PathBuf>,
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

pub(crate) fn load(format: Format, profile: &Path, state: &Path, settings: &SettingsFiles) -> Result<cn_ir::model::IrProfile, String> {
    match settings.read()? {
        Some(local) => Ok(candidate(format, profile, Some(state), &local)?.ir),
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
    let global = args.global_settings_file.as_deref().map(read_settings).transpose()?;
    Ok(candidate(args.format, &args.profile, args.state_dir.as_deref(), &layers(global.as_ref(), &settings))?.into_private_json())
}

fn local_or_empty(path: &Path) -> Result<Value, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(json!({})),
        _ => read_settings(path),
    }
}

fn layers<'a>(global: Option<&Value>, local: &'a Value) -> std::borrow::Cow<'a, Value> {
    let Some(global) = global else { return std::borrow::Cow::Borrowed(local) };
    let mut merged = global.clone();
    for (key, value) in local.as_object().expect("validated settings") {
        merged[key] = value.clone();
    }
    std::borrow::Cow::Owned(merged)
}

fn revision_for(format: &str, bytes: &[u8], global: Option<&Value>, local: &Value) -> String {
    match global {
        Some(shared) => settings_revision(format, bytes, &json!([shared, local])),
        None => settings_revision(format, bytes, local),
    }
}

impl Input {
    fn global(&self) -> Result<Option<Value>, String> {
        self.global_settings_file.as_deref().map(read_settings).transpose()
    }

    fn report(&self, bytes: &[u8], local: &Value, key: Option<&str>) -> Result<Value, String> {
        let global = self.global()?;
        let config = self.compose(bytes, &layers(global.as_ref(), local))?;
        let format = self.format.config_name();
        let mut report = config.settings_report(format, bytes, local, key)?;
        if let Some(shared) = &global {
            report["revision"] = revision_for(format, bytes, global.as_ref(), local).into();
            for (name, entry) in report["settings"].as_object_mut().ok_or("invalid report")? {
                if local.get(name).is_none() && shared.get(name).is_some() {
                    entry["source"] = "global".into();
                }
            }
        }
        Ok(report)
    }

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
    input.report(&bytes, &local, args.key.as_deref())
}

pub(crate) fn set(args: SetArgs) -> Result<Value, String> {
    save(&args, None)
}

use cn_dataplane::{controller::{ModeStore, ModeStoreError}, runtime::ProxyRuntime};
use cn_ir::model::RoutingMode;

pub(crate) fn mode_store(format: Format, profile: &Path, state: &Path, files: &SettingsFiles)
    -> io::Result<std::sync::Arc<dyn ModeStore>> {
    let settings = files.local.as_deref().ok_or_else(|| io::Error::other("missing settings"))?;
    if !fs::symlink_metadata(settings)?.is_file() || fs::canonicalize(settings)? == fs::canonicalize(profile)? {
        return Err(io::Error::other("expected separate regular settings file"));
    }
    Ok(std::sync::Arc::new(Input {
        format, profile: profile.to_owned(), settings_file: settings.to_owned(), state_dir: Some(state.to_owned()),
        global_settings_file: files.global.clone(),
    }))
}

impl std::fmt::Debug for Input {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("ModeStore") }
}

impl ModeStore for Input {
    fn query(&self) -> Result<Value, ModeStoreError> {
        let bytes = profile_bytes(&self.profile).map_err(|_| ModeStoreError::Unavailable)?;
        let local = read_settings(&self.settings_file).map_err(|_| ModeStoreError::Unavailable)?;
        let mut report = self.report(&bytes, &local, None).map_err(|_| ModeStoreError::Unavailable)?;
        let mut entries = report["settings"].take();
        report["settings"] = json!({"mode":entries["mode"].take()});
        let mut network = json!({});
        for key in NETWORK_KEYS { network[key] = entries[key].take(); }
        report["network_settings"] = network;
        Ok(report)
    }

    fn commit(&self, runtime: &ProxyRuntime, mode: RoutingMode, revision: String)
        -> Result<Value, ModeStoreError> {
        let args = SetArgs {
            input: Input { format: self.format, profile: self.profile.clone(),
                global_settings_file: self.global_settings_file.clone(),
                settings_file: self.settings_file.clone(), state_dir: self.state_dir.clone() },
            preview: false, expect_revision: Some(revision), key: "mode".into(),
            value: Some(json!(mode).to_string()), inherit: false,
        };
        save(&args, Some((runtime, mode))).map_err(|error| match error.as_str() {
            "settings conflict: not saved" | "settings busy" => ModeStoreError::Conflict,
            _ => ModeStoreError::Unavailable,
        })
    }
}

const CONFLICT: &str = "settings conflict: not saved";

// Resolve the parent independently of the leaf: a first import has no file yet.
fn destination(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    Ok(fs::canonicalize(profile_dir(path))?.join(name))
}

fn profile_record(path: &Path, source: &Path) -> bool {
    if path.parent() != source.parent() { return false; }
    let (Some(name), Some(profile)) = (path.file_name(), source.file_name()) else { return false; };
    let name = name.as_encoded_bytes();
    let profile = profile.as_encoded_bytes();
    let same = |a: &[u8], b: &[u8]| if cfg!(any(windows, target_os = "macos")) { a.eq_ignore_ascii_case(b) } else { a == b };
    name.len() > profile.len() && same(&name[..profile.len()], profile)
        && [b".sync.json".as_slice(), b".bak"].iter().any(|suffix| same(&name[profile.len()..], suffix))
}

// The subscription, global defaults and writable settings can live on
// different volumes. Matching paths and bytes do not identify those volumes.
#[derive(PartialEq)]
struct InputDirectories {
    local: [u64; 2],
    source: [u64; 2],
    global: Option<[u64; 2]>,
}

impl InputDirectories {
    fn capture(path: &Path, source: &Path, shared: Option<&Path>) -> io::Result<Self> {
        let local = crate::parent_id(path)?;
        let origin = if source.parent() == path.parent() { local } else { crate::parent_id(source)? };
        let global = match shared {
            None => None,
            Some(p) if p.parent() == path.parent() => Some(local),
            Some(p) if p.parent() == source.parent() => Some(origin),
            Some(p) => Some(crate::parent_id(p)?),
        };
        Ok(Self { local, source: origin, global })
    }
}

struct Edit<'a> {
    input: &'a Input,
    source: PathBuf,
    path: PathBuf,
    directories: InputDirectories,
    existing: bool,
    original: Value,
    bytes: Vec<u8>,
    global: Option<Value>,
    global_path: Option<PathBuf>,
    _lock: SettingsLock,
    _global_lock: Option<SettingsLock>,
}

impl<'a> Edit<'a> {
    fn open(input: &'a Input) -> Result<Self, String> {
        let source = fs::canonicalize(&input.profile).map_err(|_| "cannot open profile")?;
        let path = destination(&input.settings_file).map_err(|_| "invalid settings path")?;
        // Profile sync places both records beside the user-supplied path, which
        // can itself be an alias. Neither name is available for a settings file.
        if profile_record(&path, &source) || profile_record(&path, &destination(&input.profile).map_err(|_| CONFLICT)?) {
            return Err("settings must be separate from the profile checkpoint and backup".into());
        }
        if path == source || fs::canonicalize(&path).is_ok_and(|p| p == source) {
            return Err("settings must be separate from the subscription".into());
        }
        let global_path = input.global_settings_file.as_deref().map(fs::canonicalize).transpose()
            .map_err(|_| "cannot open global settings")?;
        let directories = InputDirectories::capture(&path, &source, global_path.as_deref())
            .map_err(|_| "invalid settings directory")?;
        let global_lock = if let Some(shared) = &global_path {
            if *shared == source || *shared == path || fs::canonicalize(&path).is_ok_and(|p| p == *shared) {
                return Err("global settings must use a separate file".into());
            }
            Some(cn_client::runtime_config::lock_settings(shared, Some(&source))?)
        } else { None };
        let lock = cn_client::runtime_config::lock_settings(&path, Some(&source))?;
        let existing = path.try_exists().map_err(|_| "cannot inspect settings")?;
        let original = local_or_empty(&path)?;
        let bytes = profile_bytes(&input.profile)?;
        let global = input.global()?;
        Ok(Self { input, source, path, directories, existing, original, bytes, global, global_path, _lock: lock, _global_lock: global_lock })
    }

    fn revision(&self, local: &Value) -> String {
        revision_for(self.input.format.config_name(), &self.bytes, self.global.as_ref(), local)
    }

    fn compose(&self, local: &Value) -> Result<RuntimeConfig, String> {
        self.input.compose(&self.bytes, &layers(self.global.as_ref(), local))
    }

    fn check_locations(&self) -> Result<(), String> {
        if destination(&self.input.settings_file).map_err(|_| CONFLICT)? != self.path
            || fs::canonicalize(&self.input.profile).map_err(|_| CONFLICT)? != self.source
            || self.input.global_settings_file.as_deref().map(fs::canonicalize).transpose().map_err(|_| CONFLICT)? != self.global_path
            || InputDirectories::capture(&self.path, &self.source, self.global_path.as_deref()).map_err(|_| CONFLICT)? != self.directories {
            return Err(CONFLICT.into());
        }
        Ok(())
    }

    fn check(&self) -> Result<(), String> {
        self.check_locations()?;
        if self.path.try_exists().map_err(|_| "cannot inspect settings")? != self.existing
            || profile_bytes(&self.input.profile)? != self.bytes
            || local_or_empty(&self.path)? != self.original || self.input.global()? != self.global {
            return Err(CONFLICT.into());
        }
        Ok(())
    }

    fn publish(&self, local: &Value) -> Result<(), String> {
        let data = serde_json::to_vec(local).map_err(|_| "invalid settings")?;
        if data.len() > SETTINGS_LIMIT { return Err("settings too large".into()); }
        let mut tmp = tempfile::NamedTempFile::new_in(profile_dir(&self.path)).map_err(|_| "cannot stage settings")?;
        tmp.write_all(&data).and_then(|_| tmp.as_file().sync_all()).map_err(|_| "cannot write settings")?;
        self.check()?;
        if self.existing {
            tmp.persist(&self.path).map_err(|_| "cannot replace settings")?;
        } else {
            tmp.persist_noclobber(&self.path).map_err(|_| "settings changed")?;
        }
        self.check_locations().map_err(|_| "settings replaced; input location changed")?;
        let saved = read_settings(&self.input.settings_file).map_err(|_| "settings replaced; readback failed")?;
        if &saved != local { return Err("settings replaced; readback mismatch".into()); }
        Ok(())
    }
}

fn save(args: &SetArgs, apply: Option<(&ProxyRuntime, RoutingMode)>) -> Result<Value, String> {
    let edit = Edit::open(&args.input)?;
    if apply.is_some() && !edit.existing { return Err(CONFLICT.into()); }
    let revision = edit.revision(&edit.original);
    if args.expect_revision.as_ref().is_some_and(|token| token != &revision) {
        return Err("settings conflict: not saved".into());
    }
    let mut local = edit.original.clone();
    let map = local.as_object_mut().ok_or("invalid settings")?;
    if args.inherit {
        if map.remove(&args.key).is_none() {
            return Err("no override for this setting".into());
        }
    } else {
        let value = cn_client::runtime_config::parse_setting_value(&args.key, args.value.as_deref().ok_or("missing setting value")?)
            .map_err(|_| "use a JSON value or --inherit")?;
        map.insert(args.key.clone(), value);
    }
    let result = edit.compose(&local)?;
    if apply.is_some_and(|(_, mode)| result.ir.mode != mode) { return Err("invalid candidate mode".into()); }
    if args.preview {
        let before = edit.compose(&edit.original)?;
        edit.check()?;
        return Ok(json!({"status":"preview", "key":args.key, "revision":revision,
            "changed":edit.original != local, "inherited":args.inherit, "before":before.effective,
            "effective":result.effective, "runtime_revision":result.revision(), "applied":false}));
    }
    edit.publish(&local)?;
    if let Some((runtime, mode)) = apply {
        runtime.set_routing_mode(mode);
        let actual = runtime.routing_mode();
        return Ok(json!({"status":"saved", "mode":actual, "applied":actual == mode,
            "revision":edit.revision(&local)}));
    }
    Ok(json!({"status":"saved", "key":args.key, "inherited":args.inherit,
              "revision":edit.revision(&local),
              "runtime_revision":result.revision(), "effective":result.effective, "applied":false}))
}

#[cfg(all(test, unix))]
#[test]
fn pending_settings_edit_does_not_publish_into_a_detached_directory() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let input = Input { profile: root.join("profile.yaml"), format: Format::Clash,
        settings_file: root.join("active/local.json"), global_settings_file: None, state_dir: None };
    fs::write(&input.profile, "rules: ['MATCH,REJECT']\n").unwrap();
    for name in ["first", "second"] {
        fs::create_dir(root.join(name)).unwrap();
        fs::write(root.join(name).join("local.json"), "{}").unwrap();
    }
    let link = root.join("active");
    symlink("first", &link).unwrap();
    let edit = Edit::open(&input).unwrap();
    fs::remove_file(&link).unwrap();
    symlink("second", &link).unwrap();
    let next = json!({"mode":"direct"});
    assert_eq!(edit.publish(&next).unwrap_err(), CONFLICT);
    assert_eq!(fs::read(root.join("first/local.json")).unwrap(), b"{}");
    assert_eq!(fs::read(&input.settings_file).unwrap(), b"{}");
    drop(edit);
    Edit::open(&input).unwrap().publish(&next).unwrap();
    assert_eq!(read_settings(&input.settings_file).unwrap(), next);
    assert_eq!(fs::read(root.join("first/local.json")).unwrap(), b"{}");
}
