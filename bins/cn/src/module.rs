//! `cn module`: inspect Surge `.sgmodule` / Egern module files and apply them to a profile.
use crate::{load_cached, profile_dir, read_profile, Format};
use cn_ir::{
    export::export_clash_yaml,
    modules::{apply, parse, ModuleOverlay},
};
use ring::digest::{Context, SHA256};
use serde_json::{json, Value};
use std::{collections::{BTreeMap, HashSet}, fs, io::{Read, Write}, path::PathBuf};

#[derive(clap::Subcommand)]
pub enum Action {
    /// Read one local library operation as JSON on stdin. Changes require a reviewed revision.
    Library {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        profile: PathBuf,
        /// Confirm the same operation on the same source and library.
        #[arg(long)]
        expect_revision: Option<String>,
        /// Authorize one HTTPS remote_add or remote_update request from stdin.
        #[arg(long, conflicts_with = "output")]
        allow_remote: bool,
        /// New private output file, only for a confirmed render.
        #[arg(long, requires = "expect_revision")]
        output: Option<PathBuf>,
    },
    /// Show what a module would change: rules, hosts, MITM hostnames, and deferred sections.
    Inspect {
        #[arg(long)]
        module: PathBuf,
        /// Override a declared module argument (`name=value`); may repeat.
        #[arg(long = "arg", value_name = "NAME=VALUE")]
        args: Vec<String>,
    },
    /// Apply modules to a profile and print or save the effective Clash YAML.
    Apply {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, value_enum, default_value = "clash")]
        format: Format,
        /// Module files in priority order (later wins); may repeat.
        #[arg(long = "module", required = true)]
        modules: Vec<PathBuf>,
        #[arg(long = "arg", value_name = "NAME=VALUE")]
        args: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
        /// Report precedence conflicts without writing or printing a runtime profile.
        #[arg(long, conflicts_with = "output")]
        preview: bool,
        /// Only emit the exact result reviewed with --preview.
        #[arg(long, conflicts_with = "preview")]
        expect_revision: Option<String>,
    },
}

fn arguments(raw: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut result = BTreeMap::new();
    for pair in raw {
        let (key, value) = pair.split_once('=').ok_or("--arg expects NAME=VALUE")?;
        let key = key.trim();
        if key.is_empty() { return Err("--arg expects NAME=VALUE".into()); }
        if result.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err("duplicate module argument".into());
        }
    }
    Ok(result)
}

fn field(hash: &mut Context, bytes: &[u8]) {
    hash.update(&(bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn load(path: &PathBuf, args: &BTreeMap<String, String>, hash: Option<&mut Context>) -> Result<ModuleOverlay, String> {
    let mut text = String::new();
    fs::File::open(path).and_then(|f| f.take(1024 * 1024 + 1).read_to_string(&mut text))
        .map_err(|_| "cannot read module")?;
    if let Some(hash) = hash {
        field(hash, text.as_bytes());
    }
    parse(&text, args).map_err(|e| e.to_string())
}

fn summary(overlay: &ModuleOverlay) -> Value {
    json!({
        "format": overlay.format,
        "name": overlay.name,
        "description": overlay.description,
        "arguments": overlay.arguments,
        "rules": overlay.rules.iter().map(|r| r.to_clash_line()).collect::<Vec<_>>(),
        "hosts": overlay.hosts,
        "mitm_hostnames": overlay.mitm_hostnames,
        "deferred": overlay.deferred,
    })
}

pub fn run(action: Action) -> Result<Option<Value>, String> {
    match action {
        Action::Library { state_dir, profile, expect_revision, allow_remote, output } => {
            use cn_client::module_library::{remote_request, request, REQUEST_LIMIT};
            let mut input = Vec::new();
            std::io::stdin().lock().take(REQUEST_LIMIT as u64 + 1).read_to_end(&mut input)
                .map_err(|_| "cannot read module request")?;
            if output.is_some() && serde_json::from_slice::<Value>(&input).ok()
                .is_none_or(|value| value["op"] != "render") { return Err("output requires render".into()); }
            let handle = if allow_remote { remote_request } else { request };
            let response = handle(&state_dir, &crate::profile_bytes(&profile)?, &input, expect_revision.as_deref())
                .map_err(|e| format!("module library: {e:?}"))?;
            if let Some(document) = response.profile {
                let path = output.ok_or("confirmed render requires a new output file")?;
                let mut tmp = tempfile::NamedTempFile::new_in(profile_dir(&path)).map_err(|_| "cannot stage effective profile")?;
                tmp.write_all(document.as_bytes()).and_then(|_| tmp.as_file().sync_all())
                    .map_err(|_| "cannot write effective profile")?;
                tmp.persist_noclobber(path).map_err(|_| "choose a new output path; existing files cannot be replaced")?;
            }
            Ok(Some(response.report))
        }
        Action::Inspect { module, args } => {
            let overlay = load(&module, &arguments(&args)?, None)?;
            Ok(Some(summary(&overlay)))
        }
        Action::Apply {
            profile,
            format,
            modules,
            args,
            state_dir,
            output,
            preview,
            expect_revision,
        } => {
            let args = arguments(&args)?;
            let mut review = (preview || expect_revision.is_some()).then(|| {
                let mut hash = Context::new(&SHA256);
                hash.update(b"cn-module-review-v1");
                field(&mut hash, format.config_name().as_bytes());
                hash.update(&(args.len() as u64).to_be_bytes());
                for (key, value) in &args {
                    field(&mut hash, key.as_bytes());
                    field(&mut hash, value.as_bytes());
                }
                hash
            });
            let overlays = modules
                .iter()
                .map(|m| load(m, &args, review.as_mut()))
                .collect::<Result<Vec<_>, _>>()?;
            let state = state_dir
                .as_deref()
                .unwrap_or(profile_dir(&profile))
                .to_path_buf();
            let source = read_profile(&profile)?;
            let mut ir = load_cached(format, &source, &profile, &state)?;
            let mut conflicts = Vec::new();
            if preview {
                let mut hosts: HashSet<&str> = ir.dns.hosts.keys().map(String::as_str).collect();
                let mut rules = HashSet::new();
                rules.extend(ir.rules.iter().map(|rule| rule.selector_line()));
                for (index, overlay) in overlays.iter().enumerate() {
                    let host_count = overlay.hosts.keys().filter(|k| !hosts.insert(k.as_str())).count();
                    let rule_count = overlay.rules.iter().filter(|r| !rules.insert(r.selector_line())).count();
                    conflicts.push(json!({"module":index + 1, "host_overrides":host_count,
                        "duplicate_rule_selectors":rule_count, "deferred":overlay.deferred}));
                }
            }
            apply(&mut ir, &overlays).map_err(|e| e.to_string())?;
            let rendered = if matches!(format, Format::Clash) {
                let mut edits = json!({});
                if overlays.iter().any(|o| !o.rules.is_empty()) {
                    edits["rules"] = Value::Array(ir.rules.iter().map(|r| Value::String(r.to_clash_line())).collect());
                }
                if overlays.iter().any(|o| !o.hosts.is_empty()) {
                    edits["hosts"] = json!(ir.dns.hosts);
                }
                cn_ir::overrides::render_clash(&source, &edits).map_err(|_| "cannot render module overlays")?
            } else {
                export_clash_yaml(&ir).map_err(|e| e.to_string())?
            };
            if rendered.len() > cn_client::MAX_PROFILE_BYTES || cn_ir::clash::import_clash_cached(&rendered, &state)
                .map_err(|_| "cannot validate effective profile")? != ir {
                return Err("cannot apply modules without changing unrelated settings".into());
            }
            if let Some(mut hash) = review {
                field(&mut hash, source.as_bytes());
                field(&mut hash, rendered.as_bytes());
                use std::fmt::Write as _;
                let mut revision = String::with_capacity(64);
                for byte in hash.finish().as_ref() {
                    write!(revision, "{byte:02x}").unwrap();
                }
                if expect_revision.as_ref().is_some_and(|expected| expected != &revision) {
                    return Err("module review changed; preview again".into());
                }
                if preview {
                    return Ok(Some(json!({"status":"preview", "revision": revision, "modules":overlays.len(),
                    "rules":ir.rules.len(), "hosts":ir.dns.hosts.len(), "precedence":conflicts})));
                }
            }
            let deferred: BTreeMap<String, usize> = overlays
                .iter()
                .flat_map(|o| o.deferred.clone())
                .fold(BTreeMap::new(), |mut acc, (k, v)| {
                    *acc.entry(k).or_insert(0) += v;
                    acc
                });
            match output {
                Some(path) => {
                    let dir = profile_dir(&path);
                    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| "cannot stage effective profile")?;
                    tmp.write_all(rendered.as_bytes()).and_then(|_| tmp.as_file().sync_all())
                        .map_err(|_| "cannot write effective profile")?;
                    tmp.persist_noclobber(&path).map_err(|_| "choose a new output path; existing files cannot be replaced")?;
                    Ok(Some(json!({
                        "modules": overlays.len(),
                        "rules": ir.rules.len(),
                        "hosts": ir.dns.hosts.len(),
                        "deferred": deferred,
                    })))
                }
                None => {
                    print!("{rendered}");
                    Ok(None)
                }
            }
        }
    }
}
