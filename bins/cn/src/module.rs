//! `cn module`: inspect Surge `.sgmodule` / Egern module files and apply them to a profile.
use crate::{load_cached, profile_dir, read_profile, Format};
use cn_ir::{
    export::export_clash_yaml,
    modules::{apply, parse, ModuleOverlay},
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};

#[derive(clap::Subcommand)]
pub enum Action {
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
    },
}

fn arguments(raw: &[String]) -> Result<BTreeMap<String, String>, String> {
    raw.iter()
        .map(|pair| {
            pair.split_once('=')
                .map(|(k, v)| (k.trim().to_owned(), v.to_owned()))
                .filter(|(k, _)| !k.is_empty())
                .ok_or_else(|| "--arg expects NAME=VALUE".to_string())
        })
        .collect()
}

fn load(path: &PathBuf, args: &BTreeMap<String, String>) -> Result<ModuleOverlay, String> {
    let text = fs::read_to_string(path).map_err(|_| "cannot read module".to_string())?;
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
        Action::Inspect { module, args } => {
            let overlay = load(&module, &arguments(&args)?)?;
            Ok(Some(summary(&overlay)))
        }
        Action::Apply {
            profile,
            format,
            modules,
            args,
            state_dir,
            output,
        } => {
            let args = arguments(&args)?;
            let overlays = modules
                .iter()
                .map(|m| load(m, &args))
                .collect::<Result<Vec<_>, _>>()?;
            let state = state_dir
                .as_deref()
                .unwrap_or(profile_dir(&profile))
                .to_path_buf();
            let mut ir = load_cached(format, &read_profile(&profile)?, &profile, &state)?;
            apply(&mut ir, &overlays).map_err(|e| e.to_string())?;
            let rendered = export_clash_yaml(&ir).map_err(|e| e.to_string())?;
            let deferred: BTreeMap<String, usize> = overlays
                .iter()
                .flat_map(|o| o.deferred.clone())
                .fold(BTreeMap::new(), |mut acc, (k, v)| {
                    *acc.entry(k).or_insert(0) += v;
                    acc
                });
            match output {
                Some(path) => {
                    fs::write(&path, rendered.as_bytes())
                        .map_err(|_| "cannot write effective profile".to_string())?;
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
