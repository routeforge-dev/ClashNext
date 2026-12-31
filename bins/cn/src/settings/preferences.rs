//! Offline preference edits use the same locks, validation and readback as profile set.
use super::{Edit, Input};
use crate::sync_cli::preferences::Destination;
use cn_client::runtime_config::{portable::{Preferences, KEYS}, settings_revision};
use serde_json::{json, Value};

#[derive(Clone, Copy, clap::ValueEnum)]
enum Direction { Push, Pull }

#[derive(clap::Args)]
pub(crate) struct Args {
    direction: Direction,
    #[command(flatten)]
    input: Input,
    /// Explicit keys, comma-separated. No implicit selection or inheritance.
    #[arg(long, required = true, value_delimiter = ',', value_parser = clap::builder::PossibleValuesParser::new(KEYS.iter().copied()))]
    select: Vec<String>,
    /// Show the proposed change without saving or uploading anything.
    #[arg(long, required_unless_present = "expect_revision", conflicts_with = "expect_revision")]
    preview: bool,
    /// Confirm the exact selection, local inputs, account, destination and encrypted version reviewed.
    #[arg(long)]
    expect_revision: Option<String>,
    #[command(subcommand)]
    destination: Destination,
}

pub(crate) fn run(mut args: Args) -> Result<Value, String> {
    let push = matches!(args.direction, Direction::Push);
    args.select.sort_unstable();
    if args.select.len() > KEYS.len() || args.select.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("select each preference once".into());
    }
    // Do not hold the live mode store's lock across the provider GET.
    let snapshot = args.destination.read(push)?;
    let edit = Edit::open(&args.input)?;
    let prior = snapshot.previous.as_ref().map(Preferences::values);
    let selected = if push {
        if let Some(previous) = prior {
            let keys = previous.as_object().expect("validated preferences");
            if keys.len() != args.select.len() || args.select.iter().any(|key| !keys.contains_key(key)) {
                return Err("preference selection changed; choose a new object".into());
            }
        }
        Preferences::select(&edit.original, &args.select)?
    } else {
        Preferences::select(prior.ok_or("preference object does not exist")?, &args.select)?
    };
    let mut local = std::borrow::Cow::Borrowed(&edit.original);
    if !push {
        for key in &args.select {
            if edit.original.get(key) != selected.values().get(key) {
                local.to_mut()[key] = selected.values()[key].clone();
            }
        }
    }
    let changed = if push { prior != Some(selected.values()) } else { *local != edit.original };
    let composed = edit.compose(&local)?;
    let candidate = composed.revision();
    let location = |p: &std::path::Path| hex::encode(ring::digest::digest(&ring::digest::SHA256, p.as_os_str().as_encoded_bytes()));
    let binding = json!([push, location(&edit.source), location(&edit.path),
        edit.directories.source, edit.directories.local, edit.directories.global,
        args.input.global_settings_file.as_deref().map(location), edit.global_path.as_deref().map(location), edit.existing,
        edit.revision(&edit.original), candidate, selected.values(), snapshot.identity, snapshot.fingerprint]);
    let review = settings_revision("portable-preferences-v1", &[], &binding);
    if args.preview {
        let mut before = json!({});
        let mut sources = json!({});
        if push {
            if let Some(previous) = prior { before = previous.clone(); }
        } else {
            let effective = if changed { edit.compose(&edit.original)?.effective } else { composed.effective };
            for key in &args.select {
                before[key] = effective[key].clone();
                sources[key] = Value::from(if edit.original.get(key).is_some() { "local" }
                    else if edit.global.as_ref().is_some_and(|g| g.get(key).is_some()) { "global" }
                    else { "inherited" });
            }
        }
        snapshot.check_directory()?;
        edit.check()?;
        return Ok(json!({"status":"preview", "revision":review, "before":before, "sources":sources,
            "selected":selected.values(), "changed":changed, "vault_sha256":snapshot.fingerprint, "applied":false}));
    }
    if args.expect_revision.as_deref() != Some(&review) {
        return Err("preference review changed; preview again".into());
    }
    snapshot.check_directory()?;
    let (status, fingerprint) = if !changed {
        edit.check()?;
        ("unchanged", snapshot.fingerprint)
    } else if push {
        let written = snapshot.upload(&selected, || edit.check())?;
        // The settings locks do not cover external editors or a provider refresh.
        // A valid remote receipt describes the snapshot, not subsequent local edits.
        edit.check().map_err(|_| "preference snapshot written but local inputs changed or are unavailable; preview again")?;
        ("pushed", Some(written))
    } else {
        edit.publish(&local)?;
        ("saved", snapshot.fingerprint)
    };
    Ok(json!({"status":status, "revision":edit.revision(&local), "vault_sha256":fingerprint,
        "selected":selected.values(), "runtime_revision":candidate, "applied":false}))
}
