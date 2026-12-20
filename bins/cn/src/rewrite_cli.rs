//! Offline review shares the same ordered compilation path as proxy startup.
use cn_ir::rewrite::{parse_rewrite_module, CompiledRewritePlan, RewritePlan};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs::File, io::{self, Read}, path::{Path, PathBuf}};

#[derive(clap::Subcommand)]
pub enum Action {
    /// Compile the modules and report rule counts without printing rule data.
    Inspect(Inputs),
    /// Test one absolute HTTP(S) URL from stdin without sending any traffic.
    Test(Inputs),
}

#[derive(clap::Args)]
pub struct Inputs {
    /// Local Surge or Egern module, repeatable. Later modules take priority.
    #[arg(long = "module", required = true, value_name = "FILE")]
    modules: Vec<PathBuf>,
    /// Required root for file-backed Map Local responses.
    #[arg(long, value_name = "DIR")]
    map_local_dir: Option<PathBuf>,
}

pub fn load(files: &[PathBuf], root: Option<&Path>) -> Result<CompiledRewritePlan, String> {
    let mut plans = Vec::with_capacity(files.len());
    let args = BTreeMap::new();
    for (i, path) in files.iter().enumerate() {
        let mut text = String::new();
        File::open(path)
            .and_then(|f| f.take(1024 * 1024 + 1).read_to_string(&mut text))
            .map_err(|_| format!("cannot read rewrite module {}", i + 1))?;
        plans.push(parse_rewrite_module(&text, &args)
            .map_err(|e| format!("invalid rewrite module {}: {}", i + 1, e.reason))?);
    }
    let plan = if plans.len() == 1 { plans.pop().unwrap() } else { RewritePlan::merge_ordered(&plans) };
    CompiledRewritePlan::compile(&plan, root).map_err(|e| format!("invalid rewrite plan: {}", e.reason))
}

pub fn run(action: Action) -> Result<Value, String> {
    let test = matches!(action, Action::Test(_));
    let (Action::Inspect(input) | Action::Test(input)) = action;
    let plan = load(&input.modules, input.map_local_dir.as_deref())?;
    let mut report = json!({"status":"ok", "origin":"offline_profile", "applied":false,
        "modules":input.modules.len(), "counts":plan.rule_counts()});
    if test {
        let mut line = String::new();
        io::stdin().lock().take(8195).read_to_string(&mut line).map_err(|_| "cannot read URL")?;
        let target = line.strip_suffix("\r\n").or_else(|| line.strip_suffix('\n')).unwrap_or(&line);
        report["match"] = plan.preview_url(target).ok_or("expected one HTTP(S) URL without credentials, up to 8192 bytes")?;
    }
    Ok(report)
}
