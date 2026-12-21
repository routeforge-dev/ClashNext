//! Offline module review and authenticated control of an existing HTTP session.
use crate::live_cli::authenticated_http_request;
use cn_ir::rewrite::{parse_rewrite_module, CompiledRewritePlan, RewritePlan};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs::File, io::{self, Read}, path::{Path, PathBuf}};

#[derive(clap::Subcommand)]
pub enum Action {
    /// Compile the modules and report rule counts without printing rule data.
    Inspect(Inputs),
    /// Test one absolute HTTP(S) URL from stdin without sending any traffic.
    Test(Inputs),
    /// Read a locally authorized session's generation, rule counts and hits as JSON.
    Status(Session),
    /// Pause or resume the existing session without loading or replacing any rules.
    Set {
        #[command(flatten)]
        session: Session,
        /// Enable (true) or pause (false) HTTP rewrites and Map Local.
        #[arg(long, action = clap::ArgAction::Set, required = true)]
        enabled: bool,
        /// Generation returned by `cn rewrite status`.
        #[arg(long, value_name = "N")]
        generation: u64,
    },
}

#[derive(clap::Args)]
pub struct Session {
    /// Loopback HTTP controller (IP:PORT or http://IP:PORT).
    #[arg(long, value_name = "ADDR_OR_URL")]
    http_controller: String,
    /// Bearer secret explicitly configured at proxy startup.
    #[arg(long, value_name = "TOKEN")]
    secret: String,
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

fn counters(value: &Value, fields: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == fields.len() && fields.iter().all(|&key| value[key].is_u64())
    })
}

fn live(session: Session, change: Option<(bool, u64)>) -> Result<Value, String> {
    let patch = change.map(|(enabled, generation)| json!({"enabled": enabled, "generation": generation}));
    let method = if patch.is_some() { "PATCH" } else { "GET" };
    let (code, report) = authenticated_http_request(
        &session.http_controller, &session.secret, method, "/v2/rewrite", patch.as_ref(),
    )?;
    match code {
        200 => {}
        403 => return Err("rewrite control forbidden (403); check --allow-rewrite-control".into()),
        409 => return Err("rewrite generation conflict (409); refresh with `cn rewrite status`".into()),
        _ => return Err(format!("{method} /v2/rewrite failed ({code})")),
    }

    // Never print arbitrary controller fields, including strings in place of counters.
    let invalid = "invalid rewrite session report";
    let enabled = report["enabled"].as_bool().ok_or(invalid)?;
    let generation = report["generation"].as_u64().ok_or(invalid)?;
    if !report.as_object().is_some_and(|o| o.len() == 4)
        || !counters(&report["counts"], &["map_local", "url", "header", "body"])
        || !counters(&report["hits"], &["map_local", "url", "request_headers", "response_headers", "response_body"])
    {
        return Err(invalid.into());
    }
    if let Some((requested, previous)) = change {
        if enabled != requested || (generation != previous && Some(generation) != previous.checked_add(1)) {
            return Err("rewrite change not confirmed; refresh with `cn rewrite status`".into());
        }
    }
    Ok(report)
}

pub fn run(action: Action) -> Result<Value, String> {
    let (input, test) = match action {
        Action::Inspect(input) => (input, false),
        Action::Test(input) => (input, true),
        Action::Status(session) => return live(session, None),
        Action::Set { session, enabled, generation } => return live(session, Some((enabled, generation))),
    };
    let plan = load(&input.modules, input.map_local_dir.as_deref())?;
    let mut line = String::new();
    let target = if test {
        io::stdin().lock().take(8195).read_to_string(&mut line).map_err(|_| "cannot read URL")?;
        Some(line.strip_suffix("\r\n").or_else(|| line.strip_suffix('\n')).unwrap_or(&line))
    } else { None };
    plan.offline_report(input.modules.len(), target)
        .ok_or_else(|| "expected one HTTP(S) URL without credentials, up to 8192 bytes".into())
}
