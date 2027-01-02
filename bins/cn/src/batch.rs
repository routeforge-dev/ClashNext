//! The manual test grant belongs to one authenticated HTTP runtime. A status page
//! is private; a shareable report is rebuilt from the separate report response.
use super::{block_on_cli, network_revision, settings_controller, ControllerArgs, LiveClient,
    DEFAULT_CTRL_TIMEOUT, DENIED_NETWORK, STALE_NETWORK};
use serde_json::{json, Value};
use std::{net::IpAddr, path::{Path, PathBuf}};

#[cfg(not(target_os = "ios"))]
#[path = "batch_ui.rs"]
pub(crate) mod ui;

const PAGE: usize = 8;
const INVALID: &str = "测试状态未确认，请刷新";
const INPUT: &str = "请核对节点、HTTP(S) 地址与超时";

#[derive(clap::Args)]
#[command(after_help = "Requires a private --allow-network-control session. Keep status, node names, exit IPs and revisions private. Only report is for sharing.")]
pub(crate) struct Args {
    #[arg(long)]
    http_controller: String,
    #[arg(long)]
    secret: String,
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Read progress and up to eight private results. Use the returned revision for changes.
    Status { #[arg(long, default_value_t = 0)] offset: usize },
    /// Replace previous results and send HTTP(S) requests through the chosen target(s).
    Begin {
        #[arg(long)] revision: String,
        #[arg(long)] url: String,
        /// One exact target name or DIRECT.
        #[arg(long, required_unless_present = "all", conflicts_with = "all")] target: Option<String>,
        /// Test every proxy node (up to 256), in name order.
        #[arg(long)] all: bool,
        #[arg(long, default_value_t = 5000)] timeout_ms: u64,
        /// Also contact this HTTP(S) service to observe the exit IP.
        #[arg(long, requires = "confirm_exit")] exit_url: Option<String>,
        /// Authorize this run only, including any local or third-party destination.
        #[arg(long, required = true)] confirm: bool,
        /// Separately authorize disclosing each successful target's exit IP to the service.
        #[arg(long, requires = "exit_url")] confirm_exit: bool,
    },
    /// Abort the in-flight request and queued tests; keep finished results.
    Cancel { #[arg(long)] revision: String },
    /// Discard the batch, including any in-flight work.
    Clear { #[arg(long)] revision: String },
    /// Inspect the redacted report, or publish it to a new private file without overwriting.
    Report { #[arg(long)] revision: String, #[arg(long)] output: Option<PathBuf> },
}

struct Start<'a> {
    target: Option<&'a str>,
    url: &'a str,
    exit_url: Option<&'a str>,
    timeout_ms: u64,
}

impl Start<'_> {
    fn body(&self, revision: &str) -> Result<Value, &'static str> {
        let valid_url = |text: &str| {
            text.len() <= 1024 && !text.chars().any(|c| c.is_control() || c.is_whitespace())
                && reqwest::Url::parse(text).is_ok_and(|url| matches!(url.scheme(), "http" | "https")
                    && url.has_host() && url.username().is_empty() && url.password().is_none()
                    && url.fragment().is_none() && url.port() != Some(0))
        };
        if !network_revision(revision) || !(50..=30000).contains(&self.timeout_ms) || !valid_url(self.url)
            || self.exit_url.is_some_and(|s| !valid_url(s)) { return Err(INPUT); }
        let mut body = json!({"op":"begin", "revision":revision, "url":self.url, "timeout_ms":self.timeout_ms});
        match self.target {
            Some(name) if valid_name(name) => body["target"] = json!(name),
            Some(_) => return Err(INPUT),
            None => body["all"] = json!(true),
        }
        if let Some(url) = self.exit_url { body["exit_url"] = json!(url); }
        if body.to_string().len() > 4096 { return Err(INPUT); }
        Ok(body)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
}

fn request(client: &LiveClient, body: &Value) -> Result<Value, &'static str> {
    let (addr, secret) = settings_controller(client).map_err(|_| DENIED_NETWORK)?;
    if body["revision"].as_str().is_some_and(|r| !network_revision(r)) { return Err(STALE_NETWORK); }
    let (code, reply) = block_on_cli(LiveClient::http_call(addr, Some(secret), "POST", "/v2/measurements",
        Some(body), DEFAULT_CTRL_TIMEOUT)).map_err(|_| INVALID)?.map_err(|_| INVALID)?;
    match (code, reply["status"].as_str()) {
        (200, Some("ok")) => Ok(reply),
        (401 | 403, _) => Err(DENIED_NETWORK),
        (_, Some("conflict" | "stale")) => Err(STALE_NETWORK),
        (_, Some("blocked" | "busy" | "unavailable")) => Err("连接不可用、阻断或已有测试，请刷新"),
        (_, Some("empty")) => Err("没有可测节点，请选择 DIRECT 或更换配置"),
        (_, Some("limit")) => Err("批量最多 256 个节点，请改测指定节点"),
        (_, Some("invalid")) => Err(INPUT),
        _ => Err(INVALID),
    }
}

struct Page {
    revision: String,
    phase: &'static str,
    total: usize,
    completed: usize,
    exit_requested: bool,
    rows: Vec<Value>,
}

impl Page {
    fn parse(raw: &Value, offset: usize, report: bool) -> Option<Self> {
        let total = raw["total"].as_u64().filter(|n| *n <= 256)? as usize;
        let completed = raw["completed"].as_u64().filter(|n| *n <= total as u64)? as usize;
        let exit_requested = raw["exit_requested"].as_bool()?;
        let phase = match raw["phase"].as_str()? {
            "idle" if !report && total == 0 && !exit_requested => "idle",
            "running" if !report && completed < total => "running",
            "cancelled" if completed < total => "cancelled",
            "complete" if completed == total && total != 0 => "complete",
            _ => return None,
        };
        let (revision, source) = if report {
            if raw["schema_version"] != 1 || raw["kind"] != "latency" || completed == 0 { return None; }
            (String::new(), raw["samples"].as_array()?)
        } else {
            let token = raw["revision"].as_str().filter(|s| network_revision(s))?;
            (token.to_owned(), raw["results"].as_array()?)
        };
        let expected = if report { completed } else { completed.checked_sub(offset)?.min(PAGE) };
        if source.len() != expected { return None; }
        let mut rows = Vec::with_capacity(expected);
        for (i, row) in source.iter().enumerate() {
            let index = offset + i;
            let observed = row["exit_observed"].as_bool()?;
            if row["index"].as_u64()? != index as u64 || (observed && !exit_requested) { return None; }
            let result = row["result"].as_str()?;
            let (delay, handshake) = match result {
                "ok" => {
                    let delay = row["delay_ms"].as_u64()?;
                    let handshake = row["handshake_ms"].as_u64()?;
                    if handshake > delay { return None; }
                    (Some(delay), Some(handshake))
                }
                "timeout" | "tls" | "rejected" | "connect" | "invalid" | "http"
                    if !observed && row.get("delay_ms")?.is_null() && row.get("handshake_ms")?.is_null() => (None, None),
                _ => return None,
            };
            let mut sample = json!({"index":index,"result":result,"delay_ms":delay,"handshake_ms":handshake,"exit_observed":observed});
            if !report {
                let name = row["name"].as_str().filter(|s| valid_name(s))?;
                let exit = match row.get("exit_ip")? {
                    Value::Null if !observed => None,
                    Value::String(ip) if observed => Some(ip.parse::<IpAddr>().ok()?),
                    _ => return None,
                };
                sample["name"] = json!(name);
                sample["exit_ip"] = json!(exit);
            }
            rows.push(sample);
        }
        Some(Self { revision, phase, total, completed, exit_requested, rows })
    }

    fn private_status(self) -> Value {
        json!({"status":"ok","phase":self.phase,"revision":self.revision,"total":self.total,
            "completed":self.completed,"exit_requested":self.exit_requested,"results":self.rows})
    }
}

fn status(client: &LiveClient, offset: usize) -> Result<Page, &'static str> {
    if offset > 256 { return Err("结果偏移超出范围"); }
    let response = request(client, &json!({"op":"status","offset":offset}))?;
    Page::parse(&response, offset, false).ok_or(INVALID)
}

fn change(client: &LiveClient, body: &Value) -> Result<Page, &'static str> {
    let response = request(client, body)?;
    let page = Page::parse(&response, 0, false).ok_or(INVALID)?;
    let old = body["revision"].as_str().ok_or(INVALID)?;
    let expected = match body["op"].as_str() {
        Some("begin") => page.phase == "running" && page.completed == 0
            && (body["all"] == true || page.total == 1) && page.exit_requested == body["exit_url"].is_string(),
        Some("cancel") => page.phase == "cancelled",
        Some("clear") => page.phase == "idle",
        _ => false,
    };
    if !expected || page.revision.eq_ignore_ascii_case(old) { return Err(INVALID); }
    Ok(page)
}

fn report(client: &LiveClient, revision: &str) -> Result<Value, &'static str> {
    let response = request(client, &json!({"op":"report","revision":revision}))?;
    let safe = Page::parse(&response["report"], 0, true).ok_or(INVALID)?;
    let current = status(client, 0)?;
    if !current.revision.eq_ignore_ascii_case(revision) || safe.phase != current.phase || safe.total != current.total
        || safe.completed != current.completed || safe.exit_requested != current.exit_requested { return Err(STALE_NETWORK); }
    Ok(json!({"schema_version":1,"kind":"latency","phase":safe.phase,"total":safe.total,
        "completed":safe.completed,"exit_requested":safe.exit_requested,"samples":safe.rows}))
}

fn save(client: &LiveClient, revision: &str, path: &Path, directory: [u64; 2]) -> Result<(), &'static str> {
    // Never publish a cached preview. Reauthorize with the reviewed revision at confirmation.
    let safe = report(client, revision)?;
    let bytes = serde_json::to_vec_pretty(&safe).map_err(|_| INVALID)?;
    crate::sync_cli::publish_document(path, &bytes, directory).map_err(|_| "无法写入，请选择新的私有文件")
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    let client = LiveClient::from_args(&ControllerArgs {
        control: None, http_controller: Some(args.http_controller), secret: Some(args.secret),
    })?;
    let page = match args.action {
        Action::Status { offset } => status(&client, offset)?,
        Action::Begin { revision, url, target, all, timeout_ms, exit_url, confirm, confirm_exit } => {
            if !confirm || confirm_exit != exit_url.is_some() || all == target.is_some() { return Err(INPUT.into()); }
            let start = Start { target: target.as_deref(), url: &url, exit_url: exit_url.as_deref(), timeout_ms };
            change(&client, &start.body(&revision)?)?
        }
        Action::Cancel { revision } => change(&client, &json!({"op":"cancel","revision":revision}))?,
        Action::Clear { revision } => change(&client, &json!({"op":"clear","revision":revision}))?,
        Action::Report { revision, output: None } => return Ok(json!({"status":"ok","report":report(&client, &revision)?})),
        Action::Report { revision, output: Some(path) } => {
            let directory = crate::parent_id(&path).map_err(|_| "无法打开输出目录")?;
            save(&client, &revision, &path, directory)?;
            return Ok(json!({"status":"saved"}));
        }
    };
    Ok(page.private_status())
}

#[test]
fn report_drops_unrecognized_fields_and_rejects_untrusted_sample_values() {
    let mut raw = json!({"schema_version":1,"kind":"latency","phase":"cancelled","total":4,"completed":2,
        "exit_requested":true,"revision":"not-for-sharing","samples":[
            {"index":0,"name":"private.test","result":"ok","delay_ms":8,"handshake_ms":3,
             "exit_observed":true,"exit_ip":"203.0.113.20"},
            {"index":1,"result":"timeout","delay_ms":null,"handshake_ms":null,"exit_observed":false,
             "message":"http://private.test"}
        ]});
    let safe = Page::parse(&raw, 0, true).unwrap();
    assert!(safe.revision.is_empty());
    assert_eq!(safe.rows, vec![
        json!({"index":0,"result":"ok","delay_ms":8,"handshake_ms":3,"exit_observed":true}),
        json!({"index":1,"result":"timeout","delay_ms":null,"handshake_ms":null,"exit_observed":false}),
    ]);
    for (key, value) in [("result", json!("private.test")), ("delay_ms", json!("203.0.113.20")),
                         ("index", json!(2)), ("exit_observed", json!(true))] {
        let field = &mut raw["samples"][1][key];
        let old = std::mem::replace(field, value);
        assert!(Page::parse(&raw, 0, true).is_none());
        raw["samples"][1][key] = old;
    }
}
