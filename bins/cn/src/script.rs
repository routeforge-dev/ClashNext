use chrono::{DateTime, FixedOffset, Local, Timelike};
use cn_script::{run_hosted, CronJob, Error, Event, FileHost, Host, Schedule, Store};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

mod network;

#[derive(clap::Args)]
pub(super) struct Args {
    /// Local UTF-8 JavaScript file (up to 256 KiB). Must call $done.
    #[arg(long)]
    file: PathBuf,
    /// Local JSON event object (up to 256 KiB, default {}).
    #[arg(long)]
    input: Option<PathBuf>,
    #[arg(long, default_value = "generic", value_parser = ["generic", "http-request", "http-response", "rule", "cron"])]
    event: String,
    /// Five-field cron expression. Check the current local minute once by default.
    #[arg(long)]
    schedule: Option<String>,
    /// Check a specific RFC3339 time with its supplied UTC offset.
    #[arg(long, requires = "schedule", conflicts_with = "watch")]
    at: Option<DateTime<FixedOffset>>,
    /// Stay in the foreground, emitting one JSON line per matching minute.
    #[arg(long, requires = "schedule")]
    watch: bool,
    /// Existing absolute private directory for plaintext storage (default: memory).
    #[arg(long, requires = "namespace")]
    store_dir: Option<PathBuf>,
    /// Trusted unique profile/script identifier, not taken from event data.
    #[arg(long, requires = "store_dir")]
    namespace: Option<String>,
    /// Permit one exact HTTPS GET URL (public IPv4 literal, port 443, no redirects).
    #[arg(long)]
    allow_get: Option<String>,
}

fn local_path(path: &Path) -> Result<(), String> {
    let name = path.to_string_lossy();
    if name.contains("://") || name.starts_with("//") || name.starts_with(r"\\") {
        return Err("expected a local path".into());
    }
    Ok(())
}

fn read(path: &Path) -> Result<String, String> {
    const LIMIT: u64 = 256 * 1024;
    local_path(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > LIMIT {
        return Err("expected a regular file of at most 256 KiB".into());
    }
    let mut text = String::new();
    File::open(path)
        .and_then(|f| f.take(LIMIT + 1).read_to_string(&mut text))
        .map_err(|e| e.to_string())?;
    if text.len() as u64 > LIMIT {
        return Err("file exceeds 256 KiB".into());
    }
    Ok(text)
}

pub(super) fn request_hook(path: &Path) -> Result<cn_dataplane::HttpRequestHook, String> {
    let source = read(path)?;
    let active = std::sync::Mutex::new(());
    Ok(std::sync::Arc::new(move |method, host, port| {
        let Ok(_permit) = active.try_lock() else {
            return Vec::new();
        };
        let input = json!({"request": {"method": method, "host": host.to_string(), "port": port}});
        header_script(cn_script::Event::HttpRequest, &source, input)
    }))
}

pub(super) fn response_hook(path: &Path) -> Result<cn_dataplane::HttpResponseHook, String> {
    let source = read(path)?;
    let active = std::sync::Mutex::new(());
    Ok(std::sync::Arc::new(move |method, host, port, status| {
        let Ok(_permit) = active.try_lock() else { return Vec::new(); };
        let input = json!({"request":{"method": method, "host":host.to_string(), "port":port}, "response":{"status":status}});
        header_script(cn_script::Event::HttpResponse, &source, input)
    }))
}

pub(super) fn rule_hook(path: &Path) -> Result<cn_dataplane::HttpRuleHook, String> {
    let source = read(path)?;
    let active = std::sync::Mutex::new(());
    Ok(std::sync::Arc::new(move |method, host, port| {
        let _permit = active.try_lock().ok()?;
        let input = json!({"request": {"method": method, "host": host.to_string(), "port": port}});
        let output = cn_script::dispatch(cn_script::Event::Rule, &source, &input.to_string(), None).ok()?;
        let result = output.get("result")?;
        if let Some(matched) = result.as_bool() {
            return Some(matched);
        }
        let fields = result.as_object()?;
        if fields.len() != 1 {
            return None;
        }
        fields.get("matched")?.as_bool()
    }))
}

fn header_script(event: cn_script::Event, source: &str, input: Value) -> Vec<(String, String)> {
    let Ok(output) = cn_script::dispatch(event, source, &input.to_string(), None) else {
        return Vec::new();
    };
    let Some(result) = output["result"].as_object() else {
        return Vec::new();
    };
    if result.len() != 1 {
        return Vec::new();
    }
    let Some(headers) = result.get("headers").and_then(Value::as_object) else {
        return Vec::new();
    };
    if headers.len() > 8 {
        return Vec::new();
    }
    headers.iter().map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
        .collect::<Option<Vec<_>>>().unwrap_or_default()
}

struct Memory<'a> {
    store: Store,
    notices: &'a RefCell<Vec<Value>>,
}

impl Host for Memory<'_> {
    fn load(&mut self, _: &str) -> Result<Store, Error> {
        Ok(self.store.clone())
    }

    fn replace(&mut self, _: &str, store: &Store) -> Result<(), Error> {
        self.store.clone_from(store);
        Ok(())
    }

    fn notify(&mut self, _: &str, notice: &Value) {
        self.notices.borrow_mut().push(notice.clone());
    }
}

fn script_error(error: Error) -> String {
    format!("script: {error:?}")
}

pub(super) fn run(args: Args) -> Result<Option<Value>, String> {
    let notices = RefCell::new(Vec::new());
    if let Some(root) = &args.store_dir {
        local_path(root)?;
        let mut host = FileHost::new(root.clone(), |_, notice| {
            notices.borrow_mut().push(notice.clone());
        })
        .map_err(script_error)?;
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join(".cn-script.lock"))
            .map_err(|e| e.to_string())?;
        fs2::FileExt::try_lock_exclusive(&lock).map_err(|_| "script store busy")?;
        execute(args, &mut host, &notices)
    } else {
        let mut host = Memory {
            store: Store::new(),
            notices: &notices,
        };
        execute(args, &mut host, &notices)
    }
}

fn execute(
    args: Args,
    host: &mut impl Host,
    notices: &RefCell<Vec<Value>>,
) -> Result<Option<Value>, String> {
    let event = match args.event.as_str() {
        "generic" => Event::Generic,
        "http-request" => Event::HttpRequest,
        "http-response" => Event::HttpResponse,
        "rule" => Event::Rule,
        "cron" => Event::Cron,
        _ => return Err("unknown script event".into()),
    };
    let namespace = args.namespace.as_deref().unwrap_or("memory");
    if namespace.trim().is_empty() || namespace.len() > 256 {
        return Err("expected a nonempty namespace of at most 256 bytes".into());
    }
    let mut job = match args.schedule {
        Some(expr) if event == Event::Cron => {
            Some(CronJob::new(namespace.into(), Schedule::parse(&expr)?))
        }
        Some(_) => return Err("--schedule requires --event cron".into()),
        None => None,
    };
    let source = read(&args.file)?;
    let input = match args.input {
        Some(path) => read(&path)?,
        None => "{}".into(),
    };
    let network = args.allow_get.map(network::Policy::new).transpose()?;
    loop {
        let http = network.as_ref().map(network::Policy::handler);
        let result = if let Some(job) = &mut job {
            let now = args.at.unwrap_or_else(|| Local::now().fixed_offset());
            job.tick(host, now, &source, &input, http)
        } else {
            run_hosted(host, namespace, event, &source, &input, http).map(Some)
        }
        .map_err(script_error)?;
        if !args.watch || result.is_some() {
            let output = json!({
                "event": args.event,
                "ran": result.is_some(),
                "result": result,
                "notifications": notices.take(),
            });
            if !args.watch {
                return Ok(Some(output));
            }
            writeln!(std::io::stdout().lock(), "{output}").map_err(|e| e.to_string())?;
        }
        let now = Local::now();
        let elapsed = now.second() * 1000 + now.timestamp_subsec_millis();
        std::thread::sleep(Duration::from_millis(u64::from(60_000 - elapsed)));
    }
}
