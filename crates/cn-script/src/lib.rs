//! One synchronous invocation per runtime. No implicit host I/O or module loader.
use rquickjs::{Context, Runtime};
use serde_json::Value;
use std::time::{Duration, Instant};

mod cron;
mod file_host;
mod host;
#[cfg(feature = "https")]
mod network;
mod schedule;
pub use cron::CronJob;
pub use file_host::FileHost;
pub use host::{run_hosted, Host, Store};
#[cfg(feature = "https")]
pub use network::ExactGet;
pub use schedule::Schedule;

/// Evaluate a script with JSON input. Only the caller can commit returned
/// writes or notifications, and only after a successful invocation.
pub fn execute(source: &str, input: &str) -> Result<Value, Error> {
    dispatch(Event::Generic, source, input, None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    HttpRequest,
    HttpResponse,
    Cron,
    Generic,
    Rule,
}

/// The trusted host must enforce its own URL policy and deadline; the VM
/// cannot interrupt native calls. None denies the request without doing I/O.
pub type HttpHandler = Box<dyn Fn(&Value, Instant) -> Option<Value>>;

pub fn dispatch(
    event: Event,
    source: &str,
    input: &str,
    http: Option<HttpHandler>,
) -> Result<Value, Error> {
    if input.len() > MAX_BYTES || source.len() > MAX_BYTES {
        return Err(Error::Size);
    }
    let mut data: Value = serde_json::from_str(input).map_err(|_| Error::InvalidInput)?;
    let fields = data.as_object_mut().ok_or(Error::InvalidInput)?;
    let name = match event {
        Event::HttpRequest => "http-request",
        Event::HttpResponse => "http-response",
        Event::Cron => "cron",
        Event::Generic => "generic",
        Event::Rule => "rule",
    };
    if matches!(
        event,
        Event::HttpRequest | Event::HttpResponse | Event::Rule
    ) && !fields.get("request").is_some_and(Value::is_object)
    {
        return Err(Error::InvalidInput);
    }
    if event == Event::HttpResponse && !fields.get("response").is_some_and(Value::is_object) {
        return Err(Error::InvalidInput);
    }
    fields.insert("event".into(), Value::from(name));
    let out = invoke(
        source,
        &data.to_string(),
        include_str!("bootstrap.js"),
        "__finish()",
        http,
    )?;
    let result = &out["result"];
    match event {
        Event::Rule if !result.is_boolean() && !result["matched"].is_boolean() => {
            Err(Error::InvalidOutput)
        }
        Event::HttpRequest | Event::HttpResponse if !result.is_object() => {
            Err(Error::InvalidOutput)
        }
        _ => Ok(out),
    }
}

const MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Size,
    Timeout,
    Execution,
    InvalidInput,
    InvalidOutput,
    Storage,
}

fn invoke(
    source: &str,
    input: &str,
    bootstrap: &str,
    finish: &str,
    http: Option<HttpHandler>,
) -> Result<Value, Error> {
    if input.len() > MAX_BYTES || source.len() > MAX_BYTES {
        return Err(Error::Size);
    }
    let rt = Runtime::new().map_err(|_| Error::Execution)?;
    rt.set_memory_limit(8 * 1024 * 1024);
    rt.set_max_stack_size(256 * 1024);
    let deadline = Instant::now() + Duration::from_millis(250);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));
    let context = Context::full(&rt).map_err(|_| Error::Execution)?;
    let result = context.with(|ctx| -> rquickjs::Result<String> {
        ctx.globals().set("__input", ctx.json_parse(input)?)?;
        if let Some(handler) = http {
            let send =
                rquickjs::Function::new(ctx.clone(), move |raw: String| -> Option<String> {
                    if raw.len() > MAX_BYTES || Instant::now() >= deadline {
                        return None;
                    }
                    let request = serde_json::from_str(&raw).ok()?;
                    let reply = handler(&request, deadline)?.to_string();
                    (reply.len() <= MAX_BYTES && Instant::now() < deadline).then_some(reply)
                })?;
            ctx.globals().set("__send", send)?;
        }
        ctx.eval::<(), _>(bootstrap)?;
        ctx.eval::<(), _>(source)?;
        ctx.eval(finish)
    });
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    let json = result.map_err(|_| Error::Execution)?;
    if json.len() > MAX_BYTES {
        return Err(Error::Size);
    }
    serde_json::from_str(&json).map_err(|_| Error::InvalidOutput)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(js: &str) -> Result<Value, Error> {
        invoke(js, "{}", "", "JSON.stringify(__input)", None)
    }

    #[test]
    fn isolated_and_no_host_io() {
        run("globalThis.secret = 1").unwrap();
        run("if (['secret','process','require','fetch','std','os'].some(k=>k in globalThis)) throw Error()").unwrap();
    }

    #[test]
    fn memory_and_boundaries() {
        assert_eq!(run("new ArrayBuffer(16*1024*1024)"), Err(Error::Execution));
        assert_eq!(run(&" ".repeat(MAX_BYTES + 1)), Err(Error::Size));
        assert_eq!(run("__input.x='x'.repeat(262144)"), Err(Error::Size));
    }

    #[test]
    fn interruption_does_not_poison_next_run() {
        assert_eq!(run("for (;;) {}"), Err(Error::Timeout));
        assert_eq!(run("__input.x=42").unwrap()["x"], 42);
    }
}
