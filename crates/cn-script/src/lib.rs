//! One synchronous invocation per runtime. No host I/O or module loader.
use rquickjs::{Context, Runtime};
use serde_json::Value;
use std::time::{Duration, Instant};

mod schedule;
pub use schedule::Schedule;

/// Evaluate a script with JSON input. Only the caller can commit returned
/// writes or notifications, and only after a successful invocation.
pub fn execute(source: &str, input: &str) -> Result<Value, Error> {
    invoke(source, input, include_str!("bootstrap.js"), "__finish()")
}

const MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Size,
    Timeout,
    Execution,
    InvalidOutput,
}

fn invoke(source: &str, input: &str, bootstrap: &str, finish: &str) -> Result<Value, Error> {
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
        invoke(js, "{}", "", "JSON.stringify(__input)")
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
