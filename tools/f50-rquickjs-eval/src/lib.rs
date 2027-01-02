//! Minimal C-ABI entry so mobile targets link the engine into a static library.
use rquickjs::{Context, Runtime};

#[no_mangle]
pub extern "C" fn f50_eval_len() -> i32 {
    let Ok(rt) = Runtime::new() else { return -1 };
    rt.set_memory_limit(8 * 1024 * 1024);
    let Ok(ctx) = Context::full(&rt) else { return -1 };
    ctx.with(|c| c.eval::<String, _>("JSON.stringify({ok:[1,2,3].map(x=>x*2)})"))
        .map(|s| s.len() as i32)
        .unwrap_or(-1)
}
