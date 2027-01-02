use rquickjs::{Context, Runtime};
#[cfg(unix)]
fn rss_kb() -> u64 {
    let out = std::process::Command::new("ps").args(["-o","rss=","-p",&std::process::id().to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0)
}
#[cfg(not(unix))]
fn rss_kb() -> u64 { 0 }

fn main() {
    let before = rss_kb();
    let rt = Runtime::new().unwrap();
    rt.set_memory_limit(8 * 1024 * 1024);
    rt.set_max_stack_size(256 * 1024);
    let ctx = Context::full(&rt).unwrap();
    let r: String = ctx.with(|c| c.eval(r#"
        var $request = {url:"https://api.example/x", headers:{"User-Agent":"t"}};
        var body = JSON.stringify({ok:true, n:[1,2,3].map(x=>x*2)});
        $request.url.replace("x","y") + body
    "#).unwrap());
    let after = rss_kb();
    // memory limit enforcement
    let oom = ctx.with(|c| c.eval::<(), _>("let a=[]; while(true) a.push('x'.repeat(1e5));").is_err());
    let usage = rt.memory_usage();
    println!("result={r}\nrss_before_kb={before} rss_after_kb={after} delta_kb={}\nmem_limit_enforced={oom} malloc_size_after_oom={}", after-before, usage.malloc_size);
}
