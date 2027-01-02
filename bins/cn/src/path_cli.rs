//! `cn path` (hop-by-hop route to a node entrance) and `cn asn build` (CNAS tables).
use crate::{live_cli::block_on_cli, load_ir, read_profile, Format};
use cn_dataplane::runtime::ProxyRuntime;
use cn_rules::asn::{AsnTable, LineClass, LineVerdict, PathSummary};
use serde_json::{json, Value};
use std::{fs, net::SocketAddr, path::PathBuf, time::Duration};

const MAX_ASN_INPUT: u64 = 512 * 1024 * 1024;

#[derive(clap::Args)]
pub(crate) struct PathArgs {
    /// Proxy node name (a leaf node, not a group).
    pub node: String,
    /// Static profile; the probe runs from this process.
    #[arg(long, conflicts_with = "control", required_unless_present = "control")]
    pub profile: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "clash", requires = "profile")]
    pub format: Format,
    /// Loopback JSON-line control socket of `cn proxy serve`; the runtime probes and caches
    /// the result in `nodes[].path`.
    #[arg(long, value_name = "IP:PORT")]
    pub control: Option<SocketAddr>,
    /// Offline CNAS IP→ASN table (`cn asn build`). Without it every hop is unmapped.
    #[arg(long, value_name = "FILE", requires = "profile")]
    pub asn: Option<PathBuf>,
    /// Print the `PathSummary` JSON instead of the table.
    #[arg(long)]
    pub json: bool,
    /// Share numeric hop outcomes without node, address, ASN, label or free-form text.
    #[arg(long, conflicts_with = "json")]
    pub redacted: bool,
}

#[derive(clap::Subcommand)]
pub(crate) enum AsnAction {
    /// Convert `start,end,asn,name` CSV or iptoasn TSV into a CNAS table.
    Build {
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

pub(crate) fn run_asn(action: AsnAction) -> Result<Option<Value>, String> {
    let AsnAction::Build { input, out } = action;
    let file =
        fs::File::open(&input).map_err(|e| format!("cannot open {}: {e}", input.display()))?;
    let table = AsnTable::from_csv(std::io::Read::take(file, MAX_ASN_INPUT))
        .map_err(|e| format!("invalid ASN input: {e}"))?;
    let bytes = table.encode();
    fs::write(&out, &bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    Ok(Some(
        json!({ "out": out.display().to_string(), "bytes": bytes.len() }),
    ))
}

pub(crate) fn run_path(args: PathArgs) -> Result<Option<Value>, String> {
    if args.redacted {
        let summary = measure(&args).map_err(|_| "path unavailable; no redacted report produced")?;
        let hops: Vec<_> = summary.details.iter().map(|hop| json!({
            "ttl":hop.ttl, "responded":hop.addr.is_some(), "rtt_ms":hop.rtt_ms,
        })).collect();
        let verdict = match summary.observed_verdict {
            LineVerdict::Optimized(_) => "optimized", LineVerdict::Ordinary(_) => "ordinary",
            LineVerdict::Unknown | LineVerdict::Subscription(_) => "unknown",
        };
        return Ok(Some(json!({"schema_version":1,"kind":"entrance_path","hops":hops,
            "silent_hops":summary.silent_hops,"observed_verdict":verdict})));
    }
    let summary = measure(&args)?;
    if args.json { return Ok(Some(json!(summary))); }
    crate::live_cli::write_stdout(&render(&summary))?;
    Ok(None)
}

fn measure(args: &PathArgs) -> Result<PathSummary, String> {
    let summary: PathSummary = if let Some(addr) = args.control {
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err("control socket requires a loopback address and non-zero port".into());
        }
        let resp = block_on_cli(crate::live_cli::control_request(
            addr,
            &json!({ "op": "path", "node": args.node }),
            Duration::from_secs(40),
        ))??;
        if resp.get("ok") != Some(&Value::Bool(true)) {
            return Err(resp["error"]
                .as_str()
                .unwrap_or("path probe failed")
                .to_owned());
        }
        serde_json::from_value(resp["path"].clone())
            .map_err(|e| format!("invalid path payload: {e}"))?
    } else {
        let profile = args.profile.as_deref().ok_or("missing --profile")?;
        let ir = load_ir(args.format, &read_profile(profile)?, profile)?;
        let runtime = ProxyRuntime::from_profile(&ir).map_err(|e| e.to_string())?;
        if let Some(path) = &args.asn {
            let bytes =
                fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            runtime
                .set_asn_table(&bytes)
                .map_err(|e| format!("invalid CNAS table: {e}"))?;
        }
        block_on_cli(runtime.probe_node_path(&args.node))?.map_err(|e| e.to_string())?
    };
    Ok(summary)
}

fn verdict(v: &LineVerdict) -> String {
    match v {
        LineVerdict::Optimized(s) => format!("优化线路 {s}"),
        LineVerdict::Ordinary(s) => format!("普通线路 {s}"),
        LineVerdict::Subscription(s) => format!("订阅标注 {s}"),
        LineVerdict::Unknown => "线路未知".into(),
    }
}

fn class(c: LineClass) -> &'static str {
    match c {
        LineClass::Metro => "城域",
        LineClass::Backbone => "骨干",
        LineClass::Premium => "优质",
        LineClass::International => "国际",
        LineClass::Unknown => "-",
    }
}

pub(crate) fn render(s: &PathSummary) -> String {
    let chain = if s.segments.is_empty() {
        "无 ASN 映射".to_owned()
    } else {
        s.segments
            .iter()
            .map(|g| format!("AS{}", g.asn))
            .collect::<Vec<_>>()
            .join(" › ")
    };
    let mut out = format!("{} 跳 │ {chain} │ {}\n", s.hops, verdict(&s.verdict));
    out.push_str(&format!(
        "{:<4} {:<40} {:<9} {:<24} {:<6} {}\n",
        "跳", "地址", "ASN", "网络", "类型", "RTT"
    ));
    for d in &s.details {
        let Some(addr) = d.addr else {
            out.push_str(&format!("{:<4} * * *\n", d.ttl));
            continue;
        };
        out.push_str(&format!(
            "{:<4} {:<40} {:<9} {:<24} {:<6} {}\n",
            d.ttl,
            addr,
            d.asn.map_or_else(|| "-".into(), |n| format!("AS{n}")),
            d.name.as_deref().unwrap_or("-"),
            class(d.class),
            d.rtt_ms.map_or_else(|| "-".into(), |r| format!("{r:.1}ms")),
        ));
    }
    if let Some(n) = s.silent_tail_from {
        out.push_str(&format!("第 {n} 跳起无响应\n"));
    }
    if !s.note.is_empty() {
        out.push_str(&format!("{}：{}\n", s.verdict_source, s.note));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_rules::asn::summarize;

    #[test]
    fn renders_summary_table_and_silent_tail() {
        let table = AsnTable::from_csv(
            &b"127.0.0.1,127.0.0.1,4134,Net\n127.0.0.2,127.0.0.2,4809,CN2\n"[..],
        )
        .unwrap();
        let ip = |i| Some(std::net::IpAddr::from([127, 0, 0, i]));
        let s = summarize(
            &[
                (ip(1), Some(1.0)),
                (ip(2), Some(2.5)),
                (None, None),
                (None, None),
                (None, None),
            ],
            &table,
        );
        let text = render(&s);
        let first = text.lines().next().unwrap();
        assert_eq!(first, "5 跳 │ AS4134 › AS4809 │ 优化线路 CN2 GT");
        assert!(text.contains("3    * * *"));
        assert!(text.contains("第 3 跳起无响应"));
        assert!(text.contains("2.5ms"));
    }
}
