//! `cn asn build` and `cn path` at the CLI boundary. Loopback only.
use serde_json::Value;
use std::{fs, net::TcpListener, process::Command};

fn cn(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn redacted_trace_reports_rule_and_action_without_target_profile_or_policy_names() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("private.yaml");
    fs::write(&file, "proxies: [{name: hidden-node, type: socks5, server: 127.0.0.1, port: 1080}]\nproxy-groups: [{name: hidden-group, type: select, proxies: [hidden-node]}]\nrules: ['DOMAIN,private.test,hidden-group', 'MATCH,REJECT']").unwrap();
    let args = ["test", "trace", "private.test", "--profile", file.to_str().unwrap(), "--redacted"];
    let result = cn(&args);
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["source"], "offline_profile");
    assert_eq!(report["rule_status"], "matched");
    assert_eq!(report["rule_index"], 0);
    assert_eq!(report["rule_kind"], "DOMAIN");
    assert_eq!(report["action"], "proxy");
    assert_eq!(report["group_hops"], 1);
    assert_eq!(report["outbound_hops"], 1);
    fs::remove_file(&file).unwrap();
    let failure = cn(&args);
    assert!(!failure.status.success());
    for output in [&result.stdout, &result.stderr, &failure.stdout, &failure.stderr] {
        let raw = String::from_utf8_lossy(output);
        for key in ["private.test", "private.yaml", "hidden-", "127.0.0.1", "profile_id", "connection_id"] { assert!(!raw.contains(key)); }
    }
}

#[test]
fn asn_build_round_trips_and_rejects_bad_input() {
    let dir = tempfile::tempdir().unwrap();
    let csv = dir.path().join("asn.tsv");
    fs::write(
        &csv,
        "127.0.0.1\t127.0.0.1\t4134\tCN\tCHINANET\n::1\t::1\t0\tNone\tNot routed\n",
    )
    .unwrap();
    let out_path = dir.path().join("t.cnas");
    let out = cn(&[
        "asn",
        "build",
        csv.to_str().unwrap(),
        "--out",
        out_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let bytes = fs::read(&out_path).unwrap();
    assert_eq!(doc["bytes"], bytes.len());
    let table = cn_rules::asn::AsnTable::decode(&bytes).unwrap();
    assert_eq!(table.lookup("127.0.0.1".parse().unwrap()), Some(4134));
    assert_eq!(table.name(4134), Some("CHINANET"));
    assert_eq!(table.lookup("::1".parse().unwrap()), None);

    fs::write(&csv, "127.0.0.2,127.0.0.1,1,x\n").unwrap();
    let bad = cn(&[
        "asn",
        "build",
        csv.to_str().unwrap(),
        "--out",
        dir.path().join("bad.cnas").to_str().unwrap(),
    ]);
    assert!(!bad.status.success());
    assert!(!dir.path().join("bad.cnas").exists());
}

#[test]
fn path_to_loopback_node_prints_hops_or_reports_unsupported() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("p.yaml");
    fs::write(
        &profile,
        format!(
            "proxies:\n  - {{ name: lo, type: socks5, server: 127.0.0.1, port: {port} }}\nrules: ['MATCH,lo']\n"
        ),
    )
    .unwrap();
    let cnas = dir.path().join("t.cnas");
    fs::write(
        &cnas,
        cn_rules::asn::AsnTable::from_csv(&b"127.0.0.1,127.0.0.1,4809,CN2\n"[..])
            .unwrap()
            .encode(),
    )
    .unwrap();
    let p = profile.to_str().unwrap();
    let a = cnas.to_str().unwrap();

    let json = cn(&["path", "lo", "--profile", p, "--asn", a, "--json"]);
    let text = cn(&["path", "lo", "--profile", p, "--asn", a]);
    let report = cn(&["test", "path", "lo", "--profile", p, "--asn", a, "--redacted"]);
    for output in [&report.stdout, &report.stderr] {
        let raw = String::from_utf8_lossy(output);
        for private in ["127.0.0.1", "CN2", "AS4809", "p.yaml", "t.cnas", "\"addr\""] {
            assert!(!raw.contains(private));
        }
    }
    drop(listener);
    if json.status.success() {
        assert!(report.status.success());
        let summary: Value = serde_json::from_slice(&report.stdout).unwrap();
        assert_eq!(summary["kind"], "entrance_path");
        let rows = summary["hops"].as_array().unwrap();
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|r| r.as_object().unwrap().len() == 3 && r["ttl"].is_number() && r["responded"].is_boolean()));
        let s: Value = serde_json::from_slice(&json.stdout).unwrap();
        let hops = s["hops"].as_u64().unwrap();
        let details = s["details"].as_array().unwrap();
        assert!(hops >= 1);
        assert_eq!(details.len() as u64, hops);
        assert!(text.status.success());
        let out = String::from_utf8(text.stdout).unwrap();
        let mut lines = out.lines();
        let head = lines.next().unwrap();
        assert!(head.contains(" 跳 │ "), "{head}");
        assert!(lines.next().unwrap().contains("地址"));
        let last = details.last().unwrap();
        if last["addr"] == "127.0.0.1" {
            // TCP fallback (or UDP port-unreachable) reached the loopback entrance.
            assert_eq!(last["asn"], 4809);
            assert_eq!(s["verdict"]["kind"], "optimized");
            assert!(head.contains("AS4809 │ 优化线路 CN2 GIA"), "{head}");
        } else {
            // UDP was available but loopback produced no attributable reply (e.g. macOS
            // ICMP datagram sockets): reported as silence, never filled in.
            let from = s["silent_tail_from"].as_u64().expect("silent tail");
            assert!(details.iter().all(|d| d["addr"].is_null()));
            assert_eq!(s["verdict"]["kind"], "unknown");
            assert!(out.contains("* * *"));
            assert!(out.contains(&format!("第 {from} 跳起无响应")), "{out}");
        }
    } else {
        // Sandboxed CI may block probe sockets; the reason is surfaced, never fake hops.
        let err = String::from_utf8_lossy(&json.stderr);
        assert!(err.contains("path probe unsupported"), "{err}");
        assert!(json.stdout.is_empty());
    }

    let missing = cn(&["path", "nope", "--profile", p]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("unknown proxy node"));
}
