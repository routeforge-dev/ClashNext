use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

const PROFILE: &str = include_str!("../../../crates/cn-ir/tests/fixtures/surge.conf");

fn run(path: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .arg("--profile")
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn inspect_and_convert_surge() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.conf");
    fs::write(&path, PROFILE).unwrap();
    let text = run(&path, &["profile", "inspect", "--format", "surge"]);
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["counts"], json!({"nodes":7,"groups":2,"rules":4}));
    assert!(report["warnings"].to_string().contains("custom-switch"));
    assert!(!text.contains("fixture-private"));
    let yaml = run(
        &path,
        &["profile", "convert", "--from", "surge", "--to", "clash"],
    );
    let p = cn_ir::clash::import_clash_yaml(&yaml).unwrap();
    let original = cn_ir::surge::import_surge_conf(PROFILE).unwrap();
    assert_eq!(p.nodes, original.nodes);
    assert_eq!(p.rules, original.rules);
    assert_eq!(p.rule_providers, original.rule_providers);
    assert_eq!(p.dns.hosts, original.dns.hosts);
    assert_eq!(p.dns.nameserver_policy, original.dns.nameserver_policy);
}

#[test]
fn explain_profile_relative_includes_and_text_lists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.conf");
    fs::write(&path, "[Rule]\n#!include a.conf, b.conf\nFINAL,REJECT").unwrap();
    fs::write(
        dir.path().join("a.conf"),
        "RULE-SET,local.list,DIRECT,no-resolve",
    )
    .unwrap();
    fs::write(dir.path().join("b.conf"), "DOMAIN-SET,sites.list,DIRECT").unwrap();
    fs::write(
        dir.path().join("local.list"),
        "# fixture\nDOMAIN,one.example\n",
    )
    .unwrap();
    fs::write(dir.path().join("sites.list"), ".two.example\n").unwrap();
    for (host, index) in [
        ("one.example", 0),
        ("a.two.example", 1),
        ("other.example", 2),
    ] {
        let text = run(&path, &["rules", "explain", host, "--format", "surge"]);
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["decision"]["rule_index"], index, "{text}");
    }
}
