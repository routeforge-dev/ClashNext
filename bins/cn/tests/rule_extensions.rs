use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn run(profile: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .arg("--profile")
        .arg(profile)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {} {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn explain_metadata_and_wildcards() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.yaml");
    fs::write(&path, "rules:\n  - DOMAIN-WILDCARD,api?.*.test,DIRECT\n  - SRC-IP,10.0.0.0/8,DIRECT\n  - IN-PORT,7890,DIRECT\n  - IP-ASN,AS64512,DIRECT\n  - MATCH,REJECT\n").unwrap();
    for (host, flags, kind) in [
        ("api1.x.test", &[][..], "DOMAIN-WILDCARD"),
        ("api12.x.test", &[][..], "MATCH"),
        ("x.test", &["--src-ip", "10.1.2.3"], "SRC-IP"),
        ("x.test", &["--in-port", "7890"], "IN-PORT"),
        ("x.test", &["--asn", "64512"], "IP-ASN"),
    ] {
        let mut args = vec!["rules", "explain", host];
        args.extend_from_slice(flags);
        let doc: Value = serde_json::from_str(&run(&path, &args)).unwrap();
        assert_eq!(doc["decision"]["kind"], kind, "{doc}");
    }
}

#[test]
fn domain_set_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.yaml");
    fs::write(dir.path().join("sites.txt"), ".example.com\nexact.test\n").unwrap();
    fs::write(&path, "rule-providers:\n  sites: {type: file, behavior: domain, format: text, path: sites.txt}\nrules:\n  - DOMAIN-SET,sites,DIRECT\n  - MATCH,REJECT\n").unwrap();
    for (host, target) in [
        ("example.com", "DIRECT"),
        ("a.example.com", "DIRECT"),
        ("exact.test", "DIRECT"),
        ("sub.exact.test", "REJECT"),
        ("badexample.com", "REJECT"),
    ] {
        let doc: Value = serde_json::from_str(&run(
            &path,
            &[
                "rules",
                "explain",
                host,
                "--rule-set-dir",
                dir.path().to_str().unwrap(),
            ],
        ))
        .unwrap();
        assert_eq!(doc["decision"]["target"], target, "{host}: {doc}");
    }
    fs::write(
        &path,
        "rules:\n  - OR,((DOMAIN-SET,sites.txt),(DOMAIN,other.test)),DIRECT\n  - MATCH,REJECT\n",
    )
    .unwrap();
    let doc: Value = serde_json::from_str(&run(
        &path,
        &[
            "rules",
            "explain",
            "a.example.com",
            "--rule-set-dir",
            dir.path().to_str().unwrap(),
        ],
    ))
    .unwrap();
    assert_eq!(doc["decision"]["target"], "DIRECT", "{doc}");
}

const LOGICAL: &str =
    "AND,((OR,((DOMAIN,other.test),(DOMAIN-SUFFIX,example.com))),(NOT,((IN-PORT,80)))),DIRECT";

#[test]
fn nested_explain_and_trace() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.yaml");
    fs::write(&path, format!("rules:\n  - {LOGICAL}\n  - MATCH,REJECT\n")).unwrap();
    let text = run(
        &path,
        &["rules", "explain", "a.example.com", "--in-port", "7890"],
    );
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["decision"]["kind"], "AND");
    assert_eq!(doc["decision"]["sub_rules"].as_array().unwrap().len(), 3);
    let trace = run(&path, &["trace", "a.example.com", "--in-port", "7890"]);
    assert!(
        trace.contains("DOMAIN-SUFFIX,example.com") && trace.contains("IN-PORT,80"),
        "{trace}"
    );
}

#[test]
fn surge_to_clash_preserves_logic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("surge.conf");
    let out = dir.path().join("clash.yaml");
    fs::write(&path, format!("[Rule]\n{LOGICAL}\nFINAL,REJECT\n")).unwrap();
    run(
        &path,
        &[
            "profile",
            "convert",
            "--from",
            "surge",
            "--to",
            "clash",
            "--output",
            out.to_str().unwrap(),
        ],
    );
    let text = fs::read_to_string(out).unwrap();
    assert!(text.contains(LOGICAL), "{text}");
}
