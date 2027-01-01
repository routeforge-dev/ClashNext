use cn_ir::{model::ProxyProviderFormat as Source, node_list::{Conversion, Error, Target}};
use std::{fs, process::Command};

#[test]
fn preview_and_export_are_private_ordered_and_create_only() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("one.txt");
    let b = dir.path().join("two.txt");
    let dest = dir.path().join("nodes.json");
    let first = "socks5://alice:fixture-private@[2001:db8::1]:1080#West";
    fs::write(&a, format!("{first}\nhttp://unused.example:8080#Skip")).unwrap();
    fs::write(&b, format!("http://local.example:8080#East\n{first}")).unwrap();
    let run = |mode: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["sub", "convert", "--from", "uri-list", "--to", "singbox", "--input"])
            .arg(&a).arg("--input").arg(&b)
            .args(["--deduplicate", "--sort", "--filter", "^(West|East|Skip)$", "--exclude", "Skip", mode]);
        if mode == "--output" { cmd.arg(&dest); }
        let reply = cmd.output().unwrap();
        for data in [&reply.stdout, &reply.stderr] {
            let text = String::from_utf8_lossy(data);
            for value in ["fixture-private", "alice", "local.example", "West", "2001:db8"] {
                assert!(!text.contains(value));
            }
        }
        reply
    };
    let preview = run("--preview");
    assert!(preview.status.success(), "{}", String::from_utf8_lossy(&preview.stderr));
    assert!(!dest.exists());
    let report: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(report["nodes"], 2);
    assert_eq!(report["filtered"], 1);
    assert_eq!(report["duplicates"], 1);
    assert_eq!(report["status"], "preview");
    assert!(run("--output").status.success());
    let data = fs::read_to_string(&dest).unwrap();
    let result: serde_json::Value = serde_json::from_str(&data).unwrap();
    assert_eq!(result.as_object().unwrap().len(), 1);
    assert_eq!(result["outbounds"][0]["tag"], "East");
    assert_eq!(result["outbounds"][1]["server"], "2001:db8::1");
    assert_eq!(result["outbounds"][1]["password"], "fixture-private");
    fs::write(&dest, b"original").unwrap();
    assert!(!run("--output").status.success());
    assert_eq!(fs::read(&dest).unwrap(), b"original");
    fs::remove_file(&dest).unwrap();
    fs::write(&b, "http://other.example:8080#West").unwrap();
    assert!(!run("--output").status.success());
    assert!(!dest.exists());
    fs::write(&b, "\ntrojan://fixture-private@local.example:443?unknown=1").unwrap();
    let rejected = run("--output");
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("input 2, line 2"));
    assert!(!dest.exists());
}

#[test]
fn isolated_node_documents_round_trip_without_adding_a_route() {
    let source = Conversion::new(None, None, false).unwrap()
        .add(Source::SurgeList, "second=http,edge.example,8080").unwrap()
        .add(Source::UriList, "c29ja3M1Oi8vbG9jYWxob3N0OjEwODAjQQ==").unwrap();
    let yaml = source.finish(Target::Clash, false).unwrap();
    assert_eq!(yaml.nodes, 2);
    assert!(yaml.document.starts_with("proxies:"));
    assert!(!yaml.document.contains("rules:"));
    let next = Conversion::new(None, None, false).unwrap().add(Source::Clash, &yaml.document).unwrap()
        .finish(Target::SingBox, false).unwrap();
    let json: serde_json::Value = serde_json::from_str(&next.document).unwrap();
    assert_eq!(json["outbounds"][0]["tag"], "second");
    assert_eq!(json["outbounds"][1]["tag"], "A");
    let again = Conversion::new(None, None, false).unwrap().add(Source::SingBox, &next.document).unwrap()
        .finish(Target::Clash, false).unwrap();
    assert!(again.document.as_str() == yaml.document.as_str());
}

#[test]
fn rejects_policy_loss_conflicting_names_and_filtered_dependencies() {
    let new = || Conversion::new(None, None, false).unwrap();
    for (kind, input) in [
        (Source::Clash, "proxies: []\nrules: ['MATCH,DIRECT']"),
        (Source::SingBox, r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#),
        (Source::SingBox, r#"{"outbounds":[{"type":"http","tag":"A","server":"host.test","server_port":80}],"route":{}}"#),
        (Source::SurgeList, "#!include secret\nA=http,host.test,80"),
    ] {
        assert!(matches!(new().add(kind, input), Err(Error::Invalid(1))));
    }
    let node = "socks5://host.test:1080#A";
    assert!(matches!(new().add(Source::UriList, node).unwrap().add(Source::UriList, node), Err(Error::Duplicate { input: 2, node: 1 })));
    let chain = "proxies:\n  - {name: A, type: http, server: one.test, port: 80}\n  - {name: B, type: http, server: two.test, port: 80, dialer-proxy: A}";
    let filtered = Conversion::new(Some("^B$"), None, false).unwrap().add(Source::Clash, chain).unwrap();
    assert!(matches!(filtered.finish(Target::Clash, false), Err(Error::Lossy)));
    let empty = Conversion::new(None, Some(".*"), false).unwrap().add(Source::UriList, node).unwrap();
    assert!(matches!(empty.finish(Target::SingBox, false), Err(Error::Empty)));
}
