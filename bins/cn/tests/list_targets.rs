use serde_json::{json, Value};
use std::{fs, process::Command};

#[test]
fn target_matrix_preserves_authentication_and_distinguishes_containers() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("links.txt");
    let text = "https://reader:private@web.test:8443#Edge\nsocks5://tester:fixture@socks.test:1080#Hop";
    fs::write(&src, text).unwrap();
    for target in ["qx", "surge-list", "surge-mac", "loon", "clash", "mihomo", "uri-list", "v2ray", "json", "stash", "shadowrocket", "surfboard", "singbox", "egern"] {
        let spec = serde_json::to_vec(&json!({"from":"uri-list","to":target,"inputs":[text]})).unwrap();
        let review = cn_client::node_list::request(&spec, None);
        assert_eq!(review["status"], "preview", "{target}");
        assert_eq!(review["nodes"], 2);
        assert!(review.get("document").is_none());
        let approved = cn_client::node_list::request(&spec, review["revision"].as_str());
        let out = dir.path().join(target);
        let reply = Command::new(env!("CARGO_BIN_EXE_cn")).args(["sub","convert","--from","uri-list","--to",target,"--input"])
            .arg(&src).arg("--output").arg(&out).output().unwrap();
        assert!(reply.status.success(), "{target}");
        for bytes in [&reply.stdout,&reply.stderr] {
            let note = String::from_utf8_lossy(bytes);
            assert!(!note.contains("private") && !note.contains("web.test"));
        }
        let rendered = fs::read_to_string(out).unwrap();
        assert!(approved["document"] == rendered, "{target}");
        match target {
            "qx" => assert!(rendered.starts_with("http=web.test:8443,username=reader,password=private,over-tls=true,tls-verification=true,tag=Edge\n")),
            "egern" => assert!(rendered.contains("https:") && rendered.contains("socks5:") && !rendered.contains("type:")),
            "loon" => assert!(rendered.starts_with("Edge=https,web.test,8443,reader,\"private\"\n")),
            "surfboard" => assert!(rendered.starts_with("Edge=https,web.test,8443,reader,private\n")),
            "surge-list" | "surge-mac" => assert!(rendered.starts_with("Edge = https, web.test, 8443, username=\"reader\"")),
            "uri-list" | "v2ray" => {
                assert_eq!(rendered.contains("://"), target == "uri-list");
                assert!(cn_ir::subscription::import_subscription(&rendered).unwrap() == cn_ir::subscription::import_subscription(text).unwrap());
            }
            "json" => {
                let array: Value = serde_json::from_str(&rendered).unwrap();
                assert!(array[0]["type"] == "http" && array[0]["tls"] == true && array[1]["type"] == "socks5");
            }
            "singbox" => assert!(serde_json::from_str::<Value>(&rendered).unwrap()["outbounds"].is_array()),
            _ => assert!(rendered.starts_with("proxies:") && rendered.contains("tls: true")),
        }
    }
}

#[test]
fn shadowsocks_is_checked_in_each_consumer_and_auto_detects_mixed_source_files() {
    let qx = "shadowsocks=one.test:8443,method=aes-128-gcm,password=fixture,tag=A";
    let loon = "B=https,web.test,443,reader,\"private\"\nC=shadowsocks,two.test,443,chacha20-ietf-poly1305,\"credential\"";
    for target in ["qx", "loon", "surfboard", "stash", "shadowrocket", "egern", "uri-list"] {
        let raw = serde_json::to_vec(&json!({"from":"auto","to":target,"inputs":[qx,loon]})).unwrap();
        let preview = cn_client::node_list::request(&raw, None);
        assert_eq!(preview["nodes"], 3, "{target}");
        assert!(preview.get("document").is_none());
        let reply = cn_client::node_list::request(&raw, preview["revision"].as_str());
        let rendered = reply["document"].as_str().unwrap();
        match target {
            "qx" => assert!(rendered.starts_with(qx)),
            "loon" => assert!(rendered.contains(loon)),
            "egern" => assert!(rendered.contains("shadowsocks:") && rendered.contains("method: chacha20-poly1305")),
            "surfboard" => assert!(rendered.contains("encrypt-method=aes-128-gcm,password=\"fixture\"")),
            "uri-list" => {
                let nodes = cn_ir::subscription::import_subscription(rendered).unwrap();
                assert!(nodes[1].tls.as_ref().unwrap().enabled);
                assert!(matches!(&nodes[2].settings, cn_ir::model::OutboundSettings::Shadowsocks { password, .. } if password == "credential"));
            }
            _ => assert!(rendered.contains("cipher: aes-128-gcm") && rendered.contains("password: credential")),
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("input.txt");
    for (format, line) in [("qx",qx),("loon",loon)] {
        fs::write(&src, line).unwrap();
        let reply = Command::new(env!("CARGO_BIN_EXE_cn")).args(["sub","convert","--from",format,"--to","clash","--preview","--input"])
            .arg(&src).output().unwrap();
        assert!(reply.status.success());
        assert!(!String::from_utf8_lossy(&reply.stdout).contains("fixture"));
    }
}

#[test]
fn dialect_conflicts_deny_whole_input_without_disclosing_bad_line() {
    for (format, bad) in [("qx", "http=secret.test:443,over-tls=true,tag=A"),
        ("qx", "socks5=secret.test:1080,tag=A,tag=B"),
        ("qx", "shadowsocks=secret.test:99,method=aes-128-gcm,password=x,tag=A,obfs=unknown"),
        ("loon", "A=shadowsocks,secret.test,443,aes-256-gcm,\"x\",unknown=ignored"),
        ("loon", "#!include secret.test")] {
        let raw = serde_json::to_vec(&json!({"from":format,"to":"clash","inputs":[format!("; comment\n\n{bad}")]})).unwrap();
        let reply = cn_client::node_list::request(&raw, None);
        assert_eq!(reply, json!({"status":"invalid","reason":"link","input":1,"line":3}));
    }
}

#[test]
fn offline_target_report_checks_each_writer_without_export_or_approval() {
    let inputs = ["http://host.test#Z", "\n\nanytls://fixture@secret.test:443#A"];
    let spec = serde_json::to_vec(&json!({"from":"auto","inputs":inputs,"sort":true,"target_report":true})).unwrap();
    let report = cn_client::node_list::request(&spec, None);
    assert_eq!(report["targets"].as_object().unwrap().len(), 14);
    assert_eq!(report["targets"]["uri-list"]["status"], "verified");
    assert_eq!(report["targets"]["qx"], json!({"status":"rejected","reason":"unsupported","input":2,"node":1,"line":3}));
    assert!(report.get("document").is_none() && report.get("revision").is_none());
    for text in ["host.test", "secret.test", "fixture", "anytls", "http://"] { assert!(!report.to_string().contains(text)); }
    for (name, receipt) in report["targets"].as_object().unwrap() {
        let raw = serde_json::to_vec(&json!({"from":"auto","inputs":inputs,"sort":true,"to":name})).unwrap();
        let preview = cn_client::node_list::request(&raw, None);
        assert_eq!(receipt["status"] == "verified", preview["status"] == "preview", "{name}");
        if receipt["status"] == "verified" { assert_eq!(receipt["bytes"], preview["bytes"]); }
    }
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_cn"));
    command.args(["sub","convert","--from","auto","--sort","--target-report"]);
    for (i, text) in inputs.iter().enumerate() {
        let path = dir.path().join(i.to_string());
        fs::write(&path, text).unwrap();
        command.arg("--input").arg(path);
    }
    let result = command.output().unwrap();
    assert!(result.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&result.stdout).unwrap(), report);
    let target = dir.path().join("unused");
    assert!(!command.arg("--output").arg(&target).output().unwrap().status.success() && !target.exists());
    let chain = "proxies: [{name: base, type: http, server: a.test, port: 80}, {name: hop, type: http, server: b.test, port: 81, dialer-proxy: base}]";
    let raw = serde_json::to_vec(&json!({"from":"clash","inputs":[chain],"filter":"^hop$","target_report":true})).unwrap();
    let losses = cn_client::node_list::request(&raw, None);
    assert_eq!(losses["targets"]["clash"], json!({"status":"rejected","reason":"dependency","input":1,"node":2}));
}

#[test]
fn unsupported_consumer_options_never_create_a_partial_or_downgraded_document() {
    for target in ["qx", "loon", "surfboard", "stash", "shadowrocket", "egern"] {
        let input = json!({"from":"uri-list", "to":target, "inputs":["http://proxy.test#A\n\nanytls://private@hidden.test:443#Z"]});
        let result = cn_client::node_list::request(&serde_json::to_vec(&input).unwrap(), None);
        assert_eq!(result, json!({"status":"invalid","reason":"unsupported","input":1,"node":2,"line":3}));
    }
}
