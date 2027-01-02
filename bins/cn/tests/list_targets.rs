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
fn unsupported_consumer_options_never_create_a_partial_or_downgraded_document() {
    for target in ["qx", "loon", "surfboard", "stash", "shadowrocket", "egern"] {
        let input = json!({"from":"uri-list", "to":target, "inputs":["http://proxy.test#A\n\nanytls://private@hidden.test:443#Z"]});
        let result = cn_client::node_list::request(&serde_json::to_vec(&input).unwrap(), None);
        assert_eq!(result, json!({"status":"invalid","reason":"unsupported","input":1,"node":2,"line":3}));
    }
}
