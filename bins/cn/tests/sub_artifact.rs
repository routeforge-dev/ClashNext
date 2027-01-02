use serde_json::{json, Value};
use std::{fs, process::Command};

#[test]
fn templates_preview_and_write_only_the_reviewed_artifact() {
    let root = tempfile::tempdir().unwrap();
    let template = root.path().join("input.json");
    let example = json!({"from":"uri-list","to":"clash","inputs":["socks5://reader:private@fixture.test:1080#One"],
                         "recipe":{"version":1,"steps":[{"op":"prefix","text":"Home-"}]}});
    for artifact in [
        json!({"kind":"subscription","selector":"Group","nodes":example,"rules":["DOMAIN,fixture.test,Group","MATCH,REJECT"]}),
        json!({"kind":"module","name":"Example","hosts":{"fixture.test":"192.0.2.53"},"rules":["DOMAIN,fixture.test,REJECT"]}),
        json!({"kind":"rule-set","format":"text","behavior":"classical","rules":["DOMAIN,fixture.test","IP-CIDR,192.0.2.0/24,no-resolve"]}),
        json!({"kind":"rule-set","format":"json","behavior":"domain","rules":["fixture.test"]}),
    ] {
        let input = json!({"version":1,"artifact":artifact}).to_string();
        fs::write(&template, &input).unwrap();
        let path = root.path().join(format!("output-{}-{}", artifact["kind"].as_str().unwrap(), artifact["format"].as_str().unwrap_or("file")));
        let invoke = |args: &[&str]| {
            let reply = Command::new(env!("CARGO_BIN_EXE_cn")).args(["sub", "artifact", "--template"]).arg(&template).args(args).output().unwrap();
            for data in [&reply.stderr, &reply.stdout] {
                let text = String::from_utf8_lossy(data);
                assert!(!text.contains("fixture.test") && !text.contains("reader:") && !text.contains("Home-One"));
            }
            reply
        };
        let review = invoke(&["--preview"]);
        assert!(review.status.success() && !path.exists(), "{}", artifact["kind"]);
        let state: Value = serde_json::from_slice(&review.stdout).unwrap();
        assert_eq!(state["kind"], artifact["kind"]);
        assert!(state.get("document").is_none());
        let write = ["--output",path.to_str().unwrap(),"--expect-revision",state["revision"].as_str().unwrap()];
        fs::write(&template, format!("{input}\n")).unwrap();
        assert!(!invoke(&write).status.success() && !path.exists());
        fs::write(&template, &input).unwrap();
        assert!(invoke(&write).status.success());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("fixture.test"));
        assert!(!invoke(&write).status.success());
        assert!(fs::read_to_string(&path).unwrap() == text);
        match state["kind"].as_str().unwrap() {
            "subscription" => {
                let doc = cn_ir::clash::import_clash_yaml(&text).unwrap();
                assert_eq!(doc.groups[0].proxies, ["Home-One"]);
                assert_eq!(doc.rules[0].target, "Group");
                assert_eq!(doc.rules[1].target, "REJECT");
            }
            "module" => assert!(text.contains("[Rule]") && text.contains("[Host]") && !text.contains("[MITM]")),
            _ => assert!(!text.contains("DIRECT") && !text.contains("REJECT")),
        }
    }
}

#[test]
fn typed_templates_reject_injection_remote_code_and_missing_policy() {
    for artifact in [
        json!({"kind":"module","name":"x\n[Script]","rules":["DOMAIN,fixture.test,DIRECT"]}),
        json!({"kind":"module","name":"x","rules":["DOMAIN,fixture.test,DIRECT\n[MITM]"]}),
        json!({"kind":"rule-set","format":"text","behavior":"domain","rules":["fixture.test\nother.test"]}),
        json!({"kind":"module","name":"x","rules":[],"script":"rejected"}),
        json!({"kind":"subscription","selector":"Group","nodes":{"from":"auto","to":"clash","inputs":["http://private.test#A"]},"rules":["MATCH,other"]}),
    ] {
        let input = json!({"version":1,"artifact":artifact}).to_string();
        assert_eq!(cn_client::sub_artifact::request(input.as_bytes(), None), json!({"status":"invalid"}));
    }
}
