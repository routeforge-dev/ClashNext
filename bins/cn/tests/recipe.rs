use serde_json::{json, Value};
use std::{fs, process::Command};

fn request(steps: Value) -> Value {
    json!({"from":"clash", "to":"clash", "inputs":[
        "proxies:\n  - {name: base, type: http, server: private.test, port: 8888}\n  - {name: hop, type: socks5, server: '2001:db8::1', port: 1080, dialer-proxy: base}\n",
        "proxies:\n  - {name: skip, type: http, server: unused.test, port: 8080}\n"],
        "recipe":{"version":1,"steps":steps}})
}

#[test]
fn recipe_updates_chained_references_keeps_source_ordinals_and_never_exposes_names() {
    let req = request(json!([
        {"op":"keep","when":{"source":1}},
        {"op":"rename","pattern":"^base$","replacement":"renamed"},
        {"op":"set","when":{"protocols":["SOCKS5"],"ipv6":true,"min_port":1080,"max_port":1080},"udp":true},
        {"op":"priority","patterns":["^hop$"]},
        {"op":"prefix","text":"work-"}
    ]));
    let raw = serde_json::to_vec(&req).unwrap();
    let preview = cn_client::node_list::request(&raw, None);
    assert_eq!(preview["status"], "preview");
    assert_eq!(preview["steps"][0]["removed"], 1);
    assert_eq!(preview["steps"][1]["changed"], 2);
    assert_eq!(preview["steps"][2]["changed"], 1);
    assert_eq!(preview["steps"][3]["changed"], 2);
    for key in ["private.test", "work-", "renamed", "hop", "2001:db8", "document"] {
        assert!(!preview.to_string().contains(key));
    }
    let reply = cn_client::node_list::request(&raw, preview["revision"].as_str());
    let ir = cn_ir::clash::import_clash_yaml(reply["document"].as_str().unwrap()).unwrap();
    let hop = ir.find_node("work-hop").unwrap();
    assert!(hop.udp && hop.dialer_proxy.as_deref() == Some("work-renamed"));
    assert!(ir.find_node("work-renamed").is_some() && ir.find_node("work-skip").is_none());
}

#[test]
fn empty_recipe_result_identifies_the_exact_filter_and_discloses_no_values() {
    let raw = serde_json::to_vec(&request(json!([
        {"op":"prefix","text":"private-"},
        {"op":"remove","when":{"name":"^private-"}}
    ]))).unwrap();
    assert_eq!(cn_client::node_list::request(&raw, None), json!({"status":"invalid","reason":"empty","step":2}));
}

#[test]
fn recipe_rejects_implicit_code_collisions_and_dangling_dependencies() {
    for step in [json!({"op":"script","body":"not executable"}),
                 json!({"op":"remove","when":{"name":"^base$"}}),
                 json!({"op":"rename","pattern":"^base$","replacement":"hop"}),
                 json!({"op":"remove","when":{}}),
                 json!({"op":"set","when":{"source":1},"skip_cert_verify":true}),
                 json!({"op":"keep","when":{"name":"["}})] {
        let raw = serde_json::to_vec(&request(json!([step]))).unwrap();
        let result = cn_client::node_list::request(&raw, None);
        assert_eq!(result["status"], "invalid");
        assert!(result.get("revision").is_none() && result.get("document").is_none());
    }
}

#[test]
fn recipe_regions_are_label_hints_and_flags_are_idempotent_without_network_access() {
    let mut req = request(json!([
        {"op":"keep","when":{"endpoint_valid":true}},
        {"op":"keep","when":{"regions":["JP","hk"]}},
        {"op":"flag","remove":false}, {"op":"flag","remove":false}, {"op":"flag","remove":true}
    ]));
    req["from"] = json!("uri-list");
    req["inputs"] = json!(["http://one.test#HK01\nhttp://second.test#Tokyo\nhttp://both.test#HK-JP\nhttp://0.0.0.0#JP02\nhttp://other.test#RUSSIA"]);
    let raw = serde_json::to_vec(&req).unwrap();
    let preview = cn_client::node_list::request(&raw, None);
    assert_eq!(preview["steps"][0]["removed"], 1);
    assert_eq!(preview["steps"][1]["removed"], 2);
    assert_eq!(preview["steps"][2]["changed"], 2);
    assert_eq!(preview["steps"][3]["changed"], 0);
    assert_eq!(preview["steps"][4]["changed"], 2);
    let result = cn_client::node_list::request(&raw, preview["revision"].as_str());
    let ir = cn_ir::clash::import_clash_yaml(result["document"].as_str().unwrap()).unwrap();
    assert!(ir.find_node("HK01").is_some() && ir.find_node("Tokyo").is_some());
}

#[test]
fn alias_dedup_updates_dialers_but_does_not_merge_different_secrets() {
    for (last, retained, changed) in [(false, "first", 1), (true, "last", 0)] {
        let mut req = request(json!([{"op":"deduplicate", "keep_last":last}]));
        req["inputs"] = json!(["proxies:\n - {name: first, type: http, server: a.test, port: 80, username: example, password: fixture}\n - {name: other, type: http, server: a.test, port: 80, username: example, password: different}\n - {name: last, type: http, server: a.test, port: 80, username: example, password: fixture}\n - {name: hop, type: socks5, server: b.test, port: 1080, dialer-proxy: last}"]);
        let raw = serde_json::to_vec(&req).unwrap();
        let preview = cn_client::node_list::request(&raw, None);
        assert_eq!(preview["duplicates"], 1);
        assert_eq!(preview["filtered"], 0);
        assert_eq!(preview["steps"][0]["changed"], changed);
        assert_eq!(preview["nodes"], 3);
        let result = cn_client::node_list::request(&raw, preview["revision"].as_str());
        let ir = cn_ir::clash::import_clash_yaml(result["document"].as_str().unwrap()).unwrap();
        assert!(ir.find_node("other").is_some() && ir.find_node(retained).is_some());
        assert_eq!(ir.find_node("hop").unwrap().dialer_proxy.as_deref(), Some(retained));
    }
}

#[test]
fn local_processor_has_separate_code_and_document_approval_and_no_credential_access() {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("input");
    let file = root.path().join("local.js");
    let output = root.path().join("approved");
    fs::write(&input, "http://reader:fixture@proxy.test:8080#HK-private\nsocks5://other.test:1080#JP-private").unwrap();
    let script = r#"const nodes = $argument.nodes;
        if (nodes.length !== 2 || nodes[0].region !== 'HK' || /fixture|reader|private|\.test/.test(JSON.stringify(nodes))) throw Error();
        $done({version:1,steps:[{op:'keep',when:{protocols:[nodes[1].protocol]}},{op:'prefix',text:'approved-'}]});"#;
    fs::write(&file, script).unwrap();
    let run = |approval: Option<&str>, revision: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cn"));
        command.args(["sub","convert","--from","uri-list","--to","uri-list","--input"]).arg(&input).arg("--processor").arg(&file);
        if let Some(sha) = approval { command.args(["--allow-processor",sha]); }
        if let Some(rev) = revision { command.args(["--expect-revision",rev,"--output"]).arg(&output); }
        else { command.arg("--preview"); }
        let result = command.output().unwrap();
        for data in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(data);
            assert!(!text.contains("fixture") && !text.contains("proxy.test") && !text.contains("HK-private"));
        }
        result.status.success().then(|| serde_json::from_slice::<Value>(&result.stdout).unwrap())
    };
    let request = run(None, None).unwrap();
    assert_eq!(request["status"], "permission_required");
    assert!(request.get("nodes").is_none() && !output.exists());
    let digest = request["processor_sha256"].as_str();
    let preview = run(digest, None).unwrap();
    assert_eq!(preview["nodes"], 1);
    assert_eq!(preview["steps"][0]["removed"], 1);
    let rev = preview["revision"].as_str();
    assert!(run(None, rev).is_none());
    fs::write(&file, format!("{script}\n// edited")).unwrap();
    assert!(run(digest, rev).is_none());
    let updated = run(None, None).unwrap();
    assert!(run(updated["processor_sha256"].as_str(), rev).is_none() && !output.exists());
    for bad in ["$done({version:1,steps:[{op:'script'}]});", "$persistentStore.write('value','key');$done({version:1,steps:[{op:'prefix',text:'x'}]});", "throw Error('fixture');"] {
        fs::write(&file,bad).unwrap();
        let grant = run(None, None).unwrap();
        assert!(run(grant["processor_sha256"].as_str(), None).is_none() && !output.exists());
    }
    fs::write(&file, script).unwrap();
    assert_eq!(run(digest, rev).unwrap()["status"], "saved");
    assert!(fs::read_to_string(output).unwrap().ends_with("#approved-JP-private\n"));
}

#[test]
fn recipe_file_edits_invalidate_approval_even_if_the_final_nodes_are_identical() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input.txt");
    let file = dir.path().join("steps.json");
    let target = dir.path().join("nodes.txt");
    fs::write(&source, "http://private.test:80#edge\n").unwrap();
    let document = r#"{"version":1,"steps":[{"op":"sort","by":"name"},{"op":"suffix","text":"-A"}]}"#;
    fs::write(&file, document).unwrap();
    let run = |revision: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["sub","convert","--from","uri-list","--to","uri-list","--input"]).arg(&source).arg("--recipe").arg(&file);
        if let Some(rev) = revision { cmd.args(["--expect-revision", rev, "--output"]).arg(&target); }
        else { cmd.arg("--preview"); }
        let output = cmd.output().unwrap();
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private.test"));
        output
    };
    let review: Value = serde_json::from_slice(&run(None).stdout).unwrap();
    let approval = review["revision"].as_str().unwrap();
    fs::write(&file, document.replace("name", "source")).unwrap();
    assert!(!run(Some(approval)).status.success() && !target.exists());
    fs::write(&file, document).unwrap();
    assert!(run(Some(approval)).status.success());
    assert!(fs::read_to_string(target).unwrap().ends_with("#edge-A\n"));
}
