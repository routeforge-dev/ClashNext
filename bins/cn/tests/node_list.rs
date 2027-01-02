use cn_ir::{model::ProxyProviderFormat as Source, node_list::{Conversion, Error, Target}};
use std::{fs, process::Command};

#[test]
fn surge_export_round_trips_quoted_secrets_transport_and_dependencies() {
    let original = "Edge = https, host.test, 443, username=reader, password=\"fixture,a=b\", sni=web.test\n\
        Hop = socks5, hop.test, 1080, underlying-proxy=Edge, udp-relay=true\n\
        Gate = trojan, gate.test, 443, password=fixture, ws=true, ws-path=/unit, ws-headers=Host:edge.test\n\
        Plain = ss, ss.test, 8388, encrypt-method=aes-128-gcm, password=fixture\n";
    let output = Conversion::new(None, None, false).unwrap().add(Source::SurgeList, original).unwrap()
        .finish(Target::SurgeList, false).unwrap();
    assert_eq!(output.nodes, 4);
    assert!(output.document.contains("password=\"fixture,a=b\"") && output.document.contains("underlying-proxy=\"Edge\""));
    assert!(!output.document.contains("[Rule]") && !output.document.contains("[Proxy]"));
    let unsafe_tls = "A = https, host.test, 443, skip-cert-verify=true";
    assert!(matches!(Conversion::new(None, None, false).unwrap().add(Source::SurgeList, unsafe_tls).unwrap()
        .finish(Target::SurgeList, false), Err(Error::Unsupported { input: 1, node: 1, .. })));
}

#[test]
fn share_link_export_is_reviewed_private_and_never_drops_a_dialer() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("nodes.yaml");
    let output = dir.path().join("out.txt");
    let text = "proxies:\n  - {name: private-name, type: socks5, server: node.test, port: 1080, username: reader, password: 'test@pass#1'}\n";
    fs::write(&input, text).unwrap();
    let run = |args: &[&str]| {
        let result = Command::new(env!("CARGO_BIN_EXE_cn")).args(["sub", "convert", "--from", "clash", "--to", "uri-list", "--input"])
            .arg(&input).args(args).output().unwrap();
        for bytes in [&result.stdout, &result.stderr] {
            let out = String::from_utf8_lossy(bytes);
            for omitted in ["reader", "node.test", "private-name", "pass#1", "pass%231"] { assert!(!out.contains(omitted)); }
        }
        result
    };
    let preview = run(&["--preview"]);
    assert!(preview.status.success() && !output.exists());
    let review: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    let args = ["--expect-revision", review["revision"].as_str().unwrap(), "--output", output.to_str().unwrap()];
    assert!(run(&args).status.success());
    let rendered = fs::read_to_string(&output).unwrap();
    assert!(rendered == "socks5://reader:test%40pass%231@node.test:1080#private-name\n");
    assert!(!run(&args).status.success());
    fs::write(&input, format!("{text}  - {{name: chained, type: http, server: x.test, port: 8080, dialer-proxy: private-name}}\n")).unwrap();
    assert!(!run(&["--preview"]).status.success());
}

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
fn reviewed_export_binds_inputs_even_when_the_output_would_be_identical() {
    use std::path::Path;
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("first");
    let b = dir.path().join("second");
    let dest = dir.path().join("reviewed.yaml");
    let first = "http://test:original-secret@first.example:80#Alpha";
    let second = "http://second.example:80#Bravo\nhttp://test:excluded-secret@third.example:80#Skip";
    fs::write(&a, first).unwrap();
    fs::write(&b, second).unwrap();
    let run = |paths: [&Path; 2], from: &str, to: &str, options: &[&str], revision: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["sub", "convert", "--from", from, "--to", to]);
        for path in paths { cmd.arg("--input").arg(path); }
        cmd.args(options);
        if let Some(rev) = revision {
            cmd.args(["--expect-revision", rev, "--output"]).arg(&dest);
        } else {
            cmd.arg("--preview");
        }
        let result = cmd.output().unwrap();
        for bytes in [&result.stderr, &result.stdout] {
            let text = String::from_utf8_lossy(bytes);
            for private in ["-secret", ".example", "Alpha", "Bravo", "Skip"] { assert!(!text.contains(private)); }
            if let Some(rev) = revision { assert!(!text.contains(rev)); }
        }
        result
    };
    let args = ["--sort", "--exclude", "^Skip$"];
    let preview = run([&a, &b], "auto", "clash", &args, None);
    assert!(preview.status.success());
    let report: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    let rev = report["revision"].as_str().unwrap();
    assert_eq!(rev.len(), 64);
    assert!(!dest.exists());
    let reject = |result: std::process::Output| {
        assert!(!result.status.success() && result.stdout.is_empty() && !dest.exists());
        assert!(String::from_utf8_lossy(&result.stderr).contains("preview again"));
    };
    reject(run([&b, &a], "auto", "clash", &args, Some(rev)));
    reject(run([&a, &b], "uri-list", "clash", &args, Some(rev)));
    reject(run([&a, &b], "auto", "singbox", &args, Some(rev)));
    for changed in [&["--exclude", "^Skip$"][..], &["--sort", "--filter", "^(Alpha|Bravo)$"],
                    &["--sort", "--exclude", "Skip"], &["--sort", "--exclude", "^Skip$", "--deduplicate"]] {
        reject(run([&a, &b], "auto", "clash", changed, Some(rev)));
    }
    fs::write(&b, second.replace("excluded-secret", "new-secret")).unwrap();
    reject(run([&a, &b], "auto", "clash", &args, Some(rev)));
    fs::write(&b, second).unwrap();
    fs::write(&a, first.replace("original-secret", "new-secret")).unwrap();
    reject(run([&a, &b], "auto", "clash", &args, Some(rev)));
    fs::write(&a, first).unwrap();
    let saved = run([&a, &b], "auto", "clash", &args, Some(rev));
    assert!(saved.status.success());
    let text = fs::read_to_string(&dest).unwrap();
    assert!(text.contains("original-secret") && !text.contains("excluded-secret"));
    fs::write(&dest, "existing").unwrap();
    assert!(!run([&a, &b], "auto", "clash", &args, Some(rev)).status.success());
    assert_eq!(fs::read_to_string(dest).unwrap(), "existing");
}

#[test]
fn mixed_files_keep_order_and_reject_the_entire_batch_on_loss() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.json");
    let inputs = [
        "socks5://alice:fixture-private@west.example:1080#West",
        "c29ja3M1Oi8vbG9jYWxob3N0OjEwODAjQQ==",
        "# local\nEast = http,east.example,8080",
        "# local\nproxies: [{name: North, type: http, server: north.example, port: 80}]",
        r#"{ "outbounds": [{"type":"http","tag":"South","server":"south.example","server_port":8080}]}"#,
    ];
    let mut command = Command::new(env!("CARGO_BIN_EXE_cn"));
    command.args(["sub", "convert", "--from", "auto", "--to", "singbox", "--output"]).arg(&out);
    for (index, text) in inputs.iter().enumerate() {
        let path = dir.path().join(index.to_string());
        fs::write(&path, text).unwrap();
        command.arg("--input").arg(path);
    }
    let first = command.output().unwrap();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let data: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    let tags: Vec<_> = data["outbounds"].as_array().unwrap().iter().map(|n| n["tag"].as_str().unwrap()).collect();
    assert_eq!(tags, ["West", "A", "East", "North", "South"]);
    fs::remove_file(&out).unwrap();
    for bad in ["East=http,east.example,8080,ecn=true", "proxies: []\nrules: ['MATCH,DIRECT']",
        "\nunknown://fixture-private@east.example:80", "A=http,east.example,80\nhttp://west.example:80"] {
        fs::write(dir.path().join("2"), bad).unwrap();
        let reply = command.output().unwrap();
        let error = String::from_utf8_lossy(&reply.stderr);
        assert!(!reply.status.success() && !out.exists());
        assert!(error.contains("input 3") && !error.contains("fixture-private") && !error.contains(".example"));
    }
}

#[test]
fn append_requires_a_matching_address_grant_and_pipe_input_remains_private() {
    use std::{io::Write, process::{Command, Stdio}};
    let dir = tempfile::tempdir().unwrap();
    let address = dir.path().join("private-url");
    let output = dir.path().join("new");
    fs::write(&address, "https://feeds.test/sub?key=fixture\n").unwrap();
    let request = |options: &[&str]| {
        let response = Command::new(env!("CARGO_BIN_EXE_cn")).args(["sub","convert","--from","auto","--to","clash","--append-url-file"])
            .arg(&address).args(options).output().unwrap();
        for bytes in [&response.stdout, &response.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("fixture") && !text.contains("feeds.test") && !text.contains("private-url"));
        }
        response
    };
    let first = request(&["--preview"]);
    let plan: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(plan["status"], "download_permission_required");
    let grant = plan["address_sha256"].as_str().unwrap();
    fs::write(&address, "https://feeds.test/sub?key=fixture2\n").unwrap();
    let denied = request(&["--allow-download",grant,"--preview"]);
    assert!(!denied.status.success() && String::from_utf8_lossy(&denied.stderr).contains("not approved"));
    assert!(!request(&["--expect-revision",grant,"--output",output.to_str().unwrap()]).status.success());
    for raw in ["http://feeds.test/", "https://127.0.0.1/", "https://feeds.test:8443/", "https://user:fixture@feeds.test/"] {
        fs::write(&address, raw).unwrap();
        assert!(!request(&["--preview"]).status.success());
    }
    assert!(!output.exists());
    let mut child = Command::new(env!("CARGO_BIN_EXE_cn")).args(["sub","convert","--from","auto","--to","clash","--input","-","--preview"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"http://reader:fixture@feeds.test#edge").unwrap();
    let reply = child.wait_with_output().unwrap();
    assert!(reply.status.success() && reply.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&reply.stdout).unwrap();
    assert_eq!(result["nodes"], 1);
    assert!(!result.to_string().contains("fixture") && !result.to_string().contains("feeds.test"));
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
