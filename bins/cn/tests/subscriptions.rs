use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::Command,
    thread,
};

fn run(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("http_proxy", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .output()
        .unwrap();
    for data in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(data).contains("private-token"));
    }
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn direct_update_then_offline_inspect_list_and_trace() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = BufReader::new(&stream).lines().map(Result::unwrap);
            let first = request.next().unwrap();
            assert!(first.contains("private-token"));
            for line in request {
                if line.is_empty() {
                    break;
                }
            }
            let body = if first.contains("/clash") {
                "proxies: [{name: US-1, type: http, server: 127.0.0.1, port: 8081}]"
            } else {
                "US-2 = http, 127.0.0.1, 8082\nEU = socks5, 127.0.0.1, 1080"
            };
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nETag: test\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nsubscription-userinfo: upload=1;download=2; total=30;expire=40\r\n\r\n{body}",body.len()).unwrap();
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let state = state.to_str().unwrap();
    let profile = dir.path().join("profile.yaml");
    let profile = profile.to_str().unwrap();
    fs::write(
        profile,
        format!(
            r#"
proxies:
  - {{name: US-local, type: http, server: 127.0.0.1, port: 8080}}
proxy-providers:
  z: {{type: http, url: 'http://{addr}/clash?private-token'}}
  a: {{type: http, url: 'http://{addr}/surge?private-token', format: surge-list}}
proxy-groups:
  - {{name: pick, type: select, include-all: true, filter: '^US'}}
  - {{name: external, type: select, use: [z]}}
rules: ['MATCH,pick']
"#
        ),
    )
    .unwrap();
    let result = run(&["sub", "update", "--profile", profile, "--state-dir", state]);
    server.join().unwrap();
    assert_eq!(result["providers"][0]["source"], "http://127.0.0.1/…");
    let rows = run(&["sub", "list", "--state-dir", state]);
    assert_eq!(rows["providers"][0]["node_count"], 2);
    assert_eq!(rows["providers"][0]["subscription_userinfo"]["total"], 30);
    assert!(rows["providers"][0]["age_secs"].is_number());
    let meta: Value =
        serde_json::from_slice(&fs::read(dir.path().join("state/providers/a.json")).unwrap())
            .unwrap();
    assert_eq!(meta["etag"], "test");
    assert!(meta["last_modified"].is_string());
    assert_eq!(meta["sha256"].as_str().unwrap().len(), 64);
    let inspect = run(&[
        "profile",
        "inspect",
        "--profile",
        profile,
        "--state-dir",
        state,
    ]);
    let expected = json!(["US-local", "US-1", "US-2"]);
    assert_eq!(inspect["group_members"]["pick"], expected);
    assert_eq!(inspect["group_members"]["external"], json!(["US-1"]));
    let trace = run(&[
        "trace",
        "example.invalid",
        "--json",
        "--profile",
        profile,
        "--state-dir",
        state,
    ]);
    assert_eq!(trace["group_hops"][0]["members"], expected);
}
