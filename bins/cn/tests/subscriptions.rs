use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::Command,
    thread,
};

fn invoke(args: &[&str]) -> std::process::Output {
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
    output
}

fn run(args: &[&str]) -> Value {
    let output = invoke(args);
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

#[test]
fn failed_provider_does_not_starve_later_updates_or_erase_last_good_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().to_str().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(&profile, "proxy-providers:\n  a: {type: file, path: a.yaml}\n  b: {type: file, path: b.yaml}\nproxy-groups:\n  - {name: pick, type: select, use: [a, b]}\nrules: ['MATCH,pick']\n").unwrap();
    let profile = profile.to_str().unwrap();
    let write = |file: &str, node: &str| {
        fs::write(dir.path().join(file), format!("proxies: [{{name: {node}, type: http, server: 127.0.0.1, port: 8080}}]\n")).unwrap();
    };
    let update = ["sub", "update", "--profile", profile, "--state-dir", state];
    let inspect = ["profile", "inspect", "--profile", profile, "--state-dir", state];
    write("a.yaml", "first");
    write("b.yaml", "second");
    run(&update);
    fs::write(dir.path().join("a.yaml"), "proxies: []\n# private-token").unwrap();
    write("b.yaml", "replaced");
    let partial = invoke(&update);
    assert!(!partial.status.success());
    assert!(String::from_utf8_lossy(&partial.stderr).contains("a: invalid provider payload"));
    let health = run(&["sub", "list", "--state-dir", state]);
    assert_eq!(health["providers"][0]["health"], "stale");
    assert_eq!(health["providers"][1]["health"], "ok");
    assert_eq!(run(&inspect)["group_members"]["pick"], json!(["first", "replaced"]));
    write("a.yaml", "recovered");
    write("b.yaml", "not-selected");
    run(&["sub", "update", "--profile", profile, "--state-dir", state, "--provider", "a"]);
    assert_eq!(run(&inspect)["group_members"]["pick"], json!(["recovered", "replaced"]));
}

#[test]
fn refresh_failure_preserves_last_success_until_valid_replacement() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for (status, body) in [
            ("403 Forbidden", "private-token"),
            ("200 OK", "proxies: [{name: old, type: http, server: 127.0.0.1, port: 8080}]"),
            ("200 OK", "proxies: []\n# private-token"),
            ("200 OK", "proxies: [{name: new, type: http, server: 127.0.0.1, port: 8081}]"),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            for line in BufReader::new(&stream).lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().to_str().unwrap();
    let profile = dir.path().join("profile.yaml");
    let profile = profile.to_str().unwrap();
    let config = |source: &str| {
        format!("proxy-providers:\n  feed: {{{source}}}\nproxy-groups:\n  - {{name: pick, type: select, use: [feed]}}\nrules: ['MATCH,pick']\n")
    };
    let http = config(&format!("type: http, url: 'http://user:private-token@{addr}/private-token'"));
    fs::write(profile, &http).unwrap();
    let update = ["sub", "update", "--profile", profile, "--state-dir", state];
    let inspect = ["profile", "inspect", "--profile", profile, "--state-dir", state];
    let list = || run(&["sub", "list", "--state-dir", state])["providers"][0].take();
    let fail = || {
        let output = invoke(&update);
        assert!(!output.status.success());
        for data in [&output.stderr, &output.stdout] {
            assert!(!String::from_utf8_lossy(data).contains("http://"));
        }
        let record = fs::read_to_string(dir.path().join("providers/feed.error")).unwrap();
        assert!(!record.contains("private-token"));
        assert!(!record.contains("127.0.0.1"));
    };
    fail();
    let first = list();
    assert_eq!(first["health"], "failed");
    assert_eq!(first["last_error"], "http");
    assert!(first["last_error_at"].is_number());
    assert!(first["last_success_at"].is_null());

    let success = run(&update);
    let fetched = &success["providers"][0]["fetched_at"];
    assert!(fetched.is_number());
    let cache = dir.path().join("providers/feed.yaml");
    let previous = fs::read(&cache).unwrap();
    fail();
    let stale = list();
    assert_eq!(stale["health"], "stale");
    assert_eq!(stale["last_error"], "invalid_payload");
    assert_eq!(&stale["last_success_at"], fetched);
    assert_eq!(stale["sha256"], success["providers"][0]["sha256"]);
    assert_eq!(fs::read(&cache).unwrap(), previous);
    assert_eq!(run(&inspect)["group_members"]["pick"], json!(["old"]));

    fs::write(profile, config("type: file, path: private-token.yaml")).unwrap();
    let lock = fs::OpenOptions::new().write(true).open(dir.path().join("providers/feed.lock")).unwrap();
    fs2::FileExt::try_lock_exclusive(&lock).unwrap();
    let busy = invoke(&update);
    assert!(!busy.status.success());
    assert!(String::from_utf8_lossy(&busy.stderr).contains("refresh already in progress"));
    assert_eq!(list()["last_error"], "invalid_payload");
    assert_eq!(fs::read(&cache).unwrap(), previous);
    drop(lock);
    fail();
    let changed = list();
    assert_eq!(changed["health"], "failed");
    assert_eq!(changed["last_error"], "file");
    assert!(changed["last_success_at"].is_null());
    assert_eq!(fs::read(&cache).unwrap(), previous);

    fs::write(profile, http).unwrap();
    run(&update);
    server.join().unwrap();
    let recovered = list();
    assert_eq!(recovered["health"], "ok");
    assert!(recovered["last_error"].is_null());
    assert!(recovered["last_error_at"].is_null());
    assert_eq!(recovered["last_success_at"], recovered["fetched_at"]);
    assert_eq!(run(&inspect)["group_members"]["pick"], json!(["new"]));
}
