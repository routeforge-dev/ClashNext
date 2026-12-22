//! `cn requests` end-to-end: HTTP proxy inbound (absolute-form) -> loopback origin, request
//! rules (`URL-REGEX`, `USER-AGENT`, `PROTOCOL`) and the live request log. Loopback only.

use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(10);

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_cn(args: &[&str]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cn {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Loopback origin with successful, error, and unanswered requests.
fn spawn_origin() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            thread::spawn(move || {
                s.set_read_timeout(Some(WAIT)).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                if buf.starts_with(b"GET /unanswered ") { return; }
                if buf.starts_with(b"GET /unavailable ") {
                    let _ = s.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok",
                );
            });
        }
    });
    addr
}

/// Sends an absolute-form request through the HTTP proxy inbound and returns the response.
fn proxy_get(proxy: SocketAddr, url: &str, user_agent: &str) -> String {
    let mut s = TcpStream::connect_timeout(&proxy, WAIT).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    let authority = url
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    write!(
        s,
        "GET {url} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\nProxy-Connection: keep-alive\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn requests_cli_lists_http_proxy_requests_and_request_rules_route() {
    let origin = spawn_origin();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(
        &profile,
        "\
mixed-port: 0
rules:
  - 'URL-REGEX,^http://127\\.0\\.0\\.1:[0-9]+/blocked,REJECT'
  - 'USER-AGENT,BadBot*,REJECT'
  - 'PROTOCOL,HTTP,DIRECT'
  - 'MATCH,REJECT'
",
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "proxy",
            "serve",
            "--sandbox-loopback",
            "--control",
            "127.0.0.1:0",
            "--profile",
            profile.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready: Value =
        serde_json::from_str(&rx.recv_timeout(WAIT).unwrap().unwrap().unwrap()).unwrap();
    let proxy: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let control = ready["control"].as_str().unwrap().to_owned();

    // Allowed by PROTOCOL,HTTP through the absolute-form HTTP proxy inbound.
    let ok_url = format!("http://{origin}/hello?x=1");
    let resp = proxy_get(proxy, &ok_url, "Mozilla/5.0 (cn-test)");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("origin-ok"), "{resp}");

    // URL-REGEX and USER-AGENT rules reject before dialing.
    let blocked = proxy_get(proxy, &format!("http://{origin}/blocked/1"), "Mozilla/5.0");
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    let bot = proxy_get(proxy, &format!("http://{origin}/bot"), "BadBot/2.1");
    assert!(bot.starts_with("HTTP/1.1 403"), "{bot}");

    // The request log contains the allowed request with its rule, policy and status.
    let mut doc = Value::Null;
    for _ in 0..50 {
        doc =
            serde_json::from_slice(&run_cn(&["requests", "--control", &control, "--json"]).stdout)
                .unwrap();
        if doc["requests"][0]["status"].as_u64().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(doc["schema_version"], 3);
    assert_eq!(doc["supported"], true);
    let requests = doc["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 1, "{doc}");
    let req = &requests[0];
    assert_eq!(req["protocol"], "http");
    assert_eq!(req["method"], "GET");
    assert_eq!(req["url"], format!("http://{origin}/hello"));
    assert!(!doc.to_string().contains("?x=1"));
    assert_eq!(req["user_agent"], "Mozilla/5.0 (cn-test)");
    assert_eq!(req["rule"], "PROTOCOL[2]");
    assert_eq!(req["node"], "DIRECT");
    assert_eq!(req["status"], 200);
    assert!(req["download"].as_u64().unwrap() > 0);

    // --limit and the human table.
    for i in 0..3 {
        proxy_get(proxy, &format!("http://{origin}/more/{i}"), "curl/8");
    }
    let limited: Value = serde_json::from_slice(
        &run_cn(&["requests", "--control", &control, "--json", "--limit", "2"]).stdout,
    )
    .unwrap();
    let limited = limited["requests"].as_array().unwrap();
    assert_eq!(limited.len(), 2);
    assert!(
        limited[0]["seq"].as_u64() > limited[1]["seq"].as_u64(),
        "newest first"
    );
    assert_eq!(limited[0]["url"], format!("http://{origin}/more/2"));
    let human = String::from_utf8(run_cn(&["requests", "--control", &control]).stdout).unwrap();
    assert!(human.contains("/hello") && !human.contains("?x=1"), "{human}");
    assert!(human.contains("PROTOCOL[2]"), "{human}");

    // Filtering by substring, protocol, status, and --failed.
    let by_path: Value = serde_json::from_slice(
        &run_cn(&[
            "requests", "--control", &control, "--json", "--filter", "/more/1",
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(by_path["total"], 4);
    assert_eq!(by_path["matched"], 1);
    assert_eq!(by_path["requests"].as_array().unwrap().len(), 1);
    assert_eq!(by_path["requests"][0]["url"], format!("http://{origin}/more/1"));

    let by_proto: Value = serde_json::from_slice(
        &run_cn(&[
            "requests", "--control", &control, "--json", "--protocol", "https",
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(by_proto["matched"], 0);
    assert!(by_proto["requests"].as_array().unwrap().is_empty());

    let by_status: Value = serde_json::from_slice(
        &run_cn(&[
            "requests", "--control", &control, "--json", "--status", "200", "--filter", "direct",
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(by_status["matched"], 4);

    let failed: Value = serde_json::from_slice(
        &run_cn(&[
            "requests", "--control", &control, "--json", "--failed",
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(failed["matched"], 0);

    let unavailable = format!("http://{origin}/unavailable");
    let unanswered = format!("http://{origin}/unanswered");
    assert!(proxy_get(proxy, &unavailable, "curl/8").starts_with("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 503"));
    proxy_get(proxy, &unanswered, "curl/8");
    let select = |flag: &str| -> Value {
        serde_json::from_slice(&run_cn(&["requests", "--control", &control, "--json", flag]).stdout).unwrap()
    };
    let errors = select("--http-error");
    assert_eq!(errors["matched"], 1);
    assert_eq!(errors["requests"][0]["url"], unavailable);
    assert_eq!(errors["requests"][0]["status"], 503);
    let unknown = select("--unanswered");
    assert_eq!(unknown["matched"], 1);
    assert_eq!(unknown["requests"][0]["url"], unanswered);
    assert!(unknown["requests"][0].get("failure").is_none());
    assert_eq!(select("--failed")["matched"], 2);
    for incompatible in [&["--http-error"][..], &["--status", "503"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["requests", "--control", &control, "--unanswered"]).args(incompatible).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
    }

    let status: Value =
        serde_json::from_slice(&run_cn(&["status", "--control", &control, "--json"]).stdout)
            .unwrap();
    assert_eq!(status["capabilities"]["requests"], true);
}

#[test]
fn opted_in_http_scripts_add_only_metadata_headers() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    let script = dir.path().join("request.js");
    fs::write(&profile, "mixed-port: 0\nrules: ['MATCH,DIRECT']\n").unwrap();
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = origin.local_addr().unwrap();
    let (observed, received) = mpsc::channel();
    let echo = thread::spawn(move || {
        for _ in 0..3 {
            let (mut socket, _) = origin.accept().unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            let mut wire = Vec::new();
            socket.read_to_end(&mut wire).unwrap();
            observed.send(wire).unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n").unwrap();
            thread::sleep(Duration::from_millis(10));
            socket.write_all(b"Connection: close\r\n\r\n4\r\nDATA\r\n0\r\n\r\n").unwrap();
        }
    });
    for (source, patched) in [
        (None, false),
        (Some("if ($request.body || $request.headers || $request.url) throw Error(); $done({headers:{'X-ClashNext-Script-Test':$request.method}});"), true),
        (Some("throw Error('test failure');"), false),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cn"));
        command.args(["proxy", "serve", "--sandbox-loopback", "--profile"]).arg(&profile);
        if let Some(source) = source {
            fs::write(&script, source).unwrap();
            command.arg("--http-request-script").arg(&script);
            let response = dir.path().join("response.js");
            let response_source = if patched {
                "if ($response.body || $response.headers || $request.url) throw Error(); $done({headers:{'X-ClashNext-Script-Status':String($response.status)}});"
            } else {
                "throw Error('response test failure');"
            };
            fs::write(&response, response_source).unwrap();
            command.arg("--http-response-script").arg(&response);
            let rule = dir.path().join("allow-original.js");
            fs::write(&rule, "$done(false)").unwrap();
            command.arg("--http-rule-script").arg(&rule);
        }
        let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let _daemon = Daemon(child);
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || { let _ = tx.send(BufReader::new(stdout).lines().next()); });
        let ready: Value = serde_json::from_str(&rx.recv_timeout(WAIT).unwrap().unwrap().unwrap()).unwrap();
        let proxy: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
        let mut socket = TcpStream::connect_timeout(&proxy, WAIT).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        write!(socket, "POST http://{addr}/test?q=private HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 4\r\n\r\nDATA").unwrap();
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        let response_patch = if patched { "x-clashnext-script-status: 200\r\n" } else { "" };
        assert_eq!(response, format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n{response_patch}\r\n4\r\nDATA\r\n0\r\n\r\n"));
        let patch = if patched { "x-clashnext-script-test: POST\r\n" } else { "" };
        let expected = format!("POST /test?q=private HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 4\r\nConnection: close\r\n{patch}\r\nDATA");
        assert_eq!(received.recv_timeout(WAIT).unwrap(), expected.as_bytes());
    }
    echo.join().unwrap();
}

#[test]
fn script_rule_only_adds_rejection_and_never_dials_on_error() {
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    origin.set_nonblocking(true).unwrap();
    let addr = origin.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    let rule = dir.path().join("rule.js");
    for (source, baseline, status) in [
        ("$done($request.method === 'GET')", "DIRECT", "403"),
        ("$done({matched:true})", "DIRECT", "403"),
        ("$done({matched:false,destination:'ignored'})", "DIRECT", "503"),
        ("throw Error('rule failure')", "DIRECT", "503"),
        ("$done({matched:false})", "REJECT", "403"),
    ] {
        fs::write(&profile, format!("mixed-port: 0\nrules: ['MATCH,{baseline}']\n")).unwrap();
        fs::write(&rule, source).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["proxy", "serve", "--sandbox-loopback", "--profile"])
            .arg(&profile).arg("--http-rule-script").arg(&rule)
            .stdout(Stdio::piped()).spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let _daemon = Daemon(child);
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || { let _ = tx.send(BufReader::new(stdout).lines().next()); });
        let ready: Value = serde_json::from_str(&rx.recv_timeout(WAIT).unwrap().unwrap().unwrap()).unwrap();
        let proxy: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
        let response = proxy_get(proxy, &format!("http://{addr}/"), "test");
        assert!(response.starts_with(&format!("HTTP/1.1 {status}")), "{response}");
        assert_eq!(origin.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }
}
