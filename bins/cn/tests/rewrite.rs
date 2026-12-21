//! End-to-end tests for F4 HTTP/1.x URL/header/body rewrites and Map Local.

use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(10);
const SECRET: &str = "private-controller-key";

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_echo_origin() -> SocketAddr {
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
                let req = String::from_utf8_lossy(&buf);
                let first_line = req.lines().next().unwrap_or_default();
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let body = if path.starts_with("/json") {
                    r#"{"pro":false,"ads":1,"keep":"ok"}"#.to_owned()
                } else if path.starts_with("/headers") {
                    req.into_owned()
                } else {
                    format!("hello {path}")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Origin: raw\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    addr
}

fn proxy_get(proxy: SocketAddr, url: &str, extra_headers: &str) -> String {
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
        "GET {url} HTTP/1.1\r\nHost: {authority}\r\n{extra_headers}Proxy-Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn start_proxy(
    profile: &std::path::Path,
    extra_args: &[&str],
) -> (Daemon, SocketAddr, SocketAddr, Option<SocketAddr>) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args([
        "proxy",
        "serve",
        "--profile",
        profile.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
        "--control",
        "127.0.0.1:0",
        "--sandbox-loopback",
    ])
    .args(extra_args)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut daemon = Daemon(cmd.spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let _ = tx.send(line);
        }
    });
    let ready = rx.recv_timeout(WAIT).expect("proxy ready line");
    let doc: Value = serde_json::from_str(&ready).unwrap();
    let listen: SocketAddr = doc["listening"].as_str().unwrap().parse().unwrap();
    let control: SocketAddr = doc["control"].as_str().unwrap().parse().unwrap();
    let http = doc["http_controller"].as_str().map(|s| s.parse().unwrap());
    (daemon, listen, control, http)
}

fn assert_redacted(text: &str) {
    assert!(!text.contains("private-") && !text.contains("http://127.0.0.1:"));
}

fn controller_cli(addr: SocketAddr, args: &[&str], secret: &str, error: Option<&str>) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .arg("--http-controller")
        .arg(format!("http://{addr}"))
        .args(["--secret", secret])
        .output()
        .unwrap();
    let note = String::from_utf8_lossy(&out.stderr);
    assert_redacted(&note);
    let stdout = String::from_utf8_lossy(&out.stdout);
    if args.first() == Some(&"status") {
        // General snapshots include request paths, but not query strings or private payloads.
        for field in [SECRET, "private-query", "private-mapped", "private-client", "private-response",
                      "private-input", "private-output", "private-assets", "private-rules"] {
            assert!(!stdout.contains(field), "unexpected private data in runtime snapshot");
        }
    } else {
        assert_redacted(&stdout);
    }
    if let Some(message) = error {
        assert!(!out.status.success() && out.stdout.is_empty() && note.contains(message), "{note}");
        return Value::Null;
    }
    assert!(out.status.success(), "{note}");
    serde_json::from_slice(&out.stdout).unwrap()
}

fn controller_http(addr: SocketAddr, method: &str, path: &str, body: &str, expected: u16) -> Value {
    let mut stream = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {SECRET}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    assert_redacted(&raw);
    let (head, payload) = raw.split_once("\r\n\r\n").unwrap();
    assert_eq!(head.split_whitespace().nth(1).unwrap().parse::<u16>().unwrap(), expected);
    if expected == 200 { serde_json::from_str(payload).unwrap() } else { Value::Null }
}

fn controlled_proxy(dir: &std::path::Path, origin: SocketAddr, allow: bool) -> (Daemon, SocketAddr, SocketAddr) {
    let profile = dir.join("profile.yaml");
    let module = dir.join("private-rules.sgmodule");
    let assets = dir.join("private-assets");
    fs::write(&profile, "mixed-port: 0\nrules: ['MATCH,DIRECT']\n").unwrap();
    fs::create_dir(&assets).unwrap();
    fs::write(assets.join("private-file.txt"), "private-mapped").unwrap();
    fs::write(&module, format!(r#"[URL Rewrite]
^http://{origin}/private-local - reject
^http://{origin}/private-go http://{origin}/headers/private-final header
[Header Rewrite]
http-request ^http://{origin}/headers/ header-replace X-Client private-client
http-response ^http://{origin}/headers/private-final header-replace X-Origin private-response
http-response ^http://{origin}/headers/private-same header-replace X-Origin raw
[Body Rewrite]
http-response ^http://{origin}/headers/ private-input private-output
[Map Local]
^http://{origin}/private-local file="private-file.txt" data-type=text status-code=201
"#)).unwrap();
    let mut args = vec![
        "--http-controller", "127.0.0.1:0", "--controller-secret", SECRET,
        "--rewrite-module", module.to_str().unwrap(), "--map-local-dir", assets.to_str().unwrap(),
    ];
    if allow { args.push("--allow-rewrite-control"); }
    let (daemon, proxy, _, http) = start_proxy(&profile, &args);
    (daemon, proxy, http.unwrap())
}

#[test]
fn loading_a_module_does_not_authorize_rewrite_control() {
    let dir = tempfile::tempdir().unwrap();
    let origin = spawn_echo_origin();
    let (_daemon, proxy, addr) = controlled_proxy(dir.path(), origin, false);
    controller_cli(addr, &["rewrite", "status"], SECRET, Some("403"));
    controller_cli(addr, &["rewrite", "set", "--enabled", "false", "--generation", "1"], SECRET, Some("403"));
    let mapped = proxy_get(proxy, &format!("http://{origin}/private-local"), "");
    assert!(mapped.starts_with("HTTP/1.1 201") && mapped.ends_with("private-mapped"));
}

#[test]
fn authorized_rewrite_session_tracks_real_changes_across_pause_and_resume() {
    let dir = tempfile::tempdir().unwrap();
    let origin = spawn_echo_origin();
    let (_daemon, proxy, addr) = controlled_proxy(dir.path(), origin, true);
    let status = || controller_cli(addr, &["rewrite", "status"], SECRET, None);
    let set = |enabled: &str, generation: &str, error: Option<&str>| {
        controller_cli(addr, &["rewrite", "set", "--enabled", enabled, "--generation", generation], SECRET, error)
    };
    let snapshot = |enabled: bool| {
        let doc = controller_cli(addr, &["status", "--json"], SECRET, None);
        assert_eq!(doc["capabilities"]["rewrite"], enabled);
    };
    let report = |enabled: bool, generation: u64, mapped: u64, forwarded: u64| json!({
        "enabled": enabled, "generation": generation,
        "counts": {"map_local":1, "url":2, "header":3, "body":1},
        "hits": {"map_local":mapped, "url":forwarded, "request_headers":forwarded,
                 "response_headers":forwarded, "response_body":forwarded}
    });
    controller_cli(addr, &["rewrite", "status"], "private-wrong", Some("401"));
    controller_cli(addr, &["rewrite", "set", "--enabled", "false", "--generation", "1"], "private-wrong", Some("401"));
    controller_cli(addr, &["rewrite", "status"], "private-key\r\ninvalid", Some("--secret"));
    controller_cli(addr, &["rewrite", "set", "--generation", "1"], SECRET, Some("--enabled"));
    for body in [
        r#"{"enabled":false,"generation":1,"path":"private-rules.sgmodule"}"#,
        r#"{"enabled":false,"generation":1,"map_local_dir":"private-assets"}"#,
        r#"{"enabled":false}"#,
        r#"{"enabled":"false","generation":1}"#,
        r#"{"enabled":false,"generation":-1}"#,
        r#"[false,1]"#,
    ] {
        controller_http(addr, "PATCH", "/v2/rewrite", body, 400);
    }
    controller_http(addr, "GET", "/v2/rewrite?path=private-file", "", 400);
    controller_http(addr, "GET", "/v2/rewrite", r#"{"path":"private-file"}"#, 400);
    let initial = report(true, 1, 0, 0);
    assert_eq!(controller_http(addr, "GET", "/v2/rewrite", "", 200), initial);
    assert_eq!(status(), initial);
    assert_eq!(set("true", "1", None), initial);
    snapshot(true);

    let get = |path: &str, headers: &str| proxy_get(proxy, &format!("http://{origin}{path}"), headers);
    let local = "/private-local?private-query";
    let mapped = || {
        let response = get(local, "");
        assert!(response.starts_with("HTTP/1.1 201") && response.ends_with("private-mapped"));
    };
    let headers = "X-Client: private-original\r\nX-Test: private-input\r\n";
    let forwarded = || {
        let response = get("/private-go", headers);
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("X-Origin: private-response"));
        assert!(body.starts_with("GET /headers/private-final HTTP/1.1\r\n"));
        assert!(body.contains("X-Client: private-client\r\n"));
        assert!(body.contains("X-Test: private-output\r\n"));
    };
    mapped(); // Map Local wins over the matching URL reject.
    assert_eq!(status(), report(true, 1, 1, 0));
    forwarded();
    let same = get("/headers/private-same", "X-Client: private-client\r\n");
    assert!(same.contains("X-Origin: raw\r\n") && same.contains("X-Client: private-client\r\n"));
    assert_eq!(status(), report(true, 1, 1, 1));

    let paused = report(false, 2, 1, 1);
    assert_eq!(set("false", "1", None), paused);
    set("true", "1", Some("409"));
    assert_eq!(set("false", "2", None), paused);
    snapshot(false);
    assert!(get(local, "").ends_with("hello /private-local?private-query"));
    assert!(get("/private-go", headers).ends_with("hello /private-go"));
    let plain = get("/headers/private-final", headers);
    assert!(plain.contains("X-Origin: raw\r\n") && plain.contains(headers));
    assert_eq!(status(), paused);

    assert_eq!(set("true", "2", None), report(true, 3, 1, 1));
    snapshot(true);
    mapped();
    forwarded();
    let mut expected = report(true, 3, 2, 2);
    let request_only = get("/headers/private-same", "X-Client: private-original\r\n");
    assert!(request_only.contains("X-Client: private-client\r\n"));
    expected["hits"]["request_headers"] = json!(3);
    assert_eq!(status(), expected);
    assert_eq!(controller_http(addr, "GET", "/v2/rewrite", "", 200), expected);
}

#[test]
fn offline_review_respects_priority_and_never_echoes_private_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("private-base.sgmodule");
    let overlay = dir.path().join("private-overlay.yaml");
    fs::write(&base, "[URL Rewrite]\n^http://example.test/local - reject\n^http://example.test/old http://example.test/new header\n[Map Local]\n^http://example.test/local data=\"private-first\" status-code=201\n").unwrap();
    fs::write(&overlay, r#"map_locals:
  - {match: '^http://example.test/local', body: private-second, status_code: 202}
header_rewrites:
  - {match: '^http://example.test/new', phase: request, name: X-Example, action: add, value: private-header}
  - {match: '^http://example.test/new', phase: response, name: X-Other, action: delete}
body_rewrites:
  - {match: '^http://example.test/new', json_set: /private-field, value: true}
"#).unwrap();
    let invoke = |input: Option<&str>, success: bool| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["rewrite", if input.is_some() { "test" } else { "inspect" }, "--module"])
            .arg(&base).arg("--module").arg(&overlay)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        if let Some(line) = input { child.stdin.take().unwrap().write_all(line.as_bytes()).unwrap(); }
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.success(), success, "{}", String::from_utf8_lossy(&out.stderr));
        for bytes in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("private-") && !text.contains("example.test"));
        }
        if !success { assert!(out.stdout.is_empty()); return Value::Null; }
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let summary = invoke(None, true);
    assert_eq!(summary["counts"], serde_json::json!({"map_local":2,"url":2,"header":2,"body":1}));
    assert_eq!(summary["applied"], false);
    assert!(summary.get("match").is_none());
    let mapped = invoke(Some("http://example.test/local?private-query\r\n"), true);
    assert_eq!(mapped["match"], serde_json::json!({"action":"map_local","index":0,"status":202}));
    let retargeted = invoke(Some("http://example.test/old#private-fragment\n"), true);
    assert_eq!(retargeted["match"], serde_json::json!({"action":"retarget","index":1,
        "eligible":{"request_headers":[0],"response_headers":[1],"response_bodies":[0]}}));
    for invalid in ["", "file:///private-file", "http://private-user@example.test/", "http://example.test/\nprivate-line"] {
        invoke(Some(invalid), false);
    }
    let mut exact = "https://example.test/".to_owned();
    exact.push_str(&"x".repeat(8192 - exact.len()));
    assert_eq!(invoke(Some(&exact), true)["match"]["action"], "forward");
    exact.push('x');
    invoke(Some(&exact), false);
    fs::write(&overlay, "[URL Rewrite]\n^http://example.test - private-invalid\n").unwrap();
    invoke(None, false);
}

#[cfg(unix)]
#[test]
fn offline_review_rejects_a_link_escaping_the_map_local_root() {
    let dir = tempfile::tempdir().unwrap();
    let assets = dir.path().join("assets");
    fs::create_dir(&assets).unwrap();
    fs::write(dir.path().join("private.txt"), "private-payload").unwrap();
    std::os::unix::fs::symlink(dir.path(), assets.join("outside")).unwrap();
    let module = dir.path().join("private.sgmodule");
    fs::write(&module, "[Map Local]\n^http://example.test/ file=\"outside/private.txt\"\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cn")).args(["rewrite", "inspect", "--module"])
        .arg(module).arg("--map-local-dir").arg(assets).output().unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
    let note = String::from_utf8(out.stderr).unwrap();
    assert!(note.contains("expected a directory without links") && !note.contains("private"));
}

#[test]
fn rewrite_modules_and_map_local_end_to_end() {
    let origin = spawn_echo_origin();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(&profile, "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();

    let assets = dir.path().join("assets");
    fs::create_dir_all(&assets).unwrap();
    fs::write(assets.join("mock.json"), r#"{"mapped":"file"}"#).unwrap();

    let mod1 = dir.path().join("base.sgmodule");
    fs::write(
        &mod1,
        format!(
            "#!name=Base rewrite\n\
[URL Rewrite]\n\
^http://{origin}/old/(.*) http://{origin}/new/$1 302\n\
^http://{origin}/ads/ - reject-dict\n\
^http://{origin}/alias/(.*) http://{origin}/target/$1 header\n\
[Header Rewrite]\n\
http-request ^http://{origin}/headers header-replace X-Client ClashNext\n\
http-request ^http://{origin}/headers header-del X-Strip\n\
http-response ^http://{origin}/headers header-add X-Resp-Added ok\n\
http-response ^http://{origin}/headers header-replace X-Origin rewritten\n\
[Body Rewrite]\n\
http-response ^http://{origin}/json json-set /pro true\n\
http-response ^http://{origin}/json json-del /ads\n\
http-response ^http://{origin}/text hello world\n\
[Map Local]\n\
^http://{origin}/local/inline data=\"{{\\\"mapped\\\":\\\"inline\\\"}}\" data-type=json status-code=201\n\
^http://{origin}/local/file file=\"mock.json\" data-type=json status-code=200\n"
        ),
    )
    .unwrap();

    // Later module overrides earlier module on the same URL pattern.
    let mod2 = dir.path().join("override.sgmodule");
    fs::write(
        &mod2,
        format!(
            "#!name=Override\n\
[Map Local]\n\
^http://{origin}/local/inline data=\"override-wins\" data-type=text status-code=202\n"
        ),
    )
    .unwrap();

    let (_daemon, proxy, control, _) = start_proxy(
        &profile,
        &[
            "--rewrite-module",
            mod1.to_str().unwrap(),
            "--rewrite-module",
            mod2.to_str().unwrap(),
            "--map-local-dir",
            assets.to_str().unwrap(),
        ],
    );

    // capabilities.rewrite is true when active.
    let status_out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["status", "--control", &control.to_string(), "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status["capabilities"]["rewrite"], true);

    // 1. Map Local (later module wins over earlier module)
    let inline = proxy_get(proxy, &format!("http://{origin}/local/inline"), "");
    assert!(inline.starts_with("HTTP/1.1 202"), "{inline}");
    assert!(inline.ends_with("override-wins"), "{inline}");

    // 2. File-backed Map Local
    let file_mapped = proxy_get(proxy, &format!("http://{origin}/local/file"), "");
    assert!(file_mapped.starts_with("HTTP/1.1 200 OK"), "{file_mapped}");
    assert!(file_mapped.ends_with(r#"{"mapped":"file"}"#), "{file_mapped}");

    // 3. URL Rewrite 302 redirect
    let redir = proxy_get(proxy, &format!("http://{origin}/old/item"), "");
    assert!(redir.starts_with("HTTP/1.1 302 Found"), "{redir}");
    assert!(redir.contains(&format!("Location: http://{origin}/new/item\r\n")), "{redir}");

    // 4. URL Rewrite reject-dict
    let rej = proxy_get(proxy, &format!("http://{origin}/ads/1"), "");
    assert!(rej.starts_with("HTTP/1.1 200 OK"), "{rej}");
    assert!(rej.ends_with("{}"), "{rej}");

    // 5. URL Rewrite header (retargets origin path)
    let aliased = proxy_get(proxy, &format!("http://{origin}/alias/42"), "");
    assert!(aliased.starts_with("HTTP/1.1 200 OK"), "{aliased}");
    assert!(aliased.ends_with("hello /target/42"), "{aliased}");

    // 6. Request and Response Header Rewrite
    let hdrs = proxy_get(
        proxy,
        &format!("http://{origin}/headers"),
        "X-Client: Old\r\nX-Strip: secret\r\n",
    );
    assert!(hdrs.contains("X-Resp-Added: ok\r\n"), "{hdrs}");
    assert!(hdrs.contains("X-Origin: rewritten\r\n"), "{hdrs}");
    assert!(hdrs.contains("X-Client: ClashNext"), "{hdrs}");
    assert!(!hdrs.contains("X-Strip: secret"), "{hdrs}");

    // 7. Response JSON Body Rewrite
    let json_resp = proxy_get(proxy, &format!("http://{origin}/json"), "");
    let body = json_resp.split("\r\n\r\n").nth(1).unwrap();
    let parsed: Value = serde_json::from_str(body).unwrap();
    assert_eq!(parsed["pro"], true);
    assert!(parsed.get("ads").is_none());
    assert_eq!(parsed["keep"], "ok");

    // 8. Response Regex Body Rewrite
    let text_resp = proxy_get(proxy, &format!("http://{origin}/text"), "");
    assert!(text_resp.ends_with("world /text"), "{text_resp}");

    // 9. Path traversal in file-backed Map Local is rejected at startup
    let bad_mod = dir.path().join("bad.sgmodule");
    fs::write(
        &bad_mod,
        format!("[Map Local]\n^http://{origin}/x file=\"../profile.yaml\"\n"),
    )
    .unwrap();
    let failed = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "proxy",
            "serve",
            "--profile",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--rewrite-module",
            bad_mod.to_str().unwrap(),
            "--map-local-dir",
            assets.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!failed.status.success());
}
