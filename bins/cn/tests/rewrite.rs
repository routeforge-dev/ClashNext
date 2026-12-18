//! End-to-end tests for F4 HTTP/1.x URL/header/body rewrites and Map Local.

use serde_json::Value;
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

fn start_proxy(profile: &std::path::Path, extra_args: &[&str]) -> (Daemon, SocketAddr, SocketAddr) {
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
    let mut child = cmd.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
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
    (Daemon(child), listen, control)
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

    let (_daemon, proxy, control) = start_proxy(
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
