//! End-to-end tests for optional fail-closed Kill Switch (4.2-S).
//!
//! Verifies:
//! - Armed Kill Switch permits normal traffic until a fault occurs.
//! - Voluntary disconnect closes active sessions without tripping the Kill Switch.
//! - Abnormal fault trip blocks all new TCP traffic (including DIRECT) and surfaces in `/v2/snapshot`.
//! - Explicit reset restores traffic while keeping the Kill Switch armed.
//! - Disarming clears a tripped state for guaranteed user recovery.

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

fn spawn_origin() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            thread::spawn(move || {
                s.set_read_timeout(Some(WAIT)).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    addr
}

fn proxy_get(proxy: SocketAddr, origin: SocketAddr) -> String {
    let mut s = TcpStream::connect_timeout(&proxy, WAIT).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    write!(
        s,
        "GET http://{origin}/ HTTP/1.1\r\nHost: {origin}\r\nProxy-Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn ctrl_req(ctrl: SocketAddr, method: &str, path: &str, secret: &str, body: Option<&str>) -> (u16, Value) {
    let mut s = TcpStream::connect_timeout(&ctrl, WAIT).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    let payload = body.unwrap_or("");
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {ctrl}\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    )
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, body_str) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let json = if body_str.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body_str).unwrap()
    };
    (status, json)
}

#[test]
fn kill_switch_distinguishes_voluntary_disconnect_fault_trip_and_recovery() {
    let origin = spawn_origin();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(&profile, "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let secret = "ks-test-secret";

    let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "proxy",
            "serve",
            "--profile",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--http-controller",
            "127.0.0.1:0",
            "--controller-secret",
            secret,
            "--sandbox-loopback",
            "--kill-switch",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let _ = tx.send(line);
        }
    });
    let ready: Value = serde_json::from_str(&rx.recv_timeout(WAIT).unwrap()).unwrap();
    let proxy: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let ctrl: SocketAddr = ready["http_controller"].as_str().unwrap().parse().unwrap();

    // 1. Armed but not tripped: snapshot reports kill_switch=true, kill_switch_tripped=false, traffic passes.
    let (code, snap) = ctrl_req(ctrl, "GET", "/v2/snapshot", secret, None);
    assert_eq!(code, 200);
    assert_eq!(snap["takeover"]["kill_switch"], true);
    assert_eq!(snap["takeover"]["kill_switch_tripped"], false);
    assert!(proxy_get(proxy, origin).starts_with("HTTP/1.1 200 OK"));

    // 2. Voluntary disconnect does NOT trip the Kill Switch.
    let (code, disc) = ctrl_req(ctrl, "PUT", "/v2/kill-switch", secret, Some(r#"{"action":"disconnect"}"#));
    assert_eq!(code, 200);
    assert_eq!(disc["enabled"], true);
    assert_eq!(disc["tripped"], false);
    assert!(proxy_get(proxy, origin).starts_with("HTTP/1.1 200 OK"));

    // 3. Abnormal fault trips the Kill Switch: even DIRECT is rejected with 403 Forbidden.
    let (code, tripped) = ctrl_req(
        ctrl,
        "PUT",
        "/v2/kill-switch",
        secret,
        Some(r#"{"action":"trip","reason":"tun_dropped"}"#),
    );
    assert_eq!(code, 200);
    assert_eq!(tripped["tripped"], true);
    let blocked = proxy_get(proxy, origin);
    assert!(blocked.starts_with("HTTP/1.1 403 Forbidden"), "{blocked}");
    let (_, snap) = ctrl_req(ctrl, "GET", "/v2/snapshot", secret, None);
    assert_eq!(snap["takeover"]["kill_switch_tripped"], true);

    // The diagnostic dial uses a separate path from the Mixed proxy. A rejected
    // result alone is not sufficient: the destination must see no connection.
    let sentinel = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    sentinel.set_nonblocking(true).unwrap();
    let delay = |port: u16| ctrl_req(ctrl, "GET", &format!(
        "/proxies/DIRECT/delay?url=http%3A%2F%2F127.0.0.1%3A{port}%2Fcheck&timeout=1000"
    ), secret, None);
    let (code, denied) = delay(sentinel.local_addr().unwrap().port());
    assert_eq!(code, 502);
    assert_eq!(denied["message"], "probe rejected by policy");
    assert_eq!(sentinel.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);

    // 4. Explicit reset restores traffic while keeping Kill Switch armed.
    let (code, reset) = ctrl_req(ctrl, "PUT", "/v2/kill-switch", secret, Some(r#"{"action":"reset"}"#));
    assert_eq!(code, 200);
    assert_eq!(reset["enabled"], true);
    assert_eq!(reset["tripped"], false);
    assert_eq!(delay(origin.port()).0, 200);
    assert!(proxy_get(proxy, origin).starts_with("HTTP/1.1 200 OK"));

    // 5. Trip again, then disarm: disarming clears the tripped state and refuses further trips.
    let (code, _) = ctrl_req(ctrl, "PUT", "/v2/kill-switch", secret, Some(r#"{"action":"trip"}"#));
    assert_eq!(code, 200);
    assert!(proxy_get(proxy, origin).starts_with("HTTP/1.1 403 Forbidden"));
    let (code, disarmed) = ctrl_req(ctrl, "PUT", "/v2/kill-switch", secret, Some(r#"{"enabled":false}"#));
    assert_eq!(code, 200);
    assert_eq!(disarmed["enabled"], false);
    assert_eq!(disarmed["tripped"], false);
    assert!(proxy_get(proxy, origin).starts_with("HTTP/1.1 200 OK"));
    let (code, _) = ctrl_req(ctrl, "PUT", "/v2/kill-switch", secret, Some(r#"{"action":"trip"}"#));
    assert_eq!(code, 409);
}
