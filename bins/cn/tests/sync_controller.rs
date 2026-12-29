use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(10);

struct TempPath(PathBuf);
impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temp(name: &str) -> TempPath {
    TempPath(std::env::temp_dir().join(format!("clashnext-r33-{}-{name}", std::process::id())))
}

struct Daemon(Child);
impl Daemon {
    fn stop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    let payload = body.map(Value::to_string).unwrap_or_default();
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let frame = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(frame.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json_val = if resp_body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(resp_body).unwrap()
    };
    (code, json_val)
}

#[cfg(target_os = "linux")]
#[test]
fn takeover_only_requests_changes_in_a_private_desktop_session() {
    use std::os::unix::{fs::{symlink, PermissionsExt}, net::UnixDatagram};
    let dir = tempfile::tempdir().unwrap();
    let session = dir.path().join("session");
    fs::create_dir(&session).unwrap();
    fs::set_permissions(&session, fs::Permissions::from_mode(0o700)).unwrap();
    let request = |path: &std::path::Path, method: &str| {
        Command::new(env!("CARGO_BIN_EXE_cn")).env("XDG_RUNTIME_DIR", path)
            .args(["takeover", method]).output().unwrap()
    };
    assert!(!request(&session, "tun").status.success());
    let inbox = UnixDatagram::bind(session.join("clashnext-takeover.sock")).unwrap();
    inbox.set_nonblocking(true).unwrap();
    let mut buf = [0; 32];
    for method in ["local-port", "system-proxy", "tun"] {
        let output = request(&session, method);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["status"], "requested");
        assert_eq!(result["target"], "linux-desktop");
        let n = inbox.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], method.as_bytes());
    }
    let alias = dir.path().join("alias");
    symlink(&session, &alias).unwrap();
    assert!(!request(&alias, "tun").status.success());
    fs::set_permissions(&session, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!request(&session, "system-proxy").status.success());
    assert_eq!(inbox.recv(&mut buf).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

#[test]
fn authenticated_dns_cache_reports_real_usage_and_requires_explicit_clear() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("dns.yaml");
    fs::write(&source, "mixed-port: 0\nsecret: cache-test\ndns: {enable: true, listen: '127.0.0.1:0', enhanced-mode: fake-ip, nameserver: ['127.0.0.1'], direct-nameserver: ['127.0.0.1']}\nrules: ['MATCH,REJECT']\n").unwrap();
    let mut daemon = Daemon(Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["proxy", "serve", "--enable-dns", "--http-controller", "127.0.0.1:0", "--profile"])
        .arg(&source).stdout(Stdio::piped()).spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || { let _ = tx.send(BufReader::new(stdout).lines().next()); });
    let line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap();
    for clear in [false, true] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["dns", "cache", "--http-controller", ready["http_controller"].as_str().unwrap(), "--secret", "cache-test"]);
        if clear { cmd.arg("--clear-upstreams"); }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["upstreams_cleared"], clear);
        assert_eq!(report["ipv4"]["used"], 0);
        assert!(report["ipv4"]["capacity"].as_u64().unwrap() > 0);
        assert_eq!(report["ipv6"]["used"], 0);
    }
}

#[test]
fn session_health_probes_need_valid_groups_and_end_on_reload() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("profile.yaml");
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["proxy", "serve", "--session-health-probes", "--http-controller", "127.0.0.1:0", "--profile"])
            .arg(&source).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd
    };
    fs::write(&source, "mixed-port: 0\nrules: ['MATCH,REJECT']").unwrap();
    let no_group = command().output().unwrap();
    assert!(!no_group.status.success());
    assert!(String::from_utf8_lossy(&no_group.stderr).contains("require eligible automatic groups"));
    assert_eq!(command().args(["--health-check-interval-secs", "30"]).output().unwrap().status.code(), Some(2));
    assert_eq!(command().args(["--health-check-url", "http://127.0.0.1/"]).output().unwrap().status.code(), Some(2));
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let profile = format!("mixed-port: 0\nproxies:\n  - {{name: p, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: auto, type: url-test, proxies: [p], url: 'http://127.0.0.1:8080/test', interval: 60}}\nrules: ['MATCH,auto']\n", proxy.local_addr().unwrap().port());
    fs::write(&source, &profile).unwrap();
    let mut child = Daemon(command().spawn().unwrap());
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || { let _ = tx.send(BufReader::new(stdout).lines().next()); });
    let line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap();
    let addr = ready["http_controller"].as_str().unwrap().parse().unwrap();
    let active = || http_req(addr, "GET", "/v2/snapshot", None, None).1["capabilities"]["health_probes"].as_bool().unwrap();
    assert!(active());
    fs::write(&source, "[").unwrap();
    assert_eq!(http_req(addr, "PUT", "/configs", None, None).0, 400);
    assert!(active());
    fs::write(&source, profile).unwrap();
    assert_eq!(http_req(addr, "PUT", "/configs", None, None).0, 204);
    assert!(!active());
}

#[test]
fn loopback_pin_survives_refresh_and_rejected_lan_reload() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.yaml");
    let settings = dir.path().join("local.json");
    let original = "allow-lan: true\nmixed-port: 0\nmode: rule\nrules: ['MATCH,REJECT']\n";
    fs::write(&source, original).unwrap();
    fs::write(&settings, br#"{"allow-lan":false}"#).unwrap();
    let mut daemon = Daemon(Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["proxy", "serve", "--http-controller", "127.0.0.1:0", "--profile"])
        .arg(&source).arg("--settings-file").arg(&settings).stdout(Stdio::piped()).spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || { let _ = tx.send(BufReader::new(stdout).lines().next()); });
    let line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap();
    let addr = ready["http_controller"].as_str().unwrap().parse().unwrap();
    let bound: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    assert!(bound.ip().is_loopback());
    assert_ne!(bound.port(), 0);
    let refreshed = original.replace("mode: rule", "mode: direct");
    fs::write(&source, &refreshed).unwrap();
    assert_eq!(http_req(addr, "PUT", "/configs", None, None).0, 204);
    assert_eq!(http_req(addr, "GET", "/configs", None, None).1["mode"], "direct");
    for invalid in [r#"{"allow-lan":true,"mode":"rule"}"#, r#"{"mode":"rule"}"#] {
        fs::write(&settings, invalid).unwrap();
        assert_eq!(http_req(addr, "PUT", "/configs", None, None).0, 400);
        let live = http_req(addr, "GET", "/v2/snapshot", None, None).1;
        assert_eq!(live["takeover"]["listen_addr"], ready["listening"]);
        assert_eq!(live["mode"], "direct");
        TcpStream::connect_timeout(&bound, WAIT).unwrap();
    }
    assert_eq!(fs::read_to_string(&source).unwrap(), refreshed);
}

#[test]
fn reload_respects_startup_listener_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.yaml");
    let settings = dir.path().join("local.json");
    fs::write(&source, "mixed-port: 0\nmode: rule\nrules: ['MATCH,REJECT']\n").unwrap();
    for explicit in [false, true] {
        fs::write(&settings, "{}").unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["proxy", "serve", "--http-controller", "127.0.0.1:0", "--profile"])
            .arg(&source).arg("--settings-file").arg(&settings);
        if explicit { cmd.args(["--listen", "127.0.0.1:0"]); }
        let mut daemon = Daemon(cmd.stdout(Stdio::piped()).spawn().unwrap());
        let stdout = daemon.0.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || { let _ = tx.send(BufReader::new(stdout).lines().next()); });
        let line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
        let ready: Value = serde_json::from_str(&line).unwrap();
        let addr = ready["http_controller"].as_str().unwrap().parse().unwrap();
        let bound: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
        let port = if bound.port() == 9876 { 9877 } else { 9876 };
        fs::write(&settings, json!({"mixed-port":port,"mode":"direct"}).to_string()).unwrap();
        let (code, body) = http_req(addr, "PUT", "/configs", None, None);
        assert_eq!(code, if explicit { 204 } else { 400 });
        if !explicit { assert!(body["message"].as_str().unwrap().contains("restart required")); }
        let live = http_req(addr, "GET", "/v2/snapshot", None, None).1;
        assert_eq!(live["mode"], if explicit { "direct" } else { "rule" });
        assert_eq!(live["takeover"]["listen_addr"], ready["listening"]);
        TcpStream::connect_timeout(&bound, WAIT).unwrap();
    }
}

#[test]
fn controller_reloads_host_settings_and_preserves_live_mode_on_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.yaml");
    let settings = dir.path().join("local.json");
    let original = "mixed-port: 0\nsecret: local-test\nmode: rule\nrules: ['MATCH,REJECT']\n";
    fs::write(&source, original).unwrap();
    fs::write(&settings, br#"{"mode":"global","dns.ipv6":false}"#).unwrap();
    let start = || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["proxy", "serve", "--http-controller", "127.0.0.1:0", "--profile"])
        .arg(&source).arg("--settings-file").arg(&settings)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let _daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || { let _ = tx.send(BufReader::new(stdout).lines().next()); });
    let line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap();
    let addr = ready["http_controller"].as_str().unwrap().parse().unwrap();
        (_daemon, addr)
    };
    let (daemon, addr) = start();
    let call = |method, body: Option<&Value>| http_req(addr, method, "/configs", Some("local-test"), body);
    let set = |arg: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["profile", "set", "--profile"]).arg(&source)
            .arg("--settings-file").arg(&settings).args(["mode", arg]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let saved: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(saved["applied"], false);
    };
    assert_eq!(call("GET", None).1["mode"], "global");
    let refreshed = original.replace("MATCH,REJECT", "MATCH,DIRECT");
    fs::write(&source, &refreshed).unwrap();
    set(r#""direct""#);
    let saved = fs::read(&settings).unwrap();
    assert_eq!(call("GET", None).1["mode"], "global");
    assert_eq!(call("PUT", Some(&json!({"settings_file":"ignored.json"}))).0, 204);
    assert_eq!(call("GET", None).1["mode"], "direct");
    fs::write(&settings, br#"{"mode":"rule","dns.ipv6":42}"#).unwrap();
    assert_eq!(call("PUT", None).0, 400);
    assert_eq!(call("GET", None).1["mode"], "direct");
    fs::write(&settings, saved).unwrap();
    drop(daemon);
    let (_restarted, addr) = start();
    let live = |method| http_req(addr, method, "/configs", Some("local-test"), None);
    assert_eq!(live("GET").1["mode"], "direct");
    set("--inherit");
    assert_eq!(live("PUT").0, 204);
    assert_eq!(live("GET").1["mode"], "rule");
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&settings).unwrap()).unwrap(), json!({"dns.ipv6":false}));
    assert_eq!(fs::read_to_string(&source).unwrap(), refreshed);
}

#[test]
fn http_controller_and_cnrb_mmap_work_end_to_end_on_cn_proxy() {
    let rules_src = temp("rules-src.yaml");
    let cnrb_file = temp("compiled.cnrb");
    let profile_file = temp("proxy-profile.yaml");

    fs::write(
        &rules_src.0,
        "proxy-groups:\n  - {name: Main, type: select, proxies: [DIRECT]}\nrules:\n  - DOMAIN,app.corp.test,Main\n  - MATCH,REJECT\n",
    )
    .unwrap();
    let comp = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["rules", "compile", "--profile"])
        .arg(&rules_src.0)
        .arg("--output")
        .arg(&cnrb_file.0)
        .output()
        .unwrap();
    assert!(
        comp.status.success(),
        "{}",
        String::from_utf8_lossy(&comp.stderr)
    );

    fs::write(
        &profile_file.0,
        "\
mixed-port: 0
secret: cli-controller-secret
proxies:
  - {name: s1, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: s2, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - {name: Main, type: select, proxies: [s1, s2, DIRECT]}
rules: []
",
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "proxy",
            "serve",
            "--http-controller",
            "127.0.0.1:0",
            "--profile",
        ])
        .arg(&profile_file.0)
        .arg("--cnrb")
        .arg(&cnrb_file.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let ctrl_addr: SocketAddr = ready["http_controller"].as_str().unwrap().parse().unwrap();

    // Unauthenticated request rejected with 401
    assert_eq!(http_req(ctrl_addr, "GET", "/proxies", None, None).0, 401);

    // Authenticated `/rules` reflects the memory-mapped CNRB rule count (2 rules, even though profile.rules is empty!)
    let (code, rules_info) = http_req(
        ctrl_addr,
        "GET",
        "/rules",
        Some("cli-controller-secret"),
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(rules_info["rule_count"], 2);

    // Switch `Main` group to `s2` via REST PUT `/proxies/Main`
    let (code, _) = http_req(
        ctrl_addr,
        "PUT",
        "/proxies/Main",
        Some("cli-controller-secret"),
        Some(&json!({"name": "s2"})),
    );
    assert_eq!(code, 204);

    let (code, proxies_doc) = http_req(
        ctrl_addr,
        "GET",
        "/proxies",
        Some("cli-controller-secret"),
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(proxies_doc["proxies"]["Main"]["now"], "s2");

    let reload = |body: Option<&Value>| http_req(ctrl_addr, "PUT", "/configs", Some("cli-controller-secret"), body).0;
    let rule_count = || http_req(ctrl_addr, "GET", "/rules", Some("cli-controller-secret"), None).1["rule_count"].clone();
    assert_eq!(reload(None), 204);
    assert_eq!(rule_count(), 2);
    assert_eq!(reload(Some(&json!({"cnrb_path": cnrb_file.0}))), 400);
    // Dropping a target required by the pinned table must leave the old selection and rules live.
    assert_eq!(reload(Some(&json!({"payload": "mixed-port: 0\nrules: ['MATCH,DIRECT']"}))), 400);
    assert_eq!(rule_count(), 2);
    let (_, current) = http_req(ctrl_addr, "GET", "/proxies", Some("cli-controller-secret"), None);
    assert_eq!(current["proxies"]["Main"]["now"], "s2");

    // Stop child before TempPath Drop removes `cnrb_file` (Windows mmap lock hygiene!)
    daemon.stop();
}

#[test]
fn cn_sync_cli_pushes_and_pulls_zero_knowledge_vault_with_cas_and_auth() {
    let vault_store = temp("server-vault.cns");
    let pass_file = temp("pass.txt");
    let wrong_pass_file = temp("wrong-pass.txt");
    let src_profile = temp("plain-in.yaml");
    let pulled_profile = temp("plain-out.yaml");

    fs::write(&pass_file.0, "correct-horse-battery-staple\n").unwrap();
    fs::write(&wrong_pass_file.0, "incorrect-password\n").unwrap();
    let original_bytes = b"proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080}\nrules:\n  - MATCH,edge\n";
    fs::write(&src_profile.0, original_bytes).unwrap();

    let mut srv_child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--bearer-token",
            "vault-sync-token",
            "--store",
        ])
        .arg(&vault_store.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = srv_child.stdout.take().unwrap();
    let mut srv = Daemon(srv_child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let srv_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let url = format!("http://{srv_addr}/vault");

    // 1. Unauthenticated push fails closed
    let unauth = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["sync", "push", "--target", &url, "--input"])
        .arg(&src_profile.0)
        .arg("--password-file")
        .arg(&pass_file.0)
        .output()
        .unwrap();
    assert!(!unauth.status.success());

    // 2. Authenticated initial push succeeds and stores only `CNS1\x01` ciphertext on server disk
    let push1 = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "push",
            "--target",
            &url,
            "--bearer-token",
            "vault-sync-token",
            "--if-match",
            "",
            "--input",
        ])
        .arg(&src_profile.0)
        .arg("--password-file")
        .arg(&pass_file.0)
        .output()
        .unwrap();
    assert!(
        push1.status.success(),
        "{}",
        String::from_utf8_lossy(&push1.stderr)
    );
    let push1_meta: Value = serde_json::from_slice(&push1.stdout).unwrap();
    let rev1 = push1_meta["sha256"].as_str().unwrap().to_owned();
    assert_eq!(rev1.len(), 64);

    let stored_raw = fs::read(&vault_store.0).unwrap();
    assert!(stored_raw.starts_with(b"CNS1\x01"));
    assert!(!String::from_utf8_lossy(&stored_raw).contains("MATCH,edge"));

    // 3. Stale `--if-match` push fails with conflict
    let conflict = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "push",
            "--target",
            &url,
            "--bearer-token",
            "vault-sync-token",
            "--if-match",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "--input",
        ])
        .arg(&src_profile.0)
        .arg("--password-file")
        .arg(&pass_file.0)
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    // 4. Pull with wrong password fails closed without writing output
    let bad_pull = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "pull",
            "--target",
            &url,
            "--bearer-token",
            "vault-sync-token",
            "--output",
        ])
        .arg(&pulled_profile.0)
        .arg("--password-file")
        .arg(&wrong_pass_file.0)
        .output()
        .unwrap();
    assert!(!bad_pull.status.success());
    assert!(!pulled_profile.0.exists());

    // 5. Pull with right password decrypts and authenticates exact plaintext
    let ok_pull = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "pull",
            "--target",
            &url,
            "--bearer-token",
            "vault-sync-token",
            "--output",
        ])
        .arg(&pulled_profile.0)
        .arg("--password-file")
        .arg(&pass_file.0)
        .output()
        .unwrap();
    assert!(
        ok_pull.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_pull.stderr)
    );
    assert_eq!(fs::read(&pulled_profile.0).unwrap(), original_bytes);

    srv.stop();
}

fn spawn_mock_http_and_socks5() -> (
    SocketAddr,
    SocketAddr,
    SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    std::sync::mpsc::Sender<()>,
) {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    let seen_targets: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_targets);

    let origin_std = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    origin_std.set_nonblocking(true).unwrap();
    let origin_addr = origin_std.local_addr().unwrap();

    let socks_std = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socks_std.set_nonblocking(true).unwrap();
    let socks_addr = socks_std.local_addr().unwrap();

    let rejecting_std = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    rejecting_std.set_nonblocking(true).unwrap();
    let rejecting_addr = rejecting_std.local_addr().unwrap();

    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let origin = tokio::net::TcpListener::from_std(origin_std).unwrap();
            let socks = tokio::net::TcpListener::from_std(socks_std).unwrap();
            let rejecting = tokio::net::TcpListener::from_std(rejecting_std).unwrap();

            tokio::spawn(async move {
                while let Ok((mut stream, _)) = rejecting.accept().await {
                    tokio::spawn(async move {
                        // Consume the greeting before explicitly rejecting its methods.
                        let mut header = [0u8; 2];
                        if stream.read_exact(&mut header).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; usize::from(header[1])];
                        if stream.read_exact(&mut methods).await.is_ok() {
                            let _ = stream.write_all(&[5, 0xff]).await;
                        }
                    });
                }
            });

            tokio::spawn(async move {
                while let Ok((mut s, _)) = origin.accept().await {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 512];
                        loop {
                            let Ok(n) = s.read(&mut chunk).await else { return };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        let req_text = String::from_utf8_lossy(&buf);
                        if req_text.starts_with("GET /hold ") {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nX-Hold: active\r\n\r\nREADY")
                                .await;
                            let mut sink = [0u8; 64];
                            while let Ok(n) = s.read(&mut sink).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        } else {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = s.shutdown().await;
                        }
                    });
                }
            });

            tokio::spawn(async move {
                while let Ok((mut c, _)) = socks.accept().await {
                    let seen = Arc::clone(&seen_clone);
                    tokio::spawn(async move {
                        let mut ver_nm = [0u8; 2];
                        if c.read_exact(&mut ver_nm).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; usize::from(ver_nm[1])];
                        if c.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        let _ = c.write_all(&[5, 0]).await;
                        let mut hdr = [0u8; 4];
                        if c.read_exact(&mut hdr).await.is_err() || hdr[1] != 1 {
                            return;
                        }
                        let host_label = match hdr[3] {
                            1 => {
                                let mut ip = [0u8; 4];
                                if c.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                                Ipv4Addr::from(ip).to_string()
                            }
                            3 => {
                                let len = match c.read_u8().await {
                                    Ok(l) => usize::from(l),
                                    Err(_) => return,
                                };
                                let mut d = vec![0u8; len];
                                if c.read_exact(&mut d).await.is_err() {
                                    return;
                                }
                                String::from_utf8_lossy(&d).into_owned()
                            }
                            _ => return,
                        };
                        let port = match c.read_u16().await {
                            Ok(p) => p,
                            Err(_) => return,
                        };
                        seen.lock().unwrap().push(format!("{host_label}:{port}"));
                        let Ok(mut upstream) =
                            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
                        else {
                            let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                            return;
                        };
                        if c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.is_err() {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut upstream).await;
                    });
                }
            });

            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });
    });

    (
        origin_addr,
        socks_addr,
        rejecting_addr,
        seen_targets,
        stop_tx,
    )
}

#[test]
fn prober_sniffer_smart_groups_and_connection_termination_work_end_to_end() {
    let (origin_addr, socks_addr, rejecting_addr, seen_targets, stop_mock) =
        spawn_mock_http_and_socks5();
    let dead_port = rejecting_addr.port();

    let profile_file = temp("p41-smart-sniff.yaml");
    let probe_url = format!("http://{origin_addr}/generate_204");
    fs::write(
        &profile_file.0,
        format!(
            "\
mixed-port: 0
secret: p41-secret
proxies:
  - {{name: s1-live, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: s2-dead, type: socks5, server: 127.0.0.1, port: {dead_port}}}
proxy-groups:
  - {{name: AutoSmart, type: smart-ewma, proxies: [s2-dead, s1-live], url: '{probe_url}'}}
  - {{name: Balance, type: load-balance, proxies: [s1-live, s2-dead]}}
rules:
  - DOMAIN,sniffed.corp.test,AutoSmart
  - DOMAIN,hold.corp.test,Balance
  - MATCH,REJECT
",
            socks_addr.port()
        ),
    )
    .unwrap();

    // 1. Standalone `cn latency` CLI command measures real HTTP RTT through `s1-live`
    let delay_cli = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["latency", "--profile"])
        .arg(&profile_file.0)
        .args(["--proxy", "s1-live", "--url", &probe_url])
        .output()
        .unwrap();
    assert!(
        delay_cli.status.success(),
        "{}",
        String::from_utf8_lossy(&delay_cli.stderr)
    );
    let delay_doc: Value = serde_json::from_slice(&delay_cli.stdout).unwrap();
    assert_eq!(delay_doc["results"]["s1-live"]["ok"], true);
    assert!(
        delay_doc["results"]["s1-live"]["delay_ms"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // 2. Start `cn proxy serve --sniff --http-controller 127.0.0.1:0`
    let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "proxy",
            "serve",
            "--sniff",
            "--http-controller",
            "127.0.0.1:0",
            "--profile",
        ])
        .arg(&profile_file.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let ctrl_addr: SocketAddr = ready["http_controller"].as_str().unwrap().parse().unwrap();

    // 3. Probe `s2-dead` (502) and `s1-live` (200) via REST `/proxies/:name/delay`
    let encoded_url = format!(
        "http%3A%2F%2F127.0.0.1%3A{}%2Fgenerate_204",
        origin_addr.port()
    );
    let (dead_code, dead_doc) = http_req(
        ctrl_addr,
        "GET",
        &format!("/proxies/s2-dead/delay?url={encoded_url}&timeout=3000"),
        Some("p41-secret"),
        None,
    );
    assert_eq!(dead_code, 502, "{dead_doc}");

    let (live_code, live_delay) = http_req(
        ctrl_addr,
        "GET",
        &format!("/proxies/s1-live/delay?url={encoded_url}&timeout=3000"),
        Some("p41-secret"),
        None,
    );
    assert_eq!(live_code, 200);
    assert!(live_delay["delay"].as_u64().unwrap() >= 1);

    let (_, smart_info) = http_req(
        ctrl_addr,
        "GET",
        "/proxies/AutoSmart",
        Some("p41-secret"),
        None,
    );
    assert_eq!(smart_info["type"], "SmartEWMA");
    assert_eq!(smart_info["now"], "s1-live");

    // 4. Raw-IP SOCKS5 `CONNECT` (127.0.0.1:<origin>) with HTTP `Host: sniffed.corp.test`
    // matches `DOMAIN,sniffed.corp.test,AutoSmart` via sniffing instead of `MATCH,REJECT`!
    {
        let mut s = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).unwrap();
        assert_eq!(greet, [5, 0]);
        let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
        req.extend_from_slice(&origin_addr.port().to_be_bytes());
        s.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0);

        s.write_all(
            b"GET /generate_204 HTTP/1.1\r\nHost: sniffed.corp.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 204 No Content"), "got: {resp}");
        assert!(seen_targets
            .lock()
            .unwrap()
            .contains(&format!("sniffed.corp.test:{}", origin_addr.port())));
    }

    // 5. Open a long-lived connection, inspect `GET /connections`, and terminate via `DELETE /connections/:id`
    let mut hold = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
    hold.set_read_timeout(Some(WAIT)).unwrap();
    hold.write_all(&[5, 1, 0]).unwrap();
    let mut greet = [0u8; 2];
    hold.read_exact(&mut greet).unwrap();
    let host_bytes = b"hold.corp.test";
    let mut sreq = vec![5, 1, 0, 3, host_bytes.len() as u8];
    sreq.extend_from_slice(host_bytes);
    sreq.extend_from_slice(&origin_addr.port().to_be_bytes());
    hold.write_all(&sreq).unwrap();
    let mut rep = [0u8; 10];
    hold.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0);

    hold.write_all(b"GET /hold HTTP/1.1\r\nHost: hold.corp.test\r\n\r\n")
        .unwrap();
    let mut ready_buf = [0u8; 40];
    hold.read_exact(&mut ready_buf).unwrap();
    assert!(String::from_utf8_lossy(&ready_buf).ends_with("READY"));

    let (ccode, cdoc) = http_req(ctrl_addr, "GET", "/connections", Some("p41-secret"), None);
    assert_eq!(ccode, 200);
    let list = cdoc["connections"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["metadata"]["host"], "hold.corp.test");
    assert_eq!(list[0]["rule"], "DOMAIN[1]");
    let conn_id = list[0]["id"].as_str().unwrap().to_owned();

    let (del_code, _) = http_req(
        ctrl_addr,
        "DELETE",
        &format!("/connections/{conn_id}"),
        Some("p41-secret"),
        None,
    );
    assert_eq!(del_code, 204);

    // Hold connection must close promptly after DELETE /connections/:id
    let mut eof_buf = [0u8; 16];
    let n = hold.read(&mut eof_buf).unwrap_or(0);
    assert_eq!(n, 0);

    daemon.stop();
    let _ = stop_mock.send(());
}

#[test]
fn live_routing_modes_switch_over_http_and_json_controllers_without_interrupting_stream() {
    use std::net::{Ipv4Addr, Shutdown, TcpListener};

    let s1_std = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s1_std.set_nonblocking(true).unwrap();
    let s1_port = s1_std.local_addr().unwrap().port();

    let s2_std = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s2_std.set_nonblocking(true).unwrap();
    let s2_port = s2_std.local_addr().unwrap().port();

    let direct_std = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    direct_std.set_nonblocking(true).unwrap();
    let direct_port = direct_std.local_addr().unwrap().port();

    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let s1 = tokio::net::TcpListener::from_std(s1_std).unwrap();
            let s2 = tokio::net::TcpListener::from_std(s2_std).unwrap();
            let direct = tokio::net::TcpListener::from_std(direct_std).unwrap();

            async fn serve_tagged_socks(listener: tokio::net::TcpListener, prefix: &'static [u8]) {
                while let Ok((mut c, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut greet = [0u8; 2];
                        if c.read_exact(&mut greet).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; usize::from(greet[1])];
                        if c.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        if c.write_all(&[5, 0]).await.is_err() {
                            return;
                        }
                        let mut hdr = [0u8; 4];
                        if c.read_exact(&mut hdr).await.is_err() || hdr[1] != 1 {
                            return;
                        }
                        let skip = match hdr[3] {
                            1 => 4 + 2,
                            4 => 16 + 2,
                            3 => {
                                let Ok(len) = c.read_u8().await else { return };
                                usize::from(len) + 2
                            }
                            _ => return,
                        };
                        let mut rest = vec![0u8; skip];
                        if c.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                        if c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let mut byte = [0u8; 1];
                        while c.read_exact(&mut byte).await.is_ok() {
                            let mut out = prefix.to_vec();
                            out.push(byte[0]);
                            if c.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }

            tokio::spawn(serve_tagged_socks(s1, b"S1:"));
            tokio::spawn(serve_tagged_socks(s2, b"S2:"));
            tokio::spawn(async move {
                while let Ok((mut c, _)) = direct.accept().await {
                    tokio::spawn(async move {
                        let mut byte = [0u8; 1];
                        while c.read_exact(&mut byte).await.is_ok() {
                            if c.write_all(&[b'D', b'R', b':', byte[0]]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });

            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });
    });

    let profile_file = temp("s22-live-modes.yaml");
    fs::write(
        &profile_file.0,
        format!(
            "\
mixed-port: 0
mode: global
secret: s22-secret
proxies:
  - {{name: s1, type: socks5, server: 127.0.0.1, port: {s1_port}}}
  - {{name: s2, type: socks5, server: 127.0.0.1, port: {s2_port}}}
proxy-groups:
  - {{name: Main, type: select, proxies: [s1, s2]}}
rules:
  - DOMAIN,rule.corp.test,s2
  - MATCH,REJECT
"
        ),
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "proxy",
            "serve",
            "--sandbox-loopback",
            "--control",
            "127.0.0.1:0",
            "--http-controller",
            "127.0.0.1:0",
            "--profile",
        ])
        .arg(&profile_file.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let ctrl_addr: SocketAddr = ready["control"].as_str().unwrap().parse().unwrap();
    let http_addr: SocketAddr = ready["http_controller"].as_str().unwrap().parse().unwrap();

    let control_call = |payload: Value| -> Value {
        let mut s = TcpStream::connect_timeout(&ctrl_addr, WAIT).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.set_write_timeout(Some(WAIT)).unwrap();
        let mut line = payload.to_string();
        line.push('\n');
        s.write_all(line.as_bytes()).unwrap();
        let mut resp = String::new();
        BufReader::new(s).read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).unwrap()
    };

    let socks_open = |addr_wire: &[u8], port: u16| -> (TcpStream, u8) {
        let mut s = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.set_write_timeout(Some(WAIT)).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).unwrap();
        assert_eq!(greet, [5, 0]);
        let mut req = vec![5, 1, 0];
        req.extend_from_slice(addr_wire);
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        (s, rep[1])
    };

    // 1. Verify initial Global mode on both controllers
    let (code, cfg) = http_req(http_addr, "GET", "/configs", Some("s22-secret"), None);
    assert_eq!(code, 200);
    assert_eq!(
        cfg,
        json!({"mode": "global", "allow-lan": false, "engine": "rust-native"})
    );
    let stats_init = control_call(json!({"op": "stats"}));
    assert_eq!(stats_init["mode"], "global");
    assert_eq!(stats_init["engine"], "rust-native");
    let diag_init = control_call(json!({"op": "diagnostics"}));
    assert_eq!(diag_init["mode"], "global");
    assert_eq!(diag_init["engine"], "rust-native");

    // 2. Open long-lived TCP stream in Global mode -> routes via GLOBAL -> Main -> s1
    let (mut held, rep) = socks_open(&[1, 127, 0, 0, 1], direct_port);
    assert_eq!(rep, 0);
    let mut buf4 = [0u8; 4];
    held.write_all(b"1").unwrap();
    held.read_exact(&mut buf4).unwrap();
    assert_eq!(&buf4, b"S1:1");

    // 3. Switch GLOBAL selector to s2 via PUT /proxies/GLOBAL while `held` stays on s1
    let (sel_code, _) = http_req(
        http_addr,
        "PUT",
        "/proxies/GLOBAL",
        Some("s22-secret"),
        Some(&json!({"name": "s2"})),
    );
    assert_eq!(sel_code, 204);
    let (mut c_s2, rep) = socks_open(&[1, 127, 0, 0, 1], direct_port);
    assert_eq!(rep, 0);
    c_s2.write_all(b"a").unwrap();
    c_s2.read_exact(&mut buf4).unwrap();
    assert_eq!(&buf4, b"S2:a");
    let _ = c_s2.shutdown(Shutdown::Both);

    held.write_all(b"2").unwrap();
    held.read_exact(&mut buf4).unwrap();
    assert_eq!(&buf4, b"S1:2");

    // 4. Switch Global -> Direct via HTTP PATCH /configs -> new connection hits direct server
    let (patch_code, _) = http_req(
        http_addr,
        "PATCH",
        "/configs",
        Some("s22-secret"),
        Some(&json!({"mode": "Direct"})),
    );
    assert_eq!(patch_code, 204);
    assert_eq!(control_call(json!({"op": "stats"}))["mode"], "direct");
    let (mut c_dir, rep) = socks_open(&[1, 127, 0, 0, 1], direct_port);
    assert_eq!(rep, 0);
    c_dir.write_all(b"b").unwrap();
    c_dir.read_exact(&mut buf4).unwrap();
    assert_eq!(&buf4, b"DR:b");
    let _ = c_dir.shutdown(Shutdown::Both);

    held.write_all(b"3").unwrap();
    held.read_exact(&mut buf4).unwrap();
    assert_eq!(&buf4, b"S1:3");

    // 5. Switch Direct -> Rule via JSON-line `set_mode` -> rules take effect while `held` continues
    let bad_mode = control_call(json!({"op": "set_mode", "mode": "unknown"}));
    assert_eq!(bad_mode["ok"], false);
    assert_eq!(bad_mode["error"], "invalid routing mode");

    let set_rule = control_call(json!({"op": "set_mode", "mode": "RULE"}));
    assert_eq!(set_rule, json!({"ok": true, "mode": "rule"}));
    let (code, cfg) = http_req(http_addr, "GET", "/configs", Some("s22-secret"), None);
    assert_eq!(code, 200);
    assert_eq!(cfg["mode"], "rule");

    // Unmatched IP hits `MATCH,REJECT` (SOCKS5 reply 2)
    let (_, denied_rep) = socks_open(&[1, 127, 0, 0, 1], direct_port);
    assert_eq!(denied_rep, 2);

    // `rule.corp.test` matches `DOMAIN,rule.corp.test,s2`
    let dom = b"rule.corp.test";
    let mut dom_wire = vec![3, dom.len() as u8];
    dom_wire.extend_from_slice(dom);
    let (mut c_rule, rep) = socks_open(&dom_wire, direct_port);
    assert_eq!(rep, 0);
    c_rule.write_all(b"c").unwrap();
    c_rule.read_exact(&mut buf4).unwrap();
    assert_eq!(&buf4, b"S2:c");
    let _ = c_rule.shutdown(Shutdown::Both);

    // Pre-existing `held` connection is still alive!
    held.write_all(b"4").unwrap();
    held.read_exact(&mut buf4).unwrap();
    assert_eq!(&buf4, b"S1:4");

    daemon.stop();
    let _ = stop_tx.send(());
}
