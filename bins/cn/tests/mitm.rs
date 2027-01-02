//! End-to-end CLI tests for opt-in MITM CA lifecycle, per-host control, and revocation (4.4 / F3).

use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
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
    Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .output()
        .unwrap()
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
fn reviewed_ca_transactions_reject_stale_fingerprints_without_exposing_paths() {
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("private-ca-root");
    let path = dir.to_str().unwrap();
    let call = |request: Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["mitm", "manage", "--state-dir", path])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(request.to_string().as_bytes()).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success());
        for buf in [&result.stdout, &result.stderr] {
            let s = String::from_utf8_lossy(buf);
            assert!(!s.contains("private-ca-root") && !s.contains("KEY") && !s.contains("CERTIFICATE"));
        }
        serde_json::from_slice::<Value>(&result.stdout).unwrap()
    };
    let status = || call(json!({"op":"status"}));
    assert_eq!(status(), json!({"status":"uninitialized"}));
    assert!(!dir.exists());
    for bad in [json!({"op":"init","revoked_sha256":null}), json!({"op":"init","trust":true}),
                json!({"op":"revoke"}), json!({"op":"revoke","fingerprint_sha256":"bad"})] {
        assert_eq!(call(bad)["status"], "invalid");
    }
    let first = call(json!({"op":"init"}));
    let hash = first["fingerprint_sha256"].as_str().unwrap();
    assert_eq!(first, json!({"status":"ready","fingerprint_sha256":hash,"identity_valid":true,"key_protected":true}));
    assert_eq!(first, status());
    assert_eq!(call(json!({"op":"init"}))["status"], "conflict");
    let lock = fs::OpenOptions::new().read(true).write(true).open(dir.join("ca.lock")).unwrap();
    fs2::FileExt::try_lock_exclusive(&lock).unwrap();
    let revoke = json!({"op":"revoke","fingerprint_sha256":hash});
    assert_eq!(call(revoke.clone())["status"], "busy");
    fs2::FileExt::unlock(&lock).unwrap();
    drop(lock);
    assert_eq!(call(revoke.clone()), json!({"status":"revoked","revoked_sha256":hash}));
    assert_eq!(call(json!({"op":"init"}))["status"], "conflict");
    let second = call(json!({"op":"init","revoked_sha256":hash}));
    assert_eq!(second["identity_valid"], true);
    assert_ne!(second["fingerprint_sha256"], hash);
    assert_eq!(call(revoke)["status"], "conflict");
    assert!(!run_cn(&["mitm", "revoke", "--state-dir", path]).status.success());
    assert!(!run_cn(&["mitm", "revoke", "--state-dir", path, "--expect-fingerprint", hash]).status.success());
    assert_eq!(status(), second);
}

#[test]
fn ca_identity_checks_public_pem_signature_and_private_pair() {
    use cn_dataplane::mitm::{ca_status, init_ca, MitmAuthority};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let first = init_ca(dir).unwrap();
    let other = init_ca(&dir.join("other")).unwrap();
    let der = fs::read(&first.cert_der_path).unwrap();
    let pem = fs::read(&first.cert_pem_path).unwrap();
    let names = ["owned.test".into()];
    fs::copy(&other.cert_pem_path, &first.cert_pem_path).unwrap();
    assert_eq!(ca_status(dir).unwrap()["identity_valid"], false);
    assert!(MitmAuthority::load(dir, &names).is_err());
    fs::remove_file(&first.cert_pem_path).unwrap();
    assert_eq!(ca_status(dir).unwrap()["identity_valid"], false);
    assert!(MitmAuthority::load(dir, &names).is_err());
    fs::write(&first.cert_pem_path, &pem).unwrap();
    assert_eq!(ca_status(dir).unwrap()["identity_valid"], true);
    assert!(MitmAuthority::load(dir, &names).is_ok());
    fs::copy(&other.cert_der_path, &first.cert_der_path).unwrap();
    fs::copy(&other.cert_pem_path, &first.cert_pem_path).unwrap();
    assert_eq!(ca_status(dir).unwrap()["identity_valid"], false);
    assert!(MitmAuthority::load(dir, &names).is_err());
    let mut broken = der;
    *broken.last_mut().unwrap() ^= 1;
    fs::write(&first.cert_der_path, broken).unwrap();
    assert!(MitmAuthority::load(dir, &names).is_err());
    fs::write(&first.cert_der_path, vec![0u8; 65537]).unwrap();
    assert!(ca_status(dir).is_err());
    assert!(MitmAuthority::load(dir, &names).is_err());
}

#[cfg(unix)]
#[test]
fn ca_marker_link_cannot_overwrite_an_unrelated_file() {
    use cn_dataplane::mitm::{init_ca, revoke_ca, MitmAuthority};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let info = init_ca(dir).unwrap();
    let outside = dir.join("other.txt");
    fs::write(&outside, "keep").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("revoked.json")).unwrap();
    assert!(revoke_ca(dir, &info.fingerprint_sha256).is_err());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
    assert!(MitmAuthority::load(dir, &["owned.test".into()]).is_err());
}

#[cfg(any(unix, windows))]
#[test]
fn ca_status_and_load_reject_broadened_key_access() {
    use cn_dataplane::mitm::{ca_status, init_ca, MitmAuthority};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let key = dir.join("ca.key.der");
    assert!(init_ca(dir).unwrap().key_protected);
    let names = ["owned.test".to_owned()];
    MitmAuthority::load(dir, &names).expect("fresh owner-only CA must load");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    }
    #[cfg(windows)]
    {
        let status = Command::new("icacls.exe").arg(&key).args(["/grant", "*S-1-1-0:R"]).output().unwrap();
        assert!(status.status.success());
    }
    assert_eq!(ca_status(dir).unwrap()["key_protected"], false);
    assert_eq!(MitmAuthority::load(dir, &names).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn revoking_a_linked_key_never_overwrites_another_file() {
    use cn_dataplane::mitm::{ca_status, init_ca, revoke_ca, MitmAuthority};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let info = init_ca(dir).unwrap();
    let key = dir.join("ca.key.der");
    let other = dir.join("other");
    fs::hard_link(&key, &other).unwrap();
    assert_eq!(ca_status(dir).unwrap()["key_protected"], false);
    assert!(MitmAuthority::load(dir, &["owned.test".to_owned()]).is_err());
    let before = fs::read(&other).unwrap();
    revoke_ca(dir, &info.fingerprint_sha256).unwrap();
    assert!(!key.exists());
    assert!(fs::read(other).unwrap() == before);
}

#[test]
fn mitm_ca_init_per_host_toggle_and_revocation_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let ca_dir = dir.path().join("mitm-ca");
    let ca_str = ca_dir.to_str().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(&profile, "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();

    // 1. Uninitialized -> init -> duplicate init rejected -> status reports fingerprint only.
    let st0 = run_cn(&["mitm", "status", "--state-dir", ca_str]);
    assert!(st0.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&st0.stdout).unwrap()["status"], "uninitialized");

    let init = run_cn(&["mitm", "init", "--state-dir", ca_str]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let init_doc: Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init_doc["status"], "initialized");
    assert_eq!(init_doc["key_protected"], true);
    let fp = init_doc["fingerprint_sha256"].as_str().unwrap().to_owned();
    assert_eq!(fp.len(), 64);
    assert!(!init_doc.to_string().contains("PRIVATE KEY"));

    let dup = run_cn(&["mitm", "init", "--state-dir", ca_str]);
    assert!(!dup.status.success());

    // 2. Bare wildcard is rejected at startup.
    let bad = run_cn(&[
        "proxy",
        "serve",
        "--profile",
        profile.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
        "--mitm-ca-dir",
        ca_str,
        "--mitm-host",
        "*",
    ]);
    assert!(!bad.status.success());

    // A secret in a subscription is not local permission to control the CA.
    let inherited = dir.path().join("inherited.yaml");
    fs::write(&inherited, "secret: from-subscription\nrules: ['MATCH,REJECT']").unwrap();
    // Keep the listener occupied so a regression cannot leave the test serving forever.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let refused = run_cn(&["proxy", "serve", "--profile", inherited.to_str().unwrap(),
        "--http-controller", "127.0.0.1:0", "--mitm-ca-dir", ca_str, "--mitm-host", "api.mitm.test",
        "--sandbox-loopback", "--listen", &occupied.local_addr().unwrap().to_string()]);
    drop(occupied);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("explicit --controller-secret"));

    // 3. Explicit per-host MITM enables capabilities.mitm and /v2/mitm toggle.
    let secret = "mitm-secret";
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
            "--mitm-ca-dir",
            ca_str,
            "--mitm-host",
            "api.mitm.test",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let _ = tx.send(line);
        }
    });
    let ready: Value = serde_json::from_str(&rx.recv_timeout(WAIT).unwrap()).unwrap();
    let ctrl: SocketAddr = ready["http_controller"].as_str().unwrap().parse().unwrap();

    let (code, snap) = ctrl_req(ctrl, "GET", "/v2/snapshot", secret, None);
    assert_eq!(code, 200);
    assert_eq!(snap["capabilities"]["mitm"], true);

    let (code, mitm_doc) = ctrl_req(ctrl, "GET", "/v2/mitm", secret, None);
    assert_eq!(code, 200);
    assert_eq!(mitm_doc["configured"], true);
    assert_eq!(mitm_doc["enabled"], true);
    assert_eq!(mitm_doc["fingerprint_sha256"], fp);
    assert_eq!(mitm_doc["hosts"], serde_json::json!(["api.mitm.test"]));

    // Reject bare wildcard update via controller.
    let (code, _) = ctrl_req(ctrl, "PUT", "/v2/mitm", secret, Some(r#"{"hosts":["*"]}"#));
    assert_eq!(code, 400);

    for body in [r#"{"enabled":false,"hosts":["elsewhere.test"]}"#,
                 r#"{"hosts":["api.mitm.test","*.mitm.test"]}"#] {
        assert_eq!(ctrl_req(ctrl, "PUT", "/v2/mitm", secret, Some(body)).0, 400);
        assert_eq!(ctrl_req(ctrl, "GET", "/v2/mitm", secret, None).1, mitm_doc);
    }
    let (code, empty) = ctrl_req(ctrl, "PUT", "/v2/mitm", secret, Some(r#"{"hosts":[]}"#));
    assert_eq!(code, 200);
    assert_eq!(empty["enabled"], false);
    let (code, restored) = ctrl_req(ctrl, "PUT", "/v2/mitm", secret, Some(r#"{"hosts":["API.MITM.TEST."]}"#));
    assert_eq!(code, 200);
    assert_eq!(restored, mitm_doc);

    // Disable MITM via controller -> capabilities.mitm becomes false.
    let (code, off) = ctrl_req(ctrl, "PUT", "/v2/mitm", secret, Some(r#"{"enabled":false}"#));
    assert_eq!(code, 200);
    assert_eq!(off["enabled"], false);
    let (_, snap) = ctrl_req(ctrl, "GET", "/v2/snapshot", secret, None);
    assert_eq!(snap["capabilities"]["mitm"], false);
    // A reviewed exclusion works while paused but can never authorize a new host.
    let exclude = |revision: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["mitm", "exclude", "--http-controller", &ctrl.to_string(), "--secret", secret]);
        if let Some(rev) = revision { cmd.args(["--expect-revision", rev]); } else { cmd.arg("--preview"); }
        let mut proc = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        proc.stdin.take().unwrap().write_all(b"api.mitm.test\n").unwrap();
        let reply = proc.wait_with_output().unwrap();
        for data in [&reply.stdout, &reply.stderr] {
            let text = String::from_utf8_lossy(data);
            assert!(!text.contains("api.mitm.test") && !text.contains(secret));
        }
        reply.status.success().then(|| serde_json::from_slice::<Value>(&reply.stdout).unwrap())
    };
    let denied = ctrl_req(ctrl, "POST", "/v2/mitm/exclude", "wrong", Some(r#"{"op":"preview","host":"api.mitm.test"}"#));
    assert_eq!(denied.0, 401);
    let preview = exclude(None).unwrap();
    assert_eq!(preview["lifetime_seconds"], 60);
    let ticket = preview["revision"].as_str();
    assert_eq!(exclude(ticket).unwrap()["status"], "excluded");
    assert!(exclude(ticket).is_none());
    assert_eq!(ctrl_req(ctrl, "PUT", "/v2/mitm", secret, Some(r#"{"enabled":true,"hosts":["api.mitm.test"]}"#)).0, 400);
    assert_eq!(ctrl_req(ctrl, "GET", "/v2/mitm", secret, None).1["hosts"], serde_json::json!([]));
    // 4. Revoking a paused session also prevents resuming it.
    let rev = run_cn(&["mitm", "revoke", "--state-dir", ca_str, "--expect-fingerprint", &fp]);
    assert!(rev.status.success());
    let rev_doc: Value = serde_json::from_slice(&rev.stdout).unwrap();
    assert_eq!(rev_doc["status"], "revoked");
    assert_eq!(rev_doc["revoked_sha256"], fp);
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        let (_, current) = ctrl_req(ctrl, "GET", "/v2/mitm", secret, None);
        if current["revoked"] == true {
            assert_eq!(current["enabled"], false);
            assert_eq!(current["hosts"], serde_json::json!([]));
            break;
        }
        assert!(std::time::Instant::now() < deadline, "running grant survived revocation");
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(ctrl_req(ctrl, "PUT", "/v2/mitm", secret, Some(r#"{"enabled":true}"#)).0, 400);
    drop(daemon);

    let blocked = run_cn(&[
        "proxy",
        "serve",
        "--profile",
        profile.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
        "--mitm-ca-dir",
        ca_str,
        "--mitm-host",
        "api.mitm.test",
    ]);
    assert!(!blocked.status.success());
}
