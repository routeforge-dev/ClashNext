use std::{fs, process::Command};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

#[test]
fn portable_file_sync_creates_only_new_files_and_rejects_unsafe_authenticated_profiles() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let source = b"# keep private-comment\nmode: rule\nrules: ['MATCH,REJECT']\n";
    let key = "file-test-password";
    let run = |action: &str, file: &str, vault: &str, password: &str, success: bool| {
        let result = Command::new(env!("CARGO_BIN_EXE_cn"))
            .current_dir(dir)
            .args(["sync", "file", action, "--profile", file, "--target", vault])
            .env("CN_SYNC_PASSWORD", password)
            .output().unwrap();
        assert_eq!(result.status.success(), success, "{action}: {}", String::from_utf8_lossy(&result.stderr));
        for output in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(output);
            assert!(!text.contains("private-comment") && !text.contains(key) && !text.contains(vault));
        }
        if success {
            let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(report["status"], if action == "push" { "pushed" } else { "pulled" });
            use sha2::{Digest, Sha256};
            assert_eq!(report["profile_sha256"], hex::encode(Sha256::digest(source)));
            assert_eq!(report["vault_sha256"], hex::encode(Sha256::digest(fs::read(dir.join(vault)).unwrap())));
        }
    };
    fs::write(dir.join("source.yml"), source).unwrap();
    run("push", "source.yml", "portable.cns", key, true);
    let sealed = fs::read(dir.join("portable.cns")).unwrap();
    assert_eq!(cn_sync::decrypt(&sealed, key.as_bytes()).unwrap().as_slice(), source);
    run("push", "source.yml", "portable.cns", key, false);
    assert_eq!(fs::read(dir.join("portable.cns")).unwrap(), sealed);
    run("pull", "new.yaml", "portable.cns", "wrong", false);
    assert!(!dir.join("new.yaml").exists());
    run("pull", "new.yaml", "portable.cns", key, true);
    let bound = b"proxies: [{name: x, type: http, server: edge.test, port: 80, routing-mark: 0}]\n";
    fs::write(dir.join("source.yml"), bound).unwrap();
    run("pull", "source.yml", "portable.cns", key, false);
    assert_eq!(fs::read(dir.join("source.yml")).unwrap().as_slice(), bound);
    run("push", "source.yml", "unsafe.cns", key, false);
    assert!(!dir.join("unsafe.cns").exists());
    fs::write(dir.join("unsafe.cns"), cn_sync::encrypt(bound, key.as_bytes()).unwrap()).unwrap();
    run("pull", "other.yaml", "unsafe.cns", key, false);
    assert!(!dir.join("other.yaml").exists());
    assert_eq!(fs::read(dir.join("new.yaml")).unwrap().as_slice(), source);
    assert_eq!(fs::read_dir(dir).unwrap().count(), 4);

    let mut changed = sealed;
    *changed.last_mut().unwrap() ^= 1;
    fs::write(dir.join("portable.cns"), changed).unwrap();
    run("pull", "other.yaml", "portable.cns", key, false);
    fs::File::create(dir.join("large.cns")).unwrap()
        .set_len((cn_client::MAX_PROFILE_BYTES + cn_sync::MIN_VAULT_LEN + 1) as u64).unwrap();
    run("pull", "other.yaml", "large.cns", key, false);
    assert!(!dir.join("other.yaml").exists());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("new.yaml", dir.join("link.yaml")).unwrap();
        run("push", "link.yaml", "link.cns", key, false);
        assert!(!dir.join("link.cns").exists());
    }
    let stale = Command::new(env!("CARGO_BIN_EXE_cn"))
        .current_dir(dir)
        .args(["sync", "file", "push", "--profile", "new.yaml", "--target", "stale.cns", "--expected", &"0".repeat(64)])
        .env("CN_SYNC_PASSWORD", key).output().unwrap();
    assert!(!stale.status.success() && String::from_utf8_lossy(&stale.stderr).contains("reviewed profile changed"));
    assert!(!dir.join("stale.cns").exists());
}

#[test]
fn portable_file_sync_restores_windows_and_linux_exports_without_a_checkpoint() {
    let mut fixture: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/client-contract/backup/desktop.json")).unwrap();
    for host in ["Windows", "Linux"] {
        let mut sample = fixture["samples"][host].take();
        let mut vault: Vec<u8> = serde_json::from_value(sample["vault"].take()).unwrap();
        let key = fixture["test_password"].as_str().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("input.CNS");
        let profile = dir.path().join("restored.yaml");
        let pull = |password: &str| Command::new(env!("CARGO_BIN_EXE_cn"))
            .current_dir(dir.path())
            .args(["sync", "file", "pull", "--target", "input.CNS", "--profile", "restored.yaml"])
            .env("CN_SYNC_PASSWORD", password).output().unwrap();
        fs::write(&target, &vault).unwrap();
        assert!(!pull("wrong").status.success() && !profile.exists());
        *vault.last_mut().unwrap() ^= 1;
        fs::write(&target, &vault).unwrap();
        assert!(!pull(key).status.success() && !profile.exists());
        *vault.last_mut().unwrap() ^= 1;
        fs::write(&target, &vault).unwrap();
        let result = pull(key);
        assert!(result.status.success(), "{host} export could not be opened");
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap(), serde_json::json!({
            "status": "pulled", "profile_sha256": sample["profile_sha256"], "vault_sha256": sample["vault_sha256"]
        }));
        assert_eq!(fs::read(&profile).unwrap(), sample["profile_utf8"].as_str().unwrap().as_bytes());
        fs::write(&profile, b"# unsaved local edit\n").unwrap();
        assert!(!pull(key).status.success());
        assert_eq!(fs::read(&profile).unwrap(), b"# unsaved local edit\n");
        assert_eq!(fs::read(&target).unwrap(), vault);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_denial_preserves_edits_and_recovers_after_an_unconfirmed_write() {
    for s3 in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.der");
        let chain = cn_dns::test_pki::issue_localhost_chain("store.test", [51; 32], [52; 32]);
        fs::write(&ca, &chain.ca_der).unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(chain.server_config());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            if !s3 {
                requests.extend([("GET", 404), ("PROPFIND", 401), ("GET", 404),
                                 ("PROPFIND", 404), ("MKCOL", 403)]);
            }
            requests.push(("GET", 404));
            if !s3 { requests.push(("PROPFIND", 207)); }
            requests.extend([
                ("PUT", 201), ("GET", 401), ("GET", 200), ("PUT", 403),
                ("GET", 200), ("PUT", 204), ("GET", 403), // committed, no readable receipt
                ("GET", 200), ("GET", 200), // reauthorized status, then explicit reconciliation
            ]);
            let mut stored = Vec::new();
            let mut revision = 0;
            for (method, code) in requests {
                let socket = listener.accept().await.unwrap().0;
                let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
                }
                let path = if matches!(method, "PROPFIND" | "MKCOL") { "/backups/" } else { "/backups/profile.cns" };
                assert!(head.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
                let auth = if s3 { "Authorization: AWS4-HMAC-SHA256 " } else { "Authorization: Basic " };
                assert!(head.contains(auth));
                if method == "PUT" {
                    assert!(head.contains(if revision == 0 { "If-None-Match: *\r\n" } else { "If-Match: \"v1\"\r\n" }));
                    let size = head.lines().find_map(|h| h.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                    let mut body = vec![0; size];
                    stream.read_exact(&mut body).await.unwrap();
                    if code != 403 { stored = body; revision += 1; }
                }
                let body = match code {
                    401 | 403 => b"private-provider-response".as_slice(),
                    200 => stored.as_slice(),
                    _ => &[],
                };
                let tag = if matches!(code, 200 | 201) { format!("ETag: \"v{revision}\"\r\n") } else { String::new() };
                let mut reply = format!("HTTP/1.1 {code} Reply\r\n{tag}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
                reply.extend_from_slice(body);
                stream.write_all(&reply).await.unwrap();
                stream.flush().await.unwrap();
            }
            assert_eq!(revision, 2);
        });
        let file = dir.path().join("work.yaml");
        let state = dir.path().join("work.yaml.sync.json");
        let backup = dir.path().join("work.yaml.bak");
        let run = |action: &str, access: &str, expected: Option<&str>| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
            cmd.args(["sync", if s3 { "s3" } else { "webdav" }, action, "--profile", "work.yaml", "--tls-ca-cert"])
                .arg(&ca).current_dir(dir.path()).env("CN_SYNC_PASSWORD", "test-document-pass");
            if s3 {
                cmd.args(["--endpoint", &origin, "--path-style", "--region", "local", "--bucket", "backups", "--key", "profile.cns"])
                    .env("AWS_ACCESS_KEY_ID", "EXAMPLEACCESSID").env("AWS_SECRET_ACCESS_KEY", access);
            } else {
                cmd.args(["--target", &format!("{origin}/backups/profile.cns"), "--username", "demo"])
                    .env("CN_WEBDAV_PASSWORD", access);
            }
            let result = cmd.output().unwrap();
            assert_eq!(result.status.success(), expected.is_some());
            if let Some(status) = expected {
                assert_eq!(serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()["status"], status);
            } else {
                assert!(result.stdout.is_empty());
                assert_eq!(String::from_utf8_lossy(&result.stderr).trim(), "cn: unauthorized sync request");
            }
        };
        fs::write(&file, b"mixed-port: 7101\n").unwrap();
        fs::write(&backup, b"prior rollback").unwrap();
        if !s3 {
            for _ in 0..2 {
                run("push", "denied", None);
                assert!(!state.exists());
            }
        }
        run("push", "renewed", Some("pushed"));
        let before = fs::read(&state).unwrap();
        let edited = b"mixed-port: 7102\n";
        fs::write(&file, edited).unwrap();
        for action in ["pull", "push", "push"] {
            run(action, "expired", None);
            assert_eq!(fs::read(&file).unwrap(), edited);
            assert_eq!(fs::read(&backup).unwrap(), b"prior rollback");
            assert_eq!(fs::read(&state).unwrap(), before);
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
        }
        run("status", "renewed", Some("unchanged"));
        assert_eq!(fs::read(&state).unwrap(), before);
        run("push", "renewed", Some("unchanged"));
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
        assert_eq!(saved["etag_hex"], hex::encode(b"\"v2\""));
        assert_eq!(fs::read(&file).unwrap(), edited);
        assert_eq!(fs::read(&backup).unwrap(), b"prior rollback");
        server.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webdav_two_devices() {
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.der");
    let chain = cn_dns::test_pki::issue_localhost_chain("dav.test", [43; 32], [44; 32]);
    fs::write(&ca, &chain.ca_der).unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(chain.server_config());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!(
        "https://{}/backup/profile.cns",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move {
        let mut vault = Vec::new();
        let mut version = 0;
        for method in [
            "GET", "PROPFIND", "MKCOL", "PUT", // A creates v1
            "GET", "GET", // B tries a bad password, then pulls
            "GET", "PUT", // A pushes v2
            "GET", "GET", "GET", // B checks status, tries a stale push, then pulls
            "GET", "PUT", // A pushes v3
            "GET", "GET", "GET", // B inspects, conflicts, then pulls reviewed bytes
            "GET", "PUT", "GET", // B pushes merged edits; A pulls v4
        ] {
            let socket = listener.accept().await.unwrap().0;
            let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
            }
            let path = if matches!(method, "MKCOL" | "PROPFIND") {
                "/backup/"
            } else {
                "/backup/profile.cns"
            };
            assert!(head.starts_with(&format!("{method} {path} HTTP/1.1")));
            assert!(head.contains("Authorization: Basic ZGVtbzpwYXNz\r\n"));
            let status = match method {
                "PROPFIND" => {
                    assert!(head.contains("Depth: 0"));
                    404
                }
                "MKCOL" => 201,
                "PUT" => {
                    if version == 0 {
                        assert!(head.contains("If-None-Match: *"))
                    } else {
                        assert!(head.contains(&format!("If-Match: \"v{version}\"")))
                    }
                    let len = head
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    vault.resize(len, 0);
                    stream.read_exact(&mut vault).await.unwrap();
                    assert!(vault.starts_with(b"CNS1"));
                    assert!(!vault.windows(10).any(|w| w == b"mixed-port"));
                    version += 1;
                    201
                }
                _ if version == 0 => 404,
                _ => 200,
            };
            let body = if method == "GET" {
                vault.as_slice()
            } else {
                &[]
            };
            let response = format!(
                "HTTP/1.1 {status} Response\r\nETag: \"v{version}\"\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            stream.flush().await.unwrap();
        }
    });
    let pw = "local-vault-passphrase";
    let run = |action: &str, file: &str, password: &str, expected: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args([
                "sync",
                "webdav",
                action,
                "--profile",
                file,
                "--target",
                &target,
                "--username",
                "demo",
                "--tls-ca-cert",
            ])
            .arg(&ca)
            .current_dir(dir.path())
            .env("CN_SYNC_PASSWORD", password)
            .env("CN_WEBDAV_PASSWORD", "pass")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for secret in [password, "ZGVtbzpwYXNz", "Authorization:"] {
            assert!(!stdout.contains(secret) && !stderr.contains(secret));
        }
        if expected.is_empty() && password == pw {
            assert!(stderr.contains("sync conflict:"), "{stderr}");
        }
        assert_eq!(
            output.status.success(),
            !expected.is_empty(),
            "{stdout} {stderr}"
        );
        assert!(stdout.contains(expected), "{stdout}");
    };
    let a = dir.path().join("a.yaml");
    let b = dir.path().join("b.yaml");
    let first = "mixed-port: 7000\n";
    fs::write(&a, first).unwrap();
    run("push", "a.yaml", pw, "pushed");
    let state = fs::read_to_string(dir.path().join("a.yaml.sync.json")).unwrap();
    assert!(!state.contains(pw) && !state.contains("pass"));
    run("pull", "b.yaml", "wrong-vault-password", "");
    assert!(!b.exists());
    run("pull", "b.yaml", pw, "pulled");
    assert_eq!(fs::read_to_string(&b).unwrap(), first);
    fs::write(&a, "mixed-port: 7001\n").unwrap();
    run("push", "a.yaml", pw, "pushed");
    run("status", "b.yaml", pw, "remote_changed");
    let sidecar = dir.path().join("b.yaml.sync.json");
    let baseline = fs::read(&sidecar).unwrap();
    run("push", "b.yaml", pw, "");
    assert_eq!(fs::read(&sidecar).unwrap(), baseline);
    assert_eq!(fs::read_to_string(&b).unwrap(), first);
    assert_eq!(
        fs::read(dir.path().join("b.remote-v2.yaml")).unwrap(),
        fs::read(&a).unwrap()
    );
    run("pull", "b.yaml", pw, "pulled");
    assert_eq!(
        fs::read_to_string(dir.path().join("b.yaml.bak")).unwrap(),
        first
    );
    fs::write(&a, "mixed-port: 7002\n").unwrap();
    fs::write(&b, "mixed-port: 7003\n").unwrap();
    run("push", "a.yaml", pw, "pushed");
    let baseline = fs::read(&sidecar).unwrap();
    run("status", "b.yaml", pw, "conflict");
    run("pull", "b.yaml", pw, "");
    assert_eq!(fs::read(&sidecar).unwrap(), baseline);
    let edits = fs::read(&b).unwrap();
    assert_eq!(edits, b"mixed-port: 7003\n");
    let reviewed = dir.path().join("b.remote-v3.yaml");
    assert_eq!(fs::read(&reviewed).unwrap(), fs::read(&a).unwrap());
    fs::copy(&reviewed, &b).unwrap();
    run("pull", "b.yaml", pw, "pulled");
    fs::write(&b, &edits).unwrap();
    run("push", "b.yaml", pw, "pushed");
    run("pull", "a.yaml", pw, "pulled");
    assert_eq!(fs::read(&a).unwrap(), edits);
    assert_eq!(fs::read(&reviewed).unwrap(), b"mixed-port: 7002\n");
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_two_devices_recover_after_offline_and_keep_independent_baselines() {
    use serde_json::Value;
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut body = Vec::new();
        let mut version = 0;
        // Drop both attempts at the first read after divergence, then allow an explicit retry.
        let requests = ["GET", "PUT", "GET", "GET", "PUT", "GET", "GET", "GET", "GET", "GET", "PUT", "GET"];
        for (index, method) in requests.into_iter().enumerate() {
            let mut stream = BufReader::new(listener.accept().await.unwrap().0);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
            }
            assert!(head.starts_with(&format!("{method} /devices/selected.cns HTTP/1.1\r\n")));
            assert!(head.contains("Credential=EXAMPLEACCESSID/"));
            if matches!(index, 5 | 6) { continue; }
            if method == "PUT" {
                if version == 0 {
                    assert!(head.contains("If-None-Match: *\r\n"));
                } else {
                    assert!(head.contains(&format!("If-Match: \"v{version}\"\r\n")));
                }
                let length = head.lines().find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap().parse().unwrap();
                body.resize(length, 0);
                stream.read_exact(&mut body).await.unwrap();
                assert!(body.starts_with(b"CNS1"));
                assert!(!body.windows(10).any(|w| w == b"mixed-port"));
                version += 1;
            }
            let content = if method == "GET" { body.as_slice() } else { &[] };
            let code = if version == 0 { 404 } else { 200 };
            stream.write_all(format!("HTTP/1.1 {code} Response\r\nETag: \"v{version}\"\r\nContent-Length: {}\r\n\r\n", content.len()).as_bytes()).await.unwrap();
            stream.write_all(content).await.unwrap();
        }
        version
    });
    let run = |device: &tempfile::TempDir, action: &str, ok: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["sync", "s3", action, "--profile", "selected.yaml", "--endpoint", &endpoint,
                "--region", "us-east-1", "--bucket", "devices", "--key", "selected.cns", "--path-style"])
            .current_dir(device.path())
            .env("CN_SYNC_PASSWORD", "local-vault-passphrase")
            .env("AWS_ACCESS_KEY_ID", "EXAMPLEACCESSID")
            .env("AWS_SECRET_ACCESS_KEY", "example-s3-secret")
            .output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for private in ["local-vault-passphrase", "EXAMPLEACCESSID", "example-s3-secret", "mixed-port", "Signature="] {
            assert!(!stdout.contains(private) && !stderr.contains(private));
        }
        assert_eq!(output.status.success(), ok, "{stderr}");
        if ok { serde_json::from_slice::<Value>(&output.stdout).unwrap()["status"].as_str().unwrap().to_owned() }
        else { stderr.into_owned() }
    };
    let left = a.path().join("selected.yaml");
    let right = b.path().join("selected.yaml");
    let state = b.path().join("selected.yaml.sync.json");
    let first = b"mixed-port: 7301\ntun: {auto-detect-interface: true}\nproxies: [{name: interface-name, type: http, server: edge.test, port: 80}]\nrules: ['MATCH,interface-name']\n";
    let second = b"mixed-port: 7302\n";
    let edits = b"mixed-port: 7303\n";
    fs::write(&left, first).unwrap();
    fs::write(a.path().join("local-settings.json"), b"private-machine-settings").unwrap();
    assert_eq!(run(&a, "push", true), "pushed");
    assert_eq!(run(&b, "pull", true), "pulled");
    assert_eq!(fs::read(&right).unwrap(), first);
    assert!(!b.path().join("local-settings.json").exists());
    let v1 = fs::read(&state).unwrap();
    let bound = b"proxies: [{name: edge, type: http, server: edge.test, port: 80, routing-mark: 42}]\n";
    fs::write(&right, bound).unwrap();
    assert!(run(&b, "push", false).contains("invalid profile"));
    assert_eq!(fs::read(&right).unwrap(), bound);
    assert_eq!(fs::read(&state).unwrap(), v1);
    fs::write(&left, second).unwrap();
    fs::write(&right, edits).unwrap();
    assert_eq!(run(&a, "push", true), "pushed");
    assert!(run(&b, "push", false).contains("sync I/O failed"));
    assert_eq!(fs::read(&right).unwrap(), edits);
    assert_eq!(fs::read(&state).unwrap(), v1);
    assert!(run(&b, "push", false).contains("sync conflict:"));
    assert_eq!(fs::read(&right).unwrap(), edits);
    assert_eq!(fs::read(&state).unwrap(), v1);
    let reviewed = b.path().join("selected.remote-v2.yaml");
    assert_eq!(fs::read(&reviewed).unwrap(), second);
    fs::copy(&reviewed, &right).unwrap();
    assert_eq!(run(&b, "pull", true), "pulled");
    fs::write(&right, edits).unwrap();
    assert_eq!(run(&b, "push", true), "pushed");
    assert_eq!(run(&a, "pull", true), "pulled");
    assert_eq!(fs::read(&left).unwrap(), edits);
    assert_eq!(fs::read(a.path().join("selected.yaml.bak")).unwrap(), second);
    assert_eq!(server.await.unwrap(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_refuses_blind_writes_recovers_race_and_reconciles_lost_ack() {
    const PASSWORD: &str = "s3-vault-passphrase";
    const ACCESS: &str = "EXAMPLEACCESSID";
    const SECRET: &str = "example-s3-secret";
    const EDITS: &[u8] = b"mixed-port: 8010\n";
    const WINNER: &[u8] = b"mixed-port: 8020\n";
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("work.yaml");
    let sidecar = dir.path().join("work.yaml.sync.json");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let base = cn_sync::encrypt(b"mixed-port: 8000\n", PASSWORD.as_bytes()).unwrap();
        let winner = cn_sync::encrypt(WINNER, PASSWORD.as_bytes()).unwrap();
        let mut committed = Vec::new();
        for (method, status, revision) in [
            ("GET", 200, "base"), // initial pull
            ("GET", 200, ""),     // no trusted version
            ("GET", 403, ""),     // denied, not absent
            ("GET", 200, "base"),
            ("PUT", 200, "base"), // unchanged ETag is not proof of a new revision
            ("GET", 200, "base"),
            ("PUT", 409, "base"), // another device wins after GET
            ("GET", 200, "winner"),
            ("GET", 200, "winner"), // pull reviewed copy
            ("GET", 200, "winner"),
            ("PUT", 0, "winner"),   // commit but drop the connection
            ("PUT", 412, "winner"), // retry must retain the old condition
            ("GET", 200, "committed"),
        ] {
            let mut stream = BufReader::new(listener.accept().await.unwrap().0);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
            }
            assert!(head.starts_with(&format!("{method} /bucket/work.cns HTTP/1.1\r\n")));
            assert!(head.contains(&format!("Credential={ACCESS}/")));
            if method == "PUT" {
                assert!(head.contains("SignedHeaders=host;if-match;x-amz-content-sha256;"));
                assert!(head.contains(&format!("If-Match: \"{revision}\"\r\n")));
                assert!(!head.contains("If-None-Match:"));
                let len = head
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut bytes = vec![0; len];
                stream.read_exact(&mut bytes).await.unwrap();
                if status == 0 {
                    committed = bytes;
                    continue;
                }
                if status == 412 {
                    assert_eq!(bytes, committed);
                }
            }
            let body = match (method, status, revision) {
                ("GET", 200, "winner") => winner.as_slice(),
                ("GET", 200, "committed") => committed.as_slice(),
                ("GET", 200, _) => base.as_slice(),
                ("PUT", 200, _) => &[],
                _ => SECRET.as_bytes(),
            };
            let etag = if revision.is_empty() {
                String::new()
            } else {
                format!("ETag: \"{revision}\"\r\n")
            };
            let mut response = format!(
                "HTTP/1.1 {status} Response\r\n{etag}Content-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            response.extend_from_slice(body);
            stream.write_all(&response).await.unwrap();
        }
        assert_eq!(
            cn_sync::decrypt(&committed, PASSWORD.as_bytes()).unwrap(),
            EDITS
        );
    });
    let run = |action: &str, ok: bool, expected: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args([
                "sync",
                "s3",
                action,
                "--profile",
                "work.yaml",
                "--endpoint",
                &endpoint,
                "--region",
                "us-east-1",
                "--path-style",
                "--bucket",
                "bucket",
                "--key",
                "work.cns",
            ])
            .current_dir(dir.path())
            .env("CN_SYNC_PASSWORD", PASSWORD)
            .env("AWS_ACCESS_KEY_ID", ACCESS)
            .env("AWS_SECRET_ACCESS_KEY", SECRET)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let state = fs::read_to_string(&sidecar).unwrap();
        for secret in [PASSWORD, ACCESS, SECRET, "Signature="] {
            assert!(!stdout.contains(secret) && !stderr.contains(secret) && !state.contains(secret));
        }
        assert_eq!(output.status.success(), ok, "{stdout} {stderr}");
        let result = if ok { stdout } else { stderr };
        assert!(result.contains(expected), "{result}");
    };
    run("pull", true, "pulled");
    let baseline = fs::read(&sidecar).unwrap();
    fs::write(&file, EDITS).unwrap();
    for failure in ["strong ETag", "unauthorized", "strong ETag", "sync conflict:"] {
        run("push", false, failure);
        assert_eq!(fs::read(&file).unwrap(), EDITS);
        assert_eq!(fs::read(&sidecar).unwrap(), baseline);
    }
    let copy = dir.path().join("work.remote-winner.yaml");
    assert_eq!(fs::read(&copy).unwrap(), WINNER);
    fs::copy(&copy, &file).unwrap();
    run("pull", true, "pulled");
    fs::write(&file, EDITS).unwrap();
    run("push", true, "pushed");
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&sidecar).unwrap()).unwrap();
    assert_eq!(saved["etag_hex"], hex::encode(b"\"committed\""));
    assert_eq!(fs::read(&copy).unwrap(), WINNER);
    server.await.unwrap();
}
