use std::{fs, process::Command};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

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
            "GET", "PROPFIND", "MKCOL", "PUT", "GET", "GET", "GET", "PUT", "GET", "GET", "GET",
            "PUT", "GET",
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
        assert!(!stdout.contains(password) && !stderr.contains(password));
        assert_eq!(
            output.status.success(),
            !expected.is_empty(),
            "{stdout} {stderr}"
        );
        assert!(stdout.contains(expected), "{stdout}");
    };
    let a = dir.path().join("a.yaml");
    let b = dir.path().join("b.yaml");
    let pw = "local-vault-passphrase";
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
    run("pull", "b.yaml", pw, "pulled");
    assert_eq!(
        fs::read_to_string(dir.path().join("b.yaml.bak")).unwrap(),
        first
    );
    fs::write(&a, "mixed-port: 7002\n").unwrap();
    fs::write(&b, "mixed-port: 7003\n").unwrap();
    run("push", "a.yaml", pw, "pushed");
    run("status", "b.yaml", pw, "conflict");
    assert_eq!(fs::read_to_string(&b).unwrap(), "mixed-port: 7003\n");
    assert_eq!(
        fs::read_to_string(dir.path().join("b.remote-v3.yaml")).unwrap(),
        fs::read_to_string(&a).unwrap()
    );
    server.await.unwrap();
}
