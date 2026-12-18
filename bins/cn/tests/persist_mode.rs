use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(10);
const SECRET: &str = "explicit-controller-sentinel";
const PROFILE: &str = "private-source.yaml";
const SETTINGS: &str = "private-settings.json";
const SOURCE: &str = "# preserve me\r\nmixed-port: 0\r\nsecret: profile-sentinel\r\nmode: rule\r\nrules: ['MATCH,REJECT']\r\n";
const INITIAL: &str = "{ \"dns.ipv6\": false, \"ipv6\": true }\n";

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(PROFILE), SOURCE).unwrap();
    fs::write(dir.path().join(SETTINGS), INITIAL).unwrap();
    dir
}

fn assert_private(text: &str) {
    for marker in [SECRET, "profile-sentinel", PROFILE, SETTINGS, "MATCH,REJECT"] {
        assert!(!text.contains(marker), "private configuration leaked");
    }
}

struct Server {
    child: Child,
    addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn start(dir: &Path, persist: bool) -> Self {
        Self::with_selection(dir, persist, None)
    }

    fn with_selection(dir: &Path, persist: bool, id: Option<&str>) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["proxy", "serve", "--controller-secret", SECRET])
            .args(["--http-controller", "127.0.0.1:0", "--settings-file"])
            .arg(dir.join(SETTINGS))
            .arg("--profile")
            .arg(dir.join(PROFILE));
        if persist {
            cmd.arg("--persist-mode");
        }
        if let Some(id) = id {
            cmd.arg("--state-dir").arg(dir).args(["--selection-id", id]);
        }
        let mut server = Self {
            child: cmd.stdout(Stdio::piped()).spawn().unwrap(),
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        };
        let stdout = server.child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(BufReader::new(stdout).lines().next());
        });
        let line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
        let ready: Value = serde_json::from_str(&line).unwrap();
        server.addr = ready["http_controller"].as_str().unwrap().parse().unwrap();
        server
    }

    fn request(&self, method: &str, path: &str, auth: bool, body: &str, expected: u16) -> Value {
        let mut stream = TcpStream::connect_timeout(&self.addr, WAIT).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        let bearer = if auth {
            format!("Authorization: Bearer {SECRET}\r\n")
        } else {
            String::new()
        };
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{bearer}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr, body.len()
        )
        .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        assert_private(&raw);
        let (head, payload) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert_eq!(status, expected, "{method} {path}: {payload}");
        if status == 204 {
            assert!(payload.is_empty());
        }
        if status == 200 {
            serde_json::from_str(payload).unwrap()
        } else {
            Value::Null
        }
    }

    fn settings(&self) -> Value {
        self.request("GET", "/v2/settings", true, "", 200)
    }

    fn assert_live(&self, mode: &str) {
        assert_eq!(self.request("GET", "/configs", true, "", 200)["mode"], mode);
    }

    fn patch(&self, body: &str, expected: u16) -> Value {
        self.request("PATCH", "/configs", true, body, expected)
    }

    fn cli(&self, args: &[&str]) -> Value {
        self.command("mode", args)
    }

    fn command(&self, command: &str, args: &[&str]) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_cn"))
            .arg(command)
            .args(args)
            .arg("--http-controller")
            .arg(format!("http://{}", self.addr))
            .args(["--secret", SECRET, "--json"])
            .output()
            .unwrap();
        assert_private(&String::from_utf8_lossy(&out.stdout));
        assert_private(&String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    }
}

#[test]
fn durable_group_changes_are_explicit_versioned_and_subscription_scoped() {
    let dir = fixture();
    let profile = dir.path().join(PROFILE);
    let source = "mixed-port: 0\nproxy-groups:\n  - {name: Main, type: select, proxies: [REJECT, DIRECT]}\nrules: ['MATCH,Main']\n";
    fs::write(&profile, source).unwrap();
    let start = |id| Server::with_selection(dir.path(), false, Some(id));
    let a = start("a");
    let review = a.command("groups", &["--settings"]);
    let token = review["revision"].as_str().unwrap();
    a.request("PUT", "/proxies/Main", true, r#"{"name":"DIRECT","path":"other"}"#, 400);
    a.request("GET", "/v2/selections", false, "", 401);
    for foreign in [json!({"path":"other.yaml"}), json!({"payload":source}), json!({"format":"clash"})] {
        a.request("PUT", "/configs", true, &foreign.to_string(), 400);
    }
    assert_eq!(a.command("groups", &["--settings"])["revision"], token);
    a.request("PUT", "/configs", true, "{}", 204);
    let old = json!({"name":"DIRECT","persist":true,"expect_revision":token});
    a.request("PUT", "/proxies/Main", true, &old.to_string(), 409);
    assert_eq!(a.command("groups", &[])["groups"]["Main"]["now"], "REJECT");
    let review = a.command("groups", &["--settings"]);
    let token = review["revision"].as_str().unwrap();
    let saved = a.command("groups", &["--select", "Main", "DIRECT", "--persist", "--expect-revision", token]);
    assert_eq!(saved["selected"]["now"], "DIRECT");
    let stale = json!({"name":"REJECT","persist":true,"expect_revision":token});
    a.request("PUT", "/proxies/Main", true, &stale.to_string(), 409);
    assert_eq!(a.command("groups", &[])["groups"]["Main"]["now"], "DIRECT");
    a.command("groups", &["--select", "Main", "REJECT"]);
    drop(a);
    fs::write(&profile, format!("# refreshed\n{source}")).unwrap();
    let b = start("b");
    assert_eq!(b.command("groups", &[])["groups"]["Main"]["now"], "REJECT");
    drop(b);
    let restored = start("a");
    assert_eq!(restored.command("groups", &[])["groups"]["Main"]["now"], "DIRECT");
    drop(restored);
    let clear = |id: &str, args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["clear-selections", "--profile"]).arg(&profile)
            .arg("--state-dir").arg(dir.path()).args(["--selection-id", id]).args(args)
            .output().unwrap();
        assert_private(&String::from_utf8_lossy(&output.stdout));
        output
    };
    let review = || {
        let output = clear("a", &["--review"]);
        assert!(output.status.success());
        let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(doc["status"], "reviewed");
        doc["revision"].as_str().unwrap().to_owned()
    };
    let token = review();
    assert!(!clear("a", &[]).status.success());
    assert!(!clear("b", &["--expect-revision", &token]).status.success());
    fs::write(&profile, source).unwrap();
    assert!(!clear("a", &["--expect-revision", &token]).status.success());
    assert_eq!(start("a").command("groups", &[])["groups"]["Main"]["now"], "DIRECT");
    assert!(clear("a", &["--expect-revision", &review()]).status.success());
    assert_eq!(start("a").command("groups", &[])["groups"]["Main"]["now"], "REJECT");
    assert_eq!(fs::read_to_string(dir.path().join(SETTINGS)).unwrap(), INITIAL);
}
fn revision(doc: &Value, source: &str, mode: &str) -> String {
    let token = doc["revision"].as_str().unwrap();
    assert!(!token.is_empty());
    assert_eq!(doc["status"], "ok");
    assert_eq!(doc["applied"], false);
    assert_eq!(doc["settings"], json!({"mode": {"source": source, "value": mode}}));
    token.to_owned()
}

fn persist(mode: &str, token: &str) -> String {
    json!({"mode": mode, "persist": true, "expect_revision": token}).to_string()
}

fn assert_saved(server: &Server, saved: &Value, old: &str, mode: &str) {
    let new = revision(&server.settings(), "local", mode);
    assert_ne!(new, old);
    assert_eq!(saved["status"], "saved");
    assert_eq!(saved["revision"], new);
    assert_eq!(saved["applied"], true);
    assert_eq!(saved["mode"], mode);
    server.assert_live(mode);
}

#[test]
fn persisted_mode_survives_conflict_temporary_change_and_restart() {
    let dir = fixture();
    let settings = dir.path().join(SETTINGS);
    let server = Server::start(dir.path(), true);
    let old = revision(&server.settings(), "inherited", "rule");
    let saved = server.patch(&persist("direct", &old), 200);
    assert_saved(&server, &saved, &old, "direct");
    let bytes = fs::read(&settings).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"dns.ipv6": false, "ipv6": true, "mode": "direct"})
    );
    assert_eq!(fs::read(dir.path().join(PROFILE)).unwrap(), SOURCE.as_bytes());

    server.patch(r#"{"mode":"global"}"#, 204);
    server.assert_live("global");
    assert_eq!(fs::read(&settings).unwrap(), bytes);
    server.patch(&persist("rule", &old), 409);
    server.assert_live("global");
    assert_eq!(fs::read(&settings).unwrap(), bytes);
    assert_eq!(revision(&server.settings(), "local", "direct"), saved["revision"]);
    drop(server);

    let restarted = Server::start(dir.path(), true);
    restarted.assert_live("direct");
    assert_eq!(restarted.settings()["revision"], saved["revision"]);
    assert_eq!(fs::read(dir.path().join(PROFILE)).unwrap(), SOURCE.as_bytes());
}

#[test]
fn persistence_requires_opt_in_auth_and_unambiguous_fields() {
    let dir = fixture();
    let server = Server::start(dir.path(), true);
    let token = revision(&server.settings(), "inherited", "rule");
    let valid = persist("direct", &token);
    server.request("GET", "/v2/settings", false, "", 401);
    server.request("PATCH", "/configs", false, &valid, 401);
    server.assert_live("rule");
    assert_eq!(fs::read_to_string(dir.path().join(SETTINGS)).unwrap(), INITIAL);

    // Preserve duplicate keys on the wire rather than building a JSON map.
    for field in [
        r#""settings_file":"private-settings.json""#,
        r#""path":"private-source.yaml""#,
        r#""mode":"global""#,
        r#""persist":true"#,
        &format!(r#""expect_revision":{}"#, json!(token)),
    ] {
        let body = format!("{{{field},{}", &valid[1..]);
        server.patch(&body, 400);
        server.assert_live("rule");
        assert_eq!(fs::read_to_string(dir.path().join(SETTINGS)).unwrap(), INITIAL);
    }
    drop(server);

    let disabled = Server::start(dir.path(), false);
    disabled.request("GET", "/v2/settings", true, "", 403);
    disabled.patch(&valid, 403);
    disabled.assert_live("rule");
    disabled.patch(r#"{"mode":"direct"}"#, 204);
    disabled.assert_live("direct");
    assert_eq!(fs::read_to_string(dir.path().join(SETTINGS)).unwrap(), INITIAL);
    assert_eq!(fs::read(dir.path().join(PROFILE)).unwrap(), SOURCE.as_bytes());
}

#[test]
fn stale_subscription_and_invalid_settings_leave_runtime_untouched() {
    let dir = fixture();
    let server = Server::start(dir.path(), true);
    let old = revision(&server.settings(), "inherited", "rule");
    let settings = dir.path().join(SETTINGS);
    fs::write(dir.path().join(PROFILE), format!("# refreshed\n{SOURCE}")).unwrap();
    server.patch(&persist("global", &old), 409);
    assert_eq!(fs::read_to_string(&settings).unwrap(), INITIAL);
    let current = revision(&server.settings(), "inherited", "rule");
    assert_ne!(old, current);
    let lock = cn_client::runtime_config::lock_settings(&settings, None).unwrap();
    server.patch(&persist("global", &current), 409);
    drop(lock);
    fs::write(&settings, "{broken").unwrap();
    server.patch(&persist("global", &current), 500);
    assert_eq!(fs::read_to_string(settings).unwrap(), "{broken");
    server.assert_live("rule");
}

#[test]
fn cli_reads_and_persists_the_controller_revision() {
    let dir = fixture();
    let server = Server::start(dir.path(), true);
    let token = revision(&server.cli(&["--settings"]), "inherited", "rule");
    assert_eq!(server.settings()["revision"], token);
    let saved = server.cli(&["global", "--persist", "--expect-revision", &token]);
    assert_saved(&server, &saved, &token, "global");
    assert_eq!(server.cli(&["--settings"])["revision"], saved["revision"]);
    assert_eq!(fs::read(dir.path().join(PROFILE)).unwrap(), SOURCE.as_bytes());
}
