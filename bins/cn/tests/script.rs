use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

fn script(path: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args(["script", "--file"]).arg(path);
    cmd
}

fn success(cmd: &mut Command) -> Value {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn failure(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}

#[test]
fn offline_by_default_and_exact_get_only() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.js");
    fs::write(
        &file,
        r#"$httpClient.get('https://1.1.1.1/other', error => $done(error));"#,
    )
    .unwrap();
    let out = success(&mut script(&file));
    assert_eq!(out["event"], "generic");
    assert_eq!(out["result"], "HTTP unavailable");
    let mut allowed = script(&file);
    allowed.args(["--allow-get", "https://1.1.1.1/"]);
    assert_eq!(success(&mut allowed)["result"], "HTTP unavailable");
    for url in [
        "http://1.1.1.1/",
        "https://127.0.0.1/",
        "https://169.254.169.254/",
        "https://10.1.1.1/",
        "https://[::1]/",
        "https://example.org/",
        "https://user@1.1.1.1/",
        "https://1.1.1.1:8443/",
    ] {
        failure(script(&file).args(["--allow-get", url]));
    }
}

#[test]
fn dispatch_checks_event_contracts() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.js");
    let input = dir.path().join("input.json");
    fs::write(&input, r#"{"request":{"id":2},"response":{"id":3}}"#).unwrap();
    fs::write(&file, "$done({id: $request.id + $response.id});").unwrap();
    for event in ["http-request", "http-response"] {
        let mut cmd = script(&file);
        cmd.args(["--event", event]);
        failure(&mut cmd);
        let out = success(cmd.arg("--input").arg(&input));
        assert_eq!(out["result"]["id"], 5);
    }
    let mut rule = script(&file);
    rule.args(["--event", "rule", "--input"]).arg(&input);
    failure(&mut rule);
    fs::write(&file, "$done($request.id === 2);").unwrap();
    assert_eq!(success(&mut rule)["result"], true);
    fs::write(&input, r#"{"request":{"id":2},"store":{}}"#).unwrap();
    failure(&mut rule);
}

#[test]
fn cron_checks_local_minute_at_supplied_offset() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.js");
    fs::write(&file, "$done($script.type);").unwrap();
    let mut cmd = script(&file);
    cmd.args(["--event", "cron", "--schedule", "15 9 * * *", "--at"]);
    let out = success(cmd.arg("2026-12-15T09:15:00+08:00"));
    assert_eq!(out["result"], "cron");
    let out = success(script(&file).args([
        "--event",
        "cron",
        "--schedule",
        "15 9 * * *",
        "--at",
        "2026-12-15T09:16:00+08:00",
    ]));
    assert_eq!(out["ran"], false);
    failure(script(&file).args(["--schedule", "* * * * *"]));
    failure(script(&file).args(["--event", "cron", "--schedule", "bad"]));
}

#[test]
fn storage_and_notifications_commit_only_on_success() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.js");
    let stored = |namespace: &str| {
        let mut cmd = script(&file);
        cmd.arg("--store-dir")
            .arg(dir.path())
            .args(["--namespace", namespace]);
        cmd
    };
    fs::write(
        &file,
        "$persistentStore.write('ok','k'); $notification.post('saved'); $done();",
    )
    .unwrap();
    let out = success(&mut stored("a"));
    assert_eq!(out["notifications"][0]["title"], "saved");
    assert!(out.get("writes").is_none());
    fs::write(
        &file,
        "$persistentStore.write('bad','k'); $notification.post('bad'); throw 1;",
    )
    .unwrap();
    failure(&mut stored("a"));
    fs::write(&file, "$done($persistentStore.read('k'));").unwrap();
    assert_eq!(success(&mut stored("a"))["result"], "ok");
    assert_eq!(success(&mut stored("b"))["result"], Value::Null);
    assert_eq!(success(&mut script(&file))["notifications"], json!([]));
}

#[test]
fn rejects_remote_nonregular_and_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    failure(&mut script(dir.path()));
    failure(&mut script(Path::new("https://example.org/test.js")));
    let big = dir.path().join("big");
    fs::write(&big, " ".repeat(256 * 1024 + 1)).unwrap();
    failure(&mut script(&big));
    let file = dir.path().join("test.js");
    fs::write(&file, "$done();").unwrap();
    failure(script(&file).arg("--input").arg(&big));
}
