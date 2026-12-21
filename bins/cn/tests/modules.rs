use serde_json::Value;
use std::{fs, path::PathBuf, process::Command};

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cn(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .output()
        .expect("run cn")
}

const PROFILE: &str = "proxies:\n  - {name: edge, type: socks5, server: 192.0.2.1, port: 1080}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [edge, DIRECT]}\nrules:\n  - DOMAIN-SUFFIX,video.example,Proxy\n  - MATCH,DIRECT\n";

const SURGE_MODULE: &str = "#!name=Block sample ads\n#!arguments=policy:REJECT\n[Rule]\nDOMAIN-SUFFIX,ads.example,{{{policy}}}\n[Host]\nnas.example = 192.0.2.20\n[MITM]\nhostname = %APPEND% api.example\n[URL Rewrite]\n^https://ads\\.example - reject\n";

const EGERN_MODULE: &str = "name: Route video\nrules:\n  - domain_suffix:\n      match: video.example\n      policy: DIRECT\n";

#[test]
fn remote_library_grant_is_explicit_single_purpose_and_redacted() {
    use std::{io::Write, process::Stdio};
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(&profile, PROFILE).unwrap();
    for (grant, raw) in [
        (false, r#"{"op":"remote_add","url":"https://private.example/secret"}"#),
        (true, r#"{"op":"remote_add","url":"http://private.example/secret"}"#),
        (true, r#"{"op":"remote_update","index":0,"url":"https://private.example/m?secret"}"#),
        (true, r#"{"op":"list"}"#),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["module", "library", "--profile"]).arg(&profile).arg("--state-dir").arg(dir.path());
        if grant { cmd.arg("--allow-remote"); }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(raw.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(error.contains("module library: Invalid") && !error.contains("private.example") && !error.contains("secret"));
        assert!(!dir.path().join("modules.json").exists());
    }
}

#[test]
fn library_reviews_are_private_ordered_and_reversible_across_processes() {
    use serde_json::json;
    use std::{io::Write, process::Stdio};
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("base.yaml");
    let output = dir.path().join("effective.yaml");
    fs::write(&source, PROFILE).unwrap();
    let call = |action: &Value, revision: Option<&str>, render: bool, success: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["module", "library", "--state-dir"]).arg(dir.path()).arg("--profile").arg(&source);
        if let Some(rev) = revision { cmd.arg("--expect-revision").arg(rev); }
        if render { cmd.arg("--output").arg(&output); }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(action.to_string().as_bytes()).unwrap();
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.success(), success, "{}", String::from_utf8_lossy(&result.stderr));
        for bytes in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("private.example") && !text.contains("video.example"));
        }
        if !success { assert!(result.stdout.is_empty()); return Value::Null; }
        serde_json::from_slice(&result.stdout).unwrap()
    };
    let preview = |action: &Value| call(action, None, false, true);
    let commit = |action: &Value| {
        let candidate = preview(action);
        call(action, candidate["revision"].as_str(), false, true)
    };
    let add = json!({"op":"add", "source":"#!arguments=policy:REJECT\n[Rule]\nDOMAIN-SUFFIX,video.example,{{{policy}}}\nDOMAIN,private.example,REJECT\n[Script]\nx=ignored",
        "arguments":[["policy","REJECT"]]});
    let old = preview(&add);
    assert!(!dir.path().join("modules.json").exists());
    let saved = commit(&add);
    assert_eq!(saved["entries"][0]["enabled"], false);
    assert_eq!(saved["entries"][0]["deferred"]["Script"], 1);
    call(&add, old["revision"].as_str(), false, false);
    let enable = json!({"op":"enable", "index":0,"enabled":true});
    let reviewed = preview(&enable);
    fs::write(&source, format!("# changed\n{PROFILE}")).unwrap();
    call(&enable, reviewed["revision"].as_str(), false, false);
    fs::write(&source, PROFILE).unwrap();
    assert_eq!(commit(&enable)["entries"][0]["duplicate_rule_selectors"], 1);
    commit(&json!({"op":"add","source":EGERN_MODULE}));
    commit(&json!({"op":"enable","index":1,"enabled":true}));
    let render = json!({"op":"render"});
    let prior = preview(&render);
    let moved = commit(&json!({"op":"move","index":1,"to":0}));
    assert_eq!(moved["entries"][1]["digest"], saved["entries"][0]["digest"]);
    call(&render, prior["revision"].as_str(), true, false);
    assert!(!output.exists());
    let current = preview(&render);
    call(&render, current["revision"].as_str(), true, true);
    assert_eq!(cn_ir::clash::import_clash_yaml(&fs::read_to_string(&output).unwrap()).unwrap().rules[0].target, "REJECT");
    commit(&json!({"op":"rollback"}));
    let restored = preview(&render);
    call(&render, restored["revision"].as_str(), true, false);
    fs::remove_file(&output).unwrap();
    call(&render, restored["revision"].as_str(), true, true);
    assert_eq!(cn_ir::clash::import_clash_yaml(&fs::read_to_string(&output).unwrap()).unwrap().rules[0].target, "DIRECT");
    let rewrite = json!({"op":"add","source":"[URL Rewrite]\n^https://private.example/ - reject-dict"});
    commit(&rewrite);
    let inspect = json!({"op":"rewrite_inspect"});
    assert_eq!(preview(&inspect)["counts"]["url"], 0);
    commit(&json!({"op":"enable","index":2,"enabled":true}));
    let before = fs::read(dir.path().join("modules.json")).unwrap();
    let hit = preview(&json!({"op":"rewrite_test","url":"https://private.example/?token=private.example"}));
    assert_eq!(hit["match"], json!({"action":"synthetic","index":0,"status":200}));
    assert_eq!(hit["applied"], false);
    assert!(hit.get("entries").is_none() && hit.get("profile").is_none());
    call(&inspect, Some(&"0".repeat(64)), false, false);
    call(&json!({"op":"rewrite_test","url":"https://secret@private.example/"}), None, false, false);
    assert_eq!(fs::read(dir.path().join("modules.json")).unwrap(), before);
    assert_eq!(fs::read_to_string(source).unwrap(), PROFILE);
}

#[test]
fn module_inspect_apply_priority_and_explain() {
    let dir =
        TempDir(std::env::temp_dir().join(format!("clashnext-modules-{}", std::process::id())));
    fs::create_dir_all(&dir.0).unwrap();
    let path = |name: &str| dir.0.join(name).to_str().unwrap().to_owned();
    fs::write(path("profile.yaml"), PROFILE).unwrap();
    fs::write(path("ads.sgmodule"), SURGE_MODULE).unwrap();
    fs::write(path("video.yaml"), EGERN_MODULE).unwrap();

    let inspect: Value = serde_json::from_slice(
        &cn(&[
            "module",
            "inspect",
            "--module",
            &path("ads.sgmodule"),
            "--arg",
            "policy=DIRECT",
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(inspect["format"], "surge");
    assert_eq!(inspect["rules"][0], "DOMAIN-SUFFIX,ads.example,DIRECT");
    assert_eq!(inspect["hosts"]["nas.example"], "192.0.2.20");
    assert_eq!(inspect["mitm_hostnames"][0], "api.example");
    assert_eq!(inspect["deferred"]["URL Rewrite"], 1);

    let review = cn(&["module", "apply", "--profile", &path("profile.yaml"), "--module",
        &path("video.yaml"), "--module", &path("ads.sgmodule"), "--preview"]);
    assert!(review.status.success());
    let report: Value = serde_json::from_slice(&review.stdout).unwrap();
    assert_eq!(report["precedence"][0]["duplicate_rule_selectors"], 1);
    assert_eq!(report["precedence"][1]["duplicate_rule_selectors"], 0);
    assert!(!report.to_string().contains("video.example"));
    let revision = report["revision"].as_str().unwrap();
    let reviewed = path("reviewed.yaml");
    let confirm = |first: &str, second: &str| {
        cn(&["module", "apply", "--profile", &path("profile.yaml"), "--module", &path(first),
            "--module", &path(second), "--expect-revision", revision, "--output", &reviewed])
    };
    let stale = |result: std::process::Output| {
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("preview again"));
        assert!(result.stdout.is_empty());
        assert!(!std::path::Path::new(&reviewed).exists());
    };
    stale(confirm("ads.sgmodule", "video.yaml"));
    fs::write(path("profile.yaml"), format!("# changed\n{PROFILE}")).unwrap();
    stale(confirm("video.yaml", "ads.sgmodule"));
    fs::write(path("profile.yaml"), PROFILE).unwrap();
    fs::write(path("video.yaml"), format!("{EGERN_MODULE}# changed\n")).unwrap();
    stale(confirm("video.yaml", "ads.sgmodule"));
    fs::write(path("video.yaml"), EGERN_MODULE).unwrap();
    let single: Value = serde_json::from_slice(&cn(&["module", "apply", "--profile",
        &path("profile.yaml"), "--module", &path("ads.sgmodule"), "--preview"]).stdout).unwrap();
    stale(cn(&["module", "apply", "--profile", &path("profile.yaml"), "--module",
        &path("ads.sgmodule"), "--arg", "policy=DIRECT", "--expect-revision",
        single["revision"].as_str().unwrap()]));
    assert!(confirm("video.yaml", "ads.sgmodule").status.success());
    assert!(!cn(&["module", "inspect", "--module", &path("ads.sgmodule"),
        "--arg", "policy=DIRECT", "--arg", "policy=REJECT"]).status.success());
    for existing in ["profile.yaml", "ads.sgmodule"] {
        let before = fs::read(path(existing)).unwrap();
        let result = cn(&["module", "apply", "--profile", &path("profile.yaml"), "--module",
            &path("ads.sgmodule"), "--output", &path(existing)]);
        assert!(!result.status.success());
        assert_eq!(fs::read(path(existing)).unwrap(), before);
    }
    let out = path("effective.yaml");
    let applied: Value = serde_json::from_slice(
        &cn(&[
            "module",
            "apply",
            "--profile",
            &path("profile.yaml"),
            "--module",
            &path("ads.sgmodule"),
            "--module",
            &path("video.yaml"),
            "--output",
            &out,
        ])
        .stdout,
    )
    .unwrap();
    assert_eq!(applied["modules"], 2);
    assert_eq!(applied["rules"], 4);
    assert_eq!(applied["deferred"]["URL Rewrite"], 1);
    let effective = fs::read_to_string(&out).unwrap();
    assert!(!effective.contains("mixed-port:"));
    assert_eq!(fs::read_to_string(path("profile.yaml")).unwrap(), PROFILE);
    assert_eq!(cn_ir::clash::import_clash_yaml(&effective).unwrap().dns.hosts["nas.example"], "192.0.2.20");

    // The later Egern module overrides the profile's own video rule.
    let explain: Value = serde_json::from_slice(
        &cn(&["rules", "explain", "--profile", &out, "www.video.example"]).stdout,
    )
    .unwrap();
    assert_eq!(explain["decision"]["target"], "DIRECT");
    let explain: Value =
        serde_json::from_slice(&cn(&["rules", "explain", "--profile", &out, "ads.example"]).stdout)
            .unwrap();
    assert_eq!(explain["decision"]["target"], "REJECT");

    // A module may not invent a policy.
    fs::write(path("bad.sgmodule"), "[Rule]\nDOMAIN,a.example,Missing\n").unwrap();
    let bad = cn(&[
        "module",
        "apply",
        "--profile",
        &path("profile.yaml"),
        "--module",
        &path("bad.sgmodule"),
    ]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown policy"));
}
