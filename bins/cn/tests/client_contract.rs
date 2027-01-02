use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

fn report(profile: &Path, args: &[&str], success: bool) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .arg("--profile")
        .arg(profile)
        .output()
        .unwrap();
    assert_eq!(output.status.success(), success, "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn recovery_does_not_overwrite_a_damaged_profile_or_an_existing_copy() {
    let root = tempfile::tempdir().unwrap();
    let store = cn_client::profile_store::ProfileStore::open(root.path()).unwrap();
    let recover = || Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["profile", "recover", "--state-dir"]).arg(root.path()).output().unwrap();
    let missing = recover();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("MissingCheckpoint"));
    let source = b"# original\r\nmode: rule\r\nsecret: private\r\n";
    let revision = store.save(None, source).unwrap();
    store.apply(&revision, |_| true).unwrap();
    let current = root.path().join("profile.yaml");
    fs::write(&current, b"rules: [").unwrap();
    let output = recover();
    assert!(output.status.success());
    let name = format!("recovered-{revision}.yaml");
    assert_eq!(serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"status":"recovered_copy", "revision":revision, "file":name}));
    let copy = root.path().join(name);
    assert_eq!(fs::read(&copy).unwrap(), source);
    fs::write(&copy, b"manual edits").unwrap();
    assert!(!recover().status.success());
    assert_eq!(fs::read(&copy).unwrap(), b"manual edits");
    assert_eq!(fs::read(&current).unwrap(), b"rules: [");
    assert_eq!(store.last_applied().unwrap().unwrap().bytes(), source);
}

#[test]
fn killed_apply_preserves_pending_save_and_releases_writer_lock() {
    use cn_client::profile_store::{Error, ProfileStore};
    use std::{thread, time::{Duration, Instant}};

    const CHILD_DIR: &str = "CN_TEST_KILLED_APPLY_DIR";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let dir = Path::new(&path);
        let store = ProfileStore::open(dir).unwrap();
        let saved = store.saved().unwrap().unwrap();
        let previous = store.last_applied().unwrap().unwrap();
        let profile = cn_ir::clash::import_clash_yaml(std::str::from_utf8(previous.bytes()).unwrap()).unwrap();
        let runtime = cn_dataplane::runtime::ProxyRuntime::from_profile(&profile).unwrap();
        assert_eq!(runtime.routing_mode(), cn_ir::model::RoutingMode::Rule);
        store.apply(saved.revision(), |candidate| {
            runtime.reload_profile(candidate).unwrap();
            assert_eq!(runtime.routing_mode(), cn_ir::model::RoutingMode::Global);
            // The runtime switched, but the checkpoint is still staged.
            fs::write(dir.join("applying"), b"ready").unwrap();
            thread::sleep(Duration::from_secs(60));
            false
        }).unwrap();
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let store = ProfileStore::open(root.path()).unwrap();
    let original = b"# active\r\nmode: rule\r\n";
    let first = store.save(None, original).unwrap();
    store.apply(&first, |_| true).unwrap();
    let pending = store.save(Some(&first), b"mode: global").unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "killed_apply_preserves_pending_save_and_releases_writer_lock"])
        .env(CHILD_DIR, root.path()).spawn().unwrap();
    let marker = root.path().join("applying");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !marker.exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("apply exited before reaching the callback: {status}");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("apply did not reach the callback");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let revisions = || Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["profile", "revisions", "--state-dir"]).arg(root.path()).output().unwrap();
    let during = revisions();
    let competing = store.rollback(&pending, &first);
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    assert_eq!(competing, Err(Error::Busy));
    assert!(!during.status.success());
    assert!(String::from_utf8_lossy(&during.stderr).contains("Busy"));
    assert!(during.stdout.is_empty());

    let after = revisions();
    assert!(after.status.success(), "{after:?}");
    assert_eq!(serde_json::from_slice::<Value>(&after.stdout).unwrap(),
        json!({"saved":pending, "last_applied":first}));
    let reopened = ProfileStore::open(root.path()).unwrap();
    assert_eq!(reopened.saved().unwrap().unwrap().bytes(), b"mode: global");
    assert_eq!(reopened.last_applied().unwrap().unwrap().bytes(), original);
    assert_eq!(reopened.rollback(&pending, &first).unwrap(), first);
    assert_eq!(reopened.saved().unwrap().unwrap().bytes(), original);
}

#[test]
fn source_comparison_tracks_comments_line_endings_and_external_changes_without_printing_values() {
    let root = tempfile::tempdir().unwrap();
    let store = cn_client::profile_store::ProfileStore::open(root.path()).unwrap();
    let original = b"# private-label\r\nmode: rule\r\nsecret: hidden-value\r\n";
    let applied = store.save(None, original).unwrap();
    store.apply(&applied, |_| true).unwrap();
    let compare = || {
        let result = Command::new(env!("CARGO_BIN_EXE_cn")).args(["profile", "revisions", "--compare-source", "--state-dir"])
            .arg(root.path()).output().unwrap();
        assert!(result.status.success());
        for bytes in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("private-label") && !text.contains("hidden-value"));
        }
        serde_json::from_slice::<Value>(&result.stdout).unwrap()
    };
    assert!(compare()["first_line"].is_null());
    let first = store.save(Some(&applied), b"# private-label\r\n# inserted\nmode: rule\r\nsecret: hidden-value\r\n").unwrap();
    let review = compare();
    assert_eq!(review["first_line"], 2);
    assert_eq!(review["saved_span"], 1);
    assert_eq!(review["applied_span"], 0);
    assert_eq!(review["settings_changed"], false);
    let next = store.save(Some(&first), b"# private-label\r\nmode: direct\nsecret: hidden-value\r\n").unwrap();
    let current = compare();
    assert_eq!(current["settings_changed"], true);
    assert_eq!(current["first_line"], 2);
    assert!(store.rollback(&first, &applied).is_err());
    assert_eq!(current["saved"], next);
    store.rollback(&next, &applied).unwrap();
    assert!(store.saved().unwrap().unwrap().bytes() == original);
}

#[test]
fn rollback_after_restart_requires_both_reviewed_revisions() {
    let root = tempfile::tempdir().unwrap();
    let store = cn_client::profile_store::ProfileStore::open(root.path()).unwrap();
    let rollback = |saved: &str, applied: &str| Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["profile", "rollback", "--state-dir"]).arg(root.path())
        .args(["--expected", saved, "--expected-applied", applied]).output().unwrap();
    let original = b"# reviewed\r\nmode: rule\r\nsecret: private\r\n";
    let first = store.save(None, original).unwrap();
    let missing = rollback(&first, &first);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("MissingCheckpoint"));
    store.apply(&first, |_| true).unwrap();
    let second = store.save(Some(&first), b"mode: global").unwrap();
    assert!(store.apply(&second, |_| false).is_err());
    let third = store.save(Some(&second), b"mode: direct").unwrap();
    for (saved, applied) in [(&second, &first), (&third, &second)] {
        let out = rollback(saved, applied);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("Conflict"));
        assert_eq!(store.saved().unwrap().unwrap().bytes(), b"mode: direct");
    }
    let out = rollback(&third, &first);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({"status":"rolled_back", "revision":first, "applied":false}));
    assert_eq!(store.saved().unwrap().unwrap().bytes(), original);
    assert_eq!(store.last_applied().unwrap().unwrap().bytes(), original);
    assert!(!rollback(&third, &first).status.success());
    assert!(!rollback(&first, &first).status.success());
}

#[test]
fn managed_save_preserves_imports_and_rejects_stale_writes() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    fs::create_dir(&state).unwrap();
    let imported = root.path().join("source.yaml");
    let bytes = b"mode: rule\r\nsecret: private\r\n";
    fs::write(&imported, bytes).unwrap();
    let args = ["profile", "save", "--state-dir", state.to_str().unwrap()];
    let saved = report(&imported, &args, true);
    let rev = hex::encode(Sha256::digest(bytes));
    assert_eq!(saved, json!({"status":"saved","revision":rev}));
    let versions = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["profile", "revisions", "--state-dir"]).arg(&state).output().unwrap();
    assert!(versions.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&versions.stdout).unwrap(),
        json!({"saved":rev,"last_applied":null}));
    let draft = root.path().join("draft.yaml");
    fs::write(&draft, b"mode: global").unwrap();
    let save = || Command::new(env!("CARGO_BIN_EXE_cn")).args(args)
        .args(["--expected", &rev, "--profile"]).arg(&draft).output().unwrap();
    assert!(save().status.success());
    fs::write(&draft, b"mode: direct").unwrap();
    assert!(!save().status.success());
    assert_eq!(fs::read(state.join("profile.yaml")).unwrap(), b"mode: global");
    assert_eq!(fs::read(imported).unwrap(), bytes);
}

#[test]
fn structured_patch_is_read_only_and_does_not_echo_the_profile() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("draft.yaml");
    let source = "# 示例\r\nsecret: private\r\nmixed-port: 7890 # keep";
    fs::write(&profile, source).unwrap();
    let fields = report(&profile, &["profile", "fields"], true);
    assert_eq!(fields, json!({
        "fields": [{"path":"mixed-port", "kind":"port"}], "total":1, "next":null
    }));
    let patch = report(
        &profile,
        &["profile", "patch", "--field", "mixed-port", "--value", "8080"],
        true,
    );
    let start = source.find("7890").unwrap();
    assert_eq!(patch, json!({"start":start,"end":start+4,"replacement":"8080"}));
    assert_eq!(fs::read_to_string(profile).unwrap(), source);
}

#[test]
fn structured_rule_patch_uses_the_source_index() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("rules.yaml");
    let source = "rules:\r\n  - DOMAIN,example.org,DIRECT\r\n  - 'MATCH,DIRECT' # keep";
    fs::write(&profile, source).unwrap();
    let patch = report(&profile, &["profile", "patch", "--field", "rule.1", "--value", "MATCH,REJECT"], true);
    let start = source.find("MATCH,DIRECT").unwrap();
    assert_eq!(patch, json!({"start":start,"end":start+12,"replacement":"MATCH,REJECT"}));
    assert_eq!(fs::read_to_string(profile).unwrap(), source);
}

#[test]
fn rule_list_and_move_are_private_read_only_and_replay_in_source_order() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("rules.yaml");
    let source = "secret: private\nrules:\n  - DOMAIN,private.test,DIRECT # note\n  - MATCH,REJECT";
    fs::write(&file, source).unwrap();
    let preview = |key: &str, input: &str| {
        let result = report(&file, &["profile", "patch", "--field", key, "--value", input], true);
        assert!(!result.to_string().contains("private"));
        result
    };
    let bytes = |part: &Value| &source[part["start"].as_u64().unwrap() as usize..part["end"].as_u64().unwrap() as usize];
    let page = preview("rule.list", "0");
    assert_eq!(bytes(&page["rules"][0]), "DOMAIN,private.test,DIRECT");
    let patch = preview("rule.move.1", "0");
    let moved: String = patch["parts"].as_array().unwrap().iter().map(bytes).collect();
    assert_eq!(moved, "  - MATCH,REJECT\n  - DOMAIN,private.test,DIRECT # note");
    assert_eq!(bytes(&preview("rule.delete.0", "delete")), "  - DOMAIN,private.test,DIRECT # note\n");
    assert_eq!(preview("rule.insert.0", "MATCH,DIRECT")["parts"][0], "  - 'MATCH,DIRECT'\n");
    assert_eq!(fs::read_to_string(file).unwrap(), source);
}
#[test]
fn inspect_and_explain_replay_the_same_profile() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../fixtures/client-contract/cases.json")).unwrap();
    let bytes = fixture["profile_utf8"].as_str().unwrap().as_bytes();
    let format = fixture["profile_format"].as_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("fixture.yaml");
    fs::write(&profile, bytes).unwrap();
    let inspected = report(&profile, &["profile", "inspect", "--format", format], true);
    assert_eq!(inspected["profile_id"], hex::encode(Sha256::digest(bytes)));
    assert_eq!(inspected["schema_version"], 1);
    assert_eq!(inspected["status"], "ok");
    assert_eq!(inspected["origin"], "offline_profile");
    assert!(inspected["error"].is_null());
    assert_eq!(inspected["counts"], json!({"nodes":0,"groups":1,"rules":2}));
    assert!(inspected["decision"].is_null());
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["destination"].as_str().unwrap();
        let explained = report(
            &profile,
            &["rules", "explain", name, "--format", format],
            true,
        );
        let mut expected = inspected.clone();
        expected["decision"] = case["expected"].clone();
        assert_eq!(explained, expected);
    }
}

#[test]
fn contract_errors_are_returned_as_json_and_fail_the_process() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("input.yaml");
    for (bytes, category) in [
        (Vec::new(), "empty_profile"),
        (vec![0xff], "invalid_encoding"),
        (b"[private: token".to_vec(), "invalid_profile"),
        (
            vec![b'x'; cn_client::MAX_PROFILE_BYTES + 1],
            "input_too_large",
        ),
    ] {
        fs::write(&profile, bytes).unwrap();
        for args in [
            &["profile", "inspect"][..],
            &["rules", "explain", "test.example"][..],
        ] {
            let failed = report(&profile, args, false);
            assert_eq!(failed["error"]["category"], category);
            assert_eq!(failed["status"], "error");
            assert!(!failed.to_string().contains("private"));
        }
    }
    fs::write(&profile, b"rules: ['MATCH,DIRECT']\n").unwrap();
    let failed = report(&profile, &["rules", "explain", "bad name"], false);
    assert_eq!(failed["error"]["category"], "invalid_query");
    fs::write(&profile, b"mode: global\nrules: ['MATCH,DIRECT']\n").unwrap();
    let inspected = report(&profile, &["profile", "inspect"], true);
    let failed = report(&profile, &["rules", "explain", "example.test"], false);
    assert_eq!(failed["error"]["category"], "unsupported_mode");
    assert_eq!(failed["profile_id"], inspected["profile_id"]);
}

#[test]
fn retired_top_level_commands_have_no_aliases() {
    for old in ["why", "update-rules", "compile-rules", "convert", "delay"] {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args([old, "--help"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{old}");
    }
    for group in ["dns", "test", "capture", "proxy", "rules", "profile"] {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .arg(group)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{group}");
    }
}
