use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn fresh_provider_export_needs_explicit_permission_and_rejects_schedule_or_payload_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let profile = dir.join("profile.yaml");
    let source = dir.join("feed.txt");
    let out = dir.join("new.txt");
    let config = "proxy-providers:\n  known: {type: file, path: feed.txt, interval: 3600, format: uri-list, filter: '^keep'}\nproxy-groups: [{name: pick, type: select, use: [known]}]\nrules: ['MATCH,pick']\n";
    fs::write(&profile, config).unwrap();
    fs::write(&source, "socks5://reader:private@host.test:1080#keep\nhttp://discard.test#skip").unwrap();
    let run = |operation: &str, extra: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cn"));
        c.args(["sub",operation,"--provider","known","--profile"]).arg(&profile).arg("--state-dir").arg(dir);
        if operation == "export" { c.args(["--to","uri-list"]); }
        let reply = c.args(extra).output().unwrap();
        for bytes in [&reply.stdout,&reply.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for hidden in ["reader:", "host.test", "discard.test", "#keep", "#skip"] { assert!(!text.contains(hidden)); }
        }
        reply
    };
    assert!(!run("export", &["--preview"]).status.success());
    assert!(run("update", &[]).status.success());
    fs::remove_file(&source).unwrap();
    let preview = run("export", &["--preview"]);
    assert!(preview.status.success() && !out.exists());
    let review: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(review["nodes"], 1);
    assert_eq!(review["filtered"], 1);
    assert_eq!(review["interval_secs"], 3600);
    let args = ["--output", out.to_str().unwrap(), "--expect-revision", review["revision"].as_str().unwrap(), "--allow-credentials"];
    assert!(!run("export", &args[..4]).status.success());
    fs::write(&profile, config.replace("3600", "7200")).unwrap();
    assert!(!run("export", &args).status.success());
    fs::write(&profile, config).unwrap();
    let meta = dir.join("providers/known.json");
    let original = fs::read(&meta).unwrap();
    let mut value: Value = serde_json::from_slice(&original).unwrap();
    value["subscription_userinfo"]["expire"] = 1.into();
    fs::write(&meta, value.to_string()).unwrap();
    assert!(!run("export", &["--preview"]).status.success());
    value["subscription_userinfo"] = serde_json::json!({});
    value["fetched_at"] = 0.into();
    fs::write(&meta, value.to_string()).unwrap();
    assert!(!run("export", &["--preview"]).status.success());
    fs::write(&meta, &original).unwrap();
    let cache = dir.join("providers/known.yaml");
    let content = fs::read_to_string(&cache).unwrap();
    fs::write(&cache, content.replace("private", "different")).unwrap();
    assert!(!run("export", &["--preview"]).status.success() && !out.exists());
    fs::write(&cache, content).unwrap();
    assert!(run("export", &args).status.success());
    assert!(fs::read_to_string(&out).unwrap() == "socks5://reader:private@host.test:1080#keep\n");
    assert!(!run("export", &args).status.success());
    let folder = dir.join("local");
    fs::create_dir(&folder).unwrap();
    let schedule = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_cn")).args(["sub","schedule","--provider","known","--profile"])
        .arg(&profile).arg("--state-dir").arg(dir).args(["--to","uri-list","--output-dir"]).arg(&folder)
        .args(["--generations","1"]).args(args).output().unwrap();
    let preview: Value = serde_json::from_slice(&schedule(&["--preview"]).stdout).unwrap();
    let permission = ["--expect-revision", preview["revision"].as_str().unwrap(), "--allow-credentials", "--allow-updates"];
    assert!(!schedule(&permission[..3]).status.success());
    assert!(fs::read_dir(&folder).unwrap().next().is_none());
    assert!(schedule(&permission).status.success());
    assert!(!schedule(&permission).status.success());
    let created = fs::read_dir(&folder).unwrap().next().unwrap().unwrap().path();
    assert!(fs::read(created).unwrap() == fs::read(&out).unwrap());
    assert!(!run("update", &[]).status.success());
    assert!(!run("export", &["--preview"]).status.success());
}
