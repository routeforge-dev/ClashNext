use cn_client::runtime_config::{lock_settings, portable::Preferences};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use tokio::{io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader}, net::TcpListener};

const PASSWORD: &str = "test-only-preference-password";
const PROFILE: &str = "mode: rule\nsecret: source-sentinel\nipv6: true\ndns: {enable: false, ipv6: true, nameserver: [192.0.2.53]}\nrules: ['MATCH,REJECT']\n";
const LEFT: &str = r#"{"mode":"global","dns.ipv6":false,"ipv6":true,"mixed-port":9100,"tun.auto-route":false,"dns.nameserver":["192.0.2.53"],"sniffer.skip-domain":["private.example"]}"#;
const RIGHT: &str = r#"{"mode":"rule","mixed-port":7201,"allow-lan":false}"#;

fn inputs(dir: &Path) {
    fs::write(dir.join("source.yaml"), PROFILE).unwrap();
    fs::write(dir.join("left.json"), LEFT).unwrap();
    fs::write(dir.join("right.json"), RIGHT).unwrap();
    fs::write(dir.join("global.json"), r#"{"dns.ipv6":true}"#).unwrap();
    fs::write(dir.join("source.yaml.sync.json"), b"checkpoint-sentinel").unwrap();
    fs::write(dir.join("source.yaml.bak"), b"rollback-sentinel").unwrap();
}

fn invoke(dir: &Path, direction: &str, local: &str, keys: &str, revision: Option<&str>,
          destination: &[&str], password: &str, account: &str, ok: bool) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.current_dir(dir).args(["sync", "preferences", direction, "--profile", "source.yaml",
        "--settings-file", local, "--global-settings-file", "global.json"])
        .env("CN_SYNC_PASSWORD", password).env("CN_WEBDAV_PASSWORD", "provider-sentinel")
        .env("AWS_ACCESS_KEY_ID", account).env("AWS_SECRET_ACCESS_KEY", "provider-sentinel");
    if !keys.is_empty() { cmd.args(["--select", keys]); }
    if let Some(token) = revision { cmd.args(["--expect-revision", token]); }
    else { cmd.arg("--preview"); }
    let out = cmd.args(destination).output().unwrap();
    for data in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(data);
        for private in ["source-sentinel", "provider-sentinel", PASSWORD, "192.0.2.53", "private.example",
                        "checkpoint-sentinel", "rollback-sentinel", "Signature=", "Authorization:", "EXAMPLEACCESSID"] {
            assert!(!text.contains(private), "private value in output");
        }
    }
    assert_eq!(out.status.success(), ok, "{direction} {keys}: {}", String::from_utf8_lossy(&out.stderr));
    if !ok {
        assert!(out.stdout.is_empty());
        return Value::String(String::from_utf8(out.stderr).unwrap());
    }
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["applied"], false);
    report
}

fn unchanged(dir: &Path) {
    assert_eq!(fs::read_to_string(dir.join("source.yaml")).unwrap(), PROFILE);
    assert_eq!(fs::read_to_string(dir.join("left.json")).unwrap(), LEFT);
    assert_eq!(fs::read_to_string(dir.join("global.json")).unwrap(), r#"{"dns.ipv6":true}"#);
    assert_eq!(fs::read(dir.join("source.yaml.sync.json")).unwrap(), b"checkpoint-sentinel");
    assert_eq!(fs::read(dir.join("source.yaml.bak")).unwrap(), b"rollback-sentinel");
}

#[test]
fn preference_file_transfers_only_chosen_pins_and_rechecks_both_sides() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    inputs(dir);
    let vault = dir.join("selected.CNS");
    let dest = ["file", "--target", "selected.CNS"];
    let push = |keys: &str, token: Option<&str>, ok| invoke(dir, "push", "left.json", keys, token, &dest, PASSWORD, "demo", ok);
    for invalid in ["", "mode,mode", "mixed-port", "dns.enable", "dns.nameserver", "tun.auto-route", "sniffer.skip-domain",
                    "allow-lan", "hosts", "secret", "mode,interface-name", "mode,dns.enhanced-mode"] {
        push(invalid, None, false);
    }
    let plan = push("mode,dns.ipv6", None, true);
    assert_eq!(plan["selected"], json!({"mode":"global","dns.ipv6":false}));
    assert_eq!(plan["before"], json!({}));
    let receipt = plan["revision"].as_str();
    push("mode", receipt, false);
    assert!(!vault.exists());
    assert_eq!(push("dns.ipv6,mode", receipt, true)["status"], "pushed");
    let encoded = fs::read(&vault).unwrap();
    let plain = cn_sync::decrypt(&encoded, PASSWORD.as_bytes()).unwrap();
    assert_eq!(Preferences::decode(&plain).unwrap().values(), &plan["selected"]);
    assert!(!String::from_utf8_lossy(&plain).contains("mixed-port"));
    assert!(cn_sync::profile::decrypt_backup(&encoded, PASSWORD.as_bytes()).is_err());
    push("mode,dns.ipv6", receipt, false);
    assert_eq!(fs::read(&vault).unwrap(), encoded);
    let target = dir.join("right.json");
    let pull = |token: Option<&str>, ok| invoke(dir, "pull", "right.json", "dns.ipv6", token, &dest, PASSWORD, "demo", ok);
    invoke(dir, "pull", "right.json", "dns.ipv6", None, &dest, "wrong", "demo", false);
    invoke(dir, "pull", "right.json", "ipv6", None, &dest, PASSWORD, "demo", false);
    let review = pull(None, true);
    assert_eq!(review["sources"], json!({"dns.ipv6":"global"}));
    assert_eq!(review["before"], json!({"dns.ipv6":true}));
    assert_eq!(review["selected"], json!({"dns.ipv6":false}));
    assert_eq!(fs::read_to_string(&target).unwrap(), RIGHT);
    let token = review["revision"].as_str();
    invoke(dir, "pull", "right.json", "mode", token, &dest, PASSWORD, "demo", false);
    fs::write(dir.join("identical.json"), RIGHT).unwrap();
    invoke(dir, "pull", "identical.json", "dns.ipv6", token, &dest, PASSWORD, "demo", false);
    assert_eq!(fs::read_to_string(dir.join("identical.json")).unwrap(), RIGHT);
    let fresh = cn_sync::encrypt(&plain, PASSWORD.as_bytes()).unwrap();
    fs::write(&vault, &fresh).unwrap();
    pull(token, false);
    fs::write(&vault, &encoded).unwrap();
    for (name, replacement) in [("global.json", r#"{"dns.ipv6":false}"#), ("right.json", "{}"),
                                ("source.yaml", "# refreshed\nrules: ['MATCH,REJECT']\n")] {
        let file = dir.join(name);
        let original = fs::read(&file).unwrap();
        fs::write(&file, replacement).unwrap();
        pull(token, false);
        assert_eq!(fs::read_to_string(&file).unwrap(), replacement);
        fs::write(file, original).unwrap();
    }
    let lock = lock_settings(&target, None).unwrap();
    pull(token, false);
    drop(lock);
    assert_eq!(fs::read_to_string(&target).unwrap(), RIGHT);
    let saved = pull(token, true);
    assert_eq!(saved["status"], "saved");
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&target).unwrap()).unwrap(),
               json!({"mode":"rule", "mixed-port":7201, "allow-lan":false, "dns.ipv6":false}));
    let reread = Command::new(env!("CARGO_BIN_EXE_cn")).current_dir(dir)
        .args(["profile", "get", "dns.ipv6", "--profile", "source.yaml", "--settings-file", "right.json",
               "--global-settings-file", "global.json"]).output().unwrap();
    assert!(reread.status.success());
    let report: Value = serde_json::from_slice(&reread.stdout).unwrap();
    assert_eq!(report["revision"], saved["revision"]);
    assert_eq!(report["settings"]["dns.ipv6"], json!({"source":"local","value":false}));
    pull(token, false);
    let same = pull(None, true);
    assert_eq!(pull(same["revision"].as_str(), true)["status"], "unchanged");
    assert_eq!(fs::read(&vault).unwrap(), encoded);
    unchanged(dir);
}

#[test]
fn preference_import_never_claims_a_profile_checkpoint_or_rollback_path() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    inputs(dir);
    let dest = ["file", "--target", "prefs.cns"];
    let preview = invoke(dir, "push", "left.json", "mode", None, &dest, PASSWORD, "demo", true);
    invoke(dir, "push", "left.json", "mode", preview["revision"].as_str(), &dest, PASSWORD, "demo", true);
    for name in ["source.yaml.sync.json", "source.yaml.bak"] {
        let path = dir.join(name);
        fs::remove_file(&path).unwrap();
        let reject = || {
            let error = invoke(dir, "pull", name, "mode", None, &dest, PASSWORD, "demo", false);
            assert!(error.as_str().unwrap().contains("profile checkpoint and backup"));
        };
        reject();
        assert!(!path.exists());
        fs::write(&path, RIGHT).unwrap();
        reject();
        assert_eq!(fs::read_to_string(path).unwrap(), RIGHT);
    }
    assert_eq!(fs::read_to_string(dir.join("source.yaml")).unwrap(), PROFILE);
}

#[cfg(unix)]
#[test]
fn preference_review_binds_the_resolved_global_directory_even_for_identical_values() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    inputs(dir);
    for name in ["a", "b"] {
        let root = dir.join(name);
        fs::create_dir(&root).unwrap();
        fs::copy(dir.join("global.json"), root.join("global.json")).unwrap();
    }
    let link = dir.join("current");
    symlink("a", &link).unwrap();
    let run = |token: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.current_dir(dir).args(["sync", "preferences", "push", "--profile", "source.yaml", "--select", "mode",
            "--settings-file", "left.json", "--global-settings-file", "current/global.json"]).env("CN_SYNC_PASSWORD", PASSWORD);
        if let Some(token) = token { cmd.args(["--expect-revision", token]); } else { cmd.arg("--preview"); }
        cmd.args(["file", "--target", "out.cns"]).output().unwrap()
    };
    let preview: Value = serde_json::from_slice(&run(None).stdout).unwrap();
    let token = preview["revision"].as_str().unwrap();
    fs::remove_file(&link).unwrap();
    symlink("b", &link).unwrap();
    let refused = run(Some(token));
    assert!(!refused.status.success() && refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("review changed"));
    assert!(!dir.join("out.cns").exists());
    let fresh: Value = serde_json::from_slice(&run(None).stdout).unwrap();
    assert!(run(fresh["revision"].as_str()).status.success());
    unchanged(dir);
}

#[test]
fn preference_review_rejects_identical_replacements_of_source_or_global_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    inputs(dir);
    for (parent, name) in [("profiles", "source.yaml"), ("defaults", "global.json")] {
        fs::create_dir(dir.join(parent)).unwrap();
        fs::copy(dir.join(name), dir.join(parent).join(name)).unwrap();
    }
    let run = |direction: &str, revision: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cn"));
        command.current_dir(dir).args(["sync", "preferences", direction, "--select", "dns.ipv6",
            "--profile", "profiles/source.yaml", "--global-settings-file", "defaults/global.json",
            "--settings-file", if direction == "push" { "left.json" } else { "right.json" }])
            .env("CN_SYNC_PASSWORD", PASSWORD);
        if let Some(token) = revision { command.args(["--expect-revision", token]); } else { command.arg("--preview"); }
        command.args(["file", "--target", "prefs.cns"]).output().unwrap()
    };
    let preview = |direction| {
        let output = run(direction, None);
        assert!(output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let vault = dir.join("prefs.cns");
    for (direction, folder, file) in [("push", "profiles", "source.yaml"), ("pull", "defaults", "global.json")] {
        let before = preview(direction);
        let original = fs::read(&vault).ok();
        let prior = dir.join(format!("old-{folder}"));
        fs::rename(dir.join(folder), &prior).unwrap();
        fs::create_dir(dir.join(folder)).unwrap();
        fs::copy(prior.join(file), dir.join(folder).join(file)).unwrap();
        let error = run(direction, before["revision"].as_str());
        assert!(!error.status.success() && error.stdout.is_empty());
        assert!(String::from_utf8_lossy(&error.stderr).contains("review changed"));
        assert_eq!(fs::read(&vault).ok(), original);
        assert_eq!(fs::read_to_string(dir.join("right.json")).unwrap(), RIGHT);
        let fresh = preview(direction);
        assert!(run(direction, fresh["revision"].as_str()).status.success());
    }
    let saved: Value = serde_json::from_slice(&fs::read(dir.join("right.json")).unwrap()).unwrap();
    assert_eq!(saved, json!({"mode":"rule", "mixed-port":7201, "allow-lan":false, "dns.ipv6":false}));
    unchanged(dir);
}

#[test]
fn preference_review_rejects_replaced_media_and_settings_at_the_same_path() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    inputs(dir);
    let media = dir.join("media");
    let local = dir.join("device");
    fs::create_dir(&media).unwrap();
    fs::create_dir(&local).unwrap();
    let dest = ["file", "--target", "media/pins.cns"];
    let push = |token: Option<&str>, ok| invoke(dir, "push", "left.json", "mode", token, &dest, PASSWORD, "demo", ok);
    let pull = |token: Option<&str>, ok| invoke(dir, "pull", "device/right.json", "mode", token, &dest, PASSWORD, "demo", ok);
    let old = push(None, true);
    fs::rename(&media, dir.join("first")).unwrap();
    fs::create_dir(&media).unwrap();
    assert!(push(old["revision"].as_str(), false).as_str().unwrap().contains("review changed"));
    let vault = media.join("pins.cns");
    assert!(!vault.exists() && !dir.join("first/pins.cns").exists());
    let reviewed = push(None, true);
    fs::write(media.join("unrelated"), b"unrelated").unwrap();
    assert_eq!(push(reviewed["revision"].as_str(), true)["status"], "pushed");
    let import = pull(None, true);
    fs::rename(&media, dir.join("second")).unwrap();
    fs::create_dir(&media).unwrap();
    fs::copy(dir.join("second/pins.cns"), &vault).unwrap();
    assert!(pull(import["revision"].as_str(), false).as_str().unwrap().contains("review changed"));
    let settings = local.join("right.json");
    assert!(!settings.exists());
    for (backup, bytes) in [("empty", None), ("saved", Some(RIGHT))] {
        if let Some(text) = bytes { fs::write(&settings, text).unwrap(); }
        let plan = pull(None, true);
        let previous = dir.join(backup);
        fs::rename(&local, &previous).unwrap();
        fs::create_dir(&local).unwrap();
        if let Some(text) = bytes { fs::write(&settings, text).unwrap(); }
        assert!(pull(plan["revision"].as_str(), false).as_str().unwrap().contains("review changed"));
        for path in [&settings, &previous.join("right.json")] {
            assert_eq!(fs::read_to_string(path).ok().as_deref(), bytes);
        }
    }
    let fresh = pull(None, true);
    assert_eq!(pull(fresh["revision"].as_str(), true)["status"], "saved");
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(settings).unwrap()).unwrap(),
        json!({"mode":"global", "mixed-port":7201, "allow-lan":false}));
    unchanged(dir);
}

#[test]
fn preference_desktop_exports_reject_cross_device_swap_and_keep_unselected_ipv6() {
    let fixture: Value = serde_json::from_str(include_str!("../../../fixtures/client-contract/backup/preferences.json")).unwrap();
    let password = fixture["test_password"].as_str().unwrap();
    let samples = &fixture["samples"];
    let bytes = |host: &str| samples[host]["vault"].as_array().unwrap().iter()
        .map(|byte| u8::try_from(byte.as_u64().unwrap()).unwrap()).collect::<Vec<_>>();
    let windows = bytes("Windows");
    let linux = bytes("Linux");
    for (host, vault, other) in [("Windows", &windows, &linux), ("Linux", &linux, &windows)] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        inputs(dir);
        let path = dir.join("received.cns");
        fs::write(&path, vault).unwrap();
        let sample = &samples[host];
        let values = &sample["selected"];
        let local = json!({"mixed-port": 7201, "ipv6": !values["ipv6"].as_bool().unwrap(), "allow-lan": false});
        let settings = dir.join("right.json");
        fs::write(&settings, local.to_string()).unwrap();
        let read = |keys: &str, token: Option<&str>, ok| invoke(dir, "pull", "right.json", keys, token,
            &["file", "--target", "received.cns"], password, "demo", ok);
        let all = read("mode,ipv6,dns.ipv6", None, true);
        assert_eq!(all["selected"], *values);
        assert_eq!(all["vault_sha256"], sample["vault_sha256"]);
        let review = read("mode,dns.ipv6", None, true);
        let token = Some(review["revision"].as_str().unwrap());
        fs::write(&path, other).unwrap();
        assert!(read("mode,dns.ipv6", token, false).as_str().unwrap().contains("review changed"));
        assert_eq!(fs::read_to_string(&settings).unwrap(), local.to_string());
        fs::write(&path, vault).unwrap();
        let fresh = read("mode,dns.ipv6", None, true);
        let saved = read("mode,dns.ipv6", fresh["revision"].as_str(), true);
        assert_eq!(saved["status"], "saved");
        let mut expected = local;
        expected["mode"] = values["mode"].clone();
        expected["dns.ipv6"] = values["dns.ipv6"].clone();
        assert_eq!(serde_json::from_slice::<Value>(&fs::read(settings).unwrap()).unwrap(), expected);
        assert_eq!(&fs::read(path).unwrap(), vault);
        unchanged(dir);
    }
}

#[test]
fn preference_first_import_keeps_false_and_refuses_a_new_local_file_after_preview() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    inputs(dir);
    let path = dir.join("first.json");
    let vault = dir.join("prefs.cns");
    let values = json!({"mode":"rule", "ipv6":false, "dns.ipv6":false, "dns.enhanced-mode":"redir-host",
                        "dns.x-clashnext-exclude-simple-hostnames":true});
    let keys = cn_client::runtime_config::portable::KEYS;
    let fields = keys.iter().map(|k| k.to_string()).collect::<Vec<_>>();
    let clear = Preferences::select(&values, &fields).unwrap().encode().unwrap();
    fs::write(&vault, cn_sync::encrypt(&clear, PASSWORD.as_bytes()).unwrap()).unwrap();
    let run = |token: Option<&str>, ok| invoke(dir, "pull", "first.json", &keys.join(","), token,
        &["file", "--target", "prefs.cns"], PASSWORD, "demo", ok);
    let preview = run(None, true);
    assert!(!path.exists());
    assert_eq!(preview["sources"]["mode"], "inherited");
    assert_eq!(preview["selected"], values);
    fs::write(&path, "{}").unwrap();
    run(preview["revision"].as_str(), false);
    assert_eq!(fs::read(&path).unwrap(), b"{}");
    fs::remove_file(&path).unwrap();
    assert_eq!(run(preview["revision"].as_str(), true)["status"], "saved");
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(), values);
    unchanged(dir);
}

#[test]
fn preference_import_rejects_authenticated_nonportable_fields_and_versions_as_a_unit() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    inputs(dir);
    let prefix = b"ClashNext preferences\0\x01";
    for data in [b"mode: rule\n".to_vec(), b"ClashNext preferences\0\x02{\"mode\":\"rule\"}".to_vec(),
        [prefix.as_slice(), br#"{"mode":"rule","tun.auto-route":true}"#].concat(),
        [prefix.as_slice(), br#"{"mode":"rule","dns.nameserver":["192.0.2.53"]}"#].concat(),
        [prefix.as_slice(), br#"{"mode":"rule","mo\u0064e":"direct"}"#].concat(),
        [prefix.as_slice(), br#"{"mode":"rule","ipv6":"false"}"#].concat(),
        [prefix.as_slice(), br#"{"mode":"direct","secret":"provider-sentinel"}"#].concat()] {
        fs::write(dir.join("bad.cns"), cn_sync::encrypt(&data, PASSWORD.as_bytes()).unwrap()).unwrap();
        invoke(dir, "pull", "right.json", "mode", None, &["file", "--target", "bad.cns"], PASSWORD, "demo", false);
        assert_eq!(fs::read_to_string(dir.join("right.json")).unwrap(), RIGHT);
    }
    unchanged(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preference_webdav_and_s3_bind_account_ciphertext_and_etag_without_blind_writes() {
    for s3 in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        inputs(dir);
        let chain = cn_dns::test_pki::issue_localhost_chain("prefs.test", [57; 32], [58; 32]);
        fs::write(dir.join("ca.der"), &chain.ca_der).unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(chain.server_config());
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", server.local_addr().unwrap());
        let target = format!("{origin}/devices/selected.cns");
        let local_path = dir.join("right.json");
        const NEWER: &str = r#"{"mode":"direct","dns.ipv6":false,"mixed-port":8103}"#;
        let task = tokio::spawn(async move {
            let mut requests = vec![("GET", 404, 0), ("GET", 404, 0)];
            if !s3 { requests.push(("PROPFIND", 207, 0)); }
            requests.extend([
                ("PUT", 201, 1), ("GET", 200, 1), // create and read back
                ("GET", 200, 1), // unchanged push preview
                ("GET", 200, 1), ("GET", 200, 1), // no-op confirmation, refused partial update
                ("GET", 200, 1), ("GET", 200, 1), // pull preview, changed account
                ("GET", 403, 1), ("GET", 200, 2), // denied, changed strong version
                ("GET", 200, 2), ("GET", 200, 2), // preview again and adopt
                ("GET", 200, 2), ("GET", 200, 2), ("PUT", 412, 2), ("GET", 200, 3), // concurrent update
                ("GET", 200, 3), ("GET", 200, 3), ("PUT", 200, 4), ("GET", 200, 4),
                ("GET", 200, 4), ("GET", 200, 4), ("PUT", 200, 5), ("GET", 403, 5), // saved, cannot verify
                ("GET", 200, 5), ("GET", 200, 5), // reauthorize: no second write
                ("GET", 200, 5), ("GET", 200, 5), ("PUT", 200, 6), ("GET", 200, 7), // changed tag
                ("GET", 200, 7), ("GET", 200, 7), ("PUT", 200, 8), ("reseal", 200, 8), // same plaintext, other bytes
                ("GET", 200, 8), ("GET", 200, 8), ("committed", 412, 9), ("GET", 200, 9), // lost acknowledgement
                ("GET", 200, 9), ("GET", 200, 9), ("PUT", 200, 9), // reused revision
                ("GET", 200, 9), ("GET", 200, 9), ("PUT", 200, 10), ("local-edit", 200, 10),
                ("GET", 200, 10), // preview the newer edit, do not upload it automatically
            ]);
            let mut stored = Vec::new();
            for (step, code, version) in requests {
                let method = match step {
                    "reseal" => {
                        let plain = cn_sync::decrypt(&stored, PASSWORD.as_bytes()).unwrap();
                        stored = cn_sync::encrypt(&plain, PASSWORD.as_bytes()).unwrap();
                        "GET"
                    }
                    "committed" => "PUT",
                    "local-edit" => "GET",
                    method => method,
                };
                let mut stream = BufReader::new(tls.accept(server.accept().await.unwrap().0).await.unwrap());
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") { assert_ne!(stream.read_line(&mut head).await.unwrap(), 0); }
                let path = if method == "PROPFIND" { "/devices/" } else { "/devices/selected.cns" };
                assert!(head.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
                if step == "local-edit" { fs::write(&local_path, NEWER).unwrap(); }
                assert!(head.contains(if s3 { "Authorization: AWS4-HMAC-SHA256 " } else { "Authorization: Basic " }));
                if method == "PUT" {
                    let condition = if version == 1 { "If-None-Match: *".to_owned() } else {
                        let expected = if version == 2 || (version == 9 && code == 200) { version } else { version - 1 };
                        format!("If-Match: \"v{expected}\"")
                    };
                    assert!(head.lines().any(|line| line == condition));
                    let len = head.lines().find_map(|s| s.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                    let mut body = vec![0; len];
                    stream.read_exact(&mut body).await.unwrap();
                    let bytes = cn_sync::decrypt(&body, PASSWORD.as_bytes()).unwrap();
                    let selected = Preferences::decode(&bytes).unwrap();
                    let global = matches!(version, 1 | 5 | 8) || (version == 9 && code == 200);
                    assert_eq!(selected.values(), &json!({"mode":if global { "global" } else { "rule" },"dns.ipv6":false}));
                    if code != 412 || step == "committed" { stored = body; }
                }
                let body = if method == "GET" && code == 200 { stored.as_slice() } else { &[] };
                let mut response = format!("HTTP/1.1 {code} Reply\r\nETag: \"v{version}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
                response.extend_from_slice(body);
                stream.write_all(&response).await.unwrap();
                stream.flush().await.unwrap();
            }
        });
        let run = |op: &str, local: &str, keys: &str, token: Option<&str>, user: &str, ok| {
            let dest = if s3 { vec!["s3", "--endpoint", &origin, "--region", "local", "--bucket", "devices",
                "--key", "selected.cns", "--path-style", "--tls-ca-cert", "ca.der"] }
                else { vec!["webdav", "--target", &target, "--username", user, "--tls-ca-cert", "ca.der"] };
            invoke(dir, op, local, keys, token, &dest, PASSWORD, user, ok)
        };
        let both = "mode,dns.ipv6";
        let push = |file: &str, token: Option<&str>, ok| run("push", file, both, token, "EXAMPLEACCESSID", ok);
        let first = push("left.json", None, true);
        assert_eq!(push("left.json", first["revision"].as_str(), true)["status"], "pushed");
        let same = push("left.json", None, true);
        assert_eq!(push("left.json", same["revision"].as_str(), true)["status"], "unchanged");
        run("push", "left.json", "mode", None, "EXAMPLEACCESSID", false);
        let pull = |token: Option<&str>, user: &str, ok| run("pull", "right.json", "dns.ipv6", token, user, ok);
        let review = pull(None, "EXAMPLEACCESSID", true);
        let token = review["revision"].as_str();
        pull(token, "other", false);
        assert!(pull(token, "EXAMPLEACCESSID", false).as_str().unwrap().contains("unauthorized sync request"));
        pull(token, "EXAMPLEACCESSID", false);
        assert_eq!(fs::read_to_string(dir.join("right.json")).unwrap(), RIGHT);
        let next = pull(None, "EXAMPLEACCESSID", true);
        assert_eq!(pull(next["revision"].as_str(), "EXAMPLEACCESSID", true)["status"], "saved");
        let update = push("right.json", None, true);
        assert!(push("right.json", update["revision"].as_str(), false).as_str().unwrap().contains("object changed"));
        let retry = push("right.json", None, true);
        assert_eq!(push("right.json", retry["revision"].as_str(), true)["status"], "pushed");
        let send = |file: &str, ok| {
            let review = push(file, None, true);
            assert_eq!(review["changed"], true);
            push(file, review["revision"].as_str(), ok)
        };
        assert!(send("left.json", false).as_str().unwrap().contains("unauthorized sync request"));
        let recovered = push("left.json", None, true);
        assert_eq!(recovered["changed"], false);
        assert_eq!(push("left.json", recovered["revision"].as_str(), true)["status"], "unchanged");
        assert!(send("right.json", false).as_str().unwrap().contains("object changed"));
        assert!(send("left.json", false).as_str().unwrap().contains("object changed"));
        assert_eq!(send("right.json", true)["status"], "pushed");
        assert!(send("left.json", false).as_str().unwrap().contains("strong ETag"));
        let raced = send("right.json", false);
        assert!(raced.as_str().unwrap().contains("snapshot written but local inputs changed"));
        assert_eq!(fs::read_to_string(dir.join("right.json")).unwrap(), NEWER);
        let fresh = push("right.json", None, true);
        assert_eq!(fresh["before"], json!({"mode":"rule","dns.ipv6":false}));
        assert_eq!(fresh["selected"], json!({"mode":"direct","dns.ipv6":false}));
        assert_eq!(fresh["changed"], true);
        task.await.unwrap();
        unchanged(dir);
    }
}
