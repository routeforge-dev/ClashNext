use serde_json::{json, Value};
use std::{fs, net::UdpSocket, process::Command, thread, time::Duration};

#[test]
fn sparse_overrides_survive_refresh_and_reset_without_copying_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("source.yaml");
    let settings = dir.path().join("local.json");
    let original = "# source\r\nsecret: private-sentinel\r\nipv6: true\r\ndns: {ipv6: true}\r\nrules: ['MATCH,REJECT']\r\n";
    fs::write(&profile, original).unwrap();
    let run = |op: &str, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_cn")).args(["profile", op, "--profile"]).arg(&profile)
            .arg("--settings-file").arg(&settings).args(extra).output().unwrap()
    };
    let written = run("set", &["dns.ipv6", "false"]);
    assert!(written.status.success(), "{}", String::from_utf8_lossy(&written.stderr));
    let meta: Value = serde_json::from_slice(&written.stdout).unwrap();
    assert_eq!(meta["effective"]["dns.ipv6"], false);
    assert_eq!(meta["effective"]["ipv6"], true);
    assert_eq!(meta["applied"], false);
    assert!(!meta.to_string().contains("private-sentinel"));
    assert_eq!(fs::read(&profile).unwrap(), original.as_bytes());
    assert!(run("set", &["mode", r#""global""#]).status.success());
    let saved = fs::read(&settings).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&saved).unwrap(), json!({"dns.ipv6":false,"mode":"global"}));
    for (key, value) in [("dns.ipv6", "1"), ("dns.nameserver", r#"["not-a-resolver"]"#),
                         ("dns.nameserver", "[]"), ("rules", "[]"), ("secret", r#""override""#)] {
        assert!(!run("set", &[key, value]).status.success());
        assert_eq!(fs::read(&settings).unwrap(), saved);
    }
    for (key, value) in [("dns.listen", r#""[::]:1053""#), ("dns.fake-ip-range6", r#""198.18.0.0/16""#)] {
        assert!(!run("set", &[key, value]).status.success());
        assert_eq!(fs::read(&settings).unwrap(), saved);
    }
    let lock = cn_client::runtime_config::lock_settings(&settings, Some(&profile)).unwrap();
    assert!(!run("set", &["ipv6", "false"]).status.success());
    assert_eq!(fs::read(&settings).unwrap(), saved);
    drop(lock);
    for key in ["hosts", "dns.nameserver-policy"] {
        let entries = r#"{"one.test":"192.0.2.1","one\u002etest":"192.0.2.2"}"#;
        assert!(!run("set", &[key, entries]).status.success());
        assert_eq!(fs::read(&settings).unwrap(), saved);
        let duplicate = format!("{{\"{key}\":{entries}}}");
        fs::write(&settings, &duplicate).unwrap();
        assert!(!run("set", &["mode", r#""direct""#]).status.success());
        assert_eq!(fs::read_to_string(&settings).unwrap(), duplicate);
        fs::write(&settings, &saved).unwrap();
    }
    let duplicate = br#"{"dns.ipv6":true,"dns.ipv6":false}"#;
    fs::write(&settings, duplicate).unwrap();
    assert!(!run("set", &["ipv6", "true"]).status.success());
    assert_eq!(fs::read(&settings).unwrap(), duplicate);
    fs::write(&settings, &saved).unwrap();
    assert!(run("set", &["dns.listen", r#""[::1]:1053""#]).status.success());
    assert!(run("set", &["dns.listen", "--inherit"]).status.success());
    let refreshed = original.replace("MATCH,REJECT", "MATCH,DIRECT");
    fs::write(&profile, &refreshed).unwrap();
    let render = || -> Value { serde_json::from_slice(&run("runtime", &[]).stdout).unwrap() };
    let result = render();
    assert_eq!(result["effective"]["dns.ipv6"], false);
    assert!(result["profile"].as_str().unwrap().contains("MATCH,DIRECT"));
    assert!(run("set", &["dns.ipv6", "--inherit"]).status.success());
    assert_eq!(render()["effective"]["dns.ipv6"], true);
    assert_eq!(render()["effective"]["mode"], "global");
    assert!(run("set", &["mode", "--inherit"]).status.success());
    assert_eq!(render()["profile"], refreshed);
    assert_eq!(fs::read(&profile).unwrap(), refreshed.as_bytes());
}

#[test]
fn preview_and_revision_guard_cover_both_source_and_preferences() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("source.yaml");
    let settings = dir.path().join("local.json");
    let source = "mode: rule\nsecret: private-sentinel\nrules: ['MATCH,REJECT']\n";
    fs::write(&profile, source).unwrap();
    let run = |args: &[&str], success: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_cn")).arg("profile").args(args)
            .arg("--profile").arg(&profile).arg("--settings-file").arg(&settings).output().unwrap();
        assert_eq!(out.status.success(), success, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("private-sentinel"));
        if success { serde_json::from_slice::<Value>(&out.stdout).unwrap() } else { Value::Null }
    };
    let first = run(&["get"], true);
    assert_eq!(first["settings"]["allow-lan"], json!({"source":"inherited","value":false}));
    assert_eq!(first["settings"]["mode"]["source"], "inherited");
    let token = first["revision"].as_str().unwrap();
    let preview = run(&["set", "mode", r#""global""#, "--preview"], true);
    assert_eq!(preview["revision"], token);
    assert_eq!(preview["before"]["mode"], "rule");
    assert_eq!(preview["effective"]["mode"], "global");
    assert!(!settings.exists());
    run(&["get", "secret"], false);
    let pinned = run(&["set", "mode", r#""rule""#, "--expect-revision", token], true);
    assert_ne!(pinned["revision"], token);
    let read = run(&["get", "mode"], true);
    assert_eq!(read["settings"], json!({"mode":{"source":"local","value":"rule"}}));
    assert_eq!(pinned["revision"], read["revision"]);
    run(&["set", "mode", "--inherit", "--expect-revision", token], false);
    assert_eq!(fs::read_to_string(&profile).unwrap(), source);
    fs::write(&profile, source.replace("rule\n", "direct\n")).unwrap();
    run(&["set", "mode", "--inherit", "--expect-revision", read["revision"].as_str().unwrap()], false);
    assert_eq!(fs::read_to_string(&settings).unwrap(), r#"{"mode":"rule"}"#);
}

#[test]
fn global_defaults_are_read_only_and_part_of_the_reviewed_revision() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("profile.yaml");
    let global = dir.path().join("global.json");
    let local = dir.path().join("local.json");
    fs::write(&source, "mode: rule\nipv6: true\nrules: ['MATCH,REJECT']\n").unwrap();
    fs::write(&global, r#"{"mode":"global","ipv6":false}"#).unwrap();
    let run = |args: &[&str], success: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_cn")).arg("profile").args(args)
            .arg("--profile").arg(&source).arg("--settings-file").arg(&local)
            .arg("--global-settings-file").arg(&global).output().unwrap();
        assert_eq!(out.status.success(), success, "{}", String::from_utf8_lossy(&out.stderr));
        if success { serde_json::from_slice::<Value>(&out.stdout).unwrap() } else { Value::Null }
    };
    let read = run(&["get"], true);
    assert_eq!(read["settings"]["mode"], json!({"source":"global","value":"global"}));
    assert_eq!(read["settings"]["ipv6"]["value"], false);
    let pin = run(&["set", "mode", r#""rule""#, "--expect-revision", read["revision"].as_str().unwrap()], true);
    assert_eq!(run(&["runtime"], true)["effective"]["mode"], "rule");
    assert_eq!(run(&["get", "mode"], true)["settings"]["mode"]["source"], "local");
    assert_eq!(fs::read_to_string(&local).unwrap(), r#"{"mode":"rule"}"#);
    let replacement = r#"{"mode":"direct","ipv6":false}"#;
    fs::write(&global, replacement).unwrap();
    run(&["set", "mode", "--inherit", "--expect-revision", pin["revision"].as_str().unwrap()], false);
    assert_eq!(run(&["set", "mode", "--inherit", "--preview"], true)["before"]["mode"], "rule");
    assert_eq!(run(&["set", "mode", "--inherit"], true)["effective"]["mode"], "direct");
    assert_eq!(fs::read_to_string(&global).unwrap(), replacement);
    assert_eq!(fs::read_to_string(&local).unwrap(), "{}");
    fs::write(&global, r#"{"ipv6":true,"ipv6":false}"#).unwrap();
    run(&["set", "ipv6", "true"], false);
    assert_eq!(fs::read_to_string(&local).unwrap(), "{}");
}

#[test]
fn loopback_pin_is_restrictive_versioned_and_reversible() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.yaml");
    let settings = dir.path().join("local.json");
    let global = dir.path().join("shared.json");
    let original = "# private-sentinel\r\nallow-lan: true\r\nrules: ['MATCH,REJECT']\r\n";
    fs::write(&source, original).unwrap();
    fs::write(&settings, br#"{"ipv6":false}"#).unwrap();
    fs::write(&global, "{}").unwrap();
    let run = |args: &[&str], ok: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_cn")).arg("profile").args(args)
            .arg("--profile").arg(&source).arg("--settings-file").arg(&settings)
            .arg("--global-settings-file").arg(&global).output().unwrap();
        assert_eq!(output.status.success(), ok, "{}", String::from_utf8_lossy(&output.stderr));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-sentinel"));
        if ok { serde_json::from_slice(&output.stdout).unwrap() } else { Value::Null }
    };
    let preview = run(&["set", "allow-lan", "false", "--preview"], true);
    assert_eq!(preview["before"]["allow-lan"], true);
    assert_eq!(preview["effective"]["allow-lan"], false);
    assert_eq!(fs::read_to_string(&settings).unwrap(), r#"{"ipv6":false}"#);
    let revision = preview["revision"].as_str().unwrap();
    let saved = run(&["set", "allow-lan", "false", "--expect-revision", revision], true);
    assert_eq!(saved["applied"], false);
    let get = || run(&["get", "allow-lan"], true)["settings"]["allow-lan"].clone();
    assert_eq!(get(), json!({"source":"local","value":false}));
    let pinned = fs::read(&settings).unwrap();
    run(&["set", "allow-lan", "--inherit", "--expect-revision", revision], false);
    for bad in ["true", "0", "null", r#""false""#] {
        run(&["set", "allow-lan", bad], false);
        assert_eq!(fs::read(&settings).unwrap(), pinned);
    }
    fs::write(&global, br#"{"allow-lan":false}"#).unwrap();
    run(&["set", "allow-lan", "--inherit"], true);
    assert_eq!(get(), json!({"source":"global","value":false}));
    fs::write(&global, "{}").unwrap();
    assert_eq!(get(), json!({"source":"inherited","value":true}));
    assert_eq!(fs::read_to_string(&settings).unwrap(), r#"{"ipv6":false}"#);
    assert_eq!(fs::read_to_string(&source).unwrap(), original);
}

#[test]
fn disabled_dns_rejects_bad_hosts_but_allows_safe_recovery() {
    let source = b"dns: {enable: false, nameserver: ['bad upstream']}\nrules: ['MATCH,REJECT']\n";
    let compose = |hosts: Value| cn_client::runtime_config::compose("clash", source, &json!({"dns.enable":false,"hosts":hosts}));
    for hosts in [json!({"bad name":"192.0.2.4"}), json!({"a.test":"999.1.2.3"}),
        json!({"a.test":"invalid name"}), json!({"A.test.":"192.0.2.1","a.test":"192.0.2.2"}),
        json!({"a.test":"b.test","b.test":"a.test"}), json!({"*.test":"a.test"})] {
        assert!(compose(hosts).is_err());
    }
    let inherited = b"dns: {enable: false, nameserver-policy: {'ONE.test.': '192.0.2.53'}}\nrules: ['MATCH,REJECT']\n";
    assert!(cn_client::runtime_config::compose("clash", inherited, &json!({"hosts":{"one.test":"192.0.2.4"}})).is_err());
    let valid = compose(json!({"alias.test":"dst.test", "dst.test":"2001:db8::1"})).unwrap();
    assert!(!valid.ir.dns.enable);
    assert_eq!(valid.ir.dns.hosts["dst.test"], "2001:db8::1");
}
#[test]
fn query_aaaa_uses_the_requested_record_type_even_over_ipv4() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let resolver = socket.local_addr().unwrap().to_string();
    let peer = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let (n, src) = socket.recv_from(&mut buf).unwrap();
        let name = b"\x04only\x07example\x00";
        let end = 12 + name.len();
        assert!(n >= end + 4);
        assert_eq!(&buf[12..end], name);
        assert_eq!(&buf[end..end + 4], &[0, 28, 0, 1]);
        let mut reply = buf[..end + 4].to_vec();
        reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend([0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        reply.extend("2001:db8::7".parse::<std::net::Ipv6Addr>().unwrap().octets());
        socket.send_to(&reply, src).unwrap();
    });
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["dns", "query", "only.example", "--resolver", &resolver, "--type", "AAAA"]).output().unwrap();
    peer.join().unwrap();
    assert!(out.status.success());
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["addresses"], json!(["2001:db8::7"]));
    assert_eq!(result["type"], "AAAA");
}

#[cfg(windows)]
#[test]
fn wintun_rejects_incompatible_routes_before_the_driver_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("source.yaml");
    let settings = dir.path().join("local.json");
    for key in ["auto-route", "auto-detect-interface", "strict-route"] {
        for inherited in [true, false] {
            let source = format!("tun: {{{key}: {}}}\nrules: ['MATCH,REJECT']\n", !inherited);
            fs::write(&profile, source).unwrap();
            let local = if inherited { json!({}) } else { json!({(format!("tun.{key}")):false}) };
            fs::write(&settings, local.to_string()).unwrap();
            let output = Command::new(env!("CARGO_BIN_EXE_cn"))
                .args(["proxy", "serve", "--sandbox-loopback", "--profile"]).arg(&profile)
                .arg("--settings-file").arg(&settings)
                .args(["--http-controller", "127.0.0.1:0", "--windows-tun-egress", "1"])
                .output().unwrap();
            assert!(!output.status.success() && output.stdout.is_empty());
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains(&format!("Wintun requires tun.{key} to be enabled")), "{error}");
        }
    }
}

#[test]
fn sniffer_and_tun_settings_validate_round_trip_and_inherit() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("source.yaml");
    let settings = dir.path().join("local.json");
    let original = "mode: rule\nrules: ['MATCH,DIRECT']\n";
    fs::write(&profile, original).unwrap();
    let run = |args: &[&str], ok: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_cn"))
            .arg("profile")
            .args(args)
            .arg("--profile")
            .arg(&profile)
            .arg("--settings-file")
            .arg(&settings)
            .output()
            .unwrap();
        assert_eq!(out.status.success(), ok, "{}", String::from_utf8_lossy(&out.stderr));
        if ok { serde_json::from_slice::<Value>(&out.stdout).unwrap() } else { Value::Null }
    };
    run(&["set", "tun.mtu", "1000"], false);
    run(&["set", "tun.mtu", "9001"], false);
    run(&["set", "sniffer.protocols", r#"["quic"]"#], false);
    run(&["set", "sniffer.protocols", "[]"], false);

    let s1 = run(&["set", "sniffer.enable", "true"], true);
    assert_eq!(s1["effective"]["sniffer.enable"], true);
    let s2 = run(&["set", "sniffer.protocols", r#"["tls"]"#], true);
    assert_eq!(s2["effective"]["sniffer.protocols"], json!(["tls"]));
    let s3 = run(&["set", "sniffer.skip-domain", r#"["*.local.test"]"#], true);
    assert_eq!(s3["effective"]["sniffer.skip-domain"], json!(["*.local.test"]));
    let s4 = run(&["set", "tun.mtu", "1500"], true);
    assert_eq!(s4["effective"]["tun.mtu"], 1500);
    let s5 = run(&["set", "tun.strict-route", "false"], true);
    assert_eq!(s5["effective"]["tun.strict-route"], false);

    let runtime = run(&["runtime"], true);
    assert_eq!(runtime["effective"]["tun.mtu"], 1500);
    assert_eq!(runtime["effective"]["sniffer.enable"], true);
    assert_eq!(fs::read_to_string(&profile).unwrap(), original);

    run(&["set", "tun.mtu", "--inherit"], true);
    assert_eq!(run(&["get", "tun.mtu"], true)["settings"]["tun.mtu"]["value"], 1420);
}

#[test]
fn non_clash_settings_require_lossless_conversion_and_reject_stale_source_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("local.json");
    let run = |profile: &std::path::Path, format: &str, args: &[&str], ok: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_cn"))
            .arg("profile")
            .args(args)
            .arg("--format")
            .arg(format)
            .arg("--profile")
            .arg(profile)
            .arg("--settings-file")
            .arg(&settings)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            ok,
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if ok {
            serde_json::from_slice::<Value>(&out.stdout).unwrap()
        } else {
            json!({ "stderr": String::from_utf8_lossy(&out.stderr) })
        }
    };

    // 1. Lossy sing-box profile: empty settings read succeeds, override is refused without creating settings.
    let lossy = dir.path().join("lossy.json");
    let lossy_body = json!({
        "outbounds": [{
            "type": "vless",
            "tag": "edge",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": "a2597bca-ffff-4aab-ae86-2a0b93d50caf",
            "tls": { "enabled": true },
            "transport": {
                "type": "http",
                "method": "POST",
                "headers": { "x-one": "one", "x-many": ["one", "two"] }
            }
        }],
        "route": { "final": "edge" }
    })
    .to_string();
    fs::write(&lossy, &lossy_body).unwrap();
    let read_lossy = run(&lossy, "singbox", &["get", "mode"], true);
    assert_eq!(read_lossy["settings"]["mode"]["value"], "rule");
    let refused = run(&lossy, "singbox", &["set", "mode", "\"direct\""], false);
    assert!(refused["stderr"].as_str().unwrap().contains("cannot be converted without loss"));
    assert!(!settings.exists());
    // The private runtime document is refused the same way once an override exists.
    fs::write(&settings, r#"{"mode":"direct"}"#).unwrap();
    let runtime = run(&lossy, "singbox", &["runtime"], false);
    assert!(runtime["stderr"].as_str().unwrap().contains("cannot be converted without loss"));
    fs::remove_file(&settings).unwrap();
    assert_eq!(fs::read_to_string(&lossy).unwrap(), lossy_body);

    // 2. Lossless Surge profile: override succeeds without mutating source, and rejects stale source revision.
    let surge = dir.path().join("source.conf");
    let surge_v1 = "[General]\nloglevel = info\n[Proxy]\nSocks = socks5, 127.0.0.1, 1080\n[Rule]\nFINAL, DIRECT\n";
    let surge_v2 = "[General]\nloglevel = warning\n[Proxy]\nSocks = socks5, 127.0.0.1, 1080\n[Rule]\nFINAL, DIRECT\n";
    fs::write(&surge, surge_v1).unwrap();
    let before = run(&surge, "surge", &["get", "mode"], true);
    let rev1 = before["revision"].as_str().unwrap().to_string();
    let saved = run(&surge, "surge", &["set", "mode", "\"direct\"", "--expect-revision", &rev1], true);
    assert_eq!(saved["effective"]["mode"], "direct");
    let rev2 = saved["revision"].as_str().unwrap().to_string();
    assert_eq!(fs::read_to_string(&surge).unwrap(), surge_v1);

    // External replacement of source profile invalidates draft revision.
    fs::write(&surge, surge_v2).unwrap();
    let conflict = run(&surge, "surge", &["set", "mode", "\"global\"", "--expect-revision", &rev2], false);
    assert!(conflict["stderr"].as_str().unwrap().contains("conflict"));
    assert_eq!(fs::read_to_string(&settings).unwrap(), r#"{"mode":"direct"}"#);
    assert_eq!(fs::read_to_string(&surge).unwrap(), surge_v2);
}
