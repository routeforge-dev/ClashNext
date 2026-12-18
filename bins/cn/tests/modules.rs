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
