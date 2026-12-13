use serde_json::Value;
use std::{fs, path::PathBuf, process::Command};

fn cn(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .output()
        .expect("run cn")
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sample_prints_saves_without_overwriting_and_inspects() {
    let dir =
        TempDir(std::env::temp_dir().join(format!("clashnext-sample-{}", std::process::id())));
    fs::create_dir_all(&dir.0).unwrap();

    let printed = cn(&["profile", "sample"]);
    assert!(printed.status.success());
    let text = String::from_utf8(printed.stdout).unwrap();
    assert!(text.starts_with("# ClashNext 示例配置 · Sample profile"));
    assert_eq!(text, cn_client::sample_profile());

    let out = dir.0.join("sample.yaml");
    let out_s = out.to_str().unwrap();
    let saved = cn(&["profile", "sample", "--output", out_s]);
    assert!(saved.status.success());
    let summary: Value = serde_json::from_slice(&saved.stdout).unwrap();
    assert_eq!(summary["name"], "示例配置 Sample");

    fs::write(&out, "user: profile\n").unwrap();
    let refused = cn(&["profile", "sample", "--output", out_s]);
    assert!(!refused.status.success());
    assert_eq!(fs::read_to_string(&out).unwrap(), "user: profile\n");

    assert!(cn(&["profile", "sample", "--output", out_s, "--force"])
        .status
        .success());
    let report: Value =
        serde_json::from_slice(&cn(&["profile", "inspect", "--profile", out_s]).stdout).unwrap();
    assert_eq!(report["status"], "ok");
    assert_eq!(report["counts"]["nodes"], 5);
    assert_eq!(report["counts"]["groups"], 4);
    assert_eq!(report["counts"]["rules"], 7);
}
