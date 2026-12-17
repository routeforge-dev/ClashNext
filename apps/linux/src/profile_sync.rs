use super::{action, caption, heading, input, panel, Appearance, Message, Tone};
use iced::{widget::{column, row}, Element};
use sha2::{Digest, Sha256};
use std::{fmt, fs, io::Write, os::unix::fs::{DirBuilderExt, PermissionsExt}, path::PathBuf, sync::Arc, time::Duration};

#[derive(Clone)]
pub(super) struct Field(pub String);

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Default)]
pub(super) struct Form {
    pub fields: [String; 8],
    pub s3: bool,
    pub path_style: bool,
    pub note: &'static str,
}

type Outcome = (&'static str, Option<PathBuf>);

impl Form {
    pub fn view(&self, ready: bool, yaml: bool) -> Element<'_, Message> {
        let field = |index: usize, label: &'static str| {
            column![caption(label), input(label, &self.fields[index]).secure(index >= 5)
                .on_input(move |v| Message::SyncField(index, Field(v)))]
        };
        let provider = |s3| action(if s3 { "S3" } else { "WebDAV" },
            if self.s3 == s3 { Tone::Primary } else { Tone::Panel },
            (self.s3 != s3).then_some(Message::SyncProvider(s3)));
        let mut content = column![
            heading("PROFILE SYNC", "手动同步", 20),
            caption("仅 Clash YAML · 本机私有副本为明文，远端加密。断开后可同步。"),
            row![provider(false), provider(true)].spacing(8),
            field(0, if self.s3 { "HTTPS 端点（可留空）" } else { "HTTPS 对象地址" }),
        ];
        if self.s3 {
            content = content.push(row![field(2, "区域"), field(3, "存储桶")].spacing(8))
                .push(field(4, "对象键"))
                .push(action(if self.path_style { "路径式寻址 · 开" } else { "路径式寻址 · 关" },
                    Tone::Panel, Some(Message::PathStyle(!self.path_style))))
                .push(field(5, "Access Key ID"));
        } else {
            content = content.push(field(1, "WebDAV 用户名"));
        }
        panel(content.push(field(6, if self.s3 { "Secret Access Key" } else { "WebDAV 密码" }))
            .push(field(7, "同步加密口令"))
            .push(row![
                action("副本状态", Tone::Panel, ready.then_some(Message::Sync("status"))),
                action("推送当前配置", Tone::Panel, (ready && yaml).then_some(Message::Sync("push"))),
                action("拉取并审阅", Tone::Panel, ready.then_some(Message::Sync("pull"))),
            ].spacing(8)).push(caption(self.note)))
    }

    pub fn take_request(&mut self) -> Self {
        self.note = "正在同步…";
        let fields = std::array::from_fn(|i| if i < 5 {
            self.fields[i].trim().to_owned()
        } else {
            std::mem::take(&mut self.fields[i])
        });
        Self { fields, s3: self.s3, path_style: self.path_style, note: "" }
    }

    pub async fn run(self, op: &'static str, source: Option<Arc<Vec<u8>>>) -> Outcome {
        self.execute(op, source).await.unwrap_or(("同步失败，请检查同目录 cn、权限、凭据及配置。", None))
    }

    async fn execute(self, op: &str, source: Option<Arc<Vec<u8>>>) -> Option<Outcome> {
        let [url, user, region, bucket, key, id, secret, password] = &self.fields;
        let bad_url = !url.is_empty() && (!url.starts_with("https://") || url.contains(['@', '?', '#', '\\']));
        if bad_url || secret.is_empty() || password.is_empty()
            || (self.s3 && (region.is_empty() || bucket.is_empty() || key.is_empty() || id.is_empty()))
            || (!self.s3 && (url.is_empty() || user.is_empty() || user.contains(':')))
        {
            return Some(("请填写凭据和目标，地址不能含认证信息、查询或片段。", None));
        }
        let mut args = vec![if self.s3 { "s3" } else { "webdav" }];
        if self.s3 {
            args.extend(["--region", region, "--bucket", bucket, "--key", key]);
            if !url.is_empty() { args.extend(["--endpoint", url]); }
            if self.path_style { args.push("--path-style"); }
        } else {
            args.extend(["--target", url, "--username", user]);
        }
        let mut cmd = tokio::process::Command::new(std::env::current_exe().ok()?.with_file_name("cn"));
        cmd.kill_on_drop(true).env_clear().env("CN_SYNC_PASSWORD", password);
        if self.s3 {
            cmd.env("AWS_ACCESS_KEY_ID", id).env("AWS_SECRET_ACCESS_KEY", secret);
        } else {
            cmd.env("CN_WEBDAV_PASSWORD", secret);
        }
        let hash = Sha256::digest(args.join("\0").as_bytes());
        let dir = Appearance::path()?.with_file_name("sync").join(format!("{hash:x}"));
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).ok()?;
        let meta = dir.symlink_metadata().ok()?;
        if !dir.is_absolute() || !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return None;
        }
        let path = dir.join("profile.yaml");
        if let Some(bytes) = source {
            let mut tmp = tempfile::NamedTempFile::new_in(&dir).ok()?;
            tmp.write_all(bytes.as_slice()).ok()?;
            tmp.persist(&path).ok()?;
        }
        cmd.args(["sync", args[0], op]).args(&args[1..]).arg("--profile").arg(&path);
        let output = tokio::time::timeout(Duration::from_secs(60), cmd.output()).await.ok()?.ok()?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            return (error.contains("sync conflict:") || error.contains("vault revision conflict"))
                .then_some(("同步冲突，保留本地版本。远端冲突副本（如有）在私有目录 profile.remote-*.yaml。", None));
        }
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
        let note = match result.get("status")?.as_str()? {
            "unchanged" if op == "pull" => return Some(("副本已是最新，请审阅后应用。", Some(path))),
            "unchanged" => "无变更",
            "local_changed" => "私有副本已变更",
            "remote_changed" => "远端已变更",
            "conflict" => "双方有冲突，未覆盖。",
            "pushed" => "已加密推送",
            "pulled" if op == "pull" => return Some(("已拉取，待审阅配置差异。尚未应用。", Some(path))),
            _ => return None,
        };
        Some((note, None))
    }
}
