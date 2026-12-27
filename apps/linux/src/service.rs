use std::time::Duration;
use tokio::{process::Command, time::timeout};

pub const UNIT: &str = "clashnext.service";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Status,
    Start,
    Stop,
}

async fn systemctl(args: &[&str]) -> Option<std::process::Output> {
    let mut command = Command::new("systemctl");
    command.args(["--user", "--no-pager", "--no-ask-password"]);
    command.args(args).arg(UNIT).kill_on_drop(true);
    timeout(Duration::from_secs(12), command.output())
        .await
        .ok()?
        .ok()
}

pub async fn control(action: Action) -> String {
    if action != Action::Status {
        let verb = if action == Action::Start {
            "start"
        } else {
            "stop"
        };
        if !systemctl(&[verb])
            .await
            .is_some_and(|out| out.status.success())
        {
            let label = if action == Action::Start { "启动" } else { "停止" };
            return format!("{label}失败，请查看 journalctl --user -u {UNIT}");
        }
    }
    let Some(out) = systemctl(&["show", "--property=LoadState,ActiveState"]).await else {
        return "用户服务管理器不可用".into();
    };
    let state = String::from_utf8_lossy(&out.stdout);
    if state.lines().any(|s| s == "LoadState=not-found") {
        return "未安装服务".into();
    }
    if out.status.success() {
        if let Some(active) = state.lines().find_map(|s| s.strip_prefix("ActiveState=")) {
            return match active {
                "active" => "已启动", "inactive" => "未启动", "failed" => "运行失败",
                "activating" => "正在启动", "deactivating" => "正在停止", "reloading" => "正在重载",
                other => other,
            }.to_owned();
        }
    }
    "用户服务管理器不可用".into()
}
