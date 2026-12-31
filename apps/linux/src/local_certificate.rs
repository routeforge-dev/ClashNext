use super::{action, caption, mono, panel, title, Message, Page, Tone};
use cn_dataplane::mitm::manage_ca;
use iced::{widget::{column, row}, Element, Task};
use serde_json::{json, Value};
use std::{
    env, fmt, fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Weak},
    time::Duration,
};

const FAILED: &str = "无法核实本机证书，请检查本机存储和权限后刷新。";
const CHANGED: &str = "证书状态已变化，请刷新并重新核对指纹。";
const BUSY: &str = "本机证书正被使用，请稍后刷新。";
const EXPIRED: &str = "证书确认已失效。请刷新状态后重新核对。";

// CLOCK_BOOTTIME includes suspend time. A missing or regressing reading
// must never extend the lifetime of a previously displayed decision.
fn uptime() -> Option<Duration> {
    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock is a valid writable timespec for the duration of this call.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut clock) } != 0 { return None; }
    Some(Duration::new(clock.tv_sec.try_into().ok()?, clock.tv_nsec.try_into().ok()?))
}

fn current(opened: Duration, now: Option<Duration>) -> bool {
    now.and_then(|t| t.checked_sub(opened)).is_some_and(|age| age < Duration::from_secs(60))
}

fn state_dir() -> Result<PathBuf, &'static str> {
    let absolute = |key| env::var_os(key).map(PathBuf::from).filter(|p| p.is_absolute());
    let base = absolute("XDG_STATE_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/state")))
        .ok_or(FAILED)?;
    private_dir(&base)
}

fn private_dir(base: &Path) -> Result<PathBuf, &'static str> {
    let root = base.join("clashnext-certificates");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&root).map_err(|_| FAILED)?;
    let meta = fs::symlink_metadata(&root).map_err(|_| FAILED)?;
    // SAFETY: geteuid has no arguments or preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(FAILED);
    }
    Ok(root.join("authority"))
}

#[derive(Clone, PartialEq, Eq)]
enum State {
    Empty,
    Ready { fingerprint: String, protected: bool, valid: bool, creation_unconfirmed: bool },
    Revoked(Option<String>),
}

type Reply = Result<State, &'static str>;

fn parse(value: Value) -> Reply {
    let fingerprint = |key: &str| {
        value[key].as_str().filter(|s| {
            s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }).map(str::to_owned).ok_or(FAILED)
    };
    match value["status"].as_str() {
        Some("uninitialized") => Ok(State::Empty),
        Some("ready") => Ok(State::Ready {
            fingerprint: fingerprint("fingerprint_sha256")?,
            protected: value["key_protected"].as_bool().ok_or(FAILED)?,
            valid: value["identity_valid"].as_bool().ok_or(FAILED)?,
            creation_unconfirmed: false,
        }),
        Some("revoked") => match value.get("revoked_sha256") {
            Some(Value::Null) => Ok(State::Revoked(None)),
            Some(_) => Ok(State::Revoked(Some(fingerprint("revoked_sha256")?))),
            None => Err(FAILED),
        },
        Some("conflict") => Err(CHANGED),
        Some("busy") => Err(BUSY),
        _ => Err(FAILED),
    }
}

enum Request {
    Status,
    Create(Option<String>),
    Revoke(String),
}

impl Request {
    fn run(self, dir: &Path, review: Weak<Duration>, clock: impl FnOnce() -> Option<Duration>) -> Reply {
        let status = || parse(manage_ca(dir, br#"{"op":"status"}"#));
        let body = match &self {
            Self::Status => return status(),
            Self::Create(None) => json!({"op":"init"}),
            Self::Create(Some(old)) => json!({"op":"init", "revoked_sha256":old}),
            Self::Revoke(old) => json!({"op":"revoke", "fingerprint_sha256":old}),
        };
        let payload = serde_json::to_vec(&body).map_err(|_| FAILED)?;
        // Recheck after the blocking queue and private-directory validation.
        // Only the visible manager owns the approval; leaving drops it.
        let now = clock();
        if !review.upgrade().is_some_and(|opened| current(*opened, now)) { return Err(EXPIRED); }
        let written = parse(manage_ca(dir, &payload));
        let reread = status();
        self.checked(written?, reread?)
    }

    fn checked(self, written: State, current: State) -> Reply {
        match (self, written, current) {
            (Self::Create(old), State::Ready { fingerprint: created, protected: safe, valid: matched, .. },
                State::Ready { fingerprint, protected, valid, .. })
                if old.as_ref() != Some(&fingerprint) && created == fingerprint => {
                // Keep the last observation revocable even if the key changed
                // protection without changing the public fingerprint.
                Ok(State::Ready { fingerprint, protected, valid,
                    creation_unconfirmed: !(safe && matched && protected && valid) })
            }
            (Self::Revoke(expected), State::Revoked(Some(written)), State::Revoked(Some(current)))
                if written == expected && current == expected => Ok(State::Revoked(Some(current))),
            _ => Err(CHANGED),
        }
    }
}

#[derive(Clone)]
enum Action {
    Refresh,
    Review,
    Cancel,
    Confirm,
    Finished(Reply),
}

#[derive(Clone)]
pub(super) struct Event(u64, Action);

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalCertificate")
    }
}

#[derive(Default)]
pub(super) struct Manager {
    revision: u64,
    pending: Option<u64>,
    result: Option<Reply>,
    review: Option<Arc<Duration>>,
}

impl Manager {
    pub(super) fn leave(&mut self) {
        self.revision += 1;
        self.result = None;
        self.review = None;
    }

    pub(super) fn expire(&mut self) {
        if self.pending.is_none() && self.review.as_ref().is_some_and(|t| !current(**t, uptime())) {
            self.leave();
            self.result = Some(Err(EXPIRED));
        }
    }

    fn accept(&mut self, Event(id, action): Event, visible: bool) -> Option<Request> {
        if let Action::Finished(result) = action {
            if self.pending == Some(id) {
                self.pending = None;
                self.review = None;
                if visible && id == self.revision { self.result = Some(result); }
            }
            return None;
        }
        if !visible || id != self.revision || self.pending.is_some() { return None; }
        let request = match action {
            Action::Refresh => {
                self.review = None;
                Request::Status
            }
            Action::Review if self.review.is_none() => {
                if matches!(&self.result, Some(Ok(State::Empty | State::Ready { .. } | State::Revoked(Some(_))))) {
                    self.revision += 1;
                    self.review = uptime().map(Arc::new);
                    if self.review.is_none() { self.result = Some(Err(EXPIRED)); }
                }
                return None;
            }
            Action::Cancel if self.review.is_some() => {
                self.revision += 1;
                self.review = None;
                return None;
            }
            Action::Confirm => {
                self.expire();
                self.review.as_ref()?;
                match self.result.take()? {
                    Ok(State::Empty) => Request::Create(None),
                    Ok(State::Revoked(Some(old))) => Request::Create(Some(old)),
                    Ok(State::Ready { fingerprint, .. }) => Request::Revoke(fingerprint),
                    _ => return None,
                }
            }
            _ => return None,
        };
        self.revision += 1;
        self.pending = Some(self.revision);
        self.result = None;
        Some(request)
    }

    pub(super) fn update(&mut self, event: Event, visible: bool) -> Task<Message> {
        let Some(request) = self.accept(event, visible) else { return Task::none(); };
        let id = self.revision;
        let review = self.review.as_ref().map(Arc::downgrade).unwrap_or_default();
        Task::perform(async move {
            tokio::task::spawn_blocking(move || request.run(&state_dir()?, review, uptime)).await.unwrap_or(Err(FAILED))
        }, move |reply| Message::Certificate(Event(id, Action::Finished(reply))))
    }

    pub(super) fn view(&self) -> Element<'_, Message> {
        let event = |a| Message::Certificate(Event(self.revision, a));
        let mut body = column![
            Page::Mitm.heading("LOCAL CERTIFICATE", "本机证书", 20),
            caption("仅保存在本机。创建不会安装或启用证书；撤销不会移除系统或浏览器中的信任。"),
        ];
        let mut buttons = row![action("刷新证书状态", Tone::Panel,
            self.pending.is_none().then(|| event(Action::Refresh)))].spacing(8);
        let (label, fingerprint) = match &self.result {
            None => {
                body = body.push(caption(if self.pending.is_some() { "正在核实…" } else { "请刷新以查看当前状态。" }));
                (None, None)
            }
            Some(Err(note)) => {
                body = body.push(title(*note, 15));
                (None, None)
            }
            Some(Ok(State::Empty)) => {
                body = body.push(title("尚未创建", 15));
                (Some("创建"), None)
            }
            Some(Ok(State::Revoked(old))) => {
                body = body.push(title(if old.is_some() { "已撤销" } else { "已撤销 · 无旧指纹，不能重新创建" }, 15));
                (old.as_ref().map(|_| "重新创建"), old.as_deref())
            }
            Some(Ok(State::Ready { fingerprint, protected, valid, creation_unconfirmed })) => {
                body = body.push(title(format!("{} · {}",
                    if *protected { "私钥已保护" } else { "私钥未受保护" },
                    if *valid { "身份校验通过" } else { "身份校验失败" }), 15));
                if *creation_unconfirmed {
                    body = body.push(title("创建未确认。请勿信任此证书，请核对当前指纹后撤销。", 16));
                } else if !*protected || !*valid {
                    body = body.push(title("警告：请勿信任此证书。", 16));
                }
                (Some("撤销"), Some(fingerprint.as_str()))
            }
        };
        if let Some(hex) = fingerprint {
            body = body.push(caption("SHA-256 指纹")).push(mono(&hex[..32])).push(mono(&hex[32..]));
        }
        if let Some(label) = label {
            if self.review.is_some() {
                body = body.push(title(if matches!(self.result, Some(Ok(State::Ready { .. }))) {
                    "请在 60 秒内核对完整指纹。撤销后，原证书无法恢复。"
                } else { "要在本机生成新证书和私钥吗？请在 60 秒内确认。" }, 15));
                buttons = buttons.push(action("取消", Tone::Panel, Some(event(Action::Cancel))))
                    .push(action(format!("确认{label}"), Tone::Primary, Some(event(Action::Confirm))));
            } else {
                buttons = buttons.push(action(label, Tone::Panel, Some(event(Action::Review))));
            }
        }
        panel(body.push(buttons).spacing(8))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(manager: &mut Manager, action: Action) -> Option<Request> {
        manager.accept(Event(manager.revision, action), true)
    }

    fn finish(manager: &mut Manager, request: Request, dir: &Path) {
        let result = request.run(dir, manager.review.as_ref().map(Arc::downgrade).unwrap_or_default(), uptime);
        assert!(press(manager, Action::Finished(result)).is_none());
    }

    fn reviewed(manager: &mut Manager) -> Request {
        assert!(press(manager, Action::Review).is_none());
        press(manager, Action::Confirm).unwrap()
    }

    #[test]
    fn local_certificate_cancel_create_revoke_and_reject_stale_confirmation() {
        let temp = tempfile::tempdir().unwrap();
        let dir = private_dir(temp.path()).unwrap();
        let mut manager = Manager::default();
        let refresh = press(&mut manager, Action::Refresh).unwrap();
        finish(&mut manager, refresh, &dir);
        assert!(matches!(manager.result, Some(Ok(State::Empty))));
        assert!(press(&mut manager, Action::Confirm).is_none());
        assert!(press(&mut manager, Action::Review).is_none());
        let cancelled = Event(manager.revision, Action::Confirm);
        assert!(press(&mut manager, Action::Cancel).is_none());
        assert!(press(&mut manager, Action::Review).is_none());
        assert!(manager.accept(cancelled, true).is_none());
        assert!(matches!(Request::Status.run(&dir, Weak::new(), uptime), Ok(State::Empty)));
        let create = press(&mut manager, Action::Confirm).unwrap();
        finish(&mut manager, create, &dir);
        let Some(Ok(State::Ready { fingerprint, protected: true, valid: true, creation_unconfirmed: false })) = &manager.result else {
            panic!("new certificate failed protection checks");
        };
        let first = fingerprint.clone();
        let mut other = Manager::default();
        let refresh = press(&mut other, Action::Refresh).unwrap();
        finish(&mut other, refresh, &dir);
        assert!(press(&mut other, Action::Review).is_none());
        let revoke = reviewed(&mut manager);
        finish(&mut manager, revoke, &dir);
        assert!(matches!(&manager.result, Some(Ok(State::Revoked(Some(old)))) if old == &first));
        let recreate = reviewed(&mut manager);
        finish(&mut manager, recreate, &dir);
        assert!(matches!(&manager.result, Some(Ok(State::Ready { fingerprint, .. })) if fingerprint != &first));
        let stale = press(&mut other, Action::Confirm).unwrap();
        finish(&mut other, stale, &dir);
        assert!(matches!(other.result, Some(Err(CHANGED))));
        assert!(manager.result == Some(Request::Status.run(&dir, Weak::new(), uptime)));
    }

    #[test]
    fn local_certificate_creation_and_rotation_need_two_protected_observations() {
        let fingerprint = "a1".repeat(32);
        let state = |(protected, valid)| State::Ready {
            fingerprint: fingerprint.clone(), protected, valid, creation_unconfirmed: false,
        };
        let flags = [(true, true), (false, true), (true, false), (false, false)];
        for old in [None, Some("b2".repeat(32))] {
            for written in flags {
                for current in flags {
                    let result = Request::Create(old.clone()).checked(state(written), state(current));
                    let Ok(State::Ready { fingerprint: actual, protected, valid, creation_unconfirmed }) = result else {
                        panic!("same identity must remain available for revocation");
                    };
                    assert!(actual == fingerprint && (protected, valid) == current);
                    assert_eq!(creation_unconfirmed, written != (true, true) || current != (true, true));
                }
            }
        }
        let same = Request::Create(Some(fingerprint.clone())).checked(state(flags[0]), state(flags[0]));
        assert!(matches!(same, Err(CHANGED)));
    }

    #[test]
    fn local_certificate_permission_loss_after_create_keeps_revocation_available() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let dir = private_dir(temp.path()).unwrap();
        let approval = Arc::new(uptime().unwrap());
        let written = Request::Create(None).run(&dir, Arc::downgrade(&approval), uptime).unwrap();
        let key = dir.join("ca.key.der");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        let current = Request::Status.run(&dir, Weak::new(), uptime).unwrap();
        let result = Request::Create(None).checked(written, current);
        assert!(matches!(&result, Ok(State::Ready { protected: false, valid: false, creation_unconfirmed: true, .. })));
        let mut manager = Manager { result: Some(result), ..Manager::default() };
        let revoke = reviewed(&mut manager);
        finish(&mut manager, revoke, &dir);
        assert!(matches!(manager.result, Some(Ok(State::Revoked(Some(_))))));
        assert!(!key.exists());
    }

    #[test]
    fn local_certificate_leave_invalidates_review_and_late_reply() {
        let mut manager = Manager::default();
        assert!(matches!(press(&mut manager, Action::Refresh), Some(Request::Status)));
        let late = Event(manager.revision, Action::Finished(Ok(State::Empty)));
        manager.leave();
        assert!(manager.accept(late, true).is_none());
        assert!(manager.result.is_none());
        assert!(matches!(press(&mut manager, Action::Refresh), Some(Request::Status)));
        assert!(press(&mut manager, Action::Finished(Ok(State::Revoked(None)))).is_none());
        assert!(press(&mut manager, Action::Review).is_none());
        assert!(manager.review.is_none());
        assert!(press(&mut manager, Action::Confirm).is_none());
        assert!(matches!(press(&mut manager, Action::Refresh), Some(Request::Status)));
        assert!(press(&mut manager, Action::Finished(Ok(State::Empty))).is_none());
        assert!(press(&mut manager, Action::Review).is_none());
        assert!(manager.review.is_some());
        let stale = Event(manager.revision, Action::Confirm);
        manager.leave();
        assert!(manager.accept(stale, true).is_none());
    }

    #[test]
    fn local_certificate_expired_or_abandoned_queue_never_mutates_the_identity() {
        let temp = tempfile::tempdir().unwrap();
        let dir = private_dir(temp.path()).unwrap();
        let mut manager = Manager::default();
        for phase in 0..3 {
            let refresh = press(&mut manager, Action::Refresh).unwrap();
            finish(&mut manager, refresh, &dir);
            let before = manager.result.clone().unwrap().unwrap();
            assert!(matches!((phase, &before), (0, State::Empty) | (1, State::Ready { .. }) | (2, State::Revoked(Some(_)))));
            for lost_focus in [false, true] {
                let request = reviewed(&mut manager);
                let opened = **manager.review.as_ref().unwrap();
                let token = Arc::downgrade(manager.review.as_ref().unwrap());
                let id = manager.revision;
                if lost_focus { manager.leave(); }
                let now = opened + Duration::from_millis(if lost_focus { 1 } else { 60_000 });
                let reply = request.run(&dir, token, || Some(now));
                assert!(matches!(reply, Err(EXPIRED)));
                manager.accept(Event(id, Action::Finished(reply)), true);
                if lost_focus { assert!(manager.result.is_none()); }
                let refresh = press(&mut manager, Action::Refresh).unwrap();
                finish(&mut manager, refresh, &dir);
                assert!(manager.result.as_ref().unwrap().as_ref().unwrap() == &before);
            }
            let request = reviewed(&mut manager);
            let opened = **manager.review.as_ref().unwrap();
            let token = Arc::downgrade(manager.review.as_ref().unwrap());
            let accepted = request.run(&dir, token, || Some(opened + Duration::from_millis(59_999)));
            assert!(accepted.is_ok());
            press(&mut manager, Action::Finished(accepted));
        }
        let opened = Duration::from_secs(1);
        assert!(!current(opened, None));
        assert!(!current(opened, Some(Duration::ZERO)));
        manager.review = Some(Arc::new(uptime().unwrap() + Duration::from_secs(60)));
        let stale = Event(manager.revision, Action::Confirm);
        assert!(manager.accept(stale.clone(), true).is_none());
        assert!(matches!(manager.result, Some(Err(EXPIRED))));
        assert!(manager.accept(stale, true).is_none());
    }

    #[test]
    fn local_certificate_private_storage_and_sanitized_display() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("other");
        fs::DirBuilder::new().mode(0o700).create(&target).unwrap();
        std::os::unix::fs::symlink(&target, temp.path().join("clashnext-certificates")).unwrap();
        assert!(private_dir(temp.path()).is_err());
        let secret = "/home/private/key.pem";
        for value in [
            json!({"status":"io", "error":secret}),
            json!({"status":"ready", "fingerprint_sha256":secret, "key_protected":true, "identity_valid":true}),
            json!({"status":"revoked", "revoked_sha256":"Z".repeat(64)}),
        ] {
            assert!(matches!(parse(value), Err(FAILED)));
        }
        let hex = "ab".repeat(32);
        let reply = parse(json!({"status":"ready", "fingerprint_sha256":hex,
            "key_protected":false, "identity_valid":false, "error":secret}));
        assert!(matches!(reply, Ok(State::Ready { protected: false, valid: false, .. })));
        let debug = format!("{:?}", Message::Certificate(Event(1, Action::Finished(reply))));
        assert!(!debug.contains(secret) && !debug.contains(&hex));
    }
}
