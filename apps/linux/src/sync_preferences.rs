//! Personal overrides are a separate document. A preview never publishes settings.
use super::{dns, failure, file, worker, Dashboard, Etag, Fields, Message, Operation, Page, Provider,
            RemoteVault, Session, SyncError, DENIED, FAILED, STALE};
use crate::dashboard::{action, caption, hub, mode_label, panel, record, title, Tone};
use cn_client::runtime_config::portable::{Preferences, KEYS, MAX_BYTES};
use cn_ir::model::RoutingMode;
use iced::{widget::{column, row, Column}, Length, Task};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{atomic::AtomicBool, Arc, Mutex};
use zeroize::Zeroizing;

const INVALID: &str = "这不是受支持的偏好备份。请另选文件，配置原文请在手动同步中打开。";
const MISSING: &str = "所选项目没有已保存的值。请取消选择跟随订阅的项目。";
const CHANGED: &str = "偏好备份已变化，请重新审阅。没有覆盖本机或远端。";
const STALE_UNDO: &str = "本机设置已变化，不能撤销先前的导入。";
pub(super) const UNCONFIRMED: &str = "推送结果未确认，远端可能已写入。请重新预览导出，核对差异后再操作。";
pub(super) const WRITTEN_STALE: &str = "已写入审阅时的偏好，但无法确认本机仍为该版本。请重新读取并核对差异。";

#[derive(Default)]
pub(super) struct Form {
    pub(super) open: bool,
    keys: Vec<String>,
    pub(super) review: Option<Arc<Plan>>,
    undo: Option<Arc<Undo>>,
}

pub(super) struct Undo {
    keys: Vec<String>,
    values: Value,
    expected: Option<[u8; 32]>,
    home: dns::SettingsLocation,
    mode: RoutingMode,
}

#[derive(Clone)]
pub(in crate::dashboard) enum Event {
    Open, Close, Select(&'static str), Review(Operation), Cancel,
    Confirm(Arc<Plan>), Finished(Arc<()>, Result<Arc<Reply>, &'static str>),
}

fn message(event: Event) -> Message { Message::Sync(super::Event::Preferences(event)) }

pub(in crate::dashboard) enum Reply {
    Review(Arc<Plan>),
    Uploaded,
    Prepared(Mutex<Option<dns::Staged>>),
}

struct Target {
    id: String,
    label: String,
    directory: Option<file::DirectoryId>,
    revision: Option<(Etag, [u8; 32])>,
}

pub(in crate::dashboard) struct Plan {
    session: Session,
    home: dns::SettingsLocation,
    op: Operation,
    keys: Vec<String>,
    before: Value,
    after: Value,
    target: Option<Target>,
    restore_mode: Option<RoutingMode>,
}

pub(super) fn object_id(fields: &Fields) -> Result<(String, String), &'static str> {
    let target = fields.target()?;
    let source = match fields.provider {
        Provider::File => "加密文件",
        Provider::WebDav => "WebDAV",
        Provider::S3 => "S3",
    };
    // The profile slot ID deliberately omits the S3 account. A pending write cannot.
    let mut digest = Sha256::new();
    digest.update(target.id.as_bytes());
    if fields.provider == Provider::S3 { digest.update(fields.values[5].as_bytes()); }
    let id = format!("{:x}", digest.finalize());
    let label = if fields.provider == Provider::File { format!("{source} / {}", &id[..12]) }
        else {
            let host = target.settings.path.strip_prefix("https://").ok_or(super::ADDRESS)?
                .split('/').next().ok_or(super::ADDRESS)?;
            format!("{source} / {host} / {}", &id[..12])
        };
    Ok((id, label))
}

fn storage_error(provider: Provider, error: SyncError) -> &'static str {
    if provider == Provider::File { file::failure(error) } else { failure(error) }
}

fn fetch(remote: &dyn RemoteVault, provider: Provider) -> Result<Option<(Vec<u8>, Etag)>, &'static str> {
    let bytes = remote.get().map_err(|e| storage_error(provider, e))?;
    if bytes.as_ref().is_some_and(|(v, _)| v.len() > MAX_BYTES + cn_sync::MIN_VAULT_LEN) { return Err(INVALID); }
    Ok(bytes)
}

impl Plan {
    pub(super) fn review(session: Session, keys: Vec<String>, fields: &Fields, op: Operation,
              undo: Option<&Undo>) -> Result<Self, &'static str> {
        let home = dns::SettingsLocation::capture(&session.settings_path)?;
        session.check()?;
        let (keys, before, after, target, restore_mode) = if op == Operation::Undo {
            let undo = undo.ok_or(STALE_UNDO)?;
            if home != undo.home || session.settings.revision() != undo.expected { return Err(STALE_UNDO); }
            (undo.keys.clone(), session.settings.preference_values(&undo.keys), undo.values.clone(), None, Some(undo.mode))
        } else {
            if keys.is_empty() { return Err(MISSING); }
            let (id, label) = object_id(fields)?;
            let local = session.settings.preference_values(&keys);
            if op == Operation::Push { Preferences::select(&local, &keys).map_err(|_| MISSING)?; }
            let connection = fields.connect(op)?;
            let object = fetch(&*connection.vault, fields.provider)?;
            let revision = object.as_ref().map(|(v, tag)| (tag.clone(), Sha256::digest(v).into()));
            let external = if let Some((encoded, _)) = object {
                let data = Zeroizing::new(cn_sync::decrypt(&encoded, fields.values[7].as_bytes())
                    .map_err(|_| "无法验证偏好备份，请核对独立口令和文件完整性。")?);
                let source = Preferences::decode(&data).map_err(|_| INVALID)?;
                let chosen = Preferences::select(source.values(), &keys).map_err(|_| "备份缺少所选项目，请核对后重新选择。")?;
                if op == Operation::Push && chosen != source { return Err("备份含其他偏好，请选择相同项目或使用新目标。"); }
                chosen.values().clone()
            } else if op == Operation::Push { json!({}) } else { return Err("找不到偏好备份，请核对目标。"); };
            let (before, after) = if op == Operation::Push { (external, local) } else { (local, external) };
            (keys, before, after, Some(Target { id, label, directory: connection.directory, revision }), None)
        };
        if before == after { return Err("所选偏好一致，无需更改。"); }
        if op != Operation::Push {
            session.settings.with_preferences(&keys, &after)?.preview(session.source.0, &session.source.1,
                &session.runtime.manual_selections())?;
        }
        let plan = Self { session, home, op, keys, before, after, target, restore_mode };
        plan.check()?;
        Ok(plan)
    }

    fn check(&self) -> Result<(), &'static str> {
        self.session.check()?;
        if dns::SettingsLocation::capture(&self.session.settings_path)? != self.home {
            return Err("本机设置目录已变化，请重新读取并审阅。");
        }
        Ok(())
    }

    pub(super) fn prepare(&self, fields: &Fields) -> Result<Reply, &'static str> {
        let session = &self.session;
        self.check()?;
        if let Some(target) = &self.target {
            if object_id(fields)?.0 != target.id { return Err(CHANGED); }
            let connection = fields.connect(self.op)?;
            if connection.directory != target.directory { return Err(CHANGED); }
            let remote = connection.vault;
            let current = fetch(&*remote, fields.provider)?;
            let matches = match (&current, &target.revision) {
                (None, None) => true,
                (Some((data, tag)), Some((expected, digest))) => tag == expected && Sha256::digest(data)[..] == digest[..],
                _ => false,
            };
            if !matches { return Err(CHANGED); }
            if self.op == Operation::Push {
                let values = Preferences::select(&self.after, &self.keys).map_err(|_| INVALID)?;
                let data = Zeroizing::new(values.encode().map_err(|_| INVALID)?);
                let encoded = cn_sync::encrypt(&data, fields.values[7].as_bytes()).map_err(|_| INVALID)?;
                self.check()?;
                let condition = current.map(|(_, tag)| tag);
                if fields.provider == Provider::File {
                    remote.put(&encoded, condition).map_err(file::failure)?;
                } else {
                    cn_sync::backend::put_reviewed(&*remote, &encoded, condition)
                        .map_err(|error| if matches!(error, SyncError::Unauthorized) { DENIED } else { UNCONFIRMED })?;
                }
                self.check().map_err(|_| WRITTEN_STALE)?;
                return Ok(Reply::Uploaded);
            }
        }
        self.check()?;
        let staged = session.settings.with_preferences(&self.keys, &self.after)?.stage(&session.settings_path,
            session.source.0, &session.source.1, &session.runtime.manual_selections())?;
        Ok(Reply::Prepared(Mutex::new(Some(staged))))
    }

    pub(super) fn commit(&self, prepared: &Mutex<Option<dns::Staged>>)
        -> Result<(dns::Replacement, Option<Arc<Undo>>), &'static str> {
        let session = &self.session;
        let stage = prepared.lock().map_err(|_| STALE)?.take().ok_or(STALE)?;
        let home = stage.location;
        let next = stage.publish(&session.settings_path, &session.settings, || {
            self.home.check(&session.settings_path)?;
            session.check()
        })?;
        if !self.keys.iter().any(|key| key == "mode") {
            next.runtime.set_routing_mode(session.runtime.routing_mode());
        } else if let Some(mode) = self.restore_mode {
            next.runtime.set_routing_mode(mode);
        }
        let undo = (self.op != Operation::Undo).then(|| Arc::new(Undo {
            keys: self.keys.clone(), values: self.before.clone(), expected: next.settings.revision(), home,
            mode: session.runtime.routing_mode(),
        }));
        Ok((next, undo))
    }
}

fn label(key: &str) -> &'static str {
    match key {
        "mode" => "路由模式", "ipv6" => "节点 IPv6", "dns.ipv6" => "DNS AAAA",
        "dns.enhanced-mode" => "DNS 解析模式", "dns.x-clashnext-exclude-simple-hostnames" => "单标签排除",
        _ => unreachable!(),
    }
}

fn value<'a>(val: Option<&'a Value>, missing: &'a str) -> &'a str {
    match val {
        None => missing,
        Some(Value::Bool(true)) => "开启",
        Some(Value::Bool(false)) => "关闭",
        Some(Value::String(s)) if s == "fake-ip" => "Fake-IP",
        Some(Value::String(s)) if s == "redir-host" => "Redir-Host",
        Some(Value::String(s)) => mode_label(s),
        _ => unreachable!(),
    }
}

impl Dashboard {
    pub(super) fn close_preferences(&mut self) {
        if !self.sync.preferences.open { return; }
        self.sync.preferences.open = false;
        self.sync.preferences.keys.clear();
        self.sync.preferences.review = None;
        self.sync.fields = Fields::default();
        self.sync.note = "";
    }

    fn preference_ready(&self) -> bool {
        self.page == Page::Profile && !self.feeds.open && self.can_choose_file() && self.can_switch_profile()
            && !self.pins.blocked()
    }

    pub(super) fn preference_event(&mut self, event: Event) -> Task<Message> {
        if !self.sync.preferences.open {
            if matches!(event, Event::Open) && self.preference_ready() {
                let provider = self.sync.fields.provider;
                self.sync.fields = Fields::default();
                self.sync.fields.provider = provider;
                self.sync.preferences.open = true;
                self.sync.note = "";
                self.sync.retry = None;
                return hub::top();
            }
            return Task::none();
        }
        match event {
            Event::Close if !self.reading => { self.close_preferences(); return hub::top(); }
            Event::Cancel if !self.reading => {
                self.sync.preferences.review = None;
                if self.sync.fields.provider != Provider::File { self.sync.fields.clear_auth(); }
                self.sync.note = "已取消，未写入。";
                return hub::top();
            }
            Event::Select(key) if self.preference_ready() && self.sync.preferences.review.is_none() => {
                if self.sync.fields.provider != Provider::File { self.sync.fields.clear_auth(); }
                let keys = &mut self.sync.preferences.keys;
                if let Some(i) = keys.iter().position(|k| k == key) { keys.remove(i); }
                else { keys.push(key.into()); }
                self.sync.note = "";
            }
            Event::Review(op) if self.preference_ready() && self.sync.preferences.review.is_none()
                && matches!(op, Operation::Push | Operation::Pull | Operation::Undo) => {
                let Ok(settings_path) = dns::path() else { self.sync.note = FAILED; return Task::none(); };
                self.sync.cancelled = Arc::new(AtomicBool::new(false));
                let session = Session { source: self.source.clone(), builtin: self.sync.builtin, pins: self.pins.clone(),
                    runtime: self.runtime.clone(), generation: self.runtime.policy_generation(), settings: self.settings.clone(),
                    settings_path, cancelled: self.sync.cancelled.clone() };
                let keys = self.sync.preferences.keys.clone();
                let undo = self.sync.preferences.undo.clone();
                let fields = if op.offline() { Fields::default() } else { self.sync.fields.clone() };
                let nonce = Arc::new(());
                self.sync.pending = Some((nonce.clone(), op));
                self.reading = true;
                self.sync.note = "正在核对所选偏好…";
                return Task::perform(worker(move || Plan::review(session, keys, &fields, op, undo.as_deref())
                    .map(|plan| Reply::Review(Arc::new(plan)))), move |res| message(Event::Finished(nonce.clone(), res)));
            }
            Event::Confirm(plan) if self.preference_ready() && self.sync.preferences.review.as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &plan)) => {
                let nonce = Arc::new(());
                let fields = if plan.op.offline() { Fields::default() } else { self.sync.fields.clone() };
                self.sync.pending = Some((nonce.clone(), plan.op));
                self.reading = true;
                self.sync.note = "正在复核，请稍候…";
                return Task::perform(worker(move || plan.prepare(&fields)), move |res| message(Event::Finished(nonce.clone(), res)));
            }
            Event::Finished(nonce, result) => {
                if !self.sync.pending.as_ref().is_some_and(|(pending, _)| Arc::ptr_eq(pending, &nonce)) { return Task::none(); }
                self.sync.pending = None;
                self.reading = false;
                let ready = self.preference_ready();
                let network = self.sync.fields.provider != Provider::File;
                let result = result.and_then(|reply| {
                    if !ready { return Err(STALE); }
                    match &*reply {
                        Reply::Review(plan) => {
                            if !plan.session.matches(&self.source, &self.runtime, &self.pins, &self.settings) { return Err(STALE); }
                            self.sync.preferences.review = Some(plan.clone());
                            Ok("")
                        }
                        Reply::Uploaded => {
                            let plan = self.sync.preferences.review.take().ok_or(WRITTEN_STALE)?;
                            self.sync.fields.clear_auth();
                            if !plan.session.matches(&self.source, &self.runtime, &self.pins, &self.settings) {
                                return Err(WRITTEN_STALE);
                            }
                            Ok(if network { "已推送并回读所选偏好，未修改配置和同步基线。" }
                                else { "已导出选中的偏好，未修改配置和同步基线。" })
                        }
                        Reply::Prepared(staged) => {
                            let plan = self.sync.preferences.review.take().ok_or(STALE)?;
                            if !plan.session.matches(&self.source, &self.runtime, &self.pins, &self.settings) { return Err(STALE); }
                            let (next, history) = plan.commit(staged)?;
                            let undo = plan.op == Operation::Undo;
                            self.sync.preferences.undo = history;
                            if plan.keys.iter().any(|key| key == "mode") { self.mode_undo = None; self.mode_note = ""; }
                            self.query.invalidate();
                            self.replace_runtime(next.runtime);
                            self.config = next.config;
                            self.settings = next.settings;
                            self.dns_note = "";
                            self.trace.clear();
                            self.publish_takeover();
                            self.sync.fields.clear_auth();
                            Ok(if undo { "已撤销导入，仍处于断开状态。" } else { "已保存并回读所选偏好，仍处于断开状态。" })
                        }
                    }
                });
                self.sync.note = result.unwrap_or_else(|note| {
                    self.sync.preferences.review = None;
                    if network || note == WRITTEN_STALE { self.sync.fields.clear_auth(); }
                    if note == DENIED { "存储服务拒绝访问。请重新授权，若刚才推送，请先预览导出以核对远端。" }
                    else { note }
                });
                return hub::top();
            }
            _ => (),
        }
        Task::none()
    }

    pub(in crate::dashboard) fn preference_page(&self) -> Column<'_, Message> {
        let form = &self.sync.preferences;
        let ready = self.preference_ready();
        if let Some(plan) = &form.review {
            let (heading, confirm, note) = match plan.op {
                Operation::Push => ("导出偏好", "确认导出", "备份原值 → 本机已保存的值。只传所选项，不含配置原文。"),
                Operation::Pull => ("导入偏好", "确认导入", "本机覆写 → 备份值。保存后适用于本机配置，不会自动连接。"),
                _ => ("撤销导入", "确认撤销", "本机覆写 → 导入前的值。只改本机，无需原备份与口令。"),
            };
            let mut body = column![Page::Profile.heading("PREFERENCE REVIEW", heading, 20), caption(note)];
            if let Some(target) = &plan.target { body = body.push(title(target.label.as_str(), 15)); }
            for key in &plan.keys {
                let prior = value(plan.before.get(key), if plan.op == Operation::Push { "未创建" } else { "跟随订阅" });
                let chosen = value(plan.after.get(key), "跟随订阅");
                body = body.push(record(row![title(label(key), 15).width(Length::FillPortion(1)),
                    Page::Routing.tint(title(format!("{prior} → {chosen}"), 16)).width(Length::FillPortion(2))]));
            }
            if plan.keys.iter().any(|k| k == "mode") && plan.op != Operation::Push {
                let current = mode_label(cn_client::routing_mode_slug(plan.session.runtime.routing_mode()));
                let next = if let Some(mode) = plan.restore_mode { mode_label(cn_client::routing_mode_slug(mode)) }
                    else { value(plan.after.get("mode"), "跟随订阅") };
                body = body.push(caption(format!("本次窗口：{current} → {next}。直连不经过代理。")));
            }
            return column![panel(body.push(row![action("取消操作", Tone::Panel, (!self.reading).then(|| message(Event::Cancel))),
                action(confirm, Tone::Primary, ready.then(|| message(Event::Confirm(plan.clone()))))].spacing(8))
                .push(caption(self.sync.note)))];
        }
        let mut left = column![].spacing(6).width(Length::Fill);
        let mut right = column![].spacing(6).width(Length::Fill);
        let selected = &form.keys;
        for (i, &key) in KEYS.iter().enumerate() {
            let pinned = selected.iter().any(|k| k == key);
            let local = if key == "mode" { self.settings.mode.map(|m| mode_label(cn_client::routing_mode_slug(m))).unwrap_or("跟随订阅") }
                else { value(self.settings.local(key), "跟随订阅") };
            let line = row![action(label(key), Tone::PanelChoice(pinned), ready.then(|| message(Event::Select(key)))),
                title(format!("{} / {local}", if pinned { "已选" } else { "未选" }), 14)].spacing(12).align_y(iced::Alignment::Center);
            if i < 3 { left = left.push(line); } else { right = right.push(line); }
        }
        let can_run = ready && !selected.is_empty();
        let selectable = |op| can_run.then(|| message(Event::Review(op)));
        let mut selection = column![row![Page::Profile.heading("PREFERENCES", "选择偏好", 20).width(Length::Fill),
            action("返回配置", Tone::Panel, (!self.reading).then(|| message(Event::Close)))].spacing(12),
            caption("只传所选的本机覆写，不含节点、端口或接管授权。跟随订阅的项只能导入。"),
            self.policy_columns(left.into(), right.into()),
            row![action("预览导出", Tone::Panel, selectable(Operation::Push)),
                action("预览导入", Tone::Panel, selectable(Operation::Pull)),
                action("撤销导入", Tone::Panel, (ready && form.undo.is_some()).then(|| message(Event::Review(Operation::Undo))))].spacing(8)];
        if !self.sync.note.is_empty() { selection = selection.push(Page::Profile.tint(title(self.sync.note, 15))); }
        column![panel(selection), panel(column![self.sync_target_fields(true), self.sync_secrets()])].spacing(12)
    }
}
