//! The window owns subscriptions. No credential, schedule or new command is
//! sent to the tray, system service or TUN worker.
#[path = "feed_http.rs"]
mod http;
#[path = "feed_store.rs"]
mod store;
#[cfg(test)]
#[path = "feed_tests.rs"]
mod tests;

use super::{action, caption, code_input, compare_source, dns, mode_label, panel, record, report_text, sync, ui,
    Dashboard, Message, Page, Pins, ProxyRuntime, Review, Scope, Source, Tone};
use iced::{widget::{column, row, Column}, Task};
use reqwest::Url;
use std::{fmt, path::Path, sync::Arc, time::{Duration, Instant}};
use store::{History, Store, Version};

const INTERVAL: Duration = Duration::from_secs(3600);
const INVALID: &str = "订阅无效，请提供含明确路由规则的完整 Clash YAML（最多 8 MiB）。";
const STALE: &str = "订阅已变化，请重新审阅。";
const FAILED: &str = "未能确认配置，已保留原版本。请重新审阅。";
const MAX_FEEDS: usize = 16;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Slot { Candidate, Confirmed, Previous }

impl Slot {
    fn label(self) -> &'static str {
        match self { Self::Candidate => "待审阅", Self::Confirmed => "已确认", Self::Previous => "上一版" }
    }
}

#[derive(Clone)]
pub(super) struct Feed {
    id: u64,
    url: Arc<Url>,
    store: Store,
    history: History,
    candidate: Option<Version>,
    automatic: bool,
    attempt: Option<Instant>,
    success: Option<Instant>,
    health: &'static str,
}

impl Feed {
    fn open(id: u64, url: Url, root: &Path) -> Result<Self, &'static str> {
        let store = Store::new(root, url.as_str());
        let history = store.read()?;
        Ok(Self { id, url: Arc::new(url), store, history, candidate: None,
            automatic: false, attempt: None, success: None, health: "本次尚未刷新" })
    }

    fn version(&self, slot: Slot) -> Option<&Version> {
        match slot {
            Slot::Candidate => self.candidate.as_ref(),
            Slot::Confirmed => self.history.confirmed.as_ref(),
            Slot::Previous => self.history.previous.as_ref(),
        }
    }
}

// A unique review authorizes exactly one source, version and byte buffer. In
// particular, a queued click cannot confirm a later review of the same bytes.
#[derive(Clone)]
pub(super) struct Ticket {
    id: u64,
    slot: Slot,
    version: Version,
    nonce: Arc<()>,
}

#[derive(Default)]
pub(super) struct State {
    pub open: bool,
    focused: bool,
    input: String,
    entries: Vec<Feed>,
    sequence: u64,
    fetching: Option<(u64, u64)>,
    removing: Option<u64>,
    review: Option<Ticket>,
    current: Option<Arc<Scope>>,
    note: &'static str,
}

impl State {
    pub fn leave(&mut self) {
        self.input.clear();
        self.removing = None;
    }

    pub(super) fn count(&self) -> usize { self.entries.len() }
    pub fn active(&self, pins: &Pins) -> bool { self.current.as_ref() == Some(&pins.scope) }
    pub fn cancel_review(&mut self) {
        if self.review.take().is_some() { self.note = ""; }
    }
    fn find(&self, id: u64) -> Option<&Feed> { self.entries.iter().find(|feed| feed.id == id) }

    fn due(&self, now: Instant) -> Option<u64> {
        if !self.focused || self.fetching.is_some() || self.removing.is_some() || self.review.is_some() { return None; }
        self.entries.iter().find(|feed| feed.automatic && feed.attempt.is_none_or(|t| now.duration_since(t) >= INTERVAL))
            .map(|feed| feed.id)
    }

    fn begin(&mut self, id: u64, now: Instant) -> Option<(u64, Arc<Url>, Arc<Scope>)> {
        if self.fetching.is_some() || self.review.is_some() || self.removing.is_some() { return None; }
        let feed = self.entries.iter_mut().find(|feed| feed.id == id)?;
        self.sequence += 1;
        self.fetching = Some((id, self.sequence));
        feed.attempt = Some(now);
        feed.health = "正在下载并校验…";
        Some((self.sequence, feed.url.clone(), feed.store.scope.clone()))
    }

    fn finish(&mut self, id: u64, request: u64, result: Download, now: Instant) {
        if self.fetching != Some((id, request)) { return; }
        self.fetching = None;
        let Some(feed) = self.entries.iter_mut().find(|feed| feed.id == id) else { return; };
        match result {
            Err(note) => feed.health = note,
            Ok((version, blocked)) => {
                feed.success = Some(now);
                let changed = feed.history.confirmed.as_ref() != Some(&version);
                feed.candidate = changed.then_some(version);
                feed.health = if blocked { "手选已失效，请断开并审阅该来源。" }
                    else if changed { "校验通过。" } else { "刷新时与已确认版本一致。" };
            }
        }
    }

    fn ticket(&self, id: u64, slot: Slot) -> Option<Ticket> {
        if self.fetching.is_some_and(|(source, _)| source == id) { return None; }
        let version = self.find(id)?.version(slot)?.clone();
        Some(Ticket { id, slot, version, nonce: Arc::new(()) })
    }

    fn reviewed(&self, nonce: &Arc<()>, review: &Review) -> Option<(&Feed, &Ticket)> {
        let ticket = self.review.as_ref()?;
        let feed = self.find(ticket.id)?;
        if !Arc::ptr_eq(nonce, &ticket.nonce) || feed.store.scope != review.pins.scope
            || !Arc::ptr_eq(&ticket.version.bytes, &review.source.1)
            || !Arc::ptr_eq(&feed.version(ticket.slot)?.bytes, &review.source.1) { return None; }
        Some((feed, ticket))
    }
}

type Download = Result<(Version, bool), &'static str>;
type Preview = Result<(Review, String), String>;
type Installed = Result<(dns::Replacement, History), &'static str>;

#[derive(Clone)]
pub(super) enum Event {
    Open, Close, Focus(bool), Input(sync::Field), Add, Added(Result<Feed, &'static str>),
    Refresh(u64), Downloaded(u64, u64, Download), Auto(u64, bool),
    Remove(Option<u64>), Delete(u64), Deleted(u64, Result<(), &'static str>),
    Review(u64, Slot), Reviewed(Ticket, Preview), Confirm(Arc<()>), Installed(Arc<()>, Installed),
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("Subscription") }
}

pub(super) fn explicit_rules(bytes: &[u8]) -> Result<(), &'static str> {
    if !(1..=cn_client::MAX_PROFILE_BYTES).contains(&bytes.len()) { return Err(INVALID); }
    // The generic importer supplies MATCH,DIRECT for a missing rules field.
    // In particular, never turn an API error object into a direct profile.
    let root: serde_yaml::Mapping = serde_yaml::from_slice(bytes).map_err(|_| INVALID)?;
    if !root.get("rules").and_then(serde_yaml::Value::as_sequence).is_some_and(|rules| !rules.is_empty()) {
        return Err(INVALID);
    }
    Ok(())
}

fn validate(bytes: Vec<u8>, scope: Arc<Scope>, settings: &dns::Settings) -> Download {
    explicit_rules(&bytes)?;
    let (_, ir) = settings.compose("clash", &bytes).map_err(|_| INVALID)?;
    let runtime = dns::local_runtime(&ir)?;
    let mut pins = Pins::load(scope, &ir)?;
    let blocked = pins.restore(&runtime).is_err();
    Ok((Version::new(bytes), blocked))
}

fn preview(ticket: &Ticket, scope: Arc<Scope>, old: &Source, settings: &dns::Settings) -> Preview {
    let bytes = &ticket.version.bytes;
    explicit_rules(bytes)?;
    let (config, ir) = settings.compose("clash", bytes)?;
    let pins = Pins::review(scope, &ir)?;
    let (source, diff) = compare_source(old, "clash", bytes.clone(), String::new())?;
    let report = format!("{} / 端口 {} / {}\n{}\n{diff}", mode_label(cn_client::routing_mode_slug(ir.mode)), config.port,
        config.readback["allow-lan"], config.summary);
    Ok((Review { source, pins, pending_save: false }, report))
}

// No listener exists during a switch. Build a detached replacement as for a
// DNS setting change, checking both temporary and persisted selections before
// publishing the checkpoint. A failed operation cannot mutate the old runtime.
fn install(store: &Store, history: History, ticket: &Ticket, review: &Review, active: &Pins,
           runtime: &ProxyRuntime, settings: dns::Settings) -> Installed {
    let (config, ir) = settings.compose("clash", &review.source.1)?;
    let choices = review.pins.for_review(active, runtime, &ir)?;
    let next = dns::local_runtime(&ir)?;
    dns::Settings::restore_pins(&next, &choices)?;
    if next.routing_mode() != ir.mode || next.manual_selections() != choices { return Err(FAILED); }
    review.pins.check_current()?;
    let promoted = history.promote(ticket.version.clone());
    store.replace(&history, &promoted)?;
    Ok((dns::Replacement { runtime: next, config, settings }, promoted))
}

impl Dashboard {
    pub(super) fn refresh_due_feed(&mut self) -> Option<Task<Message>> {
        let id = self.feeds.due(Instant::now())?;
        self.can_choose_file().then(|| self.fetch_feed(id))
    }

    fn fetch_feed(&mut self, id: u64) -> Task<Message> {
        let Some((request, url, scope)) = self.feeds.begin(id, Instant::now()) else { return Task::none(); };
        let settings = self.settings.clone();
        Task::perform(async move {
            let bytes = http::download((*url).clone()).await?;
            tokio::task::spawn_blocking(move || validate(bytes, scope, &settings)).await.unwrap_or(Err(INVALID))
        }, move |result| Message::Feeds(Event::Downloaded(id, request, result)))
    }

    pub(super) fn feed_event(&mut self, event: Event) -> Task<Message> {
        let visible = self.page == Page::Profile && self.feeds.open;
        let ready = visible && self.can_choose_file();
        match event {
            Event::Focus(focused) => self.feeds.focused = focused,
            Event::Open if self.page == Page::Profile && self.can_choose_file() => {
                self.leave_sync();
                self.feeds.open = true;
                self.feeds.note = "";
            }
            Event::Close if visible && !self.reading && self.preview.is_none() => {
                self.feeds.leave();
                self.health.reset();
                self.feeds.open = false;
            }
            Event::Input(value) if ready => {
                self.feeds.note = "";
                if value.0.len() > http::URL_LIMIT {
                    self.feeds.input.clear();
                    self.feeds.note = http::ADDRESS;
                } else { self.feeds.input = value.0; }
            }
            Event::Add if ready && self.feeds.removing.is_none() => {
                let Ok(url) = http::endpoint(&std::mem::take(&mut self.feeds.input)) else {
                    self.feeds.note = http::ADDRESS;
                    return Task::none();
                };
                if self.feeds.entries.iter().any(|f| *f.url == url) {
                    self.feeds.note = "此订阅已添加。";
                } else if self.feeds.entries.len() >= MAX_FEEDS {
                    self.feeds.note = "最多管理 16 个订阅。";
                } else {
                    self.reading = true;
                    self.feeds.sequence += 1;
                    let id = self.feeds.sequence;
                    return Task::perform(async move {
                        tokio::task::spawn_blocking(move || {
                            let path = dns::path()?;
                            Feed::open(id, url, path.parent().ok_or(FAILED)?)
                        }).await.unwrap_or(Err(FAILED))
                    }, |result| Message::Feeds(Event::Added(result)));
                }
            }
            Event::Added(result) => {
                self.reading = false;
                self.feeds.note = match result {
                    Ok(feed) => {
                        self.feeds.entries.push(feed);
                        "已添加，选择刷新可获取候选。"
                    }
                    Err(note) => note,
                };
            }
            Event::Auto(id, on) if ready && self.feeds.removing.is_none() => {
                if let Some(feed) = self.feeds.entries.iter_mut().find(|feed| feed.id == id) { feed.automatic = on; }
            }
            Event::Refresh(id) if ready => return self.fetch_feed(id),
            Event::Downloaded(id, request, result) => self.feeds.finish(id, request, result, Instant::now()),
            Event::Remove(id) if ready => self.feeds.removing = id,
            Event::Delete(id) if ready && self.feeds.removing == Some(id) => {
                let Some(feed) = self.feeds.find(id) else { return Task::none(); };
                let store = feed.store.clone();
                let history = feed.history.clone();
                self.reading = true;
                return Task::perform(async move {
                    tokio::task::spawn_blocking(move || store.replace(&history, &History::default()))
                        .await.unwrap_or(Err(FAILED))
                }, move |result| Message::Feeds(Event::Deleted(id, result)));
            }
            Event::Deleted(id, result) => {
                self.reading = false;
                self.feeds.removing = None;
                self.feeds.note = match result {
                    Ok(()) => {
                        self.feeds.entries.retain(|feed| feed.id != id);
                        "已移除订阅及其副本，当前会话未变。"
                    }
                    Err(note) => note,
                };
            }
            Event::Review(id, slot) if ready && self.can_switch_profile() && self.feeds.removing.is_none() => {
                let Some(ticket) = self.feeds.ticket(id, slot) else { return Task::none(); };
                let scope = self.feeds.find(id).unwrap().store.scope.clone();
                let settings = self.settings.clone();
                let source = self.source.clone();
                self.reading = true;
                self.rewrite.review = None;
                self.health.reset();
                self.feeds.note = "正在比较配置…";
                return Task::perform(async move {
                    let pending = ticket.clone();
                    let result = tokio::task::spawn_blocking(move || preview(&pending, scope, &source, &settings))
                        .await.unwrap_or_else(|_| Err(FAILED.into()));
                    Event::Reviewed(ticket, result)
                }, Message::Feeds);
            }
            Event::Reviewed(ticket, result) => {
                self.reading = false;
                match result {
                    Ok((review, report)) => {
                        self.feeds.note = "";
                        self.feeds.review = Some(ticket);
                        self.preview = Some(review);
                        self.profile_report = report;
                        self.pin_note = "";
                    }
                    Err(_) => self.feeds.note = "比较失败，请检查配置、手选与本机覆写，或审阅已确认版本。",
                }
            }
            Event::Confirm(nonce) if visible && self.can_switch_profile() => {
                let Some(review) = self.preview.clone().filter(|r| !r.pins.blocked()) else { return Task::none(); };
                let Some((feed, ticket)) = self.feeds.reviewed(&nonce, &review) else {
                    self.feeds.note = STALE;
                    return Task::none();
                };
                let (store, history, ticket) = (feed.store.clone(), feed.history.clone(), ticket.clone());
                let (active, runtime, settings) = (self.pins.clone(), self.runtime.clone(), self.settings.clone());
                self.reading = true;
                self.feeds.note = "正在核对选择并切换…";
                return Task::perform(async move {
                    let result = tokio::task::spawn_blocking(move || install(&store, history, &ticket, &review,
                        &active, &runtime, settings)).await.unwrap_or(Err(FAILED));
                    Event::Installed(nonce, result)
                }, Message::Feeds);
            }
            Event::Installed(nonce, result) => {
                let Some(review) = self.preview.as_ref() else { return Task::none(); };
                let Some((_, ticket)) = self.feeds.reviewed(&nonce, review) else { return Task::none(); };
                let (id, slot) = (ticket.id, ticket.slot);
                let feed = self.feeds.entries.iter_mut().find(|feed| feed.id == id).unwrap();
                self.reading = false;
                match result {
                    Ok((replacement, history)) => {
                        feed.history = history;
                        if slot == Slot::Candidate {
                            feed.candidate = None;
                            feed.health = "已通过校验并确认。";
                        }
                        self.feeds.current = Some(feed.store.scope.clone());
                        self.feeds.cancel_review();
                        self.feeds.note = "已确认切换，仍处于断开状态。";
                        self.replace_runtime(replacement.runtime);
                        let review = self.preview.take().unwrap();
                        return self.update(Message::Applied(Ok((review, replacement.config, None))));
                    }
                    Err(note) => self.feeds.note = note,
                }
            }
            _ => (),
        }
        Task::none()
    }

    pub(super) fn feed_page(&self) -> Column<'_, Message> {
        let ready = self.can_choose_file();
        let send = |enabled: bool, event| enabled.then_some(Message::Feeds(event));
        if let (Some(review), Some(ticket)) = (&self.preview, &self.feeds.review) {
            return column![panel(column![
                Page::Subscriptions.heading("SUBSCRIPTION REVIEW", "审阅订阅", 20),
                caption(format!("当前：{} → 订阅 {} / {}", self.pins.scope.label, ticket.id, ticket.slot.label())),
                caption(format!("候选 SHA256 {}", ticket.version.digest)),
                caption("确认将切换本次窗口配置并保存私有副本，仍需手动重连。请核对路由，默认策略可能直连。"),
                self.pin_actions(&review.pins, true),
                row![action("保留当前配置", Tone::Panel, (!self.reading).then_some(Message::DiscardEdit)),
                    action("确认切换", Tone::Primary, send(self.can_switch_profile() && !review.pins.blocked(), Event::Confirm(ticket.nonce.clone())))].spacing(8),
                caption(self.feeds.note),
                record(report_text(&self.profile_report)),
            ])];
        }
        let add = send(ready && self.feeds.removing.is_none(), Event::Add);
        let mut field = code_input("HTTPS 订阅地址", &self.feeds.input).secure(true);
        if ready { field = field.on_input(|v| Message::Feeds(Event::Input(sync::Field(v)))); }
        let mut body = column![
            Page::Subscriptions.heading("SUBSCRIPTIONS", "配置订阅", 20),
            caption("完整 Clash YAML，公网 HTTPS / 443。刷新不使用系统代理，不跟随重定向。"),
            caption("未接入密钥环：地址和自动更新仅本次窗口有效。确认后私有目录保留两版明文配置，重启后重新添加原地址可恢复。"),
            row![ui::with_submit(field, add.clone()), action("添加订阅", Tone::Panel, add)].align_y(iced::Alignment::Center).spacing(8),
            caption("自动更新仅窗口聚焦时每小时检查，首次可立即刷新。只校验候选，不自动应用。断开后可审阅、切换和回退。"),
            row![action("返回本地配置", Tone::Panel, send(!self.reading, Event::Close)),
                action("节点转换", Tone::Panel, ready.then_some(Message::Convert(super::conversion::Event::Open))),
                action("模板产物", Tone::Panel, ready.then_some(Message::Convert(super::conversion::Event::OpenTemplate))),
                action("完整配置转换", Tone::Panel, ready.then_some(Message::Convert(super::conversion::Event::OpenProfile)))]
                .align_y(iced::Alignment::Center).spacing(10),
        ];
        if !self.feeds.note.is_empty() { body = body.push(caption(self.feeds.note)); }
        for feed in &self.feeds.entries {
            let id = feed.id;
            let current = if feed.store.scope == self.pins.scope { " / 当前配置" } else { "" };
            let age = feed.success.map(|t| format!(" / 上次校验成功 {} 分钟前", t.elapsed().as_secs() / 60)).unwrap_or_default();
            let mut item = column![
                super::title(format!("订阅 {id} / {}{current}", feed.store.scope.label), 16),
                caption(format!("{}{age}", feed.health)),
            ].spacing(6);
            if self.feeds.removing == Some(id) {
                item = item.push(caption("移除此订阅和私有副本？当前会话、独立手选记录和模块库不变。"))
                    .push(row![action("取消移除", Tone::Panel, send(ready, Event::Remove(None))),
                        action("确认移除", Tone::Primary, send(ready, Event::Delete(id)))].spacing(8));
            } else {
                let edit = ready && self.feeds.removing.is_none();
                item = item.push(row![
                    action("刷新订阅", Tone::Panel, send(edit && self.feeds.fetching.is_none(), Event::Refresh(id))),
                    action(if feed.automatic { "自动更新 · 开" } else { "自动更新 · 关" }, Tone::PanelChoice(feed.automatic),
                        send(edit, Event::Auto(id, !feed.automatic))),
                    action("移除订阅", Tone::Panel, send(edit, Event::Remove(Some(id)))),
                ].spacing(8));
                for slot in [Slot::Candidate, Slot::Confirmed, Slot::Previous] {
                    let Some(version) = feed.version(slot) else { continue; };
                    let label = match slot { Slot::Candidate => "审阅候选", Slot::Confirmed => "审阅已确认版", Slot::Previous => "审阅回退" };
                    let enabled = edit && self.can_switch_profile() && !self.feeds.fetching.is_some_and(|(n, _)| n == id);
                    item = item.push(row![
                        action(label, if slot == Slot::Candidate { Tone::Primary } else { Tone::Panel }, send(enabled, Event::Review(id, slot))),
                        caption(format!("{} / {} / {} B", slot.label(), &version.digest[..12], version.bytes.len())),
                    ].align_y(iced::Alignment::Center).spacing(8));
                }
            }
            body = body.push(record(item));
        }
        column![panel(body), self.health_panel()].spacing(12)
    }
}
