use crate::dns;
use crate::profile::modules::{self, Change as ModuleChange, Reply as ModuleReply};
use crate::pins::{self, Kind, Pins, Scope};
use crate::{desktop, listener::Listener, profile, service, system_proxy, tun_client};
use cn_client::{RuntimeGuard, RuntimeSnapshotV2};
use cn_dataplane::runtime::ProxyRuntime;
use cn_ir::edit::{clash_patch, clash_rules, EditError, RulePlan, EDIT_LIMIT};
use cn_ir::model::RoutingMode;
use iced::widget::{canvas, column, container, row, scrollable, stack, text_editor, Column};
use iced::{Element, Font, Length, Size, Task};
#[path = "dashboard_ui.rs"]
mod ui;
#[path = "hub.rs"]
mod hub;
#[path = "profile_sync.rs"]
mod sync;
#[path = "feeds.rs"]
mod feeds;
#[path = "private_file.rs"]
mod private_file;
#[path = "dns_lab.rs"]
mod dns_lab;
#[path = "tun_capture.rs"]
mod tun_capture;
#[path = "node_conversion.rs"]
mod conversion;
pub(crate) use conversion::convert_nodes;
#[path = "local_certificate.rs"]
mod certificate;
#[path = "requests.rs"]
mod requests;
#[path = "health.rs"]
mod health;
#[path = "network.rs"]
mod network;
#[path = "measurements.rs"]
mod measurements;
use std::{path::PathBuf, sync::Arc, time::Duration};
use ui::{action, caption, code_input, empty, figure, heading, input, panel, record, text, title, Tone, CJK};

// A failed checkpoint does not undo counts restored earlier in the day.
fn daily_note(day: Option<&cn_client::DailyTraffic>) -> &'static str {
    match day {
        None => " │ 未采样",
        Some(day) if !day.persisted => " │ 最新统计未保存",
        Some(_) => "",
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Page {
    Status,
    Routing,
    Connections,
    Profile,
    Advanced,
    Settings,
    Traffic,
    Rules,
    Dns,
    Rewrite,
    Mitm,
    Subscriptions,
    Nodes,
    Speed,
    Tests,
    Capture,
    Diagnostics,
    Network,
}

// Keep the published numeric shortcuts independent of the visible rail order.
const PAGES: [Page; 6] = [Page::Status, Page::Routing, Page::Connections,
    Page::Profile, Page::Advanced, Page::Settings];
type Source = (&'static str, Arc<Vec<u8>>);

#[derive(Clone)]
struct Review {
    source: Source,
    pins: Pins,
    pending_save: bool,
}

impl std::fmt::Debug for Review {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Review") }
}

#[derive(Clone)]
enum PinEdit {
    Save(String, String),
    ClearCurrent,
    ClearPreview,
    Reload,
}

impl std::fmt::Debug for PinEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("PinEdit") }
}

fn start_allowed(reading: bool, draft: Option<&Draft>, preview: bool, starting: bool) -> bool {
    !reading && draft.is_none() && !preview && !starting
}

#[derive(Clone, Copy, Debug)]
enum Editor { Source, Fields, Rules, Modules }

#[derive(Clone)]
struct EditorInput(text_editor::Action);

impl std::fmt::Debug for EditorInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("EditorInput") }
}

struct RemoteModule {
    change: ModuleChange,
    url: String,
    arguments: String,
}

fn remote_module_identity(entry: &serde_json::Value) -> Option<(&str, &str)> {
    let host = entry["remote_host"].as_str()?;
    let digest = entry["digest"].as_str()?;
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    Some((host, digest))
}

fn remote_module_summary(index: usize, entry: &serde_json::Value) -> Option<String> {
    let (host, digest) = remote_module_identity(entry)?;
    Some(format!("第 {} 项 │ HTTPS 来源 {host}\nSHA256 {digest}\n{} │ 参数 {} │ 重复规则 {} │ Hosts 覆盖 {}",
        index + 1, if entry["enabled"].as_bool()? { "开启" } else { "关闭" }, entry["arguments"].as_u64()?,
        entry["duplicate_rule_selectors"].as_u64()?, entry["host_overrides"].as_u64()?))
}

struct ModuleDraft {
    library: Arc<modules::Library>,
    content: text_editor::Content,
    arguments: String,
    review: Option<Arc<modules::Review>>,
    candidate: Option<Arc<Vec<u8>>>,
    rewrite: Option<RewriteCheck>,
    remote: Option<RemoteModule>,
}

impl ModuleDraft {
    fn editing(&self) -> bool {
        self.review.is_none() && self.rewrite.is_none() && self.remote.is_none()
    }

    fn leave_remote(&mut self) {
        self.remote = None;
        if self.review.as_ref().is_some_and(|r| r.change.remote()) { self.review = None; }
    }

    fn install_review(&mut self, review: Arc<modules::Review>) {
        if !Arc::ptr_eq(&review.library, &self.library) { return; }
        if review.change.remote() {
            // Switching pages during a download discards the form and its pending result.
            if !self.remote.as_ref().is_some_and(|form| form.change == review.change) { return; }
            self.remote = None;
        }
        self.review = Some(review);
    }
}

#[derive(Default)]
struct SessionRewrite {
    status: Option<modules::SessionStatus>,
    review: Option<Arc<modules::SessionReview>>,
    note: &'static str,
}

impl SessionRewrite {
    fn display(&mut self, result: Result<modules::SessionStatus, &'static str>) {
        match result {
            Ok(status) => {
                if self.review.as_ref().is_some_and(|review| review.generation != status.generation) {
                    self.review = None;
                }
                self.status = Some(status);
                self.note = "";
            }
            Err(note) => *self = Self { note, ..Self::default() },
        }
    }
}

#[derive(Default)]
struct RewriteCheck {
    input: String,
    pending: Option<Arc<()>>,
    summary: String,
}

impl RewriteCheck {
    fn edit(&mut self, input: String) {
        self.pending = None;
        self.summary.clear();
        if input.len() > modules::URL_LIMIT {
            self.input.clear();
            self.summary.push_str(modules::URL_ERROR);
        } else { self.input = input; }
    }

    fn begin(&mut self) -> Arc<()> {
        self.summary.clear();
        let token = Arc::new(());
        self.pending = Some(token.clone());
        token
    }

    fn finish(&mut self, token: &Arc<()>, result: Result<String, &'static str>) {
        if self.pending.as_ref().is_some_and(|current| Arc::ptr_eq(current, token)) {
            self.pending = None;
            self.summary = result.unwrap_or_else(String::from);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RuleAction {
    Select(usize), Page(usize), Insert, Append, Replace, Delete, Move(usize), Undo,
}

struct RulePage {
    bytes: Arc<Vec<u8>>,
    spans: Vec<std::ops::Range<usize>>,
    offset: usize,
    total: usize,
    next: Option<usize>,
}

impl std::fmt::Debug for RulePage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("RulePage") }
}

fn rule_error(error: EditError) -> &'static str {
    match error {
        EditError::Invalid => "规则、目标或序号无效，请检查输入。",
        EditError::Unsupported => "无法无损编辑此规则列表，请改用源文本编辑。",
        EditError::Unchanged => "规则未改变。",
        EditError::TooLarge => "编辑上限为 256 KiB。",
    }
}

const RULE_STALE: &str = "规则页已变化，请重新选择。";
type RuleResult = Result<(Arc<RulePage>, usize), &'static str>;

impl RulePage {
    fn load(bytes: Arc<Vec<u8>>, selected: usize) -> RuleResult {
        let source = std::str::from_utf8(&bytes).map_err(|_| "只能编辑 UTF-8 配置。")?;
        let offset = selected / 32 * 32;
        let RulePlan::Page { rules, total, next } = clash_rules(source, "rule.list", &offset.to_string())
            .map_err(rule_error)? else { return Err(RULE_STALE); };
        if selected >= total.max(1) || rules.iter().any(|span| source.get(span.clone()).is_none()) {
            return Err(RULE_STALE);
        }
        Ok((Arc::new(Self { bytes, spans: rules, offset, total, next }), selected))
    }

    fn value(&self, index: usize) -> Option<&str> {
        let span = self.spans.get(index.checked_sub(self.offset)?)?;
        std::str::from_utf8(self.bytes.get(span.clone())?).ok()
    }

    fn change(&self, index: usize, action: RuleAction, input: &str) -> RuleResult {
        if let RuleAction::Page(offset) = action { return Self::load(self.bytes.clone(), offset); }
        if self.total > 0 && self.value(index).is_none() { return Err(RULE_STALE); }
        let source = std::str::from_utf8(&self.bytes).map_err(|_| RULE_STALE)?;
        let (key, value, selected) = match action {
            RuleAction::Replace => {
                let patch = clash_patch(source, &format!("rule.{index}"), input).map_err(rule_error)?;
                if source.get(patch.start..patch.end).is_none() { return Err(RULE_STALE); }
                let mut updated = source.to_owned();
                updated.replace_range(patch.start..patch.end, patch.replacement);
                return Self::load(Arc::new(updated.into_bytes()), index);
            }
            RuleAction::Insert => (format!("rule.insert.{index}"), input.to_owned(), index),
            RuleAction::Append => (format!("rule.insert.{}", self.total), input.to_owned(), self.total),
            RuleAction::Delete => (format!("rule.delete.{index}"), "delete".into(), index.min(self.total.saturating_sub(2))),
            RuleAction::Move(to) => (format!("rule.move.{index}"), to.to_string(), to),
            _ => return Err(RULE_STALE),
        };
        let plan = clash_rules(source, &key, &value).map_err(rule_error)?;
        let updated = plan.apply(source).map_err(rule_error)?;
        Self::load(Arc::new(updated.into_bytes()), selected)
    }
}

struct RuleDraft {
    page: Arc<RulePage>,
    selected: usize,
    version: Arc<()>,
    input: String,
    history: std::collections::VecDeque<(Arc<RulePage>, usize)>,
}

impl RuleDraft {
    fn new(page: Arc<RulePage>, selected: usize) -> Self {
        Self { page, selected, version: Arc::new(()), input: String::new(), history: Default::default() }
    }

    fn install(&mut self, version: &Arc<()>, result: RuleResult) -> Result<(), &'static str> {
        if !Arc::ptr_eq(version, &self.version) { return Err(RULE_STALE); }
        let (page, selected) = result?;
        if !Arc::ptr_eq(&page.bytes, &self.page.bytes) {
            if self.history.len() == 16 { self.history.pop_front(); }
            self.history.push_back((self.page.clone(), self.selected));
        }
        self.reset(page, selected);
        Ok(())
    }

    fn reset(&mut self, page: Arc<RulePage>, selected: usize) {
        self.page = page;
        self.selected = selected;
        self.version = Arc::new(());
        self.input.clear();
    }

    fn undo(&mut self) {
        if let Some((page, selected)) = self.history.pop_back() { self.reset(page, selected); }
    }
}

enum Draft {
    Rules(RuleDraft),
    Modules(ModuleDraft),
    Source { base: Arc<Vec<u8>>, content: text_editor::Content, initial: String, editor: Arc<()>, change: Option<Arc<()>> },
    Setting { key: &'static str, value: String, change: Option<Arc<()>> },
    Fields { offset: usize, page: Arc<cn_ir::edit::FieldPage>, index: usize, value: String, change: Option<Arc<()>> },
}

impl Draft {
    fn source(base: Arc<Vec<u8>>) -> Result<Self, &'static str> {
        if base.len() > EDIT_LIMIT { return Err("编辑上限为 256 KiB。"); }
        let source = std::str::from_utf8(&base).map_err(|_| "只能编辑 UTF-8 配置。")?;
        let content = text_editor::Content::with_text(source);
        // iced's text representation can normalize line endings. Use it only to
        // detect an untouched buffer, never as the document's restore point.
        Ok(Self::Source { base, initial: content.text(), content, editor: Arc::new(()), change: None })
    }

    fn setting(key: &'static str, value: String) -> Self {
        let change = (!value.is_empty()).then(|| Arc::new(()));
        Self::Setting { key, value, change }
    }

    fn edit(&mut self, token: &Arc<()>, action: text_editor::Action) -> bool {
        let Self::Source { editor, content, change, .. } = self else { return false; };
        if !Arc::ptr_eq(editor, token) { return false; }
        let edited = action.is_edit();
        if edited { *change = Some(Arc::new(())); }
        content.perform(action);
        edited
    }

    fn change(&self) -> Option<&Arc<()>> {
        match self {
            Self::Source { change, .. } | Self::Fields { change, .. } | Self::Setting { change, .. } => change.as_ref(),
            _ => None,
        }
    }

    // Each input invalidates the previous restore button. No history or text
    // survives closing this draft, moving to another field or changing source.
    fn restore(&mut self, token: &Arc<()>) -> Result<bool, &'static str> {
        if !self.change().is_some_and(|current| Arc::ptr_eq(current, token)) { return Ok(false); }
        match self {
            Self::Source { base, .. } => *self = Self::source(base.clone())?,
            Self::Fields { value, change, .. } | Self::Setting { value, change, .. } => {
                value.clear();
                *change = None;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

fn field_label(path: &str) -> String {
    let ordinal = |s: &str| s.parse::<usize>().unwrap_or_default().saturating_add(1);
    match path.split('.').collect::<Vec<_>>().as_slice() {
        ["mode"] => "路由模式".into(),
        ["mixed-port"] => "混合端口".into(),
        ["allow-lan"] => "允许局域网访问".into(),
        ["ipv6"] => "IPv6".into(),
        ["log-level"] => "日志级别".into(),
        ["dns", "enable"] => "启用 DNS".into(),
        ["dns", "ipv6"] => "DNS IPv6".into(),
        ["dns", "enhanced-mode"] => "DNS 解析模式".into(),
        ["node", n, key] => format!("节点 {} · {}", ordinal(n), if *key == "port" { "端口" } else { "地址" }),
        ["group", g, "member", m] => format!("策略组 {} · 成员 {}", ordinal(g), ordinal(m)),
        ["rule", r] => format!("规则 {}", ordinal(r)),
        _ => path.into(),
    }
}

fn setting_candidate(old: &Source, key: &str, value: &str) -> Result<Vec<u8>, String> {
    if old.0 != "clash" {
        return Err("仅支持 Clash YAML。".into());
    }
    let source = std::str::from_utf8(&old.1).map_err(|_| "只能编辑 UTF-8 配置。")?;
    let patch = clash_patch(source, key, value).map_err(|e| match e {
        EditError::Unchanged => "配置未修改。",
        EditError::TooLarge => "编辑上限为 256 KiB。",
        EditError::Invalid => "请检查设置值和配置格式。",
        EditError::Unsupported => "未找到可直接修改的顶层设置，请使用源文本编辑。",
    })?;
    let mut result = source.to_string();
    result.replace_range(patch.start..patch.end, patch.replacement);
    Ok(result.into_bytes())
}

fn edit_candidate(initial: &str, draft: String) -> Result<Vec<u8>, String> {
    if draft == initial {
        return Err("配置未修改。".into());
    }
    if draft.len() > EDIT_LIMIT || draft.trim().is_empty() {
        return Err("配置不能为空或超过 256 KiB。".into());
    }
    Ok(draft.into_bytes())
}

// Keep only the source bounds and aggregate changes. The full diff contains
// rule lines, node names, sample domains and outbound chains, even on success.
struct Comparison {
    format: &'static str,
    estimate: String,
    old_id: String,
    new_id: String,
    range: String,
    routing: String,
    rules: String,
    inventory: String,
    settings: String,
    targets: Option<String>,
}

impl Comparison {
    fn setting<'a>(key: &str, value: &'a str) -> Option<&'a str> {
        match (key, value) {
            ("log-level", v) => Some(dns::log_level_label(v)),
            ("mixed-port", v) if v.parse::<u16>().is_ok() => Some(v),
            ("allow-lan" | "ipv6" | "dns.enable" | "dns.ipv6", "true") => Some("开启"),
            ("allow-lan" | "ipv6" | "dns.enable" | "dns.ipv6", "false") => Some("关闭"),
            ("dns.enhanced-mode", "fake-ip") => Some("Fake-IP"),
            ("dns.enhanced-mode", "redir-host") => Some("Redir-Host"),
            _ => None,
        }
    }

    fn describe(format: &'static str, estimate: String, mut data: serde_json::Value) -> Option<Self> {
        use std::fmt::Write;
        if data["status"] != "ok" { return None; }
        let id = |value: &mut serde_json::Value| match value.take() {
            serde_json::Value::String(id) if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) => Some(id),
            _ => None,
        };
        let old_id = id(data.get_mut("old_profile_id")?)?;
        let new_id = id(data.get_mut("new_profile_id")?)?;
        let bounds = profile::source_comparison(&data, old_id == new_id);
        let mode = |key: &str| data[key].as_str().filter(|v| matches!(*v, "global" | "rule" | "direct"));
        let (old, new) = (mode("old_mode")?, mode("new_mode")?);
        let routing = format!("原文模式：{} → {}", mode_label(old), mode_label(new));
        let mut inventory = String::new();
        let mut unchanged = old == new;
        for (key, label) in [("nodes", "节点"), ("groups", "\n策略组")] {
            let count = |field: &str| data[key][field].as_array().map(Vec::len);
            let (added, removed, changed) = (count("added")?, count("removed")?, count("changed")?);
            unchanged &= added == 0 && removed == 0 && changed == 0;
            let _ = write!(inventory, "{label}：新增 {added} / 移除 {removed} / 修改 {changed}");
        }
        let rules = &data["rules"];
        // The lists are capped; their lengths are not totals.
        let edited = ["added_lines", "removed_lines"].iter().any(|key| rules[*key].as_array().is_some_and(|v| !v.is_empty()));
        let status = if rules["equal"].as_bool()? { "未变" }
            else if !rules["order_changed"].as_bool()? { "内容有变" }
            else if edited { "内容与顺序有变" } else { "顺序有变" };
        unchanged &= rules["equal"] == true;
        let rules = format!("规则：{} → {} 条 / {status}", rules["old_count"].as_u64()?, rules["new_count"].as_u64()?);
        let mut settings = String::new();
        if let Some(changes) = data["setting_changes"].as_object() {
            for (key, pair) in changes {
                let _ = write!(settings, "\n{}：{} → {}", field_label(key),
                    Self::setting(key, pair[0].as_str()?)?, Self::setting(key, pair[1].as_str()?)?);
            }
        }
        if unchanged && settings.is_empty() && bounds.is_some() && old_id != new_id {
            settings.push_str("\n所列项目未变，原文有变。注释和换行也计入对照。");
        }
        let evaluated = data["evaluated_targets"].as_u64()?;
        let changed = data["target_changes"].as_array()?.len();
        let targets = (evaluated > 0).then(|| format!("离线路由查询：{evaluated} 个目标 / {changed} 个结果有变"));
        let range = bounds.unwrap_or_else(|| "原文对照：范围不可用，请重新比较。".into());
        Some(Self { format, estimate, old_id, new_id, range, routing, rules, inventory, settings, targets })
    }
}

impl std::fmt::Display for Comparison {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\n{} / CNRB 映像预估 {}\n{} / {}\n{}{}",
            self.range, self.format, self.estimate, self.routing, self.rules, self.inventory, self.settings)?;
        if let Some(targets) = &self.targets { write!(f, "\n{targets}")?; }
        Ok(())
    }
}

fn compare_source(
    old: &Source,
    fmt: &'static str,
    bytes: impl Into<Arc<Vec<u8>>>,
    target: String,
) -> Result<(Source, Comparison), String> {
    let bytes = bytes.into();
    let ir = profile::parse(fmt, &bytes)?;
    let estimate = cn_rules::RuleCatalog::from_profile(&ir, None, None, None)
        .ok()
        .and_then(|catalog| cn_rules::RuleTable::compile_profile(&ir, &catalog).ok())
        .map(|table| format!("{} B", table.as_cnrb_bytes().len()))
        .unwrap_or_else(|| "无法估算".into());
    let targets: Vec<_> = (!target.is_empty()).then_some(target).into_iter().collect();
    let diff = cn_client::v2::diff_profiles(old.0, &old.1, fmt, &bytes, &targets);
    let report = Comparison::describe(fmt, estimate, diff).ok_or("差异分析失败")?;
    Ok(((fmt, bytes), report))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum SaveFailure { Pending, Unconfirmed }

impl SaveFailure {
    fn notice(self) -> &'static str {
        match self {
            Self::Pending => "配置已保存，未生效。当前会话仍使用原配置。恢复将撤销这次保存。",
            Self::Unconfirmed => "配置已保存，但内核回读未确认生效。请重新连接后核对。",
        }
    }
}

type ManagedSave = (String, Result<&'static str, SaveFailure>);

/// Only a rejected apply leaves a known previous session to restore from.
fn commit_managed(
    document: &profile::Managed,
    runtime: &ProxyRuntime,
    source: &Source,
    ir: &cn_ir::model::IrProfile,
    choices: pins::Choices,
) -> Result<ManagedSave, String> {
    use cn_client::profile_store::Error;
    let raw = profile::parse(source.0, &source.1)?;
    let before = runtime.policy_generation();
    let (revision, outcome) = document.commit(&source.1, |verified| {
        verified == &raw && dns::reload(runtime, ir, choices).is_ok()
    })?;
    let live = runtime.policy_generation() != before && runtime.routing_mode() == ir.mode;
    let verdict = match outcome {
        Err(Error::AppliedWithExternalChange) if live =>
            Ok("已应用审阅版本，但磁盘文件有变化。请重新读取后再编辑。"),
        Ok(()) if live && document.applied_revision().as_deref() == Some(revision.as_str()) =>
            Ok("已保存，内核回读确认已生效。"),
        Ok(()) | Err(Error::AppliedWithoutCheckpoint) if live => Ok("配置已生效，但无法保存恢复副本。"),
        Ok(()) | Err(Error::AppliedWithoutCheckpoint | Error::AppliedWithExternalChange) =>
            Err(SaveFailure::Unconfirmed),
        Err(_) => Err(SaveFailure::Pending),
    };
    Ok((revision, verdict))
}
#[derive(Debug, Clone, Copy, PartialEq)]
enum Appearance {
    System,
    Light,
    Dark,
}

impl Appearance {
    fn path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))?;
        Some(base.join("clashnext").join("appearance"))
    }

    fn load() -> Self {
        let value = Self::path().and_then(|p| std::fs::read_to_string(p).ok());
        match value.as_deref().map(str::trim) {
            Some("dark") => Self::Dark,
            Some("light") => Self::Light,
            _ => Self::System,
        }
    }

    fn save(self) -> std::io::Result<()> {
        if let Some(path) = Self::path() {
            std::fs::create_dir_all(path.parent().expect("appearance has a parent"))?;
            let value = match self {
                Self::Dark => "dark",
                Self::Light => "light",
                Self::System => "system",
            };
            std::fs::write(path, value)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum ModeEdit {
    Save(Option<RoutingMode>),
    Reload,
}

#[derive(Clone, Copy)]
struct ModeSwitch {
    target: RoutingMode,
    saved: bool,
}

impl ModeSwitch {
    fn failed(self) -> &'static str {
        if self.saved { "模式已保存，未确认生效。请重新读取或撤销。" }
        else { "未确认临时切换，未修改偏好。" }
    }

    fn acknowledge(self, runtime: &ProxyRuntime, reply: bool, observed: &str) -> &'static str {
        if !reply || observed != cn_client::routing_mode_slug(self.target) { return self.failed(); }
        let previous = runtime.routing_mode();
        runtime.set_routing_mode(self.target);
        if runtime.routing_mode() != self.target {
            runtime.set_routing_mode(previous);
            return self.failed();
        }
        if self.saved { "模式已保存，增强模式与本地端口均已生效。" }
        else { "临时模式已生效，未修改偏好。" }
    }
}

#[derive(Clone)]
struct DnsInput(String);

impl std::fmt::Debug for DnsInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("DnsInput") }
}

struct DnsDraft {
    key: &'static str,
    text: String,
    masked: bool,
    oversized: bool,
    inherit: bool,
    preview: Option<String>,
}

impl DnsDraft {
    fn has_editor(&self) -> bool {
        !self.inherit && self.key != "allow-lan"
    }
}

const RUNTIME_FIELDS: &[(&str, &str, &str)] = &[
    ("mixed-port", "混合端口", "1–65535，HTTP 和 SOCKS 共用回环端口。"),
    ("allow-lan", "局域网访问", "仅本机可阻止订阅开放代理端口，不修改订阅原文。"),
    ("log-level", "日志级别", "仅合成，不改变 Linux 日志输出。"),
    ("sniffer.enable", "流量嗅探", "识别 TLS 或 HTTP 主机名。"),
    ("sniffer.protocols", "嗅探协议", "至少选择一种协议。"),
    ("sniffer.skip-domain", "排除域名", r#"JSON 数组，例如 ["*.test"]。最多 128 条，[] 表示不排除。"#),
    ("tun.mtu", "TUN MTU", "1280–9000，未覆写时 Linux 网卡固定使用 1500。"),
    ("tun.auto-route", "自动路由", "增强模式需要自动接管当前用户的 IPv4 和 IPv6 路由。"),
    ("tun.auto-detect-interface", "自动识别接口", "增强模式需要由系统自动选择出口接口。"),
    ("tun.strict-route", "严格路由", "增强模式需要严格路由，不提供断线阻断。"),
];

fn presets(key: &str) -> &'static [(&'static str, &'static str)] {
    match key {
        "log-level" => dns::LOG_LEVELS,
        "sniffer.protocols" => &[("TLS", r#"["tls"]"#), ("HTTP", r#"["http"]"#), ("TLS + HTTP", r#"["tls","http"]"#)],
        "sniffer.enable" | "tun.auto-route" | "tun.auto-detect-interface" | "tun.strict-route" => &[("开启", "true"), ("关闭", "false")],
        _ => &[],
    }
}

const DNS_FIELDS: &[(&str, &str, &str)] = &[
    ("hosts", "Hosts", r#"域名映射 JSON，例如 {"host.test":"192.0.2.1"}"#),
    ("dns.nameserver", "DNS 上游", "代理上游，英文逗号分隔或 JSON 数组"),
    ("dns.direct-nameserver", "直连上游", "直连上游，英文逗号分隔或 JSON 数组"),
    ("dns.default-nameserver", "引导上游", "引导服务器 IP，英文逗号分隔或 JSON 数组"),
    ("dns.listen", "DNS 监听", "仅回环地址，例如 127.0.0.1:1053。窗口不开放 DNS 端口。"),
    ("dns.nameserver-policy", "分域策略", r#"分域 JSON，例如 {"*.test":"192.0.2.53"}"#),
    ("dns.fake-ip-range", "Fake-IP IPv4", "IPv4 网段，例如 198.18.0.0/15"),
    ("dns.fake-ip-range6", "Fake-IP IPv6", "IPv6 网段，例如 fc00::/18"),
    ("dns.fake-ip-filter", "Fake-IP 过滤", "域名模式，英文逗号分隔或 JSON 数组。空列表为 []"),
];

fn dns_private(key: &str) -> bool {
    matches!(key, "dns.nameserver" | "dns.direct-nameserver" | "dns.default-nameserver" | "dns.nameserver-policy" | "sniffer.skip-domain")
}

#[derive(Debug, Clone)]
enum Message {
    Certificate(certificate::Event),
    Requests(requests::Event),
    Feeds(feeds::Event),
    Convert(conversion::Event),
    DnsLab(dns_lab::Event),
    TunCapture(tun_capture::Event),
    Health(health::Event),
    NetworkReply(health::Receipt),
    NetworkSection(network::Section),
    SwitchOverrides,
    PreviewOverride,
    OverridePreviewed(Result<String, &'static str>),
    Remember(desktop::Preference),
    DnsOpen(&'static str),
    DnsInput(DnsInput),
    DnsMask,
    DnsChoice(&'static str, Option<&'static str>),
    DnsDiscard,
    DnsSave,
    DnsReload,
    DnsSaved(Result<dns::Replacement, &'static str>),
    DnsName(String),
    DnsKind(&'static str),
    QueryDns,
    ClearCache,
    TrafficWeek(bool),
    TrafficPeriod(usize),
    TrafficHover(usize, bool),
    NodeFilter(hub::NodeFilter),
    DiagnosticExport,
    DiagnosticSaved(String),
    LiveSearch(String),
    LiveRoute(requests::Route),
    DnsResult(u64, String),
    EditMode(ModeEdit),
    ModeSaved(ModeEdit, bool, Result<dns::Replacement, &'static str>),
    RequestTun,
    ConfirmTun,
    LocalOnly,
    Page(Page),
    WindowSize(Size),
    InspectConnection(u64),
    RuleOffset(usize),
    RuleRequests(Option<usize>),
    ReviewDisconnect,
    DismissFallback,
    NodeView(hub::NodeView),
    NodeSelect(String),
    NodeDetails(String),
    Focus(bool),
    Tick,
    Theme(Appearance),
    SystemDark(bool),
    Listener(bool),
    Search(String),
    Sort,
    TemporaryMode(RoutingMode),
    ToggleGroup(String),
    Select(String, String),
    EditPins(PinEdit),
    ConfirmPins,
    CancelPins,
    PinsUpdated(PinEdit, Result<Pins, &'static str>),
    Target(String),
    Trace(Option<u64>),
    Path(String),
    OpenEditor(Editor),
    EditorRefreshed(Editor, Result<profile::Managed, &'static str>),
    ModuleInput(EditorInput),
    ModuleArguments(sync::Field),
    ModuleRemote(Arc<modules::Library>, ModuleChange),
    ModuleUrl(sync::Field),
    ModuleRemoteArguments(sync::Field),
    ModulePreview(Arc<modules::Library>, ModuleChange),
    ModuleConfirm(Arc<modules::Review>),
    ModuleCancel,
    ModuleReload,
    ModuleResult(Result<ModuleReply, &'static str>),
    RewriteInspect,
    RewriteInput(sync::Field),
    RewriteTest,
    RewriteResult(Arc<()>, Result<String, &'static str>),
    SessionRefresh,
    SessionReview,
    SessionReviewed(Result<Arc<modules::SessionReview>, &'static str>),
    SessionCancel,
    SessionConfirm(Arc<modules::SessionReview>),
    SessionActivated(Result<modules::SessionStatus, &'static str>),
    SessionRevoke(u64),
    RuleLoaded(Option<Arc<()>>, RuleResult),
    RuleInput(Arc<()>, sync::Field),
    Rule(Arc<()>, RuleAction),
    BeginEdit,
    DraftSetting(&'static str, String),
    DraftPort(String),
    LoadFields(usize),
    LoadedFields(usize, Result<Arc<cn_ir::edit::FieldPage>, String>),
    PickField(usize),
    FieldValue(sync::Field),
    Edit(Arc<()>, EditorInput),
    RestoreDraft(Arc<()>),
    DiscardEdit,
    Sample,
    Sync(sync::Event),
    Review,
    Apply,
    Preview(Result<(Review, String), String>),
    Applied(Result<(Review, dns::Config, Option<ManagedSave>), String>),
    RollbackManaged,
    ManagedRestored(Result<profile::Managed, &'static str>),
    Measure(measurements::Event),
    Doctor,
    DoctorDone(String),
    Service(service::Action),
    ServiceDone(String),
    RequestProxy,
    ConfirmProxy,
    CancelTakeover,
    ProxyReadback(Arc<()>, bool),
    Quit,
}

struct DnsQuery {
    name: String,
    kind: &'static str,
    revision: u64,
    pending: bool,
    result: String,
}

impl Default for DnsQuery {
    fn default() -> Self {
        Self { name: String::new(), kind: "A", revision: 0, pending: false, result: String::new() }
    }
}

impl DnsQuery {
    fn invalidate(&mut self) {
        self.revision += 1;
        self.pending = false;
        self.result.clear();
    }

    fn finish(&mut self, revision: u64, result: String) {
        if self.pending && revision == self.revision {
            self.result = result;
            self.pending = false;
        }
    }
}

// X11 may discard the backing store while minimized. Tiny Skia skips present
// for identical cached layers. A live, window-sized primitive invalidates the
// paper on each expose, even when a static preview hasn't changed at all.
struct RecoveryPaper;

impl canvas::Program<Message> for RecoveryPaper {
    type State = ();

    fn draw(&self, _: &(), renderer: &iced::Renderer, theme: &iced::Theme, bounds: iced::Rectangle,
            _: iced::mouse::Cursor) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        frame.fill_rectangle(iced::Point::ORIGIN, bounds.size(), ui::palette(theme).paper);
        vec![frame.into_geometry()]
    }
}

// The dashboard needs a live runtime. Offer only the relevant settings while
// startup is blocked, then reopen through the normal profile and pin checks.
struct LanRecovery {
    appearance: Appearance,
    dark: bool,
    source: Source,
    settings: dns::Settings,
    note: &'static str,
    busy: bool,
    preview: Option<String>,
}

pub(crate) fn recover_lan(settings: dns::Settings, source: Source, dark: bool) -> iced::Result {
    let appearance = if dark { Appearance::Dark } else { Appearance::load() };
    iced::application("ClashNext / 运行覆写", LanRecovery::update, LanRecovery::view)
        .font(desktop::DISPLAY_FONT)
        .font(desktop::UI_FONT)
        .default_font(CJK)
        .window(iced::window::Settings {
            size: Size::new(600.0, 340.0),
            min_size: Some(Size::new(460.0, 300.0)),
            ..Default::default()
        })
        .theme(|state: &LanRecovery| ui::theme(state.dark))
        .subscription(|_| window_controls())
        .run_with(move || {
            let read_theme = if appearance == Appearance::System {
                Task::perform(desktop::system_dark(), Message::SystemDark)
            } else { Task::none() };
            (LanRecovery { appearance, dark: appearance == Appearance::Dark, source, settings,
                note: "", busy: false, preview: None }, read_theme)
        })
}

impl LanRecovery {
    fn view(&self) -> Element<'_, Message> {
        let (label, next) = if self.preview.is_some() { ("保存并重新启动", Message::DnsSave) }
            else { ("仅本机", Message::PreviewOverride) };
        let body = column![
            Page::Settings.heading("SETTINGS", "运行覆写", 24),
            panel(column![title("局域网访问 / 跟随订阅", 16), caption(dns::LAN_BLOCKED),
                caption(if self.note.is_empty() { self.preview.as_deref().unwrap_or_default() } else { self.note }),
                row![action(label, Tone::Primary, (!self.busy).then_some(next)),
                    action("退出", Tone::Panel, Some(Message::Quit))].spacing(8),
            ]),
        ].spacing(16).padding(20);
        stack![
            canvas::Canvas::new(RecoveryPaper).width(Length::Fill).height(Length::Fill),
            scrollable(body).width(Length::Fill).height(Length::Fill),
        ].into()
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Focus(true) => return iced::widget::focus_previous(),
            Message::Focus(false) => return iced::widget::focus_next(),
            Message::Quit => return iced::exit(),
            Message::Feeds(feeds::Event::Focus(true)) if self.appearance == Appearance::System => {
                return Task::perform(desktop::system_dark(), Message::SystemDark);
            }
            Message::SystemDark(dark) => self.dark = dark,
            Message::PreviewOverride | Message::DnsSave if !self.busy => {
                let save = matches!(message, Message::DnsSave);
                if save != self.preview.is_some() { return Task::none(); }
                let expected = self.settings.clone();
                let (format, source) = self.source.clone();
                self.busy = true;
                self.note = if save { "正在保存…" } else { "正在校验…" };
                return Task::perform(async move {
                    tokio::task::spawn_blocking(move || {
                        let candidate = expected.edited("allow-lan", Some("false"));
                        if save {
                            Message::DnsSaved(candidate.and_then(|next| next.save(&expected, format, &source)))
                        } else {
                            Message::OverridePreviewed(candidate.and_then(|next| {
                                let (config, _) = next.preview(format, &source, &Default::default())?;
                                Ok(format!("预览：{}。保存后适用于所有订阅，不修改订阅原文。", config.readback["allow-lan"]))
                            }))
                        }
                    }).await.unwrap_or(Message::DnsSaved(Err("校验失败，请重新打开设置。")))
                }, std::convert::identity);
            }
            Message::OverridePreviewed(Ok(preview)) => {
                self.busy = false;
                self.preview = Some(preview);
                self.note = "";
            }
            Message::OverridePreviewed(Err(error)) | Message::DnsSaved(Err(error)) => {
                self.busy = false;
                self.note = error;
            }
            Message::DnsSaved(Ok(_)) => {
                use std::os::unix::process::CommandExt;
                let _error = std::process::Command::new("/proc/self/exe").args(std::env::args_os().skip(1)).exec();
                self.note = "已保存，但重新启动失败。请关闭窗口后重新打开。";
            }
            _ => {}
        }
        Task::none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ProxyLease { Off, Active, Unconfirmed }

impl ProxyLease {
    // A TUN socket only starts a handshake. The first validated worker snapshot
    // is what permits both the tray and the window to mark enhanced mode active.
    fn scope(self, running: bool, tun: Option<bool>) -> &'static str {
        if self == Self::Unconfirmed { return "系统代理未确认"; }
        if !running { return "未接管"; }
        match tun {
            Some(true) => "增强模式",
            Some(false) => "等待增强模式回读",
            None if self == Self::Active => "系统代理",
            None => "仅本地端口",
        }
    }
}

// A local listener stays up during enhanced mode. Its snapshot must never
// stand in for the worker's first reading, or survive as a live one on stop.
fn observed_guard(takeover: &cn_client::TakeoverSnapshotV2, running: bool, tun: bool) -> Option<RuntimeGuard> {
    if !running { return None; }
    if tun != takeover.tun_active || (!tun && !takeover.proxy_listening) {
        return Some(RuntimeGuard::Unknown);
    }
    Some(takeover.guard())
}

enum AfterTun {
    Local,
    Disconnect,
    Proxy(u16, system_proxy::DesktopSnapshot),
}

enum TunHandoff {
    Idle,
    Waiting(AfterTun, tokio::sync::oneshot::Receiver<()>),
    Unconfirmed,
}

impl TunHandoff {
    fn idle(&self) -> bool { matches!(self, Self::Idle) }

    fn cancel_target(&mut self) {
        if let Self::Waiting(target, _) = self { *target = AfterTun::Local; }
    }

    // Each receiver belongs to exactly one retired session. Only consuming
    // its receipt can commit the target; failure discards the target too.
    fn poll(&mut self) -> Result<Option<AfterTun>, ()> {
        use tokio::sync::oneshot::error::TryRecvError;
        let Self::Waiting(_, receipt) = self else { return Ok(None); };
        match receipt.try_recv() {
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Closed) => {
                *self = Self::Unconfirmed;
                Err(())
            }
            Ok(()) => {
                let Self::Waiting(target, _) = std::mem::replace(self, Self::Idle) else { unreachable!() };
                Ok(Some(target))
            }
        }
    }
}

struct Dashboard {
    runtime: Arc<ProxyRuntime>,
    sample: RuntimeSnapshotV2,
    requests: requests::State,
    appearance: Appearance,
    system_dark: bool,
    appearance_note: &'static str,
    listener: Listener,
    tray: desktop::Tray,
    ticks: u8,
    source: Source,
    config: dns::Config,
    settings: dns::Settings,
    runtime_fields: bool,
    preference: Result<desktop::Preference, &'static str>,
    preference_note: &'static str,
    dns_draft: Option<DnsDraft>,
    dns_key: Option<&'static str>,
    dns_note: &'static str,
    query: DnsQuery,
    dns_lab: Option<dns_lab::Form>,
    tun_capture: tun_capture::Form,
    pins: Pins,
    pin_confirm: Option<PinEdit>,
    pin_note: &'static str,
    pending_selection: Option<(String, String)>,
    preview: Option<Review>,
    sync: sync::Form,
    feeds: feeds::State,
    conversion: Option<conversion::Form>,
    health: health::State,
    network_section: network::Section,
    certificate: certificate::Manager,
    managed: Option<profile::Managed>,
    draft: Option<Draft>,
    rewrite: SessionRewrite,
    starting: bool,
    search: String,
    sort: bool,
    expanded_group: Option<String>,
    page: Page,
    viewport: Size,
    rule_offset: usize,
    rule_filter: Option<usize>,
    traffic_week: bool,
    traffic_period: Option<usize>,
    traffic_hover: Option<usize>,
    node_filter: hub::NodeFilter,
    diagnostic_note: String,
    live_search: String,
    live_route: requests::Route,
    trace_node: Option<String>,
    disconnect_confirm: bool,
    fallback: bool,
    node_view: hub::NodeView,
    selected_node: Option<String>,
    path: String,
    path_kind: Kind,
    target: String,
    trace: String,
    doctor: String,
    checking: bool,
    profile_report: String,
    reading: bool,
    manual: Option<measurements::Form>,
    mode_note: &'static str,
    mode_undo: Option<ModeEdit>,
    pending_mode: Option<ModeSwitch>,
    service_state: String,
    service_busy: bool,
    service_starting: bool,
    proxy_backend: system_proxy::Backend,
    proxy: ProxyLease,
    proxy_check: Option<Arc<()>>,
    handoff: TunHandoff,
    proxy_confirm: bool,
    tun_confirm: bool,
    tun: Option<tun_client::Session>,
    reservation: Option<system_proxy::Reservation>,
    takeover_inbox: Option<desktop::TakeoverInbox>,
    proxy_note: String,
}

pub fn run(
    runtime: Arc<ProxyRuntime>,
    listener: Listener,
    path: Option<PathBuf>,
    source: Source,
    dark: bool,
    managed: Option<profile::Managed>,
    settings: dns::Settings,
    config: dns::Config,
    pins: Pins,
    recovered: std::io::Result<system_proxy::Release>,
) -> iced::Result {
    let size = Size::new(1160.0, 760.0);
    iced::application("ClashNext", Dashboard::update, Dashboard::view)
        .font(desktop::DISPLAY_FONT)
        .font(desktop::UI_FONT)
        .font(desktop::WORDMARK_FONT)
        .default_font(CJK)
        .window(iced::window::Settings {
            size,
            min_size: Some(Size::new(720.0, 520.0)),
            // Close requests go through Message::Quit so the system proxy is restored first.
            exit_on_close_request: false,
            ..Default::default()
        })
        .theme(|state: &Dashboard| ui::theme(state.dark()))
        .subscription(|state| iced::Subscription::batch([
            window_controls(), state.document_controls(),
            iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
        ]))
        .run_with(move || {
            let proxy_backend = system_proxy::Backend::detect(&system_proxy::SystemRunner);
            let (proxy, proxy_note) = startup_proxy(proxy_backend, recovered);
            let mut state = Dashboard {
                sample: runtime.snapshot_v2_typed(false),
                requests: requests::State::default(),
                runtime,
                listener,
                source,
                config,
                runtime_fields: false,
                preference: desktop::Preference::load(),
                preference_note: "",
                dns_draft: None,
                dns_key: None,
                settings,
                dns_note: "",
                query: DnsQuery::default(),
                dns_lab: None,
                tun_capture: tun_capture::Form::default(),
                pin_note: if pins.blocked() { pins::INVALID } else { "" },
                pins,
                pin_confirm: None,
                pending_selection: None,
                preview: None,
                sync: sync::Form::new(path.is_none() && managed.is_none()),
                managed,
                feeds: feeds::State::default(),
                conversion: None,
                health: health::State::default(),
                network_section: network::Section::Takeover,
                certificate: certificate::Manager::default(),
                draft: None,
                rewrite: SessionRewrite::default(),
                starting: false,
                search: String::new(),
                sort: false,
                expanded_group: None,
                appearance: if dark {
                    Appearance::Dark
                } else {
                    Appearance::load()
                },
                system_dark: false,
                appearance_note: "",
                tray: desktop::Tray::start(),
                ticks: 0,
                page: Page::Status,
                viewport: size,
                rule_offset: 0,
                rule_filter: None,
                traffic_week: false,
                traffic_period: None,
                traffic_hover: None,
                node_filter: hub::NodeFilter::All,
                diagnostic_note: String::new(),
                live_search: String::new(),
                live_route: requests::Route::All,
                trace_node: None,
                disconnect_confirm: false,
                fallback: false,
                node_view: hub::NodeView::Grid,
                selected_node: None,
                path: path
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                path_kind: Kind::File,
                target: String::new(),
                trace: String::new(),
                doctor: String::new(),
                checking: false,
                profile_report: String::new(),
                reading: false,
                manual: None,
                mode_note: "",
                mode_undo: None,
                pending_mode: None,
                service_state: "等待查询".into(),
                service_busy: false,
                service_starting: false,
                proxy_backend,
                proxy,
                proxy_check: None,
                handoff: TunHandoff::Idle,
                proxy_confirm: false,
                tun_confirm: false,
                tun: None,
                reservation: None,
                takeover_inbox: desktop::TakeoverInbox::bind(),
                proxy_note,
            };
            state.publish_takeover();
            (
                state,
                Task::perform(desktop::system_dark(), Message::SystemDark),
            )
        })
}

impl Dashboard {
    fn dark(&self) -> bool {
        self.appearance == Appearance::Dark
            || self.appearance == Appearance::System && self.system_dark
    }

    fn takeover_scope(&self) -> &'static str {
        match self.handoff {
            TunHandoff::Waiting(..) => "正在退出增强模式",
            TunHandoff::Unconfirmed => "增强模式退出未确认",
            TunHandoff::Idle => self.proxy.scope(self.listener_running(), self.tun.as_ref().map(|_| self.sample.takeover.tun_active)),
        }
    }

    fn guard_reading(&self) -> Option<RuntimeGuard> {
        if !self.handoff.idle() || self.proxy == ProxyLease::Unconfirmed || self.starting {
            return Some(RuntimeGuard::Unknown);
        }
        observed_guard(&self.sample.takeover, self.listener_running(), self.tun.is_some())
    }

    fn guard_label(&self) -> &'static str {
        self.guard_reading().map_or("内核未连接", RuntimeGuard::label)
    }

    fn tun_status(&self) -> &'static str {
        match self.handoff {
            TunHandoff::Waiting(..) => "退出中",
            TunHandoff::Unconfirmed => "退出未确认",
            TunHandoff::Idle if self.tun.is_some() && !self.sample.takeover.tun_active => "连接中",
            TunHandoff::Idle => enabled(self.sample.takeover.tun_active),
        }
    }

    fn can_request_proxy(&self) -> bool {
        self.proxy == ProxyLease::Off && !self.proxy_confirm && !self.tun_confirm && !self.disconnect_confirm
            && (self.tun.is_none() || self.sample.takeover.tun_active)
            && self.can_start() && self.proxy_backend.is_supported() && self.listener_port().is_some()
    }

    fn can_request_tun(&self) -> bool {
        self.proxy != ProxyLease::Unconfirmed && !self.proxy_confirm && !self.tun_confirm && !self.disconnect_confirm
            && self.tun.is_none() && self.can_start() && self.listener_running()
    }

    fn can_return_local(&self) -> bool {
        self.proxy != ProxyLease::Off || self.tun.is_some()
            || matches!(self.handoff, TunHandoff::Unconfirmed | TunHandoff::Waiting(AfterTun::Proxy(..) | AfterTun::Disconnect, _))
    }

    /// Tell the runtime which takeover the host offers and which is active, so the
    /// contract snapshot and the overview show the real mode.
    fn publish_takeover(&mut self) {
        self.runtime
            .set_host_capabilities(tun_client::installed(), self.proxy_backend.is_supported(),
                self.proxy == ProxyLease::Active && self.listener_port().is_some());
        if self.tun.is_none() {
            self.accept_snapshot(self.runtime.snapshot_v2_typed(false));
        }
    }

    fn listener_port(&self) -> Option<u16> {
        match &*self.listener.state.borrow() {
            Ok(Some(addr)) if addr.ip() == std::net::Ipv4Addr::LOCALHOST => Some(addr.port()),
            _ => None,
        }
    }

    fn reserve_takeover(&mut self) -> Option<system_proxy::Reservation> {
        if let Some(owner) = self.reservation.take() { return Some(owner); }
        match system_proxy::default_journal().and_then(system_proxy::Reservation::claim) {
            Ok(owner) => Some(owner),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::AlreadyExists { self.proxy = ProxyLease::Unconfirmed; }
                self.proxy_note = format!("未能接管：{e}。");
                None
            }
        }
    }

    fn enable_system_proxy(&mut self, confirmed: Option<&system_proxy::DesktopSnapshot>) {
        let Some(port) = self.listener_port() else {
            self.proxy_note = "本地端口未在监听，无法启用系统代理。".into();
            return;
        };
        let Some(mut owner) = self.reserve_takeover() else { return; };
        match owner.install(&system_proxy::SystemRunner, self.proxy_backend, port, confirmed) {
            Ok(()) => {
                self.proxy = ProxyLease::Active;
                self.reservation = Some(owner);
                self.proxy_note =
                    format!("已把系统代理指向 127.0.0.1:{port}，断开或退出时恢复原设置。");
            }
            Err(e) => {
                if owner.pending() {
                    self.reservation = Some(owner);
                    self.proxy = ProxyLease::Unconfirmed;
                    self.proxy_note = format!("启用失败：{e}。请检查系统设置，选择仅本地端口重试恢复。");
                } else {
                    self.proxy_note = format!("启用失败：{e}");
                }
            }
        }
        self.publish_takeover();
    }

    // External changes can relinquish the lease, but must not authorize
    // switching straight into another takeover on an old confirmation.
    fn drop_system_proxy(&mut self, switching_to_tun: bool) -> bool {
        if self.proxy == ProxyLease::Off { return true; }
        self.proxy_check = None;
        let result = match &mut self.reservation {
            Some(owner) => owner.restore(&system_proxy::SystemRunner),
            None => system_proxy::default_journal().and_then(|path| system_proxy::release(&system_proxy::SystemRunner, &path)),
        };
        let restored = matches!(result, Ok(system_proxy::Release::Restored));
        self.proxy = if result.is_ok() {
            if !switching_to_tun || !restored { self.reservation = None; }
            ProxyLease::Off
        } else { ProxyLease::Unconfirmed };
        self.proxy_note = match result {
            Ok(system_proxy::Release::Clean) => "未找到恢复记录，请检查桌面代理设置。".into(),
            Ok(system_proxy::Release::Skipped) => "系统代理在使用期间被修改过，已保留当前设置。".into(),
            Ok(system_proxy::Release::Restored) => "已恢复原来的系统代理设置。".into(),
            Err(e) => format!("恢复系统代理失败：{e}。请检查系统设置，选择仅本地端口重试恢复。"),
        };
        self.publish_takeover();
        restored
    }

    fn cancel_takeover(&mut self) {
        self.proxy_note = if self.proxy_confirm { "已取消系统代理请求。" } else { "已取消增强模式请求。" }.into();
        self.proxy_confirm = false;
        self.tun_confirm = false;
    }

    fn stop_tun(&mut self, target: AfterTun) {
        self.health.reset();
        self.manual = None;
        self.tun_capture = tun_capture::Form::default();
        self.expire_requests();
        self.tun_confirm = false;
        if let Some(pending) = self.pending_mode.take() { self.mode_note = pending.failed(); }
        if self.pending_selection.take().is_some() { self.pin_note = "未确认增强模式手选，未修改偏好。"; }
        if let Some(session) = self.tun.take() {
            self.pin_confirm = None;
            self.query.invalidate();
            self.handoff = TunHandoff::Waiting(target, session.release());
            self.proxy_note = "正在等待增强模式服务确认已回收路由和 DNS。".into();
            self.publish_takeover();
        }
    }

    fn can_save_mode(&self) -> bool {
        self.can_start() && !self.proxy_confirm && !self.tun_confirm && self.pending_mode.is_none()
            && (self.tun.is_none() || self.sample.takeover.tun_active)
    }

    fn send_mode(&mut self, change: ModeSwitch) {
        if self.tun.as_ref().is_some_and(|session| session.send(tun_client::Command::Mode(change.target))) {
            self.pending_mode = Some(change);
            self.mode_note = if change.saved { "模式已保存，等待增强模式回读…" }
                else { "等待临时切换结果…" };
        } else {
            self.mode_note = change.failed();
        }
    }

    fn saved_mode(&self) -> &'static str {
        self.settings.mode.map(cn_client::routing_mode_slug).unwrap_or("跟随订阅")
    }

    fn tick(&mut self) -> Task<Message> {
        self.certificate.expire();
        if self.proxy_confirm && self.listener_port().is_none() {
            self.proxy_confirm = false;
            self.proxy_note = "本地端口已断开，已取消系统代理请求。".into();
        }
        if self.proxy == ProxyLease::Active && self.listener_port().is_none() {
            self.drop_system_proxy(false);
        }
        if (self.tun.is_some() || self.tun_confirm) && !self.listener_running() {
            self.proxy_confirm = false;
            self.stop_tun(AfterTun::Local);
            if self.handoff.idle() { self.proxy_note = "本地端口已断开，增强模式已取消。".into(); }
        } else if let Some(tun) = &self.tun {
            match tun.sample() {
                Ok(Some(update)) => {
                    let sample = update.snapshot;
                    if let Some(reply) = update.mode_reply {
                        if let Some(pending) = self.pending_mode.take() {
                            self.mode_note = pending.acknowledge(&self.runtime, reply, &sample.mode);
                        }
                    }
                    if let Some(reply) = update.selection_reply {
                        if let Some((group, member)) = self.pending_selection.take() {
                            self.pin_note = if reply && pins::matches_current(&sample, &group, &member)
                                && self.runtime.select_group(&group, &member).is_ok() {
                                "临时手选已生效，未修改偏好。"
                            } else { "增强模式手选回读不一致，未同步到本地端口。" };
                        }
                    }
                    if !self.sample.takeover.tun_active {
                        self.proxy_note = "增强模式已启用。".into();
                    }
                    self.accept_snapshot(sample);
                }
                Ok(None) => (),
                Err(note) => {
                    self.proxy_confirm = false;
                    self.stop_tun(AfterTun::Local);
                    self.handoff = TunHandoff::Unconfirmed;
                    self.proxy_note = format!("{note} 选择仅本地端口检查增强模式是否已退出。");
                }
            }
        } else {
            if self.sample.takeover.proxy_listening && !self.listener_running() {
                self.health.reset();
                self.manual = None;
                self.expire_requests();
            }
            self.publish_takeover();
        }
        self.ticks = (self.ticks + 1) % 10;
        let mut jobs = Vec::new();
        if self.ticks == 1 {
            if self.proxy == ProxyLease::Active && self.proxy_check.is_none() {
                if let Some(port) = self.listener_port() {
                    let check = Arc::new(());
                    self.proxy_check = Some(check.clone());
                    let backend = self.proxy_backend;
                    jobs.push(Task::perform(async move {
                        tokio::task::spawn_blocking(move || {
                            backend.verify_listener(&system_proxy::SystemRunner, port).is_ok()
                        }).await.unwrap_or(false)
                    }, move |matches| Message::ProxyReadback(check.clone(), matches)));
                }
            }
            if self.appearance == Appearance::System {
                jobs.push(Task::perform(desktop::system_dark(), Message::SystemDark));
            }
        }
        while let Some(key) = self.takeover_inbox.as_ref().and_then(desktop::TakeoverInbox::receive)
            .or_else(|| self.tray.actions.try_recv().ok()) {
            let action = match key.as_str() {
                "quit" => return self.update(Message::Quit),
                "rule" => Some(Message::TemporaryMode(RoutingMode::Rule)),
                "direct" => Some(Message::TemporaryMode(RoutingMode::Direct)),
                "global" => Some(Message::TemporaryMode(RoutingMode::Global)),
                "save-rule" => Some(Message::EditMode(ModeEdit::Save(Some(RoutingMode::Rule)))),
                "save-global" => Some(Message::EditMode(ModeEdit::Save(Some(RoutingMode::Global)))),
                "save-direct" => Some(Message::EditMode(ModeEdit::Save(Some(RoutingMode::Direct)))),
                "save-inherit" => Some(Message::EditMode(ModeEdit::Save(None))),
                "reload-mode" => Some(Message::EditMode(ModeEdit::Reload)),
                "undo-mode" => self.mode_undo.map(Message::EditMode),
                "connect" => Some(Message::Listener(true)),
                "local-port" => Some(Message::LocalOnly),
                "disconnect" | "tun" | "system-proxy" => {
                    jobs.push(iced::window::get_latest().and_then(|id| Task::batch([
                        iced::window::minimize(id, false), iced::window::gain_focus(id),
                    ])));
                    // A tray request can open a decision, never approve it or
                    // replace another pending decision on a delayed click.
                    if self.disconnect_confirm || self.proxy_confirm || self.tun_confirm {
                        None
                    } else {
                        jobs.push(self.update(Message::Page(Page::Status)));
                        Some(match key.as_str() {
                            "disconnect" => Message::ReviewDisconnect,
                            "tun" => Message::RequestTun,
                            _ => Message::RequestProxy,
                        })
                    }
                }
                "start" => Some(Message::Service(service::Action::Start)),
                "stop" => Some(Message::Service(service::Action::Stop)),
                key => {
                    jobs.push(iced::window::get_latest().and_then(|id| {
                        Task::batch([
                            iced::window::minimize(id, false),
                            iced::window::gain_focus(id),
                        ])
                    }));
                    key.parse::<usize>().ok().and_then(|i| PAGES.get(i)).copied()
                        .or_else(|| hub::tray_routes().find(|route| route.3 == key).map(|route| route.1))
                        .map(Message::Page)
                }
            };
            if let Some(action) = action {
                jobs.push(self.update(action));
            }
        }
        // A local-only action already in the socket/tray queue must be able
        // to cancel the target even if the receipt arrived on this same tick.
        match self.handoff.poll() {
            Ok(Some(AfterTun::Proxy(port, before))) => {
                if self.can_request_proxy() && self.listener_port() == Some(port) {
                    self.enable_system_proxy(Some(&before));
                } else {
                    self.reservation = None;
                    self.proxy_note = "增强模式已退出，当前状态已变化，未启用系统代理。".into();
                }
            }
            Ok(Some(AfterTun::Disconnect)) => {
                self.reservation = None;
                self.proxy_note = "增强模式已退出。".into();
                jobs.push(self.update(Message::Listener(false)));
            }
            Ok(Some(AfterTun::Local)) => {
                self.reservation = None;
                self.proxy_note = "已确认增强模式退出。".into();
            }
            Err(()) => self.proxy_note = "未确认路由和 DNS 已回收，请检查增强模式服务，再选择仅本地端口核对。".into(),
            Ok(None) => (),
        }
        // A periodic status query must not consume the slot for a user command.
        if self.ticks == 1 && !self.service_busy {
            jobs.push(self.update(Message::Service(service::Action::Status)));
        }
        if !self.listener_running() { self.disconnect_confirm = false; }
        self.publish_tray();
        if !self.available(self.page) { jobs.push(self.update(Message::Page(self.page))); }
        if let Some(task) = self.refresh_due_feed() { jobs.push(task); }
        if self.page == Page::Capture && self.dns_lab.is_none() {
            jobs.push(self.capture_event(tun_capture::Event::Poll));
        }
        jobs.push(self.poll_network());
        if self.manual.is_some() { jobs.push(self.measure_event(measurements::Event::Poll)); }
        Task::batch(jobs)
    }
    fn publish_tray(&self) {
        let running = self.listener_running();
        let state = self.connection_state();
        let pending = self.disconnect_confirm || self.proxy_confirm || self.tun_confirm;
        let note = if self.disconnect_confirm { "断开连接待确认，请在主窗口确认或取消。" }
            else if self.proxy_confirm { "系统代理待确认，请在主窗口确认或取消。" }
            else if self.tun_confirm { "增强模式待确认，请在主窗口确认或取消。" }
            else { self.proxy_note.as_str() };
        let listener = if self.file_review_pending() { "配置待审阅".to_owned() }
            else if self.pins.blocked() { pins::INVALID.to_owned() }
            else { self.listener_label() };
        let pages: Vec<_> = hub::tray_routes().filter(|route| self.available(route.1))
            .map(|(section, _, label, key)| (section, label, key)).collect();
        let tun_available = self.tun.is_some() || tun_client::installed();
        let guard = self.guard_reading();
        self.tray.publish(serde_json::json!({
            "dark": self.dark(), "running": running, "state": state, "listener": listener,
            "can_toggle": self.handoff.idle() && !pending && !self.starting && state != "正在连接" && (running || self.can_start()),
            "scope": self.takeover_scope(), "takeover_note": note, "mode": self.sample.mode,
            "guard": guard.map_or("内核未连接", RuntimeGuard::label), "blocked": guard == Some(RuntimeGuard::Blocked),
            "offers_proxy": self.proxy_backend.is_supported() || self.proxy != ProxyLease::Off,
            "offers_tun": tun_available,
            "system-proxy": !pending && self.can_request_proxy(),
            "tun": !pending && tun_available && self.can_request_tun(),
            "local-port": !pending && self.can_return_local(),
            "preference": self.preference.map(desktop::Preference::label).unwrap_or("读取失败"),
            "saved_mode": self.saved_mode(), "mode_note": self.mode_note,
            "can_save_mode": !pending && self.can_save_mode(), "can_undo_mode": self.mode_undo.is_some(),
            "tun_session": self.tun.is_some(), "service": self.service_state,
            "can_start_service": !pending && !self.service_busy && self.tun.is_none() && self.can_start(),
            "can_stop_service": !pending && !self.service_busy,
            "pages": pages, "readings": self.tray_readings(),
        }).to_string());
    }

    fn replace_runtime(&mut self, runtime: Arc<ProxyRuntime>) {
        self.health.reset();
        self.manual = None;
        self.expire_requests();
        self.runtime = runtime;
        crate::enable_history(&self.runtime, None);
    }

    fn listener_status(&self) -> (Option<std::net::SocketAddr>, String) {
        let scope = if self.sample.takeover.tun_active { "增强模式独立统计" } else { "本地代理统计" };
        let note = daily_note(self.sample.traffic.daily.as_ref());
        match &*self.listener.state.borrow() {
            Ok(Some(addr)) => (Some(*addr), format!("{scope}{note}")),
            Ok(None) => (None, "已停止".into()),
            Err(e) => (None, format!("监听失败 · {e}")),
        }
    }

    fn listener_label(&self) -> String {
        let (address, status) = self.listener_status();
        match address {
            Some(addr) => format!("{addr} · {status}"),
            None => status,
        }
    }

    fn listener_row(&self, size: u16) -> iced::widget::Row<'static, Message> {
        let (address, status) = self.listener_status();
        let mut line = row![].spacing(4).align_y(iced::Alignment::Center);
        if let Some(addr) = address {
            line = line.push(mono(addr.to_string()).size(size)).push(text("·").size(size));
        }
        line.push(text(status).size(size))
    }
    fn edit_base(&self) -> Source {
        match &self.managed {
            Some(doc) => ("clash", doc.saved_bytes()),
            None => self.source.clone(),
        }
    }

    fn offline(&self) -> bool {
        self.handoff.idle() && self.tun.is_none() && !self.tun_confirm && !self.starting && !self.service_starting && self.proxy == ProxyLease::Off && !self.proxy_confirm
            && !self.listener_running()
    }

    fn can_start(&self) -> bool {
        self.handoff.idle() && self.proxy != ProxyLease::Unconfirmed
            && !self.pins.blocked() && self.pin_confirm.is_none() && self.pending_selection.is_none()
            && self.dns_draft.is_none() && !self.sync.choosing_preferences()
            && start_allowed(self.reading, self.draft.as_ref(), self.preview.is_some(), self.starting || self.service_starting)
    }

    fn can_edit_dns(&self) -> bool {
        self.offline() && !self.reading && self.draft.is_none() && self.preview.is_none()
            && !self.pins.blocked() && self.pin_confirm.is_none()
    }

    fn save_dns(&mut self, key: &'static str, input: Option<&'static str>) -> Task<Message> {
        self.dns_key = Some(key);
        let value = match &self.dns_draft {
            Some(draft) if draft.oversized => return Task::none(),
            Some(draft) if self.runtime_fields && draft.preview.is_none() => return Task::none(),
            Some(draft) => (!draft.inherit).then_some(draft.text.as_str()),
            None => input,
        };
        match self.settings.edited(key, value) {
            Ok(candidate) => self.replace_dns(Some(candidate)),
            Err(error) => {
                self.dns_note = error;
                Task::none()
            }
        }
    }

    fn replace_dns(&mut self, candidate: Option<dns::Settings>) -> Task<Message> {
        self.reading = true;
        self.dns_note = "正在校验本机覆写…";
        let expected = self.settings.clone();
        let source = self.source.clone();
        let pins = self.runtime.manual_selections();
        let saved = self.pins.clone();
        Task::perform(async move {
            tokio::task::spawn_blocking(move || {
                saved.check_current()?;
                match candidate {
                    Some(next) => next.save_dns(&expected, source.0, &source.1, &pins),
                    None => expected.reload_dns(source.0, &source.1, &pins),
                }
            }).await.unwrap_or(Err("校验失败，请重试。"))
        }, Message::DnsSaved)
    }

    fn can_query(&self) -> bool {
        self.handoff.idle() && !self.pins.blocked() && !self.query.pending && !self.query.name.trim().is_empty() && !self.reading
            && (self.tun.is_none() || self.sample.takeover.tun_active)
    }

    fn can_clear_cache(&self) -> bool {
        self.handoff.idle() && !self.query.pending && !self.reading && !self.pins.blocked() && self.sample.dns_cache_entries.is_some_and(|n| n > 0)
            && (self.tun.is_none() || self.sample.takeover.tun_active)
    }

    fn clear_cache(&mut self) -> Task<Message> {
        self.query.invalidate();
        let revision = self.query.revision;
        self.query.pending = true;
        let result = |ok| if ok { "已清空上游缓存，保留 Fake-IP 映射。" } else { "无法确认清空，请检查 DNS 服务。" };
        if let Some(tun) = &self.tun {
            let (tx, rx) = tokio::sync::oneshot::channel();
            if tun.send(tun_client::Command::Query(String::new(), "clear-upstreams", tx)) {
                return Task::perform(async move {
                    result(rx.await.is_ok_and(|reply| reply["upstreams_cleared"] == true)).to_owned()
                }, move |message| Message::DnsResult(revision, message));
            }
            self.query.finish(revision, "增强模式忙，请稍后重试。".into());
        } else {
            let cleared = self.runtime.dns().map(|dns| dns.clear_dns_cache()).is_some();
            self.query.finish(revision, result(cleared).into());
            self.accept_snapshot(self.runtime.snapshot_v2_typed(false));
        }
        Task::none()
    }

    fn query_dns(&mut self) -> Task<Message> {
        self.query.invalidate();
        let name = self.query.name.trim();
        if name.len() > 255 {
            self.query.result = "查询内容不能超过 255 字节。".into();
            return Task::none();
        }
        let kind = self.query.kind;
        let revision = self.query.revision;
        self.query.pending = true;
        if let Some(tun) = &self.tun {
            let (tx, rx) = tokio::sync::oneshot::channel();
            if !tun.send(tun_client::Command::Query(name.to_owned(), kind, tx)) {
                self.query.finish(revision, "增强模式忙，请稍后重试。".into());
                return Task::none();
            }
            return Task::perform(async move {
                match rx.await {
                    Ok(report) => dns::describe(&report),
                    Err(_) => "增强模式连接已中断。".into(),
                }
            }, move |result| Message::DnsResult(revision, result));
        }
        let runtime = self.runtime.clone();
        let name = name.to_owned();
        Task::perform(async move {
            dns::describe(&runtime.dns_report(&name, kind).await)
        }, move |result| Message::DnsResult(revision, result))
    }

    fn file_review_pending(&self) -> bool {
        self.draft.is_none() && self.preview.is_some()
    }

    fn can_switch_profile(&self) -> bool {
        self.offline() && !self.query.pending && self.pending_selection.is_none()
            && self.pending_mode.is_none() && self.pin_confirm.is_none() && self.dns_draft.is_none()
            && self.draft.is_none() && !self.reading
    }

    fn can_choose_file(&self) -> bool {
        self.conversion.is_none() && self.tun.is_none() && !self.tun_confirm && !self.reading
            && !self.starting && !self.service_starting && !self.proxy_confirm
            && self.draft.is_none() && self.preview.is_none() && self.dns_draft.is_none() && self.pin_confirm.is_none()
    }

    fn can_edit_pins(&self, edit: &PinEdit) -> bool {
        if self.reading || self.pin_confirm.is_some() { return false; }
        if let PinEdit::Save(group, member) = edit {
            return self.pins.persistent() && self.can_save_mode()
                && pins::matches_current(&self.sample, group, member);
        }
        if !self.offline() || self.draft.is_some() || self.dns_draft.is_some() { return false; }
        match edit {
            PinEdit::ClearPreview => self.preview.as_ref().is_some_and(|review| review.pins.blocked()),
            PinEdit::ClearCurrent => self.preview.is_none() && self.pins.has_file(),
            PinEdit::Reload => self.preview.is_none() && self.pins.persistent(),
            PinEdit::Save(..) => unreachable!(),
        }
    }

    fn update_pins(&mut self, edit: PinEdit) -> Task<Message> {
        if !self.can_edit_pins(&edit) {
            self.pin_note = "当前状态已变化，请重新核对手选。";
            return Task::none();
        }
        let (pins, source) = if matches!(edit, PinEdit::ClearPreview) {
            let review = self.preview.as_ref().unwrap();
            (review.pins.clone(), review.source.1.clone())
        } else { (self.pins.clone(), self.source.1.clone()) };
        let current = pins.scope == self.pins.scope;
        let runtime = self.runtime.clone();
        let config = self.config.clone();
        self.reading = true;
        self.pin_note = "正在核对手选…";
        Task::perform(async move {
            let request = edit.clone();
            let result = tokio::task::spawn_blocking(move || {
                if let PinEdit::Save(group, member) = request {
                    return pins.save(&runtime, &source, &group, &member);
                }
                if !current { return pins.clear(&source); }
                let mut ir = profile::parse(config.format, &config.bytes)?;
                ir.mode = runtime.routing_mode();
                let next = if matches!(request, PinEdit::Reload) {
                    Pins::review(pins.scope, &ir)?
                } else { pins.clear(&source)? };
                if let Some(saved) = next.saved() {
                    next.check_current()?;
                    dns::reload(&runtime, &ir, saved.clone())?;
                }
                Ok(next)
            }).await.unwrap_or(Err("未能确认手选，请重新读取。"));
            Message::PinsUpdated(edit, result)
        }, std::convert::identity)
    }

    fn begin_editor(&mut self, editor: Editor) -> Task<Message> {
        match editor {
            Editor::Source => self.update(Message::BeginEdit),
            Editor::Fields => self.update(Message::LoadFields(0)),
            Editor::Modules => {
                let (format, base) = self.edit_base();
                if format != "clash" { return Task::none(); }
                let scope = self.pins.scope.clone();
                self.module_task(false, move || modules::Library::load(scope, base))
            }
            Editor::Rules => {
                let (format, bytes) = self.edit_base();
                if format != "clash" { return Task::none(); }
                self.profile_report.clear();
                self.reading = true;
                Task::perform(async move {
                    tokio::task::spawn_blocking(move || RulePage::load(bytes, 0)).await
                        .unwrap_or(Err("无法读取规则列表。"))
                }, |result| Message::RuleLoaded(None, result))
            }
        }
    }

    fn module_task(&mut self, remote: bool, operation: impl FnOnce() -> Result<ModuleReply, &'static str> + Send + 'static) -> Task<Message> {
        self.profile_report.clear();
        self.reading = true;
        self.preview = None;
        Task::perform(async move {
            const FAILED: &str = "模块操作未确认，请重新读取。";
            if !remote { return tokio::task::spawn_blocking(operation).await.unwrap_or(Err(FAILED)); }
            // The synchronous downloader owns its runtime. Even a Tokio blocking
            // worker has an entered runtime, so use a plain thread for downloads.
            let (tx, rx) = tokio::sync::oneshot::channel();
            std::thread::Builder::new().spawn(move || { let _ = tx.send(operation()); }).map_err(|_| FAILED)?;
            rx.await.map_err(|_| FAILED)?
        }, Message::ModuleResult)
    }

    fn local_session(&self) -> bool {
        self.source.0 == "clash" && matches!(&*self.listener.state.borrow(), Ok(Some(addr)) if addr.ip().is_loopback())
    }

    fn refresh_session(&mut self) {
        if self.local_session() {
            self.rewrite.display(modules::SessionStatus::current(&self.runtime));
        } else {
            self.rewrite = SessionRewrite::default();
        }
    }

    fn rules_ready(&self) -> bool {
        self.offline() && !self.reading && self.pin_confirm.is_none()
            && !self.preview.as_ref().is_some_and(|review| review.pending_save)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        if self.starting && matches!(self.listener.state.has_changed(), Ok(true)) {
            self.starting = false;
        }
        // Resolve a file or sync review explicitly before switching inputs.
        if self.draft.is_none() && !self.can_choose_file()
            && matches!(&message, Message::Path(_) | Message::Sample
                | Message::BeginEdit | Message::LoadFields(_) | Message::DraftPort(_)
                | Message::DraftSetting(_, _) | Message::Review)
        {
            return Task::none();
        }
        if matches!(&message, Message::DnsOpen(_) | Message::DnsChoice(_, _) | Message::DnsReload) {
            if !self.can_edit_dns() || self.dns_draft.is_some() { return Task::none(); }
            self.dns_note = "";
            self.dns_key = None;
        }
        if matches!(&message, Message::DnsInput(_) | Message::DnsMask | Message::DnsSave | Message::DnsDiscard | Message::PreviewOverride)
            && (!self.can_edit_dns() || self.dns_draft.is_none()) { return Task::none(); }
        match message {
            Message::Tick => return self.tick(),
            Message::Focus(true) => return iced::widget::focus_previous(),
            Message::Focus(false) => return iced::widget::focus_next(),
            Message::WindowSize(size) => self.viewport = size,
            Message::DismissFallback => self.fallback = false,
            Message::ReviewDisconnect if self.page == Page::Status && !self.starting && self.listener_running()
                && self.handoff.idle() && !self.proxy_confirm && !self.tun_confirm => {
                self.disconnect_confirm = true;
            }
            Message::TrafficWeek(week) => {
                if self.traffic_week != week {
                    self.traffic_period = None;
                    self.traffic_hover = None;
                }
                self.traffic_week = week;
            }
            Message::TrafficPeriod(slot) => {
                self.traffic_period = Some(slot);
                self.traffic_hover = None;
            }
            Message::TrafficHover(slot, entered) => {
                if entered { self.traffic_hover = Some(slot); }
                else if self.traffic_hover == Some(slot) { self.traffic_hover = None; }
            }
            Message::NodeFilter(filter) => {
                self.node_filter = filter;
                return hub::inventory_top();
            }
            Message::DiagnosticExport if self.page == Page::Diagnostics => return self.export_diagnostics(),
            Message::DiagnosticSaved(note) => self.diagnostic_note = note,
            Message::LiveSearch(value) => self.live_search = value,
            Message::LiveRoute(route) => self.live_route = route,
            Message::NodeView(view) => self.node_view = view,
            Message::NodeSelect(node) => self.selected_node = Some(node),
            Message::NodeDetails(node) => {
                let navigate = self.update(Message::Page(Page::Nodes));
                self.search.clear();
                self.selected_node = Some(node);
                return navigate;
            }
            Message::RuleRequests(Some(index)) => {
                let navigate = self.update(Message::Page(Page::Connections));
                self.rule_filter = Some(index);
                self.requests.drill(index, &self.sample);
                return navigate;
            }
            Message::RuleRequests(None) => {
                self.rule_filter = None;
                return hub::top();
            }
            Message::InspectConnection(id) => {
                let navigate = self.update(Message::Page(Page::Connections));
                self.requests.show_live();
                return Task::batch([navigate, self.update(Message::Trace(Some(id)))]);
            }
            Message::RuleOffset(offset) => {
                self.rule_offset = offset;
                return hub::top();
            }
            Message::Page(destination) => {
                self.health.reset();
                self.manual = None;
                if destination == Page::Network {
                    self.network_section = if self.dns_draft.is_none() { network::Section::Takeover }
                        else if self.runtime_fields { network::Section::Sniff } else { network::Section::Dns };
                }
                self.disconnect_confirm = false;
                self.conversion = None;
                self.dns_lab = None;
                self.tun_capture = tun_capture::Form::default();
                self.fallback = !self.available(destination) || (destination == Page::Subscriptions
                    && !self.feeds.open && !self.can_choose_file());
                let destination = if self.fallback { Page::Status } else { destination };
                let page = if destination == Page::Subscriptions { Page::Profile } else { destination };
                self.rule_filter = None;
                self.live_search.clear();
                self.live_route = requests::Route::All;
                self.trace_node = None;
                if self.page != page {
                    self.node_filter = hub::NodeFilter::All;
                    self.traffic_period = None;
                    self.traffic_hover = None;
                    self.rule_offset = 0;
                    self.selected_node = None;
                    if matches!(self.page, Page::Settings | Page::Mitm) { self.certificate.leave(); }
                    if self.page == Page::Connections { self.requests.leave(); }
                    if self.page == Page::Profile {
                        self.feeds.leave();
                        self.leave_sync();
                    }
                    self.rewrite.review = None;
                    if let Some(Draft::Modules(draft)) = &mut self.draft { draft.leave_remote(); }
                    if matches!(page, Page::Profile | Page::Rewrite) && !self.reading { self.refresh_session(); }
                    self.trace.clear();
                    self.pin_confirm = None;
                    if let Some(draft) = &mut self.dns_draft { draft.masked = dns_private(draft.key); }
                }
                self.page = page;
                let work = match destination {
                    Page::Tests => { self.dns_lab = Some(dns_lab::Form::default()); Task::none() }
                    Page::Capture => self.capture_event(tun_capture::Event::Read),
                    Page::Settings if !self.service_busy => self.update(Message::Service(service::Action::Status)),
                    Page::Subscriptions if !self.feeds.open => self.feed_event(feeds::Event::Open),
                    Page::Profile if self.feeds.open => self.feed_event(feeds::Event::Close),
                    _ => Task::none(),
                };
                return Task::batch([hub::top(), work, self.poll_network()]);
            }
            Message::Certificate(event) => return self.certificate.update(event, matches!(self.page, Page::Settings | Page::Mitm)),
            Message::Requests(event) if self.page == Page::Connections => self.request_event(event),
            Message::Convert(event) if self.page == Page::Profile => return self.conversion_event(event),
            Message::TunCapture(event) => return self.capture_event(event),
            Message::DnsLab(event) if matches!(self.page, Page::Tests | Page::Capture) => {
                if matches!(&event, dns_lab::Event::Run { capture } if *capture != (self.page == Page::Capture)) {
                    return Task::none();
                }
                if let Some(form) = &mut self.dns_lab { return form.update(event); }
            }
            Message::Feeds(event) => {
                if matches!(event, feeds::Event::Focus(false)) && matches!(self.page, Page::Settings | Page::Mitm) {
                    self.certificate.leave();
                }
                return self.feed_event(event);
            }
            Message::Sync(event) => return self.sync_event(event),
            Message::Health(event) => return self.health_event(event),
            Message::NetworkReply(receipt) => return self.network_reply(receipt),
            Message::NetworkSection(section) if !self.reading && self.dns_draft.is_none() && !self.tun_confirm && !self.proxy_confirm => {
                let navigate = if self.page != Page::Network { self.update(Message::Page(Page::Network)) } else { hub::top() };
                self.health.dismiss();
                if section != network::Section::Takeover && self.runtime_fields != (section == network::Section::Sniff) {
                    self.switch_overrides();
                }
                self.network_section = section;
                return navigate;
            }
            Message::DnsName(name) if !self.query.pending => {
                self.query.name = name;
                self.query.invalidate();
            }
            Message::DnsKind(kind) if !self.query.pending => {
                self.query.kind = kind;
                self.query.invalidate();
            }
            Message::QueryDns if self.can_query() => return self.query_dns(),
            Message::ClearCache if self.page == Page::Dns && self.can_clear_cache() => return self.clear_cache(),
            Message::DnsResult(revision, result) => self.query.finish(revision, result),
            Message::Remember(choice) => {
                self.preference_note = match self.preference.and_then(|old| choice.save(old)) {
                    Ok(()) => {
                        self.preference = Ok(choice);
                        "已保存偏好，未改变当前接管方式。"
                    }
                    Err(note) => note,
                };
            }
            Message::SwitchOverrides if self.dns_draft.is_none() && !self.reading => self.switch_overrides(),
            Message::DnsOpen(key) => {
                self.dns_draft = Some(DnsDraft {
                    key, text: self.settings.editor_text(key), masked: dns_private(key), oversized: false,
                    inherit: false, preview: None,
                });
                if presets(key).is_empty() {
                    return iced::widget::text_input::focus(iced::widget::text_input::Id::new("dns-editor"));
                }
            }
            Message::PreviewOverride if self.runtime_fields => {
                let draft = self.dns_draft.as_ref().unwrap();
                if draft.oversized { return Task::none(); }
                let key = draft.key;
                self.dns_key = Some(key);
                let candidate = match self.settings.edited(key, (!draft.inherit).then_some(draft.text.as_str())) {
                    Ok(next) => next,
                    Err(error) => { self.dns_note = error; return Task::none(); }
                };
                self.reading = true;
                self.dns_note = "正在校验…";
                let source = self.source.clone();
                let pins = self.runtime.manual_selections();
                return Task::perform(async move {
                    tokio::task::spawn_blocking(move || {
                        let (config, _) = candidate.preview(source.0, &source.1, &pins)?;
                        let origin = if candidate.local(key).is_some() { "本机覆写" } else { "跟随订阅" };
                        let mut note = format!("预览 / {origin} / {}", config.readback[key]);
                        if key == "tun.mtu" {
                            note.push_str(&format!(" / 下次连接的 TUN MTU {}", config.mtu.unwrap_or(crate::tun_service::DEFAULT_MTU)));
                        }
                        if let Some(reason) = config.tun_blocker.filter(|_| key.starts_with("tun.")) {
                            note.push_str(" / ");
                            note.push_str(reason);
                        }
                        Ok(note)
                    }).await.unwrap_or(Err("校验失败，请重试。"))
                }, Message::OverridePreviewed);
            }
            Message::OverridePreviewed(result) => {
                self.reading = false;
                if let Some(draft) = &mut self.dns_draft {
                    self.dns_note = match result {
                        Ok(note) => { draft.preview = Some(note); "" }
                        Err(error) => {
                            draft.preview = None;
                            if draft.key == "allow-lan" && draft.inherit && error == dns::LAN_BLOCKED {
                                "订阅要求开放局域网访问，无法启动。原设置未变，仍为仅本机。"
                            } else { error }
                        }
                    };
                    if draft.has_editor() && presets(draft.key).is_empty() {
                        return iced::widget::text_input::focus(iced::widget::text_input::Id::new("dns-editor"));
                    }
                }
            }
            Message::DnsInput(DnsInput(text)) => {
                let draft = self.dns_draft.as_mut().unwrap();
                self.dns_note = "";
                self.dns_key = Some(draft.key);
                draft.preview = None;
                draft.oversized = text.len() > cn_client::runtime_config::SETTINGS_LIMIT;
                if draft.oversized {
                    self.dns_note = "内容超过 64 KiB，未接收。请缩短后重新输入。";
                } else {
                    draft.text = text;
                }
            }
            Message::DnsMask => {
                let draft = self.dns_draft.as_mut().unwrap();
                draft.masked = !draft.masked;
            }
            Message::DnsChoice(key, value) if self.runtime_fields => {
                self.dns_draft = Some(DnsDraft {
                    key, text: value.unwrap_or_default().to_owned(), masked: false, oversized: false,
                    inherit: value.is_none(), preview: None,
                });
                return self.update(Message::PreviewOverride);
            }
            Message::DnsChoice(key, value) => return self.save_dns(key, value),
            Message::DnsReload => {
                self.preference = desktop::Preference::load();
                self.preference_note = "";
                return self.replace_dns(None);
            }
            Message::DnsDiscard => {
                self.dns_draft = None;
                self.dns_note = "";
                self.dns_key = None;
            }
            Message::DnsSave => return self.save_dns(self.dns_draft.as_ref().unwrap().key, None),
            Message::DnsSaved(result) => {
                self.reading = false;
                match result {
                    Ok(next) => {
                        next.runtime.set_routing_mode(self.runtime.routing_mode());
                        self.query.invalidate();
                        self.replace_runtime(next.runtime);
                        self.config = next.config;
                        self.settings = next.settings;
                        self.dns_draft = None;
                        self.trace.clear();
                        self.publish_takeover();
                        self.dns_note = if self.dns_key.is_some() { "已保存并回读。" } else { "已重新读取。" };
                    }
                    Err(error) => self.dns_note = error,
                }
            }
            Message::Theme(choice) => {
                self.appearance = choice;
                self.appearance_note = if choice.save().is_err() {
                    "本次主题已应用，无法保存偏好。"
                } else {
                    ""
                };
                if choice == Appearance::System {
                    return Task::perform(desktop::system_dark(), Message::SystemDark);
                }
            }
            Message::SystemDark(dark) => self.system_dark = dark,
            Message::LocalOnly => {
                if self.proxy_confirm || self.tun_confirm {
                    self.cancel_takeover();
                }
                match self.handoff {
                    TunHandoff::Unconfirmed => {
                        self.handoff = TunHandoff::Waiting(AfterTun::Local, tun_client::check_release());
                        self.proxy_note = "正在核对增强模式是否已退出。".into();
                    }
                    TunHandoff::Waiting(..) => self.handoff.cancel_target(),
                    TunHandoff::Idle if self.tun.is_some() => self.stop_tun(AfterTun::Local),
                    TunHandoff::Idle => { self.drop_system_proxy(false); }
                }
            }
            Message::RequestTun | Message::RequestProxy if !self.handoff.idle() || self.disconnect_confirm || self.proxy_confirm || self.tun_confirm => {}
            Message::RequestTun | Message::RequestProxy if self.proxy == ProxyLease::Unconfirmed => {
                self.proxy_note = "系统代理状态未确认，请先选择仅本地端口重试恢复。".into();
            }
            Message::ConfirmTun if !self.tun_confirm => {}
            Message::RequestTun | Message::ConfirmTun if self.tun.is_none() && self.sample.capabilities.health_probes => {
                self.tun_confirm = false;
                self.proxy_note = "请先在测试页停止本地端口的定期测速。".into();
            }
            Message::RequestTun | Message::ConfirmTun if self.tun.is_none() && self.config.tun_blocker.is_some() => {
                self.tun_confirm = false;
                self.proxy_note = self.config.tun_blocker.unwrap().into();
            }
            Message::RequestTun if self.can_request_tun() => {
                if tun_client::installed() { self.health.dismiss(); self.tun_confirm = true; }
                else { self.proxy_note = "增强模式服务未安装或当前用户无权访问。".into(); }
            }
            Message::RequestTun if self.tun.is_none() => {
                self.proxy_note = "增强模式需要本地端口运行，且没有待处理的配置或测量。".into();
            }
            Message::ConfirmTun if self.tun_confirm && self.can_start() && self.listener_running() => {
                self.tun_confirm = false;
                if !tun_client::installed() {
                    self.proxy_note = "增强模式服务不可用，已保留当前接管方式。".into();
                    return Task::none();
                }
                if let Err(error) = self.pins.check_current() {
                    self.proxy_note = error.into();
                    return Task::none();
                }
                if !self.drop_system_proxy(true) { return Task::none(); }
                let Some(owner) = self.reserve_takeover() else { return Task::none(); };
                let selected = self.runtime.manual_selections().into_iter().collect();
                match tun_client::Session::connect(&self.config, self.runtime.routing_mode(), selected) {
                    Ok(session) => {
                        self.query.invalidate();
                        self.expire_requests();
                        self.tun_capture = tun_capture::Form::default();
                        self.health.reset();
                        self.manual = None;
                        self.runtime.revoke_measurements();
                        self.tun = Some(session);
                        self.reservation = Some(owner);
                        self.trace.clear();
                        self.proxy_note = "正在等待增强模式服务就绪…".into();
                    }
                    Err(_) => self.proxy_note = "无法连接增强模式服务。".into(),
                }
            }
            Message::Listener(enable) if self.handoff.idle() && !self.starting && enable != self.listener_running() && (!enable || self.can_start()) => {
                self.disconnect_confirm = false;
                self.health.reset();
                if !enable {
                    self.stop_tun(AfterTun::Disconnect);
                    self.proxy_confirm = false;
                    if !self.handoff.idle() { return Task::none(); }
                    // Never leave the desktop pointing at a closed port.
                    self.drop_system_proxy(false);
                    if self.proxy != ProxyLease::Off { return Task::none(); }
                }
                if enable {
                    if let Err(error) = self.pins.check_current() {
                        self.pin_note = error;
                        return self.update(Message::Page(Page::Routing));
                    }
                    self.rewrite = SessionRewrite::default();
                    self.expire_requests();
                    self.listener.state.mark_unchanged();
                    self.starting = self.listener.commands.try_send(Some((self.runtime.clone(), self.config.port))).is_ok();
                } else {
                    self.rewrite = SessionRewrite::default();
                    self.listener.state.mark_unchanged();
                    if self.listener_running() && self.listener.commands.try_send(None).is_ok() {
                        self.starting = true;
                    }
                }
            }
            Message::Doctor if !self.checking && !self.path.is_empty() => {
                self.checking = true;
                let path = PathBuf::from(&self.path);
                return Task::perform(
                    async move {
                        let mut cmd = tokio::process::Command::new("cn");
                        cmd.args(["doctor", "--format", profile::format(&path), "--profile"])
                            .arg(path)
                            .kill_on_drop(true);
                        match tokio::time::timeout(Duration::from_secs(30), cmd.output()).await {
                            Ok(Ok(out)) if out.status.success() => {
                                String::from_utf8_lossy(&out.stdout[..out.stdout.len().min(16384)])
                                    .into_owned()
                            }
                            Ok(Ok(out)) => format!("cn doctor 返回 {}", out.status),
                            Ok(Err(e)) => format!("无法启动 cn doctor · {e}"),
                            Err(_) => "cn doctor 超时".into(),
                        }
                    },
                    Message::DoctorDone,
                );
            }
            Message::DoctorDone(report) => {
                self.checking = false;
                self.doctor = report;
            }
            Message::Search(query) => {
                self.search = query;
                if self.page == Page::Nodes { return hub::inventory_top(); }
            }
            Message::Sort => {
                self.sort = !self.sort;
                if self.page == Page::Nodes { return hub::inventory_top(); }
            }
            Message::TemporaryMode(mode) => {
                if self.can_save_mode() {
                    self.send_mode(ModeSwitch { target: mode, saved: false });
                }
            }
            Message::EditMode(edit) => {
                if !self.can_save_mode() {
                    if !self.reading && self.pending_mode.is_none() {
                        self.mode_note = "请先完成当前操作或处理设置草稿。";
                    }
                    return Task::none();
                }
                self.reading = true;
                self.mode_note = match edit {
                    ModeEdit::Save(_) => "正在保存路由模式…",
                    ModeEdit::Reload => "正在重新读取路由模式…",
                };
                let expected = self.settings.clone();
                let source = self.source.clone();
                let enhanced = self.tun.is_some();
                return Task::perform(async move {
                    tokio::task::spawn_blocking(move || match edit {
                        ModeEdit::Save(mode) => {
                            let mut next = expected.clone();
                            next.mode = mode;
                            next.save(&expected, source.0, &source.1)
                        }
                        ModeEdit::Reload => expected.reload_mode(source.0, &source.1),
                    }).await.unwrap_or(Err("未能确认路由模式，运行配置未切换。"))
                }, move |result| Message::ModeSaved(edit, enhanced, result));
            }
            Message::ModeSaved(edit, enhanced, result) => {
                self.reading = false;
                match result {
                    Err(error) => self.mode_note = error,
                    Ok(next) => {
                        let target = next.runtime.routing_mode();
                        if matches!(edit, ModeEdit::Reload) && next.settings != self.settings {
                            self.mode_undo = None;
                        } else if self.settings.mode != next.settings.mode {
                            self.mode_undo = Some(ModeEdit::Save(self.settings.mode));
                        }
                        self.config = next.config;
                        self.settings = next.settings;
                        if enhanced {
                            // Disconnect during disk I/O must not silently redirect the change to local mode.
                            self.send_mode(ModeSwitch { target, saved: true });
                        } else {
                            let previous = self.runtime.routing_mode();
                            self.runtime.set_routing_mode(target);
                            self.accept_snapshot(self.runtime.snapshot_v2_typed(false));
                            self.mode_note = if self.sample.mode == cn_client::routing_mode_slug(target)
                                && self.runtime.routing_mode() == target {
                                "已保存，本地路由模式已生效。"
                            } else {
                                self.runtime.set_routing_mode(previous);
                                self.accept_snapshot(self.runtime.snapshot_v2_typed(false));
                                "已保存，本地回读不一致。请重新读取或撤销。"
                            };
                        }
                    }
                }
            }
            Message::EditPins(edit) if self.can_edit_pins(&edit) => {
                self.pin_note = "";
                self.pin_confirm = Some(edit);
            }
            Message::CancelPins => self.pin_confirm = None,
            Message::ConfirmPins => {
                if let Some(edit) = self.pin_confirm.take() { return self.update_pins(edit); }
            }
            Message::PinsUpdated(edit, result) => {
                self.reading = false;
                match result {
                    Err(error) => self.pin_note = error,
                    Ok(next) => {
                        self.pin_note = match &edit {
                            PinEdit::Save(group, member) => {
                                if pins::matches_current(&self.sample, group, member) {
                                    "已保存并核对当前组，其他组不变。"
                                } else { "手选已保存，当前运行成员不一致。" }
                            }
                            PinEdit::ClearCurrent => "已清除此来源的手选，已恢复默认策略。",
                            PinEdit::ClearPreview => "已清除预览来源的手选，配置仍待确认。",
                            PinEdit::Reload if next.blocked() => pins::INVALID,
                            PinEdit::Reload => "已重新读取并应用此来源的手选。",
                        };
                        if matches!(edit, PinEdit::ClearPreview) {
                            if let Some(review) = &mut self.preview { review.pins = next.clone(); }
                        }
                        if next.scope == self.pins.scope {
                            self.pins = next;
                            if !matches!(edit, PinEdit::Save(..)) {
                                self.query.invalidate();
                                self.trace.clear();
                            }
                            if self.tun.is_none() { self.publish_takeover(); }
                        }
                    }
                }
            }
            Message::ToggleGroup(group) => {
                self.expanded_group =
                    (self.expanded_group.as_deref() != Some(group.as_str())).then_some(group);
            }
            Message::Select(group, member) if self.can_save_mode() => {
                if let Some(session) = &self.tun {
                    if session.send(tun_client::Command::Select(group.clone(), member.clone())) {
                        self.pending_selection = Some((group, member));
                        self.pin_note = "等待增强模式确认手选…";
                        self.expanded_group = None;
                    } else { self.pin_note = "增强模式正忙。"; }
                    return Task::none();
                }
                self.pin_note = match self.runtime.select_group(&group, &member) {
                    Ok(()) => {
                        self.expanded_group = None;
                        "临时手选已生效，未修改偏好。"
                    }
                    Err(_) => "无法切换到此成员。",
                };
                self.accept_snapshot(self.runtime.snapshot_v2_typed(false));
            }
            Message::Target(target) => self.target = target,
            Message::Trace(id) => {
                if let Some(id) = id {
                    // Never replay an established connection against today's policy.
                    let connection = self.sample.connections.iter().find(|c| c.id == id);
                    self.trace_node = connection.and_then(|c| c.chains.first()).cloned();
                    self.trace = connection.map(requests::live_detail)
                        .unwrap_or_else(|| "连接已结束，无法读取发生时的路由。".into());
                    return Task::none();
                }
                let report = self.runtime.trace_live_typed(
                    &self.target,
                    self.target.parse().ok(),
                    None,
                    Some("tcp"),
                    None,
                    id,
                );
                self.trace_node = report.outbound_chain.first().map(|hop| hop.node.clone());
                self.trace = hub::route_explanation(&report);
            }
            Message::OpenEditor(editor) if self.can_choose_file() && self.offline() => {
                if let Some(document) = self.managed.clone() {
                    self.reading = true;
                    return Task::perform(async move {
                        tokio::task::spawn_blocking(move || document.refreshed()).await
                            .unwrap_or(Err("读取托管配置失败。"))
                    }, move |result| Message::EditorRefreshed(editor, result));
                }
                return self.begin_editor(editor);
            }
            Message::EditorRefreshed(editor, result) => {
                self.reading = false;
                if !self.can_choose_file() || !self.offline() { return Task::none(); }
                match result {
                    Ok(document) => {
                        self.managed = Some(document);
                        return self.begin_editor(editor);
                    }
                    Err(error) => self.profile_report = error.into(),
                }
            }
            Message::SessionRefresh if self.local_session() && !self.reading => self.refresh_session(),
            Message::SessionReview if self.local_session() && self.can_choose_file() && matches!(self.page, Page::Profile | Page::Rewrite) => {
                self.refresh_session();
                let Some(status) = &self.rewrite.status else { return Task::none(); };
                let generation = status.generation;
                let scope = self.pins.scope.clone();
                let source = self.source.1.clone();
                self.reading = true;
                self.rewrite.review = None;
                self.rewrite.note = "正在检查当前来源的已启用模块…";
                return Task::perform(async move {
                    tokio::task::spawn_blocking(move || modules::SessionReview::prepare(scope, source, generation))
                        .await.unwrap_or(Err("无法审阅本地重写。"))
                }, Message::SessionReviewed);
            }
            Message::SessionReviewed(result) => {
                self.reading = false;
                self.refresh_session();
                if matches!(self.page, Page::Profile | Page::Rewrite) && self.local_session() && self.can_choose_file() {
                    match result {
                        Ok(review) if self.rewrite.status.as_ref().is_some_and(|s| s.generation == review.generation) => {
                            self.rewrite.review = Some(review);
                        }
                        Ok(_) => self.rewrite.note = "本地会话已变化，请重新审阅。",
                        Err(note) => self.rewrite.note = note,
                    }
                }
            }
            Message::SessionCancel => self.rewrite.review = None,
            Message::SessionConfirm(review) if self.local_session() && self.can_choose_file() && matches!(self.page, Page::Profile | Page::Rewrite)
                && self.rewrite.review.as_ref().is_some_and(|pending| Arc::ptr_eq(pending, &review)) => {
                self.rewrite.review = None;
                self.rewrite.note = "正在加载本次重写…";
                self.reading = true;
                let runtime = self.runtime.clone();
                let scope = self.pins.scope.clone();
                let source = self.source.1.clone();
                return Task::perform(async move {
                    tokio::task::spawn_blocking(move || review.activate(&runtime, &scope, &source))
                        .await.unwrap_or(Err("无法确认加载结果，请刷新。"))
                }, Message::SessionActivated);
            }
            Message::SessionActivated(result) => {
                self.reading = false;
                if !self.local_session() { self.rewrite = SessionRewrite::default(); }
                else if let Err(note) = result {
                    self.refresh_session();
                    self.rewrite.note = note;
                } else { self.rewrite.display(result); }
            }
            Message::SessionRevoke(generation) if self.local_session() && !self.reading => {
                let Some(status) = self.rewrite.status.as_ref().filter(|s| s.enabled && s.generation == generation)
                    else { return Task::none(); };
                let result = status.revoke(&self.runtime);
                self.rewrite.review = None;
                if let Err(note) = result {
                    self.refresh_session();
                    self.rewrite.note = note;
                } else { self.rewrite.display(result); }
            }
            Message::RewriteInspect | Message::RewriteTest if self.rules_ready() => {
                let Some(Draft::Modules(draft)) = &mut self.draft else { return Task::none(); };
                if draft.review.is_some() || draft.remote.is_some() { return Task::none(); }
                let test = matches!(message, Message::RewriteTest);
                if test && draft.rewrite.is_none() { return Task::none(); }
                let check = draft.rewrite.get_or_insert_with(RewriteCheck::default);
                if check.pending.is_some() { return Task::none(); }
                let url = test.then(|| check.input.clone());
                let token = check.begin();
                let library = draft.library.clone();
                self.profile_report.clear();
                return Task::perform(async move {
                    let result = tokio::task::spawn_blocking(move || library.rewrite(url.as_deref())).await
                        .unwrap_or(Err("重写检查未完成，请重试。"));
                    Message::RewriteResult(token, result)
                }, std::convert::identity);
            }
            Message::RewriteInput(sync::Field(value)) if self.rules_ready() => {
                if let Some(Draft::Modules(draft)) = &mut self.draft {
                    if let Some(check) = &mut draft.rewrite { check.edit(value); }
                }
            }
            Message::RewriteResult(token, result) if self.rules_ready() => {
                if let Some(Draft::Modules(draft)) = &mut self.draft {
                    if let Some(check) = &mut draft.rewrite { check.finish(&token, result); }
                }
            }
            Message::ModuleReload if self.rules_ready() && matches!(self.draft, Some(Draft::Modules(_))) => {
                return self.begin_editor(Editor::Modules);
            }
            Message::ModuleInput(EditorInput(edit)) if self.rules_ready() => {
                if let Some(Draft::Modules(draft)) = &mut self.draft {
                    if draft.editing() {
                        draft.content.perform(edit);
                        self.profile_report.clear();
                    }
                }
            }
            Message::ModuleArguments(sync::Field(arguments)) if self.rules_ready() => {
                if let Some(Draft::Modules(draft)) = &mut self.draft {
                    if draft.editing() {
                        draft.arguments = arguments;
                        self.profile_report.clear();
                    }
                }
            }
            Message::ModuleRemote(library, change) if self.rules_ready() && self.page == Page::Profile => {
                let Some(Draft::Modules(draft)) = &mut self.draft else { return Task::none(); };
                if draft.editing() && change.remote() && Arc::ptr_eq(&library, &draft.library) {
                    draft.remote = Some(RemoteModule { change, url: String::new(), arguments: String::new() });
                    self.profile_report.clear();
                }
            }
            Message::ModuleUrl(sync::Field(url)) if self.rules_ready() => {
                let Some(Draft::Modules(draft)) = &mut self.draft else { return Task::none(); };
                if let Some(form) = &mut draft.remote {
                    if url.len() > modules::URL_LIMIT {
                        form.url.clear();
                        self.profile_report = modules::REMOTE_URL_ERROR.into();
                    } else {
                        form.url = url;
                        self.profile_report.clear();
                    }
                }
            }
            Message::ModuleRemoteArguments(sync::Field(arguments)) if self.rules_ready() => {
                let Some(Draft::Modules(draft)) = &mut self.draft else { return Task::none(); };
                if let Some(form) = &mut draft.remote {
                    form.arguments = arguments;
                    self.profile_report.clear();
                }
            }
            Message::ModulePreview(library, change) if self.rules_ready() && self.page == Page::Profile => {
                let Some(Draft::Modules(draft)) = &self.draft else { return Task::none(); };
                if draft.review.is_some() || draft.rewrite.is_some() || !Arc::ptr_eq(&library, &draft.library) { return Task::none(); }
                let raw = match &draft.remote {
                    Some(form) if form.change == change => change.raw(&form.url, &form.arguments),
                    None if matches!(change, ModuleChange::Add | ModuleChange::Update(_)) => {
                        change.raw(&draft.content.text(), &draft.arguments)
                    }
                    None if !change.remote() => change.raw("", ""),
                    _ => return Task::none(),
                };
                match raw {
                    Ok(raw) => return self.module_task(change.remote(), move || library.preview(change, raw)),
                    Err(note) => self.profile_report = note.into(),
                }
            }
            Message::ModuleConfirm(review) if self.rules_ready() && self.page == Page::Profile => {
                if review.library.scope != self.pins.scope || !Arc::ptr_eq(&review.library.base, &self.edit_base().1) {
                    self.profile_report = "配置来源已变化，请关闭模块库并重新预览。".into();
                    return Task::none();
                }
                if let Some(Draft::Modules(draft)) = &self.draft {
                    if draft.candidate.is_none() && draft.review.as_ref().is_some_and(|r| Arc::ptr_eq(r, &review)) {
                        return self.module_task(review.change.remote(), move || review.confirm());
                    }
                }
            }
            Message::ModuleCancel if self.rules_ready() => {
                if let Some(Draft::Modules(draft)) = &mut self.draft {
                    draft.candidate = None;
                    draft.review = None;
                    draft.rewrite = None;
                    draft.remote = None;
                    self.preview = None;
                    self.profile_report.clear();
                }
            }
            Message::ModuleResult(result) => {
                self.reading = false;
                match result {
                    Ok(ModuleReply::Listed(library)) => {
                        if self.draft.is_some() { self.profile_report = "已重新读取模块库，当前会话未改变。".into(); }
                        self.draft = Some(Draft::Modules(ModuleDraft {
                            library, content: text_editor::Content::new(), arguments: String::new(),
                            review: None, candidate: None, rewrite: None, remote: None,
                        }));
                    }
                    Ok(ModuleReply::Reviewed(review)) => {
                        if let Some(Draft::Modules(draft)) = &mut self.draft { draft.install_review(review); }
                    }
                    Ok(ModuleReply::Rendered(review, bytes)) => {
                        if let Some(Draft::Modules(draft)) = &mut self.draft {
                            if draft.review.as_ref().is_some_and(|r| Arc::ptr_eq(r, &review)) {
                                draft.candidate = Some(bytes);
                                self.profile_report = "离线候选已生成，尚未应用。".into();
                            }
                        }
                    }
                    Err(note) => {
                        if let Some(Draft::Modules(draft)) = &mut self.draft {
                            if draft.review.is_some() { draft.leave_remote(); }
                        }
                        self.profile_report = note.into();
                    }
                }
            }
            Message::RuleLoaded(version, result) => {
                self.reading = false;
                if !self.rules_ready() { return Task::none(); }
                let outcome = match (version, self.draft.as_mut()) {
                    (Some(version), Some(Draft::Rules(draft))) => draft.install(&version, result),
                    (None, None) => result.map(|(page, index)| {
                        self.draft = Some(Draft::Rules(RuleDraft::new(page, index)));
                    }),
                    _ => Err(RULE_STALE),
                };
                if let Err(error) = outcome { self.profile_report = error.into(); }
            }
            Message::RuleInput(version, sync::Field(text)) if self.rules_ready() => {
                let Some(Draft::Rules(draft)) = &mut self.draft else { return Task::none(); };
                if !Arc::ptr_eq(&draft.version, &version) { return Task::none(); }
                self.preview = None;
                self.profile_report.clear();
                if text.len() > 1024 {
                    draft.input.clear();
                    self.profile_report = "规则不能超过 1024 字节。".into();
                } else { draft.input = text; }
            }
            Message::Rule(version, change) if self.rules_ready() => {
                let Some(Draft::Rules(draft)) = &mut self.draft else { return Task::none(); };
                if !Arc::ptr_eq(&draft.version, &version) { return Task::none(); }
                self.preview = None;
                self.profile_report.clear();
                match change {
                    RuleAction::Select(index) => {
                        if draft.page.value(index).is_some() {
                            draft.reset(draft.page.clone(), index);
                        }
                    }
                    RuleAction::Undo => draft.undo(),
                    _ => {
                        let page = draft.page.clone();
                        let index = draft.selected;
                        let input = draft.input.clone();
                        self.reading = true;
                        return Task::perform(async move {
                            tokio::task::spawn_blocking(move || page.change(index, change, &input)).await
                                .unwrap_or(Err("规则处理失败，草稿未修改。"))
                        }, move |result| Message::RuleLoaded(Some(version.clone()), result));
                    }
                }
            }
            Message::BeginEdit if !self.reading && self.offline() && self.draft.is_none() && !self.feeds.active(&self.pins) => {
                self.preview = None;
                self.profile_report.clear();
                match Draft::source(self.edit_base().1) {
                    Ok(draft) => self.draft = Some(draft),
                    Err(note) => self.profile_report = note.into(),
                }
            }
            Message::LoadFields(offset) if self.rules_ready() && self.source.0 == "clash"
                && matches!(&self.draft, None | Some(Draft::Fields { .. })) => {
                self.preview = None;
                self.profile_report.clear();
                let (_, bytes) = self.edit_base();
                self.reading = true;
                return Task::perform(async move {
                    tokio::task::spawn_blocking(move || {
                        let text = std::str::from_utf8(&bytes).map_err(|_| "只能编辑 UTF-8 配置。".to_string())?;
                        cn_ir::edit::clash_fields(text, offset).map(Arc::new)
                            .map_err(|_| "无法读取设置，请检查格式和 256 KiB 上限。".to_string())
                    }).await.unwrap_or_else(|_| Err("读取设置失败。".into()))
                }, move |result| Message::LoadedFields(offset, result));
            }
            Message::LoadedFields(offset, result) => {
                self.reading = false;
                match result {
                    Ok(page) if self.offline() && !page.fields.is_empty() => {
                        self.draft = Some(Draft::Fields { offset, page, index: 0, value: String::new(), change: None });
                    }
                    Ok(_) => self.profile_report = "当前无可编辑项。".into(),
                    Err(error) => self.profile_report = error,
                }
            }
            Message::PickField(next) if self.rules_ready() => {
                if let Some(Draft::Fields { page, index, value, change, .. }) = self.draft.as_mut() {
                    if next < page.fields.len() {
                        *index = next;
                        value.clear();
                        *change = None;
                        self.preview = None;
                        self.profile_report.clear();
                    }
                }
            }
            Message::FieldValue(sync::Field(text)) if self.rules_ready() => {
                if let Some(Draft::Fields { value, change, .. }) = self.draft.as_mut() {
                    self.preview = None;
                    self.profile_report.clear();
                    if text.len() <= 1024 {
                        *change = (!text.is_empty()).then(|| Arc::new(()));
                        *value = text;
                    } else {
                        value.clear();
                        *change = None;
                        self.profile_report = "设置值不能超过 1024 字节。".into();
                    }
                }
            }
            Message::DraftPort(port) if self.rules_ready()
                && self.source.0 == "clash" && matches!(&self.draft, None | Some(Draft::Setting { .. })) => {
                self.preview = None;
                self.profile_report.clear();
                self.draft = Some(Draft::setting("mixed-port", port));
            }
            Message::DraftSetting(key, value) if self.rules_ready()
                && self.source.0 == "clash" && matches!(&self.draft, None | Some(Draft::Setting { .. })) => {
                self.draft = Some(Draft::setting(key, value));
                self.preview = None;
                self.profile_report.clear();
                return self.update(Message::Review);
            }
            Message::Edit(token, EditorInput(action)) if self.rules_ready() => {
                if self.draft.as_mut().is_some_and(|draft| draft.edit(&token, action)) {
                    self.preview = None;
                    self.profile_report.clear();
                }
            }
            Message::RestoreDraft(token) if self.rules_ready() && self.page == Page::Profile => {
                if let Some(draft) = &mut self.draft {
                    match draft.restore(&token) {
                        Ok(true) => {
                            self.preview = None;
                            self.profile_report = "已撤销草稿修改。文件和当前会话未变。".into();
                        }
                        Ok(false) => (),
                        Err(note) => self.profile_report = note.into(),
                    }
                }
            }
            Message::RollbackManaged if self.can_rollback() => {
                let document = self.managed.clone().unwrap();
                let active = self.source.1.clone();
                self.reading = true;
                return Task::perform(async move {
                    tokio::task::spawn_blocking(move || document.rollback(active)).await
                        .unwrap_or(Err("无法确认恢复结果，请重新打开托管配置。"))
                }, Message::ManagedRestored);
            }
            Message::ManagedRestored(result) => {
                self.reading = false;
                match result {
                    Ok(document) => {
                        self.managed = Some(document);
                        self.preview = None;
                        self.draft = None;
                        self.profile_report = "托管文件已恢复到上次生效版。当前会话未变。".into();
                    }
                    Err(error) => self.profile_report = error.into(),
                }
            }
            Message::DiscardEdit if !self.reading && (self.draft.is_some() || self.preview.is_some()) => {
                self.feeds.cancel_review();
                self.sync.cancel_review();
                self.pin_confirm = None;
                self.pin_note = "";
                self.draft = None;
                self.preview = None;
                self.profile_report.clear();
            }
            Message::Path(path) if !self.reading && self.draft.is_none() => {
                self.path = path;
                self.path_kind = Kind::File;
                self.preview = None;
                self.profile_report.clear();
            }
            // The teaching sample is written to its own file and then previewed like any other
            // profile; applying it still needs the explicit "应用此预览" action.
            Message::Sample if !self.reading && self.draft.is_none() => {
                let written = Appearance::path()
                    .and_then(|p| p.parent().map(|dir| dir.join("samples")))
                    .and_then(|dir| {
                        std::fs::create_dir_all(&dir).ok()?;
                        let file = dir.join("clashnext-sample.yaml");
                        std::fs::write(&file, cn_client::sample_profile()).ok()?;
                        Some(file)
                    });
                match written {
                    Some(file) => {
                        self.path = file.to_string_lossy().into_owned();
                        self.path_kind = Kind::Sample;
                        return self.update(Message::Review);
                    }
                    None => self.profile_report = "无法写出示例配置".into(),
                }
            }
            Message::Review if !self.reading => {
                self.rewrite.review = None;
                let kind = self.path_kind;
                if self.draft.is_some() && !self.rules_ready() { return Task::none(); }
                enum Input {
                    File(PathBuf),
                    Text(Arc<Vec<u8>>),
                    Modules(Arc<modules::Review>, Arc<Vec<u8>>),
                    Setting(String, String),
                }
                self.preview = None;
                let input = match &self.draft {
                    Some(Draft::Source { initial, content, .. }) => {
                        match edit_candidate(initial, content.text()) {
                            Ok(bytes) => Input::Text(Arc::new(bytes)),
                            Err(error) => {
                                self.profile_report = error;
                                return Task::none();
                            }
                        }
                    }
                    Some(Draft::Modules(draft)) => match (&draft.review, &draft.candidate) {
                        (Some(review), Some(bytes)) => Input::Modules(review.clone(), bytes.clone()),
                        _ => return Task::none(),
                    },
                    Some(Draft::Rules(draft)) => {
                        if !draft.input.is_empty() || draft.page.bytes == self.edit_base().1 {
                            self.profile_report = "请先完成规则修改。".into();
                            return Task::none();
                        }
                        Input::Text(draft.page.bytes.clone())
                    }
                    Some(Draft::Setting { key, value, .. }) => Input::Setting((*key).into(), value.clone()),
                    Some(Draft::Fields { page, index, value, .. }) => {
                        Input::Setting(page.fields[*index].path.clone(), value.clone())
                    }
                    None => Input::File(PathBuf::from(&self.path)),
                };
                self.reading = true;
                let editing = self.draft.is_some();
                let old = self.source.clone();
                let base = if editing { self.edit_base() } else { old.clone() };
                let origin = self.pins.scope.clone();
                let target = self.target.clone();
                let settings = self.settings.clone();
                let draft_scope = if self.managed.is_some() { self.pins.scope.clone() } else { Arc::new(Scope::session()) };
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let (fmt, bytes, scope) = match input {
                                Input::Text(bytes) => (old.0, bytes, draft_scope),
                                Input::Modules(review, bytes) => {
                                    review.check(&bytes)?;
                                    ("clash", bytes, draft_scope)
                                }
                                Input::Setting(key, value) => (base.0, Arc::new(setting_candidate(&base, &key, &value)?), draft_scope),
                                Input::File(path) => {
                                    let scope = Scope::open(kind, Some(&path))?;
                                    (profile::format(&path), Arc::new(scope.read_source()?), Arc::new(scope))
                                }
                            };
                            let (config, ir) = settings.compose(fmt, &bytes)?;
                            let pins = Pins::review(scope, &ir)?;
                            let (source, report) = compare_source(&base, fmt, bytes, target)?;
                            let lan = &config.readback["allow-lan"];
                            let from = if editing { "编辑前" } else { "当前" };
                            let to = if editing { "草稿" } else { pins.scope.label.as_str() };
                            let mut text = format!("{from}：{} → {to}\n{report}\n局域网访问：{lan}\n{}", origin.label, config.summary);
                            if editing && base.1 != old.1 {
                                use std::fmt::Write;
                                let active = cn_client::v2::diff_profiles(old.0, &old.1, fmt, &source.1, &[]);
                                let active = Comparison::describe(fmt, report.estimate, active).ok_or("差异分析失败")?;
                                let _ = write!(text, "\n托管文件与当前会话不同。当前会话 → 草稿\n{active}");
                            }
                            Ok((Review { source, pins, pending_save: false }, text))
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::Preview,
                );
            }
            Message::Preview(result) => {
                self.reading = false;
                self.profile_report = match result {
                    Ok((review, report)) => {
                        self.pin_note = "";
                        self.preview = Some(review);
                        report
                    }
                    Err(e) => e,
                };
            }
            Message::Apply if !self.reading && self.pin_confirm.is_none() && !self.feeds.open && !self.sync.reviewing() => {
                if self.draft.is_some() && !self.offline() {
                    self.preview = None;
                    self.profile_report = "请断开连接并重新比较。".into();
                    return Task::none();
                }
                if let Some(review) = self.preview.clone() {
                    self.expire_requests();
                    let active = self.pins.clone();
                    self.reading = true;
                    let runtime = self.runtime.clone();
                    let managed = self.draft.as_ref().and(self.managed.clone());
                    let module_review = match &self.draft {
                        Some(Draft::Modules(draft)) => draft.review.clone(),
                        _ => None,
                    };
                    let settings = self.settings.clone();
                    return Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                let source = &review.source;
                                // Retry of an already committed file is checked by the managed revision instead.
                                if let Some(module) = module_review.filter(|_| !review.pending_save) {
                                    module.check(&source.1)?;
                                }
                                let (config, ir) = settings.compose(source.0, &source.1)?;
                                let choices = review.pins.for_review(&active, &runtime, &ir)?;
                                if let Some(document) = managed {
                                    let saved = commit_managed(&document, &runtime, source, &ir, choices)?;
                                    return Ok((review, config, Some(saved)));
                                }
                                dns::reload(&runtime, &ir, choices)?;
                                Ok((review, config, None))
                            })
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                        },
                        Message::Applied,
                    );
                }
            }
            Message::Applied(result) => {
                self.reading = false;
                self.profile_report = match result {
                    Ok((Review { source, pins, .. }, config, saved)) => {
                        let notice = match saved {
                            Some((revision, verdict)) => {
                                if let Some(document) = self.managed.as_mut() {
                                    document.advance(revision, source.1.clone());
                                }
                                match verdict {
                                    Ok(notice) => notice,
                                    Err(failure) => {
                                        if let Some(review) = self.preview.as_mut() {
                                            review.pending_save = failure == SaveFailure::Pending;
                                        }
                                        self.profile_report = format!("{}\n局域网访问：{}", failure.notice(), config.readback["allow-lan"]);
                                        return Task::none();
                                    }
                                }
                            }
                            None => {
                                self.managed = None;
                                "已应用预览的配置，仅本次会话。"
                            }
                        };
                        self.query.invalidate();
                        self.health.reset();
                        self.sync.applied(self.draft.as_ref());
                        self.source = source;
                        self.pins = pins;
                        self.refresh_session();
                        self.pin_note = "";
                        self.expanded_group = None;
                        self.manual = None;
                        self.publish_takeover();
                        self.mode_note = "";
                        let port_changed = self.config.port != config.port;
                        self.config = config;
                        self.dns_note = "";
                        self.preview = None;
                        self.draft = None;
                        if self.listener.explicit.is_none() && port_changed &&
                            matches!(&*self.listener.state.borrow(), Ok(Some(addr)) if addr.port() != self.config.port) {
                            format!("{notice} 监听端口将在重连后切换。")
                        } else { notice.into() }
                    }
                    Err(e) => e,
                };
                self.trace.clear();
            }
            Message::Measure(event) => return self.measure_event(event),
            Message::Service(service::Action::Start) if self.tun.is_some() || self.tun_confirm || !self.can_start() => {}
            Message::Service(action) if !self.service_busy => {
                self.service_starting = action == service::Action::Start;
                self.service_busy = true;
                return Task::perform(service::control(action), Message::ServiceDone);
            }
            Message::ServiceDone(result) => {
                self.service_state = result;
                self.service_busy = false;
                self.service_starting = false;
            }
            Message::RequestProxy if self.can_request_proxy() => {
                self.health.dismiss();
                self.proxy_confirm = true;
            }
            Message::RequestProxy if self.proxy == ProxyLease::Off => {
                self.proxy_note = if !self.proxy_backend.is_supported() {
                    "当前桌面不支持系统代理。"
                } else if self.listener_port().is_none() {
                    "系统代理要求监听 127.0.0.1。"
                } else {
                    "请先完成当前操作，再请求系统代理。"
                }.into();
            }
            Message::ConfirmProxy if self.proxy_confirm && self.can_start() => {
                self.proxy_confirm = false;
                if !self.can_request_proxy() {
                    self.proxy_note = "当前状态已变化，未启用系统代理。".into();
                } else if self.tun.is_some() {
                    match (self.listener_port(), self.proxy_backend.snapshot(&system_proxy::SystemRunner)) {
                        (Some(port), Ok(before)) => self.stop_tun(AfterTun::Proxy(port, before)),
                        _ => self.proxy_note = "无法核对端口或桌面代理，已保留增强模式。".into(),
                    }
                } else {
                    self.expire_requests();
                    self.enable_system_proxy(None);
                }
            }
            Message::CancelTakeover if self.disconnect_confirm => self.disconnect_confirm = false,
            Message::CancelTakeover if self.health.reviewing() => self.health.dismiss(),
            Message::CancelTakeover if self.manual.is_some() => return self.measure_event(measurements::Event::Dismiss),
            Message::CancelTakeover if self.dns_lab.is_some() => return self.update(Message::DnsLab(dns_lab::Event::Clear)),
            Message::CancelTakeover if self.page == Page::Capture => return self.capture_event(tun_capture::Event::Cancel),
            Message::CancelTakeover if self.proxy_confirm || self.tun_confirm => self.cancel_takeover(),
            Message::CancelTakeover if self.conversion.is_some() => return self.conversion_event(conversion::Event::Cancel),
            Message::ProxyReadback(check, matches) if self.proxy_check.as_ref().is_some_and(|pending| Arc::ptr_eq(pending, &check)) => {
                self.proxy_check = None;
                if !matches {
                    self.proxy = ProxyLease::Unconfirmed;
                    self.tun_confirm = false;
                    self.proxy_note = "无法确认桌面代理仍指向本地端口。请检查系统设置，选择仅本地端口重试恢复。".into();
                    self.publish_takeover();
                }
            }
            Message::Quit => {
                self.conversion = None;
                self.manual = None;
                self.dns_lab = None;
                self.tun_capture = tun_capture::Form::default();
                self.proxy_confirm = false;
                self.tun_confirm = false;
                self.drop_system_proxy(false);
                if self.proxy == ProxyLease::Off || !self.listener_running() { return iced::exit(); }
                return self.update(Message::Page(Page::Status));
            }
            _ => {}
        }
        Task::none()
    }

    fn connection_state(&self) -> &'static str {
        if self.starting && matches!(self.listener.state.has_changed(), Ok(false)) {
            return if self.listener_running() { "正在断开" } else { "正在连接" };
        }
        if self.tun.is_some() && !self.sample.takeover.tun_active { return "正在连接"; }
        match &*self.listener.state.borrow() {
            Ok(Some(_)) => "已连接",
            Ok(None) => "未连接",
            Err(_) => "连接失败",
        }
    }

    fn listener_running(&self) -> bool {
        matches!(&*self.listener.state.borrow(), Ok(Some(_)))
    }

    fn mode_controls(&self, dock: bool) -> Element<'_, Message> {
        let ready = self.can_save_mode();
        let mode = |choice| {
            let key = cn_client::routing_mode_slug(choice);
            let message = if self.tun.is_some() { Message::TemporaryMode(choice) }
                else { Message::EditMode(ModeEdit::Save(Some(choice))) };
            ui::segment(mode_label(key), self.sample.mode == key, ready.then_some(message), dock)
        };
        row![mode(RoutingMode::Rule), mode(RoutingMode::Global), mode(RoutingMode::Direct)]
        .spacing(if dock { 0 } else { 4 })
        .into()
    }

    fn pin_actions(&self, pins: &Pins, preview: bool) -> Column<'_, Message> {
        let label = &pins.scope.label;
        let mut body = column![].spacing(8);
        if !pins.persistent() {
            body = body.push(caption("会话副本 / 手选仅本次有效。"));
        } else {
            let status = match pins.saved() {
                Some(map) => format!("已保存 {} 组", map.len()),
                None => "记录失效，已暂停应用。".into(),
            };
            body = body.push(caption(format!("{label} / {status}")));
            if let Some(request) = &self.pin_confirm {
                let (prompt, confirm) = match request {
                    PinEdit::Save(group, member) => (format!("将 {group} → {member} 保存到此来源？"), "确认保存"),
                    PinEdit::Reload => ("重新读取并恢复已保存的手选？临时选择将被替换。".to_owned(), "确认恢复"),
                    PinEdit::ClearCurrent => ("清除此来源的全部手选？默认策略可能包含直连。".to_owned(), "确认清除"),
                    PinEdit::ClearPreview => ("清除预览来源的全部手选？默认策略可能包含直连。".to_owned(), "确认清除"),
                };
                body = body.push(caption(prompt)).push(row![
                    action("取消", Tone::Panel, Some(Message::CancelPins)),
                    action(confirm, Tone::Primary, Some(Message::ConfirmPins)),
                ].spacing(8));
            } else if !preview || pins.blocked() {
                let button = |name: &'static str, edit: PinEdit| {
                    action(name, Tone::Panel, self.can_edit_pins(&edit).then_some(Message::EditPins(edit)))
                };
                let controls = if preview {
                    row![button("清除预览来源手选", PinEdit::ClearPreview)]
                } else {
                    row![button("重新读取手选", PinEdit::Reload), button("清除此来源手选", PinEdit::ClearCurrent)]
                };
                body = body.push(controls.spacing(8));
                if !self.offline() { body = body.push(caption("断开连接后可恢复或清除手选。")); }
            }
        }
        if !self.pin_note.is_empty() { body = body.push(caption(self.pin_note)); }
        body
    }

    fn routing(&self) -> Column<'_, Message> {
        let s = &self.sample;
        let ready = self.can_save_mode();
        let mut groups = column![
            Page::Routing.heading("ROUTING MODE", "路由模式", 20),
            caption(format!("当前 / {}   已保存 / {}", mode_label(&s.mode), mode_label(self.saved_mode()))),
            caption(if self.tun.is_some() { "临时切换" } else { "保存并应用" }),
            self.mode_controls(false),
        ].spacing(10);
        let save = |label: &'static str, mode| action(label, Tone::Panel,
            ready.then_some(Message::EditMode(ModeEdit::Save(mode))));
        if self.tun.is_some() {
            groups = groups.push(row![
                save("保存规则", Some(RoutingMode::Rule)),
                save("保存全局", Some(RoutingMode::Global)),
                save("保存直连", Some(RoutingMode::Direct)),
            ].spacing(6));
        }
        groups = groups.push(row![
            save("跟随订阅", None),
            action("重新读取", Tone::Panel, ready.then_some(Message::EditMode(ModeEdit::Reload))),
            action("撤销", Tone::Panel, self.mode_undo.filter(|_| ready).map(Message::EditMode)),
        ].spacing(6));
        if !self.mode_note.is_empty() { groups = groups.push(caption(self.mode_note)); }
        let tools = groups.push(Page::Routing.heading("POLICY GROUPS", "策略组", 20));
        let mut groups = column![self.pin_actions(&self.pins, false)].spacing(10);
        if s.group_order.is_empty() {
            groups = groups.push(empty("加载包含策略组的配置后将在此显示组和成员。"));
        }
        for group in s.group_order.iter().filter_map(|name| s.groups.get(name)) {
            let summary = format!("{} / {} │ {} 个 → {}", group.name,
                cn_client::series::group_kind_label(&group.kind), group.all.len(), group.now);
            let expanded = self.expanded_group.as_deref() == Some(group.name.as_str());
            if group.kind != "select" {
                groups = groups.push(record(row![hub::policy_key(&group.name), text(summary).width(Length::Fill),
                    action(if expanded { "收起成员" } else { "查看成员" }, Tone::PanelChoice(expanded),
                        Some(Message::ToggleGroup(group.name.clone())))].spacing(8).align_y(iced::Alignment::Center)));
                continue;
            }
            let saved = self.pins.saved().and_then(|map| map.get(&group.name));
            let save = ready && self.pins.persistent() && saved != Some(&group.now);
            // A wrapping policy chain must not push the member action under the pane scrollbar.
            let details = column![row![hub::policy_key(&group.name), text(summary).width(Length::Fill)]
                .spacing(6).align_y(iced::Alignment::Center),
                caption(format!("已保存 / {}", saved.map_or("无", String::as_str)))].spacing(4);
            let actions = row![
                action("保存当前组", Tone::Panel, save.then(|| Message::EditPins(
                    PinEdit::Save(group.name.clone(), group.now.clone())))),
                action(if expanded { "收起成员" } else { "选择成员" }, Tone::Panel,
                    ready.then(|| Message::ToggleGroup(group.name.clone()))),
            ].spacing(8);
            groups = groups.push(record(column![details, actions].spacing(6)));
            if expanded {
                let mut members = column![caption("临时切换成员")].spacing(4);
                for member in &group.all {
                    let selected = *member == group.now;
                    let label = if selected {
                        format!("{member} / 当前")
                    } else {
                        member.clone()
                    };
                    members = members.push(action(
                        label,
                        Tone::PanelChoice(selected),
                        ready.then(|| Message::Select(group.name.clone(), member.clone())),
                    ));
                }
                groups = groups.push(container(members).padding([0, 16]));
            }
        }

        self.policy_columns(self.policy_pane("groups", tools, groups), self.measurements())
    }

    fn measurement_group(&self) -> Option<&cn_client::GroupSnapshotV2> {
        if self.page != Page::Routing { return None; }
        self.expanded_group.as_ref().and_then(|name| self.sample.groups.get(name))
    }

    // This is a current policy preview. Never use it for historical requests.
    fn member_node<'a>(&'a self, mut member: &'a str) -> Option<&'a cn_client::RuntimeNodeSnapshotV2> {
        for _ in 0..=self.sample.groups.len().min(32) {
            if let Some(node) = self.sample.nodes.get(member) { return Some(node); }
            member = self.sample.groups.get(member)?.now.as_str();
        }
        None
    }

    fn measurements(&self) -> Element<'_, Message> {
        let s = &self.sample;
        let group = self.measurement_group();
        let can_test = group.map_or(!s.nodes.is_empty(), |g| g.all.iter().any(|m| self.member_node(m).is_some()));
        let scope = if group.is_some() { measurements::Event::Group } else { measurements::Event::All };
        let mut measurements = column![
            Page::Nodes.heading("NODE MEASUREMENTS", "节点测量", 20),
            caption("选择范围后在测试页填写地址并确认，不会立即联网。"),
            row![action(if group.is_some() { "测试本组" } else { "全部测速" }, Tone::Panel,
                    can_test.then_some(Message::Measure(scope))),
                action("主动测试", Tone::Panel, Some(Message::Measure(measurements::Event::Open)))].spacing(8),
            caption("搜索节点名称或协议"),
            row![
                input("节点名称或协议", &self.search).on_input(Message::Search),
                action(
                    if self.sort {
                        "按名称排序"
                    } else {
                        "按延迟排序"
                    },
                    Tone::PanelChoice(self.sort),
                    Some(Message::Sort)
                ),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center),
        ]
        .spacing(8);
        if let Some(g) = group {
            measurements = measurements.push(title(format!("{} │ 当前 {}", g.name, g.now), 15));
        }
        let tools = measurements;
        let mut measurements = column![].spacing(8);
        let query = self.search.trim().to_lowercase();
        let mut nodes: Vec<_> = if let Some(g) = group {
            g.all.iter().map(|m| (m.as_str(), self.member_node(m))).collect()
        } else {
            s.nodes.values().map(|n| (n.name.as_str(), Some(n))).collect()
        };
        if !query.is_empty() {
            nodes.retain(|(member, node)| member.to_lowercase().contains(&query) || node.is_some_and(|node|
                node.name.to_lowercase().contains(&query) || node.protocol.to_lowercase().contains(&query)));
        }
        if self.sort {
            nodes.sort_by_key(|(_, node)| node.map_or((true, 0), hub::latency_order));
        }
        if nodes.is_empty() {
            measurements = measurements.push(empty(if s.nodes.is_empty() {
                "加载包含代理节点的配置后将在此显示节点。"
            } else {
                "没有匹配的节点，请尝试其他关键字。"
            }));
        }
        for (member, node) in nodes {
            let mut controls = column![].spacing(4);
            if let Some(g) = group {
                if g.now == member {
                    controls = controls.push(title("当前", 14));
                } else if g.kind == "select" {
                    controls = controls.push(action("选用", Tone::Panel,
                        self.can_save_mode().then(|| Message::Select(g.name.clone(), member.to_owned()))));
                }
            }
            let Some(node) = node else {
                measurements = measurements.push(record(row![title(member, 15).width(Length::Fill), controls]));
                continue;
            };
            let exit = hub::exit_label(node, s.sampled_unix_ms);
            let name = if member == node.name { std::borrow::Cow::Borrowed(member) }
                else { std::borrow::Cow::Owned(format!("{member} › {}", node.name)) };
            measurements = measurements.push(record(
                row![
                    column![
                        title(name, 15),
                        hub::node_tags(node, s.sampled_unix_ms),
                        caption(format!(
                            "握手 {} / 端到端 {} / EWMA RTT {}",
                            ms(node.handshake_rtt_ms),
                            hub::probe_reading(node),
                            ms(node.ewma_rtt_ms)
                        )),
                        hub::reliability_label(node),
                        caption(format!("出口 {exit}")),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    controls.push(action("测量", Tone::Panel, Some(Message::Measure(measurements::Event::Node(node.name.clone())))))
                        .push(action("详情", Tone::Panel, Some(Message::NodeDetails(node.name.clone())))),
                ]
                .spacing(8)
                .align_y(iced::Alignment::Center),
            ));
        }
        self.policy_pane("measurements", tools, measurements)
    }

    fn live_connections(&self) -> Column<'_, Message> {
        let mut sessions = column![
            Page::Connections.heading("ACTIVE SESSIONS", "实时连接", 20),
            caption("已有连接沿用建立时出口")
        ]
        .spacing(8);
        let mut filters = row![input("域名、规则或节点", &self.live_search).on_input(Message::LiveSearch)].spacing(6);
        for (label, route) in requests::ROUTES {
            filters = filters.push(ui::press(title(label, 13), Tone::PanelChoice(self.live_route == route),
                Some(Message::LiveRoute(route)), Length::Shrink, 38));
        }
        sessions = sessions.push(filters);
        let query = self.live_search.to_lowercase();
        let mut live = self.sample.connections.iter().filter(|c| self.live_route.matches(c, &query, self.rule_filter))
            .collect::<Vec<_>>();
        live.sort_unstable_by_key(|c| std::cmp::Reverse((c.started_unix_ms, c.id)));
        if live.is_empty() {
            sessions = sessions.push(empty("当前没有匹配的活动连接。"));
        }
        for c in live {
            sessions = sessions.push(record(
                row![
                    column![
                        mono(format!("{}:{} / {}", c.host, c.destination_port, cn_client::series::protocol_label(&c.network))).size(15),
                        row![figure(format!("#{}", c.id)).size(13),
                            ui::upload(text("↑").size(13)), ui::upload(figure(format!("{} B/s", c.upload_bps)).size(13)),
                            ui::download(text("↓").size(13)), ui::download(figure(format!("{} B/s", c.download_bps)).size(13))]
                            .spacing(8),
                        hub::live_tag(c),
                        caption(requests::route_line(c)),
                        caption(requests::outcome_line(c)),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    action("查看路由", Tone::Panel, Some(Message::Trace(Some(c.id)))),
                ]
                .spacing(8)
                .align_y(iced::Alignment::Center),
            ));
        }
        self.pair("sessions", panel(sessions), "route-details", panel(column![
                Page::Advanced.heading("ROUTE DETAILS", "路由详情", 20),
                if self.trace.is_empty() {
                    empty("选择活动连接以查看路由详情。")
                } else {
                    record(report_text(&self.trace))
                }
            ].push(self.trace_path())), self.viewport.height - 250.0)
    }

    fn draft_settings(&self) -> Element<'_, Message> {
        let ready = self.rules_ready() && !self.file_review_pending();
        let choice = |label: &'static str, key: &'static str, value: &'static str| action(label,
            Tone::PanelChoice(matches!(&self.draft, Some(Draft::Setting { key: k, value: v, .. }) if *k == key && v == value)),
            ready.then(|| Message::DraftSetting(key, value.into())));
        let port = match &self.draft {
            Some(Draft::Setting { key: "mixed-port", value, .. }) => value.as_str(),
            _ => "",
        };
        let mut field = code_input("混合端口 1–65535", port).width(190);
        if ready {
            field = field.on_input(Message::DraftPort);
        }
        let preview = (ready && !port.is_empty()).then_some(Message::Review);
        column![
            row![caption("路由模式"), choice("规则", "mode", "rule"), choice("全局", "mode", "global"),
                choice("直连", "mode", "direct")].spacing(4),
            row![field, action("预览端口", Tone::Panel, preview)].spacing(8),
            row![caption("允许局域网访问"), choice("开启", "allow-lan", "true"),
                choice("关闭", "allow-lan", "false")].spacing(4),
            row![caption("IPv6"), choice("开启", "ipv6", "true"), choice("关闭", "ipv6", "false")].spacing(4),
            row![caption("日志级别"), choice("调试", "log-level", "debug"), choice("信息", "log-level", "info"),
                choice("警告", "log-level", "warning"), choice("错误", "log-level", "error"),
                choice("静默", "log-level", "silent")].spacing(4),
        ].spacing(6).into()
    }

    fn can_rollback(&self) -> bool {
        !self.reading && self.offline() && self.pin_confirm.is_none() && self.managed.is_some()
            && self.draft.is_some() && self.preview.as_ref().is_some_and(|review| review.pending_save)
    }

    fn draft_actions(&self, compare: Option<bool>) -> iced::widget::Row<'_, Message> {
        let pending = self.preview.as_ref().is_some_and(|review| review.pending_save);
        let ready = !self.reading && self.offline() && self.pin_confirm.is_none();
        let confirm = if pending { "重试应用" } else if self.managed.is_some() { "保存并应用" } else { "确认应用" };
        let close = if pending { "保留文件并关闭" } else { "放弃编辑" };
        let mut actions = row![action(close, Tone::Panel, (!self.reading).then_some(Message::DiscardEdit))].spacing(8);
        if pending {
            actions = actions.push(action("恢复上次生效版", Tone::Panel, self.can_rollback().then_some(Message::RollbackManaged)));
        } else if let Some(valid) = compare {
            actions = actions.push(action("校验并比较", Tone::Panel, (ready && valid).then_some(Message::Review)));
        }
        actions = actions.push(action(confirm, Tone::Primary, (ready && self.preview.is_some()).then_some(Message::Apply)));
        if !pending {
            if let Some(draft @ (Draft::Source { .. } | Draft::Fields { .. } | Draft::Setting { .. })) = &self.draft {
                let label = if matches!(draft, Draft::Source { .. }) { "恢复原文" } else { "撤销输入" };
                actions = actions.push(action(label, Tone::Panel, draft.change().filter(|_| ready).cloned().map(Message::RestoreDraft)));
            }
        }
        actions
    }

    fn module_editor<'a>(&'a self, draft: &'a ModuleDraft, scope: &str) -> Column<'a, Message> {
        use ModuleChange::*;
        let ready = self.rules_ready();
        let library = &draft.library;
        if let Some(form) = &draft.remote {
            let mut url = code_input("HTTPS 地址", &form.url).secure(true);
            let mut args = code_input(r#"参数 JSON，例如 [["policy","DIRECT"]]"#, &form.arguments).secure(true);
            if ready {
                url = url.on_input(|value| Message::ModuleUrl(sync::Field(value)));
                args = args.on_input(|value| Message::ModuleRemoteArguments(sync::Field(value)));
            }
            let download = (ready && !form.url.is_empty()).then(|| Message::ModulePreview(library.clone(), form.change));
            return column![
                Page::Rewrite.heading("REMOTE MODULE", "远程模块", 20),
                caption(format!("{} │ {}", library.scope.label, form.change.label())),
                caption(modules::REMOTE_URL_ERROR), url,
                caption("完整替换参数，留空表示不设置参数。"), args,
                caption("仅下载预览，不自动更新或应用，不授权脚本和 MITM。"),
                row![action("返回模块库", Tone::Panel, ready.then_some(Message::ModuleCancel)),
                    action(if self.reading { "正在下载…" } else { "下载并预览" }, Tone::Primary, download)].spacing(8),
                report_text(&self.profile_report),
            ].spacing(10);
        }
        if let Some(check) = &draft.rewrite {
            let idle = ready && check.pending.is_none();
            let test = (idle && !check.input.is_empty()).then_some(Message::RewriteTest);
            let mut url = code_input("单个 HTTP(S) 地址，不含用户信息", &check.input).secure(true);
            if ready { url = url.on_input(|value| Message::RewriteInput(sync::Field(value))); }
            let summary = if check.pending.is_some() { "正在离线检查…" } else { check.summary.as_str() };
            return column![
                Page::Rewrite.heading("REWRITE", "重写检查", 20),
                caption(format!("{} │ 仅已保存并启用的模块 │ 顺序靠后优先", library.scope.label)),
                title("离线预览，未生效", 16),
                caption("不发送请求，不读取映射文件，不授权 HTTPS 解密。"),
                ui::with_submit(url, test.clone()),
                row![action("返回模块库", Tone::Panel, ready.then_some(Message::ModuleCancel)),
                    action("重新检查", Tone::Panel, idle.then_some(Message::RewriteInspect)),
                    action("试匹配", Tone::Primary, test)].spacing(6),
                record(text(summary).size(15)),
            ].spacing(10);
        }
        let review = draft.review.as_ref();
        let report = review.map(|r| &r.report).unwrap_or(&library.report);
        let entries = report["entries"].as_array().expect("module library entries");
        let preview = |change| ready.then(|| Message::ModulePreview(library.clone(), change));
        let remote = |change| ready.then(|| Message::ModuleRemote(library.clone(), change));
        let mut list = column![].spacing(6);
        if entries.is_empty() { list = list.push(caption("模块库为空")); }
        for (index, entry) in entries.iter().enumerate() {
            let enabled = entry["enabled"] == true;
            let digest = entry["digest"].as_str().unwrap_or_default();
            let deferred: u64 = entry["deferred"].as_object().into_iter().flat_map(|map| map.values())
                .filter_map(serde_json::Value::as_u64).sum();
            let mut item = column![
                caption(format!("{} · {} · SHA256 {:.16} · 参数 {} · 规则 {} · Hosts {}", index + 1,
                    if enabled { "开启" } else { "关闭" }, digest, entry["arguments"], entry["rules"], entry["hosts"])),
                caption(format!("重复规则 {} · Hosts 覆盖 {} · 未执行 {} · 未授权 MITM 域名 {}",
                    entry["duplicate_rule_selectors"], entry["host_overrides"], deferred, entry["mitm_hostnames"]))
            ].spacing(4);
            if let Some((host, digest)) = remote_module_identity(entry) {
                item = item.push(caption(format!("HTTPS 来源 {host} │ SHA256 {digest}")));
            }
            if review.is_none() {
                item = item.push(row![
                    action(if enabled { "停用" } else { "启用" }, Tone::PanelChoice(enabled), preview(Enable(index, !enabled))),
                    action("上移", Tone::Panel, index.checked_sub(1).and_then(|to| preview(Move(index, to)))),
                    action("下移", Tone::Panel, (index + 1 < entries.len()).then(|| preview(Move(index, index + 1))).flatten()),
                    action("替换", Tone::Panel, preview(Update(index))),
                    action("远程更新", Tone::Panel, remote(RemoteUpdate(index))),
                    action("移除", Tone::Panel, preview(Remove(index))),
                ].spacing(6));
            }
            list = list.push(record(item));
        }
        let mut body = column![
            Page::Rewrite.heading("MODULES", "本地模块", 20),
            caption(format!("{scope} · {} · 顺序靠后优先 · 仅规则和 Hosts", library.scope.label)),
        ].spacing(8);
        if let Some(pending) = review {
            body = body.push(caption(format!("审阅 / {} / {} 项", pending.change.label(), entries.len())));
            if pending.change.remote() {
                let target = match pending.change {
                    RemoteUpdate(index) => index,
                    _ => library.report["entries"].as_array().expect("module library entries").len(),
                };
                let Some(summary) = entries.get(target).and_then(|entry| remote_module_summary(target, entry)) else {
                    return body.push(caption("无法核对来源和摘要，请重新预览。"))
                        .push(action("返回模块库", Tone::Panel, ready.then_some(Message::ModuleCancel)));
                };
                body = body.push(record(text(summary).size(15)))
                    .push(caption("确认时会再次下载。来源、内容、参数、模块库或配置变化后须重新预览。保存不会改变当前会话。"));
            }
        }
        body = body.push(scrollable(list).height(if review.is_some() { 164 } else { 138 }));
        if let Some(pending) = review {
            if draft.candidate.is_some() {
                body = body.push(self.draft_actions(Some(true)));
                if ready { body = body.push(action("返回模块库", Tone::Panel, Some(Message::ModuleCancel))); }
            } else {
                let confirm = match pending.change {
                    Render => "确认生成候选",
                    RemoteAdd | RemoteUpdate(_) if self.reading => "正在重新下载…",
                    RemoteAdd | RemoteUpdate(_) => "再次下载并保存",
                    _ => "确认保存模块",
                };
                body = body.push(row![action("取消审阅", Tone::Panel, ready.then_some(Message::ModuleCancel)),
                    action(confirm, Tone::Primary, ready.then(|| Message::ModuleConfirm(pending.clone())))].spacing(8));
            }
        } else {
            let mut args = code_input(r#"参数 JSON，例如 [["policy","DIRECT"]]"#, &draft.arguments).secure(true);
            let mut source = text_editor(&draft.content).height(94).font(Font::MONOSPACE);
            if ready {
                args = args.on_input(|value| Message::ModuleArguments(sync::Field(value)));
                source = source.on_action(|edit| Message::ModuleInput(EditorInput(edit)));
            }
            body = body.push(caption("模块原文 · 导入或替换"))
                .push(source).push(args)
                .push(row![action("导入模块", Tone::Panel, preview(Add)),
                    action("远程添加", Tone::Panel, remote(RemoteAdd)),
                    action("回滚模块库", Tone::Panel, (report["can_rollback"] == true).then(|| preview(Rollback)).flatten()),
                    action("生成离线候选", Tone::Panel, preview(Render))].spacing(6))
                .push(row![action("重新读取", Tone::Panel, ready.then_some(Message::ModuleReload)),
                    action("关闭模块库", Tone::Panel, (!self.reading).then_some(Message::DiscardEdit)),
                    action("重写检查", Tone::Panel, ready.then_some(Message::RewriteInspect))].spacing(6));
        }
        body.push(report_text(&self.profile_report))
    }

    fn rule_editor<'a>(&'a self, draft: &'a RuleDraft, scope: &str) -> Column<'a, Message> {
        let ready = self.rules_ready();
        let page = &draft.page;
        let index = draft.selected;
        let selected = page.value(index);
        let empty = draft.input.is_empty();
        let send = |enabled, change| (ready && enabled).then(|| Message::Rule(draft.version.clone(), change));
        let mut list = column![].spacing(4);
        for row_index in page.offset..page.offset + page.spans.len() {
            let value = page.value(row_index).expect("validated rule range");
            list = list.push(row![action(format!("第 {} 条", row_index + 1), Tone::PanelChoice(row_index == index),
                send(empty, RuleAction::Select(row_index))), caption(value).font(Font::MONOSPACE).width(Length::Fill)]
                .spacing(8).align_y(iced::Alignment::Center));
        }
        if page.total == 0 { list = list.push(caption("暂无规则")); }
        let version = draft.version.clone();
        let mut entry = code_input("新规则，例如 DOMAIN,example.test,REJECT", &draft.input);
        if ready { entry = entry.on_input(move |value| Message::RuleInput(version.clone(), sync::Field(value))); }
        let position = if page.total == 0 { "0 / 0".into() } else { format!("{} / {}", index + 1, page.total) };
        let changed = !draft.history.is_empty() && page.bytes != self.edit_base().1;
        column![
            Page::Rules.heading("RULES", "规则列表", 20),
            row![action("上一页", Tone::Panel, send(empty && page.offset > 0, RuleAction::Page(page.offset.saturating_sub(32)))),
                action("下一页", Tone::Panel, page.next.and_then(|n| send(empty, RuleAction::Page(n)))),
                caption(format!("{position} · {scope}"))].spacing(8).align_y(iced::Alignment::Center),
            scrollable(list).height(114),
            match selected { Some(rule) => caption(rule).font(Font::MONOSPACE), None => caption("空列表") },
            row![action("上移", Tone::Panel, send(empty && index > 0, RuleAction::Move(index.saturating_sub(1)))),
                action("下移", Tone::Panel, send(empty && index + 1 < page.total, RuleAction::Move(index + 1))),
                action("删除规则", Tone::Panel, send(empty && selected.is_some(), RuleAction::Delete)),
                action("撤销修改", Tone::Panel, send(empty && !draft.history.is_empty(), RuleAction::Undo))].spacing(6),
            entry,
            row![action("前插规则", Tone::Panel, send(!empty && selected.is_some(), RuleAction::Insert)),
                action("末尾追加", Tone::Panel, send(!empty, RuleAction::Append)),
                action("替换规则", Tone::Panel, send(!empty && selected.is_some(), RuleAction::Replace))].spacing(6),
            self.draft_actions(Some(empty && changed)),
            report_text(&self.profile_report),
        ].spacing(8)
    }

    fn session_panel(&self) -> Element<'_, Message> {
        let live = &self.rewrite;
        let active = live.status.as_ref().is_some_and(|s| s.enabled);
        let state = match &live.status {
            Some(_) if active => "本次重写已启用",
            Some(_) => "本次重写未启用",
            None => "本次重写状态待刷新",
        };
        let revoke = live.status.as_ref().filter(|s| s.enabled && !self.reading)
            .map(|s| Message::SessionRevoke(s.generation));
        let mut body = column![
            Page::Rewrite.heading("SESSION REWRITE", state, 20),
            caption(format!("{} │ 仅本机 Mixed 端口的明文 HTTP/1.x", self.pins.scope.label)),
            caption("仅限自有或获授权的流量。不解密 HTTPS，不处理增强模式流量，不读取映射文件。"),
        ];
        if let Some(status) = &live.status {
            body = body.push(text(format!("运行规则 │ {}", status.counts)).size(15))
                .push(text(format!("实际命中 │ {}", status.hits)).size(15));
        }
        body = body.push(row![
            action("刷新命中数", Tone::Panel, (!self.reading).then_some(Message::SessionRefresh)),
            action("撤销本次重写", Tone::Panel, revoke),
        ].spacing(8));
        if !live.note.is_empty() { body = body.push(caption(live.note)); }
        if let Some(review) = &live.review {
            let confirm = self.can_choose_file().then(|| Message::SessionConfirm(review.clone()));
            body = body.push(record(column![
                title("待确认的快照，尚未加载", 16),
                text(review.summary.as_str()).size(15),
                caption("仅加载已保存并启用的模块，顺序靠后优先。重新加载会替换当前快照，失败则保留原计划。"),
                row![action("取消审阅", Tone::Panel, Some(Message::SessionCancel)),
                    action(if active { "确认重新加载" } else { "确认本次启用" }, Tone::Primary, confirm)].spacing(8),
            ].spacing(8)));
        } else {
            body = body.push(action(if active { "审阅重新加载" } else { "审阅本次重写" }, Tone::Panel,
                self.can_choose_file().then_some(Message::SessionReview)));
        }
        panel(body.push(caption("模块库变更不会自动加载。停止监听、切换配置或重启后需重新授权。")))
    }

    fn profile(&self) -> Column<'_, Message> {
        if let Some(form) = &self.conversion {
            return form.view(if self.feeds.open { "返回订阅" } else { "返回配置" });
        }
        if self.feeds.open { return self.feed_page(); }
        if self.sync.choosing_preferences() { return self.preference_page(); }
        if let Some(review) = self.sync_review() { return review; }
        let scope = if self.managed.is_some() { "托管配置" } else { "仅本次会话" };
        if let Some(Draft::Rules(draft)) = &self.draft { return self.rule_editor(draft, scope); }
        if let Some(Draft::Modules(draft)) = &self.draft { return self.module_editor(draft, scope); }
        if let Some(Draft::Fields { offset, page, index, value, .. }) = &self.draft {
            let ready = self.rules_ready();
            let field = &page.fields[*index];
            let options: &[&str] = match field.kind {
                "mode" => &["rule", "global", "direct"],
                "dns-mode" => &["fake-ip", "redir-host"],
                "level" => &["debug", "info", "warning", "error", "silent"],
                "bool" => &["true", "false"],
                _ => &[],
            };
            let control: Element<'_, Message> = if options.is_empty() {
                let prompt = match field.kind {
                    "port" => "端口 1–65535", "server" => "服务器地址", "member" => "成员名称",
                    _ => "规则，例如 MATCH,DIRECT",
                };
                let mut editor = if field.kind == "member" { input(prompt, value) } else { code_input(prompt, value) };
                if ready { editor = editor.on_input(|value| Message::FieldValue(sync::Field(value))); }
                editor.into()
            } else {
                let mut choices = row![].spacing(4);
                for &option in options {
                    let label = match option {
                        "true" => "开启", "false" => "关闭",
                        _ if field.kind == "mode" => mode_label(option),
                        _ if field.kind == "level" => dns::log_level_label(option),
                        "fake-ip" => "Fake-IP", "redir-host" => "Redir-Host",
                        _ => option,
                    };
                    choices = choices.push(action(label.to_owned(), Tone::PanelChoice(value == option),
                        ready.then(|| Message::FieldValue(sync::Field(option.to_owned())))));
                }
                choices.into()
            };
            let mut list = column![].spacing(4);
            for (i, item) in page.fields.iter().enumerate() {
                list = list.push(action(field_label(&item.path), Tone::PanelChoice(i == *index),
                    ready.then_some(Message::PickField(i))));
            }
            return column![
                Page::Profile.heading("PROFILE FIELDS", "配置副本 · 字段", 20),
                row![action("上一页", Tone::Panel, (ready && *offset > 0).then(|| Message::LoadFields(offset.saturating_sub(32)))),
                    caption(format!("{}–{} / {}", offset + 1, offset + page.fields.len(), page.total)),
                    action("下一页", Tone::Panel, page.next.filter(|_| ready).map(Message::LoadFields))].spacing(8),
                scrollable(list).height(160),
                caption(field_label(&field.path)), control,
                self.draft_actions(Some(!value.is_empty())),
                report_text(&self.profile_report),
            ].spacing(10);
        }
        if let Some(Draft::Setting { .. }) = &self.draft {
            return column![
                Page::Profile.heading("PROFILE SETTINGS", "配置副本 · 通用设置", 20),
                self.draft_settings(),
                self.draft_actions(None),
                caption(if self.reading { "处理中…" } else { scope }),
                report_text(&self.profile_report),
            ].spacing(12);
        }
        if let Some(Draft::Source { content, editor, change, .. }) = &self.draft {
            let mut field = text_editor(content).height(300).font(Font::MONOSPACE);
            if self.rules_ready() {
                let token = editor.clone();
                field = field.on_action(move |action| Message::Edit(token.clone(), EditorInput(action)));
            }
            return column![
                Page::Profile.heading("SOURCE", if self.managed.is_some() { "编辑托管配置" } else { "编辑本次配置副本" }, 20),
                self.draft_actions(Some(change.is_some())),
                caption(if self.reading { "处理中…".to_owned() } else { format!("UTF-8 / 256 KiB / {scope}。原文可能含密钥，请勿分享屏幕。恢复只改草稿，退出后可重连。") }),
                field,
                report_text(&self.profile_report),
            ].spacing(12);
        }
        let ready = !self.reading && !self.path.is_empty() && self.pin_confirm.is_none();
        let choose = self.can_choose_file();
        let preview = (choose && ready).then_some(Message::Review);
        column![
            panel(column![
                Page::Profile.heading("LOCAL PROFILE", "本地配置", 20),
                row![
                    action(
                        if self.feeds.active(&self.pins) { "订阅原文受保护" } else if !self.offline() { "断开后可编辑" }
                            else if self.managed.is_some() { "编辑托管配置" } else { "编辑本次配置副本" },
                        Tone::Panel,
                        (choose && self.offline() && !self.feeds.active(&self.pins)).then_some(Message::OpenEditor(Editor::Source)),
                    ),
                    action("管理订阅", Tone::Panel, choose.then_some(Message::Feeds(feeds::Event::Open))),
                    action("节点转换", Tone::Panel, choose.then_some(Message::Convert(conversion::Event::Open))),
                ].spacing(8),
                row![
                    action("模板产物", Tone::Panel, choose.then_some(Message::Convert(conversion::Event::OpenTemplate))),
                    action("完整配置转换", Tone::Panel, choose.then_some(Message::Convert(conversion::Event::OpenProfile))),
                ].spacing(8),
                column![].push_maybe((self.source.0 == "clash").then(|| {
                    let ready = choose && self.offline();
                    column![row![action("选择配置字段", Tone::Panel, ready.then_some(Message::OpenEditor(Editor::Fields))),
                        action("编辑规则列表", Tone::Panel, ready.then_some(Message::OpenEditor(Editor::Rules))),
                        action("本地模块", Tone::Panel, ready.then_some(Message::OpenEditor(Editor::Modules)))].spacing(8),
                        caption("配置副本 · 通用设置"), self.draft_settings()].spacing(4)
                })),
                caption("配置文件路径（YAML、JSON 或 CONF）"),
                ui::with_submit(
                    {
                        let field = code_input("本地配置文件", &self.path);
                        if self.can_choose_file() { field.on_input(Message::Path) } else { field }
                    },
                    preview.clone()
                ),
                caption("离线路由查询（可选域名或 IP）"),
                ui::with_submit(
                    code_input("域名或 IP", &self.target).on_input(Message::Target),
                    preview.clone()
                ),
                row![
                    action(
                        "预览配置差异",
                        if self.preview.is_some() {
                            Tone::Panel
                        } else {
                            Tone::Primary
                        },
                        preview
                    ),
                    action(
                        "打开示例配置",
                        Tone::Panel,
                        choose.then_some(Message::Sample)
                    ),
                    action(
                        "应用此预览",
                        if self.preview.is_some() {
                            Tone::Primary
                        } else {
                            Tone::Panel
                        },
                        (ready && self.preview.as_ref().is_some_and(|review| !review.pins.blocked())).then_some(Message::Apply)
                    ),
                ]
                .spacing(8),
            ]),
            panel(column![
                Page::Profile.heading("PREVIEW", "配置差异", 20),
                column![].push_maybe(self.preview.as_ref().map(|review| self.pin_actions(&review.pins, true))),
                column![].push_maybe(self.preview.as_ref().map(|_| {
                    action("保留当前配置", Tone::Panel, (!self.reading).then_some(Message::DiscardEdit))
                })),
                if self.profile_report.is_empty() {
                    empty(if self.reading {
                        "正在读取配置…"
                    } else {
                        "预览配置后将在此显示差异。"
                    })
                } else {
                    record(report_text(&self.profile_report))
                },
            ]),
            self.sync_panel(),
        ]
        .push_maybe(self.local_session().then(|| self.session_panel()))
        .spacing(12)
    }

    fn query_panel(&self) -> Element<'_, Message> {
        let query = &self.query;
        let choice = |label, kind| action(label, Tone::PanelChoice(query.kind == kind),
            (!query.pending && query.kind != kind).then_some(Message::DnsKind(kind)));
        let target = if query.kind == "reverse" { "Fake-IP 地址" } else { "域名" };
        let field = code_input(target, &query.name);
        let submit = self.can_query().then_some(Message::QueryDns);
        let t = &self.sample.takeover;
        let scope = if !self.handoff.idle() { self.takeover_scope() } else if t.tun_active { "增强模式" }
            else if self.tun.is_some() { "增强模式连接中" } else { "本地运行时" };
        panel(column![
            Page::Dns.heading("DNS / FAKE-IP", "DNS 查询与 Fake-IP", 20),
            caption(format!("{scope} / {}", self.dns_reading())),
            row![choice("A", "A"), choice("AAAA", "AAAA"), choice("Fake-IP 反查", "reverse")].spacing(8),
            row![
                ui::with_submit(if query.pending { field } else { field.on_input(Message::DnsName) }, submit.clone()),
                action("查询", Tone::Primary, submit),
            ].spacing(8),
            if query.pending { empty("正在查询…") }
            else if query.result.is_empty() { empty("查询结果将在此显示。") }
            else { record(mono(query.result.as_str())) },
            record(caption(t.fake_ip_pool.as_ref().map(|p| format!(
                "IPv4 {}/{} / IPv6 {}/{}", p.ipv4_used, p.ipv4_capacity, p.ipv6_used, p.ipv6_capacity
            )).unwrap_or_else(|| "无活动 Fake-IP 池".into()))),
        ])
    }

    fn advanced(&self) -> Column<'_, Message> {
        let mapping = self
            .runtime
            .dns()
            .and_then(|dns| match self.target.parse() {
                Ok(ip) => dns.peek_fake_ip_domain(ip),
                Err(_) => dns
                    .peek_domain_fake_ip(&self.target)
                    .map(|ip| ip.to_string()),
            });
        let trace = (!self.target.is_empty()).then_some(Message::Trace(None));
        column![
            panel(column![
                Page::Advanced.heading("ROUTE SIMULATION", "路由模拟", 20),
                caption(if self.tun.is_some() { "按窗口的本地策略模拟，不代表 TUN 实际命中。请在请求页查看连接发生时的路由。" }
                    else { "按窗口的当前策略模拟，不发送流量。实际命中请查看请求页。" }),
                caption("域名或 IP"),
                ui::with_submit(
                    code_input("域名或 IP", &self.target).on_input(Message::Target),
                    trace.clone()
                ),
                action("查询实时策略", Tone::Primary, trace),
                if self.trace.is_empty() {
                    empty("查询后将在此显示匹配的路由。")
                } else {
                    record(report_text(&self.trace))
                },
                self.trace_path(),
                record(caption(format!("本地 Fake-IP 映射 / {}", mapping.as_deref().unwrap_or("无匹配")))),
            ]),
            self.query_panel(),
            self.doctor_panel(),
        ]
        .spacing(12)
    }

    fn doctor_panel(&self) -> Element<'_, Message> {
        let check = (!self.checking && !self.path.is_empty()).then_some(Message::Doctor);
        panel(column![
                Page::Diagnostics.heading("PROFILE CHECK", "配置体检", 20),
                caption("本地配置文件路径"),
                ui::with_submit(
                    {
                        let field = code_input("本地配置文件", &self.path);
                        if self.can_choose_file() { field.on_input(Message::Path) } else { field }
                    },
                    check.clone()
                ),
                action("运行体检", Tone::Panel, check),
                if self.doctor.is_empty() {
                    empty(if self.checking {
                        "正在检查配置…"
                    } else {
                        "运行体检后将在此显示报告。"
                    })
                } else {
                    record(mono(&self.doctor))
                },
            ])
    }

    fn takeover_panel(&self) -> Element<'_, Message> {
        let busy = self.proxy_confirm || self.tun_confirm;
        let active = self.takeover_scope();
        let local = action(
            "仅本地端口",
            Tone::PanelChoice(active == "仅本地端口"),
            (self.can_return_local() && !busy).then_some(Message::LocalOnly),
        );
        let system = action(
            "系统代理",
            Tone::PanelChoice(active == "系统代理"),
            self.can_request_proxy().then_some(Message::RequestProxy),
        );
        let scope = if !self.handoff.idle() {
            active
        } else if self.proxy == ProxyLease::Unconfirmed {
            "系统代理未确认。请检查桌面设置，选择仅本地端口重试恢复。"
        } else if !self.listener_running() {
            "本地端口未在监听，当前未接管。"
        } else if self.sample.takeover.tun_active {
            "增强模式接管当前用户的 IPv4 和 IPv6。系统服务通过 IPC 代查的 DNS 不在接管范围内。"
        } else if self.proxy == ProxyLease::Active {
            "范围：遵守系统代理设置的应用经 127.0.0.1 本地端口转发；不读系统代理的程序不受影响。断开或退出时恢复原设置。"
        } else {
            "范围：只有手动指向 127.0.0.1 端口的应用，不接管整台电脑。"
        };
        let mut body = column![
            heading("TAKEOVER", "接管方式", 20),
            row![title("普通功能", 15), local, system].spacing(8).align_y(iced::Alignment::Center),
            caption(scope),
            caption("仅本地端口只转发手动指定的应用。系统代理仅影响遵守桌面设置的应用，确认后生效。"),
        ];
        if self.page != Page::Network {
            body = body.push(caption(format!("{} │ 不提供系统级断网保护。断开或退出后，系统可能直连。", self.guard_label())))
                .push(caption(format!("网络增强 │ TUN 接管 {} / {} / 偏好：{}（不自动启用）", self.tun_status(),
                    self.dns_reading(), self.preference.map(desktop::Preference::label).unwrap_or("读取失败"))));
        }
        if tun_client::installed() {
            body = body.push(action("增强模式", Tone::PanelChoice(active == "增强模式"),
                self.can_request_tun().then_some(Message::RequestTun)))
                .push(caption("增强模式（TUN）接管当前用户的 IPv4、IPv6 和直接发送的 DNS；系统服务代查不在范围内。确认后会先恢复系统代理。"));
        } else if self.page == Page::Network {
            body = body.push(caption("用户 TUN 服务未安装或当前用户无权访问。"));
        }
        if self.tun_confirm {
            body = body.push(caption(format!("将当前配置交给本机服务，MTU {}。接管当前用户的 IPv4 和 IPv6 路由，包括直发回环地址的 53 端口 DNS。通过 IPC 委托其他用户的系统服务代查的 DNS 不受接管。会先恢复系统代理原设置；失败后保留本地端口。", self.config.mtu.unwrap_or(crate::tun_service::DEFAULT_MTU))))
                .push(row![action("确认启用", Tone::Panel, Some(Message::ConfirmTun)),
                    action("取消", Tone::Panel, Some(Message::CancelTakeover))].spacing(8));
        }
        if self.proxy_confirm {
            body = body.push(caption(
                "启用后会修改当前桌面的系统代理（GNOME / KDE），把 HTTP、HTTPS、SOCKS 指向 127.0.0.1 本地端口；原设置会先记录，断开、退出或下次启动时恢复。",
            ));
            body = body.push(
                row![
                    action("确认启用", Tone::Panel, self.can_start().then_some(Message::ConfirmProxy)),
                    action("取消", Tone::Panel, Some(Message::CancelTakeover)),
                ]
                .spacing(8),
            );
        }
        if self.page == Page::Settings && !busy && self.listener_running() {
            body = body.push(action("网络增强", Tone::Panel, Some(Message::Page(Page::Network))));
        }
        if !busy && !self.proxy_note.is_empty() {
            body = body.push(caption(self.proxy_note.as_str()));
        }
        panel(body).into()
    }
    fn theme_controls(&self, dock: bool) -> Element<'_, Message> {
        let theme = |label, choice| {
            ui::segment(label, self.appearance == choice, Some(Message::Theme(choice)), dock)
        };
        row![
            theme("浅色", Appearance::Light),
            theme("深色", Appearance::Dark),
            theme("跟随系统", Appearance::System)
        ]
        .spacing(if dock { 0 } else { 4 })
        .into()
    }

    fn switch_overrides(&mut self) {
        self.runtime_fields = !self.runtime_fields;
        self.dns_key = None;
        self.dns_note = "";
    }

    fn dns_panel(&self) -> Element<'_, Message> {
        let ready = self.can_edit_dns();
        let idle = ready && self.dns_draft.is_none();
        let status = if self.pins.blocked() {
            "请先处理失效的策略组手选。"
        } else if !self.offline() {
            "断开连接后可修改。窗口不开放 DNS 端口，用户服务独立运行。"
        } else if !ready {
            "请先完成审阅或正在进行的操作。"
        } else if !idle {
            "草稿未生效。保存或放弃后可重新连接。"
        } else {
            "窗口查询使用合成配置。代理待重连，独立用户服务需重启。"
        };
        let runtime = self.runtime_fields;
        let switch = (self.dns_draft.is_none() && !self.reading).then_some(Message::SwitchOverrides);
        let tabs = if self.page == Page::Network {
            row![title(if runtime { "运行覆写" } else { "DNS 覆写" }, 18).width(Length::Fill)].align_y(iced::Alignment::Center)
        } else {
            row![action("DNS 覆写", Tone::PanelChoice(!runtime), runtime.then_some(switch.clone()).flatten()),
                action("运行覆写", Tone::PanelChoice(runtime), (!runtime).then_some(switch).flatten())]
        };
        let mut body = column![tabs.push(action("重新读取", Tone::Panel, idle.then_some(Message::DnsReload))).spacing(8),
            caption(status)];
        if runtime {
            let explicit = self.listener.explicit.map(|addr| format!(" / --listen 优先 {addr}")).unwrap_or_default();
            body = body.push(caption(format!("实际监听：{}{explicit} / 下次连接的 TUN MTU {}",
                self.listener_label(), self.config.mtu.unwrap_or(crate::tun_service::DEFAULT_MTU))))
                .push(caption("日志级别仅合成。增强模式要求三项路由开关全部开启，缺省开启；关闭任一项不影响本地端口。"))
                .push(caption(self.config.tun_blocker.unwrap_or("启用增强模式仍需本机确认和系统检查。")));
        } else {
            body = body.push(caption(self.config.summary.as_str()));
        }
        if self.dns_key.is_none() && !self.dns_note.is_empty() { body = body.push(caption(self.dns_note)); }
        let network = self.page == Page::Network;
        if network && !runtime {
            body = body.push(self.dns_toggle("dns.enable", "启用 DNS", idle))
                .push(self.dns_toggle("dns.enhanced-mode", "DNS 解析模式", idle));
        }
        for &(key, name, hint) in if runtime { RUNTIME_FIELDS } else { DNS_FIELDS } {
            if network && runtime && !key.starts_with("sniffer.") && !key.starts_with("tun.")
                && !self.dns_draft.as_ref().is_some_and(|d| d.key == key) { continue; }
            let section = match key {
                "mixed-port" => Some("普通功能 / 本地监听与日志"),
                "sniffer.enable" => Some("增强功能 / 流量嗅探与 TUN 接管"),
                "hosts" => Some("普通功能 / 本地映射与 DNS 上游"),
                "dns.nameserver-policy" => Some("增强功能 / 分域策略与 Fake-IP 地址池"),
                _ => None,
            };
            if let Some(section) = section { body = body.push(title(section, 16)); }
            let local = self.settings.local(key).is_some();
            let origin = if local { "本地覆写" } else { "跟随订阅" };
            let controls = if key == "allow-lan" {
                row![title(name, 14),
                    action("仅本机", Tone::Panel, (idle && !local).then_some(Message::DnsChoice(key, Some("false"))))]
            } else {
                row![action(format!("编辑 {name}"), Tone::Panel, idle.then_some(Message::DnsOpen(key)))]
            };
            let value = self.config.readback[key].as_str();
            let mut field = column![controls
                .push(action("跟随订阅", Tone::Panel, (idle && local).then_some(Message::DnsChoice(key, None))))
                .push(caption(format!("{origin} / {value}")).width(Length::Fill))
                .spacing(8).align_y(iced::Alignment::Center)].spacing(8);
            if let Some(draft) = self.dns_draft.as_ref().filter(|draft| draft.key == key) {
                let preview = runtime && draft.preview.is_none();
                let submit = (ready && !draft.oversized).then_some(if preview { Message::PreviewOverride } else { Message::DnsSave });
                field = field.push(caption(hint));
                if draft.has_editor() {
                    if presets(key).is_empty() {
                        let entry = code_input(hint, &draft.text).secure(draft.masked)
                            .id(iced::widget::text_input::Id::new("dns-editor"));
                        field = field.push(if ready {
                            ui::with_submit(entry.on_input(|text| Message::DnsInput(DnsInput(text))), submit.clone())
                        } else { entry });
                    } else {
                        let mut choices = row![].spacing(6);
                        for &(label, value) in presets(key) {
                            choices = choices.push(action(label, Tone::PanelChoice(draft.text == value),
                                ready.then(|| Message::DnsInput(DnsInput(value.to_owned())))));
                        }
                        field = field.push(choices);
                    }
                }
                if let Some(note) = &draft.preview { field = field.push(caption(note.as_str())); }
                let label = if preview { "校验并预览" } else if draft.inherit { "确认跟随订阅" } else { "保存覆写" };
                let mut actions = row![
                    action(label, Tone::Primary, submit),
                    action("放弃修改", Tone::Panel, ready.then_some(Message::DnsDiscard)),
                ].spacing(8);
                if !draft.inherit && dns_private(key) {
                    actions = actions.push(action(if draft.masked { "显示内容" } else { "隐藏内容" },
                        Tone::Panel, ready.then_some(Message::DnsMask)));
                }
                field = field.push(actions);
            }
            if self.dns_key == Some(key) && !self.dns_note.is_empty() { field = field.push(caption(self.dns_note)); }
            body = body.push(record(field));
        }
        if runtime { return panel(body); }
        for (key, name) in [("dns.enable", "启用 DNS"), ("dns.ipv6", "DNS AAAA"), ("ipv6", "节点 IPv6"),
            ("dns.x-clashnext-exclude-simple-hostnames", "排除单标签主机名"), ("dns.enhanced-mode", "DNS 解析模式")] {
            if key == "dns.enable" { body = body.push(title("普通功能 / DNS 与 IPv6", 16)); }
            if network && matches!(key, "dns.enable" | "dns.enhanced-mode") { continue; }
            if key == "dns.enhanced-mode" { body = body.push(title("增强功能 / DNS 解析", 16)); }
            body = body.push(self.dns_toggle(key, name, idle));
        }
        panel(body)
    }

    fn dns_toggle(&self, key: &'static str, name: &'static str, idle: bool) -> Element<'_, Message> {
        let selected = self.settings.local(key).map(|value| match value {
            serde_json::Value::Bool(true) => "true",
            serde_json::Value::Bool(false) => "false",
            other => other.as_str().unwrap_or_default(),
        });
        let choice = |label: &'static str, value: Option<&'static str>| {
            let current = value == selected;
            action(if current { format!("{label} / 已选") } else { label.to_owned() },
                Tone::PanelChoice(current), (idle && !current).then_some(Message::DnsChoice(key, value)))
        };
        let mut field = column![caption(name)].spacing(6);
        let (first, second) = if key == "dns.enhanced-mode" {
            field = field.push(caption("Fake-IP 返回映射地址，Redir-Host 返回解析地址。两者都不会切换路由模式或启用 TUN。"));
            (choice("Fake-IP", Some("fake-ip")), choice("Redir-Host", Some("redir-host")))
        } else { (choice("开启", Some("true")), choice("关闭", Some("false"))) };
        field = field.push(row![choice("跟随订阅", None), first, second].spacing(6));
        if self.dns_key == Some(key) && !self.dns_note.is_empty() { field = field.push(caption(self.dns_note)); }
        record(field)
    }

    fn preference_panel(&self) -> Element<'_, Message> {
        use desktop::Preference;
        let mut choices = row![].spacing(6);
        for choice in [Preference::Local, Preference::System, Preference::Tun] {
            let current = self.preference == Ok(choice);
            choices = choices.push(action(choice.label(), Tone::PanelChoice(current),
                (self.preference.is_ok() && !current && !self.reading).then_some(Message::Remember(choice))));
        }
        panel(column![heading("PREFERENCE", "接管偏好", 20), choices,
            caption("仅记住选择。系统代理和增强模式每次启用都需要在本机确认。"),
            caption(self.preference.err().unwrap_or(self.preference_note))])
    }

    fn service(&self) -> Column<'_, Message> {
        let control = |label, service_action| {
            action(
                label,
                Tone::Panel,
                (!self.service_busy && (service_action != service::Action::Start || self.can_start()))
                    .then_some(Message::Service(service_action)),
            )
        };
        let state = if self.service_busy {
            "正在查询…"
        } else {
            self.service_state.as_str()
        };
        column![
            panel(column![
                heading("APPEARANCE", "外观", 20),
                self.theme_controls(false),
                caption(self.appearance_note),
            ]),
            self.takeover_panel(),
            self.dns_panel(),
            self.preference_panel(),
            self.certificate.view(),
            panel(column![
                Page::Routing.heading("SAVED SELECTIONS", "策略组手选", 20),
                self.pin_actions(&self.pins, false),
                action("查看策略组", Tone::Panel, Some(Message::Page(Page::Routing))),
            ]),
            panel(column![
                heading("NETWORK LISTENER", "网络监听", 20),
                self.listener_row(15),
                caption(format!(
                    "作用域 {} / TUN {}",
                    match self.sample.takeover.network_scope.as_str() {
                        "standard" => "标准", "loopback_sandbox" => "仅限回环", other => other,
                    },
                    self.tun_status()
                )),
            ]),
            panel(column![
                heading("USER SERVICE", "用户服务", 20),
                mono("systemd --user / clashnext.service"),
                caption(state),
                row![
                    control("刷新状态", service::Action::Status),
                    control("启动服务", service::Action::Start),
                    control("停止服务", service::Action::Stop)
                ]
                .spacing(8),
                caption("用户服务有自己的监听地址与配置。此窗口只显示窗口本地核心的运行数据。"),
            ]),
        ]
        .spacing(12)
    }
}

/// Report the recovery performed before binding the listener. Do not try it a second time here.
fn startup_proxy(backend: system_proxy::Backend, recovered: std::io::Result<system_proxy::Release>) -> (ProxyLease, String) {
    let note = match recovered {
        Ok(system_proxy::Release::Restored) => "上次未正常退出，已恢复原来的系统代理设置。".into(),
        Ok(system_proxy::Release::Skipped) => {
            "上次未正常退出；期间系统代理被修改过，已保留当前设置。".into()
        }
        Err(e) => return (ProxyLease::Unconfirmed, format!("恢复上次的系统代理设置失败：{e}")),
        Ok(system_proxy::Release::Clean) if backend.is_supported() => String::new(),
        Ok(system_proxy::Release::Clean) => {
            "当前桌面不支持系统代理接管（需要 GNOME 或 KDE Plasma）。".into()
        }
    };
    (ProxyLease::Off, note)
}

#[cfg(test)]
mod source_tests {
    use super::*;

    #[test]
    fn takeover_requires_a_live_listener_and_confirmed_lease_or_worker() {
        assert_eq!(ProxyLease::Active.scope(false, None), "未接管");
        assert_eq!(ProxyLease::Off.scope(false, Some(true)), "未接管");
        assert_eq!(ProxyLease::Off.scope(true, None), "仅本地端口");
        assert_eq!(ProxyLease::Off.scope(true, Some(false)), "等待增强模式回读");
        assert_eq!(ProxyLease::Off.scope(true, Some(true)), "增强模式");
        assert_eq!(ProxyLease::Active.scope(true, None), "系统代理");
        assert_eq!(ProxyLease::Unconfirmed.scope(true, None), "系统代理未确认");
    }

    #[tokio::test]
    async fn guard_tracks_the_current_kernel_not_just_the_bound_port() {
        use cn_dataplane::{Limits, MixedServer};
        let ir = profile::parse("clash", profile::DEFAULT).unwrap();
        let runtime = ProxyRuntime::from_profile(&ir).unwrap();
        let server = MixedServer::bind_runtime(crate::listener::target(None, 0), runtime.clone(), Limits::default()).await.unwrap();
        let read = || runtime.snapshot_v2_typed(false).takeover;
        assert_eq!(observed_guard(&read(), true, false), Some(RuntimeGuard::Off));
        runtime.set_kill_switch(true);
        runtime.voluntary_disconnect();
        assert_eq!(observed_guard(&read(), true, false), Some(RuntimeGuard::Armed));
        runtime.trip_kill_switch("test");
        let blocked = read();
        assert!(blocked.proxy_listening);
        assert_eq!(observed_guard(&blocked, true, false), Some(RuntimeGuard::Blocked));
        let state = runtime.network_controls(network::READ, &tokio::runtime::Handle::current());
        let controls = network::Status::parse(&state).unwrap();
        assert!(controls.request(network::Op::Disarm).is_none());
        assert!(controls.request(network::Op::Start).is_none());
        assert!(controls.request(network::Op::Reset).is_some());
        assert_eq!(observed_guard(&blocked, true, true), Some(RuntimeGuard::Unknown));
        assert_eq!(observed_guard(&runtime.snapshot_v2_typed(true).takeover, true, true), Some(RuntimeGuard::Blocked));
        runtime.reset_kill_switch();
        assert_eq!(observed_guard(&read(), true, false), Some(RuntimeGuard::Armed));
        drop(server);
        assert_eq!(observed_guard(&blocked, false, false), None);
        assert_eq!(observed_guard(&read(), true, false), Some(RuntimeGuard::Unknown));
    }

    #[test]
    fn local_only_supersedes_an_inflight_handoff_even_with_a_queued_receipt() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut handoff = TunHandoff::Waiting(AfterTun::Disconnect, rx);
        assert!(matches!(handoff.poll(), Ok(None)));
        assert!(!handoff.idle());
        tx.send(()).unwrap();
        handoff.cancel_target();
        handoff.cancel_target();
        assert!(matches!(handoff.poll(), Ok(Some(AfterTun::Local))));
        assert!(handoff.idle());
        assert!(matches!(handoff.poll(), Ok(None)));
    }

    #[test]
    fn failed_release_discards_the_target_and_recheck_only_returns_local() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut handoff = TunHandoff::Waiting(AfterTun::Disconnect, rx);
        drop(tx);
        assert!(handoff.poll().is_err());
        assert!(!handoff.idle());
        assert!(matches!(handoff.poll(), Ok(None)));
        let (check, rx) = tokio::sync::oneshot::channel();
        handoff = TunHandoff::Waiting(AfterTun::Local, rx);
        check.send(()).unwrap();
        assert!(matches!(handoff.poll(), Ok(Some(AfterTun::Local))));
    }

    #[test]
    fn dns_input_debug_never_prints_private_endpoints() {
        let message = Message::DnsInput(DnsInput("https://private.test/credential".into()));
        assert!(!format!("{message:?}").contains("private.test"));
    }

    #[test]
    fn remote_module_review_shows_full_digest_conflicts_and_only_public_metadata() {
        let digest = "0123456789abcdef".repeat(4);
        let mut entry = serde_json::json!({
            "remote_host":"modules.test", "digest":digest, "enabled":true, "arguments":1,
            "duplicate_rule_selectors":2, "host_overrides":3, "source":"private", "url":"https://modules.test/private"
        });
        let summary = remote_module_summary(4, &entry).unwrap();
        for field in ["第 5 项", "modules.test", &digest, "开启", "参数 1", "重复规则 2", "Hosts 覆盖 3"] {
            assert!(summary.contains(field));
        }
        assert!(!summary.contains("private"));
        entry["enabled"] = false.into();
        assert!(remote_module_summary(4, &entry).unwrap().contains("关闭"));
        entry["remote_host"] = "modules.test/private".into();
        assert!(remote_module_summary(4, &entry).is_none());
        for message in [Message::ModuleUrl(sync::Field("https://modules.test/private".into())),
            Message::ModuleRemoteArguments(sync::Field("private".into()))] {
            assert!(!format!("{message:?}").contains("private"));
        }
    }

    #[test]
    fn rewrite_input_is_private_and_late_results_do_not_survive_edits_or_reopening() {
        let mut check = RewriteCheck::default();
        let input = "https://a.test/local?secret=private";
        let message = Message::RewriteInput(sync::Field(input.into()));
        assert!(!format!("{message:?}").contains("private"));
        check.edit(input.into());
        let first = check.begin();
        check.edit("https://b.test/".into());
        check.edit(input.into());
        let second = check.begin();
        check.finish(&first, Ok("旧结果".into()));
        assert!(check.pending.is_some() && check.summary.is_empty());
        check.finish(&second, Ok("原址转发".into()));
        assert_eq!(check.summary, "原址转发");
        check.edit("https://c.test/".into());
        assert!(check.summary.is_empty());
        let old = check.begin();
        let mut reopened = RewriteCheck::default();
        let current = reopened.begin();
        reopened.finish(&old, Err("旧错误"));
        assert!(reopened.pending.is_some() && reopened.summary.is_empty());
        reopened.edit("界".repeat(modules::URL_LIMIT / 3 + 1));
        reopened.finish(&current, Ok("旧结果".into()));
        assert!(reopened.input.is_empty());
        assert_eq!(reopened.summary, modules::URL_ERROR);
    }

    #[test]
    fn late_dns_reply_cannot_replace_a_query_from_another_runtime() {
        let mut query = DnsQuery { pending: true, ..Default::default() };
        let local = query.revision;
        query.invalidate();
        query.pending = true;
        query.finish(local, "192.0.2.1".into());
        assert!(query.pending && query.result.is_empty());
        query.finish(query.revision, "2001:db8::1".into());
        assert!(!query.pending);
        assert_eq!(query.result, "2001:db8::1");
    }

    #[tokio::test]
    async fn enhanced_switch_requires_command_and_snapshot_agreement_before_mirroring() {
        let ir = profile::parse("clash", profile::DEFAULT).unwrap();
        let runtime = ProxyRuntime::from_profile(&ir).unwrap();
        let switch = ModeSwitch { target: RoutingMode::Global, saved: true };
        assert_eq!(switch.acknowledge(&runtime, false, "global"), switch.failed());
        assert_eq!(switch.acknowledge(&runtime, true, "direct"), switch.failed());
        assert_eq!(runtime.routing_mode(), RoutingMode::Rule);
        switch.acknowledge(&runtime, true, "global");
        assert_eq!(runtime.snapshot_v2_typed(false).mode, "global");
        let temporary = ModeSwitch { target: RoutingMode::Direct, saved: false };
        assert!(temporary.acknowledge(&runtime, true, "direct").contains("临时"));
        assert_eq!(runtime.snapshot_v2_typed(false).mode, "direct");
    }

    #[test]
    fn draft_limits_are_bytes_and_unchanged_text_is_not_a_candidate() {
        assert!(edit_candidate("same", "same".into()).is_err());
        assert!(edit_candidate("old", " \n".into()).is_err());
        assert!(edit_candidate("old", "界".repeat(EDIT_LIMIT / 3 + 1)).is_err());
        assert!(edit_candidate("old", "a".repeat(EDIT_LIMIT)).is_ok());
    }

    #[test]
    fn linux_source_review_tracks_comments_insertions_terminators_and_enclosing_spans() {
        let old = ("clash", Arc::new(b"mode: rule\n# hidden\nrules: ['MATCH,DIRECT']\n".to_vec()));
        for (new, expected) in [
            ("mode: rule\n# changed\nrules: ['MATCH,DIRECT']\n", "3 → 3 行 / 第 2 行起，范围 1 → 1 行"),
            ("mode: rule\n# changed\n# hidden\nrules: ['MATCH,DIRECT']\n", "3 → 4 行 / 第 2 行起，范围 0 → 1 行"),
            ("mode: rule\nrules: ['MATCH,DIRECT']\n", "3 → 2 行 / 第 2 行起，范围 1 → 0 行"),
            ("mode: rule\r\n# hidden\nrules: ['MATCH,DIRECT']\n", "3 → 3 行 / 第 1 行起，范围 1 → 1 行"),
            ("mode: rule\n# hidden\nrules: ['MATCH,DIRECT']", "3 → 3 行 / 第 3 行起，范围 1 → 1 行"),
            ("mode: rule\r\n# hidden\nrules: ['MATCH,DIRECT']", "3 → 3 行 / 第 1 行起，范围 3 → 3 行"),
        ] {
            let (_, report) = compare_source(&old, "clash", new.as_bytes().to_vec(), String::new()).unwrap();
            assert_eq!(report.range, format!("原文对照：{expected}"));
            assert!(report.rules.ends_with("未变") && report.settings.contains("原文有变"));
            assert!(!report.to_string().contains("hidden") && !report.to_string().contains("changed"));
        }
        let bytes = b"mode: rule\nrules: ['DOMAIN,private.test,REJECT','MATCH,DIRECT']\n".to_vec();
        let (_, report) = compare_source(&old, "clash", bytes, "private.test".into()).unwrap();
        assert!(report.rules.ends_with("内容有变") && report.to_string().contains("1 个结果有变"));
        assert!(!report.to_string().contains("private.test"));
    }

    #[test]
    fn linux_source_review_never_treats_missing_or_malformed_ranges_as_equal() {
        use serde_json::json;
        let good = cn_client::v2::diff_profiles("clash", profile::DEFAULT, "clash", profile::DEFAULT, &[]);
        let describe = |report| Comparison::describe("clash", String::new(), report);
        assert!(describe(good.clone()).unwrap().range.contains("原文一致"));
        for field in ["first_line", "old_lines", "new_lines", "old_span", "new_span"] {
            let mut legacy = good.clone();
            legacy["source_range"].as_object_mut().unwrap().remove(field);
            assert!(describe(legacy).unwrap().range.contains("不可用"));
        }
        let mut absent = good.clone();
        absent.as_object_mut().unwrap().remove("source_range");
        assert!(describe(absent).unwrap().range.contains("不可用"));
        for (key, value) in [("old_lines", json!(-1)), ("old_span", json!(1)), ("new_span", json!("0")),
            ("first_line", json!(0)), ("first_line", json!(u64::MAX)), ("new_lines", json!(0))] {
            let mut invalid = good.clone();
            invalid["source_range"][key] = value;
            assert!(describe(invalid).unwrap().range.contains("不可用"));
        }
        let mut bad = cn_client::v2::diff_profiles("clash", b"mode: rule", "clash", b"mode: global", &[]);
        bad["source_range"] = good["source_range"].clone();
        assert!(describe(bad.clone()).unwrap().range.contains("不可用"));
        bad["source_range"] = json!({"first_line":1,"old_lines":3,"new_lines":4,"old_span":1,"new_span":1});
        assert!(describe(bad.clone()).unwrap().range.contains("不可用"));
        bad["status"] = json!("error");
        assert!(describe(bad).is_none());
    }

    #[tokio::test]
    async fn linux_source_review_restore_is_draft_only_and_rejects_old_buttons_and_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let (store, first, document, _, runtime) = managed_default(dir.path());
        let generation = runtime.policy_generation();
        let mut draft = Draft::source(document.saved_bytes()).unwrap();
        let Draft::Source { editor, .. } = &draft else { unreachable!() };
        let editor = editor.clone();
        let insert = || text_editor::Action::Edit(text_editor::Edit::Insert('#'));
        assert!(draft.edit(&editor, insert()));
        let stale = draft.change().unwrap().clone();
        assert!(draft.edit(&editor, insert()));
        assert!(!draft.restore(&stale).unwrap());
        let current = draft.change().unwrap().clone();
        let Draft::Source { initial, content, .. } = &draft else { unreachable!() };
        assert!(edit_candidate(initial, content.text()).is_ok());
        let outside = b"mode: direct\r\nrules: ['MATCH,DIRECT']";
        let revision = store.save(Some(&first), outside).unwrap();
        assert!(draft.restore(&current).unwrap());
        assert!(!draft.restore(&current).unwrap() && !draft.edit(&editor, insert()));
        let Draft::Source { base, initial, content, .. } = &draft else { unreachable!() };
        assert_eq!(base.as_slice(), profile::DEFAULT);
        assert!(edit_candidate(initial, content.text()).is_err());
        assert_eq!(store.saved().unwrap().unwrap().bytes(), outside);
        assert_eq!(store.revisions().unwrap(), (Some(revision), Some(first)));
        assert_eq!(runtime.policy_generation(), generation);
        assert_eq!(runtime.routing_mode(), RoutingMode::Rule);
        let mut other = Draft::setting("mode", "global".into());
        assert!(!other.restore(&current).unwrap());
        let input = other.change().unwrap().clone();
        assert!(other.restore(&input).unwrap());
        assert!(matches!(other, Draft::Setting { value, change: None, .. } if value.is_empty()));
        assert!(Draft::source(Arc::new(vec![0xff])).is_err());
        assert!(Draft::source(Arc::new(vec![b'#'; EDIT_LIMIT + 1])).is_err());
    }

    #[test]
    fn rejected_save_is_the_next_edit_base_but_not_the_active_session() {
        let dir = tempfile::tempdir().unwrap();
        let store = cn_client::profile_store::ProfileStore::open(dir.path()).unwrap();
        let first = store.save(None, profile::DEFAULT).unwrap();
        let (mut document, bytes) = profile::Managed::open(dir.path(), first).unwrap();
        let active = ("clash", Arc::new(bytes));
        let saved = Arc::new(setting_candidate(&active, "mode", "global").unwrap());
        let (revision, result) = document.commit(&saved, |_| false).unwrap();
        assert!(result.is_err());
        document.advance(revision, saved);
        let next = setting_candidate(&("clash", document.saved_bytes()), "allow-lan", "true").unwrap();
        let ir = profile::parse("clash", &next).unwrap();
        assert_eq!(ir.mode, RoutingMode::Global);
        assert!(ir.allow_lan);
        assert_eq!(active.1.as_slice(), profile::DEFAULT);
    }

    fn managed_default(dir: &std::path::Path) -> (cn_client::profile_store::ProfileStore, String,
        profile::Managed, Source, Arc<ProxyRuntime>) {
        let store = cn_client::profile_store::ProfileStore::open(dir).unwrap();
        let first = store.save(None, profile::DEFAULT).unwrap();
        let (document, bytes) = profile::Managed::open(dir, first.clone()).unwrap();
        let ir = profile::parse("clash", &bytes).unwrap();
        document.checkpoint(&ir).unwrap();
        let runtime = dns::local_runtime(&ir).unwrap();
        (store, first, document, ("clash", Arc::new(bytes)), runtime)
    }

    #[tokio::test]
    async fn managed_save_is_live_only_after_kernel_and_checkpoint_readback() {
        let dir = tempfile::tempdir().unwrap();
        let (store, first, mut document, active, runtime) = managed_default(dir.path());
        // The kernel refuses a LAN listener, so this save must stay pending.
        let refused: Source = ("clash", Arc::new(setting_candidate(&active, "allow-lan", "true").unwrap()));
        let ir = profile::parse("clash", &refused.1).unwrap();
        let (pending, verdict) = commit_managed(&document, &runtime, &refused, &ir, Default::default()).unwrap();
        assert_eq!(verdict, Err(SaveFailure::Pending));
        assert_eq!(store.revisions().unwrap(), (Some(pending.clone()), Some(first)));
        assert_eq!(runtime.snapshot_v2_typed(false).mode, "rule");
        document.advance(pending, refused.1.clone());
        let global: Source = ("clash", Arc::new(setting_candidate(&active, "mode", "global").unwrap()));
        let ir = profile::parse("clash", &global.1).unwrap();
        let (applied, verdict) = commit_managed(&document, &runtime, &global, &ir, Default::default()).unwrap();
        assert_eq!(verdict, Ok("已保存，内核回读确认已生效。"));
        assert_eq!(store.revisions().unwrap(), (Some(applied.clone()), Some(applied)));
        assert_eq!(runtime.snapshot_v2_typed(false).mode, "global");
    }

    #[tokio::test]
    async fn managed_retry_then_rollback_restores_edit_base_without_reloading_session() {
        let dir = tempfile::tempdir().unwrap();
        let (store, first, mut document, active, runtime) = managed_default(dir.path());
        runtime.select_group("Local policy", "DIRECT").unwrap();
        let generation = runtime.policy_generation();
        let refused: Source = ("clash", Arc::new(setting_candidate(&active, "allow-lan", "true").unwrap()));
        let ir = profile::parse("clash", &refused.1).unwrap();
        for _ in 0..2 {
            let (pending, verdict) = commit_managed(&document, &runtime, &refused, &ir, Default::default()).unwrap();
            assert_eq!(verdict, Err(SaveFailure::Pending));
            assert_eq!(store.revisions().unwrap(), (Some(pending.clone()), Some(first.clone())));
            document.advance(pending, refused.1.clone());
        }
        let restored = document.rollback(active.1.clone()).unwrap();
        assert_eq!(store.revisions().unwrap(), (Some(first.clone()), Some(first)));
        assert_eq!(store.saved().unwrap().unwrap().bytes(), profile::DEFAULT);
        assert_eq!(restored.saved_bytes(), active.1);
        assert_eq!(runtime.policy_generation(), generation);
        assert_eq!(runtime.snapshot_v2_typed(false).groups["Local policy"].now, "DIRECT");
        let next = setting_candidate(&("clash", restored.saved_bytes()), "mode", "global").unwrap();
        let (_, applied) = restored.commit(&next, |ir| !ir.allow_lan && ir.mode == RoutingMode::Global).unwrap();
        applied.unwrap();
    }

    #[tokio::test]
    async fn linux_source_review_pending_restore_cannot_replace_an_external_save_or_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let (store, first, mut document, active, runtime) = managed_default(dir.path());
        let generation = runtime.policy_generation();
        let refused = setting_candidate(&active, "allow-lan", "true").unwrap();
        let (pending, verdict) = document.commit(&refused, |_| false).unwrap();
        assert!(verdict.is_err());
        document.advance(pending.clone(), Arc::new(refused));
        let replacement = b"mode: direct\nrules: ['MATCH,REJECT']\n";
        let external = store.save(Some(&pending), replacement).unwrap();
        assert!(document.clone().rollback(active.1.clone()).is_err());
        assert_eq!(store.revisions().unwrap(), (Some(external.clone()), Some(first)));
        store.apply(&external, |_| true).unwrap();
        let latest = document.refreshed().unwrap();
        assert!(latest.rollback(active.1).is_err());
        assert_eq!(store.saved().unwrap().unwrap().bytes(), replacement);
        assert_eq!(store.last_applied().unwrap().unwrap().bytes(), replacement);
        assert_eq!(runtime.policy_generation(), generation);
        assert_eq!(runtime.routing_mode(), RoutingMode::Rule);
    }

    #[tokio::test]
    async fn stale_managed_draft_is_refused_with_reopen_guidance_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (store, first, document, active, runtime) = managed_default(dir.path());
        let path = dir.path().join("profile.yaml");
        std::fs::write(&path, b"mode: direct").unwrap();
        let external = store.saved().unwrap().unwrap().revision().to_owned();
        let draft: Source = ("clash", Arc::new(setting_candidate(&active, "mode", "global").unwrap()));
        let ir = profile::parse("clash", &draft.1).unwrap();
        let generation = runtime.policy_generation();
        let error = commit_managed(&document, &runtime, &draft, &ir, Default::default()).unwrap_err();
        assert_eq!(error, "托管文件已在外部变化，草稿未保存，也未覆盖外部内容。请放弃编辑后重新打开。");
        assert_eq!(std::fs::read(&path).unwrap(), b"mode: direct");
        assert_eq!(store.revisions().unwrap(), (Some(external), Some(first)));
        assert_eq!(runtime.policy_generation(), generation);
        assert_eq!(runtime.snapshot_v2_typed(false).mode, "rule");
        assert_eq!(document.refreshed().unwrap().saved_bytes().as_slice(), b"mode: direct");
    }

    #[test]
    fn startup_is_blocked_before_a_field_page_arrives_and_until_discard() {
        let draft = Draft::setting("mode", "global".into());
        assert!(start_allowed(false, None, false, false));
        assert!(!start_allowed(true, None, false, false));
        assert!(!start_allowed(false, Some(&draft), false, false));
        assert!(!start_allowed(true, Some(&draft), false, false));
        assert!(!start_allowed(false, None, false, true));
        assert!(!start_allowed(false, None, true, false));
    }

    #[test]
    fn rule_drafts_edit_exact_utf8_rows_and_reject_stale_replies_even_after_undo() {
        let source = "# 中文\r\nsecret: private\r\nrules: # keep\r\n  - 'DOMAIN,one.test,DIRECT' # first\r\n  - MATCH,REJECT";
        let (page, index) = RulePage::load(Arc::new(source.as_bytes().to_vec()), 0).unwrap();
        let mut draft = RuleDraft::new(page, index);
        let version = draft.version.clone();
        let moved = draft.page.change(0, RuleAction::Move(1), "");
        draft.install(&version, moved).unwrap();
        assert_eq!(draft.page.value(1), Some("DOMAIN,one.test,DIRECT"));
        assert!(draft.page.bytes.ends_with(b"MATCH,REJECT\r\n  - 'DOMAIN,one.test,DIRECT' # first"));
        let stale = draft.page.change(1, RuleAction::Delete, "");
        draft.undo();
        assert_eq!(draft.install(&version, stale), Err(RULE_STALE));
        assert_eq!(draft.page.bytes.as_slice(), source.as_bytes());
        let (inserted, _) = draft.page.change(0, RuleAction::Insert, "DOMAIN,two.test,DIRECT").unwrap();
        let (replaced, _) = inserted.change(0, RuleAction::Replace, "DOMAIN,three.test,REJECT").unwrap();
        assert_eq!(replaced.value(0), Some("DOMAIN,three.test,REJECT"));
        let (deleted, _) = replaced.change(0, RuleAction::Delete, "").unwrap();
        assert_eq!(deleted.bytes.as_slice(), source.as_bytes());
        assert!(draft.page.change(0, RuleAction::Insert, "MATCH,missing").is_err());
        assert!(!format!("{:?}", Message::RuleLoaded(None, Ok((deleted, 0)))).contains("private"));
        assert!(!format!("{:?}", Message::RuleInput(version, sync::Field("private".into()))).contains("private"));
    }

    #[test]
    fn rule_drafts_handle_empty_lists_paging_and_cross_page_moves() {
        let source = format!("rules:\n{}  - MATCH,REJECT\n", "  - DOMAIN,one.test,DIRECT\n".repeat(32));
        let (page, _) = RulePage::load(Arc::new(source.into_bytes()), 0).unwrap();
        let (last, index) = page.change(0, RuleAction::Page(page.next.unwrap()), "").unwrap();
        assert_eq!((index, last.value(index)), (32, Some("MATCH,REJECT")));
        let (first, selected) = last.change(index, RuleAction::Move(31), "").unwrap();
        assert_eq!((first.offset, selected, first.value(selected)), (0, 31, Some("MATCH,REJECT")));
        let (single, _) = RulePage::load(Arc::new(b"rules: # keep\n  - MATCH,REJECT\n".to_vec()), 0).unwrap();
        let (empty, _) = single.change(0, RuleAction::Delete, "").unwrap();
        assert_eq!(empty.bytes.as_slice(), b"rules: [] # keep\n");
        let (again, _) = empty.change(0, RuleAction::Append, "MATCH,DIRECT").unwrap();
        assert_eq!(again.bytes.as_slice(), b"rules: # keep\n  - 'MATCH,DIRECT'\n");
        assert!(RulePage::load(Arc::new(b"rules: ['MATCH,DIRECT']".to_vec()), 0).is_err());
    }

    #[test]
    fn field_selection_matches_source_ordinals() {
        assert_eq!(field_label("node.0.port"), "节点 1 · 端口");
        assert_eq!(field_label("group.1.member.2"), "策略组 2 · 成员 3");
        assert_eq!(field_label("dns.enhanced-mode"), "DNS 解析模式");
        let original = b"rules:\r\n  - MATCH,DIRECT # keep";
        let old = ("clash", Arc::new(original.to_vec()));
        assert_eq!(setting_candidate(&old, "rule.0", "MATCH,REJECT").unwrap(),
            b"rules:\r\n  - MATCH,REJECT # keep");
        assert_eq!(old.1.as_slice(), original);
    }

    #[test]
    fn structured_preview_preserves_session_and_line_endings() {
        let bytes = b"mode: 'rule' # original\r\nallow-lan: false".to_vec();
        let old = ("clash", Arc::new(bytes.clone()));
        let candidate = setting_candidate(&old, "mode", "global").unwrap();
        let (preview, report) = compare_source(&old, old.0, candidate, String::new()).unwrap();
        assert_eq!(preview.1.as_slice(), b"mode: 'global' # original\r\nallow-lan: false");
        assert_eq!(report.routing, "原文模式：规则 → 全局");
        drop(preview);
        assert_eq!(old.1.as_slice(), bytes.as_slice());
        let lan = setting_candidate(&old, "allow-lan", "true").unwrap();
        assert_eq!(lan, b"mode: 'rule' # original\r\nallow-lan: true");
        assert!(setting_candidate(&old, "mode", "rule").is_err());
        assert!(setting_candidate(&("surge", old.1), "mode", "direct").is_err());
    }

    #[test]
    fn comparison_keeps_active_bytes_and_uses_original_format() {
        let old = ("clash", Arc::new(profile::DEFAULT.to_vec()));
        let initial = std::str::from_utf8(profile::DEFAULT).unwrap();
        let invalid = edit_candidate(initial, "rules: [".into()).unwrap();
        assert!(compare_source(&old, old.0, invalid, String::new()).is_err());
        let changed = initial.replace("mode: rule", "mode: global");
        let bytes = edit_candidate(initial, changed.clone()).unwrap();
        let (candidate, report) = compare_source(&old, old.0, bytes, String::new()).unwrap();
        assert_eq!(candidate.0, old.0);
        assert_eq!(candidate.1.as_slice(), changed.as_bytes());
        assert_eq!(report.routing, "原文模式：规则 → 全局");
        assert_eq!(old.1.as_slice(), profile::DEFAULT);
    }
}

fn window_controls() -> iced::Subscription<Message> {
    use iced::keyboard::{key::Named, Key};
    iced::Subscription::batch([
        iced::window::close_requests().map(|_| Message::Quit),
        iced::event::listen_with(|event, _, _| match event {
            iced::Event::Window(iced::window::Event::Resized(size)) => Some(Message::WindowSize(size)),
            iced::Event::Window(iced::window::Event::Focused) => Some(Message::Feeds(feeds::Event::Focus(true))),
            iced::Event::Window(iced::window::Event::Unfocused) => Some(Message::Feeds(feeds::Event::Focus(false))),
            _ => None,
        }),
        iced::keyboard::on_key_press(|key, modifiers| match key {
            Key::Named(Named::Tab) => Some(Message::Focus(modifiers.shift())),
            Key::Named(Named::Escape) => Some(Message::CancelTakeover),
            Key::Character(key) if modifiers.alt() => key
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|i| PAGES.get(i))
                .copied().map(Message::Page),
            _ => None,
        }),
    ])
}

// Translate only routing-mode fields. A policy or target named DIRECT is data.
fn mode_label(key: &str) -> &str {
    match key {
        "rule" => "规则",
        "global" => "全局",
        "direct" => "直连",
        _ => key,
    }
}

fn enabled(flag: bool) -> &'static str {
    if flag {
        "已启用"
    } else {
        "未启用"
    }
}

fn spark(values: impl Iterator<Item = u64>) -> String {
    let mut values: Vec<_> = values.collect();
    if values.len() > 36 {
        values.drain(..values.len() - 36);
    }
    let peak = values.iter().copied().max().unwrap_or(0).max(1);
    values
        .iter()
        .map(|v| {
            ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][((*v as u128 * 7) / peak as u128) as usize]
        })
        .collect()
}

fn mono<'a>(value: impl Into<std::borrow::Cow<'a, str>>) -> iced::widget::Text<'a> {
    text(value.into()).font(Font::MONOSPACE)
}

fn report_text(report: &str) -> Column<'_, Message> {
    // Reviews and traces append a pretty-printed JSON object to human feedback.
    // Keep its indentation and monospaced keys even with Chinese profile names.
    match report.find("\n{") {
        Some(index) => column![text(&report[..index]), mono(&report[index + 1..])],
        None => column![text(report)],
    }
}

fn ms(sample: Option<u64>) -> String {
    sample
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| "未采样".into())
}
