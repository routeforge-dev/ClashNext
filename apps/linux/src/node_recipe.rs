//! Explicit local recipes. Draft fields never enter a request until validated;
//! the editor, private file name and enable switch are not part of the document.
#[cfg(test)]
#[path = "node_recipe_tests.rs"]
mod tests;

use super::{action, caption, check_path, descriptor, hub, input, panel, record, title, ui,
    Alignment, Column, Element, Event, Export, Form, Length, Message, Outcome, Page, Task, Tone, Value, FAILED};
use iced::widget::{column, row};
use serde::{Deserialize, Serialize};
use std::{env, fmt::Write, fs::{self, OpenOptions}, io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}, sync::Arc};
use zeroize::Zeroizing;

const LIMIT: usize = 65_536;
const MAX_STEPS: usize = 32;
const INVALID: &str = "处理链格式无效，请使用版本 1 和 1 至 32 个步骤。";
const STORAGE: &str = "无法访问本机处理链，请检查名称和私有目录权限。";
const SIZE: &str = "处理链不能超过 64 KiB。";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recipe {
    version: u8,
    steps: Vec<Step>,
}

impl Default for Recipe {
    fn default() -> Self { Self { version: 1, steps: Vec::new() } }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Step {
    Keep { when: Condition },
    Remove { when: Condition },
    Prefix { text: String },
    Suffix { text: String },
    Rename { pattern: String, replacement: String },
    Priority { patterns: Vec<String> },
    Sort { by: Key, #[serde(default)] descending: bool },
    Set {
        when: Condition,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tfo: Option<bool>,
    },
    Flag { remove: bool },
    Deduplicate { #[serde(default)] keep_last: bool },
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(in crate::dashboard) enum Key { Name, Protocol, Port, Source }

// Keep invalid or incomplete edits visible instead of silently dropping a
// condition. Only positive integers are written to the wire.
mod number {
    use serde::{ser::Error, Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(text: &str, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(text.parse().map_err(|_| S::Error::custom("number"))?)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        u64::deserialize(d).map(|v| v.to_string())
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Condition {
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocols: Option<Vec<String>>,
    #[serde(with = "number", skip_serializing_if = "String::is_empty")]
    min_port: String,
    #[serde(with = "number", skip_serializing_if = "String::is_empty")]
    max_port: String,
    #[serde(with = "number", skip_serializing_if = "String::is_empty")]
    source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    regions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint_valid: Option<bool>,
}

fn pattern(value: &str) -> Result<(), &'static str> {
    if value.is_empty() || value.len() > 1024 { return Err("正则表达式应为 1 至 1024 字节。"); }
    regex::RegexBuilder::new(value).size_limit(1 << 20).build().map(|_| ()).map_err(|_| "正则表达式无效或过于复杂。")
}

fn plain(value: &str) -> bool { value.len() <= 256 && !value.chars().any(char::is_control) }

impl Condition {
    fn validate(&self) -> Result<(), &'static str> {
        if self.name.is_empty() && self.protocols.is_none() && self.source.is_empty()
            && self.min_port.is_empty() && self.max_port.is_empty() && self.tls.is_none()
            && self.ipv6.is_none() && self.udp.is_none() && self.regions.is_none()
            && self.endpoint_valid.is_none() { return Err("请至少填写一个匹配条件。"); }
        if let Some(codes) = &self.regions {
            if !(1..=32).contains(&codes.len()) || codes.iter().any(|code| code.len() != 2 ||
                cn_ir::node_list::recipe::region_hint(code).is_none_or(|cc| !cc.eq_ignore_ascii_case(code))) {
                return Err("请用英文逗号分隔 1 至 32 个支持的地区代码。");
            }
        }
        if !self.name.is_empty() { pattern(&self.name)?; }
        if let Some(items) = &self.protocols {
            if !(1..=32).contains(&items.len()) || items.iter().any(|s| s.trim().is_empty() || s.contains(',') || !plain(s)) {
                return Err("请用英文逗号分隔 1 至 32 个协议标记，每项最多 256 字节。");
            }
        }
        let port = |text: &str, fallback| {
            if text.is_empty() { return Ok(fallback); }
            text.parse::<u16>().ok().filter(|n| *n > 0).ok_or("端口应为 1 至 65535 的整数。")
        };
        if port(&self.min_port, 1)? > port(&self.max_port, u16::MAX)? { return Err("最小端口不能大于最大端口。"); }
        if !self.source.is_empty() && self.source.parse::<usize>().unwrap_or(0) == 0 { return Err("来源序号从 1 开始。"); }
        Ok(())
    }
}

impl Step {
    fn label(&self) -> &'static str {
        match self {
            Self::Keep { .. } => "保留", Self::Remove { .. } => "移除", Self::Prefix { .. } => "前缀",
            Self::Suffix { .. } => "后缀", Self::Rename { .. } => "替换", Self::Priority { .. } => "优先级",
            Self::Sort { .. } => "排序", Self::Set { .. } => "设置",
            Self::Flag { .. } => "地区标记", Self::Deduplicate { .. } => "节点去重",
        }
    }

    fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Keep { when } | Self::Remove { when } => when.validate(),
            Self::Set { when, udp, tfo } => {
                when.validate()?;
                if udp.is_none() && tfo.is_none() { return Err("请设置 UDP 或 TFO。"); }
                Ok(())
            }
            Self::Rename { pattern: regex, replacement } => {
                pattern(regex)?;
                if !plain(replacement) { return Err("替换文本最多 256 字节，不含控制字符。"); }
                Ok(())
            }
            Self::Prefix { text } | Self::Suffix { text } => {
                if !plain(text) { return Err("文本最多 256 字节，不含控制字符。"); }
                Ok(())
            }
            Self::Priority { patterns } => {
                if !(1..=16).contains(&patterns.len()) { return Err("请填写 1 至 16 条优先规则。"); }
                for rule in patterns { pattern(rule)?; }
                Ok(())
            }
            Self::Sort { .. } | Self::Flag { .. } | Self::Deduplicate { .. } => Ok(()),
        }
    }
}

impl Recipe {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        if self.version != 1 || !(1..=MAX_STEPS).contains(&self.steps.len()) { return Err(INVALID.into()); }
        for (index, step) in self.steps.iter().enumerate() {
            step.validate().map_err(|reason| format!("第 {} 步：{reason}", index + 1))?;
        }
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| INVALID)?);
        if bytes.len() > LIMIT { return Err(SIZE.into()); }
        Ok(bytes)
    }

    pub(super) fn append_counts(&self, counts: &Value, summary: &mut String) -> Result<(), &'static str> {
        let rows = counts.as_array().filter(|r| r.len() == self.steps.len()).ok_or(FAILED)?;
        for (index, (step, row)) in self.steps.iter().zip(rows).enumerate() {
            let count = |key: &str| row[key].as_u64().ok_or(FAILED);
            let n = count("step")?;
            let (before, after, removed, changed) = (count("before")?, count("after")?, count("removed")?, count("changed")?);
            if n != index as u64 + 1 || before.checked_sub(removed) != Some(after) || changed > before { return Err(FAILED); }
            write!(summary, "\n第 {n} 步 / {}    处理前 {before}    增 0 / 删 {removed} / 改 {changed}    剩余 {after}", step.label())
                .map_err(|_| FAILED)?;
        }
        Ok(())
    }
}

fn state_home() -> Result<PathBuf, &'static str> {
    let absolute = |key| env::var_os(key).map(PathBuf::from).filter(|p| p.is_absolute());
    absolute("XDG_STATE_HOME").or_else(|| absolute("HOME").map(|p| p.join(".local/state"))).ok_or(STORAGE)
}

fn location(base: &Path, name: &str) -> Result<PathBuf, &'static str> {
    if name.is_empty() || name.len() > 96 || !name.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_')) {
        return Err("名称请使用汉字、字母、数字、短横线或下划线，最多 96 字节。");
    }
    let path = base.join("clashnext-node-recipes").join(format!("{name}.json"));
    check_path(&path)?;
    Ok(path)
}

fn stage(base: &Path, name: &str, recipe: &Recipe) -> Result<Export, String> {
    let path = location(base, name)?;
    let bytes = recipe.encode()?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path.parent().ok_or(STORAGE)?).map_err(|_| STORAGE)?;
    // The private export path checks the directory descriptor at both stage
    // and publish, then links the anonymous inode without replacing a file.
    Export::stage_headers(path, &bytes).map_err(String::from)
}

fn read(base: &Path, name: &str) -> Result<Recipe, String> {
    let path = location(base, name)?;
    let parent = path.parent().ok_or(STORAGE)?;
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent).map_err(|_| STORAGE)?;
    let private = |meta: &fs::Metadata| meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0;
    let root = descriptor(&dir);
    if !private(&dir.metadata().map_err(|_| STORAGE)?) || root.read_link().map_err(|_| STORAGE)? != parent {
        return Err(STORAGE.into());
    }
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(root.join(path.file_name().ok_or(STORAGE)?)).map_err(|_| STORAGE)?;
    let meta = file.metadata().map_err(|_| STORAGE)?;
    if !meta.is_file() || !private(&meta) || meta.nlink() != 1 || descriptor(&file).read_link().map_err(|_| STORAGE)? != path {
        return Err(STORAGE.into());
    }
    if meta.len() > LIMIT as u64 { return Err(SIZE.into()); }
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(meta.len() + 1).read_to_end(&mut bytes).map_err(|_| STORAGE)?;
    if bytes.len() as u64 != meta.len() { return Err(STORAGE.into()); }
    let recipe: Recipe = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    recipe.encode()?;
    Ok(recipe)
}

#[derive(Clone, Default)]
pub(super) struct Editor {
    pub(super) open: bool,
    pub(super) enabled: bool,
    name: String,
    recipe: Recipe,
    selected: usize,
}

#[derive(Clone, Copy)]
pub(in crate::dashboard) enum Field { Text, Pattern, Replacement, Rule(usize), Name, Badges, Regions, Min, Max, Source }

#[derive(Clone, Copy)]
pub(in crate::dashboard) enum Flag { Tls, Udp, Ipv6, EndpointValid, SetUdp, SetTfo }

#[derive(Clone)]
pub(in crate::dashboard) enum Edit {
    Open, Back, Enable(bool), Clear, Name(String), Save, Load,
    AddKeep, AddRemove, AddPrefix, AddSuffix, AddRename, AddPriority, AddSort, AddSet, AddFlag, AddDeduplicate,
    RemoveFlag(bool), KeepLast(bool),
    Select(usize), Move(usize, usize), Delete(usize),
    Value(Field, String), Flag(Flag, Option<bool>), By(Key), Descending(bool), AddRule, DeleteRule(usize),
}

impl Step {
    fn edit(&mut self, edit: Edit) {
        match (self, edit) {
            (Self::Prefix { text } | Self::Suffix { text }, Edit::Value(Field::Text, value)) => *text = value,
            (Self::Rename { pattern, .. }, Edit::Value(Field::Pattern, value)) => *pattern = value,
            (Self::Rename { replacement, .. }, Edit::Value(Field::Replacement, value)) => *replacement = value,
            (Self::Priority { patterns }, Edit::Value(Field::Rule(i), value)) if i < patterns.len() => patterns[i] = value,
            (Self::Priority { patterns }, Edit::AddRule) if patterns.len() < 16 => patterns.push(String::new()),
            (Self::Priority { patterns }, Edit::DeleteRule(i)) if patterns.len() > 1 && i < patterns.len() => { patterns.remove(i); }
            (Self::Sort { by, .. }, Edit::By(value)) => *by = value,
            (Self::Sort { descending, .. }, Edit::Descending(value)) => *descending = value,
            (Self::Flag { remove }, Edit::RemoveFlag(value)) => *remove = value,
            (Self::Deduplicate { keep_last }, Edit::KeepLast(value)) => *keep_last = value,
            (Self::Set { udp, .. }, Edit::Flag(Flag::SetUdp, value)) => *udp = value,
            (Self::Set { tfo, .. }, Edit::Flag(Flag::SetTfo, value)) => *tfo = value,
            (Self::Keep { when } | Self::Remove { when } | Self::Set { when, .. }, edit) => match edit {
                Edit::Value(Field::Name, value) => when.name = value,
                Edit::Value(kind @ (Field::Badges | Field::Regions), value) => {
                    let items = (!value.is_empty()).then(|| value.split(',').map(|s| s.trim().to_owned()).collect());
                    if matches!(kind, Field::Regions) { when.regions = items; } else { when.protocols = items; }
                }
                Edit::Value(Field::Min, value) => when.min_port = value,
                Edit::Value(Field::Max, value) => when.max_port = value,
                Edit::Value(Field::Source, value) => when.source = value,
                Edit::Flag(Flag::Tls, value) => when.tls = value,
                Edit::Flag(Flag::Udp, value) => when.udp = value,
                Edit::Flag(Flag::Ipv6, value) => when.ipv6 = value,
                Edit::Flag(Flag::EndpointValid, value) => when.endpoint_valid = value,
                _ => (),
            },
            _ => (),
        }
    }
}

impl Form {
    pub(super) fn edit_recipe(&mut self, edit: Edit) -> Task<Message> {
        let chain = &mut self.options.chain;
        let steps = &mut chain.recipe.steps;
        let len = steps.len();
        match edit {
            Edit::Open => chain.open = true,
            Edit::Back => chain.open = false,
            Edit::Name(name) => { chain.name = name; return Task::none(); }
            Edit::Save => {
                let name = chain.name.clone();
                let recipe = chain.recipe.clone();
                return self.start("正在本机新建处理链…", move |_| {
                    Ok(Outcome::SavedRecipe(Arc::new(stage(&state_home()?, &name, &recipe)?)))
                });
            }
            Edit::Load => {
                let name = chain.name.clone();
                return self.start("正在读取本机处理链…", move |_| {
                    Ok(Outcome::LoadedRecipe(read(&state_home()?, &name)?))
                });
            }
            Edit::Enable(enabled) => chain.enabled = enabled && len > 0,
            Edit::Clear => { steps.clear(); chain.selected = 0; chain.enabled = false; }
            Edit::Select(i) if i < len => chain.selected = i,
            Edit::Move(i, to) if i < len && to < len => { steps.swap(i, to); chain.selected = to; }
            Edit::Delete(i) if i < len => {
                steps.remove(i);
                chain.selected = i.min(steps.len().saturating_sub(1));
                if steps.is_empty() { chain.enabled = false; }
            }
            edit => {
                let step = match edit {
                    Edit::AddKeep => Step::Keep { when: Condition::default() },
                    Edit::AddRemove => Step::Remove { when: Condition::default() },
                    Edit::AddPrefix => Step::Prefix { text: String::new() },
                    Edit::AddSuffix => Step::Suffix { text: String::new() },
                    Edit::AddRename => Step::Rename { pattern: String::new(), replacement: String::new() },
                    Edit::AddPriority => Step::Priority { patterns: vec![String::new()] },
                    Edit::AddSort => Step::Sort { by: Key::Name, descending: false },
                    Edit::AddSet => Step::Set { when: Condition::default(), udp: None, tfo: None },
                    Edit::AddFlag => Step::Flag { remove: false },
                    Edit::AddDeduplicate => Step::Deduplicate { keep_last: false },
                    change => {
                        if let Some(step) = steps.get_mut(chain.selected) { step.edit(change); }
                        return Task::none();
                    }
                };
                if len < MAX_STEPS {
                    steps.push(step);
                    chain.selected = len;
                    chain.enabled = true;
                }
            }
        }
        hub::top()
    }
}

fn send(edit: Edit) -> Message { Message::Convert(Event::Recipe(edit)) }

fn field(label: &'static str, hint: &str, value: &str, field: Field) -> Column<'static, Message> {
    column![caption(label), input(hint, value).on_input(move |value| send(Edit::Value(field, value)))].spacing(4)
}

fn flag(label: &'static str, kind: Flag, value: Option<bool>, default: &'static str) -> Element<'static, Message> {
    let choice = |name: &'static str, setting| action(name, Tone::PanelChoice(value == setting), Some(send(Edit::Flag(kind, setting))));
    row![title(label, 15).width(Length::Fill), choice(default, None), choice("是", Some(true)), choice("否", Some(false))]
        .align_y(Alignment::Center).spacing(6).into()
}

impl Condition {
    fn view(&self) -> Column<'static, Message> {
        let badges = self.protocols.as_ref().map(|items| items.join(",")).unwrap_or_default();
        let regions = self.regions.as_ref().map(|items| items.join(",")).unwrap_or_default();
        column![caption("至少选一个条件，所有条件须同时满足。来源按合并顺序从 1 开始。"),
            row![field("名称正则", "可留空", &self.name, Field::Name),
                field("协议标记 / 英文逗号分隔", "SS,SOCKS5", &badges, Field::Badges)].spacing(8),
            row![field("最小端口", "1", &self.min_port, Field::Min),
                field("最大端口", "65535", &self.max_port, Field::Max),
                field("来源序号", "全部", &self.source, Field::Source)].spacing(8),
            field("名称中的地区 / 英文逗号分隔，不区分大小写", "HK,JP", &regions, Field::Regions),
            caption("HK, TW, SG, JP, US, KR, GB, DE, CA, FR, AU, CN。名称须指向唯一地区，不代表实测出口。"),
            flag("地址和端口格式有效（不联网）", Flag::EndpointValid, self.endpoint_valid, "不限"),
            flag("IPv6 地址", Flag::Ipv6, self.ipv6, "不限"),
            flag("启用 TLS", Flag::Tls, self.tls, "不限"),
            flag("启用 UDP", Flag::Udp, self.udp, "不限")].spacing(8)
    }
}

impl Step {
    fn view(&self) -> Column<'static, Message> {
        match self {
            Self::Keep { when } | Self::Remove { when } => when.view(),
            Self::Flag { remove } => column![
                caption("仅按名称中唯一的地区添加或移除旗帜前缀，不重复添加，不测量出口。"),
                row![action("添加前缀", Tone::PanelChoice(!*remove), Some(send(Edit::RemoveFlag(false)))),
                    action("移除前缀", Tone::PanelChoice(*remove), Some(send(Edit::RemoveFlag(true))))].spacing(8)].spacing(8),
            Self::Deduplicate { keep_last } => column![
                caption("仅合并除名称外配置完全相同的节点。凭据、TLS 或依赖不同的节点分别保留。"),
                row![action("保留首个", Tone::PanelChoice(!*keep_last), Some(send(Edit::KeepLast(false)))),
                    action("保留末个", Tone::PanelChoice(*keep_last), Some(send(Edit::KeepLast(true))))].spacing(8)].spacing(8),
            Self::Set { when, udp, tfo } => when.view().push(ui::rule())
                .push(caption("对匹配的节点设置以下选项。"))
                .push(flag("设置 UDP", Flag::SetUdp, *udp, "不变"))
                .push(flag("设置 TFO", Flag::SetTfo, *tfo, "不变")),
            Self::Prefix { text } | Self::Suffix { text } => field("添加到名称的文本", "最多 256 字节", text, Field::Text),
            Self::Rename { pattern, replacement } => column![
                field("名称正则", "匹配要替换的片段", pattern, Field::Pattern),
                field("按字面替换，不展开捕获组", "留空删除匹配片段", replacement, Field::Replacement)].spacing(8),
            Self::Priority { patterns } => {
                let mut body = column![caption("按首次匹配的名称正则排列，未匹配的放在最后。")].spacing(8);
                for (i, pattern) in patterns.iter().enumerate() {
                    body = body.push(row![ui::figure(format!("{:02}", i + 1)),
                        input("名称正则", pattern).on_input(move |s| send(Edit::Value(Field::Rule(i), s))),
                        action("移除", Tone::Panel, (patterns.len() > 1).then(|| send(Edit::DeleteRule(i))))]
                        .align_y(Alignment::Center).spacing(8));
                }
                body.push(action("添加规则", Tone::Panel, (patterns.len() < 16).then(|| send(Edit::AddRule))))
            }
            Self::Sort { by, descending } => {
                let choice = |label: &'static str, key| action(label, Tone::PanelChoice(*by == key), Some(send(Edit::By(key))));
                column![row![choice("名称", Key::Name), choice("协议", Key::Protocol), choice("端口", Key::Port),
                    choice("来源", Key::Source)].spacing(6),
                    row![action("升序", Tone::PanelChoice(!*descending), Some(send(Edit::Descending(false)))),
                        action("降序", Tone::PanelChoice(*descending), Some(send(Edit::Descending(true))))].spacing(6)].spacing(8)
            }
        }
    }
}

impl Editor {
    pub(super) fn active(&self) -> Result<Option<&Recipe>, String> {
        if !self.enabled { return Ok(None); }
        self.recipe.encode()?;
        Ok(Some(&self.recipe))
    }

    pub(super) fn replace(&mut self, recipe: Recipe) {
        self.recipe = recipe;
        self.enabled = true;
        self.selected = 0;
    }

    pub(super) fn label(&self) -> std::borrow::Cow<'static, str> {
        if self.recipe.steps.is_empty() { return "处理链".into(); }
        if self.enabled { format!("处理链 / {} 步", self.recipe.steps.len()).into() } else { "处理链 / 已停用".into() }
    }

    pub(super) fn view<'a>(&'a self, note: &'a str) -> Column<'a, Message> {
        let steps = &self.recipe.steps;
        let count = steps.len();
        let add = |label: &'static str, edit| action(label, Tone::Panel, (count < MAX_STEPS).then(|| send(edit)));
        let mut body = column![
            row![Page::Profile.heading("PROCESSING STEPS", "处理链", 20).width(Length::Fill),
                action("返回转换", Tone::Panel, Some(send(Edit::Back)))].align_y(Alignment::Center),
            caption("只处理本机列表。添加或载入后启用，按步骤顺序执行，不再自动排序。"),
        ];
        if !note.is_empty() { body = body.push(title(note, 15)); }
        body = body.push(row![
            action(if self.enabled { "停用" } else { "启用" }, Tone::Panel, (count > 0).then(|| send(Edit::Enable(!self.enabled)))),
            action("清空步骤", Tone::Panel, (count > 0).then(|| send(Edit::Clear))),
            caption(format!("{} / {count} 步 / 上限 32", if self.enabled { "已启用" } else { "已停用" }))]
            .spacing(8).align_y(Alignment::Center))
            .push(caption("本机私有名称 / 仅新建，不覆盖。载入会替换当前步骤。"))
            .push(row![input("处理链名称", &self.name).on_input(|name| send(Edit::Name(name))),
                action("新建保存", Tone::Panel, (!self.name.is_empty() && count > 0).then(|| send(Edit::Save))),
                action("载入启用", Tone::Panel, (!self.name.is_empty()).then(|| send(Edit::Load)))]
                .align_y(Alignment::Center).spacing(8))
            .push(ui::rule()).push(title("添加步骤", 16))
            .push(row![add("保留", Edit::AddKeep), add("移除", Edit::AddRemove), add("前缀", Edit::AddPrefix), add("后缀", Edit::AddSuffix)].spacing(8))
            .push(row![add("替换", Edit::AddRename), add("优先级", Edit::AddPriority), add("排序", Edit::AddSort), add("设置", Edit::AddSet)].spacing(8))
            .push(row![add("地区标记", Edit::AddFlag), add("节点去重", Edit::AddDeduplicate)].spacing(8));
        if let Some(step) = steps.get(self.selected) {
            body = body.push(record(title(format!("编辑第 {} 步 / {}", self.selected + 1, step.label()), 16)))
                .push(step.view()).push(title("执行顺序 / 选择步骤修改", 16));
        } else {
            body = body.push(ui::empty("选择上方操作开始编辑，或输入已保存的名称载入处理链。"));
        }
        for (i, step) in steps.iter().enumerate() {
            body = body.push(record(row![
                action(format!("{:02} / {}", i + 1, step.label()), Tone::PanelChoice(i == self.selected), Some(send(Edit::Select(i)))),
                action("上移", Tone::Panel, (i > 0).then(|| send(Edit::Move(i, i - 1)))),
                action("下移", Tone::Panel, (i + 1 < count).then(|| send(Edit::Move(i, i + 1)))),
                action("删除", Tone::Panel, Some(send(Edit::Delete(i))))].spacing(8)));
        }
        column![panel(body)]
    }
}
