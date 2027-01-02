//! The converter owns local snapshots only. It has no profile, subscription store or runtime.
#[path = "reviewed_documents.rs"]
mod documents;
use documents::Document;
#[path = "node_recipe.rs"]
mod recipe;
#[cfg(test)]
#[path = "node_conversion_tests.rs"]
mod tests;

use super::{action, caption, desktop, feeds, hub, input, panel, record, title, ui, window_controls,
    Appearance, Dashboard, Message, Page, RecoveryPaper, Tone, CJK};
use super::private_file::{check_path, descriptor, Export, PATH};
use cn_client::node_list;
use iced::widget::{canvas, column, row, scrollable, stack, Column};
use iced::{Alignment, Element, Length, Size, Task};
use serde::Serialize;
use serde_json::Value;
use std::{
    fmt, fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, path::PathBuf, sync::{Arc, Weak},
};
use zeroize::Zeroizing;

const LIMIT: usize = 8 * 1024 * 1024;
const SIZE: &str = "列表总大小不能超过 8 MiB，单份 URI 列表不能超过 4 MiB。";
const READ: &str = "无法读取，请检查文件权限并使用非空的 UTF-8 文本文件。";
const STALE: &str = "预览已失效，请重新预览。";
const FAILED: &str = "未能完成转换，请检查列表格式并重试。";

struct Source {
    id: usize,
    path: PathBuf,
    text: Zeroizing<String>,
}

fn load(id: usize, path: PathBuf, remaining: usize) -> Result<Source, &'static str> {
    let text = read_local(&path, remaining, SIZE)?;
    Ok(Source { id, path, text })
}

fn read_local(path: &std::path::Path, remaining: usize, too_large: &'static str) -> Result<Zeroizing<String>, &'static str> {
    check_path(path)?;
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path).map_err(|_| READ)?;
    let meta = file.metadata().map_err(|_| READ)?;
    if !meta.is_file() || meta.len() == 0 { return Err(READ); }
    if meta.len() > remaining as u64 { return Err(too_large); }
    if descriptor(&file).read_link().map_err(|_| PATH)? != path { return Err(PATH); }
    let mut text = Zeroizing::new(String::with_capacity(meta.len() as usize));
    file.take(meta.len() + 1).read_to_string(&mut text).map_err(|_| READ)?;
    if text.len() as u64 != meta.len() { return Err(READ); }
    Ok(text)
}

#[derive(Clone, Serialize)]
struct Options {
    from: &'static str,
    to: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    filter: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    exclude: String,
    #[serde(skip)]
    sort: bool,
    #[serde(skip)]
    deduplicate: bool,
    #[serde(skip)]
    chain: recipe::Editor,
}

impl Default for Options {
    fn default() -> Self {
        Self { from: "uri-list", to: "clash", filter: String::new(), exclude: String::new(),
            sort: false, deduplicate: false, chain: recipe::Editor::default() }
    }
}

struct Review {
    raw: Zeroizing<Vec<u8>>,
    revision: Zeroizing<String>,
    summary: String,
}

fn refusal(reply: &Value) -> String {
    if reply["status"] == "conflict" { return STALE.into(); }
    let reason = match reply["reason"].as_str() {
        Some("recipe") if reply["step"] == 0 => "处理链格式无效，请使用版本 1 和 1 至 32 个步骤。",
        Some("recipe") => "处理链无法执行，请检查条件、名称冲突或节点依赖。",
        Some("filter") => "包含或排除的正则表达式无效。",
        Some("size") => SIZE,
        Some("link") => "分享链接无效或暂不支持。",
        Some("input") => "节点列表无效，请检查来源格式，不要使用完整配置。",
        Some("duplicate") => "节点重名，请修改名称。仅完全相同的节点可以去重。",
        Some("empty") => "没有可导出的节点，请调整筛选条件。",
        Some("unsupported") => "目标格式不支持所选节点。",
        Some("lossy_conversion") => "转换会改变节点或其依赖，已停止导出。",
        Some("request") => "请求无效，请检查格式和大小。",
        _ => FAILED,
    };
    let mut message = String::new();
    if let Some(n) = reply["step"].as_u64().filter(|n| *n > 0) { message.push_str(&format!("第 {n} 步：")); }
    for (key, label) in [("input", "份"), ("line", "行"), ("node", "个节点")] {
        if let Some(n) = reply[key].as_u64() { message.push_str(&format!("第 {n} {label} ")); }
    }
    message.push_str(reason);
    message
}

fn preview(options: &Options, sources: &[Arc<Source>]) -> Result<Review, String> {
    #[derive(Serialize)]
    struct Request<'a> {
        #[serde(flatten)]
        options: &'a Options,
        sort: bool,
        deduplicate: bool,
        inputs: Vec<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        recipe: Option<&'a recipe::Recipe>,
    }
    if options.from == "uri-list" && sources.iter().any(|s| s.text.len() > LIMIT / 2) {
        return Err(SIZE.into());
    }
    let inputs = sources.iter().map(|source| source.text.as_str()).collect();
    let recipe = options.chain.active()?;
    let sort = recipe.is_none() && options.sort;
    let request = Request { options, sort, deduplicate: options.deduplicate, inputs, recipe };
    let raw = Zeroizing::new(serde_json::to_vec(&request).map_err(|_| FAILED)?);
    if raw.len() > node_list::REQUEST_LIMIT { return Err("转换请求超过 16 MiB，请减少列表或筛选内容。".into()); }
    let mut reply = node_list::request(&raw, None);
    if reply["status"] != "preview" { return Err(refusal(&reply)); }
    let Value::String(revision) = reply["revision"].take() else { return Err(FAILED.into()); };
    let count = |key: &str| reply[key].as_u64().ok_or(FAILED);
    let mut summary = format!("来源 {}  /  节点 {}  /  已过滤 {}  /  去重 {}  /  {} 字节",
        count("sources")?, count("nodes")?, count("filtered")?, count("duplicates")?, count("bytes")?);
    if let Some(recipe) = recipe { recipe.append_counts(&reply["steps"], &mut summary)?; }
    Ok(Review { raw, revision: Zeroizing::new(revision), summary })
}

impl Export {
    fn prepare(review: &Review, target: PathBuf, ticket: &Weak<()>) -> Result<Self, String> {
        let mut reply = node_list::request(&review.raw, Some(&review.revision));
        if reply["status"] != "rendered" || reply["revision"].as_str() != Some(review.revision.as_str()) {
            return Err(refusal(&reply));
        }
        let Value::String(document) = reply["document"].take() else { return Err(FAILED.into()); };
        let document = Zeroizing::new(document);
        if ticket.upgrade().is_none() { return Err(STALE.into()); }
        Self::stage(target, document.as_bytes()).map_err(String::from)
    }
}

#[derive(Default)]
pub(super) struct Form {
    document: Option<Document>,
    picker: Option<tokio::sync::oneshot::Sender<()>>,
    options: Options,
    source_path: String,
    sources: Vec<Arc<Source>>,
    last_id: usize,
    destination: String,
    review: Option<Arc<Review>>,
    generation: Arc<()>,
    pending: bool,
    note: String,
}

#[derive(Clone)]
enum Outcome {
    Selected(String, Option<Arc<Review>>),
    Added(Arc<Source>),
    Preview(Arc<Review>),
    Prepared(Arc<Export>),
    SavedRecipe(Arc<Export>),
    LoadedRecipe(recipe::Recipe),
}

#[derive(Clone)]
pub(super) struct Reply(Result<Outcome, String>);

#[derive(Clone)]
pub(super) enum Event {
    Open, OpenTemplate, OpenProfile, Pick, Close, Cancel,
    Recipe(recipe::Edit),
    Source(String), Add, Remove(usize), Earlier(usize), Clear,
    From(&'static str), To(&'static str), Filter(String), Exclude(String), Sort(bool), Deduplicate(bool),
    Preview, Destination(String), Confirm(Weak<()>), Finished(Weak<()>, Reply),
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("NodeConversion") }
}

impl Form {
    fn invalidate(&mut self) {
        if self.pending || self.review.is_some() { self.generation = Arc::new(()); }
        self.picker = None;
        self.review = None;
        self.destination.clear();
        self.pending = false;
        self.note.clear();
    }

    fn begin(&mut self, note: &str) -> Weak<()> {
        self.invalidate();
        // A fresh ticket also separates consecutive jobs after success or failure.
        self.generation = Arc::new(());
        self.pending = true;
        self.note.push_str(note);
        Arc::downgrade(&self.generation)
    }

    fn start(&mut self, note: &str, job: impl FnOnce(&Weak<()>) -> Result<Outcome, String> + Send + 'static) -> Task<Message> {
        let ticket = self.begin(note);
        Task::perform(async move {
            let worker = ticket.clone();
            let result = tokio::task::spawn_blocking(move || job(&worker)).await.unwrap_or_else(|_| Err(FAILED.into()));
            Event::Finished(ticket, Reply(result))
        }, Message::Convert)
    }

    fn current(&self, ticket: &Weak<()>) -> bool {
        ticket.ptr_eq(&Arc::downgrade(&self.generation))
    }

    fn finish(&mut self, result: Result<Outcome, String>) {
        self.pending = false;
        self.note.clear();
        match result {
            Ok(Outcome::Selected(path, review)) => {
                self.review = review;
                if self.review.is_some() { self.destination = path; } else { self.source_path = path; }
            }
            Ok(Outcome::Added(source)) => {
                self.source_path.clear();
                self.last_id = source.id;
                self.sources.push(source);
            }
            Ok(Outcome::Preview(review)) => self.review = Some(review),
            Ok(Outcome::SavedRecipe(file)) => {
                self.note = file.publish().map_or_else(String::from, |_| "已在本机新建处理链。".into());
            }
            Ok(Outcome::LoadedRecipe(recipe)) => {
                self.options.chain.replace(recipe);
                self.note = "已载入并启用。请核对步骤，返回转换后重新预览。".into();
            }
            Ok(Outcome::Prepared(export)) => match export.publish() {
                Ok(()) => {
                    if self.document.is_some() {
                        self.source_path.clear();
                        self.note = "已新建私有文件，未应用到配置。".into();
                    } else {
                        *self = Self::default();
                        self.note = "已新建节点文件，未应用到配置。已清空本次列表。".into();
                    }
                }
                Err(note) => self.note = note.into(),
            },
            Err(note) => self.note = note,
        }
    }

    fn update(&mut self, event: Event) -> Task<Message> {
        match event {
            Event::Finished(ticket, Reply(result)) => {
                if !self.pending || !self.current(&ticket) { return Task::none(); }
                self.picker = None;
                self.finish(result);
                return hub::top();
            }
            Event::Destination(value) if self.review.is_some() => {
                self.generation = Arc::new(());
                self.destination = value;
                self.note.clear();
            }
            Event::Cancel if !self.options.chain.open || self.pending => {
                self.invalidate();
                self.note = "已取消，未导出。".into();
                return hub::top();
            }
            event if self.document.is_some() => return self.update_document(event),
            Event::Recipe(edit) => {
                self.invalidate();
                return self.edit_recipe(edit);
            }
            Event::Cancel => {
                self.invalidate();
                return self.edit_recipe(recipe::Edit::Back);
            }
            Event::Add if !self.pending && !self.source_path.is_empty() => {
                let path = PathBuf::from(&self.source_path);
                let remaining = LIMIT - self.sources.iter().map(|s| s.text.len()).sum::<usize>();
                let id = self.last_id + 1;
                return self.start("正在读取本地列表…", move |_| Ok(Outcome::Added(Arc::new(load(id, path, remaining)?))));
            }
            Event::Preview if !self.pending && self.review.is_none() && !self.sources.is_empty() && self.source_path.is_empty() => {
                let sources = self.sources.clone();
                let options = self.options.clone();
                return self.start("正在本地预览…", move |_| Ok(Outcome::Preview(Arc::new(preview(&options, &sources)?))));
            }
            Event::Confirm(ticket) if self.current(&ticket) && !self.destination.is_empty() => {
                let Some(review) = self.review.take() else { return Task::none(); };
                let target = PathBuf::from(&self.destination);
                if self.sources.iter().any(|s| s.path == target) {
                    self.invalidate();
                    self.note = "不能使用来源文件路径，请另选新文件。".into();
                    return hub::top();
                }
                return self.start("正在核对预览并导出…", move |ticket| {
                    Ok(Outcome::Prepared(Arc::new(Export::prepare(&review, target, ticket)?)))
                });
            }
            Event::Open | Event::OpenTemplate | Event::OpenProfile | Event::Pick | Event::Close
                | Event::Confirm(_) | Event::Destination(_) | Event::Add | Event::Preview => (),
            edit => {
                self.invalidate();
                match edit {
                    Event::Source(value) => self.source_path = value,
                    Event::From(value) => self.options.from = value,
                    Event::To(value) => self.options.to = value,
                    Event::Filter(value) => self.options.filter = value,
                    Event::Exclude(value) => self.options.exclude = value,
                    Event::Sort(value) => self.options.sort = value,
                    Event::Deduplicate(value) => self.options.deduplicate = value,
                    Event::Remove(index) if index < self.sources.len() => { self.sources.remove(index); }
                    Event::Earlier(index) if index > 0 && index < self.sources.len() => self.sources.swap(index - 1, index),
                    Event::Clear => *self = Self::default(),
                    _ => (),
                }
            }
        }
        Task::none()
    }

    pub(super) fn view(&self, close: &'static str) -> Column<'_, Message> {
        if let Some(document) = self.document { return self.document_view(document, close); }
        if self.options.chain.open && !self.pending { return self.options.chain.view(&self.note); }
        let send = |event| Some(Message::Convert(event));
        let mut body = column![
            row![Page::Profile.heading("NODE CONVERSION", "节点转换", 20).width(Length::Fill),
                action(close, Tone::Panel, send(Event::Close))].align_y(Alignment::Center),
            caption("仅在本机转换节点列表。不下载订阅，不修改配置，也不发起连接。"),
        ];
        if !self.note.is_empty() { body = body.push(title(&self.note, 15)); }
        if self.pending {
            return column![panel(body.push(action("取消", Tone::Panel, send(Event::Cancel))))];
        }
        if let Some(review) = &self.review {
            return column![panel(body
                .push(record(title(&review.summary, 16)))
                .push(caption("新文件绝对路径。只新建，不覆盖来源或已有文件。"))
                .push(input(match self.options.to {
                    "uri-list" | "v2ray" => "/…/nodes.txt",
                    "surge-list" | "surge-mac" | "qx" | "loon" | "surfboard" => "/…/nodes.list",
                    "singbox" | "json" => "/…/nodes.json",
                    _ => "/…/nodes.yaml",
                }, &self.destination)
                    .on_input(|value| Message::Convert(Event::Destination(value))))
                .push(title("导出文件含明文凭据，请保存到只有你能访问的目录。", 16))
                .push(row![action("取消并修改", Tone::Panel, send(Event::Cancel)),
                    action("确认导出明文", Tone::Primary, (!self.destination.is_empty())
                        .then(|| Message::Convert(Event::Confirm(Arc::downgrade(&self.generation)))))]
                    .spacing(8)))];
        }
        let options = &self.options;
        let from = |key, label: &'static str| action(label, Tone::PanelChoice(options.from == key), send(Event::From(key)));
        let to = |key, label: &'static str| action(label, Tone::PanelChoice(options.to == key), send(Event::To(key)));
        let add = (!self.source_path.is_empty()).then_some(Message::Convert(Event::Add));
        body = body.push(caption(format!("来源格式：{} / 混合格式请选择逐文件自动识别，URI 列表支持 Base64。", options.from)))
            .push(row![from("uri-list", "URI 列表"), from("clash", "Clash"), from("surge-list", "Surge 列表"),
                from("singbox", "sing-box"), from("auto", "逐文件自动识别"), from("qx", "Quantumult X"),
                from("loon", "Loon")].spacing(6).wrap())
            .push(caption("UTF-8 文件绝对路径 / 每次添加一份，按顺序合并。"))
            .push(row![ui::with_submit(input("本地列表文件", &self.source_path)
                .on_input(|value| Message::Convert(Event::Source(value))), add.clone()),
                action("添加列表", Tone::Panel, add)].spacing(8).align_y(Alignment::Center));
        for (index, source) in self.sources.iter().enumerate() {
            body = body.push(record(row![caption(format!("第 {} 份 / 列表 {} / {} 字节", index + 1, source.id, source.text.len())).width(Length::Fill),
                action("上移", Tone::Panel, (index > 0).then_some(Message::Convert(Event::Earlier(index)))),
                action("移除", Tone::Panel, send(Event::Remove(index)))].spacing(8).align_y(Alignment::Center)));
        }
        let ready = !self.sources.is_empty() && self.source_path.is_empty();
        const EXTRA: [&str; 10] = ["surge-mac", "qx", "loon", "surfboard", "egern", "mihomo", "stash", "shadowrocket", "json", "v2ray"];
        let extras = iced::widget::pick_list(EXTRA.as_slice(), EXTRA.contains(&options.to).then_some(options.to),
            |value| Message::Convert(Event::To(value))).placeholder("更多目标格式").font(CJK).text_size(14).padding(10);
        let chain = &options.chain;
        let sort = if chain.enabled {
            action("仅按处理链执行", Tone::PanelChoice(false), None)
        } else {
            action(if options.sort { "按名称排序：开" } else { "按名称排序：关" },
                Tone::PanelChoice(options.sort), send(Event::Sort(!options.sort)))
        };
        column![panel(body
            .push(caption(format!("目标格式：{}", options.to)))
            .push(row![to("clash", "Clash YAML"), to("singbox", "sing-box JSON"), to("uri-list", "URI 列表"),
                to("surge-list", "Surge 列表"), extras].spacing(8).align_y(Alignment::Center).wrap())
            .push(row![
                column![caption("名称包含 / 正则表达式"),
                    input("可留空", &options.filter).on_input(|value| Message::Convert(Event::Filter(value)))].spacing(4),
                column![caption("名称排除 / 正则表达式"),
                    input("可留空", &options.exclude).on_input(|value| Message::Convert(Event::Exclude(value)))].spacing(4),
            ].spacing(8))
            .push(row![sort,
                action(if options.deduplicate { "相同节点去重：开" } else { "相同节点去重：关" },
                    Tone::PanelChoice(options.deduplicate), send(Event::Deduplicate(!options.deduplicate)))].spacing(8))
            .push(row![action("清空", Tone::Panel, send(Event::Clear)),
                action("预览转换", Tone::Primary, ready.then_some(Message::Convert(Event::Preview))),
                action(chain.label(), Tone::Panel, send(Event::Recipe(recipe::Edit::Open)))].spacing(8)))]
    }
}

impl Dashboard {
    pub(super) fn document_controls(&self) -> iced::Subscription<Message> {
        use iced::keyboard::{key::Named, Event::KeyPressed, Key};
        if !self.conversion.as_ref().is_some_and(|form| form.document.is_some()) {
            return iced::Subscription::none();
        }
        // A focused text input may consume Escape just to relinquish focus.
        // The ordinary window shortcut only receives ignored key events.
        iced::event::listen_with(|event, status, _| match (event, status) {
            (iced::Event::Keyboard(KeyPressed { key: Key::Named(Named::Escape), .. }),
                iced::event::Status::Captured) => Some(Message::Convert(Event::Cancel)),
            _ => None,
        })
    }

    pub(super) fn conversion_event(&mut self, event: Event) -> Task<Message> {
        match event {
            Event::Open | Event::OpenTemplate | Event::OpenProfile if self.can_choose_file() => {
                self.leave_sync();
                self.feeds.leave();
                self.health.reset();
                let document = match event {
                    Event::OpenTemplate => Some(Document::Template),
                    Event::OpenProfile => Some(Document::Profile { from: "clash", to: "clash" }),
                    _ => None,
                };
                self.conversion = Some(Form { document, ..Form::default() });
                hub::top()
            }
            Event::Cancel if self.conversion.as_ref().is_some_and(|form|
                form.document.is_some() && !form.pending && form.review.is_none()) => {
                self.conversion = None;
                hub::top()
            }
            Event::Close => {
                self.conversion = None;
                hub::top()
            }
            _ => match &mut self.conversion {
                Some(form) => form.update(event),
                None => Task::none(),
            },
        }
    }
}

struct Window {
    form: Form,
    appearance: Appearance,
    dark: bool,
}

impl Window {
    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Quit | Message::Convert(Event::Close) => {
                self.form = Form::default();
                iced::exit()
            }
            Message::CancelTakeover => self.form.update(Event::Cancel),
            Message::Convert(event) => self.form.update(event),
            Message::Focus(true) => iced::widget::focus_previous(),
            Message::Focus(false) => iced::widget::focus_next(),
            Message::Feeds(feeds::Event::Focus(true)) if self.appearance == Appearance::System => {
                Task::perform(desktop::system_dark(), Message::SystemDark)
            }
            Message::SystemDark(dark) => { self.dark = dark; Task::none() }
            _ => Task::none(),
        }
    }

    fn view(&self) -> Element<'_, Message> {
        stack![
            canvas::Canvas::new(RecoveryPaper).width(Length::Fill).height(Length::Fill),
            scrollable(self.form.view("退出").padding(16)).id(scrollable::Id::new("dashboard-body"))
                .width(Length::Fill).height(Length::Fill),
        ].into()
    }
}

pub(crate) fn convert_nodes(dark: bool) -> iced::Result {
    let appearance = if dark { Appearance::Dark } else { Appearance::load() };
    iced::application("ClashNext / 节点转换", Window::update, Window::view)
        .font(desktop::DISPLAY_FONT).font(desktop::UI_FONT).default_font(CJK)
        .window(iced::window::Settings {
            size: Size::new(680.0, 720.0), min_size: Some(Size::new(500.0, 360.0)),
            exit_on_close_request: false, ..Default::default()
        })
        .theme(|state: &Window| ui::theme(state.dark))
        .subscription(|_| window_controls())
        .run_with(move || {
            let read = if appearance == Appearance::System {
                Task::perform(desktop::system_dark(), Message::SystemDark)
            } else { Task::none() };
            (Window { form: Form::default(), appearance, dark: appearance == Appearance::Dark }, read)
        })
}
