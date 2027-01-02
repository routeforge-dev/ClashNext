//! Local, single-file conversions share the node converter's approval lifetime,
//! never its merge options, request format or revision domain.
use super::{action, caption, input, panel, read_local, record, title, ui,
    Alignment, Column, Event, Export, Form, Length, Message, Outcome, Page,
    Reply, Review, Task, Tone, Value, STALE};
use cn_client::{node_list::REQUEST_LIMIT, profile_conversion, sub_artifact, MAX_PROFILE_BYTES};
use iced::widget::{column, row};
use serde::Serialize;
use std::{path::{Path, PathBuf}, process::Stdio, sync::{Arc, Weak}};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "reviewed_documents_tests.rs"]
mod tests;

const INVALID: &str = "无法核对文件，请检查内容和格式后重新预览。";
const PICKER: &str = "无法打开文件选择器，请粘贴本地文件的绝对路径。";
const CANCELLED: &str = "已取消，未导出。";

#[derive(Clone, Copy)]
pub(super) enum Document {
    Template,
    Profile { from: &'static str, to: &'static str },
}

fn format_name(key: &str) -> &'static str {
    match key { "clash" => "Clash", "singbox" => "sing-box", "surge" => "Surge", _ => unreachable!() }
}

fn refusal(reply: &Value) -> String {
    match reply["status"].as_str() {
        Some("conflict") => STALE.into(),
        Some("unsupported") => {
            let category = match reply["category"].as_str() {
                Some("source_options") => "来源选项",
                Some("providers") => "外部节点或规则提供者",
                Some("encoding") => "目标格式编码",
                Some("size") => "文件大小",
                Some("readback") => "目标格式回读",
                Some("nodes") => "节点",
                Some("groups") => "策略组",
                Some("rules") => "规则",
                Some("dns") => "DNS",
                Some("takeover") => "接管或嗅探",
                Some("settings") => "其他设置",
                _ => "配置内容",
            };
            format!("无法无损转换：{category}。未导出，请调整来源或目标格式。")
        }
        _ => INVALID.into(),
    }
}

impl Document {
    fn read(self, path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        #[derive(Serialize)]
        struct Profile<'a> { from: &'a str, to: &'a str, profile: &'a str }
        match self {
            Self::Template => {
                let mut text = read_local(path, REQUEST_LIMIT, "模板不能超过 16 MiB。")?;
                Ok(Zeroizing::new(std::mem::take(&mut *text).into_bytes()))
            }
            Self::Profile { from, to } => {
                let text = read_local(path, MAX_PROFILE_BYTES, "完整配置不能超过 8 MiB。")?;
                let request = Profile { from, to, profile: &text };
                serde_json::to_vec(&request).map(Zeroizing::new).map_err(|_| INVALID)
            }
        }
    }

    fn request(self, raw: &[u8], revision: Option<&str>) -> Value {
        match self {
            Self::Template => sub_artifact::request(raw, revision),
            Self::Profile { .. } => profile_conversion::request(raw, revision),
        }
    }

    fn preview(self, path: &Path) -> Result<Review, String> {
        let raw = self.read(path)?;
        let mut reply = self.request(&raw, None);
        if reply["status"] != "preview" { return Err(refusal(&reply)); }
        let Value::String(revision) = reply["revision"].take() else { return Err(INVALID.into()); };
        let count = |key: &str| reply[key].as_u64().ok_or(INVALID);
        let kind = match self {
            Self::Template => match reply["kind"].as_str() {
                Some("rule-set") => "规则集",
                Some("module") => "模块",
                Some("subscription") => "订阅配置（Clash）",
                _ => return Err(INVALID.into()),
            }.to_owned(),
            Self::Profile { from, to } => format!("{} → {}  /  策略组 {}", format_name(from), format_name(to), count("groups")?),
        };
        let summary = format!("{kind}  /  节点 {}  /  规则 {}  /  {} 字节", count("nodes")?, count("rules")?, count("bytes")?);
        Ok(Review { raw, revision: Zeroizing::new(revision), summary })
    }

    fn prepare(self, review: &Review, source: &Path, target: PathBuf, ticket: &Weak<()>) -> Result<Export, String> {
        if source == target { return Err("请选择不同于来源的新文件。".into()); }
        if ticket.upgrade().is_none() { return Err(STALE.into()); }
        let mut reply = self.request(&review.raw, Some(&review.revision));
        if reply["status"] != "rendered" || reply["revision"].as_str() != Some(review.revision.as_str()) {
            return Err(refusal(&reply));
        }
        let Value::String(document) = reply["document"].take() else { return Err(INVALID.into()); };
        let document = Zeroizing::new(document);
        // The original bytes authorize the render. Reopening can only veto it,
        // including an edit to whitespace or a replaced symlink while reviewing.
        if ticket.upgrade().is_none() || self.read(source).map_err(|_| STALE)?.as_slice() != review.raw.as_slice() {
            return Err(STALE.into());
        }
        Export::stage_headers(target, document.as_bytes()).map_err(String::from)
    }
}

// Use the same isolated GTK runtime as the tray. Only a path travels on the
// private pipe; the chooser never opens the document or creates the target.
async fn choose(save: bool) -> Result<String, &'static str> {
    let result = tokio::process::Command::new("/usr/bin/python3")
        .args(["-I", "-c", include_str!("document_picker.py"), if save { "save" } else { "open" }])
        .env("GIO_USE_VFS", "local").stdin(Stdio::null()).stderr(Stdio::null())
        .kill_on_drop(true).output().await.map_err(|_| PICKER)?;
    if !result.status.success() { return Err(PICKER); }
    if result.stdout.is_empty() { return Err(CANCELLED); }
    String::from_utf8(result.stdout).map_err(|_| PICKER)
}

impl Form {
    pub(super) fn update_document(&mut self, event: Event) -> Task<Message> {
        let Some(document) = self.document else { return Task::none(); };
        match event {
            Event::Source(value) => {
                self.invalidate();
                self.source_path = value;
            }
            Event::From(key @ ("clash" | "surge" | "singbox")) | Event::To(key @ ("clash" | "singbox")) => {
                self.invalidate();
                if let Some(Document::Profile { from, to }) = &mut self.document {
                    if matches!(event, Event::From(_)) { *from = key; } else { *to = key; }
                }
            }
            Event::Destination(_) if self.pending => self.invalidate(),
            Event::Pick if !self.pending => {
                let review = self.review.take();
                if review.is_none() { self.source_path.clear(); }
                let ticket = self.begin("正在选择本地文件…");
                let (cancel, cancelled) = tokio::sync::oneshot::channel();
                self.picker = Some(cancel);
                return Task::perform(async move {
                    let result = tokio::select! {
                        _ = cancelled => Err(CANCELLED.into()),
                        path = choose(review.is_some()) => path.map(|path| Outcome::Selected(path, review)).map_err(String::from),
                    };
                    Event::Finished(ticket, Reply(result))
                }, Message::Convert);
            }
            Event::Preview if !self.pending && self.review.is_none() && !self.source_path.is_empty() => {
                let source = PathBuf::from(&self.source_path);
                return self.start("正在本地预览…", move |_| Ok(Outcome::Preview(Arc::new(document.preview(&source)?))));
            }
            Event::Confirm(ticket) if self.current(&ticket) && !self.destination.is_empty() => {
                let Some(review) = self.review.take() else { return Task::none(); };
                let source = PathBuf::from(&self.source_path);
                let target = PathBuf::from(std::mem::take(&mut self.destination));
                return self.start("正在核对预览并导出…", move |ticket| {
                    Ok(Outcome::Prepared(Arc::new(document.prepare(&review, &source, target, ticket)?)))
                });
            }
            _ => (),
        }
        Task::none()
    }

    pub(super) fn document_view(&self, document: Document, close: &'static str) -> Column<'_, Message> {
        let send = |event| Some(Message::Convert(event));
        let heading = match document {
            Document::Template => Page::Profile.heading("TEMPLATE OUTPUT", "模板产物", 20),
            Document::Profile { .. } => Page::Profile.heading("PROFILE CONVERSION", "完整配置转换", 20),
        };
        let mut body = column![
            row![heading.width(Length::Fill), action(close, Tone::Panel, send(Event::Close))].align_y(Alignment::Center),
            caption("仅处理一个本地文件。不联网，不应用到当前配置。"),
        ];
        if !self.note.is_empty() { body = body.push(title(&self.note, 15)); }
        if self.pending {
            return column![panel(body.push(action("取消", Tone::Panel, send(Event::Cancel))))];
        }
        if let Some(review) = &self.review {
            return column![panel(body
                .push(record(title(&review.summary, 16)))
                .push(title("文件可能含明文凭据，请保存在仅自己可访问的目录。", 15))
                .push(caption("选择新文件或粘贴绝对路径。不会覆盖已有文件。"))
                .push(row![input("新文件路径（已隐藏）", &self.destination).secure(true)
                    .on_input(|value| Message::Convert(Event::Destination(value))),
                    action("选择位置", Tone::Panel, send(Event::Pick))].spacing(8).align_y(Alignment::Center))
                .push(row![action("取消并修改", Tone::Panel, send(Event::Cancel)),
                    action("确认导出明文", Tone::Primary, (!self.destination.is_empty())
                        .then(|| Message::Convert(Event::Confirm(Arc::downgrade(&self.generation)))))]
                    .spacing(8)))];
        }
        body = match document {
            Document::Template => body
                .push(title("选择版本 1 的 JSON 模板。产物由 artifact.kind 决定。", 16))
                .push(caption("规则集 / rule-set：填写 behavior、format 和不带策略的 rules。"))
                .push(caption("模块 / module：填写 name 和 rules，可附 hosts；不支持脚本。"))
                .push(caption("订阅 / subscription：填写 selector、输出为 Clash 的 nodes 和有序 rules。")),
            Document::Profile { from, to } => {
                let source = |key| action(format_name(key), Tone::PanelChoice(from == key), send(Event::From(key)));
                let target = |key| action(format_name(key), Tone::PanelChoice(to == key), send(Event::To(key)));
                body.push(caption(format!("来源格式：{} / 包含策略组、规则和设置的独立配置。", format_name(from))))
                    .push(row![source("clash"), source("surge"), source("singbox")].spacing(8))
                    .push(caption(format!("目标格式：{} / 无法无损转换时停止导出。", format_name(to))))
                    .push(row![target("clash"), target("singbox")].spacing(8))
            }
        };
        let preview = (!self.source_path.is_empty()).then_some(Message::Convert(Event::Preview));
        column![panel(body.push(caption("选择 UTF-8 文件或粘贴绝对路径，不使用符号链接。"))
            .push(row![ui::with_submit(input("来源路径（已隐藏）", &self.source_path).secure(true)
                .on_input(|value| Message::Convert(Event::Source(value))), preview.clone()),
                action("选择文件", Tone::Panel, send(Event::Pick))].spacing(8).align_y(Alignment::Center))
            .push(action("预览文件", Tone::Primary, preview)))]
    }
}
