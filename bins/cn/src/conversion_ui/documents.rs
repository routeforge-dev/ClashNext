//! Private single-file tools. Only typed summaries and fixed labels reach either renderer.
use super::{edit_text, new_file_directory, Ink};
use crate::{sync_cli::{publish_document, read_document}, tui::TitleInk};
use cn_client::{profile_conversion, sub_artifact};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ring::digest::{digest, Digest, SHA256};
use serde_json::Value;
use std::{path::Path, time::{Duration, Instant}};
use zeroize::Zeroizing;

const INPUTS: [(&str, &str); 3] = [("clash", "Clash"), ("surge", "Surge"), ("singbox", "sing-box")];
const OUTPUTS: [(&str, &str); 2] = [("clash", "Clash"), ("singbox", "sing-box")];
const STALE: &str = "审阅已失效，请重新预览";
const INVALID: &str = "文件无效，请检查内容和格式";
const LIFETIME: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Tool { Template, Profile }

impl Tool {
    pub(super) fn shortcut(code: KeyCode) -> Option<Self> {
        match code {
            KeyCode::Char('t' | 'T') => Some(Self::Template),
            KeyCode::Char('p' | 'P') => Some(Self::Profile),
            _ => None,
        }
    }

    fn read(self, path: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let limit = match self {
            Self::Template => cn_client::node_list::REQUEST_LIMIT,
            Self::Profile => cn_client::MAX_PROFILE_BYTES,
        };
        read_document(Path::new(path), limit as u64).map_err(|_| "请选限额内的非空本机普通文件")
    }

    fn request(self, bytes: &[u8], expected: Option<&str>) -> Value {
        match self {
            Self::Template => sub_artifact::request(bytes, expected),
            Self::Profile => profile_conversion::request(bytes, expected),
        }
    }
}

#[derive(serde::Serialize)]
struct Profile<'a> {
    from: &'a str,
    to: &'a str,
    profile: &'a str,
}

struct Form {
    tool: Tool,
    paths: [Zeroizing<String>; 2],
    from: usize,
    to: usize,
    focus: usize,
}

struct Review {
    directory: [u64; 2],
    original: Digest,
    request: Zeroizing<Vec<u8>>,
    revision: Zeroizing<String>,
    deadline: Instant,
    kind: &'static str,
    nodes: u64,
    groups: Option<u64>,
    rules: u64,
    bytes: u64,
}

fn loss(category: &Value) -> &'static str {
    match category.as_str() {
        Some("source_options") => "无法无损转换：来源选项",
        Some("providers") => "无法无损转换：依赖外部提供者",
        Some("encoding") => "无法无损转换：目标格式",
        Some("size") => "无法无损转换：超出大小限制",
        Some("readback") => "无法无损转换：回读失败",
        Some("nodes") => "无法无损转换：节点",
        Some("groups") => "无法无损转换：策略组",
        Some("rules") => "无法无损转换：规则",
        Some("dns") => "无法无损转换：DNS",
        Some("takeover") => "无法无损转换：接管或嗅探",
        Some("settings") => "无法无损转换：其他设置",
        _ => "无法无损转换，请更换输出格式",
    }
}

impl Form {
    fn new(tool: Tool) -> Self {
        Self { tool, paths: Default::default(), from: 0, to: 0, focus: 0 }
    }

    fn preview(&self) -> Result<Review, &'static str> {
        for path in &self.paths {
            // Never accept a silently truncated destination, URL or UNC share.
            if path.is_empty() || path.len() >= 4096 || path.contains("://")
                || matches!(path.as_bytes(), [b'/' | b'\\', b'/' | b'\\', ..]) {
                return Err("请填写本机来源和新文件路径");
            }
        }
        let directory = new_file_directory(&self.paths[1])?;
        let source = self.tool.read(&self.paths[0])?;
        let original = digest(&SHA256, &source);
        let request = match self.tool {
            Tool::Template => source,
            Tool::Profile => {
                let body = Profile {
                    from: INPUTS[self.from].0,
                    to: OUTPUTS[self.to].0,
                    profile: std::str::from_utf8(&source).map_err(|_| INVALID)?,
                };
                Zeroizing::new(serde_json::to_vec(&body).map_err(|_| INVALID)?)
            }
        };
        let mut reply = self.tool.request(&request, None);
        match reply["status"].as_str() {
            Some("unsupported") => return Err(loss(&reply["category"])),
            Some("preview") => (),
            _ => return Err(INVALID),
        }
        let (kind, groups) = match self.tool {
            Tool::Template => (match reply["kind"].as_str() {
                Some("rule-set") => "规则集",
                Some("module") => "模块",
                Some("subscription") => "订阅配置 / Clash",
                _ => return Err(INVALID),
            }, None),
            Tool::Profile => (OUTPUTS[self.to].1, Some(reply["groups"].as_u64().ok_or(INVALID)?)),
        };
        let Value::String(revision) = reply["revision"].take() else { return Err(INVALID); };
        Ok(Review {
            directory, original, request, revision: Zeroizing::new(revision),
            deadline: Instant::now() + LIFETIME, kind, groups,
            nodes: reply["nodes"].as_u64().ok_or(INVALID)?,
            rules: reply["rules"].as_u64().ok_or(INVALID)?,
            bytes: reply["bytes"].as_u64().ok_or(INVALID)?,
        })
    }

    fn save(&self, review: Review) -> Result<(), &'static str> {
        if Instant::now() >= review.deadline { return Err(STALE); }
        // Replay only the in-memory request. Re-reading is a veto, never a new source of output.
        let mut reply = self.tool.request(&review.request, Some(&review.revision));
        if reply["status"] != "rendered" || reply["revision"].as_str() != Some(review.revision.as_str()) {
            return Err(STALE);
        }
        let Value::String(text) = reply["document"].take() else { return Err(STALE); };
        let document = Zeroizing::new(text);
        let current = self.tool.read(&self.paths[0]).map_err(|_| STALE)?;
        if digest(&SHA256, &current).as_ref() != review.original.as_ref()
            || document.len() as u64 != review.bytes || Instant::now() >= review.deadline {
            return Err(STALE);
        }
        publish_document(Path::new(self.paths[1].as_str()), document.as_bytes(), review.directory)
            .map_err(|_| "请检查保存位置，不覆盖已有文件")
    }

    fn edit(&mut self, key: KeyCode, ctrl: bool) {
        let n = if self.tool == Tool::Template { 2 } else { 4 };
        match key {
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % n,
            KeyCode::BackTab | KeyCode::Up => self.focus = (self.focus + n - 1) % n,
            _ if self.focus < 2 => { edit_text(&mut self.paths[self.focus], key, ctrl); }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') => {
                let (pos, len) = if self.focus == 2 { (&mut self.from, INPUTS.len()) }
                    else { (&mut self.to, OUTPUTS.len()) };
                *pos = (*pos + if key == KeyCode::Left { len - 1 } else { 1 }) % len;
            }
            _ => (),
        }
    }

    fn lines(&self, pending: Option<&Review>, message: &str) -> Vec<(Ink, String)> {
        let title = match self.tool {
            Tool::Template => " // ARTIFACT │ 模板产物",
            Tool::Profile => " // PROFILE │ 完整配置转换",
        };
        let mut rows = vec![(Ink::Title(TitleInk::Subscriptions), title.into())];
        if let Some(review) = pending {
            rows.push((Ink::Text, format!(" 产物 │ {}", review.kind)));
            rows.push((Ink::Text, format!(" 节点 │ {}", review.nodes)));
            if let Some(n) = review.groups { rows.push((Ink::Text, format!(" 策略组 │ {n}"))); }
            rows.push((Ink::Text, format!(" 规则 │ {}", review.rules)));
            rows.push((Ink::Text, format!(" 大小 │ {} B", review.bytes)));
            rows.push((Ink::Detail, " 可能含明文凭据，仅存入私有目录".into()));
            rows.push((Ink::Help, " 不应用，不覆盖。审阅有效期 5 分钟".into()));
            rows.push((Ink::Focus, " [y] 确认新建   [Esc] 返回修改".into()));
            return rows;
        }
        let mut field = |index: usize, label: &str, value: &str| {
            let (ink, mark) = if self.focus == index { (Ink::Focus, '>') } else { (Ink::Text, ' ') };
            rows.push((ink, format!(" {mark} {label} │ {value}")));
        };
        for (i, path) in self.paths.iter().enumerate() {
            let label = if i == 0 { "来源路径" } else { "新文件路径" };
            if path.is_empty() { field(i, label, "待输入（隐藏）"); }
            else { field(i, label, &format!("已填 {} 字节", path.len())); }
        }
        if self.tool == Tool::Profile {
            field(2, "输入格式", INPUTS[self.from].1);
            field(3, "输出格式", OUTPUTS[self.to].1);
            rows.push((Ink::Detail, " 单个本机配置，最多 8 MiB".into()));
            rows.push((Ink::Text, " ←→ 切换格式，含策略组和路由规则".into()));
        } else {
            rows.push((Ink::Detail, " 本机 JSON 模板 v1，最多 16 MiB".into()));
            rows.push((Ink::Text, " rule-set     规则集 / 无策略规则".into()));
            rows.push((Ink::Text, " module       模块 / 规则或 Hosts".into()));
            rows.push((Ink::Text, " subscription 订阅 / 节点、组与规则".into()));
        }
        rows.push((Ink::Detail, format!(" {}", if message.is_empty() { "仅离线另存，不应用，不覆盖" } else { message })));
        rows.push((Ink::Help, " Tab 切换字段  Ctrl+U 清空路径".into()));
        rows.push((Ink::Help, " Enter 预览  Esc 返回节点转换".into()));
        rows
    }
}

impl Tool {
    pub(super) fn run(self, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
        let mut form = Form::new(self);
        let mut pending: Option<Review> = None;
        let mut message = "";
        loop {
            let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
            let (w, h) = (usize::from(cols.saturating_sub(1)), usize::from(rows.saturating_sub(1)));
            let fits = w >= 38 && h >= 10;
            if fits {
                draw(&form.lines(pending.as_ref(), message), w)?;
            } else {
                pending = None;
                draw(&[(Ink::Detail, "请扩大终端，Esc 返回".into())][..h.min(1)], w)?;
            }
            if let Some(review) = &pending {
                let remaining = review.deadline.saturating_duration_since(Instant::now());
                if !event::poll(remaining).map_err(|e| e.to_string())? {
                    pending = None;
                    message = STALE;
                    continue;
                }
            }
            let key = match event::read().map_err(|e| e.to_string())? {
                Event::Key(key) if key.kind == KeyEventKind::Press => key,
                Event::Resize(..) | Event::FocusLost => { pending = None; continue; }
                _ => continue,
            };
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            if key.code == KeyCode::F(9) || (ctrl && matches!(key.code, KeyCode::Char('c' | 'C'))) {
                return Ok(());
            }
            if key.code == KeyCode::Esc {
                if pending.take().is_none() { return Ok(()); }
                message = "已取消审阅";
                continue;
            }
            if !fits { continue; }
            message = "";
            if let Some(review) = pending.take() {
                if key.code == KeyCode::Char('y') && key.modifiers.is_empty() {
                    message = match form.save(review) {
                        Ok(()) => {
                            form.paths[1].clear();
                            form.focus = 1;
                            "已新建私有文件，未应用"
                        }
                        Err(reason) => reason,
                    };
                    continue;
                }
                // An edit consumes the review before it can touch the draft.
                message = "已取消审阅";
            } else if key.code == KeyCode::Enter {
                match form.preview() {
                    Ok(review) => pending = Some(review),
                    Err(reason) => message = reason,
                }
                continue;
            }
            form.edit(key.code, ctrl);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn stale_or_misdirected_approval_cannot_create_a_document() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let folder = root.path().join("private");
        fs::create_dir(&folder).unwrap();
        let output = folder.join("export");
        let mut form = Form::new(Tool::Template);
        form.paths[0].push_str(source.to_str().unwrap());
        form.paths[1].push_str(output.to_str().unwrap());
        fs::write(&source, br#"{"version":1,"artifact":{"kind":"rule-set","behavior":"domain","format":"json","rules":["private.test"]}}"#).unwrap();
        let mut expired = form.preview().unwrap();
        expired.deadline = Instant::now();
        assert_eq!(form.save(expired), Err(STALE));
        assert!(!output.exists());
        let old = form.preview().unwrap();
        fs::write(&source, br#"{"version":1,"artifact":{"kind":"rule-set","behavior":"domain","format":"json","rules":["different.test"]}}"#).unwrap();
        let mut review = form.preview().unwrap();
        review.revision = old.revision;
        assert_eq!(form.save(review), Err(STALE));
        assert!(!output.exists());
        let review = form.preview().unwrap();
        fs::rename(&folder, root.path().join("moved")).unwrap();
        fs::create_dir(&folder).unwrap();
        assert!(form.save(review).is_err());
        assert!(!output.exists());
        assert_eq!(fs::read_dir(root.path().join("moved")).unwrap().count(), 0);
    }
}
