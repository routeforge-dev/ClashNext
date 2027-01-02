//! Offline conversion tools shared by the inline picker and full-screen dashboard.
mod documents;
use crate::{sub::{ListJob, ListSource, ListTarget}, tui::terminal_ui::{query_tail, review_rows}};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use std::path::PathBuf;

#[derive(Clone, Copy)]
pub(crate) enum Ink { Title(crate::tui::TitleInk), Focus, Detail, Help, Text }

pub(crate) fn edit_text(text: &mut String, key: KeyCode, ctrl: bool) -> bool {
    match key {
        KeyCode::Char('u' | 'U') if ctrl => text.clear(),
        KeyCode::Backspace => { text.pop(); }
        KeyCode::Char(c) if !ctrl && !c.is_control() && text.len() < 4096 => text.push(c),
        _ => return false,
    }
    true
}

pub(crate) fn new_file_directory(output: &str) -> Result<[u64; 2], &'static str> {
    let path = std::path::Path::new(output);
    if path.try_exists().map_err(|_| "无法检查输出位置")? { return Err("文件已存在，请选择新文件。"); }
    crate::parent_id(path).map_err(|_| "无法打开输出目录")
}

const FROM: [(ListSource, &str); 7] = [
    (ListSource::UriList, "URI / Base64"), (ListSource::Clash, "Clash"),
    (ListSource::SurgeList, "Surge"), (ListSource::Singbox, "sing-box"),
    (ListSource::Qx, "Quantumult X"), (ListSource::Loon, "Loon"),
    (ListSource::Auto, "逐文件自动识别"),
];
pub(crate) const TO: [(ListTarget, &str); 14] = [
    (ListTarget::Clash, "Clash"), (ListTarget::Singbox, "sing-box"),
    (ListTarget::UriList, "URI 列表"), (ListTarget::SurgeList, "Surge 列表"),
    (ListTarget::SurgeMac, "Surge Mac"), (ListTarget::Loon, "Loon"), (ListTarget::Qx, "Quantumult X"),
    (ListTarget::Surfboard, "Surfboard"), (ListTarget::Egern, "Egern"), (ListTarget::Shadowrocket, "Shadowrocket"),
    (ListTarget::Stash, "Stash"), (ListTarget::Mihomo, "Clash.Meta / Mihomo"),
    (ListTarget::Json, "JSON"), (ListTarget::V2ray, "V2Ray / Base64"),
];

#[derive(Default)]
struct Form {
    // Inputs have their own rows: separators in a valid filename are never interpreted as another file.
    sources: Vec<String>,
    output: String,
    include: String,
    exclude: String,
    from: usize,
    to: usize,
    deduplicate: bool,
    sort: bool,
    chain: crate::recipe_ui::Chain,
    focus: usize,
    message: String,
}

struct Review {
    directory: [u64; 2],
    result: cn_ir::node_list::Converted,
    receipts: Vec<String>,
    page: usize,
}

impl Form {
    fn preview(&self) -> Result<Review, String> {
        if self.sources.iter().any(String::is_empty) || self.output.is_empty() {
            return Err("请填写输入和新建文件的路径。".into());
        }
        let directory = new_file_directory(&self.output)?;
        let recipe = self.chain.recipe()?;
        let job = ListJob {
            from: FROM[self.from].0, to: Some(TO[self.to].0),
            input: self.sources.iter().map(PathBuf::from).collect(),
            filter: (!self.include.is_empty()).then(|| self.include.clone()),
            exclude: (!self.exclude.is_empty()).then(|| self.exclude.clone()),
            deduplicate: self.deduplicate, sort: self.sort && recipe.is_none(), recipe: None,
        };
        let result = job.render(recipe.as_ref())?;
        let receipts = self.chain.receipts(&result);
        Ok(Review { directory, result, receipts, page: 0 })
    }

    fn edit(&mut self, key: KeyCode, ctrl: bool) {
        let n = self.sources.len();
        match key {
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % (n + 7),
            KeyCode::BackTab | KeyCode::Up => self.focus = (self.focus + n + 6) % (n + 7),
            KeyCode::Char('n' | 'N') if ctrl => {
                self.focus = n;
                self.sources.push(String::new());
            }
            KeyCode::Delete if self.focus < n && n > 1 => { self.sources.remove(self.focus); }
            _ if self.focus < n + 3 => {
                let text = match self.focus.checked_sub(n) {
                    None => &mut self.sources[self.focus],
                    Some(0) => &mut self.output,
                    Some(1) => &mut self.include,
                    _ => &mut self.exclude,
                };
                if !edit_text(text, key, ctrl) { return; }
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') => match self.focus - n {
                3 => self.from = (self.from + if key == KeyCode::Left { FROM.len() - 1 } else { 1 }) % FROM.len(),
                4 => self.to = (self.to + if key == KeyCode::Left { TO.len() - 1 } else { 1 }) % TO.len(),
                5 => self.deduplicate = !self.deduplicate,
                _ if self.chain.active() => {
                    self.message = " 排序由处理链决定，Ctrl+R 编辑。".into();
                    return;
                }
                _ => self.sort = !self.sort,
            },
            _ => return,
        }
        self.message.clear();
    }

    fn fields(&self) -> Vec<(String, &str)> {
        let mut rows: Vec<_> = self.sources.iter().enumerate()
            .map(|(i, path)| (format!("来源 {}", i + 1), path.as_str())).collect();
        rows.extend([
            ("新文件".into(), self.output.as_str()), ("包含".into(), self.include.as_str()),
            ("排除".into(), self.exclude.as_str()), ("输入".into(), FROM[self.from].1),
            ("输出".into(), TO[self.to].1), ("去重".into(), if self.deduplicate { "相同节点" } else { "关闭" }),
            ("排序".into(), if self.chain.active() { "按处理链" } else if self.sort { "按名称" } else { "来源顺序" }),
        ]);
        rows
    }
}

pub(crate) fn run(client: Option<&crate::live_cli::LiveClient>, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
    let mut form = Form { sources: vec![String::new()], ..Form::default() };
    let mut pending: Option<Review> = None;
    loop {
        let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let (w, h) = (usize::from(cols.saturating_sub(1)), usize::from(rows.saturating_sub(1)));
        let mut lines = vec![(Ink::Title(crate::tui::TitleInk::Subscriptions), " // CONVERT │ 节点转换".into())];
        let mut fits = w >= 38 && h >= 13;
        let mut last_page = 0;
        if fits {
            let fields = form.fields();
            if let Some(review) = &pending {
                for (name, value) in fields {
                    let Some(parts) = review_rows(&format!(" {name} │ {value}"), w, h.saturating_sub(lines.len() + 3)) else {
                        fits = false;
                        break;
                    };
                    lines.extend(parts.into_iter().map(|text| (Ink::Text, text)));
                }
                let doc = &review.result;
                lines.push((Ink::Detail, format!(" 节点 {} / 排除 {} / 重复 {}", doc.nodes, doc.filtered, doc.duplicates)));
                if !review.receipts.is_empty() {
                    // Never hide the approved inputs or destination. Page long receipts
                    // separately, allowing confirmation only on the final page.
                    let mut page_rows = h.saturating_sub(lines.len() + 2);
                    if page_rows < review.receipts.len() { page_rows = page_rows.saturating_sub(1); }
                    if page_rows == 0 || review.receipts.iter().any(|row| ratatui::text::Span::raw(row.as_str()).width() > w) {
                        fits = false;
                    } else {
                        last_page = (review.receipts.len() - 1) / page_rows;
                        lines.extend(review.receipts.iter().skip(review.page * page_rows).take(page_rows)
                            .map(|row| (Ink::Text, row.clone())));
                        if last_page > 0 {
                            lines.push((Ink::Help, format!(" ←→ 步骤记录 {}/{}", review.page + 1, last_page + 1)));
                        }
                    }
                }
                lines.push((Ink::Detail, " 输出含明文凭据，仅保存到私有目录。".into()));
                let keys = if review.page == last_page { " [y] 确认新建   [Esc] 返回修改" } else { " [→] 继续审阅  [Esc] 返回修改" };
                lines.push((Ink::Focus, keys.into()));
            } else {
                lines.push((Ink::Help, " Ctrl+T 模板产物  Ctrl+P 完整配置转换".into()));
                let window = h - 6;
                let start = (form.focus + 1).saturating_sub(window);
                for (index, (name, value)) in fields.into_iter().enumerate().skip(start).take(window) {
                    let active = form.focus == index;
                    let cursor = if active && index < form.sources.len() + 3 { "_" } else { "" };
                    let tail = query_tail(value, w.saturating_sub(16));
                    lines.push((if active { Ink::Focus } else { Ink::Text },
                                format!(" {name} │ {}{tail}{cursor}", if tail.len() < value.len() { "…" } else { "" })));
                }
                lines.push((Ink::Detail, if form.message.is_empty() { " 仅读本机文件，包含与排除使用正则。".into() } else { form.message.clone() }));
                lines.push((Ink::Help, " Tab 切换  ←/→ 选择  Ctrl+U 清空".into()));
                let shortcuts = if w >= 48 { " Ctrl+N 添加来源  Del 移除来源  Ctrl+R 处理链" }
                    else { " Ctrl+N 加源 Del 删源 Ctrl+R 处理链" };
                lines.push((Ink::Help, shortcuts.into()));
                lines.push((Ink::Help, " Enter 预览  Esc 返回  F11 测试  F1 抓包".into()));
            }
        }
        if !fits {
            lines.truncate(1);
            lines.push((Ink::Detail, "请扩大终端，Esc 返回".into()));
            lines.truncate(h);
        }
        draw(&lines, w)?;
        let event = event::read().map_err(|e| e.to_string())?;
        if matches!(event, Event::Resize(..)) { pending = None; continue; }
        let Event::Key(key) = event else { continue; };
        if key.kind != KeyEventKind::Press { continue; }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c' | 'C')) { return Ok(()); }
        if key.code == KeyCode::Esc {
            if pending.take().is_none() { return Ok(()); }
            continue;
        }
        if !fits { continue; }
        if ctrl {
            if let Some(tool) = documents::Tool::shortcut(key.code) {
                pending = None;
                form.message.clear();
                tool.run(&mut draw)?;
                continue;
            }
        }
        if ctrl && matches!(key.code, KeyCode::Char('r' | 'R')) {
            // Entering the editor revokes approval, even if the user later cancels an edit.
            pending = None;
            form.message.clear();
            form.chain.run(&mut draw)?;
            continue;
        }
        if let Some(review) = pending.as_mut() {
            match key.code {
                KeyCode::Left => { review.page = review.page.saturating_sub(1); continue; }
                KeyCode::Right if review.page < last_page => { review.page += 1; continue; }
                KeyCode::Char('y') if key.modifiers.is_empty() && review.page == last_page => (),
                _ => continue,
            }
            let approved = pending.take().unwrap();
            // Publish only the bytes that were reviewed, never a re-read of a replaced source.
            form.message = match crate::sync_cli::publish_document(std::path::Path::new(&form.output),
                approved.result.document.as_bytes(), approved.directory) {
                Ok(()) => " 已新建节点文件".into(),
                Err(error) => error,
            };
        } else if key.code == KeyCode::F(11) {
            crate::dns_lab_ui::run(None, &mut draw)?;
        } else if key.code == KeyCode::F(1) {
            crate::capture::ui::run(client, &mut draw)?;
        } else if key.code == KeyCode::Enter {
            match form.preview() {
                Ok(doc) => pending = Some(doc),
                Err(error) => form.message = error,
            }
        } else {
            form.edit(key.code, ctrl);
        }
    }
}
