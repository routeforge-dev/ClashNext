//! Local-only recipe editor. The CLI, inline picker and dashboard share the
//! same field controls. Only a versioned recipe crosses the conversion boundary.
use crate::{
    conversion_ui::{edit_text, new_file_directory, Ink},
    sync_cli::{publish_document, read_document},
    tui::{terminal_ui::{query_tail, review_rows}, TitleInk},
};
use cn_ir::node_list::{recipe::Recipe, Converted};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use serde_json::{json, Value};
use std::path::Path;

const LIMIT: usize = 65536;
const MAX_STEPS: usize = 32;
const INVALID: &str = "处理链格式无效，仅支持本机内置操作。";

#[derive(Clone, Copy)]
enum Field {
    Name, Protocols, MinPort, MaxPort, Source, Tls, Udp, Ipv6, Regions, EndpointValid, RemoveFlag, KeepLast,
    Text, Pattern, Replacement, Priority, By, Descending, SetUdp, SetTfo,
}
use Field::*;
const CONDITIONS: &[Field] = &[Name, Protocols, MinPort, MaxPort, Source, Tls, Udp, Ipv6, Regions, EndpointValid];

struct Operation {
    key: &'static str,
    title: &'static str,
    conditional: bool,
    fields: &'static [Field],
}

const OPS: &[Operation] = &[
    Operation { key: "keep", title: "保留", conditional: true, fields: &[] },
    Operation { key: "remove", title: "移除", conditional: true, fields: &[] },
    Operation { key: "prefix", title: "前缀", conditional: false, fields: &[Text] },
    Operation { key: "suffix", title: "后缀", conditional: false, fields: &[Text] },
    Operation { key: "rename", title: "改名", conditional: false, fields: &[Pattern, Replacement] },
    Operation { key: "priority", title: "优先级", conditional: false, fields: &[Priority] },
    Operation { key: "sort", title: "排序", conditional: false, fields: &[By, Descending] },
    Operation { key: "set", title: "设置", conditional: true, fields: &[SetUdp, SetTfo] },
    Operation { key: "flag", title: "地区标记", conditional: false, fields: &[RemoveFlag] },
    Operation { key: "deduplicate", title: "节点去重", conditional: false, fields: &[KeepLast] },
];

fn operation(step: &Value) -> Option<&'static Operation> {
    OPS.iter().find(|op| step["op"] == op.key)
}

impl Field {
    fn spec(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Name => ("name", "名称正则", "条件同时满足才匹配；至少填一项"),
            Protocols => ("protocols", "协议标记", "逗号分隔，如 SS,SOCKS5,HTTP"),
            MinPort => ("min_port", "最小端口", "含边界，1 到 65535"),
            MaxPort => ("max_port", "最大端口", "含边界，1 到 65535"),
            Source => ("source", "来源序号", "从 1 开始，按输入文件顺序"),
            Tls => ("tls", "匹配 TLS", "节点是否启用 TLS"),
            Udp => ("udp", "匹配 UDP", "节点是否启用 UDP"),
            Ipv6 => ("ipv6", "匹配 IPv6", "服务器地址是否为 IPv6 字面量"),
            Regions => ("regions", "名称地区", "如 HK,JP，仅按名称，不测出口"),
            EndpointValid => ("endpoint_valid", "地址有效", "仅检查地址和端口，不联网"),
            RemoveFlag => ("remove", "地区标记", "只处理标注唯一的地区"),
            KeepLast => ("keep_last", "保留位置", "仅合并除名称外完全相同的节点"),
            Text => ("text", "添加文本", "按原样添加，最多 256 字节"),
            Pattern => ("pattern", "查找正则", "替换所有匹配项"),
            Replacement => ("replacement", "替换文本", "字面替换，留空删除匹配内容"),
            Priority => ("patterns", "优先正则", "Ctrl+N 加一项  Del 移除  先匹配优先"),
            By => ("by", "排序依据", "名称 / 协议 / 端口 / 来源"),
            Descending => ("descending", "排序方向", "同值保持原顺序"),
            SetUdp => ("udp", "写入 UDP", "仅修改匹配节点，不限表示不修改"),
            SetTfo => ("tfo", "写入 TFO", "仅修改匹配节点，不限表示不修改"),
        }
    }

    fn choices(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Tls | Udp | Ipv6 | SetUdp | SetTfo | EndpointValid => &[("", "不限"), ("true", "是"), ("false", "否")],
            RemoveFlag => &[("false", "添加"), ("true", "移除前缀")],
            KeepLast => &[("false", "第一条"), ("true", "最后一条")],
            By => &[("name", "名称"), ("protocol", "协议"), ("port", "端口"), ("source", "来源")],
            Descending => &[("false", "升序"), ("true", "降序")],
            _ => &[],
        }
    }

    fn choice(self, value: &str) -> Option<usize> {
        self.choices().iter().position(|(key, _)| *key == value)
    }

    fn condition(self) -> bool {
        matches!(self, Name | Protocols | MinPort | MaxPort | Source | Tls | Udp | Ipv6 | Regions | EndpointValid)
    }

    fn parse(self, value: &str) -> Result<Value, &'static str> {
        match self {
            Name | Pattern | Priority => {
                if value.is_empty() || value.len() > 1024 || regex::RegexBuilder::new(value).size_limit(1 << 20).build().is_err() {
                    return Err("正则无效或过长");
                }
            }
            Regions => {
                let codes: Vec<_> = value.split(',').map(str::trim).collect();
                if codes.len() > 32 || codes.iter().any(|code| code.len() != 2 || cn_ir::node_list::recipe::region_hint(code)
                    .is_none_or(|cc| !cc.eq_ignore_ascii_case(code))) { return Err("请输入支持的两字母地区代码"); }
                return Ok(json!(codes));
            }
            Protocols => {
                let badges: Vec<_> = value.split(',').map(str::trim).collect();
                if badges.len() > 32 || badges.iter().any(|s| s.is_empty() || s.len() > 256 || s.chars().any(char::is_control)) {
                    return Err("协议标记无效，最多 32 项");
                }
                return Ok(json!(badges));
            }
            MinPort | MaxPort => return value.parse::<u16>().ok().filter(|n| *n != 0)
                .map(|n| json!(n)).ok_or("端口范围为 1 到 65535"),
            Source => return value.parse::<usize>().ok().filter(|n| *n != 0)
                .map(|n| json!(n)).ok_or("来源序号须为正整数"),
            Text | Replacement if value.len() > 256 || value.chars().any(char::is_control) => return Err("文本无效或超过 256 字节"),
            Descending | SetUdp | SetTfo | Tls | Udp | Ipv6 | EndpointValid | RemoveFlag | KeepLast => return Ok(json!(value == "true")),
            By | Text | Replacement => (),
        }
        Ok(json!(value))
    }
}

struct Draft {
    op: &'static Operation,
    index: usize,
    rows: Vec<(Field, String)>,
    focus: usize,
    reveal: bool,
}

impl Draft {
    fn new(op: &'static Operation, index: usize, step: &Value) -> Self {
        let mut rows = Vec::new();
        let conditions = if op.conditional { CONDITIONS } else { &[] };
        for &field in conditions.iter().chain(op.fields) {
            let source = if field.condition() { &step["when"] } else { step };
            let raw = &source[field.spec().0];
            let value = match (field, raw) {
                (Priority, Value::Array(patterns)) => {
                    rows.extend(patterns.iter().map(|p| (Priority, p.as_str().unwrap_or_default().to_owned())));
                    continue;
                }
                (Protocols | Regions, Value::Array(names)) => names.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","),
                (_, Value::Null) => field.choices().first().map_or("", |choice| choice.0).to_owned(),
                (_, Value::String(s)) => s.clone(),
                _ => raw.to_string(),
            };
            rows.push((field, value));
        }
        Self { op, index, rows, focus: 0, reveal: false }
    }

    fn step(&self) -> Result<Value, &'static str> {
        let mut step = json!({"op":self.op.key});
        let mut when = json!({});
        let mut patterns = Vec::new();
        for (field, value) in &self.rows {
            if value.is_empty() && (field.condition() || matches!(field, SetUdp | SetTfo)) { continue; }
            let parsed = field.parse(value)?;
            let key = field.spec().0;
            if field.condition() { when[key] = parsed; }
            else if matches!(field, Priority) { patterns.push(parsed); }
            else { step[key] = parsed; }
        }
        if self.op.conditional {
            if when.as_object().unwrap().is_empty() { return Err("至少填写一个匹配条件"); }
            if when["min_port"].as_u64().unwrap_or(1) > when["max_port"].as_u64().unwrap_or(65535) {
                return Err("最小端口不能大于最大端口");
            }
            step["when"] = when;
        }
        if self.op.key == "set" && step["udp"].is_null() && step["tfo"].is_null() { return Err("请选择 UDP 或 TFO 设置"); }
        if self.op.key == "priority" {
            if !(1..=16).contains(&patterns.len()) { return Err("优先级需要 1 至 16 项"); }
            step["patterns"] = Value::Array(patterns);
        }
        Ok(step)
    }

    fn edit(&mut self, key: KeyCode, ctrl: bool) {
        let n = self.rows.len();
        match key {
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % n,
            KeyCode::BackTab | KeyCode::Up => self.focus = (self.focus + n - 1) % n,
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::Char('n' | 'N') if ctrl && self.op.key == "priority" && n < 16 => {
                self.rows.push((Priority, String::new()));
                self.focus = n;
            }
            KeyCode::Delete if self.op.key == "priority" && n > 1 => {
                self.rows.remove(self.focus);
                self.focus = self.focus.min(n - 2);
            }
            _ => {
                let (field, text) = &mut self.rows[self.focus];
                if let Some(i) = field.choice(text) {
                    let options = field.choices();
                    let next = match key {
                        KeyCode::Left => i + options.len() - 1,
                        KeyCode::Right | KeyCode::Char(' ') => i + 1,
                        _ => return,
                    };
                    *text = options[next % options.len()].0.into();
                } else { edit_text(text, key, ctrl); }
            }
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Document {
    version: u8,
    steps: Vec<Value>,
}

pub(crate) struct Chain {
    doc: Document,
    selected: usize,
    enabled: bool,
}

impl Default for Chain {
    fn default() -> Self {
        Self { doc: Document { version: 1, steps: Vec::new() }, selected: 0, enabled: false }
    }
}

enum Screen { List, Add(usize), Edit(Draft), File { save: bool, path: String }, Clear }

impl Chain {
    pub(crate) fn active(&self) -> bool { self.enabled }

    pub(crate) fn load(&mut self, path: &Path) -> Result<(), String> {
        let bytes = read_document(path, LIMIT as u64).map_err(|_| "请选本机普通文件，最多 64 KiB")?;
        let doc: Document = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        if doc.version != 1 || !(1..=MAX_STEPS).contains(&doc.steps.len()) { return Err("仅支持版本 1，步骤须为 1 至 32 个".into()); }
        // Check the original bytes too: parsing into a Value alone can hide duplicate keys.
        if Recipe::parse(&bytes).is_err() {
            for (i, step) in doc.steps.iter().enumerate() {
                let single = json!({"version":1,"steps":[step]});
                if Recipe::parse(single.to_string().as_bytes()).is_err() {
                    return Err(format!("第 {} 步：操作或字段无效", i + 1));
                }
            }
            return Err(INVALID.into());
        }
        for (i, step) in doc.steps.iter().enumerate() {
            let op = operation(step).ok_or(INVALID)?;
            let when = &step["when"];
            if when["name"] == "" || when["protocols"].as_array().is_some_and(|v| v.is_empty() || v.len() > 32 || v.iter().any(|x| {
                let s = x.as_str().unwrap_or_default();
                s.is_empty() || s.contains(',') || s.trim() != s
            })) {
                return Err(format!("第 {} 步：名称或协议条件无效", i + 1));
            }
            Draft::new(op, i, step).step().map_err(|reason| format!("第 {} 步：{reason}", i + 1))?;
        }
        *self = Self { doc, selected: 0, enabled: true };
        Ok(())
    }

    fn bytes(&self) -> Result<Vec<u8>, &'static str> {
        let bytes = serde_json::to_vec(&self.doc).map_err(|_| INVALID)?;
        if bytes.len() > LIMIT { return Err("处理链超过 64 KiB"); }
        Ok(bytes)
    }

    pub(crate) fn recipe(&self) -> Result<Option<Recipe>, String> {
        if !self.enabled { return Ok(None); }
        Recipe::parse(&self.bytes()?).map(Some).map_err(|_| INVALID.into())
    }

    pub(crate) fn receipts(&self, result: &Converted) -> Vec<String> {
        self.doc.steps.iter().zip(&result.steps).map(|(step, counts)| {
            let row = json!(counts);
            let title = operation(step).unwrap().title;
            format!(" {} {title} │ {}→{} 增0 删{} 改{}", row["step"], row["before"], row["after"], row["removed"], row["changed"])
        }).collect()
    }

    fn commit(&mut self, draft: &Draft) -> Result<(), &'static str> {
        let step = draft.step()?;
        let previous = if let Some(old) = self.doc.steps.get_mut(draft.index) {
            Some(std::mem::replace(old, step))
        } else {
            self.doc.steps.push(step);
            None
        };
        if let Err(error) = self.bytes() {
            if let Some(old) = previous { self.doc.steps[draft.index] = old; }
            else { self.doc.steps.pop(); }
            return Err(error);
        }
        self.selected = draft.index;
        // Editing an intentionally paused chain must not silently reactivate it.
        if previous.is_none() && self.doc.steps.len() == 1 { self.enabled = true; }
        Ok(())
    }

    fn file(&mut self, save: bool, path: &str) -> Result<(), String> {
        if !save { return self.load(Path::new(path)); }
        let directory = new_file_directory(path)?;
        publish_document(Path::new(path), &self.bytes()?, directory)
    }

    fn lines(&self, screen: &Screen, message: &str, w: usize, h: usize) -> (Vec<(Ink, String)>, bool) {
        let n = self.doc.steps.len();
        let state = if self.enabled { "启用" } else { "停用" };
        let mut lines = vec![(Ink::Title(TitleInk::Subscriptions), format!(" // RECIPE │ 处理链  {n}/32  {state}"))];
        if w < 38 || h < 13 {
            lines.push((Ink::Detail, "请扩大终端，Esc 返回".into()));
            lines.truncate(h);
            return (lines, false);
        }
        let window = h - 7;
        let mut fits = true;
        let focus = |active| if active { Ink::Focus } else { Ink::Text };
        match screen {
            Screen::List => {
                if n == 0 { lines.push((Ink::Text, " 按 a 添加第一步，或 l 加载本机文件。".into())); }
                let start = (self.selected + 1).saturating_sub(window);
                for (i, step) in self.doc.steps.iter().enumerate().skip(start).take(window) {
                    let op = operation(step).unwrap();
                    let cursor = if i == self.selected { '>' } else { ' ' };
                    lines.push((focus(i == self.selected), format!(" {cursor} {:02} │ {} / {}", i + 1, op.title, op.key)));
                }
                lines.push((Ink::Help, " ↑↓ 选择  a 添加  e 编辑  x 删除".into()));
                lines.push((Ink::Help, " u 上移  d 下移  空格 启停  c 清空".into()));
                lines.push((Ink::Help, " s 另存  l 加载  Esc 返回".into()));
            }
            Screen::Add(selected) => {
                lines.push((Ink::Detail, " 选择内置操作  1–9、0 或 ↑↓ Enter".into()));
                let start = (*selected + 1).saturating_sub(h - 4);
                for (i, op) in OPS.iter().enumerate().skip(start).take(h - 4) {
                    lines.push((focus(i == *selected), format!(" {} │ {} / {}", i + 1, op.title, op.key)));
                }
                lines.push((Ink::Help, " Esc 取消".into()));
            }
            Screen::Edit(draft) => {
                lines.push((Ink::Detail, format!(" 第 {} 步 │ {}", draft.index + 1, draft.op.title)));
                let start = (draft.focus + 1).saturating_sub(window);
                for (i, (field, value)) in draft.rows.iter().enumerate().skip(start).take(window) {
                    let label = field.spec().1;
                    let active = draft.focus == i;
                    let shown = if let Some(j) = field.choice(value) { field.choices()[j].1.to_owned() }
                        else if value.is_empty() { if active { "_".into() } else { "—".into() } }
                        else if matches!(field, MinPort | MaxPort | Source) { value.clone() }
                        else if active && draft.reveal {
                            let safe: String = value.chars().map(|c| if c.is_control() { '�' } else { c }).collect();
                            format!("{}_", query_tail(&safe, w - 20))
                        } else { format!("已填 {} 字节", value.len()) };
                    lines.push((focus(active), format!(" {:02} {label} │ {shown}", i + 1)));
                }
                lines.push((Ink::Detail, format!(" {}", draft.rows[draft.focus].0.spec().2)));
                lines.push((Ink::Help, " Tab 切换  ←→ 选择  Ctrl+U 清空".into()));
                lines.push((Ink::Help, " F2 显隐  Enter 应用  Esc 取消".into()));
            }
            Screen::File { save, path } => {
                let title = if *save { "私有另存 / 新建文件，不覆盖" } else { "加载本机文件 / 替换当前处理链" };
                lines.push((Ink::Detail, format!(" {title}")));
                if let Some(parts) = review_rows(&format!(" {path}_"), w, window) {
                    lines.extend(parts.into_iter().map(|line| (Ink::Focus, line)));
                } else {
                    fits = false;
                    lines.push((Ink::Detail, "路径过长，请缩短或扩大终端".into()));
                }
                lines.push((Ink::Help, " Enter 确认  Ctrl+U 清空  Esc 取消".into()));
            }
            Screen::Clear => lines.push((Ink::Focus, " 清空当前处理链？ y 确认  Esc 取消".into())),
        }
        if !message.is_empty() {
            if let Some(parts) = review_rows(message, w, h - lines.len()) {
                lines.extend(parts.into_iter().map(|line| (Ink::Detail, line)));
            } else { lines.push((Ink::Detail, "操作未完成，请检查本机文件".into())); }
        }
        (lines, fits)
    }

    pub(crate) fn run(&mut self, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<bool, String> {
        let mut saved = false;
        let mut message = String::new();
        let mut screen = Screen::List;
        loop {
            let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
            let (w, h) = (usize::from(cols.saturating_sub(1)), usize::from(rows.saturating_sub(1)));
            let (lines, fits) = self.lines(&screen, &message, w, h);
            draw(&lines, w)?;
            let Event::Key(key) = event::read().map_err(|e| e.to_string())? else { continue; };
            if key.kind != KeyEventKind::Press { continue; }
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            if ctrl && matches!(key.code, KeyCode::Char('c' | 'C')) { return Ok(saved); }
            message.clear();
            if key.code == KeyCode::Esc {
                if matches!(screen, Screen::List) { return Ok(saved); }
                screen = Screen::List;
                continue;
            }
            if !fits {
                let shorten = key.code == KeyCode::Backspace || (ctrl && matches!(key.code, KeyCode::Char('u' | 'U')));
                if !matches!(screen, Screen::File { .. }) || !shorten { continue; }
            }
            let n = self.doc.steps.len();
            match &mut screen {
                Screen::List if !ctrl => match key.code {
                    KeyCode::Up => self.selected = self.selected.saturating_sub(1),
                    KeyCode::Down if self.selected + 1 < n => self.selected += 1,
                    KeyCode::Char('a') if n == MAX_STEPS => message = "最多 32 步".into(),
                    KeyCode::Char('a') => screen = Screen::Add(0),
                    KeyCode::Enter | KeyCode::Char('e') if n > 0 => {
                        let step = &self.doc.steps[self.selected];
                        screen = Screen::Edit(Draft::new(operation(step).unwrap(), self.selected, step));
                    }
                    KeyCode::Char('u') if self.selected > 0 => {
                        self.doc.steps.swap(self.selected, self.selected - 1);
                        self.selected -= 1;
                    }
                    KeyCode::Char('d') if self.selected + 1 < n => {
                        self.doc.steps.swap(self.selected, self.selected + 1);
                        self.selected += 1;
                    }
                    KeyCode::Char('x') | KeyCode::Delete if n > 0 => {
                        self.doc.steps.remove(self.selected);
                        self.selected = self.selected.min(n.saturating_sub(2));
                        self.enabled &= n > 1;
                    }
                    KeyCode::Char(' ') if n > 0 => self.enabled = !self.enabled,
                    KeyCode::Char('c') if n > 0 => screen = Screen::Clear,
                    KeyCode::Char('l') => screen = Screen::File { save: false, path: String::new() },
                    KeyCode::Char('s') if n > 0 => screen = Screen::File { save: true, path: String::new() },
                    _ => (),
                },
                Screen::Add(selected) => {
                    match key.code {
                        KeyCode::Up => { *selected = (*selected + OPS.len() - 1) % OPS.len(); continue; }
                        KeyCode::Down => { *selected = (*selected + 1) % OPS.len(); continue; }
                        KeyCode::Char(c @ '1'..='9') => *selected = c as usize - '1' as usize,
                        KeyCode::Char('0') => *selected = 9,
                        KeyCode::Enter => (),
                        _ => continue,
                    }
                    screen = Screen::Edit(Draft::new(&OPS[*selected], n, &Value::Null));
                }
                Screen::Edit(draft) => {
                    if key.code == KeyCode::Enter {
                        match self.commit(draft) {
                            Ok(()) => screen = Screen::List,
                            Err(reason) => message = format!("第 {} 步：{reason}", draft.index + 1),
                        }
                    } else { draft.edit(key.code, ctrl); }
                }
                Screen::File { save, path } => {
                    if key.code == KeyCode::Enter && !path.is_empty() {
                        match self.file(*save, path) {
                            Ok(()) => {
                                saved |= *save;
                                message = if *save { "已私有另存处理链" } else { "已加载处理链" }.into();
                                screen = Screen::List;
                            }
                            Err(error) => message = error,
                        }
                    } else { edit_text(path, key.code, ctrl); }
                }
                Screen::Clear if key.code == KeyCode::Char('y') && key.modifiers.is_empty() => {
                    *self = Self::default();
                    screen = Screen::List;
                }
                _ => (),
            }
        }
    }
}
