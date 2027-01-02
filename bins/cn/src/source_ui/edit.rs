//! Offline edits in the private managed directory. Input and candidate text
//! never enter the terminal transcript, even when the editor reports an error.
use super::{Ink, TitleInk};
use crate::{conversion_ui::edit_text, sync_cli::read_document};
use cn_client::profile_store::ProfileStore;
use cn_ir::edit::{clash_patch, clash_rules};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use std::{path::Path, time::{Duration, Instant}};
use zeroize::Zeroizing;

const CHANGED: &str = "版本或来源已变化，未覆盖。请重新核对";
const INVALID: &str = "无法校验输入，请检查字段、文件和格式";
const LIFETIME: Duration = Duration::from_secs(120);

struct Draft {
    importing: bool,
    field: String,
    input: Zeroizing<String>,
    value_focus: bool,
}

struct Review {
    started: Instant,
    directory: [u64; 2],
    saved: Option<String>,
    candidate: Zeroizing<Vec<u8>>,
    summary: String,
    change: String,
}

impl Draft {
    fn prepare(&self, path: &Path, store: &ProfileStore) -> Result<Review, &'static str> {
        let directory = crate::parent_id(&path.join("profile.yaml")).map_err(|_| CHANGED)?;
        let old = store.saved().map_err(|_| CHANGED)?;
        let candidate = if self.importing {
            read_document(Path::new(self.input.as_str()), cn_client::MAX_PROFILE_BYTES as u64).map_err(|_| INVALID)?
        } else {
            let before = old.as_ref().ok_or("请先导入配置")?;
            let raw = std::str::from_utf8(before.bytes()).map_err(|_| INVALID)?;
            let value = self.input.as_str();
            let key = self.field.as_str();
            let text = if ["rule.insert.","rule.delete.","rule.move."].iter().any(|prefix| key.starts_with(prefix)) {
                clash_rules(raw, key, value).and_then(|plan| plan.apply(raw)).map_err(|_| INVALID)?
            } else {
                let patch = clash_patch(raw, key, value).map_err(|_| INVALID)?;
                let mut text = raw.to_owned();
                text.replace_range(patch.start..patch.end, patch.replacement);
                text
            };
            Zeroizing::new(text.into_bytes())
        };
        let text = std::str::from_utf8(&candidate).map_err(|_| INVALID)?;
        let parsed = cn_ir::clash::import_clash_yaml(text).map_err(|_| INVALID)?;
        let summary = format!("节点（含内置）{} / 策略组 {} / 规则 {}", parsed.nodes.len(), parsed.groups.len(), parsed.rules.len());
        let change = if let Some(before) = old.as_ref() {
            if before.bytes() == candidate.as_slice() { return Err("原文未变，无需保存"); }
            let delta = cn_client::diff_profiles("clash", before.bytes(), "clash", &candidate, &[]);
            let range = &delta["source_range"];
            let first = range["first_line"].as_u64().ok_or(INVALID)?;
            format!("第 {first} 行起，范围 {} 行 → {} 行", range["old_span"], range["new_span"])
        } else { "首次创建托管副本".into() };
        Ok(Review { started:Instant::now(), directory, saved:old.map(|v| v.revision().to_owned()), candidate, summary, change })
    }
}

pub(super) fn run(path: &Path, store: &ProfileStore, importing: bool,
                  draw: &mut impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<&'static str, String> {
    let mut form = Draft { importing, field:String::new(), input:Zeroizing::new(String::new()), value_focus:importing };
    let mut review: Option<Review> = None;
    let mut message = "";
    loop {
        let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let w = usize::from(cols.saturating_sub(1));
        let fits = w >= 54 && rows >= 12;
        let mut output = vec![(Ink::Title(TitleInk::Subscriptions), if importing { " // IMPORT │ 导入 Clash YAML" } else { " // EDIT │ 编辑托管副本" }.into())];
        if !fits {
            review = None;
            output.push((Ink::Detail,"请扩大终端，Esc 返回".into()));
        } else if let Some(item) = &review {
            output.push((Ink::Text, item.summary.clone()));
            output.push((Ink::Text, item.change.clone()));
            output.push((Ink::Detail, "私有副本含明文凭据。原文件与当前会话不变。".into()));
            output.push((Ink::Focus, "y 确认保存副本 / Esc 返回修改".into()));
        } else {
            if !importing {
                output.push((Ink::Detail, "字段如 mode、node.0.port、rule.0".into()));
                output.push((Ink::Detail, "rule.insert.N / rule.delete.N / rule.move.N".into()));
                output.push((if form.value_focus { Ink::Text } else { Ink::Focus },format!("字段 │ 已填 {} 字节",form.field.len())));
            }
            output.push((if form.value_focus { Ink::Focus } else { Ink::Text },format!("{} │ 已填 {} 字节", if importing { "本地路径" } else { "新值" },form.input.len())));
            output.push((Ink::Help, "输入已隐藏 / Tab 切换 / Ctrl+U 清空".into()));
            output.push((Ink::Help, "Enter 校验并比较 / Esc 取消".into()));
            if !message.is_empty() { output.push((Ink::Detail, message.into())); }
        }
        draw(&output, w)?;
        let key = match event::read().map_err(|e| e.to_string())? {
            Event::Key(key) if key.kind == KeyEventKind::Press => key,
            Event::Resize(..) => { review = None; continue; }
            _ => continue,
        };
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if key.code == KeyCode::Esc {
            if review.take().is_some() { continue; }
            return Ok("已取消，未写入");
        }
        if ctrl && key.code == KeyCode::Char('c') { return Ok("已取消，未写入"); }
        if !fits { continue; }
        message = "";
        if let Some(item) = &review {
            if key.code != KeyCode::Char('y') || !key.modifiers.is_empty() { continue; }
            if item.started.elapsed() >= LIFETIME || crate::parent_id(&path.join("profile.yaml")).ok() != Some(item.directory) { return Ok(CHANGED); }
            if importing && !read_document(Path::new(form.input.as_str()), cn_client::MAX_PROFILE_BYTES as u64)
                .is_ok_and(|raw| raw.as_slice() == item.candidate.as_slice()) { return Ok(CHANGED); }
            let Ok(revision) = store.save(item.saved.as_deref(), &item.candidate) else { return Ok(CHANGED); };
            return Ok(if store.saved().is_ok_and(|v| v.is_some_and(|s| s.revision() == revision)) {
                "已保存并回读副本，当前会话未变"
            } else { "已保存，未确认回读，请重新读取" });
        }
        match key.code {
            KeyCode::Enter => match form.prepare(path,store) {
                Ok(item) => review = Some(item),
                Err(note) => message = note,
            },
            KeyCode::Tab | KeyCode::BackTab if !importing => form.value_focus = !form.value_focus,
            _ => { edit_text(if form.value_focus { &mut form.input } else { &mut form.field },key.code,ctrl); }
        }
    }
}
