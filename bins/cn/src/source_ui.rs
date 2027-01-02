//! A local, redacted comparison. Retain only the two revision guards between
//! review and confirmation, never the private source or a rendered YAML copy.
use crate::{conversion_ui::Ink, tui::{terminal_ui::review_rows, TitleInk}};
use cn_client::profile_store::{Error, ProfileStore, SourceReview};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use std::{path::Path, time::{Duration, Instant}};

mod edit;
mod providers;

fn lines(review: &SourceReview) -> Vec<String> {
    let mut rows = vec![
        format!("当前保存 {} 行 → 上次生效 {} 行", review.saved_lines, review.applied_lines),
        format!("节点（含内置）{} → {} / 策略组 {} → {} / 规则 {} → {}", review.saved_nodes, review.applied_nodes,
                review.saved_groups, review.applied_groups, review.saved_rules, review.applied_rules),
    ];
    if let Some(start) = review.first_line {
        rows.push(format!("原文从第 {start} 行起不同，范围 {} 行 → {} 行", review.saved_span, review.applied_span));
        let mut areas = Vec::new();
        for (different, label) in [(review.settings_changed, "设置"), (review.nodes_changed, "节点"),
            (review.groups_changed, "策略组"), (review.rules_changed, "规则"), (review.providers_changed, "来源")] {
            if different { areas.push(label); }
        }
        rows.push(if areas.is_empty() { "仅原文不同，解析结果一致".into() } else { format!("内容变化：{}", areas.join(" / ")) });
    } else { rows.push("原文一致，无需撤销".into()); }
    rows
}

pub(crate) fn run(path: &Path, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
    let store = ProfileStore::open(path).map_err(|_| "请指定本机托管目录的绝对路径")?;
    let mut current = store.review_sources();
    let mut opened = Instant::now();
    let mut confirming = false;
    let mut message = "";
    loop {
        let (width, height) = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let w = usize::from(width.saturating_sub(1));
        let h = usize::from(height.saturating_sub(1));
        let mut output = vec![(Ink::Title(TitleInk::Subscriptions), " // SOURCE │ 配置原文对照".to_owned())];
        let stale = opened.elapsed() >= Duration::from_secs(120);
        let can_undo = current.as_ref().is_ok_and(|r| r.first_line.is_some()) && !stale;
        if !can_undo { confirming = false; }
        let mut fits = w >= 36 && h >= 12;
        let mut emit = |ink, text: &str| {
            if let Some(rows) = review_rows(text, w, h.saturating_sub(output.len())) {
                output.extend(rows.into_iter().map(|s| (ink, s)));
            } else { fits = false; }
        };
        match &current {
            Ok(review) => for row in lines(review) { emit(Ink::Text, &row); },
            Err(Error::MissingCheckpoint) => emit(Ink::Detail, "没有上次生效的配置，不能撤销"),
            Err(Error::Busy) => emit(Ink::Detail, "配置正在更新，请稍后重新读取"),
            Err(_) => emit(Ink::Detail, "无法校验两个版本，未执行撤销"),
        }
        emit(Ink::Detail, "仅处理本机文件，不显示凭据，不切换当前会话");
        if !confirming { emit(Ink::Help, "i 导入配置 / e 编辑副本 / s 订阅与刷新"); }
        if !message.is_empty() { emit(Ink::Detail, message); }
        if stale { emit(Ink::Detail, "对照已过期，请重新读取"); }
        if confirming {
            emit(Ink::Focus, "撤销本次保存？将丢弃未生效的修改，包括注释。");
            emit(Ink::Help, "y 确认恢复上次生效版 / Esc 取消");
        } else if can_undo { emit(Ink::Help, "u 撤销本次保存 / r 重新读取 / Esc 返回"); }
        else { emit(Ink::Help, "r 重新读取 / Esc 返回"); }
        if !fits {
            confirming = false;
            output.clear();
            output.push((Ink::Detail, "请扩大终端，Esc 返回".into()));
        }
        draw(&output, w)?;
        let Event::Key(key) = event::read().map_err(|e| e.to_string())? else { continue; };
        if key.kind != KeyEventKind::Press { continue; }
        if key.code == KeyCode::Esc {
            if confirming { confirming = false; continue; }
            return Ok(());
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') { return Ok(()); }
        if !fits || key.modifiers != KeyModifiers::NONE { continue; }
        match key.code {
            KeyCode::Char('s') if !confirming => message = providers::run(path, &store, &mut draw)?,
            KeyCode::Char(c @ ('i' | 'e')) if !confirming => {
                message = edit::run(path, &store, c == 'i', &mut draw)?;
            }
            KeyCode::Char('r') => message = "已重新读取",
            KeyCode::Char('u') if can_undo && !confirming => { confirming = true; continue; }
            KeyCode::Char('y') if confirming && opened.elapsed() < Duration::from_secs(120) => {
                let Ok(review) = &current else { continue; };
                message = match store.rollback(&review.saved, &review.last_applied) {
                    Ok(_) => "已撤销本次保存，当前会话未变",
                    Err(Error::Conflict) => "版本已变化，未覆盖。请重新核对",
                    Err(_) => "撤销失败，请核对文件与写入权限",
                };
            }
            _ => continue,
        }
        confirming = false;
        current = store.review_sources();
        opened = Instant::now();
    }
}
