//! Offline local CA management only: no trust installation, network or host grants.
use crate::{conversion_ui::Ink, tui::{terminal_ui::review_rows, TitleInk}};
use cn_dataplane::mitm::manage_ca;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use serde_json::{json, Value};
use std::{path::Path, time::{Duration, Instant}};

const LIFETIME: Duration = Duration::from_secs(60);

fn status(path: &Path) -> Value { manage_ca(path, br#"{"op":"status"}"#) }

fn fingerprint(doc: &Value) -> Option<&str> {
    let field = if doc["status"] == "revoked" { "revoked_sha256" } else { "fingerprint_sha256" };
    doc[field].as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn action(doc: &Value) -> Option<Value> {
    match doc["status"].as_str()? {
        "ready" => Some(json!({"op":"revoke","fingerprint_sha256":fingerprint(doc)?})),
        "revoked" => Some(json!({"op":"init","revoked_sha256":fingerprint(doc)?})),
        "uninitialized" => Some(json!({"op":"init"})),
        _ => None,
    }
}

pub(crate) fn run(path: &Path, mut draw: impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<(), String> {
    if !path.is_absolute() { return Err("请使用独立私有目录的绝对路径".into()); }
    let mut doc = status(path);
    let mut confirming: Option<Instant> = None;
    let mut message = "";
    loop {
        let (width, height) = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let w = usize::from(width.saturating_sub(1));
        let h = usize::from(height.saturating_sub(1));
        let ready = doc["status"] == "ready";
        let change = action(&doc);
        let mut lines = vec![(Ink::Title(TitleInk::Diagnostics), " // CERTIFICATE │ 本机证书".into())];
        let mut fits = w >= 36 && h >= 12;
        let mut emit = |ink, text: &str| {
            if let Some(rows) = review_rows(text, w, h.saturating_sub(lines.len())) {
                lines.extend(rows.into_iter().map(|s| (ink, s)));
            } else { fits = false; }
        };
        emit(Ink::Text, match doc["status"].as_str() {
            Some("uninitialized") => "尚未创建本机证书",
            Some("revoked") => "本机证书已撤销",
            Some("ready") if doc["key_protected"] == true && doc["identity_valid"] == true => "私钥受保护 / 身份有效",
            Some("ready") => "保护或身份未通过，请勿信任此证书",
            Some("busy") => "证书正在更新，请稍后刷新",
            _ => "无法核实本机证书，请勿信任",
        });
        if let Some(hash) = fingerprint(&doc) {
            emit(Ink::Detail, if ready { "当前指纹 SHA-256" } else { "上次撤销的指纹 SHA-256" });
            emit(Ink::Text, hash);
        }
        emit(Ink::Detail, "不安装系统信任，不启用流量解密");
        if !message.is_empty() { emit(Ink::Detail, message); }
        if confirming.is_some() {
            emit(Ink::Focus, if ready { "撤销后无法恢复。系统信任须另行移除。" } else { "仅在本机私有目录保存新证书与私钥。" });
            emit(Ink::Help, if ready { "y 确认撤销 / Esc 取消" } else { "y 确认创建 / Esc 取消" });
        } else if change.is_some() {
            emit(Ink::Help, if ready { "x 撤销证书 / r 刷新 / Esc 返回" } else { "n 创建证书 / r 刷新 / Esc 返回" });
        } else { emit(Ink::Help, "r 刷新 / Esc 返回"); }
        if !fits {
            confirming = None;
            lines.clear();
            lines.push((Ink::Detail, "请扩大终端，Esc 返回".into()));
        }
        draw(&lines, w)?;
        if let Some(start) = confirming {
            let remaining = LIFETIME.saturating_sub(start.elapsed());
            if remaining.is_zero() || !event::poll(remaining).map_err(|e| e.to_string())? {
                confirming = None;
                message = "确认已过期，请重新核对";
                continue;
            }
        }
        let key = match event::read().map_err(|e| e.to_string())? {
            Event::Key(key) if key.kind == KeyEventKind::Press => key,
            Event::Resize(..) => { confirming = None; continue; }
            _ => continue,
        };
        if key.code == KeyCode::Esc {
            if confirming.take().is_some() { message = "已取消，未更改证书"; continue; }
            return Ok(());
        }
        if key.modifiers == KeyModifiers::CONTROL && key.code == KeyCode::Char('c') { return Ok(()); }
        if !fits || !key.modifiers.is_empty() { continue; }
        match key.code {
            KeyCode::Char('r') => { doc = status(path); confirming = None; message = "已刷新"; }
            KeyCode::Char(c) if confirming.is_none() && change.is_some() && c == if ready { 'x' } else { 'n' } => {
                doc = status(path);
                if action(&doc) == change { confirming = Some(Instant::now()); message = "请在 60 秒内核对并确认"; }
                else { message = "证书状态已变，请重新审阅"; }
            }
            KeyCode::Char('y') if confirming.is_some() => {
                let start = confirming.take().unwrap();
                let current = status(path);
                if doc != current || start.elapsed() >= LIFETIME { doc = current; message = "确认失效，未更改证书"; continue; }
                let Some(body) = change else { continue; };
                let result = manage_ca(path, body.to_string().as_bytes());
                doc = status(path);
                message = if result != doc { "未确认写入结果，请刷新" }
                    else if ready && doc["status"] == "revoked" { "撤销已回读" }
                    else if !ready && doc["status"] == "ready" && doc["identity_valid"] == true && doc["key_protected"] == true { "创建已回读" }
                    else { "变更未确认，请核对状态" };
            }
            _ => (),
        }
    }
}
