//! The managed profile owns these providers. No raw names, URLs, file paths,
//! payloads or consent tokens are sent to either terminal renderer.
use super::{Ink, TitleInk};
use cn_client::{profile_store::ProfileStore, providers::Metadata};
use cn_ir::model::{ProxyProviderKind, ProxyProviderSpec};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use std::{path::Path, time::{Duration, Instant}};

struct Inventory {
    revision: String,
    directory: [u64; 2],
    rows: Vec<(String, ProxyProviderSpec)>,
}

impl Inventory {
    fn load(path: &Path, store: &ProfileStore) -> Option<Self> {
        let directory = crate::parent_id(&path.join("profile.yaml")).ok()?;
        let saved = store.saved().ok()??;
        let ir = cn_ir::clash::import_clash_yaml(std::str::from_utf8(saved.bytes()).ok()?).ok()?;
        Some(Self { directory, revision:saved.revision().to_owned(), rows:ir.proxy_providers.into_iter().collect() })
    }

    fn current(&self, path: &Path, store: &ProfileStore) -> bool {
        crate::parent_id(&path.join("profile.yaml")).ok() == Some(self.directory)
            && store.saved().is_ok_and(|current| current.is_some_and(|s| s.revision() == self.revision))
    }
}

fn health(path: &Path, name: &str, spec: &ProxyProviderSpec) -> Vec<String> {
    let failed = path.join("providers").join(format!("{name}.error")).try_exists().unwrap_or(true);
    let Some(meta) = Metadata::load(path, name, spec) else {
        return vec![if failed { "刷新未确认 / 当前来源无可用副本" } else { "当前来源尚未刷新" }.into()];
    };
    let state = if failed { "刷新失败，保留上次副本" } else if meta.current_for(spec) { "缓存未过期" } else { "缓存需更新" };
    let mut rows = vec![format!("{state} / 节点 {} / {} 秒前", meta.node_count, meta.age())];
    let usage = meta.subscription_userinfo;
    let count = |key: &str| usage.get(key).map_or_else(|| "未提供".to_string(), ToString::to_string);
    if !usage.is_empty() {
        rows.push(format!("上传 {} / 下载 {} 字节", count("upload"), count("download")));
        rows.push(format!("总量 {} 字节 / 到期时间戳 {}", count("total"), count("expire")));
    }
    rows
}

pub(super) fn run(path: &Path, store: &ProfileStore,
                  draw: &mut impl FnMut(&[(Ink, String)], usize) -> Result<(), String>) -> Result<&'static str, String> {
    let Some(mut inventory) = Inventory::load(path, store) else { return Ok("请先导入有效配置"); };
    let mut index = 0usize;
    let mut review: Option<Instant> = None;
    let mut note = "";
    loop {
        let Some((name, spec)) = inventory.rows.get(index) else { return Ok("此配置没有订阅来源"); };
        let (cols, rows) = crossterm::terminal::size().map_err(|e| e.to_string())?;
        let w = usize::from(cols.saturating_sub(1));
        let http = spec.kind == ProxyProviderKind::Http;
        let mut lines = vec![(Ink::Title(TitleInk::Subscriptions), " // SUBSCRIPTIONS │ 订阅与刷新".into()),
            (Ink::Focus,format!("来源 {} / {} │ {}", index + 1, inventory.rows.len(), if http { "远程" } else { "本地文件" })),
            (Ink::Text, if spec.interval_secs == 0 { "仅手动更新".into() } else { format!("配置间隔 {} 秒 / 此页不自动更新",spec.interval_secs) })];
        for line in health(path, name, spec) { lines.push((Ink::Text, line)); }
        if !note.is_empty() { lines.push((Ink::Detail, note.into())); }
        if review.is_some() {
            lines.push((Ink::Detail, if http { "仅访问所选公网 HTTPS 地址，不跟随跳转。" } else { "仅读取同目录本地文件，不联网。" }.into()));
            lines.push((Ink::Detail,"内容可能含明文凭据。仅更新缓存，不启动连接。".into()));
            lines.push((Ink::Help,"y 确认刷新 / Esc 取消".into()));
        } else {
            lines.push((Ink::Help,"↑↓ 选择 / u 审阅刷新 / r 重新读取 / Esc 返回".into()));
        }
        let fits = w >= 54 && usize::from(rows) > lines.len();
        if !fits { review = None; lines = vec![(Ink::Detail, "请扩大终端，Esc 返回".into())]; }
        draw(&lines,w)?;
        let key = match event::read().map_err(|e| e.to_string())? {
            Event::Key(key) if key.kind == KeyEventKind::Press => key,
            Event::Resize(..) => { review = None; continue; }
            _ => continue,
        };
        if key.code == KeyCode::Esc {
            if review.take().is_some() { note = "已取消刷新"; continue; }
            return Ok("已返回配置");
        }
        if key.modifiers == KeyModifiers::CONTROL && key.code == KeyCode::Char('c') { return Ok("已取消刷新"); }
        if !fits || !key.modifiers.is_empty() { continue; }
        if let Some(start) = review {
            if key.code != KeyCode::Char('y') { continue; }
            review = None;
            if start.elapsed() >= Duration::from_secs(60) || !inventory.current(path, store) { return Ok("订阅授权失效，请重新核对"); }
            let result = crate::live_cli::block_on_cli(cn_client::providers::refresh_reviewed(path, name, spec,
                |p| crate::sync_cli::read_document(p, cn_ir::providers::LIMIT as u64).ok().map(|mut v| std::mem::take(&mut *v)),
                || inventory.current(path, store)))?;
            if !inventory.current(path, store) { return Ok("配置已改变，未采用刷新结果"); }
            note = if result.is_ok_and(|fresh| Metadata::load(path, name, spec).is_some_and(|v| v.sha256 == fresh.sha256 && v.current_for(spec))) {
                "已刷新并回读，未切换会话"
            } else { "刷新未确认，请检查本地文件或 HTTPS 来源" };
            continue;
        }
        note = "";
        match key.code {
            KeyCode::Up => index = index.saturating_sub(1),
            KeyCode::Down if index + 1 < inventory.rows.len() => index += 1,
            KeyCode::Char('u') => review = Some(Instant::now()),
            KeyCode::Char('r') => {
                let Some(next) = Inventory::load(path, store) else { return Ok("无法重新读取配置"); };
                inventory = next;
                index = 0;
            }
            _ => (),
        }
    }
}
