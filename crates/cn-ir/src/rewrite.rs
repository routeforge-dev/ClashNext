//! HTTP/1.x rewrite and Map Local specifications, parser, and bounded matcher (F4).
//!
//! Supports Surge `.sgmodule` sections (`[URL Rewrite]`, `[Header Rewrite]`,
//! `[Body Rewrite]`, `[Map Local]`) and Egern YAML keys (`url_rewrites`,
//! `header_rewrites`, `body_rewrites`, `map_locals`).
//!
//! All regexes use a strict compiled size limit to prevent unbounded memory use.
//! File-backed Map Local entries are snapshots from an explicit base directory.
//! Their paths must not traverse links, even within the authorized directory.

use crate::clash::ImportError;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

const MAX_MODULE_BYTES: usize = 1024 * 1024;
const MAX_REGEX_SIZE: usize = 256 * 1024;
pub const MAX_MAP_LOCAL_BYTES: usize = 1024 * 1024;
const MAX_MAP_LOCAL_TOTAL_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_REWRITE_BODY_BYTES: usize = 1024 * 1024;

fn error(path: impl Into<String>, reason: &'static str) -> ImportError {
    ImportError {
        path: path.into(),
        reason,
    }
}

fn compile_regex(pattern: &str, path: &str) -> Result<Regex, ImportError> {
    if pattern.is_empty() || pattern.len() > 2048 {
        return Err(error(path, "invalid rewrite regex length"));
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .map_err(|_| error(path, "invalid or overly complex rewrite regex"))
}

fn has_ctl(text: &str) -> bool {
    text.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UrlRewriteKind {
    Redirect302,
    Redirect307,
    Reject,
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
    Header,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlRewriteRule {
    pub pattern: String,
    pub replacement: String,
    pub kind: UrlRewriteKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderPhase {
    Request,
    Response,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderOp {
    Add { name: String, value: String },
    Replace { name: String, value: String },
    ReplaceRegex { name: String, pattern: String, replacement: String },
    Delete { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderRewriteRule {
    pub phase: HeaderPhase,
    pub url_pattern: String,
    pub op: HeaderOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BodyRewriteOp {
    Regex { pattern: String, replacement: String },
    JsonSet { pointer: String, value: JsonValue },
    JsonDelete { pointer: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyRewriteRule {
    pub url_pattern: String,
    pub op: BodyRewriteOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MapLocalSource {
    Inline(Vec<u8>),
    File(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapLocalRule {
    pub url_pattern: String,
    pub status: u16,
    pub content_type: String,
    pub source: MapLocalSource,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewritePlan {
    pub url_rewrites: Vec<UrlRewriteRule>,
    pub header_rewrites: Vec<HeaderRewriteRule>,
    pub body_rewrites: Vec<BodyRewriteRule>,
    pub map_locals: Vec<MapLocalRule>,
}

impl RewritePlan {
    pub fn is_empty(&self) -> bool {
        self.url_rewrites.is_empty()
            && self.header_rewrites.is_empty()
            && self.body_rewrites.is_empty()
            && self.map_locals.is_empty()
    }

    /// Combine plans in module priority order (later module rules take precedence).
    pub fn merge_ordered(plans: &[RewritePlan]) -> RewritePlan {
        let mut merged = RewritePlan::default();
        for plan in plans.iter().rev() {
            merged.url_rewrites.extend(plan.url_rewrites.iter().cloned());
            merged.header_rewrites.extend(plan.header_rewrites.iter().cloned());
            merged.body_rewrites.extend(plan.body_rewrites.iter().cloned());
            merged.map_locals.extend(plan.map_locals.iter().cloned());
        }
        merged
    }
}

/// Outcome of evaluating URL rewrite rules against a cleartext HTTP URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlAction {
    Redirect { status: u16, location: String },
    Synthetic { status: u16, content_type: &'static str, body: &'static [u8] },
    RewriteUrl(String),
}

/// Outcome of evaluating Map Local rules against a cleartext HTTP URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapLocalResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

struct CompiledUrlRule {
    regex: Regex,
    replacement: String,
    kind: UrlRewriteKind,
}

enum CompiledHeaderOp {
    Add { name: String, value: String },
    Replace { name: String, value: String },
    ReplaceRegex { name: String, regex: Regex, replacement: String },
    Delete { name: String },
}

struct CompiledHeaderRule {
    phase: HeaderPhase,
    url_regex: Regex,
    op: CompiledHeaderOp,
}

enum CompiledBodyOp {
    Regex { regex: Regex, replacement: String },
    JsonSet { pointer: String, value: JsonValue },
    JsonDelete { pointer: String },
}

struct CompiledBodyRule {
    url_regex: Regex,
    op: CompiledBodyOp,
}

struct CompiledMapLocal {
    url_regex: Regex,
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

pub struct CompiledRewritePlan {
    url_rewrites: Vec<CompiledUrlRule>,
    header_rewrites: Vec<CompiledHeaderRule>,
    body_rewrites: Vec<CompiledBodyRule>,
    map_locals: Vec<CompiledMapLocal>,
}

impl std::fmt::Debug for CompiledRewritePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRewritePlan")
            .field("url_rewrites", &self.url_rewrites.len())
            .field("header_rewrites", &self.header_rewrites.len())
            .field("body_rewrites", &self.body_rewrites.len())
            .field("map_locals", &self.map_locals.len())
            .finish()
    }
}

const TINY_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && !is_protected_header(name)
}

fn is_protected_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "transfer-encoding"
            | "content-length"
            | "upgrade"
            | "te"
            | "trailer"
            | "host"
    )
}

fn is_map_local_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

// Windows hard links aren't reparse points. Stable std does not yet expose the
// link count from an open handle (MetadataExt::number_of_links is unstable).
#[cfg(windows)]
fn check_windows_map_local_links(file: &fs::File) -> Result<(), ImportError> {
    use std::os::windows::io::{AsRawHandle, RawHandle};

    const FILE_STANDARD_INFO: i32 = 1;
    #[repr(C)]
    #[derive(Default)]
    struct FileStandardInfo {
        _allocation_size: i64,
        _end_of_file: i64,
        links: u32,
        _delete_pending: u8,
        _directory: u8,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandleEx(
            handle: RawHandle,
            class: i32,
            info: *mut std::ffi::c_void,
            size: u32,
        ) -> i32;
    }

    let mut info = FileStandardInfo::default();
    // SAFETY: file owns the live handle for this synchronous call. Class 1 writes
    // FILE_STANDARD_INFO into the matching repr(C) buffer of the supplied size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_STANDARD_INFO,
            std::ptr::from_mut(&mut info).cast(),
            std::mem::size_of::<FileStandardInfo>() as u32,
        )
    };
    if ok == 0 || info.links != 1 {
        return Err(error("map-local", "cannot verify unlinked map-local file"));
    }
    Ok(())
}

fn check_map_local_dir(dir: &Path) -> Result<(), ImportError> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|_| error("map-local", "map-local directory unavailable"))?;
    if !meta.is_dir() || is_map_local_link(&meta) {
        return Err(error("map-local", "expected a directory without links"));
    }
    Ok(())
}

fn map_local_root(base: &Path) -> Result<PathBuf, ImportError> {
    if base.as_os_str().is_empty() {
        return Err(error("map-local", "map-local base directory unavailable"));
    }
    // Check before canonicalization, which would otherwise hide links in the grant.
    let mut dir = PathBuf::new();
    for part in base.components() {
        dir.push(part);
        if !matches!(part, Component::Prefix(_)) {
            check_map_local_dir(&dir)?;
        }
    }
    fs::canonicalize(dir).map_err(|_| error("map-local", "map-local base directory unavailable"))
}

fn valid_map_local_component(part: &str) -> bool {
    // Enforce the same relative paths on every host, including Windows device names,
    // alternate streams and aliases. Check raw segments before Path normalizes `.`.
    if part.is_empty()
        || part.ends_with([' ', '.'])
        || part.chars().any(char::is_control)
        || part.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
    {
        return false;
    }
    let stem = part.split_once('.').map_or(part, |(stem, _)| stem).trim_end();
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
    {
        return false;
    }
    if let Some((prefix, suffix)) = stem.split_at_checked(3) {
        if prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT") {
            return !matches!(suffix.as_bytes(), [b'0'..=b'9'])
                && !matches!(suffix, "\u{b9}" | "\u{b2}" | "\u{b3}");
        }
    }
    true
}

fn check_map_local_size(size: u64, remaining: usize) -> Result<(), ImportError> {
    if size > MAX_MAP_LOCAL_BYTES as u64 {
        return Err(error("map-local", "map-local payload exceeds 1 MiB"));
    }
    if size > remaining as u64 {
        return Err(error("map-local", "combined map-local payloads exceed 8 MiB"));
    }
    Ok(())
}

fn read_confined_file(root: &Path, relative: &str, remaining: usize) -> Result<Vec<u8>, ImportError> {
    if !relative.split('/').all(valid_map_local_component) {
        return Err(error("map-local", "invalid relative map-local path"));
    }
    let mut parts = relative.split('/');
    let name = parts.next_back().unwrap();
    let mut joined = root.to_path_buf();
    for parent in parts {
        joined.push(parent);
        check_map_local_dir(&joined)?;
    }
    joined.push(name);
    let unavailable = |_| error("map-local", "map-local file unavailable");
    let meta = fs::symlink_metadata(&joined).map_err(unavailable)?;
    if !meta.is_file() || is_map_local_link(&meta) {
        return Err(error("map-local", "expected a regular map-local file without links"));
    }
    check_map_local_size(meta.len(), remaining)?;
    let canonical = fs::canonicalize(&joined).map_err(unavailable)?;
    if !canonical.starts_with(root) {
        return Err(error("map-local", "map-local file escapes base directory"));
    }

    // The granted tree must be trusted against concurrent mutation: portable std
    // cannot atomically open a whole path relative to a pinned directory handle.
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(&canonical).map_err(unavailable)?;
    let opened = file.metadata().map_err(unavailable)?;
    if !opened.is_file() || is_map_local_link(&opened) || opened.len() != meta.len() {
        return Err(error("map-local", "map-local file changed during load"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.nlink() != 1 || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(error("map-local", "map-local file linked or replaced"));
        }
    }
    #[cfg(windows)]
    check_windows_map_local_links(&file)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let target = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(unavailable)?;
        if !target.starts_with(root) {
            return Err(error("map-local", "opened map-local file escapes base directory"));
        }
    }

    // One extra byte detects growth without allowing an unbounded read.
    let mut bytes = Vec::with_capacity(opened.len() as usize + 1);
    file.take(opened.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| error("map-local", "cannot read map-local file"))?;
    if bytes.len() as u64 != opened.len() {
        return Err(error("map-local", "map-local file changed during load"));
    }
    Ok(bytes)
}

impl CompiledRewritePlan {
    pub fn compile(
        plan: &RewritePlan,
        map_local_dir: Option<&Path>,
    ) -> Result<Self, ImportError> {
        let mut url_rewrites = Vec::with_capacity(plan.url_rewrites.len());
        for (i, rule) in plan.url_rewrites.iter().enumerate() {
            let path = format!("url_rewrites[{i}]");
            let regex = compile_regex(&rule.pattern, &path)?;
            if has_ctl(&rule.replacement) || rule.replacement.len() > 2048 {
                return Err(error(path, "invalid URL rewrite replacement"));
            }
            url_rewrites.push(CompiledUrlRule {
                regex,
                replacement: rule.replacement.clone(),
                kind: rule.kind.clone(),
            });
        }

        let mut header_rewrites = Vec::with_capacity(plan.header_rewrites.len());
        for (i, rule) in plan.header_rewrites.iter().enumerate() {
            let path = format!("header_rewrites[{i}]");
            let url_regex = compile_regex(&rule.url_pattern, &path)?;
            let op = match &rule.op {
                HeaderOp::Add { name, value } => {
                    if !valid_header_name(name) || has_ctl(value) || value.len() > 2048 {
                        return Err(error(path, "invalid header-add rule"));
                    }
                    CompiledHeaderOp::Add {
                        name: name.clone(),
                        value: value.clone(),
                    }
                }
                HeaderOp::Replace { name, value } => {
                    if !valid_header_name(name) || has_ctl(value) || value.len() > 2048 {
                        return Err(error(path, "invalid header-replace rule"));
                    }
                    CompiledHeaderOp::Replace {
                        name: name.clone(),
                        value: value.clone(),
                    }
                }
                HeaderOp::ReplaceRegex { name, pattern, replacement } => {
                    if !valid_header_name(name) || has_ctl(replacement) || replacement.len() > 2048 {
                        return Err(error(path, "invalid header-replace-regex rule"));
                    }
                    let regex = compile_regex(pattern, &path)?;
                    CompiledHeaderOp::ReplaceRegex {
                        name: name.clone(),
                        regex,
                        replacement: replacement.clone(),
                    }
                }
                HeaderOp::Delete { name } => {
                    if !valid_header_name(name) {
                        return Err(error(path, "invalid header-del rule"));
                    }
                    CompiledHeaderOp::Delete { name: name.clone() }
                }
            };
            header_rewrites.push(CompiledHeaderRule {
                phase: rule.phase,
                url_regex,
                op,
            });
        }

        let mut body_rewrites = Vec::with_capacity(plan.body_rewrites.len());
        for (i, rule) in plan.body_rewrites.iter().enumerate() {
            let path = format!("body_rewrites[{i}]");
            let url_regex = compile_regex(&rule.url_pattern, &path)?;
            let op = match &rule.op {
                BodyRewriteOp::Regex { pattern, replacement } => {
                    if replacement.len() > 8192 {
                        return Err(error(path, "body replacement too large"));
                    }
                    CompiledBodyOp::Regex {
                        regex: compile_regex(pattern, &path)?,
                        replacement: replacement.clone(),
                    }
                }
                BodyRewriteOp::JsonSet { pointer, value } => {
                    if !pointer.starts_with('/') || pointer.len() > 512 {
                        return Err(error(path, "invalid JSON pointer"));
                    }
                    CompiledBodyOp::JsonSet {
                        pointer: pointer.clone(),
                        value: value.clone(),
                    }
                }
                BodyRewriteOp::JsonDelete { pointer } => {
                    if !pointer.starts_with('/') || pointer.len() > 512 {
                        return Err(error(path, "invalid JSON pointer"));
                    }
                    CompiledBodyOp::JsonDelete {
                        pointer: pointer.clone(),
                    }
                }
            };
            body_rewrites.push(CompiledBodyRule { url_regex, op });
        }

        let mut map_locals = Vec::with_capacity(plan.map_locals.len());
        let mut root: Option<PathBuf> = None;
        let mut remaining = MAX_MAP_LOCAL_TOTAL_BYTES;
        for (i, rule) in plan.map_locals.iter().enumerate() {
            let path = format!("map_locals[{i}]");
            let url_regex = compile_regex(&rule.url_pattern, &path)?;
            if !(200..=599).contains(&rule.status) {
                return Err(error(path, "invalid map-local status code"));
            }
            if rule.content_type.is_empty() || has_ctl(&rule.content_type) || rule.content_type.len() > 256 {
                return Err(error(path, "invalid map-local content-type"));
            }
            let body = match &rule.source {
                MapLocalSource::Inline(bytes) => {
                    check_map_local_size(bytes.len() as u64, remaining)?;
                    bytes.clone()
                }
                MapLocalSource::File(rel) => {
                    let dir = match &root {
                        Some(dir) => dir,
                        None => {
                            let base = map_local_dir.ok_or_else(|| {
                                error(&path, "file-backed map-local requires --map-local-dir")
                            })?;
                            root.insert(map_local_root(base)?)
                        }
                    };
                    read_confined_file(dir, rel, remaining)?
                }
            };
            remaining -= body.len();
            map_locals.push(CompiledMapLocal {
                url_regex,
                status: rule.status,
                content_type: rule.content_type.clone(),
                body,
            });
        }

        Ok(Self {
            url_rewrites,
            header_rewrites,
            body_rewrites,
            map_locals,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.url_rewrites.is_empty()
            && self.header_rewrites.is_empty()
            && self.body_rewrites.is_empty()
            && self.map_locals.is_empty()
    }

    pub fn has_response_rewrites(&self, url: &str) -> bool {
        self.header_rewrites
            .iter()
            .any(|r| r.phase == HeaderPhase::Response && r.url_regex.is_match(url))
            || self.body_rewrites.iter().any(|r| r.url_regex.is_match(url))
    }

    pub fn has_body_rewrites(&self, url: &str) -> bool {
        self.body_rewrites.iter().any(|r| r.url_regex.is_match(url))
    }

    pub fn rule_counts(&self) -> JsonValue {
        serde_json::json!({"map_local": self.map_locals.len(), "url": self.url_rewrites.len(),
            "header": self.header_rewrites.len(), "body": self.body_rewrites.len()})
    }

    /// Redacted offline result shared by file-based CLI and private library reviews.
    pub fn offline_report(&self, modules: usize, url: Option<&str>) -> Option<JsonValue> {
        let mut report = serde_json::json!({"status":"ok", "origin":"offline_profile",
            "applied":false, "modules":modules, "counts":self.rule_counts()});
        if let Some(url) = url {
            report["match"] = self.preview_url(url)?;
        }
        Some(report)
    }

    fn local_match(&self, url: &str) -> Option<(usize, &CompiledMapLocal)> {
        self.map_locals.iter().enumerate().find(|(_, r)| r.url_regex.is_match(url))
    }

    pub fn match_map_local(&self, url: &str) -> Option<MapLocalResponse> {
        let (_, rule) = self.local_match(url)?;
        Some(MapLocalResponse { status: rule.status, content_type: rule.content_type.clone(), body: rule.body.clone() })
    }

    pub fn match_url_rewrite(&self, url: &str) -> Option<UrlAction> {
        self.url_match(url).map(|(_, action)| action)
    }

    fn url_match(&self, url: &str) -> Option<(usize, UrlAction)> {
        let (index, rule) = self.url_rewrites.iter().enumerate().find(|(_, r)| r.regex.is_match(url))?;
        let action = match rule.kind {
                UrlRewriteKind::Reject => Some(UrlAction::Synthetic {
                    status: 403,
                    content_type: "text/plain; charset=utf-8",
                    body: b"",
                }),
                UrlRewriteKind::Reject200 => Some(UrlAction::Synthetic {
                    status: 200,
                    content_type: "text/plain; charset=utf-8",
                    body: b"",
                }),
                UrlRewriteKind::RejectImg => Some(UrlAction::Synthetic {
                    status: 200,
                    content_type: "image/gif",
                    body: TINY_GIF,
                }),
                UrlRewriteKind::RejectDict => Some(UrlAction::Synthetic {
                    status: 200,
                    content_type: "application/json; charset=utf-8",
                    body: b"{}",
                }),
                UrlRewriteKind::RejectArray => Some(UrlAction::Synthetic {
                    status: 200,
                    content_type: "application/json; charset=utf-8",
                    body: b"[]",
                }),
                UrlRewriteKind::Redirect302 | UrlRewriteKind::Redirect307 => {
                    let location = rule.regex.replace(url, rule.replacement.as_str()).into_owned();
                    if has_ctl(&location) || location.is_empty() {
                        return None;
                    }
                    let status = if matches!(rule.kind, UrlRewriteKind::Redirect302) { 302 } else { 307 };
                    Some(UrlAction::Redirect { status, location })
                }
                UrlRewriteKind::Header => {
                    let rewritten = rule.regex.replace(url, rule.replacement.as_str()).into_owned();
                    if has_ctl(&rewritten)
                        || !(rewritten.starts_with("http://") || rewritten.starts_with("https://"))
                    {
                        return None;
                    }
                    Some(UrlAction::RewriteUrl(rewritten))
                }
        }?;
        Some((index, action))
    }

    /// An offline URL can identify eligible rules, not prove a message was rewritten.
    /// Only return zero-based positions and action metadata, never matched bytes.
    pub fn preview_url(&self, input: &str) -> Option<JsonValue> {
        use serde_json::json;
        fn parse(raw: &str) -> Option<url::Url> {
            let rest = raw.strip_prefix("http://").or_else(|| raw.strip_prefix("https://"))?;
            let authority = rest.split(['/', '?', '#']).next()?;
            if authority.is_empty() || authority.contains('@') || raw.contains('\\')
                || raw.chars().any(|c| c.is_whitespace() || c.is_control()) { return None; }
            let url = url::Url::parse(raw).ok()?;
            (url.host().is_some() && url.port() != Some(0)).then_some(url)
        }
        if input.len() > 8192 { return None; }
        let original = parse(input)?;
        let mut target = input.split('#').next()?;
        if let Some((index, rule)) = self.local_match(target) {
            return Some(json!({"action":"map_local", "index":index, "status":rule.status}));
        }
        let action = self.url_match(target);
        let mut result = match &action {
            Some((index, UrlAction::Redirect { status, .. })) =>
                return Some(json!({"action":"redirect", "index":index, "status":status})),
            Some((index, UrlAction::Synthetic { status, .. })) =>
                return Some(json!({"action":"synthetic", "index":index, "status":status})),
            Some((index, UrlAction::RewriteUrl(next))) => {
                let allowed = parse(next).is_some_and(|url| match original.scheme() {
                    "http" => url.scheme() == "http",
                    _ => original.origin() == url.origin(),
                });
                if allowed { target = next; }
                json!({"action":if allowed { "retarget" } else { "ignored_retarget" }, "index":index})
            }
            None => json!({"action":"forward"}),
        };
        let mut request = Vec::new();
        let mut response = Vec::new();
        for (index, rule) in self.header_rewrites.iter().enumerate() {
            if rule.url_regex.is_match(target) {
                match rule.phase {
                    HeaderPhase::Request => request.push(index),
                    HeaderPhase::Response => response.push(index),
                }
            }
        }
        let bodies: Vec<_> = self.body_rewrites.iter().enumerate()
            .filter_map(|(i, rule)| rule.url_regex.is_match(target).then_some(i)).collect();
        result["eligible"] = json!({"request_headers":request, "response_headers":response, "response_bodies":bodies});
        Some(result)
    }

    pub fn apply_headers(&self, phase: HeaderPhase, url: &str, headers: &mut Vec<(String, String)>) {
        for rule in &self.header_rewrites {
            if rule.phase != phase || !rule.url_regex.is_match(url) {
                continue;
            }
            match &rule.op {
                CompiledHeaderOp::Add { name, value } => {
                    headers.push((name.clone(), value.clone()));
                }
                CompiledHeaderOp::Replace { name, value } => {
                    let mut replaced = false;
                    for (k, v) in headers.iter_mut() {
                        if k.eq_ignore_ascii_case(name) {
                            *v = value.clone();
                            replaced = true;
                        }
                    }
                    if !replaced {
                        headers.push((name.clone(), value.clone()));
                    }
                }
                CompiledHeaderOp::ReplaceRegex { name, regex, replacement } => {
                    for (k, v) in headers.iter_mut() {
                        if k.eq_ignore_ascii_case(name) {
                            let next = regex.replace_all(v, replacement.as_str()).into_owned();
                            if !has_ctl(&next) && next.len() <= 4096 {
                                *v = next;
                            }
                        }
                    }
                }
                CompiledHeaderOp::Delete { name } => {
                    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
                }
            }
        }
    }

    /// Apply matching response body rewrites in order. Returns `Some(new_body)` when modified.
    /// Fails closed (returns `None`, leaving original bytes untouched) if a rule cannot safely
    /// decode UTF-8 or JSON, or if the result exceeds `MAX_REWRITE_BODY_BYTES`.
    pub fn apply_response_body(&self, url: &str, body: &[u8]) -> Option<Vec<u8>> {
        if body.len() > MAX_REWRITE_BODY_BYTES {
            return None;
        }
        let matching: Vec<&CompiledBodyRule> = self
            .body_rewrites
            .iter()
            .filter(|r| r.url_regex.is_match(url))
            .collect();
        if matching.is_empty() {
            return None;
        }
        let mut current = std::str::from_utf8(body).ok()?.to_owned();
        let mut changed = false;
        for rule in matching {
            match &rule.op {
                CompiledBodyOp::Regex { regex, replacement } => {
                    let replaced = regex.replace_all(&current, replacement.as_str());
                    if let std::borrow::Cow::Owned(next) = replaced {
                        if next.len() > MAX_REWRITE_BODY_BYTES {
                            return None;
                        }
                        current = next;
                        changed = true;
                    }
                }
                CompiledBodyOp::JsonSet { pointer, value } => {
                    let mut doc: JsonValue = serde_json::from_str(&current).ok()?;
                    if json_set(&mut doc, pointer, value.clone()) {
                        let next = serde_json::to_string(&doc).ok()?;
                        if next.len() > MAX_REWRITE_BODY_BYTES {
                            return None;
                        }
                        current = next;
                        changed = true;
                    }
                }
                CompiledBodyOp::JsonDelete { pointer } => {
                    let mut doc: JsonValue = serde_json::from_str(&current).ok()?;
                    if json_delete(&mut doc, pointer) {
                        let next = serde_json::to_string(&doc).ok()?;
                        if next.len() > MAX_REWRITE_BODY_BYTES {
                            return None;
                        }
                        current = next;
                        changed = true;
                    }
                }
            }
        }
        changed.then(|| current.into_bytes())
    }
}

fn decode_pointer_token(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

fn json_set(root: &mut JsonValue, pointer: &str, value: JsonValue) -> bool {
    let tokens: Vec<String> = pointer
        .strip_prefix('/')
        .unwrap_or(pointer)
        .split('/')
        .map(decode_pointer_token)
        .collect();
    let Some((last, parents)) = tokens.split_last() else {
        return false;
    };
    let mut cursor = root;
    for token in parents {
        cursor = match cursor {
            JsonValue::Object(map) => match map.get_mut(token) {
                Some(next) => next,
                None => return false,
            },
            JsonValue::Array(list) => match token.parse::<usize>().ok().and_then(|i| list.get_mut(i)) {
                Some(next) => next,
                None => return false,
            },
            _ => return false,
        };
    }
    match cursor {
        JsonValue::Object(map) => {
            map.insert(last.clone(), value);
            true
        }
        JsonValue::Array(list) => {
            if let Ok(index) = last.parse::<usize>() {
                if let Some(slot) = list.get_mut(index) {
                    *slot = value;
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn json_delete(root: &mut JsonValue, pointer: &str) -> bool {
    let tokens: Vec<String> = pointer
        .strip_prefix('/')
        .unwrap_or(pointer)
        .split('/')
        .map(decode_pointer_token)
        .collect();
    let Some((last, parents)) = tokens.split_last() else {
        return false;
    };
    let mut cursor = root;
    for token in parents {
        cursor = match cursor {
            JsonValue::Object(map) => match map.get_mut(token) {
                Some(next) => next,
                None => return false,
            },
            JsonValue::Array(list) => match token.parse::<usize>().ok().and_then(|i| list.get_mut(i)) {
                Some(next) => next,
                None => return false,
            },
            _ => return false,
        };
    }
    match cursor {
        JsonValue::Object(map) => map.remove(last).is_some(),
        JsonValue::Array(list) => {
            if let Ok(index) = last.parse::<usize>() {
                if index < list.len() {
                    list.remove(index);
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// Parse rewrite and Map Local rules from a Surge `.sgmodule` or Egern module YAML.
pub fn parse_rewrite_module(
    input: &str,
    overrides: &BTreeMap<String, String>,
) -> Result<RewritePlan, ImportError> {
    if input.len() > MAX_MODULE_BYTES {
        return Err(error("module", "module exceeds 1 MiB"));
    }
    // Reuse module format detection and argument validation first.
    let overlay = crate::modules::parse(input, overrides)?;
    let expanded = substitute_arguments(input, &overlay.arguments)?;
    match overlay.format {
        crate::modules::ModuleFormat::Surge => parse_surge_rewrites(&expanded),
        crate::modules::ModuleFormat::Egern => parse_egern_rewrites(&expanded),
    }
}

fn substitute_arguments(
    input: &str,
    arguments: &BTreeMap<String, String>,
) -> Result<String, ImportError> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 3..];
        let end = after
            .find("}}}")
            .ok_or_else(|| error("module", "unterminated {{{argument}}}"))?;
        let key = after[..end].trim();
        let value = arguments
            .get(key)
            .ok_or_else(|| error(format!("argument {key}"), "undeclared module argument"))?;
        out.push_str(value);
        rest = &after[end + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_surge_rewrites(input: &str) -> Result<RewritePlan, ImportError> {
    let mut plan = RewritePlan::default();
    let mut section = String::new();
    for (idx, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.contains('=') {
            section = line[1..line.len() - 1].trim().to_owned();
            continue;
        }
        let path = format!("[{section}] line {}", idx + 1);
        match section.as_str() {
            "URL Rewrite" => plan.url_rewrites.push(parse_surge_url_rewrite(line, &path)?),
            "Header Rewrite" => plan.header_rewrites.push(parse_surge_header_rewrite(line, &path)?),
            "Body Rewrite" => plan.body_rewrites.push(parse_surge_body_rewrite(line, &path)?),
            "Map Local" => plan.map_locals.push(parse_surge_map_local(line, &path)?),
            _ => {}
        }
    }
    Ok(plan)
}

fn parse_surge_url_rewrite(line: &str, path: &str) -> Result<UrlRewriteRule, ImportError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(error(path, "expected: <regex> <replacement> <type>"));
    }
    let kind = match parts[2].to_ascii_lowercase().as_str() {
        "302" => UrlRewriteKind::Redirect302,
        "307" => UrlRewriteKind::Redirect307,
        "reject" => UrlRewriteKind::Reject,
        "reject-200" => UrlRewriteKind::Reject200,
        "reject-img" => UrlRewriteKind::RejectImg,
        "reject-dict" => UrlRewriteKind::RejectDict,
        "reject-array" => UrlRewriteKind::RejectArray,
        "header" => UrlRewriteKind::Header,
        _ => return Err(error(path, "unsupported URL rewrite action")),
    };
    Ok(UrlRewriteRule {
        pattern: parts[0].to_owned(),
        replacement: parts[1].to_owned(),
        kind,
    })
}

fn parse_surge_header_rewrite(line: &str, path: &str) -> Result<HeaderRewriteRule, ImportError> {
    let mut tokens = split_quoted_tokens(line).ok_or_else(|| error(path, "invalid header rewrite syntax"))?;
    if tokens.is_empty() {
        return Err(error(path, "empty header rewrite"));
    }
    let phase = match tokens[0].to_ascii_lowercase().as_str() {
        "http-request" => {
            tokens.remove(0);
            HeaderPhase::Request
        }
        "http-response" => {
            tokens.remove(0);
            HeaderPhase::Response
        }
        _ => HeaderPhase::Request,
    };
    if tokens.len() < 3 {
        return Err(error(path, "incomplete header rewrite rule"));
    }
    let url_pattern = tokens[0].clone();
    let op = match tokens[1].to_ascii_lowercase().as_str() {
        "header-add" if tokens.len() == 4 => HeaderOp::Add {
            name: tokens[2].clone(),
            value: tokens[3].clone(),
        },
        "header-replace" if tokens.len() == 4 => HeaderOp::Replace {
            name: tokens[2].clone(),
            value: tokens[3].clone(),
        },
        "header-replace-regex" if tokens.len() == 5 => HeaderOp::ReplaceRegex {
            name: tokens[2].clone(),
            pattern: tokens[3].clone(),
            replacement: tokens[4].clone(),
        },
        "header-del" if tokens.len() == 3 => HeaderOp::Delete {
            name: tokens[2].clone(),
        },
        _ => return Err(error(path, "unsupported header rewrite operation")),
    };
    Ok(HeaderRewriteRule {
        phase,
        url_pattern,
        op,
    })
}

fn parse_surge_body_rewrite(line: &str, path: &str) -> Result<BodyRewriteRule, ImportError> {
    let mut tokens = split_quoted_tokens(line).ok_or_else(|| error(path, "invalid body rewrite syntax"))?;
    if tokens.first().is_some_and(|t| t.eq_ignore_ascii_case("http-response")) {
        tokens.remove(0);
    }
    if tokens.len() < 3 {
        return Err(error(path, "incomplete body rewrite rule"));
    }
    let url_pattern = tokens[0].clone();
    let op = match tokens[1].to_ascii_lowercase().as_str() {
        "json-set" if tokens.len() == 4 => {
            let value: JsonValue = serde_json::from_str(&tokens[3])
                .map_err(|_| error(path, "json-set value must be valid JSON"))?;
            BodyRewriteOp::JsonSet {
                pointer: tokens[2].clone(),
                value,
            }
        }
        "json-del" if tokens.len() == 3 => BodyRewriteOp::JsonDelete {
            pointer: tokens[2].clone(),
        },
        _ if tokens.len() == 3 => BodyRewriteOp::Regex {
            pattern: tokens[1].clone(),
            replacement: tokens[2].clone(),
        },
        _ => return Err(error(path, "unsupported body rewrite syntax")),
    };
    Ok(BodyRewriteRule { url_pattern, op })
}

fn parse_surge_map_local(line: &str, path: &str) -> Result<MapLocalRule, ImportError> {
    let tokens = split_quoted_tokens(line).ok_or_else(|| error(path, "invalid map-local syntax"))?;
    if tokens.len() < 2 {
        return Err(error(path, "incomplete map-local rule"));
    }
    let url_pattern = tokens[0].clone();
    let mut status: u16 = 200;
    let mut content_type = "text/plain; charset=utf-8".to_owned();
    let mut source: Option<MapLocalSource> = None;
    for item in &tokens[1..] {
        let (key, val) = item
            .split_once('=')
            .ok_or_else(|| error(path, "map-local options must be key=value"))?;
        let val = val.trim().trim_matches('"');
        match key.trim() {
            "status-code" => {
                status = val.parse().map_err(|_| error(path, "invalid map-local status-code"))?;
            }
            "data-type" => {
                content_type = match val {
                    "text" => "text/plain; charset=utf-8".to_owned(),
                    "json" => "application/json; charset=utf-8".to_owned(),
                    "html" => "text/html; charset=utf-8".to_owned(),
                    "binary" => "application/octet-stream".to_owned(),
                    other => other.to_owned(),
                };
            }
            "content-type" => content_type = val.to_owned(),
            "data" => source = Some(MapLocalSource::Inline(val.as_bytes().to_vec())),
            "file" => source = Some(MapLocalSource::File(val.to_owned())),
            _ => return Err(error(path, "unsupported map-local option")),
        }
    }
    let source = source.ok_or_else(|| error(path, "map-local requires data= or file="))?;
    Ok(MapLocalRule {
        url_pattern,
        status,
        content_type,
        source,
    })
}

fn parse_egern_rewrites(input: &str) -> Result<RewritePlan, ImportError> {
    let doc: serde_yaml::Mapping =
        serde_yaml::from_str(input).map_err(|_| error("module", "invalid module YAML"))?;
    let mut plan = RewritePlan::default();

    if let Some(items) = doc.get(YamlValue::String("url_rewrites".into())).and_then(YamlValue::as_sequence) {
        for (i, item) in items.iter().enumerate() {
            let path = format!("url_rewrites[{i}]");
            let pattern = item.get("match").and_then(YamlValue::as_str)
                .ok_or_else(|| error(&path, "missing match"))?.to_owned();
            let location = item.get("location").and_then(YamlValue::as_str).unwrap_or("-").to_owned();
            let status = item.get("status_code").and_then(YamlValue::as_u64);
            let kind = match item.get("action").and_then(YamlValue::as_str) {
                Some("reject") => UrlRewriteKind::Reject,
                Some("reject-200") => UrlRewriteKind::Reject200,
                Some("reject-img") => UrlRewriteKind::RejectImg,
                Some("reject-dict") => UrlRewriteKind::RejectDict,
                Some("reject-array") => UrlRewriteKind::RejectArray,
                Some("header") => UrlRewriteKind::Header,
                _ if status == Some(307) => UrlRewriteKind::Redirect307,
                _ => UrlRewriteKind::Redirect302,
            };
            plan.url_rewrites.push(UrlRewriteRule { pattern, replacement: location, kind });
        }
    }

    if let Some(items) = doc.get(YamlValue::String("header_rewrites".into())).and_then(YamlValue::as_sequence) {
        for (i, item) in items.iter().enumerate() {
            let path = format!("header_rewrites[{i}]");
            let url_pattern = item.get("match").and_then(YamlValue::as_str)
                .ok_or_else(|| error(&path, "missing match"))?.to_owned();
            let phase = match item.get("phase").and_then(YamlValue::as_str) {
                Some("response") => HeaderPhase::Response,
                _ => HeaderPhase::Request,
            };
            let name = item.get("name").and_then(YamlValue::as_str)
                .ok_or_else(|| error(&path, "missing header name"))?.to_owned();
            let op = match item.get("action").and_then(YamlValue::as_str).unwrap_or("replace") {
                "add" => HeaderOp::Add {
                    name,
                    value: item.get("value").and_then(YamlValue::as_str).unwrap_or_default().to_owned(),
                },
                "delete" | "del" => HeaderOp::Delete { name },
                "replace-regex" => HeaderOp::ReplaceRegex {
                    name,
                    pattern: item.get("pattern").and_then(YamlValue::as_str)
                        .ok_or_else(|| error(&path, "missing pattern"))?.to_owned(),
                    replacement: item.get("value").and_then(YamlValue::as_str).unwrap_or_default().to_owned(),
                },
                _ => HeaderOp::Replace {
                    name,
                    value: item.get("value").and_then(YamlValue::as_str).unwrap_or_default().to_owned(),
                },
            };
            plan.header_rewrites.push(HeaderRewriteRule { phase, url_pattern, op });
        }
    }

    if let Some(items) = doc.get(YamlValue::String("body_rewrites".into())).and_then(YamlValue::as_sequence) {
        for (i, item) in items.iter().enumerate() {
            let path = format!("body_rewrites[{i}]");
            let url_pattern = item.get("match").and_then(YamlValue::as_str)
                .ok_or_else(|| error(&path, "missing match"))?.to_owned();
            let op = if let Some(pointer) = item.get("json_set").and_then(YamlValue::as_str) {
                let raw = item.get("value").ok_or_else(|| error(&path, "missing value"))?;
                let value: JsonValue = serde_json::to_value(raw)
                    .map_err(|_| error(&path, "invalid JSON value"))?;
                BodyRewriteOp::JsonSet { pointer: pointer.to_owned(), value }
            } else if let Some(pointer) = item.get("json_delete").and_then(YamlValue::as_str) {
                BodyRewriteOp::JsonDelete { pointer: pointer.to_owned() }
            } else {
                BodyRewriteOp::Regex {
                    pattern: item.get("pattern").and_then(YamlValue::as_str)
                        .ok_or_else(|| error(&path, "missing pattern"))?.to_owned(),
                    replacement: item.get("replacement").and_then(YamlValue::as_str).unwrap_or_default().to_owned(),
                }
            };
            plan.body_rewrites.push(BodyRewriteRule { url_pattern, op });
        }
    }

    if let Some(items) = doc.get(YamlValue::String("map_locals".into())).and_then(YamlValue::as_sequence) {
        for (i, item) in items.iter().enumerate() {
            let path = format!("map_locals[{i}]");
            let url_pattern = item.get("match").and_then(YamlValue::as_str)
                .ok_or_else(|| error(&path, "missing match"))?.to_owned();
            let status_raw = item.get("status_code").and_then(YamlValue::as_u64).unwrap_or(200);
            let status = u16::try_from(status_raw)
                .map_err(|_| error(&path, "invalid map-local status_code"))?;
            let content_type = item.get("content_type").and_then(YamlValue::as_str)
                .unwrap_or("text/plain; charset=utf-8").to_owned();
            let source = if let Some(body) = item.get("body").and_then(YamlValue::as_str) {
                MapLocalSource::Inline(body.as_bytes().to_vec())
            } else if let Some(file) = item.get("file").and_then(YamlValue::as_str) {
                MapLocalSource::File(file.to_owned())
            } else {
                return Err(error(&path, "map_local requires body or file"));
            };
            plan.map_locals.push(MapLocalRule { url_pattern, status, content_type, source });
        }
    }

    Ok(plan)
}

fn split_quoted_tokens(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escape = false;
    let mut saw_token = false;
    for ch in line.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            saw_token = true;
            continue;
        }
        match ch {
            '\\' if in_quotes => escape = true,
            '"' => {
                in_quotes = !in_quotes;
                saw_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if saw_token {
                    out.push(std::mem::take(&mut cur));
                    saw_token = false;
                }
            }
            _ => {
                cur.push(ch);
                saw_token = true;
            }
        }
    }
    if in_quotes || escape {
        return None;
    }
    if saw_token {
        out.push(cur);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surge_rewrite_and_map_local_parse_and_execute() {
        let module = "#!name=Rewrite sample\n
[URL Rewrite]\n
^http://old\\.example/(.*) http://new.example/$1 302\n
^http://ads\\.example/ - reject-dict\n
[Header Rewrite]\n
http-request ^http://api\\.example/ header-replace X-Client ClashNext\n
http-request ^http://api\\.example/ header-del X-Remove\n
http-response ^http://api\\.example/ header-add X-Rewritten yes\n
[Body Rewrite]\n
http-response ^http://api\\.example/json json-set /pro true\n
http-response ^http://api\\.example/json json-del /ads\n
http-response ^http://api\\.example/text hello world\n
[Map Local]\n
^http://local\\.example/ok data=\"{\\\"ok\\\":true}\" data-type=json status-code=201\n";
        let plan = parse_rewrite_module(module, &BTreeMap::new()).unwrap();
        let compiled = CompiledRewritePlan::compile(&plan, None).unwrap();

        assert_eq!(
            compiled.match_url_rewrite("http://old.example/a/b"),
            Some(UrlAction::Redirect {
                status: 302,
                location: "http://new.example/a/b".into()
            })
        );
        assert_eq!(
            compiled.match_url_rewrite("http://ads.example/banner"),
            Some(UrlAction::Synthetic {
                status: 200,
                content_type: "application/json; charset=utf-8",
                body: b"{}"
            })
        );

        let mut req_headers = vec![
            ("X-Client".into(), "Old".into()),
            ("X-Remove".into(), "bye".into()),
        ];
        compiled.apply_headers(HeaderPhase::Request, "http://api.example/v1", &mut req_headers);
        assert_eq!(req_headers, vec![("X-Client".into(), "ClashNext".into())]);

        let mut resp_headers = Vec::new();
        compiled.apply_headers(HeaderPhase::Response, "http://api.example/v1", &mut resp_headers);
        assert_eq!(resp_headers, vec![("X-Rewritten".into(), "yes".into())]);

        let json_out = compiled
            .apply_response_body("http://api.example/json", br#"{"pro":false,"ads":1,"keep":"ok"}"#)
            .unwrap();
        let parsed: JsonValue = serde_json::from_slice(&json_out).unwrap();
        assert_eq!(parsed["pro"], true);
        assert!(parsed.get("ads").is_none());
        assert_eq!(parsed["keep"], "ok");

        let text_out = compiled
            .apply_response_body("http://api.example/text", b"hello rewrite")
            .unwrap();
        assert_eq!(text_out, b"world rewrite");

        let mapped = compiled.match_map_local("http://local.example/ok").unwrap();
        assert_eq!(mapped.status, 201);
        assert_eq!(mapped.content_type, "application/json; charset=utf-8");
        assert_eq!(mapped.body, br#"{"ok":true}"#);
    }

    #[test]
    fn preview_stops_on_terminal_actions_and_ignores_cross_origin_https_retargets() {
        let text = "[URL Rewrite]\n^https://a.test/block - reject-dict\n^https://a.test/go https://b.test/ 307\n^https://a.test/old https://b.test/new header\n[Header Rewrite]\nhttp-request ^https://a.test/old header-del X-Original\nhttp-request ^https://b.test/new header-del X-Other\n";
        let plan = parse_rewrite_module(text, &BTreeMap::new()).unwrap();
        let compiled = CompiledRewritePlan::compile(&plan, None).unwrap();
        assert_eq!(compiled.preview_url("https://a.test/block").unwrap(),
            serde_json::json!({"action":"synthetic", "index":0, "status":200}));
        assert_eq!(compiled.preview_url("https://a.test/go").unwrap(),
            serde_json::json!({"action":"redirect", "index":1, "status":307}));
        let ignored = compiled.preview_url("https://a.test/old").unwrap();
        assert_eq!(ignored["action"], "ignored_retarget");
        assert_eq!(ignored["eligible"]["request_headers"], serde_json::json!([0]));
    }

    #[test]
    fn invalid_or_oversize_bodies_never_publish_partial_rewrites() {
        let text = "[Body Rewrite]\nhttp-response ^http://a.test/ start finish\nhttp-response ^http://a.test/json json-set /ready true\n";
        let plan = parse_rewrite_module(text, &BTreeMap::new()).unwrap();
        let compiled = CompiledRewritePlan::compile(&plan, None).unwrap();
        let apply = |bytes: &[u8]| compiled.apply_response_body("http://a.test/text", bytes);
        assert_eq!(apply(b"start\xff"), None);
        assert_eq!(compiled.apply_response_body("http://a.test/json", b"start {"), None);
        let mut payload = vec![b'x'; MAX_REWRITE_BODY_BYTES - 1];
        payload[..5].copy_from_slice(b"start");
        let rewritten = apply(&payload).unwrap();
        assert!(rewritten.starts_with(b"finish") && rewritten.len() == MAX_REWRITE_BODY_BYTES);
        payload.push(b'x');
        assert_eq!(apply(&payload), None);
        payload.push(b'x');
        assert_eq!(apply(&payload), None);
    }

    struct MapDir(PathBuf);

    impl MapDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("cn-map-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
    }

    impl Drop for MapDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn file_plan(relative: &str) -> RewritePlan {
        RewritePlan {
            map_locals: vec![MapLocalRule {
                url_pattern: "^http://local/".into(),
                status: 200,
                content_type: "application/octet-stream".into(),
                source: MapLocalSource::File(relative.to_owned()),
            }],
            ..RewritePlan::default()
        }
    }

    #[test]
    fn map_local_requires_authorization_and_retains_the_startup_snapshot() {
        let dir = MapDir::new();
        fs::create_dir(dir.0.join("assets")).unwrap();
        let file = dir.0.join("assets/local data");
        fs::write(&file, b"\0original\xff").unwrap();
        let plan = parse_rewrite_module(
            "[Map Local]\n^http://local/ file=\"assets/local data\" data-type=binary\n",
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(CompiledRewritePlan::compile(&plan, None).is_err());
        let compiled = CompiledRewritePlan::compile(&plan, Some(&dir.0)).unwrap();
        fs::write(&file, b"changed").unwrap();
        let reply = || compiled.match_map_local("http://local/data").unwrap().body;
        assert_eq!(reply(), b"\0original\xff");
        fs::remove_file(file).unwrap();
        assert_eq!(reply(), b"\0original\xff");
        assert!(CompiledRewritePlan::compile(&plan, Some(&dir.0)).is_err());
    }

    #[test]
    fn map_local_rejects_invalid_paths_before_filesystem_lookup() {
        let dir = MapDir::new();
        for path in [
            "", ".", "..", "./file", "assets/./file", "assets/../file", "../secret", "/file",
            "assets//file", "file/", "C:/file", "C:file", r"..\file", r"\\host\share\file",
            "file:stream", "file\0data", "file\n", "name.", "name ", "a*", "NUL.txt", "aux/file",
            "COM1", "lpt\u{b2}.log",
        ] {
            let err = CompiledRewritePlan::compile(&file_plan(path), Some(&dir.0)).unwrap_err();
            assert_eq!(err.reason, "invalid relative map-local path", "{path:?}");
        }
    }

    #[test]
    fn map_local_rejects_unavailable_roots_non_files_and_partial_plans() {
        let dir = MapDir::new();
        let file = dir.0.join("ok");
        fs::write(&file, b"ok").unwrap();
        fs::create_dir(dir.0.join("folder")).unwrap();
        let mut plan = file_plan("ok");
        for base in [Path::new(""), file.as_path(), &dir.0.join("missing")] {
            assert!(CompiledRewritePlan::compile(&plan, Some(base)).is_err());
        }
        for path in ["folder", "ok/child", "missing"] {
            plan.map_locals.push(file_plan(path).map_locals.remove(0));
            assert!(CompiledRewritePlan::compile(&plan, Some(&dir.0)).is_err());
            plan.map_locals.pop();
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn map_local_rejects_a_hard_link_to_an_external_file() {
        let dir = MapDir::new();
        let root = dir.0.join("root");
        fs::create_dir(&root).unwrap();
        fs::write(dir.0.join("data"), b"outside").unwrap();
        fs::hard_link(dir.0.join("data"), root.join("hard")).unwrap();
        assert!(CompiledRewritePlan::compile(&file_plan("hard"), Some(&root)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn map_local_rejects_links_in_the_grant_and_below_it_and_special_files() {
        use std::os::unix::fs::symlink;
        let dir = MapDir::new();
        let root = dir.0.join("root");
        fs::create_dir_all(root.join("real")).unwrap();
        fs::write(root.join("real/data"), b"inside").unwrap();
        fs::write(dir.0.join("data"), b"outside").unwrap();
        symlink("root", dir.0.join("grant")).unwrap();
        symlink("real", root.join("inside")).unwrap();
        symlink("..", root.join("outside")).unwrap();
        symlink("real/data", root.join("alias")).unwrap();
        assert!(CompiledRewritePlan::compile(&file_plan("null"), Some(Path::new("/dev"))).is_err());
        for path in ["inside/data", "outside/data", "alias"] {
            assert!(CompiledRewritePlan::compile(&file_plan(path), Some(&root)).is_err(), "{path}");
        }
        for (base, name) in [("grant", "real/data"), ("grant/real", "data")] {
            assert!(CompiledRewritePlan::compile(&file_plan(name), Some(&dir.0.join(base))).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn map_local_rejects_windows_junctions_even_inside_the_granted_tree() {
        let dir = MapDir::new();
        fs::create_dir(dir.0.join("real")).unwrap();
        fs::write(dir.0.join("real/data"), b"inside").unwrap();
        let status = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J", "alias", "real"])
            .current_dir(&dir.0)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(CompiledRewritePlan::compile(&file_plan("alias/data"), Some(&dir.0)).is_err());
    }

    #[test]
    fn map_local_limits_each_payload_and_counts_repeated_files_and_inline_bytes() {
        let dir = MapDir::new();
        let file = fs::File::create(dir.0.join("data")).unwrap();
        let mut plan = file_plan("data");
        let compile = |plan: &RewritePlan| CompiledRewritePlan::compile(plan, Some(&dir.0));
        file.set_len(MAX_MAP_LOCAL_BYTES as u64 + 1).unwrap();
        assert!(compile(&plan).is_err());
        file.set_len(MAX_MAP_LOCAL_BYTES as u64).unwrap();
        plan.map_locals = vec![plan.map_locals.remove(0); 8];
        plan.map_locals[0].source = MapLocalSource::Inline(vec![1; MAX_MAP_LOCAL_BYTES]);
        let compiled = compile(&plan).unwrap();
        assert_eq!(compiled.match_map_local("http://local/").unwrap().body.len(), MAX_MAP_LOCAL_BYTES);
        drop(compiled);
        let mut extra = plan.map_locals[1].clone();
        extra.source = MapLocalSource::Inline(vec![1]);
        plan.map_locals.push(extra);
        assert!(compile(&plan).is_err());
        plan.map_locals.rotate_right(1);
        assert!(compile(&plan).is_err());
        plan.map_locals.truncate(1);
        plan.map_locals[0].source = MapLocalSource::Inline(vec![1; MAX_MAP_LOCAL_BYTES + 1]);
        assert!(compile(&plan).is_err());
    }

    #[test]
    fn protected_headers_are_blocked() {
        let bad_header = parse_rewrite_module(
            "[Header Rewrite]\nhttp-request ^http://a\\.example/ header-replace Content-Length 999\n",
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(CompiledRewritePlan::compile(&bad_header, None).is_err());
    }
}
