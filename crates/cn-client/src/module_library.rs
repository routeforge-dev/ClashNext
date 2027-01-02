//! User-reviewed module collections. Only the explicit remote entry point can download.
#[cfg(feature = "remote-modules")]
pub(crate) mod remote;
#[cfg(feature = "remote-modules")]
pub use remote::remote_request;
use crate::{profile_store::Error, runtime_config::lock_settings, MAX_PROFILE_BYTES};
use cn_ir::{clash::import_clash_yaml, modules::{apply, parse, ModuleOverlay}, overrides::render_clash};
use cn_ir::rewrite::{parse_rewrite_module, CompiledRewritePlan, RewritePlan};
use ring::digest::{digest, Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::{BTreeMap, HashSet}, fs, io::{Read, Write}, path::Path};
use tempfile::NamedTempFile;

pub const REQUEST_LIMIT: usize = 2 * 1024 * 1024;
const COLLECTION_LIMIT: usize = 4 * 1024 * 1024;
const STORE_LIMIT: usize = 2 * COLLECTION_LIMIT + 128;
const MAX_ENTRIES: usize = 64;

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    source: String,
    arguments: Vec<(String, String)>,
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_host: Option<String>,
}

fn valid_host(host: &str) -> bool {
    host.len() <= 253 && host.contains('.') && !host.ends_with(".localhost")
        && !host.ends_with(".local") && host.split('.').all(|label| {
            (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) && host.parse::<std::net::IpAddr>().is_err()
}

impl Entry {
    fn arguments(&self) -> Result<BTreeMap<String, String>, Error> {
        if self.source.trim().is_empty() || self.arguments.len() > 128 { return Err(Error::Invalid); }
        let mut args = BTreeMap::new();
        for (key, value) in &self.arguments {
            if key.trim().is_empty() || key.len() > 128 || value.len() > 4096 || value.contains(['\r', '\n'])
                || args.insert(key.clone(), value.clone()).is_some() { return Err(Error::Invalid); }
        }
        Ok(args)
    }

    fn parse(&self) -> Result<ModuleOverlay, Error> {
        let args = self.arguments()?;
        let overlay = parse(&self.source, &args).map_err(|_| Error::Invalid)?;
        if args.keys().any(|key| !overlay.arguments.contains_key(key)) { return Err(Error::Invalid); }
        Ok(overlay)
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Library {
    entries: Vec<Entry>,
    previous: Option<Vec<Entry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "op", rename_all = "snake_case")]
enum Action {
    List,
    Add { source: String, #[serde(default)] arguments: Vec<(String, String)> },
    Update { index: usize, source: String, #[serde(default)] arguments: Vec<(String, String)> },
    Enable { index: usize, enabled: bool },
    Move { index: usize, to: usize },
    Remove { index: usize },
    Rollback,
    Render,
    RewriteInspect { revision: Option<String> },
    RewriteTest { url: String },
    #[cfg(feature = "remote-modules")]
    #[serde(skip)]
    Downloaded { index: Option<usize>, entry: Entry },
}

impl Library {
    fn validate_size(&self) -> Result<(), Error> {
        if self.entries.len() > MAX_ENTRIES
            || serde_json::to_vec(&self.entries).map_err(|_| Error::Invalid)?.len() > COLLECTION_LIMIT {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn change(&mut self, action: Action) -> Result<(), Error> {
        let list = &mut self.entries;
        let len = list.len();
        match action {
            Action::Add { source, arguments } if len < MAX_ENTRIES => {
                list.push(Entry { source, arguments, enabled: false, remote_host: None });
            }
            Action::Update { index, source, arguments } if index < len => {
                list[index] = Entry { source, arguments, enabled: list[index].enabled, remote_host: None };
            }
            #[cfg(feature = "remote-modules")]
            Action::Downloaded { index: None, entry } if len < MAX_ENTRIES => list.push(entry),
            #[cfg(feature = "remote-modules")]
            Action::Downloaded { index: Some(index), mut entry } if index < len => {
                entry.enabled = list[index].enabled;
                list[index] = entry;
            }
            Action::Enable { index, enabled } if index < len => list[index].enabled = enabled,
            Action::Move { index, to } if index < len && to < len => {
                let entry = list.remove(index);
                list.insert(to, entry);
            }
            Action::Remove { index } if index < len => { list.remove(index); }
            Action::Rollback => *list = self.previous.take().ok_or(Error::MissingCheckpoint)?,
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= STORE_LIMIT as u64 => {}
        Ok(_) => return Err(Error::Invalid),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Io),
    }
    let mut bytes = Vec::new();
    fs::File::open(path).and_then(|f| f.take(STORE_LIMIT as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| Error::Io)?;
    if bytes.len() > STORE_LIMIT { return Err(Error::Invalid); }
    Ok(Some(bytes))
}

fn store(path: &Path, before: Option<&[u8]>, library: &Library) -> Result<(), Error> {
    let bytes = serde_json::to_vec(library).map_err(|_| Error::Invalid)?;
    if bytes.len() > STORE_LIMIT { return Err(Error::Invalid); }
    let mut tmp = NamedTempFile::new_in(path.parent().ok_or(Error::Invalid)?).map_err(|_| Error::Io)?;
    tmp.write_all(&bytes).and_then(|_| tmp.as_file().sync_all()).map_err(|_| Error::Io)?;
    if read(path)?.as_deref() != before { return Err(Error::Conflict); }
    if before.is_none() {
        tmp.persist_noclobber(path).map_err(|e| if e.error.kind() == std::io::ErrorKind::AlreadyExists {
            Error::Conflict
        } else { Error::Io })?;
    } else {
        tmp.persist(path).map_err(|_| Error::Io)?;
    }
    if read(path)?.as_deref() != Some(bytes.as_slice()) { return Err(Error::Conflict); }
    Ok(())
}

fn review(entries: &[Entry], source: &str) -> Result<(Vec<Value>, Option<String>), Error> {
    let mut ir = import_clash_yaml(source).map_err(|_| Error::Invalid)?;
    let mut hosts: HashSet<String> = ir.dns.hosts.keys().map(|s| s.trim_end_matches('.').to_ascii_lowercase()).collect();
    let mut selectors: HashSet<_> = ir.rules.iter().map(|r| r.selector_line()).collect();
    let mut active = Vec::new();
    let mut rows = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let overlay = entry.parse()?;
        let mut duplicate = 0;
        let mut overrides = 0;
        if entry.enabled {
            for rule in &overlay.rules {
                if !selectors.insert(rule.selector_line()) { duplicate += 1; }
            }
            for host in overlay.hosts.keys() {
                if !hosts.insert(host.trim_end_matches('.').to_ascii_lowercase()) { overrides += 1; }
            }
        }
        rows.push(json!({"index":index, "enabled":entry.enabled, "format":overlay.format,
            "digest":hex::encode(digest(&SHA256, entry.source.as_bytes()).as_ref()),
            "arguments":entry.arguments.len(), "rules":overlay.rules.len(), "hosts":overlay.hosts.len(),
            "host_overrides":overrides, "duplicate_rule_selectors":duplicate,
            "deferred":overlay.deferred, "mitm_hostnames":overlay.mitm_hostnames.len()}));
        if let Some(host) = &entry.remote_host {
            if !valid_host(host) { return Err(Error::Invalid); }
            rows[index]["remote_host"] = json!(host);
        }
        if entry.enabled { active.push(overlay); }
    }
    if active.is_empty() { return Ok((rows, None)); }
    apply(&mut ir, &active).map_err(|_| Error::Rejected)?;
    let mut patch = json!({});
    if active.iter().any(|o| !o.rules.is_empty()) {
        patch["rules"] = Value::Array(ir.rules.iter().map(|r| Value::String(r.to_clash_line())).collect());
    }
    if active.iter().any(|o| !o.hosts.is_empty()) {
        cn_dns::configured::validate_host_overrides(&ir.dns).map_err(|_| Error::Rejected)?;
        patch["hosts"] = json!(ir.dns.hosts);
    }
    if patch.as_object().is_some_and(|map| map.is_empty()) { return Ok((rows, None)); }
    let rendered = render_clash(source, &patch).map_err(|_| Error::Invalid)?;
    if rendered.len() > MAX_PROFILE_BYTES || import_clash_yaml(&rendered).map_err(|_| Error::Rejected)? != ir {
        return Err(Error::Rejected);
    }
    Ok((rows, Some(rendered)))
}

fn compile_rewrites(entries: &[Entry]) -> Result<(CompiledRewritePlan, usize), Error> {
    // Native hosts have no grant to read files from the private store as Map Local assets.
    let mut merged = RewritePlan::default();
    let mut enabled = 0;
    for entry in entries.iter().rev().filter(|entry| entry.enabled) {
        let plan = parse_rewrite_module(&entry.source, &entry.arguments()?).map_err(|_| Error::Invalid)?;
        merged.map_locals.extend(plan.map_locals);
        merged.url_rewrites.extend(plan.url_rewrites);
        merged.header_rewrites.extend(plan.header_rewrites);
        merged.body_rewrites.extend(plan.body_rewrites);
        // Bound the number of compiled regular expressions on memory-constrained hosts.
        if merged.map_locals.len() + merged.url_rewrites.len() + merged.header_rewrites.len()
            + merged.body_rewrites.len() > 256 { return Err(Error::Invalid); }
        enabled += 1;
    }
    let compiled = CompiledRewritePlan::compile(&merged, None).map_err(|_| Error::Invalid)?;
    Ok((compiled, enabled))
}

fn inspect_rewrites(entries: &[Entry], url: Option<&str>) -> Result<Response, Error> {
    let (compiled, enabled) = compile_rewrites(entries)?;
    let report = compiled.offline_report(enabled, url).ok_or(Error::Invalid)?;
    Ok(Response { report, profile: None })
}

/// Only a confirmed Render produces private bytes. Never include them in a status report.
pub struct Response {
    pub report: Value,
    pub profile: Option<String>,
}

fn open_library(dir: &Path) -> Result<(crate::runtime_config::SettingsLock, Option<Vec<u8>>, Library), Error> {
    if !dir.is_absolute() || !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err(Error::Invalid);
    }
    let path = dir.join("modules.json");
    let lock = lock_settings(&path, None).map_err(|e| if e == "settings busy" { Error::Busy } else { Error::Io })?;
    let before = read(&path)?;
    let library = match &before {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?,
        None => Library::default(),
    };
    Ok((lock, before, library))
}

fn review_revision(before: Option<&[u8]>, profile: &[u8], raw: &[u8], rendered: Option<&str>) -> String {
    let mut hash = Context::new(&SHA256);
    hash.update(b"cn-module-library-v1");
    for bytes in [before.unwrap_or_default(), profile, raw, rendered.map_or(profile, str::as_bytes)] {
        hash.update(digest(&SHA256, bytes).as_ref());
    }
    hex::encode(hash.finish().as_ref())
}

fn check_list_revision(library: &Library, before: Option<&[u8]>, source: &str, revision: &str) -> Result<(), Error> {
    let (_, rendered) = review(&library.entries, source)?;
    if review_revision(before, source.as_bytes(), br#"{"op":"list"}"#, rendered.as_deref()) != revision {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Compile the exact saved list the user reviewed. Never use the private store as an asset root.
pub fn reviewed_rewrites(dir: &Path, profile: &[u8], revision: &str) -> Result<CompiledRewritePlan, Error> {
    if !(1..=MAX_PROFILE_BYTES).contains(&profile.len()) || revision.len() != 64 { return Err(Error::Invalid); }
    let source = std::str::from_utf8(profile).map_err(|_| Error::Invalid)?;
    let (_lock, before, library) = open_library(dir)?;
    library.validate_size()?;
    check_list_revision(&library, before.as_deref(), source, revision)?;
    let (compiled, _) = compile_rewrites(&library.entries)?;
    if compiled.is_empty() { return Err(Error::Invalid); }
    Ok(compiled)
}

pub fn request(dir: &Path, profile: &[u8], raw: &[u8], expected: Option<&str>) -> Result<Response, Error> {
    if !(1..=MAX_PROFILE_BYTES).contains(&profile.len()) || !(1..=REQUEST_LIMIT).contains(&raw.len()) {
        return Err(Error::Invalid);
    }
    let action: Action = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
    process(dir, profile, raw, expected, action)
}

fn process(dir: &Path, profile: &[u8], raw: &[u8], expected: Option<&str>, action: Action) -> Result<Response, Error> {
    let source = std::str::from_utf8(profile).map_err(|_| Error::Invalid)?;
    let (_lock, before, mut library) = open_library(dir)?;
    let list = matches!(action, Action::List);
    let render = matches!(action, Action::Render);
    match action {
        Action::RewriteInspect { .. } | Action::RewriteTest { .. } => {
            if expected.is_some() { return Err(Error::Invalid); }
            let url = match &action { Action::RewriteTest { url } => Some(url.as_str()), _ => None };
            if url.is_some_and(|s| s.len() > 8192) { return Err(Error::Invalid); }
            library.validate_size()?;
            if let Action::RewriteInspect { revision: Some(revision) } = &action {
                check_list_revision(&library, before.as_deref(), source, revision)?;
            } else {
                import_clash_yaml(source).map_err(|_| Error::Invalid)?;
            }
            return inspect_rewrites(&library.entries, url);
        }
        Action::List if expected.is_some() => return Err(Error::Invalid),
        Action::List | Action::Render => {}
        change => library.change(change)?,
    }
    library.validate_size()?;
    let (rows, rendered) = review(&library.entries, source)?;
    let revision = review_revision(before.as_deref(), profile, raw, rendered.as_deref());
    let mut output = None;
    let status = if let Some(expected) = expected {
        if revision != expected { return Err(Error::Conflict); }
        if render {
            output = Some(rendered.unwrap_or_else(|| source.to_owned()));
            "rendered"
        } else {
            let previous = match &before {
                Some(bytes) => serde_json::from_slice::<Library>(bytes).map_err(|_| Error::Invalid)?.entries,
                None => Vec::new(),
            };
            if previous == library.entries { return Err(Error::Invalid); }
            library.previous = Some(previous);
            store(&dir.join("modules.json"), before.as_deref(), &library)?;
            "saved"
        }
    } else if list { "ok" } else { "preview" };
    Ok(Response { report: json!({"status":status,"revision":revision,"entries":rows,
        "can_rollback":library.previous.is_some(),"applied":false}), profile:output })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_review_uses_only_enabled_entries_and_never_reads_local_files() {
        let dir = tempfile::tempdir().unwrap();
        let base = b"rules: ['MATCH,DIRECT']";
        let review = |op: Value| request(dir.path(), base, op.to_string().as_bytes(), None);
        let save = |op: Value| {
            let report = review(op.clone()).unwrap().report;
            request(dir.path(), base, op.to_string().as_bytes(), report["revision"].as_str()).unwrap();
        };
        let test = json!({"op":"rewrite_test","url":"https://private.test/local?private-input"});
        let file = dir.path().join("modules.json");
        let empty = review(test.clone()).unwrap();
        assert_eq!(empty.report["match"]["action"], "forward");
        assert!(!file.exists());
        save(json!({"op":"add", "source":"#!arguments=code:200\n[Map Local]\n^https://private.test/local data=private-body status-code={{{code}}}",
                    "arguments":[["code","201"]]}));
        save(json!({"op":"enable","index":0,"enabled":true}));
        save(json!({"op":"add","source":"map_locals:\n  - {match: '^https://private.test/local', body: private-second, status_code: 202}"}));
        let hit = || review(test.clone()).unwrap().report;
        assert_eq!(hit()["match"]["status"], 201);
        save(json!({"op":"enable","index":1,"enabled":true}));
        assert_eq!(hit()["match"]["status"], 202);
        save(json!({"op":"move","index":0,"to":1}));
        assert_eq!(hit()["match"]["status"], 201);
        save(json!({"op":"rollback"}));
        let bytes = fs::read(&file).unwrap();
        assert_eq!(hit(), json!({"origin":"offline_profile","status":"ok","modules":2,"applied":false,
            "counts":{"map_local":2,"url":0,"header":0,"body":0},"match":{"action":"map_local","index":0,"status":202}}));
        assert!(review(json!({"op":"rewrite_inspect","url":"https://private.test/"})).is_err());
        assert!(review(json!({"op":"rewrite_test","url":"https://private.test/","output":"private.txt"})).is_err());
        assert!(review(json!({"op":"rewrite_test","url":format!("https://a.test/{}", "a".repeat(8192))})).is_err());
        for bad in ["https://u:p@private.test/", "file:///private", "", "http://a.test/\nextra"] {
            assert!(review(json!({"op":"rewrite_test","url":bad})).is_err());
        }
        assert_eq!(fs::read(&file).unwrap(), bytes);
        fs::write(dir.path().join("private.txt"), "must not be mapped").unwrap();
        save(json!({"op":"add","source":"[Map Local]\n^https://private.test/local file=private.txt"}));
        assert_eq!(hit()["modules"], 2);
        save(json!({"op":"enable","index":2,"enabled":true}));
        assert!(review(json!({"op":"rewrite_inspect"})).is_err());
        assert!(review(test).is_err());
    }

    #[test]
    fn rewrite_review_bounds_the_compiled_collection() {
        let mut entry = Entry { enabled: true, arguments: vec![], remote_host: None,
            source: format!("[URL Rewrite]\n{}", "^http://a.test/ - reject\n".repeat(256)) };
        let result = inspect_rewrites(std::slice::from_ref(&entry), None).unwrap();
        assert_eq!(result.report["counts"]["url"], 256);
        entry.source.push_str("^http://b.test/ - reject");
        assert!(inspect_rewrites(&[entry], None).is_err());
    }

    #[test]
    fn failed_or_stale_module_changes_leave_the_reviewed_collection_intact() {
        let dir = tempfile::tempdir().unwrap();
        let call = |input: Value, revision: Option<&str>| {
            request(dir.path(), b"rules: ['MATCH,DIRECT']", input.to_string().as_bytes(), revision)
        };
        let save = |input: Value| {
            let preview = call(input.clone(), None).unwrap();
            call(input, preview.report["revision"].as_str()).unwrap().report
        };
        let saved = save(json!({"op":"add","source":"[Rule]\nDOMAIN,a.test,DIRECT"}));
        let old = saved["entries"][0]["digest"].clone();
        save(json!({"op":"enable","index":0,"enabled":true}));
        let update = json!({"op":"update","index":0,"source":"[Rule]\nDOMAIN,a.test,REJECT"});
        let preview = call(update.clone(), None).unwrap();
        let file = dir.path().join("modules.json");
        let bytes = fs::read(&file).unwrap();
        for bad in [json!({"op":"update","index":0,"source":"[Rule]\nDOMAIN,a.test,missing"}),
            json!({"op":"add","source":"[Rule]\nMATCH,DIRECT", "arguments":[["undeclared","value"]]}),
            json!({"op":"add","source":"#!arguments=x:y", "arguments":[["x","one"],["x","two"]]}),
            json!({"op":"move","index":0,"to":1}), json!({"op":"remove","index":2})] {
            assert!(call(bad, None).is_err());
            assert_eq!(fs::read(&file).unwrap(), bytes);
        }
        let next = save(update.clone());
        assert_eq!(next["entries"][0]["enabled"], true);
        assert_ne!(next["entries"][0]["digest"], old);
        assert!(matches!(call(update, preview.report["revision"].as_str()), Err(Error::Conflict)));
        assert_eq!(save(json!({"op":"rollback"}))["entries"][0]["digest"], old);
        assert_eq!(save(json!({"op":"enable","index":0,"enabled":false}))["entries"][0]["enabled"], false);
        assert_eq!(save(json!({"op":"remove","index":0}))["entries"], json!([]));
        let _held = lock_settings(&file, None).unwrap();
        assert!(matches!(call(json!({"op":"list"}), None), Err(Error::Busy)));
    }
}
