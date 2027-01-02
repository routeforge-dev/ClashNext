//! Local, path-free node conversion shared by native hosts. Only a second,
//! byte-identical request may return private document text.
use cn_ir::node_list::{Conversion, Error, Source, Target};
use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::{json, Value};

pub const REQUEST_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    from: Source,
    to: Option<Target>,
    #[serde(default)]
    target_report: bool,
    inputs: Vec<String>,
    recipe: Option<cn_ir::node_list::recipe::Recipe>,
    filter: Option<String>,
    exclude: Option<String>,
    #[serde(default)]
    sort: bool,
    #[serde(default)]
    deduplicate: bool,
}

fn rejected(error: Error) -> Value {
    match error {
        Error::Recipe(step) => json!({"status":"invalid", "reason":"recipe", "step":step}),
        Error::Filter => json!({"status":"invalid", "reason":"filter"}),
        Error::Size => json!({"status":"invalid", "reason":"size"}),
        Error::Link { input, line } => json!({"status":"invalid", "reason":"link", "input":input, "line":line}),
        Error::Invalid(input) => json!({"status":"invalid", "reason":"input", "input":input}),
        Error::Duplicate { input, node } => json!({"status":"invalid", "reason":"duplicate", "input":input, "node":node}),
        Error::Empty => json!({"status":"invalid", "reason":"empty"}),
        Error::EmptyStep(step) => json!({"status":"invalid", "reason":"empty", "step":step}),
        Error::Unsupported { input, node, location } => {
            let mut report = json!({"status":"invalid", "reason":"unsupported", "input":input, "node":node});
            if let Some(line) = location.0 { report["line"] = json!(line); }
            report
        }
        Error::Lossy => json!({"status":"invalid", "reason":"lossy_conversion"}),
    }
}

pub fn request(raw: &[u8], expected: Option<&str>) -> Value {
    let invalid = || json!({"status":"invalid", "reason":"request"});
    if raw.is_empty() || raw.len() > REQUEST_LIMIT { return invalid(); }
    let revision = hex::encode(digest(&SHA256, raw));
    if expected.is_some_and(|value| value != revision) { return json!({"status":"conflict"}); }
    let Ok(req) = serde_json::from_slice::<Request>(raw) else { return invalid(); };
    if req.target_report == req.to.is_some() || (req.target_report && expected.is_some()) { return invalid(); }
    let prepare = || {
        let mut list = Conversion::new(req.filter.as_deref(), req.exclude.as_deref(), req.deduplicate)?;
        for input in &req.inputs { list = list.add_source(req.from, input)?; }
        list.process(req.sort, req.recipe.as_ref())
    };
    let list = match prepare() { Ok(value) => value, Err(e) => return rejected(e) };
    let Some(target) = req.to else { return list.target_report(req.sort).unwrap_or_else(rejected); };
    let mut result = match list.finish(target, req.sort) { Ok(value) => value, Err(e) => return rejected(e) };
    let mut reply = json!({"status": if expected.is_none() {"preview"} else {"rendered"},
        "revision":revision, "sources":req.inputs.len(), "nodes":result.nodes, "filtered":result.filtered,
        "duplicates":result.duplicates, "bytes":result.document.len()});
    if !result.steps.is_empty() { reply["steps"] = json!(result.steps); }
    if expected.is_some() {
        reply["document"] = Value::String(std::mem::take(&mut *result.document));
    }
    reply
}
