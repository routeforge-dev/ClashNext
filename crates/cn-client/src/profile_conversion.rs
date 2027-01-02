//! Strict conversion of a complete static profile. The preview contains only
//! counts and a private review token; never return partial configuration text.
use crate::MAX_PROFILE_BYTES;
use cn_ir::{clash::import_clash_yaml, export::export_clash_yaml,
    singbox::{export_singbox_json, import_singbox_json}, surge::import_surge_with_base};
use ring::digest::{Context, SHA256};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    from: &'a str,
    to: &'a str,
    profile: String,
}

pub fn request(bytes: &[u8], expected: Option<&str>) -> Value {
    let Ok(input) = serde_json::from_slice::<Request>(bytes) else { return json!({"status":"invalid"}); };
    convert(input.from, input.to, input.profile.as_bytes(), expected)
}

pub fn convert(from: &str, to: &str, bytes: &[u8], expected: Option<&str>) -> Value {
    let invalid = || json!({"status":"invalid"});
    let lossy = |category: &str| json!({"status":"unsupported", "category":category});
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_BYTES { return invalid(); }
    let Ok(text) = std::str::from_utf8(bytes) else { return invalid(); };
    let source = match from {
        "clash" => import_clash_yaml(text),
        "singbox" => import_singbox_json(text),
        "surge" => match import_surge_with_base(text, None) {
            Ok((_, warnings)) if !warnings.is_empty() => return lossy("source_options"),
            result => result.map(|(ir, _)| ir),
        },
        _ => return invalid(),
    };
    let Ok(source) = source else { return invalid(); };
    if !source.proxy_providers.is_empty() || !source.rule_providers.is_empty() { return lossy("providers"); }
    let (document, readback) = match to {
        "clash" => {
            let Ok(out) = export_clash_yaml(&source) else { return lossy("encoding"); };
            if out.len() > MAX_PROFILE_BYTES { return lossy("size"); }
            let check = import_clash_yaml(&out);
            (out, check)
        }
        "singbox" => {
            let Ok(out) = export_singbox_json(&source) else { return lossy("encoding"); };
            if out.len() > MAX_PROFILE_BYTES { return lossy("size"); }
            let check = import_singbox_json(&out);
            (out, check)
        }
        _ => return invalid(),
    };
    let Ok(check) = readback else { return lossy("readback"); };
    if source != check {
        return lossy(if source.nodes != check.nodes { "nodes" }
            else if source.groups != check.groups { "groups" }
            else if source.rules != check.rules { "rules" }
            else if source.dns != check.dns { "dns" }
            else if source.tun != check.tun || source.sniffer != check.sniffer { "takeover" }
            else { "settings" });
    }
    let mut review = Context::new(&SHA256);
    for field in [b"cn-profile-conversion-v1".as_slice(),from.as_bytes(),to.as_bytes(),bytes,document.as_bytes()] {
        review.update(&(field.len() as u64).to_be_bytes());
        review.update(field);
    }
    let revision = hex::encode(review.finish());
    if expected.is_some_and(|old| old != revision) { return json!({"status":"conflict"}); }
    let mut result = json!({"status":"preview","revision":revision,"nodes":source.nodes.len(),
        "groups":source.groups.len(),"rules":source.rules.len(),"bytes":document.len()});
    if expected.is_some() {
        result["status"] = json!("rendered");
        result["document"] = Value::String(document);
    }
    result
}
