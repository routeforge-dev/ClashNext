//! Explicit offline artifacts. Templates are typed data, never string substitutions
//! into a user-provided executable or an instruction to update a live profile.
use cn_ir::{clash::import_clash_yaml, model::RuleSetBehavior, modules};
use cn_rules::RuleCatalog;
use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    artifact: Artifact,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Artifact {
    RuleSet { rules: Vec<String>, behavior: RuleSetBehavior, format: Format },
    Module { name: String, rules: Vec<String>, #[serde(default)] hosts: BTreeMap<String, String> },
    Subscription { selector: String, nodes: Value, rules: Vec<String> },
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Format { Text, Json }

fn safe(text: &str) -> bool {
    !text.is_empty() && text.trim() == text && !text.chars().any(char::is_control)
        && !text.contains([',', ';', '=', '#', '[', ']', '{', '}', '"', '\\']) && !text.contains("//")
}

fn render(spec: Artifact) -> Option<(&'static str, String, usize, usize)> {
    match spec {
        Artifact::RuleSet { rules, behavior, format } => {
            if rules.is_empty() || rules.iter().any(|r| r.trim().is_empty() || r.trim_start().starts_with('#') || r.chars().any(char::is_control)) { return None; }
            let parsed = RuleCatalog::parse_rule_set_payload("local", behavior, &rules).ok()?;
            let (encoding, output) = match format {
                Format::Text => ("text", rules.join("\n") + "\n"),
                Format::Json => ("yaml", serde_json::to_string_pretty(&json!({"payload":rules})).ok()?),
            };
            if RuleCatalog::parse_rule_set_str("local", behavior, encoding, &output).ok()? != parsed { return None; }
            Some(("rule-set", output, parsed.len(), 0))
        }
        Artifact::Module { name, rules, hosts } => {
            if !safe(&name) || (rules.is_empty() && hosts.is_empty()) { return None; }
            let mut output = format!("#!name={name}\n");
            if !hosts.is_empty() {
                output.push_str("[Host]\n");
                for (host, address) in &hosts {
                    if !safe(host) || !safe(address) { return None; }
                    output.push_str(host); output.push_str(" = "); output.push_str(address); output.push('\n');
                }
            }
            if !rules.is_empty() {
                output.push_str("[Rule]\n");
                for rule in &rules {
                    if rule.split(',').any(|v| !safe(v)) { return None; }
                    output.push_str(rule); output.push('\n');
                }
            }
            let checked = modules::parse(&output, &BTreeMap::new()).ok()?;
            if checked.name.as_deref() != Some(name.as_str()) || checked.rules.len() != rules.len() || checked.hosts != hosts
                || !checked.mitm_hostnames.is_empty() || !checked.deferred.is_empty() { return None; }
            Some(("module", output, rules.len(), 0))
        }
        Artifact::Subscription { selector, nodes, rules } => {
            if !safe(&selector) || matches!(selector.as_str(), "DIRECT" | "GLOBAL" | "REJECT" | "REJECT-DROP")
                || nodes["to"] != "clash" || rules.is_empty() { return None; }
            // Materialize only inside the reviewed local request. Never run a
            // provider, module or remote processor when compiling a template.
            let raw = serde_json::to_vec(&nodes).ok()?;
            let revision = hex::encode(digest(&SHA256, &raw));
            let converted = crate::node_list::request(&raw, Some(&revision));
            let text = converted["document"].as_str()?;
            let original = import_clash_yaml(text).ok()?;
            let members: Vec<_> = original.nodes.iter().filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
                .map(|n| n.name.as_str()).collect();
            if members.is_empty() || members.contains(&selector.as_str()) { return None; }
            let mut output = text.to_owned();
            output.push_str("\nproxy-groups: ");
            output.push_str(&serde_json::to_string(&json!([{"name":selector,"type":"select","proxies":members}])).ok()?);
            output.push_str("\nrules: ");
            for rule in &rules {
                if rule.chars().any(char::is_control) || rule.contains(['{', '}']) { return None; }
            }
            output.push_str(&serde_json::to_string(&rules).ok()?);
            output.push('\n');
            let checked = import_clash_yaml(&output).ok()?;
            if checked.nodes != original.nodes || checked.rules.len() != rules.len() || checked.groups.len() != 1
                || checked.groups[0].name != selector || checked.groups[0].proxies != members ||
                checked.rules.iter().any(|r| r.target != selector && !matches!(r.target.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP")) { return None; }
            cn_rules::RuleTable::compile(&checked.rules).ok()?;
            Some(("subscription", output, rules.len(), members.len()))
        }
    }
}

pub fn request(bytes: &[u8], expected: Option<&str>) -> Value {
    let invalid = || json!({"status":"invalid"});
    if bytes.is_empty() || bytes.len() > crate::node_list::REQUEST_LIMIT { return invalid(); }
    let Ok(Request { version: 1, artifact }) = serde_json::from_slice(bytes) else { return invalid(); };
    let Some((kind, document, rules, nodes)) = render(artifact) else { return invalid(); };
    if document.len() > crate::MAX_PROFILE_BYTES { return invalid(); }
    let mut review = ring::digest::Context::new(&SHA256);
    review.update(b"cn-sub-artifact-v1");
    review.update(&(bytes.len() as u64).to_be_bytes());
    review.update(bytes);
    review.update(document.as_bytes());
    let revision = hex::encode(review.finish());
    if expected.is_some_and(|value| value != revision) { return json!({"status":"conflict"}); }
    let mut reply = json!({"status":"preview", "kind":kind, "revision":revision, "nodes":nodes, "rules":rules, "bytes":document.len()});
    if expected.is_some() {
        reply["status"] = json!("rendered");
        reply["document"] = Value::String(document);
    }
    reply
}
