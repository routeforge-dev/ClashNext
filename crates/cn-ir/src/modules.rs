//! Module overlays: Surge `.sgmodule` and Egern module YAML.
//!
//! A module is a patch applied on top of a profile. This kernel phase (F1.4) applies the
//! parts it can enforce today:
//! - rules, inserted ahead of the profile's own rules (Surge semantics); they may only use
//!   built-in policies or policies the profile already defines;
//! - `[Host]` / `dns.hosts` static entries;
//! - `[MITM] hostname` and Egern `mitm.hostnames`, recorded for the request layer (F3);
//! - `#!arguments` / `compat_arguments` with `{{{name}}}` substitution.
//!
//! Sections that need the request layer (`[URL Rewrite]`, `[Header Rewrite]`,
//! `[Body Rewrite]`, `[Map Local]`, `[Script]`, Egern `url_rewrites`, `scriptings`, …) are
//! parsed only to be reported as `deferred` with their entry counts, so a client can say
//! what the module would do once F3–F5 land. They never change routing.
use crate::clash::ImportError;
use crate::model::{IrProfile, RuleSpec};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, ImportError>;

fn error(path: impl Into<String>, reason: &'static str) -> ImportError {
    ImportError {
        path: path.into(),
        reason,
    }
}

const MAX_MODULE_BYTES: usize = 1024 * 1024;
const BUILTIN_POLICIES: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "REJECT-TINYGIF"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModuleFormat {
    Surge,
    Egern,
}

/// A parsed module with arguments already substituted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleOverlay {
    pub format: ModuleFormat,
    pub name: Option<String>,
    pub description: Option<String>,
    /// Declared arguments and the values used for this overlay.
    pub arguments: BTreeMap<String, String>,
    pub rules: Vec<RuleSpec>,
    pub hosts: BTreeMap<String, String>,
    pub mitm_hostnames: Vec<String>,
    /// Sections recognised but not enforced yet, with their entry counts.
    pub deferred: BTreeMap<String, usize>,
}

/// Detects the module format from its content.
pub fn detect(input: &str) -> ModuleFormat {
    let surge = input.lines().map(str::trim).any(|l| {
        l.starts_with("#!") || (l.starts_with('[') && l.ends_with(']') && !l.contains('='))
    });
    if surge {
        ModuleFormat::Surge
    } else {
        ModuleFormat::Egern
    }
}

/// Parses a module and substitutes arguments. `overrides` replaces declared defaults; keys
/// the module does not declare are ignored, as in Surge and Egern.
pub fn parse(input: &str, overrides: &BTreeMap<String, String>) -> Result<ModuleOverlay> {
    if input.len() > MAX_MODULE_BYTES {
        return Err(error("module", "module exceeds 1 MiB"));
    }
    match detect(input) {
        ModuleFormat::Surge => parse_surge(input, overrides),
        ModuleFormat::Egern => parse_egern(input, overrides),
    }
}

fn substitute(input: &str, arguments: &BTreeMap<String, String>) -> Result<String> {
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
        if value.contains(['\n', '\r']) {
            return Err(error(
                format!("argument {key}"),
                "argument contains a newline",
            ));
        }
        if value.len() > MAX_MODULE_BYTES.saturating_sub(out.len()) {
            return Err(error("module", "expanded module exceeds 1 MiB"));
        }
        out.push_str(value);
        rest = &after[end + 3..];
    }
    if out.len() + rest.len() > MAX_MODULE_BYTES {
        return Err(error("module", "expanded module exceeds 1 MiB"));
    }
    out.push_str(rest);
    Ok(out)
}

fn merge_arguments(
    declared: BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    declared
        .into_iter()
        .map(|(key, default)| {
            let value = overrides.get(&key).cloned().unwrap_or(default);
            (key, value)
        })
        .collect()
}

// ----- Surge -----

fn surge_arguments(input: &str) -> Result<BTreeMap<String, String>> {
    let mut declared = BTreeMap::new();
    for line in input.lines().map(str::trim) {
        let Some(list) = line.strip_prefix("#!arguments=") else {
            continue;
        };
        for item in list.split(',') {
            let (key, value) = item
                .split_once(':')
                .ok_or_else(|| error("#!arguments", "expected name:default"))?;
            let key = key.trim();
            if key.is_empty() {
                return Err(error("#!arguments", "empty argument name"));
            }
            declared.insert(key.to_owned(), value.trim().trim_matches('"').to_owned());
        }
    }
    Ok(declared)
}

fn meta(input: &str, key: &str) -> Option<String> {
    input
        .lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

const SURGE_DEFERRED: &[&str] = &[
    "URL Rewrite",
    "Header Rewrite",
    "Body Rewrite",
    "Map Local",
    "Script",
    "General",
];

fn parse_surge(input: &str, overrides: &BTreeMap<String, String>) -> Result<ModuleOverlay> {
    let arguments = merge_arguments(surge_arguments(input)?, overrides);
    let text = substitute(input, &arguments)?;
    let mut sections: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.contains('=') {
            let name = line[1..line.len() - 1].trim().to_owned();
            if !matches!(name.as_str(), "Rule" | "Host" | "MITM")
                && !SURGE_DEFERRED.contains(&name.as_str())
            {
                return Err(error(format!("[{name}]"), "unsupported module section"));
            }
            sections.entry(name.clone()).or_default();
            current = Some(name);
        } else {
            let key = current
                .as_ref()
                .ok_or_else(|| error("module", "entry outside a section"))?;
            sections.get_mut(key).unwrap().push(line);
        }
    }

    // Reuse the Surge profile importer for rules and hosts: build a minimal profile from
    // the module's own sections so the same grammar and validation apply.
    let rule_lines = sections.remove("Rule").unwrap_or_default();
    let host_lines = sections.remove("Host").unwrap_or_default();
    let mut rules = Vec::new();
    let mut hosts = BTreeMap::new();
    if !rule_lines.is_empty() || !host_lines.is_empty() {
        let policies = policy_names(&rule_lines);
        let mut profile = String::from("[Proxy Group]\n");
        for policy in &policies {
            profile.push_str(&format!("{policy} = select, DIRECT\n"));
        }
        if !host_lines.is_empty() {
            profile.push_str("[Host]\n");
            for line in &host_lines {
                profile.push_str(line);
                profile.push('\n');
            }
        }
        profile.push_str("[Rule]\n");
        for line in &rule_lines {
            profile.push_str(line);
            profile.push('\n');
        }
        // The profile importer needs a nonempty rule list, not a fallback.
        if rule_lines.is_empty() { profile.push_str("FINAL,DIRECT\n"); }
        let ir = crate::surge::import_surge_conf(&profile).map_err(|e| ImportError {
            path: format!("module {}", e.path),
            reason: e.reason,
        })?;
        rules = ir.rules;
        if rule_lines.is_empty() { rules.clear(); }
        hosts = ir.dns.hosts;
    }

    let mut mitm_hostnames = Vec::new();
    for line in sections.remove("MITM").unwrap_or_default() {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| error("[MITM]", "expected key = value"))?;
        if key.trim() != "hostname" {
            continue;
        }
        let value = value.trim();
        let value = value
            .strip_prefix("%APPEND%")
            .or_else(|| value.strip_prefix("%INSERT%"))
            .unwrap_or(value);
        mitm_hostnames.extend(
            value
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_owned),
        );
    }

    let deferred = sections
        .into_iter()
        .filter(|(_, lines)| !lines.is_empty())
        .map(|(name, lines)| (name, lines.len()))
        .collect();

    Ok(ModuleOverlay {
        format: ModuleFormat::Surge,
        name: meta(&text, "#!name="),
        description: meta(&text, "#!desc="),
        arguments,
        rules,
        hosts,
        mitm_hostnames,
        deferred,
    })
}

/// Collects the policy names that module rules refer to, so the synthetic profile used for
/// parsing defines them. Real resolution happens in [`apply`] against the target profile.
fn policy_names(lines: &[&str]) -> Vec<String> {
    let mut names = Vec::new();
    for line in lines {
        let fields: Vec<&str> = split_top_level(line);
        let policy = match fields.as_slice() {
            [kind, policy] if matches!(kind.trim(), "FINAL" | "MATCH") => Some(*policy),
            [.., policy, last] if last.trim() == "no-resolve" => Some(*policy),
            [_, _, policy, ..] => Some(*policy),
            _ => None,
        };
        if let Some(policy) = policy.map(str::trim) {
            if !BUILTIN_POLICIES.contains(&policy) && !names.iter().any(|n| n == policy) {
                names.push(policy.to_owned());
            }
        }
    }
    names
}

fn split_top_level(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, 0);
    for (i, c) in line.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&line[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&line[start..]);
    // Logical rules: AND,((...),(...)),Policy -> keep only the outer three fields.
    if out.len() > 3 && matches!(out[0].trim(), "AND" | "OR" | "NOT") {
        return vec![out[0], out[1], out[out.len() - 1]];
    }
    out
}

// ----- Egern -----

const EGERN_DEFERRED: &[&str] = &[
    "url_rewrites",
    "header_rewrites",
    "body_rewrites",
    "map_locals",
    "scriptings",
    "http_captures",
    "widgets",
    "bypass_tunnel_proxy",
    "real_ip_domains",
];
const EGERN_META: &[&str] = &[
    "name",
    "description",
    "author",
    "homepage",
    "manual",
    "icon",
    "open_url",
    "compat_arguments",
    "compat_arguments_desc",
    "env_schema",
];

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_egern(input: &str, overrides: &BTreeMap<String, String>) -> Result<ModuleOverlay> {
    // Arguments are read from a first pass in which placeholders are still literal text.
    let declared: BTreeMap<String, String> = {
        let mut map = BTreeMap::new();
        let raw: Value = serde_yaml::from_str(&input.replace("{{{", "__ARG_").replace("}}}", "__"))
            .map_err(|_| error("module", "invalid module YAML"))?;
        if let Some(args) = raw.get("compat_arguments").and_then(Value::as_mapping) {
            for (key, value) in args {
                let key = key
                    .as_str()
                    .ok_or_else(|| error("compat_arguments", "argument names must be strings"))?;
                let value = scalar_text(value).ok_or_else(|| {
                    error("compat_arguments", "argument defaults must be scalars")
                })?;
                map.insert(key.to_owned(), value);
            }
        }
        map
    };
    let arguments = merge_arguments(declared, overrides);
    let text = substitute(input, &arguments)?;
    let doc: Mapping =
        serde_yaml::from_str(&text).map_err(|_| error("module", "invalid module YAML"))?;

    let mut rules = Vec::new();
    let mut hosts = BTreeMap::new();
    let mut mitm_hostnames = Vec::new();
    let mut deferred = BTreeMap::new();
    for (key, value) in &doc {
        let key = key
            .as_str()
            .ok_or_else(|| error("module", "keys must be strings"))?;
        match key {
            "rules" => {
                let list = value
                    .as_sequence()
                    .ok_or_else(|| error("rules", "expected a list"))?;
                for (i, item) in list.iter().enumerate() {
                    if let Some(rule) = egern_rule(item, &format!("rules[{i}]"))? {
                        rules.push(rule);
                    }
                }
            }
            "dns" => {
                if let Some(map) = value.get("hosts").and_then(Value::as_mapping) {
                    for (name, target) in map {
                        let (Some(name), Some(target)) = (name.as_str(), scalar_text(target))
                        else {
                            return Err(error("dns.hosts", "expected name: address"));
                        };
                        hosts.insert(name.to_owned(), target);
                    }
                }
            }
            "mitm" => {
                let names = value.get("hostnames");
                let list = match names {
                    Some(Value::Sequence(list)) => list.clone(),
                    Some(Value::Mapping(m)) => m
                        .get("includes")
                        .and_then(Value::as_sequence)
                        .cloned()
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
                mitm_hostnames.extend(list.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            k if EGERN_DEFERRED.contains(&k) => {
                let count = value.as_sequence().map_or(1, Vec::len);
                if count > 0 {
                    deferred.insert(k.to_owned(), count);
                }
            }
            k if EGERN_META.contains(&k) => {}
            _ => return Err(error(key, "unsupported module key")),
        }
    }

    Ok(ModuleOverlay {
        format: ModuleFormat::Egern,
        name: doc.get("name").and_then(Value::as_str).map(str::to_owned),
        description: doc
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned),
        arguments,
        rules,
        hosts,
        mitm_hostnames,
        deferred,
    })
}

/// Converts one Egern rule mapping (`- domain_suffix: {match, policy, no_resolve}`) into the
/// Clash rule grammar and parses it with the shared importer. Disabled rules are skipped.
fn egern_rule(item: &Value, path: &str) -> Result<Option<RuleSpec>> {
    let line = match egern_line(item, path, true)? {
        Some(line) => line,
        None => return Ok(None),
    };
    let ir = crate::clash::import_clash_yaml(&format!(
        "rules:\n  - {}\n",
        serde_json::to_string(&line).map_err(|_| error(path, "invalid rule"))?
    ))
    .map_err(|e| ImportError {
        path: format!("{path} {}", e.path),
        reason: e.reason,
    });
    match ir {
        Ok(ir) => Ok(ir.rules.into_iter().next()),
        // Policies are checked against the target profile in `apply`; the bare importer
        // knows none, so retry with every referenced policy defined as a placeholder group.
        Err(_) => {
            let policies = policy_names(&[line.as_str()]);
            let mut doc = String::from("proxy-groups:\n");
            for p in &policies {
                doc.push_str(&format!(
                    "  - {{name: {}, type: select, proxies: [DIRECT]}}\n",
                    serde_json::to_string(p).unwrap()
                ));
            }
            doc.push_str(&format!(
                "rules:\n  - {}\n",
                serde_json::to_string(&line).unwrap()
            ));
            let ir = crate::clash::import_clash_yaml(&doc).map_err(|e| ImportError {
                path: format!("{path} {}", e.path),
                reason: e.reason,
            })?;
            Ok(ir.rules.into_iter().next())
        }
    }
}

fn egern_kind(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "domain" => "DOMAIN",
        "domain_suffix" => "DOMAIN-SUFFIX",
        "domain_keyword" => "DOMAIN-KEYWORD",
        "domain_regex" => "DOMAIN-REGEX",
        "domain_wildcard" => "DOMAIN-WILDCARD",
        "geoip" => "GEOIP",
        "ip_cidr" => "IP-CIDR",
        "ip_cidr6" => "IP-CIDR6",
        "asn" => "IP-ASN",
        "dest_port" => "DST-PORT",
        "and" => "AND",
        "or" => "OR",
        "not" => "NOT",
        "default" => "MATCH",
        _ => return None,
    })
}

fn egern_line(item: &Value, path: &str, top: bool) -> Result<Option<String>> {
    let map = item
        .as_mapping()
        .filter(|m| m.len() == 1)
        .ok_or_else(|| error(path, "expected one rule type per entry"))?;
    let (kind, body) = map.iter().next().unwrap();
    let kind = kind.as_str().unwrap_or_default();
    let clash = egern_kind(kind).ok_or_else(|| error(path, "unsupported Egern rule type"))?;
    if body.get("disabled").and_then(Value::as_bool) == Some(true) {
        return Ok(None);
    }
    let policy = body.get("policy").and_then(Value::as_str);
    if top && policy.is_none() {
        return Err(error(path, "rule needs a policy"));
    }
    let no_resolve = body.get("no_resolve").and_then(Value::as_bool) == Some(true);
    let condition = match clash {
        "MATCH" => String::from("MATCH"),
        "AND" | "OR" | "NOT" => {
            let parts = match body.get("match") {
                Some(Value::Sequence(list)) => list.clone(),
                Some(single @ Value::Mapping(_)) => vec![single.clone()],
                _ => return Err(error(path, "logical rule needs match conditions")),
            };
            let mut inner = Vec::new();
            for (i, part) in parts.iter().enumerate() {
                let line = egern_line(part, &format!("{path}.match[{i}]"), false)?
                    .ok_or_else(|| error(path, "disabled sub-condition"))?;
                inner.push(format!("({line})"));
            }
            format!("{clash},({})", inner.join(","))
        }
        _ => {
            let value = body
                .get("match")
                .and_then(scalar_text)
                .ok_or_else(|| error(path, "rule needs a match value"))?;
            format!("{clash},{value}")
        }
    };
    let mut line = condition;
    if let Some(policy) = policy {
        line.push(',');
        line.push_str(policy);
    }
    if no_resolve {
        line.push_str(",no-resolve");
    }
    Ok(Some(line))
}

// ----- Apply -----

/// Applies enabled overlays to a profile, in order. Rules from later modules go first, so
/// the last enabled module has the highest priority (Surge behaviour). Rules may only name
/// built-in policies or policies the profile already defines.
pub fn apply(profile: &mut IrProfile, overlays: &[ModuleOverlay]) -> Result<()> {
    let known: Vec<&str> = profile
        .nodes
        .iter()
        .map(|n| n.name.as_str())
        .chain(profile.groups.iter().map(|g| g.name.as_str()))
        .collect();
    let mut inserted: Vec<RuleSpec> = Vec::new();
    for (index, overlay) in overlays.iter().enumerate().rev() {
        for rule in &overlay.rules {
            check_policies(rule, &known, index)?;
        }
        inserted.extend(overlay.rules.iter().cloned());
    }
    for overlay in overlays {
        for (name, target) in &overlay.hosts {
            profile.dns.hosts.insert(name.clone(), target.clone());
        }
    }
    inserted.append(&mut profile.rules);
    profile.rules = inserted;
    Ok(())
}

fn check_policies(rule: &RuleSpec, known: &[&str], index: usize) -> Result<()> {
    if !rule.target.is_empty()
        && !BUILTIN_POLICIES.contains(&rule.target.as_str())
        && !known.contains(&rule.target.as_str())
    {
        return Err(error(
            format!("module {} rule {}", index + 1, rule.to_clash_line()),
            "unknown policy; modules may only use policies the profile defines",
        ));
    }
    rule.sub_rules
        .iter()
        .try_for_each(|sub| check_policies(sub, known, index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clash::import_clash_yaml;

    const PROFILE: &str = "proxy-groups:\n  - {name: Proxy, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,Proxy\n";

    #[test]
    fn bound_the_expanded_module_even_when_the_last_bytes_are_literal() {
        let args = BTreeMap::from([("name".to_owned(), "x".repeat(MAX_MODULE_BYTES / 2))]);
        assert!(substitute("{{{name}}}{{{name}}}suffix", &args).is_err());
        assert!(substitute("{{{name}}}{{{name}}}{{{name}}}", &args).is_err());
        assert_eq!(substitute("{{{name}}}{{{name}}}", &args).unwrap().len(), MAX_MODULE_BYTES);
    }

    #[test]
    fn preserve_explicit_terminal_rules_and_never_inject_a_hosts_only_fallback() {
        for terminal in ["FINAL", "MATCH"] {
            let module = parse(&format!("[Rule]\nDOMAIN,a.test,DIRECT\n{terminal},REJECT"), &BTreeMap::new()).unwrap();
            assert_eq!(module.rules.iter().map(RuleSpec::to_clash_line).collect::<Vec<_>>(),
                ["DOMAIN,a.test,DIRECT", "MATCH,REJECT"]);
            assert!(parse(&format!("[Rule]\n{terminal},REJECT\nDOMAIN,a.test,DIRECT"), &BTreeMap::new()).is_err());
        }
        let hosts = parse("[Host]\nlocal.example = 192.0.2.3", &BTreeMap::new()).unwrap();
        assert_eq!(hosts.hosts["local.example"], "192.0.2.3");
        assert!(hosts.rules.is_empty());
    }

    #[test]
    fn surge_module_rules_hosts_mitm_arguments_and_deferred_sections() {
        let module = "#!name=Sample block\n#!desc=Blocks sample ads\n#!arguments=policy:REJECT,host:ads.example\n[Rule]\nDOMAIN-SUFFIX,{{{host}}},{{{policy}}}\nAND,((DOMAIN-SUFFIX,video.example),(DST-PORT,443)),Proxy\n[Host]\nlocal.example = 192.0.2.10\n[MITM]\nhostname = %APPEND% *.example, api.example\n[URL Rewrite]\n^https://ads\\.example - reject\n[Script]\nx = type=http-response,pattern=^https://api\\.example,script-path=x.js\n";
        let overlay = parse(module, &BTreeMap::new()).unwrap();
        assert_eq!(overlay.format, ModuleFormat::Surge);
        assert_eq!(overlay.name.as_deref(), Some("Sample block"));
        assert_eq!(overlay.rules.len(), 2);
        assert_eq!(
            overlay.rules[0].to_clash_line(),
            "DOMAIN-SUFFIX,ads.example,REJECT"
        );
        assert_eq!(overlay.hosts["local.example"], "192.0.2.10");
        assert_eq!(overlay.mitm_hostnames, ["*.example", "api.example"]);
        assert_eq!(overlay.deferred["URL Rewrite"], 1);
        assert_eq!(overlay.deferred["Script"], 1);

        let custom = BTreeMap::from([
            ("policy".to_owned(), "DIRECT".to_owned()),
            ("undeclared".to_owned(), "x".to_owned()),
        ]);
        let overlay = parse(module, &custom).unwrap();
        assert_eq!(overlay.rules[0].target, "DIRECT");
        assert!(!overlay.arguments.contains_key("undeclared"));

        let mut profile = import_clash_yaml(PROFILE).unwrap();
        apply(&mut profile, &[overlay]).unwrap();
        assert_eq!(profile.rules.len(), 3);
        assert_eq!(profile.rules[2].to_clash_line(), "MATCH,Proxy");
        assert_eq!(profile.dns.hosts["local.example"], "192.0.2.10");
    }

    #[test]
    fn egern_module_rules_including_logical_and_disabled() {
        let module = r#"
name: Sample Egern
compat_arguments:
  REGION: cn
rules:
  - domain_suffix:
      match: "{{{REGION}}}.example"
      policy: Proxy
  - domain_keyword:
      match: skipme
      policy: REJECT
      disabled: true
  - and:
      match:
        - domain_suffix:
            match: video.example
        - dest_port:
            match: "443"
      policy: REJECT
  - ip_cidr:
      match: 198.51.100.0/24
      policy: DIRECT
      no_resolve: true
mitm:
  hostnames:
    includes: ["*.example"]
url_rewrites:
  - match: "^https://ads\\.example"
    location: "http://reject/"
"#;
        let overlay = parse(module, &BTreeMap::new()).unwrap();
        assert_eq!(overlay.format, ModuleFormat::Egern);
        let lines: Vec<_> = overlay.rules.iter().map(RuleSpec::to_clash_line).collect();
        assert_eq!(lines[0], "DOMAIN-SUFFIX,cn.example,Proxy");
        assert_eq!(lines.len(), 3);
        assert!(lines[1].starts_with("AND,"));
        assert_eq!(lines[2], "IP-CIDR,198.51.100.0/24,DIRECT,no-resolve");
        assert_eq!(overlay.mitm_hostnames, ["*.example"]);
        assert_eq!(overlay.deferred["url_rewrites"], 1);
    }

    #[test]
    fn unknown_policy_and_bad_input_fail_clearly() {
        let overlay = parse("[Rule]\nDOMAIN,a.example,Missing\n", &BTreeMap::new()).unwrap();
        let mut profile = import_clash_yaml(PROFILE).unwrap();
        let err = apply(&mut profile, &[overlay]).unwrap_err();
        assert!(err.reason.contains("unknown policy"));
        assert!(parse("[Proxy]\na = http, b, 1\n", &BTreeMap::new()).is_err());
        assert!(parse("[Rule]\nDOMAIN,{{{x}}},DIRECT\n", &BTreeMap::new()).is_err());
        assert!(parse("unknown_key: 1\n", &BTreeMap::new()).is_err());
    }

    #[test]
    fn later_modules_take_priority() {
        let first = parse("[Rule]\nDOMAIN,a.example,DIRECT\n", &BTreeMap::new()).unwrap();
        let second = parse("[Rule]\nDOMAIN,a.example,REJECT\n", &BTreeMap::new()).unwrap();
        let mut profile = import_clash_yaml(PROFILE).unwrap();
        apply(&mut profile, &[first, second]).unwrap();
        assert_eq!(profile.rules[0].target, "REJECT");
        assert_eq!(profile.rules[1].target, "DIRECT");
    }
}
