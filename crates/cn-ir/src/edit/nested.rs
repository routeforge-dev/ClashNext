//! Resolve a narrow block-YAML path, then check the edit against the full YAML tree.
use super::{EditError, ScalarPatch, EDIT_LIMIT};
use crate::clash::{import_mapping, parse_mapping};
use serde_yaml::Value;

#[derive(Clone, Copy)]
enum Step<'a> {
    Key(&'a str),
    Item(usize),
}

pub(super) fn index(raw: &str) -> Result<usize, EditError> {
    let i = raw.parse::<usize>().map_err(|_| EditError::Invalid)?;
    if i.to_string() != raw || i >= EDIT_LIMIT {
        return Err(EditError::Invalid);
    }
    Ok(i)
}

fn path(key: &str) -> Result<Vec<Step<'_>>, EditError> {
    use Step::{Item, Key};
    let parts: Vec<_> = key.split('.').collect();
    match parts.as_slice() {
        ["dns", field @ ("enable" | "ipv6" | "enhanced-mode")] => Ok(vec![Key("dns"), Key(field)]),
        ["node", n, field @ ("server" | "port")] => Ok(vec![Key("proxies"), Item(index(n)?), Key(field)]),
        ["group", n, "member", m] => Ok(vec![Key("proxy-groups"), Item(index(n)?), Key("proxies"), Item(index(m)?)]),
        ["rule", n] => Ok(vec![Key("rules"), Item(index(n)?)]),
        _ => Err(EditError::Unsupported),
    }
}

struct Row<'a> {
    offset: usize,
    indent: usize,
    body: &'a str,
}

// Only plain mapping keys and block sequences. Flow-style, aliases and
// multiline values are deliberately left to the source editor.
fn locate(source: &str, steps: &[Step<'_>]) -> Result<usize, EditError> {
    let mut rows = Vec::new();
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        let raw = line.trim_end_matches(['\r', '\n']);
        let body = raw.trim_start_matches(' ');
        let indent = raw.len() - body.len();
        if !body.is_empty() && !body.starts_with('#') {
            rows.push(Row { offset: offset + indent, indent, body });
        }
        offset += line.len();
    }
    let mut block = rows.as_slice();
    for (depth, step) in steps.iter().enumerate() {
        let indent = block.first().ok_or(EditError::Unsupported)?.indent;
        let mut item = 0;
        let mut found = None;
        for (i, row) in block.iter().enumerate().filter(|(_, r)| r.indent == indent) {
            let rest = match step {
                Step::Key(key) => row.body.strip_prefix(*key).and_then(|s| s.strip_prefix(':')),
                Step::Item(wanted) => {
                    let tail = row.body.strip_prefix("- ").ok_or(EditError::Unsupported)?;
                    item += 1;
                    (item - 1 == *wanted).then_some(tail)
                }
            };
            if let Some(rest) = rest {
                if found.replace((i, rest.trim_start_matches([' ', '\t']))).is_some() {
                    return Err(EditError::Unsupported);
                }
            }
        }
        let (i, rest) = found.ok_or(EditError::Unsupported)?;
        if depth + 1 == steps.len() {
            if rest.is_empty() || rest.starts_with(['&', '*', '|', '>', '!', '#']) {
                return Err(EditError::Unsupported);
            }
            return Ok(block[i].offset + block[i].body.len() - rest.len());
        }
        if matches!(step, Step::Key(_)) && !rest.is_empty() && !rest.starts_with('#') {
            return Err(EditError::Unsupported);
        }
        let children = &block[i + 1..];
        let count = children.iter().take_while(|r| r.indent > indent).count();
        block = &children[..count];
    }
    Err(EditError::Unsupported)
}

pub(super) fn patch<'a>(source: &str, key: &str, value: &'a str) -> Result<ScalarPatch<'a>, EditError> {
    if value.is_empty() || value.len() > 1024 || value.trim() != value
        || value.chars().any(char::is_control) {
        return Err(EditError::Invalid);
    }
    let steps = path(key)?;
    let mut expected = Value::Mapping(parse_mapping(source).map_err(|_| EditError::Invalid)?);
    let mut slot = &mut expected;
    for step in &steps {
        slot = match step {
            Step::Key(k) => slot.get_mut(*k),
            Step::Item(i) => slot.get_mut(*i),
        }.ok_or(EditError::Unsupported)?;
    }
    let next = match key {
        "dns.enable" | "dns.ipv6" => Value::Bool(value.parse().map_err(|_| EditError::Invalid)?),
        "dns.enhanced-mode" if !matches!(value, "fake-ip" | "redir-host") => return Err(EditError::Invalid),
        _ if key.ends_with(".port") => {
            let port = value.parse::<u16>().map_err(|_| EditError::Invalid)?;
            if port == 0 || port.to_string() != value { return Err(EditError::Invalid); }
            Value::Number(port.into())
        }
        _ => Value::String(value.into()),
    };
    if *slot == next { return Err(EditError::Unchanged); }
    let old = match slot {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return Err(EditError::Unsupported),
    };
    *slot = next;
    let offset = locate(source, &steps)?;
    let line = source[offset..].split(['\r', '\n']).next().ok_or(EditError::Unsupported)?;
    let quote = match line.as_bytes().first() {
        Some(b'\'') => "'",
        Some(b'"') => "\"",
        _ => "",
    };
    let tail = line.strip_prefix(quote).and_then(|s| s.strip_prefix(old.as_str()))
        .and_then(|s| s.strip_prefix(quote)).ok_or(EditError::Unsupported)?;
    let rest = tail.trim_start_matches([' ', '\t']);
    if !rest.is_empty() && (rest == tail || !rest.starts_with('#')) {
        return Err(EditError::Unsupported);
    }
    let start = offset + quote.len();
    if source.len() - old.len() + value.len() > EDIT_LIMIT { return Err(EditError::TooLarge); }
    let patch = ScalarPatch { start, end: start + old.len(), replacement: value };
    let actual = parse_mapping(&patch.apply(source)).map_err(|_| EditError::Invalid)?;
    if expected.as_mapping() != Some(&actual) { return Err(EditError::Unsupported); }
    import_mapping(actual).map_err(|_| EditError::Invalid)?;
    Ok(patch)
}

#[cfg(test)]
mod tests {
    use super::super::clash_patch;

    #[test]
    fn sample_edits_have_one_exact_span() {
        let sample = "dns:
  enable: true
  enhanced-mode: fake-ip
proxies:
  - name: first
    type: socks5
    server: tokyo.sample.example
    port: 1080
  - name: second
    type: socks5
    server: 192.0.2.1
    port: 8443
proxy-groups:
  - name: default
    type: select
    proxies:
      - 自动选择
      - first
  - name: 自动选择
    type: select
    proxies:
      - second
rules:
  - DOMAIN-SUFFIX,ads.sample.example,REJECT
  - MATCH,default
";
        for (key, before, after) in [
            ("dns.enable", "true", "false"),
            ("dns.enhanced-mode", "fake-ip", "redir-host"),
            ("node.1.port", "8443", "8444"),
            ("node.0.server", "tokyo.sample.example", "edge.sample.example"),
            ("group.0.member.0", "自动选择", "REJECT"),
            ("rule.0", "DOMAIN-SUFFIX,ads.sample.example,REJECT", "DOMAIN-SUFFIX,ads.sample.example,DIRECT"),
        ] {
            let patch = clash_patch(sample, key, after).unwrap();
            assert_eq!(&sample[patch.start..patch.end], before);
            let changed = patch.apply(sample);
            assert_eq!(clash_patch(&changed, key, before).unwrap().apply(&changed), sample);
        }
    }

    #[test]
    fn invalid_paths_and_scalar_injection_are_rejected() {
        let source = "dns:\n  enable: true\nrules:\n  - MATCH,DIRECT # keep";
        for (key, value) in [("rule.0", "MATCH,missing"), ("rule.0", "MATCH,DIRECT # x"),
            ("rule.0", "MATCH,DIRECT\nsecret: x"), ("dns.enable", "yes"),
            ("rule.1", "MATCH,DIRECT"), ("node.0.password", "x")] {
            assert!(clash_patch(source, key, value).is_err());
        }
    }
}
