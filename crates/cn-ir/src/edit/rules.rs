//! Structural edits refer to the caller's exact draft. A move never prints source bytes.
use super::{nested::index, EditError, EDIT_LIMIT};
use crate::clash::{import_mapping, parse_mapping};
use serde::Serialize;
use serde_yaml::Value;
use std::ops::Range;

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Part {
    Copy(Range<usize>),
    Literal(String),
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum RulePlan {
    Page { rules: Vec<Range<usize>>, total: usize, next: Option<usize> },
    Edit { start: usize, end: usize, parts: Vec<Part> },
}

impl RulePlan {
    /// Only apply to the source passed to clash_rules, before publishing a reviewed diff.
    pub fn apply(&self, source: &str) -> Result<String, EditError> {
        let Self::Edit { start, end, parts } = self else { return Err(EditError::Invalid) };
        let prefix = source.get(..*start).ok_or(EditError::Invalid)?;
        let suffix = source.get(*end..).ok_or(EditError::Invalid)?;
        let mut result = String::with_capacity(source.len());
        result.push_str(prefix);
        for part in parts {
            result.push_str(match part {
                Part::Copy(span) => source.get(span.clone()).ok_or(EditError::Invalid)?,
                Part::Literal(text) => text,
            });
        }
        result.push_str(suffix);
        if result.len() > EDIT_LIMIT { return Err(EditError::TooLarge); }
        if result == source { return Err(EditError::Unchanged); }
        Ok(result)
    }
}

struct Row {
    line: Range<usize>, // including indentation and inline comment, excluding newline
    value: Range<usize>,
    next: usize,
}

struct Block<'a> {
    header: Range<usize>,
    rows: Vec<Row>,
    indent: &'a str,
    newline: &'static str,
}

fn trivia(tail: &str) -> bool {
    let rest = tail.trim_start_matches([' ', '\t']);
    rest.is_empty() || (tail != rest && rest.starts_with('#'))
}

// Locate only a plain root key with unambiguous one-line block items. Verify
// every scalar against the YAML parser before exposing even its offsets.
fn locate<'a>(source: &'a str, values: &[Value]) -> Result<Block<'a>, EditError> {
    let mut lines = source.split_inclusive('\n').scan(0, |offset, line| {
        let start = *offset;
        *offset += line.len();
        Some((start, line.trim_end_matches(['\r', '\n']), *offset))
    });
    let (start, line, next) = lines.find(|(start, line, _)| {
        let body = if *start == 0 { line.trim_start_matches('\u{feff}') } else { *line };
        body.starts_with("rules:")
    }).ok_or(EditError::Unsupported)?;
    let key_end = start + line.find("rules:").ok_or(EditError::Unsupported)? + "rules:".len();
    let end = start + line.len();
    let tail = &source[key_end..end];
    let newline = if &source[end..next] == "\r\n" { "\r\n" } else { "\n" };
    if values.is_empty() {
        let token = tail.trim_start_matches([' ', '\t']);
        let rest = token.strip_prefix("[]").ok_or(EditError::Unsupported)?;
        if !trivia(rest) { return Err(EditError::Unsupported); }
        return Ok(Block { header: key_end..end, rows: vec![], indent: "  ", newline });
    }
    if !trivia(tail) { return Err(EditError::Unsupported); }
    let mut rows = Vec::with_capacity(values.len());
    let mut indent = "";
    for (start, line, next) in lines {
        let body = line.trim_start_matches(' ');
        if body.is_empty() || body.starts_with('#') { continue; }
        let leading = &line[..line.len() - body.len()];
        if rows.is_empty() { indent = leading; }
        if leading != indent { return Err(EditError::Unsupported); }
        let token = body.strip_prefix("- ").ok_or(EditError::Unsupported)?.trim_start_matches(' ');
        let old = values[rows.len()].as_str().ok_or(EditError::Unsupported)?;
        let quote = match token.as_bytes().first() {
            Some(b'\'') => "'", Some(b'"') => "\"", _ => "",
        };
        let rest = token.strip_prefix(quote).and_then(|s| s.strip_prefix(old))
            .and_then(|s| s.strip_prefix(quote)).ok_or(EditError::Unsupported)?;
        if !trivia(rest) || old.is_empty() || old.chars().any(char::is_control) {
            return Err(EditError::Unsupported);
        }
        let at = start + line.len() - token.len() + quote.len();
        rows.push(Row { line: start..start + line.len(), value: at..at + old.len(), next });
        if rows.len() == values.len() { break; }
    }
    if rows.len() != values.len() { return Err(EditError::Unsupported); }
    Ok(Block { header: key_end..end, rows, indent, newline })
}

impl Block<'_> {
    fn insert(&self, source: &str, at: usize, value: &str) -> RulePlan {
        let quote = if value.contains('\'') { '"' } else { '\'' };
        let row = format!("{}- {quote}{value}{quote}", self.indent);
        let nl = self.newline;
        let (start, end, replacement) = if let Some(before) = self.rows.get(at) {
            (before.line.start, before.line.start, format!("{row}{nl}"))
        } else if let Some(last) = self.rows.last() {
            (last.line.end, last.line.end, format!("{nl}{row}"))
        } else {
            let after = source[self.header.clone()].trim_start().strip_prefix("[]").unwrap();
            let parts = vec![Part::Copy(self.header.end - after.len()..self.header.end),
                             Part::Literal(format!("{nl}{row}"))];
            return RulePlan::Edit { start: self.header.start, end: self.header.end, parts };
        };
        RulePlan::Edit { start, end, parts: vec![Part::Literal(replacement)] }
    }

    fn delete(&self, at: usize) -> RulePlan {
        let row = &self.rows[at];
        if self.rows.len() == 1 {
            let parts = vec![Part::Literal(" []".into()), Part::Copy(self.header.start..row.line.start)];
            RulePlan::Edit { start: self.header.start, end: row.next, parts }
        } else {
            RulePlan::Edit { start: row.line.start, end: row.next, parts: vec![] }
        }
    }

    fn relocate(&self, source: &str, from: usize, to: usize) -> RulePlan {
        let first = &self.rows[from.min(to)];
        let last = &self.rows[from.max(to)];
        let start = first.line.start;
        let end = last.line.end;
        let parts = if from < to {
            vec![Part::Copy(first.next..end), Part::Copy(first.line.end..first.next), Part::Copy(first.line.clone())]
        } else {
            let before = last.line.start;
            let br = before - if source[..before].ends_with("\r\n") { 2 } else { 1 };
            vec![Part::Copy(last.line.clone()), Part::Copy(br..before), Part::Copy(start..br)]
        };
        RulePlan::Edit { start, end, parts }
    }
}

/// Returns redacted offsets or a single validated splice, never a modified file.
pub fn clash_rules(source: &str, field: &str, value: &str) -> Result<RulePlan, EditError> {
    if source.len() > EDIT_LIMIT { return Err(EditError::TooLarge); }
    if field.len() > 32 || !(1..=1024).contains(&value.len()) || value.trim() != value
        || value.chars().any(char::is_control) { return Err(EditError::Invalid); }
    let mut expected = parse_mapping(source).map_err(|_| EditError::Invalid)?;
    let rules = expected.get_mut("rules").and_then(Value::as_sequence_mut).ok_or(EditError::Unsupported)?;
    let block = locate(source, rules)?;
    let total = rules.len();
    if field == "rule.list" {
        let offset = index(value)?;
        if offset > total { return Err(EditError::Invalid); }
        let end = (offset + 32).min(total);
        let rules = block.rows[offset..end].iter().map(|row| row.value.clone()).collect();
        return Ok(RulePlan::Page { rules, total, next: (end < total).then_some(end) });
    }
    let (action, raw) = field.rsplit_once('.').ok_or(EditError::Unsupported)?;
    let at = index(raw)?;
    let plan = match action {
        "rule.insert" if at <= total => {
            if value.contains('\'') && value.contains(['"', '\\']) { return Err(EditError::Unsupported); }
            rules.insert(at, Value::String(value.into()));
            block.insert(source, at, value)
        }
        "rule.delete" if at < total && value == "delete" => {
            rules.remove(at);
            block.delete(at)
        }
        "rule.move" if at < total => {
            let to = index(value)?;
            if to >= total { return Err(EditError::Invalid); }
            if to == at { return Err(EditError::Unchanged); }
            let item = rules.remove(at);
            rules.insert(to, item);
            block.relocate(source, at, to)
        }
        _ => return Err(EditError::Invalid),
    };
    let actual = parse_mapping(&plan.apply(source)?).map_err(|_| EditError::Invalid)?;
    if actual != expected { return Err(EditError::Unsupported); }
    import_mapping(actual).map_err(|_| EditError::Invalid)?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(source: &str, field: &str, value: &str) -> String {
        clash_rules(source, field, value).unwrap().apply(source).unwrap()
    }

    #[test]
    fn move_uses_original_offsets_and_preserves_comments_crlf_and_final_line() {
        let source = "# 示例\r\nrules: # keep\r\n  - 'DOMAIN,one.test,DIRECT' # first\r\n  - DOMAIN,two.test,REJECT\r\n  - MATCH,DIRECT";
        let moved = edit(source, "rule.move.0", "2");
        assert_eq!(moved, "# 示例\r\nrules: # keep\r\n  - DOMAIN,two.test,REJECT\r\n  - MATCH,DIRECT\r\n  - 'DOMAIN,one.test,DIRECT' # first");
        assert_eq!(edit(&moved, "rule.move.2", "0"), source);
        let inserted = edit(source, "rule.insert.1", "DOMAIN,more.test,DIRECT");
        assert_eq!(inserted, source.replace("  - DOMAIN,two", "  - 'DOMAIN,more.test,DIRECT'\r\n  - DOMAIN,two"));
        assert_eq!(edit(&inserted, "rule.delete.1", "delete"), source);
        let appended = edit(source, "rule.insert.3", "MATCH,REJECT");
        assert!(appended.ends_with("MATCH,DIRECT\r\n  - 'MATCH,REJECT'"));
    }

    #[test]
    fn deleting_the_last_rule_never_reintroduces_implicit_defaults() {
        let source = "rules: # keep\n  - MATCH,DIRECT\nmode: rule\n";
        let empty = edit(source, "rule.delete.0", "delete");
        assert_eq!(empty, "rules: [] # keep\nmode: rule\n");
        assert!(crate::clash::import_clash_yaml(&empty).unwrap().rules.is_empty());
        assert_eq!(edit(&empty, "rule.insert.0", "MATCH,REJECT"), "rules: # keep\n  - 'MATCH,REJECT'\nmode: rule\n");
    }

    #[test]
    fn pages_never_copy_existing_values_and_reject_ambiguous_drafts() {
        let source = format!("secret: private\nrules:\n{}  - MATCH,REJECT", "  - DOMAIN,private.test,DIRECT\n".repeat(32));
        let page = clash_rules(&source, "rule.list", "0").unwrap();
        assert!(!serde_json::to_string(&page).unwrap().contains("private"));
        assert!(matches!(page, RulePlan::Page { total: 33, next: Some(32), .. }));
        let RulePlan::Page { rules, next: None, .. } = clash_rules(&source, "rule.list", "32").unwrap() else { panic!() };
        assert_eq!(&source[rules[0].clone()], "MATCH,REJECT");
        for (key, value) in [("rule.list", "34"), ("rule.move.0", "0"), ("rule.move.1", "33"),
            ("rule.insert.0", "MATCH,missing"), ("rule.delete.1", "yes"), ("rule.delete.01", "delete"),
            ("rule.insert.0", "MATCH,DIRECT\nsecret: x"), ("rule.insert.34", "MATCH,REJECT")] {
            assert!(clash_rules(&source, key, value).is_err(), "{key}");
        }
        for draft in ["mode: rule", "rules: ['MATCH,DIRECT']", "rules:\n  - &r MATCH,DIRECT\n  - *r",
                      "rules:\n  - >-\n    MATCH,DIRECT"] {
            assert!(clash_rules(draft, "rule.delete.0", "delete").is_err());
        }
        let full = format!("rules: [] #{}", "x".repeat(EDIT_LIMIT - 11));
        assert!(matches!(clash_rules(&full, "rule.insert.0", "MATCH,DIRECT"), Err(EditError::TooLarge)));
    }
}
