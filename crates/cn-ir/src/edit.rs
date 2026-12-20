//! Offline drafts only. Callers own session checks, review and publication.
use crate::{clash::import_clash_yaml, model::RoutingMode};
mod nested;
mod fields;
mod rules;
pub use fields::{clash_fields, FieldPage};
pub use rules::{clash_rules, Part, RulePlan};

pub const EDIT_LIMIT: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum EditError {
    TooLarge,
    Invalid,
    Unsupported,
    Unchanged,
}

fn name(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    }
}

/// Replace one explicit block-style root scalar, preserving even its quote style.
/// Never serialize the profile back to YAML: the IR does not retain source trivia.
pub fn clash_mode(source: &str, mode: RoutingMode) -> Result<String, EditError> {
    let patch = clash_patch(source, "mode", name(mode))?;
    Ok(patch.apply(source))
}

/// UTF-8 byte offsets into the exact input snapshot, never character indices.
#[derive(Debug, serde::Serialize)]
pub struct ScalarPatch<'a> {
    pub start: usize,
    pub end: usize,
    pub replacement: &'a str,
}

impl ScalarPatch<'_> {
    fn apply(&self, source: &str) -> String {
        let mut candidate = source.to_owned();
        candidate.replace_range(self.start..self.end, self.replacement);
        candidate
    }
}

/// Shared CLI/FFI representation. Scalar edits retain their original wire format.
pub fn clash_patch_json(source: &str, key: &str, value: &str) -> Result<serde_json::Value, EditError> {
    if key == "rule.list" || key.starts_with("rule.insert.") || key.starts_with("rule.delete.") || key.starts_with("rule.move.") {
        serde_json::to_value(clash_rules(source, key, value)?)
    } else {
        serde_json::to_value(clash_patch(source, key, value)?)
    }.map_err(|_| EditError::Invalid)
}

pub fn clash_patch<'a>(source: &str, key: &str, value: &'a str) -> Result<ScalarPatch<'a>, EditError> {
    if source.len() > EDIT_LIMIT {
        return Err(EditError::TooLarge);
    }
    if key.len() <= 32 && key.contains('.') {
        return nested::patch(source, key, value);
    }
    if value.len() > 16 || key.len() > 16 {
        return Err(EditError::Unsupported);
    }
    let mut expected = import_clash_yaml(source).map_err(|_| EditError::Invalid)?;
    let old = match key {
        "mode" => {
            let original = name(expected.mode);
            expected.mode = match value {
                "rule" => RoutingMode::Rule,
                "global" => RoutingMode::Global,
                "direct" => RoutingMode::Direct,
                _ => return Err(EditError::Invalid),
            };
            original.to_owned()
        }
        "mixed-port" => {
            let port = value.parse::<u16>().map_err(|_| EditError::Invalid)?;
            if port == 0 || port.to_string() != value {
                return Err(EditError::Invalid);
            }
            std::mem::replace(&mut expected.mixed_port, port).to_string()
        }
        "allow-lan" | "ipv6" => {
            let flag = value.parse::<bool>().map_err(|_| EditError::Invalid)?;
            let field = if key == "ipv6" { &mut expected.ipv6 } else { &mut expected.allow_lan };
            std::mem::replace(field, flag).to_string()
        }
        "log-level" => {
            let valid = |s: &str| matches!(s, "debug" | "info" | "warning" | "error" | "silent");
            if !valid(value) || !valid(&expected.log_level) {
                return Err(EditError::Invalid);
            }
            std::mem::replace(&mut expected.log_level, value.to_owned())
        }
        _ => return Err(EditError::Unsupported),
    };
    let prefix = format!("{key}:");
    let mut offset = 0;
    let mut found = None;
    for line in source.split_inclusive('\n') {
        let end = offset + line.len();
        let body = if offset == 0 {
            line.strip_prefix('\u{feff}').unwrap_or(line)
        } else {
            line
        };
        offset = end;
        let Some(value) = body.strip_prefix(prefix.as_str()) else {
            continue;
        };
        let token = value.trim_start_matches([' ', '\t']);
        let quote = match token.as_bytes().first() {
            Some(b'\'') => "'",
            Some(b'"') => "\"",
            _ => "",
        };
        let tail = token
            .strip_prefix(quote)
            .and_then(|s| s.strip_prefix(old.as_str()))
            .and_then(|s| s.strip_prefix(quote))
            .ok_or(EditError::Unsupported)?;
        let rest = tail.trim_start_matches([' ', '\t']);
        if !(matches!(rest, "" | "\n" | "\r\n") || (rest != tail && rest.starts_with('#'))) {
            return Err(EditError::Unsupported);
        }
        if found.replace(end - token.len() + quote.len()).is_some() {
            return Err(EditError::Unsupported);
        }
    }
    let start = found.ok_or(EditError::Unsupported)?;
    if value == old {
        return Err(EditError::Unchanged);
    }
    if source.len() - old.len() + value.len() > EDIT_LIMIT {
        return Err(EditError::TooLarge);
    }
    let patch = ScalarPatch { start, end: start + old.len(), replacement: value };
    let candidate = patch.apply(source);
    if import_clash_yaml(&candidate).map_err(|_| EditError::Invalid)? != expected {
        return Err(EditError::Unsupported);
    }
    Ok(patch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_typed_settings_can_change() {
        let source = "# 示例\r\nmixed-port: 7890 # keep\r\nallow-lan: false\r\nipv6: false\r\nlog-level: 'info'\r\ndns:\r\n  ipv6: false";
        for (key, value, old, new) in [
            ("mixed-port", "65535", "7890", "65535"),
            ("allow-lan", "true", "allow-lan: false", "allow-lan: true"),
            ("ipv6", "true", "ipv6: false", "ipv6: true"),
            ("log-level", "warning", "'info'", "'warning'"),
        ] {
            let patch = clash_patch(source, key, value).unwrap();
            assert_eq!(patch.apply(source), source.replacen(old, new, 1));
        }
        for (key, value) in [
            ("mixed-port", "0"), ("mixed-port", "65536"), ("mixed-port", "+1"),
            ("allow-lan", "yes"), ("ipv6", "true\nsecret: x"), ("secret", "x"),
            ("log-level", "info #"), ("mode", "global"),
        ] {
            assert!(clash_patch(source, key, value).is_err());
        }
    }

    #[test]
    fn only_changes_scalar_bytes() {
        for quote in ["", "'", "\""] {
            let input = format!("# mode: rule\r\nmode:  {quote}rule{quote}  # keep\r\nsecret: 'mode: rule'");
            let output = clash_mode(&input, RoutingMode::Global).unwrap();
            assert_eq!(output, input.replacen(&format!("  {quote}rule"), &format!("  {quote}global"), 1));
            assert_eq!(clash_mode(&output, RoutingMode::Rule).unwrap(), input);
        }
        assert_eq!(clash_mode("mode: rule", RoutingMode::Direct).unwrap(), "mode: direct");
    }

    #[test]
    fn refuses_ambiguous_invalid_and_implicit_modes() {
        for input in ["mode: rule\nmode: rule", "mode: &a rule", "{mode: rule}",
            "secret: |\n  mode: rule", "mode: rule\nrules: [", "'mode': rule"] {
            assert!(clash_mode(input, RoutingMode::Global).is_err());
        }
        assert_eq!(clash_mode("mode: rule", RoutingMode::Rule), Err(EditError::Unchanged));
    }

    #[test]
    fn bounds_both_input_and_candidate() {
        let mut input = String::from("mode: rule #");
        input.push_str(&"x".repeat(EDIT_LIMIT - input.len()));
        assert_eq!(clash_mode(&input, RoutingMode::Global), Err(EditError::TooLarge));
        input.push('x');
        assert_eq!(clash_mode(&input, RoutingMode::Direct), Err(EditError::TooLarge));
    }
}
