//! Offline drafts only. Callers own session checks, review and publication.
use crate::{clash::import_clash_yaml, model::RoutingMode};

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
    if source.len() > EDIT_LIMIT {
        return Err(EditError::TooLarge);
    }
    let mut expected = import_clash_yaml(source).map_err(|_| EditError::Invalid)?;
    let old = name(expected.mode);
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
        let Some(value) = body.strip_prefix("mode:") else {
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
            .and_then(|s| s.strip_prefix(old))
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
    if expected.mode == mode {
        return Err(EditError::Unchanged);
    }
    if source.len() - old.len() + name(mode).len() > EDIT_LIMIT {
        return Err(EditError::TooLarge);
    }
    let mut candidate = source.to_owned();
    candidate.replace_range(start..start + old.len(), name(mode));
    expected.mode = mode;
    if import_clash_yaml(&candidate).map_err(|_| EditError::Invalid)? != expected {
        return Err(EditError::Unsupported);
    }
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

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
