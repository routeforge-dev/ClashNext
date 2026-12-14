use super::{EditError, EDIT_LIMIT};
use crate::clash::parse_mapping;
use serde::Serialize;
use serde_yaml::Value;

const PAGE_SIZE: usize = 32;

#[derive(Debug, Serialize)]
pub struct FieldPage {
    pub fields: Vec<Field>,
    pub total: usize,
    pub next: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Field {
    pub path: String,
    pub kind: &'static str,
}

/// Return source-ordered indices, not IR indices (which include synthetic nodes).
/// The patch operation must still validate the exact draft and its YAML style.
pub fn clash_fields(source: &str, offset: usize) -> Result<FieldPage, EditError> {
    if source.len() > EDIT_LIMIT {
        return Err(EditError::TooLarge);
    }
    let doc = Value::Mapping(parse_mapping(source).map_err(|_| EditError::Invalid)?);
    let mut fields = Vec::with_capacity(PAGE_SIZE);
    let mut total = 0;
    let mut add = |path: String, kind: &'static str| {
        if total >= offset && fields.len() < PAGE_SIZE {
            fields.push(Field { path, kind });
        }
        total += 1;
    };
    for (key, kind) in [
        ("mode", "mode"), ("mixed-port", "port"), ("allow-lan", "bool"),
        ("ipv6", "bool"), ("log-level", "level"),
    ] {
        if doc.get(key).is_some() {
            add(key.into(), kind);
        }
    }
    for (key, kind) in [("enable", "bool"), ("ipv6", "bool"), ("enhanced-mode", "dns-mode")] {
        if doc["dns"].get(key).is_some() {
            add(format!("dns.{key}"), kind);
        }
    }
    if let Some(nodes) = doc["proxies"].as_sequence() {
        for (n, node) in nodes.iter().enumerate() {
            for key in ["server", "port"] {
                if node.get(key).is_some() {
                    add(format!("node.{n}.{key}"), key);
                }
            }
        }
    }
    if let Some(groups) = doc["proxy-groups"].as_sequence() {
        for (n, group) in groups.iter().enumerate() {
            if let Some(members) = group["proxies"].as_sequence() {
                for m in 0..members.len() {
                    add(format!("group.{n}.member.{m}"), "member");
                }
            }
        }
    }
    if let Some(rules) = doc["rules"].as_sequence() {
        for n in 0..rules.len() {
            add(format!("rule.{n}"), "rule");
        }
    }
    if offset > total {
        return Err(EditError::Invalid);
    }
    let end = offset + fields.len();
    Ok(FieldPage { fields, total, next: (end < total).then_some(end) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_pages_never_return_profile_values() {
        let source = format!("secret: private\ndns:\n  ipv6: false\nrules:\n{}", "  - DOMAIN,private.example,DIRECT\n".repeat(33));
        let first = clash_fields(&source, 0).unwrap();
        assert_eq!(first.total, 34);
        assert_eq!(first.fields[0].path, "dns.ipv6");
        assert_eq!(first.next, Some(32));
        let json = serde_json::to_string(&first).unwrap();
        assert!(!json.contains("private") && !json.contains("secret"));
        let last = clash_fields(&source, first.next.unwrap()).unwrap();
        assert_eq!(last.fields.len(), 2);
        assert_eq!(last.fields[0].path, "rule.31");
        assert_eq!(last.next, None);
        assert!(clash_fields(&source, usize::MAX).is_err());
    }
}
