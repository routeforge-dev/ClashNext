//! Offline Surge import: General (DNS, IPv6, logging, LAN, mixed port, probe URLs),
//! Host (addresses, aliases and DNS policies), Proxy (HTTP/S, SOCKS5, SS, VMess,
//! Trojan, Hysteria2, TUIC v5, Snell and single-peer WireGuard sections), Proxy
//! Group (select/url-test/fallback, policy-regex-filter, include-all-proxies,
//! include-other-group, cached HTTP/file policy-path, relay, and network-aware
//! `ssid`/`subnet` groups), underlying-proxy chains, and Rule (including text
//! providers and `SUBNET` network rules).
//! Double-quoted option values can include commas and equals. TFO is mapped;
//! test-url, ecn, no-error-alert, per-node DNS, managed configuration metadata
//! and unmapped General keys generate warnings. Other unsupported options fail.
//! Includes are local section fragments under the supplied profile directory.
//! A nonempty rule section is required; no implicit catch-all is added.

mod proxies;
use std::{collections::BTreeMap, path::Path};

use crate::clash::{import_mapping_cached, ImportError};
use crate::model::IrProfile;
use serde_yaml::{Mapping, Value};

type Result<T> = std::result::Result<T, ImportError>;

fn error(path: impl Into<String>, reason: &'static str) -> ImportError {
    ImportError {
        path: path.into(),
        reason,
    }
}

fn put(map: &mut Mapping, key: &str, value: impl Into<Value>) {
    map.insert(Value::String(key.into()), value.into());
}

// Diagnostics identify structural paths and option keys, never option values.
fn text<'a>(value: &'a str, path: &str) -> Result<&'a str> {
    let value = value.trim();
    if value.is_empty() {
        return Err(error(path, "empty field"));
    }
    let option_value = value.split_once('=').map_or(value, |(_, v)| v.trim());
    if value.chars().any(|c| {
        c.is_control() || matches!(c, '\'' | '"' | '\\' | '#' | ';' | '[' | ']' | '{' | '}')
    }) || value.split_whitespace().any(|s| s.starts_with("//"))
        || value.contains("//")
            && !value.starts_with("http://")
            && !value.starts_with("https://")
            && !option_value.starts_with("http://")
            && !option_value.starts_with("https://")
    {
        return Err(error(path, "unsupported or ambiguous text"));
    }
    Ok(value)
}

// The policy of a rule (`TYPE,payload,Policy[,no-resolve]`) is a group or node name.
fn rule_fields<'a>(line: &'a str, path: &str) -> Result<Vec<&'a str>> {
    let parts: Vec<&str> = line.split(',').collect();
    let policy = match parts.as_slice() {
        [kind, ..] if matches!(kind.trim(), "FINAL" | "MATCH") => 1,
        [.., last] if last.trim() == "no-resolve" => parts.len().saturating_sub(2),
        _ => parts.len().saturating_sub(1),
    };
    parts
        .iter()
        .enumerate()
        .map(|(i, s)| {
            if i == policy && i > 0 {
                name_text(s, path)
            } else {
                text(s, path)
            }
        })
        .collect()
}

// Policy and node names come from subscriptions and often carry brackets or emoji
// (`[v6]TW-1`, `🇺🇸 US (0.6x)`). Accept them, but keep rejecting separators, quotes,
// escapes, and comment markers that would make a name ambiguous.
fn name_text<'a>(value: &'a str, path: &str) -> Result<&'a str> {
    let value = value.trim();
    if value.is_empty() {
        return Err(error(path, "empty field"));
    }
    if value.chars().any(|c| {
        c.is_control() || matches!(c, ',' | '=' | '\'' | '"' | '\\' | '#' | ';' | '{' | '}')
    }) || value.contains("//")
    {
        return Err(error(path, "invalid name"));
    }
    Ok(value)
}

fn assignment<'a>(line: &'a str, path: &str) -> Result<(&'a str, &'a str)> {
    let (name, body) = line
        .split_once('=')
        .ok_or_else(|| error(path, "expected name = definition"))?;
    let name = name_text(name, &format!("{path}.name"))?;
    Ok((name, body))
}

fn boolean(value: &str, path: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(error(path, "expected true or false")),
    }
}

fn number(value: &str, path: &str) -> Result<u32> {
    if !value.bytes().all(|c| c.is_ascii_digit()) {
        return Err(error(path, "expected unsigned decimal integer"));
    }
    value
        .parse()
        .map_err(|_| error(path, "integer out of range"))
}

fn insert_option(map: &mut Mapping, key: &str, value: Value, path: &str) -> Result<()> {
    if map.insert(Value::String(key.into()), value).is_some() {
        return Err(error(path, "duplicate or conflicting option"));
    }
    Ok(())
}

// Surge `ssid` (`default = A, cellular = B, "Home" = C`) and `subnet`
// (`default = A, "SSID:Home" = C, "TYPE:CELLULAR" = B`) groups become a select
// group whose choice follows the host network context.
fn network_group(name: &str, kind: &str, options: &[&str], path: &str) -> Result<Mapping> {
    let mut default = None;
    let mut rules = Vec::new();
    let mut members = Vec::new();
    for part in options {
        let (key, value) = match part.strip_prefix('"') {
            Some(rest) => {
                let (key, tail) = rest
                    .split_once('"')
                    .ok_or_else(|| error(path, "unclosed quote"))?;
                let value = tail
                    .trim()
                    .strip_prefix('=')
                    .ok_or_else(|| error(path, "expected key = policy"))?;
                (key, value)
            }
            None => part
                .split_once('=')
                .map(|(k, v)| (k.trim(), v))
                .ok_or_else(|| error(path, "expected key = policy"))?,
        };
        let policy = name_text(value, path)?.to_owned();
        if key.is_empty() || key.chars().any(char::is_control) {
            return Err(error(path, "invalid network group key"));
        }
        let when = match (kind, key) {
            (_, "default") => {
                if default.replace(policy.clone()).is_some() {
                    return Err(error(path, "duplicate or conflicting option"));
                }
                None
            }
            ("ssid", "cellular") => Some("TYPE:CELLULAR".to_owned()),
            ("ssid", ssid) => Some(format!("SSID:{ssid}")),
            (_, matcher) => {
                if crate::network::NetworkMatcher::parse(matcher).is_none() {
                    return Err(error(path, "invalid subnet group matcher"));
                }
                Some(matcher.to_owned())
            }
        };
        if !members.contains(&policy) {
            members.push(policy.clone());
        }
        if let Some(when) = when {
            let mut rule = Mapping::new();
            put(&mut rule, "when", when);
            put(&mut rule, "policy", policy);
            rules.push(Value::Mapping(rule));
        }
    }
    let default = default.ok_or_else(|| error(format!("{path}.default"), "default required"))?;
    let mut network = Mapping::new();
    put(&mut network, "default", default);
    put(&mut network, "rules", Value::Sequence(rules));
    let mut map = Mapping::new();
    put(&mut map, "name", name);
    put(&mut map, "type", "select");
    put(
        &mut map,
        "proxies",
        Value::Sequence(members.into_iter().map(Value::from).collect()),
    );
    put(&mut map, "x-clashnext-network", Value::Mapping(network));
    Ok(map)
}

fn group(
    line: &str,
    path: &str,
    default_url: Option<&str>,
    sources: &mut Mapping,
) -> Result<Mapping> {
    let (name, body) = assignment(line, path)?;
    let parts = proxies::split(body, path)?;
    let kind = parts[0];
    if matches!(kind, "ssid" | "subnet") {
        return network_group(name, kind, &parts[1..], path);
    }
    if !matches!(kind, "select" | "url-test" | "fallback" | "relay") {
        return Err(error(format!("{path}.type"), "unsupported group type"));
    }
    let mut map = Mapping::new();
    put(&mut map, "name", name);
    put(&mut map, "type", kind);
    let mut members = Vec::new();
    let mut started_options = false;
    for part in &parts[1..] {
        if let Some((key, value)) = part.split_once('=') {
            started_options = true;
            let key = key.trim();
            let value = proxies::scalar(value, path)?;
            let option = match key {
                "policy-path" => {
                    let id = format!("surge-{}", sources.len() + 1);
                    let mut source = Mapping::new();
                    if value.contains("://") {
                        http_url(value, path)?;
                        put(&mut source, "type", "http");
                        put(&mut source, "url", value);
                    } else {
                        put(&mut source, "type", "file");
                        put(&mut source, "path", value);
                    }
                    put(&mut source, "interval", 86400u32);
                    put(&mut source, "format", "surge-list");
                    put(sources, &id, source);
                    Some(("use", Value::Sequence(vec![id.into()])))
                }
                "include-other-group" => Some((
                    key,
                    Value::Sequence(value.split(',').map(|s| Value::from(s.trim())).collect()),
                )),
                "policy-regex-filter" => Some(("filter", value.into())),
                "include-all-proxies" => Some((key, boolean(value, path)?.into())),
                _ => None,
            };
            if let Some((k, v)) = option {
                insert_option(&mut map, k, v, path)?;
                continue;
            }
            let field_path = format!(
                "{path}.{}",
                match key {
                    "url" => "url",
                    "interval" => "interval",
                    "tolerance" => "tolerance",
                    _ => return Err(error(path, "unsupported group option")),
                }
            );
            let value = match key {
                "url" if kind != "select" => {
                    let url = url::Url::parse(value)
                        .map_err(|_| error(&field_path, "expected HTTP probe URL"))?;
                    if !matches!(url.scheme(), "http" | "https")
                        || url.host_str().is_none()
                        || value.chars().any(char::is_whitespace)
                    {
                        return Err(error(field_path, "expected HTTP probe URL"));
                    }
                    Value::String(value.into())
                }
                "interval" if kind != "select" => {
                    let n = number(value, &field_path)?;
                    if n == 0 {
                        return Err(error(field_path, "interval must be nonzero"));
                    }
                    Value::from(n)
                }
                "tolerance" if kind == "url-test" => Value::from(number(value, &field_path)?),
                _ => return Err(error(path, "unsupported option for group type")),
            };
            insert_option(&mut map, key, value, path)?;
        } else {
            if started_options {
                return Err(error(path, "members must precede options"));
            }
            members.push(Value::String(name_text(part, path)?.into()));
        }
    }
    if matches!(kind, "url-test" | "fallback") {
        if let Some(url) = default_url.filter(|_| !map.contains_key("url")) {
            put(&mut map, "url", url);
        }
        for key in ["url", "interval"]
            .into_iter()
            .chain((kind == "url-test").then_some("tolerance"))
        {
            if !map.contains_key(&Value::String(key.into())) {
                return Err(error(
                    format!("{path}.{key}"),
                    "explicit probe option required",
                ));
            }
        }
    }
    put(&mut map, "proxies", Value::Sequence(members));
    Ok(map)
}

fn rule(line: &str, path: &str, providers: &mut Mapping) -> Result<(String, bool)> {
    if let Some(rule) = request_rule(line, path)? {
        return Ok((rule, false));
    }
    let mut parts = rule_fields(line, path)?;
    if matches!(parts[0], "AND" | "OR" | "NOT") {
        return Ok((line.to_owned(), false));
    }
    if matches!(parts[0], "RULE-SET" | "DOMAIN-SET") {
        let classical = parts[0] == "RULE-SET";
        if !(parts.len() == 3 || (classical && parts.len() == 4 && parts[3] == "no-resolve")) {
            return Err(error(path, "invalid set rule"));
        }
        let source = parts[1];
        if classical && matches!(source, "LAN" | "SYSTEM") {
            parts[0] = "GEOIP";
            parts[1] = "LAN";
            return Ok((parts.join(","), false));
        }
        let mut spec = Mapping::new();
        let remote = source.contains("://");
        if remote {
            http_url(source, path)?;
        }
        put(&mut spec, "type", if remote { "http" } else { "file" });
        put(
            &mut spec,
            "behavior",
            if classical { "classical" } else { "domain" },
        );
        put(&mut spec, "format", "text");
        put(&mut spec, if remote { "url" } else { "path" }, source);
        let name = format!("surge-{}", providers.len() + 1);
        put(providers, &name, Value::Mapping(spec));
        parts[1] = &name;
        return Ok((parts.join(","), false));
    }
    let ip = matches!(parts[0], "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN");
    let terminal = matches!(parts[0], "FINAL" | "MATCH");
    if terminal {
        parts[0] = "MATCH";
    } else if !ip
        && !matches!(
            parts[0],
            "DOMAIN"
                | "DOMAIN-SUFFIX"
                | "DOMAIN-KEYWORD"
                | "PROCESS-NAME"
                | "PROTOCOL"
                | "DOMAIN-WILDCARD"
                | "SRC-IP"
                | "IN-PORT"
                | "DST-PORT"
                | "SRC-PORT"
                | "SUBNET"
        )
    {
        return Err(error(path, "unsupported rule type"));
    }
    if parts.iter().any(|s| s.contains('=')) {
        return Err(error(path, "unsupported rule expression"));
    }
    if parts.len() == 4 && (!ip || parts[3] != "no-resolve") {
        return Err(error(path, "unsupported rule option"));
    }
    // Arity, normalized rule parsing and target validation belong to clash.rs.
    Ok((parts.join(","), terminal))
}

// `URL-REGEX` and `USER-AGENT` payloads are regexes or globs that may contain commas,
// brackets and backslashes, so the policy is the last field and the payload is the rest.
// Surge options (`extended-matching`, ...) are not supported and fail closed.
fn request_rule(line: &str, path: &str) -> Result<Option<String>> {
    let Some((kind, rest)) = line.split_once(',') else {
        return Ok(None);
    };
    let kind = kind.trim();
    if !matches!(kind, "URL-REGEX" | "USER-AGENT") {
        return Ok(None);
    }
    let (payload, policy) = rest
        .rsplit_once(',')
        .ok_or_else(|| error(path, "expected type,payload,policy"))?;
    let payload = payload.trim();
    let payload = payload
        .strip_prefix('"')
        .and_then(|p| p.strip_suffix('"'))
        .unwrap_or(payload);
    if payload.is_empty() || payload.chars().any(char::is_control) {
        return Err(error(path, "invalid request rule payload"));
    }
    let policy = name_text(policy, path)?;
    if policy.contains('=') || policy.eq_ignore_ascii_case("extended-matching") {
        return Err(error(path, "unsupported rule option"));
    }
    Ok(Some(format!("{kind},{payload},{policy}")))
}

/// Imports the static Surge subset documented by this module.
pub fn import_surge_conf(input: &str) -> Result<IrProfile> {
    import_surge_with_base(input, None).map(|(profile, _)| profile)
}

fn http_url(value: &str, path: &str) -> Result<()> {
    if !url::Url::parse(value)
        .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        || value.chars().any(char::is_whitespace)
    {
        return Err(error(path, "expected HTTP URL"));
    }
    Ok(())
}

fn expand(input: &str, base: Option<&Path>, warnings: &mut Vec<String>) -> Result<String> {
    use std::io::Read;
    let mut out = String::new();
    let mut count = 0;
    for raw in input.lines() {
        let line = raw.trim();
        if let Some(paths) = line.strip_prefix("#!include ") {
            let root = base
                .ok_or_else(|| error("include", "local include requires profile base directory"))?
                .canonicalize()
                .map_err(|_| error("include", "invalid profile directory"))?;
            for part in proxies::split(paths, "include")? {
                count += 1;
                let file = root
                    .join(proxies::scalar(part, "include")?)
                    .canonicalize()
                    .map_err(|_| error("include", "cannot resolve local include"))?;
                if count > 64 || !file.starts_with(&root) || !file.is_file() {
                    return Err(error("include", "invalid or excessive local include"));
                }
                let mut contents = String::new();
                std::fs::File::open(file)
                    .and_then(|f| f.take(8 * 1024 * 1024 + 1).read_to_string(&mut contents))
                    .map_err(|_| error("include", "cannot read local include"))?;
                if contents.lines().any(|l| l.trim_start().starts_with("#!")) {
                    return Err(error("include", "nested directives are not supported"));
                }
                out.push_str(&contents);
                out.push('\n');
                if out.len() > 8 * 1024 * 1024 {
                    return Err(error("include", "expanded profile too large"));
                }
            }
        } else if let Some(metadata) = line.strip_prefix("#!MANAGED-CONFIG ") {
            http_url(
                metadata.split_whitespace().next().unwrap_or_default(),
                "managed-config",
            )?;
            warnings.push("ignored MANAGED-CONFIG metadata (offline import)".into());
        } else if line.starts_with("#!") {
            return Err(error("directive", "unsupported Surge directive"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

/// Imports a profile and returns redacted warnings. A base directory enables local includes.
pub fn import_surge_with_base(
    input: &str,
    base: Option<&Path>,
) -> Result<(IrProfile, Vec<String>)> {
    import_surge_cached(input, base, None)
}

pub fn import_surge_cached(
    input: &str,
    base: Option<&Path>,
    state: Option<&Path>,
) -> Result<(IrProfile, Vec<String>)> {
    let mut warnings = Vec::new();
    let expanded = expand(input, base, &mut warnings)?;
    let mut sections = BTreeMap::new();
    let mut section = None;
    for line in expanded.lines().map(str::trim) {
        if line.is_empty() || ["#", ";", "//"].iter().any(|p| line.starts_with(p)) {
            continue;
        }
        // Node names may start with a bracket (`[v6]TW = https, ...`); only a whole
        // bracketed line without an assignment is a section header.
        if line.starts_with('[') && line.ends_with(']') && !line.contains('=') {
            let name = &line[1..line.len() - 1];
            if !matches!(name, "General" | "Host" | "Rule" | "Proxy" | "Proxy Group")
                && !name.starts_with("WireGuard ")
            {
                return Err(error("section", "unsupported section"));
            }
            if sections.insert(name, Vec::new()).is_some() {
                return Err(error("section", "duplicate section"));
            }
            section = Some(name);
        } else {
            let key =
                section.ok_or_else(|| error("section", "entry outside a supported section"))?;
            sections.get_mut(key).unwrap().push(line);
        }
    }
    let mut map = Mapping::new();
    let mut dns = Mapping::new();
    let mut general = BTreeMap::new();
    let mut bootstrap = Vec::new();
    for line in sections.remove("General").unwrap_or_default() {
        let (key, raw) = assignment(line, "General")?;
        if general.insert(key, raw.trim()).is_some() {
            return Err(error("General", "duplicate option"));
        }
    }
    for (&key, &raw) in &general {
        match key {
            "ipv6" => {
                let enabled = boolean(raw, key)?;
                put(&mut map, "ipv6", enabled);
                put(&mut dns, "ipv6", enabled);
            }
            "loglevel" => put(&mut map, "log-level", proxies::scalar(raw, key)?),
            "allow-wifi-access" => put(&mut map, "allow-lan", boolean(raw, key)?),
            "http-listen" | "socks5-listen" => {
                let port = raw
                    .rsplit(':')
                    .next()
                    .unwrap_or_default()
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0);
                if let Some(port) = port.filter(|_| !map.contains_key("mixed-port")) {
                    put(&mut map, "mixed-port", port);
                }
                warnings.push(format!(
                    "ignored {key} listener distinction; only one mixed port is available"
                ));
            }
            "exclude-simple-hostnames" => {
                put(
                    &mut dns,
                    "x-clashnext-exclude-simple-hostnames",
                    boolean(raw, key)?,
                );
            }
            "dns-server" | "encrypted-dns-server" => {
                let mut servers = Vec::new();
                for server in proxies::split(raw, key)? {
                    let s = server.trim_matches('"');
                    if s == "system" {
                        warnings.push("ignored dns-server system".into());
                        continue;
                    }
                    if key == "encrypted-dns-server"
                        && !["https://", "tls://", "quic://", "h3://"]
                            .iter()
                            .any(|scheme| s.starts_with(scheme))
                    {
                        return Err(error(key, "expected HTTPS, TLS, QUIC or HTTP/3 resolver"));
                    }
                    // Plain dns-server addresses bootstrap hostname encrypted resolvers.
                    if key == "dns-server" && s.parse::<std::net::IpAddr>().is_ok() {
                        bootstrap.push(Value::from(s));
                    }
                    servers.push(Value::from(s));
                }
                if servers.len() > 1 {
                    warnings.push(format!("ignored secondary {key} entries at runtime; DNS listener uses first server"));
                }
                if !servers.is_empty() {
                    if !dns.contains_key("direct-nameserver") {
                        put(
                            &mut dns,
                            "direct-nameserver",
                            Value::Sequence(servers.clone()),
                        );
                    }
                    put(&mut dns, "nameserver", Value::Sequence(servers));
                }
            }
            "internet-test-url" | "proxy-test-url" => http_url(proxies::scalar(raw, key)?, key)?,
            _ => warnings.push(format!("ignored General.{key}")),
        }
    }
    if !bootstrap.is_empty() {
        put(&mut dns, "default-nameserver", Value::Sequence(bootstrap));
    }
    let mut hosts = Mapping::new();
    let mut policy = Mapping::new();
    for line in sections.remove("Host").unwrap_or_default() {
        let (name, raw) = assignment(line, "Host")?;
        let value = proxies::scalar(raw, "Host")?;
        if hosts.contains_key(name) || policy.contains_key(name) {
            return Err(error("Host", "duplicate host"));
        }
        if let Some(server) = value.strip_prefix("server:") {
            put(&mut policy, name, text(server, "Host")?);
        } else {
            put(&mut hosts, name, value);
        }
    }
    put(&mut map, "hosts", Value::Mapping(hosts));
    put(&mut dns, "nameserver-policy", Value::Mapping(policy));
    put(&mut map, "dns", Value::Mapping(dns));
    let mut wg = BTreeMap::new();
    for (section, lines) in &sections {
        if let Some(name) = section.strip_prefix("WireGuard ") {
            wg.insert(name, proxies::wireguard(lines, "WireGuard", &mut warnings)?);
        }
    }
    let mut nodes = Vec::new();
    for line in sections.remove("Proxy").unwrap_or_default() {
        nodes.push(Value::Mapping(proxies::proxy(
            line,
            &format!("proxies[{}]", nodes.len()),
            &wg,
            &mut warnings,
        )?));
    }
    let probe = general
        .get("proxy-test-url")
        .or_else(|| general.get("internet-test-url"))
        .map(|s| s.trim_matches('"'));
    let mut sources = Mapping::new();
    let mut groups = Vec::new();
    for line in sections.remove("Proxy Group").unwrap_or_default() {
        groups.push(Value::Mapping(group(
            line,
            &format!("proxy-groups[{}]", groups.len()),
            probe,
            &mut sources,
        )?));
    }
    put(&mut map, "proxy-providers", sources);
    let mut providers = Mapping::new();
    let mut rules = Vec::new();
    let mut terminal = false;
    for line in sections.remove("Rule").unwrap_or_default() {
        let path = format!("rules[{}]", rules.len());
        if terminal {
            return Err(error(path, "rule follows FINAL/MATCH"));
        }
        let (line, last) = rule(line, &path, &mut providers)?;
        terminal = last;
        rules.push(Value::String(line));
    }
    if rules.is_empty() {
        return Err(error("rules", "expected explicit nonempty Rule section"));
    }
    put(&mut map, "proxies", Value::Sequence(nodes));
    put(&mut map, "proxy-groups", Value::Sequence(groups));
    put(&mut map, "rule-providers", Value::Mapping(providers));
    put(&mut map, "rules", Value::Sequence(rules));
    Ok((import_mapping_cached(map, state)?, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupKind, OutboundSettings, RuleSpec, RuleType};
    const FIXTURE: &str = include_str!("../tests/fixtures/surge.conf");

    #[test]
    fn network_rules_groups_and_dns_options_round_trip() {
        let (p, warnings) = import_surge_with_base(
            "[General]\nexclude-simple-hostnames = true\ndns-server = 192.0.2.53\nencrypted-dns-server = quic://dns.example, h3://dns.example/dns-query\n\
             [Proxy]\nEdge = socks5, 192.0.2.10, 1080\n\
             [Proxy Group]\nHome = ssid, default = Edge, cellular = REJECT, \"My Wi-Fi\" = DIRECT\n\
             Office = subnet, default = Edge, \"ROUTER:192.168.1.1\" = DIRECT, \"TYPE:WIRED\" = REJECT\n\
             [Rule]\nSUBNET,SSID:My Wi-Fi,DIRECT\nSUBNET,TYPE:CELLULAR,REJECT\nSUBNET,BSSID:aa:bb:cc:dd:ee:ff,Edge\nFINAL,Home\n",
            None,
        )
        .unwrap();
        assert!(!warnings.join(" ").contains("exclude-simple-hostnames"));
        assert!(p.dns.exclude_simple_hostnames);
        assert_eq!(p.dns.default_nameservers, ["192.0.2.53"]);
        assert_eq!(p.dns.proxy_nameservers[0], "quic://dns.example");
        let home = p.find_group("Home").unwrap();
        assert_eq!(home.kind, GroupKind::Select);
        assert_eq!(home.proxies, ["Edge", "REJECT", "DIRECT"]);
        let net = home.network.as_ref().unwrap();
        assert_eq!(net.default, "Edge");
        assert_eq!(
            net.rules
                .iter()
                .map(|r| r.when.as_str())
                .collect::<Vec<_>>(),
            ["TYPE:CELLULAR", "SSID:My Wi-Fi"]
        );
        let office = p.find_group("Office").unwrap().network.as_ref().unwrap();
        assert_eq!(office.rules[0].when, "ROUTER:192.168.1.1");
        assert_eq!(p.rules[0].rule_type, RuleType::Subnet);
        assert_eq!(p.rules[0].to_clash_line(), "SUBNET,SSID:My Wi-Fi,DIRECT");
        // `cn convert --to clash` keeps everything through the Clash importer.
        let yaml = crate::export::export_clash_yaml(&p).unwrap();
        assert_eq!(crate::clash::import_clash_yaml(&yaml).unwrap(), p);
        for bad in [
            "[Proxy Group]\nA = ssid, cellular = DIRECT\n[Rule]\nFINAL,A",
            "[Proxy Group]\nA = subnet, default = DIRECT, \"IFACE:en0\" = REJECT\n[Rule]\nFINAL,A",
            "[Rule]\nSUBNET,TYPE:LTE,DIRECT\nFINAL,DIRECT",
            "[Rule]\nSUBNET,Home,DIRECT\nFINAL,DIRECT",
            "[General]\nexclude-simple-hostnames = yes\n[Rule]\nFINAL,DIRECT",
        ] {
            assert!(import_surge_conf(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn node_names_may_start_with_a_bracket() {
        let p = import_surge_conf(
            "[Proxy]\n[v6]TW-1 = https, edge.example, 443, username=u, password=\"p,=\"\n[Proxy Group]\nPROXY = select, [v6]TW-1\n[Rule]\nDOMAIN,a.example,[v6]TW-1\nFINAL,PROXY\n",
        )
        .unwrap();
        assert!(p.find_node("[v6]TW-1").is_some());
        assert!(import_surge_conf("[Proxy\n").is_err());
    }

    #[test]
    fn general_hosts_and_redacted_warnings() {
        let (p, warnings) = import_surge_with_base(FIXTURE, None).unwrap();
        assert_eq!(p.dns.direct_nameservers, ["192.0.2.53", "192.0.2.54"]);
        assert_eq!(p.dns.proxy_nameservers[1], "tls://198.51.100.54");
        assert!(p.allow_lan && p.ipv6 && p.dns.ipv6);
        assert_eq!(p.mixed_port, 7898);
        assert_eq!(p.groups[0].test_url, "https://probe.example/check");
        assert_eq!(p.dns.hosts["alias.example"], "v6.local.example");
        assert_eq!(p.dns.nameserver_policy["special.example"], "203.0.113.53");
        let warnings = warnings.join(" ");
        for key in [
            "MANAGED-CONFIG",
            "test-timeout",
            "skip-proxy",
            "custom-switch",
            "WireGuard",
        ] {
            assert!(warnings.contains(key));
        }
        assert!(!warnings.contains("fixture-private"));
    }

    #[test]
    fn protocols_and_quoted_fields() {
        let p = import_surge_conf(FIXTURE).unwrap();
        assert!(p.find_node("Edge").unwrap().udp);
        assert!(
            matches!(&p.find_node("Tunnel").unwrap().settings,OutboundSettings::WireGuard{allowed_ips,keepalive_secs:25,..} if allowed_ips==&["0.0.0.0/0","::/0"])
        );
        assert!(
            matches!(&p.find_node("Fast").unwrap().settings,OutboundSettings::Hysteria2{down_mbps:Some(50),port_hopping:Some(ports),..} if ports=="443,8443-8450")
        );
        let yaml = crate::export::export_clash_yaml(&p).unwrap();
        assert!(yaml.contains("demo,a=b") && yaml.contains("a,b=c"));
        assert_eq!(
            crate::clash::import_clash_yaml(&yaml).unwrap().nodes,
            p.nodes
        );
    }

    #[test]
    fn remote_and_builtin_rule_sets() {
        let p=import_surge_conf("[Rule]\nRULE-SET,https://rules.example/list?k=v,DIRECT,no-resolve\nDOMAIN-SET,sites.list,REJECT\nRULE-SET,SYSTEM,DIRECT").unwrap();
        assert_eq!(p.rule_providers.len(), 2);
        assert_eq!(
            p.rules[0].to_clash_line(),
            "RULE-SET,surge-1,DIRECT,no-resolve"
        );
        assert_eq!(p.rules[1].to_clash_line(), "DOMAIN-SET,surge-2,REJECT");
        assert_eq!(p.rules[2].to_clash_line(), "GEOIP,LAN,DIRECT");
    }

    #[test]
    fn directives_and_unsupported_keys_fail_closed() {
        assert!(import_surge_conf("[Rule]\n#!include rules.conf")
            .unwrap_err()
            .reason
            .contains("base directory"));
        assert!(import_surge_conf(
            "[Proxy Group]\ng=select,DIRECT,include-all-proxies=demo\n[Rule]\nFINAL,g"
        )
        .is_err());
        for key in ["block-quic", "shadow-tls-password", "unknown"] {
            let err = import_surge_conf(&format!(
                "[Proxy]\na=trojan,t.example,443,password=demo,{key}=sensitive\n[Rule]\nFINAL,a"
            ))
            .unwrap_err();
            assert!(err.path.ends_with(key) && !err.to_string().contains("sensitive"));
        }
    }

    #[test]
    fn imports_static_nodes_forward_groups_and_ordered_rules() {
        let p = import_surge_conf("\
# fixture\n\
[Proxy Group]\n\
Main = select, Auto, Backup, DIRECT, REJECT\n\
Auto = url-test, Web, Socks, url=https://probe.example/check, interval=60, tolerance=25\n\
Backup = fallback, Socks, Web, url=http://probe.example/, interval=120\n\
[Proxy]\n\
Web = http, web.example, 443, username=user, password=fixture=secret, tls=true, sni=tls.example, skip-cert-verify=true, tfo=true\n\
Socks = socks5, 2001:db8::1, 1080, user, fixture-secret, udp-relay=true\n\
[Rule]\n\
DOMAIN-SUFFIX, example.org, Main\n\
IP-CIDR, 192.0.2.0/24, DIRECT, no-resolve\n\
FINAL, REJECT\n").unwrap();
        assert_eq!(p.nodes.len(), 5);
        assert_eq!(p.groups[0].proxies, ["Auto", "Backup", "DIRECT", "REJECT"]);
        assert_eq!(p.groups[1].kind, GroupKind::UrlTest);
        assert_eq!(p.groups[1].interval_secs, 60);
        assert_eq!(p.groups[1].tolerance_ms, 25);
        assert_eq!(p.groups[2].kind, GroupKind::Fallback);
        assert_eq!(p.groups[2].test_url, "http://probe.example/");
        let web = p.find_node("Web").unwrap();
        assert!(web.tfo);
        let tls = web.tls.as_ref().unwrap();
        assert!(tls.enabled && tls.skip_cert_verify);
        assert_eq!(tls.sni.as_deref(), Some("tls.example"));
        assert!(
            matches!(&web.settings, OutboundSettings::Http { username: Some(u), password: Some(p) }
            if u == "user" && p == "fixture=secret")
        );
        let socks = p.find_node("Socks").unwrap();
        assert!(socks.udp);
        assert_eq!(socks.server, "2001:db8::1");
        assert!(matches!(
            &socks.settings,
            OutboundSettings::Socks {
                version: 5,
                username: Some(_),
                password: Some(_)
            }
        ));
        assert_eq!(
            p.rules
                .iter()
                .map(RuleSpec::to_clash_line)
                .collect::<Vec<_>>(),
            [
                "DOMAIN-SUFFIX,example.org,Main",
                "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
                "MATCH,REJECT",
            ]
        );
    }

    #[test]
    fn https_enables_tls_and_rejects_downgrades() {
        let profile =
            import_surge_conf("[Proxy]\na=https,host.example,443,sni=tls.example\n[Rule]\nFINAL,a")
                .unwrap();
        let tls = profile.find_node("a").unwrap().tls.as_ref().unwrap();
        assert!(tls.enabled && !tls.skip_cert_verify);
        assert_eq!(tls.sni.as_deref(), Some("tls.example"));
        let err = import_surge_conf("[Proxy]\na=https,host.example,443,tls=false\n[Rule]\nFINAL,a")
            .unwrap_err();
        assert_eq!(err.path, "proxies[0].tls");
    }

    #[test]
    fn accepts_crlf_comments_and_explicit_match_without_inventing_rules() {
        let p = import_surge_conf("; comment\r\n// comment\r\n[Rule]\r\nMATCH,DIRECT\r\n").unwrap();
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].rule_type, RuleType::Match);
        let p = import_surge_conf("[Rule]\nDOMAIN,example.org,DIRECT").unwrap();
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].rule_type, RuleType::Domain);
    }

    #[test]
    fn imports_request_layer_rules_and_round_trips_through_clash() {
        let p = import_surge_conf(
            "[Rule]\nPROTOCOL,HTTPS,DIRECT\nURL-REGEX,^https?://ads\\.test/(a|b),c{1,3},REJECT\n\
             USER-AGENT,\"Mozilla/5.0 (iPhone*\",DIRECT\nAND,((PROTOCOL,HTTP),(USER-AGENT,curl*)),REJECT\n\
             FINAL,DIRECT",
        )
        .unwrap();
        let kinds: Vec<_> = p.rules.iter().map(|r| r.rule_type).collect();
        assert_eq!(
            kinds,
            [
                RuleType::Protocol,
                RuleType::UrlRegex,
                RuleType::UserAgent,
                RuleType::And,
                RuleType::Match
            ]
        );
        assert_eq!(p.rules[1].payload, "^https?://ads\\.test/(a|b),c{1,3}");
        assert_eq!(p.rules[1].target, "REJECT");
        assert_eq!(p.rules[2].payload, "Mozilla/5.0 (iPhone*");
        let yaml = crate::export::export_clash_yaml(&p).unwrap();
        assert_eq!(
            crate::clash::import_clash_yaml(&yaml).unwrap().rules,
            p.rules
        );
        for bad in [
            "[Rule]\nURL-REGEX,^http://a\nFINAL,DIRECT",
            "[Rule]\nUSER-AGENT,curl*,DIRECT,extended-matching\nFINAL,DIRECT",
            "[Rule]\nPROTOCOL,GOPHER,DIRECT\nFINAL,DIRECT",
        ] {
            assert!(import_surge_conf(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn matches_the_normalized_mapping_import() {
        let surge = import_surge_conf(
            "[Proxy]\nweb=http,host.example,8080,tls=false,tfo=false\n\
             socks=socks5,host.example,1080,username=user,password=fixture,udp-relay=false\n\
             [Proxy Group]\nMain=select,web,socks,DIRECT\n\
             [Rule]\nDOMAIN,example.org,Main\nFINAL,REJECT",
        )
        .unwrap();
        let clash = crate::clash::import_clash_yaml(
            "proxies:\n\
             - {name: web, type: http, server: host.example, port: 8080, tls: false, tfo: false}\n\
             - {name: socks, type: socks5, server: host.example, port: 1080, username: user, password: fixture, udp: false}\n\
             proxy-groups: [{name: Main, type: select, proxies: [web, socks, DIRECT]}]\n\
             rules: ['DOMAIN,example.org,Main', 'MATCH,REJECT']",
        )
        .unwrap();
        assert_eq!(surge, clash);
    }

    #[test]
    fn rejects_malformed_ambiguous_and_unsupported_input() {
        for input in [
            "",
            "[Rule]",
            "[General]\nloglevel=notify",
            "FINAL,DIRECT",
            "[Rule] # comment\nFINAL,DIRECT",
            "[Rule]\n[Rule]\nFINAL,DIRECT",
            "[Rule]\nFINAL,DIRECT\nDOMAIN,example.org,DIRECT",
            "[Rule]\nMATCH,DIRECT\nFINAL,REJECT",
            "[Rule]\nFINAL,DIRECT,no-resolve",
            "[Rule]\nDOMAIN,,DIRECT",
            "[Rule]\nDOMAIN,example.org,DIRECT,extra",
            "[Rule]\nDOMAIN,example.org,DIRECT,no-resolve",
            "[Rule]\nFINAL,\"DIRECT\"",
            "[Rule]\nFINAL,DIRECT # inline",
            "[Rule]\nFINAL,DIRECT // inline",
            "[Rule]\nFINAL,DIRECT; inline",
            "[Rule]\nFINAL,DI\\RECT",
            "[Rule]\nAND,(),DIRECT",
            "#!include=external.conf\n[Rule]\nFINAL,DIRECT",
        ] {
            assert!(
                import_surge_conf(input).is_err(),
                "accepted malformed fixture"
            );
        }
        for body in [
            "a http,host,80",
            "a = http,host",
            "a = http,,80",
            "a = http,host,0",
            "a = http,host,65536",
            "a = http,host,4294967296",
            "a = http,host,+80",
            "a = http,host,80,",
            "a = ss,host,80,password=fixture",
            "a = socks5-tls,host,443",
            "a = http,https://host,80",
            "a = http,host,80,user",
            "a = http,host,80,username=user",
            "a = http,host,80,user,pass,password=other",
            "a = http,host,80,tls=TRUE",
            "a = http,host,80,tls=true,tls=false",
            "a = http,host,80,tls=false,sni=host",
            "a = http,host,80,skip-cert-verify=false",
            "a = http,host,80,udp-relay=true",
            "a = socks5,host,80,tls=true",
            "a = http,host,80,unknown=fixture",
            "a = http,host,80,password=\"fixture\"",
            "a = direct",
            "a = http,host,80,username=${USER},password=fixture",
        ] {
            assert!(
                import_surge_conf(&format!("[Proxy]\n{body}\n[Rule]\nFINAL,DIRECT")).is_err(),
                "accepted malformed proxy fixture"
            );
        }
        for body in [
            "A = select",
            "A = select,DIRECT,",
            "A = select,DIRECT,policy-path=ftp://invalid",
            "A = select,DIRECT,url=https://example.org",
            "A = smart,DIRECT",
            "A = url-test,DIRECT",
            "A = url-test,DIRECT,url=https://example.org,interval=60",
            "A = fallback,DIRECT,url=https://example.org,interval=0",
            "A = url-test,DIRECT,url=https://example.org,interval=60,tolerance=65536",
            "A = fallback,DIRECT,url=https://example.org,interval=60,DIRECT",
            "A = fallback,DIRECT,url=https://example.org,interval=60,interval=60",
            "A = fallback,DIRECT,url=https://,interval=60",
            "A = fallback,DIRECT,url=file:///external,interval=60",
        ] {
            assert!(
                import_surge_conf(&format!("[Proxy Group]\n{body}\n[Rule]\nFINAL,DIRECT")).is_err(),
                "accepted malformed group fixture"
            );
        }
    }

    #[test]
    fn delegates_duplicate_reference_and_cycle_validation_with_field_paths() {
        for (input, path) in [
            (
                "[Proxy]\nDIRECT=http,host,80\n[Rule]\nFINAL,DIRECT",
                "proxies[0].name",
            ),
            (
                "[Proxy]\na=http,host,80\na=socks5,host,1080\n[Rule]\nFINAL,DIRECT",
                "proxies[1].name",
            ),
            (
                "[Proxy]\na=http,host,80\n[Proxy Group]\na=select,DIRECT\n[Rule]\nFINAL,DIRECT",
                "proxy-groups[0].name",
            ),
            (
                "[Proxy Group]\nA=select,Missing\n[Rule]\nFINAL,DIRECT",
                "proxy-groups[0].proxies[0]",
            ),
            (
                "[Proxy Group]\nA=select,A\n[Rule]\nFINAL,DIRECT",
                "proxy-groups[0].proxies[0]",
            ),
            (
                "[Proxy Group]\nA=select,B\nB=select,A\n[Rule]\nFINAL,DIRECT",
                "proxy-groups[1].proxies[0]",
            ),
            ("[Rule]\nFINAL,Missing", "rules[0]"),
            ("[Rule]\nDOMAIN,example.org", "rules[0]"),
        ] {
            assert_eq!(import_surge_conf(input).unwrap_err().path, path);
        }
    }

    #[test]
    fn errors_never_echo_credentials_names_or_source_lines() {
        let secret = "private-fixture-secret";
        for input in [
            format!("[{secret}]"),
            format!("[Proxy]\n{secret}=http,host,80,username={secret},password={secret},unknown={secret}\n[Rule]\nFINAL,DIRECT"),
            format!("[Proxy]\n{secret}=http,host,{secret},username={secret},password={secret}\n[Rule]\nFINAL,DIRECT"),
            format!("[Proxy]\n{secret}=http,host,80,username={secret},password=\"{secret}\n[Rule]\nFINAL,DIRECT"),
            format!("[Proxy Group]\n{secret}=select,{secret}\n[Rule]\nFINAL,DIRECT"),
            format!("[Rule]\nFINAL,{secret}"),
        ] {
            let err = import_surge_conf(&input).unwrap_err();
            assert!(!err.to_string().contains(secret));
            assert!(!format!("{err:?}").contains(secret));
            assert!(!err.path.contains(secret));
            assert!(!err.reason.contains(secret));
        }
    }
}
