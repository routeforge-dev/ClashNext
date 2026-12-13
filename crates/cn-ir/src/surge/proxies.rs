use super::*;

pub(super) fn split<'a>(body: &'a str, path: &str) -> Result<Vec<&'a str>> {
    let mut quoted = false;
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, c) in body.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                parts.push(body[start..i].trim());
                start = i + 1;
            }
            _ => (),
        }
    }
    parts.push(body[start..].trim());
    if quoted || parts.iter().any(|s| s.is_empty()) {
        return Err(error(path, "unclosed quote or empty field"));
    }
    Ok(parts)
}

pub(super) fn scalar<'a>(raw: &'a str, path: &str) -> Result<&'a str> {
    let raw = raw.trim();
    if let Some(value) = raw.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        if value.is_empty() || value.contains('"') || value.chars().any(char::is_control) {
            return Err(error(path, "invalid quoted value"));
        }
        Ok(value)
    } else {
        text(raw, path)
    }
}

fn option<'a>(part: &'a str, path: &str) -> Result<(&'a str, &'a str)> {
    let (key, value) = assignment(part, path)?;
    Ok((key, scalar(value, path)?))
}

fn unsupported(path: &str, key: &str) -> ImportError {
    let key = if key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        key
    } else {
        "option"
    };
    error(format!("{path}.{key}"), "unsupported proxy option")
}

pub(super) fn wireguard(lines: &[&str], path: &str, warnings: &mut Vec<String>) -> Result<Mapping> {
    let mut map = Mapping::new();
    for line in lines {
        let (key, value) = assignment(line, path)?;
        if key == "peer" {
            let inner = value
                .trim()
                .strip_prefix('(')
                .and_then(|v| v.strip_suffix(')'))
                .ok_or_else(|| error(path, "expected parenthesized peer"))?;
            if map.contains_key("public-key") {
                return Err(error(path, "only one WireGuard peer supported"));
            }
            for part in split(inner, path)? {
                let (key, value) = option(part, path)?;
                let (field, v) = match key {
                    "public-key" => (key, value.into()),
                    "preshared-key" => ("pre-shared-key", value.into()),
                    "keepalive" => ("persistent-keepalive", number(value, path)?.into()),
                    "allowed-ips" => (
                        key,
                        Value::Sequence(
                            value
                                .split([',', ' '])
                                .filter(|v| !v.is_empty())
                                .map(Value::from)
                                .collect(),
                        ),
                    ),
                    "endpoint" => {
                        let (host, port) = value
                            .rsplit_once(':')
                            .ok_or_else(|| error(path, "expected endpoint host:port"))?;
                        insert_option(
                            &mut map,
                            "server",
                            host.trim_matches(['[', ']']).into(),
                            path,
                        )?;
                        ("port", number(port, path)?.into())
                    }
                    _ => return Err(unsupported(path, key)),
                };
                insert_option(&mut map, field, v, path)?;
            }
            continue;
        }
        let value = scalar(value, path)?;
        let (field, v) = match key {
            "private-key" => (key, value.into()),
            "self-ip" => ("ip", value.into()),
            "self-ip-v6" => ("ipv6", value.into()),
            "mtu" => (key, number(value, path)?.into()),
            "dns-server" => {
                warnings.push("ignored WireGuard dns-server (no per-node DNS field)".into());
                continue;
            }
            _ => return Err(unsupported(path, key)),
        };
        insert_option(&mut map, field, v, path)?;
    }
    Ok(map)
}

pub(super) fn proxy(
    line: &str,
    path: &str,
    sections: &std::collections::BTreeMap<&str, Mapping>,
    warnings: &mut Vec<String>,
) -> Result<Mapping> {
    let (name, body) = assignment(line, path)?;
    let parts = split(body, path)?;
    let kind = match parts[0] {
        "https" => "http",
        "tuic-v5" => "tuic",
        "http" | "socks5" | "ss" | "vmess" | "trojan" | "hysteria2" | "tuic" | "snell"
        | "wireguard" => parts[0],
        _ => return Err(error(format!("{path}.type"), "unsupported proxy protocol")),
    };
    let mut map = Mapping::new();
    put(&mut map, "name", name);
    put(&mut map, "type", kind);
    let mut options = &parts[1..];
    if kind != "wireguard" {
        if parts.len() < 3 {
            return Err(error(path, "expected protocol,server,port"));
        }
        let server = scalar(parts[1], path)?;
        if server.chars().any(char::is_whitespace) || server.contains(['=', '/', '@']) {
            return Err(error(path, "expected bare server address"));
        }
        put(&mut map, "server", server);
        put(&mut map, "port", number(parts[2], path)?);
        options = &parts[3..];
    }
    let basic = matches!(kind, "http" | "socks5");
    if basic
        && options
            .first()
            .is_some_and(|s| s.starts_with('"') || !s.contains('='))
    {
        if options.len() < 2 || (!options[1].starts_with('"') && options[1].contains('=')) {
            return Err(error(path, "expected username,password pair"));
        }
        put(&mut map, "username", scalar(options[0], path)?);
        put(&mut map, "password", scalar(options[1], path)?);
        options = &options[2..];
    }
    let mut ws = Mapping::new();
    let mut obfs = Mapping::new();
    let mut seen = std::collections::HashSet::new();
    for part in options {
        let (key, value) = option(part, path)?;
        if !seen.insert(key) {
            return Err(error(path, "duplicate proxy option"));
        }
        let (field, v) = match (kind, key) {
            ("wireguard", "section-name") => {
                let section = sections
                    .get(value)
                    .ok_or_else(|| error(path, "unknown WireGuard section-name"))?;
                map.extend(section.clone());
                continue;
            }
            (_, "underlying-proxy" | "dialer-proxy") => ("dialer-proxy", value.into()),
            (_, "tfo") => (key, boolean(value, path)?.into()),
            (_, "test-url" | "ecn" | "no-error-alert") => {
                warnings.push(format!("ignored {path}.{key}"));
                continue;
            }
            ("http" | "socks5", "username")
            | ("http" | "socks5" | "ss" | "trojan" | "tuic" | "hysteria2", "password")
            | ("tuic", "uuid")
            | ("snell", "psk") => (key, value.into()),
            ("http" | "vmess", "tls")
            | ("http" | "vmess" | "trojan" | "tuic" | "hysteria2", "skip-cert-verify") => {
                (key, boolean(value, path)?.into())
            }
            ("http" | "vmess" | "trojan" | "tuic" | "hysteria2", "sni") => (key, value.into()),
            ("socks5" | "ss" | "vmess" | "trojan" | "snell" | "wireguard", "udp-relay") => {
                ("udp", boolean(value, path)?.into())
            }
            ("ss" | "vmess", "encrypt-method") => ("cipher", value.into()),
            ("ss" | "snell", "obfs") if matches!(value, "http" | "tls") => {
                put(&mut obfs, "mode", value);
                continue;
            }
            ("ss" | "snell", "obfs-host") => {
                put(&mut obfs, "host", value);
                continue;
            }
            ("snell", "version") => (key, number(value, path)?.into()),
            ("vmess", "username") => ("uuid", value.into()),
            ("vmess", "vmess-aead") => ("alterId", u32::from(!boolean(value, path)?).into()),
            ("vmess" | "trojan", "ws") => (
                "network",
                if boolean(value, path)? { "ws" } else { "tcp" }.into(),
            ),
            ("vmess" | "trojan", "ws-path") => {
                put(&mut ws, "path", value);
                continue;
            }
            ("vmess" | "trojan", "ws-headers") => {
                let mut headers = Mapping::new();
                for header in value.split('|') {
                    let (k, v) = header
                        .split_once(':')
                        .ok_or_else(|| error(path, "expected ws-headers name:value"))?;
                    insert_option(&mut headers, k.trim(), v.trim().into(), path)?;
                }
                put(&mut ws, "headers", Value::Mapping(headers));
                continue;
            }
            ("hysteria2", "download-bandwidth") => ("down", value.into()),
            ("hysteria2", "port-hopping" | "ports")
                if value
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, ',' | '-')) =>
            {
                ("ports", value.into())
            }
            ("hysteria2", "hop-interval") => (key, number(value, path)?.into()),
            ("tuic", "alpn") => (
                key,
                Value::Sequence(
                    value
                        .split([',', '|'])
                        .map(|s| Value::from(s.trim()))
                        .collect(),
                ),
            ),
            _ => return Err(unsupported(path, key)),
        };
        insert_option(&mut map, field, v, path)?;
    }
    if !ws.is_empty() {
        if map.get("network").and_then(Value::as_str) != Some("ws") {
            return Err(error(path, "ws options require ws=true"));
        }
        put(&mut map, "ws-opts", Value::Mapping(ws));
    }
    if !obfs.is_empty() {
        if !obfs.contains_key("mode") {
            return Err(error(path, "obfs-host requires obfs"));
        }
        if kind == "ss" {
            put(&mut map, "plugin", "obfs");
        }
        put(
            &mut map,
            if kind == "ss" {
                "plugin-opts"
            } else {
                "obfs-opts"
            },
            Value::Mapping(obfs),
        );
    }
    if parts[0] == "https" {
        if map.get("tls") == Some(&Value::Bool(false)) {
            return Err(error(format!("{path}.tls"), "HTTPS cannot disable TLS"));
        }
        put(&mut map, "tls", true);
    }
    if basic && map.contains_key("username") != map.contains_key("password") {
        return Err(error(path, "expected username,password pair"));
    }
    if matches!(kind, "http" | "vmess")
        && (map.contains_key("sni") || map.contains_key("skip-cert-verify"))
        && map.get("tls") != Some(&Value::Bool(true))
    {
        return Err(error(format!("{path}.tls"), "TLS options require tls=true"));
    }
    Ok(map)
}
