//! External node containers. Only admit a dialect's verified field subset.
//! Round trips are through the serialized bytes, never the original structs.
use super::{export_clash_node, Error, Selected, Target};
use crate::{model::{OutboundNode, OutboundSettings as Node, ProxyProviderFormat}, providers::parse_nodes};
use serde_yaml::{Mapping, Value};
use std::fmt::Write;
use zeroize::Zeroizing;

fn basic(n: &OutboundNode) -> Option<(&str, Option<(&str, &str)>)> {
    if n.tfo || n.mptcp || n.udp || n.interface_name.is_some() || n.routing_mark.is_some() || n.dialer_proxy.is_some()
        || n.tls.as_ref().is_some_and(|t| !t.enabled || t.skip_cert_verify || t.reality.is_some() || !t.alpn.is_empty()
            || t.ech_config.is_some() || t.utls_fingerprint.is_some() || t.sni.is_some()) { return None; }
    let (kind, user, pass) = match &n.settings {
        Node::Http { username, password } => (if n.tls.is_some() { "https" } else { "http" }, username, password),
        Node::Socks { version: 5, username, password } if n.tls.is_none() => ("socks5", username, password),
        _ => return None,
    };
    let auth = match (user, pass) {
        (None, None) => None,
        (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => Some((user.as_str(), pass.as_str())),
        _ => return None,
    };
    Some((kind, auth))
}

fn bare(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
        && !s.contains([',', '=', '#', ';', '"', '\'', '\\', '[', ']', '{', '}']) && !s.contains("//")
}

fn ss(n: &OutboundNode) -> Option<(&str, &str)> {
    let Node::Shadowsocks { cipher, password, plugin: None, plugin_opts } = &n.settings else { return None; };
    if n.tfo || n.mptcp || n.udp || n.interface_name.is_some() || n.routing_mark.is_some() || n.dialer_proxy.is_some()
        || n.tls.is_some() || !plugin_opts.is_empty() || password.is_empty()
        || !matches!(cipher.as_str(), "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305") { return None; }
    Some((cipher, password))
}

pub(super) fn line(target: Target, n: &OutboundNode, out: &mut String) -> Option<()> {
    if !bare(&n.name) || !bare(&n.server) || n.server.contains(['/', '@', ':']) || n.server.chars().any(char::is_whitespace) { return None; }
    if let Some((cipher, password)) = ss(n) {
        if !bare(password) { return None; }
        return match target {
            Target::Qx => write!(out, "shadowsocks={}:{},method={cipher},password={password},tag={}", n.server, n.port, n.name).ok(),
            Target::Loon => write!(out, "{}=shadowsocks,{},{},{cipher},\"{password}\"", n.name, n.server, n.port).ok(),
            Target::Surfboard => write!(out, "{}=ss,{},{},encrypt-method={cipher},password=\"{password}\"", n.name, n.server, n.port).ok(),
            _ => None,
        };
    }
    let (kind, auth) = basic(n)?;
    if auth.is_some_and(|(u,p)| !bare(u) || !bare(p)) { return None; }
    match target {
        Target::Qx => {
            let protocol = if kind == "https" { "http" } else { kind };
            write!(out, "{protocol}={}:{}", n.server, n.port).ok()?;
            if let Some((u,p)) = auth { write!(out, ",username={u},password={p}").ok()?; }
            if kind == "https" { out.push_str(",over-tls=true,tls-verification=true"); }
            write!(out, ",tag={}", n.name).ok()
        }
        Target::Surfboard | Target::Loon => {
            write!(out, "{}={kind},{},{}", n.name, n.server, n.port).ok()?;
            if let Some((u,p)) = auth {
                if matches!(target, Target::Loon) { write!(out, ",{u},\"{p}\"").ok()?; }
                else { write!(out, ",{u},{p}").ok()?; }
            }
            Some(())
        }
        _ => None,
    }
}

fn qx_line(s: &str, out: &mut String) -> Option<()> {
    let mut parts = s.split(',').map(str::trim);
    let (kind, endpoint) = parts.next()?.split_once('=')?;
    let kind = kind.trim();
    let (server, port) = endpoint.trim().rsplit_once(':')?;
    let server = match server.strip_prefix('[') {
        Some(address) => {
            let address = address.strip_suffix(']')?;
            address.parse::<std::net::Ipv6Addr>().ok()?;
            address
        }
        None if !server.contains(':') && bare(server) => server,
        _ => return None,
    };
    let port = port.parse::<u16>().ok().filter(|n| *n > 0)?;
    let mut fields = std::collections::BTreeMap::new();
    for part in parts {
        let (key, value) = part.split_once('=')?;
        if !bare(value) || fields.insert(key.trim(), value).is_some() { return None; }
    }
    let name = fields.remove("tag")?;
    if kind == "shadowsocks" {
        let method = fields.remove("method")?;
        let pass = fields.remove("password")?;
        write!(out, "{name}=ss,{server},{port},encrypt-method={method},password=\"{pass}\"").ok()?;
    } else {
        let protocol = match (kind, fields.remove("over-tls"), fields.remove("tls-verification")) {
            ("http", Some("true"), Some("true")) => "https",
            ("http" | "socks5", None, None) => kind,
            _ => return None,
        };
        write!(out, "{name}={protocol},{server},{port}").ok()?;
        if let Some(user) = fields.remove("username") {
            let pass = fields.remove("password")?;
            write!(out, ",\"{user}\",\"{pass}\"").ok()?;
        }
    }
    fields.is_empty().then_some(())
}

fn loon_line(s: &str, out: &mut String) -> Option<()> {
    let (name, body) = s.split_once('=')?;
    let name = name.trim();
    let mut parts = body.split(',').map(str::trim);
    let kind = parts.next()?;
    let server = parts.next()?;
    let port = parts.next()?.parse::<u16>().ok().filter(|n| *n > 0)?;
    if !bare(name) || !bare(server) { return None; }
    fn password(raw: &str) -> Option<&str> {
        let value = raw.strip_prefix('"')?.strip_suffix('"')?;
        bare(value).then_some(value)
    }
    match kind {
        "shadowsocks" => {
            let method = parts.next()?;
            if !bare(method) { return None; }
            let pass = password(parts.next()?)?;
            write!(out, "{name}=ss,{server},{port},encrypt-method={method},password=\"{pass}\"").ok()?;
        }
        "http" | "https" | "socks5" => {
            write!(out, "{name}={kind},{server},{port}").ok()?;
            if let Some(user) = parts.next() {
                if !bare(user) { return None; }
                let pass = password(parts.next()?)?;
                write!(out, ",\"{user}\",\"{pass}\"").ok()?;
            }
        }
        _ => return None,
    }
    parts.next().is_none().then_some(())
}

// Normalize only the selected line grammar. Preserve blank lines so the
// reviewed location refers to the user's input, not a compacted list.
pub(super) fn normalize(text: &str, qx: bool) -> Result<Zeroizing<String>, usize> {
    let mut lines = Zeroizing::new(String::new());
    for (index, row) in text.lines().enumerate() {
        let row = row.trim();
        if row.starts_with("#!") { return Err(index + 1); }
        if !row.is_empty() && !row.starts_with(['#', ';']) && !row.starts_with("//") {
            let parsed = if qx { qx_line(row, &mut lines) } else { loon_line(row, &mut lines) };
            parsed.ok_or(index + 1)?;
        }
        lines.push('\n');
    }
    Ok(lines)
}

fn egern(n: &OutboundNode) -> Option<Mapping> {
    let shadow = ss(n);
    let (kind, auth) = if shadow.is_some() { ("shadowsocks", None) } else { basic(n)? };
    let mut fields = Mapping::new();
    fields.insert("name".into(), n.name.as_str().into());
    fields.insert("server".into(), n.server.as_str().into());
    fields.insert("port".into(), n.port.into());
    if let Some((method, password)) = shadow {
        let method = if method == "chacha20-ietf-poly1305" { "chacha20-poly1305" } else { method };
        fields.insert("method".into(), method.into());
        fields.insert("password".into(), password.into());
    }
    if let Some((u,p)) = auth {
        fields.insert("username".into(), u.into());
        fields.insert("password".into(), p.into());
    }
    let mut wrapped = Mapping::new();
    wrapped.insert(kind.into(), fields.into());
    Some(wrapped)
}

fn unwrap_egern(bytes: &str) -> Option<Vec<Mapping>> {
    let mut doc = serde_yaml::from_str::<Mapping>(bytes).ok()?;
    let Value::Sequence(nodes) = doc.remove("proxies")? else { return None; };
    nodes.into_iter().map(|row| {
        let Value::Mapping(map) = row else { return None; };
        if map.len() != 1 { return None; }
        let (kind, fields) = map.into_iter().next()?;
        let Value::Mapping(mut fields) = fields else { return None; };
        if kind.as_str()? == "shadowsocks" {
            let method = fields.remove("method")?;
            fields.insert("cipher".into(), if method.as_str()? == "chacha20-poly1305" { "chacha20-ietf-poly1305".into() } else { method });
            fields.insert("type".into(), "ss".into());
        } else if kind.as_str()? == "https" {
            fields.insert("tls".into(), true.into());
            fields.insert("type".into(), "http".into());
        } else { fields.insert("type".into(), kind); }
        Some(fields)
    }).collect()
}

pub(super) fn object(entry: &Selected, i: usize, target: Target) -> Result<Mapping, Error> {
    let node = &entry.node;
    match target {
        Target::Egern => return egern(node).ok_or_else(|| entry.unsupported()),
        Target::Stash | Target::Shadowrocket => {
            if ss(node).is_none() && basic(node).is_none() { return Err(entry.unsupported()); }
        }
        Target::Mihomo => {
            if node.tls.as_ref().is_some_and(|t| t.skip_cert_verify) { return Err(entry.unsupported()); }
        }
        _ => (),
    }
    let map = export_clash_node(node, i).map_err(|_| entry.unsupported())?;
    if matches!(target, Target::Mihomo | Target::Stash | Target::Shadowrocket)
        && map.keys().any(|k| k.as_str().is_some_and(|v| v.starts_with("x-clashnext-"))) {
        return Err(entry.unsupported());
    }
    Ok(map)
}

pub(super) fn readback(target: Target, format: ProxyProviderFormat, bytes: &str) -> Result<Vec<OutboundNode>, Error> {
    let parse = |text: &str| parse_nodes(format, text, true).map_err(|_| Error::Lossy);
    match target {
        Target::Qx | Target::Loon => {
            let lines = normalize(bytes, matches!(target, Target::Qx)).map_err(|_| Error::Lossy)?;
            parse(&lines)
        }
        Target::Json | Target::Egern => {
            let list: Vec<Mapping> = if matches!(target, Target::Json) {
                serde_json::from_str(bytes).map_err(|_| Error::Lossy)?
            } else { unwrap_egern(bytes).ok_or(Error::Lossy)? };
            let mut envelope = Mapping::new();
            envelope.insert("proxies".into(), Value::Sequence(list.into_iter().map(Value::Mapping).collect()));
            let yaml = Zeroizing::new(serde_yaml::to_string(&envelope).map_err(|_| Error::Lossy)?);
            parse(&yaml)
        }
        _ => parse(bytes),
    }
}
