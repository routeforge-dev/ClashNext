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

pub(super) fn line(target: Target, n: &OutboundNode, out: &mut String) -> Option<()> {
    let (kind, auth) = basic(n)?;
    if !bare(&n.name) || !bare(&n.server) || n.server.contains(['/', '@', ':']) || n.server.chars().any(char::is_whitespace)
        || auth.is_some_and(|(u,p)| !bare(u) || !bare(p)) { return None; }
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
    let mut parts = s.split(',');
    let (kind, endpoint) = parts.next()?.split_once('=')?;
    let (server, port) = endpoint.rsplit_once(':')?;
    let mut user = None;
    let mut pass = None;
    let mut name = None;
    let mut tls = false;
    let mut verified = false;
    for part in parts {
        let (k,v) = part.split_once('=')?;
        match k {
            "tag" => name = Some(v), "username" => user = Some(v), "password" => pass = Some(v),
            "over-tls" if v == "true" && kind == "http" => tls = true,
            "tls-verification" if v == "true" => verified = true,
            _ => return None,
        }
    }
    if tls != verified || user.is_some() != pass.is_some() { return None; }
    write!(out, "{}={},{server},{port}", name?, if tls { "https" } else { kind }).ok()?;
    if let (Some(u),Some(p)) = (user, pass) { write!(out, ",{u},{p}").ok()?; }
    out.push('\n');
    Some(())
}

fn egern(n: &OutboundNode) -> Option<Mapping> {
    let (kind, auth) = basic(n)?;
    let mut fields = Mapping::new();
    fields.insert("name".into(), n.name.as_str().into());
    fields.insert("server".into(), n.server.as_str().into());
    fields.insert("port".into(), n.port.into());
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
        if kind.as_str()? == "https" {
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
        Target::Stash | Target::Shadowrocket => { basic(node).ok_or_else(|| entry.unsupported())?; }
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
        Target::Qx => {
            let mut lines = Zeroizing::new(String::new());
            for row in bytes.lines() { qx_line(row, &mut lines).ok_or(Error::Lossy)?; }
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
