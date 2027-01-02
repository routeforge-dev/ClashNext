//! VMess v2 Base64 JSON. Parse named fields directly so duplicate transport,
//! credential and security selectors cannot silently overwrite one another.
use super::{decode64, Mapping, Value};
use serde::{de::IgnoredAny, Deserialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(untagged)]
enum Number { Int(u16), Text(String) }
impl Number {
    fn get(self) -> Option<u16> { match self { Self::Int(n) => Some(n), Self::Text(s) => s.parse().ok() } }
}

#[derive(Deserialize)]
struct Body {
    v: Option<Number>,
    ps: Option<String>,
    add: String,
    port: Number,
    id: String,
    aid: Option<Number>,
    scy: Option<String>,
    net: Option<String>,
    #[serde(rename = "type")] header: Option<String>,
    #[serde(default)] host: String,
    #[serde(default)] path: String,
    #[serde(default)] tls: String,
    #[serde(default)] sni: String,
    #[serde(default)] alpn: String,
    #[serde(default)] fp: String,
    #[serde(flatten)] extra: BTreeMap<String, IgnoredAny>,
}

pub(super) fn cipher_supported(value: &str) -> bool {
    matches!(value, "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero")
}

pub(super) fn parse(data: &str, index: usize, converting: bool) -> Option<Mapping> {
    let raw = Zeroizing::new(decode64(data)?);
    let v: Body = serde_json::from_str(&raw).ok()?;
    let network = v.net.as_deref().unwrap_or("tcp");
    let cipher = v.scy.as_deref().unwrap_or("auto");
    if !cipher_supported(cipher) || converting && (!v.extra.is_empty() || v.v.is_some_and(|n| n.get() != Some(2))) { return None; }
    if !matches!(v.header.as_deref(), None | Some("" | "none")) && !(network == "grpc" && v.header.as_deref() == Some("gun")) { return None; }
    let mut m = Mapping::new();
    m.insert("type".into(), "vmess".into());
    m.insert("name".into(), v.ps.unwrap_or_else(|| format!("node-{}", index + 1)).into());
    m.insert("server".into(), v.add.into());
    m.insert("port".into(), v.port.get()?.into());
    m.insert("uuid".into(), v.id.into());
    m.insert("alterId".into(), v.aid.map_or(Some(0), Number::get)?.into());
    m.insert("cipher".into(), cipher.into());
    m.insert("network".into(), network.into());
    let mut opts = Mapping::new();
    match network {
        "tcp" if v.path.is_empty() && v.host.is_empty() => (),
        "ws" => {
            opts.insert("path".into(), if v.path.is_empty() { "/".into() } else { v.path.into() });
            if !v.host.is_empty() {
                let mut headers = Mapping::new();
                headers.insert("Host".into(), v.host.into());
                opts.insert("headers".into(), headers.into());
            }
        }
        "grpc" if v.host.is_empty() => { opts.insert("grpc-service-name".into(), v.path.into()); }
        "h2" if !v.host.is_empty() => {
            opts.insert("path".into(), v.path.into());
            opts.insert("host".into(), csv(&v.host)?);
        }
        _ => return None,
    }
    if !opts.is_empty() { m.insert(format!("{network}-opts").into(), Value::Mapping(opts)); }
    match v.tls.as_str() {
        "tls" => {
            m.insert("tls".into(), true.into());
            if !v.sni.is_empty() { m.insert("sni".into(), v.sni.into()); }
            if !v.fp.is_empty() { m.insert("client-fingerprint".into(), v.fp.into()); }
            if !v.alpn.is_empty() { m.insert("alpn".into(), csv(&v.alpn)?); }
        }
        "" | "none" if v.sni.is_empty() && v.fp.is_empty() && v.alpn.is_empty() => (),
        _ => return None,
    }
    Some(m)
}

fn csv(value: &str) -> Option<Value> {
    if value.split(',').any(|v| v.is_empty() || v.chars().any(|c| c.is_whitespace() || c.is_control())) { return None; }
    Some(Value::Sequence(value.split(',').map(Value::from).collect()))
}
