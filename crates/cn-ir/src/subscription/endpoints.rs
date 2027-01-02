//! Endpoint-specific link grammars. No live lookup, system route or inferred
//! WireGuard allowed network is part of a conversion.
use super::{decoded, share::parameters, Mapping, Value};
use url::Url;

pub(super) fn mieru(url: &Url, m: &mut Mapping) -> Option<()> {
    if url.port().is_some() { return None; }
    let mut params = parameters(url.query()?)?;
    let port = params.remove("port")?;
    let transport = params.remove("protocol").or_else(|| params.remove("transport"))?;
    if !transport.eq_ignore_ascii_case("tcp") { return None; }
    m.insert("transport".into(), "TCP".into());
    if port.contains('-') { m.insert("port-range".into(), port.into()); }
    else { m.insert("port".into(), port.parse::<u16>().ok()?.into()); }
    if let Some(profile) = params.remove("profile") {
        if profile.is_empty() || url.fragment().is_some() { return None; }
        m.insert("name".into(), profile.into());
    }
    for name in ["multiplexing", "handshake-mode"] {
        if let Some(value) = params.remove(name) { m.insert(name.into(), value.into()); }
    }
    m.insert("username".into(), decoded(url.username())?.into());
    m.insert("password".into(), decoded(url.password()?)?.into());
    params.is_empty().then_some(())
}

pub(super) fn wireguard(url: &Url, m: &mut Mapping) -> Option<()> {
    if url.password().is_some() { return None; }
    if !url.username().is_empty() { m.insert("private-key".into(), decoded(url.username())?.into()); }
    m.insert("port".into(), url.port().unwrap_or(51820).into());
    for (key, value) in parameters(url.query()?)? {
        let insert = |m: &mut Mapping, k: &str, v: Value| m.insert(k.into(), v).is_none().then_some(());
        match key.to_ascii_lowercase().as_str() {
            "publickey" | "public-key" => insert(m, "public-key", value.into())?,
            "privatekey" | "private-key" => insert(m, "private-key", value.into())?,
            "presharedkey" | "pre-shared-key" => insert(m, "pre-shared-key", value.into())?,
            "mtu" => insert(m, "mtu", value.parse::<u16>().ok()?.into())?,
            "keepalive" | "persistent-keepalive" => insert(m, "persistent-keepalive", value.parse::<u16>().ok()?.into())?,
            "udp" => insert(m, "udp", match value.as_str() { "1" | "true" => true, "0" | "false" => false, _ => return None }.into())?,
            "reserved" => {
                let bytes = value.split(',').map(|s| s.parse::<u8>().ok().map(Value::from)).collect::<Option<Vec<_>>>()?;
                if bytes.len() != 3 { return None; }
                insert(m, "reserved", Value::Sequence(bytes))?;
            }
            "address" => for local in value.split(',') {
                insert(m, if local.contains(':') { "ipv6" } else { "ip" }, local.into())?;
            },
            "ip" | "ipv4" => insert(m, "ip", value.into())?,
            "ipv6" => insert(m, "ipv6", value.into())?,
            "allowedips" | "allowed-ips" => insert(m, "allowed-ips", Value::Sequence(value.split(',').map(Value::from).collect()))?,
            _ => return None,
        }
    }
    Some(())
}
