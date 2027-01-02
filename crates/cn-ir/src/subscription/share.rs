//! Strict share-link codecs. Treat the entire output (including names) as private.
//! Conversion performs a second, full IR comparison before publishing the file.
use super::{b64, decode64, decoded, Engine, Mapping, OutboundNode, Value};
use crate::model::{OutboundSettings as Node, TransportOpts as Transport};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::{collections::BTreeMap, fmt::Write};
use zeroize::Zeroizing;

const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
fn escape(text: &str) -> impl std::fmt::Display + '_ { utf8_percent_encode(text, ESCAPE) }

pub(super) fn parameters(query: &str) -> Option<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for item in query.split('&') {
        let (k, v) = item.split_once('=')?;
        let name = decoded(k)?;
        if name.is_empty() || result.insert(name, decoded(v)?).is_some() { return None; }
    }
    Some(result)
}

pub(super) fn ss_plugin(name: &str, options: &str, m: &mut Mapping) -> Option<()> {
    if !matches!(name, "obfs-local" | "simple-obfs") { return None; }
    let mut fields = Mapping::new();
    for option in options.split(';') {
        let (key, value) = option.split_once('=')?;
        let attr = match key {
            "obfs" if matches!(value, "http" | "tls") => "mode",
            "obfs-host" if !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '=' | '\\')) => "host",
            _ => return None,
        };
        if fields.insert(attr.into(), value.into()).is_some() { return None; }
    }
    if !fields.contains_key("mode") { return None; }
    m.insert("plugin".into(), "obfs".into());
    m.insert("plugin-opts".into(), Value::Mapping(fields));
    Some(())
}

pub(super) fn query(kind: &str, text: &str, m: &mut Mapping) -> Option<()> {
    let mut p = parameters(text)?;
    if kind == "ss" {
        if p.len() != 1 { return None; }
        let (plugin, options) = p.get("plugin")?.split_once(';')?;
        return ss_plugin(plugin, options, m);
    }
    if matches!(kind, "http" | "socks5" | "naive") {
        for (k, v) in p {
            match k.as_str() {
                "sni" if !v.is_empty() => { m.insert("sni".into(), v.into()); }
                "fp" if kind != "naive" && !v.is_empty() => { m.insert("client-fingerprint".into(), v.into()); }
                _ => return None,
            }
        }
        return Some(());
    }
    let transport = matches!(kind, "trojan" | "vless" | "vmess");
    if transport {
        let network = p.remove("type").unwrap_or_else(|| "tcp".into());
        match network.as_str() {
            "tcp" => (),
            "ws" | "xhttp" => {
                let mut opts = Mapping::new();
                if let Some(path) = p.remove("path") { opts.insert("path".into(), path.into()); }
                if let Some(host) = p.remove("host") {
                    if network == "ws" {
                        let mut headers = Mapping::new();
                        headers.insert("Host".into(), host.into());
                        opts.insert("headers".into(), headers.into());
                    } else { opts.insert("host".into(), host.into()); }
                }
                if network == "xhttp" {
                    if let Some(mode) = p.remove("mode") { opts.insert("mode".into(), mode.into()); }
                }
                m.insert(format!("{network}-opts").into(), opts.into());
            }
            "grpc" => {
                if p.remove("mode").is_some_and(|v| v != "gun") { return None; }
                let mut opts = Mapping::new();
                if let Some(service) = p.remove("serviceName") { opts.insert("grpc-service-name".into(), service.into()); }
                m.insert("grpc-opts".into(), opts.into());
            }
            _ => return None,
        }
        m.insert("network".into(), network.into());
    }
    match p.remove("security").as_deref() {
        Some("reality") if kind == "vless" => {
            let mut reality = Mapping::new();
            reality.insert("public-key".into(), p.remove("pbk").filter(|v| !v.is_empty())?.into());
            if let Some(sid) = p.remove("sid") { reality.insert("short-id".into(), sid.into()); }
            m.insert("reality-opts".into(), reality.into());
            m.insert("tls".into(), true.into());
        }
        Some("tls") => { m.insert("tls".into(), true.into()); }
        Some("none") if matches!(kind, "vmess" | "vless") => (),
        None => (),
        _ => return None,
    }
    for (key, value) in p {
        let field = match (key.as_str(), value.as_str()) {
            ("encryption", "none") if kind == "vless" => continue,
            ("allowInsecure" | "insecure" | "allow_insecure", "0" | "false") => continue,
            ("sni", _) => "sni",
            ("peer", _) if kind == "hysteria" => "sni",
            ("protocol", "udp") if kind == "hysteria" => continue,
            ("auth", _) if kind == "hysteria" => "auth-str",
            ("obfsParam", _) if kind == "hysteria" => "obfs",
            ("upmbps" | "downmbps", _) if kind == "hysteria" => {
                let rate = value.parse::<u32>().ok().filter(|n| *n > 0)?;
                m.insert(if key == "upmbps" { "up" } else { "down" }.into(), rate.into());
                continue;
            }
            ("fp", _) if transport => "client-fingerprint",
            ("flow", _) if kind == "vless" => "flow",
            ("obfs" | "obfs-password", _) if kind == "hysteria2" => &key,
            ("congestion_control", _) if matches!(kind, "tuic" | "juicity") => "congestion-controller",
            ("pinned_certchain_sha256", _) if kind == "juicity" => "pinned-certchain-sha256",
            ("udp_relay_mode", _) if kind == "tuic" => "udp-relay-mode",
            ("alpn", _) => {
                let items: Vec<_> = value.split(',').map(Value::from).collect();
                if value.split(',').any(str::is_empty) { return None; }
                m.insert("alpn".into(), Value::Sequence(items));
                continue;
            }
            _ => return None,
        };
        if value.is_empty() || m.insert(field.into(), value.into()).is_some() { return None; }
    }
    Some(())
}

pub(super) fn ssr(encoded: &str, index: usize) -> Option<Mapping> {
    let body = Zeroizing::new(decode64(encoded)?);
    let (base, query) = body.split_once("/?").unwrap_or((body.trim_end_matches('/'), ""));
    let mut parts = base.rsplitn(6, ':');
    let password = decode64(parts.next()?)?;
    let obfs = parts.next()?;
    let cipher = parts.next()?;
    let protocol = parts.next()?;
    let port = parts.next()?.parse::<u16>().ok()?;
    let server = parts.next()?;
    let mut m = Mapping::new();
    for (field, text) in [("type", "ssr"), ("server", server), ("protocol", protocol), ("cipher", cipher),
                          ("obfs", obfs), ("password", password.as_str())] {
        if text.is_empty() || text.chars().any(char::is_control) { return None; }
        m.insert(field.into(), text.into());
    }
    m.insert("port".into(), port.into());
    let mut name = format!("node-{}", index + 1);
    if !query.is_empty() {
        for (key, value) in parameters(query)? {
            let text = decode64(&value)?;
            if text.chars().any(char::is_control) { return None; }
            match key.as_str() {
                "remarks" => name = text,
                "obfsparam" => { m.insert("obfs-param".into(), text.into()); }
                "protoparam" => { m.insert("protocol-param".into(), text.into()); }
                _ => return None,
            }
        }
    }
    m.insert("name".into(), name.into());
    Some(m)
}

fn write_host(out: &mut String, host: &str) -> Option<()> {
    if host.contains(':') { write!(out, "[{host}]").ok() } else { out.push_str(host); Some(()) }
}

pub(crate) fn write_link(n: &OutboundNode, out: &mut String) -> Option<()> {
    if n.dialer_proxy.is_some() || n.tfo || n.mptcp || n.routing_mark.is_some() || n.interface_name.is_some()
        || n.tls.as_ref().is_some_and(|t| t.skip_cert_verify || t.ech_config.is_some()) { return None; }
    let tls = n.tls.as_ref().filter(|t| t.enabled);
    let mut options = Vec::new();
    let mut transport = None;
    let mut auth = Zeroizing::new(String::new());
    let encoding = b64::URL_SAFE_NO_PAD;
    let mut plugin_text = String::new();
    let (up, down);
    let scheme = match &n.settings {
        Node::Http { username, password } | Node::Socks { username, password, .. } => {
            if let Some(user) = username { write!(auth, "{}", escape(user)).ok()?; }
            if let Some(pass) = password { write!(auth, ":{}", escape(pass)).ok()?; }
            match n.settings {
                Node::Http { .. } => if tls.is_some() { "https" } else { "http" },
                Node::Socks { version: 4, .. } => "socks4",
                Node::Socks { version: 5, .. } => if tls.is_some() { "socks5+tls" } else { "socks5" },
                _ => return None,
            }
        }
        Node::NaiveProxy { username, password, .. } => {
            n.validate_naive().ok()?;
            write!(auth, "{}:{}", escape(username), escape(password)).ok()?;
            "naive+https"
        }
        Node::Mieru { username, password, port_range, transport, multiplexing, handshake_mode } => {
            crate::clash::validate_mieru(n, "link").ok()?;
            write!(out, "mierus://{}:{}@", escape(username), escape(password)).ok()?;
            write_host(out, &n.server)?;
            out.push_str("?port=");
            if port_range.is_empty() { write!(out, "{}", n.port).ok()?; } else { out.push_str(port_range); }
            write!(out, "&protocol={}", escape(transport)).ok()?;
            if let Some(v) = multiplexing { write!(out, "&multiplexing={}", escape(v)).ok()?; }
            if let Some(v) = handshake_mode { write!(out, "&handshake-mode={}", escape(v)).ok()?; }
            return write!(out, "#{}", escape(&n.name)).ok();
        }
        Node::WireGuard { private_key, peer_public_key, preshared_key, local_ipv4, local_ipv6, allowed_ips,
            mtu, keepalive_secs, reserved, amnezia: None } => {
            crate::wireguard::OutboundPeerConfig::try_from(n).ok()?;
            write!(out, "wireguard://{}@", escape(private_key)).ok()?;
            write_host(out, &n.server)?;
            write!(out, ":{}?publickey={}&address={}", n.port, escape(peer_public_key), escape(local_ipv4)).ok()?;
            if let Some(v) = local_ipv6 { write!(out, "%2C{}", escape(v)).ok()?; }
            write!(out, "&allowedips={}&mtu={mtu}&keepalive={keepalive_secs}&udp={}", escape(&allowed_ips.join(",")), n.udp).ok()?;
            if let Some(v) = preshared_key { write!(out, "&presharedkey={}", escape(v)).ok()?; }
            if let Some([a,b,c]) = reserved { write!(out, "&reserved={a}%2C{b}%2C{c}").ok()?; }
            return write!(out, "#{}", escape(&n.name)).ok();
        }
        Node::Socks4a { username } => {
            if let Some(user) = username { write!(auth, "{}", escape(user)).ok()?; }
            "socks4a"
        }
        Node::Shadowsocks { cipher, password, plugin, plugin_opts } => {
            if let Some(plugin) = plugin {
                if plugin != "obfs" || plugin_opts.keys().any(|k| !matches!(k.as_str(), "mode" | "host")) { return None; }
                let mode = plugin_opts.get("mode")?;
                if !matches!(mode.as_str(), "http" | "tls") { return None; }
                write!(plugin_text, "obfs-local;obfs={mode}").ok()?;
                if let Some(host) = plugin_opts.get("host") {
                    if host.contains([';', '=', '\\']) || host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) { return None; }
                    write!(plugin_text, ";obfs-host={host}").ok()?;
                }
                options.push(("plugin", plugin_text.as_str()));
            }
            if cipher.starts_with("2022-") { write!(auth, "{}:{}", escape(cipher), escape(password)).ok()?; }
            else { encoding.encode_string(Zeroizing::new(format!("{cipher}:{password}")).as_bytes(), &mut auth); }
            "ss"
        }
        Node::ShadowsocksR { cipher, password, protocol, protocol_param, obfs, obfs_param } => {
            let text = Zeroizing::new(format!("{}:{}:{protocol}:{cipher}:{obfs}:{}/?remarks={}&protoparam={}&obfsparam={}",
                n.server, n.port, encoding.encode(password), encoding.encode(&n.name), encoding.encode(protocol_param), encoding.encode(obfs_param)));
            out.push_str("ssr://");
            encoding.encode_string(text.as_bytes(), out);
            return Some(());
        }
        Node::Vmess { uuid, alter_id, cipher, transport: net } if super::vmess::cipher_supported(cipher) => {
            let mut data = serde_json::json!({"v":"2", "ps":n.name, "add":n.server, "port":n.port.to_string(),
                "id":uuid, "aid":alter_id.to_string(), "scy":cipher, "type":"none", "net":"tcp", "tls":""});
            if let Some(t) = tls {
                data["tls"] = "tls".into();
                if let Some(name) = &t.sni { data["sni"] = name.as_str().into(); }
                if let Some(fp) = &t.utls_fingerprint { data["fp"] = fp.as_str().into(); }
                if !t.alpn.is_empty() { data["alpn"] = t.alpn.join(",").into(); }
            }
            match net {
                Transport::Tcp => (),
                Transport::Ws { path, headers, .. } => {
                    data["net"] = "ws".into(); data["path"] = path.as_str().into();
                    if let Some(host) = headers.get("Host") { data["host"] = host.as_str().into(); }
                }
                Transport::Grpc { service_name: path } | Transport::GrpcPath { path } => {
                    data["net"] = "grpc".into(); data["path"] = path.as_str().into(); data["type"] = "gun".into();
                }
                Transport::H2 { path, hosts, method: None, headers } if headers.is_empty() && !hosts.is_empty() => {
                    data["net"] = "h2".into(); data["host"] = hosts.join(",").into(); data["path"] = path.as_str().into();
                }
                _ => return None,
            }
            out.push_str("vmess://");
            b64::STANDARD.encode_string(Zeroizing::new(data.to_string()).as_bytes(), out);
            return Some(());
        }
        Node::Vless { uuid, flow, transport: net, .. } => {
            write!(auth, "{}", escape(uuid)).ok()?;
            transport = Some(net);
            options.push(("encryption", "none"));
            if let Some(flow) = flow { options.push(("flow", flow)); }
            "vless"
        }
        Node::Trojan { password, transport: net } => {
            write!(auth, "{}", escape(password)).ok()?;
            transport = Some(net);
            "trojan"
        }
        Node::AnyTls { password, .. } => { write!(auth, "{}", escape(password)).ok()?; "anytls" }
        Node::Hysteria { auth_str, auth_base64: None, obfs, up_mbps, down_mbps, port_hopping: None, hop_interval_secs: None } => {
            up = up_mbps.to_string();
            down = down_mbps.to_string();
            options.push(("protocol", "udp"));
            if !auth_str.is_empty() { options.push(("auth", auth_str)); }
            if let Some(text) = obfs { options.push(("obfsParam", text)); }
            options.push(("upmbps", &up));
            options.push(("downmbps", &down));
            "hysteria"
        }
        Node::Hysteria2 { password, obfs_salamander, .. } => {
            write!(auth, "{}", escape(password)).ok()?;
            if let Some(obfs) = obfs_salamander { options.extend([("obfs", "salamander"), ("obfs-password", obfs.as_str())]); }
            "hysteria2"
        }
        Node::Tuic { uuid: Some(id), password: Some(pass), congestion_control, udp_relay_mode, .. } => {
            write!(auth, "{}:{}", escape(id), escape(pass)).ok()?;
            options.push(("congestion_control", congestion_control));
            options.push(("udp_relay_mode", udp_relay_mode));
            "tuic"
        }
        Node::Juicity { uuid, password, congestion_control, pinned_certchain_sha256 } => {
            write!(auth, "{}:{}", escape(uuid), escape(password)).ok()?;
            options.push(("congestion_control", congestion_control));
            if let Some(pin) = pinned_certchain_sha256 { options.push(("pinned_certchain_sha256", pin)); }
            "juicity"
        }
        _ => return None,
    };
    if let Some(net) = transport {
        match net {
            Transport::Tcp => (),
            Transport::Ws { path, headers, .. } => {
                options.push(("type", "ws")); options.push(("path", path));
                if let Some(host) = headers.get("Host") { options.push(("host", host)); }
            }
            Transport::Grpc { service_name: path } | Transport::GrpcPath { path } => {
                options.push(("type", "grpc")); options.push(("serviceName", path));
            }
            Transport::Xhttp { path, host, mode, download: None } => {
                options.push(("type", "xhttp")); options.push(("path", path)); options.push(("mode", mode));
                if let Some(host) = host { options.push(("host", host)); }
            }
            _ => return None,
        }
    }
    let alpn;
    if let Some(t) = tls {
        if let Some(r) = &t.reality {
            options.push(("security", "reality")); options.push(("pbk", &r.public_key));
            if !r.short_id.is_empty() { options.push(("sid", &r.short_id)); }
        } else if scheme == "vless" { options.push(("security", "tls")); }
        if let Some(sni) = &t.sni { options.push((if scheme == "hysteria" { "peer" } else { "sni" }, sni)); }
        if let Some(fp) = &t.utls_fingerprint { options.push(("fp", fp)); }
        if !t.alpn.is_empty() { alpn = t.alpn.join(","); options.push(("alpn", &alpn)); }
    }
    write!(out, "{scheme}://").ok()?;
    if !auth.is_empty() { out.push_str(&auth); out.push('@'); }
    write_host(out, &n.server)?;
    write!(out, ":{}", n.port).ok()?;
    if scheme == "ss" && !options.is_empty() { out.push('/'); }
    for (i, (key, value)) in options.into_iter().enumerate() {
        write!(out, "{}{key}={}", if i == 0 { '?' } else { '&' }, escape(value)).ok()?;
    }
    write!(out, "#{}", escape(&n.name)).ok()
}
