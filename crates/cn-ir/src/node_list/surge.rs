//! Surge [Proxy] lines only. Never synthesize a group, policy, resolver or fallback.
use crate::model::{OutboundNode, OutboundSettings as Node, TransportOpts};
use std::fmt::Write;

fn value(out: &mut String, key: &str, text: &str) -> Option<()> {
    if text.is_empty() || text.contains(['"', '\\']) || text.chars().any(char::is_control) { return None; }
    write!(out, ", {key}=\"{text}\"").ok()
}

fn stream(out: &mut String, transport: &TransportOpts) -> Option<()> {
    match transport {
        TransportOpts::Tcp => (),
        TransportOpts::Ws { path, headers, max_early_data: 0, early_data_header_name: None } => {
            out.push_str(", ws=true");
            value(out, "ws-path", path)?;
            if !headers.is_empty() {
                out.push_str(", ws-headers=\"");
                for (i, (k, v)) in headers.iter().enumerate() {
                    if k.is_empty() || k.contains(':') || k.chars().chain(v.chars()).any(|c| c.is_control() || matches!(c, '|' | '"' | '\\')) { return None; }
                    if i != 0 { out.push('|'); }
                    write!(out, "{k}:{v}").ok()?;
                }
                out.push('"');
            }
        }
        _ => return None,
    }
    Some(())
}

pub(super) fn write_node(n: &OutboundNode, out: &mut String) -> Option<()> {
    let protocol = match &n.settings {
        Node::Http { .. } => if n.tls.is_some() { "https" } else { "http" },
        Node::Socks { version: 5, .. } if n.tls.is_none() => "socks5",
        Node::Shadowsocks { .. } => "ss",
        Node::Snell { .. } => "snell",
        Node::Vmess { .. } => "vmess",
        Node::Trojan { .. } => "trojan",
        Node::Tuic { version: 5, .. } => "tuic-v5",
        Node::Hysteria2 { .. } => "hysteria2",
        _ => return None,
    };
    if n.name.trim() != n.name || n.name.is_empty() || n.name.contains([',', '=', ';', '#', '"', '\'', '{', '}', '\\'])
        || n.name.contains("//") || n.server.contains([',', '=', '#', ';', '/', '"', '@', '\\'])
        || n.name.chars().chain(n.server.chars()).any(char::is_control) || n.server.chars().any(char::is_whitespace)
        || n.interface_name.is_some() || n.routing_mark.is_some() || n.mptcp { return None; }
    write!(out, "{} = {protocol}, {}, {}", n.name, n.server, n.port).ok()?;
    match &n.settings {
        Node::Http { username, password } | Node::Socks { username, password, .. } => match (username, password) {
            (Some(user), Some(pass)) => { value(out, "username", user)?; value(out, "password", pass)?; }
            (None, None) => (),
            _ => return None,
        },
        Node::Shadowsocks { cipher, password, plugin, plugin_opts } => {
            value(out, "encrypt-method", cipher)?;
            value(out, "password", password)?;
            if let Some(plugin) = plugin {
                if plugin != "obfs" { return None; }
                value(out, "obfs", plugin_opts.get("mode")?)?;
                if let Some(host) = plugin_opts.get("host") { value(out, "obfs-host", host)?; }
            }
        }
        Node::Snell { psk, version, obfs, obfs_host, quic: false, reuse: false } => {
            value(out, "psk", psk)?;
            write!(out, ", version={version}").ok()?;
            if let Some(mode) = obfs { value(out, "obfs", mode)?; }
            if let Some(host) = obfs_host { value(out, "obfs-host", host)?; }
        }
        Node::Vmess { uuid, alter_id: 0, cipher, transport } => {
            value(out, "username", uuid)?;
            value(out, "encrypt-method", cipher)?;
            out.push_str(", vmess-aead=true");
            if n.tls.is_some() { out.push_str(", tls=true"); }
            stream(out, transport)?;
        }
        Node::Trojan { password, transport } => {
            value(out, "password", password)?;
            stream(out, transport)?;
        }
        Node::Tuic { uuid: Some(uuid), password: Some(password), .. } => {
            value(out, "uuid", uuid)?;
            value(out, "password", password)?;
        }
        Node::Hysteria2 { password, down_mbps, port_hopping, hop_interval_secs, .. } => {
            value(out, "password", password)?;
            if let Some(rate) = down_mbps { write!(out, ", download-bandwidth={rate}").ok()?; }
            if let Some(ports) = port_hopping {
                value(out, "port-hopping", ports)?;
                write!(out, ", hop-interval={hop_interval_secs}").ok()?;
            }
        }
        _ => return None,
    }
    if let Some(tls) = &n.tls {
        if !tls.enabled || tls.skip_cert_verify || tls.reality.is_some() || tls.ech_config.is_some() || tls.utls_fingerprint.is_some() { return None; }
        if let Some(sni) = &tls.sni { value(out, "sni", sni)?; }
        if !tls.alpn.is_empty() {
            if protocol != "tuic-v5" { return None; }
            value(out, "alpn", &tls.alpn.join("|"))?;
        }
    }
    if let Some(via) = &n.dialer_proxy { value(out, "underlying-proxy", via)?; }
    if n.tfo { out.push_str(", tfo=true"); }
    if matches!(protocol, "socks5" | "ss" | "snell" | "vmess" | "trojan") {
        write!(out, ", udp-relay={}", n.udp).ok()?;
    }
    Some(())
}
