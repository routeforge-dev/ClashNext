//! Offline, atomic node-list import. No URL is fetched and no routing policy is synthesized.
use crate::clash::{share_node, ImportError};
use crate::model::OutboundNode;
use base64::{engine::general_purpose as b64, Engine};
use percent_encoding::percent_decode_str;
use serde_yaml::{Mapping, Value};
use url::{Host, Url};

const LIMIT: usize = 4 * 1024 * 1024;

mod endpoints;
pub(crate) mod share;
mod ssd;
mod vmess;

fn decode64(s: &str) -> Option<String> {
    [
        &b64::STANDARD,
        &b64::URL_SAFE,
        &b64::STANDARD_NO_PAD,
        &b64::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(s).ok())
    .and_then(|bytes| String::from_utf8(bytes).ok())
}

fn decoded(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%'
            && !bytes
                .get(i + 1..i + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        {
            return None;
        }
    }
    let text = percent_decode_str(s).decode_utf8().ok()?;
    (!text.chars().any(char::is_control)).then(|| text.into_owned())
}

fn link(line: &str, index: usize, converting: bool) -> Option<Mapping> {
    if line.len() > 16384
        || line
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    if let Some(data) = line.strip_prefix("ssr://") { return share::ssr(data, index); }
    // Legacy Shadowsocks encodes method:password@host:port as one field.
    if let Some(data) = line.strip_prefix("ss://").filter(|s| !s.split('#').next().unwrap_or("").contains('@')) {
        let (data, fragment) = data.split_once('#').map_or((data, ""), |(body, _)| (body, &data[body.len()..]));
        let text = zeroize::Zeroizing::new(decode64(data)?);
        let (login, host) = text.rsplit_once('@')?;
        if !login.contains(':') || host.contains(['#', '?', '/']) { return None; }
        let encoded = b64::URL_SAFE_NO_PAD.encode(login);
        return link(&format!("ss://{encoded}@{host}{fragment}"), index, converting);
    }
    if let Some(data) = line.strip_prefix("vmess://").filter(|s| !s.contains('@')) {
        return vmess::parse(data, index, converting);
    }
    let url = Url::parse(line).ok()?;
    if !matches!(url.path(), "" | "/")
        || (matches!(url.scheme(), "socks5" | "socks" | "http") && url.query().is_some())
    {
        return None;
    }
    let kind = match url.scheme() {
        "ss" | "trojan" | "socks4" | "socks4a" | "socks5" | "juicity" | "vless" | "vmess" | "hysteria2" | "tuic" | "anytls" => {
            url.scheme()
        }
        "socks" | "socks5+tls" => "socks5",
        "naive+https" => "naive",
        "mierus" => "mieru",
        "wg" | "wireguard" => "wireguard",
        "hysteria" => "hysteria",
        "hy2" => "hysteria2",
        "http" | "https" => "http",
        _ => return None,
    };
    let host = match url.host()? {
        Host::Domain(d) => d.to_owned(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    let name = match url.fragment() {
        Some(raw) => decoded(raw)?,
        None => format!("node-{}", index + 1),
    };
    let mut m = Mapping::new();
    m.insert("name".into(), name.into());
    m.insert("type".into(), kind.into());
    m.insert("server".into(), host.into());
    if kind == "mieru" { endpoints::mieru(&url, &mut m)?; return Some(m); }
    if kind == "wireguard" { endpoints::wireguard(&url, &mut m)?; return Some(m); }
    let port = match url.scheme() {
        "naive+https" | "socks5+tls" => url.port().unwrap_or(443),
        _ => url.port_or_known_default()?,
    };
    m.insert("port".into(), port.into());
    if matches!(url.scheme(), "https" | "socks5+tls") { m.insert("tls".into(), true.into()); }
    if let Some(query) = url.query().filter(|s| !s.is_empty()) { share::query(kind, query, &mut m)?; }
    let mut put = |k: &str, v: Value| { m.insert(Value::from(k), v); };
    let user = decoded(url.username())?;
    let pass = url.password().map(decoded);
    match kind {
        "socks5" if url.scheme() == "socks" && !user.is_empty() => {
            if pass.is_some() { return None; }
            let auth = zeroize::Zeroizing::new(decode64(&user)?);
            let (username, password) = auth.split_once(':')?;
            if username.is_empty() || password.is_empty() || auth.chars().any(char::is_control) { return None; }
            put("username", username.into());
            put("password", password.into());
        }
        "ss" => {
            let (cipher, password) = match pass {
                Some(password) => (user, password?),
                None => {
                    let data = decode64(&user)?;
                    let (c, p) = data.split_once(':')?;
                    (c.to_owned(), p.to_owned())
                }
            };
            if cipher.is_empty() || password.is_empty() {
                return None;
            }
            put("cipher", cipher.into());
            put("password", password.into());
        }
        "hysteria" => {
            if !user.is_empty() || pass.is_some() { return None; }
        }
        "vmess" | "vless" | "tuic" => {
            if kind == "tuic" {
                put("password", pass??.into());
            } else if pass.is_some() {
                return None;
            }
            put("uuid", user.into());
        }
        "trojan" | "hysteria2" | "anytls" => {
            if pass.is_some() || user.is_empty() {
                return None;
            }
            put("password", user.into());
        }
        "juicity" => {
            let password = pass??;
            if password.is_empty() {
                return None;
            }
            put("uuid", user.into());
            put("password", password.into());
        }
        _ => {
            if !user.is_empty() {
                put("username", user.into());
            }
            if let Some(p) = pass {
                put("password", p?.into());
            }
        }
    }
    Some(m)
}

/// Imports literal share links or a Base64-wrapped newline-delimited UTF-8 list.
pub fn import_subscription(input: &str) -> Result<Vec<OutboundNode>, ImportError> {
    parse_links(input, false)
}

pub(crate) fn parse_links(input: &str, converting: bool) -> Result<Vec<OutboundNode>, ImportError> {
    parse_located(input, converting, None)
}

pub(crate) fn parse_located(input: &str, converting: bool, mut lines: Option<&mut Vec<usize>>) -> Result<Vec<OutboundNode>, ImportError> {
    let invalid = |reason| ImportError {
        path: "subscription".into(),
        reason,
    };
    if input.len() > LIMIT {
        return Err(invalid("subscription too large"));
    }
    let decoded_list;
    let list = if input.contains("://") {
        // Conversion errors refer to physical source lines, including leading blanks.
        // Preserve generated provider names for existing cached subscriptions.
        if converting { input } else { input.trim() }
    } else {
        let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        decoded_list = decode64(&compact).ok_or_else(|| invalid("invalid Base64 or UTF-8"))?;
        &decoded_list
    };
    let mut nodes = Vec::new();
    let mut names = std::collections::HashSet::new();
    let mut batch = Vec::new();
    let mut budget = LIMIT;
    for (i, raw) in list.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let bad_line = || ImportError {
            path: format!("subscription line {}", i + 1),
            reason: "invalid or unsupported share link",
        };
        if let Some(encoded) = line.strip_prefix("ssd://") {
            ssd::expand(encoded, i + 1, &mut batch, &mut budget).ok_or_else(bad_line)?;
        } else {
            batch.push(link(line, i, converting).ok_or_else(bad_line)?);
        }
        for fields in batch.drain(..) {
            let node = share_node(fields).map_err(|_| bad_line())?;
            if matches!(node.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP") || !names.insert(node.name.clone()) {
                return Err(bad_line());
            }
            if matches!(node.settings, crate::model::OutboundSettings::WireGuard { .. }) {
                crate::wireguard::OutboundPeerConfig::try_from(&node).map_err(|_| bad_line())?;
            }
            nodes.push(node);
        }
        if let Some(rows) = &mut lines { rows.resize(nodes.len(), i + 1); }
    }
    if nodes.is_empty() {
        return Err(invalid("empty node list"));
    }
    Ok(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OutboundSettings;

    #[test]
    fn raw_and_wrapped_lists_are_equivalent() {
        let credentials = b64::URL_SAFE_NO_PAD.encode("aes-128-gcm:test:fixture");
        let list = format!("ss://{credentials}@[2001:db8::1]:443#East%20One\r\nhttps://u:p%40ss@host.example#Secure\r\n");
        let nodes = import_subscription(&list).unwrap();
        assert_eq!(
            nodes,
            import_subscription(&b64::STANDARD.encode(&list)).unwrap()
        );
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "East One");
        assert_eq!(nodes[0].server, "2001:db8::1");
        assert!(
            matches!(&nodes[0].settings, OutboundSettings::Shadowsocks {password, ..} if password == "test:fixture")
        );
        assert!(nodes[1].tls.as_ref().unwrap().enabled);
        assert_eq!(nodes[1].port, 443);
    }

    #[test]
    fn share_links_round_trip_without_credential_or_transport_loss() {
        use crate::node_list::{Conversion, Target};
        let legacy = b64::STANDARD.encode("aes-128-gcm:test:@value@[2001:db8::1]:443");
        let ssr = b64::URL_SAFE_NO_PAD.encode("ssr.test:8388:origin:aes-128-cfb:plain:dGVzdA/?remarks=c3Ny");
        let list = format!("ss://{legacy}#East%20One\nssr://{ssr}\n\
            socks4a://guest@s.test:1080#A\nsocks5://user:fixture%40%23%2F@s.test:1080#B\n\
            https://user:pass@web.test#C\nanytls://fixture@tls.test:443?sni=cert.test#D\n\
            vless://aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@host.test:443?type=ws&host=ws.test&path=%2Fx%3Fa%3D1%2Bb&security=tls&sni=s.test&alpn=h2%2Chttp%2F1.1#E\n\
            trojan://pass@secure.test:443?type=grpc&serviceName=fixture%2Bservice#F\n\
            hysteria2://pass@hy.test:443?obfs=salamander&obfs-password=test%2Btest#G\n\
            tuic://aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa:pass@tuic.test:443?congestion_control=bbr&udp_relay_mode=native#H\n\
            vmess://aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@vm.test:443?type=ws&path=%2Fx&security=tls#I");
        for (i, line) in list.lines().enumerate() {
            let result = Conversion::new(None, None, false).unwrap()
                .add(crate::model::ProxyProviderFormat::UriList, line)
                .and_then(|job| job.finish(Target::UriList, false))
                .unwrap_or_else(|e| panic!("case {i}: {e}"));
            assert_eq!(result.nodes, 1);
            assert!(import_subscription(&result.document).unwrap() == import_subscription(line).unwrap());
        }
        let nodes = import_subscription(&list).unwrap();
        assert!(matches!(&nodes[6].settings, OutboundSettings::Vless {
            transport: crate::model::TransportOpts::Ws { path, headers, .. }, ..
        } if path == "/x?a=1+b" && headers.get("Host").is_some_and(|v| v == "ws.test")));
        assert!(matches!(&nodes[0].settings, OutboundSettings::Shadowsocks { password, .. } if password == "test:@value"));
    }

    #[test]
    fn ssd_preserves_defaults_overrides_plugin_and_physical_lines() {
        use crate::{model::ProxyProviderFormat::UriList, node_list::{Conversion, Error, Source, SourceLine, Target}};
        let payload = r#"{"airport":"Example","port":443,"encryption":"aes-128-gcm","password":"a:b@/", "servers":[
            {"remarks":"East","server":"2001:db8::1"},
            {"remarks":"West","server":"edge.test","port":"8443","password":"override","plugin":"simple-obfs","plugin_options":"obfs=tls;obfs-host=site.test"}]}"#;
        let list = format!("\nssd://{}\n\nanytls://fixture@tls.test:443#Secure", b64::URL_SAFE_NO_PAD.encode(payload));
        let expected = import_subscription(&list).unwrap();
        assert_eq!(expected.len(), 3);
        assert!(matches!(&expected[0].settings, OutboundSettings::Shadowsocks {password, ..} if password == "a:b@/"));
        assert!(matches!(&expected[1].settings, OutboundSettings::Shadowsocks {password, plugin_opts, ..}
            if password == "override" && plugin_opts["host"] == "site.test" && expected[1].port == 8443));
        let converted = Conversion::new(None, None, false).unwrap().add_source(Source::Auto, &list).unwrap().finish(Target::UriList, false).unwrap();
        assert!(converted.document.contains("/?plugin=obfs-local%3Bobfs%3Dtls"));
        assert!(import_subscription(&converted.document).unwrap() == expected);
        let wrapped = b64::STANDARD.encode(&list);
        let rejected = Conversion::new(Some("Secure"), None, false).unwrap().add(UriList, &wrapped).unwrap().finish(Target::Loon, false);
        assert!(matches!(rejected, Err(Error::Unsupported {input:1, node:3, location:SourceLine(Some(4))})));
    }

    #[test]
    fn invalid_ssd_member_or_plugin_rejects_the_entire_input_privately() {
        for field in [r#""port":0"#, r#""server":"unexpected.test"#, r#""extra":"ignored"#,
            r#""plugin":"unknown"#, r#""plugin":"simple-obfs","plugin_options":"obfs=tls;obfs=http"#] {
            let body = format!(r#"{{"port":443,"encryption":"aes-128-gcm","password":"fixture-secret","servers":[{{"server":"a.test"}},{{"server":"b.test",{field}}}]}}"#);
            let error = import_subscription(&format!("http://local.test\nssd://{}", b64::STANDARD.encode(body))).unwrap_err();
            assert_eq!(error.path, "subscription line 2");
            assert!(!error.to_string().contains("fixture-secret"));
        }
        for query in ["plugin=other", "plugin=obfs-local%3Bobfs%3Dhttp&plugin=x", "plugin=obfs-local%3Bobfs%3Dtls%3Bunknown%3D1", "security=tls"] {
            assert!(import_subscription(&format!("ss://aes-128-gcm:fixture@host.test:443/?{query}")).is_err());
        }
    }

    #[test]
    fn vmess_v2_and_hysteria_preserve_transport_auth_and_verified_tls() {
        use crate::{model::ProxyProviderFormat::UriList, node_list::{Conversion, Target}};
        let id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        for (net, host, path) in [("grpc", "", "svc-name"), ("grpc", "", "/service/path"),
            ("h2", "first.test,second.test", "/p"), ("ws", "host.test", "/endpoint")] {
            let json = serde_json::json!({"v":2,"add":"node.test","port":"443","id":id,"aid":0,
                "scy":"aes-128-gcm","net":net,"host":host,"path":path,"tls":"tls","sni":"cert.test","fp":"chrome","alpn":"h2,http/1.1"});
            let line = format!("vmess://{}", b64::STANDARD.encode(json.to_string()));
            let rendered = Conversion::new(None, None, false).unwrap().add(UriList, &line).unwrap().finish(Target::UriList, false).unwrap();
            let nodes = import_subscription(&rendered.document).unwrap();
            let tls = nodes[0].tls.as_ref().unwrap();
            assert!(tls.enabled && !tls.skip_cert_verify && tls.alpn == ["h2", "http/1.1"] && tls.utls_fingerprint.as_deref() == Some("chrome"));
            assert!(matches!(&nodes[0].settings, OutboundSettings::Vmess { cipher, .. } if cipher == "aes-128-gcm"));
            assert!(nodes == import_subscription(&line).unwrap());
        }
        let line = "hysteria://hy.test:8443?protocol=udp&auth=fixture%2B%40%3A&peer=cert.test&upmbps=12&downmbps=99&alpn=h3#edge";
        let rendered = Conversion::new(None, None, false).unwrap().add(UriList, line).unwrap().finish(Target::UriList, false).unwrap();
        let nodes = import_subscription(&rendered.document).unwrap();
        assert!(matches!(&nodes[0].settings, OutboundSettings::Hysteria {auth_str, up_mbps:12, down_mbps:99, ..} if auth_str == "fixture+@:"));
        assert_eq!(nodes[0].tls.as_ref().unwrap().sni.as_deref(), Some("cert.test"));
        for fields in [r#""net":"grpc","type":"multi""#, r#""net":"tcp","tls":"tls","tls":"none""#,
            r#""net":"tcp","fp":"chrome""#, r#""net":"tcp","tls":"tls","alpn":"h2,""#] {
            let data = format!(r#"{{"add":"node.test","id":"{id}","port":"443",{fields}}}"#);
            let line = format!("vmess://{}", b64::STANDARD.encode(data));
            assert!(Conversion::new(None,None,false).unwrap().add(UriList, &line).is_err());
        }
        for field in ["protocol=faketcp", "insecure=true", "peer=one.test&sni=two.test", "auth=x&auth=y", "downmbps=0"] {
            assert!(import_subscription(&format!("hysteria://hy.test:443?{field}")).is_err());
        }
    }

    #[test]
    fn endpoint_share_families_round_trip_without_relaxing_identity_or_peer_scope() {
        use crate::{model::ProxyProviderFormat::UriList, node_list::{Conversion, Target}};
        let key = |byte| b64::STANDARD.encode([byte; 32]).replace('=', "%3D");
        let peer = format!("wg://{}@[2001:db8::5]:51820?publickey={}&presharedkey={}&address=10.12.0.2%2F32%2Cfd00%3A%3A2%2F128&allowedips=192.0.2.0%2F24&reserved=1%2C2%2C3&keepalive=20&mtu=1320&udp=true#Peer", key(1u8),key(2),key(3));
        let basic = b64::URL_SAFE_NO_PAD.encode("user:p:ss@");
        let list = format!("socks://{basic}@host.test:1080#basic\nsocks5+tls://u:p@host.test:443?sni=alt.test#tls\nnaive+https://reader:p%40ss@edge.test#secure\nmierus://u:p%40ss@host.test?protocol=TCP&port=1000-1200&multiplexing=MULTIPLEXING_LOW#range\n{peer}");
        let doc = Conversion::new(None,None,false).unwrap().add(UriList, &list).unwrap().finish(Target::UriList, false).unwrap();
        let nodes = import_subscription(&doc.document).unwrap();
        assert!(nodes == import_subscription(&list).unwrap());
        assert!(matches!(&nodes[0].settings, OutboundSettings::Socks { password:Some(v), .. } if v == "p:ss@"));
        assert_eq!(nodes[1].tls.as_ref().unwrap().sni.as_deref(), Some("alt.test"));
        assert!(nodes[2].validate_naive().is_ok());
        assert!(matches!(&nodes[3].settings, OutboundSettings::Mieru { port_range, .. } if port_range == "1000-1200"));
        let wg = crate::wireguard::OutboundPeerConfig::try_from(&nodes[4]).unwrap();
        assert_eq!(wg.allowed_ips, vec!["192.0.2.0/24".parse::<ipnet::IpNet>().unwrap()]);
        assert_eq!(wg.reserved, Some([1,2,3]));
        for item in [peer.replace("&allowedips=192.0.2.0%2F24", ""), peer.replace("publickey=", "publickey=bad&public-key="),
            peer.replace("reserved=1", "reserved=256"), "naive+quic://u:p@host.test".into(),
            "naive+https://u:p@host.test?insecure=1".into(), "socks5+tls://a:b@host.test?insecure=1".into(),
            "mierus://u:p@host.test?protocol=UDP&port=443".into(), "mierus://u:p@host.test?protocol=TCP&port=1&port=2".into()] {
            let result = import_subscription(&format!("http://valid.test#A\n{item}"));
            assert!(matches!(result, Err(e) if e.path == "subscription line 2" && !e.to_string().contains("host.test")));
        }
    }

    #[test]
    fn rejects_duplicate_malformed_or_inapplicable_share_fields() {
        for bad in ["type=ws&type=tcp", "type=ws&path=%ZZ", "type=ws&path=%FF", "type=tcp&path=%2Fx",
                    "type=grpc&mode=multi", "security=none", "allowInsecure=1", "sni=a&%73ni=b"] {
            assert!(import_subscription(&format!("trojan://private@invalid.test:443?{bad}#n")).is_err());
        }
    }

    #[test]
    fn invalid_link_fails_the_whole_list_without_echoing_credentials() {
        for line in [
            "trojan://fixture-secret@host:443?unrecognized=1",
            "http://fixture-secret@host/path",
            "socks5://host:1080#%ZZ",
            "ss://fixture-secret@host:443",
        ] {
            let err = import_subscription(&format!("socks5://host:1080\n{line}")).unwrap_err();
            assert_eq!(err.path, "subscription line 2");
            assert!(!err.to_string().contains("fixture-secret"));
        }
        assert!(import_subscription("trojan://p@host:443#DIRECT").is_err());
        assert!(import_subscription("http://a#dup\nhttp://b#dup").is_err());
    }
}
