use crate::model::*;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_yaml::{Mapping, Value};
use std::collections::{BTreeMap, HashMap};
use thiserror::Error;

#[derive(Debug, Error)]
#[error("{path}: {reason}")]
pub struct ImportError {
    pub path: String,
    pub reason: &'static str,
}

type Result<T> = std::result::Result<T, ImportError>;

fn error(path: impl Into<String>, reason: &'static str) -> ImportError {
    ImportError {
        path: path.into(),
        reason,
    }
}

struct Fields {
    path: String,
    map: Mapping,
}

impl Fields {
    fn optional<T: DeserializeOwned>(&mut self, key: &str) -> Result<Option<T>> {
        self.map
            .remove(&Value::String(key.into()))
            .map(|v| {
                serde_yaml::from_value(v)
                    .map_err(|_| error(format!("{}.{key}", self.path), "invalid value"))
            })
            .transpose()
    }

    fn required<T: DeserializeOwned>(&mut self, key: &str) -> Result<T> {
        self.optional(key)?
            .ok_or_else(|| error(format!("{}.{key}", self.path), "missing field"))
    }

    fn text(&mut self, key: &str) -> Result<String> {
        let value: String = self.required(key)?;
        if value.trim().is_empty() {
            return Err(error(format!("{}.{key}", self.path), "must not be blank"));
        }
        Ok(value)
    }

    fn finish(&self) -> Result<()> {
        if self.map.is_empty() {
            Ok(())
        } else {
            Err(error(&self.path, "contains unsupported options"))
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Ws {
    path: Option<String>,
    headers: std::collections::BTreeMap<String, String>,
    max_early_data: u32,
    early_data_header_name: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Grpc {
    grpc_service_name: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct H2 {
    host: Vec<String>,
    path: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Xhttp {
    path: Option<String>,
    host: Option<String>,
    mode: Option<String>,
    download_settings: Option<Mapping>,
}

fn xhttp_download(map: Mapping, prefix: &str) -> Result<XhttpDownloadOpts> {
    let mut f = Fields {
        path: format!("{prefix}.xhttp-opts.download-settings"),
        map,
    };
    let opts = XhttpDownloadOpts {
        server: f.optional("server")?,
        port: f.optional("port")?,
        tls: f.optional("tls")?,
        sni: f.optional("servername")?,
        alpn: f.optional("alpn")?,
        skip_cert_verify: f.optional("skip-cert-verify")?,
        reality: f.optional::<Reality>("reality-opts")?.map(|r| RealityOpts {
            public_key: r.public_key,
            short_id: r.short_id,
            spider_x: None,
        }),
        host: f.optional("host")?,
        path: f.optional("path")?,
        headers: f.optional("headers")?.unwrap_or_default(),
    };
    f.finish()?;
    Ok(opts)
}

pub(crate) fn has_mihomo_ws_early_data_query(path: &str) -> bool {
    let Some((_, query)) = path.split('#').next().and_then(|path| path.split_once('?')) else {
        return false;
    };
    query
        .split('&')
        .filter(|pair| !pair.contains(';'))
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .find(|(key, _)| percent_encoding::percent_decode_str(key).eq(b"ed".iter().copied()))
        .is_some_and(|(_, value)| {
            !value.contains('+')
                && percent_encoding::percent_decode_str(value)
                    .decode_utf8()
                    .is_ok_and(|value| value.parse::<i64>().is_ok())
        })
}

fn transport(f: &mut Fields) -> Result<TransportOpts> {
    match f.optional::<String>("network")?.as_deref().unwrap_or("tcp") {
        "tcp" => Ok(TransportOpts::Tcp),
        "ws" => {
            let ws: Ws = f.optional("ws-opts")?.unwrap_or_default();
            let path = ws.path.unwrap_or_else(|| "/".into());
            if has_mihomo_ws_early_data_query(&path) {
                return Err(error(
                    format!("{}.ws-opts.path", f.path),
                    "use explicit WebSocket early data options instead of the ed query",
                ));
            }
            Ok(TransportOpts::Ws {
                path,
                headers: ws.headers,
                max_early_data: ws.max_early_data,
                early_data_header_name: ws.early_data_header_name,
            })
        }
        "xhttp" => {
            let xhttp: Xhttp = f.optional("xhttp-opts")?.unwrap_or_default();
            let mode = xhttp
                .mode
                .filter(|mode| !mode.is_empty())
                .unwrap_or_else(|| "auto".into());
            if !matches!(
                mode.as_str(),
                "auto" | "stream-one" | "stream-up" | "packet-up"
            ) {
                return Err(error(
                    format!("{}.xhttp-opts.mode", f.path),
                    "unsupported XHTTP mode",
                ));
            }
            let download = xhttp
                .download_settings
                .map(|map| xhttp_download(map, &f.path).map(Box::new))
                .transpose()?;
            if download.is_some() && mode == "stream-one" {
                return Err(error(
                    format!("{}.xhttp-opts.download-settings", f.path),
                    "stream-one does not have a separate download request",
                ));
            }
            Ok(TransportOpts::Xhttp {
                path: xhttp.path.unwrap_or_else(|| "/".into()),
                host: xhttp.host,
                mode,
                download,
            })
        }
        "h2" => {
            let h2: H2 = f.optional("h2-opts")?.unwrap_or_default();
            Ok(TransportOpts::H2 {
                path: h2
                    .path
                    .filter(|path| !path.is_empty())
                    .unwrap_or_else(|| "/".into()),
                hosts: if h2.host.is_empty() {
                    vec!["www.example.com".into()]
                } else {
                    h2.host
                },
                method: None,
                headers: Default::default(),
            })
        }
        "grpc" => {
            let grpc: Grpc = f.optional("grpc-opts")?.unwrap_or_default();
            if grpc.grpc_service_name.starts_with('/') {
                return Ok(TransportOpts::GrpcPath {
                    path: grpc.grpc_service_name,
                });
            }
            Ok(TransportOpts::Grpc {
                service_name: if grpc.grpc_service_name.is_empty() {
                    "GunService".to_owned()
                } else {
                    grpc.grpc_service_name
                },
            })
        }
        _ => Err(error(
            format!("{}.network", f.path),
            "unsupported transport",
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Reality {
    public_key: String,
    #[serde(default)]
    short_id: String,
}

fn tls(f: &mut Fields, mandatory: bool) -> Result<Option<TlsOpts>> {
    let enabled = f.optional("tls")?.unwrap_or(mandatory);
    if mandatory && !enabled {
        return Err(error(&f.path, "TLS cannot be disabled for this protocol"));
    }
    if !enabled {
        return Ok(None);
    }
    let servername = f.optional("servername")?;
    let sni = f.optional("sni")?;
    if servername.is_some() && sni.is_some() && servername != sni {
        return Err(error(&f.path, "conflicting TLS server names"));
    }
    let reality = f.optional::<Reality>("reality-opts")?.map(|r| RealityOpts {
        public_key: r.public_key,
        short_id: r.short_id,
        spider_x: None,
    });
    Ok(Some(TlsOpts {
        enabled,
        sni: servername.or(sni),
        alpn: f.optional("alpn")?.unwrap_or_default(),
        skip_cert_verify: f.optional("skip-cert-verify")?.unwrap_or(false),
        utls_fingerprint: f.optional("client-fingerprint")?,
        reality,
        ..Default::default()
    }))
}

// Mihomo's numeric AmneziaWG 1.5 subset. Require all fields and reject
// newer header ranges and packet signatures the IR cannot represent.
pub(crate) const AMNEZIA_WG_OPTION: &str = "amnezia-wg-option";

fn amnezia_wg(f: &mut Fields) -> Result<Option<AmneziaWgOpts>> {
    let Some(map) = f.optional::<Mapping>(AMNEZIA_WG_OPTION)? else {
        return Ok(None);
    };
    let mut awg = Fields {
        path: format!("{}.{AMNEZIA_WG_OPTION}", f.path),
        map,
    };
    let opts = AmneziaWgOpts {
        jc: awg.required("jc")?,
        jmin: awg.required("jmin")?,
        jmax: awg.required("jmax")?,
        s1: awg.required("s1")?,
        s2: awg.required("s2")?,
        h1: awg.required("h1")?,
        h2: awg.required("h2")?,
        h3: awg.required("h3")?,
        h4: awg.required("h4")?,
    };
    awg.finish()?;
    Ok(Some(opts))
}

fn hysteria2_bandwidth(f: &mut Fields, key: &str) -> Result<Option<u32>> {
    let Some(value) = f.optional::<Value>(key)? else {
        return Ok(None);
    };
    let bandwidth = match value {
        Value::Number(value) => value.as_u64().and_then(|value| u32::try_from(value).ok()),
        Value::String(value) => {
            let mut parts = value.split_ascii_whitespace();
            let rate = parts.next().and_then(|rate| rate.parse().ok());
            match (parts.next(), parts.next()) {
                (None, None) => rate,
                (Some(unit), None) if unit.eq_ignore_ascii_case("mbps") => rate,
                _ => None,
            }
        }
        _ => None,
    };
    bandwidth
        .map(Some)
        .ok_or_else(|| error(format!("{}.{key}", f.path), "expected a bandwidth in Mbps"))
}

fn shadowtls_plugin_opts(f: &mut Fields) -> Result<BTreeMap<String, String>> {
    let mut opts = Fields {
        path: format!("{}.plugin-opts", f.path),
        map: f.required("plugin-opts")?,
    };
    let host = opts.text("host")?;
    if !is_shadowtls_dns_name(&host) {
        return Err(error(format!("{}.host", opts.path), "expected a DNS name"));
    }
    let password = opts.text("password")?;
    let version = match opts.required::<Value>("version")? {
        Value::Number(value) => value.as_u64().and_then(|v| u8::try_from(v).ok()),
        Value::String(value) => value.parse::<u8>().ok(),
        _ => None,
    }
    .filter(|v| (1..=3).contains(v))
    .ok_or_else(|| {
        error(
            format!("{}.version", opts.path),
            "expected ShadowTLS version 1, 2, or 3",
        )
    })?;
    opts.finish()?;
    Ok(BTreeMap::from([
        ("host".into(), host),
        ("password".into(), password),
        ("version".into(), version.to_string()),
    ]))
}

pub(crate) fn validate_clash_snell(node: &OutboundNode, path: &str) -> Result<()> {
    let OutboundSettings::Snell {
        psk,
        version,
        obfs,
        obfs_host,
        reuse,
        quic,
    } = &node.settings
    else {
        return Ok(());
    };
    let invalid = |field, reason| error(format!("{path}.{field}"), reason);
    if psk.trim().is_empty() {
        return Err(invalid("psk", "must not be blank"));
    }
    if !(1..=5).contains(version) {
        return Err(invalid("version", "expected Snell version 1 through 5"));
    }
    if *reuse && *version < 4 {
        return Err(invalid(
            "reuse",
            "explicit Snell reuse requires version 4 or 5",
        ));
    }
    if *quic && (*version != 5 || !node.udp) {
        return Err(invalid(
            "udp-mode",
            "QUIC relay requires version 5 and udp: true",
        ));
    }
    if node.udp && *version < 3 {
        return Err(invalid("udp", "Snell UDP requires version 3 or later"));
    }
    if node.tls.is_some() {
        return Err(invalid("tls", "Snell does not support outer TLS"));
    }
    if !matches!(obfs.as_deref(), None | Some("tls" | "http")) {
        return Err(invalid(
            "obfs-opts.mode",
            "unsupported Snell obfuscation mode",
        ));
    }
    if let Some(host) = obfs_host {
        if obfs.is_none() {
            return Err(invalid(
                "obfs-opts.host",
                "host requires an obfuscation mode",
            ));
        }
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid("obfs-opts.host", "invalid obfuscation host"));
        }
    }
    Ok(())
}

/// Validates a Mieru node against Mihomo v1.19.15, including directly deserialized IR.
/// `path` identifies the node in field errors. Credential values are never included.
pub fn validate_mieru(node: &OutboundNode, path: &str) -> std::result::Result<(), ImportError> {
    let OutboundSettings::Mieru {
        username,
        password,
        port_range,
        transport,
        multiplexing,
        handshake_mode,
    } = &node.settings
    else {
        return Err(error(format!("{path}.type"), "expected Mieru node"));
    };
    for (key, value) in [
        ("name", &node.name),
        ("server", &node.server),
        ("username", username),
        ("password", password),
    ] {
        if value.trim().is_empty() {
            return Err(error(format!("{path}.{key}"), "must not be blank"));
        }
    }
    if (node.port == 0) == port_range.is_empty() {
        return Err(error(
            format!("{path}.port"),
            "specify exactly one of port and port-range",
        ));
    }
    if !port_range.is_empty() {
        let parse_port = |s: &str| -> Option<u16> {
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse::<u16>().ok().filter(|port| *port > 0)
        };
        let bounds = port_range
            .split_once('-')
            .and_then(|(start, end)| Some((parse_port(start)?, parse_port(end)?)));
        if !matches!(bounds, Some((start, end)) if start <= end) {
            return Err(error(
                format!("{path}.port-range"),
                "expected ordered ports in 1..=65535",
            ));
        }
    }
    if transport != "TCP" {
        return Err(error(
            format!("{path}.transport"),
            "Mieru transport must be TCP",
        ));
    }
    if !matches!(
        multiplexing.as_deref(),
        None | Some(
            "MULTIPLEXING_DEFAULT"
                | "MULTIPLEXING_OFF"
                | "MULTIPLEXING_LOW"
                | "MULTIPLEXING_MIDDLE"
                | "MULTIPLEXING_HIGH"
        )
    ) {
        return Err(error(
            format!("{path}.multiplexing"),
            "invalid Mieru multiplexing level",
        ));
    }
    if !matches!(
        handshake_mode.as_deref(),
        None | Some("HANDSHAKE_DEFAULT" | "HANDSHAKE_STANDARD" | "HANDSHAKE_NO_WAIT")
    ) {
        return Err(error(
            format!("{path}.handshake-mode"),
            "invalid Mieru handshake mode",
        ));
    }
    if node.tls.is_some() {
        return Err(error(
            format!("{path}.tls"),
            "Mieru does not support TLS options",
        ));
    }
    // Mihomo v1.19.15's Mieru constructor does not apply these BasicOption flags.
    if node.tfo || node.mptcp {
        return Err(error(path, "Mieru does not support tfo or mptcp"));
    }
    Ok(())
}

pub(crate) fn validate_tail_settings(settings: &OutboundSettings, path: &str) -> Result<()> {
    let OutboundSettings::Tailscale {
        control_url,
        hostname,
        auth_key,
        exit_node,
        ..
    } = settings
    else {
        return Err(error(path, "expected Tailscale settings"));
    };
    let invalid_url = || {
        error(
            format!("{path}.control-url"),
            "expected HTTPS control origin",
        )
    };
    let url = url::Url::parse(control_url).map_err(|_| invalid_url())?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || url.port_or_known_default() == Some(0)
    {
        return Err(invalid_url());
    }
    if hostname.is_empty()
        || hostname.len() > 63
        || hostname.starts_with('-')
        || hostname.ends_with('-')
        || !hostname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(error(format!("{path}.hostname"), "expected DNS label"));
    }
    for (field, value) in [("auth-key", auth_key), ("exit-node", exit_node)] {
        if value.as_deref().is_some_and(|v| {
            v.is_empty()
                || v.len() > 4096
                || v.bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        }) {
            return Err(error(format!("{path}.{field}"), "invalid field value"));
        }
    }
    Ok(())
}

/// Share links have no group namespace or dialer references. Keep Naive
/// here rather than admitting an unsupported type in Clash YAML documents.
pub(crate) fn share_node(map: Mapping) -> Result<OutboundNode> {
    let mut fields = Fields { path: "link".into(), map };
    if fields.map.get("type").and_then(Value::as_str) != Some("naive") { return node(fields); }
    fields.map.remove("type");
    let result = OutboundNode {
        name: fields.text("name")?, server: fields.text("server")?, port: fields.required("port")?,
        settings: OutboundSettings::NaiveProxy { username: fields.text("username")?, password: fields.text("password")?, quic: false, padding: true },
        udp: false, tls: tls(&mut fields, true)?, tfo: false, mptcp: false,
        dialer_proxy: None, interface_name: None, routing_mark: None,
    };
    fields.finish()?;
    if result.port == 0 { return Err(error("link", "invalid port")); }
    result.validate_naive().map_err(|reason| error("link", reason))?;
    Ok(result)
}

fn node(mut f: Fields) -> Result<OutboundNode> {
    let name = f.text("name")?;
    let kind = f.text("type")?;
    if kind == "tailscale" {
        let settings = OutboundSettings::Tailscale {
            control_url: f
                .optional("control-url")?
                .unwrap_or_else(default_tailscale_control),
            hostname: f
                .optional("hostname")?
                .unwrap_or_else(|| "clashnext".into()),
            auth_key: f.optional("auth-key")?,
            exit_node: f.optional("exit-node")?,
            accept_routes: f.optional("accept-routes")?.unwrap_or(false),
            magic_dns: f.optional("x-clashnext-magic-dns")?.unwrap_or(true),
        };
        validate_tail_settings(&settings, &f.path)?;
        let udp = f.optional("udp")?.unwrap_or(false);
        f.finish()?;
        return Ok(OutboundNode {
            name,
            settings,
            udp,
            server: String::new(),
            port: 0,
            tls: None,
            tfo: false,
            mptcp: false,
            dialer_proxy: None,
            interface_name: None,
            routing_mark: None,
        });
    }
    let settings = match kind.as_str() {
        "http" => OutboundSettings::Http {
            username: f.optional("username")?,
            password: f.optional("password")?,
        },
        "socks5" | "socks4" => OutboundSettings::Socks {
            version: if kind == "socks5" { 5 } else { 4 },
            username: f.optional("username")?,
            password: f.optional("password")?,
        },
        "socks4a" => OutboundSettings::Socks4a {
            username: f.optional("username")?,
        },
        "ssh" => OutboundSettings::Ssh {
            username: f.text("username")?,
            password: f.optional("password")?,
            private_key: f.optional("private-key")?,
            host_keys: f.optional("host-key")?.unwrap_or_default(),
            private_key_passphrase: f.optional("private-key-passphrase")?,
        },
        "ss" => {
            let cipher = f.text("cipher")?;
            let password = f.text("password")?;
            let plugin = f.optional::<String>("plugin")?;
            let plugin_opts = if plugin.as_deref() == Some(SHADOWTLS_PLUGIN) {
                shadowtls_plugin_opts(&mut f)?
            } else {
                f.optional("plugin-opts")?.unwrap_or_default()
            };
            OutboundSettings::Shadowsocks {
                cipher,
                password,
                plugin,
                plugin_opts,
            }
        }
        "ssr" => OutboundSettings::ShadowsocksR {
            cipher: f.text("cipher")?,
            password: f.text("password")?,
            protocol: f.text("protocol")?,
            protocol_param: f.optional("protocol-param")?.unwrap_or_default(),
            obfs: f.text("obfs")?,
            obfs_param: f.optional("obfs-param")?.unwrap_or_default(),
        },
        "snell" => {
            let version = match f.optional::<u8>("version")? {
                None | Some(0) => 1,
                Some(version) => version,
            };
            let mut opts = Fields {
                path: format!("{}.obfs-opts", f.path),
                map: f.optional("obfs-opts")?.unwrap_or_default(),
            };
            let obfs = opts.optional::<String>("mode")?.filter(|s| !s.is_empty());
            let obfs_host = opts.optional("host")?;
            opts.finish()?;
            OutboundSettings::Snell {
                psk: f.text("psk")?,
                reuse: f.optional("reuse")?.unwrap_or(false),
                quic: match f.optional::<String>("udp-mode")?.as_deref() {
                    None | Some("over-tcp") => false,
                    Some("quic") => true,
                    _ => {
                        return Err(error(
                            format!("{}.udp-mode", f.path),
                            "expected over-tcp or quic",
                        ))
                    }
                },
                version,
                obfs,
                obfs_host,
            }
        }
        "vmess" => {
            let uuid = f.text("uuid")?;
            let alter_id = f.optional("alterId")?.unwrap_or(0);
            let cipher = f.optional("cipher")?.unwrap_or_else(|| "auto".into());
            let transport = transport(&mut f)?;
            if matches!(transport, TransportOpts::Xhttp { .. }) {
                return Err(error(
                    format!("{}.network", f.path),
                    "Mihomo VMess does not support network xhttp",
                ));
            }
            OutboundSettings::Vmess {
                uuid,
                alter_id,
                cipher,
                transport,
            }
        }
        "vless" => {
            let legacy_packet_addr = f.optional::<bool>("packet-addr")?.unwrap_or(false);
            let legacy_xudp = f.optional::<bool>("xudp")?.unwrap_or(false);
            let packet_encoding = match f.optional::<String>("packet-encoding")?.as_deref() {
                Some("packetaddr" | "packet") => VlessPacketEncoding::PacketAddr,
                None | Some("" | "xudp") if legacy_packet_addr && !legacy_xudp => {
                    VlessPacketEncoding::PacketAddr
                }
                None | Some("" | "xudp") => VlessPacketEncoding::Xudp,
                Some(_) => {
                    return Err(error(
                        format!("{}.packet-encoding", f.path),
                        "unsupported VLESS packet encoding",
                    ))
                }
            };
            OutboundSettings::Vless {
                uuid: f.text("uuid")?,
                flow: f.optional("flow")?,
                packet_encoding,
                transport: transport(&mut f)?,
            }
        }
        "wireguard" => OutboundSettings::WireGuard {
            private_key: f.text("private-key")?,
            peer_public_key: f.text("public-key")?,
            preshared_key: f.optional("pre-shared-key")?,
            local_ipv4: f.text("ip")?,
            local_ipv6: f.optional("ipv6")?,
            allowed_ips: f.optional("allowed-ips")?.unwrap_or_default(),
            mtu: f.optional("mtu")?.unwrap_or(1420),
            keepalive_secs: f.optional("persistent-keepalive")?.unwrap_or(0),
            reserved: f.optional("reserved")?,
            amnezia: amnezia_wg(&mut f)?,
        },
        "trojan" => {
            let password = f.text("password")?;
            let transport = transport(&mut f)?;
            if matches!(
                transport,
                TransportOpts::H2 { .. } | TransportOpts::Xhttp { .. }
            ) {
                return Err(error(
                    format!("{}.network", f.path),
                    "Mihomo Trojan does not support network h2 or xhttp",
                ));
            }
            OutboundSettings::Trojan {
                password,
                transport,
            }
        }
        "anytls" => {
            if f.optional::<String>("network")?.is_some_and(|v| v != "tcp") {
                return Err(error(
                    format!("{}.network", f.path),
                    "AnyTLS requires TCP transport",
                ));
            }
            if f.optional::<Value>("padding-scheme")?.is_some() {
                return Err(error(
                    format!("{}.padding-scheme", f.path),
                    "custom client padding is not a Mihomo AnyTLS option",
                ));
            }
            OutboundSettings::AnyTls {
                password: f.text("password")?,
                padding_scheme: Vec::new(),
                idle_session_check_interval_secs: f.optional("idle-session-check-interval")?,
                idle_session_timeout_secs: f.optional("idle-session-timeout")?,
                min_idle_session: f.optional("min-idle-session")?,
            }
        }
        "hysteria" => {
            for key in ["protocol", "obfs-protocol"] {
                if f.optional::<String>(key)?
                    .is_some_and(|network| network != "udp")
                {
                    return Err(error(
                        format!("{}.{key}", f.path),
                        "Hysteria 1 requires UDP as its QUIC transport",
                    ));
                }
            }
            for key in [
                "fast-open",
                "fingerprint",
                "certificate",
                "private-key",
                "ech-opts",
                "up-speed",
                "down-speed",
                "recv-window-conn",
                "recv-window",
                "disable-mtu-discovery",
            ] {
                if f.optional::<Value>(key)?.is_some() {
                    return Err(error(
                        format!("{}.{key}", f.path),
                        "unsupported Hysteria 1 option",
                    ));
                }
            }
            let auth_str = f.optional::<String>("auth-str")?;
            let auth_base64 = f.optional::<String>("auth")?;
            if auth_str.is_some() && auth_base64.is_some() {
                return Err(error(&f.path, "choose one Hysteria 1 authentication field"));
            }
            OutboundSettings::Hysteria {
                port_hopping: f.optional("ports")?,
                hop_interval_secs: f.optional("hop-interval")?,
                auth_str: auth_str.unwrap_or_default(),
                auth_base64,
                obfs: f.optional("obfs")?,
                up_mbps: hysteria2_bandwidth(&mut f, "up")?.unwrap_or_else(default_up_mbps),
                down_mbps: hysteria2_bandwidth(&mut f, "down")?.unwrap_or_else(default_down_mbps),
            }
        }
        "hysteria2" => {
            let obfs = f.optional::<String>("obfs")?;
            let obfs_password = f.optional::<String>("obfs-password")?;
            let obfs_salamander = match (obfs.as_deref(), obfs_password) {
                (None, None) => None,
                (Some("salamander"), Some(password)) if !password.is_empty() => Some(password),
                _ => {
                    return Err(error(
                        format!("{}.obfs", f.path),
                        "expected Salamander with a nonempty obfs-password",
                    ))
                }
            };
            OutboundSettings::Hysteria2 {
                password: f.text("password")?,
                obfs_salamander,
                up_mbps: hysteria2_bandwidth(&mut f, "up")?,
                down_mbps: hysteria2_bandwidth(&mut f, "down")?,
                port_hopping: f.optional("ports")?,
                hop_interval_secs: f
                    .optional("hop-interval")?
                    .unwrap_or_else(super::model::default_hop_interval),
            }
        }
        "tuic" => {
            if f.optional::<bool>("disable-sni")?.unwrap_or(false) {
                return Err(error(
                    format!("{}.disable-sni", f.path),
                    "disabling SNI is not supported",
                ));
            }
            let token = f.optional::<String>("token")?;
            let (version, uuid, password) = if let Some(token) = &token {
                if token.trim().is_empty() || token.len() > 4096 {
                    return Err(error(format!("{}.token", f.path), "invalid TUIC v4 token"));
                }
                if f.optional::<String>("uuid")?.is_some()
                    || f.optional::<String>("password")?.is_some()
                {
                    return Err(error(
                        format!("{}.token", f.path),
                        "TUIC v4 token conflicts with v5 credentials",
                    ));
                }
                (4, None, None)
            } else {
                (5, Some(f.text("uuid")?), Some(f.text("password")?))
            };
            OutboundSettings::Tuic {
                version,
                uuid,
                password,
                token,
                congestion_control: f
                    .optional("congestion-controller")?
                    .unwrap_or_else(|| "cubic".into()),
                udp_relay_mode: f
                    .optional("udp-relay-mode")?
                    .unwrap_or_else(|| "native".into()),
                zero_rtt: f.optional("reduce-rtt")?.unwrap_or(false),
            }
        }
        "mieru" => {
            let port_range = f.optional::<String>("port-range")?;
            if port_range.as_deref() == Some("") {
                return Err(error(format!("{}.port-range", f.path), "must not be empty"));
            }
            OutboundSettings::Mieru {
                username: f.text("username")?,
                password: f.text("password")?,
                port_range: port_range.unwrap_or_default(),
                transport: f.text("transport")?,
                multiplexing: f.optional("multiplexing")?,
                handshake_mode: f.optional("handshake-mode")?,
            }
        }
        "juicity" => {
            let uuid = f.text("uuid")?;
            if uuid::Uuid::parse_str(&uuid).is_err() {
                return Err(error(format!("{}.uuid", f.path), "invalid Juicity UUID"));
            }
            let password = f.text("password")?;
            let congestion_control: String = f
                .optional("congestion-controller")?
                .unwrap_or_else(|| "bbr".into());
            if !matches!(
                congestion_control.as_str(),
                "bbr" | "cubic" | "new_reno" | "new-reno"
            ) {
                return Err(error(
                    format!("{}.congestion-controller", f.path),
                    "unsupported Juicity congestion controller",
                ));
            }
            OutboundSettings::Juicity {
                uuid,
                password,
                congestion_control,
                pinned_certchain_sha256: f.optional("pinned-certchain-sha256")?,
            }
        }
        "masque" => OutboundSettings::Masque {
            endpoint_url: f.text("endpoint-url")?,
            connect_ip: f.optional("connect-ip")?.unwrap_or(false),
            auth_token: f.optional("auth-token")?,
        },
        _ => {
            return Err(error(
                format!("{}.type", f.path),
                "unsupported proxy protocol",
            ))
        }
    };
    let tls = match kind.as_str() {
        "anytls" => {
            let t = tls(&mut f, true)?;
            if let Some(opts) = &t {
                if opts.skip_cert_verify {
                    return Err(error(
                        format!("{}.skip-cert-verify", f.path),
                        "AnyTLS requires TLS certificate verification",
                    ));
                }
                if opts.utls_fingerprint.is_some() || opts.reality.is_some() {
                    return Err(error(&f.path, "AnyTLS does not support uTLS or REALITY"));
                }
            }
            t
        }
        "juicity" => {
            let tls = tls(&mut f, true)?;
            if tls.as_ref().is_some_and(|tls| tls.skip_cert_verify) {
                return Err(error(
                    format!("{}.skip-cert-verify", f.path),
                    "Juicity requires TLS certificate verification",
                ));
            }
            tls
        }
        "trojan" | "hysteria" | "hysteria2" | "tuic" | "masque" => tls(&mut f, true)?,
        "http" | "socks5" | "vmess" | "vless" => tls(&mut f, false)?,
        _ => None,
    };
    let port = if matches!(&settings, OutboundSettings::Mieru { port_range, .. } if !port_range.is_empty())
    {
        if f.optional::<u16>("port")?.is_some() {
            return Err(error(
                format!("{}.port", f.path),
                "conflicts with port-range",
            ));
        }
        0
    } else {
        let port = f.required("port")?;
        if port == 0 {
            return Err(error(format!("{}.port", f.path), "port must be nonzero"));
        }
        port
    };
    let server = f.text("server")?;
    let tuic_v4 = matches!(&settings, OutboundSettings::Tuic { version: 4, .. });
    let udp = f.optional("udp")?.unwrap_or(
        !tuic_v4 && matches!(kind.as_str(), "hysteria2" | "tuic" | "masque" | "juicity"),
    );
    if kind == "ssh" && udp {
        return Err(error(format!("{}.udp", f.path), "SSH supports only TCP"));
    }
    if udp
        && matches!(&settings, OutboundSettings::Shadowsocks { plugin: Some(plugin), .. }
            if plugin == SHADOWTLS_PLUGIN)
    {
        return Err(error(
            format!("{}.udp", f.path),
            "the ShadowTLS plugin supports only TCP",
        ));
    }
    let node = OutboundNode {
        name,
        settings,
        tls,
        port,
        server,
        udp,
        tfo: f.optional("tfo")?.unwrap_or(false),
        mptcp: f.optional("mptcp")?.unwrap_or(false),
        dialer_proxy: f.optional("dialer-proxy")?,
        interface_name: f.optional("interface-name")?,
        routing_mark: f.optional("routing-mark")?,
    };
    f.finish()?;
    validate_clash_snell(&node, &f.path)?;
    if matches!(node.settings, OutboundSettings::Mieru { .. }) {
        validate_mieru(&node, &f.path)?;
    }
    Ok(node)
}

fn group(mut f: Fields) -> Result<OutboundGroup> {
    let name = f.text("name")?;
    let ty = f.text("type")?;
    let kind = match ty.as_str() {
        "select" | "relay" => GroupKind::Select,
        "url-test" => GroupKind::UrlTest,
        "fallback" => GroupKind::Fallback,
        "load-balance" => GroupKind::LoadBalance,
        "smart" | "smart-ewma" => GroupKind::SmartEwma,
        _ => return Err(error(format!("{}.type", f.path), "unsupported group type")),
    };
    let mut proxies: Vec<String> = f.optional("proxies")?.unwrap_or_default();
    // ClashNext extension carrying a Surge `ssid`/`subnet` group through Clash YAML.
    let network: Option<crate::network::NetworkPolicy> = f.optional("x-clashnext-network")?;
    if let Some(policy) = &network {
        if ty != "select" || policy.invalid_matcher().is_some() {
            return Err(error(
                format!("{}.x-clashnext-network", f.path),
                "invalid network-aware group",
            ));
        }
        for member in policy.members() {
            if !proxies.contains(&member) {
                proxies.push(member);
            }
        }
    }
    let all = f.optional("include-all")?.unwrap_or(false);
    let exclude_type = match f.optional::<Value>("exclude-type")? {
        None => Vec::new(),
        Some(Value::String(s)) => s.split(['|', ',']).map(|s| s.trim().to_owned()).collect(),
        Some(v) => serde_yaml::from_value(v).map_err(|_| error(&f.path, "invalid exclude-type"))?,
    };
    let group = OutboundGroup {
        selection: GroupSelection {
            filter: f.optional("filter")?,
            exclude_filter: f.optional("exclude-filter")?,
            exclude_type,
            include_all_proxies: f.optional("include-all-proxies")?.unwrap_or(false) || all,
            include_all_providers: f.optional("include-all-providers")?.unwrap_or(false) || all,
            providers: f.optional("use")?.unwrap_or_default(),
            include_other_group: f.optional("include-other-group")?.unwrap_or_default(),
            relay: ty == "relay",
        },
        name,
        kind,
        proxies,
        test_url: f
            .optional("url")?
            .unwrap_or_else(super::model::default_probe_url),
        interval_secs: f
            .optional("interval")?
            .unwrap_or_else(super::model::default_probe_interval),
        tolerance_ms: f
            .optional("tolerance")?
            .unwrap_or_else(super::model::default_tolerance),
        selected: None,
        network,
    };
    f.finish()?;
    Ok(group)
}

fn rule(line: &str, path: &str) -> Result<RuleSpec> {
    parse_predicate(line, path, 0)
}

fn fields_at_depth_zero<'a>(line: &'a str, path: &str) -> Result<Vec<&'a str>> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut level = 0i32;
    for (i, c) in line.char_indices() {
        match c {
            '(' => level += 1,
            ')' if level == 0 => return Err(error(path, "unbalanced parentheses")),
            ')' => level -= 1,
            ',' if level == 0 => {
                fields.push(line[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if level != 0 {
        return Err(error(path, "unbalanced parentheses"));
    }
    fields.push(line[start..].trim());
    Ok(fields)
}

fn parse_predicate(line: &str, path: &str, depth: usize) -> Result<RuleSpec> {
    if depth > 32 {
        return Err(error(path, "logical nesting exceeds 32 levels"));
    }
    let kind = line
        .split(',')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();
    let logical = matches!(kind.as_str(), "AND" | "OR" | "NOT");
    let mut parts = if logical {
        fields_at_depth_zero(line, path)?
    } else {
        line.split(',').map(str::trim).collect()
    };
    if parts.iter().any(|v| v.is_empty()) {
        return Err(error(path, "empty rule field"));
    }
    let rule_type: RuleType = serde_yaml::from_value(Value::String(parts[0].to_ascii_uppercase()))
        .map_err(|_| error(path, "unsupported rule type"))?;
    // URL regexes and User-Agent globs may contain commas; the policy is the last field.
    if matches!(rule_type, RuleType::UrlRegex | RuleType::UserAgent) {
        let rest = line.split_once(',').map_or("", |(_, r)| r);
        let (payload, target) = match (depth, rest.rsplit_once(',')) {
            (0, Some((payload, target))) => (payload.trim(), target.trim()),
            (0, None) => return Err(error(path, "expected type,payload,target")),
            _ => (rest.trim(), ""),
        };
        if payload.is_empty() || (depth == 0 && target.is_empty()) {
            return Err(error(path, "empty rule field"));
        }
        parts = vec![parts[0], payload];
        if depth == 0 {
            parts.push(target);
        }
    }
    if rule_type == RuleType::Subnet
        && parts
            .get(1)
            .map_or(true, |p| crate::network::NetworkMatcher::parse(p).is_none())
    {
        return Err(error(path, "invalid SUBNET matcher"));
    }
    let (payload, target, no_resolve) = match (rule_type, parts.as_slice()) {
        (RuleType::Match, _) if depth > 0 => return Err(error(path, "unexpected nested MATCH")),
        (_, [_, payload]) if depth > 0 => (*payload, "", false),
        (_, [_, payload, "no-resolve"]) if depth > 0 => (*payload, "", true),
        _ if depth > 0 => {
            return Err(error(
                path,
                "expected type,payload[,no-resolve] in sub-rule",
            ))
        }
        (RuleType::Match, [_, target]) => ("", *target, false),
        (RuleType::Match, _) => return Err(error(path, "expected MATCH,target")),
        (_, [_, payload, target]) => (*payload, *target, false),
        (_, [_, payload, target, "no-resolve"]) => (*payload, *target, true),
        _ => return Err(error(path, "expected type,payload,target[,no-resolve]")),
    };
    if rule_type == RuleType::Protocol
        && !["HTTP", "HTTPS", "TCP", "UDP", "QUIC"]
            .iter()
            .any(|p| p.eq_ignore_ascii_case(payload))
    {
        return Err(error(
            path,
            "PROTOCOL expects HTTP, HTTPS, TCP, UDP or QUIC",
        ));
    }
    let mut sub_rules = Vec::new();
    if logical {
        let inner = |s: &str| {
            s.strip_prefix('(')
                .and_then(|t| t.strip_suffix(')'))
                .map(str::to_owned)
                .ok_or_else(|| error(path, "expected parenthesized sub-rule"))
        };
        let children = inner(payload)?;
        if children.trim().is_empty() || no_resolve {
            return Err(error(
                path,
                "expected non-empty logical rule without options",
            ));
        }
        for child in fields_at_depth_zero(&children, path)? {
            sub_rules.push(parse_predicate(&inner(child)?, path, depth + 1)?);
        }
        if rule_type == RuleType::Not && sub_rules.len() != 1 {
            return Err(error(path, "NOT requires exactly one child"));
        }
    }
    Ok(RuleSpec {
        rule_type,
        payload: if logical {
            String::new()
        } else {
            payload.into()
        },
        sub_rules,
        target: target.into(),
        no_resolve,
    })
}

#[test]
fn extended_rule_syntax() {
    for line in [
        "AND,((DOMAIN-WILDCARD,*.test),(OR,((SRC-IP,::1/128),(NOT,((IN-PORT,80)))))),DIRECT",
        "DOMAIN-SET,sites,DIRECT",
        "IP-ASN,42,DIRECT",
        "PROTOCOL,HTTPS,DIRECT",
        "URL-REGEX,^http://a\\.test/(x|y)/.*\\?q=1,2,DIRECT",
        "USER-AGENT,curl*,REJECT",
        "AND,((PROTOCOL,HTTP),(USER-AGENT,Mozilla/5.0 *)),DIRECT",
    ] {
        assert_eq!(rule(line, "rule").unwrap().to_clash_line(), line);
    }
    for line in [
        "AND,(),DIRECT",
        "OR,((DOMAIN,a),DIRECT",
        "NOT,((DOMAIN,a),(DOMAIN,b)),DIRECT",
        "AND,((UNKNOWN,x)),DIRECT",
        "PROTOCOL,FTP,DIRECT",
        "URL-REGEX,^http://a,",
        "USER-AGENT,curl",
    ] {
        assert!(rule(line, "rule").is_err());
    }
}

pub(crate) fn has_mrs_extension(raw: &str) -> bool {
    raw.split(['?', '#'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase()
        .ends_with(".mrs")
}

fn rule_provider(mut f: Fields) -> Result<RuleProviderSpec> {
    if let Some(kind) = f.optional::<String>("type")? {
        if !matches!(
            kind.trim().to_ascii_lowercase().as_str(),
            "http" | "file" | "inline"
        ) {
            return Err(error(
                format!("{}.type", f.path),
                "unsupported rule-provider type",
            ));
        }
    }
    let behavior_raw = f.text("behavior")?;
    let behavior = match behavior_raw.trim().to_ascii_lowercase().as_str() {
        "domain" => RuleSetBehavior::Domain,
        "ipcidr" => RuleSetBehavior::Ipcidr,
        "classical" => RuleSetBehavior::Classical,
        _ => {
            return Err(error(
                format!("{}.behavior", f.path),
                "unsupported rule-provider behavior",
            ))
        }
    };
    let format = match f.optional::<String>("format")? {
        None => String::new(),
        Some(fmt) => {
            let lower = fmt.trim().to_ascii_lowercase();
            match lower.as_str() {
                "yaml" | "text" => lower,
                "mrs" => {
                    return Err(error(
                        format!("{}.format", f.path),
                        "binary mrs rule-provider format is unsupported",
                    ))
                }
                _ => {
                    return Err(error(
                        format!("{}.format", f.path),
                        "unsupported rule-provider format",
                    ))
                }
            }
        }
    };
    let path = match f.optional::<String>("path")? {
        None => None,
        Some(p) => {
            if p.trim().is_empty() {
                return Err(error(format!("{}.path", f.path), "must not be blank"));
            }
            if has_mrs_extension(&p) {
                return Err(error(
                    format!("{}.path", f.path),
                    "binary mrs rule-provider format is unsupported",
                ));
            }
            Some(p)
        }
    };
    let url = match f.optional::<String>("url")? {
        None => None,
        Some(u) => {
            if u.trim().is_empty() {
                return Err(error(format!("{}.url", f.path), "must not be blank"));
            }
            if has_mrs_extension(&u) {
                return Err(error(
                    format!("{}.url", f.path),
                    "binary mrs rule-provider format is unsupported",
                ));
            }
            Some(u)
        }
    };
    let payload: Vec<String> = f.optional("payload")?.unwrap_or_default();
    let _ = f.optional::<u64>("interval")?;
    f.finish()?;
    Ok(RuleProviderSpec {
        behavior,
        format,
        path,
        url,
        payload,
    })
}

/// Imports static Clash/Mihomo profiles; unsupported settings fail rather than changing routing silently.
pub fn import_clash_yaml(input: &str) -> Result<IrProfile> {
    import_mapping(parse_mapping(input)?)
}

pub(crate) fn parse_mapping(input: &str) -> Result<Mapping> {
    serde_yaml::from_str::<Mapping>(input).map_err(|e| {
        let path = e
            .location()
            .map(|l| format!("YAML {}:{}", l.line(), l.column()))
            .unwrap_or_else(|| "YAML".into());
        error(path, "invalid YAML profile")
    })
}

pub(crate) fn import_mapping(map: Mapping) -> Result<IrProfile> {
    import_mapping_cached(map, None)
}

pub fn import_clash_cached(input: &str, state: &std::path::Path) -> Result<IrProfile> {
    import_mapping_cached(parse_mapping(input)?, Some(state))
}

pub(crate) fn import_mapping_cached(
    map: Mapping,
    state: Option<&std::path::Path>,
) -> Result<IrProfile> {
    let mut root = Fields {
        path: "profile".into(),
        map,
    };
    let mut p = IrProfile::default();
    macro_rules! copy_option {
        ($key:literal, $field:ident) => {
            if let Some(value) = root.optional($key)? {
                p.$field = value;
            }
        };
    }
    copy_option!("mixed-port", mixed_port);
    copy_option!("allow-lan", allow_lan);
    copy_option!("mode", mode);
    copy_option!("log-level", log_level);
    copy_option!("ipv6", ipv6);
    copy_option!("external-controller", external_controller);
    p.dns.hosts = root.optional("hosts")?.unwrap_or_default();
    if let Some(map) = root.optional::<Mapping>("dns")? {
        let mut dns = Fields {
            path: "dns".into(),
            map,
        };
        macro_rules! setting {
            ($key:literal, $field:ident) => {
                if let Some(value) = dns.optional($key)? {
                    p.dns.$field = value;
                }
            };
        }
        setting!("enable", enable);
        setting!("listen", listen);
        setting!("ipv6", ipv6);
        setting!("fake-ip-range", fake_ip_range_v4);
        setting!("fake-ip-range6", fake_ip_range_v6);
        setting!("fake-ip-filter", fake_ip_filter);
        setting!("nameserver", proxy_nameservers);
        setting!("direct-nameserver", direct_nameservers);
        setting!("nameserver-policy", nameserver_policy);
        setting!("default-nameserver", default_nameservers);
        setting!(
            "x-clashnext-exclude-simple-hostnames",
            exclude_simple_hostnames
        );
        setting!("x-clashnext-domestic-suffixes", domestic_suffixes);
        setting!("x-clashnext-magic-domain", tailscale_magic_domain);
        p.dns.magic_nameserver = dns.optional("x-clashnext-magic-nameserver")?;
        if let Some(mode) = dns.optional::<String>("enhanced-mode")? {
            p.dns.fake_ip_enabled = match mode.as_str() {
                "fake-ip" => true,
                "redir-host" => false,
                _ => return Err(error("dns.enhanced-mode", "unsupported DNS mode")),
            };
        }
        dns.finish()?;
    }
    if let Some(map) = root.optional::<Mapping>("sniffer")? {
        let mut sniffer = Fields {
            path: "sniffer".into(),
            map,
        };
        if let Some(enable) = sniffer.optional("enable")? {
            p.sniffer.enable = enable;
        }
        if let Some(protocols) = sniffer.optional::<Vec<String>>("protocols")? {
            if protocols.is_empty() {
                return Err(error("sniffer.protocols", "must contain at least one protocol"));
            }
            let mut normalized = Vec::with_capacity(protocols.len());
            for raw in protocols {
                let proto = raw.trim().to_ascii_lowercase();
                if !matches!(proto.as_str(), "tls" | "http") {
                    return Err(error("sniffer.protocols", "unsupported sniffer protocol"));
                }
                if !normalized.contains(&proto) {
                    normalized.push(proto);
                }
            }
            p.sniffer.protocols = normalized;
        }
        if let Some(domains) = sniffer.optional::<Vec<String>>("skip-domain")? {
            for d in &domains {
                if d.trim().is_empty() || d.len() > 255 || d.chars().any(char::is_control) {
                    return Err(error("sniffer.skip-domain", "invalid skip-domain entry"));
                }
            }
            p.sniffer.skip_domain = domains;
        }
        sniffer.finish()?;
    }
    if let Some(map) = root.optional::<Mapping>("tun")? {
        let mut tun = Fields {
            path: "tun".into(),
            map,
        };
        if let Some(enable) = tun.optional("enable")? {
            p.tun.enable = enable;
        }
        if let Some(mtu) = tun.optional::<u16>("mtu")? {
            if !(1280..=9000).contains(&mtu) {
                return Err(error("tun.mtu", "tun.mtu must be between 1280 and 9000"));
            }
            p.tun.mtu = mtu;
        }
        if let Some(v) = tun.optional("auto-route")? {
            p.tun.auto_route = v;
        }
        if let Some(v) = tun.optional("auto-detect-interface")? {
            p.tun.auto_detect_interface = v;
        }
        if let Some(v) = tun.optional("strict-route")? {
            p.tun.strict_route = v;
        }
        tun.finish()?;
    }
    p.controller_secret = root.optional("secret")?;
    let builtin_count = p.nodes.len();
    let mut names: HashMap<_, _> = p
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.name.clone(), i))
        .collect();
    for key in ["proxies", "proxy-groups"] {
        for (i, map) in root
            .optional::<Vec<Mapping>>(key)?
            .unwrap_or_default()
            .into_iter()
            .enumerate()
        {
            let path = format!("{key}[{i}]");
            let f = Fields {
                path: path.clone(),
                map,
            };
            let name = if key == "proxies" {
                let n = node(f)?;
                let name = n.name.clone();
                p.nodes.push(n);
                name
            } else {
                let g = group(f)?;
                let name = g.name.clone();
                p.groups.push(g);
                name
            };
            let id = names.len();
            if names.insert(name, id).is_some() {
                return Err(error(format!("{path}.name"), "duplicate or reserved name"));
            }
        }
    }
    if let Some(providers_map) = root.optional::<Mapping>("rule-providers")? {
        for (raw_name, raw_val) in providers_map {
            let Some(name) = raw_name.as_str().filter(|s| !s.trim().is_empty()) else {
                return Err(error("rule-providers", "invalid rule-provider name"));
            };
            let p_path = format!("rule-providers.{name}");
            let Value::Mapping(pmap) = raw_val else {
                return Err(error(&p_path, "expected rule-provider mapping"));
            };
            let spec = rule_provider(Fields {
                path: p_path.clone(),
                map: pmap,
            })?;
            if p.rule_providers.insert(name.to_owned(), spec).is_some() {
                return Err(error(p_path, "duplicate rule-provider name"));
            }
        }
    }
    if let Some(lines) = root.optional::<Vec<String>>("rules")? {
        p.rules = lines
            .iter()
            .enumerate()
            .map(|(i, line)| rule(line, &format!("rules[{i}]")))
            .collect::<Result<_>>()?;
    }
    let providers: Mapping = root.optional("proxy-providers")?.unwrap_or_default();
    let mut provider_order = Vec::with_capacity(providers.len());
    for (key, value) in providers {
        let name = key
            .as_str()
            .ok_or_else(|| error("proxy-providers", "expected provider name"))?
            .to_owned();
        let spec = serde_yaml::from_value(value)
            .map_err(|_| error("proxy-providers", "invalid proxy provider fields"))?;
        p.proxy_providers.insert(name.clone(), spec);
        provider_order.push(name);
    }
    root.finish()?;
    crate::providers::resolve(&mut p, state, builtin_count, &provider_order)?;
    names.clear();
    for (i, name) in p
        .nodes
        .iter()
        .map(|n| &n.name)
        .chain(p.groups.iter().map(|g| &g.name))
        .enumerate()
    {
        if names.insert(name.clone(), i).is_some() {
            return Err(error("proxy-providers", "duplicate or reserved name"));
        }
    }
    validate_outbounds(&p, &names, builtin_count)?;
    for (i, r) in p.rules.iter().enumerate() {
        if !names.contains_key(&r.target) {
            return Err(error(format!("rules[{i}]"), "unknown route target"));
        }
    }
    Ok(p)
}

pub(crate) fn validate_outbounds(
    p: &IrProfile,
    names: &HashMap<String, usize>,
    builtin_count: usize,
) -> Result<()> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Visit {
        New,
        Active,
        Done,
    }

    // Use an explicit DFS stack: subscription-controlled chain depth must not consume the call stack.
    let mut state = vec![Visit::New; names.len()];
    let mut stack = Vec::new();
    for start in 0..state.len() {
        if state[start] != Visit::New {
            continue;
        }
        state[start] = Visit::Active;
        stack.push((start, 0usize));
        while let Some(&mut (id, ref mut cursor)) = stack.last_mut() {
            let group = id.checked_sub(p.nodes.len());
            let edges = match group {
                Some(i) => p.groups[i].proxies.as_slice(),
                None => p.nodes[id].dialer_proxy.as_slice(),
            };
            let j = *cursor;
            let Some(target) = edges.get(j) else {
                state[id] = Visit::Done;
                stack.pop();
                continue;
            };
            *cursor += 1;
            let path = || match group {
                Some(i) => format!("proxy-groups[{i}].proxies[{j}]"),
                None => format!("proxies[{}].dialer-proxy", id - builtin_count),
            };
            let Some(&next) = names.get(target) else {
                return Err(error(
                    path(),
                    if group.is_some() {
                        "unknown member"
                    } else {
                        "unknown dialer proxy"
                    },
                ));
            };
            match state[next] {
                Visit::New => {
                    state[next] = Visit::Active;
                    stack.push((next, 0));
                }
                Visit::Active => return Err(error(path(), "cyclic outbound reference")),
                Visit::Done => (),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "clash_tests.rs"]
mod tests;

#[cfg(test)]
mod ssh_tests {
    use super::*;

    #[test]
    fn ssh_rejects_udp_and_unsupported_options() {
        let profile = "\
proxies:
  - name: edge
    type: ssh
    server: 192.0.2.1
    port: 22
    username: alice
    password: fixture
    host-key: ['ssh-ed25519 fixture']
";
        for (option, path, reason) in [
            ("udp: true", "proxies[0].udp", "SSH supports only TCP"),
            (
                "private-key-path: /fixture/key",
                "proxies[0]",
                "contains unsupported options",
            ),
            (
                "host-key-algorithms: [ssh-ed25519]",
                "proxies[0]",
                "contains unsupported options",
            ),
            ("tls: true", "proxies[0]", "contains unsupported options"),
            ("network: ws", "proxies[0]", "contains unsupported options"),
        ] {
            let err = import_clash_yaml(&format!("{profile}    {option}\n")).unwrap_err();
            assert_eq!(err.path, path);
            assert_eq!(err.reason, reason);
        }
    }
}
