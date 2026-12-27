//! Stable data slots for native and terminal renderers. The same indices feed
//! the light and dark palettes. They do not encode availability or selection.
pub const TEAL: usize = 0;
pub const MAGENTA: usize = 1;
pub const ORANGE: usize = 2;
pub const STEEL: usize = 3;
pub const MINT: usize = 4;
pub const VIOLET: usize = 5;
pub const SAND: usize = 6;
pub const SLATE: usize = 7;

pub fn policy(name: &str) -> usize {
    match name {
        "流媒体" | "Streaming" => TEAL,
        "AI 服务" | "AI" => MAGENTA,
        "漏网之鱼" | "Final" => ORANGE,
        "节点选择" | "代理" | "Proxy" | "PROXY" | "GLOBAL" => STEEL,
        "自动选择" | "Auto" => VIOLET,
        "直连" | "DIRECT" | "Direct" => SAND,
        "Apple" | "REJECT" | "REJECT-DROP" | "" | "其他" | "其他策略" | "策略未记录" | "策略未确认" => SLATE,
        // Match Swift, Kotlin, C# and ArkTS, including surrogate pairs. Reserve
        // slate for unknowns. Reduce each step to avoid language-specific overflow.
        _ => name.encode_utf16().fold(0, |slot, unit| (31 * slot + usize::from(unit)) % 7),
    }
}

/// The recorded chain is leaf first; do not use the group's current selection.
pub fn route(chains: &[String]) -> usize {
    match chains.first().map(String::as_str) {
        None | Some("REJECT" | "REJECT-DROP") => SLATE,
        Some(_) => chains.last().map_or(SLATE, |outer| policy(outer)),
    }
}

pub fn region(cc: &str) -> usize {
    match cc {
        "TW" => TEAL,
        "KR" => MAGENTA,
        "HK" => ORANGE,
        "US" => STEEL,
        "SG" => MINT,
        "JP" => VIOLET,
        "CN" | "DIRECT" => SAND,
        _ => SLATE,
    }
}

/// Presentation only. Protocol slugs are lower-case in snapshots; a node or
/// group with the same name is still an opaque user identifier.
pub fn protocol_label(slug: &str) -> &str {
    match slug {
        "tcp" => "TCP", "udp" => "UDP", "http" => "HTTP", "https" => "HTTPS",
        "ssh" => "SSH", "ss" => "SS", "ssr" => "SSR", "socks4" => "SOCKS4",
        "socks4a" => "SOCKS4a", "socks5" => "SOCKS5", "vmess" => "VMess", "vless" => "VLESS",
        "trojan" => "Trojan", "snell" => "Snell", "tuic" => "TUIC", "hysteria" => "Hysteria",
        "hysteria2" => "Hysteria2", "anytls" => "AnyTLS", "shadowtls" => "ShadowTLS", "naive" => "NaïveProxy",
        "mieru" => "Mieru", "juicity" => "Juicity", "masque" => "MASQUE", "wireguard" => "WireGuard",
        "amnezia-wg" => "AmneziaWG", "tailscale" => "Tailscale", "direct" => "DIRECT", "reject" => "REJECT",
        "reject-drop" => "REJECT-DROP",
        _ => slug,
    }
}

pub fn group_kind_label(kind: &str) -> &str {
    match kind {
        "select" => "SELECT",
        "url-test" => "URL-TEST",
        "fallback" => "FALLBACK",
        "load-balance" => "LOAD-BALANCE",
        "smart-ewma" => "SMART-EWMA",
        _ => kind,
    }
}

pub fn trace_step_label(status: &str) -> &str {
    match status {
        "estimated" => "离线估算",
        "numeric_ip" => "IP 地址",
        "domain_passthrough" => "域名透传",
        "fake_ip_cached" => "已缓存 Fake-IP",
        "fake_ip_recovered" => "已还原 Fake-IP 对应的域名",
        "dns_resolved" => "已解析",
        "matched" => "已命中",
        "bypassed_by_mode" => "按路由模式跳过",
        "needs_address" => "需要解析 IP",
        "no_match" => "未命中",
        _ => status,
    }
}

pub fn protocol(name: &str) -> usize {
    let is = |value: &str| name.eq_ignore_ascii_case(value);
    if is("ss") || is("ss2022") || is("shadowsocks") || is("shadowsocks 2022") || is("shadowsocks-2022") {
        TEAL
    } else if is("trojan") {
        STEEL
    } else if is("vless") || is("vless-reality") || is("vless reality") {
        VIOLET
    } else if is("hysteria2") || is("hy2") {
        ORANGE
    } else {
        SLATE
    }
}

pub fn verification(label: &str) -> usize {
    match label {
        "已核验" => MINT,
        "已过期" => SAND,
        "核验失败" => ORANGE,
        _ => SLATE,
    }
}

pub fn path(class: &str) -> Option<usize> {
    Some(match class {
        "metro" | "城域网" => SAND,
        "backbone" | "骨干网" => STEEL,
        "premium" | "精品网" => TEAL,
        "international" | "国际" => VIOLET,
        "exit" | "出口" => ORANGE,
        "entry" | "入口" => return None,
        _ => SLATE,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_policy_names_and_recorded_routes_use_the_same_cross_client_slots() {
        for (key, slot) in [("Main", STEEL), ("A", ORANGE), ("Office-3", MINT), ("上海", ORANGE),
                            ("𠮷", MAGENTA), ("GLOBAL", STEEL), ("AI", MAGENTA), ("", SLATE)] {
            assert_eq!(policy(key), slot, "{key}");
            assert_eq!(route(&["leaf".into(), "relay".into(), key.into()]), slot, "{key}");
        }
        assert_eq!(route(&[]), SLATE);
        assert_eq!(route(&["REJECT-DROP".into(), "流媒体".into()]), SLATE);
        assert_eq!(route(&["DIRECT".into(), "流媒体".into()]), TEAL);
        assert_eq!(region("CN"), SAND);
        assert_eq!(protocol("Shadowsocks-2022"), TEAL);
        assert_eq!(protocol("VLESS Reality"), VIOLET);
        assert_eq!(protocol("Hy2"), ORANGE);
    }
}
