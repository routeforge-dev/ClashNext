//! Shared offline profile contract for the CLI and native clients.
#[cfg(feature = "profile-store")]
pub mod profile_store;
#[cfg(feature = "profile-store")]
pub mod module_library;
#[cfg(feature = "runtime-config")]
pub mod runtime_config;
#[cfg(feature = "subscription-fetch")]
pub mod providers;
pub mod node_list;
pub mod sub_artifact;
pub mod profile_conversion;
pub mod series;
pub mod v2;
pub use v2::*;

use cn_ir::{
    clash::import_clash_yaml, model::RoutingMode, singbox::import_singbox_json,
    surge::import_surge_cached,
};
use cn_rules::{Decision, Query, RuleCatalog, RuleTable};
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use std::path::Path;
pub const MAX_PROFILE_BYTES: usize = 8 * 1024 * 1024;

/// Built-in teaching profile shared by every client.
/// Nodes are fictional (reserved names and documentation addresses) and it holds no secrets.
/// Hosts load it as a separate, labelled profile; it never connects on its own.
pub const SAMPLE_PROFILE_NAME: &str = "示例配置 Sample";

pub fn sample_profile() -> &'static str {
    r##"# ClashNext 示例配置 · Sample profile
#
# 这是一份教学用的示例：所有节点都是虚构的，地址只用保留域名 (*.example) 和
# 文档网段 (192.0.2.0/24、198.51.100.0/24、203.0.113.0/24)，连不上任何真实服务器，
# 也不含任何密钥。打开它不会自动连接，也不会覆盖你已有的配置。
# 每一段前面的注释写着它对应 App 里的哪个页面或设置；在 App 里改了设置，
# 这里对应的那一行就会跟着变。
#
# Teaching sample. Every node is fictional and uses reserved names and documentation
# addresses, so nothing here reaches a real server and nothing is a real secret.
# Opening it never connects and never replaces your profile. Each section names the
# page or setting it drives; changing that setting in the app rewrites the matching line.

# 总览 · 模式切换（规则 / 全局 / 直连）→ 改的是这一行
# Overview · mode switch (rule / global / direct) edits this line.
mode: rule

# 设置 · 本地端口：只在本机开放的代理端口，供浏览器或命令行手动使用
# Settings · local port: loopback-only proxy port for manual use.
mixed-port: 7890
allow-lan: false

# DNS 页：解析服务器和 Fake IP 地址池。fake-ip-range 决定“已分配”一栏的上限
# DNS page: resolvers and the Fake IP pool. fake-ip-range sets the pool size shown there.
dns:
  enable: true
  listen: 127.0.0.1:0
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  # 仅引导解析上游主机名 · Bootstrap the resolver hostname only
  default-nameserver:
    - 192.0.2.53
  # 海外解析 · Overseas resolvers
  nameserver:
    - https://dns.resolver.example/dns-query
  # 直连解析 · Resolvers for DIRECT traffic
  direct-nameserver:
    - 192.0.2.53

# 节点页：每个节点一项。协议、地址、端口在这里；延迟、出口 IP 等是运行时实测的，不写在配置里
# Nodes page: one entry per node. Latency and exit IP are measured at runtime, never stored here.
proxies:
  - name: 示例 · 东京 VLESS
    type: vless
    server: tokyo.sample.example
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    servername: tokyo.sample.example
    udp: true
  - name: 示例 · 新加坡 Hysteria2
    type: hysteria2
    server: 198.51.100.21
    port: 8443
    password: sample-not-a-secret
    sni: sg.sample.example
  - name: 示例 · 法兰克福 Shadowsocks
    type: ss
    server: 198.51.100.31
    port: 8388
    cipher: aes-128-gcm
    password: sample-not-a-secret
    udp: true
  - name: 示例 · 洛杉矶 Trojan
    type: trojan
    server: la.sample.example
    port: 443
    password: sample-not-a-secret
    sni: la.sample.example
  - name: 示例 · 香港 SOCKS5
    type: socks5
    server: 203.0.113.41
    port: 1080

# 策略页：策略组。
# select = 手选：在 App 里点“选用”某个节点，App 会记住这一组当前选的是谁（不改这份文件的成员列表）。
# url-test = 自动：按 url 定期测速，自动用端到端最快的节点；interval 是测速间隔（秒）。
# Policies page. select: tapping "Use" on a node records the group's current choice.
# url-test: probes `url` every `interval` seconds and uses the fastest node.
proxy-groups:
  - name: 节点选择
    type: select
    proxies:
      - 自动选择
      - 示例 · 东京 VLESS
      - 示例 · 新加坡 Hysteria2
      - 示例 · 法兰克福 Shadowsocks
      - 示例 · 洛杉矶 Trojan
      - DIRECT
  - name: 自动选择
    type: url-test
    proxies:
      - 示例 · 东京 VLESS
      - 示例 · 新加坡 Hysteria2
      - 示例 · 法兰克福 Shadowsocks
    url: https://probe.sample.example/generate_204
    interval: 300
    tolerance: 50
  - name: 流媒体
    type: select
    proxies:
      - 示例 · 洛杉矶 Trojan
      - 示例 · 东京 VLESS
      - 节点选择
  - name: 漏网之鱼
    type: select
    proxies:
      - 节点选择
      - DIRECT

# 规则页：从上往下匹配，第一条命中的规则决定走哪个策略。
# 追踪页里“命中第几条规则”指的就是这里的顺序；最后一条 MATCH 兜底。
# Rules page: evaluated top to bottom; the first match picks the policy.
# The rule number shown on the Trace page is this order. MATCH is the catch-all.
rules:
  - DOMAIN-SUFFIX,ads.sample.example,REJECT
  - DOMAIN-SUFFIX,video.sample.example,流媒体
  - DOMAIN-KEYWORD,sample-stream,流媒体
  - DOMAIN,intranet.sample.example,DIRECT
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - GEOIP,LAN,DIRECT,no-resolve
  - MATCH,漏网之鱼
"##
}

fn envelope() -> Value {
    json!({"schema_version":1,"origin":"offline_profile","status":"ok","profile_id":null,"counts":null,"decision":null,"error":null})
}

fn failed(mut result: Value, category: &str) -> Value {
    result["status"] = json!("error");
    result["error"] = json!({"category":category});
    result
}

pub fn inspect(format: &str, bytes: &[u8], query: Option<&Query<'_>>) -> Value {
    inspect_with_assets(format, bytes, query, None, None, None)
}

pub fn inspect_with_assets(
    format: &str,
    bytes: &[u8],
    query: Option<&Query<'_>>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
) -> Value {
    inspect_with_base(
        format,
        bytes,
        query,
        rule_set_dir,
        geoip_path,
        geosite_path,
        None,
    )
}

pub fn inspect_with_base(
    format: &str,
    bytes: &[u8],
    query: Option<&Query<'_>>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
    base: Option<&Path>,
) -> Value {
    inspect_cached(
        format,
        bytes,
        query,
        rule_set_dir,
        geoip_path,
        geosite_path,
        (base, None),
    )
}

pub fn inspect_cached(
    format: &str,
    bytes: &[u8],
    query: Option<&Query<'_>>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
    (base, state): (Option<&Path>, Option<&Path>),
) -> Value {
    let mut result = envelope();
    if bytes.is_empty() {
        return failed(result, "empty_profile");
    }
    if bytes.len() > MAX_PROFILE_BYTES {
        return failed(result, "input_too_large");
    }
    result["profile_id"] = json!(hex::encode(digest(&SHA256, bytes).as_ref()));
    let Ok(input) = std::str::from_utf8(bytes) else {
        return failed(result, "invalid_encoding");
    };
    let profile = match format {
        "clash" => match state {
            Some(dir) => cn_ir::clash::import_clash_cached(input, dir),
            None => import_clash_yaml(input),
        }
        .ok(),
        "singbox" => import_singbox_json(input).ok(),
        "surge" => import_surge_cached(input, base, state)
            .ok()
            .map(|(profile, warnings)| {
                result["warnings"] = json!(warnings);
                profile
            }),
        _ => return failed(result, "unsupported_format"),
    };
    let Some(profile) = profile else {
        return failed(result, "invalid_profile");
    };
    let nodes = profile
        .nodes
        .iter()
        .filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
        .count();
    result["counts"] =
        json!({"nodes":nodes,"groups":profile.groups.len(),"rules":profile.rules.len()});
    if !profile.proxy_providers.is_empty()
        || profile
            .groups
            .iter()
            .any(|g| g.selection != Default::default())
    {
        result["group_members"] = profile
            .groups
            .iter()
            .map(|g| (g.name.clone(), json!(g.proxies)))
            .collect::<serde_json::Map<_, _>>()
            .into();
    }
    let Some(query) = query else {
        return result;
    };
    if profile.mode != RoutingMode::Rule {
        return failed(result, "unsupported_mode");
    }
    if query.domain.is_none() && query.destination.is_none()
        || query.domain.is_some_and(|name| {
            name.is_empty()
                || name.len() > 255
                || name.chars().any(|c| c.is_whitespace() || c.is_control())
        })
        || query.network.is_some_and(|n| !matches!(n, "tcp" | "udp"))
    {
        return failed(result, "invalid_query");
    }
    let rule_set_dir = rule_set_dir.or(if format == "surge" { base } else { None });
    let Ok(catalog) = RuleCatalog::from_profile(&profile, rule_set_dir, geoip_path, geosite_path)
    else {
        return failed(result, "invalid_profile");
    };
    let Ok(table) = RuleTable::compile_profile(&profile, &catalog) else {
        return failed(result, "invalid_profile");
    };
    result["decision"] = match table.evaluate(query) {
        Decision::Matched {
            index,
            kind,
            target,
        } => {
            let mut value =
                json!({"status":"matched","rule_index":index,"kind":kind,"target":target});
            let steps = table.explain_sub_rules(index, query);
            if !steps.is_empty() {
                value["sub_rules"] = json!(steps);
            }
            value
        }
        Decision::NeedsAddress { index } => json!({"status":"needs_address","rule_index":index}),
        Decision::NoMatch => json!({"status":"no_match"}),
    };
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn sample_profile_is_fictional_and_imports() {
        let ir = cn_ir::clash::import_clash_yaml(super::sample_profile()).unwrap();
        assert_eq!((ir.groups.len(), ir.rules.len()), (4, 7));
        let proxies: Vec<_> = ir
            .nodes
            .iter()
            .filter(|n| {
                !matches!(
                    n.name.as_str(),
                    "DIRECT" | "REJECT" | "REJECT-DROP" | "GLOBAL"
                )
            })
            .collect();
        assert_eq!(proxies.len(), 5);
        for node in proxies {
            let server = &node.server;
            let reserved = server.ends_with(".example")
                || ["192.0.2.", "198.51.100.", "203.0.113."]
                    .iter()
                    .any(|net| server.starts_with(net));
            assert!(reserved, "{server} is not a reserved sample address");
        }
        for line in super::sample_profile().lines() {
            if let Some((_, value)) = line.trim().split_once("password:") {
                assert_eq!(value.trim(), "sample-not-a-secret");
            }
        }
        let report = super::inspect("clash", super::sample_profile().as_bytes(), None);
        assert_eq!(report["status"], "ok");
        assert_eq!(report["counts"]["nodes"], 5);
    }

    use super::*;
    #[test]
    fn replays_shared_offline_decisions() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../fixtures/client-contract/cases.json"))
                .unwrap();
        let profile = fixture["profile_utf8"].as_str().unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let host = case["destination"].as_str().unwrap();
            let ip = host.parse().ok();
            let query = Query {
                domain: ip.is_none().then_some(host),
                destination: ip,
                ..Query::default()
            };
            let report = inspect("clash", profile.as_bytes(), Some(&query));
            assert_eq!(
                report["profile_id"],
                "85c9f01188f2e92ef20e072fda95360f16f18512c762816d5624b27617fce489"
            );
            assert_eq!(report["decision"], case["expected"]);
            assert_eq!(report["status"], "ok");
        }
    }
    #[test]
    fn import_boundaries_are_redacted() {
        for (bytes, category) in [
            (&[][..], "empty_profile"),
            (&[0xff][..], "invalid_encoding"),
            (b"[private: token".as_slice(), "invalid_profile"),
        ] {
            let report = inspect("clash", bytes, None);
            assert_eq!(report["error"]["category"], category);
            assert!(!report.to_string().contains("private"));
        }
        let mut bytes = b"rules: ['MATCH,DIRECT']\n#".to_vec();
        bytes.resize(MAX_PROFILE_BYTES, b'x');
        assert_eq!(inspect("clash", &bytes, None)["status"], "ok");
        bytes.push(b'x');
        assert_eq!(
            inspect("clash", &bytes, None)["error"]["category"],
            "input_too_large"
        );
    }
    #[test]
    fn inline_rule_providers_and_builtin_geoip_lan_explain_offline() {
        let yaml = b"\
rule-providers:
  ads:
    type: inline
    behavior: domain
    payload:
      - '+.ad.test'
rules:
  - RULE-SET,ads,REJECT
  - GEOIP,LAN,DIRECT,no-resolve
  - MATCH,DIRECT
";
        let ad_q = Query {
            domain: Some("track.ad.test"),
            ..Query::default()
        };
        let ad_res = inspect("clash", yaml, Some(&ad_q));
        assert_eq!(ad_res["status"], "ok");
        assert_eq!(
            ad_res["decision"],
            json!({"status":"matched","rule_index":0,"kind":"RULE-SET","target":"REJECT"})
        );

        let lan_q = Query {
            destination: Some("192.168.10.20".parse().unwrap()),
            ..Query::default()
        };
        let lan_res = inspect("clash", yaml, Some(&lan_q));
        assert_eq!(
            lan_res["decision"],
            json!({"status":"matched","rule_index":1,"kind":"GEOIP","target":"DIRECT"})
        );
    }
}
