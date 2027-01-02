//! Offline provider parsing and deterministic policy group expansion.
use crate::{
    clash::{self, ImportError},
    model::*,
    singbox, subscription, surge,
};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::Read,
    path::Path,
};

type Result<T> = std::result::Result<T, ImportError>;
pub const LIMIT: usize = 8 * 1024 * 1024;
fn invalid(reason: &'static str) -> ImportError {
    ImportError {
        path: "proxy-providers".into(),
        reason,
    }
}

pub fn fingerprint(spec: &ProxyProviderSpec) -> String {
    let source = spec
        .url
        .as_deref()
        .or(spec.path.as_deref())
        .unwrap_or_default();
    format!("{:x}", Sha256::digest(source.as_bytes()))
}

pub fn validate(name: &str, spec: &ProxyProviderSpec) -> Result<()> {
    if name.trim().is_empty()
        || name.starts_with('.')
        || name.len() > 180
        || name
            .chars()
            .any(|c| !c.is_alphanumeric() && !" ._-".contains(c))
    {
        return Err(invalid("invalid provider name"));
    }
    match spec.kind {
        ProxyProviderKind::Http => {
            if !spec
                .url
                .as_deref()
                .and_then(|u| url::Url::parse(u).ok())
                .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
            {
                return Err(invalid("expected HTTP(S) provider URL"));
            }
        }
        ProxyProviderKind::File => {
            if spec.url.is_some() || spec.path.as_deref().unwrap_or_default().trim().is_empty() {
                return Err(invalid("expected provider file path"));
            }
        }
    }
    let _ = filters(&spec.filter, &spec.exclude_filter, "proxy-providers")?;
    Ok(())
}

fn filters(
    allow: &Option<String>,
    deny: &Option<String>,
    path: &str,
) -> Result<impl Fn(&str) -> bool> {
    let compile = |s: &Option<String>, key: &str| {
        s.as_deref()
            .map(Regex::new)
            .transpose()
            .map_err(|_| ImportError {
                path: format!("{path}.{key}"),
                reason: "invalid regular expression (regex)",
            })
    };
    let allow = compile(allow, "filter")?;
    let deny = compile(deny, "exclude-filter")?;
    Ok(move |name: &str| {
        allow.iter().all(|r| r.is_match(name)) && !deny.as_ref().is_some_and(|r| r.is_match(name))
    })
}

pub fn parse(spec: &ProxyProviderSpec, input: &str) -> Result<Vec<OutboundNode>> {
    let mut nodes = parse_nodes(spec.format, input, false)?;
    let keep = filters(&spec.filter, &spec.exclude_filter, "proxy-providers")?;
    nodes.retain(|n| keep(&n.name));
    if nodes.is_empty() {
        return Err(invalid("empty provider"));
    }
    Ok(nodes)
}

pub(crate) fn parse_nodes(format: ProxyProviderFormat, input: &str, nodes_only: bool) -> Result<Vec<OutboundNode>> {
    if input.len() > LIMIT {
        return Err(invalid("provider too large"));
    }
    let nodes = match format {
        ProxyProviderFormat::UriList => subscription::parse_links(input, nodes_only)?,
        format => {
            let profile = match format {
                ProxyProviderFormat::Clash => {
                    let map = clash::parse_mapping(input)?;
                    if map.len() != 1 || !map.contains_key("proxies") {
                        return Err(invalid("expected proxies list"));
                    }
                    clash::import_mapping(map)?
                }
                ProxyProviderFormat::SurgeList => {
                    if input.lines().any(|s| {
                        s.trim_start().starts_with("#!")
                            || (s.trim_start().starts_with('[') && !s.contains('='))
                    }) {
                        return Err(invalid("expected Surge proxy lines"));
                    }
                    let (profile, warnings) = surge::import_surge_with_base(
                        &format!("[Proxy]\n{input}\n[Rule]\nFINAL,DIRECT"), None,
                    )?;
                    if nodes_only && !warnings.is_empty() {
                        return Err(invalid("unsupported Surge proxy options"));
                    }
                    profile
                }
                ProxyProviderFormat::SingBox => singbox::import_document(input, nodes_only)?,
                ProxyProviderFormat::UriList => unreachable!(),
            };
            if !profile.groups.is_empty() {
                return Err(invalid("provider groups are unsupported"));
            }
            profile
                .nodes
                .into_iter()
                .filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
                .collect()
        }
    };
    Ok(nodes)
}

// A YAML envelope preserves the original dialect for revalidation when filters change.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Cache {
    pub source_sha256: String,
    pub payload: String,
}
impl Cache {
    pub fn encode(spec: &ProxyProviderSpec, payload: String) -> Result<String> {
        serde_yaml::to_string(&Self {
            source_sha256: fingerprint(spec),
            payload,
        })
        .map_err(|_| invalid("cannot encode provider"))
    }
    pub fn load(state: &Path, name: &str, spec: &ProxyProviderSpec) -> Result<Vec<OutboundNode>> {
        validate(name, spec)?;
        let file = std::fs::File::open(state.join("providers").join(format!("{name}.yaml")))
            .map_err(|_| invalid("missing provider cache; run cn sub update"))?;
        let cache: Self = serde_yaml::from_reader(file.take((LIMIT * 6 + 1024) as u64))
            .map_err(|_| invalid("invalid provider cache"))?;
        cache.verify(spec)?;
        parse(spec, &cache.payload).map_err(|_| invalid("invalid provider payload"))
    }

    fn verify(&self, spec: &ProxyProviderSpec) -> Result<()> {
        if self.source_sha256 != fingerprint(spec) || self.payload.len() > LIMIT {
            return Err(invalid("provider source changed; run cn sub update"));
        }
        Ok(())
    }

    /// A private export must use the exact bytes whose metadata was reviewed,
    /// not the payload of another source or a partially committed refresh.
    pub fn reviewed(raw: &[u8], spec: &ProxyProviderSpec, sha256: &str) -> Result<Self> {
        let cache: Self = serde_yaml::from_slice(raw).map_err(|_| invalid("invalid provider cache"))?;
        cache.verify(spec)?;
        if format!("{:x}", Sha256::digest(cache.payload.as_bytes())) != sha256 {
            return Err(invalid("provider cache changed"));
        }
        Ok(cache)
    }
}

pub(crate) fn resolve(
    p: &mut IrProfile,
    state: Option<&Path>,
    builtin: usize,
    provider_order: &[String],
) -> Result<()> {
    let local_end = p.nodes.len();
    let mut ranges = HashMap::new();
    for name in provider_order {
        let spec = &p.proxy_providers[name];
        validate(name, spec)?;
        let start = p.nodes.len();
        if let Some(dir) = state {
            p.nodes.extend(Cache::load(dir, name, spec)?);
        }
        ranges.insert(name.clone(), start..p.nodes.len());
    }
    let kinds: HashMap<_, _> = p
        .nodes
        .iter()
        .map(|n| (n.name.clone(), n.kind().display_badge()))
        .collect();
    let ids: HashMap<_, _> = p
        .groups
        .iter()
        .enumerate()
        .map(|(i, g)| (g.name.clone(), i))
        .collect();
    let mut remaining = vec![0; p.groups.len()];
    let mut dependents = vec![Vec::new(); p.groups.len()];
    let mut ready = VecDeque::new();
    for (i, g) in p.groups.iter().enumerate() {
        for name in &g.selection.include_other_group {
            let &id = ids
                .get(name)
                .ok_or_else(|| invalid("unknown include-other-group"))?;
            dependents[id].push(i);
            remaining[i] += 1;
        }
        if remaining[i] == 0 {
            ready.push_back(i);
        }
    }
    let mut pending = vec![false; p.groups.len()];
    while let Some(i) = ready.pop_front() {
        let g = &p.groups[i];
        let s = &g.selection;
        let path = format!("proxy-groups[{i}]");
        let keep = filters(&s.filter, &s.exclude_filter, &path)?;
        let mut members = g.proxies.clone();
        if s.include_all_proxies {
            members.extend(p.nodes[builtin..local_end].iter().map(|n| n.name.clone()));
        }
        for other in &s.include_other_group {
            let id = ids[other];
            pending[i] |= pending[id];
            members.extend(p.groups[id].proxies.iter().cloned());
        }
        if s.providers.iter().any(|name| !ranges.contains_key(name)) {
            return Err(invalid("unknown proxy provider"));
        }
        let sources = if s.include_all_providers {
            provider_order
        } else {
            &s.providers
        };
        for source in sources {
            let range = ranges
                .get(source)
                .ok_or_else(|| invalid("unknown proxy provider"))?;
            pending[i] |= state.is_none();
            members.extend(p.nodes[range.clone()].iter().map(|n| n.name.clone()));
        }
        let mut seen = HashSet::new();
        members.retain(|name| {
            keep(name)
                && !kinds.get(name).is_some_and(|ty| {
                    let full_name = match *ty {
                        "HY1" => "hysteria",
                        "HY2" => "hysteria2",
                        "WG" => "wireguard",
                        "AWG" => "amnezia-wg",
                        "NAIVE" => "naiveproxy",
                        other => other,
                    };
                    s.exclude_type
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(ty) || t.eq_ignore_ascii_case(full_name))
                })
                && seen.insert(name.clone())
        });
        if members.is_empty() && !pending[i] {
            return Err(ImportError {
                path: format!("{path}.proxies"),
                reason: "expected at least one member",
            });
        }
        if s.relay && !pending[i] {
            if members.len() < 2 {
                return Err(ImportError {
                    path: format!("{path}.type"),
                    reason: "unsupported group type: relay requires two or more nodes",
                });
            }
            let mut prev = members[0].clone();
            for (j, name) in members.iter().enumerate().skip(1) {
                let mut hop = p
                    .find_node(name)
                    .filter(|n| {
                        n.dialer_proxy.is_none()
                            && !matches!(
                                n.kind(),
                                ProtocolKind::Direct
                                    | ProtocolKind::Reject
                                    | ProtocolKind::RejectDrop
                            )
                    })
                    .cloned()
                    .ok_or_else(|| invalid("relay requires plain downstream nodes"))?;
                hop.name = format!("{}#relay-{j}", g.name);
                hop.dialer_proxy = Some(prev);
                prev = hop.name.clone();
                p.nodes.push(hop);
            }
            members = vec![prev];
        }
        p.groups[i].proxies = members;
        for &next in &dependents[i] {
            remaining[next] -= 1;
            if remaining[next] == 0 {
                ready.push_back(next);
            }
        }
    }
    if remaining.iter().any(|&n| n != 0) {
        return Err(invalid("cyclic include-other-group reference"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_filters_and_relay() {
        let p=clash::import_clash_yaml(r#"
proxies:
  - {name: A, type: socks5, server: localhost, port: 1080}
  - {name: B, type: http, server: localhost, port: 8080}
  - {name: C, type: http, server: localhost, port: 8081}
proxy-groups:
  - {name: pick, type: select, include-all-proxies: true, filter: '^[ABC]', exclude-filter: C, exclude-type: socks5}
  - {name: chain, type: relay, proxies: [A, B, C]}
"#).unwrap();
        assert_eq!(p.groups[0].proxies, ["B"]);
        let end = p.find_node(&p.groups[1].proxies[0]).unwrap();
        let mid = p.find_node(end.dialer_proxy.as_deref().unwrap()).unwrap();
        assert_eq!(mid.dialer_proxy.as_deref(), Some("A"));
        assert!(p.find_node("C").unwrap().dialer_proxy.is_none());
    }

    #[test]
    fn surge_forward_includes_and_cycles() {
        let p=surge::import_surge_conf("[Proxy]\nOne = http, localhost, 80\n[Proxy Group]\nCombined=select, include-other-group=\"A,B\", policy-regex-filter=^One\nA=select,DIRECT\nB=select,include-all-proxies=true\nExternal=select,policy-path=list.txt\n[Rule]\nFINAL,Combined").unwrap();
        assert_eq!(p.groups[0].proxies, ["One"]);
        assert_eq!(
            p.proxy_providers["surge-1"].path.as_deref(),
            Some("list.txt")
        );
        let err=surge::import_surge_conf("[Proxy Group]\nA=select,include-other-group=B\nB=select,include-other-group=A\n[Rule]\nFINAL,A").unwrap_err();
        assert!(err.reason.contains("cyclic include-other-group"));
        let err = clash::import_clash_yaml(
            "proxy-groups: [{name: g, type: select, proxies: [DIRECT], filter: '['}]",
        )
        .unwrap_err();
        assert!(err.reason.contains("regex"));
    }

    #[test]
    fn provider_formats_and_filters() {
        let mut spec: ProxyProviderSpec = serde_json::from_value(
            serde_json::json!({"type":"file","path":"list","filter":"^A","exclude-filter":"bad"}),
        )
        .unwrap();
        for (format, input) in [
            (
                ProxyProviderFormat::Clash,
                "proxies: [{name: A, type: http, server: localhost, port: 8080}]",
            ),
            (
                ProxyProviderFormat::SurgeList,
                "A=http,localhost,8080\nAbad=http,localhost,8081",
            ),
            (
                ProxyProviderFormat::UriList,
                "socks5://localhost:1080#A\nsocks5://localhost:1081#B",
            ),
        ] {
            spec.format = format;
            let nodes = parse(&spec, input).unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].name, "A");
        }
    }
}
