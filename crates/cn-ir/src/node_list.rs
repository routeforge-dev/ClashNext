//! Offline conversion of node lists, never profiles. No implicit listeners or routes.
use crate::{
    export::export_clash_node,
    model::{OutboundNode, OutboundSettings, ProxyProviderFormat},
    providers::{parse_nodes, LIMIT},
    singbox::export_singbox_node,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    Clash,
    #[serde(alias = "singbox")]
    SingBox,
    UriList, SurgeList, SurgeMac, Loon, Qx, Surfboard, Egern, Shadowrocket,
    Stash, Mihomo, Json, V2ray,
}

mod dialects;

mod surge;
pub mod recipe;

// Detection belongs to offline conversion, never to persisted provider formats.
#[derive(Clone, Copy, Deserialize)]
pub enum Source {
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "qx")]
    Qx,
    #[serde(rename = "loon")]
    Loon,
    #[serde(untagged)]
    Fixed(ProxyProviderFormat),
}

impl Source {
    // Select one strict parser per file. Never retry malformed documents as
    // another format, or interpret Base64 padding as a Surge assignment.
    fn resolve(self, text: &str) -> Self {
        use ProxyProviderFormat::*;
        if !matches!(self, Self::Auto) { return self; }
        let text = text.trim_start();
        if let Some(object) = text.strip_prefix('{') {
            return Self::Fixed(if object.trim_start().starts_with("\"outbounds\"") { SingBox } else { Clash });
        }
        let first = text.lines().map(str::trim).find(|line| {
            !line.is_empty() && !line.starts_with(['#', ';']) && !line.starts_with("//")
        }).unwrap_or_default();
        if first == "---" || first.split_once(':').is_some_and(|(k, _)| {
            matches!(k.trim_end(), "proxies" | "\"proxies\"" | "'proxies'")
        }) { return Self::Fixed(Clash); }
        if let Some((name, body)) = first.split_once('=').filter(|(name, body)| !name.contains("://") && body.contains(',')) {
            if matches!(name.trim(), "shadowsocks" | "http" | "socks5") && body.split(',').next().is_some_and(|v| v.contains(':')) {
                return Self::Qx;
            }
            // Basic Loon HTTP and SOCKS lines also parse as Surge. Pick Loon
            // for the entire document when it includes a positional SS row.
            if text.lines().any(|s| !s.trim_start().starts_with(['#', ';', '/']) && s.split_once('=')
                .is_some_and(|(_, fields)| fields.split(',').next().is_some_and(|kind| kind.trim() == "shadowsocks"))) {
                return Self::Loon;
            }
            return Self::Fixed(SurgeList);
        }
        Self::Fixed(UriList)
    }
}

// Diagnostics must not carry node names, URLs, raw parser errors or credentials.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid or conflicting node-list recipe at step {0}")]
    Recipe(usize),
    #[error("invalid node name filter")]
    Filter,
    #[error("combined node lists exceed 8 MiB")]
    Size,
    #[error("invalid or unsupported node list in input {input}, line {line}")]
    Link { input: usize, line: usize },
    #[error("invalid or unsupported node list in input {0}")]
    Invalid(usize),
    #[error("duplicate name in input {input}, node {node}")]
    Duplicate { input: usize, node: usize },
    #[error("no nodes selected")]
    Empty,
    #[error("no nodes selected after recipe step {0}")]
    EmptyStep(usize),
    #[error("target cannot represent input {input}, node {node}{location}")]
    Unsupported { input: usize, node: usize, location: SourceLine },
    #[error("the exported list cannot be read back without changing nodes or their dependencies")]
    Lossy,
}

#[derive(Clone, Copy, Debug)]
pub struct SourceLine(pub Option<usize>);

impl std::fmt::Display for SourceLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(line) = self.0 { write!(f, ", line {line}")?; }
        Ok(())
    }
}

struct Selected {
    node: OutboundNode,
    input: usize,
    ordinal: usize,
    location: SourceLine,
}

impl Selected {
    fn unsupported(&self) -> Error {
        Error::Unsupported { input: self.input, node: self.ordinal, location: self.location }
    }
}

pub struct Conversion {
    include: Option<Regex>,
    exclude: Option<Regex>,
    deduplicate: bool,
    remaining: usize,
    sources: usize,
    nodes: Vec<Selected>,
    filtered: usize,
    duplicates: usize,
    names: HashMap<String, usize>,
    steps: Vec<recipe::Counts>,
}

pub struct Converted {
    pub nodes: usize,
    pub filtered: usize,
    pub duplicates: usize,
    pub document: Zeroizing<String>,
    pub steps: Vec<recipe::Counts>,
}

impl Conversion {
    pub fn new(include: Option<&str>, exclude: Option<&str>, deduplicate: bool) -> Result<Self, Error> {
        let compile = |s: Option<&str>| s.map(Regex::new).transpose().map_err(|_| Error::Filter);
        Ok(Self {
            include: compile(include)?, exclude: compile(exclude)?, deduplicate,
            remaining: LIMIT, sources: 0, nodes: Vec::new(), filtered: 0, duplicates: 0,
            names: HashMap::new(), steps: Vec::new(),
        })
    }

    pub fn remaining_bytes(&self) -> usize { self.remaining }

    /// Consume the builder so an error cannot result in publishing a partial list.
    pub fn add(self, format: ProxyProviderFormat, text: &str) -> Result<Self, Error> {
        self.add_source(Source::Fixed(format), text)
    }

    pub fn add_source(mut self, source: Source, text: &str) -> Result<Self, Error> {
        self.remaining = self.remaining.checked_sub(text.len()).ok_or(Error::Size)?;
        self.sources += 1;
        let input = self.sources;
        let normalized;
        let (format, text) = match source.resolve(text) {
            Source::Fixed(format) => (format, text),
            dialect @ (Source::Qx | Source::Loon) => {
                normalized = dialects::normalize(text, matches!(dialect, Source::Qx)).map_err(|line| Error::Link { input, line })?;
                (ProxyProviderFormat::SurgeList, normalized.as_str())
            }
            Source::Auto => unreachable!(),
        };
        let mut uri_lines = Vec::new();
        let nodes = match format {
            ProxyProviderFormat::UriList => crate::subscription::parse_located(text, true, Some(&mut uri_lines)),
            _ => parse_nodes(format, text, true),
        }.map_err(|e| {
            match e.path.strip_prefix("subscription line ").and_then(|s| s.parse().ok()) {
                Some(line) => Error::Link { input, line },
                None => Error::Invalid(input),
            }
        })?;
        if nodes.is_empty() { return Err(Error::Invalid(input)); }
        let line_based = matches!(format, ProxyProviderFormat::SurgeList);
        let mut lines = text.lines().enumerate().filter(|(_, line)| {
            let line = line.trim_start();
            !line.is_empty() && !line.starts_with([';', '#']) && !line.starts_with("//")
        });
        for (index, node) in nodes.into_iter().enumerate() {
            let location = SourceLine(if line_based { lines.next().map(|(i, _)| i + 1) } else { uri_lines.get(index).copied() });
            if matches!(node.settings, OutboundSettings::Direct | OutboundSettings::Reject { .. }) {
                return Err(Error::Invalid(input));
            }
            if self.include.as_ref().is_some_and(|re| !re.is_match(&node.name))
                || self.exclude.as_ref().is_some_and(|re| re.is_match(&node.name))
            {
                self.filtered += 1;
                continue;
            }
            if let Some(&previous) = self.names.get(&node.name) {
                if !self.deduplicate || self.nodes[previous].node != node {
                    return Err(Error::Duplicate { input, node: index + 1 });
                }
                self.duplicates += 1;
                continue;
            }
            self.names.insert(node.name.clone(), self.nodes.len());
            self.nodes.push(Selected { node, input, ordinal: index + 1, location });
        }
        Ok(self)
    }

    /// Only simple endpoints without implicit TLS identity, transport host or
    /// upstream dialer semantics can be pinned to an address without loss.
    pub fn resolution_hosts(&self) -> Result<std::collections::BTreeSet<&str>, Error> {
        let mut hosts = std::collections::BTreeSet::new();
        for entry in &self.nodes {
            let n = &entry.node;
            if n.server.parse::<std::net::IpAddr>().is_ok() { continue; }
            if n.tls.is_some() || n.dialer_proxy.is_some() || !matches!(&n.settings,
                OutboundSettings::Http { .. } | OutboundSettings::Socks { version: 5, .. }
                | OutboundSettings::Shadowsocks { plugin: None, .. }) { return Err(entry.unsupported()); }
            hosts.insert(n.server.as_str());
            if hosts.len() > 64 { return Err(Error::Size); }
        }
        Ok(hosts)
    }

    pub fn pin_addresses(mut self, answers: &std::collections::BTreeMap<String, std::net::IpAddr>) -> Result<Self, Error> {
        let hosts = self.resolution_hosts()?;
        if answers.len() != hosts.len() || hosts.into_iter().any(|s| !answers.contains_key(s)) { return Err(Error::Lossy); }
        for entry in &mut self.nodes {
            if let Some(ip) = answers.get(&entry.node.server) { entry.node.server = ip.to_string(); }
        }
        Ok(self)
    }

    /// The local script host sees classification data only. No labels, server
    /// addresses, credentials, protocol settings or original input strings.
    pub fn processor_input(&self) -> Result<String, Error> {
        if self.nodes.len() > 256 { return Err(Error::Size); }
        let nodes = self.nodes.iter().map(|entry| {
            let node = &entry.node;
            serde_json::json!({"source":entry.input,"ordinal":entry.ordinal,
                "protocol":node.kind().display_badge(),"port":node.port,
                "region":recipe::region_hint(&node.name),"udp":node.udp,
                "tls":node.tls.as_ref().is_some_and(|tls| tls.enabled),
                "ipv6":node.server.parse::<std::net::Ipv6Addr>().is_ok()})
        }).collect::<Vec<_>>();
        Ok(serde_json::json!({"argument":{"nodes":nodes,"sources":self.sources}}).to_string())
    }

    /// Explicit recipes run after the merge. Refuse an implicit final sort
    /// that could override the reviewed priority order.
    pub fn render(self, target: Target, sort: bool, recipe: Option<&recipe::Recipe>) -> Result<Converted, Error> {
        self.process(sort, recipe)?.finish(target, sort)
    }

    pub fn process(mut self, sort: bool, recipe: Option<&recipe::Recipe>) -> Result<Self, Error> {
        if let Some(chain) = recipe {
            if sort { return Err(Error::Recipe(0)); }
            chain.apply(&mut self)?;
        }
        Ok(self)
    }

    fn order(&mut self, sort: bool) -> Result<(), Error> {
        if self.nodes.is_empty() { return Err(Error::Empty); }
        self.names = HashMap::new();
        if sort { self.nodes.sort_unstable_by(|a, b| a.node.name.cmp(&b.node.name)); }
        Ok(())
    }

    /// Run the real encoders and readers over one prepared input. Drop each
    /// document before starting the next; no credentials or grant is returned.
    pub fn target_report(mut self, sort: bool) -> Result<serde_json::Value, Error> {
        use serde_json::json;
        use Target::*;
        self.order(sort)?;
        let mut targets = serde_json::Map::new();
        let dangling = if self.nodes.iter().any(|e| e.node.dialer_proxy.is_some()) {
            let names: std::collections::HashSet<_> = self.nodes.iter().map(|e| e.node.name.as_str()).collect();
            self.nodes.iter().find(|entry| entry.node.dialer_proxy.as_deref().is_some_and(|via| !names.contains(via)))
        } else { None };
        for (label, target) in [("clash",Clash), ("singbox",SingBox), ("uri-list",UriList), ("surge-list",SurgeList),
            ("surge-mac",SurgeMac), ("loon",Loon), ("qx",Qx), ("surfboard",Surfboard), ("egern",Egern),
            ("shadowrocket",Shadowrocket), ("stash",Stash), ("mihomo",Mihomo), ("json",Json), ("v2ray",V2ray)] {
            let value = match self.encode_verified(target) {
                Ok(bytes) => json!({"status":"verified", "bytes":bytes.len()}),
                Err(Error::Unsupported {input, node, location}) => {
                    let mut issue = json!({"status":"rejected","reason":"unsupported","input":input,"node":node});
                    if let Some(line) = location.0 { issue["line"] = json!(line); }
                    issue
                }
                Err(Error::Size) => json!({"status":"rejected","reason":"size"}),
                Err(Error::Lossy) => if let Some(entry) = dangling {
                    let mut issue = json!({"status":"rejected","reason":"dependency","input":entry.input,"node":entry.ordinal});
                    if let Some(line) = entry.location.0 { issue["line"] = json!(line); }
                    issue
                } else { json!({"status":"rejected","reason":"readback"}) },
                Err(other) => return Err(other),
            };
            targets.insert(label.into(), value);
        }
        Ok(json!({"status":"report","sources":self.sources,"nodes":self.nodes.len(),"filtered":self.filtered,
            "duplicates":self.duplicates,"steps":self.steps,"targets":targets}))
    }

    pub fn finish(mut self, target: Target, sort: bool) -> Result<Converted, Error> {
        self.order(sort)?;
        let document = self.encode_verified(target)?;
        Ok(Converted { nodes: self.nodes.len(), filtered: self.filtered, duplicates: self.duplicates, document, steps: self.steps })
    }

    fn encode_verified(&self, target: Target) -> Result<Zeroizing<String>, Error> {
        #[derive(Serialize)]
        struct Clash { proxies: Vec<serde_yaml::Mapping> }
        #[derive(Serialize)]
        struct SingBox { outbounds: Vec<serde_json::Value> }
        let (format, rendered) = match target {
            Target::UriList | Target::V2ray | Target::SurgeList | Target::SurgeMac |
            Target::Loon | Target::Surfboard | Target::Qx => {
                let mut links = Zeroizing::new(String::new());
                let uri = matches!(target, Target::UriList | Target::V2ray);
                let format = if uri { ProxyProviderFormat::UriList } else { ProxyProviderFormat::SurgeList };
                for entry in &self.nodes {
                    let start = links.len();
                    match target {
                        Target::UriList | Target::V2ray => crate::subscription::share::write_link(&entry.node, &mut links),
                        Target::SurgeList | Target::SurgeMac => surge::write_node(&entry.node, &mut links),
                        _ => dialects::line(target, &entry.node, &mut links),
                    }.ok_or_else(|| entry.unsupported())?;
                    if uri && links.len() - start > 16384 { return Err(entry.unsupported()); }
                    links.push('\n');
                    if links.len() > LIMIT || (uri && links.len() > LIMIT / 2) { return Err(Error::Size); }
                }
                if matches!(target, Target::V2ray) {
                    use base64::Engine;
                    links.pop();
                    let encoded = base64::engine::general_purpose::STANDARD.encode(links.as_bytes());
                    if encoded.len() > LIMIT / 2 { return Err(Error::Size); }
                    (format, encoded)
                } else { (format, std::mem::take(&mut *links)) }
            }
            Target::Clash | Target::Mihomo | Target::Stash | Target::Shadowrocket | Target::Json | Target::Egern => {
                let proxies = self.nodes.iter().enumerate().map(|(i, n)| dialects::object(n, i, target))
                    .collect::<Result<Vec<_>, _>>()?;
                let body = if matches!(target, Target::Json) {
                    serde_json::to_string_pretty(&proxies).map_err(|_| Error::Lossy)?
                } else { serde_yaml::to_string(&Clash { proxies }).map_err(|_| Error::Lossy)? };
                (ProxyProviderFormat::Clash, body)
            }
            Target::SingBox => {
                let outbounds = self.nodes.iter().enumerate().map(|(i, n)| {
                    export_singbox_node(&n.node, i).map_err(|_| n.unsupported())
                }).collect::<Result<_, _>>()?;
                (ProxyProviderFormat::SingBox, serde_json::to_string_pretty(&SingBox { outbounds }).map_err(|_| Error::Lossy)?)
            }
        };
        let document = Zeroizing::new(rendered);
        if document.len() > LIMIT { return Err(Error::Size); }
        let readback = dialects::readback(target, format, &document)?;
        if readback.len() != self.nodes.len() { return Err(Error::Lossy); }
        for (observed, entry) in readback.iter().zip(&self.nodes) {
            if observed != &entry.node { return Err(entry.unsupported()); }
        }
        Ok(document)
    }
}
