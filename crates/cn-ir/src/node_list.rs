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

#[derive(Clone, Copy)]
pub enum Target { Clash, SingBox, UriList }

// Detection belongs to offline conversion, never to persisted provider formats.
#[derive(Clone, Copy, Deserialize)]
pub enum Source {
    #[serde(rename = "auto")]
    Auto,
    #[serde(untagged)]
    Fixed(ProxyProviderFormat),
}

impl Source {
    // Select one strict parser per file. Never retry malformed documents as
    // another format, or interpret Base64 padding as a Surge assignment.
    pub fn resolve(self, text: &str) -> ProxyProviderFormat {
        use ProxyProviderFormat::*;
        if let Self::Fixed(format) = self { return format; }
        let text = text.trim_start();
        if let Some(object) = text.strip_prefix('{') {
            return if object.trim_start().starts_with("\"outbounds\"") { SingBox } else { Clash };
        }
        let first = text.lines().map(str::trim).find(|line| {
            !line.is_empty() && !line.starts_with(['#', ';']) && !line.starts_with("//")
        }).unwrap_or_default();
        if first == "---" || first.split_once(':').is_some_and(|(k, _)| {
            matches!(k.trim_end(), "proxies" | "\"proxies\"" | "'proxies'")
        }) { return Clash; }
        if first.split_once('=').is_some_and(|(name, value)| !name.contains("://") && value.contains(',')) {
            return SurgeList;
        }
        UriList
    }
}

// Diagnostics must not carry node names, URLs, raw parser errors or credentials.
#[derive(Debug, Error)]
pub enum Error {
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
    #[error("target cannot represent selected node {0}")]
    Unsupported(usize),
    #[error("the exported list cannot be read back without changing nodes or their dependencies")]
    Lossy,
}

pub struct Conversion {
    include: Option<Regex>,
    exclude: Option<Regex>,
    deduplicate: bool,
    remaining: usize,
    sources: usize,
    nodes: Vec<OutboundNode>,
    filtered: usize,
    duplicates: usize,
    names: HashMap<String, usize>,
}

pub struct Converted {
    pub nodes: usize,
    pub filtered: usize,
    pub duplicates: usize,
    pub document: Zeroizing<String>,
}

impl Conversion {
    pub fn new(include: Option<&str>, exclude: Option<&str>, deduplicate: bool) -> Result<Self, Error> {
        let compile = |s: Option<&str>| s.map(Regex::new).transpose().map_err(|_| Error::Filter);
        Ok(Self {
            include: compile(include)?, exclude: compile(exclude)?, deduplicate,
            remaining: LIMIT, sources: 0, nodes: Vec::new(), filtered: 0, duplicates: 0,
            names: HashMap::new(),
        })
    }

    pub fn remaining_bytes(&self) -> usize { self.remaining }

    /// Consume the builder so an error cannot result in publishing a partial list.
    pub fn add(mut self, format: ProxyProviderFormat, text: &str) -> Result<Self, Error> {
        self.remaining = self.remaining.checked_sub(text.len()).ok_or(Error::Size)?;
        self.sources += 1;
        let input = self.sources;
        let nodes = parse_nodes(format, text, true).map_err(|e| {
            match e.path.strip_prefix("subscription line ").and_then(|s| s.parse().ok()) {
                Some(line) => Error::Link { input, line },
                None => Error::Invalid(input),
            }
        })?;
        if nodes.is_empty() { return Err(Error::Invalid(input)); }
        for (index, node) in nodes.into_iter().enumerate() {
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
                if !self.deduplicate || self.nodes[previous] != node {
                    return Err(Error::Duplicate { input, node: index + 1 });
                }
                self.duplicates += 1;
                continue;
            }
            self.names.insert(node.name.clone(), self.nodes.len());
            self.nodes.push(node);
        }
        Ok(self)
    }

    pub fn finish(mut self, target: Target, sort: bool) -> Result<Converted, Error> {
        if self.nodes.is_empty() { return Err(Error::Empty); }
        drop(self.names);
        if sort { self.nodes.sort_unstable_by(|a, b| a.name.cmp(&b.name)); }
        #[derive(Serialize)]
        struct Clash { proxies: Vec<serde_yaml::Mapping> }
        #[derive(Serialize)]
        struct SingBox { outbounds: Vec<serde_json::Value> }
        let (format, rendered) = match target {
            Target::UriList => {
                let mut links = Zeroizing::new(String::new());
                for (index, node) in self.nodes.iter().enumerate() {
                    let start = links.len();
                    crate::subscription::share::write_link(node, &mut links).ok_or(Error::Unsupported(index + 1))?;
                    if links.len() - start > 16384 { return Err(Error::Unsupported(index + 1)); }
                    links.push('\n');
                    if links.len() > LIMIT { return Err(Error::Size); }
                }
                (ProxyProviderFormat::UriList, std::mem::take(&mut *links))
            }
            Target::Clash => {
                let proxies = self.nodes.iter().enumerate().map(|(i, n)| {
                    export_clash_node(n, i).map_err(|_| Error::Unsupported(i + 1))
                }).collect::<Result<_, _>>()?;
                (ProxyProviderFormat::Clash, serde_yaml::to_string(&Clash { proxies }).map_err(|_| Error::Lossy)?)
            }
            Target::SingBox => {
                let outbounds = self.nodes.iter().enumerate().map(|(i, n)| {
                    export_singbox_node(n, i).map_err(|_| Error::Unsupported(i + 1))
                }).collect::<Result<_, _>>()?;
                (ProxyProviderFormat::SingBox, serde_json::to_string_pretty(&SingBox { outbounds }).map_err(|_| Error::Lossy)?)
            }
        };
        let document = Zeroizing::new(rendered);
        if document.len() > LIMIT { return Err(Error::Size); }
        let readback = parse_nodes(format, &document, true).map_err(|_| Error::Lossy)?;
        if readback != self.nodes { return Err(Error::Lossy); }
        Ok(Converted { nodes: self.nodes.len(), filtered: self.filtered, duplicates: self.duplicates, document })
    }
}
