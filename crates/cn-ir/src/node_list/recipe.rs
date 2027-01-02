//! Local transformations for explicit, versioned node-list recipes. No code,
//! remote URLs, DNS lookups, paths, or secret field access in the recipe language.
use super::{Conversion, Error, Selected};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    version: u8,
    steps: Vec<Step>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
enum Step {
    Keep { when: Condition },
    Remove { when: Condition },
    Rename { pattern: String, replacement: String },
    Prefix { text: String },
    Suffix { text: String },
    Sort { by: Key, #[serde(default)] descending: bool },
    Priority { patterns: Vec<String> },
    Set { when: Condition, udp: Option<bool>, tfo: Option<bool> },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Key { Name, Protocol, Port, Source }

#[derive(Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Condition {
    name: Option<String>,
    protocols: Option<Vec<String>>,
    min_port: Option<u16>,
    max_port: Option<u16>,
    source: Option<usize>,
    tls: Option<bool>,
    udp: Option<bool>,
    ipv6: Option<bool>,
}

#[derive(Serialize)]
pub struct Counts {
    step: usize,
    before: usize,
    removed: usize,
    changed: usize,
    after: usize,
}

fn pattern(value: &str) -> Option<Regex> {
    if value.is_empty() || value.len() > 1024 { return None; }
    regex::RegexBuilder::new(value).size_limit(1 << 20).build().ok()
}

fn plain(text: &str) -> bool {
    text.len() <= 256 && !text.chars().any(char::is_control)
}

impl Condition {
    fn compile(&self) -> Option<impl Fn(&Selected) -> bool + '_> {
        if self.min_port == Some(0) || self.source == Some(0)
            || self.min_port.unwrap_or(1) > self.max_port.unwrap_or(u16::MAX)
            || self.protocols.as_ref().is_some_and(|v| v.is_empty() || v.len() > 32 || v.iter().any(|p| p.is_empty() || !plain(p)))
            || (self.name.is_none() && self.protocols.is_none() && self.min_port.is_none() && self.max_port.is_none()
                && self.source.is_none() && self.tls.is_none() && self.udp.is_none() && self.ipv6.is_none()) { return None; }
        let regex = match &self.name { None => None, Some(p) => Some(pattern(p)?) };
        Some(move |item: &Selected| {
            let n = &item.node;
            self.source.is_none_or(|v| v == item.input)
                && self.min_port.is_none_or(|v| n.port >= v) && self.max_port.is_none_or(|v| n.port <= v)
                && self.tls.is_none_or(|v| n.tls.as_ref().is_some_and(|t| t.enabled) == v)
                && self.udp.is_none_or(|v| n.udp == v)
                && self.ipv6.is_none_or(|v| n.server.parse::<std::net::Ipv6Addr>().is_ok() == v)
                && self.protocols.as_ref().is_none_or(|kinds| kinds.iter().any(|p| p.eq_ignore_ascii_case(n.kind().display_badge())))
                && regex.as_ref().is_none_or(|p| p.is_match(&n.name))
        })
    }
}

impl Recipe {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > 65536 { return Err(Error::Size); }
        serde_json::from_slice(bytes).map_err(|_| Error::Recipe(0))
    }

    pub(super) fn apply(&self, list: &mut Conversion) -> Result<(), Error> {
        if self.version != 1 || !(1..=32).contains(&self.steps.len()) { return Err(Error::Recipe(0)); }
        list.names = HashMap::new();
        for (i, op) in self.steps.iter().enumerate() {
            let step = i + 1;
            let before = list.nodes.len();
            let changed = op.apply(&mut list.nodes).ok_or(Error::Recipe(step))?;
            let after = list.nodes.len();
            if after == 0 { return Err(Error::EmptyStep(step)); }
            let removed = before - after;
            list.filtered += removed;
            list.steps.push(Counts { step, before, removed, changed, after });
        }
        Ok(())
    }
}

impl Step {
    fn apply(&self, entries: &mut Vec<Selected>) -> Option<usize> {
        match self {
            Self::Keep { when } | Self::Remove { when } => {
                let matches = when.compile()?;
                let keep = matches!(self, Self::Keep { .. });
                entries.retain(|node| matches(node) == keep);
                let names: HashSet<_> = entries.iter().map(|s| s.node.name.as_str()).collect();
                if entries.iter().any(|s| s.node.dialer_proxy.as_deref().is_some_and(|v| !names.contains(v))) { return None; }
                Some(0)
            }
            Self::Sort { by, descending } => {
                let previous: Vec<_> = entries.iter().map(|n| (n.input, n.ordinal)).collect();
                entries.sort_by(|a,b| {
                    let order = match by {
                        Key::Name => a.node.name.cmp(&b.node.name),
                        Key::Protocol => a.node.kind().display_badge().cmp(b.node.kind().display_badge()),
                        Key::Port => a.node.port.cmp(&b.node.port),
                        Key::Source => (a.input, a.ordinal).cmp(&(b.input, b.ordinal)),
                    };
                    if *descending { order.reverse() } else { order }
                });
                Some(moved(entries, previous))
            }
            Self::Priority { patterns } => {
                if !(1..=16).contains(&patterns.len()) { return None; }
                let rules: Vec<_> = patterns.iter().map(|s| pattern(s)).collect::<Option<_>>()?;
                let previous: Vec<_> = entries.iter().map(|n| (n.input, n.ordinal)).collect();
                entries.sort_by_cached_key(|e| rules.iter().position(|r| r.is_match(&e.node.name)).unwrap_or(rules.len()));
                Some(moved(entries, previous))
            }
            Self::Set { when, udp, tfo } => {
                if udp.is_none() && tfo.is_none() { return None; }
                let matches = when.compile()?;
                let mut changed = 0;
                for item in entries {
                    if !matches(item) { continue; }
                    let n = &mut item.node;
                    let old = (n.udp, n.tfo);
                    if let Some(v) = udp { n.udp = *v; }
                    if let Some(v) = tfo { n.tfo = *v; }
                    changed += usize::from(old != (n.udp, n.tfo));
                }
                Some(changed)
            }
            Self::Rename { pattern: regex, replacement } if plain(replacement) => {
                let re = pattern(regex)?;
                rename(entries, |name| {
                    // One replacement per match, literal text. Bound expansion
                    // before allocating a long replacement for a short pattern.
                    let mut output = String::new();
                    let mut end = 0;
                    for m in re.find_iter(name) {
                        if output.len() + m.start() - end + replacement.len() > 1024 { return None; }
                        output.push_str(&name[end..m.start()]);
                        output.push_str(replacement);
                        end = m.end();
                    }
                    output.push_str(&name[end..]);
                    Some(output)
                })
            }
            Self::Prefix { text } if plain(text) => rename(entries, |name| Some(format!("{text}{name}"))),
            Self::Suffix { text } if plain(text) => rename(entries, |name| Some(format!("{name}{text}"))),
            _ => None,
        }
    }
}

fn moved(entries: &[Selected], previous: Vec<(usize, usize)>) -> usize {
    entries.iter().zip(previous).filter(|(item, pos)| (item.input, item.ordinal) != *pos).count()
}

fn rename(entries: &mut [Selected], operation: impl Fn(&str) -> Option<String>) -> Option<usize> {
    let mut names = HashMap::new();
    let mut unique = HashSet::new();
    let mut budget = super::LIMIT;
    for item in entries.iter() {
        let old = item.node.name.as_str();
        let name = operation(old)?;
        budget = budget.checked_sub(name.len())?;
        if name.trim().is_empty() || name.len() > 1024 || name.chars().any(char::is_control)
            || matches!(name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP" | "GLOBAL") || !unique.insert(name.clone()) { return None; }
        if name != old { names.insert(old.to_owned(), name); }
    }
    let mut changed = 0;
    for item in entries {
        let n = &mut item.node;
        let renamed = names.get(&n.name);
        let via = n.dialer_proxy.as_ref().and_then(|d| names.get(d));
        if renamed.is_some() || via.is_some() { changed += 1; }
        if let Some(value) = renamed { n.name.clone_from(value); }
        if let Some(value) = via { n.dialer_proxy = Some(value.clone()); }
    }
    Some(changed)
}
