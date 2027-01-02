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
    Flag { remove: bool },
    Deduplicate { #[serde(default)] keep_last: bool },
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
    regions: Option<Vec<String>>,
    endpoint_valid: Option<bool>,
}

#[derive(Serialize)]
pub struct Counts {
    step: usize,
    before: usize,
    removed: usize,
    changed: usize,
    after: usize,
}

/// A single unambiguous label hint, never a measured exit location.
pub fn region_hint(name: &str) -> Option<&'static str> {
    let upper = if name.bytes().any(|b| b.is_ascii_lowercase()) {
        std::borrow::Cow::Owned(name.to_ascii_uppercase())
    } else {
        std::borrow::Cow::Borrowed(name)
    };
    let mut found = None;
    for (cc, aliases) in [
        ("HK", "香港|🇭🇰|HONG KONG|HONGKONG"),
        ("TW", "台湾|台灣|臺灣|🇹🇼|TAIWAN"),
        ("SG", "新加坡|狮城|🇸🇬|SINGAPORE"),
        ("JP", "日本|东京|東京|🇯🇵|JAPAN|TOKYO"),
        ("US", "美国|美國|🇺🇸|UNITED STATES|USA"),
        ("KR", "韩国|韓國|🇰🇷|KOREA"),
        ("GB", "英国|英國|🇬🇧|UNITED KINGDOM|UK"),
        ("DE", "德国|德國|🇩🇪|GERMANY"),
        ("CA", "加拿大|🇨🇦|CANADA"),
        ("FR", "法国|法國|🇫🇷|FRANCE"),
        ("AU", "澳大利亚|澳洲|🇦🇺|AUSTRALIA"),
        ("CN", "中国大陆|中国内地|🇨🇳|CHINA"),
    ] {
        // Match standalone country tags (including SG01), never US in RUSSIA.
        let word = |tag: &str| upper.split(|ch: char| !ch.is_ascii_alphabetic()).any(|s| s == tag);
        if word(cc) || aliases.split('|').any(|s| {
            if s.bytes().all(|b| b.is_ascii_alphabetic()) { word(s) } else { upper.contains(s) }
        }) {
            if found.is_some() {
                return None;
            }
            found = Some(cc);
        }
    }
    found
}

fn pattern(value: &str) -> Option<Regex> {
    if value.is_empty() || value.len() > 1024 { return None; }
    regex::RegexBuilder::new(value).size_limit(1 << 20).build().ok()
}

fn plain(text: &str) -> bool {
    text.len() <= 256 && !text.chars().any(char::is_control)
}

fn endpoint_valid(host: &str, port: u16) -> bool {
    if port == 0 { return false; }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !ip.is_unspecified() && !ip.is_multicast() && ip != std::net::Ipv4Addr::BROADCAST;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty() && host.len() <= 253 && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && host.split('.').all(|label| (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn flag_name(name: &str, remove: bool) -> Option<String> {
    let Some(region) = region_hint(name) else { return Some(name.to_owned()); };
    let flag: String = region.bytes().map(|c| char::from_u32(0x1f1e6 + u32::from(c - b'A')).unwrap()).collect();
    if remove {
        return Some(name.strip_prefix(&flag).map(str::trim_start).unwrap_or(name).to_owned());
    }
    if name.contains(&flag) { Some(name.to_owned()) } else { Some(format!("{flag} {name}")) }
}

impl Condition {
    fn compile(&self) -> Option<impl Fn(&Selected) -> bool + '_> {
        if self.min_port == Some(0) || self.source == Some(0)
            || self.regions.as_ref().is_some_and(|codes| codes.is_empty() || codes.len() > 32
                || codes.iter().any(|code| code.len() != 2 || region_hint(code).is_none_or(|cc| !cc.eq_ignore_ascii_case(code))))
            || self.min_port.unwrap_or(1) > self.max_port.unwrap_or(u16::MAX)
            || self.protocols.as_ref().is_some_and(|v| v.is_empty() || v.len() > 32 || v.iter().any(|p| p.is_empty() || !plain(p)))
            || (self.name.is_none() && self.protocols.is_none() && self.min_port.is_none() && self.max_port.is_none()
                && self.source.is_none() && self.tls.is_none() && self.udp.is_none() && self.ipv6.is_none()
                && self.regions.is_none() && self.endpoint_valid.is_none()) { return None; }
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
                && self.endpoint_valid.is_none_or(|v| endpoint_valid(&n.server, n.port) == v)
                && self.regions.as_ref().is_none_or(|codes| region_hint(&n.name)
                    .is_some_and(|cc| codes.iter().any(|code| cc.eq_ignore_ascii_case(code))))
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
            if matches!(op, Step::Deduplicate { .. }) { list.duplicates += removed; }
            else { list.filtered += removed; }
            list.steps.push(Counts { step, before, removed, changed, after });
        }
        Ok(())
    }
}

impl Step {
    fn apply(&self, entries: &mut Vec<Selected>) -> Option<usize> {
        match self {
            Self::Flag { remove } => rename(entries, |name| flag_name(name, *remove)),
            Self::Deduplicate { keep_last } => deduplicate(entries, *keep_last),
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

// Compare the entire node except its display name. A digest is only an
// index: equality (including credentials, TLS and dialer) is authoritative.
fn deduplicate(entries: &mut Vec<Selected>, keep_last: bool) -> Option<usize> {
    use sha2::{Digest, Sha256};
    let mut index = HashMap::<[u8; 32], usize>::new();
    let mut aliases = HashMap::new();
    let mut names: Vec<_> = entries.iter_mut().map(|e| std::mem::take(&mut e.node.name)).collect();
    for pos in 0..entries.len() {
        let i = if keep_last { entries.len() - 1 - pos } else { pos };
        let mut digest = Sha256::new();
        serde_json::to_writer(&mut digest, &entries[i].node).ok()?;
        let key: [u8; 32] = digest.finalize().into();
        if let Some(&previous) = index.get(&key) {
            if entries[i].node != entries[previous].node { return None; }
            aliases.insert(std::mem::take(&mut names[i]), previous);
        } else { index.insert(key, i); }
    }
    let mut changed = 0;
    for (i, entry) in entries.iter_mut().enumerate() {
        if names[i].is_empty() { continue; }
        if let Some(via) = &mut entry.node.dialer_proxy {
            if let Some(&destination) = aliases.get(via) {
                if i == destination { return None; }
                via.clone_from(&names[destination]);
                changed += 1;
            }
        }
    }
    for (entry, name) in entries.iter_mut().zip(names) { entry.node.name = name; }
    entries.retain(|e| !e.node.name.is_empty());
    Some(changed)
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
