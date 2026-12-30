//! `CNRB` (ClashNext Rule Blob) deterministic binary compiler, v1–v3 validator,
//! `memmap2` loader, and indexed ordered evaluator.
//!
//! Header layout (`48` bytes, little-endian):
//! - `0..4`:   magic `b"CNRB"`
//! - `4..6`:   version `u16` (v2 adds predicate codes 15..22; v3 adds request-layer
//!   codes 23..25 `PROTOCOL`, `URL-REGEX`, `USER-AGENT` and code 26 `SUBNET`; v3 is only
//!   emitted when a rule, including a logical leaf, uses them, so v2 readers keep loading
//!   every other table)
//! - `6..8`:   flags `u16` (`0`)
//! - `8..12`:  `rule_count: u32`
//! - `12..16`: `payload_len: u32`
//! - `16..48`: `SHA-256` digest of `bytes[48..48 + payload_len]`

use crate::{
    catalog::{GeositeRule, RuleCatalog, RuleSetEntry},
    CompileError, Decision, Query,
};
use cn_ir::{
    model::{RuleSpec, RuleType},
    network::NetworkMatcher,
};
use ipnet::IpNet;
use memmap2::{Mmap, MmapOptions};
use regex::Regex;
use sha2::{Digest as _, Sha256};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    fs::File,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};
use thiserror::Error;

pub const CNRB_MAGIC: &[u8; 4] = b"CNRB";
pub const CNRB_VERSION: u16 = 3;
/// Version written when no rule or logical leaf needs a v3 predicate code.
const CNRB_VERSION_BASE: u16 = 2;
pub const CNRB_HEADER_LEN: usize = 48;
const SUBHEADER_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum LoadError {
    #[error("I/O error loading CNRB: {0}")]
    Io(#[from] io::Error),
    #[error("invalid CNRB header: {0}")]
    InvalidHeader(&'static str),
    #[error("CNRB payload SHA-256 digest mismatch")]
    DigestMismatch,
    #[error("corrupted CNRB payload: {0}")]
    CorruptPayload(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnrbHeader {
    pub version: u16,
    pub flags: u16,
    pub rule_count: u32,
    pub payload_len: u32,
    pub sha256: [u8; 32],
}

impl CnrbHeader {
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
}

pub fn inspect_header(bytes: &[u8]) -> Result<CnrbHeader, LoadError> {
    if bytes.len() < CNRB_HEADER_LEN {
        return Err(LoadError::InvalidHeader("blob shorter than 48-byte header"));
    }
    if &bytes[0..4] != CNRB_MAGIC {
        return Err(LoadError::InvalidHeader("bad magic"));
    }
    let version = read_u16(bytes, 4);
    if !(1..=CNRB_VERSION).contains(&version) {
        return Err(LoadError::InvalidHeader("unsupported CNRB version"));
    }
    let flags = read_u16(bytes, 6);
    if flags != 0 {
        return Err(LoadError::InvalidHeader("unsupported CNRB flags"));
    }
    let rule_count = read_u32(bytes, 8);
    let payload_len = read_u32(bytes, 12);
    let expected_total = CNRB_HEADER_LEN
        .checked_add(payload_len as usize)
        .ok_or(LoadError::InvalidHeader("payload length overflow"))?;
    if bytes.len() != expected_total {
        return Err(LoadError::InvalidHeader("truncated or trailing CNRB bytes"));
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&bytes[16..48]);
    Ok(CnrbHeader {
        version,
        flags,
        rule_count,
        payload_len,
        sha256,
    })
}

fn kind_to_code(kind: RuleType) -> Option<u8> {
    Some(match kind {
        RuleType::Domain => 0,
        RuleType::DomainSuffix => 1,
        RuleType::DomainKeyword => 2,
        RuleType::DomainRegex => 3,
        RuleType::ProcessName => 4,
        RuleType::ProcessPath => 5,
        RuleType::Network => 6,
        RuleType::IpCidr => 7,
        RuleType::IpCidr6 => 8,
        RuleType::DstPort => 9,
        RuleType::SrcPort => 10,
        RuleType::Match => 11,
        RuleType::Geoip => 12,
        RuleType::Geosite => 13,
        RuleType::RuleSet => 14,
        RuleType::DomainWildcard => 15,
        RuleType::DomainSet => 16,
        RuleType::SrcIp => 17,
        RuleType::InPort => 18,
        RuleType::IpAsn => 19,
        RuleType::And => 20,
        RuleType::Or => 21,
        RuleType::Not => 22,
        RuleType::Protocol => 23,
        RuleType::UrlRegex => 24,
        RuleType::UserAgent => 25,
        RuleType::Subnet => 26,
        _ => return None,
    })
}

fn code_to_kind(code: u8) -> Option<RuleType> {
    Some(match code {
        0 => RuleType::Domain,
        1 => RuleType::DomainSuffix,
        2 => RuleType::DomainKeyword,
        3 => RuleType::DomainRegex,
        4 => RuleType::ProcessName,
        5 => RuleType::ProcessPath,
        6 => RuleType::Network,
        7 => RuleType::IpCidr,
        8 => RuleType::IpCidr6,
        9 => RuleType::DstPort,
        10 => RuleType::SrcPort,
        11 => RuleType::Match,
        12 => RuleType::Geoip,
        13 => RuleType::Geosite,
        14 => RuleType::RuleSet,
        15 => RuleType::DomainWildcard,
        16 => RuleType::DomainSet,
        17 => RuleType::SrcIp,
        18 => RuleType::InPort,
        19 => RuleType::IpAsn,
        20 => RuleType::And,
        21 => RuleType::Or,
        22 => RuleType::Not,
        23 => RuleType::Protocol,
        24 => RuleType::UrlRegex,
        25 => RuleType::UserAgent,
        26 => RuleType::Subnet,
        _ => return None,
    })
}

/// Predicates whose codes (23..26) only exist in CNRB v3.
fn is_v3_kind(kind: RuleType) -> bool {
    matches!(
        kind,
        RuleType::Protocol | RuleType::UrlRegex | RuleType::UserAgent | RuleType::Subnet
    )
}

fn uses_v3_kind(rule: &RuleSpec) -> bool {
    is_v3_kind(rule.rule_type) || rule.sub_rules.iter().any(uses_v3_kind)
}

/// Case-insensitive anchored regex for a `USER-AGENT` `*` / `?` glob.
pub(crate) fn user_agent_glob(glob: &str) -> Option<Regex> {
    let pattern = format!(
        "(?i)^{}$",
        regex::escape(glob).replace(r"\*", ".*").replace(r"\?", ".")
    );
    Regex::new(&pattern).ok()
}

pub(crate) fn port_range(value: &str) -> Option<(u16, u16)> {
    let (lo, hi) = value.split_once('-').unwrap_or((value, value));
    let (lo, hi) = (lo.parse().ok()?, hi.parse().ok()?);
    (lo <= hi).then_some((lo, hi))
}

#[derive(Default)]
struct StringInterner {
    offsets: BTreeMap<String, (u32, u32)>,
}

impl StringInterner {
    fn reserve(&mut self, text: &str) {
        if !self.offsets.contains_key(text) {
            self.offsets.insert(text.to_owned(), (0, 0));
        }
    }

    fn build(mut self) -> Result<(Self, Vec<u8>), CompileError> {
        let mut arena = Vec::new();
        for (key, slot) in self.offsets.iter_mut() {
            let off = u32::try_from(arena.len()).map_err(|_| CompileError {
                index: 0,
                reason: "string arena exceeds u32 capacity",
                detail: None,
            })?;
            let len = u32::try_from(key.len()).map_err(|_| CompileError {
                index: 0,
                reason: "string exceeds u32 length",
                detail: None,
            })?;
            arena.extend_from_slice(key.as_bytes());
            *slot = (off, len);
        }
        Ok((self, arena))
    }

    fn get(&self, text: &str) -> (u32, u32) {
        self.offsets[text]
    }
}

enum AtomicPredicate {
    ExactDomain(String),
    DomainSuffix(String),
    Ipv4Cidr {
        net: u32,
        prefix: u8,
        no_resolve: bool,
    },
    Ipv6Cidr {
        net: [u8; 16],
        prefix: u8,
        no_resolve: bool,
    },
    Text {
        kind: RuleType,
        value: String,
    },
    Regex(String),
    Port {
        kind: RuleType,
        lo: u16,
        hi: u16,
    },
    Match,
}

/// Compiles `rules` into a deterministic `CNRB` binary image with the default catalog
/// (supporting built-in `GEOIP,LAN` and `GEOIP,PRIVATE`).
pub fn compile_cnrb_bytes(rules: &[RuleSpec]) -> Result<Vec<u8>, CompileError> {
    compile_cnrb_bytes_with_catalog(rules, &RuleCatalog::default())
}

/// Compiles `rules` into a deterministic `CNRB` binary image expanding `RULE-SET`,
/// `GEOIP`, and `GEOSITE` predicates against `catalog`.
pub fn compile_cnrb_bytes_with_catalog(
    rules: &[RuleSpec],
    catalog: &RuleCatalog,
) -> Result<Vec<u8>, CompileError> {
    let rule_count = u32::try_from(rules.len()).map_err(|_| CompileError {
        index: usize::MAX,
        reason: "rule count exceeds CNRB u32 limit",
        detail: None,
    })?;

    let mut interner = StringInterner::default();
    let mut parsed: Vec<(&RuleSpec, Vec<AtomicPredicate>)> = Vec::with_capacity(rules.len());
    let mut exact_domains: BTreeMap<String, u32> = BTreeMap::new();
    let mut suffix_domains: BTreeMap<String, u32> = BTreeMap::new();
    let mut first_resolvable_cidr: Option<u32> = None;

    for (index, r) in rules.iter().enumerate() {
        let bad = |reason| CompileError {
            index,
            reason,
            detail: None,
        };
        let missing = |reason, name: String| CompileError {
            index,
            reason,
            detail: Some(name),
        };
        let idx_u32 = index as u32;
        let v = r.payload.as_str();
        let logical = matches!(r.rule_type, RuleType::And | RuleType::Or | RuleType::Not);
        if !logical && !r.sub_rules.is_empty() {
            return Err(bad("unexpected sub-rules"));
        }
        if r.target.trim().is_empty()
            || (!logical && r.rule_type != RuleType::Match && v.is_empty())
        {
            return Err(bad("empty target or payload"));
        }
        interner.reserve(&r.target);

        let preds = match r.rule_type {
            RuleType::And | RuleType::Or | RuleType::Not => {
                let tree = Expression::compile(r, catalog, index, 0)?;
                vec![AtomicPredicate::Text {
                    kind: r.rule_type,
                    value: serde_json::to_string(&tree)
                        .map_err(|_| bad("invalid logical expression"))?,
                }]
            }
            RuleType::DomainWildcard => {
                let pattern = format!(
                    "^{}$",
                    regex::escape(&v.trim_end_matches('.').to_ascii_lowercase())
                        .replace(r"\*", ".*")
                        .replace(r"\?", ".")
                );
                Regex::new(&pattern).map_err(|_| bad("invalid wildcard"))?;
                vec![AtomicPredicate::Regex(pattern)]
            }
            RuleType::SrcIp => {
                let net = v
                    .parse::<IpNet>()
                    .or_else(|_| v.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| bad("invalid source CIDR"))?;
                vec![AtomicPredicate::Text {
                    kind: r.rule_type,
                    value: net.to_string(),
                }]
            }
            RuleType::Subnet => {
                NetworkMatcher::parse(v).ok_or_else(|| bad("invalid SUBNET matcher"))?;
                vec![AtomicPredicate::Text {
                    kind: r.rule_type,
                    value: v.trim().to_owned(),
                }]
            }
            RuleType::IpAsn => {
                let asn = v
                    .strip_prefix("AS")
                    .unwrap_or(v)
                    .parse::<u32>()
                    .map_err(|_| bad("invalid ASN"))?;
                vec![AtomicPredicate::Text {
                    kind: r.rule_type,
                    value: asn.to_string(),
                }]
            }
            RuleType::Domain => {
                let key = v.trim_end_matches('.').to_ascii_lowercase();
                if key.is_empty() {
                    return Err(bad("empty domain predicate"));
                }
                vec![AtomicPredicate::ExactDomain(key)]
            }
            RuleType::DomainSuffix => {
                let key = v.trim_end_matches('.').to_ascii_lowercase();
                if key.is_empty() {
                    return Err(bad("empty domain predicate"));
                }
                vec![AtomicPredicate::DomainSuffix(key)]
            }
            RuleType::DomainKeyword => {
                let key = v.trim_end_matches('.').to_ascii_lowercase();
                if key.is_empty() {
                    return Err(bad("empty domain predicate"));
                }
                vec![AtomicPredicate::Text {
                    kind: RuleType::DomainKeyword,
                    value: key,
                }]
            }
            RuleType::DomainRegex => {
                Regex::new(v).map_err(|_| bad("invalid domain regex"))?;
                vec![AtomicPredicate::Regex(v.to_owned())]
            }
            RuleType::ProcessName | RuleType::ProcessPath => vec![AtomicPredicate::Text {
                kind: r.rule_type,
                value: v.to_owned(),
            }],
            RuleType::Network if v.eq_ignore_ascii_case("tcp") || v.eq_ignore_ascii_case("udp") => {
                vec![AtomicPredicate::Text {
                    kind: RuleType::Network,
                    value: v.to_ascii_lowercase(),
                }]
            }
            RuleType::IpCidr | RuleType::IpCidr6 => {
                let net: IpNet = v.parse().map_err(|_| bad("invalid CIDR"))?;
                if net.addr().is_ipv6() != (r.rule_type == RuleType::IpCidr6) {
                    return Err(bad("CIDR family mismatch"));
                }
                match net {
                    IpNet::V4(v4) => vec![AtomicPredicate::Ipv4Cidr {
                        net: u32::from(v4.network()),
                        prefix: v4.prefix_len(),
                        no_resolve: r.no_resolve,
                    }],
                    IpNet::V6(v6) => vec![AtomicPredicate::Ipv6Cidr {
                        net: v6.network().octets(),
                        prefix: v6.prefix_len(),
                        no_resolve: r.no_resolve,
                    }],
                }
            }
            RuleType::DstPort | RuleType::SrcPort | RuleType::InPort => {
                let (lo, hi) = port_range(v).ok_or_else(|| bad("invalid port range"))?;
                vec![AtomicPredicate::Port {
                    kind: r.rule_type,
                    lo,
                    hi,
                }]
            }
            RuleType::Geoip => {
                let nets = catalog.resolve_geoip(v).ok_or_else(|| {
                    missing("missing geoip dataset", v.trim().to_ascii_lowercase())
                })?;
                let mut out = Vec::with_capacity(nets.len());
                for net in nets.iter() {
                    match net {
                        IpNet::V4(v4) => out.push(AtomicPredicate::Ipv4Cidr {
                            net: u32::from(v4.network()),
                            prefix: v4.prefix_len(),
                            no_resolve: r.no_resolve,
                        }),
                        IpNet::V6(v6) => out.push(AtomicPredicate::Ipv6Cidr {
                            net: v6.network().octets(),
                            prefix: v6.prefix_len(),
                            no_resolve: r.no_resolve,
                        }),
                    }
                }
                out
            }
            RuleType::Geosite => {
                let entries = catalog.resolve_geosite(v).ok_or_else(|| {
                    missing("missing geosite dataset", v.trim().to_ascii_lowercase())
                })?;
                let mut out = Vec::with_capacity(entries.len());
                for entry in entries {
                    match entry {
                        GeositeRule::Exact(d) => out.push(AtomicPredicate::ExactDomain(d.clone())),
                        GeositeRule::Suffix(d) => {
                            out.push(AtomicPredicate::DomainSuffix(d.clone()))
                        }
                        GeositeRule::Keyword(kw) => out.push(AtomicPredicate::Text {
                            kind: RuleType::DomainKeyword,
                            value: kw.clone(),
                        }),
                        GeositeRule::Regex(pat) => {
                            Regex::new(pat).map_err(|_| bad("invalid domain regex"))?;
                            out.push(AtomicPredicate::Regex(pat.clone()));
                        }
                    }
                }
                out
            }
            RuleType::RuleSet | RuleType::DomainSet => {
                let entries = catalog
                    .resolve_rule_set(v)
                    .ok_or_else(|| missing("missing rule-set", v.trim().to_owned()))?;
                let mut out = Vec::with_capacity(entries.len());
                for entry in entries {
                    match entry {
                        RuleSetEntry::ExactDomain(d) => {
                            out.push(AtomicPredicate::ExactDomain(d.clone()))
                        }
                        RuleSetEntry::DomainSuffix(d) => {
                            out.push(AtomicPredicate::DomainSuffix(d.clone()))
                        }
                        _ if r.rule_type == RuleType::DomainSet => {
                            return Err(bad("DOMAIN-SET requires exact or suffix domain entries"))
                        }
                        RuleSetEntry::DomainKeyword(kw) => out.push(AtomicPredicate::Text {
                            kind: RuleType::DomainKeyword,
                            value: kw.clone(),
                        }),
                        RuleSetEntry::DomainRegex(pat) => {
                            Regex::new(pat).map_err(|_| bad("invalid domain regex"))?;
                            out.push(AtomicPredicate::Regex(pat.clone()));
                        }
                        RuleSetEntry::Ipv4Cidr { net, no_resolve } => {
                            out.push(AtomicPredicate::Ipv4Cidr {
                                net: u32::from(net.network()),
                                prefix: net.prefix_len(),
                                no_resolve: r.no_resolve || *no_resolve,
                            })
                        }
                        RuleSetEntry::Ipv6Cidr { net, no_resolve } => {
                            out.push(AtomicPredicate::Ipv6Cidr {
                                net: net.network().octets(),
                                prefix: net.prefix_len(),
                                no_resolve: r.no_resolve || *no_resolve,
                            })
                        }
                        RuleSetEntry::DstPort { lo, hi } => out.push(AtomicPredicate::Port {
                            kind: RuleType::DstPort,
                            lo: *lo,
                            hi: *hi,
                        }),
                        RuleSetEntry::SrcPort { lo, hi } => out.push(AtomicPredicate::Port {
                            kind: RuleType::SrcPort,
                            lo: *lo,
                            hi: *hi,
                        }),
                        RuleSetEntry::ProcessName(p) => out.push(AtomicPredicate::Text {
                            kind: RuleType::ProcessName,
                            value: p.clone(),
                        }),
                        RuleSetEntry::ProcessPath(p) => out.push(AtomicPredicate::Text {
                            kind: RuleType::ProcessPath,
                            value: p.clone(),
                        }),
                        RuleSetEntry::Network(n) => out.push(AtomicPredicate::Text {
                            kind: RuleType::Network,
                            value: n.clone(),
                        }),
                    }
                }
                out
            }
            RuleType::Protocol => {
                let proto = v.to_ascii_lowercase();
                if !matches!(proto.as_str(), "http" | "https" | "tcp" | "udp" | "quic") {
                    return Err(bad("invalid PROTOCOL"));
                }
                vec![AtomicPredicate::Text {
                    kind: RuleType::Protocol,
                    value: proto,
                }]
            }
            RuleType::UrlRegex => {
                Regex::new(v).map_err(|_| bad("invalid URL regex"))?;
                vec![AtomicPredicate::Text {
                    kind: RuleType::UrlRegex,
                    value: v.to_owned(),
                }]
            }
            RuleType::UserAgent => {
                user_agent_glob(v).ok_or_else(|| bad("invalid User-Agent glob"))?;
                vec![AtomicPredicate::Text {
                    kind: RuleType::UserAgent,
                    value: v.to_owned(),
                }]
            }
            RuleType::Match if v.is_empty() => vec![AtomicPredicate::Match],
            _ => return Err(bad("unsupported rule predicate")),
        };

        for pred in &preds {
            match pred {
                AtomicPredicate::ExactDomain(key) => {
                    interner.reserve(key);
                    exact_domains.entry(key.clone()).or_insert(idx_u32);
                }
                AtomicPredicate::DomainSuffix(key) => {
                    interner.reserve(key);
                    suffix_domains.entry(key.clone()).or_insert(idx_u32);
                }
                AtomicPredicate::Ipv4Cidr { no_resolve, .. }
                | AtomicPredicate::Ipv6Cidr { no_resolve, .. } => {
                    if !*no_resolve && first_resolvable_cidr.is_none() {
                        first_resolvable_cidr = Some(idx_u32);
                    }
                }
                AtomicPredicate::Text { value, .. } | AtomicPredicate::Regex(value) => {
                    interner.reserve(value);
                }
                AtomicPredicate::Port { .. } | AtomicPredicate::Match => {}
            }
        }
        parsed.push((r, preds));
    }

    let (interner, arena) = interner.build()?;

    let mut dir_bytes = Vec::with_capacity(rules.len() * 12);
    let mut v4_bytes = Vec::new();
    let mut v4_count = 0u32;
    let mut v6_bytes = Vec::new();
    let mut v6_count = 0u32;
    let mut gen_bytes = Vec::new();
    let mut gen_count = 0u32;

    for (index, (spec, preds)) in parsed.iter().enumerate() {
        let idx_u32 = index as u32;
        let code = kind_to_code(spec.rule_type).expect("validated rule kind");
        let (target_off, target_len) = interner.get(&spec.target);
        dir_bytes.push(code);
        dir_bytes.push(u8::from(spec.no_resolve));
        dir_bytes.extend_from_slice(&0u16.to_le_bytes());
        dir_bytes.extend_from_slice(&target_off.to_le_bytes());
        dir_bytes.extend_from_slice(&target_len.to_le_bytes());

        let overflow = || CompileError {
            index,
            reason: "expanded CNRB predicate table exceeds u32 limit",
            detail: None,
        };

        for pred in preds {
            match pred {
                AtomicPredicate::ExactDomain(_) | AtomicPredicate::DomainSuffix(_) => {}
                AtomicPredicate::Ipv4Cidr {
                    net,
                    prefix,
                    no_resolve,
                } => {
                    v4_count = v4_count.checked_add(1).ok_or_else(overflow)?;
                    v4_bytes.extend_from_slice(&net.to_le_bytes());
                    v4_bytes.push(*prefix);
                    v4_bytes.push(u8::from(*no_resolve));
                    v4_bytes.extend_from_slice(&0u16.to_le_bytes());
                    v4_bytes.extend_from_slice(&idx_u32.to_le_bytes());
                }
                AtomicPredicate::Ipv6Cidr {
                    net,
                    prefix,
                    no_resolve,
                } => {
                    v6_count = v6_count.checked_add(1).ok_or_else(overflow)?;
                    v6_bytes.extend_from_slice(net);
                    v6_bytes.push(*prefix);
                    v6_bytes.push(u8::from(*no_resolve));
                    v6_bytes.extend_from_slice(&0u16.to_le_bytes());
                    v6_bytes.extend_from_slice(&idx_u32.to_le_bytes());
                }
                AtomicPredicate::Text { kind, value } => {
                    gen_count = gen_count.checked_add(1).ok_or_else(overflow)?;
                    let (off, len) = interner.get(value);
                    gen_bytes.push(kind_to_code(*kind).unwrap());
                    gen_bytes.extend_from_slice(&[0u8; 3]);
                    gen_bytes.extend_from_slice(&off.to_le_bytes());
                    gen_bytes.extend_from_slice(&len.to_le_bytes());
                    gen_bytes.extend_from_slice(&idx_u32.to_le_bytes());
                }
                AtomicPredicate::Regex(pattern) => {
                    gen_count = gen_count.checked_add(1).ok_or_else(overflow)?;
                    let (off, len) = interner.get(pattern);
                    gen_bytes.push(kind_to_code(RuleType::DomainRegex).unwrap());
                    gen_bytes.extend_from_slice(&[0u8; 3]);
                    gen_bytes.extend_from_slice(&off.to_le_bytes());
                    gen_bytes.extend_from_slice(&len.to_le_bytes());
                    gen_bytes.extend_from_slice(&idx_u32.to_le_bytes());
                }
                AtomicPredicate::Port { kind, lo, hi } => {
                    gen_count = gen_count.checked_add(1).ok_or_else(overflow)?;
                    gen_bytes.push(kind_to_code(*kind).unwrap());
                    gen_bytes.extend_from_slice(&[0u8; 3]);
                    gen_bytes.extend_from_slice(&u32::from(*lo).to_le_bytes());
                    gen_bytes.extend_from_slice(&u32::from(*hi).to_le_bytes());
                    gen_bytes.extend_from_slice(&idx_u32.to_le_bytes());
                }
                AtomicPredicate::Match => {
                    gen_count = gen_count.checked_add(1).ok_or_else(overflow)?;
                    gen_bytes.push(kind_to_code(RuleType::Match).unwrap());
                    gen_bytes.extend_from_slice(&[0u8; 3]);
                    gen_bytes.extend_from_slice(&0u32.to_le_bytes());
                    gen_bytes.extend_from_slice(&0u32.to_le_bytes());
                    gen_bytes.extend_from_slice(&idx_u32.to_le_bytes());
                }
            }
        }
    }

    let exact_count = u32::try_from(exact_domains.len()).map_err(|_| CompileError {
        index: 0,
        reason: "exact domain table exceeds u32 limit",
        detail: None,
    })?;
    let mut exact_bytes = Vec::with_capacity(exact_domains.len() * 12);
    for (domain, first_idx) in exact_domains {
        let (off, len) = interner.get(&domain);
        exact_bytes.extend_from_slice(&off.to_le_bytes());
        exact_bytes.extend_from_slice(&len.to_le_bytes());
        exact_bytes.extend_from_slice(&first_idx.to_le_bytes());
    }

    let suffix_count = u32::try_from(suffix_domains.len()).map_err(|_| CompileError {
        index: 0,
        reason: "domain suffix table exceeds u32 limit",
        detail: None,
    })?;
    let mut suffix_bytes = Vec::with_capacity(suffix_domains.len() * 12);
    for (suffix, first_idx) in suffix_domains {
        let (off, len) = interner.get(&suffix);
        suffix_bytes.extend_from_slice(&off.to_le_bytes());
        suffix_bytes.extend_from_slice(&len.to_le_bytes());
        suffix_bytes.extend_from_slice(&first_idx.to_le_bytes());
    }

    let arena_len = u32::try_from(arena.len()).map_err(|_| CompileError {
        index: 0,
        reason: "string arena exceeds u32 capacity",
        detail: None,
    })?;

    let payload_len_usize = SUBHEADER_LEN
        + dir_bytes.len()
        + exact_bytes.len()
        + suffix_bytes.len()
        + v4_bytes.len()
        + v6_bytes.len()
        + gen_bytes.len()
        + arena.len();
    let payload_len = u32::try_from(payload_len_usize).map_err(|_| CompileError {
        index: 0,
        reason: "CNRB payload exceeds u32 limit",
        detail: None,
    })?;

    let mut payload = Vec::with_capacity(payload_len_usize);
    payload.extend_from_slice(&first_resolvable_cidr.unwrap_or(u32::MAX).to_le_bytes());
    payload.extend_from_slice(&exact_count.to_le_bytes());
    payload.extend_from_slice(&suffix_count.to_le_bytes());
    payload.extend_from_slice(&v4_count.to_le_bytes());
    payload.extend_from_slice(&v6_count.to_le_bytes());
    payload.extend_from_slice(&gen_count.to_le_bytes());
    payload.extend_from_slice(&arena_len.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&dir_bytes);
    payload.extend_from_slice(&exact_bytes);
    payload.extend_from_slice(&suffix_bytes);
    payload.extend_from_slice(&v4_bytes);
    payload.extend_from_slice(&v6_bytes);
    payload.extend_from_slice(&gen_bytes);
    payload.extend_from_slice(&arena);

    let digest: [u8; 32] = Sha256::digest(&payload).into();

    let mut blob = Vec::with_capacity(CNRB_HEADER_LEN + payload.len());
    blob.extend_from_slice(CNRB_MAGIC);
    let version = if rules.iter().any(uses_v3_kind) {
        CNRB_VERSION
    } else {
        CNRB_VERSION_BASE
    };
    blob.extend_from_slice(&version.to_le_bytes());
    blob.extend_from_slice(&0u16.to_le_bytes());
    blob.extend_from_slice(&rule_count.to_le_bytes());
    blob.extend_from_slice(&payload_len.to_le_bytes());
    blob.extend_from_slice(&digest);
    blob.extend_from_slice(&payload);
    Ok(blob)
}

enum Backing {
    Owned(Vec<u8>),
    Mapped(Mmap),
}

impl Backing {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(v) => v.as_slice(),
            Self::Mapped(m) => m.as_ref(),
        }
    }
}

#[derive(Clone, Copy)]
struct Offsets {
    rule_count: u32,
    first_resolvable_cidr: u32,
    dir_off: usize,
    exact_off: usize,
    exact_count: usize,
    suffix_off: usize,
    suffix_count: usize,
    v4_off: usize,
    v4_count: usize,
    v6_off: usize,
    v6_count: usize,
    gen_off: usize,
    gen_count: usize,
    arena_off: usize,
    arena_len: usize,
}

pub(crate) struct CnrbView {
    backing: Backing,
    header: CnrbHeader,
    offsets: Offsets,
    regexes: Vec<(usize, Regex)>,
    sources: BTreeMap<usize, IpNet>,
    asns: BTreeMap<usize, u32>,
    /// Compiled `URL-REGEX` patterns and `USER-AGENT` globs keyed by general-table row.
    request_patterns: BTreeMap<usize, Regex>,
    subnets: BTreeMap<usize, NetworkMatcher>,
    logical: BTreeMap<usize, Expression<CnrbView>>,
}

impl CnrbView {
    pub(crate) fn from_owned(bytes: Vec<u8>, verify_sha256: bool) -> Result<Self, LoadError> {
        Self::parse(Backing::Owned(bytes), verify_sha256)
    }

    pub(crate) fn from_file_mmap(path: &Path, verify_sha256: bool) -> Result<Self, LoadError> {
        let file = File::open(path)?;
        // Safety: read-only mapping of an existing regular file validated before indexing.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        Self::parse(Backing::Mapped(mmap), verify_sha256)
    }

    pub(crate) fn header(&self) -> &CnrbHeader {
        &self.header
    }

    pub(crate) fn raw_bytes(&self) -> &[u8] {
        self.backing.as_slice()
    }

    fn parse(backing: Backing, verify_sha256: bool) -> Result<Self, LoadError> {
        Self::parse_inner(backing, verify_sha256, true)
    }

    fn parse_inner(
        backing: Backing,
        verify_sha256: bool,
        allow_logical: bool,
    ) -> Result<Self, LoadError> {
        let bytes = backing.as_slice();
        let header = inspect_header(bytes)?;
        let payload = &bytes[CNRB_HEADER_LEN..];
        if verify_sha256 {
            let actual: [u8; 32] = Sha256::digest(payload).into();
            if actual != header.sha256 {
                return Err(LoadError::DigestMismatch);
            }
        }
        if payload.len() < SUBHEADER_LEN {
            return Err(LoadError::CorruptPayload("missing CNRB subheader"));
        }

        let first_resolvable_cidr = read_u32(payload, 0);
        let exact_count = read_u32(payload, 4) as usize;
        let suffix_count = read_u32(payload, 8) as usize;
        let v4_count = read_u32(payload, 12) as usize;
        let v6_count = read_u32(payload, 16) as usize;
        let gen_count = read_u32(payload, 20) as usize;
        let arena_len = read_u32(payload, 24) as usize;
        if read_u32(payload, 28) != 0 {
            return Err(LoadError::CorruptPayload(
                "nonzero reserved subheader field",
            ));
        }

        let rule_count_usize = header.rule_count as usize;
        let dir_len = rule_count_usize
            .checked_mul(12)
            .ok_or(LoadError::CorruptPayload("directory size overflow"))?;
        let exact_len = exact_count
            .checked_mul(12)
            .ok_or(LoadError::CorruptPayload("exact table overflow"))?;
        let suffix_len = suffix_count
            .checked_mul(12)
            .ok_or(LoadError::CorruptPayload("suffix table overflow"))?;
        let v4_len = v4_count
            .checked_mul(12)
            .ok_or(LoadError::CorruptPayload("IPv4 table overflow"))?;
        let v6_len = v6_count
            .checked_mul(24)
            .ok_or(LoadError::CorruptPayload("IPv6 table overflow"))?;
        let gen_len = gen_count
            .checked_mul(16)
            .ok_or(LoadError::CorruptPayload("general table overflow"))?;

        let dir_off = CNRB_HEADER_LEN + SUBHEADER_LEN;
        let exact_off = dir_off
            .checked_add(dir_len)
            .ok_or(LoadError::CorruptPayload("offset overflow"))?;
        let suffix_off = exact_off
            .checked_add(exact_len)
            .ok_or(LoadError::CorruptPayload("offset overflow"))?;
        let v4_off = suffix_off
            .checked_add(suffix_len)
            .ok_or(LoadError::CorruptPayload("offset overflow"))?;
        let v6_off = v4_off
            .checked_add(v4_len)
            .ok_or(LoadError::CorruptPayload("offset overflow"))?;
        let gen_off = v6_off
            .checked_add(v6_len)
            .ok_or(LoadError::CorruptPayload("offset overflow"))?;
        let arena_off = gen_off
            .checked_add(gen_len)
            .ok_or(LoadError::CorruptPayload("offset overflow"))?;
        let end_off = arena_off
            .checked_add(arena_len)
            .ok_or(LoadError::CorruptPayload("offset overflow"))?;

        if end_off != bytes.len() {
            return Err(LoadError::CorruptPayload(
                "section lengths do not match payload",
            ));
        }

        let arena = &bytes[arena_off..end_off];
        if std::str::from_utf8(arena).is_err() {
            return Err(LoadError::CorruptPayload("string arena is not valid UTF-8"));
        }

        let check_str = |off: u32, len: u32| -> Result<&str, LoadError> {
            let start = off as usize;
            let end = start
                .checked_add(len as usize)
                .ok_or(LoadError::CorruptPayload("string slice overflow"))?;
            let sub = arena.get(start..end).ok_or(LoadError::CorruptPayload(
                "string slice out of arena bounds",
            ))?;
            std::str::from_utf8(sub)
                .map_err(|_| LoadError::CorruptPayload("unaligned UTF-8 boundary in arena"))
        };
        let check_idx = |idx: u32| -> Result<(), LoadError> {
            if idx < header.rule_count {
                Ok(())
            } else {
                Err(LoadError::CorruptPayload("rule index out of bounds"))
            }
        };

        if first_resolvable_cidr != u32::MAX {
            check_idx(first_resolvable_cidr)?;
        }

        for i in 0..rule_count_usize {
            let base = dir_off + i * 12;
            code_to_kind(bytes[base]).ok_or(LoadError::CorruptPayload("unknown rule kind code"))?;
            check_str(read_u32(bytes, base + 4), read_u32(bytes, base + 8))?;
        }

        for (table_off, count) in [(exact_off, exact_count), (suffix_off, suffix_count)] {
            let mut prev: Option<&str> = None;
            for i in 0..count {
                let base = table_off + i * 12;
                let s = check_str(read_u32(bytes, base), read_u32(bytes, base + 4))?;
                check_idx(read_u32(bytes, base + 8))?;
                if let Some(p) = prev {
                    if p >= s {
                        return Err(LoadError::CorruptPayload("unsorted domain index"));
                    }
                }
                prev = Some(s);
            }
        }

        for i in 0..v4_count {
            let base = v4_off + i * 12;
            if bytes[base + 4] > 32 {
                return Err(LoadError::CorruptPayload("invalid IPv4 prefix length"));
            }
            check_idx(read_u32(bytes, base + 8))?;
        }

        for i in 0..v6_count {
            let base = v6_off + i * 24;
            if bytes[base + 16] > 128 {
                return Err(LoadError::CorruptPayload("invalid IPv6 prefix length"));
            }
            check_idx(read_u32(bytes, base + 20))?;
        }

        let mut regexes = Vec::new();
        let mut sources = BTreeMap::new();
        let mut asns = BTreeMap::new();
        let mut request_patterns = BTreeMap::new();
        let mut subnets = BTreeMap::new();
        let mut logical = BTreeMap::new();
        for i in 0..gen_count {
            let base = gen_off + i * 16;
            let kind = code_to_kind(bytes[base])
                .ok_or(LoadError::CorruptPayload("unknown general predicate code"))?;
            let a = read_u32(bytes, base + 4);
            let b = read_u32(bytes, base + 8);
            let idx = read_u32(bytes, base + 12);
            check_idx(idx)?;
            if is_v3_kind(kind) && header.version < CNRB_VERSION {
                return Err(LoadError::CorruptPayload(
                    "v3-only predicate in pre-v3 CNRB",
                ));
            }
            match kind {
                RuleType::Protocol => {
                    if !matches!(check_str(a, b)?, "http" | "https" | "tcp" | "udp" | "quic") {
                        return Err(LoadError::CorruptPayload("invalid PROTOCOL in CNRB"));
                    }
                }
                RuleType::UrlRegex => {
                    let re = Regex::new(check_str(a, b)?)
                        .map_err(|_| LoadError::CorruptPayload("invalid URL regex in CNRB"))?;
                    request_patterns.insert(i, re);
                }
                RuleType::UserAgent => {
                    let re = user_agent_glob(check_str(a, b)?)
                        .ok_or(LoadError::CorruptPayload("invalid User-Agent glob in CNRB"))?;
                    request_patterns.insert(i, re);
                }
                RuleType::DomainKeyword
                | RuleType::ProcessName
                | RuleType::ProcessPath
                | RuleType::Network => {
                    check_str(a, b)?;
                }
                RuleType::And | RuleType::Or | RuleType::Not if allow_logical => {
                    let tree: Expression<String> = serde_json::from_str(check_str(a, b)?)
                        .map_err(|_| LoadError::CorruptPayload("invalid logical expression"))?;
                    if tree.kind != kind || logical.insert(idx as usize, tree.load(0)?).is_some() {
                        return Err(LoadError::CorruptPayload("inconsistent logical rule"));
                    }
                }
                RuleType::SrcIp => {
                    sources.insert(
                        i,
                        check_str(a, b)?
                            .parse()
                            .map_err(|_| LoadError::CorruptPayload("invalid source CIDR"))?,
                    );
                }
                RuleType::Subnet => {
                    subnets.insert(
                        i,
                        NetworkMatcher::parse(check_str(a, b)?)
                            .ok_or(LoadError::CorruptPayload("invalid SUBNET matcher"))?,
                    );
                }
                RuleType::IpAsn => {
                    asns.insert(
                        i,
                        check_str(a, b)?
                            .parse()
                            .map_err(|_| LoadError::CorruptPayload("invalid ASN"))?,
                    );
                }
                RuleType::DomainRegex => {
                    let pat = check_str(a, b)?;
                    let re = Regex::new(pat)
                        .map_err(|_| LoadError::CorruptPayload("invalid regex in CNRB"))?;
                    regexes.push((i, re));
                }
                RuleType::DstPort | RuleType::SrcPort | RuleType::InPort => {
                    if a > 65535 || b > 65535 || a > b {
                        return Err(LoadError::CorruptPayload("invalid port range in CNRB"));
                    }
                }
                RuleType::Match => {}
                _ => {
                    return Err(LoadError::CorruptPayload(
                        "unexpected rule kind in general table",
                    ))
                }
            }
        }

        let offsets = Offsets {
            rule_count: header.rule_count,
            first_resolvable_cidr,
            dir_off,
            exact_off,
            exact_count,
            suffix_off,
            suffix_count,
            v4_off,
            v4_count,
            v6_off,
            v6_count,
            gen_off,
            gen_count,
            arena_off,
            arena_len,
        };
        Ok(Self {
            backing,
            header,
            offsets,
            regexes,
            sources,
            asns,
            request_patterns,
            subnets,
            logical,
        })
    }

    pub(crate) fn rule_targets(&self) -> impl Iterator<Item = (RuleType, &str)> {
        let bytes = self.backing.as_slice();
        (0..self.offsets.rule_count as usize).map(move |i| {
            let row = self.offsets.dir_off + i * 12;
            let kind = code_to_kind(bytes[row]).expect("validated rule kind");
            (
                kind,
                self.arena_str(read_u32(bytes, row + 4), read_u32(bytes, row + 8)),
            )
        })
    }

    fn arena_str(&self, off: u32, len: u32) -> &str {
        let bytes = self.backing.as_slice();
        let start = self.offsets.arena_off + off as usize;
        let end = start + len as usize;
        std::str::from_utf8(&bytes[start..end]).expect("validated UTF-8 arena slice")
    }

    fn bsearch_domain_table(&self, table_off: usize, count: usize, key: &str) -> Option<u32> {
        let bytes = self.backing.as_slice();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let base = table_off + mid * 12;
            let s = self.arena_str(read_u32(bytes, base), read_u32(bytes, base + 4));
            match s.cmp(key) {
                Ordering::Equal => return Some(read_u32(bytes, base + 8)),
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
            }
        }
        None
    }

    pub(crate) fn evaluate<'a>(&'a self, q: &Query<'_>) -> Decision<'a> {
        let bytes = self.backing.as_slice();
        let o = &self.offsets;
        if o.rule_count == 0 {
            return Decision::NoMatch;
        }

        let norm_domain = q
            .domain
            .map(|s| s.trim_end_matches('.').to_ascii_lowercase());
        let mut best = u32::MAX;
        let mut unresolved = o.first_resolvable_cidr;

        if let Some(d) = norm_domain.as_deref() {
            if !d.is_empty() {
                if let Some(idx) = self.bsearch_domain_table(o.exact_off, o.exact_count, d) {
                    best = best.min(idx);
                }
                if o.suffix_count > 0 {
                    if let Some(idx) = self.bsearch_domain_table(o.suffix_off, o.suffix_count, d) {
                        best = best.min(idx);
                    }
                    for (dot, _) in d.match_indices('.') {
                        let parent = &d[dot + 1..];
                        if let Some(idx) =
                            self.bsearch_domain_table(o.suffix_off, o.suffix_count, parent)
                        {
                            best = best.min(idx);
                        }
                    }
                }
            }
        }

        match q.destination {
            Some(IpAddr::V4(v4)) => {
                let ip = u32::from(v4);
                for i in 0..o.v4_count {
                    let base = o.v4_off + i * 12;
                    let idx = read_u32(bytes, base + 8);
                    if idx >= best {
                        break;
                    }
                    let net = read_u32(bytes, base);
                    let prefix = bytes[base + 4];
                    if (ip & ipv4_mask(prefix)) == net {
                        best = idx;
                        break;
                    }
                }
            }
            Some(IpAddr::V6(v6)) => {
                let ip = u128::from(v6);
                for i in 0..o.v6_count {
                    let base = o.v6_off + i * 24;
                    let idx = read_u32(bytes, base + 20);
                    if idx >= best {
                        break;
                    }
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&bytes[base..base + 16]);
                    let net = u128::from(Ipv6Addr::from(octets));
                    let prefix = bytes[base + 16];
                    if (ip & ipv6_mask(prefix)) == net {
                        best = idx;
                        break;
                    }
                }
            }
            None => {}
        }

        let mut regex_cursor = 0usize;
        for i in 0..o.gen_count {
            let base = o.gen_off + i * 16;
            let idx = read_u32(bytes, base + 12);
            if idx >= best {
                break;
            }
            let kind = code_to_kind(bytes[base]).expect("validated general kind");
            let a = read_u32(bytes, base + 4);
            let b = read_u32(bytes, base + 8);
            let matched = match kind {
                RuleType::And | RuleType::Or | RuleType::Not => {
                    match self.logical[&(idx as usize)].matches(q, &mut None) {
                        Some(result) => result,
                        None => {
                            unresolved = unresolved.min(idx);
                            false
                        }
                    }
                }
                RuleType::SrcIp => q.src_ip.is_some_and(|ip| self.sources[&i].contains(&ip)),
                RuleType::IpAsn => q.asn == Some(self.asns[&i]),
                RuleType::Subnet => q
                    .network_context
                    .is_some_and(|ctx| self.subnets[&i].matches(ctx)),
                RuleType::InPort => q
                    .in_port
                    .is_some_and(|p| (a as u16..=b as u16).contains(&p)),
                RuleType::Match => true,
                RuleType::DomainKeyword => {
                    let kw = self.arena_str(a, b);
                    norm_domain.as_deref().is_some_and(|d| d.contains(kw))
                }
                RuleType::DomainRegex => {
                    while regex_cursor < self.regexes.len() && self.regexes[regex_cursor].0 < i {
                        regex_cursor += 1;
                    }
                    let re = &self.regexes[regex_cursor].1;
                    norm_domain.as_deref().is_some_and(|d| re.is_match(d))
                }
                RuleType::Network => {
                    let net = self.arena_str(a, b);
                    q.network.is_some_and(|n| n.eq_ignore_ascii_case(net))
                }
                RuleType::ProcessName => q.process_name == Some(self.arena_str(a, b)),
                RuleType::ProcessPath => q.process_path == Some(self.arena_str(a, b)),
                RuleType::Protocol => {
                    let proto = self.arena_str(a, b);
                    q.protocol.is_some_and(|p| p.eq_ignore_ascii_case(proto))
                }
                RuleType::UrlRegex => q.url.is_some_and(|u| self.request_patterns[&i].is_match(u)),
                RuleType::UserAgent => q
                    .user_agent
                    .is_some_and(|ua| self.request_patterns[&i].is_match(ua)),
                RuleType::DstPort => q
                    .dst_port
                    .is_some_and(|p| (a as u16..=b as u16).contains(&p)),
                RuleType::SrcPort => q
                    .src_port
                    .is_some_and(|p| (a as u16..=b as u16).contains(&p)),
                _ => false,
            };
            if matched {
                best = idx;
                break;
            }
        }

        if q.destination.is_none() && q.domain.is_some() && unresolved < best {
            return Decision::NeedsAddress {
                index: unresolved as usize,
            };
        }

        if best == u32::MAX {
            return Decision::NoMatch;
        }

        let dir_base = o.dir_off + (best as usize) * 12;
        let kind = code_to_kind(bytes[dir_base]).expect("validated rule kind");
        let target = self.arena_str(read_u32(bytes, dir_base + 4), read_u32(bytes, dir_base + 8));
        let _ = Ipv4Addr::LOCALHOST;
        let _ = o.arena_len;
        Decision::Matched {
            index: best as usize,
            kind,
            target,
        }
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        (!0u32) << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        (!0u128) << (128 - prefix_len)
    }
}

// A logical row references one JSON expression in the string arena. Each leaf
// is a hex-encoded single-rule image with the expanded provider data. Nested
// logical images are forbidden: only the bounded expression tree may recurse.
#[derive(serde::Serialize, serde::Deserialize)]
struct Expression<T> {
    kind: RuleType,
    leaf: Option<T>,
    children: Vec<Self>,
}

impl Expression<String> {
    fn compile(
        r: &RuleSpec,
        catalog: &RuleCatalog,
        index: usize,
        depth: usize,
    ) -> Result<Self, CompileError> {
        let kind = r.rule_type;
        let bad = CompileError {
            index,
            reason: "invalid logical rule or nesting exceeds 32 levels",
            detail: None,
        };
        if depth > 32 {
            return Err(bad);
        }
        if matches!(kind, RuleType::And | RuleType::Or | RuleType::Not) {
            if !r.payload.is_empty()
                || r.no_resolve
                || r.sub_rules.is_empty()
                || (kind == RuleType::Not && r.sub_rules.len() != 1)
            {
                return Err(bad);
            }
            let children = r
                .sub_rules
                .iter()
                .map(|child| Self::compile(child, catalog, index, depth + 1))
                .collect::<Result<_, _>>()?;
            Ok(Self {
                kind,
                leaf: None,
                children,
            })
        } else {
            if !r.sub_rules.is_empty() || kind == RuleType::Match {
                return Err(bad);
            }
            let mut leaf = r.clone();
            leaf.target.clear();
            leaf.target = leaf.to_clash_line().trim_end_matches(',').to_owned();
            let bytes = compile_cnrb_bytes_with_catalog(&[leaf], catalog)
                .map_err(|e| CompileError { index, ..e })?;
            Ok(Self {
                kind,
                leaf: Some(hex::encode(bytes)),
                children: Vec::new(),
            })
        }
    }

    fn load(self, depth: usize) -> Result<Expression<CnrbView>, LoadError> {
        let bad = || LoadError::CorruptPayload("invalid logical expression");
        let kind = self.kind;
        if depth > 32 {
            return Err(bad());
        }
        if matches!(kind, RuleType::And | RuleType::Or | RuleType::Not) {
            if self.leaf.is_some()
                || self.children.is_empty()
                || (kind == RuleType::Not && self.children.len() != 1)
            {
                return Err(bad());
            }
            let children = self
                .children
                .into_iter()
                .map(|child| child.load(depth + 1))
                .collect::<Result<_, _>>()?;
            Ok(Expression {
                kind,
                leaf: None,
                children,
            })
        } else {
            let bytes = hex::decode(self.leaf.ok_or_else(bad)?).map_err(|_| bad())?;
            let view = CnrbView::parse_inner(Backing::Owned(bytes), true, false)?;
            if !self.children.is_empty()
                || view.header.rule_count != 1
                || view.rule_targets().next().map(|r| r.0) != Some(kind)
            {
                return Err(bad());
            }
            Ok(Expression {
                kind,
                leaf: Some(view),
                children: Vec::new(),
            })
        }
    }
}

impl Expression<CnrbView> {
    // None means a DNS lookup is still necessary, unless a sibling decides the result.
    fn matches(&self, q: &Query<'_>, trace: &mut Option<Vec<String>>) -> Option<bool> {
        if let Some(leaf) = &self.leaf {
            let result = match leaf.evaluate(q) {
                Decision::Matched { .. } => Some(true),
                Decision::NoMatch => Some(false),
                Decision::NeedsAddress { .. } => None,
            };
            if let Some(lines) = trace {
                let state = match result {
                    Some(true) => "matched",
                    Some(false) => "miss",
                    None => "needs address",
                };
                lines.push(format!(
                    "{}: {state}",
                    leaf.rule_targets().next().unwrap().1
                ));
            }
            return result;
        }
        if self.kind == RuleType::Not {
            return self.children[0].matches(q, trace).map(|v| !v);
        }
        let decisive = self.kind == RuleType::Or;
        let mut result = Some(!decisive);
        for child in &self.children {
            match child.matches(q, trace) {
                Some(value) if value == decisive => return Some(value),
                None => result = None,
                _ => {}
            }
        }
        result
    }
}

impl CnrbView {
    pub(crate) fn explain_sub_rules(&self, index: usize, q: &Query<'_>) -> Vec<String> {
        let mut lines = Some(Vec::new());
        if let Some(tree) = self.logical.get(&index) {
            tree.matches(q, &mut lines);
        }
        lines.unwrap_or_default()
    }
}
