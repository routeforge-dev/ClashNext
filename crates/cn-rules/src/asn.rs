//! Offline IP→ASN table and line classification for the network-path view (F6.1).
//!
//! CNAS v1 wire format, big-endian: magic `CNAS`, version `1`, counts v4/v6/names (u32
//! each), then `(start, end, asn:u32)` using 4 or 16 bytes per address, then sorted
//! `(asn:u32, utf8_len:u16, utf8)`, and a CRC32 (ISO-HDLC) of all prior bytes. The CRC only
//! detects corruption; verify the enclosing rules bundle separately.
//!
//! Ranges are inclusive and disjoint. A build-time input can be iptoasn.com's
//! `ip2asn-combined.tsv`: verify the release's license, ingest offline, and ship CNAS with
//! rule-set updates. No real table is embedded here.

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read},
    net::IpAddr,
};

const ROWS: usize = 3_000_000;
const ASNS: usize = 200_000;
const NAME: usize = 256;
const LINE: usize = 4096;
const HEADER: usize = 17;
const MAX_BYTES: usize = HEADER + 36 * ROWS + (6 + NAME) * ASNS + 4;

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

type Range<T> = (T, T, u32);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AsnTable {
    v4: Vec<Range<u32>>,
    v6: Vec<Range<u128>>,
    names: BTreeMap<u32, String>,
}

fn find<T: Ord + Copy>(rows: &[Range<T>], ip: T) -> Option<u32> {
    let i = rows.partition_point(|r| r.0 <= ip).checked_sub(1)?;
    (ip <= rows[i].1).then_some(rows[i].2)
}

fn check<T: Ord>(rows: &[Range<T>]) -> io::Result<()> {
    if rows.iter().any(|r| r.0 > r.1 || r.2 == 0) || rows.windows(2).any(|w| w[0].1 >= w[1].0) {
        return Err(bad("invalid, overlapping or unsorted ranges"));
    }
    Ok(())
}

fn valid_name(s: &str) -> bool {
    s.len() <= NAME && !s.chars().any(char::is_control)
}

fn field(s: &str) -> io::Result<&str> {
    let s = s.trim();
    if s.starts_with('"') || s.ends_with('"') {
        s.strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .ok_or_else(|| bad("unmatched CSV quote"))
    } else {
        Ok(s)
    }
}

impl AsnTable {
    pub fn lookup(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(v) => find(&self.v4, u32::from(v)),
            IpAddr::V6(v) => find(&self.v6, u128::from(v)),
        }
    }

    pub fn name(&self, asn: u32) -> Option<&str> {
        self.names
            .get(&asn)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    fn register(&mut self, asn: u32, name: &str) -> io::Result<()> {
        if asn == 0 || !valid_name(name) {
            return Err(bad("invalid ASN or name"));
        }
        let dst = self.names.entry(asn).or_default();
        if dst.is_empty() {
            dst.push_str(name);
        }
        if self.names.len() > ASNS {
            return Err(bad("too many distinct ASNs"));
        }
        Ok(())
    }

    /// One record per line: `start_ip,end_ip,asn,name` (optional header), or the
    /// tab-separated iptoasn layout with a country column before the description.
    /// AS0 marks unmapped space and is skipped. The first non-empty name per ASN wins.
    pub fn from_csv(reader: impl Read) -> io::Result<Self> {
        let mut input = BufReader::new(reader);
        let mut table = Self::default();
        let mut line = String::new();
        let mut first = true;
        loop {
            line.clear();
            let n = input
                .by_ref()
                .take((LINE + 1) as u64)
                .read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if n > LINE {
                return Err(bad("line too long"));
            }
            let s = line
                .trim_start_matches('\u{feff}')
                .trim_end_matches(['\r', '\n']);
            if s.trim().is_empty() || s.trim_start().starts_with('#') {
                continue;
            }
            let tsv = s.contains('\t');
            let mut parts = s.splitn(if tsv { 5 } else { 4 }, if tsv { '\t' } else { ',' });
            let mut next = || parts.next().ok_or_else(|| bad("missing column"));
            let start = field(next()?)?;
            let end = field(next()?)?;
            let number = field(next()?)?;
            if tsv {
                next()?;
            }
            let raw = next()?;
            if first && start == "start_ip" && end == "end_ip" && number == "asn" {
                first = false;
                continue;
            }
            first = false;
            let parse = |x: &str| x.parse::<IpAddr>().map_err(|_| bad("invalid IP"));
            let (lo, hi) = (parse(start)?, parse(end)?);
            let asn: u32 = number.parse().map_err(|_| bad("invalid ASN"))?;
            if lo.is_ipv4() != hi.is_ipv4() || lo > hi {
                return Err(bad("mixed families or reversed range"));
            }
            if asn == 0 {
                continue;
            }
            if table.v4.len() + table.v6.len() >= ROWS {
                return Err(bad("too many ranges"));
            }
            let name = if tsv {
                raw.trim().to_owned()
            } else {
                field(raw)?.replace("\"\"", "\"")
            };
            table.register(asn, &name)?;
            match (lo, hi) {
                (IpAddr::V4(a), IpAddr::V4(b)) => table.v4.push((a.into(), b.into(), asn)),
                (IpAddr::V6(a), IpAddr::V6(b)) => table.v6.push((a.into(), b.into(), asn)),
                _ => return Err(bad("mixed families")),
            }
        }
        table.v4.sort_unstable();
        table.v6.sort_unstable();
        check(&table.v4)?;
        check(&table.v6)?;
        Ok(table)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            HEADER
                + 12 * self.v4.len()
                + 36 * self.v6.len()
                + self.names.values().map(|s| 6 + s.len()).sum::<usize>()
                + 4,
        );
        out.extend_from_slice(b"CNAS\x01");
        for n in [self.v4.len(), self.v6.len(), self.names.len()] {
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        for &(a, b, n) in &self.v4 {
            out.extend_from_slice(&a.to_be_bytes());
            out.extend_from_slice(&b.to_be_bytes());
            out.extend_from_slice(&n.to_be_bytes());
        }
        for &(a, b, n) in &self.v6 {
            out.extend_from_slice(&a.to_be_bytes());
            out.extend_from_slice(&b.to_be_bytes());
            out.extend_from_slice(&n.to_be_bytes());
        }
        for (&asn, name) in &self.names {
            out.extend_from_slice(&asn.to_be_bytes());
            out.extend_from_slice(&(name.len() as u16).to_be_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        let sum = crc32(&out);
        out.extend_from_slice(&sum.to_be_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        if !(HEADER + 4..=MAX_BYTES).contains(&data.len()) || !data.starts_with(b"CNAS\x01") {
            return Err(bad("bad CNAS size, magic or version"));
        }
        let (body, checksum) = data.split_at(data.len() - 4);
        if crc32(body).to_be_bytes().as_slice() != checksum {
            return Err(bad("CNAS CRC mismatch"));
        }
        let mut p = &body[5..];
        let n4 = word(&mut p)? as usize;
        let n6 = word(&mut p)? as usize;
        let nn = word(&mut p)? as usize;
        // Bound each count before arithmetic, including on 32-bit devices.
        if n4 > ROWS
            || n6 > ROWS
            || n4 + n6 > ROWS
            || nn > ASNS
            || nn > n4 + n6
            || (nn == 0 && n4 + n6 != 0)
            || p.len() < 12 * n4 + 36 * n6 + 6 * nn
            || p.len() > 12 * n4 + 36 * n6 + (6 + NAME) * nn
        {
            return Err(bad("invalid CNAS counts"));
        }
        let mut table = Self::default();
        table
            .v4
            .try_reserve_exact(n4)
            .map_err(|_| bad("v4 allocation failed"))?;
        table
            .v6
            .try_reserve_exact(n6)
            .map_err(|_| bad("v6 allocation failed"))?;
        for _ in 0..n4 {
            let row = (word(&mut p)?, word(&mut p)?, word(&mut p)?);
            table.register(row.2, "")?;
            table.v4.push(row);
        }
        for _ in 0..n6 {
            let lo = u128::from_be_bytes(take(&mut p)?);
            let hi = u128::from_be_bytes(take(&mut p)?);
            let asn = word(&mut p)?;
            table.register(asn, "")?;
            table.v6.push((lo, hi, asn));
        }
        check(&table.v4)?;
        check(&table.v6)?;
        if table.names.len() != nn {
            return Err(bad("missing or extra ASN keys"));
        }
        for (&asn, name) in &mut table.names {
            if word(&mut p)? != asn {
                return Err(bad("incorrect ASN key or order"));
            }
            let len = u16::from_be_bytes(take(&mut p)?) as usize;
            if len > NAME || p.len() < len {
                return Err(bad("bad name length"));
            }
            let s = std::str::from_utf8(&p[..len]).map_err(|_| bad("invalid UTF-8"))?;
            if !valid_name(s) {
                return Err(bad("invalid name"));
            }
            name.push_str(s);
            p = &p[len..];
        }
        if !p.is_empty() {
            return Err(bad("trailing CNAS bytes"));
        }
        Ok(table)
    }
}

fn take<const N: usize>(p: &mut &[u8]) -> io::Result<[u8; N]> {
    let mut buf = [0; N];
    p.read_exact(&mut buf)?;
    Ok(buf)
}

fn word(p: &mut &[u8]) -> io::Result<u32> {
    Ok(u32::from_be_bytes(take(p)?))
}

fn crc32(bytes: &[u8]) -> u32 {
    const LUT: [u32; 256] = {
        let mut t = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut bit = 0;
            while bit < 8 {
                c = (c >> 1) ^ if c & 1 == 1 { 0xedb8_8320 } else { 0 };
                bit += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    let mut c = !0u32;
    for &b in bytes {
        c = (c >> 8) ^ LUT[((c as u8) ^ b) as usize];
    }
    !c
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineClass {
    Metro,
    Backbone,
    Premium,
    International,
    Unknown,
}

/// UI categories, not authoritative descriptions of a purchased service.
pub fn classify(asn: u32) -> LineClass {
    match asn {
        4809 | 58453 | 9929 | 23764 => LineClass::Premium,
        4134 | 4837 | 9808 | 56040 => LineClass::Backbone,
        4812 | 4811 | 17621 | 4847 | 17623 => LineClass::Metro,
        174 | 3356 | 1299 | 2914 | 6939 | 3257 | 6453 => LineClass::International,
        _ => LineClass::Unknown,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "label", rename_all = "snake_case")]
pub enum LineVerdict {
    Optimized(String),
    Ordinary(String),
    Subscription(String),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsSegment {
    pub asn: u32,
    pub name: Option<String>,
    pub class: LineClass,
    pub hops: u8,
    pub first_ttl: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HopDetail {
    pub ttl: usize,
    pub addr: Option<IpAddr>,
    pub asn: Option<u32>,
    pub name: Option<String>,
    pub class: LineClass,
    pub rtt_ms: Option<f32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PathSummary {
    pub hops: usize,
    pub segments: Vec<AsSegment>,
    pub details: Vec<HopDetail>,
    /// First non-response anywhere; a later TTL may still answer.
    pub silent_from: Option<usize>,
    /// Start of the final uninterrupted silent run, if any.
    pub silent_tail_from: Option<usize>,
    pub silent_hops: usize,
    pub unmapped_hops: usize,
    pub verdict: LineVerdict,
    pub observed_verdict: LineVerdict,
    pub verdict_source: String,
    pub note: String,
}

impl PathSummary {
    /// Only for a dedicated line label from subscription metadata. Never treat a node
    /// name or a guessed keyword as proof of IPLC/IEPL.
    pub fn with_subscription_label(mut self, label: impl AsRef<str>) -> Self {
        let s = label.as_ref().trim();
        if !s.is_empty() && valid_name(s) {
            self.verdict = LineVerdict::Subscription(s.to_owned());
            self.verdict_source = "订阅标注".into();
        }
        self
    }
}

/// `hops` is in TTL order starting at 1, with gaps as `(None, None)`. This describes only
/// the visible route to the node entrance, never the encrypted tunnel after it.
pub fn summarize(hops: &[(Option<IpAddr>, Option<f32>)], table: &AsnTable) -> PathSummary {
    let mut out = PathSummary {
        hops: hops.len(),
        segments: Vec::new(),
        details: Vec::with_capacity(hops.len()),
        silent_from: None,
        silent_tail_from: None,
        silent_hops: 0,
        unmapped_hops: 0,
        verdict: LineVerdict::Unknown,
        observed_verdict: LineVerdict::Unknown,
        verdict_source: "可见 ASN 启发式".into(),
        note: String::new(),
    };
    let (mut cn2, mut cmi, mut net163) = (false, false, false);
    let mut only_163 = !hops.is_empty();
    let mut prev = None;
    for (i, &(addr, rtt)) in hops.iter().enumerate() {
        let ttl = i + 1;
        let asn = addr.and_then(|ip| table.lookup(ip));
        let name = asn.and_then(|n| table.name(n)).map(str::to_owned);
        let class = asn.map(classify).unwrap_or(LineClass::Unknown);
        out.details.push(HopDetail {
            ttl,
            addr,
            asn,
            name: name.clone(),
            class,
            rtt_ms: rtt.filter(|r| addr.is_some() && r.is_finite() && *r >= 0.0),
        });
        if addr.is_none() {
            out.silent_hops += 1;
            out.silent_from.get_or_insert(ttl);
            out.silent_tail_from.get_or_insert(ttl);
        } else {
            out.silent_tail_from = None;
            if asn.is_none() {
                out.unmapped_hops += 1;
            }
        }
        only_163 &= asn == Some(4134);
        cn2 |= asn == Some(4809);
        cmi |= asn == Some(58453);
        net163 |= asn == Some(4134);
        if let Some(n) = asn {
            match out.segments.last_mut() {
                Some(seg) if prev == Some(n) && seg.hops < u8::MAX => seg.hops += 1,
                _ => out.segments.push(AsSegment {
                    asn: n,
                    name,
                    class,
                    hops: 1,
                    first_ttl: ttl,
                }),
            }
        }
        prev = asn; // silence and missing mappings both break adjacency
    }

    // Positive matches win; a missing observation never proves an ASN is absent.
    let (verdict, note) = if cn2 && net163 {
        (
            LineVerdict::Optimized("CN2 GT".into()),
            "同时可见 AS4134 和 AS4809，按规则推测 GT。",
        )
    } else if cn2 {
        (
            LineVerdict::Optimized("CN2 GIA".into()),
            "可见 AS4809，未观察到 AS4134 不代表它不存在；GIA 仅为推测。",
        )
    } else if cmi {
        (
            LineVerdict::Optimized("CMI".into()),
            "可见 AS58453，无法据此确认套餐。",
        )
    } else if only_163 {
        (
            LineVerdict::Ordinary("163".into()),
            "本次采样的每跳均映射到 AS4134。",
        )
    } else {
        (LineVerdict::Unknown, "没有足够证据判断线路。")
    };
    out.note = note.into();
    if cn2 && cmi {
        out.note.push_str("另见 AS58453，优先显示 CN2。");
    }
    if out.silent_hops + out.unmapped_hops > 0 {
        out.note
            .push_str("部分跳未响应或无 ASN 映射，不代表节点故障。");
    }
    out.observed_verdict = verdict.clone();
    out.verdict = verdict;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Loopback and documentation addresses only.
    const CSV: &str = concat!(
        "start_ip,end_ip,asn,name\n",
        "127.0.0.5,127.0.0.5,9304,End\n",
        "127.0.0.1,127.0.0.1,4812,Metro\n",
        "127.0.0.2,127.0.0.3,4134,\"Example, 163\"\n",
        "127.0.0.4,127.0.0.4,4809,CN2\n",
        "127.0.0.7,127.0.0.7,58453,CMI\n",
        "::1,::1,6453,Test\n",
        "2001:db8::1,2001:db8::ff,6453,Second name\n",
    );
    fn table() -> AsnTable {
        AsnTable::from_csv(CSV.as_bytes()).unwrap()
    }
    fn hop(i: u8) -> (Option<IpAddr>, Option<f32>) {
        (Some(IpAddr::from([127, 0, 0, i])), Some(1.25))
    }

    #[test]
    fn inclusive_ranges_and_import() {
        let t = table();
        for (s, want) in [
            ("127.0.0.0", None),
            ("127.0.0.1", Some(4812)),
            ("127.0.0.2", Some(4134)),
            ("127.0.0.3", Some(4134)),
            ("127.0.0.6", None),
            ("127.0.0.8", None),
            ("::", None),
            ("::1", Some(6453)),
            ("2001:db8::1", Some(6453)),
            ("2001:db8::ff", Some(6453)),
            ("2001:db8::100", None),
        ] {
            assert_eq!(t.lookup(s.parse().unwrap()), want, "{s}");
        }
        assert_eq!(t.name(4134), Some("Example, 163"));
        assert_eq!(t.name(6453), Some("Test"));
        let tsv = b"::1\t::1\t0\tZZ\tNone\n127.0.0.1\t127.0.0.1\t174\tUS\tTransit\n";
        let t = AsnTable::from_csv(&tsv[..]).unwrap();
        assert_eq!(t.name(174), Some("Transit"));
        assert_eq!(t.lookup("::1".parse().unwrap()), None);
    }

    #[test]
    fn invalid_rows() {
        for input in [
            "::2,::1,1,x",
            "::1,127.0.0.2,1,x",
            "::1,::2,1,x\n::2,::3,2,y",
            "127.0.0.1,127.0.0.1,1,x\n127.0.0.1,127.0.0.2,2,y",
            "bad,::2,1,x",
            "::1,::1,4294967296,x",
            "::1,::1,1",
        ] {
            assert!(AsnTable::from_csv(input.as_bytes()).is_err(), "{input}");
        }
        let huge = format!("::1,::1,1,{}", "x".repeat(LINE));
        assert!(AsnTable::from_csv(huge.as_bytes()).is_err());
    }

    fn reseal(v: &mut [u8]) {
        let at = v.len() - 4;
        let c = crc32(&v[..at]).to_be_bytes();
        v[at..].copy_from_slice(&c);
    }

    #[test]
    fn wire_roundtrip_and_damage() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        for t in [AsnTable::default(), table()] {
            let v = t.encode();
            assert_eq!(AsnTable::decode(&v).unwrap(), t);
            for n in 0..v.len() {
                assert!(AsnTable::decode(&v[..n]).is_err());
            }
            for i in 0..v.len() {
                let mut b = v.clone();
                b[i] ^= 1;
                assert!(AsnTable::decode(&b).is_err());
            }
        }
        let v = table().encode();
        for (i, value) in [
            (0, 0u8),
            (4, 2),
            (5, 255),
            (HEADER + 12 + 3, 1),
            (v.len() - 5, 255),
        ] {
            // Valid CRC but bad magic, version, count, overlap or UTF-8.
            let mut b = v.clone();
            b[i] = value;
            reseal(&mut b);
            assert!(AsnTable::decode(&b).is_err());
        }
        let mut extra = v;
        extra.insert(extra.len() - 4, 0);
        reseal(&mut extra);
        assert!(AsnTable::decode(&extra).is_err());
    }

    #[test]
    fn classes() {
        for &n in &[4809, 58453, 9929, 23764] {
            assert_eq!(classify(n), LineClass::Premium);
        }
        for &n in &[4134, 4837, 9808, 56040] {
            assert_eq!(classify(n), LineClass::Backbone);
        }
        for &n in &[4812, 4811, 17621] {
            assert_eq!(classify(n), LineClass::Metro);
        }
        for &n in &[174, 3356, 1299, 2914, 6939, 3257, 6453] {
            assert_eq!(classify(n), LineClass::International);
        }
        assert_eq!(classify(0), LineClass::Unknown);
    }

    #[test]
    fn merge_and_verdict() {
        let t = table();
        let s = summarize(&[hop(1), hop(2), hop(3), hop(4), hop(5)], &t);
        assert_eq!(s.hops, 5);
        assert_eq!(
            s.segments.iter().map(|s| s.asn).collect::<Vec<_>>(),
            vec![4812, 4134, 4809, 9304]
        );
        assert_eq!(s.segments[1].hops, 2);
        assert_eq!(s.segments[2].first_ttl, 4);
        assert_eq!(s.verdict, LineVerdict::Optimized("CN2 GT".into()));
        assert!(s.note.contains("AS4134"));
        assert_eq!(
            summarize(&[hop(2), hop(3)], &t).verdict,
            LineVerdict::Ordinary("163".into())
        );
        assert_eq!(
            summarize(&[hop(4)], &t).verdict,
            LineVerdict::Optimized("CN2 GIA".into())
        );
        assert_eq!(
            summarize(&[hop(7)], &t).verdict,
            LineVerdict::Optimized("CMI".into())
        );
        assert_eq!(summarize(&[], &t).verdict, LineVerdict::Unknown);
        let s = s.with_subscription_label(" IEPL ");
        assert_eq!(s.verdict_source, "订阅标注");
        assert_eq!(s.verdict, LineVerdict::Subscription("IEPL".into()));
        assert_eq!(s.observed_verdict, LineVerdict::Optimized("CN2 GT".into()));
    }

    #[test]
    fn gaps_are_not_evidence() {
        let t = table();
        let gap = (None, None);
        let s = summarize(&[hop(2), gap, hop(2), hop(6), hop(3), gap, gap, gap], &t);
        assert_eq!(s.verdict, LineVerdict::Unknown);
        assert_eq!(s.silent_from, Some(2));
        assert_eq!(s.silent_tail_from, Some(6));
        assert_eq!(s.silent_hops, 4);
        assert_eq!(s.unmapped_hops, 1);
        assert_eq!(s.segments.len(), 3);
        assert_eq!(s.details[3].asn, None);
        let s = summarize(&[gap, (hop(1).0, Some(f32::NAN))], &t);
        assert_eq!(s.silent_tail_from, None);
        assert_eq!(s.details[1].rtt_ms, None);
        let s = summarize(&[hop(2); 256], &t);
        assert_eq!(s.segments.len(), 2);
        assert_eq!(s.segments[0].hops, 255);
        assert_eq!(s.segments[1].hops, 1);
    }
}
