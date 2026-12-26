//! Per-policy, memory-only cache for ordinary positive address answers.
use crate::{
    daily::Outcome,
    normalize_domain,
    resolver::{decode_ips, encode_query, exchange_endpoint, UpstreamEndpoint},
};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{DNSClass, RData, RecordType},
};
use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;
use parking_lot::Mutex;
use std::{
    io,
    net::IpAddr,
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use tokio::time::timeout;

const MAX_ENTRIES: usize = 256;
const MAX_TTL: u32 = 300;

struct Entry {
    reply: Message,
    expires: Instant,
}

#[derive(Default)]
struct State {
    generation: u64,
    entries: Option<LruCache<Vec<u8>, Entry>>,
}

pub(crate) struct AnswerCache {
    state: Mutex<State>,
    pub(crate) fake_v4: Ipv4Net,
    pub(crate) fake_v6: Ipv6Net,
}

impl AnswerCache {
    pub fn new(fake_v4: Ipv4Net, fake_v6: Ipv6Net) -> Self {
        Self { state: Mutex::default(), fake_v4, fake_v6 }
    }

    pub fn clear(&self) -> usize {
        let evicted = {
            let mut state = self.state.lock();
            // A reply in flight on the old network cannot refill this cache.
            state.generation = state.generation.wrapping_add(1);
            state.entries.take()
        };
        evicted.map_or(0, |entries| entries.len())
    }

    pub fn len(&self) -> usize {
        let state = self.state.lock();
        let now = Instant::now();
        state.entries.as_ref().map_or(0, |entries| {
            entries.iter().filter(|(_, e)| e.expires > now).count()
        })
    }

    // The key is the exact question (including case and RD), minus the
    // transaction ID. Never share EDNS/ECS, signed or nonstandard requests.
    fn key<'a>(wire: &'a [u8], request: &Message) -> Option<&'a [u8]> {
        let question = &request.queries()[0];
        if wire.len() > 271
            || wire[2] & !1 != 0
            || wire[3] != 0
            || wire[10..12] != [0, 0]
            || !wire[12..].is_ascii()
            || question.query_class() != DNSClass::IN
            || !matches!(question.query_type(), RecordType::A | RecordType::AAAA)
            || normalize_domain(&question.name().to_ascii()).is_err()
        {
            return None;
        }
        Some(&wire[2..])
    }

    fn lookup(&self, key: &[u8], id: u16, now: Instant) -> Result<Vec<u8>, u64> {
        let mut state = self.state.lock();
        let generation = state.generation;
        let entries = state.entries.as_mut().ok_or(generation)?;
        let entry = entries.get_mut(key).ok_or(generation)?;
        if now >= entry.expires {
            entries.pop(key);
            return Err(generation);
        }
        // Round down: a hit in the last fractional second can be served, but
        // must not cause the recipient to cache it past the original expiry.
        let ttl = (entry.expires - now).as_secs() as u32;
        entry.reply.set_id(id);
        for record in entry.reply.answers_mut() {
            record.set_ttl(ttl);
        }
        entry.reply.to_vec().map_err(|_| generation)
    }

    fn store(&self, generation: u64, key: &[u8], mut reply: Message, now: Instant, cap: u32) {
        let question = &reply.queries()[0];
        let mut ttl = MAX_TTL.min(cap);
        for record in reply.answers() {
            if record.name() != question.name()
                || record.dns_class() != DNSClass::IN
                || record.record_type() != question.query_type()
                || !(1..=i32::MAX as u32).contains(&record.ttl())
            {
                return;
            }
            // Do not retain aliases, unrelated records, sinkholes or local
            // special-purpose addresses supplied by an upstream.
            let safe = match record.data() {
                Some(RData::A(a)) => {
                    let ip = a.0;
                    ip.octets()[0] != 0 && ip.octets()[0] < 224 && !ip.is_loopback()
                        && !ip.is_link_local() && !self.fake_v4.contains(&ip)
                }
                Some(RData::AAAA(a)) => {
                    let ip = a.0;
                    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
                        && ip.segments()[0] & 0xffc0 != 0xfe80 && ip.to_ipv4().is_none()
                        && !self.fake_v6.contains(&ip)
                }
                _ => false,
            };
            if !safe {
                return;
            }
            ttl = ttl.min(record.ttl());
        }
        let expires = now + Duration::from_secs(u64::from(ttl));
        reply.set_id(0);
        let mut state = self.state.lock();
        if state.generation == generation {
            state.entries.get_or_insert_with(|| LruCache::new(NonZeroUsize::new(MAX_ENTRIES).unwrap()))
                .put(key.to_vec(), Entry { reply, expires });
        }
    }

    pub async fn exchange(
        &self,
        endpoint: &UpstreamEndpoint,
        wire: &[u8],
        request: &Message,
        deadline: Duration,
    ) -> io::Result<(Vec<u8>, Outcome)> {
        let miss = if let Some(key) = Self::key(wire, request) {
            match self.lookup(key, request.id(), Instant::now()) {
                Ok(bytes) => return Ok((bytes, Outcome::Cache)),
                Err(generation) => Some((key, generation)),
            }
        } else {
            None
        };
        let (bytes, cap) = timeout(deadline, exchange_endpoint(endpoint, wire, request))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS resolver timed out"))??;
        // The transport has checked ID, question and framing. NXDOMAIN is a
        // valid negative answer, unlike SERVFAIL/REFUSED; never cache either.
        let ordinary = bytes.len() <= 4096 && bytes[2] & !0x04 == (0x80 | wire[2])
            && bytes[3] & !0x80 == 0 && bytes[8..12] == [0; 4]
            && (1..=32).contains(&u16::from_be_bytes([bytes[6], bytes[7]]));
        let outcome = if bytes[10..12] != [0, 0] {
            // Extended RCODE lives in the OPT record, not the fixed header.
            match Message::from_vec(&bytes).map(|reply| reply.response_code()) {
                Ok(ResponseCode::NoError | ResponseCode::NXDomain) => Outcome::Upstream,
                _ => Outcome::Failed,
            }
        } else if matches!(bytes[3] & 0x0f, 0 | 3) {
            Outcome::Upstream
        } else {
            Outcome::Failed
        };
        if let Some((key, generation)) = miss.filter(|_| ordinary && cap > 0) {
            if let Ok(reply) = Message::from_vec(&bytes) {
                self.store(generation, key, reply, Instant::now(), cap);
            }
        }
        Ok((bytes, outcome))
    }

    pub async fn query_ips(
        &self,
        endpoint: &UpstreamEndpoint,
        domain: &str,
        ty: RecordType,
        id: u16,
        deadline: Duration,
    ) -> io::Result<(Vec<IpAddr>, u32, Outcome)> {
        let (request, wire) = encode_query(domain, ty, id)?;
        let (reply, outcome) = self.exchange(endpoint, &wire, &request, deadline).await?;
        let (ips, ttl) = decode_ips(&reply, ty)?;
        Ok((ips, ttl, outcome))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{op::MessageType, rr::{rdata::A, Record}};

    fn cache() -> AnswerCache {
        AnswerCache::new("198.18.0.0/15".parse().unwrap(), "fc00::/18".parse().unwrap())
    }

    fn answer(host: &str, ttl: u32, address: &str) -> Message {
        let (mut msg, _) = encode_query(host, RecordType::A, 1).unwrap();
        let name = msg.queries()[0].name().clone();
        msg.set_message_type(MessageType::Response)
            .add_answer(Record::from_rdata(name, ttl, RData::A(A(address.parse().unwrap()))));
        msg
    }

    #[test]
    fn expires_at_the_shortest_ttl_and_ignores_late_replies_after_clear() {
        let cache = cache();
        let now = Instant::now();
        let (request, wire) = encode_query("short.test", RecordType::A, 1).unwrap();
        let key = AnswerCache::key(&wire, &request).unwrap();
        let mut reply = answer("short.test", 90, "192.0.2.1");
        reply.add_answer(answer("short.test", 4, "192.0.2.2").answers()[0].clone());
        cache.store(0, key, reply.clone(), now, MAX_TTL);
        let bytes = cache.lookup(key, 9, now + Duration::from_secs(3)).unwrap();
        let hit = Message::from_vec(&bytes).unwrap();
        assert_eq!(hit.id(), 9);
        assert_eq!(hit.answers().len(), 2);
        assert!(hit.answers().iter().all(|record| record.ttl() == 1));
        let generation = cache.lookup(key, 1, now + Duration::from_secs(4)).unwrap_err();
        cache.clear();
        cache.store(generation, key, reply, now, MAX_TTL);
        assert!(cache.lookup(key, 1, now).is_err());
    }

    #[test]
    fn only_plain_questions_and_safe_same_owner_records_are_reusable() {
        let cache = cache();
        let now = Instant::now();
        let (request, wire) = encode_query("safe.test", RecordType::A, 1).unwrap();
        let key = AnswerCache::key(&wire, &request).unwrap();
        for (ttl, ip) in [(0, "192.0.2.1"), (u32::MAX, "192.0.2.1"), (1, "0.0.0.0"),
            (2, "127.0.0.1"), (5, "198.18.0.1"), (5, "169.254.0.1")] {
            cache.store(0, key, answer("safe.test", ttl, ip), now, MAX_TTL);
            assert!(cache.lookup(key, 1, now).is_err());
        }
        let mut mixed = answer("safe.test", 60, "192.0.2.1");
        mixed.add_answer(answer("other.test", 60, "192.0.2.2").answers()[0].clone());
        cache.store(0, key, mixed, now, MAX_TTL);
        assert!(cache.lookup(key, 1, now).is_err());
        let mut edns = wire;
        edns[11] = 1;
        edns.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
        let parsed = crate::wire::parse_request(&edns).unwrap();
        assert!(AnswerCache::key(&edns, &parsed).is_none());
    }

    #[test]
    fn cache_evicts_the_least_recently_used_question() {
        let cache = cache();
        let now = Instant::now();
        let first = encode_query("n0.test", RecordType::A, 1).unwrap().1;
        let second = encode_query("n1.test", RecordType::A, 1).unwrap().1;
        for i in 0..=MAX_ENTRIES {
            let name = format!("n{i}.test");
            let wire = encode_query(&name, RecordType::A, 1).unwrap().1;
            if i == MAX_ENTRIES {
                cache.lookup(&first[2..], 1, now).unwrap();
            }
            cache.store(0, &wire[2..], answer(&name, 60, "192.0.2.1"), now, MAX_TTL);
        }
        assert!(cache.lookup(&first[2..], 1, now).is_ok());
        assert!(cache.lookup(&second[2..], 1, now).is_err());
        assert_eq!(cache.clear(), MAX_ENTRIES);
    }
}
