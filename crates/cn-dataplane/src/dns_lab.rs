//! A single in-memory DNS exchange, independent of any running tunnel or profile.

use crate::{
    packet::Datagram,
    runtime::ProxyRuntime,
    tun::{encode_udp_reply, QueueError, UserspaceTunEngine},
    NetworkScope,
};
use cn_dns::configured::ConfiguredDns;
use cn_ir::model::{DnsConfig, IrProfile};
use serde_json::{json, Value};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    runtime::{Builder, Handle},
    time::{sleep, timeout},
};

const MTU: usize = 1500;
const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 50000);
const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 53), 53);
const DOMAIN: &str = "dns-lab.test";
const HOST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
// ID 'CN', RD, one IN A question, no additional records.
const QUERY: &[u8] = b"CN\x01\0\0\x01\0\0\0\0\0\0\x07dns-lab\x04test\0\0\x01\0\x01";

/// Blocking self-test. Call off the UI thread. Only an explicit capture returns packet data.
pub fn run(fake_ip: bool, capture: bool) -> Value {
    let work = move || {
        // No I/O driver: both the hosts answer and Fake-IP allocation are local.
        let Ok(runtime) = Builder::new_current_thread().enable_time().build() else {
            return failed("runtime");
        };
        runtime
            .block_on(exchange(&profile(fake_ip), capture))
            .unwrap_or_else(failed)
    };
    // Some CLI callers already run inside Tokio; never nest Runtime::block_on.
    if Handle::try_current().is_ok() {
        std::thread::Builder::new()
            .spawn(work)
            .ok()
            .and_then(|worker| worker.join().ok())
            .unwrap_or_else(|| failed("worker"))
    } else {
        work()
    }
}

fn failed(reason: &'static str) -> Value {
    json!({"status": "failed", "reason": reason})
}

fn profile(fake_ip: bool) -> IrProfile {
    // ConfiguredDns requires primaries even when the answer never leaves the engine.
    let mut dns = DnsConfig {
        listen: "127.0.0.1:0".into(),
        direct_nameservers: vec!["127.0.0.1:5353".into()],
        proxy_nameservers: vec!["127.0.0.1:5353".into()],
        fake_ip_enabled: fake_ip,
        fake_ip_range_v4: "198.18.0.0/15".into(),
        fake_ip_filter: Vec::new(),
        ..Default::default()
    };
    if !fake_ip {
        dns.hosts.insert(DOMAIN.into(), HOST.to_string());
    }
    IrProfile {
        dns,
        ..Default::default()
    }
}

async fn exchange(profile: &IrProfile, capture: bool) -> Result<Value, &'static str> {
    let dns = ConfiguredDns::for_tun(&profile.dns).map_err(|_| "dns")?;
    let runtime = ProxyRuntime::from_profile(profile).map_err(|_| "profile")?;
    runtime.set_network_scope(NetworkScope::LoopbackSandbox);
    runtime.attach_tun_dns(profile, dns.clone());
    let engine = UserspaceTunEngine::start(runtime, MTU as u16, &Handle::current())
        .map_err(|_| "engine")?;
    // The reply encoder reverses its endpoint arguments.
    let query = encode_udp_reply(SERVER.into(), CLIENT.into(), QUERY, MTU).ok_or("query")?;
    let mut buffer = [0; MTU];
    let timestamp = capture.then(SystemTime::now);
    let start = Instant::now();
    engine.send_packet(&query).map_err(|_| "send")?;
    let size = timeout(Duration::from_secs(3), async {
        tokio::task::yield_now().await;
        loop {
            match engine.recv_packet(&mut buffer) {
                Ok(n) => return Ok(n),
                Err(QueueError::Again) => sleep(Duration::from_millis(1)).await,
                Err(_) => return Err("receive"),
            }
        }
    })
    .await
    .map_err(|_| "timeout")??;
    let elapsed_us = start.elapsed().as_micros() as u64;
    let reply = &buffer[..size];
    let address = reply_address(reply).ok_or("invalid_reply")?;
    let mode = if profile.dns.fake_ip_enabled {
        if dns.lookup_fake_ip_domain(address.into()).as_deref() != Some(DOMAIN) {
            return Err("fake_mapping");
        }
        "fake-ip"
    } else {
        if address != HOST || dns.fake_ip_count() != 0 {
            return Err("host_address");
        }
        "redir-host"
    };
    let mut result = json!({
        "status": "ok", "mode": mode, "address": address,
        "elapsed_us": elapsed_us, "packets": if capture { 2 } else { 0 },
    });
    if let Some(timestamp) = timestamp {
        result["pcap_hex"] = Value::String(pcap_hex(timestamp, elapsed_us, &query, reply)?);
    }
    Ok(result)
}

// Only accept the single-question, single-answer format emitted by our local resolver.
fn reply_address(frame: &[u8]) -> Option<Ipv4Addr> {
    let packet = Datagram::parse(frame).ok()?;
    if packet.source != SERVER || packet.destination != CLIENT {
        return None;
    }
    let answer = packet
        .payload
        .strip_prefix(&QUERY[..2])?
        .strip_prefix(b"\x81\x80\0\x01\0\x01\0\0\0\0")?
        .strip_prefix(&QUERY[12..])?;
    // The answer owner is either a pointer to the question or the literal QNAME.
    let record = answer
        .strip_prefix(b"\xc0\x0c")
        .or_else(|| answer.strip_prefix(&QUERY[12..QUERY.len() - 4]))?;
    let [0, 1, 0, 1, _, _, _, _, 0, 4, a, b, c, d] = record else {
        return None;
    };
    Some(Ipv4Addr::new(*a, *b, *c, *d))
}

fn pcap_hex(
    timestamp: SystemTime,
    elapsed_us: u64,
    query: &[u8],
    reply: &[u8],
) -> Result<String, &'static str> {
    let start = timestamp.duration_since(UNIX_EPOCH).map_err(|_| "clock")?;
    // Anchor both records to the same wall clock and use the measured monotonic delta.
    let start = u64::try_from(start.as_micros()).map_err(|_| "clock")?;
    let end = start.checked_add(elapsed_us).ok_or("clock")?;
    let mut bytes = Vec::with_capacity(24 + 2 * 16 + query.len() + reply.len());
    // Little-endian microsecond PCAP 2.4, snaplen 65535, LINKTYPE_RAW (no Ethernet).
    for word in [0xa1b2c3d4_u32, 0x00040002, 0, 0, 65535, 101] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for (micros, packet) in [(start, query), (end, reply)] {
        let seconds = u32::try_from(micros / 1_000_000).map_err(|_| "clock")?;
        let fraction = (micros % 1_000_000) as u32;
        let len = packet.len() as u32;
        for word in [seconds, fraction, len, len] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(packet);
    }
    Ok(hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{Message, MessageType, ResponseCode},
        rr::{DNSClass, RecordType},
    };

    fn word(bytes: &mut &[u8]) -> u32 {
        let (field, rest) = bytes.split_at(4);
        *bytes = rest;
        u32::from_le_bytes(field.try_into().unwrap())
    }

    fn record<'a>(bytes: &mut &'a [u8]) -> (u64, &'a [u8]) {
        let seconds = word(bytes);
        let fraction = word(bytes);
        assert!(fraction < 1_000_000);
        let len = word(bytes);
        assert_eq!(word(bytes), len, "truncated PCAP record");
        assert!((28..=MTU as u32).contains(&len));
        let (frame, rest) = bytes.split_at(len as usize);
        *bytes = rest;
        (u64::from(seconds) * 1_000_000 + u64::from(fraction), frame)
    }

    #[test]
    fn captures_only_the_real_tun_question_and_matching_answer() {
        for (fake, mode, expected) in [
            (false, "redir-host", "203.0.113.7"),
            (true, "fake-ip", "198.18.0.1"),
        ] {
            let report = run(fake, true);
            assert_eq!(report["status"], "ok");
            assert_eq!(report["mode"], mode);
            assert_eq!(report["address"], expected);
            assert_eq!(report["packets"], 2);
            let capture = hex::decode(report["pcap_hex"].as_str().unwrap()).unwrap();
            let mut bytes = capture.as_slice();
            assert_eq!(word(&mut bytes), 0xa1b2c3d4);
            assert_eq!(word(&mut bytes), 2 | (4 << 16));
            assert_eq!(word(&mut bytes), 0);
            assert_eq!(word(&mut bytes), 0);
            assert_eq!(word(&mut bytes), 65535);
            assert_eq!(word(&mut bytes), 101);
            let (sent, request) = record(&mut bytes);
            let (received, response) = record(&mut bytes);
            assert!(bytes.is_empty());
            assert_eq!(received - sent, report["elapsed_us"].as_u64().unwrap());
            let request = Datagram::parse(request).unwrap();
            let response = Datagram::parse(response).unwrap();
            assert_eq!((request.source, request.destination), (CLIENT, SERVER));
            assert_eq!((response.source, response.destination), (SERVER, CLIENT));
            let q = Message::from_vec(request.payload).unwrap();
            let r = Message::from_vec(response.payload).unwrap();
            assert_eq!(q.message_type(), MessageType::Query);
            assert_eq!(q.queries().len(), 1);
            assert_eq!(q.queries()[0].name().to_ascii(), "dns-lab.test.");
            assert_eq!(q.queries()[0].query_type(), RecordType::A);
            assert_eq!(q.queries()[0].query_class(), DNSClass::IN);
            assert_eq!(q.id(), r.id());
            assert_eq!(r.message_type(), MessageType::Response);
            assert_eq!(r.response_code(), ResponseCode::NoError);
            assert_eq!(r.queries(), q.queries());
            assert_eq!(r.answers().len(), 1);
            let answer = &r.answers()[0];
            assert_eq!(answer.name(), q.queries()[0].name());
            assert_eq!(answer.record_type(), RecordType::A);
            assert_eq!(answer.data().unwrap().to_string(), expected);
        }
    }

    #[tokio::test]
    async fn uncaptured_calls_are_isolated_even_inside_a_runtime() {
        for (fake, address) in [
            (true, "198.18.0.1"),
            (false, "203.0.113.7"),
            (true, "198.18.0.1"),
        ] {
            let report = run(fake, false);
            assert_eq!(report["status"], "ok");
            assert_eq!(report["address"], address);
            assert_eq!(report["packets"], 0);
            assert!(report.get("pcap_hex").is_none());
        }
    }

    #[tokio::test]
    async fn wrong_local_address_or_missing_reverse_mapping_never_releases_a_capture() {
        for (fake, reason) in [(false, "host_address"), (true, "fake_mapping")] {
            let mut isolated = profile(fake);
            // A hosts entry takes precedence even in Fake-IP mode. This returns a
            // well-formed answer, but no real allocation exists for reverse lookup.
            isolated.dns.hosts.insert(DOMAIN.into(), "198.18.0.1".into());
            let report = exchange(&isolated, true).await.unwrap_or_else(failed);
            assert_eq!(report, json!({"status": "failed", "reason": reason}));
        }
    }

    #[test]
    fn rejects_truncated_or_unrelated_answers_even_with_valid_udp_checksums() {
        let report = run(false, true);
        let capture = hex::decode(report["pcap_hex"].as_str().unwrap()).unwrap();
        let mut bytes = &capture[24..];
        let request = Datagram::parse(record(&mut bytes).1).unwrap();
        let response = Datagram::parse(record(&mut bytes).1).unwrap();
        let parse = |payload: &[u8]| reply_address(&request.reply(payload, MTU).unwrap());
        assert_eq!(parse(response.payload), Some(HOST));
        for len in 0..response.payload.len() {
            assert_eq!(parse(&response.payload[..len]), None);
        }
        let mut altered = response.payload.to_vec();
        for offset in [0, 2, 3, 7, 13, QUERY.len() + 1, altered.len() - 5] {
            altered[offset] ^= 1;
            assert_eq!(parse(&altered), None);
            altered[offset] ^= 1;
        }
        altered.push(0);
        assert_eq!(parse(&altered), None);
    }

    #[test]
    fn record_timestamps_carry_across_seconds_and_reject_epoch_overflow() {
        let start = UNIX_EPOCH + Duration::from_micros(999_999);
        let frame = [0; 28];
        let capture = hex::decode(pcap_hex(start, 2, &frame, &frame).unwrap()).unwrap();
        let mut bytes = &capture[24..];
        assert_eq!(record(&mut bytes).0, 999_999);
        assert_eq!(record(&mut bytes).0, 1_000_001);
        assert!(bytes.is_empty());
        let last = UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX));
        assert_eq!(pcap_hex(last, 1_000_000, &frame, &frame), Err("clock"));
    }
}
