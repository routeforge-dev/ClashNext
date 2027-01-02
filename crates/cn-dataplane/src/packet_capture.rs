//! Per-engine, opt-in IP header capture. Never read a NIC or retain a payload.
use crate::runtime::ProxyRuntime;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    net::IpAddr,
    sync::{atomic::{AtomicBool, Ordering}, Arc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const MAX_PACKETS: usize = 256;
const MAX_HEADER: usize = 60; // IPv6 + fixed TCP header, no options
const LIMIT: Duration = Duration::from_secs(60);

#[derive(Deserialize, Copy, Clone)]
#[serde(rename_all = "lowercase")]
enum Protocol { Tcp, Udp }

#[derive(Deserialize, Copy, Clone)]
#[serde(rename_all = "lowercase")]
enum Direction { In, Out, Both }

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    Status {},
    Start { revision: String, peer: IpAddr, port: u16, protocol: Protocol, direction: Direction },
    Stop { revision: String },
    Clear { revision: String },
    Export { revision: String },
}

struct Recording {
    peer: IpAddr,
    port: u16,
    protocol: Protocol,
    direction: Direction,
    start: Instant,
    epoch: Duration,
    packets: usize,
    bytes: Zeroizing<Vec<u8>>,
    stopped: Option<&'static str>,
}

struct State {
    revision: uuid::Uuid,
    recording: Option<Recording>,
}

impl State {
    fn new() -> Self { Self { revision: uuid::Uuid::new_v4(), recording: None } }
}

pub(crate) struct Recorder {
    enabled: AtomicBool,
    state: Mutex<State>,
}

impl Recorder {
    pub(crate) fn attach(runtime: &ProxyRuntime) -> Arc<Self> {
        let recorder = Arc::new(Self { enabled: AtomicBool::new(false), state: Mutex::new(State::new()) });
        let mut binding = runtime.recorder.write();
        if let Some(old) = binding.upgrade() { old.revoke(); }
        *binding = Arc::downgrade(&recorder);
        recorder
    }

    pub(crate) fn revoke(&self) {
        let mut state = self.state.lock();
        self.enabled.store(false, Ordering::Release);
        *state = State::new();
    }

    fn expire(&self, record: &mut Recording) {
        if record.stopped.is_none() && record.start.elapsed() >= LIMIT {
            record.stopped = Some("timeout");
            self.enabled.store(false, Ordering::Release);
        }
    }

    /// The fast path never locks. Under contention skip a sample rather than block packet I/O.
    pub(crate) fn observe(&self, packet: &[u8], outgoing: bool) {
        if !self.enabled.load(Ordering::Acquire) { return; }
        let Some(mut state) = self.state.try_lock() else { return };
        let Some(record) = &mut state.recording else { return };
        self.expire(record);
        if record.stopped.is_some() { return; }
        let Some(header) = record.header(packet, outgoing) else { return };
        let stamp = record.epoch + record.start.elapsed();
        for value in [stamp.as_secs() as u32, stamp.subsec_micros(), header.len() as u32, packet.len() as u32] {
            record.bytes.extend_from_slice(&value.to_le_bytes());
        }
        record.bytes.extend_from_slice(header);
        record.packets += 1;
        if record.packets == MAX_PACKETS {
            record.stopped = Some("limit");
            self.enabled.store(false, Ordering::Release);
        }
    }

    fn command(&self, cmd: Command, runtime: &ProxyRuntime) -> Value {
        let mut state = self.state.lock();
        if let Some(r) = &mut state.recording { self.expire(r); }
        let revision = state.revision.to_string();
        match &cmd {
            Command::Status {} => (),
            Command::Start { revision: id, .. } | Command::Stop { revision: id }
            | Command::Clear { revision: id } | Command::Export { revision: id } => {
                if *id != revision { return json!({"status":"conflict"}); }
            }
        }
        match cmd {
            Command::Start { peer, port, protocol, direction, .. } => {
                if runtime.kill_switch_tripped() || state.recording.is_some() { return json!({"status":"conflict"}); }
                let addr = peer.to_canonical();
                if addr.is_multicast() || addr.is_unspecified() || matches!(addr, IpAddr::V4(ip) if ip.is_broadcast()) || port == 0 {
                    return json!({"status":"invalid"});
                }
                let Ok(epoch) = SystemTime::now().duration_since(UNIX_EPOCH) else { return json!({"status":"clock"}) };
                if epoch.as_secs() > u64::from(u32::MAX) - LIMIT.as_secs() { return json!({"status":"clock"}); }
                let mut bytes = Zeroizing::new(Vec::with_capacity(24 + MAX_PACKETS * (16 + MAX_HEADER)));
                for value in [0xa1b2c3d4_u32, 0x00040002, 0, 0, MAX_HEADER as u32, 101] {
                    bytes.extend_from_slice(&value.to_le_bytes());
                }
                state.recording = Some(Recording { peer, port, protocol, direction, epoch, start: Instant::now(), packets: 0, bytes, stopped: None });
                state.revision = uuid::Uuid::new_v4();
                self.enabled.store(true, Ordering::Release);
            }
            Command::Stop { .. } => {
                let Some(r) = &mut state.recording else { return json!({"status":"conflict"}) };
                r.stopped.get_or_insert("user");
                self.enabled.store(false, Ordering::Release);
            }
            Command::Clear { .. } => {
                self.enabled.store(false, Ordering::Release);
                *state = State::new();
            }
            Command::Export { .. } => {
                let Some(r) = &state.recording else { return json!({"status":"conflict"}) };
                if r.stopped.is_none() || r.packets == 0 { return json!({"status":"conflict"}); }
                return json!({"status":"exported","packets":r.packets,"pcap_hex":hex::encode(r.bytes.as_slice())});
            }
            Command::Status {} => (),
        }
        let revision = state.revision.to_string();
        match &state.recording {
            None => json!({"status":"idle","revision":revision,"packets":0}),
            Some(r) => json!({"status":if r.stopped.is_some() {"stopped"} else {"recording"},
                "revision":revision,"packets":r.packets,"reason":r.stopped}),
        }
    }
}

impl Recording {
    fn header<'a>(&self, packet: &'a [u8], outgoing: bool) -> Option<&'a [u8]> {
        if matches!((self.direction, outgoing), (Direction::In, true) | (Direction::Out, false)) { return None; }
        let word = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
        let (offset, proto) = match self.peer {
            IpAddr::V4(addr) => {
                if packet.len() < 20 || packet[0] != 0x45 || usize::from(word(2)) != packet.len()
                    || word(6) & !0x4000 != 0 { return None; }
                let pos = if outgoing { 16 } else { 12 };
                if packet[pos..pos+4] != addr.octets() { return None; }
                (20, packet[9])
            }
            IpAddr::V6(addr) => {
                if packet.len() < 40 || packet[0] >> 4 != 6 || usize::from(word(4)) + 40 != packet.len() { return None; }
                let pos = if outgoing { 24 } else { 8 };
                if packet[pos..pos+16] != addr.octets() { return None; }
                (40, packet[6])
            }
        };
        // Unsupported extension headers, IP options and fragments are omitted, never guessed.
        let transport = &packet[offset..];
        let size = match (self.protocol, proto) {
            (Protocol::Udp, 17) if transport.len() >= 8 && usize::from(word(offset+4)) == transport.len() => 8,
            (Protocol::Tcp, 6) if transport.len() >= 20 && (20..=transport.len()).contains(&(usize::from(transport[12] >> 4)*4)) => 20,
            _ => return None,
        };
        if word(if outgoing { offset+2 } else { offset }) != self.port { return None; }
        Some(&packet[..offset+size])
    }
}

impl ProxyRuntime {
    pub(crate) fn revoke_packet_capture(&self) {
        if let Some(recorder) = self.recorder.read().upgrade() { recorder.revoke(); }
    }

    /// Detach before closing a native handle, even if another worker holds its runtime.
    pub fn revoke_tun_capture(&self) {
        let old = std::mem::take(&mut *self.recorder.write());
        if let Some(recorder) = old.upgrade() { recorder.revoke(); }
    }

    /// Local host only. Command results other than export never include addresses or packet bytes.
    pub fn packet_capture(&self, request: &[u8]) -> Value {
        if request.len() > 512 || request.first() != Some(&b'{') { return json!({"status":"invalid"}); }
        let Ok(command) = serde_json::from_slice::<Command>(request) else { return json!({"status":"invalid"}) };
        let binding = self.recorder.read();
        let Some(recorder) = binding.upgrade() else { return json!({"status":"unavailable"}) };
        recorder.command(command, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::{encode_udp_reply, UserspaceTunEngine};
    use cn_ir::clash::import_clash_yaml;

    fn call(runtime: &ProxyRuntime, request: Value) -> Value {
        runtime.packet_capture(&serde_json::to_vec(&request).unwrap())
    }

    fn status(runtime: &ProxyRuntime) -> Value { call(runtime, json!({"op":"status"})) }

    fn start(runtime: &ProxyRuntime, revision: &Value, direction: &str) -> Value {
        call(runtime, json!({"op":"start","peer":"192.0.2.53","protocol":"udp","port":53,
            "direction":direction,"revision":revision}))
    }

    #[tokio::test]
    async fn scoped_headers_stop_clear_expire_and_never_follow_an_engine() {
        let profile = import_clash_yaml("rules: ['MATCH,REJECT']").unwrap();
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let rt = &*runtime;
        assert_eq!(status(rt)["status"], "unavailable");
        let engine = UserspaceTunEngine::start(runtime.clone(), 1500, &tokio::runtime::Handle::current()).unwrap();
        let recorder = rt.recorder.read().upgrade().unwrap();
        let server = "192.0.2.53:53".parse().unwrap();
        let client = "192.0.2.1:54321".parse().unwrap();
        let query = encode_udp_reply(server, client, b"private-data", 1500).unwrap();
        let reply = encode_udp_reply(client, server, b"private-data", 1500).unwrap();
        let idle = status(rt);
        assert_eq!(idle["status"], "idle");
        recorder.observe(&query, true);
        assert_eq!(status(rt)["packets"], 0);
        assert_eq!(start(rt, &idle["revision"], "invalid")["status"], "invalid");
        for peer in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1", "::ffff:0.0.0.0",
                     "::ffff:255.255.255.255", "::ffff:e000:1", "192.0.2.53/24", "example.test"] {
            let refused = call(rt, json!({"op":"start", "peer":peer, "port":53, "direction":"out",
                "protocol":"udp", "revision":idle["revision"]}));
            assert_eq!(refused["status"], "invalid");
        }
        assert_eq!(status(rt), idle);
        let active = start(rt, &idle["revision"], "out");
        assert_eq!(active["status"], "recording");
        let id = &active["revision"];
        assert_ne!(id, &idle["revision"]);
        let export = json!({"op":"export","revision":id});
        recorder.observe(&reply, false);
        recorder.observe(&query[..27], true);
        let mut other = query.clone();
        other[19] += 1;
        recorder.observe(&other, true);
        other = query.clone();
        other[23] += 1;
        recorder.observe(&other, true);
        assert_eq!(status(rt)["packets"], 0);
        engine.send_packet(&query).unwrap();
        assert_eq!(status(rt)["packets"], 1);
        assert_eq!(call(rt, export.clone())["status"], "conflict");
        assert_eq!(call(rt, json!({"op":"stop","revision":id}))["reason"], "user");
        recorder.observe(&query, true);
        let saved = call(rt, export.clone());
        let bytes = hex::decode(saved["pcap_hex"].as_str().unwrap()).unwrap();
        assert_eq!(bytes.len(), 24 + 16 + 28);
        assert_eq!(&bytes[40..], &query[..28]);
        assert_eq!(&bytes[36..40], &(query.len() as u32).to_le_bytes());
        assert_eq!(start(rt, id, "both")["status"], "conflict");
        let reset = call(rt, json!({"op":"clear","revision":id}));
        assert_eq!(reset["status"], "idle");
        assert_eq!(call(rt, export.clone())["status"], "conflict");
        let latest = start(rt, &reset["revision"], "both");
        assert_eq!(latest["status"], "recording");
        assert_eq!(call(rt, json!({"op":"clear","revision":id}))["status"], "conflict");
        for _ in 0..(MAX_PACKETS + 3) { recorder.observe(&reply, false); }
        assert_eq!(status(rt)["packets"], MAX_PACKETS);
        assert_eq!(status(rt)["reason"], "limit");
        rt.reload_profile(&profile).unwrap();
        assert_eq!(status(rt)["status"], "idle");
        assert_eq!(start(rt, &status(rt)["revision"], "in")["status"], "recording");
        recorder.state.lock().recording.as_mut().unwrap().start -= LIMIT;
        recorder.observe(&reply, false);
        assert_eq!(status(rt)["reason"], "timeout");
        assert_eq!(status(rt)["packets"], 0);
        let expired = status(rt);
        engine.on_memory_warning().unwrap();
        assert_ne!(status(rt)["revision"], expired["revision"]);
        let new = start(rt, &status(rt)["revision"], "both");
        assert_eq!(new["status"], "recording");
        tokio::time::timeout(Duration::from_secs(3), async {
            while !rt.snapshot_v2(false)["events"].as_array().unwrap().iter().any(|e| e["kind"] == "memory_warning") {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert_eq!(status(rt)["revision"], new["revision"]);
        assert_eq!(status(rt)["status"], "recording");
        rt.set_kill_switch(true);
        rt.trip_kill_switch("test");
        assert_eq!(status(rt)["status"], "idle");
        assert_eq!(start(rt, &status(rt)["revision"], "both")["status"], "conflict");
        rt.reset_kill_switch();
        let replacement = UserspaceTunEngine::start(runtime.clone(), 1500, &tokio::runtime::Handle::current()).unwrap();
        drop(engine);
        assert_eq!(start(rt, &new["revision"], "both")["status"], "conflict");
        drop(replacement);
        assert_eq!(status(rt)["status"], "unavailable");
    }

    #[tokio::test]
    async fn ipv6_tcp_capture_omits_options_payload_and_extension_headers() {
        let rt = ProxyRuntime::from_profile(&import_clash_yaml("rules: ['MATCH,REJECT']").unwrap()).unwrap();
        let recorder = Recorder::attach(&rt);
        let active = call(&rt, json!({"op":"start","peer":"2001:db8::1","port":443,"protocol":"tcp",
            "direction":"in","revision":status(&rt)["revision"]}));
        assert_eq!(active["status"], "recording");
        let mut segment = [0; 80];
        segment[0] = 0x60;
        segment[5] = 40;
        segment[6] = 6;
        segment[8..24].copy_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        segment[40..42].copy_from_slice(&443u16.to_be_bytes());
        segment[52] = 0x60;
        segment[60..].fill(0xaa);
        recorder.observe(&segment, false);
        segment[6] = 44;
        recorder.observe(&segment, false);
        assert_eq!(status(&rt)["packets"], 1);
        let data = recorder.state.lock();
        let saved = data.recording.as_ref().unwrap();
        assert_eq!(saved.bytes.len(), 24 + 16 + 60);
        assert!(!saved.bytes[40..].contains(&0xaa));
    }
}
