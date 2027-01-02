use crate::tun_service::{peer_uid, read_frame, write_frame, QUERY_LIMIT, RELEASE, RELEASED, REPORT_LIMIT, SELECT_LIMIT, SETTINGS_LIMIT, SNAPSHOT_LIMIT, VERSION};
use crate::tun_service::{HEADERS, HEADER_CAPABILITY, HEADER_REPLY_LIMIT, HEADER_REQUEST_LIMIT};
use crate::tun_service::{NETWORK, NETWORK_CAPABILITY, NETWORK_LIMIT};
use crate::tun_service::{MEASURE, MEASURE_CAPABILITY, MEASURE_LIMIT};
use serde_json::Value;
use std::sync::Weak;
use zeroize::Zeroizing;
use tokio::sync::oneshot;
use cn_client::{RuntimeSnapshotV2, TakeoverMode};
use cn_ir::model::RoutingMode;
use std::{
    io::{self, Read, Write},
    os::unix::{fs::{FileTypeExt, MetadataExt}, net::UnixStream},
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};

const SOCKET: &str = "/run/clashnext-tun.sock";

pub fn installed() -> bool {
    std::fs::symlink_metadata(SOCKET).is_ok_and(|m| {
        m.uid() == 0 && m.file_type().is_socket() && m.mode() & 0o777 == 0o660
            && unsafe { libc::geteuid() != 0 && libc::access(c"/run/clashnext-tun.sock".as_ptr(), libc::W_OK) == 0 }
    })
}

pub enum Command {
    Capture(bool),
    Headers(Weak<()>, HeaderOp, oneshot::Sender<Value>),
    Network(Vec<u8>, oneshot::Sender<Value>),
    Measure(Weak<()>, Zeroizing<Vec<u8>>, oneshot::Sender<Value>),
    Mode(RoutingMode),
    Select(String, String),
    Query(String, &'static str, oneshot::Sender<serde_json::Value>),
}

// In contrast to Capture (request summaries), this channel never contributes
// to Inbox, snapshots or tray data. The UI owns the current recording lease.
#[derive(serde::Serialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub(super) enum HeaderOp {
    Status,
    Start { revision: String, peer: std::net::IpAddr, port: u16, protocol: &'static str, direction: &'static str },
    Stop { revision: String },
    Clear { revision: String },
    Export { revision: String },
}

#[derive(Default)]
struct HeaderChannel {
    supported: Option<bool>,
    lease: Option<(Weak<()>, String)>,
}

impl HeaderChannel {
    fn exchange(io: &mut UnixStream, op: &HeaderOp) -> io::Result<Value> {
        let bytes = Zeroizing::new(serde_json::to_vec(op)?);
        io.write_all(&[HEADERS])?;
        write_frame(io, &bytes, HEADER_REQUEST_LIMIT)?;
        let reply = Zeroizing::new(read_frame(io, HEADER_REPLY_LIMIT)?);
        Ok(serde_json::from_slice(&reply)?)
    }

    fn reap(&mut self, io: &mut UnixStream) -> io::Result<()> {
        // This check also runs between polls. It covers a cancelled Start whose
        // reply arrived after the page was closed, even if the queue was full.
        if self.lease.as_ref().is_some_and(|(owner, _)| owner.upgrade().is_none()) {
            let (_, revision) = self.lease.take().unwrap();
            let reply = Self::exchange(io, &HeaderOp::Clear { revision })?;
            if !matches!(reply["status"].as_str(), Some("idle" | "conflict" | "unavailable")) {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(())
    }

    fn request(&mut self, io: &mut UnixStream, owner: Weak<()>, op: HeaderOp) -> io::Result<Value> {
        // Older CNT4 workers reject an unknown command by tearing down the
        // adapter. Probe once with a harmless, backwards-compatible query.
        if self.supported.is_none() && matches!(op, HeaderOp::Status) {
            self.supported = Some(query(io, "", HEADER_CAPABILITY)?["tun_headers"] == true);
        }
        if self.supported != Some(true) || owner.upgrade().is_none() {
            return Ok(serde_json::json!({"status":"unavailable"}));
        }
        if let HeaderOp::Stop { revision } | HeaderOp::Clear { revision } | HeaderOp::Export { revision } = &op {
            if !self.lease.as_ref().is_some_and(|(token, id)| token.ptr_eq(&owner) && id == revision) {
                return Ok(serde_json::json!({"status":"conflict"}));
            }
        }
        let reply = Self::exchange(io, &op)?;
        match reply["status"].as_str() {
            Some("recording") if matches!(op, HeaderOp::Start { .. }) => {
                let revision = reply["revision"].as_str().ok_or(io::ErrorKind::InvalidData)?;
                self.lease = Some((owner, revision.to_owned()));
            }
            Some("idle" | "unavailable") => self.lease = None,
            _ => (),
        }
        Ok(reply)
    }
}

pub struct Sample {
    pub snapshot: RuntimeSnapshotV2,
    pub mode_reply: Option<bool>,
    pub selection_reply: Option<bool>,
}

// Keep each outstanding command reply even when a later poll replaces the snapshot.
fn publish(latest: &mut Option<Sample>, snapshot: RuntimeSnapshotV2, requested: Option<RoutingMode>,
           selection: Option<(String, String)>) {
    let mode_reply = requested.map(|mode| snapshot.mode == cn_client::routing_mode_slug(mode))
        .or_else(|| latest.as_ref().and_then(|sample| sample.mode_reply));
    let selection_reply = selection.map(|(group, member)| crate::pins::matches_current(&snapshot, &group, &member))
        .or_else(|| latest.as_ref().and_then(|sample| sample.selection_reply));
    *latest = Some(Sample { snapshot, mode_reply, selection_reply });
}

// A poll or DNS reply already in flight is not a capture acknowledgement.
// Keep coalescing policy replies, but discard rows across the command barrier.
#[derive(Default)]
struct Inbox {
    latest: Option<Sample>,
    waiting: Option<bool>,
    release: Option<oneshot::Sender<()>>,
}

impl Inbox {
    fn wait_for(&mut self, enabled: bool) {
        self.waiting = Some(enabled);
        if let Some(sample) = &mut self.latest { sample.snapshot.requests.clear(); }
    }

    fn receive(&mut self, mut snapshot: RuntimeSnapshotV2, capture: Option<bool>,
               mode: Option<RoutingMode>, selection: Option<(String, String)>) -> io::Result<()> {
        if capture.is_some_and(|expected| expected != snapshot.capabilities.requests) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if capture == self.waiting { self.waiting = None; }
        if self.waiting.is_some() || !snapshot.capabilities.requests { snapshot.requests.clear(); }
        publish(&mut self.latest, snapshot, mode, selection);
        Ok(())
    }

    fn take(&mut self) -> Option<Sample> {
        if self.waiting.is_some() { None } else { self.latest.take() }
    }
}

pub struct Session {
    tx: mpsc::SyncSender<Command>,
    latest: Arc<Mutex<Inbox>>,
    failure: mpsc::Receiver<&'static str>,
    socket: Option<UnixStream>,
}

fn open_control() -> io::Result<UnixStream> {
    if !installed() { return Err(io::ErrorKind::PermissionDenied.into()); }
    let socket = UnixStream::connect(SOCKET)?;
    if peer_uid(&socket)? != 0 { return Err(io::ErrorKind::PermissionDenied.into()); }
    socket.set_read_timeout(Some(Duration::from_secs(8)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(socket)
}

fn release_receipt(socket: &mut UnixStream) -> io::Result<()> {
    socket.write_all(&[RELEASE])?;
    if read_frame(socket, RELEASED.len())? != RELEASED {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

// A manual local-only request after a lost session starts a read-only check.
// It never resends the profile, creates routes or revives a failed handoff.
pub(super) fn check_release() -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    let _ = std::thread::Builder::new().name("cn-tun-check".into()).spawn(move || -> io::Result<()> {
        let mut socket = open_control()?;
        let mut version = [0; 4];
        socket.read_exact(&mut version)?;
        if &version != VERSION { return Err(io::ErrorKind::InvalidData.into()); }
        release_receipt(&mut socket)?;
        let _ = tx.send(());
        Ok(())
    });
    rx
}

pub fn route_note(key: &str) -> &'static str {
    match key {
        "tun.auto-route" => "tun.auto-route 已关闭，无法启用增强模式。请在运行覆写中开启自动路由。",
        "tun.auto-detect-interface" => "tun.auto-detect-interface 已关闭，无法启用增强模式。请在运行覆写中开启自动识别接口。",
        "tun.strict-route" => "tun.strict-route 已关闭，无法启用增强模式。请在运行覆写中开启严格路由。",
        _ => "增强模式路由配置不受支持，请检查运行覆写和服务版本。",
    }
}

fn decode(frame: &[u8]) -> Result<RuntimeSnapshotV2, &'static str> {
    let invalid = "增强模式协议不匹配，请检查服务版本。";
    match frame {
        _ if frame.starts_with(b"!tun.") => return Err(route_note(std::str::from_utf8(&frame[1..]).map_err(|_| invalid)?)),
        b"!profile" => return Err("增强模式配置无效，请检查 DNS 和策略组。"),
        b"!network" => return Err("增强模式未启动，请检查 TUN 权限、双栈支持和路由冲突。"),
        b"!session" => return Err("增强模式会话异常，服务正在回收路由。"),
        _ => (),
    }
    let sample: RuntimeSnapshotV2 = serde_json::from_slice(frame).map_err(|_| invalid)?;
    if sample.schema_version != cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION
        || sample.origin != "live_runtime" || sample.status != "ok"
        || !sample.takeover.tun_active || sample.takeover.mode != TakeoverMode::Tun
        || !sample.takeover.dns_enabled || !matches!(sample.mode.as_str(), "direct" | "global" | "rule")
    {
        return Err(invalid);
    }
    Ok(sample)
}

fn query(socket: &mut UnixStream, name: &str, kind: &str) -> io::Result<serde_json::Value> {
    let request = serde_json::to_vec(&(name, kind))?;
    socket.write_all(b"Q")?;
    write_frame(socket, &request, QUERY_LIMIT)?;
    Ok(serde_json::from_slice(&read_frame(socket, REPORT_LIMIT)?)?)
}

// Unknown command bytes terminate older CNT4 sessions. Negotiate on this
// authenticated connection before the first read, never at worker startup.
fn network(socket: &mut UnixStream, support: &mut Option<bool>, request: &[u8]) -> io::Result<Value> {
    if support.is_none() {
        *support = Some(query(socket, "", NETWORK_CAPABILITY)?["tun_network_controls"] == true);
    }
    if *support != Some(true) { return Ok(serde_json::json!({"status":"unavailable"})); }
    socket.write_all(&[NETWORK])?;
    write_frame(socket, request, NETWORK_LIMIT)?;
    Ok(serde_json::from_slice(&read_frame(socket, NETWORK_LIMIT)?)?)
}

// Keep private readings and reports on the request/reply path, never in Inbox.
fn measure(socket: &mut UnixStream, support: &mut Option<bool>, ticket: Weak<()>, request: &[u8]) -> io::Result<Value> {
    if support.is_none() {
        *support = Some(query(socket, "", MEASURE_CAPABILITY)?["tun_measurements"] == true);
    }
    if *support != Some(true) || ticket.upgrade().is_none() {
        return Ok(serde_json::json!({"status":"unavailable"}));
    }
    socket.write_all(&[MEASURE])?;
    write_frame(socket, request, MEASURE_LIMIT)?;
    let reply = Zeroizing::new(read_frame(socket, REPORT_LIMIT)?);
    Ok(serde_json::from_slice(&reply)?)
}

impl Session {
    pub fn connect(config: &crate::dns::Config, mode: RoutingMode,
                   groups: Vec<(String, String)>) -> io::Result<Self> {
        if let Some(note) = config.tun_blocker { return Err(io::Error::other(note)); }
        Self::start(open_control()?, config, mode, groups)
    }

    fn start(socket: UnixStream, config: &crate::dns::Config, mode: RoutingMode,
             groups: Vec<(String, String)>) -> io::Result<Self> {
        let mut io = socket.try_clone()?;
        let tag = match config.format { "clash" => 0, "surge" => 1, "singbox" => 2, _ => return Err(io::Error::other("format")) };
        let bytes = config.bytes.clone();
        let mtu = config.mtu;
        let (tx, rx) = mpsc::sync_channel(16);
        let latest = Arc::new(Mutex::new(Inbox::default()));
        let updates = latest.clone();
        let (failed, failure) = mpsc::channel();
        std::thread::Builder::new().name("cn-tun-client".into()).spawn(move || {
            let mut note = "增强模式服务无响应或已被占用。";
            let result = (|| -> io::Result<()> {
                let mut version = [0; 4];
                io.read_exact(&mut version)?;
                if &version != VERSION {
                    note = "增强模式服务版本不匹配。";
                    return Err(io::ErrorKind::InvalidData.into());
                }
                io.write_all(&[tag])?;
                write_frame(&mut io, &bytes, cn_client::MAX_PROFILE_BYTES)?;
                write_frame(&mut io, &serde_json::to_vec(&(mode, &groups, mtu))?, SETTINGS_LIMIT)?;
                let mut first = true;
                let mut capture = None;
                let mut headers = HeaderChannel::default();
                let mut network_support = None;
                let mut measure_support = None;
                let mut requested = None;
                let mut selection = None;
                loop {
                    let frame = read_frame(&mut io, SNAPSHOT_LIMIT)?;
                    let value = decode(&frame).map_err(|error| {
                        note = error;
                        io::ErrorKind::InvalidData
                    })?;
                    if first && (value.capabilities.requests || value.capabilities.health_probes || !value.requests.is_empty()) {
                        note = "增强模式初始隐私状态异常，已断开。";
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if first && (value.mode != cn_client::routing_mode_slug(mode) || groups.iter().any(|(g, m)| {
                        !crate::pins::matches_current(&value, g, m)
                    })) {
                        note = "增强模式初始策略与本地不一致。";
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    first = false;
                    note = "增强模式服务连接中断，请检查服务和路由。";
                    updates.lock().unwrap().receive(value, capture.take(), requested.take(), selection.take())?;
                    let command = rx.recv_timeout(Duration::from_millis(500));
                    let release = updates.lock().unwrap().release.take();
                    if let Some(reply) = release {
                        release_receipt(&mut io)?;
                        let _ = reply.send(());
                        break;
                    }
                    headers.reap(&mut io)?;
                    match command {
                        Ok(Command::Measure(ticket, request, reply)) => {
                            if !reply.is_closed() {
                                let _ = reply.send(measure(&mut io, &mut measure_support, ticket, &request)?);
                            }
                            io.write_all(b"S")?;
                        }
                        Ok(Command::Network(request, reply)) => {
                            if !reply.is_closed() {
                                let _ = reply.send(network(&mut io, &mut network_support, &request)?);
                            }
                            io.write_all(b"S")?;
                        }
                        Ok(Command::Headers(owner, op, reply)) => {
                            if !reply.is_closed() {
                                let _ = reply.send(headers.request(&mut io, owner, op)?);
                            }
                            io.write_all(b"S")?;
                        }
                        Ok(Command::Capture(enabled)) => {
                            capture = Some(enabled);
                            io.write_all(if enabled { b"+" } else { b"-" })?;
                        }
                        Ok(Command::Mode(m)) => {
                            requested = Some(m);
                            io.write_all(match m {
                                RoutingMode::Rule => b"R", RoutingMode::Global => b"G", RoutingMode::Direct => b"D",
                            })?;
                        }
                        Ok(Command::Select(group, member)) => {
                            io.write_all(b"M")?;
                            write_frame(&mut io, &serde_json::to_vec(&(&group, &member))?, SELECT_LIMIT)?;
                            selection = Some((group, member));
                        }
                        Ok(Command::Query(name, kind, reply)) => {
                            let _ = reply.send(query(&mut io, &name, kind)?);
                            io.write_all(b"S")?;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => io.write_all(b"S")?,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                Ok(())
            })();
            if result.is_err() { let _ = failed.send(note); }
            let _ = io.shutdown(std::net::Shutdown::Both);
        })?;
        Ok(Self { tx, latest, failure, socket: Some(socket) })
    }

    // Consume the session, including its snapshot inbox. Dropping tx wakes
    // the IO thread, which alone owns framing and finishes any in-flight read.
    pub(super) fn release(mut self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        self.latest.lock().unwrap().release = Some(tx);
        self.socket.take();
        rx
    }

    pub fn sample(&self) -> Result<Option<Sample>, &'static str> {
        // Never display a queued ready frame after a terminal error.
        let sample = self.latest.lock().unwrap().take();
        match self.failure.try_recv() {
            Ok(note) => Err(note),
            Err(mpsc::TryRecvError::Disconnected) => Err("增强模式连接已终止。"),
            Err(mpsc::TryRecvError::Empty) => Ok(sample),
        }
    }
    pub fn send(&self, command: Command) -> bool {
        if let Command::Capture(enabled) = command {
            let mut inbox = self.latest.lock().unwrap();
            if self.tx.try_send(command).is_err() { return false; }
            inbox.wait_for(enabled);
            true
        } else {
            self.tx.try_send(command).is_ok()
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(socket) = &self.socket { let _ = socket.shutdown(std::net::Shutdown::Both); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn header_channel_reaps_an_abandoned_start_before_the_next_owner() {
        let profile = crate::profile::parse("clash", b"rules: ['MATCH,REJECT']").unwrap();
        let runtime = cn_dataplane::runtime::ProxyRuntime::from_profile(&profile).unwrap();
        let _engine = cn_dataplane::tun::UserspaceTunEngine::start(runtime.clone(), 1500,
            &tokio::runtime::Handle::current()).unwrap();
        let (mut client, mut worker) = UnixStream::pair().unwrap();
        worker.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        // Drive the actual framed worker query handler without a system adapter.
        let service = tokio::task::spawn_blocking(move || {
            for expected in [b'Q', HEADERS, HEADERS, HEADERS, HEADERS] {
                let mut command = [0];
                worker.read_exact(&mut command).unwrap();
                assert_eq!(command, [expected]);
                let done = crate::tun_service::start_query(worker.try_clone().unwrap(), runtime.clone(), command[0]);
                done.recv_timeout(Duration::from_secs(3)).unwrap().unwrap();
            }
        });
        let mut channel = HeaderChannel::default();
        let owner = Arc::new(());
        let other = Arc::new(());
        let status = channel.request(&mut client, Arc::downgrade(&owner), HeaderOp::Status).unwrap();
        assert!(status["status"] == "idle");
        let active = channel.request(&mut client, Arc::downgrade(&owner), HeaderOp::Start {
            revision: status["revision"].as_str().unwrap().to_owned(), peer: std::net::Ipv6Addr::LOCALHOST.into(),
            port: 65535, protocol: "tcp", direction: "both",
        }).unwrap();
        assert!(active["status"] == "recording");
        let denied = channel.request(&mut client, Arc::downgrade(&other), HeaderOp::Stop {
            revision: active["revision"].as_str().unwrap().to_owned(),
        }).unwrap();
        assert!(denied["status"] == "conflict");
        drop(owner);
        channel.reap(&mut client).unwrap();
        let next = channel.request(&mut client, Arc::downgrade(&other), HeaderOp::Status).unwrap();
        assert!(next["status"] == "idle" && next["revision"] != active["revision"]);
        service.await.unwrap();
    }

    #[tokio::test]
    async fn retiring_during_handshake_ignores_late_readiness_and_queued_commands() {
        use cn_dataplane::runtime::ProxyRuntime;
        use cn_dns::configured::SharedDns;
        let (config, ir) = crate::dns::Settings::default().compose("clash", crate::profile::DEFAULT).unwrap();
        let dns = SharedDns::from_config(&ir.dns).unwrap();
        let runtime = ProxyRuntime::from_profile_with_dns(&ir, dns).unwrap();
        let (client, mut worker) = UnixStream::pair().unwrap();
        worker.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let session = Session::start(client, &config, runtime.routing_mode(), vec![]).unwrap();
        worker.write_all(VERSION).unwrap();
        let mut tag = [0];
        worker.read_exact(&mut tag).unwrap();
        read_frame(&mut worker, cn_client::MAX_PROFILE_BYTES).unwrap();
        read_frame(&mut worker, SETTINGS_LIMIT).unwrap();
        assert!(session.send(Command::Capture(true)));
        let mut receipt = session.release();
        let ready = serde_json::to_vec(&runtime.snapshot_v2_typed(true)).unwrap();
        write_frame(&mut worker, &ready, SNAPSHOT_LIMIT).unwrap();
        let mut command = [0];
        worker.read_exact(&mut command).unwrap();
        assert_eq!(command, [RELEASE]);
        assert_eq!(receipt.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        write_frame(&mut worker, RELEASED, SNAPSHOT_LIMIT).unwrap();
        receipt.await.unwrap();
    }

    #[test]
    fn release_needs_a_distinct_worker_receipt_not_a_poll_error_or_eof() {
        for frame in [b"{}".as_slice(), b"!session", b"", RELEASED] {
            let (mut client, mut worker) = UnixStream::pair().unwrap();
            if !frame.is_empty() { write_frame(&mut worker, frame, SNAPSHOT_LIMIT).unwrap(); }
            worker.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(release_receipt(&mut client).is_ok(), frame == RELEASED);
            let mut command = [0];
            worker.read_exact(&mut command).unwrap();
            assert_eq!(command, [RELEASE]);
        }
    }

    #[test]
    fn framing_rejects_truncation_and_out_of_range_lengths() {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        assert!(write_frame(&mut tx, b"", 4).is_err());
        assert!(write_frame(&mut tx, b"12345", 4).is_err());
        write_frame(&mut tx, VERSION, 4).unwrap();
        assert_eq!(read_frame(&mut rx, 4).unwrap(), VERSION.as_slice());
        tx.write_all(&[0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 4, 1]).unwrap();
        drop(tx);
        assert!(read_frame(&mut rx, 4).is_err());
        assert!(read_frame(&mut rx, 4).is_err());
        assert_eq!(read_frame(&mut rx, 4).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn mode_reply_is_not_inferred_from_polling_or_lost_when_samples_coalesce() {
        let ir = crate::profile::parse("clash", crate::profile::DEFAULT).unwrap();
        let runtime = cn_dataplane::runtime::ProxyRuntime::from_profile(&ir).unwrap();
        let mut latest = None;
        publish(&mut latest, runtime.snapshot_v2_typed(true), None, None);
        assert_eq!(latest.take().unwrap().mode_reply, None);
        publish(&mut latest, runtime.snapshot_v2_typed(true), Some(RoutingMode::Global), None);
        runtime.set_routing_mode(RoutingMode::Global);
        publish(&mut latest, runtime.snapshot_v2_typed(true), None, None);
        assert_eq!(latest.take().unwrap().mode_reply, Some(false));
        publish(&mut latest, runtime.snapshot_v2_typed(true), Some(RoutingMode::Global), None);
        publish(&mut latest, runtime.snapshot_v2_typed(true), None, None);
        assert_eq!(latest.take().unwrap().mode_reply, Some(true));
    }

    #[tokio::test]
    async fn a_poll_cannot_turn_a_rejected_selection_into_a_confirmed_one() {
        let ir = crate::profile::parse("clash", crate::profile::DEFAULT).unwrap();
        let runtime = cn_dataplane::runtime::ProxyRuntime::from_profile(&ir).unwrap();
        let mut latest = None;
        let request = || Some(("Local policy".into(), "DIRECT".into()));
        publish(&mut latest, runtime.snapshot_v2_typed(true), None, request());
        runtime.select_group("Local policy", "DIRECT").unwrap();
        publish(&mut latest, runtime.snapshot_v2_typed(true), None, None);
        assert_eq!(latest.take().unwrap().selection_reply, Some(false));
        publish(&mut latest, runtime.snapshot_v2_typed(true), None, request());
        publish(&mut latest, runtime.snapshot_v2_typed(true), None, None);
        assert_eq!(latest.take().unwrap().selection_reply, Some(true));
        publish(&mut latest, runtime.snapshot_v2_typed(true), None, None);
        assert_eq!(latest.unwrap().selection_reply, None);
    }

    #[tokio::test]
    async fn stop_supersedes_an_inflight_start_and_does_not_lose_policy_replies() {
        let ir = crate::profile::parse("clash", crate::profile::DEFAULT).unwrap();
        let runtime = cn_dataplane::runtime::ProxyRuntime::from_profile(&ir).unwrap();
        let poll = || runtime.snapshot_v2_typed(true);
        let mut inbox = Inbox::default();
        inbox.wait_for(true);
        inbox.receive(poll(), None, Some(RoutingMode::Rule), None).unwrap();
        assert!(inbox.take().is_none());
        inbox.wait_for(false);
        runtime.set_private_request_capture(true);
        inbox.receive(poll(), Some(true), None, None).unwrap();
        inbox.receive(poll(), None, None, None).unwrap();
        assert!(inbox.take().is_none());
        assert!(inbox.receive(poll(), Some(false), None, None).is_err());
        runtime.set_private_request_capture(false);
        inbox.receive(poll(), Some(false), None, None).unwrap();
        inbox.receive(poll(), None, None, None).unwrap();
        let ready = inbox.take().unwrap();
        assert_eq!(ready.mode_reply, Some(true));
        assert!(!ready.snapshot.capabilities.requests);
    }

    #[test]
    fn route_refusals_name_only_known_switches() {
        for key in ["tun.auto-route", "tun.auto-detect-interface", "tun.strict-route"] {
            assert_eq!(decode(format!("!{key}").as_bytes()).err(), Some(route_note(key)));
        }
        assert!(!decode(b"!tun.private-marker").err().unwrap().contains("private-marker"));
    }

    #[test]
    fn readiness_requires_a_live_tun_snapshot_with_dns() {
        use cn_dataplane::runtime::ProxyRuntime;
        use cn_dns::configured::SharedDns;
        let ir = crate::profile::parse("clash", crate::profile::DEFAULT).unwrap();
        let dns = SharedDns::from_config(&ir.dns).unwrap();
        let runtime = ProxyRuntime::from_profile_with_dns(&ir, dns).unwrap();
        let mut sample = runtime.snapshot_v2_typed(true);
        assert!(decode(&serde_json::to_vec(&sample).unwrap()).is_ok());
        sample.takeover.dns_enabled = false;
        assert!(decode(&serde_json::to_vec(&sample).unwrap()).is_err());
        assert!(decode(&serde_json::to_vec(&runtime.snapshot_v2_typed(false)).unwrap()).is_err());
        assert!(decode(b"!network").is_err());
    }
}
