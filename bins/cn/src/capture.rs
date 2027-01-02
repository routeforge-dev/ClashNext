//! Explicitly scoped captures on the host's authenticated TUN controller.
use crate::{live_cli::{ControllerArgs, LiveClient}, parent_id, sync_cli::publish_document};
use serde_json::{json, Value};
use std::{net::IpAddr, path::PathBuf};
use zeroize::Zeroizing;

#[cfg(not(target_os = "ios"))]
#[path = "capture_ui.rs"]
pub(crate) mod ui;

#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long)]
    http_controller: String,
    #[arg(long)]
    secret: String,
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Get the current state, count and revision. No packet bytes are returned.
    Status,
    /// Authorize a single peer's fixed IP and transport headers for up to 60 s or 256 packets.
    Start {
        #[arg(long)]
        revision: String,
        #[arg(long)]
        peer: IpAddr,
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        #[arg(long, value_parser = ["udp", "tcp"])]
        protocol: String,
        #[arg(long, value_parser = ["in", "out", "both"])]
        direction: String,
    },
    /// Stop the current recording without clearing the captured headers.
    Stop { #[arg(long)] revision: String },
    /// Revoke recording and discard the current capture.
    Clear { #[arg(long)] revision: String },
    /// Write a stopped, nonempty capture to a new private file. Never dump packets on stdout.
    Export {
        #[arg(long)] revision: String,
        #[arg(long)] output: PathBuf,
    },
}

#[derive(Debug)]
pub(crate) enum Error { Denied, Unavailable, Conflict, Invalid, Unconfirmed }

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase { Idle, Recording, Stopped(&'static str) }

struct State {
    phase: Phase,
    revision: String,
    packets: u64,
}

enum Reply {
    State(State),
    Exported { output: PathBuf, bytes: Zeroizing<Vec<u8>>, packets: u64 },
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    let client = LiveClient::from_args(&ControllerArgs {
        control: None, http_controller: Some(args.http_controller), secret: Some(args.secret),
    })?;
    let directory = match &args.action {
        Action::Export { output, .. } => Some(parent_id(output).map_err(|_| "cannot identify capture directory")?),
        _ => None,
    };
    let reply = request(&client, args.action).map_err(|error| match error {
        Error::Denied => "capture requires an authenticated controller and a separate host grant",
        Error::Unavailable => "no active TUN on this controller",
        Error::Conflict => "capture state changed or export unavailable; check status",
        Error::Invalid => "invalid capture request or response",
        Error::Unconfirmed => "capture request not confirmed; check authorization and status",
    })?;
    match reply {
        Reply::Exported { output, bytes, packets } => {
            publish_document(&output, &bytes, directory.ok_or("missing capture directory")?)?;
            Ok(json!({"status":"saved","packets":packets,"bytes":bytes.len()}))
        }
        Reply::State(state) => {
            let (status, reason) = match state.phase {
                Phase::Idle => ("idle", None),
                Phase::Recording => ("recording", None),
                Phase::Stopped(reason) => ("stopped", Some(reason)),
            };
            Ok(json!({"status":status,"revision":state.revision,"packets":state.packets,"reason":reason}))
        }
    }
}

fn valid_peer(peer: IpAddr) -> bool {
    let peer = peer.to_canonical();
    !peer.is_multicast() && !peer.is_unspecified() && !matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
}

fn valid_revision(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(i, b)| {
        if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
    })
}

// The terminal worker only obtains validated data. Publication stays with the
// caller so cancellation or a stale result can never create a file by itself.
fn request(client: &LiveClient, action: Action) -> Result<Reply, Error> {
    let body = match &action {
        Action::Status => json!({"op":"status"}),
        Action::Start { revision, peer, port, protocol, direction } => {
            if !valid_peer(*peer) || *port == 0 || !matches!(protocol.as_str(), "tcp" | "udp")
                || !matches!(direction.as_str(), "in" | "out" | "both") { return Err(Error::Invalid); }
            json!({"op":"start","revision":revision,"peer":peer,"port":port,"protocol":protocol,"direction":direction})
        }
        Action::Stop { revision } => json!({"op":"stop","revision":revision}),
        Action::Clear { revision } => json!({"op":"clear","revision":revision}),
        Action::Export { revision, .. } => json!({"op":"export","revision":revision}),
    };
    if body["revision"].as_str().is_some_and(|s| !valid_revision(s)) { return Err(Error::Invalid); }
    let (code, mut reply) = client.tun_capture(&body)?;
    match code {
        200 => (),
        401 | 403 => return Err(Error::Denied),
        409 if reply["status"] == "unavailable" => return Err(Error::Unavailable),
        409 => return Err(Error::Conflict),
        _ => return Err(Error::Invalid),
    }
    let packets = reply["packets"].as_u64().filter(|n| *n <= 256).ok_or(Error::Invalid)?;
    if let Action::Export { output, .. } = action {
        if reply["status"] != "exported" || packets == 0 { return Err(Error::Invalid); }
        let Value::String(encoded) = reply["pcap_hex"].take() else { return Err(Error::Invalid) };
        let encoded = Zeroizing::new(encoded);
        if encoded.len() > 2 * (24 + 256 * (16 + 60)) { return Err(Error::Invalid); }
        let bytes = Zeroizing::new(hex::decode(encoded.as_bytes()).map_err(|_| Error::Invalid)?);
        if !valid_pcap(&bytes, packets) { return Err(Error::Invalid); }
        return Ok(Reply::Exported { output, bytes, packets });
    }
    let revision = reply["revision"].as_str().filter(|s| valid_revision(s)).ok_or(Error::Invalid)?;
    let phase = match reply["status"].as_str() {
        Some("idle") if packets == 0 && reply["reason"].is_null() => Phase::Idle,
        Some("recording") if packets < 256 && reply["reason"].is_null() => Phase::Recording,
        Some("stopped") => Phase::Stopped(match reply["reason"].as_str() {
            Some("timeout") => "timeout",
            Some("limit") if packets == 256 => "limit",
            Some("user") => "user",
            _ => return Err(Error::Invalid),
        }),
        _ => return Err(Error::Invalid),
    };
    match action {
        Action::Status => (),
        Action::Start { revision: old, .. } if phase == Phase::Recording && old != revision => (),
        Action::Stop { revision: old } if matches!(phase, Phase::Stopped(_)) && old == revision => (),
        Action::Clear { revision: old } if phase == Phase::Idle && old != revision => (),
        _ => return Err(Error::Invalid),
    }
    Ok(Reply::State(State { phase, revision: revision.into(), packets }))
}

fn valid_pcap(bytes: &[u8], count: u64) -> bool {
    if bytes.len() < 24 || bytes[..8] != [0xd4,0xc3,0xb2,0xa1,2,0,4,0] || bytes[8..16] != [0; 8]
        || bytes[16..20] != 60u32.to_le_bytes() || bytes[20..24] != 101u32.to_le_bytes() {
        return false;
    }
    let mut rest = &bytes[24..];
    for _ in 0..count {
        if rest.len() < 16 || u32::from_le_bytes(rest[4..8].try_into().unwrap()) >= 1_000_000 { return false; }
        let size = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
        let original = u32::from_le_bytes(rest[12..16].try_into().unwrap()) as usize;
        rest = &rest[16..];
        if !(28..=60).contains(&size) || size > original || size > rest.len() { return false; }
        let word = |i: usize| usize::from(u16::from_be_bytes([rest[i], rest[i + 1]]));
        let (network, protocol) = match rest[0] {
            0x45 if word(2) == original && word(6) & !0x4000 == 0 => (20, rest[9]),
            0x60..=0x6f if size >= 48 && word(4) + 40 == original => (40, rest[6]),
            _ => return false,
        };
        match (protocol, size - network) {
            (6, 20) if (20..=original - network).contains(&(usize::from(rest[network + 12] >> 4) * 4)) => (),
            (17, 8) if word(network + 4) == original - network => (),
            _ => return false,
        }
        rest = &rest[size..];
    }
    rest.is_empty()
}
