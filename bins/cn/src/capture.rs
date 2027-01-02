//! Explicitly scoped captures on the host's authenticated TUN controller.
use crate::{live_cli::authenticated_http_request, parent_id, sync_cli::publish_document};
use serde_json::{json, Value};
use std::{net::IpAddr, path::PathBuf};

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

pub(crate) fn run(args: Args) -> Result<Value, String> {
    let mut target = None;
    let request = match args.action {
        Action::Status => json!({"op":"status"}),
        Action::Start { revision, peer, port, protocol, direction } => {
            json!({"op":"start","revision":revision,"peer":peer,"port":port,"protocol":protocol,"direction":direction})
        }
        Action::Stop { revision } => json!({"op":"stop","revision":revision}),
        Action::Clear { revision } => json!({"op":"clear","revision":revision}),
        Action::Export { revision, output } => {
            let id = parent_id(&output).map_err(|_| "cannot identify capture directory")?;
            target = Some((output, id));
            json!({"op":"export","revision":revision})
        }
    };
    let (code, reply) = authenticated_http_request(&args.http_controller, &args.secret, "POST", "/v2/tun-capture", Some(&request))?;
    match code {
        200 => (),
        401 | 403 => return Err("capture requires an authenticated controller and a separate host grant".into()),
        409 if reply["status"] == "unavailable" => return Err("no active TUN on this controller".into()),
        409 => return Err("capture state changed or export unavailable; check status".into()),
        _ => return Err("capture request rejected".into()),
    }
    let count = reply["packets"].as_u64().filter(|n| *n <= 256).ok_or("invalid capture count")?;
    if let Some((path, id)) = target {
        if reply["status"] != "exported" || count == 0 { return Err("capture not ready".into()); }
        let bytes = zeroize::Zeroizing::new(hex::decode(reply["pcap_hex"].as_str().ok_or("missing capture")?)
            .map_err(|_| "invalid capture data")?);
        if !valid_pcap(&bytes, count) { return Err("invalid fixed-header PCAP".into()); }
        publish_document(&path, &bytes, id)?;
        return Ok(json!({"status":"saved","packets":count,"bytes":bytes.len()}));
    }
    let state = reply["status"].as_str().filter(|s| matches!(*s, "idle" | "recording" | "stopped"))
        .ok_or("invalid capture status")?;
    let revision = reply["revision"].as_str().filter(|s| s.len() == 36 && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
        .ok_or("invalid capture revision")?;
    let reason = reply["reason"].as_str().filter(|s| matches!(*s, "timeout" | "limit" | "user"));
    Ok(json!({"status":state,"revision":revision,"packets":count,"reason":reason}))
}

fn valid_pcap(bytes: &[u8], count: u64) -> bool {
    if bytes.len() < 24 || bytes[..8] != [0xd4,0xc3,0xb2,0xa1,2,0,4,0] || bytes[20..24] != 101u32.to_le_bytes() {
        return false;
    }
    let mut rest = &bytes[24..];
    for _ in 0..count {
        if rest.len() < 16 { return false; }
        let size = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
        let original = u32::from_le_bytes(rest[12..16].try_into().unwrap()) as usize;
        rest = &rest[16..];
        if !(28..=60).contains(&size) || size > original || size > rest.len() { return false; }
        let (network, protocol) = match rest[0] {
            0x45 => (20, rest[9]),
            0x60..=0x6f if size >= 48 => (40, rest[6]),
            _ => return false,
        };
        if !matches!((protocol, size - network), (6, 20) | (17, 8)) { return false; }
        rest = &rest[size..];
    }
    rest.is_empty()
}
