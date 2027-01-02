//! Reviewed session changes only. Settings are read-only here; editing the saved
//! DNS mode does not change the active resolver, the VPN or the probe grant.
use crate::live_cli::{ControllerArgs, LiveClient};
use cn_client::RuntimeGuard;
use serde_json::{json, Value};

#[derive(clap::Args)]
#[command(after_help = "Only forwarded traffic is protected, including DIRECT. This is not an OS firewall. Review status before a change and use its private revision once. A changed session requires another review.")]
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
    /// Inspect the live guard, resolver mode, sniffer and automatic probes. No probes are sent.
    Status,
    /// Arm the current runtime's fail-closed guard without interrupting healthy traffic.
    Arm { #[arg(long)] revision: String },
    /// Disarm an untripped guard. Recover a blocked runtime separately first.
    Disarm { #[arg(long)] revision: String },
    /// Restore forwarding after a fault but keep protection armed. Does not restore probe consent.
    Reset { #[arg(long)] revision: String },
    /// Authorize automatic groups' test URLs (possibly local or third-party) now and 300s after each round.
    Start { #[arg(long)] revision: String },
    /// Revoke automatic probes immediately, including an in-flight dial.
    Stop { #[arg(long)] revision: String },
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    let client = LiveClient::from_args(&ControllerArgs {
        control: None, http_controller: Some(args.http_controller), secret: Some(args.secret),
    })?;
    let (op, revision) = match args.action {
        Action::Status => ("status", None),
        Action::Arm { revision } => ("arm", Some(revision)),
        Action::Disarm { revision } => ("disarm", Some(revision)),
        Action::Reset { revision } => ("reset", Some(revision)),
        Action::Start { revision } => ("start", Some(revision)),
        Action::Stop { revision } => ("stop", Some(revision)),
    };
    let live = client.network_controls(op, revision.as_deref())?;
    let (armed, blocked) = match live.guard {
        RuntimeGuard::Off => (false, false),
        RuntimeGuard::Armed => (true, false),
        RuntimeGuard::Blocked => (true, true),
        RuntimeGuard::Unknown => return Err("network protection state is unconfirmed".into()),
    };
    let mut report = json!({
        "status":"ok", "revision":live.revision, "scope":"runtime",
        "kill_switch":armed, "kill_switch_tripped":blocked,
        "health_probes":live.health_probes, "sniff_enabled":live.sniff_enabled,
        "dns_enabled":live.dns_enabled, "dns_mode":live.dns_mode,
    });
    if op == "status" {
        report["saved_settings"] = client.network_settings().unwrap_or(Value::Null);
    }
    Ok(report)
}
