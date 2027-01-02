mod capture;
#[cfg(not(target_os = "ios"))]
mod certificate_ui;
#[cfg(not(target_os = "ios"))]
mod conversion_ui;
#[cfg(not(target_os = "ios"))]
mod dns_lab_ui;
mod cui;
mod doctor;
mod live_cli;
mod module;
mod network;
#[cfg(not(target_os = "ios"))]
mod network_ui;
mod path_cli;
#[cfg(not(target_os = "ios"))]
mod recipe_ui;
#[cfg(not(target_os = "ios"))]
mod source_ui;
mod rewrite_cli;
mod script;
mod selections;
mod settings;
mod sub;
mod sync_cli;
#[cfg(target_os = "linux")]
mod takeover;
mod tui;
mod update_rules;
#[cfg(windows)]
mod windows_tun;

use clap::{Parser, Subcommand, ValueEnum};
use cn_dataplane::{
    controller::{ControllerConfig, HttpControllerServer},
    runtime::ProxyRuntime,
    EngineBackend, Limits, Socks5Server,
};
use cn_dns::{
    configured::{ConfiguredDns, SharedDns},
    resolver::webpki_root_store,
};
use cn_ir::{
    clash::import_clash_yaml,
    export::export_clash_yaml,
    model::IrProfile,
    network::NetworkContext,
    singbox::{export_singbox_json, import_singbox_json},
    surge::import_surge_with_base,
};
use cn_rules::{Decision, Query, RuleCatalog, RuleTable};
use cn_sync::backend::{HttpVaultClient, LocalVaultStore, VaultSyncServer};
use rustls::{pki_types::CertificateDer, RootCertStore};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[derive(Parser)]
#[command(
    version,
    about = "Inspect and exercise ClashNext routing policies",
    before_help = "// CLASHNEXT   /   ROUTING CONSOLE",
    after_help = "// MONITOR   cn status   |   cn connections   |   cn requests   |   cn traffic\n// ROUTING   cn mode   |   cn groups   |   cn nodes   |   cn rules\n// SOURCES   cn profile   |   cn sub   |   cn sync\n// NETWORK   cn network   |   cn proxy   |   cn dns\n// EXTEND    cn module   |   cn rewrite   |   cn script   |   cn mitm\n// TOOLS     cn test   |   cn capture   |   cn doctor\n// LIVE      cn tui   |   cn cui"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Convert local node lists, update or list subscription providers.
    #[command(subcommand)]
    Sub(sub::Action),
    /// Inspect Surge `.sgmodule` / Egern modules or apply them to a profile.
    #[command(subcommand)]
    Module(module::Action),
    /// Inspect modules offline or control a locally authorized HTTP rewrite session.
    #[command(subcommand)]
    Rewrite(rewrite_cli::Action),
    /// Run an explicit local JavaScript file, offline by default.
    Script(script::Args),
    /// Inspect profile integrity, DNS, TLS, outbounds, and the running controller.
    Doctor(doctor::Args),
    /// Explain, compile, or update routing rules.
    #[command(subcommand)]
    Rules(RulesAction),
    /// Inspect or convert a static profile.
    #[command(subcommand)]
    Profile(ProfileAction),
    /// Measure HTTP/HTTPS latency and optional exit IP metadata through proxy outbounds.
    Latency(live_cli::LatencyArgs),
    /// Trace routing decisions hop-by-hop against an offline profile or live runtime.
    Trace(live_cli::TraceArgs),
    /// Probe the visible hop-by-hop route to a node entrance and classify it by ASN.
    Path(path_cli::PathArgs),
    /// Build offline IP→ASN (`CNAS`) tables for `cn path`.
    #[command(subcommand)]
    Asn(path_cli::AsnAction),
    /// Inspect live runtime status, takeover state, traffic rates, session counts, and events.
    Status(live_cli::StatusArgs),
    /// Request a takeover change in this user's Linux desktop app (not the remote controller).
    #[cfg(target_os = "linux")]
    Takeover {
        #[arg(value_enum)]
        method: takeover::Method,
    },
    /// Get or switch the live routing mode (`rule`, `global`, `direct`).
    Mode(live_cli::ModeArgs),
    /// List policy groups or switch a group's selected member on a live runtime.
    Groups(live_cli::GroupsArgs),
    /// Remove saved choices for one local subscription without opening a listener.
    ClearSelections {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        selection_id: String,
        #[arg(long, conflicts_with = "expect_revision", required_unless_present = "expect_revision")]
        review: bool,
        #[arg(long)]
        expect_revision: Option<String>,
    },
    /// List outbound nodes with 4-metric health, RTTs, failure counts, and exit observations.
    Nodes(live_cli::NodesArgs),
    /// Inspect, filter, sort, or close active connections on a live runtime.
    Connections(live_cli::ConnectionsArgs),
    /// Inspect active DNS and sniffing; manage runtime protection and automatic probes.
    Network(network::Args),
    /// Run an explicit local test, a node measurement, or a route or path check. Never captures packets.
    #[command(subcommand)]
    Test(TestAction),
    /// Capture scoped TUN headers or save a separate isolated example exchange.
    #[command(subcommand)]
    Capture(CaptureAction),
    /// Show the bounded HTTP/HTTPS request log (method, URL, User-Agent, rule, policy, status).
    Requests(live_cli::RequestsArgs),
    /// Display live upload/download rates, totals, and 60-second traffic history.
    Traffic(live_cli::TrafficArgs),
    /// Interactive fuzzy group & outbound selector (`Enter` switches and confirms, `Esc` cancels).
    #[command(
        before_help = "// CLASHNEXT   /   NODES",
        after_help = "// PICK   Tab: groups/nodes   /: filter   Ctrl+U: clear   t: probe   F2: rules   F9: convert nodes\n// APPLY  Enter: switch   Esc: cancel   F6: temporary mode   F7/F8: review mode/selection before saving\n// TOOLS  F1: capture   F10: DNS cache   F11: tests   F12: node filter"
    )]
    Cui(cui::CuiArgs),
    /// Full-screen real-time signal console (`ratatui` + `crossterm`).
    #[command(
        before_help = "// CLASHNEXT   /   LIVE",
        after_help = "// MOVE   1-6 or Tab/Shift+Tab: pages   h/l: focus   j/k: move   F9: convert nodes   q: quit\n// ROUTE  /: filter   s: sort   t: trace or probe   F6: temporary mode   F7/F8: review mode/selection before saving\n// TOOLS  F1: capture   F10: DNS cache   F11: tests   F12: node filter"
    )]
    Tui(tui::TuiArgs),
    /// Serve profile DNS, query a resolver or manage its cache.
    #[command(subcommand)]
    Dns(DnsAction),
    /// Run a local routing proxy.
    #[command(subcommand)]
    Proxy(ProxyAction),
    /// Zero-knowledge `CNS1` encrypted vault push, pull, and loopback sync server.
    #[command(subcommand)]
    Sync(SyncAction),
    /// Manage opt-in local MITM CA lifecycle (generate, inspect, revoke).
    #[command(subcommand)]
    Mitm(MitmAction),
}

#[derive(Subcommand)]
enum MitmAction {
    /// Generate a new Ed25519 MITM Root CA with owner-only private key access.
    Init {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Show MITM CA status and SHA-256 fingerprint without revealing private keys.
    Status {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Revoke the reviewed CA only. Use the SHA-256 from `mitm status`.
    Revoke {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        expect_fingerprint: String,
    },
    /// Retire one exact host from an existing local session, even under a wildcard. Read the name from stdin.
    Exclude {
        #[arg(long)] http_controller: String,
        #[arg(long)] secret: String,
        #[arg(long, required_unless_present = "expect_revision", conflicts_with = "expect_revision")]
        preview: bool,
        #[arg(long)] expect_revision: Option<String>,
    },
    /// Read a local certificate management request from stdin; return a redacted status.
    Manage {
        #[arg(long)]
        state_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    /// Explain a destination without issuing DNS queries.
    Explain(Explain),
    /// Compile a profile into a CNRB v2 or v3 rule table with a SHA-256 payload digest.
    ///
    /// PROTOCOL, URL-REGEX, USER-AGENT and SUBNET require v3, including inside
    /// logical rules. All other profiles produce v2.
    Compile(CompileRules),
    /// Verify and install a signed rule update.
    Update(update_rules::Args),
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Render the merged document to stdout. Contains credentials; use a private pipe.
    Runtime(settings::RuntimeArgs),
    /// Validate and atomically change one local setting without changing the subscription.
    Set(settings::SetArgs),
    /// Show safe candidate values and override sources for one or all settings.
    Get(settings::GetArgs),
    /// Inspect a profile and print its client contract JSON.
    Inspect {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, default_value = "clash")]
        format: String,
    },
    /// Convert a static Clash, Surge, or Sing-box profile into Clash YAML or Sing-box JSON.
    Convert(Convert),
    /// Compare two static profiles (nodes, groups, rules, and sample target route changes).
    Diff(live_cli::ProfileDiffArgs),
    /// Copy the last applied profile to a new private file without activating it.
    Recover {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Discard a pending save using both reviewed revisions. Does not switch a live session.
    Rollback {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        expected: String,
        #[arg(long)]
        expected_applied: String,
    },
    /// Show the saved and last successfully applied revisions in a private directory.
    Revisions {
        #[arg(long)]
        state_dir: PathBuf,
        /// Include changed source ranges and categories without printing raw lines.
        #[arg(long)]
        compare_source: bool,
    },
    /// Save a validated Clash copy without activating it. Create-only unless --expected is supplied.
    Save {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
        /// SHA-256 of the previously reviewed managed file.
        #[arg(long)]
        expected: Option<String>,
    },
    /// List Clash YAML field paths and input kinds without printing values.
    Fields {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Preview one Clash YAML setting as a UTF-8 byte range without writing the file.
    Patch {
        #[arg(long)]
        profile: PathBuf,
        /// Setting name, node.0.port, rule.N, rule.list, rule.insert.N, rule.delete.N or rule.move.N.
        #[arg(long)]
        field: String,
        #[arg(long, required_unless_present = "value_stdin")]
        value: Option<String>,
        /// Read the exact UTF-8 replacement from stdin, without a trailing newline.
        #[arg(long, conflicts_with = "value")]
        value_stdin: bool,
    },
    /// Print or save the annotated teaching sample profile (fictional nodes, no secrets).
    Sample {
        /// Write to this file instead of stdout; refuses to replace an existing file.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Allow replacing an existing --output file.
        #[arg(long, requires = "output")]
        force: bool,
    },
}

#[derive(Subcommand)]
enum TestAction {
    /// Run an isolated DNS A exchange without network access or packet recording.
    Dns {
        #[arg(long, value_parser = ["fake-ip", "redir-host"])]
        mode: String,
    },
    /// Test an explicitly selected node or group, optionally checking its exit.
    Latency(live_cli::LatencyArgs),
    /// Review, start, cancel or export one session's manual connectivity tests.
    Batch(live_cli::batch::Args),
    /// Explain a route against an offline profile or the current controller.
    Trace(live_cli::TraceArgs),
    /// Probe a node entrance path and classify visible hops.
    Path(path_cli::PathArgs),
}

#[derive(Subcommand)]
enum CaptureAction {
    /// Manage a scoped header capture on an explicitly authorized TUN controller.
    Live(capture::Args),
    /// Record just one isolated example, without reading any current traffic.
    Sample {
        #[arg(long, value_parser = ["fake-ip", "redir-host"])]
        mode: String,
        /// Write a new private PCAP. Existing files are never overwritten.
        #[arg(long, value_name = "NEW_FILE", required_unless_present = "capture_hex")]
        output: Option<PathBuf>,
        /// Private WinUI child protocol. Do not emit packet bytes to an interactive terminal.
        #[arg(long, hide = true, conflicts_with = "output")]
        capture_hex: bool,
    },
}

#[derive(Subcommand)]
enum DnsAction {
    /// Inspect Fake-IP usage; optionally retire bootstrap answers and pooled upstream sessions.
    Cache {
        #[arg(long)]
        http_controller: String,
        #[arg(long)]
        secret: String,
        #[arg(long)]
        clear_upstreams: bool,
    },
    /// Find the first address for a name through an explicit numeric resolver.
    Query {
        name: String,
        #[arg(long, value_name = "IP:PORT", required_unless_present = "http_controller", conflicts_with_all = ["http_controller", "secret"])]
        resolver: Option<SocketAddr>,
        /// Use the active DNS policy on an authenticated loopback controller.
        #[arg(long, requires_all = ["secret", "record_type"])]
        http_controller: Option<String>,
        #[arg(long, requires = "http_controller")]
        secret: Option<String>,
        /// Query A or AAAA, or inspect an existing Fake-IP mapping with reverse.
        #[arg(long = "type", value_parser = ["A", "AAAA", "a", "aaaa", "reverse"])]
        record_type: Option<String>,
    },
    /// Serve profile-defined DNS over UDP and TCP on loopback until interrupted.
    Serve {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        settings_file: Option<PathBuf>,
        #[arg(long)]
        global_settings_file: Option<PathBuf>,
        /// Optional additional DER root CA certificate for encrypted DNS.
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ProxyAction {
    /// Serve profile-defined Mixed (SOCKS5 + HTTP CONNECT + HTTP) routing on loopback.
    Serve(Proxy),
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Clash,
    Surge,
    Singbox,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Clash,
    Singbox,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliEngine {
    #[default]
    #[value(name = "rust-native")]
    RustNative,
    #[cfg(feature = "direct_edition")]
    #[value(name = "mihomo")]
    Mihomo,
    #[cfg(feature = "direct_edition")]
    #[value(name = "sing-box")]
    SingBox,
    #[cfg(feature = "direct_edition")]
    #[value(name = "xray")]
    Xray,
}

impl From<CliEngine> for EngineBackend {
    fn from(value: CliEngine) -> Self {
        match value {
            CliEngine::RustNative => Self::RustNative,
            #[cfg(feature = "direct_edition")]
            CliEngine::Mihomo => Self::Mihomo,
            #[cfg(feature = "direct_edition")]
            CliEngine::SingBox => Self::SingBox,
            #[cfg(feature = "direct_edition")]
            CliEngine::Xray => Self::Xray,
        }
    }
}

#[derive(clap::Args)]
struct Explain {
    #[arg(long)]
    state_dir: Option<PathBuf>,
    destination: String,
    #[arg(long, required_unless_present = "cnrb", conflicts_with = "cnrb")]
    profile: Option<PathBuf>,
    /// Verify and evaluate a memory-mapped CNRB rule table (v1 through v3).
    #[arg(long, conflicts_with = "profile")]
    cnrb: Option<PathBuf>,
    #[arg(long, default_value = "clash")]
    format: String,
    #[arg(long)]
    ip: Option<IpAddr>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    src_ip: Option<IpAddr>,
    #[arg(long)]
    in_port: Option<u16>,
    #[arg(long)]
    asn: Option<u32>,
    #[arg(long)]
    process: Option<String>,
    #[arg(long)]
    network: Option<String>,
    /// Host network as JSON (`{"ssid":..,"bssid":..,"router":..,"kind":"wifi|wired|cellular"}`)
    /// for `SUBNET` rules. Unknown when omitted: `SUBNET` rules never match.
    #[arg(long, env = "CN_NETWORK_CONTEXT", value_parser = parse_network_context)]
    network_context: Option<NetworkContext>,
    /// Optional base directory for local `rule-providers` files.
    #[arg(long, value_name = "DIR", conflicts_with = "cnrb")]
    rule_set_dir: Option<PathBuf>,
    /// Optional GeoIP CIDR dataset (`.json` or `.yaml`).
    #[arg(long, value_name = "FILE", conflicts_with = "cnrb")]
    geoip: Option<PathBuf>,
    /// Optional Geosite domain dataset (`.json` or `.yaml`).
    #[arg(long, value_name = "FILE", conflicts_with = "cnrb")]
    geosite: Option<PathBuf>,
}

#[derive(clap::Args)]
struct CompileRules {
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    #[arg(long)]
    output: PathBuf,
    /// Optional base directory for local `rule-providers` files.
    #[arg(long, value_name = "DIR")]
    rule_set_dir: Option<PathBuf>,
    /// Optional GeoIP CIDR dataset (`.json` or `.yaml`).
    #[arg(long, value_name = "FILE")]
    geoip: Option<PathBuf>,
    /// Optional Geosite domain dataset (`.json` or `.yaml`).
    #[arg(long, value_name = "FILE")]
    geosite: Option<PathBuf>,
}

#[derive(clap::Args)]
struct Convert {
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    from: Format,
    #[arg(long, value_enum)]
    to: OutputFormat,
    /// Create a new private file; without --preview or --output prints a private document.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Check a standalone profile for semantic loss without outputting its contents.
    #[arg(long, conflicts_with_all = ["output", "state_dir", "expect_revision"])]
    preview: bool,
    /// Export the exact reviewed standalone profile, never replacing an existing file.
    #[arg(long, requires = "output", conflicts_with = "state_dir")]
    expect_revision: Option<String>,
}

#[derive(clap::Args)]
struct Proxy {
    /// Shared preferences below the subscription-specific --settings-file.
    #[arg(long)]
    global_settings_file: Option<PathBuf>,
    /// Private JSON overrides, applied after subscription loading and on every reload.
    #[arg(long)]
    settings_file: Option<PathBuf>,
    /// Start the reviewed profile.yaml from a private --state-dir and checkpoint after binding.
    #[arg(long, requires = "state_dir", conflicts_with_all = ["refresh_providers", "cnrb", "rule_state_dir"])]
    managed_revision: Option<String>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Persist daily traffic aggregates in an existing, absolute, private directory (off by default).
    #[arg(long, value_name = "DIR")]
    traffic_history_dir: Option<PathBuf>,
    /// Refresh due subscriptions and reload the profile in the background.
    #[arg(long,conflicts_with_all=["cnrb","rule_state_dir"])]
    refresh_providers: bool,
    #[arg(long)]
    profile: PathBuf,
    #[arg(long, value_enum, default_value = "clash")]
    format: Format,
    /// Optional memory-mapped `CNRB` binary rule blob overriding `profile.rules`.
    #[arg(long)]
    cnrb: Option<PathBuf>,
    /// Follow committed signed CNRB updates in this app-private rules update state directory.
    #[arg(long, conflicts_with = "cnrb")]
    rule_state_dir: Option<PathBuf>,
    /// Optional base directory for local `rule-providers` files when compiling `profile.rules`.
    #[arg(long, value_name = "DIR")]
    rule_set_dir: Option<PathBuf>,
    /// Optional GeoIP CIDR dataset (`.json` or `.yaml`) when compiling `profile.rules`.
    #[arg(long, value_name = "FILE")]
    geoip: Option<PathBuf>,
    /// Optional Geosite domain dataset (`.json` or `.yaml`) when compiling `profile.rules`.
    #[arg(long, value_name = "FILE")]
    geosite: Option<PathBuf>,
    /// Loopback bind address; defaults to 127.0.0.1:<mixed-port>.
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// Optional loopback JSON-line control socket (`stats`, `select`, `set_mode`, `reload`).
    #[arg(long)]
    control: Option<SocketAddr>,
    /// Optional loopback Clash-compatible HTTP REST controller (`/version`, `/proxies`, `/rules`, `/traffic`, `/configs`).
    #[arg(long)]
    http_controller: Option<SocketAddr>,
    /// Optional Bearer secret for `--http-controller` (inherits `secret` from profile when omitted).
    #[arg(long)]
    controller_secret: Option<String>,
    /// Allow authenticated HTTP clients to persist mode using the host settings file.
    #[arg(long, requires_all = ["controller_secret", "http_controller", "settings_file"])]
    persist_mode: bool,
    /// Stable local subscription identifier for restoring and saving manual groups.
    #[arg(long, requires_all = ["state_dir", "controller_secret", "http_controller"])]
    selection_id: Option<String>,
    /// Forget saved selections for this subscription before starting.
    #[arg(long, requires = "selection_id")]
    clear_selections: bool,
    /// Also bind the profile's loopback DNS listener and share its Fake-IP/split-DNS state with the proxy.
    #[arg(long)]
    enable_dns: bool,
    /// Enable bounded non-destructive TLS ClientHello SNI and HTTP Host sniffing on raw-IP connections.
    #[arg(long)]
    sniff: bool,
    /// Arm this runtime's Kill Switch. A fault trip blocks its traffic (including DIRECT) until reset or disarmed. Not a system firewall.
    #[arg(long)]
    kill_switch: bool,
    /// Restrict `DIRECT` routes and bootstrap DNS fallback to loopback addresses for deterministic sandboxing.
    #[arg(long)]
    sandbox_loopback: bool,
    /// Directory containing an initialized MITM CA (`cn mitm init`); default off.
    #[arg(long, requires = "mitm_hosts")]
    mitm_ca_dir: Option<PathBuf>,
    /// Authorized MITM hostname or `*.suffix` pattern (repeatable, never bare `*`).
    #[arg(long = "mitm-host", requires = "mitm_ca_dir")]
    mitm_hosts: Vec<String>,
    /// Supervised Wintun session. Requires a job-bound host on stdin.
    #[cfg(windows)]
    #[arg(long, hide = true, requires = "http_controller", conflicts_with_all = ["enable_dns", "refresh_providers"])]
    windows_tun_egress: Option<u32>,
    /// The Windows desktop owns this pipe. Wintun has its own command protocol.
    #[cfg(windows)]
    #[arg(long, hide = true, requires_all = ["private_request_control", "traffic_history_dir"], conflicts_with = "windows_tun_egress")]
    exit_on_stdin_close: bool,
    /// Run a local script for the first cleartext HTTP request to a loopback IP.
    #[arg(long, requires = "sandbox_loopback")]
    http_request_script: Option<PathBuf>,
    /// Run an offline script for the first cleartext HTTP response from a loopback IP.
    #[arg(long, requires = "sandbox_loopback")]
    http_response_script: Option<PathBuf>,
    /// Add a local rejection rule before dialing a cleartext HTTP loopback target.
    #[arg(long, requires = "sandbox_loopback")]
    http_rule_script: Option<PathBuf>,
    /// Apply cleartext HTTP/1.x URL/header/body rewrites and Map Local from module files (later wins).
    #[arg(long = "rewrite-module", value_name = "FILE")]
    rewrite_modules: Vec<PathBuf>,
    /// Allow authenticated pause/resume of the locally supplied HTTP plan for this session only.
    #[arg(long, requires_all = ["controller_secret", "http_controller"], conflicts_with = "mitm_ca_dir")]
    allow_rewrite_control: bool,
    /// Start with request observation off. Permit authenticated, metadata-only session capture.
    #[arg(long, requires_all = ["controller_secret", "http_controller"], conflicts_with = "control")]
    private_request_control: bool,
    /// Allow authenticated TUN header capture requests. Does not start recording.
    #[arg(long, requires_all = ["controller_secret", "http_controller"], conflicts_with = "control")]
    allow_tun_capture: bool,
    /// Allow authenticated guard, manual test and automatic-group probe decisions for this session only.
    #[arg(long, requires_all = ["controller_secret", "http_controller"],
          conflicts_with_all = ["control", "health_check_interval_secs", "health_check_url"])]
    allow_network_control: bool,
    /// Use this private module collection for one reviewed local HTTP session.
    #[arg(long, requires = "rewrite_library_revision", conflicts_with_all = ["rewrite_modules", "map_local_dir", "mitm_ca_dir", "refresh_providers"])]
    rewrite_library_dir: Option<PathBuf>,
    /// Exact revision of the reviewed module list for the original Clash profile.
    #[arg(long, requires = "rewrite_library_dir")]
    rewrite_library_revision: Option<String>,
    /// Base directory for file-backed Map Local entries; required when any module uses `file=`.
    #[arg(long, value_name = "DIR")]
    map_local_dir: Option<PathBuf>,
    /// Host network as JSON (`{"ssid":..,"bssid":..,"router":..,"kind":"wifi|wired|cellular"}`)
    /// for `SUBNET` rules and `ssid`/`subnet` groups. Unknown when omitted: `SUBNET`
    /// rules never match and network groups use their `default` policy.
    #[arg(long, env = "CN_NETWORK_CONTEXT", value_parser = parse_network_context)]
    network_context: Option<NetworkContext>,
    /// Explicitly probe this trusted profile's automatic groups until stop or successful reload.
    #[arg(long, conflicts_with_all = ["health_check_interval_secs", "health_check_url"])]
    session_health_probes: bool,
    /// Optional periodic background health-check interval in seconds (`0` disables periodic probing).
    #[arg(long, default_value_t = 0)]
    health_check_interval_secs: u64,
    /// Optional override URL for periodic background health checks.
    #[arg(long)]
    health_check_url: Option<String>,
    /// Optional additional DER root CA certificate for `tls://` / `https://` upstreams.
    #[arg(long)]
    tls_ca_cert: Option<PathBuf>,
    /// Offline CNAS IP→ASN table (`cn asn build`) used by the `path` control op.
    #[arg(long, value_name = "FILE")]
    asn_table: Option<PathBuf>,
    /// Outbound execution backend.
    #[arg(long, value_enum, default_value_t = CliEngine::RustNative)]
    engine: CliEngine,
    /// Path to a trusted external engine executable when `--engine` is not `rust-native`.
    #[cfg(feature = "direct_edition")]
    #[arg(long, value_name = "EXECUTABLE", conflicts_with = "tail_control")]
    engine_bin: Option<PathBuf>,
    /// Absolute path to a trusted TS2021 control helper. Rust forwards through direct peer endpoints.
    #[cfg(feature = "direct_edition")]
    #[arg(long, conflicts_with = "engine_bin")]
    tail_control: Option<PathBuf>,
}
#[derive(Subcommand)]
enum SyncAction {
    /// Preview or confirm a separate encrypted snapshot of selected preferences.
    Preferences(settings::preferences::Args),
    /// Create a portable CNS1 profile backup or restore it to a new plaintext file.
    #[command(subcommand)]
    File(sync_cli::Document),
    /// Sync a Clash YAML profile to a user-owned WebDAV object.
    #[command(subcommand)]
    Webdav(sync_cli::Command<sync_cli::Webdav>),
    /// Sync a Clash YAML profile to S3 or compatible storage.
    #[command(subcommand)]
    S3(sync_cli::Command<sync_cli::S3>),
    /// Encrypt a local file into a `CNS1` vault and push to a local path or `https://` endpoint.
    Push {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        password_file: PathBuf,
        #[arg(long)]
        bearer_token: Option<String>,
        #[arg(long)]
        if_match: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
    },
    /// Pull and authenticate a `CNS1` vault from a local path or `https://` endpoint and write plaintext.
    Pull {
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        password_file: PathBuf,
        #[arg(long)]
        bearer_token: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
    },
    /// Serve a loopback zero-knowledge `CNS1` vault endpoint backed by an atomic local file store.
    Serve {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        bearer_token: Option<String>,
    },
}

fn bind_traffic_history(runtime: &ProxyRuntime, dir: &Path) -> io::Result<()> {
    if !dir.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use std::path::{Component, Prefix};
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        // Do not even stat a UNC path supplied as private local application storage.
        if !matches!(dir.components().next(), Some(Component::Prefix(p))
            if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
            || fs::symlink_metadata(dir)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    runtime.enable_traffic_history(dir)
}

fn profile_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

// A canonical path alone survives replacement of the directory at that path.
// Bind the parent, not the leaf: first imports and new backups have no leaf yet.
fn parent_id(path: &Path) -> io::Result<[u64; 2]> {
    let dir = profile_dir(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(dir)?;
        if !meta.is_dir() { return Err(io::ErrorKind::InvalidInput.into()); }
        Ok([meta.dev(), meta.ino()])
    }
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
            FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES};
        let handle = File::options().access_mode(FILE_READ_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(dir)?;
        let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        // SAFETY: handle remains open for the synchronous call. Success fills all fields.
        let info = unsafe {
            if GetFileInformationByHandle(handle.as_raw_handle(), info.as_mut_ptr()) == 0 {
                return Err(io::Error::last_os_error());
            }
            info.assume_init()
        };
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 { return Err(io::ErrorKind::InvalidInput.into()); }
        Ok([u64::from(info.dwVolumeSerialNumber), (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow)])
    }
    #[cfg(not(any(unix, windows)))]
    Err(io::ErrorKind::Unsupported.into())
}

fn load_ir(format: Format, text: &str, path: &Path) -> Result<IrProfile, String> {
    load_cached(format, text, path, profile_dir(path))
}

fn load_cached(format: Format, text: &str, path: &Path, state: &Path) -> Result<IrProfile, String> {
    match format {
        Format::Clash => cn_ir::clash::import_clash_cached(text, state),
        Format::Surge => {
            cn_ir::surge::import_surge_cached(text, Some(profile_dir(path)), Some(state))
                .map(|(ir, _)| ir)
        }
        Format::Singbox => import_singbox_json(text),
    }
    .map_err(|e| e.to_string())
}

fn load_root_store_and_der(
    ca_der_path: Option<&Path>,
) -> Result<(RootCertStore, Option<Vec<u8>>), String> {
    let mut roots = webpki_root_store();
    let mut raw_der = None;
    if let Some(path) = ca_der_path {
        let bytes = fs::read(path).map_err(|_| "cannot read TLS CA certificate".to_string())?;
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err("invalid TLS CA certificate size".into());
        }
        roots
            .add(CertificateDer::from(bytes.clone()))
            .map_err(|_| "invalid DER TLS CA certificate".to_string())?;
        raw_der = Some(bytes);
    }
    Ok((roots, raw_der))
}

fn load_root_store(ca_der_path: Option<&Path>) -> Result<RootCertStore, String> {
    load_root_store_and_der(ca_der_path).map(|(roots, _)| roots)
}

fn parse_network_context(raw: &str) -> Result<NetworkContext, String> {
    NetworkContext::from_json(raw).map_err(|_| {
        "expected network context JSON with optional ssid, bssid, router and kind".to_string()
    })
}

fn rule_query(args: &Explain) -> Result<Query<'_>, String> {
    let literal = args.destination.parse::<IpAddr>().ok();
    if literal.is_some() && args.ip.is_some() && literal != args.ip {
        return Err("conflicting destination addresses".into());
    }
    Ok(Query {
        domain: literal.is_none().then_some(args.destination.as_str()),
        destination: literal.or(args.ip),
        dst_port: args.port,
        src_ip: args.src_ip,
        in_port: args.in_port,
        asn: args.asn,
        process_name: args.process.as_deref(),
        network: args.network.as_deref(),
        network_context: args.network_context.as_ref(),
        ..Query::default()
    })
}

fn explain_table(q: &Query<'_>, table: &RuleTable) -> Value {
    match table.evaluate(q) {
        Decision::Matched {
            index,
            kind,
            target,
        } => {
            let mut value =
                json!({"status":"matched","rule_index":index,"kind":kind,"target":target});
            let steps = table.explain_sub_rules(index, q);
            if !steps.is_empty() {
                value["sub_rules"] = json!(steps);
            }
            value
        }
        Decision::NeedsAddress { index } => json!({"status":"needs_address","rule_index":index}),
        Decision::NoMatch => json!({"status":"no_match"}),
    }
}

const MAX_PROFILE_BYTES: u64 = cn_client::MAX_PROFILE_BYTES as u64;

// Keep one extra byte so the shared contract can classify oversized input.
fn profile_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "cannot open profile")?;
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read profile")?;
    Ok(bytes)
}

fn read_edit_source(path: &Path) -> Result<String, String> {
    let mut source = String::new();
    File::open(path)
        .map_err(|_| "cannot open profile")?
        .take(cn_ir::edit::EDIT_LIMIT as u64 + 1)
        .read_to_string(&mut source)
        .map_err(|_| "cannot read UTF-8 profile")?;
    Ok(source)
}

fn read_profile(path: &Path) -> Result<String, String> {
    let bytes = profile_bytes(path)?;
    if bytes.len() as u64 > MAX_PROFILE_BYTES {
        return Err("profile exceeds 8 MiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "profile is not UTF-8".into())
}

fn parse_routing_mode(raw: &str) -> Option<cn_ir::model::RoutingMode> {
    if raw.eq_ignore_ascii_case("rule") {
        Some(cn_ir::model::RoutingMode::Rule)
    } else if raw.eq_ignore_ascii_case("global") {
        Some(cn_ir::model::RoutingMode::Global)
    } else if raw.eq_ignore_ascii_case("direct") {
        Some(cn_ir::model::RoutingMode::Direct)
    } else {
        None
    }
}

async fn handle_control_client(
    stream: TcpStream,
    runtime: Arc<ProxyRuntime>,
    profile_path: PathBuf,
    state: PathBuf,
    format: Format,
    settings: cn_client::runtime_config::SettingsFiles,
) {
    let _ = timeout(Duration::from_secs(35), async move {
        let (reader, mut writer) = stream.into_split();
        let mut bounded = BufReader::new(reader.take(64 * 1024));
        let mut line = String::new();
        if bounded.read_line(&mut line).await.ok().unwrap_or(0) == 0 {
            return;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(cmd) => match cmd.get("op").and_then(Value::as_str) {
                Some("diagnostics") => doctor::live(&runtime),
                Some("stats") => json!({
                    "ok": true,
                    "mode": runtime.routing_mode(),
                    "engine": runtime.engine_backend(),
                    "stats": runtime.snapshot(),
                }),
                Some("set_mode") => {
                    match cmd
                        .get("mode")
                        .and_then(Value::as_str)
                        .and_then(parse_routing_mode)
                    {
                        Some(mode) => {
                            runtime.set_routing_mode(mode);
                            json!({"ok": true, "mode": runtime.routing_mode()})
                        }
                        None => json!({"ok": false, "error": "invalid routing mode"}),
                    }
                }
                Some("select") => {
                    let group = cmd.get("group").and_then(Value::as_str);
                    let member = cmd.get("member").and_then(Value::as_str);
                    match (group, member) {
                        (Some(g), Some(m)) => match runtime.select_group(g, m) {
                            Ok(()) => json!({"ok": true}),
                            Err(e) => json!({"ok": false, "error": e.to_string()}),
                        },
                        _ => {
                            json!({"ok": false, "error": "select requires string group and member"})
                        }
                    }
                }
                Some("reload") => {
                    let outcome = settings::load(format, &profile_path, &state, &settings)
                        .and_then(|ir| runtime.reload_profile(&ir).map_err(|e| e.to_string()));
                    match outcome {
                        Ok(()) => json!({"ok": true}),
                        Err(e) => json!({"ok": false, "error": e}),
                    }
                }
                Some("snapshot") => runtime.snapshot_v2(false),
                Some("path") => match cmd.get("node").and_then(Value::as_str) {
                    Some(node) => match runtime.probe_node_path(node).await {
                        Ok(path) => json!({"ok": true, "node": node, "path": path}),
                        Err(e) => json!({"ok": false, "error": e.to_string()}),
                    },
                    None => json!({"ok": false, "error": "path requires string node"}),
                },
                Some("trace") => {
                    let target = cmd.get("target").and_then(Value::as_str).unwrap_or("");
                    let ip_res = match cmd.get("ip") {
                        None | Some(Value::Null) => Ok(None),
                        Some(Value::String(s)) if s.is_empty() => Ok(None),
                        Some(Value::String(s)) => s.parse::<IpAddr>().map(Some).map_err(|_| ()),
                        _ => Err(()),
                    };
                    let port_res = match cmd.get("port") {
                        None | Some(Value::Null) => Ok(None),
                        Some(v) => v
                            .as_u64()
                            .and_then(|n| u16::try_from(n).ok())
                            .filter(|&p| p > 0)
                            .map(Some)
                            .ok_or(()),
                    };
                    let id_res = match cmd.get("id") {
                        None | Some(Value::Null) => Ok(None),
                        Some(v) => v.as_u64().map(Some).ok_or(()),
                    };
                    match (ip_res, port_res, id_res) {
                        (Ok(ip), Ok(port), Ok(conn_id)) => runtime.trace_live(
                            target,
                            ip,
                            port,
                            cmd.get("network").and_then(Value::as_str),
                            cmd.get("process").and_then(Value::as_str),
                            conn_id,
                        ),
                        _ => json!({
                            "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                            "origin": "live_runtime",
                            "status": "error",
                            "error": { "category": "invalid_query" }
                        }),
                    }
                }
                Some("probe") => {
                    let target = cmd
                        .get("target")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty());
                    let url = cmd
                        .get("url")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("https://www.gstatic.com/generate_204");
                    let exit_url = cmd
                        .get("exit_url")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty());
                    let timeout_ms = cmd
                        .get("timeout_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(5_000)
                        .clamp(50, 30_000);
                    runtime
                        .probe_targets_v2(target, url, exit_url, Duration::from_millis(timeout_ms))
                        .await
                }
                Some("connections") => {
                    let win = runtime.refresh_traffic_rates();
                    let snap = runtime.snapshot();
                    json!({
                        "ok": true,
                        "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                        "origin": "live_runtime",
                        "up_bps": win.up_bps,
                        "down_bps": win.down_bps,
                        "bytes_uploaded": snap.bytes_uploaded,
                        "bytes_downloaded": snap.bytes_downloaded,
                        "active_connections": snap.active_connections,
                        "connections": runtime.active_connections(),
                    })
                }
                Some("close_connection") => {
                    if cmd.get("all").and_then(Value::as_bool) == Some(true) {
                        let closed = runtime.close_all_connections();
                        json!({ "ok": true, "closed": closed })
                    } else {
                        let id_opt = cmd.get("id").and_then(Value::as_u64).or_else(|| {
                            cmd.get("id")
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse::<u64>().ok())
                        });
                        match id_opt {
                            Some(id) => json!({ "ok": runtime.close_connection(id), "id": id }),
                            None => json!({
                                "ok": false,
                                "error": "close_connection requires numeric id or all: true"
                            }),
                        }
                    }
                }
                _ => json!({"ok": false, "error": "unsupported control op"}),
            },
            Err(_) => json!({"ok": false, "error": "invalid control JSON"}),
        };
        let mut payload = response.to_string();
        payload.push('\n');
        let _ = writer.write_all(payload.as_bytes()).await;
        let _ = writer.shutdown().await;
    })
    .await;
}

async fn serve_control(
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    profile_path: PathBuf,
    state: PathBuf,
    format: Format,
    settings: cn_client::runtime_config::SettingsFiles,
) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        tokio::spawn(handle_control_client(
            stream,
            Arc::clone(&runtime),
            profile_path.clone(),
            state.clone(),
            format,
            settings.clone(),
        ));
    }
}

fn run() -> Result<Option<Value>, String> {
    match Cli::parse().command {
        Command::Sub(action) => sub::run(action).map(Some),
        Command::Module(action) => module::run(action),
        Command::Rewrite(action) => rewrite_cli::run(action).map(Some),
        Command::Script(args) => script::run(args),
        Command::Doctor(args) => doctor::run(args).map(Some),
        Command::Rules(RulesAction::Update(args)) => update_rules::run(args).map(Some),
        Command::Rules(RulesAction::Explain(args)) => {
            let query = rule_query(&args)?;
            if let Some(cnrb_path) = &args.cnrb {
                let table = RuleTable::mmap_cnrb(cnrb_path, true).map_err(|e| e.to_string())?;
                Ok(Some(explain_table(&query, &table)))
            } else {
                let profile_path = args.profile.as_deref().ok_or("missing --profile")?;
                Ok(Some(cn_client::inspect_cached(
                    &args.format,
                    &profile_bytes(profile_path)?,
                    Some(&query),
                    args.rule_set_dir.as_deref(),
                    args.geoip.as_deref(),
                    args.geosite.as_deref(),
                    (
                        Some(profile_dir(profile_path)),
                        Some(
                            args.state_dir
                                .as_deref()
                                .unwrap_or(profile_dir(profile_path)),
                        ),
                    ),
                )))
            }
        }
        Command::Rules(RulesAction::Compile(args)) => {
            let p = load_cached(
                args.format,
                &read_profile(&args.profile)?,
                &args.profile,
                args.state_dir
                    .as_deref()
                    .unwrap_or(profile_dir(&args.profile)),
            )?;
            if p.mode != cn_ir::model::RoutingMode::Rule {
                return Err("rules compile requires rule mode".into());
            }
            let catalog = RuleCatalog::from_profile(
                &p,
                args.rule_set_dir.as_deref().or_else(|| {
                    matches!(args.format, Format::Surge).then(|| profile_dir(&args.profile))
                }),
                args.geoip.as_deref(),
                args.geosite.as_deref(),
            )
            .map_err(|e| e.to_string())?;
            let table = RuleTable::compile_profile(&p, &catalog).map_err(|e| e.to_string())?;
            let bytes = table.as_cnrb_bytes();
            fs::write(&args.output, bytes).map_err(|_| "cannot write CNRB output file")?;
            let hdr = table.header();
            Ok(Some(json!({
                "rule_count": hdr.rule_count,
                "payload_bytes": hdr.payload_len,
                "total_bytes": bytes.len(),
                "sha256": hdr.sha256_hex(),
            })))
        }
        Command::Profile(ProfileAction::Runtime(args)) => settings::render(args).map(Some),
        Command::Profile(ProfileAction::Set(args)) => settings::set(args).map(Some),
        Command::Profile(ProfileAction::Get(args)) => settings::get(args).map(Some),
        Command::Profile(ProfileAction::Inspect {
            profile,
            format,
            state_dir,
        }) => Ok(Some(cn_client::inspect_cached(
            &format,
            &profile_bytes(&profile)?,
            None,
            None,
            None,
            None,
            (
                Some(profile_dir(&profile)),
                Some(state_dir.as_deref().unwrap_or(profile_dir(&profile))),
            ),
        ))),
        Command::Profile(ProfileAction::Sample { output, force }) => {
            let sample = cn_client::sample_profile();
            match output {
                Some(path) => {
                    let mut options = fs::OpenOptions::new();
                    options.write(true);
                    if force {
                        options.create(true).truncate(true);
                    } else {
                        options.create_new(true);
                    }
                    let mut file = options.open(&path).map_err(|e| {
                        if e.kind() == io::ErrorKind::AlreadyExists {
                            "output exists; pass --force to replace it".to_string()
                        } else {
                            "cannot write sample profile".to_string()
                        }
                    })?;
                    file.write_all(sample.as_bytes())
                        .map_err(|_| "cannot write sample profile".to_string())?;
                    Ok(Some(json!({
                        "name": cn_client::SAMPLE_PROFILE_NAME,
                        "bytes": sample.len(),
                    })))
                }
                None => {
                    let mut stdout = io::stdout().lock();
                    stdout
                        .write_all(sample.as_bytes())
                        .map_err(|e| e.to_string())?;
                    stdout.flush().map_err(|e| e.to_string())?;
                    Ok(None)
                }
            }
        }
        Command::Profile(ProfileAction::Convert(args)) => {
            if args.preview || args.expect_revision.is_some() {
                let bytes = sync_cli::read_document(&args.profile, cn_client::MAX_PROFILE_BYTES as u64)?;
                let from = match args.from { Format::Surge => "surge", Format::Singbox => "singbox", Format::Clash => "clash" };
                let to = match args.to { OutputFormat::Clash => "clash", OutputFormat::Singbox => "singbox" };
                let mut result = cn_client::profile_conversion::convert(from, to, &bytes, args.expect_revision.as_deref());
                if args.preview && result["status"] == "preview" { return Ok(Some(result)); }
                if result["status"] == "conflict" { return Err("profile review changed; preview again".into()); }
                if result["status"] != "rendered" {
                    return Err(format!("profile cannot be converted without loss: {}", result["category"].as_str().unwrap_or("source")));
                }
                let path = args.output.as_deref().ok_or("choose a new private file")?;
                let Value::String(data) = result["document"].take() else { return Err("missing reviewed profile".into()) };
                let data = zeroize::Zeroizing::new(data);
                sync_cli::publish_document(path, data.as_bytes(), parent_id(path).map_err(|_| "cannot identify output directory")?)?;
                return Ok(Some(json!({"status":"saved", "nodes":result["nodes"],"groups":result["groups"],
                    "rules":result["rules"], "bytes":data.len()})));
            }
            let ir = load_cached(
                args.from,
                &read_profile(&args.profile)?,
                &args.profile,
                args.state_dir
                    .as_deref()
                    .unwrap_or(profile_dir(&args.profile)),
            )?;
            let rendered = match args.to {
                OutputFormat::Clash => export_clash_yaml(&ir).map_err(|e| e.to_string())?,
                OutputFormat::Singbox => export_singbox_json(&ir).map_err(|e| e.to_string())?,
            };
            if let Some(output_path) = &args.output {
                sync_cli::publish_document(output_path, rendered.as_bytes(),
                    parent_id(output_path).map_err(|_| "cannot identify output directory")?)?;
                Ok(Some(json!({
                    "nodes": ir.nodes.len(),
                    "groups": ir.groups.len(),
                    "rules": ir.rules.len(),
                    "bytes": rendered.len(),
                })))
            } else {
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(rendered.as_bytes())
                    .map_err(|e| e.to_string())?;
                if !rendered.ends_with('\n') {
                    stdout.write_all(b"\n").map_err(|e| e.to_string())?;
                }
                stdout.flush().map_err(|e| e.to_string())?;
                Ok(None)
            }
        }
        Command::Profile(ProfileAction::Diff(args)) => live_cli::run_profile_diff(args),
        Command::Profile(ProfileAction::Recover { state_dir }) => {
            let store = cn_client::profile_store::ProfileStore::open(&state_dir)
                .map_err(|e| format!("profile store: {e:?}"))?;
            let (path, revision) = store.recover_copy()
                .map_err(|e| format!("profile recovery: {e:?}"))?;
            Ok(Some(json!({
                "status": "recovered_copy",
                "revision": revision,
                "file": path.file_name().and_then(|name| name.to_str()),
            })))
        }
        Command::Profile(ProfileAction::Rollback { state_dir, expected, expected_applied }) => {
            let store = cn_client::profile_store::ProfileStore::open(&state_dir)
                .map_err(|e| format!("profile store: {e:?}"))?;
            let revision = store.rollback(&expected, &expected_applied)
                .map_err(|e| format!("profile rollback: {e:?}"))?;
            Ok(Some(json!({"status":"rolled_back", "revision":revision, "applied":false})))
        }
        Command::Profile(ProfileAction::Revisions { state_dir, compare_source }) => {
            let store = cn_client::profile_store::ProfileStore::open(&state_dir)
                .map_err(|e| format!("profile store: {e:?}"))?;
            if compare_source {
                let review = store.review_sources().map_err(|e| format!("profile review: {e:?}"))?;
                return Ok(Some(json!(review)));
            }
            let (saved, applied) = store.revisions().map_err(|e| format!("profile revisions: {e:?}"))?;
            Ok(Some(json!({"saved": saved, "last_applied": applied})))
        }
        Command::Profile(ProfileAction::Save { profile, state_dir, expected }) => {
            let store = cn_client::profile_store::ProfileStore::open(&state_dir)
                .map_err(|e| format!("profile store: {e:?}"))?;
            let bytes = profile_bytes(&profile)?;
            let revision = store.save(expected.as_deref(), &bytes)
                .map_err(|e| format!("profile save: {e:?}"))?;
            Ok(Some(json!({"status":"saved", "revision":revision})))
        }
        Command::Profile(ProfileAction::Fields { profile, offset }) => {
            let page = cn_ir::edit::clash_fields(&read_edit_source(&profile)?, offset)
                .map_err(|err| format!("cannot list settings: {err:?}"))?;
            serde_json::to_value(page).map(Some).map_err(|e| e.to_string())
        }
        Command::Profile(ProfileAction::Patch { profile, field, value, value_stdin }) => {
            let source = read_edit_source(&profile)?;
            let value = if value_stdin {
                let mut replacement = String::new();
                io::stdin().lock().take(1025).read_to_string(&mut replacement)
                    .map_err(|_| "cannot read replacement")?;
                replacement
            } else {
                value.ok_or("missing replacement")?
            };
            cn_ir::edit::clash_patch_json(&source, &field, &value)
                .map(Some).map_err(|err| format!("cannot edit setting: {err:?}"))
        }
        Command::Test(TestAction::Batch(args)) => live_cli::batch::run(args).map(Some),
        Command::Latency(args) | Command::Test(TestAction::Latency(args)) => live_cli::run_latency(args),
        Command::Trace(args) | Command::Test(TestAction::Trace(args)) => live_cli::run_trace(args),
        Command::Path(args) | Command::Test(TestAction::Path(args)) => path_cli::run_path(args),
        Command::Asn(action) => path_cli::run_asn(action),
        Command::Status(args) => live_cli::run_status(args),
        Command::Network(args) => network::run(args).map(Some),
        #[cfg(target_os = "linux")]
        Command::Takeover { method } => {
            let note = takeover::request(method)?;
            Ok(Some(json!({"status":"requested", "target":"linux-desktop", "message":note})))
        }
        Command::Mode(args) => live_cli::run_mode(args),
        Command::Groups(args) => live_cli::run_groups(args),
        Command::ClearSelections { profile, state_dir, selection_id, review, expect_revision } => {
            let revision = selections::clear_offline(&state_dir, &profile, &selection_id, expect_revision.as_deref())
                .map_err(|_| "selection state unavailable or changed; review again")?;
            Ok(Some(if review { json!({"status":"reviewed", "revision":revision}) }
                else { json!({"status":"cleared"}) }))
        }
        Command::Nodes(args) => live_cli::run_nodes(args),
        Command::Connections(args) => live_cli::run_connections(args),
        Command::Capture(CaptureAction::Live(args)) => capture::run(args).map(Some),
        Command::Requests(args) => live_cli::run_requests(args),
        Command::Traffic(args) => live_cli::run_traffic(args),
        Command::Cui(args) => cui::run(args),
        Command::Tui(args) => tui::run(args),
        Command::Test(TestAction::Dns { mode }) => {
            let result = cn_dataplane::dns_lab::run(mode == "fake-ip", false);
            if result["status"] != "ok" { return Err("isolated DNS test failed".into()); }
            Ok(Some(result))
        }
        Command::Capture(CaptureAction::Sample { mode, output, capture_hex }) => {
            use std::io::IsTerminal;
            if capture_hex && io::stdout().is_terminal() {
                return Err("packet output requires a private pipe".into());
            }
            let target = output.as_deref().map(|path| {
                parent_id(path).map(|id| (path, id)).map_err(|_| "cannot identify capture directory")
            }).transpose()?;
            let mut result = cn_dataplane::dns_lab::run(mode == "fake-ip", true);
            if result["status"] != "ok" {
                return Err("isolated DNS test failed; no capture saved".into());
            }
            if let Some((path, directory)) = target {
                let data = result.as_object_mut().and_then(|o| o.remove("pcap_hex")).ok_or("sample capture missing")?;
                let raw = hex::decode(data.as_str().ok_or("invalid sample capture")?)
                    .map_err(|_| "invalid sample capture")?;
                sync_cli::publish_document(path, &raw, directory)?;
            }
            Ok(Some(result))
        }
        Command::Dns(DnsAction::Cache { http_controller, secret, clear_upstreams }) => {
            let controller = live_cli::ControllerArgs {
                control: None, http_controller: Some(http_controller), secret: Some(secret),
            };
            live_cli::run_dns_cache(&controller, clear_upstreams)
        }
        Command::Dns(DnsAction::Query { name, resolver, record_type, http_controller, secret }) => {
            if http_controller.is_some() {
                let controller = live_cli::ControllerArgs { control: None, http_controller, secret };
                return live_cli::run_dns_query(&controller, &name, record_type.as_deref().ok_or("missing record type")?);
            }
            let resolver = resolver.ok_or("missing resolver")?;
            if record_type.as_deref() == Some("reverse") { return Err("reverse requires --http-controller".into()); }
            if let Some(kind) = record_type {
                use cn_dns::resolver::{query_ips, RecordType, UpstreamEndpoint};
                let ty = if kind.eq_ignore_ascii_case("aaaa") { RecordType::AAAA } else { RecordType::A };
                let endpoint = UpstreamEndpoint::UdpTcp(resolver);
                let mut id = [0u8; 2];
                use ring::rand::SecureRandom;
                ring::rand::SystemRandom::new().fill(&mut id).map_err(|_| "DNS request ID unavailable")?;
                let started = std::time::Instant::now();
                let (addresses, ttl) = tokio::runtime::Builder::new_current_thread().enable_all().build()
                    .map_err(|e| e.to_string())?
                    .block_on(query_ips(&endpoint, &name, ty, u16::from_be_bytes(id), Duration::from_secs(5)))
                    .map_err(|e| e.to_string())?;
                return Ok(Some(json!({"name":name,"resolver":resolver,"type":kind.to_ascii_uppercase(),
                    "address":addresses.first(),"addresses":addresses,"ttl":(!addresses.is_empty()).then_some(ttl),
                    "source":"explicit", "elapsed_ms":started.elapsed().as_millis()})));
            }
            // All routes point at the selected resolver, including domestic and MagicDNS names.
            let endpoint = resolver.to_string();
            let config = cn_ir::model::DnsConfig {
                enable: true,
                listen: "127.0.0.1:0".into(),
                proxy_nameservers: vec![endpoint.clone()],
                direct_nameservers: vec![endpoint.clone()],
                magic_nameserver: Some(endpoint),
                ipv6: true,
                ..Default::default()
            };
            let dns = SharedDns::from_config(&config).map_err(|e| e.to_string())?;
            let address = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(dns.resolve_ip_for_routing(&name))
                .map_err(|e| e.to_string())?;
            Ok(Some(
                json!({"name":name,"resolver":resolver,"address":address}),
            ))
        }
        Command::Dns(DnsAction::Serve {
            profile,
            tls_ca_cert,
            settings_file,
            global_settings_file,
        }) => {
            let settings = cn_client::runtime_config::SettingsFiles { global: global_settings_file, local: settings_file };
            let ir = settings::load(Format::Clash, &profile, profile_dir(&profile), &settings)?;
            let roots = load_root_store(tls_ca_cert.as_deref())?;
            let dns =
                ConfiguredDns::from_config_with_roots(&ir.dns, roots).map_err(|e| e.to_string())?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    let (udp, tcp) = dns.bind_pair().await?;
                    println!("{}", json!({"listening":udp.local_addr()?.to_string()}));
                    io::stdout().flush()?;
                    dns.serve(udp, tcp).await
                })
                .map_err(|e| e.to_string())?;
            Ok(None)
        }
        Command::Proxy(ProxyAction::Serve(args)) => {
            if (args.http_request_script.is_some() || args.http_response_script.is_some() || args.http_rule_script.is_some())
                && args.engine != CliEngine::RustNative {
                return Err("HTTP event scripts require --engine rust-native".into());
            }
            let hook = args.http_request_script.as_deref().map(script::request_hook).transpose()?;
            let response_hook = args.http_response_script.as_deref().map(script::response_hook).transpose()?;
            let rule_hook = args.http_rule_script.as_deref().map(script::rule_hook).transpose()?;
            if (args.rewrite_library_dir.is_some() || !args.rewrite_modules.is_empty()) && args.engine != CliEngine::RustNative {
                return Err("HTTP rewrite modules require --engine rust-native".into());
            }
            let mut rewrite_plan = if args.rewrite_modules.is_empty() {
                None
            } else {
                Some(Arc::new(rewrite_cli::load(&args.rewrite_modules, args.map_local_dir.as_deref())?))
            };
            let mitm_authority = match &args.mitm_ca_dir {
                Some(dir) => {
                    if args.engine != CliEngine::RustNative {
                        return Err("MITM requires --engine rust-native".into());
                    }
                    if args.http_controller.is_some() && args.controller_secret.as_deref().is_none_or(|s| s.trim().is_empty()) {
                        return Err("MITM HTTP control requires an explicit --controller-secret".into());
                    }
                    Some(cn_dataplane::mitm::MitmAuthority::load(dir, &args.mitm_hosts).map_err(|e| e.to_string())?)
                }
                None => None,
            };
            let state = args
                .state_dir
                .clone()
                .unwrap_or_else(|| profile_dir(&args.profile).to_owned());
            let managed = if let Some(revision) = args.managed_revision.as_deref() {
                if !matches!(args.format, Format::Clash) || args.profile != state.join("profile.yaml") {
                    return Err("managed mode requires the private Clash profile.yaml".into());
                }
                let store = cn_client::profile_store::ProfileStore::open(&state)
                    .map_err(|_| "invalid managed directory")?;
                let snapshot = store.saved().map_err(|_| "invalid managed profile")?
                    .ok_or("missing managed profile")?;
                if snapshot.revision() != revision {
                    return Err("managed profile changed before startup".into());
                }
                Some((store, snapshot))
            } else {
                None
            };
            let managed_source = managed.as_ref().map(|(_, snapshot)| {
                let text = std::str::from_utf8(snapshot.bytes()).map_err(|_| "invalid managed profile")?;
                cn_ir::clash::import_clash_yaml(text).map_err(|_| "invalid managed profile")
            }).transpose()?;
            let mut runtime_revision = None;
            // Keep the Windows host default unless a local preference explicitly overrides it.
            #[cfg(windows)]
            let mut wintun_mtu = 1500u16;
            let settings = cn_client::runtime_config::SettingsFiles {
                global: args.global_settings_file, local: args.settings_file,
            };
            let local = settings.read()?;
            let source = if let Some((_, snapshot)) = &managed {
                std::borrow::Cow::Borrowed(snapshot.bytes())
            } else {
                std::borrow::Cow::Owned(read_profile(&args.profile)?.into_bytes())
            };
            let ir = if let Some(local) = local {
                let config = cn_client::runtime_config::compose_with_state(args.format.config_name(), &source, &local,
                    Some(profile_dir(&args.profile)), Some(&state))?;
                runtime_revision = Some(config.revision());
                #[cfg(windows)]
                if local.get("tun.mtu").is_some() { wintun_mtu = config.ir.tun.mtu; }
                config.ir
            } else if let Some(original) = &managed_source {
                original.clone()
            } else {
                let text = std::str::from_utf8(&source).map_err(|_| "invalid profile encoding")?;
                load_cached(args.format, text, &args.profile, &state)?
            };
            #[cfg(windows)]
            if args.windows_tun_egress.is_some() {
                if let Some(key) = ir.tun.missing_route_requirement() {
                    return Err(format!("Wintun requires {key} to be enabled"));
                }
            }
            if let (Some(dir), Some(revision)) = (&args.rewrite_library_dir, &args.rewrite_library_revision) {
                if !matches!(args.format, Format::Clash) {
                    return Err("reviewed rewrites require a Clash profile".into());
                }
                let plan = cn_client::module_library::reviewed_rewrites(dir, &source, revision)
                    .map_err(|_| "rewrite collection invalid or changed; review again")?;
                rewrite_plan = Some(Arc::new(plan));
            }
            drop(source);
            if args.allow_rewrite_control && rewrite_plan.as_ref().is_none_or(|plan| plan.is_empty()) {
                return Err("--allow-rewrite-control requires a nonempty rewrite plan".into());
            }
            let rule_set_dir = args.rule_set_dir.as_deref().or_else(|| {
                matches!(args.format, Format::Surge).then(|| profile_dir(&args.profile))
            });
            let listen = args
                .listen
                .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, ir.mixed_port)));
            if let Some(ctrl) = args.control {
                if !ctrl.ip().is_loopback() {
                    return Err("control listener requires a loopback address".into());
                }
            }
            if let Some(http_ctrl) = args.http_controller {
                if !http_ctrl.ip().is_loopback() {
                    return Err("HTTP controller requires a loopback address".into());
                }
            }
            #[cfg(feature = "direct_edition")]
            let engine_backend = EngineBackend::from(args.engine);
            #[cfg(feature = "direct_edition")]
            {
                match (engine_backend, &args.engine_bin) {
                    (EngineBackend::RustNative, Some(_)) => {
                        return Err("--engine-bin requires a non-native --engine".into());
                    }
                    (EngineBackend::RustNative, None) => {}
                    (_, None) => {
                        return Err("--engine requires --engine-bin <EXECUTABLE>".into());
                    }
                    (EngineBackend::Xray, Some(_)) if args.tls_ca_cert.is_some() => {
                        return Err("--tls-ca-cert is not supported with --engine xray".into());
                    }
                    (_, Some(_)) => {}
                }
                if engine_backend != EngineBackend::RustNative && args.tail_control.is_some() {
                    return Err("--tail-control requires --engine rust-native".into());
                }
            }
            #[cfg(not(feature = "direct_edition"))]
            let _ = EngineBackend::from(args.engine);
            let (roots, custom_ca_der) = load_root_store_and_der(args.tls_ca_cert.as_deref())?;
            #[cfg(not(feature = "direct_edition"))]
            let _ = &custom_ca_der;
            let effective_secret = args
                .controller_secret
                .clone()
                .or_else(|| ir.controller_secret.clone());
            let default_fmt_str = match args.format {
                Format::Clash => "clash",
                Format::Surge => "surge",
                Format::Singbox => "singbox",
            }
            .to_string();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    let build_catalog = || {
                        RuleCatalog::from_profile(
                            &ir,
                            rule_set_dir,
                            args.geoip.as_deref(),
                            args.geosite.as_deref(),
                        )
                        .map_err(io::Error::other)
                    };
                    let native_runtime = || {
                        if let Some(dir) = &args.rule_state_dir {
                            let rules =
                                cn_updater::read_committed_rules(dir).map_err(io::Error::other)?;
                            let runtime = ProxyRuntime::from_profile_and_rules_with_roots(
                                &ir,
                                rules,
                                roots.clone(),
                            )
                            .map_err(io::Error::other)?;
                            runtime.require_signed_rule_updates();
                            return Ok(runtime);
                        }
                        match &args.cnrb {
                            Some(path) => ProxyRuntime::from_profile_and_cnrb_mmap_with_roots(
                                &ir,
                                path,
                                true,
                                roots.clone(),
                            )
                            .map_err(io::Error::other),
                            None => {
                                let catalog = build_catalog()?;
                                ProxyRuntime::from_profile_with_catalog_and_roots(
                                    &ir,
                                    &catalog,
                                    roots.clone(),
                                )
                                .map_err(io::Error::other)
                            }
                        }
                    };
                    #[cfg(feature = "direct_edition")]
                    let has_supervised =
                        engine_backend != EngineBackend::RustNative || args.tail_control.is_some();
                    #[cfg(feature = "direct_edition")]
                    let mut stop = has_supervised.then(bridge_shutdown).transpose()?;
                    #[cfg(feature = "direct_edition")]
                    let all_outbounds = args.cnrb.is_some() || args.rule_state_dir.is_some();
                    #[cfg(feature = "direct_edition")]
                    let initial_supervised_rules = if has_supervised {
                        args.rule_state_dir
                            .as_deref()
                            .map(cn_updater::read_committed_rules)
                            .transpose()
                            .map_err(io::Error::other)?
                    } else {
                        None
                    };
                    #[cfg(feature = "direct_edition")]
                    let supervised_catalog = if has_supervised && args.cnrb.is_none() {
                        Some(build_catalog()?)
                    } else {
                        None
                    };
                    #[cfg(feature = "direct_edition")]
                    let (runtime, bridge) = if let Some(path) = &args.engine_bin {
                        let (runtime, bridge) =
                            cn_dataplane::bridge::BridgeSupervisor::start_engine(
                                engine_backend,
                                &ir,
                                path,
                                args.cnrb.as_deref(),
                                supervised_catalog.as_ref(),
                                all_outbounds,
                                roots.clone(),
                                custom_ca_der.as_deref(),
                            )
                            .await
                            .map_err(io::Error::other)?;
                        (runtime, Some(bridge))
                    } else if let Some(path) = &args.tail_control {
                        (
                            ProxyRuntime::with_tail_control_and_catalog(
                                &ir,
                                path,
                                args.cnrb.as_deref(),
                                supervised_catalog.as_ref(),
                                all_outbounds,
                                roots.clone(),
                            )
                            .map_err(io::Error::other)?,
                            None,
                        )
                    } else {
                        (native_runtime()?, None)
                    };
                    #[cfg(not(feature = "direct_edition"))]
                    let runtime = native_runtime()?;

                    let result = async {
                        #[cfg(feature = "direct_edition")]
                        if has_supervised {
                            runtime.lock_supervised_outbounds();
                            if let Some(rules) = initial_supervised_rules {
                                runtime.reload_rules(rules).map_err(io::Error::other)?;
                                runtime.require_signed_rule_updates();
                            }
                        }
                        runtime.set_sniff_enabled(args.sniff);
                        runtime.set_kill_switch(args.kill_switch);
                        if let Some(authority) = mitm_authority {
                            runtime.set_mitm_authority(Some(Arc::clone(&authority)));
                            tokio::spawn(authority.watch_revocation());
                        }
                        if !args.private_request_control {
                            runtime.set_request_log_enabled(true);
                        }
                        // Desktop hosts own the probe sockets; true only where a backend exists.
                        runtime.set_path_probe_enabled(true);
                        if let Some(path) = &args.asn_table {
                            runtime
                                .set_asn_table(&fs::read(path)?)
                                .map_err(|e| io::Error::new(e.kind(), format!("CNAS: {e}")))?;
                        }
                        if args.cnrb.is_some() {
                            runtime.pin_profile_rules()?;
                        } else {
                            runtime.set_rule_asset_paths(
                                rule_set_dir.map(Path::to_owned),
                                args.geoip.clone(),
                                args.geosite.clone(),
                            );
                        }
                        if args.sandbox_loopback {
                            runtime.set_network_scope(cn_dataplane::NetworkScope::LoopbackSandbox);
                        }
                        runtime.set_network_context(args.network_context.clone());
                        let shared_dns = if args.enable_dns {
                            let dns = SharedDns::from_config_with_roots(&ir.dns, roots)
                                .map_err(io::Error::other)?;
                            runtime.attach_dns(Some(dns.clone()));
                            Some(dns)
                        } else {
                            None
                        };
                        let server = Socks5Server::bind_runtime(
                            listen,
                            Arc::clone(&runtime),
                            Limits::default(),
                        )
                        .await?;
                        let server = server
                            .with_http_request_hook(hook)
                            .with_http_response_hook(response_hook)
                            .with_http_rule_hook(rule_hook)
                            .with_rewrite_plan(rewrite_plan);
                        if args.rewrite_library_dir.is_some() {
                            runtime.scope_rewrites_to_profile();
                        }
                        let proxy_bound = server.local_addr()?;
                        if args.listen.is_none() {
                            runtime.pin_profile_listener_port(ir.mixed_port)?;
                        }
                        let control_listener = match args.control {
                            Some(ctrl) => {
                                if ctrl == proxy_bound {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "control listener conflicts with proxy listener",
                                    ));
                                }
                                let bound = TcpListener::bind(ctrl).await?;
                                Some(bound)
                            }
                            None => None,
                        };
                        let selection_store = args.selection_id.as_deref().map(|id| {
                            selections::open(&state, &args.profile, id, &runtime, args.clear_selections)
                        }).transpose()?;
                        let http_ctrl_server = match args.http_controller {
                            Some(http_addr) => {
                                if http_addr == proxy_bound
                                    || control_listener.as_ref().and_then(|c| c.local_addr().ok())
                                        == Some(http_addr)
                                {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "HTTP controller conflicts with proxy or control listener",
                                    ));
                                }
                                let srv = HttpControllerServer::bind(
                                    http_addr,
                                    Arc::clone(&runtime),
                                    ControllerConfig {
                                        secret: effective_secret,
                                        allow_rewrite_control: args.allow_rewrite_control,
                                        private_request_control: args.private_request_control,
                                        allow_tun_capture: args.allow_tun_capture,
                                        allow_network_control: args.allow_network_control,
                                        selection_store,
                                        default_profile_path: Some(args.profile.clone()),
                                        default_format: default_fmt_str,
                                        settings: settings.clone(),
                                        state_dir: Some(state.clone()),
                                        mode_store: if args.persist_mode {
                                            Some(settings::mode_store(args.format, &args.profile, &state, &settings)?)
                                        } else { None },
                                    },
                                )
                                .await?;
                                Some(srv)
                            }
                            None => None,
                        };
                        let dns_pair = match &shared_dns {
                            Some(dns) => {
                                let (udp, tcp) = dns.bind_pair().await?;
                                let dns_addr = udp.local_addr()?;
                                if dns_addr == proxy_bound
                                    || control_listener.as_ref().and_then(|c| c.local_addr().ok())
                                        == Some(dns_addr)
                                    || http_ctrl_server.as_ref().and_then(|h| h.local_addr().ok())
                                        == Some(dns_addr)
                                {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "DNS listener conflicts with proxy or controller listener",
                                    ));
                                }
                                Some((udp, tcp, dns_addr))
                            }
                            None => None,
                        };
                        let mut ready = serde_json::Map::new();
                        // `state` may default to a shared profile directory. Never use it for history.
                        if let Some(dir) = args.traffic_history_dir.as_deref() {
                            let bound = bind_traffic_history(&runtime, dir).is_ok();
                            if !bound {
                                eprintln!("cn: traffic history unavailable; session statistics only");
                            }
                            ready.insert("traffic_history_bound".into(), json!(bound));
                        }
                        if let Some(revision) = &runtime_revision {
                            ready.insert("runtime_revision".into(), json!(revision));
                        }
                        #[cfg(windows)]
                        let tun = if let Some(index) = args.windows_tun_egress {
                            let tun = windows_tun::Session::open(&runtime, &ir, index, wintun_mtu)?;
                            ready.insert("wintun_luid".into(), json!(tun.luid()));
                            ready.insert("wintun_mtu".into(), json!(wintun_mtu));
                            Some(tun)
                        } else {
                            None
                        };
                        if args.session_health_probes && !runtime.set_session_health_probes(
                            true, &tokio::runtime::Handle::current(),
                        ) {
                            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                                "session health probes require eligible automatic groups and valid test URLs"));
                        }
                        if let Some((store, snapshot)) = &managed {
                            // Publish only after every requested listener has bound, before readiness.
                            // The checkpoint tracks the original managed source, not the derived document.
                            store.apply(snapshot.revision(), |verified| managed_source.as_ref() == Some(verified))
                                .map_err(|e| io::Error::other(format!("managed startup: {e:?}")))?;
                            ready.insert("applied_revision".into(), json!(snapshot.revision()));
                        }
                        ready.insert(
                            "listening".to_string(),
                            Value::String(proxy_bound.to_string()),
                        );
                        if let Some(ctrl) = &control_listener {
                            ready.insert(
                                "control".to_string(),
                                Value::String(ctrl.local_addr()?.to_string()),
                            );
                        }
                        if let Some(http_srv) = &http_ctrl_server {
                            ready.insert(
                                "http_controller".to_string(),
                                Value::String(http_srv.local_addr()?.to_string()),
                            );
                        }
                        if let Some((_, _, dns_addr)) = &dns_pair {
                            ready.insert(
                                "dns_listening".to_string(),
                                Value::String(dns_addr.to_string()),
                            );
                        }
                        println!("{}", Value::Object(ready));
                        io::stdout().flush()?;
                        if args.refresh_providers {
                            tokio::spawn(sub::follow(
                                args.profile.clone(),
                                args.format,
                                state.clone(),
                                Arc::clone(&runtime),
                                ir.proxy_providers.clone(),
                                settings.clone(),
                            ));
                        }
                        if let Some(ctrl) = control_listener {
                            let ctrl_runtime = Arc::clone(&runtime);
                            let profile_path = args.profile.clone();
                            let format = args.format;
                            tokio::spawn(async move {
                                let _ =
                                    serve_control(ctrl, ctrl_runtime, profile_path, state, format, settings)
                                        .await;
                            });
                        }
                        if let Some(http_srv) = http_ctrl_server {
                            tokio::spawn(async move {
                                let _ = http_srv.serve(std::future::pending()).await;
                            });
                        }
                        if let Some(dir) = &args.rule_state_dir {
                            tokio::spawn(update_rules::follow(dir.clone(), Arc::clone(&runtime)));
                        }
                        if args.health_check_interval_secs > 0 {
                            runtime.spawn_health_prober(
                                Duration::from_secs(args.health_check_interval_secs),
                                args.health_check_url.clone(),
                            );
                        }
                        if let (Some(dns), Some((udp, tcp, _))) = (shared_dns, dns_pair) {
                            tokio::spawn(async move {
                                let _ = dns.serve(udp, tcp).await;
                            });
                        }
                        #[cfg(windows)]
                        if let Some(tun) = tun {
                            return tokio::select! {
                                result = tun.run() => result,
                                result = server.serve(std::future::pending()) => result,
                            };
                        }
                        #[cfg(windows)]
                        if args.exit_on_stdin_close {
                            let (closed, eof) = tokio::sync::oneshot::channel();
                            std::thread::Builder::new().spawn(move || {
                                let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
                                let _ = closed.send(());
                            })?;
                            return server.serve(async { let _ = eof.await; }).await;
                        }
                        #[cfg(feature = "direct_edition")]
                        if let Some(shutdown) = stop.take() {
                            return server.serve(shutdown).await;
                        }
                        server.serve(std::future::pending()).await
                    }
                    .await;
                    #[cfg(feature = "direct_edition")]
                    if let Some(bridge) = bridge {
                        bridge.shutdown().await;
                    }
                    result
                })
                .map_err(|e| e.to_string())?;
            Ok(None)
        }
        Command::Sync(action) => run_sync(action),
        Command::Mitm(action) => match action {
            MitmAction::Init { state_dir } => {
                let info = cn_dataplane::mitm::init_ca(&state_dir).map_err(|e| e.to_string())?;
                Ok(Some(json!({
                    "status": "initialized",
                    "fingerprint_sha256": info.fingerprint_sha256,
                    "cert_der_path": info.cert_der_path.display().to_string(),
                    "cert_pem_path": info.cert_pem_path.display().to_string(),
                    "key_protected": info.key_protected,
                })))
            }
            MitmAction::Status { state_dir } => {
                cn_dataplane::mitm::ca_status(&state_dir).map_err(|e| e.to_string()).map(Some)
            }
            MitmAction::Revoke { state_dir, expect_fingerprint } => {
                cn_dataplane::mitm::revoke_ca(&state_dir, &expect_fingerprint).map_err(|e| e.to_string()).map(Some)
            }
            MitmAction::Exclude { http_controller, secret, preview, expect_revision } => {
                let mut host = String::new();
                io::stdin().lock().take(257).read_to_string(&mut host).map_err(|_| "invalid host input")?;
                if host.len() > 256 { return Err("invalid host input".into()); }
                let host = cn_dataplane::mitm::normalize_mitm_pattern(&host).map_err(|_| "invalid host input")?;
                if host.contains('*') { return Err("one exact host required".into()); }
                let request = if preview { json!({"op":"preview","host":host}) }
                    else { json!({"op":"exclude","host":host,"revision":expect_revision}) };
                let unavailable = "exclusion unavailable or review changed";
                let (code, reply) = live_cli::authenticated_http_request(&http_controller, &secret, "POST", "/v2/mitm/exclude", Some(&request))
                    .map_err(|_| unavailable)?;
                if code != 200 { return Err(unavailable.into()); }
                if preview && reply["status"] == "preview" && reply["lifetime_seconds"] == 60 {
                    let revision = reply["revision"].as_str().filter(|v| v.len() == 36 && v.bytes().enumerate().all(|(i, b)|
                        if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })).ok_or(unavailable)?;
                    Ok(Some(json!({"status":"preview", "revision":revision, "lifetime_seconds":60})))
                } else if !preview && reply["status"] == "excluded" {
                    let count = reply["excluded_count"].as_u64().filter(|v| (1..=1024).contains(v)).ok_or(unavailable)?;
                    Ok(Some(json!({"status":"excluded", "excluded_count":count})))
                } else { Err(unavailable.into()) }
            }
            MitmAction::Manage { state_dir } => {
                use cn_dataplane::mitm::{manage_ca, CA_REQUEST_LIMIT};
                let mut request = Vec::new();
                io::stdin().lock().take(CA_REQUEST_LIMIT as u64 + 1).read_to_end(&mut request)
                    .map_err(|_| "cannot read certificate request")?;
                Ok(Some(manage_ca(&state_dir, &request)))
            }
        },
    }
}

#[cfg(all(feature = "direct_edition", unix))]
fn bridge_shutdown() -> io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
    })
}

#[cfg(all(feature = "direct_edition", windows))]
fn bridge_shutdown() -> io::Result<impl std::future::Future<Output = ()>> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    Ok(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
    })
}

fn read_password_file(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "cannot open password file")?;
    let mut raw = Vec::new();
    file.take(2049)
        .read_to_end(&mut raw)
        .map_err(|_| "cannot read password file")?;
    if raw.len() > 2048 {
        return Err("password file exceeds maximum length".into());
    }
    if raw.ends_with(b"\r\n") {
        raw.truncate(raw.len() - 2);
    } else if raw.ends_with(b"\n") {
        raw.truncate(raw.len() - 1);
    }
    if raw.is_empty() {
        return Err("password must not be empty".into());
    }
    Ok(raw)
}

fn read_bounded_bytes(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "cannot open input file")?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read input file")?;
    if bytes.len() as u64 > limit {
        return Err("input file exceeds size limit".into());
    }
    Ok(bytes)
}

fn run_sync(action: SyncAction) -> Result<Option<Value>, String> {
    match action {
        SyncAction::Preferences(cmd) => settings::preferences::run(cmd).map(Some),
        SyncAction::File(cmd) => sync_cli::document(cmd).map(Some),
        SyncAction::Webdav(cmd) => sync_cli::run(cmd).map(Some),
        SyncAction::S3(cmd) => sync_cli::run(cmd).map(Some),
        SyncAction::Push {
            input,
            target,
            password_file,
            bearer_token,
            if_match,
            tls_ca_cert,
        } => {
            let password = read_password_file(&password_file)?;
            let plaintext = read_bounded_bytes(&input, cn_sync::MAX_PLAINTEXT_LEN as u64)?;
            let sha = if target.starts_with("https://") || target.starts_with("http://") {
                let roots = load_root_store(tls_ca_cert.as_deref())?;
                let client = HttpVaultClient::with_roots(&target, bearer_token, roots)
                    .map_err(|e| e.to_string())?;
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?
                    .block_on(client.push_plaintext(&plaintext, &password, if_match.as_deref()))
                    .map_err(|e| e.to_string())?
            } else {
                if bearer_token.is_some() || tls_ca_cert.is_some() {
                    return Err(
                        "--bearer-token and --tls-ca-cert require an http(s):// target".into(),
                    );
                }
                let store = LocalVaultStore::new(target);
                store
                    .push_plaintext(&plaintext, &password, if_match.as_deref())
                    .map_err(|e| e.to_string())?
            };
            Ok(Some(json!({
                "sha256": sha,
                "plaintext_bytes": plaintext.len(),
            })))
        }
        SyncAction::Pull {
            output,
            target,
            password_file,
            bearer_token,
            tls_ca_cert,
        } => {
            let password = read_password_file(&password_file)?;
            let (plaintext, sha) =
                if target.starts_with("https://") || target.starts_with("http://") {
                    let roots = load_root_store(tls_ca_cert.as_deref())?;
                    let client = HttpVaultClient::with_roots(&target, bearer_token, roots)
                        .map_err(|e| e.to_string())?;
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| e.to_string())?
                        .block_on(client.pull_plaintext(&password))
                        .map_err(|e| e.to_string())?
                } else {
                    if bearer_token.is_some() || tls_ca_cert.is_some() {
                        return Err(
                            "--bearer-token and --tls-ca-cert require an http(s):// target".into(),
                        );
                    }
                    let store = LocalVaultStore::new(target);
                    store.pull_plaintext(&password).map_err(|e| e.to_string())?
                };
            fs::write(&output, &plaintext).map_err(|_| "cannot write decrypted output file")?;
            Ok(Some(json!({
                "sha256": sha,
                "plaintext_bytes": plaintext.len(),
            })))
        }
        SyncAction::Serve {
            store,
            listen,
            bearer_token,
        } => {
            let local_store = Arc::new(LocalVaultStore::new(store));
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    let srv =
                        VaultSyncServer::bind_loopback(listen, local_store, bearer_token).await?;
                    let bound = srv.local_addr()?;
                    println!("{}", json!({ "listening": bound.to_string() }));
                    io::stdout().flush()?;
                    srv.serve(std::future::pending()).await
                })
                .map_err(|e| e.to_string())?;
            Ok(None)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(Some(value)) => {
            println!("{value}");
            if value["status"] == "error" && value.get("schema_version").is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cn: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explains_without_resolving_or_exposing_credentials() {
        let Command::Rules(RulesAction::Explain(mut args)) = Cli::try_parse_from([
            "cn",
            "rules",
            "explain",
            "test.example",
            "--profile",
            "input.yaml",
        ])
        .unwrap()
        .command
        else {
            panic!("expected rules explain")
        };
        let input = "secret: test-fixture\nrules: ['IP-CIDR,10.0.0.0/8,DIRECT','MATCH,REJECT']";
        assert_eq!(
            cn_client::inspect(
                &args.format,
                input.as_bytes(),
                Some(&rule_query(&args).unwrap())
            )["decision"],
            json!({"status":"needs_address","rule_index":0})
        );
        args.ip = Some("192.0.2.1".parse().unwrap());
        assert_eq!(
            cn_client::inspect(
                &args.format,
                input.as_bytes(),
                Some(&rule_query(&args).unwrap())
            )["decision"],
            json!({"status":"matched","rule_index":1,"kind":"MATCH","target":"REJECT"})
        );
    }

    #[test]
    fn network_context_flag_feeds_subnet_rules() {
        let Command::Rules(RulesAction::Explain(args)) = Cli::try_parse_from([
            "cn",
            "rules",
            "explain",
            "example.org",
            "--profile",
            "input.yaml",
            "--network-context",
            r#"{"ssid":"Home","kind":"wifi"}"#,
        ])
        .unwrap()
        .command
        else {
            panic!("expected rules explain")
        };
        let input = "rules: ['SUBNET,SSID:Home,DIRECT','MATCH,REJECT']";
        assert_eq!(
            cn_client::inspect(
                &args.format,
                input.as_bytes(),
                Some(&rule_query(&args).unwrap())
            )["decision"]["rule_index"],
            json!(0)
        );
        assert!(Cli::try_parse_from([
            "cn",
            "rules",
            "explain",
            "example.org",
            "--profile",
            "input.yaml",
            "--network-context",
            r#"{"wifi":true}"#,
        ])
        .is_err());
    }

    #[test]
    fn proxy_serve_defaults_to_rust_native_engine() {
        let Command::Proxy(ProxyAction::Serve(args)) =
            Cli::try_parse_from(["cn", "proxy", "serve", "--profile", "input.yaml"])
                .unwrap()
                .command
        else {
            panic!("expected proxy serve")
        };
        assert_eq!(EngineBackend::from(args.engine), EngineBackend::RustNative);
        #[cfg(not(feature = "direct_edition"))]
        {
            assert!(Cli::try_parse_from([
                "cn",
                "proxy",
                "serve",
                "--profile",
                "input.yaml",
                "--engine",
                "mihomo",
            ])
            .is_err());
            assert!(Cli::try_parse_from([
                "cn",
                "proxy",
                "serve",
                "--profile",
                "input.yaml",
                "--engine-bin",
                "/bin/false",
            ])
            .is_err());
        }
    }

    #[test]
    fn s31_cli_commands_parse_and_validate_cleanly() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        for argv in [
            &[
                "cn",
                "trace",
                "example.org",
                "--profile",
                "p.yaml",
                "--json",
            ][..],
            &[
                "cn",
                "trace",
                "--id",
                "7",
                "--control",
                "127.0.0.1:9001",
                "--json",
            ][..],
            &[
                "cn",
                "status",
                "--http-controller",
                "http://127.0.0.1:9090",
                "--secret",
                "tok",
            ][..],
            &[
                "cn",
                "mode",
                "global",
                "--control",
                "127.0.0.1:9001",
                "--json",
            ][..],
            &[
                "cn",
                "groups",
                "--select",
                "Main",
                "s2",
                "--control",
                "127.0.0.1:9001",
            ][..],
            &[
                "cn",
                "groups",
                "--group",
                "Main",
                "--select",
                "s2",
                "--control",
                "127.0.0.1:9001",
            ][..],
            &["cn", "nodes", "--control", "127.0.0.1:9001", "--json"][..],
            &[
                "cn",
                "connections",
                "--filter",
                "corp",
                "--sort",
                "rate",
                "--control",
                "127.0.0.1:9001",
            ][..],
            &[
                "cn",
                "connections",
                "--close",
                "42",
                "--control",
                "127.0.0.1:9001",
            ][..],
            &["cn", "traffic", "--control", "127.0.0.1:9001", "--json"][..],
            &[
                "cn",
                "latency",
                "--control",
                "127.0.0.1:9001",
                "--exit-url",
                "http://127.0.0.1:8080/ip",
                "--human",
            ][..],
            &[
                "cn", "profile", "diff", "--old", "a.yaml", "--new", "b.yaml", "--target",
                "app.test", "--json",
            ][..],
        ] {
            assert!(
                Cli::try_parse_from(argv).is_ok(),
                "failed to parse {argv:?}"
            );
        }
    }
}
