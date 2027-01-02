//! Client Contract v3: shared runtime snapshot, route trace (offline & live),
//! and static profile diff schemas consumed by CLI, CUI/TUI, HTTP controller, and FFI.

use crate::MAX_PROFILE_BYTES;
use cn_ir::{
    clash::import_clash_yaml,
    model::{
        GroupKind, IrProfile, OutboundGroup, OutboundSettings, ProtocolKind, RoutingMode, RuleSpec,
        RuleType,
    },
    singbox::import_singbox_json,
    surge::import_surge_conf,
};
use cn_rules::{Decision, Query, RuleCatalog, RuleTable};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    path::Path,
};

pub const RUNTIME_CONTRACT_SCHEMA_VERSION: u32 = 3;
pub const RUNTIME_CONTRACT_MIN_SUPPORTED: u32 = 2;

fn runtime_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let version = u32::deserialize(d)?;
    if (RUNTIME_CONTRACT_MIN_SUPPORTED..=RUNTIME_CONTRACT_SCHEMA_VERSION).contains(&version) {
        Ok(version)
    } else {
        Err(serde::de::Error::custom(format!(
            "unsupported runtime schema_version {version}"
        )))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverMode {
    Tun,
    SystemProxy,
    LocalPort,
    #[default]
    Off,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverCapabilities {
    pub tun: bool,
    pub system_proxy: bool,
    pub local_port: bool,
}

impl TakeoverCapabilities {
    pub fn available(self) -> Vec<TakeoverMode> {
        [
            self.tun.then_some(TakeoverMode::Tun),
            self.system_proxy.then_some(TakeoverMode::SystemProxy),
            self.local_port.then_some(TakeoverMode::LocalPort),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub takeover: TakeoverCapabilities,
    pub requests: bool,
    #[serde(default)]
    pub health_probes: bool,
    pub modules: bool,
    pub rewrite: bool,
    pub scripts: bool,
    pub mitm: bool,
    pub subscriptions: bool,
    pub traffic_history: bool,
    pub path_probe: bool,
}

impl Capabilities {
    /// Declare verified host support, never inferred from OS or edition alone.
    pub fn for_host(takeover: TakeoverCapabilities, traffic_history: bool) -> Self {
        Self {
            takeover,
            traffic_history,
            ..Self::default()
        }
    }
}

const MAX_GROUP_HOPS: usize = 32;
const MAX_DIALER_HOPS: usize = 8;
const MAX_DIFF_RULE_LINES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitObservation {
    pub exit_ip: String,
    pub country_code: Option<String>,
    pub asn: Option<String>,
    pub observed_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeEventKind {
    ModeChanged,
    GroupSelected,
    ProfileReloaded,
    RulesUpdated,
    NodeFailure,
    ProbeCompleted,
    DnsError,
    MemoryWarning,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeEvent {
    pub seq: u64,
    pub unix_ms: u64,
    pub kind: RuntimeEventKind,
    pub subject: String,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCounts {
    pub direct_connections: u64,
    pub proxied_connections: u64,
    pub rejected_connections: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeIpPoolSnapshotV2 {
    pub ipv4_used: usize,
    pub ipv4_capacity: usize,
    pub ipv6_used: usize,
    pub ipv6_capacity: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverSnapshotV2 {
    pub mode: TakeoverMode,
    pub available: Vec<TakeoverMode>,
    pub proxy_listening: bool,
    pub listen_addr: Option<String>,
    pub tun_active: bool,
    pub network_scope: String,
    pub dns_enabled: bool,
    #[serde(default, deserialize_with = "observed_dns_mode", skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<String>,
    pub sniff_enabled: bool,
    pub fake_ip_pool: Option<FakeIpPoolSnapshotV2>,
    #[serde(default, deserialize_with = "guard_flag", skip_serializing_if = "Option::is_none")]
    pub kill_switch: Option<bool>,
    #[serde(default, deserialize_with = "guard_flag", skip_serializing_if = "Option::is_none")]
    pub kill_switch_tripped: Option<bool>,
}

fn observed_dns_mode<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) if matches!(s.as_str(), "fake-ip" | "redir-host") => Some(s),
        _ => None,
    })
}

// A controller without these observations must not look like an explicit
// disarm. A malformed flag also must not discard unrelated live readings.
fn guard_flag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    Ok(Value::deserialize(d)?.as_bool())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeGuard { Off, Armed, Blocked, Unknown }

impl RuntimeGuard {
    pub fn from_flags(enabled: Option<bool>, tripped: Option<bool>) -> Self {
        match (enabled, tripped) {
            (Some(false), Some(false)) => Self::Off,
            (Some(true), Some(false)) => Self::Armed,
            (Some(true), Some(true)) => Self::Blocked,
            _ => Self::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "故障阻断关闭",
            Self::Armed => "故障阻断待命",
            Self::Blocked => "内核已阻断",
            Self::Unknown => "阻断状态未确认",
        }
    }
}

impl TakeoverSnapshotV2 {
    pub fn guard(&self) -> RuntimeGuard {
        RuntimeGuard::from_flags(self.kill_switch, self.kill_switch_tripped)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSampleV2 {
    pub unix_sec: u64,
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficAmount {
    pub uploaded: u64,
    pub downloaded: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficDay {
    pub date: String,
    pub uploaded: u64,
    pub downloaded: u64,
}

/// No connection IDs, host names, addresses or request payloads. An absent
/// country never means the destination or the region claimed by the node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRoute {
    pub policy: Option<String>,
    pub node: Option<String>,
    pub country_code: Option<String>,
    pub uploaded: u64,
    pub downloaded: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyTraffic {
    #[serde(default)]
    pub persisted: bool,
    pub date: String,
    pub from_unix_ms: u64,
    pub uploaded: u64,
    pub downloaded: u64,
    pub hourly: [TrafficAmount; 24],
    /// Bit h records an observation in local hour h. Older runtimes omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_hours: Option<u32>,
    pub days: Vec<TrafficDay>,
    pub routes: Vec<TrafficRoute>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshotV2 {
    pub up_bps: u64,
    pub down_bps: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub history: Vec<TrafficSampleV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily: Option<DailyTraffic>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountsSnapshotV2 {
    pub active_connections: usize,
    pub total_connections: u64,
    pub direct_connections: u64,
    pub proxied_connections: u64,
    pub rejected_connections: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSnapshotV2 {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub all: Vec<String>,
    pub url: Option<String>,
}

/// Visible route to a node entrance with offline ASN classification (`nodes[].path`).
/// Same wire shape as `cn_rules::asn::PathSummary`.
pub use cn_rules::asn::PathSummary as PathSummaryV2;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuntimeNodeSnapshotV2 {
    pub name: String,
    pub protocol: String,
    pub udp: bool,
    pub dialer_proxy: Option<String>,
    pub active_connections: usize,
    pub success_count: u64,
    pub failure_count: u64,
    pub healthy: bool,
    pub handshake_rtt_ms: Option<u64>,
    pub probe_rtt_ms: Option<u64>,
    pub last_rtt_ms: Option<u64>,
    pub ewma_rtt_ms: Option<u64>,
    /// Passive connection success, in parts per million (five-minute half-life).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_ewma_ppm: Option<u32>,
    /// Unexpected upstream disconnects since TCP relay observation began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disconnect_count: Option<u64>,
    pub last_error: Option<String>,
    pub last_sample_unix_ms: Option<u64>,
    pub exit_observation: Option<ExitObservation>,
    /// Set only when the most recent exit check failed, never for a latency-only probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_failed_unix_ms: Option<u64>,
    /// Last measured path to the node entrance. Absent until a path probe ran on a host
    /// with `capabilities.path_probe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathSummaryV2>,
}

/// The router initially allows untested nodes. Handshake timing and exit checks
/// also update the sample clock, but neither establishes end-to-end health.
pub fn observed_node_health(healthy: bool, rtt: Option<u64>, successes: u64, failures: u64) -> Option<bool> {
    (rtt.is_some() || successes != 0 || failures != 0).then_some(healthy)
}

impl RuntimeNodeSnapshotV2 {
    pub fn observed_health(&self) -> Option<bool> {
        observed_node_health(self.healthy, self.probe_rtt_ms.or(self.last_rtt_ms), self.success_count, self.failure_count)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSnapshotV2 {
    pub id: u64,
    pub started_unix_ms: u64,
    pub network: String,
    pub source_port: u16,
    pub destination_ip: Option<String>,
    pub destination_port: u16,
    pub host: String,
    pub rule: String,
    pub rule_index: Option<usize>,
    pub rule_kind: Option<String>,
    pub dns_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_observation: Option<ExitObservation>,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub upload_bps: u64,
    pub download_bps: u64,
}

/// One entry of the bounded request log (`capabilities.requests`). HTTPS entries only
/// carry the SNI host in `url`; `status` is the HTTP response code when observed and
/// `upload` / `download` are the carrying connection's byte counters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestSnapshotV2 {
    pub seq: u64,
    pub unix_ms: u64,
    pub connection_id: u64,
    /// `http` or `https`.
    pub protocol: String,
    #[serde(default)]
    pub method: Option<String>,
    pub url: String,
    #[serde(default)]
    pub user_agent: Option<String>,
    pub rule: String,
    #[serde(default)]
    pub rule_kind: Option<String>,
    /// Policy chain, leaf node first.
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    /// An observed upstream transport error before a response, never a raw diagnostic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuntimeSnapshotV2 {
    #[serde(deserialize_with = "runtime_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub capabilities: Capabilities,
    pub origin: String,
    pub status: String,
    pub sampled_unix_ms: u64,
    pub mode: String,
    pub engine: String,
    pub rule_count: u32,
    #[serde(deserialize_with = "read_takeover")]
    pub takeover: TakeoverSnapshotV2,
    pub traffic: TrafficSnapshotV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_today: Option<BTreeMap<String, BTreeMap<String, u64>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_cache_entries: Option<usize>,
    #[serde(default)]
    pub rule_hits: BTreeMap<usize, u64>,
    #[serde(default)]
    pub rule_kinds: BTreeMap<usize, String>,
    #[serde(default)]
    pub rule_targets: BTreeMap<usize, String>,
    pub counts: CountsSnapshotV2,
    pub groups: BTreeMap<String, GroupSnapshotV2>,
    pub group_order: Vec<String>,
    pub nodes: BTreeMap<String, RuntimeNodeSnapshotV2>,
    pub connections: Vec<ConnectionSnapshotV2>,
    pub events: Vec<RuntimeEvent>,
    /// Request log, oldest first. Absent in v2 snapshots and when `capabilities.requests`
    /// is false.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<RequestSnapshotV2>,
}

impl RuntimeSnapshotV2 {
    /// A measured zero is distinct from an inventory without results.
    pub fn available_nodes(&self) -> Option<usize> {
        self.nodes.values().filter_map(RuntimeNodeSnapshotV2::observed_health)
            .map(|ok| ok as usize).reduce(|a, b| a + b)
    }
}

fn read_takeover<'de, D: serde::Deserializer<'de>>(d: D) -> Result<TakeoverSnapshotV2, D::Error> {
    let mut value = Value::deserialize(d)?;
    if let Some(fields) = value.as_object_mut() {
        let mode = if fields.get("tun_active") == Some(&Value::Bool(true)) {
            TakeoverMode::Tun
        } else if fields.get("proxy_listening") == Some(&Value::Bool(true)) {
            TakeoverMode::LocalPort
        } else {
            TakeoverMode::Off
        };
        fields.entry("mode").or_insert_with(|| json!(mode));
        fields.entry("available").or_insert_with(|| json!([]));
    }
    serde_json::from_value(value).map_err(serde::de::Error::custom)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractErrorV2 {
    pub category: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceInputV2 {
    pub target: String,
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub network: String,
    pub process: Option<String>,
    pub connection_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceDnsStepV2 {
    pub status: String,
    pub recovered_domain: Option<String>,
    pub mapped_fake_ip: Option<String>,
    pub resolved_ip: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRuleStepV2 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_rules: Vec<String>,
    pub status: String,
    pub rule_index: Option<usize>,
    pub kind: Option<String>,
    pub target: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceGroupHopV2 {
    pub group: String,
    pub kind: String,
    pub selected: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceOutboundHopV2 {
    pub node: String,
    pub protocol: String,
    pub healthy: Option<bool>,
    pub rtt_ms: Option<u64>,
    pub ewma_rtt_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTraceV2 {
    #[serde(deserialize_with = "runtime_version")]
    pub schema_version: u32,
    pub origin: String,
    pub status: String,
    pub profile_id: Option<String>,
    pub input: Option<TraceInputV2>,
    pub mode: Option<String>,
    pub dns_step: Option<TraceDnsStepV2>,
    pub rule_step: Option<TraceRuleStepV2>,
    pub group_hops: Vec<TraceGroupHopV2>,
    pub outbound_chain: Vec<TraceOutboundHopV2>,
    pub final_action: Option<String>,
    pub error: Option<ContractErrorV2>,
}

/// A route decision is not a measured hop path. Only a connection-backed
/// query is an observation; a trace against live policy is still a prediction.
pub fn redacted_route(doc: &Value, live: bool, observed: bool) -> Option<Value> {
    if doc["status"] != "ok" || !doc["error"].is_null()
        || doc["origin"] != if live { "live_runtime" } else { "offline_profile" }
        || doc["input"]["connection_id"].as_u64().is_some() != observed || (observed && !live) { return None; }
    let source = if observed { "connection" } else if live { "runtime_policy" } else { "offline_profile" };
    let mode = match doc["mode"].as_str()? {
        m @ ("direct" | "global" | "rule") => m,
        _ => return None,
    };
    let rule = &doc["rule_step"];
    let status = match rule["status"].as_str()? {
        r @ ("matched" | "bypassed_by_mode" | "needs_address" | "no_match") => r,
        _ => return None,
    };
    let action = match doc["final_action"].as_str() {
        Some(a @ ("direct" | "proxy" | "reject" | "reject_drop")) => Some(a),
        None if doc["final_action"].is_null() && matches!(status, "needs_address" | "no_match") => None,
        _ => return None,
    };
    let rule_kind = rule["kind"].as_str().and_then(|s| {
        let kind: cn_ir::model::RuleType = serde_json::from_value(Value::String(s.to_owned())).ok()?;
        Some(rule_type_slug(kind))
    });
    Some(json!({"schema_version":1, "kind":"route", "source":source, "mode":mode,
        "rule_status":status, "rule_index":rule["rule_index"].as_u64(), "rule_kind":rule_kind,
        "group_hops":doc["group_hops"].as_array()?.len(), "outbound_hops":doc["outbound_chain"].as_array()?.len(),
        "action":action}))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDiffEntryV2 {
    pub name: String,
    pub protocol: String,
    pub dialer_proxy: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDiffChangedV2 {
    pub name: String,
    pub old_protocol: String,
    pub new_protocol: String,
    pub endpoint_changed: bool,
    pub dialer_proxy_changed: bool,
    pub settings_changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodesDiffSummaryV2 {
    pub added: Vec<NodeDiffEntryV2>,
    pub removed: Vec<NodeDiffEntryV2>,
    pub changed: Vec<NodeDiffChangedV2>,
    pub unchanged_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDiffEntryV2 {
    pub name: String,
    pub kind: String,
    pub default_member: Option<String>,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDiffChangedV2 {
    pub name: String,
    pub old_kind: String,
    pub new_kind: String,
    pub old_default: Option<String>,
    pub new_default: Option<String>,
    pub added_members: Vec<String>,
    pub removed_members: Vec<String>,
    pub order_changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupsDiffSummaryV2 {
    pub added: Vec<GroupDiffEntryV2>,
    pub removed: Vec<GroupDiffEntryV2>,
    pub changed: Vec<GroupDiffChangedV2>,
    pub unchanged_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesDiffSummaryV2 {
    pub old_count: usize,
    pub new_count: usize,
    pub equal: bool,
    pub order_changed: bool,
    pub added_lines: Vec<String>,
    pub removed_lines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRouteChangeV2 {
    pub target: String,
    pub old_rule_status: String,
    pub new_rule_status: String,
    pub old_rule_target: Option<String>,
    pub new_rule_target: Option<String>,
    pub old_outbound_chain: Vec<String>,
    pub new_outbound_chain: Vec<String>,
    pub old_final_action: Option<String>,
    pub new_final_action: Option<String>,
}

/// Lines include their terminators. A zero-length span means insertion or
/// deletion; these are enclosing ranges, not a count of individual edits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRange {
    pub old_lines: usize,
    pub new_lines: usize,
    pub first_line: Option<usize>,
    pub old_span: usize,
    pub new_span: usize,
}

pub(crate) fn source_range(old: &[u8], new: &[u8]) -> SourceRange {
    let left = old.split_inclusive(|c| *c == b'\n');
    let right = new.split_inclusive(|c| *c == b'\n');
    let old_lines = left.clone().count();
    let new_lines = right.clone().count();
    let prefix = left.clone().zip(right.clone()).take_while(|(a,b)| a == b).count();
    let suffix = left.rev().zip(right.rev()).take(old_lines.min(new_lines) - prefix)
        .take_while(|(a,b)| a == b).count();
    SourceRange { old_lines, new_lines,
        first_line: (old_lines != prefix || new_lines != prefix).then_some(prefix + 1),
        old_span: old_lines - prefix - suffix, new_span: new_lines - prefix - suffix }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDiffV2 {
    #[serde(deserialize_with = "runtime_version")]
    pub schema_version: u32,
    pub origin: String,
    pub status: String,
    pub old_profile_id: Option<String>,
    pub new_profile_id: Option<String>,
    pub old_mode: Option<String>,
    pub new_mode: Option<String>,
    pub mode_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_range: Option<SourceRange>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub setting_changes: BTreeMap<String, [String; 2]>,
    pub nodes: Option<NodesDiffSummaryV2>,
    pub groups: Option<GroupsDiffSummaryV2>,
    pub rules: Option<RulesDiffSummaryV2>,
    pub evaluated_targets: usize,
    pub target_changes: Vec<TargetRouteChangeV2>,
    pub error: Option<ContractErrorV2>,
}

pub fn routing_mode_slug(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    }
}

pub fn group_kind_slug(kind: GroupKind) -> &'static str {
    match kind {
        GroupKind::Select => "select",
        GroupKind::UrlTest => "url-test",
        GroupKind::Fallback => "fallback",
        GroupKind::LoadBalance => "load-balance",
        GroupKind::SmartEwma => "smart-ewma",
    }
}

pub fn protocol_slug(kind: ProtocolKind) -> &'static str {
    match kind {
        ProtocolKind::Direct => "direct",
        ProtocolKind::Reject => "reject",
        ProtocolKind::RejectDrop => "reject-drop",
        ProtocolKind::Http => "http",
        ProtocolKind::Socks4 => "socks4",
        ProtocolKind::Socks4a => "socks4a",
        ProtocolKind::Socks5 => "socks5",
        ProtocolKind::Shadowsocks => "ss",
        ProtocolKind::ShadowsocksR => "ssr",
        ProtocolKind::Snell => "snell",
        ProtocolKind::Vmess => "vmess",
        ProtocolKind::Vless => "vless",
        ProtocolKind::Trojan => "trojan",
        ProtocolKind::Hysteria => "hysteria",
        ProtocolKind::Hysteria2 => "hysteria2",
        ProtocolKind::Tuic => "tuic",
        ProtocolKind::AnyTls => "anytls",
        ProtocolKind::ShadowTls => "shadowtls",
        ProtocolKind::NaiveProxy => "naive",
        ProtocolKind::Mieru => "mieru",
        ProtocolKind::Juicity => "juicity",
        ProtocolKind::Masque => "masque",
        ProtocolKind::Ssh => "ssh",
        ProtocolKind::WireGuard => "wireguard",
        ProtocolKind::AmneziaWg => "amnezia-wg",
        ProtocolKind::Tailscale => "tailscale",
    }
}

pub fn rule_type_slug(kind: RuleType) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{kind:?}"))
}

fn is_builtin_node_name(name: &str) -> bool {
    matches!(name, "DIRECT" | "REJECT" | "REJECT-DROP")
}

fn parse_ir_bounded(
    format: &str,
    bytes: &[u8],
    dirs: Option<(&Path, &Path)>,
) -> Result<(String, IrProfile), (Option<String>, &'static str)> {
    if bytes.is_empty() {
        return Err((None, "empty_profile"));
    }
    if bytes.len() > MAX_PROFILE_BYTES {
        return Err((None, "input_too_large"));
    }
    let profile_id = hex::encode(digest(&SHA256, bytes).as_ref());
    let Ok(input) = std::str::from_utf8(bytes) else {
        return Err((Some(profile_id), "invalid_encoding"));
    };
    let parsed = match format {
        "clash" if dirs.is_some() => {
            dirs.and_then(|(_, state)| cn_ir::clash::import_clash_cached(input, state).ok())
        }
        "surge" if dirs.is_some() => dirs.and_then(|(base, state)| {
            cn_ir::surge::import_surge_cached(input, Some(base), Some(state))
                .ok()
                .map(|p| p.0)
        }),
        "clash" => import_clash_yaml(input).ok(),
        "singbox" => import_singbox_json(input).ok(),
        "surge" => import_surge_conf(input).ok(),
        _ => return Err((Some(profile_id), "unsupported_format")),
    };
    match parsed {
        Some(profile) => Ok((profile_id, profile)),
        None => Err((Some(profile_id), "invalid_profile")),
    }
}

fn validate_trace_query(query: &Query<'_>) -> bool {
    if query.domain.is_none() && query.destination.is_none() {
        return false;
    }
    if let Some(name) = query.domain {
        if name.is_empty()
            || name.len() > 255
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return false;
        }
    }
    if let Some(net) = query.network {
        if !matches!(net, "tcp" | "udp") {
            return false;
        }
    }
    true
}

fn group_default_member(group: &OutboundGroup) -> Option<&str> {
    if group.proxies.is_empty() {
        return None;
    }
    match group.kind {
        GroupKind::Select => match &group.selected {
            Some(chosen) if group.proxies.iter().any(|m| m == chosen) => Some(chosen.as_str()),
            Some(_) => None,
            None => Some(group.proxies[0].as_str()),
        },
        GroupKind::Fallback
        | GroupKind::UrlTest
        | GroupKind::LoadBalance
        | GroupKind::SmartEwma => Some(group.proxies[0].as_str()),
    }
}

fn synthesized_global_default(profile: &IrProfile) -> &str {
    if let Some(first_group) = profile.groups.first() {
        return first_group.name.as_str();
    }
    for node in &profile.nodes {
        if !is_builtin_node_name(&node.name) {
            return node.name.as_str();
        }
    }
    "DIRECT"
}

fn resolve_ir_leaf<'a>(
    profile: &'a IrProfile,
    start_target: &'a str,
    mut group_hops: Option<&mut Vec<TraceGroupHopV2>>,
) -> Result<&'a str, &'static str> {
    let mut current = start_target;
    let mut visited = HashSet::new();
    loop {
        if visited.len() > MAX_GROUP_HOPS {
            return Err("invalid_profile");
        }
        if let Some(group) = profile.find_group(current) {
            if !visited.insert(current) {
                return Err("invalid_profile");
            }
            let Some(chosen) = group_default_member(group) else {
                return Err("invalid_profile");
            };
            if let Some(hops) = group_hops.as_deref_mut() {
                hops.push(TraceGroupHopV2 {
                    group: group.name.clone(),
                    kind: group_kind_slug(group.kind).to_string(),
                    selected: chosen.to_string(),
                });
            }
            current = chosen;
            continue;
        }
        if current == "GLOBAL" && profile.find_node("GLOBAL").is_none() {
            if !visited.insert("GLOBAL") {
                return Err("invalid_profile");
            }
            let chosen = synthesized_global_default(profile);
            if let Some(hops) = group_hops.as_deref_mut() {
                hops.push(TraceGroupHopV2 {
                    group: "GLOBAL".to_string(),
                    kind: "select".to_string(),
                    selected: chosen.to_string(),
                });
            }
            current = chosen;
            continue;
        }
        return Ok(current);
    }
}

fn resolve_ir_target_chain(
    profile: &IrProfile,
    start_target: &str,
) -> Result<(Vec<TraceGroupHopV2>, Vec<TraceOutboundHopV2>, String), &'static str> {
    let mut group_hops = Vec::new();
    let leaf = resolve_ir_leaf(profile, start_target, Some(&mut group_hops))?;
    if let Some(node) = profile.find_node(leaf) {
        match &node.settings {
            OutboundSettings::Direct => return Ok((group_hops, Vec::new(), "direct".to_string())),
            OutboundSettings::Reject {
                drop_silently: false,
            } => return Ok((group_hops, Vec::new(), "reject".to_string())),
            OutboundSettings::Reject {
                drop_silently: true,
            } => return Ok((group_hops, Vec::new(), "reject_drop".to_string())),
            _ => {}
        }

        let mut rev_chain = Vec::new();
        let mut seen_nodes = HashSet::new();
        let mut cur_node = node;
        loop {
            if !seen_nodes.insert(cur_node.name.as_str()) || seen_nodes.len() > MAX_DIALER_HOPS {
                return Err("invalid_profile");
            }
            rev_chain.push(TraceOutboundHopV2 {
                node: cur_node.name.clone(),
                protocol: protocol_slug(cur_node.kind()).to_string(),
                healthy: None,
                rtt_ms: None,
                ewma_rtt_ms: None,
            });
            let Some(via) = cur_node.dialer_proxy.as_deref() else {
                break;
            };
            let detour_leaf = resolve_ir_leaf(profile, via, None)?;
            let Some(detour_node) = profile.find_node(detour_leaf) else {
                return Err("invalid_profile");
            };
            if matches!(
                detour_node.settings,
                OutboundSettings::Direct | OutboundSettings::Reject { .. }
            ) {
                return Err("invalid_profile");
            }
            cur_node = detour_node;
        }
        rev_chain.reverse();
        return Ok((group_hops, rev_chain, "proxy".to_string()));
    }

    match leaf {
        "DIRECT" => Ok((group_hops, Vec::new(), "direct".to_string())),
        "REJECT" => Ok((group_hops, Vec::new(), "reject".to_string())),
        "REJECT-DROP" => Ok((group_hops, Vec::new(), "reject_drop".to_string())),
        _ => Err("invalid_profile"),
    }
}

fn failed_trace(origin: &str, profile_id: Option<String>, category: &str) -> RouteTraceV2 {
    RouteTraceV2 {
        schema_version: RUNTIME_CONTRACT_SCHEMA_VERSION,
        origin: origin.to_string(),
        status: "error".to_string(),
        profile_id,
        input: None,
        mode: None,
        dns_step: None,
        rule_step: None,
        group_hops: Vec::new(),
        outbound_chain: Vec::new(),
        final_action: None,
        error: Some(ContractErrorV2 {
            category: category.to_string(),
        }),
    }
}

pub fn trace_offline(format: &str, bytes: &[u8], query: &Query<'_>) -> Value {
    trace_offline_with_assets(format, bytes, query, None, None, None)
}

pub fn trace_offline_with_assets(
    format: &str,
    bytes: &[u8],
    query: &Query<'_>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
) -> Value {
    trace_offline_cached(
        format,
        bytes,
        query,
        rule_set_dir,
        geoip_path,
        geosite_path,
        None,
    )
}

pub fn trace_offline_cached(
    format: &str,
    bytes: &[u8],
    query: &Query<'_>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
    dirs: Option<(&Path, &Path)>,
) -> Value {
    let (profile_id, profile) = match parse_ir_bounded(format, bytes, dirs) {
        Ok(pair) => pair,
        Err((pid, category)) => return json!(failed_trace("offline_profile", pid, category)),
    };
    if !validate_trace_query(query) {
        return json!(failed_trace(
            "offline_profile",
            Some(profile_id),
            "invalid_query"
        ));
    }
    let trace = evaluate_profile_trace(
        &profile,
        Some(profile_id.clone()),
        query,
        rule_set_dir,
        geoip_path,
        geosite_path,
    )
    .unwrap_or_else(|category| failed_trace("offline_profile", Some(profile_id), category));
    let mut doc = serde_json::to_value(trace).unwrap_or_else(|_| {
        json!({
            "schema_version": RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "offline_profile",
            "status": "error",
            "error": { "category": "serialization_failed" }
        })
    });
    if let Some(hops) = doc["group_hops"].as_array_mut() {
        for hop in hops {
            if let Some(group) = profile
                .groups
                .iter()
                .find(|g| hop["group"] == g.name && g.selection != Default::default())
            {
                hop["members"] = json!(group.proxies);
            }
        }
    }
    doc
}

fn evaluate_profile_trace(
    profile: &IrProfile,
    profile_id: Option<String>,
    query: &Query<'_>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
) -> Result<RouteTraceV2, &'static str> {
    let target_label = query
        .domain
        .map(str::to_owned)
        .or_else(|| query.destination.map(|ip| ip.to_string()))
        .unwrap_or_default();
    let input = TraceInputV2 {
        target: target_label,
        domain: query.domain.map(str::to_owned),
        ip: query.destination.map(|ip| ip.to_string()),
        port: query.dst_port,
        network: query.network.unwrap_or("tcp").to_string(),
        process: query.process_name.or(query.process_path).map(str::to_owned),
        connection_id: None,
    };
    let dns_step = TraceDnsStepV2 {
        status: "estimated".to_string(),
        recovered_domain: None,
        mapped_fake_ip: None,
        resolved_ip: query.destination.map(|ip| ip.to_string()),
    };

    let (rule_step, group_hops, outbound_chain, final_action) = match profile.mode {
        RoutingMode::Direct => (
            TraceRuleStepV2 {
                sub_rules: Vec::new(),
                status: "bypassed_by_mode".to_string(),
                rule_index: None,
                kind: None,
                target: Some("DIRECT".to_string()),
            },
            Vec::new(),
            Vec::new(),
            Some("direct".to_string()),
        ),
        RoutingMode::Global => {
            let (ghops, ochain, action) = resolve_ir_target_chain(profile, "GLOBAL")?;
            (
                TraceRuleStepV2 {
                    sub_rules: Vec::new(),
                    status: "bypassed_by_mode".to_string(),
                    rule_index: None,
                    kind: None,
                    target: Some("GLOBAL".to_string()),
                },
                ghops,
                ochain,
                Some(action),
            )
        }
        RoutingMode::Rule => {
            let catalog =
                RuleCatalog::from_profile(profile, rule_set_dir, geoip_path, geosite_path)
                    .map_err(|_| "invalid_profile")?;
            let table =
                RuleTable::compile_profile(profile, &catalog).map_err(|_| "invalid_profile")?;
            match table.evaluate(query) {
                Decision::Matched {
                    index,
                    kind,
                    target,
                } => {
                    let (ghops, ochain, action) = resolve_ir_target_chain(profile, target)?;
                    (
                        TraceRuleStepV2 {
                            sub_rules: table.explain_sub_rules(index, query),
                            status: "matched".to_string(),
                            rule_index: Some(index),
                            kind: Some(rule_type_slug(kind)),
                            target: Some(target.to_string()),
                        },
                        ghops,
                        ochain,
                        Some(action),
                    )
                }
                Decision::NeedsAddress { index } => (
                    TraceRuleStepV2 {
                        sub_rules: table.explain_sub_rules(index, query),
                        status: "needs_address".to_string(),
                        rule_index: Some(index),
                        kind: None,
                        target: None,
                    },
                    Vec::new(),
                    Vec::new(),
                    None,
                ),
                Decision::NoMatch => (
                    TraceRuleStepV2 {
                        sub_rules: Vec::new(),
                        status: "no_match".to_string(),
                        rule_index: None,
                        kind: None,
                        target: None,
                    },
                    Vec::new(),
                    Vec::new(),
                    None,
                ),
            }
        }
    };

    Ok(RouteTraceV2 {
        schema_version: RUNTIME_CONTRACT_SCHEMA_VERSION,
        origin: "offline_profile".to_string(),
        status: "ok".to_string(),
        profile_id,
        input: Some(input),
        mode: Some(routing_mode_slug(profile.mode).to_string()),
        dns_step: Some(dns_step),
        rule_step: Some(rule_step),
        group_hops,
        outbound_chain,
        final_action,
        error: None,
    })
}

fn failed_diff(old_id: Option<String>, new_id: Option<String>, category: &str) -> ProfileDiffV2 {
    ProfileDiffV2 {
        schema_version: RUNTIME_CONTRACT_SCHEMA_VERSION,
        origin: "offline_profile".to_string(),
        status: "error".to_string(),
        old_profile_id: old_id,
        new_profile_id: new_id,
        old_mode: None,
        new_mode: None,
        mode_changed: false,
        source_range: None,
        setting_changes: BTreeMap::new(),
        nodes: None,
        groups: None,
        rules: None,
        evaluated_targets: 0,
        target_changes: Vec::new(),
        error: Some(ContractErrorV2 {
            category: category.to_string(),
        }),
    }
}

pub fn diff_profiles(
    old_format: &str,
    old_bytes: &[u8],
    new_format: &str,
    new_bytes: &[u8],
    sample_targets: &[String],
) -> Value {
    let report = diff_profiles_typed(old_format, old_bytes, new_format, new_bytes, sample_targets);
    serde_json::to_value(report).unwrap_or_else(|_| {
        json!({
            "schema_version": RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "offline_profile",
            "status": "error",
            "error": { "category": "serialization_failed" }
        })
    })
}

fn setting_changes(old: &IrProfile, new: &IrProfile) -> BTreeMap<String, [String; 2]> {
    let mut changes = BTreeMap::new();
    let dns_mode = |fake_ip: bool| if fake_ip { "fake-ip" } else { "redir-host" };
    for (key, before, after) in [
        ("mixed-port", old.mixed_port.to_string(), new.mixed_port.to_string()),
        ("allow-lan", old.allow_lan.to_string(), new.allow_lan.to_string()),
        ("ipv6", old.ipv6.to_string(), new.ipv6.to_string()),
        ("dns.enable", old.dns.enable.to_string(), new.dns.enable.to_string()),
        ("dns.ipv6", old.dns.ipv6.to_string(), new.dns.ipv6.to_string()),
        ("dns.enhanced-mode", dns_mode(old.dns.fake_ip_enabled).into(), dns_mode(new.dns.fake_ip_enabled).into()),
    ] {
        if before != after {
            changes.insert(key.to_owned(), [before, after]);
        }
    }
    if old.log_level != new.log_level {
        let levels = [&old.log_level, &new.log_level].map(|level| match level.as_str() {
            "debug" | "info" | "warning" | "error" | "silent" => level.clone(),
            _ => "unknown".to_owned(),
        });
        changes.insert("log-level".to_owned(), levels);
    }
    changes
}

fn rule_changes(old: &[RuleSpec], new: &[RuleSpec]) -> RulesDiffSummaryV2 {
    let mut diff = RulesDiffSummaryV2 {
        old_count: old.len(),
        new_count: new.len(),
        equal: old == new,
        order_changed: false,
        added_lines: Vec::new(),
        removed_lines: Vec::new(),
    };
    if diff.equal {
        return diff;
    }

    // Queue occurrences in file order. Compare the same parsed fields as `equal`;
    // only the bounded, unmatched details need to be rendered as Clash lines.
    const MATCHED: usize = usize::MAX;
    let mut first = HashMap::new();
    let mut next = vec![old.len(); old.len()]; // old.len() terminates each queue
    for (i, rule) in old.iter().enumerate().rev() {
        if let Some(later) = first.insert(rule, i) {
            next[i] = later;
        }
    }
    let mut previous = 0;
    for rule in new {
        if let Some(i) = first.get_mut(rule).filter(|i| **i < old.len()) {
            diff.order_changed |= *i < previous;
            previous = *i;
            *i = std::mem::replace(&mut next[previous], MATCHED);
        } else if diff.added_lines.len() < MAX_DIFF_RULE_LINES {
            diff.added_lines.push(rule.to_clash_line());
        }
    }
    diff.removed_lines = old.iter().zip(next)
        .filter(|(_, link)| *link != MATCHED)
        .take(MAX_DIFF_RULE_LINES)
        .map(|(rule, _)| rule.to_clash_line())
        .collect();
    diff
}

fn diff_profiles_typed(
    old_format: &str,
    old_bytes: &[u8],
    new_format: &str,
    new_bytes: &[u8],
    sample_targets: &[String],
) -> ProfileDiffV2 {
    let (old_id, old_ir) = match parse_ir_bounded(old_format, old_bytes, None) {
        Ok(pair) => pair,
        Err((oid, cat)) => return failed_diff(oid, None, cat),
    };
    let (new_id, new_ir) = match parse_ir_bounded(new_format, new_bytes, None) {
        Ok(pair) => pair,
        Err((nid, cat)) => return failed_diff(Some(old_id), nid, cat),
    };

    // 1. Compare nodes (excluding built-ins; redacted so zero secrets appear in output).
    let old_nodes: BTreeMap<&str, &cn_ir::model::OutboundNode> = old_ir
        .nodes
        .iter()
        .filter(|n| !is_builtin_node_name(&n.name))
        .map(|n| (n.name.as_str(), n))
        .collect();
    let new_nodes: BTreeMap<&str, &cn_ir::model::OutboundNode> = new_ir
        .nodes
        .iter()
        .filter(|n| !is_builtin_node_name(&n.name))
        .map(|n| (n.name.as_str(), n))
        .collect();

    let mut nodes_added = Vec::new();
    let mut nodes_removed = Vec::new();
    let mut nodes_changed = Vec::new();
    let mut nodes_unchanged = 0usize;

    for (&name, &node) in &new_nodes {
        if !old_nodes.contains_key(name) {
            nodes_added.push(NodeDiffEntryV2 {
                name: name.to_string(),
                protocol: protocol_slug(node.kind()).to_string(),
                dialer_proxy: node.dialer_proxy.clone(),
            });
        }
    }
    for (&name, &old_node) in &old_nodes {
        match new_nodes.get(name) {
            None => nodes_removed.push(NodeDiffEntryV2 {
                name: name.to_string(),
                protocol: protocol_slug(old_node.kind()).to_string(),
                dialer_proxy: old_node.dialer_proxy.clone(),
            }),
            Some(&new_node) => {
                if old_node == new_node {
                    nodes_unchanged += 1;
                } else {
                    let endpoint_changed =
                        old_node.server != new_node.server || old_node.port != new_node.port;
                    let dialer_proxy_changed = old_node.dialer_proxy != new_node.dialer_proxy;
                    let settings_changed = old_node.settings != new_node.settings
                        || old_node.tls != new_node.tls
                        || old_node.udp != new_node.udp;
                    nodes_changed.push(NodeDiffChangedV2 {
                        name: name.to_string(),
                        old_protocol: protocol_slug(old_node.kind()).to_string(),
                        new_protocol: protocol_slug(new_node.kind()).to_string(),
                        endpoint_changed,
                        dialer_proxy_changed,
                        settings_changed,
                    });
                }
            }
        }
    }

    // 2. Compare policy groups.
    let old_groups: BTreeMap<&str, &OutboundGroup> =
        old_ir.groups.iter().map(|g| (g.name.as_str(), g)).collect();
    let new_groups: BTreeMap<&str, &OutboundGroup> =
        new_ir.groups.iter().map(|g| (g.name.as_str(), g)).collect();

    let mut groups_added = Vec::new();
    let mut groups_removed = Vec::new();
    let mut groups_changed = Vec::new();
    let mut groups_unchanged = 0usize;

    for (&name, &grp) in &new_groups {
        if !old_groups.contains_key(name) {
            groups_added.push(GroupDiffEntryV2 {
                name: name.to_string(),
                kind: group_kind_slug(grp.kind).to_string(),
                default_member: group_default_member(grp).map(str::to_owned),
                members: grp.proxies.clone(),
            });
        }
    }
    for (&name, &old_g) in &old_groups {
        match new_groups.get(name) {
            None => groups_removed.push(GroupDiffEntryV2 {
                name: name.to_string(),
                kind: group_kind_slug(old_g.kind).to_string(),
                default_member: group_default_member(old_g).map(str::to_owned),
                members: old_g.proxies.clone(),
            }),
            Some(&new_g) => {
                let old_def = group_default_member(old_g).map(str::to_owned);
                let new_def = group_default_member(new_g).map(str::to_owned);
                let old_set: HashSet<&str> = old_g.proxies.iter().map(String::as_str).collect();
                let new_set: HashSet<&str> = new_g.proxies.iter().map(String::as_str).collect();
                let added_members: Vec<String> = new_g
                    .proxies
                    .iter()
                    .filter(|m| !old_set.contains(m.as_str()))
                    .cloned()
                    .collect();
                let removed_members: Vec<String> = old_g
                    .proxies
                    .iter()
                    .filter(|m| !new_set.contains(m.as_str()))
                    .cloned()
                    .collect();
                let order_changed = old_g.proxies != new_g.proxies
                    && added_members.is_empty()
                    && removed_members.is_empty();
                if old_g.kind == new_g.kind
                    && old_def == new_def
                    && added_members.is_empty()
                    && removed_members.is_empty()
                    && !order_changed
                {
                    groups_unchanged += 1;
                } else {
                    groups_changed.push(GroupDiffChangedV2 {
                        name: name.to_string(),
                        old_kind: group_kind_slug(old_g.kind).to_string(),
                        new_kind: group_kind_slug(new_g.kind).to_string(),
                        old_default: old_def,
                        new_default: new_def,
                        added_members,
                        removed_members,
                        order_changed,
                    });
                }
            }
        }
    }

    // 3. Compare rules before sampling routes, releasing the index first.
    let rules = rule_changes(&old_ir.rules, &new_ir.rules);

    // 4. Evaluate sample_targets against both profiles and surface any decision/chain change.
    let mut evaluated_targets = 0usize;
    let mut target_changes = Vec::new();
    for raw_target in sample_targets {
        let trimmed = raw_target.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed_ip = trimmed.parse::<IpAddr>().ok();
        let q = Query {
            domain: parsed_ip.is_none().then_some(trimmed),
            destination: parsed_ip,
            network: Some("tcp"),
            ..Query::default()
        };
        if !validate_trace_query(&q) {
            return failed_diff(Some(old_id), Some(new_id), "invalid_query");
        }
        let old_trace = match evaluate_profile_trace(&old_ir, None, &q, None, None, None) {
            Ok(t) => t,
            Err(cat) => return failed_diff(Some(old_id), Some(new_id), cat),
        };
        let new_trace = match evaluate_profile_trace(&new_ir, None, &q, None, None, None) {
            Ok(t) => t,
            Err(cat) => return failed_diff(Some(old_id), Some(new_id), cat),
        };
        evaluated_targets += 1;

        let old_rs = old_trace
            .rule_step
            .as_ref()
            .map(|r| r.status.clone())
            .unwrap_or_default();
        let new_rs = new_trace
            .rule_step
            .as_ref()
            .map(|r| r.status.clone())
            .unwrap_or_default();
        let old_rt = old_trace.rule_step.as_ref().and_then(|r| r.target.clone());
        let new_rt = new_trace.rule_step.as_ref().and_then(|r| r.target.clone());
        let old_chain: Vec<String> = old_trace
            .outbound_chain
            .iter()
            .map(|h| h.node.clone())
            .collect();
        let new_chain: Vec<String> = new_trace
            .outbound_chain
            .iter()
            .map(|h| h.node.clone())
            .collect();

        if old_rs != new_rs
            || old_rt != new_rt
            || old_chain != new_chain
            || old_trace.final_action != new_trace.final_action
        {
            target_changes.push(TargetRouteChangeV2 {
                target: trimmed.to_string(),
                old_rule_status: old_rs,
                new_rule_status: new_rs,
                old_rule_target: old_rt,
                new_rule_target: new_rt,
                old_outbound_chain: old_chain,
                new_outbound_chain: new_chain,
                old_final_action: old_trace.final_action,
                new_final_action: new_trace.final_action,
            });
        }
    }

    ProfileDiffV2 {
        schema_version: RUNTIME_CONTRACT_SCHEMA_VERSION,
        origin: "offline_profile".to_string(),
        status: "ok".to_string(),
        old_profile_id: Some(old_id),
        new_profile_id: Some(new_id),
        old_mode: Some(routing_mode_slug(old_ir.mode).to_string()),
        new_mode: Some(routing_mode_slug(new_ir.mode).to_string()),
        mode_changed: old_ir.mode != new_ir.mode,
        source_range: Some(source_range(old_bytes, new_bytes)),
        setting_changes: setting_changes(&old_ir, &new_ir),
        nodes: Some(NodesDiffSummaryV2 {
            added: nodes_added,
            removed: nodes_removed,
            changed: nodes_changed,
            unchanged_count: nodes_unchanged,
        }),
        groups: Some(GroupsDiffSummaryV2 {
            added: groups_added,
            removed: groups_removed,
            changed: groups_changed,
            unchanged_count: groups_unchanged,
        }),
        rules: Some(rules),
        evaluated_targets,
        target_changes,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_capabilities_require_explicit_support() {
        for (host, tun, local_port) in [
            ("apple", true, false),
            ("android", true, false),
            ("harmony", true, false),
            ("windows", false, true),
            ("linux", false, true),
            ("cli", false, true),
        ] {
            let takeover = TakeoverCapabilities {
                tun,
                local_port,
                system_proxy: false,
            };
            let caps = Capabilities::for_host(takeover, true);
            assert_eq!(
                caps,
                Capabilities {
                    takeover,
                    traffic_history: true,
                    ..Default::default()
                },
                "{host}"
            );
            assert_eq!(
                takeover.available(),
                if tun {
                    vec![TakeoverMode::Tun]
                } else {
                    vec![TakeoverMode::LocalPort]
                }
            );
        }
    }

    #[test]
    fn legacy_snapshot_derives_mode_without_granting_capabilities() {
        let mut doc = json!({
            "schema_version":2, "origin":"live_runtime", "status":"ok", "sampled_unix_ms":0,
            "mode":"rule", "engine":"rust", "rule_count":0,
            "takeover":{"network_scope":"local", "dns_enabled":false, "sniff_enabled":false},
            "traffic":{"up_bps":0,"down_bps":0,"bytes_uploaded":0,"bytes_downloaded":0,"history":[]},
            "counts":{"active_connections":0,"total_connections":0,"direct_connections":0,"proxied_connections":0,"rejected_connections":0},
            "groups":{},"group_order":[],"nodes":{},"connections":[],"events":[]
        });
        for (tun, listening, mode) in [
            (false, false, TakeoverMode::Off),
            (false, true, TakeoverMode::LocalPort),
            (true, true, TakeoverMode::Tun),
        ] {
            doc["takeover"]["tun_active"] = json!(tun);
            doc["takeover"]["proxy_listening"] = json!(listening);
            let mut snap: RuntimeSnapshotV2 = serde_json::from_value(doc.clone()).unwrap();
            assert_eq!(snap.capabilities, Capabilities::default());
            assert_eq!(snap.takeover.mode, mode);
            assert!(snap.takeover.available.is_empty());
            assert_eq!(snap.takeover.guard(), RuntimeGuard::Unknown);
            assert_eq!(snap.takeover.dns_mode, None);
            assert!(json!(snap)["takeover"].get("kill_switch").is_none());
            assert!(snap.requests.is_empty());
            snap.schema_version = 3;
            assert_eq!(
                serde_json::from_value::<RuntimeSnapshotV2>(json!(snap)).unwrap(),
                snap
            );
        }
        doc["takeover"]["dns_enabled"] = json!(true);
        for value in [json!(false), json!("unknown"), Value::Null, json!({})] {
            doc["takeover"]["dns_mode"] = value;
            let live: RuntimeSnapshotV2 = serde_json::from_value(doc.clone()).unwrap();
            assert!(live.takeover.dns_enabled && live.takeover.dns_mode.is_none());
        }
        for version in [1, 4] {
            doc["schema_version"] = json!(version);
            assert!(serde_json::from_value::<RuntimeSnapshotV2>(doc.clone()).is_err());
        }
    }

    #[test]
    fn malformed_guard_does_not_hide_the_listener_or_claim_it_can_forward() {
        let mut doc = json!({
            "mode":"local_port", "available":["local_port"], "proxy_listening":true,
            "tun_active":false, "network_scope":"local", "dns_enabled":true, "sniff_enabled":false
        });
        for (enabled, tripped, expected) in [
            (json!(false), json!(false), RuntimeGuard::Off),
            (json!(true), json!(false), RuntimeGuard::Armed),
            (json!(true), json!(true), RuntimeGuard::Blocked),
            (json!(false), json!(true), RuntimeGuard::Unknown),
            (json!(true), json!(null), RuntimeGuard::Unknown),
            (json!("false"), json!(false), RuntimeGuard::Unknown),
            (json!(true), json!(0), RuntimeGuard::Unknown),
        ] {
            doc["kill_switch"] = enabled;
            doc["kill_switch_tripped"] = tripped;
            let takeover: TakeoverSnapshotV2 = serde_json::from_value(doc.clone()).unwrap();
            assert!(takeover.proxy_listening && takeover.dns_enabled);
            assert_eq!(takeover.guard(), expected);
            let replay: TakeoverSnapshotV2 = serde_json::from_value(json!(takeover)).unwrap();
            assert_eq!(replay.guard(), expected);
        }
    }

    #[test]
    fn v3_snapshot_round_trips_the_request_log() {
        let doc = json!({
            "schema_version":3, "origin":"live_runtime", "status":"ok", "sampled_unix_ms":0,
            "mode":"rule", "engine":"rust-native", "rule_count":1,
            "capabilities":{"takeover":{"tun":false,"system_proxy":false,"local_port":true},
                "requests":true,"modules":false,"rewrite":false,"scripts":false,"mitm":false,
                "subscriptions":false,"traffic_history":true,"path_probe":false},
            "takeover":{"network_scope":"standard","dns_enabled":false,"sniff_enabled":false,
                "proxy_listening":true, "tun_active":false},
            "traffic":{"up_bps":0,"down_bps":0,"bytes_uploaded":0,"bytes_downloaded":0,"history":[]},
            "counts":{"active_connections":0,"total_connections":1,"direct_connections":1,"proxied_connections":0,"rejected_connections":0},
            "groups":{},"group_order":[],"nodes":{},"connections":[],"events":[],
            "requests":[{"seq":1,"unix_ms":5,"connection_id":2,"protocol":"https",
                "url":"secure.test","rule":"MATCH[0]"}]
        });
        let snap: RuntimeSnapshotV2 = serde_json::from_value(doc).unwrap();
        assert!(snap.capabilities.requests);
        let req = &snap.requests[0];
        assert!(req.failure.is_none());
        assert!(json!(req).get("failure").is_none());
        assert_eq!(
            (req.method.as_deref(), req.status, req.upload),
            (None, None, 0)
        );
        assert_eq!(
            serde_json::from_value::<RuntimeSnapshotV2>(json!(snap)).unwrap(),
            snap
        );
        let mut empty = snap.clone();
        empty.requests.clear();
        assert!(json!(empty).get("requests").is_none());
    }

    #[test]
    fn node_health_requires_a_connection_outcome_or_probe_not_an_exit_timestamp() {
        let mut node: RuntimeNodeSnapshotV2 = serde_json::from_value(json!({
            "name":"edge", "protocol":"socks5", "udp":false, "healthy":true,
            "active_connections":0, "success_count":0, "failure_count":0,
            "last_sample_unix_ms":42, "handshake_rtt_ms":7, "exit_failed_unix_ms":42
        })).unwrap();
        assert_eq!(node.observed_health(), None);
        node.probe_rtt_ms = Some(0);
        assert_eq!(node.observed_health(), Some(true));
        node.probe_rtt_ms = None;
        node.last_rtt_ms = Some(0);
        assert_eq!(node.observed_health(), Some(true));
        node.last_rtt_ms = None;
        node.healthy = false;
        node.failure_count = 1;
        assert_eq!(node.observed_health(), Some(false));
        node.success_count = 1;
        node.healthy = true;
        assert_eq!(node.observed_health(), Some(true));
    }

    #[test]
    fn node_path_is_optional_and_round_trips() {
        let node = json!({
            "name":"hk","protocol":"trojan","udp":true,"dialer_proxy":null,
            "active_connections":0,"success_count":0,"failure_count":0,"healthy":true,
            "handshake_rtt_ms":null,"probe_rtt_ms":null,"last_rtt_ms":null,"ewma_rtt_ms":null,
            "last_error":null,"last_sample_unix_ms":null,"exit_observation":null
        });
        let plain: RuntimeNodeSnapshotV2 = serde_json::from_value(node.clone()).unwrap();
        assert!(plain.path.is_none());
        assert!(json!(plain).get("path").is_none());
        assert_eq!(json!(plain), node);

        let table = cn_rules::asn::AsnTable::from_csv(
            &b"127.0.0.1,127.0.0.1,4134,Net\n127.0.0.2,127.0.0.2,4809,CN2\n"[..],
        )
        .unwrap();
        let ip = |i| Some(IpAddr::from([127, 0, 0, i]));
        let path =
            cn_rules::asn::summarize(&[(ip(1), Some(1.5)), (None, None), (ip(2), None)], &table);
        let with = RuntimeNodeSnapshotV2 {
            success_ewma_ppm: Some(0),
            disconnect_count: Some(0),
            exit_failed_unix_ms: Some(1234),
            path: Some(path),
            ..plain
        };
        let wire = json!(with);
        assert_eq!(wire["success_ewma_ppm"], 0);
        assert_eq!(wire["disconnect_count"], 0);
        assert_eq!(wire["exit_failed_unix_ms"], 1234);
        assert_eq!(wire["path"]["hops"], 3);
        assert_eq!(wire["path"]["verdict"]["kind"], "optimized");
        assert_eq!(wire["path"]["verdict"]["label"], "CN2 GT");
        assert_eq!(wire["path"]["details"][1]["addr"], Value::Null);
        assert_eq!(wire["path"]["segments"][0]["class"], "backbone");
        assert_eq!(
            serde_json::from_value::<RuntimeNodeSnapshotV2>(wire).unwrap(),
            with
        );
    }

    #[test]
    fn offline_trace_follows_groups_dialer_proxy_chains_and_global_direct_modes_without_leaking_secrets(
    ) {
        let yaml = b"\
proxies:
  - name: entry-socks
    type: socks5
    server: 127.0.0.1
    port: 1080
    username: op-user
    password: super-secret-password-999
  - name: exit-vless
    type: vless
    server: edge.example.com
    port: 443
    uuid: a1b2c3d4-e5f6-47a8-9b0c-112233445566
    tls: true
    dialer-proxy: entry-socks
proxy-groups:
  - name: Outer
    type: select
    proxies: [Inner, DIRECT]
  - name: Inner
    type: url-test
    proxies: [exit-vless]
rules:
  - DOMAIN-SUFFIX,chained.test,Outer
  - IP-CIDR,10.0.0.0/8,DIRECT
  - DOMAIN,drop.test,REJECT-DROP
  - MATCH,REJECT
";

        let q_chain = Query {
            domain: Some("api.chained.test"),
            dst_port: Some(443),
            network: Some("tcp"),
            ..Query::default()
        };
        let trace = trace_offline("clash", yaml, &q_chain);
        assert_eq!(trace["schema_version"], 3);
        assert_eq!(trace["origin"], "offline_profile");
        assert_eq!(trace["status"], "ok");
        assert_eq!(trace["mode"], "rule");
        assert_eq!(trace["dns_step"]["status"], "estimated");
        assert_eq!(
            trace["rule_step"],
            json!({
                "status": "matched",
                "rule_index": 0,
                "kind": "DOMAIN-SUFFIX",
                "target": "Outer"
            })
        );
        assert_eq!(
            trace["group_hops"],
            json!([
                { "group": "Outer", "kind": "select", "selected": "Inner" },
                { "group": "Inner", "kind": "url-test", "selected": "exit-vless" }
            ])
        );
        assert_eq!(
            trace["outbound_chain"],
            json!([
                { "node": "entry-socks", "protocol": "socks5", "healthy": null, "rtt_ms": null, "ewma_rtt_ms": null },
                { "node": "exit-vless", "protocol": "vless", "healthy": null, "rtt_ms": null, "ewma_rtt_ms": null }
            ])
        );
        assert_eq!(trace["final_action"], "proxy");

        let serialized = trace.to_string();
        assert!(!serialized.contains("super-secret-password-999"));
        assert!(!serialized.contains("a1b2c3d4-e5f6-47a8-9b0c-112233445566"));
        assert!(!serialized.contains("op-user"));

        // Needs-address case when domain reaches resolving IP-CIDR rule.
        let q_needs_ip = Query {
            domain: Some("unresolved.example"),
            ..Query::default()
        };
        let needs_trace = trace_offline("clash", yaml, &q_needs_ip);
        assert_eq!(needs_trace["status"], "ok");
        assert_eq!(needs_trace["rule_step"]["status"], "needs_address");
        assert_eq!(needs_trace["rule_step"]["rule_index"], 1);
        assert!(needs_trace["final_action"].is_null());

        // REJECT-DROP case.
        let q_drop = Query {
            domain: Some("drop.test"),
            destination: Some("198.51.100.7".parse().unwrap()),
            ..Query::default()
        };
        let drop_trace = trace_offline("clash", yaml, &q_drop);
        assert_eq!(drop_trace["final_action"], "reject_drop");

        // Global and Direct modes bypass rule table cleanly.
        let global_yaml = b"\
mode: global
proxies:
  - { name: edge-ss, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-128-gcm, password: hidden-ss-password }
proxy-groups:
  - { name: Main, type: select, proxies: [edge-ss] }
rules: ['MATCH,REJECT']
";
        let global_trace = trace_offline("clash", global_yaml, &q_drop);
        assert_eq!(global_trace["status"], "ok");
        assert_eq!(global_trace["mode"], "global");
        assert_eq!(global_trace["rule_step"]["status"], "bypassed_by_mode");
        assert_eq!(global_trace["rule_step"]["target"], "GLOBAL");
        assert_eq!(global_trace["outbound_chain"][0]["node"], "edge-ss");
        assert_eq!(global_trace["final_action"], "proxy");
        assert!(!global_trace.to_string().contains("hidden-ss-password"));

        let direct_yaml = b"mode: direct\nrules: ['MATCH,REJECT']\n";
        let direct_trace = trace_offline("clash", direct_yaml, &q_drop);
        assert_eq!(direct_trace["status"], "ok");
        assert_eq!(direct_trace["mode"], "direct");
        assert_eq!(direct_trace["rule_step"]["status"], "bypassed_by_mode");
        assert_eq!(direct_trace["final_action"], "direct");
    }

    #[test]
    fn dns_review_distinguishes_root_ipv6_and_never_prints_resolvers() {
        let old = b"ipv6: true\ndns: {enable: true, ipv6: false, enhanced-mode: fake-ip, nameserver: [192.0.2.53]}";
        let new = b"ipv6: true\ndns: {enable: false, ipv6: true, enhanced-mode: redir-host}";
        let report = diff_profiles("clash", old, "clash", new, &[]);
        assert_eq!(report["setting_changes"], json!({
            "dns.enable":["true","false"], "dns.ipv6":["false","true"],
            "dns.enhanced-mode":["fake-ip","redir-host"]
        }));
        assert!(!report.to_string().contains("192.0.2.53"));
    }

    #[test]
    fn source_range_retains_line_endings_and_empty_sides_without_serializing_lines() {
        let a = b"# hidden-comment\nmode: rule\nsecret: private\n";
        let b = b"mode: rule\nsecret: private\n";
        let c = b"mode: rule\r\nsecret: private\n";
        for (before, after, first, removed, inserted) in [
            (&a[..], &b[..], Some(1), 1, 0), (b, a, Some(1), 0, 1), (b, c, Some(1), 1, 1),
            (b, &b[..b.len()-1], Some(2), 1, 1), (c, c, None, 0, 0),
        ] {
            let report = diff_profiles("clash", before, "clash", after, &[]);
            let delta = &report["source_range"];
            assert_eq!(delta["first_line"], json!(first));
            assert_eq!(delta["old_span"], removed);
            assert_eq!(delta["new_span"], inserted);
            assert!(!report.to_string().contains("hidden-comment") && !report.to_string().contains("private"));
        }
    }

    #[test]
    fn offline_settings_are_allowlisted_and_legacy_diffs_still_decode() {
        let old = b"mixed-port: 7890\nallow-lan: false\nsecret: private\nlog-level: private";
        let new = b"mixed-port: 7891\nallow-lan: true\nsecret: other\nlog-level: info";
        let mut report = diff_profiles("clash", old, "clash", new, &[]);
        assert_eq!(report["setting_changes"], json!({
            "mixed-port":["7890","7891"], "allow-lan":["false","true"],
            "log-level":["unknown","info"]
        }));
        assert!(!report.to_string().contains("private"));
        report.as_object_mut().unwrap().remove("setting_changes");
        report.as_object_mut().unwrap().remove("source_range");
        let legacy: ProfileDiffV2 = serde_json::from_value(report).unwrap();
        assert!(legacy.setting_changes.is_empty());
        assert!(legacy.source_range.is_none());
    }

    #[test]
    fn rule_diff_pairs_repetitions_before_comparing_order() {
        let compare = |old: &str, new: &str| {
            let yaml = |letters: &str| {
                let mut text = String::from("rules:\n");
                for ch in letters.chars() {
                    text.push_str(&format!("  - DOMAIN,{ch}.test,DIRECT\n"));
                }
                text.push_str("  - MATCH,REJECT\n");
                text
            };
            diff_profiles_typed("clash", yaml(old).as_bytes(), "clash", yaml(new).as_bytes(), &[])
                .rules.unwrap()
        };
        let a = "DOMAIN,a.test,DIRECT";
        let b = "DOMAIN,b.test,DIRECT";
        let inserted = compare("ab", "aab");
        assert!(!inserted.equal && !inserted.order_changed && inserted.removed_lines.is_empty());
        assert_eq!(inserted.added_lines, [a]);
        let replaced = compare("aab", "abb");
        assert!(!replaced.equal && !replaced.order_changed);
        assert_eq!(replaced.added_lines, [b]);
        assert_eq!(replaced.removed_lines, [a]);
        let moved = compare("aab", "aba");
        assert!(moved.order_changed && moved.added_lines.is_empty() && moved.removed_lines.is_empty());
        let combined = compare("aab", "bab");
        assert!(combined.order_changed);
        assert_eq!(combined.added_lines, [b]);
        assert_eq!(combined.removed_lines, [a]);
        let long = compare(&format!("{}ab", "c".repeat(70)), &format!("{}ba", "d".repeat(70)));
        assert!(long.order_changed);
        assert_eq!(long.added_lines, vec!["DOMAIN,d.test,DIRECT"; 64]);
        assert_eq!(long.removed_lines, vec!["DOMAIN,c.test,DIRECT"; 64]);
    }

    #[test]
    fn diff_profiles_detects_node_group_rule_and_sample_target_routing_changes() {
        let old_yaml = b"\
proxies:
  - { name: hk-1, type: socks5, server: 127.0.0.1, port: 1080, username: u, password: secret-old }
  - { name: sg-1, type: socks5, server: 127.0.0.1, port: 1081 }
proxy-groups:
  - { name: Proxy, type: select, proxies: [hk-1, sg-1] }
rules:
  - DOMAIN-SUFFIX,app.example,Proxy
  - DOMAIN,legacy.example,sg-1
  - MATCH,DIRECT
";
        let new_yaml = b"\
proxies:
  - { name: hk-1, type: socks5, server: 127.0.0.1, port: 2080, username: u, password: secret-new }
  - { name: jp-1, type: socks5, server: 127.0.0.1, port: 1082 }
proxy-groups:
  - { name: Proxy, type: select, proxies: [jp-1, hk-1] }
rules:
  - DOMAIN,legacy.example,REJECT
  - DOMAIN-SUFFIX,app.example,Proxy
  - MATCH,DIRECT
";
        let samples = vec![
            "api.app.example".to_string(),
            "legacy.example".to_string(),
            "other.example".to_string(),
        ];
        let diff = diff_profiles("clash", old_yaml, "clash", new_yaml, &samples);
        assert_eq!(diff["schema_version"], 3);
        assert_eq!(diff["status"], "ok");
        assert_eq!(diff["nodes"]["added"][0]["name"], "jp-1");
        assert_eq!(diff["nodes"]["removed"][0]["name"], "sg-1");
        assert_eq!(diff["nodes"]["changed"][0]["name"], "hk-1");
        assert_eq!(diff["nodes"]["changed"][0]["endpoint_changed"], true);
        assert_eq!(diff["groups"]["changed"][0]["name"], "Proxy");
        assert_eq!(diff["groups"]["changed"][0]["old_default"], "hk-1");
        assert_eq!(diff["groups"]["changed"][0]["new_default"], "jp-1");
        assert_eq!(diff["rules"]["equal"], false);
        assert_eq!(diff["evaluated_targets"], 3);

        let changes = diff["target_changes"].as_array().unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0]["target"], "api.app.example");
        assert_eq!(changes[0]["old_outbound_chain"], json!(["hk-1"]));
        assert_eq!(changes[0]["new_outbound_chain"], json!(["jp-1"]));
        assert_eq!(changes[1]["target"], "legacy.example");
        assert_eq!(changes[1]["old_final_action"], "proxy");
        assert_eq!(changes[1]["new_final_action"], "reject");

        let raw = diff.to_string();
        assert!(!raw.contains("secret-old"));
        assert!(!raw.contains("secret-new"));
    }
}
