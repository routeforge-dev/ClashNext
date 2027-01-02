import CNProfile
import Foundation
import SwiftUI
import UniformTypeIdentifiers

enum ProfileFormat: UInt32, CaseIterable, Codable, Sendable, Identifiable {
    case clash = 0
    case surge = 1
    case singbox = 2

    var id: UInt32 { rawValue }

    var label: String {
        switch self {
        case .clash: "Clash YAML"
        case .surge: "Surge Conf"
        case .singbox: "Sing-box JSON"
        }
    }

    var shortBadge: String {
        switch self {
        case .clash: "CLASH"
        case .surge: "SURGE"
        case .singbox: "SINGBOX"
        }
    }

    static func infer(from url: URL, data: Data) -> Self {
        switch url.pathExtension.lowercased() {
        case "json":
            return .singbox
        case "conf":
            return .surge
        case "yaml", "yml":
            return .clash
        default:
            if let prefix = String(data: data.prefix(256), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) {
                if prefix.hasPrefix("{") { return .singbox }
                if prefix.contains("[General]") || prefix.contains("[Proxy]") || prefix.contains("[Rule]") {
                    return .surge
                }
            }
            return .clash
        }
    }
}

enum RoutingModeOption: UInt32, CaseIterable, Codable, Sendable, Identifiable {
    case rule = 0
    case global = 1
    case direct = 2

    var id: UInt32 { rawValue }

    var title: String {
        switch self {
        case .rule: "规则"
        case .global: "全局"
        case .direct: "直连"
        }
    }

    var slug: String {
        switch self {
        case .rule: "rule"
        case .global: "global"
        case .direct: "direct"
        }
    }

    var upperLabel: String { slug.uppercased() }
    var accessibilityID: String { "mode-" + slug }

    static func displayName(for slug: String) -> String {
        Self(slug: slug)?.title ?? slug
    }

    init?(slug: String) {
        switch slug {
        case "rule": self = .rule
        case "global": self = .global
        case "direct": self = .direct
        default: return nil
        }
    }
}

// MARK: - Client Contract v1 Offline Envelope

struct OfflineReport: Codable, Sendable, Equatable {
    struct Counts: Codable, Sendable, Equatable {
        let nodes: Int
        let groups: Int
        let rules: Int
    }

    struct Decision: Codable, Sendable, Equatable {
        let status: String
        let rule_index: Int?
        let kind: String?
        let target: String?
    }

    struct Failure: Codable, Sendable, Equatable {
        let category: String
    }

    let schema_version: Int
    let status: String
    let origin: String
    let profile_id: String?
    let counts: Counts?
    let decision: Decision?
    let error: Failure?
}

struct InspectedProfile: Sendable, Equatable {
    let sourceName: String
    let format: ProfileFormat
    let bytes: Data
    let report: OfflineReport
    let compiledCnrbPath: String?
    let compiledRuleCount: UInt32?
}

// MARK: - Client Contract v3 Runtime Snapshot

struct ExitObservationV2: Codable, Sendable, Equatable {
    let exit_ip: String
    let country_code: String?
    let asn: String?
    let observed_unix_ms: UInt64
}

struct RuntimeEventV2: Codable, Sendable, Equatable, Identifiable {
    let seq: UInt64
    let unix_ms: UInt64
    let kind: String
    let subject: String
    let detail: String

    var id: UInt64 { seq }
}

struct FakeIpPoolSnapshotV2: Codable, Sendable, Equatable {
    let ipv4_used: Int
    let ipv4_capacity: Int
    let ipv6_used: Int
    let ipv6_capacity: Int
}

struct RuntimeCapabilities: Codable, Sendable, Equatable {
    struct Takeover: Codable, Sendable, Equatable {
        let tun, system_proxy, local_port: Bool
    }
    let takeover: Takeover
    let requests, modules, rewrite, scripts, mitm, subscriptions, traffic_history, path_probe: Bool
    let health_probes: Bool?
}

// A malformed optional DNS mode must not hide other observations or turn
// a Fake-IP pool (which may survive a mode switch) into a mode reading.
struct DNSModeObservation: Codable, Sendable, Equatable {
    let mode: LiveDNSMode?

    init(from decoder: Decoder) throws {
        mode = try? decoder.singleValueContainer().decode(LiveDNSMode.self)
    }

    func encode(to encoder: Encoder) throws {
        var value = encoder.singleValueContainer()
        try value.encode(mode)
    }
}

struct TakeoverSnapshotV2: Codable, Sendable, Equatable {
    let mode: String?
    let available: [String]?
    let proxy_listening: Bool
    let listen_addr: String?
    let tun_active: Bool
    let network_scope: String
    let dns_enabled: Bool
    var dns_mode: DNSModeObservation?
    let sniff_enabled: Bool
    let fake_ip_pool: FakeIpPoolSnapshotV2?
    var kill_switch, kill_switch_tripped: KernelBlockFlag?

    var dnsTitle: String {
        dns_enabled ? (dns_mode?.mode?.title ?? "未确认") : "未启用"
    }
}

extension KernelBlockState {
    enum Session: Sendable {
        case disconnected, local(UInt16), tunnel(Date?)
    }

    static func current(_ snapshot: RuntimeSnapshotV2?, session: Session, at now: Date = .now) -> Self {
        let start: Date?
        switch session {
        case .disconnected: return .disconnected
        case .local(let port):
            // The driver's initial sample precedes publication of localConnectedDate.
            // The store invalidates outstanding reads on every handle change.
            guard let takeover = snapshot?.takeover, !takeover.tun_active, takeover.proxy_listening,
                  port != 0, takeover.listen_addr == "127.0.0.1:\(port)" else { return .unconfirmed }
            start = nil
        case .tunnel(let connectedSince):
            guard let connectedSince, snapshot?.takeover.tun_active == true else { return .unconfirmed }
            start = connectedSince
        }
        guard let snapshot, snapshot.routingMode != nil,
              RuntimeSampleClock.isFresh(snapshot.sampled_unix_ms, at: now, since: start) else { return .unconfirmed }
        return .init(enabled: snapshot.takeover.kill_switch, tripped: snapshot.takeover.kill_switch_tripped)
    }
}

struct TrafficSampleV2: Codable, Sendable, Equatable {
    let unix_sec: UInt64
    let up_bps: UInt64
    let down_bps: UInt64
}

struct TrafficAmount: Codable, Sendable, Equatable {
    let uploaded, downloaded: UInt64
    var bytes: Double { Double(uploaded) + Double(downloaded) }
}

struct TrafficDay: Codable, Sendable, Equatable {
    let date: String
    let uploaded, downloaded: UInt64
}

struct TrafficRoute: Codable, Sendable, Equatable {
    let policy, node, country_code: String?
    let uploaded, downloaded: UInt64
}

struct DailyTraffic: Codable, Sendable, Equatable {
    let date: String
    let from_unix_ms, uploaded, downloaded: UInt64
    let hourly: [TrafficAmount]
    let days: [TrafficDay]
    let routes: [TrafficRoute]
    let persisted: Bool?
    var observed_hours: UInt32? = nil
}

struct TrafficSnapshotV2: Codable, Sendable, Equatable {
    let up_bps: UInt64
    let down_bps: UInt64
    let bytes_uploaded: UInt64
    let bytes_downloaded: UInt64
    let history: [TrafficSampleV2]
    var daily: DailyTraffic? = nil
}

struct CountsSnapshotV2: Codable, Sendable, Equatable {
    let active_connections: Int
    let total_connections: UInt64
    let direct_connections: UInt64
    let proxied_connections: UInt64
    let rejected_connections: UInt64
}

struct GroupSnapshotV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let kind: String
    let now: String
    let all: [String]
    let url: String?

    var id: String { name }

    var isSelectable: Bool {
        kind == "select"
    }
}

struct RuntimeNodeSnapshotV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let protocolName: String
    let udp: Bool
    let dialer_proxy: String?
    let active_connections: Int
    let success_count: UInt64
    let failure_count: UInt64
    let healthy: Bool
    let handshake_rtt_ms: UInt64?
    let probe_rtt_ms: UInt64?
    let last_rtt_ms: UInt64?
    let ewma_rtt_ms: UInt64?
    let last_error: String?
    let last_sample_unix_ms: UInt64?
    let exit_observation: ExitObservationV2?
    var path: RoutingPath? = nil
    var success_ewma_ppm: UInt32? = nil
    var disconnect_count: UInt64? = nil
    var exit_failed_unix_ms: UInt64? = nil

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case protocolName = "protocol"
        case udp
        case dialer_proxy
        case active_connections
        case success_count
        case failure_count
        case healthy
        case handshake_rtt_ms
        case probe_rtt_ms
        case last_rtt_ms
        case ewma_rtt_ms
        case last_error
        case last_sample_unix_ms
        case exit_observation
        case path
        case success_ewma_ppm, disconnect_count, exit_failed_unix_ms
    }
}

struct ConnectionSnapshotV2: Codable, Sendable, Equatable, Identifiable {
    let id: UInt64
    let started_unix_ms: UInt64
    let network: String
    let source_port: UInt16
    let destination_ip: String?
    let destination_port: UInt16
    let host: String
    let rule: String
    let rule_index: Int?
    let rule_kind: String?
    let dns_status: String?
    let chains: [String]
    var selected_node: String? = nil
    var fallback_reason: String? = nil
    var exit_observation: ExitObservationV2? = nil
    let upload: UInt64
    let download: UInt64
    let upload_bps: UInt64
    let download_bps: UInt64

    var displayDestination: String {
        let label = host.isEmpty ? (destination_ip ?? "unknown") : host
        return "\(label):\(destination_port)"
    }
}

/// Only anonymous, displayable fields can enter the request list. Do not
/// retain the original JSON, unrecognized method, rule payload or host name.
struct RequestSummaryV2: Decodable, Sendable, Equatable, Identifiable {
    enum Scheme: String, Decodable, Sendable, CaseIterable { case http, https }
    enum Outcome: String, Sendable, CaseIterable {
        case observed = "已观测", error = "HTTP 错误", unknown = "未观测"
    }
    private enum CodingKeys: String, CodingKey {
        case seq, unix_ms, connection_id, scheme = "protocol", method, status, failure, upload, download, rule, chains
    }
    let seq, unix_ms, connection_id, upload, download: UInt64
    let scheme: Scheme
    let method: String?
    let status: UInt16?
    let failureReason: String?
    let rule: String?
    let chains: [String]

    var id: UInt64 { seq }
    var outcome: Outcome {
        guard let status else { return .unknown }
        return status >= 400 ? .error : .observed
    }
    var statusLabel: String {
        guard let status else { return "未观测" }
        return "\(status) · \(outcome.rawValue)"
    }

    init(from decoder: Decoder) throws {
        let data = try decoder.container(keyedBy: CodingKeys.self)
        seq = try data.decode(UInt64.self, forKey: .seq)
        unix_ms = try data.decode(UInt64.self, forKey: .unix_ms)
        connection_id = try data.decode(UInt64.self, forKey: .connection_id)
        upload = try data.decode(UInt64.self, forKey: .upload)
        download = try data.decode(UInt64.self, forKey: .download)
        scheme = try data.decode(Scheme.self, forKey: .scheme)
        let verb = try data.decodeIfPresent(String.self, forKey: .method)
        switch verb {
        case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE": method = verb
        default: method = nil
        }
        status = try data.decodeIfPresent(UInt16.self, forKey: .status)
        if let status {
            failureReason = switch status {
            case 400: "请求无效"
            case 401: "需要认证"
            case 403: "拒绝访问"
            case 404: "未找到"
            case 429: "请求过多"
            case 500: "服务端错误"
            case 502: "网关错误"
            case 503: "服务暂不可用"
            case 504: "网关超时"
            case 400...499: "客户端请求错误"
            case 500...599: "服务端错误"
            default: nil
            }
        } else {
            // An absent status is not an error. Only retain a known transport category.
            failureReason = switch try? data.decode(String.self, forKey: .failure) {
            case "upstream_reset": "上游连接重置"
            case "upstream_timeout": "上游连接超时"
            case "upstream_io": "上游传输错误"
            default: nil
            }
        }
        let label = try data.decode(String.self, forKey: .rule)
        rule = Self.safeRule(label) ? label : nil
        let path = try data.decode([String].self, forKey: .chains)
        chains = path.allSatisfy(Self.safeHop) ? path : []
    }

    private static func safeRule(_ rule: String) -> Bool {
        if rule == "DIRECT" || rule == "GLOBAL" { return true }
        guard let open = rule.firstIndex(of: "["), rule.last == "]",
              UInt64(rule[rule.index(after: open)...].dropLast()) != nil else { return false }
        switch rule[..<open] {
        case "DOMAIN", "DOMAIN-WILDCARD", "DOMAIN-SET", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX",
             "SRC-IP", "IN-PORT", "AND", "OR", "NOT", "GEOSITE", "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN",
             "PROCESS-NAME", "PROCESS-PATH", "DST-PORT", "SRC-PORT", "NETWORK", "PROTOCOL", "URL-REGEX",
             "USER-AGENT", "RULE-SET", "TAILSCALE-MAGIC", "SUBNET", "MATCH": return true
        default: return false
        }
    }

    private static func safeHop(_ hop: String) -> Bool {
        if hop == "DIRECT" || hop == "REJECT" { return true }
        guard (hop.hasPrefix("NODE-") && hop.utf8.count == 13) ||
              (hop.hasPrefix("GROUP-") && hop.utf8.count == 14) else { return false }
        return hop.utf8.suffix(8).allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

struct RequestFilter: Equatable {
    var scheme: RequestSummaryV2.Scheme?
    var outcome: RequestSummaryV2.Outcome?

    func recent(_ rows: [RequestSummaryV2]) -> [RequestSummaryV2] {
        rows.suffix(64).reversed().filter { row in
            (scheme == nil || scheme == row.scheme) && (outcome == nil || outcome == row.outcome)
        }
    }
}

struct RuntimeSnapshotV2: Decodable, Sendable, Equatable {
    let schema_version: UInt32
    let origin: String
    let status: String
    let sampled_unix_ms: UInt64
    let mode: String
    let engine: String
    let rule_count: UInt32
    let takeover: TakeoverSnapshotV2
    let capabilities: RuntimeCapabilities?
    let traffic: TrafficSnapshotV2
    var dns_today: [String: [String: UInt64]]? = nil
    var dns_cache_entries: Int? = nil
    var rule_hits: [String: UInt64]? = nil
    var rule_kinds: [String: String]? = nil
    var rule_targets: [String: String]? = nil
    let counts: CountsSnapshotV2
    let groups: [String: GroupSnapshotV2]
    let group_order: [String]
    let nodes: [String: RuntimeNodeSnapshotV2]
    let connections: [ConnectionSnapshotV2]
    var requests: [RequestSummaryV2]?
    let events: [RuntimeEventV2]
    var captureTicket: UUID?
    var network: NetworkReading?
    var healthTicket: UUID? { network?.revision }

    mutating func attachNetwork(_ reading: NetworkReading?) {
        guard let reading, reading.valid, routingMode != nil,
              reading.kill_switch == takeover.kill_switch?.value,
              reading.kill_switch_tripped == takeover.kill_switch_tripped?.value,
              reading.health_probes == capabilities?.health_probes,
              reading.sniff_enabled == takeover.sniff_enabled, reading.dns_enabled == takeover.dns_enabled,
              !takeover.dns_enabled || reading.dns_mode == takeover.dns_mode?.mode else {
            network = nil
            return
        }
        network = reading
    }

    var captureEnabled: Bool? {
        guard captureTicket != nil, schema_version == 3, routingMode != nil else { return nil }
        return capabilities?.requests
    }

    static func tunnelReply(_ data: Data) -> Self? {
        struct Reply: Decodable {
            let ticket: UUID
            let network: NetworkReading?
            var snapshot: RuntimeSnapshotV2
        }
        guard var reply = try? JSONDecoder().decode(Reply.self, from: data) else { return nil }
        reply.snapshot.captureTicket = reply.ticket
        reply.snapshot.attachNetwork(reply.network)
        return reply.snapshot
    }

    var routingMode: RoutingModeOption? {
        guard schema_version == 2 || schema_version == 3, origin == "live_runtime", status == "ok" else { return nil }
        return RoutingModeOption(slug: mode)
    }

    // The runtime puts GLOBAL first even when rules choose the route. Home,
    // the status menu and the initial group in Policies share this selection.
    static func homePolicyGroup(mode: RoutingModeOption?, groups: [String: GroupSnapshotV2], order: [String]) -> GroupSnapshotV2? {
        if mode == .global { return groups["GLOBAL"] }
        guard mode == .rule else { return nil }
        if let primary = groups["节点选择"] { return primary }
        for name in order where name != "GLOBAL" {
            if let group = groups[name] { return group }
        }
        return nil
    }

    var homePolicy: GroupSnapshotV2? {
        Self.homePolicyGroup(mode: routingMode, groups: groups, order: group_order)
    }

    var summaryGroups: [GroupSnapshotV2] {
        guard let first = homePolicy else { return [] }
        var result = [first]
        if routingMode == .rule {
            for key in group_order where key != "GLOBAL" && key != first.name {
                if let group = groups[key] { result.append(group) }
                if result.count == 3 { break }
            }
        }
        return result
    }

    func confirms(_ choices: [String: String]) -> Bool {
        routingMode != nil && choices.allSatisfy { name, member in
            guard let group = groups[name], group.isSelectable,
                  group.name.utf8.elementsEqual(name.utf8), group.now.utf8.elementsEqual(member.utf8) else { return false }
            return group.all.contains { $0.utf8.elementsEqual(member.utf8) }
        }
    }
    var orderedGroups: [GroupSnapshotV2] {
        var result = [GroupSnapshotV2]()
        var seen = Set<String>()
        for key in group_order {
            if let group = groups[key], seen.insert(key).inserted {
                result.append(group)
            }
        }
        for key in groups.keys.sorted() where seen.insert(key).inserted {
            if let group = groups[key] {
                result.append(group)
            }
        }
        return result
    }
}

// MARK: - Client Contract v3 Route Trace & Profile Diff

struct ContractErrorV2: Codable, Sendable, Equatable {
    let category: String
}

struct TraceInputV2: Codable, Sendable, Equatable {
    let target: String
    let domain: String?
    let ip: String?
    let port: UInt16?
    let network: String
    let process: String?
    let connection_id: UInt64?
}

struct TraceDnsStepV2: Codable, Sendable, Equatable {
    let status: String
    let recovered_domain: String?
    let mapped_fake_ip: String?
    let resolved_ip: String?

    var summary: String {
        let label = switch status {
        case "numeric_ip": "IP 地址"
        case "domain_passthrough": "域名透传"
        case "fake_ip_cached": "已缓存 Fake-IP"
        case "fake_ip_recovered": "已还原 Fake-IP 对应的域名"
        case "dns_resolved": "已解析"
        case "estimated": "离线估算"
        default: status
        }
        return label + (mapped_fake_ip.map { " / Fake-IP：\($0)" } ?? "")
            + (recovered_domain.map { " / 域名：\($0)" } ?? "")
            + (resolved_ip.map { " / IP：\($0)" } ?? "")
    }
}

struct TraceRuleStepV2: Codable, Sendable, Equatable {
    let status: String
    let rule_index: Int?
    let kind: String?
    let target: String?
}

struct TraceGroupHopV2: Codable, Sendable, Equatable, Identifiable {
    let group: String
    let kind: String
    let selected: String

    var id: String { "\(group)->\(selected)" }
    var summary: String { "\(group) [\(kind.uppercased())] → \(selected)" }
}

struct TraceOutboundHopV2: Codable, Sendable, Equatable, Identifiable {
    let node: String
    let protocolName: String
    let healthy: Bool?
    let rtt_ms: UInt64?
    let ewma_rtt_ms: UInt64?

    var id: String { "\(node):\(protocolName)" }

    enum CodingKeys: String, CodingKey {
        case node
        case protocolName = "protocol"
        case healthy
        case rtt_ms
        case ewma_rtt_ms
    }
}

struct RouteTraceV2: Codable, Sendable, Equatable {
    let schema_version: UInt32
    let origin: String
    let status: String
    let profile_id: String?
    let input: TraceInputV2?
    let mode: String?
    let dns_step: TraceDnsStepV2?
    let rule_step: TraceRuleStepV2?
    let group_hops: [TraceGroupHopV2]
    let outbound_chain: [TraceOutboundHopV2]
    let final_action: String?
    let error: ContractErrorV2?

    var isLiveObserved: Bool {
        origin == "live_runtime"
    }

    var originBadgeText: String {
        isLiveObserved ? "OBSERVED / 运行中配置" : "ESTIMATED / 离线估算"
    }

    var actionLabel: String? {
        switch final_action {
        case "direct": "DIRECT"
        case "proxy": "PROXY"
        case "reject": "REJECT"
        case "reject_drop": "REJECT-DROP"
        default: final_action
        }
    }

    var ruleSummaryLine: String {
        guard let step = rule_step else { return "No rule step" }
        switch step.status {
        case "matched":
            let idx = step.rule_index.map { "#\($0)" } ?? "#?"
            let kind = step.kind ?? "RULE"
            let target = step.target ?? "—"
            return "\(idx) \(kind) → \(target)"
        case "bypassed_by_mode":
            return "BYPASSED BY MODE → \(step.target ?? mode?.uppercased() ?? "MODE")"
        case "needs_address":
            let idx = step.rule_index.map { "#\($0)" } ?? "#?"
            return "\(idx) NEEDS IP RESOLUTION"
        case "no_match":
            return "NO MATCHING RULE"
        default:
            return step.status
        }
    }
}

struct NodeDiffEntryV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let protocolName: String
    let dialer_proxy: String?

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case protocolName = "protocol"
        case dialer_proxy
    }
}

struct NodeDiffChangedV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let old_protocol: String
    let new_protocol: String
    let endpoint_changed: Bool
    let dialer_proxy_changed: Bool
    let settings_changed: Bool

    var id: String { name }
}

struct NodesDiffSummaryV2: Codable, Sendable, Equatable {
    let added: [NodeDiffEntryV2]
    let removed: [NodeDiffEntryV2]
    let changed: [NodeDiffChangedV2]
    let unchanged_count: Int
}

struct GroupDiffEntryV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let kind: String
    let default_member: String?
    let members: [String]

    var id: String { name }
}

struct GroupDiffChangedV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let old_kind: String
    let new_kind: String
    let old_default: String?
    let new_default: String?
    let added_members: [String]
    let removed_members: [String]
    let order_changed: Bool

    var id: String { name }
}

struct GroupsDiffSummaryV2: Codable, Sendable, Equatable {
    let added: [GroupDiffEntryV2]
    let removed: [GroupDiffEntryV2]
    let changed: [GroupDiffChangedV2]
    let unchanged_count: Int
}

struct RulesDiffSummaryV2: Codable, Sendable, Equatable {
    let old_count: Int
    let new_count: Int
    let equal: Bool
    let order_changed: Bool
    let added_lines: [String]
    let removed_lines: [String]

    var changeReading: String {
        let change: String
        if equal { change = "未变" }
        else if !order_changed { change = "内容改变" }
        else if added_lines.isEmpty && removed_lines.isEmpty { change = "顺序改变" }
        else { change = "内容和顺序改变" }
        return "规则 \(old_count) → \(new_count) · \(change)"
    }
}

struct TargetRouteChangeV2: Codable, Sendable, Equatable, Identifiable {
    let target: String
    let old_rule_status: String
    let new_rule_status: String
    let old_rule_target: String?
    let new_rule_target: String?
    let old_outbound_chain: [String]
    let new_outbound_chain: [String]
    let old_final_action: String?
    let new_final_action: String?

    var id: String { target }

    var changeReading: String {
        func action(_ value: String?) -> String {
            switch value {
            case "direct": "直连"
            case "proxy": "代理"
            case "reject": "拒绝"
            case "reject_drop": "丢弃"
            default: "未知"
            }
        }
        // Group and node names are arbitrary user data, not a safe label.
        var result = "\(action(old_final_action)) → \(action(new_final_action))"
        if old_rule_status != new_rule_status || old_rule_target != new_rule_target { result += " / 匹配变化" }
        if old_outbound_chain != new_outbound_chain { result += " / 出站链变化" }
        return result
    }
}

// A missing first_line is not JSON null. Keep the semantic diff usable when
// the optional range is missing, ill-typed or inconsistent with its totals.
enum ProfileSourceRange: Codable, Sendable, Equatable {
    case unavailable
    case identical(lines: Int)
    case changed(first: Int, oldLines: Int, newLines: Int, oldSpan: Int, newSpan: Int)

    private enum Key: String, CodingKey { case first_line, old_lines, new_lines, old_span, new_span }

    init(from decoder: Decoder) throws {
        self = .unavailable
        guard let fields = try? decoder.container(keyedBy: Key.self), fields.contains(.first_line),
              let old = try? fields.decode(Int.self, forKey: .old_lines),
              let new = try? fields.decode(Int.self, forKey: .new_lines),
              let left = try? fields.decode(Int.self, forKey: .old_span),
              let right = try? fields.decode(Int.self, forKey: .new_span),
              (0...Int(CN_MAX_PROFILE_BYTES)).contains(old), (0...Int(CN_MAX_PROFILE_BYTES)).contains(new),
              (0...old).contains(left), (0...new).contains(right), old - left == new - right else { return }
        if (try? fields.decodeNil(forKey: .first_line)) == true {
            if left == 0 && right == 0 { self = .identical(lines: old) }
        } else if let first = try? fields.decode(Int.self, forKey: .first_line),
                  first > 0, first - 1 <= old - left, left > 0 || right > 0 {
            self = .changed(first: first, oldLines: old, newLines: new, oldSpan: left, newSpan: right)
        }
    }

    func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: Key.self)
        switch self {
        case .unavailable: return
        case .identical(let lines):
            try fields.encodeNil(forKey: .first_line)
            try fields.encode(lines, forKey: .old_lines)
            try fields.encode(lines, forKey: .new_lines)
            try fields.encode(0, forKey: .old_span)
            try fields.encode(0, forKey: .new_span)
        case let .changed(first, old, new, left, right):
            try fields.encode(first, forKey: .first_line)
            try fields.encode(old, forKey: .old_lines)
            try fields.encode(new, forKey: .new_lines)
            try fields.encode(left, forKey: .old_span)
            try fields.encode(right, forKey: .new_span)
        }
    }

    var reading: String {
        switch self {
        case .unavailable: return "原文行范围不可用。"
        case .identical(let lines): return "原文一致，共 \(lines) 行。"
        case let .changed(first, old, new, left, right):
            func span(_ length: Int) -> String {
                if length == 0 { return "0 行" }
                if length == 1 { return "第 \(first) 行" }
                return "第 \(first)–\(first + length - 1) 行"
            }
            let change = left == 0 ? "插入" : right == 0 ? "删除" : "差异"
            return "首处\(change)：第 \(first) 行\n原版共 \(old) 行 / 范围：\(span(left))\n新版共 \(new) 行 / 范围：\(span(right))"
        }
    }
}

struct ProfileDiffV2: Codable, Sendable, Equatable {
    let schema_version: UInt32
    let origin: String
    let status: String
    let old_profile_id: String?
    let new_profile_id: String?
    let old_mode: String?
    let new_mode: String?
    let mode_changed: Bool
    let setting_changes: [String: [String]]?
    private let source_range: ProfileSourceRange?

    var sourceRange: ProfileSourceRange {
        guard origin == "offline_profile", status == "ok", error == nil, let source_range else { return .unavailable }
        if let old_profile_id, let new_profile_id {
            switch source_range {
            case .identical where old_profile_id != new_profile_id: return .unavailable
            case .changed where old_profile_id == new_profile_id: return .unavailable
            default: break
            }
        }
        return source_range
    }

    var settingChangeRows: [String] {
        ["mixed-port", "allow-lan", "ipv6", "log-level", "dns.enable", "dns.ipv6", "dns.enhanced-mode"].compactMap { key in
            guard let pair = setting_changes?[key], pair.count == 2, pair[0] != pair[1] else { return nil }
            let valid = pair.allSatisfy { value in
                switch key {
                case "mixed-port":
                    guard let port = UInt16(value) else { return false }
                    return String(port) == value
                case "allow-lan", "ipv6", "dns.enable", "dns.ipv6": return value == "true" || value == "false"
                case "dns.enhanced-mode": return value == "fake-ip" || value == "redir-host"
                case "log-level": return ["debug", "info", "warning", "error", "silent"].contains(value)
                default: return false
                }
            }
            return valid ? "\(key)  \(pair[0]) → \(pair[1])" : nil
        }
    }
    let nodes: NodesDiffSummaryV2?
    let groups: GroupsDiffSummaryV2?
    let rules: RulesDiffSummaryV2?
    let evaluated_targets: Int
    let target_changes: [TargetRouteChangeV2]
    let error: ContractErrorV2?

    var sampleReading: String {
        evaluated_targets > 0 ? "预计样本路由变化 \(target_changes.count)/\(evaluated_targets)" : "未比较样本路由"
    }
}

// MARK: - Redacted Diagnostics Export Document

struct RedactedDiagnosticsBundle: Codable, Sendable {
    let exported_unix_ms: UInt64
    let platform: String
    let app_version: String
    let profile_format: String?
    let profile_sha256: String?
    let profile_counts: OfflineReport.Counts?
    let cnrb_compiled_rules: UInt32?
    let local_proxy_listening: Bool
    let local_proxy_port: UInt16
    let system_vpn_status: String
    let system_vpn_entitlement_ready: Bool
    let active_mode: String
    let traffic: TrafficSnapshotV2?
    let counts: CountsSnapshotV2?
    let trace_origin: String?
    let trace_action: String?
    let diff_targets_evaluated: Int?
    let diff_targets_changed: Int?
}

struct RedactedDiagnosticsDocument: FileDocument, Sendable {
    static let readableContentTypes: [UTType] = [.json]

    let data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
