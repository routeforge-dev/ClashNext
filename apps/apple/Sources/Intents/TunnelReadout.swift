import Foundation

// JSONDecoder distinguishes booleans from 0/1. Isolate malformed optional
// flags so a newer or older provider cannot invalidate the rest of a sample.
struct KernelBlockFlag: Codable, Equatable, Sendable {
    let value: Bool?

    init(from decoder: Decoder) throws {
        value = try? decoder.singleValueContainer().decode(Bool.self)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(value)
    }
}

enum KernelBlockState: Equatable, Sendable {
    case disconnected, unconfirmed, off, armed, blocked

    init(enabled: KernelBlockFlag?, tripped: KernelBlockFlag?) {
        switch (enabled?.value, tripped?.value) {
        case (false, false): self = .off
        case (true, false): self = .armed
        case (true, true): self = .blocked
        default: self = .unconfirmed
        }
    }

    var summary: String {
        switch self {
        case .disconnected: "内核故障阻断：未连接"
        case .unconfirmed: "内核故障阻断：状态未确认"
        case .off: "内核故障阻断：未开启"
        case .armed: "内核故障阻断：已开启，尚未阻断"
        case .blocked: "内核故障阻断：已阻断"
        }
    }

    static let warning = "经过本内核的流量已阻断，包括直连。排除故障后请手动重置。"
    static let scope = "阻断仅限经过本内核的流量，含直连。本端不提供系统级断网保护，增强模式和严格路由也不例外。应用退出或隧道断开后，系统可能直连。"
}

// Compare dates directly: converting an invalid wall clock to UInt64 can trap.
enum RuntimeSampleClock {
    static func isFresh(_ milliseconds: UInt64, at now: Date, since start: Date? = nil) -> Bool {
        let sample = Date(timeIntervalSince1970: Double(milliseconds) / 1000)
        if let start, !(start.timeIntervalSince1970 > 0 && start <= sample) { return false }
        return milliseconds > 0 && now.timeIntervalSince1970.isFinite
            && sample <= now && now < sample.addingTimeInterval(30)
    }
}

// Small, read-only WidgetKit projection. Never send a capture ticket, host,
// connection ID, full policy list, address or credential to a system surface.
struct TunnelReadout: Codable, Equatable, Sendable {
    let mode: String
    let sampled_unix_ms: UInt64
    let up_bps: UInt64
    let down_bps: UInt64
    var kill_switch, kill_switch_tripped: KernelBlockFlag?

    var kernelBlock: KernelBlockState { .init(enabled: kill_switch, tripped: kill_switch_tripped) }
    var sampledAt: Date { Date(timeIntervalSince1970: Double(sampled_unix_ms) / 1000) }

    func isFresh(at now: Date, connectedSince start: Date) -> Bool {
        RuntimeSampleClock.isFresh(sampled_unix_ms, at: now, since: start)
    }

    var title: String {
        switch mode {
        case "rule": "规则"
        case "global": "全局"
        case "direct": "直连"
        default: "未采样"
        }
    }

    private struct Live: Decodable {
        struct Traffic: Decodable { let up_bps, down_bps: UInt64 }
        struct Takeover: Decodable {
            let tun_active: Bool
            let kill_switch, kill_switch_tripped: KernelBlockFlag?
        }
        let schema_version: Int
        let origin, status, mode: String
        let sampled_unix_ms: UInt64
        let traffic: Traffic
        let takeover: Takeover
    }

    static func project(_ data: Data) -> Self? {
        guard let live = try? JSONDecoder().decode(Live.self, from: data),
              (2...3).contains(live.schema_version), live.origin == "live_runtime", live.status == "ok",
              live.takeover.tun_active, ["rule", "global", "direct"].contains(live.mode) else { return nil }
        return Self(mode: live.mode, sampled_unix_ms: live.sampled_unix_ms,
                    up_bps: live.traffic.up_bps, down_bps: live.traffic.down_bps,
                    kill_switch: live.takeover.kill_switch, kill_switch_tripped: live.takeover.kill_switch_tripped)
    }
}
