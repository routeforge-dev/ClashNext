import Foundation

// Small, read-only WidgetKit projection. Never send a capture ticket, host,
// connection ID, full policy list, address or credential to a system surface.
struct TunnelReadout: Codable, Equatable, Sendable {
    let mode: String
    let sampled_unix_ms: UInt64
    let up_bps: UInt64
    let down_bps: UInt64

    var sampledAt: Date { Date(timeIntervalSince1970: Double(sampled_unix_ms) / 1000) }

    // Admit only recent provider samples from this connection. Compare dates
    // directly: converting an invalid wall clock to UInt64 can trap.
    func isFresh(at now: Date, connectedSince start: Date) -> Bool {
        let sample = sampledAt
        return sampled_unix_ms > 0 && now.timeIntervalSince1970.isFinite
            && start.timeIntervalSince1970 > 0 && start <= sample
            && sample <= now && now < sample.addingTimeInterval(30)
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
        struct Takeover: Decodable { let tun_active: Bool }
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
                    up_bps: live.traffic.up_bps, down_bps: live.traffic.down_bps)
    }
}
