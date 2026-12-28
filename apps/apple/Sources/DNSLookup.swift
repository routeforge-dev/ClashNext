import Foundation
import Observation

struct DNSReport: Decodable, Sendable {
    enum Status: String, Decodable, Sendable {
        case ok, blocked, timeout
        case noRecords = "no_records"
        case unavailable = "dns_unavailable"
        case failed = "resolution_failed"
        case invalid = "invalid_query"
    }

    let status: Status
    let source: String?
    let type: DNSQuery.Kind?
    let addresses: [String]?
    let ttl: UInt32?
    let fake_ip: String?
    let elapsed_ms: UInt64?
    let domain: String?

    static func decode(_ data: Data, for kind: DNSQuery.Kind) -> Self? {
        guard let report = try? JSONDecoder().decode(Self.self, from: data) else { return nil }
        switch report.status {
        case .ok where kind == .reverse:
            guard report.source == "fake_ip_pool" else { return nil }
        case .ok, .blocked, .noRecords:
            guard kind != .reverse, report.type == kind, report.source != nil,
                  let addresses = report.addresses, addresses.isEmpty == (report.status != .ok) else { return nil }
        default: break
        }
        return report
    }

    var sourceTitle: String? {
        switch source {
        case "local": "本地记录"
        case "cache": "DNS 缓存"
        case "nameserver_policy": "域名策略"
        case "direct": "直连 DNS"
        case "magic_dns": "MagicDNS"
        case "upstream": "默认上游"
        case "aaaa_disabled": "已关闭 AAAA 解析"
        case "fake_ip_pool": "Fake-IP 地址池"
        case nil: nil
        default: "未知来源"
        }
    }

    var summary: String {
        switch status {
        case .ok where source == "fake_ip_pool": domain == nil ? "未找到 Fake-IP 映射" : "已找到映射"
        case .ok: "解析成功"
        case .blocked: "当前 DNS 策略已关闭 AAAA 查询"
        case .noRecords: "没有该类型的地址记录"
        case .unavailable: "当前连接的 DNS 不可用"
        case .timeout: "DNS 查询超时，请重试。"
        case .failed: "解析失败，请检查当前 DNS 设置。"
        case .invalid: "查询内容无效，请检查域名或 IP 地址。"
        }
    }
}

@MainActor
@Observable
final class DNSLookup {
    var name = "" { didSet { if name != oldValue { invalidate() } } }
    var type = DNSQuery.Kind.a { didSet { if type != oldValue { invalidate() } } }
    private(set) var report: DNSReport?
    private(set) var failure: String?
    private(set) var running = false
    @ObservationIgnored private var revision: UInt64 = 0

    func invalidate() {
        revision &+= 1
        report = nil
        failure = nil
    }

    func run(_ fetch: @MainActor (DNSQuery) async -> Data?) async {
        guard !running else { return }
        invalidate()
        guard let query = DNSQuery(name: name, type: type) else {
            failure = "请输入 1 至 255 字节的域名或 IP 地址。"
            return
        }
        // One synchronous core request at a time, even if the field is edited and restored.
        let started = revision
        running = true
        defer { running = false }
        let data = await fetch(query)
        guard started == revision, !Task.isCancelled else { return }
        report = data.flatMap { DNSReport.decode($0, for: query.type) }
        if report == nil { failure = "未收到有效的 DNS 结果，请检查连接后重试。" }
    }
}
