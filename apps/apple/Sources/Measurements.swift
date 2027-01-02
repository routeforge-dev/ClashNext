import Foundation

/// Carried only on the local runtime actor or the private provider message path.
/// The network ticket authorizes the session; the batch revision authorizes the operation.
struct MeasurementSession: Hashable, Sendable {
    let observer, network, profile: UUID
    let tunnel: Bool
}

struct MeasurementRequest: Codable, Sendable {
    enum Operation: String, Codable, Sendable { case status, begin, cancel, clear, report }
    let op: Operation
    var revision: UUID?
    var offset: Int?
    var url, target, exit_url: String?
    var all: Bool?

    static let operation = "measurements"
    static let status = MeasurementRequest(op: .status)

    func encoded() -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        guard let data = try? encoder.encode(self), data.count <= 4096 else { return nil }
        return data
    }

    func message(observer: UUID, network: UUID) -> [String: Any]? {
        guard let data = encoded() else { return nil }
        return ["op": Self.operation, "observer": observer.uuidString, "network": network.uuidString,
                "request": data.base64EncodedString()]
    }
}

enum MeasurementPhase: String, Codable, Sendable {
    case idle, running, complete, cancelled

    func valid(total: Int, completed: Int) -> Bool {
        guard (0...256).contains(total), (0...total).contains(completed) else { return false }
        switch self {
        case .idle: return total == 0
        case .running, .cancelled: return completed < total
        case .complete: return total > 0 && total == completed
        }
    }
}

/// This type is also the entire whitelist for one exported row. Private fields
/// live in MeasurementPage.Row, which intentionally has no Encodable conformance.
struct MeasurementSample: Codable, Equatable, Sendable {
    enum Outcome: String, Codable, Sendable { case ok, timeout, tls, rejected, connect, invalid, http }
    let index: Int
    let result: Outcome
    let delay_ms, handshake_ms: UInt64?
    let exit_observed: Bool

    func valid(at position: Int, exit: Bool) -> Bool {
        guard index == position, !exit_observed || exit else { return false }
        if result != .ok { return delay_ms == nil && handshake_ms == nil && !exit_observed }
        guard let delay_ms, let handshake_ms else { return false }
        return delay_ms >= handshake_ms
    }

    // Failed measurements have explicit null timings in the shared schema.
    func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(index, forKey: .index)
        try fields.encode(result, forKey: .result)
        try fields.encode(delay_ms, forKey: .delay_ms)
        try fields.encode(handshake_ms, forKey: .handshake_ms)
        try fields.encode(exit_observed, forKey: .exit_observed)
    }
}

struct MeasurementPage: Decodable, Sendable {
    struct Row: Decodable, Sendable, Identifiable {
        let sample: MeasurementSample
        let name: String
        let exitIP: String?
        var id: Int { sample.index }

        private enum CodingKeys: String, CodingKey { case name, exit_ip }
        init(from decoder: Decoder) throws {
            sample = try MeasurementSample(from: decoder)
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            name = try fields.decode(String.self, forKey: .name)
            exitIP = try fields.decode(String?.self, forKey: .exit_ip)
        }
    }

    let status: String
    let revision: UUID
    let phase: MeasurementPhase
    let total, completed: Int
    let exit_requested: Bool
    let results: [Row]
    static let size = 8
    var offset: Int { results.first?.id ?? 0 }
    var canReport: Bool { completed > 0 && (phase == .complete || phase == .cancelled) }

    static func decode(_ data: Data?, offset: Int = 0) -> Self? {
        guard let data, data.count <= 32768, let page = try? JSONDecoder().decode(Self.self, from: data),
              page.status == "ok", page.phase.valid(total: page.total, completed: page.completed),
              (0...page.completed).contains(offset), page.results.count == min(size, page.completed - offset) else { return nil }
        for (i, row) in page.results.enumerated() {
            guard row.sample.valid(at: offset + i, exit: page.exit_requested),
                  (1...256).contains(row.name.utf8.count), row.sample.exit_observed == (row.exitIP != nil) else { return nil }
        }
        return page
    }
}

struct MeasurementReport: Codable, Equatable, Sendable {
    private struct Envelope: Decodable { let status: String; let report: MeasurementReport }
    let schema_version: Int
    let kind: String
    let phase: MeasurementPhase
    let total, completed: Int
    let exit_requested: Bool
    let samples: [MeasurementSample]

    static func project(_ data: Data?, matching page: MeasurementPage) -> Self? {
        guard page.canReport, let data, data.count <= 65536,
              let envelope = try? JSONDecoder().decode(Envelope.self, from: data), envelope.status == "ok" else { return nil }
        let value = envelope.report
        guard value.schema_version == 1, value.kind == "latency", value.phase == page.phase,
              value.total == page.total, value.completed == page.completed, value.exit_requested == page.exit_requested,
              value.samples.count == page.completed,
              value.samples.enumerated().allSatisfy({ $0.element.valid(at: $0.offset, exit: page.exit_requested) }),
              page.results.allSatisfy({ value.samples[$0.id] == $0.sample }) else { return nil }
        return value
    }

    func json() -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let bytes = try? encoder.encode(self) else { return nil }
        return String(decoding: bytes, as: UTF8.self)
    }
}
