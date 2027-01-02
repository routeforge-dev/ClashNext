import CNProfile
import Foundation

enum NetworkAction: String, Sendable {
    case arm, disarm, reset, start, stop

    var isProbe: Bool { self == .start || self == .stop }

    func allowed(in state: NetworkReading) -> Bool {
        switch self {
        case .arm: !state.kill_switch
        case .disarm: state.kill_switch && !state.kill_switch_tripped
        case .reset: state.kill_switch_tripped
        case .start: !state.health_probes && !state.kill_switch_tripped
        case .stop: state.health_probes
        }
    }
}

enum LiveDNSMode: String, Codable, Sendable {
    case fake = "fake-ip", redir = "redir-host"
    var title: String { self == .fake ? "Fake-IP" : "Redir-Host" }
}

/// Only the private host/provider path gets this revision. Never put it in
/// preferences, a diagnostic export, a widget readout or an accessibility ID.
struct NetworkReading: Decodable, Equatable, Sendable {
    private enum Status: String, Decodable { case ok }
    private let status: Status
    let revision: UUID
    let kill_switch, kill_switch_tripped, health_probes, dns_enabled, sniff_enabled: Bool
    let dns_mode: LiveDNSMode?

    var valid: Bool {
        (!kill_switch_tripped || (kill_switch && !health_probes)) && dns_enabled == (dns_mode != nil)
    }

    static func decode(_ data: Data?) -> Self? {
        guard let data, data.count <= 512, let value = try? JSONDecoder().decode(Self.self, from: data),
              value.valid else { return nil }
        return value
    }

    func confirms(_ action: NetworkAction, from previous: Self) -> Bool {
        valid && previous.valid && action.allowed(in: previous) && revision != previous.revision
            && dns_enabled == previous.dns_enabled && dns_mode == previous.dns_mode
            && sniff_enabled == previous.sniff_enabled && !kill_switch_tripped
            && kill_switch == (action.isProbe ? previous.kill_switch : action != .disarm)
            && health_probes == (action.isProbe ? action == .start : previous.health_probes)
    }
}

/// Synchronous only: used inside the owning local actor or provider packet
/// queue, so a handle cannot be replaced between approval and readback.
enum NetworkEndpoint {
    case local(OpaquePointer), tunnel(CNTunHandle)

    static let operation = "network_controls"
    private static let status = Data(#"{"op":"status"}"#.utf8)

    static func message(_ action: NetworkAction, revision: UUID, observer: UUID) -> [String: Any] {
        ["op": operation, "action": action.rawValue, "revision": revision.uuidString, "observer": observer.uuidString]
    }

    private func invoke(_ request: Data, measurement: Bool = false) -> Data? {
        let raw: UnsafeMutablePointer<CChar>? = request.withUnsafeBytes { bytes in
            let pointer = bytes.bindMemory(to: UInt8.self).baseAddress
            switch self {
            case .local(let handle):
                if measurement { return cn_runtime_measurements_json(handle, pointer, bytes.count) }
                return cn_runtime_network_json(handle, pointer, bytes.count)
            case .tunnel(let handle):
                if measurement { return cn_tun_measurements_json(handle, pointer, bytes.count) }
                return cn_tun_network_json(handle, pointer, bytes.count)
            }
        }
        guard let raw else { return nil }
        return Data(bytesNoCopy: raw, count: strlen(raw), deallocator: .custom { pointer, _ in
            cn_json_free(pointer.assumingMemoryBound(to: CChar.self))
        })
    }

    func statusData() -> Data? { invoke(Self.status) }

    /// A provider can outlive its observer. Clear also aborts the worker and
    /// rotates the idle revision, invalidating any queued confirmation.
    func discardMeasurements() -> Bool {
        guard let before = MeasurementPage.decode(invoke(Self.status, measurement: true)),
              let clear = MeasurementRequest(op: .clear, revision: before.revision).encoded(),
              let after = MeasurementPage.decode(invoke(clear, measurement: true)) else { return false }
        return after.phase == .idle && after.revision != before.revision
    }

    func measure(_ request: MeasurementRequest, network: UUID) -> Data? {
        guard let bytes = request.encoded(), let before = NetworkReading.decode(statusData()), before.revision == network,
              !before.kill_switch_tripped || request.op == .cancel || request.op == .clear else { return nil }
        let response = invoke(bytes, measurement: true)
        guard NetworkReading.decode(statusData()) == before else {
            if request.op == .begin { _ = discardMeasurements() }
            return nil
        }
        switch request.op {
        case .status, .report: return response
        case .begin, .cancel, .clear:
            // A response to a mutation is not a readback. An immediate completion
            // is valid, but a different generation or an unconfirmed stop is not.
            guard let result = MeasurementPage.decode(response) else { return response }
            let currentData = invoke(Self.status, measurement: true)
            guard let current = MeasurementPage.decode(currentData), result.revision != request.revision,
                  current.revision == result.revision, current.total == result.total,
                  current.exit_requested == result.exit_requested, current.completed >= result.completed,
                  (request.op == .begin && (current.phase == .running || current.phase == .complete))
                    || (request.op == .cancel && current.phase == .cancelled)
                    || (request.op == .clear && current.phase == .idle) else {
                if request.op == .begin { _ = discardMeasurements() }
                return nil
            }
            return currentData
        }
    }

    func change(_ action: NetworkAction, revision: UUID) -> Data? {
        guard let before = NetworkReading.decode(statusData()), before.revision == revision, action.allowed(in: before),
              let request = try? JSONSerialization.data(withJSONObject: ["op": action.rawValue,
                  "revision": revision.uuidString.lowercased()]) else { return nil }
        let response = invoke(request)
        let current = NetworkReading.decode(statusData())
        guard let result = NetworkReading.decode(response), result.confirms(action, from: before),
              current == result else {
            // This actor/queue is the only authorizer and the grant was off on entry.
            if action == .start && current?.health_probes != false {
                switch self {
                case .local(let handle): _ = cn_runtime_set_health_probes(handle, 0)
                case .tunnel(let handle): _ = cn_tun_set_health_probes(handle, 0)
                }
            }
            return nil
        }
        return response
    }
}
