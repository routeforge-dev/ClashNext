import CNProfile
import Foundation

/// Accessed only on the provider's packet queue. Neither the host identity nor
/// the single-use control ticket is stored in VPN preferences or the app group.
struct TunnelRequestCapture {
    static let operation = "set_request_capture"
    private var observer: UUID?
    private var measurementDeadline: ContinuousClock.Instant?
    private var headers = TunnelHeaderCapture()

    mutating func headerReply(_ payload: [String: Any], handle: CNTunHandle) -> Data? {
        headers.reply(payload, observer: observer, handle: handle)
    }

    mutating func discardHeaders(handle: CNTunHandle) {
        headers.revoke(handle: handle)
    }
    private(set) var ticket = UUID()

    static func message(observer: UUID, ticket: UUID, enabled: Bool) -> [String: Any] {
        ["op": operation, "observer": observer.uuidString, "ticket": ticket.uuidString, "enabled": enabled]
    }

    /// A tunnel may outlive its host. Clear the previous process's capture
    /// before the first snapshot for a different observer, even on reconnect.
    mutating func observe(_ payload: [String: Any], handle: CNTunHandle) -> Bool {
        guard let identity = payload["observer"] as? String, let host = UUID(uuidString: identity) else { return false }
        let now = ContinuousClock.now
        if let measurementDeadline, observer != host || now >= measurementDeadline {
            guard NetworkEndpoint.tunnel(handle).discardMeasurements() else { return false }
        }
        if observer != host {
            guard cn_tun_set_request_capture(handle, 0) == 0 else { return false }
            discardHeaders(handle: handle)
            observer = host
            ticket = UUID()
        }
        measurementDeadline = now + .seconds(15)
        return true
    }

    mutating func apply(_ payload: [String: Any], handle: CNTunHandle) -> Bool {
        guard payload.count == 4, payload["op"] as? String == Self.operation,
              let observer, payload["observer"] as? String == observer.uuidString,
              payload["ticket"] as? String == ticket.uuidString,
              let flag = payload["enabled"] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID(),
              cn_tun_set_request_capture(handle, flag.boolValue ? 1 : 0) == 0 else { return false }
        ticket = UUID()
        return true
    }

    func measurementReply(_ payload: [String: Any], handle: CNTunHandle) -> Data? {
        guard handle != 0, let observer, let measurementDeadline, ContinuousClock.now < measurementDeadline,
              payload.count == 4,
              payload["op"] as? String == MeasurementRequest.operation,
              payload["observer"] as? String == observer.uuidString,
              let token = payload["network"] as? String, let network = UUID(uuidString: token),
              let encoded = payload["request"] as? String, encoded.utf8.count <= 5464,
              let data = Data(base64Encoded: encoded), data.count <= 4096,
              let request = try? JSONDecoder().decode(MeasurementRequest.self, from: data) else { return nil }
        return NetworkEndpoint.tunnel(handle).measure(request, network: network)
    }

    func networkReply(_ payload: [String: Any], handle: CNTunHandle) -> Data? {
        guard handle != 0, let observer, payload.count == 4,
              payload["op"] as? String == NetworkEndpoint.operation,
              payload["observer"] as? String == observer.uuidString,
              let name = payload["action"] as? String, let action = NetworkAction(rawValue: name),
              let token = payload["revision"] as? String, let revision = UUID(uuidString: token) else { return nil }
        return NetworkEndpoint.tunnel(handle).change(action, revision: revision)
    }

    func snapshot(_ handle: CNTunHandle) -> Data? {
        guard let raw = cn_tun_snapshot_json(handle) else { return nil }
        defer { cn_json_free(raw) }
        // Frame the original JSON without parsing and re-serializing the full
        // snapshot on the packet queue. Only the system-generated UUID is interpolated.
        var result = Data(#"{"ticket":"\#(ticket.uuidString)","snapshot":"#.utf8)
        result.append(Data(bytesNoCopy: raw, count: strlen(raw), deallocator: .none))
        if let status = NetworkEndpoint.tunnel(handle).statusData(), NetworkReading.decode(status) != nil {
            result.append(contentsOf: ",\"network\":".utf8)
            result.append(status)
        }
        result.append(0x7D)
        return result
    }
}
