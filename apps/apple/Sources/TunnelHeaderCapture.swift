import CNProfile
import Foundation

/// Private to a single host observer and one visible capture page. All calls
/// run on the provider packet queue, including expiry and tunnel teardown.
struct TunnelHeaderCapture {
    static let operation = "tun_capture"
    private var panel: UUID?
    private var revision: String?

    static func message(observer: UUID, panel: UUID, command: [String: Any]) -> [String: Any] {
        ["op": operation, "observer": observer.uuidString, "panel": panel.uuidString, "command": command]
    }

    private func invoke(_ command: [String: Any], handle: CNTunHandle) -> Data? {
        guard let request = try? JSONSerialization.data(withJSONObject: command), request.count <= 512,
              let raw = request.withUnsafeBytes({ bytes in
                  cn_tun_capture_json(handle, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
              }) else { return nil }
        return Data(bytesNoCopy: raw, count: strlen(raw), deallocator: .custom { pointer, _ in
            cn_json_free(pointer.assumingMemoryBound(to: CChar.self))
        })
    }

    mutating func revoke(handle: CNTunHandle) {
        if let revision { _ = invoke(["op": "clear", "revision": revision], handle: handle) }
        panel = nil
        revision = nil
    }

    mutating func reply(_ payload: [String: Any], observer: UUID?, handle: CNTunHandle) -> Data? {
        guard let observer, payload.count == 4, payload["op"] as? String == Self.operation,
              payload["observer"] as? String == observer.uuidString,
              let identity = payload["panel"] as? String, let page = UUID(uuidString: identity),
              let command = payload["command"] as? [String: Any], let op = command["op"] as? String,
              panel == page || (panel == nil && op == "status") else { return nil }
        // A page can disappear while start is in flight. Use the last revision
        // held here, not the idle one still visible to the closing host.
        if op == "release", command.count == 1 {
            revoke(handle: handle)
            return nil
        }
        if op != "status" {
            guard let revision, command["revision"] as? String == revision else { return nil }
        }
        guard let data = invoke(command, handle: handle) else { return nil }
        if op != "export", let reading = TUNReading.decode(data) {
            guard panel != nil || reading.status == .idle else { return nil }
            panel = page
            revision = reading.revision
        }
        return data
    }
}

struct TUNReading: Decodable, Equatable, Sendable {
    enum Status: String, Decodable { case idle, recording, stopped }
    enum Reason: String, Decodable { case user, timeout, limit }
    let status: Status
    let reason: Reason?
    let packets: Int
    let revision: String

    static func decode(_ data: Data) -> Self? {
        guard data.count <= 256, let value = try? JSONDecoder().decode(Self.self, from: data),
              UUID(uuidString: value.revision) != nil, (0...256).contains(value.packets),
              value.status == .stopped || (value.reason == nil && value.packets < 256),
              value.status != .idle || value.packets == 0 else { return nil }
        return value
    }
}
