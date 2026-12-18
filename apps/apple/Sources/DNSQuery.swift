import CNProfile
import Foundation

/// The host and both NetworkExtension targets accept only the active DNS policy.
struct DNSQuery: Sendable {
    enum Kind: String, CaseIterable, Sendable, Decodable {
        case a = "A", aaaa = "AAAA", reverse

        var code: UInt8 {
            switch self {
            case .a: 1
            case .aaaa: 28
            case .reverse: 12
            }
        }
    }

    let name: String
    let type: Kind

    init?(name: String, type: Kind) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...255).contains(trimmed.utf8.count) else { return nil }
        self.name = trimmed
        self.type = type
    }

    static let operation = "dns_query"
    var message: [String: String] { ["op": Self.operation, "name": name, "type": type.rawValue] }

    init?(message: [String: Any]) {
        guard message.count == 3, message["op"] as? String == Self.operation,
              let name = message["name"] as? String, let value = message["type"] as? String,
              let type = Kind(rawValue: value) else { return nil }
        self.init(name: name, type: type)
    }

    func local(_ handle: OpaquePointer) -> Data? {
        response { cn_runtime_dns_query_json(handle, $0, $1, type.code) }
    }

    func tunnel(_ handle: CNTunHandle) -> Data? {
        response { cn_tun_dns_query_json(handle, $0, $1, type.code) }
    }

    private func response(_ query: (UnsafePointer<UInt8>?, Int) -> UnsafeMutablePointer<CChar>?) -> Data? {
        var input = name
        guard let raw = input.withUTF8({ query($0.baseAddress, $0.count) }) else { return nil }
        defer { cn_json_free(raw) }
        return Data(bytes: raw, count: strlen(raw))
    }
}
