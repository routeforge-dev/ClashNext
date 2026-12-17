import CNProfile
import Foundation

struct RuntimeProfile: Sendable {
    let format: UInt32
    let bytes: Data
    let cnrbPath: String?
}

/// Editable projection only. The complete JSON snapshot is authoritative for Rust.
struct RuntimeSettings: Codable, Equatable, Sendable {
    var networkIPv6: Bool?
    var routingMode: String?
    var enabled: Bool?
    var ipv6: Bool?
    var mode: String?
    var servers: [String]?

    enum CodingKeys: String, CodingKey, CaseIterable {
        case networkIPv6 = "ipv6"
        case routingMode = "mode"
        case enabled = "dns.enable"
        case ipv6 = "dns.ipv6"
        case mode = "dns.enhanced-mode"
        case servers = "dns.nameserver"
    }
}

/// The host is the sole writer. App extensions read the same atomic snapshot at each start.
struct RuntimePreferences: Sendable {
    enum Failure: Error { case invalid }
    let file: URL
    private static let writeLock = NSLock()

    struct Snapshot: Sendable {
        fileprivate let data: Data
        var fields: RuntimeSettings
    }

    private struct Reply: Decodable {
        let status: String
        let format: UInt32
        let profile: String
    }

    func compose(format: UInt32, bytes: Data, cnrbPath: String? = nil) throws -> RuntimeProfile {
        try compose(settings: read(), format: format, bytes: bytes, cnrbPath: cnrbPath)
    }

    private func compose(settings: Data, format: UInt32 = CN_FORMAT_CLASH,
                         bytes: Data = Data("mode: rule\nrules:\n  - MATCH,DIRECT\n".utf8),
                         cnrbPath: String? = nil) throws -> RuntimeProfile {
        guard !settings.isEmpty, settings.count <= 65536 else { throw Failure.invalid }
        if settings.filter({ ![9, 10, 13, 32].contains($0) }) == Data("{}".utf8) {
            return RuntimeProfile(format: format, bytes: bytes, cnrbPath: cnrbPath)
        }
        let result = bytes.withUnsafeBytes { (input: UnsafeRawBufferPointer) in
            settings.withUnsafeBytes { (prefs: UnsafeRawBufferPointer) in
                cn_profile_runtime_json(format, input.bindMemory(to: UInt8.self).baseAddress, input.count,
                                        prefs.bindMemory(to: UInt8.self).baseAddress, prefs.count)
            }
        }
        guard let result else { throw RuntimePreferences.Failure.invalid }
        defer { cn_json_free(result) }
        let reply = try JSONDecoder().decode(Reply.self, from: Data(bytes: result, count: strlen(result)))
        guard reply.status == "ok", reply.format <= CN_FORMAT_SINGBOX,
              !reply.profile.isEmpty, reply.profile.utf8.count <= Int(CN_MAX_PROFILE_BYTES) else {
            throw RuntimePreferences.Failure.invalid
        }
        return RuntimeProfile(format: reply.format, bytes: Data(reply.profile.utf8), cnrbPath: nil)
    }

    static func appFile(requireGroup: Bool = false) throws -> URL {
        let fm = FileManager.default
        let path = "LocalPreferences/runtime-settings.json"
        #if !(os(macOS) && CN_MACOS_DIRECT)
        let group = (Bundle.main.object(forInfoDictionaryKey: "CNAppGroup") as? String)
            ?? "group.zone.routeforge.clashnext"
        if let root = fm.containerURL(forSecurityApplicationGroupIdentifier: group) {
            return root.appendingPathComponent(path)
        }
        if requireGroup { throw Failure.invalid }
        #endif
        // Direct Edition and unsigned local-only builds have no shared container.
        let support = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        return support.appendingPathComponent(Bundle.main.bundleIdentifier ?? "ClashNext")
            .appendingPathComponent(path)
    }

    private func read() throws -> Data {
        do {
            let data = try Data(contentsOf: file)
            guard data.count <= 65536 else { throw Failure.invalid }
            return data
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return Data("{}".utf8)
        }
    }

    func load() throws -> Snapshot {
        let data = try read()
        // Reject invalid existing keys before the editor can replace or remove them.
        _ = try compose(settings: data)
        return Snapshot(data: data, fields: try JSONDecoder().decode(RuntimeSettings.self, from: data))
    }

    func save(_ next: Snapshot, format: UInt32 = CN_FORMAT_CLASH,
              bytes: Data = Data("mode: rule\nrules:\n  - MATCH,DIRECT\n".utf8)) throws {
        guard var json = try JSONSerialization.jsonObject(with: next.data) as? [String: Any],
              let edits = try JSONSerialization.jsonObject(with: JSONEncoder().encode(next.fields)) as? [String: Any]
        else { throw Failure.invalid }
        for key in RuntimeSettings.CodingKeys.allCases {
            json[key.rawValue] = edits[key.rawValue]
        }
        let data = try JSONSerialization.data(withJSONObject: json, options: [.withoutEscapingSlashes])
        _ = try compose(settings: data, format: format, bytes: bytes)
        var directory = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        if directory.lastPathComponent == "LocalPreferences" {
            var flags = URLResourceValues()
            flags.isExcludedFromBackup = true
            try directory.setResourceValues(flags)
        }
        Self.writeLock.lock()
        defer { Self.writeLock.unlock() }
        guard try read() == next.data else { throw Failure.invalid }
        try data.write(to: file, options: .atomic)
    }
}
