import CNProfile
import Darwin
import Foundation

struct RuntimeProfile: Sendable {
    let format: UInt32
    let bytes: Data
    let cnrbPath: String?
    let settings: RuntimePreferences.Snapshot
}

/// Editable projection only. The complete JSON snapshot is authoritative for Rust.
struct RuntimeSettings: Codable, Equatable, Sendable {
    var networkIPv6: Bool?
    var routingMode: String?
    var enabled: Bool?
    var ipv6: Bool?
    var mode: String?
    var servers: [String]?
    var directServers: [String]?
    var defaultServers: [String]?
    var hosts: [String: String]?
    var serverPolicy: [String: String]?
    var fakeIPRange: String?
    var fakeIPRange6: String?
    var fakeIPFilter: [String]?
    var listen: String?
    var excludeSimpleHostnames: Bool?

    enum CodingKeys: String, CodingKey, CaseIterable {
        case networkIPv6 = "ipv6"
        case routingMode = "mode"
        case enabled = "dns.enable"
        case ipv6 = "dns.ipv6"
        case mode = "dns.enhanced-mode"
        case servers = "dns.nameserver"
        case directServers = "dns.direct-nameserver"
        case defaultServers = "dns.default-nameserver"
        case hosts
        case serverPolicy = "dns.nameserver-policy"
        case fakeIPRange = "dns.fake-ip-range"
        case fakeIPRange6 = "dns.fake-ip-range6"
        case fakeIPFilter = "dns.fake-ip-filter"
        case listen = "dns.listen"
        case excludeSimpleHostnames = "dns.x-clashnext-exclude-simple-hostnames"
    }
}

/// The host is the sole writer. App extensions read the same atomic snapshot at each start.
struct RuntimePreferences: Sendable {
    enum Failure: Error { case invalid, conflict, busy, unconfirmed }
    let file: URL

    struct Snapshot: Sendable {
        fileprivate let data: Data
        var fields: RuntimeSettings
    }

    struct Saved: Sendable {
        let snapshot: Snapshot
        let effectiveMode: String
    }

    private struct Candidate: Decodable {
        struct Settings: Decodable {
            struct Mode: Decodable { let value: String }
            let mode: Mode
        }
        let status: String
        let settings: Settings
    }

    private struct Reply: Decodable {
        let status: String
        let format: UInt32
        let profile: String
    }

    func compose(format: UInt32, bytes: Data, cnrbPath: String? = nil) throws -> RuntimeProfile {
        let data = try read()
        let snapshot = try snapshot(from: data)
        if data.lazy.filter({ ![9, 10, 13, 32].contains($0) }).elementsEqual("{}".utf8) {
            return RuntimeProfile(format: format, bytes: bytes, cnrbPath: cnrbPath, settings: snapshot)
        }
        let reply: Reply = try report(format: format, bytes: bytes, settings: data, includeProfile: true)
        guard reply.status == "ok", reply.format <= CN_FORMAT_SINGBOX,
              !reply.profile.isEmpty, reply.profile.utf8.count <= Int(CN_MAX_PROFILE_BYTES) else {
            throw RuntimePreferences.Failure.invalid
        }
        return RuntimeProfile(format: reply.format, bytes: Data(reply.profile.utf8), cnrbPath: nil, settings: snapshot)
    }

    private func report<T: Decodable>(format: UInt32, bytes: Data, settings: Data,
                                      includeProfile: Bool) throws -> T {
        guard !settings.isEmpty, settings.count <= 65536 else { throw Failure.invalid }
        let result = bytes.withUnsafeBytes { (input: UnsafeRawBufferPointer) in
            settings.withUnsafeBytes { (prefs: UnsafeRawBufferPointer) in
                let source = input.bindMemory(to: UInt8.self).baseAddress
                let local = prefs.bindMemory(to: UInt8.self).baseAddress
                return includeProfile
                    ? cn_profile_runtime_json(format, source, input.count, local, prefs.count)
                    : cn_profile_settings_json(format, source, input.count, local, prefs.count)
            }
        }
        guard let result else { throw Failure.invalid }
        defer { cn_json_free(result) }
        return try JSONDecoder().decode(T.self, from: Data(bytes: result, count: strlen(result)))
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

    private var isLocal: Bool { file.isFileURL && (file.host?.isEmpty != false || file.host == "localhost") }

    private func read() throws -> Data {
        guard isLocal else { throw Failure.invalid }
        let fd = Darwin.open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            if errno == ENOENT { return Data("{}".utf8) }
            throw Failure.invalid
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
              (1...65536).contains(info.st_size),
              let data = try handle.read(upToCount: 65537), data.count == info.st_size else { throw Failure.invalid }
        return data
    }

    private func snapshot(from data: Data) throws -> Snapshot {
        Snapshot(data: data, fields: try JSONDecoder().decode(RuntimeSettings.self, from: data))
    }

    func load() throws -> Snapshot {
        let data = try read()
        // Reject invalid existing keys before the editor can replace or remove them.
        if !data.elementsEqual("{}".utf8) {
            // A named upstream may inherit bootstrap DNS from the subscription. This
            // offline validation profile is never saved or passed to a runtime.
            let candidate: Candidate = try report(format: CN_FORMAT_CLASH,
                bytes: Data("dns: {default-nameserver: ['192.0.2.53']}\nrules: ['MATCH,DIRECT']\n".utf8),
                settings: data, includeProfile: false)
            guard candidate.status == "ok" else { throw Failure.invalid }
        }
        return try snapshot(from: data)
    }

    @discardableResult
    func save(_ next: Snapshot, format: UInt32 = CN_FORMAT_CLASH,
              bytes: Data = Data("mode: rule\nrules:\n  - MATCH,DIRECT\n".utf8)) throws -> Saved {
        guard isLocal else { throw Failure.invalid }
        guard var json = try JSONSerialization.jsonObject(with: next.data) as? [String: Any],
              let edits = try JSONSerialization.jsonObject(with: JSONEncoder().encode(next.fields)) as? [String: Any]
        else { throw Failure.invalid }
        for key in RuntimeSettings.CodingKeys.allCases {
            json[key.rawValue] = edits[key.rawValue]
        }
        let data = try JSONSerialization.data(withJSONObject: json, options: [.withoutEscapingSlashes])
        let candidate: Candidate = try report(format: format, bytes: bytes, settings: data, includeProfile: false)
        guard candidate.status == "ok" else { throw Failure.invalid }
        var directory = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        if directory.lastPathComponent == "LocalPreferences" {
            var flags = URLResourceValues()
            flags.isExcludedFromBackup = true
            try directory.setResourceValues(flags)
        }
        // Share the CLI's sidecar lock across host processes and atomic replacements.
        let lock = Darwin.open(file.path + ".lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_EXLOCK, mode_t(0o600))
        guard lock >= 0 else { throw errno == EWOULDBLOCK ? Failure.busy : Failure.invalid }
        defer { _ = Darwin.close(lock) }
        var info = stat()
        guard fstat(lock, &info) == 0, (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else { throw Failure.invalid }
        guard try read() == next.data else { throw Failure.conflict }
        try data.write(to: file, options: .atomic)
        guard let confirmed = try? read(), confirmed == data else { throw Failure.unconfirmed }
        return Saved(snapshot: try snapshot(from: confirmed), effectiveMode: candidate.settings.mode.value)
    }
}
