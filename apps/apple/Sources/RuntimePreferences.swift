#if !CN_WIDGET_EXTENSION
import CNProfile
#endif
import CryptoKit
import Darwin
import Foundation

#if !CN_WIDGET_EXTENSION
enum TrafficDirectory {
    static func bind(_ configure: (UnsafePointer<UInt8>?, Int) -> Int32) {
        let manager = FileManager.default
        let group = Bundle.main.object(forInfoDictionaryKey: "CNAppGroup") as? String
        let shared = group.flatMap { manager.containerURL(forSecurityApplicationGroupIdentifier: $0) }
        guard let base = shared ?? manager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return }
        var directory = base.appendingPathComponent("ClashNext.Traffic", isDirectory: true)
        do {
            try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            var attributes = URLResourceValues()
            attributes.isExcludedFromBackup = true
            try directory.setResourceValues(attributes)
            _ = Array(directory.path.utf8).withUnsafeBufferPointer { configure($0.baseAddress, $0.count) }
        } catch {
            // The live snapshot explicitly reports persisted=false without a bound store.
            return
        }
    }
}
#endif

extension Data {
    var sha256Hex: String { SHA256.hash(data: self).map { String(format: "%02x", $0) }.joined() }
}

struct TunnelRoutes: Codable, Sendable, Equatable {
    let autoRoute, autoDetectInterface, strictRoute: Bool

    enum CodingKeys: String, CodingKey {
        case autoRoute = "tun.auto-route"
        case autoDetectInterface = "tun.auto-detect-interface"
        case strictRoute = "tun.strict-route"
    }

    enum Failure: String, LocalizedError, Sendable {
        case autoRoute = "tun.auto-route"
        case autoDetectInterface = "tun.auto-detect-interface"
        case strictRoute = "tun.strict-route"

        var message: String {
            let name = switch self {
            case .autoRoute: "自动路由"
            case .autoDetectInterface: "自动检测接口"
            case .strictRoute: "严格路由"
            }
            return "增强模式无法启动：\(name)（\(rawValue)）已关闭。请在本机覆写中开启该项，或修改订阅后再连接。"
        }
        var errorDescription: String? { message }
    }

    var failure: Failure? {
        if !autoRoute { return .autoRoute }
        if !autoDetectInterface { return .autoDetectInterface }
        if !strictRoute { return .strictRoute }
        return nil
    }

    func applying(_ local: RuntimeSettings) -> TunnelRoutes {
        TunnelRoutes(autoRoute: local.autoRoute ?? autoRoute,
                     autoDetectInterface: local.autoDetectInterface ?? autoDetectInterface,
                     strictRoute: local.strictRoute ?? strictRoute)
    }

    func requireSupported() throws {
        if let failure { throw failure }
    }
}

#if !CN_WIDGET_EXTENSION
struct RuntimeProfile: Sendable {
    let format: UInt32
    let bytes: Data
    let cnrbPath: String?
    let settings: RuntimePreferences.Snapshot
    // The no-overrides fast path retains the original bytes without a Rust round trip.
    let effectiveRoutes: TunnelRoutes?

    func checkedTunnelRoutes() throws -> TunnelRoutes {
        let routes = try effectiveRoutes ?? RuntimePreferences.sourceRoutes(format: format, bytes: bytes)
        try routes.requireSupported()
        return routes
    }

    // Preserve the installed source's own values for later launches after overrides change.
    func installationRoutes(sourceFormat: UInt32, sourceBytes: Data) throws -> TunnelRoutes {
        let routes = try checkedTunnelRoutes()
        let local = settings.fields
        if local.autoRoute != nil || local.autoDetectInterface != nil || local.strictRoute != nil {
            return try RuntimePreferences.sourceRoutes(format: sourceFormat, bytes: sourceBytes)
        }
        return routes
    }
}
#endif

/// Editable projection only. The complete JSON snapshot is authoritative for Rust.
struct RuntimeSettings: Codable, Equatable, Sendable {
    var networkIPv6: Bool?
    var routingMode: String?
    var mixedPort: UInt16?
    var allowLAN: Bool?
    var logLevel: String?
    var sniffEnabled: Bool?
    var sniffProtocols: [String]?
    var skipDomains: [String]?
    var mtu: UInt16?
    var autoRoute: Bool?
    var autoDetectInterface: Bool?
    var strictRoute: Bool?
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
        case mixedPort = "mixed-port"
        case allowLAN = "allow-lan"
        case logLevel = "log-level"
        case sniffEnabled = "sniffer.enable"
        case sniffProtocols = "sniffer.protocols"
        case skipDomains = "sniffer.skip-domain"
        case mtu = "tun.mtu"
        case autoRoute = "tun.auto-route"
        case autoDetectInterface = "tun.auto-detect-interface"
        case strictRoute = "tun.strict-route"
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

/// Only explicit local overrides change the Apple launch defaults. In particular,
/// the engine's legacy sniff flag is ORed with the profile's sniffer setting.
struct TunnelParameters: Sendable {
    let mtu: UInt16
    let sniff: UInt8

    init(fields: RuntimeSettings) {
        mtu = fields.mtu ?? 1500
        sniff = fields.sniffEnabled == false ? 0 : 1
    }

    init(mtu: NSNumber?, sniff: NSNumber?) throws {
        let size = mtu ?? 1500, flag = sniff ?? 1
        guard let value = UInt16(exactly: size), (1280...9000).contains(value),
              let enabled = UInt8(exactly: flag), enabled <= 1 else { throw RuntimePreferences.Failure.invalid }
        self.mtu = value
        self.sniff = enabled
    }
}

/// The host is the sole writer. App extensions read the same atomic snapshot at each start.
struct RuntimePreferences: Sendable {
    enum Failure: Error { case invalid, lossy, conflict, busy, unconfirmed }
    let file: URL

    // Widgets have no profile Keychain access. Only these three inherited booleans
    // accompany the installed VPN profile; re-read the atomic overrides at launch.
    static let sourceRoutesKey = "sourceTunnelRoutes"

    static func installedRoutes(_ configuration: [String: Any]?) throws -> TunnelRoutes {
        guard let data = configuration?[sourceRoutesKey] as? Data else { throw Failure.invalid }
        return try JSONDecoder().decode(TunnelRoutes.self, from: data)
    }

    func checkInstalledRoutes(_ configuration: [String: Any]?) throws {
        let source = try Self.installedRoutes(configuration)
        let local = try JSONDecoder().decode(RuntimeSettings.self, from: read())
        try source.applying(local).requireSupported()
    }

    #if !CN_WIDGET_EXTENSION
    struct Snapshot: Sendable {
        fileprivate let original: Contents
        fileprivate let data: Data
        var wasPresent: Bool { original != .missing }
        /// Names the saved bytes, so a running session can report which version it loaded.
        let revision: String
        var fields: RuntimeSettings
    }

    // Approve a physical directory, not just a path containing the same JSON.
    // Before the first save, bind the nearest existing ancestor without creating anything.
    struct Folder: Sendable, Equatable {
        private let ancestor: URL
        private let missing: [String]
        private let device: dev_t
        private let inode: ino_t

        fileprivate init(_ directory: URL) throws {
            var cursor = directory
            var absent: [String] = []
            var info = stat()
            while lstat(cursor.path, &info) != 0 {
                guard errno == ENOENT, cursor.path != "/", !["", ".", ".."].contains(cursor.lastPathComponent) else {
                    throw Failure.invalid
                }
                absent.append(cursor.lastPathComponent)
                cursor.deleteLastPathComponent()
            }
            guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else { throw Failure.invalid }
            ancestor = cursor
            missing = absent
            device = info.st_dev
            inode = info.st_ino
        }

        private func matches(_ fd: Int32) -> Bool {
            var info = stat()
            return fstat(fd, &info) == 0 && info.st_dev == device && info.st_ino == inode
        }

        fileprivate func openForWrite(_ directory: URL) throws -> (Int32, Folder) {
            guard try Folder(directory) == self else { throw Failure.conflict }
            let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
            var fd = Darwin.open(ancestor.path, flags)
            guard fd >= 0 else { throw Failure.invalid }
            do {
                guard matches(fd) else { throw Failure.conflict }
                for name in missing.reversed() {
                    guard mkdirat(fd, name, mode_t(0o700)) == 0 else {
                        throw errno == EEXIST ? Failure.conflict : Failure.invalid
                    }
                    let child = openat(fd, name, flags)
                    guard child >= 0 else { throw Failure.invalid }
                    _ = Darwin.close(fd)
                    fd = child
                }
                let bound = try missing.isEmpty ? self : Folder(directory)
                guard bound.missing.isEmpty, bound.matches(fd) else { throw Failure.conflict }
                return (fd, bound)
            } catch {
                _ = Darwin.close(fd)
                throw error
            }
        }
    }

    func folder() throws -> Folder {
        guard isLocal else { throw Failure.invalid }
        return try Folder(file.deletingLastPathComponent())
    }

    struct Saved: Sendable {
        let snapshot: Snapshot
        let effectiveMode: String
        let folder: Folder
    }

    struct Preview: Sendable {
        fileprivate let original: Contents
        fileprivate let data: Data
        let settings: Candidate.Settings
        let folder: Folder
    }

    struct Candidate: Decodable, Sendable {
        struct Entry<Value: Decodable & Sendable>: Decodable, Sendable {
            let value: Value
            let source: String
        }
        struct Settings: Decodable, Sendable {
            let mode, logLevel: Entry<String>
            let mixedPort, mtu: Entry<UInt16>
            let allowLAN, sniffEnabled, autoRoute, autoDetectInterface, strictRoute: Entry<Bool>
            let sniffProtocols, skipDomains: Entry<[String]>

            var routes: TunnelRoutes {
                TunnelRoutes(autoRoute: autoRoute.value, autoDetectInterface: autoDetectInterface.value,
                             strictRoute: strictRoute.value)
            }

            enum CodingKeys: String, CodingKey {
                case mode
                case mixedPort = "mixed-port"
                case allowLAN = "allow-lan"
                case logLevel = "log-level"
                case sniffEnabled = "sniffer.enable"
                case sniffProtocols = "sniffer.protocols"
                case skipDomains = "sniffer.skip-domain"
                case mtu = "tun.mtu"
                case autoRoute = "tun.auto-route"
                case autoDetectInterface = "tun.auto-detect-interface"
                case strictRoute = "tun.strict-route"
            }
        }
        let status: String
        let settings: Settings
    }

    private struct Reply: Decodable {
        let status: String
        let format: UInt32
        let profile: String
        let effective: TunnelRoutes
    }

    /// A refusal carries no report; only the lossy conversion is named.
    private struct Refusal: Decodable { let reason: String? }

    func compose(format: UInt32, bytes: Data, cnrbPath: String? = nil) throws -> RuntimeProfile {
        let snapshot = try snapshot(from: readFile())
        let data = snapshot.data
        if data.lazy.filter({ ![9, 10, 13, 32].contains($0) }).elementsEqual("{}".utf8) {
            return RuntimeProfile(format: format, bytes: bytes, cnrbPath: cnrbPath, settings: snapshot, effectiveRoutes: nil)
        }
        let reply: Reply = try Self.report(format: format, bytes: bytes, settings: data, includeProfile: true)
        guard reply.status == "ok", reply.format <= CN_FORMAT_SINGBOX,
              !reply.profile.isEmpty, reply.profile.utf8.count <= Int(CN_MAX_PROFILE_BYTES) else {
            throw RuntimePreferences.Failure.invalid
        }
        return RuntimeProfile(format: reply.format, bytes: Data(reply.profile.utf8), cnrbPath: nil,
                              settings: snapshot, effectiveRoutes: reply.effective)
    }

    private static func sourceSettings(format: UInt32, bytes: Data) throws -> Candidate.Settings {
        let candidate: Candidate = try report(format: format, bytes: bytes, settings: Data("{}".utf8), includeProfile: false)
        guard candidate.status == "ok" else { throw Failure.invalid }
        return candidate.settings
    }

    static func sourceRoutes(format: UInt32, bytes: Data) throws -> TunnelRoutes {
        try sourceSettings(format: format, bytes: bytes).routes
    }

    // Diagnose a failed listener against the exact profile it tried, not a newer file on disk.
    func requestsLAN(_ runtime: RuntimeProfile) -> Bool {
        guard runtime.settings.fields.allowLAN == nil else { return false }
        return (try? Self.sourceSettings(format: runtime.format, bytes: runtime.bytes).allowLAN.value) == true
    }

    private static func report<T: Decodable>(format: UInt32, bytes: Data, settings: Data,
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
        let reply = Data(bytes: result, count: strlen(result))
        do {
            return try JSONDecoder().decode(T.self, from: reply)
        } catch {
            let refusal = try? JSONDecoder().decode(Refusal.self, from: reply)
            throw refusal?.reason == "lossy_conversion" ? Failure.lossy : Failure.invalid
        }
    }

    #endif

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

    fileprivate enum Contents: Equatable, Sendable {
        case missing
        case bytes(Data)
        case damaged(inode: UInt64, size: Int64, seconds: Int, nanoseconds: Int)
    }

    private func read() throws -> Data {
        switch try readFile() {
        case .missing: return Data("{}".utf8)
        case .bytes(let data): return data
        case .damaged: throw Failure.invalid
        }
    }

    fileprivate func readFile(limit: Int = 65536, privateFile: Bool = false, in directory: Int32? = nil) throws -> Contents {
        guard isLocal else { throw Failure.invalid }
        let flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        let fd = directory.map { openat($0, file.lastPathComponent, flags) } ?? Darwin.open(file.path, flags)
        guard fd >= 0 else {
            if errno == ENOENT { return .missing }
            throw Failure.invalid
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
              !privateFile || (info.st_nlink == 1 && info.st_uid == geteuid()) else { throw Failure.invalid }
        // Never parse an oversized or exposed record. Explicit offline reset still needs a
        // version to compare under the lock, without loading unbounded bytes into memory.
        if info.st_size > limit || (privateFile && info.st_mode & 0o077 != 0) {
            return .damaged(inode: info.st_ino, size: info.st_size,
                            seconds: info.st_ctimespec.tv_sec, nanoseconds: info.st_ctimespec.tv_nsec)
        }
        let data = try handle.read(upToCount: limit + 1) ?? Data()
        guard data.count == info.st_size else { throw Failure.invalid }
        return .bytes(data)
    }

    #if !CN_WIDGET_EXTENSION
    private func snapshot(from original: Contents) throws -> Snapshot {
        let data: Data
        switch original {
        case .missing: data = Data("{}".utf8)
        case .bytes(let stored): data = stored
        case .damaged: throw Failure.invalid
        }
        return Snapshot(original: original, data: data, revision: data.sha256Hex,
                        fields: try JSONDecoder().decode(RuntimeSettings.self, from: data))
    }

    func check(_ snapshot: Snapshot) throws {
        guard try readFile() == snapshot.original else { throw Failure.conflict }
    }

    func load() throws -> Snapshot {
        let snapshot = try snapshot(from: readFile())
        let data = snapshot.data
        // Reject invalid existing keys before the editor can replace or remove them.
        if !data.elementsEqual("{}".utf8) {
            // A named upstream may inherit bootstrap DNS from the subscription. This
            // offline validation profile is never saved or passed to a runtime.
            let candidate: Candidate = try Self.report(format: CN_FORMAT_CLASH,
                bytes: Data("dns: {default-nameserver: ['192.0.2.53']}\nrules: ['MATCH,DIRECT']\n".utf8),
                settings: data, includeProfile: false)
            guard candidate.status == "ok" else { throw Failure.invalid }
        }
        return snapshot
    }

    func preview(_ next: Snapshot, format: UInt32 = CN_FORMAT_CLASH,
                 bytes: Data = Data("mode: rule\nrules:\n  - MATCH,DIRECT\n".utf8)) throws -> Preview {
        guard isLocal else { throw Failure.invalid }
        guard var json = try JSONSerialization.jsonObject(with: next.data) as? [String: Any],
              let edits = try JSONSerialization.jsonObject(with: JSONEncoder().encode(next.fields)) as? [String: Any]
        else { throw Failure.invalid }
        for key in RuntimeSettings.CodingKeys.allCases {
            json[key.rawValue] = edits[key.rawValue]
        }
        let data = try JSONSerialization.data(withJSONObject: json, options: [.withoutEscapingSlashes])
        let candidate: Candidate = try Self.report(format: format, bytes: bytes, settings: data, includeProfile: false)
        guard candidate.status == "ok" else { throw Failure.invalid }
        return Preview(original: next.original, data: data, settings: candidate.settings, folder: try folder())
    }

    @discardableResult
    func save(_ next: Snapshot, format: UInt32 = CN_FORMAT_CLASH,
              bytes: Data = Data("mode: rule\nrules:\n  - MATCH,DIRECT\n".utf8)) throws -> Saved {
        try commit(preview(next, format: format, bytes: bytes))
    }

    func commit(_ preview: Preview, restoringAbsence: Bool = false) throws -> Saved {
        let saved = try replace(preview.data, expected: preview.original, approved: preview.folder,
                                restoringAbsence: restoringAbsence) { try readFile(in: $0) }
        let current = try snapshot(from: restoringAbsence ? .missing : .bytes(saved.data))
        return Saved(snapshot: current, effectiveMode: preview.settings.mode.value, folder: saved.folder)
    }

    // Reuse the same no-follow, private regular-file and readback rules for host-only documents.
    func privateDocument(limit: Int) throws -> Data? {
        switch try readFile(limit: limit, privateFile: true) {
        case .missing: return nil
        case .bytes(let data): return data
        case .damaged: throw Failure.invalid
        }
    }

    func replacePrivateDocument(_ data: Data, previous: Data?, limit: Int) throws {
        guard data.count <= limit else { throw Failure.invalid }
        _ = try replace(data, expected: previous.map(Contents.bytes) ?? .missing) {
            try readFile(limit: limit, privateFile: true, in: $0)
        }
    }

    // Earlier sync records used the default file mode inside a 0700 directory.
    func syncBaseline() throws -> Data? {
        switch try readFile() {
        case .missing: return nil
        case .bytes(let data): return data
        case .damaged: throw Failure.invalid
        }
    }

    func publishSyncBaseline(_ data: Data, previous: Data?, validate: () throws -> Void) throws {
        guard !data.isEmpty, data.count <= 65536 else { throw Failure.invalid }
        // The caller installs the validated session synchronously after rename. Nothing
        // may throw after that commit point, not even an inconclusive readback.
        _ = try replace(data, expected: previous.map(Contents.bytes) ?? .missing, verifyReadback: false) { directory in
            try validate()
            return try readFile(in: directory)
        }
    }

    fileprivate func replace(_ data: Data, expected: Contents, approved: Folder? = nil, verifyReadback: Bool = true,
                             restoringAbsence: Bool = false, readBack: (Int32) throws -> Contents) throws -> (data: Data, folder: Folder) {
        guard isLocal else { throw Failure.invalid }
        var directory = file.deletingLastPathComponent()
        let location = try approved ?? folder()
        let (parent, bound) = try location.openForWrite(directory)
        defer { _ = Darwin.close(parent) }
        if directory.lastPathComponent == "LocalPreferences" {
            let attributes = try FileManager.default.attributesOfItem(atPath: directory.path)
            guard attributes[.type] as? FileAttributeType == .typeDirectory,
                  attributes[.posixPermissions] as? Int == 0o700 else { throw Failure.invalid }
            var flags = URLResourceValues()
            flags.isExcludedFromBackup = true
            try directory.setResourceValues(flags)
        }
        // Share the CLI's sidecar lock across host processes and atomic replacements.
        let name = file.lastPathComponent
        let lock = openat(parent, name + ".lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_EXLOCK, mode_t(0o600))
        guard lock >= 0 else { throw errno == EWOULDBLOCK ? Failure.busy : Failure.invalid }
        defer { _ = Darwin.close(lock) }
        var info = stat()
        guard fstat(lock, &info) == 0, (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else { throw Failure.invalid }
        guard try readBack(parent) == expected, try folder() == bound else { throw Failure.conflict }
        if restoringAbsence {
            // Only undo of a first import may remove the reviewed file. Keep the
            // same lock across the check, directory-relative deletion and readback.
            guard case .bytes = expected, data.elementsEqual("{}".utf8) else { throw Failure.conflict }
            guard unlinkat(parent, name, 0) == 0 else { throw Failure.invalid }
            guard (try? readBack(parent)) == .missing, (try? folder()) == bound else { throw Failure.unconfirmed }
            return (data, bound)
        }
        let temporary = UUID().uuidString
        let fd = openat(parent, temporary, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else { throw Failure.invalid }
        defer { _ = unlinkat(parent, temporary, 0) }
        let output = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try output.write(contentsOf: data)
        try output.synchronize()
        try output.close()
        guard try readBack(parent) == expected, try folder() == bound else { throw Failure.conflict }
        if case .missing = expected {
            guard renameatx_np(parent, temporary, parent, name, UInt32(RENAME_EXCL)) == 0 else {
                throw errno == EEXIST ? Failure.conflict : Failure.invalid
            }
        } else {
            guard renameat(parent, temporary, parent, name) == 0 else { throw Failure.invalid }
        }
        if !verifyReadback { return (data, bound) }
        guard case let .bytes(confirmed)? = try? readBack(parent), confirmed == data,
              (try? folder()) == bound else { throw Failure.unconfirmed }
        return (confirmed, bound)
    }
    #endif
}

#if !CN_WIDGET_EXTENSION
/// Only opaque source IDs cross the VPN preferences boundary. A revision is retained even
/// after reset, so a stale window cannot win a save → reset → save race.
struct PolicySelections: Sendable {
    typealias Failure = RuntimePreferences.Failure
    private struct Record: Codable {
        let version: Int
        let revision: UUID
        let sourceID: String
        let choices: [String: String]
    }

    struct Snapshot: Sendable {
        let sourceID: String
        fileprivate let original: RuntimePreferences.Contents
        // nil = damaged, distinct from a confirmed, empty selection set.
        let choices: [String: String]?
        let payload: Data?
    }

    static func sourceID(_ identity: String) -> String {
        Data(identity.utf8).sha256Hex
    }

    private let storage: RuntimePreferences
    private let sourceID: String

    init(preferences: RuntimePreferences, sourceID: String) throws {
        guard sourceID.utf8.count == 64, sourceID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { throw Failure.invalid }
        self.sourceID = sourceID
        storage = RuntimePreferences(file: preferences.file.deletingLastPathComponent()
            .appendingPathComponent("policy-\(sourceID).json"))
    }

    private func read(in directory: Int32? = nil) throws -> RuntimePreferences.Contents {
        try storage.readFile(limit: 65536 + 1024, privateFile: true, in: directory)
    }

    private static func encoded<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(value)
    }

    private static func validName(_ name: String) -> Bool {
        !name.isEmpty && !name.contains("://") && !name.contains("\0")
    }

    static func payload(_ choices: [String: String]) throws -> Data {
        guard choices.allSatisfy({ validName($0.key) && validName($0.value) }) else { throw Failure.invalid }
        let data = try encoded(choices)
        guard data.count <= 65536 else { throw Failure.invalid }
        return data
    }

    func load() throws -> Snapshot {
        let original = try read()
        if case .missing = original {
            return Snapshot(sourceID: sourceID, original: original, choices: [:], payload: Data("{}".utf8))
        }
        // Require the writer's exact representation: never silently collapse duplicate keys.
        guard case let .bytes(data) = original, let record = try? JSONDecoder().decode(Record.self, from: data),
              record.version == 1, record.sourceID == sourceID, try Self.encoded(record) == data,
              let payload = try? Self.payload(record.choices) else {
            return Snapshot(sourceID: sourceID, original: original, choices: nil, payload: nil)
        }
        return Snapshot(sourceID: sourceID, original: original, choices: record.choices, payload: payload)
    }

    func save(_ choices: [String: String], replacing previous: Snapshot) throws -> Snapshot {
        guard previous.sourceID == sourceID, previous.choices != nil || choices.isEmpty else { throw Failure.invalid }
        let payload = try Self.payload(choices)
        let data = try Self.encoded(Record(version: 1, revision: UUID(), sourceID: sourceID, choices: choices))
        let confirmed = try storage.replace(data, expected: previous.original) { try read(in: $0) }
        return Snapshot(sourceID: sourceID, original: .bytes(confirmed.data), choices: choices, payload: payload)
    }
}
#endif
