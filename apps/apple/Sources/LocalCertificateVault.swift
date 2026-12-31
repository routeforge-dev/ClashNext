import CNProfile
import Foundation

// Only these fields can leave the bridge. In particular, never render an error payload.
enum LocalCertificateState: Equatable, Sendable, Decodable {
    case uninitialized
    case ready(String, keyProtected: Bool, identityValid: Bool, creationUnconfirmed: Bool = false)
    case revoked(String?)
    case conflict, expired, busy, unavailable

    private enum Field: String, CodingKey {
        case status, fingerprint_sha256, key_protected, identity_valid, revoked_sha256
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: Field.self)
        func fingerprint(_ field: Field) throws -> String {
            let value = try fields.decode(String.self, forKey: field)
            guard value.utf8.count == 64, value.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
                throw DecodingError.dataCorruptedError(forKey: field, in: fields, debugDescription: "Invalid fingerprint")
            }
            return value
        }
        switch try fields.decode(String.self, forKey: .status) {
        case "uninitialized": self = .uninitialized
        case "ready":
            self = try .ready(fingerprint(.fingerprint_sha256),
                              keyProtected: fields.decode(Bool.self, forKey: .key_protected),
                              identityValid: fields.decode(Bool.self, forKey: .identity_valid))
        case "revoked":
            self = try .revoked(fields.decodeNil(forKey: .revoked_sha256) ? nil : fingerprint(.revoked_sha256))
        case "conflict": self = .conflict
        case "busy": self = .busy
        default: self = .unavailable
        }
    }

    var change: LocalCertificateChange? {
        switch self {
        case .uninitialized: .create(after: nil)
        case .revoked(let hash?): .create(after: hash)
        case .ready(let hash, _, _, _): .revoke(hash)
        default: nil
        }
    }
}

enum LocalCertificateChange: Equatable, Sendable {
    case create(after: String?)
    case revoke(String)

    var request: [String: String] {
        switch self {
        case .create(nil): ["op": "init"]
        case .create(let hash?): ["op": "init", "revoked_sha256": hash]
        case .revoke(let hash): ["op": "revoke", "fingerprint_sha256": hash]
        }
    }

    func checked(_ reply: LocalCertificateState, readback: LocalCertificateState) -> LocalCertificateState {
        switch reply {
        case .conflict, .busy, .unavailable: return reply
        default: break
        }
        switch (self, reply, readback) {
        case let (.create(previous), .ready(written, protected, valid, _), .ready(current, keyOK, identityOK, _))
            where previous != current && written == current:
            // A fingerprint alone cannot confirm the private key or its protection.
            return .ready(current, keyProtected: keyOK, identityValid: identityOK,
                          creationUnconfirmed: !(protected && valid && keyOK && identityOK))
        case let (.revoke(expected), .revoked(actual), .revoked(current)) where expected == actual && expected == current:
            return readback
        default: return .conflict
        }
    }
}

struct LocalCertificateReview: Identifiable, Equatable, Sendable {
    let id = UUID()
    let change: LocalCertificateChange
    let opened: ContinuousClock.Instant

    init(change: LocalCertificateChange, opened: ContinuousClock.Instant = .now) {
        self.change = change
        self.opened = opened
    }

    func valid(at now: ContinuousClock.Instant) -> Bool {
        now >= opened && now < opened.advanced(by: .seconds(60))
    }
}

// One serial executor for blocking file access and FFI. No app group, profile or sync paths.
actor LocalCertificateVault {
    static let shared: LocalCertificateVault = {
        #if targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains("--temporary-certificate-test") { return temporary() }
        #endif
        return LocalCertificateVault()
    }()

    nonisolated let temporaryRoot: URL?
    private init(temporaryRoot: URL? = nil) { self.temporaryRoot = temporaryRoot }

    #if targetEnvironment(simulator)
    static func temporary() -> LocalCertificateVault {
        LocalCertificateVault(temporaryRoot: FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true))
    }
    #endif

    private func directory() throws -> URL {
        let fm = FileManager.default
        var root = try temporaryRoot ?? fm.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
            .appendingPathComponent("ClashNext.LocalCertificate", isDirectory: true)
        if !fm.fileExists(atPath: root.path) {
            try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        }
        let attributes = try fm.attributesOfItem(atPath: root.path)
        guard attributes[.type] as? FileAttributeType == .typeDirectory,
              attributes[.ownerAccountID] as? UInt32 == geteuid(),
              attributes[.posixPermissions] as? Int == 0o700 else { throw CocoaError(.fileReadNoPermission) }
        // Exclude the entire parent before the core can create any files under it.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try root.setResourceValues(values)
        return root.appendingPathComponent("identity", isDirectory: true)
    }

    func perform(_ review: LocalCertificateReview? = nil) -> LocalCertificateState {
        guard !Task.isCancelled, let directory = try? directory(), !Task.isCancelled else { return .unavailable }
        guard let review else { return call(directory, ["op": "status"]) }
        // Queueing and directory protection consume the original authorization.
        // Do not apply the deadline to readback after a committed operation.
        guard review.valid(at: .now) else { return .expired }
        let reply = call(directory, review.change.request)
        return review.change.checked(reply, readback: call(directory, ["op": "status"]))
    }

    private func call(_ directory: URL, _ request: [String: String]) -> LocalCertificateState {
        guard let data = try? JSONEncoder().encode(request) else { return .unavailable }
        let ptr = Array(directory.path.utf8).withUnsafeBufferPointer { path in
            data.withUnsafeBytes { bytes in
                cn_ca_manage_json(path.baseAddress, path.count, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
            }
        }
        guard let ptr else { return .unavailable }
        defer { cn_json_free(ptr) }
        let count = strnlen(ptr, 1024)
        guard count < 1024 else { return .unavailable }
        return (try? JSONDecoder().decode(LocalCertificateState.self, from: Data(bytes: ptr, count: count))) ?? .unavailable
    }
}
