import CNProfile
import Foundation

// The credentials stay in the foreground form. A pending decision retains only
// a redacted destination, account-bound object identity and the reviewed token.
enum PreferenceNetwork {
    typealias Exchange = @Sendable (Data) throws -> Data

    struct Version: Sendable {
        let object: String
        let destination: String
        let revision: String
        let push: Bool
        let folder: RuntimePreferences.Folder
        let expires: ContinuousClock.Instant
    }

    private struct Payload: Encodable {
        let storage: ProfileSyncRequest
        let selection: [String]
        let local: String
        let context: String
        let expect_revision: String?
    }

    // RuntimeSettings alone ignores unknown keys and treats null as inheritance.
    // A remote projection must describe precisely the values shown for approval.
    private struct Projection: Decodable {
        struct Key: CodingKey {
            let stringValue: String
            var intValue: Int? { nil }
            init?(intValue: Int) { return nil }
            init(stringValue: String) { self.stringValue = stringValue }
        }
        let values: RuntimeSettings
        let keys: Set<PortablePreference>

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: Key.self)
            let values = try RuntimeSettings(from: decoder)
            var seen = Set<PortablePreference>()
            for field in fields.allKeys {
                guard let key = PortablePreference(rawValue: field.stringValue), key.display(values) != nil else {
                    throw ProfileSync.Failure.invalid
                }
                seen.insert(key)
            }
            if let mode = values.routingMode, RoutingModeOption(slug: mode) == nil { throw ProfileSync.Failure.invalid }
            if let dns = values.mode, dns != "fake-ip" && dns != "redir-host" { throw ProfileSync.Failure.invalid }
            self.values = values
            keys = seen
        }
    }

    private struct Response: Decodable {
        let status, error, code, revision: String?
        let before, selected: Projection?
        let applied, changed: Bool?
    }

    static func exchange(_ payload: Data) throws -> Data {
        let owned = payload.withUnsafeBytes { raw in
            cn_preferences_sync_json(raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
        }
        guard let owned else { throw ProfileSync.Failure.invalid }
        defer { cn_json_free(owned) }
        let size = strnlen(owned, 2048)
        guard size < 2048 else { throw ProfileSync.Failure.invalid }
        return Data(bytes: owned, count: size)
    }

    private static func transfer(_ request: ProfileSyncRequest, keys: [PortablePreference],
                                 snapshot: RuntimePreferences.Snapshot, context: ProfileSync.Context,
                                 version: Version?, folder: RuntimePreferences.Folder, exchange: Exchange) throws -> Response {
        let requested = Set(keys)
        guard request.ready, request.action != .status, !keys.isEmpty, requested.count == keys.count else {
            throw ProfileSync.Failure.invalid
        }
        if let version {
            guard version.push == (request.action == .push), try request.slot(profile: "preferences") == version.object,
                  ContinuousClock.now < version.expires else { throw ProfileSync.Failure.stale }
        }
        var chosen = RuntimeSettings()
        for key in keys {
            if request.action == .push && key.display(snapshot.fields) == nil { throw ProfileSync.Failure.invalid }
            key.copy(from: snapshot.fields, to: &chosen)
        }
        let ticket = context.ticket
        let identity = [ticket.session.uuidString, String(ticket.connection), ticket.method.rawValue,
                        ticket.temporaryMode?.slug ?? "", context.base?.bytes.sha256Hex ?? "",
                        snapshot.revision, snapshot.wasPresent ? "saved" : "absent"]
        let payload = Payload(storage: request, selection: keys.map(\.rawValue),
                              local: String(decoding: try JSONEncoder().encode(chosen), as: UTF8.self),
                              context: try JSONEncoder().encode(identity).sha256Hex, expect_revision: version?.revision)
        var bytes = try JSONEncoder().encode(payload)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        guard bytes.count <= 65536 else { throw ProfileSync.Failure.invalid }
        try context.checkSource()
        try context.preferences.check(snapshot)
        guard try context.preferences.folder() == folder else { throw ProfileSync.Failure.stale }
        try Task.checkCancellation()
        let result = try JSONDecoder().decode(Response.self, from: exchange(bytes))
        if result.code == "access_denied" { throw ProfileSync.Failure.accessDenied }
        guard result.error == nil, result.code == nil, result.applied == false,
              let selected = result.selected, selected.keys == requested,
              request.action != .push || selected.values == chosen else { throw ProfileSync.Failure.remoteChanged }
        if version == nil {
            guard let before = result.before, result.changed == (before.values != selected.values) else {
                throw ProfileSync.Failure.invalid
            }
            if request.action == .push {
                guard before.keys.isEmpty || before.keys == requested else { throw ProfileSync.Failure.invalid }
            } else if before.values != chosen {
                throw ProfileSync.Failure.stale
            }
        }
        try Task.checkCancellation()
        try context.checkSource()
        try context.preferences.check(snapshot)
        guard try context.preferences.folder() == folder else { throw ProfileSync.Failure.stale }
        return result
    }

    static func review(_ request: ProfileSyncRequest, keys: [PortablePreference], snapshot: RuntimePreferences.Snapshot,
                       context: ProfileSync.Context, exchange: Exchange) async throws -> PreferenceBackup.Review {
        let folder = try context.preferences.folder()
        let result = try transfer(request, keys: keys, snapshot: snapshot, context: context,
                                  version: nil, folder: folder, exchange: exchange)
        guard result.status == "preview", let revision = result.revision, revision.utf8.count == 64,
              revision.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              let selected = result.selected?.values, let before = result.before?.values, let changed = result.changed else {
            throw ProfileSync.Failure.invalid
        }
        guard changed else { throw PreferenceBackup.Failure.unchanged }
        let version = Version(object: try request.slot(profile: "preferences"), destination: request.destination,
                              revision: revision, push: request.action == .push, folder: folder,
                              expires: ContinuousClock.now.advanced(by: .seconds(120)))
        if version.push {
            return .init(ticket: context.ticket, keys: keys, source: .remote(version), previous: before,
                         selected: selected, publication: .upload, temporary: nil)
        }
        return try PreferenceBackup.prepare(keys: keys, selected: selected, snapshot: snapshot, context: context,
                                            source: .remote(version), folder: folder, temporary: context.ticket.temporaryMode)
    }

    static func confirm(_ request: ProfileSyncRequest, review: PreferenceBackup.Review, version: Version,
                        snapshot: RuntimePreferences.Snapshot, context: ProfileSync.Context, exchange: Exchange) async throws {
        let result = try transfer(request, keys: review.keys, snapshot: snapshot, context: context,
                                  version: version, folder: version.folder, exchange: exchange)
        guard result.status == (version.push ? "pushed" : "pulled"), result.selected?.values == review.selected,
              ContinuousClock.now < version.expires else { throw ProfileSync.Failure.remoteChanged }
    }
}
