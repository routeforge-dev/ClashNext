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
        let expires: ContinuousClock.Instant
    }

    private struct Payload: Encodable {
        let storage: ProfileSyncRequest
        let selection: [String]
        let local: String
        let context: String
        let expect_revision: String?
    }

    private struct Response: Decodable {
        let status, error, code, revision: String?
        let before, selected: RuntimeSettings?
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
                                 version: Version?, exchange: Exchange) throws -> Response {
        guard request.ready, request.action != .status, !keys.isEmpty, Set(keys).count == keys.count else {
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
        try Task.checkCancellation()
        let result = try JSONDecoder().decode(Response.self, from: exchange(bytes))
        if result.code == "access_denied" { throw ProfileSync.Failure.accessDenied }
        guard result.error == nil, result.code == nil, result.applied == false,
              let selected = result.selected, keys.allSatisfy({ $0.display(selected) != nil }),
              request.action != .push || selected == chosen else { throw ProfileSync.Failure.remoteChanged }
        try Task.checkCancellation()
        try context.checkSource()
        try context.preferences.check(snapshot)
        return result
    }

    static func review(_ request: ProfileSyncRequest, keys: [PortablePreference], snapshot: RuntimePreferences.Snapshot,
                       context: ProfileSync.Context, exchange: Exchange) async throws -> PreferenceBackup.Review {
        let result = try transfer(request, keys: keys, snapshot: snapshot, context: context, version: nil, exchange: exchange)
        guard result.status == "preview", let revision = result.revision, revision.utf8.count == 64,
              let selected = result.selected, let before = result.before, let changed = result.changed else {
            throw ProfileSync.Failure.invalid
        }
        guard changed else { throw PreferenceBackup.Failure.unchanged }
        let version = Version(object: try request.slot(profile: "preferences"), destination: request.destination,
                              revision: revision, push: request.action == .push,
                              expires: ContinuousClock.now.advanced(by: .seconds(120)))
        if version.push {
            return .init(ticket: context.ticket, keys: keys, source: .remote(version), previous: before,
                         selected: selected, publication: .upload, temporary: nil)
        }
        return try PreferenceBackup.prepare(keys: keys, selected: selected, snapshot: snapshot, context: context,
                                            source: .remote(version), temporary: context.ticket.temporaryMode)
    }

    static func confirm(_ request: ProfileSyncRequest, review: PreferenceBackup.Review, version: Version,
                        snapshot: RuntimePreferences.Snapshot, context: ProfileSync.Context, exchange: Exchange) async throws {
        let result = try transfer(request, keys: review.keys, snapshot: snapshot, context: context,
                                  version: version, exchange: exchange)
        guard result.status == (version.push ? "pushed" : "pulled"), result.selected == review.selected,
              ContinuousClock.now < version.expires else { throw ProfileSync.Failure.remoteChanged }
    }
}
