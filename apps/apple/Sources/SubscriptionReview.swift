import CNProfile
import Foundation

struct SubscriptionReview: Sendable {
    let choice: ProfileSubscriptions.Choice
    let session: UUID
    let connectionRevision: UInt64
    let method: TakeoverMethod
    let temporaryMode: RoutingModeOption?
    let profile: InspectedProfile
    let diff: ProfileDiffV2?
    let preflight: OfflineProfileCheck
    var selections: PolicySelections.Snapshot { preflight.selections }
    var mode: RoutingModeOption? { preflight.mode }
    var requiresSelectionReset: Bool { mode == nil }
    var comparisonSource: String {
        switch choice.copy {
        case .candidate: "订阅候选"
        case .confirmed: "订阅已确认版"
        case .previous: "订阅上一版"
        }
    }

    static func prepare(_ choice: ProfileSubscriptions.Choice, session: UUID, connectionRevision: UInt64, base: InspectedProfile?,
                        method: TakeoverMethod, temporaryMode: RoutingModeOption?,
                        preferences: RuntimePreferences) throws -> Self {
        let profile = try choice.read()
        let diff = try base.map { old in
            let diff = try ProfileInspector.diffProfiles(oldData: old.bytes, oldFormat: old.format,
                                                         newData: profile.bytes, newFormat: profile.format)
            guard diff.origin == "offline_profile", diff.status == "ok", diff.old_profile_id == old.report.profile_id,
                  diff.new_profile_id == profile.report.profile_id else { throw SubscriptionProblem.invalid }
            return diff
        }
        let check = try OfflineProfileCheck.prepare(profile, sourceID: choice.source.selectionID, method: method,
                                                    preferences: preferences)
        return Self(choice: choice, session: session, connectionRevision: connectionRevision,
                    method: method, temporaryMode: temporaryMode, profile: profile, diff: diff, preflight: check)
    }

    func stage(preferences: RuntimePreferences) throws -> SubscriptionVersion? {
        try preflight.validate(preferences)
        if choice.copy != .candidate {
            guard try choice.read().bytes == profile.bytes else { throw SubscriptionProblem.stale }
            return nil
        }
        let version = try SubscriptionVersion(profile)
        do {
            try choice.archive.stage(version, source: choice.source.id, bytes: profile.bytes)
            return version
        } catch {
            try? choice.archive.delete(version, source: choice.source.id)
            throw SubscriptionProblem.storage
        }
    }
}

struct OfflineProfileCheck: Sendable {
    let selections: PolicySelections.Snapshot
    let settingsRevision: String
    let mode: RoutingModeOption?

    static func prepare(_ profile: InspectedProfile, sourceID: String, method: TakeoverMethod,
                        preferences: RuntimePreferences) throws -> Self {
        let selections = try PolicySelections(preferences: preferences, sourceID: sourceID).load()
        let runtime: RuntimeProfile
        do {
            runtime = try preferences.compose(format: profile.format.rawValue, bytes: profile.bytes)
            if method == .tun {
                _ = try runtime.installationRoutes(sourceFormat: profile.format.rawValue, sourceBytes: profile.bytes)
            } else if runtime.settings.fields.allowLAN == true || preferences.requestsLAN(runtime) {
                throw SubscriptionProblem.settings
            }
        } catch { throw SubscriptionProblem.settings }
        let mode = checkSelections(selections, runtime: runtime)
        if mode == nil, selections.choices?.isEmpty == true { throw SubscriptionProblem.invalid }
        return Self(selections: selections, settingsRevision: runtime.settings.revision, mode: mode)
    }

    // A nil bound-port pointer requests a private, listener-free handle. Do not attach DNS,
    // start a tunnel or borrow either live session's snapshot to validate another source.
    private static func checkSelections(_ saved: PolicySelections.Snapshot, runtime: RuntimeProfile) -> RoutingModeOption? {
        guard let payload = saved.payload, let choices = saved.choices else { return nil }
        var handle = runtime.bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            payload.withUnsafeBytes { (pins: UnsafeRawBufferPointer) in
                cn_runtime_open_with_selections(runtime.format, raw.bindMemory(to: UInt8.self).baseAddress,
                    raw.count, nil, 0, 0, 0, nil, pins.bindMemory(to: UInt8.self).baseAddress, pins.count)
            }
        }
        guard handle != nil else { return nil }
        defer { _ = cn_runtime_close(&handle) }
        guard let json = cn_runtime_snapshot_json(handle) else { return nil }
        defer { cn_json_free(json) }
        let data = Data(bytesNoCopy: json, count: strlen(json), deallocator: .none)
        guard let snapshot = try? JSONDecoder().decode(RuntimeSnapshotV2.self, from: data),
              !snapshot.takeover.proxy_listening, snapshot.confirms(choices) else { return nil }
        return snapshot.routingMode
    }

    func validate(_ preferences: RuntimePreferences) throws {
        let latest = try PolicySelections(preferences: preferences, sourceID: selections.sourceID).load()
        guard latest.payload == selections.payload, try preferences.load().revision == settingsRevision else {
            throw SubscriptionProblem.stale
        }
    }
}
