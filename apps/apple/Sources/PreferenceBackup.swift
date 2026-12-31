import CNProfile
import Foundation

enum PortablePreference: String, CaseIterable, Identifiable, Hashable, Sendable {
    case routing = "mode", nodes = "ipv6", aaaa = "dns.ipv6", resolver = "dns.enhanced-mode"
    case exclude = "dns.x-clashnext-exclude-simple-hostnames"

    var id: String { rawValue }
    var title: String {
        switch self {
        case .routing: "路由模式"
        case .nodes: "节点 IPv6"
        case .aaaa: "DNS AAAA"
        case .resolver: "DNS 解析模式"
        case .exclude: "单标签排除"
        }
    }

    func display(_ settings: RuntimeSettings) -> String? {
        func flag(_ value: Bool?) -> String? { value.map { $0 ? "开启" : "关闭" } }
        switch self {
        case .routing: return settings.routingMode.map(RoutingModeOption.displayName(for:))
        case .nodes: return flag(settings.networkIPv6)
        case .aaaa: return flag(settings.ipv6)
        case .resolver: return settings.mode.map { $0 == "fake-ip" ? "Fake-IP" : "Redir-Host" }
        case .exclude: return flag(settings.excludeSimpleHostnames)
        }
    }

    func copy(from input: RuntimeSettings, to output: inout RuntimeSettings) {
        switch self {
        case .routing: output.routingMode = input.routingMode
        case .nodes: output.networkIPv6 = input.networkIPv6
        case .aaaa: output.ipv6 = input.ipv6
        case .resolver: output.mode = input.mode
        case .exclude: output.excludeSimpleHostnames = input.excludeSimpleHostnames
        }
    }
}

enum PreferenceBackup {
    enum Failure: Error { case unchanged }

    struct Undo: Sendable {
        let session: UUID
        let revision: String
        let folder: RuntimePreferences.Folder
        let keys: [PortablePreference]
        let previous: RuntimeSettings
        let wasPresent: Bool
        let temporary: RoutingModeOption?
    }

    struct Review: Identifiable, Sendable {
        let id = UUID()
        let ticket: ProfileSync.Ticket
        let keys: [PortablePreference]
        enum Source: Sendable { case file(ProfileBackup.Revision), remote(PreferenceNetwork.Version), undo(wasPresent: Bool) }
        enum Publication: Sendable { case local(RuntimePreferences.Preview), upload }
        let source: Source
        let previous: RuntimeSettings
        let selected: RuntimeSettings
        let publication: Publication
        let temporary: RoutingModeOption?
        var reverting: Bool { if case .undo = source { return true }; return false }
        var restoringAbsence: Bool { if case .undo(wasPresent: false) = source { return true }; return false }
        var uploading: Bool { if case .upload = publication { return true }; return false }

        func recheck(_ context: ProfileSync.Context, snapshot: RuntimePreferences.Snapshot,
                     request: ProfileSyncRequest?, exchange: PreferenceNetwork.Exchange) async throws {
            try Task.checkCancellation()
            if case .local(let preview) = publication {
                guard try context.preferences.folder() == preview.folder else { throw RuntimePreferences.Failure.conflict }
            }
            switch source {
            case .file(let document): try document.check(maximum: Int(CN_MAX_PREFERENCE_VAULT_BYTES))
            case .remote(let version):
                guard let request else { throw ProfileSync.Failure.invalid }
                try await PreferenceNetwork.confirm(request, review: self, version: version,
                                                    snapshot: snapshot, context: context, exchange: exchange)
            case .undo: break
            }
            try context.checkSource()
            try Task.checkCancellation()
        }
    }

    static func transform(_ data: Data, restore: Bool, keys: [PortablePreference], password: String) throws -> Data {
        guard !keys.isEmpty, (1...1024).contains(password.utf8.count) else { throw ProfileBackup.Failure.invalid }
        let selection = try JSONEncoder().encode(keys.map(\.rawValue))
        var key = Data(password.utf8)
        defer { key.resetBytes(in: 0..<key.count) }
        var output = Data(count: 512)
        let count = data.withUnsafeBytes { (input: UnsafeRawBufferPointer) in
            selection.withUnsafeBytes { (names: UnsafeRawBufferPointer) in
                key.withUnsafeBytes { (secret: UnsafeRawBufferPointer) in
                    output.withUnsafeMutableBytes { (result: UnsafeMutableRawBufferPointer) in
                        cn_preferences_backup(restore, input.bindMemory(to: UInt8.self).baseAddress, input.count,
                            names.bindMemory(to: UInt8.self).baseAddress, names.count,
                            secret.bindMemory(to: UInt8.self).baseAddress, secret.count,
                            result.bindMemory(to: UInt8.self).baseAddress, result.count)
                    }
                }
            }
        }
        guard count > 0 else { throw ProfileBackup.Failure.invalid }
        output.count = count
        return output
    }

    static func transfer(_ selection: ProfileBackup.Selection, password: String, snapshot: RuntimePreferences.Snapshot,
                         context: ProfileSync.Context) async throws -> Review? {
        try Task.checkCancellation()
        try context.checkSource()
        let folder = try context.preferences.folder()
        try context.preferences.check(snapshot)
        let keys = selection.preferenceKeys
        switch selection.action {
        case .create:
            var chosen = RuntimeSettings()
            for key in keys { key.copy(from: snapshot.fields, to: &chosen) }
            let sealed = try transform(JSONEncoder().encode(chosen), restore: false, keys: keys, password: password)
            try Task.checkCancellation()
            try context.checkSource()
            try context.preferences.check(snapshot)
            guard try context.preferences.folder() == folder else { throw RuntimePreferences.Failure.conflict }
            try ProfileBackup.publish(sealed, to: selection)
            return nil
        case .restore:
            let (bytes, file) = try ProfileBackup.read(selection.url, maximum: Int(CN_MAX_PREFERENCE_VAULT_BYTES))
            try Task.checkCancellation()
            let data = try transform(bytes, restore: true, keys: keys, password: password)
            let selected = try JSONDecoder().decode(RuntimeSettings.self, from: data)
            return try prepare(keys: keys, selected: selected, snapshot: snapshot, context: context,
                               source: .file(file), folder: folder, temporary: context.ticket.temporaryMode)
        }
    }

    static func undo(_ history: Undo, snapshot: RuntimePreferences.Snapshot, context: ProfileSync.Context) async throws -> Review {
        guard context.ticket.session == history.session, snapshot.revision == history.revision else {
            throw RuntimePreferences.Failure.conflict
        }
        return try prepare(keys: history.keys, selected: history.previous, snapshot: snapshot, context: context,
                           source: .undo(wasPresent: history.wasPresent), folder: history.folder, temporary: history.temporary)
    }

    static func prepare(keys: [PortablePreference], selected: RuntimeSettings, snapshot: RuntimePreferences.Snapshot,
                        context: ProfileSync.Context, source: Review.Source, folder: RuntimePreferences.Folder,
                        temporary: RoutingModeOption?) throws -> Review {
        try Task.checkCancellation()
        var next = snapshot
        var previous = RuntimeSettings()
        for key in keys {
            key.copy(from: snapshot.fields, to: &previous)
            key.copy(from: selected, to: &next.fields)
        }
        guard next.fields != snapshot.fields else { throw Failure.unchanged }
        let preview: RuntimePreferences.Preview
        if let source = context.base {
            preview = try context.preferences.preview(next, format: source.format.rawValue, bytes: source.bytes)
        } else {
            preview = try context.preferences.preview(next)
        }
        try context.checkSource()
        try context.preferences.check(snapshot)
        guard preview.folder == folder, try context.preferences.folder() == folder else {
            throw RuntimePreferences.Failure.conflict
        }
        return Review(ticket: context.ticket, keys: keys, source: source, previous: previous,
                      selected: selected, publication: .local(preview), temporary: temporary)
    }
}
