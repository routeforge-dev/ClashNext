import CNProfile
import Foundation
import SwiftUI
import UniformTypeIdentifiers

struct ProfileSyncRequest: Encodable, Sendable {
    enum Action: String, Encodable, Sendable { case status, push, pull }
    var action = Action.status
    var provider = "webdav"
    var endpoint = ""
    var username = ""
    var secret = ""
    var password = ""
    var region = ""
    var bucket = ""
    var key = ""
    var path_style = false

    var ready: Bool {
        guard let url = URLComponents(string: endpoint), url.scheme == "https", !(url.host ?? "").isEmpty,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              !username.isEmpty, !secret.isEmpty, (1...1024).contains(password.utf8.count) else { return false }
        if provider == "webdav" { return url.path.count > 1 }
        return provider == "s3" && (url.path.isEmpty || url.path == "/") && !region.isEmpty
            && !bucket.isEmpty && !key.isEmpty && !key.contains("?") && !key.contains("#")
    }

    func slot(profile: String) throws -> String {
        let identity = [profile, provider, endpoint, username] + (provider == "s3" ? [region, bucket, key, String(path_style)] : [])
        return try JSONEncoder().encode(identity).sha256Hex
    }

    var destination: String {
        guard let url = URLComponents(string: endpoint), let host = url.host else { return "未指定目标" }
        let port = url.port.flatMap { $0 == 443 ? nil : ":\($0)" } ?? ""
        return (provider == "s3" ? "S3" : "WebDAV") + " / " + host + port
    }

    mutating func clearCredentials() {
        username = ""
        clearPasswords()
    }

    mutating func clearPasswords() {
        secret = ""
        password = ""
    }

    // The form commits the edit and invalidation in one setter, before any
    // button can take a snapshot. A transfer request itself stays immutable.
    mutating func edit(_ next: Self) -> Bool {
        if provider != next.provider {
            self = Self(provider: next.provider)
            return true
        }
        // String equality folds canonical Unicode equivalents. The provider,
        // local slot and vault use the actual UTF-8 bytes instead.
        let targetChanged = !endpoint.utf8.elementsEqual(next.endpoint.utf8) || !region.utf8.elementsEqual(next.region.utf8)
            || !bucket.utf8.elementsEqual(next.bucket.utf8) || !key.utf8.elementsEqual(next.key.utf8) || path_style != next.path_style
        let userChanged = !username.utf8.elementsEqual(next.username.utf8)
        guard targetChanged || userChanged || action != next.action || !secret.utf8.elementsEqual(next.secret.utf8)
            || !password.utf8.elementsEqual(next.password.utf8) else { return false }
        self = next
        if targetChanged { clearCredentials() }
        else if userChanged { clearPasswords() }
        return true
    }
}

enum ProfileSync {
    enum Failure: Error { case invalid, stale, remoteChanged, unavailable, accessDenied }
    enum Status: String, Decodable, Sendable {
        case unchanged, localChanged = "local_changed", remoteChanged = "remote_changed", conflict, pushed, pulled
        var label: String {
            switch self {
            case .unchanged: "无变化"
            case .localChanged: "本地有变化"
            case .remoteChanged: "远端有变化"
            case .conflict: "版本冲突，未覆盖配置。可只读查看远端，保留两边的修改。"
            case .pushed: "已推送"
            case .pulled: "已拉取，待审阅。"
            }
        }
    }

    enum Source: Sendable {
        case session(String), managed, file(URL, String)
        case subscription(UUID, SubscriptionVersion, SubscriptionArchive)

        var identity: String {
            switch self {
            case .session(let id): id
            case .managed: "managed"
            case .file(let url, _): url.standardizedFileURL.path
            case .subscription(let id, _, _): "subscription:" + id.uuidString
            }
        }
    }

    struct Ticket: Equatable, Sendable {
        let session: UUID
        let connection: UInt64
        let method: TakeoverMethod
        let temporaryMode: RoutingModeOption?
    }

    struct Context: Sendable {
        let ticket: Ticket
        let source: Source
        let copy: ManagedClashCopy
        let openedRevision: String?
        let base: InspectedProfile?
        let preferences: RuntimePreferences

        // Edits and sync are session-only. Compare the backing file to the version
        // originally opened, not to the possibly edited bytes in the session.
        func checkSource() throws {
            switch source {
            case .session: return
            case .managed:
                guard try copy.read().sha256Hex == openedRevision else { throw Failure.stale }
            case .file(let url, let digest):
                guard try ProfileInspector.readFile(at: url).0.sha256Hex == digest else { throw Failure.stale }
            case .subscription(let id, let version, let archive):
                guard let source = try archive.load().1.first(where: { $0.id == id }),
                      source.confirmed == version else { throw Failure.stale }
                _ = try archive.read(version, source: source)
            }
        }
    }

    struct Baseline: Sendable {
        let file: URL
        let previous: Data?
        let next: Data

        func check(_ expected: Data?) throws {
            let directory = file.deletingLastPathComponent()
            try ProfileSync.checkPrivateDirectory(directory.deletingLastPathComponent())
            try ProfileSync.checkPrivateDirectory(directory)
            guard try RuntimePreferences(file: file).syncBaseline() == expected else { throw Failure.stale }
        }

        // Called only after offline acceptance, without a suspension before installation.
        func publish(validate: () throws -> Void) throws {
            try check(previous)
            try RuntimePreferences(file: file).publishSyncBaseline(next, previous: previous, validate: validate)
        }
    }

    struct Undo: Sendable {
        let bytes: Data
        let name: String
        let sourceID: String
        // Restoring a standalone document does not publish a remote checkpoint.
        let baseline: Baseline?

        func review(in context: Context) throws -> Review {
            if let baseline { try baseline.check(baseline.next) }
            let review = try Review.prepare(bytes, name: name, sourceID: sourceID, origin: "本次会话 · 上一版",
                                            purpose: .undo(baseline), in: context)
            try context.checkSource()
            return review
        }
    }

    struct Review: Sendable {
        enum Purpose: Sendable { case adopt(Baseline), compare, restore(ProfileBackup.Revision), undo(Baseline?) }
        let id = UUID()
        let ticket: Ticket
        let profile: InspectedProfile
        let diff: ProfileDiffV2?
        let origin: String
        let purpose: Purpose
        let preflight: OfflineProfileCheck?

        var comparisonSource: String {
            if reverting { return "同步或恢复前的版本" }
            return restoring ? "加密备份" : "远端版本"
        }
        var comparisonOnly: Bool { if case .compare = purpose { return true }; return false }
        var reverting: Bool { if case .undo = purpose { return true }; return false }
        var restoring: Bool { if case .restore = purpose { return true }; return false }

        static func prepare(_ bytes: Data, name: String, sourceID: String, origin: String,
                            purpose: Purpose, in context: Context) throws -> Self {
            let profile = try ProfileInspector.inspectBytes(bytes, sourceName: name, format: .clash, cnrbOutputURL: nil)
            guard profile.report.profile_id?.utf8.count == 64, !ManagedClashCopy.isSample(bytes) else { throw Failure.invalid }
            let diff = try context.base.map { old in
                let diff = try ProfileInspector.diffProfiles(oldData: old.bytes, oldFormat: .clash, newData: bytes, newFormat: .clash)
                guard diff.origin == "offline_profile", diff.status == "ok", diff.old_profile_id == old.report.profile_id,
                      diff.new_profile_id == profile.report.profile_id else { throw Failure.invalid }
                return diff
            }
            let preflight: OfflineProfileCheck?
            if case .compare = purpose {
                preflight = nil
            } else {
                // A rejected candidate remains readable but cannot advance the baseline.
                preflight = try? OfflineProfileCheck.prepare(profile, sourceID: sourceID, method: context.ticket.method,
                                                             preferences: context.preferences)
            }
            return Self(ticket: context.ticket, profile: profile, diff: diff, origin: origin,
                        purpose: purpose, preflight: preflight)
        }
    }

    enum Outcome: Sendable {
        case result(Status), uploaded(Status, Baseline), review(Review)
    }

    private static func checkPrivateDirectory(_ url: URL) throws {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard attrs[.type] as? FileAttributeType == .typeDirectory,
              attrs[.posixPermissions] as? Int == 0o700 else { throw Failure.invalid }
    }

    private static func privateDirectory(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try checkPrivateDirectory(url)
    }

    typealias Exchange = @Sendable (URL, Data) throws -> Status

    static func decodeResponse(_ data: Data) throws -> Status {
        struct Response: Decodable {
            let status: Status?
            let code: String?
            let error: String?
        }
        let response = try JSONDecoder().decode(Response.self, from: data)
        if response.code == "access_denied" { throw Failure.accessDenied }
        guard response.code == nil, response.error == nil, let status = response.status else { throw Failure.unavailable }
        return status
    }

    static func exchange(stage: URL, payload: Data) throws -> Status {
        let ptr = Array(stage.path.utf8).withUnsafeBufferPointer { dir in
            payload.withUnsafeBytes { raw in
                cn_profile_sync_json(dir.baseAddress, dir.count, raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
            }
        }
        guard let ptr else { throw Failure.invalid }
        defer { cn_json_free(ptr) }
        let count = strnlen(ptr, 1024)
        guard count < 1024 else { throw Failure.invalid }
        return try decodeResponse(Data(bytes: ptr, count: count))
    }

    static func run(_ request: ProfileSyncRequest, in context: Context, compare: Bool, exchange: Exchange,
                    confirming review: Review? = nil) throws -> Outcome {
        guard request.ready, request.action != .push || context.base != nil, !compare || request.action == .pull,
              context.base == nil || context.base?.format == .clash else { throw Failure.invalid }
        try context.checkSource()
        let payload = try JSONEncoder().encode(request)
        guard payload.count <= 65536 else { throw Failure.invalid }
        let fm = FileManager.default
        let support = try context.copy.root ?? fm.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                      appropriateFor: nil, create: true)
        var root = support.appendingPathComponent("ClashNext.ProfileSync", isDirectory: true)
        try privateDirectory(root)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try root.setResourceValues(values)
        let slot = try request.slot(profile: context.source.identity)
        let directory = root.appendingPathComponent(slot, isDirectory: true)
        let baseline = directory.appendingPathComponent("profile.yaml.sync.json")
        if let review {
            // Check the complete local slot, not just the hostname shown in the UI.
            guard !compare, request.action == .pull, review.ticket == context.ticket,
                  case .adopt(let reviewed) = review.purpose, reviewed.file == baseline else { throw Failure.stale }
            try reviewed.check(reviewed.previous)
        }
        try privateDirectory(directory)
        let previous = try RuntimePreferences(file: baseline).syncBaseline()
        let stage = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try privateDirectory(stage)
        defer { try? fm.removeItem(at: stage) }
        let file = stage.appendingPathComponent("profile.yaml")
        let state = stage.appendingPathComponent("profile.yaml.sync.json")
        // Only the explicit, read-only comparison uses an empty slot. In particular,
        // never hide an untracked local edit from Rust's first-contact conflict check.
        if !compare {
            try previous?.write(to: state, options: .withoutOverwriting)
            try context.base?.bytes.write(to: file, options: .withoutOverwriting)
        }
        let status: Status
        do { status = try exchange(stage, payload) }
        catch Failure.accessDenied { throw Failure.accessDenied }
        catch where review != nil { throw Failure.unavailable }
        try context.checkSource()
        guard try RuntimePreferences(file: baseline).syncBaseline() == previous else { throw Failure.stale }
        if let review, case .adopt(let reviewed) = review.purpose {
            // The native checkpoint binds the strong ETag and the authenticated
            // profile hash. Never install the second response in place of the review.
            guard previous == reviewed.previous, status == .pulled,
                  try RuntimePreferences(file: state).syncBaseline() == reviewed.next,
                  try ProfileInspector.readFile(at: file).0 == review.profile.bytes else { throw Failure.remoteChanged }
            return .review(review)
        }
        if status == .conflict || request.action == .status { return .result(status) }
        guard let next = try RuntimePreferences(file: state).syncBaseline(), !next.isEmpty else { throw Failure.invalid }
        let change = Baseline(file: baseline, previous: previous, next: next)
        if request.action == .push {
            guard status == .pushed || status == .unchanged else { throw Failure.invalid }
            return .uploaded(status, change)
        }
        guard status == .pulled else { throw Failure.invalid }
        let bytes = try ProfileInspector.readFile(at: file).0
        let remote = try request.slot(profile: "remote")
        let review = try Review.prepare(bytes, name: "同步 · profile.yaml", sourceID: remote,
                                        origin: "\(request.destination) · \(remote.prefix(12))",
                                        purpose: compare ? .compare : .adopt(change), in: context)
        return .review(review)
    }
}

extension EnvironmentValues {
    @Entry var revealSyncField: (@MainActor (String) -> Void)? = nil
}

// The label remains visible after a masked value replaces the prompt. The
// native field owns its spoken name and identifier, never the container.
@MainActor
private struct SyncField: View {
    let title: String
    @Binding var value: String
    let id: String
    let focus: FocusState<String?>.Binding
    var next: String?
    var masked = false
    var onActivate: (() -> Void)?
    @Environment(\.colorScheme) private var scheme
    @Environment(\.revealSyncField) private var reveal

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: title)
                .font(InstrumentType.text(.subheadline))
                .foregroundStyle(InstrumentSecondaryInk())
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityHidden(true)
            Group {
                if masked {
                    SecureField("", text: $value)
                } else {
                    TextField("", text: $value).font(.body.monospaced())
                }
            }
            .focused(focus, equals: id)
            .submitLabel(next == nil ? .done : .next)
            .onSubmit { focus.wrappedValue = next }
            .instrumentField()
            .overlay {
                if focus.wrappedValue == id {
                    Rectangle().strokeBorder(InstrumentPalette(isDark: scheme == .dark).ink(.profiles), lineWidth: 2)
                        .allowsHitTesting(false)
                }
            }
            .contentShape(Rectangle())
            .simultaneousGesture(TapGesture().onEnded {
                onActivate?()
                focus.wrappedValue = id
            })
            .accessibilityLabel(Text(verbatim: title))
            .accessibilityIdentifier(id)
        }
        .id(id)
        .onChange(of: focus.wrappedValue == id) { _, active in
            if active { reveal?(id) }
        }
    }
}

@MainActor
struct StorageFields: View {
    @Binding var request: ProfileSyncRequest
    let focus: FocusState<String?>.Binding
    let preferences: Bool
    @Environment(\.revealSyncField) private var reveal

    // A tap can reach the native field before SwiftUI publishes keyboard focus.
    // Also handle keyboard and VoiceOver navigation without a touch event.
    private func revokePasswords() {
        guard !request.secret.isEmpty || !request.password.isEmpty else { return }
        var next = request
        next.clearPasswords()
        request = next
    }

    var body: some View {
        Picker("存储服务", selection: $request.provider) {
            Text("WebDAV").tag("webdav")
            Text("S3").tag("s3")
        }.pickerStyle(.segmented)
        SyncField(title: request.provider == "s3" ? "HTTPS 服务地址" : (preferences ? "偏好文件 HTTPS 地址" : "HTTPS 文件地址"),
                  value: $request.endpoint, id: "sync-endpoint", focus: focus,
                  next: request.provider == "s3" ? "sync-region" : "sync-account")
        if request.provider == "s3" {
            SyncField(title: "区域", value: $request.region, id: "sync-region", focus: focus, next: "sync-bucket")
            SyncField(title: "存储桶", value: $request.bucket, id: "sync-bucket", focus: focus, next: "sync-key")
            SyncField(title: preferences ? "偏好对象键" : "对象键", value: $request.key, id: "sync-key", focus: focus, next: "sync-account")
            Toggle("路径式寻址", isOn: $request.path_style).toggleStyle(InstrumentToggleStyle())
        }
        SyncField(title: request.provider == "s3" ? "Access Key ID" : "用户名",
                  value: $request.username, id: "sync-account", focus: focus, next: "sync-secret", masked: true,
                  onActivate: revokePasswords)
            .onChange(of: focus.wrappedValue) { previous, current in
                if current == "sync-account" {
                    revokePasswords()
                } else if previous == "sync-password", current == nil, request.provider == "webdav", request.ready {
                    reveal?(preferences ? "preference-storage" : "manual-profile-sync")
                }
            }
        SyncField(title: request.provider == "s3" ? "Secret Access Key" : "服务密码",
                  value: $request.secret, id: "sync-secret", focus: focus, next: "sync-password", masked: true)
        SyncField(title: "同步加密口令", value: $request.password, id: "sync-password", focus: focus, masked: true)
        if request.password.utf8.count > 1024 {
            Text("口令不能超过 1024 个 UTF-8 字节。").font(InstrumentType.text(.caption))
        }
        if focus.wrappedValue != "sync-account", request.ready,
           let object = try? request.slot(profile: preferences ? "preferences" : "remote") {
            Text(verbatim: "存储目标：\(request.destination) / \(object.prefix(12))")
                .instrumentReading().accessibilityIdentifier("sync-destination")
        }
    }
}

@MainActor
struct ProfileSyncPlane: View {
    let store: ClashNextStore
    @Environment(\.scenePhase) private var phase
    @Environment(\.revealSyncField) private var reveal
    @FocusState private var focusedField: String?
    @State private var request = ProfileSyncRequest()
    @State private var expanded = false
    @State private var confirmPush = false
    @State private var pushSession: UUID?
    @State private var operation: Task<Void, Never>?
    @State private var documentAction = ProfileBackup.Action.restore
    @State private var picking = false
    @State private var pickerSession: UUID?
    @State private var selection: ProfileBackup.Selection?
    @State private var pickerNotice: String?
    @State private var preferencesOpen = false

    private var canSubmit: Bool {
        focusedField != "sync-account" && request.ready && store.canSyncProfile
    }

    private var fields: Binding<ProfileSyncRequest> {
        Binding(get: { request }, set: { next in
            guard !store.isCheckingProfile, store.syncReview == nil, request.edit(next) else { return }
            confirmPush = false
            pushSession = nil
            store.syncFormEdited()
        })
    }

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "MANUAL SYNC", section: .profiles, title: "配置同步")
            if let selection {
                BackupAuthorization(selection: selection, source: store.currentProfile?.sourceName,
                                    cancel: { self.selection = nil }) { password in
                    self.selection = nil
                    operation = Task { await store.transferBackup(selection, password: password) }
                }.id(selection.id)
            } else if !expanded && store.syncReview == nil {
                Text("使用系统文件选择器访问本机或 iCloud 云盘。只备份 Clash 原文，不含本机设置和同步记录。")
                    .font(InstrumentType.text(.caption))
                InstrumentActionRow {
                    Button("新建加密备份…") { choose(.create) }
                        .disabled(store.currentProfile == nil).accessibilityIdentifier("backup-create")
                    Button("从加密文件恢复…") { choose(.restore) }.accessibilityIdentifier("backup-restore")
                }.buttonStyle(InstrumentButtonStyle()).disabled(!store.canSyncProfile || picking)
                if let pickerNotice { Text(pickerNotice).font(InstrumentType.text(.caption)) }
                Button("选择偏好…") {
                    closeReview()
                    preferencesOpen = true
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!store.canTransferPreferences || picking)
                .accessibilityIdentifier("preferences-open")
            }
            // A container identifier overrides the text fields' own AX identifiers on iOS.
            Button {
                expanded.toggle()
                if !expanded { closeReview() }
            } label: {
                HStack {
                    Text("WebDAV / S3")
                    Spacer(minLength: 8)
                    Text(expanded ? "收起" : "展开")
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(InstrumentButtonStyle(selected: expanded))
            .accessibilityLabel("WebDAV / S3").accessibilityValue(expanded ? "已展开" : "已收起")
            .accessibilityIdentifier("manual-profile-sync")
            .disabled(selection != nil || picking || (!expanded && store.syncReview != nil))
            .id("manual-profile-sync")
            .onChange(of: expanded) { _, open in
                if open { reveal?("manual-profile-sync") }
            }
            if expanded {
                VStack(alignment: .leading, spacing: 10) {
                    StorageFields(request: fields, focus: $focusedField, preferences: false)
                    if let profile = store.currentProfile {
                        Text(verbatim: "当前会话：\(profile.sourceName) · \((profile.report.profile_id ?? "").prefix(12))")
                    }
                    Text("只同步 Clash YAML 原文（包括注释）。不要在配置或地址中填写密钥。换目标或重新进入账号栏会清空两项口令。")
                        .font(InstrumentType.text(.caption))
                    InstrumentActionRow {
                        Button("状态") { perform(.status) }
                        Button("推送") { pushSession = store.sessionRevision; confirmPush = true }.disabled(store.currentProfile == nil)
                        Button("拉取") { perform(.pull) }.accessibilityIdentifier("sync-pull")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    .disabled(!canSubmit)
                    if canSubmit && store.canCompareSync(request) {
                        Button("只读对照远端版本") { perform(.pull, compare: true) }
                            .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("sync-compare")
                    }
                    if let retry = store.syncRetry {
                        Button(retry == .pull ? "重新拉取" : "重试状态检查") { perform(retry) }
                            .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("sync-retry")
                            .disabled(!canSubmit)
                    }
                }
                .privacySensitive().autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .disabled(store.isCheckingProfile || store.syncReview != nil)
            }
            if let message = store.syncMessage {
                Text(message).font(InstrumentType.text(.caption)).accessibilityIdentifier("sync-feedback")
            }
            if let review = store.syncReview {
                SyncComparison(store: store, review: review, discard: {
                    request.clearCredentials()
                    store.discardSyncReview(id: review.id)
                }) {
                    var pull = request
                    pull.action = .pull
                    let check = review.reverting || review.restoring ? nil : pull
                    operation = Task { await store.acceptSyncReview(id: review.id, request: check) }
                }.id(review.id)
            } else if !store.canSyncProfile && !store.isCheckingProfile {
                Text("仅限离线、无待处理编辑的 Clash 原文。示例和模块合成配置不可同步。").font(InstrumentType.text(.caption))
            }
            if let session = store.syncUndoSession, store.syncReview == nil {
                Button("离线查看上一版并撤销…") {
                    operation = Task { await store.reviewSyncUndo(session: session) }
                }.buttonStyle(InstrumentButtonStyle()).disabled(!store.canSyncProfile || selection != nil || picking)
                    .accessibilityIdentifier("sync-undo")
            }
        }
        .sheet(isPresented: $preferencesOpen) { PreferenceDocumentSheet(store: store) }
        .fileImporter(isPresented: $picking, allowedContentTypes: documentAction == .create ? [.folder] : [.data]) { result in
            guard let session = pickerSession, session == store.sessionRevision, store.canSyncProfile else { return }
            pickerSession = nil
            guard case .success(let url) = result, url.isFileURL,
                  documentAction == .create || url.pathExtension.lowercased() == "cns" else {
                pickerNotice = documentAction == .create ? "无法打开文件夹，请重新选择。" : "请重新选择可读取的 .cns 加密文件。"
                return
            }
            selection = ProfileBackup.Selection(action: documentAction, url: url, session: session)
        }
        .onChange(of: store.syncAccessRevoked) { _, revoked in
            if revoked {
                focusedField = nil
                request.clearCredentials()
                confirmPush = false
                pushSession = nil
            }
        }
        .onChange(of: store.sessionRevision) { _, _ in
            selection = nil
            pickerSession = nil
            pickerNotice = nil
        }
        .confirmationDialog("推送当前配置到 \(request.destination)？", isPresented: $confirmPush, titleVisibility: .visible) {
            Button("推送") { if pushSession == store.sessionRevision { perform(.push) } }
            Button("取消", role: .cancel) {}
        }
        .onChange(of: phase) { _, phase in
            if phase == .background { closeReview() }
        }
        .onDisappear { closeReview() }
    }

    private func choose(_ action: ProfileBackup.Action) {
        store.syncFormEdited()
        request.clearCredentials()
        pickerNotice = nil
        pickerSession = store.sessionRevision
        documentAction = action
        picking = true
    }

    private func closeReview() {
        selection = nil
        pickerSession = nil
        pickerNotice = nil
        picking = false
        focusedField = nil
        operation?.cancel()
        operation = nil
        confirmPush = false
        pushSession = nil
        request.clearCredentials()
        if let id = store.syncReview?.id { store.discardSyncReview(id: id) }
        store.syncFormEdited()
    }

    private func perform(_ action: ProfileSyncRequest.Action, compare: Bool = false) {
        guard canSubmit else { return }
        var snapshot = request
        snapshot.action = action
        let session = store.sessionRevision
        operation = Task { [snapshot] in
            await store.syncProfile(snapshot, session: session, compare: compare)
        }
    }
}

@MainActor
struct BackupAuthorization: View {
    let selection: ProfileBackup.Selection
    let source: String?
    let cancel: () -> Void
    let perform: (String) -> Void
    @State private var password = ""
    @State private var repeated = ""
    @FocusState private var focus: String?

    var body: some View {
        let create = selection.action == .create
        let preferences = !selection.preferenceKeys.isEmpty
        VStack(alignment: .leading, spacing: 8) {
            Text(preferences ? (create ? "新建偏好备份" : "打开偏好备份") : (create ? "新建加密备份" : "打开加密备份"))
                .font(InstrumentType.text(.headline))
            if create, let source { Text(verbatim: "当前配置：" + source) }
            Text(verbatim: create ? "保存至：\(selection.url.lastPathComponent) / \(selection.filename)" : "所选文件：\(selection.filename)")
                .fixedSize(horizontal: false, vertical: true)
            if preferences {
                Text(selection.preferenceKeys.map(\.title).joined(separator: " / "))
                Text(create ? "只导出已选偏好。请另存口令，丢失后无法找回。" : "只读取已选偏好，确认后才会保存到本机。")
                    .font(InstrumentType.text(.caption))
            } else {
                Text(create ? "仅保存原文，包括注释。不要写入密钥。请另存口令，丢失后无法找回，不会覆盖同名文件。" : "只读验证文件，核对差异并确认后才会更换当前会话。")
                    .font(InstrumentType.text(.caption))
            }
            SyncField(title: "独立加密口令", value: $password, id: "backup-password", focus: $focus,
                      next: create ? "backup-repeat" : nil, masked: true)
            if create {
                SyncField(title: "再次输入口令", value: $repeated, id: "backup-repeat", focus: $focus, masked: true)
            }
            let matches = !create || password.utf8.elementsEqual(repeated.utf8)
            if password.utf8.count > 1024 || repeated.utf8.count > 1024 { Text("口令不能超过 1024 个 UTF-8 字节。") }
            else if !matches && !repeated.isEmpty { Text("两次口令不一致。") }
            InstrumentActionRow {
                Button("取消", action: cancel).accessibilityIdentifier("backup-cancel")
                Button(create ? "加密并新建" : "解密并审阅") { perform(password) }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .disabled(!matches || !(1...1024).contains(password.utf8.count))
                    .accessibilityIdentifier("backup-authorize")
            }.buttonStyle(InstrumentButtonStyle())
        }.privacySensitive().autocorrectionDisabled()
    }
}

@MainActor
private struct SyncComparison: View {
    let store: ClashNextStore
    let review: ProfileSync.Review
    let discard: () -> Void
    let confirm: () -> Void
    @Environment(\.scenePhase) private var phase
    @State private var showSource = false
    @State private var showLocal = false

    var body: some View {
        InstrumentRule()
        Text(review.reverting ? "撤销替换 · 离线审阅" : (review.restoring ? "恢复备份 · 审阅加密文件" : "远端配置 · 审阅已下载的版本"))
            .font(InstrumentType.text(.headline))
            .accessibilityAddTraits(.isHeader)
        Text(verbatim: review.origin).privacySensitive()
        if let diff = review.diff {
            ProfileChangeSummary(diff: diff, source: review.comparisonSource)
        }
        Button(showSource ? "隐藏原文" : "显示原文（可能含密钥）") { showSource.toggle() }
            .buttonStyle(InstrumentButtonStyle(selected: showSource))
            .accessibilityIdentifier("sync-show-source")
            .onChange(of: phase) { _, phase in if phase != .active { showSource = false } }
        if showSource, review.diff != nil {
            Picker("对照原文", selection: $showLocal) {
                Text("当前版本").tag(true)
                Text(review.reverting ? "上一版" : (review.restoring ? "备份版本" : "远端版本")).tag(false)
            }.pickerStyle(.segmented)
        }
        let visible = showSource && showLocal ? store.currentProfile : review.profile
        if let visible {
            Text("SHA-256 \((visible.report.profile_id ?? "").prefix(20))… · \(visible.bytes.count) 字节").font(.caption.monospaced())
            if showSource, phase == .active {
                ScrollView([.vertical, .horizontal]) {
                    Text(verbatim: String(decoding: visible.bytes, as: UTF8.self)).font(.caption.monospaced()).privacySensitive()
                }.frame(height: 180)
            }
        }
        if review.comparisonOnly {
            Text("仅供对照。请保留本地编辑，手动解决差异后再检查状态。不会覆盖任一版本。")
        } else if let mode = review.preflight?.mode {
            Text("下次手动连接的路由模式：\((review.ticket.temporaryMode ?? mode).title)。仅更换本次会话，不修改原文件或系统隧道。")
            if mode == .direct || review.ticket.temporaryMode == .direct { Text("直连模式会绕过代理，请核对本机设置和配置。") }
            if review.reverting {
                Text("不回退远端或同步基线。撤销后再同步将视为本地修改。")
            } else if review.restoring {
                Text("确认时重新读取所选文件。文件已更改或不可用时不会采用。恢复不修改同步基线。")
            } else {
                Text("确认时将重新读取远端。版本或内容有变化时，保留当前配置并重新审阅。")
            }
        } else {
            Text("无法通过离线检查，请核对本机设置和已保存的策略选择。未应用或更改同步基线。")
        }
        InstrumentActionRow {
            if !review.comparisonOnly {
                Button(review.reverting ? "确认离线撤销" : "核对并采用", action: confirm)
                    .disabled(!store.canAcceptSyncReview).accessibilityIdentifier("sync-confirm")
            }
            Button(review.comparisonOnly ? "关闭对照" : "放弃", action: discard)
                .accessibilityIdentifier("sync-discard")
        }.buttonStyle(InstrumentButtonStyle()).disabled(store.isCheckingProfile)
    }
}
