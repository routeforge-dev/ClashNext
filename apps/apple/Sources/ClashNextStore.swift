import CNProfile
import Combine
import Foundation
import NetworkExtension
import Observation

enum LocalRewrite {
    struct Status: Decodable, Sendable {
        struct Hits: Decodable, Sendable {
            let map_local, url, request_headers, response_headers, response_body: UInt64
            var summary: String {
                "本地映射 \(map_local) / URL \(url)\n请求头 \(request_headers) / 响应头 \(response_headers) / 响应正文 \(response_body)"
            }
        }
        let enabled: Bool
        let generation: UInt64
        let counts: LocalModules.RewriteReport.Counts
        let hits: Hits
    }

    struct Review: Sendable {
        let report: LocalModules.RewriteReport
        fileprivate let session: UUID
        fileprivate let generation: UInt64
        fileprivate let revision: String
    }

    enum Action: Sendable {
        case status, review, activate(Review), revoke(UInt64)
    }
}

actor LocalRuntimeDriver {
    private var handleAddr: UInt = 0
    private var captureTicket = UUID()
    // Captured with this listener's source, never the synthesized runtime YAML or the UI's next selection.
    private var rewriteLibrary: LocalModules?

    deinit {
        if handleAddr != 0 {
            var ptr = OpaquePointer(bitPattern: handleAddr)
            _ = cn_runtime_close(&ptr)
        }
    }

    // Overrides deliberately invalidate the source index. Like the tunnel,
    // map rules from the actual runtime bytes so ungrouped nodes stay visible.
    // Both ABI calls finish mapping before returning; unlink only our own file.
    private func withLocalRules<T>(_ data: Data, format: ProfileFormat, existing: String?,
                                   perform: (String?) -> T) -> T {
        if let existing, !existing.isEmpty { return perform(existing) }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("local-\(UUID().uuidString).cnrb")
        defer { try? FileManager.default.removeItem(at: url) }
        let count = ProfileInspector.compileRules(data, format: format, to: url)
        return perform(count == nil ? nil : url.path)
    }

    func open(
        format: ProfileFormat,
        profileData: Data,
        cnrbPath: String?,
        selections: Data,
        requestedPort: UInt16,
        modules: LocalModules?
    ) -> UInt16? {
        close()
        var port: UInt16 = 0
        let opened: OpaquePointer? = withLocalRules(profileData, format: format, existing: cnrbPath) { path in
            openListener(format: format, profileData: profileData, cnrbPath: path, selections: selections,
                         requestedPort: requestedPort, port: &port)
        }
        guard let opened else { return nil }
        handleAddr = UInt(bitPattern: opened)
        TrafficDirectory.bind { cn_runtime_history_dir(opened, $0, $1) }
        captureTicket = UUID()
        guard port != 0, requestedPort == 0 || port == requestedPort else {
            close()
            return nil
        }
        rewriteLibrary = modules
        return port
    }

    private func openListener(format: ProfileFormat, profileData: Data, cnrbPath: String?, selections: Data,
                              requestedPort: UInt16, port: inout UInt16) -> OpaquePointer? {
        profileData.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let profilePtr = raw.bindMemory(to: UInt8.self).baseAddress
            return selections.withUnsafeBytes { (pins: UnsafeRawBufferPointer) in
                let choices = pins.bindMemory(to: UInt8.self).baseAddress
                func attempt(_ dns: Int32) -> OpaquePointer? {
                    if let cnrbPath, !cnrbPath.isEmpty {
                        let mapped = Array(cnrbPath.utf8).withUnsafeBufferPointer { path in
                            cn_runtime_open_with_selections(format.rawValue, profilePtr, raw.count,
                                path.baseAddress, path.count, dns, requestedPort, &port, choices, pins.count)
                        }
                        if let mapped { return mapped }
                    }
                    return cn_runtime_open_with_selections(format.rawValue, profilePtr, raw.count,
                        nil, 0, dns, requestedPort, &port, choices, pins.count)
                }
                return attempt(1) ?? attempt(0)
            }
        }
    }

    func reload(format: ProfileFormat, profileData: Data, cnrbPath: String?, selections: Data, modules: LocalModules?) -> Bool {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return false }
        let rc = withLocalRules(profileData, format: format, existing: cnrbPath) { path in
            profileData.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
                let profilePtr = raw.bindMemory(to: UInt8.self).baseAddress
                return selections.withUnsafeBytes { (pins: UnsafeRawBufferPointer) in
                    let choices = pins.bindMemory(to: UInt8.self).baseAddress
                    if let path {
                        return Array(path.utf8).withUnsafeBufferPointer { buffer in
                            cn_runtime_reload_with_selections(handle, format.rawValue, profilePtr, raw.count,
                                buffer.baseAddress, buffer.count, choices, pins.count)
                        }
                    }
                    return cn_runtime_reload_with_selections(handle, format.rawValue, profilePtr, raw.count,
                        nil, 0, choices, pins.count)
                }
            }
        }
        guard rc == 0 else { return false }
        rewriteLibrary = modules
        captureTicket = UUID()
        return true
    }

    func rewrite(_ action: LocalRewrite.Action, session: UUID) throws -> (LocalRewrite.Status, LocalRewrite.Review?) {
        guard let handle = OpaquePointer(bitPattern: handleAddr), let library = rewriteLibrary,
              library.session == session else { throw LocalModules.Failure.conflict }
        let fields: [String: Any]
        var directory = Data(), base = Data()
        switch action {
        case .status, .review:
            fields = ["op": "status"]
        case .activate(let review):
            guard review.session == session, !review.report.counts.isEmpty else { throw LocalModules.Failure.conflict }
            directory = Data(try library.checkedDirectory().path.utf8)
            base = library.base
            fields = ["op": "activate", "generation": review.generation, "revision": review.revision]
        case .revoke(let generation):
            fields = ["op": "revoke", "generation": generation]
        }
        let operation = try JSONSerialization.data(withJSONObject: fields)
        let response = directory.withUnsafeBytes { (dir: UnsafeRawBufferPointer) in
            base.withUnsafeBytes { (profile: UnsafeRawBufferPointer) in
                operation.withUnsafeBytes { (op: UnsafeRawBufferPointer) in
                    cn_runtime_rewrite_json(handle, dir.bindMemory(to: UInt8.self).baseAddress, dir.count,
                                            profile.bindMemory(to: UInt8.self).baseAddress, profile.count,
                                            op.bindMemory(to: UInt8.self).baseAddress, op.count)
                }
            }
        }
        guard let response else { throw LocalModules.Failure.storage }
        defer { cn_json_free(response) }
        let data = Data(bytesNoCopy: response, count: strlen(response), deallocator: .none)
        let decoder = JSONDecoder()
        struct Reply: Decodable { let status: String }
        switch try decoder.decode(Reply.self, from: data).status {
        case "ok": break
        case "conflict": throw LocalModules.Failure.conflict
        case "invalid": throw LocalModules.Failure.invalid
        default: throw LocalModules.Failure.storage
        }
        let status = try decoder.decode(LocalRewrite.Status.self, from: data)
        guard case .review = action else { return (status, nil) }
        let listed = try library.list()
        let report = try library.rewrite(listed: listed)
        return (status, LocalRewrite.Review(report: report, session: session, generation: status.generation,
                                            revision: listed.revision))
    }

    func setMode(_ mode: RoutingModeOption) -> Bool {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return false }
        return cn_runtime_set_mode(handle, mode.rawValue) == 0
    }

    /// Tell the core which takeover the host offers (bit 1 = system proxy) and whether it
    /// is active (bit 2), so the contract snapshot reports the real mode.
    func setSystemProxy(offered: Bool, active: Bool) -> Bool {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return false }
        let flags: UInt32 = (offered ? 2 : 0) | (offered && active ? 4 : 0)
        return cn_runtime_set_capabilities(handle, flags) == 0
    }

    func selectGroup(group: String, member: String) -> Bool {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return false }
        let rc = Array(group.utf8).withUnsafeBufferPointer { gBuf in
            Array(member.utf8).withUnsafeBufferPointer { mBuf in
                cn_runtime_select_group(handle, gBuf.baseAddress, gBuf.count, mBuf.baseAddress, mBuf.count)
            }
        }
        return rc == 0
    }

    // Check and consume the ticket on the same actor turn as the FFI call.
    func setRequestCapture(_ enabled: Bool, ticket: UUID) -> RuntimeSnapshotV2? {
        guard ticket == captureTicket, let handle = OpaquePointer(bitPattern: handleAddr),
              cn_runtime_set_request_capture(handle, enabled ? 1 : 0) == 0 else { return nil }
        captureTicket = UUID()
        return snapshot()
    }

    func endRequestCapture() {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return }
        captureTicket = UUID()
        _ = cn_runtime_set_request_capture(handle, 0)
    }

    func measure(_ request: MeasurementRequest, network: UUID) -> Data? {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return nil }
        return NetworkEndpoint.local(handle).measure(request, network: network)
    }

    func changeNetwork(_ action: NetworkAction, revision: UUID) -> (NetworkReading?, RuntimeSnapshotV2?) {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return (nil, nil) }
        let result = NetworkReading.decode(NetworkEndpoint.local(handle).change(action, revision: revision))
        let live = snapshot()
        if action == .start, let result, live?.network != result {
            // A grant must be confirmed by the actual listener snapshot, too.
            endHealthProbes()
            return (nil, snapshot())
        }
        return (result, live)
    }

    func endHealthProbes() {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return }
        _ = cn_runtime_set_health_probes(handle, 0)
    }

    func snapshot() -> RuntimeSnapshotV2? {
        guard let handle = OpaquePointer(bitPattern: handleAddr),
              let raw = cn_runtime_snapshot_json(handle) else {
            return nil
        }
        defer { cn_json_free(raw) }
        let data = Data(bytesNoCopy: raw, count: strlen(raw), deallocator: .none)
        var live = try? JSONDecoder().decode(RuntimeSnapshotV2.self, from: data)
        live?.captureTicket = captureTicket
        live?.attachNetwork(NetworkReading.decode(NetworkEndpoint.local(handle).statusData()))
        return live
    }

    func trace(target: String, port: UInt16, udp: Bool, connectionID: UInt64) -> RouteTraceV2? {
        guard let handle = OpaquePointer(bitPattern: handleAddr),
              connectionID != 0 || !target.isEmpty else {
            return nil
        }
        let raw = Array(target.utf8).withUnsafeBufferPointer { tBuf in
            cn_runtime_trace_query_json(handle, tBuf.baseAddress, tBuf.count, port, udp ? 1 : 0, connectionID)
        }
        guard let raw else { return nil }
        defer { cn_json_free(raw) }
        let data = Data(bytes: raw, count: strlen(raw))
        return try? JSONDecoder().decode(RouteTraceV2.self, from: data)
    }

    // No suspension between acquiring the handle and returning from the synchronous ABI.
    func queryDNS(_ query: DNSQuery) -> Data? {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return nil }
        return query.local(handle)
    }

    func clearDNSCache() -> Bool {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return false }
        return cn_runtime_clear_dns_cache(handle) == 0
    }

    func trimMemory() -> Int? {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return nil }
        var evicted = 0
        guard cn_runtime_memory_warning(handle, &evicted) == 0 else { return nil }
        return evicted
    }

    func close() {
        guard handleAddr != 0 else { return }
        var ptr = OpaquePointer(bitPattern: handleAddr)
        _ = cn_runtime_close(&ptr)
        handleAddr = 0
        rewriteLibrary = nil
    }
}

enum WorkbenchSection: String, CaseIterable, Identifiable, Sendable {
    case overview = "首页"
    case policies = "策略"
    case connections = "连接"
    case profiles = "配置"
    case advanced = "高级功能"
    case settings = "设置"
    case traffic = "流量"
    case rules = "规则"
    case dns = "DNS"
    case network = "网络增强"
    case modules = "模块"
    case rewrite = "改写"
    case scripts = "脚本"
    case mitm = "MITM"
    case subscriptions = "订阅"
    case nodes = "节点"
    case speed = "测速"
    case test = "测试"
    case capture = "抓包"
    case diagnostics = "诊断"

    var id: String { rawValue }
}

enum ConnectionSortOrder: String, CaseIterable, Identifiable, Sendable {
    case throughput = "Rate"
    case download = "Total Down"
    case newest = "Newest"

    var id: String { rawValue }
}

/// How the single connection switch takes over traffic. Chosen in Settings, persisted, and
/// applied only when the user turns the switch on.
enum TakeoverMethod: String, CaseIterable, Identifiable, Sendable {
    case tun
    case localPort
    #if os(macOS) && CN_MACOS_DIRECT
    /// Direct Edition only: point the system proxy at the local port.
    case systemProxy
    #endif

    var id: String { rawValue }

    var title: String {
        switch self {
        case .tun: "增强模式"
        case .localPort: "仅本地端口"
        #if os(macOS) && CN_MACOS_DIRECT
        case .systemProxy: "系统代理"
        #endif
        }
    }

    var setupTitle: String { self == .tun ? "增强模式（系统 VPN）" : title }

    var scope: String {
        switch self {
        case .tun: "范围：系统 VPN 连接期间，接管系统交给隧道的流量。"
        case .localPort: "范围：只有手动指向 127.0.0.1 端口的应用，不接管整台设备。"
        #if os(macOS) && CN_MACOS_DIRECT
        case .systemProxy: "范围：遵守系统代理设置的应用经 127.0.0.1 本地端口转发；不读系统代理的程序不受影响。断开或退出时恢复原设置。"
        #endif
        }
    }
}

/// Whether the running session reports the saved settings as the ones it loaded.
enum SettingsAdoption: Equatable, Sendable {
    case offline, unobserved, pending, applied
    case blocked(TunnelRoutes.Failure)

    var savedLabel: String {
        switch self {
        case .offline: "已保存到本机。"
        case .unobserved: "已保存，未确认当前连接是否采用。"
        case .pending: "已保存，待重连加载。"
        case .blocked(let failure): "已保存到本机。" + failure.message
        case .applied: "已保存，当前连接已加载。"
        }
    }

    var sessionLabel: String {
        switch self {
        case .offline: "未连接"
        case .unobserved: "未观测"
        case .pending: "待重连加载"
        case .blocked: "无法启动增强模式"
        case .applied: "已加载"
        }
    }
}

struct RuntimeOverrideDraft: Sendable {
    static let levels = ["silent", "error", "warning", "info", "debug"]
    static let lanWarning = "订阅要求开放局域网访问，本地代理无法启动。请在本机覆写中选择“仅本机”。"
    fileprivate let revision: String
    fileprivate let session: UUID
    var port: String
    var allowLAN: Bool?
    var logLevel: String?
    var sniffEnabled: Bool?
    var protocols: [String]?
    var skipDomains: String?
    var mtu: String
    var autoRoute: Bool?
    var autoDetectInterface: Bool?
    var strictRoute: Bool?

    fileprivate init(_ snapshot: RuntimePreferences.Snapshot, session: UUID) {
        self.session = session
        revision = snapshot.revision
        let fields = snapshot.fields
        port = fields.mixedPort.map(String.init) ?? ""
        allowLAN = fields.allowLAN
        logLevel = fields.logLevel
        sniffEnabled = fields.sniffEnabled
        protocols = fields.sniffProtocols
        skipDomains = fields.skipDomains?.joined(separator: "\n")
        mtu = fields.mtu.map(String.init) ?? ""
        autoRoute = fields.autoRoute
        autoDetectInterface = fields.autoDetectInterface
        strictRoute = fields.strictRoute
    }

    mutating func reset() {
        port = ""
        allowLAN = nil
        logLevel = nil
        sniffEnabled = nil
        protocols = nil
        skipDomains = nil
        mtu = ""
        autoRoute = nil
        autoDetectInterface = nil
        strictRoute = nil
    }

    enum Problem: String, Error {
        case port = "混合端口需要 1 到 65535 的整数。"
        case mtu = "MTU 需要 1280 到 9000 的整数。"
    }

    fileprivate func apply(to fields: inout RuntimeSettings) throws {
        func number(_ text: String, _ range: ClosedRange<UInt16>, _ error: Problem) throws -> UInt16? {
            guard !text.isEmpty else { return nil }
            guard text.utf8.allSatisfy({ (48...57).contains($0) }),
                  let value = UInt16(text), range.contains(value) else { throw error }
            return value
        }
        fields.mixedPort = try number(port, 1...65535, .port)
        fields.allowLAN = allowLAN
        fields.logLevel = logLevel
        fields.sniffEnabled = sniffEnabled
        fields.sniffProtocols = protocols
        fields.skipDomains = skipDomains.map { input in
            input.isEmpty ? [] : input.components(separatedBy: "\n")
        }
        fields.mtu = try number(mtu, 1280...9000, .mtu)
        fields.autoRoute = autoRoute
        fields.autoDetectInterface = autoDetectInterface
        fields.strictRoute = strictRoute
    }
}

struct RuntimeOverrideReview: Sendable {
    fileprivate let session: UUID
    fileprivate let revision: String
    fileprivate let preview: RuntimePreferences.Preview
    // Launch options use the reviewed local overrides, not the subscription's merged values.
    let localPort: UInt16?
    let tunnel: TunnelParameters
    var settings: RuntimePreferences.Candidate.Settings { preview.settings }
}

/// The five states of the one connection switch.
enum ConnectionPhase: Equatable, Sendable {
    case off, connecting, on, stopping, failed(String)

    var label: String {
        switch self {
        case .off: "未连接"
        case .connecting: "正在连接"
        case .on: "已连接"
        case .stopping: "正在断开"
        case .failed: "连接失败"
        }
    }

    func readout(_ block: KernelBlockState) -> String {
        self == .on && block == .blocked ? "内核已阻断" : label
    }
}

/// A confirmation belongs to the connection displayed when the user opened it.
struct ConnectionSwitchTarget: Equatable, Sendable {
    enum Session: Equatable, Sendable {
        case local(UInt64)
        case tunnel(Date?)
    }
    let phase: ConnectionPhase
    let method: TakeoverMethod
    let profile: UUID
    let session: Session

    func title(enabled: Bool) -> String {
        switch phase {
        case .off: "连接"
        case .connecting: enabled ? "取消连接" : "正在连接…"
        case .on: "断开连接"
        case .stopping: "正在断开…"
        case .failed: "重试连接"
        }
    }
}

@MainActor
@Observable
final class ClashNextStore {
    private enum TunnelPreferencesState {
        case unknown
        case empty
        case installed(NETunnelProviderManager)
        case multiple
        case unavailable
    }

    private struct LoadedManagers: @unchecked Sendable {
        let values: [NETunnelProviderManager]
    }

    // Navigation & UI filters
    var selectedSection: WorkbenchSection = .overview
    var selectedCompactTab: Int {
        get {
            switch selectedSection {
            case .overview, .traffic: 0
            case .policies, .rules, .nodes, .dns: 1
            case .connections: 2
            case .profiles, .subscriptions: 3
            case .advanced, .settings, .test, .capture, .speed, .diagnostics: 4
            case .network, .modules, .rewrite, .scripts, .mitm: 5
            }
        }
        set {
            switch newValue {
            case 1: selectedSection = .policies
            case 2: selectedSection = .connections
            case 3: selectedSection = .profiles
            case 4: selectedSection = .test
            case 5: selectedSection = .network
            default: selectedSection = .overview
            }
        }
    }
    var connectionSearch: String = ""
    var connectionSort: ConnectionSortOrder = .throughput
    var peakWaveformOnly: Bool = false

    // Profile & Diff state
    private(set) var currentProfile: InspectedProfile?
    private(set) var pendingReplacementProfile: InspectedProfile? {
        didSet { updateLaunchLease() }
    }
    private(set) var pendingReplacementDiff: ProfileDiffV2?
    private(set) var lastComparison: (diff: ProfileDiffV2, source: String)?
    var lastProfileDiff: ProfileDiffV2? { lastComparison?.diff }

    var pendingComparisonSource: String {
        if pendingUndoTicket != nil { return "编辑前版本" }
        if pendingModule != nil { return "模块合成版本" }
        if pendingSourceEdit { return "编辑草稿" }
        if pendingManagedOpen { return "托管副本" }
        return pendingImportURL == nil ? "导入配置" : "所选文件"
    }
    private(set) var isCheckingProfile = false {
        didSet { updateLaunchLease() }
    }
    private(set) var draftRevision = UUID()
    private var previousFieldDraft: String?
    var canUndoField: Bool { previousFieldDraft != nil && sourceDraft != nil && !isCheckingProfile && offlineForEditing }
    private(set) var sourceDraft: String? {
        didSet {
            draftRevision = UUID()
            previousFieldDraft = nil
            updateLaunchLease()
        }
    }
    private(set) var sourceFeedback = ""
    private(set) var pendingSourceEdit = false
    private static let sourceLimit = 256 * 1024

    // Keep exactly one edit in memory. Re-inspect the bytes, never reuse a
    // compiled rule cache that was removed when the replacement was installed.
    private struct SourceUndo {
        let bytes: Data
        let name: String
        let sourceID: String
        let moduleBase: Data?
        let sample: Bool
    }
    private var sourceUndo: SourceUndo?
    private var pendingUndoTicket: ProfileSync.Ticket?
    var pendingSourceUndo: Bool { pendingUndoTicket != nil }
    var sourceUndoSession: UUID? { sourceUndo == nil ? nil : sessionRevision }
    var canReviewSourceUndo: Bool { canOpenManaged && offlineForReview && preferences != nil && sourceUndo != nil }

    private let managedCopy: ManagedClashCopy
    let subscriptions: ProfileSubscriptions
    // Re-render against the unmodified input, never a previous render of the same collection.
    private var moduleBase: Data?
    private var pendingModule: (library: LocalModules, review: LocalModules.Review)?

    private func modules(for profile: InspectedProfile, sourceID: String?, base: Data?,
                         session: UUID, managedRevision: String?) -> LocalModules? {
        guard profile.format == .clash, let sourceID else { return nil }
        return LocalModules(copy: managedCopy, sourceID: sourceID, base: base ?? profile.bytes,
                            session: session, managedRevision: managedRevision)
    }

    var localModules: LocalModules? {
        guard canOpenManaged, let profile = currentProfile else { return nil }
        return modules(for: profile, sourceID: currentSourceID, base: moduleBase,
                       session: sessionRevision, managedRevision: openedRevision)
    }

    /// Both library operations and renders require an unchanged offline session.
    func confirmModules(_ review: LocalModules.Review) async throws {
        guard let library = localModules, let base = currentProfile else { throw LocalModules.Failure.conflict }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        let rendered = try await Task.detached(priority: .userInitiated) { try library.confirm(review) }.value
        guard let rendered else { return }
        guard rendered != base.bytes else { throw ModuleComparison.unchanged }
        let (candidate, diff) = try await compareOffline(rendered, base: base)
        guard !Task.isCancelled, sessionRevision == library.session, offlineForEditing,
              pendingReplacementProfile == nil, currentProfile == base else { throw LocalModules.Failure.conflict }
        pendingModule = (library, review)
        pendingSourceEdit = true
        pendingReplacementProfile = candidate
        pendingReplacementDiff = diff
        statusBanner = "模块候选已校验，等待确认。"
    }

    enum ModuleComparison: Error { case unchanged }
    private var sampleSession = false
    private var openedRevision: String?
    private(set) var pendingManagedOpen = false
    private(set) var sessionRevision = UUID()
    private var syncSource = ProfileSync.Source.session("remote")
    private var pendingImportURL: URL?
    private var syncUndo: ProfileSync.Undo?
    private var preferenceUndo: PreferenceBackup.Undo?
    private(set) var preferenceReview: PreferenceBackup.Review? {
        didSet { updateLaunchLease() }
    }
    private(set) var preferenceNotice = ""
    private var syncConflictSlot: String?
    private(set) var syncRetry: ProfileSyncRequest.Action?
    private(set) var syncAccessRevoked = false
    private(set) var syncReview: ProfileSync.Review? {
        didSet { updateLaunchLease() }
    }
    @ObservationIgnored private var reviewLease: ProfileLaunchLease?

    private func updateLaunchLease() {
        #if !(os(macOS) && CN_MACOS_DIRECT)
        if profileReadyToStart {
            reviewLease = nil
        } else if reviewLease == nil {
            reviewLease = ProfileLaunchLease(reviewing: true)
        }
        #endif
    }
    private(set) var syncMessage: String?

    private var syncTicket: ProfileSync.Ticket {
        .init(session: sessionRevision, connection: snapshotRevision, method: takeoverMethod, temporaryMode: nextConnectionMode)
    }

    private var syncContext: ProfileSync.Context? {
        guard let preferences else { return nil }
        return .init(ticket: syncTicket, source: syncSource, copy: managedCopy, openedRevision: openedRevision,
                     base: currentProfile, preferences: preferences)
    }

    var canSyncProfile: Bool {
        profileReadyToStart && offlineForReview && !sampleSession && moduleBase == nil && preferences != nil
            && (currentProfile == nil || currentProfile?.format == .clash)
    }

    var syncUndoSession: UUID? { syncUndo == nil ? nil : sessionRevision }

    private func revokeSyncAccess() {
        syncConflictSlot = nil
        syncRetry = nil
        syncAccessRevoked = true
        syncMessage = "存储服务拒绝访问。请核对账号和权限，重新填写凭据。若刚才推送，请先检查状态。"
    }

    func syncFormEdited() {
        syncAccessRevoked = false
        syncConflictSlot = nil
        syncRetry = nil
        syncMessage = nil
    }

    func canCompareSync(_ request: ProfileSyncRequest) -> Bool {
        guard let syncConflictSlot, canSyncProfile, request.ready else { return false }
        return (try? request.slot(profile: syncSource.identity)) == syncConflictSlot
    }

    private func validateSync(_ ticket: ProfileSync.Ticket) throws {
        guard !Task.isCancelled, ticket == syncTicket, offlineForReview,
              sourceDraft == nil, pendingReplacementProfile == nil else { throw ProfileSync.Failure.stale }
    }

    func syncProfile(_ request: ProfileSyncRequest, session: UUID, compare: Bool = false,
                     exchange: @escaping ProfileSync.Exchange = ProfileSync.exchange) async {
        guard session == sessionRevision, !Task.isCancelled, request.ready, canSyncProfile, let context = syncContext,
              !compare || canCompareSync(request) else { return }
        isCheckingProfile = true
        syncAccessRevoked = false
        syncRetry = nil
        if !compare { syncConflictSlot = nil }
        syncMessage = "正在同步…"
        defer { isCheckingProfile = false }
        do {
            let outcome = try await Task.detached(priority: .utility) {
                try ProfileSync.run(request, in: context, compare: compare, exchange: exchange)
            }.value
            try validateSync(context.ticket)
            switch outcome {
            case .result(let status):
                if status == .conflict { syncConflictSlot = try request.slot(profile: context.source.identity) }
                syncMessage = status.label
            case .uploaded(let status, let change):
                try change.publish { try self.validateSync(context.ticket) }
                syncMessage = status.label
            case .review(let review):
                syncReview = review
                syncMessage = compare ? "已验证远端副本，仅供对照。" : ProfileSync.Status.pulled.label
            }
        } catch where Task.isCancelled {
            return
        } catch ProfileSync.Failure.accessDenied {
            if syncTicket == context.ticket { revokeSyncAccess() }
        } catch ProfileSync.Failure.stale {
            syncMessage = "配置、连接或同步版本已变化。请重新打开原文件并检查状态。"
        } catch {
            syncMessage = "同步未确认，请检查地址、凭据、加密口令和配置。推送失败后请先检查状态。"
            if !compare { syncRetry = request.action == .pull ? .pull : .status }
        }
    }

    func transferBackup(_ selection: ProfileBackup.Selection, password: String) async {
        guard selection.session == sessionRevision, canSyncProfile, let context = syncContext,
              !Task.isCancelled, !password.isEmpty, selection.action != .create || currentProfile != nil else { return }
        isCheckingProfile = true
        syncFormEdited()
        syncMessage = selection.action == .create ? "正在加密备份…" : "正在验证加密文件…"
        defer { isCheckingProfile = false }
        do {
            let review = try await ProfileBackup.transfer(selection, password: password, in: context)
            try validateSync(context.ticket)
            syncReview = review
            syncMessage = review == nil ? "已新建 \(selection.filename)，未修改同步基线。" : "已验证加密文件，待审阅。"
        } catch where Task.isCancelled {
            return
        } catch ProfileBackup.Failure.collision {
            syncMessage = "同名文件已存在，未覆盖。请重新选择文件夹。"
        } catch ProfileBackup.Failure.invalid {
            syncMessage = selection.action == .create
                ? "无法备份。请检查 Clash 原文，不能包含凭据、节点网卡绑定或路由标记。"
                : "无法验证备份。请核对 .cns 文件、独立口令和配置内容。"
        } catch ProfileSync.Failure.stale {
            syncMessage = "原配置或会话已变化，请重新选择备份位置或文件。"
        } catch {
            syncMessage = "无法确认文件操作，请检查存储权限、网络或可用空间。当前配置未替换。"
        }
    }

    var canTransferPreferences: Bool { canEditMode && offlineForReview && savedSettings != nil }
    var hasPreferenceUndo: Bool {
        guard let preferenceUndo else { return false }
        return preferenceUndo.session == sessionRevision && savedSettings?.revision == preferenceUndo.revision
    }

    func transferPreferences(_ selection: ProfileBackup.Selection, password: String) async {
        guard selection.session == sessionRevision, !selection.preferenceKeys.isEmpty, canTransferPreferences,
              let snapshot = savedSettings, let context = syncContext, !Task.isCancelled else { return }
        isCheckingProfile = true
        preferenceNotice = selection.action == .create ? "正在加密所选偏好…" : "正在验证偏好备份…"
        defer { isCheckingProfile = false }
        do {
            let review = try await PreferenceBackup.transfer(selection, password: password, snapshot: snapshot, context: context)
            try validateSync(context.ticket)
            preferenceReview = review
            preferenceNotice = review == nil ? "已新建 \(selection.filename)。配置和同步记录未变。" : ""
        } catch is CancellationError {
            preferenceNotice = ""
        } catch PreferenceBackup.Failure.unchanged {
            preferenceNotice = "所选偏好与本机一致，无需修改。"
        } catch ProfileBackup.Failure.collision {
            preferenceNotice = "同名文件已存在，未覆盖。请重新选择文件夹。"
        } catch ProfileBackup.Failure.invalid {
            preferenceNotice = "请检查独立口令和所选项目。只能使用偏好备份，不能使用配置原文备份。"
        } catch {
            preferenceNotice = "未能确认文件或本机版本。请重新载入设置并选择文件。"
        }
    }

    func reviewRemotePreferences(_ request: ProfileSyncRequest, keys: [PortablePreference],
                                 exchange: PreferenceNetwork.Exchange = PreferenceNetwork.exchange) async {
        guard canTransferPreferences, let snapshot = savedSettings, let context = syncContext, !Task.isCancelled else { return }
        isCheckingProfile = true
        preferenceNotice = "正在读取远端偏好…"
        defer { isCheckingProfile = false }
        do {
            let review = try await PreferenceNetwork.review(request, keys: keys, snapshot: snapshot,
                                                            context: context, exchange: exchange)
            try validateSync(context.ticket)
            preferenceReview = review
            preferenceNotice = ""
        } catch is CancellationError {
            preferenceNotice = ""
        } catch PreferenceBackup.Failure.unchanged {
            preferenceNotice = "所选偏好与远端一致，无需写入。"
        } catch ProfileSync.Failure.accessDenied {
            preferenceNotice = "存储服务拒绝访问。请核对权限，重新填写账号和口令。"
        } catch {
            preferenceNotice = "无法审阅偏好。请核对独立存储地址、口令和所选项目，重新读取设置。"
        }
    }

    func reviewPreferenceUndo() async {
        guard canTransferPreferences, let undo = preferenceUndo, let snapshot = savedSettings,
              let context = syncContext else { return }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        do {
            let review = try await PreferenceBackup.undo(undo, snapshot: snapshot, context: context)
            try validateSync(context.ticket)
            preferenceReview = review
            preferenceNotice = ""
        } catch {
            preferenceNotice = "配置或本机设置已变化，无法撤销先前的导入。"
        }
    }

    func discardPreferenceReview() {
        preferenceReview = nil
        preferenceNotice = ""
    }

    func acceptPreferenceReview(id: UUID, request: ProfileSyncRequest? = nil,
                                exchange: PreferenceNetwork.Exchange = PreferenceNetwork.exchange) async {
        guard !isCheckingProfile, let review = preferenceReview, review.id == id,
              let context = syncContext, let snapshot = savedSettings else { return }
        isCheckingProfile = true
        preferenceNotice = "正在核对偏好版本…"
        defer { isCheckingProfile = false }
        do {
            try validateSync(review.ticket)
            try await review.recheck(context, snapshot: snapshot, request: request, exchange: exchange)
            try validateSync(review.ticket)
            guard preferenceReview?.id == id else { return }
            guard case .local(let preview) = review.publication else {
                preferenceNotice = "已推送并回读所选偏好。未更改本机设置。"
                preferenceReview = nil
                return
            }
            // No suspension between the final ticket check and the locked local replacement.
            let saved = try context.preferences.commit(preview, restoringAbsence: review.restoringAbsence)
            savedSettings = saved.snapshot
            if review.keys.contains(.routing) {
                nextConnectionMode = review.temporary
                modePending = false
                modeFeedback = "已保存，下次连接生效。"
            }
            preferenceUndo = review.reverting ? nil : PreferenceBackup.Undo(session: sessionRevision,
                revision: saved.snapshot.revision, folder: saved.folder, keys: review.keys,
                previous: review.previous, wasPresent: snapshot.wasPresent, temporary: review.ticket.temporaryMode)
            preferenceNotice = review.reverting ? "已撤销导入。仍未连接。" : "已保存所选偏好，下次连接生效。"
            settingsFeedback = preferenceNotice
        } catch {
            guard preferenceReview?.id == id else { return }
            switch error {
            case RuntimePreferences.Failure.unconfirmed:
                preferenceNotice = "保存后无法确认，请重新读取设置。"
            case ProfileSync.Failure.accessDenied:
                preferenceNotice = "存储服务拒绝访问。请重新授权。若刚才推送，请先重新审阅以确认是否已写入。"
            default:
                preferenceNotice = review.uploading ? "推送结果未确认，可能已写入。请先重新审阅远端。" :
                    "备份、配置或本机设置已变化，未采用。请重新审阅。"
            }
        }
        preferenceReview = nil
    }

    func discardSyncReview(id: UUID) {
        guard !isCheckingProfile, syncReview?.id == id else { return }
        syncReview = nil
        syncMessage = nil
    }

    func reviewSyncUndo(session: UUID) async {
        guard session == sessionRevision, !Task.isCancelled, canSyncProfile, let undo = syncUndo,
              let context = syncContext else { return }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        do {
            let review = try await Task.detached(priority: .userInitiated) { try undo.review(in: context) }.value
            try validateSync(context.ticket)
            syncReview = review
            syncMessage = nil
        } catch {
            if Task.isCancelled { return }
            syncMessage = "无法核对上一版或同步基线，已保留当前会话。"
        }
    }

    func acceptSyncReview(id: UUID, request: ProfileSyncRequest?,
                          exchange: @escaping ProfileSync.Exchange = ProfileSync.exchange) async {
        guard !isCheckingProfile, let review = syncReview, review.id == id, !review.comparisonOnly else { return }
        guard canAcceptSyncReview, let context = syncContext, let check = review.preflight else {
            syncMessage = "无法确认离线配置，未应用或保存同步版本。"
            return
        }
        isCheckingProfile = true
        syncRetry = nil
        if !review.reverting { syncMessage = review.restoring ? "正在重新核对加密文件…" : "正在重新核对远端版本…" }
        defer { isCheckingProfile = false }
        do {
            try validateSync(review.ticket)
            try await Task.detached(priority: .userInitiated) {
                switch review.purpose {
                case .adopt:
                    guard let request else { throw ProfileSync.Failure.stale }
                    _ = try ProfileSync.run(request, in: context, compare: false, exchange: exchange, confirming: review)
                case .restore(let revision):
                    guard request == nil else { throw ProfileSync.Failure.stale }
                    do { try revision.check() } catch { throw ProfileBackup.Failure.changed }
                case .undo: break
                case .compare: throw ProfileSync.Failure.stale
                }
                try check.validate(context.preferences)
                try context.checkSource()
            }.value
            try validateSync(review.ticket)
            guard syncReview?.id == id else { throw ProfileSync.Failure.stale }
            let undo: ProfileSync.Undo?
            switch review.purpose {
            case .compare: return
            case .undo(let change):
                if let change { try change.check(change.next) }
                undo = nil
            case .adopt, .restore:
                let change: ProfileSync.Baseline?
                if case .adopt(let remote) = review.purpose { change = remote } else { change = nil }
                if let currentProfile, currentProfile.bytes != review.profile.bytes {
                    guard let currentSourceID else { throw ProfileSync.Failure.stale }
                    undo = .init(bytes: currentProfile.bytes, name: currentProfile.sourceName,
                                 sourceID: currentSourceID, baseline: change)
                } else if change == nil {
                    undo = syncUndo
                } else if let previous = syncUndo, previous.baseline?.file == change?.file {
                    undo = .init(bytes: previous.bytes, name: previous.name, sourceID: previous.sourceID, baseline: change)
                } else { undo = nil }
                try change?.publish { try self.validateSync(review.ticket) }
            }
            // Same actor turn as the last check and conditional rename. Unlike applyProfile,
            // this cannot reload a live listener, reject a swap, or suspend before install.
            lastComparison = review.diff.map { ($0, review.comparisonSource) }
            installProfile(review.profile, sourceID: check.selections.sourceID, managedRevision: openedRevision,
                           derivedSample: false, saved: check.selections)
            syncUndo = undo
            errorBanner = nil
            statusBanner = nil
            if review.reverting { syncMessage = "已离线撤销，保留远端版本和同步基线。" }
            else if review.restoring { syncMessage = "已恢复到当前会话。未改动原文件或同步基线，需要长期保留请保存托管副本。" }
            else { syncMessage = "已核对远端并应用到当前会话，未启动连接。" }
            lastTrace = nil
        } catch {
            guard syncReview?.id == id else { return }
            syncReview = nil
            if Task.isCancelled { return }
            switch error {
            case ProfileSync.Failure.accessDenied:
                if syncTicket == review.ticket { revokeSyncAccess() }
            case ProfileSync.Failure.unavailable:
                syncMessage = "无法重新读取远端，未采用。请检查网络和凭据后重新拉取。"
                syncRetry = .pull
            case ProfileSync.Failure.remoteChanged:
                syncMessage = "远端版本或内容已变化，未采用。请重新拉取并审阅。"
                syncRetry = .pull
            case ProfileBackup.Failure.changed:
                syncMessage = "加密文件已变化、移除或无法读取，未采用。请重新选取并审阅。"
            default:
                syncMessage = "配置、连接或同步版本已变化，未应用。请重新审阅。"
            }
        }
    }

    private let preferences: RuntimePreferences?
    private var savedSettings: RuntimePreferences.Snapshot?
    var runtimeSettings: RuntimeSettings { savedSettings?.fields ?? RuntimeSettings() }
    var savedLANLabel: String {
        guard let savedSettings else { return "不可用" }
        return savedSettings.fields.allowLAN == false ? "仅本机" : "跟随订阅"
    }
    var savedModeLabel: String {
        guard let savedSettings else { return "不可用" }
        return savedSettings.fields.routingMode.map(RoutingModeOption.displayName(for:)) ?? "跟随订阅"
    }
    private(set) var settingsFeedback = ""
    private(set) var modeFeedback = ""
    private var modePending = false
    // The settings each session confirmed loading, never inferred from a successful save.
    private var localSettings: RuntimePreferences.Snapshot?
    private var tunnelLoaded: (revision: String, settings: RuntimePreferences.Snapshot?)?
    private var sessionActive: Bool {
        isLocalRuntimeRunning || isSystemTunnelConnected || vpnStatus == .connecting || vpnStatus == .reasserting
    }
    var settingsAdoption: SettingsAdoption {
        guard sessionActive else { return .offline }
        if isSystemTunnelConnected {
            guard let installedRoutes else { return .unobserved }
            if let saved = savedSettings?.fields, let failure = installedRoutes.applying(saved).failure {
                return .blocked(failure)
            }
        }
        let loaded = isSystemTunnelConnected ? tunnelLoaded?.settings : (isLocalRuntimeRunning ? localSettings : nil)
        guard var fields = loaded?.fields else { return .unobserved }
        guard let saved = savedSettings?.fields, !modePending else { return .pending }
        // A saved mode is switched live and confirmed by its own snapshot.
        fields.routingMode = saved.routingMode
        return fields == saved ? .applied : .pending
    }
    var settingsPending: Bool {
        switch settingsAdoption {
        case .unobserved, .pending, .blocked: true
        case .offline, .applied: false
        }
    }
    private(set) var nextConnectionMode: RoutingModeOption?
    var canEditMode: Bool { profileReadyToStart && !isLocalRuntimeBusy && !isTunnelBusy && !changingTakeover && !changingCapture }

    init(managedRoot: URL? = nil, preferencesFile: URL? = nil, defaults: UserDefaults = .standard,
         subscriptions: ProfileSubscriptions? = nil) {
        self.defaults = defaults
        takeoverMethod = TakeoverMethod(rawValue: defaults.string(forKey: "client.takeover") ?? "") ?? .localPort
        let copy = ManagedClashCopy(root: managedRoot)
        managedCopy = copy
        self.subscriptions = subscriptions ?? ProfileSubscriptions.host(copy: copy)
        preferences = (preferencesFile ?? (try? RuntimePreferences.appFile())).map { RuntimePreferences(file: $0) }
        if let preferences, let saved = try? preferences.load() {
            savedSettings = saved
        } else {
            settingsFeedback = "无法读取本机运行设置。"
        }
    }

    @discardableResult
    func saveRoutingMode(_ mode: RoutingModeOption?) async -> Bool {
        await saveSettings(modeEdit: true) { $0.routingMode = mode?.slug }
    }

    var overrideDraft: RuntimeOverrideDraft? {
        savedSettings.map { RuntimeOverrideDraft($0, session: sessionRevision) }
    }

    func previewOverrides(_ draft: RuntimeOverrideDraft) async -> RuntimeOverrideReview? {
        guard canEditMode, let preferences else { return nil }
        guard var next = savedSettings, draft.revision == next.revision, draft.session == sessionRevision else {
            settingsFeedback = "配置或设置版本已变化，请重新载入。"
            return nil
        }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        do {
            try draft.apply(to: &next.fields)
            let source = currentProfile
            let preview = try await Task.detached(priority: .userInitiated) { [next] in
                if let source {
                    return try preferences.preview(next, format: source.format.rawValue, bytes: source.bytes)
                }
                return try preferences.preview(next)
            }.value
            settingsFeedback = ""
            return RuntimeOverrideReview(session: draft.session, revision: draft.revision, preview: preview,
                                         localPort: next.fields.mixedPort, tunnel: TunnelParameters(fields: next.fields))
        } catch let problem as RuntimeOverrideDraft.Problem {
            settingsFeedback = problem.rawValue
        } catch RuntimePreferences.Failure.lossy {
            settingsFeedback = Self.lossyRuntimeNotice
        } catch {
            settingsFeedback = "无法合成设置。请检查协议、跳过域名列表和当前配置。"
        }
        return nil
    }

    func saveOverrides(_ review: RuntimeOverrideReview) async -> Bool {
        guard canEditMode, preferences != nil else {
            settingsFeedback = "当前无法写入本机设置，未保存。请检查连接和待处理的更改。"
            return false
        }
        guard review.session == sessionRevision, review.revision == savedSettings?.revision else {
            settingsFeedback = "配置或设置版本已变化，请重新载入。"
            return false
        }
        return await writeSettings(modeEdit: false, reviewed: review.preview, edits: .success(runtimeSettings))
    }

    @discardableResult
    func saveSettings(modeEdit: Bool = false, _ change: (inout RuntimeSettings) throws -> Void) async -> Bool {
        guard canEditMode else { return false }
        let edits = Result {
            var next = runtimeSettings
            try change(&next)
            return next
        }
        return await writeSettings(modeEdit: modeEdit, reviewed: nil, edits: edits)
    }

    private func writeSettings(modeEdit: Bool, reviewed: RuntimePreferences.Preview?,
                               edits: Result<RuntimeSettings, Error>) async -> Bool {
        guard canEditMode, let preferences else { return false }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        settingsFeedback = "正在校验…"
        var editingMode = modeEdit
        defer { if editingMode { modeFeedback = settingsFeedback } }
        do {
            // Compare against the version shown to the user, not a new read at click time.
            guard var next = savedSettings else { throw RuntimePreferences.Failure.conflict }
            next.fields = try edits.get()
            editingMode = modeEdit || next.fields.routingMode != runtimeSettings.routingMode
            let source = currentProfile
            let saved = try await Task.detached(priority: .userInitiated) { [next] in
                if let reviewed { return try preferences.commit(reviewed) }
                if let source {
                    return try preferences.save(next, format: source.format.rawValue, bytes: source.bytes)
                }
                return try preferences.save(next)
            }.value
            savedSettings = saved.snapshot
            let running = isLocalRuntimeRunning || isSystemTunnelConnected
            let transitioning = vpnStatus == .connecting || vpnStatus == .reasserting
            if editingMode { nextConnectionMode = nil }
            if !editingMode {
                settingsFeedback = "已保存到本机。"
            } else if !running && !transitioning {
                modePending = false
                settingsFeedback = "已保存，下次连接生效。"
            } else {
                // An on-demand tunnel can be using a different Keychain source than the open document.
                let config = (installedTunnelManager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
                let sameSource = source?.report.profile_id != nil && source?.report.profile_id == (config?["profileID"] as? String)
                let canResolve = next.fields.routingMode != nil || (source != nil && (!isSystemTunnelConnected || sameSource))
                if !transitioning, canResolve, let mode = RoutingModeOption(slug: saved.effectiveMode) {
                    modePending = !(await applyRoutingMode(mode))
                    settingsFeedback = modePending ? "路由模式已保存，未确认生效，请重连。" : "路由模式已保存并生效。"
                } else {
                    modePending = true
                    settingsFeedback = "已保存，重连后生效。"
                }
            }
            return true
        } catch let problem as DNSDraft.Problem {
            settingsFeedback = problem.message
        } catch RuntimePreferences.Failure.busy {
            settingsFeedback = "设置正由其他进程修改，未保存。"
        } catch RuntimePreferences.Failure.lossy {
            settingsFeedback = "此配置格式无法无损套用本机设置，未保存。请改用 Clash YAML 配置，或直接编辑源文件。"
        } catch RuntimePreferences.Failure.conflict {
            savedSettings = await latestSettings(preferences)
            settingsFeedback = savedSettings == nil ? "设置不可用，未保存。" : "设置版本已变化，未保存。请核对后重试。"
        } catch RuntimePreferences.Failure.unconfirmed {
            savedSettings = await latestSettings(preferences)
            settingsFeedback = "无法确认保存结果，请核对设置。"
        } catch {
            settingsFeedback = "校验或保存失败，请检查配置和本机设置。"
        }
        return false
    }

    private func latestSettings(_ preferences: RuntimePreferences) async -> RuntimePreferences.Snapshot? {
        try? await Task.detached { try preferences.load() }.value
    }

    /// An editor opens on what is saved now, not on what this window read earlier.
    func reloadSettings() async {
        guard let preferences, !isCheckingProfile else { return }
        let shown = savedSettings?.revision
        let latest = await latestSettings(preferences)
        // A save that finished meanwhile already holds a newer version.
        guard !isCheckingProfile, savedSettings?.revision == shown else { return }
        savedSettings = latest
        if latest == nil { settingsFeedback = "无法读取本机运行设置。" }
    }

    private func readTunnelSettings() async {
        struct Reply: Decodable { let status, revision: String }
        guard let preferences, isSystemTunnelConnected, tunnelLoaded == nil else { return }
        let session = tunnelConnectedDate
        let data = await sendTunnelIPC(["op": "settings"])
        guard let reply = data.flatMap({ try? JSONDecoder().decode(Reply.self, from: $0) }), reply.status == "ok",
              isSystemTunnelConnected, session == tunnelConnectedDate, tunnelLoaded == nil else { return }
        if savedSettings?.revision == reply.revision {
            tunnelLoaded = (reply.revision, savedSettings)
            return
        }
        // Without the bytes the tunnel loaded, nothing confirms what it applied.
        tunnelLoaded = (reply.revision, nil)
        let latest = await latestSettings(preferences)
        guard latest?.revision == reply.revision, tunnelLoaded?.revision == reply.revision else { return }
        tunnelLoaded?.settings = latest
    }

    private static let lossyRuntimeNotice = "此配置格式无法无损套用本机设置。请恢复继承或改用 Clash YAML 配置。"

    private func runtimeProfile(_ source: InspectedProfile) async throws -> RuntimeProfile {
        guard let preferences else { throw RuntimePreferences.Failure.invalid }
        do {
            let runtime = try await Task.detached(priority: .userInitiated) {
                try preferences.compose(format: source.format.rawValue, bytes: source.bytes,
                                        cnrbPath: source.compiledCnrbPath)
            }.value
            savedSettings = runtime.settings
            return runtime
        } catch {
            savedSettings = nil
            throw error
        }
    }

    private func prepareStart(_ source: InspectedProfile, tunnel: Bool) async -> RuntimeProfile? {
        do {
            return try await runtimeProfile(source)
        } catch {
            let notice = (error as? RuntimePreferences.Failure) == .lossy
                ? Self.lossyRuntimeNotice : "无法合成本机运行配置，请检查运行设置。"
            if tunnel { tunnelNotice = notice } else { errorBanner = notice }
            return nil
        }
    }

    private func prepareTunnelStart(_ source: InspectedProfile) async -> (RuntimeProfile, Data)? {
        guard let runtime = await prepareStart(source, tunnel: true) else { return nil }
        do {
            let routes = try await Task.detached(priority: .userInitiated) {
                let inherited = try runtime.installationRoutes(sourceFormat: source.format.rawValue, sourceBytes: source.bytes)
                return try JSONEncoder().encode(inherited)
            }.value
            return (runtime, routes)
        } catch let failure as TunnelRoutes.Failure {
            tunnelNotice = failure.message
        } catch {
            tunnelNotice = "无法核对增强模式的路由设置，请检查配置和本机覆写。"
        }
        return nil
    }

    var canAcceptSyncReview: Bool {
        guard let review = syncReview else { return false }
        return review.preflight?.mode != nil && !review.comparisonOnly && review.ticket == syncTicket
            && offlineForReview && !isCheckingProfile && sourceDraft == nil && pendingReplacementProfile == nil
    }

    var canOpenManaged: Bool {
        offlineForEditing && !savingOnDemand && profileReadyToStart
    }

    var canImportProfile: Bool {
        profileReadyToStart && !isTunnelBusy && !isLocalRuntimeBusy && !savingOnDemand
            && !isSystemTunnelConnected && !onDemandEnabled
    }

    var canSaveManaged: Bool {
        guard canOpenManaged, !sampleSession, let profile = currentProfile, profile.format == .clash,
              let id = profile.report.profile_id else { return false }
        return id != openedRevision
    }

    var updatingManaged: Bool { openedRevision != nil }

    func confirmManagedSave(session: UUID) async {
        guard session == sessionRevision, canSaveManaged, !Task.isCancelled, let profile = currentProfile else { return }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        errorBanner = nil
        statusBanner = nil
        let expected = openedRevision
        do {
            let verified = try await Task.detached(priority: .userInitiated) {
                try ProfileInspector.inspectBytes(profile.bytes, sourceName: profile.sourceName,
                                                  format: .clash, cnrbOutputURL: nil)
            }.value
            guard !Task.isCancelled, offlineForEditing, session == sessionRevision,
                  verified.report.profile_id == profile.report.profile_id else { throw ManagedClashCopy.Failure.invalid }
            let revision = try await Task.detached(priority: .userInitiated) { [managedCopy] in
                try managedCopy.save(verified, expected: expected)
            }.value
            guard session == sessionRevision else { return }
            // Creating a copy does not turn an external import into an opened document.
            if expected != nil { openedRevision = revision }
            sourceUndo = nil
            sessionRevision = UUID()
            syncReview = nil
            syncMessage = nil
            statusBanner = expected == nil ? "已创建托管副本。重新打开后可编辑并更新。" : "已更新托管副本。"
        } catch ManagedClashCopy.Failure.conflict {
            errorBanner = "托管副本已存在或版本已变化，未保存。已保留会话，请重新打开并比较。"
        } catch ManagedClashCopy.Failure.busy {
            errorBanner = "托管副本正忙，请稍后重试。"
        } catch {
            errorBanner = "无法确认托管副本保存成功，已保留会话。"
        }
    }

    func openManagedCopy() async {
        guard canOpenManaged else { return }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        errorBanner = nil
        statusBanner = nil
        let base = currentProfile
        let session = sessionRevision
        do {
            let (next, diff) = try await Task.detached(priority: .userInitiated) { [managedCopy] in
                let bytes = try managedCopy.read()
                let next = try ProfileInspector.inspectBytes(bytes, sourceName: "托管 Clash 副本",
                                                             format: .clash, cnrbOutputURL: nil)
                guard next.report.profile_id?.utf8.count == 64, !ManagedClashCopy.isSample(bytes) else {
                    throw ManagedClashCopy.Failure.invalid
                }
                let diff = try base.map { old in
                    let result = try ProfileInspector.diffProfiles(oldData: old.bytes, oldFormat: old.format,
                                                                  newData: bytes, newFormat: .clash)
                    guard result.origin == "offline_profile", result.status == "ok",
                          result.old_profile_id == old.report.profile_id,
                          result.new_profile_id == next.report.profile_id else { throw ManagedClashCopy.Failure.invalid }
                    return result
                }
                return (next, diff)
            }.value
            guard !Task.isCancelled, offlineForEditing, session == sessionRevision else { return }
            if let diff {
                pendingManagedOpen = true
                pendingReplacementProfile = next
                pendingReplacementDiff = diff
            } else {
                guard await applyProfile(next, sourceID: PolicySelections.sourceID("managed"), managedRevision: next.report.profile_id) else { return }
                syncSource = .managed
                lastComparison = nil
                statusBanner = "已离线打开托管副本。"
            }
        } catch {
            errorBanner = "托管副本不存在或无法校验，已保留会话。"
        }
    }

    var offlineForEditing: Bool {
        guard !isLocalRuntimeRunning, !isLocalRuntimeBusy, !isTunnelBusy else { return false }
        switch tunnelPreferences {
        case .empty: return true
        case .installed(let manager):
            // A widget may have started the tunnel before our status notification arrives.
            guard !manager.isOnDemandEnabled else { return false }
            let current = manager.connection.status
            return (current == .invalid || current == .disconnected)
                && (vpnStatus == .invalid || vpnStatus == .disconnected)
        case .unavailable:
            #if targetEnvironment(simulator)
            return vpnStatus == nil || vpnStatus == .invalid || vpnStatus == .disconnected
            #else
            return providerBundleID == nil && vpnStatus == nil
            #endif
        case .unknown, .multiple: return false
        }
    }

    func beginSourceEdit() async {
        guard canOpenManaged, let profile = currentProfile else { return }
        guard profile.bytes.count <= Self.sourceLimit,
              let text = String(data: profile.bytes, encoding: .utf8) else {
            errorBanner = "仅支持 256 KiB 以内的 UTF-8 配置。"
            return
        }
        if let openedRevision {
            // A draft over a replaced copy could never be saved.
            isCheckingProfile = true
            let saved = await Task.detached { [managedCopy] in try? managedCopy.read() }.value
            isCheckingProfile = false
            guard canOpenManaged, currentProfile == profile else { return }
            guard saved?.sha256Hex == openedRevision else {
                await openManagedCopy()
                if pendingManagedOpen { statusBanner = "托管副本已在别处更改。请先确认最新版本，再编辑。" }
                return
            }
        }
        errorBanner = nil
        sourceFeedback = "仅编辑当前会话，不修改原文件。"
        sourceDraft = text
    }

    func updateSourceDraft(_ text: String?) {
        guard !isCheckingProfile, sourceDraft != nil else { return }
        guard (text?.utf8.count ?? 0) <= Self.sourceLimit else {
            sourceFeedback = "源文本编辑上限为 256 KiB。"
            return
        }
        if let text {
            guard sourceDraft?.utf8.elementsEqual(text.utf8) == false else { return }
            lastComparison = nil
        }
        sourceDraft = text
        sourceFeedback = ""
    }

    var canRestoreOriginalDraft: Bool {
        guard !isCheckingProfile, offlineForEditing, let sourceDraft, let currentProfile else { return false }
        return !sourceDraft.utf8.elementsEqual(currentProfile.bytes)
    }

    func restoreOriginalDraft(revision: UUID) {
        guard revision == draftRevision, canRestoreOriginalDraft, let currentProfile else { return }
        updateSourceDraft(String(decoding: currentProfile.bytes, as: UTF8.self))
        sourceFeedback = "已恢复编辑前原文，未改动文件。"
    }

    func patchSourceDraft(key: String, value: String, revision: UUID) async {
        guard !isCheckingProfile, offlineForEditing, pendingReplacementProfile == nil,
              let base = currentProfile, base.format == .clash, let snapshot = sourceDraft else { return }
        guard revision == draftRevision else {
            sourceFeedback = "草稿已变化，请重新选择后再试。"
            return
        }
        isCheckingProfile = true
        let result = await Task.detached(priority: .userInitiated) {
            ProfileInspector.patchClashDraft(snapshot, key: key, value: value)
        }.value
        isCheckingProfile = false
        guard !Task.isCancelled, revision == draftRevision, offlineForEditing, currentProfile == base,
              pendingReplacementProfile == nil, sourceDraft?.utf8.elementsEqual(snapshot.utf8) == true else { return }
        guard let result else {
            sourceFeedback = "草稿未更改。请检查新值是否有效且有变化，或直接编辑源文本。"
            return
        }
        updateSourceDraft(result)
        previousFieldDraft = snapshot
        sourceFeedback = "草稿已更新，待校验并比较。"
    }

    func undoLastField() {
        guard canUndoField, let previous = previousFieldDraft else { return }
        updateSourceDraft(previous)
        sourceFeedback = "已撤销上次字段修改。"
    }

    private func compareOffline(_ data: Data, base: InspectedProfile, name: String? = nil) async throws -> (InspectedProfile, ProfileDiffV2) {
        try await Task.detached(priority: .userInitiated) {
            let candidate = try ProfileInspector.inspectBytes(data, sourceName: name ?? "会话编辑 · \(base.format.shortBadge)",
                format: base.format, cnrbOutputURL: nil)
            let diff = try ProfileInspector.diffProfiles(oldData: base.bytes, oldFormat: base.format,
                newData: data, newFormat: base.format)
            guard diff.origin == "offline_profile", diff.status == "ok",
                  diff.old_profile_id == base.report.profile_id, diff.new_profile_id == candidate.report.profile_id else {
                throw ProfileInspectionError.invalidResponse
            }
            return (candidate, diff)
        }.value
    }

    func reviewSourceUndo(session: UUID) async {
        guard session == sessionRevision, canReviewSourceUndo, let undo = sourceUndo,
              undo.sourceID == currentSourceID, let base = currentProfile, let context = syncContext else { return }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        do {
            try await Task.detached { try context.checkSource() }.value
            let (previous, diff) = try await compareOffline(undo.bytes, base: base, name: undo.name)
            try validateSync(context.ticket)
            pendingUndoTicket = context.ticket
            pendingSourceEdit = true
            pendingReplacementProfile = previous
            pendingReplacementDiff = diff
            errorBanner = nil
            statusBanner = "请核对编辑前的版本。确认后仅恢复当前会话，下次连接生效。"
        } catch {
            if !Task.isCancelled { errorBanner = "无法核对来源或编辑前的版本。已保留当前配置，请重新打开。" }
        }
    }

    private func confirmSourceUndo(_ ticket: ProfileSync.Ticket, previous: InspectedProfile) async {
        guard let undo = sourceUndo, let context = syncContext, let diff = pendingReplacementDiff else { return }
        isCheckingProfile = true
        let saved = await readSelections(undo.sourceID)
        let checked = await Task.detached { (try? context.checkSource()) != nil }.value
        defer { isCheckingProfile = false }
        guard checked, !Task.isCancelled, offlineForReview, ticket == syncTicket,
              undo.sourceID == currentSourceID, undo.bytes == previous.bytes,
              diff.old_profile_id == currentProfile?.report.profile_id, diff.new_profile_id == previous.report.profile_id else {
            clearPendingReplacement()
            errorBanner = "来源、版本或连接已变化，未撤销编辑。请重新审阅。"
            return
        }
        // No await or live reload between the final guards and the session swap.
        clearPendingReplacement()
        installProfile(previous, sourceID: undo.sourceID, managedRevision: openedRevision,
                       derivedSample: undo.sample, saved: saved)
        moduleBase = undo.moduleBase
        lastComparison = (diff, "编辑前版本")
        lastTrace = nil
        errorBanner = nil
        statusBanner = "已撤销本次会话的编辑。原文件未改动，下次连接生效。"
    }

    func previewSourceEdit() async {
        guard !isCheckingProfile, offlineForEditing, let base = currentProfile,
              let text = sourceDraft, pendingReplacementProfile == nil else { return }
        let data = Data(text.utf8)
        guard data != base.bytes else { sourceFeedback = "配置未修改。"; return }
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            sourceFeedback = "配置不能为空。"
            return
        }
        let revision = draftRevision
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        do {
            let (candidate, diff) = try await compareOffline(data, base: base)
            guard !Task.isCancelled, revision == draftRevision, offlineForEditing, currentProfile == base, pendingReplacementProfile == nil,
                  sourceDraft?.utf8.elementsEqual(data) == true else {
                sourceFeedback = "连接或配置已变化，请重新检查。"
                return
            }
            pendingSourceEdit = true
            pendingReplacementProfile = candidate
            pendingReplacementDiff = diff
            sourceDraft = nil
            statusBanner = "配置已校验，等待确认。"
        } catch {
            sourceFeedback = "配置校验失败，原配置未更改。"
        }
    }

    // Runtime & Telemetry state
    var activeMode: RoutingModeOption? { snapshot?.routingMode }
    @ObservationIgnored private var snapshotRevision: UInt64 = 0
    private(set) var isLocalRuntimeRunning = false
    private(set) var isLocalRuntimeBusy = false
    private(set) var localProxyPort: UInt16 = 0
    private var localConnectedDate: Date?
    var connectionStartedAt: Date? {
        isSystemTunnelConnected ? tunnelConnectedDate : localConnectedDate
    }
    private var localGeneration: UInt64 = 0
    private(set) var localRewriteSession: UUID?
    private(set) var localRewriteStatus: LocalRewrite.Status?
    private(set) var isRewriteBusy = false

    var canReviewRewrite: Bool {
        localRewriteSession != nil && takeoverMethod == .localPort && isLocalRuntimeRunning
            && !isSystemTunnelConnected && !isTunnelBusy && !isLocalRuntimeBusy && !changingTakeover
            && profileReadyToStart && !savingOnDemand
    }

    @discardableResult
    func localRewrite(_ action: LocalRewrite.Action, session: UUID) async throws -> LocalRewrite.Review? {
        guard session == localRewriteSession, !isRewriteBusy, !isLocalRuntimeBusy,
              !Task.isCancelled else { throw LocalModules.Failure.conflict }
        switch action {
        case .review, .activate:
            guard canReviewRewrite else { throw LocalModules.Failure.conflict }
        case .status, .revoke: break
        }
        isRewriteBusy = true
        defer { isRewriteBusy = false }
        let (status, review) = try await localDriver.rewrite(action, session: session)
        guard session == localRewriteSession else { throw LocalModules.Failure.conflict }
        localRewriteStatus = status
        return review
    }
    private(set) var snapshot: RuntimeSnapshotV2?

    // Match refreshLiveSnapshot's source, not a draft takeover or profile.
    var kernelBlock: KernelBlockState {
        if isSystemTunnelConnected {
            guard let connection = installedTunnelManager?.connection, connection.status == .connected,
                  connection.connectedDate == tunnelConnectedDate else { return .unconfirmed }
            return .current(snapshot, session: .tunnel(tunnelConnectedDate))
        }
        return .current(snapshot, session: isLocalRuntimeRunning ? .local(localProxyPort) : .disconnected)
    }

    var connectionReadout: String {
        // A separately started VPN does not report the local switch's state.
        if isSystemTunnelConnected && takeoverMethod != .tun { return connectionPhase.label }
        return connectionPhase.readout(kernelBlock)
    }

    var kernelBlockSummary: String {
        let prefix = isSystemTunnelConnected ? "系统隧道 / " : ""
        return prefix + kernelBlock.summary
    }
    private(set) var lastMemoryTrimSummary: String?
    private var captureObserver = UUID()
    @ObservationIgnored private var pollSequence: UInt64 = 0
    private(set) var changingCapture = false
    private(set) var captureFeedback: String?
    private(set) var probeFeedback: String?
    private(set) var blockFeedback: String?
    private var changingNetwork = false

    // Display the actual observer, not the selected profile or next startup mode.
    var activeTakeover: TakeoverSnapshotV2? {
        guard let snapshot, snapshot.routingMode != nil,
              RuntimeSampleClock.isFresh(snapshot.sampled_unix_ms, at: .now,
                                         since: isSystemTunnelConnected ? tunnelConnectedDate : nil) else { return nil }
        if isSystemTunnelConnected {
            guard headerSession != nil else { return nil }
        } else {
            guard isLocalRuntimeRunning, takeoverMethod != .tun,
                  vpnStatus == nil || vpnStatus == .disconnected || vpnStatus == .invalid,
                  !snapshot.takeover.tun_active, snapshot.takeover.proxy_listening, localProxyPort != 0,
                  snapshot.takeover.listen_addr == "127.0.0.1:\(localProxyPort)" else { return nil }
        }
        return snapshot.takeover
    }

    var networkOverview: NetworkOverview {
        NetworkOverview(active: activeTakeover, connected: sessionActive, saved: savedSettings?.fields,
                        loaded: isSystemTunnelConnected ? tunnelLoaded?.settings?.fields : localSettings?.fields)
    }

    var networkReading: NetworkReading? { activeTakeover == nil ? nil : snapshot?.network }
    var localHealthProbes: Bool? { networkReading?.health_probes }

    var canChangeNetwork: Bool {
        canQueryDNS && !changingCapture && !changingNetwork && networkReading != nil
    }

    var measurementSession: MeasurementSession? {
        guard canChangeNetwork, let network = networkReading, !network.kill_switch_tripped else { return nil }
        return MeasurementSession(observer: captureObserver, network: network.revision, profile: sessionRevision,
                                  tunnel: isSystemTunnelConnected)
    }

    func measure(_ request: MeasurementRequest, session: MeasurementSession) async -> Data? {
        guard !Task.isCancelled, measurementSession == session else { return nil }
        if request.op == .begin {
            guard profileReadyToStart, request.all == true || request.target == "DIRECT" ||
                    request.target.flatMap({ snapshot?.nodes[$0] }) != nil else { return nil }
        }
        let data: Data?
        if session.tunnel {
            guard let message = request.message(observer: session.observer, network: session.network) else { return nil }
            data = await sendTunnelIPC(message)
        } else {
            data = await localDriver.measure(request, network: session.network)
        }
        guard !Task.isCancelled, measurementSession == session else { return nil }
        return data
    }

    var canChangeProbes: Bool {
        canChangeNetwork && (localHealthProbes == true || (profileReadyToStart && kernelBlock != .blocked))
    }

    func setHealthProbes(_ enabled: Bool, ticket: UUID) async {
        await changeNetwork(enabled ? .start : .stop, revision: ticket)
    }

    func changeNetwork(_ action: NetworkAction, revision: UUID) async {
        guard !changingNetwork, !Task.isCancelled || action == .stop else { return }
        guard canChangeNetwork, let before = networkReading, before.revision == revision,
              action.allowed(in: before), action != .start || profileReadyToStart else {
            let message = "连接或状态已变化，请核对后重试。"
            if action.isProbe { probeFeedback = message } else { blockFeedback = message }
            await refreshLiveSnapshot()
            return
        }
        changingNetwork = true
        isCheckingProfile = true
        defer { changingNetwork = false; isCheckingProfile = false }
        if action.isProbe { probeFeedback = nil } else { blockFeedback = nil }
        snapshotRevision &+= 1
        let session = snapshotRevision, tunnel = isSystemTunnelConnected
        let result: NetworkReading?
        let live: RuntimeSnapshotV2?
        if tunnel {
            let message = NetworkEndpoint.message(action, revision: revision, observer: captureObserver)
            result = NetworkReading.decode(await sendTunnelIPC(message))
            guard session == snapshotRevision, isSystemTunnelConnected else { return }
            live = await tunnelSnapshot(["op": "snapshot"])
        } else {
            (result, live) = await localDriver.changeNetwork(action, revision: revision)
        }
        guard session == snapshotRevision, tunnel == isSystemTunnelConnected else { return }
        snapshotRevision &+= 1
        snapshot = live
        guard let result, result.confirms(action, from: before), networkReading == result else {
            if action.isProbe {
                probeFeedback = action == .start ? "未能确认开启。请核对当前连接和可测速的自动组。" : "未能确认停止，请重试或断开连接。"
            } else {
                blockFeedback = "未能确认阻断设置，请核对当前连接的状态后重试。"
            }
            return
        }
    }

    // No authority from a profile, a Mixed listener, or a requested VPN mode.
    // The observer belongs to a confirmed live snapshot of our own provider.
    var headerSession: UUID? {
        guard !vpnEntitlementRequired, isSystemTunnelConnected, let providerBundleID,
              let manager = installedTunnelManager,
              (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleID,
              let connected = tunnelConnectedDate, manager.connection.status == .connected,
              manager.connection.connectedDate == connected, snapshot?.routingMode != nil,
              snapshot?.takeover.tun_active == true, snapshot?.captureTicket != nil else { return nil }
        return captureObserver
    }

    func sendHeaderCommand(_ command: [String: Any], observer: UUID, panel: UUID) async -> Data? {
        let releasing = command["op"] as? String == "release"
        guard observer == captureObserver, !Task.isCancelled,
              releasing || (headerSession == observer && !changingTakeover) else { return nil }
        let message = TunnelHeaderCapture.message(observer: observer, panel: panel, command: command)
        let response = await sendTunnelIPC(message)
        guard !Task.isCancelled, headerSession == observer, !changingTakeover else { return nil }
        return response
    }

    var canChangeCapture: Bool {
        !changingCapture && canQueryDNS && snapshot?.captureEnabled != nil
    }

    func setRequestCapture(_ enabled: Bool, ticket: UUID) async {
        guard canChangeCapture, snapshot?.captureTicket == ticket, snapshot?.captureEnabled == !enabled,
              !enabled || !Task.isCancelled else { return }
        changingCapture = true
        captureFeedback = nil
        snapshotRevision &+= 1
        let revision = snapshotRevision
        let tunnel = isSystemTunnelConnected
        snapshot?.requests = nil
        let live: RuntimeSnapshotV2?
        if tunnel {
            live = await tunnelSnapshot(TunnelRequestCapture.message(observer: captureObserver, ticket: ticket, enabled: enabled))
        } else {
            live = await localDriver.setRequestCapture(enabled, ticket: ticket)
        }
        guard revision == snapshotRevision, tunnel == isSystemTunnelConnected else { return }
        changingCapture = false
        snapshot = live
        if live?.captureEnabled != enabled {
            captureFeedback = enabled ? "未能确认开启，请核对当前连接后重试。" : "未能确认停止，请重试或断开连接。"
            if live == nil { await refreshLiveSnapshot() }
        }
    }

    let dnsLookup = DNSLookup()
    private var tunnelConnectedDate: Date?

    var canQueryDNS: Bool {
        !changingTakeover && !isLocalRuntimeBusy && !isTunnelBusy && !savingOnDemand && !isCheckingProfile
            && (isSystemTunnelConnected || isLocalRuntimeRunning)
    }

    func clearDNSCache() async -> Bool {
        guard canQueryDNS, snapshot?.dns_cache_entries != nil else { return false }
        let revision = snapshotRevision
        let success: Bool
        if isSystemTunnelConnected {
            guard let data = await sendTunnelIPC(["op": "clear_dns_cache"]),
                  let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return false }
            success = reply["status"] as? String == "ok"
        } else {
            success = await localDriver.clearDNSCache()
        }
        guard success, revision == snapshotRevision else { return false }
        await refreshLiveSnapshot()
        return revision == snapshotRevision
    }

    func runDNSQuery() async {
        guard canQueryDNS else { return }
        await dnsLookup.run { query in
            if isSystemTunnelConnected {
                return await sendTunnelIPC(query.message)
            }
            return await localDriver.queryDNS(query)
        }
    }

    // Route Trace state
    var traceTarget: String = "" { didSet { if traceTarget != oldValue { invalidateTrace() } } }
    var tracePortText: String = "443" { didSet { if tracePortText != oldValue { invalidateTrace() } } }
    var traceIsUDP: Bool = false { didSet { if traceIsUDP != oldValue { invalidateTrace() } } }
    private(set) var lastTrace: RouteTraceV2?
    private(set) var isTracing = false
    @ObservationIgnored private var traceRevision: UInt64 = 0

    var tracePort: UInt16? {
        let text = tracePortText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.utf8.allSatisfy({ (48...57).contains($0) }), let port = UInt16(text), port > 0 else { return nil }
        return port
    }

    private func invalidateTrace() {
        traceRevision &+= 1
        lastTrace = nil
    }

    // System VPN (`NEPacketTunnelProvider`) state
    private var tunnelPreferences = TunnelPreferencesState.unknown {
        didSet {
            let proto = installedTunnelManager?.protocolConfiguration as? NETunnelProviderProtocol
            installedRoutes = try? RuntimePreferences.installedRoutes(proto?.providerConfiguration)
        }
    }
    private var installedRoutes: TunnelRoutes?
    private(set) var vpnStatus: NEVPNStatus?
    private(set) var isTunnelBusy = false
    private(set) var savingOnDemand = false
    var onDemandEnabled: Bool { installedTunnelManager.map(TunnelOnDemand.isEnabled) ?? false }
    var hasOnDemandRules: Bool { installedTunnelManager.map { !TunnelOnDemand.isClear($0) } ?? false }
    var profileReadyToStart: Bool {
        sourceDraft == nil && !isCheckingProfile && !pendingSourceEdit && !pendingManagedOpen
            && pendingReplacementProfile == nil && syncReview == nil && preferenceReview == nil
    }

    var canEnableOnDemand: Bool {
        guard takeoverMethod == .tun, let manager = installedTunnelManager else { return false }
        return manager.isEnabled && manager.protocolConfiguration?.passwordReference != nil
            && profileReadyToStart
    }
    private(set) var vpnEntitlementRequired = false
    private(set) var tunnelNotice: String?

    // Single connection switch
    private let defaults: UserDefaults
    private(set) var takeoverMethod: TakeoverMethod
    var takeoverNeedsConfirmation: Bool { isLocalRuntimeRunning || isSystemTunnelConnected || hasOnDemandRules }
    private(set) var connectionFailure: String?

    // Feedback banners
    private(set) var statusBanner: String?
    private(set) var errorBanner: String?

    @ObservationIgnored private let localDriver = LocalRuntimeDriver()
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var bootstrapped = false
    @ObservationIgnored private var tunnelObservers = Set<AnyCancellable>()
    #if os(macOS) && CN_MACOS_DIRECT
    @ObservationIgnored private let proxyLease = SystemProxyLease(store: SCProxyStore())
    #endif

    #if os(macOS) && CN_MACOS_DIRECT
    private let providerBundleID = Bundle.main.object(forInfoDictionaryKey: "CNProviderBundleIdentifier") as? String
    #else
    private let providerBundleID = Bundle.main.bundleIdentifier.map { $0 + ".tunnel" }
    private let appGroupID = (Bundle.main.object(forInfoDictionaryKey: "CNAppGroup") as? String)
        ?? "group.zone.routeforge.clashnext"
    private let keychain: TunnelProfileKeychain? = {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "CNKeychainGroup") as? String,
              !group.isEmpty else { return nil }
        return TunnelProfileKeychain(accessGroup: group)
    }()
    #endif

    var isSystemTunnelConnected: Bool {
        vpnStatus == .connected
    }

    var systemTunnelStatusLabel: String {
        isSystemTunnelConnected && kernelBlock == .blocked ? "系统 VPN / 内核已阻断" : systemTunnelStatus.title
    }

    // Preserve the diagnostic export independently from localized menu labels.
    private var systemTunnelStatus: (title: String, diagnostic: String) {
        let missing = ("系统 VPN / 缺少网络扩展权限", "VPN Entitlement Required for System Tunnel")
        if vpnEntitlementRequired || providerBundleID == nil { return missing }
        #if !(os(macOS) && CN_MACOS_DIRECT)
        if keychain == nil { return missing }
        #endif
        switch tunnelPreferences {
        case .unavailable: return ("系统 VPN / 无法读取配置", missing.1)
        case .unknown: return ("系统 VPN / 正在读取配置…", "Checking VPN configuration…")
        case .empty: return ("系统 VPN / 未安装配置", "System Tunnel Not Installed")
        case .multiple: return ("系统 VPN / 存在多份配置", "Multiple VPN Configurations")
        case .installed: break
        }
        guard let vpnStatus else { return ("系统 VPN / 当前空闲", "System Tunnel Idle") }
        let diagnostic = switch vpnStatus {
        case .connected: "System Tunnel Connected"
        case .connecting: "System Tunnel Connecting…"
        case .reasserting: "System Tunnel Reasserting…"
        case .disconnecting: "System Tunnel Disconnecting…"
        case .disconnected: "System Tunnel Disconnected"
        case .invalid: "System Tunnel Disabled"
        @unknown default: "System Tunnel Idle"
        }
        return ("系统 VPN / " + TunnelPhase(status: vpnStatus).title, diagnostic)
    }

    var canStartSystemTunnel: Bool {
        guard !savingOnDemand else { return false }
        guard profileReadyToStart else { return false }
        guard currentProfile != nil, !isTunnelBusy, providerBundleID != nil else { return false }
        #if !(os(macOS) && CN_MACOS_DIRECT)
        guard keychain != nil else { return false }
        #endif
        if vpnEntitlementRequired { return false }
        switch tunnelPreferences {
        case .empty, .unknown:
            return true
        case .installed:
            return vpnStatus == nil || vpnStatus == .disconnected || vpnStatus == .invalid
        case .unavailable:
            #if os(macOS) && CN_MACOS_DIRECT
            // The first preference query may precede system extension activation.
            return true
            #else
            return false
            #endif
        case .multiple:
            return false
        }
    }

    var canStopSystemTunnel: Bool {
        !savingOnDemand && !isTunnelBusy && (vpnStatus == .connecting || vpnStatus == .connected || vpnStatus == .reasserting)
    }

    var proxyEnvCommand: String {
        let port = localProxyPort
        return "export https_proxy=http://127.0.0.1:\(port) http_proxy=http://127.0.0.1:\(port) all_proxy=socks5h://127.0.0.1:\(port)"
    }

    var macOSSystemProxyCommand: String {
        let port = localProxyPort
        return "networksetup -setwebproxy Wi-Fi 127.0.0.1 \(port) && networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 \(port) && networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 \(port)"
    }

    var filteredConnections: [ConnectionSnapshotV2] {
        guard let list = snapshot?.connections else { return [] }
        let needle = connectionSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let matching = needle.isEmpty ? list : list.filter { conn in
            conn.host.lowercased().contains(needle)
                || (conn.destination_ip?.lowercased().contains(needle) ?? false)
                || conn.rule.lowercased().contains(needle)
                || conn.chains.joined(separator: " ").lowercased().contains(needle)
                || "\(conn.destination_port)".contains(needle)
        }
        switch connectionSort {
        case .throughput:
            return matching.sorted { ($0.download_bps + $0.upload_bps) > ($1.download_bps + $1.upload_bps) }
        case .download:
            return matching.sorted { $0.download > $1.download }
        case .newest:
            return matching.sorted { $0.id > $1.id }
        }
    }

    // MARK: - Lifecycle & Bootstrapping

    func bootstrapIfNeeded() async {
        guard !bootstrapped else { return }
        bootstrapped = true
        // The macOS menu outlives the last workbench window. Observe once per store,
        // including while no window is open and a widget changes the tunnel.
        NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)
            .sink { @Sendable [weak self] _ in
                Task { @MainActor [weak self] in self?.updateTunnelStatus() }
            }.store(in: &tunnelObservers)
        NotificationCenter.default.publisher(for: .NEVPNConfigurationChange)
            .sink { @Sendable [weak self] _ in
                Task { @MainActor [weak self] in await self?.refreshTunnelPreferences() }
            }.store(in: &tunnelObservers)
        let args = ProcessInfo.processInfo.arguments
        #if os(macOS)
        if let index = args.firstIndex(of: "--review-page"), args.indices.contains(index + 1) {
            let pages: [String: WorkbenchSection] = [
                "home": .overview, "policy": .policies, "connections": .connections,
                "profiles": .profiles, "advanced": .advanced, "settings": .settings, "scripts": .scripts,
                "traffic": .traffic, "rules": .rules, "dns": .dns, "nodes": .nodes,
                "speed": .speed, "diag": .diagnostics, "subscriptions": .subscriptions,
                "test": .test, "capture": .capture, "network": .network
            ]
            if let page = pages[args[index + 1]] { selectedSection = page }
        }
        #endif
        #if os(macOS) && CN_MACOS_DIRECT
        proxyLease.restoreOnTermination()
        do {
            switch try proxyLease.recoverStale() {
            case .restored: statusBanner = "上次未正常退出，已恢复原来的系统代理设置。"
            case .skipped: statusBanner = "上次未正常退出；期间系统代理被修改过，已保留当前设置。"
            case .clean: break
            }
        } catch {
            errorBanner = "恢复上次的系统代理设置失败：\(error.localizedDescription)"
        }
        #endif
        await refreshTunnelPreferences()
        #if DEBUG && (os(macOS) || targetEnvironment(simulator))
        if args.contains("--review-page"), let path = ProcessInfo.processInfo.environment["CN_LOOPBACK_PROFILE"] {
            await importProfileFile(at: URL(fileURLWithPath: path))
            if currentProfile != nil && args.contains("--start-local-runtime") { await startLocalRuntime() }
            return
        }
        #endif
        if args.contains("--load-sample") {
            await loadSampleProfile()
            if args.contains("--start-local-runtime") {
                await startLocalRuntime()
            }
        }
    }

    private func resetModeSession() {
        invalidateTrace()
        dnsLookup.invalidate()
        changingCapture = false
        captureFeedback = nil
        probeFeedback = nil
        blockFeedback = nil
        captureObserver = UUID()
        snapshotRevision &+= 1
        snapshot = nil
        if selectionRecord?.choices != nil { selectionFeedback = "" }
        if settingsFeedback == modeFeedback { settingsFeedback = "" }
        modeFeedback = ""
        modePending = false
    }

    private func ensurePollingState() {
        let shouldPoll = isLocalRuntimeRunning || isSystemTunnelConnected
        if shouldPoll && pollTask == nil {
            pollTask = Task { [weak self] in
                while !Task.isCancelled {
                    guard let self else { return }
                    await self.refreshLiveSnapshot()
                    do {
                        try await Task.sleep(for: .seconds(1))
                    } catch {
                        return
                    }
                }
            }
        } else if !shouldPoll {
            pollTask?.cancel()
            pollTask = nil
            snapshot = nil
        }
    }

    // MARK: - HTTPS subscriptions

    var canReviewSubscription: Bool {
        canOpenManaged && !changingTakeover && !changingCapture && !isSystemTunnelConnected
    }

    func subscriptionInSession(_ source: SubscriptionSource) -> Bool {
        currentSourceID == source.selectionID && currentProfile?.report.profile_id == source.confirmed?.digest
    }

    func subscriptionInTunnel(_ source: SubscriptionSource) -> Bool {
        let proto = installedTunnelManager?.protocolConfiguration as? NETunnelProviderProtocol
        return isSystemTunnelConnected && installedSelectionSourceID == source.selectionID
            && source.confirmed != nil && proto?.providerConfiguration?["profileID"] as? String == source.confirmed?.digest
    }

    private var offlineForReview: Bool {
        offlineForEditing && !savingOnDemand && !changingTakeover && !changingCapture && !isSystemTunnelConnected
    }

    func reviewSubscription(_ choice: ProfileSubscriptions.Choice) async throws -> SubscriptionReview {
        guard canReviewSubscription, subscriptions.current(choice), let preferences else { throw SubscriptionProblem.stale }
        let session = sessionRevision, method = takeoverMethod, temporary = nextConnectionMode, base = currentProfile
        let connectionRevision = snapshotRevision
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        let review = try await Task.detached(priority: .userInitiated) {
            try SubscriptionReview.prepare(choice, session: session, connectionRevision: connectionRevision, base: base, method: method,
                                           temporaryMode: temporary, preferences: preferences)
        }.value
        guard !Task.isCancelled, offlineForReview, subscriptionMatches(review) else { throw SubscriptionProblem.stale }
        return review
    }

    private func subscriptionMatches(_ review: SubscriptionReview) -> Bool {
        subscriptions.current(review.choice) && review.session == sessionRevision
            && review.connectionRevision == snapshotRevision
            && review.method == takeoverMethod && review.temporaryMode == nextConnectionMode
    }

    func resetSubscriptionSelections(_ review: SubscriptionReview) async throws {
        guard review.requiresSelectionReset, canReviewSubscription, subscriptionMatches(review),
              !Task.isCancelled, let preferences else { throw SubscriptionProblem.stale }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        let record = try await Task.detached(priority: .userInitiated) {
            try PolicySelections(preferences: preferences, sourceID: review.choice.source.selectionID)
                .save([:], replacing: review.selections)
        }.value
        if record.sourceID == selectionSourceID { displaySelections(record) }
    }

    func confirmSubscription(_ review: SubscriptionReview) async throws {
        guard !review.requiresSelectionReset, canReviewSubscription, subscriptionMatches(review),
              !Task.isCancelled, let preferences else { throw SubscriptionProblem.stale }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        let staged = try await Task.detached(priority: .userInitiated) {
            try review.stage(preferences: preferences)
        }.value
        let choice = review.choice
        let version = switch choice.copy {
        case .candidate: staged
        case .previous: choice.source.previous
        case .confirmed: choice.source.confirmed
        }
        guard let version else { throw SubscriptionProblem.stale }
        do {
            guard !Task.isCancelled, offlineForReview, subscriptionMatches(review) else { throw SubscriptionProblem.stale }
            // No suspension from the final ticket/connection check through the index and session swap.
            try subscriptions.publish(choice, staged: staged)
        } catch RuntimePreferences.Failure.unconfirmed {
            // A rename may have completed before readback failed. Do not delete a possibly indexed file.
            throw SubscriptionProblem.storage
        } catch {
            if let staged { try? choice.archive.delete(staged, source: choice.source.id) }
            throw error
        }
        lastComparison = review.diff.map { ($0, review.comparisonSource) }
        syncSource = .subscription(choice.source.id, version, choice.archive)
        installProfile(review.profile, sourceID: choice.source.selectionID, managedRevision: nil,
                       derivedSample: false, saved: review.selections)
        errorBanner = nil
        statusBanner = "已离线应用\(choice.source.title)，未更改系统隧道。"
        lastTrace = nil
    }

    // MARK: - Profile Import, Sample Subscription & Diff Preview

    func loadSampleProfile() async {
        guard canImportProfile else { return }
        isCheckingProfile = true
        errorBanner = nil
        defer { isCheckingProfile = false }

        let sampleData = Data(SampleProfiles.primaryClashYAML.utf8)
        let canaryData = Data(SampleProfiles.canaryClashYAML.utf8)
        let cnrbURL = makeCnrbFileURL(label: "sample-\(UUID().uuidString)")

        do {
            let result = try await Task.detached(priority: .userInitiated) {
                let inspected = try ProfileInspector.inspectBytes(
                    sampleData,
                    sourceName: SampleProfiles.primaryName,
                    format: .clash,
                    cnrbOutputURL: cnrbURL
                )
                let canaryDiff = try? ProfileInspector.diffProfiles(
                    oldData: sampleData,
                    oldFormat: .clash,
                    newData: canaryData,
                    newFormat: .clash
                )
                return (inspected, canaryDiff)
            }.value
            pendingReplacementProfile = nil
            pendingReplacementDiff = nil
            lastComparison = result.1.map { ($0, "示例修订版") }
            guard await applyProfile(result.0, sourceID: PolicySelections.sourceID("sample")) else { return }
            syncSource = .session("remote")
            statusBanner = "已打开示例配置（\(result.0.report.counts?.rules ?? 0) 条规则）。示例节点是虚构的，不会连接。"
        } catch let err as ProfileInspectionError {
            errorBanner = err.userMessage
        } catch {
            errorBanner = ProfileInspectionError.classify(error).userMessage
        }
    }

    func importProfileFile(at url: URL) async {
        await importProfile(sourceName: url.lastPathComponent, url: url) { try ProfileInspector.readFile(at: url) }
    }

    func importProfileBytes(_ bytes: Data, sourceName: String) async {
        await importProfile(sourceName: sourceName, url: nil) {
            guard bytes.count <= Int(CN_MAX_PROFILE_BYTES) else { throw ProfileInspectionError.tooLarge }
            return (bytes, ProfileFormat.infer(from: URL(fileURLWithPath: "input"), data: bytes))
        }
    }

    private func importProfile(sourceName: String, url: URL?, read: @escaping @Sendable () throws -> (Data, ProfileFormat)) async {
        guard canImportProfile else { return }
        isCheckingProfile = true
        errorBanner = nil
        statusBanner = nil
        defer { isCheckingProfile = false }

        let existing = currentProfile
        let cnrbURL = makeCnrbFileURL(label: "imported-\(UUID().uuidString.prefix(8))")

        do {
            let outcome = try await Task.detached(priority: .userInitiated) {
                let (bytes, format) = try read()
                let inspected = try ProfileInspector.inspectBytes(
                    bytes,
                    sourceName: sourceName,
                    format: format,
                    cnrbOutputURL: url == nil ? nil : cnrbURL
                )
                let diff: ProfileDiffV2?
                if let existing {
                    diff = try ProfileInspector.diffProfiles(
                        oldData: existing.bytes,
                        oldFormat: existing.format,
                        newData: bytes,
                        newFormat: format
                    )
                } else {
                    diff = nil
                }
                return (inspected, diff)
            }.value

            if existing != nil, let diff = outcome.1 {
                pendingImportURL = url
                pendingReplacementProfile = outcome.0
                pendingReplacementDiff = diff
                statusBanner = "请先核对差异，再决定是否替换当前配置。"
            } else {
                let digest = outcome.0.report.profile_id ?? outcome.0.bytes.sha256Hex
                let source = url.map { ProfileSync.Source.file($0, digest) } ?? .session("import:" + digest)
                let key = url == nil ? source.identity : "file:" + source.identity
                guard await applyProfile(outcome.0, sourceID: PolicySelections.sourceID(key)) else { return }
                syncSource = source
                lastComparison = nil
                statusBanner = "已导入配置。"
            }
        } catch let err as ProfileInspectionError {
            errorBanner = err.userMessage
        } catch {
            errorBanner = ProfileInspectionError.classify(error).userMessage
        }
    }

    func confirmPendingReplacement() async {
        guard !isCheckingProfile, !isTunnelBusy, !isLocalRuntimeBusy, !savingOnDemand,
              !isSystemTunnelConnected, !onDemandEnabled, let next = pendingReplacementProfile else { return }
        guard !(pendingSourceEdit || pendingManagedOpen) || offlineForEditing else {
            errorBanner = "请先断开连接再应用编辑。"
            return
        }
        if let ticket = pendingUndoTicket {
            await confirmSourceUndo(ticket, previous: next)
            return
        }
        if let pending = pendingModule {
            isCheckingProfile = true
            let bytes = await Task.detached { try? pending.library.confirm(pending.review) }.value
            isCheckingProfile = false
            guard !Task.isCancelled, offlineForEditing, pending.library.session == sessionRevision,
                  bytes == next.bytes, pendingReplacementDiff?.old_profile_id == currentProfile?.report.profile_id else {
                discardPendingReplacement()
                errorBanner = "无法确认模块及配置版本，已保留原配置。请重新审阅。"
                return
            }
        }
        if pendingManagedOpen {
            isCheckingProfile = true
            let bytes = await Task.detached { [managedCopy] in try? managedCopy.read() }.value
            isCheckingProfile = false
            guard !Task.isCancelled, offlineForEditing, bytes == next.bytes,
                  pendingReplacementDiff?.old_profile_id == currentProfile?.report.profile_id else {
                discardPendingReplacement()
                errorBanner = "连接或副本版本已变化，已保留会话，请重新打开。"
                return
            }
        }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        let revision = pendingManagedOpen ? next.report.profile_id : (pendingSourceEdit ? openedRevision : nil)
        let derivedSample = pendingSourceEdit && sampleSession
        let renderedBase = pendingModule?.library.base
        let comparison = pendingReplacementDiff.map { ($0, pendingComparisonSource) }
        let source: ProfileSync.Source
        let sourceID: String
        if pendingManagedOpen {
            source = .managed
            sourceID = PolicySelections.sourceID("managed")
        } else if pendingSourceEdit, let currentSourceID {
            source = syncSource
            sourceID = currentSourceID
        } else if let pendingImportURL {
            source = .file(pendingImportURL, next.report.profile_id ?? next.bytes.sha256Hex)
            sourceID = PolicySelections.sourceID("file:" + source.identity)
        } else if !pendingSourceEdit, pendingReplacementDiff?.old_profile_id == currentProfile?.report.profile_id {
            source = .session("import:" + (next.report.profile_id ?? next.bytes.sha256Hex))
            sourceID = PolicySelections.sourceID(source.identity)
        } else { return }
        let undo: SourceUndo?
        if pendingSourceEdit, renderedBase == nil, let previous = currentProfile {
            undo = SourceUndo(bytes: previous.bytes, name: previous.sourceName, sourceID: sourceID,
                              moduleBase: moduleBase, sample: sampleSession)
        } else { undo = nil }
        clearPendingReplacement()
        guard await applyProfile(next, sourceID: sourceID, managedRevision: revision, derivedSample: derivedSample) else { return }
        sourceUndo = undo
        lastComparison = comparison
        moduleBase = renderedBase
        syncSource = source
        statusBanner = "已替换当前配置。"
    }

    func discardPendingReplacement() {
        guard !isCheckingProfile else { return }
        if pendingReplacementProfile != nil { statusBanner = "已保留当前配置。" }
        if let path = pendingReplacementProfile?.compiledCnrbPath {
            try? FileManager.default.removeItem(atPath: path)
        }
        clearPendingReplacement()
    }

    private func clearPendingReplacement() {
        pendingModule = nil
        pendingUndoTicket = nil
        pendingImportURL = nil
        pendingManagedOpen = false
        pendingSourceEdit = false
        pendingReplacementProfile = nil
        pendingReplacementDiff = nil
    }

    func compareAgainstFile(at url: URL) async {
        guard profileReadyToStart else { return }
        guard let base = currentProfile else {
            await importProfileFile(at: url)
            return
        }
        isCheckingProfile = true
        errorBanner = nil
        lastComparison = nil
        defer { isCheckingProfile = false }

        do {
            let diff = try await Task.detached(priority: .userInitiated) {
                let (bytes, format) = try ProfileInspector.readFile(at: url)
                return try ProfileInspector.diffProfiles(
                    oldData: base.bytes,
                    oldFormat: base.format,
                    newData: bytes,
                    newFormat: format
                )
            }.value
            guard !Task.isCancelled else { return }
            lastComparison = (diff, "所选文件")
            statusBanner = "已对比所选文件与当前配置。"
        } catch let err as ProfileInspectionError {
            errorBanner = err.userMessage
        } catch {
            errorBanner = ProfileInspectionError.classify(error).userMessage
        }
    }

    func compareWithSampleCanary() async {
        guard profileReadyToStart else { return }
        isCheckingProfile = true
        errorBanner = nil
        lastComparison = nil
        defer { isCheckingProfile = false }
        let baseData = currentProfile?.bytes ?? Data(SampleProfiles.primaryClashYAML.utf8)
        let baseFormat = currentProfile?.format ?? .clash
        let canaryData = Data(SampleProfiles.canaryClashYAML.utf8)

        do {
            let diff = try await Task.detached(priority: .userInitiated) {
                try ProfileInspector.diffProfiles(
                    oldData: baseData,
                    oldFormat: baseFormat,
                    newData: canaryData,
                    newFormat: .clash
                )
            }.value
            guard !Task.isCancelled else { return }
            lastComparison = (diff, "示例修订版")
            statusBanner = "已完成示例配置对比。"
        } catch {
            errorBanner = "无法对比示例配置。"
        }
    }

    @discardableResult
    private func applyProfile(_ profile: InspectedProfile, sourceID: String, managedRevision: String? = nil,
                              derivedSample: Bool = false) async -> Bool {
        let saved = await readSelections(sourceID)
        let previousCnrb = currentProfile?.compiledCnrbPath
        if isLocalRuntimeRunning {
            // A rejected atomic reload leaves the old profile and listener intact.
            let library = takeoverMethod == .localPort ? modules(for: profile, sourceID: sourceID, base: nil,
                session: UUID(), managedRevision: managedRevision) : nil
            let runtime: RuntimeProfile
            do {
                guard let payload = saved?.payload else { throw RuntimePreferences.Failure.invalid }
                runtime = try await runtimeProfile(profile)
                // Reload replaces the profile, not the socket or the system proxy lease.
                guard runtime.settings.fields.mixedPort == localSettings?.fields.mixedPort,
                      let format = ProfileFormat(rawValue: runtime.format),
                      await localDriver.reload(format: format, profileData: runtime.bytes,
                                               cnrbPath: runtime.cnrbPath, selections: payload, modules: library) else {
                    throw RuntimePreferences.Failure.invalid
                }
            } catch {
                if let path = profile.compiledCnrbPath, path != previousCnrb { try? FileManager.default.removeItem(atPath: path) }
                errorBanner = (error as? RuntimePreferences.Failure) == .lossy
                    ? "已保留原连接。" + Self.lossyRuntimeNotice
                    : "未能替换配置，已保留原连接。请检查本机设置和已保存的选择，然后重新打开配置。"
                statusBanner = nil
                return false
            }
            localRewriteSession = library?.session
            localRewriteStatus = nil
            resetModeSession()
            let live = await localDriver.snapshot()
            if let live, let choices = saved?.choices, live.confirms(choices) {
                snapshot = live
                localSettings = runtime.settings
            } else {
                await stopLocalRuntime()
                errorBanner = "无法确认新配置的策略组选择，请检查后重连。"
            }
        }
        installProfile(profile, sourceID: sourceID, managedRevision: managedRevision,
                       derivedSample: derivedSample, saved: saved)
        lastTrace = nil
        return true
    }

    private func installProfile(_ profile: InspectedProfile, sourceID: String, managedRevision: String?,
                                derivedSample: Bool, saved: PolicySelections.Snapshot?) {
        let previousCnrb = currentProfile?.compiledCnrbPath
        dnsLookup.invalidate()
        syncReview = nil
        syncUndo = nil
        sourceUndo = nil
        discardPreferenceReview()
        preferenceUndo = nil
        syncFormEdited()
        sampleSession = derivedSample || ManagedClashCopy.isSample(profile.bytes)
        openedRevision = managedRevision
        sessionRevision = UUID()
        currentSourceID = sourceID
        moduleBase = nil
        currentProfile = profile
        displaySelections(saved)
        if let previousCnrb, previousCnrb != profile.compiledCnrbPath {
            try? FileManager.default.removeItem(atPath: previousCnrb)
        }
    }

    private func makeCnrbFileURL(label: String) -> URL {
        #if os(macOS) && CN_MACOS_DIRECT
        let container = FileManager.default.temporaryDirectory
        #else
        let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID)
            ?? FileManager.default.temporaryDirectory
        #endif
        return container.appendingPathComponent("clashnext-\(label).cnrb")
    }

    // MARK: - Takeover Layer 1: In-Process Local Mixed Proxy (`CNRuntimeHandle`)

    var connectionPhase: ConnectionPhase {
        if let failure = connectionFailure { return .failed(failure) }
        switch takeoverMethod {
        case .localPort:
            if isLocalRuntimeBusy { return isLocalRuntimeRunning ? .stopping : .connecting }
            return isLocalRuntimeRunning ? .on : .off
        #if os(macOS) && CN_MACOS_DIRECT
        case .systemProxy:
            if isLocalRuntimeBusy { return isLocalRuntimeRunning ? .stopping : .connecting }
            return isLocalRuntimeRunning && proxyLease.needsRelease ? .on : .off
        #endif
        case .tun:
            switch vpnStatus {
            case .connected: return .on
            case .connecting, .reasserting: return .connecting
            case .disconnecting: return .stopping
            default: return isTunnelBusy ? .connecting : .off
            }
        }
    }

    private(set) var changingTakeover = false
    var canChangeTakeover: Bool {
        !changingTakeover && !savingOnDemand && !isTunnelBusy && !isLocalRuntimeBusy
            && profileReadyToStart && vpnStatus != .connecting && vpnStatus != .disconnecting
            && vpnStatus != .reasserting
    }

    var canToggleConnection: Bool {
        guard !changingTakeover else { return false }
        // An installed tunnel can still be stopped after the host relaunches.
        if takeoverMethod == .tun { return canStopSystemTunnel || canStartSystemTunnel }
        return !isLocalRuntimeBusy && (isLocalRuntimeRunning || (currentProfile != nil && profileReadyToStart))
    }

    var connectionTarget: ConnectionSwitchTarget {
        // A shortcut can start a tunnel alongside the selected local listener.
        .init(phase: connectionPhase, method: takeoverMethod, profile: sessionRevision,
              session: takeoverMethod == .tun ? .tunnel(tunnelConnectedDate) : .local(localGeneration))
    }

    func activateConnectionSwitch(_ target: ConnectionSwitchTarget) async {
        guard !Task.isCancelled, canToggleConnection, target == connectionTarget else { return }
        await toggleConnection()
    }

    /// The connection action starts only the selected takeover.
    func toggleConnection() async {
        connectionFailure = nil
        errorBanner = nil
        switch takeoverMethod {
        case .localPort:
            await toggleLocalRuntime()
            if !isLocalRuntimeRunning, let error = errorBanner { connectionFailure = error }
        #if os(macOS) && CN_MACOS_DIRECT
        case .systemProxy:
            if isLocalRuntimeRunning {
                await stopLocalRuntime()
            } else {
                await startLocalRuntimeWithSystemProxy()
            }
        #endif
        case .tun:
            if canStopSystemTunnel {
                await stopSystemTunnel()
            } else {
                await startSystemTunnel()
                if vpnStatus != .connected, vpnStatus != .connecting, let notice = tunnelNotice,
                   !notice.hasSuffix("requested.") {
                    connectionFailure = notice
                }
            }
        }
    }

    #if os(macOS) && CN_MACOS_DIRECT
    /// Open the local port, then point the primary service's proxies at it.
    private func startLocalRuntimeWithSystemProxy() async {
        await startLocalRuntime()
        guard isLocalRuntimeRunning, localProxyPort != 0 else {
            if let error = errorBanner { connectionFailure = error }
            return
        }
        do {
            try proxyLease.acquire(port: UInt16(localProxyPort))
            _ = await localDriver.setSystemProxy(offered: true, active: true)
            await refreshLiveSnapshot()
            statusBanner = "系统代理已指向 127.0.0.1:\(localProxyPort)，断开或退出时恢复原设置。"
        } catch let failure {
            // The install may have partly committed: restore before closing the port.
            await stopLocalRuntime()
            let reason = "无法启用系统代理：\(failure.localizedDescription)"
            errorBanner = reason
            connectionFailure = reason
        }
    }
    #endif

    /// Saves the takeover method. A running connection is stopped and restarted with the new
    /// method; otherwise it applies on the next connect.
    func saveTakeoverMethod(_ method: TakeoverMethod, confirmed: Bool = false) async {
        guard method != takeoverMethod, canChangeTakeover, confirmed || !takeoverNeedsConfirmation else { return }
        changingTakeover = true
        defer { changingTakeover = false }
        let wasOn = isLocalRuntimeRunning || isSystemTunnelConnected
        if takeoverMethod == .tun {
            guard vpnStatus != .disconnecting else { return }
            if canStopSystemTunnel {
                guard await stopSystemTunnel() else { return }
                for _ in 0..<50 {
                    updateTunnelStatus()
                    if vpnStatus == .disconnected || vpnStatus == .invalid { break }
                    try? await Task.sleep(for: .milliseconds(100))
                    if Task.isCancelled { return }
                }
                guard vpnStatus == .disconnected || vpnStatus == .invalid else {
                    errorBanner = "VPN 仍在断开，暂未切换接管方式。"
                    return
                }
            } else if hasOnDemandRules {
                guard await setOnDemand(false) else { return }
            }
        } else if isLocalRuntimeRunning {
            // Refusing an unsupported VPN must not tear down a working Mixed listener.
            // Re-read at actual start: settings may change while the old listener closes.
            if method == .tun, let profile = currentProfile, await prepareTunnelStart(profile) == nil {
                errorBanner = tunnelNotice
                return
            }
            await stopLocalRuntime()
            guard !isLocalRuntimeRunning else { return }
        }
        guard profileReadyToStart, !Task.isCancelled, !isSystemTunnelConnected else { return }
        takeoverMethod = method
        defaults.set(method.rawValue, forKey: "client.takeover")
        connectionFailure = nil
        if wasOn { await toggleConnection() }
    }

    func toggleLocalRuntime() async {
        if isLocalRuntimeRunning {
            await stopLocalRuntime()
        } else {
            await startLocalRuntime()
        }
    }

    func startLocalRuntime() async {
        guard !isLocalRuntimeBusy, !isLocalRuntimeRunning, profileReadyToStart,
              let profile = currentProfile else { return }

        isLocalRuntimeBusy = true
        errorBanner = nil
        defer { isLocalRuntimeBusy = false }

        guard let runtime = await prepareStart(profile, tunnel: false),
              let format = ProfileFormat(rawValue: runtime.format) else { return }
        guard let saved = await selectionsForStart(), let payload = saved.payload, let choices = saved.choices else {
            errorBanner = selectionFeedback
            return
        }
        let library = takeoverMethod == .localPort ? modules(for: profile, sourceID: currentSourceID, base: moduleBase,
            session: UUID(), managedRevision: openedRevision) : nil
        guard let port = await localDriver.open(
            format: format,
            profileData: runtime.bytes,
            cnrbPath: runtime.cnrbPath,
            selections: payload,
            requestedPort: runtime.settings.fields.mixedPort ?? 0,
            modules: library
        ) else {
            let requestsLAN = await Task.detached(priority: .userInitiated) { [preferences] in
                preferences?.requestsLAN(runtime) == true
            }.value
            if requestsLAN {
                errorBanner = RuntimeOverrideDraft.lanWarning
            } else if let requested = runtime.settings.fields.mixedPort {
                errorBanner = "无法启动 127.0.0.1:\(requested)。请检查端口占用和已保存的策略组选择。"
            } else {
                if !choices.isEmpty { selectionFeedback = Self.invalidSelections }
                errorBanner = choices.isEmpty ? "无法启动本地混合代理，请检查端口占用。" : selectionFeedback
            }
            return
        }

        if let nextConnectionMode, !(await localDriver.setMode(nextConnectionMode)) {
            await localDriver.close()
            errorBanner = "未能应用临时路由模式。"
            return
        }
        let expectedMode = nextConnectionMode?.slug ?? runtime.settings.fields.routingMode
        guard let initial = await localDriver.snapshot(), initial.confirms(choices),
              initial.takeover.proxy_listening, initial.takeover.listen_addr == "127.0.0.1:\(port)",
              runtime.settings.fields.sniffEnabled.map({ $0 == initial.takeover.sniff_enabled }) ?? true,
              expectedMode == nil || initial.mode == expectedMode else {
            await localDriver.close()
            errorBanner = "无法确认本地监听地址、嗅探、路由模式或策略组选择。"
            return
        }
        nextConnectionMode = nil
        if !isSystemTunnelConnected {
            resetModeSession()
            snapshot = initial
        }
        localSettings = runtime.settings
        #if os(macOS) && CN_MACOS_DIRECT
        _ = await localDriver.setSystemProxy(offered: true, active: false)
        #endif
        localProxyPort = port
        localGeneration &+= 1
        localConnectedDate = Date()
        localRewriteSession = library?.session
        isLocalRuntimeRunning = true
        ensurePollingState()
        lastTrace = nil
        // Both home layouts already show the active endpoint for this session.
        statusBanner = nil
    }

    func stopLocalRuntime() async {
        guard !isLocalRuntimeBusy else { return }
        // Lock the operation before the first suspension, including proxy restoration.
        isLocalRuntimeBusy = true
        defer { isLocalRuntimeBusy = false }
        if !isSystemTunnelConnected {
            resetModeSession()
            await localDriver.endRequestCapture()
        }
        statusBanner = nil
        #if os(macOS) && CN_MACOS_DIRECT
        // Restore the system proxy before the port closes; on failure keep the port open
        // so nothing is left pointing at a dead listener.
        do {
            let outcome = try proxyLease.release()
            _ = await localDriver.setSystemProxy(offered: true, active: false)
            switch outcome {
            case .clean: break
            case .restored: statusBanner = "已恢复原来的系统代理设置。"
            case .skipped: statusBanner = "系统代理在使用期间被修改过，已保留当前设置。"
            }
        } catch {
            errorBanner = "系统代理恢复失败：\(error.localizedDescription) 本地端口保持开启，请再次断开。"
            connectionFailure = errorBanner
            return
        }
        #endif
        let note = statusBanner
        localRewriteSession = nil
        localRewriteStatus = nil
        await localDriver.close()
        isLocalRuntimeRunning = false
        localConnectedDate = nil
        localSettings = nil
        if !isSystemTunnelConnected { resetModeSession() }
        localProxyPort = 0
        ensurePollingState()
        lastTrace = nil
        statusBanner = note ?? "本地混合代理已停止。"
    }

    // MARK: - Routing Mode, Policy Groups, Trace & Memory Trim

    func setRoutingMode(_ mode: RoutingModeOption) async {
        guard canEditMode else { return }
        guard isLocalRuntimeRunning || isSystemTunnelConnected else {
            nextConnectionMode = nextConnectionMode == mode ? nil : mode
            modeFeedback = nextConnectionMode == nil ? "" : "仅下次手动连接生效。"
            return
        }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        modeFeedback = await applyRoutingMode(mode) ? "仅本次连接生效。" : "未确认临时切换，请检查连接。"
    }

    private func applyRoutingMode(_ mode: RoutingModeOption) async -> Bool {
        dnsLookup.invalidate()
        let revision = snapshotRevision
        let local = isLocalRuntimeRunning, tunnel = isSystemTunnelConnected
        var confirmed = true
        var live: RuntimeSnapshotV2?
        if local {
            let accepted = await localDriver.setMode(mode)
            live = await localDriver.snapshot()
            confirmed = accepted && live?.routingMode == mode
        }
        if tunnel {
            live = await tunnelSnapshot(["op": "set_mode", "mode": mode.rawValue])
            confirmed = confirmed && live?.routingMode == mode
        }
        guard revision == snapshotRevision, local == isLocalRuntimeRunning, tunnel == isSystemTunnelConnected else { return false }
        snapshotRevision &+= 1
        snapshot = live
        await refreshSubmittedTrace()
        return confirmed && activeMode == mode
    }

    private static let invalidSelections = "已保存的策略组选择可能失效。请断开连接，在策略页检查或恢复订阅默认值。"
    private var currentSourceID: String?
    private var installedSelectionSourceID: String? {
        let proto = installedTunnelManager?.protocolConfiguration as? NETunnelProviderProtocol
        return proto?.providerConfiguration?["selectionSourceID"] as? String
    }
    private var selectionSourceID: String? { currentSourceID ?? installedSelectionSourceID }
    private var selectionRecord: PolicySelections.Snapshot?
    private(set) var selectionRevision = UUID()
    private(set) var selectionFeedback = ""
    var savedGroupMembers: [String: String]? { selectionRecord?.choices }
    var hasSelectionRecord: Bool { selectionRecord != nil && savedGroupMembers?.isEmpty != true }
    var canRestoreSelections: Bool {
        canOpenManaged && !changingTakeover && hasSelectionRecord && selectionRecord?.sourceID == selectionSourceID
    }
    var canSelectMember: Bool {
        canEditMode && !savingOnDemand && (isLocalRuntimeRunning || isSystemTunnelConnected) && snapshot?.routingMode != nil
    }
    var selectionSourceMatches: Bool {
        guard let sourceID = selectionSourceID, selectionRecord?.sourceID == sourceID else { return false }
        if !isSystemTunnelConnected { return currentSourceID == sourceID }
        guard installedSelectionSourceID == sourceID else { return false }
        guard let currentProfile else { return true }
        let proto = installedTunnelManager?.protocolConfiguration as? NETunnelProviderProtocol
        return currentProfile.report.profile_id != nil && currentProfile.report.profile_id == (proto?.providerConfiguration?["profileID"] as? String)
    }
    var canSaveSelection: Bool { canSelectMember && selectionSourceMatches && savedGroupMembers != nil }

    private func readSelections(_ sourceID: String) async -> PolicySelections.Snapshot? {
        guard let preferences else { return nil }
        return try? await Task.detached(priority: .userInitiated) {
            try PolicySelections(preferences: preferences, sourceID: sourceID).load()
        }.value
    }

    private func displaySelections(_ record: PolicySelections.Snapshot?) {
        selectionRecord = record
        selectionRevision = UUID()
        if record == nil { selectionFeedback = "无法读取本订阅的策略组选择，请检查本机存储权限。" }
        else if record?.choices == nil { selectionFeedback = "已保存的选择已损坏。请离线恢复订阅默认值。" }
        else { selectionFeedback = "" }
    }

    private func selectionsForStart() async -> PolicySelections.Snapshot? {
        guard let currentSourceID else { selectionFeedback = "请重新确认配置来源。"; return nil }
        let record = await readSelections(currentSourceID)
        displaySelections(record)
        return record?.payload == nil ? nil : record
    }

    func selectGroupMember(group: String, member: String) async {
        guard canSelectMember, let shown = snapshot?.groups[group], shown.isSelectable,
              shown.all.contains(where: { $0.utf8.elementsEqual(member.utf8) }) else { return }
        isCheckingProfile = true
        dnsLookup.invalidate()
        defer { isCheckingProfile = false; dnsLookup.invalidate() }
        let revision = snapshotRevision
        let tunnel = isSystemTunnelConnected
        let live: RuntimeSnapshotV2?
        if tunnel {
            live = await tunnelSnapshot(["op": "select_group", "group": group, "member": member])
        } else if await localDriver.selectGroup(group: group, member: member) {
            live = await localDriver.snapshot()
        } else { live = nil }
        guard revision == snapshotRevision, tunnel == isSystemTunnelConnected,
              let live, live.confirms([group: member]) else {
            selectionFeedback = "未确认临时切换，已保存的选择未更改。"
            await refreshLiveSnapshot()
            return
        }
        snapshotRevision &+= 1
        snapshot = live
        selectionFeedback = "仅本次连接生效。"
        await refreshSubmittedTrace()
    }

    @discardableResult
    func saveGroupMember(group: String, member: String, revision: UUID) async -> Bool {
        guard canSaveSelection, revision == selectionRevision, let record = selectionRecord,
              var choices = record.choices, snapshot?.confirms([group: member]) == true else { return false }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        let session = snapshotRevision
        await refreshLiveSnapshot()
        guard session == snapshotRevision, revision == selectionRevision, selectionSourceMatches,
              snapshot?.confirms([group: member]) == true else {
            selectionFeedback = "当前选择已变化，请重新核对。"
            return false
        }
        choices[group] = member
        return await persistSelections(choices, replacing: record, success: "已保存到本机，下次连接此订阅时恢复。")
    }

    @discardableResult
    func restoreSelections(group: String? = nil, revision: UUID) async -> Bool {
        guard canRestoreSelections, revision == selectionRevision, let record = selectionRecord else { return false }
        isCheckingProfile = true
        defer { isCheckingProfile = false }
        var choices = record.choices ?? [:]
        if let group {
            guard choices.removeValue(forKey: group) != nil else { return false }
        } else { choices.removeAll() }
        let priorMessage = selectionFeedback
        let saved = await persistSelections(choices, replacing: record, success: "已恢复订阅默认值，下次连接生效。")
        if saved {
            if connectionFailure == priorMessage { connectionFailure = nil }
            if errorBanner == priorMessage { errorBanner = nil }
            if tunnelNotice == priorMessage { tunnelNotice = nil }
        }
        return saved
    }

    private func persistSelections(_ choices: [String: String], replacing previous: PolicySelections.Snapshot,
                                   success: String) async -> Bool {
        guard let preferences, previous.sourceID == selectionSourceID else { return false }
        do {
            let saved = try await Task.detached(priority: .userInitiated) {
                try PolicySelections(preferences: preferences, sourceID: previous.sourceID).save(choices, replacing: previous)
            }.value
            guard selectionSourceID == saved.sourceID else { return false }
            displaySelections(saved)
            selectionFeedback = success
            return true
        } catch RuntimePreferences.Failure.busy {
            selectionFeedback = "选择正由其他进程修改，请稍后重试。"
        } catch RuntimePreferences.Failure.conflict {
            displaySelections(await readSelections(previous.sourceID))
            selectionFeedback = "选择版本已变化，未保存。请核对后重试。"
        } catch RuntimePreferences.Failure.unconfirmed {
            displaySelections(await readSelections(previous.sourceID))
            selectionFeedback = "无法确认写入结果，请重新核对选择。"
        } catch {
            selectionFeedback = "无法保存，请检查名称、记录大小和本机存储权限。"
        }
        return false
    }

    private func refreshSubmittedTrace() async {
        guard let input = lastTrace?.input else { return }
        // Never submit a partially edited target or reinterpret a connection trace as a host lookup.
        guard (input.connection_id ?? 0) == 0,
              input.target == traceTarget.trimmingCharacters(in: .whitespacesAndNewlines),
              input.port == tracePort,
              input.network.lowercased() == (traceIsUDP ? "udp" : "tcp") else {
            lastTrace = nil
            return
        }
        await runTrace()
    }

    func runTrace(connectionID: UInt64 = 0) async {
        guard !isTracing else { return }
        let host: String, port: UInt16, isUDP: Bool
        if connectionID == 0 {
            host = traceTarget.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !host.isEmpty, let tracePort else { return }
            port = tracePort
            isUDP = traceIsUDP
        } else {
            // Connection traces use captured metadata, never the draft destination.
            host = ""
            port = 0
            isUDP = false
        }
        let revision = traceRevision, connection = snapshotRevision, session = sessionRevision
        func current() -> Bool {
            !Task.isCancelled && revision == traceRevision && connection == snapshotRevision && session == sessionRevision
        }
        lastTrace = nil
        isTracing = true
        defer { isTracing = false }

        if isSystemTunnelConnected {
            let data = await sendTunnelIPC([
                "op": "trace", "target": host, "udp": isUDP, "port": port, "conn_id": connectionID
            ])
            guard current(), isSystemTunnelConnected else { return }
            if let data, let decoded = try? JSONDecoder().decode(RouteTraceV2.self, from: data) {
                lastTrace = decoded
                return
            }
        } else if isLocalRuntimeRunning {
            let live = await localDriver.trace(target: host, port: port, udp: isUDP, connectionID: connectionID)
            guard current(), isLocalRuntimeRunning else { return }
            if let live {
                lastTrace = live
                return
            }
        }

        guard connectionID == 0 else {
            lastTrace = nil
            errorBanner = "无法读取这条连接的实际路由。"
            return
        }
        guard let profile = currentProfile else { return }
        do {
            let offline = try await Task.detached(priority: .userInitiated) {
                try ProfileInspector.traceOffline(
                    profile.bytes,
                    format: profile.format,
                    destination: host,
                    port: port,
                    isUDP: isUDP
                )
            }.value
            if current() { lastTrace = offline }
        } catch {
            if current() { errorBanner = "路由追踪失败，请检查目标地址和配置。" }
        }
    }

    func triggerMemoryWarningTrim() async {
        dnsLookup.invalidate()
        defer { dnsLookup.invalidate() }
        var summaries = [String]()
        if isLocalRuntimeRunning, let evicted = await localDriver.trimMemory() {
            summaries.append("本地代理已清理 \(evicted) 条 Fake-IP 映射")
        }
        if isSystemTunnelConnected,
           let data = await sendTunnelIPC(["op": "memory_warning"]),
           let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           reply["status"] as? String == "ok" {
            summaries.append("系统隧道已清理动态缓存")
        }
        if summaries.isEmpty {
            lastMemoryTrimSummary = isLocalRuntimeRunning || isSystemTunnelConnected
                ? "未收到缓存清理结果。" : "当前没有运行中的连接。"
        } else {
            lastMemoryTrimSummary = summaries.joined(separator: " · ")
        }
        await refreshLiveSnapshot()
    }

    private func tunnelSnapshot(_ operation: [String: Any]) async -> RuntimeSnapshotV2? {
        var message = operation
        message["observer"] = captureObserver.uuidString
        guard let data = await sendTunnelIPC(message),
              installedTunnelManager?.connection.connectedDate == tunnelConnectedDate else { return nil }
        return RuntimeSnapshotV2.tunnelReply(data)
    }

    func refreshLiveSnapshot() async {
        guard !changingCapture, !changingNetwork else { return }
        let revision = snapshotRevision
        pollSequence &+= 1
        let sequence = pollSequence
        if isSystemTunnelConnected {
            let live = await tunnelSnapshot(["op": "snapshot"])
            guard revision == snapshotRevision, sequence == pollSequence, isSystemTunnelConnected else { return }
            snapshot = live
            await readTunnelSettings()
        } else if isLocalRuntimeRunning {
            let live = await localDriver.snapshot()
            guard revision == snapshotRevision, sequence == pollSequence,
                  isLocalRuntimeRunning, !isSystemTunnelConnected else { return }
            snapshot = live
        }
    }

    // MARK: - Takeover Layer 2: System VPN Tunnel (`NEPacketTunnelProvider`)

    private var installedTunnelManager: NETunnelProviderManager? {
        if case let .installed(manager) = tunnelPreferences {
            return manager
        }
        return nil
    }

    func updateTunnelStatus() {
        let connection = installedTunnelManager?.connection
        let previousStatus = vpnStatus
        vpnStatus = connection?.status
        // The app may have missed a disconnect and reconnect while suspended.
        let connectedDate = connection?.connectedDate
        if vpnStatus == .connected, previousStatus == .connected, connectedDate != tunnelConnectedDate {
            resetModeSession()
            tunnelLoaded = nil
        }
        tunnelConnectedDate = connectedDate
        if vpnStatus != previousStatus {
            tunnelLoaded = nil
            if takeoverMethod == .tun, isSystemTunnelConnected || vpnStatus == .connecting || vpnStatus == .reasserting {
                connectionFailure = nil
            }
            if isLocalRuntimeRunning && (vpnStatus == .connecting || vpnStatus == .reasserting || isSystemTunnelConnected) {
                Task { await localDriver.endHealthProbes() }
            }
            if previousStatus == .connected || isSystemTunnelConnected {
                resetModeSession()
                if isSystemTunnelConnected && isLocalRuntimeRunning {
                    Task { await localDriver.endRequestCapture() }
                }
            }
            TunnelControl.reloadSurfaces()
        }
        ensurePollingState()
        if isSystemTunnelConnected {
            tunnelNotice = nil
            Task { await refreshLiveSnapshot() }
        } else if vpnStatus == .disconnected, let connection {
            connection.fetchLastDisconnectError { [weak self] error in
                guard let error else { return }
                let description = error.localizedDescription
                Task { @MainActor [weak self] in
                    guard let self, self.vpnStatus == .disconnected else { return }
                    self.tunnelNotice = "系统 VPN 已断开：\(description)"
                }
            }
        }
    }
    func refreshTunnelPreferences() async {
        guard let providerBundleID else {
            tunnelPreferences = .unavailable
            updateTunnelStatus()
            return
        }
        let loaded: LoadedManagers? = await withCheckedContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { @Sendable managers, error in
                continuation.resume(returning: error == nil ? LoadedManagers(values: managers ?? []) : nil)
            }
        }
        guard let loaded else {
            tunnelPreferences = .unavailable
            updateTunnelStatus()
            return
        }
        let matches = loaded.values.filter {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleID
        }
        switch matches.count {
        case 0: tunnelPreferences = .empty
        case 1: tunnelPreferences = .installed(matches[0])
        default: tunnelPreferences = .multiple
        }
        updateTunnelStatus()
        if currentProfile == nil, !isCheckingProfile, let sourceID = installedSelectionSourceID {
            let saved = await readSelections(sourceID)
            if currentProfile == nil, !isCheckingProfile, sourceID == installedSelectionSourceID { displaySelections(saved) }
        }
    }

    @discardableResult
    func setOnDemand(_ enabled: Bool) async -> Bool {
        guard !savingOnDemand, !isTunnelBusy, !enabled || canEnableOnDemand else { return false }
        savingOnDemand = true
        defer { savingOnDemand = false }
        do {
            try await TunnelControl.shared.setOnDemand(enabled)
            await refreshTunnelPreferences()
            guard let saved = installedTunnelManager,
                  (enabled ? TunnelOnDemand.isEnabled(saved) : TunnelOnDemand.isClear(saved)) else {
                errorBanner = "无法确认系统按需连接设置，请检查 VPN 配置。"
                return false
            }
            return true
        } catch {
            await refreshTunnelPreferences()
            if let failure = error as? TunnelControl.Failure, failure.requiresApp {
                errorBanner = String(localized: failure.localizedStringResource)
            } else {
                errorBanner = "无法保存按需连接，请检查系统 VPN 配置。"
            }
            return false
        }
    }

    func startSystemTunnel() async {
        guard canStartSystemTunnel,
              let profile = currentProfile,
              let providerBundleID else {
            return
        }

        isTunnelBusy = true
        tunnelNotice = nil
        errorBanner = nil
        defer { isTunnelBusy = false }
        guard let (runtime, routes) = await prepareTunnelStart(profile) else { return }
        guard let savedSelections = await selectionsForStart() else {
            tunnelNotice = selectionFeedback
            return
        }

        #if os(macOS) && CN_MACOS_DIRECT
        let tunnelFormat = runtime.format
        do {
            try await DirectSystemExtensionActivation.activate(identifier: providerBundleID) { [weak self] in
                self?.tunnelNotice = "请在系统设置中允许 ClashNext 网络扩展。"
            }
            tunnelNotice = nil
        } catch {
            tunnelNotice = "无法启用系统扩展：\(error.localizedDescription) 请将 ClashNext 移至“应用程序”，并检查系统设置。"
            return
        }
        #else
        // Keep the original in Keychain for future on-demand starts and preference resets.
        let tunnelFormat = profile.format.rawValue
        guard let keychain else { return }
        let keychainItem: TunnelProfileKeychain.Item
        do {
            let profileBytes = profile.bytes
            keychainItem = try await Task.detached(priority: .userInitiated) {
                try keychain.add(profileBytes)
            }.value
        } catch TunnelProfileKeychain.StorageError.missingEntitlement {
            vpnEntitlementRequired = true
            tunnelNotice = "此版本缺少系统 VPN 权限。可切换为“仅本地端口”检查连接。"
            return
        } catch {
            vpnEntitlementRequired = true
            tunnelNotice = "无法使用共享钥匙串，请检查系统 VPN 权限。"
            return
        }
        #endif

        await refreshTunnelPreferences()
        let manager: NETunnelProviderManager
        switch tunnelPreferences {
        case .empty, .unknown:
            manager = NETunnelProviderManager()
        case .installed(let existing):
            manager = existing
        case .multiple, .unavailable:
            #if os(macOS) && CN_MACOS_DIRECT
            tunnelNotice = "无法确定要使用的 ClashNext 配置。请检查系统 VPN 设置后重试。"
            #else
            _ = await Task.detached { keychain.removeUnreferenced(keychainItem) }.value
            vpnEntitlementRequired = true
            tunnelNotice = "无法确定要使用的 ClashNext 配置。请检查系统 VPN 设置与权限。"
            #endif
            return
        }

        #if !(os(macOS) && CN_MACOS_DIRECT)
        let previousRef = manager.protocolConfiguration?.passwordReference
        #endif
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = providerBundleID
        proto.serverAddress = "ClashNext UserspaceTunEngine"
        #if !(os(macOS) && CN_MACOS_DIRECT)
        proto.passwordReference = keychainItem.reference
        #endif
        var engineConfig: [String: Any] = ["format": tunnelFormat]
        engineConfig["profileID"] = profile.report.profile_id
        engineConfig["selectionSourceID"] = savedSelections.sourceID
        engineConfig[RuntimePreferences.sourceRoutesKey] = routes
        #if os(macOS) && CN_MACOS_DIRECT
        proto.providerConfiguration = engineConfig
        #else
        var providerConfig = engineConfig
        if let cnrbPath = profile.compiledCnrbPath {
            providerConfig["cnrbPath"] = cnrbPath
        }
        proto.providerConfiguration = providerConfig
        #endif
        proto.includeAllNetworks = false

        manager.protocolConfiguration = proto
        manager.localizedDescription = "ClashNext Signal Tunnel"
        #if os(macOS) && CN_MACOS_DIRECT
        let keepOnDemand = false
        #else
        let keepOnDemand = TunnelOnDemand.isEnabled(manager)
        #endif
        TunnelOnDemand.apply(keepOnDemand, to: manager)
        manager.isEnabled = true

        let saveError: String? = await withCheckedContinuation { continuation in
            manager.saveToPreferences { @Sendable error in
                continuation.resume(returning: error?.localizedDescription)
            }
        }
        if let saveError {
            #if !(os(macOS) && CN_MACOS_DIRECT)
            _ = await Task.detached { keychain.removeUnreferenced(keychainItem) }.value
            #endif
            await refreshTunnelPreferences()
            tunnelNotice = "无法保存 VPN 配置：\(saveError)"
            return
        }

        await refreshTunnelPreferences()
        guard installedSelectionSourceID == savedSelections.sourceID else {
            tunnelNotice = "无法确认系统隧道的订阅来源。"
            return
        }
        #if os(macOS) && CN_MACOS_DIRECT
        guard let session = installedTunnelManager?.connection as? NETunnelProviderSession else {
            tunnelNotice = "无法确认已保存的网络扩展配置。"
            return
        }
        #else
        guard let activeManager = installedTunnelManager,
              (keepOnDemand ? TunnelOnDemand.isEnabled(activeManager) : TunnelOnDemand.isClear(activeManager)),
              activeManager.protocolConfiguration?.passwordReference == keychainItem.reference else {
            tunnelNotice = "无法确认已保存的网络扩展配置。"
            return
        }
        if let previousRef, previousRef != keychainItem.reference {
            _ = await Task.detached { keychain.removeReplaced(reference: previousRef) }.value
        }
        #endif

        do {
            var options: [String: NSObject] = [:]
            if let nextConnectionMode { options["temporaryMode"] = nextConnectionMode.slug as NSString }
            #if os(macOS) && CN_MACOS_DIRECT
            if let saved = runtime.settings.fields.routingMode { options["expectedMode"] = saved as NSString }
            options["settingsRevision"] = runtime.settings.revision as NSString
            let parameters = TunnelParameters(fields: runtime.settings.fields)
            options["mtu"] = NSNumber(value: parameters.mtu)
            options["sniff"] = NSNumber(value: parameters.sniff)
            // The system extension runs outside the user Keychain context.
            options["CNProfileData"] = runtime.bytes as NSData
            options["selectionSourceID"] = savedSelections.sourceID as NSString
            options["CNSelections"] = savedSelections.payload as NSData?
            try session.startTunnel(options: options)
            #else
            try activeManager.connection.startVPNTunnel(options: options)
            #endif
            nextConnectionMode = nil
            updateTunnelStatus()
            tunnelNotice = "已请求启动系统 VPN，正在确认连接。"
        } catch {
            tunnelNotice = "无法启动系统 VPN：\(error.localizedDescription)"
        }
    }

    @discardableResult
    func stopSystemTunnel() async -> Bool {
        guard canStopSystemTunnel, let vpnStatus else { return false }
        let expected = TunnelObservation(phase: TunnelPhase(status: vpnStatus), connectedSince: tunnelConnectedDate)
        resetModeSession()
        savingOnDemand = true
        defer { savingOnDemand = false }
        do {
            _ = try await TunnelControl.shared.disconnect(expected: expected)
            await refreshTunnelPreferences()
            return true
        } catch TunnelControl.Failure.sessionChanged {
            await refreshTunnelPreferences()
            errorBanner = String(localized: TunnelControl.Failure.sessionChanged.localizedStringResource)
            return false
        } catch {
            await refreshTunnelPreferences()
            errorBanner = "无法确认已清除按需规则，未请求断开。请检查系统 VPN 配置。"
            return false
        }
    }

    private func sendTunnelIPC(_ object: [String: Any]) async -> Data? {
        guard let session = installedTunnelManager?.connection as? NETunnelProviderSession,
              vpnStatus == .connected,
              let requestData = try? JSONSerialization.data(withJSONObject: object) else {
            return nil
        }
        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(requestData) { @Sendable response in
                    continuation.resume(returning: response)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    // MARK: - Redacted Diagnostics Export

    func redactedDiagnosticsData() -> Data {
        #if os(macOS)
        let platform = "macOS"
        #else
        let platform = "iOS"
        #endif
        let version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.1.0"
        let bundle = RedactedDiagnosticsBundle(
            exported_unix_ms: UInt64(Date().timeIntervalSince1970 * 1000.0),
            platform: platform,
            app_version: version,
            profile_format: currentProfile?.format.shortBadge,
            profile_sha256: currentProfile?.report.profile_id,
            profile_counts: currentProfile?.report.counts,
            cnrb_compiled_rules: currentProfile?.compiledRuleCount,
            local_proxy_listening: isLocalRuntimeRunning,
            local_proxy_port: localProxyPort,
            system_vpn_status: systemTunnelStatus.diagnostic,
            system_vpn_entitlement_ready: !vpnEntitlementRequired,
            active_mode: activeMode?.upperLabel ?? "UNAVAILABLE",
            traffic: snapshot?.traffic,
            counts: snapshot?.counts,
            trace_origin: lastTrace?.origin,
            trace_action: lastTrace?.final_action,
            diff_targets_evaluated: lastProfileDiff?.evaluated_targets,
            diff_targets_changed: lastProfileDiff?.target_changes.count
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return (try? encoder.encode(bundle)) ?? Data("{}".utf8)
    }

    func redactedDiagnosticsString() -> String {
        String(data: redactedDiagnosticsData(), encoding: .utf8) ?? "{}"
    }
}
