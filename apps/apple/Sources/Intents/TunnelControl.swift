import Darwin
import Foundation
import NetworkExtension
import WidgetKit

/// Real system-tunnel phase as reported by NetworkExtension. Shared by the
/// app (App Intents) and the ClashNextWidgets extension; never synthesised.
enum TunnelPhase: String, Sendable, CaseIterable {
    /// No ClashNext VPN configuration is installed (or VPN access was not authorized).
    case notConfigured
    /// The configuration exists but is not the enabled VPN configuration.
    case disabled
    /// Preferences could not be read or more than one ClashNext configuration exists.
    case unavailable
    case invalid
    case disconnected
    case connecting
    case connected
    case reasserting
    case disconnecting

    init(status: NEVPNStatus) {
        switch status {
        case .connected: self = .connected
        case .connecting: self = .connecting
        case .reasserting: self = .reasserting
        case .disconnecting: self = .disconnecting
        case .disconnected: self = .disconnected
        case .invalid: self = .invalid
        @unknown default: self = .invalid
        }
    }

    var title: String {
        switch self {
        case .notConfigured: "未授权"
        case .disabled: "未启用"
        case .unavailable: "状态不可用"
        case .invalid: "配置无效"
        case .disconnected: "未连接"
        case .connecting: "正在连接"
        case .connected: "已连接"
        case .reasserting: "正在重连"
        case .disconnecting: "正在断开"
        }
    }

    /// The tunnel is up or on its way up; toggling means "disconnect".
    var isActive: Bool {
        self == .connected || self == .connecting || self == .reasserting
    }
}

enum TunnelAction: Sendable {
    case connect, disconnect

    func matches(_ phase: TunnelPhase) -> Bool {
        switch self {
        case .connect: phase.isActive
        case .disconnect: phase == .disconnecting || phase == .disconnected
        }
    }
}

enum TunnelOnDemand {
    static func isClear(_ manager: NETunnelProviderManager) -> Bool {
        !manager.isOnDemandEnabled && (manager.onDemandRules ?? []).isEmpty
    }

    static func isEnabled(_ manager: NETunnelProviderManager) -> Bool {
        guard manager.isEnabled, manager.isOnDemandEnabled,
              let rules = manager.onDemandRules, rules.count == 1,
              let rule = rules.first as? NEOnDemandRuleConnect else { return false }
        return rule.interfaceTypeMatch == .any && rule.ssidMatch == nil && rule.dnsSearchDomainMatch == nil
            && rule.dnsServerAddressMatch == nil && rule.probeURL == nil
    }

    static func apply(_ enabled: Bool, to manager: NETunnelProviderManager) {
        if enabled {
            let rule = NEOnDemandRuleConnect()
            rule.interfaceTypeMatch = .any
            manager.onDemandRules = [rule]
        } else {
            manager.onDemandRules = nil
        }
        manager.isOnDemandEnabled = enabled
    }
}

// Reviewers share a lock; system launchers need exclusive access just for start.
// The app group contains no configuration bytes or persistent busy flag.
final class ProfileLaunchLease {
    private let descriptor: Int32

    init?(reviewing: Bool) {
        let group = Bundle.main.object(forInfoDictionaryKey: "CNAppGroup") as? String
            ?? "group.zone.routeforge.clashnext"
        guard let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else { return nil }
        let path = dir.appendingPathComponent("profile-launch.lock").path
        let flags = O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (reviewing ? O_SHLOCK : O_EXLOCK)
        let fd = Darwin.open(path, flags, mode_t(0o600))
        guard fd >= 0 else { return nil }
        descriptor = fd
    }

    deinit { _ = Darwin.close(descriptor) }
}

struct TunnelObservation: Sendable, Equatable {
    let phase: TunnelPhase
    var connectedSince: Date? = nil

    // A rendered button may outlive this connection. Preserve subsecond precision
    // across App Intents, independently of the optional traffic sample.
    var disconnectID: String? {
        guard phase.isActive, let start = connectedSince?.timeIntervalSinceReferenceDate,
              start.isFinite else { return nil }
        return "\(phase.rawValue):\(start.bitPattern)"
    }

    var controlStatus: String {
        if phase.isActive && disconnectID == nil { return "请在应用中确认" }
        switch phase {
        case .notConfigured, .disabled, .invalid: return "\(phase.title)，打开 App"
        default: return phase.title
        }
    }

    enum WidgetAction: Equatable {
        case connect, disconnect(String)
    }

    var widgetAction: WidgetAction? {
        if phase == .disconnected { return .connect }
        guard let disconnectID else { return nil }
        return .disconnect(disconnectID)
    }

    func validateDisconnect(_ current: TunnelObservation, displayedID: String? = nil) throws {
        if let displayedID, displayedID != disconnectID { throw TunnelControl.Failure.sessionChanged }
        // An explicit shortcut can disarm dormant rules, but must never stop
        // a connection that started while the preferences were being saved.
        if TunnelAction.disconnect.matches(phase), TunnelAction.disconnect.matches(current.phase) { return }
        guard self == current, phase.isActive, phase != .connected || connectedSince != nil else {
            throw TunnelControl.Failure.sessionChanged
        }
    }
}

extension TunnelObservation {
    init(connection: NEVPNConnection) {
        let phase = TunnelPhase(status: connection.status)
        self.init(phase: phase, connectedSince: phase.isActive ? connection.connectedDate : nil)
    }
}

struct TunnelEntry: TimelineEntry, Sendable {
    let date: Date
    /// Only the redacted gallery placeholder has no observation.
    let observation: TunnelObservation?
    var phase: TunnelPhase? { observation?.phase }
    let readout: TunnelReadout?

    // Keep action identity tied to NetworkExtension, not to the changing sample.
    var isKernelBlocked: Bool { readout?.kernelBlock == .blocked }
    var statusTitle: String? { isKernelBlocked ? "内核已阻断" : phase?.title }
    var shortcutStatus: String {
        isKernelBlocked ? KernelBlockState.warning : (phase ?? .unavailable).title
    }

    init(date: Date, observation: TunnelObservation?) {
        self.date = date
        self.observation = observation
        readout = nil
    }

    init(date: Date, before: TunnelObservation, after: TunnelObservation, sample: TunnelReadout?) {
        self.date = date
        observation = after
        guard before.phase == .connected, after.phase == .connected,
              let start = before.connectedSince, start == after.connectedSince,
              let sample, sample.isFresh(at: date, connectedSince: start) else {
            readout = nil
            return
        }
        readout = sample
    }

    // WidgetKit renders static entries and recommends at least five minutes
    // between them. Retire the timestamped sample without another provider
    // request or a prediction that the tunnel will disconnect.
    var timeline: Timeline<Self> {
        let transitional = phase == .connecting || phase == .disconnecting || phase == .reasserting
        let next = date.addingTimeInterval(transitional ? 15 : 15 * 60)
        var entries = [self]
        if readout != nil {
            entries.append(Self(date: date.addingTimeInterval(5 * 60), observation: observation))
        }
        return Timeline(entries: entries, policy: .after(next))
    }
}

/// Only the app installs a configuration. All disconnect surfaces disarm it first.
actor TunnelControl {
    static let shared = TunnelControl()

    enum Failure: Error, Equatable, CustomLocalizedStringResourceConvertible {
        case notConfigured
        case notEnabled
        case invalidConfiguration
        case multipleConfigurations
        case directRequiresApp
        case reviewRequired
        case routes(TunnelRoutes.Failure)
        case routesUnavailable
        case preferences(String)
        case start(String)
        case unconfirmed(TunnelPhase)
        case sessionChanged

        /// The fix is in the app (VPN authorization / configuration), so callers must open it.
        var requiresApp: Bool {
            switch self {
            case .notConfigured, .notEnabled, .invalidConfiguration, .multipleConfigurations, .directRequiresApp,
                 .reviewRequired, .routes, .routesUnavailable:
                true
            case .preferences, .start, .unconfirmed, .sessionChanged:
                false
            }
        }

        var localizedStringResource: LocalizedStringResource {
            switch self {
            case .notConfigured:
                "尚未安装或授权 ClashNext VPN 配置。请打开 ClashNext 连接一次以完成授权。"
            case .notEnabled:
                "ClashNext VPN 配置未启用。请打开 ClashNext 重新连接。"
            case .invalidConfiguration:
                "ClashNext VPN 配置无效。请打开 ClashNext 重新连接。"
            case .multipleConfigurations:
                "存在多个 ClashNext VPN 配置。请打开 ClashNext 检查 VPN 设置。"
            case .reviewRequired:
                "请打开 ClashNext 确认当前配置后再连接。"
            case .routes(let failure):
                "\(failure.message)"
            case .routesUnavailable:
                "无法核对已安装的 VPN 路由设置，请打开 ClashNext 检查本机覆写并重新连接。"
            case .directRequiresApp:
                "Direct 版需要在 ClashNext 中启动系统扩展。请打开 ClashNext 连接。"
            case .preferences(let message):
                "VPN 配置操作失败：\(message)"
            case .start(let message):
                "无法启动系统隧道：\(message)"
            case .sessionChanged:
                "连接状态已变化或无法核实，未断开当前连接。请重新确认。"
            case .unconfirmed(let phase):
                "系统尚未确认切换，当前状态：\(phase.title)。请稍后查看连接状态。"
            }
        }
    }

    private struct LoadedManagers: @unchecked Sendable {
        let values: [NETunnelProviderManager]
    }

    /// Provider bundle identifier of the ClashNext packet tunnel. Direct Edition
    /// and the widget extension declare it in Info.plist; the store app derives it.
    nonisolated static func providerBundleIdentifier(in bundle: Bundle = .main) -> String? {
        if let explicit = bundle.object(forInfoDictionaryKey: "CNProviderBundleIdentifier") as? String,
           !explicit.isEmpty {
            return explicit
        }
        return bundle.bundleIdentifier.map { $0 + ".tunnel" }
    }

    /// Ask every system surface (widgets, Control Center controls) to re-read the real state.
    nonisolated static func reloadSurfaces() {
        WidgetCenter.shared.reloadAllTimelines()
        #if os(iOS)
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadAllControls()
        }
        #endif
    }

    func phase() async -> TunnelPhase {
        await observation().phase
    }

    func observation() async -> TunnelObservation {
        do {
            guard let manager = try await installedManager() else { return TunnelObservation(phase: .notConfigured) }
            let current = TunnelObservation(connection: manager.connection)
            if !manager.isEnabled && !current.phase.isActive { return TunnelObservation(phase: .disabled) }
            return current
        } catch {
            return TunnelObservation(phase: .unavailable)
        }
    }

    private func providerMessage(_ payload: [String: String]) async -> Data? {
        guard !Task.isCancelled, let manager = try? await installedManager(), manager.isEnabled,
              let session = manager.connection as? NETunnelProviderSession, session.status == .connected,
              let message = try? JSONEncoder().encode(payload) else { return nil }
        let response: Data? = await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(message) { @Sendable reply in continuation.resume(returning: reply) }
            } catch { continuation.resume(returning: nil) }
        }
        guard !Task.isCancelled, session.status == .connected else { return nil }
        return response
    }

    func widgetEntry() async -> TunnelEntry {
        let before = await observation()
        guard before.phase == .connected, before.connectedSince != nil else {
            return TunnelEntry(date: .now, observation: before)
        }
        let response = await providerMessage(["op": "quick_readout"])
        let sample = response.flatMap { try? JSONDecoder().decode(TunnelReadout.self, from: $0) }
        // Even a failed IPC may mean the system changed phase during the request.
        let after = await observation()
        return TunnelEntry(date: .now, before: before, after: after, sample: sample)
    }

    func selectPolicy(group: String, member: String) async throws {
        try Task.checkCancellation()
        guard let response = await providerMessage(["op": "shortcut_policy", "group": group, "member": member]),
              let reply = try? JSONDecoder().decode([String: Bool].self, from: response), reply["confirmed"] == true else {
            throw Failure.preferences("未确认切换。请检查系统隧道、手选组和成员名称。")
        }
        Self.reloadSurfaces()
    }

    private func checkRoutes(_ manager: NETunnelProviderManager) throws {
        let proto = manager.protocolConfiguration as? NETunnelProviderProtocol
        do {
            let preferences = RuntimePreferences(file: try RuntimePreferences.appFile(requireGroup: true))
            try preferences.checkInstalledRoutes(proto?.providerConfiguration)
        } catch let failure as TunnelRoutes.Failure {
            throw Failure.routes(failure)
        } catch {
            throw Failure.routesUnavailable
        }
    }

    /// Only the explicit toggle shortcut chooses its direction at execution time.
    func performShortcut(_ request: TunnelAction?, displayedID: String? = nil) async throws -> TunnelPhase {
        try Task.checkCancellation()
        let manager = try await requireManager()
        try Task.checkCancellation()
        let expected = TunnelObservation(connection: manager.connection)
        let current = expected.phase
        guard current != .invalid else { throw Failure.invalidConfiguration }
        let action = request ?? (current.isActive ? .disconnect : .connect)
        let observed: TunnelPhase
        switch action {
        case .connect:
            guard current != .disconnecting else { throw Failure.unconfirmed(current) }
            observed = try connect(manager)
        case .disconnect:
            observed = try await disconnect(manager, expected: expected, displayedID: displayedID)
        }
        // NetworkExtension may still expose the pre-request status on the original connection.
        if action.matches(observed) { return observed }
        let refreshed = await phase()
        guard action.matches(refreshed) else { throw Failure.unconfirmed(refreshed) }
        return refreshed
    }

    private func connect(_ manager: NETunnelProviderManager) throws -> TunnelPhase {
        let current = TunnelPhase(status: manager.connection.status)
        if current.isActive { return current }
        if current == .invalid { throw Failure.invalidConfiguration }
        guard manager.isEnabled else { throw Failure.notEnabled }
        #if os(macOS) && CN_MACOS_DIRECT
        // The system extension needs the profile bytes handed over by the app.
        throw Failure.directRequiresApp
        #else
        guard current == .disconnected, manager.protocolConfiguration?.passwordReference != nil,
              let lease = ProfileLaunchLease(reviewing: false) else { throw Failure.reviewRequired }
        try checkRoutes(manager)
        try Task.checkCancellation()
        do {
            try withExtendedLifetime(lease) { try manager.connection.startVPNTunnel() }
        } catch {
            throw Failure.start(error.localizedDescription)
        }
        return TunnelPhase(status: manager.connection.status)
        #endif
    }

    private func saveOnDemand(_ enabled: Bool, manager: NETunnelProviderManager) async throws -> NETunnelProviderManager {
        TunnelOnDemand.apply(enabled, to: manager)
        let failure: String? = await withCheckedContinuation { continuation in
            manager.saveToPreferences { @Sendable error in
                continuation.resume(returning: error?.localizedDescription)
            }
        }
        if let failure { throw Failure.preferences(failure) }
        let saved = try await requireManager()
        guard enabled ? TunnelOnDemand.isEnabled(saved) : TunnelOnDemand.isClear(saved) else {
            throw Failure.preferences("无法确认系统按需规则。")
        }
        return saved
    }

    func setOnDemand(_ enabled: Bool) async throws {
        let manager = try await requireManager()
        if enabled {
            #if os(macOS) && CN_MACOS_DIRECT
            throw Failure.directRequiresApp
            #else
            guard manager.isEnabled, manager.protocolConfiguration?.passwordReference != nil else {
                throw Failure.invalidConfiguration
            }
            try checkRoutes(manager)
            #endif
        } else if TunnelOnDemand.isClear(manager) { return }
        _ = try await saveOnDemand(enabled, manager: manager)
    }

    func disconnect(expected: TunnelObservation) async throws -> TunnelPhase {
        guard let manager = try await installedManager() else { throw Failure.sessionChanged }
        return try await disconnect(manager, expected: expected)
    }

    private func disconnect(_ installed: NETunnelProviderManager, expected: TunnelObservation,
                            displayedID: String? = nil) async throws -> TunnelPhase {
        var manager = installed
        try Task.checkCancellation()
        if !TunnelOnDemand.isClear(manager) {
            try expected.validateDisconnect(.init(connection: manager.connection), displayedID: displayedID)
            manager = try await saveOnDemand(false, manager: manager)
            try Task.checkCancellation()
        }
        let connection = manager.connection
        let current = TunnelObservation(connection: connection)
        try expected.validateDisconnect(current, displayedID: displayedID)
        guard current.phase.isActive else { return current.phase }
        connection.stopVPNTunnel()
        return TunnelPhase(status: connection.status)
    }

    private func requireManager() async throws -> NETunnelProviderManager {
        guard let manager = try await installedManager() else { throw Failure.notConfigured }
        return manager
    }

    private func installedManager() async throws -> NETunnelProviderManager? {
        guard let providerID = Self.providerBundleIdentifier() else { throw Failure.notConfigured }
        let loaded: Result<LoadedManagers, Failure> = await withCheckedContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { @Sendable managers, error in
                if let error {
                    continuation.resume(returning: .failure(.preferences(error.localizedDescription)))
                } else {
                    continuation.resume(returning: .success(LoadedManagers(values: managers ?? [])))
                }
            }
        }
        let matches = try loaded.get().values.filter {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID
        }
        switch matches.count {
        case 0: return nil
        case 1: return matches[0]
        default: throw Failure.multipleConfigurations
        }
    }
}
