import AppIntents
import Foundation
#if targetEnvironment(simulator)
import OSLog
#endif

// Compiled into the app targets and the ClashNextWidgets extension
// (CN_WIDGET_EXTENSION). In the app, a state only the app can fix
// (VPN not installed/authorized/enabled) asks the system to continue in the
// foreground; it never creates or authorizes a VPN configuration itself.

#if CN_WIDGET_EXTENSION
protocol TunnelControlIntent: AppIntent {}
#else
protocol TunnelControlIntent: ForegroundContinuableIntent {}
#endif

extension TunnelControlIntent {
    func actionStatus(_ action: TunnelAction?) async throws -> String {
        let phase = try await runTunnelAction(action)
        guard phase == .connected else { return phase.title }
        return await TunnelControl.shared.widgetEntry().shortcutStatus
    }

    func runTunnelAction(_ action: TunnelAction?, displayedID: String? = nil) async throws -> TunnelPhase {
        defer { TunnelControl.reloadSurfaces() }
        do {
            return try await TunnelControl.shared.performShortcut(action, displayedID: displayedID)
        } catch let failure as TunnelControl.Failure where failure.requiresApp {
            #if targetEnvironment(simulator)
            if #available(iOS 18.0, *), self is SetConnectionIntent, action == .connect, failure == .notConfigured {
                Logger(subsystem: "io.routeforge.clashnext.controls", category: "intent").notice("Control Center refused unconfigured VPN start")
            }
            #endif
            #if CN_WIDGET_EXTENSION
            throw failure
            #else
            throw needsToContinueInForegroundError(IntentDialog(failure.localizedStringResource))
            #endif
        }
    }
}

struct ConnectIntent: TunnelControlIntent {
    static let title: LocalizedStringResource = "连接 ClashNext"
    static let description = IntentDescription("使用已授权的 ClashNext VPN 配置启动系统隧道。")

    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let status = try await actionStatus(.connect)
        return .result(value: status, dialog: "ClashNext \(status)")
    }
}

struct DisconnectIntent: TunnelControlIntent {
    static let title: LocalizedStringResource = "断开 ClashNext"
    static let description = IntentDescription("停止 ClashNext 系统隧道。")

    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let phase = try await runTunnelAction(.disconnect)
        return .result(value: phase.title, dialog: "ClashNext \(phase.title)")
    }
}

/// Unlike the user-invoked shortcut, this button refers to a specific timeline entry.
struct WidgetDisconnectIntent: TunnelControlIntent {
    static let title: LocalizedStringResource = "断开小组件中显示的连接"
    static let isDiscoverable = false

    @Parameter(title: "连接标记") var displayedID: String

    init() {}
    init(displayedID: String) { self.displayedID = displayedID }

    func perform() async throws -> some IntentResult {
        _ = try await runTunnelAction(.disconnect, displayedID: displayedID)
        return .result()
    }
}

struct ToggleConnectionIntent: TunnelControlIntent {
    static let title: LocalizedStringResource = "切换 ClashNext 连接"
    static let description = IntentDescription("已连接时断开，未连接时连接 ClashNext 系统隧道。")

    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let status = try await actionStatus(nil)
        return .result(value: status, dialog: "ClashNext \(status)")
    }
}

struct ConnectionStatusIntent: AppIntent {
    static let title: LocalizedStringResource = "ClashNext 连接状态"
    static let description = IntentDescription("返回 ClashNext 系统隧道的当前状态，例如已连接、未连接或正在连接。")

    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let status = await TunnelControl.shared.widgetEntry().shortcutStatus
        return .result(value: status, dialog: "ClashNext \(status)")
    }
}

/// Backs the iOS 18 Control Center toggle; the system sets `value` to the requested state.
@available(iOS 18.0, macOS 15.0, *)
struct SetConnectionIntent: SetValueIntent, TunnelControlIntent {
    static let title: LocalizedStringResource = "设置 ClashNext 连接"
    static let isDiscoverable = false

    @Parameter(title: "已连接")
    var value: Bool

    @Parameter(title: "连接标记", default: "") var displayedID: String

    init() {}
    init(observation: TunnelObservation) { displayedID = observation.disconnectID ?? "" }

    func perform() async throws -> some IntentResult {
        _ = try await runTunnelAction(value ? .connect : .disconnect, displayedID: displayedID)
        return .result()
    }
}
