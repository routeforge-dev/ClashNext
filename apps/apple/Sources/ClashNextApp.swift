import SwiftUI

@main
@MainActor
struct ClashNextApp: App {
    @State private var store = ClashNextStore()
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("client.appearance") private var appearance = ClientAppearance.system

    #if os(macOS)
    @AppStorage("client.menuRate") private var menuRate = false

    private var menuStatus: String {
        let selected = "ClashNext / \(store.takeoverMethod.title) / \(store.connectionPhase.label)"
        // A shortcut can bring up the VPN independently of the selected local listener.
        if store.takeoverMethod != .tun, let status = store.vpnStatus {
            let tunnel = TunnelPhase(status: status)
            if tunnel.isActive || tunnel == .disconnecting {
                return "\(selected) / 系统 VPN / \(tunnel.title)"
            }
        }
        return selected
    }
    #endif

    var body: some Scene {
        WindowGroup("ClashNext", id: "main") {
            ClashNextRootView(store: store)
                .font(InstrumentType.text(.body))
                .tint(.primary)
                .preferredColorScheme(appearance.scheme)
        }
        #if os(macOS)
        .defaultSize(width: 1440, height: 990)
        #endif
        // Aggregate all windows so an inactive secondary scene cannot cancel the foreground sync.
        .onChange(of: scenePhase, initial: true) { _, phase in
            store.subscriptions.setActive(phase == .active)
        }

        #if os(macOS)
        MenuBarExtra {
            MacRouteStatusMenu(store: store)
                .font(InstrumentType.text(.body))
                .transformEnvironment(\.colorScheme) { scheme in
                    // MenuBarExtra is a separate presentation. Apply an explicit
                    // override to its controls too, or inherit the system theme.
                    if let explicitScheme = appearance.scheme { scheme = explicitScheme }
                }
                .tint(.primary)
        } label: {
            let rate = menuRate ? store.snapshot.map { InstrumentFormat.rate($0.traffic.down_bps) } ?? "未采样" : ""
            let status = menuStatus
            Image("RouteStatus")
                .renderingMode(.template)
                .accessibilityLabel(menuRate ? "\(status) / 下载 \(rate)" : status)
                .accessibilityIdentifier("clashnext-status-item")
            if menuRate { Text(rate).instrumentReading(.body).accessibilityHidden(true) }
        }
        .menuBarExtraStyle(.window)
        #endif
    }
}
