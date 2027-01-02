import SwiftUI

/// DNS stays available without a profile or connection. Takeover and general
/// network policy belong to settings; tests and packet capture have own pages.
@MainActor
struct DNSPage: View {
    let store: ClashNextStore
    var body: some View {
        NetworkPreferencesMenu(store: store, dnsOnly: true)
        DNSMatrix(store: store)
        DNSDiagnosticsPlane(store: store)
    }
}

@MainActor
struct NetworkPreferencesMenu: View {
    let store: ClashNextStore
    var dnsOnly = false
    @State private var open: Feature?
    @Environment(\.colorScheme) private var scheme

    private enum Feature: String, Identifiable {
        case routing, takeover, dns, overrides
        var id: String { rawValue }
        var title: String {
            switch self {
            case .routing: "路由模式"
            case .takeover: "接管方式"
            case .dns: "增强 DNS"
            case .overrides: "端口、嗅探与隧道"
            }
        }
        var heading: String {
            switch self {
            case .routing: "ROUTING"
            case .takeover: "NETWORK TAKEOVER"
            case .dns: "ENHANCED DNS"
            case .overrides: "LOCAL OVERRIDES"
            }
        }
    }

    var body: some View {
        InstrumentPlane {
            if dnsOnly {
                launch(.dns)
                Text("Fake-IP 与 Redir-Host 决定 DNS 如何返回地址。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
            } else {
                InstrumentActionRow {
                    group("普通功能")
                    launch(.routing)
                }
                Text("规则、全局或直连决定流量去向。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
                InstrumentRule()
                InstrumentActionRow {
                    group("增强功能")
                    launch(.takeover)
                    launch(.overrides)
                }
                Text("系统 VPN 决定接管范围。解析模式和上游服务器请在 DNS 页面设置。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
            }
        }
        .sheet(item: $open) { feature in
            switch feature {
            case .routing: settings(feature) { RuntimePreferencesPlane(store: store, scope: .routing) }
            case .takeover: settings(feature) { TakeoverSettingsPlane(store: store) }
            case .dns: settings(feature) { RuntimePreferencesPlane(store: store, scope: .dns) }
            case .overrides: settings(feature) { RuntimeOverridePlane(store: store) }
            }
        }
    }

    private func group(_ title: String) -> some View {
        Text(title).font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
    }

    private func launch(_ feature: Feature) -> some View {
        Button(feature.title) { open = feature }
            .buttonStyle(InstrumentButtonStyle())
            .accessibilityIdentifier("network-open-\(feature.id)")
    }

    private func settings<Content: View>(_ feature: Feature, @ViewBuilder content: () -> Content) -> some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: feature.heading, section: .settings, title: feature.title)
                Spacer()
                Button("完成") { open = nil }
                    .buttonStyle(InstrumentButtonStyle()).keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("network-settings-close")
            }
            ScrollView { content() }
            .scrollDismissesKeyboard(.interactively)
        }
        .padding(18)
        .font(InstrumentType.text(.body))
        .foregroundStyle(palette.inkPrimary).background(palette.canvas)
        #if os(macOS)
        .frame(width: 560, height: 520)
        #endif
    }
}
