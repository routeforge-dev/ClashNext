import SwiftUI

/// The DNS page remains available without a profile, live statistics or a VPN session.
@MainActor
struct DNSPage: View {
    let store: ClashNextStore
    @State private var open: Feature?
    @Environment(\.colorScheme) private var scheme

    private enum Feature: String, Identifiable {
        case routing, takeover, dns, overrides, lab
        var id: String { rawValue }
        var title: String {
            switch self {
            case .routing: "路由模式"
            case .takeover: "接管方式"
            case .dns: "增强 DNS"
            case .overrides: "嗅探与隧道"
            case .lab: "测试与抓包"
            }
        }
        var heading: String {
            switch self {
            case .routing: "ROUTING"
            case .takeover: "NETWORK TAKEOVER"
            case .dns: "ENHANCED DNS"
            case .overrides: "LOCAL OVERRIDES"
            case .lab: "DNS TEST"
            }
        }
    }

    var body: some View {
        InstrumentPlane {
            InstrumentActionRow {
                launch(.lab)
                Text("本地隔离自测，无需连接。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
            }
            InstrumentRule()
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
                launch(.dns)
                launch(.overrides)
            }
            Text("系统 VPN 决定接管范围。Fake-IP 与 Redir-Host 决定 DNS 如何返回地址。")
                .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
        }
        .sheet(item: $open) { feature in
            switch feature {
            case .lab: DNSLabSheet()
            case .routing: settings(feature) { RuntimePreferencesPlane(store: store, scope: .routing) }
            case .takeover: settings(feature) { TakeoverSettingsPlane(store: store) }
            case .dns: settings(feature) { RuntimePreferencesPlane(store: store, scope: .dns) }
            case .overrides: settings(feature) { RuntimeOverridePlane(store: store) }
            }
        }
        DNSMatrix(store: store)
        DNSDiagnosticsPlane(store: store)
    }

    private func group(_ title: String) -> some View {
        Text(title).font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
    }

    private func launch(_ feature: Feature) -> some View {
        Button(feature.title) { open = feature }
            .buttonStyle(InstrumentButtonStyle(treatment: feature == .lab ? .primary : .secondary))
            .accessibilityIdentifier("dns-open-\(feature.id)")
    }

    private func settings<Content: View>(_ feature: Feature, @ViewBuilder content: () -> Content) -> some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: feature.heading, section: .settings, title: feature.title)
                Spacer()
                Button("完成") { open = nil }
                    .buttonStyle(InstrumentButtonStyle()).keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("dns-settings-close")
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
