import SwiftUI

/// DNS stays available without a profile or connection. The same editors are
/// also reachable from Network Enhancement, never from the isolated DNS lab.
@MainActor
struct DNSPage: View {
    let store: ClashNextStore
    var body: some View {
        NetworkPreferencesMenu(store: store, scope: .dns)
        DNSMatrix(store: store)
        DNSDiagnosticsPlane(store: store)
    }
}

struct NetworkOverview {
    let active: TakeoverSnapshotV2?
    let connected: Bool
    let saved: RuntimeSettings?
    let loaded: RuntimeSettings?

    private var missing: String { connected ? "未确认" : "未连接" }
    var takeover: String {
        switch active?.mode {
        case "tun": "TUN（系统 VPN）"
        case "system_proxy": "系统代理"
        case "local_port": "仅本地端口"
        default: missing
        }
    }
    var currentDNS: String { active?.dnsTitle ?? missing }
    var currentSniff: String { active.map { $0.sniff_enabled ? "开启" : "关闭" } ?? missing }
    var savedDNS: String {
        guard let saved else { return "读取失败" }
        let enabled = saved.enabled.map { $0 ? "开启" : "关闭" } ?? "开关跟随订阅"
        let mode = saved.mode.map { LiveDNSMode(rawValue: $0)?.title ?? "模式未确认" } ?? "模式跟随订阅"
        return enabled + " / " + mode
    }
    var savedSniff: String {
        guard let saved else { return "读取失败" }
        return saved.sniffEnabled.map { $0 ? "开启" : "关闭" } ?? "跟随配置（TUN 默认开启）"
    }
    var dnsPending: Bool {
        guard connected, let saved else { return false }
        if let loaded, loaded.enabled != saved.enabled || loaded.mode != saved.mode { return true }
        guard let active else { return false }
        if let enabled = saved.enabled, enabled != active.dns_enabled { return true }
        guard active.dns_enabled, let mode = active.dns_mode?.mode, let expected = saved.mode else { return false }
        return expected != mode.rawValue
    }
    var sniffPending: Bool {
        guard connected, let saved else { return false }
        if let loaded, loaded.sniffEnabled != saved.sniffEnabled { return true }
        guard let expected = saved.sniffEnabled, let active else { return false }
        return expected != active.sniff_enabled
    }
}

@MainActor
struct DNSModeReadout: View {
    let overview: NetworkOverview

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("当前 DNS：\(overview.currentDNS)").font(InstrumentType.text(.headline))
                .accessibilityIdentifier("dns-live-state")
            Text("已保存 / 下次启动：\(overview.savedDNS)\(overview.dnsPending ? " / 待重启" : "")")
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                .accessibilityIdentifier("dns-saved-state")
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}

@MainActor
struct NetworkPreferencesMenu: View {
    enum Scope { case preferences, dns, enhancement }
    let store: ClashNextStore
    var scope = Scope.preferences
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
            switch scope {
            case .dns:
                launch(.dns)
                DNSModeReadout(overview: store.networkOverview)
            case .enhancement:
                enhancement
            case .preferences:
                InstrumentActionRow {
                    group("普通功能")
                    launch(.routing)
                }
                Text("规则、全局或直连决定流量去向。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
                InstrumentRule()
                InstrumentActionRow {
                    group("网络增强")
                    launch(.takeover)
                    launch(.overrides)
                }
                Text("在网络增强中查看当前 DNS、嗅探和内核故障阻断。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
            }
        }
        .task { if scope != .preferences { await store.reloadSettings() } }
        .sheet(item: $open) { feature in
            switch feature {
            case .routing: settings(feature) { RuntimePreferencesPlane(store: store, scope: .routing) }
            case .takeover: settings(feature) { TakeoverSettingsPlane(store: store) }
            case .dns: settings(feature) { RuntimePreferencesPlane(store: store, scope: .dns) }
            case .overrides: settings(feature) { RuntimeOverridePlane(store: store) }
            }
        }
    }

    @ViewBuilder private var enhancement: some View {
        let overview = store.networkOverview
        InstrumentActionRow {
            launch(.takeover)
            launch(.overrides)
            launch(.dns)
        }
        InstrumentRule()
        Text("当前接管：\(overview.takeover)").font(InstrumentType.text(.headline))
            .accessibilityIdentifier("network-takeover-state")
        Text("已保存：\(store.takeoverMethod.setupTitle)").font(InstrumentType.text(.caption))
            .foregroundStyle(InstrumentSecondaryInk())
        DNSModeReadout(overview: overview)
        VStack(alignment: .leading, spacing: 4) {
            Text("当前嗅探：\(overview.currentSniff)").font(InstrumentType.text(.headline))
                .accessibilityIdentifier("network-sniff-state")
            Text("已保存 / 下次启动：\(overview.savedSniff)\(overview.sniffPending ? " / 待重启" : "")")
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
        }
        InstrumentRule()
        KernelBlockControls(store: store)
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

@MainActor
private struct KernelBlockControls: View {
    struct Review {
        let action: NetworkAction
        let revision: UUID
        let title: String
        let detail: String
    }

    let store: ClashNextStore
    @State private var review: Review?

    private var choice: Review? {
        guard let state = store.networkReading else { return nil }
        if state.kill_switch_tripped {
            return Review(action: .reset, revision: state.revision, title: "解除阻断并保持待命",
                          detail: "请先排除故障。解除后允许新连接，故障阻断继续待命，不会重新授权测速。")
        }
        if state.kill_switch {
            return Review(action: .disarm, revision: state.revision, title: "关闭故障阻断",
                          detail: "本次连接将不再因内核故障而阻断流量。")
        }
        return Review(action: .arm, revision: state.revision, title: "开启故障阻断",
                      detail: "仅为本次连接开启待命。内核触发阻断后会关闭已有连接，并拒绝新连接。")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(store.kernelBlockSummary).font(InstrumentType.text(.headline))
                .accessibilityIdentifier("network-block-state")
            if store.kernelBlock == .blocked { Text(KernelBlockState.warning) }
            Text(KernelBlockState.scope).font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                .fixedSize(horizontal: false, vertical: true)
            if let choice {
                Button(choice.title + "…") { review = choice }
                    .buttonStyle(InstrumentButtonStyle()).disabled(!store.canChangeNetwork)
                    .accessibilityIdentifier("network-" + choice.action.rawValue)
            } else {
                Text("连接并确认内核状态后可操作。")
                    .font(InstrumentType.text(.caption)).accessibilityIdentifier("network-block-unavailable")
            }
            if let feedback = store.blockFeedback { Text(feedback).font(InstrumentType.text(.callout)) }
        }
        .onChange(of: store.networkReading?.revision) { _, current in
            if review?.revision != current { review = nil }
        }
        .alert("确认\(review?.title ?? "")？", isPresented: Binding(
            get: { review != nil }, set: { if !$0 { review = nil } }
        ), presenting: review) { request in
            Button("取消", role: .cancel) {}
            Button(request.title) {
                Task { await store.changeNetwork(request.action, revision: request.revision) }
            }
        } message: { request in
            Text(request.detail + KernelBlockState.scope)
        }
    }
}
