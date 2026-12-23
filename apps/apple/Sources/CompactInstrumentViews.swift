import SwiftUI

#if os(iOS)
@MainActor
struct CompactPhoneInstrumentView: View {
    @Bindable var store: ClashNextStore
    let onOpenProfile: () -> Void
    let onOpenDiffFile: () -> Void
    let onExportDiagnostics: () -> Void

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private struct Destination {
        let tab: String
        let eyebrow: String
        let title: String
        let symbol: String
    }

    private static let destinations = [
        Destination(tab: "首页", eyebrow: "OVERVIEW", title: "运行总览", symbol: "house"),
        Destination(tab: "策略", eyebrow: "POLICIES", title: "策略", symbol: "slider.horizontal.3"),
        Destination(tab: "请求", eyebrow: "REQUESTS", title: "请求与实时连接", symbol: "point.3.connected.trianglepath.dotted"),
        Destination(tab: "配置", eyebrow: "PROFILES", title: "配置", symbol: "doc.on.doc"),
        Destination(tab: "更多", eyebrow: "TOOLS", title: "工具", symbol: "ellipsis")
    ]

    var body: some View {
        VStack(spacing: 0) {
            TopSignalHeaderView(store: store)
            TabView(selection: $store.selectedCompactTab) {
                page(0) {
                    SessionDistribution(counts: store.snapshot?.counts)
                    CoreStatusCard(store: store, inlineMode: true)
                    StatusBannersView(store: store)
                    PendingDiffBannerView(store: store)
                    homeShortcuts
                    ThroughputCard(store: store)
                    TakeoverControlPlaneView(store: store)
                    RuntimeSummaryCard(store: store)
                    Button { store.selectedCompactTab = 3 } label: {
                        Label(store.currentProfile?.sourceName ?? "配置来源", systemImage: "folder")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                }
                page(1) {
                    InstrumentPlane {
                        InstrumentHeading(eyebrow: "ROUTING MODE", title: "路由模式")
                        RoutingModeSelectorStrip(store: store)
                    }
                    PolicyGroupsPlaneView(store: store)
                }
                page(2) {
                    LiveConnectionsPlaneView(store: store)
                }
                page(3) {
                    Button { store.selectedCompactTab = 4 } label: {
                        Label("工具与设置", systemImage: "wrench.and.screwdriver")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityIdentifier("更多")
                    StatusBannersView(store: store)
                    PendingDiffBannerView(store: store)
                    ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
                    ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
                }
                page(4) {
                    Button { store.selectedCompactTab = 3 } label: {
                        Label("返回配置", systemImage: "chevron.left")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    RouteTracePlaneView(store: store)
                    DNSDiagnosticsPlane(store: store)
                    StatusBannersView(store: store)
                    #if CN_NATIVE_SCRIPTS
                    ClientSettingsView(store: store, isScriptSettingsSelected: { store.selectedCompactTab == 4 })
                    #else
                    ClientSettingsView(store: store)
                    #endif
                    DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics)
                }
            }
            .toolbar(.hidden, for: .tabBar)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { tabBar }
    }

    private var homeShortcuts: some View {
        let profile = store.currentProfile?.report.counts
        let live = store.snapshot
        let columns = Array(repeating: GridItem(.flexible()), count: dynamicTypeSize.isAccessibilitySize ? 1 : 2)
        return LazyVGrid(columns: columns, spacing: 8) {
            shortcut("策略组", live?.orderedGroups.count ?? profile?.groups, tab: 1)
            shortcut("活跃连接", live?.counts.active_connections, tab: 2)
            shortcut("规则", live.map { Int($0.rule_count) } ?? profile?.rules, tab: 3)
            shortcut("今日 DNS", nil, tab: nil)
            shortcut("节点", profile?.nodes, tab: 3)
            shortcut("订阅", store.subscriptions.sources.count, tab: 3)
        }
    }

    private func shortcut(_ name: String, _ count: Int?, tab: Int?) -> some View {
        Button {
            if let tab { store.selectedCompactTab = tab }
        } label: {
            Text(verbatim: "\(name) / \(count.map { String($0) } ?? "未采样")")
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(InstrumentButtonStyle())
        .disabled(tab == nil)
        .accessibilityIdentifier("home-\(name)")
    }

    private var tabBar: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        return VStack(spacing: 0) {
            InstrumentRule()
            if dynamicTypeSize.isAccessibilitySize {
                ScrollView(.horizontal) {
                    HStack(spacing: 4) {
                        ForEach(0..<4, id: \.self) { tab($0, expands: false) }
                    }
                    .padding(6)
                }
            } else {
                HStack(spacing: 4) {
                    ForEach(0..<4, id: \.self) { tab($0, expands: true) }
                }
                .padding(6)
                .frame(maxWidth: InstrumentLayout.readingWidth)
            }
        }
        .frame(maxWidth: .infinity)
        .background(palette.plane.ignoresSafeArea(edges: .bottom))
    }

    private func tab(_ index: Int, expands: Bool) -> some View {
        let destination = Self.destinations[index]
        let selected = store.selectedCompactTab == index || (index == 3 && store.selectedCompactTab == 4)
        return Button {
            store.selectedCompactTab = index
        } label: {
            VStack(spacing: 4) {
                Image(systemName: destination.symbol).imageScale(.small)
                Text(destination.tab)
                    .font(.caption.weight(selected ? .bold : .medium))
            }
            .frame(minWidth: 44, maxWidth: expands ? .infinity : nil)
        }
        .buttonStyle(InstrumentButtonStyle(treatment: .navigation, selected: selected, horizontalPadding: 4))
        .accessibilityLabel(destination.tab)
        .accessibilityIdentifier(destination.tab)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func page<Content: View>(_ index: Int, @ViewBuilder content: () -> Content) -> some View {
        let destination = Self.destinations[index]
        return NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if index != 0 {
                        InstrumentHeading(eyebrow: destination.eyebrow, title: destination.title, page: true)
                    }
                    content()
                }
                .frame(maxWidth: index == 0 || index == 2 ? 1050 : InstrumentLayout.readingWidth, alignment: .leading)
                .padding(.horizontal, 16)
                .padding(.vertical, 18)
                .frame(maxWidth: .infinity)
            }
            .scrollDismissesKeyboard(.interactively)
            .toolbar(.hidden, for: .navigationBar, .tabBar)
        }
        .tabItem { Label(destination.tab, systemImage: destination.symbol) }
        .tag(index)
    }
}

private struct SessionDistribution: View {
    let counts: CountsSnapshotV2?
    @Environment(\.colorScheme) private var scheme

    private var values: [UInt64] {
        guard let counts else { return [] }
        let values = [counts.direct_connections, counts.proxied_connections, counts.rejected_connections]
        var total: UInt64 = 0
        for value in values {
            guard value <= UInt64.max - total else { return [] }
            total += value
        }
        return total > 0 ? values : []
    }

    var body: some View {
        let samples = values
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let colors = [palette.directSeries, palette.proxySeries, palette.rejectSeries]
        let names = ["直连", "代理", "拒绝"]
        let total = samples.reduce(0, +)
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 16) {
                Text("便携\n终端").font(.largeTitle.weight(.black))
                    .accessibilityLabel("便携终端").accessibilityAddTraits(.isHeader)
                if total > 0 {
                    ZStack {
                        ForEach(samples.indices, id: \.self) { i in
                            let start = samples.prefix(i).reduce(0, +)
                            Circle().trim(from: CGFloat(start) / CGFloat(total),
                                          to: CGFloat(start + samples[i]) / CGFloat(total))
                                .stroke(colors[i], lineWidth: 5)
                        }
                    }
                    .rotationEffect(.degrees(-90)).frame(width: 83, height: 83)
                    .padding(3).accessibilityHidden(true)
                }
            }
            Text(total == 0 ? "本次连接分布 / 未采样" : "本次连接分布 / 已分类 \(total)")
                .font(.subheadline.bold()).accessibilityIdentifier("home-classification")
            ForEach(samples.indices, id: \.self) { i in
                let share = Double(samples[i]) / Double(total)
                HStack {
                    Rectangle().fill(colors[i]).frame(width: 9, height: 9).accessibilityHidden(true)
                    Text("\(names[i]) / \(samples[i]) / \(share, format: .percent.precision(.fractionLength(1)))")
                        .font(.caption.monospacedDigit())
                }
            }
        }.foregroundStyle(palette.inkPrimary)
    }
}
#endif

#if os(macOS)
import AppKit

@MainActor
struct MacRouteStatusMenu: View {
    let store: ClashNextStore
    @Environment(\.openWindow) private var openWindow

    @Environment(\.colorScheme) private var scheme
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let phase = store.connectionPhase
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Image("RouteStatus").renderingMode(.template).accessibilityHidden(true)
                Text("ClashNext").font(.headline.width(.expanded))
                Spacer()
                Text(phase.label).font(.caption.bold()).fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .overlay(Rectangle().strokeBorder(InstrumentPalette.commandInk.opacity(0.65)))
            }
            .padding(14).foregroundStyle(InstrumentPalette.commandInk).background(palette.command)
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    InstrumentEyebrow("CONNECTION")
                    InstrumentActionRow {
                        QuickTakeoverMenu(store: store)
                        ConnectionSwitch(store: store)
                    }
                    if case .failed(let reason) = phase { Text(reason).font(.caption) }
                    if let error = store.errorBanner, error != store.connectionFailure {
                        Text(error).font(.caption)
                    }
                    Text(store.isLocalRuntimeRunning ? "127.0.0.1:\(store.localProxyPort)" : "本地代理已停止")
                    Text(store.systemTunnelStatusLabel).font(.caption).foregroundStyle(palette.inkSecondary)
                    if store.takeoverMethod == .tun, let notice = store.tunnelNotice,
                       notice != store.connectionFailure, notice != store.errorBanner {
                        Text(notice).font(.caption)
                    }
                    let download = store.snapshot.map { InstrumentFormat.rate($0.traffic.down_bps) } ?? "未采样"
                    let upload = store.snapshot.map { InstrumentFormat.rate($0.traffic.up_bps) } ?? "未采样"
                    InstrumentActionRow {
                        Text("↓ \(download)").accessibilityLabel("下载速率，\(download)")
                        Text("↑ \(upload)").accessibilityLabel("上传速率，\(upload)")
                    }
                    .font(.headline.monospacedDigit())
                    InstrumentRule()
                    InstrumentEyebrow("ROUTING")
                    RoutingModeSelectorStrip(store: store)
                    SelectionStatusView(store: store)
                    if let group = store.snapshot?.orderedGroups.first(where: { $0.isSelectable }) {
                        Picker("临时 / \(group.name)", selection: Binding(
                            get: { group.now },
                            set: { member in Task { await store.selectGroupMember(group: group.name, member: member) } }
                        )) {
                            ForEach(group.all, id: \.self) { member in Text(member).tag(member) }
                        }.pickerStyle(.menu)
                        .accessibilityLabel("临时切换策略组，\(group.name)")
                        .accessibilityValue(group.now)
                        .disabled(!store.canSelectMember)
                        SaveGroupSelectionRow(store: store, group: group)
                    }
                    Button("复制代理环境变量") { InstrumentFormat.copyToClipboard(store.proxyEnvCommand) }
                        .buttonStyle(InstrumentButtonStyle()).disabled(!store.isLocalRuntimeRunning)
                    let sessions = Array(store.filteredConnections.prefix(3))
                    if !sessions.isEmpty {
                        InstrumentRule()
                        InstrumentEyebrow("CONNECTIONS")
                        ForEach(sessions) { connection in
                            HStack {
                                Text(connection.displayDestination).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Text(InstrumentFormat.rate(connection.download_bps + connection.upload_bps)).monospacedDigit()
                            }.font(.caption).privacySensitive()
                        }
                    }
                }.padding(14).frame(maxWidth: .infinity, alignment: .leading)
            }.frame(height: min(380, (NSScreen.main?.visibleFrame.height ?? 640) * 0.56))
            InstrumentRule()
            HStack {
                Button("打开 ClashNext") { showWindow() }.buttonStyle(InstrumentButtonStyle())
                Spacer()
                Menu("打开页面") {
                    ForEach(WorkbenchSection.allCases) { page in
                        Button(page.rawValue) { showWindow(page) }
                    }
                }.fixedSize()
            }.padding(12)
        }.frame(width: 360).background(palette.canvas).foregroundStyle(palette.inkPrimary)
        .task { await store.refreshTunnelPreferences() }
    }

    private func showWindow(_ page: WorkbenchSection? = nil) {
        if let page { store.selectedSection = page }
        dismiss()
        openWindow(id: "main")
        NSApplication.shared.activate()
    }
}
#endif
