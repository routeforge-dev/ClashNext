import SwiftUI

#if os(iOS)
@MainActor
struct CompactPhoneInstrumentView: View {
    @Bindable var store: ClashNextStore
    let onOpenProfile: () -> Void
    let onOpenDiffFile: () -> Void
    let onExportDiagnostics: () -> Void

    @Environment(\.colorScheme) private var scheme
    @Environment(\.scenePhase) private var scenePhase
    private struct DisconnectReview {
        let id = UUID()
        let target: ConnectionSwitchTarget
    }
    @State private var pendingDisconnect: DisconnectReview?
    @State private var legendExpanded = false
    @State private var highlightedPolicy: String?
    @State private var trafficDimension = PortableTrafficDimension.policy
    @State private var returnToConnection = false
    @State private var policyPage = PortablePolicyPage.groups
    @State private var unavailable = false
    @State private var subscriptionsOpen = false
    @State private var requestRule: Int?

    private let homeWidth: CGFloat = 536
    private var capabilities: PortableCapabilities { PortableCapabilities(store) }
    private var tab: Binding<Int> {
        Binding(get: { store.selectedCompactTab }, set: { select($0) })
    }

    private func select(_ index: Int) {
        if index == 5, let entry = capabilities.entry { store.selectedSection = entry }
        else { store.selectedCompactTab = index }
    }

    private func showPolicy(_ page: PortablePolicyPage) {
        policyPage = page
        store.selectedSection = page.section
    }

    private func requestDisconnect(_ target: ConnectionSwitchTarget) {
        guard pendingDisconnect == nil, target.phase == .on, store.selectedCompactTab == 0,
              target == store.connectionTarget else { return }
        pendingDisconnect = DisconnectReview(target: target)
        #if DEBUG && targetEnvironment(simulator)
        print("CN_COMPACT_DISCONNECT_REQUESTED")
        #endif
    }

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        // Mount exactly one interactive tree. TabView and NavigationStack may
        // expose their controls even behind an opaque full-screen presentation.
        Group {
            if let review = pendingDisconnect {
                PortableDisconnectConfirmation(cancel: {
                    guard pendingDisconnect?.id == review.id else { return }
                    returnToConnection = true
                    pendingDisconnect = nil
                }) {
                    guard pendingDisconnect?.id == review.id, scenePhase == .active,
                          store.connectionTarget == review.target else { return }
                    pendingDisconnect = nil
                    Task { await store.activateConnectionSwitch(review.target) }
                }
                .transition(.identity)
                #if DEBUG && targetEnvironment(simulator)
                .onAppear { print("CN_COMPACT_DISCONNECT_PRESENTED") }
                #endif
            } else {
                workbench(palette).transition(.identity)
            }
        }
        .onChange(of: store.connectionTarget) { _, latest in
            if let review = pendingDisconnect, latest != review.target {
                #if DEBUG && targetEnvironment(simulator)
                print("CN_COMPACT_DISCONNECT_TARGET_CHANGED")
                #endif
                pendingDisconnect = nil
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                #if DEBUG && targetEnvironment(simulator)
                if pendingDisconnect != nil { print("CN_COMPACT_DISCONNECT_INACTIVE") }
                #endif
                pendingDisconnect = nil
                returnToConnection = false
            }
        }
        .onChange(of: store.snapshot?.traffic.daily?.date) { _, _ in highlightedPolicy = nil }
        .sheet(isPresented: $subscriptionsOpen) { SubscriptionPlane(store: store) }
        .onChange(of: store.sessionRevision) { _, _ in
            requestRule = nil
            legendExpanded = false
            highlightedPolicy = nil
            trafficDimension = .policy
        }
        .onChange(of: store.snapshot?.captureTicket) { _, _ in requestRule = nil }
        .onChange(of: capabilities, initial: true) { _, caps in
            guard store.selectedCompactTab == 5 else { return }
            if !caps.contains(store.selectedSection) {
                select(0)
                unavailable = true
            }
        }
        .onChange(of: store.selectedSection, initial: true) { _, section in
            if store.selectedCompactTab != 0 { pendingDisconnect = nil; returnToConnection = false }
            if section != .connections { requestRule = nil }
            if store.selectedCompactTab == 5 && !capabilities.contains(section) {
                select(0)
                unavailable = true
                return
            }
            switch section {
            case .rules: policyPage = .rules
            case .nodes: policyPage = .nodes
            case .policies: if policyPage != .dns { policyPage = .groups }
            case .subscriptions: subscriptionsOpen = true
            default: break
            }
        }
    }

    private func workbench(_ palette: InstrumentPalette) -> some View {
        GeometryReader { area in
            VStack(spacing: 0) {
                TabView(selection: tab) {
                    page(0) {
                        if unavailable {
                            HStack {
                                Text("该功能在当前设备不可用")
                                Spacer()
                                Button("关闭") { unavailable = false }.buttonStyle(PortablePillStyle(small: true))
                            }
                        }
                        PortableHome(store: store, width: min(area.size.width, homeWidth),
                                     showPolicy: showPolicy, subscriptions: { subscriptionsOpen = true },
                                     requestDisconnect: requestDisconnect,
                                     expanded: $legendExpanded, highlighted: $highlightedPolicy,
                                     dimension: $trafficDimension, restoreFocus: $returnToConnection)
                    }
                    page(1) {
                        PortablePolicies(store: store, page: $policyPage, choose: showPolicy) { index in
                            store.connectionSearch = ""
                            requestRule = index
                            store.selectedSection = .connections
                        }
                    }
                    page(2) { PortableRequests(store: store, ruleIndex: $requestRule) }
                    // Keep at most five UITabBarController children so UIKit never inserts a More tab.
                    if store.selectedCompactTab == 4 {
                        page(4) { tools }
                    } else {
                        page(3) {
                            PortableProfiles(store: store, onOpenProfile: onOpenProfile, onOpenDiffFile: onOpenDiffFile,
                                             showNodes: { showPolicy(.nodes) }, subscriptions: { subscriptionsOpen = true })
                        }
                    }
                    if capabilities.available {
                        page(5) { PortableEnhance(store: store, capabilities: capabilities) }
                    }
                }
                .toolbar(.hidden, for: .tabBar)
                PortableTabBar(selection: tab, enhanced: capabilities.available) { index in
                    if index == 1 { showPolicy(.groups) }
                    else if index == 3 { store.selectedSection = .profiles }
                    else { select(index) }
                }
            }
            .background(palette.canvas)
        }
    }

    @ViewBuilder private var tools: some View {
        let section = store.selectedSection
        if section == .settings { settings }
        else {
            PortableSegment(options: [WorkbenchSection.advanced, .speed, .diagnostics, .dns], current: section,
                            label: { $0 == .advanced ? "追踪" : $0.rawValue },
                            id: { "phone-tool-" + $0.rawValue }) { store.selectedSection = $0 }
        }
        if section == .dns {
            DNSMatrix(store: store)
            DNSDiagnosticsPlane(store: store)
        }
        if section == .speed { DesktopSpeed(store: store) }
        if section == .diagnostics { DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics) }
        RouteTracePlaneView(store: store)
        if section != .dns {
            DNSDiagnosticsPlane(store: store)
            DNSMatrix(store: store)
        }
        StatusBannersView(store: store)
        if section != .settings { settings }
        if section != .diagnostics { DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics) }
        Button("完成") { store.selectedSection = .overview }
            .buttonStyle(PortablePillStyle(primary: true))
    }

    @ViewBuilder private var settings: some View {
        #if CN_NATIVE_SCRIPTS
        ClientSettingsView(store: store, isScriptSettingsSelected: { store.selectedCompactTab == 4 })
        #else
        ClientSettingsView(store: store)
        #endif
    }

    private func page<Content: View>(_ index: Int, @ViewBuilder content: () -> Content) -> some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let pageContent = content()
        return NavigationStack {
            VStack(spacing: 0) {
                PortableHeader(store: store, index: index, capabilities: capabilities)
                ScrollViewReader { scroll in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) { pageContent }
                            .frame(maxWidth: index == 0 ? homeWidth - 32 : InstrumentLayout.readingWidth, alignment: .leading)
                            .padding(.horizontal, 16)
                            .padding(.top, index == 0 ? 12 : 15)
                            .padding(.bottom, 20)
                            .frame(maxWidth: .infinity)
                            .id(index)
                    }
                    .scrollDismissesKeyboard(.interactively)
                    .environment(\.revealSyncField, { id in
                        // The custom toolbar and tab strip are outside this viewport.
                        scroll.scrollTo(id, anchor: .top)
                    })
                    .id(index == 4 ? store.selectedSection.rawValue : String(index))
                    .onChange(of: store.selectedSection, initial: true) { _, section in
                        if index == 0 && returnToConnection { scroll.scrollTo("home-connection", anchor: .center) }
                        else if index == 0 && section == .traffic { scroll.scrollTo(WorkbenchSection.traffic, anchor: .top) }
                        else if index == store.selectedCompactTab { scroll.scrollTo(index, anchor: .top) }
                    }
                }
            }
            .background(palette.canvas)
            .toolbar(.hidden, for: .navigationBar, .tabBar)
        }
        .tag(index)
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
                Text("ClashNext").font(InstrumentType.fixed(18, weight: .bold))
                Spacer()
                Text(store.connectionReadout).font(InstrumentType.text(.caption).bold()).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("menu-connection-state")
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .overlay(Rectangle().strokeBorder(InstrumentPalette.commandInk.opacity(0.65)))
            }
            .padding(14).foregroundStyle(InstrumentPalette.commandInk).background(palette.command)
            HStack(spacing: 0) {
                Color(red: 1, green: 0, blue: 240/255)
                palette.signal
                Color(red: 0, green: 1, blue: 162/255)
            }.frame(height: 3).accessibilityHidden(true)
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    InstrumentEyebrow("CONNECTION", section: .overview)
                    ConnectionSwitch(store: store, placement: .statusMenu)
                    if store.currentProfile == nil && phase == .off {
                        Button("先导入配置才能连接") { showWindow(.profiles) }
                            .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("menu-import-profile")
                    }
                    if case .failed(let reason) = phase { Text(reason).font(InstrumentType.text(.caption)) }
                    if let error = store.errorBanner, error != store.connectionFailure {
                        Text(error).font(InstrumentType.text(.caption))
                    }
                    Text.endpoint(store.isLocalRuntimeRunning ? "127.0.0.1:\(store.localProxyPort)" : nil, missing: "本地代理已停止")
                        .accessibilityIdentifier("menu-local-endpoint")
                    Text(store.systemTunnelStatusLabel).font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                    Text(store.kernelBlockSummary).font(InstrumentType.text(.caption)).fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("menu-kernel-block-state")
                    KernelBlockNotice(store: store)
                    if store.isLocalRuntimeRunning || store.isSystemTunnelConnected {
                        Text("当前模式 / \(store.activeMode?.title ?? "未采样")")
                            .font(InstrumentType.text(.body).bold()).foregroundStyle(palette.ink(.policies))
                            .accessibilityIdentifier("menu-active-mode")
                    }
                    if store.takeoverMethod == .tun, let notice = store.tunnelNotice,
                       notice != store.connectionFailure, notice != store.errorBanner {
                        Text(notice).font(InstrumentType.text(.caption))
                    }
                    let download = store.snapshot.map { InstrumentFormat.rate($0.traffic.down_bps) } ?? "未采样"
                    let upload = store.snapshot.map { InstrumentFormat.rate($0.traffic.up_bps) } ?? "未采样"
                    InstrumentActionRow {
                        HStack(spacing: 5) {
                            palette.series("steel").frame(width: 10, height: 10)
                            Text("↑ \(upload)").foregroundStyle(palette.rateInk(upload: true)).accessibilityLabel("上传速率，\(upload)")
                        }
                        HStack(spacing: 5) {
                            palette.series("teal").frame(width: 10, height: 10)
                            Text("↓ \(download)").foregroundStyle(palette.rateInk(upload: false)).accessibilityLabel("下载速率，\(download)")
                        }
                    }.font(InstrumentPalette.saira(14, width: 112)).monospacedDigit()
                    if let snapshot = store.snapshot, let daily = snapshot.traffic.daily {
                        let metrics = DailyBreakdown(snapshot)
                        Button { showWindow(.traffic) } label: {
                            VStack(alignment: .leading, spacing: 5) {
                                LabeledContent("今日流量") { Text(DailyBreakdown.amount(metrics.total)).instrumentReading(.caption) }
                                if metrics.total > 0 {
                                    GeometryReader { area in
                                        HStack(spacing: 0) {
                                            ForEach(metrics.policies) { item in
                                                palette.series(RoutingSwatch.policy(item.id)).frame(width: area.size.width * CGFloat(item.share))
                                            }
                                        }
                                    }.frame(height: 6).accessibilityHidden(true)
                                    ForEach(metrics.policies.prefix(3)) { item in
                                        LabeledContent { Text(item.percent).instrumentReading(.caption) } label: { RoutingSwatch(name: item.id) }
                                    }
                                }
                                Text("上传 + 下载 │ " + DailyWindow(daily, through: snapshot.sampled_unix_ms).label)
                                    .foregroundStyle(palette.inkSecondary).fixedSize(horizontal: false, vertical: true)
                            }.font(InstrumentType.text(.caption).monospacedDigit()).padding(8).background(palette.plane)
                        }.buttonStyle(.plain).privacySensitive().accessibilityIdentifier("menu-daily-traffic")
                    }
                    InstrumentRule()
                    InstrumentEyebrow("ROUTING", section: .policies)
                    RoutingModeSelectorStrip(store: store)
                    SelectionStatusView(store: store)
                    if let snapshot = store.snapshot { quickPolicy(snapshot) }
                    Button("复制代理环境变量") { InstrumentFormat.copyToClipboard(store.proxyEnvCommand) }
                        .buttonStyle(InstrumentButtonStyle()).disabled(!store.isLocalRuntimeRunning)
                    let sessions = Array(store.filteredConnections.prefix(3))
                    if !sessions.isEmpty {
                        InstrumentRule()
                        InstrumentEyebrow("CONNECTIONS", section: .connections)
                        ForEach(sessions) { connection in
                            HStack {
                                Text(verbatim: connection.displayDestination).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Text(InstrumentFormat.rate(connection.download_bps + connection.upload_bps)).instrumentReading(.caption)
                            }.font(InstrumentType.text(.caption)).privacySensitive()
                        }
                    }
                }.padding(14).frame(maxWidth: .infinity, alignment: .leading)
            }.frame(height: min(380, (NSScreen.main?.visibleFrame.height ?? 640) * 0.56))
            InstrumentRule()
            HStack {
                Button("打开 ClashNext") { showWindow() }.buttonStyle(InstrumentButtonStyle())
                Spacer()
                Menu("打开页面") {
                    ForEach(WorkbenchSection.desktopPages(store)) { page in
                        Button { showWindow(page) } label: { Label(page.desktopTitle, image: "route-" + page.route) }
                    }
                }.fixedSize()
            }.padding(12)
        }.frame(width: 360).background(palette.canvas).foregroundStyle(palette.inkPrimary)
        .accessibilityElement(children: .contain).accessibilityIdentifier("route-status-menu")
        .task { await store.refreshTunnelPreferences() }
    }

    @ViewBuilder private func quickPolicy(_ snapshot: RuntimeSnapshotV2) -> some View {
        if snapshot.routingMode == .direct {
            Text("直连 › DIRECT").font(InstrumentType.text(.body)).accessibilityIdentifier("menu-policy")
        } else if let group = snapshot.homePolicy {
            let session = store.sessionRevision
            Text(verbatim: "\(group.name) › \(group.now)").font(InstrumentType.text(.body))
                .fixedSize(horizontal: false, vertical: true).privacySensitive().accessibilityIdentifier("menu-policy")
            if group.isSelectable {
                Picker("临时切换", selection: Binding(
                    get: { group.now },
                    set: { member in Task {
                        guard session == store.sessionRevision, store.snapshot?.homePolicy?.id == group.id else { return }
                        await store.selectGroupMember(group: group.name, member: member)
                    } }
                )) {
                    ForEach(group.all, id: \.self) { member in Text(verbatim: member).tag(member) }
                }.pickerStyle(.menu).privacySensitive().accessibilityIdentifier("menu-member")
                    .accessibilityLabel("临时切换策略组，\(group.name)")
                    .accessibilityValue(group.now).disabled(!store.canSelectMember)
                SaveGroupSelectionRow(store: store, group: group)
            } else {
                Text("自动组 / 只读").font(InstrumentType.text(.caption))
            }
        } else {
            Text("当前策略未采样").font(InstrumentType.text(.body)).accessibilityIdentifier("menu-policy")
        }
    }

    private func showWindow(_ page: WorkbenchSection? = nil) {
        if let page { store.selectedSection = page }
        dismiss()
        openWindow(id: "main")
        NSApplication.shared.activate()
    }
}
#endif
