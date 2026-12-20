import Combine
import Foundation
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

#if os(macOS)
import AppKit
#endif

@MainActor
struct ClashNextRootView: View {
    @Bindable var store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase

    private enum ImportPurpose { case profile, comparison }
    @State private var importPurpose: ImportPurpose = .profile
    @State private var showingImporter = false
    @State private var showingDiagnosticsExporter = false
    @State private var exportDocument = RedactedDiagnosticsDocument(data: Data())

    private func presentImporter(for purpose: ImportPurpose) {
        importPurpose = purpose
        showingImporter = true
    }

    private var workbench: some View {
        DesktopWorkbenchView(
            store: store,
            onOpenProfile: { presentImporter(for: .profile) },
            onOpenDiffFile: { presentImporter(for: .comparison) },
            onExportDiagnostics: triggerDiagnosticsExport
        )
    }

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        Group {
            #if os(macOS)
            workbench
            #else
            GeometryReader { geometry in
                if geometry.size.width >= 900 {
                    workbench
                } else {
                    CompactPhoneInstrumentView(
                        store: store,
                        onOpenProfile: { presentImporter(for: .profile) },
                        onOpenDiffFile: { presentImporter(for: .comparison) },
                        onExportDiagnostics: triggerDiagnosticsExport
                    )
                }
            }
            #endif
        }
        .foregroundStyle(palette.inkPrimary)
        .background(palette.canvas.ignoresSafeArea())
        .sheet(isPresented: Binding(get: { store.sourceDraft != nil }, set: { _ in })) {
            ProfileSourceEditor(store: store)
                .interactiveDismissDisabled()
        }
        .fileImporter(
            isPresented: $showingImporter,
            allowedContentTypes: ProfileInspector.supportedContentTypes
        ) { result in
            guard case .success(let url) = result else { return }
            switch importPurpose {
            case .profile:
                Task { await store.importProfileFile(at: url) }
            case .comparison:
                Task { await store.compareAgainstFile(at: url) }
            }
        }
        .fileExporter(
            isPresented: $showingDiagnosticsExporter,
            document: exportDocument,
            contentType: .json,
            defaultFilename: "clashnext-redacted-diagnostics.json"
        ) { _ in }
        .task {
            #if os(macOS)
            NSApplication.shared.activate()
            #endif
            await store.bootstrapIfNeeded()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                Task { await store.refreshTunnelPreferences() }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange).receive(on: RunLoop.main)) { _ in
            store.updateTunnelStatus()
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNConfigurationChange).receive(on: RunLoop.main)) { _ in
            Task { await store.refreshTunnelPreferences() }
        }
    }

    private func triggerDiagnosticsExport() {
        exportDocument = RedactedDiagnosticsDocument(data: store.redactedDiagnosticsData())
        showingDiagnosticsExporter = true
    }
}

// MARK: - Workbench and command bar

@MainActor
struct DesktopWorkbenchView: View {
    @AppStorage("client.appearance") private var appearance = ClientAppearance.system
    @Bindable var store: ClashNextStore
    let onOpenProfile: () -> Void
    let onOpenDiffFile: () -> Void
    let onExportDiagnostics: () -> Void

    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(spacing: 0) {
            TopSignalHeaderView(store: store, onOpenProfile: onOpenProfile)
            HStack(spacing: 0) {
                sidebarRail
                    .frame(width: 186)
                    .background(palette.plane)
                palette.hairline.frame(width: 1).accessibilityHidden(true)
                if store.selectedSection == .overview {
                    OverviewConsole(store: store)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 20) {
                            InstrumentHeading(eyebrow: store.selectedSection.eyebrow, title: store.selectedSection.title, page: true)
                            StatusBannersView(store: store)
                            PendingDiffBannerView(store: store)
                            sectionContent
                        }
                        .frame(maxWidth: store.selectedSection.isWide ? 1100 : InstrumentLayout.readingWidth, alignment: .leading)
                        .padding(.horizontal, 28)
                        .padding(.vertical, 24)
                        .frame(maxWidth: .infinity)
                    }
                    .id(store.selectedSection)
                }
            }
            InstrumentRule()
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    modeAndTools
                    Spacer(minLength: 0)
                    runtimeReadout.fixedSize()
                    Spacer(minLength: 0)
                    appearancePicker
                }
                VStack(spacing: 4) {
                    HStack { modeAndTools; Spacer(); appearancePicker }
                    runtimeReadout
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(palette.plane)
        }
        .frame(minWidth: 640, minHeight: 440)
    }

    private var modeAndTools: some View {
        HStack {
            RoutingModeSelectorStrip(store: store)
            Button { store.selectedSection = .advanced } label: {
                Label("追踪与诊断", systemImage: "wrench.and.screwdriver")
                    .labelStyle(.iconOnly)
            }
            .buttonStyle(InstrumentButtonStyle(selected: store.selectedSection == .advanced))
            .help("追踪与诊断")
        }
        .fixedSize()
    }

    private var runtimeReadout: some View {
        let traffic = store.snapshot?.traffic
        return Text("\(store.connectionPhase.label) │ \(store.takeoverMethod.title) │ ↑ \(InstrumentFormat.rate(traffic?.up_bps)) ↓ \(InstrumentFormat.rate(traffic?.down_bps))")
            .font(.caption.monospacedDigit())
            .padding(.horizontal, 8).padding(.vertical, 5)
            .overlay(Rectangle().strokeBorder(InstrumentPalette(isDark: colorScheme == .dark).hairline))
            .accessibilityIdentifier("workbench-runtime-readout")
    }

    private var appearancePicker: some View {
        Picker("外观", selection: $appearance) {
            ForEach(ClientAppearance.allCases, id: \.self) { option in
                Text(option.rawValue).tag(option)
            }
        }
        .labelsHidden()
        .pickerStyle(.segmented)
        .fixedSize()
    }

    @ViewBuilder private var sectionContent: some View {
        switch store.selectedSection {
        case .overview:
            EmptyView()
        case .policies:
            PolicyGroupsPlaneView(store: store)
        case .connections:
            LiveConnectionsPlaneView(store: store)
        case .profiles:
            ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
            ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
        case .advanced:
            RouteTracePlaneView(store: store)
            DNSDiagnosticsPlane(store: store)
            DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics)
        case .settings:
            #if CN_NATIVE_SCRIPTS
            ClientSettingsView(store: store, isScriptSettingsSelected: { store.selectedSection == .settings })
            #else
            ClientSettingsView(store: store)
            #endif
        }
    }

    private var sidebarRail: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                ForEach([WorkbenchSection.overview, .connections, .policies, .profiles, .advanced, .settings]) { section in
                    if let group = section.groupHeading {
                        Text(group).font(.caption.bold()).foregroundStyle(.secondary)
                            .padding(.leading, 9).padding(.top, 10)
                            .accessibilityAddTraits(.isHeader)
                    }
                    let selected = section == store.selectedSection
                    Button {
                        store.selectedSection = section
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: section.symbol).frame(width: 18)
                            Text(section == .connections ? "请求" : section.rawValue)
                            Spacer(minLength: 2)
                            if section == .connections, let count = store.snapshot?.counts.active_connections, count > 0 {
                                Text("\(count)").monospacedDigit()
                            }
                        }
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .navigation, selected: selected, horizontalPadding: 9))
                    .accessibilityIdentifier(section == .advanced ? "更多" : (section == .connections ? "请求" : section.rawValue))
                    .accessibilityAddTraits(selected ? .isSelected : [])
                    InstrumentRule()
                }
            }
            .padding(12)
        }
        .frame(maxHeight: .infinity, alignment: .top)
    }
}

private extension WorkbenchSection {
    var groupHeading: String? {
        switch self {
        case .overview: "运行"
        case .connections: nil
        case .policies: "路由"
        case .profiles: "配置"
        case .advanced: "工具"
        case .settings: "设置"
        }
    }
    var isWide: Bool { self == .overview || self == .connections }
    var title: String { self == .overview ? "运行总览" : (self == .connections ? "请求与实时连接" : rawValue) }
    var eyebrow: String {
        switch self {
        case .overview: "OVERVIEW"
        case .policies: "POLICIES"
        case .connections: "REQUESTS"
        case .profiles: "PROFILES"
        case .advanced: "ADVANCED"
        case .settings: "SETTINGS"
        }
    }
}

@MainActor
struct TopSignalHeaderView: View {
    @Environment(\.colorScheme) private var colorScheme
    let store: ClashNextStore
    var onOpenProfile: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: 12) {
            Text("ClashNext")
                .font(.headline.weight(.heavy).width(.expanded))
                .tracking(0)
                .lineLimit(1)
                .foregroundStyle(InstrumentPalette.commandInk)
                .layoutPriority(1)
            Spacer(minLength: 0)
            HStack(spacing: 6) {
                Rectangle().fill(running ? InstrumentPalette(isDark: colorScheme == .dark).signal : Color.clear)
                    .overlay(Rectangle().strokeBorder(InstrumentPalette.commandInk.opacity(0.75)))
                    .frame(width: 10, height: 10).accessibilityHidden(true)
                Text(status)
            }
                .font(.caption.weight(.semibold))
                .lineLimit(1)
                .foregroundStyle(InstrumentPalette.commandInk)
            #if os(macOS)
            if let onOpenProfile {
                Button(action: onOpenProfile) {
                    Label("打开配置…", systemImage: "folder")
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .command))
                .keyboardShortcut("o", modifiers: .command)
                .accessibilityIdentifier("header-open-profile-button")
            }
            #endif
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
        .frame(minHeight: InstrumentLayout.minimumTarget)
        .background { InstrumentPalette(isDark: colorScheme == .dark).command }
        .environment(\.colorScheme, .dark)
        .overlay(alignment: .bottom) { InstrumentPalette.commandRule.frame(height: 1).allowsHitTesting(false) }
    }

    private var running: Bool { store.isSystemTunnelConnected || store.isLocalRuntimeRunning }
    private var status: String {
        if store.isSystemTunnelConnected { return "系统隧道已连接" }
        if store.isLocalRuntimeRunning { return "本地代理运行中" }
        return "代理未运行"
    }
}

@MainActor
struct RoutingModeSelectorStrip: View {
    let store: ClashNextStore
    var body: some View {
        let running = store.isLocalRuntimeRunning || store.isSystemTunnelConnected
        VStack(alignment: .leading, spacing: 4) {
            InstrumentActionRow {
                Text("临时").font(.caption)
                ForEach(RoutingModeOption.allCases) { option in
                    let selected = (running ? store.activeMode : store.nextConnectionMode) == option
                    Button {
                        Task { await store.setRoutingMode(option) }
                    } label: {
                        HStack(spacing: 5) {
                            if selected { Image(systemName: "checkmark").accessibilityHidden(true) }
                            Text(option.title)
                        }
                    }
                    .buttonStyle(InstrumentButtonStyle(selected: selected))
                    .accessibilityLabel("临时切换为 \(option.title)")
                    .accessibilityAddTraits(selected ? .isSelected : [])
                    .accessibilityIdentifier(option.accessibilityID)
                }
                Menu {
                    Button("跟随订阅") { Task { await store.saveRoutingMode(nil) } }
                    ForEach(RoutingModeOption.allCases) { option in
                        Button("保存 \(option.title)") { Task { await store.saveRoutingMode(option) } }
                    }
                } label: {
                    Label("保存路由模式", systemImage: "square.and.arrow.down").labelStyle(.iconOnly)
                        .frame(minWidth: InstrumentLayout.minimumTarget, minHeight: InstrumentLayout.minimumTarget)
                }
                .help("保存路由模式到本机")
                .accessibilityIdentifier("save-routing-mode")
            }
            Text("已保存 / \(store.savedModeLabel)")
                .font(.caption).accessibilityIdentifier("saved-mode-readout")
            if !store.modeFeedback.isEmpty { Text(store.modeFeedback).font(.caption) }
        }
        .disabled(!store.canEditMode)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("路由模式")
    }
}



// MARK: - Runtime console

@MainActor
struct OverviewConsole: View {
    let store: ClashNextStore
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        GeometryReader { area in
            if area.size.width >= 900 && !typeSize.isAccessibilitySize {
                HStack(alignment: .top, spacing: 16) {
                    pane("连接控制", id: "overview-controls") { controls }
                    pane("流量与运行状态", id: "overview-readings") { readings }
                }
                .frame(maxWidth: 1100)
                .padding(.horizontal, 28)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        InstrumentHeading(eyebrow: WorkbenchSection.overview.eyebrow, title: WorkbenchSection.overview.title, page: true)
                        controls
                        readings
                    }
                    .frame(maxWidth: InstrumentLayout.readingWidth, alignment: .leading)
                    .padding(24)
                    .frame(maxWidth: .infinity)
                }
            }
        }
    }

    private func pane<Content: View>(_ title: String, id: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader).accessibilityIdentifier(id)
            ScrollView {
                VStack(alignment: .leading, spacing: 16) { content() }
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    @ViewBuilder private var controls: some View {
        CoreStatusCard(store: store, inlineMode: false)
        StatusBannersView(store: store)
        PendingDiffBannerView(store: store)
        TakeoverControlPlaneView(store: store)
        Button("查看策略组") { store.selectedSection = .policies }
            .buttonStyle(InstrumentButtonStyle())
    }

    @ViewBuilder private var readings: some View {
        ThroughputCard(store: store)
        RuntimeSummaryCard(store: store)
    }
}

@MainActor
struct QuickTakeoverMenu: View {
    let store: ClashNextStore

    var body: some View {
        Menu {
            ForEach(TakeoverMethod.allCases) { method in
                if method == store.takeoverMethod {
                    Label(method.title, systemImage: "checkmark")
                } else if store.isLocalRuntimeRunning || store.isSystemTunnelConnected || store.onDemandEnabled {
                    Menu(method.title) {
                        Button(store.onDemandEnabled ? "关闭按需连接并切换" : "断开并重连") {
                            Task { await store.saveTakeoverMethod(method) }
                        }
                    }
                } else {
                    Button(method.title) { Task { await store.saveTakeoverMethod(method) } }
                }
            }
        } label: {
            Label(store.takeoverMethod.title, systemImage: "arrow.left.arrow.right")
        }
        .disabled(!store.canChangeTakeover)
        .accessibilityLabel("接管方式，" + store.takeoverMethod.title)
        .accessibilityIdentifier("quick-takeover")
    }
}

@MainActor
struct CoreStatusCard: View {
    let store: ClashNextStore
    let inlineMode: Bool
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let running = store.isLocalRuntimeRunning
        let phase = store.connectionPhase
        InstrumentPlane(strongRule: true, padding: 16) {
            InstrumentEyebrow("CONNECTION")
            Text(phase.label)
                .font(.title2.bold())
                .foregroundStyle(palette.inkPrimary)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("connection-state")
            QuickTakeoverMenu(store: store)
                .font(.subheadline.weight(.semibold))
                .frame(minHeight: InstrumentLayout.minimumTarget)
            if running {
                Text("LISTENING 127.0.0.1:\(store.localProxyPort)")
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(palette.inkSecondary)
                    .accessibilityIdentifier("local-runtime-active-badge")
            }
            if case .failed(let reason) = phase {
                Text(reason).font(.caption).foregroundStyle(palette.inkSecondary)
            }
            // One connection action shared by all takeover choices.
            Button(Self.switchTitle(phase)) {
                Task { await store.toggleConnection() }
            }
            .buttonStyle(InstrumentButtonStyle(treatment: .primary))
            .disabled(!store.canToggleConnection)
            .accessibilityIdentifier(store.takeoverMethod == .localPort ? "toggle-local-runtime" : "connection-switch")

            InstrumentRule()
            VStack(alignment: .leading, spacing: 5) {
                Text("路由模式").font(.subheadline.weight(.semibold))
                if inlineMode { RoutingModeSelectorStrip(store: store) }
                Text("MODE: \(store.activeMode?.upperLabel ?? "—")")
                    .font(.caption.weight(.semibold).width(.expanded))
                    .foregroundStyle(palette.inkSecondary)
                    .accessibilityIdentifier("active-mode-readout")
                if store.activeMode != .direct, let group = store.snapshot?.orderedGroups.first {
                    Text("首个策略组 / \(group.name) → \(group.now)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(palette.inkSecondary)
                }
            }
        }
    }
}

extension CoreStatusCard {
    static func switchTitle(_ phase: ConnectionPhase) -> String {
        switch phase {
        case .off: "连接"
        case .connecting: "正在连接…"
        case .on: "断开"
        case .stopping: "正在断开…"
        case .failed: "重试"
        }
    }
}

@MainActor
struct ThroughputCard: View {
    @Bindable var store: ClashNextStore
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let traffic = store.snapshot?.traffic
        InstrumentPlane(strongRule: true, padding: 16) {
            InstrumentHeading(eyebrow: "TRAFFIC", title: "实时流量")
            let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(alignment: .top, spacing: 8))
            layout {
                InstrumentFigure(label: "下载速率", value: InstrumentFormat.rate(traffic?.down_bps), prominent: true)
                InstrumentFigure(label: "上传速率", value: InstrumentFormat.rate(traffic?.up_bps), prominent: true)
            }
            InstrumentRule()
            LabeledContent("累计下载 / 上传", value: "\(InstrumentFormat.bytes(traffic?.bytes_downloaded)) / \(InstrumentFormat.bytes(traffic?.bytes_uploaded))")
                .font(.caption.monospacedDigit())
            LabeledContent("活跃连接", value: store.snapshot.map { String($0.counts.active_connections) } ?? "—")
                .font(.caption.monospacedDigit())
            SignalWaveformView(samples: traffic?.history ?? [], filterPeaksOnly: store.peakWaveformOnly)
            Toggle("仅显示峰值（≥25%）", isOn: $store.peakWaveformOnly)
                .toggleStyle(InstrumentToggleStyle())
        }
    }
}

@MainActor
struct TakeoverControlPlaneView: View {
    let store: ClashNextStore

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "NETWORK TAKEOVER", title: "网络接管")
            InstrumentRule()
            VStack(alignment: .leading, spacing: 8) {
                LabeledContent("本地混合代理", value: store.isLocalRuntimeRunning ? "127.0.0.1:\(store.localProxyPort)" : "未运行")
                    .font(.subheadline.monospacedDigit())
                Text("HTTP / SOCKS5").font(.caption).foregroundStyle(.secondary)
                if let pool = store.snapshot?.takeover.fake_ip_pool {
                    Text("Fake-IP / IPv4 \(pool.ipv4_used)/\(pool.ipv4_capacity) / IPv6 \(pool.ipv6_used)/\(pool.ipv6_capacity)")
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
                Button("复制代理环境变量") { InstrumentFormat.copyToClipboard(store.proxyEnvCommand) }
                    .buttonStyle(InstrumentButtonStyle())
            }
            InstrumentRule()
            VStack(alignment: .leading, spacing: 8) {
                Text("系统 VPN 隧道").font(.subheadline.bold())
                Text(store.systemTunnelStatusLabel).font(.subheadline).foregroundStyle(.secondary)
                if let notice = store.tunnelNotice {
                    Text(notice).font(.caption).foregroundStyle(.secondary)
                }
                Text("增强模式（系统 VPN）")
                    .font(.caption).foregroundStyle(.secondary)
            }
            #if os(macOS)
            InstrumentRule()
            Text("系统代理命令").font(.subheadline.bold())
            Text(store.macOSSystemProxyCommand)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            Button("复制 networksetup 命令") { InstrumentFormat.copyToClipboard(store.macOSSystemProxyCommand) }
                .buttonStyle(InstrumentButtonStyle())
            #endif
        }
    }
}
@MainActor
struct StatusBannersView: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        if let message = store.errorBanner ?? store.statusBanner {
            let warning = store.errorBanner != nil
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: warning ? "exclamationmark" : "info")
                    .font(.caption.weight(.bold))
                    .frame(width: 24, height: 24)
                    .foregroundStyle(warning ? InstrumentPalette.onSignal : palette.inkPrimary)
                    .background(warning ? palette.signal : palette.recessed)
                    .accessibilityHidden(true)
                Text(message).font(.subheadline).foregroundStyle(palette.inkPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(10)
            .background(palette.plane)
            .overlay(alignment: .bottom) { InstrumentRule() }
            .accessibilityElement(children: .combine)
        }
    }
}

@MainActor
struct PendingDiffBannerView: View {
    let store: ClashNextStore

    var body: some View {
        if let next = store.pendingReplacementProfile, let diff = store.pendingReplacementDiff {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "REPLACEMENT PREVIEW", title: "替换预览")
                Text(next.sourceName).font(.headline)
                if let old = diff.old_mode, let new = diff.new_mode, old != new {
                    Text("模式 \(old) → \(new)")
                }
                ForEach(diff.settingChangeRows, id: \.self) { row in
                    Text(verbatim: row).font(.callout.monospacedDigit()).privacySensitive()
                }
                let addedNodes = diff.nodes?.added.count ?? 0
                let removedNodes = diff.nodes?.removed.count ?? 0
                let changedNodes = diff.nodes?.changed.count ?? 0
                let routeShifts = diff.target_changes.count
                Text("节点 +\(addedNodes) / −\(removedNodes) / Δ\(changedNodes) │ 规则 \(diff.rules?.old_count ?? 0) → \(diff.rules?.new_count ?? 0) │ 样本路由变化 \(routeShifts)/\(diff.evaluated_targets)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                InstrumentActionRow {
                    Button("应用替换") { Task { await store.confirmPendingReplacement() } }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityIdentifier("confirm-import-replacement")
                        .disabled(store.isCheckingProfile || ((store.pendingSourceEdit || store.pendingManagedOpen) && !store.offlineForEditing))
                    Button("放弃替换") { store.discardPendingReplacement() }
                        .disabled(store.isCheckingProfile)
                        .buttonStyle(InstrumentButtonStyle())
                        .accessibilityIdentifier("discard-import-replacement")
                }
            }
        }
    }
}
@MainActor
private struct ProfileSourceEditor: View {
    let store: ClashNextStore
    @Environment(\.scenePhase) private var phase

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            InstrumentHeading(eyebrow: "SOURCE", title: "编辑源文本")
            Text(store.offlineForEditing ? store.sourceFeedback : "请先断开连接。")
                .font(.callout)
                .accessibilityIdentifier("source-feedback")
            if store.currentProfile?.format == .clash {
                ClashDraftFields(store: store, revision: store.draftRevision)
                    .id(store.draftRevision)
                    .disabled(store.isCheckingProfile || !store.offlineForEditing)
                    .privacySensitive()
                    .opacity(phase == .background ? 0 : 1)
                InstrumentRule()
            }
            TextEditor(text: Binding(get: { store.sourceDraft ?? "" }, set: { store.updateSourceDraft($0) }))
                .font(.body.monospaced())
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .privacySensitive()
                .opacity(phase == .background ? 0 : 1)
                .disabled(store.isCheckingProfile || !store.offlineForEditing)
                .accessibilityLabel("配置源文本")
                .accessibilityIdentifier("source-text")
            InstrumentActionRow {
                if store.canUndoField {
                    Button { store.undoLastField() } label: {
                        Image(systemName: "arrow.uturn.backward").frame(minWidth: 44, minHeight: 44)
                    }
                    .accessibilityLabel("撤销上次字段修改")
                    .accessibilityIdentifier("source-undo-field")
                    .help("撤销上次字段修改")
                }
                Button("放弃编辑") { store.updateSourceDraft(nil) }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityIdentifier("source-discard")
                Button("校验并比较") {
                    Task { [revision = store.draftRevision] in
                        guard revision == store.draftRevision else { return }
                        await store.previewSourceEdit()
                    }
                }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .disabled(!store.offlineForEditing)
                    .accessibilityIdentifier("source-preview")
            }
            .disabled(store.isCheckingProfile)
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 520, idealWidth: 720, minHeight: 420, idealHeight: 560)
        #endif
    }
}

@MainActor
private struct ClashDraftFields: View {
    let store: ClashNextStore
    let revision: UUID
    @State private var offset = 0
    @State private var page: ProfileInspector.FieldPage?
    @State private var failed = false
    @State private var key = ""
    @State private var value = ""

    private func valid(_ kind: String) -> Bool {
        if kind == "port" {
            guard let port = UInt16(value), port > 0 else { return false }
            return String(port) == value
        }
        return (1...1024).contains(value.utf8.count)
            && value == value.trimmingCharacters(in: .whitespacesAndNewlines)
            && value.rangeOfCharacter(from: .controlCharacters) == nil
    }

    private func select(_ field: ProfileInspector.DraftField) {
        key = field.path
        value = field.kind == "bool" ? "false" : ""
    }

    private func move(to target: Int) {
        page = nil
        key = ""
        value = ""
        offset = target
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let page {
                if page.total > ProfileInspector.FieldPage.size {
                    HStack {
                        Button("上一页", systemImage: "chevron.left") { move(to: offset - ProfileInspector.FieldPage.size) }
                            .disabled(offset == 0)
                        Spacer()
                        Text("\(offset + 1)–\(offset + page.fields.count) / \(page.total)")
                            .font(.caption.monospacedDigit())
                        Spacer()
                        Button("下一页", systemImage: "chevron.right") { if let next = page.next { move(to: next) } }
                            .disabled(page.next == nil)
                    }
                    .labelStyle(.iconOnly)
                    .buttonStyle(InstrumentButtonStyle())
                }
                if let field = page.fields.first(where: { $0.path == key }) {
                    controls(page, field: field)
                } else {
                    Text("草稿中暂无可选字段。").font(.callout)
                }
            } else if failed {
                Text("无法读取字段，请检查草稿格式。").font(.callout)
            } else {
                ProgressView("读取字段")
            }
        }
        .task(id: offset) { [offset] in
            guard let snapshot = store.sourceDraft, revision == store.draftRevision else { return }
            do { try await Task.sleep(for: .milliseconds(200)) } catch { return }
            let result = await Task.detached(priority: .userInitiated) {
                ProfileInspector.clashFields(snapshot, offset: offset)
            }.value
            guard !Task.isCancelled, self.offset == offset, revision == store.draftRevision,
                  store.sourceDraft?.utf8.elementsEqual(snapshot.utf8) == true else { return }
            if let first = result?.fields.first { select(first) }
            failed = result == nil
            page = result
        }
    }

    private func controls(_ page: ProfileInspector.FieldPage, field: ProfileInspector.DraftField) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            InstrumentActionRow {
                Picker("草稿字段", selection: Binding(get: { key }, set: { path in
                    if let item = page.fields.first(where: { $0.path == path }) { select(item) }
                })) {
                    ForEach(page.fields, id: \.path) { item in
                        Text(verbatim: item.title ?? "").tag(item.path)
                    }
                }
                .pickerStyle(.menu)
                .accessibilityIdentifier("source-field")
                Button("写入草稿") {
                    Task { [key, value, offset] in
                        guard self.offset == offset, self.key == key, self.value.utf8.elementsEqual(value.utf8) else { return }
                        await store.patchSourceDraft(key: key, value: value, revision: revision)
                    }
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!valid(field.kind))
                .accessibilityIdentifier("source-field-write")
            }
            Group {
                switch field.kind {
                case "port":
                    TextField("新端口 1–65535", text: $value)
                        .font(.body.monospacedDigit())
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                case "level":
                    Picker("新日志级别", selection: $value) {
                        Text("请选择").tag("")
                        ForEach(["debug", "info", "warning", "error", "silent"], id: \.self) {
                            Text(verbatim: $0).tag($0)
                        }
                    }
                    .pickerStyle(.menu)
                case "mode":
                    Picker("新模式", selection: $value) {
                        Text("未选").tag("")
                        Text("规则").tag("rule")
                        Text("全局").tag("global")
                        Text("直连").tag("direct")
                    }
                    .pickerStyle(.segmented)
                case "dns-mode":
                    Picker("新解析模式", selection: $value) {
                        Text("未选").tag("")
                        Text("虚拟 IP").tag("fake-ip")
                        Text("真实 IP").tag("redir-host")
                    }
                    .pickerStyle(.segmented)
                case "bool":
                    Toggle(isOn: Binding(get: { value == "true" }, set: { value = String($0) })) {
                        Text("新值 · \(field.title ?? "")")
                    }
                    .toggleStyle(.switch)
                default:
                    TextField(field.kind == "server" ? "新地址（域名或 IP）" :
                              field.kind == "member" ? "新成员（节点名或策略组名）" : "新规则（完整单行）", text: $value)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                }
            }
            .id(key)
            .accessibilityIdentifier("source-field-\(key)")
        }
    }
}

@MainActor
struct ProfileControlPlaneView: View {
    let store: ClashNextStore
    let onOpenProfile: () -> Void
    @State private var saveSession: UUID?
    @State private var confirmSave = false

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "PROFILE SOURCE", title: "配置来源")
            if let profile = store.currentProfile {
                Text(profile.sourceName).font(.headline).textSelection(.enabled)
                InstrumentBadge(label: profile.format.shortBadge, tone: .neutral, showDot: false)
                if let counts = profile.report.counts {
                    Text("\(counts.nodes) Nodes / \(counts.groups) Groups / \(counts.rules) Rules")
                        .font(.subheadline.weight(.semibold).width(.expanded).monospacedDigit())
                        .accessibilityLabel("\(counts.nodes) Nodes · \(counts.groups) Groups · \(counts.rules) Rules")
                        .accessibilityIdentifier("profile-counts-summary")
                }
                if let sha = profile.report.profile_id {
                    Text("SHA-256 \(sha.prefix(20))…").font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                if let rules = profile.compiledRuleCount {
                    InstrumentBadge(label: "CNRB / \(rules) 条已编译规则", tone: .healthy)
                }
            } else {
                InstrumentEmpty(message: "导入 Clash（.yaml / .yml）、Sing-box（.json）或 Surge（.conf）配置（上限 \(ProfileInspector.maximumSizeMiB) MiB），或加载示例。")
            }
            InstrumentActionRow {
                Button(action: onOpenProfile) {
                    Label("打开配置…", systemImage: "folder")
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                .disabled(!store.canImportProfile)
                .accessibilityIdentifier("open-profile-button")

                Button {
                    Task { await store.loadSampleProfile() }
                } label: {
                    Label("加载示例", systemImage: "doc.badge.plus")
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!store.canImportProfile)
                .accessibilityIdentifier("load-sample-profile")
            }
            if store.currentProfile != nil && store.offlineForEditing && store.pendingReplacementProfile == nil {
                Button {
                    Task { await store.beginSourceEdit() }
                } label: {
                    Label("编辑源文本", systemImage: "square.and.pencil")
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!store.canOpenManaged)
                .accessibilityIdentifier("edit-profile-source")
            }
            InstrumentActionRow {
                Button {
                    Task { await store.openManagedCopy() }
                } label: {
                    Label("重新打开托管副本", systemImage: "doc.badge.clock")
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!store.canOpenManaged)
                .accessibilityIdentifier("open-managed-copy")
                Button {
                    saveSession = store.sessionRevision
                    confirmSave = true
                } label: {
                    Label(store.updatingManaged ? "更新托管副本…" : "保存托管副本…", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!store.canSaveManaged)
                .accessibilityIdentifier("save-managed-copy")
                .alert("明文保存 Clash 配置？", isPresented: $confirmSave, presenting: saveSession) { session in
                    Button("取消", role: .cancel) {}
                    Button(store.updatingManaged ? "确认更新" : "确认保存") {
                        Task { await store.confirmManagedSave(session: session) }
                    }
                } message: { _ in
                    Text("完整配置（可能包含密码和密钥）将以明文保存在本机应用私有目录，已排除备份。不会修改外部文件或自动连接。")
                }
            }
        }
    }
}

// MARK: - Policies and connections

@MainActor
struct SaveGroupSelectionRow: View {
    let store: ClashNextStore
    let group: GroupSnapshotV2

    var body: some View {
        let saved = store.selectionSourceMatches ? store.savedGroupMembers?[group.name] : nil
        let revision = store.selectionRevision
        InstrumentActionRow {
            Button {
                Task { await store.saveGroupMember(group: group.name, member: group.now, revision: revision) }
            } label: {
                Label("保存当前选择", systemImage: "square.and.arrow.down")
            }
            .buttonStyle(InstrumentButtonStyle())
            .disabled(!store.canSaveSelection || saved == group.now)
            .accessibilityLabel("保存 \(group.name) 的当前选择 \(group.now)")
            .accessibilityIdentifier("save-group-member")
            if store.selectionSourceMatches, store.savedGroupMembers != nil {
                Text("已保存 / \(saved ?? "跟随订阅")").font(.caption).privacySensitive()
            }
        }
    }
}

@MainActor
struct SelectionStatusView: View {
    let store: ClashNextStore
    @State private var resetRevision: UUID?
    @State private var resetGroup: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if !store.selectionFeedback.isEmpty {
                Text(store.selectionFeedback).font(.subheadline).accessibilityIdentifier("selection-feedback")
            }
            if store.isSystemTunnelConnected && !store.selectionSourceMatches {
                Text("系统隧道与当前订阅不匹配，仅可临时切换。").font(.caption)
            }
            if store.hasSelectionRecord && !store.isSystemTunnelConnected && !store.isLocalRuntimeRunning {
                if let choices = store.savedGroupMembers {
                    ForEach(choices.keys.sorted(), id: \.self) { group in
                        InstrumentRule()
                        InstrumentActionRow {
                            Text("\(group) → \(choices[group] ?? "")").font(.subheadline).privacySensitive()
                            Button {
                                resetGroup = group
                                resetRevision = store.selectionRevision
                            } label: {
                                Label("恢复此组默认值", systemImage: "arrow.uturn.backward")
                            }
                            .buttonStyle(InstrumentButtonStyle())
                            .disabled(!store.canRestoreSelections)
                            .accessibilityLabel("恢复 \(group) 的订阅默认值")
                        }
                    }
                }
                Button {
                    resetGroup = nil
                    resetRevision = store.selectionRevision
                } label: {
                    Label("清除本订阅的选择", systemImage: "trash")
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!store.canRestoreSelections)
                .accessibilityIdentifier("clear-subscription-selections")
                if store.onDemandEnabled { Text("请先关闭按需连接。").font(.caption) }
            }
        }
        .confirmationDialog("恢复订阅默认值？", isPresented: Binding(
            get: { resetRevision != nil }, set: { if !$0 { resetRevision = nil } }
        ), titleVisibility: .visible, presenting: resetRevision) { revision in
            Button("恢复默认值", role: .destructive) {
                let group = resetGroup
                Task { await store.restoreSelections(group: group, revision: revision) }
            }
            Button("取消", role: .cancel) {}
        } message: { _ in
            Text(resetGroup.map { "仅清除本订阅中「\($0)」的选择。" } ?? "仅清除本订阅的已保存选择，下次连接使用订阅默认值。")
        }
    }
}

@MainActor
struct PolicyGroupsPlaneView: View {
    let store: ClashNextStore
    @State private var query = ""
    @State private var sortByRTT = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "POLICY GROUPS", title: "策略组")
                SelectionStatusView(store: store)
                if let snapshot = store.snapshot, !snapshot.orderedGroups.isEmpty {
                    Text("\(snapshot.orderedGroups.count) 个运行中策略组")
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                    ForEach(snapshot.orderedGroups) { group in
                        InstrumentRule()
                        VStack(alignment: .leading, spacing: 8) {
                            Text(group.name).font(.headline).accessibilityAddTraits(.isHeader)
                            Text("\(group.isSelectable ? "临时切换" : group.kind.uppercased()) │ 当前 \(group.now)")
                                .font(.subheadline).foregroundStyle(.secondary)
                            ScrollView(.horizontal) {
                                HStack(spacing: 6) {
                                    ForEach(group.all, id: \.self) { member in
                                        let selected = member == group.now
                                        let node = snapshot.nodes[member]
                                        let latency = node?.ewma_rtt_ms ?? node?.last_rtt_ms
                                        if group.isSelectable {
                                            Button {
                                                Task { await store.selectGroupMember(group: group.name, member: member) }
                                            } label: {
                                                Text(memberLabel(member, latency: latency, healthy: node?.healthy))
                                                    .monospacedDigit()
                                            }
                                            .buttonStyle(InstrumentButtonStyle(selected: selected))
                                            .disabled(!store.canSelectMember)
                                            .accessibilityHint("临时切换，仅本次连接生效")
                                            .accessibilityAddTraits(selected ? .isSelected : [])
                                        } else {
                                            InstrumentBadge(label: memberLabel(member, latency: latency, healthy: node?.healthy),
                                                            tone: selected ? .healthy : .neutral, showDot: selected)
                                        }
                                    }
                                }
                                .padding(2)
                            }
                            if group.isSelectable { SaveGroupSelectionRow(store: store, group: group) }
                        }
                        .padding(.vertical, 4)
                    }
                } else {
                    InstrumentEmpty(message: "启动本地混合代理或系统隧道后，这里会显示运行中的策略组及其成员。")
                }
            }
            InstrumentPlane {
                InstrumentHeading(eyebrow: "OUTBOUND NODES", title: "出站节点")
                if let snapshot = store.snapshot, !snapshot.nodes.isEmpty {
                    TextField("搜索节点或协议", text: $query).instrumentField()
                    Toggle("按探测延迟排序", isOn: $sortByRTT).toggleStyle(InstrumentToggleStyle())
                    let nodes = snapshot.nodes.values.filter {
                        query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) || $0.protocolName.localizedCaseInsensitiveContains(query)
                    }.sorted { lhs, rhs in
                        if sortByRTT, lhs.probe_rtt_ms != rhs.probe_rtt_ms {
                            return (lhs.probe_rtt_ms ?? .max) < (rhs.probe_rtt_ms ?? .max)
                        }
                        return lhs.name < rhs.name
                    }
                    if nodes.isEmpty {
                        InstrumentEmpty(message: "没有匹配的节点。请试试其他搜索词。")
                    }
                    ForEach(nodes) { node in
                        InstrumentRule()
                        NodeFourMetricRow(node: node)
                    }
                } else {
                    InstrumentEmpty(message: "配置生效并启动代理后，这里会显示节点延迟、连接计数和观测出口。")
                }
            }
        }
    }

    private func memberLabel(_ name: String, latency: UInt64?, healthy: Bool?) -> String {
        let rate = latency.map { " / \($0) ms" } ?? ""
        if healthy == false { return name + rate + " / 不健康" }
        if let latency, latency > 180 { return name + rate + " / 高延迟" }
        if let latency, latency >= 80 { return name + rate + " / 延迟偏高" }
        return name + rate
    }
}

@MainActor
struct NodeFourMetricRow: View {
    let node: RuntimeNodeSnapshotV2
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(node.name).font(.headline)
            Text("\(node.protocolName.uppercased()) │ \(healthLabel)")
                .font(.caption).foregroundStyle(.secondary)
            Text("活跃 \(node.active_connections) / 成功 \(node.success_count) / 失败 \(node.failure_count)")
                .font(.subheadline.monospacedDigit())
            if node.udp { Text("支持 UDP").font(.caption) }
            if let via = node.dialer_proxy { Text("经由 \(via)").font(.caption) }
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
                if typeSize.isAccessibilitySize {
                    GridRow { handshake }
                    GridRow { probe }
                    GridRow { average }
                    GridRow { exit }
                } else {
                    GridRow { handshake; probe }
                    GridRow { average; exit }
                }
            }
        }
        .padding(.vertical, 5)
    }

    private var healthLabel: String { node.healthy ? "健康" : "不健康" }

    private var handshake: some View { InstrumentFigure(label: "握手 RTT", value: InstrumentFormat.rtt(node.handshake_rtt_ms)) }
    private var probe: some View { InstrumentFigure(label: "探测 RTT", value: InstrumentFormat.rtt(node.probe_rtt_ms)) }
    private var average: some View { InstrumentFigure(label: "EWMA", value: InstrumentFormat.rtt(node.ewma_rtt_ms ?? node.last_rtt_ms)) }
    private var exit: some View {
        let observation = node.exit_observation
        let value = observation.map { info in info.exit_ip + (info.country_code.map { " \($0)" } ?? "") } ?? "未观测"
        return InstrumentFigure(label: "观测出口", value: value)
    }
}

@MainActor
struct LiveConnectionsPlaneView: View {
    @Bindable var store: ClashNextStore
    @State private var selectedID: UInt64?
    @FocusState private var searchFocused: Bool
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        if typeSize.isAccessibilitySize {
            stackedConnections
        } else {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 14) {
                    connectionList.frame(minWidth: 410)
                    connectionDetail.frame(width: 235)
                }
                stackedConnections
            }
        }
    }

    private var stackedConnections: some View {
        VStack(spacing: 14) {
            connectionList
            connectionDetail
        }
    }

    private var connectionDetail: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "ROUTE DETAILS", title: "路由详情")
            if let id = selectedID, let conn = store.snapshot?.connections.first(where: { $0.id == id }) {
                Text(conn.displayDestination).font(.headline).textSelection(.enabled)
                InstrumentRule()
                LabeledContent("协议", value: conn.network.uppercased())
                LabeledContent("规则", value: conn.rule)
                Text(conn.chains.joined(separator: " → ")).foregroundStyle(.secondary)
                let observation = conn.chains.reversed().compactMap { store.snapshot?.nodes[$0]?.exit_observation }.first
                LabeledContent("节点观测出口", value: observation?.exit_ip ?? "未观测")
                LabeledContent("ASN", value: observation?.asn ?? "未观测")
                Button("追踪此连接") {
                    Task {
                        await store.runTrace(connectionID: conn.id)
                        store.selectedSection = .advanced
                    }
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
            } else {
                InstrumentEmpty(message: selectedID == nil ? "选择连接后，这里会显示它的路由和观测出口。" : "此连接已结束或快照不可用。")
            }
        }
    }

    private var connectionList: some View {
        InstrumentPlane {
            if let snapshot = store.snapshot, snapshot.capabilities?.requests == true {
                InstrumentHeading(eyebrow: "RECENT REQUESTS", title: "最近请求")
                let recent = Array((snapshot.requests ?? []).suffix(12).reversed())
                if recent.isEmpty {
                    Text("未采样").foregroundStyle(.secondary)
                }
                ForEach(recent, id: \.seq) { row in
                    Text(row.label).font(.subheadline.monospacedDigit())
                }
                InstrumentRule()
            }
            InstrumentHeading(eyebrow: "LIVE CONNECTIONS", title: "实时连接")
            if let counts = store.snapshot?.counts {
                Text("活跃 \(counts.active_connections) / 代理 \(counts.proxied_connections) / 直连 \(counts.direct_connections) / 拒绝 \(counts.rejected_connections)")
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            TextField("筛选主机、IP、端口、规则或链路", text: $store.connectionSearch)
                .focused($searchFocused)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .instrumentField()
            #if os(macOS)
            Button("搜索连接") { searchFocused = true }
                .keyboardShortcut("f", modifiers: .command)
                .accessibilityHidden(true)
                .frame(width: 0, height: 0)
                .opacity(0)
            Button("筛选连接") { searchFocused = true }
                .keyboardShortcut("/", modifiers: [])
                .accessibilityHidden(true)
                .frame(width: 1, height: 1)
                .opacity(0.01)
            #endif
            InstrumentActionRow {
                ForEach(ConnectionSortOrder.allCases) { order in
                    let selected = order == store.connectionSort
                    Button(sortLabel(order)) { store.connectionSort = order }
                        .buttonStyle(InstrumentButtonStyle(selected: selected))
                        .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityLabel("连接排序")

            Text("已建立的连接保留原有出口。").font(.caption).foregroundStyle(.secondary)
            let items = store.filteredConnections
            if items.isEmpty {
                InstrumentEmpty(message: store.snapshot != nil
                    ? "当前没有符合筛选条件的活跃连接。"
                    : "本地代理或系统隧道提供快照后，这里会显示活跃连接。")
            } else {
                ForEach(items) { connection in
                    InstrumentRule()
                    connectionRow(connection)
                }
            }
        }
    }

    private func sortLabel(_ order: ConnectionSortOrder) -> String {
        switch order {
        case .throughput: "实时速率"
        case .download: "累计下载"
        case .newest: "最新"
        }
    }

    private func connectionRow(_ conn: ConnectionSnapshotV2) -> some View {
        let selected = selectedID == conn.id
        return HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text("#\(conn.id) / \(conn.network.uppercased())").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                Text(conn.displayDestination).font(.subheadline.bold()).textSelection(.enabled)
                Text("规则 \(conn.rule) │ 链路 \(conn.chains.joined(separator: " → ")) │ DNS \(conn.dns_status ?? "passthrough")")
                    .font(.caption).foregroundStyle(.secondary)
                Text("上传 \(InstrumentFormat.rate(conn.upload_bps)) / 下载 \(InstrumentFormat.rate(conn.download_bps)) / 总计 \(InstrumentFormat.bytes(conn.upload + conn.download))")
                    .font(.caption.monospacedDigit())
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Button("详情") { selectedID = conn.id }
                .buttonStyle(InstrumentButtonStyle(selected: selected, horizontalPadding: 8))
                .accessibilityAddTraits(selected ? .isSelected : [])
                .accessibilityLabel("查看 \(conn.displayDestination) 的路由详情")
        }
        .padding(.vertical, 4)
    }
}

// MARK: - Route trace, profile comparison, and diagnostics

@MainActor
struct RouteTracePlaneView: View {
    @Bindable var store: ClashNextStore
    @Environment(\.dynamicTypeSize) private var typeSize

    private let presets = ["video.sample.example", "ads.sample.example", "intranet.sample.example", "192.168.1.1"]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "ROUTE TRACE", title: "路由追踪")
                let fields = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
                fields {
                    TextField("域名或 IP 地址", text: $store.traceTarget)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .instrumentField()
                        .accessibilityIdentifier("trace-target-field")
                    TextField("端口", text: $store.tracePortText)
                        .monospacedDigit()
                        .instrumentField()
                        .frame(width: typeSize.isAccessibilitySize ? nil : 80)
                }
                InstrumentActionRow {
                    Button(store.isTracing ? "正在追踪…" : "执行追踪") {
                        Task { await store.runTrace() }
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .disabled(store.isTracing || (store.currentProfile == nil && !store.isLocalRuntimeRunning && !store.isSystemTunnelConnected))
                    .accessibilityIdentifier("run-trace-button")
                    Toggle("UDP", isOn: $store.traceIsUDP).toggleStyle(InstrumentToggleStyle())
                }
                ScrollView(.horizontal) {
                    HStack(spacing: 6) {
                        ForEach(presets, id: \.self) { sample in
                            Button(sample) {
                                store.traceTarget = sample
                                Task { await store.runTrace() }
                            }
                            .buttonStyle(InstrumentButtonStyle())
                        }
                    }
                    .padding(2)
                }
            }

            InstrumentPlane {
                InstrumentHeading(eyebrow: "TRACE RESULT", title: "追踪结果")
                if let trace = store.lastTrace {
                    InstrumentBadge(label: trace.originBadgeText, tone: trace.isLiveObserved ? .healthy : .degraded,
                                    showDot: false, textIdentifier: "trace-origin-badge")
                    if let error = trace.error {
                        InstrumentRule()
                        Label("追踪失败 / \(error.category)", systemImage: "exclamationmark.square")
                            .font(.subheadline.weight(.semibold))
                    } else {
                        traceSteps(trace)
                    }
                } else {
                    InstrumentEmpty(message: "执行追踪后，这里会显示 DNS、匹配规则和出站链路。")
                }
            }
        }
    }

    @ViewBuilder private func traceSteps(_ trace: RouteTraceV2) -> some View {
        let action = (trace.final_action ?? "pending").uppercased()
        Text("FINAL: \(action)")
            .font(.subheadline.weight(.bold).width(.expanded))
            .accessibilityIdentifier("trace-final-action")
        if let dns = trace.dns_step {
            traceRow("01 / DNS", detail: "status=\(dns.status)"
                     + (dns.mapped_fake_ip.map { " / fake_ip=\($0)" } ?? "")
                     + (dns.recovered_domain.map { " / domain=\($0)" } ?? "")
                     + (dns.resolved_ip.map { " / ip=\($0)" } ?? ""))
        }
        InstrumentRule()
        VStack(alignment: .leading, spacing: 4) {
            Text("02 / 匹配规则").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(trace.ruleSummaryLine)
                .font(.subheadline.weight(.semibold))
                .monospacedDigit()
                .accessibilityIdentifier("trace-rule-summary")
        }
        if !trace.group_hops.isEmpty {
            let chain = trace.group_hops.map { "\($0.group) [\($0.kind)] → \($0.selected)" }.joined(separator: "  /  ")
            traceRow("03 / 策略组", detail: chain)
        }
        if !trace.outbound_chain.isEmpty {
            let hops = trace.outbound_chain.map { hop in
                let latency = (hop.ewma_rtt_ms ?? hop.rtt_ms).map { " (\($0) ms)" } ?? ""
                return "\(hop.node) <\(hop.protocolName)>\(latency)"
            }.joined(separator: "  →  ")
            traceRow("04 / 出站链路", detail: hops)
        }
    }

    @ViewBuilder private func traceRow(_ title: String, detail: String) -> some View {
        InstrumentRule()
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(detail).font(.subheadline.monospacedDigit()).textSelection(.enabled)
        }
    }
}

@MainActor
struct ProfileDiffPlaneView: View {
    let store: ClashNextStore
    let onOpenDiffFile: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "PROFILE COMPARISON", title: "配置对比")
                Text("在应用候选配置前，与当前配置进行离线对比。结果不会显示凭据、UUID 或私钥。")
                    .font(.subheadline).foregroundStyle(.secondary)
                InstrumentActionRow {
                    Button(action: onOpenDiffFile) { Label("对比文件…", systemImage: "doc.badge.gearshape") }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    Button {
                        Task { await store.compareWithSampleCanary() }
                    } label: {
                        Label("对比示例变更", systemImage: "arrow.left.arrow.right")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                }
            }
            if let diff = store.lastProfileDiff {
                diffResult(diff)
            }
        }
    }

    private func diffResult(_ diff: ProfileDiffV2) -> some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "COMPARISON RESULT", title: "对比结果")
            Text("SHA-256 \((diff.old_profile_id ?? "—").prefix(12))… → \((diff.new_profile_id ?? "—").prefix(12))…")
                .font(.caption.monospaced()).textSelection(.enabled)
            if diff.mode_changed {
                InstrumentBadge(label: "路由模式已变更", tone: .degraded)
            } else if let mode = diff.new_mode {
                InstrumentBadge(label: "路由模式 / \(mode.uppercased())", tone: .neutral, showDot: false)
            }
            if let nodes = diff.nodes, let groups = diff.groups, let rules = diff.rules {
                InstrumentRule()
                Text("节点 +\(nodes.added.count) / −\(nodes.removed.count) / Δ\(nodes.changed.count) / \(nodes.unchanged_count) 项未变")
                Text("策略组 +\(groups.added.count) / −\(groups.removed.count) / Δ\(groups.changed.count) │ 规则 \(rules.old_count) → \(rules.new_count)")
            }
            if !diff.target_changes.isEmpty {
                InstrumentRule()
                Text("样本路由变化 \(diff.target_changes.count)/\(diff.evaluated_targets)").font(.subheadline.bold())
                ForEach(diff.target_changes) { shift in
                    InstrumentRule()
                    VStack(alignment: .leading, spacing: 4) {
                        Text(shift.target).font(.subheadline.weight(.semibold))
                        Text("\(shift.old_rule_target ?? shift.old_rule_status) (\(shift.old_final_action ?? "—")) → \(shift.new_rule_target ?? shift.new_rule_status) (\(shift.new_final_action ?? "—"))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .font(.subheadline.monospacedDigit())
    }
}

@MainActor
struct DoctorDiagnosticsPlaneView: View {
    let store: ClashNextStore
    let onExportDiagnostics: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "RUNTIME DIAGNOSTICS", title: "运行诊断")
                Text("已编译的 CNRB 规则使用只读内存映射。清理缓存会释放运行时的动态缓存条目。")
                    .font(.subheadline).foregroundStyle(.secondary)
                if let summary = store.lastMemoryTrimSummary {
                    Text(summary).font(.caption.monospacedDigit())
                }
                InstrumentActionRow {
                    Button(action: onExportDiagnostics) { Label("导出脱敏 JSON…", systemImage: "square.and.arrow.up") }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    Button {
                        InstrumentFormat.copyToClipboard(store.redactedDiagnosticsString())
                    } label: {
                        Label("复制脱敏 JSON", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    Button {
                        Task { await store.triggerMemoryWarningTrim() }
                    } label: {
                        Label("清理动态缓存", systemImage: "memorychip")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                }
            }

            InstrumentPlane {
                InstrumentHeading(eyebrow: "RUNTIME EVENTS", title: "运行事件")
                if let events = store.snapshot?.events, !events.isEmpty {
                    Text("已脱敏 / 显示最近 \(min(events.count, 12)) 条，共 \(events.count) 条")
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    ForEach(events.suffix(12).reversed()) { event in
                        InstrumentRule()
                        VStack(alignment: .leading, spacing: 3) {
                            Text("#\(event.seq) / \(event.kind)").font(.subheadline.bold()).monospacedDigit()
                            Text("\(event.subject) │ \(event.detail)").font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                } else {
                    InstrumentEmpty(message: "运行时记录事件后，这里会显示最近的脱敏事件。")
                }
            }
        }
    }
}

@MainActor
struct ClientSettingsView: View {
    let store: ClashNextStore
    #if CN_NATIVE_SCRIPTS
    let isScriptSettingsSelected: @MainActor () -> Bool
    private var reviewScriptsFirst: Bool {
        #if os(macOS)
        let args = ProcessInfo.processInfo.arguments
        guard let flag = args.firstIndex(of: "--review-page"), args.indices.contains(flag + 1) else { return false }
        return args[flag + 1] == "scripts"
        #else
        return false
        #endif
    }
    #endif
    @AppStorage("client.appearance") private var appearance = ClientAppearance.system
    #if os(macOS)
    @AppStorage("client.menuRate") private var menuRate = false
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            #if CN_NATIVE_SCRIPTS
            if reviewScriptsFirst && isScriptSettingsSelected() {
                EndfieldCronSettingsPlane(isSettingsSelected: isScriptSettingsSelected)
                    .onAppear {
                        FileHandle.standardOutput.write(Data("CN_SCRIPT_PANEL_READY\n".utf8))
                    }
            }
            #endif
            InstrumentPlane {
                InstrumentHeading(eyebrow: "APPEARANCE", title: "外观")
                InstrumentActionRow {
                    ForEach(ClientAppearance.allCases, id: \.self) { option in
                        let selected = appearance == option
                        Button(option.rawValue) { appearance = option }
                            .buttonStyle(InstrumentButtonStyle(selected: selected))
                            .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
                .accessibilityElement(children: .contain)
                .accessibilityLabel("主题")
                #if os(macOS)
                InstrumentRule()
                Toggle("菜单栏显示下载速率", isOn: $menuRate).toggleStyle(InstrumentToggleStyle())
                #endif
            }
            ProfileSyncPlane(store: store)
            TakeoverSettingsPlane(store: store)
            #if CN_NATIVE_SCRIPTS
            if !reviewScriptsFirst && isScriptSettingsSelected() {
                EndfieldCronSettingsPlane(isSettingsSelected: isScriptSettingsSelected)
            }
            #endif
            RuntimePreferencesPlane(store: store)
            InstrumentPlane {
                InstrumentHeading(eyebrow: "NETWORK STATUS", title: "网络状态")
                LabeledContent("监听地址", value: store.snapshot?.takeover.listen_addr ?? "未观测")
                InstrumentRule()
                LabeledContent("系统隧道", value: store.systemTunnelStatusLabel)
                InstrumentRule()
                LabeledContent("网络范围", value: store.snapshot?.takeover.network_scope ?? "未观测")
            }
        }
    }
}

@MainActor
private struct RuntimePreferencesPlane: View {
    let store: ClashNextStore
    @Environment(\.scenePhase) private var phase

    private func choices<Value: Equatable>(_ title: String, key: WritableKeyPath<RuntimeSettings, Value?>,
                                           options: [(String, Value?)]) -> some View {
        VStack(alignment: .leading) {
            Text(title)
            InstrumentActionRow {
                ForEach(options.indices, id: \.self) { index in
                    let (label, value) = options[index]
                    let selected = store.runtimeSettings[keyPath: key] == value
                    Button(label) {
                        Task { await store.saveSettings { $0[keyPath: key] = value } }
                    }
                    .buttonStyle(InstrumentButtonStyle(selected: selected))
                    .accessibilityLabel("\(title)，\(label)")
                    .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
        }
    }

    var body: some View {
        let switches: [(String, Bool?)] = [("跟随订阅", nil), ("开启", true), ("关闭", false)]
        InstrumentPlane {
            InstrumentHeading(eyebrow: "LOCAL SETTINGS", title: "本机运行设置")
            if !store.settingsFeedback.isEmpty { Text(store.settingsFeedback) }
            switch store.settingsAdoption {
            case .offline: EmptyView()
            case .unobserved: Text("未确认当前连接采用的设置。").font(.caption).foregroundStyle(.secondary)
            case .pending: Text("部分设置待重连生效。").font(.caption).foregroundStyle(.secondary)
            case .applied: Text("当前连接已采用已保存的设置。").font(.caption).foregroundStyle(.secondary)
            }
            Text("路由模式 / 运行中：\(store.activeMode?.upperLabel ?? "—")")
            InstrumentActionRow {
                Button("跟随订阅") { Task { await store.saveRoutingMode(nil) } }
                    .buttonStyle(InstrumentButtonStyle(selected: store.runtimeSettings.routingMode == nil))
                ForEach(RoutingModeOption.allCases) { option in
                    let selected = store.runtimeSettings.routingMode == option.slug
                    Button(option.title) { Task { await store.saveRoutingMode(option) } }
                        .buttonStyle(InstrumentButtonStyle(selected: selected))
                        .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
            Text("网络与 DNS 设置在下次连接时生效。").font(.caption).foregroundStyle(.secondary)
            choices("网络 · IPv6", key: \.networkIPv6, options: switches)
            InstrumentRule()
            InstrumentHeading(eyebrow: "ADVANCED DNS", title: "高级 DNS")
            LabeledContent("运行中的 DNS", value: store.snapshot.map { $0.takeover.dns_enabled ? "开启" : "关闭" } ?? "未观测")
                .accessibilityIdentifier("dns-live-state")
            choices("DNS · IPv6", key: \.ipv6, options: switches)
            choices("DNS 开关", key: \.enabled, options: switches)
            if store.runtimeSettings.enabled == false { Text("系统 VPN 需要开启 DNS。").font(.caption) }
            choices("DNS 增强模式", key: \.mode, options: [("跟随订阅", nil), ("Fake-IP", "fake-ip"), ("Redir-Host", "redir-host")])
            choices("Fake-IP 排除单标签主机名", key: \.excludeSimpleHostnames, options: switches)
            ForEach(DNSField.allCases, id: \.self) { field in
                InstrumentRule()
                DNSSettingRow(store: store, field: field)
            }
        }
        .disabled(!store.canEditMode)
        // Another process may have replaced the file while this window was away.
        .task(id: phase) {
            if phase == .active { await store.reloadSettings() }
        }
    }
}

/// Settings › 接管方式. Picking an option is a draft; saving explains the impact first.
@MainActor
struct TakeoverSettingsPlane: View {
    let store: ClashNextStore
    @State private var draft: TakeoverMethod?
    @State private var confirmReconnect = false

    var body: some View {
        let current = store.takeoverMethod
        let selected = draft ?? current
        InstrumentPlane {
            InstrumentHeading(eyebrow: "TAKEOVER", title: "接管方式")
            ForEach(TakeoverMethod.allCases) { method in
                Button {
                    draft = method == current ? nil : method
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(method.title + (method == current ? "（正在使用）" : ""))
                        Text(method.scope).font(.caption).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(InstrumentButtonStyle(selected: selected == method))
                .accessibilityAddTraits(selected == method ? .isSelected : [])
                .accessibilityIdentifier("takeover-\(method.rawValue)")
            }
            if current == .tun && draft == nil {
                InstrumentRule()
                #if os(macOS) && CN_MACOS_DIRECT
                Text("Direct 版需由 App 启动隧道，不支持按需连接。")
                    .font(.caption).foregroundStyle(.secondary)
                #else
                Toggle("按需连接", isOn: Binding(
                    get: { store.onDemandEnabled },
                    set: { enabled in Task { await store.setOnDemand(enabled) } }
                ))
                .toggleStyle(InstrumentToggleStyle())
                .disabled(store.savingOnDemand || store.isTunnelBusy || (!store.onDemandEnabled && !store.canEnableOnDemand))
                .accessibilityIdentifier("tunnel-on-demand")
                Text(store.savingOnDemand ? "正在核对系统规则…" : store.canEnableOnDemand || store.onDemandEnabled
                     ? "所有网络 · 使用上次保存的 VPN 配置。手动断开或切换接管方式时关闭。"
                     : "需先连接并授权系统 VPN，且不在编辑配置。")
                    .font(.caption).foregroundStyle(.secondary)
                #endif
                if store.hasOnDemandRules && !store.onDemandEnabled {
                    Button("清除现有按需规则") { Task { await store.setOnDemand(false) } }
                        .buttonStyle(InstrumentButtonStyle())
                        .disabled(store.savingOnDemand || store.isTunnelBusy)
                }
            }
            if let draft {
                InstrumentRule()
                Text(store.connectionPhase == .on
                     ? "保存后会断开并用新方式重新连接，约 2 秒中断。"
                     : "保存后下次连接生效。")
                    .font(.caption)
                InstrumentActionRow {
                    Button("保存") {
                        if store.connectionPhase == .on {
                            confirmReconnect = true
                        } else {
                            Task { await store.saveTakeoverMethod(draft); self.draft = nil }
                        }
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .disabled(store.savingOnDemand || store.isTunnelBusy)
                    .accessibilityIdentifier("takeover-save")
                    Button("取消") { self.draft = nil }
                        .buttonStyle(InstrumentButtonStyle())
                }
            }
        }
        .confirmationDialog("断开并重新连接？", isPresented: $confirmReconnect, titleVisibility: .visible) {
            Button("断开并重连") {
                if let draft { Task { await store.saveTakeoverMethod(draft); self.draft = nil } }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("切换接管方式会中断当前连接约 2 秒。")
        }
    }
}

@MainActor
struct RuntimeSummaryCard: View {
    let store: ClashNextStore

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "RUNTIME SNAPSHOT", title: "运行时快照")
            let exit = store.snapshot?.nodes.values.compactMap(\.exit_observation).max { $0.observed_unix_ms < $1.observed_unix_ms }
            LabeledContent("运行引擎", value: store.snapshot?.engine ?? "等待快照")
            InstrumentRule()
            LabeledContent("已保存的设置", value: store.settingsAdoption.sessionLabel)
                .accessibilityIdentifier("settings-adoption")
            InstrumentRule()
            LabeledContent("最近观测出口", value: exit?.exit_ip ?? "未观测")
            InstrumentRule()
            LabeledContent("ASN", value: exit?.asn ?? "未观测")
            InstrumentRule()
            LabeledContent("运行规则", value: store.snapshot.map { String($0.rule_count) } ?? "等待快照")
            InstrumentRule()
            LabeledContent("活跃连接", value: store.snapshot.map { String($0.counts.active_connections) } ?? "等待快照")
        }
        .monospacedDigit()
    }
}
