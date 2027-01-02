import Foundation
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
        #if DEBUG && (os(macOS) || targetEnvironment(simulator))
        .onChange(of: store.connectionPhase == .on && store.snapshot?.takeover.proxy_listening == true ? colorScheme : nil, initial: true) { _, scheme in
            if let scheme, ProcessInfo.processInfo.arguments.contains("--review-page") {
                let theme = scheme == .dark ? "Dark" : "Light"
                FileHandle.standardOutput.write(Data("CN_REVIEW_READY \(theme)\n".utf8))
                FileHandle.standardOutput.write(Data("CN_PORT \(store.localProxyPort)\n".utf8))
                #if os(macOS)
                if store.selectedSection == .overview,
                   let log = ProcessInfo.processInfo.environment["CN_REVIEW_LOG"] {
                    Task { @MainActor in
                        guard let window = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }) else { return }
                        let original = window.frame
                        defer { window.setFrame(original, display: true) }
                        for width in [1440, 1280, 1180, 1024, 900] {
                            let size = NSSize(width: CGFloat(width), height: 960)
                            window.setContentSize(size)
                            window.contentView?.layoutSubtreeIfNeeded()
                            try await Task.sleep(for: .milliseconds(400))
                            guard let actual = window.contentView?.bounds.width, abs(actual - size.width) < 1 else { return }
                            FileHandle.standardOutput.write(Data("CN_WIDTH \(width)\n".utf8))
                            for _ in 0..<100 {
                                if FileManager.default.fileExists(atPath: "\(log).\(width)") { break }
                                try await Task.sleep(for: .milliseconds(100))
                            }
                        }
                    }
                }
                #endif
            }
        }
        #endif
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                Task { await store.refreshTunnelPreferences() }
            }
        }
    }

    private func triggerDiagnosticsExport() {
        exportDocument = RedactedDiagnosticsDocument(data: store.redactedDiagnosticsData())
        showingDiagnosticsExporter = true
    }
}

// MARK: - Shared routing and session controls

@MainActor
struct RoutingModeSelectorStrip: View {
    let store: ClashNextStore
    var body: some View {
        let running = store.isLocalRuntimeRunning || store.isSystemTunnelConnected
        VStack(alignment: .leading, spacing: 4) {
            InstrumentActionRow {
                Text("临时").font(InstrumentType.text(.caption))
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
                    .accessibilityLabel("临时切换为\(option.title)")
                    .accessibilityAddTraits(selected ? .isSelected : [])
                    .accessibilityIdentifier(option.accessibilityID)
                }
                Menu {
                    Button("跟随订阅") { Task { await store.saveRoutingMode(nil) } }
                    ForEach(RoutingModeOption.allCases) { option in
                        Button("保存为\(option.title)模式") { Task { await store.saveRoutingMode(option) } }
                    }
                } label: {
                    Label("保存路由模式", systemImage: "square.and.arrow.down").labelStyle(.iconOnly)
                        .frame(minWidth: InstrumentLayout.minimumTarget, minHeight: InstrumentLayout.minimumTarget)
                }
                .help("保存路由模式到本机")
                .accessibilityIdentifier("save-routing-mode")
            }
            Text("已保存 / \(store.savedModeLabel)")
                .font(InstrumentType.text(.caption)).accessibilityIdentifier("saved-mode-readout")
            if !store.modeFeedback.isEmpty { Text(store.modeFeedback).font(InstrumentType.text(.caption)) }
        }
        .disabled(!store.canEditMode)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("路由模式")
    }
}



@MainActor
struct QuickTakeoverMenu: View {
    let store: ClashNextStore
    var compact = false

    var body: some View {
        Menu {
            ForEach(TakeoverMethod.allCases) { method in
                if method == store.takeoverMethod {
                    Label(method.setupTitle, systemImage: "checkmark")
                } else if store.takeoverNeedsConfirmation {
                    Menu(method.setupTitle) {
                        Button(store.hasOnDemandRules ? "关闭按需连接并切换" : "断开并重连") {
                            Task { await store.saveTakeoverMethod(method, confirmed: true) }
                        }
                    }
                } else {
                    Button(method.setupTitle) { Task { await store.saveTakeoverMethod(method) } }
                }
            }
        } label: {
            if compact {
                Text(store.takeoverMethod.title)
            } else {
                Label(store.takeoverMethod.title, systemImage: "arrow.left.arrow.right")
            }
        }
        .disabled(!store.canChangeTakeover)
        .accessibilityLabel("接管方式，" + store.takeoverMethod.title)
        .accessibilityIdentifier("quick-takeover")
    }
}

@MainActor
struct LocalRewriteControl: View {
    let store: ClashNextStore
    let session: UUID
    @State private var presented = false

    var body: some View {
        Button {
            presented = true
        } label: {
            Label(store.localRewriteStatus?.enabled == true ? "本次重写已启用" : "本次连接重写",
                  systemImage: "arrow.triangle.branch")
        }
        .buttonStyle(InstrumentButtonStyle())
        .accessibilityIdentifier("local-rewrite-open")
        .sheet(isPresented: $presented) { LocalRewriteSheet(store: store, session: session) }
    }
}

@MainActor
private struct LocalRewriteSheet: View {
    let store: ClashNextStore
    let session: UUID
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var review: LocalRewrite.Review?
    @State private var message = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: "LOCAL HTTP", section: .rewrite, title: "本次连接重写")
                Spacer()
                Button { dismiss() } label: { Image(systemName: "xmark") }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityLabel("关闭").help("关闭")
                    .accessibilityIdentifier("local-rewrite-close")
            }
            InstrumentRule()
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(verbatim: "127.0.0.1:\(store.localProxyPort) / Mixed")
                        .font(InstrumentType.text(.subheadline).monospacedDigit().bold())
                    Text("仅限自有或已获授权的明文 HTTP/1.x 流量。不解密 HTTPS，不处理 VPN 流量。断开或替换配置后授权失效。")
                        .font(InstrumentType.text(.subheadline))
                    if let status = store.localRewriteStatus {
                        current(status)
                    }
                    if !message.isEmpty {
                        Text(message).font(InstrumentType.text(.subheadline)).accessibilityIdentifier("local-rewrite-message")
                    }
                    if store.isRewriteBusy { ProgressView() }
                    InstrumentRule()
                    if let review {
                        candidate(review)
                    } else {
                        Button("审阅已开启的模块", systemImage: "doc.text.magnifyingglass") {
                            Task { await run(.review) }
                        }
                        .buttonStyle(InstrumentButtonStyle())
                        .disabled(!store.canReviewRewrite)
                        .accessibilityIdentifier("local-rewrite-review")
                        Text("保存模块和离线试匹配不会启用重写。编辑模块前请先断开连接。")
                            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            InstrumentRule()
            InstrumentActionRow {
                Button("刷新命中", systemImage: "arrow.clockwise") { Task { await run(.status) } }
                    .accessibilityIdentifier("local-rewrite-refresh")
                if let status = store.localRewriteStatus, !status.counts.isEmpty {
                    Button("撤销授权", systemImage: "stop.circle") {
                        Task { await run(.revoke(status.generation)) }
                    }
                    .accessibilityIdentifier("local-rewrite-revoke")
                }
            }.buttonStyle(InstrumentButtonStyle())
        }
        .padding(18)
        #if os(macOS)
        .frame(width: 580, height: 560)
        #endif
        .privacySensitive()
        .opacity(phase == .active ? 1 : 0)
        .disabled(store.isRewriteBusy || phase != .active)
        .interactiveDismissDisabled(store.isRewriteBusy)
        .onChange(of: phase) { _, phase in if phase != .active { review = nil } }
        .task { await run(.status) }
    }

    @ViewBuilder private func current(_ status: LocalRewrite.Status) -> some View {
        Text(status.enabled ? "当前已启用" : "当前未启用").font(InstrumentType.text(.headline))
            .accessibilityIdentifier("local-rewrite-state")
        if !status.counts.isEmpty {
            Text(verbatim: "已加载规则 / \(status.counts.summary)").font(InstrumentType.text(.subheadline).monospacedDigit())
                .accessibilityIdentifier("local-rewrite-counts")
        }
        Text(verbatim: "实际命中\n\(status.hits.summary)").font(InstrumentType.text(.subheadline).monospacedDigit())
            .accessibilityIdentifier("local-rewrite-hits")
    }

    @ViewBuilder private func candidate(_ review: LocalRewrite.Review) -> some View {
        Text("待加载 / 尚未应用").font(InstrumentType.text(.headline))
        Text(verbatim: review.report.summary).font(InstrumentType.text(.subheadline).monospacedDigit())
            .accessibilityIdentifier("local-rewrite-candidate")
        if review.report.counts.isEmpty {
            Text("没有可加载的重写规则。请断开后检查本机模块。")
        } else {
            Text("靠后的模块优先。确认后仅加载这次审阅的版本，并重新计数。模块变化不会自动生效，重新加载需再次确认。")
                .font(InstrumentType.text(.subheadline))
        }
        InstrumentActionRow {
            Button("取消审阅") { self.review = nil }
                .buttonStyle(InstrumentButtonStyle())
                .accessibilityIdentifier("local-rewrite-cancel")
            if !review.report.counts.isEmpty {
                Button(store.localRewriteStatus?.enabled == true ? "确认重新加载" : "确认本次启用") {
                    Task { await run(.activate(review)) }
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                .disabled(!store.canReviewRewrite)
                .accessibilityIdentifier("local-rewrite-confirm")
            }
        }
    }

    private func run(_ action: LocalRewrite.Action) async {
        if case .activate = action, phase != .active { return }
        message = ""
        review = nil
        do {
            let result = try await store.localRewrite(action, session: session)
            if phase == .active { review = result }
        } catch {
            if case .status = action {
                message = "无法确认本次重写状态，请重新刷新。"
            } else {
                try? await store.localRewrite(.status, session: session)
                switch error as? LocalModules.Failure {
                case .conflict: message = "连接或模块版本已变化，请重新审阅。"
                case .invalid: message = "无法加载重写规则，请检查已开启的模块。文件型本地映射不受支持。"
                default: message = "操作未确认，请刷新状态后重试。"
                }
            }
        }
    }
}

@MainActor
struct ConnectionSwitch: View {
    enum Placement { case hub, statusMenu }
    let store: ClashNextStore
    let placement: Placement
    @State private var pendingDisconnect: ConnectionSwitchTarget?

    private func activate(_ chosen: ConnectionSwitchTarget) {
        Task { await store.activateConnectionSwitch(chosen) }
    }

    var body: some View {
        let current = store.connectionTarget
        let phase = current.phase
        let method = current.method
        let enabled = store.canToggleConnection
        let control = Button(current.title(enabled: enabled)) {
            if phase == .on { pendingDisconnect = current }
            else { activate(current) }
        }
        .buttonStyle(SignalPill(primary: true, hub: placement == .hub, busy: phase == .connecting || phase == .stopping))
        .disabled(!enabled)
        .accessibilityValue("\(method.title)，\(store.connectionReadout)")
        .accessibilityIdentifier(method == .localPort ? "toggle-local-runtime" : "connection-switch")

        let question = Text("是否断开连接？")
        let message = Text("断开后，流量不再经过 ClashNext。")
        Group {
            switch placement {
            case .hub:
                control.confirmationDialog(question, isPresented: Binding(
                    get: { pendingDisconnect != nil }, set: { if !$0 { pendingDisconnect = nil } }
                ), titleVisibility: .visible, presenting: pendingDisconnect) { chosen in
                    Button("断开连接") { activate(chosen) }
                        .accessibilityIdentifier("confirm-disconnect")
                    Button("取消", role: .cancel) {}
                } message: { _ in message }
            case .statusMenu:
                // Keep confirmation inside the transient MenuBarExtra window.
                VStack(alignment: .leading, spacing: 8) {
                    if let chosen = pendingDisconnect {
                        question.bold().accessibilityIdentifier("menu-disconnect-question")
                        message.font(InstrumentType.text(.caption))
                        InstrumentActionRow {
                            Button("取消", role: .cancel) { pendingDisconnect = nil }
                                .buttonStyle(InstrumentButtonStyle())
                                .accessibilityIdentifier("menu-disconnect-cancel")
                            Button("断开连接") {
                                pendingDisconnect = nil
                                activate(chosen)
                            }
                            .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                            .disabled(!enabled || chosen != current)
                            .accessibilityIdentifier("menu-disconnect-confirm")
                        }
                    } else {
                        InstrumentActionRow {
                            QuickTakeoverMenu(store: store)
                            control
                        }
                    }
                }
                .onDisappear { pendingDisconnect = nil }
            }
        }
        .onChange(of: current) { _, _ in pendingDisconnect = nil }
    }
}

@MainActor
struct ThroughputCard: View {
    @Bindable var store: ClashNextStore
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let traffic = store.snapshot?.traffic
        InstrumentPlane(strongRule: true, padding: 16) {
            InstrumentHeading(eyebrow: "TRAFFIC", section: .traffic, title: "实时流量")
            let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(alignment: .top, spacing: 8))
            layout {
                InstrumentFigure(label: "下载速率", value: InstrumentFormat.rate(traffic?.down_bps), prominent: true)
                InstrumentFigure(label: "上传速率", value: InstrumentFormat.rate(traffic?.up_bps), prominent: true)
            }
            InstrumentRule()
            LabeledContent("本次连接下载 / 上传") {
                Text("\(InstrumentFormat.bytes(traffic?.bytes_downloaded)) / \(InstrumentFormat.bytes(traffic?.bytes_uploaded))").instrumentReading(.caption)
            }.font(InstrumentType.text(.caption))
            LabeledContent("活跃连接") {
                Text(store.snapshot.map { String($0.counts.active_connections) } ?? "—").instrumentReading(.caption)
            }.font(InstrumentType.text(.caption))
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
            InstrumentHeading(eyebrow: "NETWORK TAKEOVER", section: .settings, title: "网络接管")
            InstrumentRule()
            VStack(alignment: .leading, spacing: 8) {
                LabeledContent("本地混合代理") {
                    if store.isLocalRuntimeRunning { Text(verbatim: "127.0.0.1:\(store.localProxyPort)").font(.subheadline.monospaced()) }
                    else { Text("未运行") }
                }.font(InstrumentType.text(.subheadline))
                Text("HTTP / SOCKS5").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                if let pool = store.snapshot?.takeover.fake_ip_pool {
                    Text("Fake-IP / IPv4 \(pool.ipv4_used)/\(pool.ipv4_capacity) / IPv6 \(pool.ipv6_used)/\(pool.ipv6_capacity)")
                        .font(InstrumentType.text(.caption).monospacedDigit()).foregroundStyle(InstrumentSecondaryInk())
                }
                Button("复制代理环境变量") { InstrumentFormat.copyToClipboard(store.proxyEnvCommand) }
                    .buttonStyle(InstrumentButtonStyle())
                    .disabled(!store.isLocalRuntimeRunning)
            }
            InstrumentRule()
            VStack(alignment: .leading, spacing: 8) {
                Text(TakeoverMethod.tun.setupTitle).font(InstrumentType.text(.subheadline).bold())
                Text(store.systemTunnelStatusLabel).font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
                if let notice = store.tunnelNotice {
                    Text(notice).font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                }
            }
            #if os(macOS)
            InstrumentRule()
            Text("系统代理命令").font(InstrumentType.text(.subheadline).bold())
            Text(store.isLocalRuntimeRunning ? store.macOSSystemProxyCommand : "请先启动本地代理。")
                .font(store.isLocalRuntimeRunning ? .caption.monospaced() : InstrumentType.text(.caption))
                .foregroundStyle(InstrumentSecondaryInk())
                .textSelection(.enabled)
            Button("复制 networksetup 命令") { InstrumentFormat.copyToClipboard(store.macOSSystemProxyCommand) }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!store.isLocalRuntimeRunning)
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
                    .font(InstrumentType.text(.caption).weight(.bold))
                    .frame(width: 24, height: 24)
                    .foregroundStyle(warning ? InstrumentPalette.onSignal : palette.inkPrimary)
                    .background(warning ? palette.signal : palette.recessed)
                    .accessibilityHidden(true)
                Text(message).font(InstrumentType.text(.subheadline)).foregroundStyle(palette.inkPrimary)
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
struct ProfileChangeSummary: View {
    let diff: ProfileDiffV2
    let source: String

    var body: some View {
        let range = diff.sourceRange
        VStack(alignment: .leading, spacing: 5) {
            Text("原文对照 / \(source)")
                .font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("profile-source-origin")
            Text(verbatim: range.reading).accessibilityIdentifier("profile-source-range")
            if case .changed = range {
                Text("对照包含注释和换行。范围内可能有未修改的行。")
                    .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            }
            InstrumentRule().padding(.vertical, 4)
            if let old = diff.old_mode, let new = diff.new_mode,
               let before = RoutingModeOption(slug: old), let after = RoutingModeOption(slug: new) {
                Text("原文模式 \(before.title) → \(after.title)")
            }
            if let nodes = diff.nodes {
                Text("节点 +\(nodes.added.count) / −\(nodes.removed.count) / 修改 \(nodes.changed.count) / 未变 \(nodes.unchanged_count)")
            }
            if let groups = diff.groups {
                Text("策略组 +\(groups.added.count) / −\(groups.removed.count) / 修改 \(groups.changed.count)")
            }
            if let rules = diff.rules {
                Text(verbatim: rules.changeReading).accessibilityIdentifier("profile-rule-change")
            }
            Text(verbatim: diff.sampleReading).foregroundStyle(InstrumentSecondaryInk())
            ForEach(diff.settingChangeRows, id: \.self) { row in Text(verbatim: row).privacySensitive() }
        }
        .font(InstrumentType.text(.subheadline).monospacedDigit())
        .fixedSize(horizontal: false, vertical: true)
    }
}

@MainActor
struct PendingDiffBannerView: View {
    let store: ClashNextStore

    var body: some View {
        if let next = store.pendingReplacementProfile, let diff = store.pendingReplacementDiff {
            let undo = store.pendingSourceUndo
            InstrumentPlane {
                InstrumentHeading(eyebrow: undo ? "UNDO EDIT" : "REPLACEMENT PREVIEW", section: .profiles, title: undo ? "撤销编辑" : "替换预览")
                Text(verbatim: next.sourceName).font(InstrumentType.text(.headline)).privacySensitive()
                ProfileChangeSummary(diff: diff, source: store.pendingComparisonSource)
                if store.pendingSourceEdit {
                    Text("仅更换本次会话，不写入文件或系统隧道。下次手动连接生效。")
                        .font(InstrumentType.text(.callout)).fixedSize(horizontal: false, vertical: true)
                }
                InstrumentActionRow {
                    Button(undo ? "确认撤销编辑" : "应用替换") { Task { await store.confirmPendingReplacement() } }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityIdentifier("confirm-import-replacement")
                        .disabled(store.isCheckingProfile || ((store.pendingSourceEdit || store.pendingManagedOpen) && !store.offlineForEditing))
                    Button(undo ? "取消撤销" : "放弃替换") { store.discardPendingReplacement() }
                        .disabled(store.isCheckingProfile)
                        .buttonStyle(InstrumentButtonStyle())
                        .accessibilityIdentifier("discard-import-replacement")
                }
            }
        }
    }
}
@MainActor
struct SourceUndoButton: View {
    let store: ClashNextStore

    var body: some View {
        if let session = store.sourceUndoSession {
            Button("撤销上次编辑…", systemImage: "arrow.uturn.backward") {
                Task { await store.reviewSourceUndo(session: session) }
            }
            .disabled(!store.canReviewSourceUndo)
            .accessibilityIdentifier("source-undo-review")
        }
    }
}

@MainActor
private struct ProfileSourceEditor: View {
    let store: ClashNextStore
    @Environment(\.scenePhase) private var phase
    @State private var showRules = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        Group {
            if typeSize.isAccessibilitySize {
                ScrollView { editor.frame(minHeight: 640) }.scrollDismissesKeyboard(.interactively)
            } else {
                editor
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 520, idealWidth: 720, minHeight: 420, idealHeight: 560)
        #endif
    }

    private var editor: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: showRules ? "RULES" : "SOURCE", section: showRules ? .rules : .profiles, title: showRules ? "规则列表" : "编辑源文本")
                Spacer()
                if store.currentProfile?.format == .clash {
                    Button { showRules.toggle() } label: {
                        Label(showRules ? "源文本" : "规则列表", systemImage: showRules ? "doc.text" : "list.number")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    .disabled(store.isCheckingProfile)
                    .accessibilityIdentifier("source-toggle-rules")
                }
            }
            Text(store.offlineForEditing ? store.sourceFeedback : "请先断开连接。")
                .font(InstrumentType.text(.callout))
                .accessibilityIdentifier("source-feedback")
            if showRules {
                ClashDraftRules(store: store)
                    .frame(minHeight: typeSize.isAccessibilitySize ? 320 : nil)
                    .privacySensitive()
                    .opacity(phase == .active ? 1 : 0)
                    .disabled(store.isCheckingProfile || !store.offlineForEditing)
            } else {
                if store.currentProfile?.format == .clash {
                    ClashDraftFields(store: store, revision: store.draftRevision)
                        .id(store.draftRevision)
                        .disabled(store.isCheckingProfile || !store.offlineForEditing)
                        .privacySensitive()
                        .opacity(phase == .active ? 1 : 0)
                    InstrumentRule()
                }
                TextEditor(text: Binding(get: { store.sourceDraft ?? "" }, set: { store.updateSourceDraft($0) }))
                    .font(.body.monospaced())
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .frame(minHeight: typeSize.isAccessibilitySize ? 220 : nil)
                    .privacySensitive()
                    .opacity(phase == .active ? 1 : 0)
                    .disabled(store.isCheckingProfile || !store.offlineForEditing)
                    .accessibilityLabel("配置源文本")
                    .accessibilityIdentifier("source-text")
            }
            InstrumentActionRow {
                if store.canUndoField {
                    Button { store.undoLastField() } label: {
                        Image(systemName: "arrow.uturn.backward").frame(minWidth: 44, minHeight: 44)
                    }
                    .accessibilityLabel("撤销上次字段修改")
                    .accessibilityIdentifier("source-undo-field")
                    .help("撤销上次字段修改")
                }
                if !showRules && store.canRestoreOriginalDraft {
                    Button("恢复编辑前原文") { [revision = store.draftRevision] in
                        store.restoreOriginalDraft(revision: revision)
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityIdentifier("source-restore-original")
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
    }
}

@MainActor
private struct ClashDraftRules: View {
    private struct PageID: Hashable {
        let revision: UUID
        let offset: Int
    }
    let store: ClashNextStore
    @State private var offset = 0
    @State private var loaded: PageID?
    @State private var page: ProfileInspector.RulePage?
    @State private var selected: Int?
    @State private var value = ""
    @State private var destination = ""
    @State private var confirmDeletion = false

    private var id: PageID { PageID(revision: store.draftRevision, offset: offset) }
    private var size: Int { ProfileInspector.FieldPage.size }

    var body: some View {
        let request = id
        VStack(alignment: .leading, spacing: 8) {
            if loaded != request { ProgressView("读取规则") }
            else if let page {
                HStack {
                    Button("上一页", systemImage: "chevron.left") { offset -= size }
                        .disabled(offset == 0)
                    Spacer()
                    Text(page.total == 0 ? "暂无规则" : "\(offset + 1)–\(offset + page.rules.count) / \(page.total)")
                        .instrumentReading(.subheadline).accessibilityIdentifier("rules-range")
                    Spacer()
                    Button("下一页", systemImage: "chevron.right") { if let next = page.next { offset = next } }
                        .disabled(page.next == nil)
                }
                .labelStyle(.iconOnly).buttonStyle(InstrumentButtonStyle())
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        Button("在末尾新增", systemImage: "plus") {
                            selected = nil
                            value = ""
                        }
                        .buttonStyle(InstrumentButtonStyle(selected: selected == nil))
                        .accessibilityIdentifier("rule-append")
                        if selected == nil { input(page.total, replacing: false, request: request) }
                        ForEach(page.rules.indices, id: \.self) { local in
                            let index = request.offset + local
                            InstrumentRule()
                            Button {
                                selected = index
                                value = page.rules[local]
                                destination = ""
                            } label: {
                                HStack(alignment: .firstTextBaseline) {
                                    Text("\(index + 1)").instrumentReading(.subheadline)
                                    Text(verbatim: page.rules[local]).font(.subheadline.monospaced()).frame(maxWidth: .infinity, alignment: .leading)
                                }
                            }
                            .buttonStyle(InstrumentButtonStyle(selected: selected == index))
                            .accessibilityIdentifier("rule-row-\(index)")
                            .accessibilityAddTraits(selected == index ? .isSelected : [])
                            if selected == index {
                                input(index, replacing: true, request: request)
                                movement(index, total: page.total, request: request)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .scrollDismissesKeyboard(.interactively)
            } else {
                Text("无法定位规则。请在源文本中检查 rules: 列表。仅支持单行分项或空列表 []。")
            }
        }
        .frame(maxHeight: .infinity, alignment: .top)
        .task(id: request) {
            guard let snapshot = store.sourceDraft, id == request else { return }
            selected = nil
            value = ""
            confirmDeletion = false
            let result = await Task.detached(priority: .userInitiated) {
                ProfileInspector.clashRules(snapshot, offset: request.offset)
            }.value
            guard !Task.isCancelled, request == id, store.sourceDraft?.utf8.elementsEqual(snapshot.utf8) == true else { return }
            if request.offset > 0, result?.rules.isEmpty != false { offset = 0; return }
            page = result
            loaded = request
        }
    }

    @ViewBuilder private func input(_ index: Int, replacing: Bool, request: PageID) -> some View {
        TextField("完整单行规则", text: $value)
            .font(.body.monospaced())
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .instrumentField().accessibilityIdentifier("rule-input")
        InstrumentActionRow {
            if replacing {
                Button("替换") { apply("rule.\(index)", value, request) }
                    .accessibilityIdentifier("rule-replace")
            }
            Button(replacing ? "在前面插入" : "追加规则") { apply("rule.insert.\(index)", value, request) }
                .accessibilityIdentifier("rule-insert")
        }
        .buttonStyle(InstrumentButtonStyle())
        .disabled(!(1...1024).contains(value.utf8.count))
    }

    private func movement(_ index: Int, total: Int, request: PageID) -> some View {
        HStack {
            TextField("序号 1–\(total)", text: $destination)
                .instrumentReading()
                #if os(iOS)
                .keyboardType(.numberPad)
                #endif
                .instrumentField().accessibilityIdentifier("rule-position")
            let target = Int(destination) ?? 0
            Button("移至") { apply("rule.move.\(index)", String(target - 1), request) }
                .disabled(target < 1 || target > total || target == index + 1)
                .accessibilityIdentifier("rule-move")
            Button(role: .destructive) { confirmDeletion = true } label: { Label("删除", systemImage: "trash") }
                .labelStyle(.iconOnly).help("删除规则")
                .accessibilityIdentifier("rule-delete")
                .confirmationDialog("从草稿删除第 \(index + 1) 条规则？", isPresented: $confirmDeletion, titleVisibility: .visible) {
                    Button("删除规则", role: .destructive) { apply("rule.delete.\(index)", "delete", request) }
                    Button("取消", role: .cancel) {}
                }
        }.buttonStyle(InstrumentButtonStyle())
    }

    private func apply(_ key: String, _ input: String, _ request: PageID) {
        Task {
            guard request == id, request == loaded else { return }
            await store.patchSourceDraft(key: key, value: input, revision: request.revision)
        }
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
                            .instrumentReading(.caption)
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
                    Text("草稿中暂无可选字段。").font(InstrumentType.text(.callout))
                }
            } else if failed {
                Text("无法读取字段，请检查草稿格式。").font(InstrumentType.text(.callout))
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
                        .instrumentReading()
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                case "level":
                    Picker("新日志级别", selection: $value) {
                        Text("请选择").tag("")
                        ForEach(RuntimeOverrideDraft.levels, id: \.self) {
                            Text(InstrumentFormat.logLevel($0)).tag($0)
                        }
                    }
                    .pickerStyle(.menu)
                case "mode":
                    Picker("新模式", selection: $value) {
                        Text("未选").tag("")
                        ForEach(RoutingModeOption.allCases) { mode in Text(mode.title).tag(mode.slug) }
                    }
                    .pickerStyle(.segmented)
                case "dns-mode":
                    Picker("DNS 解析模式", selection: $value) {
                        Text("未选").tag("")
                        Text("虚拟地址（Fake-IP）").tag("fake-ip")
                        Text("真实地址（Redir-Host）").tag("redir-host")
                    }
                    .pickerStyle(.menu)
                case "bool":
                    Toggle(isOn: Binding(get: { value == "true" }, set: { value = String($0) })) {
                        Text("新值 · \(field.title ?? "")")
                    }
                    .toggleStyle(.switch)
                default:
                    TextField(field.kind == "server" ? "新地址（域名或 IP）" :
                              field.kind == "member" ? "新成员（节点名或策略组名）" : "新规则（完整单行）", text: $value)
                        .font(field.kind == "member" ? InstrumentType.text(.body) : .body.monospaced())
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
    @State private var modulesOpen = false
    @State private var subscriptionsOpen = false

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "PROFILE SOURCE", section: .profiles, title: "配置来源")
            if let profile = store.currentProfile {
                Text(profile.sourceName).font(InstrumentType.text(.headline)).textSelection(.enabled)
                InstrumentBadge(label: profile.format.shortBadge, tone: .neutral, showDot: false)
                if let counts = profile.report.counts {
                    Text("\(counts.nodes) 节点 │ \(counts.groups) 策略组 │ \(counts.rules) 规则")
                        .instrumentReading(.subheadline)
                        .accessibilityLabel("\(counts.nodes) 个节点，\(counts.groups) 个策略组，\(counts.rules) 条规则")
                        .accessibilityIdentifier("profile-counts-summary")
                }
                if let sha = profile.report.profile_id {
                    Text("SHA-256 \(sha.prefix(20))…").font(.caption.monospaced())
                        .foregroundStyle(InstrumentSecondaryInk())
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

                Button { subscriptionsOpen = true } label: {
                    Label("配置订阅 / \(store.subscriptions.sources.count)", systemImage: "arrow.triangle.2.circlepath")
                }
                .buttonStyle(InstrumentButtonStyle())
                .accessibilityIdentifier("profile-subscriptions")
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
                SourceUndoButton(store: store).buttonStyle(InstrumentButtonStyle())
                if store.currentProfile?.format == .clash {
                    Button { modulesOpen = true } label: {
                        Label("本机模块", systemImage: "square.stack.3d.up")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    .disabled(store.localModules == nil)
                    .accessibilityIdentifier("profile-modules")
                }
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
        .sheet(isPresented: $modulesOpen) { LocalModuleEditor(store: store).id(store.sessionRevision) }
        .sheet(isPresented: $subscriptionsOpen) { SubscriptionPlane(store: store) }
    }
}

@MainActor
struct LocalModuleEditor: View {
    let store: ClashNextStore
    var embedded = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var current: LocalModules.Report?
    @State private var review: LocalModules.Review?
    @State private var rewriting = false
    @State private var editing = false
    @State private var replacing: Int?
    @State private var remote = false
    @State private var source = ""
    @State private var arguments = ""
    @State private var busy = false
    @State private var message = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if rewriting, let current {
                ModuleRewriteInspector(store: store, listed: current) { rewriting = false }
            } else {
                modulePane
            }
        }
        .padding(18)
        #if os(macOS)
        .frame(width: embedded ? nil : 580, height: embedded ? nil : 560)
        #endif
        .disabled(busy)
        .interactiveDismissDisabled(busy || editing || review != nil)
        .privacySensitive()
        .opacity(phase == .active ? 1 : 0)
        .task { await load() }
    }

    private var modulePane: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: "LOCAL MODULES", section: .modules, title: review == nil ? "本机模块" : "审阅变更")
                Spacer()
                Button { Task { await load() } } label: { Image(systemName: "arrow.clockwise") }
                    .accessibilityLabel("放弃草稿并重新读取").help("放弃草稿并重新读取")
                    .accessibilityIdentifier("modules-reload")
                Button {
                    if embedded { store.selectedSection = .profiles } else { dismiss() }
                } label: { Image(systemName: "xmark") }
                    .accessibilityLabel("关闭").help("关闭")
            }.buttonStyle(InstrumentButtonStyle())
            InstrumentRule()
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if let review {
                        Text(review.title).font(InstrumentType.text(.headline))
                            .accessibilityIdentifier("modules-review-title")
                        if let removal = review.removal {
                            Text(verbatim: removal).font(InstrumentType.text(.subheadline).monospacedDigit())
                                .accessibilityIdentifier("module-removal-summary")
                            Text("确认后将从本机模块库移除此项及其参数。当前配置不会改变。")
                            Text("移除后剩余 \(review.report.entries.count) 个本机模块。")
                                .font(InstrumentType.text(.subheadline).monospacedDigit())
                                .foregroundStyle(InstrumentSecondaryInk())
                                .accessibilityIdentifier("modules-after-removal")
                        }
                        if review.remoteIndex != nil {
                            Text("确认时将再次下载并核对内容。若来源、内容、参数、模块库或配置变化，请重新预览。")
                            Text("不授权脚本或 MITM。冲突仅统计已开启的模块。")
                                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                        }
                        if review.removal == nil {
                            Text(review.render ? "仅生成离线候选，比较后仍需确认替换。" : "原文与参数将以明文保存在应用私有目录，不切换当前配置。")
                        }
                        entries(review.report, editable: false, highlight: review.remoteIndex)
                    } else if editing {
                        editor
                    } else if let current {
                        Text("序号越大，优先级越高。只生成规则和主机映射，不启用脚本或 MITM。重写需在首页连接“仅本地端口”后单独审阅并确认。")
                            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                        Button("重写检查", systemImage: "doc.text.magnifyingglass") { rewriting = true }
                            .buttonStyle(InstrumentButtonStyle())
                            .accessibilityIdentifier("modules-rewrite-inspect")
                        entries(current, editable: true)
                    } else if busy { ProgressView() }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            .id(review != nil ? 2 : editing ? 1 : 0)
            .scrollDismissesKeyboard(.interactively)
            InstrumentRule()
            if busy && remote { ProgressView(review == nil ? "正在下载并校验…" : "正在重新下载并核对…") }
            if !message.isEmpty { Text(message).font(InstrumentType.text(.subheadline)).accessibilityIdentifier("modules-message") }
            InstrumentActionRow {
                if let review {
                    let save = review.remoteIndex != nil ? "再次下载并保存" : review.render ? "确认生成并比较" : "确认保存"
                    Button(review.removal == nil ? save : "确认移除", role: review.removal == nil ? nil : .destructive) {
                        Task { await confirm(review) }
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityIdentifier("modules-confirm")
                    Button("返回") { self.review = nil; message = "" }
                        .accessibilityIdentifier("modules-back")
                } else if editing {
                    Button(remote ? "下载并预览" : "预览并校验") {
                        if remote {
                            preview(.remote(replacing: replacing, url: source, arguments: arguments))
                        } else {
                            preview(replacing.map { .update($0, source, arguments) } ?? .add(source, arguments))
                        }
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .disabled(source.isEmpty)
                    .accessibilityIdentifier("modules-preview")
                    Button("取消") { clearEditor() }.accessibilityIdentifier("modules-cancel")
                } else if let current {
                    Button("导入模块", systemImage: "plus") { edit(nil) }
                        .disabled(current.entries.count >= 64).accessibilityIdentifier("modules-add")
                    Button("远程添加", systemImage: "arrow.down.circle") { edit(nil, remote: true) }
                        .disabled(current.entries.count >= 64).accessibilityIdentifier("modules-remote-add")
                    Button("生成候选") { preview(.render) }.accessibilityIdentifier("modules-render")
                    Button("回滚", systemImage: "arrow.uturn.backward") { preview(.rollback) }
                        .disabled(!current.can_rollback).accessibilityIdentifier("modules-rollback")
                }
            }.buttonStyle(InstrumentButtonStyle())
        }
    }

    @ViewBuilder private func entries(_ report: LocalModules.Report, editable: Bool, highlight: Int? = nil) -> some View {
        if report.entries.isEmpty && editable { Text("此配置暂无本机模块。") }
        if let highlight {
            details(report.entries[highlight])
            if report.entries.count > 1 { Text("其他模块").font(InstrumentType.text(.headline)) }
        }
        ForEach(report.entries) { entry in
            if entry.index != highlight {
                details(entry)
                if editable { actions(entry, count: report.entries.count) }
            }
        }
    }

    @ViewBuilder private func details(_ entry: LocalModules.Entry) -> some View {
        InstrumentRule()
        HStack {
            Text(verbatim: entry.summary).font(InstrumentType.text(.subheadline).monospacedDigit().bold())
                .accessibilityIdentifier("module-summary-\(entry.index)")
            Spacer()
            Text(entry.enabled ? "已开启" : "已关闭").font(InstrumentType.text(.subheadline).bold())
                .accessibilityIdentifier("module-state-\(entry.index)")
        }
        if let summary = entry.remoteSummary {
            Text(verbatim: summary).font(.subheadline.monospaced())
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("module-remote-\(entry.index)")
        }
        Text("规则 \(entry.rules) / 主机 \(entry.hosts) / 参数 \(entry.arguments)")
        Text("重复规则 \(entry.duplicate_rule_selectors) / 覆盖主机 \(entry.host_overrides)")
        Text("未生效：\(entry.deferred.count) 段，共 \(entry.deferred.values.reduce(0, +)) 项 / MITM 主机 \(entry.mitm_hostnames)")
            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
    }

    private func actions(_ entry: LocalModules.Entry, count: Int) -> some View {
        let index = entry.index
        return VStack(alignment: .leading, spacing: 8) {
            InstrumentActionRow {
                Button(entry.enabled ? "关闭" : "开启") { preview(.enable(index, !entry.enabled)) }
                    .accessibilityIdentifier("module-toggle-\(index)")
                Button("替换") { edit(index) }.accessibilityIdentifier("module-update-\(index)")
                Button("远程更新") { edit(index, remote: true) }.accessibilityIdentifier("module-remote-update-\(index)")
            }
            InstrumentActionRow {
                // Opening a review is not the destructive action. Keep the labelled target
                // away from the trailing scroll indicator and reserve that role for confirmation.
                Button("移除…", systemImage: "trash") { preview(.remove(index)) }
                    .accessibilityLabel("移除第 \(index + 1) 项")
                    .accessibilityIdentifier("module-remove-\(index)")
                Button("上移", systemImage: "arrow.up") { preview(.move(index, index - 1)) }
                    .labelStyle(.iconOnly).disabled(index == 0).help("上移")
                Button("下移", systemImage: "arrow.down") { preview(.move(index, index + 1)) }
                    .labelStyle(.iconOnly).disabled(index + 1 == count).help("下移")
            }
        }.buttonStyle(InstrumentButtonStyle())
    }

    @ViewBuilder private var editor: some View {
        Text(replacing.map { "完整替换第 \($0 + 1) 项及参数，保留启用状态。" } ?? "新模块默认关闭。")
        if remote {
            Text("HTTPS 模块地址").font(InstrumentType.text(.subheadline).bold())
            SecureField("https://", text: $source)
                .font(.body.monospaced())
                .autocorrectionDisabled()
                #if os(iOS)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                #endif
                .instrumentField().accessibilityLabel("HTTPS 模块地址").accessibilityIdentifier("module-url")
            Text("仅限公网域名、443 端口，不含凭据、查询或片段，最多 8192 字节。地址不保存，更新需重新输入。")
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
        } else {
            Text("模块原文 / 最多 1 MiB").font(InstrumentType.text(.subheadline).bold())
            TextEditor(text: $source)
                .font(.body.monospaced()).frame(minHeight: 160)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .instrumentField().accessibilityLabel("模块原文").accessibilityIdentifier("module-source")
        }
        Text("参数 / 可选").font(InstrumentType.text(.subheadline).bold())
        TextField("每行一个名称=值", text: $arguments, axis: .vertical)
            .font(.body.monospaced())
            .lineLimit(2...8).autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .instrumentField().accessibilityIdentifier("module-arguments")
    }

    private func clearEditor() {
        source = ""
        arguments = ""
        remote = false
        replacing = nil
        editing = false
        review = nil
        message = ""
    }

    private func edit(_ index: Int?, remote: Bool = false) {
        clearEditor()
        self.remote = remote
        replacing = index
        editing = true
    }

    private func failure(_ error: Error) {
        let failure = error as? LocalModules.Failure ?? .storage
        if remote && failure == .invalid {
            message = "远程模块校验失败，请检查 HTTPS 地址、网络和模块参数。"
        } else {
            message = failure.message
        }
    }

    private func load() async {
        clearEditor()
        current = nil
        guard let library = store.localModules else { failure(LocalModules.Failure.conflict); return }
        busy = true
        defer { busy = false }
        do {
            let latest = try await Task.detached { try library.list() }.value
            guard store.localModules?.session == library.session else { throw LocalModules.Failure.conflict }
            current = latest
        } catch { failure(error) }
    }

    private func preview(_ action: LocalModules.Action) {
        guard !busy, let current, let library = store.localModules else { failure(LocalModules.Failure.conflict); return }
        busy = true
        message = ""
        Task {
            defer { busy = false }
            do {
                let result = try await Task.detached { try library.preview(action, listed: current) }.value
                guard store.localModules?.session == library.session else { throw LocalModules.Failure.conflict }
                review = result
            } catch { failure(error) }
        }
    }

    private func confirm(_ review: LocalModules.Review) async {
        guard !busy, self.review?.report.revision == review.report.revision else { return }
        busy = true
        defer { busy = false }
        do {
            try await store.confirmModules(review)
            if review.render {
                if embedded { store.selectedSection = .profiles } else { dismiss() }
                return
            }
            await load()
            if current != nil { message = "模块库已保存，当前配置未修改。" }
        } catch ClashNextStore.ModuleComparison.unchanged {
            message = "生成结果与当前配置相同。"
        } catch {
            if review.remoteIndex != nil { self.review = nil }
            failure(error)
        }
    }
}

@MainActor
private struct ModuleRewriteInspector: View {
    let store: ClashNextStore
    let listed: LocalModules.Report
    let back: () -> Void
    @State private var input = ""
    @State private var report: LocalModules.RewriteReport?
    @State private var trial: UUID?
    @State private var message = ""
    @State private var busy = true
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            InstrumentHeading(eyebrow: "OFFLINE REWRITE", section: .rewrite, title: "重写检查")
            InstrumentRule()
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text("离线检查 / 未生效").font(InstrumentType.text(.headline))
                    Text("仅检查本配置已保存并开启的模块，靠后的优先。不联网、不读取本地映射文件，也不授权 HTTPS 解密。")
                        .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                    if let report {
                        Text(verbatim: report.summary).font(InstrumentType.text(.subheadline).monospacedDigit().bold())
                            .accessibilityIdentifier("rewrite-counts")
                    }
                    InstrumentRule()
                    Text("试匹配地址").font(InstrumentType.text(.subheadline).bold())
                    SecureField("单个 HTTP 或 HTTPS 地址", text: Binding(get: { input }, set: { value in
                        input = value
                        report?.match = nil
                        message = ""
                    }))
                    .font(.body.monospaced())
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    #endif
                    .focused($focused)
                    .instrumentField()
                    .disabled(busy)
                    .accessibilityLabel("试匹配地址")
                    .accessibilityIdentifier("rewrite-url")
                    Text("不含用户名和密码，最多 8192 字节（UTF-8）。地址不会保存。")
                        .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                    if busy { ProgressView() }
                    if let match = report?.match {
                        Text(verbatim: match.summary).font(InstrumentType.text(.body).monospacedDigit())
                            .accessibilityIdentifier("rewrite-match")
                    }
                    if !message.isEmpty {
                        Text(message).font(InstrumentType.text(.subheadline)).accessibilityIdentifier("rewrite-error")
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            .scrollDismissesKeyboard(.interactively)
            InstrumentRule()
            InstrumentActionRow {
                Button("试匹配", systemImage: "magnifyingglass") {
                    focused = false
                    trial = UUID()
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                .disabled(busy || input.isEmpty)
                .accessibilityIdentifier("rewrite-test")
                Button("返回模块列表", action: back)
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityIdentifier("rewrite-back")
            }
        }
        .task(id: trial) { await check(url: trial == nil ? nil : input) }
    }

    private func check(url: String?) async {
        busy = true
        defer { busy = false }
        report = nil
        message = ""
        do {
            guard let library = store.localModules else { throw LocalModules.Failure.conflict }
            let result = try await Task.detached(priority: .userInitiated) { [listed] in
                try library.rewrite(listed: listed, url: url)
            }.value
            guard !Task.isCancelled, store.localModules?.session == library.session,
                  url == nil || url == input else { return }
            report = result
        } catch LocalModules.Failure.invalid {
            message = url == nil ? "无法检查重写规则，请检查已开启的模块。" : "请检查地址格式和已开启的重写规则。"
        } catch {
            message = (error as? LocalModules.Failure ?? .storage).message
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
                Text("已保存 / \(saved ?? "跟随订阅")").font(InstrumentType.text(.caption)).privacySensitive()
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
                Text(store.selectionFeedback).font(InstrumentType.text(.subheadline)).accessibilityIdentifier("selection-feedback")
            }
            if store.isSystemTunnelConnected && !store.selectionSourceMatches {
                Text("系统隧道与当前订阅不匹配，仅可临时切换。").font(InstrumentType.text(.caption))
            }
            if store.hasSelectionRecord && !store.isSystemTunnelConnected && !store.isLocalRuntimeRunning {
                if let choices = store.savedGroupMembers {
                    ForEach(choices.keys.sorted(), id: \.self) { group in
                        InstrumentRule()
                        InstrumentActionRow {
                            Text("\(group) → \(choices[group] ?? "")").font(InstrumentType.text(.subheadline)).privacySensitive()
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
                if store.onDemandEnabled { Text("请先关闭按需连接。").font(InstrumentType.text(.caption)) }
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
struct LiveConnectionsPlaneView: View {
    @Bindable var store: ClashNextStore
    var paneHeight: CGFloat? = nil
    @State private var selectedID: UInt64?
    @FocusState private var searchFocused: Bool
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        RequestCapturePlane(store: store).id(store.snapshot?.captureTicket)
        if let paneHeight, !typeSize.isAccessibilitySize {
            HStack(alignment: .top, spacing: 16) {
                ScrollView { connectionList }.accessibilityLabel("实时连接列表")
                ScrollView { connectionDetail }.accessibilityLabel("路由详情")
            }.frame(height: paneHeight)
        } else {
            stackedConnections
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
            InstrumentHeading(eyebrow: "ROUTE DETAILS", section: .advanced, title: "路由详情")
            if let id = selectedID, let conn = store.snapshot?.connections.first(where: { $0.id == id }) {
                Text(verbatim: conn.displayDestination).font(.headline.monospaced()).textSelection(.enabled)
                InstrumentRule()
                LabeledContent("协议", value: conn.network.uppercased())
                LabeledContent("规则") { Text(verbatim: conn.rule).font(.body.monospaced()) }
                LabeledContent("请求时链路") { RoutingSwatch(connection: conn) }
                LabeledContent("选中节点", value: conn.selected_node ?? "未采样")
                LabeledContent("实际出站", value: conn.chains.first ?? "未采样")
                if let reason = conn.fallback_reason { LabeledContent("回退原因", value: reason == "candidate_failed" ? "首选节点不可用" : reason) }
                let observation = conn.exit_observation
                LabeledContent("节点观测出口") { Text.endpoint(observation?.exit_ip) }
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
            InstrumentHeading(eyebrow: "LIVE CONNECTIONS", section: .connections, title: "实时连接")
            if let counts = store.snapshot?.counts {
                Text("活跃 \(counts.active_connections) / 代理 \(counts.proxied_connections) / 直连 \(counts.direct_connections) / 拒绝 \(counts.rejected_connections)")
                    .font(InstrumentType.text(.subheadline).monospacedDigit())
                    .foregroundStyle(InstrumentSecondaryInk())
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

            Text("已建立的连接保留原有出口。").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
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
                Text("#\(conn.id) / \(conn.network.uppercased())").instrumentReading(.caption).foregroundStyle(InstrumentSecondaryInk())
                Text(verbatim: conn.displayDestination).font(.subheadline.monospaced().bold()).textSelection(.enabled)
                InstrumentActionRow {
                    Text("规则 ") + Text(verbatim: conn.rule).font(.caption.monospaced())
                    RoutingSwatch(connection: conn).accessibilityLabel("链路：\(conn.routingChain)")
                    Text("DNS \(conn.dns_status ?? "未采样")")
                }.font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                Text("上传 \(InstrumentFormat.rate(conn.upload_bps)) / 下载 \(InstrumentFormat.rate(conn.download_bps)) / 总计 \(InstrumentFormat.bytes(conn.upload + conn.download))")
                    .instrumentReading(.caption)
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
    private enum Field { case host, port }
    @FocusState private var focused: Field?

    private var canTrace: Bool {
        !store.isTracing && store.tracePort != nil && !store.traceTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && (store.currentProfile != nil || store.isLocalRuntimeRunning || store.isSystemTunnelConnected)
    }

    private func submit() {
        guard canTrace else { return }
        focused = nil
        Task { await store.runTrace() }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "ROUTE TRACE", section: .advanced, title: "路由追踪")
                let fields = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
                fields {
                    TextField("域名或 IP 地址", text: $store.traceTarget)
                        .focused($focused, equals: .host)
                        .onSubmit(submit)
                        .font(.body.monospaced())
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .instrumentField()
                        .accessibilityIdentifier("trace-target-field")
                    TextField("端口", text: $store.tracePortText)
                        .focused($focused, equals: .port)
                        .onSubmit(submit)
                        .instrumentReading()
                        .instrumentField()
                        .frame(width: typeSize.isAccessibilitySize ? nil : 80)
                        .accessibilityIdentifier("trace-port-field")
                }
                if store.tracePort == nil {
                    Text("请输入 1–65535 的端口号。").font(InstrumentType.text(.footnote))
                        .accessibilityIdentifier("trace-port-error")
                }
                InstrumentActionRow {
                    Button(store.isTracing ? "正在追踪…" : "执行追踪", action: submit)
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .disabled(!canTrace)
                        .accessibilityIdentifier("run-trace-button")
                    Toggle("UDP", isOn: $store.traceIsUDP).toggleStyle(InstrumentToggleStyle())
                }
            }

            InstrumentPlane {
                InstrumentHeading(eyebrow: "TRACE RESULT", section: .advanced, title: "追踪结果")
                if let trace = store.lastTrace {
                    InstrumentBadge(label: trace.originBadgeText, tone: trace.isLiveObserved ? .healthy : .degraded,
                                    showDot: false, textIdentifier: "trace-origin-badge")
                    if let input = trace.input {
                        let port = input.port.map { " / \($0)" } ?? ""
                        Text(verbatim: "\(input.target) │ \(input.network.uppercased())\(port)")
                            .instrumentReading(.footnote).privacySensitive().accessibilityIdentifier("trace-submitted-target")
                    }
                    if let error = trace.error {
                        InstrumentRule()
                        Label("追踪失败 / \(error.category)", systemImage: "exclamationmark.square")
                            .font(InstrumentType.text(.subheadline).weight(.semibold))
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
        let action = trace.actionLabel ?? "PENDING"
        Text("FINAL: \(action)")
            .font(InstrumentType.text(.subheadline).weight(.bold).width(.expanded))
            .accessibilityIdentifier("trace-final-action")
        if let dns = trace.dns_step {
            traceRow("01 / DNS", detail: dns.summary)
        }
        InstrumentRule()
        VStack(alignment: .leading, spacing: 4) {
            Text("02 / 匹配规则").font(InstrumentType.text(.caption).weight(.semibold)).foregroundStyle(InstrumentSecondaryInk())
            Text(trace.ruleSummaryLine)
                .font(InstrumentType.text(.subheadline).weight(.semibold))
                .monospacedDigit()
                .accessibilityIdentifier("trace-rule-summary")
        }
        if !trace.group_hops.isEmpty {
            let chain = trace.group_hops.map(\.summary).joined(separator: "  /  ")
            traceRow("03 / 策略组", detail: chain)
        }
        if !trace.outbound_chain.isEmpty {
            let hops = trace.outbound_chain.map { hop in
                let latency = (hop.ewma_rtt_ms ?? hop.rtt_ms).map { " (\($0) ms)" } ?? ""
                return "\(hop.node) <\(InstrumentFormat.protocolLabel(hop.protocolName))>\(latency)"
            }.joined(separator: "  →  ")
            traceRow("04 / 出站链路", detail: hops)
        }
    }

    @ViewBuilder private func traceRow(_ title: String, detail: String) -> some View {
        InstrumentRule()
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(InstrumentType.text(.caption).weight(.semibold)).foregroundStyle(InstrumentSecondaryInk())
            Text(detail).font(InstrumentType.text(.subheadline).monospacedDigit()).textSelection(.enabled)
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
                InstrumentHeading(eyebrow: "PROFILE COMPARISON", section: .profiles, title: "配置对比")
                Text("在应用候选配置前，与当前配置进行离线对比。结果不会显示凭据、UUID 或私钥。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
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
            .disabled(!store.profileReadyToStart)
            if store.pendingReplacementProfile == nil, let comparison = store.lastComparison {
                diffResult(comparison.diff, source: comparison.source)
            }
        }
    }

    private func diffResult(_ diff: ProfileDiffV2, source: String) -> some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "COMPARISON RESULT", section: .profiles, title: "对比结果")
            Text("SHA-256 \((diff.old_profile_id ?? "—").prefix(12))… → \((diff.new_profile_id ?? "—").prefix(12))…")
                .font(.caption.monospaced()).textSelection(.enabled)
            if diff.mode_changed {
                InstrumentBadge(label: "路由模式已变更", tone: .degraded)
            } else if let slug = diff.new_mode, let mode = RoutingModeOption(slug: slug) {
                InstrumentBadge(label: "路由模式 / \(mode.title)", tone: .neutral, showDot: false)
            }
            InstrumentRule()
            ProfileChangeSummary(diff: diff, source: source)
            if !diff.target_changes.isEmpty {
                ForEach(diff.target_changes) { shift in
                    InstrumentRule()
                    VStack(alignment: .leading, spacing: 4) {
                        Text(shift.target).font(InstrumentType.text(.subheadline).weight(.semibold))
                        Text(verbatim: shift.changeReading)
                            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                    }
                }
            }
        }
        .font(InstrumentType.text(.subheadline).monospacedDigit())
    }
}

// Separate from transient operation banners: dismissing an error must not
// hide an active block, and a block must not replace the disconnect action.
struct KernelBlockNotice: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        if store.kernelBlock == .blocked {
            let palette = InstrumentPalette(isDark: scheme == .dark)
            let source = store.isSystemTunnelConnected ? "系统隧道 / " : ""
            Text(source + KernelBlockState.warning)
                .font(InstrumentType.text(.footnote).bold()).foregroundStyle(palette.inkPrimary)
                .multilineTextAlignment(.leading).fixedSize(horizontal: false, vertical: true)
                .padding(.vertical, 6).padding(.horizontal, 10).background(palette.plane)
                .overlay(alignment: .leading) { palette.signal.frame(width: 4) }
                .accessibilityIdentifier("kernel-block-warning")
        }
    }
}

@MainActor
struct DoctorDiagnosticsPlaneView: View {
    let store: ClashNextStore
    let onExportDiagnostics: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "RUNTIME DIAGNOSTICS", section: .diagnostics, title: "运行诊断")
                Text(store.kernelBlockSummary).font(InstrumentType.text(.subheadline).bold())
                    .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("kernel-block-state")
                KernelBlockNotice(store: store)
                Text(KernelBlockState.scope).font(InstrumentType.text(.footnote)).foregroundStyle(InstrumentSecondaryInk())
                    .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("kernel-block-scope")
                InstrumentRule()
                Text("已编译的 CNRB 规则使用只读内存映射。清理缓存会释放运行时的动态缓存条目。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
                if let summary = store.lastMemoryTrimSummary {
                    Text(summary).font(InstrumentType.text(.caption).monospacedDigit())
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
                InstrumentHeading(eyebrow: "RUNTIME EVENTS", section: .diagnostics, title: "运行事件")
                if let events = store.snapshot?.events, !events.isEmpty {
                    Text("已脱敏 / 显示最近 \(min(events.count, 12)) 条，共 \(events.count) 条")
                        .font(InstrumentType.text(.caption).monospacedDigit()).foregroundStyle(InstrumentSecondaryInk())
                    ForEach(events.suffix(12).reversed()) { event in
                        InstrumentRule()
                        VStack(alignment: .leading, spacing: 3) {
                            Text("#\(event.seq) / \(event.kind)").font(InstrumentType.text(.subheadline).bold()).monospacedDigit()
                            Text("\(event.subject) │ \(event.detail)").font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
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
    @AppStorage("client.appearance") private var appearance = ClientAppearance.system
    #if os(macOS)
    @AppStorage("client.menuRate") private var menuRate = false
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "APPEARANCE", section: .settings, title: "外观")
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
            NetworkPreferencesMenu(store: store)
            ProfileSyncPlane(store: store)
            InstrumentPlane {
                InstrumentHeading(eyebrow: "NETWORK STATUS", section: .diagnostics, title: "网络状态")
                LabeledContent("监听地址") { Text.endpoint(store.snapshot?.takeover.listen_addr) }
                InstrumentRule()
                LabeledContent("系统隧道", value: store.systemTunnelStatusLabel)
                InstrumentRule()
                let scope: String = switch store.snapshot?.takeover.network_scope {
                case "loopback_sandbox": "仅限回环"
                case "standard": "标准"
                case let value?: value
                case nil: "未观测"
                }
                LabeledContent("网络范围", value: scope)
            }
        }
    }
}

@MainActor
struct RuntimeOverridePlane: View {
    let store: ClashNextStore
    @State private var editing = false

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "LOCAL OVERRIDES", section: .settings, title: "端口、日志、嗅探与隧道")
            LabeledContent("局域网访问", value: store.savedLANLabel)
            LabeledContent("实际监听") {
                Text.endpoint(store.isLocalRuntimeRunning ? "127.0.0.1:\(store.localProxyPort)" : nil, missing: "未监听")
            }
            LabeledContent("运行中的嗅探", value: store.networkOverview.currentSniff)
            Button { editing = true } label: {
                Label("编辑本机覆写", systemImage: "slider.horizontal.3")
            }
            .buttonStyle(InstrumentButtonStyle())
            .disabled(!store.canEditMode)
            .accessibilityIdentifier("runtime-overrides")
        }
        .sheet(isPresented: $editing) { RuntimeOverrideEditor(store: store) }
    }
}

@MainActor
private struct RuntimeOverrideEditor: View {
    let store: ClashNextStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var draft: RuntimeOverrideDraft?
    @State private var review: RuntimeOverrideReview?
    @State private var message = ""
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: review == nil ? "LOCAL OVERRIDES" : "PREVIEW", section: .settings,
                                  title: review == nil ? "本机覆写" : "合成预览")
                Spacer()
                Button { dismiss() } label: { Image(systemName: "xmark") }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityLabel("关闭")
                    .accessibilityIdentifier("overrides-close")
                    .help("关闭")
            }
            InstrumentRule()
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if let review { preview(review) }
                    else if let binding = Binding($draft) { fields(binding) }
                    else if busy { ProgressView() }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            .scrollDismissesKeyboard(.interactively)
            .id(review != nil)
            InstrumentRule()
            if !message.isEmpty {
                Text(message).font(InstrumentType.text(.subheadline)).accessibilityIdentifier("overrides-message")
            }
            InstrumentActionRow {
                if let review {
                    Button {
                        guard !busy else { return }
                        busy = true
                        message = "正在保存…"
                        Task { await save(review) }
                    } label: {
                        Text("保存到本机").frame(minHeight: 32).contentShape(Rectangle())
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityActivationPoint(UnitPoint.center)
                    .accessibilityIdentifier("overrides-save")
                    Button("返回编辑") { self.review = nil; message = "" }
                        .buttonStyle(InstrumentButtonStyle())
                } else if let draft {
                    Button("预览并校验") { Task { await validate(draft) } }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityIdentifier("overrides-preview")
                    Button("全部跟随订阅") { self.draft?.reset(); message = "" }
                        .buttonStyle(InstrumentButtonStyle())
                        .accessibilityIdentifier("overrides-inherit")
                }
                Button { Task { await reload() } } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityLabel("放弃编辑并重新载入")
                    .accessibilityIdentifier("overrides-reload")
                    .help("放弃编辑并重新载入")
            }
            .disabled(!store.canEditMode)
        }
        .padding(18)
        #if os(macOS)
        .frame(width: 540, height: 570)
        #endif
        .disabled(busy)
        .interactiveDismissDisabled(busy || review != nil)
        .task { await reload() }
    }

    @ViewBuilder private func fields(_ draft: Binding<RuntimeOverrideDraft>) -> some View {
        number("混合端口", "mixed-port", "1–65535", draft.port)
        note("留空时由系统分配本地代理端口。")
        choices("局域网访问", "allow-lan", draft.allowLAN, [("仅本机", false)])
        note("本地代理仅监听 127.0.0.1。若订阅要求开放局域网访问，跟随订阅将无法启动本地代理。")
        choices("日志级别", "log-level", draft.logLevel,
                RuntimeOverrideDraft.levels.map { (InstrumentFormat.logLevel($0), $0) })
        note("日志级别仅写入合成配置，不改变 Apple 系统日志。")
        InstrumentRule()
        flag("域名嗅探", "sniffer.enable", draft.sniffEnabled)
        choices("嗅探协议", "sniffer.protocols", draft.protocols,
                [("TLS", ["tls"]), ("HTTP", ["http"]), ("TLS + HTTP", ["tls", "http"])],
                matches: { left, right in left.map { Set($0) } == right.map { Set($0) } })
        Toggle("覆写跳过域名列表", isOn: Binding(
            get: { draft.skipDomains.wrappedValue != nil },
            set: { draft.skipDomains.wrappedValue = $0 ? "" : nil }
        ))
        .toggleStyle(InstrumentToggleStyle())
        .accessibilityIdentifier("override-sniffer.skip-domain")
        if let domains = Binding(draft.skipDomains) {
            TextField("每行一个域名", text: domains, axis: .vertical)
                .font(.body.monospaced())
                .lineLimit(2...6).privacySensitive().autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .instrumentField()
                .accessibilityIdentifier("override-domains")
            note("最多 128 行，每行最多 255 字节。留空会清空列表，关闭覆写则跟随订阅。")
        }
        InstrumentRule()
        number("TUN MTU", "tun.mtu", "1280–9000", draft.mtu)
        note("系统 VPN 未覆写时使用 MTU 1500，默认开启嗅探。")
        flag("自动路由", "tun.auto-route", draft.autoRoute)
        flag("自动检测接口", "tun.auto-detect-interface", draft.autoDetectInterface)
        flag("严格路由", "tun.strict-route", draft.strictRoute)
        note("增强模式仅支持自动接管 IPv4 和 IPv6、自动检测出口与严格路由。三项默认开启，订阅与本机覆写合成后任一项关闭，系统 VPN 都不会启动。不影响本地代理。")
    }

    private func note(_ text: String) -> some View {
        Text(text).font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk()).fixedSize(horizontal: false, vertical: true)
    }

    private func number(_ title: String, _ id: String, _ range: String, _ text: Binding<String>) -> some View {
        VStack(alignment: .leading) {
            Text(title).font(InstrumentType.text(.subheadline).bold())
            HStack {
                TextField(range, text: text)
                    .instrumentReading()
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
                    .instrumentField().accessibilityLabel(title).accessibilityIdentifier("override-\(id)")
                Button("跟随订阅") { text.wrappedValue = "" }
                    .buttonStyle(InstrumentButtonStyle(selected: text.wrappedValue.isEmpty))
                    .accessibilityLabel("\(title)跟随订阅")
            }
        }
    }

    private func flag(_ title: String, _ id: String, _ binding: Binding<Bool?>) -> some View {
        choices(title, id, binding, [("开启", true), ("关闭", false)])
    }

    private func choices<T: Equatable>(_ title: String, _ id: String, _ binding: Binding<T?>,
                                        _ options: [(String, T)], matches: @escaping (T?, T?) -> Bool = { $0 == $1 }) -> some View {
        let all: [(String, T?)] = [("跟随订阅", nil)] + options.map { ($0.0, Optional($0.1)) }
        return VStack(alignment: .leading) {
            Text(title).font(InstrumentType.text(.subheadline).bold())
            InstrumentActionRow {
                ForEach(all.indices, id: \.self) { index in
                    let (label, value) = all[index]
                    let selected = matches(binding.wrappedValue, value)
                    Button { binding.wrappedValue = value } label: {
                        Text(label).frame(minHeight: 36).contentShape(Rectangle())
                    }
                    .buttonStyle(InstrumentButtonStyle(selected: selected))
                    .accessibilityActivationPoint(UnitPoint.center)
                    .accessibilityLabel("\(title)，\(label)")
                    .accessibilityIdentifier("override-\(id)-\(label)")
                    .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
        }
    }

    @ViewBuilder private func preview(_ review: RuntimeOverrideReview) -> some View {
        let values = review.settings
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        Text("下次启动参数").font(InstrumentType.text(.headline)).foregroundStyle(palette.ink(.connections))
            .accessibilityAddTraits(.isHeader)
        reading("本地代理端口", review.localPort.map(String.init) ?? "系统分配", section: .connections,
                id: "override-launch-port", numeric: review.localPort != nil)
        reading("增强模式 MTU", String(review.tunnel.mtu), section: .connections, id: "override-launch-mtu", numeric: true)
        reading("增强模式嗅探", review.tunnel.sniff == 0 ? "关闭" : "开启", section: .connections, id: "override-launch-sniff")
        note("保存不会改变当前连接或授权。系统 VPN 仍需授权和系统检查，断开后不会阻止联网。")
        InstrumentRule()
        Text("合成配置").font(InstrumentType.text(.headline)).foregroundStyle(palette.ink(.profiles))
            .accessibilityAddTraits(.isHeader)
        note(store.currentProfile == nil ? "未打开配置。仅校验本机覆写，继承值将在打开配置后确定。" : "以下是订阅与本机覆写合成的值，不代表运行状态。端口、MTU 和嗅探的启动参数见上方。")
        row("混合端口", values.mixedPort) { String($0) }
        row("局域网访问", values.allowLAN) { $0 ? "要求开放" : "仅本机" }
        if values.allowLAN.value {
            Text(RuntimeOverrideDraft.lanWarning).font(InstrumentType.text(.subheadline).bold())
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("override-allow-lan-warning")
        }
        row("日志级别", values.logLevel, format: InstrumentFormat.logLevel)
        row("域名嗅探", values.sniffEnabled) { $0 ? "开启" : "关闭" }
        row("嗅探协议", values.sniffProtocols) { $0.map { $0.uppercased() }.joined(separator: " + ") }
        row("跳过域名", values.skipDomains) { "\($0.count) 项" }
        row("TUN MTU", values.mtu) { String($0) }
        row("自动路由", values.autoRoute) { $0 ? "开启" : "关闭" }
        row("自动检测接口", values.autoDetectInterface) { $0 ? "开启" : "关闭" }
        row("严格路由", values.strictRoute) { $0 ? "开启" : "关闭" }
        if let failure = values.routes.failure {
            Text(failure.message).font(InstrumentType.text(.subheadline).bold())
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("override-tunnel-route-warning")
        }
    }

    private func row<T: Decodable & Sendable>(_ title: String, _ entry: RuntimePreferences.Candidate.Entry<T>,
                        format: (T) -> String) -> some View {
        let local = entry.source == "local"
        let value = !local && store.currentProfile == nil ? "跟随订阅" : (local ? "本机 / " : "继承 / ") + format(entry.value)
        return reading(title, value, section: local ? .profiles : .settings, id: "override-preview-\(title)")
    }

    private func reading(_ title: String, _ value: String, section: WorkbenchSection, id: String,
                         numeric: Bool = false) -> some View {
        let label = Text(title).font(InstrumentType.text(.subheadline))
        let content = Group {
            if numeric { Text(verbatim: value).instrumentReading(.subheadline) }
            else { Text(verbatim: value).font(InstrumentType.text(.subheadline)) }
        }.foregroundStyle(InstrumentPalette(isDark: colorScheme == .dark).ink(section))
        return ViewThatFits(in: .horizontal) {
            HStack { label; Spacer(minLength: 12); content }
            VStack(alignment: .leading, spacing: 3) { label; content }
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(title))
        .accessibilityValue(Text(verbatim: value))
        .accessibilityIdentifier(id)
    }

    private func reload() async {
        busy = true
        await store.reloadSettings()
        draft = store.overrideDraft
        review = nil
        message = draft == nil ? store.settingsFeedback : ""
        busy = false
    }

    private func validate(_ draft: RuntimeOverrideDraft) async {
        busy = true
        review = await store.previewOverrides(draft)
        message = review == nil ? store.settingsFeedback : ""
        busy = false
    }

    private func save(_ review: RuntimeOverrideReview) async {
        if await store.saveOverrides(review) {
            draft = store.overrideDraft
            self.review = nil
            if let failure = review.settings.routes.failure {
                message = "已保存到本机。" + failure.message
            } else {
                message = store.settingsAdoption.savedLabel
            }
        } else {
            message = store.settingsFeedback
        }
        busy = false
    }
}

@MainActor
struct RuntimePreferencesPlane: View {
    let store: ClashNextStore
    enum Scope { case routing, dns }
    let scope: Scope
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
                    .accessibilityIdentifier("\(title)，\(label)")
                    .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
        }
    }

    private let switches: [(String, Bool?)] = [("跟随订阅", nil), ("开启", true), ("关闭", false)]

    @ViewBuilder private var routing: some View {
        Text("路由模式 / 运行中：\(store.activeMode?.title ?? "—")")
        InstrumentActionRow {
            Button("跟随订阅") { Task { await store.saveRoutingMode(nil) } }
                .buttonStyle(InstrumentButtonStyle(selected: store.runtimeSettings.routingMode == nil))
                .accessibilityAddTraits(store.runtimeSettings.routingMode == nil ? .isSelected : [])
            ForEach(RoutingModeOption.allCases) { option in
                let selected = store.runtimeSettings.routingMode == option.slug
                Button(option.title) { Task { await store.saveRoutingMode(option) } }
                    .buttonStyle(InstrumentButtonStyle(selected: selected))
                    .accessibilityAddTraits(selected ? .isSelected : [])
                    .accessibilityIdentifier("settings-route-\(option.slug)")
            }
        }
        choices("网络 · IPv6", key: \.networkIPv6, options: switches)
    }

    @ViewBuilder private var dns: some View {
        Text("Fake-IP 返回映射地址；Redir-Host 返回解析地址。切换解析模式不会开启系统 VPN。")
            .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
        DNSModeReadout(overview: store.networkOverview)
        choices("DNS · IPv6", key: \.ipv6, options: switches)
        choices("DNS 开关", key: \.enabled, options: switches)
        if store.runtimeSettings.enabled == false { Text("系统 VPN 需要开启 DNS。").font(InstrumentType.text(.caption)) }
        choices("DNS 解析模式", key: \.mode, options: [("跟随订阅", nil), ("Fake-IP", "fake-ip"), ("Redir-Host", "redir-host")])
        choices("Fake-IP 排除单标签主机名", key: \.excludeSimpleHostnames, options: switches)
        ForEach(DNSField.allCases, id: \.self) { field in
            InstrumentRule()
            DNSSettingRow(store: store, field: field)
        }
    }

    var body: some View {
        InstrumentPlane {
            if !store.settingsFeedback.isEmpty { Text(store.settingsFeedback) }
            switch store.settingsAdoption {
            case .offline: EmptyView()
            case .unobserved: Text("未确认当前连接采用的设置。").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            case .pending: Text("部分设置待重连加载。").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            case .blocked(let failure): Text(failure.message).font(InstrumentType.text(.caption))
            case .applied: Text("当前连接已加载已保存的配置。").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            }
            Text("网络与 DNS 设置在下次连接时生效。").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            switch scope {
            case .routing: routing
            case .dns: dns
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
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let current = store.takeoverMethod
        let selected = draft ?? current
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 3) {
            Text("接管方式 │ \(store.connectionReadout) · \(current.title)").font(InstrumentType.text(.subheadline).bold())
                .padding(.leading, 8).overlay(alignment: .leading) { palette.inkPrimary.frame(width: 3) }.padding(.vertical, 8)
            ForEach(TakeoverMethod.allCases) { method in
                Button { draft = method == current ? nil : method } label: {
                    let picked = selected == method
                    let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 10)) : AnyLayout(HStackLayout(spacing: 20))
                    layout {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(method.setupTitle).font(InstrumentType.text(.headline))
                            if method == current { Text("正在使用").font(InstrumentType.text(.caption).bold()).padding(3).overlay(Rectangle().strokeBorder()) }
                            Text(method.scope).font(InstrumentType.text(.subheadline)).foregroundStyle(palette.inkSecondary)
                        }.frame(maxWidth: .infinity, alignment: .leading)
                        if method != .tun, let addr = store.snapshot?.takeover.listen_addr {
                            (Text("监听地址 ") + Text(verbatim: addr).font(.caption.monospaced())).font(InstrumentType.text(.caption))
                        }
                        HStack(spacing: 8) {
                            Image(systemName: picked ? "smallcircle.filled.circle" : "circle.fill").accessibilityHidden(true)
                            Text(picked ? "已选" : "选择")
                        }.fixedSize().padding(.horizontal, 20).frame(minHeight: 40)
                            .foregroundStyle(picked ? InstrumentPalette.onSignal : InstrumentPalette.commandInk)
                            .background(picked ? palette.signal : palette.command)
                            .overlay { if picked { SignalContour() } }.clipShape(Capsule())
                            .overlay { if picked { Capsule().strokeBorder(InstrumentPalette.onSignal, lineWidth: 1.5) } }
                    }.padding(.horizontal, 20).padding(.vertical, 16).background(palette.plane).contentShape(Rectangle())
                }.buttonStyle(.plain)
                .accessibilityAddTraits(selected == method ? .isSelected : [])
                .accessibilityIdentifier("takeover-\(method.rawValue)")
            }
            Text("切换接管方式需要保存；已连接时，保存会断开并重新连接。").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary).padding(.vertical, 10)
            if current == .tun && draft == nil {
                InstrumentRule()
                #if os(macOS) && CN_MACOS_DIRECT
                Text("Direct 版需由 App 启动隧道，不支持按需连接。")
                    .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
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
                    .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                #endif
                if store.hasOnDemandRules && !store.onDemandEnabled {
                    Button("清除现有按需规则") { Task { await store.setOnDemand(false) } }
                        .buttonStyle(InstrumentButtonStyle())
                        .disabled(store.savingOnDemand || store.isTunnelBusy)
                }
            }
            if let draft {
                InstrumentRule()
                Text(store.takeoverNeedsConfirmation
                     ? "切换会清除原有按需规则；如已连接，将断开并用新方式重新连接。"
                     : "仅保存选择。下次连接时再授权。")
                    .font(InstrumentType.text(.caption))
                InstrumentActionRow {
                    Button("保存") {
                        if store.takeoverNeedsConfirmation {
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
        .confirmationDialog("确认切换接管方式？", isPresented: $confirmReconnect, titleVisibility: .visible) {
            Button(store.hasOnDemandRules ? "关闭按需连接并切换" : "断开并重连") {
                if let draft { Task { await store.saveTakeoverMethod(draft, confirmed: true); self.draft = nil } }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("切换会清除原有按需规则；如已连接，将断开并用新方式重新连接。")
        }
    }
}

@MainActor
struct RuntimeSummaryCard: View {
    let store: ClashNextStore

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "RUNTIME SNAPSHOT", section: .overview, title: "运行时快照")
            let exit = store.snapshot.flatMap { snapshot in
                snapshot.nodes.values.lazy.filter { $0.verification(at: snapshot.sampled_unix_ms) == .verified }
                    .compactMap(\.exit_observation).max { $0.observed_unix_ms < $1.observed_unix_ms }
            }
            LabeledContent("运行引擎", value: store.snapshot?.engine ?? "等待快照")
            InstrumentRule()
            LabeledContent("已保存的设置", value: store.settingsAdoption.sessionLabel)
                .accessibilityIdentifier("settings-adoption")
            InstrumentRule()
            LabeledContent("最近观测出口") { Text.endpoint(exit?.exit_ip) }
            InstrumentRule()
            LabeledContent("ASN", value: exit?.asn ?? "未观测")
            InstrumentRule()
            LabeledContent("运行规则") { Text(store.snapshot.map { String($0.rule_count) } ?? "等待快照").instrumentReading() }
            InstrumentRule()
            LabeledContent("活跃连接") { Text(store.snapshot.map { String($0.counts.active_connections) } ?? "等待快照").instrumentReading() }
        }
        .monospacedDigit()
    }
}
