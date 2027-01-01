#if os(iOS)
import SwiftUI

struct PortableHome: View {
    let store: ClashNextStore
    let width: CGFloat
    let showPolicy: (PortablePolicyPage) -> Void
    let subscriptions: () -> Void
    let requestDisconnect: (ConnectionSwitchTarget) -> Void
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @Binding var expanded: Bool
    @Binding var highlighted: String?
    @Binding var dimension: PortableTrafficDimension
    @Binding var restoreFocus: Bool
    @AccessibilityFocusState private var connectionFocused: Bool
    @ScaledMetric(relativeTo: .footnote) private var numberSize: CGFloat = 18

    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private var column: CGFloat { max(0, (width - 40) / 2) }
    private var wordSize: CGFloat { min(column / 2, width >= 414 ? 92 : (width >= 380 ? 84 : 76)) }

    var body: some View {
        let readings = DailyBreakdown(store.snapshot)
        VStack(alignment: .leading, spacing: 0) {
            TimelineView(.everyMinute) { context in
                let date = context.date.formatted(.verbatim("\(year: .defaultDigits).\(month: .twoDigits).\(day: .twoDigits)", timeZone: .current, calendar: .current))
                PortableEyebrow(text: "PORTABLE TERMINAL / " + date)
            }
            .padding(.bottom, 4)
            hero(readings).padding(.bottom, 8)
                #if DEBUG && targetEnvironment(simulator)
                .onChange(of: readings.policies.count, initial: true) { _, count in
                    if count >= 7 && ProcessInfo.processInfo.environment["CN_LOOPBACK_PROFILE"] != nil {
                        FileHandle.standardOutput.write(Data("CN_POLICY_SERIES \(count)\n".utf8))
                    }
                }
                #endif
            if store.currentProfile == nil && store.connectionPhase == .off {
                HStack {
                    Text("还没有配置，先导入一个才能连接。").font(InstrumentType.text(.footnote)).foregroundStyle(palette.ink(.profiles))
                    Spacer(minLength: 0)
                    Button("去导入") { store.selectedSection = .profiles }.buttonStyle(PortablePillStyle(small: true))
                        .accessibilityIdentifier("home-import-profile")
                }
                .padding(.leading, 10).padding(.trailing, 6).background(palette.plane)
                .overlay(alignment: .leading) { palette.signal.frame(width: 4) }.padding(.bottom, 8)
            }
            if case .failed(let reason) = store.connectionPhase {
                Text(reason).font(InstrumentType.text(.footnote)).padding(.bottom, 8)
            }
            KernelBlockNotice(store: store)
            InstrumentRule()
            information
            legend(readings)
            shortcuts.padding(.bottom, 12)
            PortableMode(store: store, showsPreferences: false)
            currentPolicy.padding(.top, 12)
        }
        if store.errorBanner != store.connectionFailure || store.errorBanner == nil { StatusBannersView(store: store) }
        PendingDiffBannerView(store: store)
        if store.currentProfile != nil || store.lastTrace != nil { routeExplanation }
        PortableModePreferences(store: store)
        if store.isLocalRuntimeRunning {
            let address = "127.0.0.1:\(store.localProxyPort)"
            (Text("本地代理 / ") + Text(verbatim: address).font(.caption.monospaced()))
                .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                .accessibilityLabel("本地监听地址 " + address)
                .accessibilityIdentifier("local-runtime-active-badge")
        } else if let address = store.snapshot?.takeover.listen_addr {
            Text(verbatim: address).font(.caption.monospaced())
        }
        VStack(alignment: .leading, spacing: 12) {
            if let snapshot = store.snapshot, let daily = snapshot.traffic.daily {
                PortableSectionTitle(en: "TRAFFIC", title: "流量明细", section: .traffic, detail: daily.date)
                if snapshot.capabilities?.traffic_history == true {
                    DailyBars(daily: daily, window: DailyWindow(daily, through: snapshot.sampled_unix_ms))
                }
                PortableTrafficDetail(readings: readings, dimension: $dimension)
            }
            ThroughputCard(store: store)
            if let counts = store.snapshot?.counts {
                Text("本次连接分布 │ 直连 \(counts.direct_connections) / 代理 \(counts.proxied_connections) / 拒绝 \(counts.rejected_connections)")
                    .font(InstrumentType.text(.caption).monospacedDigit()).foregroundStyle(palette.inkSecondary)
            }
        }.id(WorkbenchSection.traffic)
        TakeoverControlPlaneView(store: store)
        RuntimeSummaryCard(store: store)
    }

    private func hero(_ readings: DailyBreakdown) -> some View {
        let large = typeSize.isAccessibilitySize
        let layout = large ? AnyLayout(VStackLayout(spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
        return layout {
            VStack(alignment: .leading, spacing: 2) {
                InstrumentWordmark(solid: "便携", hollow: "终端", size: wordSize)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { stateLabels }.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .leading, spacing: 4) { stateLabels }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            VStack(spacing: 4) {
                PortableDial(readings: readings, sampled: store.snapshot?.traffic.daily != nil,
                             diameter: large ? 172 : min(172, column), highlighted: $highlighted)
                // Keep the switch's gesture and AX element stable while the dial
                // refreshes. A confirmed block changes only its spoken status.
                PortableConnection(target: store.connectionTarget, enabled: store.canToggleConnection,
                                   readout: store.connectionReadout, store: store, requestDisconnect: requestDisconnect)
                    .equatable()
                    .id("home-connection")
                    .accessibilityFocused($connectionFocused)
                    .onAppear {
                        if restoreFocus {
                            connectionFocused = true
                            restoreFocus = false
                        }
                    }
            }
            .frame(maxWidth: large ? .infinity : 172)
            .frame(maxWidth: .infinity, alignment: large ? .center : .trailing)
        }
    }

    @ViewBuilder private var stateLabels: some View {
        Text(store.connectionReadout).font(InstrumentType.text(.subheadline).bold())
            .accessibilityIdentifier("connection-state").accessibilityAddTraits(.isHeader)
        let ink = store.connectionPhase == .on ? palette.inkPrimary : palette.inkSecondary
        QuickTakeoverMenu(store: store, compact: true)
            .font(InstrumentType.text(.caption2)).labelStyle(.titleOnly).menuIndicator(.hidden).foregroundStyle(ink)
            .padding(.horizontal, 5).frame(minHeight: 20)
            .overlay {
                Rectangle().stroke(style: StrokeStyle(lineWidth: 1, dash: store.connectionPhase == .on ? [] : [3, 2]))
                    .foregroundStyle(ink).allowsHitTesting(false)
            }
            .frame(minWidth: 44, minHeight: 44).contentShape(Rectangle())
    }

    private var information: some View {
        let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) : AnyLayout(HStackLayout(spacing: 4))
        return layout {
            Button { store.selectedSection = .profiles } label: {
                HStack(spacing: 4) {
                    Text(verbatim: store.currentProfile?.sourceName ?? "无配置")
                        .lineLimit(typeSize.isAccessibilitySize ? nil : 1).truncationMode(.middle)
                    if let start = store.connectionStartedAt {
                        TimelineView(.everyMinute) { context in
                            let minutes = max(0, Int(context.date.timeIntervalSince(start) / 60))
                            Text(minutes == 0 ? "· 不足 1 分钟" : minutes < 60 ? "· \(minutes) 分" : "· \(minutes / 60) 小时 \(minutes % 60) 分")
                                .monospacedDigit().layoutPriority(1)
                        }
                        .accessibilityIdentifier("home-uptime")
                    }
                }.frame(minWidth: 44, minHeight: 44, alignment: .leading).contentShape(Rectangle())
            }.buttonStyle(PortablePress()).accessibilityHint("查看配置来源")
            if !typeSize.isAccessibilitySize { Spacer(minLength: 0) }
            if let traffic = store.snapshot?.traffic {
                transfer(up: InstrumentFormat.rate(traffic.up_bps), down: InstrumentFormat.rate(traffic.down_bps), palette: palette)
                    .instrumentReading(.footnote, weight: 700).layoutPriority(1)
            } else {
                Text("速率 / 未采样").foregroundStyle(palette.inkSecondary)
            }
        }.font(InstrumentType.text(.footnote))
    }

    private func legend(_ readings: DailyBreakdown) -> some View {
        let snapshot = store.snapshot
        let daily = snapshot?.traffic.daily
        return VStack(alignment: .leading, spacing: 4) {
            // Keep the press target independent of the rolling window and policy rows below.
            PortableLegendToggle(uploaded: daily?.uploaded, downloaded: daily?.downloaded, expanded: expanded) {
                expanded.toggle()
                if !expanded { highlighted = nil }
            }
            .equatable()
            if expanded {
                if let daily, let snapshot {
                    Text(verbatim: DailyWindow(daily, through: snapshot.sampled_unix_ms).label)
                    if readings.total > 0 {
                        Text("分母 \(DailyBreakdown.amount(readings.total)) │ 按字节计，上传加下载，含已结束连接。")
                        InstrumentActionRow {
                            ForEach(readings.policies) { slice in
                                let selected = highlighted == slice.id
                                Button { highlighted = selected ? nil : slice.id } label: {
                                    HStack(spacing: 4) {
                                        palette.series(RoutingSwatch.policy(slice.id)).frame(width: 9, height: 9).accessibilityHidden(true)
                                        Text(verbatim: slice.id)
                                        Text(slice.percent).instrumentReading(.caption, weight: 700).foregroundStyle(palette.inkPrimary)
                                    }
                                    .padding(.horizontal, 4).frame(minHeight: 44)
                                    .background(selected ? palette.recessed : .clear)
                                }.buttonStyle(PortablePress()).accessibilityValue(slice.amount)
                                    .accessibilityAddTraits(selected ? .isSelected : [])
                            }
                        }
                    } else { Text("这个时段还没有流量。") }
                    Button("查看流量明细") { store.selectedSection = .traffic }
                        .buttonStyle(PortablePillStyle(small: true)).accessibilityIdentifier("home-traffic-detail")
                } else { Text("今日策略流量 / 未采样") }
            }
        }.font(InstrumentType.text(.caption).monospacedDigit()).foregroundStyle(palette.inkSecondary)
    }

    private var shortcuts: some View {
        let live = store.snapshot
        let counts = store.currentProfile?.report.counts
        let columns = Array(repeating: GridItem(.flexible(), spacing: 8), count: typeSize.isAccessibilitySize ? 1 : 2)
        return LazyVGrid(columns: columns, spacing: 6) {
            shortcut(.policies, "策略组", live?.groups.count ?? counts?.groups, series: "steel") { showPolicy(.groups) }
            shortcut(.requests, "活动请求", live?.counts.active_connections, series: "teal") {
                store.selectedSection = .connections
            }
            shortcut(.rules, "规则", live.map { Int($0.rule_count) } ?? counts?.rules, series: "sand") { showPolicy(.rules) }
            shortcut(.dns, "今日 DNS", dnsTotal, series: "magenta") { showPolicy(.dns) }
                .disabled(live?.dns_today == nil && (!store.canQueryDNS || live?.takeover.dns_enabled != true))
            shortcut(.nodes, "节点", live?.nodes.count ?? counts?.nodes, series: "orange") { showPolicy(.nodes) }
            shortcut(.subs, "订阅", store.subscriptions.loaded ? store.subscriptions.sources.count : nil, series: "violet", action: subscriptions)
        }
    }

    private var dnsTotal: Int? {
        guard let matrix = store.snapshot?.dns_today else { return nil }
        var total = 0
        for route in matrix.values {
            for count in route.values {
                guard count <= UInt64(Int.max - total) else { return nil }
                total += Int(count)
            }
        }
        return total
    }

    private func shortcut(_ icon: PortableIcon, _ title: String, _ count: Int?, series: String,
                          action: @escaping () -> Void) -> some View {
        let ink = palette.ink(icon.section)
        return Button(action: action) {
            HStack(spacing: 4) {
                icon.glyph.foregroundStyle(ink)
                VStack(alignment: .leading, spacing: 1) {
                    Text(icon.section.english).font(InstrumentPalette.saira(9.5, weight: 600, width: 100)).tracking(0.35)
                    Text(title).font(InstrumentType.text(.footnote).weight(.semibold))
                }.foregroundStyle(ink)
                Spacer(minLength: 0)
                if let count {
                    Text(count, format: .number).font(InstrumentPalette.saira(numberSize, width: 100))
                        .monospacedDigit().lineLimit(1).minimumScaleFactor(0.65).foregroundStyle(palette.inkPrimary)
                } else { Text("未采样").font(InstrumentType.text(.caption).weight(.semibold)).foregroundStyle(palette.inkSecondary) }
            }
            .padding(.horizontal, 6).padding(.vertical, 6).padding(.bottom, 3).frame(minHeight: 48)
            .background(palette.plane).overlay(alignment: .bottom) { palette.series(series).frame(height: 3).accessibilityHidden(true) }
        }
        .buttonStyle(PortablePress())
        .accessibilityLabel(Text(verbatim: "\(title) / \(count.map { String($0) } ?? "未采样")"))
        .accessibilityIdentifier("home-\(title)")
    }

    private var currentPolicy: some View {
        let snapshot = store.snapshot
        let group = snapshot?.homePolicy
        let chain = group.flatMap { snapshot?.portableChain(from: $0.name) } ?? []
        return Button { showPolicy(.groups) } label: {
            VStack(alignment: .leading, spacing: 5) {
                ViewThatFits(in: .horizontal) {
                    PortableEyebrow(text: "CURRENT POLICY", section: .policies, caption: "当前策略").fixedSize()
                    PortableSectionTitle(en: "CURRENT POLICY", title: "当前策略", section: .policies)
                }
                if store.activeMode == .direct {
                    policyHeadline(["直连", "DIRECT"], name: "DIRECT")
                } else if let group {
                    policyHeadline(chain, name: group.name, global: store.activeMode == .global)
                    if store.activeMode == .rule {
                        Text(group.name == "节点选择" ? "规则 │ 实际路径以请求为准" : "规则 │ 首个策略组，实际路径以请求为准")
                            .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                    }
                    if let snapshot, let name = chain.last, let node = snapshot.nodes[name] {
                        PortableNodeMetrics(node: node, snapshot: snapshot)
                    }
                } else {
                    Text(store.currentProfile == nil ? "还没有配置" : "当前策略未采样").font(InstrumentType.text(.headline))
                }
            }
            .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(palette.plane)
        }.buttonStyle(PortablePress()).multilineTextAlignment(.leading).accessibilityIdentifier("home-current-policy")
    }

    private func policyHeadline(_ chain: [String], name: String, global: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            palette.series(RoutingSwatch.policy(name)).frame(width: 9, height: 9).accessibilityHidden(true)
            // Wrap at a hop boundary before wrapping inside a node name. Keep the
            // separator with the following member, not at the end of the last row.
            InstrumentActionRow {
                if global { Text("全局") }
                ForEach(chain.indices, id: \.self) { index in
                    let prefix = index == 0 && !global ? "" : "›  "
                    RoutingNodeTitle(name: prefix + chain[index])
                }
            }
            .font(InstrumentType.text(.headline))
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text(verbatim: (global ? "全局  ›  " : "") + chain.joined(separator: "  ›  ")))
        }
    }

    private var routeExplanation: some View {
        VStack(alignment: .leading, spacing: 8) {
            PortableSectionTitle(en: "ROUTE EXPLAIN", title: "这条请求怎么走", section: .advanced)
            if let trace = store.lastTrace {
                Text(trace.originBadgeText).font(InstrumentType.text(.caption))
                if let input = trace.input { Text(verbatim: input.target).font(.headline.monospaced()) }
                if let error = trace.error { Text("追踪失败 / \(error.category)") }
                else {
                    Text(trace.ruleSummaryLine)
                    ForEach(trace.group_hops) { hop in Text("\(hop.group)  ›  \(hop.selected)") }
                    if let action = trace.actionLabel { Text(verbatim: action).bold() }
                }
            } else { Text("追踪地址后，这里会显示规则和出站链路。").font(InstrumentType.text(.footnote)) }
            Button("追踪其他地址") { store.selectedSection = .advanced }.buttonStyle(PortablePillStyle(small: true))
        }.privacySensitive()
    }
}

private func transfer(up: String, down: String, palette: InstrumentPalette) -> some View {
    Text(verbatim: "↑ \(up)   ").foregroundColor(palette.rateInk(upload: true))
        + Text(verbatim: "↓ \(down)").foregroundColor(palette.rateInk(upload: false))
}

private struct PortableLegendToggle: View, Equatable {
    let uploaded: UInt64?
    let downloaded: UInt64?
    let expanded: Bool
    let toggle: () -> Void
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.expanded == rhs.expanded && lhs.uploaded == rhs.uploaded && lhs.downloaded == rhs.downloaded
    }

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        Button {
            withAnimation(reduceMotion ? nil : InstrumentLayout.press) { toggle() }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: expanded ? "arrowtriangle.down.fill" : "arrowtriangle.right.fill").font(.caption2)
                Text("今日策略流量").fontWeight(.semibold).foregroundStyle(palette.ink(.policies))
                if let uploaded, let downloaded {
                    transfer(up: InstrumentFormat.bytes(uploaded), down: InstrumentFormat.bytes(downloaded), palette: palette)
                        .instrumentReading(.caption)
                } else { Text("未采样") }
            }
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(PortablePress())
        .accessibilityActivationPoint(UnitPoint.center)
        .accessibilityValue(expanded ? "已展开" : "已收起")
        .accessibilityIdentifier("home-policy-legend")
    }
}

private struct PortableConnection: View, Equatable {
    let target: ConnectionSwitchTarget
    let enabled: Bool
    let readout: String
    let store: ClashNextStore
    let requestDisconnect: (ConnectionSwitchTarget) -> Void
    @Environment(\.scenePhase) private var scenePhase

    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.store === rhs.store && lhs.target == rhs.target && lhs.enabled == rhs.enabled && lhs.readout == rhs.readout
    }

    private var label: String {
        switch target.phase {
        case .on: "断开"
        case .failed: "重试"
        default: target.title(enabled: enabled)
        }
    }

    var body: some View {
        let phase = target.phase
        let method = target.method
        Button {
            guard scenePhase == .active, target == store.connectionTarget, store.canToggleConnection else { return }
            if phase == .on { requestDisconnect(target) }
            else { Task { await store.activateConnectionSwitch(target) } }
        } label: {
            Text(target.title(enabled: enabled))
                .frame(maxWidth: .infinity, minHeight: 36)
                .contentShape(Rectangle())
        }
        .buttonStyle(PortablePillStyle(primary: true, expands: true)).disabled(!enabled)
        .accessibilityLabel(Text(verbatim: label))
        .accessibilityActivationPoint(UnitPoint.center)
        .accessibilityValue("\(method.title)，\(readout)")
        .accessibilityIdentifier(method == .localPort ? "toggle-local-runtime" : "connection-switch")
    }
}

private struct PortableModeSelector: View, Equatable {
    let store: ClashNextStore
    let current: RoutingModeOption?
    let enabled: Bool

    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.store === rhs.store && lhs.current == rhs.current && lhs.enabled == rhs.enabled
    }

    var body: some View {
        PortableSegment(options: RoutingModeOption.allCases, current: current,
                        label: { $0.title }, id: { $0.accessibilityID }, prefix: "临时切换为") { option in
            Task { await store.setRoutingMode(option) }
        }
        .disabled(!enabled)
    }
}

struct PortableMode: View {
    let store: ClashNextStore
    var showsPreferences = true
    var body: some View {
        let running = store.isLocalRuntimeRunning || store.isSystemTunnelConnected
        VStack(alignment: .leading, spacing: 2) {
            PortableModeSelector(store: store, current: running ? store.activeMode : store.nextConnectionMode,
                                 enabled: store.canEditMode)
                .equatable()
            if !store.modeFeedback.isEmpty { Text(store.modeFeedback).font(InstrumentType.text(.caption)) }
            if showsPreferences { PortableModePreferences(store: store) }
        }
        .accessibilityElement(children: .contain).accessibilityLabel("路由模式")
    }
}

private struct PortableModePreferences: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        InstrumentActionRow {
            Text("当前模式 / \(store.activeMode?.title ?? "—")").accessibilityIdentifier("active-mode-readout")
            Text("已保存 / \(store.savedModeLabel)").accessibilityIdentifier("saved-mode-readout")
            Menu("保存路由模式") {
                Button("跟随订阅") { Task { await store.saveRoutingMode(nil) } }
                ForEach(RoutingModeOption.allCases) { option in
                    Button("保存为\(option.title)模式") { Task { await store.saveRoutingMode(option) } }
                }
            }.frame(minHeight: 44).disabled(!store.canEditMode).accessibilityIdentifier("save-routing-mode")
        }.font(InstrumentType.text(.caption)).foregroundStyle(InstrumentPalette(isDark: scheme == .dark).inkSecondary)
    }
}

enum PortableTrafficDimension: String, CaseIterable { case policy = "按策略", node = "按节点", exit = "实测出口" }

private struct PortableTrafficDetail: View {
    let readings: DailyBreakdown
    @Environment(\.colorScheme) private var scheme
    @Binding var dimension: PortableTrafficDimension

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let rows = switch dimension {
        case .policy: readings.policies
        case .node: readings.nodes
        case .exit: readings.exits
        }
        PortableSegment(options: PortableTrafficDimension.allCases, current: dimension, label: { $0.rawValue }) { dimension = $0 }
        if readings.total > 0 {
            Text("今日 │ 分母 \(DailyBreakdown.amount(readings.total)) │ 上传加下载，含已结束连接")
                .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
            LazyVStack(spacing: 0) {
                ForEach(rows) { slice in
                    HStack(spacing: 6) {
                        if dimension == .policy { RoutingSwatch(name: slice.id) }
                        else if dimension == .exit {
                            palette.series(RoutingRegion.series(slice.id)).frame(width: 9, height: 9).accessibilityHidden(true)
                            Text(verbatim: RoutingRegion.label(slice.id))
                        } else { Text(verbatim: slice.id) }
                        Spacer(minLength: 2)
                        Text(slice.amount).instrumentReading(.footnote)
                        Text(slice.percent).instrumentReading(.footnote, weight: 700).frame(minWidth: 52, alignment: .trailing)
                    }.font(InstrumentType.text(.footnote).monospacedDigit()).padding(.vertical, 8)
                    InstrumentRule()
                }
            }.privacySensitive()
        } else { Text("这个时段还没有流量。").font(InstrumentType.text(.footnote)) }
    }
}

private struct PortableDial: View {
    let readings: DailyBreakdown
    let sampled: Bool
    let diameter: CGFloat
    @Binding var highlighted: String?
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let selected = readings.policies.first { $0.id == highlighted }
        let value = selected?.amount ?? (sampled ? (readings.total > 0 ? DailyBreakdown.amount(readings.total) : "今日暂无流量") : "未采样")
        let parts = value.split(separator: " ", maxSplits: 1)
        ZStack {
            Canvas { context, size in
                let scale = min(size.width, size.height) / 200
                context.scaleBy(x: scale, y: scale)
                let center = CGPoint(x: 100, y: 100)
                func orbit(_ radius: CGFloat, _ color: Color, _ width: CGFloat) {
                    let rect = CGRect(x: 100 - radius, y: 100 - radius, width: 2 * radius, height: 2 * radius)
                    context.stroke(Path(ellipseIn: rect), with: .color(color), lineWidth: width)
                }
                orbit(88, palette.portableTick, 1); orbit(64, palette.portableTick, 1)
                context.stroke(Path(ellipseIn: CGRect(x: 24, y: 24, width: 152, height: 152)),
                               with: .color(palette.recessed), style: StrokeStyle(lineWidth: 6, dash: readings.total > 0 ? [] : [3, 5]))
                for tick in 0..<40 where tick % 10 == 0 || tick % 4 == 0 {
                    let major = tick % 10 == 0
                    let angle = CGFloat(tick) * .pi / 20
                    func point(_ r: CGFloat) -> CGPoint { CGPoint(x: 100 + sin(angle) * r, y: 100 - cos(angle) * r) }
                    var path = Path(); path.move(to: point(88)); path.addLine(to: point(major ? 96 : 92))
                    context.stroke(path, with: .color(major ? palette.inkPrimary : palette.portableTick), lineWidth: major ? 1.5 : 1)
                }
                for slice in readings.policies where slice.share > 0 {
                    let start = 360 * slice.start - 90
                    let arc = 360 * slice.share
                    let inset = min(1.1, arc / 4)
                    let color = palette.series(RoutingSwatch.policy(slice.id))
                    let active = selected?.id == slice.id
                    func segment(_ radius: CGFloat) -> Path {
                        var path = Path()
                        path.addArc(center: center, radius: radius, startAngle: .degrees(start + inset),
                                    endAngle: .degrees(start + arc - inset), clockwise: false)
                        return path
                    }
                    context.stroke(segment(76), with: .color(color.opacity(active || selected == nil ? 1 : 0.25)), lineWidth: 6)
                    if active { context.stroke(segment(68), with: .color(palette.inkPrimary), lineWidth: 2) }
                }
            }.accessibilityHidden(true)
            VStack(spacing: 2) {
                Text(verbatim: selected?.id ?? "流量").font(InstrumentType.text(.caption2).weight(.semibold)).lineLimit(1)
                    .foregroundStyle(palette.inkSecondary).accessibilityHidden(true)
                (Text(verbatim: String(parts[0])).font(readings.total > 0 ? InstrumentPalette.saira(26, weight: 800, width: 112) : InstrumentType.text(.subheadline))
                    + Text(verbatim: parts.count == 2 ? " " + String(parts[1]) : "").font(InstrumentPalette.saira(10, weight: 800, width: 112)))
                    .lineLimit(1).minimumScaleFactor(0.55)
                    .accessibilityLabel(Text(verbatim: selected.map { "\($0.id) / \(value) / \($0.percent)" } ?? "今日策略流量 / \(value)"))
                    .accessibilityIdentifier("home-classification")
                if readings.total > 0 {
                    Text(selected.map { "占 \($0.percent)" } ?? "今日，按字节")
                        .font(InstrumentType.text(.caption2)).foregroundStyle(palette.inkSecondary).accessibilityHidden(true)
                }
            }
            .dynamicTypeSize(...DynamicTypeSize.xxxLarge).padding(.horizontal, 4)
            .frame(maxWidth: 104)
        }
        .frame(width: diameter, height: diameter)
        .contentShape(Circle())
        .onTapGesture { point in
            let x = point.x - diameter / 2
            let y = point.y - diameter / 2
            guard hypot(x, y) >= diameter * 0.28 else { highlighted = nil; return }
            let turns = atan2(Double(x), -Double(y)) / (2 * Double.pi)
            let position = turns < 0 ? turns + 1 : turns
            let hit = readings.policies.first { position >= $0.start && position < $0.start + $0.share }
            highlighted = highlighted == hit?.id ? nil : hit?.id
        }
    }
}
#endif
