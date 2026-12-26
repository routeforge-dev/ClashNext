#if os(iOS)
import SwiftUI
import UIKit

struct PortableHome: View {
    let store: ClashNextStore
    let width: CGFloat
    let showPolicy: (PortablePolicyPage) -> Void
    let subscriptions: () -> Void
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var expanded = false
    @State private var highlighted: String?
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
            Text("本地代理 / \(address)")
                .font(InstrumentType.text(.caption).monospacedDigit()).foregroundStyle(palette.inkSecondary)
                .accessibilityLabel("LISTENING " + address)
                .accessibilityIdentifier("local-runtime-active-badge")
        } else if let address = store.snapshot?.takeover.listen_addr {
            Text(verbatim: address).font(InstrumentType.text(.caption).monospacedDigit())
        }
        VStack(alignment: .leading, spacing: 12) {
            if let daily = store.snapshot?.traffic.daily {
                PortableSectionTitle(en: "TRAFFIC", title: "流量明细", section: .traffic, detail: daily.date)
                if store.snapshot?.capabilities?.traffic_history == true { DailyBars(daily: daily) }
                PortableTrafficDetail(readings: readings)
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
                VStack(alignment: .leading, spacing: 0) {
                    Text("便携").font(.system(size: wordSize, weight: .black)).lineLimit(1)
                        .fixedSize().frame(height: wordSize)
                    PortableOutline(size: wordSize, color: palette.inkPrimary)
                        .frame(width: wordSize * 2, height: wordSize)
                }
                .accessibilityElement(children: .ignore).accessibilityLabel("便携终端").accessibilityAddTraits(.isHeader)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { stateLabels }.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .leading, spacing: 4) { stateLabels }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            VStack(spacing: -4) {
                PortableDial(readings: readings, sampled: store.snapshot?.traffic.daily != nil,
                             diameter: large ? 172 : min(172, column), highlighted: $highlighted)
                    .onChange(of: store.snapshot?.traffic.daily?.date) { _, _ in highlighted = nil }
                PortableConnection(store: store)
            }
            .frame(maxWidth: large ? .infinity : 172)
            .frame(maxWidth: .infinity, alignment: large ? .center : .trailing)
        }
    }

    @ViewBuilder private var stateLabels: some View {
        Text(store.connectionPhase.label).font(InstrumentType.text(.subheadline).bold())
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
                transfer(up: InstrumentFormat.rate(traffic.up_bps), down: InstrumentFormat.rate(traffic.down_bps))
                    .fontWeight(.bold).layoutPriority(1)
            } else {
                Text("速率 / 未采样").foregroundStyle(palette.inkSecondary)
            }
        }.font(InstrumentType.text(.footnote))
    }

    private func transfer(up: String, down: String) -> some View {
        (Text(verbatim: "↑ \(up)   ").foregroundColor(palette.rateInk(upload: true))
            + Text(verbatim: "↓ \(down)").foregroundColor(palette.rateInk(upload: false)))
            .monospacedDigit()
    }

    private func legend(_ readings: DailyBreakdown) -> some View {
        let snapshot = store.snapshot
        let daily = snapshot?.traffic.daily
        return VStack(alignment: .leading, spacing: 4) {
            Button {
                withAnimation(reduceMotion ? nil : InstrumentLayout.press) {
                    expanded.toggle()
                    if !expanded { highlighted = nil }
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: expanded ? "arrowtriangle.down.fill" : "arrowtriangle.right.fill").font(.caption2)
                    Text("今日策略流量").fontWeight(.semibold).foregroundStyle(palette.ink(.policies))
                    if let daily {
                        transfer(up: InstrumentFormat.bytes(daily.uploaded), down: InstrumentFormat.bytes(daily.downloaded))
                    } else { Text("未采样") }
                }.frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            }.buttonStyle(PortablePress()).accessibilityValue(expanded ? "已展开" : "已收起")
                .accessibilityIdentifier("home-policy-legend")
            if expanded {
                if let daily, let snapshot {
                    Text(verbatim: "\(routingDate(daily.from_unix_ms)) – \(routingDate(snapshot.sampled_unix_ms))")
                    if readings.total > 0 {
                        Text("分母 \(DailyBreakdown.amount(readings.total)) │ 按字节计，上传加下载，含已结束连接。")
                        InstrumentActionRow {
                            ForEach(readings.policies) { slice in
                                let selected = highlighted == slice.id
                                Button { highlighted = selected ? nil : slice.id } label: {
                                    HStack(spacing: 4) {
                                        palette.series(RoutingSwatch.policy(slice.id)).frame(width: 9, height: 9).accessibilityHidden(true)
                                        Text(verbatim: slice.id)
                                        Text(slice.percent).bold().foregroundStyle(palette.inkPrimary)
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
            shortcut(.requests, "活动请求", live?.counts.active_connections, series: "teal", identifier: "活跃连接") {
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
                          identifier: String? = nil, action: @escaping () -> Void) -> some View {
        let name = identifier ?? title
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
        .accessibilityLabel(Text(verbatim: "\(name) / \(count.map { String($0) } ?? "未采样")"))
        .accessibilityIdentifier("home-\(name)")
    }

    private var currentPolicy: some View {
        let snapshot = store.snapshot
        let group = snapshot?.groups[store.activeMode == .global ? "GLOBAL" : "节点选择"] ?? snapshot?.orderedGroups.first
        let chain = group.flatMap { snapshot?.portableChain(from: $0.name) } ?? []
        return Button { showPolicy(.groups) } label: {
            VStack(alignment: .leading, spacing: 5) {
                PortableEyebrow(text: "CURRENT POLICY", section: .policies, caption: "当前策略")
                if store.activeMode == .direct { Text("直连  ›  DIRECT").font(InstrumentType.text(.headline)) }
                else if let group {
                    Text(verbatim: chain.joined(separator: "  ›  ")).font(InstrumentType.text(.headline))
                    if group.name != "节点选择" && store.activeMode != .global {
                        Text("首个策略组").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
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

    private var routeExplanation: some View {
        VStack(alignment: .leading, spacing: 8) {
            PortableSectionTitle(en: "ROUTE EXPLAIN", title: "这条请求怎么走", section: .advanced)
            if let trace = store.lastTrace {
                Text(trace.originBadgeText).font(InstrumentType.text(.caption))
                if let input = trace.input { Text(verbatim: input.target).font(InstrumentType.text(.headline)) }
                if let error = trace.error { Text("追踪失败 / \(error.category)") }
                else {
                    Text(trace.ruleSummaryLine)
                    ForEach(trace.group_hops) { hop in Text("\(hop.group)  ›  \(hop.selected)") }
                    if let action = trace.final_action { Text(verbatim: action.uppercased()).bold() }
                }
            } else { Text("追踪地址后，这里会显示规则和出站链路。").font(InstrumentType.text(.footnote)) }
            Button("追踪其他地址") { store.selectedSection = .advanced }.buttonStyle(PortablePillStyle(small: true))
        }.privacySensitive()
    }
}

// Positive NSStrokeWidth draws the actual CJK outlines without filling the counters.
private struct PortableOutline: UIViewRepresentable {
    let size: CGFloat
    let color: Color
    func makeUIView(context: Context) -> UILabel { UILabel() }
    func updateUIView(_ view: UILabel, context: Context) {
        view.attributedText = NSAttributedString(string: "终端", attributes: [
            .font: UIFont.systemFont(ofSize: size, weight: .black), .strokeColor: UIColor(color), .strokeWidth: 150 / max(size, 1)
        ])
    }
}

private struct PortableConnection: View {
    let store: ClashNextStore
    @State private var disconnect: TakeoverMethod?

    var body: some View {
        let phase = store.connectionPhase
        let method = store.takeoverMethod
        let enabled = store.canToggleConnection
        let title = switch phase {
        case .off: "连接"
        case .connecting: enabled ? "取消连接" : "正在连接…"
        case .on: "断开连接"
        case .stopping: "正在断开…"
        case .failed: "重试连接"
        }
        Button(title) {
            if phase == .on { disconnect = method }
            else { Task { await store.activateConnectionSwitch(phase: phase, method: method) } }
        }
        .buttonStyle(PortablePillStyle(primary: true, expands: true)).disabled(!enabled)
        .accessibilityLabel(phase == .on ? "断开" : (store.connectionFailure == nil ? title : "重试"))
        .accessibilityValue("\(method.title)，\(phase.label)")
        .accessibilityIdentifier(method == .localPort ? "toggle-local-runtime" : "connection-switch")
        .fullScreenCover(isPresented: Binding(get: { disconnect != nil }, set: { if !$0 { disconnect = nil } })) {
            if let chosen = disconnect {
                PortableDisconnectConfirmation {
                    Task { await store.activateConnectionSwitch(phase: .on, method: chosen) }
                }
            }
        }
        .onChange(of: phase) { _, next in if next != .on { disconnect = nil } }
        .onChange(of: method) { _, _ in disconnect = nil }
    }
}

struct PortableMode: View {
    let store: ClashNextStore
    var showsPreferences = true
    private func name(_ option: RoutingModeOption) -> String {
        switch option { case .rule: "规则"; case .global: "全局"; case .direct: "直连" }
    }
    var body: some View {
        let running = store.isLocalRuntimeRunning || store.isSystemTunnelConnected
        VStack(alignment: .leading, spacing: 2) {
            PortableSegment(options: RoutingModeOption.allCases, current: running ? store.activeMode : store.nextConnectionMode,
                            label: name, id: { $0.accessibilityID }, prefix: "临时切换为 ") { option in
                Task { await store.setRoutingMode(option) }
            }
            if !store.modeFeedback.isEmpty { Text(store.modeFeedback).font(InstrumentType.text(.caption)) }
            if showsPreferences { PortableModePreferences(store: store) }
        }
        .disabled(!store.canEditMode).accessibilityElement(children: .contain).accessibilityLabel("路由模式")
    }
}

private struct PortableModePreferences: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        InstrumentActionRow {
            Text("临时 MODE: \(store.activeMode?.upperLabel ?? "—")")
                .accessibilityLabel("MODE: \(store.activeMode?.upperLabel ?? "—")").accessibilityIdentifier("active-mode-readout")
            Text("已保存 / \(store.savedModeLabel)").accessibilityIdentifier("saved-mode-readout")
            Menu("保存路由模式") {
                Button("跟随订阅") { Task { await store.saveRoutingMode(nil) } }
                ForEach(RoutingModeOption.allCases) { option in
                    Button("保存 \(option.title)") { Task { await store.saveRoutingMode(option) } }
                }
            }.frame(minHeight: 44).disabled(!store.canEditMode).accessibilityIdentifier("save-routing-mode")
        }.font(InstrumentType.text(.caption)).foregroundStyle(InstrumentPalette(isDark: scheme == .dark).inkSecondary)
    }
}

private struct PortableTrafficDetail: View {
    let readings: DailyBreakdown
    @Environment(\.colorScheme) private var scheme
    private enum Dimension: String, CaseIterable { case policy = "按策略", node = "按节点", exit = "实测出口" }
    @State private var dimension = Dimension.policy

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let rows = switch dimension {
        case .policy: readings.policies
        case .node: readings.nodes
        case .exit: readings.exits
        }
        PortableSegment(options: Dimension.allCases, current: dimension, label: { $0.rawValue }) { dimension = $0 }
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
                        Text(slice.amount)
                        Text(slice.percent).bold().frame(minWidth: 52, alignment: .trailing)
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
