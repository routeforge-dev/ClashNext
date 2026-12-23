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
    @ScaledMetric(relativeTo: .footnote) private var numberSize: CGFloat = 18

    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private var column: CGFloat { max(0, (width - 40) / 2) }
    private var wordSize: CGFloat { min(column / 2, width >= 414 ? 92 : (width >= 380 ? 84 : 76)) }

    var body: some View {
        let readings = PortableDistribution(counts: store.snapshot?.counts, palette: palette)
        VStack(alignment: .leading, spacing: 0) {
            TimelineView(.everyMinute) { context in
                let date = context.date.formatted(.verbatim("\(year: .defaultDigits).\(month: .twoDigits).\(day: .twoDigits)", timeZone: .current, calendar: .current))
                PortableEyebrow(text: "PORTABLE TERMINAL / " + date)
            }
            .padding(.bottom, 4)
            hero(readings).padding(.bottom, 8)
            if store.currentProfile == nil && store.connectionPhase == .off {
                HStack {
                    Text("还没有配置，先导入一个才能连接。").font(.footnote)
                    Spacer(minLength: 0)
                    Button("去导入") { store.selectedSection = .profiles }.buttonStyle(PortablePillStyle(small: true))
                }
                .padding(.leading, 10).padding(.trailing, 6).background(palette.plane)
                .overlay(alignment: .leading) { palette.signal.frame(width: 4) }.padding(.bottom, 8)
            }
            if case .failed(let reason) = store.connectionPhase {
                Text(reason).font(.footnote).padding(.bottom, 8)
            }
            InstrumentRule()
            information
            legend(readings)
            shortcuts.padding(.bottom, 12)
            PortableMode(store: store)
            currentPolicy.padding(.top, 12)
        }
        if store.errorBanner != store.connectionFailure || store.errorBanner == nil { StatusBannersView(store: store) }
        PendingDiffBannerView(store: store)
        if let session = store.localRewriteSession { LocalRewriteControl(store: store, session: session).id(session) }
        if store.currentProfile != nil || store.lastTrace != nil { routeExplanation }
        ThroughputCard(store: store).id(WorkbenchSection.traffic)
        TakeoverControlPlaneView(store: store)
        RuntimeSummaryCard(store: store)
    }

    private func hero(_ readings: PortableDistribution) -> some View {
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
                InstrumentActionRow {
                    Text(store.connectionPhase.label).font(.subheadline.bold())
                        .accessibilityIdentifier("connection-state").accessibilityAddTraits(.isHeader)
                    QuickTakeoverMenu(store: store, compact: true)
                        .font(.caption2).labelStyle(.titleOnly).menuIndicator(.hidden)
                        .foregroundStyle(store.connectionPhase == .on ? palette.inkPrimary : palette.inkSecondary)
                        .padding(.horizontal, 5).frame(minHeight: 20)
                        .overlay {
                            Rectangle().stroke(style: StrokeStyle(lineWidth: 1, dash: store.connectionPhase == .on ? [] : [3, 2]))
                                .foregroundStyle(store.connectionPhase == .on ? palette.inkPrimary : palette.inkSecondary)
                                .allowsHitTesting(false)
                        }
                        .frame(minWidth: 44, minHeight: 44).contentShape(Rectangle())
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            VStack(spacing: -4) {
                PortableDial(readings: readings).frame(width: min(172, large ? 172 : column), height: min(172, large ? 172 : column))
                PortableConnection(store: store)
            }
            .frame(maxWidth: large ? .infinity : 172).frame(maxWidth: .infinity)
        }
    }

    private var information: some View {
        let traffic = store.snapshot?.traffic
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 4) {
                Button {
                    store.selectedSection = .profiles
                } label: {
                    Text(verbatim: store.currentProfile?.sourceName ?? "无配置")
                        .lineLimit(typeSize.isAccessibilitySize ? nil : 1).truncationMode(.middle)
                        .frame(minWidth: 44, minHeight: 44, alignment: .leading).contentShape(Rectangle())
                }.buttonStyle(PortablePress()).accessibilityHint("查看配置来源")
                Spacer(minLength: 0)
                if let traffic {
                    Text(verbatim: "↑ \(InstrumentFormat.rate(traffic.up_bps))   ↓ \(InstrumentFormat.rate(traffic.down_bps))")
                        .fontWeight(.bold).monospacedDigit().layoutPriority(1)
                } else { Text("↑ ↓ 未采样") }
            }
            if store.isLocalRuntimeRunning {
                Text(verbatim: "LISTENING 127.0.0.1:\(store.localProxyPort)")
                    .font(.caption.monospacedDigit()).foregroundStyle(palette.inkSecondary)
                    .accessibilityIdentifier("local-runtime-active-badge")
            } else if let address = store.snapshot?.takeover.listen_addr {
                Text(verbatim: address).font(.caption.monospacedDigit())
            }
        }.font(.footnote)
    }

    private func legend(_ readings: PortableDistribution) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Button { withAnimation(reduceMotion ? nil : InstrumentLayout.press) { expanded.toggle() } } label: {
                HStack(spacing: 6) {
                    Image(systemName: expanded ? "arrowtriangle.down.fill" : "arrowtriangle.right.fill").font(.caption2)
                    Text("本次连接分布")
                    if let traffic = store.snapshot?.traffic {
                        Text(verbatim: "↑ \(InstrumentFormat.bytes(traffic.bytes_uploaded))   ↓ \(InstrumentFormat.bytes(traffic.bytes_downloaded))")
                    } else { Text("未采样") }
                }
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            }.buttonStyle(PortablePress()).accessibilityValue(expanded ? "已展开" : "已收起")
            if expanded {
                if readings.total > 0 {
                    Text("本次运行，按已分类连接次数统计，共 \(readings.total) 次。")
                    ForEach(readings.slices, id: \.name) { slice in
                        HStack(spacing: 8) {
                            Rectangle().fill(slice.color).frame(width: 9, height: 9)
                            Text("\(slice.name) / \(slice.count) / \(slice.fraction, format: .percent.precision(.fractionLength(1)))")
                        }
                    }
                } else { Text("尚未采样到已分类的连接。") }
                Text("今日策略流量 / 未采样").padding(.bottom, 8)
            }
        }.font(.caption.monospacedDigit()).foregroundStyle(palette.inkSecondary)
    }

    private var shortcuts: some View {
        let live = store.snapshot
        let counts = store.currentProfile?.report.counts
        let columns = Array(repeating: GridItem(.flexible(), spacing: 8), count: typeSize.isAccessibilitySize ? 1 : 2)
        return LazyVGrid(columns: columns, spacing: 6) {
            shortcut(.policies, "策略组", live?.groups.count ?? counts?.groups, palette.proxySeries) { showPolicy(.groups) }
            shortcut(.requests, "活动请求", live?.counts.active_connections, palette.series("teal"), identifier: "活跃连接") {
                store.selectedSection = .connections
            }
            shortcut(.rules, "规则", live.map { Int($0.rule_count) } ?? counts?.rules, palette.directSeries) { showPolicy(.rules) }
            shortcut(.dns, "今日 DNS", nil, palette.series("magenta")) { showPolicy(.dns) }
                .disabled(!store.canQueryDNS || live?.takeover.dns_enabled != true)
            shortcut(.nodes, "节点", live?.nodes.count ?? counts?.nodes, palette.series("orange")) { showPolicy(.nodes) }
            shortcut(.subs, "订阅", store.subscriptions.loaded ? store.subscriptions.sources.count : nil, palette.series("violet"), action: subscriptions)
        }
    }

    private func shortcut(_ icon: PortableIcon, _ title: String, _ count: Int?, _ color: Color,
                          identifier: String? = nil, action: @escaping () -> Void) -> some View {
        let name = identifier ?? title
        return Button(action: action) {
            HStack(spacing: 4) {
                icon.glyph
                Text(title).font(.footnote.weight(.semibold))
                Spacer(minLength: 0)
                if let count {
                    Text(count, format: .number).font(InstrumentPalette.saira(numberSize, width: 100))
                        .monospacedDigit().lineLimit(1).minimumScaleFactor(0.65)
                } else { Text("未采样").font(.caption.weight(.semibold)).foregroundStyle(palette.inkSecondary) }
            }
            .padding(.horizontal, 6).padding(.vertical, 6).padding(.bottom, 3).frame(minHeight: 48)
            .background(palette.plane).overlay(alignment: .bottom) { color.frame(height: 3) }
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
                PortableEyebrow(text: "CURRENT POLICY / 当前策略")
                if store.activeMode == .direct { Text("直连  ›  DIRECT").font(.headline) }
                else if let group {
                    Text(verbatim: chain.joined(separator: "  ›  ")).font(.headline)
                    if group.name != "节点选择" && store.activeMode != .global {
                        Text("首个策略组").font(.caption).foregroundStyle(palette.inkSecondary)
                    }
                    if let name = chain.last, let node = snapshot?.nodes[name] {
                        InstrumentActionRow {
                            Text("握手 \(node.handshake_rtt_ms.map { "\($0) ms" } ?? "未采样")")
                            Text("端到端 \(node.probe_rtt_ms.map { "\($0) ms" } ?? "未采样")")
                            if let ratio = node.routingSuccess {
                                Text("成功率 \(ratio, format: .percent.precision(.fractionLength(0...1)))")
                            } else { Text("成功率 未采样") }
                            Text("EWMA \(node.ewma_rtt_ms.map { "\($0) ms" } ?? "未采样")")
                        }.font(.caption.monospacedDigit()).foregroundStyle(palette.inkSecondary)
                        Text("路径  未探测").font(.footnote)
                        if let exit = node.exit_observation {
                            Text(verbatim: "观测出口  " + [exit.country_code, exit.exit_ip, exit.asn].compactMap { $0 }.joined(separator: "  ")).font(.footnote)
                        } else { Text("出口  未核验").font(.footnote) }
                    }
                } else {
                    Text(store.currentProfile == nil ? "还没有配置" : "当前策略未采样").font(.headline)
                }
            }
            .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(palette.plane)
        }.buttonStyle(PortablePress()).multilineTextAlignment(.leading).accessibilityIdentifier("home-current-policy")
    }

    private var routeExplanation: some View {
        VStack(alignment: .leading, spacing: 8) {
            PortableSectionTitle(en: "ROUTE EXPLAIN", title: "这条请求怎么走")
            if let trace = store.lastTrace {
                Text(trace.originBadgeText).font(.caption)
                if let input = trace.input { Text(verbatim: input.target).font(.headline) }
                if let error = trace.error { Text("追踪失败 / \(error.category)") }
                else {
                    Text(trace.ruleSummaryLine)
                    ForEach(trace.group_hops) { hop in Text("\(hop.group)  ›  \(hop.selected)") }
                    if let action = trace.final_action { Text(verbatim: action.uppercased()).bold() }
                }
            } else { Text("追踪地址后，这里会显示规则和出站链路。").font(.footnote) }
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
        .alert("是否断开连接？", isPresented: Binding(get: { disconnect != nil }, set: { if !$0 { disconnect = nil } }), presenting: disconnect) { chosen in
            Button("取消", role: .cancel) {}
            Button("断开连接") { Task { await store.activateConnectionSwitch(phase: .on, method: chosen) } }
        } message: { _ in Text("断开后，流量不再经过 ClashNext。") }
    }
}

struct PortableMode: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var scheme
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
            InstrumentActionRow {
                Text("临时").fontWeight(.bold)
                Text("MODE: \(store.activeMode?.upperLabel ?? "—")").accessibilityIdentifier("active-mode-readout")
                Text("已保存 / \(store.savedModeLabel)").accessibilityIdentifier("saved-mode-readout")
                Menu {
                    Button("跟随订阅") { Task { await store.saveRoutingMode(nil) } }
                    ForEach(RoutingModeOption.allCases) { option in
                        Button("保存 \(option.title)") { Task { await store.saveRoutingMode(option) } }
                    }
                } label: {
                    Label("保存路由模式", systemImage: "square.and.arrow.down").labelStyle(.iconOnly).frame(minWidth: 44, minHeight: 44)
                }.help("保存路由模式到本机").accessibilityIdentifier("save-routing-mode")
            }.font(.caption).foregroundStyle(InstrumentPalette(isDark: scheme == .dark).inkSecondary)
            if !store.modeFeedback.isEmpty { Text(store.modeFeedback).font(.caption) }
        }
        .disabled(!store.canEditMode).accessibilityElement(children: .contain).accessibilityLabel("路由模式")
    }
}

// v2/v3 have session connection counts, not today's bytes per policy. Neither
// the arc denominator nor the caption may use the traffic byte counters.
private struct PortableDistribution {
    struct Slice {
        let name: String
        let color: Color
        let count: UInt64
        let start: Double
        let fraction: Double
    }
    var total: UInt64 = 0
    var slices: [Slice] = []

    init(counts: CountsSnapshotV2?, palette: InstrumentPalette) {
        guard let counts else { return }
        let values = [("直连", palette.directSeries, counts.direct_connections), ("代理", palette.proxySeries, counts.proxied_connections),
                      ("拒绝", palette.rejectSeries, counts.rejected_connections)]
        var sum: UInt64 = 0
        for (_, _, count) in values {
            guard count <= UInt64.max - sum else { return }
            sum += count
        }
        guard sum > 0 else { return }
        total = sum
        var start = 0.0
        for (name, color, count) in values {
            let fraction = Double(count) / Double(sum)
            slices.append(Slice(name: name, color: color, count: count, start: start, fraction: fraction))
            start += fraction
        }
    }
}

private struct PortableDial: View {
    let readings: PortableDistribution
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        ZStack {
            Canvas { context, size in
                let scale = min(size.width, size.height) / 200
                context.scaleBy(x: scale, y: scale)
                let center = CGPoint(x: 100, y: 100)
                func orbit(_ radius: CGFloat, _ color: Color, _ width: CGFloat) {
                    let rect = CGRect(x: 100 - radius, y: 100 - radius, width: 2 * radius, height: 2 * radius)
                    context.stroke(Path(ellipseIn: rect), with: .color(color), lineWidth: width)
                }
                orbit(88, palette.portableTick, 1); orbit(64, palette.portableTick, 1); orbit(76, palette.recessed, 6)
                for tick in 0..<40 where tick % 10 == 0 || tick % 4 == 0 {
                    let major = tick % 10 == 0
                    let angle = CGFloat(tick) * .pi / 20
                    func point(_ r: CGFloat) -> CGPoint { CGPoint(x: 100 + sin(angle) * r, y: 100 - cos(angle) * r) }
                    var path = Path(); path.move(to: point(88)); path.addLine(to: point(major ? 96 : 92))
                    context.stroke(path, with: .color(major ? palette.inkPrimary : palette.portableTick), lineWidth: major ? 1.5 : 1)
                }
                for slice in readings.slices where slice.fraction > 0 {
                    let start = 360 * slice.start - 90
                    let arc = 360 * slice.fraction
                    let inset = min(1.1, arc / 4)
                    var path = Path()
                    path.addArc(center: center, radius: 76, startAngle: .degrees(start + inset), endAngle: .degrees(start + arc - inset), clockwise: false)
                    context.stroke(path, with: .color(slice.color), lineWidth: 6)
                }
            }.accessibilityHidden(true)
            VStack(spacing: 2) {
                Text("连接").font(.caption2.weight(.semibold)).foregroundStyle(palette.inkSecondary).accessibilityHidden(true)
                Text(verbatim: readings.total == 0 ? "未采样" : readings.total.formatted())
                    .font(readings.total == 0 ? .headline : InstrumentPalette.saira(26, weight: 800, width: 112))
                    .lineLimit(1).minimumScaleFactor(0.55)
                    .accessibilityLabel(Text(verbatim: readings.total == 0 ? "本次连接分布 / 未采样" : "本次连接分布 / 已分类 \(readings.total)"))
                    .accessibilityIdentifier("home-classification")
                Text("本次，按次数").font(.caption2).foregroundStyle(palette.inkSecondary).accessibilityHidden(true)
            }
            .dynamicTypeSize(...DynamicTypeSize.xxxLarge).padding(.horizontal, 4)
            .frame(maxWidth: 104)
        }
    }
}
#endif
