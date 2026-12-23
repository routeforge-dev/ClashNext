import SwiftUI

private struct BankPlate: Shape {
    let mirrored: Bool
    func path(in rect: CGRect) -> Path {
        let inset: CGFloat = mirrored ? 0 : 16
        var p = Path()
        p.move(to: CGPoint(x: inset, y: 0))
        p.addLine(to: CGPoint(x: rect.width - 16 + inset, y: 0))
        p.addLine(to: CGPoint(x: rect.width - inset, y: rect.height))
        p.addLine(to: CGPoint(x: 16 - inset, y: rect.height))
        p.closeSubpath()
        return p
    }
}

private struct BankStyle: ButtonStyle {
    let mirrored: Bool
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isFocused) private var focused
    @Environment(\.accessibilityReduceMotion) private var reduce
    @State private var hovered = false
    func makeBody(configuration: Configuration) -> some View {
        let p = InstrumentPalette(isDark: scheme == .dark)
        let active = hovered || configuration.isPressed || focused
        let shape = BankPlate(mirrored: mirrored)
        configuration.label
            .foregroundStyle(active ? InstrumentPalette.onSignal : p.inkPrimary)
            .background(active ? p.signal : p.plane)
            .overlay { if active { SignalContour() } }.clipShape(shape)
            .overlay { if active { shape.stroke(InstrumentPalette.onSignal, lineWidth: focused ? 3 : 1.5) } }
            .contentShape(shape).onHover { hovered = $0 }
            .offset(y: configuration.isPressed && !reduce ? 2 : 0)
            .animation(reduce ? nil : InstrumentLayout.press, value: active)
    }
}

struct DesktopOverview: View {
    let store: ClashNextStore
    let width: CGFloat
    let height: CGFloat
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var highlighted: String?
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private var compact: Bool { width <= 1100 }
    private var stacked: Bool { width <= 940 || typeSize.isAccessibilitySize }
    private var single: Bool { width <= 580 || typeSize.isAccessibilitySize }
    private var gap: CGFloat { compact ? 12 : 20 }
    private var inset: CGFloat { compact ? 20 : 36 }
    private var available: CGFloat { max(0, width - 2 * inset) }
    private var coreWidth: CGFloat { stacked ? min(368, available) : max(380, available * 0.4) }
    private var bankWidth: CGFloat { single ? available : (available - (stacked ? gap : 2 * gap + coreWidth)) / 2 }
    private var paired: Bool { width >= 900 && !typeSize.isAccessibilitySize }

    var body: some View {
        let metrics = DailyBreakdown(store.snapshot)
        VStack(spacing: 16) {
            VStack(spacing: compact ? 12 : 8) {
                header
                if stacked {
                    core(metrics)
                    let layout = single ? AnyLayout(VStackLayout(spacing: gap)) : AnyLayout(HStackLayout(spacing: gap))
                    layout { west; east }
                } else {
                    HStack(spacing: gap) {
                        west.padding(.bottom, 104)
                        core(metrics).padding(.top, -60)
                        east.padding(.bottom, 104)
                    }
                }
                InstrumentRule()
                footer(metrics)
            }.padding(.horizontal, inset).padding(.vertical, compact ? 20 : 24).frame(minHeight: 700)
            VStack(spacing: 16) {
                StatusBannersView(store: store)
                PendingDiffBannerView(store: store)
                if !store.modeFeedback.isEmpty { Text(store.modeFeedback) }
                pair { activity(metrics) } second: { selections }
                pair { liveConnections } second: { DesktopPolicyDistribution(metrics: metrics) { store.selectedSection = .traffic } }
                if store.currentProfile != nil { pair { route } second: { exits } }
                TakeoverControlPlaneView(store: store)
                RuntimeSummaryCard(store: store)
            }.padding(.horizontal, 24).padding(.bottom, 32)
        }.frame(maxWidth: .infinity)
    }

    private var header: some View {
        let layout = single ? AnyLayout(VStackLayout(alignment: .leading, spacing: 16)) : AnyLayout(HStackLayout(spacing: 16))
        return layout {
            VStack(alignment: .leading, spacing: 0) {
                Text("工业")
                Text("控制台").foregroundStyle(palette.canvas)
                    .background {
                        // 1.4 pt text stroke; keep real text for accessibility.
                        ForEach(0..<8, id: \.self) { i in
                            let a = Double(i) * .pi / 4
                            Text("控制台").foregroundStyle(palette.inkPrimary).offset(x: 0.85 * cos(a), y: 0.85 * sin(a))
                        }
                    }
            }.font(.system(size: 44, weight: .black)).fixedSize()
                .accessibilityElement(children: .combine).accessibilityLabel("工业控制台").accessibilityAddTraits(.isHeader)
            if !single { Spacer(minLength: 0) }
            InstrumentActionRow {
                rate("↑ 上传", store.snapshot?.traffic.up_bps)
                rate("↓ 下载", store.snapshot?.traffic.down_bps)
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private func rate(_ label: String, _ bytes: UInt64?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 5) {
            Text(label)
            Text(bytes.map { String(format: "%.2f", Double($0) / 1_000_000) } ?? "未采样")
                .font(InstrumentPalette.saira(bytes == nil ? 13 : 20, weight: 800, width: 112)).monospacedDigit()
            if bytes != nil { Text("MB/s").font(InstrumentPalette.saira(12, weight: 500, width: 112)) }
        }.font(.system(size: 12)).foregroundStyle(InstrumentPalette.commandInk)
            .padding(.horizontal, 20).padding(.vertical, 4).background(palette.command)
            .overlay {
                Canvas { ctx, size in
                    var path = Path()
                    for x in stride(from: size.width * 0.72, to: size.width, by: 8.5) {
                        path.move(to: CGPoint(x: x, y: 0)); path.addLine(to: CGPoint(x: x + size.height, y: size.height))
                    }
                    ctx.stroke(path, with: .color(Color.white.opacity(0.1)), lineWidth: 1)
                }.allowsHitTesting(false)
            }.clipShape(Capsule()).overlay(Capsule().strokeBorder(Color.white.opacity(0.78)))
            .accessibilityElement(children: .combine)
    }

    private var west: some View {
        let snap = store.snapshot, counts = store.currentProfile?.report.counts
        return VStack(alignment: .trailing, spacing: 8) {
            wing(.policies, "策略组", (snap?.groups.count ?? counts?.groups).map(String.init), 0)
            wing(.connections, "活动请求", snap.map { String($0.counts.active_connections) }, 1)
            wing(.rules, "规则", snap?.rule_count.formatted() ?? counts?.rules.formatted(), 2)
            wing(.dns, "DNS 查询", snap?.dns_today.map { DNSDistribution($0).total.formatted() }, 3)
        }.frame(width: bankWidth, alignment: .trailing)
    }

    private var east: some View {
        let nodes = store.snapshot?.nodes.values
        let health = nodes.map { "\($0.lazy.filter(\.healthy).count)/\($0.count)" }
        let alerts = nodes.map { $0.lazy.filter { !$0.healthy && $0.last_sample_unix_ms != nil }.count + (store.errorBanner == nil ? 0 : 1) }
        let mismatches = nodes.flatMap { rows -> String? in
            guard rows.contains(where: { $0.exit_observation?.country_code != nil }) else { return nil }
            return String(rows.lazy.filter(\.routingMismatch).count)
        }
        return VStack(alignment: .leading, spacing: 8) {
            wing(.nodes, "可用节点", health, 0, east: true)
            wing(.subscriptions, "订阅", store.subscriptions.loaded ? String(store.subscriptions.sources.count) : nil, 1, east: true)
            wing(.advanced, "出口不符", mismatches, 2, east: true)
            wing(.diagnostics, "诊断提醒", alerts.map(String.init), 3, east: true)
        }.frame(width: bankWidth, alignment: .leading)
    }

    private func wing(_ page: WorkbenchSection, _ title: String, _ value: String?, _ index: Int, east: Bool = false) -> some View {
        let outer = index == 0 || index == 3
        let shift = outer && !stacked ? bankWidth * 0.12 : 0
        let fraction: CGFloat = stacked ? 1 : (outer ? (compact ? 0.94 : 0.92) : 0.96)
        return Button { store.selectedSection = page } label: {
            HStack(spacing: compact ? 8 : 16) {
                page.icon(compact ? 24 : 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.system(size: 14, weight: .bold))
                    Text(page.english).font(InstrumentPalette.saira(11, weight: 500, width: 100))
                }
                Spacer(minLength: 0)
                Text(value ?? "未采样").font(InstrumentPalette.saira(value == nil ? 13 : (compact ? 18 : 24), weight: 900, width: 112))
                    .monospacedDigit().opacity(value == nil ? 0.78 : 1)
            }.lineLimit(1).minimumScaleFactor(0.68).padding(.horizontal, compact ? 20 : 24)
                .frame(width: bankWidth * fraction).frame(minHeight: stacked ? 60 : 76)
        }.buttonStyle(BankStyle(mirrored: east != (index >= 2)))
            .accessibilityIdentifier("hub-" + page.route).accessibilityLabel(title + "，" + (value ?? "未采样"))
            .offset(x: east ? -shift : shift)
    }

    private func core(_ metrics: DailyBreakdown) -> some View {
        VStack(spacing: 4) {
            DesktopExitRing(metrics: metrics, nodeCount: store.snapshot?.nodes.count ?? 0, highlighted: $highlighted)
                .frame(width: min(480, coreWidth)).padding(.bottom, -8)
            ConnectionSwitch(store: store, hub: true)
            if case .failed(let reason) = store.connectionPhase { Text(reason).font(.callout).multilineTextAlignment(.center) }
            InstrumentActionRow {
                Text(store.connectionPhase.label).bold().accessibilityIdentifier("connection-state")
                QuickTakeoverMenu(store: store, compact: true).fixedSize()
                if store.isLocalRuntimeRunning {
                    let endpoint = "127.0.0.1:\(store.localProxyPort)"
                    Text(endpoint).accessibilityLabel("LISTENING " + endpoint).accessibilityIdentifier("local-runtime-active-badge")
                }
            }.font(.system(size: 13))
            if store.takeoverMethod == .localPort { Text("仅手动填写此地址的应用经过 ClashNext。").font(.caption) }
        }.frame(width: coreWidth)
    }

    private func footer(_ metrics: DailyBreakdown) -> some View {
        let traffic = store.snapshot?.traffic.daily
        let total = traffic.map { Double($0.uploaded) + Double($0.downloaded) }
        let layout = stacked ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 16))
        return layout {
            Button { store.selectedSection = .profiles } label: {
                HStack(spacing: 12) {
                    WorkbenchSection.profiles.icon(30)
                    VStack(alignment: .leading) {
                        Text(store.currentProfile?.sourceName ?? "导入配置").bold().lineLimit(2)
                        Text("内核 \(store.snapshot?.engine ?? "未采样") │ \(store.connectionPhase.label)").font(.caption)
                    }
                }.padding(12).background(palette.plane)
            }.frame(maxWidth: stacked ? .infinity : available * 0.3)
            VStack(spacing: 6) {
                Text(traffic.map { "今日 \(routingDate($0.from_unix_ms)) 起 │ 分母 \(DailyBreakdown.amount(metrics.total)) │ 上传 + 下载，含已结束连接" } ?? "今日流量未采样")
                    .font(.caption).foregroundStyle(palette.inkSecondary)
                InstrumentActionRow {
                    ForEach(metrics.exits) { item in
                        Button { highlighted = highlighted == item.id ? nil : item.id } label: {
                            HStack(spacing: 4) {
                                Rectangle().fill(palette.series(DailyBreakdown.color(item.id, region: true))).frame(width: 10, height: 10)
                                Text(RoutingRegion.label(item.id)); Text(item.percent).bold()
                            }.font(.caption)
                        }.accessibilityLabel("\(item.id) \(item.amount) \(item.percent)")
                    }
                }
            }.frame(maxWidth: .infinity)
            Button { store.selectedSection = .traffic } label: {
                HStack(spacing: 8) {
                    Text("今日流量").font(.caption)
                    Text(total.map { String(format: "%.2f", $0 / 1e9) } ?? "未采样").font(InstrumentPalette.saira(22, weight: 900))
                    if total != nil { Text("GB ↗").font(.caption.bold()) }
                }.padding(12).background(palette.plane)
            }.disabled(store.snapshot?.capabilities?.traffic_history == false)
        }.buttonStyle(.plain).padding(.top, 8)
    }

    @ViewBuilder private func pair<A: View, B: View>(@ViewBuilder _ first: () -> A, @ViewBuilder second: () -> B) -> some View {
        if paired {
            HStack(alignment: .top, spacing: 16) {
                pane(first(), right: false)
                pane(second(), right: true)
            }
        } else {
            pane(first(), right: false)
            pane(second(), right: true)
        }
    }

    private func pane<V: View>(_ view: V, right: Bool) -> some View {
        let body = VStack(alignment: .leading, spacing: 10) { view }.padding(16).frame(maxWidth: .infinity, alignment: .leading)
        return Group {
            if paired {
                ViewThatFits(in: .vertical) {
                    body.fixedSize(horizontal: false, vertical: true)
                    ScrollView { body }
                }.frame(maxHeight: max(288, height - 176), alignment: .top)
            } else { body }
        }.background(palette.plane).overlay(Rectangle().strokeBorder(palette.hairline))
            .overlay(alignment: right ? .topTrailing : .topLeading) { palette.inkPrimary.frame(width: 88, height: 4) }
    }

    private func heading(_ title: String, _ id: String, _ link: String, _ page: WorkbenchSection) -> some View {
        HStack {
            if paired { Text(title).accessibilityIdentifier(id) } else { Text(title) }
            Spacer()
            Button(link) { store.selectedSection = page }.buttonStyle(.plain).font(.caption).underline()
        }.font(.headline)
    }

    private func activity(_ metrics: DailyBreakdown) -> some View {
        let snap = store.snapshot
        return VStack(alignment: .leading, spacing: 12) {
            heading("活动连接", "overview-controls", "全部请求", .connections)
            InstrumentRule()
            HStack {
                InstrumentFigure(label: "当前连接", value: snap.map { String($0.counts.active_connections) } ?? "未采样", prominent: true)
                InstrumentFigure(label: "TCP", value: snap == nil ? "未采样" : String(metrics.tcp), prominent: true)
                InstrumentFigure(label: "UDP", value: snap == nil ? "未采样" : String(metrics.udp), prominent: true)
            }
            Text("DNS 查询结果").bold()
            if let matrix = snap?.dns_today { DNSResultLegend(values: DNSDistribution(matrix)) }
            else { Text("未采样").foregroundStyle(palette.inkSecondary) }
        }
    }

    private var selections: some View {
        VStack(alignment: .leading, spacing: 10) {
            heading("当前选择", "overview-readings", "切换", .policies)
            if let groups = store.snapshot?.orderedGroups, !groups.isEmpty {
                ForEach(groups.prefix(3)) { group in
                    InstrumentRule(); LabeledContent { Text(group.now) } label: { RoutingSwatch(name: group.name) }
                }
            } else { InstrumentEmpty(message: "连接后显示当前策略组选择。") }
            Text("MODE: \(store.activeMode?.upperLabel ?? "—")").accessibilityIdentifier("active-mode-readout")
            Text("已保存 / " + store.savedModeLabel).accessibilityIdentifier("saved-mode-readout")
        }
    }

    @ViewBuilder private var liveConnections: some View {
        let live = store.snapshot?.connections ?? []
        Text("实时连接 │ 最新 \(min(live.count, 8)) 条 / 共 \(live.count) 条").font(.headline)
        if live.isEmpty { InstrumentEmpty(message: "连接后，这里会实时列出每一条经过 ClashNext 的连接。") }
        ForEach(live.sorted { $0.started_unix_ms > $1.started_unix_ms }.prefix(8)) { c in
            InstrumentRule()
            HStack {
                VStack(alignment: .leading) {
                    Text(c.displayDestination).bold().privacySensitive()
                    Text("\(c.network) │ \(c.rule) │ \(c.chains.reversed().joined(separator: " › ")) │ ↓ \(InstrumentFormat.bytes(c.download))").font(.caption)
                }
                Spacer()
                Button("详情") { store.connectionSearch = c.host.isEmpty ? (c.destination_ip ?? "") : c.host; store.selectedSection = .connections }
                    .buttonStyle(SignalPill(primary: false))
            }.overlay(alignment: .bottomLeading) {
                palette.series(RoutingSwatch.policy(c.chains.last ?? "")).frame(width: 40, height: 2).offset(y: 4)
            }
        }
    }

    @ViewBuilder private var route: some View {
        heading("路由说明", "overview-trace", "追踪其他地址", .advanced)
        if let trace = store.lastTrace {
            Text(trace.originBadgeText).font(.caption)
            LabeledContent("规则", value: trace.ruleSummaryLine)
            ForEach(trace.group_hops) { hop in LabeledContent(hop.group, value: hop.selected) }
            ForEach(trace.outbound_chain) { hop in
                LabeledContent(hop.node, value: hop.protocolName + " │ " + InstrumentFormat.rtt(hop.rtt_ms))
                if trace.isLiveObserved, let node = store.snapshot?.nodes[hop.node], let path = node.path {
                    RoutingPathView(path: path, exit: node.exit_observation, expanded: false)
                }
            }
        } else { InstrumentEmpty(message: "追踪地址后，这里显示匹配规则和出站链路。") }
    }

    @ViewBuilder private var exits: some View {
        heading("出口核验", "overview-exits", "全部节点", .nodes)
        if let nodes = store.snapshot?.nodes, !nodes.isEmpty {
            ForEach(nodes.values.sorted { $0.name < $1.name }.prefix(6)) { node in
                InstrumentRule()
                let state = node.verification(at: store.snapshot?.sampled_unix_ms ?? 0)
                LabeledContent(node.name, value: node.exit_observation.map { "\($0.exit_ip) │ \(RoutingRegion.label(node.routingCountry)) │ \($0.asn ?? "未采样") │ \(state.rawValue)" } ?? state.rawValue)
                if node.routingMismatch { Text("出口不符").padding(4).foregroundStyle(InstrumentPalette.onSignal).background(palette.signal) }
            }
        } else { InstrumentEmpty(message: "连接后显示实测出口，不从节点名推断地区。") }
    }
}

struct DesktopSettings: View {
    let store: ClashNextStore
    @State private var section = 0
    @AppStorage("client.appearance") private var appearance = ClientAppearance.system
    #if os(macOS)
    @AppStorage("client.menuRate") private var menuRate = false
    #endif
    var body: some View {
        HStack {
            InstrumentActionRow {
                tab(0, "接管方式", .nodes); tab(1, "外观与启动", .settings); tab(2, "更新", .subscriptions)
            }
            Spacer()
            Button { store.selectedSection = .overview } label: {
                Text("×").font(.title2).frame(width: 44, height: 44).overlay(Circle().strokeBorder())
            }.buttonStyle(.plain).accessibilityLabel("关闭设置")
        }
        switch section {
        case 0:
            TakeoverSettingsPlane(store: store)
            RuntimeOverridePlane(store: store)
            RuntimePreferencesPlane(store: store)
            TakeoverControlPlaneView(store: store)
        case 1:
            InstrumentPlane {
                Picker("主题", selection: $appearance) {
                    ForEach(ClientAppearance.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                #if os(macOS)
                Toggle("菜单栏显示下载速率", isOn: $menuRate).toggleStyle(InstrumentToggleStyle())
                #endif
            }
        default:
            Button("管理订阅与更新") { store.selectedSection = .subscriptions }.buttonStyle(SignalPill(primary: false))
            ProfileSyncPlane(store: store)
        }
    }
    private func tab(_ index: Int, _ label: String, _ icon: WorkbenchSection) -> some View {
        Button { section = index } label: {
            VStack(spacing: 4) { icon.icon(20); Text(label).font(.system(size: 12)) }
                .padding(.vertical, 8).padding(.horizontal, 12)
        }
            .buttonStyle(DesktopRailStyle(selected: section == index))
            .accessibilityAddTraits(section == index ? .isSelected : [])
    }
}
