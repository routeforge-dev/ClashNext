import SwiftUI

private struct HubPlate: Shape {
    let mirrored: Bool?
    func path(in rect: CGRect) -> Path {
        guard let mirrored else { return Path(rect) }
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

private extension EnvironmentValues {
    @Entry var hubActive = false
}

private struct HubReading: View {
    let value: String?
    let compact: Bool
    @Environment(\.hubActive) private var active
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let ink = value == nil ? palette.inkSecondary : palette.inkPrimary
        Text(value ?? "未采样")
            .font(value == nil ? InstrumentType.fixed(13) : InstrumentPalette.saira(compact ? 18 : 24, weight: 900, width: 112))
            .monospacedDigit().foregroundStyle(active ? InstrumentPalette.onSignal : ink)
    }
}

private struct HubStyle: ButtonStyle {
    var mirrored: Bool? = nil
    var destination: WorkbenchSection? = nil
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isFocused) private var focused
    @Environment(\.accessibilityReduceMotion) private var reduce
    @State private var hovered = false
    func makeBody(configuration: Configuration) -> some View {
        let p = InstrumentPalette(isDark: scheme == .dark)
        let active = hovered || configuration.isPressed || focused
        let shape = HubPlate(mirrored: mirrored)
        configuration.label
            .environment(\.hubActive, active)
            .foregroundStyle(active ? InstrumentPalette.onSignal : (destination.map { p.ink($0) } ?? p.inkPrimary))
            .background(active ? p.signal : p.plane)
            .overlay { if active { SignalContour() } }.clipShape(shape)
            .overlay { if active { shape.stroke(InstrumentPalette.onSignal, lineWidth: focused ? 3 : 1.5) } }
            .background { if active && mirrored == nil { Color.black.offset(x: 2, y: 2) } }
            .contentShape(shape).onHover { hovered = $0 }
            .offset(y: configuration.isPressed && !reduce ? 2 : 0)
            .animation(reduce ? nil : InstrumentLayout.press, value: active)
    }
}

// Only the dial yields space to the measured controls and legend. The hub can
// grow beyond the viewport: large text and errors belong to the page scroll.
private struct HubLayout: Layout {
    let viewportHeight: CGFloat
    let available: CGFloat
    let coreWidth: CGFloat
    let stacked: Bool
    let spacing: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(subviews, width: min(available, proposal.width ?? available), origin: nil)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        _ = arrange(subviews, width: bounds.width, origin: bounds.origin)
    }

    private func arrange(_ views: Subviews, width: CGFloat, origin: CGPoint?) -> CGSize {
        let header = views[0], ring = views[1], controls = views[2], banks = views[3], footer = views[4]
        let full = ProposedViewSize(width: width, height: nil)
        let center = ProposedViewSize(width: min(width, coreWidth), height: nil)
        let rowTop = header.sizeThatFits(full).height + spacing
        let ringTop = stacked ? rowTop : rowTop - 60
        let controlHeight = controls.sizeThatFits(center).height
        let bankHeight = banks.sizeThatFits(full).height
        let footerHeight = footer.sizeThatFits(full).height
        // At <=940 the first shortcut row follows the switch; the rest and
        // the footer scroll in document order. Wider hubs keep both cards up.
        let reserve = stacked ? 60 : footerHeight
        let diameter = min(width, coreWidth, 480, max(240, viewportHeight - ringTop - controlHeight - spacing - reserve + 4))
        let controlTop = ringTop + diameter - 4
        let controlBottom = controlTop + controlHeight
        let bankTop = stacked ? controlBottom + spacing : max(rowTop, (rowTop + controlBottom - bankHeight - 104) / 2)
        let footerTop = max(controlBottom, bankTop + bankHeight) + spacing
        if let origin {
            func place(_ view: LayoutSubview, at y: CGFloat, _ proposal: ProposedViewSize) {
                view.place(at: CGPoint(x: origin.x + width / 2, y: origin.y + y), anchor: .top, proposal: proposal)
            }
            place(header, at: 0, full)
            place(ring, at: ringTop, ProposedViewSize(width: diameter, height: diameter))
            place(controls, at: controlTop, center)
            place(banks, at: bankTop, full)
            place(footer, at: footerTop, full)
        }
        return CGSize(width: width, height: footerTop + footerHeight)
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
    private var verticalInset: CGFloat { min(compact ? 20 : 24, max(12, (height - 480) / 10)) }
    private var coreWidth: CGFloat { stacked ? min(368, available) : max(380, min(available * 0.4, height - 180)) }
    private var bankWidth: CGFloat { single ? available : (available - (stacked ? gap : 2 * gap + coreWidth)) / 2 }
    private var bankHeight: CGFloat { stacked ? 60 : min(76, max(60, (height - 340) / 4)) }
    private var paired: Bool { width >= 900 && !typeSize.isAccessibilitySize }

    var body: some View {
        let metrics = DailyBreakdown(store.snapshot)
        VStack(spacing: 16) {
            HubLayout(viewportHeight: height - 2 * verticalInset, available: available, coreWidth: coreWidth,
                      stacked: stacked, spacing: compact ? 12 : 8) {
                header
                DesktopExitRing(metrics: metrics, nodeCount: store.snapshot?.nodes.count ?? 0, highlighted: $highlighted)
                controls
                banks
                footer(metrics)
            }.padding(.horizontal, inset).padding(.vertical, verticalInset).frame(minHeight: min(700, height))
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
            VStack(alignment: .leading, spacing: -6) {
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
                rate(upload: true, store.snapshot?.traffic.up_bps)
                rate(upload: false, store.snapshot?.traffic.down_bps)
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private func rate(upload: Bool, _ bytes: UInt64?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 5) {
            Text(upload ? "↑ 上传" : "↓ 下载")
            if let bytes {
                Text(InstrumentFormat.rate(bytes)).font(InstrumentPalette.saira(18, weight: 800, width: 112)).monospacedDigit()
            } else {
                Text("未采样").font(InstrumentType.fixed(13, weight: .semibold))
            }
        }.font(InstrumentType.fixed(12)).foregroundStyle(InstrumentPalette(isDark: true).rateInk(upload: upload))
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

    private var banks: some View {
        let layout = single ? AnyLayout(VStackLayout(spacing: gap)) : AnyLayout(HStackLayout(spacing: gap))
        return layout {
            west
            if !stacked { Spacer(minLength: coreWidth) }
            east
        }
    }

    private var west: some View {
        let snap = store.snapshot, counts = store.currentProfile?.report.counts
        return VStack(alignment: .trailing, spacing: 8) {
            wing(.policies, "策略组", (snap?.groups.count ?? counts?.groups).map(String.init), 0)
            wing(.connections, "活动请求", snap.map { String($0.counts.active_connections) }, 1)
            wing(.rules, "规则", snap?.rule_count.formatted() ?? counts?.rules.formatted(), 2)
            wing(.dns, "DNS 查询", snap?.dns_today.map { DNSDistribution($0).total.formatted() }, 3)
        }.frame(maxWidth: bankWidth, alignment: .trailing)
    }

    private var east: some View {
        let nodes = store.snapshot?.nodes.values
        let health = nodes.map { RoutingAvailability($0) }
        let alerts = health.map { $0.unavailable + (store.errorBanner == nil ? 0 : 1) }
        let mismatches = nodes.flatMap { rows -> String? in
            guard rows.contains(where: { $0.exit_observation?.country_code != nil }) else { return nil }
            return String(rows.lazy.filter(\.routingMismatch).count)
        }
        return VStack(alignment: .leading, spacing: 8) {
            wing(.nodes, "可用节点", health?.ratio, 0, east: true, spokenValue: health?.summary)
            wing(.subscriptions, "订阅", store.subscriptions.loaded ? String(store.subscriptions.sources.count) : nil, 1, east: true)
            wing(.advanced, "出口不符", mismatches, 2, east: true)
            wing(.diagnostics, "诊断提醒", alerts.map(String.init), 3, east: true)
        }.frame(maxWidth: bankWidth, alignment: .leading)
    }

    private func wing(_ page: WorkbenchSection, _ title: String, _ value: String?, _ index: Int,
                      east: Bool = false, spokenValue: String? = nil) -> some View {
        let outer = index == 0 || index == 3
        let shift = outer && !stacked ? bankWidth * 0.12 : 0
        let fraction: CGFloat = stacked ? 1 : (outer ? (compact ? 0.94 : 0.92) : 0.96)
        return Button { store.selectedSection = page } label: {
            HStack(spacing: compact ? 8 : 16) {
                page.icon(compact ? 24 : 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(InstrumentType.fixed(14, weight: .bold))
                    Text(page.english).font(InstrumentPalette.saira(11, weight: 500, width: 100))
                }
                Spacer(minLength: 0)
                HubReading(value: value, compact: compact)
            }.lineLimit(1).minimumScaleFactor(0.68).padding(.horizontal, compact ? 20 : 24)
                .frame(maxWidth: bankWidth * fraction, minHeight: bankHeight)
        }.buttonStyle(HubStyle(mirrored: east != (index >= 2), destination: page))
            .accessibilityIdentifier("hub-" + page.route).accessibilityLabel(title + "，" + (spokenValue ?? value ?? "未采样"))
            .offset(x: east ? -shift : shift)
    }

    private var controls: some View {
        VStack(spacing: 4) {
            ConnectionSwitch(store: store, hub: true)
            if case .failed(let reason) = store.connectionPhase { Text(reason).font(InstrumentType.text(.callout)).multilineTextAlignment(.center) }
            InstrumentActionRow {
                Text(store.connectionPhase.label).bold().accessibilityIdentifier("connection-state")
                QuickTakeoverMenu(store: store, compact: true)
                    #if os(macOS)
                    .menuStyle(.borderlessButton)
                    #endif
                    .tint(palette.inkPrimary).foregroundStyle(palette.inkPrimary).fixedSize()
                if store.isLocalRuntimeRunning {
                    let endpoint = "127.0.0.1:\(store.localProxyPort)"
                    Text(endpoint).accessibilityLabel("LISTENING " + endpoint).accessibilityIdentifier("local-runtime-active-badge")
                }
            }
            if store.currentProfile == nil && store.connectionPhase == .off {
                Button("先导入配置才能连接") { store.selectedSection = .profiles }
                    .buttonStyle(.plain).foregroundStyle(palette.ink(.profiles)).underline()
            } else if store.takeoverMethod == .localPort { Text("仅手动填写此地址的应用经过 ClashNext。") }
        }.font(InstrumentType.fixed(13)).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
    }

    private func footer(_ metrics: DailyBreakdown) -> some View {
        let layout = single ? AnyLayout(VStackLayout(spacing: 16)) : AnyLayout(HStackLayout(spacing: 16))
        return VStack(spacing: 16) {
            InstrumentRule()
            if stacked { legend(metrics) }
            layout {
                Button { store.selectedSection = .profiles } label: {
                    HStack(spacing: 16) {
                        WorkbenchSection.profiles.icon(compact ? 24 : 32)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(store.currentProfile?.sourceName ?? "导入配置").bold()
                            Text("内核 \(store.snapshot?.engine ?? "未采样") │ \(store.connectionPhase.label)").font(InstrumentType.fixed(11))
                        }.multilineTextAlignment(.leading)
                    }.padding(.horizontal, 16).padding(.vertical, 12)
                }.buttonStyle(HubStyle(destination: .profiles)).frame(maxWidth: available * (single ? 1 : stacked ? 0.6 : 0.3), alignment: .leading)
                if !stacked { legend(metrics) }
                else if !single { Spacer(minLength: 0) }
                Button { store.selectedSection = .traffic } label: {
                    HStack(spacing: 8) {
                        Text("今日流量")
                        if let daily = store.snapshot?.traffic.daily {
                            let total = Double(daily.uploaded) + Double(daily.downloaded)
                            let parts = DailyBreakdown.amount(total).split(separator: " ", maxSplits: 1)
                            Text(verbatim: String(parts[0])).font(InstrumentPalette.saira(24, weight: 900))
                            Text(verbatim: String(parts[1]) + " ↗")
                        } else { Text("未采样") }
                    }.font(InstrumentType.fixed(13, weight: .bold)).padding(.horizontal, 16).padding(.vertical, 12)
                }.buttonStyle(HubStyle(destination: .traffic)).disabled(store.snapshot?.capabilities?.traffic_history == false)
            }
        }.fixedSize(horizontal: false, vertical: true)
    }

    private func legend(_ metrics: DailyBreakdown) -> some View {
        VStack(spacing: 6) {
            if let traffic = store.snapshot?.traffic.daily {
                let window = "今日 \(routingDate(traffic.from_unix_ms)) 起"
                Text(metrics.total > 0 ? "\(window) │ 分母 \(DailyBreakdown.amount(metrics.total)) │ 上传 + 下载，含已结束连接" : "\(window) │ 今日暂无流量")
            } else { Text("今日流量未采样") }
            if !metrics.exits.isEmpty {
                InstrumentActionRow {
                    ForEach(metrics.exits) { item in
                        Button { highlighted = highlighted == item.id ? nil : item.id } label: {
                            HStack(spacing: 4) {
                                Rectangle().fill(palette.series(DailyBreakdown.color(item.id, region: true))).frame(width: 10, height: 10)
                                Text(RoutingRegion.label(item.id)); Text(item.percent).bold()
                            }.font(InstrumentType.fixed(13)).foregroundStyle(palette.inkPrimary)
                        }.buttonStyle(.plain).accessibilityLabel("\(item.id) \(item.amount) \(item.percent)")
                            .accessibilityAddTraits(highlighted == item.id ? .isSelected : [])
                    }
                }
            }
        }.font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center).frame(maxWidth: .infinity)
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
                }.frame(maxHeight: max(288, height - 116), alignment: .top)
            } else { body }
        }.background(palette.plane).overlay(Rectangle().strokeBorder(palette.hairline))
            .overlay(alignment: right ? .topTrailing : .topLeading) { palette.inkPrimary.frame(width: 88, height: 4) }
    }

    private func heading(_ title: String, _ id: String, _ link: String, _ page: WorkbenchSection) -> some View {
        HStack {
            if paired { Text(title).accessibilityIdentifier(id) } else { Text(title) }
            Spacer()
            Button(link) { store.selectedSection = page }.buttonStyle(.plain).font(InstrumentType.text(.caption)).underline()
        }.font(InstrumentType.text(.headline)).foregroundStyle(palette.ink(page))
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
        Text("实时连接 │ 最新 \(min(live.count, 8)) 条 / 共 \(live.count) 条").font(InstrumentType.text(.headline))
        if live.isEmpty { InstrumentEmpty(message: "连接后，这里会实时列出每一条经过 ClashNext 的连接。") }
        ForEach(live.sorted { $0.started_unix_ms > $1.started_unix_ms }.prefix(8)) { c in
            InstrumentRule()
            HStack {
                VStack(alignment: .leading) {
                    Text(c.displayDestination).bold().privacySensitive()
                    Text("\(c.network) │ \(c.rule) │ \(c.routingChain) │ ↓ \(InstrumentFormat.bytes(c.download))").font(InstrumentType.text(.caption))
                }
                Spacer()
                Button("详情") { store.connectionSearch = c.host.isEmpty ? (c.destination_ip ?? "") : c.host; store.selectedSection = .connections }
                    .buttonStyle(SignalPill(primary: false))
            }.overlay(alignment: .bottomLeading) {
                palette.series(c.routingSeries).frame(width: 40, height: 2).offset(y: 4).accessibilityHidden(true)
            }
        }
    }

    @ViewBuilder private var route: some View {
        heading("路由说明", "overview-trace", "追踪其他地址", .advanced)
        if let trace = store.lastTrace {
            Text(trace.originBadgeText).font(InstrumentType.text(.caption))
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
                Text("×").font(InstrumentType.text(.title2)).frame(width: 44, height: 44).overlay(Circle().strokeBorder())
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
            VStack(spacing: 4) { icon.icon(20); Text(label).font(InstrumentType.fixed(12)) }
                .padding(.vertical, 8).padding(.horizontal, 12)
        }
            .buttonStyle(DesktopRailStyle(selected: section == index, page: icon))
            .accessibilityAddTraits(section == index ? .isSelected : [])
    }
}
