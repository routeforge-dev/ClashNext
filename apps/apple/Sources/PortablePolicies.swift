#if os(iOS)
import SwiftUI

enum PortablePolicyPage: String, CaseIterable {
    case groups = "策略组", nodes = "节点", rules = "规则", dns = "DNS"
    var section: WorkbenchSection {
        switch self {
        case .groups: .policies
        case .dns: .dns
        case .nodes: .nodes
        case .rules: .rules
        }
    }
}

extension RuntimeSnapshotV2 {
    // A selected member can itself be a group. Stop on cycles rather than
    // inventing a final node from an incomplete snapshot.
    func portableChain(from name: String) -> [String] {
        var chain = [name]
        var current = name
        while let group = groups[current], !group.now.isEmpty, !chain.contains(group.now) {
            current = group.now
            chain.append(current)
        }
        return chain
    }
}

struct PortablePolicies: View {
    let store: ClashNextStore
    @Binding var page: PortablePolicyPage
    let choose: (PortablePolicyPage) -> Void
    let requests: (Int) -> Void
    @State private var selectedNode: RoutingNodeSelection?
    @State private var filter = NodeFilter.all
    private enum NodeFilter: String, CaseIterable {
        case all = "全部", timeout = "超时", mismatch = "出口不符", unverified = "出口未确认"

        func includes(_ node: RuntimeNodeSnapshotV2, at time: UInt64) -> Bool {
            switch self {
            case .all: true
            case .timeout: node.routingTimeout
            case .mismatch: NodeExitReading(node, at: time).mismatch(node.name) == true
            case .unverified: NodeExitReading(node, at: time).country == nil
            }
        }
    }
    @State private var preferredGrid: Bool?
    private var grid: Bool { preferredGrid ?? !typeSize.isAccessibilitySize }
    private static let largeColumns = [GridItem(.adaptive(minimum: 260), spacing: 8)]
    private static let singleColumn = [GridItem(.flexible())]
    private var gridColumns: [GridItem] {
        typeSize.isAccessibilitySize ? Self.largeColumns : PortableMember.columns
    }
    @State private var query = ""
    @State private var sortByRTT = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        PortableSegment(options: PortablePolicyPage.allCases, current: page, label: { $0.rawValue },
                        id: { "policy-" + $0.rawValue }, choose: choose)
        if page == .groups || page == .nodes {
            let summary = Text(verbatim: layoutSummary).font(InstrumentType.text(.footnote))
                .accessibilityIdentifier("node-exit-summary")
            let choices = HStack(spacing: 0) {
                layoutButton(true, "格子")
                layoutButton(false, "列表")
            }.padding(2).background(Color(red: 80/255, green: 83/255, blue: 92/255), in: Capsule())
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 0) {
                    summary.fixedSize()
                    Spacer(minLength: 4)
                    choices.fixedSize()
                }
                VStack(alignment: .leading, spacing: 4) {
                    summary.fixedSize(horizontal: false, vertical: true)
                    choices
                }
            }
        }
        switch page {
        case .groups:
            SelectionStatusView(store: store)
            if let snapshot = store.snapshot, !snapshot.groups.isEmpty {
                let groups = snapshot.orderedGroups
                let initialGroup = snapshot.homePolicy?.id
                VStack(spacing: 0) {
                    InstrumentRule()
                    ForEach(groups) { group in
                        PortableGroup(store: store, snapshot: snapshot, group: group,
                                      initiallyOpen: group.id == initialGroup, columns: grid ? gridColumns : nil)
                        InstrumentRule()
                    }
                }
                Text("握手 RTT 是与节点建立连接的往返时间；端到端 RTT 来自探测。EWMA 是真实连接的加权成功率。格子顶边按名称标注地区，不代表实测出口。")
                    .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            } else {
                InstrumentEmpty(message: "启动本地混合代理或系统隧道后，这里会显示运行中的策略组及其成员。")
            }
        case .nodes:
            if let snapshot = store.snapshot, !snapshot.nodes.isEmpty { nodes(snapshot) }
            else { InstrumentEmpty(message: "配置生效并启动代理后，这里会显示节点延迟、连接计数和观测出口。") }
        case .rules: PortableRules(store: store, requests: requests).id(store.sessionRevision)
        case .dns:
            DNSPage(store: store)
        }
        if page != .dns {
            PortableSectionTitle(en: "ROUTING MODE", title: "路由模式", section: .policies)
            PortableMode(store: store)
                .sheet(item: $selectedNode) { selection in
                    RoutingNodeDetail(store: store, name: selection.name).privacySensitive()
                }
        }
    }

    private var layoutSummary: String {
        if page == .groups { return "已选策略 · 端到端 RTT" }
        guard let snapshot = store.snapshot else { return "节点 · 端到端 RTT" }
        let exits = NodeExitCounts(snapshot.nodes.values, at: snapshot.sampled_unix_ms)
        let health = RoutingAvailability(snapshot.nodes.values)
        return "\(health.total) 节点 │ \(health.summary) │ \(exits.comparisonSummary)"
    }

    private func layoutButton(_ value: Bool, _ title: String) -> some View {
        Button { preferredGrid = value } label: {
            Text(title).font(InstrumentType.text(.subheadline).bold()).padding(.horizontal, 14)
                .frame(minWidth: 56, minHeight: 44)
                .foregroundStyle(grid == value ? InstrumentPalette.onSignal : .white)
                .background(grid == value ? Color.white : Color.clear, in: Capsule())
        }.buttonStyle(PortablePress()).accessibilityAddTraits(grid == value ? .isSelected : [])
    }

    @ViewBuilder private func nodes(_ snapshot: RuntimeSnapshotV2) -> some View {
        RoutingSearch(title: "搜索节点名、地区或协议", text: $query)
        Toggle("按探测延迟排序", isOn: $sortByRTT).toggleStyle(InstrumentToggleStyle())
        InstrumentActionRow {
            ForEach(NodeFilter.allCases, id: \.self) { option in
                Button(option.rawValue) { filter = option }
                    .buttonStyle(InstrumentButtonStyle(selected: filter == option, horizontalPadding: 8))
                    .accessibilityIdentifier("node-filter-" + option.rawValue)
                    .accessibilityAddTraits(filter == option ? .isSelected : [])
            }
        }
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let nodes = routingSortedNodes(snapshot, byRTT: sortByRTT) { node in
            node.routingMatches(needle, at: snapshot.sampled_unix_ms) && filter.includes(node, at: snapshot.sampled_unix_ms)
        }
        if !needle.isEmpty || filter != .all {
            Text("匹配 \(nodes.count) / \(snapshot.nodes.count)")
                .instrumentReading(.subheadline, weight: 700)
                .accessibilityIdentifier("node-result-count")
        }
        Text(grid ? "格子顶边为名称标注地区，不代表实测出口。点按查看详情。" : "点按查看实测出口和逐跳路径，不会切换节点。")
            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            .accessibilityIdentifier("node-layout-guidance")
        if nodes.isEmpty { InstrumentEmpty(message: "没有匹配的节点。请调整筛选条件。") }
        else if typeSize.isAccessibilitySize, nodes.count == 1, let node = nodes.first {
            // A lone accessible result fills the reading column in either layout.
            // Keep the same button mounted as its label changes size.
            result(node, snapshot: snapshot)
        } else {
            LazyVGrid(columns: grid ? gridColumns : Self.singleColumn, spacing: 8) {
                ForEach(nodes) { node in result(node, snapshot: snapshot) }
            }
        }
    }

    private func result(_ node: RuntimeNodeSnapshotV2, snapshot: RuntimeSnapshotV2) -> some View {
        Button { selectedNode = RoutingNodeSelection(name: node.name) } label: {
            PortableMember(name: node.name, node: node, flag: nil, grid: grid, snapshot: snapshot)
                .frame(maxWidth: .infinity, minHeight: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(PortablePress())
        .accessibilityActivationPoint(UnitPoint.center)
        .accessibilityHint("查看节点详情")
        .accessibilityIdentifier("node-result")
    }
}

private struct PortableGroup: View {
    let store: ClashNextStore
    let snapshot: RuntimeSnapshotV2
    let group: GroupSnapshotV2
    let initiallyOpen: Bool
    let columns: [GridItem]?
    @State private var opened: Bool?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let visible = opened ?? initiallyOpen
        let current = snapshot.routingLeaf(group.now).flatMap { snapshot.nodes[$0] }
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                PortableEyebrow(text: group.kind.uppercased(), slash: false, section: .policies,
                                caption: "\(group.isSelectable ? "手选" : "自动") / \(group.all.count)")
                RoutingSwatch(name: group.name).font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
            }
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .contentShape(Rectangle()).onTapGesture { toggle(visible) }
            Button { toggle(visible) } label: {
                HStack(spacing: 12) {
                    VStack(alignment: .trailing, spacing: 3) {
                        Text(group.now).font(InstrumentType.text(.subheadline).bold())
                        Text(current?.routingRTT ?? (group.now == "DIRECT" ? "直连" : "未采样"))
                            .instrumentReading(.caption).foregroundStyle(InstrumentSecondaryInk())
                    }
                    Image(systemName: visible ? "minus" : "plus").font(.footnote.bold())
                }.frame(minWidth: 44, minHeight: 44)
            }.buttonStyle(PortablePress()).accessibilityLabel("\(group.name)，当前 \(group.now)")
                .accessibilityValue(visible ? "已展开" : "已收起")
        }.padding(.horizontal, 4).padding(.vertical, 8).frame(minHeight: 60)
        if visible {
            if let columns {
                LazyVGrid(columns: columns, spacing: 8) { members(grid: true) }
                    .padding(.horizontal, 2).padding(.top, 6).padding(.bottom, 12)
            } else { members(grid: false) }
            if group.isSelectable { SaveGroupSelectionRow(store: store, group: group).padding(.bottom, 8) }
        }
    }

    private func toggle(_ visible: Bool) {
        withAnimation(reduceMotion ? nil : InstrumentLayout.press) { opened = !visible }
    }

    @ViewBuilder private func members(grid: Bool) -> some View {
        ForEach(group.all, id: \.self) { name in
            let last = snapshot.routingLeaf(name)
            let node = last.flatMap { snapshot.nodes[$0] }
            let flag: String? = group.now == name ? (group.isSelectable ? "已选" : "当前") : nil
            let item = PortableMember(name: name, node: node, flag: flag, grid: grid, snapshot: snapshot)
            if group.isSelectable {
                Button { Task { await store.selectGroupMember(group: group.name, member: name) } } label: { item }
                    .buttonStyle(PortablePress()).disabled(!store.canSelectMember)
                    .accessibilityHint("临时切换，仅本次连接生效").accessibilityAddTraits(flag == nil ? [] : .isSelected)
            } else { item }
        }
    }
}

private extension RuntimeNodeSnapshotV2 {
    var portableSuccess: String {
        guard let value = routingSuccess else { return "未采样" }
        return value.formatted(.percent.precision(.fractionLength(0...1)))
    }
}

struct PortableNodeMetrics: View {
    let node: RuntimeNodeSnapshotV2
    let snapshot: RuntimeSnapshotV2

    var body: some View {
        InstrumentActionRow {
            Text("可用性：\(node.routingHealthLabel)").font(InstrumentType.text(.caption))
            Text("握手 RTT \(node.handshake_rtt_ms.map { "\($0) ms" } ?? "未采样")")
            Text("端到端 RTT \(node.routingRTT)")
            Text("成功率 EWMA \(node.portableSuccess)")
            Text("掉线 \(node.disconnect_count.map { "\($0) 次" } ?? "未采样")")
        }.instrumentReading(.caption).foregroundStyle(InstrumentSecondaryInk())
        if snapshot.capabilities?.path_probe == true, let path = node.path {
            Text("路径  \(path.summary)").font(InstrumentType.text(.caption))
            if let ttl = path.silent_tail_from { Text("第 \(ttl) 跳起无响应，不代表节点故障。").font(InstrumentType.text(.caption)) }
        } else { Text("路径  未探测").font(InstrumentType.text(.caption)) }
        LabeledContent("出口") { RoutingExit(node: node, sampledAt: snapshot.sampled_unix_ms) }
            .font(InstrumentType.text(.caption)).privacySensitive()
    }
}

private struct PortableMember: View {
    static let columns = Array(repeating: GridItem(.flexible(), spacing: 8), count: 3)
    let name: String
    let node: RuntimeNodeSnapshotV2?
    let flag: String?
    let grid: Bool
    let snapshot: RuntimeSnapshotV2
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .caption2) private var badgeSpace: CGFloat = 16
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }

    var body: some View {
        let region = palette.series(RoutingRegion.series(node.flatMap { RoutingRegion.claim($0.name) }))
        let mismatch = node.map { NodeExitReading($0, at: snapshot.sampled_unix_ms).mismatch($0.name) == true } ?? false
        let badge = mismatch ? "出口不符" : flag
        let result = name == "DIRECT" ? "直连" : (node?.routingRTT ?? "未采样")
        if grid {
            ZStack(alignment: .bottomTrailing) {
                if !typeSize.isAccessibilitySize { Color.clear.aspectRatio(1, contentMode: .fit) }
                VStack(alignment: .trailing, spacing: 2) {
                    Text(name).font(InstrumentType.text(.footnote).bold()).multilineTextAlignment(.trailing)
                    if let node {
                        if node.name != name { Text("› \(node.name)").font(InstrumentType.text(.caption2)) }
                        Text("EWMA \(node.portableSuccess)").instrumentReading(.caption2).foregroundStyle(palette.inkSecondary)
                        Text("可用性：\(node.routingHealthLabel)").font(InstrumentType.text(.caption))
                    }
                    if typeSize.isAccessibilitySize && node != nil {
                        Text("端到端 RTT：\(result)").instrumentReading(.subheadline, weight: 700)
                    } else {
                        Text(result).instrumentReading(.headline, weight: 700)
                            .accessibilityLabel(node == nil ? result : "端到端 RTT：\(result)")
                    }
                }.frame(maxWidth: .infinity, alignment: .trailing)
                    .padding(6).padding(.top, badge == nil ? 16 : badgeSpace)
            }
            .background {
                palette.plane
                if let node, node.routingSuccess == nil { PortableHatch() }
            }
            .overlay(alignment: .topLeading) {
                VStack(alignment: .leading, spacing: 0) {
                    region.frame(height: 4).accessibilityHidden(true)
                    if let badge {
                        Text(badge).font(InstrumentType.text(.caption2).bold()).padding(.horizontal, 6).padding(.vertical, 1)
                            .foregroundStyle(InstrumentPalette.onSignal).background(palette.signal)
                            .overlay(Rectangle().strokeBorder(InstrumentPalette.onSignal))
                    }
                }
            }
            .overlay {
                if flag != nil {
                    Canvas { context, size in
                        var p = Path()
                        for x in [CGFloat.zero, size.width] {
                            for y in [CGFloat.zero, size.height] {
                                p.move(to: .init(x: x + (x == 0 ? 12 : -12), y: y))
                                p.addLine(to: .init(x: x, y: y)); p.addLine(to: .init(x: x, y: y + (y == 0 ? 12 : -12)))
                            }
                        }
                        context.stroke(p, with: .color(palette.inkPrimary), lineWidth: 2)
                    }.padding(-2).allowsHitTesting(false)
                }
            }
        } else {
            VStack(alignment: .leading, spacing: 5) {
                InstrumentActionRow {
                    Text(name).font(InstrumentType.text(.subheadline).bold())
                    if let node, node.name != name { Text("› \(node.name)").font(InstrumentType.text(.footnote)) }
                    if let flag { Text(flag).font(InstrumentType.text(.caption).bold()) }
                }
                if let node {
                    InstrumentActionRow {
                        RoutingProtocol(node: node)
                        if node.udp { Text("支持 UDP") }
                        if let via = node.dialer_proxy { Text("经由 \(via)") }
                        Text("活跃 \(node.active_connections)").instrumentReading(.caption)
                        if node.hasConnectionSamples { Text("成功 \(node.success_count) / 失败 \(node.failure_count)").instrumentReading(.caption) }
                    }.font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                    PortableNodeMetrics(node: node, snapshot: snapshot)
                } else { Text(result).font(InstrumentType.text(.caption)) }
            }.padding(10).frame(maxWidth: .infinity, alignment: .leading)
                .overlay(alignment: .leading) { if flag != nil { palette.inkPrimary.frame(width: 4) } }
                .overlay(alignment: .top) { InstrumentRule() }
        }
    }
}

private struct PortableRules: View {
    let store: ClashNextStore
    let requests: (Int) -> Void
    @State private var search = ""
    @State private var offset = 0
    @State private var page: ProfileInspector.RulePage?
    @State private var loaded: Int?
    @Environment(\.scenePhase) private var phase

    var body: some View {
        let profile = store.currentProfile
        let counts = profile?.report.counts
        let total = store.snapshot.map { Int($0.rule_count) } ?? counts?.rules
        PortableSectionTitle(en: "RULES", title: "规则", section: .rules, detail: total.map { "共 \($0) 条" } ?? "未采样")
        if let counts { PortableProfileCounts(counts: counts) }
        VStack(alignment: .leading, spacing: 8) {
            if phase == .active, let page, loaded == offset {
                let comparable = store.snapshot.map { Int($0.rule_count) == page.total } == true
                    && (store.isLocalRuntimeRunning || store.selectionSourceMatches)
                TextField("搜索本页规则或策略", text: $search).instrumentField().autocorrectionDisabled().textInputAutocapitalization(.never)
                let indices = page.rules.indices.filter {
                    search.isEmpty || page.rules[$0].localizedCaseInsensitiveContains(search) || String(offset + $0 + 1) == search
                }
                if indices.isEmpty { InstrumentEmpty(message: page.total == 0 ? "此配置没有规则。" : "本页没有匹配的规则。") }
                ForEach(indices, id: \.self) { index in
                    rule(index + offset, name: page.rules[index], comparable: comparable)
                }
                InstrumentActionRow {
                    Button("上一页") { offset -= ProfileInspector.FieldPage.size }.disabled(offset == 0)
                    Button("下一页") { if let next = page.next { offset = next } }.disabled(page.next == nil)
                }.buttonStyle(PortablePillStyle(small: true))
            } else if loaded == offset {
                InstrumentEmpty(message: "此配置没有可直接列出的 Clash 单行规则。可用路由追踪查询匹配结果。")
                if let snapshot = store.snapshot, let hits = snapshot.rule_hits {
                    let indices = hits.keys.compactMap { Int($0) }.filter { $0 >= 0 && $0 < Int(snapshot.rule_count) }.sorted()
                    if !indices.isEmpty {
                        Text("当前运行规则的命中记录").font(InstrumentType.text(.headline))
                        LazyVStack(alignment: .leading) {
                            ForEach(indices, id: \.self) { index in rule(index, name: nil, comparable: true) }
                        }
                    }
                }
            } else { ProgressView("读取规则") }
            Button("追踪地址") { store.selectedSection = .advanced }.buttonStyle(PortablePillStyle(small: true))
        }
        .privacySensitive().opacity(phase == .active ? 1 : 0)
        .task(id: offset) {
            let start = offset
            let result = await Task.detached(priority: .userInitiated) { () -> ProfileInspector.RulePage? in
                guard let profile, profile.format == .clash, profile.bytes.count <= 262144,
                      let text = String(data: profile.bytes, encoding: .utf8) else { return nil }
                return ProfileInspector.clashRules(text, offset: start)
            }.value
            guard !Task.isCancelled, offset == start else { return }
            page = result
            loaded = start
        }
    }

    @ViewBuilder private func rule(_ index: Int, name: String?, comparable: Bool) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(verbatim: "No.\(index + 1)").instrumentReading(.caption, weight: 700)
            if let name { Text(verbatim: name).font(.subheadline.monospaced()).textSelection(.enabled) }
        }
        InstrumentActionRow {
            if comparable, let hits = store.snapshot?.rule_hits {
                Text("当前规则集命中 \(hits[String(index), default: 0]) 次").instrumentReading(.caption)
            } else { Text("命中 未采样").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk()) }
            if comparable {
                Button("查看请求") { requests(index) }
                    .buttonStyle(PortablePillStyle(small: true)).accessibilityIdentifier("rule-requests-\(index)")
                    .accessibilityLabel("查看规则 No.\(index + 1) 的请求")
            }
        }
        InstrumentRule()
    }
}
#endif
