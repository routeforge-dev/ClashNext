#if os(iOS)
import SwiftUI

enum PortablePolicyPage: String, CaseIterable {
    case groups = "策略组", nodes = "节点", rules = "规则", dns = "DNS"
    var section: WorkbenchSection {
        switch self {
        case .groups, .dns: .policies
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
    @State private var grid = true
    @State private var query = ""
    @State private var sortByRTT = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        PortableSegment(options: PortablePolicyPage.allCases, current: page, label: { $0.rawValue },
                        id: { "policy-" + $0.rawValue }, choose: choose)
        if page == .groups || page == .nodes {
            InstrumentActionRow {
                Text(page == .groups ? "已选策略 · 端到端 RTT" : "节点 · 端到端 RTT").font(.footnote)
                HStack(spacing: 0) {
                    layoutButton(true, "格子")
                    layoutButton(false, "列表")
                }
                .padding(2).background(Color(red: 80/255, green: 83/255, blue: 92/255), in: Capsule())
            }
        }
        switch page {
        case .groups:
            SelectionStatusView(store: store)
            if let snapshot = store.snapshot, !snapshot.groups.isEmpty {
                let groups = snapshot.orderedGroups
                VStack(spacing: 0) {
                    InstrumentRule()
                    ForEach(groups) { group in
                        PortableGroup(store: store, snapshot: snapshot, group: group,
                                      initiallyOpen: group.id == groups.first?.id, grid: grid)
                        InstrumentRule()
                    }
                }
                Text("握手 RTT 是与节点建立连接的往返时间；端到端 RTT 来自探测。EWMA 是加权延迟。")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                InstrumentEmpty(message: "启动本地混合代理或系统隧道后，这里会显示运行中的策略组及其成员。")
            }
        case .nodes:
            if let snapshot = store.snapshot, !snapshot.nodes.isEmpty { nodes(snapshot) }
            else { InstrumentEmpty(message: "配置生效并启动代理后，这里会显示节点延迟、连接计数和观测出口。") }
        case .rules: PortableRules(store: store).id(store.sessionRevision)
        case .dns: DNSDiagnosticsPlane(store: store)
        }
        PortableSectionTitle(en: "ROUTING MODE", title: "路由模式")
        PortableMode(store: store)
    }

    private func layoutButton(_ value: Bool, _ title: String) -> some View {
        Button { grid = value } label: {
            Text(title).font(.subheadline.bold()).padding(.horizontal, 14)
                .frame(minWidth: 56, minHeight: 40)
                .foregroundStyle(grid == value ? InstrumentPalette.onSignal : .white)
                .background(grid == value ? Color.white : Color.clear, in: Capsule())
        }.buttonStyle(PortablePress()).accessibilityAddTraits(grid == value ? .isSelected : [])
    }

    @ViewBuilder private func nodes(_ snapshot: RuntimeSnapshotV2) -> some View {
        TextField("搜索节点或协议", text: $query).instrumentField().autocorrectionDisabled().textInputAutocapitalization(.never)
        Toggle("按探测延迟排序", isOn: $sortByRTT).toggleStyle(InstrumentToggleStyle())
        let nodes = snapshot.nodes.values.filter {
            query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) || $0.protocolName.localizedCaseInsensitiveContains(query)
        }.sorted { lhs, rhs in
            if sortByRTT, lhs.probe_rtt_ms != rhs.probe_rtt_ms { return (lhs.probe_rtt_ms ?? .max) < (rhs.probe_rtt_ms ?? .max) }
            return lhs.name < rhs.name
        }
        if nodes.isEmpty { InstrumentEmpty(message: "没有匹配的节点。请试试其他搜索词。") }
        else if grid && !typeSize.isAccessibilitySize {
            LazyVGrid(columns: PortableMember.columns, spacing: 8) {
                ForEach(nodes) { node in
                    PortableMember(name: node.name, node: node, flag: nil, grid: true)
                }
            }
        } else {
            ForEach(nodes) { node in
                InstrumentRule()
                NodeFourMetricRow(node: node)
            }
        }
    }
}

private struct PortableGroup: View {
    let store: ClashNextStore
    let snapshot: RuntimeSnapshotV2
    let group: GroupSnapshotV2
    let initiallyOpen: Bool
    let grid: Bool
    @State private var opened: Bool?
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let visible = opened ?? initiallyOpen
        let current = snapshot.routingLeaf(group.now).flatMap { snapshot.nodes[$0] }
        let tiles = grid && !typeSize.isAccessibilitySize
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                PortableEyebrow(text: "\(group.kind.uppercased()) / \(group.isSelectable ? "手选" : "自动") / \(group.all.count)", slash: false)
                Text(group.name).font(.headline).accessibilityAddTraits(.isHeader)
            }
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .contentShape(Rectangle()).onTapGesture { toggle(visible) }
            Button { toggle(visible) } label: {
                HStack(spacing: 12) {
                    VStack(alignment: .trailing, spacing: 3) {
                        Text(group.now).font(.subheadline.bold())
                        Text(current?.probe_rtt_ms.map { "\($0) ms" } ?? (group.now == "DIRECT" ? "直连" : "未采样"))
                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                    Image(systemName: visible ? "minus" : "plus").font(.footnote.bold())
                }.frame(minWidth: 44, minHeight: 44)
            }.buttonStyle(PortablePress()).accessibilityLabel("\(group.name)，当前 \(group.now)")
                .accessibilityValue(visible ? "已展开" : "已收起")
        }.padding(.horizontal, 4).padding(.vertical, 8).frame(minHeight: 60)
        if visible {
            if tiles {
                LazyVGrid(columns: PortableMember.columns, spacing: 8) { members(grid: true) }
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
            let item = PortableMember(name: name, node: node, flag: flag, grid: grid)
            if group.isSelectable {
                Button { Task { await store.selectGroupMember(group: group.name, member: name) } } label: { item }
                    .buttonStyle(PortablePress()).disabled(!store.canSelectMember)
                    .accessibilityHint("临时切换，仅本次连接生效").accessibilityAddTraits(flag == nil ? [] : .isSelected)
            } else { item }
        }
    }
}

private struct PortableMember: View {
    static let columns = Array(repeating: GridItem(.flexible(), spacing: 8), count: 3)
    let name: String
    let node: RuntimeNodeSnapshotV2?
    let flag: String?
    let grid: Bool
    @Environment(\.colorScheme) private var scheme
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }

    private var region: Color {
        switch node?.exit_observation?.country_code?.uppercased() {
        case "HK": palette.series("orange")
        case "JP": palette.series("violet")
        case "SG": palette.series("mint")
        case "TW": palette.series("teal")
        case "US": palette.proxySeries
        case "KR": palette.series("magenta")
        default: palette.rejectSeries
        }
    }

    var body: some View {
        let latency = node?.probe_rtt_ms
        let result = name == "DIRECT" ? "直连" : (latency.map { "\($0) ms" } ?? "未采样")
        if grid {
            ZStack(alignment: .bottomTrailing) {
                Color.clear.aspectRatio(1, contentMode: .fit)
                VStack(alignment: .trailing, spacing: 2) {
                    Text(name).font(.footnote.bold()).multilineTextAlignment(.trailing)
                    if let node {
                        if node.name != name { Text("› \(node.name)").font(.caption2) }
                        Text("EWMA \(node.ewma_rtt_ms.map { "\($0) ms" } ?? "未采样")").font(.caption2).foregroundStyle(palette.inkSecondary)
                    }
                    Text(result).font(.headline.bold()).monospacedDigit()
                }.padding(6).padding(.top, 16)
            }
            .background {
                palette.plane
                if node != nil && latency == nil { PortableHatch() }
            }
            .overlay(alignment: .topLeading) {
                VStack(alignment: .leading, spacing: 0) {
                    region.frame(height: 4)
                    if let flag {
                        Text(flag).font(.caption2.bold()).padding(.horizontal, 6).padding(.vertical, 1)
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
                if node?.name != name { Text(name).font(.subheadline.bold()) }
                if let node { NodeFourMetricRow(node: node) } else { Text(result).font(.caption) }
            }.padding(10).frame(maxWidth: .infinity, alignment: .leading)
                .overlay(alignment: .leading) { if flag != nil { palette.inkPrimary.frame(width: 4) } }
                .overlay(alignment: .top) { InstrumentRule() }
        }
    }
}

private struct PortableRules: View {
    let store: ClashNextStore
    @State private var offset = 0
    @State private var page: ProfileInspector.RulePage?
    @State private var loaded: Int?
    @Environment(\.scenePhase) private var phase

    var body: some View {
        let profile = store.currentProfile
        let counts = profile?.report.counts
        let total = store.snapshot.map { Int($0.rule_count) } ?? counts?.rules
        PortableSectionTitle(en: "RULES", title: "规则", detail: total.map { "共 \($0) 条" } ?? "未采样")
        if let counts { PortableProfileCounts(counts: counts) }
        VStack(alignment: .leading, spacing: 8) {
            if phase == .active, let page, loaded == offset {
                ForEach(page.rules.indices, id: \.self) { index in
                    HStack(alignment: .firstTextBaseline) {
                        Text(verbatim: "No.\(index + offset + 1)").font(.caption.bold().monospacedDigit())
                        Text(verbatim: page.rules[index]).font(.subheadline).textSelection(.enabled)
                    }
                    InstrumentRule()
                }
                InstrumentActionRow {
                    Button("上一页") { offset -= ProfileInspector.FieldPage.size }.disabled(offset == 0)
                    Button("下一页") { if let next = page.next { offset = next } }.disabled(page.next == nil)
                }.buttonStyle(PortablePillStyle(small: true))
            } else if loaded == offset {
                InstrumentEmpty(message: "此配置没有可直接列出的 Clash 单行规则。可用路由追踪查询匹配结果。")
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
}
#endif
