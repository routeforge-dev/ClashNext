import Foundation
import SwiftUI

// The workbench owns the page scroll view. Only paired panes get their own
// scroll regions, and only when the space left after the sidebar allows it.
struct RoutingViewport: Equatable {
    var width: CGFloat = 0
    var height: CGFloat = 0
    var wide = false
    var paneHeight: CGFloat { max(270, height - 176) }
}

@MainActor
struct RoutingPage<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    @State private var viewport = RoutingViewport()
    @ViewBuilder let content: (RoutingViewport) -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 16) { content(viewport) }
            .frame(maxWidth: .infinity, alignment: .leading)
            .foregroundStyle(InstrumentPalette(isDark: scheme == .dark).inkPrimary)
            .onGeometryChange(for: RoutingViewport.self) { proxy in
                let parent = proxy.bounds(of: .scrollView)
                return RoutingViewport(width: proxy.size.width, height: parent?.height ?? 0,
                                       wide: (parent?.width ?? proxy.size.width) >= 900)
            } action: { viewport = $0 }
    }
}

@MainActor
struct RoutingPair<First: View, Second: View>: View {
    let viewport: RoutingViewport
    var spacing: CGFloat = 16
    var firstWidth: CGFloat? = nil
    var secondWidth: CGFloat? = nil
    let titles: (String, String)
    @ViewBuilder let first: () -> First
    @ViewBuilder let second: () -> Second

    var body: some View {
        if viewport.wide {
            HStack(alignment: .top, spacing: spacing) {
                pane(titles.0, content: first).frame(width: firstWidth)
                pane(titles.1, content: second).frame(width: secondWidth)
            }
        } else {
            VStack(alignment: .leading, spacing: 16) { first(); second() }
        }
    }

    private func pane<T: View>(_ title: String, @ViewBuilder content: () -> T) -> some View {
        RoutingScrollPane(title: title, limit: viewport.paneHeight, content: content())
    }
}

@MainActor
private struct RoutingScrollPane<Content: View>: View {
    let title: String
    let limit: CGFloat
    let content: Content
    @State private var measured: CGFloat?

    var body: some View {
        ScrollView {
            content.frame(maxWidth: .infinity, alignment: .topLeading)
                .padding(.bottom, 8)
                .onGeometryChange(for: CGFloat.self) { $0.size.height.rounded(.up) } action: { measured = $0 }
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(height: min(measured ?? limit, limit), alignment: .top)
        .accessibilityLabel(title)
    }
}

@MainActor
struct RoutingSearch: View {
    let title: String
    @Binding var text: String
    @Environment(\.colorScheme) private var scheme
    @FocusState private var focused: Bool

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        HStack(spacing: 9) {
            Text("//").font(InstrumentPalette.saira(14)).foregroundStyle(palette.inkSecondary).accessibilityHidden(true)
            TextField(title, text: $text)
                .textFieldStyle(.plain).autocorrectionDisabled().focused($focused)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
            if !text.isEmpty {
                Button { text = ""; focused = true } label: {
                    Image(systemName: "xmark").frame(width: 44, height: 44).contentShape(Rectangle())
                }.buttonStyle(.plain).accessibilityLabel("清除搜索")
            }
        }
        .padding(.horizontal, 12).frame(minHeight: 44)
        .background(palette.plane).overlay(Rectangle().strokeBorder(palette.hairline))
        .overlay(alignment: .bottom) { if focused { palette.inkPrimary.frame(height: 2) } }
    }
}

struct RoutingSwatch: View {
    let name: String
    @Environment(\.colorScheme) private var scheme

    static func policy(_ name: String) -> String {
        switch name {
        case "流媒体": "teal"
        case "节点选择", "GLOBAL": "steel"
        case "DIRECT", "直连": "sand"
        case "AI 服务": "magenta"
        case "漏网之鱼": "orange"
        case "自动选择": "violet"
        default: "slate"
        }
    }

    var body: some View {
        HStack(spacing: 6) {
            InstrumentPalette(isDark: scheme == .dark).series(Self.policy(name))
                .frame(width: 10, height: 10).accessibilityHidden(true)
            Text(verbatim: name)
        }
    }
}

extension RuntimeSnapshotV2 {
    func routingLeaf(_ name: String) -> String? {
        var current = name
        for _ in 0...groups.count {
            guard let next = groups[current] else { return current }
            current = next.now
        }
        return nil
    }

    // Same scope as auto_probe_targets: include nested groups, not just their
    // current picks. A manual-only node cannot be targeted by the session API.
    var routingProbeMembers: Set<String> {
        var pending = groups.values.compactMap { $0.isSelectable ? nil : $0.name }
        var visited = Set<String>()
        var result = Set<String>()
        while let name = pending.popLast() {
            guard visited.insert(name).inserted, let group = groups[name] else { continue }
            for member in group.all {
                if nodes[member] != nil { result.insert(member) }
                else if groups[member] != nil { pending.append(member) }
            }
        }
        return result
    }

    func routingProbeTime(for name: String? = nil) -> String {
        for event in events.reversed() {
            if event.kind == "profile_reloaded" { break }
            if event.kind == "probe_completed", name == nil || event.subject == name {
                return routingDate(event.unix_ms)
            }
        }
        return "未采样"
    }
}

func routingDate(_ milliseconds: UInt64) -> String {
    Date(timeIntervalSince1970: Double(milliseconds) / 1000).formatted(date: .numeric, time: .standard)
}

extension RuntimeNodeSnapshotV2 {
    var routingTimeout: Bool { last_error == "timed_out" }
    var routingRTT: String { probe_rtt_ms.map { "\($0) ms" } ?? "未采样" }
    var routingSuccess: Double? {
        guard let ppm = success_ewma_ppm, ppm <= 1_000_000 else { return nil }
        return Double(ppm) / 1_000_000
    }
    var routingDisconnects: String { disconnect_count.map { "\($0) 次" } ?? "未采样" }
    var routingProtocolColor: String {
        switch protocolName.lowercased() {
        case "ss", "ss2022", "shadowsocks", "shadowsocks-2022": "teal"
        case "trojan": "steel"
        case "vless", "vless-reality": "violet"
        case "hysteria2", "hy2": "orange"
        default: "slate"
        }
    }
}

@MainActor
struct RoutingProbeButton: View {
    let store: ClashNextStore
    var short = false
    @State private var presented = false

    var body: some View {
        Group {
            if short {
                Button("测速") { presented = true }
                    .buttonStyle(SignalPill(primary: false))
            } else {
                Button("自动组测速…") { presented = true }
                    .buttonStyle(InstrumentButtonStyle(horizontalPadding: 8))
            }
        }
            .accessibilityHint("管理本次本地连接的自动组测速，不能单独指定节点")
            .sheet(isPresented: $presented) {
                VStack(alignment: .leading, spacing: 14) {
                    InstrumentHeading(eyebrow: "SPEED TEST", section: .speed, title: "自动组测速")
                    Text("测速覆盖所有自动组的节点，不限当前选择。")
                    SessionHealthProbes(store: store)
                    Button("完成") { presented = false }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
                }
                .padding(24)
                #if os(macOS)
                .frame(width: 460)
                #endif
            }
    }
}

@MainActor
struct RoutingSuccess: View {
    let node: RuntimeNodeSnapshotV2
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        if let ratio = node.routingSuccess {
            HStack(spacing: 5) {
                Canvas { context, size in
                    let step = size.width / 10
                    for i in 0..<10 {
                        let start = CGFloat(i) * step
                        let rect = CGRect(x: start, y: 0, width: step - 1, height: size.height)
                        context.fill(Path(rect), with: .color(palette.recessed))
                        let filled = min(rect.width, max(0, size.width * CGFloat(ratio) - start))
                        context.fill(Path(CGRect(x: start, y: 0, width: filled, height: size.height)),
                                     with: .color(palette.inkSecondary))
                    }
                }.frame(width: 40, height: 8).accessibilityHidden(true)
                Text(ratio, format: .percent.precision(.fractionLength(0...4)))
                    .font(InstrumentPalette.saira(12, width: 112)).monospacedDigit()
                    .padding(.horizontal, 3)
                    .foregroundStyle(ratio < 0.6 ? InstrumentPalette.onSignal : palette.inkPrimary)
                    .background(ratio < 0.6 ? palette.signal : Color.clear)
                    .overlay { if ratio < 0.6 { Rectangle().strokeBorder(InstrumentPalette.onSignal) } }
            }
        } else {
            Text("未采样").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary).padding(3)
                .overlay(Rectangle().strokeBorder(palette.inkSecondary, style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
        }
    }
}

@MainActor
struct RoutingProtocol: View {
    let node: RuntimeNodeSnapshotV2
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        HStack(spacing: 4) {
            palette.series(node.routingProtocolColor).frame(width: 6, height: 6)
            Text(verbatim: node.protocolName.uppercased()).font(InstrumentPalette.saira(11, weight: 600, width: 112))
        }
        .padding(.horizontal, 5).padding(.vertical, 2).background(palette.recessed)
    }
}

@MainActor
struct RoutingColumns: View {
    let actionWidth: CGFloat
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        HStack(spacing: 10) {
            Text("节点").frame(maxWidth: .infinity, alignment: .leading)
            Text("握手 RTT\n端到端 RTT").multilineTextAlignment(.trailing).frame(width: 84, alignment: .trailing)
            Text("成功率 EWMA").frame(width: 118, alignment: .leading)
            Text("掉线次数").frame(width: 66, alignment: .trailing)
            Text("观测出口").frame(maxWidth: .infinity, alignment: .leading)
            if actionWidth > 0 { Text("操作").frame(width: actionWidth, alignment: .trailing) }
        }
        .font(InstrumentType.text(.caption).weight(.semibold)).foregroundStyle(palette.inkSecondary)
        .padding(.vertical, 8).padding(.horizontal, 8)
        .overlay(alignment: .bottom) { palette.inkPrimary.frame(height: 1) }
        .background(palette.plane)
    }
}

@MainActor
struct RoutingRow<Actions: View>: View {
    let name: String
    let node: RuntimeNodeSnapshotV2?
    let sampledAt: UInt64
    var subtitle: String? = nil
    var current = false
    var compact: Bool
    var actionWidth: CGFloat = 0
    @ViewBuilder let actions: () -> Actions
    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        Group {
            if compact {
                VStack(alignment: .leading, spacing: 8) {
                    title
                    if let node {
                        LabeledContent("握手 RTT", value: node.handshake_rtt_ms.map { "\($0) ms" } ?? "未采样")
                        LabeledContent("端到端 RTT", value: node.routingRTT)
                        LabeledContent("成功率 EWMA") { RoutingSuccess(node: node) }
                        LabeledContent("掉线次数", value: node.routingDisconnects)
                        LabeledContent("观测出口") { RoutingExit(node: node, sampledAt: sampledAt) }
                    }
                    actions()
                }
            } else {
                HStack(spacing: 10) {
                    title.frame(maxWidth: .infinity, alignment: .leading)
                    Group { if let node { rtt(node) } else { Text("—") } }
                        .frame(width: 84, alignment: .trailing)
                    Group { if let node { RoutingSuccess(node: node) } else { Text("—") } }
                        .frame(width: 118, alignment: .leading)
                    Text(node?.routingDisconnects ?? "—").font(InstrumentType.text(.caption).monospacedDigit())
                        .multilineTextAlignment(.trailing).frame(width: 66, alignment: .trailing)
                        .accessibilityLabel("掉线次数 \(node?.routingDisconnects ?? "—")")
                    Group { if let node { RoutingExit(node: node, sampledAt: sampledAt) } else { Text("—") } }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if actionWidth > 0 { actions().frame(width: actionWidth, alignment: .trailing) }
                }
            }
        }
        .font(InstrumentType.text(.subheadline)).padding(8).frame(maxWidth: .infinity, alignment: .leading)
        .background(hovering ? palette.canvas : palette.plane)
        .overlay(alignment: .bottom) { InstrumentRule() }
        .overlay(alignment: .leading) { if current || hovering { palette.inkPrimary.frame(width: 4) } }
        .onHover { hovering = $0 }
    }

    private var title: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: name).fontWeight(current ? .heavy : .semibold)
            if current { InstrumentBadge(label: "当前", tone: .healthy) }
            if let subtitle { Text(verbatim: subtitle).font(InstrumentType.text(.caption)).foregroundStyle(.secondary) }
            else if let node { RoutingProtocol(node: node) }
            if let node, !node.healthy { Text(node.routingTimeout ? "超时" : "不健康").font(InstrumentType.text(.caption).bold()) }
        }
    }

    private func rtt(_ node: RuntimeNodeSnapshotV2) -> some View {
        let handshake = node.handshake_rtt_ms.map { "\($0) ms" } ?? "未采样"
        return Text("\(handshake)\n\(node.routingRTT)")
            .font(InstrumentPalette.saira(13, weight: 600, width: 112)).monospacedDigit()
            .multilineTextAlignment(.trailing)
            .accessibilityLabel("握手 RTT \(handshake)，端到端 RTT \(node.routingRTT)")
    }
}

@MainActor
struct DesktopPolicies: View {
    let store: ClashNextStore
    @State private var selectedGroup: String?
    @State private var query = ""
    @State private var detail: RoutingNodeSelection?
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        RoutingPage { viewport in
            SelectionStatusView(store: store)
            if let snapshot = store.snapshot, !snapshot.groups.isEmpty {
                let groups = snapshot.orderedGroups
                let group = selectedGroup.flatMap { snapshot.groups[$0] } ?? groups[0]
                Text("\(snapshot.groups.count) 个运行中策略组；在手选的组里点“选用”临时切换节点。")
                    .font(InstrumentType.text(.subheadline)).foregroundStyle(.secondary)
                RoutingPair(viewport: viewport, firstWidth: 225, titles: ("策略组", "策略成员")) {
                    groupNavigation(snapshot, groups: groups, group: group, wide: viewport.wide)
                } second: {
                    members(snapshot, group: group, viewport: viewport)
                }
            } else {
                InstrumentEmpty(message: "启动本地混合代理或系统隧道后，这里会显示运行中的策略组及其成员。")
            }
        }
        .sheet(item: $detail) { RoutingNodeDetail(store: store, name: $0.name) }
    }

    private func groupNavigation(_ snapshot: RuntimeSnapshotV2, groups: [GroupSnapshotV2], group: GroupSnapshotV2, wide: Bool) -> some View {
        let column = wide ? GridItem(.flexible()) : GridItem(.adaptive(minimum: 180), spacing: 15)
        return LazyVGrid(columns: [column], alignment: .leading, spacing: 1) {
            ForEach(groups) { item in
                let selected = item.name == group.name
                let leaf = snapshot.routingLeaf(item.name).flatMap { snapshot.nodes[$0] }
                Button {
                    if !selected { selectedGroup = item.name; query = "" }
                } label: {
                    VStack(alignment: .leading, spacing: 3) {
                        RoutingSwatch(name: item.name).font(InstrumentType.text(.headline))
                        Text("\(item.isSelectable ? "手选" : "自动") │ \(item.all.count) 个 │ \(item.now)\(leaf.map { "  " + $0.routingRTT } ?? "")")
                            .font(InstrumentType.text(.caption).monospacedDigit())
                    }
                    .multilineTextAlignment(.leading).padding(.vertical, 5)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .navigation, selected: selected))
                .accessibilityAddTraits(selected ? .isSelected : [])
                .accessibilityIdentifier("gsel-" + item.name)
                .overlay(alignment: .bottom) { if !selected { InstrumentRule() } }
            }
        }.padding(2)
    }

    private func members(_ snapshot: RuntimeSnapshotV2, group: GroupSnapshotV2, viewport: RoutingViewport) -> some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let compact = typeSize.isAccessibilitySize || viewport.width - (viewport.wide ? 241 : 0) < 690
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let matches = needle.isEmpty ? group.all : group.all.filter { member in
            member.localizedCaseInsensitiveContains(needle) || snapshot.routingLeaf(member).map { leaf in
                leaf.localizedCaseInsensitiveContains(needle) || snapshot.nodes[leaf]?.protocolName.localizedCaseInsensitiveContains(needle) == true
            } == true
        }
        return LazyVStack(alignment: .leading, spacing: 0, pinnedViews: viewport.wide ? [.sectionHeaders] : []) {
            Section {
                if matches.isEmpty { InstrumentEmpty(message: "没有符合条件的成员。") }
                ForEach(matches, id: \.self) { member in
                    let leaf = snapshot.routingLeaf(member)
                    let node = leaf.flatMap { snapshot.nodes[$0] }
                    let selected = group.now == member
                    let subtitle = snapshot.groups[member] != nil ? "策略组 › " + (leaf ?? "未解析") : (member == "DIRECT" ? "直连" : nil)
                    RoutingRow(name: member, node: node, sampledAt: snapshot.sampled_unix_ms,
                               subtitle: subtitle, current: selected, compact: compact, actionWidth: 112) {
                        InstrumentActionRow {
                            if group.isSelectable && !selected {
                                Button("选用") { Task { await store.selectGroupMember(group: group.name, member: member) } }
                                    .buttonStyle(InstrumentButtonStyle(horizontalPadding: 7))
                                    .disabled(!store.canSelectMember)
                                    .accessibilityLabel("选用 \(member)")
                                    .accessibilityHint("临时切换，仅本次连接生效")
                                    .accessibilityIdentifier("pick-\(group.name)-\(member)")
                            }
                            if let node {
                                Button("详情") { detail = RoutingNodeSelection(name: node.name) }
                                    .buttonStyle(InstrumentButtonStyle(horizontalPadding: 7))
                                    .accessibilityLabel("\(node.name) 详情")
                            }
                        }
                    }
                }
                Text("握手 RTT 是建立连接的往返时间，端到端 RTT 来自经节点访问测试地址。EWMA 是真实连接的加权成功率，近期权重更高，低于 60% 时标出。掉线次数单独统计。")
                    .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary).padding(.vertical, 12)
            } header: {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(verbatim: group.name).font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
                        Spacer()
                        Text("\(group.isSelectable ? "手选" : group.kind.uppercased()) │ 当前 \(group.now)")
                            .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                    }
                    InstrumentActionRow {
                        RoutingProbeButton(store: store)
                        if group.isSelectable { SaveGroupSelectionRow(store: store, group: group) }
                        else { Text("上次成功探测 │ \(snapshot.routingProbeTime())").font(InstrumentType.text(.caption).monospacedDigit()) }
                    }
                    RoutingSearch(title: "搜索节点或协议", text: $query)
                    if !compact { RoutingColumns(actionWidth: 112) }
                }
                .padding(.top, 14).padding(.bottom, 4).background(palette.plane)
            }
        }
        .padding(.horizontal, 14).background(palette.plane)
        .overlay(Rectangle().strokeBorder(palette.hairline).allowsHitTesting(false))
    }
}

@MainActor
struct DesktopSpeed: View {
    let store: ClashNextStore
    @State private var detail: RoutingNodeSelection?
    @State private var query = ""
    @State private var sortByRTT = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        RoutingPage { viewport in
            InstrumentPlane {
                SessionHealthProbes(store: store)
                if let snapshot = store.snapshot {
                    Text("上次成功探测 │ \(snapshot.routingProbeTime())").font(InstrumentType.text(.caption).monospacedDigit())
                }
            }
            if let snapshot = store.snapshot {
                let targets = snapshot.routingProbeMembers
                if targets.isEmpty {
                    InstrumentEmpty(message: "当前配置没有可供自动组测速的节点。")
                } else {
                    let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
                    let nodes = routingSortedNodes(snapshot, byRTT: sortByRTT) { targets.contains($0.name) && $0.routingMatches(needle) }
                    let compact = viewport.width < 670 || typeSize.isAccessibilitySize
                    InstrumentPlane {
                        HStack {
                            Text("自动组节点").font(InstrumentType.text(.headline))
                            Spacer()
                            Text("\(nodes.count) / \(targets.count) 个节点").font(InstrumentType.text(.caption).monospacedDigit())
                        }
                        Text("先握手，再经节点访问配置的地址。结果按节点展示，嵌套组的重复节点只列一次。")
                            .font(InstrumentType.text(.caption)).foregroundStyle(.secondary)
                        RoutingSearch(title: "搜索节点名、地区或协议", text: $query)
                        Toggle("按探测延迟排序", isOn: $sortByRTT).toggleStyle(InstrumentToggleStyle())
                        if !compact { RoutingColumns(actionWidth: 84) }
                        if nodes.isEmpty { InstrumentEmpty(message: "没有符合条件的节点。") }
                        LazyVStack(spacing: 0) {
                            ForEach(nodes) { node in
                                RoutingRow(name: node.name, node: node, sampledAt: snapshot.sampled_unix_ms,
                                           compact: compact, actionWidth: 84) {
                                    Button("节点详情") { detail = RoutingNodeSelection(name: node.name) }
                                        .buttonStyle(InstrumentButtonStyle(horizontalPadding: 7))
                                        .accessibilityLabel("\(node.name) 详情和网络路径")
                                }
                            }
                        }
                    }
                }
            }
        }
        .sheet(item: $detail) { RoutingNodeDetail(store: store, name: $0.name) }
    }
}
