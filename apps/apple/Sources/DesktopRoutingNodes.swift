import Foundation
import SwiftUI

struct RoutingNodeSelection: Identifiable {
    let name: String
    var id: String { name }
}

enum RoutingRegion {
    static let names = ["HK": "香港", "TW": "台湾", "JP": "日本", "KR": "韩国", "SG": "新加坡",
                        "US": "美国", "GB": "英国", "DE": "德国", "CN": "中国大陆"]

    static func label(_ code: String?) -> String {
        guard let code else { return "地区未采样" }
        return names[code.uppercased()] ?? code
    }

    static func series(_ code: String?) -> String {
        switch code?.uppercased() {
        case "CN": "sand"
        case "HK": "orange"
        case "TW": "teal"
        case "JP": "violet"
        case "KR": "magenta"
        case "SG": "mint"
        case "US": "steel"
        default: "slate"
        }
    }

    // A relay name can describe more than one location. Only compare an
    // unambiguous, explicit region with a measured country, never an IP guess.
    static func claim(_ name: String) -> String? {
        var found: String?
        for (code, region) in names where name.contains(region) {
            guard found == nil else { return nil }
            found = code
        }
        return found
    }
}

enum RoutingVerification: String {
    case verified = "已核验", stale = "已过期", failed = "核验失败", missing = "未核验"

}

// Node readings use the snapshot clock. Never age a connection's recorded route.
struct NodeExitReading {
    let state: RoutingVerification
    let current: ExitObservationV2?
    let country: String?

    init(_ node: RuntimeNodeSnapshotV2, at time: UInt64) {
        state = node.verification(at: time)
        current = state == .verified ? node.exit_observation : nil
        if let raw = current?.country_code?.trimmingCharacters(in: .whitespacesAndNewlines),
           raw.utf8.count == 2, raw.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) }) {
            let code = raw.uppercased()
            country = code == "XX" || code == "ZZ" ? nil : code
        } else { country = nil }
    }

    func mismatch(_ name: String) -> Bool? {
        guard let country, let claim = RoutingRegion.claim(name) else { return nil }
        return claim != country
    }
}

struct NodeExitCounts {
    private(set) var verified = 0, stale = 0, failed = 0, missing = 0, unconfirmed = 0, comparable = 0
    private var conflicts = 0
    var mismatches: Int? { comparable == 0 ? nil : conflicts }
    var comparisonSummary: String {
        guard let mismatches else { return "暂无可比较地区" }
        return "出口不符 \(mismatches) / 可比 \(comparable)"
    }

    init(_ nodes: some Sequence<RuntimeNodeSnapshotV2>, at time: UInt64) {
        for node in nodes {
            let exit = NodeExitReading(node, at: time)
            switch exit.state {
            case .verified: verified += 1
            case .stale: stale += 1
            case .failed: failed += 1
            case .missing: missing += 1
            }
            if exit.country == nil { unconfirmed += 1 }
            if let differs = exit.mismatch(node.name) {
                comparable += 1
                if differs { conflicts += 1 }
            }
        }
    }
}

extension RuntimeNodeSnapshotV2 {
    func verification(at sampledAt: UInt64) -> RoutingVerification {
        let observed = exit_observation.flatMap { $0.observed_unix_ms <= sampledAt ? $0.observed_unix_ms : nil }
        if let failed = exit_failed_unix_ms, failed <= sampledAt, failed >= (observed ?? 0) { return .failed }
        guard let observed else { return .missing }
        return sampledAt - observed >= 86_400_000 ? .stale : .verified
    }

    func routingMatches(_ needle: String, at time: UInt64) -> Bool {
        if needle.isEmpty || name.localizedCaseInsensitiveContains(needle) || protocolName.localizedCaseInsensitiveContains(needle)
            || InstrumentFormat.protocolLabel(protocolName).localizedCaseInsensitiveContains(needle) { return true }
        let code = needle.utf8.count == 2 ? needle.uppercased() : nil
        if let code, RoutingRegion.claim(name) == code { return true }
        guard let measured = NodeExitReading(self, at: time).country else { return false }
        return measured == code || RoutingRegion.label(measured).localizedCaseInsensitiveContains(needle)
    }
}

func routingSortedNodes(_ snapshot: RuntimeSnapshotV2, byRTT: Bool,
                        matching: (RuntimeNodeSnapshotV2) -> Bool) -> [RuntimeNodeSnapshotV2] {
    var nodes = snapshot.nodes.values.filter(matching)
    nodes.sort { lhs, rhs in
        if byRTT {
            switch (lhs.currentProbeRTT, rhs.currentProbeRTT) {
            case let (a?, b?) where a != b: return a < b
            case (_?, nil): return true
            case (nil, _?): return false
            default: break
            }
        }
        return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
    }
    return nodes
}

@MainActor
private struct RoutingFlag: View {
    let title: String
    var conflict = false
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        Text(title).font(InstrumentType.text(.caption).bold()).foregroundStyle(InstrumentPalette.onSignal)
            .padding(.vertical, 1).padding(.horizontal, 6)
            .background(InstrumentPalette(isDark: scheme == .dark).signal)
            .overlay(Rectangle().strokeBorder(InstrumentPalette.onSignal))
            .overlay(alignment: .leading) {
                if conflict { InstrumentPalette(isDark: scheme == .dark).series("orange").frame(width: 3).accessibilityHidden(true) }
            }
    }
}

@MainActor
struct RoutingExit: View {
    let node: RuntimeNodeSnapshotV2
    let sampledAt: UInt64
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let exit = NodeExitReading(node, at: sampledAt)
        let state = exit.state
        VStack(alignment: .leading, spacing: 4) {
            if let observation = exit.current {
                Text(verbatim: observation.exit_ip).font(.caption.monospaced()).privacySensitive()
                HStack(spacing: 5) {
                    palette.series(RoutingRegion.series(exit.country)).frame(width: 7, height: 7).accessibilityHidden(true)
                    Text(exit.country.map { RoutingRegion.label($0) } ?? "地区未确认")
                    if let asn = observation.asn { Text(verbatim: asn) }
                }.foregroundStyle(palette.inkSecondary)
                if exit.mismatch(node.name) == true { RoutingFlag(title: "出口不符", conflict: true) }
            } else if state == .stale, let past = node.exit_observation {
                Text("历史采样：\(routingDate(past.observed_unix_ms))").foregroundStyle(palette.inkSecondary)
            }
            if state == .failed {
                RoutingFlag(title: state.rawValue)
                if let failed = node.exit_failed_unix_ms { Text(routingDate(failed)).foregroundStyle(palette.inkSecondary) }
            } else if state != .verified {
                Text(state.rawValue).foregroundStyle(palette.inkSecondary).padding(3)
                    .overlay(Rectangle().strokeBorder(palette.inkSecondary, style: StrokeStyle(lineWidth: 1, dash: [3, 2])))
            }
        }.font(InstrumentType.text(.caption))
    }
}

// Move a trailing word to the next line before splitting a short place name.
// Names without a suitable break can wrap normally; the readout has no line cap.
@MainActor
struct RoutingNodeTitle: View {
    let name: String
    var lineLimit: Int? = nil

    var body: some View {
        ViewThatFits(in: .horizontal) {
            Text(verbatim: name).fixedSize()
            if let space = name.lastIndex(of: " "), space != name.startIndex, name.index(after: space) != name.endIndex {
                Text(verbatim: name.replacingCharacters(in: space...space, with: "\n")).fixedSize()
            }
            Text(verbatim: name).fixedSize(horizontal: false, vertical: true)
        }
        .lineLimit(lineLimit)
        .multilineTextAlignment(.leading)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityLabel(Text(verbatim: name))
    }
}

@MainActor
private struct RoutingCell: View {
    let node: RuntimeNodeSnapshotV2
    let sampledAt: UInt64
    let map: Bool
    let selected: Bool
    let narrow: Bool
    let select: () -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var hovered = false

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let exit = NodeExitReading(node, at: sampledAt)
        let state = exit.state
        let mismatch = exit.mismatch(node.name) == true
        let fault = map && mismatch
        let region = map ? exit.country : RoutingRegion.claim(node.name)
        let color = palette.series(RoutingRegion.series(region))
        let measured = exit.country.map { RoutingRegion.label($0) } ?? (state == .verified ? "地区未确认" : state.rawValue)
        let output = map ? measured : node.routingRTT
        return Button(action: select) {
            VStack(alignment: .leading, spacing: 4) {
                Spacer(minLength: 0)
                if fault {
                    Text("EXIT MISMATCH").font(InstrumentPalette.saira(narrow ? 18 : 22, weight: 900, width: 100))
                        .rotationEffect(.degrees(-5)).frame(maxWidth: .infinity).padding(.bottom, 8)
                }
                RoutingNodeTitle(name: node.name, lineLimit: 3)
                    .font(InstrumentType.fixed(narrow ? 12 : 13, weight: .bold))
                if !map {
                    Text("可用性：\(node.routingHealth.rawValue)").font(InstrumentType.text(.caption))
                        .foregroundStyle(palette.inkSecondary)
                }
                Text(output).font(map || node.currentProbeRTT == nil ? InstrumentType.fixed(map ? 13 : 18) : InstrumentPalette.saira(18, width: 112))
                    .monospacedDigit().frame(maxWidth: .infinity, alignment: .trailing).multilineTextAlignment(.trailing)
                    .accessibilityLabel(map ? "出口：\(output)" : "端到端 RTT：\(output)")
            }
            .padding(.horizontal, 8).padding(.top, 27).padding(.bottom, 8)
            .frame(maxWidth: .infinity, minHeight: map ? 112 : (narrow ? 108 : 116))
            .background(hovered ? palette.recessed : palette.plane)
            .overlay {
                if map ? region == nil : node.currentProbeRTT == nil || region == nil {
                    Canvas { context, size in
                        var lines = Path()
                        var x = -size.height
                        while x < size.width {
                            lines.move(to: CGPoint(x: x, y: size.height))
                            lines.addLine(to: CGPoint(x: x + size.height, y: 0))
                            x += 8
                        }
                        context.stroke(lines, with: .color(palette.inkSecondary.opacity(0.17)), lineWidth: 1)
                    }.clipped().accessibilityHidden(true)
                }
            }
            .overlay(alignment: .top) { color.frame(height: 6).accessibilityHidden(true) }
            .overlay(alignment: .topLeading) {
                if mismatch || node.routingTimeout || (!map && state == .failed) {
                    RoutingFlag(title: mismatch ? "出口不符" : node.routingTimeout ? "超时" : state.rawValue, conflict: mismatch).padding(.top, 6)
                }
            }
            .overlay {
                if selected {
                    Canvas { context, size in
                        var brackets = Path()
                        for x in [CGFloat.zero, size.width] {
                            for y in [CGFloat.zero, size.height] {
                                brackets.move(to: CGPoint(x: x == 0 ? 12 : x - 12, y: y))
                                brackets.addLine(to: CGPoint(x: x, y: y))
                                brackets.addLine(to: CGPoint(x: x, y: y == 0 ? 12 : y - 12))
                            }
                        }
                        context.stroke(brackets, with: .color(palette.inkPrimary), lineWidth: 2)
                    }.padding(-3).accessibilityHidden(true)
                } else if hovered { Rectangle().strokeBorder(palette.inkPrimary, lineWidth: 2) }
            }
            .foregroundStyle(palette.inkPrimary)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).onHover { hovered = $0 }
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityIdentifier("cell-" + node.name)
        .help(node.name)
    }
}

@MainActor
private struct RoutingNodeActions: View {
    let store: ClashNextStore
    let node: RuntimeNodeSnapshotV2
    let eligible: Bool
    @Binding var detail: RoutingNodeSelection?

    var body: some View {
        InstrumentActionRow {
            if eligible { RoutingProbeButton(store: store, short: true) }
            Button("详情") { detail = RoutingNodeSelection(name: node.name) }
                .buttonStyle(SignalPill(primary: false)).accessibilityLabel("\(node.name) 详情")
                .accessibilityIdentifier("node-detail-" + node.name)
        }
    }
}

@MainActor
private struct RoutingReadout: View {
    let store: ClashNextStore
    let snapshot: RuntimeSnapshotV2
    let node: RuntimeNodeSnapshotV2
    let eligible: Bool
    @Binding var detail: RoutingNodeSelection?
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 8) {
                RoutingNodeTitle(name: node.name)
                    .font(InstrumentType.fixed(20, weight: .bold))
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("node-readout-name")
                RoutingProtocol(node: node)
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("node-readout-protocol")
            }
            ZStack {
                Circle().inset(by: 4.44).stroke(palette.inkPrimary, style: StrokeStyle(lineWidth: 7.4, dash: [0.89, 3.97]))
                VStack(spacing: 3) {
                    Text("端到端").font(InstrumentType.text(.caption))
                    Text(node.routingRTT).font(node.currentProbeRTT == nil ? InstrumentType.fixed(24) : InstrumentPalette.saira(24, width: 112)).monospacedDigit()
                        .lineLimit(1).minimumScaleFactor(0.6).frame(maxWidth: 124)
                }
            }
            .frame(width: 148, height: 148).frame(maxWidth: .infinity)
            .accessibilityElement(children: .combine)
            VStack(spacing: 3) {
                if let source = store.routingSource { LabeledContent("配置", value: source).privacySensitive() }
                LabeledContent("可用性", value: node.routingHealthLabel)
                LabeledContent("握手 RTT") { Text(node.handshake_rtt_ms.map { "\($0) ms" } ?? "未采样").instrumentReading(.subheadline) }
                LabeledContent("端到端 RTT") { Text(node.routingRTT).instrumentReading(.subheadline) }
                LabeledContent("成功率 EWMA") { RoutingSuccess(node: node) }
                LabeledContent("掉线次数") { Text(node.routingDisconnects).instrumentReading(.subheadline) }
                LabeledContent("EWMA 延迟") { Text(node.ewma_rtt_ms.map { "\($0) ms" } ?? "未采样").instrumentReading(.subheadline) }
                LabeledContent("出口", value: node.verification(at: snapshot.sampled_unix_ms).rawValue)
            }.labeledContentStyle(RoutingValueStyle(palette: palette))
            RoutingExit(node: node, sampledAt: snapshot.sampled_unix_ms)
            if snapshot.capabilities?.path_probe == true, let path = node.path {
                RoutingPathView(path: path, exit: NodeExitReading(node, at: snapshot.sampled_unix_ms))
            } else { LabeledContent("网络路径", value: "未探测") }
            Text("所在策略组").font(InstrumentType.text(.headline))
            RoutingMembership(snapshot: snapshot, node: node)
            RoutingNodeActions(store: store, node: node, eligible: eligible, detail: $detail)
        }
        .padding(20).background(palette.plane)
    }
}

@MainActor
private struct RoutingValueStyle: LabeledContentStyle {
    let palette: InstrumentPalette
    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            configuration.label.foregroundStyle(palette.inkSecondary)
            Spacer(minLength: 0)
            configuration.content.multilineTextAlignment(.trailing)
        }
        .font(InstrumentType.text(.subheadline).monospacedDigit()).padding(8).background(palette.canvas)
    }
}

@MainActor
private struct RoutingMembership: View {
    let snapshot: RuntimeSnapshotV2
    let node: RuntimeNodeSnapshotV2

    var body: some View {
        let groups = snapshot.orderedGroups.filter { $0.all.contains(node.name) }
        if groups.isEmpty { Text("没有").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk()) }
        else {
            InstrumentActionRow {
                ForEach(groups) { group in RoutingSwatch(name: group.name).font(InstrumentType.text(.subheadline)) }
            }
        }
    }
}

extension ClashNextStore {
    var routingSource: String? {
        guard !isSystemTunnelConnected || selectionSourceMatches else { return nil }
        return currentProfile?.sourceName
    }
}

@MainActor
struct RoutingNodeDetail: View {
    let store: ClashNextStore
    let name: String
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 12) {
            ScrollView {
                if let snapshot = store.snapshot, let node = snapshot.nodes[name] {
                    let exit = NodeExitReading(node, at: snapshot.sampled_unix_ms)
                    let state = exit.state
                    VStack(alignment: .leading, spacing: 10) {
                        InstrumentEyebrow("NODE" + (store.routingSource.map { " / " + $0 } ?? ""), section: .nodes)
                        Text(verbatim: "[ \(name) ]").font(InstrumentType.text(.title).bold()).accessibilityAddTraits(.isHeader)
                            .accessibilityIdentifier("node-detail-title")
                        InstrumentActionRow {
                            RoutingProtocol(node: node)
                            if node.udp { InstrumentBadge(label: "支持 UDP", tone: .neutral, showDot: false) }
                            if let claim = RoutingRegion.claim(name) { Text("名称：\(RoutingRegion.label(claim))") }
                            if let code = exit.country { Text("实测：\(RoutingRegion.label(code))") }
                            if exit.mismatch(name) == true { RoutingFlag(title: "出口不符", conflict: true) }
                        }.font(InstrumentType.text(.caption))
                        InstrumentRule()
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 122))], alignment: .leading, spacing: 10) {
                            InstrumentFigure(label: "握手 RTT", value: node.handshake_rtt_ms.map { "\($0) ms" } ?? "未采样")
                            InstrumentFigure(label: "端到端 RTT", value: node.routingRTT)
                            VStack(alignment: .leading, spacing: 3) {
                                Text("成功率 EWMA").font(InstrumentType.text(.caption))
                                RoutingSuccess(node: node)
                            }
                            InstrumentFigure(label: "掉线次数", value: node.routingDisconnects)
                        }
                        LabeledContent("可用性", value: node.routingHealthLabel)
                        heading("01  主动测试")
                        MeasurementButton(store: store, node: node.name)
                        LabeledContent("上次成功探测", value: snapshot.routingProbeTime(for: name))
                        if let via = node.dialer_proxy { LabeledContent("经由", value: via) }
                        heading("02  连接统计")
                        LabeledContent("活跃连接") { Text(String(node.active_connections)).instrumentReading() }
                        LabeledContent("EWMA 延迟") { Text(node.ewma_rtt_ms.map { "\($0) ms" } ?? "未采样").instrumentReading() }
                        if node.hasConnectionSamples {
                            LabeledContent("成功 / 失败") { Text("\(node.success_count) / \(node.failure_count)").instrumentReading() }
                        } else { LabeledContent("成功 / 失败", value: "未采样") }
                        LabeledContent("上次采样", value: node.last_sample_unix_ms.map(routingDate) ?? "未采样")
                        heading("03  最近错误")
                        LabeledContent("类别", value: node.last_error ?? (node.routingHealth == .unsampled ? "未采样" : "没有"))
                        heading("04  出口核验")
                        LabeledContent("状态", value: state.rawValue)
                        if let observation = exit.current {
                            LabeledContent("核验时间", value: routingDate(observation.observed_unix_ms))
                            RoutingExit(node: node, sampledAt: snapshot.sampled_unix_ms)
                        } else if state == .stale, let past = node.exit_observation {
                            LabeledContent("历史采样", value: routingDate(past.observed_unix_ms))
                        } else if state == .failed, let failed = node.exit_failed_unix_ms {
                            LabeledContent("失败时间", value: routingDate(failed))
                        } else { Text("还没有实测出口，节点名中的地区不算实测结果。").font(InstrumentType.text(.caption)) }
                        heading("05  网络路径")
                        if snapshot.capabilities?.path_probe == true, let path = node.path {
                            RoutingPathView(path: path, exit: exit, expanded: true)
                        } else if snapshot.capabilities?.path_probe == true {
                            LabeledContent("路径", value: "未探测")
                        } else {
                            Text("当前连接未提供逐跳探测权限或能力。可在测试页使用路由追踪查看规则与出站链路，不能据此推断物理路径。")
                        }
                        Text("所在策略组").font(InstrumentType.text(.subheadline).bold())
                        RoutingMembership(snapshot: snapshot, node: node)
                        Text("成功率 EWMA 取自真实连接，近期样本权重更高。建连失败不等于掉线，测速也不计入成功率。")
                            .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                        if snapshot.routingProbeMembers.contains(node.name) { RoutingProbeButton(store: store) }
                    }
                    .padding(4).labeledContentStyle(RoutingValueStyle(palette: palette))
                } else { InstrumentEmpty(message: "当前连接中已没有这个节点。") }
            }
            Button("完成") { dismiss() }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
                .accessibilityIdentifier("node-detail-close")
        }
        .padding(20).background(palette.plane)
        #if os(macOS)
        .frame(minWidth: 460, idealWidth: 660, minHeight: 340, idealHeight: 660)
        #endif
    }

    private func heading(_ title: String) -> some View {
        Text(title).font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
            .frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 6)
            .overlay(alignment: .bottom) { InstrumentRule() }
    }
}

@MainActor
struct DesktopNodes: View {
    private enum Mode: String, CaseIterable {
        case list = "列表", grid = "方格", map = "出口地图"
        var symbol: WorkbenchSection {
            switch self { case .list: .rules; case .grid: .overview; case .map: .dns }
        }
    }

    private enum Filter: String, CaseIterable {
        case all = "全部", timeout = "超时", mismatch = "出口不符", unverified = "出口未确认"
        func includes(_ node: RuntimeNodeSnapshotV2, sampledAt: UInt64) -> Bool {
            switch self {
            case .all: true
            case .timeout: node.routingTimeout
            case .mismatch: NodeExitReading(node, at: sampledAt).mismatch(node.name) == true
            case .unverified: NodeExitReading(node, at: sampledAt).country == nil
            }
        }
    }

    let store: ClashNextStore
    @State private var mode = Mode.grid
    @State private var filter = Filter.all
    @State private var query = ""
    @State private var sortByRTT = false
    @State private var selected: String?
    @State private var detail: RoutingNodeSelection?
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        RoutingPage { viewport in
            if let snapshot = store.snapshot, !snapshot.nodes.isEmpty {
                inventory(snapshot, viewport: viewport)
            } else {
                InstrumentEmpty(message: "配置生效并启动代理后，这里会显示节点延迟、连接计数和观测出口。")
            }
        }
        .sheet(item: $detail) { RoutingNodeDetail(store: store, name: $0.name) }
    }

    @ViewBuilder
    private func inventory(_ snapshot: RuntimeSnapshotV2, viewport: RoutingViewport) -> some View {
        let all = snapshot.nodes.values
        let now = snapshot.sampled_unix_ms
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let nodes = routingSortedNodes(snapshot, byRTT: sortByRTT) { filter.includes($0, sampledAt: now) && $0.routingMatches(needle, at: now) }
        let eligible = snapshot.routingProbeMembers
        let exits = NodeExitCounts(all, at: now)
        let health = RoutingAvailability(all)
        Text("\(all.count) 个节点，\(health.summary)。上次成功探测 │ \(snapshot.routingProbeTime())")
            .font(InstrumentType.text(.subheadline).monospacedDigit()).foregroundStyle(InstrumentSecondaryInk())
        RoutingSearch(title: "搜索节点名、地区或协议", text: $query).accessibilityIdentifier("node-q")
        InstrumentActionRow {
            ForEach(Filter.allCases, id: \.self) { choice in
                let count: Int? = switch choice {
                case .all: all.count
                case .timeout: all.lazy.filter(\.routingTimeout).count
                case .mismatch: exits.mismatches
                case .unverified: exits.unconfirmed
                }
                Button("\(choice.rawValue)  \(count.map(String.init) ?? "—")") { filter = choice }
                    .buttonStyle(InstrumentButtonStyle(selected: filter == choice, horizontalPadding: 9))
                    .accessibilityAddTraits(filter == choice ? .isSelected : [])
            }
            Toggle("按探测延迟排序", isOn: $sortByRTT).toggleStyle(InstrumentToggleStyle())
            RoutingProbeButton(store: store)
        }
        InstrumentActionRow {
            ForEach(Mode.allCases, id: \.self) { choice in
                Button { mode = choice } label: {
                    VStack(spacing: 4) { choice.symbol.icon(20); Text(choice.rawValue).font(InstrumentType.text(.caption)) }
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .navigation, selected: choice == mode))
                .accessibilityAddTraits(choice == mode ? .isSelected : [])
            }
            Text("全部出口 │ 已核验 \(exits.verified)　已过期 \(exits.stale)　核验失败 \(exits.failed)　未核验 \(exits.missing)　地区可比 \(exits.comparable)")
                .font(InstrumentType.text(.caption).monospacedDigit()).foregroundStyle(InstrumentSecondaryInk())
        }
        if mode != .list {
            Text(mode == .map ? "顶条表示 24 小时内的实测地区，斜纹表示地区未确认。" : "顶条表示名称中的标称地区，不代表实测出口。")
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
        }
        if let first = nodes.first {
            if mode == .list {
                let compact = viewport.width < 720 || typeSize.isAccessibilitySize
                let actionWidth: CGFloat = viewport.width <= 1000 ? 122 : 254
                LazyVStack(spacing: 0) {
                    if !compact { RoutingColumns(actionWidth: actionWidth) }
                    ForEach(nodes) { node in
                        RoutingRow(name: node.name, node: node, sampledAt: now, compact: compact, actionWidth: actionWidth) {
                            RoutingNodeActions(store: store, node: node, eligible: eligible.contains(node.name), detail: $detail)
                        }
                    }
                }
            } else {
                let faults = mode == .map ? nodes.filter { Filter.mismatch.includes($0, sampledAt: now) } : []
                let selectedNode = nodes.first { $0.name == selected } ?? faults.first ?? first
                let narrow = viewport.width <= 1000
                let minimum: CGFloat = narrow ? 102 : 116
                RoutingPair(viewport: viewport, spacing: 20, secondWidth: max(280, viewport.width * 0.26), titles: ("节点列表", "节点读数")) {
                    LazyVStack(spacing: 12) {
                        if !faults.isEmpty {
                            cells(faults, selectedNode, now, narrow, minimum * 2 + 12)
                        }
                        cells(faults.isEmpty ? nodes : nodes.filter { !Filter.mismatch.includes($0, sampledAt: now) },
                              selectedNode, now, narrow, minimum)
                    }.padding(5)
                } second: {
                    RoutingReadout(store: store, snapshot: snapshot, node: selectedNode,
                                   eligible: eligible.contains(selectedNode.name), detail: $detail)
                }
            }
        } else { InstrumentEmpty(message: "没有符合条件的节点。") }
    }

    private func cells(_ nodes: [RuntimeNodeSnapshotV2], _ selection: RuntimeNodeSnapshotV2, _ now: UInt64,
                       _ narrow: Bool, _ minimum: CGFloat) -> some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: minimum), spacing: 12)], alignment: .leading, spacing: 12) {
            ForEach(nodes) { node in
                let cell = RoutingCell(node: node, sampledAt: now, map: mode == .map, selected: node.id == selection.id, narrow: narrow) {
                    selected = node.id
                }
                if narrow || mode == .map { cell }
                else { cell.aspectRatio(1, contentMode: .fit) }
            }
        }
    }
}
