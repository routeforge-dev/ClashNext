import SwiftUI

private extension TrafficRoute {
    var policyLabel: String {
        guard let policy, !policy.isEmpty else { return "其他" }
        return policy
    }
}

// app.js ringSpec: sum measured daily buckets, never reassign bytes when a
// node changes its exit or a connection disappears from the live table.
struct DailyBreakdown {
    struct Slice: Identifiable {
        let id: String
        let bytes: Double
        let share: Double
        let start: Double
        var percent: String { String(format: "%.1f%%", share * 100) }
        var amount: String { DailyBreakdown.amount(bytes) }
    }
    let exits: [Slice]
    let policies: [Slice]
    let nodes: [Slice]
    let verified: Int
    let sampled: Bool
    let total: Double
    let tcp: Int
    let udp: Int
    static let unknown = "出口未确认"

    static func amount(_ bytes: Double) -> String {
        if bytes >= Double(UInt64.max) { return String(format: "%.2f EB", bytes / 1e18) }
        return InstrumentFormat.bytes(UInt64(bytes))
    }

    init(_ snapshot: RuntimeSnapshotV2?) {
        var regions = [String: Double](), routes = [String: Double](), usage = [String: Double]()
        var sum = 0.0, tcpCount = 0, udpCount = 0
        for c in snapshot?.connections ?? [] {
            switch c.network.lowercased() {
            case "tcp": tcpCount += 1
            case "udp": udpCount += 1
            default: break
            }
        }
        for bucket in snapshot?.traffic.daily?.routes ?? [] {
            let bytes = Double(bucket.uploaded) + Double(bucket.downloaded)
            guard bytes > 0 else { continue }
            let node = bucket.node ?? "其他"
            let region = bucket.country_code?.uppercased() ?? Self.unknown
            regions[region, default: 0] += bytes
            routes[bucket.policyLabel, default: 0] += bytes
            usage[node, default: 0] += bytes
            sum += bytes
        }
        func slices(_ values: [String: Double]) -> [Slice] {
            var start = 0.0
            return values.sorted { $0.value == $1.value ? $0.key < $1.key : $0.value > $1.value }.map { key, amount in
                let share = amount / sum
                defer { start += share }
                return Slice(id: key, bytes: amount, share: share, start: start)
            }
        }
        exits = slices(regions); policies = slices(routes); nodes = slices(usage)
        verified = snapshot.map { snap in snap.nodes.values.lazy.filter { $0.verification(at: snap.sampled_unix_ms) == .verified }.count } ?? 0
        total = sum; tcp = tcpCount; udp = udpCount
        sampled = snapshot?.traffic.daily != nil
    }

    enum ExitReading: Equatable {
        case notSampled, noTraffic, unverified, regions(Int)
    }

    var exitReading: ExitReading {
        guard sampled else { return .notSampled }
        guard total > 0 else { return .noTraffic }
        let count = exits.lazy.filter { $0.id != Self.unknown }.count
        return count == 0 ? .unverified : .regions(count)
    }

    static func color(_ key: String, region: Bool) -> String {
        if region { return RoutingRegion.series(key) }
        return RoutingSwatch.policy(key)
    }
}

private struct DialArc: Shape {
    let radius: CGFloat
    let start: Double
    let end: Double
    func path(in rect: CGRect) -> Path {
        var p = Path()
        guard end > start else { return p }
        p.addArc(center: CGPoint(x: rect.midX, y: rect.midY), radius: rect.width * radius,
                 startAngle: .degrees(start - 90), endAngle: .degrees(end - 90), clockwise: false)
        return p
    }
}

struct DesktopExitRing: View {
    let metrics: DailyBreakdown
    let nodeCount: Int
    @Binding var highlighted: String?
    @Environment(\.colorScheme) private var scheme
    @FocusState private var focus: String?
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private var selected: DailyBreakdown.Slice? { metrics.exits.first { $0.id == (focus ?? highlighted) } }

    var body: some View {
        GeometryReader { frame in
            let scale = frame.size.width / 200
            ZStack {
                grid(scale)
                ForEach(metrics.exits) { slice in
                    segment(slice, scale: scale)
                }
                center(scale).frame(width: 115 * scale).minimumScaleFactor(0.55).lineLimit(1)
            }
        }.aspectRatio(1, contentMode: .fit).accessibilityElement(children: .contain)
            .accessibilityLabel("今日流量按实测出口地区，按上传与下载字节之和统计")
    }

    // drawRing: 200-unit viewBox, R=76; desk-v4 overrides the 6-unit track to 15.
    private func grid(_ scale: CGFloat) -> some View {
        Canvas { ctx, _ in
            ctx.scaleBy(x: scale, y: scale)
            func circle(_ r: CGFloat) -> Path { Path(ellipseIn: CGRect(x: 100 - r, y: 100 - r, width: r * 2, height: r * 2)) }
            ctx.stroke(circle(94), with: .color(palette.inkPrimary.opacity(0.48)), style: StrokeStyle(lineWidth: 4, dash: [0.4, 3.29]))
            ctx.stroke(circle(76), with: .color(palette.hairline),
                       style: StrokeStyle(lineWidth: 15, dash: metrics.total > 0 ? [] : [3, 5]))
            for r: CGFloat in [88, 64] { ctx.stroke(circle(r), with: .color(palette.inkSecondary), lineWidth: 0.5) }
            ctx.translateBy(x: 100, y: 100)
            for tick in 0..<40 {
                let major = tick % 10 == 0
                if major || tick % 4 == 0 {
                    var p = Path(); p.move(to: CGPoint(x: 0, y: -88)); p.addLine(to: CGPoint(x: 0, y: major ? -96 : -92))
                    ctx.stroke(p, with: .color(major ? palette.inkPrimary : palette.inkSecondary), lineWidth: major ? 1.5 : 1)
                }
                ctx.rotate(by: .degrees(9))
            }
        }.accessibilityHidden(true)
    }

    @ViewBuilder private func segment(_ slice: DailyBreakdown.Slice, scale: CGFloat) -> some View {
        let a = 360 * slice.start + 1.1, b = 360 * (slice.start + slice.share) - 1.1
        if b > a {
            let arc = DialArc(radius: 0.38, start: a, end: b).stroke(style: StrokeStyle(lineWidth: 15 * scale))
            arc.fill(palette.series(DailyBreakdown.color(slice.id, region: true)))
                .overlay {
                    if slice.id == DailyBreakdown.unknown {
                        Canvas { ctx, size in
                            var p = Path()
                            for x in stride(from: -size.width, to: size.width, by: 5 * scale) {
                                p.move(to: CGPoint(x: x, y: size.height)); p.addLine(to: CGPoint(x: x + size.width * 0.727, y: 0))
                            }
                            ctx.stroke(p, with: .color(palette.canvas), lineWidth: scale)
                        }.clipShape(arc)
                    }
                    if selected?.id == slice.id {
                        DialArc(radius: 0.34, start: a, end: b).stroke(palette.inkPrimary, lineWidth: 2 * scale)
                    }
                }
                .opacity(selected == nil || selected?.id == slice.id ? 1 : 0.25)
                .contentShape(arc).focusable().focused($focus, equals: slice.id)
                .onHover { inside in
                    if inside { highlighted = slice.id } else if highlighted == slice.id { highlighted = nil }
                }
                .onTapGesture { highlighted = highlighted == slice.id ? nil : slice.id }
                .accessibilityElement().accessibilityLabel("\(slice.id)，\(slice.amount)，占 \(slice.percent)")
        }
    }

    private func center(_ scale: CGFloat) -> some View {
        VStack(spacing: 4 * scale) {
            Text(selected.map { RoutingRegion.label($0.id) } ?? "实测出口").font(InstrumentType.fixed(11 * scale, weight: .bold))
                .foregroundStyle(palette.ink(.advanced))
            if let selected {
                Text(selected.amount).font(InstrumentPalette.saira(22 * scale, weight: 800, width: 112))
                (Text("占 ").font(InstrumentType.fixed(10 * scale))
                    + Text(selected.percent).font(InstrumentPalette.saira(10 * scale, width: 112).monospacedDigit()))
            } else {
                Group {
                    switch metrics.exitReading {
                    case .notSampled: Text("未采样")
                    case .noTraffic: Text("今日暂无流量")
                    case .unverified: Text(DailyBreakdown.unknown)
                    case .regions(let count):
                        HStack(alignment: .firstTextBaseline, spacing: 3 * scale) {
                            Text(String(count)).font(InstrumentPalette.saira(30 * scale, weight: 800, width: 112))
                            Text("个地区")
                        }
                    }
                }.font(InstrumentType.fixed(11 * scale, weight: .bold))
                if metrics.sampled {
                    Text(nodeCount == 0 ? "未配置节点" : "已核验 \(metrics.verified) / \(nodeCount)")
                        .font(InstrumentType.fixed(10 * scale))
                }
            }
        }.accessibilityElement(children: .combine)
    }
}

struct DesktopTraffic: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        let metrics = DailyBreakdown(store.snapshot)
        if let snapshot = store.snapshot, let daily = snapshot.traffic.daily {
            DailyBars(daily: daily, window: DailyWindow(daily, through: snapshot.sampled_unix_ms))
            .onChange(of: metrics.policies.count, initial: true) { _, count in
                #if DEBUG && os(macOS)
                if count >= 7 && ProcessInfo.processInfo.environment["CN_LOOPBACK_PROFILE"] != nil {
                    FileHandle.standardOutput.write(Data("CN_POLICY_SERIES \(count)\n".utf8))
                }
                #endif
            }
            RoutingPage { viewport in
                RoutingPair(viewport: viewport, titles: ("按策略", "按出口")) {
                    InstrumentPlane {
                        DesktopPolicyDistribution(metrics: metrics) { store.selectedSection = .policies }
                    }
                } second: {
                    InstrumentPlane {
                        Text("按出口 │ 来自策略").font(InstrumentType.text(.headline))
                            .foregroundStyle(InstrumentPalette(isDark: scheme == .dark).ink(.advanced))
                        ForEach(Array(daily.routes.enumerated()), id: \.offset) { _, route in
                            InstrumentRule()
                            HStack {
                                Rectangle().fill(InstrumentPalette(isDark: scheme == .dark).series(RoutingRegion.series(route.country_code))).frame(width: 10, height: 10)
                                VStack(alignment: .leading) {
                                    Text(route.node ?? "其他").bold()
                                    Text(route.country_code.map { RoutingRegion.label($0) } ?? "出口未确认").font(InstrumentType.text(.caption))
                                }
                                Spacer(); RoutingSwatch(name: route.policyLabel)
                                Text(DailyBreakdown.amount(Double(route.uploaded) + Double(route.downloaded))).instrumentReading()
                            }
                        }
                    }
                }
            }
        } else { InstrumentEmpty(message: "等待今日流量采样。") }
    }
}

struct DesktopPolicyDistribution: View {
    let metrics: DailyBreakdown
    let open: () -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var highlight: String?
    @FocusState private var focused: String?
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    var body: some View {
        Text("按策略").font(InstrumentType.text(.headline)).foregroundStyle(palette.ink(.policies))
        Text("今日 │ 上传 + 下载，按字节统计，含已结束连接").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
        if metrics.policies.isEmpty {
            InstrumentEmpty(message: "今天产生流量后，这里会显示策略和节点占比。")
        } else {
            if metrics.policies.count <= 12 { dial }
            ForEach(metrics.policies) { slice in
                InstrumentRule()
                Button(action: open) {
                    HStack {
                        RoutingSwatch(name: slice.id); Spacer()
                        Text(slice.amount).instrumentReading(.body, weight: 700)
                        Text(slice.percent).instrumentReading()
                    }.padding(.vertical, 6).contentShape(Rectangle())
                }.buttonStyle(.plain).focused($focused, equals: slice.id)
                    .onHover { over in highlight = over ? slice.id : nil }
            }
            Text("按节点 │ 流量最多的 \(min(5, metrics.nodes.count)) 个").font(InstrumentType.text(.headline)).foregroundStyle(palette.ink(.nodes))
            ForEach(metrics.nodes.prefix(5)) { node in
                HStack {
                    Text(node.id).lineLimit(2).frame(maxWidth: .infinity, alignment: .leading)
                    ProgressView(value: node.share, total: metrics.nodes.first?.share ?? 1)
                        .tint(palette.series(node.id == "DIRECT" ? "sand" : RoutingRegion.series(RoutingRegion.claim(node.id))))
                    Text(node.amount).instrumentReading()
                }.accessibilityElement(children: .ignore).accessibilityLabel("\(node.id) \(node.amount)，占 \(node.percent)")
            }
        }
    }

    // drawDial uses equal outer plates and a separate proportional inner ring.
    private var dial: some View {
        let items = metrics.policies
        let step = 360.0 / Double(items.count)
        let current = items.first { $0.id == (focused ?? highlight) }
        return GeometryReader { box in
            let k = box.size.width / 600
            ZStack {
                Circle().stroke(palette.hairline).padding(4 * k)
                ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                    let mid = Double(index) * step
                    let a = mid - step / 2 + 1.6, b = mid + step / 2 - 1.6
                    let color = palette.series(DailyBreakdown.color(item.id, region: false))
                    DialArc(radius: 197 / 600, start: item.start * 360 + 0.8, end: (item.start + item.share) * 360 - 0.8).stroke(color, lineWidth: 9 * k)
                    let plate = DialArc(radius: 258 / 600, start: a, end: b).stroke(style: StrokeStyle(lineWidth: 60 * k))
                    plate.fill(current?.id == item.id ? palette.signal : palette.plane)
                        .overlay(plate.stroke(palette.inkPrimary, lineWidth: k))
                        .overlay(DialArc(radius: 233 / 600, start: a + 1, end: b - 1).stroke(color, lineWidth: 7 * k))
                        .contentShape(plate).onHover { inside in highlight = inside ? item.id : nil }.onTapGesture(perform: open)
                    Text(item.id).font(InstrumentType.fixed(18 * k, weight: .bold)).lineLimit(1).frame(width: 100 * k)
                        .foregroundStyle(current?.id == item.id ? InstrumentPalette.onSignal : palette.inkPrimary)
                        .offset(x: 258 * k * sin(mid * .pi / 180), y: -258 * k * cos(mid * .pi / 180)).allowsHitTesting(false)
                }
                VStack {
                    Text(current?.id ?? "今日流量").font(InstrumentType.text(.caption).bold()).padding(4).foregroundStyle(InstrumentPalette.onSignal).background(palette.signal, in: InstrumentCut())
                    Text(current?.amount ?? DailyBreakdown.amount(metrics.total)).font(InstrumentPalette.saira(36 * k, weight: 800))
                    Text(current?.percent ?? "\(items.count) 个策略").instrumentReading(.caption)
                }.frame(width: 260 * k).lineLimit(1).minimumScaleFactor(0.6)
            }
        }.aspectRatio(1, contentMode: .fit).frame(maxWidth: 320).frame(maxWidth: .infinity).accessibilityHidden(true)
    }
}
