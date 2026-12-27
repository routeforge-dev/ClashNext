import SwiftUI

// Client Contract v3 PathSummary. The kernel merges adjacent ASNs, distinguishes
// silent tails from isolated gaps and owns the provenance of line labels.
struct RoutingPath: Codable, Sendable, Equatable {
    struct Segment: Codable, Sendable, Equatable {
        let asn: UInt32
        let name: String?
        let `class`: String
        let hops: Int
        let first_ttl: Int
    }
    struct Hop: Codable, Sendable, Equatable {
        let ttl: Int
        let addr: String?
        let asn: UInt32?
        let name: String?
        let `class`: String
        let rtt_ms: Double?
    }
    struct Verdict: Codable, Sendable, Equatable {
        let kind: String
        let label: String?
    }

    let hops: Int
    let segments: [Segment]
    let details: [Hop]
    let silent_tail_from: Int?
    let verdict: Verdict
    let note: String

    var summary: String {
        let route = segments.map { "AS\($0.asn)" }.joined(separator: " › ")
        let line: String
        switch verdict.kind {
        case "subscription": line = "订阅标注 " + (verdict.label ?? "")
        case "optimized": line = "优化线路 " + (verdict.label ?? "")
        case "ordinary": line = "普通线路 " + (verdict.label ?? "")
        default: line = "线路未确认"
        }
        return ["\(hops) 跳", route, line].filter { !$0.isEmpty }.joined(separator: " │ ")
    }
}

@MainActor
struct RoutingPathView: View {
    let path: RoutingPath
    let exit: NodeExitReading
    var expanded = false
    @Environment(\.colorScheme) private var scheme
    @State private var width: CGFloat = 0

    private func network(_ kind: String) -> (String, String) {
        switch kind {
        case "metro": ("城域网", "sand")
        case "backbone": ("骨干网", "steel")
        case "premium": ("精品网", "teal")
        case "international": ("国际", "violet")
        default: ("未确认", "slate")
        }
    }

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 8) {
            Text(path.summary).font(InstrumentType.text(.subheadline).bold()).monospacedDigit()
            if let ttl = path.silent_tail_from {
                Text("第 \(ttl) 跳起无响应，不代表节点故障。").font(InstrumentType.text(.caption).bold())
            }
            if path.hops > 0, !path.segments.isEmpty {
                // Keep the TTL scale independent of how the text wraps. Silent
                // and unmapped hops occupy the gaps between known ASes.
                GeometryReader { proxy in
                    let unit = proxy.size.width / CGFloat(path.hops)
                    ZStack(alignment: .leading) {
                        palette.recessed
                        ForEach(path.segments, id: \.first_ttl) { segment in
                            palette.series(network(segment.class).1)
                                .frame(width: max(0, unit * CGFloat(segment.hops) - 1))
                                .offset(x: unit * CGFloat(segment.first_ttl - 1))
                        }
                    }
                }
                .frame(height: 8).clipped().accessibilityHidden(true)
            }
            let perRow = max(1, Int(width / 96))
            ForEach(0..<((path.segments.count + perRow - 1) / perRow), id: \.self) { row in
                let start = row * perRow
                let segments = path.segments[start..<min(path.segments.count, start + perRow)]
                HStack(alignment: .top, spacing: 3) {
                    ForEach(segments, id: \.first_ttl) { segment in
                        let kind = network(segment.class)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 4) {
                                palette.series(kind.1).frame(width: 7, height: 7).accessibilityHidden(true)
                                Text("AS" + String(segment.asn)).font(InstrumentPalette.saira(12, width: 112))
                            }
                            if let name = segment.name { Text(verbatim: name) }
                            Text("\(segment.hops) 跳 │ \(kind.0)")
                        }
                        .font(InstrumentType.text(.caption)).padding(.horizontal, 6).padding(.vertical, 8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(palette.canvas)
                    }
                }
            }
            HStack(alignment: .top, spacing: 3) {
                VStack(alignment: .leading) {
                    Text("加密隧道").bold()
                    Text("看不到中间跳")
                }
                .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                .background {
                    Canvas { context, size in
                        var lines = Path()
                        for x in stride(from: -size.height, through: size.width, by: 9.2) {
                            lines.move(to: CGPoint(x: x, y: size.height))
                            lines.addLine(to: CGPoint(x: x + size.height, y: 0))
                        }
                        context.stroke(lines, with: .color(palette.inkPrimary.opacity(0.18)), lineWidth: 1.5)
                    }.clipped()
                }
                VStack(alignment: .leading) {
                    Text(exit.country.map { "出口 │ " + RoutingRegion.label($0) } ?? "出口 │ 地区未确认").bold()
                    Text(exit.current?.asn ?? exit.current?.exit_ip ?? exit.state.rawValue)
                        .font(exit.current == nil ? InstrumentType.text(.caption) : .caption.monospaced()).privacySensitive()
                }
                .padding(8).frame(maxWidth: .infinity, alignment: .leading).background(palette.canvas)
                .overlay(alignment: .top) {
                    palette.series(RoutingRegion.series(exit.country)).frame(height: 4).accessibilityHidden(true)
                }
            }.font(InstrumentType.text(.caption))
            if expanded {
                Text("逐跳").font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
                hopDetails
            } else {
                DisclosureGroup("查看逐跳路径") { hopDetails }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }

    private var hopDetails: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(path.note).foregroundStyle(InstrumentPalette(isDark: scheme == .dark).inkSecondary)
            if width >= 480 {
                Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 6) {
                    GridRow { Text("跳"); Text("地址"); Text("ASN"); Text("网络"); Text("类型"); Text("RTT") }.fontWeight(.bold)
                    ForEach(path.details, id: \.ttl) { hop in
                        GridRow {
                            Text(String(hop.ttl)).instrumentReading(.caption)
                            Text(hop.addr ?? "* * *").font(.caption.monospaced()).privacySensitive()
                            Text(hop.asn.map { "AS\($0)" } ?? "—").instrumentReading(.caption)
                            Text(hop.name ?? "—")
                            Text(hop.addr == nil ? "无响应" : network(hop.class).0)
                            Text(latency(hop)).instrumentReading(.caption)
                        }
                    }
                }
            } else {
                ForEach(path.details, id: \.ttl) { hop in
                    VStack(alignment: .leading, spacing: 4) {
                        (Text("\(hop.ttl) │ ") + Text(verbatim: hop.addr ?? "* * *").font(.caption.monospaced())
                            + Text(" │ \(latency(hop))")).instrumentReading(.caption).privacySensitive()
                        Text("\(hop.asn.map { "AS\($0)" } ?? "—") │ \(hop.name ?? "—") │ \(hop.addr == nil ? "无响应" : network(hop.class).0)")
                    }
                    InstrumentRule()
                }
            }
        }.font(InstrumentType.text(.caption).monospacedDigit())
    }

    private func latency(_ hop: RoutingPath.Hop) -> String {
        hop.rtt_ms.map { $0.formatted(.number.precision(.fractionLength(0...1))) + " ms" } ?? "—"
    }
}
