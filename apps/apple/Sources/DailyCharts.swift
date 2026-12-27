import SwiftUI

struct DailyBars: View {
    let daily: DailyTraffic
    @Environment(\.colorScheme) private var scheme
    @State private var week = false
    @State private var selected: Int?
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private var rows: [TrafficAmount] {
        week ? daily.days.map { TrafficAmount(uploaded: $0.uploaded, downloaded: $0.downloaded) } : daily.hourly
    }
    private func label(_ i: Int) -> String { week ? daily.days[i].date : "\(i) 时" }
    private func series(_ color: String, _ title: String, _ bytes: UInt64) -> some View {
        HStack(spacing: 5) {
            palette.series(color).frame(width: 10, height: 10)
            Text(title)
            Text(InstrumentFormat.bytes(bytes)).instrumentReading(.caption)
        }.font(InstrumentType.text(.caption))
    }
    var body: some View {
        let values = rows
        let peak = values.map(\.bytes).max() ?? 0
        let current = Calendar.current.component(.hour, from: Date())
        let total = Double(daily.uploaded) + Double(daily.downloaded)
        InstrumentPlane {
            Text("今日流量 │ " + DailyBreakdown.amount(total)).instrumentReading(.title3, weight: 700)
            if daily.persisted == false { Text("未能保存流量历史，本次统计可能在重启后丢失。").font(InstrumentType.text(.footnote)) }
            Text("从 " + routingDate(daily.from_unix_ms) + " 起，按本地日期统计").font(InstrumentType.text(.caption))
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 90))], spacing: 6) {
                ForEach(daily.days, id: \.date) { day in
                    VStack {
                        Text(day.date.suffix(5)).instrumentReading(.caption)
                        Text(DailyBreakdown.amount(Double(day.uploaded) + Double(day.downloaded))).instrumentReading(.body, weight: 700)
                    }.padding(8).frame(maxWidth: .infinity).background(palette.canvas)
                        .overlay(alignment: .top) { (day.date == daily.date ? palette.series("teal") : palette.hairline).frame(height: 3) }
                }
            }
            if total > 0 {
                GeometryReader { area in
                    HStack(spacing: 0) {
                        palette.series("steel").frame(width: area.size.width * CGFloat(Double(daily.uploaded) / total))
                        palette.series("teal")
                    }
                }.frame(height: 12).accessibilityHidden(true)
            }
            InstrumentActionRow {
                series("steel", "上传", daily.uploaded); series("teal", "下载", daily.downloaded)
            }
            Picker("时间范围", selection: $week) { Text("今日").tag(false); Text("近 7 天").tag(true) }
                .pickerStyle(.segmented).onChange(of: week) { _, _ in selected = nil }
            Text(week ? "每天 │ 合计 " + DailyBreakdown.amount(values.reduce(0) { $0 + $1.bytes }) : "每小时 │ 虚线为未到的时段").font(InstrumentType.text(.headline))
            HStack(alignment: .bottom, spacing: 2) {
                ForEach(values.indices, id: \.self) { index in
                    let value = values[index]
                    let future = !week && index > current
                    Button { selected = index } label: {
                        VStack(spacing: 4) {
                            ZStack(alignment: .bottom) {
                                if future {
                                    Rectangle().strokeBorder(palette.inkSecondary, style: StrokeStyle(lineWidth: 1, dash: [3, 3]))
                                } else {
                                    palette.recessed
                                    if peak > 0 {
                                        VStack(spacing: 0) {
                                            palette.series("steel").frame(height: 112 * CGFloat(Double(value.uploaded) / peak))
                                            palette.series("teal").frame(height: 112 * CGFloat(Double(value.downloaded) / peak))
                                        }
                                    }
                                }
                            }.frame(height: 112).overlay { if selected == index { Rectangle().strokeBorder(palette.inkPrimary, lineWidth: 2) } }
                            Text(week ? String(daily.days[index].date.suffix(2)) : (index % 3 == 0 ? String(index) : " "))
                                .instrumentReading(.caption2).lineLimit(1).minimumScaleFactor(0.6)
                        }.frame(maxWidth: .infinity)
                    }.buttonStyle(.plain).disabled(future).accessibilityLabel(label(index))
                        .accessibilityValue(future ? "未到" : DailyBreakdown.amount(value.bytes))
                }
            }.onChange(of: daily.date) { _, _ in selected = nil }
            if let i = selected, values.indices.contains(i) {
                Text("\(label(i)) │ ↑ \(InstrumentFormat.bytes(values[i].uploaded)) ↓ \(InstrumentFormat.bytes(values[i].downloaded))").instrumentReading(.callout)
            }
        }
    }
}

struct DNSDistribution {
    struct Result: Identifiable {
        let id, label, color: String
        let count: UInt64
    }
    let matrix: [String: [String: UInt64]]
    let results: [Result]
    let total: UInt64
    init(_ matrix: [String: [String: UInt64]]) {
        self.matrix = matrix
        let keys = [("fake_ip", "Fake IP", "magenta"), ("cache", "缓存", "teal"), ("upstream", "上游", "sand"),
                    ("blocked", "规则拦截", "slate"), ("failed", "失败", "orange"), ("local", "本地记录", "steel")]
        results = keys.map { key, label, color in
            Result(id: key, label: label, color: color, count: matrix.values.reduce(0) { $0 + ($1[key] ?? 0) })
        }
        total = results.reduce(0) { $0 + $1.count }
    }
    func percent(_ count: UInt64) -> String {
        total == 0 ? "未采样" : String(format: "%.1f%%", 100 * Double(count) / Double(total))
    }
}

struct DNSResultLegend: View {
    let values: DNSDistribution
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        Text("今日 │ 分母 \(values.total) 次查询，每次只计最终结果").font(InstrumentType.text(.caption))
        ForEach(values.results) { item in
            HStack {
                InstrumentPalette(isDark: scheme == .dark).series(item.color).frame(width: 10, height: 10).accessibilityHidden(true)
                Text(item.label); Spacer()
                Text(item.count.formatted()).instrumentReading(.body, weight: 700)
                Text(values.percent(item.count)).instrumentReading()
            }.accessibilityElement(children: .combine)
        }
    }
}

struct DNSMatrix: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var scheme
    @State private var message = ""
    @State private var clearing = false
    @State private var selected: String?
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private let routes = [("proxy", "代理", "magenta"), ("direct", "直连", "sand"), ("tailnet", "Tailnet", "mint")]
    var body: some View {
        if let matrix = store.snapshot?.dns_today {
            let values = DNSDistribution(matrix)
            InstrumentPlane {
                Text("路由 × 结果").font(InstrumentType.text(.headline))
                Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 8) {
                    GridRow {
                        Text("结果")
                        ForEach(routes, id: \.0) { route in
                            VStack { Text(route.1); palette.series(route.2).frame(height: 3).accessibilityHidden(true) }
                        }
                    }
                    ForEach(values.results) { result in
                        GridRow {
                            HStack(spacing: 4) { palette.series(result.color).frame(width: 8, height: 8).accessibilityHidden(true); Text(result.label) }
                            ForEach(routes, id: \.0) { route in
                                let number = matrix[route.0]?[result.id]?.formatted() ?? "—"
                                Text(number).instrumentReading(.footnote).frame(maxWidth: .infinity, alignment: .trailing)
                                    .accessibilityLabel(route.1 + result.label + "：" + number)
                            }
                        }
                    }
                }.font(InstrumentType.text(.footnote).monospacedDigit())
                Text("— 表示该路由不适用，不等于零次。").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
            }
            InstrumentPlane {
                Text("结果分布").font(InstrumentType.text(.headline))
                if values.total > 0 { ring(values) }
                DNSResultLegend(values: values)
                InstrumentRule()
                LabeledContent("缓存条目") { Text(store.snapshot?.dns_cache_entries?.formatted() ?? "未采样").instrumentReading() }
                LabeledContent("缓存命中率 │ 命中 ÷ 全部查询") {
                    Text(values.percent(values.results.first { $0.id == "cache" }?.count ?? 0)).instrumentReading()
                }
                Button("清空上游应答缓存") {
                    clearing = true
                    Task {
                        let ok = await store.clearDNSCache()
                        message = ok ? "已清空。保留 Fake-IP 映射和当前连接。" : "清空未确认，请检查当前连接。"
                        clearing = false
                    }
                }.buttonStyle(SignalPill(primary: false)).disabled(clearing || !store.canQueryDNS || store.snapshot?.dns_cache_entries == nil)
                if !message.isEmpty { Text(message).font(InstrumentType.text(.footnote)) }
            }
        } else { InstrumentEmpty(message: "等待当前连接的 DNS 查询统计。") }
    }

    private func ring(_ values: DNSDistribution) -> some View {
        let total = Double(values.total)
        let item = values.results.first { $0.id == selected }
        return ZStack {
            Circle().stroke(palette.hairline).padding(12)
            Circle().stroke(palette.hairline).padding(36)
            ForEach(values.results.indices, id: \.self) { i in
                let segment = values.results[i]
                let start = Double(values.results.prefix(i).reduce(UInt64(0)) { $0 + $1.count }) / total
                let span = Double(segment.count) / total
                if span > 2.2 / 360 {
                    Circle().trim(from: start + 1.1 / 360, to: start + span - 1.1 / 360)
                        .stroke(palette.series(segment.color), lineWidth: selected == segment.id ? 10 : 6)
                        .rotationEffect(.degrees(-90)).padding(24)
                        .onHover { over in selected = over ? segment.id : nil }
                        .onTapGesture { selected = selected == segment.id ? nil : segment.id }
                }
            }
            VStack {
                Text(item?.label ?? "DNS 查询").font(InstrumentType.text(.caption).bold())
                Text((item?.count ?? values.total).formatted()).font(InstrumentPalette.saira(24, weight: 800, width: 112))
                Text(item.map { values.percent($0.count) } ?? "今日").instrumentReading(.caption)
            }.frame(width: 120).minimumScaleFactor(0.6).lineLimit(1)
        }.frame(width: 200, height: 200).frame(maxWidth: .infinity).accessibilityHidden(true)
    }
}
