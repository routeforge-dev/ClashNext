import SwiftUI

/// The calendar belongs to the snapshot, not the time the screen is opened.
struct DailyWindow {
    enum Hour { case sampled, missing, future }
    let label: String
    let lastHour: Int?
    private let covered: UInt32

    init(_ daily: DailyTraffic, through sampled: UInt64, zone: TimeZone = .current) {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        func clock(_ date: Date) -> (hour: Int, text: String)? {
            let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
            guard let year = parts.year, let month = parts.month, let day = parts.day,
                  let hour = parts.hour, let minute = parts.minute, let second = parts.second,
                  String(format: "%04d-%02d-%02d", year, month, day) == daily.date else { return nil }
            return (hour, String(format: "%02d:%02d:%02d", hour, minute, second))
        }
        let start = Date(timeIntervalSince1970: Double(daily.from_unix_ms) / 1000)
        let end = Date(timeIntervalSince1970: Double(sampled) / 1000)
        let first = clock(start)
        let last = sampled >= daily.from_unix_ms ? clock(end) : nil
        lastHour = last?.hour
        let notice = daily.persisted == false ? " │ 最新统计未保存" : ""
        label = "\(daily.date)  \(first?.text ?? "未采样")–\(last?.text ?? "未采样")\(notice)"
        var mask = daily.observed_hours ?? 0
        if daily.observed_hours == nil, let first, let last {
            if zone.secondsFromGMT(for: start) == zone.secondsFromGMT(for: end) {
                for hour in first.hour..<(last.hour + 1) { mask |= 1 << hour }
            } else {
                // Walk real hour boundaries on clock-change days. A skipped
                // hour has no measurement and a repeated hour has one bucket.
                var instant = start
                while instant <= end {
                    mask |= 1 << calendar.component(.hour, from: instant)
                    guard let next = calendar.dateInterval(of: .hour, for: instant)?.end, next > instant else { break }
                    instant = next
                }
            }
        }
        covered = mask
    }

    func hour(_ index: Int, bytes: Double) -> Hour {
        if bytes > 0 || covered & (1 << index) != 0 { return .sampled }
        if let lastHour, index > lastHour { return .future }
        return .missing
    }
}

// Restoring history can insert older dates before the one being inspected.
// Keep the identity of the period, not its position or its old counters.
enum TrafficPeriod: Equatable {
    case hour(String, Int)
    case day(String)

    func index(in daily: DailyTraffic, window: DailyWindow, week: Bool) -> Int? {
        switch self {
        case .day(let date) where week:
            return daily.days.firstIndex { $0.date == date }
        case .hour(let date, let hour) where !week && date == daily.date:
            guard daily.hourly.indices.contains(hour),
                  window.hour(hour, bytes: daily.hourly[hour].bytes) == .sampled else { return nil }
            return hour
        default: return nil
        }
    }
}

// Compute an integral number of columns, including the gaps. Centering an
// individual bar in an even-width viewport used to leave two half labels.
struct TrafficAxis {
    let columns: Int
    let width: CGFloat
    let leading: Int

    init(available: CGFloat, minimum: CGFloat, week: Bool, count: Int, current: Int?) {
        let slots = min(week ? 7 : 24, max(1, Int((available + 4) / (minimum + 4))))
        columns = slots
        width = max(minimum, (available + 4) / CGFloat(slots) - 4)
        leading = max(0, min((current ?? 0) - slots / 2, count - slots))
    }
}

struct DailyBars: View {
    let daily: DailyTraffic
    let window: DailyWindow
    @Environment(\.colorScheme) private var scheme
    @State private var week = false
    @State private var selected: TrafficPeriod?
    @Environment(\.dynamicTypeSize) private var typeSize
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private var rows: [TrafficAmount] {
        week ? daily.days.map { TrafficAmount(uploaded: $0.uploaded, downloaded: $0.downloaded) } : daily.hourly
    }
    private func label(_ i: Int) -> String { week ? daily.days[i].date : String(format: "%02d 时", i) }

    private func summary(_ values: [TrafficAmount], peak: Double) -> String {
        if week {
            guard !values.isEmpty else { return "每天 │ 未采样" }
            let total = values.reduce(0) { $0 + $1.bytes }
            return "每天 │ 已记录 \(values.count) 天 │ 合计 \(DailyBreakdown.amount(total))"
        }
        if peak > 0, let index = values.firstIndex(where: { $0.bytes == peak }) {
            return "每小时 │ 最高 \(label(index)) \(DailyBreakdown.amount(peak))"
        }
        return values.indices.contains { window.hour($0, bytes: 0) == .sampled }
            ? "每小时 │ 统计时段内暂无流量" : "每小时 │ 未采样"
    }
    private func series(upload: Bool, bytes: UInt64) -> some View {
        HStack(spacing: 5) {
            palette.series(upload ? "steel" : "teal").frame(width: 10, height: 10).accessibilityHidden(true)
            Text(upload ? "上传" : "下载")
            Text(InstrumentFormat.bytes(bytes)).instrumentReading(.caption)
        }.font(InstrumentType.text(.caption)).foregroundStyle(palette.rateInk(upload: upload))
            .accessibilityElement(children: .combine)
    }
    var body: some View {
        let values = rows
        let peak = values.lazy.map(\.bytes).max() ?? 0
        let total = Double(daily.uploaded) + Double(daily.downloaded)
        let selection = selected?.index(in: daily, window: window, week: week)
        InstrumentPlane {
            HStack(alignment: .firstTextBaseline) {
                Text("今日流量").font(InstrumentType.text(.headline)).foregroundStyle(palette.ink(.traffic))
                Text(DailyBreakdown.amount(total)).instrumentReading(.title3, weight: 700)
            }.accessibilityElement(children: .combine)
            Text(verbatim: window.label).font(InstrumentType.text(.caption).monospacedDigit())
                .foregroundStyle(palette.inkSecondary).accessibilityIdentifier("daily-window")
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 90))], spacing: 6) {
                ForEach(daily.days, id: \.date) { day in
                    let today = day.date == daily.date
                    VStack(alignment: .leading, spacing: 6) {
                        Text(day.date.suffix(5)).instrumentReading(.caption)
                        Text(DailyBreakdown.amount(Double(day.uploaded) + Double(day.downloaded))).instrumentReading(.body, weight: 700)
                    }.padding(8).frame(maxWidth: .infinity, alignment: .leading)
                        .foregroundStyle(today ? InstrumentPalette.commandInk : palette.inkPrimary)
                        .background(today ? palette.command : palette.canvas)
                        .overlay(alignment: .top) { (today ? palette.series("teal") : palette.hairline).frame(height: 3) }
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
                series(upload: true, bytes: daily.uploaded)
                series(upload: false, bytes: daily.downloaded)
            }
            #if os(iOS)
            PortableSegment(options: [false, true], current: week,
                            label: { $0 ? "近 7 天" : "今日" }, id: { $0 ? "近 7 天" : "今日" }) { week = $0 }
            #else
            HStack(spacing: 6) {
                ForEach([false, true], id: \.self) { range in
                    Button(range ? "近 7 天" : "今日") { week = range }
                        .buttonStyle(InstrumentButtonStyle(selected: week == range))
                        .accessibilityIdentifier(range ? "daily-week" : "daily-today")
                        .accessibilityAddTraits(week == range ? .isSelected : [])
                }
            }.accessibilityElement(children: .contain).accessibilityLabel("时间范围")
            #endif
            Text(summary(values, peak: peak)).font(InstrumentType.text(.headline))
                .accessibilityIdentifier("daily-chart-summary")
            if !week {
                Text("虚线框：未采样　短横：未到　实心底线：0 B")
                    .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
            }
            chart(values, peak: peak, selection: selection)
                .onChange(of: selection) { _, index in if index == nil { selected = nil } }
            if let i = selection {
                let up = InstrumentFormat.bytes(values[i].uploaded)
                let down = InstrumentFormat.bytes(values[i].downloaded)
                let total = DailyBreakdown.amount(values[i].bytes)
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: "\(label(i)) │ 合计 \(total)").instrumentReading(.callout, weight: 700)
                    InstrumentActionRow {
                        Text(verbatim: "上传 \(up)").foregroundStyle(palette.rateInk(upload: true))
                        Text(verbatim: "下载 \(down)").foregroundStyle(palette.rateInk(upload: false))
                    }.instrumentReading(.subheadline)
                }.accessibilityElement(children: .ignore)
                    .accessibilityLabel(Text(verbatim: "\(label(i))，合计 \(total)，上传 \(up)，下载 \(down)"))
                    .accessibilityAddTraits(.isStaticText).accessibilityIdentifier("daily-selection")
            }
        }
    }

    @ScaledMetric(relativeTo: .caption2) private var axisHeight: CGFloat = 22

    @ScaledMetric(relativeTo: .caption2) private var dayWidth: CGFloat = 54
    #if os(iOS)
    private let hourWidth = InstrumentLayout.minimumTarget
    #else
    private let hourWidth: CGFloat = 24
    #endif

    private func chart(_ values: [TrafficAmount], peak: Double, selection: Int?) -> some View {
        let current = week ? daily.days.firstIndex(where: { $0.date == daily.date }) : window.lastHour
        return GeometryReader { area in
            let minimum = week ? max(hourWidth, dayWidth) : max(hourWidth, axisHeight)
            let axis = TrafficAxis(available: area.size.width, minimum: minimum, week: week,
                                   count: values.count, current: selection ?? current)
            ScrollViewReader { scroll in
                ScrollView(.horizontal) {
                    HStack(alignment: .bottom, spacing: 4) {
                        ForEach(values.indices, id: \.self) { index in
                            bar(index, value: values[index], peak: peak, current: index == current, selectedBar: selection == index)
                                .frame(width: axis.width).id(index)
                        }
                    }.scrollTargetLayout()
                }
                .scrollTargetBehavior(.viewAligned(limitBehavior: .never))
                .scrollBounceBehavior(.basedOnSize, axes: .horizontal)
                .accessibilityIdentifier("daily-axis")
                .onChange(of: axis.width, initial: true) { _, _ in
                    if values.indices.contains(axis.leading) { scroll.scrollTo(axis.leading, anchor: .leading) }
                }
            }.id(week)
        }.frame(height: plotHeight + 8 + axisHeight)
    }

    private var plotHeight: CGFloat {
        #if os(iOS)
        // Reserve room for both detail lines above the fixed navigation bar.
        if typeSize >= .xxLarge { return 92 }
        #endif
        return 112
    }

    private func bar(_ index: Int, value: TrafficAmount, peak: Double, current: Bool, selectedBar: Bool) -> some View {
        let state = week ? DailyWindow.Hour.sampled : window.hour(index, bytes: value.bytes)
        let reading = state == .sampled ? DailyBreakdown.amount(value.bytes) : (state == .future ? "未到" : "未采样")
        return Button {
            selected = week ? .day(daily.days[index].date) : .hour(daily.date, index)
        } label: {
            VStack(spacing: 4) {
                ZStack(alignment: .bottom) {
                    if state == .missing {
                        Rectangle().strokeBorder(palette.inkSecondary, style: StrokeStyle(lineWidth: 1, dash: [3, 3]))
                    } else if state == .future {
                        VStack(spacing: 0) { Spacer(); palette.inkSecondary.frame(height: 1) }
                    } else {
                        palette.recessed
                        if value.bytes > 0 {
                            let height = max(2, (plotHeight - 4) * CGFloat(value.bytes / peak))
                            let up = value.uploaded == 0 ? 0 : value.downloaded == 0 ? height :
                                min(height - 1, max(1, height * CGFloat(Double(value.uploaded) / value.bytes)))
                            VStack(spacing: 0) {
                                palette.series("steel").frame(height: up)
                                palette.series("teal").frame(height: height - up)
                            }.padding(.bottom, 2)
                        } else { palette.inkSecondary.frame(height: 3).padding(.bottom, 2) }
                    }
                }
                .frame(height: plotHeight)
                .overlay { if selectedBar { Rectangle().strokeBorder(palette.inkPrimary, lineWidth: 2) } }
                Text(week ? String(daily.days[index].date.suffix(5)) : String(format: "%02d", index))
                    .instrumentReading(.caption2, weight: current ? 800 : 600).lineLimit(1).minimumScaleFactor(0.7)
                    .frame(maxWidth: .infinity, minHeight: axisHeight)
                    .foregroundStyle(current ? InstrumentPalette.onSignal : palette.inkPrimary)
                    .background(current ? palette.signal : Color.clear)
            }.frame(minWidth: hourWidth, maxWidth: .infinity).contentShape(Rectangle())
        }.buttonStyle(.plain).disabled(state != .sampled)
            .accessibilityLabel(label(index)).accessibilityValue(reading)
            .accessibilityIdentifier("daily-\(week ? "day" : "hour")-\(index)")
            .accessibilityAddTraits(selectedBar ? .isSelected : [])
            .help(label(index) + " │ " + reading)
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
        let keys = [("fake_ip", "Fake-IP", "magenta"), ("cache", "缓存", "teal"), ("upstream", "上游", "sand"),
                    ("local", "本地记录", "steel"), ("blocked", "规则拦截", "slate"), ("failed", "失败", "orange")]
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
