import SwiftUI

@MainActor
struct RequestCapturePlane: View {
    let store: ClashNextStore
    @State private var confirmation: UUID?

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "RECENT REQUESTS", section: .connections, title: "最近请求")
            if store.changingCapture {
                Text("正在核对本次连接的观测状态…").foregroundStyle(InstrumentSecondaryInk())
            } else if let ticket = store.snapshot?.captureTicket, let enabled = store.snapshot?.captureEnabled {
                InstrumentActionRow {
                    InstrumentBadge(label: enabled ? "本次观测中" : "观测已关闭", tone: enabled ? .healthy : .neutral)
                    if enabled {
                        Button("停止并清空") {
                            Task { await store.setRequestCapture(false, ticket: ticket) }
                        }
                        .accessibilityIdentifier("request-capture-stop")
                    } else {
                        Button("开启请求观测…") { confirmation = ticket }
                            .accessibilityIdentifier("request-capture-start")
                    }
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(!store.canChangeCapture)
                if enabled {
                    RecentRequests(rows: store.snapshot?.requests ?? []).id(ticket)
                } else {
                    Text("默认关闭。确认后仅在本机内存保留最近 64 条匿名摘要，停止或重载配置时清空。")
                        .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                }
            } else {
                Text(store.isSystemTunnelConnected || store.isLocalRuntimeRunning
                     ? "暂时无法读取观测状态，请检查连接。" : "观测默认关闭。连接本地代理或系统隧道后可开启。")
                    .foregroundStyle(InstrumentSecondaryInk())
            }
            if let feedback = store.captureFeedback {
                Text(feedback).font(InstrumentType.text(.subheadline))
            }
        }
        .alert("仅为本次连接开启请求观测？", isPresented: Binding(
            get: { confirmation != nil }, set: { if !$0 { confirmation = nil } }
        ), presenting: confirmation) { ticket in
            Button("取消", role: .cancel) {}
            Button("仅本次开启") { Task { await store.setRequestCapture(true, ticket: ticket) } }
        } message: { _ in
            Text("仅在本机内存保留最近 64 条摘要：时间、连接号、协议、方法、状态、字节数、规则和匿名策略链。不记录网址、域名、请求头或正文。停止、重载配置或断开即清空。")
        }
    }
}

@MainActor
struct RecentRequests: View {
    let rows: [RequestSummaryV2]
    @State private var filter = RequestFilter()
    @State private var expanded: UInt64?
    @State private var showAll = false

    var body: some View {
        InstrumentActionRow {
            filterButton("全部协议", value: nil, selection: $filter.scheme)
            ForEach(RequestSummaryV2.Scheme.allCases, id: \.self) { value in
                filterButton(value.rawValue.uppercased(), value: value, selection: $filter.scheme)
            }
        }
        InstrumentActionRow {
            filterButton("全部状态", value: nil, selection: $filter.outcome)
            ForEach(RequestSummaryV2.Outcome.allCases, id: \.self) { value in
                filterButton(value.rawValue, value: value, selection: $filter.outcome)
            }
        }
        .onChange(of: filter) { _, _ in
            expanded = nil
            showAll = false
        }
        Text("HTTP 错误指状态码 ≥ 400。未观测仅表示未取得状态码，不代表失败；已知的传输错误见详情。")
            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
        let matches = filter.recent(rows)
        if matches.isEmpty {
            InstrumentEmpty(message: rows.isEmpty ? "等待本次连接的新请求。" : "没有符合筛选条件的请求。")
        } else {
            Text("匹配 \(matches.count) / \(rows.count) 条，最新在前")
                .font(InstrumentType.text(.caption).monospacedDigit()).foregroundStyle(InstrumentSecondaryInk())
            ForEach(matches.prefix(showAll ? matches.count : 8)) { row in
                InstrumentRule()
                DisclosureGroup(isExpanded: Binding(
                    get: { expanded == row.id }, set: { expanded = $0 ? row.id : nil }
                )) {
                    detail(row)
                } label: {
                    InstrumentActionRow {
                        Text(Date(timeIntervalSince1970: Double(row.unix_ms) / 1000), style: .time)
                            .instrumentReading(.caption).foregroundStyle(InstrumentSecondaryInk())
                        Text(row.scheme.rawValue.uppercased() + (row.method.map { " " + $0 } ?? ""))
                            .instrumentReading(.subheadline, weight: 700)
                        InstrumentBadge(label: row.statusLabel, tone: row.outcome == .error ? .blocked : .neutral,
                                        showDot: row.outcome == .error)
                    }
                }
            }
            if matches.count > 8 {
                Button(showAll ? "收起至最近 8 条" : "显示全部匹配请求") {
                    expanded = nil
                    showAll.toggle()
                }
                .buttonStyle(InstrumentButtonStyle())
            }
        }
    }

    private func filterButton<Value: Equatable>(_ title: String, value: Value?, selection: Binding<Value?>) -> some View {
        let selected = selection.wrappedValue == value
        return Button(title) { selection.wrappedValue = value }
            .buttonStyle(InstrumentButtonStyle(selected: selected, horizontalPadding: 8))
            .accessibilityAddTraits(selected ? .isSelected : [])
            .accessibilityIdentifier("request-filter-" + title)
    }

    private func detail(_ row: RequestSummaryV2) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            LabeledContent("连接号") { Text("#\(row.connection_id)").instrumentReading(.subheadline) }
            LabeledContent("响应状态", value: row.statusLabel)
            if let reason = row.failureReason {
                LabeledContent("失败原因", value: reason)
            }
            LabeledContent("连接上传") { Text("\(row.upload) 字节").instrumentReading(.subheadline) }
            LabeledContent("连接下载") { Text("\(row.download) 字节").instrumentReading(.subheadline) }
            LabeledContent("命中规则") {
                if let rule = row.rule { Text(verbatim: rule).font(.subheadline.monospaced()) } else { Text("未观测") }
            }
            Text("策略链（出口在前）").foregroundStyle(InstrumentSecondaryInk())
            Text(row.chains.isEmpty ? "未观测" : row.chains.joined(separator: " → "))
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(InstrumentType.text(.subheadline).monospacedDigit())
        .padding(.vertical, 6)
    }
}
