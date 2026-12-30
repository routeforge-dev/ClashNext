#if os(iOS)
import SwiftUI

private enum PortableRoute: String, CaseIterable {
    case all = "全部", proxy = "代理", direct = "直连", reject = "拦截"

    // Snapshot chains run from the outbound back to the policy. Do not resolve
    // them using the current selection; an existing connection keeps its route.
    static func classify(_ connection: ConnectionSnapshotV2) -> Self? {
        if connection.routingRejected { return .reject }
        return switch connection.chains.first {
        case "DIRECT": .direct
        case nil: nil
        default: .proxy
        }
    }
}

private extension ConnectionSnapshotV2 {
    var portableReason: String? {
        switch fallback_reason {
        case "candidate_failed": "选中节点失败，已回退"
        case "selection_changed": "之后改过选择"
        default: nil
        }
    }
}

struct PortableRequests: View {
    @Bindable var store: ClashNextStore
    @Binding var ruleIndex: Int?
    @Environment(\.colorScheme) private var scheme
    @State private var route = PortableRoute.all
    @State private var detail: (id: UInt64, start: UInt64)?
    @FocusState private var searching: Bool
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }

    var body: some View {
        let matches = scopedConnections
        let counts = matches.reduce(into: [PortableRoute: Int]()) { result, item in
            if let kind = PortableRoute.classify(item) { result[kind, default: 0] += 1 }
        }
        let rows = route == .all ? matches : matches.filter { PortableRoute.classify($0) == route }
        if let ruleIndex {
            Button { self.ruleIndex = nil } label: {
                Label("规则 No.\(ruleIndex + 1) │ 当前活动连接", systemImage: "xmark")
            }.buttonStyle(InstrumentButtonStyle(selected: true))
                .accessibilityLabel("移除规则筛选 No.\(ruleIndex + 1)")
                .accessibilityIdentifier("request-clear-rule")
        }
        HStack(spacing: 10) {
            Text("//").font(InstrumentPalette.saira(15, weight: 800)).foregroundStyle(palette.inkSecondary)
            TextField("搜索主机、IP、端口、规则或节点", text: $store.connectionSearch)
                .focused($searching).autocorrectionDisabled().textInputAutocapitalization(.never)
                .submitLabel(.search).onSubmit { searching = false }.accessibilityLabel("搜索请求")
            if !store.connectionSearch.isEmpty {
                Button { store.connectionSearch = "" } label: { Image(systemName: "xmark").frame(width: 44, height: 44) }
                    .buttonStyle(PortablePress()).accessibilityLabel("清除搜索")
            }
        }
        .padding(.leading, 12).frame(minHeight: 44).background(palette.plane)
        .overlay(Rectangle().strokeBorder(searching ? palette.inkPrimary : palette.hairline).allowsHitTesting(false))
        .onChange(of: ruleIndex, initial: true) { _, index in if index != nil { route = .all } }
        .onChange(of: store.sessionRevision) { _, _ in detail = nil }
        .onChange(of: store.snapshot?.captureTicket) { _, _ in detail = nil }
        InstrumentActionRow {
            ForEach(PortableRoute.allCases, id: \.self) { value in
                let selected = route == value
                let count = value == .all ? matches.count : counts[value, default: 0]
                Button { route = value } label: {
                    Text(store.snapshot == nil ? value.rawValue : "\(value.rawValue) \(count)")
                        .font(InstrumentType.text(.footnote).weight(selected ? .bold : .medium)).monospacedDigit()
                        .foregroundStyle(selected ? InstrumentPalette.onSignal : palette.inkPrimary)
                        .padding(.horizontal, 8).frame(minHeight: 32)
                        .background {
                            if selected { PortablePlate(shape: InstrumentCut()) }
                            else { InstrumentCut().fill(palette.recessed) }
                        }.frame(minHeight: 44)
                }.buttonStyle(PortablePress()).accessibilityAddTraits(selected ? .isSelected : [])
            }
        }.accessibilityElement(children: .contain).accessibilityLabel("按去向筛选")
        HStack {
            Text("实时连接").font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
            Spacer()
            Menu {
                ForEach(ConnectionSortOrder.allCases) { option in
                    Button {
                        store.connectionSort = option
                    } label: {
                        if store.connectionSort == option { Label(sortLabel(option), systemImage: "checkmark") }
                        else { Text(sortLabel(option)) }
                    }
                }
            } label: {
                Label(sortLabel(store.connectionSort), systemImage: "arrow.up.arrow.down").font(InstrumentType.text(.footnote)).frame(minHeight: 44)
            }.accessibilityLabel("连接排序")
        }
        if rows.isEmpty {
            InstrumentEmpty(message: store.snapshot == nil ? "连接后，这里会显示经过 ClashNext 的活动连接。" : "当前没有符合筛选条件的活跃连接。")
        } else {
            LazyVStack(spacing: 0) {
                InstrumentRule()
                ForEach(rows) { item in
                    Button { detail = (item.id, item.started_unix_ms) } label: { PortableConnectionRow(connection: item) }
                        .buttonStyle(PortablePress()).accessibilityHint("查看路由详情")
                    InstrumentRule()
                }
            }
        }
        Text("已建立的连接保留原有出口。点一条查看规则、节点和流量。").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
        // Anonymous HTTP summaries have their own consent, filters and lifetime.
        // Keep them separate from active connections and never join by destination.
        capture.id(store.snapshot?.captureTicket)
            .sheet(isPresented: Binding(get: { detail != nil }, set: { if !$0 { detail = nil } })) { routeDetail }
    }

    private var scopedConnections: [ConnectionSnapshotV2] {
        guard let ruleIndex else { return store.filteredConnections }
        let reload = store.snapshot?.events.last(where: { $0.kind == "profile_reloaded" })?.unix_ms
        return store.filteredConnections.filter { row in
            row.rule_index == ruleIndex && (reload.map { row.started_unix_ms >= $0 } ?? true)
        }
    }

    @ViewBuilder private var capture: some View {
        if let ruleIndex, let snapshot = store.snapshot, snapshot.captureEnabled == true,
           let ticket = snapshot.captureTicket, !store.changingCapture {
            let recent = (snapshot.requests ?? []).suffix(64)
            let matches: [RequestSummaryV2] = recent.filter { $0.rule?.hasSuffix("[\(ruleIndex)]") == true }
            InstrumentPlane {
                InstrumentHeading(eyebrow: "RECENT REQUESTS", section: .connections, title: "最近请求")
                Text("规则 No.\(ruleIndex + 1) │ 最近 \(recent.count) 条匿名摘要").font(InstrumentType.text(.caption).monospacedDigit())
                Button("停止并清空") { Task { await store.setRequestCapture(false, ticket: ticket) } }
                    .buttonStyle(InstrumentButtonStyle()).disabled(!store.canChangeCapture)
                    .accessibilityIdentifier("request-capture-stop")
                if let feedback = store.captureFeedback { Text(feedback).font(InstrumentType.text(.subheadline)) }
                if matches.isEmpty { InstrumentEmpty(message: "这条规则在最近的匿名请求中没有命中。") }
                else { RecentRequests(rows: matches).id(ruleIndex) }
            }
        } else { RequestCapturePlane(store: store) }
    }

    private func sortLabel(_ order: ConnectionSortOrder) -> String {
        switch order { case .throughput: "实时速率"; case .download: "累计下载"; case .newest: "最新" }
    }

    private var routeDetail: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    InstrumentHeading(eyebrow: "ROUTE DETAILS", section: .advanced, title: "路由详情")
                    Spacer()
                    Button("关闭") { detail = nil }.buttonStyle(PortablePillStyle(small: true)).keyboardShortcut(.cancelAction)
                }
                InstrumentRule()
                if let detail, let row = store.snapshot?.connections.first(where: { $0.id == detail.id && $0.started_unix_ms == detail.start }) {
                    Text(verbatim: row.displayDestination).font(.headline.monospaced()).textSelection(.enabled)
                    LabeledContent("协议", value: row.network.uppercased())
                    LabeledContent("连接号") { Text(String(row.id)).instrumentReading() }
                    LabeledContent("请求时间", value: routingDate(row.started_unix_ms))
                    LabeledContent("规则") {
                        if row.rule.isEmpty { Text("未采样") } else { Text(verbatim: row.rule).font(.body.monospaced()) }
                    }
                    LabeledContent("DNS", value: row.dns_status ?? "未采样")
                    LabeledContent("请求时链路") { RoutingSwatch(connection: row) }
                    LabeledContent("选中节点", value: row.selected_node ?? "未采样")
                    LabeledContent("实际出站", value: row.chains.first ?? "未采样")
                    if let reason = row.portableReason { LabeledContent("路由变化", value: reason) }
                    LabeledContent("上传") { Text("\(InstrumentFormat.bytes(row.upload)) / \(InstrumentFormat.rate(row.upload_bps))").instrumentReading() }
                    LabeledContent("下载") { Text("\(InstrumentFormat.bytes(row.download)) / \(InstrumentFormat.rate(row.download_bps))").instrumentReading() }
                    if let exit = row.exit_observation {
                        LabeledContent("请求时出口") { Text.endpoint(exit.exit_ip) }
                        LabeledContent("实测地区", value: RoutingRegion.label(exit.country_code?.uppercased()))
                        LabeledContent("ASN", value: exit.asn ?? "未采样")
                        LabeledContent("核验时间", value: routingDate(exit.observed_unix_ms))
                    } else { LabeledContent("请求时出口", value: "未核验") }
                    Button("追踪此连接") {
                        self.detail = nil
                        Task {
                            await store.runTrace(connectionID: row.id)
                            store.selectedSection = .advanced
                        }
                    }.buttonStyle(PortablePillStyle(primary: true, expands: true)).disabled(store.isTracing)
                } else { InstrumentEmpty(message: "此连接已结束或快照不可用。") }
            }.padding(16)
        }.background(palette.canvas).privacySensitive()
    }
}

private struct PortableConnectionRow: View {
    let connection: ConnectionSnapshotV2
    @Environment(\.colorScheme) private var scheme
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }

    var body: some View {
        let color = palette.series(connection.routingSeries)
        let date = Date(timeIntervalSince1970: Double(connection.started_unix_ms) / 1000)
        let parts = Calendar.current.dateComponents([.hour, .minute, .second], from: date)
        VStack(alignment: .leading, spacing: 5) {
            InstrumentActionRow {
                HStack(alignment: .firstTextBaseline, spacing: 0) {
                    Text(verbatim: String(format: "%02d", parts.hour ?? 0))
                    Text("╱").font(InstrumentType.text(.subheadline)).foregroundStyle(palette.inkSecondary)
                    Text(verbatim: String(format: "%02d", parts.minute ?? 0))
                    Text(verbatim: String(format: ":%02d", parts.second ?? 0)).font(InstrumentPalette.saira(12)).foregroundStyle(palette.inkSecondary)
                }.font(InstrumentPalette.saira(20, weight: 800, width: 100)).monospacedDigit()
                Text(connection.network.uppercased()).instrumentReading(.caption).foregroundStyle(palette.inkSecondary)
                Text("下行 \(InstrumentFormat.bytes(connection.download))").instrumentReading(.footnote)
            }
            Text(verbatim: connection.displayDestination).font(.body.monospaced().weight(.medium))
            Text(verbatim: connection.rule.isEmpty ? "规则 未采样" : connection.rule)
                .font(connection.rule.isEmpty ? InstrumentType.text(.caption) : .caption.monospaced()).foregroundStyle(palette.inkSecondary)
            HStack(spacing: 6) {
                Rectangle().fill(color).frame(width: 9, height: 9).accessibilityHidden(true)
                Text(verbatim: connection.routingChain)
                    .font(InstrumentType.text(.footnote))
            }
            InstrumentActionRow {
                Text("选中 \(connection.selected_node ?? "未采样")")
                Text("实际 \(connection.chains.first ?? "未采样")").bold()
                if let code = connection.exit_observation?.country_code {
                    Text("出口 \(RoutingRegion.label(code.uppercased()))")
                } else { Text("出口未确认") }
                if let reason = connection.portableReason {
                    InstrumentBadge(label: reason, tone: connection.fallback_reason == "candidate_failed" ? .degraded : .neutral, showDot: false)
                }
            }.font(InstrumentType.text(.caption))
        }
        .multilineTextAlignment(.leading).padding(.vertical, 10).padding(.leading, 12).padding(.trailing, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .bottomLeading) { color.frame(width: 38, height: 2).accessibilityHidden(true) }
        .privacySensitive()
    }
}
#endif
