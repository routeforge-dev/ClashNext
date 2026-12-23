#if os(iOS)
import SwiftUI

private enum PortableRoute: String, CaseIterable {
    case all = "全部", proxy = "代理", direct = "直连", reject = "拦截"

    // Snapshot chains run from the outbound back to the policy. Do not resolve
    // them using the current selection; an existing connection keeps its route.
    static func classify(_ connection: ConnectionSnapshotV2) -> Self? {
        switch connection.chains.first {
        case "DIRECT": .direct
        case "REJECT", "REJECT-DROP": .reject
        case nil: nil
        default: .proxy
        }
    }
}

struct PortableRequests: View {
    @Bindable var store: ClashNextStore
    @Environment(\.colorScheme) private var scheme
    @State private var route = PortableRoute.all
    @State private var detail: UInt64?
    @FocusState private var searching: Bool
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }

    var body: some View {
        let matches = store.filteredConnections
        let counts = matches.reduce(into: [PortableRoute: Int]()) { result, item in
            if let kind = PortableRoute.classify(item) { result[kind, default: 0] += 1 }
        }
        let rows = route == .all ? matches : matches.filter { PortableRoute.classify($0) == route }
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
        InstrumentActionRow {
            ForEach(PortableRoute.allCases, id: \.self) { value in
                let selected = route == value
                let count = value == .all ? matches.count : counts[value, default: 0]
                Button { route = value } label: {
                    Text(store.snapshot == nil ? value.rawValue : "\(value.rawValue) \(count)")
                        .font(.footnote.weight(selected ? .bold : .medium)).monospacedDigit()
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
            Text("实时连接").font(.headline).accessibilityAddTraits(.isHeader)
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
                Label(sortLabel(store.connectionSort), systemImage: "arrow.up.arrow.down").font(.footnote).frame(minHeight: 44)
            }.accessibilityLabel("连接排序")
        }
        if rows.isEmpty {
            InstrumentEmpty(message: store.snapshot == nil ? "连接后，这里会显示经过 ClashNext 的活动连接。" : "当前没有符合筛选条件的活跃连接。")
        } else {
            LazyVStack(spacing: 0) {
                InstrumentRule()
                ForEach(rows) { item in
                    Button { detail = item.id } label: { PortableConnectionRow(connection: item) }
                        .buttonStyle(PortablePress()).accessibilityHint("查看路由详情")
                    InstrumentRule()
                }
            }
        }
        Text("已建立的连接保留原有出口。点一条查看规则、节点和流量。").font(.caption).foregroundStyle(palette.inkSecondary)
        // Anonymous HTTP summaries have their own consent, filters and lifetime.
        // Keep them separate from active connections and never join by destination.
        RequestCapturePlane(store: store).id(store.snapshot?.captureTicket)
            .sheet(isPresented: Binding(get: { detail != nil }, set: { if !$0 { detail = nil } })) { routeDetail }
    }

    private func sortLabel(_ order: ConnectionSortOrder) -> String {
        switch order { case .throughput: "实时速率"; case .download: "累计下载"; case .newest: "最新" }
    }

    private var routeDetail: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    InstrumentHeading(eyebrow: "ROUTE DETAILS", title: "路由详情")
                    Spacer()
                    Button("关闭") { detail = nil }.buttonStyle(PortablePillStyle(small: true)).keyboardShortcut(.cancelAction)
                }
                InstrumentRule()
                if let id = detail, let row = store.snapshot?.connections.first(where: { $0.id == id }) {
                    Text(verbatim: row.displayDestination).font(.headline).textSelection(.enabled)
                    LabeledContent("协议", value: row.network.uppercased())
                    LabeledContent("连接号", value: String(row.id))
                    LabeledContent("规则", value: row.rule)
                    LabeledContent("DNS", value: row.dns_status ?? "未采样")
                    LabeledContent("链路", value: row.chains.reversed().joined(separator: "  ›  "))
                    LabeledContent("上传", value: "\(InstrumentFormat.bytes(row.upload)) / \(InstrumentFormat.rate(row.upload_bps))")
                    LabeledContent("下载", value: "\(InstrumentFormat.bytes(row.download)) / \(InstrumentFormat.rate(row.download_bps))")
                    let observation = row.chains.lazy.compactMap { store.snapshot?.nodes[$0]?.exit_observation }.first
                    LabeledContent("节点最近观测出口", value: observation?.exit_ip ?? "未核验")
                    LabeledContent("ASN", value: observation?.asn ?? "未核验")
                    Button("追踪此连接") {
                        detail = nil
                        Task {
                            await store.runTrace(connectionID: id)
                            store.selectedSection = .advanced
                        }
                    }.buttonStyle(PortablePillStyle(primary: true, expands: true))
                } else { InstrumentEmpty(message: "此连接已结束或快照不可用。") }
            }.padding(16)
        }.background(palette.canvas).privacySensitive()
    }
}

private struct PortableConnectionRow: View {
    let connection: ConnectionSnapshotV2
    @Environment(\.colorScheme) private var scheme
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private var color: Color {
        palette.series(RoutingSwatch.policy(connection.chains.last ?? ""))
    }

    var body: some View {
        let date = Date(timeIntervalSince1970: Double(connection.started_unix_ms) / 1000)
        let parts = Calendar.current.dateComponents([.hour, .minute, .second], from: date)
        VStack(alignment: .leading, spacing: 5) {
            InstrumentActionRow {
                HStack(alignment: .firstTextBaseline, spacing: 0) {
                    Text(verbatim: String(format: "%02d", parts.hour ?? 0))
                    Text("╱").font(.subheadline).foregroundStyle(palette.inkSecondary)
                    Text(verbatim: String(format: "%02d", parts.minute ?? 0))
                    Text(verbatim: String(format: ":%02d", parts.second ?? 0)).font(InstrumentPalette.saira(12)).foregroundStyle(palette.inkSecondary)
                }.font(InstrumentPalette.saira(20, weight: 800, width: 100)).monospacedDigit()
                Text(connection.network.uppercased()).font(.caption).foregroundStyle(palette.inkSecondary)
                Text("下行 \(InstrumentFormat.bytes(connection.download))").font(.footnote.monospacedDigit())
            }
            Text(verbatim: connection.displayDestination).font(.body.weight(.medium))
            Text(verbatim: connection.rule).font(.caption.monospaced()).foregroundStyle(palette.inkSecondary)
            HStack(spacing: 6) {
                Rectangle().fill(color).frame(width: 9, height: 9)
                Text(verbatim: connection.chains.isEmpty ? "未采样" : connection.chains.reversed().joined(separator: "  ›  "))
                    .font(.footnote)
            }
        }
        .multilineTextAlignment(.leading).padding(.vertical, 10).padding(.leading, 12).padding(.trailing, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .bottomLeading) { color.frame(width: 38, height: 2) }
        .privacySensitive()
    }
}
#endif
