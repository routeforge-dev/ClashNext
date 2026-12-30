import Foundation
import SwiftUI

// The runtime counts hits independently of request capture. Its sparse indices
// refer to the loaded ruleset, not to a page or a currently selected group.
private struct RoutingHits {
    struct Entry: Identifiable {
        let index: Int?
        let label: String
        let policy: String?
        let count: UInt64
        var id: String { label }
    }

    let total: UInt64
    let counts: [String: UInt64]
    let rules: [Entry]
    let policies: [Entry]

    init?(_ snapshot: RuntimeSnapshotV2?) {
        guard let snapshot, let counts = snapshot.rule_hits else { return nil }
        var rules = [Entry]()
        var policies = [String: UInt64]()
        var total: UInt64 = 0
        for (key, count) in counts where count > 0 {
            guard let index = Int(key), (0..<Int(snapshot.rule_count)).contains(index) else { continue }
            let policy = snapshot.rule_targets?[key]
            let kind = (snapshot.rule_kinds?[key]).map { " " + $0 } ?? ""
            let label = "No.\(RoutingRule.number(index))\(kind)"
            rules.append(Entry(index: index, label: label, policy: policy, count: count))
            policies[policy ?? "", default: 0] += count
            total += count
        }
        self.counts = counts
        self.total = total
        self.rules = rules.sorted { $0.count == $1.count ? ($0.index ?? 0) < ($1.index ?? 0) : $0.count > $1.count }
        self.policies = policies.map { Entry(index: nil, label: $0.key, policy: $0.key, count: $0.value) }
            .sorted { $0.count == $1.count ? $0.label < $1.label : $0.count > $1.count }
    }
}

private struct RoutingRule: Identifiable, Sendable {
    enum Category: String, CaseIterable {
        case set = "规则集", custom = "自定义规则", tail = "兜底"
    }
    let id: Int
    let kind: String
    let name: String
    let policy: String?
    static func number(_ index: Int) -> String { String(format: "%02ld", index + 1) }
    var number: String { Self.number(id) }
    var category: Category {
        switch kind {
        case "RULE-SET", "DOMAIN-SET": .set
        case "MATCH", "FINAL": .tail
        default: .custom
        }
    }

    // ProfileInspector has already isolated each scalar. Only split simple
    // forms; keep composite expressions intact instead of interpreting them.
    init(index: Int, scalar: String) {
        id = index
        let fields = scalar.split(separator: ",", omittingEmptySubsequences: false)
        let type = fields.first?.trimmingCharacters(in: .whitespaces).uppercased() ?? ""
        kind = type
        let end = fields.last?.trimmingCharacters(in: .whitespaces).lowercased() == "no-resolve" ? fields.count - 1 : fields.count
        if (type == "MATCH" || type == "FINAL") && end == 2 {
            name = "其余所有请求"
            policy = fields[1].trimmingCharacters(in: .whitespaces)
        } else if end == 3 {
            name = fields[1].trimmingCharacters(in: .whitespaces)
            policy = fields[2].trimmingCharacters(in: .whitespaces)
        } else {
            name = scalar
            policy = nil
        }
    }
}

private struct RoutingRulePage: Sendable {
    let records: [RoutingRule]
    let total: Int
    let next: Int?

    static func read(_ profile: InspectedProfile, offset: Int) -> Self? {
        guard profile.format == .clash, profile.bytes.count <= 262_144,
              let source = String(data: profile.bytes, encoding: .utf8),
              let page = ProfileInspector.clashRules(source, offset: offset) else { return nil }
        let records = page.rules.enumerated().map { RoutingRule(index: offset + $0.offset, scalar: $0.element) }
        return Self(records: records, total: page.total, next: page.next)
    }
}

private struct RoutingDrill: Identifiable {
    let id: Int
    let ticket: UUID?
    let session: UUID
    var label: String { "规则 No." + RoutingRule.number(id) }
}

@MainActor
private struct RoutingRequests: View {
    let store: ClashNextStore
    let drill: RoutingDrill
    @Environment(\.dismiss) private var dismiss
    @State private var scoped = true
    @State private var grantedTicket: UUID?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            InstrumentHeading(eyebrow: "REQUESTS", section: .connections, title: "请求")
            if store.sessionRevision != drill.session {
                InstrumentEmpty(message: "配置已变化，请重新选择规则。")
            } else if let ticket = drill.ticket ?? grantedTicket {
                if let snapshot = store.snapshot, snapshot.captureEnabled == true,
                   snapshot.captureTicket == ticket, !store.changingCapture {
                    results(snapshot, ticket: ticket)
                } else { InstrumentEmpty(message: "本次观测已结束，请重新选择规则。") }
            } else if let snapshot = store.snapshot, let ticket = snapshot.captureTicket,
                      snapshot.captureEnabled == true, !store.changingCapture {
                Button("查看命中\(drill.label) 的请求") { grantedTicket = ticket }
                    .buttonStyle(InstrumentButtonStyle())
            } else {
                Text("\(drill.label) │ 开启观测后可查看活动连接和新生成的匿名请求摘要，不能找回此前的摘要。")
                    .font(InstrumentType.text(.subheadline))
                ScrollView { RequestCapturePlane(store: store) }
            }
            Button("完成") { dismiss() }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
        }
        .padding(20).privacySensitive()
        #if os(macOS)
        .frame(minWidth: 420, idealWidth: 640, minHeight: 320, idealHeight: 620)
        #endif
    }

    private func results(_ snapshot: RuntimeSnapshotV2, ticket: UUID) -> some View {
        let rows = snapshot.requests ?? []
        let recent = rows.suffix(64)
        let suffix = "[\(drill.id)]"
        let matches = scoped ? recent.filter { $0.rule?.hasSuffix(suffix) == true } : rows
        let reload = snapshot.events.last { $0.kind == "profile_reloaded" }?.unix_ms
        let live = scoped ? snapshot.connections.filter { row in
            row.rule_index == drill.id && (reload.map { row.started_unix_ms >= $0 } ?? true)
        } : snapshot.connections
        return VStack(alignment: .leading, spacing: 10) {
            InstrumentActionRow {
                if scoped {
                    Button { scoped = false } label: {
                        Label("\(drill.label) │ 本次观测 / 最近 \(recent.count) 条摘要", systemImage: "xmark")
                    }
                    .buttonStyle(InstrumentButtonStyle(selected: true))
                    .accessibilityLabel("移除规则筛选 \(drill.label)")
                }
                Button("停止并清空") { Task { await store.setRequestCapture(false, ticket: ticket) } }
                    .buttonStyle(InstrumentButtonStyle()).disabled(!store.canChangeCapture)
                    .accessibilityIdentifier("request-capture-stop")
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 10) {
                    Text("活动连接 │ \(live.count)").font(InstrumentType.text(.headline))
                    if live.isEmpty { InstrumentEmpty(message: "当前没有符合条件的活动连接。") }
                    ForEach(live) { row in
                        InstrumentRule()
                        DisclosureGroup {
                            details(row)
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(verbatim: row.displayDestination).font(.subheadline.monospaced().bold())
                                Text("\(row.network.uppercased()) │ \(routingDate(row.started_unix_ms))").font(InstrumentType.text(.caption))
                            }
                        }
                    }
                    InstrumentRule()
                    Text("匿名请求摘要").font(InstrumentType.text(.headline))
                    if let first = recent.first, let last = recent.last {
                        Text("\(routingDate(first.unix_ms)) – \(routingDate(last.unix_ms))").font(InstrumentType.text(.caption).monospacedDigit())
                    }
                    if scoped && matches.isEmpty { InstrumentEmpty(message: "这条规则在最近的匿名请求中没有命中。") }
                    else { RecentRequests(rows: matches).id(scoped) }
                }.padding(4)
            }
        }
    }

    // Only the connection's own route is historical. Never look up today's
    // group selections or identify anonymous summaries using connection IDs.
    private func details(_ row: ConnectionSnapshotV2) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            LabeledContent("连接号") { Text(String(row.id)).instrumentReading(.subheadline) }
            LabeledContent("命中规则") {
                if row.rule.isEmpty { Text("未采样") } else { Text(verbatim: row.rule).font(.subheadline.monospaced()) }
            }
            LabeledContent("DNS", value: row.dns_status ?? "未采样")
            LabeledContent("请求时链路") { RoutingSwatch(connection: row) }
            LabeledContent("选中节点", value: row.selected_node ?? "未采样")
            LabeledContent("实际出站", value: row.chains.first ?? "未采样")
            if let reason = row.fallback_reason {
                LabeledContent("回退原因", value: reason == "candidate_failed" ? "候选节点连接失败" : "原因未确认")
            }
            if let exit = row.exit_observation {
                LabeledContent("请求时出口") { Text(verbatim: exit.exit_ip).font(.subheadline.monospaced()) }
                LabeledContent("实测地区", value: RoutingRegion.label(exit.country_code?.uppercased()))
                LabeledContent("ASN", value: exit.asn ?? "未采样")
                LabeledContent("核验时间", value: routingDate(exit.observed_unix_ms))
            } else { LabeledContent("请求时出口", value: "未确认") }
            LabeledContent("上传 / 下载") {
                Text("\(InstrumentFormat.bytes(row.upload)) / \(InstrumentFormat.bytes(row.download))").instrumentReading(.subheadline)
            }
            Button("追踪此连接") {
                dismiss()
                Task {
                    await store.runTrace(connectionID: row.id)
                    store.selectedSection = .advanced
                }
            }.buttonStyle(InstrumentButtonStyle()).disabled(store.isTracing)
        }.font(InstrumentType.text(.subheadline).monospacedDigit())
    }
}

@MainActor
private struct RoutingExplanation: View {
    let store: ClashNextStore
    @State private var target = ""
    @State private var submitted: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("测试一个域名").font(InstrumentType.text(.subheadline).bold())
            if let port = store.tracePort {
                Text("追踪设置：\(store.traceIsUDP ? "UDP" : "TCP") / \(String(port))").font(InstrumentType.text(.caption))
            } else {
                Text("请在路由追踪里填写 1–65535 的端口号。").font(InstrumentType.text(.caption))
            }
            HStack(spacing: 10) {
                TextField("域名或 IP 地址", text: $target).font(.body.monospaced()).instrumentField().autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .onSubmit { run() }.accessibilityIdentifier("explain-in")
                Button(store.isTracing ? "测试中…" : "测试") { run() }
                    .buttonStyle(InstrumentButtonStyle()).disabled(!canRun)
                    .accessibilityIdentifier("explain-go")
            }
            if let submitted, !store.isTracing, let trace = store.lastTrace {
                if let error = trace.error {
                    Label("测试失败 / \(error.category)", systemImage: "exclamationmark.square")
                } else if trace.input?.target == submitted {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(verbatim: submitted).font(InstrumentType.text(.headline))
                        Text(trace.isLiveObserved ? "运行中配置" : "离线配置估算").font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                        if let step = trace.rule_step, let index = step.rule_index, step.status == "matched" {
                            LabeledContent("规则", value: "第 \(index + 1) 项 │ \(step.kind ?? "") › \(step.target ?? "—")")
                        } else { LabeledContent("规则", value: trace.ruleSummaryLine) }
                        if !trace.group_hops.isEmpty {
                            LabeledContent("策略", value: trace.group_hops.map { "\($0.group) › \($0.selected)" }.joined(separator: " / "))
                        }
                        ForEach(trace.outbound_chain) { hop in
                            LabeledContent("节点", value: "\(hop.node) │ \(InstrumentFormat.protocolLabel(hop.protocolName))")
                            if let rtt = hop.rtt_ms { LabeledContent("延迟") { Text(InstrumentFormat.rtt(rtt)).instrumentReading(.subheadline) } }
                            if let ewma = hop.ewma_rtt_ms { LabeledContent("EWMA 延迟") { Text(InstrumentFormat.rtt(ewma)).instrumentReading(.subheadline) } }
                        }
                        if trace.isLiveObserved, let leaf = trace.outbound_chain.last, let snapshot = store.snapshot,
                           let node = snapshot.nodes[leaf.node] {
                            LabeledContent("成功率 EWMA") { RoutingSuccess(node: node) }
                            LabeledContent("掉线次数") { Text(node.routingDisconnects).instrumentReading(.subheadline) }
                            LabeledContent("当前观测出口") { RoutingExit(node: node, sampledAt: snapshot.sampled_unix_ms) }
                            if snapshot.capabilities?.path_probe == true, let path = node.path {
                                RoutingPathView(path: path, exit: NodeExitReading(node, at: snapshot.sampled_unix_ms))
                            } else { LabeledContent("当前路径", value: "未探测") }
                        }
                        if let action = trace.actionLabel { LabeledContent("结果", value: action) }
                    }
                    .font(InstrumentType.text(.subheadline).monospacedDigit()).privacySensitive()
                }
            }
        }
    }

    private var canRun: Bool {
        !store.isTracing && store.tracePort != nil && !target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
            (store.currentProfile != nil || store.isLocalRuntimeRunning || store.isSystemTunnelConnected)
    }

    private func run() {
        guard canRun else { return }
        let host = target.trimmingCharacters(in: .whitespacesAndNewlines)
        submitted = nil
        Task {
            store.traceTarget = host
            await store.runTrace()
            submitted = host
        }
    }
}

@MainActor
private struct RoutingHitBar: View {
    let value: UInt64
    let maximum: UInt64
    let color: Color
    var height: CGFloat = 6
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        GeometryReader { geometry in
            color.frame(width: geometry.size.width * CGFloat(value) / CGFloat(max(1, maximum)))
        }
        .frame(height: height).background(InstrumentPalette(isDark: scheme == .dark).recessed)
        .accessibilityHidden(true)
    }
}

@MainActor
struct DesktopRules: View {
    let store: ClashNextStore
    @State private var drill: RoutingDrill?
    @State private var observing = false
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let hits = RoutingHits(store.snapshot)
        RoutingPage { viewport in
            VStack(alignment: .leading, spacing: 18) {
                if let count = store.snapshot.map({ Int($0.rule_count) }) ?? store.currentProfile?.report.counts?.rules {
                    Text("共 \(count) 条 │ 配置 \(store.routingSource ?? "运行中")").font(InstrumentType.text(.caption).monospacedDigit()).privacySensitive()
                    Text("请求从上往下逐项比对，命中第一项就按它的策略走。编号就是比对的顺序。")
                } else { InstrumentEmpty(message: "导入配置后，这里会列出规则和比对顺序。") }
                RoutingExplanation(store: store).id(store.sessionRevision)
                InstrumentActionRow {
                    Text("命中次数从当前规则集加载时起累计。查看请求需授权，匿名摘要只保留最近 64 条。")
                        .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                    Button("请求观测…") { observing = true }.buttonStyle(InstrumentButtonStyle())
                }
                RoutingPair(viewport: viewport, spacing: 40, titles: ("命中最多", "按策略")) {
                    summary(title: "命中最多", values: hits?.rules ?? [], count: hits?.total, byRule: true)
                } second: {
                    summary(title: "按策略", values: hits?.policies ?? [], count: hits?.total, byRule: false)
                }
                if let profile = store.currentProfile, store.routingSource != nil {
                    RoutingRuleRecords(profile: profile, store: store, hits: hits, wide: viewport.wide, open: open)
                        .id(store.sessionRevision)
                } else if store.snapshot != nil {
                    InstrumentEmpty(message: "当前隧道没有匹配的本机配置。可通过域名测试或最近请求查看命中规则。")
                }
                if let hits, hits.rules.count > 6 {
                    DisclosureGroup("全部命中规则") {
                        LazyVStack {
                            ForEach(hits.rules) { entry in
                                HStack {
                                    Text(verbatim: entry.label)
                                    Spacer()
                                    Text("命中 \(entry.count)")
                                    if let index = entry.index {
                                        Button("查看请求") { open(index) }.buttonStyle(InstrumentButtonStyle())
                                            .accessibilityLabel("查看命中 \(entry.label) 的请求")
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .padding(.horizontal, viewport.wide ? 36 : 14).padding(.vertical, 24)
            .frame(maxWidth: .infinity, alignment: .leading).background(palette.plane)
        }
        .sheet(item: $drill) { RoutingRequests(store: store, drill: $0) }
        .sheet(isPresented: $observing) {
            VStack(alignment: .leading) {
                ScrollView { RequestCapturePlane(store: store) }
                Button("完成") { observing = false }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
            }
            .padding(16)
            #if os(macOS)
            .frame(minWidth: 420, idealWidth: 600, minHeight: 300, idealHeight: 560)
            #endif
        }
    }

    private func open(_ index: Int) {
        guard let snapshot = store.snapshot, !store.changingCapture else { return }
        let ticket = snapshot.captureEnabled == true ? snapshot.captureTicket : nil
        drill = RoutingDrill(id: index, ticket: ticket, session: store.sessionRevision)
    }

    private func summary(title: String, values: [RoutingHits.Entry], count: UInt64?, byRule: Bool) -> some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title).font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
                Spacer()
                Text(count.map { "命中 \($0) 次" } ?? "未采样").font(InstrumentType.text(.caption).monospacedDigit())
            }
            palette.inkPrimary.frame(height: 1)
            if count == 0 { Text("当前规则集尚未命中。").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary) }
            ForEach(values.prefix(byRule ? 6 : values.count)) { item in
                HStack(spacing: 10) {
                    if let index = item.index {
                        Button { open(index) } label: {
                            Text(verbatim: item.label).underline().frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                        }.buttonStyle(.plain).accessibilityLabel("查看命中 \(item.label) 的请求")
                    } else { RoutingSwatch(name: item.label).frame(maxWidth: .infinity, minHeight: 44, alignment: .leading) }
                    RoutingHitBar(value: item.count, maximum: values.first?.count ?? 1,
                                  color: palette.series(RoutingSwatch.policy(item.policy)))
                    Text(String(item.count)).font(InstrumentPalette.saira(13, width: 112)).monospacedDigit()
                }.font(InstrumentType.text(.subheadline)).privacySensitive()
            }
        }
    }
}

@MainActor
private struct RoutingRuleRecords: View {
    let profile: InspectedProfile
    let store: ClashNextStore
    let hits: RoutingHits?
    let wide: Bool
    let open: (Int) -> Void
    @State private var offset = 0
    @State private var loaded: Int?
    @State private var page: RoutingRulePage?
    @State private var query = ""
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if loaded != offset { ProgressView("读取规则") }
            else if let page {
                if page.total > ProfileInspector.FieldPage.size {
                    InstrumentActionRow {
                        Button("上一页") { offset -= ProfileInspector.FieldPage.size }.disabled(offset == 0)
                        Text("\(offset + 1)–\(offset + page.records.count) / \(page.total)").instrumentReading()
                        Button("下一页") { if let next = page.next { offset = next } }.disabled(page.next == nil)
                    }.buttonStyle(InstrumentButtonStyle())
                }
                RoutingSearch(title: "搜索本页规则或策略", text: $query)
                let records = page.records.filter { rule in
                    query.isEmpty || rule.kind.localizedCaseInsensitiveContains(query) || rule.name.localizedCaseInsensitiveContains(query)
                        || rule.policy?.localizedCaseInsensitiveContains(query) == true || rule.number.contains(query)
                }
                if records.isEmpty { InstrumentEmpty(message: page.total == 0 ? "此配置没有规则。" : "本页没有匹配的规则。") }
                ForEach(RoutingRule.Category.allCases, id: \.self) { category in
                    let section = records.filter { $0.category == category }
                    if !section.isEmpty { group(category, records: section, page: page) }
                }
            } else {
                InstrumentEmpty(message: "此配置无法逐条读取。规则列表支持 256 KiB 以内的 Clash 单行分项；仍可测试域名或查看最近命中。")
            }
        }
        .privacySensitive()
        .task(id: offset) {
            let position = offset
            let source = profile
            let result = await Task.detached(priority: .userInitiated) {
                RoutingRulePage.read(source, offset: position)
            }.value
            guard !Task.isCancelled, offset == position else { return }
            page = result
            loaded = position
        }
    }

    private func group(_ category: RoutingRule.Category, records: [RoutingRule], page: RoutingRulePage) -> some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let paired = wide && category != .tail && !typeSize.isAccessibilitySize
        let columns = Array(repeating: GridItem(.flexible(), spacing: 40, alignment: .topLeading), count: paired ? 2 : 1)
        let canCompare = store.snapshot.map { Int($0.rule_count) == page.total } == true
        let maximum = hits?.rules.first?.count ?? 1
        return VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(category.rawValue).font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
                Spacer()
                Text("本页 \(records.count) 条").font(InstrumentType.text(.caption))
            }.padding(.vertical, 8)
            palette.inkPrimary.frame(height: 1)
            LazyVGrid(columns: columns, spacing: 0) {
                ForEach(records) { rule in
                    HStack(alignment: .top, spacing: 10) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("No.\(rule.number)").font(InstrumentPalette.saira(12, width: 112)).monospacedDigit()
                                .padding(.horizontal, 8).padding(.vertical, 3).background(palette.command)
                                .foregroundStyle(InstrumentPalette.commandInk).clipShape(InstrumentCut())
                                .overlay(InstrumentCut().stroke(InstrumentPalette.commandInk.opacity(0.78), lineWidth: 1))
                            Text(verbatim: rule.kind).font(.caption.monospaced()).foregroundStyle(palette.inkSecondary)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: rule.name)
                                .font(rule.category == .custom ? .body.monospaced() : InstrumentType.text(.body))
                            if let policy = rule.policy { RoutingSwatch(name: policy).font(InstrumentType.text(.subheadline).bold()) }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                        VStack(alignment: .trailing, spacing: 3) {
                            if canCompare, let hits {
                                let count = hits.counts[String(rule.id)] ?? 0
                                Text("命中 \(count)").instrumentReading(.caption)
                                RoutingHitBar(value: count, maximum: maximum, color: palette.inkSecondary, height: 3).frame(width: 54)
                                if count > 0 {
                                    Button("查看请求") { open(rule.id) }
                                        .buttonStyle(InstrumentButtonStyle(horizontalPadding: 6))
                                        .accessibilityLabel("查看命中 No.\(rule.number) 的请求")
                                        .accessibilityIdentifier("drill-" + rule.number)
                                }
                            } else { Text("未采样").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary) }
                        }
                    }.padding(.vertical, 10).overlay(alignment: .bottom) { InstrumentRule() }
                }
            }
        }
    }
}
