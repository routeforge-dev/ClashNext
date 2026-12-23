import Foundation
import SwiftUI

// Keep the capture window and the configuration separate. Private requests
// contain kind[index] and pseudonymous hops, not today's lifetime counters.
private struct RoutingHits {
    let total: Int
    let rules: [String: Int]
    let policies: [String: Int]

    init(_ snapshot: RuntimeSnapshotV2?) {
        var byRule = [String: Int]()
        var byPolicy = [String: Int]()
        var count = 0
        if snapshot?.captureEnabled == true, let rows = snapshot?.requests {
            for row in rows.suffix(64) {
                guard let rule = row.rule, rule.contains("[") else { continue }
                byRule[rule, default: 0] += 1
                byPolicy[row.chains.last ?? "未观测", default: 0] += 1
                count += 1
            }
        }
        rules = byRule
        policies = byPolicy
        total = count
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
    var label: String { "\(kind)[\(id)]" }
    var number: String { String(format: "%02ld", id + 1) }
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
    let id: String
    let ticket: UUID
}

@MainActor
private struct RoutingRequests: View {
    let store: ClashNextStore
    let drill: RoutingDrill
    @Environment(\.dismiss) private var dismiss
    @State private var scoped = true

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            InstrumentHeading(eyebrow: "REQUESTS", title: "最近请求")
            if let snapshot = store.snapshot, snapshot.captureEnabled == true, snapshot.captureTicket == drill.ticket {
                let rows = snapshot.requests ?? []
                let matches = scoped ? rows.suffix(64).filter { $0.rule == drill.id } : rows
                if scoped {
                    Button { scoped = false } label: {
                        Label("\(drill.id) │ 最近 \(min(64, rows.count)) 条", systemImage: "xmark")
                    }
                    .buttonStyle(InstrumentButtonStyle(selected: true))
                    .accessibilityLabel("移除规则筛选 \(drill.id)")
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        if scoped && matches.isEmpty { InstrumentEmpty(message: "这条规则在最近的请求中没有命中。") }
                        else { RecentRequests(rows: matches).id(scoped) }
                    }.padding(4)
                }
            } else { InstrumentEmpty(message: "本次观测已结束，请重新选择规则。") }
            Button("完成") { dismiss() }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 420, idealWidth: 600, minHeight: 320, idealHeight: 560)
        #endif
    }
}

@MainActor
private struct RoutingExplanation: View {
    let store: ClashNextStore
    @State private var target = ""
    @State private var submitted: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("测试一个域名").font(.subheadline.bold())
            HStack(spacing: 10) {
                TextField("域名或 IP 地址", text: $target).instrumentField().autocorrectionDisabled()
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
                        Text(verbatim: submitted).font(.headline)
                        Text(trace.isLiveObserved ? "运行中配置" : "离线配置估算").font(.caption).foregroundStyle(.secondary)
                        if let step = trace.rule_step, let index = step.rule_index, step.status == "matched" {
                            LabeledContent("规则", value: "第 \(index + 1) 项 │ \(step.kind ?? "") › \(step.target ?? "—")")
                        } else { LabeledContent("规则", value: trace.ruleSummaryLine) }
                        if !trace.group_hops.isEmpty {
                            LabeledContent("策略", value: trace.group_hops.map { "\($0.group) › \($0.selected)" }.joined(separator: " / "))
                        }
                        ForEach(trace.outbound_chain) { hop in
                            LabeledContent("节点", value: "\(hop.node) │ \(hop.protocolName)")
                            if let rtt = hop.rtt_ms { LabeledContent("延迟", value: InstrumentFormat.rtt(rtt)) }
                            if let ewma = hop.ewma_rtt_ms { LabeledContent("EWMA 延迟", value: InstrumentFormat.rtt(ewma)) }
                        }
                        if trace.isLiveObserved, let leaf = trace.outbound_chain.last, let snapshot = store.snapshot,
                           let node = snapshot.nodes[leaf.node] {
                            LabeledContent("当前路径", value: node.path?.summary ?? "未探测")
                            LabeledContent("当前观测出口") { RoutingExit(node: node, sampledAt: snapshot.sampled_unix_ms) }
                        }
                        if let action = trace.final_action { LabeledContent("结果", value: action.uppercased()) }
                    }
                    .font(.subheadline.monospacedDigit()).privacySensitive()
                }
            }
        }
    }

    private var canRun: Bool {
        !store.isTracing && !target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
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
    let value: Int
    let maximum: Int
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
                    Text("共 \(count) 条 │ 配置 \(store.routingSource ?? "运行中")").font(.caption.monospacedDigit()).privacySensitive()
                    Text("请求从上往下逐项比对，命中第一项就按它的策略走。编号就是比对的顺序。")
                } else { InstrumentEmpty(message: "导入配置后，这里会列出规则和比对顺序。") }
                RoutingExplanation(store: store).id(store.sessionRevision)
                InstrumentActionRow {
                    Text("按本次观测最近 64 条匿名请求统计，不含绕过规则的请求。")
                        .font(.caption).foregroundStyle(palette.inkSecondary)
                    Button("请求观测…") { observing = true }.buttonStyle(InstrumentButtonStyle())
                }
                RoutingPair(viewport: viewport, spacing: 40, titles: ("命中最多", "按策略")) {
                    summary(title: "命中最多", values: hits.rules, count: hits.total, byRule: true)
                } second: {
                    summary(title: "按策略", values: hits.policies, count: hits.total, byRule: false)
                }
                if let profile = store.currentProfile, store.routingSource != nil {
                    RoutingRuleRecords(profile: profile, store: store, hits: hits, wide: viewport.wide, open: open)
                        .id(store.sessionRevision)
                } else if store.snapshot != nil {
                    InstrumentEmpty(message: "当前隧道没有匹配的本机配置。可通过域名测试或最近请求查看命中规则。")
                }
                if hits.rules.count > 6 {
                    DisclosureGroup("全部命中规则") {
                        ForEach(hits.rules.keys.sorted(), id: \.self) { label in
                            HStack {
                                Text(verbatim: label)
                                Spacer()
                                Text("命中 \(hits.rules[label] ?? 0)")
                                Button("查看请求") { open(label) }.buttonStyle(InstrumentButtonStyle())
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

    private func open(_ label: String) {
        guard let ticket = store.snapshot?.captureTicket, store.snapshot?.captureEnabled == true else { return }
        drill = RoutingDrill(id: label, ticket: ticket)
    }

    private func summary(title: String, values: [String: Int], count: Int, byRule: Bool) -> some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let sorted = values.sorted { lhs, rhs in lhs.value == rhs.value ? lhs.key < rhs.key : lhs.value > rhs.value }
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title).font(.headline).accessibilityAddTraits(.isHeader)
                Spacer()
                Text(count == 0 ? "未采样" : "命中 \(count) 次").font(.caption.monospacedDigit())
            }
            palette.inkPrimary.frame(height: 1)
            if count == 0 { Text("观测到匹配规则的请求后，这里会显示统计。").font(.caption).foregroundStyle(palette.inkSecondary) }
            ForEach(sorted.prefix(byRule ? 6 : sorted.count), id: \.key) { item in
                HStack(spacing: 10) {
                    if byRule {
                        Button { open(item.key) } label: {
                            Text(verbatim: item.key).underline().frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                        }.buttonStyle(.plain).accessibilityLabel("查看命中 \(item.key) 的请求")
                    } else { RoutingSwatch(name: item.key).frame(maxWidth: .infinity, minHeight: 44, alignment: .leading) }
                    RoutingHitBar(value: item.value, maximum: sorted.first?.value ?? 1,
                                  color: palette.series(RoutingSwatch.policy(item.key)))
                    Text(String(item.value)).font(InstrumentPalette.saira(13, width: 112)).monospacedDigit()
                }.font(.subheadline)
            }
        }
    }
}

@MainActor
private struct RoutingRuleRecords: View {
    let profile: InspectedProfile
    let store: ClashNextStore
    let hits: RoutingHits
    let wide: Bool
    let open: (String) -> Void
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
                        Text("\(offset + 1)–\(offset + page.records.count) / \(page.total)").monospacedDigit()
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
        let canCompare = store.snapshot.map { Int($0.rule_count) == page.total && $0.captureEnabled == true } == true
        let maximum = hits.rules.values.max() ?? 1
        return VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(category.rawValue).font(.headline).accessibilityAddTraits(.isHeader)
                Spacer()
                Text("本页 \(records.count) 条").font(.caption)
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
                            Text(verbatim: rule.kind).font(.caption).foregroundStyle(palette.inkSecondary)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: rule.name)
                            if let policy = rule.policy { RoutingSwatch(name: policy).font(.subheadline.bold()) }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                        VStack(alignment: .trailing, spacing: 3) {
                            if canCompare, hits.total > 0 {
                                let count = hits.rules[rule.label] ?? 0
                                Text("命中 \(count)").font(.caption.monospacedDigit())
                                RoutingHitBar(value: count, maximum: maximum, color: palette.inkSecondary, height: 3).frame(width: 54)
                                if count > 0 {
                                    Button("查看请求") { open(rule.label) }
                                        .buttonStyle(InstrumentButtonStyle(horizontalPadding: 6))
                                        .accessibilityLabel("查看命中 No.\(rule.number) 的请求")
                                        .accessibilityIdentifier("drill-" + rule.number)
                                }
                            } else { Text("未采样").font(.caption).foregroundStyle(palette.inkSecondary) }
                        }
                    }.padding(.vertical, 10).overlay(alignment: .bottom) { InstrumentRule() }
                }
            }
        }
    }
}
