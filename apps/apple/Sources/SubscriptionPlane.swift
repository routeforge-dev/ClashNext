import SwiftUI

@MainActor
struct SubscriptionPlane: View {
    let store: ClashNextStore
    var embedded = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var adding = false
    @State private var converting = false
    @State private var documentTool: ReviewedDocument.Tool?
    @State private var address = ""
    @State private var review: SubscriptionReview?
    @State private var removing: SubscriptionSource?
    @State private var reset = false
    @State private var feedback = ""
    private var library: ProfileSubscriptions { store.subscriptions }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: "SUBSCRIPTIONS", section: .subscriptions, title: review != nil ? "审阅订阅" : "配置订阅")
                Spacer()
                Button {
                    if embedded { store.selectedSection = .profiles } else { dismiss() }
                } label: { Image(systemName: "xmark") }
                    .accessibilityLabel("关闭").accessibilityIdentifier("subscriptions-close")
                    .buttonStyle(InstrumentButtonStyle())
            }
            InstrumentRule()
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if let review {
                        comparison(review)
                    } else if adding {
                        addForm
                    } else {
                        sourceList
                    }
                    if !feedback.isEmpty {
                        Text(feedback).font(InstrumentType.text(.callout)).accessibilityIdentifier("subscriptions-feedback")
                    }
                    if !library.notice.isEmpty {
                        Text(library.notice).font(InstrumentType.text(.callout)).accessibilityIdentifier("subscriptions-notice")
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .id(review != nil ? "review" : (adding ? "add" : "sources"))
        }
        .padding(18)
        #if os(macOS)
        .frame(width: embedded ? nil : 580, height: embedded ? nil : 580)
        #endif
        .disabled(library.busy || store.isCheckingProfile)
        .interactiveDismissDisabled(library.busy || store.isCheckingProfile || adding || review != nil)
        .privacySensitive()
        .opacity(phase == .active ? 1 : 0)
        .onChange(of: phase) { _, phase in
            if phase != .active { address = ""; review = nil; removing = nil; reset = false }
        }
        .onDisappear { address = "" }
        .sheet(isPresented: $converting) { NodeListSheet() }
        .sheet(item: $documentTool) { ReviewedDocumentSheet(tool: $0) }
        .alert("移除这个订阅？", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } }
        ), presenting: removing) { source in
            Button("取消", role: .cancel) {}
            Button("确认移除", role: .destructive) { Task { await library.remove(source.id) } }
        } message: { source in
            Text("将删除\(source.title)的地址、候选和本机副本。不关闭当前连接，不修改已安装的系统隧道。")
        }
    }

    private var addForm: some View {
        Group {
            Text("HTTPS 配置地址").font(InstrumentType.text(.headline))
            SecureField("https://", text: $address)
                .font(.body.monospaced())
                .autocorrectionDisabled()
                #if os(iOS)
                .keyboardType(.URL).textInputAutocapitalization(.never)
                #endif
                .instrumentField().accessibilityLabel("HTTPS 配置地址")
                .accessibilityIdentifier("subscription-address")
            Text("支持 Clash YAML、Sing-box JSON 和 Surge 配置，最多 \(ProfileInspector.maximumSizeMiB) MiB。不接受用户信息、片段或重定向。添加后手动刷新。")
            Text("地址仅存本机钥匙串；钥匙串不可用时仅在本次前台保留。再次输入相同地址可找回原订阅。")
            InstrumentActionRow {
                Button("添加订阅") {
                    let submitted = address
                    address = ""
                    Task { if await library.add(submitted) { adding = false } }
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                .disabled(address.isEmpty || !library.canManage)
                .accessibilityIdentifier("subscription-add")
                Button("取消") { address = ""; adding = false }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("subscription-cancel")
            }
        }.font(InstrumentType.text(.subheadline))
    }

    @ViewBuilder private var sourceList: some View {
        InstrumentActionRow {
            Button("添加或恢复地址…") { feedback = ""; adding = true }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                .disabled(!library.canManage).accessibilityIdentifier("subscriptions-new")
            if !library.loaded || !library.notice.isEmpty {
                Button("重新载入") { library.reload() }
                    .disabled(library.refreshingID != nil).buttonStyle(InstrumentButtonStyle())
            }
        }
        Text("本地转换与导出").font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
        InstrumentActionRow {
            Button("节点转换…") { converting = true }
                .buttonStyle(InstrumentButtonStyle())
                .accessibilityHint("离线合并本地节点列表并导出新文件")
                .accessibilityIdentifier("subscriptions-convert")
            ForEach([ReviewedDocument.Tool.artifact, .profile]) { tool in
                Button(tool.title + "…") { documentTool = tool }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityHint(tool == .artifact ? "从本地模板生成规则集、模块或订阅配置" : "转换单份配置，检查策略组、规则与网络设置")
                    .accessibilityIdentifier("subscriptions-" + tool.rawValue)
            }
        }
        SessionHealthProbes(store: store)
        InstrumentRule()
        if library.sources.isEmpty {
            InstrumentEmpty(message: "添加 HTTPS 订阅后，可在这里刷新、审阅和恢复已确认的版本。")
        } else {
            Text("切换查看不会更换配置。候选只留在内存，确认后才离线应用。")
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            ForEach(library.sources) { source in
                let selected = library.selectedID == source.id
                InstrumentRule()
                Button { library.select(source.id); feedback = "" } label: {
                    Text(source.title).font(InstrumentType.text(.body))
                }
                .buttonStyle(InstrumentButtonStyle(selected: selected))
                .accessibilityAddTraits(selected ? .isSelected : [])
                .accessibilityIdentifier("subscription-source-" + source.id.uuidString)
                Text(library.health(source)).font(InstrumentType.text(.subheadline))
                if let date = source.lastAttempt {
                    Text("上次尝试：\(date.formatted(date: .abbreviated, time: .shortened))")
                        .font(InstrumentType.text(.caption).monospacedDigit()).foregroundStyle(InstrumentSecondaryInk())
                }
            }
            if let source = library.selected {
                InstrumentRule()
                actions(source)
            }
        }
    }

    @ViewBuilder private func actions(_ source: SubscriptionSource) -> some View {
        Text(source.title).font(InstrumentType.text(.headline)).accessibilityIdentifier("subscription-selected")
        Text(library.sessionOnly(source) ? "地址仅限本次前台。没有钥匙串副本时，离开后需重新输入。" : "地址保存在本机钥匙串。")
            .font(InstrumentType.text(.caption)).accessibilityIdentifier("subscription-storage")
        InstrumentActionRow {
            Button(library.problem(source.id) == nil ? "手动刷新" : "重试") {
                feedback = ""
                Task { await library.refresh(source.id) }
            }
            .disabled(!library.canFetch(source) || library.refreshingID != nil)
            .accessibilityIdentifier("subscription-refresh")
            Button("移除订阅…", role: .destructive) { feedback = ""; removing = source }
                .accessibilityIdentifier("subscription-remove")
        }.buttonStyle(InstrumentButtonStyle())
        Toggle("自动检查更新", isOn: Binding(
            get: { source.automatic }, set: { library.setAutomatic($0, id: source.id) }
        ))
        .toggleStyle(InstrumentToggleStyle()).disabled(!source.automatic && !library.canFetch(source))
        .accessibilityIdentifier("subscription-automatic")
        Text("默认关闭。仅在应用活跃时每 15 分钟检查一次，失败后可手动重试。只下载并校验，不覆盖待审阅候选，不自动应用或连接。")
            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
        if let confirmed = source.confirmed {
            (Text("已确认 / ") + Text(verbatim: String(confirmed.digest.prefix(12))).font(.headline.monospaced()))
                .font(InstrumentType.text(.headline))
            Text(store.subscriptionInSession(source) ? "应用内：当前配置" : "应用内：不是当前配置")
            if store.isSystemTunnelConnected {
                Text(store.subscriptionInTunnel(source) ? "系统隧道：使用此版本" : "系统隧道：未确认使用此版本")
            } else {
                Text("系统隧道：未确认连接")
            }
        }
        if library.hasCandidate(source.id) || source.confirmed != nil {
            if !store.canReviewSubscription {
                Text("请先断开本地代理和系统隧道，关闭按需连接，完成待处理的编辑或导入。")
                    .font(InstrumentType.text(.callout))
            }
            InstrumentActionRow {
                if library.hasCandidate(source.id) {
                    Button(library.problem(source.id) == nil ? "审阅候选" : "审阅上次候选") { preview(.candidate) }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityIdentifier("subscription-review")
                }
                if source.confirmed != nil {
                    Button("打开已确认版") { preview(.confirmed) }
                        .accessibilityIdentifier("subscription-open")
                }
                if source.previous != nil {
                    Button("回退到上一版…") { preview(.previous) }
                        .accessibilityIdentifier("subscription-rollback")
                }
            }.buttonStyle(InstrumentButtonStyle())
                .disabled(!store.canReviewSubscription || library.refreshingID == source.id)
            if library.hasCandidate(source.id) {
                Button("放弃候选") { library.discardCandidate(source.id); feedback = "" }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("subscription-discard")
            }
        }
    }

    @ViewBuilder private func comparison(_ item: SubscriptionReview) -> some View {
        let profile = item.profile
        Text(item.choice.source.title).font(InstrumentType.text(.headline))
        Text("\(profile.format.label) / SHA-256 \((profile.report.profile_id ?? "").prefix(20))…").font(.caption.monospaced())
        if let counts = profile.report.counts {
            Text("节点 \(counts.nodes) / 策略组 \(counts.groups) / 规则 \(counts.rules)").instrumentReading()
        }
        if let diff = item.diff {
            ProfileChangeSummary(diff: diff, source: item.comparisonSource)
        }
        if let mode = item.mode {
            Text("合成路由模式：\(mode.title) / 已核对 \(item.selections.choices?.count ?? 0) 项已保存选择。")
            if let temporary = item.temporaryMode { Text("下次手动连接的临时模式：\(temporary.title)") }
            if mode == .direct || item.temporaryMode == .direct {
                Text("直连模式会绕过代理，请核对配置和本机路由模式。")
            }
        } else {
            Text(SubscriptionProblem.selections.message)
        }
        if item.choice.copy == .candidate {
            Text("确认后，完整配置（可能包含密码和密钥）将以明文保存在本机应用私有目录，已排除备份，保留上一版。")
        } else if item.choice.copy == .previous {
            Text("确认回退将交换此订阅的已确认版和上一版。")
        }
        Text("仅更换应用内配置，不连接，也不改写系统隧道。")
        InstrumentActionRow {
            if item.requiresSelectionReset {
                Button("清除此源的选择…") { reset = true }
                    .alert("恢复此订阅的默认选择？", isPresented: $reset) {
                        Button("取消", role: .cancel) {}
                        Button("确认清除", role: .destructive) { complete(item, resetSelections: true) }
                    } message: { Text("只清除\(item.choice.source.title)的策略组选择，不应用候选。请重新审阅，连接后可在策略页重新选择。") }
            } else {
                Button(item.choice.copy == .previous ? "确认离线回退" : "确认离线应用") { complete(item) }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityIdentifier("subscription-confirm")
            }
            Button("返回") { review = nil }
        }.buttonStyle(InstrumentButtonStyle())
    }

    private func preview(_ copy: ProfileSubscriptions.Copy) {
        guard let choice = library.choice(copy) else { return }
        feedback = ""
        Task {
            do { review = try await store.reviewSubscription(choice) }
            catch { feedback = (error as? SubscriptionProblem ?? .storage).message }
        }
    }

    private func complete(_ item: SubscriptionReview, resetSelections: Bool = false) {
        Task {
            do {
                if resetSelections {
                    try await store.resetSubscriptionSelections(item)
                    feedback = "已清除此源的选择，请重新审阅。"
                } else {
                    try await store.confirmSubscription(item)
                    feedback = "已离线应用\(item.choice.source.title)。"
                }
            } catch { feedback = (error as? SubscriptionProblem ?? .storage).message }
            review = nil
        }
    }
}

@MainActor
struct SessionHealthProbes: View {
    let store: ClashNextStore
    @State private var confirmation: UUID?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("自动组定期测速").font(InstrumentType.text(.headline))
            Text("默认关闭。授权后通过 URL-Test、Fallback、LoadBalance 和 Smart 自动组访问配置中的测速地址，每轮结束后等待 300 秒。重载或断开即失效。")
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            if let enabled = store.localHealthProbes, let ticket = store.snapshot?.healthTicket {
                Text("\(store.networkOverview.takeover) / \(enabled ? "本次已授权" : "本次未授权")")
                    .font(InstrumentType.text(.subheadline).bold()).accessibilityIdentifier("session-probes-state")
                if enabled {
                    Button("停止定期测速") { Task { await store.setHealthProbes(false, ticket: ticket) } }
                        .accessibilityIdentifier("session-probes-stop")
                } else {
                    Button("开启定期测速…") { confirmation = ticket }
                        .accessibilityIdentifier("session-probes-start")
                }
            } else {
                Text("未确认当前连接。请检查本地代理或本机系统 VPN 的连接状态。")
                    .font(InstrumentType.text(.caption)).accessibilityIdentifier("session-probes-unavailable")
            }
            if let feedback = store.probeFeedback { Text(feedback).font(InstrumentType.text(.callout)) }
        }
        .buttonStyle(InstrumentButtonStyle())
        .disabled(!store.canChangeProbes)
        .onChange(of: store.snapshot?.healthTicket) { _, current in
            if confirmation != current { confirmation = nil }
        }
        .alert("仅为当前连接开启测速？", isPresented: Binding(
            get: { confirmation != nil }, set: { if !$0 { confirmation = nil } }
        ), presenting: confirmation) { ticket in
            Button("取消", role: .cancel) {}
            Button("仅本次开启") { Task { await store.setHealthProbes(true, ticket: ticket) } }
        } message: { _ in
            Text("立即通过当前连接的自动组访问配置中的测速地址，每轮结束后等待 300 秒。可能访问第三方或局域网，仅在信任当前配置时授权。停止、重载成功或断开即结束，新连接不会继承。")
        }
    }
}
