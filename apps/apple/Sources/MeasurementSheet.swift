import SwiftUI

@MainActor
struct MeasurementButton: View {
    let store: ClashNextStore
    var node: String? = nil
    @State private var presented = false

    var body: some View {
        Button(node == nil ? "连通性与批量测速…" : "测试此节点…") { presented = true }
            .buttonStyle(InstrumentButtonStyle(treatment: .primary))
            .accessibilityIdentifier("measure-open")
            .sheet(isPresented: $presented) { MeasurementSheet(store: store, node: node) }
    }
}

@MainActor
private struct MeasurementSheet: View {
    let store: ClashNextStore
    let node: String?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: "CONNECTIVITY", section: .test, title: "连通性与批量测速")
                Spacer()
                Button { dismiss() } label: { Image(systemName: "xmark") }
                    .buttonStyle(InstrumentButtonStyle()).keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("measure-close").accessibilityLabel("关闭测速面板")
            }
            InstrumentRule()
            ScrollView {
                if phase != .background, let session = store.measurementSession {
                    MeasurementControls(store: store, session: session, initialNode: node).id(session)
                } else {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(store.kernelBlock == .blocked ? "当前流量已阻断。请先排除故障。" : "未确认本机连接。请先连接本地端口或授权本应用的系统 VPN。")
                            .accessibilityIdentifier("measure-unavailable")
                        Text("不连接时，可返回测试页使用隔离 DNS 自测或离线规则追踪。")
                        Button("重新读取连接") { Task { await store.refreshLiveSnapshot() } }
                            .buttonStyle(InstrumentButtonStyle())
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
            }.scrollDismissesKeyboard(.interactively)
        }
        .padding(18).font(InstrumentType.text(.body))
        .foregroundStyle(palette.inkPrimary).background(palette.plane)
        #if os(macOS)
        .frame(width: 580, height: 560)
        #endif
    }
}

@MainActor
private struct MeasurementControls: View {
    let store: ClashNextStore
    let session: MeasurementSession
    let initialNode: String?
    @Environment(\.scenePhase) private var phase
    @State private var page: MeasurementPage?
    @State private var target: String? = "DIRECT"
    @State private var nodes: [String] = []
    @State private var address = ""
    @State private var checkExit = false
    @State private var exitAddress = ""
    @State private var consent: MeasurementRequest?
    @State private var reveal = false
    @State private var preview: MeasurementReport?
    @State private var confirmCopy = false
    @State private var busy = false
    @State private var attached = false
    @State private var feedback = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(store.networkOverview.takeover + " / 单次测试")
                .font(InstrumentType.text(.subheadline).bold())
            if !feedback.isEmpty {
                Text(feedback).font(InstrumentType.text(.callout)).accessibilityIdentifier("measure-message")
            }
            if let page {
                if let consent {
                    review(consent).privacySensitive()
                } else if let preview {
                    report(preview, page: page)
                } else {
                    summary(page)
                    if page.phase == .idle {
                        setup(page)
                    } else if page.phase != .running {
                        DisclosureGroup("发起新测试") {
                            VStack(alignment: .leading, spacing: 12) { setup(page) }.padding(.top, 8)
                        }
                    }
                    if !page.results.isEmpty { readings(page) }
                }
            } else if !busy {
                Button("重新读取测试状态") { submit(.status) }.buttonStyle(InstrumentButtonStyle())
            } else { Text("正在读取测试状态…") }
        }
        .disabled(busy)
        .frame(maxWidth: .infinity, alignment: .leading)
        .task {
            attached = true
            target = initialNode ?? "DIRECT"
            nodes = store.snapshot?.nodes.keys.filter { $0 != "DIRECT" && $0 != "REJECT" }.sorted() ?? []
            await execute(.status)
        }
        .onDisappear { attached = false }
        .task(id: page?.revision) {
            // Keep a displayed report bound to its batch even after completion
            // (for example, a memory warning can revoke it). Never block Stop
            // on a poll, or let a late read replace a mutation's reply.
            while let current = page, current.phase != .idle, !Task.isCancelled {
                let interval: Duration = current.phase == .running ? .milliseconds(500) : .seconds(3)
                do { try await Task.sleep(for: interval) } catch { return }
                guard !busy, page?.offset == current.offset else { continue }
                let data = await store.measure(.init(op: .status, offset: current.offset), session: session)
                guard !Task.isCancelled, attached, !busy, page?.revision == current.revision,
                      page?.offset == current.offset else { continue }
                guard let latest = MeasurementPage.decode(data, offset: current.offset), latest.revision == current.revision else {
                    fail(data)
                    return
                }
                if latest.completed != current.completed || latest.phase != current.phase { page = latest }
            }
        }
    }

    @ViewBuilder private func summary(_ value: MeasurementPage) -> some View {
        let remaining = value.total - value.completed
        HStack {
            Text(value.phase.title).font(InstrumentType.text(.headline)).accessibilityIdentifier("measure-phase")
            Spacer()
            Text("\(value.completed) / \(value.total)").font(InstrumentPalette.saira(24, width: 112)).monospacedDigit()
                .accessibilityLabel("已测 \(value.completed)，共 \(value.total)")
        }
        if value.total > 0 {
            ProgressView(value: Double(value.completed), total: Double(value.total)).tint(.primary)
            if remaining > 0 {
                Text(value.phase == .cancelled ? "已取消 \(remaining) 项，未取得结果。" : "还有 \(remaining) 项未完成。关闭面板不会停止，请点停止测试。")
                    .font(InstrumentType.text(.caption))
            }
            InstrumentActionRow {
                if value.phase == .running {
                    Button("停止测试") { submit(.init(op: .cancel, revision: value.revision)) }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary)).accessibilityIdentifier("measure-stop")
                } else {
                    Button("清空结果") { submit(.init(op: .clear, revision: value.revision)) }
                        .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("measure-clear")
                }
                if value.canReport {
                    Button("查看脱敏报告") { submit(.init(op: .report, revision: value.revision)) }
                        .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("measure-report")
                }
            }
            InstrumentRule()
        }
    }

    @ViewBuilder private func setup(_ value: MeasurementPage) -> some View {
        Picker("测试范围", selection: $target) {
            Text("直连 / DIRECT").tag(Optional("DIRECT"))
            Text("全部代理节点").tag(String?.none)
            ForEach(nodes, id: \.self) { name in Text(verbatim: name).tag(Optional(name)) }
        }.pickerStyle(.menu).privacySensitive().accessibilityIdentifier("measure-scope")
        field("测试地址（HTTP 或 HTTPS）", text: $address, id: "measure-url")
        Toggle("额外请求出口检查服务", isOn: $checkExit).toggleStyle(InstrumentToggleStyle())
            .accessibilityIdentifier("measure-exit")
        if checkExit {
            field("返回出口 IP 的 HTTP(S) 地址", text: $exitAddress, id: "measure-exit-url")
        }
        Text("每项限时 5 秒。全部测速按顺序访问，最多 256 个代理节点。请勿填写账号、密码或密钥。")
            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
        Button("核对本次请求…") {
            feedback = ""
            let request = MeasurementRequest(op: .begin, revision: value.revision, url: address, target: target,
                                             exit_url: checkExit ? exitAddress : nil, all: target == nil ? true : nil)
            guard validURL(address), !checkExit || validURL(exitAddress), request.encoded() != nil else {
                feedback = "请输入有效的 HTTP(S) 地址，不含用户信息、空白或片段，每个地址最多 1024 字节。"
                return
            }
            consent = request
        }
        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
        .disabled(address.isEmpty || (checkExit && exitAddress.isEmpty) || !store.profileReadyToStart)
        .accessibilityIdentifier("measure-review")
    }

    private func validURL(_ text: String) -> Bool {
        guard text.utf8.count <= 1024, !text.contains(where: { $0.isWhitespace || $0.isNewline }),
              let url = URLComponents(string: text), let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http", let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil, url.fragment == nil, url.port != 0 else { return false }
        return true
    }

    private func field(_ title: String, text: Binding<String>, id: String) -> some View {
        TextField(title, text: text).autocorrectionDisabled()
            #if os(iOS)
            .keyboardType(.URL).textInputAutocapitalization(.never)
            #endif
            .instrumentField().privacySensitive().accessibilityIdentifier(id)
    }

    @ViewBuilder private func review(_ request: MeasurementRequest) -> some View {
        Text("仅允许本次访问？").font(InstrumentType.text(.headline))
        Text(verbatim: "范围：" + (request.target ?? "全部代理节点（上限 256 个）"))
        Text(verbatim: "测试地址：" + (request.url ?? ""))
        if let extra = request.exit_url {
            Text(verbatim: "出口检查：" + extra)
            Text("测速成功后还会向该服务请求出口 IP。该服务将看到实际出口。")
        } else { Text("不检查出口 IP。") }
        Text("这些地址可能属于局域网或第三方。仅在信任地址和节点时允许。开始后将替换上一次测试结果，不会开启定期测速。")
            .font(InstrumentType.text(.callout))
        InstrumentActionRow {
            Button("返回修改") { consent = nil }.buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("measure-back")
            Button(request.exit_url == nil ? "允许并开始" : "允许测速和检查出口") {
                consent = nil
                submit(request)
            }.buttonStyle(InstrumentButtonStyle(treatment: .primary)).accessibilityIdentifier("measure-confirm")
        }
    }

    @ViewBuilder private func readings(_ value: MeasurementPage) -> some View {
        InstrumentRule()
        Toggle("显示私有节点名和出口", isOn: $reveal).toggleStyle(InstrumentToggleStyle())
        InstrumentActionRow {
            Button("上一页") { submit(.init(op: .status, offset: value.offset - MeasurementPage.size)) }
                .disabled(value.offset == 0).accessibilityIdentifier("measure-prev")
            Text("\(value.offset + 1)–\(value.offset + value.results.count) / \(value.completed)").monospacedDigit()
            Button("下一页") { submit(.init(op: .status, offset: value.offset + MeasurementPage.size)) }
                .disabled(value.offset + MeasurementPage.size >= value.completed).accessibilityIdentifier("measure-next")
        }.buttonStyle(InstrumentButtonStyle())
        ForEach(value.results) { row in
            InstrumentRule()
            Text("#\(row.id + 1) / \(row.sample.result.title)").font(InstrumentType.text(.headline).monospacedDigit())
            if reveal { Text(verbatim: row.name).privacySensitive() }
            Text("握手 \(InstrumentFormat.rtt(row.sample.handshake_ms))  /  端到端 \(InstrumentFormat.rtt(row.sample.delay_ms))")
                .font(InstrumentType.text(.subheadline).monospacedDigit())
            if let ip = row.exitIP {
                Text(verbatim: reveal ? "出口：" + ip : "出口已核验 / 已隐藏").privacySensitive()
            } else {
                Text(value.exit_requested && row.sample.result == .ok ? "出口检查失败" : "出口未测")
            }
        }
    }

    @ViewBuilder private func report(_ value: MeasurementReport, page: MeasurementPage) -> some View {
        Text("脱敏报告 / \(value.completed) 条").font(InstrumentType.text(.headline))
        Text("只含本次状态、数量、序号、结果、耗时及是否检查和观测到出口。未包含节点名、地址或出口 IP。")
        InstrumentActionRow {
            Button("返回结果") { preview = nil; feedback = "" }.buttonStyle(InstrumentButtonStyle())
            Button("复制脱敏报告…") { confirmCopy = true }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary)).accessibilityIdentifier("measure-copy")
        }
        .alert("复制到系统剪贴板？", isPresented: $confirmCopy) {
            Button("取消", role: .cancel) {}
            Button("确认复制") { submit(.init(op: .report, revision: page.revision), copy: true) }
        } message: { Text("其他应用可能读取剪贴板。复制前将再次核对当前连接和测试结果。") }
        if let json = value.json() {
            Text(verbatim: json).font(.footnote.monospaced()).textSelection(.disabled).accessibilityIdentifier("measure-preview")
        }
    }

    private func submit(_ request: MeasurementRequest, copy: Bool = false) {
        Task { await execute(request, copy: copy) }
    }

    private func execute(_ request: MeasurementRequest, copy: Bool = false) async {
        guard !busy, attached, phase != .background else { return }
        busy = true
        defer { busy = false }
        feedback = ""
        let data = await store.measure(request, session: session)
        guard !Task.isCancelled, attached, phase != .background, session == store.measurementSession else { return }
        if request.op == .report {
            guard let page, page.revision == request.revision, let report = MeasurementReport.project(data, matching: page) else {
                fail(data)
                return
            }
            if copy {
                guard preview == report, let text = report.json() else { fail(nil); return }
                feedback = InstrumentFormat.copyToClipboard(text) ? "已复制脱敏报告。" : "未能复制报告，请检查剪贴板权限。"
            } else { preview = report }
            return
        }
        guard let next = MeasurementPage.decode(data, offset: request.offset ?? 0),
              request.offset == nil || page?.revision == next.revision else { fail(data); return }
        if next.revision != page?.revision { reveal = false }
        if request.op == .clear { address = ""; exitAddress = ""; checkExit = false; target = "DIRECT" }
        page = next
    }

    private func fail(_ data: Data?) {
        page = nil
        consent = nil
        preview = nil
        confirmCopy = false
        reveal = false
        let object = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
        switch object?["status"] as? String {
        case "empty": feedback = "当前连接没有代理节点。可选择直连。"
        case "limit": feedback = "节点数量或名称超出限制，请选择单个节点。"
        case "invalid": feedback = "请求无效，请核对范围和地址。"
        default: feedback = "未确认操作。连接或测试可能已变化，请重新读取状态。若无法停止，请断开连接。"
        }
    }
}

private extension MeasurementPhase {
    var title: String {
        switch self {
        case .idle: "未测"
        case .running: "正在测试"
        case .complete: "测试完成"
        case .cancelled: "已取消"
        }
    }
}

private extension MeasurementSample.Outcome {
    var title: String {
        switch self {
        case .ok: "成功"
        case .timeout: "超时"
        case .tls: "TLS 握手失败"
        case .rejected: "请求被拒绝"
        case .connect: "连接失败"
        case .invalid: "节点或地址无效"
        case .http: "HTTP 响应失败"
        }
    }
}
