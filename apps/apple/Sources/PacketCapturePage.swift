import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct NetworkTestPage: View {
    let store: ClashNextStore
    @State private var testingDNS = false

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "NETWORK TESTS", section: .test, title: "连接与解析")
            Text("测速要先连接并确认地址。隔离 DNS 自测比较两种解析模式，不联网、不抓包。")
            InstrumentActionRow {
                MeasurementButton(store: store)
                Button("DNS 自测…") { testingDNS = true }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("test-dns")
            }
        }
        .sheet(isPresented: $testingDNS) { DNSLabSheet(sample: false) }
        InstrumentPlane {
            InstrumentHeading(eyebrow: "ROUTING TESTS", section: .test, title: "路径与策略")
            if store.snapshot?.capabilities?.path_probe == true {
                Text("在节点详情查看实测路径。路由追踪解释目标命中的规则和出站链路。")
            } else {
                Text("当前无逐跳探测权限或能力。可用路由追踪查看规则命中和出站链路，不代表物理路径。")
            }
            InstrumentActionRow {
                Button("路由追踪") { store.selectedSection = .advanced }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("test-trace")
                Button("节点路径") { store.selectedSection = .nodes }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("test-path")
                Button("节点测速") { store.selectedSection = .speed }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("test-speed")
                Button("查看策略组") { store.selectedSection = .policies }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("test-policies")
            }
        }
        InstrumentPlane { SessionHealthProbes(store: store) }
    }
}

@MainActor
struct PacketCapturePage: View {
    let store: ClashNextStore
    @Environment(\.scenePhase) private var phase
    @State private var panel = TUNHeaderPanel()
    @State private var sampling = false
    @State private var picking = false
    @State private var pendingFile: String?
    @State private var attached: UUID?

    private var session: UUID? {
        guard store.selectedSection == .capture, phase != .background, !sampling else { return nil }
        return store.headerSession
    }

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "TUN HEADERS", section: .capture, title: "当前 TUN 抓包")
            if let session {
                if let reading = panel.reading {
                    controls(reading).disabled(panel.busy || picking)
                } else if panel.operation == nil {
                    Button("重新读取") { open(session) }.buttonStyle(InstrumentButtonStyle())
                } else { Text("正在读取当前隧道的抓包状态…") }
                if !panel.message.isEmpty {
                    Text(panel.message).font(InstrumentType.text(.callout)).accessibilityIdentifier("tun-capture-message")
                }
                Text("离开页面或转入后台会请求清除记录。只处理本应用已接管的 TUN 包，不读取物理网卡，不解密 TLS。")
                    .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            } else {
                Text("未确认已授权并连接的本机 ClashNext 系统 VPN。仅本地端口不能抓取 TUN 包。可使用下方隔离样例。")
                    .accessibilityIdentifier("tun-capture-unavailable")
                Text(store.systemTunnelStatusLabel).font(InstrumentType.text(.callout))
                Button("重新读取状态") { Task { await store.refreshTunnelPreferences() } }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("tun-capture-refresh")
            }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder], allowsMultipleSelection: false) { result in
            defer { pendingFile = nil }
            guard let pendingFile, pendingFile == panel.filename else { return }
            guard case .success(let urls) = result, let folder = urls.first else { panel.pickerFailed(); return }
            panel.selectFolder(folder, for: pendingFile)
        } onCancellation: { pendingFile = nil }
        .task(id: session) { [session] in
            guard !Task.isCancelled else { return }
            if session != attached {
                reset()
                if let session { open(session) }
            }
            guard session != nil else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(3)) } catch { return }
                panel.refresh()
            }
        }
        .onDisappear { if !picking { reset() } }
        InstrumentPlane {
            InstrumentHeading(eyebrow: "ISOLATED SAMPLE", section: .capture, title: "隔离样例抓包")
            Text("只抓取隔离 DNS 引擎的一次请求和应答，可保存为 PCAP。无需系统 VPN，不包含当前连接。")
            Button("抓取隔离样例…") { sampling = true }
                .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("capture-sample")
                .disabled(panel.busy || panel.reviewing || (panel.reading.map { $0.status != .idle } ?? false))
        }
        .sheet(isPresented: $sampling) { DNSLabSheet(sample: true) }
    }

    private func open(_ observer: UUID) {
        attached = observer
        panel.open { [store] page, command in
            await store.sendHeaderCommand(command, observer: observer, panel: page)
        }
    }

    private func reset() {
        pendingFile = nil
        picking = false
        attached = nil
        panel.close()
    }

    @ViewBuilder private func controls(_ reading: TUNReading) -> some View {
        switch reading.status {
        case .idle:
            if panel.reviewing {
                Text("确认有权抓取此对端的 \(panel.draft.transport.rawValue.uppercased()) \(panel.draft.direction.title)流量？")
                    .font(InstrumentType.text(.headline))
                Text("记录包含通信双方的 IP、端口和固定包头，不含正文。最多 60 秒或 256 包，先到即停。只在内存中保留，导出时才写入本地文件。")
                InstrumentActionRow {
                    Button("取消") { panel.cancelReview() }.buttonStyle(InstrumentButtonStyle())
                        .accessibilityIdentifier("tun-capture-cancel")
                    Button("同意并开始") { if phase == .active { panel.confirm() } }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityIdentifier("tun-capture-confirm")
                }
            } else { filter }
        case .recording:
            Text("抓包中  \(reading.packets) / 256 包").instrumentReading().accessibilityIdentifier("tun-capture-count")
            Text("最长 60 秒。忙时可能丢包。停止后可另存为 PCAP。")
            InstrumentActionRow {
                Button("停止抓包") { panel.stop() }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityIdentifier("tun-capture-stop")
                clear
            }
        case .stopped:
            let reason = reading.reason == .limit ? "已达包数上限" : (reading.reason == .timeout ? "已到时限" : "已停止")
            Text("\(reason)  \(reading.packets) / 256 包").instrumentReading().accessibilityIdentifier("tun-capture-count")
            if panel.confirmingExport, let filename = panel.filename {
                Text("文件含 IP 和端口。确认所选文件夹是本机私有目录。将新建「\(filename)」，不覆盖已有文件。")
                InstrumentActionRow {
                    Button("取消导出") { panel.selectFolder(nil, for: filename) }.buttonStyle(InstrumentButtonStyle())
                    Button("确认导出") { if phase == .active { panel.confirmExport() } }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary)).accessibilityIdentifier("tun-capture-save")
                }
            } else {
                if reading.packets == 0 { Text("没有匹配包，不能导出。清除后可调整筛选条件。") }
                InstrumentActionRow {
                    if let filename = panel.filename {
                        Button("导出 PCAP…") { pendingFile = filename; picking = true }
                            .buttonStyle(InstrumentButtonStyle(treatment: .primary)).accessibilityIdentifier("tun-capture-export")
                    }
                    clear
                }
            }
        }
    }

    private var clear: some View {
        Button("清除抓包") { panel.clear() }.buttonStyle(InstrumentButtonStyle())
            .accessibilityIdentifier("tun-capture-clear")
    }

    private var filter: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("尚未抓包。仅限一个已获授权的对端，输入内容会隐藏。")
            Text("对端 IP").font(InstrumentType.text(.subheadline).bold())
            SecureField("单个 IPv4 或 IPv6 地址", text: $panel.draft.address)
                .privacySensitive().frame(minHeight: 44).accessibilityIdentifier("tun-capture-peer")
                #if os(iOS)
                .keyboardType(.asciiCapable).textInputAutocapitalization(.never)
                #endif
            Text("对端端口").font(InstrumentType.text(.subheadline).bold())
            SecureField("1–65535", text: $panel.draft.port)
                .privacySensitive().frame(minHeight: 44).accessibilityIdentifier("tun-capture-port")
                #if os(iOS)
                .keyboardType(.numberPad)
                #endif
            Picker("协议", selection: $panel.draft.transport) {
                ForEach(HeaderFilter.Transport.allCases, id: \.self) { Text($0.rawValue.uppercased()).tag($0) }
            }.pickerStyle(.segmented)
            Picker("方向", selection: $panel.draft.direction) {
                ForEach(HeaderFilter.Direction.allCases, id: \.self) { Text($0.title).tag($0) }
            }.pickerStyle(.segmented)
            Text("出站：主机进入引擎。入站：引擎返回主机。仅记录固定包头，最多 60 秒或 256 包。")
                .font(InstrumentType.text(.callout)).foregroundStyle(InstrumentSecondaryInk())
            if !panel.draft.address.isEmpty && !panel.draft.port.isEmpty && panel.draft.number == nil {
                Text("请使用单个数字 IP 和 1–65535 的端口，不能使用主机名、网段、组播或通配地址。")
                    .font(InstrumentType.text(.callout))
            }
            Button("开始抓包…") { panel.review() }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary)).disabled(panel.draft.number == nil)
                .accessibilityIdentifier("tun-capture-start")
        }.textFieldStyle(.plain).autocorrectionDisabled()
    }
}
