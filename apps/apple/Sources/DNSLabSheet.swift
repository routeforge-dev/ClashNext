import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct DNSLabSheet: View {
    let sample: Bool
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorScheme) private var scheme
    @State private var lab = DNSLab()
    @State private var picking = false
    @State private var pendingFile: String?

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: sample ? "ISOLATED SAMPLE" : "DNS TEST", section: sample ? .capture : .test,
                                  title: sample ? "隔离样例抓包" : "DNS 自测")
                Spacer()
                Button { reset(); dismiss() } label: { Image(systemName: "xmark") }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityLabel(sample ? "关闭样例抓包" : "关闭 DNS 自测")
                    .accessibilityIdentifier("dns-lab-close").keyboardShortcut(.cancelAction)
                    .disabled(lab.writing || picking)
            }
            InstrumentRule()
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text("仅在应用内的隔离 TUN 引擎测试 DNS。不联网，不修改配置，不测试当前连接或实际出口。")
                        .font(InstrumentType.text(.subheadline)).foregroundStyle(palette.inkSecondary)
                    InstrumentActionRow {
                        ForEach(DNSLab.Mode.allCases, id: \.self) { mode in
                            let selected = lab.mode == mode
                            Button(mode.title) { lab.select(mode) }
                                .buttonStyle(InstrumentButtonStyle(selected: selected))
                                .accessibilityLabel("自测解析模式，" + mode.title)
                                .accessibilityAddTraits(selected ? .isSelected : [])
                                .accessibilityIdentifier("dns-lab-\(mode.rawValue)")
                        }
                    }.disabled(lab.writing)
                    Text(lab.mode == .fakeIP ? "Fake-IP 返回临时映射地址。" : "Redir-Host 返回本地测试记录的地址。")
                        .font(InstrumentType.text(.callout))
                    controls
                    if !lab.message.isEmpty {
                        Text(lab.message).font(InstrumentType.text(.callout))
                            .accessibilityIdentifier("dns-lab-message")
                    }
                    if let report = lab.report {
                        InstrumentRule()
                        result(report)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.bottom, 8)
                .disabled(picking)
            }
        }
        .padding(18)
        .font(InstrumentType.text(.body))
        .foregroundStyle(palette.inkPrimary).background(palette.plane)
        #if os(macOS)
        .frame(width: 560, height: 480)
        #endif
        .interactiveDismissDisabled(lab.writing || picking)
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder], allowsMultipleSelection: false) { result in
            defer { pendingFile = nil }
            guard let pendingFile, pendingFile == lab.filename else { return }
            guard case .success(let urls) = result, let folder = urls.first else { lab.pickerFailed(); return }
            lab.selectFolder(folder)
        } onCancellation: {
            pendingFile = nil
        }
        .onChange(of: phase) { _, state in if state == .background { reset() } }
        .onDisappear { if !picking { reset() } }
    }

    @ViewBuilder private var controls: some View {
        if sample && lab.confirmingCapture {
            Text("仅抓取本次隔离 DNS 请求和应答，含样例地址和 DNS 正文，不抓取设备流量。导出前只保留在内存中。")
                .font(InstrumentType.text(.callout))
            InstrumentActionRow {
                Button("取消") { lab.clear() }.buttonStyle(InstrumentButtonStyle())
                    .accessibilityIdentifier("dns-lab-cancel")
                Button("同意并开始") { lab.test(capture: true) }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityIdentifier("dns-lab-confirm")
            }
        } else if lab.operation != nil {
            if !lab.writing {
                Button("取消测试") { lab.clear() }.buttonStyle(InstrumentButtonStyle())
                    .accessibilityHint("丢弃此次结果，不保留抓包。")
            }
        } else if !lab.confirmingExport {
            InstrumentActionRow {
                if sample {
                    Button("抓取样例…") { lab.requestCapture() }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityIdentifier("dns-lab-capture")
                } else {
                    Button("开始测试") { lab.test() }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityHint("仅测试，不抓包。")
                        .accessibilityIdentifier("dns-lab-test")
                }
            }
            if lab.report == nil {
                if lab.message.isEmpty {
                    Text(sample ? "请选择解析模式，确认后仅抓取这一次样例。" : "请选择解析模式，再开始测试。自测不会抓包。")
                        .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                } else {
                    Button("清除提示") { lab.clear() }.buttonStyle(InstrumentButtonStyle())
                }
            }
        }
    }

    private func reading(_ title: String, _ value: String, _ id: String) -> some View {
        let label = Text(title).accessibilityHidden(true)
        let number = Text(verbatim: value).instrumentReading()
            .accessibilityLabel(Text(verbatim: title + "，" + value))
            .accessibilityIdentifier("dns-lab-" + id)
        return ViewThatFits(in: .horizontal) {
            HStack { label; Spacer(minLength: 8); number }
            VStack(alignment: .leading, spacing: 4) { label; number }
        }
    }

    @ViewBuilder private func result(_ report: DNSLab.Report) -> some View {
        InstrumentBadge(label: report.mode.title + (sample ? " 样例已抓取" : " 自测成功"), tone: .healthy, textIdentifier: "dns-lab-status")
        reading("应答地址", report.address, "address")
        reading("自测耗时", "\(report.elapsedMicroseconds) µs", "elapsed")
        reading("抓包数量", "\(report.packets) 包", "packets")
        if lab.confirmingExport, let filename = lab.filename {
            Text("在所选本地文件夹中新建「\(filename)」，不覆盖已有文件。")
                .font(InstrumentType.text(.callout))
            InstrumentActionRow {
                Button("取消导出") { lab.selectFolder(nil) }.buttonStyle(InstrumentButtonStyle())
                Button("确认导出") {
                    guard phase == .active else { return }
                    lab.confirmExport()
                }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityIdentifier("dns-lab-export-confirm")
            }
        } else if !lab.writing {
            InstrumentActionRow {
                Button("清除") { lab.clear() }.buttonStyle(InstrumentButtonStyle())
                    .accessibilityIdentifier("dns-lab-clear")
                if let filename = lab.filename {
                    Button("导出 PCAP…") {
                        pendingFile = filename
                        picking = true
                    }.buttonStyle(InstrumentButtonStyle())
                        .accessibilityHint("选择本地文件夹，确认后另存为新文件。")
                        .accessibilityIdentifier("dns-lab-export")
                }
            }
        }
    }

    private func reset() {
        pendingFile = nil
        picking = false
        lab.clear()
    }
}
