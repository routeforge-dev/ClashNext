import SwiftUI

private extension DNSField {
    var title: String {
        switch self {
        case .servers: "DNS 上游"
        case .directServers: "直连上游"
        case .defaultServers: "引导 DNS"
        case .hosts: "静态主机映射"
        case .serverPolicy: "按域名选择上游"
        case .listen: "DNS 监听地址"
        case .fakeIPRange: "Fake-IP 地址池 / IPv4"
        case .fakeIPRange6: "Fake-IP 地址池 / IPv6"
        case .fakeIPFilter: "Fake-IP 排除规则"
        }
    }

    var hint: String {
        switch self {
        case .servers, .directServers: "每行一个上游，支持 IP、DoT、DoH、DoQ 和 H3。留空跟随订阅。"
        case .defaultServers: "每行一个数字 IP 或 UDP 地址，用于解析上游域名。"
        case .hosts: "每行一个域名 = IP 或别名，例如 printer.lan = 192.0.2.1。"
        case .serverPolicy: "每行一个域名 = 上游，例如 *.example.org = 192.0.2.53。"
        case .listen: "仅限回环地址和非零端口，如 127.0.0.1:1053 或 [::1]:1053。"
        case .fakeIPRange: "IPv4 网段，例如 198.18.0.0/15。"
        case .fakeIPRange6: "IPv6 网段，例如 fc00::/18。"
        case .fakeIPFilter: "每行一个域名或匹配规则，例如 *.lan。保存空列表将停用订阅的排除规则。"
        }
    }
}

@MainActor
struct DNSSettingRow: View {
    let store: ClashNextStore
    let field: DNSField
    @State private var draft: DNSDraft?
    @State private var failure: String?
    @State private var saved = false

    var body: some View {
        let summary = field.summary(in: store.runtimeSettings)
        let inline = field == .servers && store.runtimeSettings.servers == nil
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text(field.title).font(InstrumentType.text(.subheadline).bold())
                Group {
                    if case .scalar(let key) = field.kind, store.runtimeSettings[keyPath: key] != nil {
                        Text(verbatim: summary).font(.caption.monospaced())
                    } else {
                        Text(summary).instrumentReading(.caption)
                    }
                }.foregroundStyle(InstrumentSecondaryInk()).accessibilityIdentifier("dns-\(field.rawValue)-summary")
            }
            Spacer(minLength: 6)
            if draft == nil && !inline {
                Button(action: reopen) { Image(systemName: "pencil") }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityLabel("编辑\(field.title)")
                    .accessibilityValue(summary)
                    .accessibilityIdentifier("dns-\(field.rawValue)-edit")
                    .help("编辑\(field.title)")
            }
        }
        if inline || draft != nil {
            editor(draft ?? DNSDraft(field, settings: store.runtimeSettings))
        }
        if saved {
            Text(store.settingsAdoption.savedLabel)
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                .accessibilityIdentifier("dns-\(field.rawValue)-saved")
        }
    }

    private func reopen() {
        Task {
            await store.reloadSettings()
            edit()
        }
    }

    private func edit() {
        draft = DNSDraft(field, settings: store.runtimeSettings)
        saved = false
        failure = nil
    }

    @ViewBuilder private func editor(_ current: DNSDraft) -> some View {
        let stale = current.isStale(in: store.runtimeSettings)
        let input = Binding(get: { draft?.text ?? "" }, set: { value in
            if draft == nil { edit() }
            draft?.text = value
            failure = nil
        })
        Text(field.hint).font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
        TextField(field.rawValue, text: input, axis: .vertical)
            .font(.body.monospaced())
            .lineLimit(1...6).autocorrectionDisabled().privacySensitive()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .instrumentField()
            .accessibilityLabel(field.title)
            .accessibilityHint(field.hint)
            .accessibilityIdentifier("dns-\(field.rawValue)")
            .disabled(stale)
        if let message = stale ? DNSDraft.Problem.stale.message : failure {
            Label(message, systemImage: "exclamationmark.square").font(InstrumentType.text(.subheadline))
                .accessibilityIdentifier("dns-\(field.rawValue)-error")
        }
        InstrumentActionRow {
            if stale {
                Button("重新载入", action: reopen).buttonStyle(InstrumentButtonStyle())
            } else {
                Button(field == .servers ? "保存上游" : "保存") { save(draft ?? current, inherit: false) }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityLabel("保存\(field.title)")
                    .accessibilityIdentifier("dns-\(field.rawValue)-save")
                Button("跟随订阅") { save(draft ?? current, inherit: true) }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityLabel("\(field.title)跟随订阅")
                    .accessibilityIdentifier("dns-\(field.rawValue)-inherit")
            }
            if draft != nil {
                Button("取消") { draft = nil; failure = nil }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityLabel("取消编辑\(field.title)")
            }
        }
    }

    private func save(_ current: DNSDraft, inherit: Bool) {
        saved = false
        failure = nil
        Task {
            let accepted = await store.saveSettings { try current.apply(to: &$0, inherit: inherit) }
            if accepted {
                saved = true
                draft = nil
            } else {
                failure = store.settingsFeedback
            }
        }
    }
}
