import SwiftUI

// The parent repaints live pool counts. Keep an in-flight press on the same
// control until the lookup itself or its selected kind changes.
@MainActor
private struct DNSKindSelector: View, Equatable {
    let lookup: DNSLookup
    let current: DNSQuery.Kind

    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.lookup === rhs.lookup && lhs.current == rhs.current
    }

    var body: some View {
        InstrumentActionRow {
            ForEach(DNSQuery.Kind.allCases, id: \.self) { kind in
                let selected = current == kind
                Button { lookup.type = kind } label: {
                    Text(kind == .reverse ? "Fake-IP 反查" : kind.rawValue)
                        .frame(minHeight: 36).contentShape(Rectangle())
                }
                .buttonStyle(InstrumentButtonStyle(selected: selected))
                .accessibilityActivationPoint(UnitPoint.center)
                .accessibilityAddTraits(selected ? .isSelected : [])
                .accessibilityIdentifier("dns-kind-\(kind.rawValue)")
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("查询类型")
    }
}

@MainActor
struct DNSDiagnosticsPlane: View {
    let store: ClashNextStore
    @FocusState private var editing: Bool

    private var canSubmit: Bool {
        store.canQueryDNS && !store.dnsLookup.running && !store.dnsLookup.name.isEmpty
    }

    private func submit() {
        guard canSubmit else { return }
        editing = false
        Task { await store.runDNSQuery() }
    }

    var body: some View {
        @Bindable var lookup = store.dnsLookup
        InstrumentPlane {
            InstrumentHeading(eyebrow: "DNS LOOKUP", section: .dns, title: "DNS 查询与 Fake-IP")
            LabeledContent("DNS", value: store.snapshot.map { $0.takeover.dns_enabled ? "已启用" : "已关闭" } ?? "等待快照")
            if store.isSystemTunnelConnected || store.isLocalRuntimeRunning {
                LabeledContent("当前策略", value: store.isSystemTunnelConnected ? TakeoverMethod.tun.title : "本地代理")
            } else {
                InstrumentEmpty(message: "请先连接本地代理或系统隧道。")
            }
            DNSKindSelector(lookup: lookup, current: lookup.type).equatable()
            TextField(lookup.type == .reverse ? "Fake-IP 地址" : "域名", text: $lookup.name)
                .font(.body.monospaced())
                .focused($editing)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.asciiCapable)
                #endif
                .submitLabel(.search)
                .onSubmit(submit)
                .instrumentField()
                .accessibilityIdentifier("dns-query-name")
            Button(action: submit) {
                Label(lookup.running ? "查询中…" : "查询", systemImage: "magnifyingglass")
            }
            .buttonStyle(InstrumentButtonStyle(treatment: .primary))
            .disabled(!canSubmit)
            .accessibilityIdentifier("run-dns-query")
            if let failure = lookup.failure {
                Label(failure, systemImage: "exclamationmark.square").font(InstrumentType.text(.subheadline))
            } else if let report = lookup.report {
                result(report)
            }
            if let pool = store.snapshot?.takeover.fake_ip_pool {
                InstrumentRule()
                LabeledContent("IPv4 地址池") { Text("\(pool.ipv4_used) / \(pool.ipv4_capacity)").instrumentReading() }
                LabeledContent("IPv6 地址池") { Text("\(pool.ipv6_used) / \(pool.ipv6_capacity)").instrumentReading() }
            }
        }
    }

    @ViewBuilder private func result(_ report: DNSReport) -> some View {
        InstrumentRule()
        InstrumentBadge(label: report.summary, tone: report.status == .ok ? .healthy : .degraded,
                        textIdentifier: "dns-query-status")
        VStack(alignment: .leading, spacing: 6) {
            if let domain = report.domain { LabeledContent("域名") { Text(verbatim: domain).font(.subheadline.monospaced()) } }
            if let addresses = report.addresses, !addresses.isEmpty {
                LabeledContent(report.type?.rawValue ?? "地址") { Text(verbatim: addresses.joined(separator: "\n")).font(.subheadline.monospaced()) }
            }
            if let source = report.sourceTitle {
                LabeledContent("来源", value: source)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("来源，\(source)")
                    .accessibilityIdentifier("dns-query-source")
            }
            if let ttl = report.ttl { LabeledContent("TTL") { Text("\(ttl) 秒").instrumentReading(.subheadline) } }
            if let elapsed = report.elapsed_ms { LabeledContent("耗时") { Text("\(elapsed) ms").instrumentReading(.subheadline) } }
            if report.type != nil { LabeledContent("已有 Fake-IP") { Text.endpoint(report.fake_ip, missing: "无映射") } }
        }
        .font(InstrumentType.text(.subheadline).monospacedDigit())
        .textSelection(.enabled)
    }
}
