import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct ReviewedDocumentSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorScheme) private var scheme
    @ScaledMetric(relativeTo: .headline) private var figureWidth: CGFloat = 112
    @State private var session: DocumentExportSession

    init(tool: ReviewedDocument.Tool) {
        _session = State(initialValue: DocumentExportSession(tool: tool))
    }

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: session.tool == .artifact ? "ARTIFACTS" : "PROFILE CONVERSION",
                                  section: .subscriptions, title: session.tool.title)
                Spacer()
                Button { session.cancel(); dismiss() } label: { Image(systemName: "xmark") }
                    .buttonStyle(InstrumentButtonStyle())
                    .accessibilityLabel("关闭" + session.tool.title)
                    .accessibilityIdentifier("document-close")
                    .keyboardShortcut(.cancelAction)
            }
            InstrumentRule()
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if session.tool == .profile {
                        formats("来源格式", id: "from", choices: [.clash, .surge, .singbox], selection: $session.from)
                        formats("目标格式", id: "to", choices: [.clash, .singbox], selection: $session.to)
                        InstrumentRule()
                    }
                    if !session.message.isEmpty {
                        Text(session.message).font(InstrumentType.text(.callout))
                            .accessibilityIdentifier("document-message")
                    }
                    if session.operation != nil {
                        cancel
                    } else if let summary = session.summary, let id = session.reviewID {
                        receipt(summary, id: id)
                    } else {
                        inputs
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.bottom, 8)
                .disabled(session.picker != nil)
            }
            .id(session.reviewID)
        }
        .padding(18)
        .font(InstrumentType.text(.body))
        .foregroundStyle(palette.inkPrimary).background(palette.plane)
        #if os(macOS)
        .frame(width: 560, height: 560)
        #endif
        .privacySensitive()
        .opacity(phase == .active ? 1 : 0)
        .interactiveDismissDisabled(session.picker != nil || session.operation != nil)
        .background {
            if let ticket = session.picker {
                DocumentSelection(ticket: ticket, session: session).id(ticket.id)
            }
        }
        .onChange(of: phase) { _, next in
            if next == .background || (next == .inactive && session.picker == nil) { session.cancel() }
        }
        .onDisappear { if session.picker == nil { session.cancel() } }
    }

    private func formats(_ label: String, id: String, choices: [ReviewedDocument.Format],
                         selection: Binding<ReviewedDocument.Format>) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(InstrumentType.text(.headline))
            InstrumentActionRow {
                ForEach(choices, id: \.self) { format in
                    let selected = selection.wrappedValue == format
                    Button(format.title) { selection.wrappedValue = format }
                        .buttonStyle(InstrumentButtonStyle(selected: selected))
                        .accessibilityLabel(label + "，" + format.title)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                        .accessibilityIdentifier("document-" + id + "-" + format.rawValue)
                }
            }
        }
    }

    @ViewBuilder private var inputs: some View {
        let artifact = session.tool == .artifact
        Text(artifact ? "选择一份本地 JSON 模板（version 为 1，最多 16 MiB）。按 artifact.kind 生成文件。" :
             "选择单份完整配置（UTF-8，最多 \(ProfileInspector.maximumSizeMiB) MiB）。同时核对策略组、规则和网络设置，不能保留时停止转换。")
            .font(InstrumentType.text(.subheadline))
        Button(artifact ? "选择模板并审阅…" : "选择配置并审阅…") { session.chooseInput() }
            .buttonStyle(InstrumentButtonStyle(treatment: .primary))
            .accessibilityIdentifier("document-input")
        Text("仅在本机处理，不联网、不应用。审阅不会写入文件。")
            .font(InstrumentType.text(.callout)).foregroundStyle(InstrumentSecondaryInk())
        InstrumentRule()
        Text("审阅离线示例").font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
        if artifact {
            InstrumentActionRow {
                ForEach([ReviewedDocument.Kind.ruleSet, .module, .subscription], id: \.self) { kind in
                    Button(kind.title) { session.preview(.example(kind.example)) }
                        .buttonStyle(InstrumentButtonStyle())
                        .accessibilityLabel("审阅" + kind.title + "示例")
                        .accessibilityIdentifier("document-example-" + kind.rawValue)
                }
            }
            Group {
                Text("规则集 / rule-set：填写 behavior、format 和不带策略的 rules。支持文本或 JSON。")
                Text("模块 / module：填写 name 和带策略的 rules，可附 hosts。不支持脚本或拦截。")
                Text("订阅配置 / subscription：填写 selector、输出为 Clash 的 nodes 和有序 rules，生成完整配置。")
            }.font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentSecondaryInk())
        } else {
            Button("示例：\(session.from.title) → \(session.to.title)") { session.preview(.example(session.from.example)) }
                .buttonStyle(InstrumentButtonStyle())
                .accessibilityIdentifier("document-example-profile")
        }
    }

    @ViewBuilder private func receipt(_ summary: ReviewedDocument.Summary, id: UUID) -> some View {
        let title = summary.kind?.title ?? (session.to.title + " 完整配置")
        Text((session.isExample ? "示例 / " : "审阅 / ") + title)
            .font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
            .accessibilityIdentifier("document-result-" + (summary.kind?.rawValue ?? "profile"))
        LazyVGrid(columns: [GridItem(.adaptive(minimum: min(figureWidth, 200)), spacing: 10)], spacing: 10) {
            InstrumentFigure(label: "节点", value: String(summary.nodes))
            if let groups = summary.groups { InstrumentFigure(label: "策略组", value: String(groups)) }
            InstrumentFigure(label: "规则", value: String(summary.rules))
            InstrumentFigure(label: "导出字节", value: String(summary.bytes), prominent: true)
        }
        InstrumentRule()
        Text(session.awaitingConfirmation ? "已选择文件夹。确认后将复核本次审阅，新建自动命名的私有文件，不覆盖已有文件。" :
             "文件可能含明文凭据。请选择本机私有文件夹，避开共享和同步目录。")
            .font(InstrumentType.text(.callout))
        InstrumentActionRow {
            cancel
            if session.awaitingConfirmation {
                Button("确认明文导出") {
                    guard phase == .active else { session.cancel(); return }
                    session.confirm(id)
                }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityIdentifier("document-confirm")
            } else {
                Button("选择本地文件夹…") { session.chooseFolder(for: id) }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .accessibilityIdentifier("document-folder")
            }
        }
    }

    private var cancel: some View {
        Button("取消") { session.cancel() }.buttonStyle(InstrumentButtonStyle())
            .accessibilityIdentifier("document-cancel")
    }
}

// Give each presentation its own immutable ticket, including cancellation callbacks.
@MainActor
private struct DocumentSelection: View {
    let ticket: DocumentExportSession.Picker
    let session: DocumentExportSession
    @State private var presented = false

    var body: some View {
        Color.clear
            .onAppear { presented = true }
            .fileImporter(isPresented: $presented, allowedContentTypes: ticket.folder ? [.folder] : [.data],
                          allowsMultipleSelection: false) { result in
                guard case .success(let urls) = result, urls.count == 1 else {
                    session.complete(ticket, url: nil, failed: true)
                    return
                }
                session.complete(ticket, url: urls[0])
            } onCancellation: {
                session.complete(ticket, url: nil)
            }
    }
}
