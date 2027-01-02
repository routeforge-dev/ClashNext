import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct NodeListSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorScheme) private var scheme
    @State private var session = NodeListConversion()
    @State private var picking = false
    @State private var picker: Selection?
    @State private var editingRecipe = false
    @State private var recipeFilename = "nodes"
    private enum Selection { case sources, folder, loadRecipe, saveRecipe }
    @FocusState private var field: Field?
    private enum Field { case filter, exclude, name }

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: editingRecipe ? "RECIPE" : "NODE CONVERSION", section: .subscriptions,
                                  title: editingRecipe ? "处理链" : "节点转换")
                Spacer()
                Button(editingRecipe ? "返回转换" : "处理链") {
                    field = nil
                    editingRecipe.toggle()
                }
                .buttonStyle(InstrumentButtonStyle(selected: !editingRecipe && session.options.useRecipe))
                .accessibilityIdentifier(editingRecipe ? "node-recipe-back" : "node-conversion-recipe")
                .disabled(session.operation != nil || picking)
                Button { reset(); dismiss() } label: { Image(systemName: "xmark") }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityLabel("关闭节点转换")
                    .keyboardShortcut(.cancelAction)
            }
            InstrumentRule()
            if editingRecipe {
                NodeRecipeEditor(options: $session.options, filename: $recipeFilename,
                                 load: { chooseRecipe(.loadRecipe) }, save: { chooseRecipe(.saveRecipe) })
                    .disabled(session.operation != nil || picking)
            } else {
                conversion
            }
            if !session.message.isEmpty {
                Text(session.message).font(InstrumentType.text(.callout)).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("node-conversion-message")
            }
            if session.operation != nil {
                Button("取消") { session.cancel() }.buttonStyle(InstrumentButtonStyle())
            }
        }
        .padding(18)
        .font(InstrumentType.text(.body))
        .foregroundStyle(palette.inkPrimary).background(palette.plane)
        #if os(macOS)
        .frame(width: 560, height: 580)
        #endif
        .privacySensitive()
        .opacity(phase == .active ? 1 : 0)
        .interactiveDismissDisabled(picking || session.operation != nil)
        .fileImporter(isPresented: $picking, allowedContentTypes: picker == .folder || picker == .saveRecipe ? [.folder] : [.data],
                      allowsMultipleSelection: picker == .sources) { result in
            guard let selection = picker else { return }
            picker = nil
            guard case .success(let urls) = result, !urls.isEmpty else { session.pickerFailed(); return }
            switch selection {
            case .sources: session.append(urls)
            case .folder: session.selectFolder(urls.first)
            case .loadRecipe: session.loadRecipe(urls[0])
            case .saveRecipe: session.saveRecipe(in: urls[0], name: recipeFilename)
            }
        } onCancellation: {
            picker = nil
            session.cancel()
        }
        .onChange(of: phase) { _, phase in if phase == .background { reset() } }
        .onDisappear { if !picking { reset() } }
    }

    private func chooseRecipe(_ selection: Selection) {
        session.cancel()
        picker = selection
        picking = true
    }

    private var conversion: some View {
        ScrollViewReader { scroll in
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text("只在本机合并节点，不连接、不应用配置。混合格式请选择逐文件自动识别。UTF-8 文件合计不超过 8 MiB，单份 URI 列表不超过 4 MiB。")
                        .font(InstrumentType.text(.subheadline)).foregroundStyle(InstrumentPalette(isDark: scheme == .dark).inkSecondary)
                    sources
                    InstrumentRule()
                    options
                    InstrumentRule()
                    // Include the primary pill's offset outline in the scroll target.
                    VStack(alignment: .leading, spacing: 12) { result }
                        .padding(.bottom, 8)
                        .id("conversion-result")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .disabled(session.operation != nil || picking)
            }
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: session.summary) { _, summary in
                if summary != nil { scroll.scrollTo("conversion-result", anchor: .bottom) }
            }
            .onChange(of: session.awaitingConfirmation) { _, confirming in
                if confirming { scroll.scrollTo("conversion-result", anchor: .bottom) }
            }
        }
    }

    @ViewBuilder private var sources: some View {
        InstrumentActionRow {
            Button(session.sources.isEmpty ? "添加本地列表…" : "追加列表…") {
                field = nil
                session.cancel()
                picker = .sources
                picking = true
            }
            .buttonStyle(InstrumentButtonStyle(treatment: session.sources.isEmpty ? .primary : .secondary))
            .accessibilityIdentifier("node-conversion-add")
            if !session.sources.isEmpty {
                Button("清空列表") { session.clear() }.buttonStyle(InstrumentButtonStyle())
            }
        }
        ForEach(Array(session.sources.enumerated()), id: \.element.id) { index, source in
            InstrumentActionRow {
                Text("\(index + 1) / 文件 \(source.id) / \(source.bytes) 字节")
                    .font(InstrumentType.text(.subheadline).monospacedDigit())
                Button { session.move(index, by: -1) } label: { Image(systemName: "arrow.up") }
                    .accessibilityLabel("上移第 \(index + 1) 份列表").disabled(index == 0)
                Button { session.move(index, by: 1) } label: { Image(systemName: "arrow.down") }
                    .accessibilityLabel("下移第 \(index + 1) 份列表").disabled(index == session.sources.count - 1)
                Button("移除") { session.remove(index) }.accessibilityLabel("移除第 \(index + 1) 份列表")
            }.buttonStyle(InstrumentButtonStyle())
        }
    }

    @ViewBuilder private var options: some View {
        formats("来源格式", choices: NodeListConversion.Format.sources, selection: $session.options.from)
        formats("目标格式", choices: [.clash, .singbox, .uri, .surge], selection: $session.options.to)
        Group {
            TextField("包含名称（可选正则）", text: $session.options.filter)
                .focused($field, equals: .filter).accessibilityLabel("包含名称正则表达式")
            TextField("排除名称（可选正则）", text: $session.options.exclude)
                .focused($field, equals: .exclude).accessibilityLabel("排除名称正则表达式")
        }
        .instrumentField().autocorrectionDisabled()
        #if os(iOS)
        .textInputAutocapitalization(.never)
        #endif
        .onSubmit { field = field == .filter ? .exclude : nil }
        if session.options.useRecipe {
            Text("处理链已启用 / \(session.options.recipe.steps.count) 步。仅按步骤排序。")
                .font(InstrumentType.text(.headline))
        } else {
            Toggle("按节点名称排序", isOn: $session.options.sort).toggleStyle(InstrumentToggleStyle())
        }
        Toggle("去除名称和内容相同的节点", isOn: $session.options.deduplicate).toggleStyle(InstrumentToggleStyle())
        Text("新文件名").font(InstrumentType.text(.headline))
        HStack {
            TextField("文件名", text: $session.options.name)
                .instrumentField().focused($field, equals: .name).autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .onSubmit { field = nil }
            Text(session.options.suffix)
        }
        if !session.options.validName {
            Text("请输入有效的文件名，不含路径、冒号或开头的点。")
                .font(InstrumentType.text(.callout))
        }
    }

    private func formats(_ label: String, choices: [NodeListConversion.Format],
                         selection: Binding<NodeListConversion.Format>) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(label).font(InstrumentType.text(.headline))
            InstrumentActionRow {
                ForEach(choices, id: \.self) { format in
                    let selected = selection.wrappedValue == format
                    let title = format == .uri && !choices.contains(.auto) ? "URI 列表" : format.title
                    Button(title) { selection.wrappedValue = format }
                        .buttonStyle(InstrumentButtonStyle(selected: selected))
                        .accessibilityLabel(label + "，" + title)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                }
                if !choices.contains(.auto) {
                    Menu(choices.contains(selection.wrappedValue) ? "更多格式" : selection.wrappedValue.title) {
                        ForEach(NodeListConversion.Format.additional, id: \.self) { target in
                            Button(target.title) { selection.wrappedValue = target }
                        }
                    }
                    .accessibilityLabel("更多目标格式，当前" + selection.wrappedValue.title)
                }
            }
        }
    }

    @ViewBuilder private var result: some View {
        if let summary = session.summary {
            Text("预览").font(InstrumentType.text(.headline)).accessibilityAddTraits(.isHeader)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 105), spacing: 10)], spacing: 10) {
                InstrumentFigure(label: "来源", value: String(summary.sources))
                InstrumentFigure(label: "节点", value: String(summary.nodes), prominent: true)
                InstrumentFigure(label: "已过滤", value: String(summary.filtered))
                InstrumentFigure(label: "已去重", value: String(summary.duplicates))
                InstrumentFigure(label: "导出字节", value: String(summary.bytes))
            }.accessibilityIdentifier("node-conversion-summary")
            ForEach(summary.steps, id: \.step) { counts in
                let operation = session.options.recipe.steps[counts.step - 1].op
                VStack(alignment: .leading, spacing: 3) {
                    Text("第 \(counts.step) 步 / \(operation.title)").font(InstrumentType.text(.headline))
                    Text("\(counts.before) → \(counts.after) / 新增 \(counts.after + counts.removed - counts.before) / 移除 \(counts.removed) / 变更 \(counts.changed)")
                        .font(InstrumentType.text(.subheadline).monospacedDigit())
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("node-recipe-counts-\(counts.step)")
            }
            if session.awaitingConfirmation {
                Text("将在所选文件夹中新建「\(session.options.filename)」。文件含明文凭据，请勿共享或放入同步目录。已有文件不会被覆盖。")
                    .font(InstrumentType.text(.callout)).fixedSize(horizontal: false, vertical: true)
            }
            InstrumentActionRow {
                Button("取消") { session.cancel() }.buttonStyle(InstrumentButtonStyle())
                if session.awaitingConfirmation {
                    Button("确认明文导出") {
                        guard phase == .active else { reset(); return }
                        session.confirmExport()
                    }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityIdentifier("node-conversion-confirm")
                } else {
                    Button("选择本地导出文件夹…") {
                        field = nil
                        picker = .folder
                        picking = true
                    }.buttonStyle(InstrumentButtonStyle(treatment: .primary))
                }
            }
        } else {
            Button("预览转换") { field = nil; session.preview() }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                .disabled(session.sources.isEmpty || !session.options.validName)
                .accessibilityIdentifier("node-conversion-preview")
        }
    }

    private func reset() {
        field = nil
        picker = nil
        picking = false
        editingRecipe = false
        recipeFilename = "nodes"
        session.clear()
        session.options = .init()
    }
}
