import SwiftUI

@MainActor
struct NodeRecipeEditor: View {
    @Binding var options: NodeListConversion.Options
    @Binding var filename: String
    let load: () -> Void
    let save: () -> Void
    @State private var expanded: UUID?

    var body: some View {
        ScrollViewReader { reader in
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text("合并和筛选后按顺序处理。只使用本机操作，不执行脚本。停用后保留本次编辑，恢复原有排序选项。")
                        .font(InstrumentType.text(.subheadline))
                    Toggle("启用处理链（\(options.recipe.steps.count) / 32）", isOn: $options.useRecipe)
                        .toggleStyle(InstrumentToggleStyle())
                        .disabled(options.recipe.steps.isEmpty)
                    InstrumentActionRow {
                        Button("载入本地处理链…", action: load)
                            .accessibilityIdentifier("node-recipe-load")
                        Button("清空步骤") { options.clearRecipe() }
                            .disabled(options.recipe.steps.isEmpty)
                            .accessibilityIdentifier("node-recipe-clear")
                    }.buttonStyle(InstrumentButtonStyle())
                    if options.recipe.steps.isEmpty {
                        InstrumentEmpty(message: "添加第一步即可启用处理链，也可载入已保存的步骤。")
                    } else {
                        Text("载入将替换并启用当前步骤。点按步骤可编辑条件。")
                            .font(InstrumentType.text(.subheadline))
                    }
                    ForEach($options.recipe.steps) { $step in
                        if let index = options.recipe.steps.firstIndex(where: { $0.id == step.id }) {
                            row($step, index: index).id(step.id)
                        }
                    }
                    InstrumentRule()
                    addOperation
                    InstrumentRule()
                    saveControls
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.bottom, 8)
            }
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: expanded) { _, id in
                if let id { reader.scrollTo(id, anchor: .top) }
            }
        }
        .autocorrectionDisabled()
        #if os(iOS)
        .textInputAutocapitalization(.never)
        #endif
    }

    private var addOperation: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("添加步骤").font(InstrumentType.text(.headline))
            InstrumentActionRow {
                ForEach(NodeRecipe.Operation.allCases, id: \.self) { op in
                    Button(op.title) { expanded = options.addStep(op) }
                        .accessibilityLabel("添加步骤，" + op.title)
                        .accessibilityIdentifier("node-recipe-add-" + op.rawValue)
                }
            }
            .buttonStyle(InstrumentButtonStyle())
            .disabled(options.recipe.steps.count >= NodeRecipe.maxSteps)
        }
    }

    private var saveControls: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("本机保存").font(InstrumentType.text(.headline))
            Text("只保存步骤，不保存节点或文件路径。请勿填写凭据或选择同步目录。最多 64 KiB，不覆盖已有文件。正则由本机内核在预览时校验。")
                .font(InstrumentType.text(.subheadline))
            HStack {
                TextField("处理链文件名", text: $filename).instrumentField()
                Text(".recipe.json")
            }
            Button("选择本地文件夹并新建…", action: save)
                .buttonStyle(InstrumentButtonStyle())
                .disabled(options.recipe.steps.isEmpty)
                .accessibilityIdentifier("node-recipe-save")
        }
    }

    private func row(_ step: Binding<NodeRecipe.Step>, index: Int) -> some View {
        let item = step.wrappedValue
        let open = expanded == item.id
        return VStack(alignment: .leading, spacing: 8) {
            InstrumentRule()
            InstrumentActionRow {
                Button {
                    expanded = open ? nil : item.id
                } label: {
                    Label("\(index + 1) / \(item.op.title)", systemImage: open ? "chevron.up" : "chevron.down")
                        .monospacedDigit()
                }
                .buttonStyle(InstrumentButtonStyle(selected: open))
                .accessibilityIdentifier("node-recipe-step-\(index + 1)")
                .accessibilityAddTraits(open ? .isSelected : [])
                Button { options.moveStep(index, by: -1) } label: { Image(systemName: "arrow.up") }
                    .accessibilityLabel("上移第 \(index + 1) 步").disabled(index == 0)
                Button { options.moveStep(index, by: 1) } label: { Image(systemName: "arrow.down") }
                    .accessibilityLabel("下移第 \(index + 1) 步").disabled(index == options.recipe.steps.count - 1)
                Button("删除") { options.removeStep(index) }.accessibilityLabel("删除第 \(index + 1) 步")
            }.buttonStyle(InstrumentButtonStyle())
            if open { NodeRecipeFields(step: step) }
            if let issue = item.issue {
                Text("第 \(index + 1) 步：\(issue)").font(InstrumentType.text(.callout))
            }
        }
    }
}

@MainActor
private struct NodeRecipeFields: View {
    @Binding var step: NodeRecipe.Step

    @ViewBuilder var body: some View {
        switch step.op {
        case .keep, .remove, .set:
            conditions
            if step.op == .set {
                InstrumentRule()
                choice("设置 UDP", $step.setUDP, fallback: "不改")
                choice("设置 TFO", $step.setTFO, fallback: "不改")
            }
        case .flag:
            pair($step.removeFlag, first: "添加旗帜前缀", second: "移除旗帜前缀")
            Text("仅按名称中唯一的地区提示处理，不代表实际出口。已有旗帜不会重复添加。")
                .font(InstrumentType.text(.subheadline))
        case .deduplicate:
            pair($step.keepLast, first: "保留首个", second: "保留末个")
            Text("只忽略显示名称。凭据、TLS、依赖等配置必须完全相同才会合并。")
                .font(InstrumentType.text(.subheadline))
        case .prefix, .suffix:
            field(step.op == .prefix ? "前缀文本" : "后缀文本", $step.text)
        case .rename:
            field("名称正则", $step.pattern)
            field("替换文本（按字面替换，可留空）", $step.text)
        case .priority:
            Text("从上到下取首个匹配，未匹配的节点排在最后。")
                .font(InstrumentType.text(.subheadline))
            ForEach($step.priorities) { $priority in
                if let index = step.priorities.firstIndex(where: { $0.id == priority.id }) {
                    HStack {
                        field("优先级 \(index + 1) / 名称正则", $priority.regex)
                        Button { step.priorities.remove(at: index) } label: { Image(systemName: "minus") }
                            .accessibilityLabel("删除优先级 \(index + 1)")
                            .buttonStyle(InstrumentButtonStyle()).disabled(step.priorities.count == 1)
                    }
                }
            }
            Button("添加优先级") { step.priorities.append(.init(regex: "")) }
                .buttonStyle(InstrumentButtonStyle()).disabled(step.priorities.count >= 16)
        case .sort:
            InstrumentActionRow {
                ForEach(NodeRecipe.SortKey.allCases, id: \.self) { key in
                    Button(key.title) { step.by = key }
                        .buttonStyle(InstrumentButtonStyle(selected: step.by == key))
                        .accessibilityAddTraits(step.by == key ? .isSelected : [])
                }
            }
            Toggle("降序排列", isOn: $step.descending).toggleStyle(InstrumentToggleStyle())
        }
    }

    @ViewBuilder private var conditions: some View {
        Text("所有已填条件须同时满足。端口包含边界，来源按当前列表顺序从 1 开始。")
            .font(InstrumentType.text(.subheadline))
        field("地区代码（英文逗号分隔）", $step.regions)
        Text("仅匹配名称中唯一的地区提示，不代表实际出口。代码不分大小写：" + NodeRecipe.regionCodes.joined(separator: ", "))
            .font(InstrumentType.text(.subheadline))
        choice("端点格式有效", $step.endpointValid)
        Text("只检查单播 IP 或 ASCII 主机名及非零端口，不联网测试。")
            .font(InstrumentType.text(.subheadline))
        field("名称正则", $step.name)
        field("协议标记（英文逗号分隔，如 SS,SOCKS5）", $step.protocols)
        HStack {
            field("起始端口", $step.minPort)
            field("结束端口", $step.maxPort)
        }
        field("来源序号", $step.source)
        choice("IPv6 地址", $step.ipv6)
        choice("TLS", $step.tls)
        choice("UDP", $step.udp)
    }

    private func field(_ title: String, _ value: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(InstrumentType.text(.subheadline))
            TextField(title, text: value).instrumentField().accessibilityLabel(title)
        }
    }

    private func pair(_ value: Binding<Bool>, first: String, second: String) -> some View {
        InstrumentActionRow {
            ForEach([false, true], id: \.self) { option in
                let selected = value.wrappedValue == option
                Button(option ? second : first) { value.wrappedValue = option }
                    .buttonStyle(InstrumentButtonStyle(selected: selected))
                    .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
    }

    private func choice(_ title: String, _ value: Binding<Bool?>, fallback: String = "不限") -> some View {
        InstrumentActionRow {
            Text(title).font(InstrumentType.text(.headline))
            ForEach([nil, true, false] as [Bool?], id: \.self) { option in
                let label = option.map { $0 ? "是" : "否" } ?? fallback
                let selected = value.wrappedValue == option
                Button(label) { value.wrappedValue = option }
                    .buttonStyle(InstrumentButtonStyle(selected: selected))
                    .accessibilityLabel(title + "，" + label)
                    .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
    }
}
