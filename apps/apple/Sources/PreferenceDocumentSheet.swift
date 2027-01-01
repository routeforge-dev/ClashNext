import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct PreferenceDocumentSheet: View {
    let store: ClashNextStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var selected = Set<PortablePreference>()
    @State private var action = ProfileBackup.Action.restore
    @State private var picking = false
    @State private var pickerSession: UUID?
    @State private var selection: ProfileBackup.Selection?
    @State private var operation: Task<Void, Never>?
    @State private var pickerNotice = ""
    @State private var remote = false
    @State private var storage = ProfileSyncRequest()
    @FocusState private var focused: String?

    private var credentials: Binding<ProfileSyncRequest> {
        Binding(get: { storage }, set: { next in
            guard !store.isCheckingProfile, store.preferenceReview == nil, storage.edit(next) else { return }
            store.discardPreferenceReview()
            pickerNotice = ""
        })
    }

    private var keys: [PortablePreference] { PortablePreference.allCases.filter(selected.contains) }
    private var canInspect: Bool { focused != "sync-account" && storage.ready && !selected.isEmpty }
    private var canExport: Bool {
        !selected.isEmpty && selected.allSatisfy { $0.display(store.runtimeSettings) != nil }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                InstrumentHeading(eyebrow: "PREFERENCES", section: .profiles,
                    title: store.preferenceReview.map { $0.reverting ? "撤销导入" : "审阅偏好" } ?? "选择偏好")
                Spacer()
                Button { dismiss() } label: { Image(systemName: "xmark") }
                    .buttonStyle(InstrumentButtonStyle()).accessibilityLabel("关闭")
                    .accessibilityIdentifier("preferences-close").disabled(store.isCheckingProfile || picking)
            }
            InstrumentRule()
            ScrollViewReader { scroll in
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        if let review = store.preferenceReview {
                            comparison(review)
                        } else if let selection {
                            BackupAuthorization(selection: selection, source: nil, cancel: { self.selection = nil }) { password in
                                self.selection = nil
                                operation = Task { await store.transferPreferences(selection, password: password) }
                            }.id(selection.id)
                        } else if remote {
                            networkForm
                        } else {
                            choices
                            Button("通过 WebDAV / S3 同步偏好…") {
                                pickerNotice = ""
                                store.discardPreferenceReview()
                                remote = true
                            }.buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("preferences-network")
                                .disabled(!store.canTransferPreferences || picking || selected.isEmpty)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .environment(\.revealSyncField, { id in scroll.scrollTo(id, anchor: .top) })
                }
                .scrollDismissesKeyboard(.interactively)
                .id(store.preferenceReview?.id ?? selection?.id)
                .onChange(of: remote) { _, open in
                    if open { scroll.scrollTo("preference-storage", anchor: .top) }
                    else { scroll.scrollTo("preference-choices", anchor: .top) }
                }
            }
            if !pickerNotice.isEmpty || !store.preferenceNotice.isEmpty {
                Text(pickerNotice.isEmpty ? store.preferenceNotice : pickerNotice)
                    .font(InstrumentType.text(.subheadline)).accessibilityIdentifier("preferences-message")
            }
            InstrumentRule()
            if let review = store.preferenceReview {
                InstrumentActionRow {
                    Button("取消") { clearAuthorization(); store.discardPreferenceReview() }
                        .buttonStyle(InstrumentButtonStyle()).accessibilityIdentifier("preferences-cancel")
                    Button(review.uploading ? "确认推送" : review.reverting ? "确认撤销" : "确认导入") {
                        guard phase == .active else { clear(); return }
                        let account = remote ? storage : nil
                        clearAuthorization()
                        operation = Task { await store.acceptPreferenceReview(id: review.id, request: account) }
                    }.buttonStyle(InstrumentButtonStyle(treatment: .primary)).accessibilityIdentifier("preferences-confirm")
                }.disabled(store.isCheckingProfile)
            } else if remote {
                InstrumentActionRow {
                    Button("返回选择") {
                        clearAuthorization()
                        remote = false
                        store.discardPreferenceReview()
                    }.accessibilityIdentifier("preferences-back")
                    Button("推送偏好…") { inspect(.push) }.disabled(!canInspect || !canExport)
                        .accessibilityIdentifier("preferences-push")
                    Button("拉取偏好…") { inspect(.pull) }.disabled(!canInspect)
                        .accessibilityIdentifier("preferences-pull")
                }.buttonStyle(InstrumentButtonStyle()).disabled(!store.canTransferPreferences)
            } else if selection == nil {
                InstrumentActionRow {
                    Button("导出偏好…") { choose(.create) }
                        .disabled(!canExport).accessibilityIdentifier("preferences-export")
                    Button("导入偏好…") { choose(.restore) }
                        .disabled(selected.isEmpty).accessibilityIdentifier("preferences-import")
                    if store.hasPreferenceUndo {
                        Button("撤销导入…") {
                            pickerNotice = ""
                            operation = Task { await store.reviewPreferenceUndo() }
                        }.accessibilityIdentifier("preferences-undo")
                    }
                }.buttonStyle(InstrumentButtonStyle()).disabled(!store.canTransferPreferences || picking)
            }
        }
        .padding(18)
        #if os(macOS)
        .frame(width: 540, height: 570)
        #endif
        .interactiveDismissDisabled(store.isCheckingProfile || picking)
        .fileImporter(isPresented: $picking, allowedContentTypes: action == .create ? [.folder] : [.data]) { result in
            guard let session = pickerSession, session == store.sessionRevision, store.canTransferPreferences else { return }
            pickerSession = nil
            guard case .success(let url) = result else { return }
            guard url.isFileURL, action == .create || url.pathExtension.lowercased() == "cns" else {
                pickerNotice = "请选择可读取的 .cns 偏好备份。"
                return
            }
            selection = .init(action: action, url: url, session: session, preferenceKeys: keys)
        }
        .onChange(of: phase) { _, phase in if phase == .background || (remote && phase != .active) { clear() } }
        .task(id: store.preferenceReview?.id) {
            guard let review = store.preferenceReview, case .remote(let version) = review.source else { return }
            do { try await ContinuousClock().sleep(until: version.expires) } catch { return }
            guard store.preferenceReview?.id == review.id, !store.isCheckingProfile else { return }
            clearAuthorization()
            store.discardPreferenceReview()
            pickerNotice = "审阅已过期。请重新授权并核对偏好。"
        }
        .onChange(of: store.sessionRevision) { _, _ in clear() }
        .onDisappear { if !picking { clear() } }
        .task { await store.reloadSettings() }
    }

    private var networkForm: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("所选项目：" + keys.map(\.title).joined(separator: "、"))
                .font(InstrumentType.text(.subheadline)).id("preference-storage")
            Text("请使用独立于配置的偏好文件。更新须选相同项目；拉取可只选其中几项。重新进入账号栏会清空两项口令。")
                .font(InstrumentType.text(.caption))
            StorageFields(request: credentials, focus: $focused, preferences: true)
        }
        .autocorrectionDisabled().privacySensitive().disabled(store.isCheckingProfile)
        #if os(iOS)
        .textInputAutocapitalization(.never)
        #endif
    }

    private func inspect(_ action: ProfileSyncRequest.Action) {
        guard phase == .active, canInspect else { return }
        focused = nil
        pickerNotice = ""
        storage.action = action
        let request = storage
        let selection = keys
        operation = Task {
            await store.reviewRemotePreferences(request, keys: selection)
            operation = nil
            if store.preferenceReview == nil { clearAuthorization() }
        }
    }

    private func clearAuthorization() {
        focused = nil
        storage.clearCredentials()
    }

    private var choices: some View {
        Group {
            Text("只传已选的本机覆写。跟随订阅的项目只能导入。端口、节点手选、账号和接管权限不会带走。")
                .font(InstrumentType.text(.subheadline)).fixedSize(horizontal: false, vertical: true).id("preference-choices")
            ForEach(PortablePreference.allCases) { key in
                let pinned = selected.contains(key)
                let value = key.display(store.runtimeSettings) ?? "跟随订阅"
                Button {
                    if pinned { selected.remove(key) } else { selected.insert(key) }
                    pickerNotice = ""
                    store.discardPreferenceReview()
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: pinned ? "checkmark.square.fill" : "square").accessibilityHidden(true)
                        Text(key.title)
                        Spacer(minLength: 4)
                        Text(value).fixedSize(horizontal: false, vertical: true)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(InstrumentButtonStyle(selected: pinned))
                .accessibilityLabel(Text(key.title)).accessibilityValue(Text(value))
                .accessibilityAddTraits(pinned ? .isSelected : [])
                .accessibilityIdentifier("preference-" + key.rawValue)
                .disabled(!store.canTransferPreferences || picking)
            }
        }
    }

    @ViewBuilder private func comparison(_ review: PreferenceBackup.Review) -> some View {
        switch review.source {
        case .file(let document):
            Text("加密文件 / \(document.digest.prefix(12))").font(InstrumentType.text(.caption))
        case .remote(let version):
            Text(verbatim: "\(version.destination) / \(version.object.prefix(12))").font(InstrumentType.text(.caption))
        case .undo: EmptyView()
        }
        Text(review.uploading ? "远端值 → 所选本机值。只更新独立偏好文件。" :
            review.reverting ? "当前值 → 导入前。无需原文件。" : "当前值 → 备份值。只更改本机设置，下次连接生效。")
            .font(InstrumentType.text(.subheadline))
        ForEach(review.keys) { key in
            let before = key.display(review.previous) ?? (review.uploading ? "未创建" : "跟随订阅")
            let after = key.display(review.selected) ?? "跟随订阅"
            InstrumentRule()
            LabeledContent(key.title, value: "\(before) → \(after)")
                .font(InstrumentType.text(.body)).accessibilityIdentifier("preference-change-" + key.rawValue)
        }
        if !review.uploading && review.keys.contains(.routing) {
            let next = review.temporary?.title ?? PortablePreference.routing.display(review.selected) ?? "跟随订阅"
            Text("下次连接：\(next)。直连不经过代理。")
                .font(InstrumentType.text(.caption))
        }
    }

    private func choose(_ next: ProfileBackup.Action) {
        store.discardPreferenceReview()
        pickerNotice = ""
        action = next
        pickerSession = store.sessionRevision
        picking = true
    }

    private func clear() {
        operation?.cancel()
        operation = nil
        pickerSession = nil
        picking = false
        selection = nil
        clearAuthorization()
        remote = false
        selected.removeAll()
        pickerNotice = ""
        store.discardPreferenceReview()
    }
}
