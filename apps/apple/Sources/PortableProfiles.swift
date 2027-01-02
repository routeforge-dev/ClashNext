#if os(iOS)
import SwiftUI

struct PortableProfileCounts: View {
    let counts: OfflineReport.Counts
    var body: some View {
        Text("\(counts.nodes) 节点 │ \(counts.groups) 策略组 │ \(counts.rules) 规则")
            .instrumentReading(.footnote)
            .accessibilityLabel("\(counts.nodes) 个节点，\(counts.groups) 个策略组，\(counts.rules) 条规则")
            .accessibilityIdentifier("profile-counts-summary")
    }
}

struct PortableProfiles: View {
    let store: ClashNextStore
    let onOpenProfile: () -> Void
    let onOpenDiffFile: () -> Void
    let showNodes: () -> Void
    let subscriptions: () -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var saveSession: UUID?
    @State private var modulesOpen = false
    @State private var importing: PortableImportSource?
    @State private var openSubscriptionsOnDismiss = false

    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }
    private var library: ProfileSubscriptions { store.subscriptions }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            PendingDiffBannerView(store: store)
            if let profile = store.currentProfile {
                PortableSectionTitle(en: "PROFILES", title: "配置文件", section: .profiles, detail: "1 个")
                HStack(alignment: .top, spacing: 12) {
                    Text("No.01").font(InstrumentPalette.saira(12, width: 112))
                        .padding(.horizontal, 7).padding(.vertical, 2).foregroundStyle(InstrumentPalette.onSignal)
                        .background { PortablePlate(shape: InstrumentCut()) }
                    VStack(alignment: .leading, spacing: 5) {
                        Text(profile.sourceName).font(InstrumentType.text(.headline)).textSelection(.enabled)
                        Text(profile.format.shortBadge + " │ 当前配置").font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                        if let counts = profile.report.counts { PortableProfileCounts(counts: counts) }
                        if let sha = profile.report.profile_id {
                            Text("SHA-256 \(sha.prefix(20))…").font(.caption.monospaced())
                                .foregroundStyle(palette.inkSecondary).textSelection(.enabled)
                        }
                        if let rules = profile.compiledRuleCount { Text("CNRB / \(rules) 条已编译规则").font(InstrumentType.text(.caption)) }
                    }
                }
                if store.offlineForEditing && store.pendingReplacementProfile == nil {
                    InstrumentActionRow {
                        Button("编辑源文本") { Task { await store.beginSourceEdit() } }
                            .disabled(!store.canOpenManaged).accessibilityIdentifier("edit-profile-source")
                        SourceUndoButton(store: store)
                        if profile.format == .clash {
                            Button("本机模块") { modulesOpen = true }
                                .disabled(store.localModules == nil).accessibilityIdentifier("profile-modules")
                        }
                    }.buttonStyle(PortablePillStyle(small: true))
                }
                InstrumentRule()
                PortableSectionTitle(en: "SUBSCRIPTIONS", title: "订阅", section: .subscriptions, detail: library.loaded ? "\(library.sources.count) 个" : "未采样")
                subscriptionButton
                subscriptionRows
                PortableSectionTitle(en: "NODES", title: "节点", section: .nodes, detail: profile.report.counts.map { "\($0.nodes) 个" } ?? "未采样")
                Button(action: showNodes) {
                    HStack {
                        Text("查看节点与延迟").font(InstrumentType.text(.subheadline).bold())
                        Spacer()
                        Image(systemName: "chevron.right")
                    }.padding(12).frame(minHeight: 44).background(palette.plane)
                }.buttonStyle(PortablePress())
                PortableSectionTitle(en: "IMPORT", title: "导入", section: .profiles)
                importActions
            } else {
                VStack(alignment: .leading, spacing: 14) {
                    Text("导入一个配置文件或订阅，就可以开始使用。").font(InstrumentType.text(.subheadline))
                    importActions
                    subscriptionButton
                    Text("支持 Clash YAML、Sing-box JSON 和 Surge 配置，最多 \(ProfileInspector.maximumSizeMiB) MiB。")
                        .font(InstrumentType.text(.caption)).foregroundStyle(palette.inkSecondary)
                }.padding(16).background(palette.canvas).padding(12).background { PortableHatch() }
                    .overlay(Rectangle().strokeBorder(palette.hairline))
                VStack(alignment: .leading, spacing: 8) {
                    PortableEyebrow(text: "STARTER TEMPLATE", section: .profiles, caption: "入门模板")
                    Text("直连与广告拦截").font(InstrumentType.text(.headline))
                    Text("不含代理节点。查看规则并确认后才会导入，不会自动连接。").font(InstrumentType.text(.caption))
                    Button("使用入门模板") { importing = .starter }
                        .buttonStyle(PortablePillStyle(primary: true, expands: true))
                        .disabled(!store.canImportProfile).accessibilityIdentifier("profile-import-starter")
                }.padding(12).background(palette.plane).overlay(Rectangle().strokeBorder(palette.hairline))
                VStack(alignment: .leading, spacing: 8) {
                    PortableEyebrow(text: "SAMPLE PROFILE", section: .profiles, caption: "示例配置")
                    Text("离线查看规则与策略").font(InstrumentType.text(.headline))
                    Text("示例节点是虚构的。加载示例不会自动连接。").font(InstrumentType.text(.caption))
                    sampleButton.buttonStyle(PortablePillStyle(primary: true, expands: true))
                }.padding(12).background(palette.plane).overlay(Rectangle().strokeBorder(palette.hairline))
                if !library.sources.isEmpty { subscriptionRows }
            }
            if store.currentProfile != nil { sampleButton.buttonStyle(PortablePillStyle(small: true)) }
            InstrumentActionRow {
                Button("重新打开托管副本") { Task { await store.openManagedCopy() } }
                    .disabled(!store.canOpenManaged).accessibilityIdentifier("open-managed-copy")
                Button(store.updatingManaged ? "更新托管副本…" : "保存托管副本…") { saveSession = store.sessionRevision }
                    .disabled(!store.canSaveManaged).accessibilityIdentifier("save-managed-copy")
            }.buttonStyle(PortablePillStyle(small: true))
            StatusBannersView(store: store)
            ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
        }
        .sheet(isPresented: $modulesOpen) { LocalModuleEditor(store: store).id(store.sessionRevision) }
        .sheet(item: $importing, onDismiss: {
            if openSubscriptionsOnDismiss {
                openSubscriptionsOnDismiss = false
                subscriptions()
            }
        }) { source in
            PortableImport(store: store, source: source) { openSubscriptionsOnDismiss = true }
        }
        .alert("明文保存 Clash 配置？", isPresented: Binding(get: { saveSession != nil }, set: { if !$0 { saveSession = nil } }), presenting: saveSession) { session in
            Button("取消", role: .cancel) {}
            Button(store.updatingManaged ? "确认更新" : "确认保存") { Task { await store.confirmManagedSave(session: session) } }
        } message: { _ in
            Text("完整配置（可能包含密码和密钥）将以明文保存在本机应用私有目录，已排除备份。不会修改外部文件或自动连接。")
        }
    }

    private var subscriptionButton: some View {
        Button("配置订阅 / 从链接导入", action: subscriptions)
            .buttonStyle(PortablePillStyle(expands: true)).accessibilityIdentifier("profile-subscriptions")
    }

    private var subscriptionRows: some View {
        ForEach(library.sources) { source in
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(source.title).font(InstrumentType.text(.headline))
                    Text(library.health(source)).font(InstrumentType.text(.caption))
                    if let date = source.lastAttempt { Text("上次尝试：\(date.formatted())").font(InstrumentType.text(.caption).monospacedDigit()) }
                }
                Spacer()
                Button("更新") { Task { await library.refresh(source.id) } }
                    .buttonStyle(PortablePillStyle(small: true))
                    .disabled(!library.canFetch(source) || library.refreshingID != nil || library.busy || store.isCheckingProfile)
            }.privacySensitive()
            InstrumentRule()
        }
    }

    private var fileButton: some View {
        Button("从文件导入", action: onOpenProfile).buttonStyle(PortablePillStyle(expands: true))
            .accessibilityLabel("打开配置…").disabled(!store.canImportProfile).accessibilityIdentifier("open-profile-button")
    }

    private var sampleButton: some View {
        Button("加载示例") { Task { await store.loadSampleProfile() } }
            .disabled(!store.canImportProfile).accessibilityIdentifier("load-sample-profile")
    }

    private var importActions: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 136), spacing: 8)], spacing: 8) {
            Button("扫描二维码") { importing = .qr }.accessibilityIdentifier("profile-import-qr")
            Button("从链接导入") { importing = .link }.accessibilityIdentifier("profile-import-url")
            fileButton
            Button("从剪贴板导入") { importing = .clipboard }.accessibilityIdentifier("profile-import-clipboard")
        }.buttonStyle(PortablePillStyle(expands: true))
    }
}

struct PortableHatch: View {
    var body: some View {
        Canvas { context, size in
            var p = Path()
            for x in stride(from: -size.height, through: size.width, by: 8) {
                p.move(to: .init(x: x, y: size.height)); p.addLine(to: .init(x: x + size.height, y: 0))
            }
            context.stroke(p, with: .color(Color(white: 0.52).opacity(0.29)), lineWidth: 1)
        }.accessibilityHidden(true).allowsHitTesting(false)
    }
}

struct PortableCapabilities: Equatable {
    let modules, rewrite, scripts: Bool
    @MainActor init(_ store: ClashNextStore) {
        // As on desktop, a disabled runtime feature must not hide its consent controls.
        modules = store.localModules != nil
        rewrite = store.localRewriteSession != nil
        #if CN_NATIVE_SCRIPTS
        scripts = true
        #else
        scripts = false
        #endif
    }
    func contains(_ section: WorkbenchSection) -> Bool {
        switch section {
        case .modules: modules
        case .rewrite: rewrite
        case .scripts: scripts
        case .network, .mitm: true // Review/revocation is local, even without a running proxy.
        default: false
        }
    }
    var summary: String {
        [modules ? "模块" : nil, rewrite ? "改写" : nil, scripts ? "脚本" : nil, "证书"]
            .compactMap { $0 }.joined(separator: " / ")
    }
}

struct PortableEnhance: View {
    let store: ClashNextStore
    let capabilities: PortableCapabilities
    @State private var edit = false
    @State private var showNetwork = false
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Button { showNetwork.toggle() } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("网络增强").font(InstrumentType.text(.headline))
                        Text("接管 / 嗅探与覆写 / DNS / 内核故障阻断").font(InstrumentType.text(.caption))
                    }
                    Spacer()
                    Image(systemName: showNetwork ? "chevron.up" : "chevron.down")
                }
            }
            .buttonStyle(InstrumentButtonStyle(selected: showNetwork))
            .accessibilityLabel("网络增强").accessibilityValue(showNetwork ? "已展开" : "已收起")
            .accessibilityIdentifier("网络增强")
            if showNetwork && store.selectedCompactTab == 5 {
                NetworkPreferencesMenu(store: store, scope: .enhancement)
            }
            if capabilities.modules {
                PortableSectionTitle(en: "MODULES", title: "模块", section: .modules)
                Button("管理本机模块") { edit = true }.buttonStyle(PortablePillStyle(small: true))
                Button("查看配置") { store.selectedSection = .profiles }.buttonStyle(PortablePillStyle(small: true))
            }
            if let session = store.localRewriteSession {
                PortableSectionTitle(en: "REWRITE", title: "改写", section: .rewrite)
                if let status = store.localRewriteStatus {
                    Text(status.counts.summary).font(InstrumentType.text(.subheadline))
                    Text(status.hits.summary).font(InstrumentType.text(.caption).monospacedDigit())
                }
                LocalRewriteControl(store: store, session: session).id(session)
            }
            #if CN_NATIVE_SCRIPTS
            if capabilities.scripts {
                PortableSectionTitle(en: "SCRIPTS", title: "脚本", section: .scripts)
                EndfieldCronSettingsPlane(isSettingsSelected: { store.selectedCompactTab == 5 })
            }
            #endif
            LocalCertificatePlane()
        }
        .sheet(isPresented: $edit) { LocalModuleEditor(store: store).id(store.sessionRevision) }
    }
}
#endif
