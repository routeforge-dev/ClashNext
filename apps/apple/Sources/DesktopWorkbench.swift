import SwiftUI

// The final desktop pass in deskHTML converts command buttons (not chips) to ef-pill.
struct SignalContour: View {
    var body: some View {
        // Clipping an oversized Image still expands the button's accessibility
        // frame. Paint the trailing slice inside the actual control instead.
        Canvas { context, size in
            var contour = context.resolve(Image("signal-contour"))
            contour.shading = .color(.black)
            let width = size.height * 3
            context.clip(to: Path(CGRect(origin: .zero, size: size)))
            context.draw(contour, in: CGRect(x: size.width - width, y: 0, width: width, height: size.height))
        }.allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct SignalPill: ButtonStyle {
    let primary: Bool
    var hub = false
    var busy = false

    func makeBody(configuration: Configuration) -> some View {
        Content(configuration: configuration, primary: primary, hub: hub, busy: busy)
    }

    private struct Content: View {
        let configuration: ButtonStyleConfiguration
        let primary: Bool
        let hub: Bool
        let busy: Bool
        @Environment(\.colorScheme) private var scheme
        @Environment(\.accessibilityReduceMotion) private var reduce
        @Environment(\.isEnabled) private var enabled
        @Environment(\.isFocused) private var focused
        @ScaledMetric private var size: CGFloat = 14
        @State private var hovered = false

        var body: some View {
            let palette = InstrumentPalette(isDark: scheme == .dark)
            let em = hub ? max(20, size) : size
            HStack(spacing: 10) {
                Rectangle().opacity(0.32).frame(minWidth: 10, idealWidth: 32, maxWidth: hub ? .infinity : 32, minHeight: 1, maxHeight: 1)
                configuration.label.font(InstrumentType.fixed(em, weight: hub ? .heavy : .semibold)).layoutPriority(1)
                ZStack {
                    Circle().trim(from: 0, to: busy ? 0.78 : 1).stroke(lineWidth: 2)
                    Circle().frame(width: em * 0.55, height: em * 0.55)
                }.frame(width: em * 1.2, height: em * 1.2).accessibilityHidden(true)
            }
            .padding(.leading, 16).padding(.trailing, 10).padding(.vertical, 6)
            .frame(width: hub ? 240 : nil).frame(minHeight: hub ? 52 : 44)
            .foregroundStyle(InstrumentPalette.onSignal)
            .background(primary ? palette.signal : Color(white: 0.98))
            .overlay { if primary { SignalContour() } }
            .clipShape(Capsule())
            .overlay(Capsule().strokeBorder(focused ? palette.inkPrimary : (primary ? InstrumentPalette.onSignal : palette.hairline), lineWidth: focused ? 3 : 1.5))
            .background { if primary { Capsule().fill(InstrumentPalette.onSignal).offset(x: 2, y: 2) } }
            .brightness(hovered && enabled ? -0.09 : 0)
            .opacity(enabled ? 1 : (busy ? 0.78 : 0.52))
            .contentShape(Capsule()).onHover { hovered = $0 }
            .scaleEffect(configuration.isPressed && !reduce ? 0.965 : 1)
            .animation(reduce ? nil : InstrumentLayout.press, value: configuration.isPressed)
        }
    }
}

extension WorkbenchSection {
    var route: String {
        switch self {
        case .overview: "overview"
        case .connections: "requests"
        case .traffic: "traffic"
        case .policies: "policies"
        case .rules: "rules"
        case .dns: "dns"
        case .network: "network"
        case .modules: "modules"
        case .rewrite: "rewrite"
        case .scripts: "scripts"
        case .mitm: "mitm"
        case .profiles: "profiles"
        case .subscriptions: "subscriptions"
        case .nodes: "nodes"
        case .advanced: "trace"
        case .test: "test"
        case .capture: "capture"
        case .speed: "speed"
        case .diagnostics: "diag"
        case .settings: "settings"
        }
    }

    var desktopTitle: String {
        switch self {
        case .overview: "总览"
        case .connections: "请求"
        case .profiles: "配置文件"
        case .advanced: "追踪"
        default: rawValue
        }
    }

    var english: String {
        switch self {
        case .diagnostics: "DIAGNOSTICS"
        case .speed: "SPEED TEST"
        default: route.uppercased()
        }
    }

    @MainActor static func desktopPages(_ store: ClashNextStore) -> [Self] {
        // requests/rewrite/mitm in the live snapshot mean *enabled*, not permission
        // to open the consent, review or revocation UI.
        var pages: [Self] = [.overview, .connections]
        if store.snapshot?.capabilities?.traffic_history != false { pages.append(.traffic) }
        pages += [.policies, .nodes, .rules, .profiles, .subscriptions, .network, .dns]
        if store.localModules != nil && store.offlineForEditing { pages.append(.modules) }
        if store.localRewriteSession != nil { pages.append(.rewrite) }
        #if CN_NATIVE_SCRIPTS
        pages.append(.scripts)
        #endif
        pages += [.mitm, .test, .capture, .diagnostics, .advanced, .speed, .settings]
        return pages
    }

    var group: String {
        switch self {
        case .overview, .connections, .traffic: "连接与观测"
        case .policies, .nodes, .rules: "路由"
        case .test, .capture, .diagnostics, .advanced, .speed: "工具"
        case .profiles, .subscriptions: "配置与订阅"
        case .network, .dns, .modules, .rewrite, .scripts, .mitm: "增强功能"
        case .settings: "偏好"
        }
    }

    var image: Image {
        switch self {
        case .network: Image(systemName: "network")
        case .test: Image(systemName: "checklist")
        case .capture: Image(systemName: "arrow.up.arrow.down.square")
        default: Image("route-" + route)
        }
    }

    func icon(_ size: CGFloat) -> some View {
        image.resizable().frame(width: size, height: size).accessibilityHidden(true)
    }
}

struct DesktopWorkbenchView: View {
    @Bindable var store: ClashNextStore
    let onOpenProfile: () -> Void
    let onOpenDiffFile: () -> Void
    let onExportDiagnostics: () -> Void
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var unavailable = false
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }

    var body: some View {
        let pages = WorkbenchSection.desktopPages(store)
        GeometryReader { area in
            let narrow = area.size.width <= 720 || typeSize.isAccessibilitySize
            let width = max(0, area.size.width - (narrow ? 0 : 116))
            HStack(spacing: 0) {
                if !narrow { rail(pages, compact: false).frame(width: 116) }
                VStack(spacing: 0) {
                    if narrow { rail(pages, compact: true) }
                    if unavailable {
                        HStack {
                            Text("该功能在当前设备不可用。")
                            Button("关闭") { unavailable = false }
                        }.padding(8)
                    }
                    if store.selectedSection == .subscriptions {
                        SubscriptionPlane(store: store, embedded: true)
                    } else if store.selectedSection == .modules {
                        LocalModuleEditor(store: store, embedded: true).id(store.sessionRevision)
                    } else if store.selectedSection == .overview {
                        GeometryReader { viewport in
                            ScrollView {
                                DesktopOverview(store: store, width: viewport.size.width, height: viewport.size.height)
                            }
                        }
                    } else {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 16) {
                                HStack(spacing: 20) {
                                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                                        let page = store.selectedSection
                                        let titleSize = min(37, max(28, width * 0.03))
                                        let acronym = page.desktopTitle == page.english
                                        Text(page.desktopTitle)
                                            .font(acronym ? InstrumentPalette.saira(titleSize, weight: 800) : InstrumentType.fixed(titleSize, weight: .heavy))
                                            .accessibilityAddTraits(.isHeader)
                                        if !acronym { Text(page.english).font(InstrumentPalette.saira(11, weight: 600)).tracking(1.54) }
                                    }.foregroundStyle(palette.ink(store.selectedSection))
                                    Canvas { ctx, size in
                                        ctx.fill(Path(CGRect(x: 0, y: 0, width: 14, height: 14)), with: .color(palette.inkPrimary))
                                        var hatch = Path()
                                        for x in stride(from: CGFloat(14), to: size.width, by: 9.2) {
                                            hatch.move(to: CGPoint(x: x, y: 14)); hatch.addLine(to: CGPoint(x: x + 14, y: 0))
                                        }
                                        ctx.stroke(hatch, with: .color(palette.inkPrimary.opacity(0.22)), lineWidth: 1.5)
                                    }.frame(height: 14).accessibilityHidden(true)
                                }
                                StatusBannersView(store: store)
                                PendingDiffBannerView(store: store)
                                content(width: width, height: area.size.height)
                            }
                            .frame(maxWidth: store.selectedSection == .settings ? 1100 : .infinity, alignment: .leading)
                            .padding(width <= 940 ? 16 : 28).frame(maxWidth: .infinity)
                        }.id(store.selectedSection)
                    }
                    DesktopDock(store: store, width: width)
                }.frame(width: width)
            }
        }
        .frame(minWidth: 480, minHeight: 400)
        .onChange(of: pages.contains(store.selectedSection), initial: true) { _, visible in
            if !visible { unavailable = true; store.selectedSection = .overview }
        }
    }

    private func rail(_ pages: [WorkbenchSection], compact: Bool) -> some View {
        ScrollView(compact ? .horizontal : .vertical) {
            let layout = compact ? AnyLayout(HStackLayout(spacing: 4)) : AnyLayout(VStackLayout(spacing: 0))
            layout {
                Button(action: onOpenProfile) {
                    VStack(spacing: 4) {
                        Text("CN").font(InstrumentPalette.saira(17, weight: 900)).frame(width: 40, height: 30)
                            .foregroundStyle(InstrumentPalette.onSignal).background(palette.signal).overlay { SignalContour() }
                            .overlay(Rectangle().strokeBorder(InstrumentPalette.onSignal, lineWidth: 1.5))
                            .background(Color.black.offset(x: 2, y: 2))
                        if !compact { Text("CLASHNEXT").font(InstrumentPalette.saira(12, weight: 800)).tracking(0.48) }
                    }.padding(.vertical, 8)
                        .frame(minWidth: 44, maxWidth: compact ? nil : .infinity, minHeight: 44)
                        .contentShape(Rectangle())
                }.buttonStyle(.plain).keyboardShortcut("o", modifiers: .command)
                    .disabled(!store.canImportProfile).accessibilityIdentifier("header-open-profile-button").accessibilityLabel("打开配置")
                ForEach(pages.indices, id: \.self) { index in
                    let page = pages[index]
                    if !compact && (index == 0 || page.group != pages[index - 1].group) {
                        InstrumentRule()
                        Text(page.group).font(InstrumentType.fixed(11, weight: .semibold))
                            .foregroundStyle(palette.inkSecondary).accessibilityAddTraits(.isHeader)
                            .padding(.vertical, 4).frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 10)
                    }
                    let selected = page == store.selectedSection
                    Button { store.selectedSection = page } label: {
                        HStack(spacing: 8) {
                            page.icon(20)
                            Text(page.desktopTitle).font(InstrumentType.fixed(14, weight: selected ? .bold : .medium))
                                .fixedSize(horizontal: compact, vertical: true)
                        }.padding(.leading, 10).padding(.trailing, 4).frame(maxWidth: compact ? nil : .infinity, minHeight: 40, alignment: .leading)
                    }.buttonStyle(DesktopRailStyle(selected: selected, page: page))
                        .accessibilityIdentifier(page == .advanced ? "更多" : (page == .connections ? "请求" : page.rawValue))
                        .accessibilityAddTraits(selected ? .isSelected : []).help(page.english)
                }
                if !compact, let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
                    Text(version).font(InstrumentPalette.saira(12, weight: 500)).padding(8)
                }
            }
        }.scrollIndicators(.hidden)
        .background(palette.plane).overlay(alignment: .trailing) { palette.hairline.frame(width: 1) }
        .frame(height: compact ? 58 : nil).accessibilityLabel("主导航")
    }

    @ViewBuilder private func content(width: CGFloat, height: CGFloat) -> some View {
        switch store.selectedSection {
        case .overview, .modules, .subscriptions: EmptyView() // Full-height pages above.
        case .policies: DesktopPolicies(store: store)
        case .rules: DesktopRules(store: store)
        case .nodes: DesktopNodes(store: store)
        case .test: NetworkTestPage(store: store)
        case .capture: PacketCapturePage(store: store)
        case .speed: DesktopSpeed(store: store)
        case .connections: LiveConnectionsPlaneView(store: store, paneHeight: width >= 900 ? max(288, height - 176) : nil)
        case .traffic:
            DesktopTraffic(store: store)
            ThroughputCard(store: store)
        case .profiles:
            ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
            ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
        case .advanced: RouteTracePlaneView(store: store)
        case .network:
            NetworkPreferencesMenu(store: store, scope: .enhancement)
                .frame(maxWidth: InstrumentLayout.readingWidth, alignment: .leading)
        case .dns:
            DNSPage(store: store)
        case .diagnostics:
            DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics)
            RuntimeSummaryCard(store: store)
        case .mitm: LocalCertificatePlane()
        case .rewrite:
            if let session = store.localRewriteSession {
                if let status = store.localRewriteStatus { Text(status.hits.summary) }
                LocalRewriteControl(store: store, session: session).id(session)
            }
        case .scripts:
            #if CN_NATIVE_SCRIPTS
            EndfieldCronSettingsPlane(isSettingsSelected: { store.selectedSection == .scripts })
                .onAppear {
                    #if DEBUG && os(macOS)
                    if ProcessInfo.processInfo.arguments.contains("--review-page") {
                        FileHandle.standardOutput.write(Data("CN_SCRIPT_PANEL_READY\n".utf8))
                    }
                    #endif
                }
            #endif
        case .settings: DesktopSettings(store: store)
        }
    }
}

struct DesktopRailStyle: ButtonStyle {
    let selected: Bool
    let page: WorkbenchSection
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isFocused) private var focused
    @State private var hover = false
    func makeBody(configuration: Configuration) -> some View {
        let p = InstrumentPalette(isDark: scheme == .dark)
        configuration.label
            .foregroundStyle(selected ? InstrumentPalette.onSignal : p.ink(page))
            .background(selected ? p.signal : (hover || configuration.isPressed ? p.canvas : p.plane))
            .overlay { if selected { SignalContour() } }
            .overlay { if selected || focused { Rectangle().strokeBorder(selected ? InstrumentPalette.onSignal : p.inkPrimary, lineWidth: focused ? 3 : 1.5) } }
            .background { if selected { Color.black.offset(x: 2, y: 2) } }
            .contentShape(Rectangle()).onHover { hover = $0 }
    }
}

private struct DesktopDock: View {
    let store: ClashNextStore
    let width: CGFloat
    @AppStorage("client.appearance") private var appearance = ClientAppearance.system
    @Environment(\.colorScheme) private var scheme
    private var palette: InstrumentPalette { InstrumentPalette(isDark: scheme == .dark) }

    var body: some View {
        let layout = width < 640 ? AnyLayout(VStackLayout(spacing: 4)) : AnyLayout(HStackLayout(spacing: width > 940 ? 12 : 4))
        layout {
            HStack(spacing: 0) {
                if width > 1100 { legend("MODE", "模式") }
                ForEach(RoutingModeOption.allCases) { mode in
                    let current = store.isLocalRuntimeRunning || store.isSystemTunnelConnected ? store.activeMode : store.nextConnectionMode
                    Button { Task { await store.setRoutingMode(mode) } } label: {
                        segment(mode.title, active: current == mode)
                    }.accessibilityIdentifier(mode.accessibilityID).accessibilityAddTraits(current == mode ? .isSelected : [])
                }
                Menu {
                    Text("已保存 / " + store.savedModeLabel)
                    Button("跟随订阅") { Task { await store.saveRoutingMode(nil) } }
                    ForEach(RoutingModeOption.allCases) { mode in
                        Button("保存为\(mode.title)模式") { Task { await store.saveRoutingMode(mode) } }
                    }
                } label: { Image(systemName: "square.and.arrow.down").padding(6) }
                .accessibilityLabel("保存路由模式").accessibilityIdentifier("save-routing-mode")
            }.fixedSize().disabled(!store.canEditMode).accessibilityLabel("路由模式")
            if width >= 640 && width <= 1100 { Spacer(minLength: 0) }
            HStack(spacing: 4) {
                if width > 1100 { legend("TOOLS", "工具") }
                tool(.test); tool(.capture); tool(.diagnostics); tool(.advanced)
            }.fixedSize()
            if width >= 640 { Spacer(minLength: 0) }
            let traffic = store.snapshot?.traffic
            if width > 1100 {
                let command = InstrumentPalette(isDark: true)
                let rate = InstrumentPalette.saira(12, weight: 600, width: 112).monospacedDigit()
                (Text("\(store.connectionReadout) │ \(store.takeoverMethod.title) │ ")
                    + Text("↑ \(InstrumentFormat.rate(traffic?.up_bps)) ").font(rate).foregroundColor(command.rateInk(upload: true))
                    + Text("↓ \(InstrumentFormat.rate(traffic?.down_bps))").font(rate).foregroundColor(command.rateInk(upload: false)))
                    .font(InstrumentType.fixed(12)).foregroundStyle(InstrumentPalette.commandInk.opacity(0.78))
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("workbench-runtime-readout")
            }
            HStack(spacing: 0) {
                if width > 1100 { legend("THEME", "外观") }
                ForEach([ClientAppearance.light, .dark, .system], id: \.self) { choice in
                    Button { appearance = choice } label: { segment(choice.rawValue, active: choice == appearance) }
                        .accessibilityAddTraits(choice == appearance ? .isSelected : [])
                }
            }.fixedSize()
        }.buttonStyle(.plain).foregroundStyle(InstrumentPalette.commandInk)
            .padding(.horizontal, width > 940 ? 20 : 8).padding(.vertical, width > 940 ? 12 : 8)
            .frame(maxWidth: .infinity).background(palette.command)
            .overlay(alignment: .top) { Color.white.opacity(0.15).frame(height: 1) }
    }

    private func legend(_ key: String, _ title: String) -> some View {
        (Text(key + " / ").font(InstrumentPalette.saira(10, weight: 600)).tracking(1)
            + Text(title).font(InstrumentType.fixed(10, weight: .semibold)))
            .opacity(0.78).padding(.trailing, 6).accessibilityHidden(true)
    }
    private func segment(_ label: String, active: Bool) -> some View {
        Text(label).font(InstrumentType.fixed(14, weight: active ? .bold : .medium)).padding(.horizontal, 10).frame(minHeight: 36)
            .foregroundStyle(active ? palette.command : InstrumentPalette.commandInk)
            .background(active ? InstrumentPalette.commandInk : Color.clear)
            .overlay(Rectangle().strokeBorder(Color.white.opacity(0.15)))
    }
    private func tool(_ page: WorkbenchSection) -> some View {
        let active = page == store.selectedSection
        return Button { store.selectedSection = page } label: {
            HStack(spacing: 4) {
                Text(String(page.desktopTitle.prefix(1)))
                    .frame(width: 24, height: 24).overlay(Rectangle().strokeBorder()).accessibilityHidden(true)
                if width > 940 { Text(page.desktopTitle) }
            }.font(InstrumentType.fixed(12)).padding(.horizontal, 6).frame(minHeight: 36)
                .foregroundStyle(active ? InstrumentPalette.onSignal : InstrumentPalette.commandInk)
                .background {
                    if active {
                        palette.signal.overlay { SignalContour() }.clipShape(InstrumentCut())
                            .overlay(InstrumentCut().stroke(InstrumentPalette.onSignal, lineWidth: 1.5))
                    }
                }.contentShape(Rectangle())
        }.help(page.desktopTitle).accessibilityLabel(page.desktopTitle).accessibilityAddTraits(active ? .isSelected : [])
    }
}
