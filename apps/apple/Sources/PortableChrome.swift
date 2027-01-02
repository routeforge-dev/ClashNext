#if os(iOS)
import SwiftUI

// Mobile paths use app.js's 24-unit viewBox, not the desktop toolbar symbols.
enum PortableIcon: String, Shape {
    case home, policies, requests, enhance, profiles, rules, dns, nodes, subs, settings, tools

    func path(in rect: CGRect) -> Path {
        var p = Path()
        func line(_ points: (CGFloat, CGFloat)...) {
            for (i, point) in points.enumerated() {
                let at = CGPoint(x: point.0, y: point.1)
                if i == 0 { p.move(to: at) } else { p.addLine(to: at) }
            }
        }
        func box(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat = 6, _ h: CGFloat = 6) {
            p.addRect(CGRect(x: x, y: y, width: w, height: h))
        }
        switch self {
        case .home:
            line((3,10),(12,3),(21,10),(21,20),(3,20)); p.closeSubpath()
            line((9,20),(9,13),(15,13),(15,20))
        case .policies:
            box(3,4); box(15,14); line((6,10),(6,17),(15,17))
            line((13,7),(20,7)); line((17,4),(20,7),(17,10))
        case .requests:
            line((3,7),(20,7),(16,3)); line((21,17),(4,17),(8,21)); line((3,12),(21,12))
        case .enhance:
            line((14,2),(4,14),(11,14),(10,22),(20,9),(13,9)); p.closeSubpath()
        case .profiles:
            line((5,2),(14,2),(19,7),(19,22),(5,22)); p.closeSubpath()
            line((13,2),(13,8),(19,8)); line((8,12),(16,12)); line((8,16),(14,16))
        case .rules:
            line((2,6),(4,8),(8,3)); line((11,6),(22,6)); line((2,16),(4,18),(8,13)); line((11,16),(22,16))
        case .dns:
            p.addEllipse(in: CGRect(x: 2, y: 2, width: 20, height: 20)); line((2,12),(22,12))
            line((12,2)); p.addQuadCurve(to: .init(x: 12, y: 22), control: .init(x: 3, y: 12))
            p.addQuadCurve(to: .init(x: 12, y: 2), control: .init(x: 21, y: 12))
        case .nodes:
            box(9,2); box(2,16); box(16,16); line((5,16),(5,12),(19,12),(19,16)); line((12,8),(12,12))
        case .subs:
            box(3,18,4,4)
            line((3,11)); p.addQuadCurve(to: .init(x: 13, y: 22), control: .init(x: 13, y: 11))
            line((3,4)); p.addQuadCurve(to: .init(x: 20, y: 22), control: .init(x: 20, y: 4))
        case .settings:
            line((2,6),(8,6)); line((12,6),(22,6)); line((2,17),(14,17)); line((18,17),(22,17)); box(8,3,4,6); box(14,14,4,6)
        case .tools:
            line((3,20),(3,9)); line((10,20),(10,4)); line((17,20),(17,13)); line((1,20),(23,20))
        }
        return p.applying(.init(scaleX: rect.width / 24, y: rect.height / 24))
    }

    var section: WorkbenchSection {
        switch self {
        case .home: .overview
        case .policies: .policies
        case .requests: .connections
        case .enhance: .modules
        case .profiles: .profiles
        case .rules: .rules
        case .dns: .dns
        case .nodes: .nodes
        case .subs: .subscriptions
        case .settings: .settings
        case .tools: .test
        }
    }

    @MainActor var glyph: some View {
        stroke(style: StrokeStyle(lineWidth: 1.5, lineJoin: .round)).frame(width: 20, height: 20).accessibilityHidden(true)
    }
}

extension InstrumentPalette {
    var portableTick: Color { isDark ? Color(red: 125/255, green: 129/255, blue: 144/255) : Color(red: 142/255, green: 138/255, blue: 134/255) }
}

struct PortableEyebrow: View {
    var text: String
    var slash = true
    var section: WorkbenchSection = .overview
    var caption: String = ""
    @Environment(\.colorScheme) private var scheme
    @ScaledMetric(relativeTo: .caption) private var size: CGFloat = 10.5

    var body: some View {
        let key = Text(verbatim: (slash ? "// " : "") + text + (caption.isEmpty ? "" : " / "))
            .font(InstrumentPalette.saira(size, weight: 600)).tracking(size * 0.14)
        (key + Text(verbatim: caption).font(InstrumentType.text(.caption).bold()))
            .foregroundStyle(InstrumentPalette(isDark: scheme == .dark).ink(section))
    }
}

struct PortableSectionTitle: View {
    let en: String
    let title: String
    let section: WorkbenchSection
    var detail: String = ""
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        HStack(alignment: .bottom) {
            VStack(alignment: .leading, spacing: 3) {
                PortableEyebrow(text: en, slash: false, section: section).accessibilityHidden(true)
                Text(title).font(InstrumentType.text(.headline).bold())
                    .foregroundStyle(InstrumentPalette(isDark: scheme == .dark).ink(section)).accessibilityAddTraits(.isHeader)
            }
            Spacer(minLength: 4)
            Text(detail).instrumentReading(.footnote)
        }
        .padding(.bottom, 6)
        .overlay(alignment: .bottom) { InstrumentPalette(isDark: scheme == .dark).inkPrimary.frame(height: 1) }
    }
}

struct PortablePlate<S: Shape>: View {
    var shape: S
    @Environment(\.colorScheme) private var scheme
    private let edge = Color(white: 18/255)

    var body: some View {
        shape.fill(InstrumentPalette(isDark: scheme == .dark).signal)
            .overlay {
                Canvas { context, size in
                    let unit = size.height / 80
                    context.translateBy(x: size.width - 240 * unit, y: 0)
                    context.scaleBy(x: unit, y: unit)
                    var p = Path()
                    func contour(_ a: CGFloat, _ b: CGFloat, _ c: CGFloat, _ d: CGFloat, _ e: CGFloat, _ f: CGFloat,
                                 _ g: CGFloat, _ h: CGFloat, _ i: CGFloat, _ j: CGFloat, _ k: CGFloat, _ l: CGFloat) {
                        p.move(to: .init(x: a, y: b))
                        p.addCurve(to: .init(x: g, y: h), control1: .init(x: c, y: d), control2: .init(x: e, y: f))
                        p.addCurve(to: .init(x: k, y: l), control1: .init(x: 2*g-e, y: 2*h-f), control2: .init(x: i, y: j))
                    }
                    contour(120,-4,150,14,176,10,200,26,236,60,248,58)
                    contour(136,-4,162,10,186,8,206,22,238,50,248,46)
                    contour(104,-4,138,18,166,18,192,32,230,72,248,72)
                    contour(92,2,128,26,160,28,186,40,222,84,240,86)
                    contour(152,-4,176,6,196,6,214,18,240,40,248,36)
                    context.stroke(p, with: .color(edge.opacity(0.16)), lineWidth: 1)
                }
            }
            .overlay { shape.stroke(edge, lineWidth: 3) }
            .clipShape(shape)
            .background { shape.fill(edge.opacity(0.9)).offset(x: 2, y: 2) }
            .allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct PortablePillStyle: ButtonStyle {
    var primary = false
    var small = false
    var expands = false
    @Environment(\.isEnabled) private var enabled
    @Environment(\.isFocused) private var focused
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .subheadline) private var size: CGFloat = 15

    func makeBody(configuration: Configuration) -> some View {
        let fontSize = small ? size * 0.8 : size
        return HStack(spacing: 6) {
            Rectangle().opacity(0.32).frame(minWidth: 10, maxWidth: expands ? .infinity : 12, minHeight: 1, maxHeight: 1)
            configuration.label.font(InstrumentType.fixed(fontSize, weight: primary ? .heavy : .semibold))
                .fixedSize(horizontal: false, vertical: true).layoutPriority(1)
            Circle().strokeBorder(lineWidth: 2).overlay { Circle().frame(width: fontSize * 0.55) }
                .frame(width: fontSize * 1.25, height: fontSize * 1.25).accessibilityHidden(true)
        }
        .foregroundStyle(primary ? InstrumentPalette.onSignal : .white)
        .padding(.leading, small ? 12 : 10).padding(.trailing, small ? 8 : 10).padding(.vertical, 4)
        .frame(minHeight: small ? 36 : 44)
        .background {
            if primary { PortablePlate(shape: Capsule()) }
            else {
                Capsule().fill(Color(red: 66/255, green: 69/255, blue: 77/255))
                    .overlay(alignment: .trailing) { PortableHatch().frame(width: 38).opacity(0.5) }
                    .clipShape(Capsule())
                    .overlay(Capsule().strokeBorder(.white.opacity(0.78), lineWidth: 1))
            }
        }
        .overlay { if focused { Capsule().strokeBorder(.primary, lineWidth: 2).padding(-3) } }
        .opacity(enabled ? (configuration.isPressed ? 0.78 : 1) : 0.52)
        .frame(minHeight: 44).contentShape(Rectangle())
        .animation(reduceMotion ? nil : InstrumentLayout.press, value: configuration.isPressed)
    }
}

struct PortableDisconnectConfirmation: View, Equatable {
    let reviewID: UUID
    let phase: ScenePhase
    let cancel: () -> Void
    let confirm: () -> Void

    // Each presentation owns a new review. Traffic ticks must not replace the
    // pressed button, but a new review or scene transition must replace it.
    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.reviewID == rhs.reviewID && lhs.phase == rhs.phase
    }
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @AccessibilityFocusState private var questionFocused: Bool

    var body: some View {
        let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 12)) : AnyLayout(HStackLayout(spacing: 12))
        ZStack {
            InstrumentPalette(isDark: scheme == .dark).command.ignoresSafeArea()
            ViewThatFits(in: .vertical) {
                band(layout)
                ScrollView { band(layout) }
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isModal)
        .accessibilityAction(.escape, cancel)
        .onAppear { questionFocused = true }
    }

    private func band(_ layout: AnyLayout) -> some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        return VStack(spacing: 12) {
            Text("是否断开连接？").font(InstrumentType.text(.headline)).foregroundStyle(palette.inkPrimary)
                .accessibilityAddTraits(.isHeader).accessibilityFocused($questionFocused)
            Text("断开后，流量不再经过 ClashNext。").font(InstrumentType.text(.subheadline))
                .foregroundStyle(palette.inkSecondary).fixedSize(horizontal: false, vertical: true)
            layout {
                Button("取消", action: cancel).buttonStyle(PortablePillStyle(expands: true))
                    .keyboardShortcut(.cancelAction)
                Button("断开连接", action: confirm).buttonStyle(PortablePillStyle(primary: true, expands: true))
                    .accessibilityIdentifier("confirm-disconnect")
            }.frame(maxWidth: 412)
        }
        .multilineTextAlignment(.center).padding(.vertical, 24).padding(.horizontal, 16)
        .frame(maxWidth: .infinity)
        .background {
            palette.plane.overlay(alignment: .leading) {
                Text("CN").font(InstrumentPalette.saira(112, weight: 900)).italic().foregroundStyle(palette.inkPrimary.opacity(0.05))
                    .padding(.leading, 8).accessibilityHidden(true)
            }.clipped()
        }
    }
}

struct PortablePress: ButtonStyle {
    @Environment(\.isFocused) private var focused
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.contentShape(Rectangle())
            .opacity(configuration.isPressed ? 0.66 : 1)
            .overlay { if focused { Rectangle().strokeBorder(.primary, lineWidth: 2) } }
            .animation(reduceMotion ? nil : InstrumentLayout.press, value: configuration.isPressed)
    }
}

struct PortableSegment<Value: Hashable>: View {
    let options: [Value]
    let current: Value?
    let label: (Value) -> String
    var id: (Value) -> String = { String(describing: $0) }
    var prefix = ""
    let choose: (Value) -> Void
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 0)) : AnyLayout(HStackLayout(spacing: 0))
        layout {
            ForEach(options, id: \.self) { value in
                let selected = value == current
                Button { choose(value) } label: {
                    Text(label(value)).font(InstrumentType.text(.subheadline).weight(.semibold))
                        .foregroundStyle(selected ? palette.canvas : palette.inkPrimary)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(selected ? palette.inkPrimary : Color.clear)
                }
                .buttonStyle(PortablePress())
                .accessibilityLabel(prefix + label(value)).accessibilityIdentifier(id(value))
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(1).overlay(Rectangle().strokeBorder(palette.inkPrimary).allowsHitTesting(false))
    }
}

struct PortableTabBar: View, Equatable {
    let store: ClashNextStore
    let selection: Int
    @Binding var policyPage: PortablePolicyPage
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.colorScheme) private var scheme

    // Keep a press mounted across traffic samples. Read current capabilities
    // on activation rather than capturing a former session's destination.
    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.store === rhs.store && lhs.selection == rhs.selection
    }

    private func select(_ index: Int) {
        if index == 5 {
            store.selectedSection = PortableCapabilities(store).entry
        } else {
            if index == 1 { policyPage = .groups }
            store.selectedCompactTab = index
        }
    }

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(spacing: 0) {
            InstrumentRule()
            if typeSize.isAccessibilitySize {
                ViewThatFits(in: .horizontal) {
                    buttons
                    ScrollView(.horizontal) { buttons }
                }
            } else { buttons }
        }
        .frame(maxWidth: .infinity)
        .background(palette.plane.ignoresSafeArea(edges: .bottom))
    }

    private var buttons: some View {
        HStack(spacing: 4) {
            item(0, "首页", .home)
            item(1, "策略", .policies)
            item(2, "请求", .requests)
            item(5, "增强", .enhance)
            item(4, "工具", .tools)
            item(3, "配置", .profiles)
        }
        .padding(.horizontal, 8).padding(.top, 4).padding(.bottom, 8)
    }

    private func item(_ index: Int, _ title: String, _ icon: PortableIcon) -> some View {
        let selected = selection == index
        let palette = InstrumentPalette(isDark: scheme == .dark)
        return Button { select(index) } label: {
            VStack(spacing: 4) {
                icon.glyph
                Text(title).font(InstrumentType.text(.footnote).weight(selected ? .heavy : .medium))
                    .fixedSize(horizontal: typeSize.isAccessibilitySize, vertical: true)
            }
            .foregroundStyle(selected ? InstrumentPalette.onSignal : palette.ink(icon.section))
            .padding(.horizontal, 4).frame(minWidth: 44, maxWidth: .infinity, minHeight: 44)
            .background { if selected { PortablePlate(shape: InstrumentCut()) } }
            .contentShape(Rectangle())
        }
        .buttonStyle(PortablePress()).accessibilityLabel(title).accessibilityIdentifier(title)
        .accessibilityActivationPoint(UnitPoint.center)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

struct PortableHeader: View {
    let store: ClashNextStore
    let index: Int
    let capabilities: PortableCapabilities
    @Environment(\.colorScheme) private var scheme
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var probeSheet = false

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        if index == 0 {
            HStack(spacing: 9) {
                Text("C").font(InstrumentPalette.saira(15, weight: 800)).frame(width: 29, height: 29)
                    .foregroundStyle(InstrumentPalette.onSignal).background(palette.signal, in: InstrumentCut()).accessibilityHidden(true)
                Text("CLASHNEXT").font(InstrumentPalette.saira(15, weight: 800)).tracking(1.2)
                    .foregroundStyle(InstrumentPalette.commandInk).lineLimit(1).minimumScaleFactor(0.72)
                    .accessibilityLabel("ClashNext")
                    .accessibilityValue(store.kernelBlock == .blocked ? "内核已阻断" :
                        (store.isSystemTunnelConnected ? "增强模式已连接" : (store.isLocalRuntimeRunning ? "本地代理运行中" : "代理未运行")))
                Spacer(minLength: 0)
                Button("设置") { store.selectedSection = .settings }
                    .buttonStyle(PortablePillStyle(small: true, expands: true)).frame(width: typeSize.isAccessibilitySize ? 128 : 100)
                    .accessibilityIdentifier("home-settings")
            }
            .padding(.leading, 16).padding(.trailing, 12).padding(.vertical, 4)
            .background(palette.command, ignoresSafeAreaEdges: [])
            HStack(spacing: 0) {
                Color(red: 1, green: 0, blue: 240/255)
                palette.signal
                Color(red: 0, green: 1, blue: 162/255)
            }.frame(height: 3).accessibilityHidden(true)
        } else {
            let pair = title
            let layout: AnyLayout = if typeSize.isAccessibilitySize {
                AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            } else if index == 4 {
                // Measure the complete tools and return group before squeezing the title.
                AnyLayout(InstrumentActionRow())
            } else {
                AnyLayout(HStackLayout(spacing: 12))
            }
            layout {
                VStack(alignment: .leading, spacing: 3) {
                    PortableEyebrow(text: pair.0, section: pair.2).accessibilityHidden(true)
                    Text(pair.1).font(InstrumentType.text(.title3).weight(.heavy)).foregroundStyle(palette.ink(pair.2)).accessibilityAddTraits(.isHeader)
                }
                if index != 4 && !typeSize.isAccessibilitySize { Spacer(minLength: 0) }
                switch index {
                case 1:
                    Button("自动组测速") { probeSheet = true }
                        .buttonStyle(PortablePillStyle(small: true)).disabled(store.localHealthProbes == nil)
                        .sheet(isPresented: $probeSheet) {
                            ScrollView {
                                VStack(alignment: .leading, spacing: 14) {
                                    PortableSectionTitle(en: "SPEED TEST", title: "自动组测速", section: .speed)
                                    SessionHealthProbes(store: store)
                                    Button("完成") { probeSheet = false }
                                        .buttonStyle(PortablePillStyle(primary: true, expands: true))
                                        .keyboardShortcut(.cancelAction)
                                }.padding(16)
                            }.background(palette.canvas).presentationDetents([.medium, .large])
                        }
                case 2:
                    Text(store.snapshot.map { "\($0.counts.active_connections) 个活动连接" } ?? "活动连接未采样").font(InstrumentType.text(.footnote))
                case 3:
                    Button("偏好设置") { store.selectedSection = .settings }
                        .buttonStyle(PortablePillStyle(small: true)).accessibilityIdentifier("profile-settings")
                case 4:
                    HStack(spacing: 4) {
                        tool(.settings, "设置", .settings)
                        tool(.test, "测试与诊断", .tools)
                        Button(store.selectedSection == .settings ? "返回配置" : "返回首页") {
                            store.selectedSection = store.selectedSection == .settings ? .profiles : .overview
                        }
                            .buttonStyle(PortablePillStyle(small: true)).keyboardShortcut(.cancelAction)
                            .fixedSize(horizontal: !typeSize.isAccessibilitySize, vertical: true)
                    }
                default:
                    Text(capabilities.summary).font(InstrumentType.text(.footnote))
                }
            }
            .padding(.horizontal, 16).padding(.vertical, 10).frame(maxWidth: .infinity, alignment: .leading)
            InstrumentRule()
        }
    }

    private func tool(_ section: WorkbenchSection, _ title: String, _ icon: PortableIcon) -> some View {
        let selected = (store.selectedSection == .settings) == (section == .settings)
        return Button { store.selectedSection = section } label: {
            icon.glyph.frame(width: 44, height: 44)
                .foregroundStyle(selected ? InstrumentPalette.onSignal : InstrumentPalette(isDark: scheme == .dark).ink(section))
                .background { if selected { PortablePlate(shape: Rectangle()) } }
        }
        .buttonStyle(PortablePress()).accessibilityLabel(title).accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var title: (String, String, WorkbenchSection) {
        switch index {
        case 1: ("POLICIES", "策略", .policies)
        case 2: ("REQUESTS", "请求", .connections)
        case 3: ("PROFILES", "配置", .profiles)
        case 4: store.selectedSection == .settings ? ("SETTINGS", "偏好设置", .settings) : ("TOOLS", "工具", .test)
        default: ("ENHANCE", "增强", .modules)
        }
    }
}
#endif
