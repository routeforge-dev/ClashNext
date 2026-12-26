import CoreText
import Foundation
import SwiftUI

#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

// Endfield v6: retain the final signal-frame plates; use separate inks for category labels.
struct InstrumentPalette: Sendable {
    let isDark: Bool

    var canvas: Color { Self.hex(isDark ? 0x15161C : 0xF6F5F0) }
    var plane: Color { Self.hex(isDark ? 0x1D1F27 : 0xFFFFFF) }
    var inkPrimary: Color { Self.hex(isDark ? 0xECEDEF : 0x1E2027) }
    var inkSecondary: Color { Self.hex(isDark ? 0xA9ADB8 : 0x5E5A60) }
    var hairline: Color { Self.hex(isDark ? 0x3A3E4C : 0xCFCCC0) }
    var recessed: Color { Self.hex(isDark ? 0x262935 : 0xECEAE2) }
    var directSeries: Color { Self.hex(isDark ? 0xC9A86A : 0xA88540) }
    var proxySeries: Color { Self.hex(isDark ? 0x5A8CFF : 0x3E7BFA) }
    var rejectSeries: Color { Self.hex(isDark ? 0x7D8A99 : 0x6E7A88) }

    var signal: Color { Self.hex(isDark ? 0xD6D119 : 0xE5DF19) }
    static let onSignal = hex(0x161616)
    var command: Color { Self.hex(isDark ? 0x2C2F3B : 0x33353D) }
    static let commandInk = hex(0xECEDEF)
    static let commandRule = hex(0x3A3E4C)

    static func saira(_ size: CGFloat, weight: CGFloat = 700, width: CGFloat = 125) -> Font {
        let axes: [NSNumber: CGFloat] = [0x77676874: weight, 0x77647468: width]
        let attributes: [String: Any] = [kCTFontFamilyNameAttribute as String: "Saira",
                                         kCTFontVariationAttribute as String: axes]
        let descriptor = CTFontDescriptorCreateWithAttributes(attributes as CFDictionary)
        return Font(CTFontCreateWithFontDescriptor(descriptor, size, nil))
    }

    func series(_ name: String) -> Color {
        switch name {
        case "teal": Self.hex(isDark ? 0x2EC4C9 : 0x1A9A9F)
        case "magenta": Self.hex(isDark ? 0xE64A8C : 0xD2367A)
        case "orange": Self.hex(isDark ? 0xFF8A2A : 0xD9701A)
        case "steel": proxySeries
        case "mint": Self.hex(isDark ? 0x5BD69A : 0x2E9E68)
        case "violet": Self.hex(isDark ? 0x9B6BFF : 0x8457F0)
        case "sand": directSeries
        default: rejectSeries
        }
    }

    // Series colors identify measured data. These higher-contrast inks label
    // destinations even when there is no profile, history, or live session.
    func ink(_ section: WorkbenchSection) -> Color {
        switch section {
        case .policies: Self.hex(isDark ? 0x90B5FF : 0x2256AE)
        case .overview, .connections, .traffic: Self.hex(isDark ? 0x56D5D8 : 0x006C71)
        case .rules, .modules, .scripts, .rewrite: Self.hex(isDark ? 0xFFAA65 : 0x954409)
        case .dns, .mitm: Self.hex(isDark ? 0xFF85B7 : 0x9E2058)
        case .nodes, .speed: Self.hex(isDark ? 0x78DEAD : 0x176843)
        case .subscriptions, .profiles: Self.hex(isDark ? 0xBEA3FF : 0x633DA9)
        case .advanced: Self.hex(isDark ? 0xE0BE82 : 0x795818)
        case .diagnostics, .settings: Self.hex(isDark ? 0xB0C0D0 : 0x445668)
        }
    }

    func rateInk(upload: Bool) -> Color { ink(upload ? .rules : .traffic) }

    private static func hex(_ value: UInt32) -> Color {
        Color(.sRGB, red: Double(value >> 16 & 0xFF) / 255,
              green: Double(value >> 8 & 0xFF) / 255, blue: Double(value & 0xFF) / 255, opacity: 1)
    }
}

enum SignalTone: Sendable {
    case neutral, healthy, degraded, blocked
}
enum InstrumentLayout {
    static let cut: CGFloat = 5
    static let minimumTarget: CGFloat = 44
    static let readingWidth: CGFloat = 680
    static let press = Animation.timingCurve(0.7, 0, 0.2, 1, duration: 0.12)
}

struct InstrumentCut: Shape {
    func path(in rect: CGRect) -> Path {
        let cut = min(InstrumentLayout.cut, rect.width / 2, rect.height / 2)
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY - cut))
        path.addLine(to: CGPoint(x: rect.maxX - cut, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}

@MainActor
struct InstrumentEyebrow: View {
    @ScaledMetric(relativeTo: .caption) private var size: CGFloat = 11
    let title: String
    @Environment(\.colorScheme) private var colorScheme

    let section: WorkbenchSection

    init(_ title: String, section: WorkbenchSection) {
        self.title = title
        self.section = section
    }

    var body: some View {
        Text("// \(title)")
            .font(InstrumentPalette.saira(size, weight: 600))
            .tracking(size * 0.14)
            .foregroundStyle(InstrumentPalette(isDark: colorScheme == .dark).ink(section))
            .accessibilityHidden(true)
    }
}

@MainActor
struct InstrumentHeading: View {
    @Environment(\.colorScheme) private var colorScheme
    let eyebrow: String
    let section: WorkbenchSection
    let title: String

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            InstrumentEyebrow(eyebrow, section: section)
            Text(title)
                .font(InstrumentType.text(.title3).bold())
                .foregroundStyle(InstrumentPalette(isDark: colorScheme == .dark).ink(section))
                .accessibilityAddTraits(.isHeader)
        }
    }
}

@MainActor
struct InstrumentButtonStyle: ButtonStyle {
    enum Treatment { case secondary, primary, navigation, command }

    var treatment: Treatment = .secondary
    var selected = false
    var horizontalPadding: CGFloat = 12
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.isFocused) private var isFocused
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @ViewBuilder func makeBody(configuration: Configuration) -> some View {
        if treatment == .primary {
            SignalPill(primary: true).makeBody(configuration: configuration)
        } else {
            plate(configuration)
        }
    }

    private func plate(_ configuration: Configuration) -> some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        let accented = isEnabled && selected
        let command = treatment == .command
        let foreground = accented ? InstrumentPalette.onSignal : (command ? InstrumentPalette.commandInk : palette.inkPrimary)
        let fill = accented ? palette.signal
            : (command ? InstrumentPalette.commandRule : (treatment == .navigation ? Color.clear : palette.recessed))
        return configuration.label
            .font(InstrumentType.text(.subheadline).weight(selected ? .bold : .semibold))
            .foregroundStyle(foreground)
            .padding(.horizontal, horizontalPadding)
            .padding(.vertical, 4)
            .frame(minWidth: InstrumentLayout.minimumTarget, minHeight: InstrumentLayout.minimumTarget)
            .background(fill)
            .overlay {
                if accented { SignalContour() }
            }
            .overlay(alignment: .leading) {
                GeometryReader { geometry in
                    foreground.opacity(0.15)
                        .frame(width: configuration.isPressed ? geometry.size.width : 0)
                }
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            }
            .overlay {
                if isFocused {
                    InstrumentCut().stroke(foreground, lineWidth: 2).padding(2)
                        .allowsHitTesting(false)
                }
            }
            .clipShape(InstrumentCut())
            .overlay {
                if accented {
                    InstrumentCut().stroke(InstrumentPalette.onSignal, lineWidth: 1.5)
                    InstrumentCut().stroke(foreground.opacity(0.42), lineWidth: 1).padding(3)
                } else if command || (palette.isDark && treatment != .navigation) {
                    InstrumentCut().stroke(InstrumentPalette.commandInk.opacity(0.72), lineWidth: 1).padding(1)
                }
            }
            .background {
                if accented && !configuration.isPressed {
                    InstrumentCut().fill(InstrumentPalette.onSignal).offset(x: 2, y: 2)
                }
            }
            .contentShape(Rectangle())
            .opacity(isEnabled ? 1 : 0.57)
            .animation(reduceMotion ? nil : InstrumentLayout.press, value: configuration.isPressed)
    }
}

@MainActor
struct InstrumentToggleStyle: ToggleStyle {
    @Environment(\.colorScheme) private var colorScheme

    func makeBody(configuration: Configuration) -> some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        Button {
            configuration.isOn.toggle()
        } label: {
            HStack(spacing: 10) {
                configuration.label
                Spacer(minLength: 5)
                Image(systemName: configuration.isOn ? "checkmark.square.fill" : "square")
                    .foregroundStyle(palette.inkPrimary)
            }
        }
        .buttonStyle(InstrumentButtonStyle())
        .accessibilityRepresentation {
            Toggle(isOn: configuration.$isOn) { configuration.label }.toggleStyle(.switch)
        }
    }
}

@MainActor
private struct InstrumentField: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme

    func body(content: Content) -> some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        content
            .textFieldStyle(.plain)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .frame(minHeight: InstrumentLayout.minimumTarget)
            .background(palette.canvas)
            .overlay(Rectangle().strokeBorder(palette.inkSecondary, lineWidth: 1).allowsHitTesting(false))
    }
}

@MainActor
extension View {
    func instrumentField() -> some View { modifier(InstrumentField()) }
}

@MainActor
struct InstrumentRule: View {
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        InstrumentPalette(isDark: colorScheme == .dark).hairline
            .frame(height: 1)
            .accessibilityHidden(true)
    }
}

@MainActor
struct InstrumentEmpty: View {
    @Environment(\.colorScheme) private var colorScheme
    let message: String

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 0) {
            Canvas { context, size in
                var lines = Path()
                var x = -size.height
                while x < size.width {
                    lines.move(to: CGPoint(x: x, y: size.height))
                    lines.addLine(to: CGPoint(x: x + size.height, y: 0))
                    x += 9.2
                }
                context.stroke(lines, with: .color(palette.inkPrimary.opacity(0.16)), lineWidth: 1.5)
            }
            .frame(height: 14)
            .clipped()
            .accessibilityHidden(true)
            Text(message)
                .font(InstrumentType.text(.subheadline))
                .foregroundStyle(palette.ink(.overview))
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(palette.canvas)
    }
}

@MainActor
struct InstrumentFigure: View {
    @Environment(\.colorScheme) private var colorScheme
    let label: String
    let value: String
    var prominent = false

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(InstrumentType.text(.caption).weight(.semibold)).foregroundStyle(palette.inkSecondary)
            Text(value)
                .font(InstrumentType.text(prominent ? .title2 : .headline).bold())
                .monospacedDigit()
                .foregroundStyle(palette.inkPrimary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

// Keep each control in the same accessibility and focus hierarchy as the available width changes.
struct InstrumentActionRow: Layout {
    private let spacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(subviews, width: proposal.width ?? .infinity).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let arrangement = arrange(subviews, width: bounds.width)
        for (subview, frame) in zip(subviews, arrangement.frames) {
            subview.place(at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY),
                          anchor: .topLeading, proposal: ProposedViewSize(frame.size))
        }
    }

    private func arrange(_ subviews: Subviews, width: CGFloat) -> (size: CGSize, frames: [CGRect]) {
        var frames: [CGRect] = []
        var usedWidth: CGFloat = 0
        var rowHeight: CGFloat = 0
        var x: CGFloat = 0
        var y: CGFloat = 0
        for subview in subviews {
            let ideal = subview.sizeThatFits(.unspecified)
            let size = ideal.width > width ? subview.sizeThatFits(ProposedViewSize(width: width, height: nil)) : ideal
            if x > 0 && x + size.width > width {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            usedWidth = max(usedWidth, x + size.width)
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
        return (CGSize(width: usedWidth, height: y + rowHeight), frames)
    }
}

enum InstrumentFormat {
    static func rate(_ bytesPerSec: UInt64?) -> String {
        guard let bytesPerSec else { return "—" }
        if bytesPerSec == 0 { return "0 B/s" }
        let units = ["B/s", "KB/s", "MB/s", "GB/s"]
        var value = Double(bytesPerSec)
        var idx = 0
        while value >= 1024.0 && idx < units.count - 1 {
            value /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(bytesPerSec) B/s"
        }
        return String(format: "%.1f %@", value, units[idx])
    }

    static func bytes(_ total: UInt64?) -> String {
        guard let total else { return "—" }
        if total == 0 { return "0 B" }
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(total)
        var idx = 0
        while value >= 1024.0 && idx < units.count - 1 {
            value /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(total) B"
        }
        return String(format: "%.2f %@", value, units[idx])
    }

    static func rtt(_ ms: UInt64?) -> String {
        guard let ms else { return "—" }
        return "\(ms) ms"
    }

    @MainActor
    static func copyToClipboard(_ text: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = text
        #endif
    }
}

@MainActor
struct InstrumentPlane<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    var strongRule = false
    var padding: CGFloat = 14
    @ViewBuilder let content: () -> Content

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 10, content: content)
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(palette.plane)
            .overlay(alignment: .top) {
                Rectangle()
                    .fill(strongRule ? palette.inkPrimary : palette.hairline)
                    .frame(height: strongRule ? 3 : 1)
                    .allowsHitTesting(false)
            }
    }
}

@MainActor
struct InstrumentBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let label: String
    let tone: SignalTone
    var showDot = true
    var textIdentifier: String? = nil

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        HStack(spacing: 6) {
            if showDot {
                Image(systemName: tone == .healthy ? "checkmark" : tone == .neutral ? "minus" : "exclamationmark")
                    .font(InstrumentType.text(.caption2).weight(.bold))
                    .accessibilityHidden(true)
            }
            if let textIdentifier {
                badgeText.accessibilityIdentifier(textIdentifier)
            } else {
                badgeText
            }
        }
        .foregroundStyle(palette.inkPrimary)
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(palette.recessed)
    }

    private var badgeText: some View {
        Text(label)
            .font(InstrumentType.text(.caption).weight(.semibold).width(.expanded))
            .monospacedDigit()
    }
}

@MainActor
struct SignalWaveformView: View {
    @Environment(\.colorScheme) private var colorScheme
    let samples: [TrafficSampleV2]
    let filterPeaksOnly: Bool

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        let history = samples.suffix(60)
        let peak = history.map { max($0.up_bps, $0.down_bps) }.max() ?? 0
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("最近采样")
                Spacer()
                Text("↑ 上传 ━").foregroundStyle(palette.rateInk(upload: true))
                Text("↓ 下载 ┄").foregroundStyle(palette.rateInk(upload: false))
            }
            .font(InstrumentType.text(.caption))
            .foregroundStyle(palette.inkSecondary)
            if history.isEmpty {
                InstrumentEmpty(message: "采集到流量后，这里会显示上传和下载速率。")
            } else {
                Canvas { context, size in
                    func plot(_ values: [UInt64], color: Color, dash: [CGFloat] = []) {
                        var line = Path()
                        for (index, value) in values.enumerated() {
                            let ratio = CGFloat(value) / CGFloat(max(1, peak))
                            let x = CGFloat(index) / CGFloat(max(1, values.count - 1)) * size.width
                            let y = size.height - 2 - ((filterPeaksOnly && ratio < 0.25) ? 0 : ratio) * (size.height - 4)
                            let point = CGPoint(x: x, y: y)
                            if index == 0 { line.move(to: point) } else { line.addLine(to: point) }
                            if values.count == 1 {
                                context.fill(Path(ellipseIn: CGRect(x: x, y: y - 2, width: 4, height: 4)), with: .color(color))
                            }
                        }
                        context.stroke(line, with: .color(color), style: StrokeStyle(lineWidth: 1.5, dash: dash))
                    }
                    var baseline = Path()
                    baseline.move(to: CGPoint(x: 0, y: size.height - 1))
                    baseline.addLine(to: CGPoint(x: size.width, y: size.height - 1))
                    context.stroke(baseline, with: .color(palette.hairline))
                    plot(history.map(\.up_bps), color: palette.series("steel"))
                    plot(history.map(\.down_bps), color: palette.series("teal"), dash: [4, 3])
                }
                .frame(height: 50)
                .accessibilityLabel("流量峰值 \(InstrumentFormat.rate(peak))")
            }
        }
        .padding(.top, 4)
    }
}

enum ClientAppearance: String, CaseIterable {
    case system = "跟随系统"
    case light = "浅色"
    case dark = "深色"

    var scheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}
