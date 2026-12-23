import AppIntents
import SwiftUI
import WidgetKit

// Endfield palette: paper / ink, one accent used only as a fill.
private enum WidgetPalette {
    static let ink = Color.primary
    static let onSignal = Color(.sRGB, white: 0.086, opacity: 1)
    static func paper(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? rgb(0x1D1F27) : rgb(0xF6F5F0)
    }
    static func accent(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? rgb(0xD6D119) : rgb(0xE5DF19)
    }
    private static func rgb(_ value: UInt32) -> Color {
        Color(.sRGB, red: Double(value >> 16) / 255, green: Double(value >> 8 & 255) / 255,
              blue: Double(value & 255) / 255, opacity: 1)
    }
}

struct TunnelEntry: TimelineEntry {
    let date: Date
    /// `nil` only for the gallery placeholder, which renders redacted.
    let phase: TunnelPhase?
}

struct TunnelStatusProvider: TimelineProvider {
    func placeholder(in context: Context) -> TunnelEntry {
        TunnelEntry(date: .now, phase: nil)
    }

    func getSnapshot(in context: Context, completion: @escaping @Sendable (TunnelEntry) -> Void) {
        Task {
            let phase = await TunnelControl.shared.phase()
            completion(TunnelEntry(date: .now, phase: phase))
        }
    }

    func getTimeline(in context: Context, completion: @escaping @Sendable (Timeline<TunnelEntry>) -> Void) {
        Task {
            let phase = await TunnelControl.shared.phase()
            // Transitional phases are re-read soon; steady states wait for an explicit reload
            // from the app or an intent, with a slow fallback for changes made in Settings.
            let transitional = phase == .connecting || phase == .disconnecting || phase == .reasserting
            let next = Date.now.addingTimeInterval(transitional ? 15 : 15 * 60)
            completion(Timeline(entries: [TunnelEntry(date: .now, phase: phase)], policy: .after(next)))
        }
    }
}

struct TunnelStatusWidget: Widget {
    static let kind = "zone.routeforge.clashnext.status"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: Self.kind, provider: TunnelStatusProvider()) { entry in
            TunnelStatusView(entry: entry)
                .containerBackground(for: .widget) { WidgetPaper() }
        }
        .configurationDisplayName("ClashNext 连接")
        .description("显示系统隧道的真实状态，并可一键连接或断开。")
        .supportedFamilies(Self.families)
    }

    private static var families: [WidgetFamily] {
        #if os(iOS)
        [.systemSmall, .systemMedium, .accessoryRectangular]
        #else
        [.systemSmall, .systemMedium]
        #endif
    }
}

private struct WidgetPaper: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View { WidgetPalette.paper(scheme) }
}

struct TunnelStatusView: View {
    @Environment(\.colorScheme) private var scheme
    let entry: TunnelEntry
    @Environment(\.widgetFamily) private var family

    private var phase: TunnelPhase { entry.phase ?? .disconnected }

    var body: some View {
        switch family {
        #if os(iOS)
        case .accessoryRectangular:
            accessory
        #endif
        case .systemMedium:
            HStack(alignment: .center, spacing: 16) {
                status
                Spacer(minLength: 0)
                action.frame(maxWidth: 140)
            }
        default:
            VStack(alignment: .leading, spacing: 4) {
                status
                Spacer(minLength: 0)
                action
            }
        }
    }

    private var status: some View {
        ViewThatFits {
            VStack(alignment: .leading, spacing: 6) {
                Text("// CLASHNEXT")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(WidgetPalette.ink.opacity(0.6))
                HStack(spacing: 8) {
                    Rectangle()
                        .fill(phase == .connected ? WidgetPalette.accent(scheme) : Color.clear)
                        .overlay(Rectangle().strokeBorder(WidgetPalette.ink, lineWidth: 1.5))
                        .frame(width: 12, height: 12)
                    Text(phase.title).font(.headline)
                }
            }
            Text(phase.title).font(.headline).lineLimit(2).minimumScaleFactor(0.8)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("ClashNext 系统隧道")
        .accessibilityValue(entry.phase?.title ?? "")
        .redacted(reason: entry.phase == nil ? .placeholder : [])
    }

    /// When only the app can fix the state, no intent button is shown: tapping the
    /// widget opens ClashNext, which owns VPN authorization.
    @ViewBuilder
    private var action: some View {
        switch entry.phase?.widgetAction {
        case .connect:
            Button(intent: ConnectIntent()) { actionLabel("连接", primary: true) }
                .buttonStyle(.plain)
                .accessibilityLabel("连接 ClashNext 系统隧道")
        case .disconnect:
            let cancelling = phase == .connecting || phase == .reasserting
            Button(intent: DisconnectIntent()) { actionLabel(cancelling ? "取消" : "断开", primary: false) }
                .buttonStyle(.plain)
                .accessibilityLabel(cancelling ? "取消 ClashNext 系统隧道连接" : "断开 ClashNext 系统隧道")
        case nil:
            Text("打开 App")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(WidgetPalette.ink)
                .lineLimit(1).minimumScaleFactor(0.8)
                .frame(maxWidth: .infinity, minHeight: 44)
                .overlay(Rectangle().strokeBorder(WidgetPalette.ink, lineWidth: 1.5))
                .accessibilityLabel("打开 ClashNext")
        }
    }

    private func actionLabel(_ title: String, primary: Bool) -> some View {
        let ink = primary ? WidgetPalette.onSignal : WidgetPalette.ink
        return Text(title)
            .font(.footnote.weight(.semibold))
            .foregroundStyle(ink)
            .lineLimit(1)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(primary ? WidgetPalette.accent(scheme) : WidgetPalette.paper(scheme))
            .overlay(Rectangle().strokeBorder(ink.opacity(0.85), lineWidth: 1).padding(3))
            .overlay(alignment: .topTrailing) {
                HStack(spacing: 3) {
                    ForEach(0..<3, id: \.self) { _ in
                        Rectangle().fill(ink.opacity(0.32)).frame(width: 1, height: 6).rotationEffect(.degrees(36))
                    }
                }.padding(6).accessibilityHidden(true).allowsHitTesting(false)
            }
    }

    #if os(iOS)
    private var accessory: some View {
        HStack(spacing: 6) {
            Image(systemName: phase == .connected ? "network.badge.shield.half.filled" : "network")
            ViewThatFits {
                VStack(alignment: .leading, spacing: 0) {
                    Text("ClashNext").font(.caption2)
                    Text(phase.title).font(.headline)
                }
                Text(phase.title).font(.headline).lineLimit(1).minimumScaleFactor(0.8)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("ClashNext 系统隧道")
        .accessibilityValue(entry.phase?.title ?? "")
        .redacted(reason: entry.phase == nil ? .placeholder : [])
        .widgetAccentable()
    }
    #endif
}

#if os(iOS)
@available(iOS 18.0, *)
struct TunnelControlValueProvider: ControlValueProvider {
    var previewValue: TunnelPhase { .disconnected }

    func currentValue() async throws -> TunnelPhase {
        await TunnelControl.shared.phase()
    }
}

/// Control Center toggle showing the real phase. Extensions cannot launch the app,
/// so if the VPN configuration is missing or not authorized the label says so
/// ("未授权"/"未启用") and the intent fails with a message asking to open ClashNext.
@available(iOS 18.0, *)
struct TunnelControlWidget: ControlWidget {
    static let kind = "zone.routeforge.clashnext.control"

    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: Self.kind, provider: TunnelControlValueProvider()) { phase in
            ControlWidgetToggle("ClashNext", isOn: phase.isActive, action: SetConnectionIntent()) { _ in
                Label(phase.title, systemImage: phase == .connected ? "network.badge.shield.half.filled" : "network")
            }
        }
        .displayName("ClashNext 连接")
        .description("连接或断开 ClashNext 系统隧道。")
    }
}
#endif

@main
struct ClashNextWidgetBundle: WidgetBundle {
    var body: some Widget {
        TunnelStatusWidget()
        #if os(iOS)
        if #available(iOS 18.0, *) {
            TunnelControlWidget()
        }
        #endif
    }
}
