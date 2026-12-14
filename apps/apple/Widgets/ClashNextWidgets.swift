import AppIntents
import SwiftUI
import WidgetKit

// Endfield palette: paper / ink, one accent used only as a fill.
private enum WidgetPalette {
    static let paper = Color(.sRGB, red: 0xF4 / 255, green: 0xF4 / 255, blue: 0xF2 / 255, opacity: 1)
    static let ink = Color(.sRGB, red: 0x19 / 255, green: 0x19 / 255, blue: 0x19 / 255, opacity: 1)
    static let accent = Color(.sRGB, red: 0xEB / 255, green: 0xE6 / 255, blue: 0x00 / 255, opacity: 1)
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
                .containerBackground(for: .widget) { WidgetPalette.paper }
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

struct TunnelStatusView: View {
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
            VStack(alignment: .leading, spacing: 10) {
                status
                Spacer(minLength: 0)
                action
            }
        }
    }

    private var status: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("CLASHNEXT")
                .font(.caption2.weight(.semibold))
                .tracking(1.2)
                .foregroundStyle(WidgetPalette.ink.opacity(0.6))
            HStack(spacing: 8) {
                Rectangle()
                    .fill(phase == .connected ? WidgetPalette.accent : WidgetPalette.paper)
                    .overlay(Rectangle().strokeBorder(WidgetPalette.ink, lineWidth: 1.5))
                    .frame(width: 12, height: 12)
                    .accessibilityHidden(true)
                Text(phase.title)
                    .font(.headline)
                    .foregroundStyle(WidgetPalette.ink)
            }
            if phase.requiresApp {
                Text("打开 ClashNext 完成授权")
                    .font(.caption2)
                    .foregroundStyle(WidgetPalette.ink.opacity(0.6))
            }
        }
        .redacted(reason: entry.phase == nil ? .placeholder : [])
    }

    /// When only the app can fix the state, no intent button is shown: tapping the
    /// widget opens ClashNext, which owns VPN authorization.
    @ViewBuilder
    private var action: some View {
        if entry.phase == nil || phase.requiresApp {
            Text("打开 App")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(WidgetPalette.ink)
                .frame(maxWidth: .infinity, minHeight: 32)
                .overlay(Rectangle().strokeBorder(WidgetPalette.ink, lineWidth: 1.5))
        } else {
            Button(intent: ToggleConnectionIntent()) {
                Text(phase.isActive ? "断开" : "连接")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(WidgetPalette.ink)
                    .frame(maxWidth: .infinity, minHeight: 32)
                    .background(phase.isActive ? WidgetPalette.paper : WidgetPalette.accent)
                    .overlay(Rectangle().strokeBorder(WidgetPalette.ink, lineWidth: 1.5))
            }
            .buttonStyle(.plain)
        }
    }

    #if os(iOS)
    private var accessory: some View {
        HStack(spacing: 6) {
            Image(systemName: phase == .connected ? "network.badge.shield.half.filled" : "network")
            VStack(alignment: .leading, spacing: 0) {
                Text("ClashNext").font(.caption2)
                Text(phase.title).font(.headline)
            }
            Spacer(minLength: 0)
        }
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
            ControlWidgetToggle("ClashNext", isOn: phase.isActive, action: SetConnectionIntent()) { on in
                Label(phase.title, systemImage: on ? "network.badge.shield.half.filled" : "network")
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
