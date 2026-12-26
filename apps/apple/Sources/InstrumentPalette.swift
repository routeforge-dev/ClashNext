import SwiftUI

// Shared by the host apps and WidgetKit. Series identify data, never text.
struct InstrumentPalette: Sendable {
    let isDark: Bool

    var canvas: Color { Self.hex(isDark ? 0x15161C : 0xF6F5F0) }
    var plane: Color { Self.hex(isDark ? 0x1D1F27 : 0xFFFFFF) }
    var inkPrimary: Color { Self.hex(isDark ? 0xECEDEF : 0x1E2027) }
    var inkSecondary: Color { Self.hex(isDark ? 0xA9ADB8 : 0x5E5A60) }
    var hairline: Color { Self.hex(isDark ? 0x3A3E4C : 0xCFCCC0) }
    var recessed: Color { Self.hex(isDark ? 0x262935 : 0xECEAE2) }
    var signal: Color { Self.hex(isDark ? 0xD6D119 : 0xE5DF19) }
    static let onSignal = hex(0x161616)
    var command: Color { Self.hex(isDark ? 0x2C2F3B : 0x33353D) }
    static let commandInk = hex(0xECEDEF)
    static let commandRule = hex(0x3A3E4C)

    func series(_ name: String) -> Color {
        switch name {
        case "teal": Self.hex(isDark ? 0x2EC4C9 : 0x1A9A9F)
        case "magenta": Self.hex(isDark ? 0xE64A8C : 0xD2367A)
        case "orange": Self.hex(isDark ? 0xFF8A2A : 0xD9701A)
        case "steel": Self.hex(isDark ? 0x5A8CFF : 0x3E7BFA)
        case "mint": Self.hex(isDark ? 0x5BD69A : 0x2E9E68)
        case "violet": Self.hex(isDark ? 0x9B6BFF : 0x8457F0)
        case "sand": Self.hex(isDark ? 0xC9A86A : 0xA88540)
        default: Self.hex(isDark ? 0x7D8A99 : 0x6E7A88)
        }
    }

    func rateInk(upload: Bool) -> Color {
        upload ? Self.hex(isDark ? 0xFFAA65 : 0x954409) : Self.hex(isDark ? 0x56D5D8 : 0x006C71)
    }

    static func hex(_ value: UInt32) -> Color {
        Color(.sRGB, red: Double(value >> 16 & 0xFF) / 255,
              green: Double(value >> 8 & 0xFF) / 255, blue: Double(value & 0xFF) / 255, opacity: 1)
    }
}
