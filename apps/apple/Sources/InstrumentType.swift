import Foundation
import SwiftUI

// Host and WidgetKit use the same decimal traffic scale, independent of the
// system's file-size formatter. Configuration limits are still in KiB/MiB.
enum InstrumentFormat {
    private static let units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"]

    static func bytes(_ total: UInt64?) -> String {
        guard let total else { return "未采样" }
        if total < 1_000 { return "\(total) B" }
        var amount = Double(total) / 1_000
        var index = 1
        while amount >= 1_000 {
            amount /= 1_000
            index += 1
        }
        return String(format: "%.2f %@", amount, units[index])
    }

    static func rate(_ bytesPerSec: UInt64?) -> String {
        guard let bytesPerSec else { return "未采样" }
        return bytes(bytesPerSec) + "/s"
    }
}

// Use Apple's semantic type scales for prose; display faces, tabular readings
// and source editors opt into their own fonts at the point of use.
enum InstrumentType {
    static let family = "HYTangMeiRen-55W"

    static func fixed(_ size: CGFloat, weight: Font.Weight = .regular) -> Font {
        .custom(family, fixedSize: size).weight(weight)
    }

    static func size(for style: Font.TextStyle) -> CGFloat {
        #if os(macOS)
        let size: CGFloat = switch style {
        case .largeTitle: 26
        case .title: 22
        case .title2: 17
        case .title3: 15
        case .callout: 12
        case .subheadline: 12
        case .footnote, .caption: 11
        case .caption2: 10
        default: 13
        }
        #else
        let size: CGFloat = switch style {
        case .largeTitle: 34
        case .title: 28
        case .title2: 22
        case .title3: 20
        case .callout: 16
        case .subheadline: 15
        case .footnote: 13
        case .caption: 12
        case .caption2: 11
        default: 17
        }
        #endif
        return size
    }

    static func text(_ style: Font.TextStyle) -> Font {
        let face = Font.custom(family, size: size(for: style), relativeTo: style)
        return style == .headline ? face.weight(.semibold) : face
    }
}
