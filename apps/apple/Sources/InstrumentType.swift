import SwiftUI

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
