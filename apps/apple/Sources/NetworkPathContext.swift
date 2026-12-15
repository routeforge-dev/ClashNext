import Foundation
import Network

enum NetworkPathContext {
    static func publish(_ context: String?, token: UUID, active: UUID?, write: (String?) -> Void) {
        guard active == token else { return }
        write(context)
    }

    static func json(satisfied: Bool, uses: (NWInterface.InterfaceType) -> Bool) -> String? {
        guard satisfied, !uses(.other), !uses(.loopback) else { return nil }
        switch (uses(.wifi), uses(.wiredEthernet), uses(.cellular)) {
        case (true, false, false): return #"{"kind":"wifi"}"#
        case (false, true, false): return #"{"kind":"wired"}"#
        case (false, false, true): return #"{"kind":"cellular"}"#
        default: return nil
        }
    }
}
