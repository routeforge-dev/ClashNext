// Self-check for SystemProxyLease against the in-memory store. Never touches the real
// network settings. Built and run by CI:
//   swiftc -swift-version 6 -D CN_MACOS_DIRECT -strict-concurrency=complete -warnings-as-errors \
//     Sources/SystemProxyLease.swift Tests/SystemProxyLeaseCheck/main.swift -o lease-check && ./lease-check
import Foundation
@MainActor func check(_ c: Bool, _ m: String) { if !c { print("FAIL", m); exit(1) } }
@MainActor func run() throws {
    let fm = FileManager.default
    func dir() -> URL { fm.temporaryDirectory.appendingPathComponent(UUID().uuidString) }
    let original = ProxySettings(serviceID: "wifi", http: .init(enabled: 0, host: "old.local", port: 3128),
                                 https: .init(enabled: 1, host: "corp.local", port: 443), exceptionsList: ["localhost"])
    // acquire/release
    do {
        let d = dir(); let store = InMemoryProxyStore(original); let lease = SystemProxyLease(store: store, directory: d)
        try lease.acquire(port: 12345)
        check(try store.read().socks == .init(enabled: 1, host: "127.0.0.1", port: 12345), "installed")
        check(try store.read().exceptionsList == ["localhost"], "bypass kept")
        check(try lease.release() == .restored, "restored"); check(try lease.release() == .clean, "clean")
        check(try store.read() == original, "original back")
        check(!fm.fileExists(atPath: d.appendingPathComponent("system-proxy.json").path), "journal removed")
    }
    // user edit preserved
    do {
        let store = InMemoryProxyStore(original); let lease = SystemProxyLease(store: store, directory: dir())
        try lease.acquire(port: 9000); var changed = try store.read(); changed.https.port = 4567; try store.write(changed)
        check(try lease.release() == .skipped, "skipped"); check(try store.read() == changed, "user kept")
    }
    // crash + primary change
    do {
        let d = dir(); let store = InMemoryProxyStore(original)
        var first: SystemProxyLease? = SystemProxyLease(store: store, directory: d)
        try first?.acquire(port: 9900); first = nil
        store.selectPrimary(ProxySettings(serviceID: "ethernet"))
        let next = SystemProxyLease(store: store, directory: d)
        check(try next.recoverStale() == .restored, "recovered"); check(try next.recoverStale() == .clean, "again clean")
        check(store.snapshot("wifi") == original, "wifi restored")
    }
    // duplicate / live owner
    do {
        let d = dir(); let store = InMemoryProxyStore(original)
        let a = SystemProxyLease(store: store, directory: d), b = SystemProxyLease(store: store, directory: d)
        try a.acquire(port: 7890)
        do { try a.acquire(port: 7891); check(false, "dup") } catch { check(error as? ProxyLeaseError == .busy, "dup busy") }
        do { try b.recoverStale(); check(false, "live") } catch { check(error as? ProxyLeaseError == .busy, "live busy") }
        try a.release()
    }
    // interrupted install and restore
    do {
        let d = dir(); let store = InMemoryProxyStore(original); let lease = SystemProxyLease(store: store, directory: d)
        store.failAfterNextWrite = true
        do { try lease.acquire(port: 8123); check(false, "inst") } catch { check(error as? ProxyLeaseError == .verification, "inst err") }
        check(lease.needsRelease, "needs release after failed install")
        store.failAfterNextWrite = true
        do { try lease.release(); check(false, "rel") } catch { check(error as? ProxyLeaseError == .verification, "rel err") }
        check(try lease.release() == .clean, "retry clean"); check(try store.read() == original, "orig after retry")
    }
    print("ALL OK")
}
MainActor.assumeIsolated { do { try run() } catch { print("ERR", error); exit(1) } }
