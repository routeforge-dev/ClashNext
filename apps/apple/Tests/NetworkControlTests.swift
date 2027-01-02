import CNProfile
import Foundation
import XCTest
#if os(macOS)
@testable import ClashNext_macOS
#else
@testable import ClashNext_iOS
#endif

/// Shared host coverage. No NE installation, system routes or external probes:
/// the proxy, resolver and probe URL all point to loopback.
final class NetworkControlTests: XCTestCase {
    private static let profile = Data("""
    dns:
      enable: true
      enhanced-mode: fake-ip
      fake-ip-range: 198.18.0.1/16
      nameserver: ['127.0.0.1:5353']
      direct-nameserver: ['127.0.0.1:5353']
    proxies:
      - {name: edge, type: socks5, server: 127.0.0.1, port: 1}
    proxy-groups:
      - {name: Auto, type: url-test, proxies: [edge], url: 'http://127.0.0.1:1/check', interval: 300}
    rules: ['MATCH,Auto']

    """.utf8)

    @MainActor
    func testListenerReadbackPendingRestartAndExpiredConsent() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let name = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        defaults.set("localPort", forKey: "client.takeover")
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"), defaults: defaults)
        await store.importProfileBytes(Self.profile, sourceName: "loopback.yaml")
        XCTAssertFalse(store.canChangeNetwork)
        XCTAssertEqual(store.networkOverview.currentDNS, "未连接")
        await store.startLocalRuntime()
        let first = try XCTUnwrap(store.networkReading)
        XCTAssertEqual(store.networkOverview.currentDNS, "Fake-IP")
        XCTAssertTrue(store.networkOverview.savedDNS.contains("跟随订阅"))
        XCTAssertFalse(store.networkOverview.dnsPending)
        XCTAssertFalse(first.health_probes)
        await store.changeNetwork(.arm, revision: first.revision)
        XCTAssertEqual(store.kernelBlock, .armed)
        let armed = try XCTUnwrap(store.networkReading)
        XCTAssertTrue(armed.revision != first.revision)
        await store.setHealthProbes(true, ticket: first.revision)
        XCTAssertNotNil(store.probeFeedback)
        XCTAssertEqual(store.localHealthProbes, false)
        await store.setHealthProbes(true, ticket: armed.revision)
        XCTAssertNil(store.probeFeedback)
        XCTAssertEqual(store.localHealthProbes, true)
        let started = try XCTUnwrap(store.networkReading)
        await store.changeNetwork(.disarm, revision: armed.revision)
        XCTAssertNotNil(store.blockFeedback)
        XCTAssertEqual(store.kernelBlock, .armed)
        await store.changeNetwork(.disarm, revision: started.revision)
        XCTAssertNil(store.blockFeedback)
        XCTAssertEqual(store.kernelBlock, .off)
        XCTAssertEqual(store.localHealthProbes, true)
        let running = try XCTUnwrap(store.networkReading)
        await store.setHealthProbes(false, ticket: running.revision)
        XCTAssertEqual(store.localHealthProbes, false)
        let saved = await store.saveSettings { fields in
            fields.mode = "redir-host"
            fields.sniffEnabled = !first.sniff_enabled
        }
        XCTAssertTrue(saved)
        XCTAssertTrue(store.networkOverview.savedDNS.contains("Redir-Host"))
        XCTAssertEqual(store.networkOverview.currentDNS, "Fake-IP")
        XCTAssertTrue(store.networkOverview.dnsPending && store.networkOverview.sniffPending)
        let previous = try XCTUnwrap(store.networkReading)
        await store.setHealthProbes(true, ticket: previous.revision)
        XCTAssertEqual(store.localHealthProbes, true)
        await store.stopLocalRuntime()
        XCTAssertFalse(store.canChangeNetwork)
        await store.startLocalRuntime()
        XCTAssertEqual(store.localHealthProbes, false)
        XCTAssertEqual(store.networkOverview.currentDNS, "Redir-Host")
        XCTAssertEqual(store.activeTakeover?.sniff_enabled, !first.sniff_enabled)
        XCTAssertFalse(store.networkOverview.dnsPending || store.networkOverview.sniffPending)
        await store.changeNetwork(.arm, revision: previous.revision)
        XCTAssertEqual(store.kernelBlock, .off)
        XCTAssertNotNil(store.blockFeedback)
        let disabled = await store.saveSettings { $0.enabled = false }
        XCTAssertTrue(disabled && store.networkOverview.dnsPending)
        XCTAssertEqual(store.networkOverview.currentDNS, "Redir-Host")
        await store.stopLocalRuntime()
        await store.startLocalRuntime()
        XCTAssertEqual(store.networkOverview.currentDNS, "未启用")
        XCTAssertFalse(store.networkOverview.dnsPending)
        XCTAssertTrue(store.canChangeNetwork)
        await store.stopLocalRuntime()
        print("CN_APPLE_NETWORK_LOCAL_DNS_SNIFF_RESTART_GUARD_PROBES_OK")
    }

    @MainActor
    func testTunnelObserverAndVersionBoundSession() throws {
        func open() throws -> CNTunHandle {
            let handle = Self.profile.withUnsafeBytes { bytes in
                cn_tun_open(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, nil, 0, 1500, 1)
            }
            guard handle != 0 else { throw POSIXError(.EIO) }
            return handle
        }
        var handle = try open()
        defer { _ = cn_tun_close(&handle) }
        var provider = TunnelRequestCapture()
        let observer = UUID()
        func read() throws -> NetworkReading {
            let data = try XCTUnwrap(provider.snapshot(handle))
            let live = try XCTUnwrap(RuntimeSnapshotV2.tunnelReply(data))
            XCTAssertTrue(live.takeover.tun_active && live.takeover.sniff_enabled)
            XCTAssertEqual(live.takeover.dnsTitle, "Fake-IP")
            return try XCTUnwrap(live.network)
        }
        func send(_ action: NetworkAction, _ before: NetworkReading, host: UUID? = nil) throws -> NetworkReading? {
            let message = NetworkEndpoint.message(action, revision: before.revision, observer: host ?? observer)
            let bytes = try JSONSerialization.data(withJSONObject: message)
            let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
            return NetworkReading.decode(provider.networkReply(payload, handle: handle))
        }
        let initial = try read()
        XCTAssertTrue(try send(.arm, initial) == nil)
        XCTAssertTrue(provider.observe(["observer": observer.uuidString], handle: handle))
        XCTAssertTrue(try send(.start, initial, host: UUID()) == nil)
        XCTAssertTrue(try send(.reset, initial) == nil)
        let armed = try XCTUnwrap(send(.arm, initial))
        XCTAssertTrue(armed.kill_switch && !armed.kill_switch_tripped && !armed.health_probes)
        XCTAssertTrue(try read() == armed)
        XCTAssertTrue(try send(.start, initial) == nil)
        let active = try XCTUnwrap(send(.start, armed))
        XCTAssertTrue(active.health_probes && active.kill_switch)
        XCTAssertTrue(try read() == active)
        XCTAssertTrue(try send(.stop, armed) == nil)
        XCTAssertTrue(try read().health_probes)
        let stopped = try XCTUnwrap(send(.stop, active))
        XCTAssertFalse(stopped.health_probes)
        let disarmed = try XCTUnwrap(send(.disarm, stopped))
        XCTAssertFalse(disarmed.kill_switch || disarmed.kill_switch_tripped)
        XCTAssertTrue(try read() == disarmed)
        let running = try XCTUnwrap(send(.start, disarmed))
        XCTAssertTrue(running.health_probes)
        XCTAssertEqual(cn_tun_close(&handle), 0)
        handle = try open()
        provider = TunnelRequestCapture()
        XCTAssertTrue(provider.observe(["observer": observer.uuidString], handle: handle))
        XCTAssertTrue(try send(.start, disarmed) == nil)
        XCTAssertTrue(try send(.arm, running) == nil)
        let fresh = try read()
        XCTAssertFalse(fresh.health_probes || fresh.kill_switch)
        print("CN_APPLE_NETWORK_TUN_PRIVATE_OBSERVER_REPLAY_STOP_REOPEN_OK")
    }

    func testUnknownModesAndMalformedControlResponsesCannotSupplyAuthority() throws {
        var port: UInt16 = 0
        var handle = Self.profile.withUnsafeBytes { bytes in
            cn_runtime_open(CN_FORMAT_CLASH, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, nil, 0, 1, 0, &port)
        }
        defer { _ = cn_runtime_close(&handle) }
        let endpoint = NetworkEndpoint.local(try XCTUnwrap(handle))
        let raw = try XCTUnwrap(cn_runtime_snapshot_json(handle))
        defer { cn_json_free(raw) }
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(bytes: raw, count: strlen(raw))) as? [String: Any])
        var sample = try XCTUnwrap(object["takeover"] as? [String: Any])
        XCTAssertTrue(sample["fake_ip_pool"] is [String: Any])
        let invalidModes: [Any?] = [nil, NSNull(), "unknown", 1, true]
        for invalid in invalidModes {
            sample["dns_mode"] = invalid
            let data = try JSONSerialization.data(withJSONObject: sample)
            XCTAssertEqual(try JSONDecoder().decode(TakeoverSnapshotV2.self, from: data).dnsTitle, "未确认")
        }
        let status = try XCTUnwrap(endpoint.statusData())
        let current = try XCTUnwrap(NetworkReading.decode(status))
        XCTAssertFalse(current.confirms(.arm, from: current))
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: status) as? [String: Any])
        let corruptions: [(String, Any?)] = [("revision", nil), ("revision", "invalid"), ("status", "conflict"),
            ("kill_switch", 1), ("kill_switch_tripped", true), ("health_probes", "on"), ("dns_mode", "unknown")]
        for (key, invalid) in corruptions {
            var response = fields
            response[key] = invalid
            XCTAssertTrue(NetworkReading.decode(try JSONSerialization.data(withJSONObject: response)) == nil)
        }
        print("CN_APPLE_NETWORK_UNCONFIRMED_DNS_INVALID_REPLY_REJECTED_OK")
    }
}
