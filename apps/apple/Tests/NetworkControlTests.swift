import CNProfile
import Darwin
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

    /// A bound ephemeral peer lets us observe cancellation at the other end of
    /// the socket, not just a Swift state transition or a cancelled Task.
    private struct Peer {
        let listener: Int32
        let port: UInt16
        var url: String { "http://127.0.0.1:\(port)/private?fixture=discard" }

        init() throws {
            var origin = sockaddr_in()
            var size = socklen_t(MemoryLayout<sockaddr_in>.size)
            origin.sin_len = UInt8(size)
            origin.sin_family = sa_family_t(AF_INET)
            origin.sin_addr.s_addr = inet_addr("127.0.0.1")
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw POSIXError(.EIO) }
            let bound = withUnsafeMutablePointer(to: &origin) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, size) == 0 && Darwin.getsockname(fd, $0, &size) == 0
                }
            }
            guard bound, Darwin.listen(fd, 2) == 0 else {
                Darwin.close(fd)
                throw POSIXError(.EIO)
            }
            listener = fd
            port = UInt16(bigEndian: origin.sin_port)
        }

        private func readable(_ fd: Int32) throws {
            var item = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard Darwin.poll(&item, 1, 2500) == 1 else { throw POSIXError(.ETIMEDOUT) }
        }

        func acceptRequest(socks: Bool = false) throws -> Int32 {
            try readable(listener)
            let fd = Darwin.accept(listener, nil, nil)
            guard fd >= 0 else { throw POSIXError(.EIO) }
            do {
                var bytes = [UInt8](repeating: 0, count: 2048)
                var count = 0
                while count < bytes.count {
                    try readable(fd)
                    let n = bytes.withUnsafeMutableBytes { raw in
                        Darwin.recv(fd, raw.baseAddress!.advanced(by: count), raw.count - count, 0)
                    }
                    guard n > 0 else { throw POSIXError(.EIO) }
                    count += n
                    if socks {
                        if count >= 3 && bytes.starts(with: [5, 1, 0]) { return fd }
                    } else if String(decoding: bytes.prefix(count), as: UTF8.self).contains("\r\n\r\n") { return fd }
                }
                throw POSIXError(.EMSGSIZE)
            } catch {
                Darwin.close(fd)
                throw error
            }
        }

        func serve(_ body: String) throws {
            let fd = try acceptRequest()
            defer { Darwin.close(fd) }
            var enabled: Int32 = 1
            let response = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
            guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0,
                  response.withCString({ Darwin.send(fd, $0, response.utf8.count, 0) }) == response.utf8.count else {
                throw POSIXError(.EIO)
            }
        }

        func rejectProxy() throws {
            let fd = try acceptRequest(socks: true)
            defer { Darwin.close(fd) }
            let denied: [UInt8] = [5, 255]
            var enabled: Int32 = 1
            guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0,
                  denied.withUnsafeBytes({ Darwin.send(fd, $0.baseAddress, $0.count, 0) }) == denied.count else {
                throw POSIXError(.EIO)
            }
        }

        func closed(_ fd: Int32) throws -> Bool {
            try readable(fd)
            var byte: UInt8 = 0
            return Darwin.recv(fd, &byte, 1, 0) == 0
        }
    }

    private func recordHostMemory(_ phase: String) throws {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout.size(ofValue: info) / MemoryLayout<integer_t>.size)
        let capacity = Int(count)
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: capacity) {
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS, info.resident_size > 0, info.resident_size_max >= info.resident_size else {
            throw POSIXError(.EIO)
        }
        #if os(macOS)
        let host = "macos-xctest"
        #else
        let host = "ios-xctest"
        #endif
        print("HOST_MEMORY \(host) phase=\(phase) rss_bytes=\(info.resident_size) peak_rss_bytes=\(info.resident_size_max)")
    }

    @MainActor
    func testMeasurementListenerExitWhitelistClearAndSessionExpiry() async throws {
        let peer = try Peer()
        defer { Darwin.close(peer.listener) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let name = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        defaults.set("localPort", forKey: "client.takeover")
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"), defaults: defaults)
        await store.importProfileBytes(Self.profile, sourceName: "loopback.yaml")
        XCTAssertTrue(store.measurementSession == nil)
        try recordHostMemory("imported")
        await store.startLocalRuntime()
        let session = try XCTUnwrap(store.measurementSession)
        func send(_ request: MeasurementRequest) async -> Data? { await store.measure(request, session: session) }
        func read(_ request: MeasurementRequest) async throws -> MeasurementPage {
            let bytes = await send(request)
            return try XCTUnwrap(MeasurementPage.decode(bytes))
        }
        let idle = try await read(.status)
        XCTAssertTrue(idle.phase == .idle)
        let start = MeasurementRequest(op: .begin, revision: idle.revision, url: peer.url, target: "DIRECT", exit_url: peer.url)
        let running = try await read(start)
        XCTAssertTrue(running.phase == .running && running.total == 1 && running.exit_requested)
        let report = MeasurementRequest(op: .report, revision: running.revision)
        let premature = await send(report)
        XCTAssertTrue(MeasurementReport.project(premature, matching: running) == nil)
        try peer.serve("")
        try peer.serve("203.0.113.10")
        let deadline = ContinuousClock.now + .seconds(2)
        var page = try await read(.status)
        while page.phase == .running && ContinuousClock.now < deadline {
            await Task.yield()
            page = try await read(.status)
        }
        XCTAssertTrue(page.phase == .complete && page.completed == 1)
        let row = try XCTUnwrap(page.results.first)
        XCTAssertTrue(row.exitIP == "203.0.113.10" && row.sample.result == .ok)
        XCTAssertTrue(row.sample.handshake_ms != nil && row.sample.delay_ms != nil)
        try recordHostMemory("loopback")
        let raw = await send(report)
        let projected = try XCTUnwrap(MeasurementReport.project(raw, matching: page))
        XCTAssertTrue(projected.samples.first?.exit_observed == true)
        // Even if a newer provider adds private fields, re-encoding must never
        // copy them or an unknown, potentially identifying error string.
        var envelope = try XCTUnwrap(try JSONSerialization.jsonObject(with: XCTUnwrap(raw)) as? [String: Any])
        var object = try XCTUnwrap(envelope["report"] as? [String: Any])
        var samples = try XCTUnwrap(object["samples"] as? [[String: Any]])
        samples[0]["name"] = "DIRECT"
        samples[0]["exit_ip"] = "203.0.113.10"
        object["url"] = peer.url
        object["revision"] = running.revision.uuidString
        object["samples"] = samples
        envelope["report"] = object
        let expanded = try JSONSerialization.data(withJSONObject: envelope)
        let clean = try XCTUnwrap(MeasurementReport.project(expanded, matching: page)?.json())
        XCTAssertTrue(clean == projected.json())
        for hidden in ["127.0.0.1", "203.0.113", "private", "fixture", "DIRECT", "revision", "name", "exit_ip", "url"] {
            XCTAssertFalse(clean.contains(hidden))
        }
        samples[0]["result"] = "unexpected-private-value"
        object["samples"] = samples
        envelope["report"] = object
        let corrupt = try JSONSerialization.data(withJSONObject: envelope)
        XCTAssertTrue(MeasurementReport.project(corrupt, matching: page) == nil)
        let cleared = try await read(.init(op: .clear, revision: page.revision))
        XCTAssertTrue(cleared.phase == .idle && cleared.results.isEmpty && cleared.revision != page.revision)
        let stale = await send(report)
        XCTAssertTrue(MeasurementReport.project(stale, matching: page) == nil)
        let expired = MeasurementRequest(op: .begin, revision: cleared.revision, url: peer.url, target: "DIRECT")
        await store.stopLocalRuntime()
        await store.startLocalRuntime()
        let replay = await send(expired)
        XCTAssertTrue(replay == nil && store.measurementSession != session)
        await store.stopLocalRuntime()
        try recordHostMemory("after-restart-stop")
        print("CN_APPLE_MEASURE_LOCAL_BEGIN_EXIT_REDACT_CLEAR_EXPIRED_OK")
    }

    @MainActor
    func testMeasurementTunnelBatchCancelClosesSocketAndRejectsOldObserver() throws {
        let peer = try Peer()
        defer { Darwin.close(peer.listener) }
        let nodes = (0..<10).map { "  - {name: edge\($0), type: socks5, server: 127.0.0.1, port: \(peer.port)}" }
        let profile = Data(("mode: global\nproxies:\n" + nodes.joined(separator: "\n") + "\nrules: ['MATCH,REJECT']\n").utf8)
        var handle = profile.withUnsafeBytes { bytes in
            cn_tun_open(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, nil, 0, 1500, 1)
        }
        guard handle != 0 else { throw POSIXError(.EIO) }
        defer { _ = cn_tun_close(&handle) }
        var provider = TunnelRequestCapture()
        let observer = UUID(), replacement = UUID()
        let network = try XCTUnwrap(NetworkReading.decode(NetworkEndpoint.tunnel(handle).statusData())).revision
        func exchange(_ request: MeasurementRequest, host: UUID? = nil, ticket: UUID? = nil) throws -> Data? {
            let message = try XCTUnwrap(request.message(observer: host ?? observer, network: ticket ?? network))
            let bytes = try JSONSerialization.data(withJSONObject: message)
            let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
            return provider.measurementReply(payload, handle: handle)
        }
        func send(_ request: MeasurementRequest, host: UUID? = nil, ticket: UUID? = nil) throws -> MeasurementPage? {
            MeasurementPage.decode(try exchange(request, host: host, ticket: ticket), offset: request.offset ?? 0)
        }
        XCTAssertTrue(try send(.status) == nil)
        XCTAssertTrue(provider.observe(["observer": observer.uuidString], handle: handle))
        let idle = try XCTUnwrap(send(.status))
        let begin = MeasurementRequest(op: .begin, revision: idle.revision, url: peer.url, all: true)
        XCTAssertTrue(try send(begin, host: replacement) == nil)
        XCTAssertTrue(try send(begin, ticket: UUID()) == nil)
        let running = try XCTUnwrap(send(begin))
        XCTAssertTrue(running.phase == .running && running.total == 10)
        for _ in 0..<9 { try peer.rejectProxy() }
        let fd = try peer.acceptRequest(socks: true)
        defer { Darwin.close(fd) }
        let tail = try XCTUnwrap(send(.init(op: .status, offset: 8)))
        XCTAssertTrue(tail.phase == .running && tail.completed == 9 && tail.results.count == 1)
        XCTAssertTrue(tail.results.first?.id == 8 && tail.results.first?.name == "edge8")
        XCTAssertTrue(try send(.init(op: .cancel, revision: idle.revision)) == nil)
        let cancelled = try XCTUnwrap(send(.init(op: .cancel, revision: running.revision)))
        XCTAssertTrue(cancelled.phase == .cancelled && cancelled.completed == 9 && cancelled.revision != running.revision)
        XCTAssertTrue(try peer.closed(fd))
        let export = MeasurementRequest(op: .report, revision: cancelled.revision)
        let partial = try XCTUnwrap(MeasurementReport.project(try exchange(export), matching: cancelled))
        XCTAssertTrue(partial.samples.count == 9 && partial.samples.allSatisfy { $0.result != .ok && $0.delay_ms == nil })
        let text = try XCTUnwrap(partial.json())
        XCTAssertFalse(text.contains("edge"))
        XCTAssertTrue(text.contains("\"delay_ms\":null"))
        let again = MeasurementRequest(op: .begin, revision: cancelled.revision, url: peer.url, target: "edge0")
        let single = try XCTUnwrap(send(again))
        XCTAssertTrue(single.phase == .running && single.total == 1)
        XCTAssertTrue(try MeasurementReport.project(exchange(export), matching: cancelled) == nil)
        let next = try peer.acceptRequest(socks: true)
        defer { Darwin.close(next) }
        XCTAssertTrue(provider.observe(["observer": replacement.uuidString], handle: handle))
        XCTAssertTrue(try peer.closed(next))
        XCTAssertTrue(try send(.status) == nil)
        XCTAssertTrue(try send(again, host: replacement) == nil)
        let fresh = try XCTUnwrap(send(.status, host: replacement))
        XCTAssertTrue(fresh.phase == .idle && fresh.revision != single.revision)
        print("CN_APPLE_MEASURE_TUN_BATCH_CANCEL_EOF_OBSERVER_REVOKED_OK")
    }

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
