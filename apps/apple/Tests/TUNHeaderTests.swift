import CNProfile
import Foundation
import XCTest
#if os(macOS)
@testable import ClashNext_macOS
#else
@testable import ClashNext_iOS
#endif

/// No network extension, VPN or socket. Exercise the same private envelope,
/// observer and Rust engine the provider uses, with a reject-only profile.
@MainActor
private final class CaptureEngine {
    var handle: CNTunHandle
    var provider = TunnelRequestCapture()
    let observer = UUID()

    init() throws {
        let profile = Data("rules: ['MATCH,REJECT']".utf8)
        handle = profile.withUnsafeBytes { bytes in
            cn_tun_open(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, nil, 0, 1500, 0)
        }
        guard handle != 0 else { throw POSIXError(.EIO) }
    }

    func close() { _ = cn_tun_close(&handle) }

    func observe(_ host: UUID) {
        XCTAssertTrue(provider.observe(["observer": host.uuidString], handle: handle))
    }

    func send(_ page: UUID, _ command: [String: Any], host: UUID? = nil) -> Data? {
        let message = TunnelHeaderCapture.message(observer: host ?? observer, panel: page, command: command)
        guard let request = try? JSONSerialization.data(withJSONObject: message),
              let payload = try? JSONSerialization.jsonObject(with: request) as? [String: Any] else {
            XCTFail("Private message encoding failed")
            return nil
        }
        return provider.headerReply(payload, handle: handle)
    }

    func packet(port: UInt8 = 53) {
        let datagram: [UInt8] = [0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0,
                                 192, 0, 2, 1, 192, 0, 2, 53, 200, 1, 0, port, 0, 12, 0, 0, 1, 2, 3, 4]
        XCTAssertTrue(datagram.withUnsafeBufferPointer { cn_tun_send_packet(handle, $0.baseAddress, $0.count) == 0 })
    }
}

final class TUNHeaderTests: XCTestCase {
    private var filter: HeaderFilter {
        HeaderFilter(address: "192.0.2.53", port: "53", transport: .udp, direction: .out)
    }

    func testOnlyOneNumericPeerAndPort() {
        var value = filter
        for peer in ["", "host.test", "::", "ff02::1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
                     "::1%en0", "[::1]", "192.0.2.1/24", "192.0.2.1\0hidden", "127.1", "::ffff:0.0.0.0",
                     "010.0.0.1", "::ffff:010.0.0.1", "::ffff:255.255.255.255"].enumerated() {
            value.address = peer.element
            XCTAssertNil(value.number, "invalid numeric peer fixture #\(peer.offset)")
        }
        value.address = "2001:db8::1"
        for port in ["", "0", "65536", "-1", "+1", "01x", "1 ", "5.0"] {
            value.port = port
            XCTAssertTrue(value.number == nil)
        }
        value.port = "65535"
        XCTAssertTrue(value.number != nil)
        value.port = "1"
        XCTAssertTrue(value.number != nil)
    }

    @MainActor
    func testSessionConsentHeadersOnlyAndExclusivePublication() async throws {
        let engine = try CaptureEngine()
        defer { engine.close() }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let panel = TUNHeaderPanel()
        let exchange: TUNHeaderPanel.Exchange = { engine.send($0, $1) }
        panel.open(exchange)
        await panel.operation?.value
        XCTAssertTrue(panel.reading == nil && !panel.message.isEmpty)
        engine.observe(engine.observer)
        panel.open(exchange)
        await panel.operation?.value
        XCTAssertEqual(panel.reading?.status, .idle)
        panel.draft = filter
        panel.confirm()
        XCTAssertNil(panel.operation)
        panel.review()
        panel.cancelReview()
        panel.confirm()
        XCTAssertNil(panel.operation)
        panel.review()
        panel.draft.direction = .both
        panel.confirm()
        XCTAssertNil(panel.operation)
        panel.draft = filter
        panel.review()
        panel.confirm()
        await panel.operation?.value
        XCTAssertEqual(panel.reading?.status, .recording)
        XCTAssertTrue(panel.draft.address.isEmpty && panel.draft.port.isEmpty)
        engine.packet(port: 54)
        engine.packet()
        panel.refresh()
        await panel.operation?.value
        XCTAssertEqual(panel.reading?.packets, 1)
        XCTAssertNil(panel.filename)
        panel.stop()
        await panel.operation?.value
        XCTAssertEqual(panel.reading?.status, .stopped)
        let name = try XCTUnwrap(panel.filename)
        let file = folder.appendingPathComponent(name)
        panel.selectFolder(folder, for: name)
        panel.selectFolder(nil, for: name)
        panel.confirmExport()
        XCTAssertNil(panel.operation)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        panel.selectFolder(folder, for: name)
        panel.confirmExport()
        await panel.operation?.value
        let bytes = try Data(contentsOf: file)
        guard bytes.count == 68 else { return XCTFail("Expected one fixed IP and UDP header, no payload") }
        XCTAssertTrue(bytes[20..<24].elementsEqual([101, 0, 0, 0]))
        XCTAssertTrue(bytes[32..<40].elementsEqual([28, 0, 0, 0, 32, 0, 0, 0]))
        XCTAssertTrue(bytes[40] == 0x45 && bytes[49] == 17 && bytes[63] == 53)
        try Data("protected".utf8).write(to: file)
        panel.selectFolder(folder, for: name)
        panel.confirmExport()
        await panel.operation?.value
        XCTAssertTrue(panel.message.contains("未覆盖"))
        XCTAssertTrue(try Data(contentsOf: file) == Data("protected".utf8))
        panel.clear()
        await panel.operation?.value
        XCTAssertEqual(panel.reading?.status, .idle)
        panel.selectFolder(folder, for: name)
        XCTAssertFalse(panel.confirmingExport)
        panel.draft = filter
        panel.draft.direction = .in
        panel.review()
        panel.confirm()
        await panel.operation?.value
        engine.packet()
        panel.stop()
        await panel.operation?.value
        XCTAssertEqual(panel.reading?.packets, 0)
        XCTAssertNil(panel.filename)
        await panel.close()?.value
        print("CN_APPLE_TUN_HEADERS_CONSENT_FILTER_RAW101_EXCLUSIVE_CLEAR_OK")
    }

    @MainActor
    func testForeignObserverExpiredRevisionsAndAbandonedPageAreDenied() async throws {
        let engine = try CaptureEngine()
        defer { engine.close() }
        let page = UUID()
        let status = ["op": "status"]
        engine.observe(engine.observer)
        func read() throws -> TUNReading {
            try XCTUnwrap(engine.send(page, status).flatMap(TUNReading.decode))
        }
        let idle = try read()
        XCTAssertTrue(engine.send(page, status, host: UUID()) == nil)
        XCTAssertTrue(engine.send(UUID(), status) == nil)
        func start(_ revision: String) -> [String: Any] {
            ["op": "start", "revision": revision, "peer": filter.address, "port": 53, "protocol": "udp", "direction": "out"]
        }
        let current = try XCTUnwrap(engine.send(page, start(idle.revision)).flatMap(TUNReading.decode))
        XCTAssertEqual(current.status, .recording)
        XCTAssertTrue(current.revision != idle.revision)
        XCTAssertTrue(engine.send(page, ["op": "stop", "revision": idle.revision]) == nil)
        engine.packet()
        let ordinary = try XCTUnwrap(engine.provider.snapshot(engine.handle))
        let snapshot = String(decoding: ordinary, as: UTF8.self)
        XCTAssertFalse(snapshot.contains(current.revision) || snapshot.contains("pcap_hex") || snapshot.contains(filter.address))
        let export = ["op": "export", "revision": current.revision]
        XCTAssertTrue(engine.send(page, export).flatMap { CaptureFile.headers($0, packets: 1) } == nil)
        let clear = ["op": "clear", "revision": current.revision]
        let revoked = try XCTUnwrap(engine.send(page, clear).flatMap(TUNReading.decode))
        XCTAssertEqual(revoked.status, .idle)
        XCTAssertTrue(engine.send(page, export) == nil)
        XCTAssertTrue(engine.send(page, start(idle.revision)) == nil)
        let second = try XCTUnwrap(engine.send(page, start(revoked.revision)).flatMap(TUNReading.decode))
        engine.packet()
        let other = UUID()
        engine.observe(other)
        XCTAssertTrue(engine.send(page, status) == nil)
        let replacement = try XCTUnwrap(engine.send(page, status, host: other).flatMap(TUNReading.decode))
        XCTAssertTrue(replacement.status == .idle && second.revision != replacement.revision)
        engine.observe(engine.observer)
        let panel = TUNHeaderPanel()
        var release: Task<Void, Never>?
        panel.open { lease, command in
            let reply = engine.send(lease, command)
            if command["op"] as? String == "start" { release = panel.close() }
            return reply
        }
        await panel.operation?.value
        panel.draft = filter
        panel.review()
        panel.confirm()
        await panel.operation?.value
        await release?.value
        XCTAssertTrue(release != nil && panel.reading == nil && panel.filename == nil)
        XCTAssertEqual(try read().status, .idle)
        print("CN_APPLE_TUN_HEADERS_OWNER_REVOCATION_LATE_REPLY_OK")
    }

    @MainActor
    func testIPv6TCPBothOmitsOptionsAndData() throws {
        let engine = try CaptureEngine()
        defer { engine.close() }
        engine.observe(engine.observer)
        let page = UUID()
        let current = try XCTUnwrap(engine.send(page, ["op": "status"]).flatMap(TUNReading.decode))
        let command: [String: Any] = ["op": "start", "revision": current.revision, "peer": "2001:db8::1",
                                      "port": 443, "protocol": "tcp", "direction": "both"]
        let recording = try XCTUnwrap(engine.send(page, command).flatMap(TUNReading.decode))
        var bytes = [UInt8](repeating: 0, count: 68)
        bytes[0] = 0x60
        bytes[5] = 28
        bytes[6] = 6
        bytes[7] = 64
        bytes[23] = 1
        bytes[24...27] = [0x20, 0x01, 0x0d, 0xb8]
        bytes[39] = 1
        bytes[40...43] = [0x80, 1, 1, 0xbb]
        bytes[52] = 0x60
        bytes[53] = 2
        bytes[60...67] = [1, 1, 1, 1, 2, 3, 4, 5]
        XCTAssertTrue(bytes.withUnsafeBufferPointer { cn_tun_send_packet(engine.handle, $0.baseAddress, $0.count) == 0 })
        let stop = ["op": "stop", "revision": recording.revision]
        let stopped = try XCTUnwrap(engine.send(page, stop).flatMap(TUNReading.decode))
        XCTAssertEqual(stopped.packets, 1)
        let export = ["op": "export", "revision": stopped.revision]
        let file = try XCTUnwrap(engine.send(page, export).flatMap { CaptureFile.headers($0, packets: 1) })
        XCTAssertTrue(file.count == 100 && file.suffix(60).elementsEqual(bytes.prefix(60)))
    }

    @MainActor
    func testMemoryPressureBetweenExportAndPublicationDropsTheBytes() async throws {
        let engine = try CaptureEngine()
        defer { engine.close() }
        engine.observe(engine.observer)
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let panel = TUNHeaderPanel()
        var transferred = false
        panel.open { page, command in
            let data = engine.send(page, command)
            if command["op"] as? String == "export" {
                transferred = data.flatMap { CaptureFile.headers($0, packets: 1) } != nil
                XCTAssertTrue(cn_tun_memory_warning(engine.handle) == 0)
            }
            return data
        }
        await panel.operation?.value
        panel.draft = filter
        panel.review()
        panel.confirm()
        await panel.operation?.value
        engine.packet()
        panel.stop()
        await panel.operation?.value
        let name = try XCTUnwrap(panel.filename)
        panel.selectFolder(folder, for: name)
        panel.confirmExport()
        await panel.operation?.value
        XCTAssertTrue(transferred && panel.reading == nil && panel.filename == nil)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)
        print("CN_APPLE_TUN_HEADERS_REVOKED_EXPORT_DROPPED_OK")
    }
}
