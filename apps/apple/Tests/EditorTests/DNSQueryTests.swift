import CNProfile
import XCTest
@testable import ClashNext_iOS

final class DNSQueryTests: XCTestCase {
    private static let fixture = """
    hosts:
      private.test: 192.0.2.17
      v6.test: '2001:db8::17'
    dns:
      enable: true
      ipv6: true
      enhanced-mode: fake-ip
      nameserver: ['127.0.0.1:5353']
      direct-nameserver: ['127.0.0.1:5353']
    rules:
      - MATCH,REJECT
    """

    @MainActor
    func testLiveHostsRecordsDoNotAllocateOrEnterDiagnosticExport() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("dns.yaml")
        try Data(Self.fixture.utf8).write(to: source)
        let store = ClashNextStore(preferencesFile: root.appendingPathComponent("settings.json"))
        await store.importProfileFile(at: source)
        XCTAssertFalse(store.canQueryDNS)
        await store.startLocalRuntime()
        XCTAssertTrue(store.canQueryDNS)
        let pool = store.snapshot?.takeover.fake_ip_pool
        XCTAssertNotNil(pool)
        let lookup = store.dnsLookup
        lookup.name = "  private.test  "
        await store.runDNSQuery()
        XCTAssertEqual(lookup.report?.addresses, ["192.0.2.17"])
        XCTAssertEqual(lookup.report?.source, "local")
        XCTAssertEqual(lookup.report?.sourceTitle, "本地记录")
        XCTAssertNil(lookup.report?.fake_ip)
        XCTAssertFalse(store.redactedDiagnosticsString().contains("private.test"))
        XCTAssertFalse(store.redactedDiagnosticsString().contains("192.0.2.17"))
        lookup.type = .aaaa
        XCTAssertNil(lookup.report)
        await store.runDNSQuery()
        XCTAssertEqual(lookup.report?.status, .noRecords)
        lookup.name = "v6.test"
        await store.runDNSQuery()
        XCTAssertEqual(lookup.report?.addresses, ["2001:db8::17"])
        lookup.type = .reverse
        lookup.name = "198.18.0.254"
        await store.runDNSQuery()
        XCTAssertEqual(lookup.report?.source, "fake_ip_pool")
        XCTAssertEqual(lookup.report?.sourceTitle, "Fake-IP 地址池")
        XCTAssertNil(lookup.report?.domain)
        await store.refreshLiveSnapshot()
        XCTAssertEqual(store.snapshot?.takeover.fake_ip_pool, pool)
        await store.stopLocalRuntime()
        XCTAssertNil(lookup.report)
        XCTAssertFalse(store.canQueryDNS)
    }

    func testTunnelMessageEnforcesActivePolicyAndRejectsUpstreams() throws {
        let bytes = Data(Self.fixture.replacingOccurrences(of: "ipv6: true", with: "ipv6: false").utf8)
        var handle = bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            cn_tun_open(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, nil, 0, 1500, 1)
        }
        defer { _ = cn_tun_close(&handle) }
        XCTAssertNotEqual(handle, 0)
        let query = try XCTUnwrap(DNSQuery(name: "v6.test", type: .aaaa))
        let data = try JSONSerialization.data(withJSONObject: query.message)
        var message = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let received = try XCTUnwrap(DNSQuery(message: message))
        let reply = try XCTUnwrap(received.tunnel(handle))
        let blocked = try XCTUnwrap(DNSReport.decode(reply, for: .aaaa))
        XCTAssertEqual(blocked.status, .blocked)
        XCTAssertEqual(blocked.source, "aaaa_disabled")
        XCTAssertEqual(blocked.sourceTitle, "已关闭 AAAA 解析")
        XCTAssertNil(DNSReport.decode(reply, for: .a))
        message["upstream"] = "127.0.0.1"
        XCTAssertNil(DNSQuery(message: message))
        XCTAssertNil(DNSQuery(message: ["op": "dns_query", "name": "private.test", "type": "PTR"]))
        let reverse = try XCTUnwrap(DNSQuery(message: ["op": "dns_query", "name": "private.test", "type": "reverse"]))
        let invalid = try XCTUnwrap(reverse.tunnel(handle))
        XCTAssertEqual(DNSReport.decode(invalid, for: .reverse)?.status, .invalid)
    }

    @MainActor
    func testLateRepliesAfterEditRestoreAndSessionResetAreDiscarded() async {
        let lookup = DNSLookup()
        lookup.type = .reverse
        lookup.name = "198.18.0.4"
        let reply = Data(#"{"status":"ok","source":"fake_ip_pool","domain":"private.test"}"#.utf8)
        await lookup.run { _ in
            lookup.name = "198.18.0.5"
            lookup.name = "198.18.0.4"
            return reply
        }
        XCTAssertNil(lookup.report)
        await lookup.run { _ in
            lookup.invalidate()
            return reply
        }
        XCTAssertNil(lookup.report)
        await lookup.run { _ in reply }
        XCTAssertEqual(lookup.report?.domain, "private.test")
        await lookup.run { _ in nil }
        XCTAssertNil(lookup.report)
        XCTAssertNotNil(lookup.failure)
        XCTAssertNil(DNSQuery(name: String(repeating: "é", count: 128), type: .a))
    }

    func testOptionalMetadataAndFailureEnvelopes() throws {
        let data = Data(#"{"status":"ok","type":"A","addresses":["192.0.2.1","192.0.2.2"],"source":"nameserver_policy","ttl":0,"fake_ip":"198.18.0.2","elapsed_ms":15}"#.utf8)
        let report = try XCTUnwrap(DNSReport.decode(data, for: .a))
        XCTAssertEqual(report.ttl, 0)
        XCTAssertEqual(report.elapsed_ms, 15)
        XCTAssertEqual(report.addresses, ["192.0.2.1", "192.0.2.2"])
        XCTAssertEqual(report.fake_ip, "198.18.0.2")
        XCTAssertEqual(report.sourceTitle, "域名策略")
        let cached = Data(#"{"status":"ok","type":"A","addresses":["192.0.2.1","192.0.2.2"],"source":"cache","ttl":0,"fake_ip":"198.18.0.2","elapsed_ms":0}"#.utf8)
        let hit = try XCTUnwrap(DNSReport.decode(cached, for: .a))
        XCTAssertEqual(hit.sourceTitle, "DNS 缓存")
        XCTAssertEqual(hit.addresses, report.addresses)
        XCTAssertEqual(hit.ttl, 0)
        XCTAssertEqual(hit.fake_ip, report.fake_ip)
        for status in [DNSReport.Status.timeout, .unavailable, .failed] {
            let failure = try JSONSerialization.data(withJSONObject: ["status": status.rawValue])
            XCTAssertEqual(DNSReport.decode(failure, for: .a)?.status, status)
        }
    }
}
