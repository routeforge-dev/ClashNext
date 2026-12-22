import CNProfile
import Darwin
import XCTest
@testable import ClashNext_iOS

final class RequestCaptureTests: XCTestCase {
    @MainActor
    func testMixedListenerReadbackAndSessionBoundaries() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let first = root.appendingPathComponent("first.yaml"), second = root.appendingPathComponent("second.yaml")
        try Data("rules: ['MATCH,DIRECT']\n".utf8).write(to: first)
        try Data("rules: ['MATCH,REJECT']\n".utf8).write(to: second)
        let settings = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: settings)
        await store.importProfileFile(at: first)
        await store.startLocalRuntime()
        let port = store.localProxyPort
        let original = try XCTUnwrap(store.snapshot?.captureTicket)
        let before = try? Data(contentsOf: settings)
        XCTAssertEqual(store.snapshot?.captureEnabled, false)
        try Self.exchange(port: port)
        await store.refreshLiveSnapshot()
        XCTAssertTrue(store.snapshot?.requests?.isEmpty ?? true)

        await store.setRequestCapture(true, ticket: original)
        XCTAssertEqual(store.snapshot?.capabilities?.requests, true)
        try Self.exchange(port: port)
        await store.refreshLiveSnapshot()
        let row = try XCTUnwrap(store.snapshot?.requests?.first)
        XCTAssertEqual(store.snapshot?.requests?.count, 1)
        XCTAssertEqual(row.method, "GET")
        XCTAssertEqual(row.scheme, .http)
        XCTAssertEqual(row.status, 404)
        XCTAssertEqual(row.failureReason, "未找到")
        XCTAssertEqual(row.outcome, .error)
        XCTAssertGreaterThan(row.connection_id, 0)
        XCTAssertGreaterThan(row.upload, 0)
        XCTAssertEqual(row.download, UInt64(Self.response.utf8.count))
        XCTAssertEqual(row.rule, "MATCH[0]")
        XCTAssertEqual(row.chains, ["DIRECT"])
        let diagnostics = store.redactedDiagnosticsString()
        for forbidden in ["private-test", "requests", "captureTicket", "connection_id", "MATCH[0]"] {
            XCTAssertFalse(diagnostics.contains(forbidden))
        }
        XCTAssertEqual(before, try? Data(contentsOf: settings))

        await store.setRequestCapture(false, ticket: try XCTUnwrap(store.snapshot?.captureTicket))
        XCTAssertEqual(store.snapshot?.capabilities?.requests, false)
        XCTAssertTrue(store.snapshot?.requests?.isEmpty ?? true)
        await store.setRequestCapture(true, ticket: original)
        XCTAssertEqual(store.snapshot?.captureEnabled, false)
        let prior = try XCTUnwrap(store.snapshot?.captureTicket)
        await store.setRequestCapture(true, ticket: prior)
        XCTAssertEqual(store.snapshot?.captureEnabled, true)
        XCTAssertTrue(store.snapshot?.requests?.isEmpty ?? true)
        try Self.exchange(port: port)
        await store.importProfileFile(at: second)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.localProxyPort, port)
        XCTAssertEqual(store.snapshot?.captureEnabled, false)
        XCTAssertTrue(store.snapshot?.requests?.isEmpty ?? true)
        let reloaded = try XCTUnwrap(store.snapshot?.captureTicket)
        await store.stopLocalRuntime()
        XCTAssertNil(store.snapshot)
        await store.startLocalRuntime()
        await store.setRequestCapture(true, ticket: reloaded)
        XCTAssertEqual(store.snapshot?.captureEnabled, false)
        await store.stopLocalRuntime()
    }

    func testTunnelIPCRequiresCurrentHostAndSingleUseTicket() throws {
        let source = Data(SampleProfiles.primaryClashYAML.utf8)
        var handle = source.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            cn_tun_open(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, nil, 0, 1500, 1)
        }
        defer { _ = cn_tun_close(&handle) }
        XCTAssertNotEqual(handle, 0)
        var capture = TunnelRequestCapture()
        let observer = UUID()
        func snapshot() throws -> RuntimeSnapshotV2 {
            let data = try XCTUnwrap(capture.snapshot(handle))
            return try XCTUnwrap(RuntimeSnapshotV2.tunnelReply(data))
        }
        XCTAssertTrue(capture.observe(["observer": observer.uuidString], handle: handle))
        let initial = try snapshot()
        XCTAssertEqual(initial.captureEnabled, false)
        let message = TunnelRequestCapture.message(observer: observer, ticket: try XCTUnwrap(initial.captureTicket), enabled: true)
        let data = try JSONSerialization.data(withJSONObject: message)
        let received = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var invalid = received
        invalid["enabled"] = 1
        XCTAssertFalse(capture.apply(invalid, handle: handle))
        XCTAssertEqual(try snapshot().captureEnabled, false)
        XCTAssertTrue(capture.apply(received, handle: handle))
        XCTAssertEqual(try snapshot().captureEnabled, true)
        XCTAssertFalse(capture.apply(received, handle: handle))
        let stop = TunnelRequestCapture.message(observer: observer, ticket: capture.ticket, enabled: false)
        XCTAssertTrue(capture.apply(stop, handle: handle))
        XCTAssertEqual(try snapshot().captureEnabled, false)
        let resume = TunnelRequestCapture.message(observer: observer, ticket: capture.ticket, enabled: true)
        XCTAssertTrue(capture.apply(resume, handle: handle))
        XCTAssertTrue(capture.observe(["observer": UUID().uuidString], handle: handle))
        XCTAssertEqual(try snapshot().captureEnabled, false)
        XCTAssertFalse(capture.apply(resume, handle: handle))
    }

    func testFiltersAndDetailRejectPrivateFieldsAndDoNotInferFailure() throws {
        let data = Data(#"""
        [
          {"seq":1,"unix_ms":1,"connection_id":10,"protocol":"http","method":"GET","status":399,
           "upload":8,"download":9,"rule":"MATCH[0]","chains":["DIRECT"]},
          {"seq":2,"unix_ms":2,"connection_id":20,"protocol":"http","method":"POST","status":400,
           "upload":10,"download":11,"rule":"DOMAIN[2]","chains":["NODE-0123abcd","GROUP-abcdef09"]},
          {"seq":3,"unix_ms":3,"connection_id":30,"protocol":"https","status":null,
           "upload":12,"download":13,"rule":"GLOBAL","chains":["REJECT"]},
          {"seq":4,"unix_ms":4,"connection_id":40,"protocol":"http","method":"private-test",
           "url":"https://private-test.invalid","user_agent":"private-test","headers":"private-test","body":"private-test",
           "upload":0,"download":0,"rule":"DOMAIN[2],private-test.invalid","chains":["NODE-PRIVATE1","private-test"]}
        ]
        """#.utf8)
        let rows = try JSONDecoder().decode([RequestSummaryV2].self, from: data)
        XCTAssertFalse(String(reflecting: rows).contains("private-test"))
        XCTAssertNil(rows[3].method)
        XCTAssertNil(rows[3].rule)
        XCTAssertTrue(rows[3].chains.isEmpty)
        XCTAssertEqual(rows[1].chains, ["NODE-0123abcd", "GROUP-abcdef09"])
        XCTAssertEqual(rows[1].statusLabel, "400 · HTTP 错误")
        XCTAssertEqual(rows[1].failureReason, "请求无效")
        XCTAssertNil(rows[0].failureReason)
        XCTAssertNil(rows[2].failureReason)
        XCTAssertEqual(rows[2].statusLabel, "未观测")
        XCTAssertEqual(RequestFilter(outcome: .observed).recent(rows).map(\.id), [1])
        XCTAssertEqual(RequestFilter(outcome: .unknown).recent(rows).map(\.id), [4, 3])
        XCTAssertEqual(RequestFilter(scheme: .http, outcome: .error).recent(rows).map(\.id), [2])
        XCTAssertEqual(RequestFilter(scheme: .https, outcome: .unknown).recent(rows).map(\.id), [3])
        XCTAssertTrue(RequestFilter(scheme: .https, outcome: .error).recent(rows).isEmpty)
    }

    func testFailureDetailsRequireWhitelistedTransportCodeAndRespectHTTPStatus() throws {
        func request(_ failure: String, status: UInt16? = nil) throws -> RequestSummaryV2 {
            var fields: [String: Any] = ["seq": 1, "unix_ms": 1, "connection_id": 10, "protocol": "http",
                                         "upload": 2, "download": 0, "rule": "DIRECT", "chains": [], "failure": failure]
            fields["status"] = status
            return try JSONDecoder().decode(RequestSummaryV2.self, from: JSONSerialization.data(withJSONObject: fields))
        }
        let unknown = try request("upstream_reset:private-test.invalid")
        XCTAssertNil(unknown.failureReason)
        XCTAssertFalse(String(reflecting: unknown).contains("private-test"))
        let reset = try request("upstream_reset")
        XCTAssertEqual(reset.failureReason, "上游连接重置")
        XCTAssertEqual(RequestFilter(outcome: .unknown).recent([reset]), [reset])
        XCTAssertTrue(RequestFilter(outcome: .error).recent([reset]).isEmpty)
        XCTAssertEqual(try request("upstream_timeout").failureReason, "上游连接超时")
        XCTAssertEqual(try request("upstream_io").failureReason, "上游传输错误")
        XCTAssertNil(try request("upstream_io", status: 200).failureReason)
        XCTAssertEqual(try request("upstream_io", status: 504).failureReason, "网关超时")
        XCTAssertEqual(try request("", status: 418).failureReason, "客户端请求错误")
        XCTAssertEqual(try request("", status: 501).failureReason, "服务端错误")
    }

    private static let response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    private static func exchange(port: UInt16) throws {
        func address(_ port: UInt16) -> sockaddr_in {
            var value = sockaddr_in()
            value.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            value.sin_family = sa_family_t(AF_INET)
            value.sin_addr.s_addr = inet_addr("127.0.0.1")
            value.sin_port = port.bigEndian
            return value
        }
        func readable(_ fd: Int32) throws {
            var item = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard Darwin.poll(&item, 1, 3000) == 1 else { throw POSIXError(.ETIMEDOUT) }
        }
        func send(_ fd: Int32, _ text: String) throws {
            var enabled: Int32 = 1
            guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0,
                  text.withCString({ Darwin.send(fd, $0, text.utf8.count, 0) }) == text.utf8.count else {
                throw POSIXError(.EIO)
            }
        }
        func head(_ fd: Int32) throws -> String {
            var bytes = [UInt8](repeating: 0, count: 4096)
            var count = 0
            while count < bytes.count {
                try readable(fd)
                let received = bytes.withUnsafeMutableBytes { raw in
                    Darwin.recv(fd, raw.baseAddress!.advanced(by: count), raw.count - count, 0)
                }
                guard received > 0 else { throw POSIXError(.EIO) }
                count += received
                let value = String(decoding: bytes.prefix(count), as: UTF8.self)
                if value.contains("\r\n\r\n") { return value }
            }
            throw POSIXError(.EMSGSIZE)
        }
        let listener = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard listener >= 0 else { throw POSIXError(.EIO) }
        defer { Darwin.close(listener) }
        var origin = address(0)
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &origin) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(listener, $0, size) == 0 && Darwin.getsockname(listener, $0, &size) == 0
            }
        }
        guard bound, Darwin.listen(listener, 1) == 0 else { throw POSIXError(.EIO) }
        let client = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard client >= 0 else { throw POSIXError(.EIO) }
        defer { Darwin.close(client) }
        var proxy = address(port)
        let connected = withUnsafePointer(to: &proxy) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(client, $0, size) }
        }
        guard connected == 0 else { throw POSIXError(.ECONNREFUSED) }
        let host = "127.0.0.1:\(UInt16(bigEndian: origin.sin_port))"
        try send(client, "GET http://\(host)/private-test HTTP/1.1\r\nHost: \(host)\r\nUser-Agent: private-test\r\nConnection: close\r\n\r\n")
        try readable(listener)
        let upstream = Darwin.accept(listener, nil, nil)
        guard upstream >= 0 else { throw POSIXError(.EIO) }
        defer { Darwin.close(upstream) }
        XCTAssertTrue(try head(upstream).contains("/private-test"))
        try send(upstream, response)
        guard Darwin.shutdown(upstream, Int32(SHUT_WR)) == 0 else { throw POSIXError(.EIO) }
        XCTAssertEqual(try head(client), response)
        // The socket may deliver bytes before the relay has accounted for its write.
        // Forwarded EOF comes after that write and its counter update.
        try readable(client)
        var extra: UInt8 = 0
        XCTAssertEqual(Darwin.recv(client, &extra, 1, 0), 0)
    }
}
