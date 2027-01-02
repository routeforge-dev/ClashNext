import Darwin
import Foundation
import Observation

struct HeaderFilter {
    enum Transport: String, CaseIterable { case tcp, udp }
    enum Direction: String, CaseIterable {
        case out, `in`, both
        var title: String {
            switch self { case .out: "出站"; case .in: "入站"; case .both: "双向" }
        }
    }

    var address = ""
    var port = ""
    var transport = Transport.tcp
    var direction = Direction.out

    private var singlePeer: Bool {
        // Require the same bare ASCII literal accepted by the engine, not a
        // scoped address, URL host, abbreviated IPv4 or legacy octal spelling.
        guard (1...45).contains(address.utf8.count), address.utf8.allSatisfy({ byte in
            (48...57).contains(byte) || (65...70).contains(byte) || (97...102).contains(byte) || byte == 46 || byte == 58
        }) else { return false }
        if address.contains(".") {
            guard let tail = address.split(separator: ":", omittingEmptySubsequences: false).last else { return false }
            let parts = tail.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 4, parts.allSatisfy({ part in
                !part.isEmpty && (part.count == 1 || part.first != "0") && UInt8(part) != nil
            }) else { return false }
        }
        if !address.contains(":") {
            var v4 = in_addr()
            guard address.contains("."), inet_pton(AF_INET, address, &v4) == 1 else { return false }
            let value = UInt32(bigEndian: v4.s_addr)
            return value != 0 && value != .max && value >> 28 != 14
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, address, &v6) == 1 else { return false }
        return withUnsafeBytes(of: v6) { bytes in
            if bytes.prefix(10).allSatisfy({ $0 == 0 }), bytes[10] == 255, bytes[11] == 255 {
                let v4 = bytes.suffix(4)
                return bytes[12] >> 4 != 14 && !v4.allSatisfy { $0 == 0 } && !v4.allSatisfy { $0 == 255 }
            }
            return bytes[0] != 0xff && bytes.contains(where: { $0 != 0 })
        }
    }

    var number: UInt16? {
        guard (1...5).contains(port.utf8.count), port.utf8.allSatisfy({ (48...57).contains($0) }),
              let value = UInt16(port), value > 0, singlePeer else { return nil }
        return value
    }
}

/// A lease lasts only as long as this page. Never keep bytes in observable
/// state, even while the directory picker or a second confirmation is open.
@MainActor @Observable
final class TUNHeaderPanel {
    typealias Exchange = @MainActor (UUID, [String: Any]) async -> Data?
    @ObservationIgnored private var exchange: Exchange?
    @ObservationIgnored private var page = UUID()
    @ObservationIgnored private var started = ContinuousClock.now
    private(set) var operation: Task<Void, Never>?
    private var polling = false
    var busy: Bool { operation != nil && !polling }
    private(set) var reading: TUNReading?
    private(set) var message = ""
    private(set) var reviewing = false
    private(set) var filename: String?
    private var destination: URL?
    var confirmingExport: Bool { destination != nil }
    var draft = HeaderFilter() { didSet { reviewing = false } }

    func open(_ exchange: @escaping Exchange) {
        guard self.exchange == nil else { return }
        self.exchange = exchange
        page = UUID()
        message = ""
        request(["op": "status"])
    }

    @discardableResult
    func close() -> Task<Void, Never>? {
        operation?.cancel()
        operation = nil
        polling = false
        reset()
        message = ""
        guard let exchange else { return nil }
        self.exchange = nil
        return Task { [page] in _ = await exchange(page, ["op": "release"]) }
    }

    private func reset() {
        reading = nil
        draft = HeaderFilter()
        filename = nil
        destination = nil
    }

    func refresh() {
        if operation == nil {
            request(["op": "status"])
        } else if started.duration(to: .now) > .seconds(15) {
            fail()
        }
    }

    // An automatic read must not dismiss the keyboard, swallow a tap or
    // overwrite the result of a subsequent command.
    private func interruptPoll() {
        guard polling else { return }
        operation?.cancel()
        operation = nil
        polling = false
    }

    func review() {
        guard !busy, reading?.status == .idle, draft.number != nil else { return }
        message = ""
        reviewing = true
    }

    func cancelReview() { reviewing = false }

    func confirm() {
        guard !busy, reviewing, let reading, reading.status == .idle, let port = draft.number else { return }
        let filter = draft
        draft = HeaderFilter()
        request(["op": "start", "revision": reading.revision, "peer": filter.address, "port": port,
                 "protocol": filter.transport.rawValue, "direction": filter.direction.rawValue])
    }

    func stop() {
        guard let reading, reading.status == .recording else { return }
        request(["op": "stop", "revision": reading.revision])
    }

    func clear() {
        guard let reading, reading.status != .idle else { return }
        request(["op": "clear", "revision": reading.revision])
    }

    func selectFolder(_ folder: URL?, for file: String) {
        guard file == filename, reading?.status == .stopped else { return }
        destination = folder
        message = ""
    }

    func pickerFailed() {
        destination = nil
        message = "无法打开文件夹，请重新选择本地文件夹。"
    }

    func confirmExport() {
        interruptPoll()
        guard operation == nil, let reading, reading.status == .stopped, reading.packets > 0,
              let destination, let filename, let exchange else { return }
        self.destination = nil
        started = .now
        message = "正在核对本次抓包…"
        operation = Task { [page] in
            guard !Task.isCancelled else { return }
            let reply = await exchange(page, ["op": "export", "revision": reading.revision])
            guard !Task.isCancelled else { return }
            guard let reply, let bytes = CaptureFile.headers(reply, packets: reading.packets) else { fail(); return }
            // Export has no revision of its own. Reject a revocation while its
            // response was crossing the provider boundary, before publication.
            let status = await exchange(page, ["op": "status"])
            guard !Task.isCancelled else { return }
            guard status.flatMap(TUNReading.decode) == reading else { fail(); return }
            message = "正在写入新文件…"
            let result = await CaptureFile.export(bytes, in: destination, filename: filename)
            guard !Task.isCancelled else { return }
            operation = nil
            switch result {
            case .saved: message = "已新建 \(filename)。请清除隧道内的记录。"
            case .collision: message = "文件已存在，未覆盖。请选择其他本地文件夹。"
            case .failed: message = "无法写入，请选择有写入权限的本地私有文件夹。"
            }
        }
    }

    private func fail() {
        close()
        message = "隧道未授权、会话已变更或抓包请求被拒绝。请核对连接并重新读取。"
    }

    private func request(_ command: [String: Any]) {
        interruptPoll()
        guard operation == nil, let exchange else { return }
        polling = reading != nil && command["op"] as? String == "status"
        started = .now
        operation = Task { [page] in
            guard !Task.isCancelled else { return }
            let data = await exchange(page, command)
            guard !Task.isCancelled else { return }
            operation = nil
            polling = false
            guard let data, let next = TUNReading.decode(data) else { fail(); return }
            switch command["op"] as? String {
            case "status":
                if next.revision != reading?.revision {
                    guard next.status == .idle else { fail(); return }
                    if reading != nil {
                        reset()
                        message = "原抓包已失效并清除。请重新填写并确认。"
                    }
                }
            case "start":
                guard next.status == .recording, next.revision != reading?.revision else { fail(); return }
            case "stop":
                guard next.status == .stopped, next.revision == reading?.revision else { fail(); return }
            case "clear":
                guard next.status == .idle, next.revision != reading?.revision else { fail(); return }
                reset()
                message = "已清除本次抓包。"
            default: fail(); return
            }
            reading = next
            if next.status == .stopped, next.packets > 0, filename == nil {
                filename = "tun-headers-\(UUID().uuidString.prefix(8)).pcap"
            }
        }
    }
}
