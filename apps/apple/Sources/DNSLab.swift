import CNProfile
import Darwin
import Foundation
import Observation

/// A single sheet owns the consent, result and optional in-memory capture.
/// There is deliberately no dependency on the active profile or tunnel.
@MainActor @Observable
final class DNSLab {
    enum Mode: String, Decodable, CaseIterable, Sendable {
        case redirHost = "redir-host", fakeIP = "fake-ip"
        var title: String { self == .fakeIP ? "Fake-IP" : "Redir-Host" }
    }

    struct Report: Sendable {
        let mode: Mode
        let address: String
        let elapsedMicroseconds: UInt64
        let packets: Int
        fileprivate let pcap: Data?
    }

    private(set) var mode: Mode = .redirHost
    private(set) var report: Report?
    private(set) var operation: Task<Void, Never>?
    private(set) var message = ""
    private(set) var confirmingCapture = false
    private(set) var filename: String?
    private var destination: URL?
    var confirmingExport: Bool { destination != nil }
    var writing: Bool { operation != nil && report != nil }

    func clear() {
        operation?.cancel()
        operation = nil
        confirmingCapture = false
        destination = nil
        report = nil
        filename = nil
        message = ""
    }

    func select(_ selection: Mode) {
        guard selection != mode, !writing else { return }
        clear()
        mode = selection
    }

    func requestCapture() {
        guard operation == nil else { return }
        clear()
        confirmingCapture = true
    }

    func test(capture: Bool = false) {
        guard operation == nil, !capture || confirmingCapture else { return }
        clear()
        message = capture ? "正在测试并抓取本次 DNS 收发包…" : "正在测试，不抓包…"
        operation = Task { [mode] in
            let result = await DNSLabBridge.run(mode, capture: capture)
            // The synchronous core call can finish after cancel, clear or a new run.
            guard !Task.isCancelled else { return }
            operation = nil
            report = result
            message = result == nil ? "未获得有效的自测结果，请重新测试。" : ""
            if result?.pcap != nil {
                filename = "dns-\(mode.rawValue)-\(UUID().uuidString.prefix(8)).pcap"
            }
        }
    }

    func selectFolder(_ folder: URL?) {
        guard filename != nil, operation == nil else { return }
        destination = folder
        message = ""
    }

    func pickerFailed() {
        selectFolder(nil)
        message = "无法打开文件夹，请重新选择本地文件夹。"
    }

    func confirmExport() {
        guard let destination, let filename, let pcap = report?.pcap, operation == nil else { return }
        self.destination = nil
        message = "正在写入新文件…"
        operation = Task {
            let status = await CaptureFile.export(pcap, in: destination, filename: filename)
            guard !Task.isCancelled else { return }
            operation = nil
            switch status {
            case .saved:
                clear()
                message = "已新建 \(filename)，本次抓包已从内存中清除。"
            case .collision: message = "文件已存在，未覆盖。请选择其他本地文件夹。"
            case .failed: message = "无法写入，请检查本地文件夹权限。"
            }
        }
    }
}

// Run the blocking engine and coordinated file publication on the generic executor.
private enum DNSLabBridge {
    private struct Reply: Decodable {
        let status: String
        let mode: DNSLab.Mode
        let address: String
        let elapsed_us: UInt64
        let packets: Int
        let pcap_hex: String?
    }

    static func run(_ mode: DNSLab.Mode, capture: Bool) async -> DNSLab.Report? {
        guard !Task.isCancelled, let raw = cn_dns_lab_json(mode == .fakeIP ? 1 : 0, capture ? 1 : 0) else { return nil }
        let data = Data(bytesNoCopy: raw, count: strlen(raw), deallocator: .custom { pointer, _ in
            cn_json_free(pointer.assumingMemoryBound(to: CChar.self))
        })
        var address = in_addr()
        guard !Task.isCancelled, let reply = try? JSONDecoder().decode(Reply.self, from: data),
              reply.status == "ok", reply.mode == mode, !reply.address.utf8.contains(0),
              inet_pton(AF_INET, reply.address, &address) == 1,
              reply.packets == (capture ? 2 : 0), (reply.pcap_hex != nil) == capture else { return nil }
        let pcap = reply.pcap_hex.flatMap(CaptureFile.sample)
        guard !capture || pcap != nil else { return nil }
        return DNSLab.Report(mode: reply.mode, address: reply.address, elapsedMicroseconds: reply.elapsed_us,
                             packets: reply.packets, pcap: pcap)
    }

}

/// Both capture sources use classic little-endian RAW PCAP and exclusive,
/// local-only publication. Their record bodies have different contracts.
enum CaptureFile {
    private static func decode(_ hex: String, maximum: Int) -> Data? {
        let count = hex.utf8.count
        guard count.isMultiple(of: 2), count <= 2 * maximum else { return nil }
        func nibble(_ byte: UInt8) -> UInt8? {
            switch byte {
            case 48...57: byte - 48
            case 65...70: byte - 55
            case 97...102: byte - 87
            default: nil
            }
        }
        var bytes = Data(capacity: count / 2)
        var digits = hex.utf8.makeIterator()
        while let high = digits.next() {
            guard let low = digits.next(), let a = nibble(high), let b = nibble(low) else { return nil }
            bytes.append(a << 4 | b)
        }
        guard bytes.count >= 24, bytes.starts(with: [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]),
              bytes[20..<24].elementsEqual([101, 0, 0, 0]) else { return nil }
        return bytes
    }

    static func headers(_ data: Data, packets: Int) -> Data? {
        struct Reply: Decodable {
            let status: String
            let packets: Int
            let pcap_hex: String
        }
        guard (1...256).contains(packets), data.count <= 40_000,
              let reply = try? JSONDecoder().decode(Reply.self, from: data),
              reply.status == "exported", reply.packets == packets,
              let bytes = decode(reply.pcap_hex, maximum: 24 + packets * 76),
              bytes[16..<20].elementsEqual([60, 0, 0, 0]) else { return nil }
        func length(_ at: Int) -> Int {
            Int(bytes.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: at, as: UInt32.self).littleEndian })
        }
        func word(_ at: Int) -> Int { Int(bytes[at]) * 256 + Int(bytes[at + 1]) }
        var cursor = 24
        for _ in 0..<packets {
            guard bytes.count - cursor >= 16 else { return nil }
            let size = length(cursor + 8), wire = length(cursor + 12)
            cursor += 16
            guard size >= 28, size <= bytes.count - cursor, wire >= size else { return nil }
            let ip: Int, transport: UInt8
            if bytes[cursor] == 0x45 {
                guard word(cursor + 2) == wire, word(cursor + 6) & 0xbfff == 0 else { return nil }
                ip = 20
                transport = bytes[cursor + 9]
            } else {
                guard bytes[cursor] >> 4 == 6, word(cursor + 4) + 40 == wire else { return nil }
                ip = 40
                transport = bytes[cursor + 6]
            }
            switch transport {
            case 6:
                guard size == ip + 20, (20...(wire - ip)).contains(Int(bytes[cursor + ip + 12] >> 4) * 4) else { return nil }
            case 17:
                guard size == ip + 8, word(cursor + ip + 4) == wire - ip else { return nil }
            default: return nil
            }
            cursor += size
        }
        return cursor == bytes.count ? bytes : nil
    }

    static func sample(_ hex: String) -> Data? {
        guard let bytes = decode(hex, maximum: 24 + 2 * (16 + 65535)) else { return nil }
        var offset = 24
        for _ in 0..<2 {
            guard bytes.count - offset >= 16 else { return nil }
            let size = Int(bytes[offset + 8]) + (Int(bytes[offset + 9]) << 8)
            guard bytes[offset + 10] == 0, bytes[offset + 11] == 0,
                  bytes[(offset + 8)..<(offset + 12)].elementsEqual(bytes[(offset + 12)..<(offset + 16)]),
                  size >= 40, size <= bytes.count - offset - 16 else { return nil }
            offset += 16
            guard bytes[offset] == 0x45, bytes[offset + 9] == IPPROTO_UDP,
                  Int(bytes[offset + 2]) * 256 + Int(bytes[offset + 3]) == size else { return nil }
            offset += size
        }
        return offset == bytes.count ? bytes : nil
    }

    enum Publication: Sendable { case saved, collision, failed }

    static func export(_ data: Data, in folder: URL, filename: String) async -> Publication {
        do {
            try Task.checkCancellation()
            try ScopedDocument.publish(data, in: folder, filename: filename, localOnly: true)
            return .saved
        } catch ProfileBackup.Failure.collision {
            return .collision
        } catch {
            return .failed
        }
    }
}
