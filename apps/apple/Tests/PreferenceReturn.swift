import Foundation
import XCTest
#if os(macOS)
@testable import ClashNext_macOS
#else
@testable import ClashNext_iOS
#endif

// Shared by the iOS EditorTests and macOS MacPreferenceTests host bundles.
final class DNSLabTests: XCTestCase {
    @MainActor
    func testOnlyConfirmedIsolatedTrafficIsPublishedAndNeverReplaced() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let lab = DNSLab()
        lab.test(capture: true)
        XCTAssertNil(lab.operation)
        lab.test()
        await lab.operation?.value
        XCTAssertEqual(lab.report?.address, "203.0.113.7")
        XCTAssertEqual(lab.report?.packets, 0)
        XCTAssertNil(lab.filename)
        lab.selectFolder(folder)
        lab.confirmExport()
        XCTAssertFalse(lab.confirmingExport)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)

        for mode in DNSLab.Mode.allCases {
            lab.select(mode)
            lab.requestCapture()
            lab.test(capture: true)
            await lab.operation?.value
            let report = try XCTUnwrap(lab.report)
            XCTAssertEqual(report.mode, mode)
            XCTAssertEqual(report.packets, 2)
            let name = try XCTUnwrap(lab.filename)
            XCTAssertTrue(name.hasSuffix(".pcap"))
            let output = folder.appendingPathComponent(name)
            lab.selectFolder(folder)
            XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
            lab.selectFolder(nil)
            lab.confirmExport()
            XCTAssertNil(lab.operation)
            try Data("keep".utf8).write(to: output, options: .withoutOverwriting)
            lab.selectFolder(folder)
            lab.confirmExport()
            await lab.operation?.value
            XCTAssertTrue(lab.message.contains("未覆盖"))
            XCTAssertTrue(try Data(contentsOf: output) == Data("keep".utf8))
            let other = folder.appendingPathComponent(UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: other, withIntermediateDirectories: false)
            lab.selectFolder(other)
            lab.confirmExport()
            await lab.operation?.value
            XCTAssertNil(lab.report)
            XCTAssertNil(lab.filename)
            let bytes = try Data(contentsOf: other.appendingPathComponent(name))
            try validateCapture(bytes, address: report.address)
        }
        print("CN_APPLE_DNS_LAB_BOTH_PCAP_RAW101_QUERY_REPLY_EXCLUSIVE_OK")
    }

    // Independently parse the published file, not an in-memory bridge reply.
    private func validateCapture(_ bytes: Data, address: String) throws {
        guard bytes.count >= 24 else { return XCTFail("Missing PCAP header") }
        XCTAssertTrue(bytes.starts(with: [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]))
        XCTAssertTrue(bytes[20..<24].elementsEqual([101, 0, 0, 0]))
        var cursor = 24
        var transaction: UInt16?
        for reply in [false, true] {
            guard bytes.count - cursor >= 16 else { return XCTFail("Missing PCAP record") }
            let size = Int(bytes.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: cursor + 8, as: UInt32.self).littleEndian })
            cursor += 16
            guard size >= 40, size <= bytes.count - cursor else { return XCTFail("Invalid record size") }
            func word(_ offset: Int) -> UInt16 {
                UInt16(bytes[cursor + offset]) << 8 | UInt16(bytes[cursor + offset + 1])
            }
            XCTAssertEqual(bytes[cursor], 0x45)
            XCTAssertEqual(Int(word(2)), size)
            XCTAssertEqual(bytes[cursor + 9], 17)
            XCTAssertEqual(word(reply ? 20 : 22), 53)
            XCTAssertEqual(Int(word(24)), size - 20)
            if reply {
                XCTAssertEqual(transaction, word(28))
                XCTAssertNotEqual(word(30) & 0x8000, 0)
                XCTAssertEqual(word(34), 1)
                let octets = address.split(separator: ".").compactMap { UInt8($0) }
                XCTAssertTrue(bytes[(cursor + size - 4)..<(cursor + size)].elementsEqual(octets))
            } else {
                transaction = word(28)
                XCTAssertEqual(word(30) & 0x8000, 0)
                XCTAssertEqual(word(32), 1)
            }
            cursor += size
        }
        XCTAssertEqual(cursor, bytes.count)
    }

    @MainActor
    func testClearAndModeChangeDiscardOutstandingApprovalAndReply() async throws {
        let lab = DNSLab()
        lab.requestCapture()
        lab.select(.fakeIP)
        lab.test(capture: true)
        XCTAssertNil(lab.operation)
        lab.requestCapture()
        lab.test(capture: true)
        let old = try XCTUnwrap(lab.operation)
        lab.clear()
        lab.select(.redirHost)
        lab.test()
        await old.value
        await lab.operation?.value
        XCTAssertEqual(lab.report?.mode, .redirHost)
        XCTAssertEqual(lab.report?.packets, 0)
        XCTAssertNil(lab.filename)
        lab.clear()
        XCTAssertNil(lab.report)
        XCTAssertFalse(lab.confirmingCapture || lab.confirmingExport)
    }
}

final class NodeListConversionTests: XCTestCase {
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    @MainActor
    func testRedactedPreviewThenConfirmedExportUsesReviewedBytes() async throws {
        let folder = try directory()
        defer { try? FileManager.default.removeItem(at: folder) }
        let first = folder.appendingPathComponent("one.txt")
        let second = folder.appendingPathComponent("two.txt")
        let west = "socks5://demo:fixture-private@west.example:1080#West"
        try Data("\(west)\nhttp://unused.example:8080#Skip".utf8).write(to: first)
        try Data("http://east.example:8080#East\n\(west)".utf8).write(to: second)
        let session = NodeListConversion()
        session.append([first])
        await session.operation?.value
        session.append([second])
        await session.operation?.value
        session.options.to = .singbox
        session.options.sort = true
        session.options.deduplicate = true
        session.options.filter = "^(West|East|Skip)$"
        session.options.exclude = "Skip"
        session.preview()
        await session.operation?.value
        let summary = try XCTUnwrap(session.summary)
        XCTAssertEqual(summary.sources, 2)
        XCTAssertEqual(summary.nodes, 2)
        XCTAssertEqual(summary.filtered, 1)
        XCTAssertEqual(summary.duplicates, 1)
        let visible = String(describing: summary) + session.message
        for secret in ["fixture-private", "west.example", "West", "revision", "document"] {
            XCTAssertFalse(visible.contains(secret))
        }
        let output = folder.appendingPathComponent("nodes.json")
        session.selectFolder(folder)
        XCTAssertTrue(session.awaitingConfirmation)
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
        try Data("http://changed.example:8080#Changed".utf8).write(to: first)
        session.confirmExport()
        await session.operation?.value
        XCTAssertNil(session.summary)
        let data = try Data(contentsOf: output)
        XCTAssertEqual(data.count, summary.bytes)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let nodes = try XCTUnwrap(json?["outbounds"] as? [[String: Any]])
        XCTAssertEqual(nodes.compactMap { $0["tag"] as? String }, ["East", "West"])
        XCTAssertTrue(nodes.last?["password"] as? String == "fixture-private")
        XCTAssertTrue(nodes.last?["server"] as? String == "west.example")
    }

    @MainActor
    func testEditReorderRemovalAndCancellationDiscardApproval() async throws {
        let folder = try directory()
        defer { try? FileManager.default.removeItem(at: folder) }
        let first = folder.appendingPathComponent("one.txt")
        let second = folder.appendingPathComponent("two.txt")
        try Data(Data("http://west.example:8080#West".utf8).base64EncodedString().utf8).write(to: first)
        try Data("http://east.example:8080#East".utf8).write(to: second)
        let session = NodeListConversion()
        session.append([first, second])
        await session.operation?.value
        let edits: [@MainActor () -> Void] = [
            { session.options.filter = ".*" }, { session.options.exclude = "Skip" },
            { session.options.sort.toggle() }, { session.options.deduplicate.toggle() },
            { session.options.to = .singbox }, { session.options.name = "selected" },
            { session.move(1, by: -1) }, { session.remove(0) },
            { session.selectFolder(nil) }, { session.cancel() }, { session.options.from = .clash }
        ]
        for edit in edits {
            session.preview()
            await session.operation?.value
            session.selectFolder(folder)
            XCTAssertTrue(session.awaitingConfirmation)
            edit()
            XCTAssertNil(session.summary)
            XCTAssertFalse(session.awaitingConfirmation)
            session.confirmExport()
            await session.operation?.value
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path).count, 2)
        }
        session.options.from = .uri
        session.preview()
        let pending = session.operation
        session.clear()
        await pending?.value
        XCTAssertNil(session.summary)
        XCTAssertTrue(session.sources.isEmpty)
    }

    @MainActor
    func testMixedFilesRequireDetectionAndChangingFormatRevokesReview() async throws {
        let folder = try directory()
        defer { try? FileManager.default.removeItem(at: folder) }
        let uri = folder.appendingPathComponent("one")
        let surge = folder.appendingPathComponent("two")
        try Data("http://one.example:8080#One".utf8).write(to: uri)
        try Data("Two=http,two.example,8080".utf8).write(to: surge)
        let session = NodeListConversion()
        session.append([uri, surge])
        await session.operation?.value
        session.options.from = .auto
        session.preview()
        await session.operation?.value
        XCTAssertEqual(session.summary?.nodes, 2)
        session.options.from = .uri
        XCTAssertNil(session.summary)
        session.preview()
        await session.operation?.value
        XCTAssertNil(session.summary)
        XCTAssertTrue(session.message.contains("列表 2"))
    }

    @MainActor
    func testInvalidAppendDoesNotKeepApprovalOrPartOfTheBatch() async throws {
        let folder = try directory()
        defer { try? FileManager.default.removeItem(at: folder) }
        let input = folder.appendingPathComponent("input.json")
        let invalid = folder.appendingPathComponent("invalid.txt")
        let json = #"{"outbounds":[{"type":"http","tag":"A","server":"edge.example","server_port":8080}]}"#
        try Data(json.utf8).write(to: input)
        try Data([0xff]).write(to: invalid)
        let session = NodeListConversion()
        session.options.from = .singbox
        session.append([input])
        await session.operation?.value
        session.preview()
        await session.operation?.value
        session.selectFolder(folder)
        XCTAssertTrue(session.awaitingConfirmation)
        session.append([input, invalid])
        await session.operation?.value
        XCTAssertNil(session.summary)
        XCTAssertFalse(session.awaitingConfirmation)
        XCTAssertEqual(session.sources.count, 1)
        XCTAssertTrue(session.message.contains("UTF-8"))
    }

    @MainActor
    func testRefusesOriginalAndExistingOutputAndRedactsBadLine() async throws {
        let folder = try directory()
        defer { try? FileManager.default.removeItem(at: folder) }
        let input = folder.appendingPathComponent("source.yaml")
        let existing = folder.appendingPathComponent("existing.yaml")
        let original = Data("A=http,edge.example,8080".utf8)
        let sentinel = Data("untouched".utf8)
        try original.write(to: input)
        try sentinel.write(to: existing)
        let session = NodeListConversion()
        session.options.from = .surge
        session.append([input])
        await session.operation?.value
        for name in ["source", "existing"] {
            session.options.name = name
            session.preview()
            await session.operation?.value
            session.selectFolder(folder)
            session.confirmExport()
            await session.operation?.value
            XCTAssertTrue(session.message.contains("未覆盖"))
            XCTAssertNil(session.summary)
        }
        XCTAssertTrue(try Data(contentsOf: input) == original)
        XCTAssertTrue(try Data(contentsOf: existing) == sentinel)
        session.clear()
        session.options.from = .uri
        try Data("\ntrojan://fixture-private@edge.example:443?unknown=1".utf8).write(to: input)
        session.append([input])
        await session.operation?.value
        session.preview()
        await session.operation?.value
        XCTAssertNil(session.summary)
        XCTAssertTrue(session.message.contains("列表 1 第 2 行"))
        XCTAssertFalse(session.message.contains("fixture-private"))
        XCTAssertFalse(session.message.contains("edge.example"))
    }
}

struct DesktopPreferenceExports: Decodable {
    struct Sample: Decodable {
        let selected: RuntimeSettings
        let vault_sha256: String
        let vault: [UInt8]
    }
    let test_password: String
    let samples: [String: Sample]
}

extension XCTestCase {
    func desktopPreferenceExports() throws -> DesktopPreferenceExports {
        let file = try XCTUnwrap(Bundle(for: type(of: self)).url(forResource: "preferences", withExtension: "json"))
        return try JSONDecoder().decode(DesktopPreferenceExports.self, from: Data(contentsOf: file))
    }

    // Only the two synthetic, encrypted returns leave the test process. Read the
    // published file again, not a buffer produced by the encryption function.
    func collectReturn(_ output: ProfileBackup.Selection, host: String, original: Data) throws {
        let file = output.url.appendingPathComponent(output.filename)
        let (data, revision) = try ProfileBackup.read(file, maximum: 512)
        XCTAssertNotEqual(data, original)
        XCTAssertTrue(data.starts(with: "CNS1".utf8))
        let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.data")
        attachment.name = "return-\(host)-\(revision.digest)"
        attachment.lifetime = .keepAlways
        add(attachment)
        try FileManager.default.removeItem(at: file)
    }
}

#if os(macOS)
// Exercise the app's document and atomic settings stores without asking the
// unsigned CI host to read or change the machine's VPN configuration.
final class MacPreferenceTests: XCTestCase {
    @MainActor
    func testReturnReviewedDesktopPreferencesAndUndoWithoutMedia() async throws {
        let fixtures = try desktopPreferenceExports()
        let files = FileManager.default
        let root = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? files.removeItem(at: root) }
        let yaml = Data("mode: rule\nrules: ['MATCH,REJECT']\n".utf8)
        let base = try ProfileInspector.inspectBytes(yaml, sourceName: "local", format: .clash, cnrbOutputURL: nil)
        for (host, peer) in [("Windows", "Linux"), ("Linux", "Windows")] {
            let sample = try XCTUnwrap(fixtures.samples[host])
            let aaaa = try XCTUnwrap(sample.selected.ipv6)
            let dir = root.appendingPathComponent(host)
            try files.createDirectory(at: dir, withIntermediateDirectories: true)
            let profile = dir.appendingPathComponent("local.yaml")
            try yaml.write(to: profile, options: .withoutOverwriting)
            let prefs = RuntimePreferences(file: dir.appendingPathComponent("settings.json"))
            var initial = try prefs.load()
            initial.fields.routingMode = "direct"
            initial.fields.networkIPv6 = aaaa
            initial.fields.mixedPort = 7301
            let start = try prefs.save(initial, bytes: yaml).snapshot
            let ticket = ProfileSync.Ticket(session: UUID(), connection: 0, method: .localPort, temporaryMode: nil)
            let context = ProfileSync.Context(ticket: ticket, source: .file(profile, yaml.sha256Hex),
                copy: ManagedClashCopy(root: dir), openedRevision: nil, base: base, preferences: prefs)
            let input = ProfileBackup.Selection(action: .restore, url: dir.appendingPathComponent("desktop.cns"),
                session: ticket.session, preferenceKeys: [.aaaa])
            let data = Data(sample.vault)
            XCTAssertEqual(data.sha256Hex, sample.vault_sha256)
            try data.write(to: input.url, options: .withoutOverwriting)
            let result = try await PreferenceBackup.transfer(input, password: fixtures.test_password, snapshot: start, context: context)
            let stale = try XCTUnwrap(result)
            try Data(XCTUnwrap(fixtures.samples[peer]).vault).write(to: input.url, options: .atomic)
            do {
                try await stale.recheck(context, snapshot: start, request: nil, exchange: PreferenceNetwork.exchange)
                XCTFail("Replaced desktop preferences were accepted")
            } catch ProfileBackup.Failure.changed {}
            try prefs.check(start)
            try data.write(to: input.url, options: .atomic)
            let copied = try await PreferenceBackup.transfer(input, password: fixtures.test_password, snapshot: start, context: context)
            let prior = try XCTUnwrap(copied)
            try data.write(to: input.url, options: .atomic)
            do {
                try await prior.recheck(context, snapshot: start, request: nil, exchange: PreferenceNetwork.exchange)
                XCTFail("A byte-identical replacement reused the old approval")
            } catch ProfileBackup.Failure.changed {}
            try prefs.check(start)
            print("CN_MAC_PREFERENCE_REPLACED_DOCUMENT_OK \(host)")
            let fresh = try await PreferenceBackup.transfer(input, password: fixtures.test_password, snapshot: start, context: context)
            let review = try XCTUnwrap(fresh)
            try await review.recheck(context, snapshot: start, request: nil, exchange: PreferenceNetwork.exchange)
            guard case .local(let preview) = review.publication else { return XCTFail("Expected local import") }
            let receipt = try prefs.commit(preview)
            let saved = receipt.snapshot
            var expected = start.fields
            expected.ipv6 = aaaa
            XCTAssertEqual(try prefs.load().fields, expected)
            try files.removeItem(at: input.url)
            let output = ProfileBackup.Selection(action: .create, url: dir, session: ticket.session, preferenceKeys: [.routing, .aaaa])
            let outbound = try await PreferenceBackup.transfer(output, password: fixtures.test_password, snapshot: saved, context: context)
            XCTAssertNil(outbound)
            try collectReturn(output, host: host, original: data)
            let history = PreferenceBackup.Undo(session: ticket.session, revision: saved.revision, folder: receipt.folder,
                keys: review.keys, previous: review.previous, wasPresent: start.wasPresent, temporary: nil)
            let archived = root.appendingPathComponent("detached-" + host)
            try files.moveItem(at: dir, to: archived)
            try files.copyItem(at: archived, to: dir)
            do {
                _ = try await PreferenceBackup.undo(history, snapshot: saved, context: context)
                XCTFail("An identical replacement folder reused offline undo")
            } catch RuntimePreferences.Failure.conflict {}
            XCTAssertEqual(try Data(contentsOf: prefs.file), try Data(contentsOf: archived.appendingPathComponent("settings.json")))
            try files.removeItem(at: dir)
            try files.moveItem(at: archived, to: dir)
            let undo = try await PreferenceBackup.undo(history, snapshot: saved, context: context)
            try await undo.recheck(context, snapshot: saved, request: nil, exchange: PreferenceNetwork.exchange)
            guard case .local(let restored) = undo.publication else { return XCTFail("Expected local undo") }
            try prefs.commit(restored)
            XCTAssertEqual(try prefs.load().fields, start.fields)
            XCTAssertEqual(try Data(contentsOf: profile), yaml)
            XCTAssertFalse(files.fileExists(atPath: dir.appendingPathComponent("ClashNext.ProfileSync").path))
            print("CN_MAC_PREFERENCE_DESKTOP_REPLAY_OK \(host)")
            print("CN_MAC_PREFERENCE_FOLDER_UNDO_OK \(host)")
        }
    }
}
#endif
