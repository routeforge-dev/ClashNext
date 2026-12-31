import Foundation
import XCTest
#if os(macOS)
@testable import ClashNext_macOS
#else
@testable import ClashNext_iOS
#endif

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
