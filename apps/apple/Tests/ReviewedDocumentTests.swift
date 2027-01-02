import Foundation
import XCTest
#if os(macOS)
@testable import ClashNext_macOS
#else
@testable import ClashNext_iOS
#endif

extension NodeListConversionTests {
    @MainActor
    private func withDocumentFolder(_ body: @MainActor (URL) async throws -> Void) async {
        continueAfterFailure = false
        do {
            let folder = try directory()
            defer { try? FileManager.default.removeItem(at: folder) }
            try await body(folder)
        } catch { XCTFail("Could not process the isolated document fixture") }
    }

    @MainActor
    private func selectDocument(_ input: URL, in session: DocumentExportSession) async throws {
        session.chooseInput()
        let ticket = try XCTUnwrap(session.picker)
        session.complete(ticket, url: input)
        await session.operation?.value
    }

    @MainActor
    private func chooseDestination(_ folder: URL, in session: DocumentExportSession) throws -> UUID {
        let id = try XCTUnwrap(session.reviewID)
        session.chooseFolder(for: id)
        session.complete(try XCTUnwrap(session.picker), url: folder)
        XCTAssertTrue(session.awaitingConfirmation)
        return id
    }

    @MainActor
    func testLocalArtifactKindsReviewThenWriteOnlyPrivateNewFiles() async {
        await withDocumentFolder { folder in
            let fm = FileManager.default
            let input = folder.appendingPathComponent("sensitive-input.json")
            let jsonRules = #"{"version":1,"artifact":{"kind":"rule-set","format":"json","behavior":"domain","rules":["office.test"]}}"#
            let subscription = ReviewedDocument.Kind.subscription.example.replacingOccurrences(
                of: "socks5://", with: "socks5://reader:private-value@")
            let cases: [(ReviewedDocument.Kind, String, String, String)] = [
                (.ruleSet, ReviewedDocument.Kind.ruleSet.example, "list", "DOMAIN,office.test\n"),
                (.ruleSet, jsonRules, "json", "\"payload\""),
                (.module, ReviewedDocument.Kind.module.example, "sgmodule", "[Host]"),
                (.subscription, subscription, "yaml", "private-value")
            ]
            for (kind, text, ext, marker) in cases {
                let raw = Data((text + "\n ").utf8)
                try raw.write(to: input)
                let before = try Set(fm.contentsOfDirectory(atPath: folder.path))
                let session = DocumentExportSession(tool: .artifact)
                try await selectDocument(input, in: session)
                let summary = try XCTUnwrap(session.summary)
                XCTAssertEqual(summary.kind, kind)
                XCTAssertEqual(summary.nodes, kind == .subscription ? 1 : 0)
                XCTAssertEqual(summary.rules, kind == .subscription ? 2 : 1)
                XCTAssertNil(summary.groups)
                let visible = String(describing: summary) + session.message
                for secret in ["private-value", "office.test", "edge.test", "revision", "document", input.lastPathComponent, folder.path] {
                    XCTAssertFalse(visible.contains(secret))
                }
                let id = try chooseDestination(folder, in: session)
                let pending = try Set(fm.contentsOfDirectory(atPath: folder.path))
                XCTAssertTrue(pending == before)
                session.confirm(id)
                await session.operation?.value
                XCTAssertNil(session.summary)
                XCTAssertFalse(session.awaitingConfirmation)
                let created = try Set(fm.contentsOfDirectory(atPath: folder.path)).subtracting(before)
                XCTAssertEqual(created.count, 1)
                let file = folder.appendingPathComponent(try XCTUnwrap(created.first))
                XCTAssertTrue(file.pathExtension == ext)
                let attributes = try fm.attributesOfItem(atPath: file.path)
                let mode = try XCTUnwrap(attributes[.posixPermissions] as? NSNumber)
                XCTAssertEqual(mode.intValue & 0o777, 0o600)
                let output = try Data(contentsOf: file)
                XCTAssertEqual(output.count, summary.bytes)
                XCTAssertTrue(String(decoding: output, as: UTF8.self).contains(marker))
                let original = try Data(contentsOf: input)
                XCTAssertTrue(original == raw)
            }
            print("CN_APPLE_ARTIFACT_PRIVATE_EXPORT_OK")
        }
    }

    @MainActor
    func testWholeProfilesKeepGroupsAndRulesRejectWarningsAndNeverReplace() async {
        await withDocumentFolder { folder in
            let fm = FileManager.default
            let input = folder.appendingPathComponent("sensitive-profile")
            let profile = ReviewedDocument.Format.clash.example.replacingOccurrences(
                of: "port: 1080", with: "port: 1080, username: reader, password: private-value")
            try Data(profile.utf8).write(to: input)
            let review = try await ReviewedDocument.preview(.profile, input: .file(input), from: .clash, to: .clash)
            XCTAssertNil(review.summary.kind)
            XCTAssertEqual(review.summary.groups, 1)
            XCTAssertEqual(review.summary.rules, 2)
            XCTAssertGreaterThan(review.summary.nodes, 0)
            try await ReviewedDocument.publish(review, in: folder)
            let files = try fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
            let output = try XCTUnwrap(files.first { $0.pathExtension == "yaml" })
            let bytes = try Data(contentsOf: output)
            XCTAssertEqual(bytes.count, review.summary.bytes)
            let rendered = String(decoding: bytes, as: UTF8.self)
            for value in ["proxy-groups", "office.test", "private-value"] { XCTAssertTrue(rendered.contains(value)) }
            let sentinel = Data("do not replace".utf8)
            try sentinel.write(to: output)
            do {
                try await ReviewedDocument.publish(review, in: folder)
                XCTFail("Existing file was replaced")
            } catch let failure as ReviewedDocument.Failure { XCTAssertTrue(failure.message.contains("未覆盖")) }
            let unchanged = try Data(contentsOf: output)
            XCTAssertTrue(unchanged == sentinel)

            for format in [ReviewedDocument.Format.singbox, .surge] {
                try Data(format.example.utf8).write(to: input)
                let result = try await ReviewedDocument.preview(.profile, input: .file(input), from: format, to: .clash)
                XCTAssertGreaterThan(result.summary.rules, 0)
            }
            try Data(profile.utf8).write(to: input)
            let session = DocumentExportSession(tool: .profile)
            session.to = .singbox
            try await selectDocument(input, in: session)
            let id = try chooseDestination(folder, in: session)
            session.confirm(id)
            await session.operation?.value
            let outputs = try fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
            let json = try Data(contentsOf: XCTUnwrap(outputs.first { $0.pathExtension == "json" }))
            let object = try JSONSerialization.jsonObject(with: json) as? [String: Any]
            XCTAssertTrue(object?["route"] != nil && object?["outbounds"] != nil)
            let outbounds = try XCTUnwrap(object?["outbounds"] as? [[String: Any]])
            XCTAssertTrue(outbounds.contains { $0["type"] as? String == "selector" })
            XCTAssertTrue(outbounds.contains { $0["password"] as? String == "private-value" })

            session.from = .surge
            let lossy = "[General]\ncustom-switch = private-value\n" + ReviewedDocument.Format.surge.example
            try Data(lossy.utf8).write(to: input)
            try await selectDocument(input, in: session)
            XCTAssertNil(session.reviewID)
            XCTAssertTrue(session.message.contains("来源选项"))
            for secret in ["private-value", "edge.test", "revision", input.lastPathComponent, folder.path] {
                XCTAssertFalse(session.message.contains(secret))
            }
            let after = try fm.contentsOfDirectory(atPath: folder.path)
            XCTAssertEqual(after.count, outputs.count)
            print("CN_APPLE_FULL_PROFILE_PRIVATE_EXPORT_LOSS_OK")
        }
    }

    @MainActor
    func testDocumentApprovalRejectsChangedInputsStaleRevisionAndLateCallbacks() async {
        await withDocumentFolder { folder in
            let input = folder.appendingPathComponent("source")
            for tool in [ReviewedDocument.Tool.artifact, .profile] {
                let text = tool == .artifact ? ReviewedDocument.Kind.ruleSet.example : ReviewedDocument.Format.clash.example
                let original = Data(text.utf8)
                try original.write(to: input)
                let review = try await ReviewedDocument.preview(tool, input: .file(input), from: .clash, to: .clash)
                if tool == .artifact { XCTAssertTrue(review.request == original) }
                // Semantically identical requests must still have distinct approvals.
                let changed = try await ReviewedDocument.preview(tool, input: .example(text + "\n"), from: .clash, to: .clash)
                let stale = ReviewedDocument.Review(summary: review.summary, tool: tool, request: review.request,
                                                    revision: changed.revision, source: review.source, suffix: review.suffix)
                do {
                    try await ReviewedDocument.publish(stale, in: folder)
                    XCTFail("Stale review was accepted")
                } catch let failure as ReviewedDocument.Failure { XCTAssertTrue(failure.message.contains("变更")) }

                let session = DocumentExportSession(tool: tool)
                try await selectDocument(input, in: session)
                let previous = try XCTUnwrap(session.reviewID)
                session.chooseFolder(for: previous)
                let oldPicker = try XCTUnwrap(session.picker)
                session.cancel()
                try await selectDocument(input, in: session)
                let current = try XCTUnwrap(session.reviewID)
                session.chooseFolder(for: current)
                let active = try XCTUnwrap(session.picker)
                session.complete(oldPicker, url: folder)
                XCTAssertFalse(session.awaitingConfirmation)
                session.complete(active, url: folder)
                session.confirm(previous)
                XCTAssertTrue(session.awaitingConfirmation)
                if tool == .profile { session.to = .singbox } else { session.chooseInput() }
                session.confirm(current)
                XCTAssertNil(session.reviewID)
                XCTAssertFalse(session.awaitingConfirmation)
                session.to = .clash
                try await selectDocument(input, in: session)
                let changedFile = try chooseDestination(folder, in: session)
                try Data((text + "\n").utf8).write(to: input)
                session.confirm(changedFile)
                await session.operation?.value
                XCTAssertTrue(session.message.contains("变更"))
                try await selectDocument(input, in: session)
                let cancelled = try chooseDestination(folder, in: session)
                session.confirm(cancelled)
                let writing = try XCTUnwrap(session.operation)
                session.cancel()
                await writing.value
                XCTAssertNil(session.summary)
                let files = try FileManager.default.contentsOfDirectory(atPath: folder.path)
                XCTAssertTrue(files == [input.lastPathComponent])
            }
            let session = DocumentExportSession(tool: .artifact)
            session.preview(.example(ReviewedDocument.Kind.module.example.replacingOccurrences(of: ":1,", with: ":2,")))
            await session.operation?.value
            XCTAssertNil(session.reviewID)
            XCTAssertTrue(session.message.contains("模板无效"))
            print("CN_APPLE_DOCUMENT_STALE_CANCEL_OK")
        }
    }
}
