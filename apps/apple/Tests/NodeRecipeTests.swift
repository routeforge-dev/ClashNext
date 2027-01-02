import Foundation
import XCTest
#if os(macOS)
@testable import ClashNext_macOS
#else
@testable import ClashNext_iOS
#endif

// Extend the conversion suite selected by both Apple host test plans. Keep private
// documents, fixture values and filesystem errors out of XCTest diagnostics.
extension NodeListConversionTests {
    @MainActor
    private func withRecipeFolder(_ body: @MainActor (URL) async throws -> Void) async {
        continueAfterFailure = false
        do {
            let folder = try directory()
            defer { try? FileManager.default.removeItem(at: folder) }
            try await body(folder)
        } catch { XCTFail("Local recipe fixture could not be processed") }
    }

    @MainActor
    func testRecipeReplayUsesSavedOrderNotLegacySortAndCreatesOnlyNewFiles() async {
        await withRecipeFolder { folder in
            let file = folder.appendingPathComponent("input.txt")
            let input = """
            socks5://demo:fixture-private@a.test:1080#Amber
            socks5://demo:fixture-private@z.test:1081#Zebra
            socks5://demo:fixture-private@r.test:1080#Remove
            http://b.test:1080#Other
            """
            try Data(input.utf8).write(to: file)
            let editor = NodeListConversion()
            editor.append([file])
            await editor.operation?.value
            var keep = NodeRecipe.Step(.keep)
            keep.protocols = "SOCKS5"
            keep.minPort = "1080"
            keep.maxPort = "1081"
            keep.source = "1"
            keep.tls = false
            keep.ipv6 = false
            var remove = NodeRecipe.Step(.remove)
            remove.name = "^Remove$"
            var prefix = NodeRecipe.Step(.prefix)
            prefix.text = "Local-"
            var rename = NodeRecipe.Step(.rename)
            rename.pattern = "^Local-"
            rename.text = "$1-"
            var suffix = NodeRecipe.Step(.suffix)
            suffix.text = "!"
            var set = NodeRecipe.Step(.set)
            set.udp = false
            set.source = "2"
            set.setUDP = true
            set.setTFO = false
            var sort = NodeRecipe.Step(.sort)
            sort.by = .port
            var priority = NodeRecipe.Step(.priority)
            priority.priorities = [.init(regex: "Zebra"), .init(regex: "Amber")]
            editor.options.recipe.steps = [keep, remove, prefix, rename, suffix, set, priority, sort]
            editor.options.moveStep(7, by: -1)
            editor.saveRecipe(in: folder, name: "local")
            await editor.operation?.value
            let saved = folder.appendingPathComponent("local.recipe.json")
            let original = try Data(contentsOf: saved)
            let savedText = String(decoding: original, as: UTF8.self)
            for secret in ["fixture-private", "a.test", "socks5://", "inputs", "revision", folder.path] {
                XCTAssertFalse(savedText.contains(secret))
            }
            editor.options.clearRecipe()
            _ = editor.options.addStep(.sort)
            editor.saveRecipe(in: folder, name: "local")
            await editor.operation?.value
            XCTAssertTrue(editor.message.contains("未覆盖"))
            let unchanged = try Data(contentsOf: saved)
            XCTAssertTrue(original == unchanged)

            let replay = NodeListConversion()
            replay.options.from = .auto
            replay.options.to = .singbox
            replay.options.sort = true
            replay.append([file])
            await replay.operation?.value
            replay.loadRecipe(saved)
            await replay.operation?.value
            XCTAssertTrue(replay.options.useRecipe)
            let steps = replay.options.recipe.steps
            guard steps.count == 8 else { return XCTFail("Recipe did not round-trip") }
            XCTAssertTrue(steps[5].udp == false && steps[5].setUDP == true && steps[5].setTFO == false)
            replay.preview()
            await replay.operation?.value
            let summary = try XCTUnwrap(replay.summary)
            XCTAssertEqual(summary.nodes, 2)
            XCTAssertEqual(summary.filtered, 2)
            XCTAssertEqual(summary.steps.map(\.step), Array(1...8))
            XCTAssertEqual(summary.steps.map(\.removed), [1, 1, 0, 0, 0, 0, 0, 0])
            XCTAssertEqual(summary.steps.map(\.changed), [0, 0, 2, 2, 2, 0, 0, 2])
            XCTAssertEqual(summary.steps.first?.before, 4)
            XCTAssertEqual(summary.steps.last?.after, 2)
            let visible = String(describing: summary) + replay.message
            for secret in ["fixture-private", "a.test", "Amber", "Local-", "revision", folder.path] {
                XCTAssertFalse(visible.contains(secret))
            }
            replay.selectFolder(folder)
            replay.confirmExport()
            await replay.operation?.value
            let result = try Data(contentsOf: folder.appendingPathComponent("nodes.json"))
            XCTAssertEqual(result.count, summary.bytes)
            let json = try JSONSerialization.jsonObject(with: result) as? [String: Any]
            let nodes = try XCTUnwrap(json?["outbounds"] as? [[String: Any]])
            XCTAssertTrue(nodes.compactMap { $0["tag"] as? String } == ["$1-Zebra!", "$1-Amber!"])
            XCTAssertTrue(nodes.last?["password"] as? String == "fixture-private")
            print("CN_APPLE_NODE_RECIPE_REPLAY_OK")
        }
    }

    @MainActor
    func testRecipeEditsRevokeDestinationEvenIfOutputDoesNotChange() async {
        await withRecipeFolder { folder in
            let input = folder.appendingPathComponent("input.txt")
            try Data("http://a.test:8080#One".utf8).write(to: input)
            let session = NodeListConversion()
            session.append([input])
            await session.operation?.value
            _ = session.options.addStep(.sort)
            let edits: [@MainActor () -> Void] = [
                { session.options.recipe.steps[0].descending.toggle() },
                { _ = session.options.addStep(.sort) },
                { session.options.moveStep(1, by: -1) },
                { session.options.moveStep(0, by: 1) },
                { session.options.removeStep(1) },
                { session.options.useRecipe = false },
                { session.options.useRecipe = true },
                { session.options.clearRecipe() }
            ]
            for edit in edits {
                session.preview()
                await session.operation?.value
                XCTAssertEqual(session.summary?.steps.count, session.options.useRecipe ? session.options.recipe.steps.count : 0)
                session.selectFolder(folder)
                XCTAssertTrue(session.awaitingConfirmation)
                edit()
                XCTAssertNil(session.summary)
                XCTAssertFalse(session.awaitingConfirmation)
                session.confirmExport()
                XCTAssertFalse(FileManager.default.fileExists(atPath: folder.appendingPathComponent("nodes.yaml").path))
            }
            XCTAssertFalse(session.options.useRecipe)
            XCTAssertTrue(session.options.recipe.steps.isEmpty)
            print("CN_APPLE_NODE_RECIPE_REVIEW_OK")
        }
    }

    @MainActor
    func testRecipeValidationRejectsInvalidStepsAndUntrustedDocumentsWithoutDisclosingValues() async {
        await withRecipeFolder { folder in
            let input = folder.appendingPathComponent("input.txt")
            try Data("http://a.test:8080#Private".utf8).write(to: input)
            let session = NodeListConversion()
            session.append([input])
            await session.operation?.value
            _ = session.options.addStep(.sort)
            _ = session.options.addStep(.keep)
            var invalid = NodeRecipe.Step(.keep)
            var cases = [invalid]
            invalid.source = "0"
            cases.append(invalid)
            invalid.source = "1"
            invalid.minPort = "8080"
            invalid.maxPort = "8079"
            cases.append(invalid)
            invalid.maxPort = "65536"
            cases.append(invalid)
            invalid = NodeRecipe.Step(.set)
            invalid.tls = false
            cases.append(invalid)
            invalid = NodeRecipe.Step(.rename)
            invalid.pattern = "[Private"
            cases.append(invalid)
            invalid = NodeRecipe.Step(.remove)
            invalid.name = "^Private$"
            cases.append(invalid)
            for step in cases {
                session.options.recipe.steps[1] = step
                session.preview()
                await session.operation?.value
                XCTAssertNil(session.summary)
                XCTAssertTrue(session.message.contains("第 2 步"))
                XCTAssertFalse(session.message.contains("Private"))
            }
            session.options.clearRecipe()
            _ = session.options.addStep(.sort)
            let malformed = folder.appendingPathComponent("invalid.recipe.json")
            let documents = [
                Data(#"{"version":1,"steps":[{"op":"keep","when":{"tls":true,"url":"https://a.test"}}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"script","text":"Private"}]}"#.utf8),
                Data(#"{"version":2,"steps":[{"op":"sort","by":"source"}]}"#.utf8),
                Data(repeating: 32, count: NodeRecipe.limit + 1)
            ]
            for document in documents {
                try document.write(to: malformed)
                session.preview()
                await session.operation?.value
                session.selectFolder(folder)
                XCTAssertTrue(session.awaitingConfirmation)
                session.loadRecipe(malformed)
                await session.operation?.value
                XCTAssertNil(session.summary)
                XCTAssertFalse(session.awaitingConfirmation)
                XCTAssertTrue(session.options.recipe.steps.map(\.op) == [.sort])
                XCTAssertFalse(session.message.contains("Private") || session.message.contains("a.test") || session.message.contains(folder.path))
            }
            var large = NodeRecipe.Step(.priority)
            let regex = String(repeating: "a", count: 1024)
            large.priorities = (0..<16).map { _ in .init(regex: regex) }
            session.options.recipe.steps = Array(repeating: large, count: 4)
            session.preview()
            await session.operation?.value
            XCTAssertNil(session.summary)
            XCTAssertTrue(session.message.contains("64 KiB"))
            session.options.recipe.steps = (0..<33).map { _ in NodeRecipe.Step(.sort) }
            session.preview()
            await session.operation?.value
            XCTAssertNil(session.summary)
            XCTAssertTrue(session.message.contains("32"))
            print("CN_APPLE_NODE_RECIPE_VALIDATION_OK")
        }
    }
}
