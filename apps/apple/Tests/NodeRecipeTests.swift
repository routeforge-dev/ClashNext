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
    func testExplicitDialectsRejectEachOtherAndAutoDetectSeparateFiles() async {
        await withRecipeFolder { folder in
            let qx = folder.appendingPathComponent("first.list")
            let loon = folder.appendingPathComponent("second.list")
            let first = "shadowsocks=one.test:8443,method=aes-128-gcm,password=fixture-one,tag=HK01"
            let second = #"JP02=shadowsocks,two.test,443,chacha20-ietf-poly1305,"fixture-two""#
            try Data(first.utf8).write(to: qx)
            try Data(second.utf8).write(to: loon)
            let cases: [(NodeListConversion.Format, URL, String)] = [(.qx, qx, first), (.loon, loon, second)]
            for (format, file, expected) in cases {
                let session = NodeListConversion()
                session.append([file])
                await session.operation?.value
                session.options.from = format
                session.options.to = format
                session.preview()
                await session.operation?.value
                XCTAssertEqual(session.summary?.nodes, 1)
                session.selectFolder(folder)
                XCTAssertTrue(session.awaitingConfirmation)
                session.options.from = format == .qx ? .loon : .qx
                XCTAssertNil(session.summary)
                XCTAssertFalse(session.awaitingConfirmation)
                session.confirmExport()
                await session.operation?.value
                let output = folder.appendingPathComponent("nodes.list")
                XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
                session.preview()
                await session.operation?.value
                XCTAssertNil(session.summary)
                XCTAssertTrue(session.message.contains("列表 1 第 1 行"))
                XCTAssertFalse(session.message.contains(".test") || session.message.contains("fixture-"))
                session.options.from = format
                session.preview()
                await session.operation?.value
                let review = try XCTUnwrap(session.summary)
                session.selectFolder(folder)
                session.confirmExport()
                await session.operation?.value
                let document = try Data(contentsOf: output)
                XCTAssertEqual(document.count, review.bytes)
                XCTAssertTrue(String(decoding: document, as: UTF8.self).trimmingCharacters(in: .newlines) == expected)
                try FileManager.default.removeItem(at: output)
            }
            let mixed = NodeListConversion()
            mixed.options.from = .auto
            mixed.append([qx, loon])
            await mixed.operation?.value
            mixed.preview()
            await mixed.operation?.value
            XCTAssertEqual(mixed.summary?.sources, 2)
            XCTAssertEqual(mixed.summary?.nodes, 2)
            print("CN_APPLE_NODE_QX_LOON_OFFLINE_OK")
        }
    }

    @MainActor
    func testRegionEndpointFlagAndAliasRecipeReplayPreservesDistinctCredentials() async {
        await withRecipeFolder { folder in
            let input = folder.appendingPathComponent("input.txt")
            let text = """
            socks5://reader:fixture-one@relay.test:1080#HK01
            socks5://reader:fixture-two@relay.test:1080#Tokyo
            socks5://reader:fixture-one@relay.test:1080#HK02
            http://both.test:8080#HK-JP
            http://other.test:8080#RUSSIA
            http://0.0.0.0:8080#JP03
            """
            try Data(text.utf8).write(to: input)
            for last in [false, true] {
                let name = last ? "last" : "first"
                let editor = NodeListConversion()
                editor.append([input])
                await editor.operation?.value
                var remove = NodeRecipe.Step(.remove)
                remove.endpointValid = false
                var keep = NodeRecipe.Step(.keep)
                keep.regions = "hk, JP,us"
                keep.endpointValid = true
                var set = NodeRecipe.Step(.set)
                set.regions = "DE"
                set.setUDP = true
                var deduplicate = NodeRecipe.Step(.deduplicate)
                deduplicate.keepLast = last
                var flag = NodeRecipe.Step(.flag)
                flag.removeFlag = last
                editor.options.recipe.steps = [remove, keep, set, .init(.flag), .init(.flag), deduplicate, flag]
                editor.saveRecipe(in: folder, name: name)
                await editor.operation?.value
                let file = folder.appendingPathComponent(name + ".recipe.json")
                let saved = try Data(contentsOf: file)
                let expected = """
                {"version":1,"steps":[
                  {"op":"remove","when":{"endpoint_valid":false}},
                  {"op":"keep","when":{"regions":["hk","JP","us"],"endpoint_valid":true}},
                  {"op":"set","when":{"regions":["DE"]},"udp":true},
                  {"op":"flag","remove":false},{"op":"flag","remove":false},
                  {"op":"deduplicate","keep_last":\(last)},{"op":"flag","remove":\(last)}
                ]}
                """
                let document = try JSONSerialization.jsonObject(with: saved) as? NSDictionary
                let portable = try JSONSerialization.jsonObject(with: Data(expected.utf8))
                XCTAssertTrue(document?.isEqual(portable) == true)

                let replay = NodeListConversion()
                replay.options.name = name
                replay.options.to = .singbox
                replay.append([input])
                await replay.operation?.value
                replay.loadRecipe(file)
                await replay.operation?.value
                XCTAssertTrue(replay.options.useRecipe)
                let steps = replay.options.recipe.steps
                guard steps.count == 7 else { return XCTFail("Incomplete recipe") }
                XCTAssertTrue(steps[0].endpointValid == false && steps[1].endpointValid == true)
                XCTAssertTrue(steps[1].regions == "hk,JP,us" && steps[2].regions == "DE" && steps[2].endpointValid == nil)
                XCTAssertTrue(!steps[3].removeFlag && steps[5].keepLast == last && steps[6].removeFlag == last)
                replay.preview()
                await replay.operation?.value
                let summary = try XCTUnwrap(replay.summary)
                XCTAssertEqual(summary.nodes, 2)
                XCTAssertEqual(summary.filtered, 3)
                XCTAssertEqual(summary.duplicates, 1)
                XCTAssertEqual(summary.steps.map(\.step), Array(1...7))
                XCTAssertEqual(summary.steps.map(\.before), [6, 5, 3, 3, 3, 3, 2])
                XCTAssertEqual(summary.steps.map(\.after), [5, 3, 3, 3, 3, 2, 2])
                XCTAssertEqual(summary.steps.map(\.removed), [1, 2, 0, 0, 0, 1, 0])
                XCTAssertEqual(summary.steps.map(\.changed), [0, 0, 0, 3, 0, 0, last ? 2 : 0])
                let visible = String(describing: summary) + replay.message
                for secret in [".test", "fixture-", "HK01", "Tokyo", "revision", folder.path] {
                    XCTAssertFalse(visible.contains(secret))
                }
                replay.selectFolder(folder)
                replay.confirmExport()
                await replay.operation?.value
                let output = try Data(contentsOf: folder.appendingPathComponent(name + ".json"))
                XCTAssertEqual(output.count, summary.bytes)
                let json = try JSONSerialization.jsonObject(with: output) as? [String: Any]
                let nodes = try XCTUnwrap(json?["outbounds"] as? [[String: Any]])
                let tags = last ? ["Tokyo", "HK02"] : ["\u{1F1ED}\u{1F1F0} HK01", "\u{1F1EF}\u{1F1F5} Tokyo"]
                let passwords = last ? ["fixture-two", "fixture-one"] : ["fixture-one", "fixture-two"]
                XCTAssertEqual(nodes.count, 2)
                XCTAssertTrue(nodes.compactMap { $0["tag"] as? String } == tags)
                XCTAssertTrue(nodes.compactMap { $0["password"] as? String } == passwords)
            }
            print("CN_APPLE_NODE_FILTERS_REPLAY_COUNTS_OK")
        }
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
                { _ = session.options.addStep(.flag) },
                { session.options.recipe.steps[1].removeFlag = true },
                { _ = session.options.addStep(.deduplicate) },
                { session.options.recipe.steps[2].keepLast = true },
                {
                    _ = session.options.addStep(.remove)
                    session.options.recipe.steps[3].regions = "HK"
                },
                { session.options.recipe.steps[3].regions = "hk,JP" },
                { session.options.recipe.steps[3].endpointValid = false },
                { session.options.recipe.steps[3].endpointValid = true },
                { session.options.recipe.steps[3].endpointValid = nil },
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
                await session.operation?.value
                XCTAssertFalse(FileManager.default.fileExists(atPath: folder.appendingPathComponent("nodes.yaml").path))
            }
            XCTAssertFalse(session.options.useRecipe)
            XCTAssertTrue(session.options.recipe.steps.isEmpty)
            print("CN_APPLE_NODE_RECIPE_REVIEW_OK")
            print("CN_APPLE_NODE_FILTERS_STALE_REVOKED_OK")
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
            invalid = NodeRecipe.Step(.keep)
            invalid.endpointValid = true
            for codes in ["HK,,JP", "UK", "HK,", " ,JP", Array(repeating: "HK", count: 33).joined(separator: ",")] {
                invalid.regions = codes
                cases.append(invalid)
            }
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
                Data(#"{"version":1,"steps":[{"op":"keep","when":{"regions":["HK,JP"],"tls":true}}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"remove","when":{"regions":[],"source":1}}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"set","when":{"regions":["Private"]},"udp":false}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"keep","when":{"endpoint_valid":"false","source":1}}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"keep","when":{"regions":["HK"],"endpointValid":true}}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"flag"}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"flag","remove":true,"keep_last":false}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"deduplicate","keepLast":true}]}"#.utf8),
                Data(#"{"version":1,"steps":[{"op":"deduplicate","keep_last":0}]}"#.utf8),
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
