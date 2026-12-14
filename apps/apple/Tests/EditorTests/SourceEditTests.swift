import XCTest
@testable import ClashNext_iOS

final class SourceEditTests: XCTestCase {
    @MainActor
    func testOfflineReplacementRequiresConfirmation() async throws {
        let store = ClashNextStore()
        await store.refreshTunnelPreferences()
        await store.loadSampleProfile()
        let original = try XCTUnwrap(store.currentProfile)
        let source = SampleProfiles.primaryClashYAML
        let changed = source.replacingOccurrences(of: "mode: rule", with: "mode: global")
        XCTAssertNotEqual(changed, source)
        XCTAssertTrue(original.bytes == Data(source.utf8))
        store.beginSourceEdit()
        XCTAssertTrue(store.sourceDraft == source)
        store.updateSourceDraft(String(repeating: "界", count: 100_000))
        XCTAssertTrue(store.sourceDraft == source)
        XCTAssertEqual(store.sourceFeedback, "源文本编辑上限为 256 KiB。")
        store.updateSourceDraft("proxies: [")
        await store.previewSourceEdit()
        XCTAssertEqual(store.sourceDraft, "proxies: [")
        XCTAssertEqual(store.sourceFeedback, "配置校验失败，原配置未更改。")
        XCTAssertNil(store.pendingReplacementDiff)
        XCTAssertFalse(store.canStartSystemTunnel)
        await store.startLocalRuntime()
        XCTAssertFalse(store.isLocalRuntimeRunning)

        for confirm in [false, true] {
            if store.sourceDraft == nil { store.beginSourceEdit() }
            store.updateSourceDraft(changed)
            await store.previewSourceEdit()
            XCTAssertNil(store.sourceDraft)
            XCTAssertTrue(store.pendingSourceEdit)
            let candidate = try XCTUnwrap(store.pendingReplacementProfile)
            XCTAssertNil(candidate.compiledCnrbPath)
            XCTAssertTrue(candidate.bytes == Data(changed.utf8))
            XCTAssertEqual(store.pendingReplacementDiff?.old_mode, "rule")
            XCTAssertEqual(store.pendingReplacementDiff?.new_mode, "global")
            XCTAssertFalse(store.canStartSystemTunnel)
            await store.startLocalRuntime()
            XCTAssertFalse(store.isLocalRuntimeRunning)
            XCTAssertTrue(store.currentProfile == original)
            if confirm {
                await store.confirmPendingReplacement()
                XCTAssertTrue(store.currentProfile == candidate)
                XCTAssertEqual(store.lastProfileDiff?.new_mode, "global")
            } else {
                store.discardPendingReplacement()
                XCTAssertTrue(store.currentProfile == original)
            }
            if let path = original.compiledCnrbPath {
                XCTAssertEqual(FileManager.default.fileExists(atPath: path), !confirm)
            }
            XCTAssertFalse(store.pendingSourceEdit)
            XCTAssertNil(store.pendingReplacementProfile)
            XCTAssertNil(store.pendingReplacementDiff)
            XCTAssertTrue(original.bytes == Data(source.utf8))
        }
    }
}
