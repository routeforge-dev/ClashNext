import XCTest
@testable import ClashNext_iOS

final class SourceEditTests: XCTestCase {
    func testSettingChangeRowsAcceptLegacyDiffAndFilterUnexpectedValues() throws {
        var payload: [String: Any] = ["schema_version": 2, "origin": "offline_profile", "status": "ok",
            "mode_changed": false, "evaluated_targets": 0, "target_changes": [String]()]
        func rows() throws -> [String] {
            let data = try JSONSerialization.data(withJSONObject: payload)
            return try JSONDecoder().decode(ProfileDiffV2.self, from: data).settingChangeRows
        }
        XCTAssertTrue(try rows().isEmpty)
        payload["setting_changes"] = ["mixed-port": ["7890", "8080"], "allow-lan": ["false", "true"],
            "ipv6": ["true", "false"], "log-level": ["info", "warning"], "secret": ["a", "b"]]
        XCTAssertEqual(try rows(), ["mixed-port  7890 → 8080", "allow-lan  false → true",
                                    "ipv6  true → false", "log-level  info → warning"])
        payload["setting_changes"] = ["mixed-port": ["1", "65536"], "allow-lan": ["false"],
            "ipv6": ["true", "true"], "log-level": ["info", "unexpected"]]
        XCTAssertTrue(try rows().isEmpty)
    }

    func testInvalidScalarResponsesAreRejected() {
        typealias Patch = ProfileInspector.ScalarPatch
        let bytes = Array("界rule".utf8)
        for patch in [Patch(start: -1, end: 7, replacement: "global"),
                      Patch(start: 1, end: 7, replacement: "global"),
                      Patch(start: 3, end: 8, replacement: "global"),
                      Patch(start: 3, end: 3, replacement: "global"),
                      Patch(start: 3, end: 7, replacement: "direct")] {
            XCTAssertNil(patch.applying(to: bytes, requested: "global"))
        }
    }

    @MainActor
    func testClashFieldsPreserveManualDraftBytes() async throws {
        let store = ClashNextStore()
        await store.refreshTunnelPreferences()
        await store.loadSampleProfile()
        let original = try XCTUnwrap(store.currentProfile)
        store.beginSourceEdit()
        let prefix = "# 手工修改 e\u{301}\r\n"
        let suffix = "\r\ndns:\r\n  ipv6: false"
        store.updateSourceDraft(prefix + "mode: 'rule' # keep\r\nmixed-port: 7890\r\nallow-lan: false\r\nipv6: false\r\nlog-level: info" + suffix)
        for (key, value) in [("mode", "direct"), ("mixed-port", "65535"), ("allow-lan", "true"),
                             ("ipv6", "true"), ("log-level", "warning")] {
            await store.patchSourceDraft(key: key, value: value)
        }
        let expected = prefix + "mode: 'direct' # keep\r\nmixed-port: 65535\r\nallow-lan: true\r\nipv6: true\r\nlog-level: warning" + suffix
        XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(expected.utf8) == true)
        for (key, value) in [("mode", "direct"), ("mixed-port", "0"), ("ipv6", "yes"), ("log-level", "bad")] {
            await store.patchSourceDraft(key: key, value: value)
            XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(expected.utf8) == true)
        }
        XCTAssertNil(store.pendingReplacementDiff)
        store.updateSourceDraft(nil)
        XCTAssertTrue(store.currentProfile == original)
    }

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
            store.updateSourceDraft(source)
            await store.patchSourceDraft(key: "mode", value: "global")
            XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(changed.utf8) == true)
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
