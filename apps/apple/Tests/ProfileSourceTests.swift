import Foundation
import XCTest
#if os(macOS)
@testable import ClashNext_macOS
#else
@testable import ClashNext_iOS
#endif

final class ProfileSourceTests: XCTestCase {
    func testExactLineRangesForCommentsInsertionsAndTerminators() throws {
        let base = "mode: rule\nsecret: fixture-only\nrules: ['MATCH,DIRECT']\n"
        let inserted = base.replacingOccurrences(of: "secret:", with: "# private-note\nsecret:")
        let changed = inserted.replacingOccurrences(of: "private-note", with: "new-note")
        let crlf = base.replacingOccurrences(of: "rule\n", with: "rule\r\n")
        let examples: [(String, String, ProfileSourceRange)] = [
            (base, base, .identical(lines: 3)),
            (base, inserted, .changed(first: 2, oldLines: 3, newLines: 4, oldSpan: 0, newSpan: 1)),
            (inserted, base, .changed(first: 2, oldLines: 4, newLines: 3, oldSpan: 1, newSpan: 0)),
            (inserted, changed, .changed(first: 2, oldLines: 4, newLines: 4, oldSpan: 1, newSpan: 1)),
            (base, crlf, .changed(first: 1, oldLines: 3, newLines: 3, oldSpan: 1, newSpan: 1)),
            (base, String(base.dropLast()), .changed(first: 3, oldLines: 3, newLines: 3, oldSpan: 1, newSpan: 1)),
            (base, String(crlf.dropLast()), .changed(first: 1, oldLines: 3, newLines: 3, oldSpan: 3, newSpan: 3)),
            (base, base + "# private-note\n", .changed(first: 4, oldLines: 3, newLines: 4, oldSpan: 0, newSpan: 1)),
        ]
        for (before, after, expected) in examples {
            let diff = try ProfileInspector.diffProfiles(oldData: Data(before.utf8), oldFormat: .clash,
                                                         newData: Data(after.utf8), newFormat: .clash)
            XCTAssertEqual(diff.sourceRange, expected)
            XCTAssertEqual(diff.rules?.equal, true)
            XCTAssertTrue(diff.settingChangeRows.isEmpty)
            XCTAssertFalse(diff.sourceRange.reading.contains("private-note"))
            XCTAssertFalse(diff.sourceRange.reading.contains("fixture-only"))
            let encoded = try JSONEncoder().encode(diff)
            XCTAssertEqual(try JSONDecoder().decode(ProfileDiffV2.self, from: encoded).sourceRange, expected)
        }
        let insertion = examples[1].2.reading
        XCTAssertTrue(insertion.contains("首处插入：第 2 行"))
        XCTAssertTrue(insertion.contains("原版共 3 行 / 范围：0 行"))
        XCTAssertTrue(examples[6].2.reading.contains("范围：第 1–3 行"))
        print("CN_APPLE_SOURCE_RANGE_COMMENTS_CRLF_EOF_OK")
    }

    func testSampleRouteChangeHidesUserDefinedTargetsAndNodeNames() {
        let change = TargetRouteChangeV2(target: "example.test", old_rule_status: "matched", new_rule_status: "matched",
            old_rule_target: "private-group", new_rule_target: "private-other", old_outbound_chain: ["private-node"],
            new_outbound_chain: [], old_final_action: "proxy", new_final_action: "direct")
        XCTAssertEqual(change.changeReading, "代理 → 直连 / 匹配变化 / 出站链变化")
    }

    func testLegacyOrMalformedRangeCannotClaimEquality() throws {
        var report: [String: Any] = ["schema_version": 2, "origin": "offline_profile", "status": "ok",
            "mode_changed": false, "evaluated_targets": 0, "target_changes": [String](),
            "setting_changes": ["ipv6": ["false", "true"]]]
        func checkUnavailable() throws {
            let diff = try JSONDecoder().decode(ProfileDiffV2.self, from: JSONSerialization.data(withJSONObject: report))
            XCTAssertEqual(diff.sourceRange, .unavailable)
            XCTAssertFalse(diff.sourceRange.reading.contains("一致"))
            XCTAssertEqual(diff.settingChangeRows, ["ipv6  false → true"])
        }
        try checkUnavailable()
        let malformed: [Any] = [NSNull(), "unknown", ["old_lines": 1, "new_lines": 1, "old_span": 0, "new_span": 0]]
        for invalid in malformed {
            report["source_range"] = invalid
            try checkUnavailable()
        }
        let same: [String: Any] = ["old_lines": 2, "new_lines": 2, "first_line": NSNull(), "old_span": 0, "new_span": 0]
        let corruptions: [[String: Any]] = [
            ["first_line": false], ["first_line": "null"], ["old_lines": -1], ["new_lines": 3], ["old_span": 1],
            ["first_line": 1], ["first_line": 0, "old_span": 1, "new_span": 1],
            ["first_line": Int.max, "old_span": 1, "new_span": 1],
            ["first_line": 2, "old_span": 2, "new_span": 2], ["new_span": 1, "first_line": 2],
            ["old_span": 1, "new_span": 1], ["old_span": -1, "new_span": -1, "first_line": 1],
        ]
        for invalid in corruptions {
            report["source_range"] = same.merging(invalid) { _, new in new }
            try checkUnavailable()
        }
        report["source_range"] = same
        report["old_profile_id"] = String(repeating: "a", count: 64)
        report["new_profile_id"] = String(repeating: "b", count: 64)
        try checkUnavailable()
        report["status"] = "error"
        report["old_profile_id"] = report["new_profile_id"]
        try checkUnavailable()
    }
}
