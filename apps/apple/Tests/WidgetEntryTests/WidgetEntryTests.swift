import UIKit
import XCTest

/// Runs only in the dedicated scheme on an ephemeral simulator. Never change a user's Home Screen.
final class WidgetEntryTests: XCTestCase {
    @MainActor
    private func capture(_ name: String) {
        let frame = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        frame.name = name
        frame.lifetime = .keepAlways
        add(frame)
    }

    @MainActor
    func testUnconfiguredWidgetReopensHostWithoutConnecting() throws {
        #if targetEnvironment(simulator)
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        let home = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let importProfile = app.buttons["home-import-profile"].firstMatch
        let state = app.staticTexts["connection-state"].firstMatch
        app.launch()
        XCTAssertTrue(importProfile.waitForExistence(timeout: 20))
        XCTAssertEqual(state.label, "未连接")
        XCUIDevice.shared.press(.home)
        XCTAssertTrue(app.wait(for: .runningBackground, timeout: 10) || app.state == .runningBackgroundSuspended)
        app.terminate()

        @MainActor func require(_ element: XCUIElement, _ step: String) throws -> XCUIElement {
            guard element.waitForExistence(timeout: 15), element.wait(for: \.isHittable, toEqual: true, timeout: 5) else {
                capture("missing-" + step)
                XCTFail("Missing SpringBoard control: \(step)\n\(home.debugDescription)")
                throw NSError(domain: "WidgetEntryTests", code: 1)
            }
            return element
        }
        // SpringBoard also exposes icons from other pages with empty frames.
        let anchor = try require(home.icons["ClashNext"].firstMatch, "home-icon")
        anchor.press(forDuration: 1.2)
        let edit = home.buttons["Edit"].firstMatch
        if !edit.waitForExistence(timeout: 2) {
            try require(home.descendants(matching: .any)["Edit Home Screen"].firstMatch, "edit-home").tap()
        }
        try require(edit, "edit").tap()
        try require(home.buttons["Add Widget"].firstMatch, "add-widget-menu").tap()
        // Browse the installed providers. The gallery's search sheet can be
        // hittable without accepting keyboard events on a hosted simulator.
        let search = try require(home.searchFields["Search Widgets"].firstMatch, "search-widgets")
        // The search field is interactive before WidgetKit has supplied any
        // providers. Dragging the empty sheet cannot advance its collection.
        let gallery = home.collectionViews["add-sheet-collection-view"].firstMatch
        guard gallery.cells.firstMatch.waitForExistence(timeout: 90) else {
            capture("missing-gallery-contents")
            return XCTFail("SpringBoard loaded no widget providers: \(gallery.debugDescription)")
        }
        capture("widget-providers")
        let results = gallery.cells.matching(NSPredicate(format: "label == 'ClashNext'"))
        let screen = home.frame
        let top = max(search.frame.maxY + 24, screen.height * 0.35)
        let start = home.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.83))
        let end = home.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: top / screen.height))
        @MainActor func provider() -> XCUIElement? {
            results.allElementsBoundByIndex.first { row in
                row.frame.midY > search.frame.maxY && row.frame.midY < screen.maxY && row.isHittable
            }
        }
        for _ in 0..<8 {
            if provider() != nil { break }
            start.press(forDuration: 0.1, thenDragTo: end, withVelocity: .slow, thenHoldForDuration: 0.2)
        }
        guard let row = provider() else {
            capture("missing-provider")
            return XCTFail("ClashNext missing from the widget gallery\n\(home.debugDescription)")
        }
        capture("widget-provider-row")
        row.tap()
        let preview = home.buttons.matching(NSPredicate(
            format: "label == 'ClashNext, ClashNext 连接' AND value == 'Widget, Small'")).firstMatch
        XCTAssertTrue(preview.waitForExistence(timeout: 15), home.debugDescription)
        // The detail sheet includes a leading space for its plus symbol.
        let install = try require(home.buttons.matching(NSPredicate(format: "label ENDSWITH 'Add Widget'")).firstMatch, "add-widget")
        capture("widget-gallery")
        install.tap()
        XCTAssertTrue(preview.waitForNonExistence(timeout: 10))
        try require(home.buttons["Done"].firstMatch, "finish-editing").tap()
        capture("widget-placed")
        let widget = home.descendants(matching: .any).matching(NSPredicate(
            format: "label CONTAINS 'ClashNext 系统隧道' AND (value CONTAINS '未授权' OR value CONTAINS '状态不可用' OR label CONTAINS '未授权' OR label CONTAINS '状态不可用')")).firstMatch
        let status = try require(widget, "installed-status")
        XCTAssertFalse(home.buttons["连接 ClashNext 系统隧道"].exists)
        XCTAssertFalse(home.buttons["取消 ClashNext 系统隧道连接"].exists)
        XCTAssertFalse(home.buttons["断开 ClashNext 系统隧道"].exists)
        capture("widget-installed")
        status.tap()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        XCTAssertTrue(importProfile.waitForExistence(timeout: 15))
        XCTAssertEqual(state.label, "未连接")
        XCTAssertFalse(app.staticTexts["local-runtime-active-badge"].exists)
        capture("widget-reopened")
        #else
        throw XCTSkip("Home Screen edits are confined to the disposable CI simulator")
        #endif
    }
}
