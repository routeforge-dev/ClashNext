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
        @MainActor func require(_ element: XCUIElement, _ step: String) throws -> XCUIElement {
            guard element.waitForExistence(timeout: 15), element.wait(for: \.isHittable, toEqual: true, timeout: 5) else {
                capture("missing-" + step)
                XCTFail("Missing SpringBoard control: \(step)\n\(home.debugDescription)")
                throw NSError(domain: "WidgetEntryTests", code: 1)
            }
            return element
        }
        @MainActor func addFromGallery() throws {
            let edit = home.buttons["Edit"].firstMatch
            if !edit.exists {
                try require(home.descendants(matching: .any)["Edit Home Screen"].firstMatch, "edit-home").tap()
            }
            try require(edit, "edit").tap()
            try require(home.buttons["Add Widget"].firstMatch, "add-widget-menu").tap()
            let search = try require(home.searchFields["Search Widgets"].firstMatch, "search-widgets")
            // An empty suggestions pane does not mean the installed list is empty.
            // Reveal the list before looking for a provider; search does not reliably
            // receive keyboard focus on hosted simulators.
            let sheet = home.collectionViews["add-sheet-collection-view"].firstMatch
            let rows = sheet.cells.matching(NSPredicate(format: "label == 'ClashNext'"))
            let screen = home.frame
            let top = max(search.frame.maxY + 24, screen.height * 0.35)
            let start = home.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.83))
            let end = home.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: top / screen.height))
            capture("widget-providers")
            for _ in 0..<8 {
                if rows.firstMatch.exists && rows.firstMatch.isHittable { break }
                start.press(forDuration: 0.1, thenDragTo: end, withVelocity: .slow, thenHoldForDuration: 0.2)
            }
            let row = try require(rows.firstMatch, "provider")
            capture("widget-provider-row")
            row.tap()
            let preview = home.buttons.matching(NSPredicate(
                format: "label == 'ClashNext, ClashNext 连接' AND value == 'Widget, Small'")).firstMatch
            XCTAssertTrue(preview.waitForExistence(timeout: 15), home.debugDescription)
            let install = try require(home.buttons.matching(NSPredicate(format: "label ENDSWITH 'Add Widget'")).firstMatch, "add-widget")
            capture("widget-gallery")
            install.tap()
            XCTAssertTrue(search.waitForNonExistence(timeout: 10))
            try require(home.buttons["Done"].firstMatch, "finish-editing").tap()
        }

        let anchor = try require(home.icons["ClashNext"].firstMatch, "home-icon")
        anchor.press(forDuration: 1.2)
        // iOS 18 can convert the application's icon directly, without relying
        // on the separate suggestions service. Only use a named size action.
        let small = home.descendants(matching: .any).matching(NSPredicate(
            format: "label IN {'Small Widget', 'Small widget', 'Small', 'Convert to Small Widget'}")).firstMatch
        if small.waitForExistence(timeout: 3), small.isHittable {
            capture("widget-sizes")
            small.tap()
            let done = home.buttons["Done"].firstMatch
            if done.waitForExistence(timeout: 5), done.isHittable { done.tap() }
        } else {
            capture("widget-actions")
            try addFromGallery()
        }
        capture("widget-placed")
        let widget = home.descendants(matching: .any).matching(NSPredicate(
            format: "label CONTAINS 'ClashNext 系统隧道' AND (value CONTAINS '未授权' OR value CONTAINS '状态不可用' OR label CONTAINS '未授权' OR label CONTAINS '状态不可用')")).firstMatch
        let status = try require(widget, "installed-status")
        XCTAssertFalse(home.buttons["连接 ClashNext 系统隧道"].exists)
        XCTAssertFalse(home.buttons["取消 ClashNext 系统隧道连接"].exists)
        XCTAssertFalse(home.buttons["断开 ClashNext 系统隧道"].exists)
        capture("widget-installed")
        // Check a cold return, without terminating the freshly installed host
        // while SpringBoard is still discovering its extensions.
        app.terminate()
        XCTAssertTrue(app.wait(for: .notRunning, timeout: 10))
        try require(status, "cold-widget").tap()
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
