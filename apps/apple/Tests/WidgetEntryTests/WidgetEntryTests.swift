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
        let add = NSPredicate(format: "label BEGINSWITH 'Add Widget'")
        try require(home.descendants(matching: .any).matching(add).firstMatch, "add-widget-menu").tap()
        // Tapping the search field opens a separate sheet. A positional query
        // then resolves to the offscreen App Library field instead of the sheet.
        let search = home.searchFields["Search Widgets"].firstMatch
        try require(search, "search-widgets").tap()
        try require(search, "widget-search-sheet").typeText("ClashNext")
        let results = home.descendants(matching: .any).matching(NSPredicate(
            format: "(label == 'ClashNext' OR label BEGINSWITH 'ClashNext,') AND elementType != %d AND elementType != %d",
            XCUIElement.ElementType.icon.rawValue, XCUIElement.ElementType.searchField.rawValue))
        try require(results.firstMatch, "clashnext-result").tap()
        let install = try require(home.buttons.matching(add).firstMatch, "add-widget")
        capture("widget-gallery")
        install.tap()
        try require(home.buttons["Done"].firstMatch, "finish-editing").tap()
        let widget = home.descendants(matching: .any).matching(NSPredicate(
            format: "label CONTAINS 'ClashNext 系统隧道' AND (value CONTAINS '未授权' OR value CONTAINS '状态不可用' OR label CONTAINS '未授权' OR label CONTAINS '状态不可用')")).firstMatch
        let status = try require(widget, "installed-status")
        XCTAssertFalse(home.buttons["连接 ClashNext 系统隧道"].exists)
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
