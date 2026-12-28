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
    func testUnconfiguredControlCannotStartTunnel() throws {
        #if targetEnvironment(simulator)
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        app.launch()
        let state = app.staticTexts["connection-state"].firstMatch
        XCTAssertTrue(state.waitForExistence(timeout: 15))
        XCTAssertEqual(state.label, "未连接")
        let start = app.coordinate(withNormalizedOffset: CGVector(dx: 0.91, dy: 0.002))
        let end = app.coordinate(withNormalizedOffset: CGVector(dx: 0.91, dy: 0.72))
        start.press(forDuration: 0.08, thenDragTo: end)
        @MainActor func require(_ item: XCUIElement, _ step: String) throws -> XCUIElement {
            guard item.waitForExistence(timeout: 10), item.wait(for: \.isHittable, toEqual: true, timeout: 5) else {
                capture("missing-control-" + step)
                let labels = springboard.descendants(matching: .any).allElementsBoundByIndex.map(\.label)
                    .filter { $0.contains("Control") || $0.contains("ClashNext") || $0.contains("授权") }
                XCTFail("Missing Control Center action: \(step); matching labels: \(labels)")
                throw NSError(domain: "ControlEntryTests", code: 1)
            }
            return item
        }
        let edit = springboard.buttons.matching(NSPredicate(format: "label IN {'Add Controls', 'Edit Controls', 'Add'}")).firstMatch
        try require(edit, "edit").tap()
        let add = springboard.descendants(matching: .any).matching(NSPredicate(format: "label ENDSWITH[c] 'Add a Control'")).firstMatch
        try require(add, "add").tap()
        let search = try require(springboard.searchFields.firstMatch, "search")
        search.tap()
        search.typeText("ClashNext")
        let result = springboard.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS[c] 'ClashNext'")).firstMatch
        try require(result, "provider").tap()
        XCTAssertTrue(search.waitForNonExistence(timeout: 10))
        if add.exists && add.isHittable { try require(edit, "finish").tap() }
        let denied = springboard.descendants(matching: .any).matching(NSPredicate(format:
            "(label CONTAINS[c] 'ClashNext' AND (value CONTAINS '未授权' OR label CONTAINS '未授权'))")).firstMatch
        let control = try require(denied, "not-authorized")
        capture("control-installed")
        control.tap()
        let message = springboard.descendants(matching: .any).matching(NSPredicate(format:
            "label CONTAINS '尚未安装或授权' OR label CONTAINS '请打开 ClashNext'")).firstMatch
        _ = try require(message, "feedback")
        capture("control-denied")
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.buttons["home-import-profile"].firstMatch.waitForExistence(timeout: 15))
        XCTAssertEqual(state.label, "未连接")
        XCTAssertFalse(app.staticTexts["local-runtime-active-badge"].exists)
        capture("control-returned")
        #else
        throw XCTSkip("Control Center edits are confined to the disposable CI simulator")
        #endif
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
        // Long-press the app itself. The iOS 18 size action belongs to that
        // icon and doesn't depend on the suggestions gallery loading.
        let anchor = try require(home.icons["ClashNext"].firstMatch, "home-icon")
        anchor.press(forDuration: 1.2)
        let small = try require(home.buttons.matching(NSPredicate(format: "label ==[c] 'Small widget'")).firstMatch, "small-widget")
        capture("widget-sizes")
        small.tap()
        let done = home.buttons["Done"].firstMatch
        if done.waitForExistence(timeout: 5), done.isHittable { done.tap() }
        let widget = home.descendants(matching: .any).matching(NSPredicate(
            format: "label == 'ClashNext 系统隧道' AND value == '未授权'")).firstMatch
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
