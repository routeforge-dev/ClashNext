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
                XCTFail("Missing Control Center action: \(step); \(item.debugDescription)")
                throw NSError(domain: "ControlEntryTests", code: 1)
            }
            return item
        }
        let edit = springboard.buttons.matching(NSPredicate(format: "label IN {'Add Controls', 'Edit Controls', 'Add'}")).firstMatch
        try require(edit, "edit").tap()
        let add = springboard.descendants(matching: .any).matching(NSPredicate(format: "label ENDSWITH[c] 'Add a Control'")).firstMatch
        try require(add, "add").tap()
        let search = try require(springboard.searchFields.firstMatch, "search")
        capture("control-gallery")
        // Search Controls can be visible twice without accepting keyboard input.
        // Only the gallery button for this precise kind is an installation target.
        let kind = "zone.routeforge.clashnext.control"
        let result = springboard.buttons[kind].firstMatch
        let startSwipe = springboard.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.82))
        let endSwipe = springboard.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.35))
        for _ in 0..<18 {
            if result.exists && result.isHittable { break }
            startSwipe.press(forDuration: 0.06, thenDragTo: endSwipe, withVelocity: .slow, thenHoldForDuration: 0.2)
        }
        _ = try require(result, "provider")
        capture("control-provider")
        result.tap()
        guard search.waitForNonExistence(timeout: 10) else {
            capture("missing-control-dismissal")
            return XCTFail("Tapping the provider did not close the control gallery")
        }
        let controls = springboard.descendants(matching: .any).matching(NSPredicate(format:
            "identifier CONTAINS %@ OR label BEGINSWITH 'ClashNext 连接' OR label == 'ClashNext' OR label CONTAINS '未授权'", kind))
        @MainActor func describeControls(_ step: String) {
            for item in controls.allElementsBoundByIndex {
                print("Control \(step): \(item.elementType.rawValue) \(item.identifier) \(item.label) \(item.value as? String ?? "") \(item.frame) hittable=\(item.isHittable)")
            }
        }
        capture("control-editing")
        describeControls("editing")
        if add.exists && add.isHittable {
            // The 1×1 size is icon-only. Drag the resize grip of the newly
            // installed control, not its removal badge or the tile underneath.
            if let tile = controls.allElementsBoundByIndex.first(where: {
                $0.isHittable && $0.frame.width >= 48 && $0.frame.width < 100 && $0.frame.height >= 48
            }) {
                let grip = tile.coordinate(withNormalizedOffset: CGVector(dx: 0.88, dy: 0.88))
                grip.press(forDuration: 0.2, thenDragTo: grip.withOffset(CGVector(dx: tile.frame.width * 1.2, dy: 0)))
                capture("control-expanded")
            }
            springboard.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.105)).tap()
            XCTAssertTrue(add.waitForNonExistence(timeout: 5))
        }
        describeControls("installed")
        let denied = controls.matching(NSPredicate(format: "value CONTAINS '未授权' OR label CONTAINS '未授权'")).firstMatch
        let statusShown = denied.waitForExistence(timeout: 10)
        guard let control = controls.allElementsBoundByIndex.first(where: {
            $0.isHittable && $0.elementType != .icon && $0.frame.width >= 44 && $0.frame.height >= 44
        }) else {
            capture("missing-control-installed")
            return XCTFail("No tappable installed control")
        }
        capture("control-installed")
        control.tap()
        let message = springboard.descendants(matching: .any).matching(NSPredicate(format:
            "label CONTAINS '尚未安装或授权' OR label CONTAINS '请打开 ClashNext' OR value CONTAINS '尚未安装或授权'")).firstMatch
        let explained = message.waitForExistence(timeout: 10)
        capture(explained ? "control-denied" : "missing-control-feedback")
        describeControls("after-tap")
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.buttons["home-import-profile"].firstMatch.waitForExistence(timeout: 15))
        XCTAssertEqual(state.label, "未连接")
        XCTAssertFalse(app.staticTexts["local-runtime-active-badge"].exists)
        capture("control-returned")
        XCTAssertTrue(statusShown, "The installed control did not expose the unconfigured state")
        XCTAssertTrue(explained, "The system did not explain why the connection was refused")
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
