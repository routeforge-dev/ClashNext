import AppKit
import XCTest

final class MacMenuTests: XCTestCase {
    @MainActor
    private func requireText(_ text: String, in element: XCUIElement) {
        // On macOS AXStaticText publishes even a custom spoken label as AXValue.
        let matches = NSPredicate(format: "exists == true AND value == %@", text)
        let readback = XCTNSPredicateExpectation(predicate: matches, object: element)
        XCTAssertEqual(XCTWaiter.wait(for: [readback], timeout: 10), .completed, "\(text): \(element.debugDescription)")
    }

    @MainActor
    private func listener(_ badge: XCUIElement) throws -> String {
        let endpoint = try XCTUnwrap(badge.value as? String, badge.debugDescription)
        let prefix = "LISTENING 127.0.0.1:"
        XCTAssertTrue(endpoint.hasPrefix(prefix))
        let port = try XCTUnwrap(UInt16(endpoint.dropFirst(prefix.count)))
        XCTAssertGreaterThan(port, 0)
        return endpoint
    }

    @MainActor
    func testStatusItemRoutingAndRelaunch() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        for (theme, appearance) in [("light", "浅色"), ("dark", "深色")] {
            app.launchArguments = ["-client.appearance", appearance, "-client.takeover", "localPort",
                                   "--load-sample", "--start-local-runtime"]
            app.launch()
            defer { app.terminate() }
            let listening = app.staticTexts["local-runtime-active-badge"].firstMatch
            XCTAssertTrue(listening.waitForExistence(timeout: 20))
            let endpoint = try listener(listening)
            let active = app.staticTexts["active-mode-readout"].firstMatch
            requireText("当前模式 / 规则", in: active)
            let saved = app.staticTexts["saved-mode-readout"].firstMatch
            requireText("已保存 / 跟随订阅", in: saved)

            let item = app.statusItems["clashnext-status-item"].firstMatch
            XCTAssertTrue(item.waitForExistence(timeout: 10), app.debugDescription)
            XCTAssertTrue(item.isHittable)
            item.click()
            let panel = app.descendants(matching: .any)["route-status-menu"].firstMatch
            XCTAssertTrue(panel.waitForExistence(timeout: 10), app.debugDescription)
            let mode = panel.staticTexts["menu-active-mode"].firstMatch
            requireText("当前模式 / 规则", in: mode)
            let shot = panel.screenshot()
            let attachment = XCTAttachment(screenshot: shot)
            attachment.name = "menu-" + theme
            attachment.lifetime = .keepAlways
            add(attachment)
            // The popover has its own presentation. Do not infer the panel's
            // appearance from the launch argument or the main window.
            let pixels = try XCTUnwrap(NSBitmapImageRep(data: shot.pngRepresentation))
            // Sample the clear right gutter, outside the readings, divider and scrollbar.
            let x = pixels.pixelsWide * 9 / 10
            let y = pixels.pixelsHigh / 2
            let background = try XCTUnwrap(pixels.colorAt(x: x, y: y)?.usingColorSpace(.sRGB))
            if theme == "light" { XCTAssertGreaterThan(background.redComponent, 0.85) }
            else { XCTAssertLessThan(background.redComponent, 0.20) }

            // Only the foreground menu may receive the action; the dock also has mode buttons.
            let direct = panel.buttons["mode-direct"].firstMatch
            XCTAssertTrue(direct.waitForExistence(timeout: 5))
            if !direct.isHittable { panel.scroll(byDeltaX: 0, deltaY: -200) }
            XCTAssertTrue(direct.isHittable)
            direct.click()
            requireText("当前模式 / 直连", in: mode)
            requireText("已保存 / 跟随订阅", in: panel.staticTexts["saved-mode-readout"].firstMatch)
            item.click()
            XCTAssertTrue(panel.waitForNonExistence(timeout: 10))
            requireText("当前模式 / 直连", in: active)
            requireText("已保存 / 跟随订阅", in: saved)
            XCTAssertEqual(try listener(listening), endpoint)
        }
    }
}
