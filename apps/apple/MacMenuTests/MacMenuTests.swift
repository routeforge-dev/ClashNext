import XCTest

final class MacMenuTests: XCTestCase {
    @MainActor
    private func requireText(_ text: String, in element: XCUIElement) {
        // Native macOS static text can expose its content as AXValue or AXDescription.
        let matches = NSPredicate(format: "exists == true AND (label == %@ OR value == %@)", text, text)
        let readback = XCTNSPredicateExpectation(predicate: matches, object: element)
        XCTAssertEqual(XCTWaiter.wait(for: [readback], timeout: 10), .completed, text)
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
            let endpoint = listening.label
            XCTAssertTrue(endpoint.hasPrefix("LISTENING 127.0.0.1:"))
            let active = app.staticTexts["active-mode-readout"].firstMatch
            requireText("当前模式 / 规则", in: active)
            let saved = app.staticTexts["saved-mode-readout"].firstMatch
            requireText("已保存 / 跟随订阅", in: saved)

            // The second AXMenuBar belongs to our status items, not the app's File/Edit menu.
            let status = app.statusItems.firstMatch
            let item = status.exists ? status : app.menuBars.element(boundBy: 1).menuBarItems.firstMatch
            XCTAssertTrue(item.waitForExistence(timeout: 10), app.debugDescription)
            XCTAssertTrue(item.isHittable)
            item.click()
            let panel = app.descendants(matching: .any)["route-status-menu"].firstMatch
            XCTAssertTrue(panel.waitForExistence(timeout: 10), app.debugDescription)
            let mode = panel.staticTexts["menu-active-mode"].firstMatch
            requireText("当前模式 / 规则", in: mode)
            let attachment = XCTAttachment(screenshot: panel.screenshot())
            attachment.name = "menu-" + theme
            attachment.lifetime = .keepAlways
            add(attachment)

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
            XCTAssertEqual(listening.label, endpoint)
        }
    }
}
