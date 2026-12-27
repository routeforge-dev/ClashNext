import XCTest

final class MacMenuTests: XCTestCase {
    @MainActor
    private func requireText(_ text: String, in element: XCUIElement, visible: String? = nil) {
        // AXStaticText exposes the visible value separately from its spoken label.
        let matches = NSPredicate(format: "exists == true AND (label == %@ OR value == %@)", text, visible ?? text)
        let readback = XCTNSPredicateExpectation(predicate: matches, object: element)
        XCTAssertEqual(XCTWaiter.wait(for: [readback], timeout: 10), .completed, "\(text): \(element.debugDescription)")
    }

    @MainActor
    private func listener(_ badge: XCUIElement) throws -> String {
        let endpoint = try XCTUnwrap([badge.value as? String, badge.label].compactMap { $0 }
            .map { $0.replacingOccurrences(of: "LISTENING ", with: "") }
            .first { $0.hasPrefix("127.0.0.1:") }, badge.debugDescription)
        let port = try XCTUnwrap(UInt16(endpoint.dropFirst("127.0.0.1:".count)))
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
            requireText("当前模式 / 规则", in: active, visible: "MODE: RULE")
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
            requireText("当前模式 / 直连", in: active, visible: "MODE: DIRECT")
            requireText("已保存 / 跟随订阅", in: saved)
            XCTAssertEqual(try listener(listening), endpoint)
        }
    }
}
