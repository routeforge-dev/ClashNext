import XCTest

// Both host UI bundles exercise the same visible controls without loading a
// profile or connecting a listener. Never open the live DNS query or a VPN.
extension XCTestCase {
    @MainActor
    func exerciseDNSLab(in app: XCUIApplication, capture: (String) -> Void) throws {
        let buttons = app.buttons
        let readings = app.descendants(matching: .any)
        let status = readings["dns-lab-status"].firstMatch
        let export = buttons["dns-lab-export"].firstMatch
        let clear = buttons["dns-lab-clear"].firstMatch

        @MainActor func press(_ id: String) {
            let button = buttons[id].firstMatch
            XCTAssertTrue(button.waitForExistence(timeout: 5), id)
            XCTAssertTrue(button.isEnabled, id)
            #if os(macOS)
            XCTAssertTrue(button.isHittable, id)
            button.click()
            #else
            XCTAssertGreaterThanOrEqual(button.frame.height, 44 - 1e-9, id)
            button.tap()
            #endif
        }

        @MainActor func reading(_ id: String) throws -> String {
            let text = readings["dns-lab-" + id].firstMatch
            #if os(macOS)
            // macOS AXStaticText publishes the spoken label as AXValue.
            return try XCTUnwrap(text.value as? String)
            #else
            return text.label
            #endif
        }

        @MainActor func check(_ mode: String, address: String, packets: Int) throws {
            XCTAssertTrue(status.waitForExistence(timeout: 5))
            let expected = mode + " 自测成功"
            XCTAssertTrue(status.label == expected || status.value as? String == expected)
            XCTAssertEqual(try reading("address"), "应答地址，" + address)
            XCTAssertEqual(try reading("packets"), "抓包数量，\(packets) 包")
            let elapsed = try reading("elapsed")
            let prefix = "自测耗时，"
            XCTAssertTrue(elapsed.hasPrefix(prefix) && elapsed.hasSuffix(" µs"))
            XCTAssertNotNil(UInt64(elapsed.dropFirst(prefix.count).dropLast(3)))
            XCTAssertEqual(export.exists, packets > 0)
            XCTAssertFalse(buttons["dns-lab-export-confirm"].exists)
            #if os(iOS)
            let viewport = app.scrollViews.containing(.button, identifier: "dns-lab-test").firstMatch
            if !clear.isHittable || !viewport.frame.contains(clear.frame) { viewport.swipeUp() }
            XCTAssertTrue(clear.isHittable)
            if packets > 0 { XCTAssertTrue(export.isHittable) }
            #endif
            capture(mode)
        }

        let entry = buttons["dns-open-lab"].firstMatch
        XCTAssertTrue(entry.waitForExistence(timeout: 10))
        XCTAssertTrue(entry.isEnabled && entry.isHittable)
        for id in ["routing", "takeover", "dns", "overrides"] {
            let control = buttons["dns-open-" + id].firstMatch
            XCTAssertTrue(control.exists && control.isEnabled, id)
        }
        capture("groups")
        for (id, control) in [("routing", "settings-route-direct"), ("takeover", "takeover-tun"),
                              ("dns", "DNS 解析模式，Fake-IP"), ("overrides", "runtime-overrides")] {
            press("dns-open-" + id)
            XCTAssertTrue(buttons[control].firstMatch.waitForExistence(timeout: 5), control)
            if id == "dns" { XCTAssertTrue(buttons["DNS 解析模式，Redir-Host"].firstMatch.exists) }
            press("dns-settings-close")
            XCTAssertTrue(buttons["dns-settings-close"].firstMatch.waitForNonExistence(timeout: 5))
        }
        press("dns-open-lab")
        XCTAssertTrue(buttons["dns-lab-redir-host"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(status.exists || export.exists || buttons["dns-lab-confirm"].exists)
        press("dns-lab-test")
        try check("Redir-Host", address: "203.0.113.7", packets: 0)
        press("dns-lab-fake-ip")
        XCTAssertTrue(status.waitForNonExistence(timeout: 5))
        press("dns-lab-capture")
        XCTAssertTrue(buttons["dns-lab-confirm"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(status.exists || export.exists)
        capture("consent")
        press("dns-lab-cancel")
        XCTAssertFalse(buttons["dns-lab-confirm"].exists || status.exists || export.exists)
        press("dns-lab-capture")
        press("dns-lab-confirm")
        try check("Fake-IP", address: "198.18.0.1", packets: 2)
        press("dns-lab-clear")
        XCTAssertTrue(status.waitForNonExistence(timeout: 5))
        XCTAssertFalse(export.exists || clear.exists || readings["dns-lab-address"].firstMatch.exists)
        press("dns-lab-close")
        XCTAssertTrue(buttons["dns-lab-close"].firstMatch.waitForNonExistence(timeout: 5))
        XCTAssertTrue(entry.isHittable)
        XCTAssertFalse(app.staticTexts["local-runtime-active-badge"].exists)
    }
}
