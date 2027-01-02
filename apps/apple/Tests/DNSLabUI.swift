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
            let expected = mode + (packets == 0 ? " 自测成功" : " 样例已抓取")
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
            let action = packets == 0 ? "dns-lab-test" : "dns-lab-capture"
            let viewport = app.scrollViews.containing(.button, identifier: action).firstMatch
            if !clear.isHittable || !viewport.frame.contains(clear.frame) { viewport.swipeUp() }
            XCTAssertTrue(clear.isHittable)
            if packets > 0 { XCTAssertTrue(export.isHittable) }
            #endif
            capture(mode)
        }

        #if os(macOS)
        @MainActor func route(_ name: String, down: Bool = false) {
            let rail = app.scrollViews["主导航"].firstMatch
            let page = rail.buttons[name].firstMatch
            XCTAssertTrue(page.waitForExistence(timeout: 5))
            for _ in 0..<4 where !page.isHittable { rail.scroll(byDeltaX: 0, deltaY: down ? -260 : 260) }
            XCTAssertTrue(page.isEnabled && page.isHittable)
            page.click()
        }
        #endif
        let dns = buttons["network-open-dns"].firstMatch
        XCTAssertTrue(dns.waitForExistence(timeout: 10))
        XCTAssertTrue(dns.isEnabled && dns.isHittable)
        XCTAssertFalse(buttons["test-dns"].exists || buttons["capture-sample"].exists || buttons["network-open-routing"].exists)
        press("network-open-dns")
        XCTAssertTrue(buttons["DNS 解析模式，Fake-IP"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertTrue(buttons["DNS 解析模式，Redir-Host"].firstMatch.exists)
        press("network-settings-close")
        XCTAssertTrue(buttons["network-settings-close"].firstMatch.waitForNonExistence(timeout: 5))
        #if os(macOS)
        route("网络增强")
        #else
        press("增强")
        press("网络增强")
        #endif
        XCTAssertTrue(readings["network-block-unavailable"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(buttons["network-arm"].exists || buttons["session-probes-start"].exists)
        XCTAssertFalse(buttons["network-open-routing"].exists || buttons["test-dns"].exists || buttons["capture-sample"].exists)
        for id in ["takeover", "overrides", "dns"] {
            XCTAssertTrue(buttons["network-open-" + id].firstMatch.isEnabled)
        }
        press("network-open-dns")
        XCTAssertTrue(buttons["DNS 解析模式，Fake-IP"].firstMatch.waitForExistence(timeout: 5))
        press("network-settings-close")
        XCTAssertTrue(buttons["network-settings-close"].firstMatch.waitForNonExistence(timeout: 5))
        print("CN_APPLE_NETWORK_OFFLINE_EDITORS_NO_AUTHORITY_OK")
        #if os(macOS)
        route("设置", down: true)
        #else
        press("首页")
        press("home-settings")
        #endif
        for id in ["routing", "takeover", "overrides"] {
            let control = buttons["network-open-" + id].firstMatch
            XCTAssertTrue(control.waitForExistence(timeout: 5) && control.isEnabled, id)
        }
        capture("groups")
        for (id, control) in [("routing", "settings-route-direct"), ("takeover", "takeover-tun"),
                              ("overrides", "runtime-overrides")] {
            press("network-open-" + id)
            XCTAssertTrue(buttons[control].firstMatch.waitForExistence(timeout: 5), control)
            press("network-settings-close")
            XCTAssertTrue(buttons["network-settings-close"].firstMatch.waitForNonExistence(timeout: 5))
        }
        #if os(macOS)
        route("测试")
        #else
        press("工具")
        XCTAssertTrue(buttons["phone-tool-测试"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertTrue(buttons["phone-tool-测试"].firstMatch.isSelected)
        #endif
        let entry = buttons["test-dns"].firstMatch
        XCTAssertTrue(entry.waitForExistence(timeout: 10))
        XCTAssertTrue(entry.isEnabled && entry.isHittable)
        for id in ["test-speed", "test-trace", "test-policies", "test-path"] { XCTAssertTrue(buttons[id].firstMatch.isEnabled) }
        XCTAssertFalse(buttons["capture-sample"].exists || buttons["tun-capture-start"].exists)
        press("measure-open")
        XCTAssertTrue(readings["measure-unavailable"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(buttons["measure-review"].exists || buttons["measure-confirm"].exists || buttons["measure-copy"].exists)
        capture("measure-offline")
        press("measure-close")
        XCTAssertTrue(buttons["measure-close"].firstMatch.waitForNonExistence(timeout: 5))
        print("CN_APPLE_MEASURE_UI_OFFLINE_REFUSED_OK")
        press("test-trace")
        XCTAssertTrue(buttons["run-trace-button"].firstMatch.waitForExistence(timeout: 5))
        #if os(macOS)
        route("测试")
        #else
        press("phone-tool-测试")
        #endif
        press("test-dns")
        XCTAssertTrue(buttons["dns-lab-redir-host"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(status.exists || export.exists || buttons["dns-lab-confirm"].exists || buttons["dns-lab-capture"].exists)
        press("dns-lab-test")
        try check("Redir-Host", address: "203.0.113.7", packets: 0)
        press("dns-lab-fake-ip")
        XCTAssertTrue(status.waitForNonExistence(timeout: 5))
        press("dns-lab-close")
        XCTAssertTrue(buttons["dns-lab-close"].firstMatch.waitForNonExistence(timeout: 5))
        XCTAssertTrue(entry.isHittable)
        #if os(macOS)
        route("抓包", down: true)
        #else
        press("phone-tool-抓包")
        #endif
        let unavailable = readings["tun-capture-unavailable"].firstMatch
        XCTAssertTrue(unavailable.waitForExistence(timeout: 5))
        XCTAssertFalse(entry.exists || buttons["tun-capture-start"].exists || buttons["tun-capture-export"].exists)
        press("tun-capture-refresh")
        XCTAssertTrue(unavailable.exists)
        XCTAssertFalse(buttons["tun-capture-confirm"].exists || buttons["tun-capture-stop"].exists)
        press("capture-sample")
        XCTAssertTrue(buttons["dns-lab-capture"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(buttons["dns-lab-test"].exists || buttons["dns-lab-confirm"].exists)
        press("dns-lab-fake-ip")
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
        XCTAssertTrue(buttons["capture-sample"].firstMatch.isHittable)
        XCTAssertFalse(app.staticTexts["local-runtime-active-badge"].exists)
        print("CN_APPLE_INDEPENDENT_TEST_CAPTURE_NO_TUN_REFUSED_SAMPLE_OK")
    }

    // Only arm and disarm a real local listener. Never grant outbound access
    // to the teaching profile. Both positive probe paths use loopback in the host tests.
    @MainActor
    func exerciseNetworkEnhancement() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-client.takeover", "localPort", "--temporary-subscriptions-test", "--load-sample", "--start-local-runtime"]
        app.launch()
        defer { app.terminate() }
        XCTAssertTrue(app.staticTexts["local-runtime-active-badge"].firstMatch.waitForExistence(timeout: 10))

        @MainActor func press(_ id: String) {
            #if os(macOS)
            // App-wide queries can return the Touch Bar's duplicate Cancel
            // button. Only the visible window or its sheet receives clicks.
            let button = app.windows.buttons[id].firstMatch
            #else
            let button = app.buttons[id].firstMatch
            #endif
            XCTAssertTrue(button.waitForExistence(timeout: 5), id)
            XCTAssertTrue(button.isEnabled, id)
            #if os(macOS)
            if id == "测试" && !button.isHittable {
                app.scrollViews["主导航"].firstMatch.scroll(byDeltaX: 0, deltaY: -260)
            }
            XCTAssertTrue(button.isHittable, id)
            button.click()
            #else
            if !button.isHittable { app.swipeUp() }
            XCTAssertTrue(button.isHittable, id)
            button.tap()
            #endif
        }
        @MainActor func reading(_ id: String, _ expected: String) {
            let text = app.staticTexts[id].firstMatch
            #if os(macOS)
            let predicate = NSPredicate(format: "exists == true AND value == %@", expected)
            #else
            let predicate = NSPredicate(format: "exists == true AND label == %@", expected)
            #endif
            let observed = XCTNSPredicateExpectation(predicate: predicate, object: text)
            XCTAssertEqual(XCTWaiter.wait(for: [observed], timeout: 5), .completed, id)
        }
        #if os(iOS)
        press("增强")
        #endif
        press("网络增强")
        reading("network-takeover-state", "当前接管：仅本地端口")
        reading("dns-live-state", "当前 DNS：Fake-IP")
        reading("network-block-state", "内核故障阻断：未开启")
        press("network-arm")
        XCTAssertTrue(app.buttons["开启故障阻断"].firstMatch.waitForExistence(timeout: 5))
        press("取消")
        XCTAssertTrue(app.buttons["开启故障阻断"].firstMatch.waitForNonExistence(timeout: 5))
        reading("network-block-state", "内核故障阻断：未开启")
        press("network-arm")
        press("开启故障阻断")
        reading("network-block-state", "内核故障阻断：已开启，尚未阻断")
        XCTAssertFalse(app.buttons["network-reset"].exists)
        press("network-disarm")
        press("关闭故障阻断")
        reading("network-block-state", "内核故障阻断：未开启")
        #if os(macOS)
        press("测试")
        #else
        press("工具")
        #endif
        XCTAssertTrue(app.buttons["test-dns"].firstMatch.waitForExistence(timeout: 5))
        press("measure-open")
        reading("measure-phase", "未测")
        let review = app.buttons["measure-review"].firstMatch
        XCTAssertTrue(review.waitForExistence(timeout: 5))
        XCTAssertFalse(review.isEnabled)
        XCTAssertFalse(app.buttons["measure-stop"].exists || app.buttons["measure-confirm"].exists)
        press("measure-close")
        XCTAssertTrue(app.buttons["measure-close"].firstMatch.waitForNonExistence(timeout: 5))
        print("CN_APPLE_MEASURE_UI_LOCAL_NO_AUTO_START_OK")
        reading("session-probes-state", "仅本地端口 / 本次未授权")
        press("session-probes-start")
        XCTAssertTrue(app.buttons["仅本次开启"].firstMatch.waitForExistence(timeout: 5))
        press("取消")
        XCTAssertTrue(app.buttons["仅本次开启"].firstMatch.waitForNonExistence(timeout: 5))
        XCTAssertFalse(app.buttons["session-probes-stop"].exists)
        print("CN_APPLE_NETWORK_UI_DNS_ARM_CANCEL_DISARM_PROBE_CANCEL_OK")
    }
}
