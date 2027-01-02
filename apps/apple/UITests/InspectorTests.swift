import UIKit
import XCTest

final class InspectorTests: XCTestCase {
    // Subtracting fractional screen coordinates can yield 43.99999999999997 for 44 pt.
    // Allow only floating-point noise, not a rounded point or a missing pixel.
    private let minimumTouchExtent: CGFloat = 44 - 1e-9

    @MainActor
    private func capture(_ name: String, app: XCUIApplication) {
        // XCUIApplication crops in portrait backing coordinates after an iPad rotation.
        // Keep the full device capture, including the native document picker.
        let landscape = XCUIDevice.shared.orientation.isLandscape
        let shot = landscape ? XCUIScreen.main.screenshot() : app.screenshot()
        let attachment = XCTAttachment(screenshot: shot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
        guard landscape else { return }
        guard let pixels = shot.image.cgImage,
              let sample = CGContext(data: nil, width: 16, height: 16, bitsPerComponent: 8, bytesPerRow: 16,
                                     space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue),
              let data = sample.data else { return XCTFail("Missing landscape pixels in \(name)") }
        // The backing image may carry rotation in EXIF. A cropped screenshot still
        // has the right dimensions, but an entire edge is filled with black.
        let ratio = CGFloat(max(pixels.width, pixels.height)) / CGFloat(min(pixels.width, pixels.height))
        XCTAssertEqual(ratio, app.frame.width / app.frame.height, accuracy: 0.01, name)
        sample.interpolationQuality = .high
        sample.draw(pixels, in: CGRect(x: 0, y: 0, width: 16, height: 16))
        let gray = data.assumingMemoryBound(to: UInt8.self)
        for (start, stride) in [(1, 16), (14, 16), (16, 1), (224, 1)] {
            XCTAssertTrue((1...14).contains { gray[start + $0 * stride] > 8 }, "Blank edge in \(name)")
        }
        print("Landscape capture: \(name), \(pixels.width) × \(pixels.height), four edges checked")
    }

    @MainActor
    private func assertWordmark(_ title: String, in app: XCUIApplication) {
        let headings = app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", title))
        let heading = headings.firstMatch
        XCTAssertTrue(heading.waitForExistence(timeout: 10))
        XCTAssertEqual(headings.count, 1)
        let frame = heading.frame
        XCTAssertGreaterThan(frame.height, 0)
        XCTAssertEqual(frame.width, frame.height * (title == "便携终端" ? 1 : 1.5), accuracy: 2)
        XCTAssertTrue(app.frame.contains(frame))
        guard title == "便携终端" else { return }
        guard let image = heading.screenshot().image.cgImage else { return XCTFail("Missing portable title pixels") }
        // Narrow clearances inside the lower row must stay open after rasterization.
        // Compare to the same cell's paper so this works in both appearances.
        let em = CGFloat(image.width) / 2
        guard let space = CGColorSpace(name: CGColorSpace.sRGB),
              let sample = CGContext(data: nil, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4,
                                     space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
            return XCTFail("No sRGB context for the title")
        }
        func red(_ x: CGFloat, _ y: CGFloat) -> Int {
            let area = CGRect(x: floor(x * em), y: floor((1 + y) * em), width: 1, height: 1)
            guard let pixel = image.cropping(to: area), let data = sample.data else { XCTFail("Clipped heading"); return -1 }
            sample.draw(pixel, in: CGRect(x: 0, y: 0, width: 1, height: 1))
            return Int(data.load(as: UInt8.self))
        }
        let paper = red(0.01, 0.01)
        for offset in 0...10 {
            let delta = CGFloat(offset) * 0.01
            XCTAssertLessThan(abs(red(0.375, 0.27 + delta) - paper), 50, "终: radicals touch")
            XCTAssertLessThan(abs(red(1.77, 0.82 + delta) - paper), 50, "端: hook touches stem")
        }
        let stem = (538...568).map { abs(red(1 + CGFloat($0) / 1000, 0.72) - paper) }.max() ?? 0
        XCTAssertGreaterThan(stem, 100, "Missing 端 stem")
    }

    @MainActor
    private func tapMakingVisible(_ element: XCUIElement, in app: XCUIApplication) {
        if !element.isHittable {
            app.swipeUp()
        }
        if !element.isHittable {
            app.swipeDown()
        }
        XCTAssertTrue(element.waitForExistence(timeout: 10))
        element.tap()
    }

    @MainActor
    private func selectTab(_ title: String, in app: XCUIApplication) throws {
        // Regular-width iPad tabs can be exposed outside XCUIElementTypeTabBar.
        let matches = app.buttons.matching(identifier: title)
        let deadline = Date().addingTimeInterval(15)
        repeat {
            if let tab = matches.allElementsBoundByIndex.first(where: { element in
                let frame = element.frame
                return frame.minX.isFinite && frame.minY.isFinite && frame.maxX.isFinite && frame.maxY.isFinite
                    && frame.width > 0 && frame.height > 0 && app.frame.contains(frame)
                    && element.isEnabled && element.isHittable
            }) {
                if app.frame.width < 900 {
                    XCTAssertGreaterThanOrEqual(min(tab.frame.width, tab.frame.height), minimumTouchExtent)
                }
                tab.tap()
                let selected = XCTNSPredicateExpectation(
                    predicate: NSPredicate(format: "exists == true AND selected == true"),
                    object: matches.firstMatch)
                guard XCTWaiter.wait(for: [selected], timeout: 10) == .completed else {
                    capture("Tab-selection-failed-\(title)", app: app)
                    XCTFail("Tab did not become selected after one tap: \(title)")
                    throw NSError(domain: "UnconfirmedTabSelection", code: 1)
                }
                return
            }
            RunLoop.current.run(until: Date().addingTimeInterval(0.25))
        } while Date() < deadline
        capture("Tab-unavailable-\(title)", app: app)
        XCTFail("Missing or disabled tab \(title)")
        throw NSError(domain: "UnavailableTab", code: 1)
    }

    @MainActor
    func testNetworkEnhancementReadsAndControlsTheCurrentConnection() {
        XCUIDevice.shared.orientation = .portrait
        exerciseNetworkEnhancement()
    }

    @MainActor
    func testIsolatedDNSModesConsentAndClearWithoutProfile() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["-client.takeover", "localPort", "--temporary-subscriptions-test"]
        app.launch()
        defer { app.terminate() }
        XCTAssertTrue(app.buttons["home-import-profile"].firstMatch.waitForExistence(timeout: 15))
        XCTAssertFalse(app.buttons["toggle-local-runtime"].firstMatch.isEnabled)
        try selectTab("策略", in: app)
        try tapEnabled("policy-DNS", in: app)
        try exerciseDNSLab(in: app) { name in capture("DNS-lab-" + name, app: app) }
        try selectTab("首页", in: app)
        XCTAssertTrue(app.buttons["home-import-profile"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["toggle-local-runtime"].firstMatch.isEnabled)
        print("CN_IOS_DNS_LAB_OFFLINE_GROUPS_REDIR_FAKE_CAPTURE_CLEAR_OK")
    }

    @MainActor
    func testRequestCaptureRequiresExplicitConfirmationAndClearsFilters() throws {
        let initialOrientation = XCUIDevice.shared.orientation
        XCUIDevice.shared.orientation = .portrait
        defer { if initialOrientation != .unknown { XCUIDevice.shared.orientation = initialOrientation } }
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample", "--start-local-runtime"]
        app.launch()
        try selectTab("请求", in: app)
        let start = app.buttons["request-capture-start"].firstMatch
        let stop = app.buttons["request-capture-stop"].firstMatch
        XCTAssertTrue(start.waitForExistence(timeout: 10))
        start.tap()
        let cancel = app.alerts.buttons["取消"].firstMatch
        XCTAssertTrue(cancel.waitForExistence(timeout: 5))
        cancel.tap()
        XCTAssertFalse(stop.exists)
        start.tap()
        let enable = app.alerts.buttons["仅本次开启"].firstMatch
        XCTAssertTrue(enable.waitForExistence(timeout: 5))
        enable.tap()
        XCTAssertTrue(stop.waitForExistence(timeout: 10))
        let outcome = app.buttons["request-filter-未观测"].firstMatch
        let https = app.buttons["request-filter-HTTPS"].firstMatch
        XCTAssertTrue(outcome.waitForExistence(timeout: 5))
        https.tap()
        outcome.tap()
        XCTAssertTrue(outcome.isSelected)
        XCTAssertTrue(https.isSelected)
        stop.tap()
        XCTAssertTrue(start.waitForExistence(timeout: 10))
        XCTAssertFalse(outcome.exists)
        start.tap()
        XCTAssertTrue(enable.waitForExistence(timeout: 5))
        enable.tap()
        XCTAssertTrue(outcome.waitForExistence(timeout: 10))
        XCTAssertTrue(app.buttons["request-filter-全部状态"].firstMatch.isSelected)
        XCTAssertTrue(app.buttons["request-filter-全部协议"].firstMatch.isSelected)
        stop.tap()
        XCTAssertTrue(start.waitForExistence(timeout: 10))
    }

    @MainActor
    func testEmptyHomeRequiresExplicitProfileBeforeConnectingInBothAppearances() throws {
        let original = XCUIDevice.shared.orientation
        XCUIDevice.shared.orientation = .portrait
        defer { if original != .unknown { XCUIDevice.shared.orientation = original } }
        let app = XCUIApplication()
        for (name, appearance) in [("light", "浅色"), ("dark", "深色")] {
            app.launchArguments = ["-client.takeover", "localPort", "-client.appearance", appearance]
            app.launch()
            let open = app.buttons["home-import-profile"].firstMatch
            // Cold launches can spend the entire first AX query building the tree.
            // Check the actual button separately once the application has appeared.
            guard open.waitForExistence(timeout: 15), open.isEnabled, open.isHittable else {
                capture("empty-home-\(name)-failed", app: app)
                return XCTFail("Import is not available on the empty Home screen\n\(app.debugDescription)")
            }
            assertWordmark("便携终端", in: app)
            let connect = app.buttons["toggle-local-runtime"].firstMatch
            XCTAssertTrue(connect.exists)
            XCTAssertFalse(connect.isEnabled)
            XCTAssertEqual(app.staticTexts["home-classification"].firstMatch.label, "今日策略流量 / 未采样")
            XCTAssertFalse(app.staticTexts["local-runtime-active-badge"].firstMatch.exists)
            var previous = open.frame.maxY
            for (west, east) in [("策略组", "活动请求"), ("规则", "今日 DNS"), ("节点", "订阅")] {
                let left = app.buttons["home-" + west].firstMatch
                let right = app.buttons["home-" + east].firstMatch
                XCTAssertEqual(left.label, west + " / 未采样")
                if east != "订阅" { XCTAssertEqual(right.label, east + " / 未采样") }
                XCTAssertGreaterThanOrEqual(left.frame.minY, previous)
                XCTAssertLessThan(left.frame.maxX, right.frame.minX)
                XCTAssertEqual(left.frame.midY, right.frame.midY, accuracy: 2)
                XCTAssertGreaterThanOrEqual(min(left.frame.height, right.frame.height), minimumTouchExtent)
                previous = max(left.frame.maxY, right.frame.maxY)
            }
            let screen = XCUIScreen.main.screenshot()
            let pixels = try XCTUnwrap(screen.image.cgImage)
            let scale = CGFloat(pixels.width) / app.frame.width
            let strips: [(String, Int, Int)] = [
                ("策略组", 0x3E7BFA, 0x5A8CFF), ("活动请求", 0x1A9A9F, 0x2EC4C9),
                ("规则", 0xA88540, 0xC9A86A), ("今日 DNS", 0xD2367A, 0xE64A8C),
                ("节点", 0xD9701A, 0xFF8A2A), ("订阅", 0x8457F0, 0x9B6BFF)
            ]
            // Sample the center of each 3 pt rule, not the higher-contrast glyph above it.
            let space = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
            let sample = try XCTUnwrap(CGContext(data: nil, width: 1, height: 1, bitsPerComponent: 8,
                bytesPerRow: 4, space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
            for (title, light, dark) in strips {
                let frame = app.buttons["home-" + title].firstMatch.frame
                let area = CGRect(x: floor(frame.midX * scale), y: floor((frame.maxY - 1.5) * scale), width: 1, height: 1)
                let pixel = try XCTUnwrap(pixels.cropping(to: area))
                sample.draw(pixel, in: CGRect(x: 0, y: 0, width: 1, height: 1))
                let rgb = try XCTUnwrap(sample.data).assumingMemoryBound(to: UInt8.self)
                let expected = name == "light" ? light : dark
                for channel in 0..<3 {
                    let value = (expected >> (16 - channel * 8)) & 255
                    XCTAssertLessThanOrEqual(abs(Int(rgb[channel]) - value), 5, "\(name) \(title) channel \(channel)")
                }
            }
            let empty = XCTAttachment(screenshot: screen)
            empty.name = "empty-" + name
            empty.lifetime = .keepAlways
            add(empty)
            // Resolve identity and enabled state in one snapshot. Polling three
            // separate properties can exhaust the waiter on a loaded simulator.
            let file = app.buttons.matching(identifier: "open-profile-button")
                .matching(NSPredicate(format: "enabled == true")).firstMatch
            open.tap()
            guard file.waitForExistence(timeout: 5) else {
                capture("empty-import-\(name)-failed", app: app)
                return XCTFail("Missing or disabled file import after a single Home tap")
            }
            guard file.wait(for: \.isHittable, toEqual: true, timeout: 10),
                  app.buttons["配置"].firstMatch.isSelected else {
                capture("empty-import-\(name)-failed", app: app)
                return XCTFail("File import not hittable or profile tab not selected")
            }
            XCTAssertFalse(app.staticTexts["profile-counts-summary"].firstMatch.exists)
            app.terminate()

            app.launchArguments += ["--load-sample", "--start-local-runtime"]
            app.launch()
            XCTAssertTrue(app.staticTexts["local-runtime-active-badge"].firstMatch.waitForExistence(timeout: 15))
            XCTAssertEqual(app.buttons["toggle-local-runtime"].firstMatch.label, "断开")
            XCTAssertFalse(app.buttons["home-import-profile"].firstMatch.exists)
            assertSampleChain(in: app)
            capture("sample-" + name, app: app)
            app.terminate()
        }
    }

    @MainActor
    private func assertSampleChain(in app: XCUIApplication) {
        let policy = app.buttons["home-current-policy"].firstMatch
        XCTAssertTrue(policy.waitForExistence(timeout: 10))
        XCTAssertTrue(policy.label.contains("节点选择  ›  自动选择  ›  示例 · 东京 VLESS"))
        XCTAssertGreaterThanOrEqual(policy.frame.minX, app.frame.minX)
        XCTAssertLessThanOrEqual(policy.frame.maxX, app.frame.maxX)
    }

    @MainActor
    func testPortableHeadingClearsDialAtAccessibilitySize() {
        let original = XCUIDevice.shared.orientation
        XCUIDevice.shared.orientation = .portrait
        defer { if original != .unknown { XCUIDevice.shared.orientation = original } }
        let app = XCUIApplication()
        app.launchArguments = ["-UIPreferredContentSizeCategoryName", UIContentSizeCategory.accessibilityLarge.rawValue,
                               "-client.appearance", "深色", "-client.takeover", "localPort"]
        app.launch()
        assertWordmark("便携终端", in: app)
        let mark = app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", "便携终端")).firstMatch
        let dial = app.staticTexts["home-classification"].firstMatch
        XCTAssertTrue(dial.waitForExistence(timeout: 10))
        XCTAssertLessThan(mark.frame.maxY, dial.frame.minY)
        XCTAssertGreaterThanOrEqual(app.buttons["home-settings"].firstMatch.frame.height, minimumTouchExtent)
        if UIDevice.current.userInterfaceIdiom == .pad {
            let profiles = app.buttons["配置"].firstMatch
            XCTAssertTrue(profiles.isHittable)
            XCTAssertGreaterThan(profiles.frame.maxX, app.frame.maxX - 24)
        }
        capture("Portable-large-text", app: app)
    }

    @MainActor
    func testInstrumentWorkbenchDocumentPickerSampleRuntimeAndLiveTrace() throws {
        let isPad = UIDevice.current.userInterfaceIdiom == .pad
        let initialOrientation = XCUIDevice.shared.orientation
        if isPad { XCUIDevice.shared.orientation = .portrait }
        defer {
            if isPad && initialOrientation != .unknown { XCUIDevice.shared.orientation = initialOrientation }
        }
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()

        // 1. Verify initial Signal Instrument dashboard renders and document picker opens/cancels cleanly.
        try selectTab("配置", in: app)
        guard exercisePicker(in: app, captureName: "Document-picker") else { return }

        // 2. Load the shared teaching sample profile and verify profile counts render.
        let loadSample = app.buttons["load-sample-profile"].firstMatch
        tapMakingVisible(loadSample, in: app)

        let countsSummary = app.staticTexts["profile-counts-summary"].firstMatch
        XCTAssertTrue(countsSummary.waitForExistence(timeout: 10))
        XCTAssertEqual(countsSummary.label, "5 个节点，4 个策略组，7 条规则")

        let editSource = app.buttons["edit-profile-source"].firstMatch
        tapMakingVisible(editSource, in: app)
        let preview = app.buttons["source-preview"].firstMatch
        XCTAssertTrue(preview.waitForExistence(timeout: 10))
        preview.tap()
        let unchanged = app.staticTexts.matching(NSPredicate(format: "identifier == %@ AND label == %@",
            "source-feedback", "配置未修改。" )).firstMatch
        XCTAssertTrue(unchanged.waitForExistence(timeout: 10))
        if isPad {
            let editor = app.textViews["source-text"].firstMatch
            XCTAssertTrue(editor.waitForExistence(timeout: 10))
            let initialText = try XCTUnwrap(editor.value as? String)
            XCTAssertFalse(initialText.isEmpty)
            for orientation in [UIDeviceOrientation.landscapeLeft, .portrait] {
                XCUIDevice.shared.orientation = orientation
                XCTAssertTrue(unchanged.waitForExistence(timeout: 10))
                XCTAssertTrue(editor.value as? String == initialText)
            }
        }
        let discard = app.buttons["source-discard"].firstMatch
        let ready = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == true AND hittable == true AND enabled == true"), object: discard)
        XCTAssertEqual(XCTWaiter.wait(for: [ready], timeout: 10), .completed)
        discard.tap()
        XCTAssertTrue(preview.waitForNonExistence(timeout: 10))
        XCTAssertFalse(app.buttons["confirm-import-replacement"].firstMatch.exists)
        XCTAssertEqual(countsSummary.label, "5 个节点，4 个策略组，7 条规则")

        // 3. Start in-process Rust local Mixed runtime (`CNRuntimeHandle`) without VPN entitlements.
        try selectTab("首页", in: app)
        let classification = app.staticTexts["home-classification"].firstMatch
        XCTAssertTrue(classification.waitForExistence(timeout: 10))
        XCTAssertEqual(classification.label, "今日策略流量 / 未采样")
        let rules = app.buttons["home-规则"].firstMatch
        tapMakingVisible(rules, in: app)
        XCTAssertTrue(countsSummary.waitForExistence(timeout: 10))
        try selectTab("首页", in: app)
        XCTAssertTrue(rules.waitForExistence(timeout: 10))
        XCTAssertEqual(rules.label, "规则 / 7")
        XCTAssertEqual(app.buttons["home-策略组"].firstMatch.label, "策略组 / 4")
        XCTAssertFalse(app.buttons["home-今日 DNS"].firstMatch.isEnabled)
        assertWordmark("便携终端", in: app)
        capture("Compact-home-offline", app: app)
        let toggleRuntime = app.buttons["toggle-local-runtime"].firstMatch
        tapMakingVisible(toggleRuntime, in: app)

        let runtimeBadge = app.staticTexts["local-runtime-active-badge"].firstMatch
        XCTAssertTrue(runtimeBadge.waitForExistence(timeout: 10))
        let listenerPrefix = "本地监听地址 127.0.0.1:"
        let endpoint = runtimeBadge.label
        let port = try XCTUnwrap(UInt16(endpoint.dropFirst(listenerPrefix.count)))
        XCTAssertNotEqual(port, 0)
        XCTAssertEqual(endpoint, listenerPrefix + String(port))

        capture("Loopback-listener", app: app)
        try selectTab("增强", in: app)
        try tapEnabled("local-rewrite-open", in: app)
        let rewriteState = app.staticTexts["local-rewrite-state"].firstMatch
        XCTAssertTrue(rewriteState.waitForExistence(timeout: 10))
        XCTAssertEqual(rewriteState.label, "当前未启用")
        try tapEnabled("local-rewrite-close", in: app)
        XCTAssertTrue(rewriteState.waitForNonExistence(timeout: 5))
        try selectTab("首页", in: app)
        let legend = app.buttons["home-policy-legend"].firstMatch
        let trafficDetail = app.buttons["home-traffic-detail"].firstMatch
        tapMakingVisible(legend, in: app)
        XCTAssertEqual(legend.value as? String, "已展开")
        XCTAssertTrue(trafficDetail.exists)
        tapMakingVisible(toggleRuntime, in: app)
        let confirm = app.buttons["confirm-disconnect"].firstMatch
        XCTAssertTrue(confirm.waitForExistence(timeout: 10))
        capture("Cancel-disconnect", app: app)
        XCTAssertFalse(toggleRuntime.exists)
        XCTAssertFalse(app.buttons["home-settings"].firstMatch.exists)
        XCTAssertFalse(app.buttons["首页"].firstMatch.exists)
        try tapEnabled("取消", in: app)
        XCTAssertTrue(confirm.waitForNonExistence(timeout: 5))
        XCTAssertEqual(runtimeBadge.label, endpoint)
        XCTAssertEqual(legend.value as? String, "已展开")
        XCTAssertTrue(trafficDetail.exists)
        XCTAssertGreaterThanOrEqual(legend.frame.height, minimumTouchExtent)
        capture("Policy-legend-after-cancel", app: app)
        tapMakingVisible(legend, in: app)
        XCTAssertEqual(legend.value as? String, "已收起")
        XCTAssertFalse(trafficDetail.exists)
        capture("Policy-legend-collapsed", app: app)
        print("CN_POLICY_LEGEND_CANCEL_SINGLE_COLLAPSE_OK")

        // 4. Temporary routing changes must not alter the saved preference.
        let savedMode = app.staticTexts["saved-mode-readout"].firstMatch
        XCTAssertTrue(savedMode.waitForExistence(timeout: 5))
        let savedLabel = savedMode.label
        for (mode, title) in [("global", "全局"), ("direct", "直连"), ("rule", "规则")] {
            let button = app.buttons.matching(NSPredicate(format: "identifier == %@ AND label == %@ AND enabled == true",
                "mode-\(mode)", "临时切换为" + title)).firstMatch
            guard button.waitForExistence(timeout: 10) else {
                capture("Mode-\(mode)-not-ready", app: app)
                return XCTFail("Missing or disabled routing mode: \(title)")
            }
            tapMakingVisible(button, in: app)
            // Resolve the identifier and the committed label in the same AX snapshot.
            let updated = app.staticTexts.matching(NSPredicate(format: "identifier == %@ AND label == %@",
                "active-mode-readout", "当前模式 / " + title)).firstMatch
            guard updated.waitForExistence(timeout: 10), app.buttons["mode-\(mode)"].firstMatch.isSelected else {
                capture("Mode-\(mode)-readback-failed", app: app)
                return XCTFail("Temporary mode did not update both the segment and the readout: \(title)")
            }
            XCTAssertEqual(savedMode.label, savedLabel)
            let policy = app.buttons["home-current-policy"].firstMatch
            XCTAssertTrue(policy.waitForExistence(timeout: 5))
            let headline = policy.label
            if mode == "global" {
                XCTAssertTrue(headline.contains("全局") && headline.contains("GLOBAL"), headline)
            } else if mode == "direct" {
                XCTAssertTrue(headline.contains("直连") && headline.contains("DIRECT"), headline)
                XCTAssertFalse(headline.contains("GLOBAL"), headline)
            } else {
                XCTAssertTrue(headline.contains("节点选择") && headline.contains("实际路径以请求为准"), headline)
                XCTAssertFalse(headline.contains("GLOBAL"), headline)
            }
        }

        tapMakingVisible(app.buttons["home-current-policy"].firstMatch, in: app)
        let group = app.buttons.matching(NSPredicate(format: "label BEGINSWITH '节点选择，当前 ' AND value == '已展开'")).firstMatch
        XCTAssertTrue(group.waitForExistence(timeout: 10))
        let saveMember = app.buttons["save-group-member"].firstMatch
        XCTAssertTrue(saveMember.waitForExistence(timeout: 10))
        XCTAssertTrue(saveMember.label.contains("当前选择"))
        XCTAssertFalse(app.buttons["clear-subscription-selections"].firstMatch.exists)
        XCTAssertTrue(app.buttons["策略"].firstMatch.isSelected)
        try selectTab("首页", in: app)
        XCTAssertFalse(app.buttons["策略"].firstMatch.isSelected)
        XCTAssertEqual(runtimeBadge.label, endpoint)
        let active = app.buttons["home-活动请求"].firstMatch
        XCTAssertTrue(active.exists && active.isEnabled)
        capture("Home-from-policy", app: app)

        // 5. Navigate to Route Trace and evaluate `video.sample.example` against the live runtime.
        tapMakingVisible(active, in: app)
        XCTAssertTrue(app.staticTexts["实时连接"].firstMatch.waitForExistence(timeout: 10))
        XCTAssertTrue(app.buttons["请求"].firstMatch.isSelected)
        print("CN_POLICY_TO_HOME_SINGLE_TAP_AND_ACTIVE_REQUESTS_OK")
        try selectTab("首页", in: app)
        try selectTab("请求", in: app)
        XCTAssertTrue(app.staticTexts["实时连接"].firstMatch.waitForExistence(timeout: 10))
        let tools = app.buttons.matching(NSPredicate(format: "identifier == %@ AND label == %@ AND enabled == true",
            "工具", "工具")).firstMatch
        guard readyForTouch(tools, in: app) else {
            capture("Tools-unavailable", app: app)
            return XCTFail("No interactive tools tab")
        }
        tools.tap()
        try tapEnabled("test-trace", in: app)
        let back = app.buttons["返回首页"].firstMatch
        XCTAssertTrue(back.waitForExistence(timeout: 10))
        XCTAssertTrue(app.frame.contains(back.frame) && back.isHittable)
        XCTAssertGreaterThanOrEqual(back.frame.height, minimumTouchExtent)
        XCTAssertLessThanOrEqual(back.frame.height, 45, "Return label must fit on one line at standard size")

        let runTrace = app.buttons["run-trace-button"].firstMatch
        XCTAssertTrue(runTrace.waitForExistence(timeout: 10))
        XCTAssertFalse(runTrace.isEnabled)
        XCTAssertFalse(app.staticTexts["trace-origin-badge"].firstMatch.exists)
        let traceField = app.textFields["trace-target-field"].firstMatch
        tapMakingVisible(traceField, in: app)
        traceField.typeText("video.sample.example")
        XCTAssertTrue(runTrace.isEnabled)
        tapMakingVisible(runTrace, in: app)

        let originBadge = app.staticTexts["trace-origin-badge"].firstMatch
        XCTAssertTrue(originBadge.waitForExistence(timeout: 10))
        XCTAssertTrue(originBadge.label.contains("OBSERVED"))

        let ruleSummary = app.staticTexts["trace-rule-summary"].firstMatch
        XCTAssertTrue(ruleSummary.waitForExistence(timeout: 10))
        XCTAssertTrue(ruleSummary.label.contains("DOMAIN-SUFFIX"))
        XCTAssertTrue(ruleSummary.label.contains("流媒体"))
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5))
        let submitted = app.staticTexts["trace-submitted-target"].firstMatch
        XCTAssertEqual(submitted.label, "video.sample.example │ TCP / 443")
        XCTAssertTrue(app.frame.contains(ruleSummary.frame))
        XCTAssertLessThanOrEqual(ruleSummary.frame.maxY, app.buttons["配置"].firstMatch.frame.minY)
        capture("Live-route-trace", app: app)

        if isPad {
            let readout = app.staticTexts["workbench-runtime-readout"].firstMatch
            XCTAssertLessThan(app.frame.width, 900)
            XCTAssertFalse(readout.exists)
            XCUIDevice.shared.orientation = .landscapeLeft
            XCTAssertTrue(app.buttons["流量"].firstMatch.waitForExistence(timeout: 10))
            XCTAssertGreaterThanOrEqual(app.frame.width, 900)
            if app.frame.width - 116 > 1100 { XCTAssertTrue(readout.waitForExistence(timeout: 10)) }
            else { XCTAssertFalse(readout.exists) }
            XCTAssertTrue(ruleSummary.waitForExistence(timeout: 10))
            XCTAssertTrue(ruleSummary.label.contains("流媒体"))
            capture("Wide-live-route-trace", app: app)
            let observedRule = ruleSummary.label
            app.buttons["首页"].firstMatch.tap()
            XCTAssertTrue(runtimeBadge.waitForExistence(timeout: 10))
            XCTAssertEqual(app.buttons.matching(identifier: "toggle-local-runtime").count, 1)
            let controls = app.staticTexts["overview-controls"].firstMatch
            let readings = app.staticTexts["overview-readings"].firstMatch
            assertWordmark("工业控制台", in: app)
            XCTAssertEqual(app.staticTexts["active-mode-readout"].firstMatch.label, "当前模式 / 规则")
            for target in ["hub-rules", "hub-nodes", "toggle-local-runtime"] {
                let button = app.buttons[target].firstMatch
                XCTAssertTrue(button.isHittable, target)
                XCTAssertTrue(app.frame.contains(button.frame), target)
            }
            if app.frame.width - 116 >= 900 {
                XCTAssertTrue(controls.waitForExistence(timeout: 10))
                XCTAssertTrue(readings.waitForExistence(timeout: 10))
                XCTAssertLessThan(controls.frame.maxX, readings.frame.minX)
            } else {
                XCTAssertFalse(controls.exists)
                XCTAssertFalse(readings.exists)
            }
            capture("Wide-live-home", app: app)
            app.buttons["配置"].firstMatch.tap()
            guard exercisePicker(in: app, captureName: "Wide-document-picker") else { return }
            XCTAssertTrue(countsSummary.waitForExistence(timeout: 10))
            XCTAssertEqual(countsSummary.label, "5 个节点，4 个策略组，7 条规则")
            app.buttons["更多"].firstMatch.tap()
            XCTAssertTrue(ruleSummary.waitForExistence(timeout: 10))
            XCTAssertEqual(ruleSummary.label, observedRule)
            XCUIDevice.shared.orientation = .portrait
            XCTAssertTrue(app.buttons["返回首页"].firstMatch.waitForExistence(timeout: 10))
            XCTAssertFalse(readout.exists)
            XCTAssertTrue(ruleSummary.waitForExistence(timeout: 10))
            XCTAssertEqual(ruleSummary.label, observedRule)
        }

        // Trace and resolver controls are separate destinations. Navigate as a user would.
        XCTAssertFalse(app.buttons["dns-kind-reverse"].exists)
        try selectTab("策略", in: app)
        try tapEnabled("policy-DNS", in: app)
        let dnsTab = app.buttons["policy-DNS"].firstMatch
        XCTAssertTrue(dnsTab.isSelected)
        // 6. The live Fake-IP pool has no entry for this address. Changing type clears the result.
        let reverse = app.buttons["dns-kind-reverse"].firstMatch
        let name = app.textFields["dns-query-name"].firstMatch
        guard reverse.waitForExistence(timeout: 10), name.exists else {
            return XCTFail("Missing DNS query controls after tracing")
        }
        // XCTest's automatic scroll can leave the last button against the tab
        // strip and consume its tap. Reveal the whole row and field together.
        let top = dnsTab.frame.maxY + 12
        let bottom = app.buttons["配置"].firstMatch.frame.minY - 12
        let height = bottom - top
        let origin = app.coordinate(withNormalizedOffset: .zero)
        for _ in 0..<4 {
            let area = reverse.frame.union(name.frame)
            if area.minY >= top && area.maxY <= bottom { break }
            let shift = min(height * 0.6, max(-height * 0.6, area.midY - (top + bottom) / 2))
            let start = origin.withOffset(CGVector(dx: app.frame.midX, dy: top + height * (shift > 0 ? 0.8 : 0.2)))
            start.press(forDuration: 0.05, thenDragTo: start.withOffset(CGVector(dx: 0, dy: -shift)),
                        withVelocity: .slow, thenHoldForDuration: 0.25)
        }
        guard reverse.frame.minY >= top, name.frame.maxY <= bottom,
              readyForTouch(reverse, in: app), readyForTouch(name, in: app) else {
            capture("DNS-target-clipped", app: app)
            return XCTFail("Reverse selection or input is outside the DNS viewport")
        }
        reverse.tap()
        guard reverse.isSelected, !app.buttons["dns-kind-A"].firstMatch.isSelected,
              name.placeholderValue == "Fake-IP 地址" else {
            capture("DNS-type-mismatch", app: app)
            return XCTFail("A single tap did not select Fake-IP reverse lookup")
        }
        name.tap()
        let address = "198.18.0.254"
        name.typeText(address + "\n")
        XCTAssertEqual(name.value as? String, address)
        XCTAssertTrue(reverse.isSelected)
        let status = app.staticTexts["dns-query-status"].firstMatch
        XCTAssertTrue(status.waitForExistence(timeout: 10))
        XCTAssertEqual(status.label, "未找到 Fake-IP 映射")
        let pool = app.descendants(matching: .any)["dns-query-source"].firstMatch
        XCTAssertTrue(pool.waitForExistence(timeout: 5))
        XCTAssertEqual(pool.label, "来源，Fake-IP 地址池")
        capture("DNS-reverse", app: app)
        let aaaa = app.buttons["dns-kind-AAAA"].firstMatch
        XCTAssertTrue(readyForTouch(aaaa, in: app))
        aaaa.tap()
        XCTAssertTrue(aaaa.isSelected && !reverse.isSelected)
        XCTAssertEqual(name.placeholderValue, "域名")
        XCTAssertTrue(pool.waitForNonExistence(timeout: 5))
        XCTAssertTrue(status.waitForNonExistence(timeout: 5))
        print("CN_DNS_REVERSE_SINGLE_TOUCH_POOL_AND_CLEAR_OK")

        // 7. Verify the groups reached from the resolver within the policy pane.
        try selectTab("策略", in: app)
        XCTAssertTrue(app.staticTexts["节点选择"].firstMatch.waitForExistence(timeout: 10))
    }

    // XCUITest may expose the right label while the window and all descendants
    // still have CGRect.null. isHittable on that snapshot raises an XCTest error.
    // Require a real on-screen target before asking for a hit test. Never tap here.
    @MainActor
    private func readyForTouch(_ button: XCUIElement, in app: XCUIApplication, timeout: TimeInterval = 10) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            if button.exists {
                let frame = button.frame
                if frame.minX.isFinite && frame.minY.isFinite && frame.maxX.isFinite && frame.maxY.isFinite
                    && min(frame.width, frame.height) >= minimumTouchExtent && app.frame.contains(frame)
                    && button.isEnabled && button.isHittable { return true }
            }
            RunLoop.current.run(until: Date().addingTimeInterval(0.25))
        } while Date() < deadline
        return false
    }

    @MainActor
    private func tapEnabled(_ id: String, in app: XCUIApplication) throws {
        // Resolve both conditions in one accessibility snapshot on busy simulators.
        let button = app.buttons.matching(identifier: id)
            .matching(NSPredicate(format: "enabled == true")).firstMatch
        guard button.waitForExistence(timeout: 12) else {
            XCTFail("Missing or disabled control: \(id)")
            throw NSError(domain: "InspectorTests", code: 1)
        }
        button.tap()
    }

    @MainActor
    func testLargeTextLayoutChoiceMatchesTheVisibleNodeReading() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        try exerciseLargeNodeLayout(dark: false)
        try exerciseLargeNodeLayout(dark: true)
    }

    @MainActor
    private func exerciseLargeNodeLayout(dark: Bool) throws {
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample", "--start-local-runtime", "-client.takeover", "localPort",
                               "-client.appearance", dark ? "深色" : "浅色",
                               "-UIPreferredContentSizeCategoryName", UIContentSizeCategory.accessibilityLarge.rawValue]
        app.launch()
        defer { app.terminate() }
        let listener = app.staticTexts["local-runtime-active-badge"].firstMatch
        XCTAssertTrue(listener.waitForExistence(timeout: 15))
        let endpoint = listener.label
        let toggle = app.buttons["toggle-local-runtime"].firstMatch
        XCTAssertTrue(toggle.wait(for: \.isHittable, toEqual: true, timeout: 10))
        XCTAssertEqual(toggle.label, "断开")
        toggle.tap()
        let confirm = app.buttons["confirm-disconnect"].firstMatch
        XCTAssertTrue(confirm.wait(for: \.isHittable, toEqual: true, timeout: 10))
        let cancel = app.buttons["取消"].firstMatch
        XCTAssertTrue(cancel.isHittable && confirm.isEnabled)
        capture(dark ? "Disconnect-large-dark" : "Disconnect-large-light", app: app)
        XCTAssertFalse(toggle.exists, "Connection switch remained accessible behind confirmation")
        XCTAssertFalse(app.buttons["home-settings"].firstMatch.exists)
        XCTAssertFalse(app.buttons["首页"].firstMatch.exists)
        XCTAssertFalse(app.buttons["home-policy-legend"].firstMatch.exists)
        XCTAssertTrue(app.staticTexts["是否断开连接？"].firstMatch.exists)
        XCTAssertGreaterThanOrEqual(confirm.frame.height, minimumTouchExtent)
        XCTAssertGreaterThanOrEqual(cancel.frame.height, minimumTouchExtent)
        XCTAssertGreaterThanOrEqual(confirm.frame.minY, cancel.frame.maxY)
        XCTAssertTrue(app.frame.contains(confirm.frame) && app.frame.contains(cancel.frame))
        cancel.tap()
        XCTAssertTrue(confirm.waitForNonExistence(timeout: 5))
        XCTAssertTrue(listener.waitForExistence(timeout: 5))
        XCTAssertEqual(listener.label, endpoint)
        XCTAssertTrue(toggle.isHittable && app.buttons["home-settings"].firstMatch.isHittable)
        XCTAssertTrue(app.buttons["首页"].firstMatch.isSelected)
        assertSampleChain(in: app)
        let policy = app.buttons["home-current-policy"].firstMatch
        // A visible sliver of the title already makes the entire button hittable.
        // Bring its leading rows above the tab bar, not just the first pixel.
        let top = app.buttons["home-settings"].firstMatch.frame.maxY + 12
        let bottom = app.buttons["首页"].firstMatch.frame.minY - 12
        let height = bottom - top
        let origin = app.coordinate(withNormalizedOffset: .zero)
        for _ in 0..<6 {
            let delta = policy.frame.minY - (top + height * 0.15)
            if abs(delta) <= height * 0.14 { break }
            let start = origin.withOffset(CGVector(dx: app.frame.midX, dy: top + height * (delta > 0 ? 0.80 : 0.20)))
            let shift = max(-height * 0.6, min(height * 0.6, delta))
            start.press(forDuration: 0.05, thenDragTo: start.withOffset(CGVector(dx: 0, dy: -shift)),
                        withVelocity: .slow, thenHoldForDuration: 0.25)
        }
        XCTAssertTrue(policy.isHittable)
        XCTAssertGreaterThanOrEqual(policy.frame.minY, top)
        XCTAssertLessThanOrEqual(policy.frame.minY, top + height * 0.3)
        capture(dark ? "Policy-large-dark" : "Policy-large-light", app: app)
        try selectTab("策略", in: app)
        let list = app.buttons["列表"].firstMatch
        let grid = app.buttons["格子"].firstMatch
        XCTAssertTrue(list.waitForExistence(timeout: 10))
        XCTAssertTrue(list.isSelected)
        try tapEnabled("policy-节点", in: app)
        let field = app.textFields["搜索节点名、地区或协议"].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        XCTAssertTrue(list.isSelected && !grid.isSelected)
        let readingWidth = app.buttons["policy-节点"].firstMatch.frame.width
        let summary = app.staticTexts["node-exit-summary"].firstMatch
        XCTAssertTrue(summary.label.contains("暂无可比较地区"))
        for choice in [grid, list] {
            XCTAssertGreaterThanOrEqual(choice.frame.height, minimumTouchExtent)
            XCTAssertFalse(choice.frame.intersects(summary.frame))
        }
        field.tap()
        field.typeText("hk\n")
        let count = app.staticTexts["node-result-count"].firstMatch
        XCTAssertTrue(count.wait(for: \.label, toEqual: "匹配 1 / 5", timeout: 10))
        let guidance = app.staticTexts["node-layout-guidance"].firstMatch
        let node = app.buttons["node-result"].firstMatch
        for tiles in [true, false] {
            let choice = tiles ? grid : list
            if !choice.isHittable { app.swipeDown() }
            choice.tap()
            XCTAssertTrue(choice.isSelected)
            XCTAssertEqual(count.label, "匹配 1 / 5")
            XCTAssertEqual(guidance.label.contains("格子顶边"), tiles)
            // Scroll from geometry, not an activation query against a cell outside the viewport.
            let top = app.buttons["自动组测速"].firstMatch.frame.maxY
            let bottom = app.buttons["策略"].firstMatch.frame.minY
            let first = node.frame
            if first.midY >= bottom { app.swipeUp() }
            else if first.midY <= top { app.swipeDown() }
            XCTAssertTrue(node.wait(for: \.isHittable, toEqual: true, timeout: 8))
            let label = node.label
            let frame = node.frame
            XCTAssertTrue(label.contains("香港 SOCKS5"))
            XCTAssertEqual(label.contains("握手 RTT"), !tiles)
            XCTAssertTrue(label.contains("可用性：未采样"))
            XCTAssertTrue(label.contains("端到端 RTT"))
            XCTAssertEqual(frame.width, readingWidth, accuracy: 4)
            XCTAssertGreaterThanOrEqual(frame.minX, app.frame.minX)
            XCTAssertLessThanOrEqual(frame.maxX, app.frame.maxX)
            XCTAssertGreaterThanOrEqual(frame.height, minimumTouchExtent)
            XCTAssertGreaterThan(frame.midY, top)
            XCTAssertLessThan(frame.midY, bottom)
            let name = tiles ? "Nodes-large-grid" : "Nodes-large-list"
            capture(dark ? name + "-dark" : name, app: app)
            node.tap()
            let detail = app.staticTexts["node-detail-title"].firstMatch
            XCTAssertTrue(detail.waitForExistence(timeout: 8))
            XCTAssertTrue(detail.label.contains("香港 SOCKS5"))
            let close = app.buttons["node-detail-close"].firstMatch
            XCTAssertTrue(close.isHittable)
            close.tap()
            XCTAssertTrue(detail.waitForNonExistence(timeout: 5))
            XCTAssertTrue(choice.isSelected)
            XCTAssertEqual(count.label, "匹配 1 / 5")
            print("CN_LARGE_NODE_DETAIL_RETURN_OK \(name) \(dark ? "dark" : "light")")
        }
        let clear = app.buttons["清除搜索"].firstMatch
        if !clear.isHittable { app.swipeDown() }
        clear.tap()
        XCTAssertTrue(count.waitForNonExistence(timeout: 5))
        XCTAssertTrue(list.isSelected)
    }

    @MainActor
    func testNodeRegionQuerySurvivesLayoutAndClearKeepsFilter() {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample", "--start-local-runtime", "-client.takeover", "localPort"]
        app.launch()
        XCTAssertTrue(app.staticTexts["local-runtime-active-badge"].firstMatch.waitForExistence(timeout: 15))
        tapMakingVisible(app.buttons["home-节点"].firstMatch, in: app)
        let query = app.textFields["搜索节点名、地区或协议"].firstMatch
        XCTAssertTrue(query.waitForExistence(timeout: 10))
        let summary = app.staticTexts["node-exit-summary"].firstMatch
        XCTAssertTrue(summary.waitForExistence(timeout: 5))
        XCTAssertTrue(summary.label.contains("暂无可比较地区"))
        let grid = app.buttons["格子"].firstMatch
        let list = app.buttons["列表"].firstMatch
        XCTAssertTrue(grid.isHittable && list.isHittable)
        for choice in [grid, list] {
            let frame = choice.frame
            XCTAssertGreaterThanOrEqual(frame.width, minimumTouchExtent)
            XCTAssertGreaterThanOrEqual(frame.height, minimumTouchExtent)
            XCTAssertFalse(frame.intersects(summary.frame))
            XCTAssertTrue(app.frame.contains(frame))
        }
        // Right-align within the reading column, not the tablet screen.
        let rightEdge = app.buttons["policy-DNS"].firstMatch.frame.maxX
        if rightEdge - summary.frame.minX >= summary.frame.width + list.frame.maxX - grid.frame.minX + 10 {
            XCTAssertEqual(list.frame.maxX, rightEdge, accuracy: 4)
            XCTAssertEqual(list.frame.midY, summary.frame.midY, accuracy: 2)
        } else {
            XCTAssertGreaterThanOrEqual(grid.frame.minY, summary.frame.maxY)
            XCTAssertEqual(grid.frame.minX, summary.frame.minX, accuracy: 4)
        }
        let action = app.buttons["自动组测速"].firstMatch
        XCTAssertTrue(action.waitForExistence(timeout: 5))
        XCTAssertGreaterThan(action.frame.minX, app.frame.midX)
        XCTAssertGreaterThanOrEqual(action.frame.height, minimumTouchExtent)
        query.tap()
        query.typeText(" hK \n")
        let count = app.staticTexts["node-result-count"].firstMatch
        XCTAssertTrue(count.wait(for: \.label, toEqual: "匹配 1 / 5", timeout: 8))
        let matches = app.buttons.matching(identifier: "node-result")
        XCTAssertEqual(matches.count, 1)
        XCTAssertTrue(matches.firstMatch.label.contains("香港 SOCKS5"))
        list.tap()
        XCTAssertTrue(list.isSelected)
        XCTAssertEqual(count.label, "匹配 1 / 5")
        XCTAssertTrue(matches.firstMatch.label.contains("香港 SOCKS5"))
        capture("Nodes-region", app: app)
        let timeout = app.buttons["node-filter-超时"].firstMatch
        timeout.tap()
        XCTAssertTrue(count.wait(for: \.label, toEqual: "匹配 0 / 5", timeout: 5))
        let clear = app.buttons["清除搜索"].firstMatch
        XCTAssertGreaterThanOrEqual(clear.frame.width, minimumTouchExtent)
        XCTAssertGreaterThanOrEqual(clear.frame.height, minimumTouchExtent)
        clear.tap()
        XCTAssertTrue(clear.waitForNonExistence(timeout: 5))
        XCTAssertTrue(timeout.isSelected)
        XCTAssertEqual(matches.count, 0)
        XCTAssertEqual(count.label, "匹配 0 / 5")
        app.buttons["node-filter-全部"].firstMatch.tap()
        XCTAssertTrue(count.waitForNonExistence(timeout: 5))
        XCTAssertTrue(matches.firstMatch.waitForExistence(timeout: 5))
        print("Node search: unique HK result, layout change, timeout filter, clear and reset passed")
    }

    @MainActor
    func testTrafficChartShowsSampleWindowAndTouchTargets() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample", "--start-local-runtime", "-client.takeover", "localPort",
                               "-UIPreferredContentSizeCategoryName", UIContentSizeCategory.extraExtraLarge.rawValue]
        app.launch()
        XCTAssertTrue(app.staticTexts["local-runtime-active-badge"].firstMatch.waitForExistence(timeout: 15))
        tapMakingVisible(app.buttons["home-policy-legend"].firstMatch, in: app)
        let detail = app.buttons["home-traffic-detail"].firstMatch
        XCTAssertTrue(detail.waitForExistence(timeout: 10))
        tapMakingVisible(detail, in: app)
        let window = app.staticTexts["daily-window"].firstMatch
        XCTAssertTrue(window.wait(for: \.isHittable, toEqual: true, timeout: 10))
        XCTAssertNotNil(window.label.range(of: #"\d{4}-\d{2}-\d{2} +\d\d:\d\d:\d\d–\d\d:\d\d:\d\d"#, options: .regularExpression))
        let summary = app.staticTexts["daily-chart-summary"].firstMatch
        XCTAssertTrue(summary.label.hasPrefix("每小时"))
        let hour = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'daily-hour-' AND enabled == true"))
            .allElementsBoundByIndex.first { $0.isHittable }
        let bar = try XCTUnwrap(hour, app.debugDescription)
        XCTAssertGreaterThanOrEqual(bar.frame.width, minimumTouchExtent)
        let axis = app.scrollViews["daily-axis"].firstMatch
        XCTAssertTrue(axis.waitForExistence(timeout: 5))
        @MainActor func checkEdges() {
            let bounds = axis.frame
            let bars = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'daily-hour-'"))
            let visible = bars.allElementsBoundByIndex.map { $0.frame }.filter { bounds.intersection($0).width > 1 }
            XCTAssertGreaterThan(visible.count, 1)
            XCTAssertEqual(visible.first?.minX ?? -1, bounds.minX, accuracy: 1)
            XCTAssertEqual(visible.last?.maxX ?? -1, bounds.maxX, accuracy: 1)
            XCTAssertTrue(visible.allSatisfy { $0.width >= minimumTouchExtent })
        }
        checkEdges()
        let time = bar.label
        bar.tap()
        let selection = app.descendants(matching: .any)["daily-selection"].firstMatch
        XCTAssertTrue(selection.waitForExistence(timeout: 5))
        XCTAssertTrue(selection.label.hasPrefix(time + "，合计 "))
        XCTAssertTrue(selection.label.contains("，上传 ") && selection.label.contains("，下载 "))
        let tab = app.buttons["首页"].firstMatch
        XCTAssertLessThanOrEqual(selection.frame.maxY + 8, tab.frame.minY, "Hourly readout touched the tab bar")
        capture("Traffic-hours", app: app)
        let week = app.buttons["近 7 天"].firstMatch
        XCTAssertGreaterThanOrEqual(week.frame.height, minimumTouchExtent)
        week.tap()
        let changed = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label BEGINSWITH '每天 │ 已记录'"), object: summary)
        XCTAssertEqual(XCTWaiter.wait(for: [changed], timeout: 5), .completed)
        XCTAssertFalse(selection.exists)
        let day = app.buttons["daily-day-0"].firstMatch
        XCTAssertTrue(day.wait(for: \.isHittable, toEqual: true, timeout: 5))
        XCTAssertTrue(week.isSelected)
        XCTAssertGreaterThanOrEqual(day.frame.width, minimumTouchExtent)
        XCTAssertLessThan(day.frame.width, app.frame.width / 2, "A single date filled the weekly plot")
        let date = day.label
        day.tap()
        XCTAssertTrue(selection.waitForExistence(timeout: 5))
        XCTAssertTrue(selection.label.hasPrefix(date + "，合计 "))
        XCTAssertTrue(selection.label.contains("，上传 ") && selection.label.contains("，下载 "))
        XCTAssertLessThanOrEqual(selection.frame.maxY + 8, tab.frame.minY, "Day readout touched the tab bar")
        capture("Traffic-week", app: app)
        app.buttons["今日"].firstMatch.tap()
        XCTAssertTrue(selection.waitForNonExistence(timeout: 5))
        XCTAssertTrue(bar.wait(for: \.isHittable, toEqual: true, timeout: 5))
        XCTAssertFalse(bar.isSelected)
        checkEdges()
        let first = app.buttons["daily-hour-0"].firstMatch
        let last = app.buttons["daily-hour-23"].firstMatch
        for _ in 0..<6 {
            if first.frame.minX >= axis.frame.minX - 1 { break }
            axis.swipeRight()
        }
        checkEdges()
        XCTAssertEqual(first.frame.minX, axis.frame.minX, accuracy: 1)
        for _ in 0..<6 {
            if last.frame.maxX <= axis.frame.maxX + 1 { break }
            axis.swipeLeft()
        }
        checkEdges()
        XCTAssertEqual(last.frame.maxX, axis.frame.maxX, accuracy: 1)
        capture("Traffic-end", app: app)
    }
    @MainActor
    func testDisconnectAndReconnectInBothHomeLayouts() throws {
        continueAfterFailure = false
        let device = XCUIDevice.shared
        let initial = device.orientation
        defer { if initial != .unknown { device.orientation = initial } }
        device.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample", "--start-local-runtime", "-client.takeover", "localPort"]
        app.launch()
        let badge = app.staticTexts["local-runtime-active-badge"].firstMatch
        let toggle = app.buttons["toggle-local-runtime"].firstMatch
        XCTAssertTrue(badge.waitForExistence(timeout: 15))
        let wide = UIDevice.current.userInterfaceIdiom == .pad
        if wide {
            device.orientation = .landscapeLeft
            XCTAssertTrue(app.buttons["hub-rules"].firstMatch.waitForExistence(timeout: 10))
            XCTAssertTrue(badge.waitForExistence(timeout: 10))
        }
        let endpointBefore = badge.label
        let disconnect = app.buttons.matching(NSPredicate(format:
            "identifier == 'toggle-local-runtime' AND enabled == true AND (label == '断开' OR label == '断开连接')")).firstMatch
        guard readyForTouch(disconnect, in: app) else {
            capture("Disconnect-not-ready", app: app)
            return XCTFail("No enabled disconnect switch at \(toggle.frame)")
        }
        XCTAssertEqual(badge.label, endpointBefore)
        XCTAssertEqual(app.buttons.matching(identifier: "toggle-local-runtime").count, 1)
        let connection = app.staticTexts["connection-state"].firstMatch
        XCTAssertEqual(connection.label, "已连接")
        XCTAssertFalse(app.staticTexts["kernel-block-warning"].exists)
        if !wide {
            let frame = disconnect.frame
            XCTAssertTrue(app.frame.contains(frame))
            XCTAssertGreaterThanOrEqual(min(frame.width, frame.height), minimumTouchExtent)
            XCTAssertLessThan(app.staticTexts["home-classification"].firstMatch.frame.maxY, frame.minY)
            XCTAssertEqual(toggle.label, "断开")
            XCTAssertEqual(toggle.value as? String, "仅本地端口，已连接")
            capture("Disconnect-before-touch", app: app)
        }
        disconnect.tap()
        // A regular-width iPad presents a native popover. Exclude its anchor button.
        let confirm = app.buttons.matching(NSPredicate(format: "label == %@ AND identifier != %@", "断开连接", "toggle-local-runtime")).firstMatch
        let presented = XCTNSPredicateExpectation(predicate: NSPredicate(
            format: "exists == true AND enabled == true AND hittable == true"), object: confirm)
        guard XCTWaiter.wait(for: [presented], timeout: 10) == .completed else {
            capture("Disconnect-not-presented", app: app)
            return XCTFail("Confirmation not actionable. Session unchanged: \(badge.exists && badge.label == endpointBefore)")
        }
        if !wide {
            XCTAssertEqual(confirm.identifier, "confirm-disconnect")
            XCTAssertFalse(toggle.exists)
            XCTAssertFalse(app.buttons["home-settings"].firstMatch.exists)
            XCTAssertFalse(app.buttons["首页"].firstMatch.exists)
            XCTAssertTrue(app.buttons["取消"].firstMatch.isHittable)
            XCTAssertFalse(app.buttons["home-policy-legend"].firstMatch.exists)
            XCTAssertTrue(app.staticTexts["是否断开连接？"].firstMatch.exists)
            print("CN_COMPACT_DISCONNECT_SINGLE_TOUCH_OK")
        }
        capture(wide ? "Wide-disconnect" : "Portable-disconnect", app: app)
        confirm.tap()
        XCTAssertTrue(confirm.waitForNonExistence(timeout: 10))
        XCTAssertTrue(badge.waitForNonExistence(timeout: 10))
        let connect = app.buttons.matching(NSPredicate(format:
            "identifier == 'toggle-local-runtime' AND enabled == true AND label == '连接'")).firstMatch
        guard readyForTouch(connect, in: app) else {
            capture("Reconnect-not-ready", app: app)
            return XCTFail("No enabled reconnect switch at \(toggle.frame)")
        }
        XCTAssertEqual(connection.label, "未连接")
        connect.tap()
        XCTAssertTrue(badge.waitForExistence(timeout: 10))
        XCTAssertTrue(badge.label.hasPrefix("本地监听地址 127.0.0.1:"))
        let endpoint = badge.label
        if wide {
            device.orientation = .portrait
            XCTAssertTrue(app.buttons["home-规则"].firstMatch.waitForExistence(timeout: 10))
            XCTAssertEqual(badge.label, endpoint)
        }
        XCTAssertEqual(toggle.label, "断开")
        capture("Portable-reconnected", app: app)
        print("CN_SWITCH_GEOMETRY_SINGLE_DISCONNECT_RECONNECT_OK")

        try selectTab("工具", in: app)
        try tapEnabled("phone-tool-诊断", in: app)
        let state = app.staticTexts["kernel-block-state"].firstMatch
        let scope = app.staticTexts["kernel-block-scope"].firstMatch
        XCTAssertTrue(state.waitForExistence(timeout: 10))
        XCTAssertTrue(scope.waitForExistence(timeout: 10))
        XCTAssertEqual(state.label, "内核故障阻断：未开启")
        XCTAssertTrue(app.frame.contains(state.frame) && app.frame.contains(scope.frame))
        XCTAssertTrue(scope.label.contains("不提供系统级断网保护"))
        XCTAssertTrue(scope.label.contains("严格路由"))
        XCTAssertTrue(scope.label.contains("系统可能直连"))
        capture("Portable-kernel-block-diagnostics", app: app)
        print("CN_PORTABLE_KERNEL_BLOCK_DIAGNOSTICS_OK")
    }

    @MainActor
    func testOfflineTemplateAndWholeProfileReviewWithoutSubscription() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--temporary-subscriptions-test", "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
        try selectTab("配置", in: app)
        try tapEnabled("profile-subscriptions", in: app)
        exerciseReviewedDocuments(in: app)
        try tapEnabled("subscriptions-close", in: app)
        XCTAssertTrue(readyForTouch(app.buttons["profile-subscriptions"].firstMatch, in: app))
        XCTAssertFalse(app.staticTexts["profile-counts-summary"].firstMatch.exists)
    }

    @MainActor
    func testNodeSourcesAndRecipeControlsInBothAppearances() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        for (theme, appearance) in [("light", "浅色"), ("dark", "深色")] {
            app.launchArguments = ["--temporary-subscriptions-test", "-client.appearance", appearance]
            app.launch()
            defer { app.terminate() }
            try selectTab("配置", in: app)
            try tapEnabled("profile-subscriptions", in: app)
            let convert = app.buttons["subscriptions-convert"].firstMatch
            XCTAssertTrue(readyForTouch(convert, in: app))
            convert.tap()
            let options = app.scrollViews.containing(.button, identifier: "node-conversion-add").firstMatch
            XCTAssertTrue(readyForTouch(app.buttons["node-conversion-add"].firstMatch, in: app))
            var previous = app.buttons["来源格式，URI / Base64"].firstMatch
            XCTAssertTrue(previous.isSelected)
            for title in ["Quantumult X", "Loon", "逐文件自动识别"] {
                let source = app.buttons["来源格式，" + title].firstMatch
                XCTAssertTrue(readyForTouch(source, in: app))
                XCTAssertTrue(options.frame.contains(source.frame))
                source.tap()
                XCTAssertTrue(source.isSelected)
                XCTAssertFalse(previous.isSelected)
                XCTAssertTrue(app.buttons["目标格式，Clash YAML"].firstMatch.isSelected)
                previous = source
            }
            let recipe = app.buttons["node-conversion-recipe"].firstMatch
            XCTAssertTrue(readyForTouch(recipe, in: app))
            recipe.tap()
            let editor = app.scrollViews.containing(.button, identifier: "node-recipe-load").firstMatch
            for (operation, initial, alternative) in [("flag", "添加旗帜前缀", "移除旗帜前缀"),
                                                       ("deduplicate", "保留首个", "保留末个"),
                                                       ("keep", "端点格式有效，不限", "端点格式有效，是")] {
                let add = app.buttons["node-recipe-add-" + operation].firstMatch
                XCTAssertTrue(readyForTouch(add, in: app))
                XCTAssertTrue(editor.frame.contains(add.frame))
                add.tap()
                let choice = app.buttons[alternative].firstMatch
                XCTAssertTrue(readyForTouch(choice, in: app))
                XCTAssertTrue(editor.frame.contains(choice.frame))
                let original = app.buttons[initial].firstMatch
                XCTAssertTrue(original.isSelected)
                choice.tap()
                XCTAssertTrue(choice.isSelected)
                XCTAssertFalse(original.isSelected)
            }
            let regions = app.textFields["地区代码（英文逗号分隔）"].firstMatch
            XCTAssertTrue(regions.exists && regions.isHittable && editor.frame.contains(regions.frame))
            regions.tap()
            regions.typeText("hk,JP")
            XCTAssertTrue(regions.value as? String == "hk,JP")
            let back = app.buttons["node-recipe-back"].firstMatch
            XCTAssertTrue(readyForTouch(back, in: app))
            back.tap()
            XCTAssertTrue(readyForTouch(previous, in: app))
            XCTAssertTrue(previous.isSelected)
            XCTAssertTrue(app.staticTexts["处理链已启用 / 3 步。仅按步骤排序。"].exists)
            XCTAssertFalse(app.buttons["node-conversion-preview"].firstMatch.isEnabled)
            XCTAssertFalse(app.buttons["node-conversion-confirm"].exists)
            let close = app.buttons["关闭节点转换"].firstMatch
            XCTAssertTrue(readyForTouch(close, in: app))
            close.tap()
            XCTAssertTrue(readyForTouch(app.buttons["subscriptions-convert"].firstMatch, in: app))
            print("CN_IOS_NODE_FILTERS_MENU_OK \(theme)")
        }
    }

    @MainActor
    func testSubscriptionAddressPrivacySwitchRemovalAndProbeConsent() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--temporary-subscriptions-test", "--load-sample", "--start-local-runtime", "-client.takeover", "localPort"]
        app.launch()
        try selectTab("配置", in: app)
        try tapEnabled("profile-subscriptions", in: app)

        // Capture the isolated, empty library before entering even a test address.
        let sources = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'subscription-source-'"))
        let convert = app.buttons["subscriptions-convert"].firstMatch
        XCTAssertTrue(readyForTouch(convert, in: app))
        XCTAssertEqual(sources.count, 0)
        convert.tap()
        let addList = app.buttons["node-conversion-add"].firstMatch
        XCTAssertTrue(readyForTouch(addList, in: app))
        XCTAssertTrue(app.buttons["来源格式，URI / Base64"].firstMatch.isSelected)
        XCTAssertTrue(app.buttons["目标格式，Clash YAML"].firstMatch.isSelected)
        let links = app.buttons["目标格式，URI 列表"].firstMatch
        XCTAssertTrue(readyForTouch(links, in: app))
        links.tap()
        XCTAssertTrue(links.isSelected)
        capture("Node-conversion-empty", app: app)
        let preview = app.buttons["node-conversion-preview"].firstMatch
        let options = app.scrollViews.containing(.button, identifier: "node-conversion-add").firstMatch
        if !preview.exists || preview.frame.isEmpty || !options.frame.contains(preview.frame) { options.swipeUp() }
        XCTAssertTrue(preview.waitForExistence(timeout: 5))
        let viewport = options.frame
        let previewFrame = preview.frame
        XCTAssertTrue(!previewFrame.isEmpty && viewport.contains(previewFrame),
                      "Preview \(previewFrame) outside conversion viewport \(viewport)")
        XCTAssertFalse(preview.isEnabled)
        XCTAssertFalse(app.buttons["选择本地导出文件夹…"].exists)
        XCTAssertFalse(app.buttons["node-conversion-confirm"].exists)
        capture("Node-conversion-preview-disabled", app: app)
        let recipe = app.buttons["node-conversion-recipe"].firstMatch
        XCTAssertTrue(readyForTouch(recipe, in: app))
        recipe.tap()
        XCTAssertTrue(readyForTouch(app.buttons["node-recipe-load"].firstMatch, in: app))
        XCTAssertFalse(app.buttons["node-recipe-clear"].firstMatch.isEnabled)
        let back = app.buttons["node-recipe-back"].firstMatch
        XCTAssertTrue(readyForTouch(back, in: app))
        back.tap()
        XCTAssertTrue(readyForTouch(links, in: app))
        XCTAssertTrue(links.isSelected)
        XCTAssertFalse(preview.isEnabled)
        print("CN_APPLE_NODE_RECIPE_UI_OK")
        let close = app.buttons["关闭节点转换"].firstMatch
        XCTAssertTrue(readyForTouch(close, in: app))
        close.tap()
        XCTAssertTrue(preview.waitForNonExistence(timeout: 5))
        XCTAssertTrue(readyForTouch(convert, in: app))
        XCTAssertEqual(sources.count, 0)
        XCTAssertFalse(app.buttons["session-probes-stop"].exists)
        print("CN_APPLE_NODE_CONVERSION_EMPTY_UI_OK")

        try tapEnabled("session-probes-start", in: app)
        let alert = app.alerts.firstMatch
        XCTAssertTrue(alert.waitForExistence(timeout: 10))
        XCTAssertTrue(alert.buttons["仅本次开启"].exists)
        alert.buttons["取消"].tap()
        XCTAssertTrue(alert.waitForNonExistence(timeout: 10))
        XCTAssertFalse(app.buttons["session-probes-stop"].exists)
        let field = app.secureTextFields["subscription-address"].firstMatch
        let selected = app.staticTexts["subscription-selected"].firstMatch
        @MainActor func enter(_ text: String) throws {
            try tapEnabled("subscriptions-new", in: app)
            XCTAssertTrue(field.waitForExistence(timeout: 10))
            field.tap()
            field.typeText(text)
            try tapEnabled("subscription-add", in: app)
        }
        try enter("http://one.invalid/path")
        let notice = app.staticTexts["subscriptions-notice"].firstMatch
        XCTAssertTrue(notice.waitForExistence(timeout: 10))
        XCTAssertTrue(notice.label.contains("HTTPS"))
        XCTAssertFalse(app.buttons["subscription-add"].firstMatch.isEnabled)
        try tapEnabled("subscription-cancel", in: app)
        try enter("https://one.invalid/path")
        XCTAssertTrue(selected.waitForExistence(timeout: 10))
        let first = selected.label
        let storage = app.staticTexts["subscription-storage"].firstMatch
        XCTAssertTrue(storage.label.contains("仅限本次前台"))
        XCTAssertTrue(app.buttons["subscription-refresh"].firstMatch.isEnabled)
        try enter("https://two.invalid/path")
        XCTAssertTrue(selected.waitForExistence(timeout: 10))
        let second = selected.label
        XCTAssertNotEqual(first, second)
        XCTAssertEqual(sources.count, 2)
        XCTAssertEqual(app.staticTexts.matching(NSPredicate(format: "label CONTAINS '.invalid/path'")).count, 0)
        let original = sources.matching(NSPredicate(format: "label == %@", first)).firstMatch
        original.tap()
        XCTAssertEqual(selected.label, first)
        XCTAssertTrue(original.isSelected)
        try tapEnabled("subscription-remove", in: app)
        XCTAssertTrue(alert.waitForExistence(timeout: 10))
        alert.buttons["确认移除"].tap()
        XCTAssertTrue(original.waitForNonExistence(timeout: 10))
        XCTAssertEqual(selected.label, second)
        XCTAssertEqual(sources.count, 1)
        XCTAssertFalse(app.buttons["subscription-confirm"].exists)
        try tapEnabled("subscriptions-close", in: app)
        XCTAssertTrue(app.staticTexts["profile-counts-summary"].firstMatch.waitForExistence(timeout: 10))
        print("CN_APPLE_SUBSCRIPTIONS_UI_OK")
    }

    @MainActor
    func testRemoteModuleRejectsHTTPAndClearsAddressOnCancel() throws {
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample"]
        app.launch()
        try selectTab("配置", in: app)
        try tapEnabled("profile-modules", in: app)
        try tapEnabled("modules-remote-add", in: app)
        let field = app.secureTextFields["module-url"].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        field.tap()
        field.typeText("http://example.invalid/private-path")
        try tapEnabled("modules-preview", in: app)
        let message = app.staticTexts["modules-message"].firstMatch
        XCTAssertTrue(message.waitForExistence(timeout: 10))
        XCTAssertEqual(message.label, "远程模块校验失败，请检查 HTTPS 地址、网络和模块参数。")
        XCTAssertFalse(app.buttons["modules-confirm"].firstMatch.exists)
        try tapEnabled("modules-cancel", in: app)
        try tapEnabled("modules-remote-add", in: app)
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["modules-preview"].firstMatch.isEnabled)
        XCTAssertFalse(message.exists)
    }

    @MainActor
    func testOfflineModuleImportReviewAndRemoval() throws {
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample"]
        app.launch()
        try selectTab("配置", in: app)
        try tapEnabled("profile-modules", in: app)
        try tapEnabled("modules-add", in: app)
        let source = app.textViews["module-source"].firstMatch
        XCTAssertTrue(source.waitForExistence(timeout: 10))
        source.tap()
        source.typeText("[Rule]\nDOMAIN,office.test,REJECT\n[Map Local]\n^https://a.test/local data=sample status-code=201")
        try tapEnabled("modules-preview", in: app)
        let state = app.staticTexts["module-state-0"].firstMatch
        XCTAssertTrue(state.waitForExistence(timeout: 10))
        XCTAssertEqual(state.label, "已关闭")
        try tapEnabled("modules-confirm", in: app)
        try tapEnabled("module-toggle-0", in: app)
        let enabled = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", "已开启"), object: state)
        XCTAssertEqual(XCTWaiter.wait(for: [enabled], timeout: 10), .completed)
        try tapEnabled("modules-confirm", in: app)
        try tapEnabled("modules-rewrite-inspect", in: app)
        let counts = app.staticTexts["rewrite-counts"].firstMatch
        XCTAssertTrue(counts.waitForExistence(timeout: 10))
        XCTAssertTrue(counts.label.contains("已开启模块 1"))
        XCTAssertTrue(counts.label.contains("本地映射 1 / URL 0 / 头部 0 / 正文 0"))
        let address = app.secureTextFields["rewrite-url"].firstMatch
        XCTAssertTrue(address.waitForExistence(timeout: 10))
        address.tap()
        address.typeText("https://a.test/local")
        try tapEnabled("rewrite-test", in: app)
        let match = app.staticTexts["rewrite-match"].firstMatch
        XCTAssertTrue(match.waitForExistence(timeout: 10))
        XCTAssertEqual(match.label, "本地映射 / 规则索引 0 / 状态码 201")
        address.tap()
        address.typeText("x")
        XCTAssertTrue(match.waitForNonExistence(timeout: 10))
        try tapEnabled("rewrite-back", in: app)
        try tapEnabled("modules-rewrite-inspect", in: app)
        XCTAssertTrue(counts.waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["rewrite-test"].firstMatch.isEnabled)
        XCTAssertFalse(match.exists)
        address.tap()
        address.typeText("ftp://a.test/")
        try tapEnabled("rewrite-test", in: app)
        let error = app.staticTexts["rewrite-error"].firstMatch
        XCTAssertTrue(error.waitForExistence(timeout: 10))
        XCTAssertEqual(error.label, "请检查地址格式和已开启的重写规则。")
        XCTAssertFalse(match.exists)
        try tapEnabled("rewrite-back", in: app)
        let identity = app.staticTexts["module-summary-0"].firstMatch
        XCTAssertTrue(identity.waitForExistence(timeout: 10))
        let expected = identity.label
        XCTAssertTrue(expected.hasPrefix("1 / "))
        let remove = app.buttons["module-remove-0"].firstMatch
        let confirmation = app.buttons["modules-confirm"].firstMatch
        func reviewRemoval() throws {
            XCTAssertTrue(remove.waitForExistence(timeout: 10))
            XCTAssertTrue(remove.isEnabled && remove.isHittable)
            XCTAssertEqual(remove.label, "移除第 1 项")
            XCTAssertGreaterThanOrEqual(min(remove.frame.width, remove.frame.height), minimumTouchExtent)
            XCTAssertTrue(app.frame.contains(remove.frame))
            remove.tap()
            guard confirmation.waitForExistence(timeout: 12) else {
                XCTFail("A single tap did not open removal review")
                throw NSError(domain: "InspectorTests", code: 1)
            }
            XCTAssertEqual(confirmation.label, "确认移除")
            XCTAssertEqual(app.staticTexts["modules-review-title"].firstMatch.label, "移除第 1 项")
            XCTAssertEqual(app.staticTexts["module-removal-summary"].firstMatch.label, expected)
            XCTAssertEqual(app.staticTexts["modules-after-removal"].firstMatch.label, "移除后剩余 0 个本机模块。")
            XCTAssertFalse(app.staticTexts["此配置暂无本机模块。"].firstMatch.exists)
            XCTAssertFalse(remove.exists)
        }
        capture("Module-before-removal", app: app)
        try reviewRemoval()
        capture("Module-removal-review", app: app)
        try tapEnabled("modules-back", in: app)
        try tapEnabled("modules-reload", in: app)
        XCTAssertTrue(state.waitForExistence(timeout: 10))
        XCTAssertEqual(state.label, "已开启")
        XCTAssertEqual(identity.label, expected)
        try reviewRemoval()
        try tapEnabled("modules-confirm", in: app)
        XCTAssertTrue(app.buttons["modules-add"].firstMatch.waitForExistence(timeout: 10))
        XCTAssertFalse(state.exists)
        XCTAssertTrue(app.staticTexts["此配置暂无本机模块。"].firstMatch.exists)
        XCTAssertFalse(app.staticTexts["modules-after-removal"].firstMatch.exists)
        XCTAssertFalse(confirmation.exists)
        capture("Module-after-removal", app: app)
        print("CN_MODULE_SINGLE_TAP_REVIEW_CANCEL_RELOAD_REMOVE_OK")
        XCTAssertFalse(app.buttons["confirm-import-replacement"].firstMatch.exists)
    }

    @MainActor
    func testSourceRestoreReviewCancelAndUndoFromProfilePage() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample", "-client.appearance", "深色"]
        app.launch()
        try selectTab("配置", in: app)
        try tapEnabled("edit-profile-source", in: app)
        let text = app.textViews["source-text"].firstMatch
        XCTAssertTrue(text.waitForExistence(timeout: 10))
        let initial = try XCTUnwrap(text.value as? String)
        XCTAssertFalse(initial.isEmpty)
        text.tap()
        text.typeText("changed")
        let restore = app.buttons["source-restore-original"].firstMatch
        XCTAssertTrue(readyForTouch(restore, in: app))
        XCTAssertFalse(text.value as? String == initial)
        restore.tap()
        XCTAssertTrue(restore.waitForNonExistence(timeout: 5))
        XCTAssertTrue(text.value as? String == initial)
        try tapEnabled("source-toggle-rules", in: app)
        let field = app.textFields["rule-input"].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        field.tap()
        field.typeText("DOMAIN,example.test,REJECT")
        try tapEnabled("rule-insert", in: app)
        XCTAssertTrue(app.buttons["rule-row-7"].firstMatch.waitForExistence(timeout: 10))
        try tapEnabled("source-preview", in: app)
        let range = app.staticTexts["profile-source-range"].firstMatch
        let origin = app.staticTexts["profile-source-origin"].firstMatch
        let confirm = app.buttons["confirm-import-replacement"].firstMatch
        XCTAssertTrue(confirm.waitForExistence(timeout: 10))
        XCTAssertEqual(origin.label, "原文对照 / 编辑草稿")
        XCTAssertTrue(range.label.contains("原版共") && range.label.contains("新版共"))
        XCTAssertFalse(range.label.contains("example.test"))
        XCTAssertLessThanOrEqual(range.frame.maxX, app.frame.maxX)
        try tapEnabled("confirm-import-replacement", in: app)
        let counts = app.staticTexts["profile-counts-summary"].firstMatch
        for cancel in [true, false] {
            try tapEnabled("source-undo-review", in: app)
            XCTAssertTrue(confirm.waitForExistence(timeout: 10))
            XCTAssertEqual(confirm.label, "确认撤销编辑")
            XCTAssertEqual(origin.label, "原文对照 / 编辑前版本")
            XCTAssertTrue(counts.label.contains("8 条规则"))
            try tapEnabled(cancel ? "discard-import-replacement" : "confirm-import-replacement", in: app)
            XCTAssertTrue(confirm.waitForNonExistence(timeout: 10))
        }
        XCTAssertEqual(counts.label, "5 个节点，4 个策略组，7 条规则")
        XCTAssertFalse(app.buttons["source-undo-review"].firstMatch.exists)
        print("CN_APPLE_PROFILE_REVIEW_UNDO_UI_OK")
    }

    @MainActor
    func testOfflineRuleListInsertionUndoAndComparison() throws {
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample"]
        app.launch()
        try selectTab("配置", in: app)
        tapMakingVisible(app.buttons["edit-profile-source"].firstMatch, in: app)
        let toggle = app.buttons["source-toggle-rules"].firstMatch
        XCTAssertTrue(toggle.waitForExistence(timeout: 10))
        toggle.tap()
        let input = app.textFields["rule-input"].firstMatch
        XCTAssertTrue(input.waitForExistence(timeout: 10))
        input.tap()
        input.typeText("DOMAIN,new.test,REJECT")
        app.buttons["rule-insert"].firstMatch.tap()
        let added = app.buttons["rule-row-7"].firstMatch
        XCTAssertTrue(added.waitForExistence(timeout: 10))
        XCTAssertTrue(added.label.contains("DOMAIN,new.test,REJECT"))
        app.buttons["source-undo-field"].firstMatch.tap()
        XCTAssertTrue(added.waitForNonExistence(timeout: 10))
        XCTAssertTrue(app.buttons["rule-row-0"].firstMatch.waitForExistence(timeout: 10))
        app.buttons["source-preview"].firstMatch.tap()
        let unchanged = app.staticTexts.matching(NSPredicate(format: "identifier == %@ AND label == %@",
            "source-feedback", "配置未修改。")).firstMatch
        XCTAssertTrue(unchanged.waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["confirm-import-replacement"].firstMatch.exists)
    }

    @MainActor
    func testLocalCertificateReviewCancelAndRevokeInTemporaryDirectory() throws {
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--temporary-certificate-test"]
        app.launch()
        if app.frame.width >= 900 {
            try selectTab("MITM", in: app)
        } else {
            try selectTab("增强", in: app)
        }
        // This identifier exists only for the simulator's unique temporary vault.
        XCTAssertFalse(app.buttons["local-ca-create"].exists)
        try tapEnabled("local-ca-test-refresh", in: app)
        try tapEnabled("local-ca-create", in: app)
        let create = app.buttons["local-ca-confirm-create"].firstMatch
        XCTAssertTrue(create.waitForExistence(timeout: 5))
        let window = app.staticTexts["local-ca-review-window"].firstMatch
        XCTAssertTrue(window.label.contains("60 秒"))
        try tapEnabled("local-ca-cancel", in: app)
        XCTAssertTrue(create.waitForNonExistence(timeout: 5))
        try tapEnabled("local-ca-test-refresh", in: app)
        XCTAssertTrue(app.staticTexts["尚未创建本机证书。"].firstMatch.waitForExistence(timeout: 10))
        XCTAssertFalse(app.staticTexts["local-ca-fingerprint"].firstMatch.exists)
        try tapEnabled("local-ca-create", in: app)
        try tapEnabled("local-ca-confirm-create", in: app)
        let fingerprint = app.staticTexts["local-ca-fingerprint"].firstMatch
        XCTAssertTrue(fingerprint.waitForExistence(timeout: 10))
        XCTAssertFalse(app.descendants(matching: .any)["local-ca-warning"].exists)
        let original = fingerprint.label
        XCTAssertNotNil(original.range(of: "^[0-9a-f]{64}$", options: .regularExpression))
        let reviewed = app.staticTexts["local-ca-review-fingerprint"].firstMatch
        @MainActor func openReview() throws {
            let revoke = app.buttons["local-ca-revoke"].firstMatch
            guard revoke.waitForExistence(timeout: 10) else { throw NSError(domain: "MissingRevoke", code: 1) }
            if !revoke.isHittable { app.swipeUp() }
            guard revoke.isHittable && revoke.isEnabled else {
                XCTFail("Revoke button not tappable at \(revoke.frame) in \(app.frame)")
                throw NSError(domain: "HiddenRevoke", code: 1)
            }
            revoke.tap()
            guard reviewed.waitForExistence(timeout: 10) else {
                let controls = app.buttons.allElementsBoundByIndex.map(\.identifier).filter { $0.hasPrefix("local-ca-") }
                XCTFail("Missing reviewed fingerprint; controls: \(controls)")
                throw NSError(domain: "MissingCertificateReview", code: 1)
            }
            XCTAssertEqual(reviewed.label, original)
            XCTAssertTrue(window.label.contains("60 秒"))
        }
        try openReview()
        try tapEnabled("local-ca-cancel", in: app)
        XCTAssertTrue(reviewed.waitForNonExistence(timeout: 5))
        try tapEnabled("local-ca-test-refresh", in: app)
        try openReview()
        try tapEnabled("local-ca-confirm-revoke", in: app)
        XCTAssertTrue(app.staticTexts["local-ca-revoked"].firstMatch.waitForExistence(timeout: 10))
        XCTAssertEqual(fingerprint.label, original)
        XCTAssertFalse(app.buttons["local-ca-revoke"].exists)
        XCTAssertTrue(app.buttons["local-ca-create"].exists)
    }

    @MainActor
    func testBackupDocumentPickersCancelWithoutReplacingTheSession() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US", "-client.takeover", "localPort"]
        app.launch()
        try selectTab("配置", in: app)
        try tapEnabled("profile-import-starter", in: app)
        try tapEnabled("profile-import-confirm", in: app)
        let counts = app.staticTexts["profile-counts-summary"].firstMatch
        XCTAssertTrue(counts.waitForExistence(timeout: 10))
        let before = counts.label
        try tapEnabled("profile-settings", in: app)
        for id in ["backup-create", "backup-restore"] {
            let button = app.buttons[id].firstMatch
            XCTAssertTrue(button.waitForExistence(timeout: 10))
            for _ in 0..<4 where !button.isHittable { app.swipeUp() }
            XCTAssertTrue(button.isHittable && button.isEnabled)
            XCTAssertGreaterThanOrEqual(button.frame.height, minimumTouchExtent)
            capture(id + "-entry", app: app)
            button.tap()
            let cancel = app.buttons["Cancel"].firstMatch
            XCTAssertTrue(cancel.waitForExistence(timeout: 40))
            XCTAssertTrue(cancel.wait(for: \.isHittable, toEqual: true, timeout: 10))
            capture(id + "-picker", app: app)
            cancel.tap()
            XCTAssertTrue(cancel.waitForNonExistence(timeout: 10))
            XCTAssertTrue(button.wait(for: \.isHittable, toEqual: true, timeout: 10))
            XCTAssertFalse(app.secureTextFields["backup-password"].firstMatch.exists)
            XCTAssertFalse(app.buttons["sync-confirm"].firstMatch.exists)
        }
        let open = app.buttons["preferences-open"].firstMatch
        XCTAssertTrue(open.waitForExistence(timeout: 10))
        tapMakingVisible(open, in: app)
        let route = app.buttons["preference-mode"].firstMatch
        let restore = app.buttons["preferences-import"].firstMatch
        XCTAssertTrue(route.wait(for: \.isHittable, toEqual: true, timeout: 10))
        XCTAssertFalse(route.isSelected)
        XCTAssertTrue(restore.exists && !restore.isEnabled)
        XCTAssertFalse(app.buttons["preferences-export"].firstMatch.isEnabled)
        for name in ["mode", "ipv6", "dns.ipv6", "dns.enhanced-mode", "dns.x-clashnext-exclude-simple-hostnames"] {
            let choice = app.buttons["preference-" + name].firstMatch
            XCTAssertTrue(choice.exists)
            XCTAssertGreaterThanOrEqual(choice.frame.height, minimumTouchExtent)
        }
        route.tap()
        XCTAssertTrue(route.isSelected && restore.isEnabled && restore.isHittable)
        XCTAssertFalse(app.buttons["preference-ipv6"].firstMatch.isSelected)
        capture("Preferences-selected", app: app)
        restore.tap()
        let cancel = app.buttons["Cancel"].firstMatch
        XCTAssertTrue(cancel.wait(for: \.isHittable, toEqual: true, timeout: 10))
        cancel.tap()
        XCTAssertTrue(cancel.waitForNonExistence(timeout: 10))
        XCTAssertTrue(route.isSelected)
        XCTAssertFalse(app.secureTextFields["backup-password"].firstMatch.exists)
        let network = app.buttons["preferences-network"].firstMatch
        tapMakingVisible(network, in: app)
        let address = app.textFields["sync-endpoint"].firstMatch
        XCTAssertTrue(address.wait(for: \.isHittable, toEqual: true, timeout: 10))
        XCTAssertEqual(address.label, "偏好文件 HTTPS 地址")
        let pull = app.buttons["preferences-pull"].firstMatch
        XCTAssertTrue(pull.exists && !pull.isEnabled)
        XCTAssertFalse(app.buttons["preferences-push"].firstMatch.isEnabled)
        capture("Preferences-network", app: app)
        let s3 = app.segmentedControls.buttons["S3"].firstMatch
        XCTAssertTrue(s3.isHittable)
        s3.tap()
        let key = app.textFields["sync-key"].firstMatch
        XCTAssertTrue(key.waitForExistence(timeout: 10))
        XCTAssertEqual(key.label, "偏好对象键")
        XCTAssertFalse(pull.isEnabled)
        try tapEnabled("preferences-back", in: app)
        XCTAssertTrue(route.wait(for: \.isHittable, toEqual: true, timeout: 10))
        XCTAssertTrue(route.isSelected && restore.isEnabled)
        XCTAssertFalse(key.exists)
        print("CN_APPLE_PREFERENCE_NETWORK_FORM_OK")
        try tapEnabled("preferences-close", in: app)
        XCTAssertTrue(route.waitForNonExistence(timeout: 5))
        let back = app.buttons["返回配置"].firstMatch
        XCTAssertTrue(back.isHittable)
        XCTAssertGreaterThan(back.frame.width, back.frame.height)
        capture("Preferences-return", app: app)
        try tapEnabled("返回配置", in: app)
        XCTAssertTrue(counts.waitForExistence(timeout: 10))
        XCTAssertEqual(counts.label, before)
        XCTAssertFalse(app.staticTexts["local-runtime-active-badge"].firstMatch.exists)
        print("CN_APPLE_BACKUP_PICKERS_CANCEL_OK")
        print("CN_APPLE_PREFERENCE_PICKER_CANCEL_OK")
    }

    @MainActor
    func testSyncFormClearsOldPasswordsBeforeAccountChangeCanPull() throws {
        continueAfterFailure = false
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launch()
        if app.frame.width >= 900 { try selectTab("设置", in: app) }
        else { try tapEnabled("home-settings", in: app) }
        let disclosure = app.buttons["manual-profile-sync"].firstMatch
        XCTAssertTrue(disclosure.waitForExistence(timeout: 10))
        XCTAssertGreaterThanOrEqual(disclosure.frame.height, minimumTouchExtent)
        disclosure.tap()
        let endpoint = app.textFields["sync-endpoint"].firstMatch
        guard endpoint.waitForExistence(timeout: 10) else {
            capture("Sync-empty-not-presented", app: app)
            return XCTFail("Missing WebDAV endpoint after expanding the form")
        }
        XCTAssertEqual(app.buttons.matching(identifier: "manual-profile-sync").count, 1)
        XCTAssertEqual(disclosure.value as? String, "已展开")
        XCTAssertTrue(endpoint.wait(for: \.isHittable, toEqual: true, timeout: 10))
        XCTAssertEqual(endpoint.label, "HTTPS 文件地址")
        let labels = [("sync-account", "用户名"), ("sync-secret", "服务密码"), ("sync-password", "同步加密口令")]
        for (id, name) in labels {
            let matches = app.secureTextFields.matching(identifier: id)
            XCTAssertEqual(matches.count, 1, id)
            XCTAssertEqual(matches.firstMatch.label, name)
        }
        let last = app.secureTextFields["sync-password"].firstMatch
        XCTAssertTrue(last.isHittable)
        if app.frame.width < 900 {
            XCTAssertLessThanOrEqual(last.frame.maxY, app.buttons["配置"].firstMatch.frame.minY)
        }
        capture("Sync-empty-expanded", app: app)
        endpoint.tap()
        endpoint.typeText("https://storage.example.invalid:8443/backup.cns\n")
        let pull = app.buttons["sync-pull"].firstMatch
        let destination = app.staticTexts["sync-destination"].firstMatch
        XCTAssertTrue(pull.waitForExistence(timeout: 10))
        XCTAssertFalse(pull.isEnabled)
        // Synthetic input only. Do not trigger a request or capture populated fields.
        for (id, name) in labels {
            let field = app.secureTextFields[id].firstMatch
            XCTAssertTrue(field.waitForExistence(timeout: 10), id)
            XCTAssertTrue(field.isHittable, id)
            XCTAssertGreaterThanOrEqual(field.frame.height, minimumTouchExtent)
            // Return must move focus from the endpoint to the account and then
            // to the service password. Also tap the final field directly.
            if id == "sync-password" { field.tap() }
            field.typeText(id == "sync-secret" ? "demo" : "demo\n")
            XCTAssertEqual(field.label, name)
        }
        XCTAssertTrue(pull.wait(for: \.isEnabled, toEqual: true, timeout: 10))
        XCTAssertTrue(destination.waitForExistence(timeout: 10))
        XCTAssertTrue(destination.label.contains("storage.example.invalid:8443"))
        XCTAssertFalse(destination.label.contains("backup.cns"))
        let user = app.secureTextFields["sync-account"].firstMatch
        XCTAssertTrue(user.isHittable)
        user.tap()
        XCTAssertFalse(pull.isEnabled, "An account being edited must not authorize the previous request")
        XCTAssertFalse(destination.exists)
        print("CN_APPLE_SYNC_ACCOUNT_FOCUS_REVOKED")
        user.typeText("2")
        XCTAssertTrue(destination.waitForNonExistence(timeout: 10))
        XCTAssertFalse(pull.isEnabled)
        disclosure.tap()
        XCTAssertTrue(endpoint.waitForNonExistence(timeout: 10))
        XCTAssertEqual(disclosure.value as? String, "已收起")
        print("CN_APPLE_SYNC_ACCOUNT_CHANGE_REVOKED")
    }

    @MainActor
    func testLocalOverridePreviewRestartAndInheritance() throws {
        XCUIDevice.shared.orientation = .portrait
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample"]
        func open() throws {
            app.launch()
            if app.frame.width >= 900 {
                try selectTab("设置", in: app)
            } else {
                try selectTab("配置", in: app)
                try tapEnabled("profile-settings", in: app)
            }
            try tapEnabled("network-open-overrides", in: app)
            try tapEnabled("runtime-overrides", in: app)
            XCTAssertTrue(app.textFields["override-mixed-port"].firstMatch.waitForExistence(timeout: 10))
        }
        let selected = app.buttons.matching(NSPredicate(format: "selected == true AND enabled == true"))
        func selectOverride(_ id: String) throws {
            let button = app.buttons[id].firstMatch
            guard readyForTouch(button, in: app, timeout: 12) else {
                XCTFail("Override is not actionable: \(id)")
                throw NSError(domain: "InspectorTests", code: 1)
            }
            XCTAssertTrue(app.frame.contains(button.frame))
            XCTAssertGreaterThanOrEqual(button.frame.height, minimumTouchExtent)
            button.tap()
            XCTAssertTrue(button.isSelected, id)
        }
        func save(local: Bool) throws {
            try tapEnabled("overrides-preview", in: app)
            let lan = app.descendants(matching: .any)["override-preview-局域网访问"].firstMatch
            let log = app.descendants(matching: .any)["override-preview-日志级别"].firstMatch
            XCTAssertTrue(lan.waitForExistence(timeout: 10))
            let readings = app.descendants(matching: .any)
            for (id, expected) in [("override-launch-port", "系统分配"), ("override-launch-mtu", "1500"),
                                   ("override-launch-sniff", "开启")] {
                let entry = readings[id].firstMatch
                XCTAssertEqual(entry.value as? String, expected, id)
                XCTAssertTrue(app.frame.contains(entry.frame), id)
                XCTAssertGreaterThan(entry.frame.height, 0, id)
            }
            let access = try XCTUnwrap(lan.value as? String)
            let level = try XCTUnwrap(log.value as? String)
            if local {
                XCTAssertEqual(access, "本机 / 仅本机")
                XCTAssertEqual(level, "本机 / 警告")
                capture("Local-pinned-preview", app: app)
            } else {
                XCTAssertTrue(access.hasPrefix("继承 / "))
                XCTAssertTrue(level.hasPrefix("继承 / "))
            }
            let button = app.buttons["overrides-save"].firstMatch
            guard readyForTouch(button, in: app, timeout: 12) else {
                capture("Local-save-unavailable", app: app)
                throw NSError(domain: "MissingOverrideSave", code: 1)
            }
            button.tap()
            let message = app.staticTexts["overrides-message"].firstMatch
            let saved = XCTNSPredicateExpectation(
                predicate: NSPredicate(format: "exists == true AND label == %@", "已保存到本机。"), object: message)
            guard XCTWaiter.wait(for: [saved], timeout: 10) == .completed else {
                capture(local ? "Local-save-refused" : "Local-inherit-refused", app: app)
                throw NSError(domain: "MissingOverrideSaveReceipt", code: 1)
            }
            XCTAssertEqual(message.label, "已保存到本机。")
            XCTAssertFalse(button.exists)
            XCTAssertTrue(app.buttons["overrides-preview"].firstMatch.isEnabled)
            let source = local ? "警告" : "跟随订阅"
            XCTAssertTrue(selected["override-log-level-" + source].firstMatch.exists)
            XCTAssertTrue(selected["override-allow-lan-" + (local ? "仅本机" : "跟随订阅")].firstMatch.exists)
            if !local { capture("Local-inherited-saved", app: app) }
            print("CN_OVERRIDE_SINGLE_SAVE_READBACK_OK \(source)")
        }
        try open()
        XCTAssertFalse(app.buttons["override-allow-lan-开启"].firstMatch.exists)
        try selectOverride("override-allow-lan-仅本机")
        try selectOverride("override-log-level-警告")
        XCTAssertTrue(app.buttons["override-allow-lan-仅本机"].firstMatch.isSelected)
        XCTAssertEqual(app.buttons["override-log-level-警告"].firstMatch.label, "日志级别，警告")
        capture("Local-log-level", app: app)
        try save(local: true)
        app.terminate()
        try open()
        XCTAssertTrue(app.buttons["override-log-level-警告"].firstMatch.isSelected)
        XCTAssertTrue(app.buttons["override-allow-lan-仅本机"].firstMatch.isSelected)
        capture("Local-restarted", app: app)
        try selectOverride("override-allow-lan-跟随订阅")
        XCTAssertTrue(app.buttons["override-log-level-警告"].firstMatch.isSelected)
        try tapEnabled("overrides-inherit", in: app)
        try save(local: false)
        // A reload that leaves the saved draft on screen is indistinguishable
        // from a no-op. Change both fields without saving and require a fresh read.
        try selectOverride("override-log-level-警告")
        try selectOverride("override-allow-lan-仅本机")
        XCTAssertTrue(selected["override-log-level-警告"].waitForExistence(timeout: 12))
        XCTAssertTrue(selected["override-allow-lan-仅本机"].waitForExistence(timeout: 12))
        try tapEnabled("overrides-reload", in: app)
        // The save message is cleared after the asynchronous read, not on tap.
        // Ask XCTest for each combined state in one accessibility snapshot.
        XCTAssertTrue(app.staticTexts["overrides-message"].firstMatch.waitForNonExistence(timeout: 12))
        XCTAssertTrue(selected["override-log-level-跟随订阅"].waitForExistence(timeout: 12))
        XCTAssertTrue(selected["override-allow-lan-跟随订阅"].waitForExistence(timeout: 12))
        XCTAssertFalse(selected["override-log-level-警告"].exists)
        XCTAssertFalse(selected["override-allow-lan-仅本机"].exists)
        capture("Local-inherited", app: app)
        print("CN_OVERRIDE_SELECTION_PREVIEW_RESTART_INHERIT_OK")
        print("CN_APPLE_OVERRIDE_LAUNCH_PARAMETERS_OK")
    }

    @MainActor
    private func exercisePicker(in app: XCUIApplication, captureName: String) -> Bool {
        let openProfile = app.buttons["open-profile-button"].firstMatch
        let cancelButton = app.buttons["Cancel"].firstMatch
        tapMakingVisible(openProfile, in: app)
        // A tap can miss before the profile page finishes its transition.
        if !cancelButton.waitForExistence(timeout: 8), openProfile.isHittable {
            openProfile.tap()
        }
        guard cancelButton.waitForExistence(timeout: 40) else {
            capture("\(captureName)-timeout", app: app)
            XCTFail("Missing document picker Cancel button\n\(app.debugDescription)")
            return false
        }
        guard cancelButton.wait(for: \.isHittable, toEqual: true, timeout: 10) else {
            capture("\(captureName)-not-interactive", app: app)
            XCTFail("The document picker appeared without an interactive Cancel button")
            return false
        }
        capture(captureName, app: app)
        cancelButton.tap()
        // iPad can still expose the underlying profile controls during dismissal.
        // Only tap again if the picker is still interactive and the host is covered.
        if !cancelButton.waitForNonExistence(timeout: 5), cancelButton.isHittable, !openProfile.isHittable {
            cancelButton.tap()
        }
        guard cancelButton.waitForNonExistence(timeout: 10),
              openProfile.wait(for: \.isHittable, toEqual: true, timeout: 10) else {
            capture("\(captureName)-dismissal-timeout", app: app)
            XCTFail("Cancel did not return control to the profile page")
            return false
        }
        return true
    }
}
