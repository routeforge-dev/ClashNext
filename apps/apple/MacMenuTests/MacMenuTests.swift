import AppKit
import Network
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
    private func listener(_ badge: XCUIElement) throws -> UInt16 {
        let endpoint = try XCTUnwrap(badge.value as? String, badge.debugDescription)
        let prefix = "本地监听地址 127.0.0.1:"
        XCTAssertTrue(endpoint.hasPrefix(prefix))
        let port = try XCTUnwrap(UInt16(endpoint.dropFirst(prefix.count)))
        XCTAssertGreaterThan(port, 0)
        return port
    }

    @MainActor
    private func requireListener(_ port: UInt16, accepting: Bool) throws {
        // Constrain the probe to the sample's displayed loopback port. A timeout
        // or a permission failure is not evidence that the listener stopped.
        let connection = NWConnection(host: "127.0.0.1", port: try XCTUnwrap(NWEndpoint.Port(rawValue: port)), using: .tcp)
        let result = XCTestExpectation(description: "Loopback \(port) accepting: \(accepting)")
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                XCTAssertTrue(accepting, "Port \(port) still accepts connections")
            case .waiting(.posix(.ECONNREFUSED)), .failed(.posix(.ECONNREFUSED)):
                XCTAssertFalse(accepting, "Port \(port) refused the connection")
            case .waiting(let error), .failed(let error):
                XCTFail("Loopback probe: \(error)")
            default: return
            }
            result.fulfill()
        }
        connection.start(queue: .main)
        defer { connection.cancel() }
        XCTAssertEqual(XCTWaiter.wait(for: [result], timeout: 5), .completed)
    }

    @MainActor
    private func requireSwitch(_ button: XCUIElement, action: String) {
        XCTAssertTrue(button.waitForExistence(timeout: 5))
        XCTAssertTrue(button.isEnabled)
        XCTAssertTrue(button.title == action || button.label == action, "\(action): \(button.debugDescription)")
    }

    @MainActor
    private func capture(_ shot: XCUIScreenshot, _ name: String) {
        let attachment = XCTAttachment(screenshot: shot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    @MainActor
    func testProfileComparisonShowsSourceRangeWithoutPrintingSampleContent() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["--load-sample", "-client.appearance", "浅色"]
        app.launch()
        defer { app.terminate() }
        let rail = app.scrollViews["主导航"].firstMatch
        let profiles = rail.buttons["配置"].firstMatch
        XCTAssertTrue(profiles.waitForExistence(timeout: 10))
        if !profiles.isHittable { rail.scroll(byDeltaX: 0, deltaY: -300) }
        XCTAssertTrue(profiles.isHittable)
        profiles.click()
        let pane = app.scrollViews.containing(.button, identifier: "open-profile-button").firstMatch
        XCTAssertTrue(pane.buttons["edit-profile-source"].firstMatch.waitForExistence(timeout: 10))
        // The origin is an accessibility heading, not necessarily AXStaticText.
        // Reveal the comparison below the profile actions, not the navigation rail.
        let origin = pane.descendants(matching: .any)["profile-source-origin"].firstMatch
        let range = pane.staticTexts["profile-source-range"].firstMatch
        for _ in 0..<6 {
            if range.exists && pane.frame.contains(range.frame) { break }
            pane.scroll(byDeltaX: 0, deltaY: -max(120, pane.frame.height / 3))
        }
        XCTAssertTrue(origin.waitForExistence(timeout: 10))
        let title = "原文对照 / 示例修订版"
        XCTAssertTrue(origin.value as? String == title || origin.label == title || origin.title == title)
        XCTAssertTrue(range.exists && pane.frame.contains(range.frame))
        let reading = try XCTUnwrap(range.value as? String)
        XCTAssertTrue(reading.contains("首处差异") && reading.contains("原版共") && reading.contains("新版共"))
        XCTAssertFalse(reading.contains("198.51.100"))
        XCTAssertFalse(app.buttons["confirm-import-replacement"].firstMatch.exists)
        capture(range.screenshot(), "sample-source-range")
        print("CN_MAC_SOURCE_RANGE_REVIEW_UI_OK")
    }

    @MainActor
    func testNetworkEnhancementReadsAndControlsTheCurrentConnection() {
        exerciseNetworkEnhancement()
    }

    @MainActor
    func testIsolatedDNSModesConsentAndClearWithoutProfile() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-client.takeover", "localPort", "--temporary-subscriptions-test"]
        app.launch()
        defer { app.terminate() }
        let rail = app.scrollViews["主导航"].firstMatch
        let dns = rail.buttons["DNS"].firstMatch
        XCTAssertTrue(dns.waitForExistence(timeout: 10))
        XCTAssertTrue(dns.isEnabled && dns.isHittable)
        dns.click()
        try exerciseDNSLab(in: app) { name in
            let control = switch name {
            case "groups": "network-open-routing"
            case "measure-offline": "measure-close"
            default: "dns-lab-close"
            }
            let window = app.windows.containing(.button, identifier: control).firstMatch
            capture(window.screenshot(), "DNS-lab-" + name)
        }
        print("CN_MAC_DNS_LAB_OFFLINE_GROUPS_REDIR_FAKE_CAPTURE_CLEAR_OK")
    }

    @MainActor
    func testEmptyNodeConversionReturnsToSubscriptions() {
        continueAfterFailure = false
        let app = XCUIApplication()
        for (theme, appearance) in [("light", "浅色"), ("dark", "深色")] {
            app.launchArguments = ["-client.appearance", appearance, "--temporary-subscriptions-test"]
            app.launch()
            defer { app.terminate() }
            let rail = app.scrollViews["主导航"].firstMatch
            let subscriptions = rail.buttons["订阅"].firstMatch
            XCTAssertTrue(subscriptions.waitForExistence(timeout: 10))
            if !subscriptions.isHittable { rail.scroll(byDeltaX: 0, deltaY: -300) }
            XCTAssertTrue(subscriptions.isHittable)
            subscriptions.click()
            let sources = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'subscription-source-'"))
            let convert = app.buttons["subscriptions-convert"].firstMatch
            XCTAssertTrue(convert.waitForExistence(timeout: 5))
            XCTAssertTrue(convert.isEnabled && convert.isHittable)
            XCTAssertEqual(sources.count, 0)
            convert.click()
            let addList = app.buttons["node-conversion-add"].firstMatch
            XCTAssertTrue(addList.waitForExistence(timeout: 5))
            XCTAssertTrue(addList.isEnabled && addList.isHittable)
            let window = app.windows.containing(.button, identifier: "node-conversion-add").firstMatch
            capture(window.screenshot(), "node-conversion-" + theme)
            for title in ["Quantumult X", "Loon", "逐文件自动识别"] {
                let source = app.buttons["来源格式，" + title].firstMatch
                XCTAssertTrue(source.exists && source.isEnabled && source.isHittable)
                XCTAssertTrue(window.frame.contains(source.frame))
                XCTAssertGreaterThanOrEqual(source.frame.height, 44)
                source.click()
            }
            let preview = app.buttons["node-conversion-preview"].firstMatch
            XCTAssertTrue(preview.exists)
            XCTAssertFalse(preview.isEnabled)
            XCTAssertFalse(app.buttons["选择本地导出文件夹…"].exists)
            XCTAssertFalse(app.buttons["node-conversion-confirm"].exists)
            let recipe = app.buttons["node-conversion-recipe"].firstMatch
            XCTAssertTrue(recipe.isHittable && recipe.isEnabled)
            recipe.click()
            let keep = app.buttons["node-recipe-add-keep"].firstMatch
            XCTAssertTrue(keep.waitForExistence(timeout: 5))
            XCTAssertTrue(keep.isEnabled && keep.isHittable)
            let editor = app.windows.containing(.button, identifier: "node-recipe-back").firstMatch
            for id in ["node-recipe-add-flag", "node-recipe-add-deduplicate"] {
                let action = app.buttons[id].firstMatch
                XCTAssertTrue(action.exists && action.isEnabled && action.isHittable)
                XCTAssertTrue(editor.frame.contains(action.frame))
            }
            keep.click()
            XCTAssertTrue(app.buttons["node-recipe-step-1"].firstMatch.waitForExistence(timeout: 5))
            XCTAssertTrue(app.buttons["node-recipe-clear"].firstMatch.isEnabled)
            let regions = app.textFields["地区代码（英文逗号分隔）"].firstMatch
            XCTAssertTrue(regions.exists && regions.isHittable)
            let valid = app.buttons["端点格式有效，是"].firstMatch
            XCTAssertTrue(valid.exists && valid.isEnabled && valid.isHittable)
            valid.click()
            regions.click()
            regions.typeText("hk,JP")
            XCTAssertTrue(regions.value as? String == "hk,JP")
            let back = app.buttons["node-recipe-back"].firstMatch
            XCTAssertTrue(back.isHittable)
            back.click()
            XCTAssertTrue(preview.waitForExistence(timeout: 5))
            XCTAssertFalse(preview.isEnabled)
            print("CN_MAC_NODE_RECIPE_UI_OK \(theme)")
            print("CN_MAC_NODE_FILTERS_MENU_OK \(theme)")
            let close = app.buttons["关闭节点转换"].firstMatch
            XCTAssertTrue(close.isHittable)
            close.click()
            XCTAssertTrue(addList.waitForNonExistence(timeout: 5))
            XCTAssertTrue(convert.waitForExistence(timeout: 5))
            XCTAssertTrue(convert.isEnabled && convert.isHittable)
            XCTAssertEqual(sources.count, 0)
            print("CN_MAC_NODE_CONVERSION_EMPTY_UI_OK \(theme)")
            exerciseReviewedDocuments(in: app)
        }
    }

    @MainActor
    func testWrappedNodeTilesKeepTheirFullNameAndSelectTheRightReadout() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        let names = ["示例 · 新加坡 Hysteria2", "示例 · 洛杉矶 Trojan", "示例 · 东京 VLESS"]
        for (theme, appearance) in [("light", "浅色"), ("dark", "深色")] {
            app.launchArguments = ["-client.appearance", appearance, "-client.takeover", "localPort",
                                   "--load-sample", "--start-local-runtime", "--review-page", "nodes"]
            app.launch()
            defer { app.terminate() }
            let window = app.windows.containing(.button, identifier: "cell-" + names[0]).firstMatch
            // A SwiftUI heading is not necessarily an AXStaticText on macOS.
            let readout = window.descendants(matching: .any)["node-readout-name"].firstMatch
            let badge = window.descendants(matching: .any)["node-readout-protocol"].firstMatch
            for (index, name) in names.enumerated() {
                let cell = window.buttons["cell-" + name].firstMatch
                XCTAssertTrue(cell.waitForExistence(timeout: 20))
                XCTAssertTrue(cell.isHittable, cell.debugDescription)
                XCTAssertGreaterThanOrEqual(cell.frame.height, 108)
                cell.click()
                let matches = NSPredicate(format: "exists == true AND (value == %@ OR label == %@ OR title == %@)", name, name, name)
                let expected = XCTNSPredicateExpectation(predicate: matches, object: readout)
                let result = XCTWaiter.wait(for: [expected], timeout: 10)
                capture(window.screenshot(), "node-selection-\(index)-\(theme)")
                XCTAssertEqual(result, .completed, "\(name): \(readout.debugDescription)")
                XCTAssertGreaterThan(readout.frame.minX, cell.frame.maxX)
                XCTAssertTrue(window.frame.contains(readout.frame))
                let proto = try XCTUnwrap(name.split(separator: " ").last.map(String.init))
                XCTAssertTrue(badge.exists && (badge.label == proto || badge.title == proto || badge.value as? String == proto))
                XCTAssertGreaterThanOrEqual(badge.frame.minY, readout.frame.maxY)
                XCTAssertTrue(window.frame.contains(badge.frame))
            }
            print("Node grid / \(appearance): selected three live tiles, complete names in readout above protocol badges")
        }
    }

    @MainActor
    func testTrafficRangeKeepsOnlyRecordedDays() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        for (theme, appearance) in [("light", "浅色"), ("dark", "深色")] {
            app.launchArguments = ["-client.appearance", appearance, "-client.takeover", "localPort",
                                   "--load-sample", "--start-local-runtime", "--review-page", "traffic"]
            app.launch()
            defer { app.terminate() }
            let today = app.buttons["daily-today"].firstMatch
            let week = app.buttons["daily-week"].firstMatch
            XCTAssertTrue(today.waitForExistence(timeout: 25))
            XCTAssertTrue(today.isHittable && week.isHittable)
            XCTAssertGreaterThanOrEqual(week.frame.height, 32)
            week.click()
            let day = app.buttons["daily-day-0"].firstMatch
            XCTAssertTrue(day.waitForExistence(timeout: 5))
            XCTAssertTrue(day.isHittable)
            XCTAssertFalse(app.buttons["daily-hour-0"].exists)
            let window = app.windows.containing(.button, identifier: "daily-week").firstMatch
            XCTAssertLessThan(day.frame.width, window.frame.width / 2)
            day.click()
            let selection = app.descendants(matching: .any)["daily-selection"].firstMatch
            XCTAssertTrue(selection.waitForExistence(timeout: 5))
            let reading = selection.value as? String ?? selection.label
            XCTAssertTrue(reading.contains("合计") && reading.contains("上传") && reading.contains("下载"), selection.debugDescription)
            capture(window.screenshot(), "traffic-week-" + theme)
            today.click()
            XCTAssertTrue(selection.waitForNonExistence(timeout: 5))
            XCTAssertTrue(app.buttons["daily-hour-0"].firstMatch.waitForExistence(timeout: 5))
            XCTAssertFalse(day.exists)
            print("Traffic range / \(theme): opened a recorded day and cleared its reading on return to hours")
        }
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
            let port = try listener(listening)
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
            let block = panel.staticTexts["menu-kernel-block-state"].firstMatch
            requireText("内核故障阻断：未开启", in: block)
            XCTAssertFalse(panel.staticTexts["kernel-block-warning"].exists)
            requireText("当前模式 / 规则", in: mode)
            let policy = panel.staticTexts["menu-policy"].firstMatch
            requireText("节点选择 › 自动选择", in: policy)
            XCTAssertTrue(panel.descendants(matching: .any)["menu-member"].firstMatch.waitForExistence(timeout: 5))
            let shot = panel.screenshot()
            capture(shot, "menu-" + theme)
            // The popover has its own presentation. Do not infer the panel's
            // appearance from the launch argument or the main window.
            let pixels = try XCTUnwrap(NSBitmapImageRep(data: shot.pngRepresentation))
            // Sample the clear right gutter, outside the readings, divider and scrollbar.
            let x = pixels.pixelsWide * 9 / 10
            let y = pixels.pixelsHigh / 2
            let background = try XCTUnwrap(pixels.colorAt(x: x, y: y)?.usingColorSpace(.sRGB))
            if theme == "light" { XCTAssertGreaterThan(background.redComponent, 0.85) }
            else { XCTAssertLessThan(background.redComponent, 0.20) }

            let window = app.windows.containing(.staticText, identifier: "connection-state").firstMatch
            @MainActor func captureWindow(_ name: String) throws {
                let screen = try XCTUnwrap(NSScreen.screens.first)
                let bounds = CGRect(origin: .zero, size: screen.frame.size).insetBy(dx: -1, dy: -1)
                let shot = window.screenshot()
                capture(shot, name + "-window-" + theme)
                let frame = window.frame
                XCTAssertTrue(bounds.contains(frame), "\(name): \(frame) outside \(bounds)")
                let bitmap = try XCTUnwrap(NSBitmapImageRep(data: shot.pngRepresentation))
                XCTAssertEqual(CGFloat(bitmap.pixelsWide), frame.width * screen.backingScaleFactor, accuracy: 2)
                XCTAssertEqual(CGFloat(bitmap.pixelsHigh), frame.height * screen.backingScaleFactor, accuracy: 2)
                let left = window.buttons["header-open-profile-button"].firstMatch
                let right = window.buttons["跟随系统"].firstMatch
                for edge in [left, right] {
                    XCTAssertTrue(edge.exists && !edge.frame.isEmpty && frame.contains(edge.frame), edge.debugDescription)
                }
                let rail = window.scrollViews["主导航"].firstMatch
                XCTAssertTrue(rail.frame.contains(left.frame), "\(left.frame) outside navigation \(rail.frame)")
                XCTAssertGreaterThanOrEqual(left.frame.width, 44)
                print("Workbench \(theme) / \(name): \(frame), navigation and appearance controls in bounds")
            }
            let windowState = window.staticTexts["connection-state"].firstMatch
            let windowSwitch = window.buttons["toggle-local-runtime"].firstMatch
            let menuState = panel.staticTexts["menu-connection-state"].firstMatch
            let endpoint = panel.staticTexts["menu-local-endpoint"].firstMatch
            let toggle = panel.buttons["toggle-local-runtime"].firstMatch
            let question = panel.staticTexts["menu-disconnect-question"].firstMatch
            let cancel = panel.buttons["menu-disconnect-cancel"].firstMatch
            let confirm = panel.buttons["menu-disconnect-confirm"].firstMatch

            @MainActor func openMenu() {
                item.click()
                XCTAssertTrue(panel.waitForExistence(timeout: 5), app.debugDescription)
            }
            @MainActor func closeMenu() {
                item.click()
                XCTAssertTrue(panel.waitForNonExistence(timeout: 5))
            }
            @MainActor func selectDirect() {
                // Scope actions to the foreground menu, not the window underneath it.
                let direct = panel.buttons["mode-direct"].firstMatch
                XCTAssertTrue(direct.waitForExistence(timeout: 5))
                if !direct.isHittable { panel.scroll(byDeltaX: 0, deltaY: -200) }
                XCTAssertTrue(direct.isHittable)
                direct.click()
                requireText("当前模式 / 直连", in: mode)
                requireText("直连 › DIRECT", in: policy)
                XCTAssertFalse(panel.descendants(matching: .any)["menu-member"].exists)
                requireText("已保存 / 跟随订阅", in: panel.staticTexts["saved-mode-readout"].firstMatch)
                closeMenu()
                requireText("当前模式 / 直连", in: active)
                requireText("已保存 / 跟随订阅", in: saved)
            }
            @MainActor func requestDisconnect() {
                openMenu()
                requireText("已连接", in: menuState)
                requireText("127.0.0.1:\(port)", in: endpoint)
                requireSwitch(toggle, action: "断开连接")
                if !toggle.isHittable { panel.scroll(byDeltaX: 0, deltaY: 400) }
                XCTAssertTrue(toggle.isHittable)
                toggle.click()
                requireText("是否断开连接？", in: question)
                XCTAssertTrue(cancel.isHittable && confirm.isHittable)
                requireText("当前模式 / 直连", in: mode)
            }

            let global = panel.buttons["mode-global"].firstMatch
            if !global.isHittable { panel.scroll(byDeltaX: 0, deltaY: -200) }
            XCTAssertTrue(global.isHittable)
            global.click()
            requireText("当前模式 / 全局", in: mode)
            requireText("GLOBAL › 节点选择", in: policy)
            requireText("已保存 / 跟随订阅", in: panel.staticTexts["saved-mode-readout"].firstMatch)
            selectDirect()
            XCTAssertEqual(try listener(listening), port)
            requestDisconnect()
            capture(panel.screenshot(), "disconnect-question-" + theme)
            cancel.click()
            XCTAssertTrue(question.waitForNonExistence(timeout: 5))
            requireSwitch(toggle, action: "断开连接")
            closeMenu()
            requireText("已连接", in: windowState)
            requireSwitch(windowSwitch, action: "断开连接")
            requireText("当前模式 / 直连", in: active)
            requireText("已保存 / 跟随订阅", in: saved)
            XCTAssertEqual(try listener(listening), port)
            try requireListener(port, accepting: true)
            try captureWindow("cancelled")

            requestDisconnect()
            confirm.click()
            requireText("未连接", in: menuState)
            requireText("内核故障阻断：未连接", in: block)
            requireText("本地代理已停止", in: endpoint)
            XCTAssertFalse(mode.exists)
            XCTAssertFalse(policy.exists)
            requireSwitch(toggle, action: "连接")
            capture(panel.screenshot(), "stopped-menu-" + theme)
            closeMenu()
            requireText("未连接", in: windowState)
            requireSwitch(windowSwitch, action: "连接")
            XCTAssertFalse(listening.exists)
            requireText("当前模式 / —", in: active)
            try requireListener(port, accepting: false)
            try captureWindow("stopped")

            openMenu()
            requireSwitch(toggle, action: "连接")
            XCTAssertTrue(toggle.isHittable)
            toggle.click()
            requireText("已连接", in: menuState)
            requireSwitch(toggle, action: "断开连接")
            requireText("当前模式 / 规则", in: mode)
            requireText("节点选择 › 自动选择", in: policy)
            print("Menu policy / \(theme): rules, global, direct, stopped and reconnected verified")
            requireText("内核故障阻断：未开启", in: block)
            print("CN_MENU_KERNEL_BLOCK_LIFECYCLE_OK \(theme)")
            requireText("已保存 / 跟随订阅", in: panel.staticTexts["saved-mode-readout"].firstMatch)
            let reopened = try XCTUnwrap(endpoint.value as? String)
            capture(panel.screenshot(), "reconnected-menu-" + theme)
            closeMenu()
            requireText("已连接", in: windowState)
            requireSwitch(windowSwitch, action: "断开连接")
            requireText("当前模式 / 规则", in: active)
            requireText("已保存 / 跟随订阅", in: saved)
            let newPort = try listener(listening)
            XCTAssertEqual(reopened, "127.0.0.1:\(newPort)")
            try requireListener(newPort, accepting: true)
            try captureWindow("reconnected")

            // Leave an unsaved override in place before the dark relaunch.
            if theme == "light" {
                openMenu()
                selectDirect()
            }
        }
    }
}
