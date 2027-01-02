import XCTest

extension XCTestCase {
    // The teaching samples enter through the same host review as a private file.
    // Never select a real file, record a picker screenshot or log the AX tree.
    @MainActor
    func exerciseReviewedDocuments(in app: XCUIApplication) {
        let buttons = app.buttons
        let result = app.descendants(matching: .any)
        let folder = buttons["document-folder"].firstMatch
        let confirm = buttons["document-confirm"].firstMatch
        let close = buttons["document-close"].firstMatch
        let input = buttons["document-input"].firstMatch

        @MainActor func press(_ id: String) {
            let button = buttons[id].firstMatch
            XCTAssertTrue(button.waitForExistence(timeout: 10), id)
            XCTAssertTrue(button.wait(for: \.isHittable, toEqual: true, timeout: 10), id)
            XCTAssertTrue(button.wait(for: \.isEnabled, toEqual: true, timeout: 5), id)
            #if os(macOS)
            button.click()
            #else
            XCTAssertGreaterThanOrEqual(button.frame.height, 44 - 1e-9, id)
            button.tap()
            #endif
        }

        @MainActor func checkReview(_ kind: String) {
            XCTAssertTrue(result["document-result-" + kind].firstMatch.waitForExistence(timeout: 10))
            XCTAssertTrue(folder.waitForExistence(timeout: 5) && folder.isEnabled)
            XCTAssertFalse(confirm.exists)
            let raw = NSPredicate(format: "label CONTAINS '.test' OR value CONTAINS '.test'")
            XCTAssertFalse(app.staticTexts.matching(raw).firstMatch.exists)
        }

        @MainActor func checkEmpty() {
            XCTAssertTrue(input.waitForExistence(timeout: 10))
            XCTAssertFalse(folder.exists || confirm.exists)
        }

        #if os(iOS)
        @MainActor func cancelPicker(_ id: String) {
            let pickerCancel = buttons["Cancel"].firstMatch
            press(id)
            if !pickerCancel.waitForExistence(timeout: 8), buttons[id].firstMatch.isHittable,
               buttons[id].firstMatch.isEnabled { press(id) }
            XCTAssertTrue(pickerCancel.waitForExistence(timeout: 40))
            XCTAssertTrue(pickerCancel.wait(for: \.isHittable, toEqual: true, timeout: 10))
            pickerCancel.tap()
            XCTAssertTrue(pickerCancel.waitForNonExistence(timeout: 10))
            checkEmpty()
        }
        #endif

        press("subscriptions-artifact")
        checkEmpty()
        #if os(iOS)
        cancelPicker("document-input")
        #endif
        for kind in ["rule-set", "module", "subscription"] {
            press("document-example-" + kind)
            checkReview(kind)
            press("document-cancel")
            checkEmpty()
        }
        press("document-close")
        XCTAssertTrue(close.waitForNonExistence(timeout: 5))
        print("CN_APPLE_ARTIFACT_UI_OK")

        press("subscriptions-profile")
        checkEmpty()
        let example = buttons["document-example-profile"].firstMatch
        for (format, title) in [("surge", "Surge"), ("singbox", "sing-box"), ("clash", "Clash")] {
            let id = "document-from-" + format
            press(id)
            #if os(macOS)
            let expected = "示例：\(title) → Clash"
            XCTAssertTrue(example.title == expected || example.label == expected)
            #else
            XCTAssertTrue(buttons[id].firstMatch.isSelected)
            XCTAssertTrue(example.label.contains(title))
            #endif
        }
        XCTAssertFalse(buttons["document-to-surge"].firstMatch.exists)
        press("document-example-profile")
        checkReview("profile")
        press("document-to-singbox")
        checkEmpty()
        #if os(macOS)
        XCTAssertTrue(example.title.contains("sing-box") || example.label.contains("sing-box"))
        #else
        XCTAssertTrue(buttons["document-to-singbox"].firstMatch.isSelected)
        #endif
        press("document-example-profile")
        checkReview("profile")
        #if os(iOS)
        cancelPicker("document-folder")
        #endif
        press("document-close")
        XCTAssertTrue(close.waitForNonExistence(timeout: 5))
        press("subscriptions-profile")
        checkEmpty()
        press("document-close")
        XCTAssertTrue(close.waitForNonExistence(timeout: 5))
        XCTAssertTrue(buttons["subscriptions-convert"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'subscription-source-'")).firstMatch.exists)
        print("CN_APPLE_FULL_PROFILE_UI_OK")
    }
}
