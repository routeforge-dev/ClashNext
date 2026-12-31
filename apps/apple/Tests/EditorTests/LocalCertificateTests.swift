#if targetEnvironment(simulator)
import Foundation
import XCTest
@testable import ClashNext_iOS

final class LocalCertificateTests: XCTestCase {
    @MainActor
    func testPrivateLifecycleAndStaleRevokeCannotRemoveReplacement() async throws {
        let vault = LocalCertificateVault.temporary()
        let root = try XCTUnwrap(vault.temporaryRoot)
        defer { try? FileManager.default.removeItem(at: root) }
        let model = LocalCertificateModel(vault: vault)
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
        model.refresh()
        await model.task?.value
        XCTAssertEqual(model.state, .uninitialized)
        model.beginReview()
        let canceled = try XCTUnwrap(model.review)
        model.cancelReview()
        model.beginReview()
        let create = try XCTUnwrap(model.review)
        model.confirm(canceled)
        XCTAssertEqual(model.review, create)
        let before = await vault.perform()
        XCTAssertEqual(before, .uninitialized)
        model.confirm(create)
        await model.task?.value
        guard case .ready(let old, true, true, false)? = model.state else { return XCTFail("Expected protected identity") }
        XCTAssertEqual(old.utf8.count, 64)
        let attributes = try FileManager.default.attributesOfItem(atPath: root.path)
        XCTAssertEqual(attributes[.posixPermissions] as? Int, 0o700)
        XCTAssertEqual(try root.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)

        model.beginReview()
        let stale = try XCTUnwrap(model.review)
        XCTAssertEqual(stale.change, .revoke(old))
        let revoked = await vault.perform(.init(change: .revoke(old)))
        XCTAssertEqual(revoked, .revoked(old))
        let replacement = await vault.perform(.init(change: .create(after: old)))
        guard case .ready(let current, true, true, false) = replacement else { return XCTFail("Expected a new identity") }
        XCTAssertNotEqual(old, current)
        model.confirm(stale)
        await model.task?.value
        XCTAssertEqual(model.state, .conflict)
        XCTAssertNil(model.review)
        model.refresh()
        await model.task?.value
        XCTAssertEqual(model.state, replacement)
        model.beginReview()
        model.confirm(try XCTUnwrap(model.review))
        await model.task?.value
        XCTAssertEqual(model.state, .revoked(current))
        XCTAssertEqual(model.state?.change, .create(after: current))
    }

    @MainActor
    func testVaultRejectsExpiredCreationRevocationAndRotationBeforeMutation() async throws {
        let vault = LocalCertificateVault.temporary()
        let root = try XCTUnwrap(vault.temporaryRoot)
        defer { try? FileManager.default.removeItem(at: root) }
        let started = ContinuousClock.now.advanced(by: .seconds(-60))
        let expired = LocalCertificateReview(change: .create(after: nil), opened: started)
        XCTAssertFalse(expired.valid(at: started.advanced(by: .milliseconds(-1))))
        XCTAssertTrue(expired.valid(at: started.advanced(by: .milliseconds(59_999))))
        XCTAssertFalse(expired.valid(at: started.advanced(by: .seconds(60))))
        let refused = await vault.perform(expired)
        XCTAssertEqual(refused, .expired)
        XCTAssertNil(refused.change)
        let empty = await vault.perform()
        XCTAssertEqual(empty, .uninitialized)
        let created = await vault.perform(.init(change: .create(after: nil)))
        guard case .ready(let hash, true, true, false) = created else { return XCTFail("Expected protected identity") }
        let deniedRevoke = await vault.perform(.init(change: .revoke(hash), opened: started))
        XCTAssertEqual(deniedRevoke, .expired)
        let unchanged = await vault.perform()
        XCTAssertEqual(unchanged, created)
        let revoked = await vault.perform(.init(change: .revoke(hash)))
        XCTAssertEqual(revoked, .revoked(hash))
        let deniedRotation = await vault.perform(.init(change: .create(after: hash), opened: started))
        XCTAssertEqual(deniedRotation, .expired)
        let stillRevoked = await vault.perform()
        XCTAssertEqual(stillRevoked, revoked)
    }

    @MainActor
    func testLeavingSettingsDiscardsPendingRefreshAndReview() async throws {
        let vault = LocalCertificateVault.temporary()
        let root = try XCTUnwrap(vault.temporaryRoot)
        defer { try? FileManager.default.removeItem(at: root) }
        let model = LocalCertificateModel(vault: vault)
        model.refresh()
        let pending = try XCTUnwrap(model.task)
        model.reset()
        await pending.value
        XCTAssertNil(model.state)
        model.refresh()
        await model.task?.value
        model.beginReview()
        let review = try XCTUnwrap(model.review)
        model.reset()
        model.confirm(review)
        XCTAssertNil(model.task)
        let unchanged = await vault.perform()
        XCTAssertEqual(unchanged, .uninitialized)
    }

    func testCreationAndRotationRequireProtectedIdentityAtBothReads() {
        let hash = String(repeating: "a1", count: 32)
        let old = String(repeating: "b2", count: 32)
        let safe = LocalCertificateState.ready(hash, keyProtected: true, identityValid: true)
        let states = [false, true].flatMap { key in
            [false, true].map { LocalCertificateState.ready(hash, keyProtected: key, identityValid: $0) }
        }
        for change in [LocalCertificateChange.create(after: nil), .create(after: old)] {
            for reply in states {
                for current in states {
                    let result = change.checked(reply, readback: current)
                    guard case .ready(_, let key, let valid, _) = current else { return XCTFail() }
                    XCTAssertEqual(result, .ready(hash, keyProtected: key, identityValid: valid,
                                                  creationUnconfirmed: reply != safe || current != safe))
                    XCTAssertEqual(result.change, .revoke(hash))
                }
            }
        }
        XCTAssertEqual(LocalCertificateChange.create(after: hash).checked(safe, readback: safe), .conflict)
        let other = LocalCertificateState.ready(old, keyProtected: true, identityValid: true)
        XCTAssertEqual(LocalCertificateChange.create(after: nil).checked(safe, readback: other), .conflict)
    }

    func testPrivacyInvalidIdentityAndFailedReadback() throws {
        func decode(_ json: String) throws -> LocalCertificateState {
            try JSONDecoder().decode(LocalCertificateState.self, from: Data(json.utf8))
        }
        let hash = String(repeating: "a1", count: 32)
        let unsafe = try decode("""
            {"status":"ready","fingerprint_sha256":"\(hash)","key_protected":false,"identity_valid":false,
             "error":"/private/secret","key":"sensitive-value"}
            """)
        XCTAssertEqual(unsafe, .ready(hash, keyProtected: false, identityValid: false))
        XCTAssertEqual(unsafe.change, .revoke(hash))
        XCTAssertEqual(try decode(#"{"status":"io","error":"/private/secret"}"#), .unavailable)
        XCTAssertNil(try decode(#"{"status":"revoked","revoked_sha256":null}"#).change)
        for value in ["/private/secret", hash.uppercased(), String(hash.dropLast())] {
            XCTAssertThrowsError(try decode("""
                {"status":"ready","fingerprint_sha256":"\(value)","key_protected":true,"identity_valid":true}
                """))
            XCTAssertThrowsError(try decode("""
                {"status":"revoked","revoked_sha256":"\(value)"}
                """))
        }
        let change = LocalCertificateChange.revoke(hash)
        XCTAssertEqual(change.checked(.revoked(hash), readback: unsafe), .conflict)
        XCTAssertEqual(change.checked(.busy, readback: .revoked(hash)), .busy)
        XCTAssertEqual(change.checked(.unavailable, readback: .revoked(hash)), .unavailable)
        XCTAssertEqual(change.checked(.revoked(nil), readback: .revoked(nil)), .conflict)
    }
}
#endif
