import Foundation
import XCTest
@testable import ClashNext_iOS

final class ProfileSyncTests: XCTestCase {
    private static let first = Data("mode: rule\nrules: ['MATCH,REJECT']\n".utf8)
    private static let second = Data("mode: rule\nrules: ['DOMAIN,example.org,DIRECT', 'MATCH,REJECT']\n".utf8)
    private static let third = Data("mode: rule\nrules: ['DOMAIN,example.net,REJECT', 'MATCH,REJECT']\n".utf8)
    private static let vault = ProfileSyncRequest(action: .pull, endpoint: "https://storage.example.invalid/vault",
        username: "sync-user-sentinel", secret: "service-secret-sentinel", password: "vault-password-sentinel")

    private struct Version: Sendable {
        let bytes: Data
        let state: Data

        init(_ bytes: Data, tag: String, request: ProfileSyncRequest) throws {
            self.bytes = bytes
            let path = request.provider == "s3" ? "\(request.endpoint)/\(request.bucket)/\(request.key)" : request.endpoint
            let settings: [String: Any] = ["provider": request.provider, "path": path, "enabled": true,
                                           "credential_ref": "native:session"]
            state = try JSONSerialization.data(withJSONObject: ["settings": settings, "etag_hex": tag,
                "local_sha256": bytes.sha256Hex], options: [.sortedKeys])
        }

        // Exercise the real host staging and publication paths. Only the blocking
        // transport boundary is supplied by the test; no provider is contacted.
        func transfer(local: Data?, previous: Data?, push: Bool = false) -> ProfileSync.Exchange {
            { stage, payload in
                let manager = FileManager.default
                let attrs = try manager.attributesOfItem(atPath: stage.path)
                XCTAssertEqual(attrs[.posixPermissions] as? Int, 0o700)
                let input = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
                XCTAssertEqual(input["action"] as? String, push ? "push" : "pull")
                let file = stage.appendingPathComponent("profile.yaml")
                let baseline = stage.appendingPathComponent("profile.yaml.sync.json")
                XCTAssertEqual(try RuntimePreferences(file: file).syncBaseline(), local)
                XCTAssertEqual(try RuntimePreferences(file: baseline).syncBaseline(), previous)
                let expected = [local == nil ? nil : file.lastPathComponent,
                                previous == nil ? nil : baseline.lastPathComponent].compactMap { $0 }
                XCTAssertEqual(try manager.contentsOfDirectory(atPath: stage.path).sorted(), expected.sorted())
                if push { XCTAssertEqual(local, bytes) } else { try bytes.write(to: file, options: .atomic) }
                try state.write(to: baseline, options: .atomic)
                return push ? .pushed : .pulled
            }
        }
    }

    @MainActor
    private func device(_ root: URL, local: Data? = nil) async throws -> ClashNextStore {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"),
                                   defaults: try XCTUnwrap(UserDefaults(suiteName: UUID().uuidString)))
        await store.refreshTunnelPreferences()
        if let local {
            let file = root.appendingPathComponent("input.yaml")
            try local.write(to: file)
            await store.importProfileFile(at: file)
            XCTAssertEqual(store.currentProfile?.bytes, local)
        }
        XCTAssertTrue(store.canSyncProfile)
        return store
    }

    private func baseline(_ root: URL, identity: String = "remote", request: ProfileSyncRequest = ProfileSyncTests.vault) throws -> URL {
        let slot = try request.slot(profile: identity)
        return root.appendingPathComponent("ClashNext.ProfileSync").appendingPathComponent(slot)
            .appendingPathComponent("profile.yaml.sync.json")
    }

    func testFormInvalidatesCredentialsBeforeChangingDestinationOrAccount() throws {
        var s3 = Self.vault
        s3.provider = "s3"
        s3.endpoint = "https://storage.example.invalid:8443"
        s3.bucket = "private-bucket"
        s3.key = "private-object"
        s3.region = "test-1"
        XCTAssertEqual(s3.destination, "S3 / storage.example.invalid:8443")
        let edits: [(inout ProfileSyncRequest) -> Void] = [
            { $0.endpoint += "/" }, { $0.region = "test-2" }, { $0.bucket += "2" },
            { $0.key += "2" }, { $0.path_style.toggle() }, { $0.provider = "webdav" },
        ]
        for edit in edits {
            var form = s3
            XCTAssertFalse(form.edit(s3))
            XCTAssertTrue(form.ready)
            var changed = form
            edit(&changed)
            XCTAssertTrue(form.edit(changed))
            XCTAssertTrue(form.username.isEmpty && form.secret.isEmpty && form.password.isEmpty && !form.ready)
            if changed.provider != s3.provider {
                XCTAssertTrue(form.endpoint.isEmpty && form.region.isEmpty && form.key.isEmpty && form.bucket.isEmpty && !form.path_style)
            }
        }
        for request in [s3, Self.vault] {
            var form = request
            var refocused = form
            refocused.clearPasswords()
            XCTAssertTrue(form.edit(refocused))
            XCTAssertEqual(form.username, request.username)
            XCTAssertEqual(form.endpoint, request.endpoint)
            XCTAssertTrue(form.secret.isEmpty && form.password.isEmpty && !form.ready)
            form.secret = request.secret
            XCTAssertFalse(form.ready)
            form.password = request.password
            XCTAssertTrue(form.ready)
            var changed = form
            changed.username += "2"
            XCTAssertTrue(form.edit(changed))
            XCTAssertTrue(form.username == changed.username && form.secret.isEmpty && form.password.isEmpty)
            changed = form
            changed.username = request.username
            XCTAssertTrue(form.edit(changed))
            XCTAssertFalse(form.ready)
        }
    }

    func testFormRequiresFreshAuthorizationForByteDistinctAccountsAndObjects() throws {
        let composed = "caf\u{e9}"
        let decomposed = "cafe\u{301}"
        var request = Self.vault
        request.username = composed
        var edit = request
        edit.username = decomposed
        XCTAssertNotEqual(try request.slot(profile: "local"), try edit.slot(profile: "local"))
        XCTAssertTrue(request.edit(edit))
        XCTAssertTrue(request.username.utf8.elementsEqual(decomposed.utf8))
        XCTAssertTrue(request.secret.isEmpty && request.password.isEmpty && !request.ready)

        request = Self.vault
        request.provider = "s3"
        request.endpoint = "https://storage.example.invalid"
        request.bucket = "sample"
        request.region = "test-1"
        request.key = composed
        edit = request
        edit.key = decomposed
        XCTAssertTrue(request.edit(edit))
        XCTAssertTrue(request.key.utf8.elementsEqual(decomposed.utf8))
        XCTAssertTrue(request.username.isEmpty && request.secret.isEmpty && request.password.isEmpty)

        request = Self.vault
        request.password = composed
        edit = request
        edit.password = decomposed
        XCTAssertTrue(request.edit(edit))
        XCTAssertTrue(request.password.utf8.elementsEqual(decomposed.utf8) && request.ready)
        request.password = String(repeating: "界", count: 341) + "x"
        XCTAssertTrue(request.ready)
        request.password += "y"
        XCTAssertFalse(request.ready)
    }

    func testRuleComparisonDistinguishesReplacementReorderAndNoSamples() throws {
        let source = "rules: ['DOMAIN,a.test,DIRECT','DOMAIN,b.test,REJECT','MATCH,REJECT']\n"
        let swapped = "rules: ['DOMAIN,b.test,REJECT','DOMAIN,a.test,DIRECT','MATCH,REJECT']\n"
        for (text, expected) in [(source, "未变"), (source.replacingOccurrences(of: "a.test", with: "c.test"), "内容改变"),
                                 (swapped, "顺序改变"), (swapped.replacingOccurrences(of: "MATCH,REJECT", with: "MATCH,DIRECT"), "内容和顺序改变")] {
            let diff = try ProfileInspector.diffProfiles(oldData: Data(source.utf8), oldFormat: .clash,
                                                         newData: Data(text.utf8), newFormat: .clash)
            XCTAssertEqual(diff.rules?.changeReading, "规则 3 → 3 · \(expected)")
        }
        let empty = Data(#"{"schema_version":2,"origin":"offline_profile","status":"ok","mode_changed":false,"evaluated_targets":0,"target_changes":[]}"#.utf8)
        XCTAssertEqual(try JSONDecoder().decode(ProfileDiffV2.self, from: empty).sampleReading, "未比较样本路由")
    }

    @MainActor
    func testBackupDocumentRestoresDesktopExportsAndUndoesAfterRemovingMedia() async throws {
        struct Exports: Decodable {
            struct Sample: Decodable {
                let profile_utf8: String
                let profile_sha256: String
                let vault_sha256: String
                let vault: [UInt8]
            }
            let test_password: String
            let samples: [String: Sample]
        }
        let fixture = try XCTUnwrap(Bundle(for: ProfileSyncTests.self).url(forResource: "desktop", withExtension: "json"))
        let exports = try JSONDecoder().decode(Exports.self, from: Data(contentsOf: fixture))
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        for host in ["Windows", "Linux"] {
            let sample = try XCTUnwrap(exports.samples[host])
            let dir = root.appendingPathComponent(host)
            let store = try await device(dir, local: Self.first)
            let file = dir.appendingPathComponent("import.CNS")
            let ciphertext = Data(sample.vault)
            let yaml = Data(sample.profile_utf8.utf8)
            XCTAssertEqual(ciphertext.sha256Hex, sample.vault_sha256)
            try ciphertext.write(to: file, options: .withoutOverwriting)
            let selection = ProfileBackup.Selection(action: .restore, url: file, session: store.sessionRevision)
            await store.transferBackup(selection, password: "wrong")
            XCTAssertNil(store.syncReview)
            XCTAssertEqual(store.currentProfile?.bytes, Self.first)
            await store.transferBackup(selection, password: exports.test_password)
            let review = try XCTUnwrap(store.syncReview)
            XCTAssertTrue(review.restoring && store.canAcceptSyncReview)
            XCTAssertEqual(review.profile.bytes, yaml)
            XCTAssertEqual(review.profile.report.profile_id, sample.profile_sha256)
            XCTAssertEqual(store.currentProfile?.bytes, Self.first)
            await store.acceptSyncReview(id: review.id, request: nil)
            XCTAssertEqual(store.currentProfile?.bytes, yaml)
            XCTAssertFalse(store.isLocalRuntimeRunning || store.isSystemTunnelConnected)
            XCTAssertEqual(try Data(contentsOf: file), ciphertext)
            try FileManager.default.removeItem(at: file)
            await store.reviewSyncUndo(session: try XCTUnwrap(store.syncUndoSession))
            await store.acceptSyncReview(id: try XCTUnwrap(store.syncReview?.id), request: nil)
            XCTAssertEqual(store.currentProfile?.bytes, Self.first)
            XCTAssertNil(store.syncUndoSession)
            XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("input.yaml")), Self.first)
            XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("ClashNext.ProfileSync").path))
            print("CN_APPLE_BACKUP_DESKTOP_REPLAY_OK \(host)")
        }
    }

    @MainActor
    func testPreferenceDocumentReplaysDesktopFilesAndRestoresInheritedAAAAOffline() async throws {
        let exports = try desktopPreferenceExports()
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        for (host, peer) in [("Windows", "Linux"), ("Linux", "Windows")] {
            let sample = try XCTUnwrap(exports.samples[host])
            let aaaa = try XCTUnwrap(sample.selected.ipv6)
            XCTAssertEqual(sample.selected.networkIPv6, !aaaa)
            let dir = root.appendingPathComponent(host)
            let receiver = try await device(dir, local: Self.first)
            let saved = await receiver.saveSettings { fields in
                fields.routingMode = "direct"
                fields.networkIPv6 = aaaa
                fields.mixedPort = 7301
            }
            XCTAssertTrue(saved)
            let original = receiver.runtimeSettings
            let settings = dir.appendingPathComponent("settings.json")
            let file = dir.appendingPathComponent("review.cns")
            let data = Data(sample.vault)
            XCTAssertEqual(data.sha256Hex, sample.vault_sha256)
            try data.write(to: file, options: .withoutOverwriting)
            let input = ProfileBackup.Selection(action: .restore, url: file, session: receiver.sessionRevision, preferenceKeys: [.aaaa])
            await receiver.transferPreferences(input, password: exports.test_password)
            let stale = try XCTUnwrap(receiver.preferenceReview)
            XCTAssertEqual(stale.selected.ipv6, aaaa)
            XCTAssertNil(stale.selected.networkIPv6)
            XCTAssertNil(stale.selected.routingMode)
            try Data(XCTUnwrap(exports.samples[peer]).vault).write(to: file, options: .atomic)
            await receiver.acceptPreferenceReview(id: stale.id)
            XCTAssertFalse(receiver.hasPreferenceUndo)
            XCTAssertNil(receiver.preferenceReview)
            XCTAssertEqual(try RuntimePreferences(file: settings).load().fields, original)
            try data.write(to: file, options: .atomic)
            await receiver.transferPreferences(input, password: exports.test_password)
            let fresh = try XCTUnwrap(receiver.preferenceReview)
            await receiver.acceptPreferenceReview(id: fresh.id)
            var expected = original
            expected.ipv6 = aaaa
            XCTAssertEqual(receiver.runtimeSettings, expected)
            XCTAssertEqual(try RuntimePreferences(file: settings).load().fields, expected)
            XCTAssertEqual(try Data(contentsOf: file), data)
            try FileManager.default.removeItem(at: file)
            let output = ProfileBackup.Selection(action: .create, url: dir, session: receiver.sessionRevision,
                                                 preferenceKeys: [.routing, .aaaa])
            await receiver.transferPreferences(output, password: exports.test_password)
            XCTAssertTrue(receiver.hasPreferenceUndo)
            XCTAssertEqual(try RuntimePreferences(file: settings).load().fields, expected)
            try collectReturn(output, host: host, original: data)
            await receiver.reviewPreferenceUndo()
            let undo = try XCTUnwrap(receiver.preferenceReview)
            await receiver.acceptPreferenceReview(id: undo.id)
            XCTAssertFalse(receiver.hasPreferenceUndo)
            XCTAssertEqual(try RuntimePreferences(file: settings).load().fields, original)
            XCTAssertEqual(receiver.currentProfile?.bytes, Self.first)
            XCTAssertFalse(receiver.isLocalRuntimeRunning || receiver.isSystemTunnelConnected)
            XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("ClashNext.ProfileSync").path))
            print("CN_APPLE_PREFERENCE_DESKTOP_REPLAY_OK \(host)")
        }
    }
    @MainActor
    func testPreferenceDocumentSelectiveAdoptionRecheckAndOfflineUndo() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let sender = try await device(root.appendingPathComponent("sender"), local: Self.second)
        let right = root.appendingPathComponent("receiver")
        let receiver = try await device(right, local: Self.first)
        let folder = root.appendingPathComponent("documents", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        let source = right.appendingPathComponent("input.yaml")
        let state = right.appendingPathComponent("settings.json")
        let password = "preference-test-only"
        let sent = await sender.saveSettings { settings in
            settings.routingMode = "global"
            settings.networkIPv6 = false
            settings.mixedPort = 9164
            settings.autoRoute = false
        }
        let local = await receiver.saveSettings { settings in
            settings.routingMode = "rule"
            settings.mixedPort = 7301
            settings.ipv6 = true
        }
        XCTAssertTrue(sent && local)
        let original = try Data(contentsOf: state)
        let session = receiver.sessionRevision
        let keys: [PortablePreference] = [.routing, .nodes]
        let output = ProfileBackup.Selection(action: .create, url: folder, session: sender.sessionRevision, preferenceKeys: keys)
        await sender.transferPreferences(output, password: password)
        let file = folder.appendingPathComponent(output.filename)
        let vault = try Data(contentsOf: file)
        XCTAssertThrowsError(try ProfileBackup.transform(vault, password: password, action: .restore))
        let opened = try PreferenceBackup.transform(vault, restore: true, keys: keys, password: password)
        let sparse = try XCTUnwrap(JSONSerialization.jsonObject(with: opened) as? NSDictionary)
        XCTAssertTrue(sparse.isEqual(to: ["mode":"global", "ipv6":false]))
        XCTAssertThrowsError(try PreferenceBackup.transform(vault, restore: true, keys: [.aaaa], password: password))
        await sender.transferPreferences(output, password: password)
        XCTAssertEqual(try Data(contentsOf: file), vault)
        let input = ProfileBackup.Selection(action: .restore, url: file, session: session, preferenceKeys: [.nodes])
        await receiver.transferPreferences(input, password: "wrong")
        XCTAssertNil(receiver.preferenceReview)
        await receiver.transferPreferences(input, password: password)
        let cancelled = try XCTUnwrap(receiver.preferenceReview)
        XCTAssertNil(cancelled.previous.networkIPv6)
        XCTAssertEqual(cancelled.selected.networkIPv6, false)
        XCTAssertFalse(receiver.profileReadyToStart)
        receiver.discardPreferenceReview()
        XCTAssertTrue(receiver.profileReadyToStart)
        for change in ["re-encrypted", "identical copy", "source", "settings", "deleted"] {
            await receiver.transferPreferences(input, password: password)
            let current = try XCTUnwrap(receiver.preferenceReview)
            await receiver.acceptPreferenceReview(id: cancelled.id)
            XCTAssertEqual(receiver.preferenceReview?.id, current.id)
            switch change {
            case "re-encrypted":
                let replacement = try PreferenceBackup.transform(opened, restore: false, keys: keys, password: password)
                XCTAssertNotEqual(vault, replacement)
                try replacement.write(to: file, options: .atomic)
            case "identical copy": try vault.write(to: file, options: .atomic)
            case "source": try Self.third.write(to: source, options: .atomic)
            case "settings": try Data("{}".utf8).write(to: state, options: .atomic)
            default: try FileManager.default.removeItem(at: file)
            }
            await receiver.acceptPreferenceReview(id: current.id)
            XCTAssertNil(receiver.preferenceReview)
            XCTAssertFalse(receiver.hasPreferenceUndo)
            XCTAssertEqual(try Data(contentsOf: state), change == "settings" ? Data("{}".utf8) : original)
            try vault.write(to: file, options: .atomic)
            try Self.first.write(to: source, options: .atomic)
            try original.write(to: state, options: .atomic)
        }
        await receiver.transferPreferences(input, password: password)
        let approved = try XCTUnwrap(receiver.preferenceReview)
        await receiver.acceptPreferenceReview(id: approved.id)
        XCTAssertTrue(receiver.hasPreferenceUndo)
        XCTAssertEqual(receiver.runtimeSettings.networkIPv6, false)
        XCTAssertEqual(receiver.runtimeSettings.ipv6, true)
        XCTAssertEqual(receiver.runtimeSettings.mixedPort, 7301)
        XCTAssertEqual(receiver.runtimeSettings.routingMode, "rule")
        XCTAssertNil(receiver.runtimeSettings.autoRoute)
        XCTAssertEqual(try RuntimePreferences(file: state).load().fields, receiver.runtimeSettings)
        XCTAssertEqual(receiver.currentProfile?.bytes, Self.first)
        XCTAssertEqual(receiver.sessionRevision, session)
        XCTAssertFalse(receiver.isLocalRuntimeRunning || receiver.isSystemTunnelConnected)
        try FileManager.default.removeItem(at: folder)
        await receiver.reviewPreferenceUndo()
        let undo = try XCTUnwrap(receiver.preferenceReview)
        XCTAssertTrue(undo.reverting)
        await receiver.acceptPreferenceReview(id: undo.id)
        XCTAssertFalse(receiver.hasPreferenceUndo)
        XCTAssertNil(receiver.runtimeSettings.networkIPv6)
        XCTAssertEqual(receiver.runtimeSettings.ipv6, true)
        XCTAssertEqual(try Data(contentsOf: source), Self.first)
        XCTAssertFalse(FileManager.default.fileExists(atPath: right.appendingPathComponent("ClashNext.ProfileSync").path))
        print("CN_APPLE_PREFERENCE_DOCUMENT_RECHECK_UNDO_OK")
    }

    func testNetworkPreferencesRefuseInsecureAddressAtNativeBoundary() throws {
        let request: [String: Any] = [
            "storage": ["provider": "webdav", "action": "pull", "endpoint": "http://127.0.0.1/preferences.cns",
                        "username": "fixture-user", "secret": "fixture-secret", "password": "fixture-vault"],
            "selection": ["mode"], "local": "{}", "context": String(repeating: "a", count: 64)
        ]
        let result = try PreferenceNetwork.exchange(JSONSerialization.data(withJSONObject: request))
        let response = try XCTUnwrap(JSONSerialization.jsonObject(with: result) as? [String: String])
        XCTAssertEqual(response, ["error": "invalid sync endpoint or option"])
        print("CN_APPLE_PREFERENCE_NETWORK_ABI_REFUSED")
    }

    @MainActor
    func testNetworkPreferenceReviewCannotPublishToAnotherAccountOrSession() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let token = String(repeating: "a", count: 64)
        for provider in ["webdav", "s3"] {
            let folder = root.appendingPathComponent(provider)
            let store = try await device(folder, local: Self.first)
            let file = folder.appendingPathComponent("settings.json")
            let source = folder.appendingPathComponent("input.yaml")
            let saved = await store.saveSettings { fields in
                fields.routingMode = "rule"
                fields.mixedPort = 7123
                fields.networkIPv6 = true
            }
            XCTAssertTrue(saved)
            await store.setRoutingMode(.direct)
            let original = try Data(contentsOf: file)
            var request = Self.vault
            if provider == "s3" {
                request.provider = provider
                request.endpoint = "https://storage.example.invalid"
                request.bucket = "test-bucket"
                request.key = "preferences.cns"
                request.region = "test-1"
            }
            let review: PreferenceNetwork.Exchange = { bytes in
                let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
                XCTAssertEqual(payload["selection"] as? [String], ["mode"])
                XCTAssertEqual(payload["local"] as? String, #"{"mode":"rule"}"#)
                XCTAssertEqual((payload["context"] as? String)?.count, 64)
                XCTAssertNil(payload["expect_revision"])
                return try JSONSerialization.data(withJSONObject: ["status":"preview", "revision":token,
                    "before":["mode":"rule"], "selected":["mode":"global"], "changed":true, "applied":false])
            }
            let forbidden: PreferenceNetwork.Exchange = { _ in
                XCTFail("A stale decision contacted storage")
                throw ProfileSync.Failure.stale
            }
            for invalid in ["before", "selection", "unknown", "null", "mode", "changed", "token"] {
                await store.reviewRemotePreferences(request, keys: [.routing]) { bytes in
                    var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: review(bytes)) as? [String: Any])
                    switch invalid {
                    case "before": fields["before"] = ["mode":"direct"]
                    case "selection": fields["selected"] = ["mode":"global", "ipv6":false] as [String: Any]
                    case "unknown": fields["selected"] = ["mode":"global", "other":"ignored"]
                    case "null": fields["selected"] = ["mode":"global", "ipv6":NSNull()] as [String: Any]
                    case "mode": fields["selected"] = ["mode":"automatic"]
                    case "changed": fields["changed"] = false
                    default: fields["revision"] = String(repeating: "G", count: 64)
                    }
                    return try JSONSerialization.data(withJSONObject: fields)
                }
                XCTAssertNil(store.preferenceReview, invalid)
                XCTAssertTrue(store.preferenceNotice.contains("无法审阅"), invalid)
                XCTAssertEqual(try Data(contentsOf: file), original)
            }
            for change in ["account", "settings", "source", "folder", "denied", "conflict", "changed-reply", "unexpected-field"] {
                await store.reviewRemotePreferences(request, keys: [.routing], exchange: review)
                let id = try XCTUnwrap(store.preferenceReview?.id)
                XCTAssertFalse(store.profileReadyToStart)
                var newRequest = request
                var response = forbidden
                switch change {
                case "account": newRequest.username += "2"
                case "settings": try Data("{}".utf8).write(to: file, options: .atomic)
                case "source": try Self.second.write(to: source, options: .atomic)
                case "folder":
                    let old = root.appendingPathComponent("detached-" + provider)
                    try FileManager.default.moveItem(at: folder, to: old)
                    try FileManager.default.copyItem(at: old, to: folder)
                case "denied": response = { _ in Data(#"{"status":"pulled","code":"access_denied"}"#.utf8) }
                case "conflict": response = { _ in Data(#"{"status":"conflict"}"#.utf8) }
                case "unexpected-field": response = { _ in Data(#"{"status":"pulled","selected":{"mode":"global","unexpected":false},"applied":false}"#.utf8) }
                default: response = { _ in Data(#"{"status":"pulled","selected":{"mode":"direct"},"applied":false}"#.utf8) }
                }
                await store.acceptPreferenceReview(id: id, request: newRequest, exchange: response)
                XCTAssertNil(store.preferenceReview)
                XCTAssertFalse(store.hasPreferenceUndo)
                XCTAssertEqual(try Data(contentsOf: file), change == "settings" ? Data("{}".utf8) : original)
                if change == "denied" { XCTAssertTrue(store.preferenceNotice.contains("拒绝访问")) }
                try original.write(to: file, options: .atomic)
                try Self.first.write(to: source, options: .atomic)
            }
            await store.reviewRemotePreferences(request, keys: [.routing], exchange: review)
            let discarded = try XCTUnwrap(store.preferenceReview?.id)
            store.discardPreferenceReview()
            await store.reviewRemotePreferences(request, keys: [.routing], exchange: review)
            let id = try XCTUnwrap(store.preferenceReview?.id)
            await store.acceptPreferenceReview(id: discarded, request: request, exchange: forbidden)
            XCTAssertEqual(store.preferenceReview?.id, id)
            await store.acceptPreferenceReview(id: id, request: request) { bytes in
                let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
                XCTAssertEqual(payload["expect_revision"] as? String, token)
                return Data(#"{"status":"pulled","selected":{"mode":"global"},"applied":false}"#.utf8)
            }
            XCTAssertEqual(store.runtimeSettings.routingMode, "global")
            XCTAssertEqual(store.runtimeSettings.networkIPv6, true)
            XCTAssertEqual(store.runtimeSettings.mixedPort, 7123)
            XCTAssertEqual(store.nextConnectionMode, .direct)
            XCTAssertTrue(store.hasPreferenceUndo)
            let adopted = try Data(contentsOf: file)
            request.action = .push
            await store.reviewRemotePreferences(request, keys: [.routing]) { _ in
                try JSONSerialization.data(withJSONObject: ["status":"preview", "revision":token,
                    "before":["mode":"rule"], "selected":["mode":"global"], "changed":true, "applied":false])
            }
            let stalePush = try XCTUnwrap(store.preferenceReview)
            XCTAssertTrue(stalePush.uploading)
            let parked = root.appendingPathComponent("saved-" + provider)
            try FileManager.default.moveItem(at: folder, to: parked)
            try FileManager.default.copyItem(at: parked, to: folder)
            await store.acceptPreferenceReview(id: stalePush.id, request: request, exchange: forbidden)
            XCTAssertNil(store.preferenceReview)
            XCTAssertEqual(try Data(contentsOf: file), adopted)
            try FileManager.default.removeItem(at: folder)
            try FileManager.default.moveItem(at: parked, to: folder)
            await store.reviewRemotePreferences(request, keys: [.routing]) { _ in
                try JSONSerialization.data(withJSONObject: ["status":"preview", "revision":token,
                    "before":["mode":"rule"], "selected":["mode":"global"], "changed":true, "applied":false])
            }
            let push = try XCTUnwrap(store.preferenceReview)
            XCTAssertTrue(push.uploading)
            await store.acceptPreferenceReview(id: push.id, request: request) { _ in
                Data(#"{"status":"pushed","selected":{"mode":"global"},"applied":false}"#.utf8)
            }
            XCTAssertTrue(store.preferenceNotice.contains("已推送并回读"))
            XCTAssertEqual(try Data(contentsOf: file), adopted)
            await store.reviewRemotePreferences(request, keys: [.routing]) { _ in
                Data(#"{"code":"access_denied","error":"denied"}"#.utf8)
            }
            XCTAssertTrue(store.preferenceNotice.contains("拒绝访问"))
            XCTAssertTrue(store.hasPreferenceUndo)
            await store.reviewPreferenceUndo()
            let undo = try XCTUnwrap(store.preferenceReview)
            await store.acceptPreferenceReview(id: undo.id, exchange: forbidden)
            XCTAssertFalse(store.hasPreferenceUndo)
            XCTAssertEqual(store.runtimeSettings.routingMode, "rule")
            XCTAssertEqual(store.nextConnectionMode, .direct)
            XCTAssertEqual(try RuntimePreferences(file: file).load().fields, store.runtimeSettings)
            XCTAssertEqual(try Data(contentsOf: source), Self.first)
            XCTAssertFalse(store.isSystemTunnelConnected || store.isLocalRuntimeRunning)
            XCTAssertFalse(FileManager.default.fileExists(atPath: folder.appendingPathComponent("ClashNext.ProfileSync").path))
            print("CN_APPLE_PREFERENCE_NETWORK_STRICT_PROJECTION_OK \(provider)")
            print("CN_APPLE_PREFERENCE_NETWORK_FOLDER_RECHECK_OK \(provider)")
            print("CN_APPLE_PREFERENCE_NETWORK_REVIEW_UNDO_OK \(provider)")
        }
    }

    @MainActor
    func testPreferenceReviewAndUndoRejectIdenticalReplacementSettingsDirectory() async throws {
        let files = FileManager.default
        let root = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? files.removeItem(at: root) }
        let directory = root.appendingPathComponent("local")
        let original = root.appendingPathComponent("original")
        let settings = directory.appendingPathComponent("settings.json")
        let store = try await device(directory, local: Self.first)
        let saved = await store.saveSettings { $0.routingMode = "rule" }
        XCTAssertTrue(saved)
        let before = try Data(contentsOf: settings)
        let fixture = try desktopPreferenceExports()
        let input = root.appendingPathComponent("import.cns")
        let bytes = Data(try XCTUnwrap(fixture.samples["Windows"]).vault)
        try bytes.write(to: input)
        let choice = ProfileBackup.Selection(action: .restore, url: input, session: store.sessionRevision,
                                              preferenceKeys: [.aaaa])
        func substitute() throws {
            try files.moveItem(at: directory, to: original)
            try files.copyItem(at: original, to: directory)
        }
        func restore() throws {
            try files.removeItem(at: directory)
            try files.moveItem(at: original, to: directory)
        }
        await store.transferPreferences(choice, password: fixture.test_password)
        let stale = try XCTUnwrap(store.preferenceReview)
        try substitute()
        await store.acceptPreferenceReview(id: stale.id)
        XCTAssertNil(store.preferenceReview)
        XCTAssertFalse(store.hasPreferenceUndo)
        XCTAssertEqual(try Data(contentsOf: settings), before)
        XCTAssertEqual(try Data(contentsOf: original.appendingPathComponent("settings.json")), before)
        try restore()
        await store.transferPreferences(choice, password: fixture.test_password)
        let fresh = try XCTUnwrap(store.preferenceReview)
        await store.acceptPreferenceReview(id: fresh.id)
        let adopted = try Data(contentsOf: settings)
        XCTAssertNotEqual(adopted, before)
        try files.removeItem(at: input)
        await store.reviewPreferenceUndo()
        let undo = try XCTUnwrap(store.preferenceReview)
        try substitute()
        await store.acceptPreferenceReview(id: undo.id)
        XCTAssertNil(store.preferenceReview)
        XCTAssertTrue(store.hasPreferenceUndo)
        await store.reloadSettings()
        await store.reviewPreferenceUndo()
        XCTAssertNil(store.preferenceReview)
        XCTAssertEqual(try Data(contentsOf: settings), adopted)
        try restore()
        await store.reviewPreferenceUndo()
        let retry = try XCTUnwrap(store.preferenceReview)
        await store.acceptPreferenceReview(id: retry.id)
        XCTAssertFalse(store.hasPreferenceUndo)
        XCTAssertNil(store.runtimeSettings.ipv6)
        XCTAssertEqual(store.runtimeSettings.routingMode, "rule")
        XCTAssertEqual(try Data(contentsOf: directory.appendingPathComponent("input.yaml")), Self.first)
        print("CN_APPLE_PREFERENCE_FOLDER_IMPORT_AND_OFFLINE_UNDO_OK")
    }

    @MainActor
    func testPreferenceUndoRestoresMissingButPreservesAnExistingEmptyObject() async throws {
        let files = FileManager.default
        let root = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? files.removeItem(at: root) }
        let fixture = try desktopPreferenceExports()
        let data = Data(try XCTUnwrap(fixture.samples["Linux"]).vault)
        for present in [false, true] {
            let dir = root.appendingPathComponent(present ? "empty" : "absent")
            try files.createDirectory(at: dir, withIntermediateDirectories: true)
            let settings = dir.appendingPathComponent("settings.json")
            if present { try Data("{}".utf8).write(to: settings) }
            let store = try await device(dir, local: Self.first)
            let file = dir.appendingPathComponent("transfer.cns")
            try data.write(to: file)
            let input = ProfileBackup.Selection(action: .restore, url: file, session: store.sessionRevision,
                                                preferenceKeys: [.aaaa])
            await store.transferPreferences(input, password: fixture.test_password)
            let pending = try XCTUnwrap(store.preferenceReview)
            await store.acceptPreferenceReview(id: pending.id)
            XCTAssertTrue(store.hasPreferenceUndo)
            let adopted = try Data(contentsOf: settings)
            try files.removeItem(at: file)
            await store.reviewPreferenceUndo()
            let stale = try XCTUnwrap(store.preferenceReview)
            try Data(#"{"mixed-port":7501}"#.utf8).write(to: settings, options: .atomic)
            await store.acceptPreferenceReview(id: stale.id)
            XCTAssertTrue(store.hasPreferenceUndo)
            XCTAssertEqual(try RuntimePreferences(file: settings).load().fields.mixedPort, 7501)
            try adopted.write(to: settings, options: .atomic)
            await store.reviewPreferenceUndo()
            let fresh = try XCTUnwrap(store.preferenceReview)
            await store.acceptPreferenceReview(id: fresh.id)
            XCTAssertFalse(store.hasPreferenceUndo)
            XCTAssertEqual(files.fileExists(atPath: settings.path), present)
            let after = try RuntimePreferences(file: settings).load()
            XCTAssertEqual(after.wasPresent, present)
            XCTAssertNil(after.fields.ipv6)
            XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("input.yaml")), Self.first)
        }
        print("CN_APPLE_PREFERENCE_UNDO_ABSENT_OR_EMPTY_OK")
    }

    func testFirstPreferenceSaveBindsMissingFolderToItsOriginalAncestor() throws {
        let files = FileManager.default
        let root = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? files.removeItem(at: root) }
        let directory = root.appendingPathComponent("active")
        let original = root.appendingPathComponent("original")
        try files.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appendingPathComponent("profiles/private/settings.json")
        let preferences = RuntimePreferences(file: file)
        var local = try preferences.load()
        local.fields.ipv6 = false
        let initial = try preferences.preview(local)
        XCTAssertFalse(files.fileExists(atPath: file.deletingLastPathComponent().path))
        try files.moveItem(at: directory, to: original)
        try files.createDirectory(at: directory, withIntermediateDirectories: false)
        XCTAssertThrowsError(try preferences.commit(initial))
        XCTAssertEqual(try files.contentsOfDirectory(atPath: directory.path), [])
        let fresh = try preferences.preview(local)
        let saved = try preferences.commit(fresh)
        XCTAssertEqual(saved.snapshot.fields.ipv6, false)
        XCTAssertEqual(try preferences.load().fields.ipv6, false)
        XCTAssertEqual(try files.contentsOfDirectory(atPath: original.path), [])
        print("CN_APPLE_PREFERENCE_FIRST_SAVE_ANCHOR_OK")
    }

    func testFirstPreferenceSaveCannotReplaceAnInterveningEmptyObject() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let file = root.appendingPathComponent("settings.json")
        let store = RuntimePreferences(file: file)
        var snapshot = try store.load()
        snapshot.fields.networkIPv6 = false
        let preview = try store.preview(snapshot)
        try Data("{}".utf8).write(to: file)
        XCTAssertThrowsError(try store.commit(preview))
        XCTAssertEqual(try Data(contentsOf: file), Data("{}".utf8))
    }

    @MainActor
    func testBackupDocumentRoundTripRechecksCiphertextAndUndoNeedsNoProvider() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let left = root.appendingPathComponent("left"), right = root.appendingPathComponent("right")
        let folder = root.appendingPathComponent("storage", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let original = Data("# keep this comment\n".utf8) + Self.second
        let a = try await device(left, local: original)
        let b = try await device(right, local: Self.first)
        let password = "document-test-only"
        let destination = ProfileBackup.Selection(action: .create, url: folder, session: a.sessionRevision)
        let file = folder.appendingPathComponent(destination.filename)
        let input = right.appendingPathComponent("input.yaml")
        let remote = try baseline(right, identity: input.standardizedFileURL.path)
        var push = Self.vault
        push.action = .push
        let version = try Version(Self.first, tag: "22763122", request: push)
        await b.syncProfile(push, session: b.sessionRevision, exchange: version.transfer(local: Self.first, previous: nil, push: true))
        XCTAssertEqual(try Data(contentsOf: remote), version.state)
        await a.transferBackup(destination, password: password)
        let cipher = try Data(contentsOf: file)
        XCTAssertTrue(cipher.starts(with: "CNS1".utf8))
        XCTAssertNil(cipher.range(of: original))
        XCTAssertNil(cipher.range(of: Data(password.utf8)))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), [destination.filename])
        XCTAssertFalse(FileManager.default.fileExists(atPath: left.appendingPathComponent("ClashNext.ProfileSync").path))
        await a.transferBackup(destination, password: "another")
        XCTAssertTrue(a.syncMessage?.contains("未覆盖") == true)
        XCTAssertEqual(try Data(contentsOf: file), cipher)
        let session = b.sessionRevision
        let from = ProfileBackup.Selection(action: .restore, url: file, session: session)
        await b.transferBackup(from, password: "wrong")
        XCTAssertNil(b.syncReview)
        await b.transferBackup(from, password: password)
        let cancelled = try XCTUnwrap(b.syncReview)
        XCTAssertTrue(cancelled.restoring && b.canAcceptSyncReview)
        XCTAssertEqual(cancelled.profile.bytes, original)
        XCTAssertFalse(cancelled.origin.contains(folder.path))
        XCTAssertFalse(b.profileReadyToStart)
        b.discardSyncReview(id: cancelled.id)
        XCTAssertEqual(b.currentProfile?.bytes, Self.first)
        for scenario in ["same plaintext", "identical copy", "removed", "local edit", "settings"] {
            try cipher.write(to: file, options: .atomic)
            await b.transferBackup(from, password: password)
            let current = try XCTUnwrap(b.syncReview)
            await b.acceptSyncReview(id: cancelled.id, request: nil)
            XCTAssertEqual(b.syncReview?.id, current.id)
            let settings = right.appendingPathComponent("settings.json")
            switch scenario {
            case "same plaintext":
                let replacement = try ProfileBackup.transform(original, password: password, action: .create)
                XCTAssertNotEqual(replacement, cipher)
                try replacement.write(to: file, options: .atomic)
            case "identical copy": try cipher.write(to: file, options: .atomic)
            case "removed": try FileManager.default.removeItem(at: file)
            case "local edit": try Self.third.write(to: input, options: .atomic)
            default: try Data(#"{"ipv6":true}"#.utf8).write(to: settings)
            }
            await b.acceptSyncReview(id: current.id, request: nil)
            XCTAssertNil(b.syncReview)
            XCTAssertEqual(b.currentProfile?.bytes, Self.first)
            XCTAssertEqual(b.sessionRevision, session)
            XCTAssertEqual(try Data(contentsOf: remote), version.state)
            XCTAssertNil(b.syncUndoSession)
            if scenario == "local edit" { try Self.first.write(to: input, options: .atomic) }
            if scenario == "settings" { try FileManager.default.removeItem(at: settings) }
        }
        try cipher.write(to: file, options: .atomic)
        await b.transferBackup(from, password: password)
        await b.acceptSyncReview(id: try XCTUnwrap(b.syncReview?.id), request: nil)
        XCTAssertEqual(b.currentProfile?.bytes, original)
        XCTAssertEqual(try Data(contentsOf: input), Self.first)
        XCTAssertFalse(b.isLocalRuntimeRunning || b.isSystemTunnelConnected)
        let applied = try XCTUnwrap(b.syncUndoSession)
        XCTAssertNotEqual(session, applied)
        await b.transferBackup(from, password: password)
        XCTAssertNil(b.syncReview)
        try FileManager.default.removeItem(at: folder)
        await b.reviewSyncUndo(session: applied)
        let undo = try XCTUnwrap(b.syncReview)
        XCTAssertTrue(undo.reverting)
        await b.acceptSyncReview(id: undo.id, request: nil)
        XCTAssertNil(b.syncUndoSession)
        XCTAssertEqual(b.currentProfile?.bytes, Self.first)
        XCTAssertEqual(try Data(contentsOf: remote), version.state)
        XCTAssertFalse(b.redactedDiagnosticsString().contains(password))
        print("CN_APPLE_BACKUP_DOCUMENT_RECHECK_UNDO_OK")
    }

    @MainActor
    func testBackupDocumentRefusesAliasesCorruptionAndDeviceSecretsWithoutPublishing() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try await device(root)
        let session = store.sessionRevision
        let password = "document-test-only"
        let file = root.appendingPathComponent("copy.cns")
        let cipher = try ProfileBackup.transform(Self.first, password: password, action: .create)
        for yaml in ["secret: test-only", "proxies: [{name: x, type: http, server: edge.test, port: 80, routing-mark: 0}]",
                     "proxies: [{name: x, type: http, server: edge.test, port: 80, interface-name: lo}]"] {
            XCTAssertThrowsError(try ProfileBackup.transform(Data(yaml.utf8), password: password, action: .create))
        }
        var corrupted = cipher
        corrupted[corrupted.count - 1] ^= 1
        let other = root.appendingPathComponent("elsewhere.cns")
        try cipher.write(to: other)
        let from = ProfileBackup.Selection(action: .restore, url: file, session: session)
        for scenario in ["symlink", "hardlink", "damaged", "too large", "plaintext"] {
            switch scenario {
            case "symlink": try FileManager.default.createSymbolicLink(at: file, withDestinationURL: other)
            case "hardlink": try FileManager.default.linkItem(at: other, to: file)
            case "damaged": try corrupted.write(to: file)
            case "too large":
                try cipher.write(to: file)
                let handle = try FileHandle(forWritingTo: file)
                try handle.truncate(atOffset: UInt64((ProfileInspector.maximumSizeMiB + 1) * 1024 * 1024))
                try handle.close()
            default: try Self.first.write(to: file)
            }
            await store.transferBackup(from, password: password)
            XCTAssertNil(store.syncReview, scenario)
            XCTAssertNil(store.currentProfile, scenario)
            XCTAssertEqual(store.sessionRevision, session)
            XCTAssertNil(store.syncUndoSession)
            try FileManager.default.removeItem(at: file)
        }
        try cipher.write(to: file)
        await store.transferBackup(from, password: password)
        await store.acceptSyncReview(id: try XCTUnwrap(store.syncReview?.id), request: nil)
        XCTAssertEqual(store.currentProfile?.bytes, Self.first)
        XCTAssertNil(store.syncUndoSession)
        XCTAssertEqual(try Data(contentsOf: other), cipher)
        print("CN_APPLE_BACKUP_DOCUMENT_SAFE_IMPORT_OK")
    }

    @MainActor
    func testTwoDevicesReviewCancelReplayAndUndoRemainsALocalEdit() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let left = root.appendingPathComponent("left"), right = root.appendingPathComponent("right")
        let a = try await device(left, local: Self.first), b = try await device(right)
        let input = left.appendingPathComponent("input.yaml")
        let aState = try baseline(left, identity: input.standardizedFileURL.path), bState = try baseline(right)
        let pull = Self.vault
        var push = pull
        push.action = .push
        let v1 = try Version(Self.first, tag: "22763122", request: pull)
        let v2 = try Version(Self.second, tag: "22763222", request: pull)
        await a.syncProfile(push, session: a.sessionRevision, exchange: v1.transfer(local: Self.first, previous: nil, push: true))
        XCTAssertEqual(try Data(contentsOf: aState), v1.state)
        await b.syncProfile(pull, session: b.sessionRevision, exchange: v1.transfer(local: nil, previous: nil))
        let initial = try XCTUnwrap(b.syncReview)
        XCTAssertNil(b.currentProfile)
        XCTAssertFalse(FileManager.default.fileExists(atPath: bState.path))
        XCTAssertFalse(b.profileReadyToStart)
        await b.startLocalRuntime()
        XCTAssertFalse(b.isLocalRuntimeRunning)
        XCTAssertNil(b.currentProfile)
        await b.acceptSyncReview(id: initial.id, request: pull, exchange: v1.transfer(local: nil, previous: nil))
        XCTAssertEqual(b.currentProfile?.bytes, Self.first)
        XCTAssertEqual(try Data(contentsOf: bState), v1.state)

        try Self.second.write(to: input, options: .atomic)
        await a.importProfileFile(at: input)
        await a.confirmPendingReplacement()
        await a.syncProfile(push, session: a.sessionRevision, exchange: v2.transfer(local: Self.second, previous: v1.state, push: true))
        XCTAssertEqual(try Data(contentsOf: aState), v2.state)
        let session = b.sessionRevision
        let update = v2.transfer(local: Self.first, previous: v1.state)
        await b.syncProfile(pull, session: session, exchange: update)
        let cancelled = try XCTUnwrap(b.syncReview)
        XCTAssertEqual(cancelled.diff?.rules?.old_count, 1)
        XCTAssertEqual(cancelled.diff?.rules?.new_count, 2)
        XCTAssertEqual(cancelled.diff?.sourceRange, .changed(first: 2, oldLines: 2, newLines: 2, oldSpan: 1, newSpan: 1))
        b.discardSyncReview(id: cancelled.id)
        XCTAssertNil(b.syncReview)
        XCTAssertEqual(b.currentProfile?.bytes, Self.first)
        XCTAssertEqual(try Data(contentsOf: bState), v1.state)
        await b.syncProfile(pull, session: session, exchange: update)
        let reviewed = try XCTUnwrap(b.syncReview)
        await b.acceptSyncReview(id: cancelled.id, request: pull, exchange: update)
        XCTAssertEqual(b.syncReview?.id, reviewed.id)
        XCTAssertEqual(try Data(contentsOf: bState), v1.state)
        await b.acceptSyncReview(id: reviewed.id, request: pull, exchange: update)
        XCTAssertEqual(b.currentProfile?.bytes, Self.second)
        XCTAssertNotEqual(b.sessionRevision, session)
        XCTAssertFalse(b.isLocalRuntimeRunning)
        XCTAssertFalse(b.isSystemTunnelConnected)
        XCTAssertEqual(try Data(contentsOf: bState), v2.state)
        await b.reviewSyncUndo(session: session)
        XCTAssertNil(b.syncReview)
        await b.reviewSyncUndo(session: try XCTUnwrap(b.syncUndoSession))
        let undo = try XCTUnwrap(b.syncReview)
        XCTAssertTrue(undo.reverting)
        XCTAssertEqual(undo.profile.bytes, Self.first)
        XCTAssertEqual(undo.diff?.sourceRange, cancelled.diff?.sourceRange)
        XCTAssertEqual(undo.diff?.old_profile_id, cancelled.diff?.new_profile_id)
        XCTAssertEqual(undo.diff?.new_profile_id, cancelled.diff?.old_profile_id)
        await b.acceptSyncReview(id: undo.id, request: nil) { _, _ in
            XCTFail("Offline undo must not contact storage")
            throw ProfileSync.Failure.invalid
        }
        XCTAssertEqual(b.currentProfile?.bytes, Self.first)
        XCTAssertNil(b.syncUndoSession)
        XCTAssertEqual(try Data(contentsOf: bState), v2.state)
        XCTAssertEqual(try Data(contentsOf: aState), v2.state)
        XCTAssertEqual(try Data(contentsOf: input), Self.second)
        var status = pull
        status.action = .status
        await b.syncProfile(status, session: b.sessionRevision) { stage, _ in
            let local = try Data(contentsOf: stage.appendingPathComponent("profile.yaml"))
            let state = try Data(contentsOf: stage.appendingPathComponent("profile.yaml.sync.json"))
            let saved = try XCTUnwrap(JSONSerialization.jsonObject(with: state) as? [String: Any])
            guard state == v2.state, local == v1.bytes, saved["local_sha256"] as? String != local.sha256Hex else {
                throw ProfileSync.Failure.invalid
            }
            return .localChanged
        }
        XCTAssertEqual(b.syncMessage, ProfileSync.Status.localChanged.label)

        // The other device now publishes a third version. The undo and its v2
        // baseline must both survive a divergent pull and a read-only inspection.
        let v3 = try Version(Self.third, tag: "22763322", request: pull)
        try Self.third.write(to: input, options: .atomic)
        await a.importProfileFile(at: input)
        await a.confirmPendingReplacement()
        await a.syncProfile(push, session: a.sessionRevision, exchange: v3.transfer(local: Self.third, previous: v2.state, push: true))
        await b.syncProfile(pull, session: b.sessionRevision) { stage, _ in
            XCTAssertEqual(try Data(contentsOf: stage.appendingPathComponent("profile.yaml")), v1.bytes)
            XCTAssertEqual(try Data(contentsOf: stage.appendingPathComponent("profile.yaml.sync.json")), v2.state)
            try v3.bytes.write(to: stage.appendingPathComponent("profile.remote-v3.yaml"))
            return .conflict
        }
        XCTAssertTrue(b.canCompareSync(pull))
        await b.syncProfile(pull, session: b.sessionRevision, compare: true, exchange: v3.transfer(local: nil, previous: nil))
        let remote = try XCTUnwrap(b.syncReview)
        XCTAssertTrue(remote.comparisonOnly)
        XCTAssertEqual(remote.diff?.old_profile_id, v1.bytes.sha256Hex)
        XCTAssertEqual(remote.diff?.new_profile_id, v3.bytes.sha256Hex)
        await b.acceptSyncReview(id: remote.id, request: nil)
        b.discardSyncReview(id: remote.id)
        XCTAssertEqual(b.currentProfile?.bytes, Self.first)
        XCTAssertEqual(try Data(contentsOf: aState), v3.state)
        XCTAssertEqual(try Data(contentsOf: bState), v2.state)
        let files = try FileManager.default.contentsOfDirectory(atPath: bState.deletingLastPathComponent().path)
        XCTAssertEqual(Set(files), ["profile.yaml.sync.json", "profile.yaml.sync.json.lock"])
        print("CN_APPLE_SYNC_TWO_DEVICES_REVIEW_UNDO_OK")
    }

    @MainActor
    func testS3ConflictIsolatedComparisonRetryAndSessionPrivacy() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try await device(root, local: Self.first)
        let file = root.appendingPathComponent("input.yaml")
        var request = Self.vault
        request.provider = "s3"
        request.endpoint = "https://storage.example.invalid"
        request.region = "us-east-1"
        request.bucket = "private-vault"
        request.key = "backup/profile.cns"
        let state = try baseline(root, identity: file.standardizedFileURL.path, request: request)
        let version = try Version(Self.second, tag: "22763222", request: request)
        let session = store.sessionRevision
        await store.syncProfile(request, session: session) { stage, _ in
            try Self.third.write(to: stage.appendingPathComponent("profile.yaml.bak"))
            throw URLError(.timedOut, userInfo: [NSLocalizedDescriptionKey: Self.vault.secret])
        }
        XCTAssertEqual(store.syncRetry, .pull)
        XCTAssertFalse((store.syncMessage ?? "").contains(request.secret))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: state.deletingLastPathComponent().path).isEmpty)
        store.syncFormEdited()
        XCTAssertNil(store.syncRetry)
        XCTAssertNil(store.syncMessage)
        await store.syncProfile(request, session: session) { stage, _ in
            XCTAssertEqual(try Data(contentsOf: stage.appendingPathComponent("profile.yaml")), Self.first)
            try Self.second.write(to: stage.appendingPathComponent("profile.remote-v2.yaml"))
            return .conflict
        }
        XCTAssertNil(store.syncRetry)
        XCTAssertTrue(store.canCompareSync(request))
        var other = request
        other.key = "other.cns"
        XCTAssertFalse(store.canCompareSync(other))
        await store.syncProfile(request, session: session, compare: true, exchange: version.transfer(local: nil, previous: nil))
        let review = try XCTUnwrap(store.syncReview)
        XCTAssertTrue(review.comparisonOnly)
        XCTAssertNotNil(review.diff)
        XCTAssertEqual(review.profile.bytes, Self.second)
        XCTAssertFalse(store.canAcceptSyncReview)
        await store.acceptSyncReview(id: review.id, request: nil)
        store.discardSyncReview(id: review.id)
        XCTAssertEqual(store.currentProfile?.bytes, Self.first)
        XCTAssertEqual(store.sessionRevision, session)
        XCTAssertEqual(try Data(contentsOf: file), Self.first)
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: state.deletingLastPathComponent().path).isEmpty)
        store.syncFormEdited()
        XCTAssertFalse(store.canCompareSync(request))
        let output = review.origin + (store.syncMessage ?? "") + store.redactedDiagnosticsString() + state.path
        for credential in [request.username, request.secret, request.password] { XCTAssertFalse(output.contains(credential)) }
        print("CN_APPLE_SYNC_S3_CONFLICT_RETRY_PRIVACY_OK")
    }

    @MainActor
    func testRejectChangedFileBaselineSettingsAndRefusedApplicationPreservesUndo() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try await device(root, local: Self.first)
        let file = root.appendingPathComponent("input.yaml"), settings = root.appendingPathComponent("settings.json")
        let request = Self.vault
        let state = try baseline(root, identity: file.standardizedFileURL.path)
        let v1 = try Version(Self.first, tag: "22763122", request: request)
        let v2 = try Version(Self.second, tag: "22763222", request: request)
        let v3 = try Version(Self.third, tag: "22763322", request: request)
        var push = request
        push.action = .push
        await store.syncProfile(push, session: store.sessionRevision, exchange: v1.transfer(local: Self.first, previous: nil, push: true))
        await store.syncProfile(request, session: store.sessionRevision, exchange: v2.transfer(local: Self.first, previous: v1.state))
        await store.acceptSyncReview(id: try XCTUnwrap(store.syncReview?.id), request: request,
                                     exchange: v2.transfer(local: Self.first, previous: v1.state))
        XCTAssertEqual(store.currentProfile?.bytes, Self.second)
        let session = store.sessionRevision
        let next = v3.transfer(local: Self.second, previous: v2.state)
        for change in ["file", "baseline", "settings", "cancel"] {
            await store.syncProfile(request, session: session, exchange: next)
            let id = try XCTUnwrap(store.syncReview?.id)
            switch change {
            case "file": try Self.third.write(to: file, options: .atomic)
            case "baseline": try v1.state.write(to: state, options: .atomic)
            case "settings": try Data(#"{"ipv6":true}"#.utf8).write(to: settings)
            default: break
            }
            let confirmation = Task { @MainActor in await store.acceptSyncReview(id: id, request: request, exchange: next) }
            if change == "cancel" { confirmation.cancel() }
            await confirmation.value
            XCTAssertEqual(store.currentProfile?.bytes, Self.second)
            XCTAssertEqual(store.sessionRevision, session)
            XCTAssertEqual(store.syncUndoSession, session)
            XCTAssertEqual(try Data(contentsOf: state), change == "baseline" ? v1.state : v2.state)
            XCTAssertEqual(try Data(contentsOf: file), change == "file" ? Self.third : Self.first)
            try Self.first.write(to: file, options: .atomic)
            try v2.state.write(to: state, options: .atomic)
            if change == "settings" { try FileManager.default.removeItem(at: settings) }
        }
        try Data("not-json".utf8).write(to: settings)
        await store.syncProfile(request, session: session, exchange: next)
        let rejected = try XCTUnwrap(store.syncReview)
        XCTAssertFalse(store.canAcceptSyncReview)
        await store.acceptSyncReview(id: rejected.id, request: request, exchange: next)
        XCTAssertFalse((store.syncMessage ?? "").contains("已核对远端并应用"))
        XCTAssertEqual(store.currentProfile?.bytes, Self.second)
        XCTAssertEqual(try Data(contentsOf: state), v2.state)
        store.discardSyncReview(id: rejected.id)
        try FileManager.default.removeItem(at: settings)
        await store.reviewSyncUndo(session: session)
        XCTAssertEqual(store.syncReview?.profile.bytes, Self.first)
        print("CN_APPLE_SYNC_STALE_REFUSAL_PRESERVES_UNDO_OK")
    }

    @MainActor
    func testConfirmRequiresSameDestinationVersionAndContentAndPreservesUndo() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        for provider in ["webdav", "s3"] {
            var request = Self.vault
            if provider == "s3" {
                request.provider = provider
                request.endpoint = "https://storage.example.invalid"
                request.region = "us-east-1"
                request.bucket = "user-vault"
                request.key = "profile.cns"
            }
            let dir = root.appendingPathComponent(provider)
            let store = try await device(dir)
            let state = try baseline(dir, request: request)
            let first = try Version(Self.first, tag: "226122", request: request)
            let second = try Version(Self.second, tag: "226222", request: request)
            let third = try Version(Self.third, tag: "226322", request: request)
            let retagged = try Version(Self.third, tag: "226422", request: request)
            for (version, previous) in [(first, nil as Version?), (second, first)] {
                let transfer = version.transfer(local: previous?.bytes, previous: previous?.state)
                await store.syncProfile(request, session: store.sessionRevision, exchange: transfer)
                await store.acceptSyncReview(id: try XCTUnwrap(store.syncReview?.id), request: request, exchange: transfer)
                XCTAssertEqual(store.currentProfile?.bytes, version.bytes)
            }
            let session = store.sessionRevision
            XCTAssertEqual(store.syncUndoSession, session)
            let pull = third.transfer(local: second.bytes, previous: second.state)
            let denied: ProfileSync.Exchange = { _, _ in
                try ProfileSync.decodeResponse(Data(#"{"error":"private-provider-response","code":"access_denied"}"#.utf8))
            }
            await store.syncProfile(request, session: session, exchange: denied)
            XCTAssertTrue(store.syncAccessRevoked)
            XCTAssertNil(store.syncRetry)
            XCTAssertNil(store.syncReview)
            XCTAssertEqual(store.syncUndoSession, session)
            XCTAssertEqual(try Data(contentsOf: state), second.state)
            store.syncFormEdited()
            XCTAssertFalse(store.syncAccessRevoked)
            await store.syncProfile(request, session: session, exchange: pull)
            let rejectedID = try XCTUnwrap(store.syncReview?.id)
            await store.acceptSyncReview(id: rejectedID, request: request, exchange: denied)
            XCTAssertTrue(store.syncAccessRevoked)
            XCTAssertTrue(store.syncMessage?.contains("拒绝访问") == true)
            XCTAssertFalse(store.syncMessage?.contains("private-provider-response") == true)
            XCTAssertNil(store.syncReview)
            XCTAssertNil(store.syncRetry)
            XCTAssertEqual(store.currentProfile?.bytes, second.bytes)
            XCTAssertEqual(store.syncUndoSession, session)
            XCTAssertEqual(try Data(contentsOf: state), second.state)
            store.syncFormEdited()
            print("CN_APPLE_SYNC_DENIED_PRESERVES_UNDO \(provider)")
            for scenario in ["target", "push", "tag", "bytes", "conflict", "offline"] {
                await store.syncProfile(request, session: session, exchange: pull)
                let id = try XCTUnwrap(store.syncReview?.id)
                var confirmation = request
                if scenario == "target" { confirmation.username += "-other" }
                if scenario == "push" { confirmation.action = .push }
                await store.acceptSyncReview(id: id, request: confirmation) { stage, payload in
                    switch scenario {
                    case "tag":
                        let changed = stage.appendingPathComponent("profile.yaml.sync.json")
                        _ = try pull(stage, payload)
                        try retagged.state.write(to: changed, options: .atomic)
                        return .pulled
                    case "bytes":
                        _ = try pull(stage, payload)
                        try first.bytes.write(to: stage.appendingPathComponent("profile.yaml"), options: .atomic)
                        return .pulled
                    case "conflict": return .conflict
                    case "offline": throw URLError(.timedOut, userInfo: [NSLocalizedDescriptionKey: Self.vault.secret])
                    default: XCTFail("Wrong target or action reached storage"); throw ProfileSync.Failure.invalid
                    }
                }
                XCTAssertNil(store.syncReview)
                XCTAssertEqual(store.sessionRevision, session)
                XCTAssertEqual(store.currentProfile?.bytes, second.bytes)
                XCTAssertEqual(try Data(contentsOf: state), second.state)
                XCTAssertEqual(store.syncUndoSession, session)
                XCTAssertFalse((store.syncMessage ?? "").contains(Self.vault.secret))
                if scenario != "target" && scenario != "push" { XCTAssertEqual(store.syncRetry, .pull) }
            }
            await store.reviewSyncUndo(session: session)
            XCTAssertEqual(store.syncReview?.profile.bytes, first.bytes)
        }
        print("CN_APPLE_SYNC_RECHECK_DESTINATION_VERSION_CONTENT_UNDO_OK")
    }

    @MainActor
    func testUploadReplyCannotAdvanceChangedFileOrCompetingBaseline() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try await device(root, local: Self.first)
        let file = root.appendingPathComponent("input.yaml")
        var push = Self.vault
        push.action = .push
        let state = try baseline(root, identity: file.standardizedFileURL.path)
        let v1 = try Version(Self.first, tag: "22763122", request: push)
        let v2 = try Version(Self.second, tag: "22763222", request: push)
        let transfer = v1.transfer(local: Self.first, previous: nil, push: true)
        await store.syncProfile(push, session: store.sessionRevision) { stage, payload in
            let result = try transfer(stage, payload)
            try Self.second.write(to: file, options: .atomic)
            return result
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: state.path))
        XCTAssertEqual(try Data(contentsOf: file), Self.second)
        try Self.first.write(to: file, options: .atomic)
        await store.syncProfile(push, session: store.sessionRevision) { stage, payload in
            let result = try transfer(stage, payload)
            try v2.state.write(to: state, options: .atomic)
            return result
        }
        XCTAssertEqual(try Data(contentsOf: state), v2.state)
        XCTAssertEqual(store.currentProfile?.bytes, Self.first)
        XCTAssertNotEqual(store.syncMessage, ProfileSync.Status.pushed.label)
        print("CN_APPLE_SYNC_UPLOAD_RACE_OK")
    }
}
