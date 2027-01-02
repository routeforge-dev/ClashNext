import Foundation
import XCTest
@testable import ClashNext_iOS

final class SubscriptionTests: XCTestCase {
    private static let firstURL = "https://one.example.invalid/private-path?token=private-token"
    private static let secondURL = "https://two.example.invalid/b.yaml"
    private static let first = Data((SampleProfiles.primaryClashYAML + "\n# first\n").utf8)
    private static let second = Data("mode: rule\nrules: ['MATCH,REJECT']\n".utf8)

    private actor Responses {
        private var queue: [Data?]
        init(_ queue: [Data?]) { self.queue = queue }
        func next() throws -> Data {
            guard !queue.isEmpty else { throw SubscriptionProblem.network }
            guard let data = queue.removeFirst() else { throw URLError(.timedOut) }
            return data
        }
    }

    @MainActor private func makeStore(_ root: URL, fetch: @escaping ProfileSubscriptions.Fetch) async -> ClashNextStore {
        let library = ProfileSubscriptions(copy: ManagedClashCopy(root: root), keychain: SubscriptionAddresses(enabled: false),
                                           fetch: fetch)
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"),
                                   defaults: UserDefaults(suiteName: UUID().uuidString)!, subscriptions: library)
        await store.refreshTunnelPreferences()
        library.setActive(true)
        return store
    }

    @MainActor
    func testLocalProbeGrantRequiresLiveReadbackAndExpiresOnReloadOrClose() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = await makeStore(root) { _ in Self.second }
        let file = root.appendingPathComponent("loopback.yaml")
        // Both the upstream and its test URL stay on loopback; no external DNS or HTTP.
        let local = Data("""
        proxies:
          - { name: edge, type: socks5, server: 127.0.0.1, port: 1 }
        proxy-groups:
          - { name: Auto, type: url-test, proxies: [edge], url: 'http://127.0.0.1:1/check', interval: 300 }
        rules: ['MATCH,Auto']

        """.utf8)
        try local.write(to: file)
        await store.importProfileFile(at: file)
        XCTAssertNil(store.localHealthProbes)
        await store.startLocalRuntime()
        let port = store.localProxyPort
        XCTAssertEqual(store.localHealthProbes, false)
        let initial = try XCTUnwrap(store.snapshot?.healthTicket)
        await store.setHealthProbes(true, ticket: initial)
        XCTAssertEqual(store.localHealthProbes, true)
        XCTAssertNil(store.probeFeedback)
        let stop = try XCTUnwrap(store.snapshot?.healthTicket)
        await store.setHealthProbes(false, ticket: stop)
        XCTAssertEqual(store.localHealthProbes, false)
        await store.setHealthProbes(true, ticket: initial)
        XCTAssertEqual(store.localHealthProbes, false)
        let again = try XCTUnwrap(store.snapshot?.healthTicket)
        await store.setHealthProbes(true, ticket: again)
        let previous = try XCTUnwrap(store.snapshot?.healthTicket)
        try Self.second.write(to: file)
        await store.importProfileFile(at: file)
        XCTAssertEqual(store.localHealthProbes, true)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.currentProfile?.bytes, Self.second)
        XCTAssertEqual(store.localProxyPort, port)
        XCTAssertEqual(store.localHealthProbes, false)
        XCTAssertNotEqual(previous, store.snapshot?.healthTicket)
        await store.setHealthProbes(true, ticket: try XCTUnwrap(store.snapshot?.healthTicket))
        XCTAssertEqual(store.localHealthProbes, false)
        XCTAssertNotNil(store.probeFeedback)
        try local.write(to: file)
        await store.importProfileFile(at: file)
        await store.confirmPendingReplacement()
        let newTicket = try XCTUnwrap(store.snapshot?.healthTicket)
        await store.setHealthProbes(true, ticket: newTicket)
        XCTAssertEqual(store.localHealthProbes, true)
        await store.stopLocalRuntime()
        XCTAssertNil(store.localHealthProbes)
        await store.startLocalRuntime()
        await store.setHealthProbes(true, ticket: newTicket)
        XCTAssertEqual(store.localHealthProbes, false)
        await store.stopLocalRuntime()
        print("CN_APPLE_SESSION_HEALTH_PROBES_OK")
    }

    func testHTTPSOnlyNoCredentialCacheRedirectOrPartialResponse() throws {
        let url = try SubscriptionDownload.address(Self.firstURL)
        XCTAssertEqual(url.absoluteString, Self.firstURL)
        for text in ["http://test.invalid", "https://user:pass@test.invalid", "https://@test.invalid",
                     "https://test.invalid/#", "https://test.invalid/#secret", "https:///path", " https://test.invalid",
                     "https://test.invalid/\n", "https://test.invalid/" + String(repeating: "a", count: 8192)] {
            XCTAssertThrowsError(try SubscriptionDownload.address(text))
        }
        let config = SubscriptionDownload.configuration()
        XCTAssertNil(config.httpCookieStorage)
        XCTAssertNil(config.urlCache)
        XCTAssertNil(config.urlCredentialStorage)
        XCTAssertFalse(config.httpShouldSetCookies)
        XCTAssertLessThanOrEqual(config.timeoutIntervalForResource, 30)
        func response(_ code: Int, url: URL, size: Int = 0) throws -> HTTPURLResponse {
            try XCTUnwrap(HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1",
                                          headerFields: ["Content-Length": String(size)]))
        }
        for code in [206, 302, 307, 401, 500] {
            let http = try response(code, url: url)
            XCTAssertThrowsError(try SubscriptionDownload.check(http, for: url)) { error in
                XCTAssertEqual(error as? SubscriptionProblem, (300...399).contains(code) ? .redirect : .http(code))
            }
        }
        let different = try response(200, url: SubscriptionDownload.address(Self.secondURL))
        XCTAssertThrowsError(try SubscriptionDownload.check(different, for: url))
        let oversized = try response(200, url: url, size: SubscriptionDownload.limit + 1)
        XCTAssertThrowsError(try SubscriptionDownload.check(oversized, for: url)) { error in
            XCTAssertEqual(error as? SubscriptionProblem, .size)
        }
    }

    @MainActor
    func testSubscriptionNameRejectsURLAndSecretsAndSurvivesAddressRecovery() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = await makeStore(root) { _ in throw URLError(.notConnectedToInternet) }
        let library = store.subscriptions
        for name in ["https://one.invalid", "one.example.invalid", "private-path", "主力 private-token", "A\nB", String(repeating: "组", count: 25)] {
            let added = await library.add(Self.firstURL, name: name)
            XCTAssertFalse(added)
        }
        XCTAssertTrue(library.sources.isEmpty)
        await library.add(Self.firstURL, name: "  主力 01  ")
        let original = try XCTUnwrap(library.selected)
        XCTAssertEqual(original.title, "主力 01")
        library.setActive(false)
        let reopened = await makeStore(root) { _ in throw URLError(.notConnectedToInternet) }
        let restored = reopened.subscriptions
        XCTAssertEqual(restored.selected?.title, "主力 01")
        XCTAssertFalse(restored.canFetch(original))
        await restored.add(Self.firstURL)
        XCTAssertEqual(restored.selected, original)
        XCTAssertTrue(restored.canFetch(original))
        let index = try XCTUnwrap(SubscriptionArchive(copy: ManagedClashCopy(root: root)).load().0)
        for secret in ["private-path", "private-token", "one.example.invalid"] {
            XCTAssertNil(index.range(of: Data(secret.utf8)))
        }
    }

    @MainActor
    func testTwoSourcesStaleConfirmationPrivateRecoveryAndRollback() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let next = Self.first + Data("# changed\n".utf8)
        let responses = Responses([Self.first, Self.second, next, nil, Data([0xff])])
        let store = await makeStore(root) { _ in try await responses.next() }
        let library = store.subscriptions
        await library.add(Self.firstURL)
        let a = try XCTUnwrap(library.selected)
        XCTAssertFalse(a.inKeychain)
        XCTAssertFalse(a.automatic)
        await library.refresh(a.id)
        let stale = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        XCTAssertNil(store.currentProfile)
        await library.add(Self.secondURL)
        let b = try XCTUnwrap(library.selected)
        XCTAssertNotEqual(a.selectionID, b.selectionID)
        await library.refresh(b.id)
        let bReview = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        try await store.confirmSubscription(bReview)
        XCTAssertEqual(store.currentProfile?.bytes, Self.second)
        XCTAssertFalse(store.isLocalRuntimeRunning)
        XCTAssertFalse(store.isSystemTunnelConnected)
        XCTAssertFalse(store.subscriptionInTunnel(try XCTUnwrap(library.selected)))
        library.select(a.id)
        do { try await store.confirmSubscription(stale); XCTFail("Accepted an obsolete review") }
        catch { XCTAssertEqual(error as? SubscriptionProblem, .stale) }
        XCTAssertEqual(store.currentProfile?.bytes, Self.second)
        XCTAssertTrue(library.hasCandidate(a.id))
        let firstReview = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        try await store.confirmSubscription(firstReview)
        XCTAssertEqual(store.currentProfile?.bytes, Self.first)
        XCTAssertTrue(store.subscriptionInSession(try XCTUnwrap(library.selected)))
        XCTAssertFalse(store.updatingManaged)
        await library.refresh(a.id)
        let update = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        let lines = Self.first.filter { $0 == 10 }.count
        XCTAssertEqual(update.diff?.sourceRange, .changed(first: lines + 1, oldLines: lines, newLines: lines + 1, oldSpan: 0, newSpan: 1))
        XCTAssertEqual(update.diff?.rules?.equal, true)
        XCTAssertEqual(store.currentProfile?.bytes, Self.first)
        try await store.confirmSubscription(update)
        XCTAssertEqual(store.lastComparison?.source, "订阅候选")
        XCTAssertEqual(store.lastProfileDiff?.sourceRange, update.diff?.sourceRange)
        XCTAssertEqual(store.currentProfile?.bytes, next)
        await library.refresh(a.id)
        XCTAssertEqual(library.problem(a.id), .timeout)
        await library.refresh(a.id)
        XCTAssertEqual(library.problem(a.id), .invalid)
        XCTAssertNil(library.problem(b.id))
        XCTAssertEqual(library.selected?.confirmed?.digest, next.sha256Hex)
        XCTAssertEqual(library.selected?.previous?.digest, Self.first.sha256Hex)
        XCTAssertEqual(store.currentProfile?.bytes, next)
        library.setActive(false)
        XCTAssertFalse(library.canFetch(a))
        XCTAssertFalse(library.canFetch(b))
        let directory = try ManagedClashCopy(root: root).subscriptionDirectory()
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        for file in files {
            let attrs = try FileManager.default.attributesOfItem(atPath: file.path)
            XCTAssertEqual(attrs[.posixPermissions] as? Int, 0o600)
            let content = try Data(contentsOf: file)
            for secret in ["private-token", "private-path", "one.example.invalid"] {
                XCTAssertNil(content.range(of: Data(secret.utf8)))
                XCTAssertFalse(file.lastPathComponent.contains(secret))
                XCTAssertFalse(store.redactedDiagnosticsString().contains(secret))
            }
        }
        let reopened = await makeStore(root) { _ in throw URLError(.notConnectedToInternet) }
        let restored = reopened.subscriptions
        XCTAssertEqual(restored.sources.count, 2)
        XCTAssertFalse(restored.canFetch(a))
        await restored.add(Self.firstURL)
        XCTAssertEqual(restored.selectedID, a.id)
        XCTAssertEqual(restored.sources.count, 2)
        XCTAssertTrue(restored.canFetch(a))
        let rollback = try await reopened.reviewSubscription(XCTUnwrap(restored.choice(.previous)))
        XCTAssertNil(reopened.currentProfile)
        try await reopened.confirmSubscription(rollback)
        XCTAssertEqual(reopened.currentProfile?.bytes, Self.first)
        XCTAssertEqual(restored.selected?.previous?.digest, next.sha256Hex)
        await restored.remove(a.id)
        XCTAssertEqual(restored.sources.map(\.id), [b.id])
        XCTAssertEqual(reopened.currentProfile?.bytes, Self.first)
        let other = try await reopened.reviewSubscription(XCTUnwrap(restored.choice(.confirmed)))
        try await reopened.confirmSubscription(other)
        XCTAssertEqual(reopened.currentProfile?.bytes, Self.second)
        print("CN_APPLE_SUBSCRIPTIONS_RECOVERY_OK")
    }

    @MainActor
    func testSessionUndoCannotRestoreRemovedSubscription() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = await makeStore(root) { _ in Self.second }
        let library = store.subscriptions
        await library.add(Self.secondURL)
        let id = try XCTUnwrap(library.selectedID)
        await library.refresh(id)
        let candidate = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        try await store.confirmSubscription(candidate)
        await store.beginSourceEdit()
        let edited = Self.second + Data("# local\n".utf8)
        store.updateSourceDraft(String(decoding: edited, as: UTF8.self))
        await store.previewSourceEdit()
        await store.confirmPendingReplacement()
        let session = try XCTUnwrap(store.sourceUndoSession)
        await store.reviewSourceUndo(session: session)
        XCTAssertTrue(store.pendingSourceUndo)
        await library.remove(id)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.sessionRevision, session)
        XCTAssertTrue(store.currentProfile?.bytes == edited)
        XCTAssertTrue(library.sources.isEmpty)
        XCTAssertFalse(store.pendingSourceUndo)
        XCTAssertTrue(store.errorBanner?.contains("未撤销") == true)
        print("CN_APPLE_SOURCE_UNDO_REMOVED_SUBSCRIPTION_REJECTED_OK")
    }

    @MainActor
    func testInvalidSelectionsAndLiveListenerCannotBeReplacedByCandidate() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let responses = Responses([Self.first, Self.second])
        let store = await makeStore(root) { _ in try await responses.next() }
        let library = store.subscriptions
        await library.add(Self.firstURL)
        let id = try XCTUnwrap(library.selectedID)
        await library.refresh(id)
        let original = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        try await store.confirmSubscription(original)
        await library.refresh(id)
        let early = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        await store.startLocalRuntime()
        let port = store.localProxyPort
        XCTAssertGreaterThan(port, 0)
        let group = try XCTUnwrap(store.snapshot?.orderedGroups.first { $0.isSelectable && $0.all.count > 1 })
        let alternate = try XCTUnwrap(group.all.first { $0 != group.now })
        await store.selectGroupMember(group: group.name, member: alternate)
        let saved = await store.saveGroupMember(group: group.name, member: alternate, revision: store.selectionRevision)
        XCTAssertTrue(saved)
        XCTAssertFalse(store.canReviewSubscription)
        do { try await store.confirmSubscription(early); XCTFail("Replaced a live local listener") }
        catch { XCTAssertEqual(error as? SubscriptionProblem, .stale) }
        XCTAssertEqual(store.localProxyPort, port)
        XCTAssertEqual(store.snapshot?.groups[group.name]?.now, alternate)
        XCTAssertFalse(store.redactedDiagnosticsString().contains("private-token"))
        await store.stopLocalRuntime()
        do { try await store.confirmSubscription(early); XCTFail("Replayed a pre-connection review") }
        catch { XCTAssertEqual(error as? SubscriptionProblem, .stale) }
        let invalid = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        XCTAssertTrue(invalid.requiresSelectionReset)
        do { try await store.confirmSubscription(invalid); XCTFail("Invalid saved choice was ignored") }
        catch { XCTAssertEqual(error as? SubscriptionProblem, .stale) }
        XCTAssertEqual(store.currentProfile?.bytes, Self.first)
        XCTAssertEqual(library.selected?.confirmed?.digest, Self.first.sha256Hex)
        XCTAssertEqual(store.savedGroupMembers, [group.name: alternate])
        try await store.resetSubscriptionSelections(invalid)
        XCTAssertEqual(store.savedGroupMembers, [:])
        XCTAssertEqual(store.currentProfile?.bytes, Self.first)
        let ready = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        XCTAssertFalse(ready.requiresSelectionReset)
        try await store.confirmSubscription(ready)
        XCTAssertEqual(store.currentProfile?.bytes, Self.second)
        XCTAssertEqual(library.selected?.previous?.digest, Self.first.sha256Hex)
        print("CN_APPLE_SUBSCRIPTIONS_SELECTION_GUARD_OK")
    }

    @MainActor
    func testConcurrentIndexChangeRejectsCommitWithoutLosingLastGoodCopy() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let responses = Responses([Self.second, Self.first])
        let store = await makeStore(root) { _ in try await responses.next() }
        let library = store.subscriptions
        await library.add(Self.firstURL)
        let id = try XCTUnwrap(library.selectedID)
        await library.refresh(id)
        let first = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        try await store.confirmSubscription(first)
        let old = store.sessionRevision
        await library.refresh(id)
        let pending = try await store.reviewSubscription(XCTUnwrap(library.choice(.candidate)))
        let other = await makeStore(root) { _ in Self.second }
        await other.subscriptions.add(Self.secondURL)
        do { try await store.confirmSubscription(pending); XCTFail("Overwrote another window's source list") }
        catch { XCTAssertEqual(error as? SubscriptionProblem, .storage) }
        XCTAssertEqual(store.sessionRevision, old)
        XCTAssertEqual(store.currentProfile?.bytes, Self.second)
        XCTAssertTrue(library.hasCandidate(id))
        library.reload()
        XCTAssertEqual(library.sources.count, 2)
        XCTAssertEqual(try XCTUnwrap(library.choice(.confirmed)).read().bytes, Self.second)
        XCTAssertNil(library.selected?.previous)
    }

    @MainActor
    func testAutomaticRefreshIsForegroundThrottledAndNeverApplies() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let responses = Responses([nil, Self.second, Self.first])
        let store = await makeStore(root) { _ in try await responses.next() }
        let library = store.subscriptions
        await library.add(Self.firstURL)
        let id = try XCTUnwrap(library.selectedID)
        let now = Date().addingTimeInterval(3600)
        await library.checkDue(now: now)
        XCTAssertNil(library.selected?.lastAttempt)
        await library.refresh(id, now: now)
        XCTAssertEqual(library.problem(id), .timeout)
        library.setAutomatic(true, id: id)
        await library.checkDue(now: now.addingTimeInterval(899))
        XCTAssertEqual(library.problem(id), .timeout)
        await library.checkDue(now: now.addingTimeInterval(900))
        XCTAssertNil(library.problem(id))
        XCTAssertTrue(library.hasCandidate(id))
        await library.checkDue(now: now.addingTimeInterval(1800))
        XCTAssertEqual(library.choice(.candidate)?.candidate?.bytes, Self.second)
        XCTAssertNil(store.currentProfile)
        XCTAssertNil(library.selected?.confirmed)
        library.discardCandidate(id)
        library.setActive(false)
        await library.checkDue(now: now.addingTimeInterval(2700))
        XCTAssertFalse(library.hasCandidate(id))
        XCTAssertEqual(library.selected?.lastAttempt, now.addingTimeInterval(900))
        XCTAssertFalse(store.isLocalRuntimeRunning)
    }

    @MainActor
    func testLateResponseAndOverlappingRefreshCannotCrossSources() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let started = AsyncStream<Void>.makeStream()
        let finish = AsyncStream<Void>.makeStream()
        let store = await makeStore(root) { url in
            if url.absoluteString == Self.firstURL {
                started.continuation.yield(())
                for await _ in finish.stream { break }
                return Self.first
            }
            return Self.second
        }
        let library = store.subscriptions
        await library.add(Self.firstURL)
        let first = try XCTUnwrap(library.selectedID)
        await library.add(Self.secondURL)
        let second = try XCTUnwrap(library.selectedID)
        library.select(first)
        let operation = Task { await library.refresh(first) }
        for await _ in started.stream { break }
        library.select(second)
        await library.refresh(second)
        XCTAssertNil(library.selected?.lastAttempt)
        XCTAssertEqual(library.refreshingID, first)
        finish.continuation.yield(())
        await operation.value
        XCTAssertEqual(library.selectedID, second)
        XCTAssertNil(library.choice(.candidate))
        XCTAssertTrue(library.hasCandidate(first))
        await library.refresh(second)
        XCTAssertEqual(library.choice(.candidate)?.candidate?.bytes, Self.second)
        XCTAssertNil(store.currentProfile)
    }
}
