#if CN_NATIVE_SCRIPTS
import Foundation
import XCTest
@testable import ClashNext_iOS

final class EndfieldCronTests: XCTestCase {
    @MainActor
    func testNativeNetworkGrantIsScopedToOneJob() async throws {
        let host = EndfieldCronHost.shared
        let owner = UUID()
        defer { host.stop(owner: owner) }
        let script = """
            $httpClient.get('https://fixture.invalid/', err => {
                if (!err) throw Error();
                $persistentStore.write('denied', 'outcome');
                $notification.post('Ready');
                $done();
            });
            """
        for grant: String? in ["https://127.0.0.1/", "https://1.1.1.1/status", nil] {
            let id = try XCTUnwrap(host.start(owner: owner, source: script, schedule: "* * * * *", allowedGet: grant))
            XCTAssertEqual(host.job?.allowedGet, grant)
            var notices: [String] = []
            await host.tick(id: id, now: Date(timeIntervalSince1970: 120), foreground: { true },
                            notificationsEnabled: { true }, deliver: { notices.append($0.title) })
            if grant == "https://127.0.0.1/" {
                XCTAssertEqual(host.job?.status, .invalidPolicy)
                XCTAssertNil(host.job?.lastAttempt)
                XCTAssertTrue(notices.isEmpty)
            } else {
                XCTAssertEqual(host.job?.status, .completed, grant == nil ? "Offline invocation" : "Nonmatching GET grant")
                XCTAssertEqual(host.job?.store["outcome"], "denied")
                XCTAssertEqual(notices, ["Ready"])
            }
            host.stop(owner: owner)
            XCTAssertNil(host.job)
        }
    }

    @MainActor
    func testNativeTimeoutAndExceptionDiscardEffectsAndClaimTheMinute() async throws {
        let host = EndfieldCronHost.shared
        let owner = UUID()
        defer { host.stop(owner: owner) }
        let cases: [(String, EndfieldCronHost.Status)] = [
            ("for (;;) {}", .timedOut), ("throw Error('private-guest-error')", .scriptError),
            ("$done(['界'.repeat(50000), '界'.repeat(50000)])", .sizeLimit),
        ]
        for (body, expected) in cases {
            let source = "$persistentStore.write('sensitive','key'); $notification.post('private'); " + body
            let id = try XCTUnwrap(host.start(owner: owner, source: source, schedule: "* * * * *"))
            await host.tick(id: id, now: Date(timeIntervalSince1970: 120), foreground: { true },
                            notificationsEnabled: { true }, deliver: { _ in XCTFail("Failed scripts cannot notify") })
            XCTAssertEqual(host.job?.status, expected)
            XCTAssertEqual(host.job?.lastAttempt, 2)
            XCTAssertEqual(host.job?.store, [:])
            host.stop(owner: owner)
        }
        print("CN_APPLE_CRON_FAILURE_CLASSES_OK")
    }

    @MainActor
    func testMinuteDeduplicationAndErrorAdvanceFeedNextTick() async throws {
        let worker = RecordingCronWorker([
            .init(status: .notDue, attemptedMinute: nil, effects: nil),
            .init(status: .completed, attemptedMinute: 2, effects: .init(writes: ["key": "saved"], notifications: [])),
            .init(status: .scriptError, attemptedMinute: 3, effects: nil),
            .init(status: .alreadyAttempted, attemptedMinute: nil, effects: nil)
        ])
        let host = EndfieldCronHost { await worker.run($0) }
        let owner = UUID()
        XCTAssertNil(host.start(owner: owner, source: "$done()", schedule: "* * * * * *"))
        XCTAssertNil(host.start(owner: owner, source: " ", schedule: "* * * * *"))
        let id = try XCTUnwrap(host.start(owner: owner, source: "$done()", schedule: "  *  * * * *  "))
        XCTAssertNil(host.start(owner: UUID(), source: "$done()", schedule: "* * * * *"))
        host.stop(owner: UUID())
        XCTAssertEqual(host.job?.id, id)

        for second in [61.0, 80.0, 121.0, 181.0, 198.0, 150.0, 241.0] {
            await host.tick(id: id, now: Date(timeIntervalSince1970: second), foreground: { true },
                            notificationsEnabled: { true }, deliver: { _ in XCTFail("Unexpected notice") })
        }
        let inputs = await worker.inputs
        XCTAssertEqual(inputs.map { $0.date.timeIntervalSince1970 }, [61, 121, 181, 241])
        XCTAssertEqual(inputs.map(\.schedule), Array(repeating: "* * * * *", count: 4))
        XCTAssertEqual(inputs.map(\.lastAttempt), [nil, nil, 2, 3])
        XCTAssertEqual(inputs.map(\.store), [[:], [:], ["key": "saved"], ["key": "saved"]])
        XCTAssertEqual(host.job?.lastAttempt, 3)
        XCTAssertEqual(host.job?.status, .scriptError)
    }

    @MainActor
    func testNotificationsRequireOptInAndAreBoundedAfterCommit() async throws {
        let rawNotice = String(repeating: "界", count: 200)
        let staged = try JSONDecoder().decode(EndfieldCronReply.self, from: Data("""
            {"status":"completed","attempted_minute":1,"effects":{"result":null,"writes":{"key":"one"},
             "notifications":[{"title":"\(rawNotice)","subtitle":"\(rawNotice)","body":"\(rawNotice)",
                               "options":{"url":"https://example.invalid","sound":true}}]}}
            """.utf8))
        let notice = try XCTUnwrap(staged.effects?.notifications.first)
        let worker = RecordingCronWorker([
            staged,
            .init(status: .completed, attemptedMinute: 2,
                  effects: .init(writes: ["key": "two"], notifications: Array(repeating: notice, count: 8))),
            .init(status: .completed, attemptedMinute: 3,
                  effects: .init(writes: ["oversized": String(repeating: "x", count: 64 * 1024)], notifications: [notice]))
        ])
        let host = EndfieldCronHost { await worker.run($0) }
        let id = try XCTUnwrap(host.start(owner: UUID(), source: "$done()", schedule: "* * * * *"))

        await host.tick(id: id, now: Date(timeIntervalSince1970: 60), foreground: { true },
                        notificationsEnabled: { false }, deliver: { _ in XCTFail("No opt-in") })
        XCTAssertEqual(host.job?.store, ["key": "one"])
        var delivered: [EndfieldCronNotice] = []
        await host.tick(id: id, now: Date(timeIntervalSince1970: 120), foreground: { true },
                        notificationsEnabled: { true }, deliver: {
            XCTAssertEqual(host.job?.lastAttempt, 2)
            XCTAssertEqual(host.job?.store, ["key": "two"])
            delivered.append($0)
        })
        XCTAssertEqual(delivered.count, 3)
        XCTAssertEqual(delivered.first?.title, String(repeating: "界", count: 42))
        XCTAssertEqual(delivered.first?.subtitle, String(repeating: "界", count: 42))
        XCTAssertEqual(delivered.first?.body, String(repeating: "界", count: 170))

        await host.tick(id: id, now: Date(timeIntervalSince1970: 180), foreground: { true },
                        notificationsEnabled: { true }, deliver: { _ in XCTFail("Storage commit was rejected") })
        XCTAssertEqual(host.job?.lastAttempt, 3)
        XCTAssertEqual(host.job?.store, ["key": "two"])
    }

    @MainActor
    func testStoppingAndReplacingRejectLateResultsAndKeepWorkerSerial() async throws {
        let worker = SuspendedCronWorker()
        let host = EndfieldCronHost { await worker.run($0) }
        let owner = UUID()
        let id = try XCTUnwrap(host.start(owner: owner, source: "old", schedule: "* * * * *"))
        let ui = CronTestPage()
        let oldTick = Task { @MainActor in
            await host.tick(id: id, now: Date(timeIntervalSince1970: 60), foreground: { ui.active },
                            notificationsEnabled: { true }, deliver: { ui.notices.append($0) })
        }
        await worker.waitForEntry()

        host.stop(owner: owner)
        XCTAssertNil(host.job)
        let newID = host.start(owner: owner, source: "new", schedule: "* * * * *")
        if let newID {
            await host.tick(id: newID, now: Date(timeIntervalSince1970: 60), foreground: { ui.active },
                            notificationsEnabled: { true }, deliver: { ui.notices.append($0) })
            XCTAssertNil(host.job?.lastChecked)
        }
        await worker.release()
        await oldTick.value
        XCTAssertNotNil(newID)
        XCTAssertNotEqual(id, newID)
        XCTAssertTrue(ui.notices.isEmpty)
        XCTAssertEqual(host.job?.id, newID)
        XCTAssertEqual(host.job?.lastAttempt, nil)
        XCTAssertEqual(host.job?.store, [:])
    }

    @MainActor
    func testLosingForegroundBeforeCommitDiscardsEffects() async throws {
        let worker = SuspendedCronWorker()
        let host = EndfieldCronHost { await worker.run($0) }
        let id = try XCTUnwrap(host.start(owner: UUID(), source: "$done()", schedule: "* * * * *"))
        let ui = CronTestPage()
        let oldTick = Task { @MainActor in
            await host.tick(id: id, now: Date(timeIntervalSince1970: 60), foreground: { ui.active },
                            notificationsEnabled: { true }, deliver: { ui.notices.append($0) })
        }
        await worker.waitForEntry()
        ui.active = false
        await worker.release()
        await oldTick.value
        XCTAssertTrue(ui.notices.isEmpty)
        XCTAssertNil(host.job?.lastAttempt)
        XCTAssertEqual(host.job?.store, [:])
    }
}

@MainActor
private final class CronTestPage {
    var active = true
    var notices: [EndfieldCronNotice] = []
}

private actor RecordingCronWorker {
    private let replies: [EndfieldCronReply]
    private(set) var inputs: [EndfieldCronTick] = []

    init(_ replies: [EndfieldCronReply]) { self.replies = replies }

    func run(_ input: EndfieldCronTick) -> EndfieldCronReply? {
        inputs.append(input)
        return replies.indices.contains(inputs.count - 1) ? replies[inputs.count - 1] : nil
    }
}

private actor SuspendedCronWorker {
    private var entry: CheckedContinuation<Void, Never>?
    private var pending: CheckedContinuation<EndfieldCronReply?, Never>?
    private var entered = false

    func run(_ input: EndfieldCronTick) async -> EndfieldCronReply? {
        // Return immediately on a concurrent call so a serialization regression fails rather than hangs.
        guard !entered else { return .init(status: .invalidRequest, attemptedMinute: nil, effects: nil) }
        return await withCheckedContinuation { continuation in
            pending = continuation
            entered = true
            entry?.resume()
            entry = nil
        }
    }

    func waitForEntry() async {
        guard !entered else { return }
        await withCheckedContinuation { entry = $0 }
    }

    func release() {
        // Deliberately return effects even if cancelled, like an already-entered blocking ABI.
        pending?.resume(returning: .init(status: .completed, attemptedMinute: 1,
                                         effects: .init(writes: ["stale": "yes"], notifications: [
                                            .init(title: "stale", subtitle: "", body: "")
                                         ])))
        pending = nil
    }
}
#endif
