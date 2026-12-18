import XCTest
@testable import ClashNext_iOS

final class DNSSettingsTests: XCTestCase {
    @MainActor
    func testAdvancedOverridesRoundTripWithoutReplacingUneditedSettings() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        try Data(#"{"log-level":"warning","mixed-port":7891,"dns.ipv6":false,"mode":"direct"}"#.utf8).write(to: file)
        let store = ClashNextStore(preferencesFile: file)
        let edits: [(DNSField, String)] = [
            (.servers, "127.0.0.1:5353\n127.0.0.1:5354"),
            (.directServers, "https://192.0.2.1/dns-query?token=private-value"),
            (.defaultServers, "udp://192.0.2.53:53"),
            (.hosts, "alias.test = one.test\none.test = 192.0.2.17"),
            (.serverPolicy, "*.example.org = https://192.0.2.2/dns-query?token=private-value"),
            (.listen, "[::1]:1053"),
            (.fakeIPRange, "198.18.0.0/16"),
            (.fakeIPRange6, "fc00::/18"),
            (.fakeIPFilter, "*.lan\n+.private.test")
        ]
        for (field, text) in edits {
            var draft = DNSDraft(field, settings: store.runtimeSettings)
            draft.text = text
            let saved = await store.saveSettings { try draft.apply(to: &$0) }
            XCTAssertTrue(saved, "\(field.rawValue): \(store.settingsFeedback)")
        }
        let disabled = await store.saveSettings { $0.excludeSimpleHostnames = false }
        XCTAssertTrue(disabled)
        let restarted = ClashNextStore(preferencesFile: file)
        let settings = restarted.runtimeSettings
        XCTAssertEqual(settings.excludeSimpleHostnames, false)
        XCTAssertEqual(settings.ipv6, false)
        XCTAssertEqual(settings.routingMode, "direct")
        XCTAssertEqual(settings.hosts?["one.test"], "192.0.2.17")
        XCTAssertEqual(settings.directServers?.count, 1)
        XCTAssertEqual(settings.defaultServers, ["udp://192.0.2.53:53"])
        XCTAssertEqual(settings.fakeIPRange6, "fc00::/18")
        for (field, text) in edits {
            XCTAssertTrue(DNSDraft(field, settings: settings).text == text, field.rawValue)
            XCTAssertFalse(field.summary(in: settings).contains("private-value"))
        }
        XCTAssertFalse(store.redactedDiagnosticsString().contains("private-value"))
        XCTAssertFalse(store.settingsFeedback.contains("private-value"))

        var filter = DNSDraft(.fakeIPFilter, settings: settings)
        filter.text = ""
        await restarted.saveSettings { try filter.apply(to: &$0) }
        XCTAssertEqual(restarted.runtimeSettings.fakeIPFilter, [])
        for (field, _) in edits {
            let remove = DNSDraft(field, settings: restarted.runtimeSettings)
            let cleared = await restarted.saveSettings { try remove.apply(to: &$0, inherit: true) }
            XCTAssertTrue(cleared, field.rawValue)
            XCTAssertEqual(field.summary(in: restarted.runtimeSettings), "跟随订阅")
        }
        await restarted.saveSettings { $0.excludeSimpleHostnames = nil }
        let remaining = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? NSDictionary)
        XCTAssertEqual(remaining, ["log-level": "warning", "mixed-port": 7891, "dns.ipv6": false, "mode": "direct"] as NSDictionary)
    }

    @MainActor
    func testInvalidFieldsAndDuplicateDomainKeysNeverReplacePreferences() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let original = Data(#"{"dns.enable":false,"dns.ipv6":false}"#.utf8)
        try original.write(to: file)
        let store = ClashNextStore(preferencesFile: file)
        let bad: [(DNSField, String)] = [
            (.hosts, "one.test = 192.0.2.1\none.test = 192.0.2.2"),
            (.hosts, "One.test = 192.0.2.1\none.test. = 192.0.2.2"),
            (.hosts, "one.test = bad alias"), (.hosts, "one.test"),
            (.serverPolicy, "one.test = 192.0.2.1\none.test = 192.0.2.2"),
            (.serverPolicy, "one.test = not a server"),
            (.defaultServers, "https://dns.test/dns-query"), (.directServers, "invalid private-sentinel"),
            (.listen, "0.0.0.0:1053"), (.listen, "[::1]:0"),
            (.fakeIPRange, "fc00::/18"), (.fakeIPRange6, "198.18.0.0/16"), (.fakeIPFilter, "bad host")
        ]
        for (field, text) in bad {
            var draft = DNSDraft(field, settings: store.runtimeSettings)
            draft.text = text
            let accepted = await store.saveSettings { try draft.apply(to: &$0) }
            XCTAssertFalse(accepted, field.rawValue)
            XCTAssertFalse(store.settingsFeedback.contains("private-sentinel"))
            XCTAssertEqual(try Data(contentsOf: file), original)
        }
        for key in ["hosts", "dns.nameserver-policy"] {
            let duplicate = Data(#"{"\#(key)":{"one.test":"192.0.2.1","one\u002etest":"192.0.2.2"}}"#.utf8)
            try duplicate.write(to: file, options: .atomic)
            let reopened = ClashNextStore(preferencesFile: file)
            let accepted = await reopened.saveSettings { $0.ipv6 = true }
            XCTAssertFalse(accepted)
            XCTAssertThrowsError(try RuntimePreferences(file: file).load())
            XCTAssertEqual(try Data(contentsOf: file), duplicate)
        }
    }

    @MainActor
    func testExternalEditInvalidatesOpenDraftEvenAfterAnotherRowRefreshes() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        var draft = DNSDraft(.hosts, settings: store.runtimeSettings)
        draft.text = "local.test = 192.0.2.1"
        let external = Data(#"{"hosts":{"local.test":"192.0.2.2"},"dns.enable":false,"log-level":"info"}"#.utf8)
        try external.write(to: file, options: .atomic)
        let accepted = await store.saveSettings { $0.excludeSimpleHostnames = false }
        XCTAssertFalse(accepted)
        XCTAssertEqual(store.runtimeSettings.hosts?["local.test"], "192.0.2.2")
        for inherit in [false, true] {
            let stale = await store.saveSettings { try draft.apply(to: &$0, inherit: inherit) }
            XCTAssertFalse(stale)
            XCTAssertEqual(try Data(contentsOf: file), external)
        }
        var fresh = DNSDraft(.hosts, settings: store.runtimeSettings)
        fresh.text = "local.test = 192.0.2.3"
        await store.saveSettings { $0.excludeSimpleHostnames = false }
        let saved = await store.saveSettings { try fresh.apply(to: &$0) }
        XCTAssertTrue(saved)
        let reopened = try RuntimePreferences(file: file).load().fields
        XCTAssertEqual(reopened.hosts?["local.test"], "192.0.2.3")
        XCTAssertEqual(reopened.enabled, false)
        XCTAssertEqual(reopened.excludeSimpleHostnames, false)
    }

    @MainActor
    func testDNSChangesReachLiveQueriesOnlyOnNextStartAndRespectInheritedBootstrap() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let source = root.appendingPathComponent("subscription.yaml")
        let original = Data("""
        # retained
        hosts: {local.test: 192.0.2.1}
        dns:
          enable: true
          nameserver: ['127.0.0.1:5353']
          direct-nameserver: ['127.0.0.1:5353']
          default-nameserver: ['127.0.0.1:5354']
        rules: ['MATCH,REJECT']
        """.utf8)
        try original.write(to: source)
        let store = ClashNextStore(preferencesFile: file)
        await store.importProfileFile(at: source)
        await store.startLocalRuntime()
        var hosts = DNSDraft(.hosts, settings: store.runtimeSettings)
        hosts.text = "local.test = 192.0.2.2"
        let saved = await store.saveSettings { try hosts.apply(to: &$0) }
        XCTAssertTrue(saved)
        XCTAssertTrue(store.settingsPending)
        store.dnsLookup.name = "local.test"
        await store.runDNSQuery()
        XCTAssertEqual(store.dnsLookup.report?.addresses, ["192.0.2.1"])
        await store.stopLocalRuntime()
        let reopened = ClashNextStore(preferencesFile: file)
        await reopened.importProfileFile(at: source)
        await reopened.startLocalRuntime()
        XCTAssertFalse(reopened.settingsPending)
        reopened.dnsLookup.name = "local.test"
        await reopened.runDNSQuery()
        XCTAssertEqual(reopened.dnsLookup.report?.addresses, ["192.0.2.2"])
        await reopened.stopLocalRuntime()
        let policy = ["dns.test": "https://resolver.test/dns-query"]
        let savedPolicy = await reopened.saveSettings { $0.serverPolicy = policy }
        XCTAssertTrue(savedPolicy)
        let restored = ClashNextStore(preferencesFile: file)
        XCTAssertEqual(restored.runtimeSettings.serverPolicy, policy)
        XCTAssertNil(restored.runtimeSettings.defaultServers)
        XCTAssertEqual(try Data(contentsOf: source), original)
    }
}
