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

    @MainActor
    func testLossyConversionRefusalIsNamedAndNeverReplacesPreferences() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let original = Data("{}".utf8)
        try original.write(to: file)
        // HTTP transport headers with several values do not survive the Clash round trip.
        let lossy = Data(#"{"outbounds":[{"type":"vless","tag":"edge","server":"127.0.0.1","server_port":443,"uuid":"a2597bca-ffff-4aab-ae86-2a0b93d50caf","tls":{"enabled":true},"transport":{"type":"http","method":"POST","headers":{"x-one":"one","x-many":["one","two"]}}}],"route":{"final":"edge"}}"#.utf8)
        let source = root.appendingPathComponent("lossy.json")
        try lossy.write(to: source)
        let store = ClashNextStore(preferencesFile: file)
        await store.importProfileFile(at: source)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.currentProfile?.format, .singbox)
        XCTAssertEqual(store.currentProfile?.bytes, lossy)

        let refused = "此配置格式无法无损套用本机设置，未保存。请改用 Clash YAML 配置，或直接编辑源文件。"
        let settings = await store.saveSettings { $0.ipv6 = false }
        XCTAssertFalse(settings)
        XCTAssertEqual(store.settingsFeedback, refused)
        XCTAssertEqual(try Data(contentsOf: file), original)
        let mode = await store.saveRoutingMode(.direct)
        XCTAssertFalse(mode)
        XCTAssertEqual(store.modeFeedback, refused)
        XCTAssertEqual(try Data(contentsOf: file), original)

        // Other refusals stay generic, on the same source and on one that does not parse.
        let generic = "校验或保存失败，请检查配置和本机设置。"
        let sideways = await store.saveSettings { $0.routingMode = "sideways" }
        XCTAssertFalse(sideways)
        XCTAssertEqual(store.settingsFeedback, generic)
        XCTAssertEqual(store.modeFeedback, generic)
        XCTAssertEqual(try Data(contentsOf: file), original)
        let preferences = RuntimePreferences(file: file)
        var next = try preferences.load()
        next.fields.routingMode = "direct"
        XCTAssertThrowsError(try preferences.save(next, format: ProfileFormat.singbox.rawValue, bytes: Data("{".utf8))) {
            XCTAssertEqual($0 as? RuntimePreferences.Failure, .invalid)
        }
        XCTAssertThrowsError(try preferences.save(next, format: ProfileFormat.singbox.rawValue, bytes: lossy)) {
            XCTAssertEqual($0 as? RuntimePreferences.Failure, .lossy)
        }
        XCTAssertEqual(try Data(contentsOf: file), original)

        // Previously saved overrides can also conflict with a newly opened source.
        let overrides = Data(#"{"mode":"direct"}"#.utf8)
        try overrides.write(to: file, options: .atomic)
        await store.startLocalRuntime()
        let reason = "此配置格式无法无损套用本机设置。请恢复继承或改用 Clash YAML 配置。"
        XCTAssertEqual(store.errorBanner, reason)
        XCTAssertFalse(store.isLocalRuntimeRunning)
        await store.loadSampleProfile()
        await store.startLocalRuntime()
        XCTAssertTrue(store.isLocalRuntimeRunning)
        let running = try XCTUnwrap(store.currentProfile)
        await store.importProfileFile(at: source)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.errorBanner, "已保留原连接。" + reason)
        XCTAssertTrue(store.isLocalRuntimeRunning)
        XCTAssertTrue(store.currentProfile == running)
        XCTAssertEqual(try Data(contentsOf: file), overrides)
        await store.stopLocalRuntime()
    }

    @MainActor
    func testSettingsEditorReopensOnSavedFileAndRejectsDraftReplacedWhileOpen() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        try Data(#"{"dns.listen":"127.0.0.1:1053"}"#.utf8).write(to: file)
        let store = ClashNextStore(preferencesFile: file)
        let opened = Data(#"{"dns.listen":"127.0.0.1:2053","log-level":"info"}"#.utf8)
        try opened.write(to: file, options: .atomic)
        XCTAssertEqual(store.runtimeSettings.listen, "127.0.0.1:1053")
        await store.reloadSettings()
        var draft = DNSDraft(.listen, settings: store.runtimeSettings)
        XCTAssertEqual(draft.text, "127.0.0.1:2053")

        draft.text = "127.0.0.1:3053"
        let replaced = Data(#"{"dns.listen":"127.0.0.1:4053","dns.ipv6":false}"#.utf8)
        try replaced.write(to: file, options: .atomic)
        let accepted = await store.saveSettings { try draft.apply(to: &$0) }
        XCTAssertFalse(accepted)
        XCTAssertEqual(store.settingsFeedback, "设置版本已变化，未保存。请核对后重试。")
        XCTAssertEqual(try Data(contentsOf: file), replaced)
        XCTAssertTrue(draft.isStale(in: store.runtimeSettings))
        let retried = await store.saveSettings { try draft.apply(to: &$0) }
        XCTAssertFalse(retried)
        XCTAssertEqual(store.settingsFeedback, "此项已在别处修改，未保存。请重新载入后编辑。")
        XCTAssertEqual(try Data(contentsOf: file), replaced)

        var fresh = DNSDraft(.listen, settings: store.runtimeSettings)
        XCTAssertEqual(fresh.text, "127.0.0.1:4053")
        fresh.text = "127.0.0.1:5053"
        let saved = await store.saveSettings { try fresh.apply(to: &$0) }
        XCTAssertTrue(saved, store.settingsFeedback)
        let merged = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? NSDictionary)
        XCTAssertEqual(merged, ["dns.listen": "127.0.0.1:5053", "dns.ipv6": false] as NSDictionary)
    }

    @MainActor
    func testSavedSettingsStayPendingUntilRunningSessionLoadsThem() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        let offline = await store.saveSettings { $0.ipv6 = true }
        XCTAssertTrue(offline, store.settingsFeedback)
        XCTAssertEqual(store.settingsAdoption, .offline)
        XCTAssertEqual(store.settingsAdoption.savedLabel, "已保存到本机。")

        await store.startLocalRuntime()
        XCTAssertTrue(store.isLocalRuntimeRunning)
        XCTAssertEqual(store.settingsAdoption, .applied)
        let saved = await store.saveSettings { $0.ipv6 = false }
        XCTAssertTrue(saved, store.settingsFeedback)
        XCTAssertEqual(store.settingsAdoption, .pending)
        XCTAssertEqual(store.settingsAdoption.savedLabel, "已保存，待重连生效。")
        XCTAssertEqual(store.settingsAdoption.sessionLabel, "待重连生效")

        // Another process edits the file: the session still runs what it loaded.
        try Data(#"{"dns.ipv6":true}"#.utf8).write(to: file, options: .atomic)
        await store.reloadSettings()
        XCTAssertEqual(store.runtimeSettings.ipv6, true)
        XCTAssertEqual(store.settingsAdoption, .applied)
        try Data(#"{"dns.ipv6":false}"#.utf8).write(to: file, options: .atomic)
        await store.reloadSettings()
        XCTAssertEqual(store.settingsAdoption, .pending)

        await store.stopLocalRuntime()
        XCTAssertEqual(store.settingsAdoption, .offline)
        await store.startLocalRuntime()
        XCTAssertEqual(store.settingsAdoption, .applied)
        XCTAssertEqual(store.settingsAdoption.savedLabel, "已保存，已生效。")
        XCTAssertEqual(store.settingsAdoption.sessionLabel, "已生效")
        await store.stopLocalRuntime()
    }

    @MainActor
    func testRejectedProfileReloadKeepsRunningSessionAndReportsFailure() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        await store.startLocalRuntime()
        let running = try XCTUnwrap(store.currentProfile)
        let rules = try XCTUnwrap(store.snapshot?.rule_count)
        XCTAssertEqual(store.settingsAdoption, .applied)

        try Data("{bad".utf8).write(to: file, options: .atomic)
        let source = root.appendingPathComponent("refreshed.yaml")
        try Data("mode: direct\nrules:\n  - MATCH,DIRECT\n".utf8).write(to: source)
        await store.importProfileFile(at: source)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.errorBanner, "未能替换配置，已保留原连接。请检查本机设置和已保存的选择，然后重新打开配置。")
        XCTAssertTrue(store.isLocalRuntimeRunning)
        XCTAssertTrue(store.currentProfile == running)
        await store.refreshLiveSnapshot()
        XCTAssertEqual(store.snapshot?.rule_count, rules)
        XCTAssertEqual(store.activeMode, .rule)
        XCTAssertNotEqual(store.settingsAdoption, .applied)

        try Data("{}".utf8).write(to: file, options: .atomic)
        // The minimal profile also drops the sample's live DNS configuration.
        await store.importProfileFile(at: source)
        await store.confirmPendingReplacement()
        XCTAssertNotNil(store.errorBanner)
        XCTAssertTrue(store.currentProfile == running)
        XCTAssertEqual(store.activeMode, .rule)

        // Keep listener and Fake-IP settings compatible with the running session.
        let compatible = SampleProfiles.primaryClashYAML.replacingOccurrences(of: "mode: rule", with: "mode: direct")
        try Data(compatible.utf8).write(to: source, options: .atomic)
        await store.importProfileFile(at: source)
        XCTAssertEqual(store.activeMode, .rule)
        await store.confirmPendingReplacement()
        await store.refreshLiveSnapshot()
        XCTAssertNil(store.errorBanner)
        XCTAssertTrue(store.isLocalRuntimeRunning)
        XCTAssertEqual(store.currentProfile?.sourceName, source.lastPathComponent)
        XCTAssertEqual(store.activeMode, .direct)
        XCTAssertEqual(store.settingsAdoption, .applied)
        await store.stopLocalRuntime()
    }
}
