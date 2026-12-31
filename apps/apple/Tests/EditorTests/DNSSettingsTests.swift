import XCTest
@testable import ClashNext_iOS

final class RuntimeOverrideTests: XCTestCase {
    private func temporaryRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        addTeardownBlock { try FileManager.default.removeItem(at: root) }
        return root
    }

    func testTunnelRouteRequirementsAtHostShortcutAndExtensionBoundaries() throws {
        let file = try temporaryRoot().appendingPathComponent("settings.json")
        let preferences = RuntimePreferences(file: file)
        let format = ProfileFormat.clash.rawValue
        let original = Data("# private-sentinel\nrules: ['MATCH,DIRECT']\n".utf8)
        let defaults = try preferences.compose(format: format, bytes: original)
        let enabled = TunnelRoutes(autoRoute: true, autoDetectInterface: true, strictRoute: true)
        XCTAssertEqual(try defaults.checkedTunnelRoutes(), enabled)
        let installed = [RuntimePreferences.sourceRoutesKey: try JSONEncoder().encode(enabled)]
        XCTAssertThrowsError(try preferences.checkInstalledRoutes(nil))
        XCTAssertThrowsError(try preferences.checkInstalledRoutes([RuntimePreferences.sourceRoutesKey: Data("{}".utf8)]))

        for expected in [TunnelRoutes.Failure.autoRoute, .autoDetectInterface, .strictRoute] {
            let key = expected.rawValue
            let property = key.dropFirst("tun.".count)
            let source = Data("tun: {\(property): false}\n".utf8) + original
            let inherited = try preferences.compose(format: format, bytes: source)
            XCTAssertThrowsError(try inherited.checkedTunnelRoutes()) { error in
                XCTAssertEqual(error as? TunnelRoutes.Failure, expected)
                XCTAssertTrue(error.localizedDescription.contains(key))
                XCTAssertTrue(error.localizedDescription.contains("开启"))
                XCTAssertFalse(error.localizedDescription.contains("private-sentinel"))
            }

            // The host installs the original, not its locally repaired route values.
            try JSONEncoder().encode([key: true]).write(to: file, options: .atomic)
            let repaired = try preferences.compose(format: format, bytes: source)
            XCTAssertEqual(try repaired.checkedTunnelRoutes(), enabled)
            let sourceRoutes = try repaired.installationRoutes(sourceFormat: format, sourceBytes: source)
            XCTAssertEqual(sourceRoutes.failure, expected)
            let repairedVPN = [RuntimePreferences.sourceRoutesKey: try JSONEncoder().encode(sourceRoutes)]
            try preferences.checkInstalledRoutes(repairedVPN)
            XCTAssertEqual(try RuntimePreferences.sourceRoutes(format: repaired.format, bytes: repaired.bytes), enabled)
            try Data("{}".utf8).write(to: file, options: .atomic)
            XCTAssertThrowsError(try preferences.checkInstalledRoutes(repairedVPN)) { error in
                XCTAssertEqual(error as? TunnelRoutes.Failure, expected)
            }

            // Subsequent shortcuts and on-demand launches must use the latest overrides.
            try JSONEncoder().encode([key: false]).write(to: file, options: .atomic)
            let disabled = try preferences.compose(format: format, bytes: original)
            XCTAssertThrowsError(try disabled.installationRoutes(sourceFormat: format, sourceBytes: original)) { error in
                XCTAssertEqual(error as? TunnelRoutes.Failure, expected)
            }
            XCTAssertThrowsError(try preferences.checkInstalledRoutes(installed)) { error in
                XCTAssertEqual(error as? TunnelRoutes.Failure, expected)
            }
            // Direct receives composed bytes, with no access to the user's settings file.
            let direct = try RuntimePreferences.sourceRoutes(format: disabled.format, bytes: disabled.bytes)
            XCTAssertEqual(direct.failure, expected)
            try Data("{}".utf8).write(to: file, options: .atomic)
            try preferences.checkInstalledRoutes(installed)
            XCTAssertEqual(try preferences.compose(format: format, bytes: original).checkedTunnelRoutes(), enabled)
        }
        print("CN_APPLE_TUN_ROUTE_REQUIREMENTS host shortcut on-demand direct inheritance defaults")
    }

    @MainActor
    func testTunnelRouteRejectionBeforeAuthorizationPreservesMixedAndReportsFirstFailure() async throws {
        let root = try temporaryRoot()
        let source = root.appendingPathComponent("profile.yaml")
        let original = Data("tun: {auto-route: false, auto-detect-interface: false, strict-route: false}\nrules: ['MATCH,DIRECT']\n".utf8)
        try original.write(to: source)
        let name = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let store = ClashNextStore(preferencesFile: root.appendingPathComponent("settings.json"), defaults: defaults)
        await store.importProfileFile(at: source)
        XCTAssertEqual(store.currentProfile?.bytes, original)
        await store.saveTakeoverMethod(.tun)
        await store.toggleConnection()
        XCTAssertEqual(store.connectionPhase, .failed(TunnelRoutes.Failure.autoRoute.message))
        XCTAssertNil(store.vpnStatus)
        XCTAssertFalse(store.onDemandEnabled)
        XCTAssertFalse(store.isLocalRuntimeRunning)
        let saved = await store.saveSettings { $0.autoRoute = true }
        XCTAssertTrue(saved, store.settingsFeedback)
        await store.toggleConnection()
        XCTAssertEqual(store.connectionPhase, .failed(TunnelRoutes.Failure.autoDetectInterface.message))
        XCTAssertNil(store.vpnStatus)
        await store.saveTakeoverMethod(.localPort)
        await store.toggleConnection()
        XCTAssertTrue(store.isLocalRuntimeRunning, store.errorBanner ?? "")
        let port = store.localProxyPort
        XCTAssertEqual(store.snapshot?.takeover.listen_addr, "127.0.0.1:\(port)")
        await store.saveTakeoverMethod(.tun, confirmed: true)
        XCTAssertEqual(store.errorBanner, TunnelRoutes.Failure.autoDetectInterface.message)
        XCTAssertTrue(store.isLocalRuntimeRunning)
        XCTAssertEqual(store.localProxyPort, port)
        XCTAssertEqual(store.takeoverMethod, .localPort)
        XCTAssertNil(store.vpnStatus)
        await store.activateConnectionSwitch(store.connectionTarget)
        XCTAssertFalse(store.isLocalRuntimeRunning)
        XCTAssertEqual(store.connectionPhase, .off, "A successful stop must not replay the previous takeover failure")
        XCTAssertNil(store.errorBanner)
        XCTAssertEqual(try Data(contentsOf: source), original)
        print("CN_APPLE_TUN_ROUTE_REQUIREMENTS before-authorization priority mixed-preserved")
    }

    @MainActor
    func testPreviewRestartAndRestoreAllNineOverridesKeepDNSModeAndSource() async throws {
        let root = try temporaryRoot()
        let file = root.appendingPathComponent("settings.json")
        let source = root.appendingPathComponent("profile.yaml")
        let original = Data("""
        mixed-port: 8080
        log-level: info
        sniffer: {enable: true, protocols: [tls], skip-domain: [private-sentinel.test]}
        tun: {mtu: 1400, auto-route: false, auto-detect-interface: true, strict-route: false}
        rules: ['MATCH,DIRECT']
        """.utf8)
        try original.write(to: source)
        let existing = Data(#"{"dns.ipv6":false,"mode":"direct","ipv6":true}"#.utf8)
        try existing.write(to: file)
        let store = ClashNextStore(preferencesFile: file)
        await store.importProfileFile(at: source)
        await store.confirmPendingReplacement()
        XCTAssertTrue(store.currentProfile?.bytes == original)
        var draft = try XCTUnwrap(store.overrideDraft)
        draft.port = "65535"
        draft.logLevel = "silent"
        draft.sniffEnabled = false
        draft.protocols = ["http", "tls"]
        draft.skipDomains = ""
        draft.mtu = "9000"
        draft.autoRoute = true
        draft.autoDetectInterface = false
        draft.strictRoute = true
        let result = await store.previewOverrides(draft)
        let review = try XCTUnwrap(result, store.settingsFeedback)
        XCTAssertEqual(review.settings.mixedPort.value, 65535)
        XCTAssertEqual(review.localPort, 65535)
        XCTAssertEqual(review.tunnel.mtu, 9000)
        XCTAssertEqual(review.tunnel.sniff, 0)
        XCTAssertEqual(review.settings.skipDomains.value, [])
        XCTAssertEqual(review.settings.skipDomains.source, "local")
        XCTAssertEqual(review.settings.sniffProtocols.value, ["http", "tls"])
        XCTAssertEqual(review.settings.strictRoute.value, true)
        XCTAssertEqual(review.settings.routes.failure, .autoDetectInterface)
        XCTAssertEqual(try Data(contentsOf: file), existing)
        let saved = await store.saveOverrides(review)
        XCTAssertTrue(saved, store.settingsFeedback)
        XCTAssertEqual(store.settingsAdoption, .offline)
        XCTAssertFalse(store.onDemandEnabled)
        XCTAssertNil(store.vpnStatus)
        let restarted = ClashNextStore(preferencesFile: file)
        let preferences = RuntimePreferences(file: file)
        let composed = try preferences.compose(format: ProfileFormat.clash.rawValue, bytes: original)
        let fields = restarted.runtimeSettings
        XCTAssertEqual(composed.settings.fields, fields)
        XCTAssertEqual(fields.mixedPort, 65535)
        XCTAssertEqual(fields.logLevel, "silent")
        XCTAssertEqual(fields.sniffEnabled, false)
        XCTAssertEqual(fields.sniffProtocols, ["http", "tls"])
        XCTAssertEqual(fields.skipDomains, [])
        XCTAssertEqual(fields.mtu, 9000)
        XCTAssertEqual(fields.autoRoute, true)
        XCTAssertEqual(fields.autoDetectInterface, false)
        XCTAssertEqual(fields.strictRoute, true)
        XCTAssertEqual(fields.ipv6, false)
        XCTAssertEqual(fields.routingMode, "direct")
        let parameters = TunnelParameters(fields: fields)
        XCTAssertEqual(parameters.mtu, 9000)
        XCTAssertEqual(parameters.sniff, 0)
        let direct = try TunnelParameters(mtu: NSNumber(value: parameters.mtu), sniff: NSNumber(value: parameters.sniff))
        XCTAssertEqual(direct.mtu, 9000)
        XCTAssertEqual(direct.sniff, 0)
        XCTAssertThrowsError(try TunnelParameters(mtu: 9001, sniff: 1))
        XCTAssertThrowsError(try TunnelParameters(mtu: 1280, sniff: 2))
        await restarted.importProfileFile(at: source)
        await restarted.confirmPendingReplacement()
        var reset = try XCTUnwrap(restarted.overrideDraft)
        XCTAssertEqual(reset.skipDomains, "")
        reset.reset()
        let resetPreview = await restarted.previewOverrides(reset)
        let inherited = try XCTUnwrap(resetPreview)
        XCTAssertEqual(inherited.settings.mixedPort.value, 8080)
        XCTAssertNil(inherited.localPort)
        XCTAssertEqual(inherited.tunnel.mtu, 1500)
        XCTAssertEqual(inherited.tunnel.sniff, 1)
        XCTAssertEqual(inherited.settings.logLevel.value, "info")
        XCTAssertEqual(inherited.settings.sniffEnabled.value, true)
        XCTAssertEqual(inherited.settings.sniffProtocols.value, ["tls"])
        XCTAssertEqual(inherited.settings.skipDomains.value.count, 1)
        XCTAssertEqual(inherited.settings.skipDomains.source, "inherited")
        XCTAssertEqual(inherited.settings.mtu.value, 1400)
        XCTAssertEqual(inherited.settings.autoRoute.value, false)
        XCTAssertEqual(inherited.settings.autoDetectInterface.value, true)
        XCTAssertEqual(inherited.settings.strictRoute.value, false)
        XCTAssertEqual(inherited.settings.routes.failure, .autoRoute)
        let cleared = await restarted.saveOverrides(inherited)
        XCTAssertTrue(cleared, restarted.settingsFeedback)
        let final = try preferences.load().fields
        XCTAssertEqual(final, try JSONDecoder().decode(RuntimeSettings.self, from: existing))
        XCTAssertEqual(TunnelParameters(fields: final).mtu, 1500)
        XCTAssertEqual(TunnelParameters(fields: final).sniff, 1)
        XCTAssertTrue(try Data(contentsOf: source) == original)
        XCTAssertFalse(restarted.redactedDiagnosticsString().contains("private-sentinel"))
    }

    @MainActor
    func testLocalOnlyOverridesLANRequestUntilInheritanceIsRestored() async throws {
        let root = try temporaryRoot()
        let file = root.appendingPathComponent("settings.json")
        let source = root.appendingPathComponent("profile.yaml")
        let original = Data("allow-lan: true\nrules: ['MATCH,DIRECT']\n".utf8)
        try original.write(to: source)
        let store = ClashNextStore(preferencesFile: file)
        await store.importProfileFile(at: source)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.currentProfile?.bytes, original)
        var draft = try XCTUnwrap(store.overrideDraft)
        XCTAssertNil(draft.allowLAN)
        let initial = await store.previewOverrides(draft)
        XCTAssertEqual(initial?.settings.allowLAN.source, "inherited")
        XCTAssertEqual(initial?.settings.allowLAN.value, true)
        await store.startLocalRuntime()
        XCTAssertFalse(store.isLocalRuntimeRunning)
        XCTAssertTrue(store.errorBanner?.contains("仅本机") == true)

        draft.allowLAN = false
        let candidate = await store.previewOverrides(draft)
        let review = try XCTUnwrap(candidate, store.settingsFeedback)
        XCTAssertEqual(review.settings.allowLAN.source, "local")
        XCTAssertFalse(review.settings.allowLAN.value)
        let saved = await store.saveOverrides(review)
        XCTAssertTrue(saved, store.settingsFeedback)
        XCTAssertEqual(try JSONDecoder().decode([String: Bool].self, from: Data(contentsOf: file)), ["allow-lan": false])
        let restarted = ClashNextStore(preferencesFile: file)
        await restarted.importProfileFile(at: source)
        await restarted.confirmPendingReplacement()
        XCTAssertEqual(restarted.overrideDraft?.allowLAN, false)
        let dnsSaved = await restarted.saveSettings { $0.ipv6 = false }
        XCTAssertTrue(dnsSaved, restarted.settingsFeedback)
        let preferences = RuntimePreferences(file: file)
        let runtime = try preferences.compose(format: ProfileFormat.clash.rawValue, bytes: original)
        let diff = try ProfileInspector.diffProfiles(oldData: original, oldFormat: .clash,
                                                     newData: runtime.bytes, newFormat: .clash)
        XCTAssertEqual(diff.setting_changes?["allow-lan"], ["true", "false"])
        await restarted.startLocalRuntime()
        XCTAssertTrue(restarted.isLocalRuntimeRunning, restarted.errorBanner ?? "")
        XCTAssertEqual(restarted.snapshot?.takeover.listen_addr, "127.0.0.1:\(restarted.localProxyPort)")
        var reset = try XCTUnwrap(restarted.overrideDraft)
        XCTAssertEqual(reset.allowLAN, false)
        reset.reset()
        let inherited = await restarted.previewOverrides(reset)
        XCTAssertEqual(inherited?.settings.allowLAN.source, "inherited")
        XCTAssertEqual(inherited?.settings.allowLAN.value, true)
        let restored = await restarted.saveOverrides(try XCTUnwrap(inherited))
        XCTAssertTrue(restored, restarted.settingsFeedback)
        XCTAssertEqual(restarted.settingsAdoption, .pending)
        await restarted.stopLocalRuntime()
        XCTAssertEqual(try JSONDecoder().decode([String: Bool].self, from: Data(contentsOf: file)), ["dns.ipv6": false])
        await restarted.startLocalRuntime()
        XCTAssertFalse(restarted.isLocalRuntimeRunning)
        XCTAssertEqual(restarted.localProxyPort, 0)
        XCTAssertTrue(restarted.errorBanner?.contains("无法启动") == true)
        XCTAssertEqual(try Data(contentsOf: source), original)
    }

    @MainActor
    func testBoundaryValuesAndInvalidSettingsNeverPartiallySave() async throws {
        let file = try temporaryRoot().appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        var valid = try XCTUnwrap(store.overrideDraft)
        valid.port = "1"
        valid.mtu = "1280"
        valid.protocols = ["tls"]
        valid.skipDomains = (1...128).map { "private-sentinel-\($0).test" }.joined(separator: "\n")
        for level in ["silent", "error", "warning", "info", "debug"] {
            valid.logLevel = level
            let result = await store.previewOverrides(valid)
            XCTAssertEqual(result?.settings.logLevel.value, level)
        }
        let result = await store.previewOverrides(valid)
        let saved = await store.saveOverrides(try XCTUnwrap(result))
        XCTAssertTrue(saved)
        XCTAssertEqual(store.runtimeSettings.skipDomains?.count, 128)
        XCTAssertEqual(store.runtimeSettings.mixedPort, 1)
        XCTAssertEqual(store.runtimeSettings.mtu, 1280)
        let bytes = try Data(contentsOf: file)
        let edits: [(inout RuntimeOverrideDraft) -> Void] = [
            { $0.port = "0" }, { $0.port = "65536" }, { $0.port = "+42" }, { $0.port = " " },
            { $0.allowLAN = true },
            { $0.mtu = "1279" }, { $0.mtu = "9001" }, { $0.mtu = "1500.5" },
            { $0.logLevel = "warn" }, { $0.protocols = [] }, { $0.protocols = ["HTTP"] },
            { $0.protocols = ["tls", "http", "tls"] }, { $0.skipDomains = "a\tb" },
            { $0.skipDomains = "  " }, { $0.skipDomains = String(repeating: "é", count: 128) },
            { $0.skipDomains = Array(repeating: "test", count: 129).joined(separator: "\n") }
        ]
        for edit in edits {
            var draft = try XCTUnwrap(store.overrideDraft)
            edit(&draft)
            let rejected = await store.previewOverrides(draft)
            XCTAssertNil(rejected)
            XCTAssertFalse(store.settingsFeedback.contains("private-sentinel"))
        }
        XCTAssertTrue(try Data(contentsOf: file) == bytes)
        XCTAssertFalse(store.redactedDiagnosticsString().contains("private-sentinel"))
        for invalid in [#"{"sniffer.enable":1}"#, #"{"tun.strict-route":"true"}"#,
                        #"{"allow-lan":true}"#, #"{"allow-lan":"false"}"#, #"{"allow-lan":0}"#, #"{"allow-lan":null}"#,
                        #"{"mixed-port":"8888"}"#, #"{"tun.mtu":0}"#, #"{"sniffer.protocols":[]}"#] {
            try Data(invalid.utf8).write(to: file, options: .atomic)
            XCTAssertThrowsError(try RuntimePreferences(file: file).compose(format: ProfileFormat.clash.rawValue,
                                                                           bytes: Data("rules: ['MATCH,DIRECT']\n".utf8)))
            await store.reloadSettings()
            XCTAssertNil(store.overrideDraft)
            let accepted = await store.saveSettings { $0.networkIPv6 = true }
            XCTAssertFalse(accepted)
            XCTAssertEqual(try Data(contentsOf: file), Data(invalid.utf8))
        }
    }

    @MainActor
    func testReviewRejectsExternalEditsAndAChangedProfile() async throws {
        let file = try temporaryRoot().appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        var draft = try XCTUnwrap(store.overrideDraft)
        draft.mtu = "1350"
        let result = await store.previewOverrides(draft)
        let reviewed = try XCTUnwrap(result)
        let external = Data(#"{"tun.mtu":1450,"dns.ipv6":false}"#.utf8)
        try external.write(to: file, options: .atomic)
        let accepted = await store.saveOverrides(reviewed)
        XCTAssertFalse(accepted)
        XCTAssertEqual(store.overrideDraft?.mtu, "1450")
        let stale = await store.previewOverrides(draft)
        XCTAssertNil(stale)
        let fresh = await store.previewOverrides(try XCTUnwrap(store.overrideDraft))
        await store.loadSampleProfile()
        let changed = await store.saveOverrides(try XCTUnwrap(fresh))
        XCTAssertFalse(changed)
        XCTAssertEqual(try Data(contentsOf: file), external)
    }

    @MainActor
    func testEmptyStartCannotSelectTheTeachingProfileOrOpenAListener() async throws {
        let root = try temporaryRoot()
        let name = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        defaults.set(TakeoverMethod.localPort.rawValue, forKey: "client.takeover")
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"), defaults: defaults)
        XCTAssertFalse(store.canToggleConnection)
        await store.activateConnectionSwitch(store.connectionTarget)
        await store.startLocalRuntime()
        XCTAssertNil(store.currentProfile)
        XCTAssertNil(store.snapshot)
        XCTAssertEqual(store.localProxyPort, 0)
        XCTAssertEqual(store.connectionPhase, .off)
        await store.loadSampleProfile()
        XCTAssertEqual(store.currentProfile?.sourceName, SampleProfiles.primaryName)
        XCTAssertTrue(store.canToggleConnection)
        XCTAssertEqual(store.connectionPhase, .off)
        XCTAssertEqual(store.localProxyPort, 0)
    }

    @MainActor
    func testPortConflictFailsClosedAndRestartBindsRequestedLoopbackWithSniffing() async throws {
        let root = try temporaryRoot()
        let owner = ClashNextStore(preferencesFile: root.appendingPathComponent("owner.json"))
        await owner.loadSampleProfile()
        await owner.startLocalRuntime()
        let port = owner.localProxyPort
        XCTAssertNotEqual(port, 0)
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        var draft = try XCTUnwrap(store.overrideDraft)
        draft.port = String(port)
        draft.sniffEnabled = true
        let result = await store.previewOverrides(draft)
        let accepted = await store.saveOverrides(try XCTUnwrap(result))
        XCTAssertTrue(accepted)
        await store.loadSampleProfile()
        await store.startLocalRuntime()
        XCTAssertFalse(store.isLocalRuntimeRunning)
        XCTAssertEqual(store.localProxyPort, 0)
        XCTAssertNotNil(store.errorBanner)
        await owner.stopLocalRuntime()
        let restarted = ClashNextStore(preferencesFile: file)
        await restarted.loadSampleProfile()
        await restarted.startLocalRuntime()
        XCTAssertTrue(restarted.isLocalRuntimeRunning, restarted.errorBanner ?? "")
        XCTAssertEqual(restarted.localProxyPort, port)
        XCTAssertEqual(restarted.snapshot?.takeover.listen_addr, "127.0.0.1:\(port)")
        XCTAssertEqual(restarted.snapshot?.takeover.sniff_enabled, true)
        var reset = try XCTUnwrap(restarted.overrideDraft)
        reset.reset()
        reset.sniffEnabled = false
        let preview = await restarted.previewOverrides(reset)
        let resetSaved = await restarted.saveOverrides(try XCTUnwrap(preview))
        XCTAssertTrue(resetSaved)
        XCTAssertEqual(restarted.settingsAdoption, .pending)
        let source = root.appendingPathComponent("new.yaml")
        try Data(SampleProfiles.primaryClashYAML.replacingOccurrences(of: "mode: rule", with: "mode: direct").utf8).write(to: source)
        await restarted.importProfileFile(at: source)
        await restarted.confirmPendingReplacement()
        XCTAssertEqual(restarted.activeMode, .rule)
        XCTAssertEqual(restarted.settingsAdoption, .pending)
        XCTAssertEqual(restarted.localProxyPort, port)
        XCTAssertEqual(restarted.snapshot?.takeover.sniff_enabled, true)
        await restarted.stopLocalRuntime()
        await restarted.startLocalRuntime()
        XCTAssertEqual(restarted.snapshot?.takeover.sniff_enabled, false)
        XCTAssertEqual(restarted.settingsAdoption, .applied)
        await restarted.stopLocalRuntime()
    }

    @MainActor
    func testTakeoverChoiceSurvivesRestartWithoutAuthorizationOrImplicitReconnect() async throws {
        let name = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let file = try temporaryRoot().appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file, defaults: defaults)
        await store.saveTakeoverMethod(.tun)
        let reopened = ClashNextStore(preferencesFile: file, defaults: try XCTUnwrap(UserDefaults(suiteName: name)))
        XCTAssertEqual(reopened.takeoverMethod, .tun)
        XCTAssertEqual(reopened.connectionPhase, .off)
        XCTAssertNil(reopened.vpnStatus)
        XCTAssertFalse(reopened.onDemandEnabled)
        XCTAssertFalse(reopened.canEnableOnDemand)
        XCTAssertFalse(reopened.isLocalRuntimeRunning)
        await reopened.saveTakeoverMethod(.localPort)
        let local = ClashNextStore(preferencesFile: file, defaults: defaults)
        XCTAssertEqual(local.takeoverMethod, .localPort)
        await local.loadSampleProfile()
        let connect = local.connectionTarget
        await local.startLocalRuntime()
        let port = local.localProxyPort
        XCTAssertEqual(local.connectionPhase, .on)
        let disconnect = local.connectionTarget
        await local.refreshLiveSnapshot()
        XCTAssertEqual(local.connectionTarget, disconnect, "A traffic refresh must not replace the displayed session")
        XCTAssertTrue(local.canToggleConnection)
        await local.activateConnectionSwitch(connect)
        XCTAssertEqual(local.localProxyPort, port, "An old Connect button must not disconnect a newer session")
        await local.activateConnectionSwitch(.init(phase: .on, method: .tun, profile: disconnect.profile, session: disconnect.session))
        XCTAssertEqual(local.localProxyPort, port, "An action for a different takeover must be ignored")
        await Task { @MainActor in
            withUnsafeCurrentTask { $0?.cancel() }
            await local.activateConnectionSwitch(disconnect)
        }.value
        XCTAssertEqual(local.localProxyPort, port, "Cancelling before dispatch must leave the listener running")
        await local.saveTakeoverMethod(.tun)
        XCTAssertTrue(local.isLocalRuntimeRunning)
        XCTAssertEqual(local.localProxyPort, port)
        XCTAssertEqual(local.takeoverMethod, .localPort)
        XCTAssertNil(local.vpnStatus)
        await local.activateConnectionSwitch(disconnect)
        XCTAssertFalse(local.isLocalRuntimeRunning)
        await local.activateConnectionSwitch(local.connectionTarget)
        let replacement = local.localProxyPort
        XCTAssertNotEqual(replacement, 0)
        XCTAssertEqual(local.sessionRevision, disconnect.profile)
        await local.activateConnectionSwitch(disconnect)
        XCTAssertEqual(local.connectionPhase, .on)
        XCTAssertEqual(local.snapshot?.takeover.listen_addr, "127.0.0.1:\(replacement)")
        await local.activateConnectionSwitch(local.connectionTarget)
        XCTAssertEqual(local.connectionPhase, .off)
    }
}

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

        await store.loadSampleProfile()
        await store.startLocalRuntime()
        XCTAssertTrue(store.isLocalRuntimeRunning)
        XCTAssertEqual(store.settingsAdoption, .applied)
        let saved = await store.saveSettings { $0.ipv6 = false }
        XCTAssertTrue(saved, store.settingsFeedback)
        XCTAssertEqual(store.settingsAdoption, .pending)
        XCTAssertEqual(store.settingsAdoption.savedLabel, "已保存，待重连加载。")
        XCTAssertEqual(store.settingsAdoption.sessionLabel, "待重连加载")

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
        XCTAssertEqual(store.settingsAdoption.savedLabel, "已保存，当前连接已加载。")
        XCTAssertEqual(store.settingsAdoption.sessionLabel, "已加载")
        await store.stopLocalRuntime()
    }

    @MainActor
    func testRejectedProfileReloadKeepsRunningSessionAndReportsFailure() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        await store.loadSampleProfile()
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
