import CNProfile
import CoreText
import Darwin
import Network
import NetworkExtension
import UIKit
import WidgetKit
import XCTest
@testable import ClashNext_iOS

final class SourceEditTests: XCTestCase {
    @MainActor
    func testOrdinaryChineseTextResolvesToBundledFace() throws {
        let face = try XCTUnwrap(UIFont(name: InstrumentType.family, size: 15))
        let sample = Array("配置策略连接节点请求诊断".utf16)
        var glyphs = [CGGlyph](repeating: 0, count: sample.count)
        XCTAssertTrue(CTFontGetGlyphsForCharacters(face as CTFont, sample, &glyphs, sample.count))
        XCTAssertFalse(glyphs.contains(0))
    }

    @MainActor
    func testGroupSelectionFollowsConfirmedFileAcrossReloadButNotAnotherSource() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let first = root.appendingPathComponent("private-source.yaml")
        let second = root.appendingPathComponent("other.yaml")
        let input = Data((SampleProfiles.primaryClashYAML + "\n# subscription\n").utf8)
        try input.write(to: first)
        try input.write(to: second)
        let store = ClashNextStore(preferencesFile: file)
        await store.importProfileFile(at: first)
        await store.startLocalRuntime()
        let group = try XCTUnwrap(store.snapshot?.orderedGroups.first { $0.isSelectable && $0.all.count > 1 })
        let alternate = try XCTUnwrap(group.all.first { $0 != group.now })
        await store.selectGroupMember(group: group.name, member: alternate)
        XCTAssertEqual(store.snapshot?.groups[group.name]?.now, alternate)
        XCTAssertEqual(store.savedGroupMembers, [:])
        let rejected = await store.saveGroupMember(group: group.name, member: group.now, revision: store.selectionRevision)
        XCTAssertFalse(rejected)
        let saved = await store.saveGroupMember(group: group.name, member: alternate, revision: store.selectionRevision)
        XCTAssertTrue(saved, store.selectionFeedback)
        let resetWhileLive = await store.restoreSelections(revision: store.selectionRevision)
        XCTAssertFalse(resetWhileLive)
        XCTAssertFalse(store.redactedDiagnosticsString().contains(group.name))
        XCTAssertEqual(try Data(contentsOf: first), input)
        await store.importProfileFile(at: second)
        XCTAssertEqual(store.savedGroupMembers, [group.name: alternate])
        store.discardPendingReplacement()
        XCTAssertEqual(store.savedGroupMembers, [group.name: alternate])
        await store.importProfileFile(at: second)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.savedGroupMembers, [:])
        XCTAssertEqual(store.snapshot?.groups[group.name]?.now, group.now)
        let stale = store.selectionRevision
        await store.selectGroupMember(group: group.name, member: alternate)
        await store.importProfileFile(at: second)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.snapshot?.groups[group.name]?.now, group.now)
        let changed = input + Data("# refreshed\n".utf8)
        try changed.write(to: first, options: .atomic)
        await store.importProfileFile(at: first)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.currentProfile?.bytes, changed)
        XCTAssertEqual(store.snapshot?.groups[group.name]?.now, alternate)
        let staleSave = await store.saveGroupMember(group: group.name, member: alternate, revision: stale)
        XCTAssertFalse(staleSave)
        await store.selectGroupMember(group: group.name, member: group.now)
        await store.stopLocalRuntime()
        let reopened = ClashNextStore(preferencesFile: file)
        await reopened.importProfileFile(at: first)
        await reopened.startLocalRuntime()
        XCTAssertEqual(reopened.snapshot?.groups[group.name]?.now, alternate)
        try Data("mode: rule\nrules: ['MATCH,DIRECT']\n".utf8).write(to: first, options: .atomic)
        await reopened.importProfileFile(at: first)
        await reopened.confirmPendingReplacement()
        XCTAssertEqual(reopened.currentProfile?.bytes, changed)
        XCTAssertEqual(reopened.snapshot?.groups[group.name]?.now, alternate)
        await reopened.stopLocalRuntime()
        await reopened.refreshTunnelPreferences()
        await reopened.importProfileFile(at: first)
        await reopened.confirmPendingReplacement()
        await reopened.startLocalRuntime()
        XCTAssertFalse(reopened.isLocalRuntimeRunning)
        XCTAssertTrue(reopened.selectionFeedback.contains("失效"))
        let reset = await reopened.restoreSelections(group: group.name, revision: reopened.selectionRevision)
        XCTAssertTrue(reset, reopened.selectionFeedback)
        await reopened.startLocalRuntime()
        XCTAssertTrue(reopened.isLocalRuntimeRunning)
        await reopened.stopLocalRuntime()
    }

    func testSelectionRecordsArePrivateBoundedAndVersionedEvenAfterReset() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let preferences = RuntimePreferences(file: root.appendingPathComponent("settings.json"))
        let identity = "https://service.test/vault/private-source"
        let sourceID = PolicySelections.sourceID(identity)
        let first = try PolicySelections(preferences: preferences, sourceID: sourceID)
        let second = try PolicySelections(preferences: preferences, sourceID: PolicySelections.sourceID("other"))
        let stale = try first.load()
        let other = try second.save(["Policy": "East"], replacing: second.load())
        let saved = try first.save(["Policy": "West"], replacing: stale)
        XCTAssertThrowsError(try first.save([:], replacing: other))
        XCTAssertThrowsError(try first.save([:], replacing: stale))
        XCTAssertThrowsError(try first.save(["Policy": String(repeating: "界", count: 22000)], replacing: saved))
        XCTAssertThrowsError(try first.save(["Policy": identity], replacing: saved))
        let file = root.appendingPathComponent("policy-\(sourceID).json")
        let data = try Data(contentsOf: file)
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("private-source"))
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int, 0o600)
        XCTAssertEqual(try first.load().choices, ["Policy": "West"])
        let lock = Darwin.open(file.path + ".lock", O_RDWR | O_EXLOCK | O_NONBLOCK)
        XCTAssertGreaterThanOrEqual(lock, 0)
        XCTAssertThrowsError(try first.save([:], replacing: saved))
        if lock >= 0 { _ = Darwin.close(lock) }
        _ = try first.save([:], replacing: saved)
        XCTAssertThrowsError(try first.save(["Policy": "East"], replacing: stale))
        XCTAssertEqual(try second.load().choices, ["Policy": "East"])
        try Data("{bad".utf8).write(to: file)
        let corrupt = try first.load()
        XCTAssertNil(corrupt.payload)
        XCTAssertThrowsError(try first.save(["Policy": "West"], replacing: corrupt))
        try Data(repeating: 0, count: 70_000).write(to: file)
        XCTAssertThrowsError(try first.save([:], replacing: corrupt))
        let oversized = try first.load()
        XCTAssertNil(oversized.payload)
        _ = try first.save([:], replacing: oversized)
        XCTAssertEqual(try first.load().payload, Data("{}".utf8))
    }

    func testTunnelRestoresBeforeFirstSnapshotAndRejectsMissingSelections() throws {
        let source = Data(SampleProfiles.primaryClashYAML.utf8)
        func open(_ choices: [String: String]) throws -> CNTunHandle {
            let payload = try PolicySelections.payload(choices)
            return source.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
                payload.withUnsafeBytes { (pins: UnsafeRawBufferPointer) in
                    cn_tun_open_with_protect_and_selections(raw.bindMemory(to: UInt8.self).baseAddress,
                        raw.count, nil, 0, 1500, 1, nil, nil, pins.bindMemory(to: UInt8.self).baseAddress, pins.count)
                }
            }
        }
        func snapshot(_ handle: CNTunHandle) throws -> RuntimeSnapshotV2 {
            let raw = try XCTUnwrap(cn_tun_snapshot_json(handle))
            defer { cn_json_free(raw) }
            return try JSONDecoder().decode(RuntimeSnapshotV2.self, from: Data(bytes: raw, count: strlen(raw)))
        }
        var handle = try open([:])
        defer { if handle != 0 { _ = cn_tun_close(&handle) } }
        let group = try XCTUnwrap(try snapshot(handle).orderedGroups.first { $0.isSelectable && $0.all.count > 1 })
        let alternate = try XCTUnwrap(group.all.first { $0 != group.now })
        _ = cn_tun_close(&handle)
        handle = try open([group.name: alternate])
        XCTAssertEqual(try snapshot(handle).groups[group.name]?.now, alternate)
        _ = cn_tun_close(&handle)
        handle = try open([group.name: "missing-member"])
        XCTAssertEqual(handle, 0)
    }
    @MainActor
    func testManualTraceNeverSubstitutes443OrKeepsResultsForEditedInput() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = ClashNextStore(preferencesFile: root.appendingPathComponent("settings.json"))
        let bytes = Data("mode: rule\nrules: ['DST-PORT,443,REJECT', 'MATCH,DIRECT']\n".utf8)
        await store.importProfileBytes(bytes, sourceName: "port.yaml")
        store.traceTarget = "port.example"
        await store.runTrace()
        XCTAssertEqual(store.lastTrace?.input?.port, 443)
        XCTAssertEqual(store.lastTrace?.final_action, "reject")
        for value in ["0", "", "-1", "+1", "80x", "65536"] {
            store.tracePortText = value
            XCTAssertNil(store.lastTrace)
            await store.runTrace()
            XCTAssertNil(store.lastTrace, value)
        }
        for port: UInt16 in [1, 65535] {
            store.tracePortText = " \(port) "
            await store.runTrace()
            XCTAssertEqual(store.lastTrace?.input?.port, port)
            XCTAssertEqual(store.lastTrace?.final_action, "direct")
        }
        store.traceIsUDP = true
        XCTAssertNil(store.lastTrace)
        await store.runTrace()
        XCTAssertEqual(store.lastTrace?.input?.network, "udp")
        store.traceTarget = "another.example"
        XCTAssertNil(store.lastTrace)
        await store.startLocalRuntime()
        await store.runTrace()
        XCTAssertEqual(store.lastTrace?.input?.target, "another.example")
        XCTAssertEqual(store.lastTrace?.input?.port, 65535)
        XCTAssertTrue(store.lastTrace?.isLiveObserved == true)
        await store.setRoutingMode(.direct)
        XCTAssertEqual(store.lastTrace?.mode, "direct")
        XCTAssertEqual(store.lastTrace?.input?.port, 65535)
        store.tracePortText = "invalid"
        await store.runTrace(connectionID: 424242)
        XCTAssertEqual(store.lastTrace?.error?.category, "connection_not_found")
        await store.stopLocalRuntime()
        XCTAssertNil(store.lastTrace)
    }

    @MainActor
    func testPersistedAndOneShotRoutingModesUseRuntimeReadback() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("subscription.yaml")
        let original = Data("# retained\nmode: direct\nrules:\n  - MATCH,REJECT\n".utf8)
        try original.write(to: source)
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        await store.importProfileFile(at: source)
        XCTAssertEqual(store.kernelBlock, .disconnected)
        await store.startLocalRuntime()
        XCTAssertEqual(store.kernelBlock, .off)
        XCTAssertEqual(store.activeMode, .direct)
        XCTAssertEqual(store.activeMode?.title, "直连")
        XCTAssertEqual(store.savedModeLabel, "跟随订阅")
        let saved = await store.saveRoutingMode(.rule)
        XCTAssertTrue(saved)
        XCTAssertEqual(store.snapshot?.mode, "rule")
        XCTAssertFalse(store.settingsPending)
        await store.setRoutingMode(.global)
        XCTAssertEqual(store.activeMode, .global)
        XCTAssertEqual(store.activeMode?.title, "全局")
        XCTAssertEqual(store.activeMode?.upperLabel, "GLOBAL")
        XCTAssertEqual(store.runtimeSettings.routingMode, "rule")
        XCTAssertEqual(store.savedModeLabel, "规则")
        XCTAssertEqual(store.kernelBlock, .off)
        await store.stopLocalRuntime()
        XCTAssertEqual(store.kernelBlock, .disconnected)
        XCTAssertNil(store.activeMode)
        XCTAssertEqual(try JSONDecoder().decode([String: String].self, from: Data(contentsOf: file)), ["mode": "rule"])

        let reopened = ClashNextStore(preferencesFile: file)
        await reopened.importProfileFile(at: source)
        await reopened.startLocalRuntime()
        XCTAssertEqual(reopened.activeMode, .rule)
        await reopened.stopLocalRuntime()
        await reopened.setRoutingMode(.global)
        XCTAssertNil(reopened.activeMode)
        await reopened.startLocalRuntime()
        XCTAssertEqual(reopened.activeMode, .global)
        await reopened.stopLocalRuntime()
        await reopened.startLocalRuntime()
        XCTAssertEqual(reopened.activeMode, .rule)
        let inherited = await reopened.saveRoutingMode(nil)
        XCTAssertTrue(inherited)
        XCTAssertEqual(reopened.activeMode, .direct)
        await reopened.stopLocalRuntime()
        XCTAssertEqual(try Data(contentsOf: source), original)
        XCTAssertEqual(try RuntimePreferences(file: file).compose(format: 0, bytes: original).bytes, original)
    }

    @MainActor
    func testProfileReloadDiscardsTemporaryModeAndPreservesPendingDNS() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        await store.loadSampleProfile()
        await store.startLocalRuntime()
        XCTAssertNotNil(store.snapshot?.routingMode)
        let savedDNS = await store.saveSettings { $0.ipv6 = false }
        XCTAssertTrue(savedDNS, store.settingsFeedback)
        let savedMode = await store.saveRoutingMode(.direct)
        XCTAssertTrue(savedMode, store.modeFeedback)
        XCTAssertTrue(store.settingsPending)
        await store.setRoutingMode(.rule)
        let source = root.appendingPathComponent("refreshed.yaml")
        try Data(SampleProfiles.canaryClashYAML.utf8).write(to: source)
        await store.importProfileFile(at: source)
        await store.confirmPendingReplacement()
        XCTAssertEqual(store.currentProfile?.sourceName, "refreshed.yaml")
        XCTAssertEqual(store.activeMode, .direct)
        XCTAssertFalse(store.settingsPending)
        XCTAssertEqual(store.runtimeSettings.ipv6, false)
        await store.stopLocalRuntime()
    }

    func testKernelBlockRequiresTwoBooleansEvenWhilePortIsListening() throws {
        continueAfterFailure = false
        let source = Data("mode: direct\nrules: ['MATCH,REJECT']\n".utf8)
        let choices = try PolicySelections.payload([:])
        var port: UInt16 = 0
        var handle: OpaquePointer? = source.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            choices.withUnsafeBytes { (pins: UnsafeRawBufferPointer) in
                cn_runtime_open_with_selections(ProfileFormat.clash.rawValue, raw.bindMemory(to: UInt8.self).baseAddress,
                    raw.count, nil, 0, 0, 0, &port, pins.bindMemory(to: UInt8.self).baseAddress, pins.count)
            }
        }
        defer { _ = cn_runtime_close(&handle) }
        let listener = try XCTUnwrap(handle)
        let raw = try XCTUnwrap(cn_runtime_snapshot_json(listener))
        defer { cn_json_free(raw) }
        let data = Data(bytes: raw, count: strlen(raw))
        let initial = try JSONDecoder().decode(RuntimeSnapshotV2.self, from: data)
        let now = Date(timeIntervalSince1970: Double(initial.sampled_unix_ms) / 1000)
        let session = KernelBlockState.Session.local(port)
        XCTAssertEqual(KernelBlockState.current(initial, session: session, at: now), .off)
        XCTAssertEqual(KernelBlockState.current(nil, session: session, at: now), .unconfirmed)
        XCTAssertEqual(KernelBlockState.current(initial, session: .disconnected, at: now), .disconnected)
        XCTAssertEqual(KernelBlockState.current(initial, session: .local(port == 1 ? 2 : 1), at: now), .unconfirmed)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var takeover = try XCTUnwrap(fields["takeover"] as? [String: Any])
        let cases: [(Any?, Any?, KernelBlockState)] = [
            (false, false, .off), (true, false, .armed), (true, true, .blocked), (false, true, .unconfirmed),
            (nil, nil, .unconfirmed), (nil, false, .unconfirmed), (true, nil, .unconfirmed),
            (NSNull(), true, .unconfirmed), (false, NSNull(), .unconfirmed),
            (0, false, .unconfirmed), (true, 1, .unconfirmed), ("true", true, .unconfirmed),
            (false, "false", .unconfirmed), ([true], true, .unconfirmed), (true, ["flag": true], .unconfirmed)
        ]
        for (enabled, tripped, expected) in cases {
            takeover["kill_switch"] = enabled
            takeover["kill_switch_tripped"] = tripped
            fields["takeover"] = takeover
            let bytes = try JSONSerialization.data(withJSONObject: fields)
            let snapshot = try JSONDecoder().decode(RuntimeSnapshotV2.self, from: bytes)
            XCTAssertEqual(snapshot.routingMode, .direct)
            XCTAssertTrue(snapshot.takeover.proxy_listening)
            let state = KernelBlockState.current(snapshot, session: session, at: now)
            XCTAssertEqual(state, expected)
            XCTAssertEqual(ConnectionPhase.on.readout(state), expected == .blocked ? "内核已阻断" : "已连接")
            if expected == .blocked {
                XCTAssertEqual(KernelBlockState.current(snapshot, session: session, at: now.addingTimeInterval(30)), .unconfirmed)
                XCTAssertEqual(KernelBlockState.current(snapshot, session: .disconnected, at: now), .disconnected)
                for phase in [ConnectionPhase.off, .connecting, .stopping, .failed("故障")] {
                    XCTAssertEqual(phase.readout(state), phase.label)
                }
            }
        }
        XCTAssertEqual(KernelBlockState.armed.summary, "内核故障阻断：已开启，尚未阻断")
        XCTAssertEqual(KernelBlockState.unconfirmed.summary, "内核故障阻断：状态未确认")
        print("CN_KERNEL_BLOCK_LOCAL_STRICT_FLAGS_OK")
    }

    func testRoutingModeRejectsInvalidLiveSnapshots() throws {
        let source = Data(SampleProfiles.primaryClashYAML.utf8)
        var handle = source.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            cn_tun_open(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, nil, 0, 1500, 1)
        }
        defer { _ = cn_tun_close(&handle) }
        let raw = try XCTUnwrap(cn_tun_snapshot_json(handle))
        defer { cn_json_free(raw) }
        let data = Data(bytes: raw, count: strlen(raw))
        XCTAssertNotNil(try JSONDecoder().decode(RuntimeSnapshotV2.self, from: data).routingMode)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        for (key, badValue) in [("mode", "unknown"), ("origin", "offline_profile"), ("status", "error")] {
            let original = fields.updateValue(badValue, forKey: key)
            let invalid = try JSONSerialization.data(withJSONObject: fields)
            let snapshot = try JSONDecoder().decode(RuntimeSnapshotV2.self, from: invalid)
            XCTAssertNil(snapshot.routingMode)
            let start = Date(timeIntervalSince1970: Double(snapshot.sampled_unix_ms) / 1000 - 1)
            XCTAssertEqual(KernelBlockState.current(snapshot, session: .tunnel(start)), .unconfirmed)
            fields[key] = original
        }
    }

    @MainActor
    func testStaleOrLockedModeSaveLeavesRuntimeAndNewerPreferencesIntact() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        await store.loadSampleProfile()
        await store.startLocalRuntime()
        XCTAssertEqual(store.activeMode, .rule)
        let external = Data(#"{"mode":"global","dns.ipv6":false,"mixed-port":7891}"#.utf8)
        try external.write(to: file, options: .atomic)
        let stale = await store.saveRoutingMode(.direct)
        XCTAssertFalse(stale)
        XCTAssertEqual(store.activeMode, .rule)
        XCTAssertEqual(store.runtimeSettings.routingMode, "global")
        XCTAssertTrue(store.modeFeedback.contains("版本"))
        XCTAssertEqual(try Data(contentsOf: file), external)
        let lock = Darwin.open(file.path + ".lock", O_RDWR | O_EXLOCK | O_NONBLOCK)
        XCTAssertGreaterThanOrEqual(lock, 0)
        let busy = await store.saveRoutingMode(.direct)
        if lock >= 0 { _ = Darwin.close(lock) }
        XCTAssertFalse(busy)
        XCTAssertEqual(store.activeMode, .rule)
        XCTAssertEqual(try Data(contentsOf: file), external)
        let retried = await store.saveRoutingMode(.direct)
        XCTAssertTrue(retried)
        XCTAssertEqual(store.activeMode, .direct)
        await store.stopLocalRuntime()
        let persisted = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        XCTAssertEqual(persisted["mode"] as? String, "direct")
        XCTAssertEqual(persisted["mixed-port"] as? Int, 7891)
        XCTAssertEqual(persisted["dns.ipv6"] as? Bool, false)
    }

    @MainActor
    func testLocalOverridesKeepUngroupedNodesAcrossStartAndRuleReplacement() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let store = ClashNextStore(preferencesFile: file)
        await store.loadSampleProfile()
        var draft = try XCTUnwrap(store.overrideDraft)
        draft.allowLAN = false
        draft.logLevel = "warning"
        let result = await store.previewOverrides(draft)
        let review = try XCTUnwrap(result)
        let saved = await store.saveOverrides(review)
        XCTAssertTrue(saved, store.settingsFeedback)
        let reopened = ClashNextStore(preferencesFile: file)
        await reopened.loadSampleProfile()
        await reopened.startLocalRuntime()
        let initial = try XCTUnwrap(reopened.snapshot)
        XCTAssertEqual(initial.nodes.count, 5)
        let hk = try XCTUnwrap(initial.nodes["示例 · 香港 SOCKS5"])
        XCTAssertTrue(hk.routingMatches("hK", at: initial.sampled_unix_ms))
        XCTAssertTrue(initial.takeover.dns_enabled)
        let original = try XCTUnwrap(reopened.currentProfile)
        let session = reopened.sessionRevision
        let replacement = """
        proxies:
          - {name: reserve, type: socks5, server: 192.0.2.8, port: 1080}
        rules: ['MATCH,REJECT']
        """
        // Omitting the sample's DNS section changes both the listener and the
        // Fake-IP range. That requires a restart and must not change live rules.
        let incompatible = Data(("mode: rule\n" + replacement).utf8)
        await reopened.importProfileBytes(incompatible, sourceName: "restart-required.yaml")
        XCTAssertEqual(reopened.pendingReplacementProfile?.bytes, incompatible)
        let unavailable = await reopened.saveOverrides(review)
        XCTAssertFalse(unavailable)
        XCTAssertTrue(reopened.settingsFeedback.contains("未保存"))
        await reopened.confirmPendingReplacement()
        XCTAssertNotNil(reopened.errorBanner)
        XCTAssertEqual(reopened.sessionRevision, session)
        XCTAssertTrue(reopened.currentProfile == original)
        await reopened.refreshLiveSnapshot()
        XCTAssertEqual(reopened.snapshot?.rule_count, initial.rule_count)
        XCTAssertEqual(reopened.snapshot?.takeover.listen_addr, initial.takeover.listen_addr)
        XCTAssertEqual(reopened.snapshot?.nodes.count, 5)
        // Change just the nodes, groups and rules, keeping the live DNS policy.
        let source = SampleProfiles.primaryClashYAML
        let start = try XCTUnwrap(source.range(of: "\nproxies:\n"))
        let changed = Data((String(source[..<start.lowerBound]) + "\n" + replacement).utf8)
        await reopened.importProfileBytes(changed, sourceName: "replacement.yaml")
        XCTAssertEqual(reopened.pendingReplacementProfile?.bytes, changed)
        await reopened.confirmPendingReplacement()
        XCTAssertNil(reopened.errorBanner)
        XCTAssertNotEqual(reopened.sessionRevision, session)
        await reopened.refreshLiveSnapshot()
        let current = try XCTUnwrap(reopened.snapshot)
        XCTAssertEqual(current.rule_count, 1)
        XCTAssertTrue(current.takeover.dns_enabled)
        XCTAssertEqual(Set(current.nodes.keys), ["reserve"])
        XCTAssertEqual(current.takeover.listen_addr, initial.takeover.listen_addr)
        reopened.traceTarget = "example.test"
        await reopened.runTrace()
        XCTAssertEqual(reopened.lastTrace?.final_action, "reject")
        XCTAssertEqual(reopened.currentProfile?.bytes, changed)
        XCTAssertTrue(reopened.lastTrace?.isLiveObserved == true)
        print("CN_OVERRIDE_NODE_INVENTORY_RELOAD_AND_REFUSAL_OK")
        let stale = await reopened.saveOverrides(review)
        XCTAssertFalse(stale)
        XCTAssertFalse(reopened.settingsFeedback.isEmpty)
        await reopened.stopLocalRuntime()
    }

    @MainActor
    func testLocalDNSPreferencesAreIndependentOfSourceAndRuleCache() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let source = Data("# source\nmode: rule\ndns:\n  ipv6: true\nrules:\n  - MATCH,DIRECT\n".utf8)
        let store = ClashNextStore(preferencesFile: file)
        let preferences = RuntimePreferences(file: file)
        let saved = await store.saveSettings { $0.ipv6 = false }
        XCTAssertTrue(saved)
        let servers = ["192.168.1.1", "https://1.1.1.1/dns-query"]
        await store.saveSettings { $0.servers = servers }
        let restored = ClashNextStore(preferencesFile: file)
        XCTAssertEqual(restored.runtimeSettings.ipv6, false)
        XCTAssertEqual(restored.runtimeSettings.servers, servers)
        let runtime = try preferences.compose(format: 0, bytes: source, cnrbPath: "source.cnrb")
        XCTAssertNil(runtime.cnrbPath)
        XCTAssertEqual(runtime.format, 0)
        XCTAssertNotEqual(runtime.bytes, source)
        let before = try Data(contentsOf: file)
        let accepted = await restored.saveSettings { $0.servers = ["not a server"] }
        XCTAssertFalse(accepted)
        XCTAssertEqual(restored.runtimeSettings, store.runtimeSettings)
        XCTAssertEqual(try Data(contentsOf: file), before)
        await restored.saveSettings { $0.servers = nil }
        let remaining = try JSONDecoder().decode([String: Bool].self, from: Data(contentsOf: file))
        XCTAssertEqual(remaining, ["dns.ipv6": false])
        await restored.saveSettings { $0.ipv6 = nil }
        let raw = try preferences.compose(format: 0, bytes: source, cnrbPath: "source.cnrb")
        XCTAssertEqual(raw.bytes, source)
        XCTAssertEqual(raw.cnrbPath, "source.cnrb")
    }

    @MainActor
    func testRuntimeOverridesPreserveHiddenKeysAndRejectInvalidSnapshots() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("settings.json")
        let source = Data("mode: rule\nlog-level: info\nipv6: false\ndns:\n  ipv6: true\nrules:\n  - MATCH,DIRECT\n".utf8)
        let preferences = RuntimePreferences(file: file)
        let stale = try preferences.load()
        try Data(#"{"log-level":"warning"}"#.utf8).write(to: file)
        XCTAssertThrowsError(try preferences.save(stale))
        let store = ClashNextStore(preferencesFile: file)
        await store.saveSettings { $0.ipv6 = false }
        await store.saveSettings { $0.networkIPv6 = true }
        await store.saveSettings { $0.routingMode = "direct" }
        let restored = try preferences.load().fields
        XCTAssertEqual(restored.networkIPv6, true)
        XCTAssertEqual(restored.ipv6, false)
        XCTAssertEqual(restored.routingMode, "direct")
        let runtime = try preferences.compose(format: 0, bytes: source)
        let diff = try ProfileInspector.diffProfiles(oldData: source, oldFormat: .clash,
                                                     newData: runtime.bytes, newFormat: .clash)
        XCTAssertEqual(diff.new_mode, "direct")
        XCTAssertEqual(diff.setting_changes?["ipv6"], ["false", "true"])
        XCTAssertEqual(diff.setting_changes?["dns.ipv6"], ["true", "false"])
        XCTAssertEqual(diff.setting_changes?["log-level"], ["info", "warning"])
        await store.saveSettings { $0.networkIPv6 = nil }
        XCTAssertNil(store.runtimeSettings.networkIPv6)
        XCTAssertEqual(store.runtimeSettings.ipv6, false)
        XCTAssertEqual(store.runtimeSettings.routingMode, "direct")
        await store.saveSettings { $0.routingMode = nil }
        await store.saveSettings { $0.ipv6 = nil }
        XCTAssertEqual(try JSONDecoder().decode([String: String].self, from: Data(contentsOf: file)), ["log-level": "warning"])
        XCTAssertNil(try preferences.compose(format: 0, bytes: source, cnrbPath: "source.cnrb").cnrbPath)

        for invalid in [#"{"unknown":true}"#, #"{"mode":"bad"}"#, #"{"ipv6":"false"}"#, #"{"dns.ipv6":null}"#,
                        #"{"mode":"direct","mode":"rule"}"#] {
            let before = Data(invalid.utf8)
            try before.write(to: file)
            XCTAssertThrowsError(try preferences.compose(format: 0, bytes: source))
            let saved = await store.saveSettings { $0.routingMode = "rule" }
            XCTAssertFalse(saved)
            XCTAssertNil(store.runtimeSettings.routingMode)
            XCTAssertFalse(store.settingsFeedback.isEmpty)
            XCTAssertEqual(try Data(contentsOf: file), before)
        }
    }

    func testSyncIdentityAndEndpointGuards() throws {
        var request = ProfileSyncRequest(endpoint: "https://example.org/vault", username: "alice", secret: "secret", password: "phrase")
        XCTAssertTrue(request.ready)
        let first = try request.slot(profile: "/one/profile.yaml")
        XCTAssertEqual(first.count, 64)
        XCTAssertNotEqual(first, try request.slot(profile: "/two/profile.yaml"))
        request.secret = "changed"
        XCTAssertEqual(first, try request.slot(profile: "/one/profile.yaml"))
        for unsafe in ["http://example.org/vault", "https://user:pw@example.org/vault", "https://example.org/vault?token=1"] {
            request.endpoint = unsafe
            XCTAssertFalse(request.ready)
        }
        request.provider = "s3"
        request.endpoint = "https://example.org"
        XCTAssertFalse(request.ready)
        request.region = "test"
        request.bucket = "bucket"
        request.key = "file"
        XCTAssertTrue(request.ready)
        XCTAssertNotEqual(first, try request.slot(profile: "/one/profile.yaml"))
    }

    func testSyncReviewRejectsStaleBaseline() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let slot = root.appendingPathComponent("slot")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createDirectory(at: slot, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let baseline = slot.appendingPathComponent("profile.yaml.sync.json")
        let review = ProfileSync.Baseline(file: baseline, previous: nil, next: Data([1]))
        try Data([2]).write(to: baseline)
        XCTAssertThrowsError(try review.publish { XCTFail("A stale review reached publication") })
        XCTAssertEqual(try Data(contentsOf: baseline), Data([2]))
    }

    func testKernelBlockTunnelReplyAndShortcutsRequireTheSameFreshSession() throws {
        continueAfterFailure = false
        let source = Data(SampleProfiles.primaryClashYAML.utf8)
        var handle = source.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            cn_tun_open(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, nil, 0, 1500, 1)
        }
        defer { _ = cn_tun_close(&handle) }
        var capture = TunnelRequestCapture()
        XCTAssertTrue(capture.observe(["observer": UUID().uuidString], handle: handle))
        let data = try XCTUnwrap(capture.snapshot(handle))
        let initial = try XCTUnwrap(RuntimeSnapshotV2.tunnelReply(data))
        let now = Date(timeIntervalSince1970: Double(initial.sampled_unix_ms) / 1000)
        let start = now.addingTimeInterval(-60)
        let live = TunnelObservation(phase: .connected, connectedSince: start)
        XCTAssertEqual(KernelBlockState.current(initial, session: .tunnel(start), at: now), .off)
        var envelope = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var fields = try XCTUnwrap(envelope["snapshot"] as? [String: Any])
        var takeover = try XCTUnwrap(fields["takeover"] as? [String: Any])
        let cases: [(Any?, Any?, KernelBlockState)] = [
            (false, false, .off), (true, false, .armed), (true, true, .blocked), (false, true, .unconfirmed),
            (true, nil, .unconfirmed), (1, true, .unconfirmed), (true, "true", .unconfirmed)
        ]
        for (enabled, tripped, expected) in cases {
            takeover["kill_switch"] = enabled
            takeover["kill_switch_tripped"] = tripped
            fields["takeover"] = takeover
            envelope["snapshot"] = fields
            let reply = try XCTUnwrap(RuntimeSnapshotV2.tunnelReply(JSONSerialization.data(withJSONObject: envelope)))
            XCTAssertEqual(reply.captureTicket, initial.captureTicket)
            XCTAssertEqual(KernelBlockState.current(reply, session: .tunnel(start), at: now), expected)
            let projection = try XCTUnwrap(TunnelReadout.project(JSONSerialization.data(withJSONObject: fields)))
            let sample = try JSONDecoder().decode(TunnelReadout.self, from: JSONEncoder().encode(projection))
            XCTAssertEqual(sample.kernelBlock, expected)
            XCTAssertEqual(sample.down_bps, initial.traffic.down_bps)
            let entry = TunnelEntry(date: now, before: live, after: live, sample: sample)
            XCTAssertEqual(entry.observation?.disconnectID, live.disconnectID)
            if expected == .blocked {
                XCTAssertEqual(entry.statusTitle, "内核已阻断")
                XCTAssertTrue(entry.shortcutStatus.contains("直连"))
                XCTAssertTrue(entry.shortcutStatus.contains("手动重置"))
                XCTAssertEqual(KernelBlockState.current(reply, session: .tunnel(nil), at: now), .unconfirmed)
                XCTAssertEqual(KernelBlockState.current(reply, session: .tunnel(now.addingTimeInterval(1)), at: now), .unconfirmed)
                let changed = TunnelObservation(phase: .connected, connectedSince: start.addingTimeInterval(1))
                let replacement = TunnelEntry(date: now, before: live, after: changed, sample: sample)
                XCTAssertEqual(replacement.shortcutStatus, "已连接")
                let expired = try XCTUnwrap(entry.timeline.entries.last)
                XCTAssertEqual(expired.statusTitle, "已连接")
                XCTAssertEqual(expired.observation?.disconnectID, live.disconnectID)
            } else {
                XCTAssertEqual(entry.shortcutStatus, "已连接")
            }
        }
        print("CN_KERNEL_BLOCK_TUNNEL_READOUT_OK")
    }

    func testWidgetUsesOnlyLiveTunnelModeAndRatesWithoutRequestData() throws {
        let sample = #"{"schema_version":3,"origin":"live_runtime","status":"ok","mode":"rule","sampled_unix_ms":987,"traffic":{"up_bps":12,"down_bps":45},"takeover":{"tun_active":true},"connections":[{"host":"private.example"}],"ticket":"private"}"#
        let reading = try XCTUnwrap(TunnelReadout.project(Data(sample.utf8)))
        XCTAssertEqual(reading.title, "规则")
        XCTAssertEqual(reading.down_bps, 45)
        XCTAssertEqual(reading.up_bps, 12)
        let json = String(decoding: try JSONEncoder().encode(reading), as: UTF8.self)
        XCTAssertFalse(json.contains("private"))
        XCTAssertNil(TunnelReadout.project(Data(sample.replacingOccurrences(of: "true", with: "false").utf8)))
        XCTAssertNil(TunnelReadout.project(Data(sample.replacingOccurrences(of: "live_runtime", with: "offline_profile").utf8)))
    }

    func testWidgetRateAdmissionRejectsStaleFutureAndInvalidClocks() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let start = now.addingTimeInterval(-60)
        let stamp: UInt64 = 1_800_000_000_000
        func fresh(_ ms: UInt64, at date: Date) -> Bool {
            TunnelReadout(mode: "rule", sampled_unix_ms: ms, up_bps: 1, down_bps: 2)
                .isFresh(at: date, connectedSince: start)
        }
        XCTAssertTrue(fresh(stamp, at: now))
        XCTAssertTrue(fresh(stamp - 29_999, at: now))
        for ms in [0, stamp - 30_000, stamp + 1, UInt64.max] {
            XCTAssertFalse(fresh(ms, at: now))
        }
        for seconds: TimeInterval in [-1, 0, .infinity, -.infinity, .nan] {
            XCTAssertFalse(fresh(stamp, at: Date(timeIntervalSince1970: seconds)))
        }
    }

    func testDisconnectRejectsChangedOrUnidentifiableTunnelAfterPreferenceReload() throws {
        let first = Date(timeIntervalSince1970: 1_800_000_000)
        let live = TunnelObservation(phase: .connected, connectedSince: first)
        let pending = TunnelObservation(phase: .connecting)
        let unknown = TunnelObservation(phase: .connected)
        try live.validateDisconnect(live)
        try pending.validateDisconnect(pending)
        for (expected, current) in [(live, TunnelObservation(phase: .connected, connectedSince: first.addingTimeInterval(1))),
                                    (pending, live), (live, pending), (unknown, unknown)] {
            XCTAssertThrowsError(try expected.validateDisconnect(current)) { error in
                XCTAssertEqual(error as? TunnelControl.Failure, .sessionChanged)
            }
        }
    }

    func testWidgetUsesFinalPhaseAndRejectsReplacedConnection() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let sample = TunnelReadout(mode: "global", sampled_unix_ms: 1_799_999_999_000, up_bps: 7, down_bps: 8)
        let before = TunnelObservation(phase: .connected, connectedSince: now.addingTimeInterval(-60))
        for phase in TunnelPhase.allCases where phase != .connected {
            let after = TunnelObservation(phase: phase)
            let entry = TunnelEntry(date: now, before: before, after: after, sample: sample)
            XCTAssertEqual(entry.phase, phase)
            XCTAssertNil(entry.readout)
            XCTAssertEqual(entry.observation?.widgetAction, phase == .disconnected ? .connect : nil)
        }
        let replaced = TunnelObservation(phase: .connected, connectedSince: now.addingTimeInterval(-2))
        let changed = TunnelEntry(date: now, before: before, after: replaced, sample: sample)
        XCTAssertNil(changed.readout)
        XCTAssertEqual(changed.observation?.disconnectID, replaced.disconnectID)
        for start: Date? in [nil, now] {
            let current = TunnelObservation(phase: .connected, connectedSince: start)
            XCTAssertNil(TunnelEntry(date: now, before: current, after: current, sample: sample).readout)
        }
    }

    func testWidgetTimelineRetiresRealZeroRatesWithoutInventingDisconnect() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let live = TunnelObservation(phase: .connected, connectedSince: now.addingTimeInterval(-60))
        let zero = TunnelReadout(mode: "rule", sampled_unix_ms: 1_800_000_000_000, up_bps: 0, down_bps: 0)
        let entries = TunnelEntry(date: now, before: live, after: live, sample: zero).timeline.entries
        XCTAssertEqual(entries.first?.readout, zero)
        let expired = try XCTUnwrap(entries.last)
        XCTAssertEqual(expired.date, now.addingTimeInterval(300))
        XCTAssertEqual(expired.phase, .connected)
        XCTAssertNil(expired.readout)
        let missing = TunnelEntry(date: now, before: live, after: live, sample: nil)
        XCTAssertEqual(missing.phase, .connected)
        XCTAssertNil(missing.readout)
        let id = try XCTUnwrap(live.disconnectID)
        for entry in [expired, missing] {
            XCTAssertEqual(entry.observation?.widgetAction, .disconnect(id))
        }
    }

    func testControlGuidanceNeverClaimsAuthorizationOrASessionItCannotVerify() {
        XCTAssertEqual(TunnelObservation(phase: .notConfigured).controlStatus, "未授权，打开 App")
        XCTAssertEqual(TunnelObservation(phase: .disabled).controlStatus, "未启用，打开 App")
        XCTAssertEqual(TunnelObservation(phase: .invalid).controlStatus, "配置无效，打开 App")
        XCTAssertEqual(TunnelObservation(phase: .unavailable).controlStatus, "状态不可用")
        XCTAssertEqual(TunnelObservation(phase: .disconnected).controlStatus, "未连接")
        for phase in [TunnelPhase.connecting, .connected, .reasserting] {
            XCTAssertEqual(TunnelObservation(phase: phase).controlStatus, "请在应用中确认")
            XCTAssertEqual(TunnelObservation(phase: phase, connectedSince: Date(timeIntervalSince1970: 20)).controlStatus, phase.title)
        }
    }

    func testRenderedDisconnectCannotStopAReplacementOrAnUnidentifiedSession() throws {
        let time = Date(timeIntervalSinceReferenceDate: 800_000_000.125)
        for phase in [TunnelPhase.connected, .connecting, .reasserting] {
            let original = TunnelObservation(phase: phase, connectedSince: time)
            let replacement = TunnelObservation(phase: phase, connectedSince: time.addingTimeInterval(0.0001))
            let unknown = TunnelObservation(phase: phase)
            XCTAssertNil(unknown.widgetAction)
            guard case .disconnect(let id) = original.widgetAction else { return XCTFail("Missing action for \(phase)") }
            let intent = WidgetDisconnectIntent(displayedID: id)
            try original.validateDisconnect(original, displayedID: intent.displayedID)
            XCTAssertThrowsError(try replacement.validateDisconnect(replacement, displayedID: intent.displayedID))
            XCTAssertThrowsError(try unknown.validateDisconnect(unknown, displayedID: ""))
            if #available(iOS 18.0, *) {
                let control = SetConnectionIntent(observation: original)
                try original.validateDisconnect(original, displayedID: control.displayedID)
                XCTAssertThrowsError(try replacement.validateDisconnect(replacement, displayedID: control.displayedID))
            }
        }
        let live = TunnelObservation(phase: .connected, connectedSince: time)
        let pending = TunnelObservation(phase: .reasserting, connectedSince: time)
        let pendingID = try XCTUnwrap(pending.disconnectID)
        let liveID = try XCTUnwrap(live.disconnectID)
        XCTAssertThrowsError(try live.validateDisconnect(live, displayedID: pendingID))
        let offline = TunnelObservation(phase: .disconnected)
        try offline.validateDisconnect(offline)
        XCTAssertThrowsError(try offline.validateDisconnect(live))
        XCTAssertThrowsError(try offline.validateDisconnect(offline, displayedID: liveID))
    }

    func testWidgetActionKeepsItsDirectionAndRejectsUnconfirmedReadback() {
        let start = TunnelAction.connect
        let stop = TunnelAction.disconnect
        // A shortcut may have completed the action since the widget was rendered.
        XCTAssertTrue(start.matches(.connected))
        XCTAssertTrue(stop.matches(.disconnected))
        XCTAssertFalse(start.matches(.disconnected))
        XCTAssertFalse(stop.matches(.connected))
        XCTAssertTrue(start.matches(.connecting))
        XCTAssertFalse(start.matches(.disconnecting))
        XCTAssertTrue(stop.matches(.disconnecting))
        for phase in [TunnelPhase.connecting, .reasserting] {
            XCTAssertFalse(stop.matches(phase))
        }
        XCTAssertNil(TunnelObservation(phase: .disconnecting).widgetAction)
        for phase in [TunnelPhase.notConfigured, .disabled, .unavailable, .invalid] {
            XCTAssertNil(TunnelObservation(phase: phase).widgetAction)
            XCTAssertFalse(start.matches(phase))
            XCTAssertFalse(stop.matches(phase))
        }
    }

    func testExplicitOnDemandAndRemovalOfDormantRules() {
        let manager = NETunnelProviderManager()
        manager.isEnabled = true
        XCTAssertTrue(TunnelOnDemand.isClear(manager))
        TunnelOnDemand.apply(true, to: manager)
        TunnelOnDemand.apply(true, to: manager)
        XCTAssertTrue(TunnelOnDemand.isEnabled(manager))
        XCTAssertEqual(manager.onDemandRules?.count, 1)
        XCTAssertEqual(manager.onDemandRules?.first?.interfaceTypeMatch, .any)
        manager.isOnDemandEnabled = false
        XCTAssertFalse(TunnelOnDemand.isEnabled(manager))
        XCTAssertFalse(TunnelOnDemand.isClear(manager))
        TunnelOnDemand.apply(false, to: manager)
        XCTAssertTrue(TunnelOnDemand.isClear(manager))
        XCTAssertTrue(manager.isEnabled)
    }

    func testPathReportsOnlyUnambiguousInterfaceKind() {
        func context(_ interfaces: NWInterface.InterfaceType...) -> String? {
            NetworkPathContext.json(satisfied: true, uses: interfaces.contains)
        }
        XCTAssertEqual(context(.wifi), #"{"kind":"wifi"}"#)
        XCTAssertEqual(context(.wiredEthernet), #"{"kind":"wired"}"#)
        XCTAssertEqual(context(.cellular), #"{"kind":"cellular"}"#)
        XCTAssertNil(context())
        XCTAssertNil(context(.wifi, .cellular))
        XCTAssertNil(context(.wifi, .other))
        XCTAssertNil(context(.loopback))
    }

    func testPathEventsAfterStopRestartAndLoss() {
        let old = UUID(), current = UUID()
        var writes: [String?] = []
        let wifi = NetworkPathContext.json(satisfied: true) { $0 == .wifi }
        NetworkPathContext.publish(wifi, token: old, active: nil) { writes.append($0) }
        NetworkPathContext.publish(wifi, token: old, active: current) { writes.append($0) }
        XCTAssertTrue(writes.isEmpty)
        NetworkPathContext.publish(wifi, token: current, active: current) { writes.append($0) }
        let lost = NetworkPathContext.json(satisfied: false) { $0 == .wifi }
        NetworkPathContext.publish(lost, token: current, active: current) { writes.append($0) }
        XCTAssertEqual(writes, [wifi, nil])
    }

    @MainActor
    func testManagedClashCreateReopenEditAndConflict() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let external = root.appendingPathComponent("input.yaml")
        let original = "mode: rule\nrules:\n  - MATCH,DIRECT\n"
        let edited = original.replacingOccurrences(of: "mode: rule", with: "mode: direct")
        try Data(original.utf8).write(to: external)
        let copy = ManagedClashCopy(root: root)
        let store = ClashNextStore(managedRoot: root)
        await store.refreshTunnelPreferences()
        await store.importProfileFile(at: external)
        XCTAssertTrue(store.canSaveManaged)
        let stale = store.sessionRevision
        await store.confirmManagedSave(session: stale)
        XCTAssertEqual(try copy.read(), Data(original.utf8))
        XCTAssertFalse(store.updatingManaged)

        let reopened = ClashNextStore(managedRoot: root)
        await reopened.refreshTunnelPreferences()
        await reopened.openManagedCopy()
        XCTAssertTrue(reopened.updatingManaged)
        XCTAssertFalse(reopened.canSaveManaged)
        XCTAssertEqual(reopened.currentProfile?.bytes, Data(original.utf8))
        await store.openManagedCopy()
        XCTAssertTrue(store.pendingManagedOpen)
        store.discardPendingReplacement()
        XCTAssertFalse(store.updatingManaged)
        await store.openManagedCopy()
        await store.confirmPendingReplacement()
        for editor in [store, reopened] {
            await editor.beginSourceEdit()
            editor.updateSourceDraft(edited)
            await editor.previewSourceEdit()
            XCTAssertTrue(editor.pendingSourceEdit)
            await editor.confirmPendingReplacement()
            XCTAssertTrue(editor.canSaveManaged)
            XCTAssertTrue(editor.updatingManaged)
        }
        await store.confirmManagedSave(session: stale)
        XCTAssertEqual(try copy.read(), Data(original.utf8))
        await store.confirmManagedSave(session: store.sessionRevision)
        XCTAssertFalse(store.canSaveManaged)
        XCTAssertEqual(try copy.read(), Data(edited.utf8))
        XCTAssertEqual(try Data(contentsOf: external), Data(original.utf8))
        await reopened.confirmManagedSave(session: reopened.sessionRevision)
        XCTAssertTrue(reopened.errorBanner?.contains("版本") == true)
        XCTAssertEqual(reopened.currentProfile?.bytes, Data(edited.utf8))
        XCTAssertTrue(reopened.canSaveManaged)

        await store.importProfileFile(at: external)
        XCTAssertNotNil(store.pendingReplacementProfile)
        XCTAssertFalse(store.profileReadyToStart)
        XCTAssertFalse(store.canToggleConnection)
        await store.startLocalRuntime()
        XCTAssertFalse(store.isLocalRuntimeRunning)
        XCTAssertEqual(store.currentProfile?.bytes, Data(edited.utf8))
        store.discardPendingReplacement()
        XCTAssertTrue(store.profileReadyToStart)
        XCTAssertEqual(store.currentProfile?.bytes, Data(edited.utf8))
        await store.importProfileFile(at: external)
        await store.confirmPendingReplacement()
        XCTAssertTrue(store.profileReadyToStart)
        XCTAssertFalse(store.isLocalRuntimeRunning)
        XCTAssertFalse(store.updatingManaged)
        await store.confirmManagedSave(session: store.sessionRevision)
        XCTAssertTrue(store.errorBanner?.contains("版本") == true)
        XCTAssertEqual(store.currentProfile?.bytes, Data(original.utf8))
        XCTAssertEqual(try copy.read(), Data(edited.utf8))
        XCTAssertFalse(store.isLocalRuntimeRunning)
        XCTAssertFalse(store.isSystemTunnelConnected)
    }

    @MainActor
    func testSourceEditorReopensReplacedManagedCopyAndRejectsStaleSave() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let external = root.appendingPathComponent("input.yaml")
        let original = "mode: rule\nrules:\n  - MATCH,DIRECT\n"
        let replaced = original.replacingOccurrences(of: "mode: rule", with: "mode: global")
        let edited = original.replacingOccurrences(of: "mode: rule", with: "mode: direct")
        try Data(original.utf8).write(to: external)
        let copy = ManagedClashCopy(root: root)
        let creator = ClashNextStore(managedRoot: root)
        await creator.refreshTunnelPreferences()
        await creator.importProfileFile(at: external)
        await creator.confirmManagedSave(session: creator.sessionRevision)
        XCTAssertEqual(try copy.read(), Data(original.utf8))

        func replaceOutside(_ text: String) async throws {
            let other = ClashNextStore(managedRoot: root)
            await other.refreshTunnelPreferences()
            await other.openManagedCopy()
            await other.beginSourceEdit()
            other.updateSourceDraft(text)
            await other.previewSourceEdit()
            await other.confirmPendingReplacement()
            await other.confirmManagedSave(session: other.sessionRevision)
            XCTAssertEqual(try copy.read(), Data(text.utf8))
        }

        // Replaced before the editor opens: no draft starts from the stale session text.
        let store = ClashNextStore(managedRoot: root)
        await store.refreshTunnelPreferences()
        await store.openManagedCopy()
        try await replaceOutside(replaced)
        await store.beginSourceEdit()
        XCTAssertNil(store.sourceDraft)
        XCTAssertTrue(store.pendingManagedOpen)
        XCTAssertEqual(store.statusBanner, "托管副本已在别处更改。请先确认最新版本，再编辑。")
        await store.confirmPendingReplacement()
        await store.beginSourceEdit()
        XCTAssertTrue(store.sourceDraft == replaced)

        // Replaced while the draft is open: the save is refused and nothing is overwritten.
        store.updateSourceDraft(edited)
        try await replaceOutside(original)
        await store.previewSourceEdit()
        await store.confirmPendingReplacement()
        XCTAssertTrue(store.canSaveManaged)
        await store.confirmManagedSave(session: store.sessionRevision)
        XCTAssertEqual(store.errorBanner, "托管副本已存在或版本已变化，未保存。已保留会话，请重新打开并比较。")
        XCTAssertEqual(try copy.read(), Data(original.utf8))
        XCTAssertEqual(store.currentProfile?.bytes, Data(edited.utf8))
        XCTAssertTrue(store.canSaveManaged)
    }

    @MainActor
    func testSampleEditsCannotCreateManagedCopy() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store = ClashNextStore(managedRoot: root)
        await store.refreshTunnelPreferences()
        await store.loadSampleProfile()
        XCTAssertFalse(store.canSaveManaged)
        await store.confirmManagedSave(session: store.sessionRevision)
        await store.beginSourceEdit()
        store.updateSourceDraft("mode: rule\nrules:\n  - MATCH,DIRECT\n")
        await store.previewSourceEdit()
        XCTAssertTrue(store.pendingSourceEdit)
        await store.confirmPendingReplacement()
        XCTAssertFalse(store.canSaveManaged)
        await store.confirmManagedSave(session: store.sessionRevision)
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
    }

    func testSettingChangeRowsAcceptLegacyDiffAndFilterUnexpectedValues() throws {
        var payload: [String: Any] = ["schema_version": 2, "origin": "offline_profile", "status": "ok",
            "mode_changed": false, "evaluated_targets": 0, "target_changes": [String]()]
        func rows() throws -> [String] {
            let data = try JSONSerialization.data(withJSONObject: payload)
            return try JSONDecoder().decode(ProfileDiffV2.self, from: data).settingChangeRows
        }
        XCTAssertTrue(try rows().isEmpty)
        payload["setting_changes"] = ["dns.ipv6": ["false", "true"], "dns.enable": ["true", "false"],
                                      "dns.enhanced-mode": ["fake-ip", "redir-host"]]
        XCTAssertEqual(try rows(), ["dns.enable  true → false", "dns.ipv6  false → true",
                                    "dns.enhanced-mode  fake-ip → redir-host"])
        payload["setting_changes"] = ["mixed-port": ["7890", "8080"], "allow-lan": ["false", "true"],
            "ipv6": ["true", "false"], "log-level": ["info", "warning"], "secret": ["a", "b"]]
        XCTAssertEqual(try rows(), ["mixed-port  7890 → 8080", "allow-lan  false → true",
                                    "ipv6  true → false", "log-level  info → warning"])
        payload["setting_changes"] = ["mixed-port": ["1", "65536"], "allow-lan": ["false"],
            "ipv6": ["true", "true"], "log-level": ["info", "unexpected"]]
        XCTAssertTrue(try rows().isEmpty)
    }

    func testFieldPagesUseSourceOrdinalsWithoutValues() throws {
        let draft = "secret: private\ndns:\n  ipv6: false\nrules:\n"
            + String(repeating: "  - DOMAIN,private.example,DIRECT\n", count: 33)
        let first = try XCTUnwrap(ProfileInspector.clashFields(draft, offset: 0))
        XCTAssertEqual(first.fields.count, 32)
        XCTAssertEqual(first.total, 34)
        XCTAssertEqual(first.next, 32)
        XCTAssertEqual(first.fields.first?.title, "DNS 解析 IPv6")
        let next = try XCTUnwrap(first.next)
        let last = try XCTUnwrap(ProfileInspector.clashFields(draft, offset: next))
        XCTAssertNil(last.next)
        XCTAssertEqual(last.fields.map(\.path), ["rule.31", "rule.32"])
        XCTAssertEqual(last.fields.compactMap(\.title), ["规则 32", "规则 33"])
        for field in first.fields + last.fields {
            XCTAssertFalse((field.path + field.kind + (field.title ?? "")).contains("private"))
        }
        XCTAssertNil(ProfileInspector.clashFields(draft, offset: -1))
        XCTAssertNil(ProfileInspector.clashFields(draft, offset: 35))
        XCTAssertNil(ProfileInspector.clashFields("rules: [", offset: 0))
        XCTAssertNil(ProfileInspector.DraftField(path: "node.0.password", kind: "server").title)
        XCTAssertNil(ProfileInspector.DraftField(path: "node.0.port", kind: "server").title)
        XCTAssertEqual(ProfileInspector.DraftField(path: "group.2.member.10", kind: "member").title, "策略组 3 · 成员 11")
    }

    func testPrivateModuleLibraryRequiresReviewAndIsolatesSources() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let copy = ManagedClashCopy(root: root)
        let profile = Data("secret: private-sentinel\nrules: ['DOMAIN,one.test,DIRECT', 'MATCH,DIRECT']\n".utf8)
        func library(_ identity: String) -> LocalModules {
            LocalModules(copy: copy, sourceID: PolicySelections.sourceID(identity), base: profile,
                         session: UUID(), managedRevision: nil)
        }
        let collection = library("one")
        func save(_ action: LocalModules.Action) throws {
            let preview = try collection.preview(action, listed: collection.list())
            XCTAssertNil(try collection.confirm(preview))
        }
        let text = """
        #!arguments=policy:DIRECT
        [Rule]
        DOMAIN,one.test,{{{policy}}}
        [Script]
        x = type=http-response,pattern=^https://one.test,script-path=x.js
        [MITM]
        hostname = %APPEND% *.example
        """
        let empty = try collection.list()
        let add = try collection.preview(.add(text, "policy=REJECT"), listed: empty)
        XCTAssertTrue(try collection.list().entries.isEmpty)
        XCTAssertEqual(add.report.entries.first?.arguments, 1)
        XCTAssertEqual(add.report.entries.first?.deferred["Script"], 1)
        XCTAssertEqual(add.report.entries.first?.mitm_hostnames, 1)
        XCTAssertFalse(try XCTUnwrap(add.report.entries.first).enabled)
        XCTAssertNil(try collection.confirm(add))
        XCTAssertThrowsError(try collection.confirm(add))
        XCTAssertThrowsError(try collection.preview(.remove(0), listed: empty))
        XCTAssertTrue(try library("two").list().entries.isEmpty)
        XCTAssertEqual(try library("one").list().entries, add.report.entries)
        XCTAssertThrowsError(try copy.moduleDirectory(sourceID: "../outside"))
        let listed = try collection.list()
        XCTAssertThrowsError(try collection.preview(.update(0, text, "policy=REJECT\npolicy=DIRECT"), listed: listed))
        XCTAssertThrowsError(try collection.preview(.update(0, text, "missing=x"), listed: listed))
        let stale = try collection.preview(.remove(0), listed: listed)
        try save(.enable(0, true))
        XCTAssertThrowsError(try collection.confirm(stale))
        XCTAssertEqual(try collection.list().entries.first?.duplicate_rule_selectors, 1)
        let candidate = try collection.preview(.render, listed: collection.list())
        let rendered = try XCTUnwrap(try collection.confirm(candidate))
        XCTAssertTrue(String(decoding: rendered, as: UTF8.self).contains("DOMAIN,one.test,REJECT"))
        XCTAssertFalse(String(decoding: rendered, as: UTF8.self).contains("x.js"))
        try save(.update(0, text, "policy=REJECT-DROP"))
        XCTAssertEqual(try collection.list().entries.first?.enabled, true)
        XCTAssertThrowsError(try collection.confirm(candidate))
        try save(.add("[Rule]\nDOMAIN,two.test,DIRECT", ""))
        let before = try collection.list().entries.map(\.digest)
        try save(.move(1, 0))
        XCTAssertEqual(try collection.list().entries.map(\.digest), Array(before.reversed()))
        try save(.remove(1))
        XCTAssertEqual(try collection.list().entries.map(\.digest), [before[1]])
        try save(.rollback)
        XCTAssertEqual(try collection.list().entries.map(\.digest), Array(before.reversed()))
        try save(.enable(1, false))
        let disabled = try collection.preview(.render, listed: collection.list())
        XCTAssertTrue(try collection.confirm(disabled) == profile)
    }

    func testRemoteModuleRejectionPreservesEnabledLibraryAndRollback() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let library = LocalModules(copy: ManagedClashCopy(root: root), sourceID: PolicySelections.sourceID("remote"),
                                   base: Data("rules: ['MATCH,DIRECT']\n".utf8), session: UUID(), managedRevision: nil)
        let add = try library.preview(.add("[Rule]\nDOMAIN,office.test,REJECT", ""), listed: library.list())
        XCTAssertNil(try library.confirm(add))
        let enable = try library.preview(.enable(0, true), listed: library.list())
        XCTAssertNil(try library.confirm(enable))
        let before = try library.list()
        XCTAssertTrue(try XCTUnwrap(before.entries.first).enabled)
        XCTAssertNil(before.entries.first?.remoteSummary)
        for index: Int? in [nil, 0] {
            let action = LocalModules.Action.remote(replacing: index, url: "http://example.invalid/private-path",
                                                    arguments: "policy=private-value")
            XCTAssertThrowsError(try library.preview(action, listed: before)) { error in
                XCTAssertEqual(error as? LocalModules.Failure, .invalid)
            }
            let unchanged = try library.list()
            XCTAssertEqual(unchanged.revision, before.revision)
            XCTAssertEqual(unchanged.entries, before.entries)
        }
        let rollback = try library.preview(.rollback, listed: before)
        XCTAssertNil(try library.confirm(rollback))
        XCTAssertEqual(try library.list().entries, add.report.entries)
    }

    func testRemoteModuleRequestReplacesArgumentsAndLimitsURLBytes() throws {
        let prefix = "https://example.invalid/"
        let address = prefix + String(repeating: "x", count: 8192 - prefix.utf8.count)
        let update = LocalModules.Action.remote(replacing: 0, url: address, arguments: "policy=DIRECT\nkey=a=b")
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: update.encoded()) as? [String: Any])
        XCTAssertEqual(fields["op"] as? String, "remote_update")
        XCTAssertEqual(fields["index"] as? Int, 0)
        XCTAssertTrue(fields["url"] as? String == address)
        XCTAssertNil(fields["source"])
        XCTAssertEqual(fields["arguments"] as? [[String]], [["policy", "DIRECT"], ["key", "a=b"]])
        XCTAssertFalse(update.title.contains("example.invalid"))
        XCTAssertFalse(update.title.contains("DIRECT"))
        let add = LocalModules.Action.remote(replacing: nil, url: prefix, arguments: "")
        let imported = try XCTUnwrap(JSONSerialization.jsonObject(with: add.encoded()) as? [String: Any])
        XCTAssertEqual(imported["op"] as? String, "remote_add")
        XCTAssertNil(imported["index"])
        XCTAssertThrowsError(try LocalModules.Action.remote(replacing: nil, url: address + "x", arguments: "").encoded())
        XCTAssertThrowsError(try LocalModules.Action.remote(replacing: 0, url: prefix, arguments: "missing-value").encoded())
    }

    func testRemoteModuleReviewShowsDomainAndFullContentDigest() throws {
        let digest = String(repeating: "0123456789abcdef", count: 4)
        let json = """
        {"index":0,"digest":"\(digest)","remote_host":"modules.example","enabled":true,"arguments":2,
         "rules":4,"hosts":2,"host_overrides":1,"duplicate_rule_selectors":3,"mitm_hostnames":0,"deferred":{}}
        """
        let entry = try JSONDecoder().decode(LocalModules.Entry.self, from: Data(json.utf8))
        XCTAssertEqual(entry.remoteSummary, "来源域名：modules.example\nSHA-256：\(digest)")
        XCTAssertTrue(entry.enabled)
        XCTAssertEqual(entry.host_overrides, 1)
        XCTAssertEqual(entry.duplicate_rule_selectors, 3)
    }

    func testOfflineRewriteUsesPersistedEnabledModulesAndRedactsMatches() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let library = LocalModules(copy: ManagedClashCopy(root: root), sourceID: PolicySelections.sourceID("rewrite"),
                                   base: Data("rules: ['MATCH,DIRECT']\n".utf8), session: UUID(), managedRevision: nil)
        func save(_ action: LocalModules.Action) throws {
            let review = try library.preview(action, listed: library.list())
            XCTAssertNil(try library.confirm(review))
        }
        let module = """
        [Map Local]
        ^https://a.test/local data="private-body" status-code=201
        [URL Rewrite]
        ^https://a.test/go https://private-target.test/ 307
        ^https://a.test/block - reject-dict
        ^https://a.test/old https://private-target.test/new header
        ^http://a.test/old http://a.test/next header
        [Header Rewrite]
        http-request ^https://a.test/api header-del X-Private
        http-response ^https://a.test/api header-add X-Private private-value
        [Body Rewrite]
        http-response ^https://a.test/api before after
        """
        try save(.add(module, ""))
        let disabled = try library.list()
        let empty = try library.rewrite(listed: disabled, url: "https://a.test/local")
        XCTAssertEqual(empty.modules, 0)
        XCTAssertEqual(empty.counts.map_local, 0)
        XCTAssertEqual(empty.match?.action, .forward)
        try save(.enable(0, true))
        XCTAssertThrowsError(try library.rewrite(listed: disabled)) { error in
            XCTAssertEqual(error as? LocalModules.Failure, .conflict)
        }
        let listed = try library.list()
        let report = try library.rewrite(listed: listed)
        XCTAssertFalse(report.applied)
        XCTAssertNil(report.match)
        XCTAssertEqual(report.modules, 1)
        XCTAssertEqual([report.counts.map_local, report.counts.url, report.counts.header, report.counts.body], [1, 4, 2, 1])
        func match(_ address: String) throws -> LocalModules.RewriteReport.Match {
            let result = try library.rewrite(listed: listed, url: address + "?key=private-query")
            let hit = try XCTUnwrap(result.match)
            let summary = result.summary + hit.summary
            XCTAssertFalse(summary.contains("private"))
            XCTAssertFalse(summary.contains("a.test"))
            XCTAssertFalse(summary.contains("X-Private"))
            return hit
        }
        let local = try match("https://a.test/local")
        XCTAssertEqual(local.action, .mapLocal)
        XCTAssertEqual(local.index, 0)
        XCTAssertEqual(local.status, 201)
        XCTAssertNil(local.eligible)
        let redirect = try match("https://a.test/go")
        XCTAssertEqual(redirect.action, .redirect)
        XCTAssertEqual(redirect.status, 307)
        XCTAssertEqual(try match("https://a.test/block").action, .synthetic)
        XCTAssertEqual(try match("https://a.test/old").action, .ignoredRetarget)
        XCTAssertEqual(try match("http://a.test/old").action, .retarget)
        let forward = try match("https://a.test/api")
        XCTAssertEqual(forward.action, .forward)
        XCTAssertNil(forward.index)
        XCTAssertEqual(forward.eligible?.request_headers.count, 1)
        XCTAssertEqual(forward.eligible?.response_headers.count, 1)
        XCTAssertEqual(forward.eligible?.response_bodies.count, 1)
        XCTAssertEqual(forward.summary, "原址转发\n可匹配：请求头 1 / 响应头 1 / 响应正文 1")
        let prefix = "https://a.test/local?"
        let limit = prefix + String(repeating: "x", count: 8192 - prefix.utf8.count)
        XCTAssertEqual(try library.rewrite(listed: listed, url: limit).match?.status, 201)
        for invalid in ["", "file:///private", "https://private-key@a.test/", "https://a.test/\nhttps://b.test/",
                        String(limit.dropLast()) + "界"] {
            XCTAssertThrowsError(try library.rewrite(listed: listed, url: invalid)) { error in
                XCTAssertEqual(error as? LocalModules.Failure, .invalid)
            }
        }
        XCTAssertEqual(try library.list().revision, listed.revision)
        try save(.add("[Map Local]\n^https://a.test/local data=second status-code=202", ""))
        try save(.enable(1, true))
        XCTAssertEqual(try library.rewrite(listed: library.list(), url: "https://a.test/local").match?.status, 202)
        try save(.move(1, 0))
        XCTAssertEqual(try library.rewrite(listed: library.list(), url: "https://a.test/local").match?.status, 201)
        try save(.update(1, "[Map Local]\n^https://a.test/local file=private-file", ""))
        XCTAssertThrowsError(try library.rewrite(listed: library.list())) { error in
            XCTAssertEqual(error as? LocalModules.Failure, .invalid)
        }
    }

    private nonisolated static func mappedResponse(port: UInt16) async throws -> Bool {
        let client = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard client >= 0 else { throw POSIXError(.EIO) }
        defer { Darwin.close(client) }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        guard setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            throw POSIXError(.EIO)
        }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(client, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { throw POSIXError(.ECONNREFUSED) }
        let request = "GET http://probe.test/local HTTP/1.1\r\nHost: probe.test\r\nConnection: close\r\n\r\n"
        let sent = request.withCString { Darwin.send(client, $0, request.utf8.count, 0) }
        guard sent == request.utf8.count else { throw POSIXError(.EIO) }
        var buffer = [UInt8](repeating: 0, count: 4096)
        var used = 0
        while used < buffer.count {
            let received = buffer.withUnsafeMutableBytes { bytes in
                Darwin.recv(client, bytes.baseAddress!.advanced(by: used), bytes.count - used, 0)
            }
            guard received >= 0 else { throw POSIXError(.EIO) }
            if received == 0 { break }
            used += received
        }
        let reply = String(decoding: buffer.prefix(used), as: UTF8.self)
        return reply.hasPrefix("HTTP/1.1 201 ") && reply.hasSuffix("private-result")
    }

    @MainActor
    func testLocalRewriteRequiresReviewedListenerAndCountsActualMapHits() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let first = root.appendingPathComponent("first.yaml"), second = root.appendingPathComponent("second.yaml")
        let input = Data("# raw subscription\nrules: ['MATCH,REJECT']\n".utf8)
        try input.write(to: first)
        try input.write(to: second)
        let defaults = try XCTUnwrap(UserDefaults(suiteName: UUID().uuidString))
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"),
                                   defaults: defaults)
        await store.refreshTunnelPreferences()
        await store.importProfileFile(at: first)
        let library = try XCTUnwrap(store.localModules)
        func preview(_ action: LocalModules.Action) throws -> LocalModules.Review {
            try library.preview(action, listed: library.list())
        }
        let source = "[Map Local]\n^http://probe.test/local data=private-result status-code=201"
        try await store.confirmModules(preview(.add(source, "")))
        try await store.confirmModules(preview(.enable(0, true)))
        try await store.confirmModules(preview(.add("[Map Local]\n^http://probe.test/local data=disabled", "")))
        let listed = try library.list()
        XCTAssertEqual(try library.rewrite(listed: listed, url: "http://probe.test/local").match?.status, 201)
        XCTAssertNil(store.localRewriteSession)
        await store.startLocalRuntime()
        let session = try XCTUnwrap(store.localRewriteSession)
        XCTAssertNil(store.localModules)
        @MainActor func inspect(_ id: UUID) async throws -> LocalRewrite.Review {
            let review = try await store.localRewrite(.review, session: id)
            return try XCTUnwrap(review)
        }
        @MainActor func reject(_ action: LocalRewrite.Action, _ id: UUID) async throws {
            do {
                try await store.localRewrite(action, session: id)
                XCTFail("Stale authorization was accepted")
            } catch LocalModules.Failure.conflict {}
        }
        let initial = try await inspect(session)
        XCTAssertEqual(initial.report.counts.map_local, 1)
        XCTAssertEqual(store.localRewriteStatus?.enabled, false)
        XCTAssertEqual(store.localRewriteStatus?.hits.map_local, 0)
        try await store.localRewrite(.activate(initial), session: session)
        let active = try XCTUnwrap(store.localRewriteStatus)
        XCTAssertTrue(active.enabled)
        XCTAssertEqual(active.counts.map_local, 1)
        XCTAssertEqual(active.hits.map_local, 0)
        try await reject(.activate(initial), session)
        let reload = try await inspect(session)
        // A separate writer changes the persisted module after review. The listener retains its snapshot.
        XCTAssertNil(try library.confirm(preview(.update(0, "[Map Local]\n^http://probe.test/local file=private-file", ""))))
        try await reject(.activate(reload), session)
        do {
            try await store.localRewrite(.review, session: session)
            XCTFail("File-backed mapping should not be eligible")
        } catch LocalModules.Failure.invalid {}
        let port = store.localProxyPort
        let mapped = try await Self.mappedResponse(port: port)
        XCTAssertTrue(mapped)
        let deadline = ContinuousClock.now + .seconds(2)
        repeat {
            try await store.localRewrite(.status, session: session)
            if store.localRewriteStatus?.hits.map_local == 1 { break }
            try await Task.sleep(for: .milliseconds(10))
        } while ContinuousClock.now < deadline
        let observed = try XCTUnwrap(store.localRewriteStatus)
        XCTAssertEqual(observed.generation, active.generation)
        XCTAssertEqual(observed.hits.map_local, 1)
        let visible = observed.hits.summary + observed.counts.summary + initial.report.summary + store.redactedDiagnosticsString()
        XCTAssertFalse(visible.contains("private-result"))
        XCTAssertFalse(visible.contains("probe.test"))
        try await store.localRewrite(.revoke(observed.generation), session: session)
        XCTAssertEqual(store.localRewriteStatus?.enabled, false)
        XCTAssertEqual(store.localRewriteStatus?.hits.map_local, 0)
        XCTAssertTrue(store.isLocalRuntimeRunning)
        XCTAssertNil(try library.confirm(preview(.update(0, source, ""))))
        let fresh = try await inspect(session)
        try await store.localRewrite(.activate(fresh), session: session)
        try await reject(.revoke(observed.generation), session)
        await store.stopLocalRuntime()
        XCTAssertNil(store.localRewriteStatus)
        XCTAssertNil(store.localRewriteSession)
        await store.startLocalRuntime()
        let restarted = try XCTUnwrap(store.localRewriteSession)
        try await reject(.activate(initial), restarted)
        let next = try await inspect(restarted)
        XCTAssertEqual(store.localRewriteStatus?.enabled, false)
        try await store.localRewrite(.activate(next), session: restarted)
        await store.importProfileFile(at: second)
        await store.confirmPendingReplacement()
        let changed = try XCTUnwrap(store.localRewriteSession)
        XCTAssertNotEqual(changed, restarted)
        let empty = try await inspect(changed)
        XCTAssertTrue(empty.report.counts.isEmpty)
        XCTAssertEqual(store.localRewriteStatus?.enabled, false)
        try await reject(.activate(next), changed)
        await store.stopLocalRuntime()
    }

    @MainActor
    func testModuleRenderMustPassComparisonAndRecheckBeforeReplacingSession() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("base.yaml")
        let original = Data("# retained\nsecret: private-sentinel\nrules:\n  - MATCH,DIRECT\n".utf8)
        try original.write(to: source)
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"))
        await store.refreshTunnelPreferences()
        await store.importProfileFile(at: source)
        await store.confirmPendingReplacement()
        let library = try XCTUnwrap(store.localModules)
        func preview(_ action: LocalModules.Action) throws -> LocalModules.Review {
            try library.preview(action, listed: library.list())
        }
        let add = try preview(.add("[Rule]\nDOMAIN,test.example,REJECT", ""))
        try await store.confirmModules(add)
        try await store.confirmModules(preview(.enable(0, true)))
        try await store.confirmModules(preview(.render))
        XCTAssertTrue(store.pendingSourceEdit)
        XCTAssertTrue(store.currentProfile?.bytes == original)
        XCTAssertTrue(store.pendingReplacementProfile?.report.counts?.rules == 2)
        XCTAssertFalse(store.canStartSystemTunnel)
        XCTAssertFalse(store.redactedDiagnosticsString().contains("private-sentinel"))
        let external = try preview(.enable(0, false))
        XCTAssertNil(try library.confirm(external))
        await store.confirmPendingReplacement()
        XCTAssertNil(store.pendingReplacementProfile)
        XCTAssertTrue(store.currentProfile?.bytes == original)
        XCTAssertNotNil(store.errorBanner)
        try await store.confirmModules(preview(.enable(0, true)))
        let render = try preview(.render)
        try await store.confirmModules(render)
        let candidate = try XCTUnwrap(store.pendingReplacementProfile)
        await store.confirmPendingReplacement()
        XCTAssertTrue(store.currentProfile == candidate)
        let reopened = try XCTUnwrap(store.localModules)
        XCTAssertTrue(reopened.base == original)
        XCTAssertThrowsError(try reopened.confirm(render))
        let repeated = try reopened.preview(.render, listed: reopened.list())
        XCTAssertTrue(try reopened.confirm(repeated) == candidate.bytes)
        XCTAssertTrue(try Data(contentsOf: source) == original)
        XCTAssertFalse(store.isLocalRuntimeRunning)
        XCTAssertFalse(store.onDemandEnabled)
        XCTAssertTrue(store.canSaveManaged)
    }

    func testRulePagesAndCrossPageMovesRetainExactDraftBytes() throws {
        let prefix = "# 示例 e\u{301}\r\nsecret: private-sentinel\r\nrules: # 保留\r\n"
        let rows = (0..<33).map { "  - 'DOMAIN,r\($0).test,DIRECT' # 第 \($0) 行" }
        let source = prefix + rows.joined(separator: "\r\n")
        let first = try XCTUnwrap(ProfileInspector.clashRules(source, offset: 0))
        XCTAssertEqual(first.total, 33)
        XCTAssertEqual(first.rules.first, "DOMAIN,r0.test,DIRECT")
        XCTAssertEqual(first.rules.last, "DOMAIN,r31.test,DIRECT")
        let last = try XCTUnwrap(ProfileInspector.clashRules(source, offset: try XCTUnwrap(first.next)))
        XCTAssertEqual(last.rules, ["DOMAIN,r32.test,DIRECT"])
        XCTAssertNil(last.next)
        let moved = try XCTUnwrap(ProfileInspector.patchClashDraft(source, key: "rule.move.32", value: "0"))
        let expected = prefix + ([rows[32]] + rows.dropLast()).joined(separator: "\r\n")
        XCTAssertTrue(moved.utf8.elementsEqual(expected.utf8))
        let restored = try XCTUnwrap(ProfileInspector.patchClashDraft(moved, key: "rule.move.0", value: "32"))
        XCTAssertTrue(restored.utf8.elementsEqual(source.utf8))
        XCTAssertNil(ProfileInspector.clashRules(source, offset: 34))
        XCTAssertNil(ProfileInspector.clashRules("rules: ['MATCH,DIRECT']", offset: 0))
        XCTAssertNil(ProfileInspector.patchClashDraft(source, key: "rule.move.32", value: "33"))
        XCTAssertNil(ProfileInspector.patchClashDraft(source, key: "rule.insert.1", value: "MATCH,missing"))
        XCTAssertNil(ProfileInspector.patchClashDraft(source, key: "rule.insert.0", value: "MATCH,DIRECT\nsecret: test"))
    }

    func testRuleSplicesRefuseMidScalarCopiesAndEscapingTheCut() throws {
        let bytes = Array("界rule".utf8)
        for json in [#"{"start":0,"end":3,"parts":[{"start":0,"end":1},{"start":1,"end":3},"x"]}"#,
                     #"{"start":3,"end":7,"parts":[{"start":0,"end":3}]}"#,
                     #"{"start":3,"end":9,"parts":[]}"#,
                     #"{"start":7,"end":3,"parts":[]}"#] {
            let patch = try JSONDecoder().decode(ProfileInspector.RuleSplice.self, from: Data(json.utf8))
            XCTAssertNil(patch.applying(to: bytes))
        }
    }

    @MainActor
    func testEmptyRuleListInsertDeleteUndoAndReviewRequireExactRevision() async throws {
        let store = ClashNextStore()
        await store.refreshTunnelPreferences()
        await store.loadSampleProfile()
        let original = try XCTUnwrap(store.currentProfile)
        await store.beginSourceEdit()
        let empty = "# 配置\r\nrules: [] # keep\r\nmode: rule\r\n"
        store.updateSourceDraft(empty)
        XCTAssertEqual(ProfileInspector.clashRules(empty, offset: 0)?.total, 0)
        await store.patchSourceDraft(key: "rule.insert.0", value: "MATCH,DIRECT", revision: store.draftRevision)
        let inserted = "# 配置\r\nrules: # keep\r\n  - 'MATCH,DIRECT'\r\nmode: rule\r\n"
        XCTAssertEqual(store.sourceDraft, inserted)
        let stale = store.draftRevision
        await store.patchSourceDraft(key: "rule.delete.0", value: "delete", revision: stale)
        XCTAssertEqual(store.sourceDraft, empty)
        store.undoLastField()
        XCTAssertEqual(store.sourceDraft, inserted)
        await store.patchSourceDraft(key: "rule.delete.0", value: "delete", revision: stale)
        XCTAssertEqual(store.sourceDraft, inserted)
        await store.patchSourceDraft(key: "rule.0", value: "MATCH,REJECT", revision: store.draftRevision)
        await store.patchSourceDraft(key: "rule.insert.0", value: "DOMAIN,a.test,DIRECT", revision: store.draftRevision)
        let final = try XCTUnwrap(store.sourceDraft)
        XCTAssertEqual(ProfileInspector.clashRules(final, offset: 0)?.rules, ["DOMAIN,a.test,DIRECT", "MATCH,REJECT"])
        await store.previewSourceEdit()
        XCTAssertEqual(store.pendingReplacementProfile?.bytes, Data(final.utf8))
        XCTAssertTrue(store.currentProfile == original)
        store.discardPendingReplacement()
        XCTAssertTrue(store.currentProfile == original)
    }

    func testNestedPatchesRoundTripExactBytes() throws {
        let source = "# 手工 e\u{301}\r\n" + SampleProfiles.primaryClashYAML
        for (path, before, after) in [
            ("dns.enable", "true", "false"), ("dns.enhanced-mode", "fake-ip", "redir-host"),
            ("node.0.server", "tokyo.sample.example", "edge.sample.example"),
            ("node.1.port", "8443", "8444"), ("group.0.member.0", "自动选择", "REJECT"),
            ("rule.0", "DOMAIN-SUFFIX,ads.sample.example,REJECT", "DOMAIN-SUFFIX,ads.sample.example,DIRECT")
        ] {
            let changed = try XCTUnwrap(ProfileInspector.patchClashDraft(source, key: path, value: after), path)
            let restored = try XCTUnwrap(ProfileInspector.patchClashDraft(changed, key: path, value: before), path)
            XCTAssertTrue(restored.utf8.elementsEqual(source.utf8), path)
        }
        XCTAssertNil(ProfileInspector.patchClashDraft(source, key: "node.0.port", value: "65536"))
        XCTAssertNil(ProfileInspector.patchClashDraft(source, key: "rule.0", value: "MATCH,DIRECT\nsecret: x"))
        let longRule = "DOMAIN-KEYWORD," + String(repeating: "a", count: 300) + ",DIRECT"
        let draft = "rules:\n  - MATCH,DIRECT # keep\r\n"
        XCTAssertEqual(ProfileInspector.patchClashDraft(draft, key: "rule.0", value: longRule),
                       "rules:\n  - \(longRule) # keep\r\n")
    }

    func testInvalidScalarResponsesAreRejected() {
        typealias Patch = ProfileInspector.ScalarPatch
        let bytes = Array("界rule".utf8)
        let limit = String(repeating: "界", count: 341) + "x"
        XCTAssertNotNil(Patch(start: 3, end: 7, replacement: limit).applying(to: bytes, requested: limit))
        XCTAssertNil(Patch(start: 3, end: 7, replacement: limit + "x").applying(to: bytes, requested: limit + "x"))
        for patch in [Patch(start: -1, end: 7, replacement: "global"),
                      Patch(start: 1, end: 7, replacement: "global"),
                      Patch(start: 3, end: 8, replacement: "global"),
                      Patch(start: 3, end: 3, replacement: "global"),
                      Patch(start: 3, end: 7, replacement: "direct")] {
            XCTAssertNil(patch.applying(to: bytes, requested: "global"))
        }
    }

    @MainActor
    func testClashFieldsPreserveManualDraftBytes() async throws {
        let store = ClashNextStore()
        await store.refreshTunnelPreferences()
        await store.loadSampleProfile()
        let original = try XCTUnwrap(store.currentProfile)
        await store.beginSourceEdit()
        let prefix = "# 手工修改 e\u{301}\r\n"
        let suffix = "\r\ndns:\r\n  ipv6: false"
        store.updateSourceDraft(prefix + "mode: 'rule' # keep\r\nmixed-port: 7890\r\nallow-lan: false\r\nipv6: false\r\nlog-level: info" + suffix)
        for (key, value) in [("mode", "direct"), ("mixed-port", "65535"), ("allow-lan", "true"),
                             ("ipv6", "true"), ("log-level", "warning")] {
            await store.patchSourceDraft(key: key, value: value, revision: store.draftRevision)
        }
        let expected = prefix + "mode: 'direct' # keep\r\nmixed-port: 65535\r\nallow-lan: true\r\nipv6: true\r\nlog-level: warning" + suffix
        XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(expected.utf8) == true)
        for (key, value) in [("mode", "direct"), ("mixed-port", "0"), ("ipv6", "yes"), ("log-level", "bad")] {
            await store.patchSourceDraft(key: key, value: value, revision: store.draftRevision)
            XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(expected.utf8) == true)
        }
        let stale = store.draftRevision
        store.updateSourceDraft(prefix + expected)
        store.updateSourceDraft(expected)
        await store.patchSourceDraft(key: "dns.ipv6", value: "true", revision: stale)
        XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(expected.utf8) == true)
        await store.patchSourceDraft(key: "dns.ipv6", value: "true", revision: store.draftRevision)
        XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual((String(expected.dropLast(5)) + "true").utf8) == true)
        XCTAssertTrue(store.canUndoField)
        store.undoLastField()
        XCTAssertFalse(store.canUndoField)
        XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(expected.utf8) == true)
        await store.patchSourceDraft(key: "dns.ipv6", value: "true", revision: store.draftRevision)
        store.updateSourceDraft(prefix + expected)
        store.undoLastField()
        XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual((prefix + expected).utf8) == true)
        XCTAssertNil(store.lastProfileDiff)
        XCTAssertNil(store.pendingReplacementDiff)
        store.updateSourceDraft(nil)
        XCTAssertTrue(store.currentProfile == original)
    }

    @MainActor
    func testManualTextRestoreAndReviewedUndoAreBoundToOneSession() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("input.yaml")
        let original = "# e\u{301}\r\nmode: rule\r\nrules: ['MATCH,DIRECT']"
        let edited = "# é\r\nmode: rule\r\nrules: ['MATCH,DIRECT']"
        let bytes = Data(original.utf8)
        try bytes.write(to: file)
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"))
        await store.refreshTunnelPreferences()
        await store.importProfileFile(at: file)
        let session = store.sessionRevision
        await store.beginSourceEdit()
        let stale = store.draftRevision
        store.updateSourceDraft("rules: [")
        await store.previewSourceEdit()
        XCTAssertNil(store.pendingReplacementProfile)
        XCTAssertTrue(store.canRestoreOriginalDraft)
        store.restoreOriginalDraft(revision: stale)
        XCTAssertTrue(store.sourceDraft == "rules: [")
        store.restoreOriginalDraft(revision: store.draftRevision)
        XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(bytes) == true)
        XCTAssertFalse(store.canRestoreOriginalDraft)
        store.updateSourceDraft(edited)
        XCTAssertTrue(store.canRestoreOriginalDraft)
        await store.previewSourceEdit()
        let editRange = ProfileSourceRange.changed(first: 1, oldLines: 3, newLines: 3, oldSpan: 1, newSpan: 1)
        XCTAssertEqual(store.pendingReplacementDiff?.sourceRange, editRange)
        XCTAssertNil(store.sourceUndoSession)
        store.discardPendingReplacement()
        XCTAssertNil(store.sourceUndoSession)
        XCTAssertEqual(store.sessionRevision, session)
        XCTAssertTrue(try Data(contentsOf: file) == bytes)

        await store.beginSourceEdit()
        store.updateSourceDraft(edited)
        await store.previewSourceEdit()
        await store.confirmPendingReplacement()
        let applied = try XCTUnwrap(store.sourceUndoSession)
        XCTAssertNotEqual(applied, session)
        XCTAssertTrue(store.currentProfile?.bytes == Data(edited.utf8))
        await store.reviewSourceUndo(session: session)
        XCTAssertNil(store.pendingReplacementProfile)
        await store.reviewSourceUndo(session: applied)
        XCTAssertTrue(store.pendingSourceUndo)
        XCTAssertEqual(store.pendingReplacementDiff?.sourceRange, editRange)
        XCTAssertFalse(store.profileReadyToStart)
        store.discardPendingReplacement()
        XCTAssertTrue(store.currentProfile?.bytes == Data(edited.utf8))
        XCTAssertEqual(store.sourceUndoSession, applied)
        XCTAssertTrue(try Data(contentsOf: file) == bytes)
        await store.reviewSourceUndo(session: applied)
        await store.confirmPendingReplacement()
        XCTAssertTrue(store.currentProfile?.bytes == bytes)
        XCTAssertTrue(store.currentProfile?.sourceName == file.lastPathComponent)
        XCTAssertNil(store.sourceUndoSession)
        XCTAssertFalse(store.pendingSourceUndo)
        XCTAssertFalse(store.isLocalRuntimeRunning || store.isSystemTunnelConnected)
        XCTAssertTrue(try Data(contentsOf: file) == bytes)
        XCTAssertEqual(store.lastComparison?.source, "编辑前版本")
        print("CN_APPLE_MANUAL_SOURCE_RESTORE_CANCEL_OFFLINE_UNDO_OK")
    }

    @MainActor
    func testSourceUndoRejectsChangedBackingFileAndIdenticalBytesFromAnotherDocument() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let input = root.appendingPathComponent("a.yaml")
        let other = root.appendingPathComponent("b.yaml")
        let base = "mode: rule\nrules: ['MATCH,DIRECT']\n"
        let edited = Data((base + "# local\n").utf8)
        let external = Data((base + "# external\n").utf8)
        try Data(base.utf8).write(to: input)
        try edited.write(to: other)
        let store = ClashNextStore(managedRoot: root, preferencesFile: root.appendingPathComponent("settings.json"))
        await store.refreshTunnelPreferences()
        await store.importProfileFile(at: input)
        await store.beginSourceEdit()
        store.updateSourceDraft(String(decoding: edited, as: UTF8.self))
        await store.previewSourceEdit()
        await store.confirmPendingReplacement()
        let session = try XCTUnwrap(store.sourceUndoSession)
        await store.reviewSourceUndo(session: session)
        XCTAssertTrue(store.pendingSourceUndo)
        try external.write(to: input, options: .atomic)
        await store.confirmPendingReplacement()
        XCTAssertFalse(store.pendingSourceUndo)
        XCTAssertTrue(store.currentProfile?.bytes == edited)
        XCTAssertTrue(try Data(contentsOf: input) == external)
        XCTAssertTrue(store.errorBanner?.contains("未撤销") == true)
        await store.reviewSourceUndo(session: session)
        XCTAssertNil(store.pendingReplacementProfile)
        await store.importProfileFile(at: other)
        XCTAssertEqual(store.pendingReplacementDiff?.sourceRange, .identical(lines: 3))
        await store.confirmPendingReplacement()
        XCTAssertNil(store.sourceUndoSession)
        await store.reviewSourceUndo(session: session)
        XCTAssertNil(store.pendingReplacementProfile)
        XCTAssertTrue(store.currentProfile?.sourceName == other.lastPathComponent)
        XCTAssertTrue(try Data(contentsOf: other) == edited)
        XCTAssertTrue(try Data(contentsOf: input) == external)
        print("CN_APPLE_SOURCE_UNDO_FILE_CONFLICT_AND_IDENTITY_OK")
    }

    @MainActor
    func testOfflineReplacementRequiresConfirmation() async throws {
        let store = ClashNextStore()
        await store.refreshTunnelPreferences()
        await store.loadSampleProfile()
        let original = try XCTUnwrap(store.currentProfile)
        let source = SampleProfiles.primaryClashYAML
        let changed = source.replacingOccurrences(of: "mode: rule", with: "mode: global")
            .replacingOccurrences(of: "port: 8443", with: "port: 8444")
        XCTAssertNotEqual(changed, source)
        XCTAssertTrue(original.bytes == Data(source.utf8))
        await store.beginSourceEdit()
        XCTAssertTrue(store.sourceDraft == source)
        store.updateSourceDraft(String(repeating: "界", count: 100_000))
        XCTAssertTrue(store.sourceDraft == source)
        XCTAssertEqual(store.sourceFeedback, "源文本编辑上限为 256 KiB。")
        store.updateSourceDraft("proxies: [")
        await store.previewSourceEdit()
        XCTAssertEqual(store.sourceDraft, "proxies: [")
        XCTAssertEqual(store.sourceFeedback, "配置校验失败，原配置未更改。")
        XCTAssertNil(store.pendingReplacementDiff)
        XCTAssertFalse(store.canStartSystemTunnel)
        await store.startLocalRuntime()
        XCTAssertFalse(store.isLocalRuntimeRunning)

        for confirm in [false, true] {
            if store.sourceDraft == nil { await store.beginSourceEdit() }
            store.updateSourceDraft(source)
            await store.patchSourceDraft(key: "mode", value: "global", revision: store.draftRevision)
            await store.patchSourceDraft(key: "node.1.port", value: "8444", revision: store.draftRevision)
            XCTAssertTrue(store.sourceDraft?.utf8.elementsEqual(changed.utf8) == true)
            await store.previewSourceEdit()
            XCTAssertNil(store.sourceDraft)
            XCTAssertTrue(store.pendingSourceEdit)
            let candidate = try XCTUnwrap(store.pendingReplacementProfile)
            XCTAssertNil(candidate.compiledCnrbPath)
            XCTAssertTrue(candidate.bytes == Data(changed.utf8))
            XCTAssertEqual(store.pendingReplacementDiff?.old_mode, "rule")
            XCTAssertEqual(store.pendingReplacementDiff?.new_mode, "global")
            XCTAssertFalse(store.canStartSystemTunnel)
            await store.startLocalRuntime()
            XCTAssertFalse(store.isLocalRuntimeRunning)
            XCTAssertTrue(store.currentProfile == original)
            if confirm {
                await store.confirmPendingReplacement()
                XCTAssertTrue(store.currentProfile == candidate)
                XCTAssertEqual(store.lastProfileDiff?.new_mode, "global")
                XCTAssertEqual(store.statusBanner, "已替换当前配置。")
            } else {
                store.discardPendingReplacement()
                XCTAssertTrue(store.currentProfile == original)
                XCTAssertEqual(store.statusBanner, "已保留当前配置。")
            }
            if let path = original.compiledCnrbPath {
                XCTAssertEqual(FileManager.default.fileExists(atPath: path), !confirm)
            }
            XCTAssertFalse(store.pendingSourceEdit)
            XCTAssertNil(store.pendingReplacementProfile)
            XCTAssertNil(store.pendingReplacementDiff)
            XCTAssertTrue(original.bytes == Data(source.utf8))
        }
    }
}
