import CoreText
import UIKit
import XCTest
@testable import ClashNext_iOS

final class RoutingPresentationTests: XCTestCase {
    private func node(_ name: String, protocolName: String = "ss", healthy: Bool = true,
                      handshake: UInt64? = nil, probe: UInt64? = nil, lastRTT: UInt64? = nil,
                      success: UInt64 = 0, failure: UInt64 = 0, ppm: UInt32? = nil,
                      sampledAt: UInt64? = nil, exit: ExitObservationV2? = nil) -> RuntimeNodeSnapshotV2 {
        RuntimeNodeSnapshotV2(name: name, protocolName: protocolName, udp: true, dialer_proxy: nil,
                              active_connections: 0, success_count: success, failure_count: failure,
                              healthy: healthy, handshake_rtt_ms: handshake, probe_rtt_ms: probe,
                              last_rtt_ms: lastRTT, ewma_rtt_ms: nil, last_error: nil,
                              last_sample_unix_ms: sampledAt, exit_observation: exit, success_ewma_ppm: ppm)
    }

    @MainActor
    func testHostFontsCoverBothWordmarksAndBilingualReadingWithoutFallback() throws {
        let display = try XCTUnwrap(UIFont(name: InstrumentWordmark.postScriptName, size: 44))
        XCTAssertEqual(display.fontName, "ClashNextDisplay-Regular")
        XCTAssertEqual(display.familyName, "ClashNext Display")
        let reading = try XCTUnwrap(UIFont(name: InstrumentType.family, size: 17))
        XCTAssertEqual(reading.fontName, "HYTangMeiRen-55W")
        for (font, text) in [(display, "便携终端工业控制台"), (reading, "规则全局直连ClashNext")] {
            let characters = Array(text.utf16)
            var glyphs = [CGGlyph](repeating: 0, count: characters.count)
            XCTAssertTrue(CTFontGetGlyphsForCharacters(font as CTFont, characters, &glyphs, characters.count), text)
            if font == display {
                let advance = CTFontGetAdvancesForGlyphs(font as CTFont, .horizontal, glyphs, nil, glyphs.count)
                XCTAssertEqual(advance, 44 * Double(glyphs.count), accuracy: 0.1)
            }
        }
    }

    func testRoutingDefaultHandshakeAndExitAreNotHealthSamples() {
        let exit = ExitObservationV2(exit_ip: "192.0.2.1", country_code: "CN", asn: nil, observed_unix_ms: 7)
        let nodes = [node("default"), node("no sample", healthy: false), node("time", sampledAt: 8),
                     node("handshake", handshake: 12, sampledAt: 8), node("exit", sampledAt: 8, exit: exit)]
        XCTAssertEqual(nodes.last?.verification(at: 8), .verified)
        for item in nodes { XCTAssertEqual(item.routingHealth, .unsampled, item.name) }
        let health = RoutingAvailability(nodes)
        XCTAssertNil(health.ratio)
        XCTAssertEqual(health.summary, "可用性未采样")
        XCTAssertEqual(health.unavailable, 0)
        XCTAssertNil(RoutingAvailability([]).ratio)
    }

    func testProbeAndLastRTTAcceptZeroWithoutInventingConnectionSuccess() {
        let probe = node("测速", probe: 0)
        XCTAssertEqual(probe.routingHealth, .available)
        XCTAssertEqual(probe.routingRTT, "0 ms")
        XCTAssertNil(probe.routingSuccess)
        let last = node("上次 RTT", lastRTT: 0)
        XCTAssertEqual(last.routingHealth, .available)
        XCTAssertEqual(last.routingRTT, "未采样")
        XCTAssertNil(last.routingSuccess)
        XCTAssertEqual(node("旧探测", healthy: false, probe: 13).routingHealth, .unavailable)
    }

    func testConnectionOutcomesAndMixedInventoryUseAllNodesAsDenominator() {
        let success = node("成功", success: 1, ppm: 1_000_000)
        let failure = node("失败", healthy: false, failure: 1, ppm: 0)
        XCTAssertEqual(success.routingHealth, .available)
        XCTAssertEqual(success.routingSuccess, 1)
        XCTAssertEqual(failure.routingHealth, .unavailable)
        XCTAssertEqual(failure.routingSuccess, 0)
        XCTAssertEqual(RoutingAvailability([failure]).ratio, "0/1")
        let recovered = node("已恢复", probe: 5, failure: 1, ppm: 0)
        XCTAssertEqual(recovered.routingHealth, .available)
        XCTAssertEqual(recovered.routingSuccess, 0)
        let mixed = RoutingAvailability([success, failure, recovered, node("未测"), node("仅握手", handshake: 1)])
        XCTAssertEqual(mixed.ratio, "2/5")
        XCTAssertEqual(mixed.unavailable, 1)
        XCTAssertEqual(mixed.unsampled, 2)
        XCTAssertTrue(mixed.summary.contains("2 个未采样"))
    }

    func testCurrentExitRequiresAnOrderedSampleAndComparableRegions() {
        let observed = ExitObservationV2(exit_ip: "192.0.2.1", country_code: " jp ", asn: nil, observed_unix_ms: 7)
        var relay = node("新加坡 01", exit: observed)
        XCTAssertNil(NodeExitReading(relay, at: 6).current)
        relay.exit_failed_unix_ms = 6
        XCTAssertEqual(relay.verification(at: 6), .failed)
        XCTAssertTrue(relay.routingMatches("日本", at: 7))
        XCTAssertTrue(relay.routingMatches("sG", at: 6))
        XCTAssertTrue(relay.routingMatches("jP", at: 7))
        XCTAssertFalse(relay.routingMatches("jp", at: 6))
        XCTAssertFalse(relay.routingMatches("jp", at: 86_400_007))
        XCTAssertFalse(node("日本 / 香港").routingMatches("jp", at: 7))
        XCTAssertTrue(node("中转", protocolName: "naive").routingMatches("NaïveProxy", at: 7))
        XCTAssertEqual(NodeExitCounts([relay], at: 86_400_006).mismatches, 1)
        let expired = NodeExitReading(relay, at: 86_400_007)
        XCTAssertEqual(expired.state, .stale)
        XCTAssertNil(expired.current)
        XCTAssertFalse(relay.routingMatches("日本", at: 86_400_007))
        XCTAssertNil(NodeExitCounts([relay], at: 86_400_007).mismatches)
        relay.exit_failed_unix_ms = 9
        XCTAssertEqual(NodeExitReading(relay, at: 8).country, "JP")
        for time: UInt64 in [7, 9] {
            relay.exit_failed_unix_ms = time
            let failed = NodeExitReading(relay, at: 9)
            XCTAssertEqual(failed.state, .failed)
            XCTAssertNil(failed.current)
            XCTAssertNil(failed.mismatch(relay.name))
        }
        let match = node("日本", exit: observed)
        let ambiguous = node("日本经新加坡", exit: observed)
        XCTAssertNil(NodeExitCounts([ambiguous], at: 7).mismatches)
        XCTAssertEqual(NodeExitCounts([match, ambiguous, relay], at: 9).mismatches, 0)
        XCTAssertEqual(NodeExitCounts([ambiguous], at: 7).comparisonSummary, "暂无可比较地区")
        XCTAssertEqual(NodeExitCounts([match, ambiguous, relay], at: 9).comparisonSummary, "出口不符 0 / 可比 1")
        XCTAssertEqual(NodeExitCounts([match, ambiguous, relay], at: 7).comparisonSummary, "出口不符 1 / 可比 2")
        for code in ["XX", "zz", "A1", "USA", "ß", ""] {
            let unknown = node("日本", exit: ExitObservationV2(exit_ip: observed.exit_ip, country_code: code, asn: nil, observed_unix_ms: 7))
            let counts = NodeExitCounts([unknown], at: 7)
            XCTAssertEqual(counts.verified, 1)
            XCTAssertEqual(counts.unconfirmed, 1)
            XCTAssertNil(counts.mismatches)
        }
        let other = node("英国", exit: ExitObservationV2(exit_ip: observed.exit_ip, country_code: "fr", asn: nil, observed_unix_ms: 7))
        XCTAssertEqual(NodeExitCounts([other], at: 7).mismatches, 1)
    }

    func testLatencySortKeepsZeroAndDiscardsThePreviousProbeOnTimeout() throws {
        let snapshot = try JSONDecoder().decode(RuntimeSnapshotV2.self, from: Data(#"""
        {
          "schema_version":3,"origin":"live_runtime","status":"ok","sampled_unix_ms":101,
          "mode":"rule","engine":"native","rule_count":1,
          "takeover":{"proxy_listening":true,"tun_active":false,"network_scope":"local","dns_enabled":false,"sniff_enabled":false},
          "traffic":{"up_bps":0,"down_bps":0,"bytes_uploaded":0,"bytes_downloaded":0,"history":[]},
          "counts":{"active_connections":0,"total_connections":0,"direct_connections":0,"proxied_connections":0,"rejected_connections":0},
          "groups":{},"group_order":[],"connections":[],"events":[],
          "nodes":{
            "A":{"name":"A","protocol":"ss","udp":true,"active_connections":0,"success_count":0,"failure_count":1,"healthy":false,"last_error":"timed_out","probe_rtt_ms":1},
            "B":{"name":"B","protocol":"ss","udp":true,"active_connections":0,"success_count":0,"failure_count":0,"healthy":true,"probe_rtt_ms":42},
            "C":{"name":"C","protocol":"ss","udp":true,"active_connections":0,"success_count":0,"failure_count":0,"healthy":true,"probe_rtt_ms":0}
          }
        }
        """#.utf8))
        let nodes = routingSortedNodes(snapshot, byRTT: true) { _ in true }
        XCTAssertEqual(nodes.map(\.name), ["C", "B", "A"])
        XCTAssertEqual(nodes.map(\.routingRTT), ["0 ms", "42 ms", "超时"])
    }

    func testHomePolicySkipsOnlyTheSyntheticGlobalSelectorInRuleMode() {
        func display(_ mode: RoutingModeOption?, _ order: [String]) -> String? {
            let groups = Dictionary(uniqueKeysWithValues: order.map { name in
                (name, GroupSnapshotV2(name: name, kind: "select", now: "DIRECT", all: ["DIRECT"], url: nil))
            })
            return RuntimeSnapshotV2.homePolicyGroup(mode: mode, groups: groups, order: order)?.name
        }
        let names = ["GLOBAL", "Office-3", "A", "节点选择"]
        XCTAssertEqual(display(.rule, names), "节点选择")
        XCTAssertEqual(display(.global, names), "GLOBAL")
        XCTAssertEqual(display(.rule, ["GLOBAL", "Office-3", "A"]), "Office-3")
        XCTAssertEqual(display(.rule, ["GLOBAL", "global"]), "global")
        XCTAssertNil(display(.rule, ["GLOBAL"]))
        XCTAssertNil(display(.global, ["节点选择"]))
        XCTAssertNil(display(.direct, names))
        XCTAssertNil(display(nil, names))
    }

    func testPolicyAliasesAndRawUTF16Names() {
        let aliases = ["teal": ["流媒体", "Streaming"], "magenta": ["AI 服务", "AI"],
                       "orange": ["漏网之鱼", "Final"], "steel": ["节点选择", "代理", "Proxy", "PROXY", "GLOBAL"],
                       "violet": ["自动选择", "Auto"], "sand": ["直连", "DIRECT", "Direct"],
                       "slate": ["Apple", "REJECT", "REJECT-DROP", "", "其他", "其他策略", "策略未记录", "策略未确认"]]
        for (color, names) in aliases {
            for name in names { XCTAssertEqual(RoutingSwatch.policy(name), color, name) }
        }
        XCTAssertEqual(RoutingSwatch.policy(nil), "slate")
        let custom = ["Main": "steel", "A": "orange", "Office-3": "mint", "上海": "orange", "𠮷": "magenta",
                      "proxy": "magenta", "AI ": "steel", String(repeating: "A", count: 256): "steel"]
        for (name, color) in custom {
            XCTAssertEqual(DailyBreakdown.color(name, region: false), color, name)
        }
    }

    func testRecordedOutermostPolicyAndRejectedChains() {
        func request(_ chains: [String]) -> ConnectionSnapshotV2 {
            ConnectionSnapshotV2(id: 1, started_unix_ms: 1, network: "tcp", source_port: 4433,
                                 destination_ip: nil, destination_port: 443, host: "one.example", rule: "MATCH",
                                 rule_index: nil, rule_kind: nil, dns_status: nil, chains: chains,
                                 upload: 0, download: 0, upload_bps: 0, download_bps: 0)
        }
        let direct = request(["DIRECT", "Auto", "Office-3"])
        XCTAssertEqual(direct.routingSeries, "mint")
        XCTAssertEqual(direct.routingChain, "Office-3 › Auto › DIRECT")
        XCTAssertEqual(request(["DIRECT"]).routingSeries, "sand")
        XCTAssertEqual(request(["REJECT", "Streaming"]).routingSeries, "slate")
        XCTAssertEqual(request(["REJECT-DROP", "Auto", "Proxy"]).routingSeries, "slate")
        XCTAssertEqual(request([]).routingSeries, "slate")
        XCTAssertEqual(request([]).routingChain, "未采样")
    }

    func testTraceLabelsKeepIdentifiersSeparateFromCodes() throws {
        let data = Data(#"""
        {"schema_version":3,"origin":"live_runtime","status":"ok",
         "dns_step":{"status":"fake_ip_cached","mapped_fake_ip":"198.18.0.1"},
         "group_hops":[{"group":"rule","kind":"smart-ewma","selected":"global"}],
         "outbound_chain":[],"final_action":"reject_drop"}
        """#.utf8)
        let trace = try JSONDecoder().decode(RouteTraceV2.self, from: data)
        XCTAssertEqual(trace.group_hops.first?.summary, "rule [SMART-EWMA] → global")
        XCTAssertEqual(trace.dns_step?.summary, "已缓存 Fake-IP / Fake-IP：198.18.0.1")
        XCTAssertEqual(trace.actionLabel, "REJECT-DROP")
        XCTAssertEqual(trace.final_action, "reject_drop")
    }

    func testRegionProtocolAndLocalDNSLegends() {
        let regions = ["CN": "sand", "TW": "teal", "US": "steel", "KR": "magenta", "HK": "orange",
                       "JP": "violet", "SG": "mint", "ZZ": "slate"]
        for (code, color) in regions { XCTAssertEqual(DailyBreakdown.color(code, region: true), color, code) }
        XCTAssertEqual(RoutingRegion.series(nil), "slate")
        XCTAssertEqual(["ss", "trojan", "vless", "vmess", "anytls", "wireguard", "MyLink"].map(InstrumentFormat.protocolLabel),
                       ["SS", "Trojan", "VLESS", "VMess", "AnyTLS", "WireGuard", "MyLink"])
        let protocols = ["teal": ["SS", "SS2022", "Shadowsocks", "Shadowsocks 2022", "shadowsocks-2022"],
                         "violet": ["vless", "VLESS Reality", "vless-reality"], "steel": ["Trojan"],
                         "orange": ["HY2", "hysteria2"], "slate": ["unknown"]]
        for (color, names) in protocols {
            for name in names { XCTAssertEqual(node("节点", protocolName: name).routingProtocolColor, color, name) }
        }
        let dns = DNSDistribution(["direct": ["local": 2, "cache": 1], "proxy": ["local": 3, "fake_ip": 4]])
        XCTAssertEqual(dns.results.first { $0.label == "Fake-IP" }?.count, 4)
        let local = dns.results.first { $0.id == "local" }
        XCTAssertEqual(local?.color, "steel")
        XCTAssertEqual(local?.count, 5)
        XCTAssertEqual(dns.total, 10)
        XCTAssertEqual(DNSDistribution([:]).percent(0), "未采样")
    }
}
