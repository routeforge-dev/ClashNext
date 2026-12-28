import XCTest
@testable import ClashNext_iOS

final class ActiveTrafficTests: XCTestCase {
    func testDailyTotalsAndWidgetRatesUseDecimalUnitsWithoutInventingSamples() {
        XCTAssertEqual(InstrumentFormat.rate(nil), "未采样")
        XCTAssertEqual(InstrumentFormat.rate(0), "0 B/s")
        XCTAssertEqual(InstrumentFormat.bytes(999), "999 B")
        XCTAssertEqual(InstrumentFormat.rate(1_000), "1.00 KB/s")
        XCTAssertEqual(InstrumentFormat.rate(1_500), "1.50 KB/s")
        XCTAssertEqual(DailyBreakdown.amount(1_000_000), "1.00 MB")
        XCTAssertEqual(InstrumentFormat.bytes(UInt64.max), "18.45 EB")
    }

    func testHourlyTrafficUsesSnapshotBoundsNotTheWallClock() throws {
        let zone = try XCTUnwrap(TimeZone(secondsFromGMT: 0))
        // 2026-01-01, 09:58:17–11:00:17 UTC. The first and last hours both count.
        let midnight: UInt64 = 1_767_225_600_000
        let start = midnight + 35_897_000
        let end = midnight + 39_617_000
        let day = DailyTraffic(date: "2026-01-01", from_unix_ms: start, uploaded: 0, downloaded: 0,
                               hourly: [], days: [], routes: [], persisted: false)
        let window = DailyWindow(day, through: end, zone: zone)
        XCTAssertEqual(window.label, "2026-01-01  09:58:17–11:00:17 │ 最新统计未保存")
        XCTAssertEqual(window.hour(8, bytes: 0), .missing)
        for hour in 9...11 { XCTAssertEqual(window.hour(hour, bytes: 0), .sampled) }
        XCTAssertEqual(window.hour(12, bytes: 0), .future)
        var restarted = day
        restarted.observed_hours = (1 << 9) | (1 << 11)
        let sparse = DailyWindow(restarted, through: end, zone: zone)
        XCTAssertEqual(sparse.hour(9, bytes: 0), .sampled)
        XCTAssertEqual(sparse.hour(10, bytes: 0), .missing)
        XCTAssertEqual(sparse.hour(10, bytes: 3), .sampled)
        XCTAssertEqual(sparse.hour(11, bytes: 0), .sampled)
        for invalidEnd in [start - 1, midnight + 86_400_000] {
            let changed = DailyWindow(day, through: invalidEnd, zone: zone)
            XCTAssertEqual(changed.hour(10, bytes: 0), .missing)
            XCTAssertEqual(changed.hour(19, bytes: 1), .sampled)
            XCTAssertNil(changed.lastHour)
        }
    }

    func testTrafficAxisFitsWholeTargetsAtBothDayEdgesAndAfterRotation() {
        for width: CGFloat in [300, 330, 354, 342, 476, 625, 952] {
            for hour in 0..<24 {
                let axis = TrafficAxis(available: width, minimum: 44, week: false, count: 24, current: hour)
                XCTAssertGreaterThanOrEqual(axis.width, 44)
                XCTAssertEqual((axis.width + 4) * CGFloat(axis.columns) - 4, width, accuracy: 0.01)
                XCTAssertTrue((axis.leading..<(axis.leading + axis.columns)).contains(hour))
                XCTAssertLessThanOrEqual(axis.leading + axis.columns, 24)
            }
        }
        let sparse = TrafficAxis(available: 476, minimum: 54, week: true, count: 1, current: 0)
        XCTAssertEqual(sparse.leading, 0)
        XCTAssertEqual(sparse.width, (476.0 - 24) / 7, accuracy: 0.01)
        let small = TrafficAxis(available: 300, minimum: 64, week: true, count: 7, current: 6)
        XCTAssertEqual(small.leading, 3)
        XCTAssertEqual(small.width, 72)
    }

    func testSelectionTracksRestoredDatesAndNeverMovesToAnotherHourOrDay() throws {
        let date = "2026-01-03"
        func history(_ dates: [String], covered: UInt32 = 1) -> DailyTraffic {
            DailyTraffic(date: date, from_unix_ms: 1_767_398_400_000, uploaded: 0, downloaded: 0,
                         hourly: [TrafficAmount(uploaded: 0, downloaded: 0)],
                         days: dates.map { TrafficDay(date: $0, uploaded: 0, downloaded: 0) },
                         routes: [], persisted: true, observed_hours: covered)
        }
        let zone = try XCTUnwrap(TimeZone(secondsFromGMT: 0))
        func index(_ selection: TrafficPeriod, _ history: DailyTraffic, week: Bool) -> Int? {
            let window = DailyWindow(history, through: history.from_unix_ms, zone: zone)
            return selection.index(in: history, window: window, week: week)
        }
        let restored = history(["2026-01-01", "2026-01-02", date])
        let chosen = TrafficPeriod.day("2026-01-02")
        XCTAssertEqual(index(chosen, history(["2026-01-02", date]), week: true), 0)
        XCTAssertEqual(index(chosen, restored, week: true), 1)
        XCTAssertNil(index(chosen, history([date]), week: true))
        XCTAssertNil(index(chosen, restored, week: false))
        XCTAssertEqual(index(.hour(date, 0), restored, week: false), 0)
        XCTAssertNil(index(.hour(date, 0), history([date], covered: 0), week: false))
        XCTAssertNil(index(.hour("2026-01-02", 0), restored, week: false))
    }

    func testSkippedLocalHourIsNotAZeroReading() throws {
        let zone = try XCTUnwrap(TimeZone(identifier: "America/Los_Angeles"))
        let start = try XCTUnwrap(ISO8601DateFormatter().date(from: "2026-03-08T09:30:00Z"))
        let ms = UInt64(start.timeIntervalSince1970) * 1000
        let day = DailyTraffic(date: "2026-03-08", from_unix_ms: ms, uploaded: 0, downloaded: 0,
                               hourly: [], days: [], routes: [], persisted: true)
        let window = DailyWindow(day, through: ms + 3_600_000, zone: zone)
        XCTAssertEqual(window.label, "2026-03-08  01:30:00–03:30:00")
        XCTAssertEqual(window.hour(1, bytes: 0), .sampled)
        XCTAssertEqual(window.hour(2, bytes: 0), .missing)
        XCTAssertEqual(window.hour(3, bytes: 0), .sampled)
    }

    func testMeasuredExitIsIndependentOfNameAndCurrentPolicyChoice() throws {
        let snapshot = try JSONDecoder().decode(RuntimeSnapshotV2.self, from: Data(#"""
        {
          "schema_version":3,"origin":"live_runtime","status":"ok","sampled_unix_ms":101,
          "mode":"rule","engine":"native","rule_count":1,
          "takeover":{"proxy_listening":true,"tun_active":false,"network_scope":"local","dns_enabled":false,"sniff_enabled":false},
          "traffic":{"up_bps":0,"down_bps":0,"bytes_uploaded":2000,"bytes_downloaded":10000,"history":[],
            "daily":{"date":"2026-01-01","from_unix_ms":1,"hourly":[],"days":[],"uploaded":25,"downloaded":25,
              "routes":[{"node":"日本","policy":"P","country_code":"SG","uploaded":10,"downloaded":20},
                        {"node":"香港","policy":"P","uploaded":10,"downloaded":0},
                        {"node":"已关闭","policy":"P","country_code":"SG","uploaded":5,"downloaded":5}]}},
          "counts":{"active_connections":3,"total_connections":10,"direct_connections":3,"proxied_connections":7,"rejected_connections":0},
          "groups":{"P":{"name":"P","kind":"select","now":"香港","all":["日本","香港"]}},"group_order":["P"],
          "nodes":{
            "日本":{"name":"日本","protocol":"ss","udp":true,"active_connections":1,"success_count":1,"failure_count":0,"healthy":true,
                    "exit_observation":{"exit_ip":"192.0.2.1","country_code":"SG","observed_unix_ms":100}},
            "香港":{"name":"香港","protocol":"ss","udp":true,"active_connections":1,"success_count":1,"failure_count":0,"healthy":true}
          },
          "connections":[
            {"id":1,"started_unix_ms":5,"network":"tcp","source_port":1001,"destination_port":443,"host":"one.example","rule":"MATCH","chains":["日本","P"],"upload":10,"download":20,"upload_bps":0,"download_bps":0},
            {"id":2,"started_unix_ms":7,"network":"udp","source_port":1002,"destination_port":443,"host":"two.example","rule":"MATCH","chains":["香港","P"],"upload":10,"download":0,"upload_bps":0,"download_bps":0},
            {"id":3,"started_unix_ms":8,"network":"tcp","source_port":1003,"destination_port":443,"host":"three.example","rule":"MATCH","chains":["DIRECT"],"upload":0,"download":0,"upload_bps":0,"download_bps":0}
          ],"events":[]
        }
        """#.utf8))
        let metrics = DailyBreakdown(snapshot)
        XCTAssertEqual(metrics.exits.map(\.id), ["SG", "出口未确认"])
        XCTAssertEqual(metrics.exits.map(\.share), [0.8, 0.2])
        XCTAssertEqual(metrics.policies.map(\.id), ["P"])
        XCTAssertEqual(metrics.policies.first?.bytes, 50)
        XCTAssertEqual(metrics.tcp, 2)
        XCTAssertEqual(metrics.udp, 1)
        XCTAssertTrue(DailyBreakdown(nil).exits.isEmpty)
        XCTAssertEqual(DailyBreakdown(nil).exitReading, .notSampled)
        XCTAssertEqual(metrics.exitReading, .regions(1))
    }
}
