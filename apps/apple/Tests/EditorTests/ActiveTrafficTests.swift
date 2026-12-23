import XCTest
@testable import ClashNext_iOS

final class ActiveTrafficTests: XCTestCase {
    func testMeasuredExitIsIndependentOfNameAndCurrentPolicyChoice() throws {
        let snapshot = try JSONDecoder().decode(RuntimeSnapshotV2.self, from: Data(#"""
        {
          "schema_version":3,"origin":"live_runtime","status":"ok","sampled_unix_ms":101,
          "mode":"rule","engine":"native","rule_count":1,
          "takeover":{"proxy_listening":true,"tun_active":false,"network_scope":"local","dns_enabled":false,"sniff_enabled":false},
          "traffic":{"up_bps":0,"down_bps":0,"bytes_uploaded":2000,"bytes_downloaded":10000,"history":[]},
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
        let metrics = ActiveTraffic(snapshot)
        XCTAssertEqual(metrics.exits.map(\.id), ["SG", "出口未确认"])
        XCTAssertEqual(metrics.exits.map(\.share), [0.75, 0.25])
        XCTAssertEqual(metrics.policies.map(\.id), ["P"])
        XCTAssertEqual(metrics.policies.first?.bytes, 40)
        XCTAssertEqual(metrics.tcp, 2)
        XCTAssertEqual(metrics.udp, 1)
        XCTAssertTrue(ActiveTraffic(nil).exits.isEmpty)
    }
}
