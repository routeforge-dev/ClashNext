//! Unmodified MIT fixtures. The callback never opens a socket.
use cn_script::{dispatch, Event, HttpHandler};
use serde_json::{json, Value};

const IP: &str = include_str!("public/surge-ip-panel.js");
const SPEED: &str = include_str!("public/surge-speed-panel.js");

fn reply(status: u16, body: String) -> HttpHandler {
    Box::new(move |req, _| {
        assert_eq!(req["method"], "GET");
        Some(json!({"status":status, "body":body}))
    })
}

fn panel(source: &str, handler: Option<HttpHandler>) -> Value {
    let out = dispatch(Event::Generic, source, "{}", handler).unwrap();
    assert_eq!(out["writes"], json!({}));
    assert_eq!(out["notifications"], json!([]));
    out["result"].clone()
}

#[test]
fn ip_panel_handles_synthetic_and_malformed_json() {
    let data = json!({
        "query":"192.0.2.9", "country":"Test", "regionName":"North",
        "city":"Example", "isp":"Offline", "org":"Fixture"
    });
    let result = panel(IP, Some(reply(200, data.to_string())));
    let content = result["content"].as_str().unwrap();
    assert!(content.contains("192.0.2.9"));
    assert!(content.contains("Test North Example"));
    assert!(content.contains("ISP: Offline"));
    let malformed = panel(IP, Some(reply(200, "{".into())));
    assert_eq!(malformed["content"], "解析失败");
}

#[test]
fn speed_panel_reports_status_without_a_real_request() {
    let result = panel(SPEED, Some(reply(204, String::new())));
    let content = result["content"].as_str().unwrap();
    assert!(content.contains("ms"));
    assert!(content.ends_with("状态: 204"));
}

#[test]
fn both_panels_finish_when_http_is_disabled() {
    for source in [IP, SPEED] {
        let result = panel(source, None);
        let content = result["content"].as_str().unwrap();
        assert!(content.ends_with("HTTP unavailable"));
    }
}
