use cn_script::{dispatch, http_channel, Event};
use serde_json::json;
use std::time::{Duration, Instant};

const URL: &str = "https://fixture.invalid/api";

#[test]
fn approved_script_call_uses_a_single_host_response() {
    let (handler, calls) = http_channel(&[("POST", URL)]).unwrap();
    let host = std::thread::spawn(move || {
        let call = calls.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(call.method(), "POST");
        assert_eq!(call.url().as_str(), URL);
        assert_eq!(call.body(), Some("fixture"));
        assert!(call.deadline() > Instant::now());
        assert!(call.respond(201, "saved"));
    });
    let source = r#"
        $httpClient.post({url:'https://fixture.invalid/api',body:'fixture'},
            (err, res, body) => $done([err, res.status, body]));
    "#;
    let out = dispatch(Event::Generic, source, "{}", Some(handler)).unwrap();
    host.join().unwrap();
    assert_eq!(out["result"], json!([null, 201, "saved"]));
}

#[test]
fn unauthorized_requests_never_reach_the_transport() {
    for raw in [
        "http://fixture.invalid/",
        "https://user@fixture.invalid/",
        "https://fixture.invalid:8000/",
        "https://fixture.invalid/#fragment",
        "https://127.0.0.1/",
    ] {
        assert!(http_channel(&[("GET", raw)]).is_err());
    }
    let (handler, calls) = http_channel(&[("GET", URL)]).unwrap();
    let deadline = Instant::now() + Duration::from_millis(100);
    for request in [
        json!({"method":"POST","url":URL}),
        json!({"method":"GET","url":"https://fixture.invalid/api?other"}),
        json!({"method":"GET","url":URL,"headers":{"X-Test":"x"}}),
        json!({"method":"GET","url":URL,"body":"x"}),
    ] {
        assert!(handler(&request, deadline).is_none());
    }
    assert!(calls.try_recv().is_err());
}

#[test]
fn expired_calls_and_a_full_queue_fail_closed() {
    let (handler, calls) = http_channel(&[("GET", URL)]).unwrap();
    let request = json!({"method":"GET","url":URL});
    assert!(handler(&request, Instant::now()).is_none());
    assert!(calls.try_recv().is_err());
    let first = Instant::now() + Duration::from_millis(25);
    assert!(handler(&request, first).is_none());
    let later = Instant::now() + Duration::from_secs(2);
    assert!(handler(&request, later).is_none());
    assert!(Instant::now() < later);
    let stale = calls.try_recv().unwrap();
    assert_eq!(stale.deadline(), first);
    assert!(!stale.respond(200, "late"));
    assert!(calls.try_recv().is_err());
}
