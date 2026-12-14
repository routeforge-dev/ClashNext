use cn_script::{dispatch, Error, Event};
use serde_json::json;

#[test]
fn event_contracts() {
    let input = r#"{"request":{"method":"GET"},"response":{"status":204},"event":"spoof"}"#;
    for (event, name) in [
        (Event::Generic, "generic"),
        (Event::Cron, "cron"),
        (Event::HttpRequest, "http-request"),
        (Event::HttpResponse, "http-response"),
    ] {
        let out = dispatch(event, "$done({type:$script.type})", input, None).unwrap();
        assert_eq!(out["result"]["type"], name);
    }
    for event in [Event::HttpRequest, Event::HttpResponse, Event::Rule] {
        let missing = dispatch(event, "$done()", "{}", None);
        assert_eq!(missing, Err(Error::InvalidInput));
        let invalid = dispatch(event, "$done(null)", input, None);
        assert_eq!(invalid, Err(Error::InvalidOutput));
    }
    let rule = "$done({matched:$request.method==='GET'})";
    let matched = dispatch(Event::Rule, rule, input, None).unwrap();
    assert_eq!(matched["result"]["matched"], true);
}

#[test]
fn http_is_opt_in_and_bounded() {
    let get = "$httpClient.get('https://fixture.invalid', (err,res)=>$done(!!err && res===null))";
    let denied = dispatch(Event::Generic, get, "{}", None).unwrap();
    assert_eq!(denied["result"], true);
    let handler = Box::new(
        |request: &serde_json::Value, deadline: std::time::Instant| {
            assert!(deadline > std::time::Instant::now());
            let expected = json!({"method":"POST","url":"https://fixture.invalid","body":"input"});
            assert_eq!(request, &expected);
            Some(json!({"status":201,"body":"fixture"}))
        },
    );
    let post = r#"
        if ('__send' in globalThis) throw Error();
        $httpClient.post({url:'https://fixture.invalid',body:'input',method:'GET'},
          (err,res,body)=>$done([err,res.status,body]));
    "#;
    let out = dispatch(Event::Generic, post, "{}", Some(handler)).unwrap();
    assert_eq!(out["result"], json!([null, 201, "fixture"]));
    for src in [
        "$done();$httpClient.get('x',()=>{})",
        "for(let i=0;i<9;i++) $httpClient.get('x',()=>{});$done()",
        "$httpClient.get('x'.repeat(8193),()=>{});$done()",
    ] {
        let failure = dispatch(Event::Generic, src, "{}", None);
        assert_eq!(failure, Err(Error::Execution));
    }
}
