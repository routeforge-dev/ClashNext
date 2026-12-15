//! Original offline fixtures. No network, external scripts or device notifications.
use cn_script::{dispatch, Event};
use serde_json::json;

#[test]
fn replay_rule_request_and_json_response() {
    let mut input = json!({
        "request": {"method":"GET", "headers":{"Accept":"application/json"}},
        "argument": "en-US"
    });
    let rule = "$done($request.method === 'GET' && $request.headers.Accept === 'application/json')";
    let matched = dispatch(Event::Rule, rule, &input.to_string(), None).unwrap();
    assert_eq!(matched["result"], true);

    let request = r#"
        const headers = $request.headers;
        headers['Accept-Language'] = $argument;
        $done({headers});
    "#;
    let patch = dispatch(Event::HttpRequest, request, &input.to_string(), None).unwrap();
    input["request"]["headers"] = patch["result"]["headers"].clone();
    assert_eq!(input["request"]["headers"]["Accept"], "application/json");
    input["response"] = json!({"status":200, "body":r#"{"id":7,"label":{"en-US":"Hello"}}"#});
    let response = r#"
        const data = JSON.parse($response.body);
        data.label = data.label[$request.headers['Accept-Language']];
        $done({body:JSON.stringify(data)});
    "#;
    let out = dispatch(Event::HttpResponse, response, &input.to_string(), None).unwrap();
    let body = out["result"]["body"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(parsed, json!({"id":7, "label":"Hello"}));
}

#[test]
fn replay_cron_refresh_and_offline_fallback() {
    let refresh = r#"
        $httpClient.get('https://fixture.invalid/version', (err, res, body) => {
            const cached = $persistentStore.read('version');
            if (err || res.status !== 200) return $done(cached);
            const version = JSON.parse(body).version;
            if (version !== cached) {
                $persistentStore.write(version, 'version');
                $notification.post('Updated', '', version);
            }
            $done(version);
        });
    "#;
    let first = dispatch(
        Event::Cron,
        refresh,
        "{}",
        Some(Box::new(|_, _| {
            Some(json!({"status":200, "body":r#"{"version":"v2"}"#}))
        })),
    )
    .unwrap();
    assert_eq!(first["writes"], json!({"version":"v2"}));
    assert_eq!(first["notifications"][0]["body"], "v2");
    let input = json!({"store":first["writes"]}).to_string();
    let offline = dispatch(Event::Cron, refresh, &input, None).unwrap();
    assert_eq!(offline["result"], "v2");
    assert_eq!(offline["writes"], json!({}));
    assert_eq!(offline["notifications"], json!([]));
}

// https://manual.nssurge.com/scripting/api.html#done
// An empty completion leaves the HTTP message untouched. The runtime expresses
// that as an empty patch with no staged effects; no upstream source is copied.
#[test]
fn documented_empty_http_completion_is_a_noop() {
    let input = json!({
        "request": {"method":"POST", "url":"https://fixture.invalid/upload"},
        "response": {"status":200, "body":"synthetic"}
    })
    .to_string();
    let empty = json!({"result":{}, "writes":{}, "notifications":[]});
    for event in [Event::HttpRequest, Event::HttpResponse] {
        for source in ["$done()", "$done({})"] {
            assert_eq!(dispatch(event, source, &input, None).unwrap(), empty);
        }
    }
}
