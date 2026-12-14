use cn_script::{execute, Error};
use serde_json::json;

#[test]
fn commit_only_one_detached_snapshot() {
    let out = execute(r#"
        if ($persistentStore.read('k') !== 'old') throw Error();
        $persistentStore.write('new','k');
        $request.headers.test = $argument;
        $notification.post('title','','',$request.headers);
        $request.headers.test = $persistentStore.read('k');
        $done([$request.headers, $response.status]);
        $request.headers.test = 'late';
    "#, r#"{"store":{"k":"old"},"request":{"headers":{}},"argument":"arg","response":{"status":200}}"#).unwrap();
    assert_eq!(
        out,
        json!({"result":[{"test":"new"},200],"writes":{"k":"new"},"notifications":[{"title":"title","subtitle":"","body":"","options":{"test":"arg"}}]})
    );
    assert!(execute("$done($persistentStore.read('k'))", "{}").unwrap()["result"].is_null());
}

#[test]
fn failures_discard_effects() {
    for src in [
        "$persistentStore.write('a','b')",
        "$done(); $done()",
        "$done(); throw Error()",
        "$done({get x(){return 1}})",
        "for(let i=0;i<33;i++) $notification.post(); $done()",
    ] {
        assert_eq!(execute(src, "{}"), Err(Error::Execution));
    }
    assert_eq!(
        execute("$done()", r#"{"store":{"constructor":"x"}}"#),
        Err(Error::Execution)
    );
    assert_eq!(execute("while(true){}", "{}"), Err(Error::Timeout));
    assert_eq!(execute("$done()", "{}").unwrap()["result"], json!({}));
}

#[test]
fn store_quota_and_reserved_keys() {
    let out = execute(
        r#"
        for (let k of ['constructor','prototype','__proto__',''])
            if ($persistentStore.write('x',k)) throw Error();
        for (let i=0;i<256;i++) if (!$persistentStore.write(String(i),'k')) throw Error();
        $done($persistentStore.write('overflow','k'));
    "#,
        "{}",
    )
    .unwrap();
    assert_eq!(out["result"], false);
    assert_eq!(out["writes"], json!({"k":"255"}));
}
