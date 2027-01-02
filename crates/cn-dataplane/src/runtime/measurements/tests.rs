use super::*;
use crate::{Limits, MixedServer};
use cn_ir::clash::import_clash_yaml;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener, time::timeout};

fn call(rt: &Arc<ProxyRuntime>, req: Value) -> Value {
    rt.measurements(&serde_json::to_vec(&req).unwrap(), &Handle::current())
}

fn status(rt: &Arc<ProxyRuntime>) -> Value { call(rt, json!({"op":"status"})) }

#[tokio::test]
async fn cancellation_closes_inflight_peer_and_never_starts_next_node() {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let queued = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let profile = import_clash_yaml(&format!(
        "proxies:\n  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: b, type: socks5, server: 127.0.0.1, port: {}}}\nrules: ['DOMAIN,a.test,a','DOMAIN,b.test,b','MATCH,REJECT']",
        first.local_addr().unwrap().port(), queued.local_addr().unwrap().port()
    )).unwrap();
    let rt = ProxyRuntime::from_profile(&profile).unwrap();
    assert_eq!(status(&rt)["status"], "unavailable");
    let _server = MixedServer::bind_runtime("127.0.0.1:0".parse().unwrap(), rt.clone(), Limits::default()).await.unwrap();
    let begin = |v: &Value| call(&rt, json!({"op":"begin","revision":v["revision"],"all":true,"url":"http://127.0.0.1/test"}));
    let idle = status(&rt);
    for targets in [json!([]), json!(["a", "a"]), json!(["DIRECT"]), json!(["a", "missing"])] {
        assert_eq!(call(&rt, json!({"op":"begin", "targets":targets, "url":"http://127.0.0.1/test",
            "revision":idle["revision"]}))["status"], "invalid");
    }
    let running = begin(&idle);
    assert_eq!(running["phase"], "running");
    assert_eq!(running["total"], 2);
    assert_eq!(begin(&running)["status"], "conflict");
    let deadline = Duration::from_secs(3);
    let (mut socket, _) = timeout(deadline, first.accept()).await.unwrap().unwrap();
    let mut greeting = [0u8; 3];
    timeout(deadline, socket.read_exact(&mut greeting)).await.unwrap().unwrap();
    assert_eq!(call(&rt, json!({"op":"cancel","revision":idle["revision"]}))["status"], "conflict");
    let cancelled = call(&rt, json!({"op":"cancel","revision":running["revision"]}));
    assert_eq!(cancelled["phase"], "cancelled");
    assert_eq!(cancelled["completed"], 0);
    assert_eq!(timeout(deadline, socket.read(&mut greeting)).await.unwrap().unwrap(), 0);
    assert_eq!(begin(&running)["status"], "conflict");
    let next = call(&rt, json!({"op":"begin", "targets":["a"], "url":"http://127.0.0.1/test",
        "revision":cancelled["revision"]}));
    assert_eq!(next["total"], 1);
    tokio::select! {
        biased;
        _ = queued.accept() => panic!("cancelled test reached queued proxy"),
        accepted = timeout(deadline, first.accept()) => { accepted.unwrap().unwrap(); }
    }
    rt.reload_profile(&profile).unwrap();
    assert_eq!(status(&rt)["phase"], "idle");
    assert_eq!(begin(&next)["status"], "conflict");
}

#[tokio::test]
async fn report_uses_only_measured_fields_and_clear_revokes_old_result() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let rt = ProxyRuntime::from_profile(&import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap()).unwrap();
    let _server = MixedServer::bind_runtime("127.0.0.1:0".parse().unwrap(), rt.clone(), Limits::default()).await.unwrap();
    let idle = status(&rt);
    let url = format!("http://{addr}/private?fixture=discard");
    for bad in ["file:///test", "http://user@localhost", "http://127.0.0.1:0", "http://localhost/#fragment"] {
        assert_eq!(call(&rt, json!({"op":"begin","revision":idle["revision"],"target":"DIRECT","url":bad}))["status"], "invalid");
    }
    let running = call(&rt, json!({"op":"begin","revision":idle["revision"],"target":"DIRECT","url":url,"exit_url":url}));
    assert_eq!(running["phase"], "running");
    let report = || call(&rt, json!({"op":"report","revision":running["revision"]}));
    assert_eq!(report()["status"], "conflict");
    timeout(Duration::from_secs(3), async {
        for body in ["", "203.0.113.10"] {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let mut n = 0;
            while !buf[..n].windows(4).any(|s| s == b"\r\n\r\n") {
                let size = socket.read(&mut buf[n..]).await.unwrap();
                assert_ne!(size, 0);
                n += size;
            }
            assert!(buf.starts_with(b"GET /private?fixture=discard HTTP/1.1"));
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
        while status(&rt)["phase"] == "running" { tokio::task::yield_now().await; }
    }).await.unwrap();
    let complete = status(&rt);
    let row = &complete["results"][0];
    assert_eq!(row["exit_ip"], "203.0.113.10");
    let export = report();
    let safe = &export["report"]["samples"][0];
    assert_eq!(safe["exit_observed"], true);
    assert!(safe["delay_ms"].as_u64().unwrap() >= 1);
    for hidden in ["203.0.113", "DIRECT", "127.0.0.1", "private", "fixture", "revision"] {
        assert!(!export.to_string().contains(hidden));
    }
    assert_eq!(call(&rt, json!({"op":"clear","revision":complete["revision"]}))["phase"], "idle");
    assert_eq!(report()["status"], "conflict");
}
