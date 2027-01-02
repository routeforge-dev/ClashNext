use super::*;
use cn_dataplane::{runtime::ProxyRuntime, Limits, MixedServer};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener, runtime::Handle, time::timeout};

fn submit(form: &mut Form, runtime: &Arc<ProxyRuntime>, op: Op) {
    let request = form.request(op).unwrap();
    form.pending = Some(op);
    form.receive(runtime.measurements(&request, &Handle::current()));
}

fn stage(form: &mut Form, path: &Path) {
    let safe = serde_json::to_vec(form.report.as_ref().unwrap()).unwrap();
    form.staged = Some(Arc::new(Export::stage_headers(path.to_owned(), &safe).unwrap()));
}

#[tokio::test]
async fn linux_measurements_group_cancel_closes_peer_and_stale_revision_cannot_restart() {
    timeout(Duration::from_secs(5), async {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let yaml = format!("proxies:\n  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: b, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups: [{{name: selected, type: select, proxies: [b, a]}}]\nrules: ['MATCH,selected']",
            second.local_addr().unwrap().port(), first.local_addr().unwrap().port());
        let ir = crate::profile::parse("clash", yaml.as_bytes()).unwrap();
        let runtime = ProxyRuntime::from_profile(&ir).unwrap();
        let _listener = MixedServer::bind_runtime("127.0.0.1:0".parse().unwrap(), runtime.clone(), Limits::default()).await.unwrap();
        let mut form = Form { target: Target::Group("selected".into(), vec!["b".into(), "a".into()]),
            url: "http://127.0.0.1/test".into(), ..Form::default() };
        submit(&mut form, &runtime, Op::Read(0));
        let stale = form.request(Op::Begin).unwrap();
        submit(&mut form, &runtime, Op::Begin);
        assert!(form.running() && form.status.as_ref().unwrap().total == 2);
        let mut peer = tokio::select! {
            _ = second.accept() => panic!("group order changed"),
            peer = first.accept() => peer.unwrap().0,
        };
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        submit(&mut form, &runtime, Op::Cancel);
        assert!(form.status.as_ref().is_some_and(|s| s.phase == Phase::Cancelled && !s.exportable()));
        assert_eq!(peer.read(&mut greeting).await.unwrap(), 0);
        assert!(runtime.measurements(&stale, &Handle::current())["status"] == "conflict");
        submit(&mut form, &runtime, Op::Clear);
        assert!(form.status.as_ref().is_some_and(|s| s.phase == Phase::Idle));
    }).await.unwrap();
}

#[tokio::test]
async fn linux_measurements_export_rechecks_grant_and_never_publishes_private_fields() {
    timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/private?secret=discard", origin.local_addr().unwrap());
        let ir = crate::profile::parse("clash", b"rules: ['MATCH,DIRECT']").unwrap();
        let runtime = ProxyRuntime::from_profile(&ir).unwrap();
        let listener = MixedServer::bind_runtime("127.0.0.1:0".parse().unwrap(), runtime.clone(), Limits::default()).await.unwrap();
        let mut form = Form { url: url.clone(), exit: Some(url), ..Form::default() };
        submit(&mut form, &runtime, Op::Read(0));
        submit(&mut form, &runtime, Op::Begin);
        for body in ["", "203.0.113.10"] {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut bytes = [0u8; 2048];
            let mut n = 0;
            while !bytes[..n].windows(4).any(|part| part == b"\r\n\r\n") {
                let read = stream.read(&mut bytes[n..]).await.unwrap();
                assert_ne!(read, 0);
                n += read;
            }
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        }
        while form.running() {
            tokio::task::yield_now().await;
            submit(&mut form, &runtime, Op::Read(0));
        }
        let status = form.status.as_ref().unwrap();
        assert!(status.results[0].exit_ip == Some("203.0.113.10".parse().unwrap()));
        let query = form.request(Op::Preview).unwrap();
        let mut unexpected = runtime.measurements(&query, &Handle::current());
        unexpected["report"]["samples"][0]["name"] = json!("private");
        assert!(status.report(unexpected).is_err());
        submit(&mut form, &runtime, Op::Preview);
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let file = directory.path().join("report.json");
        stage(&mut form, &file);
        submit(&mut form, &runtime, Op::Verify);
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let raw = fs::read_to_string(&file).unwrap();
        let data: Value = serde_json::from_str(&raw).unwrap();
        assert!(data["samples"][0]["exit_observed"] == true && data["samples"][0]["result"] == "ok");
        for hidden in ["DIRECT", "127.0.0", "203.0.113", "secret", "private", "revision", "exit_ip", "name"] {
            assert!(!raw.contains(hidden));
        }
        stage(&mut form, &file);
        submit(&mut form, &runtime, Op::Verify);
        assert_eq!(form.note, super::super::private_file::EXISTS);
        let stale = directory.path().join("expired.json");
        stage(&mut form, &stale);
        drop(listener);
        submit(&mut form, &runtime, Op::Verify);
        assert!(!stale.exists() && form.report.is_none() && form.status.is_none());
    }).await.unwrap();
}
