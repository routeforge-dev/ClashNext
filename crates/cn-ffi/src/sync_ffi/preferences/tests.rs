use super::*;
use rustls::{ServerConnection, StreamOwned};
use std::{
    ffi::CStr,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

fn request(origin: &str, s3: bool) -> Value {
    json!({
        "storage": {
            "action":"push", "provider":if s3 { "s3" } else { "webdav" },
            "endpoint":if s3 { origin.to_owned() } else { format!("{origin}/objects/selected.cns") },
            "region":"test-1", "bucket":"objects", "key":"selected.cns", "path_style":true,
            "username":"exampleAccount", "secret":"service-only", "password":"vault-only"
        },
        "selection":["mode", "dns.ipv6"], "context":"a".repeat(64),
        "local":r#"{"mode":"global","dns.ipv6":false}"#
    })
}

#[test]
fn preference_storage_abi_rejects_unsafe_requests_before_connecting() {
    let call = |params: &Value| {
        let data = params.to_string();
        unsafe {
            let p = cn_preferences_sync_json(data.as_ptr(), data.len());
            assert!(!p.is_null());
            let reply: Value = serde_json::from_slice(CStr::from_ptr(p).to_bytes()).unwrap();
            crate::cn_json_free(p);
            assert!(reply["error"].is_string() && reply.get("status").is_none());
            assert!(!reply.to_string().contains("only"));
            assert!(cn_preferences_sync_json(std::ptr::null(), data.len()).is_null());
            assert!(cn_preferences_sync_json(data.as_ptr(), 65537).is_null());
            reply
        }
    };
    for s3 in [true, false] {
        let original = request("http://127.0.0.1", s3);
        assert_eq!(call(&original)["error"], SyncError::InvalidEndpoint.to_string());
        for (field, invalid) in [
            ("selection", json!([])), ("selection", json!(["mode", "mode"])),
            ("selection", json!(["mode", "mixed-port"])), ("context", json!("a".repeat(63))),
            ("local", json!(r#"{"mode":"rule"}"#)),
            ("local", json!(r#"{"mode":"global","dns.ipv6":false,"tun.mtu":1500}"#)),
            ("local", json!(r#"{"mode":"global","mo\u0064e":"rule","dns.ipv6":false}"#)),
            ("expect_revision", json!("")),
        ] {
            let mut bad = original.clone();
            bad[field] = invalid;
            assert_eq!(call(&bad)["error"], SyncError::InvalidState.to_string());
        }
    }
}

#[test]
fn preference_https_review_guards_upload_and_selective_pull_on_both_backends() {
    for s3 in [false, true] {
        let chain = cn_dns::test_pki::issue_localhost_chain("prefs.test", [1; 32], [2; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let server = chain.server_config();
        let peer = thread::spawn(move || {
            let mut requests = vec![("GET", 404, 0), ("GET", 404, 0)];
            if !s3 { requests.push(("PROPFIND", 207, 0)); }
            requests.extend([
                ("PUT", 201, 1), ("GET", 200, 1), // create and verify
                ("GET", 200, 1), ("GET", 200, 1), // equal, refuse destructive subset
                ("GET", 200, 1), ("GET", 200, 1), ("GET", 200, 1), // pull preview, account, context
                ("GET", 200, 2), ("GET", 200, 1), ("GET", 403, 1), // stale tag, fresh preview, denied
                ("GET", 200, 1), ("GET", 200, 1), // reauthorize and adopt
                ("GET", 200, 1), ("reseal", 200, 1), // fresh ciphertext under the same tag
                ("GET", 200, 1), ("GET", 200, 1), ("PUT", 412, 2), ("GET", 200, 2), // another winner
                ("GET", 200, 2), ("GET", 200, 2), ("PUT", 200, 3), ("GET", 401, 3), // write, denied readback
                ("GET", 200, 3), // reauthorize, no second write
            ]);
            let mut stored = Vec::new();
            for (step, code, version) in requests {
                let method = if step == "reseal" {
                    let clear = cn_sync::decrypt(&stored, b"vault-only").unwrap();
                    stored = cn_sync::encrypt(&clear, b"vault-only").unwrap();
                    "GET"
                } else { step };
                let (socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let tls = ServerConnection::new(server.clone()).unwrap();
                let mut stream = BufReader::new(StreamOwned::new(tls, socket));
                let mut header = String::new();
                while !header.ends_with("\r\n\r\n") {
                    assert!(header.len() < 16384 && stream.read_line(&mut header).unwrap() > 0);
                }
                let path = if method == "PROPFIND" { "/objects/" } else { "/objects/selected.cns" };
                assert!(header.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
                assert!(header.contains(if s3 { "Authorization: AWS4-HMAC-SHA256 " } else { "Authorization: Basic " }));
                if method == "PUT" {
                    let condition = match version {
                        1 => "If-None-Match: *", 2 => "If-Match: \"v1\"", _ => "If-Match: \"v2\"",
                    };
                    assert!(header.contains(condition));
                    let n: usize = header.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                    assert!((62..=512).contains(&n));
                    let mut bytes = vec![0; n];
                    stream.read_exact(&mut bytes).unwrap();
                    let decoded = cn_sync::decrypt(&bytes, b"vault-only").unwrap();
                    assert_eq!(Preferences::decode(&decoded).unwrap().values(),
                        &json!({"mode":if version == 1 {"global"} else {"rule"}, "dns.ipv6":false}));
                    if code != 412 { stored = bytes; }
                }
                let body = if method == "GET" && code == 200 { stored.as_slice() } else { &[] };
                let mut response = format!("HTTP/1.1 {code} Storage\r\nETag: \"v{version}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
                response.extend_from_slice(body);
                stream.get_mut().write_all(&response).unwrap();
                stream.get_mut().flush().unwrap();
            }
        });
        let call = |params: &Value| {
            let output = reply(&serde_json::to_vec(params).unwrap(), chain.root_store()).unwrap();
            for secret in ["selected.cns", "exampleAccount", "vault-only", "service-only", "127.0.0.1"] {
                assert!(!output.to_string().contains(secret));
            }
            output
        };
        let mut push = request(&origin, s3);
        let first = call(&push);
        assert_eq!(first["status"], "preview");
        assert_eq!(first["before"], json!({}));
        push["expect_revision"] = first["revision"].clone();
        push["selection"] = json!(["dns.ipv6", "mode"]);
        assert_eq!(call(&push)["status"], "pushed");
        push.as_object_mut().unwrap().remove("expect_revision");
        assert_eq!(call(&push)["changed"], false);
        let mut pull = push.clone();
        pull["selection"] = json!(["dns.ipv6"]);
        pull["local"] = json!(r#"{"dns.ipv6":false}"#);
        assert_eq!(call(&pull)["status"], "conflict");
        pull["storage"]["action"] = json!("pull");
        pull["local"] = json!("{}");
        let preview = call(&pull);
        assert_eq!(preview["selected"], json!({"dns.ipv6":false}));
        assert_eq!(preview["before"], json!({}));
        pull["expect_revision"] = preview["revision"].clone();
        let mut changed = pull.clone();
        changed["storage"]["username"] = json!("anotherAccount");
        assert_eq!(call(&changed)["status"], "conflict");
        changed = pull.clone();
        changed["context"] = json!("b".repeat(64));
        assert_eq!(call(&changed)["status"], "conflict");
        assert_eq!(call(&pull)["status"], "conflict");
        let mut review = pull.clone();
        review.as_object_mut().unwrap().remove("expect_revision");
        pull["expect_revision"] = call(&review)["revision"].clone();
        assert_eq!(call(&pull)["code"], "access_denied");
        pull["expect_revision"] = call(&review)["revision"].clone();
        let adopted = call(&pull);
        assert_eq!(adopted, json!({"applied":false, "status":"pulled", "selected":{"dns.ipv6":false}}));
        pull["expect_revision"] = call(&review)["revision"].clone();
        assert_eq!(call(&pull)["status"], "conflict");
        push["local"] = json!(r#"{"mode":"rule","dns.ipv6":false}"#);
        let update = call(&push);
        assert_eq!(update["before"], json!({"mode":"global","dns.ipv6":false}));
        push["expect_revision"] = update["revision"].clone();
        assert_eq!(call(&push)["status"], "conflict");
        push.as_object_mut().unwrap().remove("expect_revision");
        let update = call(&push);
        push["expect_revision"] = update["revision"].clone();
        assert_eq!(call(&push)["code"], "access_denied");
        push.as_object_mut().unwrap().remove("expect_revision");
        assert_eq!(call(&push)["changed"], false);
        peer.join().unwrap();
    }
}
