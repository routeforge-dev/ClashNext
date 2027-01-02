use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(10);

struct Daemon(Child);
impl Daemon {
    fn stop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_cn(args: &[&str]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cn {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn run_cn_json(args: &[&str]) -> Value {
    let out = run_cn(args);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from cn {args:?}: {e}\nraw: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn spawn_test_peers() -> (SocketAddr, SocketAddr, SocketAddr, mpsc::Sender<()>) {
    let origin_std = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    origin_std.set_nonblocking(true).unwrap();
    let origin_addr = origin_std.local_addr().unwrap();

    let s1_std = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s1_std.set_nonblocking(true).unwrap();
    let s1_addr = s1_std.local_addr().unwrap();

    let s2_std = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s2_std.set_nonblocking(true).unwrap();
    let s2_addr = s2_std.local_addr().unwrap();

    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let origin = tokio::net::TcpListener::from_std(origin_std).unwrap();
            let s1 = tokio::net::TcpListener::from_std(s1_std).unwrap();
            let s2 = tokio::net::TcpListener::from_std(s2_std).unwrap();

            async fn serve_socks5_loopback(listener: tokio::net::TcpListener) {
                while let Ok((mut c, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut greet = [0u8; 2];
                        if c.read_exact(&mut greet).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; usize::from(greet[1])];
                        if c.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        if c.write_all(&[5, 0]).await.is_err() {
                            return;
                        }
                        let mut hdr = [0u8; 4];
                        if c.read_exact(&mut hdr).await.is_err() || hdr[1] != 1 {
                            return;
                        }
                        let skip_host = match hdr[3] {
                            1 => 4,
                            4 => 16,
                            3 => match c.read_u8().await {
                                Ok(len) => usize::from(len),
                                Err(_) => return,
                            },
                            _ => return,
                        };
                        let mut host_bytes = vec![0u8; skip_host];
                        if c.read_exact(&mut host_bytes).await.is_err() {
                            return;
                        }
                        let Ok(port) = c.read_u16().await else {
                            return;
                        };
                        let Ok(mut upstream) =
                            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
                        else {
                            let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                            return;
                        };
                        if c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut upstream).await;
                    });
                }
            }

            tokio::spawn(serve_socks5_loopback(s1));
            tokio::spawn(serve_socks5_loopback(s2));

            tokio::spawn(async move {
                while let Ok((mut s, _)) = origin.accept().await {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 512];
                        loop {
                            let Ok(n) = s.read(&mut chunk).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        let req = String::from_utf8_lossy(&buf);
                        if req.starts_with("GET /exit-json ") {
                            let body =
                                r#"{"ip":"203.0.113.88","country_code":"JP","asn":"AS2516 KDDI"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                            let _ = s.shutdown().await;
                        } else if req.starts_with("GET /hold ") {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\nHOLD-READY",
                                )
                                .await;
                            let _ = s.flush().await;
                            let mut sink = [0u8; 64];
                            while let Ok(n) = s.read(&mut sink).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        } else {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = s.shutdown().await;
                        }
                    });
                }
            });

            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
    });

    (origin_addr, s1_addr, s2_addr, stop_tx)
}

fn write_profiles(
    dir: &Path,
    s1_port: u16,
    s2_port: u16,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let old_path = dir.join("old.yaml");
    let new_path = dir.join("new.yaml");

    fs::write(
        &old_path,
        format!(
            "\
mixed-port: 0
proxies:
  - {{ name: s1-entry, type: socks5, server: 127.0.0.1, port: {s1_port} }}
proxy-groups:
  - {{ name: Main, type: select, proxies: [s1-entry, DIRECT] }}
rules:
  - DOMAIN-SUFFIX,corp.test,DIRECT
  - MATCH,REJECT
"
        ),
    )
    .unwrap();

    fs::write(
        &new_path,
        format!(
            "\
mixed-port: 0
secret: s31-secret
proxies:
  - {{ name: s1-entry, type: socks5, server: 127.0.0.1, port: {s1_port} }}
  - {{ name: s2-chained, type: socks5, server: 127.0.0.1, port: {s2_port}, dialer-proxy: s1-entry }}
proxy-groups:
  - {{ name: Main, type: select, proxies: [s2-chained, s1-entry, DIRECT] }}
rules:
  - DOMAIN-SUFFIX,corp.test,Main
  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve
  - MATCH,REJECT
"
        ),
    )
    .unwrap();

    (old_path, new_path)
}

#[test]
fn profile_diff_reports_duplicate_replacement_without_printing_private_lines() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("before.yaml");
    let new = dir.path().join("after.yaml");
    let a = "DOMAIN,private.test,DIRECT";
    let b = "DOMAIN,other.test,REJECT";
    fs::write(&old, format!("rules: ['{a}', '{a}', '{b}', 'MATCH,DIRECT']\n")).unwrap();
    fs::write(&new, format!("rules: ['{a}', '{b}', '{b}', 'MATCH,DIRECT']\n")).unwrap();
    let args = ["profile", "diff", "--old", old.to_str().unwrap(), "--new", new.to_str().unwrap()];
    let text = String::from_utf8(run_cn(&args).stdout).unwrap();
    assert!(text.contains("4 -> 4 (equal=false, order_changed=false, content_changed=true)"));
    assert!(!text.contains("private.test") && !text.contains("other.test"));
    let report = run_cn_json(&[&args[..], &["--json"]].concat());
    assert_eq!(report["rules"]["added_lines"], serde_json::json!([b]));
    assert_eq!(report["rules"]["removed_lines"], serde_json::json!([a]));
}

#[test]
fn contract_v2_cli_commands_trace_probe_diff_and_live_telemetry_work_end_to_end() {
    let (origin_addr, s1_addr, s2_addr, stop_peers) = spawn_test_peers();
    let dir = tempfile::tempdir().unwrap();
    let (old_profile, new_profile) = write_profiles(dir.path(), s1_addr.port(), s2_addr.port());
    let old_str = old_profile.to_str().unwrap();
    let new_str = new_profile.to_str().unwrap();

    // 1. `cn profile diff` (JSON & human)
    let diff_json = run_cn_json(&[
        "profile",
        "diff",
        "--old",
        old_str,
        "--new",
        new_str,
        "--target",
        "stream.corp.test",
        "--json",
    ]);
    assert_eq!(diff_json["schema_version"], 3);
    assert_eq!(diff_json["origin"], "offline_profile");
    assert_eq!(diff_json["status"], "ok");
    assert_eq!(diff_json["nodes"]["added"][0]["name"], "s2-chained");
    assert_eq!(diff_json["target_changes"][0]["target"], "stream.corp.test");
    assert_eq!(diff_json["target_changes"][0]["old_final_action"], "direct");
    assert_eq!(diff_json["target_changes"][0]["new_final_action"], "proxy");

    let diff_human = String::from_utf8(
        run_cn(&[
            "profile",
            "diff",
            "--old",
            old_str,
            "--new",
            new_str,
            "--target",
            "stream.corp.test",
        ])
        .stdout,
    )
    .unwrap();
    assert!(diff_human.contains("[ESTIMATED / 预计]"));

    // 2. Offline `cn trace` (`origin == "offline_profile"`, `[ESTIMATED / 预计]`)
    let trace_off = run_cn_json(&[
        "trace",
        "stream.corp.test",
        "--profile",
        new_str,
        "--port",
        "443",
        "--json",
    ]);
    assert_eq!(trace_off["schema_version"], 3);
    assert_eq!(trace_off["origin"], "offline_profile");
    assert_eq!(trace_off["dns_step"]["status"], "estimated");
    assert_eq!(trace_off["rule_step"]["rule_index"], 0);
    assert_eq!(trace_off["outbound_chain"][0]["node"], "s1-entry");
    assert_eq!(trace_off["outbound_chain"][1]["node"], "s2-chained");
    assert_eq!(trace_off["final_action"], "proxy");

    let trace_off_human =
        String::from_utf8(run_cn(&["trace", "stream.corp.test", "--profile", new_str]).stdout)
            .unwrap();
    assert!(trace_off_human.contains("[ESTIMATED / 预计]"));
    assert!(trace_off_human.contains("offline_profile"));
    assert!(trace_off_human.contains("estimated"));

    // 3. Spawn live `cn proxy serve --sandbox-loopback --control 127.0.0.1:0 --http-controller 127.0.0.1:0`
    let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "proxy",
            "serve",
            "--sandbox-loopback",
            "--control",
            "127.0.0.1:0",
            "--http-controller",
            "127.0.0.1:0",
            "--profile",
            new_str,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let ctrl_str = ready["control"].as_str().unwrap().to_owned();
    let http_str = format!("http://{}", ready["http_controller"].as_str().unwrap());

    // Initially routable does not mean measured. A route lookup isn't a probe.
    let before = run_cn_json(&["trace", "stream.corp.test", "--control", &ctrl_str, "--json"]);
    let chain = before["outbound_chain"].as_array().unwrap();
    assert_eq!(chain.len(), 2);
    assert!(chain.iter().all(|hop| hop.get("healthy") == Some(&Value::Null)));
    let readings = || String::from_utf8(run_cn(&["nodes", "--control", &ctrl_str]).stdout).unwrap();
    let nodes = readings();
    assert!(!nodes.contains('\x1b'));
    assert_eq!(nodes.lines().skip(1).filter(|line| line.split_whitespace().nth(2) == Some("未采样")).count(), 2);

    // 4. `cn latency` with `--exit-url` against the live daemon, recording 4-metric health into `cn nodes`!
    let probe_url = format!("http://{origin_addr}/generate_204");
    let exit_url = format!("http://{origin_addr}/exit-json");
    let lat_doc = run_cn_json(&[
        "latency",
        "--control",
        &ctrl_str,
        "--proxy",
        "s2-chained",
        "--url",
        &probe_url,
        "--exit-url",
        &exit_url,
    ]);
    let s2_lat = &lat_doc["results"]["s2-chained"];
    assert_eq!(s2_lat["name"], "s2-chained");
    assert_eq!(s2_lat["ok"], true);
    assert!(s2_lat["handshake_rtt_ms"].as_u64().unwrap() >= 1);
    assert!(s2_lat["delay_ms"].as_u64().unwrap() >= 1);
    assert_eq!(s2_lat["exit"]["exit_ip"], "203.0.113.88");
    assert_eq!(s2_lat["exit"]["country_code"], "JP");
    assert_eq!(s2_lat["exit"]["asn"], "AS2516 KDDI");

    let lat_human = String::from_utf8(
        run_cn(&[
            "latency",
            "--http-controller",
            &http_str,
            "--secret",
            "s31-secret",
            "--proxy",
            "s2-chained",
            "--url",
            &probe_url,
            "--exit-url",
            &exit_url,
            "--human",
        ])
        .stdout,
    )
    .unwrap();
    assert!(lat_human.contains("203.0.113.88"));

    let nodes_doc = run_cn_json(&[
        "nodes",
        "--http-controller",
        &http_str,
        "--secret",
        "s31-secret",
        "--json",
    ]);
    assert_eq!(nodes_doc["schema_version"], 3);
    let s2_node = &nodes_doc["nodes"]["s2-chained"];
    assert_eq!(s2_node["healthy"], true);
    assert!(s2_node["handshake_rtt_ms"].as_u64().is_some());
    assert!(s2_node["probe_rtt_ms"].as_u64().is_some());
    assert!(s2_node["ewma_rtt_ms"].as_u64().is_some());
    assert!(s2_node["last_sample_unix_ms"].as_u64().is_some());
    assert_eq!(s2_node["exit_observation"]["exit_ip"], "203.0.113.88");
    assert_eq!(s2_node["exit_observation"]["country_code"], "JP");
    assert_eq!(s2_node["exit_observation"]["asn"], "AS2516 KDDI");
    // A successful active probe is not a sample of passive connection health.
    assert!(s2_node["success_ewma_ppm"].is_null());
    assert!(s2_node["disconnect_count"].is_null());
    let measured = readings();
    let row = measured.lines().find(|row| row.starts_with("s2-chained")).unwrap();
    assert_eq!(row.split_whitespace().nth(2), Some("up"));

    // 5. Open a live SOCKS5 stream through `proxy_addr` -> `Main` -> `s2-chained` (via `s1-entry`) -> `origin_addr`
    let mut held = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
    held.set_read_timeout(Some(WAIT)).unwrap();
    held.set_write_timeout(Some(WAIT)).unwrap();
    held.write_all(&[5, 1, 0]).unwrap();
    let mut greet = [0u8; 2];
    held.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [5, 0]);
    let host_b = b"stream.corp.test";
    let mut sreq = vec![5, 1, 0, 3, host_b.len() as u8];
    sreq.extend_from_slice(host_b);
    sreq.extend_from_slice(&origin_addr.port().to_be_bytes());
    held.write_all(&sreq).unwrap();
    let mut rep = [0u8; 10];
    held.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0);

    held.write_all(b"GET /hold HTTP/1.1\r\nHost: stream.corp.test\r\n\r\n")
        .unwrap();
    let mut banner = Vec::new();
    let mut byte = [0u8; 1];
    while !banner.ends_with(b"HOLD-READY") {
        held.read_exact(&mut byte).unwrap();
        banner.push(byte[0]);
    }
    thread::sleep(Duration::from_millis(20));

    // 6. Inspect `cn connections`, `cn trace` (live target + `--id`), `cn status`, and `cn traffic`
    let conns_doc = run_cn_json(&[
        "connections",
        "--control",
        &ctrl_str,
        "--filter",
        "stream.corp",
        "--sort",
        "rate",
        "--json",
    ]);
    let conn_list = conns_doc["connections"].as_array().unwrap();
    assert_eq!(conn_list.len(), 1);
    let conn_id = conn_list[0]["id"].as_u64().unwrap();
    let conn_id_str = conn_id.to_string();
    assert_eq!(conn_list[0]["host"], "stream.corp.test");
    assert_eq!(conn_list[0]["selected_node"], "s2-chained");
    assert_eq!(conn_list[0]["chains"][0], "s2-chained");
    assert!(conn_list[0]["fallback_reason"].is_null());
    assert_eq!(conn_list[0]["exit_observation"]["country_code"], "JP");
    assert!(conn_list[0]["upload"].as_u64().unwrap() > 0);
    assert!(conn_list[0]["download"].as_u64().unwrap() > 0);
    assert!(
        conn_list[0]["upload_bps"].as_u64().unwrap() > 0
            || conn_list[0]["download_bps"].as_u64().unwrap() > 0
    );

    let trace_live = run_cn_json(&[
        "trace",
        "stream.corp.test",
        "--http-controller",
        &http_str,
        "--secret",
        "s31-secret",
        "--port",
        &origin_addr.port().to_string(),
        "--json",
    ]);
    assert_eq!(trace_live["origin"], "live_runtime");
    assert_eq!(trace_live["outbound_chain"][0]["node"], "s1-entry");
    assert_eq!(trace_live["outbound_chain"][1]["node"], "s2-chained");

    let trace_live_human =
        String::from_utf8(run_cn(&["trace", "stream.corp.test", "--control", &ctrl_str]).stdout)
            .unwrap();
    assert!(trace_live_human.contains("[ESTIMATED / 预计]"));
    assert!(trace_live_human.contains("live_runtime"));
    assert!(trace_live_human.contains("Main (select) -> s2-chained"));

    let trace_by_id = run_cn_json(&[
        "trace",
        "--id",
        &conn_id_str,
        "--control",
        &ctrl_str,
        "--json",
    ]);
    assert_eq!(trace_by_id["origin"], "live_runtime");
    assert_eq!(trace_by_id["input"]["connection_id"], conn_id);
    assert_eq!(trace_by_id["input"]["domain"], "stream.corp.test");
    assert_eq!(trace_by_id["group_hops"][0]["group"], "Main");
    assert_eq!(trace_by_id["group_hops"][0]["selected"], "s2-chained");
    assert_eq!(trace_by_id["final_action"], "proxy");
    let observed = run_cn(&["trace", "--id", &conn_id_str, "--control", &ctrl_str]);
    assert!(String::from_utf8_lossy(&observed.stdout).contains("[OBSERVED / 已观测]"));
    let policy = run_cn_json(&["test", "trace", "stream.corp.test", "--control", &ctrl_str, "--redacted"]);
    let actual = run_cn_json(&["test", "trace", "--id", &conn_id_str, "--control", &ctrl_str, "--redacted"]);
    assert_eq!(policy["source"], "runtime_policy");
    assert_eq!(actual["source"], "connection");
    for report in [policy, actual] {
        assert_eq!(report["action"], "proxy");
        assert_eq!(report["rule_index"], 0);
        assert_eq!(report["group_hops"], 1);
        assert_eq!(report["outbound_hops"], 2);
        let text = report.to_string();
        for private in ["stream.corp", "Main", "s2-chained", "s1-entry", "connection_id", "127.0.0.1", "203.0.113.88"] {
            assert!(!text.contains(private));
        }
    }

    let status_doc = run_cn_json(&[
        "status",
        "--http-controller",
        &http_str,
        "--secret",
        "s31-secret",
        "--json",
    ]);
    assert_eq!(status_doc["schema_version"], 3);
    assert_eq!(status_doc["capabilities"]["takeover"]["local_port"], true);
    assert_eq!(status_doc["takeover"]["mode"], "local_port");
    assert_eq!(
        status_doc["takeover"]["available"],
        serde_json::json!(["local_port"])
    );
    assert_eq!(status_doc["takeover"]["proxy_listening"], true);
    assert_eq!(status_doc["counts"]["active_connections"], 1);
    assert_eq!(status_doc["nodes"]["s2-chained"]["success_ewma_ppm"], 1_000_000);
    assert_eq!(status_doc["nodes"]["s2-chained"]["disconnect_count"], 0);
    assert_eq!(status_doc["rule_hits"]["0"], 1);
    assert_eq!(status_doc["rule_targets"]["0"], "Main");
    assert_eq!(status_doc["rule_kinds"]["0"], conn_list[0]["rule_kind"]);
    assert!(
        status_doc["counts"]["proxied_connections"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(!status_doc.to_string().contains("s31-secret"));

    let status_human =
        String::from_utf8(run_cn(&["status", "--control", &ctrl_str]).stdout).unwrap();
    assert!(status_human.contains("[OBSERVED / 已观测]"));

    let traffic_doc = run_cn_json(&["traffic", "--control", &ctrl_str, "--json"]);
    assert!(traffic_doc["bytes_uploaded"].as_u64().unwrap() > 0);
    assert!(traffic_doc["bytes_downloaded"].as_u64().unwrap() > 0);
    assert!(!traffic_doc["history"].as_array().unwrap().is_empty());
    assert!(traffic_doc["up_bps"].is_u64() && traffic_doc["down_bps"].is_u64());
    let daily = &traffic_doc["daily"];
    assert!(daily["from_unix_ms"].as_u64().unwrap() > 0);
    let days = daily["days"].as_array().unwrap();
    assert_eq!(days.last().unwrap()["date"], daily["date"]);
    assert_eq!(daily["hourly"].as_array().unwrap().len(), 24);
    let observed = daily["observed_hours"].as_u64().unwrap();
    assert!((1..(1 << 24)).contains(&observed));
    for (hour, pair) in daily["hourly"].as_array().unwrap().iter().enumerate() {
        if pair["uploaded"] != 0 || pair["downloaded"] != 0 {
            assert_ne!(observed & (1 << hour), 0, "traffic in unobserved hour {hour}");
        }
    }
    for key in ["uploaded", "downloaded"] {
        for buckets in ["hourly", "routes"] {
            let total: u64 = daily[buckets].as_array().unwrap().iter()
                .map(|row| row[key].as_u64().unwrap()).sum();
            assert_eq!(daily[key], total);
        }
        assert_eq!(days.last().unwrap()[key], daily[key]);
    }
    // A fresh daemon may straddle local midnight; never charge yesterday to today.
    if days.len() == 1 {
        let observed = daily["routes"].as_array().unwrap().iter()
            .find(|r| r["node"] == "s2-chained").unwrap();
        assert_eq!(observed["policy"], "Main");
        assert_eq!(observed["country_code"], "JP");
        assert!(observed["uploaded"].as_u64().unwrap() > 0);
        assert!(observed["downloaded"].as_u64().unwrap() > 0);
    }
    let serialized = daily.to_string();
    for private in ["stream.corp.test", "203.0.113.88", "s31-secret"] {
        assert!(!serialized.contains(private));
    }

    // 7. Exercise `cn groups` and `cn mode` over both controllers
    let grp_sel = run_cn_json(&[
        "groups",
        "--select",
        "Main",
        "s1-entry",
        "--http-controller",
        &http_str,
        "--secret",
        "s31-secret",
        "--json",
    ]);
    assert_eq!(grp_sel["selected"]["now"], "s1-entry");
    assert!(grp_sel["groups"]["GLOBAL"].is_object());
    let held_doc = run_cn_json(&["connections", "--control", &ctrl_str, "--json"]);
    let held_conn = &held_doc["connections"][0];
    assert_eq!(held_conn["id"], conn_id);
    assert_eq!(held_conn["selected_node"], "s2-chained");
    assert_eq!(held_conn["chains"][0], "s2-chained");
    assert!(held_conn["fallback_reason"].is_null());

    let grp_human = String::from_utf8(
        run_cn(&[
            "groups",
            "--group",
            "Main",
            "--select",
            "s2-chained",
            "--control",
            &ctrl_str,
        ])
        .stdout,
    )
    .unwrap();
    assert!(grp_human.contains("Selected: Main -> s2-chained"));

    let mode_set = run_cn_json(&["mode", "global", "--control", &ctrl_str, "--json"]);
    assert_eq!(mode_set["previous_mode"], "rule");
    assert_eq!(mode_set["mode"], "global");
    assert_eq!(mode_set["changed"], true);

    let mode_get = run_cn_json(&[
        "mode",
        "--http-controller",
        &http_str,
        "--secret",
        "s31-secret",
        "--json",
    ]);
    assert_eq!(mode_get["mode"], "global");

    let mode_back = String::from_utf8(
        run_cn(&[
            "mode",
            "rule",
            "--http-controller",
            &http_str,
            "--secret",
            "s31-secret",
        ])
        .stdout,
    )
    .unwrap();
    assert!(mode_back.contains("global -> rule"));

    // 8. Terminate the active stream via `cn connections --close <ID>`
    let close_doc = run_cn_json(&[
        "connections",
        "--close",
        &conn_id_str,
        "--http-controller",
        &http_str,
        "--secret",
        "s31-secret",
        "--json",
    ]);
    assert_eq!(close_doc["closed_id"], conn_id);
    assert_eq!(held.read(&mut [0u8; 16]).unwrap_or(0), 0);
    let after = run_cn_json(&[
        "traffic", "--http-controller", &http_str, "--secret", "s31-secret", "--json",
    ]);
    if after["daily"]["date"] == daily["date"] {
        assert_eq!(after["daily"]["routes"], daily["routes"]);
        assert_eq!(after["daily"]["hourly"], daily["hourly"]);
    }

    daemon.stop();
    let _ = stop_peers.send(());
}
