use cn_dataplane::{
    controller::{ControllerConfig, HttpControllerServer}, runtime::ProxyRuntime, Limits, MixedServer,
};
use cn_ir::network::{NetworkContext, NetworkKind};
use serde_json::Value;
use std::process::Command;
use tokio::{net::TcpListener, time::{timeout, Duration}, io::AsyncReadExt};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_cli_binds_review_to_guard_fault_and_stops_real_group_probe() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let profile = cn_ir::clash::import_clash_yaml(&format!(
        "proxies:\n  - {{name: local-leaf, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: auto, type: url-test, proxies: [local-leaf], url: 'http://127.0.0.1:8080/private-test', interval: 60}}\ndns: {{enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:5353'], direct-nameserver: ['127.0.0.1:5353']}}\nrules: ['MATCH,auto']",
        peer.local_addr().unwrap().port()
    )).unwrap();
    let dns = cn_dns::configured::SharedDns::from_config(&profile.dns).unwrap();
    let rt = ProxyRuntime::from_profile_with_dns(&profile, dns).unwrap();
    rt.set_network_scope(cn_dataplane::NetworkScope::LoopbackSandbox);
    let loopback = "127.0.0.1:0".parse().unwrap();
    let _mixed = MixedServer::bind_runtime(loopback, rt.clone(), Limits::default()).await.unwrap();
    let server = HttpControllerServer::bind(loopback, rt.clone(), ControllerConfig {
        allow_network_control: true, secret: Some("private-test-key".into()), ..Default::default()
    }).await.unwrap();
    let addr = server.local_addr().unwrap().to_string();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(server.serve(async move { let _ = rx.await; }));
    let run = |secret: &str, action: &str, prior: Option<&Value>, expect: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cn"));
        command.args(["network", "--http-controller", &addr, "--secret", secret, action]);
        if let Some(previous) = prior {
            command.args(["--revision", previous["revision"].as_str().unwrap()]);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.success(), expect, "{action}");
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("private-test") && !text.contains("local-leaf"));
        }
        if expect { serde_json::from_slice::<Value>(&output.stdout).unwrap() } else { Value::Null }
    };
    run("wrong", "status", None, false);
    let read = || run("private-test-key", "status", None, true);
    let change = |action: &str, prior: &Value, ok| run("private-test-key", action, Some(prior), ok);
    let idle = read();
    assert_eq!(idle["dns_mode"], "fake-ip");
    assert_eq!(idle["health_probes"], false);
    assert!(idle["saved_settings"].is_null());
    run("private-test-key", "start", None, false);
    let armed = change("arm", &idle, true);
    assert_eq!(armed["kill_switch"], true);
    change("start", &idle, false);
    let running = change("start", &armed, true);
    assert_eq!(running["health_probes"], true);
    let (mut socket, _) = timeout(Duration::from_secs(3), peer.accept()).await.unwrap().unwrap();
    let mut hello = [0; 3];
    timeout(Duration::from_secs(3), socket.read_exact(&mut hello)).await.unwrap().unwrap();
    assert_eq!(hello, [5, 1, 0]);
    let stopped = change("stop", &running, true);
    assert_eq!(stopped["health_probes"], false);
    assert_eq!(timeout(Duration::from_secs(3), socket.read(&mut hello)).await.unwrap().unwrap(), 0);
    rt.set_network_context(Some(NetworkContext { kind: Some(NetworkKind::Wifi), ..Default::default() }));
    change("start", &stopped, false);
    let again = change("start", &read(), true);
    rt.set_network_context(None);
    change("disarm", &again, false);
    let fault = read();
    assert_eq!(fault["health_probes"], false);
    assert_eq!(fault["kill_switch_tripped"], true);
    change("disarm", &fault, false);
    let restored = change("reset", &fault, true);
    assert_eq!(restored["kill_switch"], true);
    assert_eq!(restored["health_probes"], false);
    assert_eq!(change("disarm", &restored, true)["kill_switch"], false);
    tx.send(()).unwrap();
    worker.await.unwrap().unwrap();
}
