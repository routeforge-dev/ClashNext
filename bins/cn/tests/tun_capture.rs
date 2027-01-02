use cn_dataplane::{
    controller::{ControllerConfig, HttpControllerServer},
    runtime::ProxyRuntime,
    tun::UserspaceTunEngine,
};
use serde_json::Value;
use std::{fs, process::Command};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_capture_requires_consent_and_exports_only_authorized_udp_headers() {
    let profile = cn_ir::clash::import_clash_yaml("dns: {enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:5353'], direct-nameserver: ['127.0.0.1:5353']}\nrules: ['MATCH,REJECT']").unwrap();
    let runtime = ProxyRuntime::from_profile(&profile).unwrap();
    runtime.set_network_scope(cn_dataplane::NetworkScope::LoopbackSandbox);
    runtime.attach_tun_dns(&profile, cn_dns::configured::ConfiguredDns::for_tun(&profile.dns).unwrap());
    let engine = UserspaceTunEngine::start(runtime.clone(), 1500, &tokio::runtime::Handle::current()).unwrap();
    let server = HttpControllerServer::bind("127.0.0.1:0".parse().unwrap(), runtime.clone(), ControllerConfig {
        secret: Some("private-fixture".into()), allow_tun_capture: true, ..Default::default()
    }).await.unwrap();
    let addr = server.local_addr().unwrap().to_string();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(server.serve(async move { let _ = rx.await; }));
    let run = |secret: &str, args: &[&str], ok: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_cn")).args(["capture", "live", "--http-controller", &addr, "--secret", secret])
            .args(args).output().unwrap();
        assert_eq!(output.status.success(), ok);
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("private-fixture") && !text.contains("pcap_hex") && !text.contains("d4c3b2a1"));
        }
        if ok { serde_json::from_slice::<Value>(&output.stdout).unwrap() } else { Value::Null }
    };
    run("wrong", &["status"], false);
    let call = |args: &[&str], ok| run("private-fixture", args, ok);
    let idle = call(&["status"], true);
    assert_eq!(idle["status"], "idle");
    let revision = idle["revision"].as_str().unwrap();
    let active = call(&["start", "--peer", "192.0.2.53", "--port", "53", "--protocol", "udp", "--direction", "both", "--revision", revision], true);
    assert_eq!(active["status"], "recording");
    let id = active["revision"].as_str().unwrap();
    call(&["clear", "--revision", revision], false);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("headers.pcap");
    let export = ["export", "--revision", id, "--output", path.to_str().unwrap()];
    call(&export, false);
    assert!(!path.exists());
    // An isolated userspace packet queue: no OS tunnel, network interface or real domain.
    let question = b"CN\x01\0\0\x01\0\0\0\0\0\0\x06hidden\x04test\0\0\x01\0\x01";
    let mut packet = vec![0u8; 28 + question.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((28 + question.len()) as u16).to_be_bytes());
    packet[8..10].copy_from_slice(&[64, 17]);
    packet[12..20].copy_from_slice(&[192,0,2,2,192,0,2,53]);
    packet[20..24].copy_from_slice(&[0xc3,0x50,0,53]);
    packet[24..26].copy_from_slice(&((question.len()+8) as u16).to_be_bytes());
    packet[28..].copy_from_slice(question);
    let mut sum: u32 = packet[..20].chunks_exact(2).map(|s| u16::from_be_bytes([s[0],s[1]]) as u32).sum();
    while sum > 65535 { sum = (sum >> 16) + (sum & 65535); }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    engine.send_packet(&packet).unwrap();
    let mut reply = [0; 1500];
    let reply_len = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            match engine.recv_packet(&mut reply) {
                Ok(n) => break n,
                Err(cn_dataplane::tun::QueueError::Again) => tokio::task::yield_now().await,
                Err(_) => panic!("tunnel closed"),
            }
        }
    }).await.unwrap();
    let stopped = call(&["stop", "--revision", id], true);
    assert_eq!(stopped["packets"], 2);
    let saved = call(&export, true);
    assert_eq!(saved["status"], "saved");
    let original = fs::read(&path).unwrap();
    assert_eq!(original.len(), 24 + 2 * (16 + 28));
    assert_eq!(&original[40..68], &packet[..28]);
    assert_eq!(&original[84..], &reply[..28]);
    assert_eq!(&original[80..84], &(reply_len as u32).to_le_bytes());
    assert!(!original.windows(6).any(|x| x == b"hidden"));
    call(&export, false);
    assert_eq!(original, fs::read(&path).unwrap());
    assert_eq!(call(&["clear", "--revision", id], true)["status"], "idle");
    fs::remove_file(&path).unwrap();
    call(&export, false);
    assert!(!path.exists());
    drop(engine);
    call(&["status"], false);
    tx.send(()).unwrap();
    worker.await.unwrap().unwrap();
}
