use super::*;
use cn_dns::configured::SharedDns;
use cn_ir::clash::import_clash_yaml;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, IpRepr},
};
use tokio::{net::TcpListener, time::sleep};

const MTU: usize = 1500;
const WAIT: Duration = Duration::from_secs(5);
const DOMAIN: &str = "tun-test.example";
const HTTP_REQUEST: &[u8] = b"GET / HTTP/1.1
Host: tun-test.example

";
const HTTP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK
Content-Length: 4

pong";

fn dns_query(rr_type: u16) -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in DOMAIN.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&rr_type.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    query
}

async fn recv(engine: &UserspaceTunEngine) -> Vec<u8> {
    timeout(WAIT, async {
        let mut packet = vec![0; MTU];
        loop {
            match engine.recv_packet(&mut packet) {
                Ok(len) => {
                    packet.truncate(len);
                    return packet;
                }
                Err(QueueError::Again) => sleep(Duration::from_millis(2)).await,
                Err(err) => panic!("TUN receive failed: {err:?}"),
            }
        }
    })
    .await
    .expect("TUN produced no packet")
}

fn tcp_packet(key: FlowKey, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let ip = IpRepr::new(
        key.source.ip().into(),
        key.destination.ip().into(),
        IpProtocol::Tcp,
        20 + payload.len(),
        64,
    );
    let mut packet = vec![0; ip.buffer_len()];
    ip.emit(&mut packet, &ChecksumCapabilities::default());
    let tcp = &mut packet[ip.header_len()..];
    tcp[..2].copy_from_slice(&key.source.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&key.destination.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&16384u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    // Same pseudo-header length encoding for the TCP segment, with protocol six.
    let addresses = match (key.source.ip(), key.destination.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum_words(&s.octets()) + sum_words(&d.octets()),
        (IpAddr::V6(s), IpAddr::V6(d)) => sum_words(&s.octets()) + sum_words(&d.octets()),
        _ => unreachable!(),
    };
    let sum = checksum(addresses + 6 + tcp.len() as u32 + sum_words(tcp));
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    packet
}

fn tcp_reply(packet: &[u8], ingress: FlowKey) -> TcpPacket<&[u8]> {
    let ip = IpPacket::parse(packet).expect("valid IP reply");
    assert_eq!(ip.protocol, 6);
    let tcp = TcpPacket::new_checked(ip.payload).unwrap();
    assert_eq!(
        ip.flow(tcp.src_port(), tcp.dst_port()),
        FlowKey {
            source: ingress.destination,
            destination: ingress.source,
        }
    );
    assert!(tcp.verify_checksum(&ip.source.into(), &ip.destination.into()));
    tcp
}

async fn handshake(engine: &UserspaceTunEngine, key: FlowKey) -> (u32, u32) {
    let seq = 1000u32;
    engine
        .send_packet(&tcp_packet(key, seq, 0, 0x02, &[]))
        .unwrap();
    let syn_ack = recv(engine).await;
    let tcp = tcp_reply(&syn_ack, key);
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
    assert_eq!(tcp.ack_number().0 as u32, seq + 1);
    let ack = (tcp.seq_number().0 as u32).wrapping_add(1);
    engine
        .send_packet(&tcp_packet(key, seq + 1, ack, 0x10, &[]))
        .unwrap();
    (seq + 1, ack)
}

async fn request_response(engine: &UserspaceTunEngine, key: FlowKey, request: &[u8]) -> Vec<u8> {
    let (seq, mut ack) = handshake(engine, key).await;
    // Send the request and half-close; the upstream waits for this EOF to reply.
    engine
        .send_packet(&tcp_packet(key, seq, ack, 0x19, request))
        .unwrap();
    let final_seq = seq + request.len() as u32 + 1;
    let mut response = Vec::new();
    loop {
        let packet = recv(engine).await;
        let tcp = tcp_reply(&packet, key);
        assert!(!tcp.rst(), "upstream reset the TUN flow");
        if !tcp.payload().is_empty() || tcp.fin() {
            assert_eq!(tcp.seq_number().0 as u32, ack);
            assert_eq!(tcp.ack_number().0 as u32, final_seq);
            response.extend_from_slice(tcp.payload());
            ack = ack.wrapping_add(tcp.payload().len() as u32 + u32::from(tcp.fin()));
            engine
                .send_packet(&tcp_packet(key, final_seq, ack, 0x10, &[]))
                .unwrap();
            if tcp.fin() {
                return response;
            }
        }
    }
}

#[tokio::test]
async fn tun_dns_fake_ip_routes_dual_stack_tcp_over_socks5() {
    let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let profile = import_clash_yaml(&format!(
        "dns:
  enable: true
  listen: 127.0.0.1:0
  ipv6: true
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - {{name: edge, type: socks5, server: 127.0.0.1, port: {}}}
rules: ['DOMAIN,{DOMAIN},edge','MATCH,REJECT']
",
        socks.local_addr().unwrap().port(),
    ))
    .unwrap();
    let dns = cn_dns::configured::ConfiguredDns::for_tun(&profile.dns).unwrap();
    let runtime = ProxyRuntime::from_profile(&profile).unwrap();
    runtime.attach_tun_dns(&profile, dns.clone());
    let engine = UserspaceTunEngine::start(runtime, MTU as u16, &Handle::current()).unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = socks.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 5];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 3, DOMAIN.len() as u8]);
            let mut domain = vec![0; DOMAIN.len()];
            stream.read_exact(&mut domain).await.unwrap();
            assert_eq!(domain, DOMAIN.as_bytes());
            assert_eq!(stream.read_u16().await.unwrap(), 8080);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut http = Vec::new();
            stream.read_to_end(&mut http).await.unwrap();
            assert_eq!(http, HTTP_REQUEST);
            stream.write_all(HTTP_RESPONSE).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });

    for (client, nameserver, record_type) in [
        ("192.0.2.2:50000", "192.0.2.53:53", 1),
        ("[2001:2:0:1::2]:50000", "[2001:2:0:1::53]:53", 28),
    ] {
        let source: SocketAddr = client.parse().unwrap();
        let destination: SocketAddr = nameserver.parse().unwrap();
        let packet = encode_udp_reply(destination, source, &dns_query(record_type), MTU).unwrap();
        engine.send_packet(&packet).unwrap();
        let answer = recv(&engine).await;
        let (key, dns_answer) = IpPacket::parse(&answer).unwrap().udp().unwrap();
        assert_eq!(key.source, destination);
        assert_eq!(key.destination, source);
        assert_eq!(&dns_answer[..2], &[0x12, 0x34]);
        assert_eq!(word(dns_answer, 6), 1);
        let fake = if record_type == 1 {
            let bytes: [u8; 4] = dns_answer[dns_answer.len() - 4..].try_into().unwrap();
            IpAddr::V4(bytes.into())
        } else {
            let bytes: [u8; 16] = dns_answer[dns_answer.len() - 16..].try_into().unwrap();
            IpAddr::V6(bytes.into())
        };
        assert_eq!(dns.lookup_fake_ip_domain(fake).as_deref(), Some(DOMAIN));
        let http_key = FlowKey {
            source,
            destination: SocketAddr::new(fake, 8080),
        };
        assert_eq!(
            request_response(&engine, http_key, HTTP_REQUEST).await,
            HTTP_RESPONSE
        );
    }
    timeout(WAIT, server).await.unwrap().unwrap();

    let query = dns_query(1);
    let mut framed_query = (query.len() as u16).to_be_bytes().to_vec();
    framed_query.extend_from_slice(&query);
    let tcp_dns = FlowKey {
        source: "192.0.2.9:50001".parse().unwrap(),
        destination: "192.0.2.53:53".parse().unwrap(),
    };
    let response = request_response(&engine, tcp_dns, &framed_query).await;
    assert_eq!(usize::from(word(&response, 0)), response.len() - 2);
    assert_eq!(word(&response, 8), 1);
}

#[test]
fn udp_packet_validation_checks_lengths_and_ipv6_checksum() {
    let source: SocketAddr = "[2001:db8::9]:50000".parse().unwrap();
    let destination: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
    let mut packet = encode_udp_reply(destination, source, b"odd", MTU).unwrap();
    assert_eq!(IpPacket::parse(&packet).unwrap().udp().unwrap().1, b"odd");
    packet[46..48].fill(0);
    assert!(IpPacket::parse(&packet).unwrap().udp().is_none());
    assert!(IpPacket::parse(&packet[..packet.len() - 1]).is_none());
    assert!(encode_udp_reply(destination, source, &[0; MTU], MTU).is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn tun_dns_protection_denial_prevents_udp_egress() {
    let trap = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut profile = import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
    profile.dns.fake_ip_enabled = false;
    profile.dns.proxy_nameservers = vec![trap.local_addr().unwrap().to_string()];
    profile.dns.direct_nameservers = profile.dns.proxy_nameservers.clone();
    let runtime = ProxyRuntime::from_profile(&profile).unwrap();
    let dns = cn_dns::configured::ConfiguredDns::for_tun(&profile.dns).unwrap();
    runtime.attach_tun_dns(&profile, dns);
    let (calls, mut seen) = mpsc::channel(1);
    runtime.set_socket_protector(Some(Arc::new(move |fd| {
        let _ = calls.try_send(fd);
        Err(std::io::ErrorKind::PermissionDenied.into())
    })));
    let engine = UserspaceTunEngine::start(runtime, MTU as u16, &Handle::current()).unwrap();
    let packet = encode_udp_reply(
        "192.0.2.53:53".parse().unwrap(),
        "192.0.2.2:56000".parse().unwrap(),
        &dns_query(1),
        MTU,
    ).unwrap();
    engine.send_packet(&packet).unwrap();
    timeout(WAIT, seen.recv()).await.unwrap().unwrap();
    let mut buf = [0; 512];
    assert!(timeout(Duration::from_millis(100), trap.recv_from(&mut buf)).await.is_err());
}

#[tokio::test]
async fn kill_switch_discards_queued_tun_frames_and_restarts_the_same_udp_tuple() {
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = peer.local_addr().unwrap();
    let client = "192.0.2.2:56001".parse().unwrap();
    let packet = |bytes: &[u8]| encode_udp_reply(destination, client, bytes, MTU).unwrap();
    let profile = import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
    let rt = ProxyRuntime::from_profile(&profile).unwrap();
    rt.set_kill_switch(true);
    let engine = UserspaceTunEngine::start(rt.clone(), MTU as u16, &Handle::current()).unwrap();
    let mut buf = [0; MTU];
    timeout(WAIT, async {
        engine.send_packet(&packet(b"first")).unwrap();
        let (n, source) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"first");
        peer.send_to(b"old reply", source).await.unwrap();
        while engine.output.lock().packets.is_empty() { tokio::task::yield_now().await; }
        // No yield between queueing and resetting: the actor sees both events together.
        engine.send_packet(&packet(b"queued")).unwrap();
        rt.trip_kill_switch("lost route");
        engine.send_packet(&packet(b"blocked")).unwrap();
        rt.reset_kill_switch();
        assert_eq!(engine.recv_packet(&mut buf), Err(QueueError::Again));
        engine.send_packet(&packet(b"new")).unwrap();
        let (n, source) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"new");
        peer.send_to(b"fresh", source).await.unwrap();
        let reply = recv(&engine).await;
        assert_eq!(IpPacket::parse(&reply).unwrap().udp().unwrap().1, b"fresh");
        engine.send_packet(&packet(b"before disconnect")).unwrap();
        rt.voluntary_disconnect();
        assert!(!rt.kill_switch_tripped());
        engine.send_packet(&packet(b"after disconnect")).unwrap();
        let (n, _) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"after disconnect");
    }).await.unwrap();
}

#[tokio::test]
async fn kill_switch_rejects_both_dns_transports_before_tun_admission() {
    let profile = import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
    let rt = ProxyRuntime::from_profile(&profile).unwrap();
    rt.set_kill_switch(true);
    let (output, mut replies) = mpsc::channel(8);
    let mut stack = Stack::new(rt.clone(), MTU, output).unwrap();
    rt.trip_kill_switch("dns unavailable");
    for (source, destination, kind) in [("192.0.2.2:56001", "192.0.2.53:53", 1),
        ("[2001:db8::2]:56001", "[2001:db8::53]:53", 28)] {
        let key = FlowKey { source: source.parse().unwrap(), destination: destination.parse().unwrap() };
        stack.ingress(tcp_packet(key, 42, 0, 0x02, &[]));
        stack.ingress(encode_udp_reply(key.destination, key.source, &dns_query(kind), MTU).unwrap());
    }
    assert!(stack.tcp.is_empty() && stack.udp.is_empty());
    assert!(matches!(replies.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    assert_eq!(rt.snapshot().rejected_connections, 4);
}

#[tokio::test]
async fn drop_group_discards_syn_and_udp_before_allocating_flows() {
    let profile = import_clash_yaml("proxy-groups: [{name: Block, type: select, proxies: [REJECT-DROP, REJECT]}]\nrules: ['MATCH,Block']").unwrap();
    let rt = ProxyRuntime::from_profile(&profile).unwrap();
    let dns = SharedDns::from_config(&profile.dns).unwrap();
    rt.attach_tun_dns(&profile, dns.clone());
    let (output, mut received) = mpsc::channel(8);
    let mut stack = Stack::new(rt.clone(), MTU, output).unwrap();
    let key = FlowKey {
        source: "192.0.2.2:56001".parse().unwrap(),
        destination: "192.0.2.53:53".parse().unwrap(),
    };
    let syn = tcp_packet(key, 42, 0, 0x02, &[]);
    let packet = encode_udp_reply(key.destination, key.source, &dns_query(1), MTU).unwrap();
    for _ in 0..8 {
        stack.ingress(syn.clone());
        stack.ingress(packet.clone());
    }
    assert!(stack.tcp.is_empty() && stack.udp.is_empty());
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(rt.snapshot().rejected_connections, 16);
    assert_eq!(dns.fake_ip_count(), 0);
    rt.select_group("Block", "REJECT").unwrap();
    assert!(!rt.drop_tun_open(key.destination, key.source.port(), "tcp"));
}
