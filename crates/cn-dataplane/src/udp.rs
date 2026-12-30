//! Single request/reply UDP exchange for loopback services and userspace L3 IPv4+UDP packet routing.
use crate::{
    packet::{Datagram, PacketError},
    runtime::ProxyRuntime,
    Host, Reply, Request,
};
use cn_rules::{Decision, Query, RuleTable};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

#[derive(Debug)]
pub enum ExchangeError {
    Packet(PacketError),
    Denied,
    Timeout,
    Io(io::Error),
}

pub async fn exchange_loopback(
    frame: &[u8],
    service: SocketAddrV4,
    rules: &RuleTable,
    mtu: u16,
    deadline: Duration,
) -> Result<Vec<u8>, ExchangeError> {
    let d = Datagram::parse(frame).map_err(ExchangeError::Packet)?;
    if frame.len() > usize::from(mtu) {
        return Err(ExchangeError::Packet(PacketError::TooLarge));
    }
    if !service.ip().is_loopback() || service.port() == 0 || d.destination != service {
        return Err(ExchangeError::Denied);
    }
    let decision = rules.evaluate(&Query {
        destination: Some((*service.ip()).into()),
        dst_port: Some(service.port()),
        src_port: Some(d.source.port()),
        src_ip: Some((*d.source.ip()).into()),
        network: Some("udp"),
        ..Default::default()
    });
    if !matches!(
        decision,
        Decision::Matched {
            target: "DIRECT",
            ..
        }
    ) {
        return Err(ExchangeError::Denied);
    }
    timeout(deadline, async {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(ExchangeError::Io)?;
        sock.connect(service).await.map_err(ExchangeError::Io)?;
        sock.send(d.payload).await.map_err(ExchangeError::Io)?;
        // An extra byte distinguishes an oversized/truncated response from an exact fit.
        let mut data = vec![0; usize::from(mtu) - 28 + 1];
        let len = sock.recv(&mut data).await.map_err(ExchangeError::Io)?;
        d.reply(&data[..len], usize::from(mtu))
            .map_err(ExchangeError::Packet)
    })
    .await
    .map_err(|_| ExchangeError::Timeout)?
}

pub async fn exchange_runtime(
    frame: &[u8],
    runtime: &ProxyRuntime,
    mtu: u16,
    deadline: Duration,
) -> Result<Vec<u8>, ExchangeError> {
    let d = Datagram::parse(frame).map_err(ExchangeError::Packet)?;
    if frame.len() > usize::from(mtu) {
        return Err(ExchangeError::Packet(PacketError::TooLarge));
    }
    if d.destination.port() == 0 {
        return Err(ExchangeError::Denied);
    }
    let req = Request {
        host: Host::Ip(IpAddr::V4(*d.destination.ip())),
        port: d.destination.port(),
    };
    let reply_payload = timeout(
        deadline,
        runtime.exchange_udp_datagram(req, d.source.port(), d.payload, deadline),
    )
    .await
    .map_err(|_| ExchangeError::Timeout)?
    .map_err(|reply| match reply {
        Reply::NotAllowed | Reply::CommandNotSupported => ExchangeError::Denied,
        _ => ExchangeError::Io(io::Error::other("UDP upstream exchange failed")),
    })?;
    d.reply(&reply_payload, usize::from(mtu))
        .map_err(ExchangeError::Packet)
}
#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::clash::import_clash_yaml;
    const WAIT: Duration = Duration::from_secs(3);
    fn table(target: &str) -> RuleTable {
        RuleTable::compile(
            &import_clash_yaml(&format!("rules: ['NETWORK,udp,{target}']"))
                .unwrap()
                .rules,
        )
        .unwrap()
    }
    fn request(service: SocketAddrV4) -> Vec<u8> {
        Datagram {
            source: service,
            destination: "192.0.2.10:55000".parse().unwrap(),
            payload: &[],
        }
        .reply(b"ping", 1500)
        .unwrap()
    }
    async fn listener() -> (UdpSocket, SocketAddrV4) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port());
        (socket, address)
    }
    #[tokio::test]
    async fn forwards_one_datagram_and_reconstructs_reply() {
        let (sock, service) = listener().await;
        let echo = tokio::spawn(async move {
            let mut buf = [0; 16];
            let (n, addr) = sock.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            sock.send_to(b"pong!", addr).await.unwrap();
        });
        let bytes = exchange_loopback(&request(service), service, &table("DIRECT"), 1500, WAIT)
            .await
            .unwrap();
        let reply = Datagram::parse(&bytes).unwrap();
        assert_eq!(reply.source, service);
        assert_eq!(reply.destination, "192.0.2.10:55000".parse().unwrap());
        assert_eq!(reply.payload, b"pong!");
        echo.await.unwrap();
    }
    #[tokio::test]
    async fn denied_route_does_not_send() {
        let (socket, service) = listener().await;
        assert!(matches!(
            exchange_loopback(&request(service), service, &table("REJECT"), 1500, WAIT).await,
            Err(ExchangeError::Denied)
        ));
        assert_eq!(
            socket.try_recv(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    #[tokio::test]
    async fn refuses_truncated_reply() {
        let (sock, service) = listener().await;
        let response = tokio::spawn(async move {
            let (_, addr) = sock.recv_from(&mut [0; 8]).await.unwrap();
            sock.send_to(&[42; 100], addr).await.unwrap();
        });
        assert!(matches!(
            exchange_loopback(&request(service), service, &table("DIRECT"), 32, WAIT).await,
            Err(ExchangeError::Packet(PacketError::TooLarge))
        ));
        response.await.unwrap();
    }
    #[tokio::test]
    async fn kill_switch_cancels_pending_l3_and_rejects_udp_before_dispatch() {
        let (socket, service) = listener().await;
        let profile = import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
        let rt = ProxyRuntime::from_profile(&profile).unwrap();
        rt.set_kill_switch(true);
        let frame = request(service);
        let mut buf = [0; 32];
        let pending = exchange_runtime(&frame, &rt, 1500, WAIT);
        tokio::pin!(pending);
        tokio::select! {
            result = &mut pending => panic!("unexpected early reply: {result:?}"),
            incoming = socket.recv_from(&mut buf) => assert_eq!(incoming.unwrap().0, 4),
        }
        rt.trip_kill_switch("offline");
        assert!(matches!(exchange_runtime(&frame, &rt, 1500, WAIT).await, Err(ExchangeError::Denied)));
        let direct = Request { host: Host::Ip((*service.ip()).into()), port: service.port() };
        assert!(matches!(rt.dispatch_udp_datagram(direct, 53000, b"blocked", WAIT).await, Err(Reply::NotAllowed)));
        rt.reset_kill_switch();
        assert!(matches!(pending.await, Err(ExchangeError::Denied)));
        assert_eq!(socket.try_recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let echo = async {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            socket.send_to(b"new", peer).await.unwrap();
        };
        let (reply, ()) = timeout(WAIT, async { tokio::join!(exchange_runtime(&frame, &rt, 1500, WAIT), echo) }).await.unwrap();
        assert_eq!(Datagram::parse(&reply.unwrap()).unwrap().payload, b"new");
    }

    #[tokio::test]
    async fn cancelled_reply_wait_still_charges_direct_upload_to_selected_group() {
        let (socket, service) = listener().await;
        let profile = import_clash_yaml(
            "proxy-groups:\n  - {name: Local, type: select, proxies: [DIRECT]}\nrules: ['MATCH,Local']",
        )
        .unwrap();
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let frame = request(service);
        let mut buf = [0; 16];
        tokio::select! {
            result = exchange_runtime(&frame, &runtime, 1500, WAIT) => panic!("{result:?}"),
            result = socket.recv_from(&mut buf) => {
                let (n, _) = result.unwrap();
                assert_eq!(&buf[..n], b"ping");
            }
        }
        let snapshot = runtime.snapshot_v2_typed(false);
        assert_eq!(snapshot.rule_hits.get(&0), Some(&1));
        let daily = snapshot.traffic.daily.unwrap();
        let [route] = daily.routes.as_slice() else {
            panic!("expected one direct route");
        };
        assert_eq!(route.policy.as_deref(), Some("Local"));
        assert_eq!(route.node.as_deref(), Some("DIRECT"));
        assert_eq!((route.uploaded, route.downloaded), (4, 0));
    }

    #[tokio::test]
    async fn reflected_proxy_reply_charges_only_upload_before_direct_fallback() {
        let (proxy, peer) = listener().await;
        let (direct, service) = listener().await;
        let profile = import_clash_yaml(&format!(
            "proxies:
  - {{name: edge, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: test, udp: true}}
proxy-groups:
  - {{name: Failover, type: fallback, proxies: [edge, DIRECT]}}
rules: ['MATCH,Failover']",
            peer.port()
        ))
        .unwrap();
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let frame = request(service);
        timeout(WAIT, async {
            let serve = async {
                let mut buf = [0; 128];
                let (n, client) = proxy.recv_from(&mut buf).await.unwrap();
                proxy.send_to(&buf[..n], client).await.unwrap();
                let (n, client) = direct.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"ping");
                direct.send_to(b"pong!", client).await.unwrap();
            };
            let (reply, ()) = tokio::join!(exchange_runtime(&frame, &runtime, 1500, WAIT), serve);
            assert_eq!(Datagram::parse(&reply.unwrap()).unwrap().payload, b"pong!");
        })
        .await
        .unwrap();
        let snapshot = runtime.snapshot_v2_typed(false);
        assert_eq!(snapshot.rule_hits.get(&0), Some(&1));
        let daily = snapshot.traffic.daily.unwrap();
        assert_eq!((daily.uploaded, daily.downloaded), (8, 5));
        for (node, downloaded) in [("edge", 0), ("DIRECT", 5)] {
            let route = daily
                .routes
                .iter()
                .find(|r| r.node.as_deref() == Some(node))
                .unwrap();
            assert_eq!(route.policy.as_deref(), Some("Failover"));
            assert_eq!((route.uploaded, route.downloaded), (4, downloaded));
        }
    }

    #[tokio::test]
    async fn snell_association_counts_initial_and_continuations_without_wire_headers() {
        use crate::{runtime::UdpDispatch, snell::quic::Association};
        use std::sync::Arc;

        timeout(WAIT, async {
            let (server, server_addr) = listener().await;
            let (relay, _) = listener().await;
            let relay = Arc::new(relay);
            let (client, client_addr) = listener().await;
            let profile = import_clash_yaml(&format!(
                "proxies:
  - {{name: edge, type: snell, server: 127.0.0.1, port: {}, psk: test, version: 5, udp: true, udp-mode: quic}}
proxy-groups:
  - {{name: Main, type: select, proxies: [edge]}}
rules: ['MATCH,Main']",
                server_addr.port()
            ))
            .unwrap();
            let runtime = ProxyRuntime::from_profile(&profile).unwrap();
            let mut association = Association::default();
            let mut initial = [0; 1200];
            initial[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
            let header = [0, 0, 0, 1, 192, 0, 2, 1, 1, 187];
            let mut buffer = [0; 1500];
            for data in [initial.as_slice(), b"next"] {
                let request = Request {
                    host: Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
                    port: 443,
                };
                let UdpDispatch::SnellQuic(dispatch) = runtime
                    .dispatch_udp_datagram(request, client_addr.port(), data, WAIT)
                    .await
                    .unwrap()
                else {
                    panic!("expected a persistent QUIC route");
                };
                association
                    .forward(&relay, client_addr.into(), header.to_vec(), dispatch, data)
                    .await;
                let (_, peer) = server.recv_from(&mut buffer).await.unwrap();
                server.send_to(b"ack", peer).await.unwrap();
                let (n, _) = client.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[header.len()..n], b"ack");
            }
            drop(association);
            let daily = runtime.snapshot_v2_typed(false).traffic.daily.unwrap();
            let [route] = daily.routes.as_slice() else {
                panic!("expected one Snell route");
            };
            assert_eq!(route.policy.as_deref(), Some("Main"));
            assert_eq!(route.node.as_deref(), Some("edge"));
            assert_eq!((route.uploaded, route.downloaded), (1204, 6));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn routes_fake_ip_l3_datagram_over_shadowsocks_udp_and_reconstructs_reply() {
        use crate::protocols::{accept_shadowsocks_udp_echo_once, ShadowsocksCipher};
        use cn_dns::{configured::SharedDns, IpFamily};

        let (ss_sock, ss_addr) = listener().await;
        let ss_task = tokio::spawn(async move {
            accept_shadowsocks_udp_echo_once(
                &ss_sock,
                ShadowsocksCipher::ChaCha20IetfPoly1305,
                "udp-ss-secret",
                b"SSUDP:",
            )
            .await
            .unwrap()
        });

        let yaml = format!(
            "\
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - name: ss-udp
    type: ss
    server: 127.0.0.1
    port: {}
    cipher: chacha20-ietf-poly1305
    password: udp-ss-secret
    udp: true
rules:
  - DOMAIN,udp.fakeip.test,ss-udp
  - MATCH,REJECT
",
            ss_addr.port()
        );
        let profile = import_clash_yaml(&yaml).unwrap();
        let dns = SharedDns::from_config(&profile.dns).unwrap();
        let IpAddr::V4(fake_ip) = dns
            .allocate_fake_ip("udp.fakeip.test", IpFamily::V4)
            .unwrap()
        else {
            unreachable!()
        };

        let runtime = ProxyRuntime::from_profile_with_dns(&profile, dns).unwrap();
        let fake_dst = SocketAddrV4::new(fake_ip, 9053);
        let tun_src: SocketAddrV4 = "10.0.0.2:54000".parse().unwrap();
        // Construct outbound L3 IPv4+UDP frame from `tun_src` -> `fake_dst`.
        let l3_req = Datagram {
            source: fake_dst,
            destination: tun_src,
            payload: &[],
        }
        .reply(b"hello-l3", 1500)
        .unwrap();

        let l3_reply_bytes = exchange_runtime(&l3_req, &runtime, 1500, WAIT)
            .await
            .unwrap();
        let l3_reply = Datagram::parse(&l3_reply_bytes).unwrap();
        assert_eq!(l3_reply.source, fake_dst);
        assert_eq!(l3_reply.destination, tun_src);
        assert_eq!(l3_reply.payload, b"SSUDP:hello-l3");
        let snapshot = runtime.snapshot();
        assert_eq!((snapshot.bytes_uploaded, snapshot.bytes_downloaded), (8, 14));
        assert_eq!(
            ss_task.await.unwrap(),
            ("udp.fakeip.test".to_string(), 9053)
        );
    }
}
