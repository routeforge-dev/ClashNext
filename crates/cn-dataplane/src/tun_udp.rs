//! Per-flow UDP workers for the userspace TUN interface.

use crate::{
    outbound::Socks5UdpSession,
    protocols::{BoxStream, TrojanUdpSession},
    runtime::{
        send_tunnel_datagram, udp_target, ProxyRuntime, ProxyUdpSession, UdpFlow, UdpFlowTransport,
        UdpTraffic,
    },
    telemetry::FailureKind,
    tun::encode_udp_reply,
    wg_outbound::TunnelUdp,
    Host, Request,
};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{self, AsyncReadExt, ReadHalf, WriteHalf},
    net::UdpSocket,
    sync::mpsc::{Receiver, Sender},
    time::timeout,
};

const OPEN_TIMEOUT: Duration = Duration::from_secs(6);
const OP_TIMEOUT: Duration = Duration::from_secs(3);
const PROXY_PAYLOAD_LIMIT: usize = 65_000;

type Input = Receiver<Vec<u8>>;

pub(crate) async fn forward_udp_flow(
    runtime: Arc<ProxyRuntime>,
    source: SocketAddr,
    destination: SocketAddr,
    input: Receiver<Vec<u8>>,
    output: Sender<Vec<u8>>,
    mtu: usize,
) {
    let ip_udp_header = if source.is_ipv4() { 28 } else { 48 };
    let Some(payload_limit) = mtu.min(usize::from(u16::MAX)).checked_sub(ip_udp_header) else {
        return;
    };
    if source.is_ipv4() != destination.is_ipv4() || destination.port() == 0 {
        return;
    }
    let flow = Flow {
        runtime: &runtime,
        source,
        destination,
        output: &output,
        mtu,
        payload_limit,
    };
    tokio::select! {
        _ = output.closed() => {},
        _ = flow.run(input) => {},
    }
}

struct Flow<'a> {
    runtime: &'a ProxyRuntime,
    source: SocketAddr,
    destination: SocketAddr,
    output: &'a Sender<Vec<u8>>,
    mtu: usize,
    payload_limit: usize,
}

impl Flow<'_> {
    fn emit(&self, answer: &[u8]) {
        if answer.len() > self.payload_limit {
            return;
        }
        if let Some(frame) = encode_udp_reply(self.source, self.destination, answer, self.mtu) {
            // A full output queue means packet loss. It must not stall any transport.
            let _ = self.output.try_send(frame);
        }
    }

    async fn run(&self, mut input: Input) {
        if self.destination.port() == 53 {
            while let Some(query) = self.next_payload(&mut input, self.payload_limit).await {
                let Some(dns) = self.runtime.dns() else {
                    continue;
                };
                let resolve = dns.resolve_packet(&query, Some(self.payload_limit));
                if let Ok(Ok(answer)) = timeout(OP_TIMEOUT, resolve).await {
                    self.emit(&answer);
                }
            }
            return;
        }

        let Some(first) = self.next_payload(&mut input, self.payload_limit).await else {
            return;
        };
        let request = Request {
            host: Host::Ip(self.destination.ip()),
            port: self.destination.port(),
        };
        let open = self
            .runtime
            .open_udp_flow(request, self.source.port(), OP_TIMEOUT);
        let Ok(Ok(UdpFlow {
            transport,
            traffic,
            _leases,
        })) = timeout(OPEN_TIMEOUT, open).await
        else {
            return;
        };
        let result = match transport {
            UdpFlowTransport::Direct(socket) => {
                self.run_datagram(input, first, &socket, None, &traffic).await
            }
            UdpFlowTransport::Socks5(Socks5UdpSession {
                socket,
                mut control,
                target_wire,
            }) => {
                let mut unexpected = [0];
                tokio::select! {
                    biased;
                    _ = control.read(&mut unexpected) => Err(FailureKind::GeneralFailure),
                    result = self.run_datagram(input, first, &socket, Some(&target_wire), &traffic) => result,
                }
            }
            UdpFlowTransport::Trojan(TrojanUdpSession {
                stream,
                target_wire,
            }) => {
                let (mut reader, mut writer) = io::split(stream);
                tokio::select! {
                    result = self.upload(input, first, UpstreamWriter::Trojan(&mut writer, &target_wire), &traffic) => result,
                    result = self.read_trojan(&mut reader, &target_wire, &traffic) => result,
                }
            }
            UdpFlowTransport::Proxy(session) => {
                tokio::select! {
                    result = self.upload(input, first, UpstreamWriter::Proxy(&session), &traffic) => result,
                    result = self.read_proxy(&session, &traffic) => result,
                }
            }
            UdpFlowTransport::Tunnel(session) => {
                tokio::select! {
                    result = self.upload(input, first, UpstreamWriter::Tunnel(&session), &traffic) => result,
                    result = self.read_tunnel(&session, &traffic) => result,
                }
            }
            UdpFlowTransport::Shadowsocks {
                upstream,
                server_addr,
                protector,
                host,
                port,
            } => {
                // Keep a fresh connected socket and the request's salt check for each
                // AEAD exchange, without weakening those checks for stale replies.
                let target = udp_target(&host, port);
                let mut next = Some(first);
                while let Some(payload) = next.take() {
                    if payload.len() <= PROXY_PAYLOAD_LIMIT {
                        let started = Instant::now();
                        let exchange = upstream.exchange_udp_verified(
                            server_addr,
                            protector.as_ref(),
                            target,
                            &payload,
                            |sent, received| traffic.record(sent, received),
                        );
                        match timeout(OP_TIMEOUT, exchange).await {
                            Ok(Ok(reply)) => {
                                traffic.success(started.elapsed());
                                self.emit(&reply);
                            }
                            Ok(Err(err)) => traffic.failure(err.kind),
                            Err(_) => traffic.failure(FailureKind::TimedOut),
                        }
                    }
                    next = self.next_payload(&mut input, PROXY_PAYLOAD_LIMIT).await;
                }
                Ok(())
            }
        };
        if let Err(kind) = result {
            traffic.failure(kind);
        }
    }

    async fn next_payload(&self, input: &mut Input, limit: usize) -> Option<Vec<u8>> {
        while let Some(payload) = input.recv().await {
            if payload.len() <= self.payload_limit.min(limit) {
                return Some(payload);
            }
        }
        None
    }

    async fn run_datagram(
        &self,
        input: Input,
        first: Vec<u8>,
        socket: &UdpSocket,
        target: Option<&[u8]>,
        traffic: &UdpTraffic,
    ) -> Result<(), FailureKind> {
        let writer = match target {
            Some(target) => UpstreamWriter::Socks5(socket, target),
            None => UpstreamWriter::Direct(socket),
        };
        tokio::select! {
            result = self.upload(input, first, writer, traffic) => result,
            result = self.read_datagrams(socket, target, traffic) => result,
        }
    }

    async fn upload(
        &self,
        mut input: Input,
        first: Vec<u8>,
        mut writer: UpstreamWriter<'_>,
        traffic: &UdpTraffic,
    ) -> Result<(), FailureKind> {
        let limit = match writer {
            UpstreamWriter::Socks5(..) => self.payload_limit.min(PROXY_PAYLOAD_LIMIT),
            _ => self.payload_limit,
        };
        let mut next = Some(first);
        while let Some(payload) = next.take() {
            if payload.len() <= limit {
                let sent = timeout(OP_TIMEOUT, writer.send(&payload))
                    .await
                    .map_err(|_| FailureKind::TimedOut)?;
                match sent {
                    Ok(n) => traffic.record(n, 0),
                    // The configured peer MTU can be smaller than the TUN MTU.
                    Err(FailureKind::ProtocolError)
                        if matches!(writer, UpstreamWriter::Tunnel(_)) => {}
                    Err(kind) => return Err(kind),
                }
            }
            next = self.next_payload(&mut input, limit).await;
        }
        Ok(())
    }

    async fn read_datagrams(
        &self,
        socket: &UdpSocket,
        target: Option<&[u8]>,
        traffic: &UdpTraffic,
    ) -> Result<(), FailureKind> {
        let overhead = target.map_or(0, |wire| 3 + wire.len());
        // An extra byte marks truncated packets as oversize even if the OS clips them.
        let mut buffer = vec![0; self.payload_limit + overhead + 1];
        loop {
            let n = socket
                .recv(&mut buffer)
                .await
                .map_err(|_| FailureKind::GeneralFailure)?;
            let reply = match target {
                Some(target) => match Socks5UdpSession::reply_payload(&buffer[..n], Some(target)) {
                    Ok(reply) => reply,
                    Err(_) => continue,
                },
                None => &buffer[..n],
            };
            if reply.len() <= self.payload_limit {
                traffic.record(0, reply.len());
                self.emit(reply);
            }
        }
    }

    async fn read_proxy(
        &self,
        session: &ProxyUdpSession,
        traffic: &UdpTraffic,
    ) -> Result<(), FailureKind> {
        loop {
            let reply = session.recv().await.map_err(|err| err.kind)?;
            traffic.record(0, reply.len());
            self.emit(&reply);
        }
    }

    async fn read_tunnel(
        &self,
        session: &TunnelUdp,
        traffic: &UdpTraffic,
    ) -> Result<(), FailureKind> {
        let mut buffer = vec![0; self.payload_limit + 1];
        loop {
            let n = match session.recv(&mut buffer).await {
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::InvalidData => continue,
                Err(_) => return Err(FailureKind::GeneralFailure),
            };
            if n <= self.payload_limit {
                traffic.record(0, n);
                self.emit(&buffer[..n]);
            }
        }
    }

    async fn read_trojan(
        &self,
        reader: &mut ReadHalf<BoxStream>,
        target: &[u8],
        traffic: &UdpTraffic,
    ) -> Result<(), FailureKind> {
        loop {
            // Wait for a frame to start. Once it starts, bound the partial read time.
            let atyp = reader
                .read_u8()
                .await
                .map_err(|_| FailureKind::GeneralFailure)?;
            let read = TrojanUdpSession::read_frame(reader, atyp, Some(target));
            let reply = timeout(OP_TIMEOUT, read)
                .await
                .map_err(|_| FailureKind::TimedOut)?
                .map_err(|err| err.kind)?;
            traffic.record(0, reply.len());
            self.emit(&reply);
        }
    }
}

enum UpstreamWriter<'a> {
    Direct(&'a UdpSocket),
    Socks5(&'a UdpSocket, &'a [u8]),
    Trojan(&'a mut WriteHalf<BoxStream>, &'a [u8]),
    Proxy(&'a ProxyUdpSession),
    Tunnel(&'a TunnelUdp),
}

impl UpstreamWriter<'_> {
    async fn send(&mut self, payload: &[u8]) -> Result<usize, FailureKind> {
        match self {
            Self::Direct(socket) => {
                return socket.send(payload).await.map_err(|_| FailureKind::GeneralFailure);
            }
            Self::Socks5(socket, target) => Socks5UdpSession::send(socket, target, payload)
                .await
                .map_err(|err| err.kind),
            Self::Trojan(writer, target) => {
                let len = u16::try_from(payload.len()).map_err(|_| FailureKind::ProtocolError)?;
                TrojanUdpSession::send(&mut **writer, target, len, payload)
                    .await
                    .map_err(|err| err.kind)
            }
            Self::Proxy(session) => session.send(payload).await.map_err(|err| err.kind),
            Self::Tunnel(session) => send_tunnel_datagram(session, payload)
                .await
                .map_err(|err| err.kind),
        }?;
        Ok(payload.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Datagram;
    use cn_ir::clash::import_clash_yaml;
    use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc};

    #[tokio::test]
    async fn reuses_one_socks5_association_and_filters_wrong_target() {
        timeout(Duration::from_secs(5), async {
            let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let profile = import_clash_yaml(&format!(
                "proxies:\n  - {{name: socks, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\nproxy-groups:\n  - {{name: Group, type: select, proxies: [socks, DIRECT]}}\nrules: ['MATCH,Group']\n",
                control.local_addr().unwrap().port()
            )).unwrap();
            let runtime = ProxyRuntime::from_profile(&profile).unwrap();
            let source: SocketAddr = "192.0.2.10:51234".parse().unwrap();
            let target: SocketAddr = "192.0.2.20:12345".parse().unwrap();
            let (send, input) = mpsc::channel(2);
            let (output, mut replies) = mpsc::channel(3);
            let worker = tokio::spawn(forward_udp_flow(runtime.clone(), source, target, input, output, 1500));

            send.send(b"first".to_vec()).await.unwrap();
            send.send(b"second".to_vec()).await.unwrap();
            let (mut stream, _) = control.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut associate = [0; 10];
            stream.read_exact(&mut associate).await.unwrap();
            assert_eq!(associate, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo]).await.unwrap();

            let wire = [0, 0, 0, 1, 192, 0, 2, 20, 48, 57];
            let mut buf = [0; 64];
            let (n, peer) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &[wire.as_slice(), b"first"].concat());
            let (n, same_peer) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer, same_peer);
            assert_eq!(&buf[..n], &[wire.as_slice(), b"second"].concat());

            runtime.select_group("Group", "DIRECT").unwrap();
            let mut wrong = wire;
            wrong[9] += 1;
            relay.send_to(&[wrong.as_slice(), b"spoof"].concat(), peer).await.unwrap();
            let other_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            other_socket.send_to(&[wire.as_slice(), b"wrong relay"].concat(), peer).await.unwrap();
            for response in [b"one".as_slice(), b"two", b"three"] {
                relay.send_to(&[wire.as_slice(), response].concat(), peer).await.unwrap();
                let frame = replies.recv().await.unwrap();
                let packet = Datagram::parse(&frame).unwrap();
                assert_eq!(SocketAddr::V4(packet.source), target);
                assert_eq!(SocketAddr::V4(packet.destination), source);
                assert_eq!(packet.payload, response);
            }
            drop(send);
            worker.await.unwrap();
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
            let snapshot = runtime.snapshot_v2_typed(true);
            assert_eq!(snapshot.rule_hits.get(&0), Some(&1));
            let daily = snapshot.traffic.daily.unwrap();
            assert_eq!((daily.uploaded, daily.downloaded), (11, 11));
            let [route] = daily.routes.as_slice() else { panic!("expected one UDP route") };
            assert_eq!(route.policy.as_deref(), Some("Group"));
            assert_eq!(route.node.as_deref(), Some("socks"));
            assert_eq!((route.uploaded, route.downloaded), (11, 11));
        })
        .await
        .unwrap();
    }
}
