use cn_dataplane::{runtime::ProxyRuntime, Limits, MixedServer};
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::{mpsc, watch};

pub fn target(explicit: Option<SocketAddr>, port: u16) -> SocketAddr {
    explicit.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], port)))
}

pub struct Listener {
    pub explicit: Option<SocketAddr>,
    pub executor: tokio::runtime::Handle,
    // Each reconnect binds the current validated runtime, never a stale startup Arc.
    pub commands: mpsc::Sender<Option<(Arc<ProxyRuntime>, u16)>>,
    pub state: watch::Receiver<Result<Option<SocketAddr>, String>>,
}

impl Listener {
    pub fn new(
        executor: &tokio::runtime::Runtime,
        first: Option<MixedServer>,
        explicit: Option<SocketAddr>,
        bind_error: Option<String>,
    ) -> std::io::Result<Self> {
        let addr = first.as_ref().map(|server| server.local_addr()).transpose()?;
        let (commands, mut rx) = mpsc::channel(1);
        let (tx, state) = watch::channel(bind_error.map_or(Ok(addr), Err));
        executor.spawn(async move {
            let mut next = first;
            loop {
                if let Some(server) = next.take() {
                    let _ = tx.send(server.local_addr().map(Some).map_err(|e| e.to_string()));
                    let runtime = server.runtime().clone();
                    let result = server
                        .serve(async { while let Some(Some(_)) = rx.recv().await {} })
                        .await;
                    runtime.set_private_request_capture(false);
                    runtime.set_session_health_probes(false, &tokio::runtime::Handle::current());
                    // A reconnect can reuse this Arc. Only this Mixed server
                    // owns it; the TUN worker runs a separate runtime.
                    runtime.set_kill_switch(false);
                    let _ = tx.send(result.map(|_| None).map_err(|e| e.to_string()));
                }
                match rx.recv().await {
                    Some(Some((runtime, port))) => {
                        match MixedServer::bind_runtime(target(explicit, port), runtime, Limits::default())
                            .await
                        {
                            Ok(server) => next = Some(server),
                            Err(e) => {
                                let _ = tx.send(Err(e.to_string()));
                            }
                        }
                    }
                    Some(None) => {}
                    None => break,
                }
            }
        });
        Ok(Self { commands, state, explicit, executor: executor.handle().clone() })
    }
}

#[test]
fn reconnecting_the_same_runtime_never_inherits_request_capture() {
    let executor = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    executor.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let ir = crate::profile::parse("clash", crate::profile::DEFAULT).unwrap();
            let runtime = ProxyRuntime::from_profile(&ir).unwrap();
            let mut listener = Listener::new(&executor, None, None, None).unwrap();
            for _ in 0..2 {
                listener.commands.send(Some((runtime.clone(), 0))).await.unwrap();
                listener.state.changed().await.unwrap();
                let sample = runtime.snapshot_v2_typed(false);
                assert!(sample.takeover.proxy_listening && !sample.capabilities.requests);
                runtime.set_private_request_capture(true);
                assert!(runtime.snapshot_v2_typed(false).capabilities.requests);
                listener.commands.send(None).await.unwrap();
                listener.state.changed().await.unwrap();
                let stopped = runtime.snapshot_v2_typed(false);
                assert!(!stopped.takeover.proxy_listening && !stopped.capabilities.requests);
            }
        }).await.unwrap();
    });
}

#[tokio::test]
async fn mixed_port_conflict_auto_override_and_shutdown_report_real_binding() {
    let held = std::net::TcpListener::bind(target(None, 0)).unwrap();
    let occupied = held.local_addr().unwrap();
    let settings = crate::dns::Settings::default();
    let source = format!("mixed-port: {}\nrules: ['MATCH,REJECT']\n", occupied.port());
    let (config, ir) = settings.compose("clash", source.as_bytes()).unwrap();
    let runtime = ProxyRuntime::from_profile(&ir).unwrap();
    let read = || runtime.snapshot_v2_typed(false).takeover.listen_addr;
    let bind = |addr| MixedServer::bind_runtime(addr, runtime.clone(), Limits::default());
    assert_eq!(target(None, config.port), occupied);
    assert_eq!(bind(occupied).await.err().unwrap().kind(), std::io::ErrorKind::AddrInUse);
    assert!(read().is_none());
    let auto = target(Some(target(None, 0)), config.port);
    let server = bind(auto).await.unwrap();
    let bound = server.local_addr().unwrap();
    assert!(bound.ip().is_loopback() && bound.port() != 0 && bound != occupied);
    assert_eq!(read(), Some(bound.to_string()));
    server.serve(async {}).await.unwrap();
    assert!(read().is_none());
    let second = bind(auto).await.unwrap();
    assert_eq!(read(), Some(second.local_addr().unwrap().to_string()));
    drop(second);
    assert!(read().is_none());
}
