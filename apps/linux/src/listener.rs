use cn_dataplane::{runtime::ProxyRuntime, Limits, MixedServer};
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::{mpsc, watch};

pub struct Listener {
    // Each reconnect binds the current validated runtime, never a stale startup Arc.
    pub commands: mpsc::Sender<Option<Arc<ProxyRuntime>>>,
    pub state: watch::Receiver<Result<Option<SocketAddr>, String>>,
}

impl Listener {
    pub fn new(
        executor: &tokio::runtime::Runtime,
        first: MixedServer,
    ) -> std::io::Result<Self> {
        let addr = first.local_addr()?;
        let (commands, mut rx) = mpsc::channel(1);
        let (tx, state) = watch::channel(Ok(Some(addr)));
        executor.spawn(async move {
            let mut next = Some(first);
            loop {
                if let Some(server) = next.take() {
                    let _ = tx.send(Ok(Some(addr)));
                    let result = server
                        .serve(async { while let Some(Some(_)) = rx.recv().await {} })
                        .await;
                    let _ = tx.send(result.map(|_| None).map_err(|e| e.to_string()));
                }
                match rx.recv().await {
                    Some(Some(runtime)) => {
                        match MixedServer::bind_runtime(addr, runtime, Limits::default())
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
        Ok(Self { commands, state })
    }
}
