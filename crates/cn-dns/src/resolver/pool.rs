use super::{quic_connect, quic_error, Arc, Bytes, Mutex, SocketAddr};
use std::io;

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type Slot = tokio::sync::Mutex<Option<Arc<Session>>>;

/// One slot per parsed upstream, shared by its clones only. Swapping the slot
/// on a network change also isolates handshakes that are still in progress.
#[derive(Clone)]
pub struct QuicUpstream {
    config: quinn::ClientConfig,
    slot: Arc<Mutex<Arc<Slot>>>,
}

pub(super) struct Session {
    _endpoint: quinn::Endpoint,
    pub(super) connection: quinn::Connection,
    pub(super) sender: Option<Sender>,
    driver: Option<tokio::task::JoinHandle<()>>,
    server_name: String,
    remote: SocketAddr,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
    }
}

impl QuicUpstream {
    pub(super) fn new(config: quinn::ClientConfig) -> Self {
        Self { config, slot: Arc::default() }
    }

    pub(super) fn reset(&self) {
        *self.slot.lock() = Arc::default();
    }

    pub(super) async fn acquire(
        &self,
        addr: &super::UpstreamAddr,
        name: &str,
        http: bool,
    ) -> io::Result<Arc<Session>> {
        let slot = self.slot.lock().clone();
        let remote = addr.resolve().await?;
        // Serialize cold starts only. Queries use their own bidirectional streams.
        let mut cached = slot.lock().await;
        if let Some(session) = cached.as_ref() {
            if session.remote == remote && session.server_name == name
                && session.sender.is_some() == http
                && session.connection.close_reason().is_none()
                && !session.driver.as_ref().is_some_and(|driver| driver.is_finished())
            {
                return Ok(session.clone());
            }
        }
        *cached = None;
        let (endpoint, connection) = quic_connect(remote, name, &self.config).await?;
        let (sender, driver) = if http {
            let (mut driver, sender): (_, Sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await.map_err(quic_error)?;
            let handle = tokio::spawn(async move { let _ = driver.wait_idle().await; });
            (Some(sender), Some(handle))
        } else {
            (None, None)
        };
        let session = Arc::new(Session {
            _endpoint: endpoint, connection, sender, driver,
            server_name: name.to_owned(), remote,
        });
        *cached = Some(session.clone());
        Ok(session)
    }
}
