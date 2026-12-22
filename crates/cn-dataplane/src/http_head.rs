//! Read-only HTTP/1.1 request-head parser and request-layer routing context.
//!
//! The parser only inspects bytes that the caller already buffered for replay; it never
//! rewrites them. Heads larger than [`MAX_HTTP_HEAD_BYTES`], non-HTTP prefixes, malformed
//! request lines, and timeouts all fall back to plain TCP (no request context). TLS flows
//! only expose SNI, so their URL is `https://<sni>/` for `URL-REGEX` matching and the
//! request log records the host alone.

use crate::{sniff::extract_tls_client_hello_sni, telemetry::Telemetry};
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    time::timeout_at,
};

/// Upper bound for a buffered HTTP/1.x request head (request line plus headers).
pub const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
/// How long a request-rule peek waits for the client's first bytes before routing as TCP.
pub const REQUEST_PEEK_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_LOG_URL_CHARS: usize = 2048;
const MAX_USER_AGENT_CHARS: usize = 512;
const METHODS: [&str; 8] = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpRequestHead {
    pub method: String,
    /// Origin-form path (`/a?b`), absolute-form URL, or `*`.
    pub target: String,
    pub host: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HeadStatus {
    Complete(HttpRequestHead),
    /// A valid prefix of a request head; more bytes are needed.
    Partial,
    /// Not an HTTP/1.x request head, or larger than [`MAX_HTTP_HEAD_BYTES`].
    Invalid,
}

fn valid_text(s: &str) -> bool {
    !s.chars().any(|c| c.is_control() && c != '\t')
}

/// Parses an HTTP/1.0 or HTTP/1.1 request head from the start of `buf`.
pub fn parse_request_head(buf: &[u8]) -> HeadStatus {
    let window = &buf[..buf.len().min(MAX_HTTP_HEAD_BYTES)];
    let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() >= MAX_HTTP_HEAD_BYTES {
            return HeadStatus::Invalid;
        }
        let method_end = window.iter().position(|&b| b == b' ');
        let method = &window[..method_end.unwrap_or(window.len())];
        let plausible = METHODS.iter().any(|m| match method_end {
            Some(_) => m.as_bytes() == method,
            None => m.as_bytes().starts_with(method),
        });
        return if plausible {
            HeadStatus::Partial
        } else {
            HeadStatus::Invalid
        };
    };
    let Ok(head) = std::str::from_utf8(&window[..end]) else {
        return HeadStatus::Invalid;
    };
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version), None) = (
        request_line.next(),
        request_line.next(),
        request_line.next(),
        request_line.next(),
    ) else {
        return HeadStatus::Invalid;
    };
    if !METHODS.contains(&method)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || target.is_empty()
        || !valid_text(target)
        || !(target.starts_with('/')
            || target == "*"
            || target.len() > 7 && target[..7].eq_ignore_ascii_case("http://"))
    {
        return HeadStatus::Invalid;
    }
    let mut parsed = HttpRequestHead {
        method: method.to_owned(),
        target: target.to_owned(),
        ..HttpRequestHead::default()
    };
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return HeadStatus::Invalid;
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) || !valid_text(value) {
            return HeadStatus::Invalid;
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") && parsed.host.is_none() && !value.is_empty() {
            parsed.host = Some(value.to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case("user-agent") && parsed.user_agent.is_none() {
            parsed.user_agent = Some(value.chars().take(MAX_USER_AGENT_CHARS).collect());
        }
    }
    HeadStatus::Complete(parsed)
}

/// Request-layer facts fed to `PROTOCOL`, `URL-REGEX`, and `USER-AGENT` rules and the
/// request log. `protocol` is `None` when nothing was recognised (plain TCP).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestContext {
    pub protocol: Option<&'static str>,
    pub method: Option<String>,
    /// `Host` authority or TLS SNI.
    pub host: Option<String>,
    /// Origin-form path or absolute URL (HTTP only).
    pub target: Option<String>,
    pub user_agent: Option<String>,
}

impl RequestContext {
    pub fn http(head: HttpRequestHead) -> Self {
        Self {
            protocol: Some("http"),
            method: Some(head.method),
            host: head.host,
            target: Some(head.target),
            user_agent: head.user_agent,
        }
    }

    pub fn tls(sni: Option<String>) -> Self {
        Self {
            protocol: Some("https"),
            host: sni,
            ..Self::default()
        }
    }

    pub fn is_request(&self) -> bool {
        self.protocol.is_some()
    }

    /// URL used for `URL-REGEX`. `fallback_authority` stands in for a missing `Host`.
    pub fn url(&self, fallback_authority: &str) -> Option<String> {
        match self.protocol? {
            "https" => Some(format!("https://{}/", self.host.as_deref()?)),
            _ => {
                let target = self.target.as_deref()?;
                if target.len() > 7 && target.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
                    return Some(target.split('#').next().unwrap_or(target).to_owned());
                }
                let host = self.host.as_deref().unwrap_or(fallback_authority);
                let path = if target.starts_with('/') { target } else { "/" };
                Some(format!("http://{host}{path}"))
            }
        }
    }

    /// URL recorded in the request log: HTTPS keeps only the host; HTTP drops userinfo
    /// and query/fragment data before entering the bounded log.
    pub fn log_url(&self, fallback_authority: &str) -> String {
        if self.protocol == Some("https") {
            return self
                .host
                .clone()
                .unwrap_or_else(|| fallback_authority.to_owned());
        }
        let mut url = self.url(fallback_authority).unwrap_or_else(|| fallback_authority.to_owned());
        if let Some(end) = url.find(['?', '#']) {
            url.truncate(end);
        }
        if let Some(sep) = url.find("://") {
            let start = sep + 3;
            let rest = &url[start..];
            let authority = rest.split('/').next().unwrap_or_default();
            if let Some(at) = authority.rfind('@') {
                url.replace_range(start..=start + at, "");
            }
        }
        if url.len() > MAX_LOG_URL_CHARS {
            if let Some((end, _)) = url.char_indices().nth(MAX_LOG_URL_CHARS) {
                url.truncate(end);
            }
        }
        url
    }
}

/// Classifies the first client bytes. `None` means more bytes are needed; otherwise the
/// context is HTTP, HTTPS (TLS ClientHello, SNI only), or plain TCP (`protocol == None`).
pub fn classify_prefix(buf: &[u8]) -> Option<RequestContext> {
    let first = *buf.first()?;
    if first == 0x16 {
        if buf.len() >= 2 && buf[1] != 0x03 {
            return Some(RequestContext::default());
        }
        if buf.len() < 5 {
            return None;
        }
        let record = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        if buf.len() < record && buf.len() < MAX_HTTP_HEAD_BYTES {
            return None;
        }
        return Some(RequestContext::tls(extract_tls_client_hello_sni(buf)));
    }
    match parse_request_head(buf) {
        HeadStatus::Complete(head) => Some(RequestContext::http(head)),
        HeadStatus::Partial => None,
        HeadStatus::Invalid => Some(RequestContext::default()),
    }
}

/// Classifies already-buffered bytes; an incomplete prefix is treated as plain TCP.
pub fn context_from_prefix(buf: &[u8]) -> RequestContext {
    classify_prefix(buf).unwrap_or_default()
}

/// Reads the client's first bytes (at most [`MAX_HTTP_HEAD_BYTES`], within `wait`) for
/// request-layer routing. The returned bytes must be replayed unchanged to the upstream.
/// Silence, timeouts, fragments that never complete, and non-HTTP data yield plain TCP.
pub async fn peek_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    wait: Duration,
) -> io::Result<(Vec<u8>, RequestContext)> {
    let deadline = Instant::now() + wait;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if buf.len() >= MAX_HTTP_HEAD_BYTES {
            break;
        }
        let max_read = (MAX_HTTP_HEAD_BYTES - buf.len()).min(chunk.len());
        match timeout_at(deadline.into(), stream.read(&mut chunk[..max_read])).await {
            Err(_) | Ok(Ok(0)) => break,
            Ok(Err(e)) if buf.is_empty() => return Err(e),
            Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(ctx) = classify_prefix(&buf) {
                    return Ok((buf, ctx));
                }
            }
        }
    }
    let ctx = if buf.len() >= MAX_HTTP_HEAD_BYTES {
        classify_prefix(&buf).unwrap_or_default()
    } else {
        RequestContext::default()
    };
    Ok((buf, ctx))
}

/// Client-side pass-through that logs the first HTTP request head or TLS ClientHello it
/// sees. It only copies up to [`MAX_HTTP_HEAD_BYTES`] for inspection; bytes are untouched.
pub(crate) struct RequestTap<S> {
    inner: S,
    sink: Option<(Arc<Telemetry>, u64)>,
    connection_id: u64,
    seen: Vec<u8>,
    status: Arc<AtomicU16>,
}

impl<S> RequestTap<S> {
    pub(crate) fn new(
        inner: S,
        sink: Option<(Arc<Telemetry>, u64)>,
        connection_id: u64,
        status: Arc<AtomicU16>,
    ) -> Self {
        Self {
            inner,
            sink,
            connection_id,
            seen: Vec::new(),
            status,
        }
    }

    fn observe(&mut self, bytes: &[u8]) {
        let Some((sink, epoch)) = &self.sink else { return; };
        if !sink.accepts_requests(*epoch) {
            self.sink = None;
            self.seen = Vec::new();
            return;
        }
        let room = MAX_HTTP_HEAD_BYTES.saturating_sub(self.seen.len());
        self.seen.extend_from_slice(&bytes[..bytes.len().min(room)]);
        let ctx = match classify_prefix(&self.seen) {
            Some(ctx) => ctx,
            None if self.seen.len() >= MAX_HTTP_HEAD_BYTES => RequestContext::default(),
            None => return,
        };
        sink.record_request(*epoch, self.connection_id, &ctx, Arc::clone(&self.status));
        self.sink = None;
        self.seen = Vec::new();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RequestTap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if self.sink.is_some() {
            if let Poll::Ready(Ok(())) = &poll {
                let fresh = &buf.filled()[before..];
                if fresh.is_empty() {
                    self.sink = None;
                } else {
                    self.observe(fresh);
                }
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RequestTap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// A single atomic holds the first terminal observation. These values cannot
// collide with a three-digit status and never appear as HTTP codes on the wire.
const RESET: u16 = 1;
const TIMEOUT: u16 = 2;
const IO_ERROR: u16 = 3;

pub(crate) fn response_outcome(value: u16, protocol: &str) -> (Option<u16>, Option<&'static str>) {
    match value {
        RESET => (None, Some("upstream_reset")),
        TIMEOUT => (None, Some("upstream_timeout")),
        IO_ERROR => (None, Some("upstream_io")),
        101 | 200..=599 if protocol == "http" => (Some(value), None),
        _ => (None, None),
    }
}

/// Read-only first-response tap. Keep only the status prefix and a rolling
/// delimiter for informational responses, never a header block or body.
pub(crate) struct StatusTap<S> {
    inner: S,
    prefix: [u8; 13],
    used: usize,
    interim: Option<u32>,
    inspected: usize,
    done: bool,
    status: Arc<AtomicU16>,
}

impl<S> StatusTap<S> {
    pub(crate) fn new(inner: S, status: Arc<AtomicU16>) -> Self {
        Self {
            inner,
            prefix: [0; 13],
            used: 0,
            interim: None,
            inspected: 0,
            done: false,
            status,
        }
    }

    fn observe(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.inspected == MAX_HTTP_HEAD_BYTES {
                self.done = true;
                break;
            }
            self.inspected += 1;
            if let Some(tail) = self.interim.as_mut() {
                *tail = (*tail << 8) | u32::from(byte);
                if *tail == u32::from_be_bytes(*b"\r\n\r\n") {
                    self.interim = None;
                    self.used = 0;
                }
                continue;
            }
            self.prefix[self.used] = byte;
            self.used += 1;
            if self.used != self.prefix.len() {
                continue;
            }
            let p = &self.prefix;
            if !p.starts_with(b"HTTP/1.") || !matches!(p[7], b'0' | b'1') || p[8] != b' '
                || !p[9..12].iter().all(u8::is_ascii_digit) || !matches!(byte, b' ' | b'\r')
            {
                self.done = true;
                break;
            }
            let code = u16::from(p[9] - b'0') * 100 + u16::from(p[10] - b'0') * 10 + u16::from(p[11] - b'0');
            if (100..200).contains(&code) && code != 101 {
                self.interim = Some(u32::from(byte));
                continue;
            }
            if (200..=599).contains(&code) || code == 101 {
                self.status.store(code, Ordering::Relaxed);
            }
            self.done = true;
            break;
        }
    }

    fn track<T>(&mut self, result: &Poll<io::Result<T>>) {
        if self.done { return; }
        let Poll::Ready(Err(error)) = result else { return; };
        let kind = match error.kind() {
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => RESET,
            io::ErrorKind::TimedOut => TIMEOUT,
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => return,
            _ => IO_ERROR,
        };
        self.status.store(kind, Ordering::Relaxed);
        self.done = true;
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for StatusTap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if !self.done && matches!(poll, Poll::Ready(Ok(()))) {
            self.observe(&buf.filled()[before..]);
        } else {
            self.track(&poll);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for StatusTap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.track(&poll);
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        self.track(&poll);
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    const REQ: &[u8] =
        b"GET /v1/x?y=1 HTTP/1.1\r\nHost: API.Test:8080\r\nUser-Agent: curl/8.4\r\nAccept: */*\r\n\r\n";

    #[test]
    fn parses_complete_heads_and_every_fragment_prefix() {
        let HeadStatus::Complete(head) = parse_request_head(REQ) else {
            panic!("complete head expected");
        };
        assert_eq!(head.method, "GET");
        assert_eq!(head.target, "/v1/x?y=1");
        assert_eq!(head.host.as_deref(), Some("api.test:8080"));
        assert_eq!(head.user_agent.as_deref(), Some("curl/8.4"));
        for cut in 0..REQ.len() {
            assert_eq!(
                parse_request_head(&REQ[..cut]),
                HeadStatus::Partial,
                "{cut}"
            );
        }
        let mut with_body = REQ.to_vec();
        with_body.extend_from_slice(b"\x00\xffbody");
        assert!(matches!(
            parse_request_head(&with_body),
            HeadStatus::Complete(_)
        ));
        let ctx = RequestContext::http(head);
        assert_eq!(
            ctx.url("ignored").as_deref(),
            Some("http://api.test:8080/v1/x?y=1")
        );
    }

    #[test]
    fn rejects_non_http_oversized_and_malformed_heads() {
        for bad in [
            &b"\x16\x03\x01\x00"[..],
            b"SSH-2.0-OpenSSH_9.6\r\n",
            b"CONNECT a:443 HTTP/1.1\r\n\r\n",
            b"GET / HTTP/2.0\r\n\r\n",
            b"GET  / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nbroken header\r\n\r\n",
            b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n",
            b"GETX / HTTP/1.1\r\n",
        ] {
            assert_eq!(
                parse_request_head(bad),
                HeadStatus::Invalid,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let mut big = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        big.resize(MAX_HTTP_HEAD_BYTES, b'a');
        assert_eq!(parse_request_head(&big), HeadStatus::Invalid);
        big.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_request_head(&big), HeadStatus::Invalid);
        let mut fits = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        fits.resize(MAX_HTTP_HEAD_BYTES - 4, b'a');
        fits.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(parse_request_head(&fits), HeadStatus::Complete(_)));
    }

    #[test]
    fn urls_for_matching_and_logging() {
        let abs = RequestContext::http(HttpRequestHead {
            method: "GET".into(),
            target: "http://user:pw@a.test/p?key=private#frag".into(),
            host: None,
            user_agent: None,
        });
        assert_eq!(abs.url("x").as_deref(), Some("http://user:pw@a.test/p?key=private"));
        assert_eq!(abs.log_url("x"), "http://a.test/p");
        let origin = RequestContext::http(HttpRequestHead {
            method: "GET".into(),
            target: "/p".into(),
            host: None,
            user_agent: None,
        });
        assert_eq!(
            origin.url("127.0.0.1:81").as_deref(),
            Some("http://127.0.0.1:81/p")
        );
        let mut origin = origin;
        origin.target = Some("/hello世界%3Fsafe?token=private#frag".into());
        assert_eq!(origin.log_url("x"), "http://x/hello世界%3Fsafe");
        origin.target = Some("/path#private".into());
        assert_eq!(origin.log_url("x"), "http://x/path");
        let tls = RequestContext::tls(Some("secure.test".into()));
        assert_eq!(tls.url("x").as_deref(), Some("https://secure.test/"));
        assert_eq!(tls.log_url("x"), "secure.test");
        assert_eq!(RequestContext::default().url("x"), None);
    }

    #[tokio::test]
    async fn peek_handles_fragments_silence_non_http_and_oversized_heads() {
        // Fragmented HTTP head: every byte arrives separately, bytes are returned verbatim.
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for b in REQ {
                client.write_all(&[*b]).await.unwrap();
                tokio::task::yield_now().await;
            }
            client.write_all(b"BODY").await.unwrap();
            client
        });
        let (bytes, ctx) = peek_request(&mut server, Duration::from_secs(5))
            .await
            .unwrap();
        let _client = writer.await.unwrap();
        assert!(REQ.starts_with(&bytes) || bytes.starts_with(REQ));
        assert!(bytes.len() >= REQ.len());
        assert_eq!(ctx.protocol, Some("http"));
        assert_eq!(ctx.user_agent.as_deref(), Some("curl/8.4"));

        // Silent peer (server-speaks-first) times out to plain TCP with no bytes.
        let (_idle, mut silent) = tokio::io::duplex(64);
        let (bytes, ctx) = peek_request(&mut silent, Duration::from_millis(20))
            .await
            .unwrap();
        assert!(bytes.is_empty());
        assert!(!ctx.is_request());

        // A partial head that stalls is plain TCP, and its bytes are still replayed.
        let (mut c2, mut s2) = tokio::io::duplex(64);
        {
            use tokio::io::AsyncWriteExt;
            c2.write_all(b"GET /slow HT").await.unwrap();
        }
        let (bytes, ctx) = peek_request(&mut s2, Duration::from_millis(30))
            .await
            .unwrap();
        assert_eq!(bytes, b"GET /slow HT");
        assert!(!ctx.is_request());

        // Non-HTTP bytes stop immediately.
        let mut cursor = std::io::Cursor::new(b"SSH-2.0-x\r\n".to_vec());
        let (bytes, ctx) = peek_request(&mut cursor, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(bytes, b"SSH-2.0-x\r\n");
        assert!(!ctx.is_request());

        // Heads over 16 KiB are never parsed; at most 16 KiB is buffered.
        let mut big = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        big.resize(MAX_HTTP_HEAD_BYTES + 100, b'a');
        big.extend_from_slice(b"\r\n\r\n");
        let mut cursor = std::io::Cursor::new(big.clone());
        let (bytes, ctx) = peek_request(&mut cursor, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(bytes, big[..MAX_HTTP_HEAD_BYTES]);
        assert!(!ctx.is_request());
    }

    #[tokio::test]
    async fn request_tap_passes_bytes_through_unchanged() {
        let telemetry = Arc::new(Telemetry::new());
        telemetry.set_request_log_enabled(true);
        let mut payload = REQ.to_vec();
        payload.extend((0..=255u8).cycle().take(40_000));
        let (mut a, b) = tokio::io::duplex(97);
        let writer = tokio::spawn({
            let payload = payload.clone();
            async move {
                use tokio::io::AsyncWriteExt;
                a.write_all(&payload).await.unwrap();
            }
        });
        let status = Arc::new(AtomicU16::new(0));
        let session = telemetry.enter_session();
        let mut tap = session.request_tap(b, status);
        let mut out = Vec::new();
        tap.read_to_end(&mut out).await.unwrap();
        writer.await.unwrap();
        assert_eq!(out, payload);
        let logged = telemetry.requests_snapshot();
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].method.as_deref(), Some("GET"));
        assert_eq!(logged[0].url, "http://api.test:8080/v1/x");
        assert_eq!(logged[0].connection_id, session.id());
    }

    #[tokio::test]
    async fn request_consent_does_not_follow_old_or_partially_read_streams() {
        let telemetry = Arc::new(Telemetry::new());
        let unobserved = telemetry.enter_session();
        telemetry.set_request_log_enabled(true);
        let session = telemetry.enter_session();
        let status = || Arc::new(AtomicU16::new(0));
        let mut out = Vec::new();
        unobserved.request_tap(REQ, status()).read_to_end(&mut out).await.unwrap();
        assert!(telemetry.requests_snapshot().is_empty());
        session.request_tap(REQ, status()).read_to_end(&mut out).await.unwrap();
        telemetry.set_request_log_enabled(true);
        assert_eq!(telemetry.requests_snapshot()[0].url, "http://api.test:8080/v1/x");
        let mut partial = session.request_tap(REQ, status());
        let mut first = [0; 9];
        partial.read_exact(&mut first).await.unwrap();
        telemetry.set_request_log_enabled(false);
        assert!(telemetry.requests_snapshot().is_empty());
        telemetry.set_request_log_enabled(true);
        let mut replay = first.to_vec();
        partial.read_to_end(&mut replay).await.unwrap();
        assert_eq!(replay, REQ);
        session.request_tap(REQ, status()).read_to_end(&mut out).await.unwrap();
        assert!(telemetry.requests_snapshot().is_empty());
        let current = telemetry.enter_session();
        current.request_tap(REQ, status()).read_to_end(&mut out).await.unwrap();
        let log = telemetry.requests_snapshot();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].connection_id, current.id());
    }

    #[tokio::test]
    async fn interim_heads_never_hide_final_errors_or_turn_eof_into_a_failure() {
        let interim = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: private\r\n\r\n";
        for (suffix, expected) in [
            ("HTTP/1.1 503 Unavailable\r\n\r\n", Some(503)),
            ("HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 404\r\n", Some(101)),
            ("HTTP/1.1 4000 invalid\r\n", None),
            ("HTTP/1.1 +40 invalid\r\n", None),
            ("", None),
        ] {
            let bytes = [interim.as_slice(), suffix.as_bytes()].concat();
            let status = Arc::new(AtomicU16::new(0));
            let mut tap = StatusTap::new(bytes.as_slice(), Arc::clone(&status));
            let mut copy = Vec::new();
            let mut byte = [0];
            while tap.read(&mut byte).await.unwrap() != 0 {
                copy.push(byte[0]);
            }
            assert_eq!(bytes, copy);
            assert_eq!(response_outcome(status.load(Ordering::Relaxed), "http"), (expected, None));
        }
    }

    #[tokio::test]
    async fn upstream_errors_are_redacted_and_do_not_overwrite_a_final_status() {
        let telemetry = Arc::new(Telemetry::new());
        telemetry.configure_requests(true, true);
        for (kind, expected) in [
            (io::ErrorKind::TimedOut, "upstream_timeout"),
            (io::ErrorKind::ConnectionReset, "upstream_reset"),
            (io::ErrorKind::BrokenPipe, "upstream_io"),
        ] {
            let status = Arc::new(AtomicU16::new(0));
            let guard = telemetry.enter_session();
            guard.request_tap(REQ, Arc::clone(&status)).read_to_end(&mut Vec::new()).await.unwrap();
            let mut tap = StatusTap::new((), status);
            tap.track(&Poll::Ready(Err::<(), _>(io::Error::new(kind, "private-diagnostic"))));
            let sample = telemetry.requests_snapshot().pop().unwrap();
            assert_eq!(sample.status, None);
            assert_eq!(sample.failure.as_deref(), Some(expected));
            assert!(!serde_json::to_string(&sample).unwrap().contains("private-diagnostic"));
        }
        let (socket, peer) = tokio::io::duplex(1);
        drop(peer);
        let status = Arc::new(AtomicU16::new(0));
        let mut tap = StatusTap::new(socket, Arc::clone(&status));
        use tokio::io::AsyncWriteExt;
        assert!(tap.write_all(b"GET").await.is_err());
        assert_eq!(response_outcome(status.load(Ordering::Relaxed), "http"), (None, Some("upstream_io")));
        let status = Arc::new(AtomicU16::new(0));
        let mut tap = StatusTap::new((), Arc::clone(&status));
        tap.observe(b"HTTP/1.1 404 Not Found\r\n");
        tap.track(&Poll::Ready(Err::<(), _>(io::ErrorKind::ConnectionReset.into())));
        assert_eq!(response_outcome(status.load(Ordering::Relaxed), "http"), (Some(404), None));
        assert_eq!(response_outcome(status.load(Ordering::Relaxed), "https"), (None, None));
    }

    #[tokio::test]
    async fn status_tap_is_byte_for_byte_and_reads_the_status() {
        let body = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        let status = Arc::new(AtomicU16::new(0));
        let (mut a, b) = tokio::io::duplex(4);
        let writer = tokio::spawn({
            let body = body.clone();
            async move {
                use tokio::io::AsyncWriteExt;
                for chunk in body.chunks(3) {
                    a.write_all(chunk).await.unwrap();
                }
            }
        });
        let mut tap = StatusTap::new(b, Arc::clone(&status));
        let mut out = Vec::new();
        tap.read_to_end(&mut out).await.unwrap();
        writer.await.unwrap();
        assert_eq!(out, body);
        assert_eq!(status.load(Ordering::Relaxed), 404);
    }
}
