use std::collections::HashSet;

use std::{io, time::Duration};
use tokio::io::{self as aio, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) async fn relay_response<C, U>(client: &mut C, upstream: &mut U, script: super::ResponseScript) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut upload, mut download) = aio::split(client);
    let (mut origin_read, mut origin_write) = aio::split(upstream);
    let forward = async {
        aio::copy(&mut upload, &mut origin_write).await?;
        origin_write.shutdown().await
    };
    let reverse = async {
        forward_response(&mut origin_read, &mut download, script).await?;
        download.shutdown().await
    };
    tokio::try_join!(forward, reverse).map(|_| ())
}

async fn forward_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    origin: &mut R,
    client: &mut W,
    (hook, method, ip, port): super::ResponseScript,
) -> io::Result<()> {
    let mut prefix = Vec::new();
    let peek = tokio::time::timeout(Duration::from_millis(250), async {
        let mut scratch = [0u8; 512];
        while prefix.len() < super::MAX_HTTP_HEADER_BYTES {
            let remaining = (super::MAX_HTTP_HEADER_BYTES - prefix.len()).min(scratch.len());
            let n = origin.read(&mut scratch[..remaining]).await?;
            if n == 0 {
                break;
            }
            prefix.extend_from_slice(&scratch[..n]);
            if let Some(end) = prefix.windows(4).position(|buf| buf == b"\r\n\r\n") {
                return Ok::<_, io::Error>(Some(end + 4));
            }
        }
        Ok(None)
    }).await;
    if let Ok(Ok(Some(end))) = &peek {
        let head = &prefix[..*end];
        if let Some(status) = response_status(head) {
            let original = head.to_vec();
            let task = tokio::task::spawn_blocking(move || hook(method, ip, port, status));
            if let Ok(Ok(headers)) = tokio::time::timeout(Duration::from_millis(300), task).await {
                append_headers(&mut prefix, &original, headers);
            }
        }
    }
    client.write_all(&prefix).await?;
    if let Ok(Err(err)) = peek {
        return Err(err);
    }
    aio::copy(origin, client).await?;
    Ok(())
}

fn response_status(head: &[u8]) -> Option<u16> {
    let head = std::str::from_utf8(head).ok()?;
    let line = head.split_once("\r\n")?.0;
    let (version, rest) = line.split_once(' ')?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let status = rest.split(' ').next()?;
    if status.len() != 3 || !status.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status = status.parse().ok()?;
    (200..=599).contains(&status).then_some(status)
}

pub(super) fn append_headers(
    payload: &mut Vec<u8>,
    original_head: &[u8],
    headers: Vec<(String, String)>,
) {
    if headers.is_empty() || headers.len() > 8 {
        return;
    }
    let Some(end) = payload.windows(4).position(|part| part == b"\r\n\r\n") else {
        return;
    };
    let Ok(head) = std::str::from_utf8(original_head) else {
        return;
    };
    let mut reserved = HashSet::new();
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            reserved.insert(name.trim().to_ascii_lowercase());
            if name.trim().eq_ignore_ascii_case("connection")
                || name.trim().eq_ignore_ascii_case("proxy-connection")
            {
                reserved.extend(value.split(',').map(|v| v.trim().to_ascii_lowercase()));
            }
        }
    }
    let mut patch = Vec::new();
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        let Some(suffix) = name.strip_prefix("x-clashnext-script-") else {
            return;
        };
        if suffix.is_empty()
            || name.len() > 64
            || !suffix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.len() > 256
            || !value.bytes().all(|b| (b' '..=b'~').contains(&b))
            || !reserved.insert(name.clone())
        {
            return;
        }
        patch.extend_from_slice(name.as_bytes());
        patch.extend_from_slice(b": ");
        patch.extend_from_slice(value.as_bytes());
        patch.extend_from_slice(b"\r\n");
    }
    if end + 4 + patch.len() <= super::MAX_HTTP_HEADER_BYTES {
        payload.splice(end + 2..end + 2, patch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_hook_accepts_only_final_http1_statuses() {
        assert_eq!(response_status(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        for head in [
            &b"HTTP/1.1 100 Continue\r\n\r\n"[..],
            &b"HTTP/1.1 101 Switching Protocols\r\n\r\n"[..],
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 2000 Invalid\r\n\r\n"[..],
        ] {
            assert_eq!(response_status(head), None);
        }
    }

    #[test]
    fn appends_only_headers_and_keeps_binary_body() {
        let mut packet = b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n\x00\xff".to_vec();
        let head = packet[..packet.len() - 2].to_vec();
        append_headers(&mut packet, &head, vec![("X-ClashNext-Script-Tag".into(), "ok".into())]);
        assert_eq!(packet, b"POST / HTTP/1.1\r\nContent-Length: 2\r\nx-clashnext-script-tag: ok\r\n\r\n\x00\xff");
    }

    #[test]
    fn invalid_or_connection_named_headers_reject_the_entire_patch() {
        let head = b"GET / HTTP/1.1\r\nConnection: X-ClashNext-Script-Local\r\n\r\n";
        for (name, value) in [("Host", "other"), ("x-clashnext-script-local", "x"),
            ("x-clashnext-script-bad", "x\r\ny"), ("X-ClashNext-Script-Ok", "duplicate")] {
            let mut packet = head.to_vec();
            append_headers(&mut packet, head, vec![("x-clashnext-script-ok".into(), "ok".into()), (name.into(), value.into())]);
            assert_eq!(packet, head);
        }
    }
}
