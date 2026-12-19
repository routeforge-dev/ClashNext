//! Bounded HTTP/1.x rewrite and Map Local execution for cleartext forward proxy requests (F4).
//!
//! Evaluation order:
//! 1. Map Local (short-circuits before dialing upstream)
//! 2. URL Rewrite (`reject*`, `302`/`307` redirect, or `header` target rewrite)
//! 3. Request Header Rewrite
//! 4. Normal policy routing and upstream dial
//! 5. Response Header Rewrite and bounded Response Body / JSON Rewrite

use cn_ir::rewrite::{CompiledRewritePlan, HeaderPhase, MAX_REWRITE_BODY_BYTES};
use std::io;
use tokio::io::{self as aio, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

pub(super) async fn send_redirect<W: AsyncWrite + Unpin>(
    client: &mut W,
    status: u16,
    location: &str,
) -> io::Result<()> {
    let reason = reason_phrase(status);
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nLocation: {location}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    client.write_all(resp.as_bytes()).await?;
    client.flush().await?;
    client.shutdown().await
}

pub(super) async fn send_synthetic<W: AsyncWrite + Unpin>(
    client: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let reason = reason_phrase(status);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        client.write_all(body).await?;
    }
    client.flush().await?;
    client.shutdown().await
}

/// Rewrite the request line (`METHOD origin_path HTTP/1.1`) and `Host` header when a `header`
/// URL rewrite changes the target URL, then apply matching `http-request` header rules.
pub(super) fn rewrite_request_payload(
    plan: &CompiledRewritePlan,
    url: &str,
    new_origin_target: Option<(&str, &str)>,
    payload: &mut Vec<u8>,
) {
    let Some(head_end) = payload.windows(4).position(|w| w == b"\r\n\r\n") else {
        return;
    };
    let Ok(head_str) = std::str::from_utf8(&payload[..head_end]) else {
        return;
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return;
        };
        headers.push((name.trim().to_owned(), val.trim().to_owned()));
    }

    let updated_req_line = if let Some((new_authority, new_path)) = new_origin_target {
        let mut parts = req_line.split_whitespace();
        let (Some(method), Some(_), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
            return;
        };
        let mut saw_host = false;
        for (k, v) in &mut headers {
            if k.eq_ignore_ascii_case("host") {
                *v = new_authority.to_owned();
                saw_host = true;
            }
        }
        if !saw_host {
            headers.insert(0, ("Host".to_owned(), new_authority.to_owned()));
        }
        format!("{method} {new_path} {version}")
    } else {
        req_line.to_owned()
    };

    plan.apply_headers(HeaderPhase::Request, url, &mut headers);

    let mut rebuilt = Vec::with_capacity(payload.len() + 128);
    rebuilt.extend_from_slice(updated_req_line.as_bytes());
    rebuilt.extend_from_slice(b"\r\n");
    for (k, v) in &headers {
        rebuilt.extend_from_slice(k.as_bytes());
        rebuilt.extend_from_slice(b": ");
        rebuilt.extend_from_slice(v.as_bytes());
        rebuilt.extend_from_slice(b"\r\n");
    }
    rebuilt.extend_from_slice(b"\r\n");
    if rebuilt.len() > super::MAX_HTTP_HEADER_BYTES {
        return;
    }
    rebuilt.extend_from_slice(&payload[head_end + 4..]);
    *payload = rebuilt;
}

pub(super) async fn relay_rewrite_response<C, U>(
    client: &mut C,
    upstream: &mut U,
    plan: std::sync::Arc<CompiledRewritePlan>,
    url: String,
) -> io::Result<()>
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
        forward_rewritten_response(&mut origin_read, &mut download, &plan, &url).await?;
        download.shutdown().await
    };
    tokio::try_join!(forward, reverse).map(|_| ())
}

fn parse_response_status(status_line: &str) -> Option<u16> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next()?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = code.parse().ok()?;
    (200..=599).contains(&status).then_some(status)
}

fn serialize_response_head(status_line: &str, headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(status_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

async fn forward_rewritten_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    origin: &mut R,
    client: &mut W,
    plan: &CompiledRewritePlan,
    url: &str,
) -> io::Result<()> {
    let mut prefix = Vec::with_capacity(1024);
    let mut scratch = [0u8; 1024];
    let mut header_end = None;
    while prefix.len() < super::MAX_HTTP_HEADER_BYTES {
        let remaining = (super::MAX_HTTP_HEADER_BYTES - prefix.len()).min(scratch.len());
        let n = origin.read(&mut scratch[..remaining]).await?;
        if n == 0 {
            break;
        }
        prefix.extend_from_slice(&scratch[..n]);
        if let Some(pos) = prefix.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
    }

    let Some(head_end) = header_end else {
        client.write_all(&prefix).await?;
        aio::copy(origin, client).await?;
        return Ok(());
    };

    let Ok(head_str) = std::str::from_utf8(&prefix[..head_end]) else {
        client.write_all(&prefix).await?;
        aio::copy(origin, client).await?;
        return Ok(());
    };
    let mut lines = head_str.split("\r\n");
    let Some(status_line) = lines.next().map(str::to_owned) else {
        client.write_all(&prefix).await?;
        aio::copy(origin, client).await?;
        return Ok(());
    };
    if parse_response_status(&status_line).is_none() {
        client.write_all(&prefix).await?;
        aio::copy(origin, client).await?;
        return Ok(());
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut has_encoding = false;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            client.write_all(&prefix).await?;
            aio::copy(origin, client).await?;
            return Ok(());
        };
        let k = name.trim();
        let v = val.trim();
        if k.eq_ignore_ascii_case("content-encoding") && !v.eq_ignore_ascii_case("identity") {
            has_encoding = true;
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            is_chunked = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            content_length = v.parse::<usize>().ok();
        }
        headers.push((k.to_owned(), v.to_owned()));
    }

    plan.apply_headers(HeaderPhase::Response, url, &mut headers);

    let leftover = &prefix[head_end + 4..];
    let can_rewrite_body = plan.has_body_rewrites(url)
        && !has_encoding
        && !is_chunked
        && content_length.map_or(true, |len| len <= MAX_REWRITE_BODY_BYTES);

    if !can_rewrite_body {
        let head_bytes = serialize_response_head(&status_line, &headers);
        client.write_all(&head_bytes).await?;
        if !leftover.is_empty() {
            client.write_all(leftover).await?;
        }
        aio::copy(origin, client).await?;
        return Ok(());
    }

    // Buffer up to MAX_REWRITE_BODY_BYTES + 1; if exceeded, fall back to streaming unchanged.
    let mut body = Vec::with_capacity(content_length.unwrap_or(4096).min(MAX_REWRITE_BODY_BYTES));
    body.extend_from_slice(leftover);
    let mut overflowed = body.len() > MAX_REWRITE_BODY_BYTES;
    while !overflowed {
        if let Some(expected) = content_length {
            if body.len() >= expected {
                break;
            }
        }
        let n = origin.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&scratch[..n]);
        if body.len() > MAX_REWRITE_BODY_BYTES {
            overflowed = true;
        }
    }

    if overflowed {
        let head_bytes = serialize_response_head(&status_line, &headers);
        client.write_all(&head_bytes).await?;
        client.write_all(&body).await?;
        aio::copy(origin, client).await?;
        return Ok(());
    }

    let final_body = match plan.apply_response_body(url, &body) {
        Some(updated) => {
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
            headers.push(("Content-Length".to_owned(), updated.len().to_string()));
            updated
        }
        None => body,
    };
    let head_bytes = serialize_response_head(&status_line, &headers);
    client.write_all(&head_bytes).await?;
    if !final_body.is_empty() {
        client.write_all(&final_body).await?;
    }
    Ok(())
}
