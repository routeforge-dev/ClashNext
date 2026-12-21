//! Bounded HTTP/1.x rewrite and Map Local execution for cleartext forward proxy requests (F4).
//!
//! Evaluation order:
//! 1. Map Local (short-circuits before dialing upstream)
//! 2. URL Rewrite (`reject*`, `302`/`307` redirect, or `header` target rewrite)
//! 3. Request Header Rewrite
//! 4. Normal policy routing and upstream dial
//! 5. Response Header Rewrite and bounded Response Body / JSON Rewrite

use crate::rewrite_session::RewriteHits;
use cn_ir::rewrite::{CompiledRewritePlan, HeaderPhase, MAX_REWRITE_BODY_BYTES};
use std::{io, sync::atomic::Ordering::Relaxed};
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
    let _ = apply_request(plan, url, new_origin_target, payload);
}

#[derive(Default)]
pub(super) struct RequestChanges {
    pub url: bool,
    pub headers: bool,
}

// Compare parsed fields, not wire whitespace. A retarget owns the Host change;
// Content-Length is adjusted only after checking response header rules.
fn headers_changed(head: &str, headers: &[(String, String)], authority: Option<&str>) -> bool {
    let original = head.split("\r\n").skip(1).filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        let name = name.trim();
        let value = match authority {
            Some(host) if name.eq_ignore_ascii_case("host") => host,
            _ => value.trim(),
        };
        Some((name, value))
    });
    original.ne(headers.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

pub(super) fn apply_request(
    plan: &CompiledRewritePlan,
    url: &str,
    new_origin_target: Option<(&str, &str)>,
    payload: &mut Vec<u8>,
) -> Option<RequestChanges> {
    let head_end = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head_str = std::str::from_utf8(&payload[..head_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, val) = line.split_once(':')?;
        headers.push((name.trim().to_owned(), val.trim().to_owned()));
    }

    let mut url_changed = false;
    let updated_req_line = if let Some((new_authority, new_path)) = new_origin_target {
        let mut parts = req_line.split_whitespace();
        let (method, path, version) = (parts.next()?, parts.next()?, parts.next()?);
        url_changed = path != new_path;
        let mut saw_host = false;
        for (k, v) in &mut headers {
            if k.eq_ignore_ascii_case("host") {
                if v.as_str() != new_authority {
                    new_authority.clone_into(v);
                    url_changed = true;
                }
                saw_host = true;
            }
        }
        if !saw_host {
            headers.insert(0, ("Host".to_owned(), new_authority.to_owned()));
            url_changed = true;
        }
        std::borrow::Cow::Owned(format!("{method} {new_path} {version}"))
    } else {
        std::borrow::Cow::Borrowed(req_line)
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
        return None;
    }
    let changes = RequestChanges {
        url: url_changed,
        headers: headers_changed(head_str, &headers, new_origin_target.map(|(host, _)| host)),
    };
    rebuilt.extend_from_slice(&payload[head_end + 4..]);
    *payload = rebuilt;
    Some(changes)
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
    relay_response(client, upstream, &plan, &url, None).await
}

pub(super) async fn relay_response<C, U>(
    client: &mut C,
    upstream: &mut U,
    plan: &CompiledRewritePlan,
    url: &str,
    hits: Option<&RewriteHits>,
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
        forward_rewritten_response(&mut origin_read, &mut download, plan, url, hits).await?;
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
    hits: Option<&RewriteHits>,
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
    let Some(status_line) = lines.next() else {
        client.write_all(&prefix).await?;
        aio::copy(origin, client).await?;
        return Ok(());
    };
    if parse_response_status(status_line).is_none() {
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
    let header_hit = hits.filter(|_| headers_changed(head_str, &headers, None));

    let leftover = &prefix[head_end + 4..];
    let can_rewrite_body = plan.has_body_rewrites(url)
        && !has_encoding
        && !is_chunked
        && content_length.map_or(true, |len| len <= MAX_REWRITE_BODY_BYTES);

    if !can_rewrite_body {
        write_response_head(client, status_line, &headers, header_hit).await?;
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
        write_response_head(client, status_line, &headers, header_hit).await?;
        client.write_all(&body).await?;
        aio::copy(origin, client).await?;
        return Ok(());
    }

    let updated = plan.apply_response_body(url, &body);
    let body_hit = hits.filter(|_| updated.as_ref().is_some_and(|new| new != &body));
    let final_body = if let Some(updated) = updated {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        headers.push(("Content-Length".to_owned(), updated.len().to_string()));
        updated
    } else {
        body
    };
    write_response_head(client, status_line, &headers, header_hit).await?;
    client.write_all(&final_body).await?;
    if let Some(hits) = body_hit {
        hits.response_body.fetch_add(1, Relaxed);
    }
    Ok(())
}

async fn write_response_head<W: AsyncWrite + Unpin>(
    client: &mut W,
    status_line: &str,
    headers: &[(String, String)],
    header_hit: Option<&RewriteHits>,
) -> io::Result<()> {
    client.write_all(&serialize_response_head(status_line, headers)).await?;
    if let Some(hits) = header_hit {
        hits.response_headers.fetch_add(1, Relaxed);
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn test_plan(module: &str) -> CompiledRewritePlan {
    let input = format!("#!name=Rewrite test\n{module}");
    let spec = cn_ir::rewrite::parse_rewrite_module(&input, &Default::default()).unwrap();
    CompiledRewritePlan::compile(&spec, None).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "http://localhost/test";

    #[test]
    fn request_counts_ignore_host_normalization_cancelled_rules_and_oversize_fallback() {
        let plan = test_plan(
            "[Header Rewrite]\nhttp-request /test$ header-add X-Temp value\n\
             http-request /test$ header-del X-Temp\nhttp-request /test$ header-replace X-Same val\n",
        );
        let mut payload = b"POST /test HTTP/1.1\r\nHost: old\r\nX-Same:\tval\r\n\r\nbody".to_vec();
        let same_target = Some(("localhost", "/test"));
        let change = apply_request(&plan, URL, same_target, &mut payload).unwrap();
        assert!(change.url && !change.headers);
        assert!(payload.ends_with(b"\r\n\r\nbody"));
        let same = apply_request(&plan, URL, same_target, &mut payload).unwrap();
        assert!(!same.url && !same.headers);
        let huge_path = format!("/{}", "a".repeat(crate::MAX_HTTP_HEADER_BYTES));
        assert!(apply_request(&plan, URL, Some(("other", &huge_path)), &mut payload).is_none());
        assert_eq!(payload, b"POST /test HTTP/1.1\r\nHost: localhost\r\nX-Same: val\r\n\r\nbody");
    }

    #[tokio::test]
    async fn response_hits_exclude_noops_fallbacks_and_automatic_length_changes() {
        let plan = test_plan(
            "[Header Rewrite]\nhttp-response /test$ header-del X-Missing\n\
             [Body Rewrite]\nhttp-response /test$ same same\nhttp-response /test$ old longer\n",
        );
        let hits = RewriteHits::default();
        for input in [
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nsame",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nold",
            "HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\nold",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nold\r\n0\r\n\r\n",
        ] {
            let mut output = Vec::new();
            forward_rewritten_response(&mut input.as_bytes(), &mut output, &plan, URL, Some(&hits))
                .await.unwrap();
            assert_eq!(output, input.as_bytes());
        }
        assert_eq!(hits.response_body.load(Relaxed), 0);
        let mut input = &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold"[..];
        let mut output = Vec::new();
        forward_rewritten_response(&mut input, &mut output, &plan, URL, Some(&hits)).await.unwrap();
        assert_eq!(output, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nlonger");
        assert_eq!(hits.response_body.load(Relaxed), 1);
        assert_eq!(hits.response_headers.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn failed_response_write_does_not_record_unwritten_changes() {
        let plan = test_plan(
            "[Header Rewrite]\nhttp-response /test$ header-add X-Test changed\n\
             [Body Rewrite]\nhttp-response /test$ old new\n",
        );
        let hits = RewriteHits::default();
        let mut input = &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold"[..];
        let (mut writer, reader) = aio::duplex(128);
        drop(reader);
        let result = forward_rewritten_response(&mut input, &mut writer, &plan, URL, Some(&hits)).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(hits.response_headers.load(Relaxed), 0);
        assert_eq!(hits.response_body.load(Relaxed), 0);
    }
}
