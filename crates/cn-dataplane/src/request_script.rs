use std::collections::HashSet;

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
