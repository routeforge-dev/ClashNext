use url::Url;

pub fn https_endpoint(s: &str) -> Result<&str, &'static str> {
    if s.chars().any(|c| c.is_control() || c.is_whitespace())
        || s.contains(['\\', '?', '#'])
    {
        return Err("forbidden character");
    }
    let (scheme, rest) = s.split_once("://").ok_or("missing scheme")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err("HTTPS required");
    }
    let (authority, path) = rest.split_once('/').ok_or("missing path")?;
    if authority.is_empty() || authority.contains('@') {
        return Err("missing host or userinfo");
    }
    let u = Url::parse(s).map_err(|_| "invalid URL")?;
    if u.host().is_none() {
        return Err("missing host");
    }
    for seg in path.split('/') {
        check_segment(seg)?;
    }
    Ok(s)
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn check_segment(seg: &str) -> Result<(), &'static str> {
    let mut bytes = seg.as_bytes().to_vec();
    let mut first = true;
    for _ in 0..4 {
        if bytes == b"." || bytes == b".." {
            return Err("dot segment");
        }
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                match bytes.get(i + 1..i + 3)
                    .and_then(|h| Some(hex(h[0])? * 16 + hex(h[1])?))
                {
                    Some(b) => {
                        if matches!(b, b'/' | b'\\' | 0..=31 | 127) {
                            return Err("encoded separator or control byte");
                        }
                        out.push(b);
                        i += 3;
                        continue;
                    }
                    None if first => return Err("invalid escape"),
                    None => {}
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        if out.len() == bytes.len() {
            return Ok(());
        }
        bytes = out;
        first = false;
    }
    Err("excessive encoding")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_original() {
        for s in ["https://a:443/a%20b", "https://[::1]:9443/", "https://a/a%25"] {
            assert_eq!(https_endpoint(s), Ok(s));
        }
    }

    #[test]
    fn rejects_bad_input() {
        for s in [
            "http://a/", "https:///x", "https://a", "https://@a/",
            "https://u:p@a/", "https://a/?", "https://a/#",
            "https://a/\\x", "https://a/\nx", "https://a/../x",
            "https://a/.%2e/x", "https://a/%252e%252E/x",
            "https://a/a%2fb", "https://a/%5c", "https://a/%00",
            "https://a/%2",
        ] {
            assert!(https_endpoint(s).is_err(), "{s:?}");
        }
    }
}
