//! Single-object SigV4 requests. No query parameters, redirects or unsigned payloads.
use super::{Etag, HttpEndpoint, RemoteVault, SyncError, WebDavClient};
use ring::{digest, hmac};
use rustls::RootCertStore;
use url::Url;
use zeroize::Zeroizing;

pub struct S3Client(WebDavClient);

pub(super) struct Signer {
    region: String,
    access: Zeroizing<String>,
    secret: Zeroizing<String>,
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, bytes))
}
fn mac(key: &[u8], text: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes())
}

impl Signer {
    pub(super) fn headers(
        &self,
        method: &str,
        host: &str,
        path: &str,
        body: &[u8],
        date: &str,
        extra: Option<(&str, &[u8])>,
    ) -> Zeroizing<String> {
        let day = &date[..8];
        let payload = hash(body);
        let scope = format!("{day}/{}/s3/aws4_request", self.region);
        let mut signed = String::from("host;");
        let mut canonical = format!("{method}\n{path}\n\nhost:{host}\n").into_bytes();
        // If-Match, If-None-Match and Range sort after Host. Opaque ETags need
        // not be UTF-8, so sign the exact value sent on the wire.
        if let Some((name, value)) = extra {
            let name = name.to_ascii_lowercase();
            signed.push_str(&name);
            signed.push(';');
            canonical.extend_from_slice(name.as_bytes());
            canonical.push(b':');
            canonical.extend_from_slice(value);
            canonical.push(b'\n');
        }
        signed.push_str("x-amz-content-sha256;x-amz-date");
        canonical.extend_from_slice(
            format!("x-amz-content-sha256:{payload}\nx-amz-date:{date}\n\n{signed}\n{payload}")
                .as_bytes(),
        );
        let text = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", hash(&canonical));
        let key = Zeroizing::new(format!("AWS4{}", self.secret.as_str()));
        let mut derived = mac(key.as_bytes(), day);
        for field in [&*self.region, "s3", "aws4_request"] {
            derived = mac(derived.as_ref(), field);
        }
        let signature = hex::encode(mac(derived.as_ref(), &text).as_ref());
        Zeroizing::new(format!("x-amz-date: {date}\r\nx-amz-content-sha256: {payload}\r\nAuthorization: AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}\r\n",self.access.as_str()))
    }
}

fn object_url(endpoint: &str, bucket: &str, key: &str, path_style: bool) -> Result<Url, SyncError> {
    let mut url = Url::parse(endpoint).map_err(|_| SyncError::InvalidEndpoint)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || endpoint.contains('@')
        || bucket.is_empty()
        || bucket.split('.').any(str::is_empty)
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        || key.is_empty()
        || key.len() > 1024
        || key.split('/').any(|s| matches!(s, "." | ".."))
    {
        return Err(SyncError::InvalidEndpoint);
    }
    let mut path = if path_style {
        format!("/{bucket}/")
    } else {
        let host = url.domain().ok_or(SyncError::InvalidEndpoint)?;
        url.set_host(Some(&format!("{bucket}.{host}")))
            .map_err(|_| SyncError::InvalidEndpoint)?;
        String::from("/")
    };
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() || b"/._~-".contains(&b) {
            path.push(b as char)
        } else {
            path.push_str(&format!("%{b:02X}"))
        }
    }
    url.set_path(&path);
    Ok(url)
}

impl S3Client {
    #[allow(clippy::too_many_arguments)]
    pub fn with_roots(
        endpoint: &str,
        region: &str,
        bucket: &str,
        key: &str,
        path_style: bool,
        access: String,
        secret: String,
        roots: RootCertStore,
    ) -> Result<Self, SyncError> {
        if access.is_empty()
            || secret.is_empty()
            || region.is_empty()
            || !access
                .bytes()
                .chain(region.bytes())
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(SyncError::InvalidEndpoint);
        }
        let endpoint =
            HttpEndpoint::new(object_url(endpoint, bucket, key, path_style)?, roots, true)?;
        Ok(Self(WebDavClient::signed(
            endpoint,
            Signer {
                region: region.into(),
                access: Zeroizing::new(access),
                secret: Zeroizing::new(secret),
            },
        )))
    }
}

impl RemoteVault for S3Client {
    fn get(&self) -> Result<Option<(Vec<u8>, Etag)>, SyncError> {
        self.0.get()
    }
    fn put(&self, bytes: &[u8], expected: Option<Etag>) -> Result<Etag, SyncError> {
        self.0.put(bytes, expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn signer() -> Signer {
        Signer {
            region: "us-east-1".into(),
            access: Zeroizing::new("AKIAIOSFODNN7EXAMPLE".into()),
            secret: Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
        }
    }
    #[test]
    fn aws_get_object_example() {
        // Amazon S3 API Reference, sig-v4-header-based-auth, Example: GET Object.
        let h = signer().headers(
            "GET",
            "examplebucket.s3.amazonaws.com",
            "/test.txt",
            b"",
            "20130524T000000Z",
            Some(("Range", b"bytes=0-9")),
        );
        assert!(h.ends_with(
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41\r\n"
        ));
        assert_eq!(
            object_url("https://s3.amazonaws.com", "examplebucket", "f/a +%", false)
                .unwrap()
                .as_str(),
            "https://examplebucket.s3.amazonaws.com/f/a%20%2B%25"
        );
    }

    #[test]
    fn signed_loopback_retry_and_conflict() {
        use std::{
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let s = signer();
        let client = S3Client::with_roots(
            &format!("http://{host}"),
            &s.region,
            "bucket",
            "a b",
            true,
            s.access.to_string(),
            s.secret.to_string(),
            super::super::webpki_roots(),
        )
        .unwrap();
        let server = std::thread::spawn(move || {
            drop(listener.accept().unwrap());
            let mut stored = Vec::new();
            for (method, status) in [("PUT", 201), ("GET", 200), ("PUT", 412)] {
                let mut stream = BufReader::new(listener.accept().unwrap().0);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(stream.read_line(&mut head).unwrap(), 0);
                }
                assert!(head.starts_with(&format!("{method} /bucket/a%20b HTTP/1.1")));
                let header = |key: &str| head.lines().find_map(|line| line.strip_prefix(key));
                let mut body = vec![0; header("Content-Length: ").unwrap_or("0").parse().unwrap()];
                stream.read_exact(&mut body).unwrap();
                let condition: Option<(&str, &[u8])> = match status {
                    201 => Some(("If-None-Match", b"*")),
                    412 => Some(("If-Match", b"\"one\"")),
                    _ => None,
                };
                let expected = s.headers(
                    method,
                    &host,
                    "/bucket/a%20b",
                    &body,
                    header("x-amz-date: ").unwrap(),
                    condition,
                );
                assert!(head.contains(expected.as_str()));
                if status == 201 {
                    assert!(head.contains("If-None-Match: *"));
                    stored = body;
                }
                if status == 412 {
                    assert!(head.contains("If-Match: \"one\""));
                }
                let reply = if method == "GET" {
                    stored.as_slice()
                } else {
                    &[]
                };
                write!(
                    stream.get_mut(),
                    "HTTP/1.1 {status} Response\r\nETag: \"one\"\r\nContent-Length: {}\r\n\r\n",
                    reply.len()
                )
                .unwrap();
                stream.get_mut().write_all(reply).unwrap();
            }
        });
        let bytes = crate::encrypt(b"example", b"test password").unwrap();
        let etag = client.put(&bytes, None).unwrap();
        assert_eq!(client.get().unwrap(), Some((bytes.clone(), etag.clone())));
        assert!(matches!(
            client.put(&bytes, Some(etag)),
            Err(SyncError::Conflict)
        ));
        server.join().unwrap();
    }
}
