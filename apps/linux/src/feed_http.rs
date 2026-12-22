//! The module downloader accepts only public HTTPS. Keep that boundary for
//! profiles, but allow private query tokens and cap the body at the profile limit.
use cn_client::MAX_PROFILE_BYTES;
use reqwest::{header, redirect, Client, ClientBuilder, StatusCode, Url};
use std::{net::{IpAddr, SocketAddr}, time::Duration};

pub(super) const URL_LIMIT: usize = 8192;
pub(super) const ADDRESS: &str = "请输入规范的 HTTPS 公网域名地址（443，最多 8192 字节），不能含用户信息或片段。";
const NETWORK: &str = "网络或 TLS 连接失败，请检查网络后重试。";
const TIMEOUT: &str = "下载超时，请重试。";
const TOO_LARGE: &str = "订阅超过 8 MiB。";
const LIMIT: Duration = Duration::from_secs(20);

pub(super) fn endpoint(raw: &str) -> Result<Url, &'static str> {
    if raw.len() > URL_LIMIT || raw.contains(['#', '\\']) || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ADDRESS);
    }
    let url = Url::parse(raw).map_err(|_| ADDRESS)?;
    let host = url.domain().ok_or(ADDRESS)?;
    if url.scheme() != "https" || url.port().is_some() || url.as_str() != raw
        || !url.username().is_empty() || url.password().is_some() || host.len() > 253
        || !host.contains('.') || host.ends_with(".local") || host.ends_with(".localhost")
        || !host.split('.').all(|s| (1..=63).contains(&s.len()) && !s.starts_with('-') && !s.ends_with('-')
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')) {
        return Err(ADDRESS);
    }
    Ok(url)
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !matches!(v4.octets(),
            [0 | 10 | 127 | 224..=255, ..] | [100, 64..=127, ..] | [169, 254, ..]
            | [172, 16..=31, ..] | [192, 0, 0 | 2, _] | [192, 88, 99, _] | [192, 168, ..]
            | [198, 18 | 19, ..] | [198, 51, 100, _] | [203, 0, 113, _]),
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&a) && !matches!((a, b),
                (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff))
        }
    }
}

pub(super) async fn download(url: Url) -> Result<Vec<u8>, &'static str> {
    tokio::time::timeout(LIMIT, async {
        let host = url.domain().ok_or(ADDRESS)?;
        let addresses: Vec<_> = tokio::net::lookup_host((host, 443)).await.map_err(|_| NETWORK)?.collect();
        if addresses.is_empty() || !addresses.iter().all(|addr| public(addr.ip())) {
            return Err("订阅域名未全部解析到公网地址，已阻止连接。");
        }
        get(Client::builder(), url, &addresses).await
    }).await.map_err(|_| TIMEOUT)?
}

fn transport(error: reqwest::Error) -> &'static str {
    if error.is_timeout() { TIMEOUT } else { NETWORK }
}

async fn get(builder: ClientBuilder, url: Url, addresses: &[SocketAddr]) -> Result<Vec<u8>, &'static str> {
    // Fresh clients have no cookie jar, credentials, referrer or shared connection pool.
    let client = builder.https_only(true).no_proxy().redirect(redirect::Policy::none()).referer(false)
        .resolve_to_addrs(url.domain().ok_or(ADDRESS)?, addresses).timeout(LIMIT).build().map_err(transport)?;
    let mut reply = client.get(url).header(header::ACCEPT_ENCODING, "identity").send().await.map_err(transport)?;
    if reply.status() != StatusCode::OK {
        return Err(match reply.status().as_u16() {
            300..=399 => "已拒绝订阅重定向，请使用最终地址。",
            401 | 403 => "订阅认证失败或访问被拒绝。",
            404 => "未找到订阅，请核对地址。",
            429 => "请求过多，请稍后重试。",
            500..=599 => "订阅服务端错误，请稍后重试。",
            _ => "订阅未返回 HTTP 200。",
        });
    }
    if reply.headers().contains_key(header::CONTENT_RANGE) || reply.headers().contains_key(header::CONTENT_ENCODING) {
        return Err("已拒绝分段或压缩的订阅响应。");
    }
    let len = reply.content_length().unwrap_or(0);
    if len > MAX_PROFILE_BYTES as u64 { return Err(TOO_LARGE); }
    let mut data = Vec::with_capacity(len as usize);
    while let Some(chunk) = reply.chunk().await.map_err(transport)? {
        if chunk.len() > MAX_PROFILE_BYTES - data.len() { return Err(TOO_LARGE); }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener};

    #[test]
    fn subscription_url_and_dns_reject_ambiguous_credentials_and_private_answers() {
        for raw in ["http://a.test/a", "https://@a.test/", "https://u:pass@a.test/", "https://a.test/#",
            "https://a.test/a#secret", "https://a.test/../a", "https://a.test:8443/", "https://127.1/",
            "https://[::1]/", "https://x.local/", "https://host/", "https://a.test/\n"] {
            assert_eq!(endpoint(raw).err(), Some(ADDRESS));
        }
        assert!(endpoint(&format!("https://a.test/{}", "a".repeat(8192))).is_err());
        for ip in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "::1", "::ffff:127.0.0.1", "fc00::1"] {
            assert!(!public(ip.parse().unwrap()));
        }
        assert!(public("1.1.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn subscription_tls_no_redirect_cookie_partial_or_oversize() {
        let chain = cn_dns::test_pki::issue_localhost_chain("profiles.test", [21; 32], [22; 32]);
        let acceptor = tokio_rustls::TlsAcceptor::from(chain.server_config());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = [listener.local_addr().unwrap()];
        for (reply, valid) in [
            ("200 OK\r\nSet-Cookie: test=private\r\nContent-Length: 5\r\n\r\nrules".to_owned(), true),
            ("302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n".to_owned(), false),
            ("206 Partial Content\r\nContent-Length: 0\r\n\r\n".to_owned(), false),
            ("200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n".to_owned(), false),
            (format!("200 OK\r\nContent-Length: {}\r\n\r\n", MAX_PROFILE_BYTES + 1), false),
        ] {
            let server = async {
                let mut stream = acceptor.accept(listener.accept().await.unwrap().0).await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") { head.push(stream.read_u8().await.unwrap()); }
                let request = String::from_utf8(head).unwrap().to_ascii_lowercase();
                assert!(request.starts_with("get /one?key=private http/1.1\r\n"));
                assert!(!request.contains("cookie:") && !request.contains("authorization:") && !request.contains("referer:"));
                stream.write_all(format!("HTTP/1.1 {reply}").as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            };
            let builder = Client::builder().add_root_certificate(reqwest::Certificate::from_der(&chain.ca_der).unwrap());
            let url = endpoint("https://profiles.test/one?key=private").unwrap();
            let (_, result) = tokio::join!(server, get(builder, url, &addresses));
            if valid { assert_eq!(result.unwrap(), b"rules"); }
            else { assert!(!result.unwrap_err().contains("private")); }
        }
    }
}
