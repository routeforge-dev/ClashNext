use super::{process, valid_host, Action, Entry, Error, Response, MAX_ENTRIES, MAX_PROFILE_BYTES, REQUEST_LIMIT};
use reqwest::{header, redirect, Client, ClientBuilder, StatusCode, Url};
use ring::digest::{digest, Context, SHA256};
use serde::Deserialize;
use std::{fs, net::{IpAddr, SocketAddr}, path::Path, time::Duration};

const MAX_BYTES: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Remote {
    RemoteAdd { url: String, #[serde(default)] arguments: Vec<(String, String)> },
    RemoteUpdate { url: String, index: usize, #[serde(default)] arguments: Vec<(String, String)> },
}

fn endpoint(raw: &str) -> Result<Url, Error> {
    if raw.contains('?') { return Err(Error::Invalid); }
    subscription_endpoint(raw)
}

pub(crate) fn subscription_endpoint(raw: &str) -> Result<Url, Error> {
    if raw.len() > 8192 || raw.contains(['#', '\\']) || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::Invalid);
    }
    let url = Url::parse(raw).map_err(|_| Error::Invalid)?;
    if url.scheme() != "https" || url.port().is_some() || url.as_str() != raw || !url.domain().is_some_and(valid_host)
        || !url.username().is_empty() || url.password().is_some() {
        return Err(Error::Invalid);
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

pub(crate) struct Download {
    pub text: String,
    pub usage: String,
}

pub(crate) async fn download(url: &Url, subscription: bool) -> Result<Download, Error> {
    let host = url.domain().ok_or(Error::Invalid)?;
    let addresses: Vec<_> = tokio::net::lookup_host((host, 443)).await.map_err(|_| Error::Io)?.collect();
    if addresses.is_empty() || !addresses.iter().all(|a| public(a.ip())) { return Err(Error::Invalid); }
    // Pin the checked answers while keeping the original hostname for TLS and Host.
    get(Client::builder(), url, &addresses, subscription).await
}

async fn get(builder: ClientBuilder, url: &Url, addresses: &[SocketAddr], subscription: bool) -> Result<Download, Error> {
    let limit = if subscription { MAX_PROFILE_BYTES } else { MAX_BYTES };
    let client = builder.https_only(true).no_proxy().redirect(redirect::Policy::none()).referer(false)
        .resolve_to_addrs(url.domain().ok_or(Error::Invalid)?, addresses)
        .timeout(TIMEOUT).build().map_err(|_| Error::Io)?;
    let mut response = client.get(url.clone()).header(header::ACCEPT_ENCODING, "identity")
        .send().await.map_err(|_| Error::Io)?;
    if response.status() != StatusCode::OK || response.headers().contains_key(header::CONTENT_RANGE)
        || response.headers().contains_key(header::CONTENT_ENCODING)
        || response.content_length().is_some_and(|len| len > limit as u64) {
        return Err(Error::Invalid);
    }
    let mut usage = String::new();
    if subscription {
        let mut expiry = None;
        for header in response.headers().get_all("subscription-userinfo") {
            let text = header.to_str().map_err(|_| Error::Invalid)?;
            if usage.len() + text.len() > 8192 { return Err(Error::Invalid); }
            if !usage.is_empty() { usage.push(';'); }
            usage.push_str(text);
            for field in text.split(';') {
                let Some((key, value)) = field.split_once('=') else { continue; };
                if !key.trim().eq_ignore_ascii_case("expire") { continue; }
                let value = value.trim().parse::<u64>().map_err(|_| Error::Invalid)?;
                if expiry.replace(value).is_some() { return Err(Error::Invalid); }
            }
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| Error::Invalid)?.as_secs();
        if expiry.is_some_and(|time| time != 0 && time <= now) { return Err(Error::Invalid); }
    }
    let mut bytes = Vec::with_capacity(response.content_length().unwrap_or(0) as usize);
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Io)? {
        if chunk.len() > limit - bytes.len() { return Err(Error::Invalid); }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Download { text:String::from_utf8(bytes).map_err(|_| Error::Invalid)?, usage })
}

/// Authorize one fetch on a blocking host worker. Never called by the offline JSON parser.
pub fn remote_request(dir: &Path, profile: &[u8], raw: &[u8], expected: Option<&str>) -> Result<Response, Error> {
    review_download(dir, profile, raw, expected, |url| {
        if tokio::runtime::Handle::try_current().is_ok() { return Err(Error::Busy); }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| Error::Io)?;
        let result = rt.block_on(async { tokio::time::timeout(TIMEOUT, download(url, false)).await });
        // A timed-out system resolver may still be completing its blocking lookup.
        rt.shutdown_background();
        Ok(result.map_err(|_| Error::Io)??.text)
    })
}

fn review_download(dir: &Path, profile: &[u8], raw: &[u8], expected: Option<&str>,
                   fetch: impl FnOnce(&Url) -> Result<String, Error>) -> Result<Response, Error> {
    if !(1..=MAX_PROFILE_BYTES).contains(&profile.len()) || !(1..=REQUEST_LIMIT).contains(&raw.len())
        || !dir.is_absolute() || !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
        || expected.is_some_and(|rev| rev.len() != 64 || !rev.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(Error::Invalid);
    }
    let (address, index, arguments) = match serde_json::from_slice(raw).map_err(|_| Error::Invalid)? {
        Remote::RemoteAdd { url, arguments } => (url, None, arguments),
        Remote::RemoteUpdate { url, index, arguments } if index < MAX_ENTRIES => (url, Some(index), arguments),
        _ => return Err(Error::Invalid),
    };
    let url = endpoint(&address)?;
    let source = fetch(&url)?;
    // Disabled modules don't change rendered YAML. Bind the actual bytes as well as the request.
    let mut binding = Context::new(&SHA256);
    binding.update(b"cn-remote-module-v1");
    binding.update(digest(&SHA256, raw).as_ref());
    binding.update(digest(&SHA256, source.as_bytes()).as_ref());
    let entry = Entry { source, arguments, enabled: false, remote_host: url.domain().map(str::to_owned) };
    process(dir, profile, binding.finish().as_ref(), expected, Action::Downloaded { index, entry })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module_library::request;
    use serde_json::json;
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener};

    #[test]
    fn only_exact_https_and_public_answers_are_eligible() {
        assert!(endpoint("https://modules.example.com/m.sgmodule").is_ok());
        for raw in ["http://a.test/m", "https://@a.test/m", "https://u:p@a.test/m", "https://a.test/m?key",
            "https://a.test/m#x", "https://a.test:444/m", "https://a.test/../m", "https://a.test/\nx",
            "https://127.1/m", "https://[::1]/m", "https://host.local/m", "https://localhost/m"] {
            assert!(endpoint(raw).is_err(), "{raw}");
        }
        assert!(endpoint(&format!("https://a.test/{}", "a".repeat(8192))).is_err());
        for addr in ["127.0.0.1", "10.1.2.3", "100.64.1.1", "169.254.1.1", "192.168.0.1", "192.0.2.1",
            "0.0.0.0", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "2001:db8::1", "2002::1"] {
            assert!(!public(addr.parse().unwrap()), "{addr}");
        }
        assert!(public("1.1.1.1".parse().unwrap()) && public("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn pinned_tls_get_refuses_redirect_partial_and_oversize() {
        let chain = cn_dns::test_pki::issue_localhost_chain("modules.test", [17; 32], [18; 32]);
        let acceptor = tokio_rustls::TlsAcceptor::from(chain.server_config());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = endpoint("https://modules.test/one").unwrap();
        for (reply, valid) in [
            ("200 OK\r\nContent-Length: 6\r\n\r\n[Rule]".to_owned(), true),
            ("302 Found\r\nLocation: /two\r\nContent-Length: 0\r\n\r\n".to_owned(), false),
            ("206 Partial Content\r\nContent-Length: 6\r\n\r\n[Rule]".to_owned(), false),
            ("200 OK\r\nContent-Length: 1048577\r\n\r\n".to_owned(), false),
            (format!("200 OK\r\nTransfer-Encoding: chunked\r\n\r\n100001\r\n{}\r\n0\r\n\r\n", "x".repeat(MAX_BYTES + 1)), false),
        ] {
            let server = async {
                let mut stream = acceptor.accept(listener.accept().await.unwrap().0).await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") { head.push(stream.read_u8().await.unwrap()); }
                let text = String::from_utf8(head).unwrap().to_ascii_lowercase();
                assert!(text.starts_with("get /one http/1.1\r\n") && text.contains("\r\nhost: modules.test\r\n"));
                assert!(!text.contains("authorization:") && !text.contains("cookie:"));
                stream.write_all(format!("HTTP/1.1 {reply}").as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            };
            let builder = Client::builder().add_root_certificate(reqwest::Certificate::from_der(&chain.ca_der).unwrap());
            let addresses = [addr];
            let (_, result) = tokio::join!(server, get(builder, &url, &addresses, false));
            if valid { assert_eq!(result.unwrap().text, "[Rule]"); } else { assert!(matches!(result, Err(Error::Invalid))); }
        }
    }

    #[tokio::test]
    async fn approved_subscription_response_rejects_expired_ambiguous_and_redirected_content() {
        let chain = cn_dns::test_pki::issue_localhost_chain("feeds.test", [31; 32], [32; 32]);
        let acceptor = tokio_rustls::TlsAcceptor::from(chain.server_config());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = [listener.local_addr().unwrap()];
        let url = subscription_endpoint("https://feeds.test/links?fixture=sample").unwrap();
        assert!(endpoint(url.as_str()).is_err());
        for (headers, allowed) in [("200 OK\r\nsubscription-userinfo: expire=0",true),
            ("200 OK\r\nsubscription-userinfo: expire=1",false), ("200 OK\r\nsubscription-userinfo: expire=unknown",false),
            ("200 OK\r\nsubscription-userinfo: expire=0; expire=1",false), ("302 Found\r\nLocation: /redirect",false)] {
            let server = async {
                let mut stream = acceptor.accept(listener.accept().await.unwrap().0).await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") { request.push(stream.read_u8().await.unwrap()); }
                assert!(request.starts_with(b"GET /links?fixture=sample HTTP/1.1\r\n"));
                let body = "http://local.test#A";
                stream.write_all(format!("HTTP/1.1 {headers}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            };
            let builder = Client::builder().add_root_certificate(reqwest::Certificate::from_der(&chain.ca_der).unwrap());
            let (_, result) = tokio::join!(server, get(builder, &url, &addresses, true));
            assert_eq!(result.is_ok(), allowed);
            if let Ok(raw) = result {
                assert_eq!(raw.usage, "expire=0");
                assert_eq!(cn_ir::subscription::import_subscription(&raw.text).unwrap().len(), 1);
            }
        }
    }

    #[test]
    fn remote_review_binds_origin_bytes_arguments_profile_and_library() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let file = root.join("modules.json");
        let profile = b"rules: ['MATCH,DIRECT']";
        let text = "#!arguments=policy:REJECT\n[Rule]\nDOMAIN,private.test,{{{policy}}}\n[Script]\nx=ignored";
        let add = json!({"op":"remote_add","url":"https://modules.test/private-path","arguments":[["policy","DIRECT"]]}).to_string();
        let call = |op: &str, body: &str, rev: Option<&str>| {
            review_download(root, profile, op.as_bytes(), rev, |_| Ok(body.to_owned()))
        };
        assert!(request(root, profile, add.as_bytes(), None).is_err());
        let preview = call(&add, text, None).unwrap().report;
        let rev = preview["revision"].as_str();
        assert_eq!(preview["entries"][0]["remote_host"], "modules.test");
        assert_eq!(preview["entries"][0]["deferred"]["Script"], 1);
        assert!(!preview.to_string().contains("private"));
        for changed in [add.replace("modules.test", "other.test"), add.replace("private-path", "other"),
                        add.replace("DIRECT", "REJECT")] {
            assert!(matches!(call(&changed, text, rev), Err(Error::Conflict)));
        }
        assert!(matches!(call(&add, &format!("{text}\n"), rev), Err(Error::Conflict)));
        assert!(matches!(review_download(root, b"rules: ['MATCH,REJECT']", add.as_bytes(), rev,
            |_| Ok(text.to_owned())), Err(Error::Conflict)));
        assert!(!file.exists());
        let saved = call(&add, text, rev).unwrap().report;
        assert_eq!(saved["entries"][0]["enabled"], false);
        assert!(!fs::read_to_string(&file).unwrap().contains("private-path"));
        assert!(matches!(call(&add, text, rev), Err(Error::Conflict)));
        let local = |raw: &[u8]| {
            let preview = request(root, profile, raw, None).unwrap();
            request(root, profile, raw, preview.report["revision"].as_str()).unwrap().report
        };
        local(br#"{"op":"enable","index":0,"enabled":true}"#);
        let old = fs::read(&file).unwrap();
        let update = r#"{"op":"remote_update","index":0,"url":"https://new.test/m"}"#;
        let next = "[Rule]\nDOMAIN,b.test,REJECT";
        let review = call(update, next, None).unwrap().report;
        let token = review["revision"].as_str();
        assert!(matches!(review_download(root, profile, update.as_bytes(), token, |_| Err(Error::Io)), Err(Error::Io)));
        assert!(matches!(call(update, text, token), Err(Error::Conflict)));
        assert_eq!(fs::read(&file).unwrap(), old);
        let updated = call(update, next, token).unwrap().report;
        assert_eq!(updated["entries"][0]["enabled"], true);
        assert_eq!(updated["entries"][0]["remote_host"], "new.test");
        let restored = local(br#"{"op":"rollback"}"#);
        assert_eq!(restored["entries"][0]["digest"], saved["entries"][0]["digest"]);
        assert_eq!(restored["entries"][0]["remote_host"], "modules.test");
    }
}
