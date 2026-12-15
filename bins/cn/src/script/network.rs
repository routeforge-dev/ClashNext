use cn_script::HttpHandler;
use reqwest::{Client, Url};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};

pub(super) struct Policy {
    url: Url,
    client: Client,
    runtime: Rc<Runtime>,
}

// Reject special-use ranges, including shared space and transition relays.
fn public(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [168, 63, 129, 16]
    )
}

impl Policy {
    pub(super) fn new(raw: String) -> Result<Self, String> {
        let invalid = "expected a canonical public IPv4 HTTPS URL on port 443";
        let url = Url::parse(&raw).map_err(|_| invalid)?;
        let ip = url.host_str().and_then(|host| host.parse().ok());
        if raw.len() > 8192
            || raw != url.as_str()
            || url.scheme() != "https"
            || !ip.is_some_and(public)
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid.into());
        }
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "cannot initialize script HTTPS client")?;
        Ok(Self {
            url,
            client,
            runtime: Rc::new(runtime),
        })
    }

    pub(super) fn handler(&self) -> HttpHandler {
        let runtime = self.runtime.clone();
        let client = self.client.clone();
        let url = self.url.clone();
        Box::new(move |request, deadline| {
            if request.as_object()?.len() != 2
                || request["method"] != "GET"
                || request["url"] != url.as_str()
            {
                return None;
            }
            // Never forward guest options, headers, or body. Reserve time for JS.
            let end = deadline.checked_sub(Duration::from_millis(20))?;
            runtime.block_on(async {
                tokio::time::timeout_at(end.into(), fetch(&client, &url))
                    .await
                    .ok()?
            })
        })
    }
}

async fn fetch(client: &Client, url: &Url) -> Option<Value> {
    const LIMIT: usize = 64 * 1024;
    let mut response = client.get(url.clone()).send().await.ok()?;
    let status = response.status();
    if status.is_redirection() || response.content_length().is_some_and(|n| n > LIMIT as u64) {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > LIMIT - bytes.len() {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let body = String::from_utf8(bytes).ok()?;
    Some(json!({"status": status.as_u16(), "body": body}))
}
