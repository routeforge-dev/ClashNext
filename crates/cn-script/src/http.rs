//! A bounded handoff to a trusted platform transport. No sockets or worker threads
//! are created here. The transport must not follow redirects or attach credentials.
use crate::{Error, HttpHandler, MAX_BYTES};
use serde_json::{json, Value};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::time::Instant;
use url::Url;

pub struct HttpCall {
    method: String,
    url: Url,
    body: Option<String>,
    deadline: Instant,
    reply: SyncSender<Value>,
}

impl HttpCall {
    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn body(&self) -> Option<&str> {
        self.body.as_deref()
    }

    /// Check before initiating I/O and enforce this deadline on the transport.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn respond(self, status: u16, body: &str) -> bool {
        if !(200..=599).contains(&status)
            || body.len() > MAX_BYTES
            || Instant::now() >= self.deadline
        {
            return false;
        }
        let value = json!({"status":status,"body":body});
        value.to_string().len() <= MAX_BYTES && self.reply.try_send(value).is_ok()
    }
}

/// Bind a single script to exact canonical method/URL pairs from trusted settings.
/// No wildcards, custom ports, forwarded headers, or script-supplied overrides.
pub fn http_channel(allowed: &[(&str, &str)]) -> Result<(HttpHandler, Receiver<HttpCall>), Error> {
    if allowed.is_empty() || allowed.len() > 32 {
        return Err(Error::InvalidInput);
    }
    let mut routes = Vec::new();
    for &(method, raw) in allowed {
        let valid = matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE");
        if !valid || raw.len() > 8192 {
            return Err(Error::InvalidInput);
        }
        let url = Url::parse(raw).map_err(|_| Error::InvalidInput)?;
        if url.scheme() != "https"
            || url.as_str() != raw
            || url.domain().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.port().is_some()
        {
            return Err(Error::InvalidInput);
        }
        routes.push((method.to_owned(), url));
    }
    let (sender, receiver) = sync_channel(1);
    let handler: HttpHandler = Box::new(move |input, deadline| {
        let fields = input.as_object()?;
        if fields
            .keys()
            .any(|k| !matches!(k.as_str(), "method" | "url" | "body"))
        {
            return None;
        }
        let method = fields.get("method")?.as_str()?;
        let raw = fields.get("url")?.as_str()?;
        let (_, url) = routes
            .iter()
            .find(|(m, url)| m == method && url.as_str() == raw)?;
        let accepts_body = !matches!(method, "GET" | "HEAD");
        let body = match fields.get("body") {
            None => None,
            Some(Value::String(s)) if accepts_body && s.len() <= MAX_BYTES => Some(s.clone()),
            _ => return None,
        };
        if Instant::now() >= deadline {
            return None;
        }
        let (reply, response) = sync_channel(1);
        sender
            .try_send(HttpCall {
                method: method.to_owned(),
                url: url.clone(),
                body,
                deadline,
                reply,
            })
            .ok()?;
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let value = response.recv_timeout(remaining).ok()?;
        (Instant::now() < deadline).then_some(value)
    });
    Ok((handler, receiver))
}
