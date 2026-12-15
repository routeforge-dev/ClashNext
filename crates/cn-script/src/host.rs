use crate::{dispatch, Error, Event, HttpHandler, MAX_BYTES};
use serde_json::Value;
use std::collections::BTreeMap;

pub type Store = BTreeMap<String, String>;

/// The caller selects a trusted profile/script namespace and serializes
/// invocations for it. Never derive filesystem paths from event data.
pub trait Host {
    /// Persistent hosts may reject a slot already claimed by another process.
    fn claim_minute(&mut self, _namespace: &str, _slot: i64) -> Result<bool, Error> {
        Ok(true)
    }

    fn load(&mut self, namespace: &str) -> Result<Store, Error>;
    /// Replace the complete namespace atomically or leave it unchanged.
    fn replace(&mut self, namespace: &str, store: &Store) -> Result<(), Error>;
    /// Best effort after commit. Options are untrusted, not executable actions.
    fn notify(&mut self, namespace: &str, notice: &Value);
}

pub(crate) fn snapshot(store: &Store) -> Result<Value, Error> {
    if store.len() > 1024 {
        return Err(Error::Size);
    }
    let value = serde_json::to_value(store).map_err(|_| Error::Storage)?;
    if value.to_string().len() > MAX_BYTES / 2 {
        return Err(Error::Size);
    }
    Ok(value)
}

pub fn run_hosted(
    host: &mut impl Host,
    namespace: &str,
    event: Event,
    source: &str,
    input: &str,
    http: Option<HttpHandler>,
) -> Result<Value, Error> {
    if input.len() > MAX_BYTES || source.len() > MAX_BYTES {
        return Err(Error::Size);
    }
    let mut data: Value = serde_json::from_str(input).map_err(|_| Error::InvalidInput)?;
    let fields = data.as_object_mut().ok_or(Error::InvalidInput)?;
    if namespace.is_empty() || fields.contains_key("store") {
        return Err(Error::InvalidInput);
    }
    let mut store = host.load(namespace)?;
    fields.insert("store".into(), snapshot(&store)?);
    let mut out = dispatch(event, source, &data.to_string(), http)?;
    let writes: Store =
        serde_json::from_value(out["writes"].take()).map_err(|_| Error::InvalidOutput)?;
    let notices = out["notifications"]
        .as_array()
        .ok_or(Error::InvalidOutput)?;
    if !writes.is_empty() {
        store.extend(writes);
        snapshot(&store)?;
        host.replace(namespace, &store)?;
    }
    for notice in notices {
        host.notify(namespace, notice);
    }
    Ok(out["result"].take())
}
