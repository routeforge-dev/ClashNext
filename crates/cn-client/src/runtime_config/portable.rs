//! An opt-in subset of sparse overrides, never a serialized runtime profile.
use super::{parse_settings, patch, SETTINGS_LIMIT};
use serde_json::{Map, Value};

// Inside CNS1 only. NUL makes this payload invalid as a Clash YAML document.
const PREFIX: &[u8] = b"ClashNext preferences\0\x01";
pub const MAX_BYTES: usize = PREFIX.len() + SETTINGS_LIMIT;
pub const KEYS: &[&str] = &[
    "mode", "ipv6", "dns.ipv6", "dns.enhanced-mode", "dns.x-clashnext-exclude-simple-hostnames",
];
const INVALID: &str = "invalid portable preferences";

#[derive(PartialEq)]
pub struct Preferences(Value);

impl Preferences {
    /// Select explicit values only. Missing is inheritance, not a request to reset another device.
    pub fn select(source: &Value, keys: &[String]) -> Result<Self, String> {
        if keys.is_empty() || keys.len() > KEYS.len() { return Err(INVALID.into()); }
        let mut values = Map::new();
        for key in keys {
            if !KEYS.contains(&key.as_str()) || values.contains_key(key) { return Err(INVALID.into()); }
            let value = source.get(key).ok_or("selected preference not explicitly set")?;
            values.insert(key.clone(), value.clone());
        }
        let selected = Value::Object(values);
        patch(&selected)?;
        Ok(Self(selected))
    }

    pub fn values(&self) -> &Value { &self.0 }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut data = PREFIX.to_vec();
        serde_json::to_writer(&mut data, &self.0).map_err(|_| INVALID)?;
        Ok(data)
    }

    /// Reject the entire document, including disallowed fields the recipient did not select.
    pub fn decode(data: &[u8]) -> Result<Self, String> {
        let values = parse_settings(data.strip_prefix(PREFIX).ok_or(INVALID)?)?;
        let fields = values.as_object().ok_or(INVALID)?;
        if fields.is_empty() || fields.keys().any(|key| !KEYS.contains(&key.as_str())) {
            return Err(INVALID.into());
        }
        Ok(Self(values))
    }
}
