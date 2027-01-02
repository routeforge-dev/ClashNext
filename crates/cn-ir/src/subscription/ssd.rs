//! SSD is one Base64 JSON envelope per physical line. Defaults are inherited
//! per field, not merged as text into a URI. Account metadata is never fetched.
use super::{decode64, Mapping, Value};
use serde::{de::IgnoredAny, Deserialize};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(untagged)]
enum Port { Number(u16), Text(String) }
impl Port {
    fn get(&self) -> Option<u16> {
        match self { Self::Number(n) => Some(*n), Self::Text(s) => s.parse().ok() }.filter(|n| *n != 0)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    #[serde(rename = "airport")] _airport: Option<IgnoredAny>,
    #[serde(rename = "url")] _url: Option<IgnoredAny>,
    #[serde(rename = "traffic_used")] _used: Option<IgnoredAny>,
    #[serde(rename = "traffic_total")] _total: Option<IgnoredAny>,
    #[serde(rename = "expiry")] _expiry: Option<IgnoredAny>,
    port: Option<Port>,
    encryption: Option<String>,
    password: Option<String>,
    plugin: Option<String>,
    plugin_options: Option<String>,
    servers: Vec<Server>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    #[serde(rename = "id")] _id: Option<IgnoredAny>,
    #[serde(rename = "ratio")] _ratio: Option<IgnoredAny>,
    remarks: Option<String>,
    server: String,
    port: Option<Port>,
    encryption: Option<String>,
    password: Option<String>,
    plugin: Option<String>,
    plugin_options: Option<String>,
}

pub(super) fn expand(encoded: &str, line: usize, nodes: &mut Vec<Value>, budget: &mut usize) -> Option<()> {
    let decoded = Zeroizing::new(decode64(encoded)?);
    let bundle: Bundle = serde_json::from_str(&decoded).ok()?;
    if bundle.servers.is_empty() || bundle.servers.len() > 4096 { return None; }
    for (index, item) in bundle.servers.into_iter().enumerate() {
        let name = item.remarks.unwrap_or_else(|| format!("node-{line}-{}", index + 1));
        let port = item.port.as_ref().or(bundle.port.as_ref())?.get()?;
        let cipher = item.encryption.as_deref().or(bundle.encryption.as_deref())?;
        let password = item.password.as_deref().or(bundle.password.as_deref())?;
        let plugin = item.plugin.as_deref().or(bundle.plugin.as_deref()).unwrap_or("");
        let options = item.plugin_options.as_deref().or(bundle.plugin_options.as_deref()).unwrap_or("");
        // Charge defaults on every expansion before copying potentially large secrets.
        let size = name.len() + item.server.len() + cipher.len() + password.len() + plugin.len() + options.len() + 64;
        if size > 16384 { return None; }
        *budget = budget.checked_sub(size)?;
        if [&*name, &*item.server, cipher, password].iter().any(|s| s.is_empty() || s.chars().any(char::is_control))
            || item.server.chars().any(char::is_whitespace) || item.server.contains(['/', '@', '?', '#', '\\'])
            || (item.server.contains(':') && item.server.parse::<std::net::Ipv6Addr>().is_err()) { return None; }
        let mut node = Mapping::new();
        if !plugin.is_empty() || !options.is_empty() { super::share::ss_plugin(plugin, options, &mut node)?; }
        node.insert("type".into(), "ss".into());
        node.insert("name".into(), name.into());
        node.insert("server".into(), item.server.into());
        node.insert("port".into(), port.into());
        node.insert("cipher".into(), cipher.into());
        node.insert("password".into(), password.into());
        nodes.push(Value::Mapping(node));
    }
    Some(())
}
