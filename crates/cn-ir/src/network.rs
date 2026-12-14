//! Network-aware routing: the host-supplied [`NetworkContext`], Surge `SUBNET`
//! matchers (`SSID:`, `BSSID:`, `ROUTER:`, `TYPE:`) and network policy groups
//! (Surge `ssid` / `subnet` groups).
//!
//! The context is unknown until the host supplies it. With an unknown context,
//! or with a field the host did not report, a matcher never matches: `SUBNET`
//! rules fall through and network policy groups use their `default` member.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Kind of the active network interface reported by the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkKind {
    Wifi,
    Wired,
    Cellular,
}

impl NetworkKind {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "WIFI" => Some(Self::Wifi),
            "WIRED" => Some(Self::Wired),
            "CELLULAR" => Some(Self::Cellular),
            _ => None,
        }
    }
}

/// Current network as reported by the host (`{"ssid":..,"bssid":..,"router":..,"kind":..}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<NetworkKind>,
}

impl NetworkContext {
    /// Parses host JSON. Unknown keys and invalid values are rejected.
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    /// True when the host reported nothing at all.
    pub fn is_unknown(&self) -> bool {
        self == &Self::default()
    }
}

/// One `SUBNET` predicate: `SSID:name`, `BSSID:aa:bb:..`, `ROUTER:ip` or `TYPE:WIFI|WIRED|CELLULAR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkMatcher {
    Ssid(String),
    Bssid(String),
    Router(IpAddr),
    Kind(NetworkKind),
}

impl NetworkMatcher {
    pub fn parse(raw: &str) -> Option<Self> {
        let (prefix, value) = raw.trim().split_once(':')?;
        let value = value.trim();
        if value.is_empty() || value.chars().any(char::is_control) {
            return None;
        }
        Some(match prefix.trim().to_ascii_uppercase().as_str() {
            "SSID" => Self::Ssid(value.to_owned()),
            "BSSID" => {
                let ok = value
                    .split([':', '-'])
                    .all(|o| o.len() == 2 && o.bytes().all(|b| b.is_ascii_hexdigit()));
                if !ok || value.split([':', '-']).count() != 6 {
                    return None;
                }
                Self::Bssid(value.replace('-', ":").to_ascii_lowercase())
            }
            "ROUTER" => Self::Router(value.parse().ok()?),
            "TYPE" => Self::Kind(NetworkKind::parse(value)?),
            _ => return None,
        })
    }

    pub fn matches(&self, ctx: &NetworkContext) -> bool {
        match self {
            Self::Ssid(ssid) => ctx.ssid.as_deref() == Some(ssid.as_str()),
            Self::Bssid(bssid) => ctx
                .bssid
                .as_deref()
                .is_some_and(|b| b.replace('-', ":").eq_ignore_ascii_case(bssid)),
            Self::Router(ip) => ctx.router == Some(*ip),
            Self::Kind(kind) => ctx.kind == Some(*kind),
        }
    }
}

/// True when the `SUBNET` payload matches `ctx`. An unknown context never matches.
pub fn subnet_matches(payload: &str, ctx: Option<&NetworkContext>) -> bool {
    match (NetworkMatcher::parse(payload), ctx) {
        (Some(m), Some(ctx)) => m.matches(ctx),
        _ => false,
    }
}

/// One entry of a network policy group: when `when` matches, use `policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicyRule {
    pub when: String,
    pub policy: String,
}

/// Surge `ssid` / `subnet` group: entries are checked in order, then `default`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    pub default: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<NetworkPolicyRule>,
}

impl NetworkPolicy {
    /// Returns the first invalid matcher, if any.
    pub fn invalid_matcher(&self) -> Option<&str> {
        self.rules
            .iter()
            .find(|r| NetworkMatcher::parse(&r.when).is_none())
            .map(|r| r.when.as_str())
    }

    /// Every member this policy can select, `default` first, without duplicates.
    pub fn members(&self) -> Vec<String> {
        let mut out = vec![self.default.clone()];
        for rule in &self.rules {
            if !out.contains(&rule.policy) {
                out.push(rule.policy.clone());
            }
        }
        out
    }

    /// Picks the member for `ctx`; an unknown context selects `default`.
    pub fn select(&self, ctx: Option<&NetworkContext>) -> &str {
        ctx.and_then(|ctx| {
            self.rules
                .iter()
                .find(|r| NetworkMatcher::parse(&r.when).is_some_and(|m| m.matches(ctx)))
        })
        .map_or(self.default.as_str(), |r| r.policy.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matchers_and_unknown_context() {
        let ctx = NetworkContext::from_json(
            r#"{"ssid":"Home","bssid":"AA-BB-CC-DD-EE-FF","router":"192.168.1.1","kind":"wifi"}"#,
        )
        .unwrap();
        for (payload, expected) in [
            ("SSID:Home", true),
            ("SSID:home", false),
            ("BSSID:aa:bb:cc:dd:ee:ff", true),
            ("ROUTER:192.168.1.1", true),
            ("ROUTER:192.168.1.2", false),
            ("TYPE:WIFI", true),
            ("type:cellular", false),
        ] {
            assert_eq!(subnet_matches(payload, Some(&ctx)), expected, "{payload}");
            assert!(!subnet_matches(payload, None));
            assert!(!subnet_matches(payload, Some(&NetworkContext::default())));
        }
        for bad in [
            "SSID:",
            "TYPE:LTE",
            "ROUTER:x",
            "BSSID:aa",
            "IFACE:en0",
            "Home",
        ] {
            assert!(NetworkMatcher::parse(bad).is_none(), "{bad}");
        }
        assert!(NetworkContext::from_json(r#"{"wifi":true}"#).is_err());
        assert!(NetworkContext::from_json("{}").unwrap().is_unknown());
    }

    #[test]
    fn policy_selects_in_order_then_default() {
        let policy = NetworkPolicy {
            default: "Proxy".into(),
            rules: vec![
                NetworkPolicyRule {
                    when: "SSID:Home".into(),
                    policy: "DIRECT".into(),
                },
                NetworkPolicyRule {
                    when: "TYPE:CELLULAR".into(),
                    policy: "Cell".into(),
                },
            ],
        };
        assert_eq!(policy.members(), ["Proxy", "DIRECT", "Cell"]);
        assert_eq!(policy.select(None), "Proxy");
        let home = NetworkContext {
            ssid: Some("Home".into()),
            kind: Some(NetworkKind::Wifi),
            ..Default::default()
        };
        assert_eq!(policy.select(Some(&home)), "DIRECT");
        let cell = NetworkContext {
            kind: Some(NetworkKind::Cellular),
            ..Default::default()
        };
        assert_eq!(policy.select(Some(&cell)), "Cell");
        assert_eq!(policy.invalid_matcher(), None);
    }
}
