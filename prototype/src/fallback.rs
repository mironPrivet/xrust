//! VLESS `fallbacks`: what is not one of our clients goes to another server.

use anyhow::{Result, ensure};
use serde::Deserialize;

use crate::config::RealityTarget;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackConfig {
    #[serde(default)]
    name: String,
    #[serde(default)]
    alpn: String,
    #[serde(default)]
    path: String,
    #[serde(default, rename = "type")]
    kind: String,
    dest: serde_json::Value,
    #[serde(default)]
    xver: u8,
}

pub struct Fallback {
    name: String,
    alpn: String,
    path: String,
    pub target: RealityTarget,
    pub xver: u8,
}

impl Fallback {
    pub fn compile(config: FallbackConfig) -> Result<Self> {
        ensure!(config.xver <= 2, "unsupported fallback xver");
        ensure!(
            matches!(config.kind.as_str(), "" | "tcp" | "unix"),
            "unsupported fallback type"
        );
        ensure!(
            config.path.is_empty() || config.path.starts_with('/'),
            "fallback path must start with '/'"
        );
        let target = RealityTarget::from_value(config.dest)
            .map_err(|_| anyhow::anyhow!("unsupported fallback dest"))?;
        Ok(Self {
            name: config.name.to_ascii_lowercase(),
            alpn: config.alpn.to_ascii_lowercase(),
            path: config.path,
            target,
            xver: config.xver,
        })
    }
}

/// The request path of an HTTP/1 request line at the start of `head`.
fn http_path(head: &[u8]) -> &[u8] {
    let head = &head[..head.len().min(64)];
    let Some(space) = head.iter().take(8).position(|&byte| byte == b' ') else {
        return b"";
    };
    let rest = &head[space + 1..];
    // Like Xray, a line ending right after the path is no path at all.
    match rest
        .iter()
        .position(|&byte| matches!(byte, b' ' | b'?' | b'\r' | b'\n'))
    {
        Some(end) if rest.first() == Some(&b'/') && !matches!(rest[end], b'\r' | b'\n') => {
            &rest[..end]
        }
        _ => b"",
    }
}

/// Xray's order: the server name (or the longest configured part of it), then
/// ALPN, then path, each falling back to an entry that leaves it empty.
pub fn select<'a>(
    fallbacks: &'a [Fallback],
    name: &str,
    alpn: &str,
    head: &[u8],
) -> Option<&'a Fallback> {
    let name: std::borrow::Cow<'_, str> = if name.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(name.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(name)
    };
    let path = http_path(head);
    let matched_name = fallbacks
        .iter()
        .map(|fallback| fallback.name.as_str())
        .filter(|part| !part.is_empty() && name.contains(part))
        .max_by_key(|part| (*part == name.as_ref(), part.len()))
        .unwrap_or("");
    fallbacks
        .iter()
        .filter(|f| f.name.is_empty() || f.name == matched_name)
        .filter(|f| f.alpn.is_empty() || f.alpn.eq_ignore_ascii_case(alpn))
        .filter(|f| f.path.is_empty() || path == f.path.as_bytes())
        .max_by_key(|f| (!f.name.is_empty(), !f.alpn.is_empty(), f.path.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: serde_json::Value) -> Vec<Fallback> {
        let items: Vec<FallbackConfig> = serde_json::from_value(items).unwrap();
        items
            .into_iter()
            .map(|c| Fallback::compile(c).unwrap())
            .collect()
    }

    #[test]
    fn path_matches_exactly_like_xray() {
        let all = list(serde_json::json!([{"dest": 1}, {"dest": 3, "path": "/ws"}]));
        let port = |head: &str| match &select(&all, "a.test", "", head.as_bytes()).unwrap().target {
            RealityTarget::Address(address) => address.port(),
            _ => 0,
        };
        assert_eq!(port("GET /ws HTTP/1.1\r\n"), 3);
        assert_eq!(port("GET /ws?x=1 HTTP/1.1\r\n"), 3);
        assert_eq!(port("GET /ws/chat HTTP/1.1\r\n"), 1);
        assert_eq!(port("GET /wsx HTTP/1.1\r\n"), 1);
        assert_eq!(port("GET /ws\r\nHost: a\r\n"), 1);
    }

    #[test]
    fn picks_by_name_alpn_and_path() {
        let all = list(serde_json::json!([
            {"dest": 1}, {"dest": 2, "alpn": "h2"}, {"dest": 3, "path": "/ws"},
            {"dest": "127.0.0.1:4", "name": "example.com", "xver": 1}]));
        let port =
            |name: &str, alpn: &str, head: &str| match &select(&all, name, alpn, head.as_bytes())
                .unwrap()
                .target
            {
                RealityTarget::Domain(target) => target.port,
                RealityTarget::Address(address) => address.port(),
                RealityTarget::Unix(_) => 0,
            };
        assert_eq!(port("a.test", "", "garbage"), 1);
        assert_eq!(port("a.test", "h2", ""), 2);
        assert_eq!(port("a.test", "", "GET /ws?x=1 HTTP/1.1\r\n"), 3);
        assert_eq!(port("www.example.com", "h2", ""), 4);
        assert!(matches!(
            all[0].target,
            RealityTarget::Address(address) if address == "127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap()
        ));
    }
}
