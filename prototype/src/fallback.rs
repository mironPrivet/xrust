//! VLESS `fallbacks`: what is not one of our clients goes to another server.

use anyhow::{Result, bail, ensure};
use serde::Deserialize;

use crate::config::RealityTarget;
use crate::routing::{Host, Target};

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
        // A port alone means this host.
        let local = |port: u16| {
            ensure!(port != 0, "invalid fallback port");
            Ok(RealityTarget::Domain(Target {
                host: Host::Name("localhost".into()),
                port,
            }))
        };
        let target = match config.dest {
            serde_json::Value::Number(port) => {
                local(port.as_u64().and_then(|p| p.try_into().ok()).unwrap_or(0))?
            }
            serde_json::Value::String(text) => match text.parse::<u16>() {
                Ok(port) => local(port)?,
                Err(_) => RealityTarget::parse(&text)?,
            },
            _ => bail!("unsupported fallback dest"),
        };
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
    match rest.iter().position(|&byte| matches!(byte, b' ' | b'?' | b'\r' | b'\n')) {
        Some(end) if rest.first() == Some(&b'/') => &rest[..end],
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
    let name = name.to_ascii_lowercase();
    let alpn = alpn.to_ascii_lowercase();
    let path = http_path(head);
    let name = fallbacks
        .iter()
        .map(|fallback| fallback.name.as_str())
        .filter(|part| !part.is_empty() && name.contains(part))
        .max_by_key(|part| (*part == name, part.len()))
        .unwrap_or("");
    fallbacks
        .iter()
        .filter(|f| f.name.is_empty() || f.name == name)
        .filter(|f| f.alpn.is_empty() || f.alpn == alpn)
        .filter(|f| f.path.is_empty() || f.path.as_bytes() == path)
        .max_by_key(|f| (!f.name.is_empty(), !f.alpn.is_empty(), !f.path.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: serde_json::Value) -> Vec<Fallback> {
        let items: Vec<FallbackConfig> = serde_json::from_value(items).unwrap();
        items.into_iter().map(|c| Fallback::compile(c).unwrap()).collect()
    }

    #[test]
    fn picks_by_name_alpn_and_path() {
        let all = list(serde_json::json!([
            {"dest": 1}, {"dest": 2, "alpn": "h2"}, {"dest": 3, "path": "/ws"},
            {"dest": "127.0.0.1:4", "name": "example.com", "xver": 1}]));
        let port = |name: &str, alpn: &str, head: &str| {
            match &select(&all, name, alpn, head.as_bytes()).unwrap().target {
                RealityTarget::Domain(target) => target.port,
                RealityTarget::Address(address) => address.port(),
                RealityTarget::Unix(_) => 0,
            }
        };
        assert_eq!(port("a.test", "", "garbage"), 1);
        assert_eq!(port("a.test", "h2", ""), 2);
        assert_eq!(port("a.test", "", "GET /ws?x=1 HTTP/1.1\r\n"), 3);
        assert_eq!(port("www.example.com", "h2", ""), 4);
    }
}
