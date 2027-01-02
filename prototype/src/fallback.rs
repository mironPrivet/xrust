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

/// HTTP/2 client connection preface (RFC 9113 §3.4).
pub const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// HTTP/2 GOAWAY error code: NO_ERROR (0x0).
pub const H2_NO_ERROR: u32 = 0x0;

/// HTTP/2 GOAWAY error code: PROTOCOL_ERROR (0x1).
pub const H2_PROTOCOL_ERROR: u32 = 0x1;

/// Encodes a connection-level HTTP/2 GOAWAY frame with `last_stream_id = 0`
/// and the given 32-bit error code.
pub fn h2_goaway_frame(error_code: u32) -> [u8; 17] {
    let err = error_code.to_be_bytes();
    [
        0x00, 0x00, 0x08, // length = 8
        0x07, // type = GOAWAY
        0x00, // flags = 0
        0x00, 0x00, 0x00, 0x00, // stream_id = 0
        0x00, 0x00, 0x00, 0x00, // last_stream_id = 0
        err[0], err[1], err[2], err[3],
    ]
}

/// Returns true if `head` is (or can be the start of) a valid HTTP/2 client
/// connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
pub fn is_h2_preface(head: &[u8]) -> bool {
    if head.len() >= H2_CLIENT_PREFACE.len() {
        head.starts_with(H2_CLIENT_PREFACE)
    } else {
        !head.is_empty() && H2_CLIENT_PREFACE.starts_with(head)
    }
}

fn normalize_domain(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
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
            name: normalize_domain(&config.name),
            alpn: config.alpn.to_ascii_lowercase(),
            path: config.path,
            target,
            xver: config.xver,
        })
    }

    /// True if this fallback is a catch-all default (`dest` without `name`, `alpn`, or `path`).
    pub fn is_default(&self) -> bool {
        self.name.is_empty() && self.alpn.is_empty() && self.path.is_empty()
    }
}

/// The request path of a valid HTTP/1.x request line at the start of `head`.
fn http_path(head: &[u8]) -> &[u8] {
    let head = &head[..head.len().min(128)];
    let Some(space) = head.iter().take(8).position(|&byte| byte == b' ') else {
        return b"";
    };
    let method = &head[..space];
    if !matches!(
        method,
        b"GET"
            | b"POST"
            | b"HEAD"
            | b"PUT"
            | b"DELETE"
            | b"OPTIONS"
            | b"PATCH"
            | b"CONNECT"
            | b"TRACE"
    ) {
        return b"";
    }
    let rest = &head[space + 1..];
    if rest.first() != Some(&b'/') {
        return b"";
    }
    let Some(target_end) = rest
        .iter()
        .position(|&byte| matches!(byte, b' ' | b'\r' | b'\n'))
    else {
        return b"";
    };
    if rest[target_end] != b' ' {
        return b"";
    }
    // Must be followed by an HTTP/1.x version token (not HTTP/2.0 or arbitrary garbage).
    if !rest[target_end + 1..].starts_with(b"HTTP/1.") {
        return b"";
    }
    let target = &rest[..target_end];
    match target.iter().position(|&byte| byte == b'?') {
        Some(q) => &target[..q],
        None => target,
    }
}

/// Xray's order: exact server name (case-insensitive, trailing dot stripped),
/// then ALPN, then HTTP/1.x path, each falling back to an entry that leaves it empty.
pub fn select<'a>(
    fallbacks: &'a [Fallback],
    name: &str,
    alpn: &str,
    head: &[u8],
) -> Option<&'a Fallback> {
    let trimmed_name = name.trim_end_matches('.');
    // Path fallback only applies to valid HTTP/1.x requests, never h2.
    let path = if alpn.eq_ignore_ascii_case("h2") {
        b""
    } else {
        http_path(head)
    };
    let matched_name = fallbacks
        .iter()
        .map(|fallback| fallback.name.as_str())
        .find(|part| !part.is_empty() && part.eq_ignore_ascii_case(trimmed_name))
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
    fn path_matches_only_valid_http1() {
        let all = list(serde_json::json!([{"dest": 1}, {"dest": 3, "path": "/ws"}]));
        let port = |alpn: &str, head: &str| match &select(&all, "a.test", alpn, head.as_bytes())
            .unwrap()
            .target
        {
            RealityTarget::Address(address) => address.port(),
            _ => 0,
        };
        assert_eq!(port("", "GET /ws HTTP/1.1\r\n"), 3);
        assert_eq!(port("http/1.1", "GET /ws?x=1 HTTP/1.1\r\n"), 3);
        assert_eq!(port("", "GET /ws/chat HTTP/1.1\r\n"), 1);
        assert_eq!(port("", "GET /wsx HTTP/1.1\r\n"), 1);
        assert_eq!(port("", "GET /ws\r\nHost: a\r\n"), 1);
        // Never match path on h2 ALPN or non-HTTP/1.x garbage.
        assert_eq!(port("h2", "GET /ws HTTP/1.1\r\n"), 1);
        assert_eq!(port("", "PRI /ws HTTP/2.0\r\n"), 1);
        assert_eq!(port("", "FOO /ws BAR\r\n"), 1);
    }

    #[test]
    fn exact_name_matching_rejects_substrings() {
        let all = list(serde_json::json!([
            {"dest": 1},
            {"dest": 2, "alpn": "h2"},
            {"dest": 3, "path": "/ws"},
            {"dest": "127.0.0.1:4", "name": "example.test.", "xver": 1}
        ]));
        let port =
            |name: &str, alpn: &str, head: &str| match &select(&all, name, alpn, head.as_bytes())
                .unwrap()
                .target
            {
                RealityTarget::Domain(target) => target.port,
                RealityTarget::Address(address) => address.port(),
                RealityTarget::Unix(_) | RealityTarget::AbstractUnix(_) => 0,
            };
        assert_eq!(port("a.test", "", "garbage"), 1);
        assert_eq!(port("a.test", "h2", ""), 2);
        assert_eq!(port("a.test", "", "GET /ws?x=1 HTTP/1.1\r\n"), 3);
        // Exact match (case-insensitive, trailing dot stripped).
        assert_eq!(port("example.test", "h2", ""), 4);
        assert_eq!(port("EXAMPLE.TEST.", "", ""), 4);
        // Substring / suffix attacks MUST NOT match example.test.
        assert_eq!(port("xexample.test.evil", "", ""), 1);
        assert_eq!(port("www.example.test", "h2", ""), 2);
        assert!(all[0].is_default());
        assert!(!all[1].is_default());
        assert!(!all[3].is_default());
    }

    #[test]
    fn h2_preface_and_goaway_encoding() {
        assert!(is_h2_preface(H2_CLIENT_PREFACE));
        assert!(is_h2_preface(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nextra"));
        assert!(is_h2_preface(b"PRI * "));
        assert!(!is_h2_preface(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(!is_h2_preface(b""));

        let proto_err = h2_goaway_frame(H2_PROTOCOL_ERROR);
        assert_eq!(&proto_err[0..3], &[0x00, 0x00, 0x08]); // length = 8
        assert_eq!(proto_err[3], 0x07); // GOAWAY
        assert_eq!(&proto_err[13..17], &[0x00, 0x00, 0x00, 0x01]); // PROTOCOL_ERROR

        let no_err = h2_goaway_frame(H2_NO_ERROR);
        assert_eq!(no_err[3], 0x07); // GOAWAY
        assert_eq!(&no_err[13..17], &[0x00, 0x00, 0x00, 0x00]); // NO_ERROR
    }
}
