//! HTTPUpgrade, as Xray speaks it: a WebSocket-looking HTTP/1.1 upgrade, then
//! the bare byte stream with no framing at all.

use std::collections::HashMap;
use std::net::IpAddr;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

use crate::xhttp::Prefixed;

/// Xray's limit on either side's header block.
const HEADER_LIMIT: usize = 12_288;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    /// Sent by a client.
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
}

impl Settings {
    /// The path with a leading slash and without `ed`, which asks a client to
    /// send data early; this one waits for the answer, which any server allows.
    pub fn normalized_path(&self) -> String {
        let (path, query) = self.path.split_once('?').unwrap_or((&self.path, ""));
        let mut normalized = format!("/{}", path.trim_start_matches('/'));
        let query: Vec<&str> = query
            .split('&')
            .filter(|pair| !pair.is_empty() && !pair.starts_with("ed="))
            .collect();
        if !query.is_empty() {
            normalized.push('?');
            normalized.push_str(&query.join("&"));
        }
        normalized
    }

    pub fn validate(&self) -> Result<()> {
        let clean = |text: &str| !text.contains(['\r', '\n']);
        ensure!(
            clean(&self.path) && clean(&self.host) && !self.path.contains(' '),
            "invalid HTTPUpgrade path or host"
        );
        for (name, value) in &self.headers {
            ensure!(
                !name.eq_ignore_ascii_case("host"),
                "HTTPUpgrade headers cannot contain host"
            );
            ensure!(clean(name) && clean(value), "invalid HTTPUpgrade header");
        }
        Ok(())
    }
}

/// The header block and whatever arrived after it.
async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Result<(String, Vec<u8>)> {
    let mut data = Vec::with_capacity(1024);
    loop {
        if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = data.split_off(end + 4);
            return Ok((String::from_utf8(data).context("header is not text")?, rest));
        }
        ensure!(data.len() < HEADER_LIMIT, "oversized HTTPUpgrade header");
        ensure!(
            stream.read_buf(&mut data).await? != 0,
            "closed during HTTPUpgrade"
        );
    }
}

fn headers(head: &str) -> impl Iterator<Item = (&str, &str)> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim(), value.trim()))
}

fn header<'a>(head: &'a str, wanted: &str) -> Option<&'a str> {
    headers(head)
        .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
        .map(|(_, value)| value)
}

fn upgrades(head: &str) -> bool {
    header(head, "connection").is_some_and(|value| value.eq_ignore_ascii_case("upgrade"))
        && header(head, "upgrade").is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
}

/// The server's side. The address is the client a trusted proxy names.
pub async fn accept<S>(
    mut stream: S,
    settings: &Settings,
    trusted_forwarding_headers: &[String],
) -> Result<(Prefixed<S>, Option<IpAddr>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (head, rest) = read_head(&mut stream).await?;
    let mut request = head.split("\r\n").next().unwrap_or_default().split(' ');
    let (method, target) = (request.next(), request.next().unwrap_or_default());
    let path = target.split('?').next().unwrap_or_default();
    let normalized = settings.normalized_path();
    let expected = normalized.split('?').next().unwrap_or_default();
    ensure!(
        method == Some("GET") && path == expected,
        "bad HTTPUpgrade path"
    );
    if !settings.host.is_empty() {
        let host = header(&head, "host")
            .and_then(|host| host.parse::<http::uri::Authority>().ok())
            .context("HTTPUpgrade request without a host")?;
        ensure!(
            host.host().eq_ignore_ascii_case(&settings.host),
            "bad HTTPUpgrade host"
        );
    }
    ensure!(upgrades(&head), "not an upgrade request");
    let mut map = http::HeaderMap::new();
    for (name, value) in headers(&head) {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(value),
        ) {
            map.append(name, value);
        }
    }
    let forwarded = crate::ws::forwarded_client_ip(&map, trusted_forwarding_headers);
    let mut response = String::from(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
    );
    if let Some(key) = header(&head, "sec-websocket-key") {
        response.push_str("Sec-WebSocket-Accept: ");
        response.push_str(&derive_accept_key(key.as_bytes()));
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok((Prefixed::new(rest, stream), forwarded))
}

/// The client's side. `host` is the name to ask for when the settings give none.
pub async fn connect<S>(
    mut stream: S,
    settings: &Settings,
    host: &str,
    agent: &str,
) -> Result<Prefixed<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut nonce = [0; 16];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| anyhow::anyhow!("random generator failed"))?;
    let host = if settings.host.is_empty() {
        host
    } else {
        &settings.host
    };
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\n",
        settings.normalized_path()
    );
    let given = |wanted: &str| {
        settings
            .headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case(wanted))
    };
    for (name, value) in &settings.headers {
        if !name.eq_ignore_ascii_case("connection") && !name.eq_ignore_ascii_case("upgrade") {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if !given("user-agent") {
        request.push_str(&format!("User-Agent: {agent}\r\n"));
    }
    if !given("sec-websocket-key") {
        let key = base64::engine::general_purpose::STANDARD.encode(nonce);
        request.push_str(&format!("Sec-WebSocket-Key: {key}\r\n"));
    }
    if !given("sec-websocket-version") {
        request.push_str("Sec-WebSocket-Version: 13\r\n");
    }
    request.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let (head, rest) = read_head(&mut stream).await?;
    if head.split(' ').nth(1) != Some("101") || !upgrades(&head) {
        bail!(
            "HTTPUpgrade refused: {}",
            head.split("\r\n").next().unwrap_or_default()
        );
    }
    Ok(Prefixed::new(rest, stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_data_is_not_part_of_the_path() {
        let path = |path: &str| {
            Settings {
                path: path.into(),
                ..Default::default()
            }
            .normalized_path()
        };
        assert_eq!(path(""), "/");
        assert_eq!(path("up?ed=2048"), "/up");
        assert_eq!(path("/up?a=1&ed=2048&b=2"), "/up?a=1&b=2");
    }

    // A client asking for early data sends payload without waiting for the answer.
    #[tokio::test]
    async fn payload_sent_with_the_request_is_kept() {
        let settings = Settings {
            path: "/u".into(),
            ..Default::default()
        };
        let (mut near, far) = tokio::io::duplex(4096);
        near.write_all(
            b"GET /u HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nearly",
        )
        .await
        .unwrap();
        let (mut server, _) = accept(far, &settings, &[]).await.unwrap();
        let mut got = [0; 5];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"early");
    }

    #[tokio::test]
    async fn both_sides_meet_and_keep_what_follows() {
        let settings = Settings {
            path: "/u?ed=1".into(),
            host: "a.test".into(),
            ..Default::default()
        };
        let (near, far) = tokio::io::duplex(4096);
        let (client, server) = tokio::join!(
            connect(near, &settings, "ignored", "agent"),
            accept(far, &settings, &[]),
        );
        let (mut client, (mut server, forwarded)) = (client.unwrap(), server.unwrap());
        assert_eq!(forwarded, None);
        client.write_all(b"ping").await.unwrap();
        let mut got = [0; 4];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        let wrong = Settings {
            path: "/other".into(),
            ..settings.clone()
        };
        let (near, far) = tokio::io::duplex(4096);
        let (client, server) = tokio::join!(
            connect(near, &wrong, "a.test", "agent"),
            accept(far, &settings, &[]),
        );
        assert!(client.is_err() && server.is_err());
    }
}
