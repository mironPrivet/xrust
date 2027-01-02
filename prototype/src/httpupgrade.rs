//! HTTPUpgrade, as Xray speaks it: a WebSocket-looking HTTP/1.1 upgrade, then
//! the bare byte stream with no framing at all.

use std::collections::HashMap;
use std::fmt::Write as _;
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

fn write_normalized_path(out: &mut String, raw_path: &str) {
    let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    out.push('/');
    out.push_str(path.trim_start_matches('/'));
    let mut first = true;
    for pair in query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("ed="))
    {
        out.push(if first { '?' } else { '&' });
        out.push_str(pair);
        first = false;
    }
}

fn path_matches(request_path: &str, configured_path: &str) -> bool {
    let expected_tail = configured_path
        .split('?')
        .next()
        .unwrap_or_default()
        .trim_start_matches('/');
    request_path
        .strip_prefix('/')
        .is_some_and(|tail| tail == expected_tail)
}

impl Settings {
    /// The path with a leading slash and without `ed`, which asks a client to
    /// send data early; this one waits for the answer, which any server allows.
    pub fn normalized_path(&self) -> String {
        let mut normalized = String::with_capacity(self.path.len() + 1);
        write_normalized_path(&mut normalized, &self.path);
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
async fn read_head(stream: &mut (dyn AsyncRead + Unpin + Send)) -> Result<(String, Vec<u8>)> {
    let mut data = Vec::with_capacity(1024);
    let mut scan_from = 0usize;
    loop {
        if let Some(rel) = data[scan_from..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let end = scan_from + rel + 4;
            let rest = data.split_off(end);
            let head = match String::from_utf8(data) {
                Ok(text) => text,
                Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
            };
            return Ok((head, rest));
        }
        ensure!(data.len() < HEADER_LIMIT, "oversized HTTPUpgrade header");
        let prev_len = data.len();
        ensure!(
            stream.read_buf(&mut data).await? != 0,
            "closed during HTTPUpgrade"
        );
        scan_from = prev_len.saturating_sub(3);
    }
}

fn headers(head: &str) -> impl Iterator<Item = (&str, &str)> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim(), value.trim()))
}

fn upgrades(head: &str) -> bool {
    let mut has_connection = None;
    let mut has_upgrade = None;
    for (name, value) in headers(head) {
        if has_connection.is_none() && name.eq_ignore_ascii_case("connection") {
            has_connection = Some(value.eq_ignore_ascii_case("upgrade"));
        } else if has_upgrade.is_none() && name.eq_ignore_ascii_case("upgrade") {
            has_upgrade = Some(value.eq_ignore_ascii_case("websocket"));
        }
        if has_connection.is_some() && has_upgrade.is_some() {
            break;
        }
    }
    has_connection == Some(true) && has_upgrade == Some(true)
}

/// The server's side. The address is the client a trusted proxy names.
pub async fn accept<S>(
    stream: S,
    settings: &Settings,
    trusted_forwarding_headers: &[String],
) -> Result<(Prefixed, Option<IpAddr>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    accept_boxed(Box::new(stream), settings, trusted_forwarding_headers).await
}

pub(crate) async fn accept_boxed(
    mut stream: Box<dyn crate::backend::Tunnel>,
    settings: &Settings,
    trusted_forwarding_headers: &[String],
) -> Result<(Prefixed, Option<IpAddr>)> {
    let (head, rest) = read_head(&mut *stream).await?;
    let mut lines = head.split("\r\n");
    let mut request = lines.next().unwrap_or_default().split(' ');
    let (method, target) = (request.next(), request.next().unwrap_or_default());
    let path = target.split('?').next().unwrap_or_default();
    ensure!(
        method == Some("GET") && path_matches(path, &settings.path),
        "bad HTTPUpgrade path"
    );

    let mut host_header: Option<&str> = None;
    let mut connection_header: Option<&str> = None;
    let mut upgrade_header: Option<&str> = None;
    let mut ws_key: Option<&str> = None;
    let mut forwarding_headers: Option<http::HeaderMap> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if host_header.is_none() && name.eq_ignore_ascii_case("host") {
            host_header = Some(value);
        } else if connection_header.is_none() && name.eq_ignore_ascii_case("connection") {
            connection_header = Some(value);
        } else if upgrade_header.is_none() && name.eq_ignore_ascii_case("upgrade") {
            upgrade_header = Some(value);
        } else if ws_key.is_none() && name.eq_ignore_ascii_case("sec-websocket-key") {
            ws_key = Some(value);
        } else if !trusted_forwarding_headers.is_empty()
            && trusted_forwarding_headers
                .iter()
                .any(|trusted| trusted.eq_ignore_ascii_case(name))
        {
            if let (Ok(hname), Ok(hval)) = (
                http::HeaderName::from_bytes(name.as_bytes()),
                http::HeaderValue::from_str(value),
            ) {
                forwarding_headers
                    .get_or_insert_with(http::HeaderMap::new)
                    .append(hname, hval);
            }
        }
    }

    if !settings.host.is_empty() {
        let host = host_header
            .and_then(|host| host.parse::<http::uri::Authority>().ok())
            .context("HTTPUpgrade request without a host")?;
        ensure!(
            host.host().eq_ignore_ascii_case(&settings.host),
            "bad HTTPUpgrade host"
        );
    }
    ensure!(
        connection_header.is_some_and(|value| value.eq_ignore_ascii_case("upgrade"))
            && upgrade_header.is_some_and(|value| value.eq_ignore_ascii_case("websocket")),
        "not an upgrade request"
    );
    let forwarded = forwarding_headers
        .as_ref()
        .and_then(|map| crate::ws::forwarded_client_ip(map, trusted_forwarding_headers));
    let mut response = String::with_capacity(140);
    response.push_str(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
    );
    if let Some(key) = ws_key {
        response.push_str("Sec-WebSocket-Accept: ");
        response.push_str(&derive_accept_key(key.as_bytes()));
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok((Prefixed::from_boxed(rest, stream), forwarded))
}

/// The client's side. `host` is the name to ask for when the settings give none.
pub async fn connect<S>(stream: S, settings: &Settings, host: &str, agent: &str) -> Result<Prefixed>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_boxed(Box::new(stream), settings, host, agent).await
}

pub(crate) async fn connect_boxed(
    mut stream: Box<dyn crate::backend::Tunnel>,
    settings: &Settings,
    host: &str,
    agent: &str,
) -> Result<Prefixed> {
    let host = if settings.host.is_empty() {
        host
    } else {
        &settings.host
    };
    let extra_headers_len: usize = settings
        .headers
        .iter()
        .map(|(name, value)| name.len() + value.len() + 4)
        .sum();
    let mut request = String::with_capacity(
        160 + settings.path.len() + host.len() + agent.len() + extra_headers_len,
    );
    request.push_str("GET ");
    write_normalized_path(&mut request, &settings.path);
    let _ = write!(request, " HTTP/1.1\r\nHost: {host}\r\n");
    let (mut has_user_agent, mut has_ws_key, mut has_ws_version) = (false, false, false);
    for (name, value) in &settings.headers {
        if name.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            has_ws_key = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            has_ws_version = true;
        }
        if !name.eq_ignore_ascii_case("connection") && !name.eq_ignore_ascii_case("upgrade") {
            let _ = write!(request, "{name}: {value}\r\n");
        }
    }
    if !has_user_agent {
        let _ = write!(request, "User-Agent: {agent}\r\n");
    }
    if !has_ws_key {
        let mut nonce = [0; 16];
        aws_lc_rs::rand::fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("random generator failed"))?;
        let mut key_buf = [0u8; 24];
        let key_len = base64::engine::general_purpose::STANDARD
            .encode_slice(nonce, &mut key_buf)
            .expect("24 bytes holds 16-byte base64");
        let key = std::str::from_utf8(&key_buf[..key_len]).expect("base64 is ASCII");
        let _ = write!(request, "Sec-WebSocket-Key: {key}\r\n");
    }
    if !has_ws_version {
        request.push_str("Sec-WebSocket-Version: 13\r\n");
    }
    request.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let (head, rest) = read_head(&mut *stream).await?;
    if head.split(' ').nth(1) != Some("101") || !upgrades(&head) {
        bail!(
            "HTTPUpgrade refused: {}",
            head.split("\r\n").next().unwrap_or_default()
        );
    }
    Ok(Prefixed::from_boxed(rest, stream))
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

    #[tokio::test]
    async fn split_header_terminator_and_trusted_forwarding_headers() {
        let settings = Settings {
            path: "///u?ed=2048".into(),
            host: "a.test".into(),
            ..Default::default()
        };
        let (mut near, far) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            accept(far, &settings, &["X-Forwarded-For".into()])
                .await
                .unwrap()
        });
        // Split right inside the `\r\n\r\n` terminator to exercise `scan_from`.
        near.write_all(
            b"GET /u HTTP/1.1\r\nHost: A.TEST:443\r\nX-Forwarded-For: 203.0.113.5, 10.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r",
        )
        .await
        .unwrap();
        tokio::task::yield_now().await;
        near.write_all(b"\nrest").await.unwrap();
        let (mut stream, forwarded) = server.await.unwrap();
        assert_eq!(forwarded, Some("203.0.113.5".parse().unwrap()));
        let mut got = [0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"rest");
    }
}
