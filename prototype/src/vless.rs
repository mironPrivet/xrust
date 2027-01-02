use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::routing::{Host, Target, validate_domain};

pub const VERSION: u8 = 0;

/// Parse a VLESS UUID string, supporting:
/// - Standard 36-char UUIDs
/// - Xray's 1..=30-byte non-UUID strings (derived via UUIDv5 with zero namespace)
/// - Xray's `:xxxx` 4-hex-digit route suffix
///
/// If `input` contains `:`, inspects the suffix after the last `:`:
/// - If 4 valid hex digits: parses the base UUID from the prefix and overwrites
///   `uuid[6..8]` with the 2 decoded bytes.
/// - If 4 chars but invalid hex: returns an error.
/// - If length != 4: logs a warning and falls back to parsing the full string as-is.
pub fn parse_uuid(input: &str) -> Result<uuid::Uuid> {
    if let Some((prefix, suffix)) = input.rsplit_once(':') {
        if suffix.len() == 4 {
            let b0 = u8::from_str_radix(&suffix[0..2], 16).map_err(|_| {
                anyhow::anyhow!("invalid UUID route suffix: expected four hex digits")
            })?;
            let b1 = u8::from_str_radix(&suffix[2..4], 16).map_err(|_| {
                anyhow::anyhow!("invalid UUID route suffix: expected four hex digits")
            })?;
            let base = parse_base_uuid(prefix)?;
            let mut bytes = *base.as_bytes();
            bytes[6] = b0;
            bytes[7] = b1;
            return Ok(uuid::Uuid::from_bytes(bytes));
        }
        crate::log::warn(
            "proxy/vless",
            &format!(
                "ignoring UUID suffix of length {} (expected 4 hex digits)",
                suffix.len()
            ),
        );
    }
    parse_base_uuid(input)
}

fn parse_base_uuid(input: &str) -> Result<uuid::Uuid> {
    if let Ok(parsed) = uuid::Uuid::parse_str(input) {
        return Ok(parsed);
    }
    if !input.is_empty() && input.len() <= 30 {
        let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(&[0u8; 16]);
        ctx.update(input.as_bytes());
        let sum = ctx.finish();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&sum.as_ref()[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x50;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        return Ok(uuid::Uuid::from_bytes(bytes));
    }
    bail!("invalid VLESS UUID: expected a standard UUID or 1..=30 byte string")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VlessCommand {
    Tcp = 1,
    Udp = 2,
    Mux = 3,
    Rvs = 4,
}

impl VlessCommand {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::Mux),
            4 => Ok(Self::Rvs),
            _ => bail!("invalid VLESS command: {v}"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Mux => "mux",
            Self::Rvs => "rvs",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VlessAddons {
    pub flow: String,
    pub seed: Vec<u8>,
}

impl VlessAddons {
    pub fn decode_protobuf(mut input: &[u8]) -> Result<Self> {
        let mut addons = Self::default();
        while !input.is_empty() {
            let (tag, n) = read_varint(input)?;
            input = &input[n..];
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match (field_num, wire_type) {
                (1, 2) => {
                    let (len, n) = read_varint(input)?;
                    input = &input[n..];
                    let len = usize::try_from(len)?;
                    ensure!(input.len() >= len, "truncated addons flow field");
                    addons.flow = std::str::from_utf8(&input[..len])?.to_owned();
                    input = &input[len..];
                }
                (2, 2) => {
                    let (len, n) = read_varint(input)?;
                    input = &input[n..];
                    let len = usize::try_from(len)?;
                    ensure!(input.len() >= len, "truncated addons seed field");
                    addons.seed = input[..len].to_vec();
                    input = &input[len..];
                }
                (_, 0) => {
                    let (_, n) = read_varint(input)?;
                    input = &input[n..];
                }
                (_, 1) => {
                    ensure!(input.len() >= 8, "truncated 64-bit protobuf field");
                    input = &input[8..];
                }
                (_, 2) => {
                    let (len, n) = read_varint(input)?;
                    input = &input[n..];
                    let len = usize::try_from(len)?;
                    ensure!(
                        input.len() >= len,
                        "truncated length-delimited protobuf field"
                    );
                    input = &input[len..];
                }
                (_, 5) => {
                    ensure!(input.len() >= 4, "truncated 32-bit protobuf field");
                    input = &input[4..];
                }
                _ => bail!("invalid protobuf wire type: {wire_type}"),
            }
        }
        Ok(addons)
    }
}

fn read_varint(input: &[u8]) -> Result<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in input.iter().enumerate().take(10) {
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((val, i + 1));
        }
        shift += 7;
    }
    bail!("invalid or truncated protobuf varint")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessRequestHeader {
    pub version: u8,
    pub uuid: uuid::Uuid,
    pub addons: VlessAddons,
    pub command: VlessCommand,
    pub target: Target,
}

/// Zero-copy slice parser for VLESS port + address (`PortThenAddress`).
pub fn parse_target_allow_zero_port(input: &[u8]) -> Result<(Target, usize)> {
    ensure!(input.len() >= 3, "truncated VLESS target header");
    let port = u16::from_be_bytes([input[0], input[1]]);
    let (host, consumed) = match input[2] {
        1 => {
            ensure!(input.len() >= 7, "truncated VLESS IPv4 address");
            let ip = Ipv4Addr::new(input[3], input[4], input[5], input[6]);
            (Host::Ip(IpAddr::V4(ip)), 7)
        }
        2 => {
            ensure!(input.len() >= 4, "truncated VLESS domain length");
            let len = usize::from(input[3]);
            ensure!(input.len() >= 4 + len, "truncated VLESS domain name");
            let raw = std::str::from_utf8(&input[4..4 + len])?;
            let valid = validate_domain(raw)?;
            (Host::Name(valid.to_ascii_lowercase()), 4 + len)
        }
        3 => {
            ensure!(input.len() >= 19, "truncated VLESS IPv6 address");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&input[3..19]);
            (Host::Ip(IpAddr::V6(Ipv6Addr::from(octets))), 19)
        }
        t => bail!("invalid VLESS address type: {t}"),
    };
    Ok((Target { host, port }, consumed))
}

/// Parse a VLESS v0 request header from a byte slice, returning `(header, bytes_consumed)`.
/// Matches Go Xray-core `proxy/vless/encoding/encoding.go:DecodeRequestHeader`.
pub fn parse_request_header(input: &[u8]) -> Result<(VlessRequestHeader, usize)> {
    ensure!(input.len() >= 18, "truncated VLESS request header");
    let version = input[0];
    ensure!(version == VERSION, "invalid request version: {version}");

    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&input[1..17]);
    let uuid = uuid::Uuid::from_bytes(id_bytes);

    let addons_len = usize::from(input[17]);
    let mut pos = 18;
    ensure!(
        input.len() >= pos + addons_len + 1,
        "truncated VLESS request addons or command"
    );
    let addons = if addons_len == 0 {
        VlessAddons::default()
    } else {
        VlessAddons::decode_protobuf(&input[pos..pos + addons_len])?
    };
    pos += addons_len;

    let command = VlessCommand::from_u8(input[pos])?;
    pos += 1;

    let target = match command {
        VlessCommand::Mux => Target {
            host: Host::Name("v1.mux.cool".to_owned()),
            port: 0,
        },
        VlessCommand::Rvs => Target {
            host: Host::Name("v1.rvs.cool".to_owned()),
            port: 0,
        },
        VlessCommand::Tcp | VlessCommand::Udp => {
            let (t, n) = parse_target_allow_zero_port(&input[pos..])?;
            pos += n;
            t
        }
    };

    Ok((
        VlessRequestHeader {
            version,
            uuid,
            addons,
            command,
            target,
        },
        pos,
    ))
}

pub async fn read_target(reader: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let target = read_target_allow_zero_port(reader).await?;
    ensure!(target.port != 0, "invalid VLESS port");
    Ok(target)
}

pub async fn read_target_allow_zero_port(reader: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let mut head = [0u8; 3];
    reader.read_exact(&mut head).await?;
    let port = u16::from_be_bytes([head[0], head[1]]);
    let host = match head[2] {
        1 => {
            let mut bytes = [0u8; 4];
            reader.read_exact(&mut bytes).await?;
            Host::Ip(Ipv4Addr::from(bytes).into())
        }
        2 => {
            let length = reader.read_u8().await?;
            let mut buf = [0u8; 255];
            let name = &mut buf[..usize::from(length)];
            reader.read_exact(name).await?;
            let name = validate_domain(std::str::from_utf8(name)?)?;
            Host::Name(name.to_ascii_lowercase())
        }
        3 => {
            let mut bytes = [0u8; 16];
            reader.read_exact(&mut bytes).await?;
            Host::Ip(Ipv6Addr::from(bytes).into())
        }
        _ => bail!("invalid VLESS address type"),
    };
    Ok(Target { host, port })
}

pub fn put_target(bytes: &mut Vec<u8>, target: &Target) {
    use std::net::IpAddr;
    bytes.extend_from_slice(&target.port.to_be_bytes());
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            bytes.push(1);
            bytes.extend_from_slice(&ip.octets());
        }
        Host::Name(name) => {
            bytes.extend_from_slice(&[2, name.len() as u8]);
            bytes.extend_from_slice(name.as_bytes());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            bytes.push(3);
            bytes.extend_from_slice(&ip.octets());
        }
    }
}

pub async fn vision_first(
    writer: &mut (impl AsyncWrite + Unpin),
    user: uuid::Uuid,
    bytes: &[u8],
) -> Result<()> {
    let length = u16::try_from(bytes.len())?;
    let mut header = [0u8; 21];
    header[..16].copy_from_slice(user.as_bytes());
    header[16] = 1;
    header[17..19].copy_from_slice(&length.to_be_bytes());
    if bytes.is_empty() {
        writer.write_all(&header).await?;
    } else {
        let mut header_off = 0usize;
        let mut body_off = 0usize;
        while header_off < header.len() {
            let slices = [
                std::io::IoSlice::new(&header[header_off..]),
                std::io::IoSlice::new(&bytes[body_off..]),
            ];
            let n = writer.write_vectored(&slices).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                )
                .into());
            }
            let h_rem = header.len() - header_off;
            if n < h_rem {
                header_off += n;
            } else {
                header_off = header.len();
                body_off += n - h_rem;
            }
        }
        if body_off < bytes.len() {
            writer.write_all(&bytes[body_off..]).await?;
        }
    }
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[tokio::test]
    async fn xray_vless_target_serialization() {
        let targets = [
            Target {
                host: Host::Name("www.example.com".into()),
                port: 443,
            },
            Target {
                host: Host::Name("Mixed.CASE.Example.COM".into()),
                port: 80,
            },
            Target::socket("127.0.0.1:8080".parse().unwrap()),
            Target::socket("[2001:db8::1]:8443".parse().unwrap()),
        ];
        for target in targets {
            let mut wire = Vec::new();
            put_target(&mut wire, &target);
            let mut cursor = wire.as_slice();
            let decoded = read_target(&mut cursor).await.unwrap();
            assert!(cursor.is_empty());
            let expected_host = match &target.host {
                Host::Name(name) => Host::Name(name.to_ascii_lowercase()),
                Host::Ip(ip) => Host::Ip(*ip),
            };
            assert_eq!(decoded.port, target.port);
            assert_eq!(decoded.host, expected_host);
        }
    }

    #[tokio::test]
    async fn xray_vless_invalid_target_rejected() {
        let invalid_wires: &[&[u8]] = &[
            // Port 0
            &[0x00, 0x00, 1, 127, 0, 0, 1],
            // Invalid address type (0, 4, 100)
            &[0x01, 0xbb, 0, 127, 0, 0, 1],
            &[0x01, 0xbb, 4, 127, 0, 0, 1],
            &[0x01, 0xbb, 100, 127, 0, 0, 1],
            // Empty domain name
            &[0x01, 0xbb, 2, 0],
            // Truncated IPv4 / IPv6
            &[0x01, 0xbb, 1, 127, 0, 0],
            &[0x01, 0xbb, 3, 0, 1, 2],
        ];
        for wire in invalid_wires {
            let mut cursor = *wire;
            assert!(read_target(&mut cursor).await.is_err());
        }
    }

    #[tokio::test]
    async fn xray_vless_vision_first_frame() {
        let id = uuid::Uuid::from_u128(0x01020304_0506_0708_090a_0b0c0d0e0f10);
        let payload = b"hello vision";
        let mut wire = Vec::new();
        vision_first(&mut wire, id, payload).await.unwrap();
        assert_eq!(&wire[..16], id.as_bytes());
        assert_eq!(wire[16], 1);
        assert_eq!(
            u16::from_be_bytes([wire[17], wire[18]]) as usize,
            payload.len()
        );
        assert_eq!(&wire[19..21], &[0, 0]);
        assert_eq!(&wire[21..], payload);

        let mut target_wire = Vec::new();
        put_target(
            &mut target_wire,
            &Target {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: 53,
            },
        );
        assert_eq!(target_wire, &[0, 53, 1, 127, 0, 0, 1]);
    }

    #[test]
    fn parse_uuid_with_route_suffix() {
        let base_str = "01020304-0506-0708-090a-0b0c0d0e0f10";
        let base = parse_uuid(base_str).unwrap();
        assert_eq!(base.as_bytes()[6..8], [0x07, 0x08]);

        // Valid 4-hex-digit suffix overwrites bytes[6..8]
        let routed = parse_uuid(&format!("{base_str}:1a2b")).unwrap();
        assert_eq!(routed.as_bytes()[..6], base.as_bytes()[..6]);
        assert_eq!(routed.as_bytes()[6..8], [0x1a, 0x2b]);
        assert_eq!(routed.as_bytes()[8..], base.as_bytes()[8..]);

        // Invalid 4-char hex suffix returns specific error
        let err = parse_uuid(&format!("{base_str}:zzzz")).unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid UUID route suffix: expected four hex digits"),
            "unexpected error: {err}"
        );

        // Non-4-char suffix falls back to parsing full string as-is (which fails here)
        assert!(parse_uuid(&format!("{base_str}:123")).is_err());
        assert!(parse_uuid(&format!("{base_str}:12345")).is_err());
    }

    #[test]
    fn parse_uuid_v5_short_ids_match_xray_core() {
        // Xray 26.11.9 `xray uuid -i example` -> feb54431-301b-52bb-a6dd-e1e93e81bb9e
        let derived = parse_uuid("example").unwrap();
        assert_eq!(derived.to_string(), "feb54431-301b-52bb-a6dd-e1e93e81bb9e");

        // Boundary lengths: 1 byte and 30 bytes succeed with UUIDv5 version/variant bits
        for input in ["a".to_owned(), "x".repeat(30)] {
            let u = parse_uuid(&input).unwrap();
            assert_eq!(u.as_bytes()[6] >> 4, 5);
            assert_eq!(u.as_bytes()[8] >> 6, 2);
        }

        // Route suffix `:xxxx` works with 1..=30 byte IDs
        let routed = parse_uuid("example:1a2b").unwrap();
        assert_eq!(routed.as_bytes()[..6], derived.as_bytes()[..6]);
        assert_eq!(routed.as_bytes()[6..8], [0x1a, 0x2b]);
        assert_eq!(routed.as_bytes()[8..], derived.as_bytes()[8..]);

        // Empty and >30-byte non-UUID strings are rejected
        assert!(parse_uuid("").is_err());
        assert!(parse_uuid(&"a".repeat(31)).is_err());
    }

    #[tokio::test]
    async fn vision_first_handles_partial_vectored_writes() {
        use std::io;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct ChunkedWriter {
            out: Vec<u8>,
            max_per_write: usize,
        }

        impl AsyncWrite for ChunkedWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let n = buf.len().min(self.max_per_write);
                self.out.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let mut left = self.max_per_write;
                let mut written = 0;
                for s in bufs {
                    if left == 0 {
                        break;
                    }
                    let take = s.len().min(left);
                    self.out.extend_from_slice(&s[..take]);
                    written += take;
                    left -= take;
                }
                Poll::Ready(Ok(written))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let id = uuid::Uuid::from_u128(0x01020304_0506_0708_090a_0b0c0d0e0f10);
        let payload = b"partial-vectored-vision-payload";
        for max_per_write in [1usize, 7, 21, 25, 128] {
            let mut w = ChunkedWriter {
                out: Vec::new(),
                max_per_write,
            };
            vision_first(&mut w, id, payload).await.unwrap();
            assert_eq!(&w.out[..16], id.as_bytes());
            assert_eq!(w.out[16], 1);
            assert_eq!(
                u16::from_be_bytes([w.out[17], w.out[18]]) as usize,
                payload.len()
            );
            assert_eq!(&w.out[19..21], &[0, 0]);
            assert_eq!(&w.out[21..], payload);
        }
    }
}
