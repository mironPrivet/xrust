use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::routing::{Host, Target, validate_domain};

pub const VERSION: u8 = 0;
pub const VISION_FLOW_STR: &str = "xtls-rprx-vision";
pub const VISION_FLOW: &[u8] = b"\x0a\x10xtls-rprx-vision";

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

    pub fn encode_protobuf(&self, out: &mut Vec<u8>) {
        if !self.flow.is_empty() {
            out.push(0x0a);
            write_varint(out, self.flow.len() as u64);
            out.extend_from_slice(self.flow.as_bytes());
        }
        if !self.seed.is_empty() {
            out.push(0x12);
            write_varint(out, self.seed.len() as u64);
            out.extend_from_slice(&self.seed);
        }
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

fn write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessRequestHeader {
    pub version: u8,
    pub uuid: uuid::Uuid,
    pub addons: VlessAddons,
    pub command: VlessCommand,
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessResponseHeader {
    pub version: u8,
    pub addons: VlessAddons,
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

/// Encode a VLESS v0 request header into `out`.
/// Matches Go Xray-core `proxy/vless/encoding/encoding.go:EncodeRequestHeader`.
pub fn encode_request_header(out: &mut Vec<u8>, header: &VlessRequestHeader) -> Result<()> {
    out.push(header.version);
    out.extend_from_slice(header.uuid.as_bytes());
    if header.addons.flow == VISION_FLOW_STR {
        let mut addons_buf =
            Vec::with_capacity(2 + header.addons.flow.len() + header.addons.seed.len());
        header.addons.encode_protobuf(&mut addons_buf);
        let len = u8::try_from(addons_buf.len())?;
        out.push(len);
        out.extend_from_slice(&addons_buf);
    } else {
        out.push(0);
    }
    out.push(header.command as u8);
    if header.command != VlessCommand::Mux && header.command != VlessCommand::Rvs {
        put_target(out, &header.target);
    }
    Ok(())
}

/// Parse a VLESS v0 response header from a byte slice, returning `(header, bytes_consumed)`.
pub fn parse_response_header(input: &[u8]) -> Result<(VlessResponseHeader, usize)> {
    ensure!(input.len() >= 2, "truncated VLESS response header");
    let version = input[0];
    ensure!(version == VERSION, "unexpected response version: {version}");
    let addons_len = usize::from(input[1]);
    ensure!(
        input.len() >= 2 + addons_len,
        "truncated VLESS response addons"
    );
    let addons = if addons_len == 0 {
        VlessAddons::default()
    } else {
        VlessAddons::decode_protobuf(&input[2..2 + addons_len])?
    };
    Ok((VlessResponseHeader { version, addons }, 2 + addons_len))
}

/// Encode a VLESS v0 response header into `out`.
pub fn encode_response_header(out: &mut Vec<u8>, header: &VlessResponseHeader) -> Result<()> {
    out.push(header.version);
    if header.addons.flow == VISION_FLOW_STR {
        let mut addons_buf =
            Vec::with_capacity(2 + header.addons.flow.len() + header.addons.seed.len());
        header.addons.encode_protobuf(&mut addons_buf);
        let len = u8::try_from(addons_buf.len())?;
        out.push(len);
        out.extend_from_slice(&addons_buf);
    } else {
        out.push(0);
    }
    Ok(())
}

pub async fn read_target(reader: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let target = read_target_allow_zero_port(reader).await?;
    ensure!(target.port != 0, "invalid VLESS port");
    Ok(target)
}

pub async fn read_target_allow_zero_port(reader: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let port = reader.read_u16().await?;
    let host = match reader.read_u8().await? {
        1 => {
            let mut bytes = [0; 4];
            reader.read_exact(&mut bytes).await?;
            Host::Ip(Ipv4Addr::from(bytes).into())
        }
        2 => {
            let length = reader.read_u8().await?;
            let mut name = vec![0; length.into()];
            reader.read_exact(&mut name).await?;
            let name = validate_domain(std::str::from_utf8(&name)?)?;
            Host::Name(name.to_ascii_lowercase())
        }
        3 => {
            let mut bytes = [0; 16];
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
    let mut frame = Vec::with_capacity(21 + bytes.len());
    frame.extend_from_slice(user.as_bytes());
    frame.push(1);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(bytes);
    writer.write_all(&frame).await?;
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
        assert_eq!(VISION_FLOW, b"\x0a\x10xtls-rprx-vision");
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
}
