use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::routing::{Host, Target, validate_domain};

pub const VISION_FLOW: &[u8] = b"\x0a\x10xtls-rprx-vision";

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
