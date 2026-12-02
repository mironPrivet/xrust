use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt};

type Endpoints = (SocketAddr, SocketAddr);

pub fn encode(version: u8, source: SocketAddr, destination: SocketAddr) -> Result<Vec<u8>> {
    ensure!(
        version == 1 || version == 2,
        "unsupported PROXY protocol version"
    );
    let bytes = match (version, source, destination) {
        (1, SocketAddr::V4(src), SocketAddr::V4(dst)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            src.ip(),
            dst.ip(),
            src.port(),
            dst.port()
        )
        .into_bytes(),
        (1, SocketAddr::V6(src), SocketAddr::V6(dst)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            src.ip(),
            dst.ip(),
            src.port(),
            dst.port()
        )
        .into_bytes(),
        (1, _, _) => b"PROXY UNKNOWN\r\n".to_vec(),
        (2, src, dst) => {
            let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            match (src, dst) {
                (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
                    header.extend_from_slice(&[0x21, 0x11, 0, 12]);
                    header.extend_from_slice(&src.ip().octets());
                    header.extend_from_slice(&dst.ip().octets());
                    header.extend_from_slice(&src.port().to_be_bytes());
                    header.extend_from_slice(&dst.port().to_be_bytes());
                }
                (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
                    header.extend_from_slice(&[0x21, 0x21, 0, 36]);
                    header.extend_from_slice(&src.ip().octets());
                    header.extend_from_slice(&dst.ip().octets());
                    header.extend_from_slice(&src.port().to_be_bytes());
                    header.extend_from_slice(&dst.port().to_be_bytes());
                }
                _ => header.extend_from_slice(&[0x20, 0, 0, 0]),
            }
            header
        }
        _ => unreachable!(),
    };
    Ok(bytes)
}

#[cfg(test)]
mod encode_tests {
    use super::{addresses, encode};
    use std::net::SocketAddr;
    use tokio::io::AsyncReadExt;

    #[test]
    fn proxy_v1_ipv4() {
        let header = encode(
            1,
            "192.0.2.1:1234".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(header, b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n");
    }

    #[test]
    fn proxy_v2_ipv4() {
        let header = encode(
            2,
            "192.0.2.1:1234".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(&header[..16], b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c");
        assert_eq!(
            &header[16..],
            &[192, 0, 2, 1, 198, 51, 100, 2, 4, 210, 1, 187]
        );
    }

    #[tokio::test]
    async fn xray_proxy_protocol_v1_v2_roundtrip_and_errors() {
        let fallback_peer: SocketAddr = "127.0.0.1:1111".parse().unwrap();
        let fallback_listener: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        let cases: &[(u8, &str, &str, &str, &str)] = &[
            (
                1,
                "198.51.100.7:12345",
                "127.0.0.1:8443",
                "198.51.100.7:12345",
                "127.0.0.1:8443",
            ),
            (
                1,
                "[2001:db8::7]:12345",
                "[::1]:8443",
                "[2001:db8::7]:12345",
                "[::1]:8443",
            ),
            (
                2,
                "198.51.100.7:12345",
                "127.0.0.1:8443",
                "198.51.100.7:12345",
                "127.0.0.1:8443",
            ),
            (
                2,
                "[2001:db8::7]:12345",
                "[::1]:8443",
                "[2001:db8::7]:12345",
                "[::1]:8443",
            ),
            // Mismatched families fall back to UNKNOWN / LOCAL preserving peer/listener.
            (
                1,
                "198.51.100.7:12345",
                "[::1]:8443",
                "127.0.0.1:1111",
                "127.0.0.1:2222",
            ),
            (
                2,
                "[2001:db8::7]:12345",
                "127.0.0.1:8443",
                "127.0.0.1:1111",
                "127.0.0.1:2222",
            ),
        ];
        for (ver, src, dst, want_src, want_dst) in cases {
            let mut wire = encode(*ver, src.parse().unwrap(), dst.parse().unwrap()).unwrap();
            wire.extend_from_slice(b"application payload");
            let mut cursor = wire.as_slice();
            let (got_src, got_dst) = addresses(&mut cursor, fallback_peer, fallback_listener)
                .await
                .unwrap();
            assert_eq!(got_src, want_src.parse::<SocketAddr>().unwrap());
            assert_eq!(got_dst, want_dst.parse::<SocketAddr>().unwrap());
            let mut rest = String::new();
            cursor.read_to_string(&mut rest).await.unwrap();
            assert_eq!(rest, "application payload");
        }
        assert!(encode(3, fallback_peer, fallback_listener).is_err());
        let mut bad: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
        assert!(
            addresses(&mut bad, fallback_peer, fallback_listener)
                .await
                .is_err()
        );
    }
}

pub async fn addresses(
    stream: &mut (impl AsyncRead + Unpin),
    peer: SocketAddr,
    listener: SocketAddr,
) -> Result<Endpoints> {
    let endpoints = (peer, listener);
    match stream.read_u8().await? {
        b'P' => read_v1(stream, endpoints).await,
        b'\r' => read_v2(stream, endpoints).await,
        _ => bail!("missing PROXY protocol header"),
    }
}

async fn read_v1(stream: &mut (impl AsyncRead + Unpin), endpoints: Endpoints) -> Result<Endpoints> {
    // Read exactly through CRLF so TLS can continue directly on the socket.
    let mut line = [0; 107];
    line[0] = b'P';
    for end in 1..line.len() {
        line[end] = stream.read_u8().await?;
        if line[end] == b'\n' {
            ensure!(line[end - 1] == b'\r', "invalid PROXY v1 line ending");
            return parse_v1(std::str::from_utf8(&line[..end - 1])?, endpoints);
        }
    }
    bail!("PROXY v1 header exceeds 107 bytes");
}

fn parse_v1(line: &str, endpoints: Endpoints) -> Result<Endpoints> {
    let fields: Vec<_> = line.split(' ').collect();
    match fields.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(endpoints),
        [
            "PROXY",
            "TCP4",
            source,
            destination,
            source_port,
            destination_port,
        ] => Ok((
            (source.parse::<Ipv4Addr>()?, source_port.parse::<u16>()?).into(),
            (
                destination.parse::<Ipv4Addr>()?,
                destination_port.parse::<u16>()?,
            )
                .into(),
        )),
        [
            "PROXY",
            "TCP6",
            source,
            destination,
            source_port,
            destination_port,
        ] => Ok((
            (source.parse::<Ipv6Addr>()?, source_port.parse::<u16>()?).into(),
            (
                destination.parse::<Ipv6Addr>()?,
                destination_port.parse::<u16>()?,
            )
                .into(),
        )),
        _ => bail!("invalid PROXY v1 header"),
    }
}

async fn read_v2(stream: &mut (impl AsyncRead + Unpin), endpoints: Endpoints) -> Result<Endpoints> {
    const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
    let mut header = [0; 16];
    header[0] = b'\r';
    stream.read_exact(&mut header[1..]).await?;
    ensure!(
        &header[..12] == SIGNATURE && header[12] >> 4 == 2,
        "invalid PROXY v2 header"
    );
    let length = usize::from(port(&header[14..]));
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    match (header[12] & 0x0f, header[13]) {
        (0, _) | (1, 0) => Ok(endpoints),
        (1, 0x11) if length >= 12 => Ok((
            (
                Ipv4Addr::from(<[u8; 4]>::try_from(&payload[..4])?),
                port(&payload[8..]),
            )
                .into(),
            (
                Ipv4Addr::from(<[u8; 4]>::try_from(&payload[4..8])?),
                port(&payload[10..]),
            )
                .into(),
        )),
        (1, 0x21) if length >= 36 => Ok((
            (
                Ipv6Addr::from(<[u8; 16]>::try_from(&payload[..16])?),
                port(&payload[32..]),
            )
                .into(),
            (
                Ipv6Addr::from(<[u8; 16]>::try_from(&payload[16..32])?),
                port(&payload[34..]),
            )
                .into(),
        )),
        _ => bail!("unsupported PROXY v2 command or address family"),
    }
}

fn port(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}
