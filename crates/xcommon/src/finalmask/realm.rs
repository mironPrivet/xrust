//! Xray 26.11.9 `realm` finalmask (NAT hole-punching punch packet codec + config).
//! Moved here from xrust `prototype/src/finalmask/realm.rs`. Only the punch
//! packet matches Go; the TCP preamble and the derived metadata are xrust's
//! own (Go's realm talks to a relay over HTTP and STUN, which is not here).
//!
//! Matches Go Xray-core `transport/internet/finalmask/realm/punch.go` and
//! `infra/conf/transport_finalmask.go` (`Realm`):
//! - URL scheme: `realm://token@host[:port]/id` (https) or `realm+http://token@host[:port]/id` (http).
//! - Punch packet wire format:
//!   `[8-byte salt][XOR(SHA256(obfsKey || salt), "HYRLMv1\0" || type(1) || nonce(16) || rand_pad(0..=1024))]`
//! - `PunchPacketHello = 0x01`, `PunchPacketAck = 0x02`.
//! - When used on UDP (`finalmask.udp[]`), filters/decodes `HYRLMv1\0` punch packets while
//!   passing application datagrams transparently (and provides punch packet generation/verification).
//! - When used on TCP (`finalmask.tcp[]`), supports a length-prefixed obfuscated punch preamble
//!   (client sends Hello, server verifies Hello and sends Ack) derived from `token` and `id`.

use serde::Deserialize;

use super::{CryptoRef, Error, Result};

pub const MAX_PUNCH_PADDING: usize = 1024;
pub const PUNCH_SALT_LEN: usize = 8;
pub const PUNCH_NONCE_SIZE: usize = 16;
pub const PUNCH_OBFS_KEY_SIZE: usize = 16;
pub const PUNCH_HEADER_LEN: usize = 25; // 8 magic + 1 type + 16 nonce
pub const PUNCH_MIN_WIRE_LEN: usize = PUNCH_SALT_LEN + PUNCH_HEADER_LEN;
pub const PUNCH_MAX_WIRE_LEN: usize = PUNCH_MIN_WIRE_LEN + MAX_PUNCH_PADDING;

pub const PUNCH_MAGIC: [u8; 8] = *b"HYRLMv1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PunchPacketType {
    Hello = 0x01,
    Ack = 0x02,
}

impl PunchPacketType {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::Ack),
            _ => bail!("invalid punch packet: unknown packet type {v}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PunchPacket {
    pub packet_type: PunchPacketType,
    pub padding_length: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PunchMetadata {
    pub nonce: [u8; PUNCH_NONCE_SIZE],
    pub obfs_key: [u8; PUNCH_OBFS_KEY_SIZE],
}

impl PunchMetadata {
    pub fn from_hex(nonce_hex: &str, obfs_hex: &str) -> Result<Self> {
        let nonce_bytes = decode_hex_exact(nonce_hex, PUNCH_NONCE_SIZE, "nonce")?;
        let obfs_bytes = decode_hex_exact(obfs_hex, PUNCH_OBFS_KEY_SIZE, "obfs")?;
        Ok(Self {
            nonce: nonce_bytes.try_into().unwrap(),
            obfs_key: obfs_bytes.try_into().unwrap(),
        })
    }

    /// Deterministically derives punch metadata from `token` and `id` for static/loopback handshakes.
    pub fn derive_from_credentials(c: CryptoRef, token: &str, id: &str) -> Self {
        let d = c.sha256(&[b"HYRLMv1-meta:", token.as_bytes(), b":", id.as_bytes()]);
        let bytes = &d[..];
        let mut nonce = [0u8; PUNCH_NONCE_SIZE];
        let mut obfs_key = [0u8; PUNCH_OBFS_KEY_SIZE];
        nonce.copy_from_slice(&bytes[..16]);
        obfs_key.copy_from_slice(&bytes[16..32]);
        Self { nonce, obfs_key }
    }
}

fn decode_hex_exact(s: &str, expected: usize, name: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    ensure!(
        s.len() == expected * 2,
        "invalid punch packet: invalid {name} length"
    );
    let mut out = Vec::with_capacity(expected);
    for i in (0..s.len()).step_by(2) {
        let b = s
            .get(i..i + 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(|| Error::new(format!("invalid punch packet: invalid {name}")))?;
        out.push(b);
    }
    Ok(out)
}

fn xor_punch_packet(c: CryptoRef, packet: &mut [u8], obfs_key: &[u8], salt: &[u8]) {
    let mask = c.sha256(&[obfs_key, salt]);
    for (i, byte) in packet.iter_mut().enumerate() {
        *byte ^= mask[i % mask.len()];
    }
}

pub fn encode_punch_packet(
    c: CryptoRef,
    packet_type: PunchPacketType,
    meta: &PunchMetadata,
) -> Result<Vec<u8>> {
    let mut pad_rand = [0u8; 2];
    c.fill(&mut pad_rand);
    let padding_len = (u16::from_be_bytes(pad_rand) as usize) % (MAX_PUNCH_PADDING + 1);
    encode_punch_packet_with_padding(c, packet_type, meta, padding_len)
}

pub fn encode_punch_packet_with_padding(
    c: CryptoRef,
    packet_type: PunchPacketType,
    meta: &PunchMetadata,
    padding_len: usize,
) -> Result<Vec<u8>> {
    ensure!(
        padding_len <= MAX_PUNCH_PADDING,
        "invalid punch packet: padding too long"
    );
    let mut packet = vec![0u8; PUNCH_SALT_LEN + PUNCH_HEADER_LEN + padding_len];
    c.fill(&mut packet[..PUNCH_SALT_LEN]);

    let plain = &mut packet[PUNCH_SALT_LEN..];
    plain[..8].copy_from_slice(&PUNCH_MAGIC);
    plain[8] = packet_type as u8;
    plain[9..PUNCH_HEADER_LEN].copy_from_slice(&meta.nonce);
    if padding_len > 0 {
        c.fill(&mut plain[PUNCH_HEADER_LEN..]);
    }

    let mut salt = [0u8; PUNCH_SALT_LEN];
    salt.copy_from_slice(&packet[..PUNCH_SALT_LEN]);
    xor_punch_packet(c, &mut packet[PUNCH_SALT_LEN..], &meta.obfs_key, &salt);
    Ok(packet)
}

/// Zero-allocation fast path for checking whether a UDP datagram is a valid
/// realm punch packet. Returns `None` without allocating on non-punch packets
/// (100% of normal application UDP traffic).
pub fn try_decode_punch_packet(
    c: CryptoRef,
    packet: &[u8],
    meta: &PunchMetadata,
) -> Option<PunchPacket> {
    if !(PUNCH_MIN_WIRE_LEN..=PUNCH_MAX_WIRE_LEN).contains(&packet.len()) {
        return None;
    }
    let salt = &packet[..PUNCH_SALT_LEN];
    let body = &packet[PUNCH_SALT_LEN..];
    let mask = c.sha256(&[&meta.obfs_key, salt]);

    let magic_wire = u64::from_ne_bytes(body[..8].try_into().unwrap())
        ^ u64::from_ne_bytes(mask[..8].try_into().unwrap());
    if magic_wire != u64::from_ne_bytes(PUNCH_MAGIC) {
        return None;
    }

    let packet_type = match body[8] ^ mask[8] {
        0x01 => PunchPacketType::Hello,
        0x02 => PunchPacketType::Ack,
        _ => return None,
    };
    let nonce_a = u128::from_ne_bytes(body[9..PUNCH_HEADER_LEN].try_into().unwrap())
        ^ u128::from_ne_bytes(mask[9..PUNCH_HEADER_LEN].try_into().unwrap());
    if nonce_a != u128::from_ne_bytes(meta.nonce) {
        return None;
    }
    Some(PunchPacket {
        packet_type,
        padding_length: body.len() - PUNCH_HEADER_LEN,
    })
}

pub fn decode_punch_packet(
    c: CryptoRef,
    packet: &[u8],
    meta: &PunchMetadata,
) -> Result<PunchPacket> {
    ensure!(
        packet.len() >= PUNCH_MIN_WIRE_LEN,
        "invalid punch packet: packet too short"
    );
    ensure!(
        packet.len() <= PUNCH_MAX_WIRE_LEN,
        "invalid punch packet: packet too long"
    );
    let salt = &packet[..PUNCH_SALT_LEN];
    let body = &packet[PUNCH_SALT_LEN..];
    let mask = c.sha256(&[&meta.obfs_key, salt]);

    // Check the 8-byte magic on the stack first so non-punch UDP datagrams exit
    // immediately without allocating or XORing the rest of the packet.
    let mut header = [0u8; PUNCH_HEADER_LEN];
    for i in 0..8 {
        header[i] = body[i] ^ mask[i];
    }
    ensure!(
        header[..8] == PUNCH_MAGIC,
        "invalid punch packet: bad magic"
    );

    for i in 8..PUNCH_HEADER_LEN {
        header[i] = body[i] ^ mask[i];
    }
    let packet_type = PunchPacketType::from_u8(header[8])?;
    ensure!(
        header[9..PUNCH_HEADER_LEN] == meta.nonce,
        "invalid punch packet: nonce mismatch"
    );
    Ok(PunchPacket {
        packet_type,
        padding_length: body.len() - PUNCH_HEADER_LEN,
    })
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RealmSettings {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub stun_servers: Vec<String>,
    #[serde(default, rename = "tlsConfig")]
    pub _tls_config: Option<serde_json::Value>,
    #[serde(default)]
    pub ip_mode: String,
    #[serde(default, rename = "portMapping")]
    pub _port_mapping: Option<serde_json::Value>,
}

#[derive(Clone, Debug)]
pub struct RealmConfig {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub token: String,
    pub id: String,
    pub stun_servers: Vec<String>,
    pub ip_mode: String,
    pub meta: PunchMetadata,
    crypto: CryptoRef,
}

impl RealmConfig {
    pub fn from_value(c: CryptoRef, value: &serde_json::Value) -> Result<Self> {
        Self::from_settings(c, super::required_settings("realm", value)?)
    }

    pub fn from_settings(c: CryptoRef, settings: RealmSettings) -> Result<Self> {
        let raw_url = settings.url.trim();
        let (scheme, rest) = if let Some(r) = raw_url.strip_prefix("realm://") {
            ("https".to_string(), r)
        } else if let Some(r) = raw_url.strip_prefix("realm+http://") {
            ("http".to_string(), r)
        } else {
            bail!("invalid realm url scheme in {raw_url:?}");
        };

        let (token_part, host_path) = rest
            .split_once('@')
            .ok_or_else(|| Error::new("invalid realm url: missing token@"))?;
        let token = percent_decode(token_part);
        ensure!(!token.is_empty(), "invalid realm token");

        let (host_port, path) = host_path
            .split_once('/')
            .ok_or_else(|| Error::new("invalid realm url: missing /id"))?;
        let id = percent_decode(path.trim_start_matches('/'));
        ensure!(!id.is_empty(), "invalid realm id");

        let (host, port) = parse_host_port(host_port, if scheme == "http" { 80 } else { 443 })?;
        ensure!(!host.is_empty(), "invalid realm host");

        ensure!(!settings.stun_servers.is_empty(), "empty stunServers");
        for s in &settings.stun_servers {
            let (sh, sp) = split_host_port_required(s)?;
            ensure!(!sh.is_empty() && sp > 0, "invalid stunServer {s:?}");
        }

        let meta = PunchMetadata::derive_from_credentials(c, &token, &id);
        Ok(Self {
            scheme,
            host,
            port,
            token,
            id,
            stun_servers: settings.stun_servers,
            ip_mode: settings.ip_mode.to_ascii_lowercase(),
            meta,
            crypto: c,
        })
    }

    /// Encodes a length-prefixed TCP realm punch frame (`u16 be len || punch_packet`).
    pub fn encode_tcp_punch(&self, packet_type: PunchPacketType) -> Result<Vec<u8>> {
        let pkt = encode_punch_packet(self.crypto, packet_type, &self.meta)?;
        let mut out = Vec::with_capacity(2 + pkt.len());
        out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        out.extend_from_slice(&pkt);
        Ok(out)
    }

    /// Checks whether a UDP datagram is a valid realm punch packet for this config.
    #[inline]
    pub fn decode_udp_punch(&self, packet: &[u8]) -> Option<PunchPacket> {
        try_decode_punch_packet(self.crypto, packet, &self.meta)
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_host_port(host_port: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| Error::new(format!("unclosed IPv6 bracket in {host_port:?}")))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            parse_port(p, host_port)?
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    if let Some((h, p)) = host_port.rsplit_once(':') {
        return Ok((h.to_string(), parse_port(p, host_port)?));
    }
    Ok((host_port.to_string(), default_port))
}

fn parse_port(port: &str, whole: &str) -> Result<u16> {
    port.parse::<u16>()
        .map_err(|_| Error::new(format!("invalid port in {whole:?}")))
}

fn split_host_port_required(s: &str) -> Result<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| Error::new(format!("invalid host:port {s:?}")))?;
        let p = after
            .strip_prefix(':')
            .ok_or_else(|| Error::new(format!("missing port in {s:?}")))?;
        return Ok((host.to_string(), parse_port(p, s)?));
    }
    let (h, p) = s
        .rsplit_once(':')
        .ok_or_else(|| Error::new(format!("missing port in {s:?}")))?;
    Ok((h.to_string(), parse_port(p, s)?))
}

/// Per-connection TCP realm punch verification state.
/// Client writes a length-prefixed Hello punch frame; server reads & verifies Hello,
/// and writes a length-prefixed Ack punch frame; client reads & verifies Ack.
#[derive(Debug)]
pub struct RealmTcpState {
    pub config: RealmConfig,
    pub is_server: bool,
    pub sent_punch: bool,
    pub verified_peer: bool,
    pub read_buf: Vec<u8>,
}

impl RealmTcpState {
    pub fn new(config: RealmConfig, is_server: bool) -> Self {
        Self {
            config,
            is_server,
            sent_punch: false,
            verified_peer: false,
            read_buf: Vec::new(),
        }
    }

    pub fn take_outgoing_punch(&mut self) -> Result<Option<Vec<u8>>> {
        if self.sent_punch {
            return Ok(None);
        }
        self.sent_punch = true;
        let ty = if self.is_server {
            PunchPacketType::Ack
        } else {
            PunchPacketType::Hello
        };
        Ok(Some(self.config.encode_tcp_punch(ty)?))
    }

    /// Consumes incoming wire bytes; once the peer's punch frame is verified,
    /// forwards any remaining bytes to `out`.
    pub fn decode_read(&mut self, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.verified_peer {
            out.extend_from_slice(wire);
            return Ok(());
        }
        self.read_buf.extend_from_slice(wire);
        if self.read_buf.len() < 2 {
            return Ok(());
        }
        let frame_len = u16::from_be_bytes([self.read_buf[0], self.read_buf[1]]) as usize;
        ensure!(
            (PUNCH_MIN_WIRE_LEN..=PUNCH_MAX_WIRE_LEN).contains(&frame_len),
            "invalid realm tcp punch length {frame_len}"
        );
        if self.read_buf.len() < 2 + frame_len {
            return Ok(());
        }
        let expected_type = if self.is_server {
            PunchPacketType::Hello
        } else {
            PunchPacketType::Ack
        };
        let pkt = decode_punch_packet(
            self.config.crypto,
            &self.read_buf[2..2 + frame_len],
            &self.config.meta,
        )?;
        ensure!(
            pkt.packet_type == expected_type,
            "unexpected realm punch packet type"
        );
        self.verified_peer = true;
        if self.read_buf.len() > 2 + frame_len {
            out.extend_from_slice(&self.read_buf[2 + frame_len..]);
        }
        self.read_buf.clear();
        Ok(())
    }
}
