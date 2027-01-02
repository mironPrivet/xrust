//! TUIC v5 inbound and outbound implementation over QUIC (`quinn` 0.11).
//!
//! Implements the TUIC v5 wire protocol:
//! - Commands: `Authenticate` (0x00), `Connect` (0x01), `Packet` (0x02),
//!   `Dissociate` (0x03), `Heartbeat` (0x04).
//! - Address encoding: `None` (0xff), `Domain` (0x00), `IPv4` (0x01), `IPv6` (0x02).
//! - UDP relay modes: `native` (QUIC datagrams) and `quic` (QUIC unidirectional streams).
//! - Congestion control: `cubic`, `new_reno`, `bbr`, plus optional 0-RTT handshake.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{
    AtomicU16, AtomicU64, AtomicUsize,
    Ordering::{self, Relaxed},
};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::FutureExt;
use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls as tls;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::quic::{self, Certificate, Certificates};
use crate::routing::{Host, Router, Target};
use crate::sniff::{Detected, Sniffing};
use crate::state::{Traffic, User};
use crate::udp::{self, Activity, ContextInfo, Packet as UdpPacket, until_idle};
use crate::udpmask::UdpMask;
use crate::{CONNECT_TIMEOUT, MAX_INBOUND_CONNECTIONS, canonical_address};

// ---------------------------------------------------------------------------
// Protocol Constants
// ---------------------------------------------------------------------------

/// TUIC protocol version 5.
pub const VERSION: u8 = 0x05;

/// Command type bytes in TUIC v5.
pub const CMD_AUTHENTICATE: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_PACKET: u8 = 0x02;
pub const CMD_DISSOCIATE: u8 = 0x03;
pub const CMD_HEARTBEAT: u8 = 0x04;

/// Address type bytes in TUIC v5.
pub const ADDR_TYPE_NONE: u8 = 0xff;
pub const ADDR_TYPE_DOMAIN: u8 = 0x00;
pub const ADDR_TYPE_IPV4: u8 = 0x01;
pub const ADDR_TYPE_IPV6: u8 = 0x02;

/// Fixed byte length of the TUIC v5 authentication token exported via TLS keying material.
pub const AUTH_TOKEN_LEN: usize = 32;
/// Fixed byte length of an `Authenticate` header: `ver(1) + cmd(1) + uuid(16) + token(32)`.
pub const AUTH_HEADER_LEN: usize = 2 + 16 + AUTH_TOKEN_LEN;
/// Fixed byte length of a `Dissociate` header: `ver(1) + cmd(1) + assoc_id(2)`.
pub const DISSOCIATE_HEADER_LEN: usize = 4;
/// Fixed byte length of a `Heartbeat` packet: `ver(1) + cmd(1)`.
pub const HEARTBEAT_LEN: usize = 2;
/// Fixed prefix of a `Packet` header before `Address` and payload:
/// `ver(1) + cmd(1) + assoc_id(2) + pkt_id(2) + frag_total(1) + frag_id(1) + size(2)`.
pub const PACKET_FIXED_HEADER_LEN: usize = 10;

const MAX_UDP_SESSIONS: usize = 1024;
const MAX_INFLIGHT_UNI: usize = 128;
const MAX_UNI_FRAME_BYTES: usize = MAX_DEFRAG_BYTES + 512;
const MAX_DEFRAG_PARTIALS: usize = 256;
const MAX_DEFRAG_BYTES: usize = 65_536;
const MAX_DEFRAG_TOTAL_BYTES: usize = 8 << 20;
const DEFRAG_TTL: Duration = Duration::from_secs(5);
const DEFRAG_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_ALPN: &str = "h3";
const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 20 << 20;

// ---------------------------------------------------------------------------
// Configuration Structs
// ---------------------------------------------------------------------------

/// Congestion control algorithm for TUIC QUIC connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionControl {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

/// UDP relay transport mode for TUIC v5.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdpRelayMode {
    /// Relay UDP packets inside QUIC datagrams (RFC 9221).
    #[default]
    Native,
    /// Relay UDP packets over QUIC unidirectional streams.
    Quic,
}

/// A TUIC v5 user credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuicUser {
    pub uuid: Uuid,
    pub password: String,
    #[serde(default)]
    pub email: String,
}

fn default_alpn() -> Vec<String> {
    vec![DEFAULT_ALPN.to_owned()]
}

fn default_auth_timeout_secs() -> u64 {
    3
}

fn default_max_idle_time_secs() -> u64 {
    15
}

fn default_heartbeat_secs() -> u64 {
    10
}

fn default_max_external_packet_size() -> usize {
    1500
}

fn default_udp_idle_secs() -> u64 {
    60
}

/// Configuration for a TUIC v5 inbound server.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TuicInboundConfig {
    #[serde(default)]
    pub tag: String,
    pub addresses: Vec<SocketAddr>,
    pub users: Vec<TuicUser>,
    pub certificates: Vec<Certificate>,
    #[serde(default)]
    pub reject_unknown_sni: bool,
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    #[serde(default)]
    pub udp_relay_mode: UdpRelayMode,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    #[serde(default = "default_auth_timeout_secs")]
    pub auth_timeout_secs: u64,
    #[serde(default = "default_max_idle_time_secs")]
    pub max_idle_time_secs: u64,
    #[serde(default = "default_udp_idle_secs")]
    pub udp_idle_secs: u64,
    #[serde(default = "default_max_external_packet_size")]
    pub max_external_packet_size: usize,
    #[serde(default)]
    pub sockopt: crate::config::SocketOptions,
    #[serde(default)]
    pub sniffing: Sniffing,
}

/// Configuration for a TUIC v5 outbound client.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TuicOutboundConfig {
    pub server: String,
    pub port: u16,
    pub uuid: Uuid,
    pub password: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    #[serde(default)]
    pub udp_relay_mode: UdpRelayMode,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_secs: u64,
    #[serde(default = "default_max_idle_time_secs")]
    pub max_idle_time_secs: u64,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub pinned_sha256: Vec<[u8; 32]>,
    #[serde(default)]
    pub mark: u32,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub strategy: crate::address::Strategy,
}

impl TuicOutboundConfig {
    /// Target host and port for DNS resolution.
    pub fn target(&self) -> Result<Target> {
        ensure!(self.port != 0, "TUIC outbound port must be non-zero");
        if let Ok(ip) = self.server.parse::<IpAddr>() {
            return Ok(Target::socket(SocketAddr::new(ip, self.port)));
        }
        let domain = crate::routing::validate_domain(&self.server)?.to_ascii_lowercase();
        Ok(Target {
            host: Host::Name(domain),
            port: self.port,
        })
    }

    /// TLS SNI server name (falls back to `server`).
    pub fn server_name(&self) -> &str {
        if self.sni.is_empty() {
            &self.server
        } else {
            &self.sni
        }
    }
}

// ---------------------------------------------------------------------------
// Wire Codec: Address & Commands
// ---------------------------------------------------------------------------

/// TUIC v5 address representation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    None,
    Domain(String, u16),
    Socket(SocketAddr),
}

impl Address {
    /// Encoded byte length on the wire.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::None => 1,
            Self::Domain(domain, _) => 1 + 1 + domain.len() + 2,
            Self::Socket(SocketAddr::V4(_)) => 1 + 4 + 2,
            Self::Socket(SocketAddr::V6(_)) => 1 + 16 + 2,
        }
    }

    /// Encodes the address into `buf`.
    pub fn encode(&self, buf: &mut impl BufMut) -> Result<()> {
        match self {
            Self::None => {
                buf.put_u8(ADDR_TYPE_NONE);
            }
            Self::Domain(domain, port) => {
                ensure!(
                    !domain.is_empty() && domain.len() <= usize::from(u8::MAX),
                    "TUIC domain length out of range: {}",
                    domain.len()
                );
                buf.put_u8(ADDR_TYPE_DOMAIN);
                buf.put_u8(domain.len() as u8);
                buf.put_slice(domain.as_bytes());
                buf.put_u16(*port);
            }
            Self::Socket(SocketAddr::V4(addr)) => {
                buf.put_u8(ADDR_TYPE_IPV4);
                buf.put_slice(&addr.ip().octets());
                buf.put_u16(addr.port());
            }
            Self::Socket(SocketAddr::V6(addr)) => {
                buf.put_u8(ADDR_TYPE_IPV6);
                buf.put_slice(&addr.ip().octets());
                buf.put_u16(addr.port());
            }
        }
        Ok(())
    }

    /// Decodes an address from a byte slice, returning `(address, consumed_bytes)`.
    pub fn decode_slice(data: &[u8]) -> Result<(Self, usize)> {
        let &addr_type = data.first().context("truncated TUIC address type")?;
        match addr_type {
            ADDR_TYPE_NONE => Ok((Self::None, 1)),
            ADDR_TYPE_DOMAIN => {
                let &len = data.get(1).context("truncated TUIC domain length")?;
                let len = usize::from(len);
                ensure!(len > 0, "empty TUIC domain");
                let end = 2 + len + 2;
                ensure!(data.len() >= end, "truncated TUIC domain address");
                let domain = std::str::from_utf8(&data[2..2 + len])
                    .context("invalid UTF-8 in TUIC domain")?
                    .to_owned();
                let port = u16::from_be_bytes([data[2 + len], data[2 + len + 1]]);
                Ok((Self::Domain(domain, port), end))
            }
            ADDR_TYPE_IPV4 => {
                ensure!(data.len() >= 7, "truncated TUIC IPv4 address");
                let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            ADDR_TYPE_IPV6 => {
                ensure!(data.len() >= 19, "truncated TUIC IPv6 address");
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            other => bail!("unsupported TUIC address type: 0x{other:02x}"),
        }
    }

    /// Reads an address from an `AsyncRead` stream.
    pub async fn read_from(reader: &mut (impl AsyncRead + Unpin)) -> Result<Self> {
        let addr_type = reader.read_u8().await?;
        match addr_type {
            ADDR_TYPE_NONE => Ok(Self::None),
            ADDR_TYPE_DOMAIN => {
                let len = usize::from(reader.read_u8().await?);
                ensure!(len > 0, "empty TUIC domain");
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).await?;
                let domain = String::from_utf8(buf).context("invalid UTF-8 in TUIC domain")?;
                let port = reader.read_u16().await?;
                Ok(Self::Domain(domain, port))
            }
            ADDR_TYPE_IPV4 => {
                let mut ip = [0u8; 4];
                reader.read_exact(&mut ip).await?;
                let port = reader.read_u16().await?;
                Ok(Self::Socket(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(ip)),
                    port,
                )))
            }
            ADDR_TYPE_IPV6 => {
                let mut ip = [0u8; 16];
                reader.read_exact(&mut ip).await?;
                let port = reader.read_u16().await?;
                Ok(Self::Socket(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(ip)),
                    port,
                )))
            }
            other => bail!("unsupported TUIC address type: 0x{other:02x}"),
        }
    }

    /// Converts a TUIC `Address` into an `xrust` routing `Target`.
    pub fn to_target(&self) -> Result<Target> {
        match self {
            Self::None => bail!("TUIC address is None"),
            Self::Domain(domain, port) => {
                ensure!(*port != 0, "destination port must be non-zero");
                Ok(Target {
                    host: Host::Name(crate::routing::validate_domain(domain)?.to_ascii_lowercase()),
                    port: *port,
                })
            }
            Self::Socket(addr) => {
                ensure!(addr.port() != 0, "destination port must be non-zero");
                Ok(Target::socket(*addr))
            }
        }
    }

    /// Converts an `xrust` routing `Target` into a TUIC `Address`.
    pub fn from_target(target: &Target) -> Self {
        match &target.host {
            Host::Ip(ip) => Self::Socket(SocketAddr::new(*ip, target.port)),
            Host::Name(name) => Self::Domain(name.clone(), target.port),
        }
    }
}

/// TUIC v5 protocol commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Authenticate {
        uuid: Uuid,
        token: [u8; AUTH_TOKEN_LEN],
    },
    Connect {
        addr: Address,
    },
    Packet {
        assoc_id: u16,
        pkt_id: u16,
        frag_total: u8,
        frag_id: u8,
        size: u16,
        addr: Address,
        payload: Bytes,
    },
    Dissociate {
        assoc_id: u16,
    },
    Heartbeat,
}

impl Command {
    /// Exact encoded byte length on the wire.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Authenticate { .. } => AUTH_HEADER_LEN,
            Self::Connect { addr } => 2 + addr.encoded_len(),
            Self::Packet { addr, payload, .. } => {
                PACKET_FIXED_HEADER_LEN + addr.encoded_len() + payload.len()
            }
            Self::Dissociate { .. } => DISSOCIATE_HEADER_LEN,
            Self::Heartbeat => HEARTBEAT_LEN,
        }
    }

    /// Encodes the command into a `Bytes` buffer using the shared thread-local TX slab.
    pub fn encode(&self) -> Result<Bytes> {
        let needed = self.encoded_len();
        quic::with_tx_slab(needed, |buf| {
            self.encode_into(buf)?;
            Ok(buf.split().freeze())
        })
    }

    /// Encodes the command into `buf`.
    pub fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u8(VERSION);
        match self {
            Self::Authenticate { uuid, token } => {
                buf.put_u8(CMD_AUTHENTICATE);
                buf.put_slice(uuid.as_bytes());
                buf.put_slice(token);
            }
            Self::Connect { addr } => {
                buf.put_u8(CMD_CONNECT);
                addr.encode(buf)?;
            }
            Self::Packet {
                assoc_id,
                pkt_id,
                frag_total,
                frag_id,
                size,
                addr,
                payload,
            } => {
                ensure!(
                    usize::from(*size) == payload.len(),
                    "TUIC packet size field ({}) does not match payload length ({})",
                    size,
                    payload.len()
                );
                buf.put_u8(CMD_PACKET);
                buf.put_u16(*assoc_id);
                buf.put_u16(*pkt_id);
                buf.put_u8(*frag_total);
                buf.put_u8(*frag_id);
                buf.put_u16(*size);
                addr.encode(buf)?;
                buf.put_slice(payload);
            }
            Self::Dissociate { assoc_id } => {
                buf.put_u8(CMD_DISSOCIATE);
                buf.put_u16(*assoc_id);
            }
            Self::Heartbeat => {
                buf.put_u8(CMD_HEARTBEAT);
            }
        }
        Ok(())
    }

    /// Decodes a command from a complete byte slice (e.g., a QUIC datagram).
    pub fn decode_slice(data: &[u8]) -> Result<(Self, usize)> {
        ensure!(data.len() >= 2, "truncated TUIC command header");
        let version = data[0];
        ensure!(
            version == VERSION,
            "unsupported TUIC version: 0x{version:02x}"
        );
        let cmd = data[1];
        match cmd {
            CMD_AUTHENTICATE => {
                ensure!(
                    data.len() >= AUTH_HEADER_LEN,
                    "truncated TUIC Authenticate command"
                );
                let mut uuid_bytes = [0u8; 16];
                uuid_bytes.copy_from_slice(&data[2..18]);
                let mut token = [0u8; AUTH_TOKEN_LEN];
                token.copy_from_slice(&data[18..50]);
                Ok((
                    Self::Authenticate {
                        uuid: Uuid::from_bytes(uuid_bytes),
                        token,
                    },
                    AUTH_HEADER_LEN,
                ))
            }
            CMD_CONNECT => {
                let (addr, addr_len) = Address::decode_slice(&data[2..])?;
                Ok((Self::Connect { addr }, 2 + addr_len))
            }
            CMD_PACKET => {
                ensure!(
                    data.len() >= PACKET_FIXED_HEADER_LEN,
                    "truncated TUIC Packet header"
                );
                let assoc_id = u16::from_be_bytes([data[2], data[3]]);
                let pkt_id = u16::from_be_bytes([data[4], data[5]]);
                let frag_total = data[6];
                let frag_id = data[7];
                let size = u16::from_be_bytes([data[8], data[9]]);
                let (addr, addr_len) = Address::decode_slice(&data[10..])?;
                let payload_start = 10 + addr_len;
                let payload_end = payload_start + usize::from(size);
                ensure!(
                    data.len() >= payload_end,
                    "truncated TUIC Packet payload: expected {} bytes, have {}",
                    size,
                    data.len().saturating_sub(payload_start)
                );
                let payload = Bytes::copy_from_slice(&data[payload_start..payload_end]);
                Ok((
                    Self::Packet {
                        assoc_id,
                        pkt_id,
                        frag_total,
                        frag_id,
                        size,
                        addr,
                        payload,
                    },
                    payload_end,
                ))
            }
            CMD_DISSOCIATE => {
                ensure!(
                    data.len() >= DISSOCIATE_HEADER_LEN,
                    "truncated TUIC Dissociate command"
                );
                let assoc_id = u16::from_be_bytes([data[2], data[3]]);
                Ok((Self::Dissociate { assoc_id }, DISSOCIATE_HEADER_LEN))
            }
            CMD_HEARTBEAT => Ok((Self::Heartbeat, HEARTBEAT_LEN)),
            other => bail!("unknown TUIC command: 0x{other:02x}"),
        }
    }

    /// Zero-copy decode of a command from a `Bytes` buffer (e.g. a QUIC datagram),
    /// slicing the payload directly out of `data` instead of copying.
    pub fn decode_bytes(mut data: Bytes) -> Result<(Self, usize)> {
        ensure!(data.len() >= 2, "truncated TUIC command header");
        let version = data[0];
        ensure!(
            version == VERSION,
            "unsupported TUIC version: 0x{version:02x}"
        );
        let cmd = data[1];
        match cmd {
            CMD_PACKET => {
                ensure!(
                    data.len() >= PACKET_FIXED_HEADER_LEN,
                    "truncated TUIC Packet header"
                );
                let assoc_id = u16::from_be_bytes([data[2], data[3]]);
                let pkt_id = u16::from_be_bytes([data[4], data[5]]);
                let frag_total = data[6];
                let frag_id = data[7];
                let size = u16::from_be_bytes([data[8], data[9]]);
                let (addr, addr_len) = Address::decode_slice(&data[10..])?;
                let payload_start = 10 + addr_len;
                let payload_end = payload_start + usize::from(size);
                ensure!(
                    data.len() >= payload_end,
                    "truncated TUIC Packet payload: expected {} bytes, have {}",
                    size,
                    data.len().saturating_sub(payload_start)
                );
                data.advance(payload_start);
                data.truncate(usize::from(size));
                Ok((
                    Self::Packet {
                        assoc_id,
                        pkt_id,
                        frag_total,
                        frag_id,
                        size,
                        addr,
                        payload: data,
                    },
                    payload_end,
                ))
            }
            _ => Self::decode_slice(&data),
        }
    }

    /// Reads a command from an `AsyncRead` stream.
    pub async fn read_from(reader: &mut (impl AsyncRead + Unpin)) -> Result<Self> {
        let mut head = [0u8; 2];
        reader.read_exact(&mut head).await?;
        ensure!(
            head[0] == VERSION,
            "unsupported TUIC version: 0x{:02x}",
            head[0]
        );
        match head[1] {
            CMD_AUTHENTICATE => {
                let mut uuid_bytes = [0u8; 16];
                reader.read_exact(&mut uuid_bytes).await?;
                let mut token = [0u8; AUTH_TOKEN_LEN];
                reader.read_exact(&mut token).await?;
                Ok(Self::Authenticate {
                    uuid: Uuid::from_bytes(uuid_bytes),
                    token,
                })
            }
            CMD_CONNECT => {
                let addr = Address::read_from(reader).await?;
                Ok(Self::Connect { addr })
            }
            CMD_PACKET => {
                let mut meta = [0u8; 8];
                reader.read_exact(&mut meta).await?;
                let assoc_id = u16::from_be_bytes([meta[0], meta[1]]);
                let pkt_id = u16::from_be_bytes([meta[2], meta[3]]);
                let frag_total = meta[4];
                let frag_id = meta[5];
                let size = u16::from_be_bytes([meta[6], meta[7]]);
                let addr = Address::read_from(reader).await?;
                let mut payload = vec![0u8; usize::from(size)];
                reader.read_exact(&mut payload).await?;
                Ok(Self::Packet {
                    assoc_id,
                    pkt_id,
                    frag_total,
                    frag_id,
                    size,
                    addr,
                    payload: Bytes::from(payload),
                })
            }
            CMD_DISSOCIATE => {
                let assoc_id = reader.read_u16().await?;
                Ok(Self::Dissociate { assoc_id })
            }
            CMD_HEARTBEAT => Ok(Self::Heartbeat),
            other => bail!("unknown TUIC command: 0x{other:02x}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Auth Token Helpers
// ---------------------------------------------------------------------------

/// Exports the 32-byte TUIC v5 authentication token from a QUIC connection's
/// TLS 1.3 keying material using `label = uuid.as_bytes()` and `context = password.as_bytes()`.
pub fn export_auth_token(
    connection: &quinn::Connection,
    uuid: Uuid,
    password: &str,
) -> Result<[u8; AUTH_TOKEN_LEN]> {
    let mut token = [0u8; AUTH_TOKEN_LEN];
    connection
        .export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .map_err(|_| anyhow::anyhow!("failed to export TUIC TLS keying material"))?;
    Ok(token)
}

/// Constant-time verification of a 32-byte TUIC v5 authentication token.
pub fn verify_auth_token(expected: &[u8; AUTH_TOKEN_LEN], received: &[u8; AUTH_TOKEN_LEN]) -> bool {
    bool::from(expected.ct_eq(received))
}

/// Deterministic HKDF-SHA256 token derivation helper for unit testing and offline
/// verification against a shared exporter secret.
pub fn derive_token_from_secret(
    exporter_secret: &[u8],
    uuid: Uuid,
    password: &str,
) -> [u8; AUTH_TOKEN_LEN] {
    let salt = aws_lc_rs::hkdf::Salt::new(aws_lc_rs::hkdf::HKDF_SHA256, uuid.as_bytes());
    let prk = salt.extract(exporter_secret);
    let info = [password.as_bytes()];
    let okm = prk
        .expand(&info, aws_lc_rs::hkdf::HKDF_SHA256)
        .expect("HKDF-SHA256 expand");
    let mut out = [0u8; AUTH_TOKEN_LEN];
    okm.fill(&mut out).expect("HKDF-SHA256 fill");
    out
}

// ---------------------------------------------------------------------------
// UDP Fragmentation & Reassembly
// ---------------------------------------------------------------------------

fn target_tuic_addr_len(target: &Target) -> usize {
    match &target.host {
        Host::Ip(IpAddr::V4(_)) => 1 + 4 + 2,
        Host::Ip(IpAddr::V6(_)) => 1 + 16 + 2,
        Host::Name(name) => 1 + 1 + name.len() + 2,
    }
}

fn encode_target_as_tuic_addr(target: &Target, buf: &mut impl BufMut) -> Result<()> {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            buf.put_u8(ADDR_TYPE_IPV4);
            buf.put_slice(&ip.octets());
            buf.put_u16(target.port);
        }
        Host::Ip(IpAddr::V6(ip)) => {
            buf.put_u8(ADDR_TYPE_IPV6);
            buf.put_slice(&ip.octets());
            buf.put_u16(target.port);
        }
        Host::Name(domain) => {
            ensure!(
                !domain.is_empty() && domain.len() <= usize::from(u8::MAX),
                "TUIC domain length out of range: {}",
                domain.len()
            );
            buf.put_u8(ADDR_TYPE_DOMAIN);
            buf.put_u8(domain.len() as u8);
            buf.put_slice(domain.as_bytes());
            buf.put_u16(target.port);
        }
    }
    Ok(())
}

/// Fast path for unfragmented UDP packets: encodes directly into the shared
/// thread-local TX slab without cloning `Target`/`Address` or allocating `Vec<Command>`.
fn encode_single_packet_for_target(
    assoc_id: u16,
    pkt_id: u16,
    target: &Target,
    payload: &[u8],
    max_packet_size: usize,
) -> Result<Option<Bytes>> {
    let header_len = PACKET_FIXED_HEADER_LEN + target_tuic_addr_len(target);
    let total_len = header_len + payload.len();
    if total_len > max_packet_size {
        return Ok(None);
    }
    let size = u16::try_from(payload.len()).context("UDP payload exceeds u16::MAX")?;
    quic::with_tx_slab(total_len, |buf| {
        buf.put_u8(VERSION);
        buf.put_u8(CMD_PACKET);
        buf.put_u16(assoc_id);
        buf.put_u16(pkt_id);
        buf.put_u8(1);
        buf.put_u8(0);
        buf.put_u16(size);
        encode_target_as_tuic_addr(target, buf)?;
        buf.put_slice(payload);
        Ok(Some(buf.split().freeze()))
    })
}

struct FragmentPlan {
    first_cap: usize,
    next_cap: usize,
    frag_total: u8,
}

fn plan_fragmentation(
    first_header_len: usize,
    payload_len: usize,
    max_packet_size: usize,
) -> Result<FragmentPlan> {
    let first_cap = max_packet_size
        .checked_sub(first_header_len)
        .filter(|&c| c > 0)
        .context("max_packet_size too small for TUIC packet header and address")?;
    let next_header_len = PACKET_FIXED_HEADER_LEN + Address::None.encoded_len();
    let next_cap = max_packet_size
        .checked_sub(next_header_len)
        .filter(|&c| c > 0)
        .context("max_packet_size too small for continuation fragment")?;

    let remaining = payload_len.saturating_sub(first_cap);
    let extra_frags = remaining.div_ceil(next_cap);
    let total_frags = 1usize
        .checked_add(extra_frags)
        .context("TUIC UDP fragment count overflow")?;
    ensure!(
        total_frags <= usize::from(u8::MAX),
        "TUIC UDP packet requires {} fragments (max {})",
        total_frags,
        u8::MAX
    );
    Ok(FragmentPlan {
        first_cap,
        next_cap,
        frag_total: total_frags as u8,
    })
}

fn encode_fragment_for_target(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: Option<&Target>,
    chunk: &[u8],
) -> Result<Bytes> {
    let size = u16::try_from(chunk.len()).context("fragment exceeds u16::MAX")?;
    let addr_len = match target {
        Some(t) => target_tuic_addr_len(t),
        None => 1,
    };
    let total_len = PACKET_FIXED_HEADER_LEN + addr_len + chunk.len();
    quic::with_tx_slab(total_len, |buf| {
        buf.put_u8(VERSION);
        buf.put_u8(CMD_PACKET);
        buf.put_u16(assoc_id);
        buf.put_u16(pkt_id);
        buf.put_u8(frag_total);
        buf.put_u8(frag_id);
        buf.put_u16(size);
        match target {
            Some(t) => encode_target_as_tuic_addr(t, buf)?,
            None => buf.put_u8(ADDR_TYPE_NONE),
        }
        buf.put_slice(chunk);
        Ok(buf.split().freeze())
    })
}

/// Streams encoded TUIC v5 UDP packet fragment(s) directly from the shared TX slab
/// into `emit` without allocating intermediate `Vec<Bytes>` / `Vec<Command>` or
/// cloning `Address` per fragment.
fn encode_fragmented_packets_for_target<E>(
    assoc_id: u16,
    pkt_id: u16,
    target: &Target,
    payload: &[u8],
    max_packet_size: usize,
    mut emit: impl FnMut(Bytes) -> std::result::Result<(), E>,
) -> Result<std::result::Result<(), E>> {
    let first_header_len = PACKET_FIXED_HEADER_LEN + target_tuic_addr_len(target);
    if first_header_len + payload.len() <= max_packet_size {
        let encoded = encode_fragment_for_target(assoc_id, pkt_id, 1, 0, Some(target), payload)?;
        return Ok(emit(encoded));
    }
    let plan = plan_fragmentation(first_header_len, payload.len(), max_packet_size)?;
    let first_end = payload.len().min(plan.first_cap);
    let encoded = encode_fragment_for_target(
        assoc_id,
        pkt_id,
        plan.frag_total,
        0,
        Some(target),
        &payload[..first_end],
    )?;
    if let Err(err) = emit(encoded) {
        return Ok(Err(err));
    }
    let mut offset = first_end;
    let mut frag_id = 1u8;
    while offset < payload.len() {
        let end = payload.len().min(offset + plan.next_cap);
        let encoded = encode_fragment_for_target(
            assoc_id,
            pkt_id,
            plan.frag_total,
            frag_id,
            None,
            &payload[offset..end],
        )?;
        if let Err(err) = emit(encoded) {
            return Ok(Err(err));
        }
        offset = end;
        frag_id += 1;
    }
    Ok(Ok(()))
}

/// Decodes a complete TUIC command from an owned `Bytes` chunk without cloning;
/// returns the original unmodified `Bytes` on incomplete/invalid input.
fn try_decode_uni_bytes(mut data: Bytes) -> std::result::Result<Command, Bytes> {
    if data.len() < 2 || data[0] != VERSION {
        return Err(data);
    }
    match data[1] {
        CMD_PACKET => {
            if data.len() < PACKET_FIXED_HEADER_LEN {
                return Err(data);
            }
            let assoc_id = u16::from_be_bytes([data[2], data[3]]);
            let pkt_id = u16::from_be_bytes([data[4], data[5]]);
            let frag_total = data[6];
            let frag_id = data[7];
            let size = u16::from_be_bytes([data[8], data[9]]);
            let Ok((addr, addr_len)) = Address::decode_slice(&data[10..]) else {
                return Err(data);
            };
            let payload_start = 10 + addr_len;
            let payload_end = payload_start + usize::from(size);
            if data.len() < payload_end {
                return Err(data);
            }
            data.advance(payload_start);
            data.truncate(usize::from(size));
            Ok(Command::Packet {
                assoc_id,
                pkt_id,
                frag_total,
                frag_id,
                size,
                addr,
                payload: data,
            })
        }
        _ => match Command::decode_slice(&data) {
            Ok((cmd, _)) => Ok(cmd),
            Err(_) => Err(data),
        },
    }
}

/// Result of a non-blocking single-poll probe on a QUIC unidirectional stream.
enum UniProbe<T> {
    Ready(T),
    NeedMore(Option<Bytes>),
    Closed,
}

/// Attempts a non-blocking single-poll read of a complete TUIC command from `recv`.
fn try_read_uni_command(recv: &mut quinn::RecvStream) -> UniProbe<Command> {
    match std::pin::pin!(recv.read_chunk(MAX_UNI_FRAME_BYTES, true)).now_or_never() {
        Some(Ok(Some(chunk))) => match try_decode_uni_bytes(chunk.bytes) {
            Ok(cmd) => UniProbe::Ready(cmd),
            Err(bytes) => UniProbe::NeedMore(Some(bytes)),
        },
        Some(Ok(None)) | Some(Err(_)) => UniProbe::Closed,
        None => UniProbe::NeedMore(None),
    }
}

/// Reads a command from a QUIC unidirectional stream, continuing from a
/// partial `prefix` chunk if one was already pulled during the non-blocking probe.
async fn read_uni_command(recv: &mut quinn::RecvStream, prefix: Option<Bytes>) -> Result<Command> {
    let first = match prefix {
        Some(bytes) => bytes,
        None => {
            let Some(chunk) = recv.read_chunk(MAX_UNI_FRAME_BYTES, true).await? else {
                bail!("unexpected EOF on TUIC unidirectional stream");
            };
            match try_decode_uni_bytes(chunk.bytes) {
                Ok(cmd) => return Ok(cmd),
                Err(bytes) => bytes,
            }
        }
    };
    let mut chained = AsyncReadExt::chain(
        std::io::Cursor::new(first),
        BufReader::with_capacity(2048, recv),
    );
    Command::read_from(&mut chained).await
}

/// Splits a UDP payload into one or more TUIC v5 `Command::Packet` fragments
/// such that each encoded packet fits within `max_packet_size`.
pub fn fragment_packet(
    assoc_id: u16,
    pkt_id: u16,
    addr: Address,
    payload: Bytes,
    max_packet_size: usize,
) -> Result<Vec<Command>> {
    let first_header_len = PACKET_FIXED_HEADER_LEN + addr.encoded_len();
    if first_header_len + payload.len() <= max_packet_size {
        let size = u16::try_from(payload.len()).context("UDP payload exceeds u16::MAX")?;
        return Ok(vec![Command::Packet {
            assoc_id,
            pkt_id,
            frag_total: 1,
            frag_id: 0,
            size,
            addr,
            payload,
        }]);
    }

    let first_cap = max_packet_size
        .checked_sub(first_header_len)
        .filter(|&c| c > 0)
        .context("max_packet_size too small for TUIC packet header and address")?;
    let next_header_len = PACKET_FIXED_HEADER_LEN + Address::None.encoded_len();
    let next_cap = max_packet_size
        .checked_sub(next_header_len)
        .filter(|&c| c > 0)
        .context("max_packet_size too small for continuation fragment")?;

    let mut chunks = Vec::new();
    let first_end = payload.len().min(first_cap);
    chunks.push(payload.slice(0..first_end));
    let mut offset = first_end;
    while offset < payload.len() {
        let end = payload.len().min(offset + next_cap);
        chunks.push(payload.slice(offset..end));
        offset = end;
    }

    ensure!(
        chunks.len() <= usize::from(u8::MAX),
        "TUIC UDP packet requires {} fragments (max {})",
        chunks.len(),
        u8::MAX
    );

    let frag_total = chunks.len() as u8;
    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let size = u16::try_from(chunk.len()).context("fragment exceeds u16::MAX")?;
        out.push(Command::Packet {
            assoc_id,
            pkt_id,
            frag_total,
            frag_id: idx as u8,
            size,
            addr: if idx == 0 {
                addr.clone()
            } else {
                Address::None
            },
            payload: chunk,
        });
    }
    Ok(out)
}

/// Shared by every connection of one TUIC inbound (or a single outbound
/// connection), bounding both total bytes and active partial packets lock-free.
#[derive(Default)]
struct DefragBudget {
    bytes: AtomicUsize,
    partials: AtomicUsize,
    dropped: AtomicU64,
}

impl DefragBudget {
    #[inline]
    fn note_drop(&self) {
        self.dropped.fetch_add(1, Relaxed);
    }

    #[inline]
    fn take_dropped(&self) -> u64 {
        self.dropped.swap(0, Relaxed)
    }

    fn try_start(&self) -> bool {
        let mut cur = self.partials.load(Relaxed);
        loop {
            if cur >= MAX_DEFRAG_PARTIALS {
                return false;
            }
            match self
                .partials
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Relaxed)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn try_grow(&self, add: usize) -> bool {
        if add == 0 {
            return true;
        }
        let mut cur = self.bytes.load(Relaxed);
        loop {
            let Some(next) = cur.checked_add(add) else {
                return false;
            };
            if next > MAX_DEFRAG_TOTAL_BYTES {
                return false;
            }
            match self
                .bytes
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Relaxed)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn shrink(&self, sub: usize) {
        if sub == 0 {
            return;
        }
        let mut cur = self.bytes.load(Relaxed);
        loop {
            let next = cur.saturating_sub(sub);
            match self
                .bytes
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Relaxed)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, bytes: usize, partials: usize) {
        if bytes != 0 {
            self.shrink(bytes);
        }
        if partials != 0 {
            let mut cur = self.partials.load(Relaxed);
            loop {
                let next = cur.saturating_sub(partials);
                match self
                    .partials
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Relaxed)
                {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }
}

const INLINE_FRAG_CAP: usize = 4;

enum FragParts {
    Inline([Option<Bytes>; INLINE_FRAG_CAP], u8),
    Heap(Vec<Option<Bytes>>),
}

impl FragParts {
    #[inline]
    fn new(total: u8) -> Self {
        if usize::from(total) <= INLINE_FRAG_CAP {
            Self::Inline([None, None, None, None], total)
        } else {
            Self::Heap(vec![None; usize::from(total)])
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Inline(_, total) => usize::from(*total),
            Self::Heap(vec) => vec.len(),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[Option<Bytes>] {
        match self {
            Self::Inline(arr, total) => &arr[..usize::from(*total)],
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Option<Bytes>] {
        match self {
            Self::Inline(arr, total) => &mut arr[..usize::from(*total)],
            Self::Heap(vec) => vec.as_mut_slice(),
        }
    }
}

struct PartialPacket {
    addr: Option<Address>,
    parts: FragParts,
    received: usize,
    total_bytes: usize,
    created: Instant,
}

/// Reassembles fragmented TUIC v5 UDP packets keyed by `(assoc_id, pkt_id)`.
pub struct UdpDefragmenter {
    partials: quic::FastIntMap<(u16, u16), PartialPacket>,
    budget: Arc<DefragBudget>,
}

impl Default for UdpDefragmenter {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpDefragmenter {
    pub fn new() -> Self {
        Self::with_budget(Arc::new(DefragBudget::default()))
    }

    fn with_budget(budget: Arc<DefragBudget>) -> Self {
        Self {
            partials: quic::FastIntMap::default(),
            budget,
        }
    }

    fn sweep_at(&mut self, now: Instant) {
        let mut freed_bytes = 0usize;
        let mut freed_partials = 0usize;
        self.partials.retain(|_, p| {
            if now.saturating_duration_since(p.created) < DEFRAG_TTL {
                true
            } else {
                freed_bytes += p.total_bytes;
                freed_partials += 1;
                false
            }
        });
        self.budget.release(freed_bytes, freed_partials);
    }

    /// Evicts expired partial packets older than `DEFRAG_TTL`.
    pub fn sweep(&mut self) {
        self.sweep_at(Instant::now());
    }

    fn finish_completed(completed: PartialPacket) -> Result<Option<(Address, Bytes)>> {
        let final_addr = completed
            .addr
            .context("reassembled TUIC UDP packet missing address on fragment 0")?;
        let mut merged = BytesMut::with_capacity(completed.total_bytes);
        for part in completed.parts.as_slice() {
            if let Some(chunk) = part {
                merged.put_slice(chunk);
            }
        }
        Ok(Some((final_addr, merged.freeze())))
    }

    /// Feeds one TUIC `Packet` fragment into the defragmenter.
    /// Returns `Ok(Some((addr, payload)))` when the complete packet is ready.
    pub fn push(
        &mut self,
        assoc_id: u16,
        pkt_id: u16,
        frag_total: u8,
        frag_id: u8,
        addr: Address,
        payload: Bytes,
    ) -> Result<Option<(Address, Bytes)>> {
        ensure!(frag_total > 0, "TUIC packet frag_total must be > 0");
        ensure!(
            frag_id < frag_total,
            "TUIC packet frag_id ({frag_id}) >= frag_total ({frag_total})"
        );

        if frag_total == 1 {
            return Ok(Some((addr, payload)));
        }

        let key = (assoc_id, pkt_id);
        let now = Instant::now();
        let frag_idx = usize::from(frag_id);
        let total_usize = usize::from(frag_total);
        let current_len = self.partials.len();

        enum PushAction {
            Done(Option<(Address, Bytes)>),
            NeedNew(Address, Bytes),
            NeedGrow(Bytes),
        }

        let action = match self.partials.entry(key) {
            Entry::Occupied(mut occ) => {
                if now.saturating_duration_since(occ.get().created) >= DEFRAG_TTL {
                    let expired = occ.remove();
                    self.budget.release(expired.total_bytes, 1);
                    PushAction::NeedNew(addr, payload)
                } else {
                    if occ.get().parts.len() != total_usize {
                        let bad = occ.remove();
                        self.budget.release(bad.total_bytes, 1);
                        self.budget.note_drop();
                        bail!("mismatched frag_total for TUIC packet {pkt_id}");
                    }
                    let entry = occ.get_mut();
                    if frag_id == 0 && addr != Address::None {
                        entry.addr = Some(addr);
                    }
                    if entry.parts.as_slice()[frag_idx].is_none() {
                        let add_bytes = payload.len();
                        let new_total = entry.total_bytes.saturating_add(add_bytes);
                        if new_total > MAX_DEFRAG_BYTES {
                            let bad = occ.remove();
                            self.budget.release(bad.total_bytes, 1);
                            self.budget.note_drop();
                            bail!("reassembled TUIC UDP packet exceeds {MAX_DEFRAG_BYTES} bytes");
                        }
                        if self.budget.try_grow(add_bytes) {
                            entry.total_bytes = new_total;
                            entry.received += 1;
                            entry.parts.as_mut_slice()[frag_idx] = Some(payload);
                            if occ.get().received == total_usize {
                                let completed = occ.remove();
                                self.budget.release(completed.total_bytes, 1);
                                PushAction::Done(Self::finish_completed(completed)?)
                            } else {
                                PushAction::Done(None)
                            }
                        } else {
                            PushAction::NeedGrow(payload)
                        }
                    } else {
                        PushAction::Done(None)
                    }
                }
            }
            Entry::Vacant(vac) => {
                let add_bytes = payload.len();
                if add_bytes > MAX_DEFRAG_BYTES {
                    self.budget.note_drop();
                    bail!("reassembled TUIC UDP packet exceeds {MAX_DEFRAG_BYTES} bytes");
                }
                if current_len < MAX_DEFRAG_PARTIALS && self.budget.try_start() {
                    if self.budget.try_grow(add_bytes) {
                        let mut parts = FragParts::new(frag_total);
                        parts.as_mut_slice()[frag_idx] = Some(payload);
                        vac.insert(PartialPacket {
                            addr: (frag_id == 0 && addr != Address::None).then_some(addr),
                            parts,
                            received: 1,
                            total_bytes: add_bytes,
                            created: now,
                        });
                        PushAction::Done(None)
                    } else {
                        self.budget.release(0, 1);
                        PushAction::NeedNew(addr, payload)
                    }
                } else {
                    PushAction::NeedNew(addr, payload)
                }
            }
        };

        match action {
            PushAction::Done(result) => Ok(result),
            PushAction::NeedGrow(payload) => {
                let add_bytes = payload.len();
                self.sweep_at(now);
                if !self.budget.try_grow(add_bytes) {
                    self.budget.note_drop();
                    bail!("TUIC UDP defragmentation byte budget exhausted");
                }
                match self.partials.entry(key) {
                    Entry::Occupied(mut occ) => {
                        let entry = occ.get_mut();
                        let new_total = entry.total_bytes.saturating_add(add_bytes);
                        if new_total > MAX_DEFRAG_BYTES {
                            self.budget.shrink(add_bytes);
                            let bad = occ.remove();
                            self.budget.release(bad.total_bytes, 1);
                            self.budget.note_drop();
                            bail!("reassembled TUIC UDP packet exceeds {MAX_DEFRAG_BYTES} bytes");
                        }
                        entry.total_bytes = new_total;
                        entry.received += 1;
                        entry.parts.as_mut_slice()[frag_idx] = Some(payload);
                        if occ.get().received == total_usize {
                            let completed = occ.remove();
                            self.budget.release(completed.total_bytes, 1);
                            return Self::finish_completed(completed);
                        }
                    }
                    Entry::Vacant(_) => {
                        self.budget.shrink(add_bytes);
                    }
                }
                Ok(None)
            }
            PushAction::NeedNew(addr, payload) => {
                if self.partials.len() >= MAX_DEFRAG_PARTIALS {
                    self.sweep_at(now);
                    if self.partials.len() >= MAX_DEFRAG_PARTIALS {
                        self.budget.note_drop();
                        bail!("TUIC UDP defragmentation table full");
                    }
                }
                if !self.budget.try_start() {
                    self.sweep_at(now);
                    if !self.budget.try_start() {
                        self.budget.note_drop();
                        bail!("TUIC UDP defragmentation budget exhausted");
                    }
                }
                let add_bytes = payload.len();
                if add_bytes > MAX_DEFRAG_BYTES {
                    self.budget.release(0, 1);
                    self.budget.note_drop();
                    bail!("reassembled TUIC UDP packet exceeds {MAX_DEFRAG_BYTES} bytes");
                }
                if !self.budget.try_grow(add_bytes) {
                    self.sweep_at(now);
                    if !self.budget.try_grow(add_bytes) {
                        self.budget.release(0, 1);
                        self.budget.note_drop();
                        bail!("TUIC UDP defragmentation byte budget exhausted");
                    }
                }
                let mut parts = FragParts::new(frag_total);
                parts.as_mut_slice()[frag_idx] = Some(payload);
                self.partials.insert(
                    key,
                    PartialPacket {
                        addr: (frag_id == 0 && addr != Address::None).then_some(addr),
                        parts,
                        received: 1,
                        total_bytes: add_bytes,
                        created: now,
                    },
                );
                Ok(None)
            }
        }
    }

    /// Removes all pending fragments for a dissociated UDP association.
    pub fn remove_assoc(&mut self, assoc_id: u16) {
        let mut freed_bytes = 0usize;
        let mut freed_partials = 0usize;
        self.partials.retain(|&(a, _), p| {
            if a != assoc_id {
                true
            } else {
                freed_bytes += p.total_bytes;
                freed_partials += 1;
                false
            }
        });
        self.budget.release(freed_bytes, freed_partials);
    }
}

impl Drop for UdpDefragmenter {
    fn drop(&mut self) {
        let freed_bytes: usize = self.partials.values().map(|p| p.total_bytes).sum();
        let freed_partials = self.partials.len();
        self.partials.clear();
        self.budget.release(freed_bytes, freed_partials);
    }
}

// ---------------------------------------------------------------------------
// QUIC Transport & TLS Helpers
// ---------------------------------------------------------------------------

fn build_transport_config(
    congestion: CongestionControl,
    max_idle_secs: u64,
) -> Result<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(quinn::VarInt::from_u32(STREAM_WINDOW))
        .receive_window(quinn::VarInt::from_u32(CONNECTION_WINDOW))
        .send_window(u64::from(CONNECTION_WINDOW))
        .max_idle_timeout(Some(Duration::from_secs(max_idle_secs.max(4)).try_into()?))
        .max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(1024u32.into())
        .datagram_receive_buffer_size(Some(2 << 20))
        .datagram_send_buffer_size(2 << 20);

    match congestion {
        CongestionControl::Cubic => {
            transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
        CongestionControl::NewReno => {
            transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
        }
        CongestionControl::Bbr => {
            transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
    }
    Ok(transport)
}

fn build_server_config(
    certificates: Arc<Certificates>,
    alpn: &[String],
    congestion: CongestionControl,
    max_idle_secs: u64,
    zero_rtt: bool,
) -> Result<quinn::ServerConfig> {
    let provider = quic::provider();
    let mut crypto = tls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(certificates);
    crypto.alpn_protocols = if alpn.is_empty() {
        vec![DEFAULT_ALPN.as_bytes().to_vec()]
    } else {
        alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    crypto.max_early_data_size = if zero_rtt { u32::MAX } else { 0 };

    let transport = build_transport_config(congestion, max_idle_secs)?;
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

#[derive(Debug)]
struct InsecureVerifier {
    algorithms: tls::crypto::WebPkiSupportedAlgorithms,
}

impl tls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &tls::pki_types::CertificateDer<'_>,
        _intermediates: &[tls::pki_types::CertificateDer<'_>],
        _server_name: &tls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tls::pki_types::UnixTime,
    ) -> std::result::Result<tls::client::danger::ServerCertVerified, tls::Error> {
        Ok(tls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &tls::pki_types::CertificateDer<'_>,
        dss: &tls::DigitallySignedStruct,
    ) -> std::result::Result<tls::client::danger::HandshakeSignatureValid, tls::Error> {
        tls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &tls::pki_types::CertificateDer<'_>,
        dss: &tls::DigitallySignedStruct,
    ) -> std::result::Result<tls::client::danger::HandshakeSignatureValid, tls::Error> {
        tls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<tls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn build_client_config(config: &TuicOutboundConfig) -> Result<quinn::ClientConfig> {
    let alpn_list: Vec<Vec<u8>> = if config.alpn.is_empty() {
        vec![DEFAULT_ALPN.as_bytes().to_vec()]
    } else {
        config.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };

    let quic_crypto: Arc<QuicClientConfig> = if config.allow_insecure {
        let provider = quic::provider();
        let algorithms = provider.signature_verification_algorithms;
        let mut tls_cfg = tls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&tls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier { algorithms }))
            .with_no_client_auth();
        tls_cfg.alpn_protocols = alpn_list;
        tls_cfg.enable_early_data = config.zero_rtt_handshake;
        Arc::new(QuicClientConfig::try_from(tls_cfg)?)
    } else {
        quic::client_crypto_with_options(
            config.pinned_sha256.clone(),
            || Ok(Vec::new()),
            &alpn_list,
            config.zero_rtt_handshake,
        )?
    };

    let transport = build_transport_config(config.congestion_control, config.max_idle_time_secs)?;
    let mut client_cfg = quinn::ClientConfig::new(quic_crypto);
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

// ---------------------------------------------------------------------------
// TUIC v5 Inbound Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RegisteredUser {
    uuid: Uuid,
    password: String,
    user: User,
}

/// TUIC v5 inbound server.
pub struct TuicInbound {
    pub tag: String,
    pub addresses: Vec<SocketAddr>,
    pub socket_options: crate::config::SocketOptions,
    pub sniffing: Sniffing,
    users: Arc<RwLock<HashMap<Uuid, RegisteredUser>>>,
    certificates: Arc<Certificates>,
    alpn: Vec<String>,
    congestion_control: CongestionControl,
    udp_relay_mode: UdpRelayMode,
    zero_rtt_handshake: bool,
    auth_timeout: Duration,
    max_idle_time_secs: u64,
    udp_idle: Duration,
    max_external_packet_size: usize,
    udp_mask: UdpMask,
    /// Shared defragmentation budget across all connections of this inbound.
    defrag: Arc<DefragBudget>,
}

impl TuicInbound {
    /// Creates a new `TuicInbound` from a parsed `TuicInboundConfig`.
    pub fn new(config: TuicInboundConfig) -> Result<Self> {
        ensure!(
            !config.addresses.is_empty(),
            "TUIC inbound without listen addresses"
        );
        ensure!(!config.users.is_empty(), "TUIC inbound without users");
        let certificates = Certificates::new(config.certificates, config.reject_unknown_sni)?;
        let mut users = HashMap::with_capacity(config.users.len());
        for u in config.users {
            let user = User::new(u.email, "")?;
            ensure!(
                users
                    .insert(
                        u.uuid,
                        RegisteredUser {
                            uuid: u.uuid,
                            password: u.password,
                            user,
                        },
                    )
                    .is_none(),
                "duplicate TUIC user UUID: {}",
                u.uuid
            );
        }
        Ok(Self {
            tag: config.tag,
            addresses: config.addresses,
            socket_options: config.sockopt,
            sniffing: config.sniffing,
            users: Arc::new(RwLock::new(users)),
            certificates: Arc::new(certificates),
            alpn: config.alpn,
            congestion_control: config.congestion_control,
            udp_relay_mode: config.udp_relay_mode,
            zero_rtt_handshake: config.zero_rtt_handshake,
            auth_timeout: Duration::from_secs(config.auth_timeout_secs.max(1)),
            max_idle_time_secs: config.max_idle_time_secs.max(4),
            udp_idle: Duration::from_secs(config.udp_idle_secs.max(2)),
            max_external_packet_size: config.max_external_packet_size.max(512),
            udp_mask: UdpMask::default(),
            defrag: Arc::new(DefragBudget::default()),
        })
    }

    /// Parses a JSON inbound configuration into `TuicInbound`.
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let config: TuicInboundConfig =
            serde_json::from_value(value).context("invalid TUIC inbound configuration")?;
        Self::new(config)
    }

    /// Binds a QUIC endpoint on `address`.
    pub fn bind_endpoint(&self, address: SocketAddr) -> Result<quinn::Endpoint> {
        let server_cfg = build_server_config(
            self.certificates.clone(),
            &self.alpn,
            self.congestion_control,
            self.max_idle_time_secs,
            self.zero_rtt_handshake,
        )?;
        quic::listen_with(
            address,
            server_cfg,
            &self.udp_mask,
            self.socket_options.mark as u32,
            &self.socket_options.interface,
            self.socket_options.v6only,
        )
    }

    /// Starts accepting connections on the bound endpoints.
    pub fn start_bound(
        self: &Arc<Self>,
        endpoints: &[quinn::Endpoint],
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<Result<()>>> {
        let mut handles = Vec::new();
        for endpoint in endpoints {
            let endpoint = endpoint.clone();
            let inbound = self.clone();
            let backend = backend.clone();
            let traffic = traffic.clone();
            let shutdown = shutdown.clone();
            handles.push(tokio::spawn(async move {
                crate::log::info(
                    "proxy/tuic/inbound",
                    &format!(
                        "listening UDP on {} [{}]",
                        endpoint.local_addr()?,
                        crate::state::display_tag(&inbound.tag)
                    ),
                );
                let slots = Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_CONNECTIONS));
                let counters = traffic.metrics.inbound_counters(&inbound.tag, "tuic");
                let mut shutdown = crate::inbound_pipeline::ShutdownToken::new(shutdown);
                loop {
                    let incoming = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        next = endpoint.accept() => {
                            let Some(incoming) = next else {
                                break;
                            };
                            incoming
                        }
                    };
                    let peer = canonical_address(incoming.remote_address());
                    if crate::tblocker::registry().is_ip_banned(peer.ip()) {
                        incoming.refuse();
                        continue;
                    }
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let active = traffic.metrics.track_connection(&counters);
                    let (inbound, backend, traffic) =
                        (inbound.clone(), backend.clone(), traffic.clone());
                    let listener = canonical_address(endpoint.local_addr()?);
                    tokio::spawn(async move {
                        let _slot = slot;
                        let _active = active;
                        let tag = inbound.tag.clone();
                        if let Err(error) =
                            handle_inbound_connection(incoming, listener, inbound, backend, traffic)
                                .await
                        {
                            crate::inbound_pipeline::log_inbound_error(
                                &tag,
                                "tuic",
                                Some(peer),
                                "session",
                                &error,
                            );
                        }
                    });
                }
                bail!("TUIC endpoint closed")
            }));
        }
        handles
    }

    fn authenticate_user(
        &self,
        connection: &quinn::Connection,
        uuid: Uuid,
        received_token: &[u8; AUTH_TOKEN_LEN],
    ) -> Option<RegisteredUser> {
        let user = self.users.read().ok()?.get(&uuid)?.clone();
        let expected = export_auth_token(connection, uuid, &user.password).ok()?;
        verify_auth_token(&expected, received_token).then_some(user)
    }
}

struct InboundSession {
    user: RegisteredUser,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: Arc<TuicInbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
}

impl InboundSession {
    fn flow(&self) -> Flow<'_> {
        Flow {
            inbound: &self.inbound.tag,
            email: &self.user.user.email,
            id: self.user.uuid,
            route: 0,
            peer: self.peer,
            listener: self.listener,
        }
    }
}

async fn handle_inbound_connection(
    incoming: quinn::Incoming,
    listener: SocketAddr,
    inbound: Arc<TuicInbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let connecting = incoming.accept()?;
    let (connection, zero_rtt_accepted) = if inbound.zero_rtt_handshake {
        match connecting.into_0rtt() {
            Ok((conn, accepted)) => (conn, Some(accepted)),
            Err(connecting) => (timeout(CONNECT_TIMEOUT, connecting).await??, None),
        }
    } else {
        (timeout(CONNECT_TIMEOUT, connecting).await??, None)
    };
    let peer = canonical_address(connection.remote_address());

    // Wait for Authenticate command on a unidirectional stream within auth_timeout.
    let user = timeout(inbound.auth_timeout, async {
        let mut recv = connection.accept_uni().await?;
        let cmd = Command::read_from(&mut recv).await?;
        if let Some(accepted) = zero_rtt_accepted {
            let _ = accepted.await;
        }
        match cmd {
            Command::Authenticate { uuid, token } => inbound
                .authenticate_user(&connection, uuid, &token)
                .context("TUIC authentication failed"),
            other => bail!("expected TUIC Authenticate command, got {other:?}"),
        }
    })
    .await
    .context("TUIC authentication timed out")??;

    let session = Arc::new(InboundSession {
        user,
        peer,
        listener,
        inbound,
        backend,
        traffic,
    });
    let _online = session.traffic.track_online_level(
        &session.user.user.email,
        session.peer.ip(),
        session.user.user.level,
    );

    let udp_sessions: Arc<Mutex<quic::FastIntMap<u16, UdpSessionHandle>>> =
        Arc::new(Mutex::new(quic::FastIntMap::default()));
    let defrag = Arc::new(Mutex::new(UdpDefragmenter::with_budget(
        session.inbound.defrag.clone(),
    )));
    let (closed_tx, closed_rx) = watch::channel(false);

    let bi_loop = {
        let connection = connection.clone();
        let session = session.clone();
        async move {
            let mut streams = JoinSet::new();
            loop {
                tokio::select! {
                    stream = connection.accept_bi() => {
                        let (send, recv) = stream?;
                        let session = session.clone();
                        streams.spawn(async move {
                            if let Err(error) = handle_inbound_tcp(send, recv, &session).await {
                                crate::log::emit(
                                    crate::log::session_level(&error),
                                    "proxy/tuic/inbound",
                                    &format!("TCP stream closed: {error:#}"),
                                );
                            }
                        });
                    }
                    Some(_) = streams.join_next() => {}
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let uni_loop = {
        let connection = connection.clone();
        let session = session.clone();
        let udp_sessions = udp_sessions.clone();
        let defrag = defrag.clone();
        let closed_rx = closed_rx.clone();
        async move {
            let mut uni_tasks = JoinSet::new();
            let mut last: Option<CachedUdpSession> = None;
            loop {
                while uni_tasks.len() >= MAX_INFLIGHT_UNI {
                    let _ = uni_tasks.join_next().await;
                }
                let mut recv = if uni_tasks.is_empty() {
                    connection.accept_uni().await?
                } else {
                    tokio::select! {
                        stream = connection.accept_uni() => stream?,
                        Some(_) = uni_tasks.join_next() => continue,
                    }
                };
                match try_read_uni_command(&mut recv) {
                    UniProbe::Ready(cmd) => {
                        let now = tokio::time::Instant::now();
                        handle_inbound_uni_command(
                            cmd,
                            &connection,
                            &session,
                            &udp_sessions,
                            &defrag,
                            &closed_rx,
                            Some(&mut last),
                            now,
                        );
                    }
                    UniProbe::Closed => {}
                    UniProbe::NeedMore(prefix) => {
                        let connection = connection.clone();
                        let session = session.clone();
                        let udp_sessions = udp_sessions.clone();
                        let defrag = defrag.clone();
                        let closed_rx = closed_rx.clone();
                        uni_tasks.spawn(async move {
                            let Ok(Ok(cmd)) = timeout(
                                Duration::from_secs(5),
                                read_uni_command(&mut recv, prefix),
                            )
                            .await
                            else {
                                return;
                            };
                            handle_inbound_uni_command(
                                cmd,
                                &connection,
                                &session,
                                &udp_sessions,
                                &defrag,
                                &closed_rx,
                                None,
                                tokio::time::Instant::now(),
                            );
                        });
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let dgram_loop = {
        let connection = connection.clone();
        let session = session.clone();
        let udp_sessions = udp_sessions.clone();
        let defrag = defrag.clone();
        let closed_rx = closed_rx.clone();
        async move {
            const DGRAM_BURST: usize = 32;
            let mut last: Option<CachedUdpSession> = None;
            let mut sweep = tokio::time::interval(DEFRAG_SWEEP_INTERVAL);
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            sweep.tick().await;
            loop {
                let first_raw = tokio::select! {
                    raw = connection.read_datagram() => raw?,
                    _ = sweep.tick() => {
                        defrag.lock().unwrap().sweep();
                        let dropped = session.inbound.defrag.take_dropped();
                        if dropped > 0 {
                            crate::log::warn(
                                "proxy/tuic/inbound",
                                &format!(
                                    "dropped {dropped} oversized or incomplete UDP fragment(s) [{}]",
                                    crate::state::display_tag(&session.inbound.tag)
                                ),
                            );
                        }
                        continue;
                    }
                };
                let now = tokio::time::Instant::now();
                let mut pending = Some(first_raw);
                let mut burst = 0usize;
                while let Some(raw) = pending.take() {
                    if let Ok((cmd, _)) = Command::decode_bytes(raw) {
                        match cmd {
                            Command::Packet {
                                assoc_id,
                                pkt_id,
                                frag_total,
                                frag_id,
                                addr,
                                payload,
                                ..
                            } => {
                                let ready = if frag_total == 1 && frag_id == 0 {
                                    Ok(Some((addr, payload)))
                                } else {
                                    defrag
                                        .lock()
                                        .unwrap()
                                        .push(assoc_id, pkt_id, frag_total, frag_id, addr, payload)
                                };
                                if let Ok(Some((dst, data))) = ready {
                                    let cached_tx = last
                                        .as_ref()
                                        .filter(|c| c.assoc_id == assoc_id)
                                        .and_then(|c| c.tx.upgrade());
                                    if let Some(tx) = cached_tx {
                                        let cached = last.as_ref().unwrap();
                                        if let Ok(target) = dst.to_target() {
                                            send_to_inbound_udp_session(
                                                &cached.direct,
                                                &tx,
                                                &cached.activity,
                                                now,
                                                target,
                                                data,
                                            );
                                        }
                                    } else {
                                        if last.as_ref().is_some_and(|c| c.assoc_id == assoc_id) {
                                            last = None;
                                        }
                                        if let Some(cached) = dispatch_inbound_udp(
                                            &connection,
                                            &session,
                                            &udp_sessions,
                                            &closed_rx,
                                            assoc_id,
                                            dst,
                                            data,
                                            now,
                                        ) {
                                            last = Some(cached);
                                        }
                                    }
                                }
                            }
                            Command::Heartbeat => {}
                            _ => {}
                        }
                    }
                    burst += 1;
                    if burst >= DGRAM_BURST {
                        break;
                    }
                    match std::pin::pin!(connection.read_datagram()).now_or_never() {
                        Some(Ok(next)) => pending = Some(next),
                        Some(Err(err)) => return Err(err.into()),
                        None => break,
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let result = tokio::select! {
        r = bi_loop => r,
        r = uni_loop => r,
        r = dgram_loop => r,
        _ = session.user.user.revoked() => Ok(()),
    };
    let _ = closed_tx.send(true);
    udp_sessions.lock().unwrap().clear();
    connection.close(0u32.into(), b"");
    match result {
        Err(error)
            if matches!(
                error.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::ApplicationClosed(_))
                    | Some(quinn::ConnectionError::TimedOut)
            ) =>
        {
            Ok(())
        }
        other => other,
    }
}

/// Wraps a `quinn::RecvStream` with any trailing payload bytes already pulled
/// during the fast single-chunk `Command::Connect` header parse.
struct PrefixedRecv {
    prefix: Bytes,
    recv: quinn::RecvStream,
}

impl AsyncRead for PrefixedRecv {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            if n > 0 {
                buf.put_slice(&self.prefix[..n]);
                self.prefix.advance(n);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

enum ConnectParse {
    Complete(Address, usize),
    NeedMore,
    Invalid(anyhow::Error),
}

fn parse_connect_prefix(data: &[u8]) -> ConnectParse {
    if data.len() < 2 {
        return ConnectParse::NeedMore;
    }
    if data[0] != VERSION {
        return ConnectParse::Invalid(anyhow::anyhow!(
            "unsupported TUIC version: 0x{:02x}",
            data[0]
        ));
    }
    if data[1] != CMD_CONNECT {
        return ConnectParse::Invalid(anyhow::anyhow!(
            "expected TUIC Connect command on bi-stream, got 0x{:02x}",
            data[1]
        ));
    }
    if data.len() < 3 {
        return ConnectParse::NeedMore;
    }
    match data[2] {
        ADDR_TYPE_NONE => ConnectParse::Complete(Address::None, 3),
        ADDR_TYPE_DOMAIN => {
            if data.len() < 4 {
                return ConnectParse::NeedMore;
            }
            let len = usize::from(data[3]);
            if len == 0 {
                return ConnectParse::Invalid(anyhow::anyhow!("empty TUIC domain"));
            }
            let end = 4 + len + 2;
            if data.len() < end {
                return ConnectParse::NeedMore;
            }
            match std::str::from_utf8(&data[4..4 + len]) {
                Ok(domain) => {
                    let port = u16::from_be_bytes([data[4 + len], data[4 + len + 1]]);
                    ConnectParse::Complete(Address::Domain(domain.to_owned(), port), end)
                }
                Err(err) => ConnectParse::Invalid(
                    anyhow::Error::new(err).context("invalid UTF-8 in TUIC domain"),
                ),
            }
        }
        ADDR_TYPE_IPV4 => {
            if data.len() < 9 {
                return ConnectParse::NeedMore;
            }
            let ip = Ipv4Addr::new(data[3], data[4], data[5], data[6]);
            let port = u16::from_be_bytes([data[7], data[8]]);
            ConnectParse::Complete(Address::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 9)
        }
        ADDR_TYPE_IPV6 => {
            if data.len() < 21 {
                return ConnectParse::NeedMore;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[3..19]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[19], data[20]]);
            ConnectParse::Complete(Address::Socket(SocketAddr::new(IpAddr::V6(ip), port)), 21)
        }
        other => ConnectParse::Invalid(anyhow::anyhow!(
            "unsupported TUIC address type: 0x{other:02x}"
        )),
    }
}

async fn handle_inbound_tcp(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    session: &InboundSession,
) -> Result<()> {
    let (target, prefix) = timeout(CONNECT_TIMEOUT, async {
        let Some(chunk) = recv.read_chunk(512, true).await? else {
            bail!("unexpected EOF reading TUIC Connect header");
        };
        let mut first = chunk.bytes;
        match parse_connect_prefix(&first) {
            ConnectParse::Complete(addr, consumed) => {
                let target = addr.to_target()?;
                first.advance(consumed);
                Ok((target, first))
            }
            ConnectParse::Invalid(err) => Err(err),
            ConnectParse::NeedMore => {
                let mut chained = AsyncReadExt::chain(std::io::Cursor::new(first), &mut recv);
                match Command::read_from(&mut chained).await? {
                    Command::Connect { addr } => Ok((addr.to_target()?, Bytes::new())),
                    other => bail!("expected TUIC Connect command on bi-stream, got {other:?}"),
                }
            }
        }
    })
    .await??;

    let mut recv = PrefixedRecv { prefix, recv };

    let sniffing = &session.inbound.sniffing;
    let origin = if sniffing.enabled {
        crate::open_sniffed_tcp_level(
            &mut recv,
            &session.backend,
            &target,
            sniffing,
            session.flow(),
            session.traffic.clone(),
            session.user.user.level,
        )
        .await?
    } else {
        crate::open_metered_tcp_level(
            &session.backend,
            &target,
            sniffing,
            session.flow(),
            session.traffic.clone(),
            &Detected::default(),
            session.user.user.level,
        )
        .await?
    };

    let idle = origin.meter().policy().conn_idle_timeout();
    let (mut origin_read, mut origin_write) = origin.into_split();
    let progress = crate::half_close::Progress::default();
    let up = async {
        let mut reader = progress.reader(&mut recv);
        crate::half_close::copy(&mut reader, &mut origin_write).await?;
        let _ = origin_write.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    let down = async {
        let mut reader = progress.reader(&mut origin_read);
        crate::half_close::copy(&mut reader, &mut send).await?;
        let _ = send.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    let relay = crate::half_close::join(up, down, progress.clone());
    crate::half_close::until_idle(relay, progress.clone(), idle).await?;
    Ok(())
}

#[derive(Clone)]
struct UdpSessionHandle {
    tx: mpsc::Sender<UdpPacket>,
    direct: Arc<udp::Direct>,
    activity: Arc<Activity>,
}

struct CachedUdpSession {
    assoc_id: u16,
    tx: mpsc::WeakSender<UdpPacket>,
    direct: Arc<udp::Direct>,
    activity: Arc<Activity>,
}

#[inline]
fn send_to_inbound_udp_session(
    direct: &udp::Direct,
    tx: &mpsc::Sender<UdpPacket>,
    activity: &Activity,
    now: tokio::time::Instant,
    target: Target,
    data: Bytes,
) {
    activity.touch_at(now);
    if direct.try_send(&target, &data) {
        return;
    }
    direct.queue();
    if tx.try_send(UdpPacket { target, data }).is_err() {
        direct.unqueue();
    }
}

/// Direct `udp::Replies` sink for a TUIC v5 UDP association: encodes and sends
/// replies straight onto the QUIC connection with no intermediate channel hop.
pub(crate) struct Replies {
    connection: quinn::Connection,
    assoc_id: u16,
    relay_mode: UdpRelayMode,
    max_size: usize,
    next_pkt_id: AtomicU16,
    activity: Arc<Activity>,
}

impl Replies {
    pub(crate) async fn send(&self, pkt: UdpPacket) -> Result<(), ()> {
        self.activity.touch();
        if self.connection.close_reason().is_some() {
            return Err(());
        }
        let pkt_id = self.next_pkt_id.fetch_add(1, Relaxed);
        let limit = match self.relay_mode {
            UdpRelayMode::Native => self
                .connection
                .max_datagram_size()
                .unwrap_or(self.max_size)
                .min(self.max_size),
            UdpRelayMode::Quic => self.max_size,
        };
        if let Ok(Some(encoded)) =
            encode_single_packet_for_target(self.assoc_id, pkt_id, &pkt.target, &pkt.data, limit)
        {
            match self.relay_mode {
                UdpRelayMode::Native => {
                    let _ = self.connection.send_datagram(encoded);
                }
                UdpRelayMode::Quic => {
                    if let Ok(mut uni) = self.connection.open_uni().await {
                        let _ = uni.write_all(&encoded).await;
                        let _ = uni.finish();
                    }
                }
            }
            return Ok(());
        }
        match self.relay_mode {
            UdpRelayMode::Native => {
                let _ = encode_fragmented_packets_for_target::<std::convert::Infallible>(
                    self.assoc_id,
                    pkt_id,
                    &pkt.target,
                    &pkt.data,
                    limit,
                    |encoded| {
                        let _ = self.connection.send_datagram(encoded);
                        Ok(())
                    },
                );
            }
            UdpRelayMode::Quic => {
                let first_header_len = PACKET_FIXED_HEADER_LEN + target_tuic_addr_len(&pkt.target);
                let Ok(plan) = plan_fragmentation(first_header_len, pkt.data.len(), limit) else {
                    return Ok(());
                };
                let first_end = pkt.data.len().min(plan.first_cap);
                if let Ok(encoded) = encode_fragment_for_target(
                    self.assoc_id,
                    pkt_id,
                    plan.frag_total,
                    0,
                    Some(&pkt.target),
                    &pkt.data[..first_end],
                ) && let Ok(mut uni) = self.connection.open_uni().await
                {
                    let _ = uni.write_all(&encoded).await;
                    let _ = uni.finish();
                }
                let mut offset = first_end;
                let mut frag_id = 1u8;
                while offset < pkt.data.len() {
                    let end = pkt.data.len().min(offset + plan.next_cap);
                    if let Ok(encoded) = encode_fragment_for_target(
                        self.assoc_id,
                        pkt_id,
                        plan.frag_total,
                        frag_id,
                        None,
                        &pkt.data[offset..end],
                    ) && let Ok(mut uni) = self.connection.open_uni().await
                    {
                        let _ = uni.write_all(&encoded).await;
                        let _ = uni.finish();
                    }
                    offset = end;
                    frag_id += 1;
                }
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_uni_command(
    cmd: Command,
    connection: &quinn::Connection,
    session: &Arc<InboundSession>,
    udp_sessions: &Arc<Mutex<quic::FastIntMap<u16, UdpSessionHandle>>>,
    defrag: &Arc<Mutex<UdpDefragmenter>>,
    closed_rx: &watch::Receiver<bool>,
    mut last: Option<&mut Option<CachedUdpSession>>,
    now: tokio::time::Instant,
) {
    match cmd {
        Command::Packet {
            assoc_id,
            pkt_id,
            frag_total,
            frag_id,
            addr,
            payload,
            ..
        } => {
            let ready = if frag_total == 1 && frag_id == 0 {
                Ok(Some((addr, payload)))
            } else {
                defrag
                    .lock()
                    .unwrap()
                    .push(assoc_id, pkt_id, frag_total, frag_id, addr, payload)
            };
            if let Ok(Some((dst, data))) = ready {
                if let Some(last_slot) = last.as_deref_mut()
                    && let Some(cached) = last_slot.as_ref()
                    && cached.assoc_id == assoc_id
                {
                    if let Some(tx) = cached.tx.upgrade() {
                        if let Ok(target) = dst.to_target() {
                            send_to_inbound_udp_session(
                                &cached.direct,
                                &tx,
                                &cached.activity,
                                now,
                                target,
                                data,
                            );
                        }
                        return;
                    }
                    *last_slot = None;
                }
                let cached = dispatch_inbound_udp(
                    connection,
                    session,
                    udp_sessions,
                    closed_rx,
                    assoc_id,
                    dst,
                    data,
                    now,
                );
                if let (Some(last_slot), Some(cached)) = (last, cached) {
                    *last_slot = Some(cached);
                }
            }
        }
        Command::Dissociate { assoc_id } => {
            if let Some(last_slot) = last
                && last_slot.as_ref().is_some_and(|c| c.assoc_id == assoc_id)
            {
                *last_slot = None;
            }
            udp_sessions.lock().unwrap().remove(&assoc_id);
            defrag.lock().unwrap().remove_assoc(assoc_id);
        }
        Command::Heartbeat | Command::Authenticate { .. } | Command::Connect { .. } => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_inbound_udp(
    connection: &quinn::Connection,
    session: &Arc<InboundSession>,
    udp_sessions: &Arc<Mutex<quic::FastIntMap<u16, UdpSessionHandle>>>,
    closed_rx: &watch::Receiver<bool>,
    assoc_id: u16,
    addr: Address,
    data: Bytes,
    now: tokio::time::Instant,
) -> Option<CachedUdpSession> {
    let target = addr.to_target().ok()?;
    let handle = {
        let mut map = udp_sessions.lock().unwrap();
        if let Some(existing) = map.get(&assoc_id) {
            existing.clone()
        } else {
            if map.len() >= MAX_UDP_SESSIONS {
                return None;
            }
            let (tx, rx) = mpsc::channel(64);
            let direct = Arc::new(udp::Direct::default());
            let activity = Arc::new(Activity::new());
            let handle = UdpSessionHandle {
                tx: tx.clone(),
                direct: direct.clone(),
                activity: activity.clone(),
            };
            map.insert(assoc_id, handle.clone());
            let conn = connection.clone();
            let sess = session.clone();
            let map_weak: Weak<Mutex<quic::FastIntMap<u16, UdpSessionHandle>>> =
                Arc::downgrade(udp_sessions);
            let closed = closed_rx.clone();
            let task_activity = activity.clone();
            tokio::spawn(async move {
                let _ = run_inbound_udp_assoc(
                    conn,
                    sess,
                    assoc_id,
                    rx,
                    direct,
                    task_activity.clone(),
                    closed,
                )
                .await;
                if let Some(map_ref) = map_weak.upgrade() {
                    let mut map = map_ref.lock().unwrap();
                    if map
                        .get(&assoc_id)
                        .is_some_and(|entry| Arc::ptr_eq(&entry.activity, &task_activity))
                    {
                        map.remove(&assoc_id);
                    }
                }
            });
            handle
        }
    };
    send_to_inbound_udp_session(
        &handle.direct,
        &handle.tx,
        &handle.activity,
        now,
        target,
        data,
    );
    Some(CachedUdpSession {
        assoc_id,
        tx: handle.tx.downgrade(),
        direct: handle.direct,
        activity: handle.activity,
    })
}

async fn run_inbound_udp_assoc(
    connection: quinn::Connection,
    session: Arc<InboundSession>,
    assoc_id: u16,
    pkt_rx: mpsc::Receiver<UdpPacket>,
    direct: Arc<udp::Direct>,
    activity: Arc<Activity>,
    mut closed: watch::Receiver<bool>,
) -> Result<()> {
    let ctx = ContextInfo {
        backend: &session.backend,
        traffic: session.traffic.clone(),
        flow: session.flow(),
        sniffing: &session.inbound.sniffing,
    };

    let idle = session.inbound.udp_idle;
    let replies = udp::Replies::Tuic(Arc::new(Replies {
        connection,
        assoc_id,
        relay_mode: session.inbound.udp_relay_mode,
        max_size: session.inbound.max_external_packet_size,
        next_pkt_id: AtomicU16::new(0),
        activity: activity.clone(),
    }));

    tokio::select! {
        _ = crate::udp::relay_packets_with(pkt_rx, replies, &ctx, Some(&direct)) => {}
        _ = until_idle(&activity, idle) => {}
        _ = closed.wait_for(|&c| c) => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TUIC v5 Outbound Client
// ---------------------------------------------------------------------------

type UdpReply = (Address, Bytes);

/// Closes the QUIC connection unless disarmed: a failed or cancelled dial
/// must not leave the connection (and its UDP socket) alive until idle timeout.
struct CloseOnDrop(Option<quinn::Connection>);

impl CloseOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(quic) = self.0.take() {
            quic.close(0u32.into(), b"");
        }
    }
}

/// TUIC v5 outbound client with connection pooling and network-change handling.
#[derive(Clone)]
pub struct TuicOutbound(Arc<OutboundShared>);

struct OutboundShared {
    config: TuicOutboundConfig,
    client_config: quinn::ClientConfig,
    connection: RwLock<Option<Arc<OutboundConnection>>>,
    dial_lock: tokio::sync::Mutex<()>,
    generation: AtomicU64,
}

struct OutboundConnection {
    quic: quinn::Connection,
    endpoint: quic::RebindableEndpoint,
    generation: u64,
    udp_relay_mode: UdpRelayMode,
    sessions: Arc<Mutex<quic::FastIntMap<u16, mpsc::Sender<UdpReply>>>>,
    defrag: Arc<Mutex<UdpDefragmenter>>,
    next_assoc: AtomicU16,
    /// When `Some`, signals once the deferred 0-RTT `Authenticate` uni-stream has
    /// been written so `UdpRelayMode::Quic` uni-streams never race ahead of auth.
    auth_ready: Option<watch::Receiver<bool>>,
}

impl TuicOutbound {
    pub fn new(config: TuicOutboundConfig) -> Result<Self> {
        config.target()?;
        // Build and cache the QUIC client config once instead of per dial.
        let client_config = build_client_config(&config)?;
        Ok(Self(Arc::new(OutboundShared {
            config,
            client_config,
            connection: RwLock::new(None),
            dial_lock: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
        })))
    }

    /// Rebinds the underlying UDP socket on network changes, or evicts the connection.
    pub fn on_network_changed(&self) {
        let evicted = {
            let mut current = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(conn) = current.as_ref()
                && conn.quic.close_reason().is_none()
                && conn.endpoint.rebind().is_ok()
            {
                return;
            }
            self.0.generation.fetch_add(1, Ordering::AcqRel);
            current.take()
        };
        if let Some(conn) = evicted {
            conn.quic.close(0u32.into(), b"network changed");
        }
    }

    /// Closes and evicts the pooled QUIC connection.
    pub fn reset_connections(&self) {
        let evicted = {
            let mut current = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.0.generation.fetch_add(1, Ordering::AcqRel);
            current.take()
        };
        if let Some(conn) = evicted {
            conn.quic.close(0u32.into(), b"reset");
        }
    }

    async fn connection(&self, router: &Router) -> Result<Arc<OutboundConnection>> {
        // Fast path: non-blocking read lock for healthy pooled connections.
        let current_gen = self.0.generation.load(Ordering::Acquire);
        {
            let guard = self
                .0
                .connection
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(conn) = guard.as_ref()
                && conn.generation == current_gen
                && conn.quic.close_reason().is_none()
            {
                return Ok(Arc::clone(conn));
            }
        }

        // Slow path: serialize reconnects so a burst of tunnels dials once.
        let _dialing = self.0.dial_lock.lock().await;
        let stale = {
            let mut guard = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current_gen = self.0.generation.load(Ordering::Acquire);
            if let Some(conn) = guard.as_ref()
                && conn.generation == current_gen
                && conn.quic.close_reason().is_none()
            {
                return Ok(Arc::clone(conn));
            }
            guard.take()
        };
        if let Some(stale) = stale {
            stale.quic.close(0u32.into(), b"stale");
        }
        let dial_gen = self.0.generation.load(Ordering::Acquire);
        let conn = timeout(
            CONNECT_TIMEOUT,
            dial_outbound(
                &self.0.config,
                self.0.client_config.clone(),
                router,
                dial_gen,
            ),
        )
        .await
        .context("TUIC server did not answer")??;
        {
            let mut guard = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.0.generation.load(Ordering::Acquire) == dial_gen {
                *guard = Some(Arc::clone(&conn));
            }
        }
        Ok(conn)
    }

    /// Opens a proxied TCP stream to `target`.
    pub async fn tcp(&self, router: &Router, target: &Target) -> Result<TuicTcpStream> {
        let conn = self.connection(router).await?;
        let header = Command::Connect {
            addr: Address::from_target(target),
        }
        .encode()?;
        let (mut send, recv) = conn.quic.open_bi().await?;
        match send.write_all(&header).await {
            Ok(()) => {}
            Err(quinn::WriteError::ZeroRttRejected) => {
                let (mut retry_send, retry_recv) = conn.quic.open_bi().await?;
                retry_send.write_all(&header).await?;
                return Ok(TuicTcpStream {
                    send: retry_send,
                    recv: retry_recv,
                    _connection: conn,
                });
            }
            Err(err) => return Err(err.into()),
        }
        Ok(TuicTcpStream {
            send,
            recv,
            _connection: conn,
        })
    }

    /// Opens a proxied UDP association, returning a sender handle and a reply receiver.
    pub async fn udp(&self, router: &Router) -> Result<(TuicUdpSession, mpsc::Receiver<UdpReply>)> {
        let conn = self.connection(router).await?;
        let assoc_id = conn.next_assoc.fetch_add(1, Relaxed);
        let (tx, rx) = mpsc::channel(64);
        conn.sessions.lock().unwrap().insert(assoc_id, tx);
        Ok((
            TuicUdpSession {
                connection: conn,
                assoc_id,
                next_pkt_id: AtomicU16::new(0),
            },
            rx,
        ))
    }
}

fn handle_outbound_uni_command(
    cmd: Command,
    sessions_ref: &Mutex<quic::FastIntMap<u16, mpsc::Sender<UdpReply>>>,
    defrag_ref: &Mutex<UdpDefragmenter>,
    mut last: Option<&mut Option<(u16, mpsc::WeakSender<UdpReply>)>>,
) {
    let Command::Packet {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        addr,
        payload,
        ..
    } = cmd
    else {
        return;
    };
    let ready = if frag_total == 1 && frag_id == 0 {
        Ok(Some((addr, payload)))
    } else {
        defrag_ref
            .lock()
            .unwrap()
            .push(assoc_id, pkt_id, frag_total, frag_id, addr, payload)
    };
    if let Ok(Some(reply)) = ready {
        if let Some(last_slot) = last.as_deref_mut()
            && let Some((id, tx)) = last_slot.as_ref()
            && *id == assoc_id
        {
            if let Some(tx) = tx.upgrade() {
                let _ = tx.try_send(reply);
                return;
            }
            *last_slot = None;
        }
        if let Some(tx) = sessions_ref.lock().unwrap().get(&assoc_id).cloned() {
            if let Some(last_slot) = last {
                *last_slot = Some((assoc_id, tx.downgrade()));
            }
            let _ = tx.try_send(reply);
        }
    }
}

async fn dial_outbound(
    config: &TuicOutboundConfig,
    client_cfg: quinn::ClientConfig,
    router: &Router,
    generation: u64,
) -> Result<Arc<OutboundConnection>> {
    let target = config.target()?;
    let addresses = router.resolve_as(&target, config.strategy).await?;
    let address = *addresses.first().context("no address for TUIC server")?;
    let mask = UdpMask::default();

    let (quic, endpoint, is_0rtt) = if config.zero_rtt_handshake {
        quic::connect_0rtt_with_endpoint(
            address,
            config.server_name(),
            client_cfg,
            &mask,
            config.mark,
            &config.device,
        )
        .await?
    } else {
        let (quic, endpoint) = quic::connect_with_endpoint(
            address,
            config.server_name(),
            client_cfg,
            &mask,
            config.mark,
            &config.device,
        )
        .await?;
        (quic, endpoint, false)
    };
    let mut guard = CloseOnDrop(Some(quic.clone()));

    // Send TUIC v5 Authenticate command on a unidirectional stream.
    // On a resumed 0-RTT connection, TLS 1.3 `exporter_master_secret` becomes
    // available as soon as ServerFinished arrives; wait asynchronously in a
    // background task so 0-RTT streams/datagrams can proceed immediately.
    let auth_ready = match export_auth_token(&quic, config.uuid, &config.password) {
        Ok(token) => {
            let auth_bytes = Command::Authenticate {
                uuid: config.uuid,
                token,
            }
            .encode()?;
            let mut auth_stream = quic.open_uni().await?;
            auth_stream.write_all(&auth_bytes).await?;
            auth_stream.finish()?;
            guard.disarm();
            None
        }
        Err(_) if is_0rtt => {
            let (auth_tx, auth_rx) = watch::channel(false);
            let auth_conn = quic.clone();
            let uuid = config.uuid;
            let password = config.password.clone();
            guard.disarm();
            tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
                let mut delay = Duration::from_micros(250);
                let token = loop {
                    if let Ok(token) = export_auth_token(&auth_conn, uuid, &password) {
                        break Some(token);
                    }
                    if auth_conn.close_reason().is_some() || tokio::time::Instant::now() >= deadline
                    {
                        break None;
                    }
                    tokio::select! {
                        _ = auth_conn.closed() => break None,
                        _ = tokio::time::sleep(delay) => {
                            delay = (delay * 2).min(Duration::from_millis(5));
                        }
                    }
                };
                let Some(token) = token else {
                    auth_conn.close(0u32.into(), b"auth handshake timeout");
                    return;
                };
                let Ok(auth_bytes) = Command::Authenticate { uuid, token }.encode() else {
                    auth_conn.close(0u32.into(), b"auth encode failed");
                    return;
                };
                let Ok(mut auth_stream) = auth_conn.open_uni().await else {
                    return;
                };
                if auth_stream.write_all(&auth_bytes).await.is_err()
                    || auth_stream.finish().is_err()
                {
                    auth_conn.close(0u32.into(), b"auth write failed");
                    return;
                }
                let _ = auth_tx.send(true);
            });
            Some(auth_rx)
        }
        Err(err) => return Err(err),
    };

    let sessions: Arc<Mutex<quic::FastIntMap<u16, mpsc::Sender<UdpReply>>>> =
        Arc::new(Mutex::new(quic::FastIntMap::default()));

    // Spawn heartbeat loop if configured.
    if config.heartbeat_secs > 0 {
        let hb_conn = quic.clone();
        let interval = Duration::from_secs(config.heartbeat_secs);
        tokio::spawn(async move {
            let hb = Command::Heartbeat.encode().expect("heartbeat encode");
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if hb_conn.close_reason().is_some() {
                    break;
                }
                let _ = hb_conn.send_datagram(hb.clone());
            }
        });
    }

    // Spawn UDP receive loop for both datagrams and uni-streams.
    let defrag = Arc::new(Mutex::new(UdpDefragmenter::new()));
    {
        let rx_conn = quic.clone();
        let sessions_ref = sessions.clone();
        let defrag_ref = defrag.clone();
        tokio::spawn(async move {
            let mut last: Option<(u16, mpsc::WeakSender<UdpReply>)> = None;
            let mut sweep = tokio::time::interval(DEFRAG_SWEEP_INTERVAL);
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            sweep.tick().await;
            loop {
                let raw = tokio::select! {
                    res = rx_conn.read_datagram() => match res {
                        Ok(raw) => raw,
                        Err(_) => break,
                    },
                    _ = sweep.tick() => {
                        defrag_ref.lock().unwrap().sweep();
                        continue;
                    }
                };
                let Ok((
                    Command::Packet {
                        assoc_id,
                        pkt_id,
                        frag_total,
                        frag_id,
                        addr,
                        payload,
                        ..
                    },
                    _,
                )) = Command::decode_bytes(raw)
                else {
                    continue;
                };
                let ready = if frag_total == 1 && frag_id == 0 {
                    Ok(Some((addr, payload)))
                } else {
                    defrag_ref
                        .lock()
                        .unwrap()
                        .push(assoc_id, pkt_id, frag_total, frag_id, addr, payload)
                };
                if let Ok(Some(reply)) = ready {
                    if let Some((id, tx)) = &last
                        && *id == assoc_id
                    {
                        if let Some(tx) = tx.upgrade() {
                            let _ = tx.try_send(reply);
                            continue;
                        }
                        last = None;
                    }
                    if let Some(tx) = sessions_ref.lock().unwrap().get(&assoc_id).cloned() {
                        last = Some((assoc_id, tx.downgrade()));
                        let _ = tx.try_send(reply);
                    }
                }
            }
            sessions_ref.lock().unwrap().clear();
        });
    }
    {
        let rx_conn = quic.clone();
        let sessions_ref = sessions.clone();
        let defrag_ref = defrag.clone();
        tokio::spawn(async move {
            let mut uni_tasks = JoinSet::new();
            let mut last: Option<(u16, mpsc::WeakSender<UdpReply>)> = None;
            loop {
                while uni_tasks.len() >= MAX_INFLIGHT_UNI {
                    let _ = uni_tasks.join_next().await;
                }
                let mut recv = if uni_tasks.is_empty() {
                    let Ok(stream) = rx_conn.accept_uni().await else {
                        break;
                    };
                    stream
                } else {
                    tokio::select! {
                        stream = rx_conn.accept_uni() => {
                            let Ok(recv) = stream else {
                                break;
                            };
                            recv
                        }
                        Some(_) = uni_tasks.join_next() => continue,
                    }
                };
                match try_read_uni_command(&mut recv) {
                    UniProbe::Ready(cmd) => {
                        handle_outbound_uni_command(
                            cmd,
                            &sessions_ref,
                            &defrag_ref,
                            Some(&mut last),
                        );
                    }
                    UniProbe::Closed => {}
                    UniProbe::NeedMore(prefix) => {
                        let sessions_ref = sessions_ref.clone();
                        let defrag_ref = defrag_ref.clone();
                        uni_tasks.spawn(async move {
                            let Ok(Ok(cmd)) = timeout(
                                Duration::from_secs(5),
                                read_uni_command(&mut recv, prefix),
                            )
                            .await
                            else {
                                return;
                            };
                            handle_outbound_uni_command(cmd, &sessions_ref, &defrag_ref, None);
                        });
                    }
                }
            }
        });
    }

    Ok(Arc::new(OutboundConnection {
        quic,
        endpoint,
        generation,
        udp_relay_mode: config.udp_relay_mode,
        sessions,
        defrag,
        next_assoc: AtomicU16::new(1),
        auth_ready,
    }))
}

/// A proxied TCP stream over TUIC v5.
pub struct TuicTcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _connection: Arc<OutboundConnection>,
}

impl AsyncRead for TuicTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// A proxied UDP association over TUIC v5.
pub struct TuicUdpSession {
    connection: Arc<OutboundConnection>,
    assoc_id: u16,
    next_pkt_id: AtomicU16,
}

impl TuicUdpSession {
    async fn wait_quic_auth(&self) -> Result<()> {
        if let Some(ref rx) = self.connection.auth_ready
            && !*rx.borrow()
        {
            let mut rx = rx.clone();
            rx.wait_for(|&ready| ready).await.map_err(|_| {
                anyhow::anyhow!("TUIC 0-RTT authentication closed before completion")
            })?;
        }
        Ok(())
    }

    /// Sends a UDP packet to `target`.
    pub async fn send(&self, target: &Target, payload: Bytes) -> Result<()> {
        if matches!(self.connection.udp_relay_mode, UdpRelayMode::Quic) {
            self.wait_quic_auth().await?;
        }
        let pkt_id = self.next_pkt_id.fetch_add(1, Relaxed);
        let limit = match self.connection.udp_relay_mode {
            UdpRelayMode::Native => self.connection.quic.max_datagram_size().unwrap_or(1200),
            UdpRelayMode::Quic => 1500,
        };
        if let Some(encoded) =
            encode_single_packet_for_target(self.assoc_id, pkt_id, target, &payload, limit)?
        {
            match self.connection.udp_relay_mode {
                UdpRelayMode::Native => {
                    self.connection.quic.send_datagram(encoded)?;
                }
                UdpRelayMode::Quic => {
                    let mut uni = self.connection.quic.open_uni().await?;
                    uni.write_all(&encoded).await?;
                    uni.finish()?;
                }
            }
            return Ok(());
        }
        match self.connection.udp_relay_mode {
            UdpRelayMode::Native => {
                let res = encode_fragmented_packets_for_target(
                    self.assoc_id,
                    pkt_id,
                    target,
                    &payload,
                    limit,
                    |encoded| self.connection.quic.send_datagram(encoded),
                )?;
                res?;
            }
            UdpRelayMode::Quic => {
                let first_header_len = PACKET_FIXED_HEADER_LEN + target_tuic_addr_len(target);
                let plan = plan_fragmentation(first_header_len, payload.len(), limit)?;
                let first_end = payload.len().min(plan.first_cap);
                let encoded = encode_fragment_for_target(
                    self.assoc_id,
                    pkt_id,
                    plan.frag_total,
                    0,
                    Some(target),
                    &payload[..first_end],
                )?;
                let mut uni = self.connection.quic.open_uni().await?;
                uni.write_all(&encoded).await?;
                uni.finish()?;

                let mut offset = first_end;
                let mut frag_id = 1u8;
                while offset < payload.len() {
                    let end = payload.len().min(offset + plan.next_cap);
                    let encoded = encode_fragment_for_target(
                        self.assoc_id,
                        pkt_id,
                        plan.frag_total,
                        frag_id,
                        None,
                        &payload[offset..end],
                    )?;
                    let mut uni = self.connection.quic.open_uni().await?;
                    uni.write_all(&encoded).await?;
                    uni.finish()?;
                    offset = end;
                    frag_id += 1;
                }
            }
        }
        Ok(())
    }

    /// Sends a `Dissociate` command and removes the local association entry.
    pub async fn dissociate(&self) -> Result<()> {
        self.connection
            .sessions
            .lock()
            .unwrap()
            .remove(&self.assoc_id);
        self.connection
            .defrag
            .lock()
            .unwrap()
            .remove_assoc(self.assoc_id);
        self.wait_quic_auth().await?;
        let encoded = Command::Dissociate {
            assoc_id: self.assoc_id,
        }
        .encode()?;
        let mut uni = self.connection.quic.open_uni().await?;
        uni.write_all(&encoded).await?;
        uni.finish()?;
        Ok(())
    }
}

impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        self.connection
            .sessions
            .lock()
            .unwrap()
            .remove(&self.assoc_id);
        self.connection
            .defrag
            .lock()
            .unwrap()
            .remove_assoc(self.assoc_id);
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn address_roundtrip_all_variants() {
        let cases = vec![
            Address::None,
            Address::Domain("example.com".to_owned(), 443),
            Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 8080)),
            Address::Socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                53,
            )),
        ];

        for addr in cases {
            let mut buf = BytesMut::new();
            addr.encode(&mut buf).unwrap();
            assert_eq!(buf.len(), addr.encoded_len());
            let (decoded, consumed) = Address::decode_slice(&buf).unwrap();
            assert_eq!(consumed, buf.len());
            assert_eq!(decoded, addr);
        }
    }

    #[tokio::test]
    async fn address_async_read_roundtrip() {
        let cases = vec![
            Address::None,
            Address::Domain("sub.domain.test".to_owned(), 8443),
            Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080)),
            Address::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1081)),
        ];

        for addr in cases {
            let mut buf = BytesMut::new();
            addr.encode(&mut buf).unwrap();
            let mut cursor = Cursor::new(buf.freeze());
            let decoded = Address::read_from(&mut cursor).await.unwrap();
            assert_eq!(decoded, addr);
        }
    }

    #[test]
    fn command_roundtrip_all_types() {
        let uuid = Uuid::from_u128(0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00);
        let token = [0xAB; AUTH_TOKEN_LEN];
        let payload = Bytes::from_static(b"hello tuic v5");

        let commands = vec![
            Command::Authenticate { uuid, token },
            Command::Connect {
                addr: Address::Domain("target.example".to_owned(), 443),
            },
            Command::Packet {
                assoc_id: 7,
                pkt_id: 42,
                frag_total: 1,
                frag_id: 0,
                size: payload.len() as u16,
                addr: Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53)),
                payload: payload.clone(),
            },
            Command::Dissociate { assoc_id: 7 },
            Command::Heartbeat,
        ];

        for cmd in commands {
            let encoded = cmd.encode().unwrap();
            let (decoded, consumed) = Command::decode_slice(&encoded).unwrap();
            assert_eq!(consumed, encoded.len());
            assert_eq!(decoded, cmd);
        }
    }

    #[tokio::test]
    async fn command_async_read_roundtrip() {
        let cmd = Command::Packet {
            assoc_id: 99,
            pkt_id: 1234,
            frag_total: 2,
            frag_id: 0,
            size: 4,
            addr: Address::Domain("dns.google".to_owned(), 53),
            payload: Bytes::from_static(b"ping"),
        };
        let encoded = cmd.encode().unwrap();
        let mut cursor = Cursor::new(encoded);
        let decoded = Command::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded, cmd);
    }

    #[test]
    fn command_rejects_bad_version_and_truncation() {
        assert!(Command::decode_slice(&[0x04, CMD_HEARTBEAT]).is_err());
        assert!(Command::decode_slice(&[VERSION]).is_err());
        assert!(Command::decode_slice(&[VERSION, CMD_AUTHENTICATE, 0, 1]).is_err());
        assert!(Command::decode_slice(&[VERSION, CMD_DISSOCIATE, 0]).is_err());
        assert!(Command::decode_slice(&[VERSION, 0x99]).is_err());
    }

    #[test]
    fn udp_fragmentation_and_reassembly() {
        let addr = Address::Domain("udp.example.com".to_owned(), 5353);
        let original = Bytes::from(vec![0x5Au8; 1000]);
        let fragments = fragment_packet(12, 345, addr.clone(), original.clone(), 200).unwrap();
        assert!(fragments.len() > 1);

        let mut defrag = UdpDefragmenter::new();
        // Deliver out of order (last fragment first, then 0..n-1).
        let mut order: Vec<usize> = (0..fragments.len()).collect();
        order.rotate_right(1);

        let mut result = None;
        for idx in order {
            match &fragments[idx] {
                Command::Packet {
                    assoc_id,
                    pkt_id,
                    frag_total,
                    frag_id,
                    addr,
                    payload,
                    ..
                } => {
                    let encoded = fragments[idx].encode().unwrap();
                    assert!(encoded.len() <= 200);
                    let r = defrag
                        .push(
                            *assoc_id,
                            *pkt_id,
                            *frag_total,
                            *frag_id,
                            addr.clone(),
                            payload.clone(),
                        )
                        .unwrap();
                    if r.is_some() {
                        result = r;
                    }
                }
                _ => panic!("expected Packet"),
            }
        }

        let (reassembled_addr, reassembled_payload) = result.expect("packet reassembled");
        assert_eq!(reassembled_addr, addr);
        assert_eq!(reassembled_payload, original);
    }

    #[test]
    fn auth_token_generation_and_constant_time_verification() {
        let secret = b"tls-1.3-exporter-master-secret-test";
        let uuid = Uuid::from_u128(0xdead_beef_cafe_babe_0123_4567_89ab_cdef);
        let t1 = derive_token_from_secret(secret, uuid, "hunter2");
        let t2 = derive_token_from_secret(secret, uuid, "hunter2");
        let t_wrong_pw = derive_token_from_secret(secret, uuid, "wrong");
        let t_wrong_uuid = derive_token_from_secret(secret, Uuid::nil(), "hunter2");

        assert!(verify_auth_token(&t1, &t2));
        assert!(!verify_auth_token(&t1, &t_wrong_pw));
        assert!(!verify_auth_token(&t1, &t_wrong_uuid));
    }

    #[test]
    fn config_serde_defaults() {
        let out: TuicOutboundConfig = serde_json::from_value(serde_json::json!({
            "server": "tuic.example.com",
            "port": 443,
            "uuid": "11223344-5566-7788-99aa-bbccddeeff00",
            "password": "secret",
            "congestionControl": "bbr",
            "udpRelayMode": "quic",
            "zeroRttHandshake": true
        }))
        .unwrap();
        assert_eq!(out.congestion_control, CongestionControl::Bbr);
        assert_eq!(out.udp_relay_mode, UdpRelayMode::Quic);
        assert!(out.zero_rtt_handshake);
        assert_eq!(out.alpn, vec!["h3"]);
        assert_eq!(out.server_name(), "tuic.example.com");
    }

    #[test]
    fn streaming_fragmentation_matches_fragment_packet_and_inline_defrag() {
        let target = Target {
            host: Host::Name("udp.example.com".to_owned()),
            port: 5353,
        };
        let addr = Address::from_target(&target);

        for (payload_len, max_pkt) in [
            (0usize, 1200usize),
            (64, 1200),
            (400, 200),  // 3 fragments (inline FragParts)
            (700, 200),  // 4 fragments (inline FragParts boundary)
            (1000, 200), // 6 fragments (heap FragParts)
        ] {
            let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
            let expected: Vec<Bytes> =
                fragment_packet(12, 345, addr.clone(), Bytes::from(payload.clone()), max_pkt)
                    .unwrap()
                    .into_iter()
                    .map(|c| c.encode().unwrap())
                    .collect();

            let mut streamed = Vec::new();
            encode_fragmented_packets_for_target::<std::convert::Infallible>(
                12,
                345,
                &target,
                &payload,
                max_pkt,
                |b| {
                    streamed.push(b);
                    Ok(())
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(streamed, expected, "payload_len={payload_len}");

            let mut defrag = UdpDefragmenter::new();
            let mut order: Vec<usize> = (0..streamed.len()).collect();
            order.rotate_right(1);
            let mut out = None;
            for idx in order {
                let (cmd, _) = Command::decode_bytes(streamed[idx].clone()).unwrap();
                match cmd {
                    Command::Packet {
                        assoc_id,
                        pkt_id,
                        frag_total,
                        frag_id,
                        addr,
                        payload,
                        ..
                    } => {
                        if let Some(done) = defrag
                            .push(assoc_id, pkt_id, frag_total, frag_id, addr, payload)
                            .unwrap()
                        {
                            out = Some(done);
                        }
                    }
                    other => panic!("unexpected cmd: {other:?}"),
                }
            }
            let (got_addr, got_payload) = out.expect("reassembled");
            assert_eq!(got_addr, addr);
            assert_eq!(&got_payload[..], &payload[..]);
            assert_eq!(defrag.budget.bytes.load(Relaxed), 0);
            assert_eq!(defrag.budget.partials.load(Relaxed), 0);
        }
    }

    #[test]
    fn defrag_budget_lock_free_enforcement_and_drop_cleanup() {
        let budget = Arc::new(DefragBudget::default());
        {
            let mut defrag = UdpDefragmenter::with_budget(budget.clone());
            // Fill up to MAX_DEFRAG_PARTIALS.
            for pkt_id in 0..MAX_DEFRAG_PARTIALS as u16 {
                let res = defrag
                    .push(
                        1,
                        pkt_id,
                        2,
                        0,
                        Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
                        Bytes::from_static(b"ab"),
                    )
                    .unwrap();
                assert!(res.is_none());
            }
            assert_eq!(budget.partials.load(Relaxed), MAX_DEFRAG_PARTIALS);
            assert_eq!(budget.bytes.load(Relaxed), MAX_DEFRAG_PARTIALS * 2);

            // One more partial must be rejected and counted as dropped.
            assert!(
                defrag
                    .push(
                        1,
                        MAX_DEFRAG_PARTIALS as u16,
                        2,
                        0,
                        Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
                        Bytes::from_static(b"ab"),
                    )
                    .is_err()
            );
            assert_eq!(budget.take_dropped(), 1);

            // Duplicate fragment on an existing entry must not double-count bytes.
            assert!(
                defrag
                    .push(
                        1,
                        0,
                        2,
                        0,
                        Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
                        Bytes::from_static(b"ab"),
                    )
                    .unwrap()
                    .is_none()
            );
            assert_eq!(budget.bytes.load(Relaxed), MAX_DEFRAG_PARTIALS * 2);

            // Mismatched frag_total evicts entry and releases budget.
            assert!(
                defrag
                    .push(1, 0, 3, 1, Address::None, Bytes::from_static(b"cd"))
                    .is_err()
            );
            assert_eq!(budget.partials.load(Relaxed), MAX_DEFRAG_PARTIALS - 1);
            assert_eq!(budget.bytes.load(Relaxed), (MAX_DEFRAG_PARTIALS - 1) * 2);
            assert_eq!(budget.take_dropped(), 1);
        }
        // Dropping defrag releases all remaining partials & bytes.
        assert_eq!(budget.partials.load(Relaxed), 0);
        assert_eq!(budget.bytes.load(Relaxed), 0);
    }

    #[test]
    fn parse_connect_prefix_and_try_decode_uni_bytes() {
        let addrs = [
            Address::None,
            Address::Domain("example.com".to_owned(), 443),
            Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80)),
            Address::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443)),
        ];
        for addr in addrs {
            let mut wire = BytesMut::new();
            Command::Connect { addr: addr.clone() }
                .encode_into(&mut wire)
                .unwrap();
            let header_len = wire.len();
            wire.put_slice(b"GET / HTTP/1.1\r\n");

            // Complete with trailing pipelined bytes.
            match parse_connect_prefix(&wire) {
                ConnectParse::Complete(parsed, consumed) => {
                    assert_eq!(parsed, addr);
                    assert_eq!(consumed, header_len);
                    assert_eq!(&wire[consumed..], b"GET / HTTP/1.1\r\n");
                }
                _ => panic!("expected Complete for {addr:?}"),
            }

            // Every proper prefix must return NeedMore.
            for cut in 0..header_len {
                assert!(
                    matches!(parse_connect_prefix(&wire[..cut]), ConnectParse::NeedMore),
                    "expected NeedMore at cut {cut}/{header_len}"
                );
            }
        }

        // Invalid version, wrong command, bad address type, empty domain.
        assert!(matches!(
            parse_connect_prefix(&[0x04, CMD_CONNECT]),
            ConnectParse::Invalid(_)
        ));
        assert!(matches!(
            parse_connect_prefix(&[VERSION, CMD_HEARTBEAT]),
            ConnectParse::Invalid(_)
        ));
        assert!(matches!(
            parse_connect_prefix(&[VERSION, CMD_CONNECT, 0x77]),
            ConnectParse::Invalid(_)
        ));
        assert!(matches!(
            parse_connect_prefix(&[VERSION, CMD_CONNECT, ADDR_TYPE_DOMAIN, 0]),
            ConnectParse::Invalid(_)
        ));

        // try_decode_uni_bytes returns original bytes on truncation without copying.
        let pkt = Command::Packet {
            assoc_id: 3,
            pkt_id: 9,
            frag_total: 1,
            frag_id: 0,
            size: 5,
            addr: Address::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
            payload: Bytes::from_static(b"hello"),
        };
        let full = pkt.encode().unwrap();
        let trunc = full.slice(..full.len() - 2);
        let returned = try_decode_uni_bytes(trunc.clone()).unwrap_err();
        assert_eq!(returned, trunc);
        let decoded = try_decode_uni_bytes(full).unwrap();
        assert_eq!(decoded, pkt);
    }

    #[test]
    fn build_client_config_supports_pinned_multi_alpn_and_zero_rtt() {
        let cfg = TuicOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: 443,
            uuid: Uuid::new_v4(),
            password: "pw".to_owned(),
            sni: "tuic.test".to_owned(),
            alpn: vec!["h3".to_owned(), "tuic".to_owned()],
            congestion_control: CongestionControl::Bbr,
            udp_relay_mode: UdpRelayMode::Native,
            zero_rtt_handshake: true,
            heartbeat_secs: 0,
            max_idle_time_secs: 15,
            allow_insecure: false,
            pinned_sha256: vec![[0x11; 32]],
            mark: 0,
            device: String::new(),
            strategy: crate::address::Strategy::default(),
        };
        assert!(build_client_config(&cfg).is_ok());

        let mut insecure_cfg = cfg;
        insecure_cfg.allow_insecure = true;
        assert!(build_client_config(&insecure_cfg).is_ok());
    }

    async fn run_tuic_roundtrip_case(zero_rtt: bool, relay_mode: UdpRelayMode) {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_pem = generated.cert.pem();
        let key_pem = generated.signing_key.serialize_pem();
        let cert_digest =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, generated.cert.der());
        let mut pin = [0u8; 32];
        pin.copy_from_slice(cert_digest.as_ref());

        let uuid = Uuid::new_v4();
        let password = "tuic-test-password".to_owned();

        let inbound = Arc::new(
            TuicInbound::new(TuicInboundConfig {
                tag: "tuic-in".to_owned(),
                addresses: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
                users: vec![TuicUser {
                    uuid,
                    password: password.clone(),
                    email: "user@test".to_owned(),
                }],
                certificates: vec![Certificate {
                    certificate: Some(cert_pem.lines().map(str::to_owned).collect()),
                    certificate_file: None,
                    key: Some(key_pem.lines().map(str::to_owned).collect()),
                    key_file: None,
                    ocsp_stapling: 0,
                    one_time_loading: true,
                }],
                reject_unknown_sni: false,
                alpn: vec!["h3".to_owned(), "tuic".to_owned()],
                congestion_control: CongestionControl::Bbr,
                udp_relay_mode: relay_mode,
                zero_rtt_handshake: zero_rtt,
                auth_timeout_secs: 5,
                max_idle_time_secs: 15,
                udp_idle_secs: 15,
                max_external_packet_size: 1500,
                sockopt: crate::config::SocketOptions::default(),
                sniffing: Sniffing::default(),
            })
            .unwrap(),
        );

        let endpoint = inbound
            .bind_endpoint(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap();
        let listen_addr = endpoint.local_addr().unwrap();

        // Local TCP echo server (reads a message and echoes it back).
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_addr = tcp_listener.local_addr().unwrap();
        let tcp_echo = tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // Local UDP echo server.
        let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_sock.local_addr().unwrap();
        let udp_echo = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
                let _ = udp_sock.send_to(&buf[..n], peer).await;
            }
        });

        let make_router = |allow: Vec<SocketAddr>| {
            let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(
                serde_json::json!([{"tag": "direct", "protocol": "freedom"}]),
            )
            .unwrap();
            Router::new(
                crate::routing::RoutingConfig::default(),
                outbounds,
                Some(allow),
                None,
            )
            .unwrap()
        };
        let backend = Arc::new(Backend::Native(make_router(vec![
            tcp_echo_addr,
            udp_echo_addr,
        ])));
        let traffic = Arc::new(Traffic::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let tasks = inbound.start_bound(&[endpoint], backend, traffic, shutdown_rx);

        let outbound = TuicOutbound::new(TuicOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: listen_addr.port(),
            uuid,
            password,
            sni: "localhost".to_owned(),
            alpn: vec!["h3".to_owned(), "tuic".to_owned()],
            congestion_control: CongestionControl::Bbr,
            udp_relay_mode: relay_mode,
            zero_rtt_handshake: zero_rtt,
            heartbeat_secs: 0,
            max_idle_time_secs: 15,
            allow_insecure: false,
            pinned_sha256: vec![pin],
            mark: 0,
            device: String::new(),
            strategy: crate::address::Strategy::default(),
        })
        .unwrap();

        let router = make_router(vec![listen_addr]);
        let tcp_target = Target::socket(tcp_echo_addr);
        let udp_target = Target::socket(udp_echo_addr);

        // Two passes: on pass 2 (after reset_connections), zero_rtt=true exercises
        // real TLS 1.3 session ticket resumption and `into_0rtt()`.
        for pass in 0..2 {
            if pass == 1 {
                // Give the server a brief moment to deliver NewSessionTicket on pass 0.
                tokio::time::sleep(Duration::from_millis(50)).await;
                outbound.reset_connections();
            }

            // TCP roundtrip (also tests pipelined header+payload on handle_inbound_tcp).
            let mut stream = outbound.tcp(&router, &tcp_target).await.unwrap();
            let msg = format!("hello-tuic-pass-{pass}-zero-rtt-{zero_rtt}");
            stream.write_all(msg.as_bytes()).await.unwrap();
            let mut echoed = vec![0u8; msg.len()];
            timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echoed, msg.as_bytes());
            drop(stream);

            // UDP roundtrip: multiple packets to exercise udp::Direct bypass + fragmented packet.
            let (udp_sess, mut udp_rx) = outbound.udp(&router).await.unwrap();
            for seq in 0..4u8 {
                let payload = Bytes::from(vec![0xA0 + seq; 128]);
                udp_sess.send(&udp_target, payload.clone()).await.unwrap();
                let (from, reply) = timeout(Duration::from_secs(5), udp_rx.recv())
                    .await
                    .unwrap()
                    .expect("udp reply");
                assert_eq!(from, Address::Socket(udp_echo_addr));
                assert_eq!(reply, payload);
            }
            // Fragmented UDP packet (> max datagram / 1500).
            let big = Bytes::from(vec![0x5Cu8; 2400]);
            udp_sess.send(&udp_target, big.clone()).await.unwrap();
            let (from, reply) = timeout(Duration::from_secs(5), udp_rx.recv())
                .await
                .unwrap()
                .expect("fragmented udp reply");
            assert_eq!(from, Address::Socket(udp_echo_addr));
            assert_eq!(reply, big);
            udp_sess.dissociate().await.unwrap();
        }

        let _ = shutdown_tx.send(true);
        tcp_echo.abort();
        udp_echo.abort();
        for task in tasks {
            let _ = task.await;
        }
    }

    #[tokio::test]
    async fn tuic_roundtrip_1rtt_and_0rtt_native_and_quic() {
        run_tuic_roundtrip_case(false, UdpRelayMode::Native).await;
        run_tuic_roundtrip_case(true, UdpRelayMode::Native).await;
        run_tuic_roundtrip_case(true, UdpRelayMode::Quic).await;
    }
}
