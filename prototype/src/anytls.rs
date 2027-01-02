//! AnyTLS protocol implementation (inbound + outbound) for `xrust`.
//!
//! Implements the AnyTLS wire protocol:
//! - Password SHA-256 authentication header with initial padding
//! - Configurable traffic-shaping padding scheme (`stop`, ranges, checkmarks)
//! - Framed session multiplexing (`CMD_WASTE`, `CMD_SYN`, `CMD_PSH`, `CMD_FIN`,
//!   `CMD_SETTINGS`, `CMD_ALERT`, `CMD_UPDATE_PADDING_SCHEME`, `CMD_SYNACK`,
//!   `CMD_HEARTBEAT`, `CMD_SERVER_SETTINGS`)
//! - Inbound session acceptor (`AnyTlsInbound`)
//! - Outbound reusable TLS session pool (`AnyTlsClientPool`)

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest::{SHA256, digest};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::PollSender;

use crate::routing::{Host, Target, validate_domain};

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// Protocol version advertised in `CMD_SETTINGS` / `CMD_SERVER_SETTINGS`.
pub const PROTOCOL_VERSION: u8 = 2;

/// Fixed frame header size: `cmd (1) + stream_id (4) + len (2)`.
pub const FRAME_HEADER_LEN: usize = 7;

/// Maximum payload per single frame (`u16::MAX`).
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;

/// Default maximum chunk size when fragmenting writes into `CMD_PSH` frames.
const DEFAULT_CHUNK_SIZE: usize = 16 * 1024;

/// Channel capacity for per-stream inbound data buffering.
const STREAM_CHANNEL_CAP: usize = 64;

/// Channel capacity for outbound frames queued to the session writer.
const WRITER_CHANNEL_CAP: usize = 256;

/// Channel capacity for newly accepted inbound streams.
const ACCEPT_CHANNEL_CAP: usize = 128;

/// Target batch size for the session writer task.
const WRITER_BATCH_CAP: usize = 64 * 1024;

/// Maximum pre-framed chunks coalesced into one `poll_write_vectored` call.
const WRITER_BATCH_IOV: usize = 32;

/// Per-stream ping-pong slab size for pre-framed `CMD_PSH` writes.
const WRITE_SLAB_CAP: usize = 64 * 1024;

/// Streaming read buffer capacity for the session reader task.
const READER_BUF_CAP: usize = 128 * 1024;

// Command byte values.
pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEARTBEAT: u8 = 8;
pub const CMD_SERVER_SETTINGS: u8 = 9;

// SOCKS5 address types used in `CMD_SYN` payload.
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

// ---------------------------------------------------------------------------
// Configuration structs
// ---------------------------------------------------------------------------

/// An authorized AnyTLS user.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnyTlsUser {
    #[serde(default)]
    pub name: String,
    pub password: String,
}

impl AnyTlsUser {
    /// Returns the 32-byte SHA-256 digest of the user's password.
    pub fn password_hash(&self) -> [u8; 32] {
        sha256_password(&self.password)
    }
}

/// Configuration for an AnyTLS inbound listener.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnyTlsInboundConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub users: Vec<AnyTlsUser>,
    #[serde(default)]
    pub padding_scheme: Vec<String>,
}

fn default_idle_check_interval() -> u64 {
    30
}

fn default_idle_timeout() -> u64 {
    30
}

/// Configuration for an AnyTLS outbound client & session pool.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnyTlsOutboundConfig {
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default = "default_idle_check_interval")]
    pub idle_session_check_interval: u64,
    #[serde(default = "default_idle_timeout")]
    pub idle_session_timeout: u64,
    #[serde(default)]
    pub min_idle_session: usize,
}

impl AnyTlsOutboundConfig {
    pub fn idle_check_interval(&self) -> Duration {
        Duration::from_secs(self.idle_session_check_interval.max(1))
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_session_timeout.max(1))
    }
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

/// Computes `SHA-256(password)`.
pub fn sha256_password(password: &str) -> [u8; 32] {
    let d = digest(&SHA256, password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Encodes the AnyTLS client authentication header:
/// `[sha256(password): 32 bytes][padding_len: u16 BE][padding: padding_len bytes]`.
pub fn encode_auth_header(password: &str, padding_len: u16) -> Vec<u8> {
    let hash = sha256_password(password);
    let mut buf = Vec::with_capacity(32 + 2 + padding_len as usize);
    buf.extend_from_slice(&hash);
    buf.extend_from_slice(&padding_len.to_be_bytes());
    buf.resize(32 + 2 + padding_len as usize, 0u8);
    buf
}

/// Writes the AnyTLS authentication header to `writer`.
pub async fn write_auth_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    password: &str,
    padding_len: u16,
) -> Result<()> {
    let header = encode_auth_header(password, padding_len);
    writer
        .write_all(&header)
        .await
        .context("write AnyTLS auth header")?;
    Ok(())
}

/// Reads the AnyTLS authentication header (`[sha256: 32][pad_len: u16 BE][pad: pad_len]`)
/// in a single 34-byte prefix read and drains padding using a stack buffer (zero heap allocations).
async fn read_auth_hash<R: AsyncRead + Unpin>(reader: &mut R) -> Result<[u8; 32]> {
    let mut prefix = [0u8; 34];
    reader
        .read_exact(&mut prefix)
        .await
        .context("read AnyTLS auth header")?;

    let mut hash = [0u8; 32];
    hash.copy_from_slice(&prefix[..32]);
    let mut remaining = u16::from_be_bytes([prefix[32], prefix[33]]) as usize;

    if remaining > 0 {
        let mut discard = [0u8; 1024];
        while remaining > 0 {
            let chunk = remaining.min(discard.len());
            reader
                .read_exact(&mut discard[..chunk])
                .await
                .context("read AnyTLS auth padding")?;
            remaining -= chunk;
        }
    }

    Ok(hash)
}

/// Reads the AnyTLS authentication header from `reader` and verifies the password
/// hash against `users` in constant time.
pub async fn read_and_verify_auth<'a, R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &'a [AnyTlsUser],
) -> Result<&'a AnyTlsUser> {
    let hash = read_auth_hash(reader).await?;

    let mut matched: Option<&'a AnyTlsUser> = None;
    for user in users {
        let expected = user.password_hash();
        if bool::from(hash.ct_eq(&expected)) && matched.is_none() {
            matched = Some(user);
        }
    }

    matched.ok_or_else(|| anyhow::anyhow!("AnyTLS authentication failed: unknown password"))
}

/// Reads the AnyTLS authentication header from `reader` and verifies the password
/// hash against precomputed `(sha256_hash, user_name)` entries in constant time.
async fn read_and_verify_auth_hashed<'a, R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &'a [([u8; 32], String)],
) -> Result<&'a str> {
    let hash = read_auth_hash(reader).await?;

    let mut matched: Option<&'a str> = None;
    for (expected, name) in users {
        if bool::from(hash.ct_eq(expected)) && matched.is_none() {
            matched = Some(name.as_str());
        }
    }

    matched.ok_or_else(|| anyhow::anyhow!("AnyTLS authentication failed: unknown password"))
}

// ---------------------------------------------------------------------------
// Padding scheme
// ---------------------------------------------------------------------------

/// A single element in a padding rule line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingElement {
    /// `c` — check mark: stop padding if no more payload remains.
    CheckMark,
    /// `min-max` — target packet/record size range (inclusive).
    Range(usize, usize),
}

/// A concrete action produced by evaluating a padding rule for one packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingAction {
    CheckMark,
    TargetSize(usize),
}

/// Parsed AnyTLS padding scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddingScheme {
    pub stop: usize,
    pub rules: HashMap<usize, Vec<PaddingElement>>,
    pub raw: Vec<String>,
}

/// Standard AnyTLS default padding scheme lines.
pub const DEFAULT_PADDING_SCHEME: &[&str] = &[
    "stop=8",
    "0=30-30",
    "1=100-400",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
    "3=9-9,500-1000",
    "4=500-1000",
    "5=500-1000",
    "6=500-1000",
    "7=500-1000",
];

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::default_scheme()
    }
}

impl PaddingScheme {
    /// Returns the built-in default AnyTLS padding scheme.
    pub fn default_scheme() -> Self {
        let lines: Vec<String> = DEFAULT_PADDING_SCHEME
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        Self::parse(&lines).expect("default padding scheme must be valid")
    }

    /// Parses a padding scheme from newline-delimited text.
    pub fn parse_str(input: &str) -> Result<Self> {
        let lines: Vec<String> = input
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Self::parse(&lines)
    }

    /// Parses a padding scheme from a slice of `key=value` lines.
    pub fn parse(lines: &[String]) -> Result<Self> {
        if lines.is_empty() {
            return Ok(Self::default_scheme());
        }
        let mut stop: Option<usize> = None;
        let mut rules: HashMap<usize, Vec<PaddingElement>> = HashMap::new();
        let mut raw = Vec::with_capacity(lines.len());

        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            raw.push(trimmed.to_owned());
            let (k, v) = trimmed
                .split_once('=')
                .with_context(|| format!("invalid padding scheme line (missing '='): {trimmed}"))?;
            let k = k.trim();
            let v = v.trim();
            if k == "stop" {
                let n: usize = v
                    .parse()
                    .with_context(|| format!("invalid stop value in padding scheme: {v}"))?;
                stop = Some(n);
            } else {
                let pkt_idx: usize = k
                    .parse()
                    .with_context(|| format!("invalid packet index in padding scheme: {k}"))?;
                let mut elements = Vec::new();
                for token in v.split(',') {
                    let tok = token.trim();
                    if tok.is_empty() {
                        continue;
                    }
                    if tok == "c" {
                        elements.push(PaddingElement::CheckMark);
                    } else if let Some((lo_s, hi_s)) = tok.split_once('-') {
                        let lo: usize = lo_s
                            .trim()
                            .parse()
                            .with_context(|| format!("invalid range start: {tok}"))?;
                        let hi: usize = hi_s
                            .trim()
                            .parse()
                            .with_context(|| format!("invalid range end: {tok}"))?;
                        ensure!(lo <= hi, "padding range start > end: {tok}");
                        elements.push(PaddingElement::Range(lo, hi));
                    } else {
                        let exact: usize = tok
                            .parse()
                            .with_context(|| format!("invalid padding element: {tok}"))?;
                        elements.push(PaddingElement::Range(exact, exact));
                    }
                }
                rules.insert(pkt_idx, elements);
            }
        }

        let stop = stop.unwrap_or_else(|| rules.keys().copied().max().map_or(0, |m| m + 1));
        Ok(Self { stop, rules, raw })
    }

    /// Serializes the scheme back to newline-delimited text for `CMD_UPDATE_PADDING_SCHEME`.
    pub fn to_wire_string(&self) -> String {
        self.raw.join("\n")
    }

    /// Computes the lowercase hex MD5 of the wire representation (`padding-md5`).
    pub fn md5_hex(&self) -> String {
        let digest = md5::compute(self.to_wire_string().as_bytes());
        format!("{digest:x}")
    }

    /// Generates concrete padding actions for packet `pkt_index` using `rng`.
    /// Returns `None` once `pkt_index >= self.stop` or no rule exists for `pkt_index`.
    pub fn generate_actions(
        &self,
        pkt_index: usize,
        rng: &mut FastRng,
    ) -> Option<Vec<PaddingAction>> {
        if pkt_index >= self.stop {
            return None;
        }
        let elements = self.rules.get(&pkt_index)?;
        let actions = elements
            .iter()
            .map(|el| match *el {
                PaddingElement::CheckMark => PaddingAction::CheckMark,
                PaddingElement::Range(lo, hi) => {
                    PaddingAction::TargetSize(rng.range_inclusive(lo, hi))
                }
            })
            .collect();
        Some(actions)
    }
}

/// Appends a zero-filled `CMD_WASTE` frame directly into `out` without
/// intermediate `Bytes` or `Vec` allocations.
fn encode_waste_into(waste_payload_len: usize, out: &mut Vec<u8>) {
    let len = waste_payload_len.min(MAX_FRAME_PAYLOAD);
    out.reserve(FRAME_HEADER_LEN + len);
    out.push(CMD_WASTE);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.resize(out.len() + len, 0u8);
}

/// Applies padding actions to an outgoing raw frame buffer, returning a sequence
/// of `(is_waste, bytes)` chunks to write to the underlying TLS stream.
///
/// - Data chunks (`is_waste == false`) contain slices of `data`.
/// - Waste chunks (`is_waste == true`) contain `CMD_WASTE` frames whose total
///   wire length fills the remaining target size for that segment.
pub fn apply_padding(data: &[u8], actions: &[PaddingAction]) -> Vec<(bool, Vec<u8>)> {
    let mut out = Vec::with_capacity(actions.len() + 1);
    let mut offset = 0usize;

    for &action in actions {
        match action {
            PaddingAction::CheckMark => {
                if offset >= data.len() {
                    break;
                }
            }
            PaddingAction::TargetSize(target) => {
                let remaining = data.len().saturating_sub(offset);
                if remaining >= target {
                    if target > 0 {
                        out.push((false, data[offset..offset + target].to_vec()));
                        offset += target;
                    }
                } else {
                    if remaining > 0 {
                        out.push((false, data[offset..].to_vec()));
                        offset = data.len();
                    }
                    let pad_needed = target - remaining;
                    if pad_needed >= FRAME_HEADER_LEN {
                        let waste_payload_len =
                            (pad_needed - FRAME_HEADER_LEN).min(MAX_FRAME_PAYLOAD);
                        let mut waste = Vec::with_capacity(FRAME_HEADER_LEN + waste_payload_len);
                        encode_waste_into(waste_payload_len, &mut waste);
                        out.push((true, waste));
                    } else if pad_needed > 0 {
                        // Minimum CMD_WASTE frame is 7 bytes; emit a zero-payload waste frame.
                        let mut waste = Vec::with_capacity(FRAME_HEADER_LEN);
                        encode_waste_into(0, &mut waste);
                        out.push((true, waste));
                    }
                }
            }
        }
    }

    if offset < data.len() {
        out.push((false, data[offset..].to_vec()));
    }

    out
}

/// Applies padding rules directly to `writer` using slices of `data` and a
/// reusable `waste_scratch` buffer, preserving exact AnyTLS record boundaries
/// without per-chunk heap allocations.
async fn write_padded_data<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    elements: &[PaddingElement],
    rng: &mut FastRng,
    waste_scratch: &mut Vec<u8>,
) -> io::Result<()> {
    let mut offset = 0usize;

    for &el in elements {
        match el {
            PaddingElement::CheckMark => {
                if offset >= data.len() {
                    break;
                }
            }
            PaddingElement::Range(lo, hi) => {
                let target = rng.range_inclusive(lo, hi);
                let remaining = data.len().saturating_sub(offset);
                if remaining >= target {
                    if target > 0 {
                        writer.write_all(&data[offset..offset + target]).await?;
                        offset += target;
                    }
                } else {
                    if remaining > 0 {
                        writer.write_all(&data[offset..]).await?;
                        offset = data.len();
                    }
                    let pad_needed = target - remaining;
                    if pad_needed >= FRAME_HEADER_LEN {
                        let waste_payload_len =
                            (pad_needed - FRAME_HEADER_LEN).min(MAX_FRAME_PAYLOAD);
                        waste_scratch.clear();
                        encode_waste_into(waste_payload_len, waste_scratch);
                        writer.write_all(waste_scratch).await?;
                    } else if pad_needed > 0 {
                        waste_scratch.clear();
                        encode_waste_into(0, waste_scratch);
                        writer.write_all(waste_scratch).await?;
                    }
                }
            }
        }
    }

    if offset < data.len() {
        writer.write_all(&data[offset..]).await?;
    }

    Ok(())
}

/// Lightweight deterministic/seeded SplitMix64 PRNG for padding size selection.
#[derive(Clone, Debug)]
pub struct FastRng {
    state: u64,
}

impl FastRng {
    pub fn from_seed(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    pub fn from_entropy() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x517c_c1b7_2722_0a95);
        Self::from_seed(nanos ^ 0x9e37_79b9_7f4a_7c15)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn range_inclusive(&mut self, lo: usize, hi: usize) -> usize {
        if lo >= hi {
            return lo;
        }
        let span = (hi - lo) as u64 + 1;
        lo + (self.next_u64() % span) as usize
    }
}

// ---------------------------------------------------------------------------
// Protocol frames
// ---------------------------------------------------------------------------

/// AnyTLS frame command type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameCommand {
    Waste = CMD_WASTE,
    Syn = CMD_SYN,
    Psh = CMD_PSH,
    Fin = CMD_FIN,
    Settings = CMD_SETTINGS,
    Alert = CMD_ALERT,
    UpdatePaddingScheme = CMD_UPDATE_PADDING_SCHEME,
    SynAck = CMD_SYNACK,
    Heartbeat = CMD_HEARTBEAT,
    ServerSettings = CMD_SERVER_SETTINGS,
}

impl FrameCommand {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            CMD_WASTE => Ok(Self::Waste),
            CMD_SYN => Ok(Self::Syn),
            CMD_PSH => Ok(Self::Psh),
            CMD_FIN => Ok(Self::Fin),
            CMD_SETTINGS => Ok(Self::Settings),
            CMD_ALERT => Ok(Self::Alert),
            CMD_UPDATE_PADDING_SCHEME => Ok(Self::UpdatePaddingScheme),
            CMD_SYNACK => Ok(Self::SynAck),
            CMD_HEARTBEAT => Ok(Self::Heartbeat),
            CMD_SERVER_SETTINGS => Ok(Self::ServerSettings),
            _ => bail!("unknown AnyTLS frame command: {v}"),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// A single AnyTLS protocol frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub cmd: FrameCommand,
    pub stream_id: u32,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(cmd: FrameCommand, stream_id: u32, payload: impl Into<Bytes>) -> Self {
        Self {
            cmd,
            stream_id,
            payload: payload.into(),
        }
    }

    pub fn waste(len: usize) -> Self {
        let len = len.min(MAX_FRAME_PAYLOAD);
        Self::new(FrameCommand::Waste, 0, Bytes::from(vec![0u8; len]))
    }

    pub fn syn(stream_id: u32, addr_payload: impl Into<Bytes>) -> Self {
        Self::new(FrameCommand::Syn, stream_id, addr_payload)
    }

    pub fn syn_ack(stream_id: u32, err_msg: Option<&str>) -> Self {
        let payload = match err_msg {
            Some(msg) => Bytes::copy_from_slice(msg.as_bytes()),
            None => Bytes::new(),
        };
        Self::new(FrameCommand::SynAck, stream_id, payload)
    }

    pub fn psh(stream_id: u32, data: impl Into<Bytes>) -> Self {
        Self::new(FrameCommand::Psh, stream_id, data)
    }

    pub fn fin(stream_id: u32) -> Self {
        Self::new(FrameCommand::Fin, stream_id, Bytes::new())
    }

    pub fn settings(map: &[(&str, &str)]) -> Self {
        let mut s = String::new();
        for (k, v) in map {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        Self::new(FrameCommand::Settings, 0, Bytes::from(s))
    }

    pub fn server_settings(map: &[(&str, &str)]) -> Self {
        let mut s = String::new();
        for (k, v) in map {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        Self::new(FrameCommand::ServerSettings, 0, Bytes::from(s))
    }

    pub fn alert(message: &str) -> Self {
        Self::new(
            FrameCommand::Alert,
            0,
            Bytes::copy_from_slice(message.as_bytes()),
        )
    }

    pub fn update_padding_scheme(scheme: &PaddingScheme) -> Self {
        Self::new(
            FrameCommand::UpdatePaddingScheme,
            0,
            Bytes::from(scheme.to_wire_string()),
        )
    }

    pub fn heartbeat() -> Self {
        Self::new(FrameCommand::Heartbeat, 0, Bytes::new())
    }

    /// Appends the encoded wire bytes of this frame into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let len = self.payload.len().min(MAX_FRAME_PAYLOAD);
        out.reserve(FRAME_HEADER_LEN + len);
        out.push(self.cmd.as_u8());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&self.payload[..len]);
    }

    /// Encodes the frame into wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let len = self.payload.len().min(MAX_FRAME_PAYLOAD);
        let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + len);
        self.encode_into(&mut buf);
        buf
    }

    /// Encodes the frame directly into an immutable `Bytes` buffer.
    fn encode_bytes(&self) -> Bytes {
        let len = self.payload.len().min(MAX_FRAME_PAYLOAD);
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + len);
        buf.put_u8(self.cmd.as_u8());
        buf.put_u32(self.stream_id);
        buf.put_u16(len as u16);
        buf.put_slice(&self.payload[..len]);
        buf.freeze()
    }

    /// Writes the frame directly to an async writer.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        ensure!(
            self.payload.len() <= MAX_FRAME_PAYLOAD,
            "AnyTLS frame payload exceeds u16::MAX ({})",
            self.payload.len()
        );
        if self.payload.is_empty() {
            let mut header = [0u8; FRAME_HEADER_LEN];
            header[0] = self.cmd.as_u8();
            header[1..5].copy_from_slice(&self.stream_id.to_be_bytes());
            writer.write_all(&header).await?;
        } else {
            let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
            self.encode_into(&mut buf);
            writer.write_all(&buf).await?;
        }
        Ok(())
    }

    /// Reads a single frame from an async reader without over-reading past the frame boundary.
    /// Returns `Ok(None)` on clean EOF at a frame boundary.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Self>> {
        let mut header = [0u8; FRAME_HEADER_LEN];
        let mut read_so_far = 0usize;
        while read_so_far < FRAME_HEADER_LEN {
            let n = reader.read(&mut header[read_so_far..]).await?;
            if n == 0 {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated AnyTLS frame header",
                )
                .into());
            }
            read_so_far += n;
        }

        let cmd = FrameCommand::from_u8(header[0])?;
        let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;

        let payload = if len > 0 {
            let mut payload_buf = BytesMut::with_capacity(len);
            let mut limited = (&mut *reader).take(len as u64);
            while limited.limit() > 0 {
                let n = limited
                    .read_buf(&mut payload_buf)
                    .await
                    .context("read AnyTLS frame payload")?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated AnyTLS frame payload",
                    )
                    .into());
                }
            }
            payload_buf.freeze()
        } else {
            Bytes::new()
        };

        Ok(Some(Self {
            cmd,
            stream_id,
            payload,
        }))
    }

    /// Reads the next frame from a streaming 128 KiB `BytesMut` read buffer
    /// with zero extra payload copies.
    async fn read_streaming<R: AsyncRead + Unpin>(
        reader: &mut R,
        read_buf: &mut BytesMut,
    ) -> Result<Option<Self>> {
        loop {
            if read_buf.len() >= FRAME_HEADER_LEN {
                let cmd = FrameCommand::from_u8(read_buf[0])?;
                let stream_id =
                    u32::from_be_bytes([read_buf[1], read_buf[2], read_buf[3], read_buf[4]]);
                let len = u16::from_be_bytes([read_buf[5], read_buf[6]]) as usize;
                let total = FRAME_HEADER_LEN + len;
                if read_buf.len() >= total {
                    if cmd == FrameCommand::Waste {
                        read_buf.advance(total);
                        return Ok(Some(Self {
                            cmd,
                            stream_id,
                            payload: Bytes::new(),
                        }));
                    }
                    read_buf.advance(FRAME_HEADER_LEN);
                    let payload = if len > 0 {
                        read_buf.split_to(len).freeze()
                    } else {
                        Bytes::new()
                    };
                    return Ok(Some(Self {
                        cmd,
                        stream_id,
                        payload,
                    }));
                }
                let needed = total - read_buf.len();
                if read_buf.capacity() - read_buf.len() < needed.max(4096) {
                    read_buf.reserve(needed.max(READER_BUF_CAP));
                }
            } else if read_buf.capacity() - read_buf.len() < 4096 {
                read_buf.reserve(READER_BUF_CAP);
            }

            let n = reader.read_buf(read_buf).await?;
            if n == 0 {
                if read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(
                    io::Error::new(io::ErrorKind::UnexpectedEof, "truncated AnyTLS frame").into(),
                );
            }
        }
    }
}

/// Encodes a 7-byte `CMD_FIN` frame directly into `Bytes`.
#[inline]
fn encode_fin_bytes(stream_id: u32) -> Bytes {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    hdr[0] = CMD_FIN;
    hdr[1..5].copy_from_slice(&stream_id.to_be_bytes());
    Bytes::copy_from_slice(&hdr)
}

/// Writes a batch of pre-framed `Bytes` chunks using `poll_write_vectored` when
/// supported by `writer`, falling back to a single coalesced `write_all` otherwise.
async fn write_all_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    chunks: &[Bytes],
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    if chunks.is_empty() {
        return Ok(());
    }
    if chunks.len() == 1 {
        return writer.write_all(&chunks[0]).await;
    }
    if !writer.is_write_vectored() {
        scratch.clear();
        let total: usize = chunks.iter().map(Bytes::len).sum();
        scratch.reserve(total);
        for c in chunks {
            scratch.extend_from_slice(c);
        }
        return writer.write_all(scratch).await;
    }

    let mut idx = 0usize;
    let mut off = 0usize;
    while idx < chunks.len() {
        let mut slices = [io::IoSlice::new(&[]); WRITER_BATCH_IOV];
        let mut count = 0usize;
        let mut i = idx;
        let mut o = off;
        while i < chunks.len() && count < slices.len() {
            let part = &chunks[i][o..];
            if !part.is_empty() {
                slices[count] = io::IoSlice::new(part);
                count += 1;
            }
            i += 1;
            o = 0;
        }
        if count == 0 {
            break;
        }
        let mut n = std::future::poll_fn(|cx| {
            Pin::new(&mut *writer).poll_write_vectored(cx, &slices[..count])
        })
        .await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write AnyTLS batch",
            ));
        }
        while n > 0 && idx < chunks.len() {
            let rem = chunks[idx].len() - off;
            if n >= rem {
                n -= rem;
                idx += 1;
                off = 0;
            } else {
                off += n;
                n = 0;
            }
        }
    }
    Ok(())
}

/// Parses `key=value\n` settings payload used by `CMD_SETTINGS` / `CMD_SERVER_SETTINGS`.
pub fn parse_settings_map(payload: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let text = String::from_utf8_lossy(payload);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    map
}

// ---------------------------------------------------------------------------
// SOCKS5 address encoding/decoding (CMD_SYN payload)
// ---------------------------------------------------------------------------

/// Encodes a `Target` into SOCKS5 address wire format:
/// `[atyp: u8][addr...][port: u16 BE]`.
pub fn encode_socks_addr(target: &Target) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32);
    match &target.host {
        Host::Ip(IpAddr::V4(v4)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
        Host::Name(domain) => {
            let domain = validate_domain(domain)?;
            ensure!(
                domain.len() <= 255,
                "domain name too long for SOCKS5 address"
            );
            buf.push(ATYP_DOMAIN);
            buf.push(domain.len() as u8);
            buf.extend_from_slice(domain.as_bytes());
        }
    }
    buf.extend_from_slice(&target.port.to_be_bytes());
    Ok(buf)
}

/// Decodes a SOCKS5 address from `buf`, returning `(Target, bytes_consumed)`.
pub fn decode_socks_addr(buf: &[u8]) -> Result<(Target, usize)> {
    ensure!(!buf.is_empty(), "empty SOCKS5 address in CMD_SYN");
    let atyp = buf[0];
    match atyp {
        ATYP_IPV4 => {
            ensure!(buf.len() >= 1 + 4 + 2, "truncated IPv4 address in CMD_SYN");
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((
                Target {
                    host: Host::Ip(IpAddr::V4(ip)),
                    port,
                },
                7,
            ))
        }
        ATYP_IPV6 => {
            ensure!(buf.len() >= 1 + 16 + 2, "truncated IPv6 address in CMD_SYN");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                Target {
                    host: Host::Ip(IpAddr::V6(ip)),
                    port,
                },
                19,
            ))
        }
        ATYP_DOMAIN => {
            ensure!(buf.len() >= 2, "truncated domain length in CMD_SYN");
            let len = buf[1] as usize;
            ensure!(
                buf.len() >= 2 + len + 2,
                "truncated domain address in CMD_SYN"
            );
            let raw_domain =
                std::str::from_utf8(&buf[2..2 + len]).context("non-UTF8 domain in CMD_SYN")?;
            let domain = validate_domain(raw_domain)?.to_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((
                Target {
                    host: Host::Name(domain),
                    port,
                },
                2 + len + 2,
            ))
        }
        other => bail!("unsupported SOCKS5 address type in CMD_SYN: {other:#x}"),
    }
}

// ---------------------------------------------------------------------------
// Multiplexed stream (AsyncRead + AsyncWrite)
// ---------------------------------------------------------------------------

/// A single multiplexed stream inside an `AnyTlsSession`.
pub struct AnyTlsStream {
    stream_id: u32,
    read_rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    write_tx: PollSender<Bytes>,
    write_slab: BytesMut,
    spare_slab: BytesMut,
    shared: Arc<SessionShared>,
    closed: bool,
}

impl AnyTlsStream {
    fn new(
        stream_id: u32,
        read_rx: mpsc::Receiver<Bytes>,
        write_tx: mpsc::Sender<Bytes>,
        shared: Arc<SessionShared>,
    ) -> Self {
        Self {
            stream_id,
            read_rx,
            read_buf: Bytes::new(),
            write_tx: PollSender::new(write_tx),
            write_slab: BytesMut::new(),
            spare_slab: BytesMut::new(),
            shared,
            closed: false,
        }
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(n));
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        } else {
            // Loop past any 0-length `CMD_PSH` chunks so we never report spurious EOF.
            loop {
                match self.read_rx.poll_recv(cx) {
                    Poll::Ready(Some(mut chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let n = chunk.len().min(buf.remaining());
                        buf.put_slice(&chunk.split_to(n));
                        if !chunk.is_empty() {
                            self.read_buf = chunk;
                            return Poll::Ready(Ok(()));
                        }
                        break;
                    }
                    Poll::Ready(None) => return Poll::Ready(Ok(())), // True EOF
                    Poll::Pending => return Poll::Pending,
                }
            }
        }

        // Opportunistically drain any additional immediately-ready chunks while `buf` has space.
        while buf.remaining() > 0 {
            match self.read_rx.try_recv() {
                Ok(mut chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk.split_to(n));
                    if !chunk.is_empty() {
                        self.read_buf = chunk;
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.write_tx.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS session closed",
                )));
            }
        }

        let n = buf.len().min(DEFAULT_CHUNK_SIZE);
        let frame_len = FRAME_HEADER_LEN + n;
        if this.write_slab.capacity() < frame_len {
            std::mem::swap(&mut this.write_slab, &mut this.spare_slab);
            if this.write_slab.capacity() < frame_len {
                this.write_slab.reserve(WRITE_SLAB_CAP.max(frame_len));
            }
        }
        this.write_slab.put_u8(CMD_PSH);
        this.write_slab.put_u32(this.stream_id);
        this.write_slab.put_u16(n as u16);
        this.write_slab.put_slice(&buf[..n]);
        let encoded = this.write_slab.split().freeze();

        if this.write_tx.send_item(encoded).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut().write_tx.abort_send();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Ok(()));
        }
        match this.write_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.closed = true;
                let _ = this.write_tx.send_item(encode_fin_bytes(this.stream_id));
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.closed = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.write_tx.abort_send();
        if !self.closed {
            self.closed = true;
            if let Some(tx) = self.write_tx.get_ref() {
                let _ = tx.try_send(encode_fin_bytes(self.stream_id));
            }
        }
        if let Ok(mut streams) = self.shared.streams.lock() {
            streams.remove(&self.stream_id);
        }
    }
}

// ---------------------------------------------------------------------------
// Multiplexed session
// ---------------------------------------------------------------------------

struct SessionShared {
    streams: Mutex<HashMap<u32, mpsc::Sender<Bytes>>>,
    syn_acks: Mutex<HashMap<u32, oneshot::Sender<Result<()>>>>,
    padding: RwLock<Arc<PaddingScheme>>,
    peer_version: AtomicU32,
    closed: AtomicBool,
    /// Set lazily on hot-path frame I/O (no `clock_gettime` per batch) and
    /// sampled by `idle_duration()` on reaper ticks.
    active: AtomicBool,
    last_active_ms: AtomicU64,
    created_at: Instant,
}

impl SessionShared {
    fn new(padding: Arc<PaddingScheme>) -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            syn_acks: Mutex::new(HashMap::new()),
            padding: RwLock::new(padding),
            peer_version: AtomicU32::new(PROTOCOL_VERSION as u32),
            closed: AtomicBool::new(false),
            active: AtomicBool::new(false),
            last_active_ms: AtomicU64::new(0),
            created_at: Instant::now(),
        }
    }

    #[inline]
    fn mark_active(&self) {
        if !self.active.load(Ordering::Relaxed) {
            self.active.store(true, Ordering::Relaxed);
        }
    }

    fn idle_duration(&self) -> Duration {
        let now_ms = self.created_at.elapsed().as_millis() as u64;
        if self.active.swap(false, Ordering::AcqRel) {
            self.last_active_ms.store(now_ms, Ordering::Relaxed);
            return Duration::ZERO;
        }
        let last_ms = self.last_active_ms.load(Ordering::Relaxed);
        Duration::from_millis(now_ms.saturating_sub(last_ms))
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.streams.lock().unwrap().clear();
        let mut acks = self.syn_acks.lock().unwrap();
        for (_, tx) in acks.drain() {
            let _ = tx.send(Err(anyhow::anyhow!("AnyTLS session closed")));
        }
    }
}

/// A multiplexed AnyTLS session running over an underlying TLS (or duplex) stream.
pub struct AnyTlsSession {
    is_client: bool,
    next_stream_id: AtomicU32,
    write_tx: mpsc::Sender<Bytes>,
    accept_rx: Mutex<Option<mpsc::Receiver<(Target, AnyTlsStream)>>>,
    shared: Arc<SessionShared>,
}

impl AnyTlsSession {
    /// Spawns a new client-side AnyTLS session over `transport`.
    pub fn new_client<S>(transport: S, padding: Arc<PaddingScheme>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(transport, true, padding, None)
    }

    /// Spawns a new server-side AnyTLS session over `transport`.
    pub fn new_server<S>(transport: S, padding: Arc<PaddingScheme>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_CHANNEL_CAP);
        Self::spawn(transport, false, padding, Some((accept_tx, accept_rx)))
    }

    fn spawn<S>(
        transport: S,
        is_client: bool,
        padding: Arc<PaddingScheme>,
        accept_pair: Option<(
            mpsc::Sender<(Target, AnyTlsStream)>,
            mpsc::Receiver<(Target, AnyTlsStream)>,
        )>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(transport);
        let (write_tx, mut write_rx) = mpsc::channel::<Bytes>(WRITER_CHANNEL_CAP);
        let shared = Arc::new(SessionShared::new(padding));

        let (accept_tx, accept_rx) = match accept_pair {
            Some((tx, rx)) => (Some(tx), Some(rx)),
            None => (None, None),
        };

        // Writer task: applies initial padding rules while `!padding_done`, then
        // drains pre-framed `Bytes` chunks and writes via `poll_write_vectored`
        // with zero second copy.
        let writer_shared = shared.clone();
        tokio::spawn(async move {
            let mut pkt_index: usize = 0;
            let mut padding_done = false;
            let mut rng = FastRng::from_entropy();
            let mut batch: Vec<Bytes> = Vec::with_capacity(WRITER_BATCH_IOV);
            let mut fallback_scratch = Vec::new();
            let mut waste_scratch = Vec::new();

            while let Some(first_frame) = write_rx.recv().await {
                batch.clear();
                let mut batch_bytes = 0usize;
                let mut frame = first_frame;
                let mut write_failed = false;
                writer_shared.mark_active();

                loop {
                    if padding_done {
                        batch_bytes += frame.len();
                        batch.push(frame);
                    } else {
                        let scheme = writer_shared.padding.read().unwrap().clone();
                        if pkt_index >= scheme.stop {
                            padding_done = true;
                            batch_bytes += frame.len();
                            batch.push(frame);
                        } else {
                            let cur_idx = pkt_index;
                            pkt_index += 1;
                            if pkt_index >= scheme.stop {
                                padding_done = true;
                            }
                            if let Some(elements) = scheme.rules.get(&cur_idx) {
                                if !batch.is_empty() {
                                    if write_all_vectored(
                                        &mut writer,
                                        &batch,
                                        &mut fallback_scratch,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        write_failed = true;
                                        break;
                                    }
                                    batch.clear();
                                    batch_bytes = 0;
                                }
                                if write_padded_data(
                                    &mut writer,
                                    &frame,
                                    elements,
                                    &mut rng,
                                    &mut waste_scratch,
                                )
                                .await
                                .is_err()
                                {
                                    write_failed = true;
                                    break;
                                }
                            } else {
                                batch_bytes += frame.len();
                                batch.push(frame);
                            }
                        }
                    }

                    if batch_bytes >= WRITER_BATCH_CAP || batch.len() >= WRITER_BATCH_IOV {
                        break;
                    }
                    match write_rx.try_recv() {
                        Ok(next_frame) => frame = next_frame,
                        Err(_) => break,
                    }
                }

                if !write_failed
                    && !batch.is_empty()
                    && write_all_vectored(&mut writer, &batch, &mut fallback_scratch)
                        .await
                        .is_err()
                {
                    write_failed = true;
                }
                if write_failed || writer.flush().await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            writer_shared.mark_closed();
        });

        // Reader task: single 128 KiB `BytesMut` streaming reader demultiplexing
        // frames with zero extra payload copy.
        // Holds a WeakSender so dropping AnyTlsSession (and all AnyTlsStreams)
        // closes write_rx, allowing the writer task to shut down cleanly.
        let reader_shared = shared.clone();
        let reader_write_tx = write_tx.downgrade();
        tokio::spawn(async move {
            let mut read_buf = BytesMut::with_capacity(READER_BUF_CAP);
            let mut last_stream: Option<(u32, mpsc::Sender<Bytes>)> = None;
            loop {
                let frame = match Frame::read_streaming(&mut reader, &mut read_buf).await {
                    Ok(Some(f)) => f,
                    Ok(None) | Err(_) => break,
                };
                reader_shared.mark_active();

                match frame.cmd {
                    FrameCommand::Waste => {
                        // Padding waste: discard.
                    }
                    FrameCommand::Syn => {
                        if is_client {
                            continue;
                        }
                        let Some(strong_tx) = reader_write_tx.upgrade() else {
                            break;
                        };
                        match decode_socks_addr(&frame.payload) {
                            Ok((target, consumed)) => {
                                let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAP);
                                if consumed < frame.payload.len() {
                                    let _ = tx.try_send(frame.payload.slice(consumed..));
                                }
                                if last_stream
                                    .as_ref()
                                    .is_some_and(|(id, _)| *id == frame.stream_id)
                                {
                                    last_stream = None;
                                }
                                reader_shared
                                    .streams
                                    .lock()
                                    .unwrap()
                                    .insert(frame.stream_id, tx);

                                let stream = AnyTlsStream::new(
                                    frame.stream_id,
                                    rx,
                                    strong_tx.clone(),
                                    Arc::clone(&reader_shared),
                                );

                                if reader_shared.peer_version.load(Ordering::Relaxed) >= 2 {
                                    let _ = strong_tx
                                        .send(Frame::syn_ack(frame.stream_id, None).encode_bytes())
                                        .await;
                                }

                                if let Some(ref atx) = accept_tx {
                                    if atx.send((target, stream)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                if reader_shared.peer_version.load(Ordering::Relaxed) >= 2 {
                                    let _ = strong_tx
                                        .send(
                                            Frame::syn_ack(frame.stream_id, Some(&e.to_string()))
                                                .encode_bytes(),
                                        )
                                        .await;
                                }
                                let _ = strong_tx.send(encode_fin_bytes(frame.stream_id)).await;
                            }
                        }
                    }
                    FrameCommand::SynAck => {
                        if let Some(tx) = reader_shared
                            .syn_acks
                            .lock()
                            .unwrap()
                            .remove(&frame.stream_id)
                        {
                            if frame.payload.is_empty() {
                                let _ = tx.send(Ok(()));
                            } else {
                                let msg = String::from_utf8_lossy(&frame.payload).into_owned();
                                let _ = tx.send(Err(anyhow::anyhow!("AnyTLS SYNACK error: {msg}")));
                            }
                        }
                    }
                    FrameCommand::Psh => {
                        if frame.payload.is_empty() {
                            continue;
                        }
                        let cached_hit = last_stream
                            .as_ref()
                            .is_some_and(|(id, _)| *id == frame.stream_id);
                        if cached_hit {
                            let send_err = {
                                let (_, tx) = last_stream.as_ref().unwrap();
                                tx.send(frame.payload).await.is_err()
                            };
                            if send_err {
                                last_stream = None;
                                reader_shared
                                    .streams
                                    .lock()
                                    .unwrap()
                                    .remove(&frame.stream_id);
                            }
                        } else {
                            let tx = reader_shared
                                .streams
                                .lock()
                                .unwrap()
                                .get(&frame.stream_id)
                                .cloned();
                            if let Some(tx) = tx {
                                if tx.send(frame.payload).await.is_err() {
                                    reader_shared
                                        .streams
                                        .lock()
                                        .unwrap()
                                        .remove(&frame.stream_id);
                                } else {
                                    last_stream = Some((frame.stream_id, tx));
                                }
                            }
                        }
                    }
                    FrameCommand::Fin => {
                        if last_stream
                            .as_ref()
                            .is_some_and(|(id, _)| *id == frame.stream_id)
                        {
                            last_stream = None;
                        }
                        reader_shared
                            .streams
                            .lock()
                            .unwrap()
                            .remove(&frame.stream_id);
                    }
                    FrameCommand::Settings => {
                        let settings = parse_settings_map(&frame.payload);
                        if let Some(v) = settings.get("v").and_then(|s| s.parse::<u32>().ok()) {
                            reader_shared.peer_version.store(v, Ordering::Relaxed);
                        }
                        if !is_client {
                            if let Some(strong_tx) = reader_write_tx.upgrade() {
                                let server_scheme = reader_shared.padding.read().unwrap().clone();
                                let client_md5 = settings
                                    .get("padding-md5")
                                    .map(String::as_str)
                                    .unwrap_or("");
                                if client_md5 != server_scheme.md5_hex() {
                                    let _ = strong_tx
                                        .send(
                                            Frame::update_padding_scheme(&server_scheme)
                                                .encode_bytes(),
                                        )
                                        .await;
                                }
                                let v_str = PROTOCOL_VERSION.to_string();
                                let _ = strong_tx
                                    .send(Frame::server_settings(&[("v", &v_str)]).encode_bytes())
                                    .await;
                            }
                        }
                    }
                    FrameCommand::ServerSettings => {
                        let settings = parse_settings_map(&frame.payload);
                        if let Some(v) = settings.get("v").and_then(|s| s.parse::<u32>().ok()) {
                            reader_shared.peer_version.store(v, Ordering::Relaxed);
                        }
                    }
                    FrameCommand::UpdatePaddingScheme => {
                        if let Ok(text) = std::str::from_utf8(&frame.payload) {
                            if let Ok(new_scheme) = PaddingScheme::parse_str(text) {
                                *reader_shared.padding.write().unwrap() = Arc::new(new_scheme);
                            }
                        }
                    }
                    FrameCommand::Heartbeat => {
                        if !is_client {
                            if let Some(strong_tx) = reader_write_tx.upgrade() {
                                let _ = strong_tx.send(Frame::heartbeat().encode_bytes()).await;
                            }
                        }
                    }
                    FrameCommand::Alert => {
                        let msg = String::from_utf8_lossy(&frame.payload);
                        crate::log::warn("proxy/anytls", &format!("received alert: {msg}"));
                        break;
                    }
                }
            }
            drop(last_stream);
            reader_shared.mark_closed();
        });

        Self {
            is_client,
            next_stream_id: AtomicU32::new(1),
            write_tx,
            accept_rx: Mutex::new(accept_rx),
            shared,
        }
    }

    /// Sends the initial client `CMD_SETTINGS` frame.
    pub async fn send_client_settings(&self) -> Result<()> {
        let md5 = self.shared.padding.read().unwrap().md5_hex();
        let v_str = PROTOCOL_VERSION.to_string();
        let frame = Frame::settings(&[("v", &v_str), ("client", "xrust"), ("padding-md5", &md5)]);
        self.write_tx
            .send(frame.encode_bytes())
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS session closed"))
    }

    /// Sends a `CMD_HEARTBEAT` frame to keep the session alive.
    pub async fn send_heartbeat(&self) -> Result<()> {
        self.write_tx
            .send(Frame::heartbeat().encode_bytes())
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS session closed"))
    }

    /// Opens a new outbound multiplexed stream to `target` (client-side).
    pub async fn open_stream(&self, target: &Target) -> Result<AnyTlsStream> {
        struct PendingStreamGuard<'a> {
            shared: &'a SessionShared,
            stream_id: u32,
            has_syn_ack: bool,
            armed: bool,
        }

        impl Drop for PendingStreamGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    if let Ok(mut streams) = self.shared.streams.lock() {
                        streams.remove(&self.stream_id);
                    }
                    if self.has_syn_ack {
                        if let Ok(mut acks) = self.shared.syn_acks.lock() {
                            acks.remove(&self.stream_id);
                        }
                    }
                }
            }
        }

        ensure!(
            self.is_client,
            "open_stream is only valid on client sessions"
        );
        ensure!(!self.is_closed(), "AnyTLS session is closed");

        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let addr_bytes = encode_socks_addr(target)?;

        let wait_syn_ack = self.shared.peer_version.load(Ordering::Relaxed) >= 2;
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAP);
        self.shared.streams.lock().unwrap().insert(stream_id, tx);

        let ack_rx = if wait_syn_ack {
            let (ack_tx, ack_rx) = oneshot::channel();
            self.shared
                .syn_acks
                .lock()
                .unwrap()
                .insert(stream_id, ack_tx);
            Some(ack_rx)
        } else {
            None
        };

        let mut guard = PendingStreamGuard {
            shared: &self.shared,
            stream_id,
            has_syn_ack: wait_syn_ack,
            armed: true,
        };

        if self
            .write_tx
            .send(Frame::syn(stream_id, addr_bytes).encode_bytes())
            .await
            .is_err()
        {
            bail!("AnyTLS session closed before SYN could be sent");
        }

        // Wait for SYNACK when talking to a v2+ server.
        if let Some(ack_rx) = ack_rx {
            if self.shared.peer_version.load(Ordering::Relaxed) >= 2 {
                match ack_rx.await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => bail!("AnyTLS session closed while waiting for SYNACK"),
                }
            } else {
                // Peer downgraded to v1 while SYN was queued; remove unused entry.
                self.shared.syn_acks.lock().unwrap().remove(&stream_id);
            }
        }

        guard.armed = false;
        Ok(AnyTlsStream::new(
            stream_id,
            rx,
            self.write_tx.clone(),
            Arc::clone(&self.shared),
        ))
    }

    /// Takes the server-side stream acceptor channel (can be called once).
    pub fn take_accept_rx(&self) -> Option<mpsc::Receiver<(Target, AnyTlsStream)>> {
        self.accept_rx.lock().unwrap().take()
    }

    /// Returns true if the underlying session has terminated.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Returns the number of currently active multiplexed streams.
    pub fn active_streams(&self) -> usize {
        self.shared.streams.lock().unwrap().len()
    }

    /// Returns how long since the last frame was sent or received.
    pub fn idle_duration(&self) -> Duration {
        self.shared.idle_duration()
    }

    /// Returns the currently active padding scheme.
    pub fn padding_scheme(&self) -> Arc<PaddingScheme> {
        self.shared.padding.read().unwrap().clone()
    }
}

// ---------------------------------------------------------------------------
// Inbound handler
// ---------------------------------------------------------------------------

/// AnyTLS inbound authenticator and session factory.
pub struct AnyTlsInbound {
    config: Arc<AnyTlsInboundConfig>,
    user_hashes: Vec<([u8; 32], String)>,
    padding: Arc<PaddingScheme>,
}

impl AnyTlsInbound {
    pub fn new(config: AnyTlsInboundConfig) -> Result<Self> {
        let padding = if config.padding_scheme.is_empty() {
            PaddingScheme::default_scheme()
        } else {
            PaddingScheme::parse(&config.padding_scheme)?
        };
        let user_hashes = config
            .users
            .iter()
            .map(|u| (u.password_hash(), u.name.clone()))
            .collect();
        Ok(Self {
            config: Arc::new(config),
            user_hashes,
            padding: Arc::new(padding),
        })
    }

    pub fn config(&self) -> &AnyTlsInboundConfig {
        &self.config
    }

    pub fn padding_scheme(&self) -> &Arc<PaddingScheme> {
        &self.padding
    }

    /// Authenticates an incoming TLS-terminated stream and upgrades it into
    /// a multiplexed server-side `AnyTlsSession`.
    ///
    /// Returns `(authenticated_user_name, session)`.
    pub async fn accept<S>(&self, mut stream: S) -> Result<(String, AnyTlsSession)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let user_name = read_and_verify_auth_hashed(&mut stream, &self.user_hashes)
            .await?
            .to_owned();
        let session = AnyTlsSession::new_server(stream, self.padding.clone());
        Ok((user_name, session))
    }
}

// ---------------------------------------------------------------------------
// Outbound client session pool
// ---------------------------------------------------------------------------

struct PoolInner {
    config: AnyTlsOutboundConfig,
    sessions: Mutex<Vec<Arc<AnyTlsSession>>>,
    reaper_running: AtomicBool,
}

impl PoolInner {
    fn cleanup_locked(config: &AnyTlsOutboundConfig, sessions: &mut Vec<Arc<AnyTlsSession>>) {
        let timeout = config.idle_timeout();
        let min_idle = config.min_idle_session;

        // First drop all closed sessions.
        sessions.retain(|s| !s.is_closed());

        // Count idle sessions and evict expired ones beyond min_idle.
        let mut kept_idle = 0usize;
        sessions.retain(|s| {
            if s.active_streams() > 0 {
                return true;
            }
            if s.idle_duration() < timeout || kept_idle < min_idle {
                kept_idle += 1;
                true
            } else {
                false
            }
        });
    }

    fn cleanup_idle(&self) {
        let mut sessions = self.sessions.lock().unwrap();
        Self::cleanup_locked(&self.config, &mut sessions);
    }

    /// Runs idle cleanup under `sessions.lock()` and clears `reaper_running`
    /// atomically under the same lock when the pool becomes empty, preventing
    /// any lost-wakeup race with concurrent `acquire_or_dial()` insertions.
    fn cleanup_idle_and_stop_if_empty(&self) -> bool {
        let mut sessions = self.sessions.lock().unwrap();
        Self::cleanup_locked(&self.config, &mut sessions);
        if sessions.is_empty() {
            self.reaper_running.store(false, Ordering::Release);
            true
        } else {
            false
        }
    }

    fn pick_best_session(&self) -> Option<Arc<AnyTlsSession>> {
        let sessions = self.sessions.lock().unwrap();
        sessions
            .iter()
            .filter(|s| !s.is_closed())
            .min_by_key(|s| s.active_streams())
            .cloned()
    }
}

/// Reusable AnyTLS client session pool with idle timeout & eviction.
pub struct AnyTlsClientPool {
    inner: Arc<PoolInner>,
    padding: Arc<PaddingScheme>,
    dial_lock: tokio::sync::Mutex<()>,
}

impl AnyTlsClientPool {
    pub fn new(config: AnyTlsOutboundConfig) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                config,
                sessions: Mutex::new(Vec::new()),
                reaper_running: AtomicBool::new(false),
            }),
            padding: Arc::new(PaddingScheme::default_scheme()),
            dial_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn config(&self) -> &AnyTlsOutboundConfig {
        &self.inner.config
    }

    fn spawn_reaper_on(weak: Weak<PoolInner>, period: Duration, handle: &tokio::runtime::Handle) {
        handle.spawn(async move {
            let mut interval = tokio::time::interval_at(Instant::now() + period, period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                let empty = inner.cleanup_idle_and_stop_if_empty();
                drop(inner);
                if empty {
                    break;
                }
            }
        });
    }

    /// Evicts closed sessions and idle sessions older than `idle_session_timeout`,
    /// preserving at least `min_idle_session` healthy idle sessions.
    pub fn cleanup_idle(&self) {
        self.inner.cleanup_idle();
    }

    /// Returns the number of live sessions currently held in the pool.
    pub fn pool_size(&self) -> usize {
        let mut sessions = self.inner.sessions.lock().unwrap();
        sessions.retain(|s| !s.is_closed());
        sessions.len()
    }

    /// Acquires an existing healthy session from the pool or dials a new one
    /// using `dial`, performing the AnyTLS auth handshake and `CMD_SETTINGS`.
    pub async fn acquire_or_dial<F, Fut, S>(&self, dial: F) -> Result<Arc<AnyTlsSession>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<S>>,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.cleanup_idle();

        // Prefer an existing healthy session with the fewest active streams.
        if let Some(best) = self.inner.pick_best_session() {
            return Ok(best);
        }

        // Single-flight cold-start dial gate so N concurrent callers on an empty
        // pool do not stampede N separate TLS connections.
        let _dial_guard = self.dial_lock.lock().await;

        // Re-check after acquiring the dial gate in case another caller just
        // established a healthy session.
        if let Some(best) = self.inner.pick_best_session() {
            return Ok(best);
        }

        // Dial a fresh TLS transport and perform the AnyTLS handshake.
        let mut transport = dial().await?;
        let mut rng = FastRng::from_entropy();
        let pad_len = rng.range_inclusive(30, 60) as u16;
        write_auth_header(&mut transport, &self.inner.config.password, pad_len).await?;
        transport.flush().await?;

        let session = Arc::new(AnyTlsSession::new_client(transport, self.padding.clone()));
        session.send_client_settings().await?;

        let handle = tokio::runtime::Handle::try_current().ok();
        let should_spawn_reaper = {
            let mut sessions = self.inner.sessions.lock().unwrap();
            sessions.push(session.clone());
            handle.is_some() && !self.inner.reaper_running.swap(true, Ordering::AcqRel)
        };
        if should_spawn_reaper {
            if let Some(handle) = handle {
                Self::spawn_reaper_on(
                    Arc::downgrade(&self.inner),
                    self.inner.config.idle_check_interval(),
                    &handle,
                );
            }
        }
        Ok(session)
    }

    /// Opens a multiplexed stream to `target`, reusing a pooled session when
    /// available or dialling a new TLS transport via `dial`.
    pub async fn open_stream<F, Fut, S>(&self, target: &Target, dial: F) -> Result<AnyTlsStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<S>>,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = self.acquire_or_dial(dial).await?;
        session.open_stream(target).await
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn auth_header_encode_decode_and_verify() {
        let users = vec![
            AnyTlsUser {
                name: "alice".into(),
                password: "secret-password-1".into(),
            },
            AnyTlsUser {
                name: "bob".into(),
                password: "secret-password-2".into(),
            },
        ];

        // Valid user
        let encoded = encode_auth_header("secret-password-2", 42);
        assert_eq!(encoded.len(), 32 + 2 + 42);
        let mut cursor = io::Cursor::new(encoded);
        let matched = read_and_verify_auth(&mut cursor, &users).await.unwrap();
        assert_eq!(matched.name, "bob");

        // Wrong password
        let bad = encode_auth_header("wrong-password", 10);
        let mut cursor = io::Cursor::new(bad);
        assert!(read_and_verify_auth(&mut cursor, &users).await.is_err());

        // Truncated header
        let mut cursor = io::Cursor::new(vec![0u8; 20]);
        assert!(read_and_verify_auth(&mut cursor, &users).await.is_err());
    }

    #[test]
    fn padding_scheme_parse_and_execute() {
        let scheme = PaddingScheme::default_scheme();
        assert_eq!(scheme.stop, 8);
        assert_eq!(scheme.md5_hex().len(), 32);

        let custom = PaddingScheme::parse_str("stop=2\n0=30-30\n1=100-100,c,200-200\n").unwrap();
        assert_eq!(custom.stop, 2);
        assert_eq!(custom.rules.len(), 2);

        let mut rng = FastRng::from_seed(12345);
        let actions0 = custom.generate_actions(0, &mut rng).unwrap();
        assert_eq!(actions0, vec![PaddingAction::TargetSize(30)]);
        let actions1 = custom.generate_actions(1, &mut rng).unwrap();
        assert_eq!(
            actions1,
            vec![
                PaddingAction::TargetSize(100),
                PaddingAction::CheckMark,
                PaddingAction::TargetSize(200),
            ]
        );
        assert!(custom.generate_actions(2, &mut rng).is_none());

        // Apply padding: 40 bytes of data with TargetSize(100), CheckMark, TargetSize(200).
        // Should emit 40 bytes data + 60 bytes waste frame, then stop at CheckMark.
        let data = vec![0xABu8; 40];
        let chunks = apply_padding(&data, &actions1);
        assert_eq!(chunks.len(), 2);
        assert!(!chunks[0].0);
        assert_eq!(chunks[0].1.len(), 40);
        assert!(chunks[1].0);
        assert_eq!(chunks[1].1.len(), 60);
        assert_eq!(chunks[1].1[0], CMD_WASTE);

        // Invalid range start > end
        assert!(PaddingScheme::parse_str("stop=1\n0=500-100\n").is_err());
    }

    #[tokio::test]
    async fn frame_roundtrip_all_commands() {
        let frames = vec![
            Frame::waste(12),
            Frame::syn(1, b"\x01\x7f\x00\x00\x01\x01\xbb".as_slice()),
            Frame::psh(1, b"hello world".as_slice()),
            Frame::fin(1),
            Frame::settings(&[("v", "2"), ("client", "xrust")]),
            Frame::alert("test alert"),
            Frame::update_padding_scheme(&PaddingScheme::default_scheme()),
            Frame::syn_ack(1, None),
            Frame::heartbeat(),
            Frame::server_settings(&[("v", "2")]),
        ];

        let mut wire = Vec::new();
        for f in &frames {
            f.write_to(&mut wire).await.unwrap();
        }

        let mut cursor = io::Cursor::new(wire);
        for expected in &frames {
            let decoded = Frame::read_from(&mut cursor).await.unwrap().unwrap();
            assert_eq!(&decoded, expected);
        }
        assert!(Frame::read_from(&mut cursor).await.unwrap().is_none());
    }

    #[test]
    fn socks_addr_encode_decode_roundtrip() {
        let targets = vec![
            Target {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                port: 443,
            },
            Target {
                host: Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                port: 8443,
            },
            Target {
                host: Host::Name("example.com".into()),
                port: 80,
            },
        ];

        for target in targets {
            let encoded = encode_socks_addr(&target).unwrap();
            let (decoded, consumed) = decode_socks_addr(&encoded).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(consumed, encoded.len());
        }
    }

    #[tokio::test]
    async fn roundtrip_stream_mux_over_duplex() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let inbound = AnyTlsInbound::new(AnyTlsInboundConfig {
            listen: None,
            port: 0,
            users: vec![AnyTlsUser {
                name: "tester".into(),
                password: "mux-password".into(),
            }],
            padding_scheme: vec!["stop=2".into(), "0=30-30".into(), "1=64-128".into()],
        })
        .unwrap();

        let server_task = tokio::spawn(async move {
            let (user_name, session) = inbound.accept(server_io).await.unwrap();
            assert_eq!(user_name, "tester");
            let mut accept_rx = session.take_accept_rx().unwrap();

            // Echo two concurrent streams.
            for _ in 0..2 {
                let (target, mut stream) = accept_rx.recv().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap();
                    let mut reply = format!("{}:", target.port).into_bytes();
                    reply.extend_from_slice(&buf[..n]);
                    stream.write_all(&reply).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
            // Keep session alive until client closes.
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let pool = AnyTlsClientPool::new(AnyTlsOutboundConfig {
            server: "127.0.0.1".into(),
            port: 443,
            password: "mux-password".into(),
            idle_session_check_interval: 30,
            idle_session_timeout: 30,
            min_idle_session: 1,
        });

        let mut client_io_opt = Some(client_io);

        let target1 = Target {
            host: Host::Name("one.example.com".into()),
            port: 8080,
        };
        let mut s1 = pool
            .open_stream(&target1, || {
                let io = client_io_opt.take().unwrap();
                async move { Ok(io) }
            })
            .await
            .unwrap();

        // Second stream should reuse the pooled session without calling dial.
        let target2 = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            port: 9090,
        };
        let mut s2 = pool
            .open_stream(&target2, || async move {
                Err::<tokio::io::DuplexStream, _>(anyhow::anyhow!("should reuse pooled session"))
            })
            .await
            .unwrap();

        assert_eq!(pool.pool_size(), 1);

        s1.write_all(b"ping-1").await.unwrap();
        s2.write_all(b"ping-2").await.unwrap();

        let mut out1 = Vec::new();
        s1.read_to_end(&mut out1).await.unwrap();
        assert_eq!(out1, b"8080:ping-1");

        let mut out2 = Vec::new();
        s2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(out2, b"9090:ping-2");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn bulk_transfer_backpressure_and_encode_into() {
        fn assert_send_unpin<T: Send + Unpin + 'static>() {}
        assert_send_unpin::<AnyTlsStream>();

        let frame = Frame::psh(7, b"batch-test".as_slice());
        let mut encoded = Vec::new();
        frame.encode_into(&mut encoded);
        assert_eq!(encoded, frame.encode());

        // Small duplex buffer forces writer channel backpressure (slow-path reserve_owned).
        let (client_io, server_io) = tokio::io::duplex(8 * 1024);
        let inbound = AnyTlsInbound::new(AnyTlsInboundConfig {
            listen: None,
            port: 0,
            users: vec![AnyTlsUser {
                name: "bulk".into(),
                password: "bulk-password".into(),
            }],
            padding_scheme: vec!["stop=2".into(), "0=30-30".into(), "1=64-128".into()],
        })
        .unwrap();

        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let server_task = tokio::spawn(async move {
            let (_user, session) = inbound.accept(server_io).await.unwrap();
            let mut accept_rx = session.take_accept_rx().unwrap();
            let (_target, mut stream) = accept_rx.recv().await.unwrap();
            let mut received = Vec::with_capacity(expected.len());
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
        });

        let pool = AnyTlsClientPool::new(AnyTlsOutboundConfig {
            server: "127.0.0.1".into(),
            port: 443,
            password: "bulk-password".into(),
            idle_session_check_interval: 30,
            idle_session_timeout: 30,
            min_idle_session: 1,
        });
        let mut client_io_opt = Some(client_io);
        let target = Target {
            host: Host::Name("bulk.example.com".into()),
            port: 443,
        };
        let mut stream = pool
            .open_stream(&target, || {
                let io = client_io_opt.take().unwrap();
                async move { Ok(io) }
            })
            .await
            .unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn auth_header_stack_drain_handles_zero_and_large_padding() {
        let users = vec![AnyTlsUser {
            name: "alice".into(),
            password: "pad-password".into(),
        }];

        // Zero padding.
        let zero = encode_auth_header("pad-password", 0);
        let mut cursor = io::Cursor::new(zero);
        assert_eq!(
            read_and_verify_auth(&mut cursor, &users)
                .await
                .unwrap()
                .name,
            "alice"
        );

        // Large padding (> 1024-byte stack chunk) exercises the multi-chunk loop.
        let large = encode_auth_header("pad-password", 4096);
        assert_eq!(large.len(), 34 + 4096);
        let mut cursor = io::Cursor::new(large);
        assert_eq!(
            read_and_verify_auth(&mut cursor, &users)
                .await
                .unwrap()
                .name,
            "alice"
        );

        // Truncated padding fails cleanly.
        let mut truncated = encode_auth_header("pad-password", 2048);
        truncated.truncate(34 + 1500);
        let mut cursor = io::Cursor::new(truncated);
        assert!(read_and_verify_auth(&mut cursor, &users).await.is_err());
    }

    #[tokio::test]
    async fn stream_drop_cleans_session_streams_without_peer_fin() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let client_session =
            AnyTlsSession::new_client(client_io, Arc::new(PaddingScheme::default_scheme()));
        let server_session =
            AnyTlsSession::new_server(server_io, Arc::new(PaddingScheme::default_scheme()));
        let mut accept_rx = server_session.take_accept_rx().unwrap();

        let target = Target {
            host: Host::Name("drop-test.example".into()),
            port: 443,
        };
        let stream = client_session.open_stream(&target).await.unwrap();
        let (_t, _server_stream) = accept_rx.recv().await.unwrap();
        assert_eq!(client_session.active_streams(), 1);

        // Dropping client stream must remove its entry immediately even before
        // any peer FIN arrives.
        drop(stream);
        assert_eq!(client_session.active_streams(), 0);
    }

    #[tokio::test]
    async fn open_stream_v1_no_syn_ack_leak_and_v2_cancellation_cleans_maps() {
        // v1 peer: open_stream must never insert into syn_acks.
        let (client_io, _server_io) = tokio::io::duplex(16 * 1024);
        let v1_session =
            AnyTlsSession::new_client(client_io, Arc::new(PaddingScheme::default_scheme()));
        v1_session.shared.peer_version.store(1, Ordering::Relaxed);
        let target = Target {
            host: Host::Name("v1.example".into()),
            port: 80,
        };
        let stream = v1_session.open_stream(&target).await.unwrap();
        assert!(v1_session.shared.syn_acks.lock().unwrap().is_empty());
        assert_eq!(v1_session.active_streams(), 1);
        drop(stream);
        assert_eq!(v1_session.active_streams(), 0);

        // v2 peer that never replies with SYNACK: cancelling open_stream must
        // clean both `streams` and `syn_acks`.
        let (client_io2, _silent_server_io) = tokio::io::duplex(16 * 1024);
        let v2_session =
            AnyTlsSession::new_client(client_io2, Arc::new(PaddingScheme::default_scheme()));
        let res =
            tokio::time::timeout(Duration::from_millis(25), v2_session.open_stream(&target)).await;
        assert!(
            res.is_err(),
            "open_stream should time out waiting for SYNACK"
        );
        assert_eq!(v2_session.active_streams(), 0);
        assert!(v2_session.shared.syn_acks.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn pool_reaper_evicts_idle_sessions_and_single_flight_dials() {
        let pool = Arc::new(AnyTlsClientPool::new(AnyTlsOutboundConfig {
            server: "127.0.0.1".into(),
            port: 443,
            password: "pool-password".into(),
            idle_session_check_interval: 5,
            idle_session_timeout: 10,
            min_idle_session: 0,
        }));

        let dial_count = Arc::new(AtomicU32::new(0));
        let peer_holders = Arc::new(Mutex::new(Vec::new()));
        let barrier = Arc::new(tokio::sync::Barrier::new(4));

        // Concurrent cold-start callers should coalesce into a single dial.
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&pool);
            let count = Arc::clone(&dial_count);
            let peers = Arc::clone(&peer_holders);
            let b = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                p.acquire_or_dial(|| async move {
                    count.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
                    peers.lock().unwrap().push(server_io);
                    Ok(client_io)
                })
                .await
                .unwrap()
            }));
        }

        let mut sessions = Vec::with_capacity(4);
        for task in tasks {
            sessions.push(task.await.unwrap());
        }
        assert_eq!(dial_count.load(Ordering::Relaxed), 1);
        for s in &sessions[1..] {
            assert!(Arc::ptr_eq(&sessions[0], s));
        }
        drop(sessions);
        assert_eq!(pool.pool_size(), 1);
        assert!(pool.inner.reaper_running.load(Ordering::Acquire));

        // Advance past idle_session_timeout + reaper tick without calling cleanup_idle().
        tokio::time::sleep(Duration::from_secs(16)).await;
        tokio::task::yield_now().await;
        assert_eq!(pool.pool_size(), 0);
        assert!(!pool.inner.reaper_running.load(Ordering::Acquire));

        // Keep peer halves alive until the end so the session wasn't closed by EOF.
        drop(peer_holders);
    }

    #[tokio::test]
    async fn zero_length_psh_does_not_cause_spurious_eof_and_drains_multi_chunks() {
        // 1. Direct `AnyTlsStream::poll_read`: empty chunks must never return 0 (EOF),
        //    and multiple ready chunks must coalesce into a single read().
        let (read_tx, read_rx) = mpsc::channel(16);
        let (write_tx, _write_rx) = mpsc::channel(16);
        let shared = Arc::new(SessionShared::new(
            Arc::new(PaddingScheme::default_scheme()),
        ));
        let mut direct = AnyTlsStream::new(1, read_rx, write_tx, shared);

        read_tx.send(Bytes::new()).await.unwrap();
        read_tx.send(Bytes::new()).await.unwrap();
        read_tx.send(Bytes::from_static(b"hello-")).await.unwrap();
        read_tx.send(Bytes::new()).await.unwrap();
        read_tx.send(Bytes::from_static(b"world")).await.unwrap();
        drop(read_tx);

        let mut buf = [0u8; 64];
        let n = direct.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-world");
        // Subsequent read after channel closes returns true EOF (0).
        let eof = direct.read(&mut buf).await.unwrap();
        assert_eq!(eof, 0);

        // 2. Wire-level 0-length `CMD_PSH` frame followed by non-empty `CMD_PSH`
        //    over a live `AnyTlsSession`.
        let (mut client_wire, server_io) = tokio::io::duplex(16 * 1024);
        let server_session =
            AnyTlsSession::new_server(server_io, Arc::new(PaddingScheme::default_scheme()));
        let mut accept_rx = server_session.take_accept_rx().unwrap();

        let target = Target {
            host: Host::Name("zero-psh.example".into()),
            port: 443,
        };
        let syn_payload = encode_socks_addr(&target).unwrap();
        Frame::syn(1, syn_payload)
            .write_to(&mut client_wire)
            .await
            .unwrap();
        Frame::psh(1, Bytes::new())
            .write_to(&mut client_wire)
            .await
            .unwrap();
        Frame::psh(1, Bytes::from_static(b"after-empty-psh"))
            .write_to(&mut client_wire)
            .await
            .unwrap();
        Frame::fin(1).write_to(&mut client_wire).await.unwrap();
        client_wire.flush().await.unwrap();

        let (_target, mut stream) = accept_rx.recv().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"after-empty-psh");
    }
}
