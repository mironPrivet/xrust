//! Mieru protocol implementation (inbound + outbound, TCP/UDP obfuscated
//! multiplexed protocol) for `xrust`.
//!
//! Implements the Mieru wire protocol mechanics:
//! - Credential + time-windowed salt HKDF-SHA256 key derivation with replay
//!   protection and active-probing resistance
//! - ChaCha20-Poly1305 AEAD metadata & payload+padding segment framing
//! - Metadata & Data segment types (`OpenSessionRequest`, `OpenSessionResponse`,
//!   `CloseSessionRequest`, `CloseSessionResponse`, `DataClientToServer`,
//!   `DataServerToClient`, `AckClientToServer`, `AckServerToClient`)
//! - Multiplexed session (`MieruSession`) and `MieruStream` (`AsyncRead + AsyncWrite`)
//! - SOCKS5-style target address encoding (`crate::routing::Target`)
//! - `MieruInbound` and `MieruOutbound` entrypoints

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf::{HKDF_SHA256, Prk, Salt};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::PollSender;

use crate::routing::{Host, Target, validate_domain};

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// Salt length sent at the start of a Mieru session (32 bytes).
pub const SALT_LEN: usize = 32;

/// AEAD nonce length for ChaCha20-Poly1305 (12 bytes).
pub const NONCE_LEN: usize = 12;

/// AEAD authentication tag length for ChaCha20-Poly1305 (16 bytes).
pub const TAG_LEN: usize = 16;

/// Plaintext metadata header length (32 bytes).
pub const METADATA_PLAIN_LEN: usize = 32;

/// Encrypted metadata block length on the wire: `nonce (12) + ct (32) + tag (16)`.
pub const METADATA_WIRE_LEN: usize = NONCE_LEN + METADATA_PLAIN_LEN + TAG_LEN;

/// Default time window granularity for key derivation (60 seconds).
pub const DEFAULT_TIME_WINDOW_SECS: u64 = 60;

/// Default replay protection window (120 seconds).
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 120;

/// Default MTU for segment sizing.
pub const DEFAULT_MTU: u16 = 1400;

/// Maximum payload per segment.
pub const MAX_SEGMENT_PAYLOAD: usize = 16 * 1024;

/// Maximum random padding per segment.
pub const MAX_SEGMENT_PADDING: usize = 255;

/// Channel capacity for per-stream inbound data buffering.
const STREAM_CHANNEL_CAP: usize = 64;

/// Channel capacity for outbound segments queued to the session writer.
const WRITER_CHANNEL_CAP: usize = 256;

/// Channel capacity for newly accepted inbound streams.
const ACCEPT_CHANNEL_CAP: usize = 128;

/// Target batch size for the session writer task.
const WRITER_BATCH_CAP: usize = 64 * 1024;

/// Maximum pre-sealed chunks coalesced into one `poll_write_vectored` call.
const WRITER_BATCH_IOV: usize = 32;

/// Per-stream ping-pong slab size for pre-sealed outbound segments.
const WRITE_SLAB_CAP: usize = 64 * 1024;

/// Streaming read buffer capacity for the session reader task.
const READER_BUF_CAP: usize = 128 * 1024;

/// Maximum consecutive data segments coalesced into a single ACK while more
/// segments are already buffered in memory (well below the 64-segment window).
const ACK_COALESCE_INTERVAL: u32 = 8;

/// Maximum number of authenticated salts retained in a `ReplayGuard`.
const MAX_REPLAY_SALTS: usize = 65_536;

/// Default timeout for the initial Mieru handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// SOCKS5 address type bytes.
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

// ---------------------------------------------------------------------------
// Configuration structs
// ---------------------------------------------------------------------------

/// Transport mode for Mieru.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MieruTransport {
    #[default]
    #[serde(alias = "TCP")]
    Tcp,
    #[serde(alias = "UDP")]
    Udp,
}

/// Multiplexing concurrency level for Mieru outbound sessions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MieruMultiplexingLevel {
    #[serde(alias = "MULTIPLEXING_OFF")]
    Off,
    #[default]
    #[serde(alias = "MULTIPLEXING_LOW")]
    Low,
    #[serde(alias = "MULTIPLEXING_MIDDLE")]
    Middle,
    #[serde(alias = "MULTIPLEXING_HIGH")]
    High,
}

impl MieruMultiplexingLevel {
    /// Returns the recommended maximum concurrent streams per session.
    pub fn max_streams(self) -> usize {
        match self {
            Self::Off => 1,
            Self::Low => 4,
            Self::Middle => 16,
            Self::High => 64,
        }
    }
}

/// An authorized Mieru user.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MieruUser {
    pub name: String,
    pub password: String,
}

impl MieruUser {
    /// Returns the 32-byte credential digest `SHA-256(name || 0x00 || password)`.
    pub fn credential_hash(&self) -> [u8; 32] {
        hash_credentials(&self.name, &self.password)
    }
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

fn default_replay_window_secs() -> u64 {
    DEFAULT_REPLAY_WINDOW_SECS
}

/// Configuration for a Mieru inbound listener.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MieruInboundConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub users: Vec<MieruUser>,
    #[serde(default)]
    pub transport: MieruTransport,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_replay_window_secs")]
    pub replay_window_secs: u64,
}

impl Default for MieruInboundConfig {
    fn default() -> Self {
        Self {
            listen: None,
            port: 0,
            users: Vec::new(),
            transport: MieruTransport::Tcp,
            mtu: DEFAULT_MTU,
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
        }
    }
}

/// Configuration for a Mieru outbound client.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MieruOutboundConfig {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub transport: MieruTransport,
    #[serde(default)]
    pub multiplexing: MieruMultiplexingLevel,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
}

// ---------------------------------------------------------------------------
// Key derivation & anti-replay
// ---------------------------------------------------------------------------

/// Computes `SHA-256(username || 0x00 || password)`.
pub fn hash_credentials(username: &str, password: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(username.len() + 1 + password.len());
    input.extend_from_slice(username.as_bytes());
    input.push(0x00);
    input.extend_from_slice(password.as_bytes());
    let d = digest(&SHA256, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Returns the current UNIX timestamp in seconds.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Computes the discrete time window index for `timestamp_secs`.
pub fn time_window(timestamp_secs: u64, window_secs: u64) -> u64 {
    timestamp_secs / window_secs.max(1)
}

/// Expands a 32-byte ChaCha20-Poly1305 session key from a pre-extracted HKDF `Prk`
/// and discrete time `window`.
fn expand_session_key(prk: &Prk, window: u64) -> Result<[u8; 32]> {
    let window_bytes = window.to_be_bytes();
    let info: [&[u8]; 2] = [b"mieru-v3-session-key", &window_bytes];
    let okm = prk
        .expand(&info, HKDF_SHA256)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|_| anyhow::anyhow!("HKDF fill failed"))?;
    Ok(key)
}

/// Derives a 32-byte ChaCha20-Poly1305 session key from `credential_hash`,
/// `salt`, and `window` using HKDF-SHA256.
pub fn derive_session_key(
    credential_hash: &[u8; 32],
    salt: &[u8; SALT_LEN],
    window: u64,
) -> Result<[u8; 32]> {
    let hkdf_salt = Salt::new(HKDF_SHA256, salt);
    let prk = hkdf_salt.extract(credential_hash);
    expand_session_key(&prk, window)
}

/// Fills `buf` with cryptographically secure random bytes using the pooled CSPRNG.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    crate::shadowsocks::fill_random(buf)
}

/// Generates a random 32-byte session salt.
pub fn generate_salt() -> Result<[u8; SALT_LEN]> {
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    Ok(salt)
}

#[derive(Debug, Default)]
struct ReplayState {
    seen: HashMap<[u8; SALT_LEN], u64>,
    expiry: VecDeque<(u64, [u8; SALT_LEN])>,
}

impl ReplayState {
    fn prune(&mut self, cutoff: u64) {
        while self.expiry.front().is_some_and(|(ts, _)| *ts < cutoff) {
            if let Some((ts, salt)) = self.expiry.pop_front() {
                if self.seen.get(&salt).copied() == Some(ts) {
                    self.seen.remove(&salt);
                }
            }
        }
        if self.seen.is_empty() {
            self.seen.shrink_to_fit();
            self.expiry.shrink_to_fit();
        }
    }
}

/// Thread-safe, bounded anti-replay cache tracking seen session salts within a time window.
#[derive(Debug)]
pub struct ReplayGuard {
    window_secs: u64,
    state: Mutex<ReplayState>,
}

impl ReplayGuard {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_secs: window_secs.max(1),
            state: Mutex::new(ReplayState::default()),
        }
    }

    /// Read-only pre-auth check: returns an error if `salt` is currently active in the
    /// replay window without inserting unauthenticated salts or scanning the map.
    pub fn check(&self, salt: &[u8; SALT_LEN], now_secs: u64) -> Result<()> {
        let state = self.state.lock().expect("replay guard lock poisoned");
        let cutoff = now_secs.saturating_sub(self.window_secs);
        if state.seen.get(salt).is_some_and(|&ts| ts >= cutoff) {
            bail!("Mieru replay detected: duplicate session salt");
        }
        Ok(())
    }

    /// Checks whether `salt` has already been seen. If not, records it at `now_secs`
    /// (with O(1) amortized expiry and bounded capacity) and returns `Ok(())`;
    /// otherwise returns an error.
    pub fn check_and_insert(&self, salt: [u8; SALT_LEN], now_secs: u64) -> Result<()> {
        let mut state = self.state.lock().expect("replay guard lock poisoned");
        let cutoff = now_secs.saturating_sub(self.window_secs);
        state.prune(cutoff);
        if state.seen.get(&salt).is_some_and(|&ts| ts >= cutoff) {
            bail!("Mieru replay detected: duplicate session salt");
        }
        while state.seen.len() >= MAX_REPLAY_SALTS {
            let Some((ts, oldest)) = state.expiry.pop_front() else {
                break;
            };
            if state.seen.get(&oldest).copied() == Some(ts) {
                state.seen.remove(&oldest);
            }
        }
        state.seen.insert(salt, now_secs);
        state.expiry.push_back((now_secs, salt));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Segment protocol & framing
// ---------------------------------------------------------------------------

/// Mieru segment protocol message types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SegmentProtocol {
    OpenSessionRequest = 1,
    OpenSessionResponse = 2,
    CloseSessionRequest = 3,
    CloseSessionResponse = 4,
    DataClientToServer = 5,
    DataServerToClient = 6,
    AckClientToServer = 7,
    AckServerToClient = 8,
}

impl SegmentProtocol {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::OpenSessionRequest),
            2 => Ok(Self::OpenSessionResponse),
            3 => Ok(Self::CloseSessionRequest),
            4 => Ok(Self::CloseSessionResponse),
            5 => Ok(Self::DataClientToServer),
            6 => Ok(Self::DataServerToClient),
            7 => Ok(Self::AckClientToServer),
            8 => Ok(Self::AckServerToClient),
            _ => bail!("unknown Mieru segment protocol: {v}"),
        }
    }
}

/// Decoded Mieru segment metadata (32 bytes plaintext on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentMetadata {
    pub protocol: SegmentProtocol,
    pub session_id: u32,
    pub seq: u32,
    pub unack_seq: u32,
    pub window_size: u16,
    pub payload_len: u16,
    pub padding_len: u16,
    pub flags: u8,
}

impl SegmentMetadata {
    /// Serializes metadata into a fixed 32-byte plaintext block.
    pub fn encode(&self) -> [u8; METADATA_PLAIN_LEN] {
        let mut out = [0u8; METADATA_PLAIN_LEN];
        out[0] = self.protocol as u8;
        out[1..5].copy_from_slice(&self.session_id.to_be_bytes());
        out[5..9].copy_from_slice(&self.seq.to_be_bytes());
        out[9..13].copy_from_slice(&self.unack_seq.to_be_bytes());
        out[13..15].copy_from_slice(&self.window_size.to_be_bytes());
        out[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
        out[17..19].copy_from_slice(&self.padding_len.to_be_bytes());
        out[19] = self.flags;
        // Bytes 20..32 reserved (zeroed).
        out
    }

    /// Deserializes metadata from a 32-byte plaintext block.
    pub fn decode(buf: &[u8; METADATA_PLAIN_LEN]) -> Result<Self> {
        let protocol = SegmentProtocol::from_u8(buf[0])?;
        let session_id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let seq = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let unack_seq = u32::from_be_bytes([buf[9], buf[10], buf[11], buf[12]]);
        let window_size = u16::from_be_bytes([buf[13], buf[14]]);
        let payload_len = u16::from_be_bytes([buf[15], buf[16]]);
        let padding_len = u16::from_be_bytes([buf[17], buf[18]]);
        let flags = buf[19];
        Ok(Self {
            protocol,
            session_id,
            seq,
            unack_seq,
            window_size,
            payload_len,
            padding_len,
            flags,
        })
    }
}

/// A complete Mieru segment (metadata + application payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub metadata: SegmentMetadata,
    pub payload: Bytes,
}

impl Segment {
    pub fn new(protocol: SegmentProtocol, session_id: u32, seq: u32, payload: Bytes) -> Self {
        let payload_len = payload.len().min(u16::MAX as usize) as u16;
        Self {
            metadata: SegmentMetadata {
                protocol,
                session_id,
                seq,
                unack_seq: 0,
                window_size: 64,
                payload_len,
                padding_len: 0,
                flags: 0,
            },
            payload,
        }
    }
}

/// AEAD cipher for sealing and opening Mieru segments.
#[derive(Clone)]
pub struct SegmentCipher {
    key: Arc<LessSafeKey>,
}

impl SegmentCipher {
    pub fn new(key_bytes: &[u8; 32]) -> Result<Self> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
            .map_err(|_| anyhow::anyhow!("invalid ChaCha20-Poly1305 key"))?;
        Ok(Self::from_key(LessSafeKey::new(unbound)))
    }

    fn from_key(key: LessSafeKey) -> Self {
        Self { key: Arc::new(key) }
    }

    /// Seals a segment into wire bytes:
    /// `[meta_nonce (12)][meta_ct + tag (48)]` followed (when `payload + padding > 0`)
    /// by `[body_nonce (12)][body_ct + tag (payload_len + padding_len + 16)]`.
    pub fn seal_segment(&self, segment: &Segment, padding_len: u16) -> Result<Vec<u8>> {
        let mut rng = FastPrng::from_system_random();
        let mut out = Vec::new();
        self.seal_segment_into(segment, padding_len, &mut rng, &mut out)?;
        Ok(out)
    }

    /// Appends a sealed segment directly into `out`, sealing metadata on the stack
    /// and encrypting the body in-place inside `out`.
    fn seal_segment_into(
        &self,
        segment: &Segment,
        padding_len: u16,
        rng: &mut FastPrng,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        ensure!(
            segment.payload.len() <= u16::MAX as usize,
            "segment payload exceeds u16::MAX"
        );
        let mut meta = segment.metadata.clone();
        meta.payload_len = segment.payload.len() as u16;
        meta.padding_len = padding_len;
        let meta_plain = meta.encode();

        let body_plain_len = segment.payload.len() + padding_len as usize;
        // Coalesce both 12B nonces into a single 24B CSPRNG call when a body is present.
        let mut nonces = [0u8; NONCE_LEN * 2];
        if body_plain_len > 0 {
            fill_random(&mut nonces)?;
        } else {
            fill_random(&mut nonces[..NONCE_LEN])?;
        }
        let meta_nonce_bytes: [u8; NONCE_LEN] = nonces[..NONCE_LEN].try_into().unwrap();
        let meta_nonce = Nonce::assume_unique_for_key(meta_nonce_bytes);

        // Seal metadata completely on the stack (zero heap allocation).
        let mut meta_sealed = [0u8; METADATA_PLAIN_LEN + TAG_LEN];
        meta_sealed[..METADATA_PLAIN_LEN].copy_from_slice(&meta_plain);
        let meta_tag = self
            .key
            .seal_in_place_separate_tag(
                meta_nonce,
                Aad::empty(),
                &mut meta_sealed[..METADATA_PLAIN_LEN],
            )
            .map_err(|_| anyhow::anyhow!("failed to seal Mieru metadata"))?;
        meta_sealed[METADATA_PLAIN_LEN..].copy_from_slice(meta_tag.as_ref());

        let total_len = METADATA_WIRE_LEN
            + if body_plain_len > 0 {
                NONCE_LEN + body_plain_len + TAG_LEN
            } else {
                0
            };
        out.reserve(total_len);
        out.extend_from_slice(&meta_nonce_bytes);
        out.extend_from_slice(&meta_sealed);

        if body_plain_len > 0 {
            let body_nonce_bytes: [u8; NONCE_LEN] = nonces[NONCE_LEN..].try_into().unwrap();
            let body_nonce = Nonce::assume_unique_for_key(body_nonce_bytes);

            out.extend_from_slice(&body_nonce_bytes);
            let body_start = out.len();
            out.extend_from_slice(&segment.payload);
            if padding_len > 0 {
                let pad_start = out.len();
                out.resize(pad_start + padding_len as usize, 0u8);
                rng.fill_bytes(&mut out[pad_start..]);
            }

            // Bind the plaintext metadata as AAD for the payload block, sealing in-place.
            let body_tag = self
                .key
                .seal_in_place_separate_tag(
                    body_nonce,
                    Aad::from(&meta_plain),
                    &mut out[body_start..body_start + body_plain_len],
                )
                .map_err(|_| anyhow::anyhow!("failed to seal Mieru payload"))?;
            out.extend_from_slice(body_tag.as_ref());
        }

        Ok(())
    }

    /// Seals a segment directly into a `BytesMut` slab (single copy + in-place AEAD,
    /// coalesced 24-byte CSPRNG call for metadata + body nonces).
    fn seal_parts_into_bytes_mut(
        &self,
        mut meta: SegmentMetadata,
        payload: &[u8],
        padding_len: u16,
        rng: &mut FastPrng,
        out: &mut BytesMut,
    ) -> Result<()> {
        ensure!(
            payload.len() <= u16::MAX as usize,
            "segment payload exceeds u16::MAX"
        );
        meta.payload_len = payload.len() as u16;
        meta.padding_len = padding_len;
        let meta_plain = meta.encode();

        let body_plain_len = payload.len() + padding_len as usize;
        let mut nonces = [0u8; NONCE_LEN * 2];
        if body_plain_len > 0 {
            fill_random(&mut nonces)?;
        } else {
            fill_random(&mut nonces[..NONCE_LEN])?;
        }
        let meta_nonce_bytes: [u8; NONCE_LEN] = nonces[..NONCE_LEN].try_into().unwrap();
        let meta_nonce = Nonce::assume_unique_for_key(meta_nonce_bytes);

        let mut meta_sealed = [0u8; METADATA_PLAIN_LEN + TAG_LEN];
        meta_sealed[..METADATA_PLAIN_LEN].copy_from_slice(&meta_plain);
        let meta_tag = self
            .key
            .seal_in_place_separate_tag(
                meta_nonce,
                Aad::empty(),
                &mut meta_sealed[..METADATA_PLAIN_LEN],
            )
            .map_err(|_| anyhow::anyhow!("failed to seal Mieru metadata"))?;
        meta_sealed[METADATA_PLAIN_LEN..].copy_from_slice(meta_tag.as_ref());

        out.put_slice(&meta_nonce_bytes);
        out.put_slice(&meta_sealed);

        if body_plain_len > 0 {
            let body_nonce_bytes: [u8; NONCE_LEN] = nonces[NONCE_LEN..].try_into().unwrap();
            let body_nonce = Nonce::assume_unique_for_key(body_nonce_bytes);

            out.put_slice(&body_nonce_bytes);
            let body_start = out.len();
            out.put_slice(payload);
            if padding_len > 0 {
                let pad_start = out.len();
                out.resize(pad_start + padding_len as usize, 0u8);
                rng.fill_bytes(&mut out[pad_start..]);
            }

            let body_tag = self
                .key
                .seal_in_place_separate_tag(
                    body_nonce,
                    Aad::from(&meta_plain),
                    &mut out[body_start..body_start + body_plain_len],
                )
                .map_err(|_| anyhow::anyhow!("failed to seal Mieru payload"))?;
            out.put_slice(body_tag.as_ref());
        }

        Ok(())
    }

    /// Seals a control/ACK segment into an owned `Bytes` buffer.
    fn seal_segment_bytes(
        &self,
        segment: &Segment,
        padding_len: u16,
        rng: &mut FastPrng,
    ) -> Result<Bytes> {
        let body_plain_len = segment.payload.len() + padding_len as usize;
        let total_len = METADATA_WIRE_LEN
            + if body_plain_len > 0 {
                NONCE_LEN + body_plain_len + TAG_LEN
            } else {
                0
            };
        let mut buf = BytesMut::with_capacity(total_len);
        self.seal_parts_into_bytes_mut(
            segment.metadata.clone(),
            &segment.payload,
            padding_len,
            rng,
            &mut buf,
        )?;
        Ok(buf.freeze())
    }

    /// Decrypts a fixed 60-byte encrypted metadata block using a borrowed stack
    /// `LessSafeKey` (avoiding `Arc` allocation during inbound trial decryption).
    fn open_metadata_with_key(
        key: &LessSafeKey,
        wire_meta: &[u8; METADATA_WIRE_LEN],
    ) -> Result<(SegmentMetadata, [u8; METADATA_PLAIN_LEN])> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&wire_meta[..NONCE_LEN]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut buf = [0u8; METADATA_PLAIN_LEN + TAG_LEN];
        buf.copy_from_slice(&wire_meta[NONCE_LEN..]);
        let plain = key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| anyhow::anyhow!("Mieru metadata authentication failed"))?;
        ensure!(
            plain.len() == METADATA_PLAIN_LEN,
            "unexpected Mieru metadata length"
        );
        let mut meta_plain = [0u8; METADATA_PLAIN_LEN];
        meta_plain.copy_from_slice(plain);
        let meta = SegmentMetadata::decode(&meta_plain)?;
        Ok((meta, meta_plain))
    }

    /// Decrypts a fixed 60-byte encrypted metadata block, returning the decoded
    /// `SegmentMetadata` and its raw 32-byte plaintext (used as AAD for the body).
    pub fn open_metadata(
        &self,
        wire_meta: &[u8; METADATA_WIRE_LEN],
    ) -> Result<(SegmentMetadata, [u8; METADATA_PLAIN_LEN])> {
        Self::open_metadata_with_key(&self.key, wire_meta)
    }

    /// Decrypts a payload+padding block in-place inside `ct_and_tag` (which holds
    /// `body_plain_len + TAG_LEN` bytes, without the leading nonce) and returns a
    /// zero-copy `Bytes` slice of the payload.
    fn open_body_in_place(
        &self,
        meta: &SegmentMetadata,
        meta_plain: &[u8; METADATA_PLAIN_LEN],
        nonce_bytes: [u8; NONCE_LEN],
        mut ct_and_tag: BytesMut,
    ) -> Result<Bytes> {
        let body_plain_len = meta.payload_len as usize + meta.padding_len as usize;
        ensure!(
            ct_and_tag.len() == body_plain_len + TAG_LEN,
            "Mieru body length mismatch: got {}, expected {}",
            ct_and_tag.len(),
            body_plain_len + TAG_LEN
        );
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(meta_plain), &mut ct_and_tag)
            .map_err(|_| anyhow::anyhow!("Mieru payload authentication failed"))?;
        ensure!(
            plain.len() == body_plain_len,
            "unexpected Mieru body plaintext length"
        );
        ct_and_tag.truncate(meta.payload_len as usize);
        Ok(ct_and_tag.freeze())
    }

    /// Decrypts a payload+padding block using `meta_plain` as AAD and strips padding.
    pub fn open_body(
        &self,
        meta: &SegmentMetadata,
        meta_plain: &[u8; METADATA_PLAIN_LEN],
        wire_body: &[u8],
    ) -> Result<Bytes> {
        let body_plain_len = meta.payload_len as usize + meta.padding_len as usize;
        if body_plain_len == 0 {
            ensure!(wire_body.is_empty(), "unexpected non-empty Mieru body");
            return Ok(Bytes::new());
        }
        let expected_len = NONCE_LEN + body_plain_len + TAG_LEN;
        ensure!(
            wire_body.len() == expected_len,
            "Mieru body length mismatch: got {}, expected {}",
            wire_body.len(),
            expected_len
        );

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&wire_body[..NONCE_LEN]);
        let mut buf = BytesMut::with_capacity(body_plain_len + TAG_LEN);
        buf.extend_from_slice(&wire_body[NONCE_LEN..]);
        self.open_body_in_place(meta, meta_plain, nonce_bytes, buf)
    }

    /// Opens a complete wire segment (e.g., from a UDP datagram or buffer).
    pub fn open_segment(&self, wire: &[u8]) -> Result<Segment> {
        ensure!(
            wire.len() >= METADATA_WIRE_LEN,
            "Mieru segment too short: {} bytes",
            wire.len()
        );
        let mut wire_meta = [0u8; METADATA_WIRE_LEN];
        wire_meta.copy_from_slice(&wire[..METADATA_WIRE_LEN]);
        let (metadata, meta_plain) = self.open_metadata(&wire_meta)?;
        let payload = self.open_body(&metadata, &meta_plain, &wire[METADATA_WIRE_LEN..])?;
        Ok(Segment { metadata, payload })
    }

    /// Writes a sealed segment to an `AsyncWrite` stream.
    pub async fn write_segment<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        segment: &Segment,
        padding_len: u16,
    ) -> Result<()> {
        let wire = self.seal_segment(segment, padding_len)?;
        writer
            .write_all(&wire)
            .await
            .context("write Mieru segment")?;
        Ok(())
    }

    /// Reads and decrypts the next segment from a streaming 128 KiB `BytesMut`
    /// read buffer, decrypting the body in-place without extra heap alloc/copy.
    async fn read_next_segment<R: AsyncRead + Unpin>(
        &self,
        reader: &mut R,
        read_buf: &mut BytesMut,
    ) -> Result<Segment> {
        while read_buf.len() < METADATA_WIRE_LEN {
            let needed = METADATA_WIRE_LEN - read_buf.len();
            if read_buf.capacity() - read_buf.len() < needed.max(4096) {
                read_buf.reserve(needed.max(READER_BUF_CAP));
            }
            let n = reader
                .read_buf(read_buf)
                .await
                .context("read Mieru encrypted metadata")?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "early eof reading Mieru encrypted metadata",
                )
                .into());
            }
        }

        let mut wire_meta = [0u8; METADATA_WIRE_LEN];
        wire_meta.copy_from_slice(&read_buf[..METADATA_WIRE_LEN]);
        read_buf.advance(METADATA_WIRE_LEN);
        let (metadata, meta_plain) = self.open_metadata(&wire_meta)?;

        let body_plain_len = metadata.payload_len as usize + metadata.padding_len as usize;
        if body_plain_len == 0 {
            return Ok(Segment {
                metadata,
                payload: Bytes::new(),
            });
        }

        let body_wire_len = NONCE_LEN + body_plain_len + TAG_LEN;
        while read_buf.len() < body_wire_len {
            let needed = body_wire_len - read_buf.len();
            if read_buf.capacity() - read_buf.len() < needed.max(4096) {
                read_buf.reserve(needed.max(READER_BUF_CAP));
            }
            let n = reader
                .read_buf(read_buf)
                .await
                .context("read Mieru encrypted body")?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "early eof reading Mieru encrypted body",
                )
                .into());
            }
        }

        let mut body_nonce = [0u8; NONCE_LEN];
        body_nonce.copy_from_slice(&read_buf[..NONCE_LEN]);
        read_buf.advance(NONCE_LEN);
        let ct_and_tag = read_buf.split_to(body_plain_len + TAG_LEN);
        let payload = self.open_body_in_place(&metadata, &meta_plain, body_nonce, ct_and_tag)?;

        Ok(Segment { metadata, payload })
    }

    /// Reads and decrypts a segment from an `AsyncRead` stream without over-reading
    /// past the segment boundary.
    pub async fn read_segment<R: AsyncRead + Unpin>(&self, reader: &mut R) -> Result<Segment> {
        let mut wire_meta = [0u8; METADATA_WIRE_LEN];
        reader
            .read_exact(&mut wire_meta)
            .await
            .context("read Mieru encrypted metadata")?;
        let (metadata, meta_plain) = self.open_metadata(&wire_meta)?;
        let body_plain_len = metadata.payload_len as usize + metadata.padding_len as usize;
        let payload = if body_plain_len == 0 {
            Bytes::new()
        } else {
            let mut body_nonce = [0u8; NONCE_LEN];
            reader
                .read_exact(&mut body_nonce)
                .await
                .context("read Mieru body nonce")?;
            let ct_len = body_plain_len + TAG_LEN;
            let mut ct_and_tag = BytesMut::with_capacity(ct_len);
            let mut limited = (&mut *reader).take(ct_len as u64);
            while limited.limit() > 0 {
                let n = limited
                    .read_buf(&mut ct_and_tag)
                    .await
                    .context("read Mieru encrypted body")?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "early eof reading Mieru encrypted body",
                    )
                    .into());
                }
            }
            self.open_body_in_place(&metadata, &meta_plain, body_nonce, ct_and_tag)?
        };
        Ok(Segment { metadata, payload })
    }
}

/// Writes a batch of pre-sealed `Bytes` segments using `poll_write_vectored`
/// when supported by `writer`, falling back to a single coalesced `write_all`
/// otherwise.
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
                "failed to write Mieru batch",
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

/// Fast per-session SplitMix64 PRNG seeded once from the pooled CSPRNG, used for
/// segment padding lengths and padding bytes.
struct FastPrng {
    state: u64,
}

impl FastPrng {
    fn from_system_random() -> Self {
        let mut seed_bytes = [0u8; 8];
        let _ = fill_random(&mut seed_bytes);
        let seed = u64::from_ne_bytes(seed_bytes);
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut chunks = buf.chunks_exact_mut(8);
        for chunk in &mut chunks {
            chunk.copy_from_slice(&self.next_u64().to_ne_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let tail = self.next_u64().to_ne_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }

    fn padding_len(&mut self, max_pad: usize) -> u16 {
        if max_pad == 0 {
            return 0;
        }
        let bound = max_pad.min(MAX_SEGMENT_PADDING) + 1;
        (self.next_u64() as usize % bound) as u16
    }
}

// ---------------------------------------------------------------------------
// SOCKS5-style Target address encoding
// ---------------------------------------------------------------------------

/// Encodes a `Target` in SOCKS5 address format:
/// `[ATYP: 1B][ADDR][PORT: 2B BE]`.
pub fn encode_target(target: &Target) -> Result<Bytes> {
    let mut buf = BytesMut::new();
    match &target.host {
        Host::Ip(IpAddr::V4(v4)) => {
            buf.put_u8(ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            buf.put_u8(ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
        Host::Name(name) => {
            let valid = validate_domain(name)?;
            ensure!(
                valid.len() <= u8::MAX as usize,
                "domain name too long for SOCKS5 encoding"
            );
            buf.put_u8(ATYP_DOMAIN);
            buf.put_u8(valid.len() as u8);
            buf.extend_from_slice(valid.as_bytes());
        }
    }
    buf.put_u16(target.port);
    Ok(buf.freeze())
}

/// Decodes a SOCKS5-encoded `Target`.
pub fn decode_target(data: &[u8]) -> Result<Target> {
    ensure!(!data.is_empty(), "empty Mieru target address");
    let atyp = data[0];
    let rest = &data[1..];
    match atyp {
        ATYP_IPV4 => {
            ensure!(rest.len() >= 6, "truncated IPv4 target");
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(Target {
                host: Host::Ip(IpAddr::V4(ip)),
                port,
            })
        }
        ATYP_IPV6 => {
            ensure!(rest.len() >= 18, "truncated IPv6 target");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(Target {
                host: Host::Ip(IpAddr::V6(ip)),
                port,
            })
        }
        ATYP_DOMAIN => {
            ensure!(!rest.is_empty(), "truncated domain length");
            let len = rest[0] as usize;
            ensure!(rest.len() >= 1 + len + 2, "truncated domain target");
            let domain = std::str::from_utf8(&rest[1..1 + len])
                .context("non-UTF-8 domain in Mieru target")?;
            let valid = validate_domain(domain)?.to_owned();
            let port = u16::from_be_bytes([rest[1 + len], rest[2 + len]]);
            Ok(Target {
                host: Host::Name(valid),
                port,
            })
        }
        _ => bail!("unsupported Mieru target address type: {atyp:#x}"),
    }
}

// ---------------------------------------------------------------------------
// Multiplexed session & MieruStream
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionRole {
    Client,
    Server,
}

impl SessionRole {
    fn data_protocol(self) -> SegmentProtocol {
        match self {
            Self::Client => SegmentProtocol::DataClientToServer,
            Self::Server => SegmentProtocol::DataServerToClient,
        }
    }

    fn ack_protocol(self) -> SegmentProtocol {
        match self {
            Self::Client => SegmentProtocol::AckClientToServer,
            Self::Server => SegmentProtocol::AckServerToClient,
        }
    }
}

struct SessionState {
    streams: HashMap<u32, mpsc::Sender<Bytes>>,
    pending_opens: HashMap<u32, oneshot::Sender<Result<()>>>,
}

/// A multiplexed Mieru session over an encrypted transport.
pub struct MieruSession {
    role: SessionRole,
    cipher: SegmentCipher,
    next_stream_id: AtomicU32,
    tx_seq: AtomicU32,
    writer_tx: mpsc::Sender<Bytes>,
    state: Arc<Mutex<SessionState>>,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<(Target, MieruStream)>>,
    closed: Arc<AtomicBool>,
}

impl MieruSession {
    fn spawn<IO>(role: SessionRole, io: IO, cipher: SegmentCipher) -> Self
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(io);
        let (writer_tx, mut writer_rx) = mpsc::channel::<Bytes>(WRITER_CHANNEL_CAP);
        let (accept_tx, accept_rx) = mpsc::channel::<(Target, MieruStream)>(ACCEPT_CHANNEL_CAP);
        let state = Arc::new(Mutex::new(SessionState {
            streams: HashMap::new(),
            pending_opens: HashMap::new(),
        }));
        let closed = Arc::new(AtomicBool::new(false));

        // Writer task: drains pre-sealed `Bytes` segments and writes them via
        // `poll_write_vectored` with zero second copy.
        let write_closed = Arc::clone(&closed);
        tokio::spawn(async move {
            let mut batch: Vec<Bytes> = Vec::with_capacity(WRITER_BATCH_IOV);
            let mut fallback_scratch = Vec::new();
            while let Some(first_seg) = writer_rx.recv().await {
                batch.clear();
                let mut batch_bytes = first_seg.len();
                batch.push(first_seg);
                while batch_bytes < WRITER_BATCH_CAP && batch.len() < WRITER_BATCH_IOV {
                    match writer_rx.try_recv() {
                        Ok(next_seg) => {
                            batch_bytes += next_seg.len();
                            batch.push(next_seg);
                        }
                        Err(_) => break,
                    }
                }
                if write_all_vectored(&mut writer, &batch, &mut fallback_scratch)
                    .await
                    .is_err()
                    || writer.flush().await.is_err()
                {
                    break;
                }
            }
            write_closed.store(true, Ordering::Release);
            let _ = writer.shutdown().await;
        });

        // Reader task: single 128 KiB `BytesMut` streaming reader that decrypts
        // bodies in-place without extra heap alloc/copy, caches the last stream
        // sender, and coalesces ACKs.
        // Holds a WeakSender so dropping MieruSession (and all MieruStreams)
        // closes writer_rx, allowing the writer task to shut down cleanly.
        let read_cipher = cipher.clone();
        let read_state = Arc::clone(&state);
        let read_writer_tx = writer_tx.downgrade();
        let read_closed = Arc::clone(&closed);
        tokio::spawn(async move {
            let mut read_buf = BytesMut::with_capacity(READER_BUF_CAP);
            let mut ctrl_rng = FastPrng::from_system_random();
            let mut last_stream: Option<(u32, mpsc::Sender<Bytes>)> = None;
            let mut pending_ack: Option<(u32, u32, u32)> = None; // (sid, unack_seq, count)

            let flush_ack = |pending: &mut Option<(u32, u32, u32)>,
                             weak_tx: &mpsc::WeakSender<Bytes>,
                             cipher: &SegmentCipher,
                             rng: &mut FastPrng| {
                if let Some((ack_sid, unack_seq, _)) = pending.take() {
                    if let Some(strong_tx) = weak_tx.upgrade() {
                        let mut ack = Segment::new(role.ack_protocol(), ack_sid, 0, Bytes::new());
                        ack.metadata.unack_seq = unack_seq;
                        let pad = rng.padding_len(64);
                        if let Ok(wire) = cipher.seal_segment_bytes(&ack, pad, rng) {
                            let _ = strong_tx.try_send(wire);
                        }
                    }
                }
            };

            loop {
                // Never block on the underlying reader while holding an unsent ACK.
                if read_buf.len() < METADATA_WIRE_LEN {
                    flush_ack(
                        &mut pending_ack,
                        &read_writer_tx,
                        &read_cipher,
                        &mut ctrl_rng,
                    );
                }
                let seg = match read_cipher
                    .read_next_segment(&mut reader, &mut read_buf)
                    .await
                {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let sid = seg.metadata.session_id;
                match seg.metadata.protocol {
                    SegmentProtocol::OpenSessionRequest => {
                        if role != SessionRole::Server {
                            continue;
                        }
                        let Some(strong_tx) = read_writer_tx.upgrade() else {
                            break;
                        };
                        let Ok(target) = decode_target(&seg.payload) else {
                            let resp = Segment::new(
                                SegmentProtocol::CloseSessionRequest,
                                sid,
                                0,
                                Bytes::new(),
                            );
                            let pad = ctrl_rng.padding_len(64);
                            if let Ok(wire) =
                                read_cipher.seal_segment_bytes(&resp, pad, &mut ctrl_rng)
                            {
                                let _ = strong_tx.send(wire).await;
                            }
                            continue;
                        };
                        let (stream_tx, stream_rx) = mpsc::channel(STREAM_CHANNEL_CAP);
                        if last_stream.as_ref().is_some_and(|(id, _)| *id == sid) {
                            last_stream = None;
                        }
                        {
                            let mut st = read_state.lock().expect("session state poisoned");
                            st.streams.insert(sid, stream_tx);
                        }
                        let resp = Segment::new(
                            SegmentProtocol::OpenSessionResponse,
                            sid,
                            0,
                            Bytes::new(),
                        );
                        let pad = ctrl_rng.padding_len(64);
                        let Ok(resp_wire) =
                            read_cipher.seal_segment_bytes(&resp, pad, &mut ctrl_rng)
                        else {
                            break;
                        };
                        if strong_tx.send(resp_wire).await.is_err() {
                            break;
                        }
                        let stream = MieruStream::new(
                            sid,
                            role,
                            read_cipher.clone(),
                            stream_rx,
                            strong_tx,
                            Arc::clone(&read_state),
                        );
                        if accept_tx.send((target, stream)).await.is_err() {
                            break;
                        }
                    }
                    SegmentProtocol::OpenSessionResponse => {
                        let tx = {
                            let mut st = read_state.lock().expect("session state poisoned");
                            st.pending_opens.remove(&sid)
                        };
                        if let Some(tx) = tx {
                            let _ = tx.send(Ok(()));
                        }
                    }
                    SegmentProtocol::DataClientToServer | SegmentProtocol::DataServerToClient => {
                        if !seg.payload.is_empty() {
                            let cached_hit = last_stream.as_ref().is_some_and(|(id, _)| *id == sid);
                            if cached_hit {
                                let send_err = {
                                    let (_, tx) = last_stream.as_ref().unwrap();
                                    tx.send(seg.payload).await.is_err()
                                };
                                if send_err {
                                    last_stream = None;
                                    let mut st = read_state.lock().expect("session state poisoned");
                                    st.streams.remove(&sid);
                                }
                            } else {
                                let tx = {
                                    let st = read_state.lock().expect("session state poisoned");
                                    st.streams.get(&sid).cloned()
                                };
                                if let Some(tx) = tx {
                                    if tx.send(seg.payload).await.is_err() {
                                        let mut st =
                                            read_state.lock().expect("session state poisoned");
                                        st.streams.remove(&sid);
                                    } else {
                                        last_stream = Some((sid, tx));
                                    }
                                }
                            }
                        }
                        // Coalesce lightweight ACKs per stream while more segments are buffered.
                        let unack_seq = seg.metadata.seq.wrapping_add(1);
                        match pending_ack {
                            Some((prev_sid, _, count)) if prev_sid == sid => {
                                let next_count = count + 1;
                                pending_ack = Some((sid, unack_seq, next_count));
                                if next_count >= ACK_COALESCE_INTERVAL {
                                    flush_ack(
                                        &mut pending_ack,
                                        &read_writer_tx,
                                        &read_cipher,
                                        &mut ctrl_rng,
                                    );
                                }
                            }
                            Some(_) => {
                                flush_ack(
                                    &mut pending_ack,
                                    &read_writer_tx,
                                    &read_cipher,
                                    &mut ctrl_rng,
                                );
                                pending_ack = Some((sid, unack_seq, 1));
                            }
                            None => {
                                pending_ack = Some((sid, unack_seq, 1));
                            }
                        }
                    }
                    SegmentProtocol::CloseSessionRequest => {
                        if pending_ack.is_some_and(|(ack_sid, _, _)| ack_sid == sid) {
                            flush_ack(
                                &mut pending_ack,
                                &read_writer_tx,
                                &read_cipher,
                                &mut ctrl_rng,
                            );
                        }
                        if last_stream.as_ref().is_some_and(|(id, _)| *id == sid) {
                            last_stream = None;
                        }
                        {
                            let mut st = read_state.lock().expect("session state poisoned");
                            st.streams.remove(&sid);
                            if let Some(tx) = st.pending_opens.remove(&sid) {
                                let _ = tx.send(Err(anyhow::anyhow!("remote closed session")));
                            }
                        }
                        if let Some(strong_tx) = read_writer_tx.upgrade() {
                            let resp = Segment::new(
                                SegmentProtocol::CloseSessionResponse,
                                sid,
                                0,
                                Bytes::new(),
                            );
                            let pad = ctrl_rng.padding_len(64);
                            if let Ok(wire) =
                                read_cipher.seal_segment_bytes(&resp, pad, &mut ctrl_rng)
                            {
                                let _ = strong_tx.try_send(wire);
                            }
                        }
                    }
                    SegmentProtocol::CloseSessionResponse => {
                        // Acknowledgment of our write-side half-close; keep the
                        // read side open until the peer sends CloseSessionRequest.
                    }
                    SegmentProtocol::AckClientToServer | SegmentProtocol::AckServerToClient => {
                        // Heartbeat / flow-control ACK; no-op for stream delivery.
                    }
                }
            }
            drop(last_stream);
            read_closed.store(true, Ordering::Release);
            let mut st = read_state.lock().expect("session state poisoned");
            st.streams.clear();
            for (_, tx) in st.pending_opens.drain() {
                let _ = tx.send(Err(anyhow::anyhow!("Mieru session closed")));
            }
        });

        Self {
            role,
            cipher,
            next_stream_id: AtomicU32::new(1),
            tx_seq: AtomicU32::new(1),
            writer_tx,
            state,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            closed,
        }
    }

    /// Returns whether the underlying session has closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Opens a new multiplexed client stream to `target`.
    pub async fn open_stream(&self, target: &Target) -> Result<MieruStream> {
        struct PendingOpenGuard<'a> {
            state: &'a Mutex<SessionState>,
            sid: u32,
            armed: bool,
        }

        impl Drop for PendingOpenGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    if let Ok(mut st) = self.state.lock() {
                        st.streams.remove(&self.sid);
                        st.pending_opens.remove(&self.sid);
                    }
                }
            }
        }

        ensure!(
            self.role == SessionRole::Client,
            "open_stream is only valid on client MieruSession"
        );
        ensure!(!self.is_closed(), "Mieru session is closed");

        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let encoded_target = encode_target(target)?;

        let (stream_tx, stream_rx) = mpsc::channel(STREAM_CHANNEL_CAP);
        let (open_tx, open_rx) = oneshot::channel();
        {
            let mut st = self.state.lock().expect("session state poisoned");
            st.streams.insert(sid, stream_tx);
            st.pending_opens.insert(sid, open_tx);
        }
        let mut guard = PendingOpenGuard {
            state: &self.state,
            sid,
            armed: true,
        };

        let req = Segment::new(
            SegmentProtocol::OpenSessionRequest,
            sid,
            seq,
            encoded_target,
        );
        let mut rng = FastPrng::from_system_random();
        let pad = rng.padding_len(64);
        let req_wire = self.cipher.seal_segment_bytes(&req, pad, &mut rng)?;
        if self.writer_tx.send(req_wire).await.is_err() {
            bail!("Mieru session writer closed");
        }

        open_rx
            .await
            .map_err(|_| anyhow::anyhow!("Mieru open_stream cancelled"))??;

        guard.armed = false;
        Ok(MieruStream::new(
            sid,
            self.role,
            self.cipher.clone(),
            stream_rx,
            self.writer_tx.clone(),
            Arc::clone(&self.state),
        ))
    }

    /// Accepts the next inbound multiplexed stream and its requested `Target`.
    pub async fn accept_stream(&self) -> Option<(Target, MieruStream)> {
        self.accept_rx.lock().await.recv().await
    }
}

/// A single multiplexed bidirectional stream inside a `MieruSession`.
pub struct MieruStream {
    session_id: u32,
    role: SessionRole,
    cipher: SegmentCipher,
    rng: FastPrng,
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    writer_tx: PollSender<Bytes>,
    write_slab: BytesMut,
    spare_slab: BytesMut,
    state: Arc<Mutex<SessionState>>,
    tx_seq: u32,
    shutdown_sent: bool,
}

impl MieruStream {
    fn new(
        session_id: u32,
        role: SessionRole,
        cipher: SegmentCipher,
        rx: mpsc::Receiver<Bytes>,
        writer_tx: mpsc::Sender<Bytes>,
        state: Arc<Mutex<SessionState>>,
    ) -> Self {
        Self {
            session_id,
            role,
            cipher,
            rng: FastPrng::from_system_random(),
            rx,
            read_buf: Bytes::new(),
            writer_tx: PollSender::new(writer_tx),
            write_slab: BytesMut::new(),
            spare_slab: BytesMut::new(),
            state,
            tx_seq: 1,
            shutdown_sent: false,
        }
    }

    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    fn seal_into_slab(&mut self, meta: SegmentMetadata, payload: &[u8]) -> Result<Bytes> {
        let pad = self.rng.padding_len(64);
        let body_plain_len = payload.len() + pad as usize;
        let total_len = METADATA_WIRE_LEN
            + if body_plain_len > 0 {
                NONCE_LEN + body_plain_len + TAG_LEN
            } else {
                0
            };
        if self.write_slab.capacity() < total_len {
            std::mem::swap(&mut self.write_slab, &mut self.spare_slab);
            if self.write_slab.capacity() < total_len {
                self.write_slab.reserve(WRITE_SLAB_CAP.max(total_len));
            }
        }
        self.cipher.seal_parts_into_bytes_mut(
            meta,
            payload,
            pad,
            &mut self.rng,
            &mut self.write_slab,
        )?;
        Ok(self.write_slab.split().freeze())
    }
}

impl Drop for MieruStream {
    fn drop(&mut self) {
        self.writer_tx.abort_send();
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            if let Some(tx) = self.writer_tx.get_ref().cloned() {
                let close = Segment::new(
                    SegmentProtocol::CloseSessionRequest,
                    self.session_id,
                    self.tx_seq,
                    Bytes::new(),
                );
                let pad = self.rng.padding_len(64);
                if let Ok(wire) = self.cipher.seal_segment_bytes(&close, pad, &mut self.rng) {
                    let _ = tx.try_send(wire);
                }
            }
        }
        if let Ok(mut st) = self.state.lock() {
            st.streams.remove(&self.session_id);
        }
    }
}

impl AsyncRead for MieruStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !self.read_buf.is_empty() {
            let to_copy = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(to_copy));
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        } else {
            loop {
                match self.rx.poll_recv(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => return Poll::Ready(Ok(())),
                    Poll::Ready(Some(mut chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let to_copy = chunk.len().min(buf.remaining());
                        buf.put_slice(&chunk.split_to(to_copy));
                        if !chunk.is_empty() {
                            self.read_buf = chunk;
                            return Poll::Ready(Ok(()));
                        }
                        break;
                    }
                }
            }
        }

        // Drain any additional immediately-ready segments while `buf` still has space.
        while buf.remaining() > 0 {
            match self.rx.try_recv() {
                Ok(mut chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let to_copy = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk.split_to(to_copy));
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

impl AsyncWrite for MieruStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mieru stream is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.writer_tx.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Mieru session closed",
                )));
            }
        }

        let chunk_len = buf.len().min(MAX_SEGMENT_PAYLOAD);
        let seq = this.tx_seq;
        this.tx_seq = this.tx_seq.wrapping_add(1);
        let meta = SegmentMetadata {
            protocol: this.role.data_protocol(),
            session_id: this.session_id,
            seq,
            unack_seq: 0,
            window_size: 64,
            payload_len: chunk_len as u16,
            padding_len: 0,
            flags: 0,
        };
        let wire = match this.seal_into_slab(meta, &buf[..chunk_len]) {
            Ok(w) => w,
            Err(e) => {
                this.writer_tx.abort_send();
                return Poll::Ready(Err(io::Error::other(e.to_string())));
            }
        };
        if this.writer_tx.send_item(wire).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mieru session closed",
            )));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut().writer_tx.abort_send();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        match this.writer_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.shutdown_sent = true;
                let meta = SegmentMetadata {
                    protocol: SegmentProtocol::CloseSessionRequest,
                    session_id: this.session_id,
                    seq: this.tx_seq,
                    unack_seq: 0,
                    window_size: 64,
                    payload_len: 0,
                    padding_len: 0,
                    flags: 0,
                };
                if let Ok(wire) = this.seal_into_slab(meta, &[]) {
                    let _ = this.writer_tx.send_item(wire);
                } else {
                    this.writer_tx.abort_send();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Inbound & Outbound entrypoints
// ---------------------------------------------------------------------------

/// Mieru inbound acceptor.
#[derive(Clone)]
pub struct MieruInbound {
    config: MieruInboundConfig,
    user_credentials: Arc<[(MieruUser, [u8; 32])]>,
    replay_guard: Arc<ReplayGuard>,
}

impl MieruInbound {
    pub fn new(config: MieruInboundConfig) -> Self {
        let user_credentials: Arc<[(MieruUser, [u8; 32])]> = config
            .users
            .iter()
            .map(|u| (u.clone(), u.credential_hash()))
            .collect();
        let replay_guard = Arc::new(ReplayGuard::new(config.replay_window_secs));
        Self {
            config,
            user_credentials,
            replay_guard,
        }
    }

    pub fn config(&self) -> &MieruInboundConfig {
        &self.config
    }

    /// Authenticates an incoming Mieru connection and upgrades it into a
    /// multiplexed `MieruSession`.
    ///
    /// Active-probing resistance: on any authentication, replay, or decryption
    /// failure, returns an error without writing any protocol response.
    pub async fn accept<IO>(&self, io: IO) -> Result<(MieruUser, MieruSession)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.accept_with_timeout(io, HANDSHAKE_TIMEOUT).await
    }

    /// Authenticates an incoming Mieru connection with an explicit handshake timeout.
    pub async fn accept_with_timeout<IO>(
        &self,
        mut io: IO,
        handshake_timeout: Duration,
    ) -> Result<(MieruUser, MieruSession)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (user, cipher) = tokio::time::timeout(handshake_timeout, async {
            let mut handshake_prefix = [0u8; SALT_LEN + METADATA_WIRE_LEN];
            io.read_exact(&mut handshake_prefix)
                .await
                .context("read Mieru session salt and initial metadata")?;

            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(&handshake_prefix[..SALT_LEN]);
            let mut wire_meta = [0u8; METADATA_WIRE_LEN];
            wire_meta.copy_from_slice(&handshake_prefix[SALT_LEN..]);

            let now = current_unix_secs();
            // Read-only replay check before authentication so unauthenticated floods
            // cannot insert entries into or trigger pruning of the replay cache.
            self.replay_guard.check(&salt, now)?;

            let current_win = time_window(now, DEFAULT_TIME_WINDOW_SECS);
            let candidate_windows = [
                current_win,
                current_win.saturating_sub(1),
                current_win.saturating_add(1),
            ];

            let mut matched: Option<(
                MieruUser,
                SegmentCipher,
                SegmentMetadata,
                [u8; METADATA_PLAIN_LEN],
            )> = None;

            let hkdf_salt = Salt::new(HKDF_SHA256, &salt);
            'outer: for (user, cred_hash) in self.user_credentials.iter() {
                let prk = hkdf_salt.extract(cred_hash);
                for &win in &candidate_windows {
                    let key = expand_session_key(&prk, win)?;
                    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key)
                        .map_err(|_| anyhow::anyhow!("invalid ChaCha20-Poly1305 key"))?;
                    let trial_key = LessSafeKey::new(unbound);
                    if let Ok((meta, meta_plain)) =
                        SegmentCipher::open_metadata_with_key(&trial_key, &wire_meta)
                    {
                        matched = Some((
                            user.clone(),
                            SegmentCipher::from_key(trial_key),
                            meta,
                            meta_plain,
                        ));
                        break 'outer;
                    }
                }
            }

            let (user, cipher, meta, meta_plain) =
                matched.ok_or_else(|| anyhow::anyhow!("Mieru authentication failed"))?;

            // Consume and authenticate the initial handshake segment body (if any).
            let body_plain_len = meta.payload_len as usize + meta.padding_len as usize;
            if body_plain_len > 0 {
                let mut wire_body = vec![0u8; NONCE_LEN + body_plain_len + TAG_LEN];
                io.read_exact(&mut wire_body)
                    .await
                    .context("read Mieru initial body")?;
                let _ = cipher.open_body(&meta, &meta_plain, &wire_body)?;
            }

            ensure!(
                meta.protocol == SegmentProtocol::AckClientToServer,
                "unexpected initial Mieru handshake segment: {:?}",
                meta.protocol
            );

            // Atomically record the authenticated salt (also catching concurrent duplicates).
            self.replay_guard.check_and_insert(salt, now)?;

            Ok::<_, anyhow::Error>((user, cipher))
        })
        .await
        .map_err(|_| anyhow::anyhow!("Mieru handshake timed out"))??;

        let session = MieruSession::spawn(SessionRole::Server, io, cipher);
        Ok((user, session))
    }
}

/// Mieru outbound client.
#[derive(Clone, Debug)]
pub struct MieruOutbound {
    config: MieruOutboundConfig,
    cred_hash: [u8; 32],
}

impl MieruOutbound {
    pub fn new(config: MieruOutboundConfig) -> Self {
        let cred_hash = hash_credentials(&config.username, &config.password);
        Self { config, cred_hash }
    }

    pub fn config(&self) -> &MieruOutboundConfig {
        &self.config
    }

    /// Performs the Mieru client handshake over an existing transport `io` and
    /// returns a multiplexed `MieruSession`.
    pub async fn connect_over<IO>(&self, mut io: IO) -> Result<MieruSession>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let salt = generate_salt()?;
        let now = current_unix_secs();
        let win = time_window(now, DEFAULT_TIME_WINDOW_SECS);
        let key = derive_session_key(&self.cred_hash, &salt, win)?;
        let cipher = SegmentCipher::new(&key)?;

        // Coalesce 32-byte salt + initial authenticated handshake segment with
        // random padding into a single write_all call.
        let hello = Segment::new(SegmentProtocol::AckClientToServer, 0, 0, Bytes::new());
        let mut rng = FastPrng::from_system_random();
        let pad = rng.padding_len(64);
        let mut wire =
            Vec::with_capacity(SALT_LEN + METADATA_WIRE_LEN + NONCE_LEN + pad as usize + TAG_LEN);
        wire.extend_from_slice(&salt);
        cipher.seal_segment_into(&hello, pad, &mut rng, &mut wire)?;
        io.write_all(&wire)
            .await
            .context("write Mieru client handshake")?;
        io.flush().await.context("flush Mieru client handshake")?;

        Ok(MieruSession::spawn(SessionRole::Client, io, cipher))
    }

    /// Connects to the configured Mieru server over TCP and returns a `MieruSession`.
    pub async fn connect_tcp(&self) -> Result<MieruSession> {
        let stream = TcpStream::connect((self.config.server.as_str(), self.config.port))
            .await
            .with_context(|| {
                format!(
                    "connect Mieru TCP server {}:{}",
                    self.config.server, self.config.port
                )
            })?;
        self.connect_over(stream).await
    }

    /// Convenience helper: connects over `io` and immediately opens a stream to `target`.
    pub async fn dial<IO>(&self, io: IO, target: &Target) -> Result<MieruStream>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = self.connect_over(io).await?;
        session.open_stream(target).await
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_and_time_windows() {
        let h1 = hash_credentials("alice", "secret123");
        let h2 = hash_credentials("bob", "secret123");
        let h3 = hash_credentials("alice", "other");
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);

        let salt = [0x42u8; SALT_LEN];
        let k_win1 = derive_session_key(&h1, &salt, time_window(120, 60)).unwrap();
        let k_win1_same = derive_session_key(&h1, &salt, time_window(179, 60)).unwrap();
        let k_win2 = derive_session_key(&h1, &salt, time_window(180, 60)).unwrap();
        assert_eq!(k_win1, k_win1_same);
        assert_ne!(k_win1, k_win2);

        let salt2 = [0x43u8; SALT_LEN];
        let k_salt2 = derive_session_key(&h1, &salt2, time_window(120, 60)).unwrap();
        assert_ne!(k_win1, k_salt2);
    }

    #[test]
    fn aead_segment_seal_open_with_padding() {
        let key = [0x11u8; 32];
        let cipher = SegmentCipher::new(&key).unwrap();

        let protocols = [
            SegmentProtocol::OpenSessionRequest,
            SegmentProtocol::OpenSessionResponse,
            SegmentProtocol::CloseSessionRequest,
            SegmentProtocol::CloseSessionResponse,
            SegmentProtocol::DataClientToServer,
            SegmentProtocol::DataServerToClient,
            SegmentProtocol::AckClientToServer,
            SegmentProtocol::AckServerToClient,
        ];

        for (i, &proto) in protocols.iter().enumerate() {
            let payload = Bytes::from(format!("payload-{i}"));
            let seg = Segment::new(proto, i as u32 + 1, i as u32 * 10, payload.clone());
            let pad_len = (i as u16) * 17 + 5;
            let wire = cipher.seal_segment(&seg, pad_len).unwrap();
            let decoded = cipher.open_segment(&wire).unwrap();
            assert_eq!(decoded.metadata.protocol, proto);
            assert_eq!(decoded.metadata.session_id, i as u32 + 1);
            assert_eq!(decoded.metadata.seq, i as u32 * 10);
            assert_eq!(decoded.metadata.padding_len, pad_len);
            assert_eq!(decoded.payload, payload);
        }
    }

    #[tokio::test]
    async fn metadata_and_data_framing_roundtrip() {
        let targets = [
            Target {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                port: 443,
            },
            Target {
                host: Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                port: 8443,
            },
            Target {
                host: Host::Name("example.com".to_owned()),
                port: 80,
            },
        ];
        for t in &targets {
            let enc = encode_target(t).unwrap();
            let dec = decode_target(&enc).unwrap();
            assert_eq!(&dec, t);
        }

        let key = [0x22u8; 32];
        let cipher = SegmentCipher::new(&key).unwrap();
        let (mut a, mut b) = tokio::io::duplex(4096);
        let seg = Segment::new(
            SegmentProtocol::DataClientToServer,
            7,
            99,
            Bytes::from_static(b"hello mieru wire"),
        );
        cipher.write_segment(&mut a, &seg, 33).await.unwrap();
        a.flush().await.unwrap();
        let got = cipher.read_segment(&mut b).await.unwrap();
        assert_eq!(got.metadata.protocol, SegmentProtocol::DataClientToServer);
        assert_eq!(got.metadata.session_id, 7);
        assert_eq!(got.metadata.seq, 99);
        assert_eq!(got.payload, Bytes::from_static(b"hello mieru wire"));
    }

    #[test]
    fn replay_and_bad_tag_rejection() {
        let guard = ReplayGuard::new(60);
        let salt = [0xAAu8; SALT_LEN];
        assert!(guard.check_and_insert(salt, 1000).is_ok());
        assert!(guard.check_and_insert(salt, 1030).is_err());
        // After replay window expires, salt is pruned and accepted again.
        assert!(guard.check_and_insert(salt, 1061).is_ok());

        let cipher = SegmentCipher::new(&[0x33u8; 32]).unwrap();
        let wrong_cipher = SegmentCipher::new(&[0x44u8; 32]).unwrap();
        let seg = Segment::new(
            SegmentProtocol::DataServerToClient,
            3,
            1,
            Bytes::from_static(b"secret data"),
        );
        let mut wire = cipher.seal_segment(&seg, 16).unwrap();

        // Wrong key must fail.
        assert!(wrong_cipher.open_segment(&wire).is_err());

        // Flipping a bit in metadata ciphertext must fail.
        wire[NONCE_LEN + 2] ^= 0x01;
        assert!(cipher.open_segment(&wire).is_err());
        wire[NONCE_LEN + 2] ^= 0x01;

        // Flipping a bit in payload ciphertext must fail.
        let last = wire.len() - 1;
        wire[last] ^= 0x80;
        assert!(cipher.open_segment(&wire).is_err());
    }

    #[tokio::test]
    async fn multiplexed_stream_roundtrip_over_duplex() {
        let user = MieruUser {
            name: "alice".to_owned(),
            password: "s3cr3t-password".to_owned(),
        };
        let inbound = MieruInbound::new(MieruInboundConfig {
            listen: None,
            port: 0,
            users: vec![user.clone()],
            transport: MieruTransport::Tcp,
            mtu: DEFAULT_MTU,
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
        });
        let outbound = MieruOutbound::new(MieruOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: 8443,
            username: user.name.clone(),
            password: user.password.clone(),
            transport: MieruTransport::Tcp,
            multiplexing: MieruMultiplexingLevel::Middle,
            mtu: DEFAULT_MTU,
        });

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let (authed_user, session) = inbound.accept(server_io).await.unwrap();
            assert_eq!(authed_user.name, "alice");

            // Accept two multiplexed streams and echo their payloads with a prefix.
            for _ in 0..2 {
                let (target, mut stream) = session.accept_stream().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap();
                    let mut reply = format!("echo({}):", target.authority()).into_bytes();
                    reply.extend_from_slice(&buf[..n]);
                    stream.write_all(&reply).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
        });

        let client_session = outbound.connect_over(client_io).await.unwrap();

        let t1 = Target {
            host: Host::Name("one.example".to_owned()),
            port: 443,
        };
        let t2 = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            port: 8080,
        };

        let mut s1 = client_session.open_stream(&t1).await.unwrap();
        let mut s2 = client_session.open_stream(&t2).await.unwrap();

        s1.write_all(b"ping-1").await.unwrap();
        s2.write_all(b"ping-2").await.unwrap();

        let mut r1 = vec![0u8; 128];
        let n1 = s1.read(&mut r1).await.unwrap();
        assert_eq!(&r1[..n1], b"echo(one.example:443):ping-1");

        let mut r2 = vec![0u8; 128];
        let n2 = s2.read(&mut r2).await.unwrap();
        assert_eq!(&r2[..n2], b"echo(10.0.0.1:8080):ping-2");

        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn mieru_accept_times_out_on_silent_client() {
        let (_client_io, server_io) = tokio::io::duplex(16 * 1024);
        let inbound = MieruInbound::new(MieruInboundConfig {
            users: vec![MieruUser {
                name: "alice".to_owned(),
                password: "secret-password".to_owned(),
            }],
            ..Default::default()
        });

        let err = inbound
            .accept_with_timeout(server_io, Duration::from_millis(40))
            .await
            .err()
            .expect("silent client must time out");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn replay_guard_read_only_check_and_unauthed_isolation() {
        let guard = ReplayGuard::new(60);
        let salt = [0xBBu8; SALT_LEN];
        // Pre-auth read-only check must not insert the salt.
        assert!(guard.check(&salt, 1000).is_ok());
        assert!(guard.check(&salt, 1000).is_ok());
        // Post-auth insert records it; subsequent pre-auth checks reject until expiry.
        assert!(guard.check_and_insert(salt, 1000).is_ok());
        assert!(guard.check(&salt, 1030).is_err());
        assert!(guard.check(&salt, 1061).is_ok());
        assert!(guard.check_and_insert(salt, 1061).is_ok());
    }

    #[tokio::test]
    async fn bulk_transfer_backpressure_and_ack_coalescing() {
        fn assert_send_unpin<T: Send + Unpin + 'static>() {}
        assert_send_unpin::<MieruStream>();

        let user = MieruUser {
            name: "bulk".to_owned(),
            password: "bulk-password".to_owned(),
        };
        let inbound = MieruInbound::new(MieruInboundConfig {
            users: vec![user.clone()],
            ..Default::default()
        });
        let outbound = MieruOutbound::new(MieruOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: 8443,
            username: user.name.clone(),
            password: user.password.clone(),
            transport: MieruTransport::Tcp,
            multiplexing: MieruMultiplexingLevel::High,
            mtu: DEFAULT_MTU,
        });

        // Small duplex buffer forces writer channel backpressure (slow-path reserve_owned).
        let (client_io, server_io) = tokio::io::duplex(8 * 1024);
        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let server_task = tokio::spawn(async move {
            let (_user, session) = inbound.accept(server_io).await.unwrap();
            let (_target, mut stream) = session.accept_stream().await.unwrap();
            let mut received = Vec::with_capacity(expected.len());
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
        });

        let client_session = outbound.connect_over(client_io).await.unwrap();
        let target = Target {
            host: Host::Name("bulk.example".to_owned()),
            port: 443,
        };
        let mut stream = client_session.open_stream(&target).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn open_stream_cancellation_cleans_streams_and_pending_opens() {
        let key = [0x55u8; 32];
        let cipher = SegmentCipher::new(&key).unwrap();
        let (client_io, _silent_server_io) = tokio::io::duplex(16 * 1024);
        let session = MieruSession::spawn(SessionRole::Client, client_io, cipher);

        let target = Target {
            host: Host::Name("cancel.example".to_owned()),
            port: 443,
        };
        let res =
            tokio::time::timeout(Duration::from_millis(25), session.open_stream(&target)).await;
        assert!(
            res.is_err(),
            "open_stream should time out when server never replies"
        );

        let st = session.state.lock().unwrap();
        assert!(st.streams.is_empty(), "streams entry leaked on cancel");
        assert!(
            st.pending_opens.is_empty(),
            "pending_opens entry leaked on cancel"
        );
    }

    #[tokio::test]
    async fn connect_over_coalesces_handshake_write_and_trial_auth_matches_later_user() {
        struct CountingWrite<S> {
            inner: S,
            writes: Arc<AtomicU32>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for CountingWrite<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for CountingWrite<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes.fetch_add(1, Ordering::Relaxed);
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let u1 = MieruUser {
            name: "first".to_owned(),
            password: "pw1".to_owned(),
        };
        let u2 = MieruUser {
            name: "second".to_owned(),
            password: "pw2".to_owned(),
        };
        let inbound = MieruInbound::new(MieruInboundConfig {
            users: vec![u1, u2.clone()],
            ..Default::default()
        });
        let outbound = MieruOutbound::new(MieruOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: 8443,
            username: u2.name.clone(),
            password: u2.password.clone(),
            transport: MieruTransport::Tcp,
            multiplexing: MieruMultiplexingLevel::Low,
            mtu: DEFAULT_MTU,
        });

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let writes = Arc::new(AtomicU32::new(0));
        let wrapped_client = CountingWrite {
            inner: client_io,
            writes: Arc::clone(&writes),
        };

        let server_task = tokio::spawn(async move {
            let (authed, _session) = inbound.accept(server_io).await.unwrap();
            assert_eq!(authed.name, "second");
        });

        let _client_session = outbound.connect_over(wrapped_client).await.unwrap();
        assert_eq!(
            writes.load(Ordering::Relaxed),
            1,
            "salt and initial hello segment should coalesce into a single write"
        );
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn stream_poll_read_drains_multiple_ready_segments_in_single_read() {
        let cipher = SegmentCipher::new(&[0x77u8; 32]).unwrap();
        let (rx_tx, rx) = mpsc::channel(64);
        let (writer_tx, _writer_rx) = mpsc::channel(16);
        let state = Arc::new(Mutex::new(SessionState {
            streams: HashMap::new(),
            pending_opens: HashMap::new(),
        }));
        let mut stream = MieruStream::new(1, SessionRole::Client, cipher, rx, writer_tx, state);

        // Enqueue 8 MTU-sized segments plus an empty chunk; a single 64 KiB read
        // must drain all of them in one call.
        let mut expected = Vec::new();
        for i in 0u8..8 {
            let chunk = vec![i.wrapping_add(1); DEFAULT_MTU as usize];
            expected.extend_from_slice(&chunk);
            rx_tx.send(Bytes::from(chunk)).await.unwrap();
            if i == 3 {
                rx_tx.send(Bytes::new()).await.unwrap();
            }
        }
        drop(rx_tx);

        let mut buf = vec![0u8; 64 * 1024];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(&buf[..n], expected.as_slice());

        // Next read observes clean EOF.
        let eof = stream.read(&mut buf).await.unwrap();
        assert_eq!(eof, 0);
    }
}
