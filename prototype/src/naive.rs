//! NaiveProxy protocol implementation (HTTP/2 & HTTP/3 CONNECT with Variant-1 padding).
//!
//! Implements both inbound (`NaiveInbound`) and outbound (`NaiveOutbound`) support for
//! NaiveProxy tunnels:
//! - HTTP/2 (`h2`) and HTTP/3 (`h3` + `quinn`) `CONNECT` method tunneling.
//! - `Proxy-Authorization: Basic ...` with constant-time credential verification.
//! - NaiveProxy padding negotiation headers (`padding`, `padding-type-request`,
//!   `padding-type-reply`) using HPACK Huffman-non-indexed characters.
//! - Variant-1 first-8-frames payload padding (`[2-byte BE payload_len][1-byte pad_len][payload][zeros]`)
//!   followed by raw unpadded passthrough.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue, PROXY_AUTHORIZATION, USER_AGENT};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinSet;
use tokio_util::sync::ReusableBoxFuture;

/// Number of initial frames padded under NaiveProxy Variant-1 padding.
pub const MAX_PADDED_FRAMES: usize = 8;

/// Maximum payload length per Variant-1 padded frame (`u16::MAX`).
pub const MAX_PADDED_PAYLOAD: usize = u16::MAX as usize;

/// Header carrying random HPACK Huffman-non-indexed padding bytes.
pub const PADDING_HEADER: &str = "padding";

/// Client request header advertising supported payload padding variants.
pub const PADDING_TYPE_REQUEST_HEADER: &str = "padding-type-request";

/// Server reply header selecting the negotiated payload padding variant.
pub const PADDING_TYPE_REPLY_HEADER: &str = "padding-type-reply";

/// Variant-1 payload padding identifier (first 8 frames framed with zero padding).
pub const PADDING_TYPE_VARIANT1: &str = "1";

/// Variant-0 payload padding identifier (no payload padding).
pub const PADDING_TYPE_NONE: &str = "0";

/// NaiveProxy Chromium client `padding-type-request` header value (Variant-1 with Variant-0 fallback).
pub const PADDING_TYPE_REQUEST_VALUE: &str = "1, 0";

/// Chrome-accurate default `User-Agent` header for NaiveProxy `CONNECT` requests.
pub const CHROME_DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

/// Chrome/Chromium HTTP/2 wire SETTINGS profile for NaiveProxy tunnels.
pub struct ChromeH2Profile;

impl ChromeH2Profile {
    /// Chrome `SETTINGS_INITIAL_WINDOW_SIZE` (6 MiB).
    pub const INITIAL_WINDOW_SIZE: u32 = 6_291_456;
    /// Chrome connection-level flow control window (15,663,105 bytes).
    pub const INITIAL_CONNECTION_WINDOW_SIZE: u32 = 15_663_105;
    /// Chrome `SETTINGS_MAX_HEADER_LIST_SIZE` (256 KiB).
    pub const MAX_HEADER_LIST_SIZE: u32 = 262_144;
    /// Chrome `SETTINGS_ENABLE_PUSH` (disabled).
    pub const ENABLE_PUSH: bool = false;
    /// Local-only per-stream H2 send buffer ceiling (256 KiB; no wire SETTINGS change).
    pub const MAX_SEND_BUFFER_SIZE: usize = 256 * 1024;

    /// Builds an `h2::client::Builder` configured with Chrome's exact HTTP/2 SETTINGS.
    pub fn client_builder() -> h2::client::Builder {
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(Self::INITIAL_WINDOW_SIZE)
            .initial_connection_window_size(Self::INITIAL_CONNECTION_WINDOW_SIZE)
            .max_header_list_size(Self::MAX_HEADER_LIST_SIZE)
            .enable_push(Self::ENABLE_PUSH)
            .max_send_buffer_size(Self::MAX_SEND_BUFFER_SIZE);
        builder
    }

    /// Builds an `h2::server::Builder` configured with Chrome-matched HTTP/2 SETTINGS.
    pub fn server_builder() -> h2::server::Builder {
        let mut builder = h2::server::Builder::new();
        builder
            .initial_window_size(Self::INITIAL_WINDOW_SIZE)
            .initial_connection_window_size(Self::INITIAL_CONNECTION_WINDOW_SIZE)
            .max_header_list_size(Self::MAX_HEADER_LIST_SIZE)
            .max_send_buffer_size(Self::MAX_SEND_BUFFER_SIZE);
        builder
    }
}

/// Builds a `quinn::TransportConfig` populated with Chrome's QUIC / HTTP/3
/// transport parameters from `xcommon::quic_fingerprint::QUIC_CHROME`.
pub fn chrome_h3_transport_config() -> quinn::TransportConfig {
    let spec = &xcommon::quic_fingerprint::QUIC_CHROME;
    let mut cfg = quinn::TransportConfig::default();
    if let Ok(timeout) =
        quinn::IdleTimeout::try_from(Duration::from_millis(spec.max_idle_timeout_ms))
    {
        cfg.max_idle_timeout(Some(timeout));
    }
    cfg.receive_window(quinn::VarInt::from_u32(spec.initial_max_data as u32));
    cfg.stream_receive_window(quinn::VarInt::from_u32(
        spec.initial_max_stream_data_bidi_local as u32,
    ));
    cfg.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
        spec.initial_max_streams_bidi as u32,
    ));
    cfg.max_concurrent_uni_streams(quinn::VarInt::from_u32(spec.initial_max_streams_uni as u32));
    cfg.datagram_receive_buffer_size(spec.max_datagram_frame_size.map(|v| v as usize));
    let _ = spec.grease_quic_bit;
    cfg.initial_mtu(spec.initial_padding_len);
    cfg
}

/// HPACK Huffman-non-indexed printable ASCII characters used by NaiveProxy's
/// `padding` header so HPACK/QPACK Huffman encoding does not compress them away.
const NON_INDEXED_HUFFMAN_CHARS: &[u8] = b"!#$%&()+,-.<=>?@";

const MIN_PADDING_HEADER_LEN: usize = 16;
const MAX_PADDING_HEADER_LEN: usize = 48;
const MAX_ACCEPTED_PADDING_HEADER_LEN: usize = 64;
const MAX_H3_WRITE_CHUNK: usize = 64 * 1024;
const H2_OUTGOING_SLAB_CAP: usize = 128 * 1024;
const H3_OUTGOING_SLAB_CAP: usize = 128 * 1024;

fn default_true() -> bool {
    true
}

fn default_https_port() -> u16 {
    443
}

/// Transport protocol for NaiveProxy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NaiveTransport {
    /// HTTP/2 over TLS (`h2`).
    #[default]
    H2,
    /// HTTP/3 over QUIC (`h3`).
    H3,
}

/// Credential entry for NaiveProxy Basic authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NaiveUser {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub email: String,
}

/// Configuration for a NaiveProxy inbound listener.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NaiveInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub transport: NaiveTransport,
    #[serde(default)]
    pub users: Vec<NaiveUser>,
    #[serde(default)]
    pub allow_anonymous: bool,
    #[serde(default = "default_true")]
    pub padding: bool,
    #[serde(default)]
    pub extra_headers: HashMap<String, String>,
}

impl Default for NaiveInboundConfig {
    fn default() -> Self {
        Self {
            tag: String::new(),
            listen: None,
            port: 0,
            transport: NaiveTransport::H2,
            users: Vec::new(),
            allow_anonymous: false,
            padding: true,
            extra_headers: HashMap::new(),
        }
    }
}

/// Configuration for a NaiveProxy outbound dialer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NaiveOutboundConfig {
    pub server: String,
    #[serde(default = "default_https_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub transport: NaiveTransport,
    #[serde(default = "default_true")]
    pub padding: bool,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub extra_headers: HashMap<String, String>,
}

// ---------------------------------------------------------------------------
// Basic Auth (constant-time)
// ---------------------------------------------------------------------------

/// Encodes `username:password` into a `Proxy-Authorization` Basic header value.
pub fn encode_basic_auth(username: &str, password: &str) -> String {
    let raw = format!("{username}:{password}");
    format!("Basic {}", BASE64_STANDARD.encode(raw.as_bytes()))
}

/// Constant-time byte-slice equality (returns `false` if lengths differ).
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Verifies a `Proxy-Authorization` header value against `users` using constant-time
/// credential comparison. Returns the matching user if valid.
pub fn verify_basic_auth<'a>(header_value: &str, users: &'a [NaiveUser]) -> Option<&'a NaiveUser> {
    let encoded = header_value.strip_prefix("Basic ")?.trim();
    let decoded = BASE64_STANDARD.decode(encoded).ok()?;
    let decoded_str = std::str::from_utf8(&decoded).ok()?;
    let (username, password) = decoded_str.split_once(':')?;

    let mut matched: Option<&'a NaiveUser> = None;
    for user in users {
        let user_ok = ct_eq_bytes(username.as_bytes(), user.username.as_bytes());
        let pass_ok = ct_eq_bytes(password.as_bytes(), user.password.as_bytes());
        if user_ok && pass_ok && matched.is_none() {
            matched = Some(user);
        }
    }
    matched
}

// ---------------------------------------------------------------------------
// Padding Negotiation Headers
// ---------------------------------------------------------------------------

fn random_bytes(buf: &mut [u8]) {
    if crate::shadowsocks::fill_random(buf).is_err() {
        // Fallback deterministic-free entropy from system time if CSPRNG ever fails.
        let mut seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        for b in buf.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }
    }
}

fn fill_padding_header_bytes(buf: &mut [u8; MAX_PADDING_HEADER_LEN + 1]) -> &[u8] {
    random_bytes(buf);
    let span = MAX_PADDING_HEADER_LEN - MIN_PADDING_HEADER_LEN + 1;
    let len = MIN_PADDING_HEADER_LEN + (buf[0] as usize % span);
    let payload = &mut buf[1..1 + len];
    for b in payload.iter_mut() {
        *b = NON_INDEXED_HUFFMAN_CHARS[*b as usize % NON_INDEXED_HUFFMAN_CHARS.len()];
    }
    payload
}

/// Generates a NaiveProxy `padding` header value consisting of 16..=48 random
/// HPACK Huffman-non-indexed characters.
pub fn generate_padding_header() -> String {
    let mut buf = [0u8; MAX_PADDING_HEADER_LEN + 1];
    let bytes = fill_padding_header_bytes(&mut buf);
    // SAFETY: `NON_INDEXED_HUFFMAN_CHARS` is pure ASCII.
    std::str::from_utf8(bytes)
        .expect("ASCII padding header")
        .to_owned()
}

fn generate_padding_header_value() -> HeaderValue {
    let mut buf = [0u8; MAX_PADDING_HEADER_LEN + 1];
    let bytes = fill_padding_header_bytes(&mut buf);
    HeaderValue::from_bytes(bytes).expect("ASCII padding header value")
}

fn parse_extra_headers(raw: &HashMap<String, String>) -> Vec<(HeaderName, HeaderValue)> {
    let mut parsed = Vec::with_capacity(raw.len());
    for (k, v) in raw {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            parsed.push((name, val));
        }
    }
    parsed
}

/// Validates that a `padding` header value is non-empty, within bounds, and
/// consists only of HPACK Huffman-non-indexed printable ASCII characters.
pub fn validate_padding_header(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ACCEPTED_PADDING_HEADER_LEN {
        return false;
    }
    bytes.iter().all(|b| NON_INDEXED_HUFFMAN_CHARS.contains(b))
}

/// Parses a `padding-type-request` header (e.g. `"1"` or `"1, 0"`) and returns
/// `true` if Variant-1 padding (`"1"`) is offered.
pub fn parse_padding_type_request(value: &str) -> bool {
    value
        .split(',')
        .any(|token| token.trim() == PADDING_TYPE_VARIANT1)
}

/// Parses a `padding-type-reply` header and returns `true` if Variant-1 padding
/// (`"1"`) was selected by the server.
pub fn parse_padding_type_reply(value: &str) -> bool {
    value.trim() == PADDING_TYPE_VARIANT1
}

// ---------------------------------------------------------------------------
// Variant-1 Payload Padding Codec & Stream
// ---------------------------------------------------------------------------

/// Stateful encoder/decoder for NaiveProxy Variant-1 payload padding.
///
/// The first [`MAX_PADDED_FRAMES`] (8) frames in each direction are encoded as:
/// `[2-byte big-endian payload_len][1-byte pad_len][payload][pad_len zero bytes]`
///
/// After 8 frames have been sent (or received), all subsequent bytes pass through
/// without framing or padding.
#[derive(Clone, Debug)]
pub struct NaivePaddingCodec {
    enabled: bool,
    frames_sent: usize,
    frames_recv: usize,
}

impl NaivePaddingCodec {
    /// Creates a new codec. When `enabled` is `false`, all data passes through raw.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            frames_sent: 0,
            frames_recv: 0,
        }
    }

    /// Returns `true` if Variant-1 padding is active.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Number of padded frames encoded so far.
    pub fn frames_sent(&self) -> usize {
        self.frames_sent
    }

    /// Number of padded frames decoded so far.
    pub fn frames_recv(&self) -> usize {
        self.frames_recv
    }

    /// Returns `true` if the next outgoing write still requires Variant-1 framing.
    pub fn needs_send_padding(&self) -> bool {
        self.enabled && self.frames_sent < MAX_PADDED_FRAMES
    }

    /// Returns `true` if incoming reads still expect Variant-1 framing.
    pub fn needs_recv_padding(&self) -> bool {
        self.enabled && self.frames_recv < MAX_PADDED_FRAMES
    }

    /// Encodes `payload` into `out` using a random padding length (`0..=255`)
    /// while `frames_sent < MAX_PADDED_FRAMES`, or appends raw bytes afterwards.
    pub fn encode(&mut self, payload: &[u8], out: &mut BytesMut) {
        if !self.needs_send_padding() {
            out.extend_from_slice(payload);
            return;
        }
        let mut remaining = payload;
        while !remaining.is_empty() && self.needs_send_padding() {
            let chunk_len = remaining.len().min(MAX_PADDED_PAYLOAD);
            let (chunk, rest) = remaining.split_at(chunk_len);
            let mut pad_byte = [0u8; 1];
            random_bytes(&mut pad_byte);
            self.encode_frame_with_pad(chunk, pad_byte[0], out);
            remaining = rest;
        }
        if !remaining.is_empty() {
            out.extend_from_slice(remaining);
        }
    }

    /// Encodes a single frame with an explicit `pad_len` (useful for deterministic tests).
    /// If already past [`MAX_PADDED_FRAMES`] or disabled, appends `payload` raw.
    pub fn encode_frame_with_pad(&mut self, payload: &[u8], pad_len: u8, out: &mut BytesMut) {
        if !self.needs_send_padding() {
            out.extend_from_slice(payload);
            return;
        }
        debug_assert!(payload.len() <= MAX_PADDED_PAYLOAD);
        let payload_len = payload.len().min(MAX_PADDED_PAYLOAD);
        out.reserve(3 + payload_len + pad_len as usize);
        out.put_u16(payload_len as u16);
        out.put_u8(pad_len);
        out.extend_from_slice(&payload[..payload_len]);
        out.put_bytes(0, pad_len as usize);
        self.frames_sent += 1;
    }

    /// Decodes as many complete Variant-1 frames (or raw passthrough bytes once
    /// `frames_recv >= MAX_PADDED_FRAMES`) as possible from `src` into `dst`.
    /// Returns the number of plaintext bytes appended to `dst`.
    pub fn decode(&mut self, src: &mut BytesMut, dst: &mut BytesMut) -> Result<usize> {
        let mut written = 0;

        while self.needs_recv_padding() {
            if src.len() < 3 {
                return Ok(written);
            }
            let payload_len = u16::from_be_bytes([src[0], src[1]]) as usize;
            let pad_len = src[2] as usize;
            let frame_len = 3 + payload_len + pad_len;
            if src.len() < frame_len {
                return Ok(written);
            }

            src.advance(3);
            let payload = src.split_to(payload_len);
            dst.extend_from_slice(&payload);
            written += payload_len;
            src.advance(pad_len);
            self.frames_recv += 1;
        }

        if !src.is_empty() {
            let n = src.len();
            dst.extend_from_slice(src);
            src.clear();
            written += n;
        }

        Ok(written)
    }
}

/// Async stream wrapper applying NaiveProxy Variant-1 padding to the first 8
/// frames in each direction, then passing through raw bytes.
pub struct NaivePaddedStream<S> {
    inner: S,
    codec: NaivePaddingCodec,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_buf: BytesMut,
    eof: bool,
}

impl<S> NaivePaddedStream<S> {
    /// Wraps `inner` with Variant-1 padding enabled or disabled.
    ///
    /// Buffers are allocated lazily on first padded I/O and released once the
    /// initial 8 Variant-1 frames finish and the stream switches to passthrough.
    pub fn new(inner: S, padding_enabled: bool) -> Self {
        Self {
            inner,
            codec: NaivePaddingCodec::new(padding_enabled),
            read_raw: BytesMut::new(),
            read_plain: BytesMut::new(),
            write_buf: BytesMut::new(),
            eof: false,
        }
    }

    /// Returns a reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Consumes the wrapper and returns the underlying stream.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Returns a reference to the padding codec state.
    pub fn codec(&self) -> &NaivePaddingCodec {
        &self.codec
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NaivePaddedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !this.read_plain.is_empty() {
                let to_copy = buf.remaining().min(this.read_plain.len());
                buf.put_slice(&this.read_plain[..to_copy]);
                this.read_plain.advance(to_copy);
                if this.read_plain.is_empty() && !this.codec.needs_recv_padding() {
                    this.read_plain = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }

            // Fast path: once past 8 padded frames (or padding disabled),
            // drain any leftover raw bytes directly into `buf`, release buffers,
            // and read directly from `inner`.
            if !this.codec.needs_recv_padding() {
                if !this.read_raw.is_empty() {
                    let to_copy = buf.remaining().min(this.read_raw.len());
                    buf.put_slice(&this.read_raw[..to_copy]);
                    this.read_raw.advance(to_copy);
                    if this.read_raw.is_empty() {
                        this.read_raw = BytesMut::new();
                        if this.read_plain.capacity() > 0 {
                            this.read_plain = BytesMut::new();
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
                if this.read_raw.capacity() > 0 {
                    this.read_raw = BytesMut::new();
                }
                if this.read_plain.capacity() > 0 {
                    this.read_plain = BytesMut::new();
                }
                if this.eof {
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            // Decode any complete Variant-1 frames already in `read_raw`
            // directly into `buf`, spilling only excess payload into `read_plain`.
            let before_filled = buf.filled().len();
            while this.codec.needs_recv_padding() && buf.remaining() > 0 {
                if this.read_raw.len() < 3 {
                    break;
                }
                let payload_len = u16::from_be_bytes([this.read_raw[0], this.read_raw[1]]) as usize;
                let pad_len = this.read_raw[2] as usize;
                let frame_len = 3 + payload_len + pad_len;
                if this.read_raw.len() < frame_len {
                    break;
                }

                this.read_raw.advance(3);
                let direct = buf.remaining().min(payload_len);
                buf.put_slice(&this.read_raw[..direct]);
                if direct < payload_len {
                    this.read_plain
                        .extend_from_slice(&this.read_raw[direct..payload_len]);
                }
                this.read_raw.advance(payload_len + pad_len);
                this.codec.frames_recv += 1;
            }

            // If frame 8 just completed, serve any trailing raw bytes directly
            // and drop the read buffers once drained.
            if !this.codec.needs_recv_padding() {
                if !this.read_raw.is_empty() && buf.remaining() > 0 {
                    let to_copy = buf.remaining().min(this.read_raw.len());
                    buf.put_slice(&this.read_raw[..to_copy]);
                    this.read_raw.advance(to_copy);
                }
                if this.read_raw.is_empty() {
                    this.read_raw = BytesMut::new();
                    if this.read_plain.is_empty() && this.read_plain.capacity() > 0 {
                        this.read_plain = BytesMut::new();
                    }
                }
            }

            if buf.filled().len() > before_filled {
                return Poll::Ready(Ok(()));
            }

            // If frame 8 had an empty payload and completed padding, loop back
            // to enter the direct passthrough fast path without allocating.
            if !this.codec.needs_recv_padding() {
                continue;
            }

            if this.eof {
                if !this.read_raw.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated NaiveProxy padded frame",
                    )));
                }
                return Poll::Ready(Ok(()));
            }

            // Read directly into `read_raw`'s uninitialized spare capacity,
            // avoiding an intermediate `[0u8; 8192]` zeroed stack buffer and copy.
            if this.read_raw.capacity() - this.read_raw.len() < 4096 {
                this.read_raw.reserve(8192);
            }
            let spare = this.read_raw.spare_capacity_mut();
            let cap = spare.len().min(16 * 1024);
            let mut read_buf = ReadBuf::uninit(&mut spare[..cap]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read_buf))?;
            let n = read_buf.filled().len();
            if n == 0 {
                this.eof = true;
                if !this.read_raw.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated NaiveProxy padded frame",
                    )));
                }
                return Poll::Ready(Ok(()));
            }
            // SAFETY: `poll_read` initialized `n` bytes at the start of `spare`.
            unsafe {
                this.read_raw.advance_mut(n);
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NaivePaddedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();

        // Drain any previously encoded bytes first.
        while !this.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to flush NaiveProxy padded frame",
                )));
            }
            this.write_buf.advance(n);
        }
        if !this.codec.needs_send_padding() && this.write_buf.capacity() > 0 {
            this.write_buf = BytesMut::new();
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if !this.codec.needs_send_padding() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        // Encode up to MAX_PADDED_PAYLOAD in one frame.
        let to_consume = buf.len().min(MAX_PADDED_PAYLOAD);
        this.codec.encode(&buf[..to_consume], &mut this.write_buf);

        // Best-effort write immediately.
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write NaiveProxy padded frame",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if this.write_buf.is_empty() && !this.codec.needs_send_padding() {
            this.write_buf = BytesMut::new();
        }

        Poll::Ready(Ok(to_consume))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();

        // Drain any previously encoded bytes first.
        while !this.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to flush NaiveProxy padded frame",
                )));
            }
            this.write_buf.advance(n);
        }
        if !this.codec.needs_send_padding() {
            if this.write_buf.capacity() > 0 {
                this.write_buf = BytesMut::new();
            }
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }

        let buf = bufs
            .iter()
            .find(|b| !b.is_empty())
            .map_or(&[][..], |b| &b[..]);
        self.poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        !self.codec.needs_send_padding()
            && self.write_buf.is_empty()
            && self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while !this.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to flush NaiveProxy write buffer",
                )));
            }
            this.write_buf.advance(n);
        }
        if !this.codec.needs_send_padding() && this.write_buf.capacity() > 0 {
            this.write_buf = BytesMut::new();
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// HTTP/2 Bidirectional Stream Adapter
// ---------------------------------------------------------------------------

/// Adapts an `h2` (`RecvStream`, `SendStream<Bytes>`) pair into an
/// `AsyncRead + AsyncWrite + Unpin + Send` stream.
pub struct H2BidiStream {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    recv_buf: Bytes,
    outgoing: BytesMut,
    pending_err: Option<io::Error>,
    send_closed: bool,
}

impl H2BidiStream {
    pub fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            recv_buf: Bytes::new(),
            outgoing: BytesMut::new(),
            pending_err: None,
            send_closed: false,
        }
    }
}

impl AsyncRead for H2BidiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }

        let mut bytes_read = 0usize;

        if !this.recv_buf.is_empty() {
            let to_copy = buf.remaining().min(this.recv_buf.len());
            buf.put_slice(&this.recv_buf.split_to(to_copy));
            bytes_read += to_copy;
            if buf.remaining() == 0 {
                let _ = this.recv.flow_control().release_capacity(bytes_read);
                return Poll::Ready(Ok(()));
            }
        }

        while buf.remaining() > 0 {
            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let to_copy = buf.remaining().min(chunk.len());
                    buf.put_slice(&chunk[..to_copy]);
                    bytes_read += to_copy;
                    if to_copy < chunk.len() {
                        this.recv_buf = chunk.slice(to_copy..);
                        break;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    let err = io::Error::new(io::ErrorKind::BrokenPipe, e);
                    if bytes_read > 0 {
                        let _ = this.recv.flow_control().release_capacity(bytes_read);
                        this.pending_err = Some(err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(None) => {
                    if bytes_read > 0 {
                        let _ = this.recv.flow_control().release_capacity(bytes_read);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if bytes_read > 0 {
                        let _ = this.recv.flow_control().release_capacity(bytes_read);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }

        if bytes_read > 0 {
            let _ = this.recv.flow_control().release_capacity(bytes_read);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2BidiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.send_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 send stream already closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let cap = {
            let current = this.send.capacity();
            if current > 0 {
                current
            } else {
                this.send.reserve_capacity(buf.len());
                let after = this.send.capacity();
                if after > 0 {
                    after
                } else {
                    match ready!(this.send.poll_capacity(cx)) {
                        Some(Ok(cap)) => cap,
                        Some(Err(e)) => {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                        }
                        None => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "h2 send stream closed",
                            )));
                        }
                    }
                }
            }
        };
        let n = cap.min(buf.len());
        if this.outgoing.capacity() < n {
            this.outgoing.reserve(n.max(H2_OUTGOING_SLAB_CAP));
        }
        this.outgoing.extend_from_slice(&buf[..n]);
        let data = this.outgoing.split().freeze();
        this.send
            .send_data(data, false)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.send_closed {
            this.send_closed = true;
            this.outgoing = BytesMut::new();
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// HTTP/3 Bidirectional Stream Adapter
// ---------------------------------------------------------------------------

enum H3Recv {
    Server(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>),
    Client(h3::client::RequestStream<h3_quinn::RecvStream, Bytes>),
}

impl H3Recv {
    fn poll_recv_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, h3::error::StreamError>> {
        match self {
            Self::Server(r) => r
                .poll_recv_data(cx)
                .map_ok(|opt| opt.map(|mut data| data.copy_to_bytes(data.remaining()))),
            Self::Client(r) => r
                .poll_recv_data(cx)
                .map_ok(|opt| opt.map(|mut data| data.copy_to_bytes(data.remaining()))),
        }
    }
}

enum H3Send {
    Server(h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
    Client(h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
}

impl H3Send {
    async fn send_data(&mut self, data: Bytes) -> Result<(), h3::error::StreamError> {
        match self {
            Self::Server(s) => s.send_data(data).await,
            Self::Client(s) => s.send_data(data).await,
        }
    }

    async fn finish(&mut self) -> Result<(), h3::error::StreamError> {
        match self {
            Self::Server(s) => s.finish().await,
            Self::Client(s) => s.finish().await,
        }
    }
}

async fn drive_h3_send(
    mut send: H3Send,
    data: Option<Bytes>,
) -> (H3Send, Result<(), h3::error::StreamError>) {
    let res = match data {
        Some(buf) => send.send_data(buf).await,
        None => send.finish().await,
    };
    (send, res)
}

enum H3SendState {
    Idle(H3Send),
    Sending,
    Finishing,
    Closed,
}

/// Adapts an `h3` (`SendStream`, `RecvStream`) pair directly into an
/// `AsyncRead + AsyncWrite + Unpin + Send` stream (mirroring [`H2BidiStream`])
/// without spawning intermediate bridge tasks or allocating duplex buffers.
pub struct H3BidiStream {
    recv: H3Recv,
    recv_buf: Bytes,
    outgoing: BytesMut,
    pending_err: Option<io::Error>,
    recv_eof: bool,
    send_state: H3SendState,
    send_fut: ReusableBoxFuture<'static, (H3Send, Result<(), h3::error::StreamError>)>,
}

impl H3BidiStream {
    /// Wraps an `h3` server `(SendStream, RecvStream)` pair.
    pub fn from_server(
        send: h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
        recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    ) -> Self {
        Self {
            recv: H3Recv::Server(recv),
            recv_buf: Bytes::new(),
            outgoing: BytesMut::new(),
            pending_err: None,
            recv_eof: false,
            send_state: H3SendState::Idle(H3Send::Server(send)),
            send_fut: ReusableBoxFuture::new(std::future::pending()),
        }
    }

    /// Wraps an `h3` client `(SendStream, RecvStream)` pair.
    pub fn from_client(
        send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
        recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    ) -> Self {
        Self {
            recv: H3Recv::Client(recv),
            recv_buf: Bytes::new(),
            outgoing: BytesMut::new(),
            pending_err: None,
            recv_eof: false,
            send_state: H3SendState::Idle(H3Send::Client(send)),
            send_fut: ReusableBoxFuture::new(std::future::pending()),
        }
    }
}

impl AsyncRead for H3BidiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }

        let mut bytes_read = 0usize;

        if !this.recv_buf.is_empty() {
            let to_copy = buf.remaining().min(this.recv_buf.len());
            buf.put_slice(&this.recv_buf.split_to(to_copy));
            bytes_read += to_copy;
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        if this.recv_eof {
            return Poll::Ready(Ok(()));
        }

        while buf.remaining() > 0 {
            match this.recv.poll_recv_data(cx) {
                Poll::Ready(Ok(Some(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let to_copy = buf.remaining().min(chunk.len());
                    buf.put_slice(&chunk[..to_copy]);
                    bytes_read += to_copy;
                    if to_copy < chunk.len() {
                        this.recv_buf = chunk.slice(to_copy..);
                        break;
                    }
                }
                Poll::Ready(Ok(None)) => {
                    this.recv_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) if e.is_h3_no_error() => {
                    this.recv_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => {
                    let err = io::Error::new(io::ErrorKind::BrokenPipe, e);
                    if bytes_read > 0 {
                        this.pending_err = Some(err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {
                    if bytes_read > 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }

        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H3BidiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();

        // Drain any in-flight H3 DATA frame before accepting more bytes.
        match &this.send_state {
            H3SendState::Sending => {
                let (send, res) = ready!(this.send_fut.poll(cx));
                match res {
                    Ok(()) => this.send_state = H3SendState::Idle(send),
                    Err(e) => {
                        this.send_state = H3SendState::Closed;
                        this.outgoing = BytesMut::new();
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                    }
                }
            }
            H3SendState::Finishing | H3SendState::Closed => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h3 send stream already closed",
                )));
            }
            H3SendState::Idle(_) => {}
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let n = buf.len().min(MAX_H3_WRITE_CHUNK);
        if this.outgoing.capacity() < n {
            this.outgoing.reserve(n.max(H3_OUTGOING_SLAB_CAP));
        }
        this.outgoing.extend_from_slice(&buf[..n]);
        let data = this.outgoing.split().freeze();
        let send = match std::mem::replace(&mut this.send_state, H3SendState::Closed) {
            H3SendState::Idle(send) => send,
            _ => unreachable!(),
        };
        this.send_fut.set(drive_h3_send(send, Some(data)));

        // Best-effort immediate send: QUIC accepts bytes synchronously when
        // send window space is available.
        match this.send_fut.poll(cx) {
            Poll::Ready((send, Ok(()))) => {
                this.send_state = H3SendState::Idle(send);
                Poll::Ready(Ok(n))
            }
            Poll::Ready((_, Err(e))) => {
                this.send_state = H3SendState::Closed;
                this.outgoing = BytesMut::new();
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
            }
            Poll::Pending => {
                this.send_state = H3SendState::Sending;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match &this.send_state {
            H3SendState::Sending => {
                let (send, res) = ready!(this.send_fut.poll(cx));
                match res {
                    Ok(()) => {
                        this.send_state = H3SendState::Idle(send);
                        Poll::Ready(Ok(()))
                    }
                    Err(e) => {
                        this.send_state = H3SendState::Closed;
                        this.outgoing = BytesMut::new();
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
                    }
                }
            }
            H3SendState::Finishing => {
                let (_send, res) = ready!(this.send_fut.poll(cx));
                this.send_state = H3SendState::Closed;
                this.outgoing = BytesMut::new();
                match res {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e))),
                }
            }
            H3SendState::Idle(_) | H3SendState::Closed => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            match &this.send_state {
                H3SendState::Sending => {
                    let (send, res) = ready!(this.send_fut.poll(cx));
                    match res {
                        Ok(()) => this.send_state = H3SendState::Idle(send),
                        Err(e) => {
                            this.send_state = H3SendState::Closed;
                            this.outgoing = BytesMut::new();
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                        }
                    }
                }
                H3SendState::Idle(_) => {
                    let send = match std::mem::replace(&mut this.send_state, H3SendState::Closed) {
                        H3SendState::Idle(send) => send,
                        _ => unreachable!(),
                    };
                    this.outgoing = BytesMut::new();
                    this.send_fut.set(drive_h3_send(send, None));
                    this.send_state = H3SendState::Finishing;
                }
                H3SendState::Finishing => {
                    let (_send, res) = ready!(this.send_fut.poll(cx));
                    this.send_state = H3SendState::Closed;
                    this.outgoing = BytesMut::new();
                    return match res {
                        Ok(()) => Poll::Ready(Ok(())),
                        Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e))),
                    };
                }
                H3SendState::Closed => {
                    this.outgoing = BytesMut::new();
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// NaiveInbound
// ---------------------------------------------------------------------------

/// NaiveProxy inbound server supporting HTTP/2 (`h2`) and HTTP/3 (`h3`/`quinn`).
#[derive(Clone, Debug)]
pub struct NaiveInbound {
    config: NaiveInboundConfig,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
}

impl NaiveInbound {
    pub fn new(config: NaiveInboundConfig) -> Self {
        let extra_headers = parse_extra_headers(&config.extra_headers);
        Self {
            config,
            extra_headers,
        }
    }

    pub fn config(&self) -> &NaiveInboundConfig {
        &self.config
    }

    /// Authenticates an incoming `CONNECT` request's headers.
    ///
    /// If `config.users` is empty and `config.allow_anonymous` is true, returns `Ok(None)`.
    /// If `config.users` is empty without `allow_anonymous`, rejects the request.
    /// Otherwise requires a valid `Proxy-Authorization: Basic ...` header.
    pub fn authenticate(&self, headers: &HeaderMap) -> Result<Option<NaiveUser>> {
        if self.config.users.is_empty() {
            if self.config.allow_anonymous {
                return Ok(None);
            }
            return Err(anyhow!(
                "naive inbound has no configured users (set allowAnonymous=true to permit unauthenticated access)"
            ));
        }
        let auth_val = headers
            .get(PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| anyhow!("missing Proxy-Authorization header"))?;
        verify_basic_auth(auth_val, &self.config.users)
            .cloned()
            .map(Some)
            .ok_or_else(|| anyhow!("invalid NaiveProxy credentials"))
    }

    /// Determines whether Variant-1 payload padding should be enabled for a request
    /// and constructs the `200 OK` response with NaiveProxy padding headers.
    fn build_connect_response(&self, req_headers: &HeaderMap) -> Result<(Response<()>, bool)> {
        let client_offered_v1 = req_headers
            .get(PADDING_TYPE_REQUEST_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(parse_padding_type_request)
            .unwrap_or(false);

        let use_padding = self.config.padding && client_offered_v1;

        let mut builder = Response::builder().status(StatusCode::OK);
        if self.config.padding {
            builder = builder.header(
                HeaderName::from_static(PADDING_HEADER),
                generate_padding_header_value(),
            );
            builder = builder.header(
                HeaderName::from_static(PADDING_TYPE_REPLY_HEADER),
                HeaderValue::from_static(if use_padding {
                    PADDING_TYPE_VARIANT1
                } else {
                    PADDING_TYPE_NONE
                }),
            );
        }
        for (name, val) in &self.extra_headers {
            builder = builder.header(name.clone(), val.clone());
        }
        let response = builder.body(()).context("build CONNECT 200 response")?;
        Ok((response, use_padding))
    }

    /// Serves a single HTTP/2 connection (typically already wrapped in TLS with ALPN `h2`).
    ///
    /// For each authenticated `CONNECT` stream, invokes `handler(target, user, stream)`.
    pub async fn accept_h2<IO, F, Fut>(&self, io: IO, handler: F) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(String, Option<NaiveUser>, NaivePaddedStream<H2BidiStream>) -> Fut
            + Clone
            + Send
            + Sync
            + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let mut conn = ChromeH2Profile::server_builder()
            .handshake(io)
            .await
            .context("NaiveProxy H2 server handshake")?;
        let mut tasks = JoinSet::new();

        loop {
            let next = tokio::select! {
                res = conn.accept() => match res {
                    Some(next) => next,
                    None => break,
                },
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            let (request, mut respond) = match next {
                Ok(pair) => pair,
                Err(e) => {
                    if e.is_io() {
                        break;
                    }
                    return Err(e.into());
                }
            };

            if request.method() != Method::CONNECT {
                let resp = Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .body(())?;
                let _ = respond.send_response(resp, true);
                continue;
            }

            let target = match request.uri().authority() {
                Some(auth) => auth.as_str().to_owned(),
                None => {
                    let resp = Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(())?;
                    let _ = respond.send_response(resp, true);
                    continue;
                }
            };

            let user = match self.authenticate(request.headers()) {
                Ok(user) => user,
                Err(_) => {
                    let resp = Response::builder()
                        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                        .header("proxy-authenticate", "Basic realm=\"naive\"")
                        .body(())?;
                    let _ = respond.send_response(resp, true);
                    continue;
                }
            };

            let (response, use_padding) = self.build_connect_response(request.headers())?;
            let send = respond
                .send_response(response, false)
                .context("send NaiveProxy H2 CONNECT 200")?;
            let recv = request.into_body();

            while tasks.try_join_next().is_some() {}
            let stream = NaivePaddedStream::new(H2BidiStream::new(recv, send), use_padding);
            let handler = handler.clone();
            tasks.spawn(async move {
                let _ = handler(target, user, stream).await;
            });
        }

        while tasks.join_next().await.is_some() {}
        Ok(())
    }

    /// Serves a single HTTP/3 QUIC connection (`quinn::Connection`).
    ///
    /// For each authenticated `CONNECT` stream, invokes `handler(target, user, stream)`.
    pub async fn accept_h3<F, Fut>(&self, conn: quinn::Connection, handler: F) -> Result<()>
    where
        F: Fn(String, Option<NaiveUser>, NaivePaddedStream<H3BidiStream>) -> Fut
            + Clone
            + Send
            + Sync
            + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
            h3::server::builder()
                .send_grease(false)
                .build(h3_quinn::Connection::new(conn))
                .await
                .context("NaiveProxy H3 server handshake")?;

        let mut tasks = JoinSet::new();
        'accept: loop {
            let accept = h3_conn.accept();
            tokio::pin!(accept);
            let resolver = loop {
                tokio::select! {
                    res = &mut accept => match res {
                        Ok(Some(resolver)) => break resolver,
                        Ok(None) => break 'accept,
                        Err(e) if e.is_h3_no_error() => break 'accept,
                        Err(e) => return Err(e.into()),
                    },
                    _ = tasks.join_next(), if !tasks.is_empty() => continue,
                }
            };

            while tasks.try_join_next().is_some() {}
            let inbound = self.clone();
            let handler = handler.clone();
            tasks.spawn(async move {
                let Ok((request, mut stream)) = resolver.resolve_request().await else {
                    return;
                };

                if request.method() != Method::CONNECT {
                    if let Ok(resp) = Response::builder()
                        .status(StatusCode::METHOD_NOT_ALLOWED)
                        .body(())
                    {
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                    }
                    return;
                }

                let target = match request.uri().authority() {
                    Some(auth) => auth.as_str().to_owned(),
                    None => {
                        if let Ok(resp) =
                            Response::builder().status(StatusCode::BAD_REQUEST).body(())
                        {
                            let _ = stream.send_response(resp).await;
                            let _ = stream.finish().await;
                        }
                        return;
                    }
                };

                let user = match inbound.authenticate(request.headers()) {
                    Ok(user) => user,
                    Err(_) => {
                        if let Ok(resp) = Response::builder()
                            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                            .header("proxy-authenticate", "Basic realm=\"naive\"")
                            .body(())
                        {
                            let _ = stream.send_response(resp).await;
                            let _ = stream.finish().await;
                        }
                        return;
                    }
                };

                let Ok((response, use_padding)) = inbound.build_connect_response(request.headers())
                else {
                    return;
                };
                if stream.send_response(response).await.is_err() {
                    return;
                }

                let (send, recv) = stream.split();
                let h3_stream = H3BidiStream::from_server(send, recv);
                let padded = NaivePaddedStream::new(h3_stream, use_padding);
                let _ = handler(target, user, padded).await;
            });
        }

        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// NaiveOutbound
// ---------------------------------------------------------------------------

/// NaiveProxy outbound client supporting HTTP/2 (`h2`) and HTTP/3 (`h3`/`quinn`).
#[derive(Clone, Debug)]
pub struct NaiveOutbound {
    config: NaiveOutboundConfig,
    proxy_auth_header: Option<HeaderValue>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    has_custom_ua: bool,
}

impl NaiveOutbound {
    pub fn new(config: NaiveOutboundConfig) -> Self {
        let proxy_auth_header = if !config.username.is_empty() || !config.password.is_empty() {
            HeaderValue::from_str(&encode_basic_auth(&config.username, &config.password)).ok()
        } else {
            None
        };
        let has_custom_ua = config
            .extra_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("user-agent"));
        let extra_headers = parse_extra_headers(&config.extra_headers);
        Self {
            config,
            proxy_auth_header,
            extra_headers,
            has_custom_ua,
        }
    }

    pub fn config(&self) -> &NaiveOutboundConfig {
        &self.config
    }

    /// Builds the `CONNECT` request for `target` (e.g. `"example.com:443"`).
    fn build_connect_request(&self, target: &str) -> Result<Request<()>> {
        let uri: Uri = target
            .parse()
            .with_context(|| format!("invalid CONNECT target authority: {target}"))?;
        ensure!(
            uri.authority().is_some(),
            "CONNECT target must be host:port authority: {target}"
        );

        let mut builder = Request::builder().method(Method::CONNECT).uri(uri);

        if let Some(auth) = &self.proxy_auth_header {
            builder = builder.header(PROXY_AUTHORIZATION, auth.clone());
        }

        if !self.has_custom_ua {
            builder = builder.header(
                USER_AGENT,
                HeaderValue::from_static(CHROME_DEFAULT_USER_AGENT),
            );
        }

        if self.config.padding {
            builder = builder
                .header(
                    HeaderName::from_static(PADDING_HEADER),
                    generate_padding_header_value(),
                )
                .header(
                    HeaderName::from_static(PADDING_TYPE_REQUEST_HEADER),
                    HeaderValue::from_static(PADDING_TYPE_REQUEST_VALUE),
                );
        }

        for (name, val) in &self.extra_headers {
            builder = builder.header(name.clone(), val.clone());
        }

        builder.body(()).context("build NaiveProxy CONNECT request")
    }

    /// Establishes a NaiveProxy tunnel over an already-connected HTTP/2 transport
    /// (typically a TLS stream with ALPN `h2`).
    pub async fn connect_h2<IO>(
        &self,
        io: IO,
        target: &str,
    ) -> Result<NaivePaddedStream<H2BidiStream>>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut send_req, conn) = ChromeH2Profile::client_builder()
            .handshake(io)
            .await
            .context("NaiveProxy H2 client handshake")?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = self.build_connect_request(target)?;
        let (response_fut, send_stream) = send_req
            .send_request(req, false)
            .context("send NaiveProxy H2 CONNECT request")?;

        let response = response_fut
            .await
            .context("await NaiveProxy H2 CONNECT response")?;

        if response.status() != StatusCode::OK {
            bail!(
                "NaiveProxy H2 CONNECT rejected with status {}",
                response.status()
            );
        }

        let server_v1 = response
            .headers()
            .get(PADDING_TYPE_REPLY_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(parse_padding_type_reply)
            .unwrap_or(false);
        let use_padding = self.config.padding && server_v1;

        let recv_stream = response.into_body();
        Ok(NaivePaddedStream::new(
            H2BidiStream::new(recv_stream, send_stream),
            use_padding,
        ))
    }

    /// Establishes a NaiveProxy tunnel over an already-connected QUIC connection (`h3`).
    pub async fn connect_h3(
        &self,
        conn: quinn::Connection,
        target: &str,
    ) -> Result<NaivePaddedStream<H3BidiStream>> {
        let (mut driver, mut send_req) = h3::client::builder()
            .send_grease(true)
            .build(h3_quinn::Connection::new(conn))
            .await
            .context("NaiveProxy H3 client handshake")?;

        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        let req = self.build_connect_request(target)?;
        let mut stream = send_req
            .send_request(req)
            .await
            .context("send NaiveProxy H3 CONNECT request")?;

        let response = stream
            .recv_response()
            .await
            .context("await NaiveProxy H3 CONNECT response")?;

        if response.status() != StatusCode::OK {
            bail!(
                "NaiveProxy H3 CONNECT rejected with status {}",
                response.status()
            );
        }

        let server_v1 = response
            .headers()
            .get(PADDING_TYPE_REPLY_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(parse_padding_type_reply)
            .unwrap_or(false);
        let use_padding = self.config.padding && server_v1;

        let (send, recv) = stream.split();
        let h3_stream = H3BidiStream::from_client(send, recv);
        Ok(NaivePaddedStream::new(h3_stream, use_padding))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn basic_auth_encode_and_verify() {
        let users = vec![
            NaiveUser {
                username: "alice".into(),
                password: "secret-password".into(),
                email: "alice@example.com".into(),
            },
            NaiveUser {
                username: "bob".into(),
                password: "p:w:with:colons".into(),
                email: String::new(),
            },
        ];

        let h1 = encode_basic_auth("alice", "secret-password");
        assert!(h1.starts_with("Basic "));
        let matched = verify_basic_auth(&h1, &users).expect("alice should match");
        assert_eq!(matched.email, "alice@example.com");

        let h2 = encode_basic_auth("bob", "p:w:with:colons");
        let matched2 = verify_basic_auth(&h2, &users).expect("bob with colons should match");
        assert_eq!(matched2.username, "bob");

        // Wrong password
        let bad_pass = encode_basic_auth("alice", "wrong-password!");
        assert!(verify_basic_auth(&bad_pass, &users).is_none());

        // Wrong username
        let bad_user = encode_basic_auth("charlie", "secret-password");
        assert!(verify_basic_auth(&bad_user, &users).is_none());

        // Malformed headers
        assert!(verify_basic_auth("Bearer token", &users).is_none());
        assert!(verify_basic_auth("Basic !!!not-base64!!!", &users).is_none());
    }

    #[test]
    fn padding_header_generation_and_validation() {
        for _ in 0..32 {
            let hdr = generate_padding_header();
            assert!(
                hdr.len() >= MIN_PADDING_HEADER_LEN && hdr.len() <= MAX_PADDING_HEADER_LEN,
                "unexpected padding header length: {}",
                hdr.len()
            );
            assert!(validate_padding_header(&hdr));
        }

        assert!(!validate_padding_header(""));
        assert!(!validate_padding_header("abcdef")); // Huffman-indexed letters
        assert!(!validate_padding_header(
            &"!".repeat(MAX_ACCEPTED_PADDING_HEADER_LEN + 1)
        ));
        assert!(parse_padding_type_request("1"));
        assert!(parse_padding_type_request("0, 1"));
        assert!(!parse_padding_type_request("0"));
        assert!(parse_padding_type_reply("1"));
        assert!(!parse_padding_type_reply("0"));
    }

    #[test]
    fn variant1_codec_first_8_frames_then_passthrough() {
        let mut enc = NaivePaddingCodec::new(true);
        let mut dec = NaivePaddingCodec::new(true);
        let mut wire = BytesMut::new();

        // Encode 8 padded frames with deterministic pad lengths.
        for i in 0..MAX_PADDED_FRAMES {
            let payload = format!("frame-{i}");
            let pad_len = (i as u8) * 3 + 1;
            let before = wire.len();
            enc.encode_frame_with_pad(payload.as_bytes(), pad_len, &mut wire);
            assert_eq!(wire.len() - before, 3 + payload.len() + pad_len as usize);
            // Verify wire header and trailing zeros.
            let frame = &wire[before..];
            assert_eq!(
                u16::from_be_bytes([frame[0], frame[1]]) as usize,
                payload.len()
            );
            assert_eq!(frame[2], pad_len);
            assert_eq!(&frame[3..3 + payload.len()], payload.as_bytes());
            assert!(frame[3 + payload.len()..].iter().all(|&b| b == 0));
        }
        assert_eq!(enc.frames_sent(), MAX_PADDED_FRAMES);
        assert!(!enc.needs_send_padding());

        // Frame 9+ must pass through unpadded.
        let tail = b"raw-unpadded-tail-data";
        let before_tail = wire.len();
        enc.encode(tail, &mut wire);
        assert_eq!(&wire[before_tail..], tail);

        // Decode incrementally (byte-by-byte) to verify partial-frame handling.
        let mut incremental = BytesMut::new();
        let mut decoded = BytesMut::new();
        for &byte in wire.iter() {
            incremental.put_u8(byte);
            dec.decode(&mut incremental, &mut decoded).unwrap();
        }
        assert_eq!(dec.frames_recv(), MAX_PADDED_FRAMES);
        assert!(!dec.needs_recv_padding());

        let mut expected = Vec::new();
        for i in 0..MAX_PADDED_FRAMES {
            expected.extend_from_slice(format!("frame-{i}").as_bytes());
        }
        expected.extend_from_slice(tail);
        assert_eq!(decoded.as_ref(), expected.as_slice());
    }

    #[tokio::test]
    async fn bidirectional_padded_stream_roundtrip_over_duplex() {
        let (a, b) = tokio::io::duplex(4096);
        let mut client = NaivePaddedStream::new(a, true);
        let mut server = NaivePaddedStream::new(b, true);

        let server_task = tokio::spawn(async move {
            for i in 0..12 {
                let msg = format!("client-to-server-{i:02}");
                let mut buf = vec![0u8; msg.len()];
                server.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, msg.as_bytes());

                let reply = format!("server-to-client-{i:02}");
                server.write_all(reply.as_bytes()).await.unwrap();
                server.flush().await.unwrap();
            }
            assert_eq!(server.codec().frames_recv(), MAX_PADDED_FRAMES);
            assert_eq!(server.codec().frames_sent(), MAX_PADDED_FRAMES);
        });

        for i in 0..12 {
            let msg = format!("client-to-server-{i:02}");
            client.write_all(msg.as_bytes()).await.unwrap();
            client.flush().await.unwrap();

            let reply = format!("server-to-client-{i:02}");
            let mut buf = vec![0u8; reply.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, reply.as_bytes());
        }

        assert_eq!(client.codec().frames_sent(), MAX_PADDED_FRAMES);
        assert_eq!(client.codec().frames_recv(), MAX_PADDED_FRAMES);
        server_task.await.unwrap();
    }

    #[test]
    fn config_serde_camel_case() {
        let inbound_json = r#"{
            "tag": "naive-in",
            "listen": "0.0.0.0",
            "port": 443,
            "transport": "h3",
            "users": [{"username": "u", "password": "p"}],
            "padding": true,
            "extraHeaders": {"x-custom": "1"}
        }"#;
        let inbound: NaiveInboundConfig = serde_json::from_str(inbound_json).unwrap();
        assert_eq!(inbound.tag, "naive-in");
        assert_eq!(inbound.transport, NaiveTransport::H3);
        assert_eq!(inbound.users.len(), 1);
        assert_eq!(
            inbound.extra_headers.get("x-custom").map(String::as_str),
            Some("1")
        );

        let outbound_json = r#"{
            "server": "proxy.example.com",
            "port": 8443,
            "username": "u",
            "password": "p",
            "transport": "h2",
            "padding": false,
            "sni": "cdn.example.com",
            "insecure": true
        }"#;
        let outbound: NaiveOutboundConfig = serde_json::from_str(outbound_json).unwrap();
        assert_eq!(outbound.server, "proxy.example.com");
        assert_eq!(outbound.port, 8443);
        assert_eq!(outbound.transport, NaiveTransport::H2);
        assert!(!outbound.padding);
        assert_eq!(outbound.sni.as_deref(), Some("cdn.example.com"));
        assert!(outbound.insecure);
    }

    #[test]
    fn chrome_h2_profile_parameters_and_builders() {
        assert_eq!(ChromeH2Profile::INITIAL_WINDOW_SIZE, 6_291_456);
        assert_eq!(ChromeH2Profile::INITIAL_CONNECTION_WINDOW_SIZE, 15_663_105);
        assert_eq!(ChromeH2Profile::MAX_HEADER_LIST_SIZE, 262_144);
        assert!(!ChromeH2Profile::ENABLE_PUSH);
        assert_eq!(ChromeH2Profile::MAX_SEND_BUFFER_SIZE, 256 * 1024);

        let _client_builder = ChromeH2Profile::client_builder();
        let _server_builder = ChromeH2Profile::server_builder();
    }

    #[test]
    fn chrome_default_connect_headers() {
        let outbound = NaiveOutbound::new(NaiveOutboundConfig {
            server: "proxy.example.com".into(),
            port: 443,
            username: "alice".into(),
            password: "secret".into(),
            transport: NaiveTransport::H2,
            padding: true,
            sni: None,
            insecure: false,
            extra_headers: HashMap::new(),
        });

        let req = outbound.build_connect_request("example.com:443").unwrap();
        assert_eq!(
            req.headers().get(USER_AGENT).and_then(|v| v.to_str().ok()),
            Some(CHROME_DEFAULT_USER_AGENT)
        );
        assert_eq!(
            req.headers()
                .get(PADDING_TYPE_REQUEST_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(PADDING_TYPE_REQUEST_VALUE)
        );
        let pad = req
            .headers()
            .get(PADDING_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("padding header present");
        assert!(validate_padding_header(pad));

        // Custom User-Agent in extra_headers overrides default Chrome UA.
        let mut custom_headers = HashMap::new();
        custom_headers.insert("User-Agent".into(), "CustomAgent/1.0".into());
        let custom_outbound = NaiveOutbound::new(NaiveOutboundConfig {
            server: "proxy.example.com".into(),
            port: 443,
            username: String::new(),
            password: String::new(),
            transport: NaiveTransport::H2,
            padding: false,
            sni: None,
            insecure: false,
            extra_headers: custom_headers,
        });
        let custom_req = custom_outbound
            .build_connect_request("example.com:443")
            .unwrap();
        assert_eq!(
            custom_req
                .headers()
                .get(USER_AGENT)
                .and_then(|v| v.to_str().ok()),
            Some("CustomAgent/1.0")
        );
        assert!(custom_req.headers().get(PADDING_HEADER).is_none());
    }

    #[test]
    fn chrome_h3_transport_config_constructs() {
        let cfg = chrome_h3_transport_config();
        let debug = format!("{cfg:?}");
        assert!(!debug.is_empty());
        assert_eq!(
            xcommon::quic_fingerprint::QUIC_CHROME.initial_max_data,
            15_728_640
        );
        assert_eq!(
            xcommon::quic_fingerprint::QUIC_CHROME.initial_max_stream_data_bidi_local,
            6_291_456
        );
    }

    #[test]
    fn naive_authenticate_rejects_empty_users_unless_allow_anonymous() {
        let headers = HeaderMap::new();
        let default_inbound = NaiveInbound::new(NaiveInboundConfig::default());
        assert!(
            default_inbound.authenticate(&headers).is_err(),
            "empty users without allow_anonymous must reject"
        );

        let anon_inbound = NaiveInbound::new(NaiveInboundConfig {
            allow_anonymous: true,
            ..Default::default()
        });
        assert!(
            anon_inbound.authenticate(&headers).unwrap().is_none(),
            "empty users with allow_anonymous=true should permit anonymous access"
        );
    }

    #[test]
    fn h3_bidi_stream_is_send_unpin_async_io() {
        fn assert_traits<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>() {}
        assert_traits::<H2BidiStream>();
        assert_traits::<H3BidiStream>();
        assert_traits::<NaivePaddedStream<H3BidiStream>>();
    }

    #[tokio::test]
    async fn padded_stream_lazy_buffers_and_release_after_frame_8() {
        // When padding is disabled, buffers are never allocated.
        let (a_raw, b_raw) = tokio::io::duplex(4096);
        let mut s_raw = NaivePaddedStream::new(a_raw, false);
        let mut p_raw = NaivePaddedStream::new(b_raw, false);
        assert_eq!(s_raw.read_raw.capacity(), 0);
        assert_eq!(s_raw.read_plain.capacity(), 0);
        assert_eq!(s_raw.write_buf.capacity(), 0);

        s_raw.write_all(b"unpadded-hello").await.unwrap();
        s_raw.flush().await.unwrap();
        let mut out = [0u8; 14];
        p_raw.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"unpadded-hello");
        assert_eq!(s_raw.write_buf.capacity(), 0);
        assert_eq!(p_raw.read_raw.capacity(), 0);
        assert_eq!(p_raw.read_plain.capacity(), 0);

        // When padding is enabled, buffers start at 0, handle coalesced frames +
        // small caller reads + empty frames + raw tail, and are released after frame 8.
        let (mut wire_writer, wire_reader) = tokio::io::duplex(4096);
        let mut padded_reader = NaivePaddedStream::new(wire_reader, true);
        assert_eq!(padded_reader.read_raw.capacity(), 0);
        assert_eq!(padded_reader.read_plain.capacity(), 0);
        assert_eq!(padded_reader.write_buf.capacity(), 0);

        let mut enc = NaivePaddingCodec::new(true);
        let mut wire = BytesMut::new();
        // Frame 0: empty payload with padding (must not look like EOF)
        enc.encode_frame_with_pad(b"", 5, &mut wire);
        for i in 1..MAX_PADDED_FRAMES {
            enc.encode_frame_with_pad(format!("pkt-{i}!").as_bytes(), (i as u8) + 2, &mut wire);
        }
        wire.extend_from_slice(b"raw-tail-bytes");

        wire_writer.write_all(&wire).await.unwrap();
        wire_writer.shutdown().await.unwrap();

        // Read in tiny 3-byte chunks to exercise `read_plain` spillover and raw-tail draining.
        let mut received = Vec::new();
        let mut small = [0u8; 3];
        loop {
            let n = padded_reader.read(&mut small).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&small[..n]);
        }

        let mut expected = Vec::new();
        for i in 1..MAX_PADDED_FRAMES {
            expected.extend_from_slice(format!("pkt-{i}!").as_bytes());
        }
        expected.extend_from_slice(b"raw-tail-bytes");
        assert_eq!(received, expected);
        assert_eq!(padded_reader.codec().frames_recv(), MAX_PADDED_FRAMES);
        assert_eq!(padded_reader.read_raw.capacity(), 0);
        assert_eq!(padded_reader.read_plain.capacity(), 0);

        // Verify write buffer release after 8 padded writes.
        let (a_w, mut b_r) = tokio::io::duplex(4096);
        let mut padded_writer = NaivePaddedStream::new(a_w, true);
        for i in 0..MAX_PADDED_FRAMES {
            padded_writer
                .write_all(format!("w-{i}").as_bytes())
                .await
                .unwrap();
        }
        padded_writer.flush().await.unwrap();
        assert_eq!(padded_writer.codec().frames_sent(), MAX_PADDED_FRAMES);
        assert_eq!(padded_writer.write_buf.capacity(), 0);
        padded_writer.write_all(b"post8").await.unwrap();
        padded_writer.shutdown().await.unwrap();
        assert_eq!(padded_writer.write_buf.capacity(), 0);

        let mut all_wire = Vec::new();
        b_r.read_to_end(&mut all_wire).await.unwrap();
        assert!(all_wire.ends_with(b"post8"));
    }

    #[tokio::test]
    async fn padded_stream_forwards_vectored_writes_after_frame_8() {
        #[derive(Default)]
        struct VectoredSink {
            bytes: Vec<u8>,
            vectored_calls: usize,
        }

        impl AsyncWrite for VectoredSink {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.bytes.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.vectored_calls += 1;
                let mut total = 0;
                for b in bufs {
                    self.bytes.extend_from_slice(b);
                    total += b.len();
                }
                Poll::Ready(Ok(total))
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

        let mut padded = NaivePaddedStream::new(VectoredSink::default(), true);
        assert!(!padded.is_write_vectored());

        // First 8 writes fall back to single-buffer padded writes.
        for i in 0..MAX_PADDED_FRAMES {
            let part = format!("f{i}");
            let slices = [io::IoSlice::new(b""), io::IoSlice::new(part.as_bytes())];
            let n = padded.write_vectored(&slices).await.unwrap();
            assert_eq!(n, part.len());
        }
        assert_eq!(padded.get_ref().vectored_calls, 0);
        assert!(padded.is_write_vectored());

        // Once the initial 8 frames complete, vectored writes forward directly.
        let slices = [
            io::IoSlice::new(b"hello-"),
            io::IoSlice::new(b"vectored-"),
            io::IoSlice::new(b"tail"),
        ];
        let n = padded.write_vectored(&slices).await.unwrap();
        assert_eq!(n, b"hello-vectored-tail".len());
        assert_eq!(padded.get_ref().vectored_calls, 1);

        // Verify the entire wire stream decodes cleanly back to the original payloads.
        let mut wire = BytesMut::from(padded.into_inner().bytes.as_slice());
        let mut dec = NaivePaddingCodec::new(true);
        let mut plain = BytesMut::new();
        dec.decode(&mut wire, &mut plain).unwrap();
        assert_eq!(plain.as_ref(), b"f0f1f2f3f4f5f6f7hello-vectored-tail");
    }
}
