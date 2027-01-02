//! XHTTP outbound: stream-one, stream-up and packet-up, as Xray's `splithttp`
//! dialer sends them.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::stream::{FuturesUnordered, StreamExt};
use h2::SendStream;
use http::header::{CONTENT_TYPE, COOKIE, HeaderName, HeaderValue, REFERER, USER_AGENT};
use http::uri::{Authority, PathAndQuery, Scheme, Uri};
use http::{Method, Request};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::ReusableBoxFuture;

use crate::transport::Lease;
use crate::xhttp_config::{Config, Place};
use crate::xhttp_link::{
    self, Answer, H1_IN_FLIGHT, H2Download, H3Download, H3SendStream, Link, Slot, Upload,
};

const BRIDGE: usize = 64 * 1024;
const CHUNK: usize = 64 * 1024;
/// Ping-pong slab reservation for outgoing upload buffers (`>= 2 * CHUNK`),
/// letting `BytesMut::reserve` reclaim the slab in-place once the previous
/// chunk has been flushed by `h2`/`h3`.
const OUTGOING_SLAB: usize = 2 * CHUNK;
static GRPC_CONTENT_TYPE: [(HeaderName, HeaderValue); 1] =
    [(CONTENT_TYPE, HeaderValue::from_static("application/grpc"))];

#[inline]
fn ensure_outgoing_slab(outgoing: &mut BytesMut, needed: usize) {
    if outgoing.capacity() < needed {
        outgoing.reserve(OUTGOING_SLAB.max(needed));
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

/// "auto" is stream-one under REALITY and packet-up otherwise, as in Xray.
pub fn mode(configured: &str, reality: bool) -> Mode {
    match configured {
        "stream-one" => Mode::StreamOne,
        "stream-up" => Mode::StreamUp,
        "packet-up" => Mode::PacketUp,
        _ if reality => Mode::StreamOne,
        _ => Mode::PacketUp,
    }
}

/// Where requests go.
pub struct Target<'a> {
    pub config: &'a Config,
    pub scheme: &'a str,
    pub authority: &'a str,
    pub agent: &'a str,
}

fn append_path_bytes(path: &mut BytesMut, value: &str) {
    if path.last() != Some(&b'/') {
        path.put_u8(b'/');
    }
    path.extend_from_slice(value.as_bytes());
}

fn append_query_bytes(pq: &mut BytesMut, has_query: &mut bool, key: &str, value: &str) {
    pq.put_u8(if *has_query { b'&' } else { b'?' });
    *has_query = true;
    pq.extend_from_slice(key.as_bytes());
    pq.put_u8(b'=');
    pq.extend_from_slice(value.as_bytes());
}

/// Stack-formatted decimal u64 to avoid per-POST `String` allocations.
struct SeqBuf {
    buf: [u8; 20],
    start: usize,
}

impl SeqBuf {
    fn new(mut n: u64) -> Self {
        let mut buf = [0u8; 20];
        let mut i = buf.len();
        loop {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        Self { buf, start: i }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[self.start..]).unwrap()
    }
}

/// Precomputed URI parts (`Scheme`, `Authority`, static `PathAndQuery`) and
/// pre-parsed static headers for XHTTP requests, avoiding repeated URI/header
/// parsing and allocations on every POST.
struct RequestTemplate {
    scheme: Scheme,
    authority: Authority,
    base_path: String,
    static_pq: PathAndQuery,
    base_url: String,
    /// Prebuilt `"{base_url}?x_padding=" + "X".repeat(max_pad)` buffer and its
    /// prefix length for default `!padding_obfs && !tokenish` Referer headers.
    default_referer: Option<(Bytes, usize)>,
    static_headers: Vec<(HeaderName, HeaderValue)>,
    padding_header_name: Option<HeaderName>,
    session_header_name: Option<HeaderName>,
    seq_header_name: Option<HeaderName>,
}

impl RequestTemplate {
    fn new(target: &Target<'_>) -> Result<Self> {
        let config = target.config;
        let scheme: Scheme = target.scheme.parse()?;
        let authority: Authority = target.authority.parse()?;
        let base_path = config.path.clone();
        let static_pq: PathAndQuery = if config.query.is_empty() {
            config.path.parse()?
        } else {
            let mut pq = BytesMut::with_capacity(config.path.len() + 1 + config.query.len());
            pq.extend_from_slice(config.path.as_bytes());
            pq.put_u8(b'?');
            pq.extend_from_slice(config.query.as_bytes());
            PathAndQuery::from_maybe_shared(pq.freeze())?
        };
        let base_url = format!("{}://{}{}", target.scheme, target.authority, config.path);
        let default_referer = if !config.padding_obfs && !config.tokenish {
            let prefix_len = base_url.len() + "?x_padding=".len();
            let max_pad = config.padding.to.max(config.padding.from) as usize;
            let mut buf = BytesMut::with_capacity(prefix_len + max_pad);
            buf.extend_from_slice(base_url.as_bytes());
            buf.extend_from_slice(b"?x_padding=");
            buf.put_bytes(b'X', max_pad);
            let frozen = buf.freeze();
            // Validate once up front so any invalid base_url bytes still error.
            HeaderValue::from_maybe_shared(frozen.clone())?;
            Some((frozen, prefix_len))
        } else {
            None
        };
        let mut static_headers = Vec::with_capacity(config.headers.len() + 1);
        // Xray only fills in the default User-Agent when `headers` has none.
        if !config
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            static_headers.push((USER_AGENT, HeaderValue::from_str(target.agent)?));
        }
        for (name, value) in &config.headers {
            static_headers.push((
                HeaderName::from_bytes(name.as_bytes())?,
                HeaderValue::from_str(value)?,
            ));
        }
        let padding_header_name = if config.padding_obfs
            && !matches!(config.padding_place, Place::Query | Place::Cookie)
        {
            Some(HeaderName::from_bytes(config.padding_header.as_bytes())?)
        } else {
            None
        };
        let session_header_name = if config.session_place == Place::Header {
            Some(HeaderName::from_bytes(config.session_key.as_bytes())?)
        } else {
            None
        };
        let seq_header_name = if config.seq_place == Place::Header {
            Some(HeaderName::from_bytes(config.seq_key.as_bytes())?)
        } else {
            None
        };
        Ok(Self {
            scheme,
            authority,
            base_path,
            static_pq,
            base_url,
            default_referer,
            static_headers,
            padding_header_name,
            session_header_name,
            seq_header_name,
        })
    }

    fn build_request(
        &self,
        config: &Config,
        method: &Method,
        session: &str,
        seq: Option<u64>,
        extra: &[(HeaderName, HeaderValue)],
    ) -> Result<Request<()>> {
        let seq_buf = seq.map(SeqBuf::new);
        let seq_str = seq_buf.as_ref().map(SeqBuf::as_str);
        let session_opt = Some(session).filter(|id| !id.is_empty());

        let mut pad_header: Option<(HeaderName, HeaderValue)> = None;
        let mut pad_query: Option<String> = None;
        let mut cookies: Vec<HeaderValue> = Vec::new();
        let pad_len = config.padding.random();
        if !config.padding_obfs && !config.tokenish {
            let value = if let Some((buf, prefix_len)) = &self.default_referer
                && prefix_len + pad_len <= buf.len()
            {
                // SAFETY: `buf` is valid UTF-8 (`base_url` + "?x_padding=" + ASCII
                // 'X' bytes) validated once in `RequestTemplate::new` via
                // `HeaderValue::from_maybe_shared`. Every byte at index >=
                // `prefix_len` is ASCII `b'X'`, so slicing at `prefix_len + pad_len`
                // preserves both UTF-8 and HeaderValue validity.
                unsafe {
                    HeaderValue::from_maybe_shared_unchecked(buf.slice(..prefix_len + pad_len))
                }
            } else {
                let mut referer =
                    BytesMut::with_capacity(self.base_url.len() + "?x_padding=".len() + pad_len);
                referer.extend_from_slice(self.base_url.as_bytes());
                referer.extend_from_slice(b"?x_padding=");
                referer.put_bytes(b'X', pad_len);
                HeaderValue::from_maybe_shared(referer.freeze())?
            };
            pad_header = Some((REFERER, value));
        } else {
            let padding = config.padding_value(pad_len);
            if !config.padding_obfs {
                let mut referer = BytesMut::with_capacity(
                    self.base_url.len() + "?x_padding=".len() + padding.len(),
                );
                referer.extend_from_slice(self.base_url.as_bytes());
                referer.extend_from_slice(b"?x_padding=");
                referer.extend_from_slice(padding.as_bytes());
                pad_header = Some((REFERER, HeaderValue::from_maybe_shared(referer.freeze())?));
            } else {
                match config.padding_place {
                    Place::Header => {
                        let name = self
                            .padding_header_name
                            .clone()
                            .expect("pre-parsed padding header");
                        pad_header = Some((name, HeaderValue::from_str(&padding)?));
                    }
                    Place::Query => pad_query = Some(padding),
                    Place::Cookie => {
                        let mut cookie =
                            BytesMut::with_capacity(config.padding_key.len() + 1 + padding.len());
                        cookie.extend_from_slice(config.padding_key.as_bytes());
                        cookie.put_u8(b'=');
                        cookie.extend_from_slice(padding.as_bytes());
                        cookies.push(HeaderValue::from_maybe_shared(cookie.freeze())?);
                    }
                    _ => {
                        let name = self
                            .padding_header_name
                            .clone()
                            .expect("pre-parsed padding header");
                        let mut val = BytesMut::with_capacity(
                            self.base_url.len() + 2 + config.padding_key.len() + padding.len(),
                        );
                        val.extend_from_slice(self.base_url.as_bytes());
                        val.put_u8(b'?');
                        val.extend_from_slice(config.padding_key.as_bytes());
                        val.put_u8(b'=');
                        val.extend_from_slice(padding.as_bytes());
                        pad_header = Some((name, HeaderValue::from_maybe_shared(val.freeze())?));
                    }
                }
            }
        }

        let mut meta_headers: [Option<(HeaderName, HeaderValue)>; 2] = [None, None];
        let mut path_parts: [Option<&str>; 2] = [None, None];
        let mut query_parts: [Option<(&str, &str)>; 2] = [None, None];
        let metadata = [
            (
                0usize,
                config.session_place,
                config.session_key.as_str(),
                &self.session_header_name,
                session_opt,
            ),
            (
                1usize,
                config.seq_place,
                config.seq_key.as_str(),
                &self.seq_header_name,
                seq_str,
            ),
        ];
        for (idx, place, key, header_name, value) in metadata {
            let Some(value) = value else { continue };
            match place {
                Place::Query => query_parts[idx] = Some((key, value)),
                Place::Header => {
                    let name = header_name.clone().expect("pre-parsed metadata header");
                    meta_headers[idx] = Some((name, HeaderValue::from_str(value)?));
                }
                Place::Cookie => {
                    let mut cookie = BytesMut::with_capacity(key.len() + 1 + value.len());
                    cookie.extend_from_slice(key.as_bytes());
                    cookie.put_u8(b'=');
                    cookie.extend_from_slice(value.as_bytes());
                    cookies.push(HeaderValue::from_maybe_shared(cookie.freeze())?);
                }
                _ => path_parts[idx] = Some(value),
            }
        }

        let has_dynamic_pq = path_parts.iter().any(Option::is_some)
            || pad_query.is_some()
            || query_parts.iter().any(Option::is_some);
        let path_and_query = if !has_dynamic_pq {
            self.static_pq.clone()
        } else {
            let mut cap = self.base_path.len() + config.query.len() + 2;
            for seg in path_parts.into_iter().flatten() {
                cap += 1 + seg.len();
            }
            if let Some(pad) = &pad_query {
                cap += 2 + config.padding_key.len() + pad.len();
            }
            for (k, v) in query_parts.into_iter().flatten() {
                cap += 2 + k.len() + v.len();
            }
            let mut pq = BytesMut::with_capacity(cap);
            pq.extend_from_slice(self.base_path.as_bytes());
            for seg in path_parts.into_iter().flatten() {
                append_path_bytes(&mut pq, seg);
            }
            let mut has_query = false;
            if !config.query.is_empty() {
                pq.put_u8(b'?');
                pq.extend_from_slice(config.query.as_bytes());
                has_query = true;
            }
            if let Some(pad) = &pad_query {
                append_query_bytes(&mut pq, &mut has_query, &config.padding_key, pad);
            }
            for (k, v) in query_parts.into_iter().flatten() {
                append_query_bytes(&mut pq, &mut has_query, k, v);
            }
            PathAndQuery::from_maybe_shared(pq.freeze())?
        };

        let mut uri_parts = http::uri::Parts::default();
        uri_parts.scheme = Some(self.scheme.clone());
        uri_parts.authority = Some(self.authority.clone());
        uri_parts.path_and_query = Some(path_and_query);
        let uri = Uri::from_parts(uri_parts)?;

        let mut request = Request::new(());
        *request.method_mut() = method.clone();
        *request.uri_mut() = uri;
        let headers_map = request.headers_mut();
        headers_map.reserve(self.static_headers.len() + extra.len() + 3 + cookies.len());
        for (name, value) in &self.static_headers {
            headers_map.append(name.clone(), value.clone());
        }
        for (name, value) in extra {
            headers_map.append(name.clone(), value.clone());
        }
        if let Some((name, value)) = pad_header {
            headers_map.append(name, value);
        }
        for (name, value) in meta_headers.into_iter().flatten() {
            headers_map.append(name, value);
        }
        for cookie in cookies {
            headers_map.append(COOKIE, cookie);
        }
        Ok(request)
    }
}

impl Target<'_> {
    /// A request with its padding, session and sequence placed as configured.
    fn request(
        &self,
        method: &Method,
        session: &str,
        seq: Option<u64>,
        extra: &[(HeaderName, HeaderValue)],
    ) -> Result<Request<()>> {
        RequestTemplate::new(self)?.build_request(self.config, method, session, seq, extra)
    }

    fn session_id(&self) -> String {
        let config = self.config;
        let table = config.session_table.as_bytes();
        let length = config.session_length.random();
        if table.is_empty() || length == 0 {
            return uuid::Uuid::new_v4().to_string();
        }
        pick_session_id(table, length)
    }

    fn grpc_header(&self) -> &'static [(HeaderName, HeaderValue)] {
        if self.config.grpc_header {
            &GRPC_CONTENT_TYPE
        } else {
            &[]
        }
    }
}

/// Uniform draw from `table` (rejection sampling, no modulo bias).
fn pick_session_id(table: &[u8], length: usize) -> String {
    // A table over 256 bytes cannot be bias-free with one byte; take it modulo.
    let limit = if table.len() > 256 {
        256
    } else {
        256 - 256 % table.len()
    };
    let mut id = String::with_capacity(length);
    let mut random = [0u8; 64];
    while id.len() < length {
        let _ = aws_lc_rs::rand::fill(&mut random);
        for &byte in &random {
            if id.len() == length {
                break;
            }
            if usize::from(byte) < limit {
                id.push(char::from(table[usize::from(byte) % table.len()]));
            }
        }
    }
    id
}

/// Reads a response nobody uses, failing on a refusal.
async fn drain(answer: Answer) -> Result<()> {
    answer.await?.drain().await
}

/// Copies both ways between a streamed request, its response and the tunnel.
async fn relay(answer: Answer, mut upload: Upload, bridge: DuplexStream) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(bridge);
    let transmit = async {
        let mut frames = BytesMut::with_capacity(OUTGOING_SLAB);
        loop {
            ensure_outgoing_slab(&mut frames, CHUNK);
            let mut room = (&mut frames).limit(CHUNK);
            let size = input.read_buf(&mut room).await?;
            if size == 0 {
                return upload.finish().await;
            }
            upload.send(frames.split().freeze()).await?;
        }
    };
    let receive = async {
        let mut body = answer.await?;
        while let Some(data) = body.next().await? {
            output.write_all(&data).await?;
            body.consumed(data.len())?;
        }
        output.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(transmit, receive);
    tokio::select! {
        result = &mut receive => result,
        result = &mut transmit => match result {
            Ok(()) => receive.await,
            Err(error) => Err(error),
        },
    }
}

/// Direct HTTP/2 `AsyncRead + AsyncWrite` wrapper for client XHTTP
/// `stream-one` and `stream-up` tunnels (zero duplex / extra relay task).
pub(crate) struct H2Stream {
    download: H2Download,
    upload: SendStream<Bytes>,
    #[expect(dead_code, reason = "held while the upload stream lives")]
    upload_slot: Arc<Slot>,
    /// In `stream-up`, the upload POST's response is drained for keepalive
    /// padding and checked for server refusals.
    up_response: Option<H2Download>,
    pending: Bytes,
    outgoing: BytesMut,
    closed: bool,
    ended: Option<io::Result<()>>,
    #[expect(dead_code, reason = "held while the tunnel lives")]
    leases: (Option<Lease>, Option<Lease>),
}

impl H2Stream {
    fn new(
        download: H2Download,
        upload: SendStream<Bytes>,
        upload_slot: Arc<Slot>,
        up_response: Option<H2Download>,
        leases: (Option<Lease>, Option<Lease>),
    ) -> Self {
        Self {
            download,
            upload,
            upload_slot,
            up_response,
            pending: Bytes::new(),
            outgoing: BytesMut::new(),
            closed: false,
            ended: None,
            leases,
        }
    }

    fn poll_up_response(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let Some(resp) = &mut self.up_response else {
            return Ok(());
        };
        loop {
            match resp.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => {
                    if let Err(err) = resp.consumed(chunk.len()) {
                        self.up_response = None;
                        return Err(err);
                    }
                }
                Poll::Ready(Ok(None)) => {
                    self.up_response = None;
                    return Ok(());
                }
                Poll::Ready(Err(err)) => {
                    self.up_response = None;
                    return Err(err);
                }
                Poll::Pending => return Ok(()),
            }
        }
    }

    fn finish(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.upload.send_data(Bytes::new(), true);
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Err(err) = self.poll_up_response(cx) {
            return Poll::Ready(Err(err));
        }
        if self.pending.is_empty() {
            if let Some(ended) = &mut self.ended {
                return Poll::Ready(std::mem::replace(ended, Ok(())));
            }
            match ready!(self.download.poll_next_chunk(cx)) {
                Ok(Some(chunk)) => self.pending = chunk,
                Ok(None) => return Poll::Ready(Ok(())),
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        let mut consumed = 0usize;
        loop {
            let length = self.pending.len().min(buffer.remaining());
            buffer.put_slice(&self.pending[..length]);
            self.pending.advance(length);
            consumed += length;
            if buffer.remaining() == 0 {
                break;
            }
            match self.download.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => self.pending = chunk,
                Poll::Ready(Ok(None)) => {
                    self.ended = Some(Ok(()));
                    break;
                }
                Poll::Ready(Err(err)) => {
                    self.ended = Some(Err(err));
                    break;
                }
                Poll::Pending => break,
            }
        }
        if consumed != 0
            && let Err(err) = self.download.consumed(consumed)
            && self.ended.is_none()
        {
            self.ended = Some(Err(err));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let requested = buffer.len().min(CHUNK);
        let mut cap = this.upload.capacity();
        if cap < requested {
            this.upload.reserve_capacity(requested);
            cap = this.upload.capacity();
        }
        while cap == 0 {
            match this.upload.poll_capacity(cx) {
                Poll::Ready(Some(Ok(n))) => cap = n,
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Pending => {
                    if this.outgoing.capacity() != 0 {
                        this.outgoing = BytesMut::new();
                    }
                    return Poll::Pending;
                }
            }
        }
        let length = cap.min(requested);
        ensure_outgoing_slab(&mut this.outgoing, length);
        this.outgoing.extend_from_slice(&buffer[..length]);
        this.upload
            .send_data(this.outgoing.split().freeze(), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        self.finish();
    }
}

enum H3SendState {
    Idle(H3SendStream),
    Sending,
    Finishing,
    Closed,
}

async fn drive_h3_send(
    mut send: H3SendStream,
    data: Option<Bytes>,
) -> (H3SendStream, Result<(), h3::error::StreamError>) {
    let res = match data {
        Some(buf) => send.send_data(buf).await,
        None => send.finish().await,
    };
    (send, res)
}

/// Direct HTTP/3 `AsyncRead + AsyncWrite` wrapper for client XHTTP
/// `stream-one` and `stream-up` tunnels (zero duplex / extra relay task).
pub(crate) struct H3Stream {
    download: H3Download,
    /// In `stream-up`, the upload POST's response is drained for keepalive
    /// padding and checked for server refusals.
    up_response: Option<H3Download>,
    pending: Bytes,
    outgoing: BytesMut,
    send_state: H3SendState,
    send_fut: ReusableBoxFuture<'static, (H3SendStream, Result<(), h3::error::StreamError>)>,
    ended: Option<io::Result<()>>,
    #[expect(dead_code, reason = "held while the tunnel lives")]
    leases: (Option<Lease>, Option<Lease>),
}

impl H3Stream {
    fn new(
        download: H3Download,
        upload: H3SendStream,
        up_response: Option<H3Download>,
        leases: (Option<Lease>, Option<Lease>),
    ) -> Self {
        Self {
            download,
            up_response,
            pending: Bytes::new(),
            outgoing: BytesMut::new(),
            send_state: H3SendState::Idle(upload),
            send_fut: ReusableBoxFuture::new(std::future::pending()),
            ended: None,
            leases,
        }
    }

    fn poll_up_response(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let Some(resp) = &mut self.up_response else {
            return Ok(());
        };
        loop {
            match resp.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(_chunk))) => {}
                Poll::Ready(Ok(None)) => {
                    self.up_response = None;
                    return Ok(());
                }
                Poll::Ready(Err(err)) => {
                    self.up_response = None;
                    return Err(err);
                }
                Poll::Pending => return Ok(()),
            }
        }
    }
}

impl AsyncRead for H3Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Err(err) = self.poll_up_response(cx) {
            return Poll::Ready(Err(err));
        }
        if self.pending.is_empty() {
            if let Some(ended) = &mut self.ended {
                return Poll::Ready(std::mem::replace(ended, Ok(())));
            }
            match ready!(self.download.poll_next_chunk(cx)) {
                Ok(Some(chunk)) => self.pending = chunk,
                Ok(None) => return Poll::Ready(Ok(())),
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        loop {
            let length = self.pending.len().min(buffer.remaining());
            buffer.put_slice(&self.pending[..length]);
            self.pending.advance(length);
            if buffer.remaining() == 0 {
                break;
            }
            match self.download.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => self.pending = chunk,
                Poll::Ready(Ok(None)) => {
                    self.ended = Some(Ok(()));
                    break;
                }
                Poll::Ready(Err(err)) => {
                    self.ended = Some(Err(err));
                    break;
                }
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H3Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match &this.send_state {
            H3SendState::Sending => match this.send_fut.poll(cx) {
                Poll::Ready((send, Ok(()))) => this.send_state = H3SendState::Idle(send),
                Poll::Ready((_, Err(err))) => {
                    this.send_state = H3SendState::Closed;
                    return Poll::Ready(Err(io::Error::other(err)));
                }
                Poll::Pending => {
                    if this.outgoing.capacity() != 0 {
                        this.outgoing = BytesMut::new();
                    }
                    return Poll::Pending;
                }
            },
            H3SendState::Finishing | H3SendState::Closed => {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            H3SendState::Idle(_) => {}
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let length = buffer.len().min(CHUNK);
        ensure_outgoing_slab(&mut this.outgoing, length);
        this.outgoing.extend_from_slice(&buffer[..length]);
        let data = this.outgoing.split().freeze();
        let send = match std::mem::replace(&mut this.send_state, H3SendState::Closed) {
            H3SendState::Idle(send) => send,
            _ => unreachable!(),
        };
        this.send_fut.set(drive_h3_send(send, Some(data)));
        match this.send_fut.poll(cx) {
            Poll::Ready((send, Ok(()))) => {
                this.send_state = H3SendState::Idle(send);
                Poll::Ready(Ok(length))
            }
            Poll::Ready((_, Err(err))) => {
                this.send_state = H3SendState::Closed;
                Poll::Ready(Err(io::Error::other(err)))
            }
            Poll::Pending => {
                this.send_state = H3SendState::Sending;
                Poll::Ready(Ok(length))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match &this.send_state {
            H3SendState::Sending => {
                let (send, res) = ready!(this.send_fut.poll(cx));
                match res {
                    Ok(()) => {
                        this.send_state = H3SendState::Idle(send);
                        Poll::Ready(Ok(()))
                    }
                    Err(err) => {
                        this.send_state = H3SendState::Closed;
                        Poll::Ready(Err(io::Error::other(err)))
                    }
                }
            }
            H3SendState::Finishing => {
                let (_send, res) = ready!(this.send_fut.poll(cx));
                this.send_state = H3SendState::Closed;
                match res {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(err) => Poll::Ready(Err(io::Error::other(err))),
                }
            }
            H3SendState::Idle(_) | H3SendState::Closed => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &this.send_state {
                H3SendState::Sending => {
                    let (send, res) = ready!(this.send_fut.poll(cx));
                    match res {
                        Ok(()) => this.send_state = H3SendState::Idle(send),
                        Err(err) => {
                            this.send_state = H3SendState::Closed;
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                    }
                }
                H3SendState::Idle(_) => {
                    let send = match std::mem::replace(&mut this.send_state, H3SendState::Closed) {
                        H3SendState::Idle(send) => send,
                        _ => unreachable!(),
                    };
                    this.send_fut.set(drive_h3_send(send, None));
                    this.send_state = H3SendState::Finishing;
                }
                H3SendState::Finishing => {
                    let (_send, res) = ready!(this.send_fut.poll(cx));
                    this.send_state = H3SendState::Closed;
                    return match res {
                        Ok(()) => Poll::Ready(Ok(())),
                        Err(err) => Poll::Ready(Err(io::Error::other(err))),
                    };
                }
                H3SendState::Closed => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Client XHTTP tunnel stream: direct zero-copy over HTTP/2 and HTTP/3 for
/// `stream-one` and `stream-up`, or duplex-bridged for `packet-up` / HTTP/1.1 /
/// mixed split transports.
pub struct ClientStream(ClientStreamInner);

enum ClientStreamInner {
    Direct(Box<H2Stream>),
    DirectH3(Box<H3Stream>),
    Bridged(DuplexStream),
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            ClientStreamInner::DirectH3(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            ClientStreamInner::DirectH3(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => Pin::new(&mut **stream).poll_flush(cx),
            ClientStreamInner::DirectH3(stream) => Pin::new(&mut **stream).poll_flush(cx),
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            ClientStreamInner::DirectH3(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Where `downloadSettings` sends the download.
pub struct Down<'a> {
    pub link: Link,
    pub lease: Option<Lease>,
    pub target: Target<'a>,
}

/// A tunnel over `link`, which `lease` counts it on. The download takes the
/// same way unless `separate` names another.
pub async fn tunnel(
    link: Link,
    lease: Option<Lease>,
    target: &Target<'_>,
    mode: Mode,
    separate: Option<Down<'_>>,
) -> Result<ClientStream> {
    ensure!(
        separate.is_none() || mode != Mode::StreamOne,
        "stream-one has no separate download"
    );
    let (down_link, down_lease, down_target) = match separate {
        Some(down) => (down.link, down.lease, Some(down.target)),
        None => (link.clone(), None, None),
    };
    let down_target = down_target.as_ref().unwrap_or(target);
    let method: Method = target.config.uplink_method.parse()?;
    match mode {
        Mode::StreamOne => {
            let request = target.request(&method, "", None, target.grpc_header())?;
            if let Some(lease) = &lease {
                lease.requested();
            }
            if let Link::H2(connections) = &link {
                let (download, upload, slot) =
                    xhttp_link::h2_open_direct(connections, request, false).await?;
                return Ok(ClientStream(ClientStreamInner::Direct(Box::new(
                    H2Stream::new(download, upload, slot, None, (lease, None)),
                ))));
            }
            if let Link::H3 { sender, .. } = &link {
                let (download, upload) = xhttp_link::h3_open_direct(sender, request, false).await?;
                let upload = upload.context("no request body")?;
                return Ok(ClientStream(ClientStreamInner::DirectH3(Box::new(
                    H3Stream::new(download, upload, None, (lease, None)),
                ))));
            }
            let (local, remote) = tokio::io::duplex(BRIDGE);
            let (answer, upload) = link.open(request, true).await?;
            let upload = upload.context("no request body")?;
            tokio::spawn(async move {
                let _lease = lease;
                report(relay(answer, upload, remote).await);
            });
            Ok(ClientStream(ClientStreamInner::Bridged(local)))
        }
        Mode::StreamUp => {
            let session = target.session_id();
            let down = down_target.request(&Method::GET, &session, None, &[])?;
            let up = target.request(&method, &session, None, target.grpc_header())?;
            if let (Link::H2(up_conns), Link::H2(down_conns)) = (&link, &down_link) {
                let (download, _down_send, _down_slot) =
                    xhttp_link::h2_open_direct(down_conns, down, true).await?;
                if let Some(lease) = &lease {
                    lease.requested();
                }
                let (up_response, upload, upload_slot) =
                    xhttp_link::h2_open_direct(up_conns, up, false).await?;
                return Ok(ClientStream(ClientStreamInner::Direct(Box::new(
                    H2Stream::new(
                        download,
                        upload,
                        upload_slot,
                        Some(up_response),
                        (lease, down_lease),
                    ),
                ))));
            }
            if let (
                Link::H3 {
                    sender: up_sender, ..
                },
                Link::H3 {
                    sender: down_sender,
                    ..
                },
            ) = (&link, &down_link)
            {
                let (download, _) = xhttp_link::h3_open_direct(down_sender, down, true).await?;
                if let Some(lease) = &lease {
                    lease.requested();
                }
                let (up_response, upload) =
                    xhttp_link::h3_open_direct(up_sender, up, false).await?;
                let upload = upload.context("no request body")?;
                return Ok(ClientStream(ClientStreamInner::DirectH3(Box::new(
                    H3Stream::new(download, upload, Some(up_response), (lease, down_lease)),
                ))));
            }
            let (local, remote) = tokio::io::duplex(BRIDGE);
            let (download, _) = down_link.open(down, false).await?;
            if let Some(lease) = &lease {
                lease.requested();
            }
            let (refusal, upload) = link.open(up, true).await?;
            let upload = upload.context("no request body")?;
            tokio::spawn(async move {
                let _leases = (lease, down_lease);
                // The upload's answer only matters if it is a refusal.
                let refused = async {
                    drain(refusal).await?;
                    std::future::pending::<Result<()>>().await
                };
                report(tokio::select! {
                    result = relay(download, upload, remote) => result,
                    result = refused => result,
                });
            });
            Ok(ClientStream(ClientStreamInner::Bridged(local)))
        }
        Mode::PacketUp => {
            let session = target.session_id();
            let template = RequestTemplate::new(target)?;
            let (local, remote) = tokio::io::duplex(BRIDGE);
            let down = down_target.request(&Method::GET, &session, None, &[])?;
            let (download, _) = down_link.open(down, false).await?;
            let packets = Packets {
                config: Arc::new(target.config.clone()),
                template,
                session,
                method,
                link,
            };
            tokio::spawn(async move {
                let _down_lease = down_lease;
                report(packets.relay(download, remote, lease).await);
            });
            Ok(ClientStream(ClientStreamInner::Bridged(local)))
        }
    }
}

fn report(result: Result<()>) {
    if let Err(error) = result {
        crate::log::emit(
            crate::log::session_level(&error),
            "transport/internet/splithttp",
            &format!("outbound stream closed: {error:#}"),
        );
    }
}

/// Fills `data` with up to `size` bytes for one upload, taking what arrives until
/// `due`, as Xray's pipe does while it waits. False once the input has ended.
async fn gather(
    input: &mut (impl tokio::io::AsyncRead + Unpin),
    data: &mut BytesMut,
    size: usize,
    due: Instant,
) -> std::io::Result<bool> {
    let timer = tokio::time::sleep_until(due);
    tokio::pin!(timer);
    while data.len() < size {
        data.reserve((size - data.len()).min(CHUNK));
        let held = !data.is_empty();
        let left = size - data.len();
        let mut room = (&mut *data).limit(left);
        let read = tokio::select! {
            biased;
            read = input.read_buf(&mut room) => read?,
            () = &mut timer, if held => break,
        };
        if read == 0 {
            break;
        }
    }
    // Early because full: the request still waits its turn.
    if !timer.is_elapsed() {
        timer.await;
    }
    Ok(!data.is_empty())
}

/// The state of a packet-up tunnel.
struct Packets {
    config: Arc<Config>,
    template: RequestTemplate,
    session: String,
    method: Method,
    link: Link,
}

/// Requests whose answers may be outstanding at once.
const IN_FLIGHT: usize = 24;
/// Bytes of uploads one tunnel may have outstanding.
const IN_FLIGHT_BYTES: usize = 8 << 20;

impl Packets {
    async fn relay(
        mut self,
        download: Answer,
        bridge: DuplexStream,
        lease: Option<Lease>,
    ) -> Result<()> {
        let (mut input, mut output) = tokio::io::split(bridge);
        let receive = async {
            let mut body = download.await?;
            while let Some(data) = body.next().await? {
                output.write_all(&data).await?;
                body.consumed(data.len())?;
            }
            output.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        };
        let transmit = async {
            let config = self.config.clone();
            // Where uploads go, once the tunnel's own connection is spent. The
            // download stays where it started, and so does that lease.
            let mut moved: Option<Lease> = None;
            // One size for the whole tunnel, drawn from the range, as in Xray.
            let size = config.post_size.random().clamp(1, 1 << 20);
            let mut data = BytesMut::new();
            let mut answers = FuturesUnordered::new();
            let mut sent: Option<Instant> = None;
            for seq in 0.. {
                // Xray waits only when scMinPostsIntervalMs.from > 0.
                let interval = if config.post_interval.from == 0 {
                    Duration::ZERO
                } else {
                    Duration::from_millis(config.post_interval.random() as u64)
                };
                let due = sent.map_or_else(Instant::now, |sent| sent + interval);
                let gathered = {
                    let gather_fut = gather(&mut input, &mut data, size, due);
                    tokio::pin!(gather_fut);
                    loop {
                        tokio::select! {
                            biased;
                            Some(result) = answers.next(), if !answers.is_empty() => {
                                result?;
                            }
                            result = &mut gather_fut => break result?,
                        }
                    }
                };
                if !gathered {
                    break;
                }
                sent = Some(Instant::now());
                if let Some(current) = moved.as_ref().or(lease.as_ref())
                    && current.spent()
                    && matches!(self.link, Link::H2(..))
                {
                    match current.renew().await {
                        Some(Ok((link, next))) => {
                            self.link = link;
                            moved = Some(next);
                        }
                        // The old connection may still take it.
                        Some(Err(error)) => crate::log::debug(
                            "transport/internet/splithttp",
                            &format!("upload stays on the old connection: {error:#}"),
                        ),
                        None => {}
                    }
                }
                let answer = self.post(seq, data.split().freeze()).await?;
                answers.push(drain(answer));
                if let Some(current) = moved.as_ref().or(lease.as_ref()) {
                    current.requested();
                }
                let limit = match self.link {
                    Link::H1 { .. } => H1_IN_FLIGHT,
                    // A slow uplink would otherwise hold every outstanding post in memory.
                    _ => IN_FLIGHT.min((IN_FLIGHT_BYTES / size).max(2)),
                };
                while answers.len() >= limit {
                    if let Some(result) = answers.next().await {
                        result?;
                    }
                }
            }
            while let Some(result) = answers.next().await {
                result?;
            }
            Ok::<(), anyhow::Error>(())
        };
        tokio::pin!(receive, transmit);
        tokio::select! {
            result = &mut receive => result,
            result = &mut transmit => match result {
                Ok(()) => receive.await,
                Err(error) => Err(error),
            },
        }
    }

    async fn post(&self, seq: u64, data: Bytes) -> Result<Answer> {
        use base64::Engine;
        let config = &self.config;
        let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        let in_body = matches!(config.data_place, Place::Auto | Place::Body);
        if !in_body {
            let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data);
            let mut rest = text.as_str();
            for index in 0u64.. {
                if rest.is_empty() {
                    break;
                }
                let (chunk, tail) = rest.split_at(config.chunk_size().min(rest.len()));
                rest = tail;
                match config.data_place {
                    Place::Header => headers.push((
                        HeaderName::from_bytes(format!("{}-{index}", config.data_key).as_bytes())?,
                        HeaderValue::from_str(chunk)?,
                    )),
                    Place::Cookie => {
                        let idx = SeqBuf::new(index);
                        let mut val = BytesMut::with_capacity(
                            config.data_key.len() + 2 + idx.as_str().len() + chunk.len(),
                        );
                        val.extend_from_slice(config.data_key.as_bytes());
                        val.put_u8(b'_');
                        val.extend_from_slice(idx.as_str().as_bytes());
                        val.put_u8(b'=');
                        val.extend_from_slice(chunk.as_bytes());
                        headers.push((COOKIE, HeaderValue::from_maybe_shared(val.freeze())?));
                    }
                    _ => bail!("unsupported uplink data placement"),
                }
            }
        }
        let request = self.template.build_request(
            config,
            &self.method,
            &self.session,
            Some(seq),
            &headers,
        )?;
        let body = if in_body { data } else { Bytes::new() };
        self.link.post(request, body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A narrow bridge must not narrow the requests.
    #[tokio::test(start_paused = true)]
    async fn an_upload_gathers_what_arrives_until_it_is_due() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            writer.write_all(&[7; 10_000]).await.unwrap();
            writer
        });
        let mut data = BytesMut::new();
        let due = Instant::now() + Duration::from_millis(30);
        assert!(gather(&mut reader, &mut data, 8000, due).await.unwrap());
        assert_eq!((data.len(), Instant::now() >= due), (8000, true));
        data.clear();
        let due = Instant::now() + Duration::from_millis(30);
        assert!(gather(&mut reader, &mut data, 8000, due).await.unwrap());
        assert_eq!(data.len(), 2000);
    }

    #[test]
    fn session_ids_use_only_the_table() {
        let id = pick_session_id(b"abc", 500);
        assert_eq!(id.len(), 500);
        assert!(id.bytes().all(|b| b"abc".contains(&b)));
        assert_eq!(pick_session_id(b"x", 0), "");
    }

    #[test]
    fn auto_mode_depends_on_reality() {
        assert_eq!(mode("auto", true), Mode::StreamOne);
        assert_eq!(mode("", false), Mode::PacketUp);
        assert_eq!(mode("stream-up", true), Mode::StreamUp);
    }

    // What the client builds, the server reads back.
    #[test]
    fn requests_carry_what_the_server_looks_for() {
        for settings in [
            serde_json::json!({"path": "/p?v=1"}),
            serde_json::json!({"path": "/p", "mode": "packet-up", "xPaddingObfsMode": true,
                "xPaddingPlacement": "query", "xPaddingMethod": "tokenish",
                "sessionIDPlacement": "cookie", "seqPlacement": "header"}),
        ] {
            let config = Config::parse(settings).unwrap();
            let target = Target {
                config: &config,
                scheme: "https",
                authority: "a.test",
                agent: "t",
            };
            let request = target.request(&Method::POST, "abc", Some(7), &[]).unwrap();
            let (parts, ()) = request.into_parts();
            assert!(
                config.padding_valid(&parts.uri, &parts.headers),
                "{}",
                parts.uri
            );
            assert_eq!(
                config.metadata(&parts.uri, &parts.headers),
                ("abc".into(), "7".into())
            );
        }
    }

    #[test]
    fn default_referer_template_slices_exact_padding() {
        let config = Config::parse(serde_json::json!({
            "path": "/p",
            "mode": "packet-up",
            "xPaddingBytes": "100-200"
        }))
        .unwrap();
        let target = Target {
            config: &config,
            scheme: "https",
            authority: "a.test",
            agent: "t",
        };
        let template = RequestTemplate::new(&target).unwrap();
        for seq in 0..32u64 {
            let req = template
                .build_request(&config, &Method::POST, "sid", Some(seq), &[])
                .unwrap();
            let referer = req.headers()[REFERER].to_str().unwrap();
            let pad = referer
                .strip_prefix("https://a.test/p/?x_padding=")
                .unwrap();
            assert!((100..=200).contains(&pad.len()), "{referer}");
            assert!(pad.bytes().all(|b| b == b'X'));
            assert!(config.padding_valid(req.uri(), req.headers()));
            assert_eq!(req.uri().scheme_str(), Some("https"));
            assert_eq!(req.uri().authority().map(|a| a.as_str()), Some("a.test"));
            assert_eq!(req.uri().path(), format!("/p/sid/{seq}"));
        }
    }

    #[test]
    fn h3_stream_and_client_stream_are_send_and_unpin() {
        fn assert_stream<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>() {}
        assert_stream::<H3Stream>();
        assert_stream::<ClientStream>();
    }
}
