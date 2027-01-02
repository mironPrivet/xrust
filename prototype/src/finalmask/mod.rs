//! Xray 26.11.9 `finalmask.tcp` pipeline:
//! - `fragment`: `packets: "tlshello"` (TLS handshake record splitting), `""` (all writes),
//!   or `"M-N"` / `"N"` (1-based TCP write index range fragmentation), with `length`/`lengths`,
//!   `delay`/`delays`, and `maxSplit`.
//! - Stacked `Vec<TcpMask>` pipelines (arbitrary ordering and combinations).
//! - Standard TCP masks: `fragment`, `noise`, `header-custom`, `header/http`, `header/dns`,
//!   `filter`, `sudoku`, `realm`, `xmc`. All but `fragment` live in the crate shared with
//!   crust (`xcommon::finalmask`); this module keeps the I/O: the `fragment` writer and the
//!   async stream around a `TcpSession`.

mod crypto;

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, Waker, ready};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use xcommon::finalmask::tcp::{TcpMask, TcpMasks, TcpSession};

pub use crypto::CRYPTO;

use crate::xhttp_config::Range;

const READ_SCRATCH_LEN: usize = 16 * 1024;
const WRITE_BUF_KEEP: usize = 128 * 1024;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalMask {
    #[serde(default)]
    tcp: Vec<Mask>,
    #[serde(default)]
    pub udp: Vec<crate::udpmask::Mask>,
    /// For the QUIC transports; the others ignore it, as Xray does.
    #[serde(default, rename = "quicParams")]
    pub quic_params: Option<crate::quic::Params>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mask {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    settings: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FragmentSettings {
    #[serde(default)]
    packets: String,
    #[serde(default)]
    length: Range,
    #[serde(default, alias = "interval")]
    delay: Range,
    #[serde(default)]
    lengths: Vec<Range>,
    #[serde(default)]
    delays: Vec<Range>,
    #[serde(default)]
    max_split: Range,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketTarget {
    /// Split TLS ClientHello handshake record (record type 22) into multiple TLS records.
    TlsHello,
    /// Fragment every TCP write.
    All,
    /// Fragment 1-based TCP write indices in `[from, to]`.
    Range { from: usize, to: usize },
}

#[derive(Clone, Debug)]
pub struct FragmentMask {
    pub target: PacketTarget,
    lengths: Vec<Range>,
    delays: Vec<Range>,
    max_split: Range,
}

/// Compiled `finalmask.tcp` pipeline supporting stacked masks: the `fragment`
/// entries, applied here to what finally goes to the socket, and the others,
/// in the shared session. Kept as `Fragment` so its callers (`config.rs`,
/// `egress.rs`, `tls_stream.rs`, `lib.rs`) stay as they were.
#[derive(Clone, Debug)]
pub struct Fragment {
    pub fragments: Vec<FragmentMask>,
    pub masks: TcpMasks,
}

fn parse_packets_spec(packets: &str) -> Result<PacketTarget> {
    let p = packets.trim();
    if p.eq_ignore_ascii_case("tlshello") {
        return Ok(PacketTarget::TlsHello);
    }
    if p.is_empty() {
        return Ok(PacketTarget::All);
    }
    let (from, to) = if let Some((a, b)) = p.split_once('-') {
        (
            a.trim()
                .parse::<usize>()
                .with_context(|| format!("invalid packets range start in {p:?}"))?,
            b.trim()
                .parse::<usize>()
                .with_context(|| format!("invalid packets range end in {p:?}"))?,
        )
    } else {
        let n = p
            .parse::<usize>()
            .with_context(|| format!("invalid packets index {p:?}"))?;
        (n, n)
    };
    ensure!(from > 0, "fragment packets range cannot start at 0");
    ensure!(from <= to, "fragment packets range start > end");
    Ok(PacketTarget::Range { from, to })
}

impl FinalMask {
    pub fn compile(self) -> Result<Option<Fragment>> {
        ensure!(self.udp.is_empty(), "UDP finalmask needs a QUIC transport");
        if self.tcp.is_empty() {
            return Ok(None);
        }
        let mut fragments = Vec::new();
        let mut masks = Vec::new();
        for mask in self.tcp {
            // Xray lowercases `type` when loading a mask.
            let kind = mask.kind.to_ascii_lowercase();
            if kind == "fragment" {
                let settings: FragmentSettings = serde_json::from_value(mask.settings)
                    .context("unsupported fragment settings")?;
                let target = parse_packets_spec(&settings.packets)?;
                let or_single =
                    |list: Vec<Range>, one| if list.is_empty() { vec![one] } else { list };
                let lengths = or_single(settings.lengths, settings.length);
                ensure!(
                    lengths.last().is_some_and(|last| last.from > 0),
                    "fragment length cannot be 0"
                );
                fragments.push(FragmentMask {
                    target,
                    lengths,
                    delays: or_single(settings.delays, settings.delay),
                    max_split: settings.max_split,
                });
                continue;
            }
            match TcpMask::compile(CRYPTO, &kind, &mask.settings)? {
                Some(compiled) => masks.push(compiled),
                None => bail!("unsupported finalmask type {kind}"),
            }
        }
        Ok(Some(Fragment {
            fragments,
            masks: TcpMasks::try_new(CRYPTO, masks)?,
        }))
    }
}

impl FragmentMask {
    /// Cuts the TLS handshake record at the start of `first` into records; `None`
    /// when there is no such record. Also returns what follows it.
    pub fn records<'a>(&self, first: &'a [u8]) -> Option<(Vec<Vec<u8>>, &'a [u8])> {
        if first.len() <= 5 || first[0] != 22 {
            return None;
        }
        let end = 5 + usize::from(u16::from_be_bytes([first[3], first[4]]));
        let data = first.get(5..end)?;
        let limit = self.max_split.random();
        let mut records = Vec::new();
        let mut from = 0;
        loop {
            let range = self.lengths[records.len().min(self.lengths.len() - 1)];
            let mut to = from + range.random();
            if to > data.len() || limit > 0 && records.len() + 1 >= limit {
                to = data.len();
            }
            let mut record = first[..3].to_vec();
            record.extend_from_slice(&((to - from) as u16).to_be_bytes());
            record.extend_from_slice(&data[from..to]);
            records.push(record);
            from = to;
            if from == data.len() {
                return Some((records, &first[end..]));
            }
        }
    }

    /// Splits a raw TCP payload buffer into chunks according to `lengths` and `max_split`.
    pub fn split_raw<'a>(&self, data: &'a [u8]) -> Vec<(&'a [u8], Duration)> {
        if data.is_empty() {
            return Vec::new();
        }
        let limit = self.max_split.random();
        let mut chunks = Vec::new();
        let mut from = 0;
        loop {
            let idx = chunks.len();
            let range = self.lengths[idx.min(self.lengths.len() - 1)];
            let mut to = from + range.random().max(1);
            if to > data.len() || (limit > 0 && idx + 1 >= limit) {
                to = data.len();
            }
            let delay_range = self.delays[idx.min(self.delays.len() - 1)];
            let delay = if delay_range.to > 0 {
                Duration::from_millis(delay_range.random() as u64)
            } else {
                Duration::ZERO
            };
            chunks.push((&data[from..to], delay));
            from = to;
            if from >= data.len() {
                return chunks;
            }
        }
    }

    pub fn applies_to_write(&self, write_index: usize) -> bool {
        match self.target {
            PacketTarget::TlsHello => write_index == 1,
            PacketTarget::All => true,
            PacketTarget::Range { from, to } => (from..=to).contains(&write_index),
        }
    }

    async fn write_tls_hello(
        &self,
        socket: &mut (impl AsyncWrite + Unpin),
        first: &[u8],
    ) -> io::Result<()> {
        let Some((records, rest)) = self.records(first) else {
            return socket.write_all(first).await;
        };
        if self.delays.len() == 1 && self.delays[0].to == 0 {
            socket.write_all(&records.concat()).await?;
        } else {
            for (index, record) in records.iter().enumerate() {
                socket.write_all(record).await?;
                socket.flush().await?;
                let delay = self.delays[index.min(self.delays.len() - 1)];
                if delay.to > 0 {
                    tokio::time::sleep(Duration::from_millis(delay.random() as u64)).await;
                }
            }
        }
        socket.write_all(rest).await?;
        socket.flush().await
    }

    async fn write_raw_fragmented(
        &self,
        socket: &mut (impl AsyncWrite + Unpin),
        data: &[u8],
    ) -> io::Result<()> {
        for (chunk, delay) in self.split_raw(data) {
            socket.write_all(chunk).await?;
            socket.flush().await?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        Ok(())
    }
}

impl Fragment {
    /// Returns true if any mask in this pipeline only applies to TLS/REALITY handshakes.
    pub fn requires_tls(&self) -> bool {
        self.fragments
            .iter()
            .any(|f| f.target == PacketTarget::TlsHello)
    }

    /// Returns true if the pipeline needs a stream-level `MaskedTcpStream` wrapper
    /// (for multi-packet fragmentation `"M-N"` / `""`, bidirectional masks like `sudoku`/`realm`/`xmc`,
    /// preambles, or stacked masks).
    pub fn needs_stream_wrapper(&self) -> bool {
        self.fragments.len() + self.masks.masks().len() > 1
            || self.masks.needs_session()
            || self
                .fragments
                .iter()
                .any(|f| f.target != PacketTarget::TlsHello)
    }

    /// Whether the pipeline contains a `proxy-protocol` mask.
    pub fn has_proxy_protocol(&self) -> bool {
        self.masks
            .masks()
            .iter()
            .any(|mask| matches!(mask, TcpMask::ProxyProtocol(_)))
    }

    /// Checks whether all `Filter` masks in the pipeline permit `peer_ip`.
    pub fn permits_peer(&self, peer_ip: IpAddr) -> bool {
        self.masks.permits_peer(peer_ip)
    }

    /// Writes the first bytes of a connection through the `fragment` masks. Used
    /// when no stream wrapper is needed, so there is no preamble or codec.
    pub async fn write(
        &self,
        socket: &mut (impl AsyncWrite + Unpin),
        first: &[u8],
    ) -> io::Result<()> {
        if let Some(frag) = self.fragments.iter().find(|f| f.applies_to_write(1)) {
            return match frag.target {
                PacketTarget::TlsHello => frag.write_tls_hello(socket, first).await,
                PacketTarget::All | PacketTarget::Range { .. } => {
                    frag.write_raw_fragmented(socket, first).await
                }
            };
        }
        socket.write_all(first).await?;
        socket.flush().await
    }

    /// Wraps a bidirectional stream with per-write and per-read TCP finalmask processing
    /// (supporting `sudoku`, `realm`, `xmc`, `packets: "1-3"` / `"M-N"` / `""`, and stacked masks).
    pub fn wrap<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self: &Arc<Self>,
        inner: S,
        is_server: bool,
    ) -> MaskedTcpStream<S> {
        let session = self.masks.session(is_server);
        let has_codecs = session.has_codecs();
        MaskedTcpStream {
            inner,
            pipeline: self.clone(),
            session,
            has_codecs,
            write_count: 0,
            queue: VecDeque::new(),
            sleep: None,
            pending_write_len: None,
            read_decoded: Vec::new(),
            read_pos: 0,
            read_scratch: Vec::new(),
            write_buf: Vec::new(),
            write_pos: 0,
            addrs: None,
            started: false,
            addrs_applied: false,
            failure: None,
            read_waker: None,
            write_waker: None,
        }
    }
}

impl Fragment {
    /// [`Self::wrap`] for a TCP socket, handing the session the socket's
    /// addresses (`proxy-protocol` client header, `header-custom` variables).
    pub fn wrap_tcp(
        self: &Arc<Self>,
        socket: tokio::net::TcpStream,
        is_server: bool,
    ) -> MaskedTcpStream<tokio::net::TcpStream> {
        self.wrap_tcp_with_source(socket, is_server, None)
    }

    /// [`Self::wrap_tcp`] with the original inbound source for the
    /// `proxy-protocol` client header.
    pub fn wrap_tcp_with_source(
        self: &Arc<Self>,
        socket: tokio::net::TcpStream,
        is_server: bool,
        source: Option<SocketAddr>,
    ) -> MaskedTcpStream<tokio::net::TcpStream> {
        let addrs = socket.local_addr().ok().zip(socket.peer_addr().ok());
        let masked = self.wrap(socket, is_server);
        match addrs {
            Some((local, remote)) => masked.with_addrs(local, remote, source),
            None => masked,
        }
    }
}

/// Stream wrapper applying a stacked `finalmask.tcp` pipeline across reads and writes.
pub struct MaskedTcpStream<S> {
    inner: S,
    pipeline: Arc<Fragment>,
    /// Preambles and codecs of the non-`fragment` masks.
    session: TcpSession,
    /// Cached `session.has_codecs()` (immutable for the lifetime of the stream).
    has_codecs: bool,
    write_count: usize,
    /// Queued `(chunk, offset, delay_after)` segments waiting to be flushed to `inner`.
    queue: VecDeque<(Vec<u8>, usize, Duration)>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Length of the in-flight `poll_write` buffer currently draining from `queue`.
    pending_write_len: Option<usize>,
    read_decoded: Vec<u8>,
    read_pos: usize,
    read_scratch: Vec<u8>,
    /// Reusable encode buffer for unfragmented codec writes, avoiding a fresh
    /// `Vec<u8>` allocation on every `poll_write`.
    write_buf: Vec<u8>,
    write_pos: usize,
    /// `(local, remote, source)` for `TcpSession::set_addrs`, when known.
    addrs: Option<(SocketAddr, SocketAddr, Option<SocketAddr>)>,
    /// The preamble (and the handshake's first writes) are queued.
    started: bool,
    addrs_applied: bool,
    /// A terminal error (decode failure, failed handshake, EOF in the middle
    /// of one), reported once the last handshake writes went out.
    failure: Option<(io::ErrorKind, String)>,
    /// Wakers of a read / write parked in the handshake: both halves drive it
    /// (a write may need the peer's reply first), so progress made by one
    /// wakes the other.
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl<S> MaskedTcpStream<S> {
    /// The connection's socket addresses for `proxy-protocol` (client header)
    /// and `header-custom` variables; `source` is the original inbound source
    /// when known. Without them the PROXY header says `UNKNOWN`/`LOCAL`. Call
    /// before the first read or write.
    pub fn with_addrs(
        mut self,
        local: SocketAddr,
        remote: SocketAddr,
        source: Option<SocketAddr>,
    ) -> Self {
        self.addrs = Some((local, remote, source));
        self
    }

    /// Server side: the PROXY header was already read by an outer layer. The
    /// wrapper skips it and keeps `source` as the effective peer.
    pub fn with_proxy_source(mut self, source: Option<SocketAddr>) -> Self {
        self.session.set_proxy_source(source);
        self
    }

    /// `proxy-protocol` server: the source address from the peer's header
    /// (`None` until it is read, without the mask, or for `LOCAL`/`UNKNOWN`).
    /// Not consumed by the inbound path yet: it learns the peer before the
    /// header is read, so the real source is only available from here.
    #[allow(dead_code)]
    pub fn peer_source(&self) -> Option<SocketAddr> {
        self.session.peer_source()
    }

    /// Hands the session its addresses, once, before it creates anything.
    fn apply_addrs(&mut self) {
        if !std::mem::replace(&mut self.addrs_applied, true)
            && let Some((local, remote, source)) = self.addrs
        {
            self.session.set_addrs(local, remote, source);
        }
    }

    /// Queues the preamble once, after handing the session its addresses.
    fn start(&mut self) {
        self.apply_addrs();
        if std::mem::replace(&mut self.started, true) {
            return;
        }
        let preamble = self.session.take_preamble();
        self.queue
            .extend(preamble.into_iter().map(|(bytes, delay)| (bytes, 0, delay)));
    }

    /// Queues what the handshake wrote since the last call.
    fn collect_handshake_writes(&mut self) {
        let writes = self.session.take_handshake_writes();
        self.queue
            .extend(writes.into_iter().map(|(bytes, delay)| (bytes, 0, delay)));
    }

    fn fail(&mut self, kind: io::ErrorKind, msg: impl Into<String>) {
        if self.failure.is_none() {
            self.failure = Some((kind, msg.into()));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MaskedTcpStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.apply_addrs();
        if this.read_pos >= this.read_decoded.len()
            && !this.needs_handshake(false)
            && !this.session.transforms_reads()
        {
            // Free the 16 KiB handshake/preamble scratch buffer once steady-state
            // passthrough begins.
            if this.read_scratch.capacity() > 0 {
                this.read_scratch = Vec::new();
            }
            if this.read_decoded.capacity() > 0 {
                this.read_decoded = Vec::new();
                this.read_pos = 0;
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            if this.needs_handshake(false) {
                ready!(this.poll_handshake(cx, false))?;
            }
            if this.read_pos < this.read_decoded.len() {
                let avail = &this.read_decoded[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos >= this.read_decoded.len() {
                    this.read_decoded.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.read_scratch.is_empty() {
                this.read_scratch.resize(READ_SCRATCH_LEN, 0);
            }
            let mut read_buf = ReadBuf::new(&mut this.read_scratch);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read_buf))?;
            let n = read_buf.filled().len();
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            let r = this
                .session
                .decode(&this.read_scratch[..n], &mut this.read_decoded);
            // Also after an Err: a server's `errors[i]` goes out first.
            this.collect_handshake_writes();
            if let Err(e) = r {
                this.fail(io::ErrorKind::InvalidData, e.to_string());
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> MaskedTcpStream<S> {
    fn poll_drain(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(sleep) = &mut self.sleep {
                ready!(sleep.as_mut().poll(cx));
                self.sleep = None;
            }
            let Some((bytes, pos, delay)) = self.queue.front_mut() else {
                break;
            };
            while *pos < bytes.len() {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &bytes[*pos..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte in MaskedTcpStream",
                    )));
                }
                *pos += n;
            }
            let d = *delay;
            if !d.is_zero() {
                // The bytes before a delay go out before it starts.
                ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            }
            self.queue.pop_front();
            if !d.is_zero() {
                self.sleep = Some(Box::pin(tokio::time::sleep(d)));
            }
        }
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero byte in MaskedTcpStream",
                )));
            }
            self.write_pos += n;
        }
        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
            if self.write_buf.capacity() > WRITE_BUF_KEEP {
                self.write_buf = Vec::new();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> MaskedTcpStream<S> {
    /// Whether reads / writes must first go through [`Self::poll_handshake`].
    /// A client's plain masks never do (the preamble stays lazy, at the first
    /// write); a `header-custom` handshake, a server's PROXY header (reads
    /// only) and a failure do.
    fn needs_handshake(&self, write_half: bool) -> bool {
        self.failure.is_some()
            || self.session.handshake_pending()
            || (!write_half && self.session.proxy_header_pending())
            // Handshake writes a read produced (its last item was a write).
            || (!write_half && self.pending_write_len.is_none() && !self.queue.is_empty())
    }

    /// Brings the connection to a state where payload can flow: starts the
    /// session, writes the preamble and the handshake's writes, and while a
    /// `header-custom` handshake (or, for reads, a server's PROXY header) is
    /// pending reads the peer's bytes into the session; payload that follows
    /// lands in `read_decoded`. After a failure it still writes what the
    /// session queued (a server's `errors[i]`), then returns the error, for
    /// ever. `write_half` says which half polls.
    fn poll_handshake(
        &mut self,
        cx: &mut TaskContext<'_>,
        write_half: bool,
    ) -> Poll<io::Result<()>> {
        let mut progress = false;
        let polled = loop {
            self.start();
            if self.session.handshake_failed() {
                self.fail(
                    io::ErrorKind::InvalidData,
                    "finalmask: header-custom handshake failed",
                );
            }
            let had_queue = !self.queue.is_empty();
            progress |= had_queue;
            match self.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Pending => break Poll::Pending,
                Poll::Ready(Err(error)) => {
                    // The queue may still hold handshake writes. They cannot
                    // be delivered after this I/O error, so remember the
                    // failure and wake the other half before returning it.
                    self.fail(error.kind(), error.to_string());
                    let _ = Pin::new(&mut self.inner).poll_flush(cx);
                    break Poll::Ready(Err(error));
                }
            }
            if let Some((kind, msg)) = &self.failure {
                let err = io::Error::new(*kind, msg.clone());
                // Best effort: let the error sequence reach the peer.
                let _ = Pin::new(&mut self.inner).poll_flush(cx);
                break Poll::Ready(Err(err));
            }
            if !self.needs_handshake(write_half) {
                break Poll::Ready(Ok(()));
            }
            if self.read_scratch.is_empty() {
                self.read_scratch.resize(READ_SCRATCH_LEN, 0);
            }
            let mut read_buf = ReadBuf::new(&mut self.read_scratch);
            let polled = Pin::new(&mut self.inner).poll_read(cx, &mut read_buf);
            let n = read_buf.filled().len();
            match polled {
                Poll::Pending => break Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.session.on_read_closed();
                    self.collect_handshake_writes();
                    self.fail(e.kind(), e.to_string());
                }
                Poll::Ready(Ok(())) if n == 0 => {
                    self.session.on_read_closed();
                    self.collect_handshake_writes();
                    self.fail(
                        io::ErrorKind::UnexpectedEof,
                        "finalmask: connection closed during the handshake",
                    );
                }
                Poll::Ready(Ok(())) => {
                    let r = self
                        .session
                        .decode(&self.read_scratch[..n], &mut self.read_decoded);
                    self.collect_handshake_writes();
                    if let Err(e) = r {
                        self.fail(io::ErrorKind::InvalidData, e.to_string());
                    }
                }
            }
            progress = true;
        };
        if polled.is_pending() {
            let slot = if write_half {
                &mut self.write_waker
            } else {
                &mut self.read_waker
            };
            *slot = Some(cx.waker().clone());
        } else {
            // Do not leave a stale waker behind once this half is ready.
            let slot = if write_half {
                &mut self.write_waker
            } else {
                &mut self.read_waker
            };
            *slot = None;
        }
        if progress || polled.is_ready() {
            let other = if write_half {
                &mut self.read_waker
            } else {
                &mut self.write_waker
            };
            if let Some(w) = other.take() {
                w.wake();
            }
        }
        polled
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MaskedTcpStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.apply_addrs();
        if let Some(len) = this.pending_write_len {
            ready!(this.poll_drain(cx))?;
            this.pending_write_len = None;
            return Poll::Ready(Ok(len));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Payload waits for a `header-custom` handshake (or a failure).
        if this.needs_handshake(true) {
            ready!(this.poll_handshake(cx, true))?;
        }
        ready!(this.poll_drain(cx))?;
        this.start();
        this.write_count += 1;
        let count = this.write_count;

        let has_codecs = this.has_codecs;
        if has_codecs {
            this.write_buf.clear();
            this.write_pos = 0;
            if let Err(e) = this.session.encode_into(buf, &mut this.write_buf) {
                this.write_buf.clear();
                return Poll::Ready(Err(e.into()));
            }
        }
        let wire_buf: &[u8] = if has_codecs { &this.write_buf } else { buf };

        let mut handled = false;
        for frag in &this.pipeline.fragments {
            if frag.applies_to_write(count) {
                match frag.target {
                    PacketTarget::TlsHello => {
                        if let Some((records, rest)) = frag.records(wire_buf) {
                            if frag.delays.len() == 1 && frag.delays[0].to == 0 {
                                this.queue.push_back((records.concat(), 0, Duration::ZERO));
                            } else {
                                for (idx, rec) in records.into_iter().enumerate() {
                                    let dr = frag.delays[idx.min(frag.delays.len() - 1)];
                                    let d = if dr.to > 0 {
                                        Duration::from_millis(dr.random() as u64)
                                    } else {
                                        Duration::ZERO
                                    };
                                    this.queue.push_back((rec, 0, d));
                                }
                            }
                            if !rest.is_empty() {
                                this.queue.push_back((rest.to_vec(), 0, Duration::ZERO));
                            }
                            handled = true;
                            break;
                        }
                    }
                    PacketTarget::All | PacketTarget::Range { .. } => {
                        for (chunk, delay) in frag.split_raw(wire_buf) {
                            this.queue.push_back((chunk.to_vec(), 0, delay));
                        }
                        handled = true;
                        break;
                    }
                }
            }
        }

        if handled {
            if has_codecs {
                this.write_buf.clear();
                this.write_pos = 0;
            }
        } else if !has_codecs {
            if this.queue.is_empty() {
                let written = Pin::new(&mut this.inner).poll_write(cx, buf);
                if !matches!(written, Poll::Ready(Ok(_))) {
                    // Nothing was accepted: the retry is the same Go-level Write.
                    this.write_count -= 1;
                }
                return written;
            }
            this.queue.push_back((buf.to_vec(), 0, Duration::ZERO));
        }

        match this.poll_drain(cx)? {
            Poll::Ready(()) => Poll::Ready(Ok(buf.len())),
            Poll::Pending => {
                this.pending_write_len = Some(buf.len());
                Poll::Pending
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.apply_addrs();
        if let Some(len) = this.pending_write_len {
            ready!(this.poll_drain(cx))?;
            this.pending_write_len = None;
            return Poll::Ready(Ok(len));
        }
        let total_len: usize = bufs.iter().map(|b| b.len()).sum();
        if total_len == 0 {
            return Poll::Ready(Ok(0));
        }
        if this.needs_handshake(true) {
            ready!(this.poll_handshake(cx, true))?;
        }
        ready!(this.poll_drain(cx))?;
        this.start();
        let next_count = this.write_count + 1;
        let frag_applies = this
            .pipeline
            .fragments
            .iter()
            .any(|f| f.applies_to_write(next_count));

        // Direct vectored passthrough when no codecs, no active fragment rule,
        // and no queued preamble/handshake bytes remain.
        if !this.has_codecs && !frag_applies && this.queue.is_empty() {
            let written = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
            if matches!(written, Poll::Ready(Ok(_))) {
                this.write_count = next_count;
            }
            return written;
        }

        // Single non-empty slice: reuse `poll_write` directly without coalescing.
        let mut non_empty = bufs.iter().filter(|s| !s.is_empty());
        if let (Some(only), None) = (non_empty.next(), non_empty.next()) {
            return Pin::new(this).poll_write(cx, only);
        }

        // Codec-only multi-slice write: encode each slice directly into
        // `write_buf` without an extra staging allocation.
        if this.has_codecs && !frag_applies {
            this.write_count = next_count;
            this.write_buf.clear();
            this.write_pos = 0;
            for slice in bufs {
                if !slice.is_empty() {
                    if let Err(e) = this.session.encode_into(slice, &mut this.write_buf) {
                        this.write_buf.clear();
                        return Poll::Ready(Err(e.into()));
                    }
                }
            }
            return match this.poll_drain(cx)? {
                Poll::Ready(()) => Poll::Ready(Ok(total_len)),
                Poll::Pending => {
                    this.pending_write_len = Some(total_len);
                    Poll::Pending
                }
            };
        }

        // Fragmented or queued-preamble multi-slice write: coalesce once so
        // `frag.records` / `split_raw` sees the full write payload.
        let mut combined = Vec::with_capacity(total_len);
        for slice in bufs {
            combined.extend_from_slice(slice);
        }
        Pin::new(this).poll_write(cx, &combined)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use xcommon::finalmask::{realm, xmc};

    fn fragment(settings: serde_json::Value) -> Fragment {
        let mask: FinalMask = serde_json::from_value(
            serde_json::json!({"tcp": [{"type": "fragment", "settings": settings}]}),
        )
        .unwrap();
        mask.compile().unwrap().unwrap()
    }

    #[test]
    fn splits_the_first_record_within_the_limits() {
        let pipeline = fragment(serde_json::json!(
            {"packets": "tlshello", "length": "100-200", "delay": "10-20", "maxSplit": "3-6"}));
        let frag = &pipeline.fragments[0];
        let body: Vec<u8> = (0..1000).map(|i| i as u8).collect();
        let mut first = vec![22, 3, 1, 3, 232];
        first.extend(&body);
        first.extend([20, 3, 3, 0, 1, 1]);
        let (records, rest) = frag.records(&first).unwrap();
        assert!((3..=6).contains(&records.len()), "{}", records.len());
        assert!(
            records[..records.len() - 1]
                .iter()
                .all(|r| (105..=205).contains(&r.len()))
        );
        assert!(records.iter().all(|record| record[..3] == [22, 3, 1]));
        let joined: Vec<u8> = records
            .iter()
            .flat_map(|record| record[5..].to_vec())
            .collect();
        assert_eq!(joined, body);
        assert_eq!(rest, [20, 3, 3, 0, 1, 1]);
        assert!(frag.records(b"GET / HTTP/1.1").is_none());
    }

    #[test]
    fn packets_range_and_validation() {
        let f = fragment(serde_json::json!({"packets": "1-3", "length": "10-20"}));
        let fm = &f.fragments[0];
        assert_eq!(fm.target, PacketTarget::Range { from: 1, to: 3 });
        assert!(fm.applies_to_write(1));
        assert!(fm.applies_to_write(2));
        assert!(fm.applies_to_write(3));
        assert!(!fm.applies_to_write(4));

        for bad in ["0-3", "3-1", "abc"] {
            let mask: FinalMask = serde_json::from_value(serde_json::json!({
                "tcp": [{"type": "fragment", "settings": {"packets": bad, "length": "10-20"}}]
            }))
            .unwrap();
            assert!(
                mask.compile().is_err(),
                "expected error for packets={bad:?}"
            );
        }
    }

    #[test]
    fn unknown_masks_are_refused() {
        let mask: FinalMask =
            serde_json::from_value(serde_json::json!({"tcp": [{"type": "unknown-mask"}]})).unwrap();
        assert!(mask.compile().is_err());
    }

    #[tokio::test]
    async fn stacked_tcp_finalmasks_noise_http_and_packet_range_fragment() {
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [
                {"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1/32"]}},
                {"type": "noise", "settings": {"noise": [{"type": "str", "packet": "NOISE!"}]}},
                {"type": "header/http", "settings": {"host": "cdn.example", "path": "/api"}},
                {"type": "fragment", "settings": {"packets": "1-2", "length": "5-5", "delay": "0-0"}}
            ]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());
        assert_eq!(pipeline.fragments.len() + pipeline.masks.masks().len(), 4);
        assert!(pipeline.permits_peer("127.0.0.1".parse().unwrap()));
        assert!(!pipeline.permits_peer("10.0.0.1".parse().unwrap()));

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut masked = pipeline.wrap(client_io, false);

        let writer = async {
            masked.write_all(b"0123456789").await.unwrap();
            masked.flush().await.unwrap();
            masked.write_all(b"abcdefghij").await.unwrap();
            masked.flush().await.unwrap();
            masked.write_all(b"THIRD_UNSPLIT").await.unwrap();
            masked.flush().await.unwrap();
            masked.shutdown().await.unwrap();
        };
        let reader = async {
            let mut all = Vec::new();
            server_io.read_to_end(&mut all).await.unwrap();
            all
        };
        let (_, received) = tokio::join!(writer, reader);
        let expected_http =
            b"GET /api HTTP/1.1\r\nHost: cdn.example\r\nConnection: keep-alive\r\n\r\n";
        let mut expected = Vec::new();
        expected.extend_from_slice(b"NOISE!");
        expected.extend_from_slice(expected_http);
        expected.extend_from_slice(b"0123456789abcdefghijTHIRD_UNSPLIT");
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn header_dns_and_header_custom_emit_valid_wire_bytes() {
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [
                {"type": "header/dns", "settings": {"domain": "test.example"}},
                {"type": "header-custom", "settings": {
                    "clients": [[{"type": "hex", "packet": "deadbeef"}]]
                }}
            ]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut client = pipeline.wrap(client_io, false);
        client.write_all(b"PAYLOAD").await.unwrap();
        client.shutdown().await.unwrap();
        let mut out = Vec::new();
        server_io.read_to_end(&mut out).await.unwrap();
        let dns_len = u16::from_be_bytes([out[0], out[1]]) as usize;
        assert!(dns_len > 12);
        assert_eq!(
            &out[2 + dns_len..2 + dns_len + 4],
            &[0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(&out[2 + dns_len + 4..], b"PAYLOAD");

        // And the server takes both off again.
        let (client_io, server_io) = tokio::io::duplex(4096);
        let mut client = pipeline.wrap(client_io, false);
        let mut server = pipeline.wrap(server_io, true);
        client.write_all(b"PAYLOAD").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 7];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"PAYLOAD");
    }

    #[tokio::test]
    async fn sudoku_tcp_bidirectional_roundtrip_all_layouts() {
        let configs = vec![
            serde_json::json!({"password": "test-password", "ascii": "prefer_entropy", "paddingMin": 10, "paddingMax": 25}),
            serde_json::json!({"password": "ascii-password", "ascii": "prefer_ascii", "paddingMin": 5, "paddingMax": 15}),
            serde_json::json!({"password": "custom-password", "customTable": "xpxvvpvv", "paddingMin": 0, "paddingMax": 10}),
            serde_json::json!({"password": "multi-password", "customTables": ["xpxvvpvv", "xxppvvvv"], "paddingMin": 5, "paddingMax": 20}),
        ];

        for settings in configs {
            let mask: FinalMask = serde_json::from_value(serde_json::json!({
                "tcp": [{"type": "sudoku", "settings": settings}]
            }))
            .unwrap();
            let pipeline = Arc::new(mask.compile().unwrap().unwrap());

            let (client_io, server_io) = tokio::io::duplex(65536);
            let mut client = pipeline.wrap(client_io, false);
            let mut server = pipeline.wrap(server_io, true);

            let c2s_msg: Vec<u8> = (0..512).map(|i| (i * 37 + 13) as u8).collect();
            let s2c_msg: Vec<u8> = (0..777).map(|i| (i * 53 + 7) as u8).collect();

            let c2s_expected = c2s_msg.clone();
            let s2c_expected = s2c_msg.clone();

            let client_task = async move {
                client.write_all(&c2s_msg).await.unwrap();
                client.flush().await.unwrap();
                let mut got = vec![0u8; s2c_expected.len()];
                client.read_exact(&mut got).await.unwrap();
                assert_eq!(got, s2c_expected);
            };
            let server_task = async move {
                let mut got = vec![0u8; c2s_expected.len()];
                server.read_exact(&mut got).await.unwrap();
                assert_eq!(got, c2s_expected);
                server.write_all(&s2c_msg).await.unwrap();
                server.flush().await.unwrap();
            };
            tokio::join!(client_task, server_task);
        }
    }

    #[tokio::test]
    async fn realm_tcp_bidirectional_roundtrip_and_punch_codec() {
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [{
                "type": "realm",
                "settings": {
                    "url": "realm://my-secret-token@relay.example.com:8443/room-42",
                    "stunServers": ["stun.l.google.com:19302"],
                    "ipMode": "v4"
                }
            }]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());
        let TcpMask::Realm(ref cfg) = pipeline.masks.masks()[0] else {
            panic!("expected realm mask");
        };
        assert_eq!(cfg.scheme, "https");
        assert_eq!(cfg.host, "relay.example.com");
        assert_eq!(cfg.port, 8443);
        assert_eq!(cfg.token, "my-secret-token");
        assert_eq!(cfg.id, "room-42");

        // Direct Go-compatible punch packet encode/decode
        let wire =
            realm::encode_punch_packet(CRYPTO, realm::PunchPacketType::Hello, &cfg.meta).unwrap();
        let decoded = realm::decode_punch_packet(CRYPTO, &wire, &cfg.meta).unwrap();
        assert_eq!(decoded.packet_type, realm::PunchPacketType::Hello);

        // Bidirectional TCP loopback roundtrip
        let (client_io, server_io) = tokio::io::duplex(16384);
        let mut client = pipeline.wrap(client_io, false);
        let mut server = pipeline.wrap(server_io, true);

        let c_task = async move {
            client.write_all(b"hello-from-realm-client").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 23];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello-from-realm-server");
        };
        let s_task = async move {
            let mut got = [0u8; 23];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello-from-realm-client");
            server.write_all(b"hello-from-realm-server").await.unwrap();
            server.flush().await.unwrap();
        };
        tokio::join!(c_task, s_task);
    }

    #[tokio::test]
    async fn xmc_tcp_bidirectional_roundtrip_and_cfb8() {
        // Test AES-128-CFB8 directly
        let key = [0x42u8; 16];
        let iv = [0x24u8; 16];
        let mut enc = xmc::Aes128Cfb8::new_encrypt(CRYPTO, &key, &iv);
        let mut dec = xmc::Aes128Cfb8::new_decrypt(CRYPTO, &key, &iv);
        let mut data = b"Minecraft 26.1.2 protocol 775 CFB8 stream test!".to_vec();
        let orig = data.clone();
        enc.apply(&mut data);
        assert_ne!(data, orig);
        dec.apply(&mut data);
        assert_eq!(data, orig);

        // Full XMC TCP JSON config + bidirectional loopback roundtrip
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [{
                "type": "xmc",
                "settings": {
                    "hostname": "mc.example.com",
                    "password": "mc-shared-password",
                    "profiles": [{
                        "username": "Steve_01",
                        "uuid": "550e8400-e29b-41d4-a716-446655440000",
                        "texturesValue": "eyJ0ZXh0dXJlcyI6e319",
                        "texturesSignature": "c2lnbmF0dXJl"
                    }]
                }
            }]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());

        let (client_io, server_io) = tokio::io::duplex(16384);
        let mut client = pipeline.wrap(client_io, false);
        let mut server = pipeline.wrap(server_io, true);

        let c_task = async move {
            client.write_all(b"xmc-client-payload-12345").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 24];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"xmc-server-payload-67890");
        };
        let s_task = async move {
            let mut got = [0u8; 24];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"xmc-client-payload-12345");
            server.write_all(b"xmc-server-payload-67890").await.unwrap();
            server.flush().await.unwrap();
        };
        tokio::join!(c_task, s_task);
    }

    /// Accepts a write only on its second poll and records each accepted write.
    struct PendingOnce {
        ready: bool,
        writes: Vec<Vec<u8>>,
    }

    impl AsyncWrite for PendingOnce {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.ready {
                self.ready = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.ready = false;
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for PendingOnce {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn pending_fast_path_write_is_counted_once() {
        // Only the SECOND Write is fragmented; a Pending first poll must not
        // advance the counter, otherwise the retry would be "write 2".
        let pipeline = Arc::new(fragment(serde_json::json!(
            {"packets": "2", "length": "1-2", "delay": "0"})));
        let mut masked = pipeline.wrap(
            PendingOnce {
                ready: false,
                writes: Vec::new(),
            },
            false,
        );
        masked.write_all(b"abcd").await.unwrap();
        assert_eq!(masked.inner.writes, [b"abcd".to_vec()]);
        masked.write_all(b"wxyz").await.unwrap();
        assert!(masked.inner.writes.len() > 2, "{:?}", masked.inner.writes);
    }

    #[test]
    fn fragment_interval_is_read_as_delay() {
        let settings: FragmentSettings = serde_json::from_value(serde_json::json!(
            {"packets": "tlshello", "length": "100-200", "interval": "10-20"}))
        .unwrap();
        assert_eq!(
            settings.delay,
            crate::xhttp_config::Range { from: 10, to: 20 }
        );
    }

    #[tokio::test]
    async fn read_scratch_is_lazy_when_reads_are_not_transformed() {
        let pipeline = Arc::new(fragment(serde_json::json!(
            {"packets": "1", "length": "2-2", "delay": "0"})));
        let (client_io, mut server_io) = tokio::io::duplex(1024);
        let mut masked = pipeline.wrap(client_io, false);
        assert_eq!(masked.read_scratch.capacity(), 0);
        server_io.write_all(b"pong").await.unwrap();
        let mut buf = [0u8; 4];
        masked.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        assert_eq!(
            masked.read_scratch.capacity(),
            0,
            "pass-through reads must not allocate read_scratch"
        );
    }

    #[tokio::test]
    async fn read_scratch_freed_and_write_vectored_works_in_passthrough_and_codec() {
        // 1. Handshake mask allocates read_scratch during handshake, then frees
        //    it once passthrough starts; write_vectored passes through cleanly.
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [{"type": "header-custom", "settings": {
                "clients": [[{"type": "str", "packet": "HI"}]],
                "servers": [[{"type": "str", "packet": "OK"}]]
            }}]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());
        let (a, b) = tokio::io::duplex(4096);
        let mut client = pipeline.wrap(a, false);
        let mut server = pipeline.wrap(b, true);
        let s_task = tokio::spawn(async move {
            let mut got = [0u8; 11];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello world");
            server.write_all(b"done").await.unwrap();
            server.flush().await.unwrap();
        });
        let slices = [IoSlice::new(b"hello "), IoSlice::new(b"world")];
        let mut off = 0;
        while off < 11 {
            let rem_a = &b"hello "[off.min(6)..];
            let rem_b = if off > 6 {
                &b"world"[off - 6..]
            } else {
                &b"world"[..]
            };
            let bufs = [IoSlice::new(rem_a), IoSlice::new(rem_b)];
            let _ = &slices;
            let n = std::future::poll_fn(|cx| Pin::new(&mut client).poll_write_vectored(cx, &bufs))
                .await
                .unwrap();
            off += n;
        }
        client.flush().await.unwrap();
        let mut back = [0u8; 4];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"done");
        // One more read poll after handshake completes enters passthrough and
        // releases `read_scratch`.
        s_task.await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(client.read(&mut eof).await.unwrap(), 0);
        assert_eq!(client.read_scratch.capacity(), 0);

        // 2. Codec mask (`xmc`) with vectored write round-trips cleanly.
        let xmc_mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [{
                "type": "xmc",
                "settings": {
                    "hostname": "mc.example.com",
                    "password": "pw",
                    "profiles": [{
                        "username": "Steve_01",
                        "uuid": "550e8400-e29b-41d4-a716-446655440000",
                        "texturesValue": "dg==",
                        "texturesSignature": "cw=="
                    }]
                }
            }]
        }))
        .unwrap();
        let xmc_pipe = Arc::new(xmc_mask.compile().unwrap().unwrap());
        let (c_io, s_io) = tokio::io::duplex(16384);
        let mut c = xmc_pipe.wrap(c_io, false);
        let mut s = xmc_pipe.wrap(s_io, true);
        let bufs = [
            IoSlice::new(b"part1-"),
            IoSlice::new(b"part2-"),
            IoSlice::new(b"part3"),
        ];
        let n = std::future::poll_fn(|cx| Pin::new(&mut c).poll_write_vectored(cx, &bufs))
            .await
            .unwrap();
        assert_eq!(n, 17);
        c.flush().await.unwrap();
        let mut got = [0u8; 17];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"part1-part2-part3");
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pipeline(list: serde_json::Value) -> Arc<Fragment> {
        let mask: FinalMask = serde_json::from_value(serde_json::json!({ "tcp": list })).unwrap();
        Arc::new(mask.compile().unwrap().unwrap())
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    async fn timed<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), f)
            .await
            .expect("timed out")
    }

    #[tokio::test]
    async fn header_custom_multi_round_with_capture_and_reuse() {
        let p = pipeline(serde_json::json!([{"type": "header-custom", "settings": {
            "clients": [[{"rand": 4, "capture": "r"}], [{"reuse": "r"}]],
            "servers": [[{"reuse": "r"}], [{"packet": [9]}]]}}]));
        let (a, b) = tokio::io::duplex(1024);
        let mut client = p.wrap(a, false);
        let mut server = p.wrap(b, true);
        let c = tokio::spawn(async move {
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 4];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"pong");
        });
        // The server is driven by its read: it answers the handshake itself.
        let mut got = [0u8; 4];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"ping");
        timed(server.write_all(b"pong")).await.unwrap();
        server.flush().await.unwrap();
        timed(c).await.unwrap();
    }

    #[tokio::test]
    async fn split_halves_do_not_lose_waker_during_delayed_handshake() {
        let p = pipeline(serde_json::json!([{"type": "header-custom", "settings": {
            "clients": [[{"type": "str", "packet": "A", "delay": "500"}]],
            "servers": []}}]));
        let (io, mut peer) = tokio::io::duplex(1024);
        let (mut read_half, mut write_half) = tokio::io::split(p.wrap(io, false));

        let writer = tokio::spawn(async move {
            write_half.write_all(b"payload").await.unwrap();
            write_half.flush().await.unwrap();
        });
        // Wait until the writer has queued the delayed handshake chunk and is
        // parked on the delay timer, then make the read half poll the same
        // handshake (and replace the timer's waker).
        let mut first = [0u8; 1];
        timed(peer.read_exact(&mut first)).await.unwrap();
        assert_eq!(first, *b"A");
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 1];
            let _ = read_half.read(&mut buf).await;
        });

        timed(writer).await.unwrap();
        let mut payload = [0u8; 7];
        timed(peer.read_exact(&mut payload)).await.unwrap();
        assert_eq!(&payload, b"payload");
        reader.abort();
    }

    #[tokio::test]
    async fn header_custom_mismatch_sends_errors_and_fails_the_read() {
        let p = pipeline(serde_json::json!([{"type": "header-custom", "settings": {
            "clients": [[{"packet": [1, 2, 4]}]], "servers": [[{"packet": [7]}]],
            "errors": [[{"packet": [0xEE, 0xEE]}]]}}]));
        let (mut raw, b) = tokio::io::duplex(1024);
        let mut server = p.wrap(b, true);
        // A peer that sends the wrong header (1,2,3 instead of 1,2,4).
        raw.write_all(&[1, 2, 3]).await.unwrap();
        let mut buf = [0u8; 8];
        let err = timed(server.read(&mut buf)).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Failed for good, and payload writes are refused too.
        assert!(server.read(&mut buf).await.is_err());
        assert!(server.write_all(b"late").await.is_err());
        server.shutdown().await.unwrap();
        drop(server);
        let mut got = Vec::new();
        timed(raw.read_to_end(&mut got)).await.unwrap();
        assert_eq!(got, [0xEE, 0xEE], "errors[0] and nothing else");
    }

    #[tokio::test]
    async fn header_custom_eof_in_handshake_is_a_read_error() {
        let p = pipeline(serde_json::json!([{"type": "header-custom", "settings": {
            "servers": [[{"packet": [7]}]], "errors": [[{"packet": [0xEE]}]]}}]));
        let (a, b) = tokio::io::duplex(64);
        let mut client = p.wrap(a, false);
        drop(b);
        let mut buf = [0u8; 4];
        let err = timed(client.read(&mut buf)).await.unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn proxy_protocol_client_header_and_server_peer_source() {
        let p = pipeline(serde_json::json!([
            {"type": "noise", "settings": {"noise": [{"packet": "N"}]}},
            {"type": "proxy-protocol", "settings": {"version": 1}}
        ]));
        let (a, b) = tokio::io::duplex(1024);
        let mut client = p.wrap(a, false).with_addrs(
            addr("10.0.0.1:40000"),
            addr("192.0.2.9:443"),
            Some(addr("203.0.113.5:5555")),
        );
        let mut server = p.wrap(b, true);
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 5];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"hello");
        // `source` replaces the socket's local address in the header.
        assert_eq!(server.peer_source(), Some(addr("203.0.113.5:5555")));
    }

    #[tokio::test]
    async fn proxy_protocol_already_read_skips_the_second_header() {
        let p = pipeline(serde_json::json!([{"type": "proxy-protocol"}]));
        let (mut client, server_io) = tokio::io::duplex(1024);
        let source = addr("203.0.113.5:5555");
        let mut server = p.wrap(server_io, true).with_proxy_source(Some(source));
        client.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"hello");
        assert_eq!(server.peer_source(), Some(source));
    }

    #[tokio::test]
    async fn proxy_protocol_wire_bytes_and_unknown_without_addrs() {
        let p =
            pipeline(serde_json::json!([{"type": "proxy-protocol", "settings": {"version": 1}}]));
        let (a, mut raw) = tokio::io::duplex(1024);
        let mut client =
            p.wrap(a, false)
                .with_addrs(addr("10.0.0.1:40000"), addr("192.0.2.9:443"), None);
        client.write_all(b"x").await.unwrap();
        let want = b"PROXY TCP4 10.0.0.1 192.0.2.9 40000 443\r\nx";
        let mut got = vec![0u8; want.len()];
        timed(raw.read_exact(&mut got)).await.unwrap();
        assert_eq!(got, want);
        // No addresses known: the documented degradation, never an error.
        let (a, mut raw) = tokio::io::duplex(1024);
        let mut client = p.wrap(a, false);
        client.write_all(b"y").await.unwrap();
        let mut got = vec![0u8; 15];
        timed(raw.read_exact(&mut got)).await.unwrap();
        assert!(got.starts_with(b"PROXY UNKNOWN"), "{got:?}");
    }

    #[tokio::test]
    async fn proxy_protocol_client_header_uses_the_explicit_source() {
        let p =
            pipeline(serde_json::json!([{"type": "proxy-protocol", "settings": {"version": 1}}]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(listen).await.unwrap();
        let (raw, _) = listener.accept().await.unwrap();
        let source = addr("203.0.113.5:5555");
        let mut client = p.wrap_tcp_with_source(client, false, Some(source));
        client.write_all(b"x").await.unwrap();
        let mut reader = tokio::io::BufReader::new(raw);
        let mut line = Vec::new();
        tokio::io::AsyncBufReadExt::read_until(&mut reader, b'\n', &mut line)
            .await
            .unwrap();
        let line = String::from_utf8(line).unwrap();
        assert!(
            line.starts_with("PROXY TCP4 203.0.113.5 127.0.0.1 5555 "),
            "{line:?}"
        );
        let mut payload = [0u8; 1];
        reader.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, [b'x']);
    }

    #[tokio::test]
    async fn proxy_protocol_server_refuses_a_connection_without_header() {
        let p = pipeline(serde_json::json!([{"type": "proxy-protocol"}]));
        let (mut raw, b) = tokio::io::duplex(1024);
        let mut server = p.wrap(b, true);
        raw.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 8];
        assert!(timed(server.read(&mut buf)).await.is_err());
    }

    #[tokio::test]
    async fn proxy_protocol_over_real_tcp_sockets_uses_the_socket_addrs() {
        let p =
            pipeline(serde_json::json!([{"type": "proxy-protocol", "settings": {"version": 2}}]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(listen).await.unwrap();
        let client_local = client.local_addr().unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let mut client = p.wrap_tcp(client, false);
        let mut server = p.wrap_tcp(accepted, true);
        client.write_all(b"hi").await.unwrap();
        let mut got = [0u8; 2];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"hi");
        assert_eq!(server.peer_source(), Some(client_local));
    }

    #[tokio::test]
    async fn stacked_fragment_and_header_custom_handshake_then_payload() {
        let p = pipeline(serde_json::json!([
            {"type": "fragment", "settings": {"packets": "", "length": "2-3", "delay": "0"}},
            {"type": "header-custom", "settings": {
                "clients": [[{"type": "str", "packet": "CLIENT"}]],
                "servers": [[{"type": "str", "packet": "SERVER"}]]}}
        ]));
        assert!(p.needs_stream_wrapper());
        let (a, b) = tokio::io::duplex(1024);
        let mut client = p.wrap(a, false);
        let mut server = p.wrap(b, true);
        let c = tokio::spawn(async move {
            client.write_all(b"payload-up").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 12];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"payload-down");
        });
        let mut got = [0u8; 10];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"payload-up");
        timed(server.write_all(b"payload-down")).await.unwrap();
        server.flush().await.unwrap();
        timed(c).await.unwrap();
    }

    #[tokio::test]
    async fn plain_masks_stay_symmetric_and_types_are_case_insensitive() {
        let p = pipeline(serde_json::json!([
            {"type": "Noise", "settings": {"noise": [{"packet": "NN"}]}},
            {"type": "Header/HTTP", "settings": {}},
            {"type": "SUDOKU", "settings": {"password": "pw"}}
        ]));
        let (a, b) = tokio::io::duplex(256);
        let mut client = p.wrap(a, false);
        let mut server = p.wrap(b, true);
        client.write_all(b"regression").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 10];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"regression");
        server.write_all(b"back").await.unwrap();
        server.flush().await.unwrap();
        let mut got = [0u8; 4];
        timed(client.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"back");
        let fragment = pipeline(
            serde_json::json!([{"type": "FRAGMENT", "settings": {"packets": "tlshello", "length": "5"}}]),
        );
        assert_eq!(fragment.fragments.len(), 1);
    }

    #[test]
    fn proxy_protocol_must_be_last_and_unique() {
        let compile = |list: serde_json::Value| {
            serde_json::from_value::<FinalMask>(serde_json::json!({ "tcp": list }))
                .unwrap()
                .compile()
        };
        assert!(
            compile(serde_json::json!([
                {"type": "proxy-protocol"}, {"type": "sudoku", "settings": {"password": "pw"}}
            ]))
            .is_err()
        );
        assert!(
            compile(serde_json::json!([{"type": "proxy-protocol"}, {"type": "proxy-protocol"}]))
                .is_err()
        );
        assert!(compile(serde_json::json!([{"type": "proxy-protocol"}])).is_ok());
    }
}
