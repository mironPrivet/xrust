use crate::finalmask::Fragment;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use rustls::pki_types::ServerName;
use rustls::{
    ClientConfig, ClientSide, Connection, ServerConfig, ServerSide, SideData, Tcp, TlsInputBuffer,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const HEADER_SIZE: usize = 5;
const MAX_RECORD_SIZE: usize = HEADER_SIZE + 16_384 + 2_048;
/// Bytes of a handshake message rustls may hold back for the next record.
const MAX_HELD: usize = 0xffff;
/// Plaintext per record of a bulk write: Xray's buffer size. Its clients take
/// these markedly faster than 16 KiB records.
const WRITE_RECORD: usize = 8 * 1024;
/// A remainder this short is sealed into the record before it.
const MIN_TAIL_RECORD: usize = 1024;
/// Plaintext taken per write call: an HTTP/2 DATA frame of 64 KiB and its
/// header leave in one go, not with their last bytes as a packet of their own.
const MAX_WRITE: usize = 80 * 1024;
/// Slices of a vectored write sealed per call.
const MAX_WRITE_SLICES: usize = 16;
/// Unsent bytes beyond which reading waits for the socket to drain.
const MAX_READ_BACKLOG: usize = 256 * 1024;

/// Socket reads start this small and grow while they keep filling it.
const MIN_READ: usize = 4 * 1024;
const MAX_READ: usize = 64 * 1024;

const TLS_BUF_POOL_LIMIT: usize = 8;
const TLS_BUF_MAX_CAP: usize = 96 * 1024;

/// TLS 1.3 cipher suites for this CPU; key exchange and signatures stay on
/// aws-lc either way.
///
/// ring seals and opens AES-GCM with VAES and VPCLMULQDQ on 256-bit vectors
/// (Zen 3 and later, Alder Lake and later), where aws-lc only has AES-NI: 1.8x
/// faster record crypto. With AVX-512, aws-lc has its own wide path and stays.
/// `XRUST_AEAD=ring|aws-lc` overrides the choice, as an emergency switch only.
pub fn tls13_cipher_suites() -> &'static [&'static rustls::Tls13CipherSuite] {
    static SUITES: std::sync::OnceLock<&'static [&'static rustls::Tls13CipherSuite]> =
        std::sync::OnceLock::new();
    SUITES.get_or_init(|| {
        let ring = match std::env::var("XRUST_AEAD").as_deref() {
            Ok("ring") => true,
            Ok("aws-lc") => false,
            _ => ring_aead_is_faster(),
        };
        if ring {
            rustls_ring::DEFAULT_TLS13_CIPHER_SUITES
        } else {
            rustls_aws_lc_rs::DEFAULT_TLS13_CIPHER_SUITES
        }
    })
}

fn ring_aead_is_faster() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let wide_aes = std::arch::is_x86_feature_detected!("vaes")
            && std::arch::is_x86_feature_detected!("vpclmulqdq")
            && std::arch::is_x86_feature_detected!("avx2");
        let avx512 = std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512vl")
            && std::arch::is_x86_feature_detected!("avx512bw");
        wide_aes && !avx512
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

thread_local! {
    static TLS_BUF_POOL: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn take_tls_buf(min_cap: usize) -> Vec<u8> {
    let reused = TLS_BUF_POOL.with(|pool| pool.borrow_mut().pop());
    if let Some(mut buf) = reused {
        buf.clear();
        if buf.capacity() < min_cap {
            buf.reserve(min_cap);
        }
        return buf;
    }
    Vec::with_capacity(min_cap)
}

/// Room for what is left of a record once the caller's buffer is full: a
/// pooled buffer if one is free, else just enough. That rest waits for the
/// caller's next read, which on a new flow comes only after its target has been
/// dialled; a full-size buffer per flow then adds up across a burst of
/// handshakes, and the heap keeps that peak.
fn take_plaintext_buf(size: usize) -> Vec<u8> {
    TLS_BUF_POOL
        .with(|pool| pool.borrow_mut().pop())
        .map(|mut buf| {
            buf.clear();
            buf
        })
        .unwrap_or_else(|| Vec::with_capacity(size))
}

fn release_tls_buf(buf: &mut Vec<u8>) {
    let mut old = std::mem::take(buf);
    if old.capacity() >= 16 * 1024 && old.capacity() <= TLS_BUF_MAX_CAP {
        old.clear();
        let _ = TLS_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < TLS_BUF_POOL_LIMIT {
                pool.push(old);
            }
        });
    }
}

/// The one receive buffer: the socket is read ahead into it and records are
/// decrypted in place, one at a time. rustls' `VecInput` reallocates around
/// every record. It is released whenever nothing is buffered and the peer is
/// quiet.
///
/// `start <= record <= end <= filled`: consumed bytes, what rustls holds back,
/// the record being processed, and what was read ahead.
struct Input {
    bytes: Vec<u8>,
    start: usize,
    record: usize,
    end: usize,
    filled: usize,
    /// How much to ask the socket for.
    target: usize,
    closed: bool,
}

impl Input {
    /// `preface` was read from the socket before this stream existed.
    fn new(preface: Vec<u8>) -> Self {
        Self {
            filled: preface.len(),
            bytes: preface,
            start: 0,
            record: 0,
            end: 0,
            target: MIN_READ,
            closed: false,
        }
    }

    /// Bytes read from the socket that belong to no processed record.
    fn pending(&self) -> usize {
        self.filled - self.record
    }

    fn release(&mut self) {
        if self.filled == self.start {
            release_tls_buf(&mut self.bytes);
            (self.start, self.record, self.end, self.filled) = (0, 0, 0, 0);
        }
    }

    /// Moves what was read ahead into `dst`, bypassing TLS.
    fn take(&mut self, dst: &mut ReadBuf<'_>) {
        let size = dst.remaining().min(self.pending());
        dst.put_slice(&self.bytes[self.record..self.record + size]);
        self.record += size;
        // Nothing is held back across a switch to the raw stream.
        self.start = self.record;
        if self.pending() == 0 {
            self.release();
        }
    }

    /// Reads more, with room for at least `needed` bytes from `record` on.
    fn poll_fill(
        &mut self,
        socket: &mut (impl AsyncRead + Unpin),
        cx: &mut Context<'_>,
        needed: usize,
    ) -> Poll<io::Result<usize>> {
        if self.record + needed.max(1) > self.bytes.len() || self.filled == self.bytes.len() {
            let size = (self.record - self.start + needed).max(self.target);
            if self.start == self.filled && self.bytes.is_empty() {
                self.bytes = take_tls_buf(size);
                self.bytes.resize(size, 0);
                self.record = 0;
                self.filled = 0;
                self.start = 0;
            } else {
                self.bytes.copy_within(self.start..self.filled, 0);
                self.record -= self.start;
                self.filled -= self.start;
                self.start = 0;
                if size > self.bytes.len() {
                    self.bytes.resize(size, 0);
                }
            }
        }
        let mut free = ReadBuf::new(&mut self.bytes[self.filled..]);
        let room = free.remaining();
        match Pin::new(socket).poll_read(cx, &mut free) {
            Poll::Pending => {
                self.release();
                Poll::Pending
            }
            Poll::Ready(result) => {
                result?;
                let got = free.filled().len();
                self.filled += got;
                if got == room {
                    self.target = (self.target * 2).min(MAX_READ);
                } else if got < self.target / 4 {
                    self.target = (self.target / 2).max(MIN_READ);
                }
                Poll::Ready(Ok(got))
            }
        }
    }
}

impl TlsInputBuffer for Input {
    fn slice_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[self.start..self.end]
    }

    fn discard(&mut self, count: usize) {
        self.start += count;
    }

    fn received_close_notify(&mut self) {
        self.closed = true;
    }

    fn has_seen_eof(&self) -> bool {
        false
    }
}

pub struct TlsStream<Side: SideData = ServerSide, Io = TcpStream> {
    socket: Io,
    conn: Box<Connection<Side, Tcp>>,
    input: Input,
    plaintext: Vec<u8>,
    plaintext_offset: usize,
    outgoing: Vec<u8>,
    write_offset: usize,
    direct_read: Arc<AtomicBool>,
    direct_write: Arc<AtomicBool>,
    splice_boundary: Option<Arc<AtomicBool>>,
    closing: bool,
}

/// Lets the Vision writer leave the outer TLS layer.
pub struct DirectWrite {
    /// Set only after everything written so far has been flushed.
    pub switch: Arc<AtomicBool>,
    /// The client socket, for splice: a second descriptor, shared with the
    /// [`SpliceReader`] and registered with the reactor only once a splice
    /// starts ([`crate::splice::register_shared`]).
    pub socket: Option<Arc<std::net::TcpStream>>,
}

pub struct SpliceReader {
    /// Registered only when the uplink really turns raw.
    socket: Arc<std::net::TcpStream>,
    at_boundary: Arc<AtomicBool>,
}

impl SpliceReader {
    /// Whether the stream has handed out everything it took from the socket.
    pub fn at_boundary(&self) -> bool {
        self.at_boundary.load(Ordering::Relaxed)
    }

    pub fn into_socket(self) -> Option<TcpStream> {
        if !self.at_boundary.load(Ordering::Relaxed) {
            return None;
        }
        crate::splice::register_shared(self.socket).ok()
    }

    /// The descriptor, for the writer of the other direction to share.
    pub fn shared_socket(&self) -> Arc<std::net::TcpStream> {
        Arc::clone(&self.socket)
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> TlsStream<ServerSide, Io> {
    /// REALITY handshake that answers with its target's ServerHello and record sizes.
    pub async fn accept_mimic(
        socket: Io,
        config: Arc<ServerConfig>,
        preface: Vec<u8>,
        flight: crate::mimic::Flight,
        fragment: Option<&Fragment>,
    ) -> io::Result<Self> {
        let mut conn = Connection::<ServerSide, Tcp>::new(config).map_err(io::Error::other)?;
        conn.set_reality_server_hello_template(&flight.server_hello)
            .and_then(|()| conn.set_reality_record_shape(flight.shape))
            .map_err(io::Error::other)?;
        Self::handshake(socket, preface, conn, Vec::new(), fragment).await
    }

    /// Queues the empty records a target would send after its handshake.
    pub async fn send_padding(&mut self, record_lengths: &[usize]) -> io::Result<()> {
        for &length in record_lengths {
            self.conn
                .send_reality_padding(length, &mut self.outgoing)
                .map_err(io::Error::other)?;
        }
        self.flush().await
    }

    #[cfg(test)]
    pub async fn accept(
        socket: Io,
        config: Arc<ServerConfig>,
        preface: Vec<u8>,
    ) -> io::Result<Self> {
        Self::accept_masked(socket, config, preface, None).await
    }

    /// `accept`, with the ServerHello fragmented as a finalmask asks.
    pub async fn accept_masked(
        socket: Io,
        config: Arc<ServerConfig>,
        preface: Vec<u8>,
        fragment: Option<&Fragment>,
    ) -> io::Result<Self> {
        Self::handshake(
            socket,
            preface,
            Connection::new(config).map_err(io::Error::other)?,
            Vec::new(),
            fragment,
        )
        .await
    }

    /// The first bytes from the client, still unread afterwards.
    pub async fn peek(&mut self) -> io::Result<&[u8]> {
        while self.plaintext_offset == self.plaintext.len() {
            std::future::poll_fn(|cx| self.poll_flush_pending(cx)).await?;
            if !std::future::poll_fn(|cx| self.poll_record(cx)).await? {
                break;
            }
        }
        Ok(&self.plaintext[self.plaintext_offset..])
    }

    pub fn server_name(&self) -> &str {
        self.conn
            .side()
            .server_name()
            .map_or("", |name| name.as_ref())
    }

    pub fn alpn(&self) -> &str {
        self.conn
            .alpn_protocol()
            .and_then(|protocol| std::str::from_utf8(protocol.as_ref()).ok())
            .unwrap_or("")
    }
}

impl TlsStream<ServerSide, TcpStream> {
    pub fn prepare_splice(&mut self) -> Option<SpliceReader> {
        let socket = Arc::new(crate::splice::dup_socket(&self.socket).ok()?);
        let at_boundary = Arc::new(AtomicBool::new(self.read_boundary()));
        self.splice_boundary = Some(Arc::clone(&at_boundary));
        Some(SpliceReader {
            socket,
            at_boundary,
        })
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> TlsStream<ClientSide, Io> {
    /// The underlying connection, once nothing is left to flush, preceded by
    /// what was already read ahead from it.
    pub fn into_socket(self) -> (Vec<u8>, Io) {
        let ahead = self.input.bytes[self.input.record..self.input.filled].to_vec();
        (ahead, self.socket)
    }

    pub async fn connect(
        socket: Io,
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
    ) -> io::Result<Self> {
        Self::connect_masked(socket, config, name, None).await
    }

    /// `connect`, with the ClientHello fragmented as a finalmask asks.
    pub async fn connect_masked(
        socket: Io,
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        fragment: Option<&Fragment>,
    ) -> io::Result<Self> {
        let mut hello = Vec::new();
        let conn = config
            .connect(name)
            .build(&mut hello)
            .map_err(io::Error::other)?;
        Self::handshake(socket, Vec::new(), conn, hello, fragment).await
    }
}

impl<Side: SideData, Io> TlsStream<Side, Io> {
    /// The key exchange group negotiated during the TLS handshake, if known.
    pub fn negotiated_key_exchange_group(&self) -> Option<rustls::crypto::kx::NamedGroup> {
        self.conn
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    }

    pub fn protocol_version(&self) -> Option<rustls::enums::ProtocolVersion> {
        self.conn.protocol_version()
    }

    pub fn negotiated_cipher_suite(&self) -> Option<rustls::SupportedCipherSuite> {
        self.conn.negotiated_cipher_suite()
    }

    pub fn alpn_protocol(&self) -> Option<&str> {
        self.conn
            .alpn_protocol()
            .and_then(|protocol| std::str::from_utf8(protocol.as_ref()).ok())
    }

    pub fn peer_certificates(&self) -> Vec<Vec<u8>> {
        let Some(identity) = self.conn.peer_identity() else {
            return Vec::new();
        };
        match &**identity {
            rustls::crypto::Identity::X509(cert) => {
                let mut out = Vec::with_capacity(1 + cert.intermediates.len());
                out.push(cert.end_entity.as_ref().to_vec());
                for inter in &cert.intermediates {
                    out.push(inter.as_ref().to_vec());
                }
                out
            }
            _ => Vec::new(),
        }
    }

    /// `None` unless the outer connection is TLS 1.3, as Vision requires.
    pub fn direct_write_switch(&self) -> Option<DirectWrite> {
        (self.conn.protocol_version() == Some(rustls::enums::ProtocolVersion::TLSv1_3)).then(|| {
            DirectWrite {
                switch: Arc::clone(&self.direct_write),
                socket: None,
            }
        })
    }
}

impl<Side: SideData> TlsStream<Side, TcpStream> {
    /// `None` unless the outer connection is TLS 1.3, as Vision requires.
    /// `shared` is the descriptor a [`SpliceReader`] already has, if any.
    pub fn direct_write(&self, shared: Option<Arc<std::net::TcpStream>>) -> Option<DirectWrite> {
        (self.conn.protocol_version() == Some(rustls::enums::ProtocolVersion::TLSv1_3)).then(|| {
            DirectWrite {
                switch: Arc::clone(&self.direct_write),
                // Only splice needs its own handle on the socket.
                socket: crate::splice::enabled()
                    .then(|| {
                        shared
                            .or_else(|| crate::splice::dup_socket(&self.socket).ok().map(Arc::new))
                    })
                    .flatten(),
            }
        })
    }
}

impl<Side: SideData + Unpin, Io: AsyncRead + AsyncWrite + Unpin> TlsStream<Side, Io> {
    async fn handshake(
        socket: Io,
        preface: Vec<u8>,
        conn: Connection<Side, Tcp>,
        outgoing: Vec<u8>,
        mut fragment: Option<&Fragment>,
    ) -> io::Result<Self> {
        let mut stream = Self {
            socket,
            conn: Box::new(conn),
            input: Input::new(preface),
            plaintext: Vec::new(),
            plaintext_offset: 0,
            outgoing,
            write_offset: 0,
            direct_read: Arc::new(AtomicBool::new(false)),
            direct_write: Arc::new(AtomicBool::new(false)),
            splice_boundary: None,
            closing: false,
        };
        stream.flush_hello(&mut fragment).await?;
        while stream.conn.is_handshaking() {
            if !std::future::poll_fn(|cx| stream.poll_record(cx)).await? {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            stream.flush_hello(&mut fragment).await?;
        }
        Ok(stream)
    }

    /// Flushes, sending the first bytes of the connection through `fragment`.
    async fn flush_hello(&mut self, fragment: &mut Option<&Fragment>) -> io::Result<()> {
        if !self.outgoing.is_empty() {
            if let Some(fragment) = fragment.take() {
                let first = std::mem::take(&mut self.outgoing);
                fragment.write(&mut self.socket, &first).await?;
            }
        }
        self.flush().await
    }

    pub fn direct_read_control(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.direct_read)
    }

    fn note_boundary(&self) {
        if let Some(at_boundary) = &self.splice_boundary {
            at_boundary.store(self.read_boundary(), Ordering::Relaxed);
        }
    }

    fn take_plaintext(&mut self, dst: &mut ReadBuf<'_>) {
        let avail = self.plaintext.len() - self.plaintext_offset;
        let size = dst.remaining().min(avail);
        dst.put_slice(&self.plaintext[self.plaintext_offset..self.plaintext_offset + size]);
        self.plaintext_offset += size;
        if self.plaintext_offset == self.plaintext.len() {
            self.plaintext.clear();
            self.plaintext_offset = 0;
        }
    }

    fn read_boundary(&self) -> bool {
        self.plaintext_offset == self.plaintext.len() && self.input.pending() == 0
    }

    fn release_idle_buffers(&mut self) {
        if self.plaintext_offset == self.plaintext.len() {
            release_tls_buf(&mut self.plaintext);
            self.plaintext_offset = 0;
        }
        if self.write_offset == self.outgoing.len() {
            release_tls_buf(&mut self.outgoing);
            self.write_offset = 0;
        }
    }

    // Process at most one outer TLS record. What follows it in the buffer may
    // already be raw Vision data.
    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.poll_record_into(cx, None)
    }

    /// Whether the next record is already read ahead in full.
    fn record_buffered(&self) -> bool {
        let have = self.input.pending();
        if have < HEADER_SIZE {
            return false;
        }
        let header = &self.input.bytes[self.input.record..];
        have >= HEADER_SIZE + usize::from(u16::from_be_bytes([header[3], header[4]]))
    }

    /// [`Self::poll_record`], decrypting straight into `dst` what fits there;
    /// only the rest of the record waits in `plaintext`.
    fn poll_record_into(
        &mut self,
        cx: &mut Context<'_>,
        mut dst: Option<&mut ReadBuf<'_>>,
    ) -> Poll<io::Result<bool>> {
        if self.input.closed {
            return Poll::Ready(Ok(false));
        }
        let input = &mut self.input;
        let size = loop {
            let have = input.pending();
            let needed = if have < HEADER_SIZE {
                HEADER_SIZE
            } else {
                let header = &input.bytes[input.record..];
                let size = HEADER_SIZE + usize::from(u16::from_be_bytes([header[3], header[4]]));
                if size > MAX_RECORD_SIZE {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "oversized TLS record",
                    )));
                }
                if have >= size {
                    break size;
                }
                size
            };
            if ready!(input.poll_fill(&mut self.socket, cx, needed))? == 0 {
                if input.pending() != 0 {
                    return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
                }
                return Poll::Ready(Ok(false));
            }
        };
        self.plaintext.clear();
        self.plaintext_offset = 0;
        input.end = input.record + size;
        let end = input.end;
        let mut handler = self.conn.read_tls(input, &mut self.outgoing);
        while let Some(payload) = handler.next_payload() {
            let payload = payload.map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
            let mut bytes = payload.bytes();
            if let Some(dst) = dst.as_deref_mut() {
                let size = dst.remaining().min(bytes.len());
                dst.put_slice(&bytes[..size]);
                bytes = &bytes[size..];
            }
            if !bytes.is_empty() {
                if self.plaintext.capacity() == 0 {
                    self.plaintext = take_plaintext_buf(bytes.len());
                }
                self.plaintext.extend_from_slice(bytes);
            }
        }
        drop(handler);
        let input = &mut self.input;
        input.record = end;
        if input.record - input.start > MAX_HELD {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::InvalidData,
                "oversized TLS handshake",
            )));
        }
        Poll::Ready(Ok(true))
    }

    /// Encrypts the first `size` bytes of `chunks` into records of
    /// `WRITE_RECORD`, straight from the caller's slices. A short tail, such as
    /// what an HTTP/2 frame header pushes past a record, joins the last record
    /// instead of costing a record of its own.
    fn seal(&mut self, chunks: &[&[u8]], size: usize) -> io::Result<()> {
        if size == 0 {
            return Ok(());
        }
        if self.outgoing.capacity() == 0 {
            self.outgoing = take_tls_buf(size + size / WRITE_RECORD * 32 + 256);
        }
        let mut start = 0;
        while start < size {
            let mut end = (start + WRITE_RECORD).min(size);
            if size - end < MIN_TAIL_RECORD {
                end = size;
            }
            let plaintext = match chunks {
                [single] => rustls::crypto::cipher::OutboundPlain::Single(&single[start..end]),
                _ => rustls::crypto::cipher::OutboundPlain::Multiple { chunks, start, end },
            };
            self.conn
                .write(plaintext, &mut self.outgoing)
                .map_err(io::Error::other)?;
            start = end;
        }
        Ok(())
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.direct_write.load(Ordering::Relaxed) {
            // The wire now carries the inner stream; an outer record would corrupt it.
            // Release now-dead TLS write buffers so Vision direct connections stay slim.
            if self.outgoing.capacity() > 0 {
                self.outgoing = Vec::new();
            }
            self.write_offset = 0;
        }
        while self.write_offset < self.outgoing.len() {
            let size = ready!(
                Pin::new(&mut self.socket).poll_write(cx, &self.outgoing[self.write_offset..])
            )?;
            if size == 0 {
                return Poll::Ready(Err(ErrorKind::WriteZero.into()));
            }
            self.write_offset += size;
        }
        // A quiet flow then holds no write buffer, as it holds no receive one.
        release_tls_buf(&mut self.outgoing);
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<Side: SideData + Unpin, Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<Side, Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        let start = dst.filled().len();
        if this.plaintext_offset != this.plaintext.len() {
            this.take_plaintext(dst);
        }
        while this.plaintext_offset == this.plaintext.len() && dst.filled().len() == start {
            if this.direct_read.load(Ordering::Relaxed) {
                if this.input.pending() == 0 {
                    if this.input.bytes.capacity() > 0 {
                        this.input.start = this.input.filled;
                        this.input.release();
                    }
                    if this.plaintext.capacity() > 0 {
                        this.plaintext = Vec::new();
                        this.plaintext_offset = 0;
                    }
                    return Pin::new(&mut this.socket).poll_read(cx, dst);
                }
                this.input.take(dst);
                this.note_boundary();
                return Poll::Ready(Ok(()));
            }
            // Reading must not wait for a full write queue (both ends would stall
            // each other); only a large backlog of protocol replies holds it back.
            if this.poll_flush_pending(cx)?.is_pending()
                && this.outgoing.len() - this.write_offset > MAX_READ_BACKLOG
            {
                return Poll::Pending;
            }
            match this.poll_record_into(cx, Some(dst))? {
                Poll::Pending => {
                    this.release_idle_buffers();
                    return Poll::Pending;
                }
                Poll::Ready(false) => {
                    this.release_idle_buffers();
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(true) => {}
            }
        }
        // Hand over every record already read ahead, as far as `dst` has room, so
        // that one socket read leaves as one write. Safe across a Vision switch to
        // direct: while Vision frames are parsed, every read is bounded by what is
        // left of the current frame, so room in `dst` means the next bytes still
        // belong to that frame and so to a TLS record; the frame that switches
        // fills `dst` exactly, and `direct_read` is set before the next read.
        while dst.remaining() != 0
            && this.plaintext_offset == this.plaintext.len()
            && !this.direct_read.load(Ordering::Relaxed)
            && this.record_buffered()
        {
            match this.poll_record_into(cx, Some(dst)) {
                Poll::Ready(Ok(true)) => {}
                // Reported by the next call, after what was decrypted is taken.
                Poll::Ready(Err(_) | Ok(false)) | Poll::Pending => break,
            }
        }
        this.note_boundary();
        Poll::Ready(Ok(()))
    }
}

impl<Side: SideData + Unpin, Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite
    for TlsStream<Side, Io>
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = &mut *self;
        ready!(stream.poll_flush_pending(cx))?;
        if stream.direct_write.load(Ordering::Relaxed) {
            return Pin::new(&mut stream.socket).poll_write(cx, src);
        }
        let size = src.len().min(MAX_WRITE);
        stream.seal(&[&src[..size]], size)?;
        if let Poll::Ready(Err(error)) = stream.poll_flush_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(size))
    }

    // HTTP/2 hands over a frame header and its payload separately. Seal them all
    // before the first socket write, so a header never leaves as its own packet.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let stream = &mut *self;
        ready!(stream.poll_flush_pending(cx))?;
        if stream.direct_write.load(Ordering::Relaxed) {
            return Pin::new(&mut stream.socket).poll_write_vectored(cx, slices);
        }
        let mut chunks: [&[u8]; MAX_WRITE_SLICES] = [&[]; MAX_WRITE_SLICES];
        let (mut count, mut size) = (0, 0);
        for slice in slices.iter().filter(|slice| !slice.is_empty()) {
            if count == MAX_WRITE_SLICES || size == MAX_WRITE {
                break;
            }
            let take = slice.len().min(MAX_WRITE - size);
            chunks[count] = &slice[..take];
            count += 1;
            size += take;
        }
        stream.seal(&chunks[..count], size)?;
        if let Poll::Ready(Err(error)) = stream.poll_flush_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(size))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_pending(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = &mut *self;
        if !stream.closing && !stream.direct_write.load(Ordering::Relaxed) {
            stream
                .conn
                .send_close_notify(&mut stream.outgoing)
                .map_err(io::Error::other)?;
            stream.closing = true;
        }
        ready!(stream.poll_flush_pending(cx))?;
        Pin::new(&mut stream.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod receive_tests {
    use super::*;
    use rustls::crypto::Identity;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// Counts the socket reads that returned data.
    struct Counted(TcpStream, Arc<AtomicUsize>);

    impl AsyncRead for Counted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            dst: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = dst.filled().len();
            ready!(Pin::new(&mut self.0).poll_read(cx, dst))?;
            if dst.filled().len() > before {
                self.1.fetch_add(1, Ordering::Relaxed);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Counted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            src: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, src)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    async fn pair() -> (
        TlsStream<ServerSide, Counted>,
        TlsStream<ClientSide>,
        Arc<AtomicUsize>,
    ) {
        let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
        let certified =
            rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let certificate = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let mut server = ServerConfig::builder(provider.clone())
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![certificate.clone()]).unwrap()),
                key,
            )
            .unwrap();
        // As on REALITY inbounds.
        server.send_tls13_tickets = rustls::server::Tls13Tickets { default: 0, max: 0 };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client = ClientConfig::builder(provider)
            .with_root_certificates(roots)
            .with_no_client_auth()
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = reads.clone();
        let (server, client) = tokio::join!(
            async {
                let socket = Counted(listener.accept().await.unwrap().0, counter);
                let conn = Connection::new(Arc::new(server)).unwrap();
                TlsStream::<ServerSide, Counted>::handshake(
                    socket,
                    Vec::new(),
                    conn,
                    Vec::new(),
                    None,
                )
                .await
                .unwrap()
            },
            async {
                let socket = TcpStream::connect(address).await.unwrap();
                let name = ServerName::try_from("example.test").unwrap();
                TlsStream::connect(socket, Arc::new(client), name)
                    .await
                    .unwrap()
            }
        );
        (server, client, reads)
    }

    /// Long enough for loopback to deliver everything already written.
    async fn delivered() {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    #[tokio::test]
    async fn queued_records_are_taken_in_one_socket_read() {
        let (mut server, mut client, reads) = pair().await;
        for index in 0..8u8 {
            client.write_all(&[index; 200]).await.unwrap();
            client.flush().await.unwrap();
        }
        delivered().await;
        let before = reads.load(Ordering::Relaxed);
        let mut got = [0; 1600];
        server.read_exact(&mut got).await.unwrap();
        assert!(
            got.chunks(200)
                .enumerate()
                .all(|(i, c)| c == [i as u8; 200])
        );
        assert!(reads.load(Ordering::Relaxed) - before <= 2);
    }

    #[tokio::test]
    async fn raw_bytes_behind_a_record_survive_the_direct_switch() {
        // Both travel before the server reads, so the raw bytes are read ahead.
        let (mut server, mut client, _) = pair().await;
        client.write_all(b"last record").await.unwrap();
        client.flush().await.unwrap();
        client.socket.write_all(b"raw inner stream").await.unwrap();
        delivered().await;
        let mut framed = [0; 11];
        server.read_exact(&mut framed).await.unwrap();
        assert_eq!(&framed, b"last record");
        server.direct_read_control().store(true, Ordering::Relaxed);
        client.socket.write_all(b", and more").await.unwrap();
        let mut raw = [0; 26];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw inner stream, and more");
        assert!(server.read_boundary());
    }

    #[tokio::test]
    async fn one_read_takes_every_record_read_ahead() {
        let (mut server, mut client, _) = pair().await;
        // Within the first socket read, which starts at MIN_READ.
        for index in 0..8u8 {
            client.write_all(&[index; 400]).await.unwrap();
            client.flush().await.unwrap();
        }
        delivered().await;
        let mut got = vec![0; 64 * 1024];
        let size = server.read(&mut got).await.unwrap();
        assert_eq!(size, 3200);
        assert!(
            got[..size]
                .chunks(400)
                .enumerate()
                .all(|(i, c)| c == [i as u8; 400])
        );
    }

    #[tokio::test]
    async fn a_read_stops_where_the_callers_buffer_ends() {
        let (mut server, mut client, _) = pair().await;
        for index in 0..3u8 {
            client.write_all(&[index; 1000]).await.unwrap();
            client.flush().await.unwrap();
        }
        delivered().await;
        let mut got = [0; 1500];
        assert_eq!(server.read(&mut got).await.unwrap(), 1500);
        assert_eq!(&got[..1000], [0; 1000]);
        assert_eq!(&got[1000..], [1; 500]);
        let mut rest = [0; 4000];
        assert_eq!(server.read(&mut rest).await.unwrap(), 1500);
        assert_eq!(&rest[..500], [1; 500]);
        assert_eq!(&rest[500..1500], [2; 1000]);
    }

    fn vision_frame(command: u8, content: &[u8], padding: usize) -> Vec<u8> {
        let mut bytes = vec![command];
        bytes.extend((content.len() as u16).to_be_bytes());
        bytes.extend((padding as u16).to_be_bytes());
        bytes.extend(content);
        bytes.resize(bytes.len() + padding, 0);
        bytes
    }

    /// Records are gathered per read, yet nothing behind the frame that
    /// switches to direct is taken for TLS, even raw bytes that look like a
    /// record and arrive with it in one socket read.
    #[tokio::test]
    async fn gathered_reads_stop_exactly_at_the_switch_to_direct() {
        let (mut server, mut client, _) = pair().await;
        let user = uuid::Uuid::from_u128(77);
        let mut first = user.as_bytes().to_vec();
        let content: Vec<u8> = (0..30_000u32).map(|i| i as u8).collect();
        let mut expected: Vec<u8> = Vec::new();
        for (index, piece) in content.chunks(7_000).enumerate() {
            first.extend(vision_frame(0, piece, 13 * index));
            expected.extend(piece);
        }
        client.write_all(&first).await.unwrap();
        client.flush().await.unwrap();
        // The switching frame fills its own record.
        client
            .write_all(&vision_frame(2, b"last framed", 40))
            .await
            .unwrap();
        client.flush().await.unwrap();
        expected.extend(b"last framed");
        let mut raw = vec![23, 3, 3, 0, 40];
        raw.extend([0xAB; 40]);
        raw.extend(b"inner stream");
        client.socket.write_all(&raw).await.unwrap();
        delivered().await;

        let direct = server.direct_read_control();
        let mut origin = Vec::new();
        let switched = crate::read_vision_prefix(&mut server, &mut origin, user, Some(&direct))
            .await
            .unwrap();
        assert!(switched);
        assert_eq!(origin, expected);
        let mut got = vec![0; raw.len()];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, raw);
    }

    /// Vision content leaves in one write per burst, not one per record.
    #[tokio::test]
    async fn framed_content_is_written_in_bursts() {
        struct Writes(Vec<usize>);
        impl AsyncWrite for Writes {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.push(data.len());
                Poll::Ready(Ok(data.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let (mut server, mut client, _) = pair().await;
        let user = uuid::Uuid::from_u128(78);
        let mut wire = user.as_bytes().to_vec();
        for _ in 0..6 {
            wire.extend(vision_frame(0, &[9; 8000], 0));
        }
        wire.extend(vision_frame(1, &[], 0));
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();
        delivered().await;
        let mut origin = Writes(Vec::new());
        assert!(
            !crate::read_vision_prefix(&mut server, &mut origin, user, None)
                .await
                .unwrap()
        );
        assert_eq!(origin.0.iter().sum::<usize>(), 48_000);
        assert_eq!(origin.0.len(), 1, "{:?}", origin.0);
    }

    #[tokio::test]
    async fn bulk_writes_leave_as_records_of_xrays_size() {
        let (mut server, mut client, _) = pair().await;
        assert_eq!(server.write(&[3; 16_384]).await.unwrap(), 16_384);
        server.flush().await.unwrap();
        // Header, 8 KiB, inner content type and tag, twice.
        let mut wire = vec![0; 2 * (5 + 8_192 + 1 + 16)];
        client.socket.read_exact(&mut wire).await.unwrap();
        for record in wire.chunks(wire.len() / 2) {
            assert_eq!(record[0], 23);
            assert_eq!(u16::from_be_bytes([record[3], record[4]]), 8_192 + 17);
        }
    }

    #[tokio::test]
    async fn vectored_writes_leave_as_records_of_xrays_size() {
        let (mut server, mut client, _) = pair().await;
        let (head, body) = ([1u8; 9], [2u8; 16_375]);
        let slices = [io::IoSlice::new(&head), io::IoSlice::new(&body)];
        assert_eq!(server.write_vectored(&slices).await.unwrap(), 16_384);
        server.flush().await.unwrap();
        let mut wire = vec![0; 2 * (5 + 8_192 + 1 + 16)];
        client.socket.read_exact(&mut wire).await.unwrap();
        for record in wire.chunks(wire.len() / 2) {
            assert_eq!(u16::from_be_bytes([record[3], record[4]]), 8_192 + 17);
        }
    }

    #[tokio::test]
    async fn an_http2_frame_of_64k_leaves_whole_without_a_tiny_record() {
        let head = [1u8; 9];
        let body: Vec<u8> = (0..65_536u32).map(|i| (i % 251) as u8).collect();
        let slices = [io::IoSlice::new(&head), io::IoSlice::new(&body)];
        // Sealed straight from both slices: the peer reads them back intact.
        let (mut server, mut client, _) = pair().await;
        assert_eq!(server.write_vectored(&slices).await.unwrap(), 65_545);
        server.flush().await.unwrap();
        let mut plain = vec![0; 65_545];
        client.read_exact(&mut plain).await.unwrap();
        assert_eq!(&plain[..9], head);
        assert_eq!(&plain[9..], body);
        // And as these records.
        let (mut server, mut client, _) = pair().await;
        assert_eq!(server.write_vectored(&slices).await.unwrap(), 65_545);
        server.flush().await.unwrap();
        server.shutdown().await.unwrap();
        let mut wire = Vec::new();
        client.socket.read_to_end(&mut wire).await.unwrap();
        let mut lengths = Vec::new();
        let mut rest = wire.as_slice();
        while rest.len() >= 5 {
            let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            lengths.push(length - 17);
            rest = &rest[5 + length..];
        }
        // Seven records of 8 KiB, the last one with the 9 spare bytes, and close_notify.
        assert_eq!(
            lengths[..8],
            [8192, 8192, 8192, 8192, 8192, 8192, 8192, 8201]
        );
        assert_eq!(lengths.len(), 9);
    }

    #[tokio::test]
    async fn reading_continues_while_the_write_queue_is_full() {
        let (mut server, mut client, _) = pair().await;
        let chunk = vec![5u8; 64 * 1024];
        // The peer never reads, so the socket fills and a write stays queued.
        while tokio::time::timeout(
            std::time::Duration::from_millis(50),
            server.write_all(&chunk),
        )
        .await
        .is_ok()
        {}
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            server.read_exact(&mut got),
        )
        .await
        .expect("read must not wait for the write queue")
        .unwrap();
        assert_eq!(&got, b"ping");
    }

    #[tokio::test]
    async fn an_idle_stream_holds_no_receive_buffer() {
        let (mut server, mut client, _) = pair().await;
        client.write_all(&[7; 4000]).await.unwrap();
        client.flush().await.unwrap();
        server.read_exact(&mut [0; 4000]).await.unwrap();
        let mut byte = [0];
        std::future::poll_fn(|cx| {
            let mut buffer = ReadBuf::new(&mut byte);
            assert!(
                Pin::new(&mut server)
                    .poll_read(cx, &mut buffer)
                    .is_pending()
            );
            Poll::Ready(())
        })
        .await;
        assert_eq!(server.input.bytes.capacity(), 0);
        server.write_all(&[8; 20_000]).await.unwrap();
        server.flush().await.unwrap();
        assert_eq!(
            server.outgoing.capacity(),
            0,
            "flushed: no write buffer either"
        );
        client.read_exact(&mut [0; 20_000]).await.unwrap();
    }

    #[test]
    fn the_cipher_suites_are_the_same_whichever_library_seals_them() {
        let names = |suites: &[&rustls::Tls13CipherSuite]| {
            suites
                .iter()
                .map(|suite| suite.common.suite)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(tls13_cipher_suites()),
            names(rustls_aws_lc_rs::DEFAULT_TLS13_CIPHER_SUITES)
        );
    }

    /// ring seals and opens what aws-lc opens and seals, both ways.
    #[tokio::test]
    async fn ring_records_interoperate_with_aws_lc() {
        let mut ring = rustls_aws_lc_rs::DEFAULT_TLS13_PROVIDER;
        ring.tls13_cipher_suites =
            std::borrow::Cow::Borrowed(rustls_ring::DEFAULT_TLS13_CIPHER_SUITES);
        let certified =
            rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let certificate = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let server = ServerConfig::builder(Arc::new(ring))
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![certificate.clone()]).unwrap()),
                key,
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client = ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
            .with_root_certificates(roots)
            .with_no_client_auth()
            .unwrap();
        let (s_io, c_io) = tokio::io::duplex(256 * 1024);
        let (server, client) = tokio::join!(
            TlsStream::accept(s_io, Arc::new(server), Vec::new()),
            TlsStream::connect(
                c_io,
                Arc::new(client),
                ServerName::try_from("example.test").unwrap()
            ),
        );
        let (mut server, mut client) = (server.unwrap(), client.unwrap());
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i * 7) as u8).collect();
        let (sent, got) = tokio::join!(
            async {
                client.write_all(&payload).await.unwrap();
                client.flush().await.unwrap();
                let mut back = vec![0; payload.len()];
                client.read_exact(&mut back).await.unwrap();
                back
            },
            async {
                let mut got = vec![0; payload.len()];
                server.read_exact(&mut got).await.unwrap();
                server.write_all(&got).await.unwrap();
                server.flush().await.unwrap();
                got
            },
        );
        assert_eq!(got, payload);
        assert_eq!(sent, payload);
    }

    #[tokio::test]
    async fn accept_masked_works_over_non_fragment_tcp_finalmask() {
        let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
        let certified =
            rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let certificate = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let server_cfg = Arc::new(
            ServerConfig::builder(provider.clone())
                .with_no_client_auth()
                .with_single_cert(
                    Arc::new(Identity::from_cert_chain(vec![certificate.clone()]).unwrap()),
                    key,
                )
                .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client_cfg = Arc::new(
            ClientConfig::builder(provider)
                .with_root_certificates(roots)
                .with_no_client_auth()
                .unwrap(),
        );

        let cfg: crate::finalmask::FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [{
                "type": "header-custom",
                "settings": {
                    "clients": [[{"type": "str", "packet": "MASK-C->S"}]],
                    "servers": [[{"type": "str", "packet": "MASK-S->C"}]]
                }
            }]
        }))
        .unwrap();
        let mask = Arc::new(cfg.compile().unwrap().unwrap());
        assert!(mask.needs_stream_wrapper());

        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let c_masked = mask.clone().wrap(c_io, false);
        let s_masked = mask.clone().wrap(s_io, true);

        let (server_res, client_res) = tokio::join!(
            TlsStream::accept_masked(s_masked, server_cfg, Vec::new(), Some(mask.as_ref())),
            TlsStream::connect(
                c_masked,
                client_cfg,
                ServerName::try_from("example.test").unwrap(),
            ),
        );
        let mut server = server_res.unwrap();
        let mut client = client_res.unwrap();

        client.write_all(b"tls-over-finalmask").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 18];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"tls-over-finalmask");
    }
}
