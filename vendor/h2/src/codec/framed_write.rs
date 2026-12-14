use crate::codec::UserError;
use crate::codec::UserError::*;
use crate::frame::{self, Frame, FrameSize};
use crate::hpack;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_write_buf;

use std::io::{self, Cursor};

// A macro to get around a method needing to borrow &mut self
macro_rules! limited_write_buf {
    ($self:expr) => {{
        let limit = $self.max_frame_size() + frame::HEADER_LEN;
        $self.buf.get_mut().limit(limit)
    }};
}

#[derive(Debug)]
pub struct FramedWrite<T, B> {
    /// Upstream `AsyncWrite`
    inner: T,
    final_flush_done: bool,

    encoder: Encoder<B>,
}

#[derive(Debug)]
struct Encoder<B> {
    /// HPACK encoder
    hpack: hpack::Encoder,

    /// Write buffer
    ///
    /// TODO: Should this be a ring buffer?
    buf: Cursor<BytesMut>,

    /// Next frame to encode
    next: Option<Next<B>>,

    /// Last data frame
    last_data_frame: Option<frame::Data<B>>,

    /// Max frame size, this is specified by the peer
    max_frame_size: FrameSize,

    /// Chain payloads bigger than this.
    chain_threshold: usize,

    /// Min buffer required to attempt to write a frame
    min_buffer_capacity: usize,

    // PATCHED: DATA payloads taken out of their frames, each with the offset in
    // `buf` it follows. `buf[..off0]`, payload 0, `buf[off0..off1]`, payload 1, …,
    // the rest of `buf` leave in this order, in one vectored write when possible.
    queue: VecDeque<(usize, Bytes)>,

    // PATCHED: bytes left in `queue`.
    queued: usize,

    // PATCHED: whether the I/O takes vectored writes. Without them payloads are
    // copied into `buf` instead of queued, or each frame head would be a write.
    vectored: bool,
}

#[derive(Debug)]
enum Next<B> {
    Data(frame::Data<B>),
    Continuation(frame::Continuation),
}

/// Initialize the connection with this amount of write buffer.
///
/// The minimum MAX_FRAME_SIZE is 16kb, so always be able to send a HEADERS
/// frame that big.
const DEFAULT_BUFFER_CAPACITY: usize = 16 * 1_024;

/// Chain payloads bigger than this when vectored I/O is enabled. The remote
/// will never advertise a max frame size less than this (well, the spec says
/// the max frame size can't be less than 16kb, so not even close).
const CHAIN_THRESHOLD: usize = 256;

/// Chain payloads bigger than this when vectored I/O is **not** enabled.
/// A larger value in this scenario will reduce the number of small and
/// fragmented data being sent, and hereby improve the throughput.
const CHAIN_THRESHOLD_WITHOUT_VECTORED_IO: usize = 1024;

/// PATCHED: frames are buffered until this many bytes wait for the socket, so
/// several DATA frames (and the PING, PONG and WINDOW_UPDATE frames between
/// them) leave in one write instead of one write per DATA frame. Stock h2
/// holds at most one DATA frame larger than `CHAIN_THRESHOLD`.
const COALESCE_LIMIT: usize = 64 * 1_024;

/// PATCHED: DATA payloads at most this long are copied into `buf`; with
/// vectored I/O longer ones are queued as `Bytes` (no copy when the payload is
/// `Bytes`).
const COPY_MAX: usize = 2 * 1_024;

/// PATCHED: iovecs handed to one vectored write.
const MAX_IOVECS: usize = 64;

// TODO: Make generic
impl<T, B> FramedWrite<T, B>
where
    T: AsyncWrite + Unpin,
    B: Buf,
{
    pub fn new(inner: T) -> FramedWrite<T, B> {
        let vectored = inner.is_write_vectored();
        let chain_threshold = if vectored {
            CHAIN_THRESHOLD
        } else {
            CHAIN_THRESHOLD_WITHOUT_VECTORED_IO
        };
        FramedWrite {
            inner,
            final_flush_done: false,
            encoder: Encoder {
                hpack: hpack::Encoder::default(),
                buf: Cursor::new(BytesMut::with_capacity(DEFAULT_BUFFER_CAPACITY)),
                next: None,
                last_data_frame: None,
                max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
                chain_threshold,
                min_buffer_capacity: chain_threshold + frame::HEADER_LEN,
                queue: VecDeque::new(),
                queued: 0,
                vectored,
            },
        }
    }

    /// Returns `Ready` when `send` is able to accept a frame
    ///
    /// Calling this function may result in the current contents of the buffer
    /// to be flushed to `T`.
    pub fn poll_ready(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.encoder.has_capacity() {
            // Try flushing
            ready!(self.flush(cx))?;

            if !self.encoder.has_capacity() {
                return Poll::Pending;
            }
        }

        Poll::Ready(Ok(()))
    }

    /// Returns whether a frame can be buffered without first flushing the
    /// underlying I/O object.
    pub(crate) fn has_capacity(&self) -> bool {
        self.encoder.has_capacity()
    }

    /// Buffer a frame.
    ///
    /// `poll_ready` must be called first to ensure that a frame may be
    /// accepted.
    pub fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        self.encoder.buffer(item)
    }

    /// Flush buffered data to the wire
    pub fn flush(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        let span = tracing::trace_span!("FramedWrite::flush");
        let _e = span.enter();

        loop {
            while !self.encoder.is_empty() {
                // PATCHED: queued payloads go first, with the buffer around them.
                if !self.encoder.queue.is_empty() {
                    let n = ready!(self.encoder.poll_write_queued(&mut self.inner, cx))?;
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    continue;
                }
                let n = match self.encoder.next {
                    Some(Next::Data(ref mut frame)) => {
                        tracing::trace!(queued_data_frame = true);
                        let mut buf = (&mut self.encoder.buf).chain(frame.payload_mut());
                        ready!(poll_write_buf(Pin::new(&mut self.inner), cx, &mut buf))?
                    }
                    _ => {
                        tracing::trace!(queued_data_frame = false);
                        ready!(poll_write_buf(
                            Pin::new(&mut self.inner),
                            cx,
                            &mut self.encoder.buf
                        ))?
                    }
                };
                if n == 0 {
                    // No progress is possible; retrying would busy-loop.
                    tracing::trace!("write returned zero, but non-zero bytes remaining");
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
            }

            match self.encoder.unset_frame() {
                ControlFlow::Continue => (),
                ControlFlow::Break => break,
            }
        }

        tracing::trace!("flushing buffer");
        // Flush the upstream
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;

        Poll::Ready(Ok(()))
    }

    /// Close the codec
    pub fn shutdown(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.final_flush_done {
            ready!(self.flush(cx))?;
            self.final_flush_done = true;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[must_use]
enum ControlFlow {
    Continue,
    Break,
}

impl<B> Encoder<B>
where
    B: Buf,
{
    fn unset_frame(&mut self) -> ControlFlow {
        // Clear internal buffer
        self.buf.set_position(0);
        self.buf.get_mut().clear();

        // The data frame has been written, so unset it
        match self.next.take() {
            Some(Next::Data(frame)) => {
                self.last_data_frame = Some(frame);
                debug_assert!(self.is_empty());
                ControlFlow::Break
            }
            Some(Next::Continuation(frame)) => {
                // Buffer the continuation frame, then try to write again
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = frame.encode(&mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
                ControlFlow::Continue
            }
            None => ControlFlow::Break,
        }
    }

    fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        // Ensure that we have enough capacity to accept the write.
        assert!(self.has_capacity());
        let span = tracing::trace_span!("FramedWrite::buffer", frame = ?item);
        let _e = span.enter();

        tracing::debug!(frame = ?item, "send");

        match item {
            Frame::Data(mut v) => {
                // Ensure that the payload is not greater than the max frame.
                let len = v.payload().remaining();

                if len > self.max_frame_size() {
                    return Err(PayloadTooBig);
                }

                // PATCHED: queue the payload behind the frame head instead of
                // holding the frame in the single `next` slot, so more frames can
                // follow it into the same write.
                if len >= self.chain_threshold && len <= COALESCE_LIMIT && self.next.is_none() {
                    let head = v.head();
                    head.encode(len, self.buf.get_mut());
                    if len <= COPY_MAX || !self.vectored {
                        self.buf.get_mut().put(v.payload_mut().take(len));
                    } else {
                        let payload = v.payload_mut().copy_to_bytes(len);
                        self.queued += payload.len();
                        self.queue.push_back((self.buf.get_ref().len(), payload));
                    }
                    assert_eq!(v.payload().remaining(), 0, "chunk not fully encoded");
                    self.last_data_frame = Some(v);
                } else if len >= self.chain_threshold {
                    let head = v.head();

                    // Encode the frame head to the buffer
                    head.encode(len, self.buf.get_mut());

                    if self.buf.get_ref().remaining() < self.chain_threshold {
                        let extra_bytes = self.chain_threshold - self.buf.remaining();
                        self.buf.get_mut().put(v.payload_mut().take(extra_bytes));
                    }

                    // Save the data frame
                    self.next = Some(Next::Data(v));
                } else {
                    v.encode_chunk(self.buf.get_mut());

                    // The chunk has been fully encoded, so there is no need to
                    // keep it around
                    assert_eq!(v.payload().remaining(), 0, "chunk not fully encoded");

                    // Save off the last frame...
                    self.last_data_frame = Some(v);
                }
            }
            Frame::Headers(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::PushPromise(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::Settings(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded settings");
            }
            Frame::GoAway(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded go_away");
            }
            Frame::Ping(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded ping");
            }
            Frame::WindowUpdate(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded window_update");
            }

            Frame::Priority(_) => {
                /*
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded priority; rem={:?}", self.buf.remaining());
                */
                unimplemented!();
            }
            Frame::Reset(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded reset");
            }
        }

        Ok(())
    }

    fn has_capacity(&self) -> bool {
        self.next.is_none()
            && (self.buf.get_ref().capacity() - self.buf.get_ref().len()
                >= self.min_buffer_capacity)
            // PATCHED: stop buffering once a write's worth is waiting.
            && self.buf.remaining() + self.queued < COALESCE_LIMIT
    }

    fn is_empty(&self) -> bool {
        // PATCHED
        if !self.queue.is_empty() {
            return false;
        }
        match self.next {
            Some(Next::Data(ref frame)) => !frame.payload().has_remaining(),
            _ => !self.buf.has_remaining(),
        }
    }
}

impl<B> Encoder<B> {
    fn max_frame_size(&self) -> usize {
        self.max_frame_size as usize
    }

    // PATCHED: writes the queued payloads and the buffer around them.
    fn poll_write_queued<T: AsyncWrite + Unpin>(
        &mut self,
        io: &mut T,
        cx: &mut Context,
    ) -> Poll<io::Result<usize>> {
        let mut slices = [io::IoSlice::new(&[]); MAX_IOVECS];
        let mut count = 0;
        {
            let buf = self.buf.get_ref();
            let mut pos = self.buf.position() as usize;
            let mut all = true;
            for (offset, payload) in &self.queue {
                if count + 2 > MAX_IOVECS {
                    all = false;
                    break;
                }
                if *offset > pos {
                    slices[count] = io::IoSlice::new(&buf[pos..*offset]);
                    count += 1;
                    pos = *offset;
                }
                if !payload.is_empty() {
                    slices[count] = io::IoSlice::new(payload);
                    count += 1;
                }
            }
            // The tail of `buf` follows the last payload.
            if all && count < MAX_IOVECS && buf.len() > pos {
                slices[count] = io::IoSlice::new(&buf[pos..]);
                count += 1;
            }
        }
        let n = ready!(Pin::new(&mut *io).poll_write_vectored(cx, &slices[..count]))?;
        self.advance_queued(n);
        Poll::Ready(Ok(n))
    }

    // PATCHED: consumes `n` written bytes in queue order.
    fn advance_queued(&mut self, mut n: usize) {
        while n > 0 {
            let pos = self.buf.position() as usize;
            match self.queue.front_mut() {
                Some((offset, _)) if *offset > pos => {
                    let take = n.min(*offset - pos);
                    self.buf.set_position((pos + take) as u64);
                    n -= take;
                }
                Some((_, payload)) => {
                    let take = n.min(payload.len());
                    payload.advance(take);
                    self.queued -= take;
                    n -= take;
                    if payload.is_empty() {
                        self.queue.pop_front();
                    }
                }
                None => {
                    let take = n.min(self.buf.remaining());
                    self.buf.advance(take);
                    n -= take;
                    if take == 0 {
                        break;
                    }
                }
            }
        }
        // Empty payloads left at the front have nothing more to write.
        while self.queue.front().is_some_and(|(offset, payload)| {
            payload.is_empty() && *offset <= self.buf.position() as usize
        }) {
            self.queue.pop_front();
        }
    }
}

impl<T, B> FramedWrite<T, B> {
    /// Returns the max frame size that can be sent
    pub fn max_frame_size(&self) -> usize {
        self.encoder.max_frame_size()
    }

    /// Set the peer's max frame size.
    pub fn set_max_frame_size(&mut self, val: usize) {
        assert!(val <= frame::MAX_MAX_FRAME_SIZE as usize);
        self.encoder.max_frame_size = val as FrameSize;
    }

    /// Set the peer's header table size.
    pub fn set_header_table_size(&mut self, val: usize) {
        self.encoder.hpack.update_max_size(val);
    }

    /// Retrieve the last data frame that has been sent
    pub fn take_last_data_frame(&mut self) -> Option<frame::Data<B>> {
        self.encoder.last_data_frame.take()
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: AsyncRead + Unpin, B> AsyncRead for FramedWrite<T, B> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

// We never project the Pin to `B`.
impl<T: Unpin, B> Unpin for FramedWrite<T, B> {}

#[cfg(feature = "unstable")]
mod unstable {
    use super::*;

    impl<T, B> FramedWrite<T, B> {
        pub fn get_ref(&self) -> &T {
            &self.inner
        }
    }
}

// PATCHED: tests for coalesced DATA frames.
#[cfg(test)]
mod coalesce_tests {
    use super::*;
    use crate::frame::{Data, Ping, StreamId, WindowUpdate};
    use bytes::Bytes;

    /// Records what reaches the socket; takes at most `max` bytes per write.
    struct Sink {
        out: Vec<u8>,
        writes: usize,
        max: usize,
        vectored: bool,
    }

    impl AsyncWrite for Sink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            src: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = src.len().min(self.max);
            self.out.extend_from_slice(&src[..n]);
            self.writes += 1;
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            assert!(self.vectored, "vectored write on a plain sink");
            let mut left = self.max;
            for buf in bufs {
                let n = buf.len().min(left);
                self.out.extend_from_slice(&buf[..n]);
                left -= n;
                if left == 0 {
                    break;
                }
            }
            self.writes += 1;
            Poll::Ready(Ok(self.max - left))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn payload(stream: u32, len: usize) -> Bytes {
        (0..len).map(|i| (i as u32 * 7 + stream) as u8).collect()
    }

    /// Splits the wire bytes into (type, flags, stream, payload).
    fn parse(mut wire: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        while !wire.is_empty() {
            assert!(wire.len() >= 9, "truncated frame head");
            let len =
                (usize::from(wire[0]) << 16) | (usize::from(wire[1]) << 8) | usize::from(wire[2]);
            let stream = u32::from_be_bytes([wire[5], wire[6], wire[7], wire[8]]) & 0x7fff_ffff;
            assert!(wire.len() >= 9 + len, "truncated frame payload");
            frames.push((wire[3], wire[4], stream, wire[9..9 + len].to_vec()));
            wire = &wire[9 + len..];
        }
        frames
    }

    enum Item {
        Data(u32, usize, bool),
        Ping,
        Window(u32, u32),
    }

    /// Buffers `items` the way h2 does (waiting for capacity, flushing when
    /// full) and returns the frames on the wire and the number of writes.
    fn run(items: &[Item], max: usize, vectored: bool) -> (Vec<(u8, u8, u32, Vec<u8>)>, usize) {
        let sink = Sink {
            out: Vec::new(),
            writes: 0,
            max,
            vectored,
        };
        let mut codec: FramedWrite<Sink, Bytes> = FramedWrite::new(sink);
        codec.set_max_frame_size(64 * 1024);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for item in items {
            while codec.poll_ready(&mut cx).is_pending() {}
            let frame: Frame<Bytes> = match *item {
                Item::Data(stream, len, eos) => {
                    let mut data = Data::new(StreamId::from(stream), payload(stream, len));
                    data.set_end_stream(eos);
                    data.into()
                }
                Item::Ping => Ping::new([1, 2, 3, 4, 5, 6, 7, 8]).into(),
                Item::Window(stream, size) => {
                    WindowUpdate::new(StreamId::from(stream), size).into()
                }
            };
            codec.buffer(frame).unwrap();
            // A written frame is taken back, as `Prioritize` does.
            if let Some(data) = codec.take_last_data_frame() {
                assert_eq!(data.payload().remaining(), 0);
            }
        }
        loop {
            match codec.flush(&mut cx) {
                Poll::Ready(result) => break result.unwrap(),
                Poll::Pending => {}
            }
        }
        while let Some(data) = codec.take_last_data_frame() {
            assert_eq!(data.payload().remaining(), 0);
        }
        let sink = codec.get_mut();
        (parse(&sink.out), sink.writes)
    }

    fn expected(items: &[Item]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        items
            .iter()
            .map(|item| match *item {
                Item::Data(stream, len, eos) => {
                    (0, u8::from(eos), stream, payload(stream, len).to_vec())
                }
                Item::Ping => (6, 0, 0, vec![1, 2, 3, 4, 5, 6, 7, 8]),
                Item::Window(stream, size) => (8, 0, stream, size.to_be_bytes().to_vec()),
            })
            .collect()
    }

    fn mixed() -> Vec<Item> {
        vec![
            Item::Data(1, 16_384, false),
            Item::Ping,
            Item::Data(3, 100, false),
            Item::Data(1, 16_384, false),
            Item::Window(0, 65_535),
            Item::Data(5, 3_000, true),
            Item::Data(3, 65_536, false),
            Item::Data(1, 300, false),
            Item::Window(3, 1),
            Item::Data(7, 40_000, false),
            Item::Data(7, 0, true),
        ]
    }

    #[test]
    fn frames_keep_their_order_and_bytes() {
        let items = mixed();
        for vectored in [true, false] {
            for max in [usize::MAX, 1, 7, 9, 4_096, 16_393, 65_545] {
                let (frames, _) = run(&items, max, vectored);
                assert_eq!(frames, expected(&items), "vectored={vectored} max={max}");
            }
        }
    }

    #[test]
    fn several_data_frames_leave_in_one_write() {
        let items: Vec<_> = (0..4).map(|_| Item::Data(1, 16_384, false)).collect();
        for vectored in [true, false] {
            let (frames, writes) = run(&items, usize::MAX, vectored);
            assert_eq!(frames, expected(&items));
            assert_eq!(writes, 1, "vectored={vectored}");
        }
        // A ping in between rides along.
        let items = vec![
            Item::Data(1, 16_384, false),
            Item::Ping,
            Item::Data(1, 16_384, false),
        ];
        let (frames, writes) = run(&items, usize::MAX, true);
        assert_eq!(frames, expected(&items));
        assert_eq!(writes, 1);
    }

    #[test]
    fn buffering_stops_at_the_limit() {
        // 64 KiB frames: each fills a write on its own.
        let items: Vec<_> = (0..3).map(|_| Item::Data(1, 65_536, false)).collect();
        let (frames, writes) = run(&items, usize::MAX, true);
        assert_eq!(frames, expected(&items));
        assert_eq!(writes, 3);
    }

    #[test]
    fn frames_larger_than_the_limit_still_go_out() {
        let sink = Sink {
            out: Vec::new(),
            writes: 0,
            max: 10_000,
            vectored: true,
        };
        let mut codec: FramedWrite<Sink, Bytes> = FramedWrite::new(sink);
        codec.set_max_frame_size(1 << 20);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let first = Data::new(StreamId::from(1), payload(1, 20_000));
        codec.buffer(first.into()).unwrap();
        codec.take_last_data_frame();
        while codec.poll_ready(&mut cx).is_pending() {}
        let big = Data::new(StreamId::from(1), payload(2, 200_000));
        codec.buffer(big.into()).unwrap();
        while codec.flush(&mut cx).is_pending() {}
        let frames = parse(&codec.get_mut().out);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].3, payload(1, 20_000).to_vec());
        assert_eq!(frames[1].3, payload(2, 200_000).to_vec());
    }
}
