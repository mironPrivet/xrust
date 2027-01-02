//! The padding side of XTLS Vision, ported from Xray v26.11.9 `proxy/proxy.go`
//! (XtlsFilterTls, VisionWriter, XtlsPadding). Servers pad the download, clients the
//! upload; a client also shows the encoder the download, where the ServerHello is.

use uuid::Uuid;

pub const CONTINUE: u8 = 0;
pub const END: u8 = 1;
pub const DIRECT: u8 = 2;
/// Xray's `buf.Size`.
const BUFFER: usize = 8192;
/// Largest content of one frame: UUID and command header take 21 bytes.
const MAX_CONTENT: usize = BUFFER - 21;
/// Xray's default `testseed`.
const SEED: [usize; 4] = [900, 500, 900, 256];
const APPLICATION_DATA: &[u8] = &[0x17, 0x03, 0x03];
const SUPPORTED_TLS13: &[u8] = &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

pub struct Encoder {
    user: Option<Uuid>,
    /// Direct copy requires TLS 1.3 on the outer connection too.
    outer_tls13: bool,
    padding: bool,
    packets_to_filter: i32,
    is_tls: bool,
    tls12_or_above: bool,
    direct_allowed: bool,
    cipher: u16,
    remaining_server_hello: i64,
    /// Partial 5-byte TLS record header carried across writes.
    tls_header_buf: [u8; 5],
    tls_header_len: usize,
    /// Remaining payload bytes of the current TLS record across writes.
    tls_record_remaining: usize,
    /// Whether the current TLS record being tracked is Application Data (`0x17 0x03 0x03`).
    tls_record_is_app_data: bool,
}

/// Result of [`Encoder::encode_into`]: whether the caller should switch to raw
/// direct copy after writing the encoded bytes, and where the unpadded raw tail
/// begins inside the caller's input slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeResult {
    pub switch_to_direct: bool,
    pub raw_tail_start: usize,
}

pub struct Output {
    pub bytes: Vec<u8>,
    /// Everything after these bytes goes to the raw socket.
    pub switch_to_direct: bool,
    /// Byte offset inside the caller's input slice where unpadded raw tail begins
    /// when `switch_to_direct` is true; equals `data.len()` otherwise.
    pub raw_tail_start: usize,
}

impl Encoder {
    pub fn new(user: Uuid, outer_tls13: bool) -> Self {
        Self {
            user: Some(user),
            outer_tls13,
            padding: true,
            packets_to_filter: 8,
            is_tls: false,
            tls12_or_above: false,
            direct_allowed: false,
            cipher: 0,
            remaining_server_hello: -1,
            tls_header_buf: [0; 5],
            tls_header_len: 0,
            tls_record_remaining: 0,
            tls_record_is_app_data: false,
        }
    }

    /// True once neither padding nor filtering will touch later bytes.
    pub fn finished(&self) -> bool {
        !self.padding && self.packets_to_filter <= 0
    }

    /// True while Vision padding frames are still being emitted.
    pub fn is_padding(&self) -> bool {
        self.padding
    }

    /// Bytes of the other direction: they decide whether TLS 1.3 allows direct copy.
    pub fn observe(&mut self, data: &[u8]) {
        if self.packets_to_filter > 0 {
            self.filter(data);
        }
    }

    /// A frame with padding only, so the request header does not travel alone
    /// when the application has not sent anything yet.
    pub fn empty_frame(&mut self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(21 + SEED[1] + SEED[2]);
        self.pad(&mut bytes, &[], CONTINUE, true);
        bytes
    }

    /// Encodes `data` into `out` without allocating an intermediate buffer.
    pub fn encode_into(&mut self, data: &[u8], out: &mut Vec<u8>) -> EncodeResult {
        if self.packets_to_filter > 0 {
            self.filter(data);
        }
        if !self.padding {
            out.extend_from_slice(data);
            return EncodeResult {
                switch_to_direct: false,
                raw_tail_start: data.len(),
            };
        }
        if self.is_tls {
            if let Some(split) = self.scan_tls_records(data) {
                return self.finish_tls_padding_into(data, split, out);
            }
            if self.tls_record_remaining > 0 && self.tls_record_is_app_data {
                out.reserve(estimate_padded_cap(data.len()));
                for_each_reshaped(data, |buffer, _| {
                    self.pad(out, buffer, CONTINUE, true);
                });
                return EncodeResult {
                    switch_to_direct: false,
                    raw_tail_start: data.len(),
                };
            }
        }
        out.reserve(estimate_padded_cap(data.len()));
        let long = self.is_tls;
        let mut stopped = false;
        for_each_reshaped(data, |buffer, is_last| {
            if stopped {
                out.extend_from_slice(buffer);
                return;
            }
            if !self.tls12_or_above && self.packets_to_filter <= 1 {
                // As Xray: end padding one packet early for older receivers.
                self.padding = false;
                self.pad(out, buffer, END, long);
                stopped = true;
                return;
            }
            let command = match (is_last && !self.padding, self.direct_allowed) {
                (false, _) => CONTINUE,
                (true, false) => END,
                (true, true) => DIRECT,
            };
            self.pad(out, buffer, command, long);
        });
        EncodeResult {
            switch_to_direct: false,
            raw_tail_start: data.len(),
        }
    }

    pub fn encode(&mut self, data: &[u8]) -> Output {
        let mut bytes = Vec::with_capacity(if self.padding {
            estimate_padded_cap(data.len())
        } else {
            data.len()
        });
        let res = self.encode_into(data, &mut bytes);
        Output {
            bytes,
            switch_to_direct: res.switch_to_direct,
            raw_tail_start: res.raw_tail_start,
        }
    }

    /// Tracks TLS record boundaries across writes. Returns `Some(prefix_len)` when
    /// one or more complete Application Data (`0x17 0x03 0x03`) records finish inside `data`.
    fn scan_tls_records(&mut self, data: &[u8]) -> Option<usize> {
        let mut pos = 0;
        while pos < data.len() {
            if self.tls_record_remaining > 0 {
                let take = self.tls_record_remaining.min(data.len() - pos);
                pos += take;
                self.tls_record_remaining -= take;
                if self.tls_record_remaining == 0 && self.tls_record_is_app_data {
                    self.tls_record_is_app_data = false;
                    pos += complete_record_prefix(&data[pos..]);
                    return Some(pos);
                }
                continue;
            }

            let header = if self.tls_header_len > 0 {
                let need = 5 - self.tls_header_len;
                let take = need.min(data.len() - pos);
                self.tls_header_buf[self.tls_header_len..self.tls_header_len + take]
                    .copy_from_slice(&data[pos..pos + take]);
                self.tls_header_len += take;
                pos += take;
                if self.tls_header_len < 5 {
                    break;
                }
                self.tls_header_len = 0;
                self.tls_header_buf
            } else {
                let rem = data.len() - pos;
                if rem < 5 {
                    if is_tls_header_prefix(&data[pos..]) {
                        self.tls_header_buf[..rem].copy_from_slice(&data[pos..]);
                        self.tls_header_len = rem;
                    }
                    break;
                }
                let h = [
                    data[pos],
                    data[pos + 1],
                    data[pos + 2],
                    data[pos + 3],
                    data[pos + 4],
                ];
                if !is_tls_record_header(&h) {
                    break;
                }
                pos += 5;
                h
            };

            if !is_tls_record_header(&header) {
                break;
            }
            let rec_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let is_app = header[..3] == *APPLICATION_DATA;
            self.tls_record_remaining = rec_len;
            self.tls_record_is_app_data = is_app;
        }
        None
    }

    fn finish_tls_padding_into(
        &mut self,
        data: &[u8],
        prefix_len: usize,
        out: &mut Vec<u8>,
    ) -> EncodeResult {
        let reserve = if self.direct_allowed {
            estimate_padded_cap(prefix_len)
        } else {
            estimate_padded_cap(prefix_len) + (data.len() - prefix_len)
        };
        out.reserve(reserve);
        let mut first = true;
        for_each_reshaped(&data[..prefix_len], |buffer, is_last| {
            let command = match (is_last, self.direct_allowed) {
                (false, _) => CONTINUE,
                (true, false) => END,
                (true, true) => DIRECT,
            };
            self.pad(out, buffer, command, first);
            first = false;
        });
        self.padding = false;
        if self.direct_allowed {
            EncodeResult {
                switch_to_direct: true,
                raw_tail_start: prefix_len,
            }
        } else {
            out.extend_from_slice(&data[prefix_len..]);
            EncodeResult {
                switch_to_direct: false,
                raw_tail_start: data.len(),
            }
        }
    }

    fn filter(&mut self, data: &[u8]) {
        for buffer in data.chunks(BUFFER) {
            self.packets_to_filter -= 1;
            if buffer.len() >= 6 && buffer.starts_with(&[0x16, 0x03]) && buffer[5] == 1 {
                self.is_tls = true; // ClientHello
            }
            if buffer.len() >= 6 && buffer.starts_with(&[0x16, 0x03, 0x03]) && buffer[5] == 2 {
                self.remaining_server_hello =
                    i64::from(u16::from_be_bytes([buffer[3], buffer[4]])) + 5;
                self.tls12_or_above = true;
                self.is_tls = true;
                if buffer.len() >= 79 && self.remaining_server_hello >= 79 {
                    let offset = 44 + usize::from(buffer[43]);
                    if let Some(suite) = buffer.get(offset..offset + 2) {
                        self.cipher = u16::from_be_bytes([suite[0], suite[1]]);
                    }
                }
            }
            if self.remaining_server_hello > 0 {
                let end = buffer.len().min(self.remaining_server_hello as usize);
                self.remaining_server_hello -= buffer.len() as i64;
                if buffer[..end]
                    .windows(SUPPORTED_TLS13.len())
                    .any(|window| window == SUPPORTED_TLS13)
                {
                    // TLS_AES_128_CCM_8_SHA256 (0x1305) is excluded.
                    self.direct_allowed =
                        self.outer_tls13 && (0x1301..=0x1304).contains(&self.cipher);
                    self.packets_to_filter = 0;
                    return;
                } else if self.remaining_server_hello <= 0 {
                    self.packets_to_filter = 0;
                    return;
                }
            }
        }
    }

    fn pad(&mut self, out: &mut Vec<u8>, content: &[u8], command: u8, long: bool) {
        let padding = if content.len() < SEED[0] && long {
            random(SEED[1]) + SEED[2] - content.len()
        } else {
            random(SEED[3])
        }
        .min(MAX_CONTENT.saturating_sub(content.len()));
        let cl = (content.len() as u16).to_be_bytes();
        let pl = (padding as u16).to_be_bytes();
        let header = [command, cl[0], cl[1], pl[0], pl[1]];
        let user_len = if self.user.is_some() { 16 } else { 0 };
        out.reserve(user_len + header.len() + content.len() + padding);
        if let Some(user) = self.user.take() {
            out.extend_from_slice(user.as_bytes());
        }
        out.extend_from_slice(&header);
        out.extend_from_slice(content);
        out.resize(out.len() + padding, 0);
    }
}

fn random(bound: usize) -> usize {
    thread_local! {
        static RNG: std::cell::Cell<u64> = std::cell::Cell::new({
            let mut seed = [0u8; 8];
            let _ = aws_lc_rs::rand::fill(&mut seed);
            let s = u64::from_ne_bytes(seed);
            if s == 0 { 0x9e37_79b9_7f4a_7c15 } else { s }
        });
    }
    RNG.with(|cell| {
        let mut x = cell.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        cell.set(x);
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) as usize) % bound
    })
}

fn is_tls_record_header(h: &[u8; 5]) -> bool {
    matches!(h[0], 0x14..=0x17) && h[1] == 0x03 && h[2] <= 0x04
}

fn is_tls_header_prefix(prefix: &[u8]) -> bool {
    match prefix.len() {
        1 => matches!(prefix[0], 0x14..=0x17),
        2 => matches!(prefix[0], 0x14..=0x17) && prefix[1] == 0x03,
        3 | 4 => matches!(prefix[0], 0x14..=0x17) && prefix[1] == 0x03 && prefix[2] <= 0x04,
        _ => false,
    }
}

/// Length of the longest prefix consisting of complete `0x17 0x03 0x03` TLS records.
fn complete_record_prefix(data: &[u8]) -> usize {
    let mut pos = 0;
    while pos + 5 <= data.len() && data[pos..].starts_with(APPLICATION_DATA) {
        let length = usize::from(u16::from_be_bytes([data[pos + 3], data[pos + 4]]));
        if length == 0 || pos + 5 + length > data.len() {
            break;
        }
        pos += 5 + length;
    }
    pos
}

fn estimate_padded_cap(data_len: usize) -> usize {
    if data_len < MAX_CONTENT {
        data_len + 21 + SEED[1] + SEED[2]
    } else {
        data_len + 2 * BUFFER
    }
}

/// Iterates over `data` split into chunks of at most `MAX_CONTENT` bytes without heap allocation,
/// invoking `f(chunk, is_last)` for each chunk. Matches Go `ReshapeMultiBuffer`.
fn for_each_reshaped<'a>(data: &'a [u8], mut f: impl FnMut(&'a [u8], bool)) {
    if data.is_empty() {
        return;
    }
    if data.len() < MAX_CONTENT {
        f(data, true);
        return;
    }
    let total_chunks = data.len().div_ceil(BUFFER);
    for (idx, chunk) in data.chunks(BUFFER).enumerate() {
        let is_last_outer = idx + 1 == total_chunks;
        if chunk.len() < MAX_CONTENT {
            f(chunk, is_last_outer);
        } else {
            let max_idx = MAX_CONTENT.min(chunk.len().saturating_sub(3));
            let split = (21..=max_idx)
                .rev()
                .find(|&i| chunk[i] == 0x17 && chunk[i + 1] == 0x03 && chunk[i + 2] == 0x03)
                .unwrap_or(BUFFER / 2);
            let (head, tail) = chunk.split_at(split);
            f(head, false);
            f(tail, is_last_outer);
        }
    }
}

/// The unpadding side of XTLS Vision, matching Go Xray-core `proxy/proxy.go`
/// (`XtlsUnpadding` + `VisionReader.ReadMultiBuffer`).
pub struct Decoder {
    user: [u8; 16],
    within_padding_buffers: bool,
    switch_to_direct_copy: bool,
    remaining_command: i32,
    remaining_content: i32,
    remaining_padding: i32,
    current_command: u8,
}

impl Decoder {
    pub fn new(user: Uuid) -> Self {
        Self {
            user: *user.as_bytes(),
            within_padding_buffers: true,
            switch_to_direct_copy: false,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
        }
    }

    pub fn within_padding_buffers(&self) -> bool {
        self.within_padding_buffers
    }

    pub fn is_direct_copy(&self) -> bool {
        self.switch_to_direct_copy
    }

    pub fn current_command(&self) -> u8 {
        self.current_command
    }

    /// Unpad `input` into `out` without allocating an intermediate buffer.
    pub fn decode_into(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        if input.is_empty() {
            return;
        }
        if self.switch_to_direct_copy || !self.within_padding_buffers {
            out.extend_from_slice(input);
            return;
        }
        if self.remaining_command == -1
            && self.remaining_content == -1
            && self.remaining_padding == -1
        {
            if input.len() >= 21 && input[..16] == self.user {
                input = &input[16..];
                self.remaining_command = 5;
            } else {
                out.extend_from_slice(input);
                return;
            }
        }
        while !input.is_empty() {
            if self.remaining_command == 5 && input.len() >= 5 {
                self.current_command = input[0];
                self.remaining_content = i32::from(u16::from_be_bytes([input[1], input[2]]));
                self.remaining_padding = i32::from(u16::from_be_bytes([input[3], input[4]]));
                self.remaining_command = 0;
                input = &input[5..];
            } else if self.remaining_command > 0 {
                let data = input[0];
                input = &input[1..];
                match self.remaining_command {
                    5 => self.current_command = data,
                    4 => self.remaining_content = i32::from(data) << 8,
                    3 => self.remaining_content |= i32::from(data),
                    2 => self.remaining_padding = i32::from(data) << 8,
                    1 => self.remaining_padding |= i32::from(data),
                    _ => {}
                }
                self.remaining_command -= 1;
            } else if self.remaining_content > 0 {
                let n = (self.remaining_content as usize).min(input.len());
                out.extend_from_slice(&input[..n]);
                input = &input[n..];
                self.remaining_content -= n as i32;
            } else {
                let n = (self.remaining_padding as usize).min(input.len());
                input = &input[n..];
                self.remaining_padding -= n as i32;
            }

            if self.remaining_command <= 0
                && self.remaining_content <= 0
                && self.remaining_padding <= 0
            {
                if self.current_command == CONTINUE {
                    self.remaining_command = 5;
                } else {
                    self.remaining_command = -1;
                    self.remaining_content = -1;
                    self.remaining_padding = -1;
                    if !input.is_empty() {
                        out.extend_from_slice(input);
                    }
                    break;
                }
            }
        }

        if self.remaining_command > 0
            || self.remaining_content > 0
            || self.remaining_padding > 0
            || self.current_command == CONTINUE
        {
            self.within_padding_buffers = true;
        } else if self.current_command == END {
            self.within_padding_buffers = false;
        } else if self.current_command == DIRECT {
            self.within_padding_buffers = false;
            self.switch_to_direct_copy = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes frames: returns (command, content) pairs and any unframed tail.
    fn decode(mut data: &[u8], user: Option<Uuid>) -> (Vec<(u8, Vec<u8>)>, Vec<u8>) {
        if let Some(user) = user {
            assert_eq!(&data[..16], user.as_bytes());
            data = &data[16..];
        }
        let mut frames = Vec::new();
        while !data.is_empty() {
            let content = usize::from(u16::from_be_bytes([data[1], data[2]]));
            let padding = usize::from(u16::from_be_bytes([data[3], data[4]]));
            assert!(content + padding <= MAX_CONTENT);
            frames.push((data[0], data[5..5 + content].to_vec()));
            let command = data[0];
            data = &data[5 + content + padding..];
            if command != CONTINUE {
                break;
            }
        }
        (frames, data.to_vec())
    }

    fn server_hello(suite: u16, tls13: bool) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0, 3, 3];
        body.extend([7; 32]);
        body.push(32);
        body.extend([9; 32]);
        body.extend(suite.to_be_bytes());
        body.push(0);
        if tls13 {
            body.extend([0, 6]);
            body.extend(SUPPORTED_TLS13);
        } else {
            body.extend([0, 0]);
        }
        let mut record = vec![0x16, 3, 3];
        record.extend((body.len() as u16).to_be_bytes());
        record.extend(body);
        record
    }

    fn application_data(length: usize) -> Vec<u8> {
        let mut record = vec![0x17, 3, 3];
        record.extend((length as u16).to_be_bytes());
        record.resize(5 + length, 0xaa);
        record
    }

    #[test]
    fn tls13_handshake_is_padded_then_switches_to_direct() {
        let user = Uuid::from_u128(1);
        let mut encoder = Encoder::new(user, true);
        let hello = server_hello(0x1301, true);
        let first = encoder.encode(&hello);
        assert!(!first.switch_to_direct);
        assert!(
            first.bytes.len() >= SEED[2],
            "handshake must be long-padded"
        );
        assert_eq!(
            decode(&first.bytes, Some(user)).0,
            vec![(CONTINUE, hello.clone())]
        );
        let data = application_data(100);
        let second = encoder.encode(&data);
        assert!(second.switch_to_direct);
        assert_eq!(decode(&second.bytes, None).0, vec![(DIRECT, data)]);
        assert!(encoder.finished());
    }

    fn client_hello() -> Vec<u8> {
        let mut record = vec![0x16, 3, 1, 0, 40, 1, 0, 0, 36, 3, 3];
        record[2] = 3;
        record.resize(45, 5);
        record
    }

    // The client encodes the upload, but only the download shows the ServerHello.
    #[test]
    fn a_client_pads_its_hello_and_switches_once_the_server_answered() {
        let user = Uuid::from_u128(4);
        let mut encoder = Encoder::new(user, true);
        let first = encoder.encode(&client_hello());
        assert!(
            first.bytes.len() >= SEED[2],
            "ClientHello must be long-padded"
        );
        encoder.observe(&server_hello(0x1301, true));
        let data = application_data(100);
        let second = encoder.encode(&data);
        assert!(second.switch_to_direct);
        assert_eq!(decode(&second.bytes, None).0, vec![(DIRECT, data)]);
    }

    #[test]
    fn a_silent_client_sends_a_long_empty_frame() {
        let user = Uuid::from_u128(5);
        let mut encoder = Encoder::new(user, true);
        let frame = encoder.empty_frame();
        assert!(frame.len() >= SEED[2]);
        assert_eq!(decode(&frame, Some(user)).0, vec![(CONTINUE, Vec::new())]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_releases_relay_buffer_while_splice_is_pending() -> anyhow::Result<()> {
        use std::sync::{Arc, atomic::AtomicBool};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        if !crate::splice::enabled() {
            return Ok(());
        }
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (mut source, (origin, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;
        let (mut dest, (client, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;
        let direct = crate::DirectWrite {
            switch: Arc::new(AtomicBool::new(false)),
            socket: Some(Arc::new(client.into_std()?)),
        };
        let meter = crate::Meter::new(Arc::default(), "in", None, "", addr.ip());
        let mut encoder = Encoder::new(Uuid::nil(), true);
        encoder.encode(&server_hello(0x1301, true));
        let mut data = application_data(100);
        let tail = [0x17, 3, 3, 0];
        data.extend(tail);
        let mut padded = Vec::new();
        // The current-thread runtime uses the same LIFO pool for both futures.
        let buffer = crate::half_close::take_buffer();
        let ptr = buffer.as_ptr() as usize;
        crate::half_close::give_buffer(buffer);
        let peer = async {
            source.write_all(b"ping").await?;
            let mut reply = [0; 4];
            dest.read_exact(&mut reply).await?;
            assert_eq!(reply, *b"ping");
            let reused = crate::half_close::take_buffer();
            assert_eq!(reused.as_ptr() as usize, ptr);
            source.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let mut input = data.as_slice();
        let progress = crate::half_close::Progress::default();
        let relay = crate::relay_vision_padded(
            &mut input,
            &mut padded,
            &mut encoder,
            Some(direct),
            Some((Arc::new(origin.into_std()?), meter)),
            &progress,
        );
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::try_join!(relay, peer)
        })
        .await??;
        let (frames, raw) = decode(&padded, None);
        assert_eq!(frames, vec![(DIRECT, application_data(100))]);
        assert_eq!(raw, tail);
        Ok(())
    }

    #[tokio::test]
    async fn relay_vision_padded_flushes_buffered_writer_when_source_is_pending() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncWrite, AsyncWriteExt};

        struct BufferedWriter {
            buf: Vec<u8>,
            flushed: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        }
        impl AsyncWrite for BufferedWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.buf.extend_from_slice(data);
                Poll::Ready(Ok(data.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                let this = self.get_mut();
                if !this.buf.is_empty() {
                    let _ = this.flushed.send(std::mem::take(&mut this.buf));
                }
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.poll_flush(cx)
            }
        }

        let (mut src_tx, mut src_rx) = tokio::io::duplex(4096);
        let (flushed_tx, mut flushed_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut writer = BufferedWriter {
            buf: Vec::new(),
            flushed: flushed_tx,
        };
        let mut encoder = Encoder::new(Uuid::from_u128(9), false);
        let progress = crate::half_close::Progress::default();
        let relay = tokio::spawn(async move {
            crate::relay_vision_padded(
                &mut src_rx,
                &mut writer,
                &mut encoder,
                None,
                None,
                &progress,
            )
            .await
            .unwrap();
        });

        // Write a TLS ServerHello without closing the source (simulating TLS handshake pause).
        src_tx.write_all(&server_hello(0x1301, true)).await.unwrap();
        let flushed = tokio::time::timeout(std::time::Duration::from_secs(1), flushed_rx.recv())
            .await
            .expect("relay_vision_padded must flush buffered writer on Poll::Pending")
            .expect("flushed chunk");
        assert!(!flushed.is_empty());

        drop(src_tx);
        relay.await.unwrap();
    }

    #[test]
    fn tls12_ends_padding_without_direct() {
        let mut encoder = Encoder::new(Uuid::from_u128(1), true);
        let _ = encoder.encode(&server_hello(0xc02f, false));
        let data = application_data(100);
        let output = encoder.encode(&data);
        assert!(!output.switch_to_direct);
        assert_eq!(decode(&output.bytes, None).0, vec![(END, data)]);
    }

    #[test]
    fn plain_traffic_stops_padding_and_passes_through() {
        let user = Uuid::from_u128(2);
        let mut encoder = Encoder::new(user, true);
        let mut commands = Vec::new();
        for turn in 0..7 {
            let output = encoder.encode(b"HTTP/1.1 200 OK");
            commands.extend(decode(&output.bytes, (turn == 0).then_some(user)).0);
        }
        assert_eq!(commands.last().unwrap().0, END);
        assert_eq!(encoder.encode(b"raw").bytes, b"raw");
    }

    #[test]
    fn large_input_is_split_into_frames_without_loss() {
        let user = Uuid::from_u128(3);
        let data: Vec<u8> = (0..20_000).map(|i| i as u8).collect();
        let output = Encoder::new(user, true).encode(&data);
        let joined: Vec<u8> = decode(&output.bytes, Some(user))
            .0
            .into_iter()
            .flat_map(|(_, content)| content)
            .collect();
        assert_eq!(joined, data);
    }

    #[test]
    fn split_16k_tls_record_and_trailing_partial_switch_to_direct() {
        let user = Uuid::from_u128(6);
        let mut encoder = Encoder::new(user, true);
        let _ = encoder.encode(&server_hello(0x1301, true));
        // A full TLS 1.3 record (16,406 B) split across a 16,384 B read boundary and a 22 B tail + next record start.
        let full = application_data(16_401);
        assert_eq!(full.len(), 16_406);
        let mut second_read = full[16_384..].to_vec();
        second_read.extend_from_slice(&[0x17, 0x03, 0x03, 0x00]);
        let part1 = encoder.encode(&full[..16_384]);
        assert!(!part1.switch_to_direct);
        let part2 = encoder.encode(&second_read);
        assert!(part2.switch_to_direct);
        assert_eq!(part2.raw_tail_start, 22);
        assert!(encoder.finished());
    }

    #[test]
    fn split_non_appdata_tls_record_does_not_falsely_trigger_direct() {
        let user = Uuid::from_u128(7);
        let mut encoder = Encoder::new(user, true);
        let _ = encoder.encode(&server_hello(0x1301, true));
        // A 12-byte Handshake record (0x16 0x03 0x03) split across two writes.
        // The second write starts with bytes 0x17 0x03 0x03 0x00 0x02 inside the handshake body.
        let mut hs_part1 = vec![0x16, 0x03, 0x03, 0x00, 0x0c];
        hs_part1.extend_from_slice(&[0xaa; 5]);
        let hs_part2 = vec![0x17, 0x03, 0x03, 0x00, 0x02, 0xbb, 0xcc];
        let out1 = encoder.encode(&hs_part1);
        assert!(!out1.switch_to_direct);
        let out2 = encoder.encode(&hs_part2);
        assert!(
            !out2.switch_to_direct,
            "bytes inside a split handshake record must not trigger direct copy"
        );
        // Now a real Application Data record switches to direct.
        let app = application_data(16);
        let out3 = encoder.encode(&app);
        assert!(out3.switch_to_direct);
        assert_eq!(out3.raw_tail_start, app.len());
    }

    #[test]
    fn split_tls_record_header_across_writes_switches_to_direct() {
        let user = Uuid::from_u128(8);
        let mut encoder = Encoder::new(user, true);
        let _ = encoder.encode(&server_hello(0x1301, true));
        let app = application_data(10);
        // Split the 5-byte TLS record header across two writes (2 bytes + rest).
        let out1 = encoder.encode(&app[..2]);
        assert!(!out1.switch_to_direct);
        let out2 = encoder.encode(&app[2..]);
        assert!(out2.switch_to_direct);
        assert_eq!(out2.raw_tail_start, app.len() - 2);
    }

    #[test]
    fn is_padding_reflects_encoder_state_and_reshape_splits_in_valid_range() {
        let user = Uuid::from_u128(10);
        let mut encoder = Encoder::new(user, true);
        assert!(encoder.is_padding());
        let _ = encoder.encode(&server_hello(0x1301, true));
        assert!(encoder.is_padding());
        let _ = encoder.encode(&application_data(32));
        assert!(!encoder.is_padding());

        // Chunk with APPLICATION_DATA inside 21..=MAX_CONTENT splits right there.
        let mut chunk = vec![0x55; BUFFER];
        chunk[100..103].copy_from_slice(APPLICATION_DATA);
        chunk[5000..5003].copy_from_slice(APPLICATION_DATA);
        let mut parts = Vec::new();
        for_each_reshaped(&chunk, |slice, _| parts.push(slice.len()));
        assert_eq!(parts, vec![5000, BUFFER - 5000]);

        // Marker only below index 21 falls back to BUFFER / 2.
        let mut no_valid = vec![0x55; BUFFER];
        no_valid[10..13].copy_from_slice(APPLICATION_DATA);
        let mut parts = Vec::new();
        for_each_reshaped(&no_valid, |slice, _| parts.push(slice.len()));
        assert_eq!(parts, vec![BUFFER / 2, BUFFER - BUFFER / 2]);
    }
}
