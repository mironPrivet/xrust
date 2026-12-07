//! Wire format of the Gecko UDP obfuscation (Hysteria 2 `obfs: gecko`,
//! Xray `finalmask.udp` salamander with `packetSize`).
//!
//! Gecko is Salamander plus hidden handshake sizes: each QUIC long-header
//! packet is cut into 2..=8 chunks, each sent as its own datagram and padded
//! so the datagram lands in `[min_packet, max_packet]` bytes. Short-header
//! packets go out as plain Salamander.
//!
//! A chunk's frame, before Salamander:
//! `[0x80, msg_id, index << 4 | total, pad_len (u16 BE)]`, `pad_len` random
//! bytes, then the chunk.
//!
//! This module holds only the framing; Salamander keying, randomness and
//! the reassembly policy (limits, eviction) stay with each core.

use std::ops::Range;
use std::time::Duration;

/// Salamander's per-datagram salt, which precedes every Gecko frame.
pub const SALAMANDER_SALT_LEN: usize = 8;
/// First-byte bit of a fragment frame. It is also the QUIC long-header bit,
/// so exactly the long-header (handshake) packets are fragmented.
pub const FRAGMENT_FLAG: u8 = 0x80;
/// `[flag, msg_id, index/total, pad_len u16]`.
pub const HEADER_LEN: usize = 5;
pub const MIN_CHUNKS: u8 = 2;
pub const MAX_CHUNKS: u8 = 8;
/// The official peer reads fragments into a 2048-byte buffer.
pub const MAX_PACKET: usize = 2048;
/// How long a partly received message is kept.
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(8);

/// True for packets Gecko fragments: QUIC long-header packets.
#[inline]
pub fn is_fragmented(packet: &[u8]) -> bool {
    packet.first().is_some_and(|b| b & FRAGMENT_FLAG != 0)
}

/// The chunk count for a uniformly random `r`: `MIN_CHUNKS..=MAX_CHUNKS`.
#[inline]
pub fn chunk_count(r: u64) -> u8 {
    MIN_CHUNKS + (r % u64::from(MAX_CHUNKS - MIN_CHUNKS + 1)) as u8
}

/// The byte range of chunk `index` when a `len`-byte packet is cut into
/// `total` chunks: equal parts, the last one taking the remainder.
#[inline]
pub fn chunk_range(len: usize, total: u8, index: u8) -> Range<usize> {
    let size = len / usize::from(total);
    let start = usize::from(index) * size;
    let end = if index + 1 == total {
        len
    } else {
        start + size
    };
    start..end
}

/// Padding that puts the datagram (salt + header + padding + chunk) at a
/// random size in `[min_packet, max_packet]`, or none when the chunk alone
/// already exceeds `max_packet`. `pick(low, high)` returns a uniform value in
/// `low..=high`.
pub fn pad_len(
    min_packet: usize,
    max_packet: usize,
    chunk_len: usize,
    pick: impl FnOnce(usize, usize) -> usize,
) -> usize {
    let base = SALAMANDER_SALT_LEN + HEADER_LEN + chunk_len;
    let low = min_packet.max(base);
    if low > max_packet {
        return 0;
    }
    pick(low, max_packet) - base
}

/// Appends one fragment frame to `out`. `fill` must fill the padding with
/// random bytes: Salamander XORs it with a repeating key, so constant
/// padding would expose that key on the wire.
pub fn write_frame(
    out: &mut Vec<u8>,
    msg_id: u8,
    index: u8,
    total: u8,
    pad_len: usize,
    chunk: &[u8],
    fill: impl FnOnce(&mut [u8]),
) {
    debug_assert!((MIN_CHUNKS..=MAX_CHUNKS).contains(&total) && index < total);
    debug_assert!(pad_len <= usize::from(u16::MAX));
    out.reserve(HEADER_LEN + pad_len + chunk.len());
    out.extend_from_slice(&[FRAGMENT_FLAG, msg_id, (index << 4) | total]);
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
    let pad_start = out.len();
    out.resize(pad_start + pad_len, 0);
    fill(&mut out[pad_start..]);
    out.extend_from_slice(chunk);
}

/// One parsed fragment frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub msg_id: u8,
    pub index: u8,
    pub total: u8,
    pub chunk: &'a [u8],
}

/// Parses a fragment frame (after Salamander). `None` for a frame that is
/// short, has a chunk count outside `2..=8`, an index past the count, or
/// padding longer than the frame.
pub fn parse_frame(frame: &[u8]) -> Option<Frame<'_>> {
    let header = frame.get(..HEADER_LEN)?;
    let (index, total) = (header[2] >> 4, header[2] & 0x0f);
    if !(MIN_CHUNKS..=MAX_CHUNKS).contains(&total) || index >= total {
        return None;
    }
    let pad = usize::from(u16::from_be_bytes([header[3], header[4]]));
    Some(Frame {
        msg_id: header[1],
        index,
        total,
        chunk: frame.get(HEADER_LEN + pad..)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip() {
        let mut out = vec![0xAA];
        write_frame(&mut out, 7, 2, 5, 3, b"chunk", |pad| pad.fill(0x55));
        assert_eq!(
            out,
            [0xAA, 0x80, 7, 0x25, 0, 3, 0x55, 0x55, 0x55, b'c', b'h', b'u', b'n', b'k']
        );
        let frame = parse_frame(&out[1..]).unwrap();
        assert_eq!(
            frame,
            Frame {
                msg_id: 7,
                index: 2,
                total: 5,
                chunk: b"chunk"
            }
        );
    }

    #[test]
    fn malformed_frames_are_rejected() {
        assert_eq!(parse_frame(&[0x80, 1, 0x02, 0]), None); // short header
        assert_eq!(parse_frame(&[0x80, 1, 0x01, 0, 0]), None); // total 1
        assert_eq!(parse_frame(&[0x80, 1, 0x09, 0, 0]), None); // total 9
        assert_eq!(parse_frame(&[0x80, 1, 0x22, 0, 0]), None); // index == total
        assert_eq!(parse_frame(&[0x80, 1, 0x02, 0, 4, 1, 2, 3]), None); // pad past end
        let empty = parse_frame(&[0x80, 1, 0x12, 0, 2, 9, 9]).unwrap();
        assert_eq!((empty.index, empty.total, empty.chunk), (1, 2, &[][..]));
    }

    #[test]
    fn chunks_cover_the_packet() {
        for len in [0usize, 1, 7, 100, 1200, 1351] {
            for total in MIN_CHUNKS..=MAX_CHUNKS {
                let mut next = 0;
                for index in 0..total {
                    let r = chunk_range(len, total, index);
                    assert_eq!(r.start, next);
                    next = r.end;
                }
                assert_eq!(next, len);
            }
        }
        let counts: std::collections::BTreeSet<u8> = (0..64).map(chunk_count).collect();
        assert_eq!(counts, (MIN_CHUNKS..=MAX_CHUNKS).collect());
    }

    #[test]
    fn padding_targets_the_size_range() {
        // salt 8 + header 5 + chunk 100 = 113.
        assert_eq!(pad_len(512, 1200, 100, |low, _| low), 512 - 113);
        assert_eq!(pad_len(512, 1200, 100, |_, high| high), 1200 - 113);
        assert_eq!(pad_len(50, 1200, 100, |low, _| low), 0);
        assert_eq!(pad_len(512, 1200, 1190, |_, _| unreachable!()), 0);
        assert_eq!(pad_len(512, 1200, 1187, |low, high| (low + high) / 2), 0);
    }

    #[test]
    fn long_header_bit_selects_fragmentation() {
        assert!(is_fragmented(&[0xC3, 0]));
        assert!(!is_fragmented(&[0x43, 0]));
        assert!(!is_fragmented(&[]));
    }
}
