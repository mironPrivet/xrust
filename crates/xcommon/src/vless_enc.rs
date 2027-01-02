//! Backend-free pieces of Xray VLESS Encryption (`mlkem768x25519plus`),
//! ported from Xray-core `proxy/vless/encryption/common.go` and
//! `common/crypto/crypto.go`: record header and length framing, the padding
//! grammar, padding sampling and `RandBetween`.
//!
//! The handshake, AEAD and KEM stay in each core, on its own crypto backend.

use std::fmt;
use std::time::Duration;

/// Length of the fake TLS 1.3 application-data record header.
pub const RECORD_HEADER_LEN: usize = 5;
/// Smallest record body `DecodeHeader` accepts (one AEAD tag + 1 byte).
pub const MIN_RECORD_BODY: usize = 17;
/// Largest record body `DecodeHeader` accepts: 16384 + 256 (RFC 8446 §5.2).
pub const MAX_RECORD_BODY: usize = 16640;
/// `18 + 65535`: the cap on the sum of the padding lengths.
pub const MAX_PADDING_TOTAL: i64 = 18 + 65535;

/// `EncodeLength(l)`: 2-byte big-endian.
#[inline]
pub fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}

/// `DecodeLength(b)`: 2-byte big-endian. `b` must hold at least two bytes.
#[inline]
pub fn decode_length(b: &[u8]) -> usize {
    (usize::from(b[0]) << 8) | usize::from(b[1])
}

/// `EncodeHeader(h, l)`: a TLS 1.3 application-data record header.
#[inline]
pub fn encode_header(l: usize) -> [u8; RECORD_HEADER_LEN] {
    [23, 3, 3, (l >> 8) as u8, l as u8]
}

/// `DecodeHeader(h)`: the record body length, or `None` for a wrong prefix
/// or a length outside `17..=16640`, exactly where Go returns an error.
#[inline]
pub fn decode_header(h: &[u8; RECORD_HEADER_LEN]) -> Option<usize> {
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        return None;
    }
    let l = (usize::from(h[3]) << 8) | usize::from(h[4]);
    (MIN_RECORD_BODY..=MAX_RECORD_BODY)
        .contains(&l)
        .then_some(l)
}

/// A parsed padding schedule: `[probability, from, to]` triples, lengths at
/// even positions and gaps (milliseconds) at odd ones.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Padding {
    pub lens: Vec<[i64; 3]>,
    pub gaps: Vec<[i64; 3]>,
}

impl Padding {
    /// The longest total gap the schedule can produce, in milliseconds
    /// (saturating). Go sets no bound; a core may impose one on top.
    pub fn max_gap_ms(&self) -> i64 {
        self.gaps
            .iter()
            .fold(0i64, |sum, y| sum.saturating_add(y[1].max(y[2])))
    }
}

/// Why a padding string was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingError(String);

impl fmt::Display for PaddingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PaddingError {}

/// `ParsePadding`: parses `100-111-1111.75-0-111.50-0-3333`.
///
/// Accepts and rejects what Go does, with two additions that only matter for
/// hostile input: numbers are `i64` (Go's `int` on 64-bit) and the length sum
/// is overflow-checked, so huge endpoints cannot wrap back under the cap.
/// No number can be negative: `-` is the field separator.
pub fn parse_padding(padding: &str) -> Result<Padding, PaddingError> {
    let mut out = Padding::default();
    if padding.is_empty() {
        return Ok(out);
    }
    let mut max_len: i64 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() < 3 || parts[..3].iter().any(|p| p.is_empty()) {
            return Err(PaddingError(format!(
                "invalid padding length/gap parameter: {s}"
            )));
        }
        let mut y = [0i64; 3];
        for (slot, part) in y.iter_mut().zip(&parts[..3]) {
            *slot = part
                .parse::<i64>()
                .map_err(|_| PaddingError(format!("invalid padding number: {part}")))?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err(PaddingError(
                "first padding length must not be smaller than 35".into(),
            ));
        }
        if i % 2 == 0 {
            out.lens.push(y);
            max_len = max_len
                .checked_add(y[1].max(y[2]))
                .ok_or_else(|| PaddingError("total padding length overflow".into()))?;
        } else {
            out.gaps.push(y);
        }
    }
    if max_len > MAX_PADDING_TOTAL {
        return Err(PaddingError(
            "total padding length must not be larger than 65553".into(),
        ));
    }
    Ok(out)
}

/// `crypto.RandBetween(from, to)`: uniform in `[from, to)` after ordering the
/// bounds, and `from` itself when they are equal or adjacent. `next_u64`
/// supplies uniformly random 64-bit words.
#[inline]
pub fn rand_between(from: i64, to: i64, next_u64: &mut impl FnMut() -> u64) -> i64 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    // Exact in i128; at most 2^64 - 1, so it fits in u64.
    let span = (i128::from(to) - i128::from(from)) as u64;
    if span <= 1 {
        return from;
    }
    // Rejection sampling: drop the top `2^64 mod span` values so every
    // residue is equally likely (Go's `rand.Int` is unbiased too).
    let limit = u64::MAX - (u64::MAX - span + 1) % span;
    let r = loop {
        let r = next_u64();
        if r <= limit {
            break r % span;
        }
    };
    (i128::from(from) + i128::from(r)) as i64
}

/// `CreatPadding`: samples the padding lengths and gaps for one handshake
/// message. Returns `(total length, lengths, gaps)`. Negative samples, which
/// Go would carry as negative ints, are clamped to zero.
pub fn create_padding(
    padding: &Padding,
    next_u64: &mut impl FnMut() -> u64,
) -> (usize, Vec<usize>, Vec<Duration>) {
    const DEFAULT_LENS: [[i64; 3]; 2] = [[100, 111, 1111], [50, 0, 3333]];
    const DEFAULT_GAPS: [[i64; 3]; 1] = [[75, 0, 111]];
    let (lens_spec, gaps_spec): (&[[i64; 3]], &[[i64; 3]]) = if padding.lens.is_empty() {
        (&DEFAULT_LENS, &DEFAULT_GAPS)
    } else {
        (&padding.lens, &padding.gaps)
    };
    let mut sample = |y: &[i64; 3]| -> u64 {
        if y[0] >= rand_between(0, 100, next_u64) {
            rand_between(y[1], y[2], next_u64).max(0) as u64
        } else {
            0
        }
    };
    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_spec.len());
    for y in lens_spec {
        let l = sample(y) as usize;
        lens.push(l);
        total += l;
    }
    let gaps = gaps_spec
        .iter()
        .map(|y| Duration::from_millis(sample(y)))
        .collect();
    (total, lens, gaps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter() -> impl FnMut() -> u64 {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        }
    }

    #[test]
    fn header_round_trip_and_bounds() {
        for l in [MIN_RECORD_BODY, 20, 1400, MAX_RECORD_BODY] {
            assert_eq!(decode_header(&encode_header(l)), Some(l));
        }
        assert_eq!(decode_header(&encode_header(16)), None);
        assert_eq!(decode_header(&encode_header(MAX_RECORD_BODY + 1)), None);
        assert_eq!(decode_header(&[0, 3, 3, 0, 20]), None);
        assert_eq!(decode_header(&[23, 3, 1, 0, 20]), None);
        assert_eq!(encode_header(0x1234), [23, 3, 3, 0x12, 0x34]);
    }

    #[test]
    fn length_round_trip() {
        for l in [0usize, 1, 255, 256, 0xFFFF] {
            assert_eq!(decode_length(&encode_length(l)), l);
        }
    }

    #[test]
    fn parse_padding_follows_go() {
        assert_eq!(parse_padding("").unwrap(), Padding::default());
        let p = parse_padding("100-111-1111.75-0-111.50-0-3333").unwrap();
        assert_eq!(p.lens, vec![[100, 111, 1111], [50, 0, 3333]]);
        assert_eq!(p.gaps, vec![[75, 0, 111]]);
        assert_eq!(p.max_gap_ms(), 111);
        // Extra fields after the third are ignored, as in Go.
        assert!(parse_padding("100-35-50-9").is_ok());
        assert!(parse_padding("10-20-30").is_err());
        assert!(parse_padding("100-34-50").is_err());
        assert!(parse_padding("100-35").is_err());
        assert!(parse_padding("100--35").is_err());
        assert!(parse_padding("100-35-x").is_err());
        assert!(parse_padding("100-35-50.").is_err());
        assert!(parse_padding("100-35-65553").is_ok());
        assert!(parse_padding("100-35-65554").is_err());
        assert!(parse_padding("100-35-65000.0-0-0.100-0-600").is_err());
    }

    #[test]
    fn parse_padding_bounded_against_overflow() {
        let huge = format!("100-{m}-{m}.1-0-0.1-{m}-{m}", m = i64::MAX);
        assert!(parse_padding(&huge).is_err());
        let gaps = format!("100-35-50.1-0-{m}.1-0-0.1-0-{m}", m = i64::MAX);
        assert_eq!(parse_padding(&gaps).unwrap().max_gap_ms(), i64::MAX);
    }

    #[test]
    fn rand_between_matches_go_semantics() {
        let mut rng = counter();
        assert_eq!(rand_between(5, 5, &mut rng), 5);
        assert_eq!(rand_between(5, 6, &mut rng), 5);
        assert_eq!(rand_between(6, 5, &mut rng), 5);
        let mut seen = [false; 10];
        for _ in 0..2000 {
            let v = rand_between(10, 20, &mut rng);
            assert!((10..20).contains(&v), "{v}");
            seen[(v - 10) as usize] = true;
            let w = rand_between(20, 10, &mut rng);
            assert!((10..20).contains(&w), "{w}");
        }
        assert!(seen.iter().all(|&s| s));
        let extreme = rand_between(i64::MIN, i64::MAX, &mut rng);
        assert!(extreme < i64::MAX);
    }

    #[test]
    fn create_padding_respects_schedule() {
        let mut rng = counter();
        // lens [100-35-50, 100-1-2], gaps [100-7-8, 0-60-70].
        let p = parse_padding("100-35-50.100-7-8.100-1-2.0-60-70").unwrap();
        for _ in 0..200 {
            let (total, lens, gaps) = create_padding(&p, &mut rng);
            assert_eq!(lens.len(), 2);
            assert!((35..50).contains(&lens[0]));
            assert_eq!(lens[1], 1);
            assert_eq!(total, lens[0] + lens[1]);
            assert_eq!(gaps.len(), 2);
            assert_eq!(gaps[0], Duration::from_millis(7));
            // Probability 0 still fires when RandBetween(0, 100) draws 0.
            let g = gaps[1].as_millis();
            assert!(g == 0 || (60..70).contains(&g), "{g}");
        }
        // An empty schedule means Xray's default.
        let (total, lens, gaps) = create_padding(&Padding::default(), &mut rng);
        assert_eq!(lens.len(), 2);
        assert_eq!(gaps.len(), 1);
        assert!((111..1111).contains(&lens[0]));
        assert_eq!(total, lens[0] + lens[1]);
    }
}
