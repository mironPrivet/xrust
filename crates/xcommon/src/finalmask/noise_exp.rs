//! `noise` items of `type: "exp"`: an expression that is expanded into a
//! fresh packet at every send.
//!
//! Follows Xray's `parseNoiseExp` / `buildNoiseSegment`
//! (`infra/conf/transport_finalmask.go`) and `noiseConn.buildSegment`
//! (`transport/internet/finalmask/noise/conn.go`):
//!
//! ```text
//! <b 0d0a0d0a><t><r 24><rc 20-40><rd 8><c><n>
//! ```
//!
//! - `<b HEX>`: fixed bytes; whitespace inside and one `0x`/`0X` prefix are
//!   allowed, at least one byte is required.
//! - `<r N>` / `<r A-B>`: random bytes; `<rc ..>` random ASCII letters
//!   (`a-zA-Z`); `<rd ..>` random ASCII digits. The size is drawn in `A..=B`
//!   at every send; `0 <= A <= B <= 65535`.
//! - `<t>`: the Unix time in seconds, 4 bytes big endian.
//! - `<c>`: a counter, 4 bytes big endian; the first value is 1 and it grows
//!   by one at every `<c>` expanded (it wraps at 2^32).
//! - `<n>`: 8 random bytes.
//!
//! Tags are lower case only; whitespace is allowed around and inside the
//! tags (`< r 8 >`) and between them, nothing else is. Unlike Go there is no
//! protobuf step: [`NoiseExp::parse`] is the whole of `Build`. Everything is
//! sans-IO: the random source and the clock come in as arguments.

use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};

use super::{Error, Result};

/// The largest size of one `<r>`/`<rc>`/`<rd>` segment, as in Go.
pub const MAX_SEGMENT_SIZE: i64 = 65535;

const LETTERS: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// One part of an expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeKind {
    /// `<r>`: any byte.
    Bytes,
    /// `<rc>`: ASCII letters.
    Letters,
    /// `<rd>`: ASCII digits.
    Digits,
}

/// One part of an expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    Bytes(Vec<u8>),
    Random { kind: SizeKind, min: u16, max: u16 },
    Timestamp,
    Counter,
    Nonce,
}

/// A parsed noise expression.
///
/// It owns a counter for [`Self::generate`]; masks that share one counter
/// between several expressions (as Go does per connection) pass their own to
/// [`Self::generate_with`]. `Clone` copies the counter's current value.
#[derive(Debug)]
pub struct NoiseExp {
    segments: Vec<Segment>,
    counter: AtomicU32,
}

impl Clone for NoiseExp {
    fn clone(&self) -> Self {
        Self {
            segments: self.segments.clone(),
            counter: AtomicU32::new(self.counter.load(Ordering::Relaxed)),
        }
    }
}

impl fmt::Display for NoiseExp {
    /// A normalized form that parses back to the same segments.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for seg in &self.segments {
            match seg {
                Segment::Bytes(b) => {
                    f.write_str("<b ")?;
                    for x in b {
                        write!(f, "{x:02x}")?;
                    }
                    f.write_str(">")?;
                }
                Segment::Random { kind, min, max } => {
                    let tag = match kind {
                        SizeKind::Bytes => "r",
                        SizeKind::Letters => "rc",
                        SizeKind::Digits => "rd",
                    };
                    write!(f, "<{tag} {min}-{max}>")?;
                }
                Segment::Timestamp => f.write_str("<t>")?,
                Segment::Counter => f.write_str("<c>")?,
                Segment::Nonce => f.write_str("<n>")?,
            }
        }
        Ok(())
    }
}

/// `\s` of Go's RE2: ASCII only, no vertical tab.
fn re_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0c | b'\r')
}

/// `<\s*([a-z]+)(?:\s+([^>]*?))?\s*>` at `at` (which holds `<`): the end of
/// the match, the tag and its argument (trailing whitespace removed).
fn match_tag(s: &str, at: usize) -> Option<(usize, &str, &str)> {
    let b = s.as_bytes();
    let mut j = at + 1;
    while j < b.len() && re_space(b[j]) {
        j += 1;
    }
    let key_start = j;
    while j < b.len() && b[j].is_ascii_lowercase() {
        j += 1;
    }
    if j == key_start {
        return None;
    }
    let key = &s[key_start..j];
    if b.get(j) == Some(&b'>') {
        return Some((j + 1, key, ""));
    }
    if !b.get(j).copied().is_some_and(re_space) {
        return None;
    }
    while j < b.len() && re_space(b[j]) {
        j += 1;
    }
    let close = j + s[j..].find('>')?;
    let mut arg_end = close;
    while arg_end > j && re_space(b[arg_end - 1]) {
        arg_end -= 1;
    }
    Some((close + 1, key, &s[j..arg_end]))
}

/// Go's `strconv.Atoi`.
fn atoi(s: &str) -> Option<i64> {
    s.parse::<i64>().ok()
}

/// Go's `conf.ParseRangeString`: `"5"`, `"5-10"`, `"-5-10"`, `"-9--3"`.
fn parse_range_string(s: &str) -> Result<(i64, i64)> {
    if let Some(v) = atoi(s) {
        return Ok((v, v));
    }
    if s.is_empty() {
        return Ok((0, 0));
    }
    let pair: Vec<String> = if s.starts_with('-') {
        let parts: Vec<&str> = s.splitn(3, '-').collect();
        if parts.len() < 3 {
            vec![s.to_string()]
        } else {
            vec![format!("{}-{}", parts[0], parts[1]), parts[2].to_string()]
        }
    } else {
        s.splitn(2, '-').map(str::to_string).collect()
    };
    if let [left, right] = pair.as_slice() {
        if let (Some(l), Some(r)) = (atoi(left), atoi(right)) {
            return Ok((l, r));
        }
    }
    bail!("invalid range string: {s}")
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn build_segment(key: &str, arg: &str) -> Result<Segment> {
    let sized = |kind: SizeKind| -> Result<Segment> {
        ensure!(!arg.is_empty(), "<{key}> in noise exp needs a size");
        let (lo, hi) = parse_range_string(arg)?;
        ensure!(
            lo >= 0 && hi >= lo && hi <= MAX_SEGMENT_SIZE,
            "invalid size in noise exp: {arg}"
        );
        Ok(Segment::Random {
            kind,
            min: lo as u16,
            max: hi as u16,
        })
    };
    let bare = |seg: Segment| -> Result<Segment> {
        ensure!(arg.is_empty(), "<{key}> in noise exp takes no argument");
        Ok(seg)
    };
    match key {
        "b" => {
            let joined: String = arg.split_whitespace().collect();
            let digits = joined.strip_prefix("0x").unwrap_or(&joined);
            let digits = digits.strip_prefix("0X").unwrap_or(digits);
            ensure!(!digits.is_empty(), "empty bytes in noise exp");
            let raw = digits.as_bytes();
            let bytes = if raw.len() & 1 == 0 {
                raw.chunks(2)
                    .map(|p| Some(hex_nibble(p[0])? << 4 | hex_nibble(p[1])?))
                    .collect::<Option<Vec<u8>>>()
            } else {
                None
            };
            match bytes {
                Some(bytes) => Ok(Segment::Bytes(bytes)),
                None => bail!("invalid hex in noise exp: {arg}"),
            }
        }
        "r" => sized(SizeKind::Bytes),
        "rc" => sized(SizeKind::Letters),
        "rd" => sized(SizeKind::Digits),
        "t" => bare(Segment::Timestamp),
        "c" => bare(Segment::Counter),
        "n" => bare(Segment::Nonce),
        _ => bail!("unknown <{key}> in noise exp"),
    }
}

/// Uniform in `from..to` as Go's `crypto.RandBetween` (`to` excluded, `from`
/// when the span is 0 or 1).
fn rand_between(rng: &mut impl FnMut(&mut [u8]), from: u32, to: u32) -> u32 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let span = to - from;
    if span <= 1 {
        return from;
    }
    let mut b = [0u8; 4];
    rng(&mut b);
    from + u32::from_le_bytes(b) % span
}

impl NoiseExp {
    /// Parses an expression; every error is one Go's `Build` also reports.
    pub fn parse(exp: &str) -> Result<Self> {
        let mut segments = Vec::new();
        let mut last = 0;
        let mut i = 0;
        while let Some(off) = exp[i..].find('<') {
            let at = i + off;
            let Some((end, key, arg)) = match_tag(exp, at) else {
                i = at + 1;
                continue;
            };
            ensure!(
                exp[last..at].trim().is_empty(),
                "invalid noise exp near {}",
                &exp[last..at]
            );
            segments.push(build_segment(key, arg)?);
            last = end;
            i = end;
        }
        ensure!(
            exp[last..].trim().is_empty(),
            "invalid noise exp near {}",
            &exp[last..]
        );
        if segments.is_empty() {
            return Err(Error::new(format!("empty noise exp: {exp}")));
        }
        Ok(Self {
            segments,
            counter: AtomicU32::new(0),
        })
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// The length of every packet, when it does not vary.
    pub fn fixed_len(&self) -> Option<usize> {
        self.segments.iter().try_fold(0, |n, seg| {
            Some(
                n + match seg {
                    Segment::Bytes(b) => b.len(),
                    Segment::Random { min, max, .. } if min == max => usize::from(*min),
                    Segment::Random { .. } => return None,
                    Segment::Timestamp | Segment::Counter => 4,
                    Segment::Nonce => 8,
                },
            )
        })
    }

    /// One packet with this expression's own counter.
    pub fn generate(&self, rng: &mut impl FnMut(&mut [u8]), now_unix: u32) -> Vec<u8> {
        self.generate_with(&self.counter, rng, now_unix)
    }

    /// One packet. `rng` fills a buffer with random bytes, `now_unix` is the
    /// Unix time in seconds (truncated to 32 bits), `counter` is advanced by
    /// one for every `<c>`.
    pub fn generate_with(
        &self,
        counter: &AtomicU32,
        rng: &mut impl FnMut(&mut [u8]),
        now_unix: u32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for seg in &self.segments {
            match seg {
                Segment::Bytes(b) => out.extend_from_slice(b),
                Segment::Timestamp => out.extend_from_slice(&now_unix.to_be_bytes()),
                Segment::Counter => {
                    let n = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                    out.extend_from_slice(&n.to_be_bytes());
                }
                Segment::Nonce => {
                    let mut b = [0u8; 8];
                    rng(&mut b);
                    out.extend_from_slice(&b);
                }
                Segment::Random { kind, min, max } => {
                    let size = rand_between(rng, u32::from(*min), u32::from(*max) + 1) as usize;
                    let start = out.len();
                    out.resize(start + size, 0);
                    let buf = &mut out[start..];
                    rng(buf);
                    match kind {
                        SizeKind::Bytes => {}
                        SizeKind::Letters => {
                            for b in buf {
                                *b = LETTERS[usize::from(*b) % LETTERS.len()];
                            }
                        }
                        SizeKind::Digits => {
                            for b in buf {
                                *b = b'0' + *b % 10;
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0, 1, 2, ... wrapping, continuing across calls.
    fn seq() -> impl FnMut(&mut [u8]) {
        let mut n = 0u8;
        move |buf: &mut [u8]| {
            for b in buf {
                *b = n;
                n = n.wrapping_add(1);
            }
        }
    }

    fn ok(exp: &str) -> NoiseExp {
        NoiseExp::parse(exp).unwrap_or_else(|e| panic!("{exp:?}: {e}"))
    }

    fn err(exp: &str) -> String {
        NoiseExp::parse(exp)
            .err()
            .unwrap_or_else(|| panic!("{exp:?} should not parse"))
            .to_string()
    }

    #[test]
    fn every_token() {
        let e = ok("<b 0d0a0d0a><t><r 24><rc 20-40><rd 8><c><n>");
        assert_eq!(
            e.segments(),
            [
                Segment::Bytes(vec![0x0d, 0x0a, 0x0d, 0x0a]),
                Segment::Timestamp,
                Segment::Random {
                    kind: SizeKind::Bytes,
                    min: 24,
                    max: 24
                },
                Segment::Random {
                    kind: SizeKind::Letters,
                    min: 20,
                    max: 40
                },
                Segment::Random {
                    kind: SizeKind::Digits,
                    min: 8,
                    max: 8
                },
                Segment::Counter,
                Segment::Nonce,
            ]
        );
        assert_eq!(e.fixed_len(), None);
        assert_eq!(
            ok("<b 01><t><c><n><r 3>").fixed_len(),
            Some(1 + 4 + 4 + 8 + 3)
        );
    }

    #[test]
    fn hex_forms() {
        let bytes = |exp: &str| match &ok(exp).segments()[0] {
            Segment::Bytes(b) => b.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(bytes("<b 0x16030100>"), [0x16, 3, 1, 0]);
        assert_eq!(bytes("<b 0X16>"), [0x16]);
        assert_eq!(bytes("<b 0d 0a 0D 0A>"), b"\r\n\r\n");
        assert_eq!(bytes("<b \t0d\n0a >"), b"\r\n");
        assert_eq!(bytes("<b 0x 16>"), [0x16]);
        // Go strips "0x" and then "0X", each once.
        assert_eq!(bytes("<b 0x0X16>"), [0x16]);
        assert!(err("<b 0x0x16>").contains("invalid hex"));
    }

    #[test]
    fn whitespace_is_free_inside_and_between() {
        let e = ok("  <b 00>\n\t<t>  ");
        assert_eq!(e.segments().len(), 2);
        let e = ok("< r 8 >< rc   1-2 ><t >< c>");
        assert_eq!(e.segments().len(), 4);
        assert_eq!(
            e.segments()[1],
            Segment::Random {
                kind: SizeKind::Letters,
                min: 1,
                max: 2
            }
        );
        assert_eq!(ok("<r\t8>").segments().len(), 1);
    }

    #[test]
    fn sizes_and_bounds() {
        let size = |exp: &str| match ok(exp).segments()[0] {
            Segment::Random { min, max, .. } => (min, max),
            ref other => panic!("{other:?}"),
        };
        assert_eq!(size("<r 0>"), (0, 0));
        assert_eq!(size("<r 007>"), (7, 7));
        assert_eq!(size("<r +7>"), (7, 7));
        assert_eq!(size("<r 0-65535>"), (0, 65535));
        assert_eq!(size("<r 65535>"), (65535, 65535));
        assert!(err("<r 65536>").contains("invalid size in noise exp: 65536"));
        assert!(err("<r 0-65536>").contains("invalid size"));
        assert!(err("<r 40-20>").contains("invalid size"));
        assert!(err("<r -1>").contains("invalid size"));
        assert!(err("<r -1-5>").contains("invalid size"));
        assert!(err("<r -9--3>").contains("invalid size"));
        assert!(err("<r 99999999999999999999>").contains("invalid range string"));
        assert!(err("<r 1 - 5>").contains("invalid range string"));
        assert!(err("<r 5-x>").contains("invalid range string"));
        assert!(err("<r 5-10-15>").contains("invalid range string"));
        assert!(err("<r x>").contains("invalid range string: x"));
    }

    #[test]
    fn rejects_like_go() {
        assert_eq!(err("<x 1>"), "unknown <x> in noise exp");
        assert_eq!(err("<b>"), "empty bytes in noise exp");
        assert_eq!(err("<b 0x>"), "empty bytes in noise exp");
        assert!(err("<b zz>").contains("invalid hex in noise exp: zz"));
        assert!(err("<b 0d0>").contains("invalid hex"));
        assert_eq!(err("<r>"), "<r> in noise exp needs a size");
        assert_eq!(err("<rc>"), "<rc> in noise exp needs a size");
        assert_eq!(err("<rd >"), "<rd> in noise exp needs a size");
        assert_eq!(err("<t 5>"), "<t> in noise exp takes no argument");
        assert_eq!(err("<c 1>"), "<c> in noise exp takes no argument");
        assert_eq!(err("<n 5>"), "<n> in noise exp takes no argument");
        assert_eq!(err("garbage<t>"), "invalid noise exp near garbage");
        assert_eq!(err("<t> tail"), "invalid noise exp near  tail");
        assert_eq!(err("<t><b>"), "empty bytes in noise exp");
        assert_eq!(err(""), "empty noise exp: ");
        assert_eq!(err("   "), "empty noise exp:    ");
        assert_eq!(err("plain"), "invalid noise exp near plain");
    }

    #[test]
    fn tags_are_lowercase_only() {
        // Go's pattern is `[a-z]+`: an upper-case tag is not a tag at all.
        assert!(err("<T>").contains("invalid noise exp near"));
        assert!(err("<B 00>").contains("invalid noise exp near"));
        assert!(err("<t><R 4>").contains("invalid noise exp near"));
        // Hex digits and "0X" are case-insensitive.
        assert_eq!(
            ok("<b AbCd>").segments()[0],
            Segment::Bytes(vec![0xab, 0xcd])
        );
    }

    #[test]
    fn nested_and_unterminated() {
        assert!(err("<t").contains("invalid noise exp near <t"));
        assert!(err("<").contains("invalid noise exp near <"));
        assert!(err("<>").contains("invalid noise exp near <>"));
        assert!(err("< >").contains("invalid noise exp near"));
        assert!(err("<t><").contains("invalid noise exp near <"));
        assert!(err("<t> <b 00").contains("invalid noise exp near"));
        assert!(err("<<t>").contains("invalid noise exp near <"));
        assert!(err("<t>>").contains("invalid noise exp near >"));
        assert!(err("<r5>").contains("invalid noise exp near <r5>"));
        assert!(err("<1>").contains("invalid noise exp near"));
        // The argument runs to the first '>', so a nested tag is a bad hex.
        assert!(err("<b <t>>").contains("invalid hex in noise exp: <t"));
        assert!(err("<r <t>>").contains("invalid range string: <t"));
        // An unterminated tag before a good one is garbage before it.
        assert!(err("<b <t>").contains("invalid hex"));
        assert!(err("<x<t>").contains("invalid noise exp near <x"));
        // Non-ASCII text between tags is garbage, not a panic.
        assert!(err("<t>é<t>").contains("invalid noise exp near é"));
        assert!(err("é<t").contains("invalid noise exp near"));
    }

    #[test]
    fn deterministic_generation() {
        let e = ok("<b 0d0a><t><c><n><r 3><rd 4><rc 5>");
        let mut rng = seq();
        let out = e.generate(&mut rng, 0x0102_0304);
        let mut want = vec![0x0d, 0x0a, 1, 2, 3, 4, 0, 0, 0, 1];
        want.extend(0..8); // <n>
        want.extend(8..11); // <r 3>: fixed size, no size draw
        want.extend((11..15).map(|b: u8| b'0' + b % 10)); // <rd 4>
        want.extend((15..20).map(|b: u8| LETTERS[usize::from(b) % 52])); // <rc 5>
        assert_eq!(out, want);
    }

    #[test]
    fn digits_and_letters_are_in_their_alphabets() {
        let e = ok("<rd 200><rc 200>");
        let mut rng = seq();
        let out = e.generate(&mut rng, 0);
        assert_eq!(out.len(), 400);
        assert!(out[..200].iter().all(u8::is_ascii_digit));
        assert!(out[200..].iter().all(u8::is_ascii_alphabetic));
        // All 52 letters are reachable.
        let mut seen = [false; 128];
        for b in &out[200..] {
            seen[usize::from(*b)] = true;
        }
        assert!(seen[usize::from(b'a')] && seen[usize::from(b'Z')]);
    }

    #[test]
    fn variable_size_is_inclusive_and_drawn_per_send() {
        let e = ok("<r 2-4>");
        let mut lens = std::collections::BTreeSet::new();
        // rng answering the size draw with 0, 1, 2 and then padding.
        for draw in 0u8..3 {
            let mut first = true;
            let mut rng = |buf: &mut [u8]| {
                if first {
                    buf.fill(0);
                    buf[0] = draw;
                    first = false;
                } else {
                    buf.fill(0xaa);
                }
            };
            lens.insert(e.generate(&mut rng, 0).len());
        }
        assert_eq!(lens.into_iter().collect::<Vec<_>>(), [2, 3, 4]);
        // A real spread of draws never leaves 2..=4.
        let mut rng = seq();
        for _ in 0..200 {
            assert!((2..=4).contains(&e.generate(&mut rng, 0).len()));
        }
    }

    #[test]
    fn size_zero_is_empty() {
        let e = ok("<r 0>");
        assert!(e.generate(&mut seq(), 0).is_empty());
        let e = ok("<b 01><rc 0><rd 0-0><b 02>");
        assert_eq!(e.generate(&mut seq(), 0), [1, 2]);
    }

    #[test]
    fn counter_increments_across_sends_and_wraps() {
        let e = ok("<c>");
        let mut rng = seq();
        assert_eq!(e.generate(&mut rng, 0), [0, 0, 0, 1]);
        assert_eq!(e.generate(&mut rng, 0), [0, 0, 0, 2]);
        let two = ok("<c><c>");
        assert_eq!(two.generate(&mut rng, 0), [0, 0, 0, 1, 0, 0, 0, 2]);
        // A shared counter is advanced by every expression using it.
        let shared = AtomicU32::new(u32::MAX - 1);
        assert_eq!(
            e.generate_with(&shared, &mut rng, 0),
            [0xff, 0xff, 0xff, 0xff]
        );
        assert_eq!(e.generate_with(&shared, &mut rng, 0), [0, 0, 0, 0]);
        assert_eq!(e.generate_with(&shared, &mut rng, 0), [0, 0, 0, 1]);
        // `Clone` keeps the value, then they diverge.
        let c = e.clone();
        assert_eq!(e.generate(&mut rng, 0), [0, 0, 0, 3]);
        assert_eq!(c.generate(&mut rng, 0), [0, 0, 0, 3]);
    }

    #[test]
    fn timestamp_is_big_endian_and_fresh() {
        let e = ok("<t>");
        assert_eq!(
            e.generate(&mut seq(), 0xdead_beef),
            [0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(e.generate(&mut seq(), 1), [0, 0, 0, 1]);
    }

    #[test]
    fn display_round_trips() {
        let e = ok("<b 0x0d0a><t><r 24><rc 20-40><rd 8><c><n>");
        let again = ok(&e.to_string());
        assert_eq!(e.segments(), again.segments());
    }
}
