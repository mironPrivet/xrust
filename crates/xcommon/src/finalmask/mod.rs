//! `finalmask` traffic masks shared by xrust and crust.
//!
//! The JSON schema is Xray's `streamSettings.finalmask` (`tcp[]` / `udp[]`,
//! each `{ "type": ..., "settings": ... }`); crust reads the same object from
//! its YAML. What is here is the part both cores need byte for byte:
//!
//! - settings parsing for every mask, from a `serde_json::Value`;
//! - [`tcp`]: the TCP masks other than `fragment` (`noise`, `header-custom`,
//!   `header/http`, `header/dns`, `filter`, `sudoku`, `realm`, `xmc`) as a
//!   sans-IO session: preamble segments, write encoding, read decoding;
//! - [`udp`]: the per-datagram UDP layers (`filter`, `noise`,
//!   `header-custom`, `header-*`, `mkcp-*`, `sudoku`, `xdns`, `xicmp`,
//!   `realm`, `xmc`).
//!
//! Each core keeps its own I/O around these: the async stream wrapper and the
//! `fragment` writer for TCP, the UDP socket (quinn in xrust, quiche in crust)
//! with `salamander`/Gecko and `udphop` for UDP.
//!
//! Crypto comes in through [`Crypto`], so the crate links no crypto backend:
//! xrust implements it on aws-lc, crust on RustCrypto and `rand`.
//!
//! Several masks are xrust's own and do not exist in Go Xray (TCP `noise`,
//! `header/http`, `header/dns`, `realm`); several others are simplified
//! relative to Go (`xmc`, `xdns`, `xicmp`, `realm`, TCP `header-custom`).
//! The two cores agree with each other; agreement with Go is only claimed
//! where a module says so.

use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ipnet::IpNet;
use serde::Deserialize;

macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::finalmask::Error::from_args(format_args!($($arg)*)))
    };
}

macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            bail!($($arg)*);
        }
    };
}

mod go_rand;
pub mod header_custom;
pub mod header_custom_tcp;
pub mod noise_exp;
pub mod params;
pub mod proxy_protocol;
pub mod realm;
pub mod sudoku;
pub mod tcp;
pub mod udp;
pub mod xmc;

/// A mask that could not be configured or a packet that does not decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(Cow<'static, str>);

impl Error {
    #[cold]
    #[inline(never)]
    pub fn new(message: impl Into<Cow<'static, str>>) -> Self {
        Self(message.into())
    }

    #[cold]
    #[inline(never)]
    pub const fn from_static(message: &'static str) -> Self {
        Self(Cow::Borrowed(message))
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn from_args(args: fmt::Arguments<'_>) -> Self {
        match args.as_str() {
            Some(s) => Self(Cow::Borrowed(s)),
            None => Self(Cow::Owned(args.to_string())),
        }
    }
}

impl From<String> for Error {
    #[cold]
    #[inline(never)]
    fn from(s: String) -> Self {
        Self(Cow::Owned(s))
    }
}

impl From<&'static str> for Error {
    #[cold]
    #[inline(never)]
    fn from(s: &'static str) -> Self {
        Self(Cow::Borrowed(s))
    }
}

impl From<Cow<'static, str>> for Error {
    #[cold]
    #[inline(never)]
    fn from(s: Cow<'static, str>) -> Self {
        Self(s)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<Error> for std::io::Error {
    fn from(e: Error) -> Self {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// AES-128 block encryption with a fixed key (for `xmc`'s CFB8).
pub trait BlockCipher: Send + Sync {
    fn encrypt_block(&self, block: &mut [u8; 16]);

    /// Applies CFB-8 in place, updating `iv` to the next 16-byte feedback register.
    fn cfb8_apply(&self, iv: &mut [u8; 16], data: &mut [u8], encrypt: bool) {
        if data.is_empty() {
            return;
        }
        let mut window = [0u8; 32];
        window[..16].copy_from_slice(iv);
        let mut pos = 0usize;
        if encrypt {
            for b in data.iter_mut() {
                let mut block: [u8; 16] = window[pos..pos + 16].try_into().unwrap();
                self.encrypt_block(&mut block);
                let out = *b ^ block[0];
                *b = out;
                window[pos + 16] = out;
                pos += 1;
                if pos == 16 {
                    window.copy_within(16..32, 0);
                    pos = 0;
                }
            }
        } else {
            for b in data.iter_mut() {
                let mut block: [u8; 16] = window[pos..pos + 16].try_into().unwrap();
                self.encrypt_block(&mut block);
                let inp = *b;
                *b = inp ^ block[0];
                window[pos + 16] = inp;
                pos += 1;
                if pos == 16 {
                    window.copy_within(16..32, 0);
                    pos = 0;
                }
            }
        }
        iv.copy_from_slice(&window[pos..pos + 16]);
    }
}

/// AES-128-GCM with a fixed key (for `mkcp-aes128gcm`).
pub trait Aead: Send + Sync {
    /// Encrypts `buf` in place and appends the 16-byte tag.
    fn seal(&self, nonce: &[u8; 12], buf: &mut Vec<u8>);
    /// Checks and removes the tag, then decrypts `buf` in place.
    fn open(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> bool;

    /// Encrypts `in_out` in place and returns the 16-byte authentication tag.
    /// Implementors with a slice-based AEAD API should override this to avoid
    /// copying into a temporary `Vec`.
    fn seal_slice(&self, nonce: &[u8; 12], in_out: &mut [u8]) -> [u8; 16] {
        let mut tmp = Vec::with_capacity(in_out.len() + 16);
        tmp.extend_from_slice(in_out);
        self.seal(nonce, &mut tmp);
        let len = in_out.len();
        in_out.copy_from_slice(&tmp[..len]);
        tmp[len..len + 16].try_into().unwrap()
    }

    /// Checks the trailing 16-byte tag in `in_out`, decrypts in place, and
    /// returns the plaintext length (`in_out.len() - 16`) on success.
    fn open_slice(&self, nonce: &[u8; 12], in_out: &mut [u8]) -> Option<usize> {
        if in_out.len() < 16 {
            return None;
        }
        let mut tmp = in_out.to_vec();
        if !self.open(nonce, &mut tmp) {
            return None;
        }
        let len = tmp.len();
        in_out[..len].copy_from_slice(&tmp);
        Some(len)
    }
}

/// The crypto a core lends the masks.
pub trait Crypto: Send + Sync + fmt::Debug {
    /// Fills `buf` from a CSPRNG.
    fn fill(&self, buf: &mut [u8]);
    /// SHA-256 of the concatenated `parts`.
    fn sha256(&self, parts: &[&[u8]]) -> [u8; 32];
    fn aes128(&self, key: &[u8; 16]) -> Box<dyn BlockCipher>;
    fn aes128_gcm(&self, key: &[u8; 16]) -> Arc<dyn Aead>;
}

/// How masks reach the core's crypto.
pub type CryptoRef = &'static dyn Crypto;

pub(crate) fn rand_u64(c: CryptoRef) -> u64 {
    let mut bytes = [0; 8];
    c.fill(&mut bytes);
    u64::from_ne_bytes(bytes)
}

/// Xray's `Int32Range`: a number, `"1000"` or `"100-1000"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub from: u32,
    pub to: u32,
}

impl Range {
    pub fn random(self, c: CryptoRef) -> usize {
        let span = u64::from(self.to.saturating_sub(self.from)) + 1;
        let mut bytes = [0; 4];
        c.fill(&mut bytes);
        (u64::from(self.from) + u64::from(u32::from_ne_bytes(bytes)) % span) as usize
    }
}

impl<'de> Deserialize<'de> for Range {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(input)?;
        let parsed = match &value {
            serde_json::Value::Number(number) => number
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .map(|n| (n, n)),
            serde_json::Value::String(text) if text.is_empty() => Some((0, 0)),
            serde_json::Value::String(text) => {
                let (from, to) = text.split_once('-').unwrap_or((text, text));
                from.trim().parse().ok().zip(to.trim().parse().ok())
            }
            _ => None,
        };
        let (a, b) = parsed.ok_or_else(|| serde::de::Error::custom("invalid range"))?;
        Ok(Self {
            from: a.min(b),
            to: a.max(b),
        })
    }
}

/// Deserializes `settings`, treating `null` as all defaults.
pub(crate) fn settings<T>(kind: &str, value: &serde_json::Value) -> Result<T>
where
    T: Default + for<'de> Deserialize<'de>,
{
    if value.is_null() {
        return Ok(T::default());
    }
    T::deserialize(value).map_err(|e| Error::new(format!("unsupported {kind} settings: {e}")))
}

/// Like [`settings`], for masks without usable defaults.
pub(crate) fn required_settings<T>(kind: &str, value: &serde_json::Value) -> Result<T>
where
    T: for<'de> Deserialize<'de>,
{
    T::deserialize(value).map_err(|e| Error::new(format!("unsupported {kind} settings: {e}")))
}

/// An IP or CIDR.
pub fn parse_ip_net(text: &str) -> Result<IpNet> {
    if let Ok(net) = text.parse::<IpNet>() {
        return Ok(net);
    }
    match text.parse::<IpAddr>() {
        Ok(ip) => Ok(IpNet::from(ip)),
        Err(_) => bail!("invalid IP/CIDR in finalmask filter: {text:?}"),
    }
}

/// A `packet` with its `type` (`array`/`str`/`hex`/`base64`/`rand`).
pub fn parse_packet_bytes(kind: &str, value: &serde_json::Value) -> Result<Vec<u8>> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    let text = || match value.as_str() {
        Some(s) => Ok(s.trim()),
        None => Err(Error::new(format!(
            "packet type={kind} expects a JSON string"
        ))),
    };
    match kind.to_ascii_lowercase().as_str() {
        "" | "array" => {
            if let Some(s) = value.as_str() {
                return Ok(s.as_bytes().to_vec());
            }
            let Some(arr) = value.as_array() else {
                bail!("expected byte array for finalmask packet");
            };
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                match v.as_u64() {
                    Some(n) if n <= 255 => out.push(n as u8),
                    _ => bail!("packet array elements must be bytes"),
                }
            }
            Ok(out)
        }
        "str" => match value.as_str() {
            Some(s) => Ok(s.as_bytes().to_vec()),
            None => bail!("packet type=str expects a JSON string"),
        },
        "hex" => {
            let s = text()?;
            ensure!(s.len() % 2 == 0, "hex packet must have even length");
            (0..s.len())
                .step_by(2)
                .map(|i| {
                    s.get(i..i + 2)
                        .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                        .ok_or_else(|| Error::new("invalid hex packet in finalmask"))
                })
                .collect()
        }
        "base64" => {
            let s = text()?;
            STANDARD
                .decode(s)
                .or_else(|_| URL_SAFE_NO_PAD.decode(s))
                .map_err(|_| Error::new("invalid base64 packet in finalmask"))
        }
        "rand" => Ok(Vec::new()),
        other => bail!("unsupported finalmask packet type {other:?}"),
    }
}

/// `randRange` as a byte range; all bytes when absent.
pub(crate) fn byte_range(range: Option<Range>, what: &str) -> Result<(u8, u8)> {
    match range {
        Some(r) => {
            ensure!(r.from <= 255 && r.to <= 255, "invalid {what} randRange");
            Ok((r.from as u8, r.to as u8))
        }
        None => Ok((0, 255)),
    }
}

/// Go's `RandBytesBetween` mapping of random bytes into `min_b..=max_b`,
/// using bit-exact Barrett reduction (zero runtime divisions).
#[inline]
pub(crate) fn map_to_byte_range(buf: &mut [u8], min_b: u8, max_b: u8) {
    if min_b == 0 && max_b == 255 {
        return;
    }
    let lo = min_b.min(max_b);
    let hi = min_b.max(max_b);
    let span = u32::from(hi - lo) + 1;
    if span == 1 {
        buf.fill(lo);
        return;
    }
    if span.is_power_of_two() {
        let mask = (span - 1) as u8;
        for b in buf {
            *b = lo + (*b & mask);
        }
        return;
    }
    // Exact Barrett reduction for all x in 0..=255 and span in 2..=255:
    // recip = ceil(2^16 / span); x * recip >> 16 == x / span identically.
    let recip = (1u32 << 16).div_ceil(span);
    for b in buf {
        let x = u32::from(*b);
        let q = (x * recip) >> 16;
        *b = lo + (x - q * span) as u8;
    }
}

/// `len` random bytes, each mapped into `min_b..=max_b`.
pub fn fill_random_bytes(c: CryptoRef, len: usize, min_b: u8, max_b: u8) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let mut out = vec![0u8; len];
    c.fill(&mut out);
    map_to_byte_range(&mut out, min_b, max_b);
    out
}

/// `filter`: `blockedSourceIPs` / `allowedSourceIPs`.
#[derive(Clone, Debug, Default)]
pub struct FilterMask {
    pub blocked: Vec<IpNet>,
    pub allowed: Vec<IpNet>,
}

#[derive(Default, Deserialize)]
struct FilterSettings {
    #[serde(default, rename = "blockedSourceIPs")]
    blocked_source_ips: Vec<String>,
    #[serde(default, rename = "allowedSourceIPs")]
    allowed_source_ips: Vec<String>,
}

impl FilterMask {
    pub fn from_value(value: &serde_json::Value) -> Result<Self> {
        let settings: FilterSettings = self::settings("filter", value)?;
        let parse = |list: &[String]| list.iter().map(|s| parse_ip_net(s)).collect::<Result<_>>();
        Ok(Self {
            blocked: parse(&settings.blocked_source_ips)?,
            allowed: parse(&settings.allowed_source_ips)?,
        })
    }

    pub fn permits(&self, ip: IpAddr) -> bool {
        if self.blocked.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        self.allowed.is_empty() || self.allowed.iter().any(|net| net.contains(&ip))
    }
}

/// A UUID in its hyphenated or simple form.
pub(crate) fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let hex: Vec<u8> = text.bytes().filter(|&b| b != b'-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, pair) in hex.chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod test_crypto {
    //! A deterministic stand-in for the cores' crypto, good enough to check
    //! that both directions of every codec agree. SHA-256 is real (the
    //! tables and keys derive from it); the block cipher is a keyed mixer,
    //! not AES, so wire bytes here are not what the cores produce.

    use super::{Aead, BlockCipher, Crypto};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    fn sha(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    #[derive(Debug)]
    pub struct TestCrypto(AtomicU64);

    pub static CRYPTO: TestCrypto = TestCrypto(AtomicU64::new(0x9e37_79b9_7f4a_7c15));

    impl Crypto for TestCrypto {
        fn fill(&self, buf: &mut [u8]) {
            for b in buf {
                let mut z = self.0.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *b = (z ^ (z >> 31)) as u8;
            }
        }

        fn sha256(&self, parts: &[&[u8]]) -> [u8; 32] {
            sha(&parts.concat())
        }

        fn aes128(&self, key: &[u8; 16]) -> Box<dyn BlockCipher> {
            Box::new(Mixer(*key))
        }

        fn aes128_gcm(&self, key: &[u8; 16]) -> Arc<dyn Aead> {
            Arc::new(Mixer(*key))
        }
    }

    struct Mixer([u8; 16]);

    impl BlockCipher for Mixer {
        fn encrypt_block(&self, block: &mut [u8; 16]) {
            let digest = sha(&[&self.0[..], &block[..]].concat());
            block.copy_from_slice(&digest[..16]);
        }
    }

    impl Aead for Mixer {
        fn seal(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) {
            let tag = sha(&[&self.0[..], nonce, buf].concat());
            buf.extend_from_slice(&tag[..16]);
        }

        fn open(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> bool {
            if buf.len() < 16 {
                return false;
            }
            let body = buf.len() - 16;
            let tag = sha(&[&self.0[..], nonce, &buf[..body]].concat());
            let ok = tag[..16] == buf[body..];
            buf.truncate(body);
            ok
        }

        fn seal_slice(&self, nonce: &[u8; 12], in_out: &mut [u8]) -> [u8; 16] {
            let tag = sha(&[&self.0[..], nonce, in_out].concat());
            tag[..16].try_into().unwrap()
        }

        fn open_slice(&self, nonce: &[u8; 12], in_out: &mut [u8]) -> Option<usize> {
            if in_out.len() < 16 {
                return None;
            }
            let body = in_out.len() - 16;
            let tag = sha(&[&self.0[..], nonce, &in_out[..body]].concat());
            (tag[..16] == in_out[body..]).then_some(body)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_parse_like_xray() {
        let r: Range = serde_json::from_value(serde_json::json!("20-10")).unwrap();
        assert_eq!(r, Range { from: 10, to: 20 });
        let r: Range = serde_json::from_value(serde_json::json!(7)).unwrap();
        assert_eq!(r, Range { from: 7, to: 7 });
        let r: Range = serde_json::from_value(serde_json::json!("")).unwrap();
        assert_eq!(r, Range::default());
        assert!(serde_json::from_value::<Range>(serde_json::json!("x")).is_err());
    }

    #[test]
    fn packets_of_every_type() {
        let v = |j| parse_packet_bytes("", &j).unwrap();
        assert_eq!(v(serde_json::json!([1, 2, 255])), [1, 2, 255]);
        assert_eq!(v(serde_json::json!("ab")), b"ab");
        assert_eq!(
            parse_packet_bytes("hex", &serde_json::json!("dEad")).unwrap(),
            [0xde, 0xad]
        );
        assert_eq!(
            parse_packet_bytes("base64", &serde_json::json!("aGk=")).unwrap(),
            b"hi"
        );
        assert!(parse_packet_bytes("hex", &serde_json::json!("abc")).is_err());
        assert!(parse_packet_bytes("hex", &serde_json::json!("zz")).is_err());
        assert!(parse_packet_bytes("", &serde_json::json!([256])).is_err());
        assert!(parse_packet_bytes("lua", &serde_json::json!("x")).is_err());
    }

    #[test]
    fn filter_blocks_then_allows() {
        let f = FilterMask::from_value(&serde_json::json!({
            "blockedSourceIPs": ["10.0.0.1"], "allowedSourceIPs": ["10.0.0.0/8"]
        }))
        .unwrap();
        assert!(!f.permits("10.0.0.1".parse().unwrap()));
        assert!(f.permits("10.2.0.1".parse().unwrap()));
        assert!(!f.permits("192.0.2.1".parse().unwrap()));
        assert!(FilterMask::from_value(&serde_json::json!({"allowedSourceIPs": ["x"]})).is_err());
    }

    #[test]
    fn uuids_parse() {
        let u = parse_uuid("550e8400-e29b-41d4-a716-446655440000").unwrap();
        assert_eq!(u[0], 0x55);
        assert_eq!(u[15], 0x00);
        assert!(parse_uuid("550e8400").is_none());
    }

    #[test]
    fn map_to_byte_range_matches_exact_modulo_for_all_pairs() {
        for lo in 0u8..=255 {
            for hi in lo..=255 {
                let mut got: Vec<u8> = (0u8..=255).collect();
                map_to_byte_range(&mut got, lo, hi);
                let span = u16::from(hi - lo) + 1;
                for (x, &v) in got.iter().enumerate() {
                    let expected = (u16::from(lo) + (x as u16 % span)) as u8;
                    assert_eq!(v, expected, "lo={lo}, hi={hi}, x={x}");
                }
            }
        }
    }
}
