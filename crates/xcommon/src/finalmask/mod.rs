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

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ipnet::IpNet;
use serde::Deserialize;

macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::finalmask::Error::new(format!($($arg)*)))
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
pub struct Error(String);

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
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
        std::io::Error::new(std::io::ErrorKind::InvalidData, e.0)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// AES-128 block encryption with a fixed key (for `xmc`'s CFB8).
pub trait BlockCipher: Send + Sync {
    fn encrypt_block(&self, block: &mut [u8; 16]);
}

/// AES-128-GCM with a fixed key (for `mkcp-aes128gcm`).
pub trait Aead: Send + Sync {
    /// Encrypts `buf` in place and appends the 16-byte tag.
    fn seal(&self, nonce: &[u8; 12], buf: &mut Vec<u8>);
    /// Checks and removes the tag, then decrypts `buf` in place.
    fn open(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> bool;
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

/// Uniform enough in `0..bound` (modulo, as Xray's `rand.Intn` users here do
/// not need more); `0` for a bound of 0 or 1.
pub(crate) fn rand_below(c: CryptoRef, bound: usize) -> usize {
    if bound <= 1 {
        return 0;
    }
    (rand_u64(c) % bound as u64) as usize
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

/// `len` random bytes, each mapped into `min_b..=max_b`.
pub fn fill_random_bytes(c: CryptoRef, len: usize, min_b: u8, max_b: u8) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let mut out = vec![0u8; len];
    c.fill(&mut out);
    if min_b > 0 || max_b < 255 {
        let lo = u16::from(min_b.min(max_b));
        let hi = u16::from(min_b.max(max_b));
        let span = (hi - lo) + 1;
        for b in &mut out {
            *b = (lo + (u16::from(*b) % span)) as u8;
        }
    }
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
}
