//! Xray-compatible CLI utility subcommands (`uuid`, `x25519`, `wg`, `mldsa65`,
//! `mlkem768`, `ed25519`, `vlessenc`, `base64`, `convert`, `help`), JSONC stripping,
//! and multi-file JSON config merging (`-c` repeated, `-confdir`).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail, ensure};
use aws_lc_rs::{
    agreement, digest, rand,
    signature::{Ed25519KeyPair, KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair},
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use prost::Message;
use serde_json::{Map, Value, json};
use uuid::Uuid;

/// Restore the default `SIGPIPE` disposition for short-lived CLI output.
///
/// Rust ignores `SIGPIPE` by default, so `println!` panics when the reader
/// closes the pipe (`xrust version | head -n 1`). Xray (Go) exits with
/// `SIGPIPE` instead, and RemnaNode's `init-env.sh` reads only the first line
/// of `xrust version`. The long-running daemon keeps the ignored disposition:
/// a lost log consumer must not tear down established tunnels.
#[cfg(unix)]
pub fn allow_sigpipe() {
    // SAFETY: setting a disposition to the default handler before any worker
    // threads exist; no handler state is installed or shared.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
pub fn allow_sigpipe() {}

pub fn print_help_for(topic: Option<&str>) {
    match topic {
        None | Some("") => {
            println!(
                "{} ({})\n\
                 {}\n\
                 \txrust [--lang <en|ru>] [run] [-c config.json ...] [-confdir dir] [-format json] [-test] [-dump]\n\
                 \txrust check [--strict [--json]] [-c config.json ...] [-confdir dir]\n\
                 \txrust doctor [--config PATH] [--json] [--lang en|ru]\n\
                 \txrust probe <host:port> [--sni NAME] [--timeout SEC] [--json] [--lang en|ru]\n\
                 \txrust bench [--suite all|tcp|vless|ss2022] [--bytes <MiB>] [--concurrency <N>] [--json]\n\
                 \txrust version\n\
                 \txrust api <command> [arguments]\n\
                 \txrust tls <command> [arguments]\n\
                 \txrust uuid [-i <input>]\n\
                 \txrust x25519 [-i <private_key>] [--std-encoding]\n\
                 \txrust wg [-i <private_key>]\n\
                 \txrust ed25519 [-i <private_key>] [--std-encoding] [--hex]\n\
                 \txrust mldsa65 [-i <seed>]\n\
                 \txrust mlkem768 [-i <seed>]\n\
                 \txrust vlessenc\n\
                 \txrust base64 <encode|decode> [arguments]\n\
                 \txrust convert <json|pb|merge> [arguments]\n\
                 \txrust help [command]",
                crate::version::short(),
                crate::i18n::t(crate::i18n::Msg::HelpRustNativeCore),
                crate::i18n::t(crate::i18n::Msg::HelpUsageHeader)
            );
        }
        Some("api") => println!("{}", crate::cli_api::api_help(None)),
        Some("tls") => println!("{}", crate::cli_tls::tls_help(None)),
        Some("mlkem768") => println!(
            "usage: xrust mlkem768 [-i \"seed (base64.RawURLEncoding)\"]\n\n\
             Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)."
        ),
        Some("ed25519") => println!(
            "usage: xrust ed25519 [-i <seed_or_key>] [--std-encoding] [--hex]\n\n\
             Generate an Ed25519 signing key pair (or derive public key from a 32-byte seed)."
        ),
        Some("base64") => println!("{}", base64_help()),
        Some("convert") => println!("{}", convert_help()),
        Some("doctor") => println!("{}", crate::doctor::doctor_help()),
        Some("probe") => println!("{}", crate::doctor::probe_help()),
        Some("bench") => println!("{}", crate::bench::bench_help()),
        Some(other) => {
            println!("{}", crate::i18n::unknown_help_topic(other));
        }
    }
}

/// Generates a random UUIDv4, or Xray-compatible UUIDv5 from `input` (<= 30 bytes).
pub fn generate_uuid(input: Option<&str>) -> Result<Uuid> {
    let Some(text) = input.filter(|s| !s.is_empty()) else {
        return Ok(Uuid::new_v4());
    };
    if let Ok(parsed) = Uuid::parse_str(text) {
        return Ok(parsed);
    }
    ensure!(text.len() <= 30, "Input must be within 30 bytes.");
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(&[0u8; 16]);
    ctx.update(text.as_bytes());
    let sum = ctx.finish();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&sum.as_ref()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Uuid::from_bytes(bytes))
}

pub fn run_uuid(args: &[String]) -> Result<()> {
    let mut input: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--i" => {
                i += 1;
                input = Some(args.get(i).context("missing value for -i")?.as_str());
            }
            arg if arg.starts_with("-i=") => {
                input = Some(&arg[3..]);
            }
            other => bail!("unsupported uuid argument: {other}"),
        }
        i += 1;
    }
    println!("{}", generate_uuid(input)?);
    Ok(())
}

pub struct X25519Keypair {
    pub private_key: String,
    pub public_key: String,
    pub hash32: String,
}

pub fn generate_x25519(input: Option<&str>, std_encoding: bool) -> Result<X25519Keypair> {
    let mut private = [0u8; 32];
    if let Some(encoded) = input.filter(|s| !s.is_empty()) {
        let decoded = if std_encoding {
            STANDARD.decode(encoded)
        } else {
            URL_SAFE_NO_PAD.decode(encoded)
        }
        .context("Invalid X25519 private key encoding.")?;
        ensure!(decoded.len() == 32, "Invalid length of X25519 private key.");
        private.copy_from_slice(&decoded);
    } else {
        rand::fill(&mut private).map_err(|_| anyhow!("CSPRNG failed"))?;
    }
    // Clamp per RFC 7748 / Xray curve25519.go.
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;

    let key = agreement::PrivateKey::from_private_key(&agreement::X25519, &private)
        .map_err(|_| anyhow!("invalid X25519 private key"))?;
    let public = key
        .compute_public_key()
        .map_err(|_| anyhow!("X25519 public key derivation failed"))?;
    let hash32 = blake3::hash(public.as_ref());

    let encode = |bytes: &[u8]| {
        if std_encoding {
            STANDARD.encode(bytes)
        } else {
            URL_SAFE_NO_PAD.encode(bytes)
        }
    };
    Ok(X25519Keypair {
        private_key: encode(&private),
        public_key: encode(public.as_ref()),
        hash32: encode(hash32.as_bytes()),
    })
}

pub fn run_x25519(args: &[String], force_std: bool) -> Result<()> {
    let mut input: Option<&str> = None;
    let mut std_encoding = force_std;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--i" => {
                i += 1;
                input = Some(args.get(i).context("missing value for -i")?.as_str());
            }
            arg if arg.starts_with("-i=") => {
                input = Some(&arg[3..]);
            }
            "--std-encoding" | "-std-encoding" => {
                std_encoding = true;
            }
            other => bail!("unsupported x25519 argument: {other}"),
        }
        i += 1;
    }
    let pair = generate_x25519(input, std_encoding)?;
    println!("PrivateKey: {}", pair.private_key);
    println!("Password (PublicKey): {}", pair.public_key);
    println!("Hash32: {}", pair.hash32);
    Ok(())
}

pub struct Mldsa65Keypair {
    pub seed: String,
    pub verify: String,
}

pub fn generate_mldsa65(input: Option<&str>) -> Result<Mldsa65Keypair> {
    let mut seed = [0u8; 32];
    if let Some(encoded) = input.filter(|s| !s.is_empty()) {
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded)
            .context("Invalid ML-DSA-65 seed encoding.")?;
        ensure!(decoded.len() == 32, "Invalid length of ML-DSA-65 seed.");
        seed.copy_from_slice(&decoded);
    } else {
        rand::fill(&mut seed).map_err(|_| anyhow!("CSPRNG failed"))?;
    }
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed)
        .map_err(|_| anyhow!("ML-DSA-65 key generation failed"))?;
    Ok(Mldsa65Keypair {
        seed: URL_SAFE_NO_PAD.encode(seed),
        verify: URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
    })
}

pub fn run_mldsa65(args: &[String]) -> Result<()> {
    let mut input: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--i" => {
                i += 1;
                input = Some(args.get(i).context("missing value for -i")?.as_str());
            }
            arg if arg.starts_with("-i=") => {
                input = Some(&arg[3..]);
            }
            other => bail!("unsupported mldsa65 argument: {other}"),
        }
        i += 1;
    }
    let pair = generate_mldsa65(input)?;
    println!("Seed: {}", pair.seed);
    println!("Verify: {}", pair.verify);
    Ok(())
}

// ---------------------------------------------------------------------------
// xrust mlkem768
// ---------------------------------------------------------------------------

pub struct Mlkem768Keypair {
    pub seed: String,
    pub client: String,
    pub hash32: String,
}

/// Generates or derives an Xray-compatible ML-KEM-768 key pair (`Seed`, `Client`, `Hash32`).
pub fn generate_mlkem768(input: Option<&str>) -> Result<Mlkem768Keypair> {
    let mut seed = [0u8; 64];
    if let Some(encoded) = input.filter(|s| !s.is_empty()) {
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded)
            .context("Invalid ML-KEM-768 seed encoding.")?;
        ensure!(
            decoded.len() == 64,
            "Invalid length of ML-KEM-768 seed (expected 64 bytes, got {}).",
            decoded.len()
        );
        seed.copy_from_slice(&decoded);
    } else {
        rand::fill(&mut seed).map_err(|_| anyhow!("CSPRNG failed"))?;
    }
    let (pub_key, _dk) = crate::vless_enc::mlkem768_from_seed(&seed)?;
    let hash32 = blake3::hash(&pub_key);
    Ok(Mlkem768Keypair {
        seed: URL_SAFE_NO_PAD.encode(seed),
        client: URL_SAFE_NO_PAD.encode(&pub_key),
        hash32: URL_SAFE_NO_PAD.encode(hash32.as_bytes()),
    })
}

pub fn execute_mlkem768(args: &[String]) -> Result<String> {
    let mut input: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => {
                return Ok(
                    "usage: xrust mlkem768 [-i \"seed (base64.RawURLEncoding)\"]".to_owned(),
                );
            }
            "-i" | "--i" => {
                i += 1;
                input = Some(args.get(i).context("missing value for -i")?.as_str());
            }
            arg if arg.starts_with("-i=") => {
                input = Some(&arg[3..]);
            }
            arg if arg.starts_with("--i=") => {
                input = Some(&arg[4..]);
            }
            other => bail!("unsupported mlkem768 argument: {other}"),
        }
        i += 1;
    }
    let pair = generate_mlkem768(input)?;
    Ok(format!(
        "Seed: {}\nClient: {}\nHash32: {}",
        pair.seed, pair.client, pair.hash32
    ))
}

pub fn run_mlkem768(args: &[String]) -> Result<()> {
    println!("{}", execute_mlkem768(args)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// xrust ed25519
// ---------------------------------------------------------------------------

pub struct Ed25519KeypairOut {
    pub private_key: String,
    pub public_key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEncoding {
    UrlSafeNoPad,
    Standard,
    Hex,
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    ensure!(
        s.len().is_multiple_of(2),
        "hex string must have even length"
    );
    let mut out = Vec::with_capacity(s.len() / 2);
    let (pairs, _) = s.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let hi = (pair[0] as char)
            .to_digit(16)
            .context("invalid hex character")?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .context("invalid hex character")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Generates a random Ed25519 key pair or derives the public key from a 32-byte seed
/// (or 64-byte `seed || pubkey`).
pub fn generate_ed25519(input: Option<&str>, encoding: KeyEncoding) -> Result<Ed25519KeypairOut> {
    let mut seed = [0u8; 32];
    let mut expected_pub: Option<[u8; 32]> = None;
    if let Some(encoded) = input.filter(|s| !s.is_empty()) {
        let decoded = match encoding {
            KeyEncoding::UrlSafeNoPad => URL_SAFE_NO_PAD
                .decode(encoded)
                .or_else(|_| URL_SAFE.decode(encoded))
                .context("Invalid Ed25519 key encoding.")?,
            KeyEncoding::Standard => STANDARD
                .decode(encoded)
                .or_else(|_| STANDARD_NO_PAD.decode(encoded))
                .context("Invalid Ed25519 key encoding.")?,
            KeyEncoding::Hex => decode_hex(encoded).context("Invalid Ed25519 hex key.")?,
        };
        match decoded.len() {
            32 => seed.copy_from_slice(&decoded),
            64 => {
                seed.copy_from_slice(&decoded[..32]);
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&decoded[32..]);
                expected_pub = Some(pk);
            }
            n => bail!("Invalid length of Ed25519 private key (expected 32 or 64 bytes, got {n})."),
        }
    } else {
        rand::fill(&mut seed).map_err(|_| anyhow!("CSPRNG failed"))?;
    }

    let kp = Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| anyhow!("Ed25519 key derivation failed"))?;
    let pub_bytes = kp.public_key().as_ref();
    if let Some(exp) = expected_pub {
        ensure!(
            pub_bytes == exp.as_slice(),
            "64-byte Ed25519 key public half does not match seed"
        );
    }

    let encode = |bytes: &[u8]| match encoding {
        KeyEncoding::UrlSafeNoPad => URL_SAFE_NO_PAD.encode(bytes),
        KeyEncoding::Standard => STANDARD.encode(bytes),
        KeyEncoding::Hex => encode_hex(bytes),
    };
    Ok(Ed25519KeypairOut {
        private_key: encode(&seed),
        public_key: encode(pub_bytes),
    })
}

pub fn execute_ed25519(args: &[String]) -> Result<String> {
    let mut input: Option<&str> = None;
    let mut encoding = KeyEncoding::UrlSafeNoPad;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => {
                return Ok(
                    "usage: xrust ed25519 [-i <seed_or_key>] [--std-encoding] [--hex]".to_owned(),
                );
            }
            "-i" | "--i" => {
                i += 1;
                input = Some(args.get(i).context("missing value for -i")?.as_str());
            }
            arg if arg.starts_with("-i=") => {
                input = Some(&arg[3..]);
            }
            arg if arg.starts_with("--i=") => {
                input = Some(&arg[4..]);
            }
            "--std-encoding" | "-std-encoding" => {
                encoding = KeyEncoding::Standard;
            }
            "--hex" | "-hex" => {
                encoding = KeyEncoding::Hex;
            }
            other => bail!("unsupported ed25519 argument: {other}"),
        }
        i += 1;
    }
    let pair = generate_ed25519(input, encoding)?;
    Ok(format!(
        "PrivateKey: {}\nPublicKey: {}",
        pair.private_key, pair.public_key
    ))
}

pub fn run_ed25519(args: &[String]) -> Result<()> {
    println!("{}", execute_ed25519(args)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// xrust vlessenc
// ---------------------------------------------------------------------------

pub struct VlessEncPairs {
    pub x25519_decryption: String,
    pub x25519_encryption: String,
    pub mlkem768_decryption: String,
    pub mlkem768_encryption: String,
}

pub fn generate_vlessenc() -> Result<VlessEncPairs> {
    let x25519 = generate_x25519(None, false)?;
    let (seed, pq_pub) = crate::vless_enc::generate_mlkem768_seed()?;
    let pq_seed = URL_SAFE_NO_PAD.encode(seed);
    let pq_key = URL_SAFE_NO_PAD.encode(pq_pub);
    Ok(VlessEncPairs {
        x25519_decryption: format!("mlkem768x25519plus.native.600s.{}", x25519.private_key),
        x25519_encryption: format!("mlkem768x25519plus.native.0rtt.{}", x25519.public_key),
        mlkem768_decryption: format!("mlkem768x25519plus.native.600s.{pq_seed}"),
        mlkem768_encryption: format!("mlkem768x25519plus.native.0rtt.{pq_key}"),
    })
}

pub fn run_vlessenc() -> Result<()> {
    let pairs = generate_vlessenc()?;
    println!(
        "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway.\n"
    );
    println!(
        "Authentication: X25519, not Post-Quantum\n\"decryption\": \"{}\"\n\"encryption\": \"{}\"\n",
        pairs.x25519_decryption, pairs.x25519_encryption
    );
    println!(
        "Authentication: ML-KEM-768, Post-Quantum\n\"decryption\": \"{}\"\n\"encryption\": \"{}\"",
        pairs.mlkem768_decryption, pairs.mlkem768_encryption
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 1952 GZIP + RFC 1951 DEFLATE (zero external crate dependency)
// ---------------------------------------------------------------------------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Encodes `data` into a standard RFC 1952 gzip stream (DEFLATE stored blocks).
pub(crate) fn gzip_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 24);
    // RFC 1952 10-byte header: ID1, ID2, CM=8 (DEFLATE), FLG=0, MTIME=0, XFL=0, OS=255
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);

    if data.is_empty() {
        // Single empty final stored block
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        const MAX_BLOCK: usize = 65_535;
        let mut offset = 0usize;
        while offset < data.len() {
            let len = (data.len() - offset).min(MAX_BLOCK);
            let is_final = offset + len == data.len();
            out.push(u8::from(is_final));
            let len_u16 = len as u16;
            out.extend_from_slice(&len_u16.to_le_bytes());
            out.extend_from_slice(&(!len_u16).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + len]);
            offset += len;
        }
    }

    let crc = crc32_ieee(data);
    let isize_val = (data.len() as u32).to_le_bytes();
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize_val);
    out
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure_bits(&mut self, n: u32) -> Result<()> {
        while self.bit_cnt < n {
            ensure!(
                self.pos < self.data.len(),
                "unexpected EOF in deflate stream"
            );
            self.bit_buf |= u64::from(self.data[self.pos]) << self.bit_cnt;
            self.pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_u16_le(&mut self) -> Result<u16> {
        self.align_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_bytes_aligned(&mut self, n: usize) -> Result<Vec<u8>> {
        self.align_byte();
        let mut out = Vec::with_capacity(n);
        while self.bit_cnt >= 8 && out.len() < n {
            out.push((self.bit_buf & 0xff) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
        }
        let rem = n - out.len();
        ensure!(
            self.pos + rem <= self.data.len(),
            "unexpected EOF in deflate stored block"
        );
        out.extend_from_slice(&self.data[self.pos..self.pos + rem]);
        self.pos += rem;
        Ok(out)
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            ensure!(len <= 15, "invalid Huffman code length {len}");
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..=15 {
            offsets[bits] = total;
            total = total
                .checked_add(counts[bits])
                .context("Huffman symbol overflow")?;
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize] as usize;
                offsets[len as usize] += 1;
                symbols[idx] = sym as u16;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for bits in 1..=15 {
            code |= br.read_bits(1)? as i32;
            let count = i32::from(self.counts[bits]);
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        bail!("invalid Huffman code in deflate stream")
    }
}

fn deflate_decode(raw: &[u8]) -> Result<Vec<u8>> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut br = BitReader::new(raw);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_u16_le()?;
                let nlen = br.read_u16_le()?;
                ensure!(len == !nlen, "deflate stored block length mismatch");
                let chunk = br.read_bytes_aligned(usize::from(len))?;
                out.extend_from_slice(&chunk);
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    let mut lit_lens = vec![0u8; 288];
                    lit_lens[0..144].fill(8);
                    lit_lens[144..256].fill(9);
                    lit_lens[256..280].fill(7);
                    lit_lens[280..288].fill(8);
                    let dist_lens = vec![5u8; 32];
                    (
                        HuffmanTree::from_lengths(&lit_lens)?,
                        HuffmanTree::from_lengths(&dist_lens)?,
                    )
                } else {
                    let hlit = br.read_bits(5)? as usize + 257;
                    let hdist = br.read_bits(5)? as usize + 1;
                    let hclen = br.read_bits(4)? as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for idx in 0..hclen {
                        cl_lens[CL_ORDER[idx]] = br.read_bits(3)? as u8;
                    }
                    let cl_tree = HuffmanTree::from_lengths(&cl_lens)?;
                    let mut lengths = Vec::with_capacity(hlit + hdist);
                    while lengths.len() < hlit + hdist {
                        let sym = cl_tree.decode(&mut br)?;
                        match sym {
                            0..=15 => lengths.push(sym as u8),
                            16 => {
                                let prev = *lengths
                                    .last()
                                    .context("deflate repeat code without previous length")?;
                                let rep = br.read_bits(2)? as usize + 3;
                                lengths.resize(lengths.len() + rep, prev);
                            }
                            17 => {
                                let rep = br.read_bits(3)? as usize + 3;
                                lengths.resize(lengths.len() + rep, 0);
                            }
                            18 => {
                                let rep = br.read_bits(7)? as usize + 11;
                                lengths.resize(lengths.len() + rep, 0);
                            }
                            _ => bail!("invalid code-length symbol {sym}"),
                        }
                    }
                    ensure!(
                        lengths.len() == hlit + hdist,
                        "deflate code-length table overflow"
                    );
                    (
                        HuffmanTree::from_lengths(&lengths[..hlit])?,
                        HuffmanTree::from_lengths(&lengths[hlit..])?,
                    )
                };

                loop {
                    let sym = lit_tree.decode(&mut br)?;
                    match sym {
                        0..=255 => out.push(sym as u8),
                        256 => break,
                        257..=285 => {
                            let idx = (sym - 257) as usize;
                            let length = usize::from(LEN_BASE[idx])
                                + br.read_bits(u32::from(LEN_EXTRA[idx]))? as usize;
                            let dsym = dist_tree.decode(&mut br)? as usize;
                            ensure!(dsym < 30, "invalid deflate distance symbol {dsym}");
                            let dist = usize::from(DIST_BASE[dsym])
                                + br.read_bits(u32::from(DIST_EXTRA[dsym]))? as usize;
                            ensure!(
                                dist > 0 && dist <= out.len(),
                                "invalid deflate back-reference distance {dist}"
                            );
                            for _ in 0..length {
                                let b = out[out.len() - dist];
                                out.push(b);
                            }
                        }
                        _ => bail!("invalid deflate literal/length symbol {sym}"),
                    }
                }
            }
            _ => bail!("invalid deflate block type {btype}"),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

/// Decodes a standard RFC 1952 gzip stream (stored, fixed, or dynamic Huffman).
pub(crate) fn gzip_decode(gz: &[u8]) -> Result<Vec<u8>> {
    ensure!(gz.len() >= 18, "gzip data too short");
    ensure!(
        gz[0] == 0x1f && gz[1] == 0x8b && gz[2] == 0x08,
        "invalid gzip header"
    );
    let flg = gz[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        // FEXTRA
        ensure!(pos + 2 <= gz.len(), "truncated gzip FEXTRA");
        let xlen = u16::from_le_bytes([gz[pos], gz[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if flg & 0x08 != 0 {
        // FNAME
        while pos < gz.len() && gz[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x10 != 0 {
        // FCOMMENT
        while pos < gz.len() && gz[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x02 != 0 {
        // FHCRC
        pos += 2;
    }
    ensure!(pos + 8 <= gz.len(), "truncated gzip body");
    let deflate_slice = &gz[pos..gz.len() - 8];
    let trailer = &gz[gz.len() - 8..];
    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);

    let decoded = deflate_decode(deflate_slice)?;
    let actual_crc = crc32_ieee(&decoded);
    ensure!(
        actual_crc == expected_crc,
        "gzip CRC32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
    );
    ensure!(
        (decoded.len() as u32) == expected_isize,
        "gzip ISIZE mismatch"
    );
    Ok(decoded)
}

// ---------------------------------------------------------------------------
// xrust base64
// ---------------------------------------------------------------------------

pub fn base64_help() -> String {
    "\
xrust base64 provides tools to encode and decode Base64 (matching xray base64).

Usage:

\txrust base64 encode [-gzip] [--url|-u] [--raw|--no-pad] [--no-prefix] <input-file | - | stdin:>
\txrust base64 decode [-gzip] [--url|-u] <value | - | stdin:> [output-file]
\txrust base64 -d <value | - | stdin:> [output-file]

Examples:
\txrust base64 encode input.bin
\txrust base64 encode -gzip input.bin
\txrust base64 decode base64:aGVsbG8=
\txrust base64 decode -gzip H4sIAAAAAAAC/8pIzcnJVyjPL8pJAQwAhRFKDQsAAAA= out.bin"
        .to_owned()
}

pub fn base64_encode_bytes(
    data: &[u8],
    gzip: bool,
    url_safe: bool,
    no_pad: bool,
    with_prefix: bool,
) -> String {
    let payload = if gzip {
        gzip_encode(data)
    } else {
        data.to_vec()
    };
    let encoded = match (url_safe, no_pad) {
        (false, false) => STANDARD.encode(&payload),
        (false, true) => STANDARD_NO_PAD.encode(&payload),
        (true, false) => URL_SAFE.encode(&payload),
        (true, true) => URL_SAFE_NO_PAD.encode(&payload),
    };
    if with_prefix {
        if gzip {
            format!("base64+gzip:{encoded}")
        } else {
            format!("base64:{encoded}")
        }
    } else {
        encoded
    }
}

pub fn base64_decode_str(input: &str, force_gzip: bool, prefer_url: bool) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    let (body, use_gzip) = if let Some(rest) = trimmed.strip_prefix("base64+gzip:") {
        (rest.trim(), true)
    } else if let Some(rest) = trimmed.strip_prefix("base64:") {
        (rest.trim(), force_gzip)
    } else {
        (trimmed, force_gzip)
    };
    // Strip embedded whitespace (newlines in multiline base64)
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = if prefer_url {
        URL_SAFE
            .decode(&compact)
            .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
            .or_else(|_| STANDARD.decode(&compact))
            .or_else(|_| STANDARD_NO_PAD.decode(&compact))
    } else {
        STANDARD
            .decode(&compact)
            .or_else(|_| STANDARD_NO_PAD.decode(&compact))
            .or_else(|_| URL_SAFE.decode(&compact))
            .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
    }
    .context("invalid Base64 input")?;

    if use_gzip { gzip_decode(&raw) } else { Ok(raw) }
}

pub fn execute_base64_with_stdin(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<Vec<u8>> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(format!("{}\n", base64_help()).into_bytes());
    };
    if matches!(first, "-h" | "--help" | "help") {
        return Ok(format!("{}\n", base64_help()).into_bytes());
    }

    let (is_decode, rest) = match first {
        "encode" | "-e" | "--encode" => (false, &args[1..]),
        "decode" | "-d" | "--decode" => (true, &args[1..]),
        other => bail!("unknown base64 subcommand: {other}\nRun 'xrust help base64' for usage."),
    };

    let mut gzip = false;
    let mut url_safe = false;
    let mut no_pad = false;
    let mut with_prefix = true;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => return Ok(format!("{}\n", base64_help()).into_bytes()),
            "-gzip" | "--gzip" | "-z" => gzip = true,
            "-u" | "--url" | "-url" => url_safe = true,
            "--raw" | "-raw" | "--no-pad" | "-no-pad" => no_pad = true,
            "--no-prefix" | "-no-prefix" => with_prefix = false,
            "-i" | "--input" => {
                i += 1;
                positional.push(rest.get(i).context("missing value for -i")?.clone());
            }
            arg if arg.starts_with("-i=") => {
                positional.push(arg[3..].to_owned());
            }
            arg if arg.starts_with('-') && arg != "-" => {
                bail!("unknown base64 flag: {arg}");
            }
            other => positional.push(other.to_owned()),
        }
        i += 1;
    }

    let read_stdin = || -> Result<Vec<u8>> {
        if let Some(buf) = stdin_bytes {
            return Ok(buf.to_vec());
        }
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .context("failed to read stdin")?;
        Ok(buf)
    };

    if !is_decode {
        let src = positional
            .first()
            .context("base64 encode requires <input-file | - | stdin:>")?;
        let data = if src == "-" || src == "stdin:" {
            read_stdin()?
        } else {
            std::fs::read(src).with_context(|| format!("failed to read {src}"))?
        };
        let mut out = base64_encode_bytes(&data, gzip, url_safe, no_pad, with_prefix);
        out.push('\n');
        Ok(out.into_bytes())
    } else {
        let src = positional
            .first()
            .context("base64 decode requires <value | - | stdin:>")?;
        let encoded_str = if src == "-" || src == "stdin:" {
            String::from_utf8(read_stdin()?).context("stdin is not valid UTF-8")?
        } else {
            src.clone()
        };
        let decoded = base64_decode_str(&encoded_str, gzip, url_safe)?;
        if let Some(out_file) = positional.get(1) {
            std::fs::write(out_file, &decoded)
                .with_context(|| format!("failed to write {out_file}"))?;
            Ok(Vec::new())
        } else {
            Ok(decoded)
        }
    }
}

pub fn run_base64(args: &[String]) -> Result<()> {
    let out = execute_base64_with_stdin(args, None)?;
    if !out.is_empty() {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&out)?;
        stdout.flush()?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// JSONC comment & trailing-comma stripper + xrust convert
// ---------------------------------------------------------------------------

/// Strips JSONC `//` line comments, `/* ... */` block comments, and trailing commas
/// before `}` or `]`, while preserving string literals untouched.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            no_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            no_comments.push(b);
            i += 1;
        } else if b == b'#' {
            // Xray's json reader also treats `#` outside strings as a line comment.
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
            // Keep JSONC diagnostics aligned with the original byte columns.
            no_comments.extend(
                bytes[start..i]
                    .iter()
                    .map(|b| if *b == b'\n' { b'\n' } else { b' ' }),
            );
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    // Second pass: remove trailing commas before `}` or `]`.
    let mut out = Vec::with_capacity(no_comments.len());
    let mut j = 0usize;
    in_string = false;
    escaped = false;
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_string {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < no_comments.len() && matches!(no_comments[k], b'}' | b']') {
                j += 1;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

pub fn convert_help() -> String {
    "\
xrust convert provides tools to convert and merge Xray/XRUST configs.

Usage:

\txrust convert json [-t|-type] [stdin: | - | <typedMessage.json>]
\txrust convert pb [-o|-outpbfile <file>] [-d|-debug] [-t|-type] [config.json ...]
\txrust convert merge [-c <file> ...] [-d|-confdir <dir>] [-o <out.json>] [--compact] [files...]
\txrust convert -c <file> [-c <file> ...] [-d <confdir>] [-o <out.json>] [--compact]

Subcommands:
\tjson    Decode a protobuf TypedMessage JSON ({\"type\":..., \"value\":...}) to readable JSON
\tpb      Merge/normalize multiple JSON/JSONC configs (compatible with xray convert pb flags)
\tmerge   Strip JSONC comments/trailing commas and merge multiple configs into canonical JSON"
        .to_owned()
}

/// Generic protobuf wire-format decoder fallback for arbitrary unknown TypedMessage types.
fn decode_unknown_protobuf_wire(mut buf: &[u8]) -> Result<Value> {
    let mut fields: Map<String, Value> = Map::new();
    while !buf.is_empty() {
        let (tag, wire) = read_varint(&mut buf)?;
        let field_num = tag >> 3;
        let wire_type = tag & 7;
        let _ = wire;
        let val = match wire_type {
            0 => {
                let (v, _) = read_varint(&mut buf)?;
                Value::Number(v.into())
            }
            1 => {
                ensure!(buf.len() >= 8, "truncated 64-bit protobuf field");
                let v = u64::from_le_bytes(buf[..8].try_into().unwrap());
                buf = &buf[8..];
                Value::Number(v.into())
            }
            2 => {
                let (len, _) = read_varint(&mut buf)?;
                let len = len as usize;
                ensure!(
                    buf.len() >= len,
                    "truncated length-delimited protobuf field"
                );
                let slice = &buf[..len];
                buf = &buf[len..];
                if let Ok(s) = std::str::from_utf8(slice)
                    && s.chars()
                        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                {
                    Value::String(s.to_owned())
                } else {
                    Value::String(STANDARD.encode(slice))
                }
            }
            5 => {
                ensure!(buf.len() >= 4, "truncated 32-bit protobuf field");
                let v = u32::from_le_bytes(buf[..4].try_into().unwrap());
                buf = &buf[4..];
                Value::Number(v.into())
            }
            other => bail!("unsupported protobuf wire type {other}"),
        };
        let key = format!("field_{field_num}");
        match fields.get_mut(&key) {
            Some(Value::Array(arr)) => arr.push(val),
            Some(existing) => {
                let prev = std::mem::replace(existing, Value::Null);
                *existing = Value::Array(vec![prev, val]);
            }
            None => {
                fields.insert(key, val);
            }
        }
    }
    Ok(Value::Object(fields))
}

fn read_varint(buf: &mut &[u8]) -> Result<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut count = 0usize;
    loop {
        ensure!(!buf.is_empty(), "truncated protobuf varint");
        let b = buf[0];
        *buf = &buf[1..];
        count += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((val, count));
        }
        shift += 7;
        ensure!(shift < 64, "protobuf varint overflow");
    }
}

pub fn decode_typed_message_json(raw: &str, inject_type: bool) -> Result<Value> {
    let stripped = strip_jsonc(raw);
    let doc: Value = serde_json::from_str(&stripped).context("invalid TypedMessage JSON")?;
    let type_name = doc
        .get("type")
        .and_then(Value::as_str)
        .context("TypedMessage missing \"type\" string")?;
    let value_b64 = doc.get("value").and_then(Value::as_str).unwrap_or_default();
    let bytes = if value_b64.is_empty() {
        Vec::new()
    } else {
        STANDARD
            .decode(value_b64)
            .or_else(|_| STANDARD_NO_PAD.decode(value_b64))
            .or_else(|_| URL_SAFE_NO_PAD.decode(value_b64))
            .context("invalid base64 in TypedMessage \"value\"")?
    };

    let mut decoded = match type_name {
        "xray.proxy.vless.Account" => {
            let a = crate::api::handler::Account::decode(bytes.as_slice())
                .context("failed to decode xray.proxy.vless.Account")?;
            let mut m = Map::new();
            if !a.id.is_empty() {
                m.insert("id".into(), Value::String(a.id));
            }
            if !a.flow.is_empty() {
                m.insert("flow".into(), Value::String(a.flow));
            }
            if !a.encryption.is_empty() {
                m.insert("encryption".into(), Value::String(a.encryption));
            }
            Value::Object(m)
        }
        t if t == crate::shadowsocks::ACCOUNT_TYPE => {
            let a = crate::shadowsocks::Account::decode(bytes.as_slice())
                .context("failed to decode xray.proxy.shadowsocks.Account")?;
            let mut m = Map::new();
            if !a.password.is_empty() {
                m.insert("password".into(), Value::String(a.password));
            }
            if a.cipher_type != 0 {
                let cipher_name = match a.cipher_type {
                    5 => "AES_128_GCM",
                    6 => "AES_256_GCM",
                    7 => "CHACHA20_POLY1305",
                    _ => "UNKNOWN",
                };
                m.insert("cipherType".into(), Value::String(cipher_name.to_owned()));
            }
            if a.iv_check {
                m.insert("ivCheck".into(), Value::Bool(true));
            }
            Value::Object(m)
        }
        t if t == crate::ss2022::ACCOUNT_TYPE => {
            let a = crate::shadowsocks::ModernAccount::decode(bytes.as_slice())
                .context("failed to decode xray.proxy.shadowsocks_2022.Account")?;
            json!({ "key": a.key })
        }
        t if t == crate::hysteria::ACCOUNT_TYPE => {
            let a = crate::hysteria::Account::decode(bytes.as_slice())
                .context("failed to decode xray.proxy.hysteria.Account")?;
            json!({ "auth": a.auth })
        }
        "xray.app.proxyman.command.AddUserOperation" => {
            let op = crate::api::handler::AddUserOperation::decode(bytes.as_slice())
                .context("failed to decode AddUserOperation")?;
            match op.user {
                Some(u) => json!({
                    "user": {
                        "level": u.level,
                        "email": u.email,
                        "account": u.account.as_ref().map(crate::cli_api::decode_account_json),
                    }
                }),
                None => json!({}),
            }
        }
        "xray.app.proxyman.command.RemoveUserOperation" => {
            let op = crate::api::handler::RemoveUserOperation::decode(bytes.as_slice())
                .context("failed to decode RemoveUserOperation")?;
            json!({ "email": op.email })
        }
        _ => decode_unknown_protobuf_wire(&bytes)?,
    };

    if inject_type && let Some(obj) = decoded.as_object_mut() {
        obj.insert("_type".into(), Value::String(type_name.to_owned()));
    }
    Ok(decoded)
}

fn load_and_merge_jsonc_files(paths: &[String], stdin_str: Option<&str>) -> Result<Value> {
    ensure!(
        !paths.is_empty(),
        "supply at least one config file or confdir"
    );
    let mut merged: Option<Value> = None;
    for path in paths {
        let raw = if path == "-" || path == "stdin:" {
            if let Some(s) = stdin_str {
                s.to_owned()
            } else {
                let mut s = String::new();
                std::io::stdin()
                    .read_to_string(&mut s)
                    .context("failed to read config from stdin")?;
                s
            }
        } else {
            std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {path}"))?
        };
        let stripped = strip_jsonc(&raw);
        let value: Value = serde_json::from_str(&stripped)
            .with_context(|| format!("invalid JSON/JSONC in {path}"))?;
        if let Some(base) = merged.as_mut() {
            merge_json_named(base, value, path);
        } else {
            merged = Some(value);
        }
    }
    Ok(merged.expect("non-empty paths"))
}

pub fn execute_convert_with_stdin(args: &[String], stdin_str: Option<&str>) -> Result<String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(convert_help());
    };
    if matches!(first, "-h" | "--help" | "help") {
        return Ok(convert_help());
    }

    match first {
        "json" => {
            let rest = &args[1..];
            let mut inject_type = false;
            let mut source: Option<String> = None;
            for arg in rest {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(convert_help()),
                    "-t" | "--t" | "-type" | "--type" => inject_type = true,
                    s if s.starts_with('-') && s != "-" => {
                        bail!("unknown flag for convert json: {s}");
                    }
                    s => source = Some(s.to_owned()),
                }
            }
            let src = source.unwrap_or_else(|| "stdin:".to_owned());
            let raw = if src == "stdin:" || src == "-" {
                if let Some(s) = stdin_str {
                    s.to_owned()
                } else {
                    let mut s = String::new();
                    std::io::stdin()
                        .read_to_string(&mut s)
                        .context("failed to read TypedMessage from stdin")?;
                    s
                }
            } else {
                std::fs::read_to_string(&src)
                    .with_context(|| format!("failed to read TypedMessage file {src}"))?
            };
            let decoded = decode_typed_message_json(&raw, inject_type)?;
            Ok(serde_json::to_string_pretty(&decoded)?)
        }
        "pb" | "merge" | "config" => {
            let is_pb = first == "pb";
            let rest = &args[1..];
            run_convert_merge(rest, is_pb, stdin_str)
        }
        _ => {
            // Allow direct `xrust convert -c a.json -c b.json [-d confdir] [-o out.json]`
            run_convert_merge(args, false, stdin_str)
        }
    }
}

fn run_convert_merge(args: &[String], is_pb: bool, stdin_str: Option<&str>) -> Result<String> {
    let mut paths: Vec<String> = Vec::new();
    let mut out_file: Option<String> = None;
    let mut compact = false;
    let mut debug_mode = false;
    let mut inject_type = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => return Ok(convert_help()),
            "-c" | "-config" | "--config" => {
                i += 1;
                paths.push(args.get(i).context("missing value for -c")?.clone());
            }
            s if s.starts_with("-c=") => paths.push(s[3..].to_owned()),
            s if s.starts_with("-config=") => paths.push(s[8..].to_owned()),
            s if s.starts_with("--config=") => paths.push(s[9..].to_owned()),
            "-confdir" | "--confdir" => {
                i += 1;
                let dir = args.get(i).context("missing value for -confdir")?;
                for f in confdir_files(Path::new(dir))? {
                    paths.push(f.to_string_lossy().into_owned());
                }
            }
            s if s.starts_with("-confdir=") => {
                for f in confdir_files(Path::new(&s[9..]))? {
                    paths.push(f.to_string_lossy().into_owned());
                }
            }
            s if s.starts_with("--confdir=") => {
                for f in confdir_files(Path::new(&s[10..]))? {
                    paths.push(f.to_string_lossy().into_owned());
                }
            }
            "-d" | "--d" => {
                if is_pb {
                    debug_mode = true;
                } else {
                    i += 1;
                    let dir = args.get(i).context("missing value for -d")?;
                    for f in confdir_files(Path::new(dir))? {
                        paths.push(f.to_string_lossy().into_owned());
                    }
                }
            }
            s if s.starts_with("-d=") => {
                for f in confdir_files(Path::new(&s[3..]))? {
                    paths.push(f.to_string_lossy().into_owned());
                }
            }
            "-debug" | "--debug" => debug_mode = true,
            "-t" | "--t" | "-type" | "--type" => inject_type = true,
            "-o" | "--o" | "-output" | "--output" | "-outpbfile" | "--outpbfile" => {
                i += 1;
                out_file = Some(args.get(i).context("missing value for -o")?.clone());
            }
            s if s.starts_with("-o=") => out_file = Some(s[3..].to_owned()),
            s if s.starts_with("--output=") => out_file = Some(s[9..].to_owned()),
            s if s.starts_with("-output=") => out_file = Some(s[8..].to_owned()),
            s if s.starts_with("-outpbfile=") => out_file = Some(s[11..].to_owned()),
            s if s.starts_with("--outpbfile=") => out_file = Some(s[12..].to_owned()),
            "--compact" | "-compact" => compact = true,
            s if s.starts_with('-') && s != "-" => {
                bail!("unknown flag for convert: {s}");
            }
            other => paths.push(other.to_owned()),
        }
        i += 1;
    }

    let mut merged = load_and_merge_jsonc_files(&paths, stdin_str)?;
    if inject_type && let Some(obj) = merged.as_object_mut() {
        obj.insert("_type".into(), Value::String("xray.core.Config".into()));
    }
    let formatted = if compact && !debug_mode {
        serde_json::to_string(&merged)?
    } else {
        serde_json::to_string_pretty(&merged)?
    };
    if let Some(dest) = out_file {
        std::fs::write(&dest, format!("{formatted}\n"))
            .with_context(|| format!("failed to write converted config to {dest}"))?;
        return Ok(String::new());
    }
    Ok(formatted)
}

pub fn run_convert(args: &[String]) -> Result<()> {
    let out = execute_convert_with_stdin(args, None)?;
    if !out.is_empty() {
        println!("{out}");
    }
    Ok(())
}

/// Collects sorted `.json`/`.jsonc` files from a `-confdir` directory.
pub fn confdir_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("failed to read confdir {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext == "json" || ext == "jsonc")
        {
            files.push(path);
        }
    }
    files.sort();
    ensure!(
        !files.is_empty(),
        "no .json/.jsonc files found in confdir {}",
        dir.display()
    );
    Ok(files)
}

fn tag_of(v: &serde_json::Value) -> &str {
    v.get("tag").and_then(|t| t.as_str()).unwrap_or("")
}

/// Xray-core `Config.Override(o, fn)`: top-level sections present (non-null) in the override
/// replace the base ones wholesale; `env` merges by key; inbounds/outbounds merge by tag
/// (same tag replaced in place, new inbound appended, new outbound prepended unless `file_name`
/// contains "tail").
pub fn merge_json_named(base: &mut serde_json::Value, overlay: serde_json::Value, file_name: &str) {
    use serde_json::Value;
    let (Value::Object(a), Value::Object(b)) = (&mut *base, overlay) else {
        // Not objects: nothing sensible to merge, the override wins.
        return;
    };
    let tail = file_name.to_ascii_lowercase().contains("tail");
    for (k, v) in b {
        if v.is_null() {
            continue;
        }
        match k.as_str() {
            "env" => match (a.get_mut("env"), v) {
                (Some(Value::Object(be)), Value::Object(oe)) => {
                    for (ek, ev) in oe {
                        be.insert(ek, ev);
                    }
                }
                (_, v) => {
                    a.insert(k, v);
                }
            },
            "inbounds" | "outbounds" => {
                let Value::Array(items) = v else {
                    a.insert(k, v);
                    continue;
                };
                let is_out = k == "outbounds";
                let slot = a
                    .entry(k.clone())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !slot.is_array() {
                    *slot = Value::Array(Vec::new());
                }
                let list = slot.as_array_mut().expect("array");
                let mut prepends = Vec::new();
                for item in items {
                    if let Some(idx) = list.iter().position(|e| tag_of(e) == tag_of(&item)) {
                        list[idx] = item;
                    } else if is_out && !tail {
                        prepends.push(item);
                    } else {
                        list.push(item);
                    }
                }
                if !prepends.is_empty() {
                    prepends.append(list);
                    *list = prepends;
                }
            }
            _ => {
                a.insert(k, v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn uuidv5_matches_xray_core() {
        // Xray 26.11.9 `xray uuid -i example` -> feb54431-301b-52bb-a6dd-e1e93e81bb9e
        let u = generate_uuid(Some("example")).unwrap();
        assert_eq!(u.to_string(), "feb54431-301b-52bb-a6dd-e1e93e81bb9e");
        assert!(generate_uuid(None).is_ok());
        assert!(generate_uuid(Some(&"a".repeat(31))).is_err());
    }

    #[test]
    fn x25519_and_mldsa65_round_trip() {
        let pair = generate_x25519(None, false).unwrap();
        let again = generate_x25519(Some(&pair.private_key), false).unwrap();
        assert_eq!(pair.private_key, again.private_key);
        assert_eq!(pair.public_key, again.public_key);
        assert_eq!(pair.hash32, again.hash32);

        let pq = generate_mldsa65(None).unwrap();
        let pq_again = generate_mldsa65(Some(&pq.seed)).unwrap();
        assert_eq!(pq.seed, pq_again.seed);
        assert_eq!(pq.verify, pq_again.verify);
        assert_eq!(URL_SAFE_NO_PAD.decode(&pq.verify).unwrap().len(), 1952);
    }

    #[test]
    fn mlkem768_matches_go_xray_26_11_9_vector() {
        // Exact vector captured from Go Xray 26.11.9:
        // xray mlkem768 -i "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        let zero_seed = URL_SAFE_NO_PAD.encode([0u8; 64]);
        let pair = generate_mlkem768(Some(&zero_seed)).unwrap();
        assert_eq!(pair.seed, zero_seed);
        assert_eq!(URL_SAFE_NO_PAD.decode(&pair.client).unwrap().len(), 1184);
        assert_eq!(pair.hash32, "7TZurzrhSyVWKV0uGc6_8I_4gofCOMBkdzsM88w4opw");

        let random = generate_mlkem768(None).unwrap();
        let derived = generate_mlkem768(Some(&random.seed)).unwrap();
        assert_eq!(random.client, derived.client);
        assert_eq!(random.hash32, derived.hash32);
        assert!(generate_mlkem768(Some("short")).is_err());

        let cli_out = execute_mlkem768(&sv(&["-i", &zero_seed])).unwrap();
        assert!(cli_out.contains("Seed: "));
        assert!(cli_out.contains("Client: "));
        assert!(cli_out.contains("Hash32: 7TZurzrhSyVWKV0uGc6_8I_4gofCOMBkdzsM88w4opw"));
    }

    #[test]
    fn ed25519_deterministic_and_sign_verify_round_trip() {
        let pair = generate_ed25519(None, KeyEncoding::UrlSafeNoPad).unwrap();
        let again = generate_ed25519(Some(&pair.private_key), KeyEncoding::UrlSafeNoPad).unwrap();
        assert_eq!(pair.private_key, again.private_key);
        assert_eq!(pair.public_key, again.public_key);

        let seed = URL_SAFE_NO_PAD.decode(&pair.private_key).unwrap();
        let pub_bytes = URL_SAFE_NO_PAD.decode(&pair.public_key).unwrap();
        assert_eq!(seed.len(), 32);
        assert_eq!(pub_bytes.len(), 32);

        // Verify actual Ed25519 signature round-trip
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let sig = kp.sign(b"xrust-ed25519-test");
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(b"xrust-ed25519-test", sig.as_ref())
            .unwrap();

        // Standard & hex encoding modes
        let hex_pair = generate_ed25519(Some(&encode_hex(&seed)), KeyEncoding::Hex).unwrap();
        assert_eq!(hex_pair.public_key, encode_hex(&pub_bytes));
        let cli_out = execute_ed25519(&sv(&["-i", &pair.private_key])).unwrap();
        assert!(cli_out.contains(&format!("PublicKey: {}", pair.public_key)));
        assert!(generate_ed25519(Some("bad"), KeyEncoding::UrlSafeNoPad).is_err());
    }

    #[test]
    fn base64_encode_decode_and_go_xray_gzip_interop() {
        // Plain encode/decode matching Go Xray
        let enc = execute_base64_with_stdin(&sv(&["encode", "-"]), Some(b"hello world")).unwrap();
        assert_eq!(String::from_utf8(enc).unwrap(), "base64:aGVsbG8gd29ybGQ=\n");

        let dec =
            execute_base64_with_stdin(&sv(&["decode", "base64:aGVsbG8gd29ybGQ="]), None).unwrap();
        assert_eq!(dec, b"hello world");

        // Decode real Go Xray 26.11.9 `xray base64 encode -gzip` output (dynamic/fixed Huffman)!
        let go_xray_gz = "base64+gzip:H4sIAAAAAAAC/8pIzcnJVyjPL8pJAQwAhRFKDQsAAAA=";
        let dec_gz = execute_base64_with_stdin(&sv(&["decode", go_xray_gz]), None).unwrap();
        assert_eq!(dec_gz, b"hello world");

        // Round-trip our own gzip encode -> decode (empty + larger payload)
        for sample in [
            b"".as_slice(),
            b"hello world",
            &b"xrust-gzip-roundtrip!".repeat(200),
        ] {
            let gz_enc =
                execute_base64_with_stdin(&sv(&["encode", "-gzip", "-"]), Some(sample)).unwrap();
            let gz_str = String::from_utf8(gz_enc).unwrap();
            assert!(gz_str.starts_with("base64+gzip:"));
            let gz_dec = execute_base64_with_stdin(&sv(&["decode", gz_str.trim()]), None).unwrap();
            assert_eq!(gz_dec, sample);
        }

        // URL-safe & raw & no-prefix & invalid input
        let url_enc = execute_base64_with_stdin(
            &sv(&["encode", "--url", "--raw", "--no-prefix", "-"]),
            Some(&[0xff, 0xee, 0xdd]),
        )
        .unwrap();
        assert_eq!(String::from_utf8(url_enc).unwrap(), "_-7d\n");
        assert!(execute_base64_with_stdin(&sv(&["decode", "!!!not-base64!!!"]), None).is_err());
    }

    #[test]
    fn convert_json_typed_message_and_jsonc_merge() {
        // Exact Go Xray `convert json` vector: {"type":"xray.proxy.vless.Account","value":"CgQ1Njc4"}
        let tmsg = r#"{"type":"xray.proxy.vless.Account","value":"CgQ1Njc4"}"#;
        let out = execute_convert_with_stdin(&sv(&["json", "-t", "stdin:"]), Some(tmsg)).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["id"], "5678");
        assert_eq!(v["_type"], "xray.proxy.vless.Account");

        // Multi-file JSONC merge with comments and trailing commas
        let tmp = std::env::temp_dir().join(format!("xrust-cli-conv-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let f1 = tmp.join("01_base.json");
        let f2 = tmp.join("02_over.json");
        let out_path = tmp.join("merged.json");
        std::fs::write(
            &f1,
            r#"{
                // line comment with "quotes" and http://url
                "inbounds": [{"tag": "in1", "protocol": "vless",}],
                "routing": {"domainStrategy": "AsIs", /* block comment */ "rules": [{"type": "field"}]}
            }"#,
        )
        .unwrap();
        std::fs::write(
            &f2,
            r#"{
                "inbounds": [{"tag": "in2"}],
                "outbounds": [{"tag": "direct", "protocol": "freedom",},],
            }"#,
        )
        .unwrap();

        let merged_str = execute_convert_with_stdin(
            &sv(&[
                "-d",
                tmp.to_str().unwrap(),
                "-o",
                out_path.to_str().unwrap(),
            ]),
            None,
        )
        .unwrap();
        assert!(merged_str.is_empty());
        let written: Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        assert_eq!(written["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(written["outbounds"][0]["tag"], "direct");
        assert_eq!(written["routing"]["domainStrategy"], "AsIs");

        // Also test `convert pb -debug -type`
        let pb_out = execute_convert_with_stdin(
            &sv(&[
                "pb",
                "-debug",
                "-type",
                f1.to_str().unwrap(),
                f2.to_str().unwrap(),
            ]),
            None,
        )
        .unwrap();
        let pv: Value = serde_json::from_str(&pb_out).unwrap();
        assert_eq!(pv["_type"], "xray.core.Config");
        assert_eq!(pv["inbounds"].as_array().unwrap().len(), 2);

        // Invalid JSON fails cleanly
        let bad = tmp.join("bad.json");
        std::fs::write(&bad, "{ not valid json").unwrap();
        assert!(execute_convert_with_stdin(&sv(&["-c", bad.to_str().unwrap()]), None).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn merge_json_follows_xray_override_semantics() {
        let mut a = serde_json::json!({
            "inbounds": [{"tag": "a", "port": 1}],
            "outbounds": [{"tag": "direct"}],
            "env": {"X": "1", "Y": "2"},
            "log": {"loglevel": "info"},
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field"}]}
        });
        let b = serde_json::json!({
            "inbounds": [{"tag": "b"}, {"tag": "a", "port": 2}],
            "outbounds": [{"tag": "proxy"}, {"tag": "direct", "x": 1}],
            "env": {"Y": "3"},
            "log": null,
            "routing": {"rules": [{"type": "field", "outboundTag": "direct"}]}
        });
        merge_json_named(&mut a, b, "10_extra.json");
        let ins = a["inbounds"].as_array().unwrap();
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0]["port"], 2);
        assert_eq!(ins[1]["tag"], "b");
        let outs = a["outbounds"].as_array().unwrap();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0]["tag"], "proxy");
        assert_eq!(outs[1]["x"], 1);
        assert_eq!(a["env"]["X"], "1");
        assert_eq!(a["env"]["Y"], "3");
        assert_eq!(a["log"]["loglevel"], "info");
        assert_eq!(a["routing"]["rules"].as_array().unwrap().len(), 1);
        assert!(a["routing"].get("domainStrategy").is_none());
    }

    #[test]
    fn confdir_files_takes_json_and_jsonc_only() {
        let tmp = std::env::temp_dir().join(format!("xrust-confdir-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        for n in ["b.jsonc", "a.json", "c.toml", "D.JSON"] {
            std::fs::write(tmp.join(n), "{}").unwrap();
        }
        let names: Vec<String> = confdir_files(&tmp)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(names, vec!["a.json", "b.jsonc"]);
    }

    #[test]
    fn strip_jsonc_removes_hash_comments_outside_strings() {
        let out = strip_jsonc("{\"a\": \"x#y\", # note\n \"b\": 1}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["a"], "x#y");
        assert_eq!(v["b"], 1);
    }

    #[test]
    fn merge_json_tail_appends_outbounds() {
        let mut a = serde_json::json!({"outbounds": [{"tag": "direct"}]});
        merge_json_named(
            &mut a,
            serde_json::json!({"outbounds": [{"tag": "z"}]}),
            "99_TAIL.json",
        );
        assert_eq!(a["outbounds"][1]["tag"], "z");
        let mut c = serde_json::json!({"outbounds": [{"tag": "direct"}]});
        merge_json_named(&mut c, serde_json::json!({"outbounds": [{"tag": "z"}]}), "");
        assert_eq!(c["outbounds"][0]["tag"], "z");
    }
}
