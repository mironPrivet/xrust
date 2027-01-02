//! Xray 26.11.9 `finalmask.udp` pipeline under QUIC / UDP transports:
//! - `salamander` (with optional `packetSize` Gecko handshake fragmentation)
//! - `udphop` (intervalLocal / intervalRemote / perConnRemote)
//! - `filter` (IP allowlist / blocklist)
//! - `mkcp-legacy`, `mkcp-original`, `mkcp-aes128gcm`
//! - `header-srtp`, `header-utp`, `header-wechat`, `header-dtls`, `header-wireguard`, `header-dns`
//! - `header-custom` (UDP prefix / standalone with per-peer capture & reuse)
//! - `noise` (UDP noise packet injection with per-peer reset)
//! - `sudoku` (4x4 Sudoku per-datagram obfuscation)
//! - `xdns` (DNS-tunnel UDP encapsulation)
//! - `xicmp` (ICMPv4 Echo-frame UDP encapsulation)
//! - `realm` (NAT punch packet filtering / codec)
//! - `xmc` (Minecraft AES-128-CFB8 + VarInt packet encapsulation)
//!
//! All but `salamander` and `udphop` are per-datagram layers in the crate shared with crust
//! (`xcommon::finalmask::udp`); this module keeps the quinn socket, `salamander`/Gecko and
//! `udphop`.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use serde::Deserialize;

use crate::xhttp_config::Range;
#[cfg(test)]
use xcommon::finalmask::udp::UdpOpened;
use xcommon::finalmask::udp::{UdpLayer, UdpLayers};

use xcommon::gecko;

const SALT: usize = gecko::SALAMANDER_SALT_LEN;
const MAX_REASSEMBLY: usize = 4096;
const MAX_PER_SOURCE: usize = 8;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mask {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    settings: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SalamanderSettings {
    password: String,
    /// Present for gecko.
    #[serde(default)]
    packet_size: Range,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HopSettings {
    mode: String,
    #[serde(default)]
    interval: Range,
    #[serde(default, rename = "remoteIPs")]
    remote_ips: Vec<String>,
    #[serde(default, rename = "remotePorts")]
    remote_ports: serde_json::Value,
}

#[derive(Clone)]
struct Obfs {
    /// BLAKE2b-256 with the password already taken in (fallback when `pw.len() + SALT > 128`).
    keyed: Blake2b<U32>,
    /// Pre-populated single-block BLAKE2b-256 message template when `pw.len() + SALT <= 128`.
    fast_block: Option<([u8; 128], usize)>,
    /// Gecko pads handshake fragments to a length in this range.
    gecko: Option<(usize, usize)>,
}

/// Single-block BLAKE2b-256 compression (`block` zero-padded to 128 bytes,
/// `total_len <= 128`), avoiding cloning the 216-byte streaming `Blake2b<U32>`
/// state on every UDP packet.
#[inline]
fn blake2b_256_one_block(block: &[u8; 128], total_len: usize) -> [u8; 32] {
    const IV: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];

    let mut m = [0u64; 16];
    let (chunks, _) = block.as_chunks::<8>();
    for (dst, src) in m.iter_mut().zip(chunks) {
        *dst = u64::from_le_bytes(*src);
    }

    let h0 = IV[0] ^ 0x0101_0020; // fanout=1, depth=1, digest_len=32
    let mut v = [
        h0,
        IV[1],
        IV[2],
        IV[3],
        IV[4],
        IV[5],
        IV[6],
        IV[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        IV[4] ^ (total_len as u64),
        IV[5],
        !IV[6], // final block flag f0 = 0xFFFF_FFFF_FFFF_FFFF
        IV[7],
    ];

    #[inline(always)]
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }

    for s in &SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    let mut out = [0u8; 32];
    let h = [h0, IV[1], IV[2], IV[3]];
    for i in 0..4 {
        let word = h[i] ^ v[i] ^ v[i + 8];
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Fused copy + 32-byte repeating XOR (`dst[i] = src[i] ^ key[i & 31]`).
/// `dst.len()` MUST equal `src.len()`.
#[inline]
fn xor_copy_into(src: &[u8], dst: &mut [u8], key: &[u8; 32]) {
    debug_assert_eq!(src.len(), dst.len());
    let len = src.len();
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime-checked AVX2 support; src/dst have identical length `len`.
            unsafe {
                xor_copy_avx2(src.as_ptr(), dst.as_mut_ptr(), len, key);
            }
            return;
        }
        // SAFETY: SSE2 is baseline on x86_64; src/dst have identical length `len`.
        unsafe {
            xor_copy_sse2(src.as_ptr(), dst.as_mut_ptr(), len, key);
        }
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64; src/dst have identical length `len`.
        unsafe {
            xor_copy_neon(src.as_ptr(), dst.as_mut_ptr(), len, key);
        }
        return;
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        xor_copy_swar(src, dst, key);
    }
}

/// Fused left-shift + 32-byte repeating XOR inside `buf` (`dst_off <= src_off`):
/// `buf[dst_off + i] = buf[src_off + i] ^ key[i & 31]` for `i in 0..len`.
/// Loads each SIMD chunk into registers before storing so overlapping left-shifts
/// (e.g. `dst_off = 0, src_off = 8`) never clobber unread source bytes.
#[inline]
fn xor_move_left(buf: &mut [u8], src_off: usize, dst_off: usize, len: usize, key: &[u8; 32]) {
    debug_assert!(dst_off <= src_off);
    debug_assert!(src_off + len <= buf.len());
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime-checked AVX2; `dst_off <= src_off` and `src_off + len <= buf.len()`.
            unsafe {
                let p = buf.as_mut_ptr();
                xor_copy_avx2(p.add(src_off), p.add(dst_off), len, key);
            }
            return;
        }
        // SAFETY: SSE2 is baseline on x86_64; `dst_off <= src_off` and `src_off + len <= buf.len()`.
        unsafe {
            let p = buf.as_mut_ptr();
            xor_copy_sse2(p.add(src_off), p.add(dst_off), len, key);
        }
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64; `dst_off <= src_off` and `src_off + len <= buf.len()`.
        unsafe {
            let p = buf.as_mut_ptr();
            xor_copy_neon(p.add(src_off), p.add(dst_off), len, key);
        }
        return;
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        xor_move_left_swar(buf, src_off, dst_off, len, key);
    }
}

/// In-place 32-byte repeating XOR (`data[i] ^= key[i & 31]`).
#[inline]
fn xor_in_place(data: &mut [u8], key: &[u8; 32]) {
    let len = data.len();
    xor_move_left(data, 0, 0, len, key);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_copy_avx2(src: *const u8, dst: *mut u8, len: usize, key: &[u8; 32]) {
    use std::arch::x86_64::*;
    let k = unsafe { _mm256_loadu_si256(key.as_ptr() as *const __m256i) };
    let mut i = 0usize;
    while i + 128 <= len {
        let v0 = _mm256_xor_si256(
            unsafe { _mm256_loadu_si256(src.add(i) as *const __m256i) },
            k,
        );
        let v1 = _mm256_xor_si256(
            unsafe { _mm256_loadu_si256(src.add(i + 32) as *const __m256i) },
            k,
        );
        let v2 = _mm256_xor_si256(
            unsafe { _mm256_loadu_si256(src.add(i + 64) as *const __m256i) },
            k,
        );
        let v3 = _mm256_xor_si256(
            unsafe { _mm256_loadu_si256(src.add(i + 96) as *const __m256i) },
            k,
        );
        unsafe {
            _mm256_storeu_si256(dst.add(i) as *mut __m256i, v0);
            _mm256_storeu_si256(dst.add(i + 32) as *mut __m256i, v1);
            _mm256_storeu_si256(dst.add(i + 64) as *mut __m256i, v2);
            _mm256_storeu_si256(dst.add(i + 96) as *mut __m256i, v3);
        }
        i += 128;
    }
    while i + 32 <= len {
        let v = _mm256_xor_si256(
            unsafe { _mm256_loadu_si256(src.add(i) as *const __m256i) },
            k,
        );
        unsafe { _mm256_storeu_si256(dst.add(i) as *mut __m256i, v) };
        i += 32;
    }
    let rem = len - i;
    for j in 0..rem {
        unsafe {
            *dst.add(i + j) = *src.add(i + j) ^ *key.get_unchecked(j);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn xor_copy_sse2(src: *const u8, dst: *mut u8, len: usize, key: &[u8; 32]) {
    use std::arch::x86_64::*;
    let k0 = unsafe { _mm_loadu_si128(key.as_ptr() as *const __m128i) };
    let k1 = unsafe { _mm_loadu_si128(key.as_ptr().add(16) as *const __m128i) };
    let mut i = 0usize;
    while i + 32 <= len {
        let v0 = _mm_xor_si128(unsafe { _mm_loadu_si128(src.add(i) as *const __m128i) }, k0);
        let v1 = _mm_xor_si128(
            unsafe { _mm_loadu_si128(src.add(i + 16) as *const __m128i) },
            k1,
        );
        unsafe {
            _mm_storeu_si128(dst.add(i) as *mut __m128i, v0);
            _mm_storeu_si128(dst.add(i + 16) as *mut __m128i, v1);
        }
        i += 32;
    }
    let rem = len - i;
    for j in 0..rem {
        unsafe {
            *dst.add(i + j) = *src.add(i + j) ^ *key.get_unchecked(j);
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn xor_copy_neon(src: *const u8, dst: *mut u8, len: usize, key: &[u8; 32]) {
    use std::arch::aarch64::*;
    let k0 = unsafe { vld1q_u8(key.as_ptr()) };
    let k1 = unsafe { vld1q_u8(key.as_ptr().add(16)) };
    let mut i = 0usize;
    while i + 64 <= len {
        let v0 = veorq_u8(unsafe { vld1q_u8(src.add(i)) }, k0);
        let v1 = veorq_u8(unsafe { vld1q_u8(src.add(i + 16)) }, k1);
        let v2 = veorq_u8(unsafe { vld1q_u8(src.add(i + 32)) }, k0);
        let v3 = veorq_u8(unsafe { vld1q_u8(src.add(i + 48)) }, k1);
        unsafe {
            vst1q_u8(dst.add(i), v0);
            vst1q_u8(dst.add(i + 16), v1);
            vst1q_u8(dst.add(i + 32), v2);
            vst1q_u8(dst.add(i + 48), v3);
        }
        i += 64;
    }
    while i + 32 <= len {
        let v0 = veorq_u8(unsafe { vld1q_u8(src.add(i)) }, k0);
        let v1 = veorq_u8(unsafe { vld1q_u8(src.add(i + 16)) }, k1);
        unsafe {
            vst1q_u8(dst.add(i), v0);
            vst1q_u8(dst.add(i + 16), v1);
        }
        i += 32;
    }
    let rem = len - i;
    for j in 0..rem {
        unsafe {
            *dst.add(i + j) = *src.add(i + j) ^ *key.get_unchecked(j);
        }
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn xor_copy_swar(src: &[u8], dst: &mut [u8], key: &[u8; 32]) {
    let k0 = u64::from_ne_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_ne_bytes(key[8..16].try_into().unwrap());
    let k2 = u64::from_ne_bytes(key[16..24].try_into().unwrap());
    let k3 = u64::from_ne_bytes(key[24..32].try_into().unwrap());
    let (sc, sr) = src.as_chunks::<32>();
    let (dc, dr) = dst.as_chunks_mut::<32>();
    for (s, d) in sc.iter().zip(dc.iter_mut()) {
        d[0..8]
            .copy_from_slice(&(u64::from_ne_bytes(s[0..8].try_into().unwrap()) ^ k0).to_ne_bytes());
        d[8..16].copy_from_slice(
            &(u64::from_ne_bytes(s[8..16].try_into().unwrap()) ^ k1).to_ne_bytes(),
        );
        d[16..24].copy_from_slice(
            &(u64::from_ne_bytes(s[16..24].try_into().unwrap()) ^ k2).to_ne_bytes(),
        );
        d[24..32].copy_from_slice(
            &(u64::from_ne_bytes(s[24..32].try_into().unwrap()) ^ k3).to_ne_bytes(),
        );
    }
    for ((d, &s), &k) in dr.iter_mut().zip(sr).zip(key) {
        *d = s ^ k;
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn xor_move_left_swar(buf: &mut [u8], src_off: usize, dst_off: usize, len: usize, key: &[u8; 32]) {
    let k0 = u64::from_ne_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_ne_bytes(key[8..16].try_into().unwrap());
    let k2 = u64::from_ne_bytes(key[16..24].try_into().unwrap());
    let k3 = u64::from_ne_bytes(key[24..32].try_into().unwrap());
    let mut i = 0usize;
    while i + 32 <= len {
        let s = src_off + i;
        let d = dst_off + i;
        let w0 = u64::from_ne_bytes(buf[s..s + 8].try_into().unwrap()) ^ k0;
        let w1 = u64::from_ne_bytes(buf[s + 8..s + 16].try_into().unwrap()) ^ k1;
        let w2 = u64::from_ne_bytes(buf[s + 16..s + 24].try_into().unwrap()) ^ k2;
        let w3 = u64::from_ne_bytes(buf[s + 24..s + 32].try_into().unwrap()) ^ k3;
        buf[d..d + 8].copy_from_slice(&w0.to_ne_bytes());
        buf[d + 8..d + 16].copy_from_slice(&w1.to_ne_bytes());
        buf[d + 16..d + 24].copy_from_slice(&w2.to_ne_bytes());
        buf[d + 24..d + 32].copy_from_slice(&w3.to_ne_bytes());
        i += 32;
    }
    for j in 0..(len - i) {
        buf[dst_off + i + j] = buf[src_off + i + j] ^ key[j];
    }
}

#[derive(Clone)]
struct Hop {
    local: bool,
    remote: bool,
    interval: Range,
    ips: Vec<ipnet::IpNet>,
    ports: Vec<(u16, u16)>,
}

#[derive(Clone, Default)]
pub struct UdpMask {
    obfs: Option<Obfs>,
    hop: Option<Hop>,
    layers: UdpLayers,
    /// Precomputed deterministic per-datagram overhead (layers + optional
    /// Salamander salt) when every layer has a fixed TX size and emits no
    /// leading noise/handshake datagrams — enables single-syscall GSO batching.
    fixed_overhead: Option<usize>,
}

/// "443,20000-50000", or a single number.
fn ports(value: &serde_json::Value) -> Result<Vec<(u16, u16)>> {
    let text = match value {
        serde_json::Value::Null => return Ok(Vec::new()),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => text.clone(),
        _ => bail!("invalid port list"),
    };
    text.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            let range: (u16, u16) = (first.trim().parse()?, last.trim().parse()?);
            ensure!(range.0 != 0 && range.0 <= range.1, "invalid port range");
            Ok(range)
        })
        .collect()
}

impl UdpMask {
    pub fn is_empty(&self) -> bool {
        self.obfs.is_none() && self.hop.is_none() && self.layers.is_empty()
    }

    /// Gecko fragmentation next to a non-filter layer is not implemented.
    fn gecko_with_layers(&self) -> bool {
        self.obfs.as_ref().is_some_and(|obfs| obfs.gecko.is_some())
            && self
                .layers
                .layers
                .iter()
                .any(|l| !matches!(l, UdpLayer::Filter(_)))
    }

    pub fn compile(masks: &[Mask], client: bool) -> Result<Self> {
        let mut out = Self::default();
        // Go puts the LAST mask closest to the wire. xrust keeps salamander
        // outside all layers and udphop at the socket, so only those orders
        // are representable; the rest is rejected instead of silently
        // producing a different wire format.
        let mut after_salamander = false;
        let mut after_hop = false;
        for mask in masks {
            // Xray lowercases `type` when loading a mask.
            let kind = mask.kind.to_ascii_lowercase();
            let kind = kind.as_str();
            ensure!(
                !after_hop,
                "udphop must be the last UDP finalmask (as in Xray)"
            );
            ensure!(
                !after_salamander || matches!(kind, "filter" | "udphop"),
                "salamander must be the last UDP finalmask before udphop; {kind} after it is not supported"
            );
            match kind {
                "salamander" => {
                    ensure!(out.obfs.is_none(), "duplicate salamander UDP obfuscation");
                    let settings: SalamanderSettings =
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported salamander settings")?;
                    ensure!(
                        settings.password.len() >= 4,
                        "salamander password under 4 bytes"
                    );
                    let size = settings.packet_size;
                    let gecko = if size.to > 0 {
                        ensure!(
                            size.from > 0 && size.from <= size.to && size.to <= 2048,
                            "gecko: invalid min/max packet size"
                        );
                        Some((size.from as usize, size.to as usize))
                    } else {
                        None
                    };
                    let pw = settings.password.as_bytes();
                    let fast_block = if pw.len() + SALT <= 128 {
                        let mut tpl = [0u8; 128];
                        tpl[..pw.len()].copy_from_slice(pw);
                        Some((tpl, pw.len()))
                    } else {
                        None
                    };
                    out.obfs = Some(Obfs {
                        keyed: Blake2b::new_with_prefix(pw),
                        fast_block,
                        gecko,
                    });
                    after_salamander = true;
                }
                "udphop" => {
                    ensure!(client, "udphop is for outbounds only");
                    ensure!(out.hop.is_none(), "duplicate udphop");
                    let settings: HopSettings = serde_json::from_value(mask.settings.clone())
                        .context("unsupported udphop settings")?;
                    let (mut local, mut remote, mut once) = (false, false, false);
                    for mode in settings.mode.split(',') {
                        match mode.to_ascii_lowercase().as_str() {
                            "intervallocal" => local = true,
                            "intervalremote" => remote = true,
                            "perconnremote" => once = true,
                            other => bail!("invalid udphop mode {other}"),
                        }
                    }
                    let mut interval = settings.interval;
                    if interval.from == 0 && interval.to == 0 {
                        interval = Range { from: 30, to: 30 };
                    }
                    ensure!(interval.from >= 5, "udphop interval must be at least 5");
                    let ips = settings
                        .remote_ips
                        .iter()
                        .map(|text| {
                            text.parse::<ipnet::IpNet>()
                                .or_else(|_| text.parse::<IpAddr>().map(ipnet::IpNet::from))
                        })
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .context("invalid udphop address")?;
                    ensure!(local || remote || once, "udphop without a mode");
                    // Without a remote mode the dialled address is kept.
                    let rewrite = remote || once;
                    after_hop = true;
                    out.hop = Some(Hop {
                        local,
                        remote,
                        interval,
                        ips: if rewrite { ips } else { Vec::new() },
                        ports: if rewrite {
                            ports(&settings.remote_ports)?
                        } else {
                            Vec::new()
                        },
                    });
                }
                kind => {
                    match UdpLayer::compile(crate::finalmask::CRYPTO, kind, &mask.settings, client)?
                    {
                        Some(layer) => out.layers.layers.push(layer),
                        None => bail!("unsupported UDP finalmask {kind}"),
                    }
                }
            }
        }
        ensure!(
            !out.gecko_with_layers(),
            "salamander packetSize (gecko) cannot be combined with other UDP finalmask layers"
        );
        out.fixed_overhead = out
            .layers
            .fixed_overhead()
            .map(|oh| oh + if out.obfs.is_some() { SALT } else { 0 });
        Ok(out)
    }

    /// Encodes a single UDP payload through all configured layers (and `salamander` if present).
    /// Returns `(noise_packets_to_send_first, encoded_packet)`.
    #[cfg(test)]
    pub fn seal_packet(&self, peer: SocketAddr, payload: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
        seal_packet(self.obfs.as_ref(), &self.layers, peer, payload)
    }

    /// Decodes a single incoming UDP wire datagram through `salamander` and all configured layers
    /// in reverse order. Returns `None` if the packet should be dropped (filter / bad auth / punch).
    #[cfg(test)]
    pub fn open_packet(&self, peer: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        open_packet(self.obfs.as_ref(), &self.layers, peer, wire)
    }

    /// Puts the mask on `socket`. `peer` is the server a client dials, and
    /// `reopen` makes the sockets it hops to.
    pub fn wrap(
        &self,
        socket: std::net::UdpSocket,
        peer: Option<SocketAddr>,
        reopen: impl Fn() -> Result<std::net::UdpSocket> + Send + 'static,
    ) -> Result<Arc<dyn AsyncUdpSocket>> {
        let local = socket.local_addr().ok();
        let inner = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        if self.is_empty() {
            return Ok(inner);
        }
        let mut layers = self.layers.clone();
        for layer in &mut layers.layers {
            if let UdpLayer::HeaderCustom(custom) = layer {
                // The `local_*` / `dst_*` names of header-custom transforms.
                custom.set_local_addr(local);
            }
        }
        let hop_local = self.hop.as_ref().is_some_and(|h| h.local && peer.is_some());
        let hop = self.hop.as_ref().zip(peer).map(|(hop, peer)| {
            let picked = hop.pick(peer);
            Hopping {
                peer,
                now: if hop.remote {
                    HopDest::Dynamic(RwLock::new(picked))
                } else {
                    HopDest::Fixed(picked)
                },
            }
        });
        let can_open_in_slice = layers.can_open_in_slice();
        let masked = Arc::new(Masked {
            base_socket: inner.clone(),
            hop_local,
            sockets: RwLock::new(Sockets {
                current: inner,
                previous: None,
            }),
            generation: AtomicU64::new(0),
            receiver: Mutex::new(None),
            obfs: self.obfs.clone(),
            hop,
            layers,
            fixed_overhead: self.fixed_overhead,
            can_open_in_slice,
            message: AtomicU8::new(0),
            reassembly: Mutex::default(),
            has_pending: AtomicBool::new(false),
            pending: Mutex::default(),
        });
        if let Some(hop) = self.hop.clone()
            && masked.hop.is_some()
            && (hop.local || hop.remote)
        {
            let weak = Arc::downgrade(&masked);
            tokio::spawn(async move {
                loop {
                    let seconds = hop.interval.random().max(5) as u64;
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    let Some(masked) = weak.upgrade() else { break };
                    if let Err(error) = masked.hop(&hop, &reopen) {
                        crate::log::warn(
                            "transport/internet/finalmask",
                            &format!("udphop failed: {error:#}"),
                        );
                    }
                }
            });
        }
        Ok(masked)
    }
}

fn random(bound: u64) -> u64 {
    let mut bytes = [0; 8];
    let _ = crate::shadowsocks::fill_random(&mut bytes);
    u64::from_ne_bytes(bytes) % bound.max(1)
}

impl Hop {
    /// The next destination; what is not listed stays as dialled.
    fn pick(&self, from: SocketAddr) -> SocketAddr {
        let mut to = from;
        if !self.ports.is_empty() {
            let total: u64 = self.ports.iter().map(|&(a, b)| u64::from(b - a) + 1).sum();
            let mut index = random(total);
            for &(first, last) in &self.ports {
                let size = u64::from(last - first) + 1;
                if index < size {
                    to.set_port(first + index as u16);
                    break;
                }
                index -= size;
            }
        }
        if !self.ips.is_empty() {
            let network = self.ips[random(self.ips.len() as u64) as usize];
            let address = match (network.network(), network.hostmask()) {
                (IpAddr::V4(base), IpAddr::V4(mask)) => {
                    let host = random(u64::from(u32::MAX) + 1) as u32 & u32::from(mask);
                    IpAddr::V4((u32::from(base) | host).into())
                }
                (IpAddr::V6(base), IpAddr::V6(mask)) => {
                    let mut bytes = [0; 16];
                    let _ = aws_lc_rs::rand::fill(&mut bytes);
                    let host = u128::from_ne_bytes(bytes) & u128::from(mask);
                    IpAddr::V6((u128::from(base) | host).into())
                }
                _ => network.addr(),
            };
            // The socket speaks one family only.
            if address.is_ipv4() == from.is_ipv4() {
                to.set_ip(address);
            }
        }
        to
    }
}

impl Obfs {
    #[inline]
    fn derive_key(&self, salt: &[u8; SALT]) -> [u8; 32] {
        if let Some((mut block, pw_len)) = self.fast_block {
            block[pw_len..pw_len + SALT].copy_from_slice(salt);
            return blake2b_256_one_block(&block, pw_len + SALT);
        }
        let mut hasher = self.keyed.clone();
        hasher.update(salt);
        hasher.finalize().into()
    }

    /// Appends the salt and the obfuscated `packet` in a single fused copy+XOR pass.
    #[inline]
    fn seal(&self, packet: &[u8], out: &mut Vec<u8>) {
        let mut salt = [0u8; SALT];
        let _ = crate::shadowsocks::fill_random(&mut salt);
        let key = self.derive_key(&salt);
        let start = out.len();
        out.resize(start + SALT + packet.len(), 0);
        out[start..start + SALT].copy_from_slice(&salt);
        xor_copy_into(
            packet,
            &mut out[start + SALT..start + SALT + packet.len()],
            &key,
        );
    }

    /// Writes a random salt into `buf[salt_pos..salt_pos + SALT]` and XORs
    /// `buf[salt_pos + SALT..end]` in place (used for zero-copy layered GSO).
    #[inline]
    fn seal_in_place_at(&self, buf: &mut [u8], salt_pos: usize, end: usize) {
        let mut salt = [0u8; SALT];
        let _ = crate::shadowsocks::fill_random(&mut salt);
        let key = self.derive_key(&salt);
        buf[salt_pos..salt_pos + SALT].copy_from_slice(&salt);
        xor_in_place(&mut buf[salt_pos + SALT..end], &key);
    }

    /// Recovers the packet in `buffer[at..at + length]` and writes it to `to`
    /// (`to <= at`) in a single fused shift+XOR pass.
    #[inline]
    fn open(&self, buffer: &mut [u8], at: usize, length: usize, to: usize) -> usize {
        if length <= SALT {
            return 0;
        }
        let salt: [u8; SALT] = buffer[at..at + SALT].try_into().unwrap();
        let key = self.derive_key(&salt);
        let plain_len = length - SALT;
        xor_move_left(buffer, at + SALT, to, plain_len, &key);
        plain_len
    }
}

/// The fragments of one gecko handshake packet.
struct Partial {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total_len: usize,
    deadline: Instant,
    generation: u64,
}

#[derive(Default)]
struct Reassembly {
    packets: HashMap<(SocketAddr, u8), Partial>,
    per_source: HashMap<SocketAddr, u8>,
    /// FIFO expiry/eviction queue ordered by insertion deadline. `generation`
    /// disambiguates a reused `(SocketAddr, u8)` key after completion/expiry.
    expiry: VecDeque<(Instant, (SocketAddr, u8), u64)>,
    next_gen: u64,
}

impl Reassembly {
    fn remove_packet(&mut self, key: &(SocketAddr, u8)) -> Option<Partial> {
        let removed = self.packets.remove(key)?;
        if let std::collections::hash_map::Entry::Occupied(mut count) = self.per_source.entry(key.0)
        {
            let value = count.get_mut();
            *value = value.saturating_sub(1);
            if *value == 0 {
                count.remove();
            }
        }
        Some(removed)
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some(&(deadline, key, generation)) = self.expiry.front() {
            if deadline > now {
                break;
            }
            self.expiry.pop_front();
            if self
                .packets
                .get(&key)
                .is_some_and(|p| p.generation == generation)
            {
                self.remove_packet(&key);
            }
        }
    }

    fn evict_oldest(&mut self) {
        while let Some((_, key, generation)) = self.expiry.pop_front() {
            if self
                .packets
                .get(&key)
                .is_some_and(|p| p.generation == generation)
            {
                self.remove_packet(&key);
                return;
            }
        }
        if let Some(&key) = self.packets.keys().next() {
            self.remove_packet(&key);
        }
    }

    fn maybe_compact(&mut self) {
        let limit = self.packets.len().saturating_mul(2).max(64);
        if self.expiry.len() <= limit {
            return;
        }
        self.expiry.retain(|&(_, key, generation)| {
            self.packets
                .get(&key)
                .is_some_and(|p| p.generation == generation)
        });
    }

    /// Takes one frame; the whole packet once its last fragment is in.
    fn push(&mut self, from: SocketAddr, frame: &[u8]) -> Option<Vec<u8>> {
        self.push_at(from, frame, Instant::now())
    }

    fn push_at(&mut self, from: SocketAddr, frame: &[u8], now: Instant) -> Option<Vec<u8>> {
        let gecko::Frame {
            msg_id: id,
            index,
            total,
            chunk: data,
        } = gecko::parse_frame(frame)?;
        let key = (from, id);
        // An expired partial must not be completed by a later message reusing the id.
        if self.packets.get(&key).is_some_and(|p| p.deadline <= now) {
            self.remove_packet(&key);
        }
        if !self.packets.contains_key(&key) {
            self.purge_expired(now);
            if usize::from(self.per_source.get(&from).copied().unwrap_or(0)) >= MAX_PER_SOURCE {
                return None;
            }
            while self.packets.len() >= MAX_REASSEMBLY {
                self.evict_oldest();
            }
            self.next_gen = self.next_gen.wrapping_add(1);
            let generation = self.next_gen;
            let deadline = now + gecko::REASSEMBLY_TTL;
            self.packets.insert(
                key,
                Partial {
                    chunks: vec![None; usize::from(total)],
                    received: 0,
                    total_len: 0,
                    deadline,
                    generation,
                },
            );
            *self.per_source.entry(from).or_insert(0) += 1;
            self.expiry.push_back((deadline, key, generation));
            self.maybe_compact();
        }
        let partial = self.packets.get_mut(&key)?;
        if partial.chunks.len() != usize::from(total) {
            return None;
        }
        let slot = &mut partial.chunks[usize::from(index)];
        if slot.is_some() {
            return None;
        }
        *slot = Some(data.to_vec());
        partial.received += 1;
        partial.total_len += data.len();
        if partial.received < partial.chunks.len() {
            return None;
        }
        let whole = self.remove_packet(&key)?;
        self.maybe_compact();
        let mut out = Vec::with_capacity(whole.total_len);
        for chunk in whole.chunks.into_iter().flatten() {
            out.extend_from_slice(&chunk);
        }
        Some(out)
    }
}

/// [`UdpMask::seal_packet`] on borrowed parts (used by tests).
#[cfg(test)]
fn seal_packet(
    obfs: Option<&Obfs>,
    layers: &UdpLayers,
    peer: SocketAddr,
    payload: &[u8],
) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let (mut noise_out, mut buf) = layers.seal(peer, payload)?;
    if let Some(obfs) = obfs {
        // Noise and header-custom handshake requests (the datagrams that go
        // first) sit above salamander in the list, so they are obfuscated too.
        for noise in &mut noise_out {
            let mut sealed = Vec::with_capacity(SALT + noise.len());
            obfs.seal(noise, &mut sealed);
            *noise = sealed;
        }
        let mut sealed = Vec::with_capacity(SALT + buf.len());
        obfs.seal(&buf, &mut sealed);
        buf = sealed;
    }
    Ok((noise_out, buf))
}

/// [`UdpMask::open_packet`] on borrowed parts.
#[cfg(test)]
fn open_packet(
    obfs: Option<&Obfs>,
    layers: &UdpLayers,
    peer: SocketAddr,
    wire: &[u8],
) -> Option<Vec<u8>> {
    open_packet_replies(obfs, layers, peer, wire)?.payload
}

/// Like [`open_packet`], also returning what to send back to `peer` (a
/// standalone `header-custom` server's handshake replies, already through
/// salamander). `None` drops the datagram; `payload: None` means it was
/// consumed by a layer (a handshake datagram).
#[cfg(test)]
fn open_packet_replies(
    obfs: Option<&Obfs>,
    layers: &UdpLayers,
    peer: SocketAddr,
    wire: &[u8],
) -> Option<UdpOpened> {
    let mut replies = Vec::new();
    let mut out = Vec::with_capacity(wire.len());
    let has_payload = open_packet_into(obfs, layers, peer, wire, &mut replies, &mut out)?;
    Some(UdpOpened {
        payload: if has_payload { Some(out) } else { None },
        replies,
    })
}

/// Opens `wire` into reusable `out` and `replies`, avoiding per-packet heap
/// allocations on the hot receive path.
fn open_packet_into(
    obfs: Option<&Obfs>,
    layers: &UdpLayers,
    peer: SocketAddr,
    wire: &[u8],
    replies: &mut Vec<Vec<u8>>,
    out: &mut Vec<u8>,
) -> Option<bool> {
    if !layers.permits(peer.ip()) {
        return None;
    }
    replies.clear();
    let has_payload = if let Some(obfs) = obfs {
        out.clear();
        out.extend_from_slice(wire);
        let len = out.len();
        let opened = obfs.open(out, 0, len, 0);
        if opened == 0 {
            return None;
        }
        out.truncate(opened);
        layers.open_in_place(peer, replies, out)?
    } else {
        layers.open_into(peer, wire, replies, out)?
    };
    if let Some(obfs) = obfs {
        for reply in replies.iter_mut() {
            let mut sealed = Vec::with_capacity(SALT + reply.len());
            obfs.seal(reply, &mut sealed);
            *reply = sealed;
        }
    }
    Some(has_payload)
}

struct Sockets {
    current: Arc<dyn AsyncUdpSocket>,
    /// Still answered on until the next hop.
    previous: Option<Arc<dyn AsyncUdpSocket>>,
}

enum HopDest {
    /// Static destination (`perConnRemote` / `intervalLocal`): zero lock per packet.
    Fixed(SocketAddr),
    /// Periodically rotated destination (`intervalRemote`).
    Dynamic(RwLock<SocketAddr>),
}

impl HopDest {
    #[inline]
    fn get(&self) -> SocketAddr {
        match self {
            Self::Fixed(addr) => *addr,
            Self::Dynamic(lock) => *lock.read().unwrap(),
        }
    }
}

struct Hopping {
    /// The address quinn knows the server by.
    peer: SocketAddr,
    now: HopDest,
}

struct Masked {
    /// Initial socket used directly when `hop_local == false`, avoiding
    /// per-packet `RwLock::read()` and `Arc::clone()`.
    base_socket: Arc<dyn AsyncUdpSocket>,
    /// True iff `udphop` may swap the local socket (`intervalLocal`).
    hop_local: bool,
    sockets: RwLock<Sockets>,
    /// Counts new sockets, so writability pollers follow.
    generation: AtomicU64,
    /// The task reading, to be woken when there is a new socket to read.
    receiver: Mutex<Option<Waker>>,
    obfs: Option<Obfs>,
    hop: Option<Hopping>,
    layers: UdpLayers,
    /// Precomputed deterministic per-datagram overhead (layers + optional
    /// Salamander salt) enabling single-syscall GSO batching.
    fixed_overhead: Option<usize>,
    /// True iff `layers` can decode strictly in-place inside a raw slice.
    can_open_in_slice: bool,
    message: AtomicU8,
    reassembly: Mutex<Reassembly>,
    /// Fast-path flag indicating `pending` may contain buffered packets.
    has_pending: AtomicBool,
    /// Packets recovered but not yet handed to quinn.
    pending: Mutex<VecDeque<(Vec<u8>, RecvMeta)>>,
}

impl std::fmt::Debug for Masked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("masked UDP socket")
    }
}

impl Masked {
    /// Layers other than a lone filter go through `seal_packet`/`open_packet`;
    /// with gecko only a filter can be present (see `compile`).
    fn layered(&self) -> bool {
        !self.layers.is_empty() && self.obfs.as_ref().is_none_or(|obfs| obfs.gecko.is_none())
    }

    fn hop(&self, hop: &Hop, reopen: &impl Fn() -> Result<std::net::UdpSocket>) -> Result<()> {
        let Some(state) = &self.hop else {
            return Ok(());
        };
        if hop.remote {
            if let HopDest::Dynamic(lock) = &state.now {
                let mut now = lock.write().unwrap();
                *now = hop.pick(*now);
            }
        }
        if hop.local {
            let socket = quinn::TokioRuntime.wrap_udp_socket(reopen()?)?;
            let mut sockets = self.sockets.write().unwrap();
            sockets.previous = Some(std::mem::replace(&mut sockets.current, socket));
            drop(sockets);
            self.generation.fetch_add(1, Relaxed);
            if let Some(waker) = self.receiver.lock().unwrap().take() {
                waker.wake();
            }
        }
        Ok(())
    }

    fn send_gecko(
        &self,
        socket: &dyn AsyncUdpSocket,
        transmit: &Transmit<'_>,
        obfs: &Obfs,
        (low, high): (usize, usize),
        packet: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let send = |out: &[u8]| {
            socket.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: out,
                segment_size: None,
                src_ip: transmit.src_ip,
            })
        };
        // Only long headers, the handshake, are cut up.
        if !gecko::is_fragmented(packet) {
            out.clear();
            obfs.seal(packet, out);
            return send(out);
        }
        let count = gecko::chunk_count(random(7));
        let id = self.message.fetch_add(1, Relaxed).wrapping_add(1);
        let mut frame = Vec::new();
        for index in 0..count {
            let chunk = &packet[gecko::chunk_range(packet.len(), count, index)];
            let padding = gecko::pad_len(low, high, chunk.len(), |low, high| {
                low + random((high - low + 1) as u64) as usize
            });
            frame.clear();
            gecko::write_frame(&mut frame, id, index, count, padding, chunk, |pad| {
                let _ = crate::shadowsocks::fill_random(pad);
            });
            out.clear();
            obfs.seal(&frame, out);
            send(out)?;
        }
        Ok(())
    }

    /// Removes the obfuscation from what one receive put in `buffer`.
    fn unmask(&self, obfs: &Obfs, buffer: &mut [u8], meta: &mut RecvMeta) {
        let stride = meta.stride.max(1);
        if obfs.gecko.is_none() {
            let mut written = 0;
            for at in (0..meta.len).step_by(stride) {
                let length = stride.min(meta.len - at);
                written += obfs.open(buffer, at, length, written);
            }
            meta.len = written;
            meta.stride = stride.saturating_sub(SALT).max(1);
            return;
        }
        if !self.layers.permits(meta.addr.ip()) {
            meta.len = 0;
            return;
        }
        // Fast path: single datagram in `buffer` (99.99% of steady-state Gecko
        // packets are short-header and non-fragmented): decode directly in place
        // with zero heap allocation, zero mutex, and zero extra poll.
        if meta.len <= stride {
            let size = obfs.open(buffer, 0, meta.len, 0);
            if size == 0 {
                meta.len = 0;
                return;
            }
            if !gecko::is_fragmented(&buffer[..size]) {
                meta.len = size;
                meta.stride = size.max(1);
                return;
            }
            let whole = self
                .reassembly
                .lock()
                .unwrap()
                .push(meta.addr, &buffer[..size]);
            match whole {
                Some(pkt) if pkt.len() <= buffer.len() => {
                    buffer[..pkt.len()].copy_from_slice(&pkt);
                    meta.len = pkt.len();
                    meta.stride = pkt.len().max(1);
                }
                Some(pkt) => {
                    let mut m = *meta;
                    m.len = pkt.len();
                    m.stride = pkt.len().max(1);
                    let mut pending = self.pending.lock().unwrap();
                    pending.push_back((pkt, m));
                    self.has_pending.store(true, Release);
                    meta.len = 0;
                }
                None => {
                    meta.len = 0;
                }
            }
            return;
        }

        // Multi-segment GRO batch in Gecko mode: compact uniform non-fragmented
        // short-header packets directly in place inside `buffer` (zero alloc /
        // mutex / extra poll). Spill to `pending` only if a handshake fragment
        // or non-uniform mid-batch length breaks the GRO stride invariant.
        let mut written = 0usize;
        let mut in_place_stride = 0usize;
        let mut prev_was_short = false;
        let mut spilled: Option<Vec<Vec<u8>>> = None;

        for at in (0..meta.len).step_by(stride) {
            let length = stride.min(meta.len - at);
            let target = if spilled.is_none() { written } else { at };
            let size = obfs.open(buffer, at, length, target);
            if size == 0 {
                continue;
            }
            if spilled.is_none() {
                let is_frag = gecko::is_fragmented(&buffer[written..written + size]);
                let uniform_ok = !is_frag
                    && !prev_was_short
                    && (in_place_stride == 0 || size <= in_place_stride);
                if uniform_ok {
                    if in_place_stride == 0 {
                        in_place_stride = size;
                    } else if size < in_place_stride {
                        prev_was_short = true;
                    }
                    written += size;
                    continue;
                }
                // Spill already-compacted packets into `ready`, then handle current.
                let mut ready = Vec::new();
                if written > 0 {
                    let step = in_place_stride.max(1);
                    for off in (0..written).step_by(step) {
                        let seg_len = step.min(written - off);
                        ready.push(buffer[off..off + seg_len].to_vec());
                    }
                }
                if !is_frag {
                    ready.push(buffer[written..written + size].to_vec());
                } else {
                    ready.extend(
                        self.reassembly
                            .lock()
                            .unwrap()
                            .push(meta.addr, &buffer[written..written + size]),
                    );
                }
                spilled = Some(ready);
            } else {
                let ready = spilled.as_mut().unwrap();
                let packet = &buffer[at..at + size];
                if !gecko::is_fragmented(packet) {
                    ready.push(packet.to_vec());
                } else {
                    ready.extend(self.reassembly.lock().unwrap().push(meta.addr, packet));
                }
            }
        }

        match spilled {
            None => {
                meta.len = written;
                meta.stride = in_place_stride.max(1);
            }
            Some(ready) => {
                if ready.len() == 1 && ready[0].len() <= buffer.len() {
                    let pkt = &ready[0];
                    buffer[..pkt.len()].copy_from_slice(pkt);
                    meta.len = pkt.len();
                    meta.stride = pkt.len().max(1);
                    return;
                }
                if !ready.is_empty() {
                    let mut pending = self.pending.lock().unwrap();
                    for packet in ready {
                        let mut m = *meta;
                        m.len = packet.len();
                        m.stride = packet.len().max(1);
                        pending.push_back((packet, m));
                    }
                    self.has_pending.store(true, Release);
                }
                meta.len = 0;
            }
        }
    }

    /// Sends what the layers answered (a `header-custom` handshake reply) to
    /// the peer the datagram came from. Best effort, as any UDP send.
    fn send_replies(&self, from: SocketAddr, replies: &[Vec<u8>]) {
        if replies.is_empty() {
            return;
        }
        let destination = match &self.hop {
            Some(hop) => hop.now.get(),
            None => from,
        };
        let send_on = |socket: &dyn AsyncUdpSocket| {
            for reply in replies {
                let _ = socket.try_send(&Transmit {
                    destination,
                    ecn: None,
                    contents: reply,
                    segment_size: None,
                    src_ip: None,
                });
            }
        };
        if !self.hop_local {
            send_on(&*self.base_socket);
        } else {
            let socket = self.sockets.read().unwrap().current.clone();
            send_on(&*socket);
        }
    }

    /// Seals and dispatches any layer-generated replies (e.g. standalone
    /// `header-custom` server replies), applying outer Salamander if present.
    fn send_layer_replies(&self, peer: SocketAddr, replies: &mut Vec<Vec<u8>>) {
        if replies.is_empty() {
            return;
        }
        if let Some(obfs) = &self.obfs {
            for reply in replies.iter_mut() {
                let mut sealed = Vec::with_capacity(SALT + reply.len());
                obfs.seal(reply, &mut sealed);
                *reply = sealed;
            }
        }
        self.send_replies(peer, replies);
    }

    fn unmask_layers(&self, buffer: &mut [u8], meta: &mut RecvMeta) {
        thread_local! {
            static RECV_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
            static REPLIES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        if !self.layers.permits(meta.addr.ip()) {
            meta.len = 0;
            return;
        }
        let stride = meta.stride.max(1);

        // Zero-`RECV_BUF` in-place slice fast path when all layers support
        // direct slice decoding (every layer except `sudoku` and `xdns`).
        if self.can_open_in_slice {
            REPLIES.with_borrow_mut(|replies| {
                // Single datagram in `buffer` (non-GRO): decode strictly in place.
                if meta.len <= stride {
                    let work_len = if let Some(obfs) = &self.obfs {
                        let opened = obfs.open(buffer, 0, meta.len, 0);
                        if opened == 0 {
                            meta.len = 0;
                            return;
                        }
                        opened
                    } else {
                        meta.len
                    };
                    replies.clear();
                    let Some(maybe_range) = self.layers.open_slice_in_place(
                        meta.addr,
                        &mut buffer[..work_len],
                        replies,
                    ) else {
                        meta.len = 0;
                        return;
                    };
                    self.send_layer_replies(meta.addr, replies);
                    let Some(range) = maybe_range else {
                        meta.len = 0;
                        return;
                    };
                    let plain_len = range.len();
                    if range.start > 0 {
                        buffer.copy_within(range, 0);
                    }
                    meta.len = plain_len;
                    meta.stride = plain_len.max(1);
                    return;
                }

                // Multi-segment GRO batch: decode each segment in place inside
                // `buffer` and compact equal-stride packets directly at `0..written`
                // with zero heap alloc, zero mutex, and zero extra poll.
                let mut written = 0usize;
                let mut in_place_stride = 0usize;
                let mut prev_was_short = false;
                let mut spilled: Option<Vec<Vec<u8>>> = None;

                for at in (0..meta.len).step_by(stride) {
                    let length = stride.min(meta.len - at);
                    let (seg_start, seg_len) = if let Some(obfs) = &self.obfs {
                        let opened = obfs.open(buffer, at, length, at);
                        if opened == 0 {
                            continue;
                        }
                        (at, opened)
                    } else {
                        (at, length)
                    };
                    replies.clear();
                    let Some(maybe_range) = self.layers.open_slice_in_place(
                        meta.addr,
                        &mut buffer[seg_start..seg_start + seg_len],
                        replies,
                    ) else {
                        continue;
                    };
                    self.send_layer_replies(meta.addr, replies);
                    let Some(rel_range) = maybe_range else {
                        continue;
                    };
                    let abs_start = seg_start + rel_range.start;
                    let abs_end = seg_start + rel_range.end;
                    let plain_len = abs_end - abs_start;

                    if spilled.is_none() {
                        let uniform_ok = !prev_was_short
                            && (in_place_stride == 0 || plain_len <= in_place_stride);
                        if uniform_ok {
                            if abs_start != written {
                                buffer.copy_within(abs_start..abs_end, written);
                            }
                            if in_place_stride == 0 {
                                in_place_stride = plain_len;
                            } else if plain_len < in_place_stride {
                                prev_was_short = true;
                            }
                            written += plain_len;
                            continue;
                        }
                        let mut ready = Vec::new();
                        if written > 0 {
                            let step = in_place_stride.max(1);
                            for off in (0..written).step_by(step) {
                                let sl = step.min(written - off);
                                ready.push(buffer[off..off + sl].to_vec());
                            }
                        }
                        ready.push(buffer[abs_start..abs_end].to_vec());
                        spilled = Some(ready);
                    } else {
                        spilled
                            .as_mut()
                            .unwrap()
                            .push(buffer[abs_start..abs_end].to_vec());
                    }
                }

                match spilled {
                    None => {
                        meta.len = written;
                        meta.stride = in_place_stride.max(1);
                    }
                    Some(ready) => {
                        if ready.len() == 1 && ready[0].len() <= buffer.len() {
                            let plain = &ready[0];
                            buffer[..plain.len()].copy_from_slice(plain);
                            meta.len = plain.len();
                            meta.stride = plain.len().max(1);
                            return;
                        }
                        if !ready.is_empty() {
                            let mut pending = self.pending.lock().unwrap();
                            for packet in ready {
                                let mut m = *meta;
                                m.len = packet.len();
                                m.stride = packet.len().max(1);
                                pending.push_back((packet, m));
                            }
                            self.has_pending.store(true, Release);
                        }
                        meta.len = 0;
                    }
                }
            });
            return;
        }

        // General path for expanding/transforming layers (`sudoku` / `xdns`).
        if meta.len <= stride {
            RECV_BUF.with_borrow_mut(|out| {
                REPLIES.with_borrow_mut(|replies| {
                    let wire = &buffer[..meta.len];
                    let Some(has_payload) = open_packet_into(
                        self.obfs.as_ref(),
                        &self.layers,
                        meta.addr,
                        wire,
                        replies,
                        out,
                    ) else {
                        meta.len = 0;
                        return;
                    };
                    if !replies.is_empty() {
                        self.send_replies(meta.addr, replies);
                    }
                    if !has_payload {
                        meta.len = 0;
                        return;
                    }
                    if out.len() <= buffer.len() {
                        buffer[..out.len()].copy_from_slice(out);
                        meta.len = out.len();
                        meta.stride = out.len().max(1);
                    } else {
                        let mut m = *meta;
                        m.len = out.len();
                        m.stride = out.len().max(1);
                        let mut pending = self.pending.lock().unwrap();
                        pending.push_back((out.clone(), m));
                        self.has_pending.store(true, Release);
                        meta.len = 0;
                    }
                })
            });
            return;
        }

        let mut ready = Vec::new();
        RECV_BUF.with_borrow_mut(|out| {
            REPLIES.with_borrow_mut(|replies| {
                for at in (0..meta.len).step_by(stride) {
                    let length = stride.min(meta.len - at);
                    let wire = &buffer[at..at + length];
                    let Some(has_payload) = open_packet_into(
                        self.obfs.as_ref(),
                        &self.layers,
                        meta.addr,
                        wire,
                        replies,
                        out,
                    ) else {
                        continue;
                    };
                    if !replies.is_empty() {
                        self.send_replies(meta.addr, replies);
                    }
                    if has_payload {
                        ready.push(out.clone());
                    }
                }
            })
        });
        if ready.len() == 1 && ready[0].len() <= buffer.len() {
            let plain = &ready[0];
            buffer[..plain.len()].copy_from_slice(plain);
            meta.len = plain.len();
            meta.stride = plain.len().max(1);
            return;
        }
        // Compact equal-stride decoded GRO segments directly into `buffer` if they fit.
        if !ready.is_empty() {
            let first_len = ready[0].len();
            let total_len: usize = ready.iter().map(Vec::len).sum();
            let uniform = total_len <= buffer.len()
                && ready[..ready.len() - 1]
                    .iter()
                    .all(|p| p.len() == first_len)
                && ready.last().unwrap().len() <= first_len;
            if uniform {
                let mut off = 0usize;
                for pkt in &ready {
                    buffer[off..off + pkt.len()].copy_from_slice(pkt);
                    off += pkt.len();
                }
                meta.len = off;
                meta.stride = first_len.max(1);
                return;
            }
            let mut pending = self.pending.lock().unwrap();
            for packet in ready {
                let mut m = *meta;
                m.len = packet.len();
                m.stride = packet.len().max(1);
                pending.push_back((packet, m));
            }
            self.has_pending.store(true, Release);
        }
        meta.len = 0;
    }

    fn try_send_on(&self, socket: &dyn AsyncUdpSocket, transmit: &Transmit<'_>) -> io::Result<()> {
        thread_local! {
            static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
            static NOISES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        // Layer state is keyed by the address quinn dialled (receive is
        // normalised to it), not by the hopped destination.
        let layer_peer = transmit.destination;
        let destination = match &self.hop {
            Some(hop) => hop.now.get(),
            None => transmit.destination,
        };
        let transmit = Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);

        if self.layered() {
            // Fixed-overhead fast path: seal every GSO segment directly into
            // `BUFFER` (with headroom for headers + optional Salamander salt,
            // zero `copy_within`) and emit ONE single GSO `try_send`.
            if let Some(total_oh) = self.fixed_overhead {
                return BUFFER.with_borrow_mut(|out| {
                    NOISES.with_borrow_mut(|noises| {
                        out.clear();
                        let extra_prefix = if self.obfs.is_some() { SALT } else { 0 };
                        let seg_count = transmit.contents.len().div_ceil(segment).max(1);
                        out.reserve(transmit.contents.len() + seg_count * total_oh);
                        for packet in transmit.contents.chunks(segment) {
                            noises.clear();
                            let seg_base = out.len();
                            let sealed_range = self
                                .layers
                                .seal_append_with_prefix(
                                    layer_peer,
                                    packet,
                                    extra_prefix,
                                    noises,
                                    out,
                                )
                                .map_err(|e| io::Error::other(e.to_string()))?;
                            if let Some(obfs) = &self.obfs {
                                obfs.seal_in_place_at(out, seg_base, sealed_range.end);
                            }
                        }
                        socket.try_send(&Transmit {
                            contents: out,
                            segment_size: transmit.segment_size.map(|size| size + total_oh),
                            ..transmit
                        })
                    })
                });
            }

            return BUFFER.with_borrow_mut(|out| {
                NOISES.with_borrow_mut(|noises| {
                    let extra_prefix = if self.obfs.is_some() { SALT } else { 0 };
                    for packet in transmit.contents.chunks(segment) {
                        noises.clear();
                        out.clear();
                        let sealed_range = self
                            .layers
                            .seal_append_with_prefix(layer_peer, packet, extra_prefix, noises, out)
                            .map_err(|e| io::Error::other(e.to_string()))?;
                        if let Some(obfs) = &self.obfs {
                            for n in noises.drain(..) {
                                let mut sealed = Vec::with_capacity(SALT + n.len());
                                obfs.seal(&n, &mut sealed);
                                let _ = socket.try_send(&Transmit {
                                    destination: transmit.destination,
                                    ecn: transmit.ecn,
                                    contents: &sealed,
                                    segment_size: None,
                                    src_ip: transmit.src_ip,
                                });
                            }
                            obfs.seal_in_place_at(out, 0, sealed_range.end);
                            socket.try_send(&Transmit {
                                destination: transmit.destination,
                                ecn: transmit.ecn,
                                contents: &out[..sealed_range.end],
                                segment_size: None,
                                src_ip: transmit.src_ip,
                            })?;
                        } else {
                            for n in noises.drain(..) {
                                let _ = socket.try_send(&Transmit {
                                    destination: transmit.destination,
                                    ecn: transmit.ecn,
                                    contents: &n,
                                    segment_size: None,
                                    src_ip: transmit.src_ip,
                                });
                            }
                            socket.try_send(&Transmit {
                                destination: transmit.destination,
                                ecn: transmit.ecn,
                                contents: &out[sealed_range.start..sealed_range.end],
                                segment_size: None,
                                src_ip: transmit.src_ip,
                            })?;
                        }
                    }
                    Ok(())
                })
            });
        }

        let Some(obfs) = &self.obfs else {
            return socket.try_send(&transmit);
        };
        BUFFER.with_borrow_mut(|out| {
            if let Some(range) = obfs.gecko {
                for packet in transmit.contents.chunks(segment) {
                    self.send_gecko(socket, &transmit, obfs, range, packet, out)?;
                }
                return Ok(());
            }
            out.clear();
            for packet in transmit.contents.chunks(segment) {
                obfs.seal(packet, out);
            }
            socket.try_send(&Transmit {
                contents: out,
                segment_size: transmit.segment_size.map(|size| size + SALT),
                ..transmit
            })
        })
    }
}

impl AsyncUdpSocket for Masked {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let (generation, inner) = if !self.hop_local {
            (0, self.base_socket.clone().create_io_poller())
        } else {
            (
                self.generation.load(Relaxed),
                self.sockets
                    .read()
                    .unwrap()
                    .current
                    .clone()
                    .create_io_poller(),
            )
        };
        Box::pin(Poller {
            socket: self,
            generation,
            inner,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if !self.hop_local {
            self.try_send_on(&*self.base_socket, transmit)
        } else {
            let socket = self.sockets.read().unwrap().current.clone();
            self.try_send_on(&*socket, transmit)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.has_pending.load(Acquire) {
            let mut pending = self.pending.lock().unwrap();
            let mut count = 0;
            while count < buffers.len().min(meta.len()) {
                let Some((packet, info)) = pending.pop_front() else {
                    break;
                };
                if packet.len() <= buffers[count].len() {
                    buffers[count][..packet.len()].copy_from_slice(&packet);
                    meta[count] = info;
                    count += 1;
                }
            }
            if pending.is_empty() {
                self.has_pending.store(false, Release);
            }
            if count > 0 {
                return Poll::Ready(Ok(count));
            }
        }
        let received = if !self.hop_local {
            self.base_socket.poll_recv(cx, buffers, meta)
        } else {
            {
                let mut slot = self.receiver.lock().unwrap();
                if slot.as_ref().is_none_or(|w| !w.will_wake(cx.waker())) {
                    *slot = Some(cx.waker().clone());
                }
            }
            let (current, previous) = {
                let sockets = self.sockets.read().unwrap();
                (sockets.current.clone(), sockets.previous.clone())
            };
            let mut received = current.poll_recv(cx, buffers, meta);
            if received.is_pending()
                && let Some(previous) = previous
            {
                // An old socket's errors are of no consequence.
                if let Poll::Ready(Ok(count)) = previous.poll_recv(cx, buffers, meta) {
                    received = Poll::Ready(Ok(count));
                }
            }
            received
        };
        let Poll::Ready(Ok(count)) = received else {
            return received;
        };
        for (buffer, meta) in buffers.iter_mut().zip(meta.iter_mut()).take(count) {
            if let Some(hop) = &self.hop {
                meta.addr = hop.peer;
            }
            if self.layered() {
                self.unmask_layers(buffer, meta);
            } else if let Some(obfs) = &self.obfs {
                self.unmask(obfs, buffer, meta);
            }
        }
        // What went to the queue is collected on the next call.
        if self.has_pending.load(Acquire) {
            cx.waker().wake_by_ref();
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        if !self.hop_local {
            self.base_socket.local_addr()
        } else {
            self.sockets.read().unwrap().current.local_addr()
        }
    }

    fn max_transmit_segments(&self) -> usize {
        if !self.hop_local {
            self.base_socket.max_transmit_segments()
        } else {
            self.sockets.read().unwrap().current.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        if !self.hop_local {
            self.base_socket.max_receive_segments()
        } else {
            self.sockets.read().unwrap().current.max_receive_segments()
        }
    }

    fn may_fragment(&self) -> bool {
        if !self.hop_local {
            self.base_socket.may_fragment()
        } else {
            self.sockets.read().unwrap().current.may_fragment()
        }
    }
}

#[derive(Debug)]
struct Poller {
    socket: Arc<Masked>,
    generation: u64,
    inner: Pin<Box<dyn UdpPoller>>,
}

impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let generation = self.socket.generation.load(Relaxed);
        if generation != self.generation {
            let current = self.socket.sockets.read().unwrap().current.clone();
            self.generation = generation;
            self.inner = current.create_io_poller();
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(value: serde_json::Value, client: bool) -> Result<UdpMask> {
        let masks: Vec<Mask> = serde_json::from_value(value).unwrap();
        UdpMask::compile(&masks, client)
    }

    fn roundtrip_both_directions(cfg: serde_json::Value) {
        let client = compile(cfg.clone(), true).unwrap();
        let server = compile(cfg, false).unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();

        let c2s_plain = b"hello-from-udp-client-payload-12345";
        let (_, c2s_wire) = client.seal_packet(peer, c2s_plain).unwrap();
        let c2s_decoded = server.open_packet(peer, &c2s_wire).unwrap();
        assert_eq!(c2s_decoded, c2s_plain);

        let s2c_plain = b"hello-from-udp-server-response-67890";
        let (_, s2c_wire) = server.seal_packet(peer, s2c_plain).unwrap();
        let s2c_decoded = client.open_packet(peer, &s2c_wire).unwrap();
        assert_eq!(s2c_decoded, s2c_plain);
    }

    // The key is BLAKE2b-256 of the password followed by the salt.
    #[test]
    fn salamander_opens_what_it_seals() {
        let mask = compile(
            serde_json::json!([{"type": "salamander", "settings": {"password": "secret"}}]),
            true,
        )
        .unwrap();
        let obfs = mask.obfs.unwrap();
        let packets: [&[u8]; 3] = [&[7; 100], &[9; 100], &[3; 41]];
        let mut wire = Vec::new();
        for packet in packets {
            obfs.seal(packet, &mut wire);
        }
        let salt = wire[..SALT].to_vec();
        let key = Blake2b::<U32>::digest([&b"secret"[..], &salt].concat());
        assert_eq!(wire[SALT], 7 ^ key[0]);
        let mut written = 0;
        let length = wire.len();
        for at in (0..length).step_by(108) {
            written += obfs.open(&mut wire, at, 108.min(length - at), written);
        }
        assert_eq!(&wire[..written], packets.concat().as_slice());
    }

    #[test]
    fn gecko_fragments_reassemble_in_any_order() {
        let mut reassembly = Reassembly::default();
        let from = "127.0.0.1:1".parse().unwrap();
        let frame = |index: u8, data: &[u8]| {
            let mut frame = vec![0x80, 5, index << 4 | 2, 0, 3, 1, 2, 3];
            frame.extend_from_slice(data);
            frame
        };
        assert!(reassembly.push(from, &frame(1, b"world")).is_none());
        assert!(reassembly.push(from, &frame(1, b"world")).is_none());
        assert_eq!(
            reassembly.push(from, &frame(0, b"hello ")).unwrap(),
            b"hello world"
        );
        assert!(reassembly.packets.is_empty());
        assert!(reassembly.per_source.is_empty());
    }

    #[test]
    fn gecko_reassembly_enforces_per_source_limit_expiry_and_eviction() {
        let mut reassembly = Reassembly::default();
        let from: SocketAddr = "127.0.0.1:42".parse().unwrap();
        let t0 = Instant::now();
        let make_frame = |id: u8, index: u8, data: &[u8]| {
            let mut frame = vec![0x80, id, index << 4 | 2, 0, 0];
            frame.extend_from_slice(data);
            frame
        };
        // Fill up to MAX_PER_SOURCE partials for `from`.
        for id in 0..MAX_PER_SOURCE as u8 {
            assert!(
                reassembly
                    .push_at(from, &make_frame(id, 0, b"a"), t0)
                    .is_none()
            );
        }
        assert_eq!(reassembly.packets.len(), MAX_PER_SOURCE);
        assert_eq!(
            reassembly.per_source.get(&from),
            Some(&(MAX_PER_SOURCE as u8))
        );

        // An extra message from the same source is rejected while others are live.
        assert!(
            reassembly
                .push_at(from, &make_frame(99, 0, b"x"), t0)
                .is_none()
        );
        assert!(!reassembly.packets.contains_key(&(from, 99)));

        // Completing one message frees its per-source slot immediately.
        assert_eq!(
            reassembly
                .push_at(from, &make_frame(0, 1, b"b"), t0)
                .unwrap(),
            b"ab"
        );
        assert_eq!(
            reassembly.per_source.get(&from),
            Some(&((MAX_PER_SOURCE - 1) as u8))
        );
        assert!(
            reassembly
                .push_at(from, &make_frame(99, 0, b"x"), t0)
                .is_none()
        );
        assert!(reassembly.packets.contains_key(&(from, 99)));

        // After TTL, expired partials are purged in O(1) amortized and new ids succeed.
        let t1 = t0 + gecko::REASSEMBLY_TTL + Duration::from_secs(1);
        assert!(
            reassembly
                .push_at(from, &make_frame(1, 0, b"new-"), t1)
                .is_none()
        );
        assert_eq!(reassembly.packets.len(), 1);
        assert_eq!(reassembly.per_source.get(&from), Some(&1));
        assert_eq!(
            reassembly
                .push_at(from, &make_frame(1, 1, b"msg"), t1)
                .unwrap(),
            b"new-msg"
        );
        assert!(reassembly.packets.is_empty());
        assert!(reassembly.per_source.is_empty());
    }

    #[test]
    fn unrepresentable_layer_orders_are_rejected() {
        let layer = serde_json::json!({"type": "mkcp-aes128gcm", "settings": {"password": "kcp-password-1"}});
        let salamander =
            serde_json::json!({"type": "salamander", "settings": {"password": "salamander-pw"}});
        let gecko = serde_json::json!({"type": "salamander", "settings": {
            "password": "salamander-pw", "packetSize": "400-600"}});
        let hop = serde_json::json!({"type": "udphop", "settings": {
            "mode": "intervalLocal", "interval": "10-20"}});
        // [layer, salamander] is the Xray order; [salamander, layer] is not.
        assert!(compile(serde_json::json!([layer, salamander]), true).is_ok());
        assert!(compile(serde_json::json!([salamander, layer]), true).is_err());
        // udphop must be last; gecko cannot share the list with real layers.
        assert!(compile(serde_json::json!([salamander, hop]), true).is_ok());
        assert!(compile(serde_json::json!([hop, salamander]), true).is_err());
        assert!(compile(serde_json::json!([layer, gecko]), true).is_err());
        assert!(compile(serde_json::json!([gecko]), true).is_ok());
    }

    #[test]
    fn noise_is_obfuscated_when_below_salamander() {
        let mask = compile(
            serde_json::json!([
                {"type": "noise", "settings": {"noise": [{"packet": [1, 2, 3, 4]}]}},
                {"type": "salamander", "settings": {"password": "salamander-pw"}}
            ]),
            true,
        )
        .unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let (noise, _) = mask.seal_packet(peer, b"payload").unwrap();
        assert!(!noise.is_empty());
        // Salt + obfuscated bytes, not the plain packet.
        assert_eq!(noise[0].len(), SALT + 4);
    }

    #[test]
    fn reads_xray_hop_settings() {
        let value = serde_json::json!([{"type": "udphop", "settings": {
            "mode": "intervalLocal,intervalRemote", "interval": "10-20",
            "remoteIPs": ["192.0.2.0/30"], "remotePorts": "1000-1001,2000"}}]);
        assert!(compile(value.clone(), false).is_err());
        let hop = compile(value, true).unwrap().hop.unwrap();
        let from: SocketAddr = "192.0.2.1:443".parse().unwrap();
        for _ in 0..50 {
            let to = hop.pick(from);
            assert!(matches!(to.port(), 1000 | 1001 | 2000));
            assert!(
                "192.0.2.0/30"
                    .parse::<ipnet::IpNet>()
                    .unwrap()
                    .contains(&to.ip())
            );
        }
    }

    // The masked socket seals and opens through borrowed layers (no copy of
    // the layer list per packet); the wire is the same as `seal_packet`'s.
    #[tokio::test]
    async fn masked_socket_carries_layered_datagrams() {
        let cfg = serde_json::json!([
            {"type": "mkcp-aes128gcm", "settings": {"password": "inner-kcp-password"}},
            {"type": "header-dtls"},
            {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
        ]);
        let client_mask = compile(cfg.clone(), true).unwrap();
        let server_mask = compile(cfg, false).unwrap();
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let plain_b = b.try_clone().unwrap();
        let client = client_mask
            .wrap(a, Some(b_addr), || bail!("no hop"))
            .unwrap();
        let server = server_mask
            .wrap(plain_b.try_clone().unwrap(), None, || bail!("no hop"))
            .unwrap();
        for round in 0..3u8 {
            let payload = vec![round; 900];
            let transmit = Transmit {
                destination: b_addr,
                ecn: None,
                contents: &payload,
                segment_size: None,
                src_ip: None,
            };
            let mut poller = client.clone().create_io_poller();
            loop {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .unwrap();
                match client.try_send(&transmit) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    result => break result.unwrap(),
                }
            }
            let mut storage = vec![0u8; 4096];
            let mut meta = [RecvMeta::default()];
            let count = std::future::poll_fn(|cx| {
                let mut buffers = [IoSliceMut::new(&mut storage)];
                server.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await
            .unwrap();
            assert_eq!(count, 1);
            assert_eq!(meta[0].addr, a_addr);
            assert_eq!(&storage[..meta[0].len], &payload[..]);
        }
        drop(plain_b);
    }

    // The layers themselves are tested in xcommon; this checks the order
    // against salamander and the filter in front of it.
    #[test]
    fn layers_sit_inside_salamander() {
        roundtrip_both_directions(serde_json::json!([
            {"type": "mkcp-aes128gcm", "settings": {"password": "inner-kcp-password"}},
            {"type": "header-dtls"},
            {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
        ]));
        let filtered = compile(
            serde_json::json!([
                {"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1/32"]}},
                {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
            ]),
            false,
        )
        .unwrap();
        let peer: SocketAddr = "127.0.0.1:8888".parse().unwrap();
        let (_, wire) = filtered.seal_packet(peer, b"ok").unwrap();
        assert_eq!(filtered.open_packet(peer, &wire).unwrap(), b"ok");
        assert!(
            filtered
                .open_packet("10.0.0.5:1234".parse().unwrap(), &wire)
                .is_none()
        );
        assert!(compile(serde_json::json!([{"type": "bogus"}]), true).is_err());
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    fn compile(value: serde_json::Value, client: bool) -> Result<UdpMask> {
        let masks: Vec<Mask> = serde_json::from_value(value).unwrap();
        UdpMask::compile(&masks, client)
    }

    fn standalone() -> serde_json::Value {
        serde_json::json!({"type": "header-custom", "settings": {"mode": "standalone",
            "client": [{"type": "hex", "packet": "0102"}],
            "server": [{"type": "str", "packet": "OK"}]}})
    }

    async fn send(socket: &Arc<dyn AsyncUdpSocket>, to: SocketAddr, payload: &[u8]) {
        let transmit = Transmit {
            destination: to,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        };
        let mut poller = socket.clone().create_io_poller();
        loop {
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                .await
                .unwrap();
            match socket.try_send(&transmit) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => break result.unwrap(),
            }
        }
    }

    /// Receives one datagram through a wrapped socket.
    async fn recv_one(socket: &Arc<dyn AsyncUdpSocket>) -> (RecvMeta, Vec<u8>) {
        let mut storage = vec![0u8; 4096];
        let mut meta = [RecvMeta::default()];
        let count = tokio::time::timeout(Duration::from_secs(5), async {
            std::future::poll_fn(|cx| {
                let mut buffers = [IoSliceMut::new(&mut storage)];
                socket.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await
        })
        .await
        .expect("timed out receiving a masked datagram")
        .unwrap();
        assert_eq!(count, 1);
        let len = meta[0].len;
        (meta[0], storage[..len].to_vec())
    }

    /// Datagrams queued on a raw socket, in arrival order.
    fn drain(raw: &std::net::UdpSocket, count: usize) -> Vec<Vec<u8>> {
        raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (0..count)
            .map(|_| {
                let mut buf = [0u8; 2048];
                let n = raw.recv(&mut buf).unwrap();
                buf[..n].to_vec()
            })
            .collect()
    }

    #[tokio::test]
    async fn standalone_header_custom_replies_are_sent_back_by_the_server_socket() {
        for salamander in [false, true] {
            let mut list = vec![standalone()];
            if salamander {
                list.push(serde_json::json!(
                    {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}));
            }
            let server_mask = compile(serde_json::Value::Array(list), false).unwrap();
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let server_addr = sock.local_addr().unwrap();
            let server = server_mask.wrap(sock, None, || bail!("no hop")).unwrap();
            let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let raw_addr = raw.local_addr().unwrap();
            // The handshake request, as the client would put it on the wire.
            let request = [1u8, 2];
            let wire = if salamander {
                let obfs = server_mask.obfs.as_ref().unwrap();
                let mut sealed = Vec::new();
                obfs.seal(&request, &mut sealed);
                sealed
            } else {
                request.to_vec()
            };
            raw.send_to(&wire, server_addr).unwrap();
            let mut storage = vec![0u8; 4096];
            let mut meta = [RecvMeta::default()];
            let count = std::future::poll_fn(|cx| {
                let mut buffers = [IoSliceMut::new(&mut storage)];
                server.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await
            .unwrap();
            // Consumed: nothing for quinn, but the answer is on its way.
            assert_eq!((count, meta[0].len), (1, 0));
            let reply = drain(&raw, 1).remove(0);
            let reply = if salamander {
                let mut buf = reply.clone();
                let n = server_mask
                    .obfs
                    .as_ref()
                    .unwrap()
                    .open(&mut buf, 0, reply.len(), 0);
                buf[..n].to_vec()
            } else {
                reply
            };
            assert_eq!(reply, b"OK", "salamander={salamander}");
            // Payload after it is delivered as it is.
            let wire = if salamander {
                let mut sealed = Vec::new();
                server_mask
                    .obfs
                    .as_ref()
                    .unwrap()
                    .seal(b"data", &mut sealed);
                sealed
            } else {
                b"data".to_vec()
            };
            raw.send_to(&wire, server_addr).unwrap();
            let count = std::future::poll_fn(|cx| {
                let mut buffers = [IoSliceMut::new(&mut storage)];
                server.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await
            .unwrap();
            assert_eq!(count, 1);
            assert_eq!(meta[0].addr, raw_addr);
            assert_eq!(&storage[..meta[0].len], b"data");
        }
    }

    #[tokio::test]
    async fn wrapped_client_sockets_keep_independent_capture_reuse_state() {
        let cfg = serde_json::json!([{"type": "header-custom", "settings": {
            "client": [
                {"type": "hex", "packet": "cafe"},
                {"rand": 16, "capture": "sid"}
            ],
            "server": [{"reuse": "sid"}]
        }}]);
        let client_mask = compile(cfg.clone(), true).unwrap();
        let server_mask = compile(cfg, false).unwrap();

        let server_raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_raw.local_addr().unwrap();
        let server = server_mask
            .wrap(server_raw, None, || bail!("no hop"))
            .unwrap();

        let raw_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let raw_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = raw_a.local_addr().unwrap();
        let addr_b = raw_b.local_addr().unwrap();
        assert_ne!(addr_a, addr_b);
        // Two independent QUIC-style client sockets produced from one mask.
        let a = client_mask
            .wrap(raw_a, Some(server_addr), || bail!("no hop"))
            .unwrap();
        let b = client_mask
            .wrap(raw_b, Some(server_addr), || bail!("no hop"))
            .unwrap();

        // Both connections send before either reads its reply.
        send(&a, server_addr, b"A").await;
        send(&b, server_addr, b"B").await;

        // The listener decodes each datagram using the header it captured for
        // that source. The wrapped clients only see the payload after their own
        // header was verified.
        let (meta_a, payload_a) = recv_one(&server).await;
        let (meta_b, payload_b) = recv_one(&server).await;
        assert_eq!(meta_a.addr, addr_a);
        assert_eq!(meta_b.addr, addr_b);
        assert_eq!(payload_a, b"A");
        assert_eq!(payload_b, b"B");

        // The server answers each source with the identifier it captured on
        // that connection, over the same wrapped listener socket. Each client
        // must still have its own captured identifier to accept the reply.
        send(&server, addr_a, b"ra").await;
        send(&server, addr_b, b"rb").await;
        let (meta, reply_a) = recv_one(&a).await;
        assert_eq!(meta.addr, server_addr);
        let (meta, reply_b) = recv_one(&b).await;
        assert_eq!(meta.addr, server_addr);
        assert_eq!(reply_a, b"ra");
        assert_eq!(reply_b, b"rb");

        // State persists within a socket: its next request still gets a
        // matching reply from the same listener.
        send(&a, server_addr, b"A2").await;
        let (meta, payload_a2) = recv_one(&server).await;
        assert_eq!(meta.addr, addr_a);
        assert_eq!(payload_a2, b"A2");
        send(&server, addr_a, b"ra2").await;
        let (meta, reply_a2) = recv_one(&a).await;
        assert_eq!(meta.addr, server_addr);
        assert_eq!(reply_a2, b"ra2");
    }

    #[tokio::test]
    async fn standalone_wrapped_sockets_keep_independent_pending_handshakes() {
        let client_mask = compile(serde_json::json!([standalone()]), true).unwrap();
        let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let raw_addr = raw.local_addr().unwrap();

        let sock_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let a = client_mask
            .wrap(sock_a, Some(raw_addr), || bail!("no hop"))
            .unwrap();
        send(&a, raw_addr, b"A").await;
        assert_eq!(drain(&raw, 2), vec![vec![1, 2], b"A".to_vec()]);

        // A second wrapped socket must send its own handshake request right
        // away instead of waiting on the first socket's pending entry.
        let sock_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = client_mask
            .wrap(sock_b, Some(raw_addr), || bail!("no hop"))
            .unwrap();
        send(&b, raw_addr, b"B").await;
        assert_eq!(drain(&raw, 2), vec![vec![1, 2], b"B".to_vec()]);

        // The first socket still suppresses an immediate duplicate request.
        send(&a, raw_addr, b"A2").await;
        assert_eq!(drain(&raw, 1), vec![b"A2".to_vec()]);
    }

    #[tokio::test]
    async fn standalone_client_sends_noise_then_request_then_payload() {
        let client_mask = compile(
            serde_json::json!([
                {"type": "noise", "settings": {"noise": [{"packet": [9, 9]}]}},
                standalone(),
                {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
            ]),
            true,
        )
        .unwrap();
        let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let raw_addr = raw.local_addr().unwrap();
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = client_mask
            .wrap(sock, Some(raw_addr), || bail!("no hop"))
            .unwrap();
        send(&client, raw_addr, b"payload").await;
        let got = drain(&raw, 3);
        let open = |wire: &[u8]| {
            let mut buf = wire.to_vec();
            let n = client_mask
                .obfs
                .as_ref()
                .unwrap()
                .open(&mut buf, 0, wire.len(), 0);
            buf[..n].to_vec()
        };
        // Noise first, then the handshake request, then the payload; all of
        // them obfuscated by the salamander outside the list.
        assert_eq!(open(&got[0]), [9, 9]);
        assert_eq!(open(&got[1]), [1, 2]);
        assert_eq!(open(&got[2]), b"payload");
    }

    #[test]
    fn open_packet_drops_handshakes_and_mixed_case_types_compile() {
        let server = compile(serde_json::json!([standalone()]), false).unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        assert!(server.open_packet(peer, &[1, 2]).is_none());
        assert_eq!(server.open_packet(peer, b"data").unwrap(), b"data");
        let mixed = compile(
            serde_json::json!([
                {"type": "Header-Custom", "settings": {"mode": "standalone",
                    "client": [{"type": "hex", "packet": "0102"}],
                    "server": [{"type": "str", "packet": "OK"}]}},
                {"type": "SALAMANDER", "settings": {"password": "outer-salamander-pw"}}
            ]),
            false,
        )
        .unwrap();
        assert!(mixed.obfs.is_some() && !mixed.layers.is_empty());
    }

    #[test]
    fn salamander_fast_blake2b_and_simd_xor_match_reference() {
        let salt = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        for pw_len in [4usize, 8, 16, 32, 64, 119, 120, 121, 128, 160] {
            let pw: String = (0..pw_len)
                .map(|i| (b'a' + (i % 26) as u8) as char)
                .collect();
            let mask = compile(
                serde_json::json!([{"type": "salamander", "settings": {"password": pw}}]),
                true,
            )
            .unwrap();
            let obfs = mask.obfs.unwrap();
            let got_key = obfs.derive_key(&salt);
            let ref_key: [u8; 32] = Blake2b::<U32>::digest([pw.as_bytes(), &salt].concat()).into();
            assert_eq!(got_key, ref_key, "blake2b mismatch at pw_len={pw_len}");
        }

        // Verify fused copy+XOR and overlapping left-shift+XOR across all tail lengths.
        let key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ 0x5c);
        for len in (0..=160usize).chain([1200, 1472]) {
            let src: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) ^ 0xa3) as u8)
                .collect();
            let expected: Vec<u8> = src
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ key[i & 31])
                .collect();

            let mut dst = vec![0u8; len];
            xor_copy_into(&src, &mut dst, &key);
            assert_eq!(dst, expected, "xor_copy_into mismatch at len={len}");

            for shift in [0usize, 1, 8, 16, 31, 32, 40] {
                let mut buf = vec![0xeeu8; shift + len];
                buf[shift..].copy_from_slice(&src);
                xor_move_left(&mut buf, shift, 0, len, &key);
                assert_eq!(
                    &buf[..len],
                    expected.as_slice(),
                    "xor_move_left mismatch at len={len} shift={shift}"
                );
            }
        }
    }

    #[tokio::test]
    async fn gecko_and_layered_gro_compact_in_place_without_pending() {
        // 1. Gecko short-header GRO batch compacts in place with zero `pending`.
        let gecko_mask = compile(
            serde_json::json!([{"type": "salamander", "settings": {"password": "secret-pw", "packetSize": "400-600"}}]),
            false,
        )
        .unwrap();
        let obfs = gecko_mask.obfs.as_ref().unwrap().clone();
        let raw_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let inner = quinn::TokioRuntime.wrap_udp_socket(raw_sock).unwrap();
        let masked = Masked {
            base_socket: inner.clone(),
            hop_local: false,
            sockets: RwLock::new(Sockets {
                current: inner,
                previous: None,
            }),
            generation: AtomicU64::new(0),
            receiver: Mutex::new(None),
            obfs: Some(obfs.clone()),
            hop: None,
            layers: UdpLayers::default(),
            fixed_overhead: None,
            can_open_in_slice: true,
            message: AtomicU8::new(0),
            reassembly: Mutex::default(),
            has_pending: AtomicBool::new(false),
            pending: Mutex::default(),
        };
        // Three short-header packets (first byte bit 7 == 0): two full + one shorter tail.
        let p0 = [0x41u8; 100];
        let p1 = [0x42u8; 100];
        let p2 = [0x43u8; 45];
        let mut wire = Vec::new();
        obfs.seal(&p0, &mut wire);
        obfs.seal(&p1, &mut wire);
        obfs.seal(&p2, &mut wire);
        let mut meta = RecvMeta {
            addr: "127.0.0.1:5000".parse().unwrap(),
            len: wire.len(),
            stride: 100 + SALT,
            ecn: None,
            dst_ip: None,
        };
        masked.unmask(&obfs, &mut wire, &mut meta);
        assert!(!masked.has_pending.load(Acquire));
        assert_eq!(meta.len, 245);
        assert_eq!(meta.stride, 100);
        assert_eq!(&wire[..100], &p0);
        assert_eq!(&wire[100..200], &p1);
        assert_eq!(&wire[200..245], &p2);

        // 2. Layered fixed-overhead GSO TX + GRO RX compacts in place with zero `pending`.
        let cfg = serde_json::json!([
            {"type": "mkcp-aes128gcm", "settings": {"password": "inner-kcp-password"}},
            {"type": "header-dtls"},
            {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
        ]);
        let client_mask = compile(cfg.clone(), true).unwrap();
        let server_mask = compile(cfg, false).unwrap();
        assert_eq!(client_mask.fixed_overhead, Some(28 + 13 + SALT));
        let peer: SocketAddr = "127.0.0.1:5555".parse().unwrap();
        let mut batch = Vec::new();
        let mut noises = Vec::new();
        let oh = client_mask.fixed_overhead.unwrap();
        for pkt in [&p0[..], &p1[..], &p2[..]] {
            let base = batch.len();
            let r = client_mask
                .layers
                .seal_append_with_prefix(peer, pkt, SALT, &mut noises, &mut batch)
                .unwrap();
            client_mask
                .obfs
                .as_ref()
                .unwrap()
                .seal_in_place_at(&mut batch, base, r.end);
        }
        assert_eq!(batch.len(), 100 + oh + 100 + oh + 45 + oh);

        let raw_sock2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let inner2 = quinn::TokioRuntime.wrap_udp_socket(raw_sock2).unwrap();
        let server_masked = Masked {
            base_socket: inner2.clone(),
            hop_local: false,
            sockets: RwLock::new(Sockets {
                current: inner2,
                previous: None,
            }),
            generation: AtomicU64::new(0),
            receiver: Mutex::new(None),
            obfs: server_mask.obfs.clone(),
            hop: None,
            layers: server_mask.layers.clone(),
            fixed_overhead: server_mask.fixed_overhead,
            can_open_in_slice: server_mask.layers.can_open_in_slice(),
            message: AtomicU8::new(0),
            reassembly: Mutex::default(),
            has_pending: AtomicBool::new(false),
            pending: Mutex::default(),
        };
        let mut meta2 = RecvMeta {
            addr: peer,
            len: batch.len(),
            stride: 100 + oh,
            ecn: None,
            dst_ip: None,
        };
        server_masked.unmask_layers(&mut batch, &mut meta2);
        assert!(!server_masked.has_pending.load(Acquire));
        assert_eq!(meta2.len, 245);
        assert_eq!(meta2.stride, 100);
        assert_eq!(&batch[..100], &p0);
        assert_eq!(&batch[100..200], &p1);
        assert_eq!(&batch[200..245], &p2);
    }

    #[test]
    fn lists_without_standalone_header_custom_seal_as_before() {
        let client = compile(
            serde_json::json!([{"type": "header-custom", "settings": {
                "client": [{"type": "hex", "packet": "0102"}],
                "server": [{"type": "hex", "packet": "0304"}]}}]),
            true,
        )
        .unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let (before, wire) = client.seal_packet(peer, b"x").unwrap();
        assert!(before.is_empty());
        assert_eq!(wire, [1, 2, b'x']);
    }
}
