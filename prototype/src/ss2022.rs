//! Shadowsocks 2022 (SIP022) with AES-GCM and ChaCha20-Poly1305, as Xray's
//! `shadowsocks_2022` speaks it: BLAKE3 subkeys, identity headers for many
//! users (AES), TCP and UDP (AES-GCM / XChaCha20-Poly1305).

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::aead;
use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::egress::put_socks_target;
use crate::routing::Target;
use crate::shadowsocks::{append_sealed, nonce as aead_nonce, open};

pub const ACCOUNT_TYPE: &str = "xray.proxy.shadowsocks_2022.Account";
pub const TAG: usize = 16;
const BLOCK: usize = 16;
const CHACHA_UDP_NONCE: usize = 24;
const MAX_PADDING: usize = 900;
/// type, timestamp, length.
pub const FIXED_REQUEST: usize = 1 + 8 + 2;
const CLIENT: u8 = 0;
const SERVER: u8 = 1;
const CLOCK_SKEW: u64 = 30;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Method {
    Aes128,
    Aes256,
    ChaCha20Poly1305,
}

impl Method {
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256),
            "2022-blake3-chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub fn is_chacha(self) -> bool {
        matches!(self, Self::ChaCha20Poly1305)
    }

    pub fn key_length(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// A pre-shared key written in base64 (or, as Xray allows, as itself).
    pub fn key(self, text: &str) -> Result<Vec<u8>> {
        let key = base64::engine::general_purpose::STANDARD
            .decode(text)
            .unwrap_or_else(|_| text.as_bytes().to_vec());
        ensure!(
            key.len() == self.key_length(),
            "Shadowsocks 2022 key of the wrong length"
        );
        Ok(key)
    }

    fn derive(self, context: &str, key: &[u8], salt: &[u8]) -> ([u8; 32], usize) {
        let total = key.len() + salt.len();
        let derived = if total <= 64 {
            let mut material = [0u8; 64];
            material[..key.len()].copy_from_slice(key);
            material[key.len()..total].copy_from_slice(salt);
            blake3::derive_key(context, &material[..total])
        } else {
            let mut hasher = blake3::Hasher::new_derive_key(context);
            hasher.update(key);
            hasher.update(salt);
            *hasher.finalize().as_bytes()
        };
        let len = self.key_length();
        let mut out = [0u8; 32];
        out[..len].copy_from_slice(&derived[..len]);
        (out, len)
    }

    /// The AEAD of a stream or UDP session keyed from `key` and `salt`.
    pub fn session(self, key: &[u8], salt: &[u8]) -> aead::LessSafeKey {
        let (subkey, len) = self.derive("shadowsocks 2022 session subkey", key, salt);
        let algorithm = match self {
            Self::Aes128 => &aead::AES_128_GCM,
            Self::Aes256 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        };
        aead::LessSafeKey::new(
            aead::UnboundKey::new(algorithm, &subkey[..len])
                .expect("subkey of the algorithm's length"),
        )
    }

    /// Pre-initialized AWS-LC `EVP_AEAD_CTX` for a stream or UDP session.
    pub(crate) fn session_evp(self, key: &[u8], salt: &[u8]) -> Result<EvpAead> {
        let (subkey, len) = self.derive("shadowsocks 2022 session subkey", key, salt);
        match self {
            Self::Aes128 => EvpAead::aes_128_gcm(&subkey[..len]),
            Self::Aes256 => EvpAead::aes_256_gcm(&subkey[..len]),
            Self::ChaCha20Poly1305 => EvpAead::chacha20_poly1305(&subkey[..len]),
        }
    }

    fn aes_bits(self, key: &[u8]) -> Result<std::os::raw::c_uint> {
        match self {
            Self::Aes128 => {
                ensure!(key.len() == 16, "invalid AES key");
                Ok(128)
            }
            Self::Aes256 => {
                ensure!(key.len() == 32, "invalid AES key");
                Ok(256)
            }
            Self::ChaCha20Poly1305 => {
                bail!("2022-blake3-chacha20-poly1305 does not use AES block headers")
            }
        }
    }

    fn encrypt_block(self, key: &[u8], block: &mut [u8; BLOCK]) -> Result<()> {
        let bits = self.aes_bits(key)?;
        let mut schedule = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        // SAFETY: `key.len()` matches `bits` (16 for 128, 32 for 256) and `schedule` is valid writable memory.
        let rc =
            unsafe { aws_lc_sys::AES_set_encrypt_key(key.as_ptr(), bits, schedule.as_mut_ptr()) };
        ensure!(rc == 0, "AES encryption failed");
        let input = *block;
        // SAFETY: `schedule` was initialized by `AES_set_encrypt_key`; `input` and `block` are 16-byte arrays.
        unsafe { aws_lc_sys::AES_encrypt(input.as_ptr(), block.as_mut_ptr(), schedule.as_ptr()) };
        Ok(())
    }

    fn decrypt_block(self, key: &[u8], block: &mut [u8; BLOCK]) -> Result<()> {
        let bits = self.aes_bits(key)?;
        let mut schedule = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        // SAFETY: `key.len()` matches `bits` (16 for 128, 32 for 256) and `schedule` is valid writable memory.
        let rc =
            unsafe { aws_lc_sys::AES_set_decrypt_key(key.as_ptr(), bits, schedule.as_mut_ptr()) };
        ensure!(rc == 0, "AES decryption failed");
        let input = *block;
        // SAFETY: `schedule` was initialized by `AES_set_decrypt_key`; `input` and `block` are 16-byte arrays.
        unsafe { aws_lc_sys::AES_decrypt(input.as_ptr(), block.as_mut_ptr(), schedule.as_ptr()) };
        Ok(())
    }

    /// The user a request's identity header names, for a server keyed `server`.
    pub fn identify(self, server: &[u8], salt: &[u8], header: [u8; BLOCK]) -> Result<[u8; BLOCK]> {
        let (subkey, len) = self.derive("shadowsocks 2022 identity subkey", server, salt);
        let mut hash = header;
        self.decrypt_block(&subkey[..len], &mut hash)?;
        Ok(hash)
    }
}

/// Pre-expanded AES-128 / AES-256 ECB encrypt and decrypt key schedules.
#[derive(Clone)]
pub struct AesEcbKey {
    enc: aws_lc_sys::AES_KEY,
    dec: aws_lc_sys::AES_KEY,
}

// SAFETY: `aws_lc_sys::AES_KEY` is plain POD key schedule bytes with no interior
// mutability or thread affinity.
unsafe impl Send for AesEcbKey {}
unsafe impl Sync for AesEcbKey {}

impl AesEcbKey {
    pub fn new(method: Method, key: &[u8]) -> Result<Self> {
        let bits = method.aes_bits(key)?;
        let mut enc = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        let mut dec = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        // SAFETY: `key.len()` matches `bits` (16 for 128, 32 for 256) and `enc`/`dec` are valid writable memory.
        let rc_enc =
            unsafe { aws_lc_sys::AES_set_encrypt_key(key.as_ptr(), bits, enc.as_mut_ptr()) };
        ensure!(rc_enc == 0, "AES encryption key setup failed");
        let rc_dec =
            unsafe { aws_lc_sys::AES_set_decrypt_key(key.as_ptr(), bits, dec.as_mut_ptr()) };
        ensure!(rc_dec == 0, "AES decryption key setup failed");
        // SAFETY: both `AES_set_*_key` returned 0, fully initializing both schedules.
        Ok(Self {
            enc: unsafe { enc.assume_init() },
            dec: unsafe { dec.assume_init() },
        })
    }

    #[inline]
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK]) {
        let input = *block;
        // SAFETY: `input` and `block` are 16-byte arrays and `self.enc` is initialized.
        unsafe { aws_lc_sys::AES_encrypt(input.as_ptr(), block.as_mut_ptr(), &self.enc) }
    }

    #[inline]
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK]) {
        let input = *block;
        // SAFETY: `input` and `block` are 16-byte arrays and `self.dec` is initialized.
        unsafe { aws_lc_sys::AES_decrypt(input.as_ptr(), block.as_mut_ptr(), &self.dec) }
    }
}

/// Pre-initialized AWS-LC `EVP_AEAD_CTX` wrapper for AES-128-GCM, AES-256-GCM,
/// ChaCha20-Poly1305, and XChaCha20-Poly1305.
///
/// The context is initialized in place on the heap so its address never moves,
/// supports direct scatter-seal into spare `Vec` capacity without a pre-seal
/// copy, and is safe to share across threads for concurrent seal/open calls.
pub(crate) struct EvpAead {
    ctx: Box<aws_lc_sys::EVP_AEAD_CTX>,
}

// SAFETY: AWS-LC explicitly documents `EVP_aead_aes_128_gcm`,
// `EVP_aead_aes_256_gcm`, `EVP_aead_chacha20_poly1305`, and
// `EVP_aead_xchacha20_poly1305` as safe for concurrent `EVP_AEAD_CTX_seal_scatter`
// and `EVP_AEAD_CTX_open_gather` calls on a shared initialized `EVP_AEAD_CTX`
// (see `openssl/aead.h`). `self.ctx` is never mutated after init until `Drop`.
unsafe impl Send for EvpAead {}
unsafe impl Sync for EvpAead {}

impl Drop for EvpAead {
    fn drop(&mut self) {
        // SAFETY: `self.ctx` was initialized via `EVP_AEAD_CTX_init`.
        unsafe { aws_lc_sys::EVP_AEAD_CTX_cleanup(&mut *self.ctx) };
    }
}

impl EvpAead {
    pub(crate) fn new_raw(
        aead_fn: unsafe extern "C" fn() -> *const aws_lc_sys::EVP_AEAD,
        key: &[u8],
    ) -> Result<Self> {
        let mut ctx = Box::new(std::mem::MaybeUninit::<aws_lc_sys::EVP_AEAD_CTX>::zeroed());
        // SAFETY: `ctx` is uniquely owned heap memory initialized in place;
        // `EVP_AEAD_CTX_zero` puts it into the clean zero state before
        // `EVP_AEAD_CTX_init`. On success `Box::into_raw` -> `Box::from_raw`
        // converts `Box<MaybeUninit<EVP_AEAD_CTX>>` to `Box<EVP_AEAD_CTX>`
        // without moving the initialized struct.
        unsafe {
            aws_lc_sys::EVP_AEAD_CTX_zero(ctx.as_mut_ptr());
            let ok = aws_lc_sys::EVP_AEAD_CTX_init(
                ctx.as_mut_ptr(),
                aead_fn(),
                key.as_ptr(),
                key.len(),
                TAG,
                std::ptr::null_mut(),
            );
            if ok != 1 {
                aws_lc_sys::EVP_AEAD_CTX_cleanup(ctx.as_mut_ptr());
                bail!("AEAD context initialization failed");
            }
            let raw = Box::into_raw(ctx).cast::<aws_lc_sys::EVP_AEAD_CTX>();
            Ok(Self {
                ctx: Box::from_raw(raw),
            })
        }
    }

    pub(crate) fn aes_128_gcm(key: &[u8]) -> Result<Self> {
        ensure!(key.len() == 16, "invalid AES-128-GCM key length");
        Self::new_raw(aws_lc_sys::EVP_aead_aes_128_gcm, key)
    }

    pub(crate) fn aes_256_gcm(key: &[u8]) -> Result<Self> {
        ensure!(key.len() == 32, "invalid AES-256-GCM key length");
        Self::new_raw(aws_lc_sys::EVP_aead_aes_256_gcm, key)
    }

    pub(crate) fn chacha20_poly1305(key: &[u8]) -> Result<Self> {
        ensure!(key.len() == 32, "invalid ChaCha20-Poly1305 key length");
        Self::new_raw(aws_lc_sys::EVP_aead_chacha20_poly1305, key)
    }

    pub(crate) fn xchacha20_poly1305(key: &[u8]) -> Result<Self> {
        ensure!(key.len() == 32, "invalid XChaCha20-Poly1305 key length");
        Self::new_raw(aws_lc_sys::EVP_aead_xchacha20_poly1305, key)
    }

    /// Encrypts `in_out` in place with empty AAD, returning the 16-byte tag.
    #[inline]
    pub(crate) fn seal_in_place_separate_tag(
        &self,
        nonce: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG]> {
        evp_seal_in_place_ctx(&self.ctx, nonce, in_out)
    }

    /// Encrypts `plain` directly into `wire`'s spare capacity (ciphertext + 16-byte
    /// tag) without a pre-seal copy of `plain`.
    #[inline]
    pub(crate) fn append_sealed(
        &self,
        nonce: &[u8],
        plain: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<()> {
        let total = plain
            .len()
            .checked_add(TAG)
            .context("AEAD chunk size overflow")?;
        wire.reserve(total);
        let start = wire.len();
        let spare = wire.spare_capacity_mut();
        let out_ptr = spare.as_mut_ptr().cast::<u8>();
        let (in_ptr, out_ct_ptr) = if plain.is_empty() {
            (std::ptr::null(), std::ptr::null_mut())
        } else {
            (plain.as_ptr(), out_ptr)
        };
        let mut tag_len = 0usize;
        // SAFETY: `self.ctx` is initialized; `wire.reserve(total)` guarantees
        // `spare.len() >= plain.len() + TAG`. `out_ct_ptr..+plain.len()` and
        // `out_ptr.add(plain.len())..+TAG` are disjoint writable regions disjoint
        // from `plain`. On success (`ok == 1`), all `plain.len() + TAG` bytes are
        // initialized.
        let ok = unsafe {
            aws_lc_sys::EVP_AEAD_CTX_seal_scatter(
                &*self.ctx,
                out_ct_ptr,
                out_ptr.add(plain.len()),
                &mut tag_len,
                TAG,
                nonce.as_ptr(),
                nonce.len(),
                in_ptr,
                plain.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
        };
        ensure!(
            ok == 1 && tag_len == TAG,
            "Shadowsocks AEAD encryption failed"
        );
        // SAFETY: All `total` bytes starting at `start` were initialized above.
        unsafe {
            wire.set_len(start + total);
        }
        Ok(())
    }

    /// Decrypts and authenticates `in_out` (`ciphertext || tag`) in place,
    /// returning the plaintext slice.
    #[inline]
    pub(crate) fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        in_out: &'a mut [u8],
    ) -> Result<&'a mut [u8]> {
        evp_open_in_place_ctx(&self.ctx, nonce, in_out)
    }

    /// Decrypts and authenticates `ciphertext_and_tag` directly into `out`,
    /// returning the decrypted plaintext slice inside `out` (zero pre-decrypt copy).
    #[inline]
    pub(crate) fn open_into<'a>(
        &self,
        nonce: &[u8],
        ciphertext_and_tag: &[u8],
        out: &'a mut Vec<u8>,
    ) -> Result<&'a mut [u8]> {
        evp_open_into_ctx(&self.ctx, nonce, ciphertext_and_tag, out)
    }
}

struct StackCtxGuard(*mut aws_lc_sys::EVP_AEAD_CTX);

impl Drop for StackCtxGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` points to a zeroed/initialized `EVP_AEAD_CTX` on the stack.
        unsafe { aws_lc_sys::EVP_AEAD_CTX_cleanup(self.0) };
    }
}

#[inline]
fn evp_seal_in_place_ctx(
    ctx: &aws_lc_sys::EVP_AEAD_CTX,
    nonce: &[u8],
    in_out: &mut [u8],
) -> Result<[u8; TAG]> {
    let mut tag = [0u8; TAG];
    let mut tag_len = 0usize;
    let (in_ptr, out_ptr) = if in_out.is_empty() {
        (std::ptr::null(), std::ptr::null_mut())
    } else {
        (in_out.as_ptr(), in_out.as_mut_ptr())
    };
    // SAFETY: `ctx` is initialized; `in_out` may alias itself exactly (`out == in`),
    // and `tag` is a disjoint 16-byte stack array.
    let ok = unsafe {
        aws_lc_sys::EVP_AEAD_CTX_seal_scatter(
            ctx,
            out_ptr,
            tag.as_mut_ptr(),
            &mut tag_len,
            tag.len(),
            nonce.as_ptr(),
            nonce.len(),
            in_ptr,
            in_out.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
        )
    };
    ensure!(
        ok == 1 && tag_len == TAG,
        "Shadowsocks AEAD encryption failed"
    );
    Ok(tag)
}

#[inline]
fn evp_open_in_place_ctx<'a>(
    ctx: &aws_lc_sys::EVP_AEAD_CTX,
    nonce: &[u8],
    in_out: &'a mut [u8],
) -> Result<&'a mut [u8]> {
    ensure!(in_out.len() >= TAG, "invalid Shadowsocks AEAD data");
    let pt_len = in_out.len() - TAG;
    let (ct, tag) = in_out.split_at_mut(pt_len);
    let (in_ptr, out_ptr) = if pt_len == 0 {
        (std::ptr::null(), std::ptr::null_mut())
    } else {
        (ct.as_ptr(), ct.as_mut_ptr())
    };
    // SAFETY: `ctx` is initialized; `ct` and `tag` are disjoint; `out == in` is
    // explicitly permitted by `EVP_AEAD_CTX_open_gather`.
    let ok = unsafe {
        aws_lc_sys::EVP_AEAD_CTX_open_gather(
            ctx,
            out_ptr,
            nonce.as_ptr(),
            nonce.len(),
            in_ptr,
            pt_len,
            tag.as_ptr(),
            tag.len(),
            std::ptr::null(),
            0,
        )
    };
    ensure!(ok == 1, "invalid Shadowsocks AEAD data");
    Ok(ct)
}

#[inline]
fn evp_open_into_ctx<'a>(
    ctx: &aws_lc_sys::EVP_AEAD_CTX,
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    out: &'a mut Vec<u8>,
) -> Result<&'a mut [u8]> {
    ensure!(
        ciphertext_and_tag.len() >= TAG,
        "invalid Shadowsocks AEAD data"
    );
    let pt_len = ciphertext_and_tag.len() - TAG;
    let (ct, tag) = ciphertext_and_tag.split_at(pt_len);
    out.clear();
    out.reserve(pt_len);
    let (in_ptr, out_ptr) = if pt_len == 0 {
        (std::ptr::null(), std::ptr::null_mut())
    } else {
        (
            ct.as_ptr(),
            out.spare_capacity_mut().as_mut_ptr().cast::<u8>(),
        )
    };
    // SAFETY: `ctx` is initialized; `out_ptr` has capacity >= `pt_len` and is
    // disjoint from `ct` and `tag`. On success (`ok == 1`), all `pt_len` bytes
    // are initialized.
    let ok = unsafe {
        aws_lc_sys::EVP_AEAD_CTX_open_gather(
            ctx,
            out_ptr,
            nonce.as_ptr(),
            nonce.len(),
            in_ptr,
            pt_len,
            tag.as_ptr(),
            tag.len(),
            std::ptr::null(),
            0,
        )
    };
    ensure!(ok == 1, "invalid Shadowsocks AEAD data");
    // SAFETY: All `pt_len` bytes were initialized by `EVP_AEAD_CTX_open_gather`.
    unsafe {
        out.set_len(pt_len);
    }
    Ok(out.as_mut_slice())
}

/// Stack-allocated one-shot AEAD open directly into `out` (zero heap allocation).
#[inline]
pub(crate) fn evp_open_into_oneshot<'a>(
    aead_fn: unsafe extern "C" fn() -> *const aws_lc_sys::EVP_AEAD,
    key: &[u8],
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    out: &'a mut Vec<u8>,
) -> Result<&'a mut [u8]> {
    let mut ctx = std::mem::MaybeUninit::<aws_lc_sys::EVP_AEAD_CTX>::zeroed();
    // SAFETY: `ctx` stays pinned on the stack for the entire call and is cleaned
    // up unconditionally by `_guard`.
    unsafe {
        aws_lc_sys::EVP_AEAD_CTX_zero(ctx.as_mut_ptr());
        let _guard = StackCtxGuard(ctx.as_mut_ptr());
        let ok = aws_lc_sys::EVP_AEAD_CTX_init(
            ctx.as_mut_ptr(),
            aead_fn(),
            key.as_ptr(),
            key.len(),
            TAG,
            std::ptr::null_mut(),
        );
        ensure!(ok == 1, "AEAD context initialization failed");
        evp_open_into_ctx(&*ctx.as_ptr(), nonce, ciphertext_and_tag, out)
    }
}

/// Stack-allocated one-shot AEAD open in place (zero heap allocation).
#[inline]
pub(crate) fn evp_open_in_place_oneshot<'a>(
    aead_fn: unsafe extern "C" fn() -> *const aws_lc_sys::EVP_AEAD,
    key: &[u8],
    nonce: &[u8],
    in_out: &'a mut [u8],
) -> Result<&'a mut [u8]> {
    let mut ctx = std::mem::MaybeUninit::<aws_lc_sys::EVP_AEAD_CTX>::zeroed();
    // SAFETY: `ctx` stays pinned on the stack for the entire call and is cleaned
    // up unconditionally by `_guard`.
    unsafe {
        aws_lc_sys::EVP_AEAD_CTX_zero(ctx.as_mut_ptr());
        let _guard = StackCtxGuard(ctx.as_mut_ptr());
        let ok = aws_lc_sys::EVP_AEAD_CTX_init(
            ctx.as_mut_ptr(),
            aead_fn(),
            key.as_ptr(),
            key.len(),
            TAG,
            std::ptr::null_mut(),
        );
        ensure!(ok == 1, "AEAD context initialization failed");
        evp_open_in_place_ctx(&*ctx.as_ptr(), nonce, in_out)
    }
}

/// Stack-allocated one-shot AEAD seal in place returning the tag (zero heap allocation).
#[inline]
pub(crate) fn evp_seal_in_place_oneshot(
    aead_fn: unsafe extern "C" fn() -> *const aws_lc_sys::EVP_AEAD,
    key: &[u8],
    nonce: &[u8],
    in_out: &mut [u8],
) -> Result<[u8; TAG]> {
    let mut ctx = std::mem::MaybeUninit::<aws_lc_sys::EVP_AEAD_CTX>::zeroed();
    // SAFETY: `ctx` stays pinned on the stack for the entire call and is cleaned
    // up unconditionally by `_guard`.
    unsafe {
        aws_lc_sys::EVP_AEAD_CTX_zero(ctx.as_mut_ptr());
        let _guard = StackCtxGuard(ctx.as_mut_ptr());
        let ok = aws_lc_sys::EVP_AEAD_CTX_init(
            ctx.as_mut_ptr(),
            aead_fn(),
            key.as_ptr(),
            key.len(),
            TAG,
            std::ptr::null_mut(),
        );
        ensure!(ok == 1, "AEAD context initialization failed");
        evp_seal_in_place_ctx(&*ctx.as_ptr(), nonce, in_out)
    }
}

#[inline]
pub(crate) fn nonce_bytes(sequence: u64) -> [u8; aead::NONCE_LEN] {
    let mut value = [0u8; aead::NONCE_LEN];
    value[..8].copy_from_slice(&sequence.to_le_bytes());
    value
}

/// How an identity header refers to a user's key.
pub fn key_hash(key: &[u8]) -> [u8; BLOCK] {
    let mut hash = [0; BLOCK];
    hash.copy_from_slice(&blake3::hash(key).as_bytes()[..BLOCK]);
    hash
}

fn random(bytes: &mut [u8]) -> Result<()> {
    crate::shadowsocks::fill_random(bytes)
}

/// Current Unix timestamp in seconds. Uses Linux's `CLOCK_REALTIME_COARSE`
/// (~2 ns kernel tick-cached vDSO read, never stale across idle periods) when
/// available, falling back to `SystemTime::now()`.
#[inline]
pub(crate) fn unix_secs_now() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is valid writable memory for `clock_gettime`.
        if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) } == 0
            && ts.tv_sec >= 0
        {
            return ts.tv_sec as u64;
        }
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[inline]
fn now() -> u64 {
    unix_secs_now()
}

#[inline]
fn fresh_at(timestamp: &[u8], now_secs: u64) -> Result<()> {
    let sent = u64::from_be_bytes(timestamp.try_into()?);
    ensure!(
        now_secs.abs_diff(sent) <= CLOCK_SKEW,
        "Shadowsocks 2022 timestamp out of range"
    );
    Ok(())
}

fn fresh(timestamp: &[u8]) -> Result<()> {
    fresh_at(timestamp, now())
}

fn padding_length(limit: usize) -> usize {
    let mut bytes = [0; 2];
    let _ = random(&mut bytes);
    usize::from(u16::from_le_bytes(bytes)) % limit + 1
}

/// Parses a SOCKS5 address from an in-memory slice, returning `(Target, remaining_slice)`.
pub(crate) fn parse_socks_target(rest: &[u8]) -> Result<(Target, &[u8])> {
    let (&atyp, tail) = rest.split_first().context("short SOCKS address")?;
    match atyp {
        1 => {
            ensure!(tail.len() >= 6, "short SOCKS IPv4 address");
            let ip = std::net::IpAddr::from([tail[0], tail[1], tail[2], tail[3]]);
            let port = u16::from_be_bytes([tail[4], tail[5]]);
            Ok((
                Target {
                    host: crate::routing::Host::Ip(ip),
                    port,
                },
                &tail[6..],
            ))
        }
        4 => {
            ensure!(tail.len() >= 18, "short SOCKS IPv6 address");
            let ip: [u8; 16] = tail[..16].try_into().unwrap();
            let port = u16::from_be_bytes([tail[16], tail[17]]);
            Ok((
                Target {
                    host: crate::routing::Host::Ip(std::net::IpAddr::from(ip)),
                    port,
                },
                &tail[18..],
            ))
        }
        3 => {
            let (&len, tail) = tail.split_first().context("short SOCKS domain length")?;
            let len = usize::from(len);
            ensure!(tail.len() >= len + 2, "short SOCKS domain address");
            let name = std::str::from_utf8(&tail[..len])?;
            crate::routing::validate_domain(name)?;
            let port = u16::from_be_bytes([tail[len], tail[len + 1]]);
            Ok((
                Target {
                    host: crate::routing::Host::Name(name.to_ascii_lowercase()),
                    port,
                },
                &tail[len + 2..],
            ))
        }
        _ => bail!("invalid SOCKS address"),
    }
}

/// Validates and skips a SOCKS5 address prefix in place without allocating a domain `String`.
pub(crate) fn skip_socks_target(rest: &[u8]) -> Result<&[u8]> {
    let (&atyp, tail) = rest.split_first().context("short SOCKS address")?;
    match atyp {
        1 => {
            ensure!(tail.len() >= 6, "short SOCKS IPv4 address");
            Ok(&tail[6..])
        }
        4 => {
            ensure!(tail.len() >= 18, "short SOCKS IPv6 address");
            Ok(&tail[18..])
        }
        3 => {
            let (&len, tail) = tail.split_first().context("short SOCKS domain length")?;
            let len = usize::from(len);
            ensure!(tail.len() >= len + 2, "short SOCKS domain address");
            let name = std::str::from_utf8(&tail[..len])?;
            crate::routing::validate_domain(name)?;
            Ok(&tail[len + 2..])
        }
        _ => bail!("invalid SOCKS address"),
    }
}

/// Opens and validates a request's fixed header (nonce 0) using `EvpAead`,
/// returning the variable body length.
pub(crate) fn parse_request_fixed_evp(key: &EvpAead, fixed: &mut [u8]) -> Result<usize> {
    let plain = key.open_in_place(&nonce_bytes(0), fixed)?;
    ensure!(
        plain.len() == FIXED_REQUEST && plain[0] == CLIENT,
        "not a Shadowsocks 2022 request"
    );
    fresh(&plain[1..9])?;
    let length = usize::from(u16::from_be_bytes([plain[9], plain[10]]));
    ensure!(length != 0, "empty Shadowsocks 2022 request");
    Ok(length)
}

/// Opens and parses a request's variable header (nonce 1) in place using `EvpAead`.
pub(crate) fn parse_request_body_evp(key: &EvpAead, body: &mut [u8]) -> Result<(Target, Vec<u8>)> {
    let plain = key.open_in_place(&nonce_bytes(1), body)?;
    let (target, rest) = parse_socks_target(plain)?;
    ensure!(rest.len() >= 2, "short Shadowsocks 2022 request");
    let padding = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    ensure!(rest.len() >= 2 + padding, "short Shadowsocks 2022 padding");
    let payload = &rest[2 + padding..];
    ensure!(
        padding != 0 || !payload.is_empty(),
        "Shadowsocks 2022 request with neither padding nor payload"
    );
    Ok((target, payload.to_vec()))
}

/// Opens and validates a request's fixed header (nonce 0), returning the variable body length.
pub(crate) fn parse_request_fixed(key: &aead::LessSafeKey, fixed: &mut [u8]) -> Result<usize> {
    ensure!(
        open(key, 0, fixed)? == FIXED_REQUEST && fixed[0] == CLIENT,
        "not a Shadowsocks 2022 request"
    );
    fresh(&fixed[1..9])?;
    let length = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    ensure!(length != 0, "empty Shadowsocks 2022 request");
    Ok(length)
}

/// Opens and parses a request's variable header (nonce 1) in place.
pub(crate) fn parse_request_body(
    key: &aead::LessSafeKey,
    body: &mut [u8],
) -> Result<(Target, Vec<u8>)> {
    let size = open(key, 1, body)?;
    let (target, rest) = parse_socks_target(&body[..size])?;
    ensure!(rest.len() >= 2, "short Shadowsocks 2022 request");
    let padding = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    ensure!(rest.len() >= 2 + padding, "short Shadowsocks 2022 padding");
    let payload = &rest[2 + padding..];
    ensure!(
        padding != 0 || !payload.is_empty(),
        "Shadowsocks 2022 request with neither padding nor payload"
    );
    Ok((target, payload.to_vec()))
}

/// What follows a request's fixed header: where to, and the first payload.
pub async fn request_body(
    reader: &mut (impl AsyncRead + Unpin),
    key: &aead::LessSafeKey,
    fixed: &mut [u8],
) -> Result<(Target, Vec<u8>)> {
    let length = parse_request_fixed(key, fixed)?;
    let mut body = vec![0; length + TAG];
    reader.read_exact(&mut body).await?;
    parse_request_body(key, &mut body)
}

/// Length-prefixed chunks from `sequence` on, until the stream ends cleanly.
pub async fn decrypt_chunks(
    reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    key: aead::LessSafeKey,
    sequence: u64,
) -> Result<()> {
    let mut reader = crate::shadowsocks::SsChunkReader::modern_at(reader, key, sequence);
    crate::half_close::copy_with_capacity(
        &mut reader,
        &mut writer,
        crate::shadowsocks::MODERN_BATCH,
    )
    .await?;
    writer.shutdown().await?;
    Ok(())
}

/// Appends a Shadowsocks 2022 response header and first payload chunk using
/// `EvpAead` scatter-seal (zero pre-seal copy of `first`), returning the
/// session key starting at nonce 2.
pub(crate) fn encode_response_header_evp(
    method: Method,
    user: &[u8],
    request_salt: &[u8],
    first: &[u8],
    wire: &mut Vec<u8>,
) -> Result<EvpAead> {
    let salt_len = method.key_length();
    let mut salt = [0u8; 32];
    random(&mut salt[..salt_len])?;
    let key = method.session_evp(user, &salt[..salt_len])?;
    let mut fixed = [0u8; 1 + 8 + 32 + 2];
    fixed[0] = SERVER;
    fixed[1..9].copy_from_slice(&now().to_be_bytes());
    let req_len = request_salt.len();
    ensure!(req_len <= 32, "invalid Shadowsocks 2022 request salt");
    fixed[9..9 + req_len].copy_from_slice(request_salt);
    fixed[9 + req_len..11 + req_len].copy_from_slice(&u16::try_from(first.len())?.to_be_bytes());
    wire.extend_from_slice(&salt[..salt_len]);
    key.append_sealed(&nonce_bytes(0), &fixed[..11 + req_len], wire)?;
    key.append_sealed(&nonce_bytes(1), first, wire)?;
    Ok(key)
}

/// Appends a Shadowsocks 2022 response header and first payload chunk, returning
/// the session key starting at nonce 2.
pub fn encode_response_header(
    method: Method,
    user: &[u8],
    request_salt: &[u8],
    first: &[u8],
    wire: &mut Vec<u8>,
) -> Result<aead::LessSafeKey> {
    let mut salt = vec![0; method.key_length()];
    random(&mut salt)?;
    let key = method.session(user, &salt);
    let mut fixed = vec![SERVER];
    fixed.extend_from_slice(&now().to_be_bytes());
    fixed.extend_from_slice(request_salt);
    fixed.extend_from_slice(&u16::try_from(first.len())?.to_be_bytes());
    wire.extend_from_slice(&salt);
    append_sealed(&key, 0, &fixed, wire)?;
    append_sealed(&key, 1, first, wire)?;
    Ok(key)
}

/// A client's keys: the servers' identity keys, if any, then its own.
#[derive(Clone)]
pub struct Keys {
    pub method: Method,
    chain: Vec<Vec<u8>>,
    /// Pre-expanded AES-ECB schedules for each key in `chain` (empty for ChaCha20).
    chain_ecb: Arc<[AesEcbKey]>,
    /// Precomputed `key_hash` for each key in `chain`.
    chain_hashes: Arc<[[u8; BLOCK]]>,
    /// Pre-initialized XChaCha20-Poly1305 AEAD context (ChaCha20 method only).
    xchacha: Option<Arc<EvpAead>>,
    /// Cached derived AEAD keys per client UDP session ID (AES methods only).
    udp_session_cache: Arc<Mutex<Vec<(u64, Arc<aead::LessSafeKey>)>>>,
    /// Cached derived AEAD keys per server UDP session ID on RX (AES methods only).
    rx_session_cache: Arc<Mutex<Vec<(u64, Arc<aead::LessSafeKey>)>>>,
}

impl Keys {
    /// "serverKey:userKey" for a user of a many-user server, or one key.
    pub fn parse(method: Method, password: &str) -> Result<Self> {
        let chain = password
            .split(':')
            .map(|key| method.key(key))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            !method.is_chacha() || chain.len() == 1,
            "2022-blake3-chacha20-poly1305 does not support multiple keys"
        );
        let chain_ecb: Arc<[AesEcbKey]> = if method.is_chacha() {
            Arc::from(Vec::new())
        } else {
            chain
                .iter()
                .map(|key| AesEcbKey::new(method, key))
                .collect::<Result<Vec<_>>>()?
                .into()
        };
        let chain_hashes: Arc<[[u8; BLOCK]]> = chain
            .iter()
            .map(|key| key_hash(key))
            .collect::<Vec<_>>()
            .into();
        let xchacha = if method.is_chacha() {
            Some(Arc::new(EvpAead::xchacha20_poly1305(&chain[0])?))
        } else {
            None
        };
        Ok(Self {
            method,
            chain,
            chain_ecb,
            chain_hashes,
            xchacha,
            udp_session_cache: Arc::new(Mutex::new(Vec::new())),
            rx_session_cache: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Pre-derives the TX AEAD key for a specific client UDP `session` (AES
    /// methods only; ChaCha20 uses `self.xchacha`).
    pub(crate) fn derive_udp_session_key(&self, session: u64) -> Option<EvpAead> {
        if self.method.is_chacha() {
            return None;
        }
        self.method
            .session_evp(self.user(), &session.to_be_bytes())
            .ok()
    }

    const MAX_CACHED_SESSIONS: usize = 64;

    fn udp_session_key(&self, session: u64, salt: &[u8]) -> Arc<aead::LessSafeKey> {
        {
            let mut cache = self
                .udp_session_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(pos) = cache.iter().rposition(|(id, _)| *id == session) {
                if pos + 1 < cache.len() {
                    cache[pos..].rotate_left(1);
                }
                return Arc::clone(&cache.last().unwrap().1);
            }
        }
        // Derive outside the mutex so cache misses do not stall other flows.
        let derived = Arc::new(self.method.session(self.user(), salt));
        let mut cache = self
            .udp_session_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = cache.iter().rposition(|(id, _)| *id == session) {
            if pos + 1 < cache.len() {
                cache[pos..].rotate_left(1);
            }
            return Arc::clone(&cache.last().unwrap().1);
        }
        if cache.len() >= Self::MAX_CACHED_SESSIONS {
            cache.remove(0);
        }
        cache.push((session, Arc::clone(&derived)));
        derived
    }

    fn cached_rx_session_key(&self, server_session: u64) -> Option<Arc<aead::LessSafeKey>> {
        let mut cache = self
            .rx_session_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let pos = cache.iter().rposition(|(id, _)| *id == server_session)?;
        if pos + 1 < cache.len() {
            cache[pos..].rotate_left(1);
        }
        Some(Arc::clone(&cache.last().unwrap().1))
    }

    fn cache_rx_session_key(&self, server_session: u64, key: aead::LessSafeKey) {
        let mut cache = self
            .rx_session_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = cache.iter().rposition(|(id, _)| *id == server_session) {
            if pos + 1 < cache.len() {
                cache[pos..].rotate_left(1);
            }
            return;
        }
        if cache.len() >= Self::MAX_CACHED_SESSIONS {
            cache.remove(0);
        }
        cache.push((server_session, Arc::new(key)));
    }

    fn user(&self) -> &[u8] {
        self.chain.last().expect("split yields at least one part")
    }

    /// Writes the salt, identity headers and header chunks that open a connection
    /// directly into `wire`, carrying `payload`, returning `(salt, EvpAead)` so
    /// subsequent chunks scatter-seal directly into `wire` without a pre-seal copy.
    pub(crate) fn request_into_evp(
        &self,
        target: &Target,
        payload: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<(Vec<u8>, EvpAead)> {
        let method = self.method;
        let salt_len = method.key_length();
        let mut salt = [0u8; 32];
        random(&mut salt[..salt_len])?;
        let mut target_buf = Vec::with_capacity(32);
        put_socks_target(&mut target_buf, target)?;
        let padding = if payload.len() < MAX_PADDING {
            padding_length(MAX_PADDING)
        } else {
            0
        };
        let body_len = target_buf.len() + 2 + padding + payload.len();
        let body_len_u16 = u16::try_from(body_len)?;
        wire.clear();
        wire.reserve(
            salt_len
                + self.chain.len().saturating_sub(1) * BLOCK
                + FIXED_REQUEST
                + TAG
                + body_len
                + TAG,
        );
        wire.extend_from_slice(&salt[..salt_len]);
        for (i, pair) in self.chain.windows(2).enumerate() {
            let (subkey, len) = method.derive(
                "shadowsocks 2022 identity subkey",
                &pair[0],
                &salt[..salt_len],
            );
            let mut header = self.chain_hashes[i + 1];
            method.encrypt_block(&subkey[..len], &mut header)?;
            wire.extend_from_slice(&header);
        }
        let key = method.session_evp(self.user(), &salt[..salt_len])?;
        let mut fixed = [0u8; FIXED_REQUEST];
        fixed[0] = CLIENT;
        fixed[1..9].copy_from_slice(&now().to_be_bytes());
        fixed[9..11].copy_from_slice(&body_len_u16.to_be_bytes());
        key.append_sealed(&nonce_bytes(0), &fixed, wire)?;
        let body_start = wire.len();
        wire.extend_from_slice(&target_buf);
        wire.extend_from_slice(&(padding as u16).to_be_bytes());
        wire.resize(wire.len() + padding, 0);
        wire.extend_from_slice(payload);
        let tag = key.seal_in_place_separate_tag(&nonce_bytes(1), &mut wire[body_start..])?;
        wire.extend_from_slice(&tag);
        Ok((salt[..salt_len].to_vec(), key))
    }

    /// Writes the salt, identity headers and header chunks that open a connection
    /// directly into `wire`, carrying `payload`; the stream continues at nonce 2.
    pub(crate) fn request_into(
        &self,
        target: &Target,
        payload: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<(Vec<u8>, aead::LessSafeKey)> {
        let method = self.method;
        let salt_len = method.key_length();
        let mut salt = [0u8; 32];
        random(&mut salt[..salt_len])?;
        let mut target_buf = Vec::with_capacity(32);
        put_socks_target(&mut target_buf, target)?;
        let padding = if payload.len() < MAX_PADDING {
            padding_length(MAX_PADDING)
        } else {
            0
        };
        let body_len = target_buf.len() + 2 + padding + payload.len();
        let body_len_u16 = u16::try_from(body_len)?;
        wire.clear();
        wire.reserve(
            salt_len
                + self.chain.len().saturating_sub(1) * BLOCK
                + FIXED_REQUEST
                + TAG
                + body_len
                + TAG,
        );
        wire.extend_from_slice(&salt[..salt_len]);
        for (i, pair) in self.chain.windows(2).enumerate() {
            let (subkey, len) = method.derive(
                "shadowsocks 2022 identity subkey",
                &pair[0],
                &salt[..salt_len],
            );
            let mut header = self.chain_hashes[i + 1];
            method.encrypt_block(&subkey[..len], &mut header)?;
            wire.extend_from_slice(&header);
        }
        let key = method.session(self.user(), &salt[..salt_len]);
        let mut fixed = [0u8; FIXED_REQUEST];
        fixed[0] = CLIENT;
        fixed[1..9].copy_from_slice(&now().to_be_bytes());
        fixed[9..11].copy_from_slice(&body_len_u16.to_be_bytes());
        append_sealed(&key, 0, &fixed, wire)?;
        let body_start = wire.len();
        wire.extend_from_slice(&target_buf);
        wire.extend_from_slice(&(padding as u16).to_be_bytes());
        wire.resize(wire.len() + padding, 0);
        wire.extend_from_slice(payload);
        let tag = key
            .seal_in_place_separate_tag(aead_nonce(1), aead::Aad::empty(), &mut wire[body_start..])
            .map_err(|_| anyhow::anyhow!("Shadowsocks AEAD encryption failed"))?;
        wire.extend_from_slice(tag.as_ref());
        Ok((salt[..salt_len].to_vec(), key))
    }

    /// The salt, identity headers and header chunks that open a connection,
    /// carrying `payload`; the stream continues at nonce 2 under the key.
    pub fn request(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, aead::LessSafeKey)> {
        let mut wire = Vec::new();
        let (salt, key) = self.request_into(target, payload, &mut wire)?;
        Ok((salt, wire, key))
    }

    /// Validates a server response's salt + fixed header (nonce 0) in place,
    /// returning `(EvpAead, first_chunk_len)`.
    pub(crate) fn open_response_header_evp(
        &self,
        request_salt: &[u8],
        header: &mut [u8],
    ) -> Result<(EvpAead, usize)> {
        let length = self.method.key_length();
        ensure!(
            header.len() == length + 1 + 8 + length + 2 + TAG,
            "short Shadowsocks 2022 response header"
        );
        let (resp_salt, fixed) = header.split_at_mut(length);
        let key = self.method.session_evp(self.user(), resp_salt)?;
        let plain = key.open_in_place(&nonce_bytes(0), fixed)?;
        ensure!(
            plain.len() == 1 + 8 + length + 2 && plain[0] == SERVER,
            "not a Shadowsocks 2022 response"
        );
        fresh(&plain[1..9])?;
        ensure!(
            plain[9..9 + length] == request_salt[..],
            "Shadowsocks 2022 response to another request"
        );
        let first = usize::from(u16::from_be_bytes([plain[9 + length], plain[10 + length]]));
        Ok((key, first))
    }

    /// Runs a connection's two directions after `request` has been prepared.
    pub async fn relay(
        &self,
        server: impl AsyncRead + Unpin,
        send: impl AsyncWrite + Unpin,
        mut from_app: impl AsyncRead + Unpin,
        mut to_app: impl AsyncWrite + Unpin,
        request: (Vec<u8>, Vec<u8>, aead::LessSafeKey),
    ) -> Result<()> {
        let (salt, wire, key) = request;
        let uplink = async {
            let mut writer =
                crate::shadowsocks::SsChunkWriter::modern_client_started(send, key, 2, wire);
            writer.flush().await?;
            crate::half_close::copy_with_capacity(
                &mut from_app,
                &mut writer,
                crate::shadowsocks::MODERN_BATCH,
            )
            .await?;
            writer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let downlink = async {
            let mut reader =
                crate::shadowsocks::SsChunkReader::modern_client(server, self.clone(), salt);
            crate::half_close::copy_with_capacity(
                &mut reader,
                &mut to_app,
                crate::shadowsocks::MODERN_BATCH,
            )
            .await?;
            to_app.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(uplink, downlink)?;
        Ok(())
    }

    /// Builds and seals a client UDP packet of session `session`, number `packet`
    /// directly into `wire`, reusing its allocation. When `tx_key` is provided
    /// (per-flow derived key for AES methods), no shared session cache lock is taken.
    pub(crate) fn seal_datagram_with_key_into(
        &self,
        session: u64,
        packet: u64,
        tx_key: Option<&EvpAead>,
        target: &Target,
        data: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<()> {
        let method = self.method;
        // As Xray, DNS queries are padded so their size says less.
        let padding = if target.port == 53 && data.len() < MAX_PADDING {
            padding_length(MAX_PADDING)
        } else {
            0
        };
        wire.clear();
        if method.is_chacha() {
            let mut nonce = [0u8; CHACHA_UDP_NONCE];
            random(&mut nonce)?;
            wire.reserve(CHACHA_UDP_NONCE + 16 + 11 + padding + 260 + data.len() + TAG);
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&session.to_be_bytes());
            wire.extend_from_slice(&packet.to_be_bytes());
            wire.push(CLIENT);
            wire.extend_from_slice(&now().to_be_bytes());
            wire.extend_from_slice(&(padding as u16).to_be_bytes());
            wire.resize(wire.len() + padding, 0);
            put_socks_target(wire, target)?;
            wire.extend_from_slice(data);
            let tag = self
                .xchacha
                .as_ref()
                .expect("ChaCha20 method has pre-initialized XChaCha20-Poly1305 context")
                .seal_in_place_separate_tag(&nonce, &mut wire[CHACHA_UDP_NONCE..])?;
            wire.extend_from_slice(&tag);
            return Ok(());
        }
        let header = udp_header(session, packet);
        let prefix_len = BLOCK * self.chain.len();
        wire.reserve(prefix_len + 11 + padding + 260 + data.len() + TAG);
        let mut sealed = header;
        self.chain_ecb[0].encrypt_block(&mut sealed);
        wire.extend_from_slice(&sealed);
        for (ecb, &hash) in self.chain_ecb.iter().zip(self.chain_hashes.iter().skip(1)) {
            let mut identity = hash;
            for (byte, mask) in identity.iter_mut().zip(header) {
                *byte ^= mask;
            }
            ecb.encrypt_block(&mut identity);
            wire.extend_from_slice(&identity);
        }
        wire.push(CLIENT);
        wire.extend_from_slice(&now().to_be_bytes());
        wire.extend_from_slice(&(padding as u16).to_be_bytes());
        wire.resize(wire.len() + padding, 0);
        put_socks_target(wire, target)?;
        wire.extend_from_slice(data);
        if let Some(key) = tx_key {
            let tag = key.seal_in_place_separate_tag(&header[4..], &mut wire[prefix_len..])?;
            wire.extend_from_slice(&tag);
        } else {
            let key = self.udp_session_key(session, &header[..8]);
            let tag = key
                .seal_in_place_separate_tag(
                    packet_nonce(&header),
                    aead::Aad::empty(),
                    &mut wire[prefix_len..],
                )
                .map_err(|_| anyhow::anyhow!("Shadowsocks 2022 encryption failed"))?;
            wire.extend_from_slice(tag.as_ref());
        }
        Ok(())
    }

    /// Builds and seals a client UDP packet of session `session`, number `packet`
    /// directly into `wire`, reusing its allocation.
    pub(crate) fn seal_datagram_into(
        &self,
        session: u64,
        packet: u64,
        target: &Target,
        data: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<()> {
        self.seal_datagram_with_key_into(session, packet, None, target, data, wire)
    }

    /// A client UDP packet of session `session`, number `packet`.
    pub fn seal_datagram(
        &self,
        session: u64,
        packet: u64,
        target: &Target,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut wire = Vec::new();
        self.seal_datagram_into(session, packet, target, data, &mut wire)?;
        Ok(wire)
    }

    /// Decrypts a server UDP packet answering session `session` in place,
    /// using a per-flow `(server_session, EvpAead)` cache instead of the shared
    /// `Keys` RX mutex.
    pub(crate) fn open_datagram_in_place_with_cache<'a>(
        &self,
        session: u64,
        rx_cache: &Mutex<Option<(u64, Arc<EvpAead>)>>,
        packet: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        if self.method.is_chacha() {
            ensure!(
                packet.len() > CHACHA_UDP_NONCE + TAG,
                "short Shadowsocks 2022 packet"
            );
            let (nonce_bytes, ciphertext) = packet.split_at_mut(CHACHA_UDP_NONCE);
            let plain = self
                .xchacha
                .as_ref()
                .expect("ChaCha20 method has pre-initialized XChaCha20-Poly1305 context")
                .open_in_place(nonce_bytes, ciphertext)?;
            ensure!(
                plain.len() >= 16 + 19 && plain[16] == SERVER,
                "not a Shadowsocks 2022 response packet"
            );
            let body = &plain[16..];
            fresh(&body[1..9])?;
            ensure!(
                body[9..17] == session.to_be_bytes(),
                "Shadowsocks 2022 packet for another session"
            );
            let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
            let rest = body.get(19 + padding..).context("short padding")?;
            return skip_socks_target(rest);
        }
        ensure!(packet.len() > BLOCK + TAG, "short Shadowsocks 2022 packet");
        let (header, body) = packet.split_at_mut(BLOCK);
        let mut header: [u8; BLOCK] = (&*header).try_into()?;
        self.chain_ecb
            .last()
            .expect("AES method has ECB keys")
            .decrypt_block(&mut header);
        let server_session = u64::from_be_bytes(header[..8].try_into().unwrap());
        let cached = {
            let guard = rx_cache.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .as_ref()
                .filter(|(id, _)| *id == server_session)
                .map(|(_, key)| Arc::clone(key))
        };
        let body = if let Some(key) = cached {
            key.open_in_place(&header[4..], body)?
        } else {
            let key = Arc::new(self.method.session_evp(self.user(), &header[..8])?);
            let opened = key.open_in_place(&header[4..], body)?;
            *rx_cache.lock().unwrap_or_else(|p| p.into_inner()) = Some((server_session, key));
            opened
        };
        ensure!(
            body.len() >= 19 && body[0] == SERVER,
            "not a Shadowsocks 2022 response packet"
        );
        fresh(&body[1..9])?;
        ensure!(
            body[9..17] == session.to_be_bytes(),
            "Shadowsocks 2022 packet for another session"
        );
        let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
        let rest = body.get(19 + padding..).context("short padding")?;
        skip_socks_target(rest)
    }

    /// Decrypts a server UDP packet answering session `session` in place,
    /// returning a slice of the decrypted payload inside `packet`.
    pub(crate) fn open_datagram_in_place<'a>(
        &self,
        session: u64,
        packet: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        if self.method.is_chacha() {
            ensure!(
                packet.len() > CHACHA_UDP_NONCE + TAG,
                "short Shadowsocks 2022 packet"
            );
            let (nonce_bytes, ciphertext) = packet.split_at_mut(CHACHA_UDP_NONCE);
            let plain = self
                .xchacha
                .as_ref()
                .expect("ChaCha20 method has pre-initialized XChaCha20-Poly1305 context")
                .open_in_place(nonce_bytes, ciphertext)?;
            ensure!(
                plain.len() >= 16 + 19 && plain[16] == SERVER,
                "not a Shadowsocks 2022 response packet"
            );
            let body = &plain[16..];
            fresh(&body[1..9])?;
            ensure!(
                body[9..17] == session.to_be_bytes(),
                "Shadowsocks 2022 packet for another session"
            );
            let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
            let rest = body.get(19 + padding..).context("short padding")?;
            return skip_socks_target(rest);
        }
        ensure!(packet.len() > BLOCK + TAG, "short Shadowsocks 2022 packet");
        let (header, body) = packet.split_at_mut(BLOCK);
        let mut header: [u8; BLOCK] = (&*header).try_into()?;
        self.chain_ecb
            .last()
            .expect("AES method has ECB keys")
            .decrypt_block(&mut header);
        let server_session = u64::from_be_bytes(header[..8].try_into().unwrap());
        let body = if let Some(key) = self.cached_rx_session_key(server_session) {
            open_packet(&key, &header, body)?
        } else {
            let key = self.method.session(self.user(), &header[..8]);
            let opened = open_packet(&key, &header, body)?;
            self.cache_rx_session_key(server_session, key);
            opened
        };
        ensure!(
            body.len() >= 19 && body[0] == SERVER,
            "not a Shadowsocks 2022 response packet"
        );
        fresh(&body[1..9])?;
        ensure!(
            body[9..17] == session.to_be_bytes(),
            "Shadowsocks 2022 packet for another session"
        );
        let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
        let rest = body.get(19 + padding..).context("short padding")?;
        skip_socks_target(rest)
    }

    /// The payload of a server's UDP packet answering session `session`.
    pub async fn open_datagram(&self, session: u64, packet: &mut [u8]) -> Result<Vec<u8>> {
        Ok(self.open_datagram_in_place(session, packet)?.to_vec())
    }
}

fn udp_header(session: u64, packet: u64) -> [u8; BLOCK] {
    let mut header = [0; BLOCK];
    header[..8].copy_from_slice(&session.to_be_bytes());
    header[8..].copy_from_slice(&packet.to_be_bytes());
    header
}

/// UDP bodies take their nonce from the header, which travels encrypted.
fn packet_nonce(header: &[u8; BLOCK]) -> aead::Nonce {
    let mut nonce = [0; aead::NONCE_LEN];
    nonce.copy_from_slice(&header[4..]);
    aead::Nonce::assume_unique_for_key(nonce)
}

fn open_packet<'a>(
    key: &aead::LessSafeKey,
    header: &[u8; BLOCK],
    body: &'a mut [u8],
) -> Result<&'a mut [u8]> {
    key.open_in_place(packet_nonce(header), aead::Aad::empty(), body)
        .map_err(|_| anyhow::anyhow!("invalid Shadowsocks 2022 packet"))
}

fn parse_chacha_client_plain<'a>(
    plain: &'a [u8],
    now_secs: u64,
) -> Result<(u64, u64, Target, &'a [u8])> {
    ensure!(
        plain.len() >= 16 + 11 && plain[16] == CLIENT,
        "not a Shadowsocks 2022 request packet"
    );
    let session = u64::from_be_bytes(plain[..8].try_into()?);
    let number = u64::from_be_bytes(plain[8..16].try_into()?);
    let body = &plain[16..];
    fresh_at(&body[1..9], now_secs)?;
    let padding = usize::from(u16::from_be_bytes([body[9], body[10]]));
    let rest = body.get(11 + padding..).context("short padding")?;
    let (target, payload) = parse_socks_target(rest)?;
    Ok((session, number, target, payload))
}

/// Decodes a `2022-blake3-chacha20-poly1305` client UDP packet directly into
/// `out` using a pre-initialized `EvpAead` context, borrowing the payload slice
/// from `out` with zero extra allocation.
pub(crate) fn open_chacha_client_packet_into<'a>(
    aead: &EvpAead,
    packet: &[u8],
    now_secs: u64,
    out: &'a mut Vec<u8>,
) -> Result<(u64, u64, Target, &'a [u8])> {
    ensure!(
        packet.len() > CHACHA_UDP_NONCE + TAG,
        "short Shadowsocks 2022 packet"
    );
    let (nonce_bytes, ciphertext) = packet.split_at(CHACHA_UDP_NONCE);
    let plain = aead.open_into(nonce_bytes, ciphertext, out)?;
    parse_chacha_client_plain(plain, now_secs)
}

/// Decodes a `2022-blake3-chacha20-poly1305` client UDP packet in place,
/// borrowing the payload slice from `packet`.
pub fn open_chacha_client_packet<'a>(
    psk: &[u8],
    packet: &'a mut [u8],
) -> Result<(u64, u64, Target, &'a [u8])> {
    ensure!(
        packet.len() > CHACHA_UDP_NONCE + TAG,
        "short Shadowsocks 2022 packet"
    );
    let (nonce_bytes, ciphertext) = packet.split_at_mut(CHACHA_UDP_NONCE);
    let plain = evp_open_in_place_oneshot(
        aws_lc_sys::EVP_aead_xchacha20_poly1305,
        psk,
        nonce_bytes,
        ciphertext,
    )?;
    parse_chacha_client_plain(plain, now())
}

/// A server's first look at a client packet using a pre-expanded AES-ECB key.
pub fn packet_identity_with_ecb(
    ecb: &AesEcbKey,
    packet: &[u8],
    many: bool,
) -> Result<([u8; BLOCK], Option<[u8; BLOCK]>)> {
    let least = if many { 2 * BLOCK } else { BLOCK };
    ensure!(packet.len() > least + TAG, "short Shadowsocks 2022 packet");
    let mut header: [u8; BLOCK] = packet[..BLOCK].try_into()?;
    ecb.decrypt_block(&mut header);
    if !many {
        return Ok((header, None));
    }
    let mut identity: [u8; BLOCK] = packet[BLOCK..2 * BLOCK].try_into()?;
    ecb.decrypt_block(&mut identity);
    for (byte, mask) in identity.iter_mut().zip(header) {
        *byte ^= mask;
    }
    Ok((header, Some(identity)))
}

/// A server's first look at a client packet: its decrypted header and, on a
/// many-user server, the user it names.
pub fn packet_identity(
    method: Method,
    server: &[u8],
    packet: &[u8],
    many: bool,
) -> Result<([u8; BLOCK], Option<[u8; BLOCK]>)> {
    let ecb = AesEcbKey::new(method, server)?;
    packet_identity_with_ecb(&ecb, packet, many)
}

/// A relay server's view of a client's first TCP bytes (`salt | identity
/// header | ...`): the user the identity header names, and the bytes the next
/// hop receives. As Xray's `RelayInbound`, the next hop gets the salt and what
/// follows the identity header, still encrypted for its own key.
pub fn relay_request(method: Method, server: &[u8], head: &[u8]) -> Result<([u8; BLOCK], Vec<u8>)> {
    let salt_length = method.key_length();
    ensure!(
        head.len() >= salt_length + BLOCK,
        "short Shadowsocks 2022 relay request"
    );
    ensure!(
        !method.is_chacha(),
        "Shadowsocks 2022 relay needs an AES method"
    );
    let (salt, rest) = head.split_at(salt_length);
    let identity = method.identify(server, salt, rest[..BLOCK].try_into()?)?;
    let mut forwarded = salt.to_vec();
    forwarded.extend_from_slice(&rest[BLOCK..]);
    Ok((identity, forwarded))
}

/// A relay server's view of a client UDP packet using a pre-expanded AES-ECB key.
pub fn relay_identity_with_ecb(
    ecb: &AesEcbKey,
    packet: &[u8],
) -> Result<([u8; BLOCK], [u8; BLOCK])> {
    let (header, identity) = packet_identity_with_ecb(ecb, packet, true)?;
    Ok((
        header,
        identity.context("relay packet without identity header")?,
    ))
}

/// A relay server's view of a client UDP packet: the session and the user it
/// names. `relay_packet` turns it into the packet for that user's server.
pub fn relay_identity(
    method: Method,
    server: &[u8],
    packet: &[u8],
) -> Result<([u8; BLOCK], [u8; BLOCK])> {
    ensure!(
        !method.is_chacha(),
        "Shadowsocks 2022 relay needs an AES method"
    );
    let (header, identity) = packet_identity(method, server, packet, true)?;
    Ok((
        header,
        identity.context("relay packet without identity header")?,
    ))
}

/// Writes the destination server's relay packet into `out`, reusing its allocation.
pub(crate) fn relay_packet_with_ecb_into<'a>(
    ecb: &AesEcbKey,
    header: &[u8; BLOCK],
    packet: &[u8],
    out: &'a mut Vec<u8>,
) -> Result<&'a [u8]> {
    ensure!(
        packet.len() > 2 * BLOCK,
        "short Shadowsocks 2022 relay packet"
    );
    let mut sealed = *header;
    ecb.encrypt_block(&mut sealed);
    out.clear();
    out.reserve(packet.len() - BLOCK);
    out.extend_from_slice(&sealed);
    out.extend_from_slice(&packet[2 * BLOCK..]);
    Ok(out.as_slice())
}

/// The packet the destination server expects using a pre-expanded AES-ECB key.
pub fn relay_packet_with_ecb(
    ecb: &AesEcbKey,
    header: &[u8; BLOCK],
    packet: &[u8],
) -> Result<Vec<u8>> {
    let mut forwarded = Vec::new();
    let _ = relay_packet_with_ecb_into(ecb, header, packet, &mut forwarded)?;
    Ok(forwarded)
}

/// The packet the destination server expects: its own encrypted packet header
/// in place of the relay's two blocks, the body untouched.
pub fn relay_packet(
    method: Method,
    destination: &[u8],
    header: &[u8; BLOCK],
    packet: &[u8],
) -> Result<Vec<u8>> {
    let ecb = AesEcbKey::new(method, destination)?;
    relay_packet_with_ecb(&ecb, header, packet)
}

fn parse_aes_client_body<'a>(body: &'a [u8], now_secs: u64) -> Result<(Target, &'a [u8])> {
    ensure!(
        body.len() >= 11 && body[0] == CLIENT,
        "not a Shadowsocks 2022 request packet"
    );
    fresh_at(&body[1..9], now_secs)?;
    let padding = usize::from(u16::from_be_bytes([body[9], body[10]]));
    let rest = body.get(11 + padding..).context("short padding")?;
    parse_socks_target(rest)
}

/// Opens a client UDP packet directly into `out` using a pre-derived `EvpAead`
/// key, borrowing the payload slice from `out` with zero extra allocation.
pub(crate) fn packet_payload_with_evp_into<'a>(
    key: &EvpAead,
    header: &[u8; BLOCK],
    body: &[u8],
    now_secs: u64,
    out: &'a mut Vec<u8>,
) -> Result<(Target, &'a [u8])> {
    let plain = key.open_into(&header[4..], body, out)?;
    parse_aes_client_body(plain, now_secs)
}

/// The target and payload slice of a client packet, using a pre-derived session AEAD key.
pub fn packet_payload_with_key<'a>(
    key: &aead::LessSafeKey,
    header: &[u8; BLOCK],
    body: &'a mut [u8],
) -> Result<(Target, &'a [u8])> {
    let body = open_packet(key, header, body)?;
    parse_aes_client_body(body, now())
}

/// The target and payload slice of a client packet, once its user is known.
pub fn packet_payload<'a>(
    method: Method,
    user: &[u8],
    header: &[u8; BLOCK],
    body: &'a mut [u8],
) -> Result<(Target, &'a [u8])> {
    let key = method.session(user, &header[..8]);
    packet_payload_with_key(&key, header, body)
}

enum ReplyAead {
    Aes(EvpAead),
    XChaCha(Arc<EvpAead>),
}

/// A server's side of one UDP session. Lock-free for concurrent reply sealing.
pub struct Replies {
    method: Method,
    ecb: Option<Arc<AesEcbKey>>,
    key: ReplyAead,
    client_session: u64,
    session: u64,
    packet: AtomicU64,
}

impl Replies {
    pub fn new(method: Method, user: &[u8], client_session: u64) -> Result<Self> {
        Self::with_precomputed(method, user, None, None, client_session)
    }

    pub fn with_ecb(
        method: Method,
        user: &[u8],
        ecb: Option<Arc<AesEcbKey>>,
        client_session: u64,
    ) -> Result<Self> {
        Self::with_precomputed(method, user, ecb, None, client_session)
    }

    pub(crate) fn with_precomputed(
        method: Method,
        user: &[u8],
        ecb: Option<Arc<AesEcbKey>>,
        xchacha: Option<Arc<EvpAead>>,
        client_session: u64,
    ) -> Result<Self> {
        let mut session = [0; 8];
        random(&mut session)?;
        let (ecb, key) = if method.is_chacha() {
            let ctx = match xchacha {
                Some(ctx) => ctx,
                None => Arc::new(EvpAead::xchacha20_poly1305(user)?),
            };
            (None, ReplyAead::XChaCha(ctx))
        } else {
            let ecb = match ecb {
                Some(ecb) => Some(ecb),
                None => Some(Arc::new(AesEcbKey::new(method, user)?)),
            };
            (ecb, ReplyAead::Aes(method.session_evp(user, &session)?))
        };
        Ok(Self {
            method,
            ecb,
            key,
            client_session,
            session: u64::from_be_bytes(session),
            packet: AtomicU64::new(0),
        })
    }

    /// Builds and seals a reply datagram in place into `wire`, reusing its allocation.
    /// Completely lock-free: safe to call concurrently from multiple destination tasks.
    pub fn seal_into(&self, from: &Target, data: &[u8], wire: &mut Vec<u8>) -> Result<()> {
        let packet_id = self.packet.fetch_add(1, Relaxed);
        ensure!(packet_id < (u64::MAX / 2), "packet numbers spent");
        wire.clear();
        // Nonce or encrypted header, then the body sealed in place.
        let (prefix, header) = if self.method.is_chacha() {
            wire.reserve(CHACHA_UDP_NONCE + 16 + 19 + 260 + data.len() + TAG);
            let mut nonce = [0u8; CHACHA_UDP_NONCE];
            random(&mut nonce)?;
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&self.session.to_be_bytes());
            wire.extend_from_slice(&packet_id.to_be_bytes());
            (CHACHA_UDP_NONCE, [0u8; BLOCK])
        } else {
            wire.reserve(BLOCK + 19 + 260 + data.len() + TAG);
            let header = udp_header(self.session, packet_id);
            let mut sealed = header;
            self.ecb
                .as_ref()
                .expect("AES method has ECB key")
                .encrypt_block(&mut sealed);
            wire.extend_from_slice(&sealed);
            (BLOCK, header)
        };
        wire.push(SERVER);
        wire.extend_from_slice(&now().to_be_bytes());
        wire.extend_from_slice(&self.client_session.to_be_bytes());
        wire.extend_from_slice(&[0, 0]);
        put_socks_target(wire, from)?;
        wire.extend_from_slice(data);
        let (head, body) = wire.split_at_mut(prefix);
        let tag = match &self.key {
            ReplyAead::XChaCha(ctx) => ctx.seal_in_place_separate_tag(head, body)?,
            ReplyAead::Aes(ctx) => ctx.seal_in_place_separate_tag(&header[4..], body)?,
        };
        wire.extend_from_slice(&tag);
        Ok(())
    }

    /// The reply datagram, built and sealed in one buffer.
    pub fn seal(&self, from: &Target, data: &[u8]) -> Result<Vec<u8>> {
        let mut wire = Vec::new();
        self.seal_into(from, data, &mut wire)?;
        Ok(wire)
    }
}

/// Packet numbers already seen, over the last `WINDOW` of them.
#[derive(Default)]
pub struct Window {
    /// One past the highest number taken.
    next: u64,
    seen: [u64; Window::WORDS],
}

impl Window {
    const WORDS: usize = 32;
    const SIZE: u64 = (Self::WORDS as u64 - 1) * 64;

    pub fn fresh(&self, packet: u64) -> bool {
        // `next` cannot go past this number, so it could never be marked as seen.
        if packet == u64::MAX {
            return false;
        }
        if packet >= self.next {
            return true;
        }
        if self.next - packet > Self::SIZE {
            return false;
        }
        self.seen[(packet / 64) as usize % Self::WORDS] & (1 << (packet % 64)) == 0
    }

    /// Marks a number whose packet has authenticated.
    pub fn take(&mut self, packet: u64) -> Result<()> {
        if !self.fresh(packet) {
            bail!("repeated Shadowsocks 2022 packet");
        }
        if packet >= self.next {
            // Words entered by this advance hold numbers from a past lap.
            let last = self.next.saturating_sub(1) / 64;
            let steps = (packet / 64 - last).min(Self::WORDS as u64);
            for step in 1..=steps {
                self.seen[((last + step) as usize) % Self::WORDS] = 0;
            }
            self.next = packet.saturating_add(1);
        }
        self.seen[(packet / 64) as usize % Self::WORDS] |= 1 << (packet % 64);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER_KEY: &str = "c2VydmVyIGtleSBvZiB0aGlydHktdHdvIGJ5dGVzISE=";
    const USER_KEY: &str = "dXNlcidzIG93biBrZXk6IHRoaXJ0eS10d28gYnl0ZXM=";

    #[tokio::test]
    async fn a_request_names_its_user_and_carries_the_target() {
        let method = Method::parse("2022-blake3-aes-256-gcm").unwrap();
        let keys = Keys::parse(method, &format!("{SERVER_KEY}:{USER_KEY}")).unwrap();
        let target = Target::socket("1.2.3.4:443".parse().unwrap());
        let (salt, wire, _) = keys.request(&target, b"hello").unwrap();
        let server = method.key(SERVER_KEY).unwrap();
        let user = method.key(USER_KEY).unwrap();
        let mut rest = &wire[32..];
        let mut identity = [0; 16];
        rest.read_exact(&mut identity).await.unwrap();
        assert_eq!(
            method.identify(&server, &salt, identity).unwrap(),
            key_hash(&user)
        );
        let mut fixed = [0; FIXED_REQUEST + TAG];
        rest.read_exact(&mut fixed).await.unwrap();
        let key = method.session(&user, &salt);
        let (to, payload) = request_body(&mut rest, &key, &mut fixed).await.unwrap();
        assert_eq!((to, payload), (target, b"hello".to_vec()));
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn datagrams_go_both_ways() {
        for (name, length) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let server = vec![1; length];
            let user = vec![2; length];
            let b64 = |key: &[u8]| base64::engine::general_purpose::STANDARD.encode(key);
            let keys = Keys::parse(method, &format!("{}:{}", b64(&server), b64(&user))).unwrap();
            let target = Target::socket("9.9.9.9:53".parse().unwrap());
            let mut packet = keys.seal_datagram(7, 0, &target, b"query").unwrap();
            let (header, identity) = packet_identity(method, &server, &packet, true).unwrap();
            assert_eq!(identity, Some(key_hash(&user)));
            let (got_target, got_payload) =
                packet_payload(method, &user, &header, &mut packet[32..]).unwrap();
            assert_eq!(
                (got_target, got_payload),
                (target.clone(), b"query".as_slice())
            );
            let reply = Replies::new(method, &user, 7).unwrap();
            let mut answer = reply.seal(&target, b"answer").unwrap();
            assert!(keys.open_datagram(8, &mut answer.clone()).await.is_err());
            assert_eq!(keys.open_datagram(7, &mut answer).await.unwrap(), b"answer");
        }
    }

    #[test]
    fn the_window_refuses_repeats_and_the_distant_past() {
        let mut window = Window::default();
        for packet in [0, 2, 1, 5000, 4999] {
            window.take(packet).unwrap();
            assert!(window.take(packet).is_err(), "{packet}");
        }
        assert!(!window.fresh(2));
        assert!(window.fresh(5000 - Window::SIZE + 1));
        window.take(1 << 40).unwrap();
        assert!(window.fresh((1 << 40) - 1));
    }

    #[test]
    fn the_window_never_accepts_the_last_number_twice() {
        let mut window = Window::default();
        assert!(window.take(u64::MAX).is_err());
        window.take(u64::MAX - 1).unwrap();
        assert!(!window.fresh(u64::MAX));
        assert!(window.take(u64::MAX).is_err());
        assert!(window.take(u64::MAX - 1).is_err());
    }

    #[test]
    fn xray_ss2022_kdf_and_key_parsing() {
        let m16 = Method::parse("2022-blake3-aes-128-gcm").unwrap();
        let m32 = Method::parse("2022-blake3-aes-256-gcm").unwrap();
        assert!(m16.key("").is_err());
        let short_b64 = base64::engine::general_purpose::STANDARD.encode(b"short");
        assert!(m16.key(&short_b64).is_err());
        let exact = b"0123456789abcdef";
        let exact_b64 = base64::engine::general_purpose::STANDARD.encode(exact);
        let parsed = m16.key(&exact_b64).unwrap();
        assert_eq!(parsed.as_slice(), exact);
        let long_b64 = base64::engine::general_purpose::STANDARD
            .encode(b"0123456789abcdef_longer_key_for_testing");
        assert!(m16.key(&long_b64).is_err());
        assert_eq!(m32.key_length(), 32);

        let salt = b"random_salt_1234";
        let sk1 = m16.derive("shadowsocks 2022 session subkey", &parsed, salt);
        let sk2 = m16.derive("shadowsocks 2022 session subkey", &parsed, salt);
        let idk = m16.derive("shadowsocks 2022 identity subkey", &parsed, salt);
        assert_eq!(sk1, sk2);
        assert_ne!(sk1, idk);
        assert_eq!(key_hash(&parsed), key_hash(&parsed));
    }

    #[test]
    fn xray_ss2022_sliding_window() {
        let mut w = Window::default();
        assert!(w.fresh(1));
        w.take(1).unwrap();
        assert!(!w.fresh(1));
        assert!(w.fresh(100));
        w.take(100).unwrap();
        assert!(!w.fresh(100));
        assert!(w.fresh(50));
        w.take(50).unwrap();
        assert!(!w.fresh(50));
        w.take(10_000).unwrap();
        assert!(!w.fresh(1));
    }

    #[tokio::test]
    async fn xray_ss2022_udp_replay_and_multi_destination() {
        for (name, len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let psk = vec![0x37u8; len];
            let psk_b64 = base64::engine::general_purpose::STANDARD.encode(&psk);
            let keys = Keys::parse(method, &psk_b64).unwrap();
            let sid = 0x1122_3344_5566_7788;
            let dest1 = Target::socket("127.0.0.1:53".parse().unwrap());
            let dest2 = Target::socket("127.0.0.2:53".parse().unwrap());

            let pkt1 = keys
                .seal_datagram(sid, 0, &dest1, b"query-google-dns")
                .unwrap();
            let pkt2 = keys
                .seal_datagram(sid, 1, &dest2, b"query-cloudflare-dns")
                .unwrap();

            let mut win = Window::default();
            for (pkt, want_target, want_payload) in [
                (&pkt1, &dest1, b"query-google-dns".as_slice()),
                (&pkt2, &dest2, b"query-cloudflare-dns".as_slice()),
            ] {
                let (hdr, id) = packet_identity(method, &psk, pkt, false).unwrap();
                assert!(id.is_none());
                assert_eq!(u64::from_be_bytes(hdr[..8].try_into().unwrap()), sid);
                let seq = u64::from_be_bytes(hdr[8..].try_into().unwrap());
                win.take(seq).unwrap();
                assert!(win.take(seq).is_err(), "replay must fail");
                let mut body = pkt[BLOCK..].to_vec();
                let (got_target, got_payload) =
                    packet_payload(method, &psk, &hdr, &mut body).unwrap();
                assert_eq!(&got_target, want_target);
                assert_eq!(got_payload, want_payload);
            }

            let replies = Replies::new(method, &psk, sid).unwrap();
            let mut r1 = replies.seal(&dest1, b"reply-google-dns").unwrap();
            let mut r2 = replies.seal(&dest2, b"reply-cloudflare-dns").unwrap();
            assert_eq!(
                keys.open_datagram(sid, &mut r1).await.unwrap(),
                b"reply-google-dns"
            );
            assert_eq!(
                keys.open_datagram(sid, &mut r2).await.unwrap(),
                b"reply-cloudflare-dns"
            );
        }
    }

    #[test]
    fn evp_xchacha20_poly1305_matches_rfc_vector_and_scatter_gather() {
        // draft-irtf-cfrg-xchacha §A.3.1 test vector (empty AAD variant verified
        // against manual HChaCha20 + IETF ChaCha20-Poly1305).
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 24] = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        // Reference HChaCha20(key, nonce[..16]) + IETF ChaCha20-Poly1305(subkey, 0x00000000 || nonce[16..24]).
        fn ref_hchacha20(key: &[u8; 32], n: &[u8; 16]) -> [u8; 32] {
            fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
                s[a] = s[a].wrapping_add(s[b]);
                s[d] ^= s[a];
                s[d] = s[d].rotate_left(16);
                s[c] = s[c].wrapping_add(s[d]);
                s[b] ^= s[c];
                s[b] = s[b].rotate_left(12);
                s[a] = s[a].wrapping_add(s[b]);
                s[d] ^= s[a];
                s[d] = s[d].rotate_left(8);
                s[c] = s[c].wrapping_add(s[d]);
                s[b] ^= s[c];
                s[b] = s[b].rotate_left(7);
            }
            let u = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
            let mut s = [
                0x6170_7865,
                0x3320_646e,
                0x7962_2d32,
                0x6b20_6574,
                u(&key[0..4]),
                u(&key[4..8]),
                u(&key[8..12]),
                u(&key[12..16]),
                u(&key[16..20]),
                u(&key[20..24]),
                u(&key[24..28]),
                u(&key[28..32]),
                u(&n[0..4]),
                u(&n[4..8]),
                u(&n[8..12]),
                u(&n[12..16]),
            ];
            for _ in 0..10 {
                qr(&mut s, 0, 4, 8, 12);
                qr(&mut s, 1, 5, 9, 13);
                qr(&mut s, 2, 6, 10, 14);
                qr(&mut s, 3, 7, 11, 15);
                qr(&mut s, 0, 5, 10, 15);
                qr(&mut s, 1, 6, 11, 12);
                qr(&mut s, 2, 7, 8, 13);
                qr(&mut s, 3, 4, 9, 14);
            }
            let mut out = [0u8; 32];
            for (i, &w) in s[0..4].iter().chain(s[12..16].iter()).enumerate() {
                out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
            out
        }
        let ctx = EvpAead::xchacha20_poly1305(&key).unwrap();
        let subkey = ref_hchacha20(&key, nonce[..16].try_into().unwrap());
        let mut ietf_nonce = [0u8; aead::NONCE_LEN];
        ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);
        let ref_key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &subkey).unwrap(),
        );

        for plain in [
            b"".as_slice(),
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".as_slice(),
        ] {
            let mut expected = plain.to_vec();
            ref_key
                .seal_in_place_append_tag(
                    aead::Nonce::assume_unique_for_key(ietf_nonce),
                    aead::Aad::empty(),
                    &mut expected,
                )
                .unwrap();

            // 1. Out-of-place scatter (`append_sealed`) matches bit-for-bit.
            let mut wire = Vec::new();
            ctx.append_sealed(&nonce, plain, &mut wire).unwrap();
            assert_eq!(wire, expected);

            // 2. Out-of-place gather (`open_into`) recovers plaintext.
            let mut out = Vec::new();
            let opened = ctx.open_into(&nonce, &wire, &mut out).unwrap();
            assert_eq!(opened, plain);

            // 3. In-place seal/open matches bit-for-bit.
            let mut in_place = plain.to_vec();
            let tag = ctx.seal_in_place_separate_tag(&nonce, &mut in_place).unwrap();
            in_place.extend_from_slice(&tag);
            assert_eq!(in_place, expected);
            let opened_ip = ctx.open_in_place(&nonce, &mut in_place).unwrap();
            assert_eq!(opened_ip, plain);

            // 4. Tampered tag is rejected.
            let mut tampered = wire.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(ctx.open_into(&nonce, &tampered, &mut out).is_err());
        }
    }

    #[tokio::test]
    async fn chacha20_poly1305_tcp_and_udp_roundtrip() {
        let method = Method::parse("2022-blake3-chacha20-poly1305").unwrap();
        assert!(method.is_chacha());
        assert_eq!(method.key_length(), 32);
        // Multi-key must be rejected for ChaCha20-Poly1305.
        assert!(Keys::parse(method, &format!("{SERVER_KEY}:{USER_KEY}")).is_err());

        let keys = Keys::parse(method, USER_KEY).unwrap();
        let psk = method.key(USER_KEY).unwrap();
        let target = Target::socket("1.2.3.4:443".parse().unwrap());

        // TCP request + response header
        let (salt, wire, _) = keys.request(&target, b"hello-chacha").unwrap();
        let mut rest = &wire[32..];
        let mut fixed = [0; FIXED_REQUEST + TAG];
        rest.read_exact(&mut fixed).await.unwrap();
        let key = method.session(&psk, &salt);
        let (to, payload) = request_body(&mut rest, &key, &mut fixed).await.unwrap();
        assert_eq!((to, payload), (target.clone(), b"hello-chacha".to_vec()));
        assert!(rest.is_empty());

        let mut resp_wire = Vec::new();
        let _resp_key =
            encode_response_header(method, &psk, &salt, b"resp-chacha", &mut resp_wire).unwrap();
        assert!(resp_wire.len() > 32 + TAG);

        // UDP client -> server -> client via XChaCha20-Poly1305
        let sid = 0xfeed_beef_cafe_babe;
        let udp_target = Target::socket("9.9.9.9:53".parse().unwrap());
        let mut pkt = keys.seal_datagram(sid, 0, &udp_target, b"dns-q").unwrap();
        let (got_sid, got_num, got_target, got_payload) =
            open_chacha_client_packet(&psk, &mut pkt).unwrap();
        assert_eq!(got_sid, sid);
        assert_eq!(got_num, 0);
        assert_eq!(got_target, udp_target);
        assert_eq!(got_payload, b"dns-q");

        let replies = Replies::new(method, &psk, sid).unwrap();
        let mut answer = replies.seal(&udp_target, b"dns-a").unwrap();
        assert!(
            keys.open_datagram(sid + 1, &mut answer.clone())
                .await
                .is_err()
        );
        assert_eq!(
            keys.open_datagram(sid, &mut answer).await.unwrap(),
            b"dns-a"
        );
    }

    #[test]
    fn udp_session_caches_promote_hot_flows_and_hold_64_entries() {
        let method = Method::Aes256;
        let keys = Keys::parse(method, USER_KEY).unwrap();
        // Insert 64 TX sessions; touch session 0 so it becomes MRU.
        for id in 0..64u64 {
            let _ = keys.udp_session_key(id, &id.to_be_bytes());
        }
        let hot = keys.udp_session_key(0, &0u64.to_be_bytes());
        // Insert a 65th session: session 1 (LRU) is evicted, session 0 stays cached.
        let _ = keys.udp_session_key(64, &64u64.to_be_bytes());
        let after = keys.udp_session_key(0, &0u64.to_be_bytes());
        assert!(Arc::ptr_eq(&hot, &after));
        assert_eq!(keys.udp_session_cache.lock().unwrap().len(), 64);

        // Same for RX session cache.
        for id in 0..64u64 {
            let k = method.session(keys.user(), &id.to_be_bytes());
            keys.cache_rx_session_key(id, k);
        }
        let hot_rx = keys.cached_rx_session_key(0).expect("session 0 cached");
        let k64 = method.session(keys.user(), &64u64.to_be_bytes());
        keys.cache_rx_session_key(64, k64);
        assert!(keys.cached_rx_session_key(1).is_none());
        let after_rx = keys.cached_rx_session_key(0).expect("hot session retained");
        assert!(Arc::ptr_eq(&hot_rx, &after_rx));
        assert_eq!(keys.rx_session_cache.lock().unwrap().len(), 64);
    }

    #[test]
    fn seal_datagram_into_and_open_datagram_in_place_reuse_buffers() {
        for (name, len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
            ("2022-blake3-chacha20-poly1305", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let psk = vec![0x5au8; len];
            let psk_b64 = base64::engine::general_purpose::STANDARD.encode(&psk);
            let keys = Keys::parse(method, &psk_b64).unwrap();
            let target = Target {
                host: crate::routing::Host::Name("example.test".into()),
                port: 443,
            };
            let mut wire = Vec::new();
            keys.seal_datagram_into(99, 0, &target, b"first", &mut wire)
                .unwrap();
            let cap = wire.capacity();
            keys.seal_datagram_into(99, 1, &target, b"second", &mut wire)
                .unwrap();
            assert!(wire.capacity() >= cap);

            let replies = Replies::new(method, &psk, 99).unwrap();
            let mut reply = replies.seal(&target, b"zero-copy-reply").unwrap();
            let payload = keys.open_datagram_in_place(99, &mut reply).unwrap();
            assert_eq!(payload, b"zero-copy-reply");
        }
    }

    #[test]
    fn replies_seal_into_is_lock_free_and_thread_safe() {
        for (name, len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
            ("2022-blake3-chacha20-poly1305", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let psk = vec![0x7cu8; len];
            let psk_b64 = base64::engine::general_purpose::STANDARD.encode(&psk);
            let keys = Arc::new(Keys::parse(method, &psk_b64).unwrap());
            let replies = Arc::new(Replies::new(method, &psk, 42).unwrap());
            let target = Target::socket("1.1.1.1:53".parse().unwrap());
            let mut handles = Vec::new();
            for t in 0..4u8 {
                let replies = Arc::clone(&replies);
                let keys = Arc::clone(&keys);
                let target = target.clone();
                handles.push(std::thread::spawn(move || {
                    let mut wire = Vec::new();
                    let rx_cache = Mutex::new(None);
                    for i in 0..64u8 {
                        let msg = [t, i, 0xaa, 0xbb];
                        replies.seal_into(&target, &msg, &mut wire).unwrap();
                        let got = keys
                            .open_datagram_in_place_with_cache(42, &rx_cache, &mut wire)
                            .unwrap();
                        assert_eq!(got, &msg);
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        }
    }
}
