//! Pure-Rust WireGuard Noise_IKpsk2 transport cryptography and session state machine.
//!
//! Uses `aws_lc_rs` for X25519 and ChaCha20-Poly1305, `blake2` for BLAKE2s-256 and
//! keyed BLAKE2s-128 MAC, and `subtle` for constant-time comparisons.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail, ensure};
use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use blake2::digest::Mac;
use blake2::digest::consts::U16;
use blake2::{Blake2s256, Blake2sMac, Digest};
use subtle::ConstantTimeEq;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

pub const MSG_HANDSHAKE_INIT: u8 = 1;
pub const MSG_HANDSHAKE_RESP: u8 = 2;
pub const MSG_COOKIE_REPLY: u8 = 3;
pub const MSG_TRANSPORT_DATA: u8 = 4;

pub const HANDSHAKE_INIT_LEN: usize = 148;
pub const HANDSHAKE_RESP_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const TRANSPORT_HEADER_LEN: usize = 16;
pub const AEAD_TAG_LEN: usize = 16;

pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub const COOKIE_EXPIRY: Duration = Duration::from_secs(120);
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13) - 1;
/// Give up retransmitting handshake initiations after this long (wireguard-go `RekeyAttemptTime`).
/// Minimum spacing between accepted initiations from one peer (wireguard-go `HandshakeInitationRate`).
pub const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);

/// Random non-zero 32-bit session index (wireguard-go `device/index.go`).
/// Sequential indexes would let an off-path attacker predict receiver indexes.
fn next_sender_index() -> u32 {
    loop {
        if let Ok(b) = random_bytes::<4>() {
            let v = u32::from_le_bytes(b);
            if v != 0 {
                return v;
            }
        } else {
            // CSPRNG failure is practically impossible; fall back to a counter.
            let v = FALLBACK_INDEX.fetch_add(1, Ordering::Relaxed);
            if v != 0 {
                return v;
            }
        }
    }
}

static FALLBACK_INDEX: AtomicU32 = AtomicU32::new(1);

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
    Ok(out)
}

pub fn generate_keypair() -> Result<([u8; 32], [u8; 32])> {
    let mut priv_key = random_bytes::<32>()?;
    // Clamp per RFC 7748
    priv_key[0] &= 248;
    priv_key[31] &= 127;
    priv_key[31] |= 64;
    let pub_key = public_from_private(&priv_key)?;
    Ok((priv_key, pub_key))
}

pub fn public_from_private(priv_key: &[u8; 32]) -> Result<[u8; 32]> {
    let key = PrivateKey::from_private_key(&X25519, priv_key)
        .map_err(|_| anyhow::anyhow!("invalid X25519 private key"))?;
    let pub_bytes = key
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("failed to derive X25519 public key"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(pub_bytes.as_ref());
    Ok(out)
}

fn dh(priv_key: &[u8; 32], peer_pub: &[u8; 32]) -> Result<[u8; 32]> {
    let key = PrivateKey::from_private_key(&X25519, priv_key)
        .map_err(|_| anyhow::anyhow!("invalid X25519 private key"))?;
    agree(
        &key,
        UnparsedPublicKey::new(&X25519, peer_pub),
        anyhow::anyhow!("X25519 DH failed"),
        |shared| {
            let mut out = [0u8; 32];
            out.copy_from_slice(shared);
            // Reject all-zero shared secret (low-order points)
            if bool::from(out.ct_eq(&[0u8; 32])) {
                bail!("all-zero X25519 shared secret");
            }
            Ok(out)
        },
    )
}

fn hash1(a: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    let out = h.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

fn hash2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    let out = h.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

fn mac128(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = Blake2sMac::<U16>::new_from_slice(key).expect("BLAKE2s key <= 32 bytes");
    m.update(data);
    let out = m.finalize().into_bytes();
    let mut res = [0u8; 16];
    res.copy_from_slice(&out);
    res
}

fn hmac_blake2s(key: &[u8], input1: &[u8], input2: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() <= BLOCK_SIZE {
        key_block[..key.len()].copy_from_slice(key);
    } else {
        let hashed = hash1(key);
        key_block[..32].copy_from_slice(&hashed);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    inner.update(input1);
    inner.update(input2);
    let inner_hash = inner.finalize();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&outer_hash);
    res
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let t0 = hmac_blake2s(key, input, &[]);
    hmac_blake2s(&t0, &[0x01], &[])
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, input, &[]);
    let t1 = hmac_blake2s(&t0, &[0x01], &[]);
    let t2 = hmac_blake2s(&t0, &t1, &[0x02]);
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, input, &[]);
    let t1 = hmac_blake2s(&t0, &[0x01], &[]);
    let t2 = hmac_blake2s(&t0, &t1, &[0x02]);
    let t3 = hmac_blake2s(&t0, &t2, &[0x03]);
    (t1, t2, t3)
}

fn make_nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(n)
}

fn aead_seal_array<const P: usize, const C: usize>(
    key: &[u8; 32],
    counter: u64,
    plaintext: &[u8; P],
    aad: &[u8],
) -> Result<[u8; C]> {
    debug_assert_eq!(C, P + AEAD_TAG_LEN);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| anyhow::anyhow!("invalid ChaCha20-Poly1305 key"))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut out = [0u8; C];
    out[..P].copy_from_slice(plaintext);
    let tag = less_safe
        .seal_in_place_separate_tag(make_nonce(counter), Aad::from(aad), &mut out[..P])
        .map_err(|_| anyhow::anyhow!("AEAD seal failed"))?;
    out[P..P + AEAD_TAG_LEN].copy_from_slice(tag.as_ref());
    Ok(out)
}

fn aead_open_array<const C: usize, const P: usize>(
    key: &[u8; 32],
    counter: u64,
    ciphertext: &[u8; C],
    aad: &[u8],
) -> Result<[u8; P]> {
    debug_assert_eq!(C, P + AEAD_TAG_LEN);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| anyhow::anyhow!("invalid ChaCha20-Poly1305 key"))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut buf = *ciphertext;
    let plain = less_safe
        .open_in_place(make_nonce(counter), Aad::from(aad), &mut buf)
        .map_err(|_| anyhow::anyhow!("AEAD open failed"))?;
    ensure!(plain.len() == P, "unexpected AEAD plaintext length");
    let mut out = [0u8; P];
    out.copy_from_slice(plain);
    Ok(out)
}

/// HChaCha20 subkey derivation for XChaCha20-Poly1305 (Type 3 Cookie Reply).
fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    }
    let mut s = [0u32; 16];
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 0..4 {
        s[12 + i] = u32::from_le_bytes(nonce16[i * 4..i * 4 + 4].try_into().unwrap());
    }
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
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        out[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&s[12 + i].to_le_bytes());
    }
    out
}

fn xaead_open_16(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    ciphertext: &[u8; 32],
    aad: &[u8],
) -> Result<[u8; 16]> {
    let subkey = hchacha20(key, nonce24[..16].try_into().unwrap());
    let mut n12 = [0u8; 12];
    n12[4..12].copy_from_slice(&nonce24[16..24]);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &subkey)
        .map_err(|_| anyhow::anyhow!("invalid XChaCha20-Poly1305 subkey"))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut buf = *ciphertext;
    let plain = less_safe
        .open_in_place(Nonce::assume_unique_for_key(n12), Aad::from(aad), &mut buf)
        .map_err(|_| anyhow::anyhow!("XAEAD open failed"))?;
    ensure!(plain.len() == 16, "invalid cookie length");
    let mut out = [0u8; 16];
    out.copy_from_slice(plain);
    Ok(out)
}

/// Generates a strictly monotonic TAI64N timestamp (12 bytes).
#[derive(Default)]
pub struct Tai64nGenerator {
    last: [u8; 12],
}

impl Tai64nGenerator {
    pub fn next(&mut self) -> [u8; 12] {
        const TAI64_OFFSET: u64 = 4_611_686_018_427_387_914;
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut secs = TAI64_OFFSET.saturating_add(dur.as_secs());
        // Round nanoseconds like wireguard-go (`&^ 0x3FFFFFF`) so the exact clock is not leaked.
        let mut nanos = dur.subsec_nanos() & !0x03FF_FFFF;
        let mut ts = [0u8; 12];
        ts[..8].copy_from_slice(&secs.to_be_bytes());
        ts[8..12].copy_from_slice(&nanos.to_be_bytes());
        if ts <= self.last {
            secs = u64::from_be_bytes(self.last[..8].try_into().unwrap());
            nanos = u32::from_be_bytes(self.last[8..12].try_into().unwrap());
            nanos = nanos.wrapping_add(1);
            if nanos >= 1_000_000_000 {
                nanos = 0;
                secs = secs.wrapping_add(1);
            }
            ts[..8].copy_from_slice(&secs.to_be_bytes());
            ts[8..12].copy_from_slice(&nanos.to_be_bytes());
        }
        self.last = ts;
        ts
    }
}

/// Sliding anti-replay window of 8128 bits (RFC 6479 / wireguard-go ring-buffer bitmap).
#[derive(Clone)]
pub struct AntiReplay {
    last: u64,
    bitmap: [u64; AntiReplay::WORDS],
}

impl Default for AntiReplay {
    fn default() -> Self {
        Self {
            last: 0,
            bitmap: [0; AntiReplay::WORDS],
        }
    }
}

impl AntiReplay {
    const WORDS: usize = 128;
    const MASK: usize = Self::WORDS - 1;
    pub const WINDOW_BITS: u64 = (Self::WORDS as u64 - 1) * 64; // 8128 bits

    /// Read-only pre-check (no state change): would `check_and_update(counter)` accept it?
    pub fn would_accept(&self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if counter > self.last {
            return true;
        }
        let diff = self.last - counter;
        if diff >= Self::WINDOW_BITS {
            return false;
        }
        let word = ((counter >> 6) as usize) & Self::MASK;
        self.bitmap[word] & (1u64 << (counter & 63)) == 0
    }

    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if counter > self.last {
            let index = counter >> 6;
            let index_cur = self.last >> 6;
            let diff_words = index - index_cur;
            if diff_words >= Self::WORDS as u64 {
                self.bitmap = [0; Self::WORDS];
            } else {
                for i in 1..=diff_words {
                    self.bitmap[((index_cur + i) as usize) & Self::MASK] = 0;
                }
            }
            self.bitmap[(index as usize) & Self::MASK] |= 1u64 << (counter & 63);
            self.last = counter;
            true
        } else {
            let diff = self.last - counter;
            if diff >= Self::WINDOW_BITS {
                return false;
            }
            let word = ((counter >> 6) as usize) & Self::MASK;
            let mask = 1u64 << (counter & 63);
            if self.bitmap[word] & mask != 0 {
                return false;
            }
            self.bitmap[word] |= mask;
            true
        }
    }
}

/// Size of a transport payload after WireGuard zero padding (multiple of 16, capped at `mtu`).
fn padded_size(len: usize, mtu: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let mut last = len;
    if mtu > 0 && last > mtu {
        last %= mtu;
    }
    let mut padded = (last + 15) & !15;
    if mtu > 0 && padded > mtu {
        padded = mtu;
    }
    len + (padded - last)
}

/// Active transport session with pre-expanded ChaCha20-Poly1305 keys.
pub struct Session {
    pub local_index: u32,
    pub remote_index: u32,
    send_key: LessSafeKey,
    recv_key: LessSafeKey,
    send_counter: u64,
    replay: AntiReplay,
    pub created_at: Instant,
    pub confirmed: bool,
    pub is_initiator: bool,
}

impl Session {
    fn new(
        local_index: u32,
        remote_index: u32,
        send_key: [u8; 32],
        recv_key: [u8; 32],
        is_initiator: bool,
    ) -> Result<Self> {
        let send_key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, &send_key)
                .map_err(|_| anyhow::anyhow!("invalid send key"))?,
        );
        let recv_key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, &recv_key)
                .map_err(|_| anyhow::anyhow!("invalid recv key"))?,
        );
        Ok(Self {
            local_index,
            remote_index,
            send_key,
            recv_key,
            send_counter: 0,
            replay: AntiReplay::default(),
            created_at: Instant::now(),
            confirmed: is_initiator,
            is_initiator,
        })
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created_at) >= REJECT_AFTER_TIME
            || self.send_counter >= REJECT_AFTER_MESSAGES
    }

    /// Time-based rekey is the initiator's job only (wireguard-go `isInitiator` check);
    /// a responder session is replaced by the remote initiator.
    pub fn needs_rekey(&self, now: Instant) -> bool {
        (self.is_initiator && now.saturating_duration_since(self.created_at) >= REKEY_AFTER_TIME)
            || self.send_counter >= REKEY_AFTER_MESSAGES
    }

    /// Encrypts an IP packet (or empty keepalive) into `out` as a WireGuard Type 4 message,
    /// reusing `out`'s allocation and avoiding an `Instant::now()` syscall.
    pub fn seal_into(
        &mut self,
        ip_packet: &[u8],
        reserved: [u8; 3],
        mtu: usize,
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        ensure!(!self.is_expired(now), "WireGuard session expired");
        let counter = self.send_counter;
        self.send_counter += 1;

        // WireGuard pads non-empty IP packets to a multiple of 16 bytes.
        let padded_len = padded_size(ip_packet.len(), mtu);
        let total_len = TRANSPORT_HEADER_LEN + padded_len + AEAD_TAG_LEN;
        out.clear();
        out.reserve(total_len);
        out.push(MSG_TRANSPORT_DATA);
        out.extend_from_slice(&reserved);
        out.extend_from_slice(&self.remote_index.to_le_bytes());
        out.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(ip_packet);
        out.resize(TRANSPORT_HEADER_LEN + padded_len, 0);

        let tag = self
            .send_key
            .seal_in_place_separate_tag(
                make_nonce(counter),
                Aad::empty(),
                &mut out[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + padded_len],
            )
            .map_err(|_| anyhow::anyhow!("transport AEAD seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Encrypts an IP packet already stored at
    /// `buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len]` in place into a
    /// WireGuard Type 4 message at `buf[0..total_len]`, returning `total_len`.
    /// Does not truncate `buf`, so recycled TX buffers keep their initialized high-water
    /// length and avoid repeated zero-fills.
    pub fn seal_in_place(
        &mut self,
        buf: &mut Vec<u8>,
        ip_len: usize,
        reserved: [u8; 3],
        mtu: usize,
        now: Instant,
    ) -> Result<usize> {
        ensure!(!self.is_expired(now), "WireGuard session expired");
        let payload_end = TRANSPORT_HEADER_LEN + ip_len;
        ensure!(
            buf.len() >= payload_end,
            "in-place TX buffer shorter than WireGuard header + IP payload"
        );
        let counter = self.send_counter;
        self.send_counter += 1;

        let padded_len = padded_size(ip_len, mtu);
        let padded_end = TRANSPORT_HEADER_LEN + padded_len;
        let total_len = padded_end + AEAD_TAG_LEN;
        if buf.len() < total_len {
            buf.resize(total_len, 0);
        }
        // Zero only the 0..15 WireGuard alignment padding bytes.
        buf[payload_end..padded_end].fill(0);

        buf[0] = MSG_TRANSPORT_DATA;
        buf[1..4].copy_from_slice(&reserved);
        buf[4..8].copy_from_slice(&self.remote_index.to_le_bytes());
        buf[8..16].copy_from_slice(&counter.to_le_bytes());

        let tag = self
            .send_key
            .seal_in_place_separate_tag(
                make_nonce(counter),
                Aad::empty(),
                &mut buf[TRANSPORT_HEADER_LEN..padded_end],
            )
            .map_err(|_| anyhow::anyhow!("transport AEAD seal failed"))?;
        buf[padded_end..total_len].copy_from_slice(tag.as_ref());
        Ok(total_len)
    }

    /// Encrypts an IP packet (or empty keepalive) into a WireGuard Type 4 message.
    /// `reserved` is written into wire bytes 1..4.
    /// `mtu` caps the padded size like wireguard-go `calculatePaddingSize` (0 = no cap).
    pub fn seal(&mut self, ip_packet: &[u8], reserved: [u8; 3], mtu: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.seal_into(ip_packet, reserved, mtu, Instant::now(), &mut out)?;
        Ok(out)
    }

    /// Decrypts a WireGuard Type 4 message in place and strips WireGuard padding using the IP length.
    /// Returns `Ok(None)` for a valid keepalive (empty payload).
    pub fn open_in_place<'a>(
        &mut self,
        msg: &'a mut [u8],
        now: Instant,
    ) -> Result<Option<&'a [u8]>> {
        ensure!(!self.is_expired(now), "WireGuard session expired");
        ensure!(
            msg.len() >= TRANSPORT_HEADER_LEN + AEAD_TAG_LEN,
            "transport packet too short"
        );
        let counter = u64::from_le_bytes(msg[8..16].try_into().unwrap());
        // Cheap read-only replay pre-check before the (more expensive) AEAD open.
        ensure!(
            self.replay.would_accept(counter),
            "replayed transport packet"
        );
        let plain = self
            .recv_key
            .open_in_place(
                make_nonce(counter),
                Aad::empty(),
                &mut msg[TRANSPORT_HEADER_LEN..],
            )
            .map_err(|_| anyhow::anyhow!("transport AEAD authentication failed"))?;
        let plain_len = plain.len();
        // Check replay window ONLY after authentication succeeds (RFC 6479 / WG spec).
        ensure!(
            self.replay.check_and_update(counter),
            "replayed transport packet"
        );
        self.confirmed = true;
        if plain_len == 0 {
            return Ok(None);
        }
        // Strip WireGuard 16-byte padding using IPv4/IPv6 header length.
        let ip_len = match plain[0] >> 4 {
            4 if plain_len >= 20 => usize::from(u16::from_be_bytes([plain[2], plain[3]])),
            6 if plain_len >= 40 => 40 + usize::from(u16::from_be_bytes([plain[4], plain[5]])),
            _ => bail!("invalid IP version in WireGuard transport payload"),
        };
        ensure!(
            ip_len <= plain_len && ip_len >= 20,
            "truncated IP packet in WireGuard transport payload"
        );
        Ok(Some(&plain[..ip_len]))
    }

    /// Decrypts a WireGuard Type 4 message and strips WireGuard padding using the IP length.
    /// Returns `Ok(None)` for a valid keepalive (empty payload).
    pub fn open(&mut self, msg: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut buf = msg.to_vec();
        let Some(plain) = self.open_in_place(&mut buf, Instant::now())? else {
            return Ok(None);
        };
        Ok(Some(plain.to_vec()))
    }
}

/// Replay and flood state for handshake initiations from one peer. An inbound
/// shares one instance between every listener port of the inbound, so a
/// captured initiation cannot be accepted on a sibling port.
#[derive(Default)]
pub(crate) struct HandshakeReplay {
    last_peer_timestamp: [u8; 12],
    last_initiation_consumed: Option<Instant>,
}

impl HandshakeReplay {
    pub(crate) fn accept(&mut self, timestamp: [u8; 12], now: Instant) -> Result<()> {
        ensure!(
            timestamp > self.last_peer_timestamp,
            "replayed or stale handshake initiation timestamp"
        );
        ensure!(
            self.last_initiation_consumed.is_none_or(|previous| now
                .saturating_duration_since(previous)
                > HANDSHAKE_INITIATION_RATE),
            "handshake initiation flood from peer"
        );
        self.last_peer_timestamp = timestamp;
        self.last_initiation_consumed = Some(now);
        Ok(())
    }
}

struct PendingInitiation {
    sender_index: u32,
    ephemeral_priv: [u8; 32],
    chaining_key: [u8; 32],
    hash: [u8; 32],
    sent_at: Instant,
    retry_after: Duration,
    last_mac1: [u8; 16],
}

/// Per-peer Noise_IKpsk2 handshake and session manager.
pub struct PeerCrypto {
    local_priv: [u8; 32],
    local_pub: [u8; 32],
    peer_pub: [u8; 32],
    preshared_key: [u8; 32],
    static_static: [u8; 32],
    reserved: [u8; 3],
    tai64n: Tai64nGenerator,
    /// Shared between all listener ports of an inbound peer; a standalone
    /// outbound peer owns its own instance.
    handshake_replay: Arc<Mutex<HandshakeReplay>>,
    cookie: Option<([u8; 16], Instant)>,
    pending: Option<PendingInitiation>,
    mtu: usize,
    attempt_started: Option<Instant>,
    pub current: Option<Session>,
    pub previous: Option<Session>,
    pub next: Option<Session>,
    pub last_tx: Option<Instant>,
    pub last_rx: Option<Instant>,
    /// Last time a non-empty data packet was sent or received (drives timer rekeys).
    last_data: Option<Instant>,
    pub keepalive: Option<Duration>,
}

impl PeerCrypto {
    pub fn new(
        local_priv: [u8; 32],
        peer_pub: [u8; 32],
        preshared_key: [u8; 32],
        reserved: [u8; 3],
        keepalive: Option<Duration>,
    ) -> Result<Self> {
        let local_pub = public_from_private(&local_priv)?;
        let static_static = dh(&local_priv, &peer_pub)?;
        Ok(Self {
            local_priv,
            local_pub,
            peer_pub,
            preshared_key,
            static_static,
            reserved,
            tai64n: Tai64nGenerator::default(),
            handshake_replay: Arc::new(Mutex::new(HandshakeReplay::default())),
            cookie: None,
            pending: None,
            mtu: 0,
            attempt_started: None,
            current: None,
            previous: None,
            next: None,
            last_tx: None,
            last_rx: None,
            last_data: None,
            keepalive,
        })
    }

    /// Makes this peer use the inbound-wide handshake replay and flood state.
    pub(crate) fn set_shared_handshake_replay(&mut self, replay: Arc<Mutex<HandshakeReplay>>) {
        self.handshake_replay = replay;
    }

    /// Sets the tunnel MTU used to cap transport padding (0 disables the cap).
    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu;
    }

    /// True if `idx` is a session/handshake index still owned by this peer.
    pub fn owns_index(&self, idx: u32) -> bool {
        self.pending.as_ref().is_some_and(|p| p.sender_index == idx)
            || [&self.current, &self.previous, &self.next]
                .into_iter()
                .any(|s| s.as_ref().is_some_and(|s| s.local_index == idx))
    }

    /// Drops expired sessions so their indexes can be reclaimed.
    pub fn expire_sessions(&mut self, now: Instant) {
        for slot in [&mut self.current, &mut self.previous, &mut self.next] {
            if slot.as_ref().is_some_and(|s| s.is_expired(now)) {
                *slot = None;
            }
        }
    }

    /// True once handshake retransmission has been going on for `REKEY_ATTEMPT_TIME`.
    pub fn attempt_expired(&self, now: Instant) -> bool {
        self.attempt_started
            .is_some_and(|t| now.saturating_duration_since(t) >= REKEY_ATTEMPT_TIME)
    }

    /// Starts a fresh handshake attempt window (new outgoing traffic after giving up).
    pub fn reset_attempt(&mut self) {
        self.attempt_started = None;
    }

    #[allow(dead_code)]
    pub fn has_active_session(&self) -> bool {
        self.has_active_session_at(Instant::now())
    }

    pub fn has_active_session_at(&self, now: Instant) -> bool {
        self.current.as_ref().is_some_and(|s| !s.is_expired(now))
    }

    pub fn needs_handshake(&self, now: Instant) -> bool {
        if self.attempt_expired(now) {
            return false;
        }
        if let Some(p) = &self.pending {
            if now.saturating_duration_since(p.sent_at) < p.retry_after {
                return false;
            }
        }
        match &self.current {
            None => true,
            Some(s) => s.is_expired(now) || s.needs_rekey(now),
        }
    }

    /// Whether a timer-driven rekey is worthwhile: wireguard-go only rekeys while
    /// data is flowing (or a persistent keepalive is configured); an idle tunnel just expires.
    pub fn rekey_wanted(&self, now: Instant) -> bool {
        let Some(s) = &self.current else {
            return false;
        };
        if !s.needs_rekey(now) {
            return false;
        }
        self.keepalive.is_some()
            || self.last_data.is_some_and(|t| {
                now.saturating_duration_since(t) < KEEPALIVE_TIMEOUT + REKEY_TIMEOUT
            })
    }

    /// Creates a Type 1 Handshake Initiation packet (148 bytes, with `reserved` applied).
    pub fn initiate_handshake(&mut self) -> Result<(Vec<u8>, u32)> {
        let (ephemeral_priv, ephemeral_pub) = generate_keypair()?;
        let sender_index = next_sender_index();

        let initial_ck = hash1(CONSTRUCTION);
        let initial_h = hash2(&initial_ck, IDENTIFIER);
        let mut h = hash2(&initial_h, &self.peer_pub);

        let mut ck = kdf1(&initial_ck, &ephemeral_pub);
        h = hash2(&h, &ephemeral_pub);

        let e_sr = dh(&ephemeral_priv, &self.peer_pub)?;
        let (new_ck, k1) = kdf2(&ck, &e_sr);
        ck = new_ck;
        let enc_static: [u8; 48] = aead_seal_array(&k1, 0, &self.local_pub, &h)?;
        h = hash2(&h, &enc_static);

        let (new_ck, k2) = kdf2(&ck, &self.static_static);
        ck = new_ck;
        let ts = self.tai64n.next();
        let enc_ts: [u8; 28] = aead_seal_array(&k2, 0, &ts, &h)?;
        h = hash2(&h, &enc_ts);

        let mut msg = vec![0u8; HANDSHAKE_INIT_LEN];
        msg[0] = MSG_HANDSHAKE_INIT;
        // Bytes 1..4 MUST be 0 when computing MAC1 (matches wireguard-go + Xray bind.go).
        msg[4..8].copy_from_slice(&sender_index.to_le_bytes());
        msg[8..40].copy_from_slice(&ephemeral_pub);
        msg[40..88].copy_from_slice(&enc_static);
        msg[88..116].copy_from_slice(&enc_ts);

        let mac1_key = hash2(LABEL_MAC1, &self.peer_pub);
        let mac1 = mac128(&mac1_key, &msg[0..116]);
        msg[116..132].copy_from_slice(&mac1);

        let now = Instant::now();
        if let Some((cookie, ts_cookie)) = self.cookie {
            if now.saturating_duration_since(ts_cookie) < COOKIE_EXPIRY {
                let mac2 = mac128(&cookie, &msg[0..132]);
                msg[132..148].copy_from_slice(&mac2);
            } else {
                self.cookie = None;
            }
        }

        // Apply Cloudflare WARP / Xray reserved bytes on wire after MAC calculation.
        msg[1..4].copy_from_slice(&self.reserved);

        self.pending = Some(PendingInitiation {
            sender_index,
            ephemeral_priv,
            chaining_key: ck,
            hash: h,
            sent_at: now,
            // REKEY_TIMEOUT + jitter 0..333 ms (wireguard-go `RekeyTimeout + rand`).
            retry_after: REKEY_TIMEOUT
                + Duration::from_millis(
                    random_bytes::<2>()
                        .map(|b| u64::from(u16::from_le_bytes(b)) % 334)
                        .unwrap_or(0),
                ),
            last_mac1: mac1,
        });
        self.attempt_started.get_or_insert(now);
        self.last_tx = Some(now);
        Ok((msg, sender_index))
    }

    /// Processes a Type 2 Handshake Response (92 bytes, raw wire bytes).
    /// Returns the new local session index and a keepalive packet to confirm the session.
    pub fn consume_handshake_response(&mut self, raw: &[u8]) -> Result<(u32, Vec<u8>)> {
        ensure!(
            raw.len() == HANDSHAKE_RESP_LEN && raw[0] == MSG_HANDSHAKE_RESP,
            "invalid handshake response length or type"
        );
        // Zero bytes 1..4 before MAC1 verification (matching Xray bind.go).
        let mut msg = [0u8; HANDSHAKE_RESP_LEN];
        msg.copy_from_slice(raw);
        msg[1..4].copy_from_slice(&[0, 0, 0]);

        let mac1_key = hash2(LABEL_MAC1, &self.local_pub);
        let expected_mac1 = mac128(&mac1_key, &msg[0..60]);
        ensure!(
            bool::from(expected_mac1.ct_eq(&msg[60..76])),
            "handshake response MAC1 mismatch"
        );

        let remote_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let receiver_index = u32::from_le_bytes(msg[8..12].try_into().unwrap());
        let pending = self
            .pending
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("unexpected handshake response"))?;
        ensure!(
            pending.sender_index == receiver_index,
            "handshake response receiver_index mismatch"
        );

        let e_r_pub: [u8; 32] = msg[12..44].try_into().unwrap();
        let mut ck = kdf1(&pending.chaining_key, &e_r_pub);
        let mut h = hash2(&pending.hash, &e_r_pub);

        let ee = dh(&pending.ephemeral_priv, &e_r_pub)?;
        ck = kdf1(&ck, &ee);

        let se = dh(&self.local_priv, &e_r_pub)?;
        ck = kdf1(&ck, &se);

        let (new_ck, tau, k) = kdf3(&ck, &self.preshared_key);
        ck = new_ck;
        h = hash2(&h, &tau);

        let enc_nothing: [u8; 16] = msg[44..60].try_into().unwrap();
        let _plain: [u8; 0] = aead_open_array(&k, 0, &enc_nothing, &h)?;

        let (t_send, t_recv) = kdf2(&ck, &[]);
        let local_index = pending.sender_index;
        let mut session = Session::new(local_index, remote_index, t_send, t_recv, true)?;

        // Send empty keepalive immediately to confirm the session with the responder.
        let keepalive = session.seal(&[], self.reserved, self.mtu)?;
        let now = Instant::now();
        self.previous = self.current.take();
        self.current = Some(session);
        self.pending = None;
        self.attempt_started = None;
        self.last_rx = Some(now);
        self.last_tx = Some(now);
        Ok((local_index, keepalive))
    }

    /// Processes a Type 3 Cookie Reply (64 bytes).
    pub fn consume_cookie_reply(&mut self, raw: &[u8]) -> Result<()> {
        ensure!(
            raw.len() == COOKIE_REPLY_LEN && raw[0] == MSG_COOKIE_REPLY,
            "invalid cookie reply"
        );
        let pending = self
            .pending
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("unexpected cookie reply"))?;
        let receiver_index = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        ensure!(
            receiver_index == pending.sender_index,
            "cookie reply index mismatch"
        );
        let nonce: [u8; 24] = raw[8..32].try_into().unwrap();
        let cookie_key = hash2(LABEL_COOKIE, &self.peer_pub);
        let enc_cookie: [u8; 32] = raw[32..64].try_into().unwrap();
        let cookie = xaead_open_16(&cookie_key, &nonce, &enc_cookie, &pending.last_mac1)?;
        self.cookie = Some((cookie, Instant::now()));
        Ok(())
    }

    /// Completes a responder handshake after `decrypt_initiation_static` identified this peer.
    /// Returns `(response_packet, new_local_index)`.
    pub fn accept_initiation(&mut self, parsed: ParsedInitiation) -> Result<(Vec<u8>, u32)> {
        let (ck, k2) = kdf2(&parsed.chaining_key, &self.static_static);
        let ts: [u8; 12] = aead_open_array(&k2, 0, &parsed.encrypted_timestamp, &parsed.hash)?;
        // One lock covers both the monotonic timestamp and the per-peer rate
        // check, so concurrent ports cannot both accept the same initiation.
        self.handshake_replay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accept(ts, Instant::now())?;

        let mut h = hash2(&parsed.hash, &parsed.encrypted_timestamp);
        let (e_r_priv, e_r_pub) = generate_keypair()?;
        let local_index = next_sender_index();

        let mut ck = kdf1(&ck, &e_r_pub);
        h = hash2(&h, &e_r_pub);

        let ee = dh(&e_r_priv, &parsed.ephemeral_pub)?;
        ck = kdf1(&ck, &ee);

        let es = dh(&e_r_priv, &self.peer_pub)?;
        ck = kdf1(&ck, &es);

        let (new_ck, tau, k) = kdf3(&ck, &self.preshared_key);
        ck = new_ck;
        h = hash2(&h, &tau);

        let enc_nothing: [u8; 16] = aead_seal_array(&k, 0, &[], &h)?;

        let mut resp = vec![0u8; HANDSHAKE_RESP_LEN];
        resp[0] = MSG_HANDSHAKE_RESP;
        // Bytes 1..4 MUST be 0 during MAC1 calculation.
        resp[4..8].copy_from_slice(&local_index.to_le_bytes());
        resp[8..12].copy_from_slice(&parsed.sender_index.to_le_bytes());
        resp[12..44].copy_from_slice(&e_r_pub);
        resp[44..60].copy_from_slice(&enc_nothing);

        let mac1_key = hash2(LABEL_MAC1, &self.peer_pub);
        let mac1 = mac128(&mac1_key, &resp[0..60]);
        resp[60..76].copy_from_slice(&mac1);
        resp[1..4].copy_from_slice(&self.reserved);

        // Responder keys: first is recv (initiator->responder), second is send (responder->initiator).
        let (t_recv, t_send) = kdf2(&ck, &[]);
        let session = Session::new(local_index, parsed.sender_index, t_send, t_recv, false)?;
        self.next = Some(session);
        let now = Instant::now();
        self.last_rx = Some(now);
        self.last_tx = Some(now);
        Ok((resp, local_index))
    }

    /// Encrypts an IP packet (or empty keepalive) into `out` using the current session.
    pub fn seal_transport_into(
        &mut self,
        ip_packet: &[u8],
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let session = self
            .current
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("no active WireGuard session"))?;
        session.seal_into(ip_packet, self.reserved, self.mtu, now, out)?;
        self.last_tx = Some(now);
        if !ip_packet.is_empty() {
            self.last_data = Some(now);
        }
        Ok(())
    }

    /// Encrypts an IP packet already located at
    /// `buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len]` in place using
    /// the current session, returning the total WireGuard Type 4 wire length.
    pub fn seal_transport_in_place(
        &mut self,
        buf: &mut Vec<u8>,
        ip_len: usize,
        now: Instant,
    ) -> Result<usize> {
        let session = self
            .current
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("no active WireGuard session"))?;
        let total_len = session.seal_in_place(buf, ip_len, self.reserved, self.mtu, now)?;
        self.last_tx = Some(now);
        if ip_len > 0 {
            self.last_data = Some(now);
        }
        Ok(total_len)
    }

    /// Encrypts an IP packet (or empty keepalive) using the current session.
    pub fn seal_transport(&mut self, ip_packet: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.seal_transport_into(ip_packet, Instant::now(), &mut out)?;
        Ok(out)
    }

    /// Decrypts a Type 4 transport packet in place, matching `receiver_index`.
    /// Promotes `next` -> `current` when the first transport packet arrives on a responder session.
    pub fn open_transport_in_place<'a>(
        &mut self,
        raw: &'a mut [u8],
        now: Instant,
    ) -> Result<Option<&'a [u8]>> {
        ensure!(
            raw.len() >= TRANSPORT_HEADER_LEN + AEAD_TAG_LEN && raw[0] == MSG_TRANSPORT_DATA,
            "invalid transport packet"
        );
        let receiver_index = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let res = if self
            .current
            .as_ref()
            .is_some_and(|s| s.local_index == receiver_index)
        {
            self.current.as_mut().unwrap().open_in_place(raw, now)?
        } else if self
            .next
            .as_ref()
            .is_some_and(|s| s.local_index == receiver_index)
        {
            let mut next = self.next.take().unwrap();
            match next.open_in_place(raw, now) {
                Ok(pkt) => {
                    self.previous = self.current.take();
                    self.current = Some(next);
                    pkt
                }
                Err(e) => {
                    self.next = Some(next);
                    return Err(e);
                }
            }
        } else if self
            .previous
            .as_ref()
            .is_some_and(|s| s.local_index == receiver_index)
        {
            self.previous.as_mut().unwrap().open_in_place(raw, now)?
        } else {
            bail!("unknown WireGuard receiver_index {receiver_index}");
        };
        // Only data packets arm the passive keepalive; empty keepalives must not
        // (otherwise two idle peers ping-pong keepalives forever).
        if res.is_some() {
            self.last_rx = Some(now);
            self.last_data = Some(now);
        }
        Ok(res)
    }

    /// Decrypts a Type 4 transport packet matching `receiver_index`.
    /// Promotes `next` -> `current` when the first transport packet arrives on a responder session.
    pub fn open_transport(&mut self, raw: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut buf = raw.to_vec();
        let Some(pkt) = self.open_transport_in_place(&mut buf, Instant::now())? else {
            return Ok(None);
        };
        Ok(Some(pkt.to_vec()))
    }

    /// Checks whether a passive or persistent keepalive should be sent now,
    /// writing the Type 4 keepalive packet into `out` (reusing its allocation).
    pub fn maybe_keepalive_into(&mut self, now: Instant, out: &mut Vec<u8>) -> bool {
        let has_session = self.current.as_ref().is_some_and(|s| !s.is_expired(now));
        if !has_session {
            return false;
        }
        // Persistent keepalive
        let persistent = self.keepalive.is_some_and(|interval| {
            self.last_tx
                .is_none_or(|t| now.saturating_duration_since(t) >= interval)
        });
        // Passive keepalive: if we received data more recently than we sent, and 10s elapsed.
        let passive = matches!(
            (self.last_rx, self.last_tx),
            (Some(rx), Some(tx)) if rx > tx && now.saturating_duration_since(rx) >= KEEPALIVE_TIMEOUT
        );
        if !persistent && !passive {
            return false;
        }
        self.seal_transport_into(&[], now, out).is_ok()
    }

    /// Checks whether a passive or persistent keepalive should be sent now.
    #[allow(dead_code)]
    pub fn maybe_keepalive(&mut self, now: Instant) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        if self.maybe_keepalive_into(now, &mut out) {
            Some(out)
        } else {
            None
        }
    }
}

/// Decrypted prefix of a Type 1 Handshake Initiation used by a responder to look up the peer.
pub struct ParsedInitiation {
    pub sender_index: u32,
    pub peer_pub: [u8; 32],
    pub ephemeral_pub: [u8; 32],
    pub chaining_key: [u8; 32],
    pub hash: [u8; 32],
    pub encrypted_timestamp: [u8; 28],
}

/// Verifies MAC1 and decrypts the initiator's static public key from a Type 1 packet.
pub fn parse_handshake_initiation(
    local_priv: &[u8; 32],
    local_pub: &[u8; 32],
    raw: &[u8],
) -> Result<ParsedInitiation> {
    ensure!(
        raw.len() == HANDSHAKE_INIT_LEN && raw[0] == MSG_HANDSHAKE_INIT,
        "invalid handshake initiation length or type"
    );
    let mut msg = [0u8; HANDSHAKE_INIT_LEN];
    msg.copy_from_slice(raw);
    // Zero bytes 1..4 before MAC1 verification (matching Xray bind.go).
    msg[1..4].copy_from_slice(&[0, 0, 0]);

    let mac1_key = hash2(LABEL_MAC1, local_pub);
    let expected_mac1 = mac128(&mac1_key, &msg[0..116]);
    ensure!(
        bool::from(expected_mac1.ct_eq(&msg[116..132])),
        "handshake initiation MAC1 mismatch"
    );

    let sender_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    let ephemeral_pub: [u8; 32] = msg[8..40].try_into().unwrap();

    let initial_ck = hash1(CONSTRUCTION);
    let initial_h = hash2(&initial_ck, IDENTIFIER);
    let mut h = hash2(&initial_h, local_pub);
    let mut ck = kdf1(&initial_ck, &ephemeral_pub);
    h = hash2(&h, &ephemeral_pub);

    let e_sr = dh(local_priv, &ephemeral_pub)?;
    let (new_ck, k1) = kdf2(&ck, &e_sr);
    ck = new_ck;

    let enc_static: [u8; 48] = msg[40..88].try_into().unwrap();
    let peer_pub: [u8; 32] = aead_open_array(&k1, 0, &enc_static, &h)?;
    h = hash2(&h, &msg[40..88]);

    let encrypted_timestamp: [u8; 28] = msg[88..116].try_into().unwrap();
    Ok(ParsedInitiation {
        sender_index,
        peer_pub,
        ephemeral_pub,
        chaining_key: ck,
        hash: h,
        encrypted_timestamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_replay_ring_zero_and_out_of_order_zero() {
        let mut ar = AntiReplay::default();
        assert!(ar.would_accept(0));
        assert!(ar.check_and_update(0));
        assert!(!ar.would_accept(0));
        assert!(!ar.check_and_update(0));

        // Counter 0 arriving out-of-order after a higher counter must still be accepted once.
        let mut ar2 = AntiReplay::default();
        assert!(ar2.check_and_update(5));
        assert!(ar2.would_accept(0));
        assert!(ar2.check_and_update(0));
        assert!(!ar2.would_accept(0));
        assert!(!ar2.check_and_update(0));
    }

    #[test]
    fn anti_replay_ring_sequential_wraps_and_exact_window_boundaries() {
        let mut ar = AntiReplay::default();
        // Advance through multiple full 8192-counter ring cycles (odd counters only).
        for c in (1..=25_000).step_by(2) {
            assert!(ar.would_accept(c), "fresh odd counter {c}");
            assert!(ar.check_and_update(c), "accept odd counter {c}");
            assert!(!ar.would_accept(c), "duplicate odd counter {c}");
            assert!(!ar.check_and_update(c), "reject dup odd counter {c}");
        }
        let last = 24_999u64;
        // Exact window boundary: last - 8127 is in window; last - 8128 is outside.
        let oldest_in = last - (AntiReplay::WINDOW_BITS - 1);
        let newest_out = last - AntiReplay::WINDOW_BITS;
        assert_eq!(
            oldest_in % 2,
            0,
            "oldest_in should be an unseen even counter"
        );
        assert!(ar.would_accept(oldest_in));
        assert!(!ar.would_accept(newest_out));
        assert!(ar.check_and_update(oldest_in));
        assert!(!ar.would_accept(oldest_in));
        assert!(!ar.check_and_update(newest_out));
        // Previously accepted odd counter inside window must still be rejected.
        assert!(!ar.would_accept(oldest_in + 1));
        assert!(!ar.check_and_update(oldest_in + 1));
    }

    #[test]
    fn anti_replay_ring_word_alignment_no_aliasing() {
        // Test every critical alignment around the 8128-bit / 128-word ring boundary.
        for last in [8127u64, 8128, 8129, 8191, 8192, 8193, 8255, 8256, 16_384] {
            let mut ar = AntiReplay::default();
            assert!(ar.check_and_update(last));
            let edge = last - (AntiReplay::WINDOW_BITS - 1);
            assert!(
                ar.would_accept(edge),
                "last={last} must accept edge={edge} without aliasing"
            );
            assert!(ar.check_and_update(edge));
            assert!(!ar.would_accept(edge));
            assert!(!ar.would_accept(last));
            if let Some(too_old) = last.checked_sub(AntiReplay::WINDOW_BITS) {
                assert!(
                    !ar.would_accept(too_old),
                    "last={last} must reject too_old={too_old}"
                );
                assert!(!ar.check_and_update(too_old));
            }
        }
    }

    #[test]
    fn anti_replay_ring_jumps_within_and_beyond_window() {
        // Jump within window preserves prior seen bits and clears skipped ring words.
        for jump in [63u64, 64, 65, 127 * 64 - 1, 127 * 64, 128 * 64, 1_000_000] {
            let mut ar = AntiReplay::default();
            // Seed early counters and stale ring slots before jumping.
            assert!(ar.check_and_update(10));
            assert!(ar.check_and_update(63));
            let target = 63 + jump;
            assert!(ar.check_and_update(target));
            assert!(!ar.check_and_update(target));
            if jump < AntiReplay::WINDOW_BITS {
                // Counter 63 is still within window and was already seen -> must stay rejected.
                assert!(
                    !ar.would_accept(63),
                    "jump={jump}: seen counter 63 must remain rejected"
                );
                // Counter 62 was never seen; if still in window it must be accepted.
                if target - 62 < AntiReplay::WINDOW_BITS {
                    assert!(
                        ar.check_and_update(62),
                        "jump={jump}: unseen counter 62 must be accepted"
                    );
                }
            } else {
                assert!(!ar.would_accept(63));
                assert!(!ar.would_accept(10));
                // Fresh counter just inside the new window must NOT inherit stale bits from 10/63.
                let fresh = target - 63;
                assert!(ar.check_and_update(fresh));
            }
        }
    }

    #[test]
    fn anti_replay_ring_stale_bit_cleared_on_ring_wrap() {
        let mut ar = AntiReplay::default();
        // Set bit 5 in word 0 (counter 5).
        assert!(ar.check_and_update(5));
        // Advance word-by-word past a full 128-word wrap so word 0 is reused for counter 8192+5.
        assert!(ar.check_and_update(8192 + 10));
        // Counter 8192 + 5 maps to word 0, bit 5: stale bit from counter 5 must have been cleared.
        assert!(ar.would_accept(8192 + 5));
        assert!(ar.check_and_update(8192 + 5));
        assert!(!ar.check_and_update(8192 + 5));
    }

    #[test]
    fn anti_replay_ring_reject_after_messages_limit() {
        let mut ar = AntiReplay::default();
        let max_valid = REJECT_AFTER_MESSAGES - 1;
        assert!(ar.would_accept(max_valid));
        assert!(ar.check_and_update(max_valid));
        assert!(!ar.would_accept(max_valid));
        assert!(ar.check_and_update(max_valid - (AntiReplay::WINDOW_BITS - 1)));
        assert!(!ar.would_accept(max_valid - AntiReplay::WINDOW_BITS));
        assert!(!ar.would_accept(REJECT_AFTER_MESSAGES));
        assert!(!ar.check_and_update(REJECT_AFTER_MESSAGES));
        assert!(!ar.would_accept(u64::MAX));
        assert!(!ar.check_and_update(u64::MAX));
    }

    #[test]
    fn seal_transport_in_place_roundtrips_with_padding_and_dirty_tail() {
        let (c_priv, c_pub) = generate_keypair().unwrap();
        let (s_priv, s_pub) = generate_keypair().unwrap();
        let psk = [0x22u8; 32];
        let reserved = [1, 2, 3];

        let mut client = PeerCrypto::new(c_priv, s_pub, psk, reserved, None).unwrap();
        let mut server = PeerCrypto::new(s_priv, c_pub, psk, reserved, None).unwrap();
        client.set_mtu(1420);
        server.set_mtu(1420);

        let (init, _) = client.initiate_handshake().unwrap();
        let parsed = parse_handshake_initiation(&s_priv, &s_pub, &init).unwrap();
        let (resp, _) = server.accept_initiation(parsed).unwrap();
        let (_, ka) = client.consume_handshake_response(&resp).unwrap();
        assert_eq!(server.open_transport(&ka).unwrap(), None);

        let now = Instant::now();
        // Reuse a single pre-filled dirty buffer across multiple IP packet sizes
        // (empty keepalive, odd IPv4 length, full MTU) to prove padding bytes are
        // zeroed and buffer length is preserved without shrinking.
        let mut buf = vec![0xeeu8; TRANSPORT_HEADER_LEN + 1420 + 32];
        for ip_len in [0usize, 20, 41, 1001, 1420] {
            if ip_len >= 20 {
                buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len].fill(0x5a);
                buf[TRANSPORT_HEADER_LEN] = 0x45;
                buf[TRANSPORT_HEADER_LEN + 2..TRANSPORT_HEADER_LEN + 4]
                    .copy_from_slice(&(ip_len as u16).to_be_bytes());
            }
            let expected = buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len].to_vec();
            let wire_len = client
                .seal_transport_in_place(&mut buf, ip_len, now)
                .unwrap();
            assert_eq!(&buf[1..4], &reserved);
            assert!(buf.len() >= TRANSPORT_HEADER_LEN + 1420 + 32);
            let mut copy = buf[..wire_len].to_vec();
            let plain = server.open_transport_in_place(&mut copy, now).unwrap();
            if ip_len == 0 {
                assert!(plain.is_none());
            } else {
                assert_eq!(plain.unwrap(), expected.as_slice());
            }
        }
    }
}
