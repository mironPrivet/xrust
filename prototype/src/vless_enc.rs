//! Xray 25/26 VLESS Encryption (`mlkem768x25519plus`):
//! X25519 / ML-KEM-768 authentication + ephemeral ML-KEM-768+X25519 PFS key exchange,
//! 0-RTT session tickets, `native` / `xorpub` / `random` modes, and configurable padding.

use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::cipher::{AES_256, EncryptionContext, StreamingEncryptingKey, UnboundCipherKey};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_NONCE: [u8; 12] = [255; 12];
const MAX_RECORD_PLAIN: usize = 8192;

// ============================================================================
// Pure-Rust BLAKE3 derive_key supporting arbitrary non-UTF-8 context bytes
// (matches Go's `blake3.DeriveKey(out, string(ctx), key)` byte-for-byte).
// ============================================================================

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;
    for r in 0..7 {
        round(&mut state, &block);
        if r < 6 {
            let mut permuted = [0u32; 16];
            for i in 0..16 {
                permuted[i] = block[MSG_PERMUTATION[i]];
            }
            block = permuted;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]
}

fn words_from_le_bytes(bytes: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; 64];
    padded[..bytes.len()].copy_from_slice(bytes);
    let mut words = [0u32; 16];
    for (i, chunk) in padded.chunks_exact(4).enumerate() {
        words[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    words
}

fn blake3_hash_with_flags(key: [u32; 8], input: &[u8], flags: u32) -> [u32; 8] {
    struct Output {
        cv: [u32; 8],
        block_words: [u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    }
    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            first_8_words(compress(
                &self.cv,
                &self.block_words,
                self.counter,
                self.block_len,
                self.flags,
            ))
        }
        fn root_words(&self) -> [u32; 8] {
            first_8_words(compress(
                &self.cv,
                &self.block_words,
                self.counter,
                self.block_len,
                self.flags | ROOT,
            ))
        }
    }

    let chunk_output = |chunk: &[u8], chunk_counter: u64| -> Output {
        let mut cv = key;
        if chunk.is_empty() {
            return Output {
                cv,
                block_words: [0u32; 16],
                counter: chunk_counter,
                block_len: 0,
                flags: flags | CHUNK_START | CHUNK_END,
            };
        }
        let mut offset = 0;
        let mut blocks_compressed = 0u32;
        while chunk.len() - offset > 64 {
            let block = words_from_le_bytes(&chunk[offset..offset + 64]);
            let start = if blocks_compressed == 0 { CHUNK_START } else { 0 };
            cv = first_8_words(compress(&cv, &block, chunk_counter, 64, flags | start));
            offset += 64;
            blocks_compressed += 1;
        }
        let rem = &chunk[offset..];
        let start = if blocks_compressed == 0 { CHUNK_START } else { 0 };
        Output {
            cv,
            block_words: words_from_le_bytes(rem),
            counter: chunk_counter,
            block_len: rem.len() as u32,
            flags: flags | start | CHUNK_END,
        }
    };

    let parent_output = |left: [u32; 8], right: [u32; 8]| -> Output {
        let mut block_words = [0u32; 16];
        block_words[..8].copy_from_slice(&left);
        block_words[8..].copy_from_slice(&right);
        Output {
            cv: key,
            block_words,
            counter: 0,
            block_len: 64,
            flags: flags | PARENT,
        }
    };

    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let mut chunk_counter: u64 = 0;
    let mut offset = 0;

    let last_output = loop {
        let rem = input.len() - offset;
        if rem <= 1024 {
            break chunk_output(&input[offset..], chunk_counter);
        }
        let mut new_cv = chunk_output(&input[offset..offset + 1024], chunk_counter).chaining_value();
        chunk_counter += 1;
        offset += 1024;
        let mut total_chunks = chunk_counter;
        while total_chunks & 1 == 0 {
            let left = cv_stack.pop().unwrap();
            new_cv = parent_output(left, new_cv).chaining_value();
            total_chunks >>= 1;
        }
        cv_stack.push(new_cv);
    };

    let mut output = last_output;
    while let Some(left) = cv_stack.pop() {
        output = parent_output(left, output.chaining_value());
    }
    output.root_words()
}

pub(crate) fn blake3_derive_key_raw(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    let context_key = blake3_hash_with_flags(BLAKE3_IV, context, DERIVE_KEY_CONTEXT);
    let out_words = blake3_hash_with_flags(context_key, key_material, DERIVE_KEY_MATERIAL);
    let mut out = [0u8; 32];
    for (i, w) in out_words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

// ============================================================================
// ML-KEM-768 64-byte FIPS 203 seed expansion via AWS-LC EVP_HPKE_KEY
// ============================================================================

/// Expands a 64-byte FIPS 203 ML-KEM-768 seed `(d || z)` into `(encapsulation_key_1184, decapsulation_key)`.
pub fn mlkem768_from_seed(seed: &[u8; 64]) -> Result<(Vec<u8>, DecapsulationKey)> {
    let mut public_bytes = vec![0u8; 1184];
    let mut secret_bytes = vec![0u8; 2400];
    unsafe {
        let mut key = MaybeUninit::<aws_lc_sys::EVP_HPKE_KEY>::zeroed();
        aws_lc_sys::EVP_HPKE_KEY_zero(key.as_mut_ptr());
        let ok = aws_lc_sys::EVP_HPKE_KEY_init(
            key.as_mut_ptr(),
            aws_lc_sys::EVP_hpke_mlkem768(),
            seed.as_ptr(),
            seed.len(),
        );
        if ok != 1 {
            aws_lc_sys::EVP_HPKE_KEY_cleanup(key.as_mut_ptr());
            bail!("ML-KEM-768 seed expansion failed");
        }
        let key_ref = key.assume_init_ref();
        std::ptr::copy_nonoverlapping(key_ref.public_key, public_bytes.as_mut_ptr(), 1184);
        std::ptr::copy_nonoverlapping(
            key_ref.expanded_private_key,
            secret_bytes.as_mut_ptr(),
            2400,
        );
        aws_lc_sys::EVP_HPKE_KEY_cleanup(key.as_mut_ptr());
    }
    let dk = DecapsulationKey::new(&ML_KEM_768, &secret_bytes)
        .map_err(|_| anyhow!("invalid ML-KEM-768 decapsulation key"))?;
    Ok((public_bytes, dk))
}

/// Generates a random 64-byte ML-KEM-768 seed and its 1184-byte encapsulation key.
pub fn generate_mlkem768_seed() -> Result<([u8; 64], Vec<u8>)> {
    let mut seed = [0u8; 64];
    rand::fill(&mut seed).map_err(|_| anyhow!("CSPRNG failed"))?;
    let (pub_key, _) = mlkem768_from_seed(&seed)?;
    Ok((seed, pub_key))
}

// ============================================================================
// AEAD + AES-256-CTR helpers
// ============================================================================

struct AeadState {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl AeadState {
    fn new(ctx: &[u8], key_material: &[u8], use_aes: bool) -> Self {
        let derived = blake3_derive_key_raw(ctx, key_material);
        let alg = if use_aes {
            &AES_256_GCM
        } else {
            &CHACHA20_POLY1305
        };
        let unbound = UnboundKey::new(alg, &derived).expect("valid 32-byte AEAD key");
        Self {
            key: LessSafeKey::new(unbound),
            nonce: [0u8; 12],
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for i in (0..12).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
        self.nonce
    }

    fn seal_in_place(&mut self, explicit_nonce: Option<[u8; 12]>, aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let n = match explicit_nonce {
            Some(n) => n,
            None => self.next_nonce(),
        };
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), buf)
            .map_err(|_| anyhow!("VLESS encryption seal failed"))
    }

    fn open_in_place<'a>(
        &mut self,
        explicit_nonce: Option<[u8; 12]>,
        aad: &[u8],
        buf: &'a mut [u8],
    ) -> Result<&'a mut [u8]> {
        let n = match explicit_nonce {
            Some(n) => n,
            None => self.next_nonce(),
        };
        self.key
            .open_in_place(Nonce::assume_unique_for_key(n), Aad::from(aad), buf)
            .map_err(|_| anyhow!("VLESS encryption open failed"))
    }
}

struct AesCtr {
    cipher: StreamingEncryptingKey,
}

impl AesCtr {
    fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        ensure!(iv.len() == 16, "AES-CTR IV must be 16 bytes");
        let derived = blake3::derive_key("VLESS", key);
        let unbound = UnboundCipherKey::new(&AES_256, &derived)
            .map_err(|_| anyhow!("invalid AES-256 key"))?;
        let mut iv_arr = [0u8; 16];
        iv_arr.copy_from_slice(iv);
        let cipher = StreamingEncryptingKey::less_safe_ctr(
            unbound,
            EncryptionContext::Iv128(iv_arr.into()),
        )
        .map_err(|_| anyhow!("AES-256-CTR init failed"))?;
        Ok(Self { cipher })
    }

    fn xor_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut out = vec![0u8; data.len() + 16];
        let updated = self
            .cipher
            .less_safe_update(data, &mut out)
            .map_err(|_| anyhow!("AES-256-CTR update failed"))?;
        let written = updated.written();
        ensure!(written.len() == data.len(), "AES-256-CTR length mismatch");
        data.copy_from_slice(written);
        Ok(())
    }
}

fn encode_header(l: usize) -> [u8; 5] {
    [23, 3, 3, (l >> 8) as u8, l as u8]
}

fn decode_header(h: &[u8; 5]) -> Result<usize> {
    let l = if h[0] == 23 && h[1] == 3 && h[2] == 3 {
        ((h[3] as usize) << 8) | (h[4] as usize)
    } else {
        0
    };
    if !(17..=16640).contains(&l) {
        bail!("invalid header: {h:?}");
    }
    Ok(l)
}

fn rand_between(from: i64, to: i64) -> i64 {
    let (lo, hi) = if from <= to { (from, to) } else { (to, from) };
    if lo == hi {
        return lo;
    }
    let mut b = [0u8; 8];
    let _ = rand::fill(&mut b);
    let span = (hi - lo) as u64 + 1;
    lo + (u64::from_le_bytes(b) % span) as i64
}

// ============================================================================
// Padding config
// ============================================================================

fn parse_padding(padding: &str) -> Result<(Vec<[i32; 3]>, Vec<[i32; 3]>)> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len: i32 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let parts: Vec<&str> = s.split('-').collect();
        ensure!(
            parts.len() >= 3 && !parts[0].is_empty() && !parts[1].is_empty() && !parts[2].is_empty(),
            "invalid padding length/gap parameter: {s}"
        );
        let y = [
            parts[0].parse::<i32>()?,
            parts[1].parse::<i32>()?,
            parts[2].parse::<i32>()?,
        ];
        if i == 0 && (y[0] < 100 || y[1] < 35 || y[2] < 35) {
            bail!("first padding length must not be smaller than 35");
        }
        if i % 2 == 0 {
            lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            gaps.push(y);
        }
    }
    ensure!(
        max_len <= 18 + 65535,
        "total padding length must not be larger than 65553"
    );
    Ok((lens, gaps))
}

fn create_padding(lens_cfg: &[[i32; 3]], gaps_cfg: &[[i32; 3]]) -> (usize, Vec<usize>, Vec<Duration>) {
    let default_lens = [[100, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75, 0, 111]];
    let (lens_src, gaps_src): (&[[i32; 3]], &[[i32; 3]]) = if lens_cfg.is_empty() {
        (&default_lens, &default_gaps)
    } else {
        (lens_cfg, gaps_cfg)
    };
    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_src.len());
    for y in lens_src {
        let mut l = 0usize;
        if y[0] as i64 >= rand_between(0, 100) {
            l = rand_between(y[1] as i64, y[2] as i64).max(0) as usize;
        }
        lens.push(l);
        total += l;
    }
    let mut gaps = Vec::with_capacity(gaps_src.len());
    for y in gaps_src {
        let mut g = 0u64;
        if y[0] as i64 >= rand_between(0, 100) {
            g = rand_between(y[1] as i64, y[2] as i64).max(0) as u64;
        }
        gaps.push(Duration::from_millis(g));
    }
    (total, lens, gaps)
}

// ============================================================================
// XorState (for `random` / xorMode == 2)
// ============================================================================

struct XorHalf {
    ctr: AesCtr,
    skip: usize,
    header: Vec<u8>,
}

impl XorHalf {
    fn new(ctr: AesCtr, skip: usize) -> Self {
        Self {
            ctr,
            skip,
            header: Vec::with_capacity(5),
        }
    }

    fn transform_out(&mut self, data: &mut [u8]) -> Result<()> {
        let mut p = data;
        loop {
            if p.len() <= self.skip {
                self.skip -= p.len();
                break;
            }
            p = &mut p[self.skip..];
            self.skip = 0;
            let need = 5 - self.header.len();
            if p.len() < need {
                self.header.extend_from_slice(p);
                self.ctr.xor_in_place(p)?;
                break;
            }
            let mut full = [0u8; 5];
            let have = self.header.len();
            full[..have].copy_from_slice(&self.header);
            full[have..].copy_from_slice(&p[..need]);
            self.skip = decode_header(&full).unwrap_or(0);
            self.header.clear();
            self.ctr.xor_in_place(&mut p[..need])?;
            p = &mut p[need..];
        }
        Ok(())
    }

    fn transform_in(&mut self, data: &mut [u8]) -> Result<()> {
        let mut p = data;
        loop {
            if p.len() <= self.skip {
                self.skip -= p.len();
                break;
            }
            p = &mut p[self.skip..];
            self.skip = 0;
            let need = 5 - self.header.len();
            if p.len() < need {
                self.ctr.xor_in_place(p)?;
                self.header.extend_from_slice(p);
                break;
            }
            self.ctr.xor_in_place(&mut p[..need])?;
            let mut full = [0u8; 5];
            let have = self.header.len();
            full[..have].copy_from_slice(&self.header);
            full[have..].copy_from_slice(&p[..need]);
            self.skip = decode_header(&full).unwrap_or(0);
            self.header.clear();
            p = &mut p[need..];
        }
        Ok(())
    }
}

// ============================================================================
// ClientInstance & ServerInstance
// ============================================================================

enum ClientRelayKey {
    X25519([u8; 32]),
    MlKem768(Vec<u8>),
}

struct ClientTicketState {
    expire: Option<Instant>,
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
}

pub struct ClientInstance {
    keys: Vec<ClientRelayKey>,
    keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds: u32,
    padding_lens: Vec<[i32; 3]>,
    padding_gaps: Vec<[i32; 3]>,
    state: RwLock<ClientTicketState>,
}

impl ClientInstance {
    /// Parses a VLESS `encryption` string (`"none"` -> `Ok(None)`, `"mlkem768x25519plus...."` -> `Ok(Some(...))`).
    pub fn parse(spec: &str) -> Result<Option<Arc<Self>>> {
        if spec == "none" {
            return Ok(None);
        }
        ensure!(
            !spec.is_empty(),
            "VLESS users: please set \"encryption\":\"none\" or a valid mlkem768x25519plus config"
        );
        let parts: Vec<&str> = spec.split('.').collect();
        ensure!(
            parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
            "unsupported VLESS encryption: {spec}"
        );
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => bail!("unsupported VLESS encryption mode: {other}"),
        };
        let seconds = match parts[2] {
            "1rtt" => 0,
            "0rtt" => 1,
            other => bail!("unsupported VLESS encryption rtt mode: {other}"),
        };
        let mut padding_parts = Vec::new();
        let mut raw_keys = Vec::new();
        for seg in &parts[3..] {
            if seg.len() < 20 {
                padding_parts.push(*seg);
                continue;
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(seg)
                .with_context(|| format!("invalid base64 key in VLESS encryption"))?;
            ensure!(
                decoded.len() == 32 || decoded.len() == 1184,
                "invalid VLESS encryption key length: {}",
                decoded.len()
            );
            raw_keys.push(decoded);
        }
        ensure!(!raw_keys.is_empty(), "missing keys in VLESS encryption");
        let padding_str = padding_parts.join(".");
        let (padding_lens, padding_gaps) = parse_padding(&padding_str)?;

        let mut keys = Vec::with_capacity(raw_keys.len());
        let mut hash32s = Vec::with_capacity(raw_keys.len());
        let mut relays_length = 0usize;
        for k in &raw_keys {
            if k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(k);
                keys.push(ClientRelayKey::X25519(arr));
                relays_length += 32 + 32;
            } else {
                // Validate encapsulation key format up front.
                EncapsulationKey::new(&ML_KEM_768, k)
                    .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))?;
                keys.push(ClientRelayKey::MlKem768(k.clone()));
                relays_length += 1088 + 32;
            }
            hash32s.push(*blake3::hash(k).as_bytes());
        }
        relays_length -= 32;

        Ok(Some(Arc::new(Self {
            keys,
            keys_bytes: raw_keys,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding_lens,
            padding_gaps,
            state: RwLock::new(ClientTicketState {
                expire: None,
                pfs_key: Vec::new(),
                ticket: [0u8; 16],
            }),
        })))
    }

    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self: &Arc<Self>,
        mut conn: S,
    ) -> Result<EncryptedStream<S>> {
        let use_aes = true;
        let iv_and_relays_len = 16 + self.relays_length;
        let pfs_kex_len = 18 + 1184 + 32 + 16;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);

        let mut iv = [0u8; 16];
        rand::fill(&mut iv).map_err(|_| anyhow!("CSPRNG failed"))?;

        let mut relays = vec![0u8; self.relays_length];
        let mut nfs_key = Vec::new();
        let mut last_ctr: Option<AesCtr> = None;
        let mut pos = 0usize;

        for (j, key) in self.keys.iter().enumerate() {
            let index = match key {
                ClientRelayKey::X25519(peer_pub) => {
                    let eph = EphemeralPrivateKey::generate(&X25519, &rand::SystemRandom::new())
                        .map_err(|_| anyhow!("X25519 keygen failed"))?;
                    let pub_bytes = eph
                        .compute_public_key()
                        .map_err(|_| anyhow!("X25519 pubkey failed"))?;
                    relays[pos..pos + 32].copy_from_slice(pub_bytes.as_ref());
                    nfs_key = agreement::agree_ephemeral(
                        eph,
                        &UnparsedPublicKey::new(&X25519, peer_pub),
                        anyhow!("X25519 ECDH failed"),
                        |secret| Ok(secret.to_vec()),
                    )?;
                    32
                }
                ClientRelayKey::MlKem768(ek_bytes) => {
                    let ek = EncapsulationKey::new(&ML_KEM_768, ek_bytes)
                        .map_err(|_| anyhow!("invalid ML-KEM-768 key"))?;
                    let (ct, ss) = ek
                        .encapsulate()
                        .map_err(|_| anyhow!("ML-KEM-768 encapsulate failed"))?;
                    relays[pos..pos + 1088].copy_from_slice(ct.as_ref());
                    nfs_key = ss.as_ref().to_vec();
                    1088
                }
            };
            if self.xor_mode > 0 {
                AesCtr::new(&self.keys_bytes[j], &iv)?
                    .xor_in_place(&mut relays[pos..pos + index])?;
            }
            if let Some(ref mut ctr) = last_ctr {
                ctr.xor_in_place(&mut relays[pos..pos + 32])?;
            }
            if j == self.keys.len() - 1 {
                break;
            }
            let mut next_ctr = AesCtr::new(&nfs_key, &iv)?;
            relays[pos + index..pos + index + 32].copy_from_slice(&self.hash32s[j + 1]);
            next_ctr.xor_in_place(&mut relays[pos + index..pos + index + 32])?;
            last_ctr = Some(next_ctr);
            pos += index + 32;
        }

        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

        // 0-RTT path if ticket is cached and unexpired.
        if self.seconds > 0 {
            let cached = {
                let st = self.state.read().unwrap();
                if st.expire.is_some_and(|exp| Instant::now() < exp) {
                    Some((st.pfs_key.clone(), st.ticket))
                } else {
                    None
                }
            };
            if let Some((pfs_key, ticket)) = cached {
                let mut united_key = Vec::with_capacity(pfs_key.len() + nfs_key.len());
                united_key.extend_from_slice(&pfs_key);
                united_key.extend_from_slice(&nfs_key);

                let mut enc_len = vec![0u8, 32u8];
                nfs_aead.seal_in_place(None, &[], &mut enc_len)?;
                let mut enc_ticket = ticket.to_vec();
                nfs_aead.seal_in_place(None, &[], &mut enc_ticket)?;

                let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
                pre_write.extend_from_slice(&iv);
                pre_write.extend_from_slice(&relays);
                pre_write.extend_from_slice(&enc_len);
                pre_write.extend_from_slice(&enc_ticket);

                let aead = AeadState::new(&enc_ticket, &united_key, use_aes);
                let out_xor = if self.xor_mode == 2 {
                    Some(XorHalf::new(AesCtr::new(&united_key, &iv)?, pre_write.len()))
                } else {
                    None
                };

                return Ok(EncryptedStream {
                    inner: conn,
                    use_aes,
                    united_key,
                    aead,
                    peer_aead: None,
                    peer_padding_len: 0,
                    pre_write: Some(pre_write),
                    client_0rtt: Some(self.clone()),
                    xor_mode: self.xor_mode,
                    out_xor,
                    in_xor: None,
                    write_buf: Vec::new(),
                    write_pos: 0,
                    read_stage: ReadStage::WaitServerRandom,
                    read_buf: Vec::new(),
                    read_filled: 0,
                    read_plain: Vec::new(),
                    read_plain_pos: 0,
                });
            }
        }

        // 1-RTT handshake
        let mlkem_dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| anyhow!("ML-KEM-768 keygen failed"))?;
        let mlkem_ek_bytes = mlkem_dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes())
            .map_err(|_| anyhow!("ML-KEM-768 ek bytes failed"))?;
        let x25519_eph = EphemeralPrivateKey::generate(&X25519, &rand::SystemRandom::new())
            .map_err(|_| anyhow!("X25519 keygen failed"))?;
        let x25519_pub = x25519_eph
            .compute_public_key()
            .map_err(|_| anyhow!("X25519 pubkey failed"))?;

        let mut pfs_public_key = Vec::with_capacity(1184 + 32);
        pfs_public_key.extend_from_slice(mlkem_ek_bytes.as_ref());
        pfs_public_key.extend_from_slice(x25519_pub.as_ref());

        let mut pfs_len_enc = ((pfs_kex_len - 18) as u16).to_be_bytes().to_vec();
        nfs_aead.seal_in_place(None, &[], &mut pfs_len_enc)?;
        let mut pfs_pub_enc = pfs_public_key.clone();
        nfs_aead.seal_in_place(None, &[], &mut pfs_pub_enc)?;

        let mut pad_len_enc = ((padding_len - 18) as u16).to_be_bytes().to_vec();
        nfs_aead.seal_in_place(None, &[], &mut pad_len_enc)?;
        let mut pad_body_enc = vec![0u8; padding_len - 18 - 16];
        nfs_aead.seal_in_place(None, &[], &mut pad_body_enc)?;

        let mut client_hello = Vec::with_capacity(iv_and_relays_len + pfs_kex_len + padding_len);
        client_hello.extend_from_slice(&iv);
        client_hello.extend_from_slice(&relays);
        client_hello.extend_from_slice(&pfs_len_enc);
        client_hello.extend_from_slice(&pfs_pub_enc);
        client_hello.extend_from_slice(&pad_len_enc);
        client_hello.extend_from_slice(&pad_body_enc);

        padding_lens[0] += iv_and_relays_len + pfs_kex_len;
        let mut offset = 0usize;
        for (idx, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                conn.write_all(&client_hello[offset..offset + *l]).await?;
                conn.flush().await?;
                offset += *l;
            }
            if let Some(gap) = padding_gaps.get(idx) {
                if !gap.is_zero() {
                    tokio::time::sleep(*gap).await;
                }
            }
        }

        let mut enc_server_pfs = vec![0u8; 1088 + 32 + 16];
        conn.read_exact(&mut enc_server_pfs).await?;
        let server_pfs_plain = nfs_aead.open_in_place(Some(MAX_NONCE), &[], &mut enc_server_pfs)?;
        let mlkem_ss = mlkem_dk
            .decapsulate(Ciphertext::from(&server_pfs_plain[..1088]))
            .map_err(|_| anyhow!("ML-KEM-768 decapsulate failed"))?;
        let x25519_ss = agreement::agree_ephemeral(
            x25519_eph,
            &UnparsedPublicKey::new(&X25519, &server_pfs_plain[1088..1088 + 32]),
            anyhow!("X25519 ECDH failed"),
            |s| Ok(s.to_vec()),
        )?;

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_ref());
        pfs_key.extend_from_slice(&x25519_ss);

        let mut united_key = Vec::with_capacity(64 + nfs_key.len());
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let aead = AeadState::new(&pfs_public_key, &united_key, use_aes);
        let mut peer_aead = AeadState::new(&server_pfs_plain[..1088 + 32], &united_key, use_aes);

        let mut enc_ticket = [0u8; 32];
        conn.read_exact(&mut enc_ticket).await?;
        let ticket_plain = peer_aead.open_in_place(None, &[], &mut enc_ticket)?;
        let mut ticket = [0u8; 16];
        ticket.copy_from_slice(ticket_plain);
        let ticket_seconds = u16::from_be_bytes([ticket[0], ticket[1]]) as u64;

        if self.seconds > 0 && ticket_seconds > 0 {
            let mut st = self.state.write().unwrap();
            st.expire = Some(Instant::now() + Duration::from_secs(ticket_seconds));
            st.pfs_key = pfs_key;
            st.ticket = ticket;
        }

        let mut enc_pad_len = [0u8; 18];
        conn.read_exact(&mut enc_pad_len).await?;
        let pad_len_plain = peer_aead.open_in_place(None, &[], &mut enc_pad_len)?;
        let peer_padding_len = u16::from_be_bytes([pad_len_plain[0], pad_len_plain[1]]) as usize;

        let (out_xor, in_xor) = if self.xor_mode == 2 {
            (
                Some(XorHalf::new(AesCtr::new(&united_key, &iv)?, 0)),
                Some(XorHalf::new(
                    AesCtr::new(&united_key, &ticket)?,
                    peer_padding_len,
                )),
            )
        } else {
            (None, None)
        };

        Ok(EncryptedStream {
            inner: conn,
            use_aes,
            united_key,
            aead,
            peer_aead: Some(peer_aead),
            peer_padding_len,
            pre_write: None,
            client_0rtt: None,
            xor_mode: self.xor_mode,
            out_xor,
            in_xor,
            write_buf: Vec::new(),
            write_pos: 0,
            read_stage: if peer_padding_len > 0 {
                ReadStage::WaitPeerPadding
            } else {
                ReadStage::WaitHeader
            },
            read_buf: Vec::new(),
            read_filled: 0,
            read_plain: Vec::new(),
            read_plain_pos: 0,
        })
    }
}

enum ServerRelayKey {
    X25519([u8; 32]),
    MlKem768(DecapsulationKey),
}

struct ServerSession {
    pfs_key: Vec<u8>,
    expire: Instant,
    seen_nfs_keys: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
}

pub struct ServerInstance {
    keys: Vec<ServerRelayKey>,
    pub_keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds_from: i64,
    seconds_to: i64,
    padding_lens: Vec<[i32; 3]>,
    padding_gaps: Vec<[i32; 3]>,
    sessions: RwLock<HashMap<[u8; 16], Arc<ServerSession>>>,
}

impl ServerInstance {
    /// Parses a VLESS `decryption` string (`"none"` -> `Ok(None)`, `"mlkem768x25519plus...."` -> `Ok(Some(...))`).
    pub fn parse(spec: &str) -> Result<Option<Arc<Self>>> {
        if spec == "none" {
            return Ok(None);
        }
        ensure!(
            !spec.is_empty(),
            "VLESS settings: please set \"decryption\":\"none\" or a valid mlkem768x25519plus config"
        );
        let parts: Vec<&str> = spec.split('.').collect();
        ensure!(
            parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
            "unsupported VLESS decryption: {spec}"
        );
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => bail!("unsupported VLESS decryption mode: {other}"),
        };
        let time_spec = parts[2].strip_suffix('s').unwrap_or(parts[2]);
        let (seconds_from, seconds_to) = if let Some((a, b)) = time_spec.split_once('-') {
            (a.parse::<i64>()?, b.parse::<i64>()?)
        } else {
            (time_spec.parse::<i64>()?, 0)
        };
        let mut padding_parts = Vec::new();
        let mut raw_keys = Vec::new();
        for seg in &parts[3..] {
            if seg.len() < 20 {
                padding_parts.push(*seg);
                continue;
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(seg)
                .with_context(|| "invalid base64 key in VLESS decryption")?;
            ensure!(
                decoded.len() == 32 || decoded.len() == 64,
                "invalid VLESS decryption key length: {}",
                decoded.len()
            );
            raw_keys.push(decoded);
        }
        ensure!(!raw_keys.is_empty(), "missing keys in VLESS decryption");
        let padding_str = padding_parts.join(".");
        let (padding_lens, padding_gaps) = parse_padding(&padding_str)?;

        let mut keys = Vec::with_capacity(raw_keys.len());
        let mut pub_keys_bytes = Vec::with_capacity(raw_keys.len());
        let mut hash32s = Vec::with_capacity(raw_keys.len());
        let mut relays_length = 0usize;

        for k in raw_keys {
            if k.len() == 32 {
                let mut sk_bytes = [0u8; 32];
                sk_bytes.copy_from_slice(&k);
                let priv_key = agreement::PrivateKey::from_private_key(&X25519, &sk_bytes)
                    .map_err(|_| anyhow!("invalid X25519 private key"))?;
                let pub_key = priv_key
                    .compute_public_key()
                    .map_err(|_| anyhow!("X25519 pubkey derivation failed"))?;
                let pub_vec = pub_key.as_ref().to_vec();
                hash32s.push(*blake3::hash(&pub_vec).as_bytes());
                pub_keys_bytes.push(pub_vec);
                keys.push(ServerRelayKey::X25519(sk_bytes));
                relays_length += 32 + 32;
            } else {
                let mut seed = [0u8; 64];
                seed.copy_from_slice(&k);
                let (pub_vec, dk) = mlkem768_from_seed(&seed)?;
                hash32s.push(*blake3::hash(&pub_vec).as_bytes());
                pub_keys_bytes.push(pub_vec);
                keys.push(ServerRelayKey::MlKem768(dk));
                relays_length += 1088 + 32;
            }
        }
        relays_length -= 32;

        Ok(Some(Arc::new(Self {
            keys,
            pub_keys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding_lens,
            padding_gaps,
            sessions: RwLock::new(HashMap::new()),
        })))
    }

    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        mut conn: S,
    ) -> Result<EncryptedStream<S>> {
        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        conn.read_exact(&mut iv_and_relays).await?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_and_relays[..16]);
        let mut relays = iv_and_relays[16..].to_vec();

        let mut nfs_key = Vec::new();
        let mut last_ctr: Option<AesCtr> = None;
        let mut pos = 0usize;

        for (j, key) in self.keys.iter().enumerate() {
            if let Some(ref mut ctr) = last_ctr {
                ctr.xor_in_place(&mut relays[pos..pos + 32])?;
            }
            let index = match key {
                ServerRelayKey::X25519(_) => 32,
                ServerRelayKey::MlKem768(_) => 1088,
            };
            if self.xor_mode > 0 {
                AesCtr::new(&self.pub_keys_bytes[j], &iv)?
                    .xor_in_place(&mut relays[pos..pos + index])?;
            }
            match key {
                ServerRelayKey::X25519(sk_bytes) => {
                    ensure!(
                        relays[pos + 31] <= 127,
                        "the highest bit of the last byte of peer X25519 public key is not 0"
                    );
                    let priv_key = agreement::PrivateKey::from_private_key(&X25519, sk_bytes)
                        .map_err(|_| anyhow!("invalid X25519 private key"))?;
                    nfs_key = agreement::agree(
                        &priv_key,
                        &UnparsedPublicKey::new(&X25519, &relays[pos..pos + 32]),
                        anyhow!("X25519 ECDH failed"),
                        |secret| Ok(secret.to_vec()),
                    )?;
                }
                ServerRelayKey::MlKem768(dk) => {
                    let ss = dk
                        .decapsulate(Ciphertext::from(&relays[pos..pos + 1088]))
                        .map_err(|_| anyhow!("ML-KEM-768 decapsulate failed"))?;
                    nfs_key = ss.as_ref().to_vec();
                }
            }
            if j == self.keys.len() - 1 {
                break;
            }
            pos += index;
            let mut next_ctr = AesCtr::new(&nfs_key, &iv)?;
            next_ctr.xor_in_place(&mut relays[pos..pos + 32])?;
            ensure!(
                relays[pos..pos + 32] == self.hash32s[j + 1],
                "unexpected VLESS encryption relay hash32"
            );
            last_ctr = Some(next_ctr);
            pos += 32;
        }

        let mut use_aes = true;
        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

        let mut enc_len = [0u8; 18];
        conn.read_exact(&mut enc_len).await?;
        let mut try_buf = enc_len;
        let length = match nfs_aead.open_in_place(None, &[], &mut try_buf) {
            Ok(plain) => u16::from_be_bytes([plain[0], plain[1]]) as usize,
            Err(_) => {
                use_aes = false;
                nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);
                let mut try_buf2 = enc_len;
                let plain = nfs_aead.open_in_place(None, &[], &mut try_buf2)?;
                u16::from_be_bytes([plain[0], plain[1]]) as usize
            }
        };

        // 0-RTT session resumption
        if length == 32 {
            ensure!(
                self.seconds_from > 0 || self.seconds_to > 0,
                "0-RTT is not allowed"
            );
            let mut enc_ticket = [0u8; 32];
            conn.read_exact(&mut enc_ticket).await?;
            let enc_ticket_copy = enc_ticket;
            let ticket_plain = nfs_aead.open_in_place(None, &[], &mut enc_ticket)?;
            let mut ticket = [0u8; 16];
            ticket.copy_from_slice(ticket_plain);

            let session = {
                let now = Instant::now();
                let map = self.sessions.read().unwrap();
                map.get(&ticket).filter(|s| now < s.expire).cloned()
            };
            let Some(session) = session else {
                let noise_len = rand_between(1279, 2279) as usize;
                let mut noise = vec![0u8; noise_len];
                loop {
                    let _ = rand::fill(&mut noise);
                    let hdr = [noise[0], noise[1], noise[2], noise[3], noise[4]];
                    if decode_header(&hdr).is_err() {
                        break;
                    }
                }
                let _ = conn.write_all(&noise).await;
                let _ = conn.flush().await;
                bail!("expired VLESS encryption ticket");
            };
            {
                let mut nfs_arr = [0u8; 32];
                nfs_arr.copy_from_slice(&nfs_key[..32]);
                let mut seen = session.seen_nfs_keys.lock().unwrap();
                ensure!(seen.insert(nfs_arr), "VLESS encryption 0-RTT replay detected");
            }

            let mut united_key = Vec::with_capacity(session.pfs_key.len() + nfs_key.len());
            united_key.extend_from_slice(&session.pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let mut server_random = [0u8; 16];
            rand::fill(&mut server_random).map_err(|_| anyhow!("CSPRNG failed"))?;
            let aead = AeadState::new(&server_random, &united_key, use_aes);
            let peer_aead = AeadState::new(&enc_ticket_copy, &united_key, use_aes);

            let (out_xor, in_xor) = if self.xor_mode == 2 {
                (
                    Some(XorHalf::new(AesCtr::new(&united_key, &server_random)?, 16)),
                    Some(XorHalf::new(AesCtr::new(&united_key, &iv)?, 0)),
                )
            } else {
                (None, None)
            };

            return Ok(EncryptedStream {
                inner: conn,
                use_aes,
                united_key,
                aead,
                peer_aead: Some(peer_aead),
                peer_padding_len: 0,
                pre_write: Some(server_random.to_vec()),
                client_0rtt: None,
                xor_mode: self.xor_mode,
                out_xor,
                in_xor,
                write_buf: Vec::new(),
                write_pos: 0,
                read_stage: ReadStage::WaitHeader,
                read_buf: Vec::new(),
                read_filled: 0,
                read_plain: Vec::new(),
                read_plain_pos: 0,
            });
        }

        // 1-RTT handshake
        ensure!(length >= 1184 + 32 + 16, "VLESS encryption PFS key too short");
        let mut enc_client_pfs = vec![0u8; length];
        conn.read_exact(&mut enc_client_pfs).await?;
        let client_pfs_plain = nfs_aead.open_in_place(None, &[], &mut enc_client_pfs)?;

        let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, &client_pfs_plain[..1184])
            .map_err(|_| anyhow!("invalid client ML-KEM-768 key"))?;
        let (mlkem_ct, mlkem_ss) = mlkem_ek
            .encapsulate()
            .map_err(|_| anyhow!("ML-KEM-768 encapsulate failed"))?;

        let x25519_eph = EphemeralPrivateKey::generate(&X25519, &rand::SystemRandom::new())
            .map_err(|_| anyhow!("X25519 keygen failed"))?;
        let x25519_pub = x25519_eph
            .compute_public_key()
            .map_err(|_| anyhow!("X25519 pubkey failed"))?;
        let x25519_ss = agreement::agree_ephemeral(
            x25519_eph,
            &UnparsedPublicKey::new(&X25519, &client_pfs_plain[1184..1184 + 32]),
            anyhow!("X25519 ECDH failed"),
            |s| Ok(s.to_vec()),
        )?;

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_ref());
        pfs_key.extend_from_slice(&x25519_ss);

        let mut server_pfs_pub = Vec::with_capacity(1088 + 32);
        server_pfs_pub.extend_from_slice(mlkem_ct.as_ref());
        server_pfs_pub.extend_from_slice(x25519_pub.as_ref());

        let mut united_key = Vec::with_capacity(64 + nfs_key.len());
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let mut aead = AeadState::new(&server_pfs_pub, &united_key, use_aes);
        let peer_aead = AeadState::new(&client_pfs_plain[..1184 + 32], &united_key, use_aes);

        let mut ticket = [0u8; 16];
        rand::fill(&mut ticket).map_err(|_| anyhow!("CSPRNG failed"))?;
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        let sec_u16 = (seconds.clamp(0, u16::MAX as i64)) as u16;
        ticket[..2].copy_from_slice(&sec_u16.to_be_bytes());
        if seconds > 0 {
            let now = Instant::now();
            let expire = now + Duration::from_secs(seconds as u64 + 120);
            let mut map = self.sessions.write().unwrap();
            if map.len() > 2048 {
                map.retain(|_, s| now < s.expire);
            }
            map.insert(
                ticket,
                Arc::new(ServerSession {
                    pfs_key,
                    expire,
                    seen_nfs_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                }),
            );
        }

        let pfs_kex_len = 1088 + 32 + 16;
        let enc_ticket_len = 32;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);

        let mut enc_server_pfs = server_pfs_pub;
        nfs_aead.seal_in_place(Some(MAX_NONCE), &[], &mut enc_server_pfs)?;
        let mut enc_ticket = ticket.to_vec();
        aead.seal_in_place(None, &[], &mut enc_ticket)?;
        let mut enc_pad_len = ((padding_len - 18) as u16).to_be_bytes().to_vec();
        aead.seal_in_place(None, &[], &mut enc_pad_len)?;
        let mut enc_pad_body = vec![0u8; padding_len - 18 - 16];
        aead.seal_in_place(None, &[], &mut enc_pad_body)?;

        let mut server_hello = Vec::with_capacity(pfs_kex_len + enc_ticket_len + padding_len);
        server_hello.extend_from_slice(&enc_server_pfs);
        server_hello.extend_from_slice(&enc_ticket);
        server_hello.extend_from_slice(&enc_pad_len);
        server_hello.extend_from_slice(&enc_pad_body);

        padding_lens[0] += pfs_kex_len + enc_ticket_len;
        let mut offset = 0usize;
        for (idx, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                conn.write_all(&server_hello[offset..offset + *l]).await?;
                conn.flush().await?;
                offset += *l;
            }
            if let Some(gap) = padding_gaps.get(idx) {
                if !gap.is_zero() {
                    tokio::time::sleep(*gap).await;
                }
            }
        }

        // Read and verify client's padding
        let mut client_pad_len_enc = [0u8; 18];
        conn.read_exact(&mut client_pad_len_enc).await?;
        let client_pad_len_plain = nfs_aead.open_in_place(None, &[], &mut client_pad_len_enc)?;
        let client_pad_len =
            u16::from_be_bytes([client_pad_len_plain[0], client_pad_len_plain[1]]) as usize;
        let mut client_pad_enc = vec![0u8; client_pad_len];
        conn.read_exact(&mut client_pad_enc).await?;
        nfs_aead.open_in_place(None, &[], &mut client_pad_enc)?;

        let (out_xor, in_xor) = if self.xor_mode == 2 {
            (
                Some(XorHalf::new(AesCtr::new(&united_key, &ticket)?, 0)),
                Some(XorHalf::new(AesCtr::new(&united_key, &iv)?, 0)),
            )
        } else {
            (None, None)
        };

        Ok(EncryptedStream {
            inner: conn,
            use_aes,
            united_key,
            aead,
            peer_aead: Some(peer_aead),
            peer_padding_len: 0,
            pre_write: None,
            client_0rtt: None,
            xor_mode: self.xor_mode,
            out_xor,
            in_xor,
            write_buf: Vec::new(),
            write_pos: 0,
            read_stage: ReadStage::WaitHeader,
            read_buf: Vec::new(),
            read_filled: 0,
            read_plain: Vec::new(),
            read_plain_pos: 0,
        })
    }
}

// ============================================================================
// AsyncRead / AsyncWrite encrypted stream
// ============================================================================

enum ReadStage {
    WaitServerRandom,
    WaitPeerPadding,
    WaitHeader,
    WaitBody { header: [u8; 5], body_len: usize },
}

pub struct EncryptedStream<S> {
    inner: S,
    use_aes: bool,
    united_key: Vec<u8>,
    aead: AeadState,
    peer_aead: Option<AeadState>,
    peer_padding_len: usize,
    pre_write: Option<Vec<u8>>,
    client_0rtt: Option<Arc<ClientInstance>>,
    xor_mode: u32,
    out_xor: Option<XorHalf>,
    in_xor: Option<XorHalf>,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_stage: ReadStage,
    read_buf: Vec<u8>,
    read_filled: usize,
    read_plain: Vec<u8>,
    read_plain_pos: usize,
}

impl<S: AsyncWrite + Unpin> EncryptedStream<S> {
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_buf[self.write_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero byte into encrypted stream",
                )));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EncryptedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain_write(cx))?;

        let chunk_len = buf.len().min(MAX_RECORD_PLAIN);
        let header = encode_header(chunk_len + 16);
        let is_max = self.aead.nonce == MAX_NONCE;

        let mut payload = Vec::with_capacity(chunk_len + 16);
        payload.extend_from_slice(&buf[..chunk_len]);
        if let Err(e) = self.aead.seal_in_place(None, &header, &mut payload) {
            return Poll::Ready(Err(io::Error::other(e)));
        }

        let mut record = Vec::with_capacity(5 + payload.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&payload);

        if is_max {
            self.aead = AeadState::new(&record, &self.united_key, self.use_aes);
        }

        if let Some(mut pre) = self.pre_write.take() {
            pre.extend_from_slice(&record);
            record = pre;
        }

        if let Some(ref mut out_xor) = self.out_xor {
            if let Err(e) = out_xor.transform_out(&mut record) {
                return Poll::Ready(Err(io::Error::other(e)));
            }
        }

        self.write_buf = record;
        self.write_pos = 0;
        // Opportunistically push bytes out immediately; if pending, poll_flush/next poll_write will finish.
        let _ = self.poll_drain_write(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> EncryptedStream<S> {
    fn poll_read_exact_buf(
        &mut self,
        cx: &mut Context<'_>,
        target_len: usize,
        allow_clean_eof: bool,
    ) -> Poll<io::Result<bool>> {
        if self.read_buf.len() != target_len {
            self.read_buf.resize(target_len, 0);
            self.read_filled = 0;
        }
        while self.read_filled < target_len {
            let before = self.read_filled;
            let mut rb = ReadBuf::new(&mut self.read_buf[before..target_len]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                if allow_clean_eof && before == 0 {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF in VLESS encrypted stream",
                )));
            }
            if let Some(ref mut in_xor) = self.in_xor {
                in_xor
                    .transform_in(&mut self.read_buf[before..before + n])
                    .map_err(io::Error::other)?;
            }
            self.read_filled += n;
        }
        Poll::Ready(Ok(true))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EncryptedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_plain_pos < self.read_plain.len() {
                let avail = &self.read_plain[self.read_plain_pos..];
                let n = avail.len().min(dst.remaining());
                dst.put_slice(&avail[..n]);
                self.read_plain_pos += n;
                if self.read_plain_pos == self.read_plain.len() {
                    self.read_plain.clear();
                    self.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match self.read_stage {
                ReadStage::WaitServerRandom => {
                    let ok = ready!(self.poll_read_exact_buf(cx, 16, false))?;
                    if !ok {
                        return Poll::Ready(Ok(()));
                    }
                    let server_random = self.read_buf.clone();
                    self.read_buf.clear();
                    self.read_filled = 0;
                    self.peer_aead = Some(AeadState::new(
                        &server_random,
                        &self.united_key,
                        self.use_aes,
                    ));
                    if self.xor_mode == 2 {
                        let ctr = AesCtr::new(&self.united_key, &server_random)
                            .map_err(io::Error::other)?;
                        self.in_xor = Some(XorHalf::new(ctr, 0));
                    }
                    self.read_stage = if self.peer_padding_len > 0 {
                        ReadStage::WaitPeerPadding
                    } else {
                        ReadStage::WaitHeader
                    };
                }
                ReadStage::WaitPeerPadding => {
                    let pad_len = self.peer_padding_len;
                    let ok = ready!(self.poll_read_exact_buf(cx, pad_len, false))?;
                    if !ok {
                        return Poll::Ready(Ok(()));
                    }
                    let mut pad = std::mem::take(&mut self.read_buf);
                    self.read_filled = 0;
                    self.peer_aead
                        .as_mut()
                        .unwrap()
                        .open_in_place(None, &[], &mut pad)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.peer_padding_len = 0;
                    self.read_stage = ReadStage::WaitHeader;
                }
                ReadStage::WaitHeader => {
                    let ok = ready!(self.poll_read_exact_buf(cx, 5, true))?;
                    if !ok {
                        return Poll::Ready(Ok(()));
                    }
                    let header = [
                        self.read_buf[0],
                        self.read_buf[1],
                        self.read_buf[2],
                        self.read_buf[3],
                        self.read_buf[4],
                    ];
                    self.read_buf.clear();
                    self.read_filled = 0;
                    let body_len = match decode_header(&header) {
                        Ok(l) => l,
                        Err(e) => {
                            if let Some(client) = self.client_0rtt.take() {
                                let mut st = client.state.write().unwrap();
                                if self.united_key.starts_with(&st.pfs_key) {
                                    st.expire = Some(Instant::now());
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "new handshake needed",
                                )));
                            }
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                        }
                    };
                    self.client_0rtt = None;
                    self.read_stage = ReadStage::WaitBody { header, body_len };
                }
                ReadStage::WaitBody { header, body_len } => {
                    let ok = ready!(self.poll_read_exact_buf(cx, body_len, false))?;
                    if !ok {
                        return Poll::Ready(Ok(()));
                    }
                    let mut body = std::mem::take(&mut self.read_buf);
                    self.read_filled = 0;
                    let is_max = self.peer_aead.as_ref().unwrap().nonce == MAX_NONCE;
                    let new_aead = if is_max {
                        let mut ctx = Vec::with_capacity(5 + body.len());
                        ctx.extend_from_slice(&header);
                        ctx.extend_from_slice(&body);
                        Some(AeadState::new(&ctx, &self.united_key, self.use_aes))
                    } else {
                        None
                    };
                    let open_res = self
                        .peer_aead
                        .as_mut()
                        .unwrap()
                        .open_in_place(None, &header, &mut body)
                        .map(|p| p.len());
                    if let Some(next) = new_aead {
                        self.peer_aead = Some(next);
                    }
                    let plain_len =
                        open_res.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    body.truncate(plain_len);
                    self.read_plain = body;
                    self.read_plain_pos = 0;
                    self.read_stage = ReadStage::WaitHeader;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_derive_key_raw_matches_crate_for_utf8_and_handles_binary() {
        for ctx in [
            "VLESS",
            "",
            "short context",
            &"a".repeat(2500),
        ] {
            for key in [b"secret".as_slice(), &[0x42u8; 96], &[0x11u8; 3000]] {
                assert_eq!(
                    blake3_derive_key_raw(ctx.as_bytes(), key),
                    blake3::derive_key(ctx, key)
                );
            }
        }
        // Arbitrary non-UTF-8 binary context must not panic and must be deterministic.
        let bin_ctx = [0xffu8, 0xfe, 0x00, 0x80, 0xc3, 0x28, 0xaa, 0xbb];
        let a = blake3_derive_key_raw(&bin_ctx, b"key-material");
        let b = blake3_derive_key_raw(&bin_ctx, b"key-material");
        assert_eq!(a, b);
    }

    #[test]
    fn mlkem768_seed_round_trip_encap_decap() {
        let (seed, ek_bytes) = generate_mlkem768_seed().unwrap();
        assert_eq!(ek_bytes.len(), 1184);
        let (ek_again, dk) = mlkem768_from_seed(&seed).unwrap();
        assert_eq!(ek_bytes, ek_again);
        let ek = EncapsulationKey::new(&ML_KEM_768, &ek_bytes).unwrap();
        let (ct, ss_client) = ek.encapsulate().unwrap();
        let ss_server = dk.decapsulate(ct).unwrap();
        assert_eq!(ss_client.as_ref(), ss_server.as_ref());
    }

    #[tokio::test]
    async fn vless_encryption_all_modes_and_0rtt_round_trip() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        let (mlkem_seed, mlkem_pub) = generate_mlkem768_seed().unwrap();
        let mlkem_seed_b64 = URL_SAFE_NO_PAD.encode(mlkem_seed);
        let mlkem_pub_b64 = URL_SAFE_NO_PAD.encode(mlkem_pub);

        let key_pairs = [
            (x25519.private_key.as_str(), x25519.public_key.as_str()),
            (mlkem_seed_b64.as_str(), mlkem_pub_b64.as_str()),
        ];

        for (sk, pk) in key_pairs {
            for mode in ["native", "xorpub", "random"] {
                let dec_str = format!("mlkem768x25519plus.{mode}.600s.100-35-50.{sk}");
                let enc_str = format!("mlkem768x25519plus.{mode}.0rtt.100-35-50.{pk}");
                let server = ServerInstance::parse(&dec_str).unwrap().unwrap();
                let client = ClientInstance::parse(&enc_str).unwrap().unwrap();

                // Connection 1: 1-RTT (populates 0-RTT ticket)
                // Connection 2: 0-RTT (uses cached ticket)
                for round in 0..2 {
                    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
                    let srv = server.clone();
                    let cli = client.clone();

                    let msg = format!("hello-vless-enc-{mode}-round-{round}");
                    let reply = format!("reply-vless-enc-{mode}-round-{round}");

                    let client_task = async {
                        let mut c_stream = cli.handshake(c_io).await.unwrap();
                        c_stream.write_all(msg.as_bytes()).await.unwrap();
                        c_stream.flush().await.unwrap();
                        let mut got = vec![0u8; reply.len()];
                        c_stream.read_exact(&mut got).await.unwrap();
                        assert_eq!(got, reply.as_bytes());
                    };
                    let server_task = async {
                        let mut s_stream = srv.handshake(s_io).await.unwrap();
                        let mut got = vec![0u8; msg.len()];
                        s_stream.read_exact(&mut got).await.unwrap();
                        assert_eq!(got, msg.as_bytes());
                        s_stream.write_all(reply.as_bytes()).await.unwrap();
                        s_stream.flush().await.unwrap();
                    };
                    tokio::join!(client_task, server_task);
                }
            }
        }
    }
}
