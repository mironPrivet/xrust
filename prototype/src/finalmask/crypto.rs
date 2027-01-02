//! aws-lc behind the crypto seam of the `finalmask` code shared with crust.

use std::sync::Arc;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{self, Context, SHA256};
use xcommon::finalmask::{Aead, BlockCipher, Crypto, CryptoRef};

#[derive(Debug)]
pub struct AwsLc;

pub static CRYPTO: CryptoRef = &AwsLc;

impl Crypto for AwsLc {
    fn fill(&self, buf: &mut [u8]) {
        // A failed generator leaves zeros; masks are obfuscation, not secrecy.
        let _ = crate::shadowsocks::fill_random(buf);
    }

    fn sha256(&self, parts: &[&[u8]]) -> [u8; 32] {
        if parts.len() == 1 {
            return digest::digest(&SHA256, parts[0])
                .as_ref()
                .try_into()
                .expect("SHA-256 is 32 bytes");
        }
        if parts.len() == 2 {
            let total = parts[0].len() + parts[1].len();
            if total <= 64 {
                let mut stack = [0u8; 64];
                stack[..parts[0].len()].copy_from_slice(parts[0]);
                stack[parts[0].len()..total].copy_from_slice(parts[1]);
                return digest::digest(&SHA256, &stack[..total])
                    .as_ref()
                    .try_into()
                    .expect("SHA-256 is 32 bytes");
            }
        }
        let mut ctx = Context::new(&SHA256);
        for part in parts {
            ctx.update(part);
        }
        ctx.finish()
            .as_ref()
            .try_into()
            .expect("SHA-256 is 32 bytes")
    }

    fn aes128(&self, key: &[u8; 16]) -> Box<dyn BlockCipher> {
        let mut aes_key = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        // SAFETY: key is 16 bytes (128 bits), aes_key is valid writable memory.
        let rc =
            unsafe { aws_lc_sys::AES_set_encrypt_key(key.as_ptr(), 128, aes_key.as_mut_ptr()) };
        assert_eq!(rc, 0, "AES_set_encrypt_key failed");
        let rk = expand_aes128_round_keys(key);
        // SAFETY: AES_set_encrypt_key succeeded and initialised the schedule.
        Box::new(Aes {
            aws: unsafe { aes_key.assume_init() },
            rk,
        })
    }

    fn aes128_gcm(&self, key: &[u8; 16]) -> Arc<dyn Aead> {
        let unbound = UnboundKey::new(&AES_128_GCM, key).expect("a 16-byte AES-128 key");
        Arc::new(Gcm(LessSafeKey::new(unbound)))
    }
}

/// Standard FIPS-197 AES S-box used strictly for one-time AES-128 key expansion.
#[rustfmt::skip]
const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Expands a 16-byte AES-128 key into the 11 standard FIPS-197 round keys in
/// wire byte order, suitable for both x86_64 AES-NI and aarch64 ARMv8-AES.
fn expand_aes128_round_keys(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 0..10 {
        let prev = rk[r];
        let t = [
            AES_SBOX[usize::from(prev[13])] ^ AES_RCON[r],
            AES_SBOX[usize::from(prev[14])],
            AES_SBOX[usize::from(prev[15])],
            AES_SBOX[usize::from(prev[12])],
        ];
        let mut cur = [0u8; 16];
        for i in 0..4 {
            cur[i] = prev[i] ^ t[i];
        }
        for i in 4..16 {
            cur[i] = prev[i] ^ cur[i - 4];
        }
        rk[r + 1] = cur;
    }
    rk
}

struct Aes {
    aws: aws_lc_sys::AES_KEY,
    rk: [[u8; 16]; 11],
}

// SAFETY: AES_KEY and round keys are plain POD bytes with no interior mutability or thread affinity.
unsafe impl Send for Aes {}
unsafe impl Sync for Aes {}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
unsafe fn cfb8_encrypt_aesni(rk: &[[u8; 16]; 11], iv: &mut [u8; 16], data: &mut [u8]) {
    use std::arch::x86_64::*;
    let k0 = unsafe { _mm_loadu_si128(rk[0].as_ptr() as *const __m128i) };
    let k1 = unsafe { _mm_loadu_si128(rk[1].as_ptr() as *const __m128i) };
    let k2 = unsafe { _mm_loadu_si128(rk[2].as_ptr() as *const __m128i) };
    let k3 = unsafe { _mm_loadu_si128(rk[3].as_ptr() as *const __m128i) };
    let k4 = unsafe { _mm_loadu_si128(rk[4].as_ptr() as *const __m128i) };
    let k5 = unsafe { _mm_loadu_si128(rk[5].as_ptr() as *const __m128i) };
    let k6 = unsafe { _mm_loadu_si128(rk[6].as_ptr() as *const __m128i) };
    let k7 = unsafe { _mm_loadu_si128(rk[7].as_ptr() as *const __m128i) };
    let k8 = unsafe { _mm_loadu_si128(rk[8].as_ptr() as *const __m128i) };
    let k9 = unsafe { _mm_loadu_si128(rk[9].as_ptr() as *const __m128i) };
    let k10 = unsafe { _mm_loadu_si128(rk[10].as_ptr() as *const __m128i) };

    let mut window = [0u8; 32];
    window[..16].copy_from_slice(iv);
    let mut pos = 0usize;
    for b in data.iter_mut() {
        let mut s = unsafe { _mm_loadu_si128(window.as_ptr().add(pos) as *const __m128i) };
        s = _mm_xor_si128(s, k0);
        s = _mm_aesenc_si128(s, k1);
        s = _mm_aesenc_si128(s, k2);
        s = _mm_aesenc_si128(s, k3);
        s = _mm_aesenc_si128(s, k4);
        s = _mm_aesenc_si128(s, k5);
        s = _mm_aesenc_si128(s, k6);
        s = _mm_aesenc_si128(s, k7);
        s = _mm_aesenc_si128(s, k8);
        s = _mm_aesenc_si128(s, k9);
        s = _mm_aesenclast_si128(s, k10);
        let ks = _mm_cvtsi128_si32(s) as u8;
        let out = *b ^ ks;
        *b = out;
        window[pos + 16] = out;
        pos += 1;
        if pos == 16 {
            window.copy_within(16..32, 0);
            pos = 0;
        }
    }
    iv.copy_from_slice(&window[pos..pos + 16]);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
unsafe fn cfb8_decrypt_aesni_8way(rk: &[[u8; 16]; 11], iv: &mut [u8; 16], data: &mut [u8]) {
    use std::arch::x86_64::*;
    let k0 = unsafe { _mm_loadu_si128(rk[0].as_ptr() as *const __m128i) };
    let k1 = unsafe { _mm_loadu_si128(rk[1].as_ptr() as *const __m128i) };
    let k2 = unsafe { _mm_loadu_si128(rk[2].as_ptr() as *const __m128i) };
    let k3 = unsafe { _mm_loadu_si128(rk[3].as_ptr() as *const __m128i) };
    let k4 = unsafe { _mm_loadu_si128(rk[4].as_ptr() as *const __m128i) };
    let k5 = unsafe { _mm_loadu_si128(rk[5].as_ptr() as *const __m128i) };
    let k6 = unsafe { _mm_loadu_si128(rk[6].as_ptr() as *const __m128i) };
    let k7 = unsafe { _mm_loadu_si128(rk[7].as_ptr() as *const __m128i) };
    let k8 = unsafe { _mm_loadu_si128(rk[8].as_ptr() as *const __m128i) };
    let k9 = unsafe { _mm_loadu_si128(rk[9].as_ptr() as *const __m128i) };
    let k10 = unsafe { _mm_loadu_si128(rk[10].as_ptr() as *const __m128i) };

    let mut window = [0u8; 24];
    window[..16].copy_from_slice(iv);

    let (chunks8, tail) = data.as_chunks_mut::<8>();
    for chunk in chunks8 {
        window[16..24].copy_from_slice(chunk);
        let p = window.as_ptr();
        let mut b0 = _mm_xor_si128(unsafe { _mm_loadu_si128(p as *const __m128i) }, k0);
        let mut b1 = _mm_xor_si128(unsafe { _mm_loadu_si128(p.add(1) as *const __m128i) }, k0);
        let mut b2 = _mm_xor_si128(unsafe { _mm_loadu_si128(p.add(2) as *const __m128i) }, k0);
        let mut b3 = _mm_xor_si128(unsafe { _mm_loadu_si128(p.add(3) as *const __m128i) }, k0);
        let mut b4 = _mm_xor_si128(unsafe { _mm_loadu_si128(p.add(4) as *const __m128i) }, k0);
        let mut b5 = _mm_xor_si128(unsafe { _mm_loadu_si128(p.add(5) as *const __m128i) }, k0);
        let mut b6 = _mm_xor_si128(unsafe { _mm_loadu_si128(p.add(6) as *const __m128i) }, k0);
        let mut b7 = _mm_xor_si128(unsafe { _mm_loadu_si128(p.add(7) as *const __m128i) }, k0);
        macro_rules! round8 {
            ($k:expr) => {
                b0 = _mm_aesenc_si128(b0, $k);
                b1 = _mm_aesenc_si128(b1, $k);
                b2 = _mm_aesenc_si128(b2, $k);
                b3 = _mm_aesenc_si128(b3, $k);
                b4 = _mm_aesenc_si128(b4, $k);
                b5 = _mm_aesenc_si128(b5, $k);
                b6 = _mm_aesenc_si128(b6, $k);
                b7 = _mm_aesenc_si128(b7, $k);
            };
        }
        round8!(k1);
        round8!(k2);
        round8!(k3);
        round8!(k4);
        round8!(k5);
        round8!(k6);
        round8!(k7);
        round8!(k8);
        round8!(k9);
        b0 = _mm_aesenclast_si128(b0, k10);
        b1 = _mm_aesenclast_si128(b1, k10);
        b2 = _mm_aesenclast_si128(b2, k10);
        b3 = _mm_aesenclast_si128(b3, k10);
        b4 = _mm_aesenclast_si128(b4, k10);
        b5 = _mm_aesenclast_si128(b5, k10);
        b6 = _mm_aesenclast_si128(b6, k10);
        b7 = _mm_aesenclast_si128(b7, k10);

        chunk[0] ^= _mm_cvtsi128_si32(b0) as u8;
        chunk[1] ^= _mm_cvtsi128_si32(b1) as u8;
        chunk[2] ^= _mm_cvtsi128_si32(b2) as u8;
        chunk[3] ^= _mm_cvtsi128_si32(b3) as u8;
        chunk[4] ^= _mm_cvtsi128_si32(b4) as u8;
        chunk[5] ^= _mm_cvtsi128_si32(b5) as u8;
        chunk[6] ^= _mm_cvtsi128_si32(b6) as u8;
        chunk[7] ^= _mm_cvtsi128_si32(b7) as u8;
        window.copy_within(8..24, 0);
    }

    let mut pos = 0usize;
    for b in tail.iter_mut() {
        let mut s = unsafe { _mm_loadu_si128(window.as_ptr().add(pos) as *const __m128i) };
        s = _mm_xor_si128(s, k0);
        s = _mm_aesenc_si128(s, k1);
        s = _mm_aesenc_si128(s, k2);
        s = _mm_aesenc_si128(s, k3);
        s = _mm_aesenc_si128(s, k4);
        s = _mm_aesenc_si128(s, k5);
        s = _mm_aesenc_si128(s, k6);
        s = _mm_aesenc_si128(s, k7);
        s = _mm_aesenc_si128(s, k8);
        s = _mm_aesenc_si128(s, k9);
        s = _mm_aesenclast_si128(s, k10);
        let inp = *b;
        *b = inp ^ (_mm_cvtsi128_si32(s) as u8);
        window[pos + 16] = inp;
        pos += 1;
    }
    iv.copy_from_slice(&window[pos..pos + 16]);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn cfb8_encrypt_arm_aes(rk: &[[u8; 16]; 11], iv: &mut [u8; 16], data: &mut [u8]) {
    use std::arch::aarch64::*;
    let k0 = unsafe { vld1q_u8(rk[0].as_ptr()) };
    let k1 = unsafe { vld1q_u8(rk[1].as_ptr()) };
    let k2 = unsafe { vld1q_u8(rk[2].as_ptr()) };
    let k3 = unsafe { vld1q_u8(rk[3].as_ptr()) };
    let k4 = unsafe { vld1q_u8(rk[4].as_ptr()) };
    let k5 = unsafe { vld1q_u8(rk[5].as_ptr()) };
    let k6 = unsafe { vld1q_u8(rk[6].as_ptr()) };
    let k7 = unsafe { vld1q_u8(rk[7].as_ptr()) };
    let k8 = unsafe { vld1q_u8(rk[8].as_ptr()) };
    let k9 = unsafe { vld1q_u8(rk[9].as_ptr()) };
    let k10 = unsafe { vld1q_u8(rk[10].as_ptr()) };

    let mut window = [0u8; 32];
    window[..16].copy_from_slice(iv);
    let mut pos = 0usize;
    for b in data.iter_mut() {
        let mut s = unsafe { vld1q_u8(window.as_ptr().add(pos)) };
        s = vaesmcq_u8(vaeseq_u8(s, k0));
        s = vaesmcq_u8(vaeseq_u8(s, k1));
        s = vaesmcq_u8(vaeseq_u8(s, k2));
        s = vaesmcq_u8(vaeseq_u8(s, k3));
        s = vaesmcq_u8(vaeseq_u8(s, k4));
        s = vaesmcq_u8(vaeseq_u8(s, k5));
        s = vaesmcq_u8(vaeseq_u8(s, k6));
        s = vaesmcq_u8(vaeseq_u8(s, k7));
        s = vaesmcq_u8(vaeseq_u8(s, k8));
        s = veorq_u8(vaeseq_u8(s, k9), k10);
        let ks = vgetq_lane_u8::<0>(s);
        let out = *b ^ ks;
        *b = out;
        window[pos + 16] = out;
        pos += 1;
        if pos == 16 {
            window.copy_within(16..32, 0);
            pos = 0;
        }
    }
    iv.copy_from_slice(&window[pos..pos + 16]);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn cfb8_decrypt_arm_aes_8way(rk: &[[u8; 16]; 11], iv: &mut [u8; 16], data: &mut [u8]) {
    use std::arch::aarch64::*;
    let k0 = unsafe { vld1q_u8(rk[0].as_ptr()) };
    let k1 = unsafe { vld1q_u8(rk[1].as_ptr()) };
    let k2 = unsafe { vld1q_u8(rk[2].as_ptr()) };
    let k3 = unsafe { vld1q_u8(rk[3].as_ptr()) };
    let k4 = unsafe { vld1q_u8(rk[4].as_ptr()) };
    let k5 = unsafe { vld1q_u8(rk[5].as_ptr()) };
    let k6 = unsafe { vld1q_u8(rk[6].as_ptr()) };
    let k7 = unsafe { vld1q_u8(rk[7].as_ptr()) };
    let k8 = unsafe { vld1q_u8(rk[8].as_ptr()) };
    let k9 = unsafe { vld1q_u8(rk[9].as_ptr()) };
    let k10 = unsafe { vld1q_u8(rk[10].as_ptr()) };

    let mut window = [0u8; 24];
    window[..16].copy_from_slice(iv);

    let (chunks8, tail) = data.as_chunks_mut::<8>();
    for chunk in chunks8 {
        window[16..24].copy_from_slice(chunk);
        let p = window.as_ptr();
        let mut b0 = unsafe { vld1q_u8(p) };
        let mut b1 = unsafe { vld1q_u8(p.add(1)) };
        let mut b2 = unsafe { vld1q_u8(p.add(2)) };
        let mut b3 = unsafe { vld1q_u8(p.add(3)) };
        let mut b4 = unsafe { vld1q_u8(p.add(4)) };
        let mut b5 = unsafe { vld1q_u8(p.add(5)) };
        let mut b6 = unsafe { vld1q_u8(p.add(6)) };
        let mut b7 = unsafe { vld1q_u8(p.add(7)) };
        macro_rules! round8 {
            ($k:expr) => {
                b0 = vaesmcq_u8(vaeseq_u8(b0, $k));
                b1 = vaesmcq_u8(vaeseq_u8(b1, $k));
                b2 = vaesmcq_u8(vaeseq_u8(b2, $k));
                b3 = vaesmcq_u8(vaeseq_u8(b3, $k));
                b4 = vaesmcq_u8(vaeseq_u8(b4, $k));
                b5 = vaesmcq_u8(vaeseq_u8(b5, $k));
                b6 = vaesmcq_u8(vaeseq_u8(b6, $k));
                b7 = vaesmcq_u8(vaeseq_u8(b7, $k));
            };
        }
        round8!(k0);
        round8!(k1);
        round8!(k2);
        round8!(k3);
        round8!(k4);
        round8!(k5);
        round8!(k6);
        round8!(k7);
        round8!(k8);
        b0 = veorq_u8(vaeseq_u8(b0, k9), k10);
        b1 = veorq_u8(vaeseq_u8(b1, k9), k10);
        b2 = veorq_u8(vaeseq_u8(b2, k9), k10);
        b3 = veorq_u8(vaeseq_u8(b3, k9), k10);
        b4 = veorq_u8(vaeseq_u8(b4, k9), k10);
        b5 = veorq_u8(vaeseq_u8(b5, k9), k10);
        b6 = veorq_u8(vaeseq_u8(b6, k9), k10);
        b7 = veorq_u8(vaeseq_u8(b7, k9), k10);

        chunk[0] ^= vgetq_lane_u8::<0>(b0);
        chunk[1] ^= vgetq_lane_u8::<0>(b1);
        chunk[2] ^= vgetq_lane_u8::<0>(b2);
        chunk[3] ^= vgetq_lane_u8::<0>(b3);
        chunk[4] ^= vgetq_lane_u8::<0>(b4);
        chunk[5] ^= vgetq_lane_u8::<0>(b5);
        chunk[6] ^= vgetq_lane_u8::<0>(b6);
        chunk[7] ^= vgetq_lane_u8::<0>(b7);
        window.copy_within(8..24, 0);
    }

    let mut pos = 0usize;
    for b in tail.iter_mut() {
        let mut s = unsafe { vld1q_u8(window.as_ptr().add(pos)) };
        s = vaesmcq_u8(vaeseq_u8(s, k0));
        s = vaesmcq_u8(vaeseq_u8(s, k1));
        s = vaesmcq_u8(vaeseq_u8(s, k2));
        s = vaesmcq_u8(vaeseq_u8(s, k3));
        s = vaesmcq_u8(vaeseq_u8(s, k4));
        s = vaesmcq_u8(vaeseq_u8(s, k5));
        s = vaesmcq_u8(vaeseq_u8(s, k6));
        s = vaesmcq_u8(vaeseq_u8(s, k7));
        s = vaesmcq_u8(vaeseq_u8(s, k8));
        s = veorq_u8(vaeseq_u8(s, k9), k10);
        let inp = *b;
        *b = inp ^ vgetq_lane_u8::<0>(s);
        window[pos + 16] = inp;
        pos += 1;
    }
    iv.copy_from_slice(&window[pos..pos + 16]);
}

impl BlockCipher for Aes {
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let input = *block;
        // SAFETY: both are 16-byte arrays and the key schedule is initialised.
        unsafe { aws_lc_sys::AES_encrypt(input.as_ptr(), block.as_mut_ptr(), &self.aws) }
    }

    fn cfb8_apply(&self, iv: &mut [u8; 16], data: &mut [u8], encrypt: bool) {
        if data.is_empty() {
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("aes") {
            // SAFETY: runtime-checked AES-NI support; rk has 11 valid round keys.
            unsafe {
                if encrypt {
                    cfb8_encrypt_aesni(&self.rk, iv, data);
                } else {
                    cfb8_decrypt_aesni_8way(&self.rk, iv, data);
                }
            }
            return;
        }
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes") {
            // SAFETY: runtime-checked ARMv8-AES support; rk has 11 valid round keys.
            unsafe {
                if encrypt {
                    cfb8_encrypt_arm_aes(&self.rk, iv, data);
                } else {
                    cfb8_decrypt_arm_aes_8way(&self.rk, iv, data);
                }
            }
            return;
        }

        let mut window = [0u8; 32];
        window[..16].copy_from_slice(iv);
        let mut pos = 0usize;
        let mut block = [0u8; 16];
        if encrypt {
            for b in data.iter_mut() {
                // SAFETY: pos <= 15 so window[pos..pos+16] is a valid 16-byte slice,
                // block is 16 bytes, and self.aws is an initialised AES_KEY schedule.
                unsafe {
                    aws_lc_sys::AES_encrypt(
                        window.as_ptr().add(pos),
                        block.as_mut_ptr(),
                        &self.aws,
                    );
                }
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
                // SAFETY: pos <= 15 so window[pos..pos+16] is a valid 16-byte slice,
                // block is 16 bytes, and self.aws is an initialised AES_KEY schedule.
                unsafe {
                    aws_lc_sys::AES_encrypt(
                        window.as_ptr().add(pos),
                        block.as_mut_ptr(),
                        &self.aws,
                    );
                }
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

struct Gcm(LessSafeKey);

impl Aead for Gcm {
    fn seal(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) {
        let nonce = Nonce::assume_unique_for_key(*nonce);
        self.0
            .seal_in_place_append_tag(nonce, Aad::empty(), buf)
            .expect("AES-GCM seals any length a datagram has");
    }

    fn open(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> bool {
        let nonce = Nonce::assume_unique_for_key(*nonce);
        match self.0.open_in_place(nonce, Aad::empty(), buf) {
            Ok(plain) => {
                let len = plain.len();
                buf.truncate(len);
                true
            }
            Err(_) => false,
        }
    }

    fn seal_slice(&self, nonce: &[u8; 12], in_out: &mut [u8]) -> [u8; 16] {
        let nonce = Nonce::assume_unique_for_key(*nonce);
        let tag = self
            .0
            .seal_in_place_separate_tag(nonce, Aad::empty(), in_out)
            .expect("AES-GCM seals any length a datagram has");
        tag.as_ref().try_into().expect("AES-GCM tag is 16 bytes")
    }

    fn open_slice(&self, nonce: &[u8; 12], in_out: &mut [u8]) -> Option<usize> {
        if in_out.len() < 16 {
            return None;
        }
        let nonce = Nonce::assume_unique_for_key(*nonce);
        let plain = self.0.open_in_place(nonce, Aad::empty(), in_out).ok()?;
        Some(plain.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // FIPS-197 C.1 and the empty-input SHA-256.
    #[test]
    fn known_answers() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let mut block: [u8; 16] = std::array::from_fn(|i| (i as u8) * 0x11);
        CRYPTO.aes128(&key).encrypt_block(&mut block);
        assert_eq!(
            block,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
        assert_eq!(CRYPTO.sha256(&[b"", b""])[..4], [0xe3, 0xb0, 0xc4, 0x42]);
        assert_eq!(CRYPTO.sha256(&[b""])[..4], [0xe3, 0xb0, 0xc4, 0x42]);
        let gcm = CRYPTO.aes128_gcm(&key);
        let mut buf = b"datagram".to_vec();
        gcm.seal(&[7; 12], &mut buf);
        assert_eq!(buf.len(), 8 + 16);
        let mut slice_buf = [0u8; 8 + 16];
        slice_buf[..8].copy_from_slice(b"datagram");
        let tag = gcm.seal_slice(&[7; 12], &mut slice_buf[..8]);
        slice_buf[8..].copy_from_slice(&tag);
        assert_eq!(slice_buf.as_slice(), buf.as_slice());
        assert_eq!(gcm.open_slice(&[7; 12], &mut slice_buf), Some(8));
        assert_eq!(&slice_buf[..8], b"datagram");
        assert!(gcm.open(&[7; 12], &mut buf));
        assert_eq!(buf, b"datagram");
    }

    #[test]
    fn cfb8_matches_aws_lc_reference_across_chunk_boundaries() {
        let key: [u8; 16] = std::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ 0x5a);
        let init_iv: [u8; 16] = std::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0xa5);
        let plain: Vec<u8> = (0..1500usize)
            .map(|i| ((i as u8).wrapping_mul(7)).wrapping_add(3))
            .collect();

        // Reference via aws_lc_sys::AES_cfb8_encrypt
        let mut aes_key = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        let rc =
            unsafe { aws_lc_sys::AES_set_encrypt_key(key.as_ptr(), 128, aes_key.as_mut_ptr()) };
        assert_eq!(rc, 0);
        let aes_key = unsafe { aes_key.assume_init() };
        let mut expected_ct = vec![0u8; plain.len()];
        let mut ref_iv = init_iv;
        let mut num = 0i32;
        unsafe {
            aws_lc_sys::AES_cfb8_encrypt(
                plain.as_ptr(),
                expected_ct.as_mut_ptr(),
                plain.len(),
                &aes_key,
                ref_iv.as_mut_ptr(),
                &mut num,
                aws_lc_sys::AES_ENCRYPT,
            );
        }

        // Single-shot and multi-chunk encryption & decryption via Aes::cfb8_apply
        let cipher = CRYPTO.aes128(&key);
        for chunk_sizes in [
            vec![0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 31, 32, 33, 64, 127, 1113],
            vec![plain.len()],
            vec![1; plain.len()],
            vec![8; plain.len() / 8 + 1],
        ] {
            let mut ct = plain.clone();
            let mut enc_iv = init_iv;
            let mut off = 0;
            for sz in &chunk_sizes {
                let end = (off + sz).min(ct.len());
                cipher.cfb8_apply(&mut enc_iv, &mut ct[off..end], true);
                off = end;
            }
            assert_eq!(off, ct.len());
            assert_eq!(ct, expected_ct);
            assert_eq!(enc_iv, ref_iv);

            let mut pt = ct.clone();
            let mut dec_iv = init_iv;
            let mut off = 0;
            for sz in &chunk_sizes {
                let end = (off + sz).min(pt.len());
                cipher.cfb8_apply(&mut dec_iv, &mut pt[off..end], false);
                off = end;
            }
            assert_eq!(pt, plain);
            assert_eq!(dec_iv, ref_iv);
        }
    }
}
