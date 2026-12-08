//! aws-lc behind the crypto seam of the `finalmask` code shared with crust.

use std::sync::Arc;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{Context, SHA256};
use xcommon::finalmask::{Aead, BlockCipher, Crypto, CryptoRef};

#[derive(Debug)]
pub struct AwsLc;

pub static CRYPTO: CryptoRef = &AwsLc;

impl Crypto for AwsLc {
    fn fill(&self, buf: &mut [u8]) {
        // A failed generator leaves zeros; masks are obfuscation, not secrecy.
        let _ = aws_lc_rs::rand::fill(buf);
    }

    fn sha256(&self, parts: &[&[u8]]) -> [u8; 32] {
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
        // SAFETY: AES_set_encrypt_key succeeded and initialised the schedule.
        Box::new(Aes(unsafe { aes_key.assume_init() }))
    }

    fn aes128_gcm(&self, key: &[u8; 16]) -> Arc<dyn Aead> {
        let unbound = UnboundKey::new(&AES_128_GCM, key).expect("a 16-byte AES-128 key");
        Arc::new(Gcm(LessSafeKey::new(unbound)))
    }
}

struct Aes(aws_lc_sys::AES_KEY);

// SAFETY: AES_KEY is plain POD key schedule bytes with no interior mutability or thread affinity.
unsafe impl Send for Aes {}
unsafe impl Sync for Aes {}

impl BlockCipher for Aes {
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let input = *block;
        // SAFETY: both are 16-byte arrays and the key schedule is initialised.
        unsafe { aws_lc_sys::AES_encrypt(input.as_ptr(), block.as_mut_ptr(), &self.0) }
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
        let gcm = CRYPTO.aes128_gcm(&key);
        let mut buf = b"datagram".to_vec();
        gcm.seal(&[7; 12], &mut buf);
        assert_eq!(buf.len(), 8 + 16);
        assert!(gcm.open(&[7; 12], &mut buf));
        assert_eq!(buf, b"datagram");
    }
}
