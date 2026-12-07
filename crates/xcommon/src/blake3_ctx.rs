//! BLAKE3 key derivation over a byte context, byte-for-byte Go-compatible.
//!
//! Go's VLESS Encryption calls `blake3.DeriveKey(out, string(ctx), key)` where
//! `ctx` is raw bytes (an IV, a public key, a whole record) reinterpreted as a
//! Go string. The Rust `blake3` crate types the context as `&str`, so it
//! cannot express a non-UTF-8 context. This module is a portable BLAKE3 tree
//! hash (the reference `compress` plus the lazy-merge chunk tree) that takes
//! the context as bytes. For every valid UTF-8 context the output equals
//! `blake3::derive_key`; the tests check that across chunk-boundary lengths.
//!
//! The material stage is also provided ([`derive_key`]) for callers without
//! the `blake3` crate; callers that have it may combine [`context_key`] with
//! `blake3::Hasher::new_from_context_key` instead and get its SIMD backend.

const CHUNK_LEN: usize = 1024;
const BLOCK_LEN: usize = 64;
const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];
const CHUNK_START: u8 = 1;
const CHUNK_END: u8 = 1 << 1;
const PARENT: u8 = 1 << 2;
const ROOT: u8 = 1 << 3;
const DERIVE_KEY_CONTEXT: u8 = 1 << 5;
const DERIVE_KEY_MATERIAL: u8 = 1 << 6;

/// BLAKE3 of `ctx` in `DERIVE_KEY_CONTEXT` mode: the context key that
/// `blake3::hazmat::hash_derive_key_context` returns for a `&str`, but over
/// arbitrary bytes.
pub fn context_key(ctx: &[u8]) -> [u8; 32] {
    hash(IV, ctx, DERIVE_KEY_CONTEXT)
}

/// Go's `blake3.DeriveKey(out[:32], string(ctx), material)` for a byte
/// context; equal to `blake3::derive_key` whenever `ctx` is UTF-8.
pub fn derive_key(ctx: &[u8], material: &[u8]) -> [u8; 32] {
    let key = context_key(ctx);
    let mut words = [0u32; 8];
    for (w, b) in words.iter_mut().zip(key.as_chunks::<4>().0.iter()) {
        *w = u32::from_le_bytes(*b);
    }
    hash(words, material, DERIVE_KEY_MATERIAL)
}

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], msg: &[u32; 16], round: usize) {
    let s = MSG_SCHEDULE[round];
    g(state, 0, 4, 8, 12, msg[s[0]], msg[s[1]]);
    g(state, 1, 5, 9, 13, msg[s[2]], msg[s[3]]);
    g(state, 2, 6, 10, 14, msg[s[4]], msg[s[5]]);
    g(state, 3, 7, 11, 15, msg[s[6]], msg[s[7]]);
    g(state, 0, 5, 10, 15, msg[s[8]], msg[s[9]]);
    g(state, 1, 6, 11, 12, msg[s[10]], msg[s[11]]);
    g(state, 2, 7, 8, 13, msg[s[12]], msg[s[13]]);
    g(state, 3, 4, 9, 14, msg[s[14]], msg[s[15]]);
}

/// The reference `compress_in_place`: the first eight output words.
fn compress(cv: [u32; 8], block: &[u8; 64], counter: u64, block_len: u8, flags: u8) -> [u32; 8] {
    let mut words = [0u32; 16];
    for (w, b) in words.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
        *w = u32::from_le_bytes(*b);
    }
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        u32::from(block_len),
        u32::from(flags),
    ];
    for r in 0..7 {
        round(&mut state, &words, r);
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = state[i] ^ state[i + 8];
    }
    out
}

/// One tree node: its final compress parameters (the reference `Output`).
struct Node {
    cv: [u32; 8],
    block: [u8; 64],
    block_len: u8,
    counter: u64,
    flags: u8,
}

impl Node {
    fn chaining_value(&self) -> [u32; 8] {
        compress(
            self.cv,
            &self.block,
            self.counter,
            self.block_len,
            self.flags,
        )
    }

    fn root_bytes(&self) -> [u8; 32] {
        let words = compress(
            self.cv,
            &self.block,
            self.counter,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = [0u8; 32];
        for (b, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words.iter()) {
            *b = word.to_le_bytes();
        }
        out
    }
}

/// The chunk node for `chunk` at `counter`: every block but the last is
/// compressed into the CV; the last stays buffered (CHUNK_END). An empty
/// chunk is a single zero-length block.
fn chunk_node(key: [u32; 8], chunk: &[u8], counter: u64, mode: u8) -> Node {
    let mut cv = key;
    let blocks = chunk.len().div_ceil(BLOCK_LEN).max(1);
    let buffered = blocks - 1;
    for i in 0..buffered {
        let mut block = [0u8; BLOCK_LEN];
        block.copy_from_slice(&chunk[i * BLOCK_LEN..(i + 1) * BLOCK_LEN]);
        let flags = mode | if i == 0 { CHUNK_START } else { 0 };
        cv = compress(cv, &block, counter, BLOCK_LEN as u8, flags);
    }
    let mut block = [0u8; BLOCK_LEN];
    let tail = &chunk[buffered * BLOCK_LEN..];
    block[..tail.len()].copy_from_slice(tail);
    Node {
        cv,
        block,
        block_len: tail.len() as u8,
        counter,
        flags: mode | CHUNK_END | if buffered == 0 { CHUNK_START } else { 0 },
    }
}

fn parent_node(key: [u32; 8], left: [u32; 8], right: [u32; 8], mode: u8) -> Node {
    let mut block = [0u8; 64];
    for (b, word) in block
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(left.iter().chain(right.iter()))
    {
        *b = word.to_le_bytes();
    }
    Node {
        cv: key,
        block,
        block_len: 64,
        counter: 0,
        flags: mode | PARENT,
    }
}

/// The 32-byte BLAKE3 root of `input` under `key` with `mode` flags set on
/// every node.
fn hash(key: [u32; 8], input: &[u8], mode: u8) -> [u8; 32] {
    // Completed subtrees, as chaining values; the newest chunk node is kept
    // apart because it may turn out to be the root.
    let mut stack: Vec<[u32; 8]> = Vec::new();
    let chunk_count = input.len().div_ceil(CHUNK_LEN).max(1);
    for i in 0..chunk_count - 1 {
        let chunk = &input[i * CHUNK_LEN..(i + 1) * CHUNK_LEN];
        let mut cv = chunk_node(key, chunk, i as u64, mode).chaining_value();
        // Lazy merge: after chunk n (1-based), fold while n is even, which
        // gives the reference tree shape.
        let mut total = i as u64 + 1;
        while total.is_multiple_of(2) {
            let left = stack.pop().expect("a subtree to merge");
            cv = parent_node(key, left, cv, mode).chaining_value();
            total >>= 1;
        }
        stack.push(cv);
    }
    let last = chunk_count - 1;
    let mut node = chunk_node(key, &input[last * CHUNK_LEN..], last as u64, mode);
    while let Some(left) = stack.pop() {
        node = parent_node(key, left, node.chaining_value(), mode);
    }
    node.root_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// Every chunk-boundary length and tree depth must match the crate on
    /// UTF-8 contexts, for both the context and the material stage.
    #[test]
    fn matches_blake3_crate_on_utf8_contexts() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        for len in [
            0usize, 1, 63, 64, 65, 127, 1023, 1024, 1025, 1087, 2047, 2048, 2049, 3000, 4096,
            7168,  // 7 chunks: popcount 3
            8192,  // 8 chunks: a perfect tree
            15360, // 15 chunks: popcount 4
            16645, // VLESS rekey context: 5-byte header + a max-size record
        ] {
            let ctx: String = (0..len)
                .map(|_| ((xorshift(&mut rng) % 95) as u8 + 32) as char)
                .collect();
            for material_len in [0usize, 6, 64, 96, 1025, 3000] {
                let material: Vec<u8> = (0..material_len)
                    .map(|_| xorshift(&mut rng) as u8)
                    .collect();
                assert_eq!(
                    derive_key(ctx.as_bytes(), &material),
                    blake3::derive_key(&ctx, &material),
                    "context {len}, material {material_len}"
                );
            }
            let mut hasher = blake3::Hasher::new_derive_key(&ctx);
            hasher.update(b"m");
            let mut via_key = {
                use blake3::hazmat::HasherExt;
                blake3::Hasher::new_from_context_key(&context_key(ctx.as_bytes()))
            };
            via_key.update(b"m");
            assert_eq!(hasher.finalize(), via_key.finalize(), "context key {len}");
        }
    }

    #[test]
    fn binary_contexts_are_accepted_and_distinct() {
        let a = derive_key(&[0xFF; 32], b"key");
        let b = derive_key(&[0xFE; 32], b"key");
        assert_ne!(a, b);
        assert_eq!(a, derive_key(&[0xFF; 32], b"key"));
        let big = vec![0x80u8; 16 * 1024 + 7];
        assert_ne!(derive_key(&big, b"key"), a);
    }
}
