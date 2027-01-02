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

#[inline(always)]
fn round<const R: usize>(state: &mut [u32; 16], msg: &[u32; 16]) {
    let s = MSG_SCHEDULE[R];
    g(state, 0, 4, 8, 12, msg[s[0]], msg[s[1]]);
    g(state, 1, 5, 9, 13, msg[s[2]], msg[s[3]]);
    g(state, 2, 6, 10, 14, msg[s[4]], msg[s[5]]);
    g(state, 3, 7, 11, 15, msg[s[6]], msg[s[7]]);
    g(state, 0, 5, 10, 15, msg[s[8]], msg[s[9]]);
    g(state, 1, 6, 11, 12, msg[s[10]], msg[s[11]]);
    g(state, 2, 7, 8, 13, msg[s[12]], msg[s[13]]);
    g(state, 3, 4, 9, 14, msg[s[14]], msg[s[15]]);
}

#[inline(always)]
fn block_to_words(block: &[u8; 64]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (w, b) in words.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
        *w = u32::from_le_bytes(*b);
    }
    words
}

/// The reference `compress_in_place` over pre-decoded message words: returns
/// the first eight output words.
fn compress_words(
    cv: [u32; 8],
    words: &[u32; 16],
    counter: u64,
    block_len: u8,
    flags: u8,
) -> [u32; 8] {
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
    round::<0>(&mut state, words);
    round::<1>(&mut state, words);
    round::<2>(&mut state, words);
    round::<3>(&mut state, words);
    round::<4>(&mut state, words);
    round::<5>(&mut state, words);
    round::<6>(&mut state, words);
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = state[i] ^ state[i + 8];
    }
    out
}

/// The reference `compress_in_place`: the first eight output words.
#[inline]
fn compress(cv: [u32; 8], block: &[u8; 64], counter: u64, block_len: u8, flags: u8) -> [u32; 8] {
    let words = block_to_words(block);
    compress_words(cv, &words, counter, block_len, flags)
}

/// One tree node: its final compress parameters (the reference `Output`).
struct Node {
    cv: [u32; 8],
    words: [u32; 16],
    block_len: u8,
    counter: u64,
    flags: u8,
}

impl Node {
    fn chaining_value(&self) -> [u32; 8] {
        compress_words(
            self.cv,
            &self.words,
            self.counter,
            self.block_len,
            self.flags,
        )
    }

    fn root_bytes(&self) -> [u8; 32] {
        let words = compress_words(
            self.cv,
            &self.words,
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

/// Chaining value of a full `CHUNK_LEN`-byte non-root chunk at `counter`,
/// borrowing each 64-byte block directly without copying.
fn chunk_chaining_value(
    key: [u32; 8],
    chunk: &[u8; CHUNK_LEN],
    counter: u64,
    mode: u8,
) -> [u32; 8] {
    let mut cv = key;
    let (blocks, _) = chunk.as_chunks::<BLOCK_LEN>();
    let last = blocks.len() - 1;
    for (i, block) in blocks.iter().enumerate() {
        let mut flags = mode;
        if i == 0 {
            flags |= CHUNK_START;
        }
        if i == last {
            flags |= CHUNK_END;
        }
        cv = compress(cv, block, counter, BLOCK_LEN as u8, flags);
    }
    cv
}

/// The chunk node for `chunk` at `counter`: every block but the last is
/// compressed directly from `&[u8; 64]` into the CV; the last stays buffered
/// (CHUNK_END). An empty chunk is a single zero-length block.
fn chunk_node(key: [u32; 8], chunk: &[u8], counter: u64, mode: u8) -> Node {
    let mut cv = key;
    let blocks = chunk.len().div_ceil(BLOCK_LEN).max(1);
    let buffered = blocks - 1;
    let (full_blocks, _) = chunk[..buffered * BLOCK_LEN].as_chunks::<BLOCK_LEN>();
    for (i, block) in full_blocks.iter().enumerate() {
        let flags = mode | if i == 0 { CHUNK_START } else { 0 };
        cv = compress(cv, block, counter, BLOCK_LEN as u8, flags);
    }
    let tail = &chunk[buffered * BLOCK_LEN..];
    let words = if let Ok(full_tail) = <&[u8; BLOCK_LEN]>::try_from(tail) {
        block_to_words(full_tail)
    } else {
        let mut block = [0u8; BLOCK_LEN];
        block[..tail.len()].copy_from_slice(tail);
        block_to_words(&block)
    };
    Node {
        cv,
        words,
        block_len: tail.len() as u8,
        counter,
        flags: mode | CHUNK_END | if buffered == 0 { CHUNK_START } else { 0 },
    }
}

fn parent_node(key: [u32; 8], left: [u32; 8], right: [u32; 8], mode: u8) -> Node {
    let words = [
        left[0], left[1], left[2], left[3], left[4], left[5], left[6], left[7], right[0], right[1],
        right[2], right[3], right[4], right[5], right[6], right[7],
    ];
    Node {
        cv: key,
        words,
        block_len: 64,
        counter: 0,
        flags: mode | PARENT,
    }
}

#[inline(always)]
fn g4(
    state: &mut [[u32; 4]; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    x: [u32; 4],
    y: [u32; 4],
) {
    for lane in 0..4 {
        state[a][lane] = state[a][lane]
            .wrapping_add(state[b][lane])
            .wrapping_add(x[lane]);
        state[d][lane] = (state[d][lane] ^ state[a][lane]).rotate_right(16);
        state[c][lane] = state[c][lane].wrapping_add(state[d][lane]);
        state[b][lane] = (state[b][lane] ^ state[c][lane]).rotate_right(12);
        state[a][lane] = state[a][lane]
            .wrapping_add(state[b][lane])
            .wrapping_add(y[lane]);
        state[d][lane] = (state[d][lane] ^ state[a][lane]).rotate_right(8);
        state[c][lane] = state[c][lane].wrapping_add(state[d][lane]);
        state[b][lane] = (state[b][lane] ^ state[c][lane]).rotate_right(7);
    }
}

#[inline(always)]
fn round4<const R: usize>(state: &mut [[u32; 4]; 16], msg: &[[u32; 4]; 16]) {
    let s = MSG_SCHEDULE[R];
    g4(state, 0, 4, 8, 12, msg[s[0]], msg[s[1]]);
    g4(state, 1, 5, 9, 13, msg[s[2]], msg[s[3]]);
    g4(state, 2, 6, 10, 14, msg[s[4]], msg[s[5]]);
    g4(state, 3, 7, 11, 15, msg[s[6]], msg[s[7]]);
    g4(state, 0, 5, 10, 15, msg[s[8]], msg[s[9]]);
    g4(state, 1, 6, 11, 12, msg[s[10]], msg[s[11]]);
    g4(state, 2, 7, 8, 13, msg[s[12]], msg[s[13]]);
    g4(state, 3, 4, 9, 14, msg[s[14]], msg[s[15]]);
}

/// 4-way transposed compression of four consecutive full `CHUNK_LEN`-byte
/// chunks starting at `counter`, auto-vectorizing cleanly to 128-bit SIMD
/// (SSE2/NEON) in 100% safe Rust.
fn compress_4chunks(
    key: [u32; 8],
    chunks: &[[u8; CHUNK_LEN]; 4],
    counter: u64,
    mode: u8,
) -> [[u32; 8]; 4] {
    let mut cvs = [[0u32; 4]; 8];
    for w in 0..8 {
        cvs[w] = [key[w]; 4];
    }
    let counters_lo = [
        counter as u32,
        (counter + 1) as u32,
        (counter + 2) as u32,
        (counter + 3) as u32,
    ];
    let counters_hi = [
        (counter >> 32) as u32,
        ((counter + 1) >> 32) as u32,
        ((counter + 2) >> 32) as u32,
        ((counter + 3) >> 32) as u32,
    ];
    let b0 = chunks[0].as_chunks::<BLOCK_LEN>().0;
    let b1 = chunks[1].as_chunks::<BLOCK_LEN>().0;
    let b2 = chunks[2].as_chunks::<BLOCK_LEN>().0;
    let b3 = chunks[3].as_chunks::<BLOCK_LEN>().0;
    let last = b0.len() - 1;
    for blk in 0..=last {
        let mut flags = mode;
        if blk == 0 {
            flags |= CHUNK_START;
        }
        if blk == last {
            flags |= CHUNK_END;
        }
        let w0 = block_to_words(&b0[blk]);
        let w1 = block_to_words(&b1[blk]);
        let w2 = block_to_words(&b2[blk]);
        let w3 = block_to_words(&b3[blk]);
        let mut msg = [[0u32; 4]; 16];
        for i in 0..16 {
            msg[i] = [w0[i], w1[i], w2[i], w3[i]];
        }
        let mut state = [
            cvs[0],
            cvs[1],
            cvs[2],
            cvs[3],
            cvs[4],
            cvs[5],
            cvs[6],
            cvs[7],
            [IV[0]; 4],
            [IV[1]; 4],
            [IV[2]; 4],
            [IV[3]; 4],
            counters_lo,
            counters_hi,
            [BLOCK_LEN as u32; 4],
            [u32::from(flags); 4],
        ];
        round4::<0>(&mut state, &msg);
        round4::<1>(&mut state, &msg);
        round4::<2>(&mut state, &msg);
        round4::<3>(&mut state, &msg);
        round4::<4>(&mut state, &msg);
        round4::<5>(&mut state, &msg);
        round4::<6>(&mut state, &msg);
        for w in 0..8 {
            for lane in 0..4 {
                cvs[w][lane] = state[w][lane] ^ state[w + 8][lane];
            }
        }
    }
    let mut out = [[0u32; 8]; 4];
    for lane in 0..4 {
        for w in 0..8 {
            out[lane][w] = cvs[w][lane];
        }
    }
    out
}

/// The 32-byte BLAKE3 root of `input` under `key` with `mode` flags set on
/// every node.
fn hash(key: [u32; 8], input: &[u8], mode: u8) -> [u8; 32] {
    // Fast path: single-chunk inputs (up to 1024 bytes) avoid zero-initializing
    // the 1,728-byte Merkle stack.
    if input.len() <= CHUNK_LEN {
        return chunk_node(key, input, 0, mode).root_bytes();
    }
    // Completed subtrees, as chaining values; the newest chunk node is kept
    // apart because it may turn out to be the root. BLAKE3 supports up to
    // 2^54 chunks (2^64 bytes), so at most 54 subtree CVs are ever live.
    let mut stack = [[0u32; 8]; 54];
    let mut stack_len = 0usize;
    let chunk_count = input.len().div_ceil(CHUNK_LEN);
    let (full_chunks, _) = input[..(chunk_count - 1) * CHUNK_LEN].as_chunks::<CHUNK_LEN>();

    let mut push_cv = |mut cv: [u32; 8], chunk_idx: u64| {
        // Lazy merge: after chunk n (1-based), fold while n is even, which
        // gives the reference tree shape.
        let mut total = chunk_idx + 1;
        while total.is_multiple_of(2) {
            stack_len -= 1;
            let left = stack[stack_len];
            cv = parent_node(key, left, cv, mode).chaining_value();
            total >>= 1;
        }
        stack[stack_len] = cv;
        stack_len += 1;
    };

    let (groups4, rem_chunks) = full_chunks.as_chunks::<4>();
    let mut chunk_idx = 0u64;
    for group in groups4 {
        let cvs = compress_4chunks(key, group, chunk_idx, mode);
        for cv in cvs {
            push_cv(cv, chunk_idx);
            chunk_idx += 1;
        }
    }
    for chunk in rem_chunks {
        let cv = chunk_chaining_value(key, chunk, chunk_idx, mode);
        push_cv(cv, chunk_idx);
        chunk_idx += 1;
    }
    let last = chunk_count - 1;
    let mut node = chunk_node(key, &input[last * CHUNK_LEN..], last as u64, mode);
    while stack_len > 0 {
        stack_len -= 1;
        let left = stack[stack_len];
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
            0usize,
            1,
            63,
            64,
            65,
            127,
            1023,
            1024,
            1025,
            1087,
            2047,
            2048,
            2049,
            3000,
            4096,
            4097,           // 4 full chunks + 1 byte tail (exercises compress_4chunks + partial)
            5120,           // 5 full chunks (exercises compress_4chunks + 1 remainder)
            7168,           // 7 chunks: popcount 3
            8192,           // 8 chunks: a perfect tree
            9216,           // 9 chunks
            15360,          // 15 chunks: popcount 4
            16384,          // 16 chunks
            16645,          // VLESS rekey context: 5-byte header + a max-size record
            65 * 1024 + 13, // 66 chunks: deeper Merkle stack + partial tail
            131_072,        // 128 chunks: exact depth-7 perfect binary tree
        ] {
            let ctx: String = (0..len)
                .map(|_| ((xorshift(&mut rng) % 95) as u8 + 32) as char)
                .collect();
            for material_len in [
                0usize,
                1,
                6,
                63,
                64,
                65,
                96,
                1024,
                1025,
                3000,
                65 * 1024 + 7,
            ] {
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
