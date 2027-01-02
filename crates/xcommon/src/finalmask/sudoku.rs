//! Xray 26.11.9 `sudoku` finalmask (TCP bidirectional & UDP per-datagram).
//! Moved here from xrust `prototype/src/finalmask/sudoku.rs`.
//!
//! Wire format matches Go Xray-core `transport/internet/finalmask/sudoku`:
//! - 288 valid 4x4 Sudoku grids, each with uniquely decodable 4-clue subsets (`C(16,4) = 1820`).
//! - Password derives a deterministic bijection from byte `0..=255` to a 4x4 grid.
//! - Three byte layouts:
//!   - `prefer_entropy` (default / `"entropy"`): 6-bit group packed into bits avoiding `0x90`, padding in `0x10..0x17 | 0x80..0x87`, padMarker `0x80`.
//!   - `prefer_ascii` (`"ascii"`): printable ASCII `0x40..0x7e` (with `0x7f -> '\n'`), padding in `0x20..0x3f`, padMarker `0x3f`.
//!   - `customTable` / `customTables`: 8-char `x`/`p`/`v` bitmask pattern (2 `x`, 2 `p`, 4 `v`).
//! - TCP uses classic 4-hint Sudoku encoding on uplink (client -> server) and 6-bit packed
//!   encoding on downlink (server -> client), matching `newPackedDirectionalConn`.
//! - UDP uses classic 4-hint Sudoku encoding per datagram, restarting `table_index = 0`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use serde::Deserialize;

use super::{CryptoRef, Error, Result};

const INVALID_GROUP: u8 = 0xFF;

thread_local! {
    /// Per-thread `FastRng` for UDP Sudoku obfuscation, lazily seeded once
    /// from `CryptoRef` to avoid a per-datagram CSPRNG reseed while keeping
    /// per-thread independence.
    static UDP_RNG: RefCell<Option<FastRng>> = const { RefCell::new(None) };
}

/// Fast non-cryptographic PRNG (Xoshiro256++) seeded from `CryptoRef` once per
/// TCP connection or UDP datagram. Used exclusively for obfuscation padding and
/// clue/permutation selection — never for cryptographic keys or nonces.
#[derive(Clone, Debug)]
struct FastRng([u64; 4]);

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl FastRng {
    fn from_crypto(c: CryptoRef) -> Self {
        let mut seed = [0u8; 16];
        c.fill(&mut seed);
        let mut s0 = u64::from_le_bytes(seed[0..8].try_into().unwrap());
        let mut s1 = u64::from_le_bytes(seed[8..16].try_into().unwrap());
        let mut state = [
            splitmix64(&mut s0),
            splitmix64(&mut s1),
            splitmix64(&mut s0),
            splitmix64(&mut s1),
        ];
        if state == [0; 4] {
            state[0] = 0x9e37_79b9_7f4a_7c15;
        }
        Self(state)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let result = self.0[0]
            .wrapping_add(self.0[3])
            .rotate_left(23)
            .wrapping_add(self.0[0]);
        let t = self.0[1] << 17;
        self.0[2] ^= self.0[0];
        self.0[3] ^= self.0[1];
        self.0[1] ^= self.0[2];
        self.0[0] ^= self.0[3];
        self.0[2] ^= t;
        self.0[3] = self.0[3].rotate_left(45);
        result
    }

    #[inline(always)]
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    #[inline(always)]
    fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        // Lemire's fast range reduction: zero hardware DIV instructions.
        ((u64::from(self.next_u32()) * (bound as u64)) >> 32) as usize
    }
}

/// Flat open-addressed multiplicative-hash table mapping sorted 4-clue 24-bit
/// group keys (`4 × 6` bits) to decoded plaintext bytes.
///
/// Each occupied slot packs `(key24 << 8) | u32::from(val)`. Because 4 clues
/// come from 4 distinct Sudoku positions, `key24` can never be `0xFF_FFFF`,
/// making `EMPTY = u32::MAX` disjoint from every valid 4-clue key while
/// halving table footprint (4 bytes/slot vs 8 bytes/slot) for 2x cache density.
#[derive(Debug)]
struct DecodeTable {
    slots: Box<[u32]>,
    mask: usize,
    shift: u32,
}

impl DecodeTable {
    const EMPTY: u32 = u32::MAX;

    fn with_expected(expected: usize) -> Self {
        let cap = expected.saturating_mul(2).max(16).next_power_of_two();
        let shift = 32 - cap.trailing_zeros();
        Self {
            slots: vec![Self::EMPTY; cap].into_boxed_slice(),
            mask: cap - 1,
            shift,
        }
    }

    #[inline(always)]
    fn hash(&self, key: u32) -> usize {
        (key.wrapping_mul(0x9E37_79B9) >> self.shift) as usize
    }

    fn insert(&mut self, key: u32, val: u8) -> Option<u8> {
        debug_assert!(key < 0x00FF_FFFF);
        let packed = (key << 8) | u32::from(val);
        let mut idx = self.hash(key);
        let mask = self.mask;
        loop {
            let slot = self.slots[idx];
            if slot == Self::EMPTY {
                self.slots[idx] = packed;
                return None;
            }
            if (slot >> 8) == key {
                self.slots[idx] = packed;
                return Some(slot as u8);
            }
            idx = (idx + 1) & mask;
        }
    }

    #[inline(always)]
    fn get(&self, key: u32) -> Option<u8> {
        let mut idx = self.hash(key);
        let mask = self.mask;
        loop {
            let slot = self.slots[idx];
            if (slot >> 8) == key {
                return Some(slot as u8);
            }
            if slot == Self::EMPTY {
                return None;
            }
            idx = (idx + 1) & mask;
        }
    }
}

#[inline(always)]
fn pack_group_key(a: [u8; 4]) -> u32 {
    (u32::from(a[0]) << 18) | (u32::from(a[1]) << 12) | (u32::from(a[2]) << 6) | u32::from(a[3])
}

#[inline]
fn pick_table(tables: &[SudokuTable], index: usize) -> &SudokuTable {
    if tables.len() == 1 {
        &tables[0]
    } else {
        &tables[index % tables.len()]
    }
}

const PERM4: [[usize; 4]; 24] = [
    [0, 1, 2, 3],
    [0, 1, 3, 2],
    [0, 2, 1, 3],
    [0, 2, 3, 1],
    [0, 3, 1, 2],
    [0, 3, 2, 1],
    [1, 0, 2, 3],
    [1, 0, 3, 2],
    [1, 2, 0, 3],
    [1, 2, 3, 0],
    [1, 3, 0, 2],
    [1, 3, 2, 0],
    [2, 0, 1, 3],
    [2, 0, 3, 1],
    [2, 1, 0, 3],
    [2, 1, 3, 0],
    [2, 3, 0, 1],
    [2, 3, 1, 0],
    [3, 0, 1, 2],
    [3, 0, 2, 1],
    [3, 1, 0, 2],
    [3, 1, 2, 0],
    [3, 2, 0, 1],
    [3, 2, 1, 0],
];

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SudokuSettings {
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ascii: String,
    #[serde(default)]
    pub custom_table: String,
    #[serde(default, rename = "custom_table")]
    pub legacy_custom_table: String,
    #[serde(default)]
    pub custom_tables: Vec<String>,
    #[serde(default, rename = "custom_tables")]
    pub legacy_custom_tables: Vec<String>,
    #[serde(default)]
    pub padding_min: u32,
    #[serde(default, rename = "padding_min")]
    pub legacy_padding_min: u32,
    #[serde(default)]
    pub padding_max: u32,
    #[serde(default, rename = "padding_max")]
    pub legacy_padding_max: u32,
}

#[derive(Clone, Debug)]
enum LayoutKind {
    Ascii,
    Entropy,
    Custom {
        x_mask: u8,
        p_bits: [u8; 2],
        v_bits: [u8; 4],
    },
}

#[derive(Clone, Debug)]
pub struct ByteLayout {
    encode_lut: [u8; 64],
    decode_lut: [u8; 256],
    pub pad_marker: u8,
    pub padding_pool: Vec<u8>,
    non_marker_padding: Vec<u8>,
}

impl ByteLayout {
    fn from_kind(kind: &LayoutKind, pad_marker: u8, padding_pool: Vec<u8>) -> Self {
        let mut encode_lut = [0u8; 64];
        let mut decode_lut = [INVALID_GROUP; 256];
        for g in 0u8..64 {
            let wire = match kind {
                LayoutKind::Ascii => {
                    let b = 0x40 | g;
                    if b == 0x7f {
                        b'\n'
                    } else {
                        b
                    }
                }
                LayoutKind::Entropy => ((g & 0x30) << 1) | (g & 0x0f),
                LayoutKind::Custom {
                    x_mask,
                    p_bits,
                    v_bits,
                } => {
                    let mut out = *x_mask;
                    let val = (g >> 4) & 0x03;
                    let pos = g & 0x0f;
                    if (val & 0x02) != 0 {
                        out |= 1 << p_bits[0];
                    }
                    if (val & 0x01) != 0 {
                        out |= 1 << p_bits[1];
                    }
                    for (i, &bit) in v_bits.iter().enumerate() {
                        if ((pos >> (3 - i)) & 0x01) == 1 {
                            out |= 1 << bit;
                        }
                    }
                    out
                }
            };
            encode_lut[g as usize] = wire;
            decode_lut[wire as usize] = g;
        }
        let non_marker_padding: Vec<u8> = if padding_pool.len() <= 1 {
            padding_pool.clone()
        } else {
            padding_pool
                .iter()
                .copied()
                .filter(|&b| b != pad_marker)
                .collect()
        };
        Self {
            encode_lut,
            decode_lut,
            pad_marker,
            padding_pool,
            non_marker_padding,
        }
    }

    #[inline(always)]
    pub fn is_hint(&self, b: u8) -> bool {
        self.decode_lut[b as usize] != INVALID_GROUP
    }

    #[inline(always)]
    pub fn encode_group(&self, group: u8) -> u8 {
        self.encode_lut[(group & 0x3f) as usize]
    }

    #[inline(always)]
    pub fn decode_group(&self, b: u8) -> Option<u8> {
        let g = self.decode_lut[b as usize];
        (g != INVALID_GROUP).then_some(g)
    }

    fn ascii() -> Self {
        let padding_pool: Vec<u8> = (0u8..32).map(|i| 0x20 + i).collect();
        Self::from_kind(&LayoutKind::Ascii, 0x3f, padding_pool)
    }

    fn entropy() -> Self {
        let mut padding_pool = Vec::with_capacity(16);
        for i in 0u8..8 {
            padding_pool.push(0x80 + i);
            padding_pool.push(0x10 + i);
        }
        Self::from_kind(&LayoutKind::Entropy, 0x80, padding_pool)
    }

    fn custom(pattern: &str) -> Result<Self> {
        let pattern = normalize_custom_table(pattern)?;
        let mut x_bits = Vec::with_capacity(2);
        let mut p_bits = Vec::with_capacity(2);
        let mut v_bits = Vec::with_capacity(4);
        for (i, ch) in pattern.chars().enumerate() {
            let bit = (7 - i) as u8;
            match ch {
                'x' => x_bits.push(bit),
                'p' => p_bits.push(bit),
                'v' => v_bits.push(bit),
                _ => unreachable!(),
            }
        }
        let x_mask = (1u8 << x_bits[0]) | (1u8 << x_bits[1]);
        let p_arr = [p_bits[0], p_bits[1]];
        let v_arr = [v_bits[0], v_bits[1], v_bits[2], v_bits[3]];

        let mut padding_set = HashSet::new();
        let mut padding = Vec::new();
        for &drop_bit in &x_bits {
            for val in 0u8..4 {
                for pos in 0u8..16 {
                    let mut out = x_mask & !(1 << drop_bit);
                    if (val & 0x02) != 0 {
                        out |= 1 << p_arr[0];
                    }
                    if (val & 0x01) != 0 {
                        out |= 1 << p_arr[1];
                    }
                    for (i, &bit) in v_arr.iter().enumerate() {
                        if ((pos >> (3 - i)) & 0x01) == 1 {
                            out |= 1 << bit;
                        }
                    }
                    if out.count_ones() >= 5 && padding_set.insert(out) {
                        padding.push(out);
                    }
                }
            }
        }
        padding.sort_unstable();
        ensure!(
            !padding.is_empty(),
            "customTable produced empty padding pool"
        );
        let pad_marker = padding[0];
        let kind = LayoutKind::Custom {
            x_mask,
            p_bits: p_arr,
            v_bits: v_arr,
        };
        Ok(Self::from_kind(&kind, pad_marker, padding))
    }
}

#[derive(Debug)]
pub struct SudokuTable {
    /// Contiguous flattened table of 4-hint tuples across all 256 byte values.
    encode_data: Box<[[u8; 4]]>,
    /// Start/end offsets into `encode_data` for each byte `b in 0..256`.
    encode_offsets: [u32; 257],
    decode: DecodeTable,
    pub layout: ByteLayout,
}

impl SudokuTable {
    #[inline(always)]
    fn encode_entries(&self, b: u8) -> &[[u8; 4]] {
        let idx = usize::from(b);
        let lo = self.encode_offsets[idx] as usize;
        let hi = self.encode_offsets[idx + 1] as usize;
        &self.encode_data[lo..hi]
    }
}

#[derive(Clone, Debug)]
pub struct SudokuConfig {
    pub tables: Arc<Vec<SudokuTable>>,
    pub padding_min: u32,
    pub padding_max: u32,
    crypto: CryptoRef,
}

fn normalize_ascii(mode: &str) -> Result<&'static str> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "" | "entropy" | "prefer_entropy" => Ok("prefer_entropy"),
        "ascii" | "prefer_ascii" => Ok("prefer_ascii"),
        other => bail!("invalid sudoku ascii mode: {other}"),
    }
}

fn normalize_custom_table(pattern: &str) -> Result<String> {
    let cleaned: String = pattern
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|&c| c != ' ')
        .collect();
    ensure!(
        cleaned.len() == 8,
        "customTable must be 8 chars, got {}",
        cleaned.len()
    );
    let (mut x, mut p, mut v) = (0usize, 0usize, 0usize);
    for ch in cleaned.chars() {
        match ch {
            'x' => x += 1,
            'p' => p += 1,
            'v' => v += 1,
            other => bail!("customTable has invalid char {other:?}"),
        }
    }
    ensure!(
        x == 2 && p == 2 && v == 4,
        "customTable must contain exactly 2 x, 2 p and 4 v"
    );
    Ok(cleaned)
}

fn sort4(mut a: [u8; 4]) -> [u8; 4] {
    if a[0] > a[1] {
        a.swap(0, 1);
    }
    if a[2] > a[3] {
        a.swap(2, 3);
    }
    if a[0] > a[2] {
        a.swap(0, 2);
    }
    if a[1] > a[3] {
        a.swap(1, 3);
    }
    if a[1] > a[2] {
        a.swap(1, 2);
    }
    a
}

fn pack_key(a: [u8; 4]) -> u32 {
    u32::from_be_bytes(a)
}

fn generate_all_grids() -> Vec<[u8; 16]> {
    let mut grids = Vec::with_capacity(288);
    let mut g = [0u8; 16];

    fn dfs(idx: usize, g: &mut [u8; 16], grids: &mut Vec<[u8; 16]>) {
        if idx == 16 {
            grids.push(*g);
            return;
        }
        let row = idx / 4;
        let col = idx % 4;
        let box_row = (row / 2) * 2;
        let box_col = (col / 2) * 2;

        'num: for num in 1u8..=4 {
            for i in 0..4 {
                if g[row * 4 + i] == num || g[i * 4 + col] == num {
                    continue 'num;
                }
            }
            for r in 0..2 {
                for c in 0..2 {
                    if g[(box_row + r) * 4 + (box_col + c)] == num {
                        continue 'num;
                    }
                }
            }
            g[idx] = num;
            dfs(idx + 1, g, grids);
            g[idx] = 0;
        }
    }

    dfs(0, &mut g, &mut grids);
    grids
}

fn base_patterns() -> &'static Vec<Vec<[u8; 4]>> {
    static PATTERNS: OnceLock<Vec<Vec<[u8; 4]>>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let grids = generate_all_grids();
        let mut patterns = vec![Vec::new(); grids.len()];
        let mut counts: HashMap<u32, u16> = HashMap::with_capacity(grids.len());
        let mut keys = vec![0u32; grids.len()];
        let mut groups_by_grid = vec![[0u8; 4]; grids.len()];

        for a in 0u8..13 {
            for b in (a + 1)..14 {
                for c in (b + 1)..15 {
                    for d in (c + 1)..16 {
                        counts.clear();
                        for (gi, g) in grids.iter().enumerate() {
                            let clue = |pos: u8| ((g[pos as usize] - 1) << 4) | (pos & 0x0f);
                            let groups = sort4([clue(a), clue(b), clue(c), clue(d)]);
                            let key = pack_key(groups);
                            keys[gi] = key;
                            groups_by_grid[gi] = groups;
                            *counts.entry(key).or_insert(0) += 1;
                        }
                        for (gi, &key) in keys.iter().enumerate() {
                            if counts.get(&key) == Some(&1) {
                                patterns[gi].push(groups_by_grid[gi]);
                            }
                        }
                    }
                }
            }
        }
        patterns
    })
}

fn build_table(c: CryptoRef, password: &str, layout: ByteLayout) -> Result<SudokuTable> {
    let patterns = base_patterns();
    ensure!(patterns.len() >= 256, "not enough sudoku grids");
    let mut order: Vec<usize> = (0..patterns.len()).collect();

    let h = c.sha256(&[password.as_bytes()]);
    let seed = u64::from_be_bytes(h[..8].try_into().unwrap()) as i64;
    let mut rng = super::go_rand::GoRand::new(seed);
    rng.shuffle(&mut order);

    let total_patterns: usize = (0..256).map(|b| patterns[order[b]].len()).sum();
    let mut encode_data = Vec::with_capacity(total_patterns);
    let mut encode_offsets = [0u32; 257];
    let mut decode = DecodeTable::with_expected(total_patterns);

    for b in 0..256usize {
        encode_offsets[b] = encode_data.len() as u32;
        let pat_list = &patterns[order[b]];
        ensure!(!pat_list.is_empty(), "grid has no valid clue set");
        for &groups in pat_list {
            let hints = [
                layout.encode_group(groups[0]),
                layout.encode_group(groups[1]),
                layout.encode_group(groups[2]),
                layout.encode_group(groups[3]),
            ];
            let key = pack_group_key(groups);
            if let Some(old) = decode.insert(key, b as u8) {
                ensure!(old == b as u8, "sudoku decode key collision");
            }
            encode_data.push(hints);
        }
    }
    encode_offsets[256] = encode_data.len() as u32;

    Ok(SudokuTable {
        encode_data: encode_data.into_boxed_slice(),
        encode_offsets,
        decode,
        layout,
    })
}

impl SudokuConfig {
    pub fn from_value(c: CryptoRef, value: &serde_json::Value) -> Result<Self> {
        Self::from_settings(c, super::settings("sudoku", value)?)
    }

    pub fn from_settings(c: CryptoRef, settings: SudokuSettings) -> Result<Self> {
        let mode = normalize_ascii(&settings.ascii)?;
        let custom_table = if !settings.custom_table.is_empty() {
            settings.custom_table
        } else {
            settings.legacy_custom_table
        };
        let raw_patterns = if !settings.custom_tables.is_empty() {
            settings.custom_tables
        } else if !settings.legacy_custom_tables.is_empty() {
            settings.legacy_custom_tables
        } else {
            vec![custom_table]
        };

        let patterns = if mode == "prefer_ascii" {
            vec![String::new()]
        } else {
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for raw in raw_patterns {
                let trimmed = raw.trim();
                let norm = if trimmed.is_empty() {
                    String::new()
                } else {
                    normalize_custom_table(trimmed)?
                };
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
            }
            if out.is_empty() {
                out.push(String::new());
            }
            out
        };

        let mut tables = Vec::with_capacity(patterns.len());
        for pat in patterns {
            let layout = if mode == "prefer_ascii" {
                ByteLayout::ascii()
            } else if !pat.is_empty() {
                ByteLayout::custom(&pat)?
            } else {
                ByteLayout::entropy()
            };
            tables.push(build_table(c, &settings.password, layout)?);
        }

        let p_min = if settings.padding_min > 0 {
            settings.padding_min
        } else {
            settings.legacy_padding_min
        }
        .min(100);
        let p_max = if settings.padding_max > 0 {
            settings.padding_max
        } else {
            settings.legacy_padding_max
        }
        .min(100)
        .max(p_min);

        Ok(Self {
            tables: Arc::new(tables),
            padding_min: p_min,
            padding_max: p_max,
            crypto: c,
        })
    }

    pub fn new_tcp_state(&self, is_server: bool) -> SudokuTcpState {
        let mut rng = FastRng::from_crypto(self.crypto);
        let padding_chance = pick_padding_chance(&mut rng, self.padding_min, self.padding_max);
        SudokuTcpState {
            rng,
            tables: self.tables.clone(),
            is_server,
            padding_chance,
            enc_index: 0,
            dec_index: 0,
            hint_buf: [0u8; 4],
            hint_len: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    /// Encodes one UDP datagram (restarting at table index 0 per datagram, matching `conn_udp.go`).
    pub fn encode_udp(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() * 6 + 8);
        self.encode_udp_into(payload, &mut out);
        out
    }

    /// Encodes one UDP datagram into `out`, clearing it first and reusing its allocation.
    pub fn encode_udp_into(&self, payload: &[u8], out: &mut Vec<u8>) {
        out.clear();
        UDP_RNG.with_borrow_mut(|slot| {
            let rng = slot.get_or_insert_with(|| FastRng::from_crypto(self.crypto));
            let padding_chance = pick_padding_chance(rng, self.padding_min, self.padding_max);
            let mut table_index = 0usize;
            encode_pure_into(
                rng,
                &self.tables,
                &mut table_index,
                padding_chance,
                payload,
                out,
            );
        });
    }

    /// Decodes one UDP datagram (restarting at table index 0 per datagram, matching `conn_udp.go`).
    pub fn decode_udp(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(wire.len() / 4 + 1);
        self.decode_udp_into(wire, &mut out)?;
        Ok(out)
    }

    /// Decodes one UDP datagram into `out`, clearing it first and reusing its allocation.
    pub fn decode_udp_into(&self, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        out.clear();
        let mut table_index = 0usize;
        let mut hint_buf = [0u8; 4];
        let mut hint_len = 0usize;
        decode_pure(
            &self.tables,
            &mut table_index,
            &mut hint_buf,
            &mut hint_len,
            wire,
            out,
        )?;
        ensure!(hint_len == 0, "truncated sudoku UDP hint tuple");
        Ok(())
    }
}

fn pick_padding_chance(rng: &mut FastRng, p_min: u32, p_max: u32) -> u32 {
    if p_max <= p_min {
        p_min
    } else {
        p_min + (rng.below((p_max - p_min + 1) as usize) as u32)
    }
}

#[inline(always)]
fn pad_threshold(chance: u32) -> u64 {
    if chance == 0 {
        0
    } else if chance >= 100 {
        u64::from(u32::MAX) + 1
    } else {
        (u64::from(chance) << 32).div_ceil(100)
    }
}

#[inline(always)]
fn should_pad_fast(rng: &mut FastRng, thresh: u64) -> bool {
    u64::from(rng.next_u32()) < thresh
}

#[inline(always)]
fn random_padding(rng: &mut FastRng, layout: &ByteLayout) -> u8 {
    layout.padding_pool[rng.below(layout.padding_pool.len())]
}

fn encode_pure_into(
    rng: &mut FastRng,
    tables: &[SudokuTable],
    table_index: &mut usize,
    padding_chance: u32,
    input: &[u8],
    out: &mut Vec<u8>,
) {
    if input.is_empty() || tables.is_empty() {
        return;
    }
    if tables.len() == 1 {
        let t = &tables[0];
        if padding_chance == 0 {
            out.reserve(input.len() * 4);
            for &b in input {
                let enc = t.encode_entries(b);
                let hints = enc[rng.below(enc.len())];
                let perm = PERM4[rng.below(PERM4.len())];
                out.extend_from_slice(&[
                    hints[perm[0]],
                    hints[perm[1]],
                    hints[perm[2]],
                    hints[perm[3]],
                ]);
            }
            *table_index = table_index.wrapping_add(input.len());
            return;
        }
        let thresh = pad_threshold(padding_chance);
        out.reserve(input.len() * 6 + 8);
        for &b in input {
            if should_pad_fast(rng, thresh) {
                out.push(random_padding(rng, &t.layout));
            }
            let enc = t.encode_entries(b);
            let hints = enc[rng.below(enc.len())];
            let perm = PERM4[rng.below(PERM4.len())];
            for idx in perm {
                if should_pad_fast(rng, thresh) {
                    out.push(random_padding(rng, &t.layout));
                }
                out.push(hints[idx]);
            }
        }
        *table_index = table_index.wrapping_add(input.len());
        if should_pad_fast(rng, thresh) {
            out.push(random_padding(rng, &t.layout));
        }
        return;
    }

    let thresh = pad_threshold(padding_chance);
    out.reserve(input.len() * 6 + 8);
    if padding_chance == 0 {
        for &b in input {
            let t = pick_table(tables, *table_index);
            let enc = t.encode_entries(b);
            let hints = enc[rng.below(enc.len())];
            let perm = PERM4[rng.below(PERM4.len())];
            out.extend_from_slice(&[
                hints[perm[0]],
                hints[perm[1]],
                hints[perm[2]],
                hints[perm[3]],
            ]);
            *table_index = table_index.wrapping_add(1);
        }
        return;
    }
    for &b in input {
        let t = pick_table(tables, *table_index);
        if should_pad_fast(rng, thresh) {
            out.push(random_padding(rng, &t.layout));
        }
        let enc = t.encode_entries(b);
        let hints = enc[rng.below(enc.len())];
        let perm = PERM4[rng.below(PERM4.len())];
        for idx in perm {
            if should_pad_fast(rng, thresh) {
                out.push(random_padding(rng, &t.layout));
            }
            out.push(hints[idx]);
        }
        *table_index = table_index.wrapping_add(1);
    }
    if should_pad_fast(rng, thresh) {
        let t = pick_table(tables, *table_index);
        out.push(random_padding(rng, &t.layout));
    }
}

fn decode_pure(
    tables: &[SudokuTable],
    table_index: &mut usize,
    hint_buf: &mut [u8; 4],
    hint_len: &mut usize,
    input: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    ensure!(!tables.is_empty(), "sudoku table set missing");
    out.reserve((input.len() + *hint_len) / 4);
    if tables.len() == 1 {
        let t = &tables[0];
        let decode_lut = &t.layout.decode_lut;
        let mut hlen = *hint_len;
        let mut hbuf = *hint_buf;
        let mut decoded_count = 0usize;
        for &b in input {
            let g = decode_lut[usize::from(b)];
            if g == INVALID_GROUP {
                continue;
            }
            hbuf[hlen] = g;
            hlen += 1;
            if hlen < 4 {
                continue;
            }
            let key = pack_group_key(sort4(hbuf));
            hlen = 0;
            let decoded = t
                .decode
                .get(key)
                .ok_or_else(|| Error::from_static("invalid sudoku hint tuple"))?;
            out.push(decoded);
            decoded_count += 1;
        }
        *hint_len = hlen;
        *hint_buf = hbuf;
        *table_index = table_index.wrapping_add(decoded_count);
        return Ok(());
    }
    for &b in input {
        let t = pick_table(tables, *table_index);
        let g = t.layout.decode_lut[usize::from(b)];
        if g == INVALID_GROUP {
            continue;
        }
        hint_buf[*hint_len] = g;
        *hint_len += 1;
        if *hint_len < 4 {
            continue;
        }
        let key = pack_group_key(sort4(*hint_buf));
        *hint_len = 0;
        let decoded = t
            .decode
            .get(key)
            .ok_or_else(|| Error::from_static("invalid sudoku hint tuple"))?;
        out.push(decoded);
        *table_index = table_index.wrapping_add(1);
    }
    Ok(())
}

#[inline(always)]
fn maybe_pad_packed_fast(rng: &mut FastRng, out: &mut Vec<u8>, layout: &ByteLayout, thresh: u64) {
    if !should_pad_fast(rng, thresh) {
        return;
    }
    let pool = &layout.non_marker_padding;
    out.push(pool[rng.below(pool.len())]);
}

fn encode_packed_into(
    rng: &mut FastRng,
    tables: &[SudokuTable],
    group_index: &mut usize,
    padding_chance: u32,
    input: &[u8],
    out: &mut Vec<u8>,
) {
    if input.is_empty() || tables.is_empty() {
        return;
    }
    // Single-table zero-padding fast path: 3 input bytes -> 4 wire bytes via LUT.
    if tables.len() == 1 && padding_chance == 0 {
        let layout = &tables[0].layout;
        let lut = &layout.encode_lut;
        let (chunks3, rem) = input.as_chunks::<3>();
        out.reserve(chunks3.len() * 4 + 4);
        for &[b0, b1, b2] in chunks3 {
            let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            out.extend_from_slice(&[
                lut[((v >> 18) & 0x3f) as usize],
                lut[((v >> 12) & 0x3f) as usize],
                lut[((v >> 6) & 0x3f) as usize],
                lut[(v & 0x3f) as usize],
            ]);
        }
        *group_index = group_index.wrapping_add(chunks3.len() * 4);
        match rem {
            [] => {}
            &[b0] => {
                out.extend_from_slice(&[
                    lut[(b0 >> 2) as usize],
                    lut[((b0 & 0x03) << 4) as usize],
                    layout.pad_marker,
                ]);
                *group_index = group_index.wrapping_add(2);
            }
            &[b0, b1] => {
                let v = (u16::from(b0) << 8) | u16::from(b1);
                out.extend_from_slice(&[
                    lut[((v >> 10) & 0x3f) as usize],
                    lut[((v >> 4) & 0x3f) as usize],
                    lut[((v & 0x0f) << 2) as usize],
                    layout.pad_marker,
                ]);
                *group_index = group_index.wrapping_add(3);
            }
            _ => unreachable!(),
        }
        return;
    }

    let thresh = pad_threshold(padding_chance);
    out.reserve(input.len() * 2 + 8);
    let mut bit_buf = 0u64;
    let mut bit_count = 0u8;

    if tables.len() == 1 {
        let layout = &tables[0].layout;
        let lut = &layout.encode_lut;
        let mut emitted = 0usize;
        for &b in input {
            bit_buf = (bit_buf << 8) | u64::from(b);
            bit_count += 8;
            while bit_count >= 6 {
                bit_count -= 6;
                let group = ((bit_buf >> bit_count) & 0x3f) as usize;
                maybe_pad_packed_fast(rng, out, layout, thresh);
                out.push(lut[group]);
                emitted += 1;
                if bit_count > 0 {
                    bit_buf &= (1u64 << bit_count) - 1;
                } else {
                    bit_buf = 0;
                }
            }
        }
        if bit_count > 0 {
            let group = ((bit_buf << (6 - bit_count)) & 0x3f) as usize;
            maybe_pad_packed_fast(rng, out, layout, thresh);
            out.push(lut[group]);
            emitted += 1;
            out.push(layout.pad_marker);
        }
        *group_index = group_index.wrapping_add(emitted);
        maybe_pad_packed_fast(rng, out, layout, thresh);
        return;
    }

    for &b in input {
        bit_buf = (bit_buf << 8) | u64::from(b);
        bit_count += 8;
        while bit_count >= 6 {
            bit_count -= 6;
            let layout = &pick_table(tables, *group_index).layout;
            let group = ((bit_buf >> bit_count) & 0x3f) as u8;
            if padding_chance > 0 {
                maybe_pad_packed_fast(rng, out, layout, thresh);
            }
            out.push(layout.encode_group(group));
            *group_index = group_index.wrapping_add(1);
            if bit_count > 0 {
                bit_buf &= (1u64 << bit_count) - 1;
            } else {
                bit_buf = 0;
            }
        }
    }

    if bit_count > 0 {
        let layout = &pick_table(tables, *group_index).layout;
        let group = ((bit_buf << (6 - bit_count)) & 0x3f) as u8;
        if padding_chance > 0 {
            maybe_pad_packed_fast(rng, out, layout, thresh);
        }
        out.push(layout.encode_group(group));
        *group_index = group_index.wrapping_add(1);
        let next_layout = &pick_table(tables, *group_index).layout;
        out.push(next_layout.pad_marker);
    }

    if padding_chance > 0 {
        let final_layout = &pick_table(tables, *group_index).layout;
        maybe_pad_packed_fast(rng, out, final_layout, thresh);
    }
}

fn decode_packed(
    tables: &[SudokuTable],
    group_index: &mut usize,
    bit_buf: &mut u64,
    bit_count: &mut u8,
    input: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    ensure!(!tables.is_empty(), "sudoku layout set missing");
    out.reserve((input.len().saturating_mul(6) + usize::from(*bit_count)) / 8);
    if tables.len() == 1 {
        let layout = &tables[0].layout;
        let lut = &layout.decode_lut;
        let pad_marker = layout.pad_marker;
        let mut bb = *bit_buf;
        let mut bc = *bit_count;
        let mut groups = 0usize;
        let mut i = 0usize;
        while i < input.len() {
            // Fast 4->3 block decode when byte-aligned and all 4 wire bytes are hints.
            if bc == 0 && i + 4 <= input.len() {
                let g0 = lut[usize::from(input[i])];
                let g1 = lut[usize::from(input[i + 1])];
                let g2 = lut[usize::from(input[i + 2])];
                let g3 = lut[usize::from(input[i + 3])];
                if (g0 | g1 | g2 | g3) < 64 {
                    let v = (u32::from(g0) << 18)
                        | (u32::from(g1) << 12)
                        | (u32::from(g2) << 6)
                        | u32::from(g3);
                    out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8]);
                    groups += 4;
                    i += 4;
                    continue;
                }
            }
            let b = input[i];
            i += 1;
            let group = lut[usize::from(b)];
            if group == INVALID_GROUP {
                if b == pad_marker {
                    bb = 0;
                    bc = 0;
                }
                continue;
            }
            groups += 1;
            bb = (bb << 6) | u64::from(group);
            bc += 6;
            if bc >= 8 {
                bc -= 8;
                out.push(((bb >> bc) & 0xff) as u8);
                if bc > 0 {
                    bb &= (1u64 << bc) - 1;
                } else {
                    bb = 0;
                }
            }
        }
        *bit_buf = bb;
        *bit_count = bc;
        *group_index = group_index.wrapping_add(groups);
        return Ok(());
    }

    for &b in input {
        let layout = &pick_table(tables, *group_index).layout;
        let group = layout.decode_lut[usize::from(b)];
        if group == INVALID_GROUP {
            if b == layout.pad_marker {
                *bit_buf = 0;
                *bit_count = 0;
            }
            continue;
        }
        *group_index = group_index.wrapping_add(1);
        *bit_buf = (*bit_buf << 6) | u64::from(group);
        *bit_count += 6;
        while *bit_count >= 8 {
            *bit_count -= 8;
            out.push(((*bit_buf >> *bit_count) & 0xff) as u8);
            if *bit_count > 0 {
                *bit_buf &= (1u64 << *bit_count) - 1;
            } else {
                *bit_buf = 0;
            }
        }
    }
    Ok(())
}

/// Per-connection bidirectional TCP Sudoku state.
/// Client writes pure 4-hint Sudoku and reads packed Sudoku.
/// Server writes packed Sudoku and reads pure 4-hint Sudoku.
#[derive(Debug)]
pub struct SudokuTcpState {
    rng: FastRng,
    tables: Arc<Vec<SudokuTable>>,
    is_server: bool,
    padding_chance: u32,
    enc_index: usize,
    dec_index: usize,
    hint_buf: [u8; 4],
    hint_len: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl SudokuTcpState {
    pub fn encode_write(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_write_into(plaintext, &mut out);
        out
    }

    /// Encodes `plaintext` and appends the wire bytes to `out`, allowing callers
    /// to reuse a scratch buffer across writes.
    pub fn encode_write_into(&mut self, plaintext: &[u8], out: &mut Vec<u8>) {
        if self.is_server {
            encode_packed_into(
                &mut self.rng,
                &self.tables,
                &mut self.enc_index,
                self.padding_chance,
                plaintext,
                out,
            );
        } else {
            encode_pure_into(
                &mut self.rng,
                &self.tables,
                &mut self.enc_index,
                self.padding_chance,
                plaintext,
                out,
            );
        }
    }

    pub fn decode_read(&mut self, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.is_server {
            decode_pure(
                &self.tables,
                &mut self.dec_index,
                &mut self.hint_buf,
                &mut self.hint_len,
                wire,
                out,
            )
        } else {
            decode_packed(
                &self.tables,
                &mut self.dec_index,
                &mut self.bit_buf,
                &mut self.bit_count,
                wire,
                out,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_crypto::CRYPTO;
    use super::*;

    #[test]
    fn decode_table_round_trips_all_entries_and_rejects_misses() {
        let mut table = DecodeTable::with_expected(256);
        let make_key = |i: u32| {
            let g0 = ((i >> 6) & 0x3f) as u8;
            let g1 = (i & 0x3f) as u8;
            let g2 = ((i + 7) & 0x3f) as u8;
            let g3 = ((i + 19) & 0x3f) as u8;
            pack_group_key([g0, g1, g2, g3])
        };
        for i in 0u32..256 {
            assert_eq!(table.insert(make_key(i), i as u8), None);
        }
        // Including edge 24-bit keys 0 and 0xFF_FFFE must never collide with EMPTY sentinel.
        assert_eq!(table.insert(0, 0xaa), None);
        assert_eq!(table.insert(0x00FF_FFFE, 0x55), None);
        assert_eq!(table.get(0), Some(0xaa));
        assert_eq!(table.get(0x00FF_FFFE), Some(0x55));
        for i in 0u32..256 {
            assert_eq!(table.get(make_key(i)), Some(i as u8));
        }
        assert_eq!(table.get(0x00AB_CDEF), None);
    }

    #[test]
    fn packed_fast_path_round_trips_all_remainders_and_chunk_splits() {
        for cfg in [
            serde_json::json!({"password": "pw", "ascii": "prefer_entropy", "paddingMin": 0, "paddingMax": 0}),
            serde_json::json!({"password": "pw", "ascii": "prefer_ascii", "paddingMin": 0, "paddingMax": 0}),
            serde_json::json!({"password": "pw", "customTable": "xpxvvpvv", "paddingMin": 0, "paddingMax": 0}),
            serde_json::json!({"password": "pw", "ascii": "prefer_entropy", "paddingMin": 15, "paddingMax": 30}),
        ] {
            let s = SudokuConfig::from_value(&CRYPTO, &cfg).unwrap();
            let mut server = s.new_tcp_state(true);
            let mut client = s.new_tcp_state(false);
            for len in [0usize, 1, 2, 3, 4, 5, 6, 7, 15, 64, 257] {
                let msg: Vec<u8> = (0..len).map(|i| (i * 29 + 11) as u8).collect();
                let wire = server.encode_write(&msg);
                let mut got = Vec::new();
                for chunk in wire.chunks(3) {
                    client.decode_read(chunk, &mut got).unwrap();
                }
                assert_eq!(got, msg, "len={len}");
            }
        }
    }

    #[test]
    fn udp_into_reuses_buffer_across_single_and_multi_table_configs() {
        for cfg in [
            serde_json::json!({"password": "pw", "ascii": "prefer_entropy", "paddingMin": 10, "paddingMax": 30}),
            serde_json::json!({"password": "pw", "ascii": "prefer_ascii", "paddingMin": 0, "paddingMax": 0}),
            serde_json::json!({"password": "pw", "customTables": ["xpxvvpvv", "xxppvvvv"], "paddingMin": 5, "paddingMax": 20}),
        ] {
            let s = SudokuConfig::from_value(&CRYPTO, &cfg).unwrap();
            let mut wire = Vec::new();
            let mut plain = Vec::new();
            for len in [0usize, 1, 17, 257] {
                let msg: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
                s.encode_udp_into(&msg, &mut wire);
                s.decode_udp_into(&wire, &mut plain).unwrap();
                assert_eq!(plain, msg);
            }
        }
    }
}
