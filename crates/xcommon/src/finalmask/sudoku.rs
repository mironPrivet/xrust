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

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use serde::Deserialize;

use super::{rand_below, CryptoRef, Error, Result};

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
    kind: LayoutKind,
    hint_mask: u8,
    hint_value: u8,
    pub pad_marker: u8,
    pub padding_pool: Vec<u8>,
}

impl ByteLayout {
    pub fn is_hint(&self, b: u8) -> bool {
        if (b & self.hint_mask) == self.hint_value {
            return true;
        }
        // ASCII layout maps 0x7f to '\n' to avoid DEL on the wire.
        self.hint_mask == 0x40 && b == b'\n'
    }

    pub fn encode_group(&self, group: u8) -> u8 {
        match &self.kind {
            LayoutKind::Ascii => {
                let b = 0x40 | (group & 0x3f);
                if b == 0x7f {
                    b'\n'
                } else {
                    b
                }
            }
            LayoutKind::Entropy => {
                let v = group & 0x3f;
                ((v & 0x30) << 1) | (v & 0x0f)
            }
            LayoutKind::Custom {
                x_mask,
                p_bits,
                v_bits,
            } => {
                let mut out = *x_mask;
                let val = (group >> 4) & 0x03;
                let pos = group & 0x0f;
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
        }
    }

    pub fn decode_group(&self, b: u8) -> Option<u8> {
        match &self.kind {
            LayoutKind::Ascii => {
                if b == b'\n' {
                    return Some(0x3f);
                }
                if (b & 0x40) == 0 {
                    return None;
                }
                Some(b & 0x3f)
            }
            LayoutKind::Entropy => {
                if (b & 0x90) != 0 {
                    return None;
                }
                Some(((b >> 1) & 0x30) | (b & 0x0f))
            }
            LayoutKind::Custom {
                x_mask,
                p_bits,
                v_bits,
            } => {
                if (b & *x_mask) != *x_mask {
                    return None;
                }
                let mut val = 0u8;
                let mut pos = 0u8;
                if (b & (1 << p_bits[0])) != 0 {
                    val |= 0x02;
                }
                if (b & (1 << p_bits[1])) != 0 {
                    val |= 0x01;
                }
                for (i, &bit) in v_bits.iter().enumerate() {
                    if (b & (1 << bit)) != 0 {
                        pos |= 1 << (3 - i);
                    }
                }
                Some(((val & 0x03) << 4) | (pos & 0x0f))
            }
        }
    }

    fn ascii() -> Self {
        let padding_pool: Vec<u8> = (0u8..32).map(|i| 0x20 + i).collect();
        Self {
            kind: LayoutKind::Ascii,
            hint_mask: 0x40,
            hint_value: 0x40,
            pad_marker: 0x3f,
            padding_pool,
        }
    }

    fn entropy() -> Self {
        let mut padding_pool = Vec::with_capacity(16);
        for i in 0u8..8 {
            padding_pool.push(0x80 + i);
            padding_pool.push(0x10 + i);
        }
        Self {
            kind: LayoutKind::Entropy,
            hint_mask: 0x90,
            hint_value: 0x00,
            pad_marker: 0x80,
            padding_pool,
        }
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
        Ok(Self {
            kind: LayoutKind::Custom {
                x_mask,
                p_bits: p_arr,
                v_bits: v_arr,
            },
            hint_mask: x_mask,
            hint_value: x_mask,
            pad_marker,
            padding_pool: padding,
        })
    }
}

#[derive(Debug)]
pub struct SudokuTable {
    encode: Vec<Vec<[u8; 4]>>, // length 256
    decode: HashMap<u32, u8>,
    pub layout: ByteLayout,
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

/// Deterministic SplitMix64 PRNG seeded from SHA-256(password) for shuffling the 288 grids.
struct DetRng(u64);

impl DetRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn shuffle(&mut self, slice: &mut [usize]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next_u64() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

fn build_table(c: CryptoRef, password: &str, layout: ByteLayout) -> Result<SudokuTable> {
    let patterns = base_patterns();
    ensure!(patterns.len() >= 256, "not enough sudoku grids");
    let mut order: Vec<usize> = (0..patterns.len()).collect();

    let h = c.sha256(&[password.as_bytes()]);
    let seed = u64::from_be_bytes(h[..8].try_into().unwrap());
    let mut rng = DetRng(seed);
    rng.shuffle(&mut order);

    let mut encode = vec![Vec::new(); 256];
    let mut decode = HashMap::with_capacity(1 << 14);

    for b in 0..256usize {
        let pat_list = &patterns[order[b]];
        ensure!(!pat_list.is_empty(), "grid has no valid clue set");
        let mut enc = Vec::with_capacity(pat_list.len());
        for &groups in pat_list {
            let hints = [
                layout.encode_group(groups[0]),
                layout.encode_group(groups[1]),
                layout.encode_group(groups[2]),
                layout.encode_group(groups[3]),
            ];
            let key = pack_key(sort4(hints));
            if let Some(&old) = decode.get(&key) {
                ensure!(old == b as u8, "sudoku decode key collision");
            }
            decode.insert(key, b as u8);
            enc.push(hints);
        }
        encode[b] = enc;
    }

    Ok(SudokuTable {
        encode,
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
        let c = self.crypto;
        let padding_chance = pick_padding_chance(c, self.padding_min, self.padding_max);
        SudokuTcpState {
            crypto: c,
            tables: self.tables.clone(),
            is_server,
            padding_chance,
            enc_index: 0,
            dec_index: 0,
            hint_buf: Vec::with_capacity(4),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    /// Encodes one UDP datagram (restarting at table index 0 per datagram, matching `conn_udp.go`).
    pub fn encode_udp(&self, payload: &[u8]) -> Vec<u8> {
        let c = self.crypto;
        let padding_chance = pick_padding_chance(c, self.padding_min, self.padding_max);
        let mut table_index = 0usize;
        encode_pure(c, &self.tables, &mut table_index, padding_chance, payload)
    }

    /// Decodes one UDP datagram (restarting at table index 0 per datagram, matching `conn_udp.go`).
    pub fn decode_udp(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let mut table_index = 0usize;
        let mut hint_buf = Vec::with_capacity(4);
        let mut out = Vec::with_capacity(wire.len() / 4 + 1);
        decode_pure(
            &self.tables,
            &mut table_index,
            &mut hint_buf,
            wire,
            &mut out,
        )?;
        ensure!(hint_buf.is_empty(), "truncated sudoku UDP hint tuple");
        Ok(out)
    }
}

fn pick_padding_chance(c: CryptoRef, p_min: u32, p_max: u32) -> u32 {
    if p_max <= p_min {
        p_min
    } else {
        p_min + (rand_below(c, (p_max - p_min + 1) as usize) as u32)
    }
}

fn should_pad(c: CryptoRef, chance: u32) -> bool {
    if chance == 0 {
        false
    } else if chance >= 100 {
        true
    } else {
        (rand_below(c, 100) as u32) < chance
    }
}

fn random_padding(c: CryptoRef, layout: &ByteLayout) -> u8 {
    layout.padding_pool[rand_below(c, layout.padding_pool.len())]
}

fn encode_pure(
    c: CryptoRef,
    tables: &[SudokuTable],
    table_index: &mut usize,
    padding_chance: u32,
    input: &[u8],
) -> Vec<u8> {
    if input.is_empty() || tables.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() * 6 + 8);
    for &b in input {
        let t = &tables[*table_index % tables.len()];
        if should_pad(c, padding_chance) {
            out.push(random_padding(c, &t.layout));
        }
        let enc = &t.encode[b as usize];
        let hints = enc[rand_below(c, enc.len())];
        let perm = PERM4[rand_below(c, PERM4.len())];
        for idx in perm {
            if should_pad(c, padding_chance) {
                out.push(random_padding(c, &t.layout));
            }
            out.push(hints[idx]);
        }
        *table_index = table_index.wrapping_add(1);
    }
    if should_pad(c, padding_chance) {
        let t = &tables[*table_index % tables.len()];
        out.push(random_padding(c, &t.layout));
    }
    out
}

fn decode_pure(
    tables: &[SudokuTable],
    table_index: &mut usize,
    hint_buf: &mut Vec<u8>,
    input: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    ensure!(!tables.is_empty(), "sudoku table set missing");
    for &b in input {
        let t = &tables[*table_index % tables.len()];
        if !t.layout.is_hint(b) {
            continue;
        }
        hint_buf.push(b);
        if hint_buf.len() < 4 {
            continue;
        }
        let key = pack_key(sort4([hint_buf[0], hint_buf[1], hint_buf[2], hint_buf[3]]));
        hint_buf.clear();
        let &decoded = t
            .decode
            .get(&key)
            .ok_or_else(|| Error::new("invalid sudoku hint tuple"))?;
        out.push(decoded);
        *table_index = table_index.wrapping_add(1);
    }
    Ok(())
}

fn maybe_pad_packed(c: CryptoRef, out: &mut Vec<u8>, layout: &ByteLayout, padding_chance: u32) {
    if !should_pad(c, padding_chance) {
        return;
    }
    if layout.padding_pool.len() == 1 {
        out.push(layout.padding_pool[0]);
        return;
    }
    loop {
        let b = layout.padding_pool[rand_below(c, layout.padding_pool.len())];
        if b != layout.pad_marker {
            out.push(b);
            return;
        }
    }
}

fn encode_packed(
    c: CryptoRef,
    tables: &[SudokuTable],
    group_index: &mut usize,
    padding_chance: u32,
    input: &[u8],
) -> Vec<u8> {
    if input.is_empty() || tables.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() * 2 + 8);
    let mut bit_buf = 0u64;
    let mut bit_count = 0u8;

    for &b in input {
        bit_buf = (bit_buf << 8) | u64::from(b);
        bit_count += 8;
        while bit_count >= 6 {
            bit_count -= 6;
            let layout = &tables[*group_index % tables.len()].layout;
            let group = ((bit_buf >> bit_count) & 0x3f) as u8;
            maybe_pad_packed(c, &mut out, layout, padding_chance);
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
        let layout = &tables[*group_index % tables.len()].layout;
        let group = ((bit_buf << (6 - bit_count)) & 0x3f) as u8;
        maybe_pad_packed(c, &mut out, layout, padding_chance);
        out.push(layout.encode_group(group));
        *group_index = group_index.wrapping_add(1);
        let next_layout = &tables[*group_index % tables.len()].layout;
        out.push(next_layout.pad_marker);
    }

    let final_layout = &tables[*group_index % tables.len()].layout;
    maybe_pad_packed(c, &mut out, final_layout, padding_chance);
    out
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
    for &b in input {
        let layout = &tables[*group_index % tables.len()].layout;
        if !layout.is_hint(b) {
            if b == layout.pad_marker {
                *bit_buf = 0;
                *bit_count = 0;
            }
            continue;
        }
        let group = layout
            .decode_group(b)
            .ok_or_else(|| Error::new(format!("invalid packed sudoku byte: {b}")))?;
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
    crypto: CryptoRef,
    tables: Arc<Vec<SudokuTable>>,
    is_server: bool,
    padding_chance: u32,
    enc_index: usize,
    dec_index: usize,
    hint_buf: Vec<u8>,
    bit_buf: u64,
    bit_count: u8,
}

impl SudokuTcpState {
    pub fn encode_write(&mut self, plaintext: &[u8]) -> Vec<u8> {
        if self.is_server {
            encode_packed(
                self.crypto,
                &self.tables,
                &mut self.enc_index,
                self.padding_chance,
                plaintext,
            )
        } else {
            encode_pure(
                self.crypto,
                &self.tables,
                &mut self.enc_index,
                self.padding_chance,
                plaintext,
            )
        }
    }

    pub fn decode_read(&mut self, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.is_server {
            decode_pure(
                &self.tables,
                &mut self.dec_index,
                &mut self.hint_buf,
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
