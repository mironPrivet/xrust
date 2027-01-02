//! Compact flat breadth-first domain trie for Xray `full:` and `domain:` rules.
//!
//! Two representations:
//! - **Building**: flat node vector + `(parent, label_id) -> child` hash map using
//!   a fast multiplicative hasher + label interner.
//! - **Sealed**: breadth-first `Box<[Node]>` (8 bytes/node: 32-bit label offset +
//!   30-bit first-child index + 2-bit presence mask), one deduplicated `.`-terminated
//!   label byte arena (`Box<[u8]>`), and (for non-ZST `T`) a flat `values` table
//!   indexed by a sampled popcount rank every 32 nodes.
//!
//! For `DomainTrie<()>`, `values` and `value_base` are empty — only 2 heap
//! allocations regardless of how many hundreds of thousands of domains are loaded.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{BuildHasherDefault, Hasher};

const MASK_EXACT: u8 = 1;
const MASK_DOT: u8 = 2;

const MASK_SHIFT: u32 = 30;
const CHILD_MASK: u32 = (1 << MASK_SHIFT) - 1;
const VALUE_BLOCK: usize = 32;
const LINEAR_SCAN_THRESHOLD: usize = 16;
const HIGH_FANOUT_THRESHOLD: usize = 256;
const FANOUT_BUCKETS: usize = 43;

/// Packs up to the first 4 bytes of `label` big-endian, zero-padded on the right.
/// Strictly monotone with lexicographic `&[u8]` comparison: if
/// `label_prefix_key(a) < label_prefix_key(b)`, then `a < b` for all byte slices.
#[inline]
fn label_prefix_key(label: &[u8]) -> u32 {
    match label.len() {
        0 => 0,
        1 => u32::from(label[0]) << 24,
        2 => (u32::from(label[0]) << 24) | (u32::from(label[1]) << 16),
        3 => (u32::from(label[0]) << 24) | (u32::from(label[1]) << 16) | (u32::from(label[2]) << 8),
        _ => u32::from_be_bytes([label[0], label[1], label[2], label[3]]),
    }
}

/// Monotonic mapping from a byte to a bucket in `0..FANOUT_BUCKETS`.
/// Every DNS label byte (`-`, `0-9`, `_`, `a-z`) gets its own dedicated bucket,
/// while all remaining bytes (`0..=255`) preserve strict byte-order monotonicity.
#[inline]
fn first_byte_bucket(b: u8) -> usize {
    match b {
        0..=0x2C => 0,
        b'-' => 1,
        0x2E..=0x2F => 2,
        b'0'..=b'9' => 3 + usize::from(b - b'0'),
        0x3A..=0x5E => 13,
        b'_' => 14,
        0x60 => 15,
        b'a'..=b'z' => 16 + usize::from(b - b'a'),
        0x7B..=0xFF => 42,
    }
}

#[inline]
fn label_bucket(label: &[u8]) -> usize {
    match label.first() {
        Some(&b) => first_byte_bucket(b),
        None => 0,
    }
}

#[derive(Default)]
struct FastHasher(u64);

const HASH_MUL: u64 = 0x9E37_79B9_7F4A_7C15;

impl FastHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(29) ^ word).wrapping_mul(HASH_MUL);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 32)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rest) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.mix(u64::from_le_bytes(*chunk));
        }
        if !rest.is_empty() {
            let mut buf = [0u8; 8];
            buf[..rest.len()].copy_from_slice(rest);
            self.mix(u64::from_le_bytes(buf));
        }
        self.mix(bytes.len() as u64);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

type FastBuild = BuildHasherDefault<FastHasher>;

/// Returns `true` iff `domain` is a non-empty, dot-separated label sequence
/// with no leading/trailing `.` and no empty (`..`) labels.
#[inline]
pub(crate) fn is_indexable(domain: &str) -> bool {
    !domain.is_empty()
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

struct BuildNode<T> {
    label: u32,
    exact: Option<T>,
    dot: Option<T>,
}

const EMPTY_BUCKET: u32 = u32::MAX;

/// Single-arena label interner backed by a flat `Vec<u8>` + `(offset, len)` spans
/// and an open-addressed hash table, eliminating per-label `Box<str>` allocations.
struct LabelInterner {
    arena: Vec<u8>,
    spans: Vec<(u32, u32)>,
    buckets: Vec<u32>,
}

impl LabelInterner {
    fn new() -> Self {
        Self {
            arena: Vec::new(),
            spans: Vec::new(),
            buckets: Vec::new(),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.spans.len()
    }

    #[inline]
    fn hash_bytes(bytes: &[u8]) -> usize {
        let mut h = FastHasher::default();
        h.write(bytes);
        h.finish() as usize
    }

    #[inline]
    fn get_bytes(&self, id: u32) -> &[u8] {
        let (off, len) = self.spans[id as usize];
        let start = off as usize;
        &self.arena[start..start + len as usize]
    }

    #[inline]
    fn get(&self, label: &[u8]) -> Option<u32> {
        if self.buckets.is_empty() {
            return None;
        }
        let mask = self.buckets.len() - 1;
        let mut slot = Self::hash_bytes(label) & mask;
        loop {
            let id = self.buckets[slot];
            if id == EMPTY_BUCKET {
                return None;
            }
            if self.get_bytes(id) == label {
                return Some(id);
            }
            slot = (slot + 1) & mask;
        }
    }

    fn grow(&mut self) {
        let new_cap = if self.buckets.is_empty() {
            64
        } else {
            self.buckets.len() * 2
        };
        let mask = new_cap - 1;
        let mut buckets = vec![EMPTY_BUCKET; new_cap];
        for id in 0..self.spans.len() as u32 {
            let mut slot = Self::hash_bytes(self.get_bytes(id)) & mask;
            while buckets[slot] != EMPTY_BUCKET {
                slot = (slot + 1) & mask;
            }
            buckets[slot] = id;
        }
        self.buckets = buckets;
    }

    fn intern(&mut self, label: &[u8]) -> u32 {
        if let Some(id) = self.get(label) {
            return id;
        }
        if self.buckets.is_empty() || (self.spans.len() + 1) * 10 >= self.buckets.len() * 7 {
            self.grow();
        }
        let id = u32::try_from(self.spans.len()).expect("domain trie label id overflow");
        let off = u32::try_from(self.arena.len()).expect("domain trie label arena overflow");
        let len = u32::try_from(label.len()).expect("domain trie label length overflow");
        self.arena.extend_from_slice(label);
        self.spans.push((off, len));
        let mask = self.buckets.len() - 1;
        let mut slot = Self::hash_bytes(label) & mask;
        while self.buckets[slot] != EMPTY_BUCKET {
            slot = (slot + 1) & mask;
        }
        self.buckets[slot] = id;
        id
    }
}

struct Builder<T> {
    nodes: Vec<BuildNode<T>>,
    edges: HashMap<(u32, u32), u32, FastBuild>,
    labels: LabelInterner,
    /// Optional duplicate-slot overflow values `(build_node_id, slot_mask) -> Vec<T>`
    /// populated only by `insert_*_multi` when distinct values collide on a slot.
    overflow: HashMap<(u32, u8), Vec<T>, FastBuild>,
}

impl<T> Builder<T> {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: HashMap::default(),
            labels: LabelInterner::new(),
            overflow: HashMap::default(),
        }
    }

    fn ensure_root(&mut self) {
        if self.nodes.is_empty() {
            let root_label = self.labels.intern(b"");
            debug_assert_eq!(root_label, 0);
            self.nodes.push(BuildNode {
                label: root_label,
                exact: None,
                dot: None,
            });
        }
    }

    fn child_or_insert(&mut self, parent: u32, label: &str) -> u32 {
        let id = self.labels.intern(label.as_bytes());
        match self.edges.entry((parent, id)) {
            Entry::Occupied(e) => *e.get(),
            Entry::Vacant(e) => {
                let next = u32::try_from(self.nodes.len()).expect("domain trie node overflow");
                e.insert(next);
                self.nodes.push(BuildNode {
                    label: id,
                    exact: None,
                    dot: None,
                });
                next
            }
        }
    }

    #[inline]
    fn child(&self, parent: u32, label: &str) -> Option<u32> {
        let id = self.labels.get(label.as_bytes())?;
        self.edges.get(&(parent, id)).copied()
    }

    fn into_sealed(mut self) -> Sealed<T> {
        self.ensure_root();
        let n = self.nodes.len();
        assert!(
            n < (1 << MASK_SHIFT),
            "DomainTrie: sealed form supports at most 2^30 nodes"
        );

        let mut bounds = vec![0u32; n + 1];
        for &(parent, _) in self.edges.keys() {
            bounds[parent as usize + 1] += 1;
        }
        for i in 0..n {
            bounds[i + 1] += bounds[i];
        }
        let mut children_old = vec![0u32; n.saturating_sub(1)];
        for (&(parent, _), &child) in &self.edges {
            let slot = &mut bounds[parent as usize];
            children_old[*slot as usize] = child;
            *slot += 1;
        }
        self.edges = HashMap::default();
        let run = |p: usize| -> std::ops::Range<usize> {
            let start = if p == 0 { 0 } else { bounds[p - 1] as usize };
            start..bounds[p] as usize
        };

        let nodes = &self.nodes;
        let interner = &self.labels;
        for p in 0..n {
            let group = &mut children_old[run(p)];
            group.sort_unstable_by(|&a, &b| {
                let la = interner.get_bytes(nodes[a as usize].label);
                let lb = interner.get_bytes(nodes[b as usize].label);
                la.cmp(lb)
            });
        }

        let mut order: Vec<u32> = Vec::with_capacity(n);
        let mut first_child: Vec<u32> = Vec::with_capacity(n + 1);
        order.push(0);
        let mut i = 0;
        while i < order.len() {
            let old = order[i] as usize;
            first_child.push(order.len() as u32);
            order.extend_from_slice(&children_old[run(old)]);
            i += 1;
        }
        debug_assert_eq!(order.len(), n);
        drop(children_old);
        drop(bounds);

        // Emit unique labels in lexicographic order so binary search over sorted
        // sibling nodes accesses `labels` with strong spatial locality.
        let num_labels = self.labels.len();
        let total_label_bytes = self.labels.arena.len() + num_labels;
        assert!(
            u32::try_from(total_label_bytes).is_ok(),
            "DomainTrie: label arena exceeds u32 range"
        );
        let mut sorted_ids: Vec<u32> = (0..num_labels as u32).collect();
        sorted_ids
            .sort_unstable_by(|&a, &b| self.labels.get_bytes(a).cmp(self.labels.get_bytes(b)));
        let mut label_offset: Vec<u32> = vec![0u32; num_labels];
        let mut label_prefix: Vec<u32> = vec![0u32; num_labels];
        let mut labels: Vec<u8> = Vec::with_capacity(total_label_bytes);
        for id in sorted_ids {
            let bytes = self.labels.get_bytes(id);
            label_offset[id as usize] = labels.len() as u32;
            label_prefix[id as usize] = label_prefix_key(bytes);
            labels.extend_from_slice(bytes);
            labels.push(b'.');
        }
        self.labels = LabelInterner::new();

        let overflow = if self.overflow.is_empty() {
            HashMap::default()
        } else {
            let mut old_to_new = vec![0u32; n];
            for (new_idx, &old) in order.iter().enumerate() {
                old_to_new[old as usize] = new_idx as u32;
            }
            let mut mapped: HashMap<(u32, u8), Box<[T]>, FastBuild> =
                HashMap::with_capacity_and_hasher(self.overflow.len(), FastBuild::default());
            for ((old_node, slot_mask), vals) in self.overflow.drain() {
                mapped.insert(
                    (old_to_new[old_node as usize], slot_mask),
                    vals.into_boxed_slice(),
                );
            }
            mapped
        };

        let is_zst = std::mem::size_of::<T>() == 0;
        let mut sealed_nodes: Vec<Node> = Vec::with_capacity(n + 1);
        let mut prefix_keys: Vec<u32> = Vec::with_capacity(n);
        let mut values: Vec<T> = Vec::new();
        let mut value_base: Vec<u32> = if is_zst {
            Vec::new()
        } else {
            Vec::with_capacity(n / VALUE_BLOCK + 1)
        };
        for (new_idx, &old) in order.iter().enumerate() {
            if !is_zst && new_idx % VALUE_BLOCK == 0 {
                value_base.push(u32::try_from(values.len()).expect("value index overflow"));
            }
            let node = &mut self.nodes[old as usize];
            let mut mask = 0u8;
            if let Some(v) = node.exact.take() {
                if !is_zst {
                    values.push(v);
                }
                mask |= MASK_EXACT;
            }
            if let Some(v) = node.dot.take() {
                if !is_zst {
                    values.push(v);
                }
                mask |= MASK_DOT;
            }
            let label_id = node.label as usize;
            prefix_keys.push(label_prefix[label_id]);
            sealed_nodes.push(Node {
                label: label_offset[label_id],
                child_mask: first_child[new_idx] | (u32::from(mask) << MASK_SHIFT),
            });
        }
        sealed_nodes.push(Node {
            label: 0,
            child_mask: n as u32,
        });

        let mut fanout_nodes: Vec<u32> = Vec::new();
        let mut fanout_tables: Vec<[u32; FANOUT_BUCKETS + 1]> = Vec::new();
        for new_idx in 0..n {
            let start = sealed_nodes[new_idx].first_child();
            let end = sealed_nodes[new_idx + 1].first_child();
            if end - start >= HIGH_FANOUT_THRESHOLD {
                let mut counts = [0u32; FANOUT_BUCKETS];
                for child in &sealed_nodes[start..end] {
                    let first = labels[child.label as usize];
                    // Stored labels are `.`-terminated and never contain `.`.
                    let b = if first == b'.' {
                        0
                    } else {
                        first_byte_bucket(first)
                    };
                    counts[b] += 1;
                }
                let mut offsets = [0u32; FANOUT_BUCKETS + 1];
                let mut cur = start as u32;
                for (slot, &count) in offsets[..FANOUT_BUCKETS].iter_mut().zip(&counts) {
                    *slot = cur;
                    cur += count;
                }
                offsets[FANOUT_BUCKETS] = cur;
                debug_assert_eq!(cur as usize, end);
                fanout_nodes.push(new_idx as u32);
                fanout_tables.push(offsets);
            }
        }

        Sealed {
            nodes: sealed_nodes.into_boxed_slice(),
            prefix_keys: prefix_keys.into_boxed_slice(),
            fanout_nodes: fanout_nodes.into_boxed_slice(),
            fanout_tables: fanout_tables.into_boxed_slice(),
            values: values.into_boxed_slice(),
            value_base: value_base.into_boxed_slice(),
            labels: labels.into_boxed_slice(),
            overflow,
        }
    }
}

#[derive(Clone, Copy)]
struct Node {
    label: u32,
    child_mask: u32,
}

impl Node {
    #[inline]
    fn first_child(self) -> usize {
        (self.child_mask & CHILD_MASK) as usize
    }

    #[inline]
    fn mask(self) -> u8 {
        (self.child_mask >> MASK_SHIFT) as u8
    }
}

struct Sealed<T> {
    nodes: Box<[Node]>,
    /// First 4 label bytes packed big-endian (zero-padded right) for each node,
    /// avoiding `labels` arena dereferences during child search until a prefix matches.
    prefix_keys: Box<[u32]>,
    /// Sorted BFS node indices whose child fanout is `>= HIGH_FANOUT_THRESHOLD`.
    fanout_nodes: Box<[u32]>,
    /// Parallel monotonic first-byte bucket offsets `[start..end)` for `fanout_nodes`.
    fanout_tables: Box<[[u32; FANOUT_BUCKETS + 1]]>,
    values: Box<[T]>,
    value_base: Box<[u32]>,
    labels: Box<[u8]>,
    overflow: HashMap<(u32, u8), Box<[T]>, FastBuild>,
}

impl<T> Sealed<T> {
    #[inline]
    fn cmp_label(&self, offset: u32, query: &[u8]) -> Ordering {
        let stored = &self.labels[offset as usize..];
        for (i, &q) in query.iter().enumerate() {
            let s = stored[i];
            if s == b'.' {
                return Ordering::Less;
            }
            match s.cmp(&q) {
                Ordering::Equal => {}
                non_eq => return non_eq,
            }
        }
        if stored[query.len()] == b'.' {
            Ordering::Equal
        } else {
            Ordering::Greater
        }
    }

    #[inline]
    fn find_child(&self, node: usize, label: &[u8]) -> Option<usize> {
        let mut lo = self.nodes[node].first_child();
        let mut hi = self.nodes[node + 1].first_child();
        let len = hi - lo;
        if len == 0 {
            return None;
        }
        if len >= HIGH_FANOUT_THRESHOLD {
            let key = node as u32;
            let t_idx = if self.fanout_nodes.len() <= 16 {
                self.fanout_nodes.iter().position(|&n| n == key)
            } else {
                self.fanout_nodes.binary_search(&key).ok()
            };
            if let Some(t_idx) = t_idx {
                let b = label_bucket(label);
                let table = &self.fanout_tables[t_idx];
                lo = table[b] as usize;
                hi = table[b + 1] as usize;
                if lo == hi {
                    return None;
                }
            }
        }
        let query_pk = label_prefix_key(label);
        let keys = &self.prefix_keys[lo..hi];
        if keys.len() <= LINEAR_SCAN_THRESHOLD {
            for (i, &pk) in keys.iter().enumerate() {
                if pk < query_pk {
                    continue;
                }
                if pk > query_pk {
                    return None;
                }
                let idx = lo + i;
                match self.cmp_label(self.nodes[idx].label, label) {
                    Ordering::Equal => return Some(idx),
                    Ordering::Greater => return None,
                    Ordering::Less => {}
                }
            }
            return None;
        }
        let mut left = 0usize;
        let mut right = keys.len();
        while left < right {
            let mid = left + ((right - left) >> 1);
            let pk = keys[mid];
            let ord = if pk != query_pk {
                pk.cmp(&query_pk)
            } else {
                self.cmp_label(self.nodes[lo + mid].label, label)
            };
            match ord {
                Ordering::Less => left = mid + 1,
                Ordering::Greater => right = mid,
                Ordering::Equal => return Some(lo + mid),
            }
        }
        None
    }

    #[inline]
    fn value_index(&self, node: usize) -> usize {
        let block = node / VALUE_BLOCK;
        let mut idx = self.value_base[block] as usize;
        for n in &self.nodes[block * VALUE_BLOCK..node] {
            idx += (n.child_mask >> MASK_SHIFT).count_ones() as usize;
        }
        idx
    }

    #[inline]
    fn exact(&self, node: usize) -> Option<&T> {
        let mask = self.nodes[node].mask();
        (mask & MASK_EXACT != 0).then(|| &self.values[self.value_index(node)])
    }

    #[inline]
    fn dot(&self, node: usize) -> Option<&T> {
        let mask = self.nodes[node].mask();
        (mask & MASK_DOT != 0)
            .then(|| &self.values[self.value_index(node) + usize::from(mask & MASK_EXACT)])
    }

    #[cfg(test)]
    fn heap_bytes(&self) -> usize {
        self.nodes.len() * std::mem::size_of::<Node>()
            + self.prefix_keys.len() * std::mem::size_of::<u32>()
            + self.fanout_nodes.len() * std::mem::size_of::<u32>()
            + self.fanout_tables.len() * std::mem::size_of::<[u32; FANOUT_BUCKETS + 1]>()
            + self.values.len() * std::mem::size_of::<T>()
            + self.value_base.len() * std::mem::size_of::<u32>()
            + self.labels.len()
    }
}

enum TrieState<T> {
    Empty,
    Building(Builder<T>),
    Sealed(Sealed<T>),
}

pub(crate) struct DomainTrie<T> {
    state: TrieState<T>,
}

impl<T> Default for DomainTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> DomainTrie<T> {
    pub(crate) fn new() -> Self {
        Self {
            state: TrieState::Empty,
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self.state, TrieState::Empty)
    }

    fn builder_mut(&mut self) -> &mut Builder<T> {
        if matches!(self.state, TrieState::Empty) {
            self.state = TrieState::Building(Builder::new());
        }
        match &mut self.state {
            TrieState::Building(b) => b,
            TrieState::Sealed(_) => panic!("DomainTrie::insert called after seal"),
            TrieState::Empty => unreachable!(),
        }
    }

    /// Insert an exact match (`full:lower_domain`). First insert wins per slot.
    pub(crate) fn insert_exact(&mut self, lower_domain: &str, value: T) {
        debug_assert!(is_indexable(lower_domain));
        let builder = self.builder_mut();
        builder.ensure_root();
        let mut node = 0u32;
        for label in lower_domain.rsplit('.') {
            node = builder.child_or_insert(node, label);
        }
        builder.nodes[node as usize].exact.get_or_insert(value);
    }

    /// Insert an Xray suffix match (`domain:lower_domain`, matching apex + any subdomain).
    /// First insert wins per slot.
    pub(crate) fn insert_suffix(&mut self, lower_domain: &str, value: T)
    where
        T: Copy,
    {
        debug_assert!(is_indexable(lower_domain));
        let builder = self.builder_mut();
        builder.ensure_root();
        let mut node = 0u32;
        for label in lower_domain.rsplit('.') {
            node = builder.child_or_insert(node, label);
        }
        let slot = &mut builder.nodes[node as usize];
        slot.exact.get_or_insert(value);
        slot.dot.get_or_insert(value);
    }

    /// Insert an exact match (`full:lower_domain`), recording distinct duplicate
    /// slot values in the overflow map so later removals can expose shadowed entries.
    pub(crate) fn insert_exact_multi(&mut self, lower_domain: &str, value: T)
    where
        T: Copy + PartialEq,
    {
        debug_assert!(is_indexable(lower_domain));
        let builder = self.builder_mut();
        builder.ensure_root();
        let mut node = 0u32;
        for label in lower_domain.rsplit('.') {
            node = builder.child_or_insert(node, label);
        }
        let slot = &mut builder.nodes[node as usize];
        match slot.exact {
            None => slot.exact = Some(value),
            Some(existing) if existing != value => {
                let entry = builder.overflow.entry((node, MASK_EXACT)).or_default();
                if !entry.contains(&value) {
                    entry.push(value);
                }
            }
            Some(_) => {}
        }
    }

    /// Insert an Xray suffix match (`domain:lower_domain`), recording distinct
    /// duplicate slot values in the overflow map for dynamic removal support.
    pub(crate) fn insert_suffix_multi(&mut self, lower_domain: &str, value: T)
    where
        T: Copy + PartialEq,
    {
        debug_assert!(is_indexable(lower_domain));
        let builder = self.builder_mut();
        builder.ensure_root();
        let mut node = 0u32;
        for label in lower_domain.rsplit('.') {
            node = builder.child_or_insert(node, label);
        }
        let slot = &mut builder.nodes[node as usize];
        match slot.exact {
            None => slot.exact = Some(value),
            Some(existing) if existing != value => {
                let entry = builder.overflow.entry((node, MASK_EXACT)).or_default();
                if !entry.contains(&value) {
                    entry.push(value);
                }
            }
            Some(_) => {}
        }
        match slot.dot {
            None => slot.dot = Some(value),
            Some(existing) if existing != value => {
                let entry = builder.overflow.entry((node, MASK_DOT)).or_default();
                if !entry.contains(&value) {
                    entry.push(value);
                }
            }
            Some(_) => {}
        }
    }

    /// Freeze into compact flat BFS layout. Idempotent.
    pub(crate) fn seal(&mut self) {
        if matches!(self.state, TrieState::Building(_)) {
            let old = std::mem::replace(&mut self.state, TrieState::Empty);
            if let TrieState::Building(builder) = old {
                self.state = TrieState::Sealed(builder.into_sealed());
            }
        }
    }

    /// Case-insensitive membership check that also strips trailing dots (FQDN).
    /// Zero heap allocations for domains up to 256 bytes (all valid DNS names).
    #[inline]
    pub(crate) fn contains_domain(&self, domain: &str) -> bool {
        let trimmed = domain.trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.contains_normalized(trimmed);
        }
        if trimmed.len() <= 256 {
            let mut stack = [0u8; 256];
            let lower = &mut stack[..trimmed.len()];
            lower.copy_from_slice(trimmed.as_bytes());
            lower.make_ascii_lowercase();
            // ASCII case folding preserves UTF-8 validity.
            return self.contains_normalized(std::str::from_utf8(lower).unwrap());
        }
        self.contains_normalized(&trimmed.to_ascii_lowercase())
    }

    /// Membership check for a pre-lowercased domain. Zero allocations, single backward pass.
    #[inline]
    pub(crate) fn contains_normalized(&self, lower_domain: &str) -> bool {
        if lower_domain.is_empty() {
            return false;
        }
        match &self.state {
            TrieState::Empty => false,
            TrieState::Building(b) => {
                let mut node = 0u32;
                let mut remaining = lower_domain.as_bytes();
                loop {
                    let (label, is_last) = match remaining.iter().rposition(|&c| c == b'.') {
                        Some(dot) => {
                            let label = &remaining[dot + 1..];
                            remaining = &remaining[..dot];
                            (label, false)
                        }
                        None => (remaining, true),
                    };
                    let label_str = std::str::from_utf8(label).unwrap();
                    let Some(child) = b.child(node, label_str) else {
                        return false;
                    };
                    node = child;
                    let slot = &b.nodes[node as usize];
                    if is_last {
                        return slot.exact.is_some();
                    } else if slot.dot.is_some() {
                        return true;
                    }
                }
            }
            TrieState::Sealed(s) => {
                let mut node = 0usize;
                let mut remaining = lower_domain.as_bytes();
                loop {
                    let (label, is_last) = match remaining.iter().rposition(|&c| c == b'.') {
                        Some(dot) => {
                            let label = &remaining[dot + 1..];
                            remaining = &remaining[..dot];
                            (label, false)
                        }
                        None => (remaining, true),
                    };
                    let Some(child) = s.find_child(node, label) else {
                        return false;
                    };
                    node = child;
                    let mask = s.nodes[node].mask();
                    if is_last {
                        return mask & MASK_EXACT != 0;
                    } else if mask & MASK_DOT != 0 {
                        return true;
                    }
                }
            }
        }
    }

    /// Returns the **minimum** value among all exact/suffix patterns matching
    /// `lower_domain`. Used by policy-wide `DomainIndex` for first-match-wins
    /// routing dispatch. Single backward pass, zero allocations.
    #[inline]
    pub(crate) fn search_min_normalized(&self, lower_domain: &str) -> Option<T>
    where
        T: Copy + Ord,
    {
        if lower_domain.is_empty() {
            return None;
        }
        let mut best: Option<T> = None;
        match &self.state {
            TrieState::Empty => None,
            TrieState::Building(b) => {
                let mut node = 0u32;
                let mut remaining = lower_domain.as_bytes();
                loop {
                    let (label, is_last) = match remaining.iter().rposition(|&c| c == b'.') {
                        Some(dot) => {
                            let label = &remaining[dot + 1..];
                            remaining = &remaining[..dot];
                            (label, false)
                        }
                        None => (remaining, true),
                    };
                    let label_str = std::str::from_utf8(label).unwrap();
                    let Some(child) = b.child(node, label_str) else {
                        break;
                    };
                    node = child;
                    let slot = &b.nodes[node as usize];
                    let cand = if is_last { slot.exact } else { slot.dot };
                    if let Some(v) = cand {
                        best = Some(match best {
                            Some(cur) => cur.min(v),
                            None => v,
                        });
                    }
                    if is_last {
                        break;
                    }
                }
                best
            }
            TrieState::Sealed(s) => {
                let mut node = 0usize;
                let mut remaining = lower_domain.as_bytes();
                loop {
                    let (label, is_last) = match remaining.iter().rposition(|&c| c == b'.') {
                        Some(dot) => {
                            let label = &remaining[dot + 1..];
                            remaining = &remaining[..dot];
                            (label, false)
                        }
                        None => (remaining, true),
                    };
                    let Some(child) = s.find_child(node, label) else {
                        break;
                    };
                    node = child;
                    let cand = if is_last {
                        s.exact(node).copied()
                    } else {
                        s.dot(node).copied()
                    };
                    if let Some(v) = cand {
                        best = Some(match best {
                            Some(cur) => cur.min(v),
                            None => v,
                        });
                    }
                    if is_last {
                        break;
                    }
                }
                best
            }
        }
    }

    /// Like [`Self::search_min_normalized`], but skips inactive (removed) values
    /// and checks the slot overflow table when the primary value is inactive.
    #[inline]
    pub(crate) fn search_min_filtered(
        &self,
        lower_domain: &str,
        mut is_active: impl FnMut(T) -> bool,
    ) -> Option<T>
    where
        T: Copy + Ord,
    {
        if lower_domain.is_empty() {
            return None;
        }
        let mut best: Option<T> = None;
        match &self.state {
            TrieState::Empty => None,
            TrieState::Building(b) => {
                let mut node = 0u32;
                let mut remaining = lower_domain.as_bytes();
                loop {
                    let (label, is_last) = match remaining.iter().rposition(|&c| c == b'.') {
                        Some(dot) => {
                            let label = &remaining[dot + 1..];
                            remaining = &remaining[..dot];
                            (label, false)
                        }
                        None => (remaining, true),
                    };
                    let label_str = std::str::from_utf8(label).unwrap();
                    let Some(child) = b.child(node, label_str) else {
                        break;
                    };
                    node = child;
                    let slot = &b.nodes[node as usize];
                    let (cand, slot_mask) = if is_last {
                        (slot.exact, MASK_EXACT)
                    } else {
                        (slot.dot, MASK_DOT)
                    };
                    if let Some(v) = cand {
                        let chosen = if is_active(v) {
                            Some(v)
                        } else {
                            b.overflow
                                .get(&(node, slot_mask))
                                .and_then(|vals| vals.iter().copied().find(|&ov| is_active(ov)))
                        };
                        if let Some(v) = chosen {
                            best = Some(match best {
                                Some(cur) => cur.min(v),
                                None => v,
                            });
                        }
                    }
                    if is_last {
                        break;
                    }
                }
                best
            }
            TrieState::Sealed(s) => {
                let mut node = 0usize;
                let mut remaining = lower_domain.as_bytes();
                loop {
                    let (label, is_last) = match remaining.iter().rposition(|&c| c == b'.') {
                        Some(dot) => {
                            let label = &remaining[dot + 1..];
                            remaining = &remaining[..dot];
                            (label, false)
                        }
                        None => (remaining, true),
                    };
                    let Some(child) = s.find_child(node, label) else {
                        break;
                    };
                    node = child;
                    let (cand, slot_mask) = if is_last {
                        (s.exact(node).copied(), MASK_EXACT)
                    } else {
                        (s.dot(node).copied(), MASK_DOT)
                    };
                    if let Some(v) = cand {
                        let chosen = if is_active(v) {
                            Some(v)
                        } else {
                            s.overflow
                                .get(&(node as u32, slot_mask))
                                .and_then(|vals| vals.iter().copied().find(|&ov| is_active(ov)))
                        };
                        if let Some(v) = chosen {
                            best = Some(match best {
                                Some(cur) => cur.min(v),
                                None => v,
                            });
                        }
                    }
                    if is_last {
                        break;
                    }
                }
                best
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn heap_bytes(&self) -> usize {
        match &self.state {
            TrieState::Empty => 0,
            TrieState::Building(_) => 0,
            TrieState::Sealed(s) => s.heap_bytes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_suffix_match_parity() {
        let mut trie = DomainTrie::new();
        trie.insert_exact("api.example.com", ());
        trie.insert_suffix("google.com", ());
        trie.insert_suffix("co.uk", ());
        trie.seal();

        assert!(trie.contains_normalized("api.example.com"));
        assert!(!trie.contains_normalized("sub.api.example.com"));
        assert!(!trie.contains_normalized("example.com"));

        assert!(trie.contains_normalized("google.com"));
        assert!(trie.contains_normalized("www.google.com"));
        assert!(trie.contains_normalized("a.b.c.google.com"));
        assert!(!trie.contains_normalized("notgoogle.com"));
        assert!(!trie.contains_normalized("google.com.evil.org"));

        assert!(trie.contains_normalized("co.uk"));
        assert!(trie.contains_normalized("bbc.co.uk"));
        assert!(!trie.contains_normalized("uk"));
        assert!(!trie.contains_normalized("google.com."));
        assert!(!trie.contains_normalized(""));
    }

    #[test]
    fn min_index_prefers_earliest_rule_over_more_specific() {
        let mut trie = DomainTrie::<u32>::new();
        // Rule 2: broad suffix
        trie.insert_suffix("example.com", 2);
        // Rule 5: specific exact
        trie.insert_exact("sub.example.com", 5);
        // Rule 9: duplicate suffix (must NOT overwrite rule 2)
        trie.insert_suffix("example.com", 9);
        // Rule 1: unrelated exact
        trie.insert_exact("other.test", 1);
        trie.seal();

        assert_eq!(trie.search_min_normalized("sub.example.com"), Some(2));
        assert_eq!(trie.search_min_normalized("example.com"), Some(2));
        assert_eq!(trie.search_min_normalized("a.b.example.com"), Some(2));
        assert_eq!(trie.search_min_normalized("other.test"), Some(1));
        assert_eq!(trie.search_min_normalized("miss.org"), None);
    }

    #[test]
    fn exhaustive_equivalence_against_hashset() {
        use std::collections::HashSet;

        let exact_list = ["a.com", "b.a.com", "x.y.z", "single", "sub.domain.co.uk"];
        let suffix_list = ["example.com", "sub.example.org", "net", "cdn.test.io"];

        let mut exact_set = HashSet::new();
        let mut suffix_set = HashSet::new();
        let mut trie = DomainTrie::new();
        for d in exact_list {
            exact_set.insert(d.to_string());
            trie.insert_exact(d, ());
        }
        for d in suffix_list {
            suffix_set.insert(d.to_string());
            trie.insert_suffix(d, ());
        }
        trie.seal();

        let queries = [
            "",
            ".",
            "a.com",
            "a.com.",
            ".a.com",
            "b.a.com",
            "c.b.a.com",
            "x.y.z",
            "single",
            "sub.single",
            "example.com",
            "www.example.com",
            ".example.com",
            "a..example.com",
            "example.com.",
            "notexample.com",
            "sub.example.org",
            "deep.sub.example.org",
            "example.org",
            "net",
            "foo.net",
            "a.b.c.net",
            "cdn.test.io",
            "edge.cdn.test.io",
            "test.io",
            "sub.domain.co.uk",
            "domain.co.uk",
        ];
        for q in queries {
            let expected = exact_set.contains(q)
                || suffix_set.contains(q)
                || q.match_indices('.')
                    .any(|(dot, _)| suffix_set.contains(&q[dot + 1..]));
            assert_eq!(
                trie.contains_normalized(q),
                expected,
                "mismatch for query {q:?}"
            );
        }
    }

    #[test]
    fn sealed_labels_are_lexicographically_sorted_and_multi_filter_works() {
        let mut trie = DomainTrie::<u32>::new();
        trie.insert_suffix_multi("zeta.com", 1);
        trie.insert_suffix_multi("alpha.com", 2);
        trie.insert_suffix_multi("zeta.com", 5);
        trie.insert_exact_multi("sub.zeta.com", 7);
        trie.insert_exact_multi("sub.zeta.com", 9);
        trie.insert_exact_multi("beta.org", 3);
        trie.seal();

        // Verify labels arena is in strictly ascending lexicographic order.
        if let TrieState::Sealed(ref s) = trie.state {
            let mut prev: Option<&[u8]> = None;
            let mut start = 0usize;
            for (i, &b) in s.labels.iter().enumerate() {
                if b == b'.' {
                    let lbl = &s.labels[start..i];
                    if let Some(p) = prev {
                        assert!(p < lbl, "labels out of order: {:?} >= {:?}", p, lbl);
                    }
                    prev = Some(lbl);
                    start = i + 1;
                }
            }
            assert_eq!(start, s.labels.len());
        } else {
            panic!("expected sealed trie");
        }

        // All active -> rule 1 wins for sub.zeta.com.
        assert_eq!(trie.search_min_filtered("sub.zeta.com", |_| true), Some(1));
        // Remove rule 1 -> shadowed suffix rule 5 wins over exact rule 7.
        assert_eq!(
            trie.search_min_filtered("sub.zeta.com", |id| id != 1),
            Some(5)
        );
        // Remove rules 1 and 5 -> exact rule 7 wins.
        assert_eq!(
            trie.search_min_filtered("sub.zeta.com", |id| id != 1 && id != 5),
            Some(7)
        );
        // Remove rules 1, 5, 7 -> shadowed exact rule 9 wins.
        assert_eq!(
            trie.search_min_filtered("sub.zeta.com", |id| id == 9),
            Some(9)
        );
        // Remove all matching -> None.
        assert_eq!(trie.search_min_filtered("sub.zeta.com", |_| false), None);
    }

    #[test]
    fn prefix_keys_and_high_fanout_bucket_table_are_lossless() {
        let mut trie = DomainTrie::<u32>::new();
        let mut inserted = Vec::new();
        let mut id = 1u32;

        // 1-3 byte labels, shared 4-byte prefixes, digits, hyphens, underscores,
        // and non-DNS ASCII/UTF-8 bytes under `.com` (> 256 children to trigger fanout table).
        for short in [
            "a", "ab", "abc", "abcd", "abcde", "abcdf", "a1", "0", "9", "-", "_", "!", "~", "A",
            "Z", "ä",
        ] {
            let d = format!("{short}.com");
            trie.insert_exact(&d, id);
            inserted.push((d, id));
            id += 1;
        }
        for c in b'a'..=b'z' {
            for i in 0..15 {
                let d = format!("{}{i:02}-node.com", c as char);
                trie.insert_suffix(&d, id);
                inserted.push((d, id));
                id += 1;
            }
        }
        for i in 0..20 {
            let d = format!("{i}-num.com");
            trie.insert_exact(&d, id);
            inserted.push((d, id));
            id += 1;
        }
        trie.seal();

        if let TrieState::Sealed(ref s) = trie.state {
            assert!(
                !s.fanout_nodes.is_empty(),
                "expected high-fanout table for .com with > 256 children"
            );
            assert_eq!(s.prefix_keys.len() + 1, s.nodes.len());
        } else {
            panic!("expected sealed trie");
        }

        for (d, expected) in &inserted {
            assert_eq!(
                trie.search_min_normalized(d),
                Some(*expected),
                "mismatch for {d}"
            );
        }
        for miss in [
            "",
            ".com",
            "com",
            "abce.com",
            "abcdd.com",
            "zzzz.com",
            "0000.com",
            "?.com",
            "\x7f.com",
            "ö.com",
            "a..com",
        ] {
            assert_eq!(
                trie.search_min_normalized(miss),
                None,
                "unexpected match for {miss:?}"
            );
        }
    }
}
