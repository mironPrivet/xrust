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

struct Builder<T> {
    nodes: Vec<BuildNode<T>>,
    edges: HashMap<(u32, u32), u32, FastBuild>,
    labels: HashMap<Box<str>, u32, FastBuild>,
}

impl<T> Builder<T> {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: HashMap::default(),
            labels: HashMap::default(),
        }
    }

    fn ensure_root(&mut self) {
        if self.nodes.is_empty() {
            self.labels.insert(Box::from(""), 0);
            self.nodes.push(BuildNode {
                label: 0,
                exact: None,
                dot: None,
            });
        }
    }

    fn child_or_insert(&mut self, parent: u32, label: &str) -> u32 {
        let id = match self.labels.get(label) {
            Some(&id) => id,
            None => {
                let id = u32::try_from(self.labels.len()).expect("domain trie label id overflow");
                self.labels.insert(Box::from(label), id);
                id
            }
        };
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
        let id = *self.labels.get(label)?;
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

        let mut label_by_id: Vec<&str> = vec![""; self.labels.len()];
        for (label, &id) in &self.labels {
            label_by_id[id as usize] = label;
        }
        let nodes = &self.nodes;
        for p in 0..n {
            let group = &mut children_old[run(p)];
            group.sort_unstable_by(|&a, &b| {
                let la = label_by_id[nodes[a as usize].label as usize].as_bytes();
                let lb = label_by_id[nodes[b as usize].label as usize].as_bytes();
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

        let total_label_bytes: usize = label_by_id.iter().map(|l| l.len() + 1).sum();
        assert!(
            u32::try_from(total_label_bytes).is_ok(),
            "DomainTrie: label arena exceeds u32 range"
        );
        let mut label_offset: Vec<u32> = Vec::with_capacity(label_by_id.len());
        let mut labels: Vec<u8> = Vec::with_capacity(total_label_bytes);
        for label in &label_by_id {
            label_offset.push(labels.len() as u32);
            labels.extend_from_slice(label.as_bytes());
            labels.push(b'.');
        }
        drop(label_by_id);

        let is_zst = std::mem::size_of::<T>() == 0;
        let mut sealed_nodes: Vec<Node> = Vec::with_capacity(n + 1);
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
            sealed_nodes.push(Node {
                label: label_offset[node.label as usize],
                child_mask: first_child[new_idx] | (u32::from(mask) << MASK_SHIFT),
            });
        }
        sealed_nodes.push(Node {
            label: 0,
            child_mask: n as u32,
        });

        Sealed {
            nodes: sealed_nodes.into_boxed_slice(),
            values: values.into_boxed_slice(),
            value_base: value_base.into_boxed_slice(),
            labels: labels.into_boxed_slice(),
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
    values: Box<[T]>,
    value_base: Box<[u32]>,
    labels: Box<[u8]>,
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
        let start = self.nodes[node].first_child();
        let end = self.nodes[node + 1].first_child();
        self.nodes[start..end]
            .binary_search_by(|c| self.cmp_label(c.label, label))
            .ok()
            .map(|i| start + i)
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
}
