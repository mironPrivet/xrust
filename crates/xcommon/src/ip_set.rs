//! Compact, immutable IP range sets for GEOIP / IP-ASN / ipcidr rule-sets.
//!
//! A set is two sorted, disjoint, coalesced interval lists (IPv4 and IPv6),
//! each stored as parallel `starts` / `ends` arrays. Membership is one
//! binary search over `starts` (4-byte stride for IPv4) plus one bounds
//! check — no pointer chasing. Memory is 8 bytes per IPv4 interval and
//! 32 bytes per IPv6 interval after coalescing, versus one 16-byte heap
//! node per prefix *bit* for the Patricia trie this replaces.
//!
//! Adjacent and overlapping networks merge into one interval at build time,
//! which preserves membership exactly (a rule-set matches an address iff
//! some entry contains it) while typically shrinking country tables by a
//! large factor.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// Sorted, disjoint inclusive intervals over one address family.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Intervals<A: Copy + Ord> {
    starts: Box<[A]>,
    ends: Box<[A]>,
}

impl<A: Copy + Ord> Intervals<A> {
    #[cfg(test)]
    #[inline]
    fn contains(&self, addr: A) -> bool {
        // Index of the last interval whose start is <= addr.
        let idx = self.starts.partition_point(|&start| start <= addr);
        idx > 0 && addr <= self.ends[idx - 1]
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    fn len(&self) -> usize {
        self.starts.len()
    }

    /// Coalesce an unordered list of inclusive intervals.
    fn from_unsorted(mut ranges: Vec<(A, A)>, next: impl Fn(A) -> Option<A>) -> Self {
        ranges.sort_unstable();
        let mut starts: Vec<A> = Vec::with_capacity(ranges.len());
        let mut ends: Vec<A> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            if let Some(last_end) = ends.last_mut() {
                // Overlapping or adjacent: extend the previous interval.
                let touches = start <= *last_end || next(*last_end) == Some(start);
                if touches {
                    if end > *last_end {
                        *last_end = end;
                    }
                    continue;
                }
            }
            starts.push(start);
            ends.push(end);
        }
        Self {
            starts: starts.into_boxed_slice(),
            ends: ends.into_boxed_slice(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum V4Index {
    /// `/8` first-octet bucket offset table (256 buckets, ~1 KiB) for
    /// medium tables (`256 <= v4.len() < 1024`).
    Slash8(Box<[u32; 257]>),
    /// `/12` bucket offset table (4096 buckets, ~16 KiB, fits in L1d) for
    /// large tables (`v4.len() >= 1024`).
    Slash12(Box<[u32; 4097]>),
}

/// Immutable IPv4 + IPv6 range set. Build with [`IpRangeSetBuilder`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpRangeSet {
    v4: Intervals<u32>,
    /// Optional prefix bucket offset table built when `v4.len() >= 256` (`/8`)
    /// or `v4.len() >= 1024` (`/12`).
    ///
    /// For prefix length `P` (`8` or `12`, `buckets = 1 << P`, `shift = 32 - P`),
    /// `offsets[b]` is the smallest index `i` with `v4.starts[i] >= (b << shift)`,
    /// and `offsets[buckets] == v4.len()`.
    ///
    /// Because intervals are sorted and disjoint, for any address `a` with
    /// `b = (a >> shift) as usize`:
    /// - every `i < offsets[b]` has `starts[i] < (b << shift) <= a`,
    /// - every `i >= offsets[b + 1]` has `starts[i] >= ((b + 1) << shift) > a`.
    ///
    /// Therefore `offsets[b] + starts[offsets[b]..offsets[b + 1]].partition_point(|&s| s <= a)`
    /// equals `starts.partition_point(|&s| s <= a)` identically, including when
    /// an interval starting in an earlier bucket crosses into bucket `b`.
    v4_index: Option<V4Index>,
    v6: Intervals<u128>,
    /// Optional `/12` (`addr >> 116`) 4096-bucket offset table built when
    /// `v6.len() >= 256`.
    v6_index: Option<Box<[u32; 4097]>>,
}

const V4_INDEX_THRESHOLD: usize = 256;
const V4_INDEX12_THRESHOLD: usize = 1024;
const V6_INDEX_THRESHOLD: usize = 256;

fn build_v4_index(starts: &[u32]) -> Option<V4Index> {
    if starts.len() < V4_INDEX_THRESHOLD {
        return None;
    }
    if starts.len() >= V4_INDEX12_THRESHOLD {
        let mut offsets = Box::new([0u32; 4097]);
        let mut idx = 0usize;
        for (b, slot) in offsets.iter_mut().enumerate().take(4096) {
            let prefix = (b as u32) << 20;
            while idx < starts.len() && starts[idx] < prefix {
                idx += 1;
            }
            *slot = idx as u32;
        }
        offsets[4096] = starts.len() as u32;
        return Some(V4Index::Slash12(offsets));
    }
    let mut offsets = Box::new([0u32; 257]);
    let mut idx = 0usize;
    for (b, slot) in offsets.iter_mut().enumerate().take(256) {
        let prefix = (b as u32) << 24;
        while idx < starts.len() && starts[idx] < prefix {
            idx += 1;
        }
        *slot = idx as u32;
    }
    offsets[256] = starts.len() as u32;
    Some(V4Index::Slash8(offsets))
}

fn build_v6_index(starts: &[u128]) -> Option<Box<[u32; 4097]>> {
    if starts.len() < V6_INDEX_THRESHOLD {
        return None;
    }
    let mut offsets = Box::new([0u32; 4097]);
    let mut idx = 0usize;
    for (b, slot) in offsets.iter_mut().enumerate().take(4096) {
        let prefix = (b as u128) << 116;
        while idx < starts.len() && starts[idx] < prefix {
            idx += 1;
        }
        *slot = idx as u32;
    }
    offsets[4096] = starts.len() as u32;
    Some(offsets)
}

impl IpRangeSet {
    /// Build directly from networks; convenience over the builder.
    pub fn from_nets<I: IntoIterator<Item = IpNet>>(nets: I) -> Self {
        let mut builder = IpRangeSetBuilder::default();
        for net in nets {
            builder.add(net);
        }
        builder.build()
    }

    #[inline]
    fn v4_partition_point(&self, addr: u32) -> usize {
        match self.v4_index.as_ref() {
            Some(V4Index::Slash12(offsets)) => {
                let bucket = (addr >> 20) as usize;
                let lo = offsets[bucket] as usize;
                let hi = offsets[bucket + 1] as usize;
                lo + self.v4.starts[lo..hi].partition_point(|&start| start <= addr)
            }
            Some(V4Index::Slash8(offsets)) => {
                let bucket = (addr >> 24) as usize;
                let lo = offsets[bucket] as usize;
                let hi = offsets[bucket + 1] as usize;
                lo + self.v4.starts[lo..hi].partition_point(|&start| start <= addr)
            }
            None => self.v4.starts.partition_point(|&start| start <= addr),
        }
    }

    #[inline]
    fn v6_partition_point(&self, addr: u128) -> usize {
        if let Some(offsets) = self.v6_index.as_deref() {
            let bucket = (addr >> 116) as usize;
            let lo = offsets[bucket] as usize;
            let hi = offsets[bucket + 1] as usize;
            lo + self.v6.starts[lo..hi].partition_point(|&start| start <= addr)
        } else {
            self.v6.starts.partition_point(|&start| start <= addr)
        }
    }

    #[inline]
    pub fn contains(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => self.contains_v6(v6),
        }
    }

    #[inline]
    pub fn contains_v4(&self, addr: Ipv4Addr) -> bool {
        let a = u32::from(addr);
        let idx = self.v4_partition_point(a);
        idx > 0 && a <= self.v4.ends[idx - 1]
    }

    #[inline]
    pub fn contains_v6(&self, addr: Ipv6Addr) -> bool {
        let a = u128::from(addr);
        let idx = self.v6_partition_point(a);
        idx > 0 && a <= self.v6.ends[idx - 1]
    }

    /// True iff every address of `net` is in the set.
    pub fn covers(&self, net: IpNet) -> bool {
        match net {
            IpNet::V4(v4) => {
                let (start, end) = v4_bounds(v4);
                let idx = self.v4_partition_point(start);
                idx > 0 && end <= self.v4.ends[idx - 1]
            }
            IpNet::V6(v6) => {
                let (start, end) = v6_bounds(v6);
                let idx = self.v6_partition_point(start);
                idx > 0 && end <= self.v6.ends[idx - 1]
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn has_v4(&self) -> bool {
        !self.v4.is_empty()
    }

    pub fn has_v6(&self) -> bool {
        !self.v6.is_empty()
    }

    /// Number of coalesced intervals (IPv4, IPv6).
    pub fn interval_counts(&self) -> (usize, usize) {
        (self.v4.len(), self.v6.len())
    }

    /// Heap bytes held by the interval arrays and optional prefix indices.
    pub fn heap_bytes(&self) -> usize {
        let v4_idx_bytes = match self.v4_index {
            Some(V4Index::Slash8(_)) => std::mem::size_of::<[u32; 257]>(),
            Some(V4Index::Slash12(_)) => std::mem::size_of::<[u32; 4097]>(),
            None => 0,
        };
        let v6_idx_bytes =
            usize::from(self.v6_index.is_some()) * std::mem::size_of::<[u32; 4097]>();
        self.v4.len() * 2 * std::mem::size_of::<u32>()
            + self.v6.len() * 2 * std::mem::size_of::<u128>()
            + v4_idx_bytes
            + v6_idx_bytes
    }
}

/// Accumulates networks, then coalesces them into an [`IpRangeSet`].
#[derive(Debug, Default)]
pub struct IpRangeSetBuilder {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeSetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => self.add_v4(v4),
            IpNet::V6(v6) => self.add_v6(v6),
        }
    }

    pub fn add_v4(&mut self, net: Ipv4Net) {
        let (start, end) = v4_bounds(net);
        self.add_v4_range(start, end);
    }

    pub fn add_v6(&mut self, net: Ipv6Net) {
        let (start, end) = v6_bounds(net);
        self.add_v6_range(start, end);
    }

    /// Adds an inclusive IPv4 address range `[start, end]`.
    ///
    /// Inverted ranges (`start > end`) are ignored.
    #[inline]
    pub fn add_v4_range(&mut self, start: u32, end: u32) {
        if start <= end {
            push_merging(&mut self.v4, start, end, |a| a.checked_add(1));
        }
    }

    /// Adds an inclusive IPv6 address range `[start, end]`.
    ///
    /// Inverted ranges (`start > end`) are ignored.
    #[inline]
    pub fn add_v6_range(&mut self, start: u128, end: u128) {
        if start <= end {
            push_merging(&mut self.v6, start, end, |a| a.checked_add(1));
        }
    }

    /// Adds an inclusive IP address range `[start, end]` when both endpoints
    /// belong to the same address family and `start <= end`.
    ///
    /// Returns `true` if the range was valid and added, or `false` if the
    /// address families differed or `start > end`.
    #[inline]
    pub fn add_ip_range(&mut self, start: IpAddr, end: IpAddr) -> bool {
        match (start, end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                let (s, e) = (u32::from(s), u32::from(e));
                if s > e {
                    return false;
                }
                push_merging(&mut self.v4, s, e, |a| a.checked_add(1));
                true
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                let (s, e) = (u128::from(s), u128::from(e));
                if s > e {
                    return false;
                }
                push_merging(&mut self.v6, s, e, |a| a.checked_add(1));
                true
            }
            _ => false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn build(self) -> IpRangeSet {
        let v4 = Intervals::from_unsorted(self.v4, |a| a.checked_add(1));
        let v4_index = build_v4_index(&v4.starts);
        let v6 = Intervals::from_unsorted(self.v6, |a| a.checked_add(1));
        let v6_index = build_v6_index(&v6.starts);
        IpRangeSet {
            v4,
            v4_index,
            v6,
            v6_index,
        }
    }
}

/// Append an interval, folding it into the previous one when it overlaps
/// or touches it. Sources such as an MMDB walk emit networks in address
/// order, so this keeps the pending list at its coalesced size instead of
/// buffering every raw network until `build` (the walk of one large
/// country otherwise peaks at several MiB of `u128` pairs). Unordered input
/// simply falls through to `build`'s sort-and-merge.
#[inline]
fn push_merging<A: Copy + Ord>(
    pending: &mut Vec<(A, A)>,
    start: A,
    end: A,
    next: impl Fn(A) -> Option<A>,
) {
    if let Some(last) = pending.last_mut() {
        let touches = start >= last.0 && (start <= last.1 || next(last.1) == Some(start));
        if touches {
            if end > last.1 {
                last.1 = end;
            }
            return;
        }
    }
    pending.push((start, end));
}

#[inline]
fn v4_bounds(net: Ipv4Net) -> (u32, u32) {
    (u32::from(net.network()), u32::from(net.broadcast()))
}

#[inline]
fn v6_bounds(net: Ipv6Net) -> (u128, u128) {
    (u128::from(net.network()), u128::from(net.broadcast()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[&str]) -> IpRangeSet {
        IpRangeSet::from_nets(entries.iter().map(|e| e.parse().unwrap()))
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_set_contains_nothing() {
        let s = IpRangeSet::default();
        assert!(s.is_empty());
        assert!(!s.contains(ip("0.0.0.0")));
        assert!(!s.contains(ip("255.255.255.255")));
        assert!(!s.contains(ip("::")));
    }

    #[test]
    fn membership_matches_prefix_semantics() {
        let s = set(&["10.0.0.0/8", "192.168.1.0/24", "2001:db8::/32", "fd00::/8"]);
        assert!(s.contains(ip("10.1.2.3")));
        assert!(s.contains(ip("10.0.0.0")));
        assert!(s.contains(ip("10.255.255.255")));
        assert!(!s.contains(ip("11.0.0.0")));
        assert!(!s.contains(ip("9.255.255.255")));
        assert!(s.contains(ip("192.168.1.77")));
        assert!(!s.contains(ip("192.168.2.1")));
        assert!(s.contains(ip("2001:db8::1")));
        assert!(!s.contains(ip("2001:db9::1")));
        assert!(s.contains(ip("fd12::1")));
        assert!(!s.contains(ip("fe80::1")));
    }

    #[test]
    fn adjacent_and_nested_networks_coalesce() {
        let s = set(&[
            "10.0.0.0/24",
            "10.0.1.0/24",
            "10.0.0.128/25", // nested
            "10.0.2.0/23",   // adjacent to the /23 formed above
            "10.0.8.0/24",   // gap
        ]);
        assert_eq!(s.interval_counts(), (2, 0));
        assert!(s.contains(ip("10.0.3.255")));
        assert!(!s.contains(ip("10.0.4.0")));
        assert!(s.contains(ip("10.0.8.1")));
    }

    #[test]
    fn adjacent_ipv6_networks_coalesce() {
        let s = set(&["2001:db8::/32", "2001:db9::/32"]);
        assert_eq!(s.interval_counts(), (0, 1));
        assert!(s.contains(ip("2001:db8::1")));
        assert!(s.contains(ip("2001:db9:ffff::1")));
        assert!(!s.contains(ip("2001:dba::1")));
        assert!(!s.contains(ip("2001:db7:ffff::1")));
    }

    #[test]
    fn builder_add_v4_matches_add() {
        let mut a = IpRangeSetBuilder::new();
        let mut b = IpRangeSetBuilder::new();
        assert!(a.is_empty());
        for net in ["10.0.1.0/24", "10.0.3.0/24", "10.0.2.0/24"] {
            let net: Ipv4Net = net.parse().unwrap();
            a.add_v4(net);
            b.add(IpNet::V4(net));
        }
        assert!(!a.is_empty());
        let (a, b) = (a.build(), b.build());
        assert_eq!(a, b);
        assert_eq!(a.interval_counts(), (1, 0));
        assert!(a.has_v4() && !a.has_v6());
    }

    #[test]
    fn covers_requires_full_containment() {
        let s = set(&["10.0.0.0/9", "10.128.0.0/9", "2001:db8::/48"]);
        assert!(s.covers("10.0.0.0/8".parse().unwrap()));
        assert!(s.covers("10.5.0.0/16".parse().unwrap()));
        assert!(!s.covers("10.0.0.0/7".parse().unwrap()));
        assert!(!s.covers("11.0.0.0/8".parse().unwrap()));
        assert!(s.covers("2001:db8::/64".parse().unwrap()));
        assert!(!s.covers("2001:db8::/32".parse().unwrap()));
    }

    #[test]
    fn full_address_space_edges() {
        let s = set(&["0.0.0.0/0", "::/0"]);
        assert_eq!(s.interval_counts(), (1, 1));
        assert!(s.contains(ip("0.0.0.0")));
        assert!(s.contains(ip("255.255.255.255")));
        assert!(s.contains(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        let top = set(&["255.255.255.0/24", "255.255.254.0/24"]);
        assert_eq!(top.interval_counts(), (1, 0));
        assert!(top.contains(ip("255.255.255.255")));
    }

    #[test]
    fn coalescing_preserves_membership_exhaustively() {
        // Every /28 across a small window, inserted in shuffled order with
        // duplicates: membership of each address must equal the naive check.
        let mut nets: Vec<Ipv4Net> = Vec::new();
        let mut seed = 0x1234_5678u32;
        for i in 0..64u32 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            if !seed.is_multiple_of(3) {
                let base = 0x0A00_0000 + i * 16;
                nets.push(Ipv4Net::new(Ipv4Addr::from(base), 28).unwrap());
                nets.push(Ipv4Net::new(Ipv4Addr::from(base), 28).unwrap());
            }
        }
        let s = IpRangeSet::from_nets(nets.iter().map(|n| IpNet::V4(*n)));
        for addr in 0x0A00_0000u32 - 8..0x0A00_0000 + 64 * 16 + 8 {
            let a = Ipv4Addr::from(addr);
            let naive = nets.iter().any(|n| n.contains(&a));
            assert_eq!(s.contains(IpAddr::V4(a)), naive, "addr {a}");
        }
    }

    /// Reference CIDR decomposition for testing `add_v4_range` / `add_v6_range`.
    fn add_v4_range_via_cidrs(builder: &mut IpRangeSetBuilder, mut cur: u32, end: u32) {
        loop {
            let trailing = cur.trailing_zeros();
            let max_span = end - cur;
            let mut prefix = 32 - trailing;
            while prefix < 32 {
                let span = if prefix == 0 {
                    u32::MAX
                } else {
                    (1u32 << (32 - prefix)) - 1
                };
                if span <= max_span {
                    break;
                }
                prefix += 1;
            }
            builder.add_v4(Ipv4Net::new(Ipv4Addr::from(cur), prefix as u8).unwrap());
            let step = if prefix == 0 {
                u32::MAX
            } else {
                (1u32 << (32 - prefix)) - 1
            };
            if cur.saturating_add(step) >= end {
                break;
            }
            cur = cur + step + 1;
        }
    }

    fn add_v6_range_via_cidrs(builder: &mut IpRangeSetBuilder, mut cur: u128, end: u128) {
        loop {
            let trailing = cur.trailing_zeros();
            let max_span = end - cur;
            let mut prefix = 128 - trailing;
            while prefix < 128 {
                let span = if prefix == 0 {
                    u128::MAX
                } else {
                    (1u128 << (128 - prefix)) - 1
                };
                if span <= max_span {
                    break;
                }
                prefix += 1;
            }
            builder.add_v6(Ipv6Net::new(Ipv6Addr::from(cur), prefix as u8).unwrap());
            let step = if prefix == 0 {
                u128::MAX
            } else {
                (1u128 << (128 - prefix)) - 1
            };
            if cur.saturating_add(step) >= end {
                break;
            }
            cur = cur + step + 1;
        }
    }

    #[test]
    fn direct_ranges_match_cidr_decomposition_and_handle_edges() {
        let v4_ranges: &[(u32, u32)] = &[
            (0, 0),
            (
                u32::from(Ipv4Addr::new(10, 0, 0, 3)),
                u32::from(Ipv4Addr::new(10, 0, 2, 200)),
            ),
            (
                u32::from(Ipv4Addr::new(10, 0, 2, 201)),
                u32::from(Ipv4Addr::new(10, 0, 3, 17)),
            ),
            (
                u32::from(Ipv4Addr::new(172, 16, 5, 1)),
                u32::from(Ipv4Addr::new(172, 20, 0, 99)),
            ),
            (u32::MAX - 5, u32::MAX),
        ];
        let v6_ranges: &[(u128, u128)] = &[
            (0, 0),
            (
                u128::from("2001:db8::3".parse::<Ipv6Addr>().unwrap()),
                u128::from("2001:db8:1::ff".parse::<Ipv6Addr>().unwrap()),
            ),
            (
                u128::from("2001:db8:1::100".parse::<Ipv6Addr>().unwrap()),
                u128::from("2001:db8:2::5".parse::<Ipv6Addr>().unwrap()),
            ),
            (u128::MAX - 10, u128::MAX),
        ];

        let mut direct = IpRangeSetBuilder::new();
        let mut via_cidrs = IpRangeSetBuilder::new();
        let mut via_ip_range = IpRangeSetBuilder::new();

        for &(s, e) in v4_ranges {
            direct.add_v4_range(s, e);
            add_v4_range_via_cidrs(&mut via_cidrs, s, e);
            assert!(via_ip_range
                .add_ip_range(IpAddr::V4(Ipv4Addr::from(s)), IpAddr::V4(Ipv4Addr::from(e)),));
        }
        for &(s, e) in v6_ranges {
            direct.add_v6_range(s, e);
            add_v6_range_via_cidrs(&mut via_cidrs, s, e);
            assert!(via_ip_range
                .add_ip_range(IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(e)),));
        }

        // Inverted ranges and mismatched families are safely ignored.
        direct.add_v4_range(100, 99);
        direct.add_v6_range(100, 99);
        assert!(!via_ip_range.add_ip_range(ip("10.0.0.2"), ip("10.0.0.1")));
        assert!(!via_ip_range.add_ip_range(ip("::2"), ip("::1")));
        assert!(!via_ip_range.add_ip_range(ip("10.0.0.1"), ip("::1")));
        assert!(!via_ip_range.add_ip_range(ip("::1"), ip("10.0.0.1")));

        let a = direct.build();
        let b = via_cidrs.build();
        let c = via_ip_range.build();
        assert_eq!(a, b);
        assert_eq!(a, c);

        // Full-space direct range matches /0.
        let mut full = IpRangeSetBuilder::new();
        full.add_v4_range(0, u32::MAX);
        full.add_v6_range(0, u128::MAX);
        assert_eq!(full.build(), set(&["0.0.0.0/0", "::/0"]));
    }

    #[test]
    fn v4_slash8_index_handles_cross_bucket_and_boundaries() {
        let mut builder = IpRangeSetBuilder::new();

        // Cross-/8 intervals spanning multiple first-octet buckets, including
        // exact 0.0.0.0 and 255.255.255.255 boundaries.
        builder.add_v4_range(0, 0x0000_000f); // 0.0.0.0..=0.0.0.15
        builder.add_v4_range(0x0100_0000, 0x05ff_ffff); // 1.0.0.0..=5.255.255.255 (spans 5 buckets)
        builder.add_v4_range(0x0a80_0000, 0x0c40_0000); // 10.128.0.0..=12.64.0.0 (partial start & end)
        builder.add_v4_range(0xfe00_0000, u32::MAX); // 254.0.0.0..=255.255.255.255 (spans into 255/8)

        // Add >= 256 disjoint intervals across buckets 20..220 to activate the /8 table.
        for i in 0..300u32 {
            let bucket = 20 + (i % 200);
            let sub = (i / 200) * 4 + 1;
            let start = (bucket << 24) | (sub << 8);
            let end = start + 15;
            builder.add_v4_range(start, end);
        }

        let set = builder.build();
        assert!(set.interval_counts().0 >= V4_INDEX_THRESHOLD);
        assert!(set.v4_index.is_some());
        assert_eq!(
            set.heap_bytes(),
            set.interval_counts().0 * 2 * std::mem::size_of::<u32>()
                + std::mem::size_of::<[u32; 257]>()
        );

        // Build an unindexed baseline comparison directly against `Intervals::contains`.
        let check = |addr: u32| {
            let expected = set.v4.contains(addr);
            let actual = set.contains_v4(Ipv4Addr::from(addr));
            assert_eq!(
                actual,
                expected,
                "mismatch at {} ({addr:#010x})",
                Ipv4Addr::from(addr)
            );
        };

        // Check every /8 bucket boundary (first addr, last addr, +/- 1) across all 256 buckets.
        for b in 0..256u32 {
            let base = b << 24;
            let top = base | 0x00ff_ffff;
            check(base);
            check(base.saturating_sub(1));
            check(base.saturating_add(1));
            check(base | 0x0080_0000);
            check(top);
            check(top.saturating_sub(1));
            check(top.saturating_add(1));
        }

        // Check around every stored interval endpoint.
        for i in 0..set.v4.len() {
            let s = set.v4.starts[i];
            let e = set.v4.ends[i];
            check(s.saturating_sub(1));
            check(s);
            check(s.saturating_add(1));
            check(e.saturating_sub(1));
            check(e);
            check(e.saturating_add(1));
        }

        // Explicit spot checks on cross-/8 intervals and `covers`.
        assert!(set.contains_v4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!set.contains_v4(Ipv4Addr::new(0, 0, 0, 16)));
        assert!(set.contains_v4(Ipv4Addr::new(3, 123, 45, 67)));
        assert!(!set.contains_v4(Ipv4Addr::new(6, 0, 0, 0)));
        assert!(!set.contains_v4(Ipv4Addr::new(10, 127, 255, 255)));
        assert!(set.contains_v4(Ipv4Addr::new(10, 128, 0, 0)));
        assert!(set.contains_v4(Ipv4Addr::new(11, 99, 88, 77)));
        assert!(set.contains_v4(Ipv4Addr::new(12, 64, 0, 0)));
        assert!(!set.contains_v4(Ipv4Addr::new(12, 64, 0, 1)));
        assert!(set.contains_v4(Ipv4Addr::new(255, 255, 255, 255)));

        assert!(set.covers("2.0.0.0/8".parse().unwrap()));
        assert!(set.covers("4.0.0.0/7".parse().unwrap()));
        assert!(set.covers("11.0.0.0/8".parse().unwrap()));
        assert!(!set.covers("10.0.0.0/8".parse().unwrap()));
        assert!(set.covers("254.0.0.0/7".parse().unwrap()));
        assert!(set.covers("255.0.0.0/8".parse().unwrap()));
    }

    #[test]
    fn v4_slash8_index_single_dense_bucket_and_threshold() {
        // Below threshold: no index allocated.
        let mut small = IpRangeSetBuilder::new();
        for i in 0..255u32 {
            let s = 0x0A00_0000 + i * 4;
            small.add_v4_range(s, s + 1);
        }
        let small = small.build();
        assert_eq!(small.interval_counts(), (255, 0));
        assert!(small.v4_index.is_none());

        // At/above threshold all packed into one single /8 bucket (10.0.0.0/8).
        let mut dense = IpRangeSetBuilder::new();
        for i in 0..300u32 {
            let s = 0x0A00_0000 + i * 4;
            dense.add_v4_range(s, s + 1);
        }
        let dense = dense.build();
        assert_eq!(dense.interval_counts(), (300, 0));
        assert!(dense.v4_index.is_some());

        assert!(!dense.contains_v4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!dense.contains_v4(Ipv4Addr::new(9, 255, 255, 255)));
        assert!(!dense.contains_v4(Ipv4Addr::new(11, 0, 0, 0)));
        assert!(!dense.contains_v4(Ipv4Addr::new(255, 255, 255, 255)));
        for addr in (0x0A00_0000u32 - 4)..(0x0A00_0000 + 300 * 4 + 4) {
            assert_eq!(
                dense.contains_v4(Ipv4Addr::from(addr)),
                dense.v4.contains(addr),
                "addr {addr:#010x}"
            );
        }
    }

    #[test]
    fn v4_slash12_index_handles_cross_bucket_and_boundaries() {
        let mut builder = IpRangeSetBuilder::new();
        // Cross-/12 intervals including 0.0.0.0 and 255.255.255.255.
        builder.add_v4_range(0, 0x0000_00ff);
        builder.add_v4_range(0x0100_0000, 0x015f_ffff); // spans 6 /12 buckets
        builder.add_v4_range(0x0a08_0000, 0x0a24_0000); // partial start & end across /12
        builder.add_v4_range(0xffe0_0000, u32::MAX);

        for i in 0..1100u32 {
            let bucket = 0x200 + (i % 3000);
            let sub = (i / 3000) * 16 + 1;
            let start = (bucket << 20) | (sub << 8);
            builder.add_v4_range(start, start + 15);
        }

        let set = builder.build();
        assert!(set.interval_counts().0 >= V4_INDEX12_THRESHOLD);
        assert!(matches!(set.v4_index, Some(V4Index::Slash12(_))));
        assert_eq!(
            set.heap_bytes(),
            set.interval_counts().0 * 2 * std::mem::size_of::<u32>()
                + std::mem::size_of::<[u32; 4097]>()
        );

        let check = |addr: u32| {
            assert_eq!(
                set.contains_v4(Ipv4Addr::from(addr)),
                set.v4.contains(addr),
                "v4 /12 mismatch at {addr:#010x}"
            );
        };
        for b in 0..4096u32 {
            let base = b << 20;
            check(base);
            check(base.saturating_sub(1));
            check(base | 0x000f_ffff);
        }
        for i in 0..set.v4.len() {
            let s = set.v4.starts[i];
            let e = set.v4.ends[i];
            check(s.saturating_sub(1));
            check(s);
            check(e);
            check(e.saturating_add(1));
        }
        assert!(set.covers("1.16.0.0/12".parse().unwrap()));
        assert!(!set.covers("10.0.0.0/12".parse().unwrap()));
    }

    #[test]
    fn v6_slash12_index_handles_cross_bucket_and_boundaries() {
        let mut builder = IpRangeSetBuilder::new();
        builder.add_v6_range(0, 0x0000_00ff);
        builder.add_v6_range(
            0x2001_0000u128 << 96,
            (0x2003_ffffu128 << 96) | ((1u128 << 96) - 1),
        );
        builder.add_v6_range(0x2400_8000u128 << 96, 0x2402_4000u128 << 96);
        builder.add_v6_range(0xffe0_0000u128 << 96, u128::MAX);

        for i in 0..300u128 {
            let bucket = 0x260 + (i % 500);
            let sub = (i / 500) * 4 + 1;
            let start = (bucket << 116) | (sub << 64);
            builder.add_v6_range(start, start + 0xffff);
        }

        let set = builder.build();
        assert!(set.interval_counts().1 >= V6_INDEX_THRESHOLD);
        assert!(set.v6_index.is_some());
        assert_eq!(
            set.heap_bytes(),
            set.interval_counts().1 * 2 * std::mem::size_of::<u128>()
                + std::mem::size_of::<[u32; 4097]>()
        );

        let check = |addr: u128| {
            assert_eq!(
                set.contains_v6(Ipv6Addr::from(addr)),
                set.v6.contains(addr),
                "v6 /12 mismatch at {addr:#034x}"
            );
        };
        for b in [
            0u128, 1, 0x200, 0x201, 0x240, 0x241, 0x260, 0x400, 0xffe, 0xfff,
        ] {
            let base = b << 116;
            check(base);
            check(base.saturating_sub(1));
            check(base.saturating_add(1));
            let top = base | ((1u128 << 116) - 1);
            check(top);
            check(top.saturating_sub(1));
            check(top.saturating_add(1));
        }
        for i in 0..set.v6.len() {
            let s = set.v6.starts[i];
            let e = set.v6.ends[i];
            check(s.saturating_sub(1));
            check(s);
            check(e);
            check(e.saturating_add(1));
        }
        assert!(set.covers("2001::/16".parse().unwrap()));
        assert!(!set.covers("2400::/12".parse().unwrap()));
        assert!(set.covers("ffe0::/12".parse().unwrap()));
    }
}
