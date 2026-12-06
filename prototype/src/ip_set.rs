//! Compact, immutable IPv4/IPv6 range sets stored as coalesced Structure-of-Arrays
//! (`starts` / `ends`) inclusive intervals.
//!
//! Membership is a single binary search over `starts` (4-byte stride for IPv4,
//! 16 keys per 64-byte cache line) plus one bounds check against `ends[idx - 1]`.
//! Overlapping and adjacent networks coalesce even across non-CIDR boundaries.

#[cfg(test)]
use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Intervals<A: Copy + Ord> {
    starts: Box<[A]>,
    ends: Box<[A]>,
}

impl<A: Copy + Ord> Intervals<A> {
    #[inline]
    fn contains(&self, addr: A) -> bool {
        let idx = self.starts.partition_point(|&start| start <= addr);
        idx > 0 && addr <= self.ends[idx - 1]
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.starts.len()
    }

    fn from_unsorted(mut ranges: Vec<(A, A)>, next: impl Fn(A) -> Option<A>) -> Self {
        if ranges.is_empty() {
            return Self {
                starts: Box::default(),
                ends: Box::default(),
            };
        }
        ranges.sort_unstable();
        let mut starts = Vec::with_capacity(ranges.len());
        let mut ends = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            if let Some(last_end) = ends.last_mut() {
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IpRangeSet {
    v4: Intervals<u32>,
    v6: Intervals<u128>,
}

impl IpRangeSet {
    #[inline]
    pub(crate) fn contains_v4(&self, addr: Ipv4Addr) -> bool {
        self.v4.contains(u32::from(addr))
    }

    #[inline]
    pub(crate) fn contains_v6(&self, addr: Ipv6Addr) -> bool {
        self.v6.contains(u128::from(addr))
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    #[inline]
    pub(crate) fn has_v4(&self) -> bool {
        !self.v4.is_empty()
    }

    #[inline]
    pub(crate) fn has_v6(&self) -> bool {
        !self.v6.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn interval_counts(&self) -> (usize, usize) {
        (self.v4.len(), self.v6.len())
    }

    #[cfg(test)]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.v4.len() * (std::mem::size_of::<u32>() * 2)
            + self.v6.len() * (std::mem::size_of::<u128>() * 2)
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => self.contains_v6(v6),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct IpRangeSetBuilder {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeSetBuilder {
    pub(crate) fn add(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => self.add_v4(v4),
            IpNet::V6(v6) => self.add_v6(v6),
        }
    }

    pub(crate) fn add_v4(&mut self, net: Ipv4Net) {
        let start = u32::from(net.network());
        let end = u32::from(net.broadcast());
        push_merging(&mut self.v4, start, end, |a| a.checked_add(1));
    }

    pub(crate) fn add_v6(&mut self, net: Ipv6Net) {
        let start = u128::from(net.network());
        let end = u128::from(net.broadcast());
        push_merging(&mut self.v6, start, end, |a| a.checked_add(1));
    }

    pub(crate) fn build(self) -> IpRangeSet {
        IpRangeSet {
            v4: Intervals::from_unsorted(self.v4, |a| a.checked_add(1)),
            v6: Intervals::from_unsorted(self.v6, |a| a.checked_add(1)),
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn build(entries: &[&str]) -> IpRangeSet {
        let mut b = IpRangeSetBuilder::default();
        for e in entries {
            b.add(e.parse().unwrap());
        }
        b.build()
    }

    #[test]
    fn coalesces_adjacent_non_cidr_aligned_ranges() {
        let s = build(&[
            "10.0.1.0/24",
            "10.0.2.0/24",
            "10.0.3.0/24",
            "10.0.2.128/25",
            "10.0.8.0/24",
        ]);
        // Non-CIDR-aligned 10.0.1.0..=10.0.3.255 merges into 1 interval!
        assert_eq!(s.interval_counts(), (2, 0));
        assert!(!s.contains("10.0.0.255".parse().unwrap()));
        assert!(s.contains("10.0.1.0".parse().unwrap()));
        assert!(s.contains("10.0.3.255".parse().unwrap()));
        assert!(!s.contains("10.0.4.0".parse().unwrap()));
        assert!(s.contains("10.0.8.42".parse().unwrap()));
    }

    #[test]
    fn boundary_and_ipv6_membership() {
        let s = build(&["0.0.0.0/0", "::/0"]);
        assert_eq!(s.interval_counts(), (1, 1));
        assert!(s.contains("0.0.0.0".parse().unwrap()));
        assert!(s.contains("255.255.255.255".parse().unwrap()));
        assert!(s.contains("::".parse().unwrap()));
        assert!(s.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));

        let v6 = build(&["2001:db8::/32", "2001:db9::/32"]);
        assert_eq!(v6.interval_counts(), (0, 1));
        assert!(v6.contains("2001:db8::1".parse().unwrap()));
        assert!(v6.contains("2001:db9:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:dba::1".parse().unwrap()));
    }

    #[test]
    fn exhaustive_equivalence_against_naive_nets() {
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
        let mut b = IpRangeSetBuilder::default();
        for &n in &nets {
            b.add_v4(n);
        }
        let s = b.build();
        for addr in 0x0A00_0000u32 - 8..0x0A00_0000 + 64 * 16 + 8 {
            let a = Ipv4Addr::from(addr);
            let naive = nets.iter().any(|n| n.contains(&a));
            assert_eq!(s.contains_v4(a), naive, "addr {a}");
        }
    }
}
