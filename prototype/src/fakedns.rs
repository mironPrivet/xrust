//! Bounded FakeDNS pool (`fakedns` top-level config + `"fakedns"` DNS server +
//! `sniffing.destOverride: ["fakedns"]`).
//!
//! Uses fixed-size ring buffers capped at `poolSize` (max 65,535 per pool) so
//! memory usage is strictly bounded and never leaks.

use std::borrow::Cow;
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;

const DEFAULT_POOL_SIZE: usize = 65_535;
/// Xray splits 65535 between the two default pools.
const DEFAULT_DUAL_POOL_SIZE: usize = 32_768;
const MAX_POOL_SIZE: usize = 65_535;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolConfig {
    pub ip_pool: String,
    #[serde(default)]
    pub pool_size: usize,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum FakeDnsConfig {
    One(PoolConfig),
    Many(Vec<PoolConfig>),
}

impl FakeDnsConfig {
    pub fn into_pools(self) -> Vec<PoolConfig> {
        match self {
            Self::One(one) => vec![one],
            Self::Many(many) => many,
        }
    }
}

const NO_SLOT: usize = usize::MAX;
const TOUCH_RING_LEN: usize = 256;
const TOUCH_RING_MASK: usize = TOUCH_RING_LEN - 1;
const MAX_INLINE_CIDRS: usize = 4;

#[repr(align(128))]
struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

static NEXT_FAKEDNS_ID: AtomicU64 = AtomicU64::new(1);

struct TlsPoolCache {
    id: u64,
    generation: u64,
    pools: Option<Arc<Vec<Arc<Pool>>>>,
}

thread_local! {
    static FAKEDNS_POOLS_TLS: std::cell::RefCell<TlsPoolCache> = const {
        std::cell::RefCell::new(TlsPoolCache {
            id: 0,
            generation: 0,
            pools: None,
        })
    };
}

struct PoolInner {
    /// Slot table indexed by `(ip - base)`; a slot's IP is stable for its lifetime.
    slots: Vec<Option<Arc<str>>>,
    /// Intrusive doubly-linked LRU list over slots: `(prev, next)`.
    links: Vec<(usize, usize)>,
    /// Least recently used slot (eviction victim).
    head: usize,
    /// Most recently used slot.
    tail: usize,
    /// Reverse lookup: domain -> slot index.
    by_domain: HashMap<Arc<str>, usize>,
    /// Where the scan for a never-used/free slot resumes.
    cursor: usize,
    /// Last `Pool::touch_idx` value drained into the intrusive LRU list.
    drained_touch: usize,
}

impl PoolInner {
    fn unlink(&mut self, slot: usize) {
        let (prev, next) = self.links[slot];
        if prev == NO_SLOT {
            self.head = next;
        } else {
            self.links[prev].1 = next;
        }
        if next == NO_SLOT {
            self.tail = prev;
        } else {
            self.links[next].0 = prev;
        }
        self.links[slot] = (NO_SLOT, NO_SLOT);
    }

    fn push_mru(&mut self, slot: usize) {
        self.links[slot] = (self.tail, NO_SLOT);
        if self.tail == NO_SLOT {
            self.head = slot;
        } else {
            self.links[self.tail].1 = slot;
        }
        self.tail = slot;
    }

    fn touch(&mut self, slot: usize) {
        if self.tail != slot {
            self.unlink(slot);
            self.push_mru(slot);
        }
    }

    fn ensure_len(&mut self, len: usize) {
        if self.slots.len() < len {
            self.slots.resize_with(len, || None);
            self.links.resize(len, (NO_SLOT, NO_SLOT));
        }
    }
}

struct Pool {
    net: IpNet,
    base: u128,
    capacity: usize,
    is_v4: bool,
    /// Lock-free bounded touch ring written under `inner.read()` and drained under `inner.write()`.
    touch_ring: Box<[AtomicUsize; TOUCH_RING_LEN]>,
    touch_idx: AtomicUsize,
    inner: CachePadded<RwLock<PoolInner>>,
}

impl Pool {
    fn new(config: PoolConfig) -> Result<Self> {
        let net: IpNet = config
            .ip_pool
            .parse()
            .with_context(|| format!("invalid fakedns ipPool: {}", config.ip_pool))?;
        let host_bits = match net {
            IpNet::V4(v4) => 32u32.saturating_sub(u32::from(v4.prefix_len())),
            IpNet::V6(v6) => 128u32.saturating_sub(u32::from(v6.prefix_len())),
        };
        ensure!(host_bits >= 2, "fakedns ipPool is too small: {}", net);
        // Fake addresses start at network + 1; only the network address is reserved.
        let max_hosts = if host_bits >= usize::BITS {
            usize::MAX
        } else {
            (1usize << host_bits) - 1
        };
        ensure!(
            config.pool_size <= max_hosts,
            "fakedns poolSize {} is bigger than subnet {}",
            config.pool_size,
            net
        );
        let requested = if config.pool_size == 0 {
            DEFAULT_POOL_SIZE
        } else {
            config.pool_size.min(MAX_POOL_SIZE)
        };
        let capacity = requested.min(max_hosts);
        ensure!(capacity > 0, "fakedns poolSize must be positive");
        let (base, is_v4) = match net {
            IpNet::V4(v4) => (u128::from(u32::from(v4.network())) + 1, true),
            IpNet::V6(v6) => (u128::from(v6.network()) + 1, false),
        };
        let touch_ring = Box::new(std::array::from_fn(|_| AtomicUsize::new(NO_SLOT)));
        Ok(Self {
            net,
            base,
            capacity,
            is_v4,
            touch_ring,
            touch_idx: AtomicUsize::new(0),
            inner: CachePadded(RwLock::new(PoolInner {
                slots: Vec::new(),
                links: Vec::new(),
                head: NO_SLOT,
                tail: NO_SLOT,
                by_domain: HashMap::new(),
                cursor: 0,
                drained_touch: 0,
            })),
        })
    }

    #[inline]
    fn record_touch(&self, slot: usize) {
        let idx = self.touch_idx.load(Ordering::Relaxed);
        if self.touch_ring[idx.wrapping_sub(1) & TOUCH_RING_MASK].load(Ordering::Relaxed) == slot {
            return;
        }
        let pos = self.touch_idx.fetch_add(1, Ordering::Relaxed) & TOUCH_RING_MASK;
        self.touch_ring[pos].store(slot, Ordering::Release);
    }

    /// Drains all recorded touches into the intrusive LRU list in chronological order.
    /// Must only be called while holding `self.inner.write()` so no concurrent readers
    /// are writing into `touch_ring`.
    fn drain_touches(&self, inner: &mut PoolInner) {
        let end = self.touch_idx.load(Ordering::Acquire);
        if end == inner.drained_touch {
            return;
        }
        let count = end.wrapping_sub(inner.drained_touch).min(TOUCH_RING_LEN);
        let start = end.wrapping_sub(count);
        for i in 0..count {
            let pos = start.wrapping_add(i) & TOUCH_RING_MASK;
            let slot = self.touch_ring[pos].swap(NO_SLOT, Ordering::Acquire);
            if slot < inner.slots.len() && inner.slots[slot].is_some() {
                inner.touch(slot);
            }
        }
        inner.drained_touch = end;
    }

    fn slot_to_ip(&self, slot: usize) -> IpAddr {
        let val = self.base + slot as u128;
        if self.is_v4 {
            IpAddr::V4(Ipv4Addr::from(val as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(val))
        }
    }

    fn ip_to_slot(&self, ip: IpAddr) -> Option<usize> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        if !self.net.contains(&ip) {
            return None;
        }
        let val = match ip {
            IpAddr::V4(v4) => u128::from(u32::from(v4)),
            IpAddr::V6(v6) => u128::from(v6),
        };
        let offset = val.checked_sub(self.base)?;
        let slot = usize::try_from(offset).ok()?;
        (slot < self.capacity).then_some(slot)
    }

    /// Allocates (or refreshes) the fake IP for `domain`. LRU semantics as in Xray:
    /// a hit moves the domain to the most-recent end; when the pool is full the
    /// least recently used domain is evicted and its IP is reused.
    fn allocate(&self, domain: &str) -> IpAddr {
        {
            let inner = self.inner.read().unwrap();
            if let Some(&slot) = inner.by_domain.get(domain) {
                self.record_touch(slot);
                return self.slot_to_ip(slot);
            }
        }
        let mut inner = self.inner.write().unwrap();
        self.drain_touches(&mut inner);
        if let Some(&slot) = inner.by_domain.get(domain) {
            inner.touch(slot);
            return self.slot_to_ip(slot);
        }
        let slot = if inner.by_domain.len() < self.capacity {
            let mut s = inner.cursor % self.capacity;
            for _ in 0..self.capacity {
                if inner.slots.get(s).is_none_or(Option::is_none) {
                    break;
                }
                s = (s + 1) % self.capacity;
            }
            inner.cursor = (s + 1) % self.capacity;
            inner.ensure_len(s + 1);
            s
        } else {
            let victim = inner.head;
            inner.unlink(victim);
            if let Some(old_domain) = inner.slots[victim].take() {
                inner.by_domain.remove(&old_domain);
            }
            victim
        };
        let owned: Arc<str> = Arc::from(domain);
        inner.slots[slot] = Some(Arc::clone(&owned));
        inner.by_domain.insert(owned, slot);
        inner.push_mru(slot);
        self.slot_to_ip(slot)
    }

    fn lookup_arc(&self, ip: IpAddr) -> Option<Arc<str>> {
        let slot = self.ip_to_slot(ip)?;
        let inner = self.inner.read().unwrap();
        let domain = Arc::clone(inner.slots.get(slot)?.as_ref()?);
        self.record_touch(slot);
        Some(domain)
    }

    fn preserve_into(&self, pools: &[Arc<Pool>]) {
        let mut inner = self.inner.write().unwrap();
        self.drain_touches(&mut inner);
        // insert_preserved appends to the MRU end, so visit oldest first.
        let mut slot = inner.head;
        while slot != NO_SLOT {
            let ip = self.slot_to_ip(slot);
            let domain = inner.slots[slot].as_ref().unwrap();
            for pool in pools.iter() {
                if pool.insert_preserved(ip, domain) {
                    break;
                }
            }
            slot = inner.links[slot].1;
        }
    }

    fn insert_preserved(&self, ip: IpAddr, domain: &Arc<str>) -> bool {
        let Some(slot) = self.ip_to_slot(ip) else {
            return false;
        };
        let mut inner = self.inner.write().unwrap();
        if inner.by_domain.contains_key(domain.as_ref()) {
            return true;
        }
        inner.ensure_len(slot + 1);
        if inner.slots[slot].is_some() {
            return false;
        }
        inner.slots[slot] = Some(Arc::clone(domain));
        inner.by_domain.insert(Arc::clone(domain), slot);
        inner.push_mru(slot);
        true
    }
}

#[inline]
fn normalize_key<'a>(domain: &'a str, stack: &'a mut MaybeUninit<[u8; 256]>) -> Cow<'a, str> {
    let trimmed = domain.trim_end_matches('.');
    if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        return Cow::Borrowed(trimmed);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 256 {
        let ptr = stack.as_mut_ptr().cast::<u8>();
        // SAFETY: `bytes.len() <= 256`, `ptr` points to 256 writable bytes in `stack`,
        // `bytes` cannot alias `stack`, and `make_ascii_lowercase` preserves UTF-8 validity.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            std::slice::from_raw_parts_mut(ptr, bytes.len()).make_ascii_lowercase();
            return Cow::Borrowed(std::str::from_utf8_unchecked(std::slice::from_raw_parts(
                ptr,
                bytes.len(),
            )));
        }
    }
    Cow::Owned(trimmed.to_ascii_lowercase())
}

pub struct FakeDns {
    id: u64,
    /// Seqlock generation counter guarding lock-free CIDR bounds and TLS pool snapshots
    /// (even = stable, odd = updating).
    bounds_gen: AtomicU64,
    /// Number of IPv4 CIDRs in `v4_cidrs` (`0` = empty, `1..=4` = exact, `usize::MAX` = >4 fallback).
    v4_count: AtomicUsize,
    /// Packed `(u64::from(net_u32) << 32) | u64::from(mask_u32)` for up to 4 IPv4 pools.
    v4_cidrs: [AtomicU64; MAX_INLINE_CIDRS],
    /// Number of IPv6 CIDRs in `v6_cidrs` (`0` = empty, `1..=4` = exact, `usize::MAX` = >4 fallback).
    v6_count: AtomicUsize,
    /// `(hi_net, hi_mask, lo_net, lo_mask)` for up to 4 IPv6 pools.
    v6_cidrs: [(AtomicU64, AtomicU64, AtomicU64, AtomicU64); MAX_INLINE_CIDRS],
    // A query must use one generation of the table, even when it spans several pools.
    pools: CachePadded<RwLock<Arc<Vec<Arc<Pool>>>>>,
}

impl FakeDns {
    pub fn compile(configs: Vec<PoolConfig>) -> Result<Self> {
        let configs = if configs.is_empty() {
            vec![
                PoolConfig {
                    ip_pool: "198.18.0.0/15".into(),
                    pool_size: DEFAULT_DUAL_POOL_SIZE,
                },
                PoolConfig {
                    // Xray default (benchmark prefix, not ULA/private).
                    ip_pool: "2001:2::/48".into(),
                    pool_size: DEFAULT_DUAL_POOL_SIZE,
                },
            ]
        } else {
            configs
        };
        let pools = Arc::new(
            configs
                .into_iter()
                .map(|c| Pool::new(c).map(Arc::new))
                .collect::<Result<Vec<_>>>()?,
        );
        let fdns = Self {
            id: NEXT_FAKEDNS_ID.fetch_add(1, Ordering::Relaxed),
            bounds_gen: AtomicU64::new(0),
            v4_count: AtomicUsize::new(0),
            v4_cidrs: std::array::from_fn(|_| AtomicU64::new(0)),
            v6_count: AtomicUsize::new(0),
            v6_cidrs: std::array::from_fn(|_| {
                (
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                )
            }),
            pools: CachePadded(RwLock::new(pools)),
        };
        {
            let guard = fdns.pools.read().unwrap();
            fdns.store_bounds(&guard);
        }
        Ok(fdns)
    }

    fn store_bounds(&self, pools: &[Arc<Pool>]) {
        let mut v4_n = 0usize;
        let mut v6_n = 0usize;
        for pool in pools {
            match pool.net {
                IpNet::V4(v4) => {
                    if v4_n < MAX_INLINE_CIDRS {
                        let packed = (u64::from(u32::from(v4.network())) << 32)
                            | u64::from(u32::from(v4.netmask()));
                        self.v4_cidrs[v4_n].store(packed, Ordering::Relaxed);
                    }
                    v4_n += 1;
                }
                IpNet::V6(v6) => {
                    if v6_n < MAX_INLINE_CIDRS {
                        let net = u128::from(v6.network());
                        let mask = u128::from(v6.netmask());
                        let slot = &self.v6_cidrs[v6_n];
                        slot.0.store((net >> 64) as u64, Ordering::Relaxed);
                        slot.1.store((mask >> 64) as u64, Ordering::Relaxed);
                        slot.2.store(net as u64, Ordering::Relaxed);
                        slot.3.store(mask as u64, Ordering::Relaxed);
                    }
                    v6_n += 1;
                }
            }
        }
        self.v4_count.store(
            if v4_n > MAX_INLINE_CIDRS {
                usize::MAX
            } else {
                v4_n
            },
            Ordering::Relaxed,
        );
        self.v6_count.store(
            if v6_n > MAX_INLINE_CIDRS {
                usize::MAX
            } else {
                v6_n
            },
            Ordering::Relaxed,
        );
    }

    /// Existing DNS sessions keep this handle. Hold the pool write lock from
    /// the last read of the old mappings through the switch to the new pools.
    pub fn reload(&self, replacement: Option<Self>) {
        let mut current = self.pools.write().unwrap();
        let Some(replacement) = replacement else {
            if current.is_empty() {
                return;
            }
            self.bounds_gen.fetch_add(1, Ordering::Release);
            std::sync::atomic::fence(Ordering::SeqCst);
            *current = Arc::new(Vec::new());
            self.store_bounds(&current);
            self.bounds_gen.fetch_add(1, Ordering::Release);
            return;
        };
        let next = replacement.pools.0.into_inner().unwrap();
        let params = |pool: &Arc<Pool>| (pool.net.trunc(), pool.capacity);
        if current.iter().map(params).eq(next.iter().map(params)) {
            return;
        }
        for pool in current.iter() {
            pool.preserve_into(&next);
        }
        self.bounds_gen.fetch_add(1, Ordering::Release);
        std::sync::atomic::fence(Ordering::SeqCst);
        *current = next;
        self.store_bounds(&current);
        self.bounds_gen.fetch_add(1, Ordering::Release);
    }

    #[inline]
    fn with_pools<R>(&self, f: impl FnOnce(&[Arc<Pool>]) -> R) -> R {
        let generation = self.bounds_gen.load(Ordering::Acquire);
        if generation & 1 == 0 {
            let mut f = Some(f);
            let fast = FAKEDNS_POOLS_TLS
                .try_with(|cell| {
                    let cache = cell.borrow();
                    if cache.id == self.id
                        && cache.generation == generation
                        && let Some(pools) = cache.pools.as_deref()
                    {
                        return Some((f.take().unwrap())(pools.as_slice()));
                    }
                    None
                })
                .ok()
                .flatten();
            if let Some(result) = fast {
                return result;
            }
            return self.with_pools_slow(f.take().unwrap());
        }
        self.with_pools_slow(f)
    }

    #[cold]
    fn with_pools_slow<R>(&self, f: impl FnOnce(&[Arc<Pool>]) -> R) -> R {
        let (snapshot, generation) = {
            let guard = self.pools.read().unwrap();
            let generation = self.bounds_gen.load(Ordering::Acquire);
            (Arc::clone(&*guard), generation)
        };
        if generation & 1 == 0 {
            let old = FAKEDNS_POOLS_TLS
                .try_with(|cell| {
                    let mut cache = cell.borrow_mut();
                    cache.id = self.id;
                    cache.generation = generation;
                    cache.pools.replace(Arc::clone(&snapshot))
                })
                .ok()
                .flatten();
            drop(old);
        }
        f(snapshot.as_slice())
    }

    /// Lock-free exact CIDR check (for up to 4 IPv4 and 4 IPv6 pools) whether `ip`
    /// could belong to any configured pool.
    #[inline]
    fn may_contain(&self, ip: IpAddr) -> bool {
        let g1 = self.bounds_gen.load(Ordering::Acquire);
        if g1 & 1 != 0 {
            return true;
        }
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        let matched = match ip {
            IpAddr::V4(v4) => {
                let count = self.v4_count.load(Ordering::Relaxed);
                if count == 0 {
                    false
                } else if count > MAX_INLINE_CIDRS {
                    true
                } else {
                    let addr = u32::from(v4);
                    let mut found = false;
                    for cidr in &self.v4_cidrs[..count] {
                        let packed = cidr.load(Ordering::Relaxed);
                        let net = (packed >> 32) as u32;
                        let mask = packed as u32;
                        if (addr & mask) == net {
                            found = true;
                            break;
                        }
                    }
                    found
                }
            }
            IpAddr::V6(v6) => {
                let count = self.v6_count.load(Ordering::Relaxed);
                if count == 0 {
                    false
                } else if count > MAX_INLINE_CIDRS {
                    true
                } else {
                    let raw = u128::from(v6);
                    let hi = (raw >> 64) as u64;
                    let lo = raw as u64;
                    let mut found = false;
                    for (hi_net, hi_mask, lo_net, lo_mask) in &self.v6_cidrs[..count] {
                        if (hi & hi_mask.load(Ordering::Relaxed)) == hi_net.load(Ordering::Relaxed)
                            && (lo & lo_mask.load(Ordering::Relaxed))
                                == lo_net.load(Ordering::Relaxed)
                        {
                            found = true;
                            break;
                        }
                    }
                    found
                }
            }
        };
        std::sync::atomic::fence(Ordering::Acquire);
        if self.bounds_gen.load(Ordering::Relaxed) != g1 {
            return true;
        }
        matched
    }

    /// Allocates fake IP(s) for `domain` matching the requested IP family filter.
    pub fn resolve(&self, domain: &str, want_v4: bool, want_v6: bool) -> Vec<IpAddr> {
        if !want_v4 && !want_v6 {
            return Vec::new();
        }
        let mut stack = MaybeUninit::<[u8; 256]>::uninit();
        let key = normalize_key(domain, &mut stack);
        self.with_pools(|pools| {
            let mut out = Vec::with_capacity(pools.len());
            for pool in pools {
                if (pool.is_v4 && want_v4) || (!pool.is_v4 && want_v6) {
                    out.push(pool.allocate(&key));
                }
            }
            out
        })
    }

    /// Reverse-maps a fake IP back to its original domain name without allocating a `String`.
    pub fn lookup_arc(&self, ip: IpAddr) -> Option<Arc<str>> {
        if !self.may_contain(ip) {
            return None;
        }
        self.with_pools(|pools| pools.iter().find_map(|pool| pool.lookup_arc(ip)))
    }

    /// Reverse-maps a fake IP back to its original domain name.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.lookup_arc(ip).map(|s| s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakedns_allocates_reverses_and_bounds_pool() {
        let fdns = FakeDns::compile(vec![PoolConfig {
            ip_pool: "198.18.0.0/24".into(),
            pool_size: 2,
        }])
        .unwrap();
        let ip1 = fdns.resolve("a.example", true, false)[0];
        let ip2 = fdns.resolve("b.example", true, false)[0];
        assert_eq!(fdns.resolve("a.example", true, false)[0], ip1);
        assert_eq!(fdns.lookup(ip1).as_deref(), Some("a.example"));
        assert_eq!(fdns.lookup(ip2).as_deref(), Some("b.example"));
        // 3rd domain evicts slot 0 (a.example) so memory stays strictly bounded.
        let ip3 = fdns.resolve("c.example", true, false)[0];
        assert_eq!(ip3, ip1);
        assert_eq!(fdns.lookup(ip1).as_deref(), Some("c.example"));
    }

    fn pool(ip_pool: &str, pool_size: usize) -> Result<FakeDns> {
        FakeDns::compile(vec![PoolConfig {
            ip_pool: ip_pool.into(),
            pool_size,
        }])
    }

    #[test]
    fn a_pool_bigger_than_its_subnet_is_refused_as_in_xray() {
        assert!(pool("198.18.0.0/30", 100).is_err());
        assert!(pool("198.18.0.0/16", 65_536).is_err());
        assert!(pool("198.18.0.0/16", 65_535).is_ok());
        assert!(pool("198.18.0.0/24", 255).is_ok());
        assert!(pool("198.18.0.0/24", 256).is_err());
    }

    #[test]
    fn fakedns_slash_24_holds_255_mappings_before_eviction() {
        let fdns = pool("198.18.0.0/24", 255).unwrap();
        for host in 1..=255 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, host));
            assert_eq!(fdns.resolve(&format!("{host}.example"), true, false), [ip]);
        }
        let first = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(fdns.resolve("next.example", true, false), [first]);
    }

    #[test]
    fn fakedns_removal_stops_old_sessions_issuing_fake_addresses() {
        let fdns = pool("198.18.0.0/24", 2).unwrap();
        fdns.reload(None);
        assert!(fdns.resolve("late.example", true, false).is_empty());
    }

    #[test]
    fn fakedns_reload_preserves_lru_not_slot_order() {
        let fdns = pool("198.18.0.0/24", 2).unwrap();
        let hot = fdns.resolve("hot.example", true, false)[0];
        let cold = fdns.resolve("cold.example", true, false)[0];
        assert_eq!(fdns.lookup(hot).as_deref(), Some("hot.example"));

        fdns.reload(Some(pool("198.18.0.0/24", 3).unwrap()));
        let third = fdns.resolve("third.example", true, false)[0];
        assert_ne!(third, cold);
        assert_eq!(fdns.resolve("fourth.example", true, false), [cold]);
        assert_eq!(fdns.lookup(hot).as_deref(), Some("hot.example"));
    }

    #[test]
    fn fakedns_compile_preserving_keeps_valid_mappings_and_drops_out_of_range() {
        let fdns = pool("198.18.0.0/24", 8).unwrap();
        let ip_a = fdns.resolve("a.example", true, false)[0];
        let ip_b = fdns.resolve("b.example", true, false)[0];

        // Expand pool: both mappings must survive at their exact IPs.
        fdns.reload(Some(pool("198.18.0.0/22", 32).unwrap()));
        assert_eq!(fdns.lookup(ip_a).as_deref(), Some("a.example"));
        assert_eq!(fdns.lookup(ip_b).as_deref(), Some("b.example"));
        // Resolving existing domain returns the preserved IP, and a new domain gets a fresh IP.
        assert_eq!(fdns.resolve("a.example", true, false)[0], ip_a);
        let ip_c = fdns.resolve("c.example", true, false)[0];
        assert_ne!(ip_c, ip_a);
        assert_ne!(ip_c, ip_b);

        // Disjoint pool: old mappings are cleanly dropped without error.
        fdns.reload(Some(pool("198.19.0.0/24", 8).unwrap()));
        assert_eq!(fdns.lookup(ip_a), None);
    }

    #[test]
    fn fakedns_hit_refreshes_lru_so_hot_domain_survives() {
        let fdns = FakeDns::compile(vec![PoolConfig {
            ip_pool: "198.18.0.0/24".into(),
            pool_size: 2,
        }])
        .unwrap();
        let ip_a = fdns.resolve("a.example", true, false)[0];
        let _ = fdns.resolve("b.example", true, false)[0];
        // Refresh a: b becomes the eviction victim.
        assert_eq!(fdns.resolve("a.example", true, false)[0], ip_a);
        let _ = fdns.resolve("c.example", true, false)[0];
        assert_eq!(fdns.lookup(ip_a).as_deref(), Some("a.example"));
        assert_eq!(fdns.resolve("a.example", true, false)[0], ip_a);
        // Reverse lookup also refreshes: touch c, then d evicts a.
        let ip_c = fdns.resolve("c.example", true, false)[0];
        assert_eq!(fdns.lookup(ip_c).as_deref(), Some("c.example"));
        let ip_d = fdns.resolve("d.example", true, false)[0];
        assert_eq!(fdns.lookup(ip_c).as_deref(), Some("c.example"));
        // The evicted slot's IP is reused by the new domain (as in Go's pool).
        assert_eq!(ip_d, ip_a);
        assert_eq!(fdns.lookup(ip_a).as_deref(), Some("d.example"));
    }

    #[test]
    fn fakedns_default_v6_pool_is_not_ula_and_handles_v4_mapped() {
        let fdns = FakeDns::compile(Vec::new()).unwrap();
        let ips = fdns.resolve("x.example", true, true);
        assert_eq!(ips.len(), 2);
        let IpAddr::V6(v6) = ips[1] else {
            panic!("second default pool must be IPv6")
        };
        assert_eq!(v6.segments()[0], 0x2001);
        assert_eq!(v6.segments()[1], 0x2);
        let IpAddr::V4(v4) = ips[0] else {
            panic!("first default pool must be IPv4")
        };
        assert_eq!(
            fdns.lookup(IpAddr::V6(v4.to_ipv6_mapped())).as_deref(),
            Some("x.example")
        );
    }

    #[test]
    fn fakedns_disjoint_ipv4_pools_exact_cidr_may_contain() {
        let fdns = FakeDns::compile(vec![
            PoolConfig {
                ip_pool: "10.64.0.0/16".into(),
                pool_size: 16,
            },
            PoolConfig {
                ip_pool: "198.18.0.0/15".into(),
                pool_size: 16,
            },
        ])
        .unwrap();

        // Public / intermediate IPs between disjoint pools must be rejected lock-free.
        assert!(!fdns.may_contain(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!fdns.may_contain(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!fdns.may_contain(IpAddr::V4(Ipv4Addr::new(10, 65, 0, 1))));
        assert!(!fdns.may_contain(IpAddr::V4(Ipv4Addr::new(198, 20, 0, 1))));
        // No IPv6 pools configured.
        assert!(!fdns.may_contain(IpAddr::V6("2001:2::1".parse().unwrap())));

        // In-range IPs (including IPv4-mapped IPv6) must pass.
        assert!(fdns.may_contain(IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))));
        assert!(fdns.may_contain(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(fdns.may_contain(IpAddr::V6(Ipv4Addr::new(10, 64, 0, 1).to_ipv6_mapped())));
    }

    #[test]
    fn fakedns_lookup_arc_and_case_normalization() {
        let fdns = pool("198.18.0.0/24", 2).unwrap();
        let ip_a = fdns.resolve("ExAmPlE.CoM.", true, false)[0];
        let ip_b = fdns.resolve("other.example", true, false)[0];

        let arc_a = fdns.lookup_arc(ip_a).expect("should find example.com");
        assert_eq!(arc_a.as_ref(), "example.com");
        // lookup_arc refreshes LRU: allocating a 3rd domain evicts ip_b, keeping ip_a.
        let ip_c = fdns.resolve("third.example", true, false)[0];
        assert_eq!(ip_c, ip_b);
        assert_eq!(fdns.lookup_arc(ip_a).as_deref(), Some("example.com"));
        assert_eq!(fdns.lookup_arc(ip_c).as_deref(), Some("third.example"));
        assert_eq!(fdns.lookup_arc(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), None);
    }

    #[test]
    fn fakedns_record_touch_deduplicates_consecutive_and_resets_after_drain() {
        let fdns = pool("198.18.0.0/24", 2).unwrap();
        let ip_a = fdns.resolve("a.example", true, false)[0];
        let _ip_b = fdns.resolve("b.example", true, false)[0];

        let pool_ref = Arc::clone(&fdns.pools.read().unwrap()[0]);
        let before = pool_ref.touch_idx.load(Ordering::Relaxed);
        for _ in 0..8 {
            assert_eq!(fdns.lookup_arc(ip_a).as_deref(), Some("a.example"));
        }
        // Consecutive touches on the same slot should only advance touch_idx once.
        assert_eq!(pool_ref.touch_idx.load(Ordering::Relaxed), before + 1);

        // Allocate c.example -> drains touches (evicting b.example, resetting ring to NO_SLOT).
        let ip_c = fdns.resolve("c.example", true, false)[0];
        assert_ne!(ip_c, ip_a);
        assert_eq!(fdns.lookup_arc(ip_a).as_deref(), Some("a.example"));
        // After drain_touches cleared the ring entry to NO_SLOT, touching ip_a again must record.
        assert_eq!(pool_ref.touch_idx.load(Ordering::Relaxed), before + 2);

        // Allocating d.example must evict c.example and preserve the freshly touched a.example.
        let ip_d = fdns.resolve("d.example", true, false)[0];
        assert_eq!(ip_d, ip_c);
        assert_eq!(fdns.lookup_arc(ip_a).as_deref(), Some("a.example"));
        assert_eq!(fdns.lookup_arc(ip_d).as_deref(), Some("d.example"));
    }

    #[test]
    fn fakedns_cache_padded_alignment_and_tls_pool_cache_isolation() {
        assert_eq!(std::mem::align_of::<CachePadded<u8>>(), 128);
        assert_eq!(std::mem::align_of::<CachePadded<RwLock<PoolInner>>>(), 128);

        let a = pool("198.18.0.0/24", 4).unwrap();
        let b = pool("198.19.0.0/24", 4).unwrap();

        let ip_a = a.resolve("shared.example", true, false)[0];
        let ip_b = b.resolve("shared.example", true, false)[0];
        assert_ne!(ip_a, ip_b);
        assert_eq!(a.lookup_arc(ip_a).as_deref(), Some("shared.example"));
        assert_eq!(b.lookup_arc(ip_b).as_deref(), Some("shared.example"));
        assert_eq!(a.lookup_arc(ip_b), None);
        assert_eq!(b.lookup_arc(ip_a), None);

        // Reloading `a` to a disjoint subnet must invalidate the TLS snapshot immediately.
        a.reload(Some(pool("198.20.0.0/24", 4).unwrap()));
        assert_eq!(a.lookup_arc(ip_a), None);
        let ip_a2 = a.resolve("shared.example", true, false)[0];
        assert_eq!(ip_a2, IpAddr::V4(Ipv4Addr::new(198, 20, 0, 1)));
        assert_eq!(a.lookup_arc(ip_a2).as_deref(), Some("shared.example"));

        // Clearing `a` via `reload(None)` must invalidate the TLS snapshot immediately.
        a.reload(None);
        assert!(a.resolve("shared.example", true, false).is_empty());
        assert_eq!(a.lookup_arc(ip_a2), None);
        // `b` remains unaffected.
        assert_eq!(b.lookup_arc(ip_b).as_deref(), Some("shared.example"));
    }
}
