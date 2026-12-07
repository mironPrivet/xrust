//! Bounded FakeDNS pool (`fakedns` top-level config + `"fakedns"` DNS server +
//! `sniffing.destOverride: ["fakedns"]`).
//!
//! Uses fixed-size ring buffers capped at `poolSize` (max 65,535 per pool) so
//! memory usage is strictly bounded and never leaks.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;

const DEFAULT_POOL_SIZE: usize = 65_535;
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

struct PoolInner {
    /// Fixed-capacity ring buffer indexed by slot `(offset % capacity)`.
    slots: Vec<Option<String>>,
    /// Reverse lookup: domain -> slot index.
    by_domain: HashMap<String, usize>,
    cursor: usize,
}

struct Pool {
    net: IpNet,
    base: u128,
    capacity: usize,
    is_v4: bool,
    inner: Mutex<PoolInner>,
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
        let max_hosts: u128 = if host_bits >= 64 {
            u128::from(MAX_POOL_SIZE as u64)
        } else {
            (1u128 << host_bits).saturating_sub(2)
        };
        let requested = if config.pool_size == 0 {
            DEFAULT_POOL_SIZE
        } else {
            config.pool_size.min(MAX_POOL_SIZE)
        };
        let capacity = (requested as u128).min(max_hosts) as usize;
        ensure!(capacity > 0, "fakedns poolSize must be positive");
        let (base, is_v4) = match net {
            IpNet::V4(v4) => (u128::from(u32::from(v4.network())) + 1, true),
            IpNet::V6(v6) => (u128::from(v6.network()) + 1, false),
        };
        Ok(Self {
            net,
            base,
            capacity,
            is_v4,
            inner: Mutex::new(PoolInner {
                slots: Vec::new(),
                by_domain: HashMap::new(),
                cursor: 0,
            }),
        })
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

    fn allocate(&self, domain: &str) -> IpAddr {
        let mut inner = self.inner.lock().unwrap();
        if let Some(&slot) = inner.by_domain.get(domain) {
            return self.slot_to_ip(slot);
        }
        let slot = inner.cursor;
        inner.cursor = (inner.cursor + 1) % self.capacity;
        let owned = domain.to_owned();
        if slot < inner.slots.len() {
            if let Some(old_domain) = inner.slots[slot].take() {
                inner.by_domain.remove(&old_domain);
            }
            inner.slots[slot] = Some(owned.clone());
        } else {
            inner.slots.push(Some(owned.clone()));
        }
        inner.by_domain.insert(owned, slot);
        self.slot_to_ip(slot)
    }

    fn lookup(&self, ip: IpAddr) -> Option<String> {
        let slot = self.ip_to_slot(ip)?;
        let inner = self.inner.lock().unwrap();
        inner.slots.get(slot)?.clone()
    }

    fn snapshot_mappings(&self) -> Vec<(IpAddr, String)> {
        let inner = self.inner.lock().unwrap();
        inner
            .slots
            .iter()
            .enumerate()
            .filter_map(|(slot, domain)| {
                domain
                    .as_ref()
                    .map(|name| (self.slot_to_ip(slot), name.clone()))
            })
            .collect()
    }

    fn insert_preserved(&self, ip: IpAddr, domain: &str) -> bool {
        let Some(slot) = self.ip_to_slot(ip) else {
            return false;
        };
        let mut inner = self.inner.lock().unwrap();
        if inner.by_domain.contains_key(domain) {
            return true;
        }
        if slot >= inner.slots.len() {
            inner.slots.resize_with(slot + 1, || None);
        }
        if inner.slots[slot].is_some() {
            return false;
        }
        let owned = domain.to_owned();
        inner.slots[slot] = Some(owned.clone());
        inner.by_domain.insert(owned, slot);
        if slot >= inner.cursor {
            inner.cursor = (slot + 1) % self.capacity;
        }
        true
    }
}

pub struct FakeDns {
    pools: Vec<Pool>,
}

impl FakeDns {
    pub fn compile(configs: Vec<PoolConfig>) -> Result<Self> {
        Self::compile_preserving(configs, None)
    }

    /// Compiles a new FakeDNS pool table and copies over any valid IP -> domain
    /// mappings from `previous` whose fake IP still falls inside a new pool.
    pub fn compile_preserving(
        configs: Vec<PoolConfig>,
        previous: Option<&Self>,
    ) -> Result<Self> {
        let configs = if configs.is_empty() {
            vec![
                PoolConfig {
                    ip_pool: "198.18.0.0/15".into(),
                    pool_size: DEFAULT_POOL_SIZE,
                },
                PoolConfig {
                    ip_pool: "fc00::/18".into(),
                    pool_size: DEFAULT_POOL_SIZE,
                },
            ]
        } else {
            configs
        };
        let pools = configs
            .into_iter()
            .map(Pool::new)
            .collect::<Result<Vec<_>>>()?;
        let next = Self { pools };
        if let Some(prev) = previous {
            for old_pool in &prev.pools {
                for (ip, domain) in old_pool.snapshot_mappings() {
                    for new_pool in &next.pools {
                        if new_pool.insert_preserved(ip, &domain) {
                            break;
                        }
                    }
                }
            }
        }
        Ok(next)
    }

    /// Allocates fake IP(s) for `domain` matching the requested IP family filter.
    pub fn resolve(&self, domain: &str, want_v4: bool, want_v6: bool) -> Vec<IpAddr> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut out = Vec::new();
        for pool in &self.pools {
            if (pool.is_v4 && want_v4) || (!pool.is_v4 && want_v6) {
                out.push(pool.allocate(&key));
            }
        }
        out
    }

    /// Reverse-maps a fake IP back to its original domain name.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.pools.iter().find_map(|pool| pool.lookup(ip))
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

    #[test]
    fn fakedns_compile_preserving_keeps_valid_mappings_and_drops_out_of_range() {
        let old = FakeDns::compile(vec![PoolConfig {
            ip_pool: "198.18.0.0/24".into(),
            pool_size: 8,
        }])
        .unwrap();
        let ip_a = old.resolve("a.example", true, false)[0];
        let ip_b = old.resolve("b.example", true, false)[0];

        // Expand pool: both mappings must survive at their exact IPs.
        let expanded = FakeDns::compile_preserving(
            vec![PoolConfig {
                ip_pool: "198.18.0.0/22".into(),
                pool_size: 32,
            }],
            Some(&old),
        )
        .unwrap();
        assert_eq!(expanded.lookup(ip_a).as_deref(), Some("a.example"));
        assert_eq!(expanded.lookup(ip_b).as_deref(), Some("b.example"));
        // Resolving existing domain returns the preserved IP, and a new domain gets a fresh IP.
        assert_eq!(expanded.resolve("a.example", true, false)[0], ip_a);
        let ip_c = expanded.resolve("c.example", true, false)[0];
        assert_ne!(ip_c, ip_a);
        assert_ne!(ip_c, ip_b);

        // Disjoint pool: old mappings are cleanly dropped without error.
        let disjoint = FakeDns::compile_preserving(
            vec![PoolConfig {
                ip_pool: "198.19.0.0/24".into(),
                pool_size: 8,
            }],
            Some(&old),
        )
        .unwrap();
        assert_eq!(disjoint.lookup(ip_a), None);
    }
}
