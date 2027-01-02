//! Built-in traffic blocker (`tblocker`): enforces per-rule `action`
//! (`blockTraffic`, `banIP`, `banUser`) with `ipBanDuration` / `userBanDuration`
//! (`s`, `m`, `h`, `d`) and immediately revokes active sessions of banned users.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::state::State;

const DEFAULT_BAN_DURATION: Duration = Duration::from_secs(30 * 60);
const MAX_BAN_ENTRIES: usize = 65_536;
const BAN_SHARDS: usize = 16;
const _: () = assert!(BAN_SHARDS <= 16);
const MAX_BAN_ENTRIES_PER_SHARD: usize = MAX_BAN_ENTRIES / BAN_SHARDS;
const SWEEP_MIN_INTERVAL: Duration = Duration::from_secs(5);
/// Longest ban accepted; keeps `Instant + Duration` far from overflow.
pub const MAX_BAN: Duration = Duration::from_secs(10 * 365 * 86_400);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BanScope {
    #[default]
    Local,
    Global,
}

impl BanScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Global => "global",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleAction {
    pub block_traffic: bool,
    pub ban_ip: bool,
    pub ban_user: bool,
    pub ip_ban_duration: Duration,
    pub user_ban_duration: Duration,
}

impl RuleAction {
    pub fn effective_ban_duration_secs(&self) -> u64 {
        if self.ban_user {
            self.user_ban_duration.as_secs()
        } else if self.ban_ip {
            self.ip_ban_duration.as_secs()
        } else {
            0
        }
    }
    pub fn compile(
        actions: &[String],
        ip_ban_duration: &str,
        user_ban_duration: &str,
    ) -> Result<Option<Self>> {
        if actions.is_empty() {
            ensure!(
                ip_ban_duration.is_empty() && user_ban_duration.is_empty(),
                "ipBanDuration/userBanDuration requires action"
            );
            return Ok(None);
        }
        let mut out = Self::default();
        for item in actions {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.to_ascii_lowercase().as_str() {
                "blocktraffic" => out.block_traffic = true,
                "banip" => out.ban_ip = true,
                "banuser" => out.ban_user = true,
                other => bail!(
                    "unsupported rule action {other:?}; expected blockTraffic, banIP, or banUser"
                ),
            }
        }
        if !out.block_traffic && !out.ban_ip && !out.ban_user {
            return Ok(None);
        }
        out.ip_ban_duration = if ip_ban_duration.is_empty() {
            DEFAULT_BAN_DURATION
        } else {
            parse_ban_duration(ip_ban_duration)?
        };
        out.user_ban_duration = if user_ban_duration.is_empty() {
            DEFAULT_BAN_DURATION
        } else {
            parse_ban_duration(user_ban_duration)?
        };
        Ok(Some(out))
    }
}

/// Parses durations with `s`, `m`, `h`, `d` units (including compound forms like `"1d12h"` or `"1h30m"`).
pub fn parse_ban_duration(text: &str) -> Result<Duration> {
    let text = text.trim();
    ensure!(!text.is_empty(), "empty ban duration");
    let mut total_secs: u64 = 0;
    let mut rest = text;
    while !rest.is_empty() {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .context("ban duration missing unit (s, m, h, d)")?;
        ensure!(digits_end > 0, "invalid ban duration: {text:?}");
        let value: u64 = rest[..digits_end]
            .parse()
            .with_context(|| format!("invalid ban duration: {text:?}"))?;
        let after_digits = &rest[digits_end..];
        let unit_end = after_digits
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(after_digits.len());
        let unit = &after_digits[..unit_end];
        let multiplier: u64 = match unit.to_ascii_lowercase().as_str() {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => bail!("unsupported ban duration unit {unit:?} in {text:?}; use s, m, h, or d"),
        };
        total_secs = total_secs
            .checked_add(
                value
                    .checked_mul(multiplier)
                    .context("ban duration overflow")?,
            )
            .context("ban duration overflow")?;
        rest = &after_digits[unit_end..];
    }
    ensure!(
        total_secs > 0 && total_secs <= MAX_BAN.as_secs(),
        "ban duration must be between 1s and 10 years"
    );
    Ok(Duration::from_secs(total_secs))
}

#[repr(align(128))]
struct PaddedAtomicU16(AtomicU16);

impl PaddedAtomicU16 {
    const fn new(value: u16) -> Self {
        Self(AtomicU16::new(value))
    }

    #[inline]
    fn load(&self, ordering: Ordering) -> u16 {
        self.0.load(ordering)
    }

    #[inline]
    fn set_bit(&self, idx: usize) {
        self.0.fetch_or(1u16 << idx, Ordering::Release);
    }

    #[inline]
    fn clear_bit(&self, idx: usize) {
        self.0.fetch_and(!(1u16 << idx), Ordering::Release);
    }
}

#[repr(align(128))]
struct PaddedAtomicU64(AtomicU64);

impl PaddedAtomicU64 {
    const fn new(value: u64) -> Self {
        Self(AtomicU64::new(value))
    }

    #[inline]
    fn load(&self, ordering: Ordering) -> u64 {
        self.0.load(ordering)
    }

    #[inline]
    fn store(&self, value: u64, ordering: Ordering) {
        self.0.store(value, ordering);
    }

    #[inline]
    fn fetch_or(&self, mask: u64, ordering: Ordering) -> u64 {
        self.0.fetch_or(mask, ordering)
    }
}

#[inline]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^= x >> 33;
    x
}

/// Computes a 2-bit bloom mask inside a 64-bit word from independent high bits of `h`
/// (the low 4 bits select the shard index).
#[inline]
fn bloom_mask_from_hash(h: u64) -> u64 {
    let b1 = ((h >> 16) & 63) as u32;
    let mut b2 = ((h >> 22) & 63) as u32;
    if b2 == b1 {
        b2 = (b2 + 1) & 63;
    }
    (1u64 << b1) | (1u64 << b2)
}

#[inline]
fn ip_hash(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => mix64(u32::from(v4) as u64),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            mix64((bits as u64) ^ ((bits >> 64) as u64))
        }
    }
}

#[inline]
fn ip_shard_and_bloom(ip: IpAddr) -> (usize, u64) {
    let h = ip_hash(ip);
    ((h as usize) & (BAN_SHARDS - 1), bloom_mask_from_hash(h))
}

#[cfg(test)]
#[inline]
fn ip_shard(ip: IpAddr) -> usize {
    (ip_hash(ip) as usize) & (BAN_SHARDS - 1)
}

#[inline]
fn email_hash(email: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in email.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    mix64(hash)
}

#[inline]
fn email_shard_and_bloom(email: &str) -> (usize, u64) {
    let h = email_hash(email);
    ((h as usize) & (BAN_SHARDS - 1), bloom_mask_from_hash(h))
}

#[cfg(test)]
#[inline]
fn email_shard(email: &str) -> usize {
    (email_hash(email) as usize) & (BAN_SHARDS - 1)
}

#[inline]
fn id_hash(id: Uuid) -> u64 {
    let bits = id.as_u128();
    mix64((bits as u64) ^ ((bits >> 64) as u64))
}

#[inline]
fn id_shard_and_bloom(id: Uuid) -> (usize, u64) {
    let h = id_hash(id);
    ((h as usize) & (BAN_SHARDS - 1), bloom_mask_from_hash(h))
}

#[cfg(test)]
#[inline]
fn id_shard(id: Uuid) -> usize {
    (id_hash(id) as usize) & (BAN_SHARDS - 1)
}

#[inline]
fn recompute_ip_bloom(entries: &HashMap<IpAddr, Instant>) -> u64 {
    let mut mask = 0u64;
    for &ip in entries.keys() {
        mask |= bloom_mask_from_hash(ip_hash(ip));
    }
    mask
}

#[inline]
fn recompute_email_bloom(entries: &HashMap<String, Instant>) -> u64 {
    let mut mask = 0u64;
    for email in entries.keys() {
        mask |= bloom_mask_from_hash(email_hash(email));
    }
    mask
}

#[inline]
fn recompute_id_bloom(entries: &HashMap<Uuid, Instant>) -> u64 {
    let mut mask = 0u64;
    for &id in entries.keys() {
        mask |= bloom_mask_from_hash(id_hash(id));
    }
    mask
}

struct ShardTable<K> {
    entries: HashMap<K, Instant>,
    last_sweep: Option<Instant>,
}

impl<K> Default for ShardTable<K> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: None,
        }
    }
}

impl<K> ShardTable<K> {
    /// Returns `true` if at least one expired entry was removed.
    fn maybe_sweep(&mut self, now: Instant) -> bool {
        if self
            .last_sweep
            .is_some_and(|prev| now.saturating_duration_since(prev) < SWEEP_MIN_INTERVAL)
        {
            return false;
        }
        self.sweep(now)
    }

    /// Returns `true` if at least one expired entry was removed.
    fn sweep(&mut self, now: Instant) -> bool {
        let before = self.entries.len();
        self.entries.retain(|_, until| *until > now);
        self.last_sweep = Some(now);
        self.entries.len() != before
    }
}

#[repr(align(128))]
struct BanShard<K> {
    /// Per-shard 64-bit 2-hash bloom filter on its own 128-byte cache line so
    /// lock-free negative lookups never false-share with `RwLock` reader counts.
    bloom: PaddedAtomicU64,
    lock: RwLock<ShardTable<K>>,
}

impl<K> Default for BanShard<K> {
    fn default() -> Self {
        Self {
            bloom: PaddedAtomicU64::new(0),
            lock: RwLock::new(ShardTable::default()),
        }
    }
}

impl<K> BanShard<K> {
    #[inline]
    fn read(&self) -> std::sync::RwLockReadGuard<'_, ShardTable<K>> {
        self.lock.read().unwrap_or_else(|e| e.into_inner())
    }

    #[inline]
    fn write(&self) -> std::sync::RwLockWriteGuard<'_, ShardTable<K>> {
        self.lock.write().unwrap_or_else(|e| e.into_inner())
    }
}

pub struct BanRegistry {
    /// Separate 128-byte cache lines holding per-table 16-bit non-empty shard
    /// bitmasks so lookups targeting empty shards skip both `Instant::now()`
    /// and `RwLock::read()`, and ban writes never false-share with hot reads.
    ip_nonempty_mask: PaddedAtomicU16,
    email_nonempty_mask: PaddedAtomicU16,
    id_nonempty_mask: PaddedAtomicU16,
    ip_shards: [BanShard<IpAddr>; BAN_SHARDS],
    email_shards: [BanShard<String>; BAN_SHARDS],
    id_shards: [BanShard<Uuid>; BAN_SHARDS],
    states: Mutex<Vec<Weak<State>>>,
}

impl BanRegistry {
    fn new() -> Self {
        Self {
            ip_nonempty_mask: PaddedAtomicU16::new(0),
            email_nonempty_mask: PaddedAtomicU16::new(0),
            id_nonempty_mask: PaddedAtomicU16::new(0),
            ip_shards: std::array::from_fn(|_| BanShard::default()),
            email_shards: std::array::from_fn(|_| BanShard::default()),
            id_shards: std::array::from_fn(|_| BanShard::default()),
            states: Mutex::new(Vec::new()),
        }
    }

    pub fn attach_state(&self, state: &Arc<State>) {
        let mut states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        states.retain(|entry| entry.strong_count() != 0);
        let weak = Arc::downgrade(state);
        if !states.iter().any(|entry| entry.ptr_eq(&weak)) {
            states.push(weak);
        }
    }

    #[cfg(test)]
    fn has_ip_bans(&self) -> bool {
        self.ip_nonempty_mask.load(Ordering::Relaxed) != 0
    }

    #[cfg(test)]
    fn has_user_bans(&self) -> bool {
        (self.email_nonempty_mask.load(Ordering::Relaxed)
            | self.id_nonempty_mask.load(Ordering::Relaxed))
            != 0
    }

    /// Drops expired bans shard-by-shard, skipping empty shards via the non-empty
    /// bitmasks and clearing shard bits once a shard becomes empty.
    pub fn sweep_expired(&self) {
        let ip_mask = self.ip_nonempty_mask.load(Ordering::Acquire);
        let email_mask = self.email_nonempty_mask.load(Ordering::Acquire);
        let id_mask = self.id_nonempty_mask.load(Ordering::Acquire);
        if (ip_mask | email_mask | id_mask) == 0 {
            return;
        }
        let now = Instant::now();
        if ip_mask != 0 {
            for (idx, shard) in self.ip_shards.iter().enumerate() {
                if (ip_mask & (1u16 << idx)) == 0 {
                    continue;
                }
                let mut guard = shard.write();
                let was_nonempty = !guard.entries.is_empty();
                let removed = guard.sweep(now);
                if guard.entries.is_empty() {
                    shard.bloom.store(0, Ordering::Release);
                    if was_nonempty {
                        self.ip_nonempty_mask.clear_bit(idx);
                    }
                } else if removed {
                    shard
                        .bloom
                        .store(recompute_ip_bloom(&guard.entries), Ordering::Release);
                }
            }
        }
        if email_mask != 0 {
            for (idx, shard) in self.email_shards.iter().enumerate() {
                if (email_mask & (1u16 << idx)) == 0 {
                    continue;
                }
                let mut guard = shard.write();
                let was_nonempty = !guard.entries.is_empty();
                let removed = guard.sweep(now);
                if guard.entries.is_empty() {
                    shard.bloom.store(0, Ordering::Release);
                    if was_nonempty {
                        self.email_nonempty_mask.clear_bit(idx);
                    }
                } else if removed {
                    shard
                        .bloom
                        .store(recompute_email_bloom(&guard.entries), Ordering::Release);
                }
            }
        }
        if id_mask != 0 {
            for (idx, shard) in self.id_shards.iter().enumerate() {
                if (id_mask & (1u16 << idx)) == 0 {
                    continue;
                }
                let mut guard = shard.write();
                let was_nonempty = !guard.entries.is_empty();
                let removed = guard.sweep(now);
                if guard.entries.is_empty() {
                    shard.bloom.store(0, Ordering::Release);
                    if was_nonempty {
                        self.id_nonempty_mask.clear_bit(idx);
                    }
                } else if removed {
                    shard
                        .bloom
                        .store(recompute_id_bloom(&guard.entries), Ordering::Release);
                }
            }
        }
    }

    #[inline]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        let mask = self.ip_nonempty_mask.load(Ordering::Acquire);
        if mask == 0 {
            return false;
        }
        let ip = ip.to_canonical();
        let (idx, bloom_mask) = ip_shard_and_bloom(ip);
        if (mask & (1u16 << idx)) == 0 {
            return false;
        }
        let shard = &self.ip_shards[idx];
        if (shard.bloom.load(Ordering::Acquire) & bloom_mask) != bloom_mask {
            return false;
        }
        shard
            .read()
            .entries
            .get(&ip)
            .is_some_and(|until| *until > Instant::now())
    }

    #[inline]
    pub fn is_user_banned(&self, email: &str, id: Uuid) -> bool {
        if !email.is_empty() {
            let mask = self.email_nonempty_mask.load(Ordering::Acquire);
            if mask != 0 {
                let (idx, bloom_mask) = email_shard_and_bloom(email);
                if (mask & (1u16 << idx)) != 0 {
                    let shard = &self.email_shards[idx];
                    if (shard.bloom.load(Ordering::Acquire) & bloom_mask) == bloom_mask
                        && shard
                            .read()
                            .entries
                            .get(email)
                            .is_some_and(|until| *until > Instant::now())
                    {
                        return true;
                    }
                }
            }
        }
        if !id.is_nil() {
            let mask = self.id_nonempty_mask.load(Ordering::Acquire);
            if mask != 0 {
                let (idx, bloom_mask) = id_shard_and_bloom(id);
                if (mask & (1u16 << idx)) != 0 {
                    let shard = &self.id_shards[idx];
                    if (shard.bloom.load(Ordering::Acquire) & bloom_mask) == bloom_mask
                        && shard
                            .read()
                            .entries
                            .get(&id)
                            .is_some_and(|until| *until > Instant::now())
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Combined IP + user ban check that skips both `Instant::now()` and
    /// `RwLock::read()` for every empty table or empty target shard.
    #[inline]
    pub fn is_banned(&self, ip: IpAddr, email: &str, id: Uuid) -> bool {
        self.is_ip_banned(ip) || self.is_user_banned(email, id)
    }

    /// Records an IP ban. Blocks new connections and UDP datagrams at ingress;
    /// active TCP/QUIC sessions are indexed by user (revoked by `ban_user`) rather than IP.
    pub fn ban_ip(&self, ip: IpAddr, duration: Duration) {
        let ip = ip.to_canonical();
        let now = Instant::now();
        let until = now.checked_add(duration).unwrap_or(now + MAX_BAN);
        let (idx, bloom_mask) = ip_shard_and_bloom(ip);
        let mut shard = self.ip_shards[idx].write();
        let was_empty = shard.entries.is_empty();
        let mut swept = shard.maybe_sweep(now);
        if shard.entries.len() >= MAX_BAN_ENTRIES_PER_SHARD && !shard.entries.contains_key(&ip) {
            // Full shard: expired entries go now, not at the next 5 s window.
            swept |= shard.sweep(now);
            if shard.entries.len() >= MAX_BAN_ENTRIES_PER_SHARD {
                if swept {
                    self.ip_shards[idx]
                        .bloom
                        .store(recompute_ip_bloom(&shard.entries), Ordering::Release);
                }
                drop(shard);
                crate::log::warn("app/tblocker", "ban table full, IP ban dropped");
                return;
            }
        }
        let mut changed = false;
        match shard.entries.entry(ip) {
            Entry::Vacant(slot) => {
                slot.insert(until);
                changed = true;
            }
            Entry::Occupied(mut slot) => {
                if until > *slot.get() {
                    slot.insert(until);
                    changed = true;
                }
            }
        }
        // Publish bloom bits with Release before exposing a newly non-empty shard
        // bitmask so lock-free readers never observe a false negative.
        if swept {
            self.ip_shards[idx]
                .bloom
                .store(recompute_ip_bloom(&shard.entries), Ordering::Release);
        } else {
            self.ip_shards[idx]
                .bloom
                .fetch_or(bloom_mask, Ordering::Release);
        }
        let is_empty = shard.entries.is_empty();
        if was_empty && !is_empty {
            self.ip_nonempty_mask.set_bit(idx);
        } else if !was_empty && is_empty {
            self.ip_nonempty_mask.clear_bit(idx);
        }
        // Never log while holding the shard lock, and only when the ban changed:
        // parallel flows of one IP must not flood the log.
        drop(shard);
        if changed {
            crate::log::warn(
                "app/tblocker",
                &format!("banned IP {ip} for {}s", duration.as_secs()),
            );
        }
    }

    pub fn ban_user(&self, email: &str, id: Uuid, duration: Duration) {
        if email.is_empty() && id.is_nil() {
            return;
        }
        let now = Instant::now();
        let until = now.checked_add(duration).unwrap_or(now + MAX_BAN);
        let mut changed = false;
        let mut dropped = false;
        if !email.is_empty() {
            let (idx, bloom_mask) = email_shard_and_bloom(email);
            let mut shard = self.email_shards[idx].write();
            let was_empty = shard.entries.is_empty();
            let mut swept = shard.maybe_sweep(now);
            if shard.entries.len() >= MAX_BAN_ENTRIES_PER_SHARD
                && !shard.entries.contains_key(email)
            {
                swept |= shard.sweep(now);
            }
            let mut email_dropped = false;
            if let Some(slot) = shard.entries.get_mut(email) {
                if until > *slot {
                    *slot = until;
                    changed = true;
                }
            } else if shard.entries.len() < MAX_BAN_ENTRIES_PER_SHARD {
                shard.entries.insert(email.to_owned(), until);
                changed = true;
            } else {
                dropped = true;
                email_dropped = true;
            }
            if swept {
                self.email_shards[idx]
                    .bloom
                    .store(recompute_email_bloom(&shard.entries), Ordering::Release);
            } else if !email_dropped {
                self.email_shards[idx]
                    .bloom
                    .fetch_or(bloom_mask, Ordering::Release);
            }
            let is_empty = shard.entries.is_empty();
            if was_empty && !is_empty {
                self.email_nonempty_mask.set_bit(idx);
            } else if !was_empty && is_empty {
                self.email_nonempty_mask.clear_bit(idx);
            }
        }
        if !id.is_nil() {
            let (idx, bloom_mask) = id_shard_and_bloom(id);
            let mut shard = self.id_shards[idx].write();
            let was_empty = shard.entries.is_empty();
            let mut swept = shard.maybe_sweep(now);
            if shard.entries.len() >= MAX_BAN_ENTRIES_PER_SHARD && !shard.entries.contains_key(&id)
            {
                swept |= shard.sweep(now);
            }
            let mut id_dropped = false;
            if let Some(slot) = shard.entries.get_mut(&id) {
                if until > *slot {
                    *slot = until;
                    changed = true;
                }
            } else if shard.entries.len() < MAX_BAN_ENTRIES_PER_SHARD {
                shard.entries.insert(id, until);
                changed = true;
            } else {
                dropped = true;
                id_dropped = true;
            }
            if swept {
                self.id_shards[idx]
                    .bloom
                    .store(recompute_id_bloom(&shard.entries), Ordering::Release);
            } else if !id_dropped {
                self.id_shards[idx]
                    .bloom
                    .fetch_or(bloom_mask, Ordering::Release);
            }
            let is_empty = shard.entries.is_empty();
            if was_empty && !is_empty {
                self.id_nonempty_mask.set_bit(idx);
            } else if !was_empty && is_empty {
                self.id_nonempty_mask.clear_bit(idx);
            }
        }
        if dropped {
            crate::log::warn("app/tblocker", "ban table full, user ban dropped");
        }
        if !changed {
            return;
        }
        // Bans are process-wide. Release all shard locks before taking user locks.
        let mut live = Vec::new();
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|entry| {
                if let Some(state) = entry.upgrade() {
                    live.push(state);
                    true
                } else {
                    false
                }
            });
        for state in live {
            cancel_user_sessions(&state, email, id);
        }
        let label = if email.is_empty() {
            id.to_string()
        } else {
            email.to_owned()
        };
        crate::log::warn(
            "app/tblocker",
            &format!("banned user {label} for {}s", duration.as_secs()),
        );
    }

    #[cfg(test)]
    pub fn clear(&self) {
        for (idx, shard) in self.ip_shards.iter().enumerate() {
            let mut guard = shard.write();
            let was_nonempty = !guard.entries.is_empty();
            guard.entries.clear();
            guard.last_sweep = None;
            shard.bloom.store(0, Ordering::Release);
            if was_nonempty {
                self.ip_nonempty_mask.clear_bit(idx);
            }
        }
        for (idx, shard) in self.email_shards.iter().enumerate() {
            let mut guard = shard.write();
            let was_nonempty = !guard.entries.is_empty();
            guard.entries.clear();
            guard.last_sweep = None;
            shard.bloom.store(0, Ordering::Release);
            if was_nonempty {
                self.email_nonempty_mask.clear_bit(idx);
            }
        }
        for (idx, shard) in self.id_shards.iter().enumerate() {
            let mut guard = shard.write();
            let was_nonempty = !guard.entries.is_empty();
            guard.entries.clear();
            guard.last_sweep = None;
            shard.bloom.store(0, Ordering::Release);
            if was_nonempty {
                self.id_nonempty_mask.clear_bit(idx);
            }
        }
    }
}

fn kick_vless_users(users: &crate::state::Users, email: &str, key: Option<Uuid>) {
    let users = users.read().unwrap_or_else(|e| e.into_inner());
    if let Some(k) = key
        && let Some(user) = users.get(&k)
    {
        user.kick();
    }
    if !email.is_empty() {
        for uid in users.keys_with_email(email, false) {
            if key.is_some_and(|k| k == *uid) {
                continue;
            }
            if let Some(user) = users.get(uid) {
                user.kick();
            }
        }
    }
}

fn kick_ss_users(users: &crate::shadowsocks::Users, email: &str) {
    let users = users.read().unwrap_or_else(|e| e.into_inner());
    for uid in users.keys_with_email(email, false) {
        if let Some(client) = users.get(uid) {
            client.user.kick();
        }
    }
}

fn kick_hysteria_users(users: &crate::hysteria::Users, email: &str) {
    let users = users.read().unwrap_or_else(|e| e.into_inner());
    for uid in users.keys_with_email(email, false) {
        if let Some(client) = users.get(uid) {
            client.user.kick();
        }
    }
}

fn cancel_user_sessions(state: &State, email: &str, id: Uuid) {
    let key = (!id.is_nil()).then(|| crate::state::user_key(id));
    let mut visited_users = Vec::new();
    {
        let inbounds = state.inbounds.read().unwrap_or_else(|e| e.into_inner());
        visited_users.reserve(inbounds.len());
        for users in inbounds.values() {
            visited_users.push(Arc::as_ptr(users) as usize);
            kick_vless_users(users, email, key);
        }
    }
    let mut visited_ss = Vec::new();
    if !email.is_empty() {
        {
            let shadowsocks = state.shadowsocks.read().unwrap_or_else(|e| e.into_inner());
            visited_ss.reserve(shadowsocks.len());
            for users in shadowsocks.values() {
                visited_ss.push(Arc::as_ptr(users) as usize);
                kick_ss_users(users, email);
            }
        }
        for users in state
            .hysteria
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            kick_hysteria_users(users, email);
        }
    }
    let dynamic_inbounds = state
        .dynamic_inbounds
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if dynamic_inbounds.is_empty() {
        return;
    }
    visited_users.sort_unstable();
    visited_ss.sort_unstable();
    for dynamic in dynamic_inbounds.values() {
        if let Some(users) = &dynamic.users {
            let ptr = Arc::as_ptr(users) as usize;
            if let Err(pos) = visited_users.binary_search(&ptr) {
                visited_users.insert(pos, ptr);
                kick_vless_users(users, email, key);
            }
        }
        if !email.is_empty()
            && let Some(users) = &dynamic.ss_users
        {
            let ptr = Arc::as_ptr(users) as usize;
            if let Err(pos) = visited_ss.binary_search(&ptr) {
                visited_ss.insert(pos, ptr);
                kick_ss_users(users, email);
            }
        }
    }
}

static GLOBAL: LazyLock<BanRegistry> = LazyLock::new(BanRegistry::new);

pub fn registry() -> &'static BanRegistry {
    &GLOBAL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ban_reaches_both_instances_and_prunes_stopped_ones() {
        use crate::state::{User, Users};

        let registry = BanRegistry::new();
        let first = crate::config::load_json("{}").await.unwrap().state;
        let second = crate::config::load_json("{}").await.unwrap().state;
        let attach = |state: &Arc<State>| {
            let user = User::new("session@test".into(), "").unwrap();
            let users = Arc::new(Users::default());
            users.write().unwrap().insert(Uuid::new_v4(), user.clone());
            state.inbounds.write().unwrap().insert("test".into(), users);
            registry.attach_state(state);
            user
        };
        let user_a = attach(&first);
        let user_b = attach(&second);
        registry.attach_state(&first);
        assert_eq!(registry.states.lock().unwrap().len(), 2);
        let mut a = Box::pin(user_a.revoked());
        let mut b = Box::pin(user_b.revoked());
        assert!(futures_util::poll!(&mut a).is_pending());
        assert!(futures_util::poll!(&mut b).is_pending());
        registry.ban_user("session@test", Uuid::nil(), DEFAULT_BAN_DURATION);
        assert!(futures_util::poll!(&mut a).is_ready());
        assert!(futures_util::poll!(&mut b).is_ready());

        drop(first);
        registry.ban_user("session@test", Uuid::nil(), DEFAULT_BAN_DURATION);
        assert_eq!(registry.states.lock().unwrap().len(), 1);
        drop(second);
        registry.ban_user("session@test", Uuid::nil(), DEFAULT_BAN_DURATION);
        assert!(registry.states.lock().unwrap().is_empty());
    }

    #[test]
    fn ban_scope_deserializes_local_default_global_and_rejects_invalid() {
        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(default, rename = "banScope")]
            ban_scope: BanScope,
        }
        let default_w: Wrapper = serde_json::from_str("{}").unwrap();
        assert_eq!(default_w.ban_scope, BanScope::Local);
        assert_eq!(default_w.ban_scope.as_str(), "local");

        let local_w: Wrapper = serde_json::from_str(r#"{"banScope":"local"}"#).unwrap();
        assert_eq!(local_w.ban_scope, BanScope::Local);

        let global_w: Wrapper = serde_json::from_str(r#"{"banScope":"global"}"#).unwrap();
        assert_eq!(global_w.ban_scope, BanScope::Global);
        assert_eq!(global_w.ban_scope.as_str(), "global");

        assert!(serde_json::from_str::<Wrapper>(r#"{"banScope":"cluster"}"#).is_err());
        assert!(serde_json::from_str::<Wrapper>(r#"{"banScope":"GLOBAL"}"#).is_err());
    }

    #[test]
    fn parses_ban_durations_with_s_m_h_d() {
        assert_eq!(parse_ban_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_ban_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_ban_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(
            parse_ban_duration("1d").unwrap(),
            Duration::from_secs(86_400)
        );
        assert_eq!(
            parse_ban_duration("1d2h30m10s").unwrap(),
            Duration::from_secs(86_400 + 7200 + 1800 + 10)
        );
        for bad in [
            "",
            "0s",
            "10",
            "10w",
            "-5s",
            "abc",
            "200000000000000d",
            "11y",
        ] {
            assert!(parse_ban_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn compiles_comma_separated_rule_actions() {
        let action = RuleAction::compile(
            &["blockTraffic".into(), "banIP".into(), "banUser".into()],
            "10m",
            "2h",
        )
        .unwrap()
        .unwrap();
        assert!(action.block_traffic);
        assert!(action.ban_ip);
        assert!(action.ban_user);
        assert_eq!(action.ip_ban_duration, Duration::from_secs(600));
        assert_eq!(action.user_ban_duration, Duration::from_secs(7200));
        assert!(RuleAction::compile(&["unknownAction".into()], "", "").is_err());
    }

    #[test]
    fn ban_registry_blocks_and_expires() {
        let reg = BanRegistry::new();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let id = Uuid::new_v4();
        assert!(!reg.is_ip_banned(ip));
        assert!(!reg.is_user_banned("alice@example.com", id));

        reg.ban_ip(ip, Duration::from_secs(60));
        reg.ban_user("alice@example.com", id, Duration::from_secs(60));
        assert!(reg.is_ip_banned(ip));
        assert!(reg.is_user_banned("alice@example.com", Uuid::nil()));
        assert!(reg.is_user_banned("", id));
    }

    #[test]
    fn oversized_ban_durations_are_rejected_and_never_panic() {
        assert!(parse_ban_duration("99999999999999999s").is_err());
        assert!(parse_ban_duration("3651d").is_err());
        assert!(parse_ban_duration("3650d").is_ok());
        let reg = BanRegistry::new();
        let ip: IpAddr = "198.51.100.8".parse().unwrap();
        // Bypasses the parser: must clamp instead of panicking on Instant overflow.
        reg.ban_ip(ip, Duration::from_secs(u64::MAX / 2));
        reg.ban_user("a@test", Uuid::nil(), Duration::from_secs(u64::MAX / 2));
        assert!(reg.is_ip_banned(ip));
        assert!(reg.is_user_banned("a@test", Uuid::nil()));
    }

    #[test]
    fn empty_user_ban_is_ignored() {
        let reg = BanRegistry::new();
        reg.ban_user("", Uuid::nil(), Duration::from_secs(60));
        assert!(!reg.has_user_bans());
    }

    #[test]
    fn full_table_is_swept_at_once_and_flags_reset() {
        let reg = BanRegistry::new();
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let shard_idx = ip_shard(ip.to_canonical());
        let past = Instant::now();
        {
            let mut shard = reg.ip_shards[shard_idx].write();
            for n in 0..MAX_BAN_ENTRIES_PER_SHARD as u32 {
                shard.entries.insert(IpAddr::from(n.to_be_bytes()), past);
            }
            shard.last_sweep = Some(Instant::now());
            reg.ip_nonempty_mask.set_bit(shard_idx);
        }
        std::thread::sleep(Duration::from_millis(5));
        reg.ban_ip(ip, Duration::from_secs(60));
        assert!(reg.is_ip_banned(ip), "expired entries must make room");
        assert_eq!(reg.ip_shards[shard_idx].read().entries.len(), 1);
        assert_eq!(
            reg.ip_nonempty_mask.load(Ordering::Relaxed),
            1u16 << shard_idx
        );
        reg.clear();
        assert!(!reg.has_ip_bans());
        reg.ban_ip(ip, Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        reg.sweep_expired();
        assert!(!reg.has_ip_bans());
    }

    #[test]
    fn ipv4_mapped_ipv6_is_canonicalized_in_ban_registry() {
        let reg = BanRegistry::new();
        let v4: IpAddr = "1.2.3.4".parse().unwrap();
        let v6_mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        reg.ban_ip(v6_mapped, Duration::from_secs(60));
        assert!(reg.is_ip_banned(v4));
        assert!(reg.is_ip_banned(v6_mapped));

        reg.clear();
        reg.ban_ip(v4, Duration::from_secs(60));
        assert!(reg.is_ip_banned(v6_mapped));
        assert!(reg.is_ip_banned(v4));
    }

    #[test]
    fn ban_user_deduplicates_shorter_duration_and_handles_full_table() {
        let reg = BanRegistry::new();
        reg.ban_user("dup@example.com", Uuid::nil(), Duration::from_secs(3600));
        let dup_shard = email_shard("dup@example.com");
        let first_until = reg.email_shards[dup_shard].read().entries["dup@example.com"];
        // Shorter duration must not overwrite or shorten the existing ban.
        reg.ban_user("dup@example.com", Uuid::nil(), Duration::from_secs(60));
        assert_eq!(
            reg.email_shards[dup_shard].read().entries["dup@example.com"],
            first_until
        );

        // Full non-expired shard drops new entries without panicking.
        reg.clear();
        let future = Instant::now() + Duration::from_secs(3600);
        let overflow_shard = email_shard("overflow@test");
        {
            let mut shard = reg.email_shards[overflow_shard].write();
            for n in 0..MAX_BAN_ENTRIES_PER_SHARD {
                shard.entries.insert(format!("u{n}@test"), future);
            }
            shard.last_sweep = Some(Instant::now());
            reg.email_nonempty_mask.set_bit(overflow_shard);
        }
        reg.ban_user("overflow@test", Uuid::nil(), Duration::from_secs(60));
        assert!(!reg.is_user_banned("overflow@test", Uuid::nil()));
    }

    #[test]
    fn combined_is_banned_and_sharded_sweep() {
        let reg = BanRegistry::new();
        let ip_a: IpAddr = "198.51.100.10".parse().unwrap();
        let ip_b: IpAddr = "203.0.113.20".parse().unwrap();
        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();

        // Empty fast path
        assert!(!reg.is_banned(ip_a, "alice@test", id_a));

        // IP ban only
        reg.ban_ip(ip_a, Duration::from_secs(60));
        assert!(reg.is_banned(ip_a, "other@test", Uuid::nil()));
        assert!(reg.is_banned("::ffff:198.51.100.10".parse().unwrap(), "", Uuid::nil()));
        assert!(!reg.is_banned(ip_b, "other@test", id_b));

        // Email ban only
        reg.ban_user("alice@test", Uuid::nil(), Duration::from_secs(60));
        assert!(reg.is_banned(ip_b, "alice@test", Uuid::nil()));
        assert!(!reg.is_banned(ip_b, "Alice@test", Uuid::nil()));
        assert!(!reg.is_banned(ip_b, "bob@test", id_b));

        // UUID ban only
        reg.ban_user("", id_b, Duration::from_secs(60));
        assert!(reg.is_banned(ip_b, "bob@test", id_b));
        assert!(!reg.is_banned(ip_b, "bob@test", id_a));

        // Sweep expired bans across multiple shards
        reg.clear();
        for n in 1u8..=32 {
            reg.ban_ip(IpAddr::from([192, 0, 2, n]), Duration::from_millis(1));
            reg.ban_user(
                &format!("user{n}@test"),
                Uuid::new_v4(),
                Duration::from_millis(1),
            );
        }
        assert!(reg.has_ip_bans());
        assert!(reg.has_user_bans());
        std::thread::sleep(Duration::from_millis(5));
        reg.sweep_expired();
        assert!(!reg.has_ip_bans());
        assert!(!reg.has_user_bans());
        assert!(!reg.is_banned(IpAddr::from([192, 0, 2, 1]), "user1@test", Uuid::nil()));
    }

    #[tokio::test]
    async fn cancel_user_sessions_uses_indexes_exact_email_and_dedups_dynamic() {
        use crate::state::{DynamicInbound, User, Users, user_key};

        let registry = BanRegistry::new();
        let state = crate::config::load_json("{}").await.unwrap().state;
        let id_match = Uuid::new_v4();
        let id_other = Uuid::new_v4();
        let user_exact = User::new("alice@test".into(), "").unwrap();
        let user_case = User::new("Alice@test".into(), "").unwrap();
        let user_by_id = User::new("other@test".into(), "").unwrap();
        let users = Arc::new(Users::default());
        {
            let mut map = users.write().unwrap();
            map.insert(Uuid::new_v4(), user_exact.clone());
            map.insert(Uuid::new_v4(), user_case.clone());
            map.insert(user_key(id_match), user_by_id.clone());
            map.insert(
                user_key(id_other),
                User::new("stay@test".into(), "").unwrap(),
            );
        }
        state
            .inbounds
            .write()
            .unwrap()
            .insert("vless-in".into(), Arc::clone(&users));
        // Mirror the same Arc<Users> in dynamic_inbounds as runtime AddInbound does.
        state.dynamic_inbounds.write().unwrap().insert(
            "vless-in".into(),
            DynamicInbound {
                receiver_type: String::new(),
                receiver_value: Vec::new(),
                proxy_type: String::new(),
                proxy_value: Vec::new(),
                config: serde_json::Value::Null,
                users: Some(Arc::clone(&users)),
                ss_users: None,
                ss2022: None,
            },
        );
        registry.attach_state(&state);

        let mut exact_fut = Box::pin(user_exact.revoked());
        let mut case_fut = Box::pin(user_case.revoked());
        let mut id_fut = Box::pin(user_by_id.revoked());
        assert!(futures_util::poll!(&mut exact_fut).is_pending());
        assert!(futures_util::poll!(&mut case_fut).is_pending());
        assert!(futures_util::poll!(&mut id_fut).is_pending());

        // Ban exact email + id_match: kicks user_exact and user_by_id, leaves user_case untouched.
        registry.ban_user("alice@test", id_match, DEFAULT_BAN_DURATION);
        assert!(futures_util::poll!(&mut exact_fut).is_ready());
        assert!(futures_util::poll!(&mut id_fut).is_ready());
        assert!(futures_util::poll!(&mut case_fut).is_pending());
    }

    #[test]
    fn shard_bitmasks_track_transitions_and_skip_empty_shards() {
        let reg = BanRegistry::new();
        assert_eq!(reg.ip_nonempty_mask.load(Ordering::Acquire), 0);
        assert_eq!(reg.email_nonempty_mask.load(Ordering::Acquire), 0);
        assert_eq!(reg.id_nonempty_mask.load(Ordering::Acquire), 0);

        // Find two IPs in the same shard and a third IP in a different shard.
        let ip1 = IpAddr::from([198, 51, 100, 1]);
        let s1 = ip_shard(ip1);
        let ip_same_shard = (2u8..=255)
            .map(|n| IpAddr::from([198, 51, 100, n]))
            .find(|&ip| ip_shard(ip) == s1)
            .expect("second IP in same shard");
        let ip_other_shard = (2u8..=255)
            .map(|n| IpAddr::from([198, 51, 100, n]))
            .find(|&ip| ip_shard(ip) != s1)
            .expect("IP in different shard");

        // 0 -> 1 transition sets only shard s1.
        reg.ban_ip(ip1, Duration::from_millis(1));
        assert_eq!(reg.ip_nonempty_mask.load(Ordering::Acquire), 1u16 << s1);
        assert!(!reg.is_ip_banned(ip_other_shard));

        // Second entry in same shard keeps the bit set even after the first expires.
        reg.ban_ip(ip_same_shard, Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(5));
        reg.sweep_expired();
        assert_eq!(reg.ip_nonempty_mask.load(Ordering::Acquire), 1u16 << s1);
        assert!(!reg.is_ip_banned(ip1));
        assert!(reg.is_ip_banned(ip_same_shard));

        // Banning in a second shard sets both bits; sweeping only the expired one clears only its bit.
        let s2 = ip_shard(ip_other_shard);
        reg.ban_ip(ip_other_shard, Duration::from_millis(1));
        assert_eq!(
            reg.ip_nonempty_mask.load(Ordering::Acquire),
            (1u16 << s1) | (1u16 << s2)
        );
        std::thread::sleep(Duration::from_millis(5));
        reg.sweep_expired();
        assert_eq!(reg.ip_nonempty_mask.load(Ordering::Acquire), 1u16 << s1);

        // Email and UUID shard masks track independently and clear on sweep.
        let uid = Uuid::new_v4();
        let es = email_shard("bitmask@test");
        let us = id_shard(uid);
        reg.ban_user("bitmask@test", uid, Duration::from_millis(1));
        assert_eq!(reg.email_nonempty_mask.load(Ordering::Acquire), 1u16 << es);
        assert_eq!(reg.id_nonempty_mask.load(Ordering::Acquire), 1u16 << us);
        std::thread::sleep(Duration::from_millis(5));
        reg.sweep_expired();
        assert_eq!(reg.email_nonempty_mask.load(Ordering::Acquire), 0);
        assert_eq!(reg.id_nonempty_mask.load(Ordering::Acquire), 0);

        reg.clear();
        assert_eq!(reg.ip_nonempty_mask.load(Ordering::Acquire), 0);
    }

    #[test]
    fn per_shard_bloom_filter_rejects_non_banned_and_survives_expiry_and_collisions() {
        assert_eq!(std::mem::align_of::<PaddedAtomicU64>(), 128);
        assert_eq!(std::mem::size_of::<PaddedAtomicU64>(), 128);

        let reg = BanRegistry::new();

        // Pick a target shard and find two IPs in that shard whose 2-bit bloom masks overlap
        // (sharing at least one bit) so we directly exercise bit-collision soundness on expiry.
        let ip_stay = IpAddr::from([198, 51, 100, 1]);
        let (target_shard, stay_mask) = ip_shard_and_bloom(ip_stay);
        assert_eq!(stay_mask.count_ones(), 2);

        let ip_expire_colliding = (2u32..100_000)
            .map(|n| IpAddr::from([(10 + (n >> 16)) as u8, (n >> 8) as u8, n as u8, 7]))
            .find(|&ip| {
                let (s, m) = ip_shard_and_bloom(ip);
                s == target_shard && (m & stay_mask) != 0 && m != stay_mask
            })
            .expect("colliding IP in same shard");
        let (_, expire_mask) = ip_shard_and_bloom(ip_expire_colliding);

        // Ban both: bloom must equal the union of their masks.
        reg.ban_ip(ip_stay, Duration::from_secs(60));
        reg.ban_ip(ip_expire_colliding, Duration::from_millis(1));
        assert_eq!(
            reg.ip_shards[target_shard].bloom.load(Ordering::Acquire),
            stay_mask | expire_mask
        );
        assert!(reg.is_ip_banned(ip_stay));
        assert!(reg.is_ip_banned(ip_expire_colliding));

        // Verify >95% of non-banned IPs in the same shard are rejected lock-free by the bloom filter.
        let mut same_shard_checked = 0usize;
        let mut bloom_rejected = 0usize;
        let bloom_now = reg.ip_shards[target_shard].bloom.load(Ordering::Acquire);
        for n in 1u32..50_000 {
            let probe = IpAddr::from([203, 0, (n >> 8) as u8, n as u8]);
            let (s, m) = ip_shard_and_bloom(probe);
            if s == target_shard {
                same_shard_checked += 1;
                if (bloom_now & m) != m {
                    bloom_rejected += 1;
                }
                assert!(!reg.is_ip_banned(probe));
                if same_shard_checked >= 1000 {
                    break;
                }
            }
        }
        assert_eq!(same_shard_checked, 1000);
        assert!(
            bloom_rejected >= 950,
            "expected >=95% lock-free bloom rejection, got {bloom_rejected}/{same_shard_checked}"
        );

        // Let the colliding IP expire and sweep: bloom must recompute to exact `stay_mask`,
        // clearing the non-shared bit while preserving the shared bit (zero false negatives).
        std::thread::sleep(Duration::from_millis(5));
        reg.sweep_expired();
        assert_eq!(
            reg.ip_shards[target_shard].bloom.load(Ordering::Acquire),
            stay_mask
        );
        assert!(reg.is_ip_banned(ip_stay));
        assert!(!reg.is_ip_banned(ip_expire_colliding));

        // Clear resets every shard's bloom filter to 0.
        reg.clear();
        assert_eq!(reg.ip_shards[target_shard].bloom.load(Ordering::Acquire), 0);
        assert!(!reg.is_ip_banned(ip_stay));
    }
}
