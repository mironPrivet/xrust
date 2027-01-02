//! UDP mask codecs for Xray 26.11.9 `finalmask.udp[]`:
//! - `mkcp-original` (FNV-1a 32-bit auth + length + 4-byte XOR cascade)
//! - `mkcp-aes128gcm` (SHA-256 -> AES-128-GCM per-packet AEAD)
//! - `header-srtp`, `header-utp`, `header-wechat`, `header-dtls`, `header-wireguard`, `header-dns`
//!   (and `mkcp-legacy` dispatcher)
//! - `header-custom` (UDP prefix/standalone with capture/reuse per-peer state)
//! - `noise` (UDP noise packet injection with per-peer reset interval)
//! - `xdns` (DNS query/response tunnel encapsulation with base32 subdomain & TXT/A/AAAA/CNAME RRs)
//! - `xicmp` (ICMPv4 Echo Request/Reply encapsulation with RFC 1071 checksum & 8-byte client ID)
//! - [`UdpLayer`] / [`UdpLayers`]: the per-datagram pipeline over all of the above plus `filter`,
//!   `sudoku`, `realm` and `xmc`.
//!
//! Moved here from xrust `prototype/src/finalmask/udp_codecs.rs` and the layer part of
//! `udpmask.rs`; `salamander`/Gecko and `udphop` stay with each core's socket. `xdns` and
//! `xicmp` here frame one datagram each inside ordinary UDP; Go Xray's are full DNS / ICMP
//! tunnels and do not interoperate with them.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::ops::Range as StdRange;
use std::sync::atomic::{
    AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed,
};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::header_custom::{
    evaluate_items, measure_items, CustomItem, EvalCtx, Expr, ExprArg, Vars, MAX_STATE_ENTRIES,
    STATE_TTL,
};
use super::noise_exp::NoiseExp;
use super::realm::RealmConfig;
use super::sudoku::SudokuConfig;
use super::xmc::XmcConfig;
use super::{
    byte_range, map_to_byte_range, parse_packet_bytes, Aead, CryptoRef, Error, FilterMask, Range,
    Result,
};

const PER_PEER_MAX_ENTRIES: usize = 4096;
const PER_PEER_IDLE_TTL: Duration = Duration::from_secs(120);
const NOISE_ORDER_PUSH_INTERVAL: Duration = Duration::from_secs(1);

struct PeerRecord<T> {
    seen: Instant,
    /// Last time this peer was appended to `BoundedPeerMap::order`.
    last_order_push: Instant,
    /// Monotonic insertion/update stamp used to skip stale order entries.
    stamp: u64,
    weight: usize,
    value: T,
}

/// Bounded per-peer state map with idle TTL eviction, hard capacity and
/// optional byte budget. Recency is tracked by a generation queue: each
/// insert/update appends one `(peer, stamp)` and eviction removes the oldest
/// live stamp from the front, so a new peer costs O(1) amortized instead of a
/// full-map scan. Stale queue records are skipped on eviction and compacted
/// once they outnumber live records.
struct BoundedPeerMap<T> {
    entries: HashMap<SocketAddr, PeerRecord<T>>,
    order: VecDeque<(SocketAddr, u64)>,
    next_stamp: u64,
    max_entries: usize,
    idle_ttl: Duration,
    max_bytes: usize,
    bytes: usize,
}

impl<T> BoundedPeerMap<T> {
    fn new() -> Self {
        Self::with_limits(PER_PEER_MAX_ENTRIES, PER_PEER_IDLE_TTL)
    }

    fn with_limits(max_entries: usize, idle_ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_stamp: 0,
            max_entries: max_entries.max(1),
            idle_ttl,
            max_bytes: usize::MAX,
            bytes: 0,
        }
    }

    fn with_byte_budget(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    fn remove_entry(&mut self, peer: &SocketAddr) -> Option<T> {
        let record = self.entries.remove(peer)?;
        self.bytes = self.bytes.saturating_sub(record.weight);
        Some(record.value)
    }

    /// Drops expired entries from the oldest end. Their timestamps are
    /// monotonic in queue order, so the first live unexpired record means no
    /// other record has expired.
    fn purge_expired(&mut self, now: Instant) {
        while let Some(&(peer, stamp)) = self.order.front() {
            match self.entries.get(&peer) {
                Some(record) if record.stamp == stamp => {
                    if now.saturating_duration_since(record.seen) < self.idle_ttl {
                        break;
                    }
                    self.order.pop_front();
                    self.remove_entry(&peer);
                }
                // An older generation of `peer`, or an entry already removed
                // by expiry/access.
                _ => {
                    self.order.pop_front();
                }
            }
        }
    }

    fn evict_oldest(&mut self) {
        while let Some((peer, stamp)) = self.order.pop_front() {
            if self
                .entries
                .get(&peer)
                .is_some_and(|record| record.stamp == stamp)
            {
                self.remove_entry(&peer);
                return;
            }
        }
        // Defensive fallback; every live entry is appended to `order`.
        if let Some(peer) = self.entries.keys().next().copied() {
            self.remove_entry(&peer);
        }
    }

    fn maybe_compact(&mut self) {
        let limit = self.entries.len().saturating_mul(2).max(64);
        if self.order.len() <= limit {
            return;
        }
        let mut live: Vec<(u64, SocketAddr)> = self
            .entries
            .iter()
            .map(|(peer, record)| (record.stamp, *peer))
            .collect();
        live.sort_unstable_by_key(|(stamp, _)| *stamp);
        self.order = live
            .into_iter()
            .map(|(stamp, peer)| (peer, stamp))
            .collect();
    }

    fn get_at(&mut self, peer: &SocketAddr, now: Instant) -> Option<&T> {
        let expired = self
            .entries
            .get(peer)
            .is_some_and(|record| now.saturating_duration_since(record.seen) >= self.idle_ttl);
        if expired {
            self.remove_entry(peer);
            return None;
        }
        self.entries.get(peer).map(|record| &record.value)
    }

    fn get(&mut self, peer: &SocketAddr) -> Option<&T> {
        self.get_at(peer, Instant::now())
    }

    /// Inserts or refreshes `peer`. `weight` is its accounted byte cost; a
    /// value heavier than the whole budget, or one that cannot fit after
    /// evicting older peers, is refused and leaves no partial state behind.
    fn insert_weighted_at(
        &mut self,
        peer: SocketAddr,
        value: T,
        weight: usize,
        now: Instant,
    ) -> bool {
        // Replacing a peer gives it a fresh generation and recency position.
        self.remove_entry(&peer);
        if weight > self.max_bytes {
            self.maybe_compact();
            return false;
        }
        self.purge_expired(now);
        while self.entries.len() >= self.max_entries
            || self.bytes.saturating_add(weight) > self.max_bytes
        {
            let before = self.entries.len();
            self.evict_oldest();
            if self.entries.len() == before {
                break;
            }
        }
        if self.entries.len() >= self.max_entries
            || self.bytes.saturating_add(weight) > self.max_bytes
        {
            self.maybe_compact();
            return false;
        }
        let stamp = self.next_stamp.wrapping_add(1);
        self.next_stamp = stamp;
        self.bytes = self.bytes.saturating_add(weight);
        self.entries.insert(
            peer,
            PeerRecord {
                seen: now,
                last_order_push: now,
                stamp,
                weight,
                value,
            },
        );
        self.order.push_back((peer, stamp));
        self.maybe_compact();
        true
    }

    #[cfg(test)]
    fn insert(&mut self, peer: SocketAddr, val: T) {
        let _ = self.insert_weighted_at(peer, val, 0, Instant::now());
    }

    /// Updates an existing non-expired entry in place (throttling LRU `order`
    /// pushes to once per `NOISE_ORDER_PUSH_INTERVAL`), or inserts a new entry.
    fn upsert_throttled(&mut self, peer: SocketAddr, val: T, now: Instant) {
        if let Some(record) = self.entries.get_mut(&peer) {
            if now.saturating_duration_since(record.seen) < self.idle_ttl {
                record.seen = now;
                record.value = val;
                if now.saturating_duration_since(record.last_order_push)
                    >= NOISE_ORDER_PUSH_INTERVAL
                {
                    record.last_order_push = now;
                    let stamp = self.next_stamp.wrapping_add(1);
                    self.next_stamp = stamp;
                    record.stamp = stamp;
                    self.order.push_back((peer, stamp));
                    self.maybe_compact();
                }
                return;
            }
        }
        let _ = self.insert_weighted_at(peer, val, 0, now);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.bytes
    }
}

/// State a codec keeps per peer address.
type PerPeer<T> = Arc<Mutex<BoundedPeerMap<T>>>;

/// Headroom/tailroom cursor over a `Vec<u8>` slice starting at `base`, allowing
/// stacked UDP layers to prepend headers and append tags in O(1) without
/// full-packet `copy_within` shifts per layer.
pub(crate) struct PacketWindow<'a> {
    buf: &'a mut Vec<u8>,
    /// Floor offset inside `buf` (0 for standalone buffers; segment start for
    /// GSO batch buffers).
    base: usize,
    head: usize,
    tail: usize,
}

impl<'a> PacketWindow<'a> {
    /// Initializes a window at `buf.len()` with `headroom` zeroed bytes ahead
    /// of `payload` and reserved `tailroom` after it.
    fn append_payload(
        buf: &'a mut Vec<u8>,
        headroom: usize,
        tailroom: usize,
        payload: &[u8],
    ) -> Self {
        let base = buf.len();
        buf.reserve(headroom + payload.len() + tailroom);
        buf.resize(base + headroom, 0);
        buf.extend_from_slice(payload);
        let head = base + headroom;
        let tail = head + payload.len();
        Self {
            buf,
            base,
            head,
            tail,
        }
    }

    fn from_vec(buf: &'a mut Vec<u8>) -> Self {
        let tail = buf.len();
        Self {
            buf,
            base: 0,
            head: 0,
            tail,
        }
    }

    #[inline(always)]
    fn len(&self) -> usize {
        self.tail - self.head
    }

    #[inline(always)]
    fn as_slice(&self) -> &[u8] {
        &self.buf[self.head..self.tail]
    }

    #[inline(always)]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.head..self.tail]
    }

    /// Reserves `n` bytes directly ahead of the current window and returns a
    /// mutable slice to write the prefix into. O(1) whenever pre-reserved
    /// headroom is sufficient.
    #[inline]
    fn prepend(&mut self, n: usize) -> &mut [u8] {
        if self.head - self.base >= n {
            self.head -= n;
            return &mut self.buf[self.head..self.head + n];
        }
        let extra = n - (self.head - self.base);
        let len = self.tail - self.head;
        let new_tail = self.tail + extra;
        if new_tail > self.buf.len() {
            self.buf.resize(new_tail, 0);
        }
        self.buf.copy_within(self.head..self.tail, self.base + n);
        self.head = self.base;
        self.tail = self.base + n + len;
        &mut self.buf[self.head..self.head + n]
    }

    #[inline]
    fn append_slice(&mut self, s: &[u8]) {
        if self.tail == self.buf.len() {
            self.buf.extend_from_slice(s);
            self.tail += s.len();
        } else {
            let new_tail = self.tail + s.len();
            if new_tail > self.buf.len() {
                self.buf.resize(new_tail, 0);
            }
            self.buf[self.tail..new_tail].copy_from_slice(s);
            self.tail = new_tail;
        }
    }

    #[inline(always)]
    fn consume_head(&mut self, n: usize) {
        self.head += n;
    }

    #[inline(always)]
    fn truncate_len(&mut self, new_len: usize) {
        self.tail = self.head + new_len;
    }

    /// Replaces the active window with the contents of `other`, preserving
    /// `base` for any preceding GSO segments.
    fn replace_from_slice(&mut self, data: &[u8]) {
        self.buf.truncate(self.base);
        self.buf.extend_from_slice(data);
        self.head = self.base;
        self.tail = self.base + data.len();
    }

    /// Replaces the active window by swapping when `base == 0`, or copying when
    /// `base > 0`.
    fn replace_from_vec(&mut self, other: &mut Vec<u8>) {
        if self.base == 0 {
            std::mem::swap(self.buf, other);
            self.head = 0;
            self.tail = self.buf.len();
        } else {
            self.replace_from_slice(other);
        }
    }

    /// Finalizes the window at `base + reserve_prefix`, ensuring `reserve_prefix`
    /// bytes immediately precede the returned active range (zero-copy when
    /// headroom matched).
    fn finish_with_prefix(self, reserve_prefix: usize) -> StdRange<usize> {
        let target_head = self.base + reserve_prefix;
        let len = self.tail - self.head;
        if self.head != target_head {
            let target_tail = target_head + len;
            if target_tail > self.buf.len() {
                self.buf.resize(target_tail, 0);
            }
            self.buf.copy_within(self.head..self.tail, target_head);
            self.buf.truncate(target_tail);
            return target_head..target_tail;
        }
        self.buf.truncate(self.tail);
        self.head..self.tail
    }
}

// ---------------------------------------------------------------------------
// 1. mkcp-original (FNV-1a 32-bit + u16 length + 4-byte XOR cascade)
// ---------------------------------------------------------------------------

#[inline]
fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 2_166_136_261;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16_777_619);
    }
    hash
}

#[inline]
fn xorfwd(x: &mut [u8]) {
    if x.len() <= 4 {
        return;
    }
    let mut prev = u32::from_ne_bytes(x[..4].try_into().unwrap());
    let (chunks, rem) = x[4..].as_chunks_mut::<4>();
    for chunk in chunks {
        prev ^= u32::from_ne_bytes(*chunk);
        *chunk = prev.to_ne_bytes();
    }
    if !rem.is_empty() {
        let prev_bytes = prev.to_ne_bytes();
        for (b, &p) in rem.iter_mut().zip(&prev_bytes) {
            *b ^= p;
        }
    }
}

#[inline]
fn xorbkd(x: &mut [u8]) {
    if x.len() <= 4 {
        return;
    }
    // Forward pass keeping the prior 4 ciphertext bytes in `prev` so all 4
    // u32 XORs in each 16-byte block are independent and auto-vectorize cleanly,
    // with no resize/pad/truncate required for non-multiple-of-4 lengths.
    let mut prev = u32::from_ne_bytes(x[..4].try_into().unwrap());
    let (blocks16, tail) = x[4..].as_chunks_mut::<16>();
    for block in blocks16 {
        let w0 = u32::from_ne_bytes(block[0..4].try_into().unwrap());
        let w1 = u32::from_ne_bytes(block[4..8].try_into().unwrap());
        let w2 = u32::from_ne_bytes(block[8..12].try_into().unwrap());
        let w3 = u32::from_ne_bytes(block[12..16].try_into().unwrap());
        block[0..4].copy_from_slice(&(w0 ^ prev).to_ne_bytes());
        block[4..8].copy_from_slice(&(w1 ^ w0).to_ne_bytes());
        block[8..12].copy_from_slice(&(w2 ^ w1).to_ne_bytes());
        block[12..16].copy_from_slice(&(w3 ^ w2).to_ne_bytes());
        prev = w3;
    }
    let (chunks, rem) = tail.as_chunks_mut::<4>();
    for chunk in chunks {
        let cur = u32::from_ne_bytes(*chunk);
        *chunk = (cur ^ prev).to_ne_bytes();
        prev = cur;
    }
    if !rem.is_empty() {
        let prev_bytes = prev.to_ne_bytes();
        for (b, &p) in rem.iter_mut().zip(&prev_bytes) {
            *b ^= p;
        }
    }
}

fn mkcp_original_seal_window(win: &mut PacketWindow<'_>) -> Result<()> {
    let plain_len = win.len();
    ensure!(
        plain_len <= u16::MAX as usize,
        "mkcp-original payload too large"
    );
    let hdr = win.prepend(6);
    hdr[4..6].copy_from_slice(&(plain_len as u16).to_be_bytes());
    let slice = win.as_mut_slice();
    let auth = fnv1a_32(&slice[4..]);
    slice[..4].copy_from_slice(&auth.to_be_bytes());
    xorfwd(slice);
    Ok(())
}

fn mkcp_original_open_slice(slice: &mut [u8]) -> Result<StdRange<usize>> {
    ensure!(slice.len() >= 6, "mkcp-original packet too short");
    xorbkd(slice);
    let expected = u32::from_be_bytes(slice[..4].try_into().unwrap());
    let actual = fnv1a_32(&slice[4..]);
    ensure!(expected == actual, "mkcp-original invalid auth");
    let len = u16::from_be_bytes([slice[4], slice[5]]) as usize;
    ensure!(slice.len() - 6 == len, "mkcp-original invalid length");
    Ok(6..slice.len())
}

pub fn mkcp_original_seal(plain: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        plain.len() <= u16::MAX as usize,
        "mkcp-original payload too large"
    );
    let mut buf = Vec::with_capacity(6 + plain.len());
    let mut win = PacketWindow::append_payload(&mut buf, 6, 0, plain);
    mkcp_original_seal_window(&mut win)?;
    let _ = win.finish_with_prefix(0);
    Ok(buf)
}

pub fn mkcp_original_open(wire: &[u8]) -> Result<Vec<u8>> {
    ensure!(wire.len() >= 6, "mkcp-original packet too short");
    let mut buf = wire.to_vec();
    let range = mkcp_original_open_slice(&mut buf)?;
    let len = range.len();
    buf.copy_within(range, 0);
    buf.truncate(len);
    Ok(buf)
}

// ---------------------------------------------------------------------------
// 2. mkcp-aes128gcm (SHA-256(password)[:16] + 12-byte nonce + 16-byte tag)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct MkcpAes128Gcm {
    key: Arc<dyn Aead>,
    crypto: CryptoRef,
}

impl MkcpAes128Gcm {
    pub fn new(c: CryptoRef, password: &str) -> Result<Self> {
        let h = c.sha256(&[password.as_bytes()]);
        let key: [u8; 16] = h[..16].try_into().unwrap();
        Ok(Self {
            key: c.aes128_gcm(&key),
            crypto: c,
        })
    }

    pub fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(12 + plain.len() + 16);
        let mut win = PacketWindow::append_payload(&mut out, 12, 16, plain);
        self.seal_window(&mut win)?;
        let _ = win.finish_with_prefix(0);
        Ok(out)
    }

    fn seal_window(&self, win: &mut PacketWindow<'_>) -> Result<()> {
        let mut nonce = [0u8; 12];
        self.crypto.fill(&mut nonce);
        let tag = self.key.seal_slice(&nonce, win.as_mut_slice());
        win.append_slice(&tag);
        win.prepend(12).copy_from_slice(&nonce);
        Ok(())
    }

    pub fn open(&self, wire: &[u8]) -> Result<Vec<u8>> {
        ensure!(wire.len() >= 12 + 16, "mkcp-aes128gcm packet too short");
        let mut buf = wire.to_vec();
        let range = self.open_slice(&mut buf)?;
        let len = range.len();
        buf.copy_within(range, 0);
        buf.truncate(len);
        Ok(buf)
    }

    fn open_slice(&self, slice: &mut [u8]) -> Result<StdRange<usize>> {
        ensure!(slice.len() >= 12 + 16, "mkcp-aes128gcm packet too short");
        let nonce: [u8; 12] = slice[..12].try_into().unwrap();
        let plain_len = self
            .key
            .open_slice(&nonce, &mut slice[12..])
            .ok_or_else(|| Error::from_static("mkcp-aes128gcm open failed"))?;
        Ok(12..(12 + plain_len))
    }
}

// ---------------------------------------------------------------------------
// 3. mKCP Packet Headers (srtp, utp, wechat, dtls, wireguard, dns)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub enum MkcpHeader {
    Srtp {
        header: u16,
        number: Arc<AtomicU16>,
    },
    Utp {
        header: u8,
        extension: u8,
        conn_id: u16,
    },
    Wechat {
        sn: Arc<AtomicU32>,
    },
    Dtls {
        epoch: u16,
        sequence: Arc<AtomicU32>,
        length: Arc<AtomicU16>,
    },
    Wireguard,
    Dns {
        template: Vec<u8>,
        crypto: CryptoRef,
    },
}

fn pack_dns_domain(domain: &str) -> Result<Vec<u8>> {
    let dom = if domain.trim().is_empty() {
        "www.baidu.com"
    } else {
        domain.trim().trim_end_matches('.')
    };
    let mut out = Vec::with_capacity(dom.len() + 2);
    for label in dom.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid DNS header domain label in {domain:?}"
        );
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

impl MkcpHeader {
    pub fn srtp() -> Self {
        Self::Srtp {
            header: 0,
            number: Arc::new(AtomicU16::new(0)),
        }
    }

    pub fn utp() -> Self {
        Self::Utp {
            header: 0,
            extension: 0,
            conn_id: 0,
        }
    }

    pub fn wechat() -> Self {
        Self::Wechat {
            sn: Arc::new(AtomicU32::new(0)),
        }
    }

    pub fn dtls() -> Self {
        Self::Dtls {
            epoch: 0,
            sequence: Arc::new(AtomicU32::new(0)),
            length: Arc::new(AtomicU16::new(0)),
        }
    }

    pub fn wireguard() -> Self {
        Self::Wireguard
    }

    pub fn dns(c: CryptoRef, domain: &str) -> Result<Self> {
        let mut tpl = Vec::with_capacity(64);
        tpl.extend_from_slice(&[
            0x00, 0x00, // txid placeholder
            0x01, 0x00, // standard query
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ]);
        tpl.extend_from_slice(&pack_dns_domain(domain)?);
        tpl.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // Type A, Class IN
        Ok(Self::Dns {
            template: tpl,
            crypto: c,
        })
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Srtp { .. } | Self::Utp { .. } | Self::Wireguard => 4,
            Self::Wechat { .. } | Self::Dtls { .. } => 13,
            Self::Dns { template, .. } => template.len(),
        }
    }

    fn write_header(&self, out: &mut [u8]) {
        match self {
            Self::Srtp { header, number } => {
                let n = number.fetch_add(1, Relaxed).wrapping_add(1);
                out[0..2].copy_from_slice(&header.to_be_bytes());
                out[2..4].copy_from_slice(&n.to_be_bytes());
            }
            Self::Utp {
                header,
                extension,
                conn_id,
            } => {
                out[0..2].copy_from_slice(&conn_id.to_be_bytes());
                out[2] = *header;
                out[3] = *extension;
            }
            Self::Wechat { sn } => {
                let n = sn.fetch_add(1, Relaxed).wrapping_add(1);
                out[0] = 0xa1;
                out[1] = 0x08;
                out[2..6].copy_from_slice(&n.to_be_bytes());
                out[6..13].copy_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Self::Dtls {
                epoch,
                sequence,
                length,
            } => {
                let seq = sequence.fetch_add(1, Relaxed);
                // The previous value goes out; the next one steps by 17
                // and folds back under 100.
                let mut len = length.load(Relaxed);
                loop {
                    let mut next = len.wrapping_add(17);
                    if next > 100 {
                        next -= 50;
                    }
                    match length.compare_exchange_weak(len, next, Relaxed, Relaxed) {
                        Ok(_) => break,
                        Err(current) => len = current,
                    }
                }
                out[0] = 23;
                out[1] = 254;
                out[2] = 253;
                out[3..5].copy_from_slice(&epoch.to_be_bytes());
                out[5] = 0;
                out[6] = 0;
                out[7..11].copy_from_slice(&seq.to_be_bytes());
                out[11..13].copy_from_slice(&len.to_be_bytes());
            }
            Self::Wireguard => {
                out[0..4].copy_from_slice(&[0x04, 0x00, 0x00, 0x00]);
            }
            Self::Dns { template, crypto } => {
                out[..template.len()].copy_from_slice(template);
                let mut txid = [0u8; 2];
                crypto.fill(&mut txid);
                out[0..2].copy_from_slice(&txid);
            }
        }
    }

    pub fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let hlen = self.size();
        let mut out = vec![0u8; hlen + plain.len()];
        self.write_header(&mut out[..hlen]);
        out[hlen..].copy_from_slice(plain);
        out
    }

    fn seal_window(&self, win: &mut PacketWindow<'_>) {
        let hlen = self.size();
        self.write_header(win.prepend(hlen));
    }

    pub fn open(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let hlen = self.size();
        ensure!(wire.len() >= hlen, "mkcp header packet too short");
        Ok(wire[hlen..].to_vec())
    }

    fn open_slice(&self, slice: &[u8]) -> Result<StdRange<usize>> {
        let hlen = self.size();
        ensure!(slice.len() >= hlen, "mkcp header packet too short");
        Ok(hlen..slice.len())
    }
}

// ---------------------------------------------------------------------------
// 4. header-custom (UDP prefix / standalone with capture / reuse / transform)
// ---------------------------------------------------------------------------
//
// Ported from Xray `transport/internet/finalmask/header/custom/udp.go` and
// `state.go` (items and transforms: `header_custom.rs`).
//
// `mode` `""` / `"prefix"` (Go `UDPConfig`): every datagram gets the items'
// bytes in front; on read the first `read` bytes are matched and cut off.
//
// `mode` `"standalone"` (Go `UDPStandaloneConfig`): a one-off handshake per
// peer, then raw datagrams. The client sends `client` items and the server
// answers with `server` items; datagrams are never framed.
//
// Where this differs from Go, on purpose:
// - Go's standalone client blocks in `WriteTo` until the handshake reply
//   arrives. Sans-IO cannot block: the request goes out as a datagram sent
//   before the payload ([`HeaderCustomSeal::before`]) and the payload follows
//   at once (the Go server keeps no handshake state, so it accepts either
//   order). While no reply came, the request is repeated after
//   [`HANDSHAKE_RETRY`] (Go would hang on a lost handshake).
// - A standalone server's reply and a datagram that finishes a handshake are
//   not payload: [`HeaderCustomOpen`] carries the reply to send back.
// - Go's `Serialize` (header manager) is not used by these conns and is not
//   ported. The state store is capped (`header_custom::MAX_STATE_ENTRIES`).
// - Go's match context has no addresses, so a `metadata` transform in a
//   *matched* item never matches (as Go); in a *sent* item it is the peer
//   (`remote_*`) and, when set with [`HeaderCustomUdp::set_local_addr`], the
//   local address (`local_*`).
// - Go falls back to the variables of the last matched datagram (from any
//   peer) when a peer's state has expired; kept.

/// A standalone client sends its handshake request again when no reply came
/// within this long.
const HANDSHAKE_RETRY: Duration = Duration::from_secs(1);
/// A sent handshake request can be answered for this long.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(30);

/// A standalone server must never turn a small handshake request into a large
/// UDP reply: that is a reflection/amplification primitive. A reply may use at
/// most the request size plus a small fixed headroom (so a 1-byte request can
/// still get a short `OK` style response), and never more than this absolute
/// cap.
const STANDALONE_REPLY_HEADROOM: usize = 64;
const MAX_STANDALONE_REPLY_BYTES: usize = 4096;

/// Global reply budget for one compiled standalone server. It bounds both the
/// number of replies and their total bytes; Mbit-sized traffic to a spoofed
/// source becomes a small, predictable trickle.
const STANDALONE_REPLY_BURST_COUNT: f64 = 64.0;
const STANDALONE_REPLY_COUNT_PER_SEC: f64 = 64.0;
const STANDALONE_REPLY_BURST_BYTES: f64 = 64.0 * 1024.0;
const STANDALONE_REPLY_BYTES_PER_SEC: f64 = 1024.0 * 1024.0;
/// One source gets at most this many replies in a one-second window. This is
/// deliberately above the client's one-second retry rate but stops a single
/// peer from consuming the whole global budget.
const STANDALONE_REPLY_SOURCE_BURST: u32 = 8;
const STANDALONE_REPLY_SOURCE_WINDOW: Duration = Duration::from_secs(1);

fn standalone_reply_limit(request_len: usize) -> usize {
    request_len
        .saturating_mul(2)
        .clamp(STANDALONE_REPLY_HEADROOM, MAX_STANDALONE_REPLY_BYTES)
}

fn check_standalone_reply(request_len: usize, reply_len: usize) -> Result<()> {
    let limit = standalone_reply_limit(request_len);
    ensure!(
        reply_len <= limit,
        "header-custom udp standalone reply of {reply_len} bytes for a {request_len}-byte request \
         exceeds the anti-amplification limit of {limit} bytes"
    );
    Ok(())
}

/// Token buckets for standalone server replies. The state is per compiled
/// mask (and thus shared by all sockets using that mask), so the global limit
/// cannot be multiplied by opening more links.
struct ReplyBudget {
    last: Instant,
    replies: f64,
    bytes: f64,
    sources: HashMap<SocketAddr, (Instant, u32)>,
    /// Insertion order of `sources`, for O(1) eviction at the cap. The reply
    /// buckets limit how often a new source can arrive, so no generation
    /// stamps are needed here: an entry is removed only by this queue.
    source_order: VecDeque<SocketAddr>,
}

impl Default for ReplyBudget {
    fn default() -> Self {
        Self {
            last: Instant::now(),
            replies: STANDALONE_REPLY_BURST_COUNT,
            bytes: STANDALONE_REPLY_BURST_BYTES,
            sources: HashMap::new(),
            source_order: VecDeque::new(),
        }
    }
}

impl ReplyBudget {
    fn refill(&mut self, now: Instant) {
        if now > self.last {
            let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
            self.last = now;
            self.replies = (self.replies + elapsed * STANDALONE_REPLY_COUNT_PER_SEC)
                .min(STANDALONE_REPLY_BURST_COUNT);
            self.bytes = (self.bytes + elapsed * STANDALONE_REPLY_BYTES_PER_SEC)
                .min(STANDALONE_REPLY_BURST_BYTES);
        }
    }

    /// Reserves a reply slot before the (possibly expensive) reply sequence is
    /// evaluated. `false` means this datagram must be consumed without an
    /// answer; the peer can retry after the bucket refills.
    fn reserve(&mut self, peer: SocketAddr, now: Instant) -> bool {
        self.refill(now);
        if self.replies < 1.0 {
            return false;
        }
        if !self.sources.contains_key(&peer) {
            while self.sources.len() >= MAX_STATE_ENTRIES {
                let Some(oldest) = self.source_order.pop_front() else {
                    break;
                };
                self.sources.remove(&oldest);
            }
            self.source_order.push_back(peer);
        }
        let (since, count) = self.sources.entry(peer).or_insert((now, 0));
        if now.saturating_duration_since(*since) >= STANDALONE_REPLY_SOURCE_WINDOW {
            *since = now;
            *count = 0;
        }
        if *count >= STANDALONE_REPLY_SOURCE_BURST {
            return false;
        }
        self.replies -= 1.0;
        *count += 1;
        true
    }

    /// Charges the reply bytes after evaluation. A false result drops the
    /// already-reserved slot; the client retries later.
    fn charge_bytes(&mut self, bytes: usize) -> bool {
        if self.bytes < bytes as f64 {
            return false;
        }
        self.bytes -= bytes as f64;
        true
    }
}

/// A string field where JSON `null` is the empty string (as Go's decoder).
fn null_string<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<String, D::Error> {
    Ok(Option::<String>::deserialize(input)?.unwrap_or_default())
}

/// `finalmask.udp[]` `header-custom`: `mode`, and the `client` / `server`
/// item lists (`null` is empty). Items are parsed by
/// [`CustomItem::list_from_value`].
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderCustomUdpSettings {
    #[serde(default, deserialize_with = "null_string")]
    pub mode: String,
    #[serde(default)]
    pub client: serde_json::Value,
    #[serde(default)]
    pub server: serde_json::Value,
}

/// One UDP item: `rand`/`randRange`, `packet`, `reuse` or `transform`, and
/// `capture`.
pub type CustomUdpItem = CustomItem;

/// What [`HeaderCustomUdp::seal_datagrams`] sends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderCustomSeal {
    /// Datagrams to send before `wire`: the handshake request of a
    /// standalone client. Empty otherwise.
    pub before: Vec<Vec<u8>>,
    /// The datagram for the payload.
    pub wire: Vec<u8>,
}

/// What [`HeaderCustomUdp::open_datagram`] makes of a datagram.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderCustomOpen {
    /// The payload; `None` when the datagram was a handshake (consumed).
    pub payload: Option<Vec<u8>>,
    /// Datagrams to send back to the peer: a standalone server's reply.
    pub replies: Vec<Vec<u8>>,
}

struct PeerStateEntry {
    vars: Vars,
    expires: Instant,
    stamp: u64,
}

/// Per-peer `Vars` cache keyed directly by `SocketAddr` (avoiding per-packet
/// `peer.to_string()` heap allocations), with the same TTL and bounded LRU
/// semantics as `header_custom::StateStore`.
struct PeerStateStore {
    ttl: Duration,
    entries: HashMap<SocketAddr, PeerStateEntry>,
    order: VecDeque<(SocketAddr, u64)>,
    next_stamp: u64,
}

impl Default for PeerStateStore {
    fn default() -> Self {
        Self {
            ttl: STATE_TTL,
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_stamp: 0,
        }
    }
}

impl PeerStateStore {
    fn maybe_compact(&mut self) {
        let limit = self.entries.len().saturating_mul(2).max(64);
        if self.order.len() <= limit {
            return;
        }
        let mut live: Vec<(u64, SocketAddr)> = self
            .entries
            .iter()
            .map(|(key, entry)| (entry.stamp, *key))
            .collect();
        live.sort_unstable_by_key(|(stamp, _)| *stamp);
        self.order = live.into_iter().map(|(stamp, key)| (key, stamp)).collect();
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some(&(key, stamp)) = self.order.front() {
            match self.entries.get(&key) {
                Some(entry) if entry.stamp == stamp => {
                    if now <= entry.expires {
                        break;
                    }
                    self.order.pop_front();
                    self.entries.remove(&key);
                }
                _ => {
                    self.order.pop_front();
                }
            }
        }
    }

    fn evict_oldest(&mut self) {
        while let Some((key, stamp)) = self.order.pop_front() {
            if self
                .entries
                .get(&key)
                .is_some_and(|entry| entry.stamp == stamp)
            {
                self.entries.remove(&key);
                return;
            }
        }
        if let Some(key) = self.entries.keys().next().copied() {
            self.entries.remove(&key);
        }
    }

    fn get(&mut self, key: &SocketAddr, now: Instant) -> Option<Vars> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| now > entry.expires);
        if expired {
            self.entries.remove(key);
            self.maybe_compact();
            return None;
        }
        self.entries.get(key).map(|entry| entry.vars.clone())
    }

    fn set(&mut self, key: SocketAddr, vars: &Vars, now: Instant) {
        let live = self
            .entries
            .get(&key)
            .is_some_and(|entry| now <= entry.expires);
        if live {
            let stamp = self.next_stamp.wrapping_add(1);
            self.next_stamp = stamp;
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.vars = vars.clone();
                entry.expires = now + self.ttl;
                entry.stamp = stamp;
            }
            self.order.push_back((key, stamp));
            self.maybe_compact();
            return;
        }
        self.entries.remove(&key);
        if self.entries.len() >= MAX_STATE_ENTRIES {
            self.purge_expired(now);
            if self.entries.len() >= MAX_STATE_ENTRIES {
                self.evict_oldest();
            }
        }
        let stamp = self.next_stamp.wrapping_add(1);
        self.next_stamp = stamp;
        self.entries.insert(
            key,
            PeerStateEntry {
                vars: vars.clone(),
                expires: now + self.ttl,
                stamp,
            },
        );
        self.order.push_back((key, stamp));
        self.maybe_compact();
    }

    fn contains(&mut self, key: &SocketAddr, now: Instant) -> bool {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| now > entry.expires);
        if expired {
            self.entries.remove(key);
            self.maybe_compact();
            return false;
        }
        self.entries.contains_key(key)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Default)]
struct HeaderState {
    /// Go's `stateStore` (5 s TTL): the variables per peer. In standalone
    /// mode, a client's entry means "handshake done".
    state: PeerStateStore,
    /// Go's `header.vars`: variables of the last matched datagram.
    last_vars: Vars,
    /// Standalone client: handshake requests waiting for their reply
    /// (Go's `wait`).
    pending: PendingHandshakes,
}

/// A standalone client's handshake request that has no reply yet.
struct PendingHandshake {
    sent: Instant,
    /// Generation in `PendingHandshakes::order`.
    stamp: u64,
    /// The variables the request captured; the reply is matched with them.
    vars: Vars,
    /// The request as sent, so a retry is the same bytes (and the reply to
    /// either one matches).
    request: Vec<u8>,
}

/// Pending standalone handshakes bounded like [`BoundedPeerMap`]: expiry and
/// eviction pop from a generation queue instead of scanning all entries.
#[derive(Default)]
struct PendingHandshakes {
    entries: HashMap<SocketAddr, PendingHandshake>,
    order: VecDeque<(SocketAddr, u64)>,
    next_stamp: u64,
}

impl PendingHandshakes {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn get(&self, peer: &SocketAddr) -> Option<&PendingHandshake> {
        self.entries.get(peer)
    }

    fn get_mut(&mut self, peer: &SocketAddr) -> Option<&mut PendingHandshake> {
        self.entries.get_mut(peer)
    }

    fn maybe_compact(&mut self) {
        let limit = self.entries.len().saturating_mul(2).max(64);
        if self.order.len() <= limit {
            return;
        }
        let mut live: Vec<(u64, SocketAddr)> = self
            .entries
            .iter()
            .map(|(peer, pending)| (pending.stamp, *peer))
            .collect();
        live.sort_unstable_by_key(|(stamp, _)| *stamp);
        self.order = live
            .into_iter()
            .map(|(stamp, peer)| (peer, stamp))
            .collect();
    }

    fn remove(&mut self, peer: &SocketAddr) -> Option<PendingHandshake> {
        let removed = self.entries.remove(peer);
        if removed.is_some() {
            self.maybe_compact();
        }
        removed
    }

    /// Moves a retried handshake to the newest position in the eviction queue.
    fn touch(&mut self, peer: &SocketAddr) {
        let stamp = self.next_stamp.wrapping_add(1);
        let Some(pending) = self.entries.get_mut(peer) else {
            return;
        };
        self.next_stamp = stamp;
        pending.stamp = stamp;
        self.order.push_back((*peer, stamp));
        self.maybe_compact();
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some(&(peer, stamp)) = self.order.front() {
            match self.entries.get(&peer) {
                Some(pending) if pending.stamp == stamp => {
                    if now.saturating_duration_since(pending.sent) < HANDSHAKE_WAIT {
                        break;
                    }
                    self.order.pop_front();
                    self.entries.remove(&peer);
                }
                _ => {
                    self.order.pop_front();
                }
            }
        }
    }

    fn evict_oldest(&mut self) {
        while let Some((peer, stamp)) = self.order.pop_front() {
            if self
                .entries
                .get(&peer)
                .is_some_and(|pending| pending.stamp == stamp)
            {
                self.entries.remove(&peer);
                return;
            }
        }
        if let Some(peer) = self.entries.keys().next().copied() {
            self.entries.remove(&peer);
        }
    }

    fn insert(&mut self, peer: SocketAddr, now: Instant, vars: Vars, request: Vec<u8>) {
        self.purge_expired(now);
        if !self.entries.contains_key(&peer) && self.entries.len() >= MAX_STATE_ENTRIES {
            self.evict_oldest();
        }
        let stamp = self.next_stamp.wrapping_add(1);
        self.next_stamp = stamp;
        self.entries.insert(
            peer,
            PendingHandshake {
                sent: now,
                stamp,
                vars,
                request,
            },
        );
        self.order.push_back((peer, stamp));
        self.maybe_compact();
    }
}

fn expr_uses_metadata(expr: &Expr) -> bool {
    expr.args.iter().any(|arg| match arg {
        ExprArg::Metadata(_) => true,
        ExprArg::Expr(sub) => expr_uses_metadata(sub),
        _ => false,
    })
}

fn items_use_metadata(items: &[CustomItem]) -> bool {
    items
        .iter()
        .any(|item| item.transform.as_ref().is_some_and(expr_uses_metadata))
}

fn expr_uses_vars(expr: &Expr) -> bool {
    expr.args.iter().any(|arg| match arg {
        ExprArg::Var(_) => true,
        ExprArg::Expr(sub) => expr_uses_vars(sub),
        _ => false,
    })
}

fn items_use_vars(items: &[CustomItem]) -> bool {
    items.iter().any(|item| {
        !item.capture.is_empty()
            || !item.reuse.is_empty()
            || item.transform.as_ref().is_some_and(expr_uses_vars)
    })
}

/// The `header-custom` codec. Configuration is immutable after compilation;
/// each socket gets its own handshake/capture state (see `Clone`).
pub struct HeaderCustomUdp {
    pub client_items: Vec<CustomUdpItem>,
    pub server_items: Vec<CustomUdpItem>,
    pub is_client: bool,
    pub standalone: bool,
    uses_vars: bool,
    client_uses_metadata: bool,
    server_uses_metadata: bool,
    local: Option<SocketAddr>,
    /// Prefix mode: the length of the header this side sends.
    send_len: usize,
    /// Bytes the other side's header takes (prefix) or its handshake
    /// datagram takes (standalone).
    read_len: usize,
    /// Per-socket capture/reuse variables, last matched variables and pending
    /// standalone handshakes. Never shared between independent sockets.
    inner: Arc<Mutex<HeaderState>>,
    /// Standalone server anti-reflection budget. Unlike `inner`, this is
    /// deliberately shared by clones of the compiled mask: wrapping another
    /// socket (another listener address or a client rebind) must not reset
    /// the reply rate limit.
    reply_budget: Arc<Mutex<ReplyBudget>>,
    crypto: CryptoRef,
}

impl Clone for HeaderCustomUdp {
    /// A codec for one more wrapped socket: the same configuration with fresh,
    /// empty per-socket handshake state. Reusing one wrapped socket keeps its
    /// per-peer `capture`/`reuse` and retries; cloning the mask for a new
    /// socket does not expose the first socket's state to the second.
    fn clone(&self) -> Self {
        Self {
            client_items: self.client_items.clone(),
            server_items: self.server_items.clone(),
            is_client: self.is_client,
            standalone: self.standalone,
            uses_vars: self.uses_vars,
            client_uses_metadata: self.client_uses_metadata,
            server_uses_metadata: self.server_uses_metadata,
            local: self.local,
            send_len: self.send_len,
            read_len: self.read_len,
            inner: Arc::new(Mutex::new(HeaderState::default())),
            reply_budget: Arc::clone(&self.reply_budget),
            crypto: self.crypto,
        }
    }
}

/// Go's `collectSavedUDPSizes`: the sizes of the variables `items` capture.
fn collect_saved_sizes(items: &[CustomItem]) -> HashMap<String, usize> {
    let mut sizes = HashMap::new();
    for item in items {
        // `measure` records a `capture`'s size; an item that cannot be
        // measured is skipped.
        let _ = item.measure(&mut sizes);
    }
    sizes
}

/// Go's `matchUDPItems`: whether `data` starts with what `items` describe,
/// given variables `initial`; the variables after the match. The context has
/// no addresses.
fn match_items(
    items: &[CustomItem],
    data: &[u8],
    total: usize,
    initial: Option<&Vars>,
) -> Option<Vars> {
    if data.len() < total {
        return None;
    }
    let mut ctx = EvalCtx::with_vars(initial.cloned().unwrap_or_default());
    let mut offset = 0usize;
    for item in items {
        let mut sizes = if item.reuse.is_empty() && item.transform.is_none() {
            HashMap::new()
        } else {
            ctx.vars.sizes()
        };
        let length = item.measure(&mut sizes).ok()?;
        let segment = data.get(offset..)?.get(..length)?;
        if item.rand > 0 {
        } else if !item.packet.is_empty() {
            if item.packet != segment {
                return None;
            }
        } else if !item.reuse.is_empty() {
            if ctx.vars.get(&item.reuse)? != segment {
                return None;
            }
        } else if let Some(expr) = &item.transform {
            let expected = expr.eval(&mut ctx).ok()?.into_bytes().ok()?;
            if expected != segment {
                return None;
            }
        }
        if !item.capture.is_empty() {
            ctx.vars.set(&item.capture, segment).ok()?;
        }
        offset += length;
    }
    Some(ctx.vars)
}

/// Return type of [`HeaderCustomUdp::open_slice`]: optional payload slice range
/// (`None` when consumed as a standalone handshake) plus replies to send back.
type HeaderCustomOpenSlice = (Option<StdRange<usize>>, Vec<Vec<u8>>);

impl HeaderCustomUdp {
    pub fn from_settings(
        c: CryptoRef,
        settings: HeaderCustomUdpSettings,
        is_client: bool,
    ) -> Result<Self> {
        let standalone = match settings.mode.as_str() {
            "" | "prefix" => false,
            "standalone" => true,
            other => bail!("unknown udp mode {other:?}"),
        };
        let list = |side: &str, value: &serde_json::Value| {
            CustomItem::list_from_value(value, false)
                .map_err(|e| Error::new(format!("header-custom udp {side}: {e}")))
        };
        let client_items = list("client", &settings.client)?;
        let server_items = list("server", &settings.server)?;

        let measure = |items: &[CustomItem], fallback: &HashMap<String, usize>| {
            measure_items(items, fallback)
                .map_err(|e| Error::new(format!("header-custom udp: {e}")))
        };
        let none = HashMap::new();
        let saved = collect_saved_sizes(&client_items);
        let (send_len, read_len) = match (standalone, is_client) {
            (false, true) => (
                measure(&client_items, &none)?,
                measure(&server_items, &saved)?,
            ),
            (false, false) => (
                measure(&server_items, &saved)?,
                measure(&client_items, &none)?,
            ),
            (true, true) => (0, measure(&server_items, &saved)?),
            (true, false) => (0, measure(&client_items, &none)?),
        };
        // Standalone servers are the reflection boundary: validate both the
        // request and the reply up front, so an amplifying config cannot even
        // start. The runtime check below remains as a second barrier.
        if standalone && !is_client {
            let reply_len = measure(&server_items, &saved)?;
            check_standalone_reply(read_len, reply_len)?;
        }
        let uses_vars = items_use_vars(&client_items) || items_use_vars(&server_items);
        let client_uses_metadata = items_use_metadata(&client_items);
        let server_uses_metadata = items_use_metadata(&server_items);
        Ok(Self {
            client_items,
            server_items,
            is_client,
            standalone,
            uses_vars,
            client_uses_metadata,
            server_uses_metadata,
            local: None,
            send_len,
            read_len,
            inner: Arc::new(Mutex::new(HeaderState::default())),
            reply_budget: Arc::new(Mutex::new(ReplyBudget::default())),
            crypto: c,
        })
    }

    fn eval_ctx(&self, peer: SocketAddr, uses_metadata: bool) -> EvalCtx {
        if uses_metadata {
            EvalCtx::with_addrs_fast(self.local, Some(peer))
        } else {
            EvalCtx::new()
        }
    }

    /// The local socket address, for the `local_*` / `dst_*` metadata of
    /// transforms (Go's `PacketConn.LocalAddr()`). Unset: those names are
    /// unknown and a transform using them fails.
    pub fn set_local_addr(&mut self, local: Option<SocketAddr>) {
        self.local = local;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HeaderState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_budget(&self) -> std::sync::MutexGuard<'_, ReplyBudget> {
        self.reply_budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Writes the stateless prefix items directly into `dst` (which must have
    /// length `self.send_len`), bypassing `self.inner.lock()`, `Instant::now()`,
    /// `PeerStateStore`, and intermediate `header: Vec<u8>` allocations.
    fn write_stateless_prefix(&self, peer: SocketAddr, dst: &mut [u8]) -> Result<()> {
        let (items, uses_metadata) = if self.is_client {
            (&self.client_items, self.client_uses_metadata)
        } else {
            (&self.server_items, self.server_uses_metadata)
        };
        let mut ctx: Option<EvalCtx> = None;
        let mut offset = 0usize;
        for item in items {
            if item.rand > 0 {
                let len = item.rand as usize;
                let end = offset
                    .checked_add(len)
                    .filter(|&e| e <= dst.len())
                    .ok_or_else(|| Error::new("header-custom udp header size mismatch"))?;
                let slice = &mut dst[offset..end];
                let (lo, hi) = item.rand_bounds();
                self.crypto.fill(slice);
                map_to_byte_range(slice, lo, hi);
                offset = end;
            } else if !item.packet.is_empty() {
                let end = offset
                    .checked_add(item.packet.len())
                    .filter(|&e| e <= dst.len())
                    .ok_or_else(|| Error::new("header-custom udp header size mismatch"))?;
                dst[offset..end].copy_from_slice(&item.packet);
                offset = end;
            } else if let Some(expr) = &item.transform {
                let ctx = ctx.get_or_insert_with(|| self.eval_ctx(peer, uses_metadata));
                let bytes = expr
                    .eval(ctx)
                    .and_then(|v| v.into_bytes())
                    .map_err(|e| Error::new(format!("header-custom udp: {e}")))?;
                let end = offset
                    .checked_add(bytes.len())
                    .filter(|&e| e <= dst.len())
                    .ok_or_else(|| Error::new("header-custom udp header size mismatch"))?;
                dst[offset..end].copy_from_slice(&bytes);
                offset = end;
            }
        }
        ensure!(
            offset == dst.len(),
            "header-custom udp header size mismatch"
        );
        Ok(())
    }

    /// Matches stateless prefix items at the start of `data` without locking
    /// or touching per-peer state.
    fn match_stateless_prefix(&self, data: &[u8]) -> bool {
        if data.len() < self.read_len {
            return false;
        }
        let items = if self.is_client {
            &self.server_items
        } else {
            &self.client_items
        };
        let mut ctx: Option<EvalCtx> = None;
        let mut offset = 0usize;
        for item in items {
            if item.rand > 0 {
                let len = item.rand as usize;
                let Some(end) = offset.checked_add(len).filter(|&e| e <= data.len()) else {
                    return false;
                };
                offset = end;
            } else if !item.packet.is_empty() {
                let Some(end) = offset
                    .checked_add(item.packet.len())
                    .filter(|&e| e <= data.len())
                else {
                    return false;
                };
                if data[offset..end] != item.packet[..] {
                    return false;
                }
                offset = end;
            } else if let Some(expr) = &item.transform {
                let ctx = ctx.get_or_insert_with(EvalCtx::new);
                let Ok(expected) = expr.eval(ctx).and_then(|v| v.into_bytes()) else {
                    return false;
                };
                let Some(end) = offset
                    .checked_add(expected.len())
                    .filter(|&e| e <= data.len())
                else {
                    return false;
                };
                if data[offset..end] != expected[..] {
                    return false;
                }
                offset = end;
            }
        }
        offset == self.read_len
    }

    fn seal_stateless(&self, peer: SocketAddr, plain: &[u8]) -> Result<HeaderCustomSeal> {
        let total = self
            .send_len
            .checked_add(plain.len())
            .filter(|&n| n <= usize::from(u16::MAX))
            .ok_or_else(|| Error::new("header-custom udp packet too large"))?;
        let mut wire = vec![0u8; total];
        self.write_stateless_prefix(peer, &mut wire[..self.send_len])?;
        wire[self.send_len..].copy_from_slice(plain);
        Ok(HeaderCustomSeal {
            before: Vec::new(),
            wire,
        })
    }

    fn open_stateless(&self, wire: &[u8]) -> Result<HeaderCustomOpen> {
        ensure!(
            self.match_stateless_prefix(wire),
            "header-custom udp header mismatch"
        );
        Ok(HeaderCustomOpen {
            payload: Some(wire[self.read_len..].to_vec()),
            replies: Vec::new(),
        })
    }

    /// Seals `plain` into `buf` for `peer`. Drops the packet and returns `Ok(0)`
    /// if the evaluated header plus payload exceeds `buf.len()`, never writing or
    /// returning more bytes than `buf.len()`.
    pub fn seal_into(&self, peer: SocketAddr, plain: &[u8], buf: &mut [u8]) -> Result<usize> {
        if !self.standalone && !self.uses_vars {
            let total = self
                .send_len
                .checked_add(plain.len())
                .filter(|&n| n <= usize::from(u16::MAX))
                .ok_or_else(|| Error::new("header-custom udp packet too large"))?;
            if total > buf.len() {
                return Ok(0);
            }
            self.write_stateless_prefix(peer, &mut buf[..self.send_len])?;
            buf[self.send_len..total].copy_from_slice(plain);
            return Ok(total);
        }
        let sealed = self.seal_at(peer, plain, Instant::now())?;
        if sealed.wire.len() > buf.len() {
            return Ok(0);
        }
        let n = sealed.wire.len();
        buf[..n].copy_from_slice(&sealed.wire);
        Ok(n)
    }

    /// The datagram for `plain` to `peer`. A standalone client's handshake
    /// request is dropped here: use [`Self::seal_datagrams`].
    pub fn seal(&self, peer: SocketAddr, plain: &[u8]) -> Result<Vec<u8>> {
        self.seal_datagrams(peer, plain).map(|sealed| sealed.wire)
    }

    /// Like [`Self::seal`], with the handshake request a standalone client
    /// has to send first (once per peer, again after the 5 s state TTL).
    pub fn seal_datagrams(&self, peer: SocketAddr, plain: &[u8]) -> Result<HeaderCustomSeal> {
        if !self.standalone && !self.uses_vars {
            return self.seal_stateless(peer, plain);
        }
        self.seal_at(peer, plain, Instant::now())
    }

    fn seal_at(&self, peer: SocketAddr, plain: &[u8], now: Instant) -> Result<HeaderCustomSeal> {
        if !self.standalone && !self.uses_vars {
            return self.seal_stateless(peer, plain);
        }
        let mut inner = self.lock();
        if self.standalone {
            let mut before = Vec::new();
            if self.is_client && !inner.state.contains(&peer, now) {
                let mut retried = false;
                match inner.pending.get_mut(&peer) {
                    Some(p) if now.saturating_duration_since(p.sent) < HANDSHAKE_RETRY => {}
                    Some(p) if now.saturating_duration_since(p.sent) < HANDSHAKE_WAIT => {
                        p.sent = now;
                        before.push(p.request.clone());
                        retried = true;
                    }
                    _ => {
                        let mut ctx = self.eval_ctx(peer, self.client_uses_metadata);
                        let request = evaluate_items(&self.client_items, &mut ctx, self.crypto)
                            .map_err(|e| Error::new(format!("header-custom udp handshake: {e}")))?;
                        let vars = ctx.vars;
                        inner.pending.insert(peer, now, vars, request.clone());
                        before.push(request);
                    }
                }
                if retried {
                    inner.pending.touch(&peer);
                }
            }
            return Ok(HeaderCustomSeal {
                before,
                wire: plain.to_vec(),
            });
        }

        let (items, uses_metadata) = if self.is_client {
            (&self.client_items, self.client_uses_metadata)
        } else {
            (&self.server_items, self.server_uses_metadata)
        };
        let mut ctx = self.eval_ctx(peer, uses_metadata);
        if let Some(vars) = inner.state.get(&peer, now) {
            ctx.vars = vars;
        } else if !inner.last_vars.is_empty() {
            ctx.vars = inner.last_vars.clone();
        }
        let header = evaluate_items(items, &mut ctx, self.crypto)
            .map_err(|e| Error::new(format!("header-custom udp: {e}")))?;
        ensure!(
            header.len() == self.send_len,
            "header-custom udp header size mismatch"
        );
        ensure!(
            header
                .len()
                .checked_add(plain.len())
                .is_some_and(|n| n <= usize::from(u16::MAX)),
            "header-custom udp packet too large"
        );
        inner.state.set(peer, &ctx.vars, now);
        drop(inner);
        let mut wire = header;
        wire.extend_from_slice(plain);
        Ok(HeaderCustomSeal {
            before: Vec::new(),
            wire,
        })
    }

    /// Seals `win` in place without moving payload bytes, returning any leading
    /// standalone handshake requests to send before it.
    fn seal_window(&self, peer: SocketAddr, win: &mut PacketWindow<'_>) -> Result<Vec<Vec<u8>>> {
        if !self.standalone && !self.uses_vars {
            let hlen = self.send_len;
            let old_len = win.len();
            ensure!(
                hlen.checked_add(old_len)
                    .is_some_and(|n| n <= usize::from(u16::MAX)),
                "header-custom udp packet too large"
            );
            if hlen > 0 {
                let dst = win.prepend(hlen);
                if let Err(err) = self.write_stateless_prefix(peer, dst) {
                    win.consume_head(hlen);
                    return Err(err);
                }
            }
            return Ok(Vec::new());
        }
        // Standalone server never emits handshake requests on outbound send:
        // skip `Instant::now()` and `self.lock()` completely.
        if self.standalone && !self.is_client {
            return Ok(Vec::new());
        }
        let now = Instant::now();
        let mut inner = self.lock();
        if self.standalone {
            let mut before = Vec::new();
            if !inner.state.contains(&peer, now) {
                let mut retried = false;
                match inner.pending.get_mut(&peer) {
                    Some(p) if now.saturating_duration_since(p.sent) < HANDSHAKE_RETRY => {}
                    Some(p) if now.saturating_duration_since(p.sent) < HANDSHAKE_WAIT => {
                        p.sent = now;
                        before.push(p.request.clone());
                        retried = true;
                    }
                    _ => {
                        let mut ctx = self.eval_ctx(peer, self.client_uses_metadata);
                        let request = evaluate_items(&self.client_items, &mut ctx, self.crypto)
                            .map_err(|e| Error::new(format!("header-custom udp handshake: {e}")))?;
                        let vars = ctx.vars;
                        inner.pending.insert(peer, now, vars, request.clone());
                        before.push(request);
                    }
                }
                if retried {
                    inner.pending.touch(&peer);
                }
            }
            return Ok(before);
        }

        let (items, uses_metadata) = if self.is_client {
            (&self.client_items, self.client_uses_metadata)
        } else {
            (&self.server_items, self.server_uses_metadata)
        };
        let mut ctx = self.eval_ctx(peer, uses_metadata);
        if let Some(vars) = inner.state.get(&peer, now) {
            ctx.vars = vars;
        } else if !inner.last_vars.is_empty() {
            ctx.vars = inner.last_vars.clone();
        }
        let header = evaluate_items(items, &mut ctx, self.crypto)
            .map_err(|e| Error::new(format!("header-custom udp: {e}")))?;
        ensure!(
            header.len() == self.send_len,
            "header-custom udp header size mismatch"
        );
        ensure!(
            header
                .len()
                .checked_add(win.len())
                .is_some_and(|n| n <= usize::from(u16::MAX)),
            "header-custom udp packet too large"
        );
        inner.state.set(peer, &ctx.vars, now);
        drop(inner);
        let hlen = header.len();
        if hlen > 0 {
            win.prepend(hlen).copy_from_slice(&header);
        }
        Ok(Vec::new())
    }

    #[cfg(test)]
    fn seal_in_place(&self, peer: SocketAddr, buf: &mut Vec<u8>) -> Result<Vec<Vec<u8>>> {
        let mut win = PacketWindow::from_vec(buf);
        let before = self.seal_window(peer, &mut win)?;
        let _ = win.finish_with_prefix(0);
        Ok(before)
    }

    /// The payload of `wire` from `peer`; an error when the header does not
    /// match or the datagram was a standalone handshake (see
    /// [`Self::open_datagram`]).
    pub fn open(&self, peer: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
        match self.open_datagram(peer, wire)?.payload {
            Some(payload) => Ok(payload),
            None => bail!("header-custom udp handshake datagram"),
        }
    }

    /// Reads one datagram from `peer`: the payload, or (standalone) a
    /// consumed handshake datagram and the reply for the peer.
    pub fn open_datagram(&self, peer: SocketAddr, wire: &[u8]) -> Result<HeaderCustomOpen> {
        if !self.standalone && !self.uses_vars {
            return self.open_stateless(wire);
        }
        self.open_at(peer, wire, Instant::now())
    }

    fn open_at(&self, peer: SocketAddr, wire: &[u8], now: Instant) -> Result<HeaderCustomOpen> {
        if !self.standalone && !self.uses_vars {
            return self.open_stateless(wire);
        }
        let mut inner = self.lock();
        if self.standalone {
            let mut opened = HeaderCustomOpen {
                payload: Some(wire.to_vec()),
                replies: Vec::new(),
            };
            if wire.len() != self.read_len {
                return Ok(opened);
            }
            if self.is_client {
                inner.pending.purge_expired(now);
                let waiter = inner
                    .pending
                    .get(&peer)
                    .filter(|p| now.saturating_duration_since(p.sent) < HANDSHAKE_WAIT)
                    .map(|p| p.vars.clone());
                if let Some(waiter) = waiter {
                    if let Some(vars) =
                        match_items(&self.server_items, wire, self.read_len, Some(&waiter))
                    {
                        inner.state.set(peer, &vars, now);
                        inner.pending.remove(&peer);
                        opened.payload = None;
                    }
                }
            } else if let Some(vars) = match_items(&self.client_items, wire, self.read_len, None) {
                // A valid handshake is consumed even when its reply is
                // refused: handing its bytes to the tunnel as payload would
                // be wrong, and the client retries the handshake anyway.
                opened.payload = None;
                let mut budget = self.lock_budget();
                if !budget.reserve(peer, now) {
                    return Ok(opened);
                }
                let mut ctx = self.eval_ctx(peer, self.server_uses_metadata);
                ctx.vars = vars;
                let reply = evaluate_items(&self.server_items, &mut ctx, self.crypto)
                    .map_err(|e| Error::new(format!("header-custom udp handshake: {e}")))?;
                if check_standalone_reply(wire.len(), reply.len()).is_err()
                    || !budget.charge_bytes(reply.len())
                {
                    return Ok(opened);
                }
                drop(budget);
                inner.state.set(peer, &ctx.vars, now);
                opened.replies.push(reply);
            }
            return Ok(opened);
        }

        let items = if self.is_client {
            &self.server_items
        } else {
            &self.client_items
        };
        let initial = inner.state.get(&peer, now);
        let Some(vars) = match_items(items, wire, self.read_len, initial.as_ref()) else {
            bail!("header-custom udp header mismatch");
        };
        inner.state.set(peer, &vars, now);
        inner.last_vars = vars;
        drop(inner);
        Ok(HeaderCustomOpen {
            payload: Some(wire[self.read_len..].to_vec()),
            replies: Vec::new(),
        })
    }

    /// Opens `slice` without moving bytes, returning `(Some(payload_range), replies)`
    /// or `(None, replies)` when the datagram was consumed as a standalone handshake.
    fn open_slice(&self, peer: SocketAddr, slice: &[u8]) -> Result<HeaderCustomOpenSlice> {
        if !self.standalone && !self.uses_vars {
            ensure!(
                self.match_stateless_prefix(slice),
                "header-custom udp header mismatch"
            );
            return Ok((Some(self.read_len..slice.len()), Vec::new()));
        }
        // Check standalone length BEFORE `Instant::now()` and `self.lock()` so
        // 99.9%+ of normal application datagrams take a lock-free fast path.
        if self.standalone && slice.len() != self.read_len {
            return Ok((Some(0..slice.len()), Vec::new()));
        }
        let now = Instant::now();
        let mut inner = self.lock();
        if self.standalone {
            if self.is_client {
                inner.pending.purge_expired(now);
                let waiter = inner
                    .pending
                    .get(&peer)
                    .filter(|p| now.saturating_duration_since(p.sent) < HANDSHAKE_WAIT)
                    .map(|p| p.vars.clone());
                if let Some(waiter) = waiter {
                    if let Some(vars) =
                        match_items(&self.server_items, slice, self.read_len, Some(&waiter))
                    {
                        inner.state.set(peer, &vars, now);
                        inner.pending.remove(&peer);
                        return Ok((None, Vec::new()));
                    }
                }
            } else if let Some(vars) = match_items(&self.client_items, slice, self.read_len, None) {
                let mut budget = self.lock_budget();
                if !budget.reserve(peer, now) {
                    return Ok((None, Vec::new()));
                }
                let mut ctx = self.eval_ctx(peer, self.server_uses_metadata);
                ctx.vars = vars;
                let reply = evaluate_items(&self.server_items, &mut ctx, self.crypto)
                    .map_err(|e| Error::new(format!("header-custom udp handshake: {e}")))?;
                if check_standalone_reply(slice.len(), reply.len()).is_err()
                    || !budget.charge_bytes(reply.len())
                {
                    return Ok((None, Vec::new()));
                }
                drop(budget);
                inner.state.set(peer, &ctx.vars, now);
                return Ok((None, vec![reply]));
            }
            return Ok((Some(0..slice.len()), Vec::new()));
        }

        let items = if self.is_client {
            &self.server_items
        } else {
            &self.client_items
        };
        let initial = inner.state.get(&peer, now);
        let Some(vars) = match_items(items, slice, self.read_len, initial.as_ref()) else {
            bail!("header-custom udp header mismatch");
        };
        inner.state.set(peer, &vars, now);
        inner.last_vars = vars;
        drop(inner);
        Ok((Some(self.read_len..slice.len()), Vec::new()))
    }

    #[cfg(test)]
    fn open_in_place(&self, peer: SocketAddr, buf: &mut Vec<u8>) -> Result<(bool, Vec<Vec<u8>>)> {
        let (range, replies) = self.open_slice(peer, buf)?;
        match range {
            Some(r) => {
                let len = r.len();
                if r.start > 0 {
                    buf.copy_within(r, 0);
                }
                buf.truncate(len);
                Ok((true, replies))
            }
            None => Ok((false, replies)),
        }
    }

    #[cfg(test)]
    fn state_len(&self) -> usize {
        self.lock().state.len()
    }
}

// ---------------------------------------------------------------------------
// 5. noise (UDP noise packet injection)
// ---------------------------------------------------------------------------

/// Largest random UDP noise datagram a config may request, matching the
/// maximum IPv4 UDP payload (65_507 bytes). Leaves no room for an unbounded
/// `rand` allocation from a small configuration.
pub const MAX_UDP_NOISE_PACKET_BYTES: usize = 65_507;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpNoiseSettings {
    #[serde(default)]
    pub noise: Vec<UdpNoiseItemRaw>,
    #[serde(default)]
    pub reset: Range,
    /// Go's Lua noise script (a path or source). Not implemented: a
    /// non-empty value is refused instead of silently dropping the noise.
    #[serde(default)]
    pub script: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpNoiseItemRaw {
    #[serde(default)]
    pub rand: Range,
    #[serde(default)]
    pub rand_range: Option<Range>,
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub packet: serde_json::Value,
    #[serde(default)]
    pub delay: Range,
}

#[derive(Clone, Debug)]
pub struct UdpNoiseItem {
    /// `rand`: a random packet of a length in this range (both ends
    /// included; Go's `RandBetween` leaves the upper end out).
    pub rand_len: Range,
    pub rand_byte_min: u8,
    pub rand_byte_max: u8,
    pub static_bytes: Vec<u8>,
    /// `type: "exp"`: a new packet from this expression at every send.
    pub exp: Option<NoiseExp>,
    /// Pause in milliseconds after this packet (`delay`, both ends
    /// included). See [`UdpNoise::take_noise_packets_delayed`].
    pub delay: Range,
}

/// Atomic per-peer timestamps relative to [`UdpNoise::epoch`] (in microseconds)
/// so active peers update deadlines under a shared `RwLock::read()` (or
/// completely lock-free on the single-peer client fast path) without taking a
/// global exclusive lock on every packet.
struct NoisePeer {
    deadline_us: AtomicU64,
    seen_us: AtomicU64,
    last_order_push_us: AtomicU64,
    /// Exact `Instant` fallback when a caller supplies a synthetic timestamp
    /// earlier than `epoch`.
    deadline: Instant,
}

impl NoisePeer {
    fn new(now: Instant, deadline: Instant, epoch: Instant) -> Self {
        let seen_us = now
            .checked_duration_since(epoch)
            .map_or(u64::MAX, |d| d.as_micros() as u64);
        let deadline_us = deadline
            .checked_duration_since(epoch)
            .map_or(u64::MAX, |d| d.as_micros() as u64);
        Self {
            deadline_us: AtomicU64::new(deadline_us),
            seen_us: AtomicU64::new(seen_us),
            last_order_push_us: AtomicU64::new(seen_us),
            deadline,
        }
    }
}

/// Lock-free single-peer cache (client outbound fast path).
struct SinglePeerNoise {
    peer: SocketAddr,
    deadline_us: AtomicU64,
    seen_us: AtomicU64,
    last_order_push_us: AtomicU64,
}

#[derive(Clone)]
pub struct UdpNoise {
    pub items: Vec<UdpNoiseItem>,
    pub reset: Range,
    epoch: Instant,
    peer_next_reset: Arc<RwLock<BoundedPeerMap<NoisePeer>>>,
    /// Cached single-peer entry for lock-free client outbound traffic.
    first_peer: Arc<OnceLock<SinglePeerNoise>>,
    /// Number of peers currently in `peer_next_reset`.
    peer_count: Arc<AtomicUsize>,
    /// Set once any eviction has occurred so `first_peer` is bypassed if the
    /// initial peer could ever have been evicted.
    any_evicted: Arc<AtomicBool>,
    /// `<c>` of every `exp` item: one per mask, shared by its clones, like
    /// Go's per-connection counter.
    counter: Arc<AtomicU32>,
    crypto: CryptoRef,
}

/// Seconds since the Unix epoch, truncated to 32 bits like Go's
/// `uint32(time.Now().Unix())`.
fn unix_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

impl UdpNoise {
    pub fn from_settings(c: CryptoRef, settings: UdpNoiseSettings) -> Result<Self> {
        // Go compiles `script` as Lua; there is no Lua here.
        ensure!(
            settings.script.is_empty(),
            "udp noise \"script\" (Lua) is not supported"
        );
        let mut items = Vec::with_capacity(settings.noise.len());
        for raw in settings.noise {
            ensure!(
                raw.rand.from as usize <= MAX_UDP_NOISE_PACKET_BYTES
                    && raw.rand.to as usize <= MAX_UDP_NOISE_PACKET_BYTES,
                "udp noise rand {}..{} exceeds maximum UDP noise packet of {MAX_UDP_NOISE_PACKET_BYTES} bytes",
                raw.rand.from,
                raw.rand.to
            );
            let is_exp = raw.kind.eq_ignore_ascii_case("exp");
            let (static_bytes, exp) = if is_exp {
                let Some(text) = raw.packet.as_str() else {
                    bail!("\"packet\" of udp noise \"type\": \"exp\" must be a string");
                };
                (Vec::new(), Some(NoiseExp::parse(text)?))
            } else {
                (parse_packet_bytes(&raw.kind, &raw.packet)?, None)
            };
            // Go: `len(packet) > 0 && rand.To > 0`, also for exp.
            let has_packet = if is_exp {
                !raw.packet.is_null()
            } else {
                !static_bytes.is_empty()
            };
            ensure!(
                !has_packet || raw.rand.to == 0,
                "udp noise item cannot set both packet and rand"
            );
            ensure!(
                static_bytes.len() <= MAX_UDP_NOISE_PACKET_BYTES,
                "udp noise packet of {} bytes exceeds maximum UDP noise packet of {MAX_UDP_NOISE_PACKET_BYTES} bytes",
                static_bytes.len()
            );
            let (min_b, max_b) = byte_range(raw.rand_range, "udp noise")?;
            items.push(UdpNoiseItem {
                rand_len: raw.rand,
                rand_byte_min: min_b,
                rand_byte_max: max_b,
                static_bytes,
                exp,
                delay: raw.delay,
            });
        }
        Ok(Self {
            items,
            reset: settings.reset,
            epoch: Instant::now(),
            peer_next_reset: Arc::new(RwLock::new(BoundedPeerMap::new())),
            first_peer: Arc::new(OnceLock::new()),
            peer_count: Arc::new(AtomicUsize::new(0)),
            any_evicted: Arc::new(AtomicBool::new(false)),
            counter: Arc::new(AtomicU32::new(0)),
            crypto: c,
        })
    }

    /// Returns noise packets to emit before sending a real packet to `peer`, if due.
    pub fn take_noise_packets(&self, peer: SocketAddr) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.take_noise_packets_into(peer, &mut out);
        out
    }

    /// Appends due noise packets for `peer` into `out` without intermediate
    /// allocations when no noise is due.
    fn take_noise_packets_into(&self, peer: SocketAddr, out: &mut Vec<Vec<u8>>) {
        let c = self.crypto;
        let packets = self.take_at_lazy(peer, Instant::now, unix_now, &mut |b| c.fill(b));
        if !packets.is_empty() {
            out.extend(packets.into_iter().map(|(packet, _)| packet));
        }
    }

    /// Like [`Self::take_noise_packets`], with the pause Go sleeps after
    /// each packet (the item's `delay`, in milliseconds; zero when unset).
    /// Callers that ignore it only lose the spacing between packets.
    pub fn take_noise_packets_delayed(&self, peer: SocketAddr) -> Vec<(Vec<u8>, Duration)> {
        let c = self.crypto;
        self.take_at_lazy(peer, Instant::now, unix_now, &mut |b| c.fill(b))
    }

    /// The whole of [`Self::take_noise_packets_delayed`] with the clock and
    /// the random source passed in.
    #[cfg(test)]
    fn take_at(
        &self,
        peer: SocketAddr,
        now: Instant,
        now_unix: u32,
        rng: &mut impl FnMut(&mut [u8]),
    ) -> Vec<(Vec<u8>, Duration)> {
        self.take_at_lazy(peer, || now, || now_unix, rng)
    }

    fn take_at_lazy(
        &self,
        peer: SocketAddr,
        now_fn: impl FnOnce() -> Instant,
        now_unix_fn: impl FnOnce() -> u32,
        rng: &mut impl FnMut(&mut [u8]),
    ) -> Vec<(Vec<u8>, Duration)> {
        // Fast path when `reset` is unset: noise goes out once per peer and
        // never resets — check lock-free single-peer cache first, then shared
        // read lock, skipping `Instant::now()`, `unix_now()`, and write locks.
        if self.reset.to == 0 {
            if !self.any_evicted.load(Relaxed) {
                if let Some(fp) = self.first_peer.get() {
                    if fp.peer == peer {
                        return Vec::new();
                    }
                }
            }
            if self
                .peer_next_reset
                .read()
                .unwrap()
                .entries
                .contains_key(&peer)
            {
                return Vec::new();
            }
            let now = now_fn();
            let mut map_guard = self.peer_next_reset.write().unwrap();
            if map_guard.entries.contains_key(&peer) {
                return Vec::new();
            }
            let deadline = now + Duration::from_secs(3600 * 24 * 365);
            let before_len = map_guard.entries.len();
            let _ = map_guard.insert_weighted_at(
                peer,
                NoisePeer::new(now, deadline, self.epoch),
                0,
                now,
            );
            let after_len = map_guard.entries.len();
            self.peer_count.store(after_len, Relaxed);
            if after_len <= before_len {
                self.any_evicted.store(true, Relaxed);
            }
            let _ = self.first_peer.set(SinglePeerNoise {
                peer,
                deadline_us: AtomicU64::new(u64::MAX),
                seen_us: AtomicU64::new(0),
                last_order_push_us: AtomicU64::new(0),
            });
            drop(map_guard);
            return self.generate_noise_packets(now_unix_fn(), rng);
        }

        let now = now_fn();
        let ttl_us = PER_PEER_IDLE_TTL.as_micros() as u64;
        let push_interval_us = NOISE_ORDER_PUSH_INTERVAL.as_micros() as u64;

        if let Some(now_dur) = now.checked_duration_since(self.epoch) {
            let now_us = now_dur.as_micros() as u64;
            // Lock-free client single-peer fast path: zero locks or hash
            // lookups for steady-state packets within the 1-second LRU push
            // throttle window.
            if self.peer_count.load(Relaxed) == 1 && !self.any_evicted.load(Relaxed) {
                if let Some(fp) = self.first_peer.get() {
                    if fp.peer == peer {
                        let seen = fp.seen_us.load(Relaxed);
                        let dl = fp.deadline_us.load(Relaxed);
                        let lop = fp.last_order_push_us.load(Relaxed);
                        if seen != u64::MAX
                            && dl != u64::MAX
                            && now_us >= seen
                            && now_us.saturating_sub(seen) < ttl_us
                            && now_us < dl
                            && now_us.saturating_sub(lop) < push_interval_us
                        {
                            let next_secs = u64::from(pick(rng, self.reset));
                            let next_dl =
                                now_us.saturating_add(next_secs.saturating_mul(1_000_000));
                            fp.seen_us.store(now_us, Relaxed);
                            fp.deadline_us.store(next_dl, Relaxed);
                            return Vec::new();
                        }
                    }
                }
            }

            // Shared read-lock fast path for multi-peer servers: updates
            // atomic timestamps in place without contending on a write lock.
            {
                let map = self.peer_next_reset.read().unwrap();
                if let Some(record) = map.entries.get(&peer) {
                    let seen = record.value.seen_us.load(Relaxed);
                    let dl = record.value.deadline_us.load(Relaxed);
                    let lop = record.value.last_order_push_us.load(Relaxed);
                    if seen != u64::MAX
                        && dl != u64::MAX
                        && now_us >= seen
                        && now_us.saturating_sub(seen) < ttl_us
                        && now_us < dl
                        && now_us.saturating_sub(lop) < push_interval_us
                    {
                        let next_secs = u64::from(pick(rng, self.reset));
                        let next_dl = now_us.saturating_add(next_secs.saturating_mul(1_000_000));
                        record.value.seen_us.store(now_us, Relaxed);
                        record.value.deadline_us.store(next_dl, Relaxed);
                        if let Some(fp) = self.first_peer.get() {
                            if fp.peer == peer {
                                fp.seen_us.store(now_us, Relaxed);
                                fp.deadline_us.store(next_dl, Relaxed);
                            }
                        }
                        return Vec::new();
                    }
                }
            }
        }

        // Write-lock path: new peer, expired peer, due noise reset, or once-per-second
        // LRU `order` refresh.
        let mut map_guard = self.peer_next_reset.write().unwrap();
        let map = &mut *map_guard;
        let now_us = now
            .checked_duration_since(self.epoch)
            .map_or(u64::MAX, |d| d.as_micros() as u64);
        let mut due = true;
        let mut expired = false;
        let mut push_order_stamp = None;
        if let Some(record) = map.entries.get_mut(&peer) {
            // Reconcile any lock-free single-peer atomic updates back into `record`.
            if let Some(fp) = self.first_peer.get() {
                if fp.peer == peer {
                    let fp_seen = fp.seen_us.load(Relaxed);
                    let fp_dl = fp.deadline_us.load(Relaxed);
                    let rec_seen = record.value.seen_us.load(Relaxed);
                    if fp_seen != u64::MAX && (rec_seen == u64::MAX || fp_seen > rec_seen) {
                        record.value.seen_us.store(fp_seen, Relaxed);
                        record.value.deadline_us.store(fp_dl, Relaxed);
                        record.seen = self.epoch + Duration::from_micros(fp_seen);
                        record.value.deadline = self.epoch + Duration::from_micros(fp_dl);
                    }
                }
            }
            let effective_seen = {
                let s = record.value.seen_us.load(Relaxed);
                if s != u64::MAX {
                    self.epoch + Duration::from_micros(s)
                } else {
                    record.seen
                }
            };
            let effective_deadline = {
                let d = record.value.deadline_us.load(Relaxed);
                if d != u64::MAX {
                    self.epoch + Duration::from_micros(d)
                } else {
                    record.value.deadline
                }
            };
            if now.saturating_duration_since(effective_seen) >= map.idle_ttl {
                expired = true;
            } else if now < effective_deadline {
                due = false;
                let next_secs = u64::from(pick(rng, self.reset));
                let new_deadline = now + Duration::from_secs(next_secs);
                let new_dl_us = new_deadline
                    .checked_duration_since(self.epoch)
                    .map_or(u64::MAX, |d| d.as_micros() as u64);
                record.seen = now;
                record.value.deadline = new_deadline;
                record.value.seen_us.store(now_us, Relaxed);
                record.value.deadline_us.store(new_dl_us, Relaxed);
                if now.saturating_duration_since(record.last_order_push)
                    >= NOISE_ORDER_PUSH_INTERVAL
                {
                    record.last_order_push = now;
                    record.value.last_order_push_us.store(now_us, Relaxed);
                    let stamp = map.next_stamp.wrapping_add(1);
                    map.next_stamp = stamp;
                    record.stamp = stamp;
                    push_order_stamp = Some(stamp);
                }
                if let Some(fp) = self.first_peer.get() {
                    if fp.peer == peer {
                        fp.seen_us.store(now_us, Relaxed);
                        fp.deadline_us.store(new_dl_us, Relaxed);
                        if push_order_stamp.is_some() {
                            fp.last_order_push_us.store(now_us, Relaxed);
                        }
                    }
                }
            }
        }
        if !due {
            if let Some(stamp) = push_order_stamp {
                map.order.push_back((peer, stamp));
                map.maybe_compact();
            }
            return Vec::new();
        }
        if expired {
            map.remove_entry(&peer);
        }
        let next_secs = u64::from(pick(rng, self.reset));
        let deadline = now + Duration::from_secs(next_secs);
        let dl_us = deadline
            .checked_duration_since(self.epoch)
            .map_or(u64::MAX, |d| d.as_micros() as u64);
        let before_len = map.entries.len();
        let _ = map.insert_weighted_at(peer, NoisePeer::new(now, deadline, self.epoch), 0, now);
        let after_len = map.entries.len();
        self.peer_count.store(after_len, Relaxed);
        if after_len < before_len || (after_len == before_len && !expired && before_len > 0) {
            self.any_evicted.store(true, Relaxed);
        }
        if let Some(fp) = self.first_peer.get() {
            if fp.peer == peer {
                fp.seen_us.store(now_us, Relaxed);
                fp.deadline_us.store(dl_us, Relaxed);
                fp.last_order_push_us.store(now_us, Relaxed);
            }
        } else {
            let _ = self.first_peer.set(SinglePeerNoise {
                peer,
                deadline_us: AtomicU64::new(dl_us),
                seen_us: AtomicU64::new(now_us),
                last_order_push_us: AtomicU64::new(now_us),
            });
        }
        drop(map_guard);
        self.generate_noise_packets(now_unix_fn(), rng)
    }

    fn generate_noise_packets(
        &self,
        now_unix: u32,
        rng: &mut impl FnMut(&mut [u8]),
    ) -> Vec<(Vec<u8>, Duration)> {
        let mut out = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let bytes = if let Some(exp) = &item.exp {
                exp.generate_with(&self.counter, rng, now_unix)
            } else if !item.static_bytes.is_empty() {
                item.static_bytes.clone()
            } else {
                let len = pick(rng, item.rand_len) as usize;
                let mut buf = vec![0u8; len];
                if len > 0 {
                    rng(&mut buf);
                    map_to_byte_range(&mut buf, item.rand_byte_min, item.rand_byte_max);
                }
                buf
            };
            // Go also sends an empty datagram; there is no use for one.
            if !bytes.is_empty() {
                let ms = pick(rng, item.delay);
                out.push((bytes, Duration::from_millis(u64::from(ms))));
            }
        }
        out
    }
}

/// A value in `range`, both ends included (as [`Range::random`]).
fn pick(rng: &mut impl FnMut(&mut [u8]), range: Range) -> u32 {
    let span = u64::from(range.to.saturating_sub(range.from)) + 1;
    if span == 1 {
        return range.from;
    }
    let mut b = [0u8; 4];
    rng(&mut b);
    (u64::from(range.from) + u64::from(u32::from_ne_bytes(b)) % span) as u32
}

#[cfg(test)]
mod noise_tests {
    use super::super::test_crypto::CRYPTO;
    use super::*;

    fn layers(settings: serde_json::Value) -> Result<UdpLayers> {
        let layer = UdpLayer::compile(&CRYPTO, "noise", &settings, true)?;
        Ok(UdpLayers {
            layers: vec![layer.expect("a layer")],
        })
    }

    fn noise(settings: serde_json::Value) -> UdpNoise {
        match UdpLayer::compile(&CRYPTO, "noise", &settings, true) {
            Ok(Some(UdpLayer::Noise(n))) => n,
            _ => panic!("not a noise layer"),
        }
    }

    fn zeros() -> impl FnMut(&mut [u8]) {
        |b: &mut [u8]| b.fill(0)
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:7777".parse().unwrap()
    }

    #[test]
    fn udp_noise_rand_and_packets_are_bounded_at_config_time() {
        for rand in [
            serde_json::json!(u32::MAX),
            serde_json::json!(MAX_UDP_NOISE_PACKET_BYTES + 1),
            serde_json::json!(format!("1-{}", MAX_UDP_NOISE_PACKET_BYTES + 1)),
        ] {
            let error = layers(serde_json::json!({"noise": [{"rand": rand}]}))
                .expect_err("oversized UDP noise rand must be rejected")
                .to_string();
            assert!(
                error.contains("exceeds maximum UDP noise packet"),
                "{error}"
            );
        }
        // A static packet over the UDP payload limit is also refused.
        let huge = serde_json::json!({
            "noise": [{"type": "hex", "packet": "00".repeat(MAX_UDP_NOISE_PACKET_BYTES + 1)}]
        });
        assert!(layers(huge).is_err());

        // The exact maximum compiles and a generated packet stays that size.
        let n = noise(serde_json::json!({"noise": [{
            "rand": format!("{0}-{0}", MAX_UDP_NOISE_PACKET_BYTES),
            "randRange": "7-7"
        }]}));
        let mut rng = zeros();
        let out = n.take_at(peer(), Instant::now(), 0x0102_0304, &mut rng);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0.len(), MAX_UDP_NOISE_PACKET_BYTES);
        assert!(out[0].0.iter().all(|&byte| byte == 7));
        // Small random packets keep working unchanged.
        let os = noise(serde_json::json!({"noise": [{"rand": 32, "randRange": 42}]}));
        let out = os.take_at(peer(), Instant::now(), 0, &mut rng);
        assert_eq!(out[0].0, vec![42u8; 32]);
    }

    #[test]
    fn exp_item_is_regenerated_at_every_send() {
        let n = noise(serde_json::json!({"reset": "60-60", "noise": [
            {"type": "exp", "packet": "<b 0d0a><t><c><rd 3>"}]}));
        let t0 = Instant::now();
        let mut rng = zeros();
        let first = n.take_at(peer(), t0, 0x0102_0304, &mut rng);
        assert_eq!(
            first,
            [(
                vec![0x0d, 0x0a, 1, 2, 3, 4, 0, 0, 0, 1, b'0', b'0', b'0'],
                Duration::ZERO
            )]
        );
        // Not due yet: nothing, and the counter is untouched.
        assert!(n
            .take_at(peer(), t0 + Duration::from_secs(10), 5, &mut rng)
            .is_empty());
        // `reset` elapsed since the last send: a fresh packet, counter 2, new clock.
        let again = n.take_at(peer(), t0 + Duration::from_secs(100), 0x0a0b_0c0d, &mut rng);
        assert_eq!(&again[0].0[2..10], [0x0a, 0x0b, 0x0c, 0x0d, 0, 0, 0, 2]);
        // Another peer is due immediately; the counter is per mask.
        let other: SocketAddr = "127.0.0.2:1".parse().unwrap();
        let third = n.take_at(other, t0 + Duration::from_secs(100), 0, &mut rng);
        assert_eq!(&third[0].0[6..10], [0, 0, 0, 3]);
    }

    #[test]
    fn reset_is_an_idle_timer() {
        let n = noise(serde_json::json!({"reset": "10-10", "noise": [
            {"type": "exp", "packet": "<c>"}]}));
        let t0 = Instant::now();
        let mut rng = zeros();
        assert_eq!(n.take_at(peer(), t0, 0, &mut rng).len(), 1);
        // Each send moves the deadline: 9 s after the first, then 9 s again.
        assert!(n
            .take_at(peer(), t0 + Duration::from_secs(9), 0, &mut rng)
            .is_empty());
        assert!(n
            .take_at(peer(), t0 + Duration::from_secs(18), 0, &mut rng)
            .is_empty());
        let late = n.take_at(peer(), t0 + Duration::from_secs(28), 0, &mut rng);
        assert_eq!(late[0].0, [0, 0, 0, 2]);
    }

    #[test]
    fn no_reset_means_once_per_peer() {
        let n = noise(serde_json::json!({"noise": [{"type": "EXP", "packet": "<c>"}]}));
        let t0 = Instant::now();
        let mut rng = zeros();
        assert_eq!(n.take_at(peer(), t0, 0, &mut rng).len(), 1);
        assert!(n
            .take_at(peer(), t0 + Duration::from_secs(86_400), 0, &mut rng)
            .is_empty());
    }

    #[test]
    fn delay_is_reported_in_milliseconds() {
        let n = noise(serde_json::json!({"noise": [
            {"type": "exp", "packet": "<t>", "delay": "7-7"},
            {"type": "str", "packet": "x", "delay": 3},
            {"rand": 2}]}));
        let out = n.take_at(peer(), Instant::now(), 0, &mut zeros());
        let delays: Vec<_> = out.iter().map(|(_, d)| d.as_millis()).collect();
        assert_eq!(delays, [7, 3, 0]);
        // The plain API drops the delays and keeps the packets.
        let n2 = noise(serde_json::json!({"noise": [{"type": "str", "packet": "x", "delay": 3}]}));
        assert_eq!(n2.take_noise_packets(peer()), [b"x".to_vec()]);
    }

    #[test]
    fn exp_with_random_parts_uses_the_rng() {
        let n = noise(serde_json::json!({"noise": [{"type": "exp", "packet": "<r 2-4><n>"}]}));
        let mut k = 0u8;
        let mut rng = |b: &mut [u8]| {
            for x in b {
                *x = k;
                k = k.wrapping_add(1);
            }
        };
        // Size draw first (bytes 0..4 -> 0 % 3 = 0 -> size 2), then 2 + 8 bytes.
        let out = n.take_at(peer(), Instant::now(), 0, &mut rng);
        assert_eq!(out[0].0, [4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
    }

    #[test]
    fn settings_errors() {
        let e = |j: serde_json::Value| layers(j).expect_err("error").to_string();
        assert!(
            e(serde_json::json!({"noise": [{"type": "exp", "packet": "<x>"}]}))
                .contains("unknown <x> in noise exp")
        );
        assert!(
            e(serde_json::json!({"noise": [{"type": "exp", "packet": "<r 70000>"}]}))
                .contains("invalid size")
        );
        assert!(e(serde_json::json!({"noise": [{"type": "exp"}]})).contains("must be a string"));
        assert!(
            e(serde_json::json!({"noise": [{"type": "exp", "packet": [1, 2]}]}))
                .contains("must be a string")
        );
        assert!(
            e(serde_json::json!({"noise": [{"type": "exp", "packet": 5}]}))
                .contains("must be a string")
        );
        assert!(e(
            serde_json::json!({"noise": [{"type": "exp", "packet": "<t>", "rand": "10-20"}]})
        )
        .contains("both packet and rand"));
        // `rand` on an item without a packet, or a static packet with rand 0, stays valid.
        assert!(layers(
            serde_json::json!({"noise": [{"type": "exp", "packet": "<t>", "rand": 0}]})
        )
        .is_ok());
        assert!(
            e(serde_json::json!({"noise": [{"type": "str", "packet": "x", "rand": 3}]}))
                .contains("both packet and rand")
        );
        // The packet of other types is not an expression.
        let n = noise(serde_json::json!({"noise": [{"type": "str", "packet": "<t>"}]}));
        assert_eq!(n.take_noise_packets(peer()), [b"<t>".to_vec()]);
        // Go's Lua script mode is refused, not ignored.
        assert!(e(serde_json::json!({"script": "noise.lua"})).contains("Lua"));
    }

    #[test]
    fn exp_through_layers_seal() {
        let l = layers(serde_json::json!({"reset": "60-60", "noise": [
            {"type": "exp", "packet": "<b cafe><c><rc 6-6>"},
            {"type": "str", "packet": "PING"}]}))
        .unwrap();
        let (noise, wire) = l.seal(peer(), b"REAL").unwrap();
        assert_eq!(wire, b"REAL");
        assert_eq!(noise.len(), 2);
        assert_eq!(&noise[0][..6], [0xca, 0xfe, 0, 0, 0, 1]);
        assert_eq!(noise[0].len(), 12);
        assert!(noise[0][6..].iter().all(u8::is_ascii_alphabetic));
        assert_eq!(noise[1], b"PING");
        let (noise, _) = l.seal(peer(), b"SECOND").unwrap();
        assert!(noise.is_empty());
        // The receiving side ignores noise and opens only the payload.
        assert_eq!(l.open(peer(), b"REAL").unwrap(), b"REAL");
        // A clone (as the cores hand to the send and receive tasks) shares the counter.
        let other: SocketAddr = "127.0.0.9:9".parse().unwrap();
        let (noise, _) = l.clone().seal(other, b"X").unwrap();
        assert_eq!(&noise[0][2..6], [0, 0, 0, 2]);
    }
}

// ---------------------------------------------------------------------------
// 6. xdns (DNS-tunnel UDP packet encapsulation)
// ---------------------------------------------------------------------------

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

const BASE32_DECODE_LUT: [u8; 256] = {
    let mut lut = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 26 {
        lut[(b'a' as usize) + i] = i as u8;
        lut[(b'A' as usize) + i] = i as u8;
        i += 1;
    }
    let mut j = 0usize;
    while j < 6 {
        lut[(b'2' as usize) + j] = (26 + j) as u8;
        j += 1;
    }
    lut
};

/// Encodes `data` as lowercase unpadded RFC 4648 Base32 into `dst`, returning
/// the number of encoded bytes written. Uses 5->8 byte block processing.
fn base32_encode_lower_slice(data: &[u8], dst: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let (blocks, rem) = data.as_chunks::<5>();
    for &[b0, b1, b2, b3, b4] in blocks {
        let v = (u64::from(b0) << 32)
            | (u64::from(b1) << 24)
            | (u64::from(b2) << 16)
            | (u64::from(b3) << 8)
            | u64::from(b4);
        dst[pos] = BASE32_ALPHABET[((v >> 35) & 0x1f) as usize];
        dst[pos + 1] = BASE32_ALPHABET[((v >> 30) & 0x1f) as usize];
        dst[pos + 2] = BASE32_ALPHABET[((v >> 25) & 0x1f) as usize];
        dst[pos + 3] = BASE32_ALPHABET[((v >> 20) & 0x1f) as usize];
        dst[pos + 4] = BASE32_ALPHABET[((v >> 15) & 0x1f) as usize];
        dst[pos + 5] = BASE32_ALPHABET[((v >> 10) & 0x1f) as usize];
        dst[pos + 6] = BASE32_ALPHABET[((v >> 5) & 0x1f) as usize];
        dst[pos + 7] = BASE32_ALPHABET[(v & 0x1f) as usize];
        pos += 8;
    }
    if !rem.is_empty() {
        let mut buf = 0u32;
        let mut bits = 0u8;
        for &b in rem {
            buf = (buf << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                dst[pos] = BASE32_ALPHABET[((buf >> bits) & 0x1f) as usize];
                pos += 1;
            }
        }
        if bits > 0 {
            dst[pos] = BASE32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize];
            pos += 1;
        }
    }
    pos
}

fn base32_decode_ci_into(input: &[u8], out: &mut Vec<u8>) -> Result<()> {
    out.reserve((input.len() * 5) / 8);
    let (blocks, rem) = input.as_chunks::<8>();
    for &[c0, c1, c2, c3, c4, c5, c6, c7] in blocks {
        let v0 = BASE32_DECODE_LUT[usize::from(c0)];
        let v1 = BASE32_DECODE_LUT[usize::from(c1)];
        let v2 = BASE32_DECODE_LUT[usize::from(c2)];
        let v3 = BASE32_DECODE_LUT[usize::from(c3)];
        let v4 = BASE32_DECODE_LUT[usize::from(c4)];
        let v5 = BASE32_DECODE_LUT[usize::from(c5)];
        let v6 = BASE32_DECODE_LUT[usize::from(c6)];
        let v7 = BASE32_DECODE_LUT[usize::from(c7)];
        if ((v0 | v1 | v2 | v3 | v4 | v5 | v6 | v7) & 0x80) != 0 {
            bail!("invalid base32 char");
        }
        let v = (u64::from(v0) << 35)
            | (u64::from(v1) << 30)
            | (u64::from(v2) << 25)
            | (u64::from(v3) << 20)
            | (u64::from(v4) << 15)
            | (u64::from(v5) << 10)
            | (u64::from(v6) << 5)
            | u64::from(v7);
        out.extend_from_slice(&[
            (v >> 32) as u8,
            (v >> 24) as u8,
            (v >> 16) as u8,
            (v >> 8) as u8,
            v as u8,
        ]);
    }
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &c in rem {
        let val = BASE32_DECODE_LUT[usize::from(c)];
        ensure!(val != 0xFF, "invalid base32 char {c}");
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XdnsDomainRaw {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub len_limit: i32,
    #[serde(default)]
    pub label_limit: i32,
    #[serde(default)]
    pub types: Vec<u16>,
    #[serde(default)]
    pub edns0: u16,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XdnsSettings {
    #[serde(default)]
    pub domains: Vec<XdnsDomainRaw>,
    #[serde(default, rename = "resolvers")]
    pub _resolvers: Vec<serde_json::Value>,
    #[serde(default)]
    pub extra_poll: i32,
}

#[derive(Clone, Debug)]
struct XdnsDomain {
    suffix_labels: Vec<Vec<u8>>,
    /// Pre-encoded wire suffix `[len, label..., ..., 0]`.
    suffix_wire: Vec<u8>,
    label_limit: usize,
    qtype: u16,
}

/// Largest DNS name accepted in wire form (RFC 1035 section 3.1: 255 octets,
/// including label length octets and the root terminator).
const XDNS_MAX_QNAME_BYTES: usize = 255;
/// Total accounted memory of the server's last-query cache per codec.
const XDNS_QUERY_STATE_MAX_BYTES: usize = 256 * 1024;

/// One validated DNS question remembered for building the matching response.
/// Stored inline with zero heap allocation.
#[derive(Clone, Debug)]
struct LastQuery {
    txid: u16,
    qtype: u16,
    qname_len: u8,
    qname: [u8; XDNS_MAX_QNAME_BYTES],
}

impl LastQuery {
    fn from_slice(txid: u16, qtype: u16, slice: &[u8]) -> Self {
        let mut qname = [0u8; XDNS_MAX_QNAME_BYTES];
        let len = slice.len().min(XDNS_MAX_QNAME_BYTES);
        qname[..len].copy_from_slice(&slice[..len]);
        Self {
            txid,
            qtype,
            qname_len: len as u8,
            qname,
        }
    }

    #[inline]
    fn qname_bytes(&self) -> &[u8] {
        &self.qname[..usize::from(self.qname_len)]
    }

    fn weight(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

#[derive(Clone)]
pub struct XdnsCodec {
    domain: XdnsDomain,
    is_client: bool,
    crypto: CryptoRef,
    /// Server remembers the last validated question per peer to build a
    /// matching DNS response. The map is bounded by entries, idle TTL and
    /// accounted bytes; nothing is stored before the query fully validates.
    last_query: PerPeer<LastQuery>,
    /// Precomputed fallback query for server responses before any query arrives.
    default_query: LastQuery,
}

impl XdnsCodec {
    pub fn from_settings(c: CryptoRef, settings: XdnsSettings, is_client: bool) -> Result<Self> {
        ensure!(
            (0..=3).contains(&settings.extra_poll),
            "xdns extraPoll must be in 0..=3"
        );
        let first = settings
            .domains
            .first()
            .ok_or_else(|| Error::new("xdns requires at least one domain"))?;
        let name = first
            .names
            .first()
            .ok_or_else(|| Error::new("xdns domain requires at least one name"))?;
        ensure!(!name.contains(".."), "invalid xdns domain {name:?}");
        let label_limit = if first.label_limit <= 0 {
            63usize
        } else {
            ensure!(first.label_limit <= 63, "xdns labelLimit > 63");
            first.label_limit as usize
        };
        if first.len_limit != 0 {
            ensure!(
                (1..=255).contains(&first.len_limit),
                "xdns lenLimit out of range"
            );
        }
        if first.edns0 != 0 {
            ensure!(
                (512..=4096).contains(&first.edns0),
                "xdns edns0 out of range"
            );
        }
        let qtype = first.types.first().copied().unwrap_or(16); // default TXT (16)
        ensure!(
            matches!(qtype, 1 | 5 | 16 | 28),
            "unsupported xdns record type {qtype}"
        );
        let suffix_labels: Vec<Vec<u8>> = name
            .trim_matches('.')
            .split('.')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase().into_bytes())
            .collect();
        ensure!(!suffix_labels.is_empty(), "empty xdns domain name");
        let mut suffix_wire = Vec::with_capacity(64);
        for label in &suffix_labels {
            suffix_wire.push(label.len() as u8);
            suffix_wire.extend_from_slice(label);
        }
        suffix_wire.push(0);

        let domain = XdnsDomain {
            suffix_labels,
            suffix_wire,
            label_limit,
            qtype,
        };
        let mut default_qname = Vec::with_capacity(64);
        Self::encode_qname_with(&domain, b"poll", &mut default_qname)?;
        let default_query = LastQuery::from_slice(0x1234, qtype, &default_qname);

        Ok(Self {
            domain,
            is_client,
            crypto: c,
            last_query: Arc::new(Mutex::new(
                BoundedPeerMap::new().with_byte_budget(XDNS_QUERY_STATE_MAX_BYTES),
            )),
            default_query,
        })
    }

    fn encode_qname_with(domain: &XdnsDomain, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let encoded_len = (data.len() * 8).div_ceil(5);
        // Any valid DNS name fits in 255 octets, so `encoded_len` cannot exceed 255.
        ensure!(
            encoded_len <= XDNS_MAX_QNAME_BYTES,
            "xdns query name too long"
        );
        let label_count = if encoded_len == 0 {
            0
        } else {
            encoded_len.div_ceil(domain.label_limit)
        };
        let total_len = encoded_len + label_count + domain.suffix_wire.len();
        ensure!(
            total_len <= XDNS_MAX_QNAME_BYTES,
            "xdns query name too long"
        );
        let mut b32 = [0u8; XDNS_MAX_QNAME_BYTES];
        let written = base32_encode_lower_slice(data, &mut b32);
        for chunk in b32[..written].chunks(domain.label_limit) {
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&domain.suffix_wire);
        Ok(())
    }

    /// Parses a wire DNS name into stack-allocated label byte ranges, returning
    /// `(ranges, label_count, next_offset)` with zero heap allocations.
    fn parse_qname_ranges(
        wire: &[u8],
        start: usize,
    ) -> Result<([StdRange<usize>; 128], usize, usize)> {
        let mut ranges: [StdRange<usize>; 128] = std::array::from_fn(|_| 0..0);
        let mut count = 0usize;
        let mut pos = start;
        let mut name_wire_len = 0usize;
        loop {
            ensure!(pos < wire.len(), "truncated dns name");
            let len = wire[pos] as usize;
            pos += 1;
            if len == 0 {
                name_wire_len += 1;
                ensure!(name_wire_len <= XDNS_MAX_QNAME_BYTES, "xdns name too long");
                break;
            }
            ensure!(len <= 63 && pos + len <= wire.len(), "invalid dns label");
            name_wire_len += 1 + len;
            ensure!(name_wire_len < XDNS_MAX_QNAME_BYTES, "xdns name too long");
            ensure!(count < ranges.len(), "xdns name too many labels");
            ranges[count] = pos..(pos + len);
            count += 1;
            pos += len;
        }
        Ok((ranges, count, pos))
    }

    pub fn seal(&self, peer: SocketAddr, plain: &[u8]) -> Result<Vec<u8>> {
        let mut pkt = Vec::with_capacity(plain.len() + 64);
        self.seal_into(peer, plain, &mut pkt)?;
        Ok(pkt)
    }

    /// Encodes `plain` into `pkt`, clearing it first and reusing its allocation.
    pub fn seal_into(&self, peer: SocketAddr, plain: &[u8], pkt: &mut Vec<u8>) -> Result<()> {
        pkt.clear();
        if self.is_client {
            let mut txid = [0u8; 2];
            self.crypto.fill(&mut txid);
            pkt.reserve(12 + XDNS_MAX_QNAME_BYTES + 4);
            pkt.extend_from_slice(&txid);
            pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            Self::encode_qname_with(&self.domain, plain, pkt)?;
            pkt.extend_from_slice(&self.domain.qtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes()); // Class IN
            Ok(())
        } else {
            let query = self
                .last_query
                .lock()
                .unwrap()
                .get(&peer)
                .cloned()
                .unwrap_or_else(|| self.default_query.clone());
            let qname = query.qname_bytes();
            let rdata_len = if plain.is_empty() {
                1
            } else {
                plain.len() + plain.len().div_ceil(255)
            };
            ensure!(rdata_len <= u16::MAX as usize, "xdns response too large");
            pkt.reserve(12 + qname.len() + 4 + 12 + rdata_len);
            pkt.extend_from_slice(&query.txid.to_be_bytes());
            pkt.extend_from_slice(&[0x84, 0x00]); // Response, Authoritative, NoError
            pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
            pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
            pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NSCOUNT, ARCOUNT
                                                              // Question section
            pkt.extend_from_slice(qname);
            pkt.extend_from_slice(&query.qtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            // Answer RR: name pointer 0xc00c, TXT(16), IN(1), TTL=60
            pkt.extend_from_slice(&[0xc0, 0x0c]);
            pkt.extend_from_slice(&16u16.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&60u32.to_be_bytes());
            pkt.extend_from_slice(&(rdata_len as u16).to_be_bytes());
            if plain.is_empty() {
                pkt.push(0);
            } else {
                for c in plain.chunks(255) {
                    pkt.push(c.len() as u8);
                    pkt.extend_from_slice(c);
                }
            }
            Ok(())
        }
    }

    pub fn open(&self, peer: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(wire.len());
        self.open_into(peer, wire, &mut out)?;
        Ok(out)
    }

    /// Decodes `wire` into `out`, clearing it first and reusing its allocation.
    pub fn open_into(&self, peer: SocketAddr, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        out.clear();
        ensure!(wire.len() >= 12, "xdns packet too short");
        let txid = u16::from_be_bytes([wire[0], wire[1]]);
        let is_response = (wire[2] & 0x80) != 0;
        let (ranges, label_count, after_qname) = Self::parse_qname_ranges(wire, 12)?;
        ensure!(wire.len() >= after_qname + 4, "xdns truncated question");
        let qtype = u16::from_be_bytes([wire[after_qname], wire[after_qname + 1]]);

        if !self.is_client {
            ensure!(!is_response, "xdns server expected DNS query");
            let suf_len = self.domain.suffix_labels.len();
            ensure!(label_count > suf_len, "xdns query missing subdomain data");
            let data_labels = label_count - suf_len;
            for (range, exp) in ranges[data_labels..label_count]
                .iter()
                .zip(self.domain.suffix_labels.iter())
            {
                ensure!(
                    wire[range.clone()].eq_ignore_ascii_case(exp),
                    "xdns query domain mismatch"
                );
            }
            let mut b32 = [0u8; XDNS_MAX_QNAME_BYTES];
            let mut b32_len = 0usize;
            for range in &ranges[..data_labels] {
                let seg = &wire[range.clone()];
                b32[b32_len..b32_len + seg.len()].copy_from_slice(seg);
                b32_len += seg.len();
            }
            // Decode before touching the cache: malformed base32 must not
            // leave per-peer state.
            base32_decode_ci_into(&b32[..b32_len], out)?;
            let query = LastQuery::from_slice(txid, qtype, &wire[12..after_qname]);
            let weight = query.weight();
            let _ = self.last_query.lock().unwrap().insert_weighted_at(
                peer,
                query,
                weight,
                Instant::now(),
            );
            Ok(())
        } else {
            ensure!(is_response, "xdns client expected DNS response");
            let ancount = u16::from_be_bytes([wire[6], wire[7]]);
            ensure!(ancount >= 1, "xdns response has no answers");
            let mut pos = after_qname + 4;
            for _ in 0..ancount {
                ensure!(pos < wire.len(), "xdns truncated answer");
                // Skip name (compression pointer or labels)
                if (wire[pos] & 0xc0) == 0xc0 {
                    pos += 2;
                } else {
                    let (_, _, next) = Self::parse_qname_ranges(wire, pos)?;
                    pos = next;
                }
                ensure!(pos + 10 <= wire.len(), "xdns truncated RR header");
                let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
                let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
                pos += 10;
                ensure!(pos + rdlen <= wire.len(), "xdns truncated RDATA");
                let rdata = &wire[pos..pos + rdlen];
                pos += rdlen;
                if rtype == 16 {
                    let mut rpos = 0;
                    while rpos < rdata.len() {
                        let slen = rdata[rpos] as usize;
                        rpos += 1;
                        ensure!(rpos + slen <= rdata.len(), "xdns truncated TXT string");
                        out.extend_from_slice(&rdata[rpos..rpos + slen]);
                        rpos += slen;
                    }
                } else {
                    out.extend_from_slice(rdata);
                }
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// 7. xicmp (ICMPv4 Echo Request/Reply encapsulation)
// ---------------------------------------------------------------------------

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XicmpSettings {
    #[serde(default, rename = "dgram")]
    pub _dgram: bool,
    #[serde(default)]
    pub ips: Vec<String>,
}

#[derive(Clone)]
pub struct XicmpCodec {
    is_client: bool,
    client_id: [u8; 8],
    id: u16,
    seq: Arc<AtomicU16>,
    /// Server remembers `(id, seq, client_id)` per peer to form matching Echo Replies.
    peer_echo: PerPeer<(u16, u16, [u8; 8])>,
}

#[inline]
fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u64;
    let (chunks8, tail) = data.as_chunks::<8>();
    for chunk in chunks8 {
        let w = u64::from_be_bytes(*chunk);
        sum += (w >> 32) + (w & 0xffff_ffff);
    }
    let (pairs, rest) = tail.as_chunks::<2>();
    for pair in pairs {
        sum += u64::from(u16::from_be_bytes(*pair));
    }
    if let Some(&rem) = rest.first() {
        sum += u64::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

impl XicmpCodec {
    pub fn from_settings(c: CryptoRef, settings: XicmpSettings, is_client: bool) -> Result<Self> {
        for ip in &settings.ips {
            if ip.parse::<std::net::IpAddr>().is_err() {
                bail!("invalid xicmp ip {ip:?}");
            }
        }
        let mut client_id = [0u8; 8];
        c.fill(&mut client_id);
        let mut id_bytes = [0u8; 2];
        c.fill(&mut id_bytes);
        Ok(Self {
            is_client,
            client_id,
            id: u16::from_be_bytes(id_bytes),
            seq: Arc::new(AtomicU16::new(1)),
            peer_echo: Arc::new(Mutex::new(BoundedPeerMap::new())),
        })
    }

    pub fn seal(&self, peer: SocketAddr, plain: &[u8]) -> Result<Vec<u8>> {
        let mut frame = Vec::with_capacity(16 + plain.len());
        let mut win = PacketWindow::append_payload(&mut frame, 16, 0, plain);
        self.seal_window(peer, &mut win)?;
        let _ = win.finish_with_prefix(0);
        Ok(frame)
    }

    fn seal_window(&self, peer: SocketAddr, win: &mut PacketWindow<'_>) -> Result<()> {
        let (icmp_type, id, seq, cid) = if self.is_client {
            let seq = self.seq.fetch_add(1, Relaxed);
            (8u8, self.id, seq, self.client_id)
        } else {
            let (id, seq, cid) = self
                .peer_echo
                .lock()
                .unwrap()
                .get(&peer)
                .copied()
                .unwrap_or((self.id, 1, self.client_id));
            (0u8, id, seq, cid)
        };
        let hdr = win.prepend(16);
        hdr[0] = icmp_type;
        hdr[1] = 0; // code
        hdr[2] = 0;
        hdr[3] = 0;
        hdr[4..6].copy_from_slice(&id.to_be_bytes());
        hdr[6..8].copy_from_slice(&seq.to_be_bytes());
        hdr[8..16].copy_from_slice(&cid);
        let csum = icmp_checksum(win.as_slice());
        win.as_mut_slice()[2..4].copy_from_slice(&csum.to_be_bytes());
        Ok(())
    }

    pub fn open(&self, peer: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
        let range = self.open_slice(peer, wire)?;
        Ok(wire[range].to_vec())
    }

    fn open_slice(&self, peer: SocketAddr, slice: &[u8]) -> Result<StdRange<usize>> {
        ensure!(slice.len() >= 16, "xicmp packet too short");
        let expected_type = if self.is_client { 0u8 } else { 8u8 };
        ensure!(slice[0] == expected_type, "xicmp unexpected icmp type");
        ensure!(slice[1] == 0, "xicmp unexpected icmp code");
        ensure!(icmp_checksum(slice) == 0, "xicmp invalid checksum");
        let id = u16::from_be_bytes([slice[4], slice[5]]);
        let seq = u16::from_be_bytes([slice[6], slice[7]]);
        let cid: [u8; 8] = slice[8..16].try_into().unwrap();
        if self.is_client {
            ensure!(cid == self.client_id, "xicmp client_id mismatch");
        } else {
            self.peer_echo
                .lock()
                .unwrap()
                .upsert_throttled(peer, (id, seq, cid), Instant::now());
        }
        Ok(16..slice.len())
    }
}

// ---------------------------------------------------------------------------
// 8. The per-datagram pipeline
// ---------------------------------------------------------------------------

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MkcpLegacySettings {
    #[serde(default)]
    header: String,
    #[serde(default)]
    value: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MkcpAesSettings {
    #[serde(default)]
    password: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderDnsSettings {
    #[serde(default)]
    domain: String,
}

/// One `finalmask.udp[]` entry other than `salamander` and `udphop`.
#[derive(Clone)]
pub enum UdpLayer {
    Filter(FilterMask),
    MkcpOriginal,
    MkcpAes128Gcm(MkcpAes128Gcm),
    MkcpHeader(MkcpHeader),
    HeaderCustom(HeaderCustomUdp),
    Noise(UdpNoise),
    Sudoku(SudokuConfig),
    Xdns(XdnsCodec),
    Xicmp(XicmpCodec),
    Realm(RealmConfig),
    Xmc(XmcConfig),
}

impl UdpLayer {
    /// The layer for `kind`; `None` when `kind` is not a layer (the caller
    /// handles `salamander` and `udphop`, and refuses anything else).
    pub fn compile(
        c: CryptoRef,
        kind: &str,
        settings: &serde_json::Value,
        client: bool,
    ) -> Result<Option<Self>> {
        use super::settings as parse;
        Ok(Some(match kind {
            "filter" => Self::Filter(FilterMask::from_value(settings)?),
            "mkcp-legacy" => {
                let s: MkcpLegacySettings = parse(kind, settings)?;
                if s.header.is_empty() {
                    if s.value.is_empty() {
                        Self::MkcpOriginal
                    } else {
                        Self::MkcpAes128Gcm(MkcpAes128Gcm::new(c, &s.value)?)
                    }
                } else {
                    Self::MkcpHeader(match s.header.to_ascii_lowercase().as_str() {
                        "dns" => MkcpHeader::dns(c, &s.value)?,
                        "dtls" => MkcpHeader::dtls(),
                        "srtp" => MkcpHeader::srtp(),
                        "utp" => MkcpHeader::utp(),
                        "wechat" => MkcpHeader::wechat(),
                        "wireguard" => MkcpHeader::wireguard(),
                        other => bail!("invalid mkcp-legacy header {other:?}"),
                    })
                }
            }
            "mkcp-original" => Self::MkcpOriginal,
            "mkcp-aes128gcm" => {
                let s: MkcpAesSettings = parse(kind, settings)?;
                Self::MkcpAes128Gcm(MkcpAes128Gcm::new(c, &s.password)?)
            }
            "header-srtp" => Self::MkcpHeader(MkcpHeader::srtp()),
            "header-utp" => Self::MkcpHeader(MkcpHeader::utp()),
            "header-wechat" => Self::MkcpHeader(MkcpHeader::wechat()),
            "header-dtls" => Self::MkcpHeader(MkcpHeader::dtls()),
            "header-wireguard" => Self::MkcpHeader(MkcpHeader::wireguard()),
            "header-dns" => {
                let s: HeaderDnsSettings = parse(kind, settings)?;
                Self::MkcpHeader(MkcpHeader::dns(c, &s.domain)?)
            }
            "header-custom" => Self::HeaderCustom(HeaderCustomUdp::from_settings(
                c,
                parse(kind, settings)?,
                client,
            )?),
            "noise" => Self::Noise(UdpNoise::from_settings(c, parse(kind, settings)?)?),
            "sudoku" => Self::Sudoku(SudokuConfig::from_value(c, settings)?),
            "xdns" => Self::Xdns(XdnsCodec::from_settings(
                c,
                super::required_settings(kind, settings)?,
                client,
            )?),
            "xicmp" => Self::Xicmp(XicmpCodec::from_settings(
                c,
                parse(kind, settings)?,
                client,
            )?),
            "realm" => Self::Realm(RealmConfig::from_value(c, settings)?),
            "xmc" => Self::Xmc(XmcConfig::from_value(c, settings, false)?),
            _ => return Ok(None),
        }))
    }
}

/// The layers of one `finalmask.udp` list, in order; datagrams are sealed
/// first layer first and opened last layer first. `salamander` goes
/// outside all of them.
#[derive(Clone, Default)]
pub struct UdpLayers {
    pub layers: Vec<UdpLayer>,
}

impl std::fmt::Debug for UdpLayers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UdpLayers({} layers)", self.layers.len())
    }
}

impl UdpLayers {
    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// Returns the total `(headroom, tailroom)` bytes needed to seal a payload
    /// through all layers from index `start` onward without intermediate shifts.
    pub fn seal_room_from(&self, start: usize) -> (usize, usize) {
        let mut head = 0usize;
        let mut tail = 0usize;
        for layer in self.layers.iter().skip(start) {
            match layer {
                UdpLayer::Filter(_) | UdpLayer::Realm(_) | UdpLayer::Noise(_) => {}
                UdpLayer::MkcpOriginal => head += 6,
                UdpLayer::MkcpAes128Gcm(_) => {
                    head += 12;
                    tail += 16;
                }
                UdpLayer::MkcpHeader(hdr) => head += hdr.size(),
                UdpLayer::HeaderCustom(custom) => {
                    if !custom.standalone {
                        head += custom.send_len;
                    }
                }
                UdpLayer::Xicmp(_) => head += 16,
                UdpLayer::Xmc(_) => head += XmcConfig::MAX_UDP_HEADROOM,
                UdpLayer::Sudoku(_) | UdpLayer::Xdns(_) => {}
            }
        }
        (head, tail)
    }

    /// Exact deterministic byte overhead added per datagram when every layer
    /// adds a fixed number of bytes and never emits extra leading datagrams
    /// (enables UDP GSO batching in callers).
    pub fn fixed_overhead(&self) -> Option<usize> {
        let mut overhead = 0usize;
        for layer in &self.layers {
            match layer {
                UdpLayer::Filter(_) | UdpLayer::Realm(_) => {}
                UdpLayer::MkcpOriginal => overhead += 6,
                UdpLayer::MkcpAes128Gcm(_) => overhead += 12 + 16,
                UdpLayer::MkcpHeader(hdr) => overhead += hdr.size(),
                UdpLayer::HeaderCustom(custom) if !custom.standalone => {
                    overhead += custom.send_len;
                }
                UdpLayer::Xicmp(_) => overhead += 16,
                UdpLayer::Noise(_)
                | UdpLayer::HeaderCustom(_)
                | UdpLayer::Sudoku(_)
                | UdpLayer::Xdns(_)
                | UdpLayer::Xmc(_) => return None,
            }
        }
        Some(overhead)
    }

    /// True iff every configured layer can decode strictly in-place inside a
    /// mutable receive slice without needing a separate `Vec<u8>` scratch
    /// buffer (every layer except `sudoku` and `xdns`).
    pub fn can_open_in_slice(&self) -> bool {
        self.layers
            .iter()
            .all(|layer| !matches!(layer, UdpLayer::Sudoku(_) | UdpLayer::Xdns(_)))
    }

    /// Encodes one datagram for `peer`. Returns the datagrams to send first
    /// and the datagram. The first are the noise datagrams (as they are,
    /// outside any obfuscation) and the handshake requests of a standalone
    /// `header-custom` client (already through the layers below it).
    pub fn seal(&self, peer: SocketAddr, payload: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
        let mut first = Vec::new();
        let (head, tail) = self.seal_room_from(0);
        let mut out = Vec::with_capacity(head + payload.len() + tail);
        self.seal_into(peer, payload, &mut first, &mut out)?;
        Ok((first, out))
    }

    /// Like [`Self::seal`], writing the sealed datagram into `out` (reusing its
    /// allocation) and appending any leading datagrams (noise / standalone
    /// handshake requests) to `first`.
    pub fn seal_into(
        &self,
        peer: SocketAddr,
        payload: &[u8],
        first: &mut Vec<Vec<u8>>,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        out.clear();
        let _ = self.seal_append_with_prefix(peer, payload, 0, first, out)?;
        Ok(())
    }

    /// Appends one sealed datagram to `out`, leaving `extra_prefix` untouched
    /// zero bytes immediately ahead of the sealed bytes (e.g. for an outer
    /// Salamander salt in a GSO batch), returning the sealed byte range inside
    /// `out`. Performs a single payload copy with zero per-layer `copy_within`.
    pub fn seal_append_with_prefix(
        &self,
        peer: SocketAddr,
        payload: &[u8],
        extra_prefix: usize,
        first: &mut Vec<Vec<u8>>,
        out: &mut Vec<u8>,
    ) -> Result<StdRange<usize>> {
        let (head, tail) = self.seal_room_from(0);
        let mut win = PacketWindow::append_payload(out, extra_prefix + head, tail, payload);
        self.seal_from_window(peer, 0, &mut win, first)?;
        Ok(win.finish_with_prefix(extra_prefix))
    }

    /// Runs `win` in place through the layers from index `start` on; datagrams
    /// that go out ahead of it are appended to `first`.
    fn seal_from_window(
        &self,
        peer: SocketAddr,
        start: usize,
        win: &mut PacketWindow<'_>,
        first: &mut Vec<Vec<u8>>,
    ) -> Result<()> {
        for (index, layer) in self.layers.iter().enumerate().skip(start) {
            match layer {
                UdpLayer::Filter(_) | UdpLayer::Realm(_) => {}
                UdpLayer::Noise(noise) => noise.take_noise_packets_into(peer, first),
                UdpLayer::MkcpOriginal => mkcp_original_seal_window(win)?,
                UdpLayer::MkcpAes128Gcm(aead) => aead.seal_window(win)?,
                UdpLayer::MkcpHeader(hdr) => hdr.seal_window(win),
                UdpLayer::HeaderCustom(custom) => {
                    let before = custom.seal_window(peer, win)?;
                    for request in before {
                        let (h, t) = self.seal_room_from(index + 1);
                        let mut sealed_req = Vec::with_capacity(h + request.len() + t);
                        let mut req_win =
                            PacketWindow::append_payload(&mut sealed_req, h, t, &request);
                        self.seal_from_window(peer, index + 1, &mut req_win, first)?;
                        let _ = req_win.finish_with_prefix(0);
                        first.push(sealed_req);
                    }
                }
                UdpLayer::Sudoku(s) => {
                    thread_local! {
                        static SUDOKU_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
                    }
                    SUDOKU_SCRATCH.with_borrow_mut(|scratch| {
                        s.encode_udp_into(win.as_slice(), scratch);
                        win.replace_from_vec(scratch);
                    });
                }
                UdpLayer::Xdns(xdns) => {
                    thread_local! {
                        static XDNS_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
                    }
                    XDNS_SCRATCH.with_borrow_mut(|scratch| -> Result<()> {
                        xdns.seal_into(peer, win.as_slice(), scratch)?;
                        win.replace_from_vec(scratch);
                        Ok(())
                    })?;
                }
                UdpLayer::Xicmp(xicmp) => xicmp.seal_window(peer, win)?,
                UdpLayer::Xmc(xmc) => {
                    let payload_len = win.len();
                    let mut header = [0u8; 22];
                    let (mut iv, hlen) = xmc.build_udp_header(payload_len, &mut header);
                    win.prepend(hlen).copy_from_slice(&header[..hlen]);
                    xmc.encrypt_udp_body(&mut iv, &mut win.as_mut_slice()[16..]);
                }
            }
        }
        Ok(())
    }

    /// Whether `filter` lets datagrams from `ip` in.
    pub fn permits(&self, ip: std::net::IpAddr) -> bool {
        self.layers.iter().all(|layer| match layer {
            UdpLayer::Filter(f) => f.permits(ip),
            _ => true,
        })
    }

    /// Decodes one datagram from `peer` (already without `salamander`);
    /// `None` drops it: filtered, malformed, a realm punch packet, or a
    /// standalone `header-custom` handshake (use [`Self::open_with_replies`]
    /// to answer those).
    pub fn open(&self, peer: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        self.open_with_replies(peer, wire)?.payload
    }

    /// Like [`Self::open`], also returning the datagrams to send back to
    /// `peer` (a standalone `header-custom` server's handshake reply, already
    /// through the layers below it, before `salamander`). `None` drops the
    /// datagram; `payload: None` means it was consumed (a handshake).
    pub fn open_with_replies(&self, peer: SocketAddr, wire: &[u8]) -> Option<UdpOpened> {
        let mut replies = Vec::new();
        let mut out = Vec::with_capacity(wire.len());
        let has_payload = self.open_into(peer, wire, &mut replies, &mut out)?;
        Some(UdpOpened {
            payload: if has_payload { Some(out) } else { None },
            replies,
        })
    }

    /// Decodes `wire` directly in place inside a raw mutable slice when
    /// [`Self::can_open_in_slice`] is true, returning:
    /// - `None` if the datagram must be dropped,
    /// - `Some(None)` if it was consumed by a layer (e.g. standalone handshake),
    /// - `Some(Some(range))` with the decoded payload range inside `wire`.
    ///
    /// Caller must have already checked `permits` (or pass through `open_into`).
    pub fn open_slice_in_place(
        &self,
        peer: SocketAddr,
        wire: &mut [u8],
        replies: &mut Vec<Vec<u8>>,
    ) -> Option<Option<StdRange<usize>>> {
        let mut head = 0usize;
        let mut tail = wire.len();
        for (index, layer) in self.layers.iter().enumerate().rev() {
            let slice = &mut wire[head..tail];
            match layer {
                UdpLayer::Filter(_) | UdpLayer::Noise(_) => {}
                UdpLayer::Realm(cfg) => {
                    if cfg.decode_udp_punch(slice).is_some() {
                        return None;
                    }
                }
                UdpLayer::MkcpOriginal => {
                    let r = mkcp_original_open_slice(slice).ok()?;
                    tail = head + r.end;
                    head += r.start;
                }
                UdpLayer::MkcpAes128Gcm(aead) => {
                    let r = aead.open_slice(slice).ok()?;
                    tail = head + r.end;
                    head += r.start;
                }
                UdpLayer::MkcpHeader(hdr) => {
                    let r = hdr.open_slice(slice).ok()?;
                    tail = head + r.end;
                    head += r.start;
                }
                UdpLayer::HeaderCustom(custom) => {
                    let (maybe_range, layer_replies) = custom.open_slice(peer, slice).ok()?;
                    for reply in layer_replies {
                        let (h, t) = self.seal_room_from(index + 1);
                        let mut sealed_reply = Vec::with_capacity(h + reply.len() + t);
                        let mut reply_win =
                            PacketWindow::append_payload(&mut sealed_reply, h, t, &reply);
                        self.seal_from_window(peer, index + 1, &mut reply_win, replies)
                            .ok()?;
                        let _ = reply_win.finish_with_prefix(0);
                        replies.push(sealed_reply);
                    }
                    match maybe_range {
                        Some(r) => {
                            tail = head + r.end;
                            head += r.start;
                        }
                        None => return Some(None),
                    }
                }
                UdpLayer::Xicmp(xicmp) => {
                    let r = xicmp.open_slice(peer, slice).ok()?;
                    tail = head + r.end;
                    head += r.start;
                }
                UdpLayer::Xmc(xmc) => {
                    let r = xmc.decode_udp_slice_in_place(slice).ok()?;
                    tail = head + r.end;
                    head += r.start;
                }
                UdpLayer::Sudoku(_) | UdpLayer::Xdns(_) => {
                    return None;
                }
            }
        }
        Some(Some(head..tail))
    }

    /// Like [`Self::open_with_replies`], writing the decoded payload into `out`
    /// (reusing its allocation) and appending any handshake replies to
    /// `replies`.
    ///
    /// Returns `None` if the datagram must be dropped, `Some(false)` if it was
    /// consumed by a layer (e.g. a standalone handshake), or `Some(true)` if
    /// `out` holds the decoded payload.
    pub fn open_into(
        &self,
        peer: SocketAddr,
        wire: &[u8],
        replies: &mut Vec<Vec<u8>>,
        out: &mut Vec<u8>,
    ) -> Option<bool> {
        if !self.permits(peer.ip()) {
            return None;
        }
        out.clear();
        out.extend_from_slice(wire);
        self.open_in_place(peer, replies, out)
    }

    /// Decodes `buf` in place (caller already checked `permits`).
    pub fn open_in_place(
        &self,
        peer: SocketAddr,
        replies: &mut Vec<Vec<u8>>,
        buf: &mut Vec<u8>,
    ) -> Option<bool> {
        if self.can_open_in_slice() {
            let range = match self.open_slice_in_place(peer, buf, replies)? {
                Some(r) => r,
                None => return Some(false),
            };
            let len = range.len();
            if range.start > 0 {
                buf.copy_within(range, 0);
            }
            buf.truncate(len);
            return Some(true);
        }
        let mut win = PacketWindow::from_vec(buf);
        for (index, layer) in self.layers.iter().enumerate().rev() {
            match layer {
                UdpLayer::Filter(_) | UdpLayer::Noise(_) => {}
                // Punch control packets are dropped; datagrams pass.
                UdpLayer::Realm(cfg) => {
                    if cfg.decode_udp_punch(win.as_slice()).is_some() {
                        return None;
                    }
                }
                UdpLayer::MkcpOriginal => {
                    let r = mkcp_original_open_slice(win.as_mut_slice()).ok()?;
                    win.consume_head(r.start);
                    win.truncate_len(r.len());
                }
                UdpLayer::MkcpAes128Gcm(aead) => {
                    let r = aead.open_slice(win.as_mut_slice()).ok()?;
                    win.consume_head(r.start);
                    win.truncate_len(r.len());
                }
                UdpLayer::MkcpHeader(hdr) => {
                    let r = hdr.open_slice(win.as_slice()).ok()?;
                    win.consume_head(r.start);
                    win.truncate_len(r.len());
                }
                UdpLayer::HeaderCustom(custom) => {
                    let (maybe_range, layer_replies) =
                        custom.open_slice(peer, win.as_slice()).ok()?;
                    for reply in layer_replies {
                        let (h, t) = self.seal_room_from(index + 1);
                        let mut sealed_reply = Vec::with_capacity(h + reply.len() + t);
                        let mut reply_win =
                            PacketWindow::append_payload(&mut sealed_reply, h, t, &reply);
                        self.seal_from_window(peer, index + 1, &mut reply_win, replies)
                            .ok()?;
                        let _ = reply_win.finish_with_prefix(0);
                        replies.push(sealed_reply);
                    }
                    match maybe_range {
                        Some(r) => {
                            win.consume_head(r.start);
                            win.truncate_len(r.len());
                        }
                        None => return Some(false),
                    }
                }
                UdpLayer::Sudoku(s) => {
                    thread_local! {
                        static SUDOKU_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
                    }
                    SUDOKU_SCRATCH.with_borrow_mut(|scratch| {
                        s.decode_udp_into(win.as_slice(), scratch).ok()?;
                        win.replace_from_vec(scratch);
                        Some(())
                    })?;
                }
                UdpLayer::Xdns(xdns) => {
                    thread_local! {
                        static XDNS_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
                    }
                    XDNS_SCRATCH.with_borrow_mut(|scratch| {
                        xdns.open_into(peer, win.as_slice(), scratch).ok()?;
                        win.replace_from_vec(scratch);
                        Some(())
                    })?;
                }
                UdpLayer::Xicmp(xicmp) => {
                    let r = xicmp.open_slice(peer, win.as_slice()).ok()?;
                    win.consume_head(r.start);
                    win.truncate_len(r.len());
                }
                UdpLayer::Xmc(xmc) => {
                    let r = xmc.decode_udp_slice_in_place(win.as_mut_slice()).ok()?;
                    win.consume_head(r.start);
                    win.truncate_len(r.len());
                }
            }
        }
        let _ = win.finish_with_prefix(0);
        Some(true)
    }
}

/// What [`UdpLayers::open_with_replies`] makes of a datagram.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UdpOpened {
    /// The decoded datagram; `None` when a layer consumed it.
    pub payload: Option<Vec<u8>>,
    /// Datagrams to send back to the peer, as the wire form (before
    /// `salamander`).
    pub replies: Vec<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::super::realm::{encode_punch_packet, PunchMetadata, PunchPacketType};
    use super::super::test_crypto::CRYPTO;
    use super::*;

    fn compile(value: serde_json::Value, client: bool) -> Result<UdpLayers> {
        let mut out = UdpLayers::default();
        for m in value.as_array().unwrap() {
            let kind = m["type"].as_str().unwrap();
            let layer = UdpLayer::compile(&CRYPTO, kind, &m["settings"], client)?;
            out.layers.push(layer.expect("a layer"));
        }
        Ok(out)
    }

    fn round_trip(cfg: serde_json::Value) {
        let client = compile(cfg.clone(), true).unwrap();
        let server = compile(cfg, false).unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        for _ in 0..3 {
            let up = b"hello-from-udp-client-payload-12345";
            let (_, wire) = client.seal(peer, up).unwrap();
            assert_eq!(server.open(peer, &wire).unwrap(), up);
            let down = vec![0x5a; 1300];
            let (_, wire) = server.seal(peer, &down).unwrap();
            assert_eq!(client.open(peer, &wire).unwrap(), down);
        }
    }

    #[test]
    fn mkcp_round_trips_and_rejects_tampering() {
        round_trip(serde_json::json!([{"type": "mkcp-original"}]));
        round_trip(serde_json::json!([{"type": "mkcp-legacy", "settings": {}}]));
        round_trip(serde_json::json!([{"type": "mkcp-aes128gcm", "settings": {"password": "pw"}}]));
        round_trip(serde_json::json!([{"type": "mkcp-legacy", "settings": {"value": "pw"}}]));
        let peer: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        for cfg in [
            serde_json::json!([{"type": "mkcp-original"}]),
            serde_json::json!([{"type": "mkcp-aes128gcm", "settings": {"password": "pw"}}]),
        ] {
            let l = compile(cfg, false).unwrap();
            let (_, mut wire) = l.seal(peer, b"secret").unwrap();
            let last = wire.len() - 1;
            wire[last] ^= 1;
            assert!(l.open(peer, &wire).is_none());
        }
    }

    #[test]
    fn headers_round_trip_with_their_wire_prefix() {
        let peer: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let cases: &[(&str, serde_json::Value, usize, &[u8])] = &[
            ("header-srtp", serde_json::json!(null), 4, &[]),
            ("header-utp", serde_json::json!(null), 4, &[]),
            ("header-wechat", serde_json::json!(null), 13, &[0xa1, 0x08]),
            ("header-dtls", serde_json::json!(null), 13, &[23, 254, 253]),
            (
                "header-wireguard",
                serde_json::json!(null),
                4,
                &[4, 0, 0, 0],
            ),
            (
                "header-dns",
                serde_json::json!({"domain": "dns.example.com"}),
                12 + 17 + 4,
                &[],
            ),
        ];
        for (kind, settings, len, prefix) in cases {
            let cfg = serde_json::json!([{"type": kind, "settings": settings}]);
            round_trip(cfg.clone());
            let (_, wire) = compile(cfg, true).unwrap().seal(peer, b"DATA").unwrap();
            assert_eq!(wire.len(), len + 4, "{kind}");
            assert!(wire.starts_with(prefix), "{kind}");
        }
        for hdr in ["dns", "dtls", "srtp", "utp", "wechat", "wireguard"] {
            round_trip(serde_json::json!([
                {"type": "mkcp-legacy", "settings": {"header": hdr, "value": "example.org"}}
            ]));
        }
    }

    fn custom_udp(settings: serde_json::Value, client: bool) -> HeaderCustomUdp {
        HeaderCustomUdp::from_settings(
            &CRYPTO,
            super::super::settings("header-custom", &settings).unwrap(),
            client,
        )
        .unwrap()
    }

    #[test]
    fn header_custom_captures_and_reuses() {
        let cfg = serde_json::json!([{"type": "header-custom", "settings": {
            "client": [{"type": "hex", "packet": "cafebabe"}, {"rand": 4, "capture": "sid"}],
            "server": [{"type": "str", "packet": "OK"}, {"reuse": "sid"}]
        }}]);
        round_trip(cfg.clone());
        let server = compile(cfg, false).unwrap();
        assert!(server
            .open("127.0.0.1:1".parse().unwrap(), b"wrongheader")
            .is_none());
    }

    #[test]
    fn noise_goes_first_once_per_reset() {
        let cfg = serde_json::json!([{"type": "noise", "settings": {"reset": "60-60", "noise": [
            {"type": "str", "packet": "PING"}, {"type": "hex", "packet": "01020304"},
            {"type": "base64", "packet": "aGVsbG8="}, {"rand": "8-16"}]}}]);
        let client = compile(cfg.clone(), true).unwrap();
        let server = compile(cfg, false).unwrap();
        let peer: SocketAddr = "127.0.0.1:7777".parse().unwrap();
        let (noise, wire) = client.seal(peer, b"REAL").unwrap();
        assert_eq!(noise.len(), 4);
        assert_eq!(noise[0], b"PING");
        assert_eq!(noise[1], [1, 2, 3, 4]);
        assert_eq!(noise[2], b"hello");
        assert!((8..=16).contains(&noise[3].len()));
        assert_eq!(server.open(peer, &wire).unwrap(), b"REAL");
        let (noise, _) = client.seal(peer, b"SECOND").unwrap();
        assert!(noise.is_empty());
    }

    #[test]
    fn the_rest_round_trip() {
        round_trip(serde_json::json!([{"type": "sudoku", "settings": {
            "password": "pw", "ascii": "prefer_entropy", "paddingMin": 5, "paddingMax": 15}}]));
        round_trip(serde_json::json!([{"type": "xdns", "settings": {
            "domains": [{"names": ["tun.example.com"], "labelLimit": 32, "types": [16]}]}}]));
        round_trip(serde_json::json!([{"type": "xicmp", "settings": {"ips": ["127.0.0.1"]}}]));
        round_trip(serde_json::json!([{"type": "xmc", "settings": {"password": "pw"}}]));
        round_trip(serde_json::json!([
            {"type": "mkcp-aes128gcm", "settings": {"password": "inner"}},
            {"type": "header-dtls"},
            {"type": "sudoku", "settings": {"password": "pw"}}
        ]));
        let realm = serde_json::json!([{"type": "realm", "settings": {
            "url": "realm://tok123@relay.example.com/room1", "stunServers": ["stun.example.com:3478"]}}]);
        round_trip(realm.clone());
        let server = compile(realm, false).unwrap();
        let meta = PunchMetadata::derive_from_credentials(&CRYPTO, "tok123", "room1");
        let punch = encode_punch_packet(&CRYPTO, PunchPacketType::Hello, &meta).unwrap();
        assert!(server
            .open("127.0.0.1:1".parse().unwrap(), &punch)
            .is_none());
    }

    #[test]
    fn filter_drops_other_sources() {
        let l = compile(
            serde_json::json!([{"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1/32"]}}]),
            false,
        )
        .unwrap();
        assert_eq!(
            l.open("127.0.0.1:1".parse().unwrap(), b"ok").unwrap(),
            b"ok"
        );
        assert!(l.open("10.0.0.5:1".parse().unwrap(), b"no").is_none());
    }

    #[test]
    fn non_layers_are_left_to_the_caller() {
        for kind in ["salamander", "udphop", "bogus"] {
            let got = UdpLayer::compile(&CRYPTO, kind, &serde_json::Value::Null, true).unwrap();
            assert!(got.is_none());
        }
        assert!(UdpLayer::compile(&CRYPTO, "xdns", &serde_json::json!({}), true).is_err());
    }

    #[test]
    fn bounded_peer_map_evicts_and_caps_entries() {
        let mut map = BoundedPeerMap::with_limits(4, Duration::from_secs(60));
        for port in 1..=20u16 {
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            map.insert(addr, port);
            assert!(map.len() <= 4);
        }
        assert_eq!(map.len(), 4);

        let p1: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let p2: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let p3: SocketAddr = "127.0.0.1:3".parse().unwrap();
        let t0 = Instant::now();
        let mut ttl_map = BoundedPeerMap::with_limits(2, Duration::from_secs(10));
        assert!(ttl_map.insert_weighted_at(p1, 1u8, 0, t0));
        assert!(ttl_map.insert_weighted_at(p2, 2u8, 0, t0));
        assert_eq!(ttl_map.len(), 2);
        assert!(ttl_map.insert_weighted_at(p3, 3u8, 0, t0 + Duration::from_secs(11)));
        assert_eq!(ttl_map.len(), 1);
        assert!(ttl_map.get_at(&p1, t0 + Duration::from_secs(11)).is_none());
        assert!(ttl_map.get_at(&p2, t0 + Duration::from_secs(11)).is_none());
        assert_eq!(
            ttl_map.get_at(&p3, t0 + Duration::from_secs(11)),
            Some(&3u8)
        );
        // Access also drops an entry whose idle TTL elapsed.
        assert!(ttl_map.get_at(&p3, t0 + Duration::from_secs(22)).is_none());
        assert_eq!(ttl_map.len(), 0);
    }

    #[test]
    fn bounded_peer_map_tracks_lru_recency_and_byte_budget() {
        let p = |port: u16| SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        let ttl = Duration::from_secs(60);
        let t0 = Instant::now();
        let mut map = BoundedPeerMap::with_limits(3, ttl);
        for port in 1..=3 {
            assert!(map.insert_weighted_at(p(port), port, 0, t0));
        }
        // Refreshing the oldest peer makes it the newest, so the untouched
        // second peer is evicted instead of an active one.
        assert!(map.insert_weighted_at(p(1), 10u16, 0, t0 + Duration::from_secs(1)));
        assert!(map.insert_weighted_at(p(4), 4u16, 0, t0 + Duration::from_secs(2)));
        assert_eq!(map.len(), 3);
        assert_eq!(map.get_at(&p(1), t0 + Duration::from_secs(2)), Some(&10));
        assert_eq!(map.get_at(&p(2), t0 + Duration::from_secs(2)), None);
        assert_eq!(map.get_at(&p(3), t0 + Duration::from_secs(2)), Some(&3));
        assert_eq!(map.get_at(&p(4), t0 + Duration::from_secs(2)), Some(&4));

        // Weighted entries evict by total bytes even below the entry cap.
        let mut budgeted = BoundedPeerMap::with_limits(100, ttl).with_byte_budget(100);
        let t1 = Instant::now();
        assert!(budgeted.insert_weighted_at(p(1), 1u8, 40, t1));
        assert!(budgeted.insert_weighted_at(p(2), 2u8, 40, t1));
        assert_eq!(budgeted.bytes(), 80);
        assert!(budgeted.insert_weighted_at(p(3), 3u8, 40, t1));
        assert_eq!(budgeted.len(), 2);
        assert_eq!(budgeted.bytes(), 80);
        assert!(budgeted.get_at(&p(1), t1).is_none());
        assert_eq!(budgeted.get_at(&p(2), t1), Some(&2));
        assert_eq!(budgeted.get_at(&p(3), t1), Some(&3));
        // A heavier replacement accounts the difference and evicts as needed.
        assert!(budgeted.insert_weighted_at(p(3), 30u8, 70, t1));
        assert_eq!(budgeted.len(), 1);
        assert_eq!(budgeted.bytes(), 70);
        assert_eq!(budgeted.get_at(&p(3), t1), Some(&30));
        // A single value over budget is refused without partial accounting.
        assert!(!budgeted.insert_weighted_at(p(4), 4u8, 101, t1));
        assert_eq!(budgeted.len(), 1);
        assert_eq!(budgeted.bytes(), 70);
        // Expiry frees budget and removes the old value from the accounting.
        let later = t1 + ttl + Duration::from_secs(1);
        assert!(budgeted.insert_weighted_at(p(5), 5u8, 60, later));
        assert_eq!(budgeted.len(), 1);
        assert_eq!(budgeted.bytes(), 60);
        assert!(budgeted.get_at(&p(3), later).is_none());
        assert_eq!(budgeted.get_at(&p(5), later), Some(&5));
    }

    #[test]
    fn bounded_peer_map_handles_many_new_sources_without_quadratic_eviction() {
        let now = Instant::now();
        let mut map = BoundedPeerMap::new();
        let started = Instant::now();
        for index in 0..100_000u32 {
            let peer = SocketAddr::from((std::net::Ipv4Addr::from(0x0a00_0000 | index), 443));
            assert!(map.insert_weighted_at(peer, index, 0, now));
        }
        let elapsed = started.elapsed();
        assert_eq!(map.len(), PER_PEER_MAX_ENTRIES);
        assert!(
            elapsed < Duration::from_secs(5),
            "100k new peers took {elapsed:?}; eviction likely scans the full map"
        );
        // The newest source survived; the oldest one was evicted.
        let newest = SocketAddr::from((std::net::Ipv4Addr::from(0x0a00_0000 | 99_999), 443));
        assert_eq!(map.get_at(&newest, now), Some(&99_999));
    }

    fn xdns_pair() -> (UdpLayers, UdpLayers) {
        let cfg = serde_json::json!([{"type": "xdns", "settings": {
            "domains": [{"names": ["tun.example.com"], "labelLimit": 63, "types": [16]}]}}]);
        (
            compile(cfg.clone(), true).unwrap(),
            compile(cfg, false).unwrap(),
        )
    }

    #[test]
    fn xdns_malformed_base32_is_not_cached() {
        let (client, server) = xdns_pair();
        let UdpLayer::Xdns(codec) = &server.layers[0] else {
            panic!("expected xdns layer");
        };
        let peer: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let (_, wire) = client.seal(peer, b"hello").unwrap();
        let mut malformed = wire.clone();
        // Offset 12 starts the question name: length, then the base32 label.
        assert!(malformed[12] > 0);
        malformed[13] = b'!';
        assert!(server.open(peer, &malformed).is_none());
        {
            let cache = codec.last_query.lock().unwrap();
            assert_eq!(
                cache.len(),
                0,
                "malformed base32 must not create peer state"
            );
            assert_eq!(cache.bytes(), 0);
        }
        // The same peer's valid query is decoded and cached normally.
        assert_eq!(server.open(peer, &wire).as_deref(), Some(&b"hello"[..]));
        assert_eq!(codec.last_query.lock().unwrap().len(), 1);
    }

    #[test]
    fn xdns_long_query_cache_stays_within_byte_budget_and_mirrors_question() {
        let (client, server) = xdns_pair();
        let UdpLayer::Xdns(codec) = &server.layers[0] else {
            panic!("expected xdns layer");
        };
        // 140 bytes -> 224 base32 chars + label lengths + suffix = 245-byte
        // DNS name, just below the RFC wire limit of 255.
        let payload = vec![b'z'; 140];
        let mut last = None;
        for index in 0..PER_PEER_MAX_ENTRIES as u32 {
            let peer = SocketAddr::from((std::net::Ipv4Addr::from(0x0a02_0000 | index), 5353));
            let (before, query) = client.seal(peer, &payload).unwrap();
            assert!(before.is_empty());
            assert_eq!(
                server.open(peer, &query).unwrap(),
                payload,
                "a valid long query must still decode"
            );
            last = Some((peer, query));
        }
        let (peer, query) = last.unwrap();
        let (_, _, after) = XdnsCodec::parse_qname_ranges(&query, 12).unwrap();
        assert!(after - 12 <= XDNS_MAX_QNAME_BYTES);
        let entry_weight = std::mem::size_of::<LastQuery>();
        {
            let cache = codec.last_query.lock().unwrap();
            assert!(cache.len() > 0);
            assert!(
                cache.len() < PER_PEER_MAX_ENTRIES,
                "the byte budget must bite before 4096 maximum-length names"
            );
            assert!(cache.bytes() <= XDNS_QUERY_STATE_MAX_BYTES);
            assert_eq!(cache.bytes(), cache.len() * entry_weight);
            assert_eq!(cache.len(), XDNS_QUERY_STATE_MAX_BYTES / entry_weight);
        }
        // The newest peer's response echoes its exact question name, type and
        // transaction id, and the client decodes the TXT payload.
        let (_, response) = server.seal(peer, b"reply-txt").unwrap();
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(&response[12..after], &query[12..after]);
        assert_eq!(&response[after..after + 2], &query[after..after + 2]);
        assert_eq!(client.open(peer, &response).unwrap(), b"reply-txt");

        // Outbound names over the limit are refused instead of producing a
        // query no peer can validate and cache.
        let too_long = vec![b'q'; 200];
        let other: SocketAddr = "127.0.0.1:5555".parse().unwrap();
        let error = client.seal(other, &too_long).unwrap_err().to_string();
        assert!(error.contains("too long"), "{error}");
    }

    #[test]
    fn header_custom_rejects_invalid_packet_without_storing_peer() {
        let server = custom_udp(
            serde_json::json!({
                "client": [{"type": "hex", "packet": "cafebabe"}, {"rand": 4, "capture": "sid"}],
                "server": [{"type": "str", "packet": "OK"}, {"reuse": "sid"}]
            }),
            false,
        );
        for port in 1..=10u16 {
            let peer: SocketAddr = format!("10.0.0.1:{port}").parse().unwrap();
            assert!(server.open(peer, b"deadbeef1234payload").is_err());
        }
        assert_eq!(server.state_len(), 0);
    }

    // ---- header-custom, hand-derived from Go's udp.go / udp_runtime_test.go

    fn pair(settings: serde_json::Value) -> (HeaderCustomUdp, HeaderCustomUdp) {
        (
            custom_udp(settings.clone(), true),
            custom_udp(settings, false),
        )
    }

    fn peer(port: u16) -> SocketAddr {
        format!("203.0.113.9:{port}").parse().unwrap()
    }

    #[test]
    fn header_custom_prefix_fixed_wire_bytes() {
        // Go `udpCustomClientConn.WriteTo`: evaluated client items, then the
        // payload; the server cuts `read` = 4 bytes after matching.
        let (client, server) = pair(serde_json::json!({
            "client": [{"type": "hex", "packet": "cafebabe"}],
            "server": [{"type": "str", "packet": "OK"}]
        }));
        let p = peer(1);
        let wire = client.seal(p, b"DATA").unwrap();
        assert_eq!(wire, [0xca, 0xfe, 0xba, 0xbe, b'D', b'A', b'T', b'A']);
        assert_eq!(server.open(p, &wire).unwrap(), b"DATA");
        let wire = server.seal(p, b"REPLY").unwrap();
        assert_eq!(wire, b"OKREPLY");
        assert_eq!(client.open(p, &wire).unwrap(), b"REPLY");
        // Empty payload is a bare header; the header alone matches.
        assert_eq!(server.open(p, &[0xca, 0xfe, 0xba, 0xbe]).unwrap(), b"");
    }

    #[test]
    fn header_custom_prefix_rand_length_and_range() {
        // `rand: 4`, `randRange: 42` is 2a2a2a2a (RandBytesBetween 42..42).
        let (client, server) = pair(serde_json::json!({
            "client": [{"rand": 4, "randRange": 42}, {"type": "str", "packet": "!"}],
            "server": [{"rand": 3}]
        }));
        let p = peer(2);
        let wire = client.seal(p, b"xy").unwrap();
        assert_eq!(wire, [0x2a, 0x2a, 0x2a, 0x2a, b'!', b'x', b'y']);
        assert_eq!(server.open(p, &wire).unwrap(), b"xy");
        // `rand` matches by length only: any 4 bytes, but `!` is fixed and
        // the datagram must be at least 5 bytes.
        assert_eq!(server.open(p, &[9, 8, 7, 6, b'!', b'z']).unwrap(), b"z");
        assert!(server.open(p, &[9, 8, 7, 6]).is_err());
        assert!(server.open(p, &[9, 8, 7, 6, b'?', b'z']).is_err());
        assert!(server.open(p, &[]).is_err());
        // The server header is exactly 3 random bytes.
        let wire = server.seal(p, b"q").unwrap();
        assert_eq!(wire.len(), 4);
        assert_eq!(client.open(p, &wire).unwrap(), b"q");
        assert!(client.open(p, &[1, 2]).is_err());
    }

    #[test]
    fn header_custom_capture_reuse_transform_across_datagrams() {
        // Go TestStateUDPResponseReusesPriorCapturedValues, extended with a
        // transform: the client's captured txid (2a2a) comes back as
        // concat(txid, ff) and the client matches it against its saved state.
        let (client, server) = pair(serde_json::json!({
            "client": [{"type": "hex", "packet": "cafe"}, {"rand": 2, "randRange": 42, "capture": "txid"}],
            "server": [
                {"transform": {"op": "concat", "args": [{"reuse": "txid"}, {"bytes": [255]}]}},
                {"reuse": "txid"}
            ]
        }));
        let p = peer(3);
        let up = client.seal(p, b"one").unwrap();
        assert_eq!(up, [0xca, 0xfe, 0x2a, 0x2a, b'o', b'n', b'e']);
        assert_eq!(server.open(p, &up).unwrap(), b"one");
        for i in 0..3u8 {
            let down = server.seal(p, &[i]).unwrap();
            assert_eq!(down, [0x2a, 0x2a, 0xff, 0x2a, 0x2a, i]);
            assert_eq!(client.open(p, &down).unwrap(), [i]);
        }
        // A reply with another txid does not match the client's state.
        assert!(client.open(p, &[1, 1, 0xff, 1, 1, 0]).is_err());
        // The server saw txid in the datagram it opened; a different peer
        // has its own variables.
        let p2 = peer(4);
        let client2 = custom_udp(
            serde_json::json!({
                "client": [{"type": "hex", "packet": "cafe"}, {"rand": 2, "randRange": 7, "capture": "txid"}],
                "server": [
                    {"transform": {"op": "concat", "args": [{"reuse": "txid"}, {"bytes": [255]}]}},
                    {"reuse": "txid"}
                ]
            }),
            true,
        );
        let up2 = client2.seal(p2, b"two").unwrap();
        assert_eq!(&up2[2..4], [7, 7]);
        assert_eq!(server.open(p2, &up2).unwrap(), b"two");
        assert_eq!(server.seal(p2, b"").unwrap(), [7, 7, 0xff, 7, 7]);
        assert_eq!(server.seal(p, b"").unwrap(), [0x2a, 0x2a, 0xff, 0x2a, 0x2a]);
        assert_eq!(client2.open(p2, &[7, 7, 0xff, 7, 7, 1]).unwrap(), [1]);
    }

    #[test]
    fn header_custom_state_expires_after_ttl_and_falls_back_to_last_match() {
        let (client, server) = pair(serde_json::json!({
            "client": [{"rand": 2, "randRange": 5, "capture": "id"}],
            "server": [{"reuse": "id"}]
        }));
        let now = Instant::now();
        let p = peer(5);
        assert!(server.seal_at(p, b"", now).is_err(), "no variable yet");
        let up = client.seal_at(p, b"a", now).unwrap().wire;
        assert_eq!(server.open_at(p, &up, now).unwrap().payload.unwrap(), b"a");
        let later = now + Duration::from_secs(6);
        // The peer's state expired; Go then uses the last matched datagram's
        // variables, from any peer.
        assert_eq!(server.seal_at(peer(6), b"", later).unwrap().wire, [5, 5]);
        // Expired entries stay until the key is read again or the cap bites.
        assert_eq!(server.state_len(), 2);
        assert!(server.lock().state.get(&p, later).is_none());
        assert_eq!(server.state_len(), 1);
    }

    #[test]
    fn header_custom_metadata_comes_from_the_peer_address() {
        // Go TestMetadataUDPStandaloneWriteUsesRemotePort (prefix flavour):
        // the sender evaluates `remote_port` with the peer's port. The
        // receiver's match context has no addresses, so Go does not accept
        // such an item either.
        let mut client = custom_udp(
            serde_json::json!({"client": [{"transform": {"op": "be16", "args": [{"metadata": "remote_port"}]}},
                {"transform": {"op": "be32", "args": [{"metadata": "dst_ip4_u32"}]}}]}),
            true,
        );
        let p: SocketAddr = "203.0.113.9:54321".parse().unwrap();
        let err = client.seal(p, b"x").unwrap_err();
        assert!(err.to_string().contains("unknown metadata"), "{err}");
        client.set_local_addr(Some("10.0.0.1:3478".parse().unwrap()));
        let wire = client.seal(p, b"x").unwrap();
        assert_eq!(wire, [0xd4, 0x31, 10, 0, 0, 1, b'x']);
        let server = custom_udp(
            serde_json::json!({"client": [{"transform": {"op": "be16", "args": [{"metadata": "remote_port"}]}}]}),
            false,
        );
        assert!(server.open(p, &wire[..3]).is_err());
    }

    #[test]
    fn header_custom_standalone_handshake_then_raw_datagrams() {
        // Go `NewConnClientUDPStandalone` / `...ServerUDPStandalone`: the
        // client's first write sends the evaluated client items, the server
        // answers with the evaluated server items (variables from the
        // request), then datagrams go as they are.
        let cfg = serde_json::json!({"mode": "standalone",
            "client": [{"type": "hex", "packet": "0102"}, {"rand": 2, "randRange": 9, "capture": "sid"}],
            "server": [{"type": "str", "packet": "OK"}, {"reuse": "sid"}]
        });
        let (client, server) = pair(cfg);
        assert!(client.standalone && server.standalone);
        let p = peer(7);
        let t0 = Instant::now();

        let sealed = client.seal_at(p, b"first", t0).unwrap();
        assert_eq!(sealed.before, vec![vec![1, 2, 9, 9]]);
        assert_eq!(sealed.wire, b"first");
        // Until the reply arrives the request is not repeated at once...
        let again = client
            .seal_at(p, b"second", t0 + Duration::from_millis(10))
            .unwrap();
        assert!(again.before.is_empty());
        assert_eq!(again.wire, b"second");
        // ...but after the retry delay, as the same bytes.
        let retry = client
            .seal_at(p, b"third", t0 + Duration::from_millis(1500))
            .unwrap();
        assert_eq!(retry.before, vec![vec![1, 2, 9, 9]]);

        // The server consumes the request and answers; payload is not framed.
        let got = server.open_at(p, &[1, 2, 9, 9], t0).unwrap();
        assert_eq!(got.payload, None);
        assert_eq!(got.replies, vec![b"OK\x09\x09".to_vec()]);
        let got = server.open_at(p, b"first", t0).unwrap();
        assert_eq!(got.payload.as_deref(), Some(&b"first"[..]));
        assert!(got.replies.is_empty());
        assert_eq!(server.seal(p, b"down").unwrap(), b"down");

        // A reply that is not the expected one is payload, not a handshake.
        let bogus = client.open_at(p, b"OK\x01\x01", t0).unwrap();
        assert_eq!(bogus.payload.as_deref(), Some(&b"OK\x01\x01"[..]));
        let done = client.open_at(p, b"OK\x09\x09", t0).unwrap();
        assert_eq!(done.payload, None);
        let sealed = client
            .seal_at(p, b"data", t0 + Duration::from_secs(1))
            .unwrap();
        assert!(sealed.before.is_empty());
        assert_eq!(sealed.wire, b"data");
        // The state lives 5 s (Go's stateStore); then a new handshake.
        let sealed = client
            .seal_at(p, b"data", t0 + Duration::from_secs(7))
            .unwrap();
        assert_eq!(sealed.before.len(), 1);
        // A datagram that happens to have the reply's length but does not
        // match is payload.
        let plain = client.open_at(peer(8), b"OK\x09\x09", t0).unwrap();
        assert_eq!(plain.payload.as_deref(), Some(&b"OK\x09\x09"[..]));
    }

    #[test]
    fn header_custom_standalone_reply_cannot_amplify() {
        let settings =
            |cfg: serde_json::Value| super::super::settings("header-custom", &cfg).unwrap();
        let build =
            |cfg: serde_json::Value| HeaderCustomUdp::from_settings(&CRYPTO, settings(cfg), false);

        // A one-byte request may get a short reply, but not an arbitrary one.
        assert!(build(serde_json::json!({
            "mode": "standalone",
            "client": [{"rand": 1}],
            "server": [{"rand": 64}]
        }))
        .is_ok());
        let error = build(serde_json::json!({
            "mode": "standalone",
            "client": [{"rand": 1}],
            "server": [{"rand": 65}]
        }))
        .err()
        .expect("a 65-byte reply to a 1-byte request must be rejected")
        .to_string();
        assert!(error.contains("anti-amplification"), "{error}");

        // The absolute cap applies even when the request is large enough.
        let error = build(serde_json::json!({
            "mode": "standalone",
            "client": [{"rand": 4096}],
            "server": [{"rand": 4097}]
        }))
        .err()
        .expect("a reply over the absolute cap must be rejected")
        .to_string();
        assert!(error.contains("anti-amplification"), "{error}");

        // A reply that cannot be measured (a missing captured variable) must
        // not be accepted and then fail only at runtime.
        let error = build(serde_json::json!({
            "mode": "standalone",
            "client": [{"rand": 2, "capture": "id"}],
            "server": [{"reuse": "missing"}]
        }))
        .err()
        .expect("an unknown reply variable must be rejected")
        .to_string();
        assert!(error.contains("unknown variable"), "{error}");
    }

    #[test]
    fn header_custom_standalone_reply_budget_limits_reflection() {
        let server = custom_udp(
            serde_json::json!({"mode": "standalone",
                "client": [{"rand": 2}], "server": [{"rand": 2}]}),
            false,
        );
        let now = Instant::now();
        let mut replies = 0usize;
        for i in 0..(STANDALONE_REPLY_BURST_COUNT as usize + 20) {
            let p: SocketAddr = format!("198.51.100.{}:{}", i % 200 + 1, 2000 + i)
                .parse()
                .unwrap();
            let got = server.open_at(p, &[0, 0], now).unwrap();
            assert_eq!(got.payload, None);
            replies += usize::from(!got.replies.is_empty());
        }
        assert_eq!(replies, STANDALONE_REPLY_BURST_COUNT as usize);

        // The bucket refills; a fresh peer can be answered again after a second.
        let p: SocketAddr = "198.51.100.250:2999".parse().unwrap();
        let got = server
            .open_at(p, &[0, 0], now + Duration::from_secs(1))
            .unwrap();
        assert_eq!(got.replies.len(), 1);
    }

    #[test]
    fn header_custom_standalone_reply_budget_limits_bytes() {
        let server = custom_udp(
            serde_json::json!({"mode": "standalone",
                "client": [{"rand": 2048}], "server": [{"rand": 4096}]}),
            false,
        );
        let now = Instant::now();
        let request = vec![0u8; 2048];
        let mut replies = 0usize;
        for i in 0..20 {
            let p: SocketAddr = format!("203.0.113.{}:{}", i + 1, 3000 + i).parse().unwrap();
            let got = server.open_at(p, &request, now).unwrap();
            assert_eq!(got.payload, None);
            replies += usize::from(!got.replies.is_empty());
        }
        assert_eq!(
            replies,
            (STANDALONE_REPLY_BURST_BYTES as usize) / MAX_STANDALONE_REPLY_BYTES
        );
    }

    #[test]
    fn header_custom_standalone_reply_budget_is_per_source() {
        let server = custom_udp(
            serde_json::json!({"mode": "standalone",
                "client": [{"rand": 2}], "server": [{"rand": 2}]}),
            false,
        );
        let now = Instant::now();
        let p = peer(77);
        let mut replies = 0usize;
        for _ in 0..(STANDALONE_REPLY_SOURCE_BURST + 2) {
            let got = server.open_at(p, &[0, 0], now).unwrap();
            assert_eq!(got.payload, None);
            replies += usize::from(!got.replies.is_empty());
        }
        assert_eq!(replies, STANDALONE_REPLY_SOURCE_BURST as usize);
    }

    #[test]
    fn header_custom_standalone_reply_limit_is_bounded() {
        assert_eq!(standalone_reply_limit(1), 64);
        assert_eq!(standalone_reply_limit(32), 64);
        assert_eq!(standalone_reply_limit(100), 200);
        assert_eq!(standalone_reply_limit(4096), MAX_STANDALONE_REPLY_BYTES);
        assert!(check_standalone_reply(2, 64).is_ok());
        assert!(check_standalone_reply(2, 65).is_err());
        assert!(check_standalone_reply(4096, 4097).is_err());
    }

    #[test]
    fn header_custom_standalone_through_layers() {
        let cfg = serde_json::json!([
            {"type": "header-custom", "settings": {"mode": "standalone",
                "client": [{"type": "str", "packet": "HELLO"}],
                "server": [{"type": "str", "packet": "WORLD"}]}},
            {"type": "header-dtls"}
        ]);
        let client = compile(cfg.clone(), true).unwrap();
        let server = compile(cfg, false).unwrap();
        let p = peer(9);
        let (first, wire) = client.seal(p, b"payload").unwrap();
        // The handshake goes through the layer below (dtls: 13 byte header).
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].len(), 13 + 5);
        assert!(first[0].ends_with(b"HELLO"));
        assert_eq!(wire.len(), 13 + 7);
        let got = server.open_with_replies(p, &first[0]).unwrap();
        assert_eq!(got.payload, None);
        assert_eq!(got.replies.len(), 1);
        assert!(got.replies[0].ends_with(b"WORLD"));
        // `open` alone drops a handshake.
        assert!(server.open(p, &first[0]).is_none());
        assert_eq!(server.open(p, &wire).unwrap(), b"payload");
        let done = client.open_with_replies(p, &got.replies[0]).unwrap();
        assert_eq!(done.payload, None);
        let (first, _) = client.seal(p, b"more").unwrap();
        assert!(first.is_empty());
    }

    #[test]
    fn header_custom_settings_modes_and_nulls() {
        let compile_hc = |settings: serde_json::Value| {
            UdpLayer::compile(&CRYPTO, "header-custom", &settings, true)
        };
        assert!(compile_hc(serde_json::json!({"mode": "bogus"})).is_err());
        for settings in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({"mode": null, "client": null, "server": null}),
            serde_json::json!({"mode": "prefix", "client": [], "server": null}),
            serde_json::json!({"mode": "standalone", "client": null}),
        ] {
            assert!(compile_hc(settings).unwrap().is_some());
        }
        // Empty lists add no header.
        let c = custom_udp(serde_json::json!({}), true);
        assert_eq!(c.seal(peer(1), b"x").unwrap(), b"x");
        assert_eq!(c.open(peer(1), b"x").unwrap(), b"x");
        // Item validation as Go's Build: unknown variable, two kinds.
        assert!(compile_hc(serde_json::json!({"client": [{"reuse": "nope"}]})).is_err());
        assert!(compile_hc(serde_json::json!({"client": [{"rand": 1, "reuse": "a"}]})).is_err());
        assert!(
            compile_hc(serde_json::json!({"client": [{"rand": 1, "randRange": "0-300"}]})).is_err()
        );
    }

    #[test]
    fn header_custom_state_is_bounded() {
        let (client, server) = pair(serde_json::json!({
            "client": [{"rand": 2, "capture": "id"}],
            "server": [{"reuse": "id"}]
        }));
        let now = Instant::now();
        for i in 0..(MAX_STATE_ENTRIES as u32 + 500) {
            let p: SocketAddr = format!("10.{}.{}.1:{}", (i >> 8) & 255, i & 255, 1000 + i % 50)
                .parse()
                .unwrap();
            let up = client.seal_at(p, b"x", now).unwrap().wire;
            server.open_at(p, &up, now).unwrap();
            assert!(server.state_len() <= MAX_STATE_ENTRIES);
        }
        assert_eq!(server.state_len(), MAX_STATE_ENTRIES);

        let (sc, _) = pair(serde_json::json!({"mode": "standalone",
            "client": [{"rand": 2}], "server": [{"rand": 2}]}));
        for i in 0..(MAX_STATE_ENTRIES as u32 + 500) {
            let p: SocketAddr = format!("10.{}.{}.2:9", (i >> 8) & 255, i & 255)
                .parse()
                .unwrap();
            sc.seal_at(p, b"x", now).unwrap();
            assert!(sc.lock().pending.len() <= MAX_STATE_ENTRIES);
        }
    }

    #[test]
    fn header_custom_clones_isolate_capture_reuse_per_socket() {
        let cfg = serde_json::json!({
            "client": [{"type": "hex", "packet": "cafe"}, {"rand": 16, "capture": "sid"}],
            "server": [{"reuse": "sid"}]
        });
        let template = custom_udp(cfg.clone(), true);
        let server = custom_udp(cfg, false);
        let a = template.clone();
        let b = template.clone();
        let now = Instant::now();
        // Both wrapped client sockets dial the same server address, as two QUIC
        // endpoints of one outbound do. The server sees distinct source ports.
        let target = peer(90);
        let source_a = peer(1001);
        let source_b = peer(1002);

        let wire_a = a.seal_at(target, b"A", now).unwrap().wire;
        let wire_b = b.seal_at(target, b"B", now).unwrap().wire;
        assert_eq!(wire_a.len(), 2 + 16 + 1);
        assert_eq!(&wire_a[..2], [0xca, 0xfe]);
        assert_eq!(&wire_b[..2], [0xca, 0xfe]);
        assert_eq!(&wire_a[18..], b"A");
        assert_eq!(&wire_b[18..], b"B");
        assert_ne!(wire_a[2..18], wire_b[2..18]);

        // The listener keeps per-peer state within its one socket.
        assert_eq!(
            server.open_at(source_a, &wire_a, now).unwrap().payload,
            Some(b"A".to_vec())
        );
        assert_eq!(
            server.open_at(source_b, &wire_b, now).unwrap().payload,
            Some(b"B".to_vec())
        );
        let reply_a = server.seal_at(source_a, b"ra", now).unwrap().wire;
        let reply_b = server.seal_at(source_b, b"rb", now).unwrap().wire;

        // Socket B's capture must not replace the variable socket A needs to
        // accept the server's reply, even though both use the same peer key.
        assert_eq!(
            a.open_at(target, &reply_a, now).unwrap().payload,
            Some(b"ra".to_vec()),
            "socket A lost its captured variable to socket B"
        );
        assert_eq!(
            b.open_at(target, &reply_b, now).unwrap().payload,
            Some(b"rb".to_vec())
        );
        // A fresh clone starts empty instead of inheriting another socket's vars.
        assert!(template.clone().open_at(target, &reply_a, now).is_err());
    }

    #[test]
    fn header_custom_clones_isolate_standalone_pending_handshakes() {
        let cfg = serde_json::json!({
            "mode": "standalone",
            "client": [{"type": "hex", "packet": "0102"}],
            "server": [{"type": "str", "packet": "OK"}]
        });
        let template = custom_udp(cfg, true);
        let a = template.clone();
        let b = template.clone();
        let target = peer(91);
        let now = Instant::now();

        let first_a = a.seal_at(target, b"A", now).unwrap();
        assert_eq!(first_a.before, vec![vec![1, 2]]);
        assert_eq!(first_a.wire, b"A");
        // A second standalone socket with its own pending handshake must send
        // its own request, not wait on socket A's request.
        let first_b = b.seal_at(target, b"B", now).unwrap();
        assert_eq!(first_b.before, vec![vec![1, 2]]);
        assert_eq!(first_b.wire, b"B");
        // Within one socket, the pending request still suppresses immediate
        // duplicates until the retry interval (or its reply) arrives.
        let duplicate = a
            .seal_at(target, b"again", now + Duration::from_millis(10))
            .unwrap();
        assert!(duplicate.before.is_empty());
        assert_eq!(duplicate.wire, b"again");

        let reply = b"OK";
        assert_eq!(a.open_at(target, reply, now).unwrap().payload, None);
        // A's reply completes only A's pending handshake.
        let for_b = b.open_at(target, reply, now).unwrap();
        assert_eq!(for_b.payload, None);
        let c = template.clone();
        assert_eq!(
            c.open_at(target, reply, now).unwrap().payload,
            Some(reply.to_vec())
        );
    }

    #[test]
    fn header_custom_standalone_reply_budget_is_shared_across_socket_clones() {
        let server = custom_udp(
            serde_json::json!({"mode": "standalone", "client": [{"rand": 2}], "server": [{"rand": 2}]}),
            false,
        );
        // The functional state is per socket; the anti-reflection limiter is
        // per compiled mask so extra wrapped sockets cannot multiply replies.
        let sockets = [server.clone(), server.clone()];
        let now = Instant::now();
        let mut replies = 0usize;
        for i in 0..(STANDALONE_REPLY_BURST_COUNT as usize + 20) {
            let p: SocketAddr = format!("198.51.100.{}:{}", i % 200 + 1, 2000 + i)
                .parse()
                .unwrap();
            let got = sockets[i % sockets.len()].open_at(p, &[0, 0], now).unwrap();
            assert_eq!(got.payload, None);
            replies += usize::from(!got.replies.is_empty());
        }
        assert_eq!(replies, STANDALONE_REPLY_BURST_COUNT as usize);
    }

    #[test]
    fn header_custom_survives_hostile_datagrams() {
        let items = serde_json::json!({
            "client": [{"type": "hex", "packet": "ca"}, {"rand": 3, "capture": "a"},
                {"transform": {"op": "slice", "args": [{"reuse": "a"}, {"u64": 1}, {"u64": 2}]}}],
            "server": [{"reuse": "a"}, {"transform": {"op": "pad", "args": [{"reuse": "a"}, {"u64": 5}, {"bytes": [1]}]}}]
        });
        let mut standalone = items.clone();
        standalone["mode"] = "standalone".into();
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for cfg in [items, standalone] {
            for is_client in [true, false] {
                let hc = custom_udp(cfg.clone(), is_client);
                for len in (0..40).chain([1500, 4096, 65_535]) {
                    let data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                    let _ = hc.open(peer(1 + (len % 7) as u16), &data);
                    let _ = hc.seal_datagrams(peer(1), &data);
                }
                for data in [
                    &[0xca][..],
                    &[0xca, 1, 2, 3, 2, 3],
                    &[0xca, 1, 2, 3, 2, 3, 9],
                ] {
                    let _ = hc.open_datagram(peer(2), data);
                }
            }
        }
    }

    #[test]
    fn header_custom_udp_drops_packets_exceeding_buf_len() {
        let cfg = serde_json::json!({
            "client": [{"type": "hex", "packet": "deadbeef"}],
            "server": [{"type": "hex", "packet": "cafebabe"}]
        });
        let hc = custom_udp(cfg, true);
        let mut buf = [0xaa_u8; 8];
        // Header (4 bytes) + payload (4 bytes) == buf.len() (8) -> fits.
        let n = hc.seal_into(peer(1), b"1234", &mut buf).unwrap();
        assert_eq!(n, 8);
        assert_eq!(&buf[..n], b"\xde\xad\xbe\xef1234");

        // Header (4 bytes) + payload (5 bytes) > buf.len() (8) -> dropped, returns 0, never exceeds buf.len().
        buf.fill(0x55);
        let n = hc.seal_into(peer(1), b"12345", &mut buf).unwrap();
        assert_eq!(n, 0);
        assert_eq!(buf, [0x55_u8; 8]);

        // Oversized UDP datagram (> u16::MAX) is rejected by seal().
        let huge = vec![0u8; usize::from(u16::MAX)];
        assert!(hc.seal(peer(1), &huge).is_err());
    }

    #[test]
    fn header_custom_stateless_fast_path_skips_state_and_matches_wire() {
        let (mut client, server) = pair(serde_json::json!({
            "client": [
                {"type": "hex", "packet": "cafebabe"},
                {"rand": 2, "randRange": 0x42},
                {"transform": {"op": "be16", "args": [{"metadata": "remote_port"}]}}
            ],
            "server": [
                {"type": "str", "packet": "OK"},
                {"rand": 3}
            ]
        }));
        assert!(!client.uses_vars && !server.uses_vars);
        let p: SocketAddr = "203.0.113.9:4433".parse().unwrap();
        client.set_local_addr(Some("10.0.0.1:1234".parse().unwrap()));

        // seal + seal_in_place + seal_into produce identical prefix bytes without touching state.
        let sealed = client.seal(p, b"hello").unwrap();
        assert_eq!(
            sealed,
            [0xca, 0xfe, 0xba, 0xbe, 0x42, 0x42, 0x11, 0x51, b'h', b'e', b'l', b'l', b'o']
        );
        let mut in_place = b"hello".to_vec();
        let before = client.seal_in_place(p, &mut in_place).unwrap();
        assert!(before.is_empty());
        assert_eq!(in_place, sealed);
        let mut dst = [0u8; 32];
        let n = client.seal_into(p, b"hello", &mut dst).unwrap();
        assert_eq!(&dst[..n], &sealed[..]);
        assert_eq!(client.state_len(), 0);

        // Server-side open + open_in_place bypass state store for static+rand prefix.
        let (c2, s2) = pair(serde_json::json!({
            "client": [{"type": "hex", "packet": "cafebabe"}, {"rand": 2, "randRange": 0x42}],
            "server": [{"type": "str", "packet": "OK"}, {"rand": 3}]
        }));
        assert!(!c2.uses_vars && !s2.uses_vars);
        let wire = c2.seal(p, b"world").unwrap();
        assert_eq!(s2.open(p, &wire).unwrap(), b"world");
        let mut open_buf = wire.clone();
        let (has_payload, replies) = s2.open_in_place(p, &mut open_buf).unwrap();
        assert!(has_payload && replies.is_empty());
        assert_eq!(open_buf, b"world");
        assert_eq!(s2.state_len(), 0);
        // Mismatch still rejected cleanly.
        assert!(s2.open(p, b"deadbeef00world").is_err());
        let mut bad = b"deadbeef00world".to_vec();
        assert!(s2.open_in_place(p, &mut bad).is_err());
    }

    #[test]
    fn udp_noise_in_place_refresh_throttles_order_pushes_and_preserves_lru() {
        let n = match UdpLayer::compile(
            &CRYPTO,
            "noise",
            &serde_json::json!({"reset": "10-10", "noise": [{"type": "str", "packet": "N"}]}),
            true,
        )
        .unwrap()
        .unwrap()
        {
            UdpLayer::Noise(n) => n,
            _ => unreachable!(),
        };
        let p = peer(11);
        let t0 = Instant::now();
        let mut rng = |b: &mut [u8]| b.fill(0);
        assert_eq!(n.take_at_lazy(p, || t0, || 0, &mut rng).len(), 1);
        assert_eq!(n.peer_next_reset.read().unwrap().order.len(), 1);

        // 200 packets within 500 ms update in place without pushing to `order`.
        for ms in 1..=200u64 {
            let t = t0 + Duration::from_millis(ms * 2);
            assert!(n.take_at_lazy(p, || t, || 0, &mut rng).is_empty());
        }
        assert_eq!(n.peer_next_reset.read().unwrap().order.len(), 1);

        // Once >= 1 s has elapsed, `order` is refreshed for LRU recency.
        let t1 = t0 + Duration::from_millis(1200);
        assert!(n.take_at_lazy(p, || t1, || 0, &mut rng).is_empty());
        assert_eq!(n.peer_next_reset.read().unwrap().order.len(), 2);

        // Idle reset still fires 10 s after the last activity (`t1`).
        assert!(n
            .take_at_lazy(p, || t1 + Duration::from_secs(9), || 0, &mut rng)
            .is_empty());
        assert_eq!(
            n.take_at_lazy(p, || t1 + Duration::from_secs(20), || 0, &mut rng)
                .len(),
            1
        );
    }

    #[test]
    fn xorfwd_xorbkd_and_icmp_checksum_match_reference_across_all_lengths() {
        let ref_xorfwd = |x: &mut [u8]| {
            for i in 4..x.len() {
                x[i] ^= x[i - 4];
            }
        };
        let ref_xorbkd = |x: &mut [u8]| {
            for i in (4..x.len()).rev() {
                x[i] ^= x[i - 4];
            }
        };
        let ref_icmp_csum = |data: &[u8]| -> u16 {
            let mut sum = 0u32;
            let (pairs, rest) = data.as_chunks::<2>();
            for pair in pairs {
                sum += u32::from(u16::from_be_bytes(*pair));
            }
            if let Some(&rem) = rest.first() {
                sum += u32::from(rem) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        };

        for len in (0..=80usize).chain([127, 128, 129, 1400, 1403, 4097]) {
            let orig: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(131)) ^ (i >> 3) ^ 0x5a) as u8)
                .collect();

            let mut fwd = orig.clone();
            let mut fwd_ref = orig.clone();
            xorfwd(&mut fwd);
            ref_xorfwd(&mut fwd_ref);
            assert_eq!(fwd, fwd_ref, "xorfwd mismatch at len={len}");

            let mut bkd = fwd.clone();
            let mut bkd_ref = fwd.clone();
            xorbkd(&mut bkd);
            ref_xorbkd(&mut bkd_ref);
            assert_eq!(bkd, bkd_ref, "xorbkd mismatch at len={len}");
            assert_eq!(bkd, orig, "roundtrip mismatch at len={len}");

            assert_eq!(
                icmp_checksum(&orig),
                ref_icmp_csum(&orig),
                "icmp_checksum mismatch at len={len}"
            );
        }
    }
}
