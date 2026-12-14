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

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::noise_exp::NoiseExp;
use super::realm::RealmConfig;
use super::sudoku::SudokuConfig;
use super::xmc::XmcConfig;
use super::{
    byte_range, fill_random_bytes, parse_packet_bytes, Aead, CryptoRef, Error, FilterMask, Range,
    Result,
};

const PER_PEER_MAX_ENTRIES: usize = 4096;
const PER_PEER_IDLE_TTL: Duration = Duration::from_secs(120);

/// Bounded per-peer state map with idle TTL eviction and hard capacity cap.
struct BoundedPeerMap<T> {
    entries: HashMap<SocketAddr, (Instant, T)>,
    max_entries: usize,
    idle_ttl: Duration,
}

impl<T> BoundedPeerMap<T> {
    fn new() -> Self {
        Self::with_limits(PER_PEER_MAX_ENTRIES, PER_PEER_IDLE_TTL)
    }

    fn with_limits(max_entries: usize, idle_ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            idle_ttl,
        }
    }

    fn evict_if_needed(&mut self, peer: &SocketAddr, now: Instant) {
        if self.entries.contains_key(peer) || self.entries.len() < self.max_entries {
            return;
        }
        self.entries
            .retain(|_, (ts, _)| now.saturating_duration_since(*ts) < self.idle_ttl);
        while self.entries.len() >= self.max_entries {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn get(&self, peer: &SocketAddr) -> Option<&T> {
        self.entries.get(peer).map(|(_, v)| v)
    }

    fn insert(&mut self, peer: SocketAddr, val: T) {
        let now = Instant::now();
        self.evict_if_needed(&peer, now);
        self.entries.insert(peer, (now, val));
    }

    fn get_or_insert_with(&mut self, peer: SocketAddr, f: impl FnOnce() -> T) -> &mut T {
        let now = Instant::now();
        self.evict_if_needed(&peer, now);
        let entry = self.entries.entry(peer).or_insert_with(|| (now, f()));
        entry.0 = now;
        &mut entry.1
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// State a codec keeps per peer address.
type PerPeer<T> = Arc<Mutex<BoundedPeerMap<T>>>;

// ---------------------------------------------------------------------------
// 1. mkcp-original (FNV-1a 32-bit + u16 length + 4-byte XOR cascade)
// ---------------------------------------------------------------------------

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 2_166_136_261;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16_777_619);
    }
    hash
}

fn xorfwd(x: &mut [u8]) {
    for i in 4..x.len() {
        x[i] ^= x[i - 4];
    }
}

fn xorbkd(x: &mut [u8]) {
    for i in (4..x.len()).rev() {
        x[i] ^= x[i - 4];
    }
}

pub fn mkcp_original_seal(plain: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        plain.len() <= u16::MAX as usize,
        "mkcp-original payload too large"
    );
    let orig_len = 6 + plain.len();
    let pad = (4 - (orig_len % 4)) % 4;
    let mut buf = Vec::with_capacity(orig_len + pad);
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&(plain.len() as u16).to_be_bytes());
    buf.extend_from_slice(plain);

    let auth = fnv1a_32(&buf[4..]);
    buf[..4].copy_from_slice(&auth.to_be_bytes());

    if pad > 0 {
        buf.resize(orig_len + pad, 0);
    }
    xorfwd(&mut buf);
    buf.truncate(orig_len);
    Ok(buf)
}

pub fn mkcp_original_open(wire: &[u8]) -> Result<Vec<u8>> {
    ensure!(wire.len() >= 6, "mkcp-original packet too short");
    let orig_len = wire.len();
    let pad = (4 - (orig_len % 4)) % 4;
    let mut buf = Vec::with_capacity(orig_len + pad);
    buf.extend_from_slice(wire);
    if pad > 0 {
        buf.resize(orig_len + pad, 0);
    }
    xorbkd(&mut buf);
    buf.truncate(orig_len);

    let expected = u32::from_be_bytes(buf[..4].try_into().unwrap());
    let actual = fnv1a_32(&buf[4..]);
    ensure!(expected == actual, "mkcp-original invalid auth");

    let len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    ensure!(buf.len() - 6 == len, "mkcp-original invalid length");
    Ok(buf[6..].to_vec())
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
        let mut nonce = [0u8; 12];
        self.crypto.fill(&mut nonce);
        let mut body = plain.to_vec();
        self.key.seal(&nonce, &mut body);
        let mut out = Vec::with_capacity(12 + body.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn open(&self, wire: &[u8]) -> Result<Vec<u8>> {
        ensure!(wire.len() >= 12 + 16, "mkcp-aes128gcm packet too short");
        let nonce: [u8; 12] = wire[..12].try_into().unwrap();
        let mut buf = wire[12..].to_vec();
        ensure!(
            self.key.open(&nonce, &mut buf),
            "mkcp-aes128gcm open failed"
        );
        Ok(buf)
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

    pub fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let hlen = self.size();
        let mut out = vec![0u8; hlen + plain.len()];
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
                out[..hlen].copy_from_slice(template);
                let mut txid = [0u8; 2];
                crypto.fill(&mut txid);
                out[0..2].copy_from_slice(&txid);
            }
        }
        out[hlen..].copy_from_slice(plain);
        out
    }

    pub fn open(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let hlen = self.size();
        ensure!(wire.len() >= hlen, "mkcp header packet too short");
        Ok(wire[hlen..].to_vec())
    }
}

// ---------------------------------------------------------------------------
// 4. header-custom (UDP prefix / standalone with capture / reuse)
// ---------------------------------------------------------------------------

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderCustomUdpSettings {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub client: Vec<CustomUdpItemRaw>,
    #[serde(default)]
    pub server: Vec<CustomUdpItemRaw>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomUdpItemRaw {
    #[serde(default)]
    pub rand: usize,
    #[serde(default)]
    pub rand_range: Option<Range>,
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub packet: serde_json::Value,
    #[serde(default)]
    pub capture: String,
    #[serde(default)]
    pub reuse: String,
}

#[derive(Clone, Debug)]
pub struct CustomUdpItem {
    pub rand_len: usize,
    pub rand_byte_min: u8,
    pub rand_byte_max: u8,
    pub static_bytes: Vec<u8>,
    pub capture: String,
    pub reuse: String,
}

#[derive(Clone)]
pub struct HeaderCustomUdp {
    pub client_items: Vec<CustomUdpItem>,
    pub server_items: Vec<CustomUdpItem>,
    pub is_client: bool,
    pub standalone: bool,
    state: PerPeer<HashMap<String, Vec<u8>>>,
    crypto: CryptoRef,
}

impl HeaderCustomUdp {
    pub fn from_settings(
        c: CryptoRef,
        settings: HeaderCustomUdpSettings,
        is_client: bool,
    ) -> Result<Self> {
        let standalone = match settings.mode.as_str() {
            "" | "prefix" => false,
            "standalone" => true,
            other => bail!("unknown header-custom udp mode {other:?}"),
        };
        let convert = |raws: Vec<CustomUdpItemRaw>| -> Result<Vec<CustomUdpItem>> {
            raws.into_iter()
                .map(|raw| {
                    let static_bytes = parse_packet_bytes(&raw.kind, &raw.packet)?;
                    let (min_b, max_b) = byte_range(raw.rand_range, "header-custom")?;
                    Ok(CustomUdpItem {
                        rand_len: raw.rand,
                        rand_byte_min: min_b,
                        rand_byte_max: max_b,
                        static_bytes,
                        capture: raw.capture,
                        reuse: raw.reuse,
                    })
                })
                .collect()
        };
        Ok(Self {
            client_items: convert(settings.client)?,
            server_items: convert(settings.server)?,
            is_client,
            standalone,
            state: Arc::new(Mutex::new(BoundedPeerMap::new())),
            crypto: c,
        })
    }

    pub fn seal(&self, peer: SocketAddr, plain: &[u8]) -> Result<Vec<u8>> {
        let items = if self.is_client {
            &self.client_items
        } else {
            &self.server_items
        };
        let mut map = self.state.lock().unwrap();
        let mut captures: HashMap<String, Vec<u8>> = HashMap::new();
        let mut hdr = Vec::new();
        for item in items {
            let seg = if !item.static_bytes.is_empty() {
                item.static_bytes.clone()
            } else if !item.reuse.is_empty() {
                captures
                    .get(&item.reuse)
                    .or_else(|| map.get(&peer).and_then(|vars| vars.get(&item.reuse)))
                    .cloned()
                    .ok_or_else(|| {
                        Error::new(format!("header-custom udp missing var {:?}", item.reuse))
                    })?
            } else {
                fill_random_bytes(
                    self.crypto,
                    item.rand_len,
                    item.rand_byte_min,
                    item.rand_byte_max,
                )
            };
            if !item.capture.is_empty() {
                captures.insert(item.capture.clone(), seg.clone());
            }
            hdr.extend_from_slice(&seg);
        }
        if !captures.is_empty() {
            map.get_or_insert_with(peer, HashMap::new).extend(captures);
        }
        drop(map);
        let mut out = Vec::with_capacity(hdr.len() + plain.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(plain);
        Ok(out)
    }

    pub fn open(&self, peer: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
        let items = if self.is_client {
            &self.server_items
        } else {
            &self.client_items
        };
        let mut map = self.state.lock().unwrap();
        let mut captures: HashMap<String, Vec<u8>> = HashMap::new();
        let mut offset = 0usize;
        for item in items {
            let expected_reuse = if !item.reuse.is_empty() {
                let v = captures
                    .get(&item.reuse)
                    .or_else(|| map.get(&peer).and_then(|vars| vars.get(&item.reuse)))
                    .ok_or_else(|| {
                        Error::new(format!("header-custom udp missing var {:?}", item.reuse))
                    })?;
                Some(v.as_slice())
            } else {
                None
            };
            let len = if !item.static_bytes.is_empty() {
                item.static_bytes.len()
            } else if let Some(exp) = expected_reuse {
                exp.len()
            } else {
                item.rand_len
            };
            ensure!(
                wire.len() >= offset + len,
                "header-custom udp packet too short"
            );
            let seg = &wire[offset..offset + len];
            if !item.static_bytes.is_empty() {
                ensure!(
                    seg == item.static_bytes.as_slice(),
                    "header-custom udp static mismatch"
                );
            } else if let Some(exp) = expected_reuse {
                ensure!(seg == exp, "header-custom udp reuse mismatch");
            }
            if !item.capture.is_empty() {
                captures.insert(item.capture.clone(), seg.to_vec());
            }
            offset += len;
        }
        if !captures.is_empty() {
            map.get_or_insert_with(peer, HashMap::new).extend(captures);
        }
        Ok(wire[offset..].to_vec())
    }
}

// ---------------------------------------------------------------------------
// 5. noise (UDP noise packet injection)
// ---------------------------------------------------------------------------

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

#[derive(Clone)]
pub struct UdpNoise {
    pub items: Vec<UdpNoiseItem>,
    pub reset: Range,
    peer_next_reset: PerPeer<Instant>,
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
            peer_next_reset: Arc::new(Mutex::new(BoundedPeerMap::new())),
            counter: Arc::new(AtomicU32::new(0)),
            crypto: c,
        })
    }

    /// Returns noise packets to emit before sending a real packet to `peer`, if due.
    pub fn take_noise_packets(&self, peer: SocketAddr) -> Vec<Vec<u8>> {
        self.take_noise_packets_delayed(peer)
            .into_iter()
            .map(|(packet, _)| packet)
            .collect()
    }

    /// Like [`Self::take_noise_packets`], with the pause Go sleeps after
    /// each packet (the item's `delay`, in milliseconds; zero when unset).
    /// Callers that ignore it only lose the spacing between packets.
    pub fn take_noise_packets_delayed(&self, peer: SocketAddr) -> Vec<(Vec<u8>, Duration)> {
        let c = self.crypto;
        self.take_at(peer, Instant::now(), unix_now(), &mut |b| c.fill(b))
    }

    /// The whole of [`Self::take_noise_packets_delayed`] with the clock and
    /// the random source passed in.
    fn take_at(
        &self,
        peer: SocketAddr,
        now: Instant,
        now_unix: u32,
        rng: &mut impl FnMut(&mut [u8]),
    ) -> Vec<(Vec<u8>, Duration)> {
        let mut map = self.peer_next_reset.lock().unwrap();
        let due = match map.get(&peer) {
            None => true,
            Some(&deadline) => self.reset.to > 0 && now >= deadline,
        };
        // Every send pushes the deadline out (Go: after the last write), so
        // `reset` is an idle time. Without one the noise goes out once.
        let next_secs = if self.reset.to > 0 {
            u64::from(pick(rng, self.reset))
        } else {
            3600 * 24 * 365
        };
        map.insert(peer, now + Duration::from_secs(next_secs));
        drop(map);

        if !due {
            return Vec::new();
        }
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

/// Go's `RandBytesBetween` mapping of random bytes into `lo..=hi`.
fn map_to_byte_range(buf: &mut [u8], min_b: u8, max_b: u8) {
    if min_b == 0 && max_b == 255 {
        return;
    }
    let lo = u16::from(min_b.min(max_b));
    let span = u16::from(min_b.max(max_b)) - lo + 1;
    for b in buf {
        *b = (lo + u16::from(*b) % span) as u8;
    }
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

fn base32_encode_lower(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 0x1f) as usize]);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize]);
    }
    out
}

fn base32_decode_ci(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &c in input {
        let val = match c {
            b'a'..=b'z' => c - b'a',
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => bail!("invalid base32 char {c}"),
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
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
    label_limit: usize,
    qtype: u16,
}

#[derive(Clone)]
pub struct XdnsCodec {
    domain: XdnsDomain,
    is_client: bool,
    crypto: CryptoRef,
    /// Server remembers the last `(txid, qname_wire, qtype)` per peer to build matching DNS responses.
    last_query: PerPeer<(u16, Vec<u8>, u16)>,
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

        Ok(Self {
            domain: XdnsDomain {
                suffix_labels,
                label_limit,
                qtype,
            },
            is_client,
            crypto: c,
            last_query: Arc::new(Mutex::new(BoundedPeerMap::new())),
        })
    }

    fn encode_qname(&self, data: &[u8]) -> Vec<u8> {
        let encoded = base32_encode_lower(data);
        let mut out = Vec::with_capacity(encoded.len() + 64);
        for chunk in encoded.chunks(self.domain.label_limit) {
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
        for label in &self.domain.suffix_labels {
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        }
        out.push(0);
        out
    }

    fn parse_qname(wire: &[u8], start: usize) -> Result<(Vec<Vec<u8>>, usize)> {
        let mut labels = Vec::new();
        let mut pos = start;
        loop {
            ensure!(pos < wire.len(), "truncated dns name");
            let len = wire[pos] as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            ensure!(len <= 63 && pos + len <= wire.len(), "invalid dns label");
            labels.push(wire[pos..pos + len].to_vec());
            pos += len;
        }
        Ok((labels, pos))
    }

    pub fn seal(&self, peer: SocketAddr, plain: &[u8]) -> Result<Vec<u8>> {
        if self.is_client {
            let mut txid = [0u8; 2];
            self.crypto.fill(&mut txid);
            let qname = self.encode_qname(plain);
            let mut pkt = Vec::with_capacity(12 + qname.len() + 4);
            pkt.extend_from_slice(&txid);
            pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(&qname);
            pkt.extend_from_slice(&self.domain.qtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes()); // Class IN
            Ok(pkt)
        } else {
            let (txid, qname, qtype) = self
                .last_query
                .lock()
                .unwrap()
                .get(&peer)
                .cloned()
                .unwrap_or_else(|| (0x1234, self.encode_qname(b"poll"), self.domain.qtype));
            let mut pkt = Vec::with_capacity(12 + qname.len() + 4 + plain.len() + 32);
            pkt.extend_from_slice(&txid.to_be_bytes());
            pkt.extend_from_slice(&[0x84, 0x00]); // Response, Authoritative, NoError
            pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
                                                        // Encode payload in TXT RDATA chunks (matching xdns/resp.go TypeTXT)
            let chunks: Vec<&[u8]> = if plain.is_empty() {
                vec![&[][..]]
            } else {
                plain.chunks(255).collect()
            };
            pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
            pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NSCOUNT, ARCOUNT
                                                              // Question section
            pkt.extend_from_slice(&qname);
            pkt.extend_from_slice(&qtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            // Answer RR: name pointer 0xc00c, TXT(16), IN(1), TTL=60
            pkt.extend_from_slice(&[0xc0, 0x0c]);
            pkt.extend_from_slice(&16u16.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&60u32.to_be_bytes());
            let rdata_len: usize = chunks.iter().map(|c| 1 + c.len()).sum();
            ensure!(rdata_len <= u16::MAX as usize, "xdns response too large");
            pkt.extend_from_slice(&(rdata_len as u16).to_be_bytes());
            for c in chunks {
                pkt.push(c.len() as u8);
                pkt.extend_from_slice(c);
            }
            Ok(pkt)
        }
    }

    pub fn open(&self, peer: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
        ensure!(wire.len() >= 12, "xdns packet too short");
        let txid = u16::from_be_bytes([wire[0], wire[1]]);
        let is_response = (wire[2] & 0x80) != 0;
        let (labels, after_qname) = Self::parse_qname(wire, 12)?;
        ensure!(wire.len() >= after_qname + 4, "xdns truncated question");
        let qtype = u16::from_be_bytes([wire[after_qname], wire[after_qname + 1]]);

        if !self.is_client {
            ensure!(!is_response, "xdns server expected DNS query");
            let suf_len = self.domain.suffix_labels.len();
            ensure!(labels.len() > suf_len, "xdns query missing subdomain data");
            for (got, exp) in labels[labels.len() - suf_len..]
                .iter()
                .zip(self.domain.suffix_labels.iter())
            {
                ensure!(got.eq_ignore_ascii_case(exp), "xdns query domain mismatch");
            }
            let mut b32 = Vec::new();
            for label in &labels[..labels.len() - suf_len] {
                b32.extend_from_slice(label);
            }
            self.last_query
                .lock()
                .unwrap()
                .insert(peer, (txid, wire[12..after_qname].to_vec(), qtype));
            base32_decode_ci(&b32)
        } else {
            ensure!(is_response, "xdns client expected DNS response");
            let ancount = u16::from_be_bytes([wire[6], wire[7]]);
            ensure!(ancount >= 1, "xdns response has no answers");
            let mut pos = after_qname + 4;
            let mut out = Vec::new();
            for _ in 0..ancount {
                ensure!(pos < wire.len(), "xdns truncated answer");
                // Skip name (compression pointer or labels)
                if (wire[pos] & 0xc0) == 0xc0 {
                    pos += 2;
                } else {
                    let (_, next) = Self::parse_qname(wire, pos)?;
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
            Ok(out)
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

fn icmp_checksum(data: &[u8]) -> u16 {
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
        let mut frame = Vec::with_capacity(16 + plain.len());
        frame.push(icmp_type);
        frame.push(0); // code
        frame.extend_from_slice(&[0, 0]); // checksum placeholder
        frame.extend_from_slice(&id.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&cid);
        frame.extend_from_slice(plain);
        let csum = icmp_checksum(&frame);
        frame[2..4].copy_from_slice(&csum.to_be_bytes());
        Ok(frame)
    }

    pub fn open(&self, peer: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
        ensure!(wire.len() >= 16, "xicmp packet too short");
        let expected_type = if self.is_client { 0u8 } else { 8u8 };
        ensure!(wire[0] == expected_type, "xicmp unexpected icmp type");
        ensure!(wire[1] == 0, "xicmp unexpected icmp code");
        ensure!(icmp_checksum(wire) == 0, "xicmp invalid checksum");
        let id = u16::from_be_bytes([wire[4], wire[5]]);
        let seq = u16::from_be_bytes([wire[6], wire[7]]);
        let cid: [u8; 8] = wire[8..16].try_into().unwrap();
        if self.is_client {
            ensure!(cid == self.client_id, "xicmp client_id mismatch");
        } else {
            self.peer_echo.lock().unwrap().insert(peer, (id, seq, cid));
        }
        Ok(wire[16..].to_vec())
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

    /// Encodes one datagram for `peer`. Returns the noise datagrams to send
    /// first (as they are, outside any obfuscation) and the datagram.
    pub fn seal(&self, peer: SocketAddr, payload: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
        let mut noise_out = Vec::new();
        let mut buf = payload.to_vec();
        for layer in &self.layers {
            match layer {
                UdpLayer::Filter(_) | UdpLayer::Realm(_) => {}
                UdpLayer::Noise(noise) => noise_out.extend(noise.take_noise_packets(peer)),
                UdpLayer::MkcpOriginal => buf = mkcp_original_seal(&buf)?,
                UdpLayer::MkcpAes128Gcm(aead) => buf = aead.seal(&buf)?,
                UdpLayer::MkcpHeader(hdr) => buf = hdr.seal(&buf),
                UdpLayer::HeaderCustom(custom) => buf = custom.seal(peer, &buf)?,
                UdpLayer::Sudoku(s) => buf = s.encode_udp(&buf),
                UdpLayer::Xdns(xdns) => buf = xdns.seal(peer, &buf)?,
                UdpLayer::Xicmp(xicmp) => buf = xicmp.seal(peer, &buf)?,
                UdpLayer::Xmc(xmc) => buf = xmc.encode_udp(&buf)?,
            }
        }
        Ok((noise_out, buf))
    }

    /// Whether `filter` lets datagrams from `ip` in.
    pub fn permits(&self, ip: std::net::IpAddr) -> bool {
        self.layers.iter().all(|layer| match layer {
            UdpLayer::Filter(f) => f.permits(ip),
            _ => true,
        })
    }

    /// Decodes one datagram from `peer` (already without `salamander`);
    /// `None` drops it: filtered, malformed, or a realm punch packet.
    pub fn open(&self, peer: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        if !self.permits(peer.ip()) {
            return None;
        }
        let mut buf = wire.to_vec();
        for layer in self.layers.iter().rev() {
            buf = match layer {
                UdpLayer::Filter(_) | UdpLayer::Noise(_) => buf,
                // Punch control packets are dropped; datagrams pass.
                UdpLayer::Realm(cfg) => {
                    if cfg.decode_udp_punch(&buf).is_some() {
                        return None;
                    }
                    buf
                }
                UdpLayer::MkcpOriginal => mkcp_original_open(&buf).ok()?,
                UdpLayer::MkcpAes128Gcm(aead) => aead.open(&buf).ok()?,
                UdpLayer::MkcpHeader(hdr) => hdr.open(&buf).ok()?,
                UdpLayer::HeaderCustom(custom) => custom.open(peer, &buf).ok()?,
                UdpLayer::Sudoku(s) => s.decode_udp(&buf).ok()?,
                UdpLayer::Xdns(xdns) => xdns.open(peer, &buf).ok()?,
                UdpLayer::Xicmp(xicmp) => xicmp.open(peer, &buf).ok()?,
                UdpLayer::Xmc(xmc) => xmc.decode_udp(&buf).ok()?,
            };
        }
        Some(buf)
    }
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

        let mut ttl_map = BoundedPeerMap::with_limits(2, Duration::ZERO);
        ttl_map.insert("127.0.0.1:1".parse().unwrap(), 1u8);
        ttl_map.insert("127.0.0.1:2".parse().unwrap(), 2u8);
        ttl_map.insert("127.0.0.1:3".parse().unwrap(), 3u8);
        assert_eq!(ttl_map.len(), 1);
        assert_eq!(ttl_map.get(&"127.0.0.1:3".parse().unwrap()), Some(&3u8));
    }

    #[test]
    fn header_custom_rejects_invalid_packet_without_storing_peer() {
        let settings: HeaderCustomUdpSettings = serde_json::from_value(serde_json::json!({
            "client": [{"type": "hex", "packet": "cafebabe"}, {"rand": 4, "capture": "sid"}],
            "server": [{"type": "str", "packet": "OK"}, {"reuse": "sid"}]
        }))
        .unwrap();
        let server = HeaderCustomUdp::from_settings(&CRYPTO, settings, false).unwrap();
        for port in 1..=10u16 {
            let peer: SocketAddr = format!("10.0.0.1:{port}").parse().unwrap();
            assert!(server.open(peer, b"deadbeef1234payload").is_err());
        }
        assert_eq!(server.state.lock().unwrap().len(), 0);
    }
}
