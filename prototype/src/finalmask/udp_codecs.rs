//! UDP mask codecs for Xray 26.11.9 `finalmask.udp[]`:
//! - `mkcp-original` (FNV-1a 32-bit auth + length + 4-byte XOR cascade)
//! - `mkcp-aes128gcm` (SHA-256 -> AES-128-GCM per-packet AEAD)
//! - `header-srtp`, `header-utp`, `header-wechat`, `header-dtls`, `header-wireguard`, `header-dns`
//!   (and `mkcp-legacy` dispatcher)
//! - `header-custom` (UDP prefix/standalone with capture/reuse per-peer state)
//! - `noise` (UDP noise packet injection with per-peer reset interval)
//! - `xdns` (DNS query/response tunnel encapsulation with base32 subdomain & TXT/A/AAAA/CNAME RRs)
//! - `xicmp` (ICMPv4 Echo Request/Reply encapsulation with RFC 1071 checksum & 8-byte client ID)

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand as lc_rand;
use serde::Deserialize;

use crate::finalmask::{fill_random_bytes, parse_packet_bytes};
use crate::xhttp_config::Range;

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
    ensure!(plain.len() <= u16::MAX as usize, "mkcp-original payload too large");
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
    key: Arc<LessSafeKey>,
}

impl MkcpAes128Gcm {
    pub fn new(password: &str) -> Result<Self> {
        let h = digest(&SHA256, password.as_bytes());
        let unbound = UnboundKey::new(&AES_128_GCM, &h.as_ref()[..16])
            .map_err(|_| anyhow::anyhow!("mkcp-aes128gcm key init failed"))?;
        Ok(Self {
            key: Arc::new(LessSafeKey::new(unbound)),
        })
    }

    pub fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; 12];
        lc_rand::fill(&mut nonce_bytes).map_err(|_| anyhow::anyhow!("rng failed"))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut out = Vec::with_capacity(12 + plain.len() + 16);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(plain);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut out[12..])
            .map_err(|_| anyhow::anyhow!("mkcp-aes128gcm seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    pub fn open(&self, wire: &[u8]) -> Result<Vec<u8>> {
        ensure!(wire.len() >= 12 + 16, "mkcp-aes128gcm packet too short");
        let nonce_bytes: [u8; 12] = wire[..12].try_into().unwrap();
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = wire[12..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| anyhow::anyhow!("mkcp-aes128gcm open failed"))?;
        Ok(plain.to_vec())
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

    pub fn dns(domain: &str) -> Result<Self> {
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
        Ok(Self::Dns { template: tpl })
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Srtp { .. } | Self::Utp { .. } | Self::Wireguard => 4,
            Self::Wechat { .. } | Self::Dtls { .. } => 13,
            Self::Dns { template } => template.len(),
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
                let len = length
                    .try_update(Relaxed, Relaxed, |v| {
                        let mut next = v.wrapping_add(17);
                        if next > 100 {
                            next -= 50;
                        }
                        Some(next)
                    })
                    .unwrap_or(0);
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
            Self::Dns { template } => {
                out[..hlen].copy_from_slice(template);
                let mut txid = [0u8; 2];
                let _ = lc_rand::fill(&mut txid);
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
    pub _standalone: bool,
    state: Arc<Mutex<HashMap<SocketAddr, HashMap<String, Vec<u8>>>>>,
}

impl HeaderCustomUdp {
    pub fn from_settings(settings: HeaderCustomUdpSettings, is_client: bool) -> Result<Self> {
        let standalone = match settings.mode.as_str() {
            "" | "prefix" => false,
            "standalone" => true,
            other => bail!("unknown header-custom udp mode {other:?}"),
        };
        let convert = |raws: Vec<CustomUdpItemRaw>| -> Result<Vec<CustomUdpItem>> {
            raws.into_iter()
                .map(|raw| {
                    let static_bytes = parse_packet_bytes(&raw.kind, &raw.packet)?;
                    let (min_b, max_b) = match raw.rand_range {
                        Some(r) => {
                            ensure!(r.from <= 255 && r.to <= 255, "invalid randRange");
                            (r.from as u8, r.to as u8)
                        }
                        None => (0, 255),
                    };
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
            _standalone: standalone,
            state: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn seal(&self, peer: SocketAddr, plain: &[u8]) -> Result<Vec<u8>> {
        let items = if self.is_client {
            &self.client_items
        } else {
            &self.server_items
        };
        let mut map = self.state.lock().unwrap();
        let vars = map.entry(peer).or_default();
        let mut hdr = Vec::new();
        for item in items {
            let seg = if !item.static_bytes.is_empty() {
                item.static_bytes.clone()
            } else if !item.reuse.is_empty() {
                vars.get(&item.reuse)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("header-custom udp missing var {:?}", item.reuse))?
            } else {
                fill_random_bytes(item.rand_len, item.rand_byte_min, item.rand_byte_max)
            };
            if !item.capture.is_empty() {
                vars.insert(item.capture.clone(), seg.clone());
            }
            hdr.extend_from_slice(&seg);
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
        let vars = map.entry(peer).or_default();
        let mut offset = 0usize;
        for item in items {
            let len = if !item.static_bytes.is_empty() {
                item.static_bytes.len()
            } else if !item.reuse.is_empty() {
                vars.get(&item.reuse)
                    .map(Vec::len)
                    .ok_or_else(|| anyhow::anyhow!("header-custom udp missing var {:?}", item.reuse))?
            } else {
                item.rand_len
            };
            ensure!(wire.len() >= offset + len, "header-custom udp packet too short");
            let seg = &wire[offset..offset + len];
            if !item.static_bytes.is_empty() {
                ensure!(seg == item.static_bytes.as_slice(), "header-custom udp static mismatch");
            } else if !item.reuse.is_empty() {
                let expected = vars.get(&item.reuse).unwrap();
                ensure!(seg == expected.as_slice(), "header-custom udp reuse mismatch");
            }
            if !item.capture.is_empty() {
                vars.insert(item.capture.clone(), seg.to_vec());
            }
            offset += len;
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
    pub rand_len: Range,
    pub rand_byte_min: u8,
    pub rand_byte_max: u8,
    pub static_bytes: Vec<u8>,
    pub _delay: Range,
}

#[derive(Clone)]
pub struct UdpNoise {
    pub items: Vec<UdpNoiseItem>,
    pub reset: Range,
    peer_next_reset: Arc<Mutex<HashMap<SocketAddr, Instant>>>,
}

impl UdpNoise {
    pub fn from_settings(settings: UdpNoiseSettings) -> Result<Self> {
        let mut items = Vec::with_capacity(settings.noise.len());
        for raw in settings.noise {
            let static_bytes = parse_packet_bytes(&raw.kind, &raw.packet)?;
            ensure!(
                static_bytes.is_empty() || raw.rand.to == 0,
                "udp noise item cannot set both packet and rand"
            );
            let (min_b, max_b) = match raw.rand_range {
                Some(r) => {
                    ensure!(r.from <= 255 && r.to <= 255, "invalid udp noise randRange");
                    (r.from as u8, r.to as u8)
                }
                None => (0, 255),
            };
            items.push(UdpNoiseItem {
                rand_len: raw.rand,
                rand_byte_min: min_b,
                rand_byte_max: max_b,
                static_bytes,
                _delay: raw.delay,
            });
        }
        Ok(Self {
            items,
            reset: settings.reset,
            peer_next_reset: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Returns noise packets to emit before sending a real packet to `peer`, if due.
    pub fn take_noise_packets(&self, peer: SocketAddr) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let mut map = self.peer_next_reset.lock().unwrap();
        let due = match map.get(&peer) {
            None => true,
            Some(&deadline) => self.reset.to > 0 && now >= deadline,
        };
        let next_secs = if self.reset.to > 0 {
            self.reset.random() as u64
        } else {
            3600 * 24 * 365
        };
        map.insert(peer, now + Duration::from_secs(next_secs));
        drop(map);

        if !due {
            return Vec::new();
        }
        self.items
            .iter()
            .filter_map(|item| {
                let bytes = if !item.static_bytes.is_empty() {
                    item.static_bytes.clone()
                } else {
                    fill_random_bytes(
                        item.rand_len.random(),
                        item.rand_byte_min,
                        item.rand_byte_max,
                    )
                };
                if bytes.is_empty() { None } else { Some(bytes) }
            })
            .collect()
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
    /// Server remembers the last `(txid, qname_wire, qtype)` per peer to build matching DNS responses.
    last_query: Arc<Mutex<HashMap<SocketAddr, (u16, Vec<u8>, u16)>>>,
}

impl XdnsCodec {
    pub fn from_settings(settings: XdnsSettings, is_client: bool) -> Result<Self> {
        ensure!(
            (0..=3).contains(&settings.extra_poll),
            "xdns extraPoll must be in 0..=3"
        );
        let first = settings
            .domains
            .first()
            .ok_or_else(|| anyhow::anyhow!("xdns requires at least one domain"))?;
        let name = first
            .names
            .first()
            .ok_or_else(|| anyhow::anyhow!("xdns domain requires at least one name"))?;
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
            last_query: Arc::new(Mutex::new(HashMap::new())),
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
            let _ = lc_rand::fill(&mut txid);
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
                ensure!(
                    got.eq_ignore_ascii_case(exp),
                    "xdns query domain mismatch"
                );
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
    peer_echo: Arc<Mutex<HashMap<SocketAddr, (u16, u16, [u8; 8])>>>,
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

impl XicmpCodec {
    pub fn from_settings(settings: XicmpSettings, is_client: bool) -> Result<Self> {
        for ip in &settings.ips {
            ip.parse::<std::net::IpAddr>()
                .with_context(|| format!("invalid xicmp ip {ip:?}"))?;
        }
        let mut client_id = [0u8; 8];
        let _ = lc_rand::fill(&mut client_id);
        let mut id_bytes = [0u8; 2];
        let _ = lc_rand::fill(&mut id_bytes);
        Ok(Self {
            is_client,
            client_id,
            id: u16::from_be_bytes(id_bytes),
            seq: Arc::new(AtomicU16::new(1)),
            peer_echo: Arc::new(Mutex::new(HashMap::new())),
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
