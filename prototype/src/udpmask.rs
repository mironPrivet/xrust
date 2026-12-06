//! Xray 26.11.9 `finalmask.udp` pipeline under QUIC / UDP transports:
//! - `salamander` (with optional `packetSize` Gecko handshake fragmentation)
//! - `udphop` (intervalLocal / intervalRemote / perConnRemote)
//! - `filter` (IP allowlist / blocklist)
//! - `mkcp-legacy`, `mkcp-original`, `mkcp-aes128gcm`
//! - `header-srtp`, `header-utp`, `header-wechat`, `header-dtls`, `header-wireguard`, `header-dns`
//! - `header-custom` (UDP prefix / standalone with per-peer capture & reuse)
//! - `noise` (UDP noise packet injection with per-peer reset)
//! - `sudoku` (4x4 Sudoku per-datagram obfuscation)
//! - `xdns` (DNS-tunnel UDP encapsulation)
//! - `xicmp` (ICMPv4 Echo-frame UDP encapsulation)
//! - `realm` (NAT punch packet filtering / codec)
//! - `xmc` (Minecraft AES-128-CFB8 + VarInt packet encapsulation)

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use serde::Deserialize;

use crate::finalmask::realm::{RealmConfig, RealmSettings};
use crate::finalmask::sudoku::{SudokuConfig, SudokuSettings};
use crate::finalmask::udp_codecs::{
    HeaderCustomUdp, HeaderCustomUdpSettings, MkcpAes128Gcm, MkcpHeader, UdpNoise,
    UdpNoiseSettings, XdnsCodec, XdnsSettings, XicmpCodec, XicmpSettings, mkcp_original_open,
    mkcp_original_seal,
};
use crate::finalmask::xmc::{XmcConfig, XmcSettings};
use crate::finalmask::{FilterMask, parse_ip_net};
use crate::xhttp_config::Range;

const SALT: usize = 8;
const GECKO_HEADER: usize = 5;
const REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const MAX_REASSEMBLY: usize = 4096;
const MAX_PER_SOURCE: usize = 8;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mask {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    settings: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SalamanderSettings {
    password: String,
    /// Present for gecko.
    #[serde(default)]
    packet_size: Range,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HopSettings {
    mode: String,
    #[serde(default)]
    interval: Range,
    #[serde(default, rename = "remoteIPs")]
    remote_ips: Vec<String>,
    #[serde(default, rename = "remotePorts")]
    remote_ports: serde_json::Value,
}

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

#[derive(Default, Deserialize)]
struct UdpFilterSettings {
    #[serde(default, rename = "blockedSourceIPs")]
    blocked_source_ips: Vec<String>,
    #[serde(default, rename = "allowedSourceIPs")]
    allowed_source_ips: Vec<String>,
}

#[derive(Clone)]
struct Obfs {
    /// BLAKE2b-256 with the password already taken in.
    keyed: Blake2b<U32>,
    /// Gecko pads handshake fragments to a length in this range.
    gecko: Option<(usize, usize)>,
}

#[derive(Clone)]
struct Hop {
    local: bool,
    remote: bool,
    interval: Range,
    ips: Vec<ipnet::IpNet>,
    ports: Vec<(u16, u16)>,
}

#[derive(Clone)]
enum UdpLayer {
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

#[derive(Clone, Default)]
pub struct UdpMask {
    obfs: Option<Obfs>,
    hop: Option<Hop>,
    layers: Vec<UdpLayer>,
}

/// "443,20000-50000", or a single number.
fn ports(value: &serde_json::Value) -> Result<Vec<(u16, u16)>> {
    let text = match value {
        serde_json::Value::Null => return Ok(Vec::new()),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => text.clone(),
        _ => bail!("invalid port list"),
    };
    text.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            let range: (u16, u16) = (first.trim().parse()?, last.trim().parse()?);
            ensure!(range.0 != 0 && range.0 <= range.1, "invalid port range");
            Ok(range)
        })
        .collect()
}

impl UdpMask {
    pub fn is_empty(&self) -> bool {
        self.obfs.is_none() && self.hop.is_none() && self.layers.is_empty()
    }

    pub fn compile(masks: &[Mask], client: bool) -> Result<Self> {
        let mut out = Self::default();
        for mask in masks {
            match mask.kind.as_str() {
                "salamander" => {
                    ensure!(
                        out.obfs.is_none(),
                        "duplicate salamander UDP obfuscation"
                    );
                    let settings: SalamanderSettings =
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported salamander settings")?;
                    ensure!(
                        settings.password.len() >= 4,
                        "salamander password under 4 bytes"
                    );
                    let size = settings.packet_size;
                    let gecko = if size.to > 0 {
                        ensure!(
                            size.from > 0 && size.from <= size.to && size.to <= 2048,
                            "gecko: invalid min/max packet size"
                        );
                        Some((size.from as usize, size.to as usize))
                    } else {
                        None
                    };
                    out.obfs = Some(Obfs {
                        keyed: Blake2b::new_with_prefix(settings.password.as_bytes()),
                        gecko,
                    });
                }
                "udphop" => {
                    ensure!(client, "udphop is for outbounds only");
                    ensure!(out.hop.is_none(), "duplicate udphop");
                    let settings: HopSettings = serde_json::from_value(mask.settings.clone())
                        .context("unsupported udphop settings")?;
                    let (mut local, mut remote, mut once) = (false, false, false);
                    for mode in settings.mode.split(',') {
                        match mode.to_ascii_lowercase().as_str() {
                            "intervallocal" => local = true,
                            "intervalremote" => remote = true,
                            "perconnremote" => once = true,
                            other => bail!("invalid udphop mode {other}"),
                        }
                    }
                    let mut interval = settings.interval;
                    if interval.from == 0 && interval.to == 0 {
                        interval = Range { from: 30, to: 30 };
                    }
                    ensure!(interval.from >= 5, "udphop interval must be at least 5");
                    let ips = settings
                        .remote_ips
                        .iter()
                        .map(|text| {
                            text.parse::<ipnet::IpNet>()
                                .or_else(|_| text.parse::<IpAddr>().map(ipnet::IpNet::from))
                        })
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .context("invalid udphop address")?;
                    ensure!(local || remote || once, "udphop without a mode");
                    // Without a remote mode the dialled address is kept.
                    let rewrite = remote || once;
                    out.hop = Some(Hop {
                        local,
                        remote,
                        interval,
                        ips: if rewrite { ips } else { Vec::new() },
                        ports: if rewrite {
                            ports(&settings.remote_ports)?
                        } else {
                            Vec::new()
                        },
                    });
                }
                "filter" => {
                    let settings: UdpFilterSettings = if mask.settings.is_null() {
                        UdpFilterSettings::default()
                    } else {
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported udp filter settings")?
                    };
                    let blocked = settings
                        .blocked_source_ips
                        .iter()
                        .map(|s| parse_ip_net(s))
                        .collect::<Result<Vec<_>>>()?;
                    let allowed = settings
                        .allowed_source_ips
                        .iter()
                        .map(|s| parse_ip_net(s))
                        .collect::<Result<Vec<_>>>()?;
                    out.layers
                        .push(UdpLayer::Filter(FilterMask { blocked, allowed }));
                }
                "mkcp-legacy" => {
                    let settings: MkcpLegacySettings = if mask.settings.is_null() {
                        MkcpLegacySettings::default()
                    } else {
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported mkcp-legacy settings")?
                    };
                    if settings.header.is_empty() {
                        if settings.value.is_empty() {
                            out.layers.push(UdpLayer::MkcpOriginal);
                        } else {
                            out.layers
                                .push(UdpLayer::MkcpAes128Gcm(MkcpAes128Gcm::new(&settings.value)?));
                        }
                    } else {
                        let hdr = match settings.header.to_ascii_lowercase().as_str() {
                            "dns" => MkcpHeader::dns(&settings.value)?,
                            "dtls" => MkcpHeader::dtls(),
                            "srtp" => MkcpHeader::srtp(),
                            "utp" => MkcpHeader::utp(),
                            "wechat" => MkcpHeader::wechat(),
                            "wireguard" => MkcpHeader::wireguard(),
                            other => bail!("invalid mkcp-legacy header {other:?}"),
                        };
                        out.layers.push(UdpLayer::MkcpHeader(hdr));
                    }
                }
                "mkcp-original" => {
                    out.layers.push(UdpLayer::MkcpOriginal);
                }
                "mkcp-aes128gcm" => {
                    let settings: MkcpAesSettings = if mask.settings.is_null() {
                        MkcpAesSettings::default()
                    } else {
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported mkcp-aes128gcm settings")?
                    };
                    out.layers
                        .push(UdpLayer::MkcpAes128Gcm(MkcpAes128Gcm::new(&settings.password)?));
                }
                "header-srtp" => out.layers.push(UdpLayer::MkcpHeader(MkcpHeader::srtp())),
                "header-utp" => out.layers.push(UdpLayer::MkcpHeader(MkcpHeader::utp())),
                "header-wechat" => out.layers.push(UdpLayer::MkcpHeader(MkcpHeader::wechat())),
                "header-dtls" => out.layers.push(UdpLayer::MkcpHeader(MkcpHeader::dtls())),
                "header-wireguard" => {
                    out.layers.push(UdpLayer::MkcpHeader(MkcpHeader::wireguard()));
                }
                "header-dns" => {
                    let settings: HeaderDnsSettings = if mask.settings.is_null() {
                        HeaderDnsSettings::default()
                    } else {
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported header-dns settings")?
                    };
                    out.layers
                        .push(UdpLayer::MkcpHeader(MkcpHeader::dns(&settings.domain)?));
                }
                "header-custom" => {
                    let settings: HeaderCustomUdpSettings = if mask.settings.is_null() {
                        HeaderCustomUdpSettings::default()
                    } else {
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported udp header-custom settings")?
                    };
                    out.layers
                        .push(UdpLayer::HeaderCustom(HeaderCustomUdp::from_settings(
                            settings, client,
                        )?));
                }
                "noise" => {
                    let settings: UdpNoiseSettings = if mask.settings.is_null() {
                        UdpNoiseSettings::default()
                    } else {
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported udp noise settings")?
                    };
                    out.layers
                        .push(UdpLayer::Noise(UdpNoise::from_settings(settings)?));
                }
                "sudoku" => {
                    let settings: SudokuSettings = if mask.settings.is_null() {
                        SudokuSettings::default()
                    } else {
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported udp sudoku settings")?
                    };
                    out.layers
                        .push(UdpLayer::Sudoku(SudokuConfig::from_settings(settings)?));
                }
                "xdns" => {
                    let settings: XdnsSettings = serde_json::from_value(mask.settings.clone())
                        .context("unsupported xdns settings")?;
                    out.layers
                        .push(UdpLayer::Xdns(XdnsCodec::from_settings(settings, client)?));
                }
                "xicmp" => {
                    let settings: XicmpSettings = if mask.settings.is_null() {
                        XicmpSettings::default()
                    } else {
                        serde_json::from_value(mask.settings.clone())
                            .context("unsupported xicmp settings")?
                    };
                    out.layers
                        .push(UdpLayer::Xicmp(XicmpCodec::from_settings(settings, client)?));
                }
                "realm" => {
                    let settings: RealmSettings = serde_json::from_value(mask.settings.clone())
                        .context("unsupported udp realm settings")?;
                    out.layers
                        .push(UdpLayer::Realm(RealmConfig::from_settings(settings)?));
                }
                "xmc" => {
                    let settings: XmcSettings = serde_json::from_value(mask.settings.clone())
                        .context("unsupported udp xmc settings")?;
                    out.layers
                        .push(UdpLayer::Xmc(XmcConfig::from_settings(settings, false)?));
                }
                other => bail!("unsupported UDP finalmask {other}"),
            }
        }
        Ok(out)
    }

    /// Encodes a single UDP payload through all configured layers (and `salamander` if present).
    /// Returns `(noise_packets_to_send_first, encoded_packet)`.
    pub fn seal_packet(&self, peer: SocketAddr, payload: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
        let mut noise_out = Vec::new();
        let mut buf = payload.to_vec();
        for layer in &self.layers {
            match layer {
                UdpLayer::Filter(_) | UdpLayer::Realm(_) => {}
                UdpLayer::Noise(noise) => {
                    noise_out.extend(noise.take_noise_packets(peer));
                }
                UdpLayer::MkcpOriginal => {
                    buf = mkcp_original_seal(&buf)?;
                }
                UdpLayer::MkcpAes128Gcm(aead) => {
                    buf = aead.seal(&buf)?;
                }
                UdpLayer::MkcpHeader(hdr) => {
                    buf = hdr.seal(&buf);
                }
                UdpLayer::HeaderCustom(custom) => {
                    buf = custom.seal(peer, &buf)?;
                }
                UdpLayer::Sudoku(s) => {
                    buf = s.encode_udp(&buf);
                }
                UdpLayer::Xdns(xdns) => {
                    buf = xdns.seal(peer, &buf)?;
                }
                UdpLayer::Xicmp(xicmp) => {
                    buf = xicmp.seal(peer, &buf)?;
                }
                UdpLayer::Xmc(xmc) => {
                    buf = xmc.encode_udp(&buf)?;
                }
            }
        }
        if let Some(obfs) = &self.obfs {
            let mut sealed = Vec::with_capacity(SALT + buf.len());
            obfs.seal(&buf, &mut sealed);
            buf = sealed;
        }
        Ok((noise_out, buf))
    }

    /// Decodes a single incoming UDP wire datagram through `salamander` and all configured layers
    /// in reverse order. Returns `None` if the packet should be dropped (filter / bad auth / punch).
    pub fn open_packet(&self, peer: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        for layer in &self.layers {
            if let UdpLayer::Filter(f) = layer
                && !f.permits(peer.ip())
            {
                return None;
            }
        }
        let mut buf = wire.to_vec();
        if let Some(obfs) = &self.obfs {
            let len = buf.len();
            let opened = obfs.open(&mut buf, 0, len, 0);
            if opened == 0 {
                return None;
            }
            buf.truncate(opened);
        }
        for layer in self.layers.iter().rev() {
            buf = match layer {
                UdpLayer::Filter(_) | UdpLayer::Noise(_) => buf,
                UdpLayer::Realm(cfg) => {
                    // Drop NAT punch control packets; pass application datagrams through.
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

    /// Puts the mask on `socket`. `peer` is the server a client dials, and
    /// `reopen` makes the sockets it hops to.
    pub fn wrap(
        &self,
        socket: std::net::UdpSocket,
        peer: Option<SocketAddr>,
        reopen: impl Fn() -> Result<std::net::UdpSocket> + Send + 'static,
    ) -> Result<Arc<dyn AsyncUdpSocket>> {
        let inner = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        if self.is_empty() {
            return Ok(inner);
        }
        let hop = self.hop.as_ref().zip(peer).map(|(hop, peer)| Hopping {
            peer,
            now: RwLock::new(hop.pick(peer)),
        });
        let masked = Arc::new(Masked {
            sockets: RwLock::new(Sockets {
                current: inner,
                previous: None,
            }),
            generation: AtomicU64::new(0),
            receiver: Mutex::new(None),
            obfs: self.obfs.clone(),
            hop,
            layers: self.layers.clone(),
            message: AtomicU8::new(0),
            reassembly: Mutex::default(),
            pending: Mutex::default(),
        });
        if let Some(hop) = self.hop.clone()
            && masked.hop.is_some()
        {
            let weak = Arc::downgrade(&masked);
            tokio::spawn(async move {
                loop {
                    let seconds = hop.interval.random().max(5) as u64;
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    let Some(masked) = weak.upgrade() else { break };
                    if let Err(error) = masked.hop(&hop, &reopen) {
                        eprintln!("udphop failed: {error:#}");
                    }
                }
            });
        }
        Ok(masked)
    }
}

fn random(bound: u64) -> u64 {
    let mut bytes = [0; 8];
    let _ = aws_lc_rs::rand::fill(&mut bytes);
    u64::from_ne_bytes(bytes) % bound.max(1)
}

impl Hop {
    /// The next destination; what is not listed stays as dialled.
    fn pick(&self, from: SocketAddr) -> SocketAddr {
        let mut to = from;
        if !self.ports.is_empty() {
            let total: u64 = self.ports.iter().map(|&(a, b)| u64::from(b - a) + 1).sum();
            let mut index = random(total);
            for &(first, last) in &self.ports {
                let size = u64::from(last - first) + 1;
                if index < size {
                    to.set_port(first + index as u16);
                    break;
                }
                index -= size;
            }
        }
        if !self.ips.is_empty() {
            let network = self.ips[random(self.ips.len() as u64) as usize];
            let address = match (network.network(), network.hostmask()) {
                (IpAddr::V4(base), IpAddr::V4(mask)) => {
                    let host = random(u64::from(u32::MAX) + 1) as u32 & u32::from(mask);
                    IpAddr::V4((u32::from(base) | host).into())
                }
                (IpAddr::V6(base), IpAddr::V6(mask)) => {
                    let mut bytes = [0; 16];
                    let _ = aws_lc_rs::rand::fill(&mut bytes);
                    let host = u128::from_ne_bytes(bytes) & u128::from(mask);
                    IpAddr::V6((u128::from(base) | host).into())
                }
                _ => network.addr(),
            };
            // The socket speaks one family only.
            if address.is_ipv4() == from.is_ipv4() {
                to.set_ip(address);
            }
        }
        to
    }
}

impl Obfs {
    fn xor(&self, salt: &[u8], data: &mut [u8]) {
        let mut hasher = self.keyed.clone();
        hasher.update(salt);
        let key: [u8; 32] = hasher.finalize().into();
        let mut chunks = data.chunks_exact_mut(32);
        for chunk in &mut chunks {
            for (byte, key) in chunk.iter_mut().zip(&key) {
                *byte ^= key;
            }
        }
        for (byte, key) in chunks.into_remainder().iter_mut().zip(&key) {
            *byte ^= key;
        }
    }

    /// Appends the salt and the obfuscated `packet`.
    fn seal(&self, packet: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        let mut salt = [0; SALT];
        let _ = aws_lc_rs::rand::fill(&mut salt);
        out.extend_from_slice(&salt);
        out.extend_from_slice(packet);
        self.xor(&salt, &mut out[start + SALT..]);
    }

    /// Recovers the packet in `buffer[at..at + length]` and moves it to `to`.
    fn open(&self, buffer: &mut [u8], at: usize, length: usize, to: usize) -> usize {
        if length <= SALT {
            return 0;
        }
        let mut salt = [0; SALT];
        salt.copy_from_slice(&buffer[at..at + SALT]);
        buffer.copy_within(at + SALT..at + length, to);
        self.xor(&salt, &mut buffer[to..to + length - SALT]);
        length - SALT
    }
}

/// The fragments of one gecko handshake packet.
struct Partial {
    chunks: Vec<Option<Vec<u8>>>,
    deadline: Instant,
}

#[derive(Default)]
struct Reassembly {
    packets: HashMap<(SocketAddr, u8), Partial>,
}

impl Reassembly {
    /// Takes one frame; the whole packet once its last fragment is in.
    fn push(&mut self, from: SocketAddr, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < GECKO_HEADER {
            return None;
        }
        let (id, index, total) = (frame[1], frame[2] >> 4, frame[2] & 0x0f);
        let padding = usize::from(u16::from_be_bytes([frame[3], frame[4]]));
        if !(2..=8).contains(&total) || index >= total {
            return None;
        }
        let data = frame.get(GECKO_HEADER + padding..)?;
        let key = (from, id);
        if !self.packets.contains_key(&key) {
            let now = Instant::now();
            self.packets.retain(|_, partial| partial.deadline > now);
            if self.packets.keys().filter(|key| key.0 == from).count() >= MAX_PER_SOURCE {
                return None;
            }
            if self.packets.len() >= MAX_REASSEMBLY {
                let oldest = self.packets.iter().min_by_key(|entry| entry.1.deadline)?;
                let oldest = *oldest.0;
                self.packets.remove(&oldest);
            }
            self.packets.insert(
                key,
                Partial {
                    chunks: vec![None; usize::from(total)],
                    deadline: now + REASSEMBLY_TTL,
                },
            );
        }
        let partial = self.packets.get_mut(&key)?;
        if partial.chunks.len() != usize::from(total) {
            return None;
        }
        let slot = &mut partial.chunks[usize::from(index)];
        if slot.is_some() {
            return None;
        }
        *slot = Some(data.to_vec());
        if partial.chunks.iter().any(Option::is_none) {
            return None;
        }
        let whole = self.packets.remove(&key)?;
        Some(whole.chunks.into_iter().flatten().flatten().collect())
    }
}

struct Sockets {
    current: Arc<dyn AsyncUdpSocket>,
    /// Still answered on until the next hop.
    previous: Option<Arc<dyn AsyncUdpSocket>>,
}

struct Hopping {
    /// The address quinn knows the server by.
    peer: SocketAddr,
    now: RwLock<SocketAddr>,
}

struct Masked {
    sockets: RwLock<Sockets>,
    /// Counts new sockets, so writability pollers follow.
    generation: AtomicU64,
    /// The task reading, to be woken when there is a new socket to read.
    receiver: Mutex<Option<Waker>>,
    obfs: Option<Obfs>,
    hop: Option<Hopping>,
    layers: Vec<UdpLayer>,
    message: AtomicU8,
    reassembly: Mutex<Reassembly>,
    /// Packets recovered but not yet handed to quinn.
    pending: Mutex<VecDeque<(Vec<u8>, RecvMeta)>>,
}

impl std::fmt::Debug for Masked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("masked UDP socket")
    }
}

impl Masked {
    fn mask_view(&self) -> UdpMask {
        UdpMask {
            obfs: self.obfs.clone(),
            hop: None,
            layers: self.layers.clone(),
        }
    }

    fn hop(&self, hop: &Hop, reopen: &impl Fn() -> Result<std::net::UdpSocket>) -> Result<()> {
        let Some(state) = &self.hop else {
            return Ok(());
        };
        if hop.remote {
            let mut now = state.now.write().unwrap();
            *now = hop.pick(*now);
        }
        if hop.local {
            let socket = quinn::TokioRuntime.wrap_udp_socket(reopen()?)?;
            let mut sockets = self.sockets.write().unwrap();
            sockets.previous = Some(std::mem::replace(&mut sockets.current, socket));
            drop(sockets);
            self.generation.fetch_add(1, Relaxed);
            if let Some(waker) = self.receiver.lock().unwrap().take() {
                waker.wake();
            }
        }
        Ok(())
    }

    fn send_gecko(
        &self,
        socket: &dyn AsyncUdpSocket,
        transmit: &Transmit<'_>,
        obfs: &Obfs,
        (low, high): (usize, usize),
        packet: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let send = |out: &[u8]| {
            socket.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: out,
                segment_size: None,
                src_ip: transmit.src_ip,
            })
        };
        // Only long headers, the handshake, are cut up.
        if packet.first().is_none_or(|first| first & 0x80 == 0) {
            out.clear();
            obfs.seal(packet, out);
            return send(out);
        }
        let count = 2 + random(7) as usize;
        let size = packet.len() / count;
        let id = self.message.fetch_add(1, Relaxed).wrapping_add(1);
        let mut frame = Vec::new();
        for index in 0..count {
            let end = if index + 1 == count {
                packet.len()
            } else {
                (index + 1) * size
            };
            let chunk = &packet[index * size..end];
            let base = SALT + GECKO_HEADER + chunk.len();
            let low = low.max(base);
            let padding = if low > high {
                0
            } else {
                low - base + random((high - low + 1) as u64) as usize
            };
            frame.clear();
            frame.extend_from_slice(&[0x80, id, (index as u8) << 4 | count as u8]);
            frame.extend_from_slice(&(padding as u16).to_be_bytes());
            frame.resize(GECKO_HEADER + padding, 0);
            let _ = aws_lc_rs::rand::fill(&mut frame[GECKO_HEADER..]);
            frame.extend_from_slice(chunk);
            out.clear();
            obfs.seal(&frame, out);
            send(out)?;
        }
        Ok(())
    }

    /// Removes the obfuscation from what one receive put in `buffer`.
    fn unmask(&self, obfs: &Obfs, buffer: &mut [u8], meta: &mut RecvMeta) {
        let stride = meta.stride.max(1);
        let segments = |len: usize| {
            (0..len)
                .step_by(stride)
                .map(move |at| (at, stride.min(len - at)))
        };
        if obfs.gecko.is_none() {
            let mut written = 0;
            for (at, length) in segments(meta.len) {
                written += obfs.open(buffer, at, length, written);
            }
            meta.len = written;
            meta.stride = stride.saturating_sub(SALT).max(1);
            return;
        }
        // Frames and packets are told apart only once in the clear, and their
        // lengths differ, so each packet is handed on by itself.
        let mut ready = Vec::new();
        for (at, length) in segments(meta.len) {
            let size = obfs.open(buffer, at, length, at);
            let packet = &buffer[at..at + size];
            match packet.first() {
                None => {}
                Some(first) if first & 0x80 == 0 => ready.push(packet.to_vec()),
                Some(_) => {
                    ready.extend(self.reassembly.lock().unwrap().push(meta.addr, packet));
                }
            }
        }
        let mut pending = self.pending.lock().unwrap();
        for packet in ready {
            let mut meta = *meta;
            meta.len = packet.len();
            meta.stride = packet.len();
            pending.push_back((packet, meta));
        }
        meta.len = 0;
    }

    fn unmask_layers(&self, buffer: &mut [u8], meta: &mut RecvMeta) {
        let stride = meta.stride.max(1);
        let mask = self.mask_view();
        let mut ready = Vec::new();
        for at in (0..meta.len).step_by(stride) {
            let length = stride.min(meta.len - at);
            if let Some(plain) = mask.open_packet(meta.addr, &buffer[at..at + length]) {
                ready.push(plain);
            }
        }
        if ready.len() == 1 && ready[0].len() <= buffer.len() {
            let plain = &ready[0];
            buffer[..plain.len()].copy_from_slice(plain);
            meta.len = plain.len();
            meta.stride = plain.len().max(1);
            return;
        }
        let mut pending = self.pending.lock().unwrap();
        for packet in ready {
            let mut m = *meta;
            m.len = packet.len();
            m.stride = packet.len().max(1);
            pending.push_back((packet, m));
        }
        meta.len = 0;
    }
}

impl AsyncUdpSocket for Masked {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let (generation, inner) = (
            self.generation.load(Relaxed),
            self.sockets
                .read()
                .unwrap()
                .current
                .clone()
                .create_io_poller(),
        );
        Box::pin(Poller {
            socket: self,
            generation,
            inner,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        thread_local! {
            static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        let socket = self.sockets.read().unwrap().current.clone();
        let destination = match &self.hop {
            Some(hop) => *hop.now.read().unwrap(),
            None => transmit.destination,
        };
        let transmit = Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);

        if !self.layers.is_empty() {
            let mask = self.mask_view();
            for packet in transmit.contents.chunks(segment) {
                let (noises, wire) = mask
                    .seal_packet(transmit.destination, packet)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                for n in noises {
                    let _ = socket.try_send(&Transmit {
                        destination: transmit.destination,
                        ecn: transmit.ecn,
                        contents: &n,
                        segment_size: None,
                        src_ip: transmit.src_ip,
                    });
                }
                socket.try_send(&Transmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: &wire,
                    segment_size: None,
                    src_ip: transmit.src_ip,
                })?;
            }
            return Ok(());
        }

        let Some(obfs) = &self.obfs else {
            return socket.try_send(&transmit);
        };
        BUFFER.with_borrow_mut(|out| {
            if let Some(range) = obfs.gecko {
                for packet in transmit.contents.chunks(segment) {
                    self.send_gecko(&*socket, &transmit, obfs, range, packet, out)?;
                }
                return Ok(());
            }
            out.clear();
            for packet in transmit.contents.chunks(segment) {
                obfs.seal(packet, out);
            }
            socket.try_send(&Transmit {
                contents: out,
                segment_size: transmit.segment_size.map(|size| size + SALT),
                ..transmit
            })
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        {
            let mut pending = self.pending.lock().unwrap();
            let mut count = 0;
            while count < buffers.len().min(meta.len()) {
                let Some((packet, info)) = pending.pop_front() else {
                    break;
                };
                if packet.len() <= buffers[count].len() {
                    buffers[count][..packet.len()].copy_from_slice(&packet);
                    meta[count] = info;
                    count += 1;
                }
            }
            if count > 0 {
                return Poll::Ready(Ok(count));
            }
        }
        *self.receiver.lock().unwrap() = Some(cx.waker().clone());
        let (current, previous) = {
            let sockets = self.sockets.read().unwrap();
            (sockets.current.clone(), sockets.previous.clone())
        };
        let mut received = current.poll_recv(cx, buffers, meta);
        if received.is_pending()
            && let Some(previous) = previous
        {
            // An old socket's errors are of no consequence.
            if let Poll::Ready(Ok(count)) = previous.poll_recv(cx, buffers, meta) {
                received = Poll::Ready(Ok(count));
            }
        }
        let Poll::Ready(Ok(count)) = received else {
            return received;
        };
        for (buffer, meta) in buffers.iter_mut().zip(meta.iter_mut()).take(count) {
            if let Some(hop) = &self.hop {
                meta.addr = hop.peer;
            }
            if !self.layers.is_empty() {
                self.unmask_layers(buffer, meta);
            } else if let Some(obfs) = &self.obfs {
                self.unmask(obfs, buffer, meta);
            }
        }
        // What went to the queue is collected on the next call.
        if !self.pending.lock().unwrap().is_empty() {
            cx.waker().wake_by_ref();
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sockets.read().unwrap().current.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.sockets.read().unwrap().current.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.sockets.read().unwrap().current.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.sockets.read().unwrap().current.may_fragment()
    }
}

#[derive(Debug)]
struct Poller {
    socket: Arc<Masked>,
    generation: u64,
    inner: Pin<Box<dyn UdpPoller>>,
}

impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let generation = self.socket.generation.load(Relaxed);
        if generation != self.generation {
            let current = self.socket.sockets.read().unwrap().current.clone();
            self.generation = generation;
            self.inner = current.create_io_poller();
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(value: serde_json::Value, client: bool) -> Result<UdpMask> {
        let masks: Vec<Mask> = serde_json::from_value(value).unwrap();
        UdpMask::compile(&masks, client)
    }

    fn roundtrip_both_directions(cfg: serde_json::Value) {
        let client = compile(cfg.clone(), true).unwrap();
        let server = compile(cfg, false).unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();

        let c2s_plain = b"hello-from-udp-client-payload-12345";
        let (_, c2s_wire) = client.seal_packet(peer, c2s_plain).unwrap();
        let c2s_decoded = server.open_packet(peer, &c2s_wire).unwrap();
        assert_eq!(c2s_decoded, c2s_plain);

        let s2c_plain = b"hello-from-udp-server-response-67890";
        let (_, s2c_wire) = server.seal_packet(peer, s2c_plain).unwrap();
        let s2c_decoded = client.open_packet(peer, &s2c_wire).unwrap();
        assert_eq!(s2c_decoded, s2c_plain);
    }

    // The key is BLAKE2b-256 of the password followed by the salt.
    #[test]
    fn salamander_opens_what_it_seals() {
        let mask = compile(
            serde_json::json!([{"type": "salamander", "settings": {"password": "secret"}}]),
            true,
        )
        .unwrap();
        let obfs = mask.obfs.unwrap();
        let packets: [&[u8]; 3] = [&[7; 100], &[9; 100], &[3; 41]];
        let mut wire = Vec::new();
        for packet in packets {
            obfs.seal(packet, &mut wire);
        }
        let salt = wire[..SALT].to_vec();
        let key = Blake2b::<U32>::digest([&b"secret"[..], &salt].concat());
        assert_eq!(wire[SALT], 7 ^ key[0]);
        let mut written = 0;
        let length = wire.len();
        for at in (0..length).step_by(108) {
            written += obfs.open(&mut wire, at, 108.min(length - at), written);
        }
        assert_eq!(&wire[..written], packets.concat().as_slice());
    }

    #[test]
    fn gecko_fragments_reassemble_in_any_order() {
        let mut reassembly = Reassembly::default();
        let from = "127.0.0.1:1".parse().unwrap();
        let frame = |index: u8, data: &[u8]| {
            let mut frame = vec![0x80, 5, index << 4 | 2, 0, 3, 1, 2, 3];
            frame.extend_from_slice(data);
            frame
        };
        assert!(reassembly.push(from, &frame(1, b"world")).is_none());
        assert!(reassembly.push(from, &frame(1, b"world")).is_none());
        assert_eq!(
            reassembly.push(from, &frame(0, b"hello ")).unwrap(),
            b"hello world"
        );
        assert!(reassembly.packets.is_empty());
    }

    #[test]
    fn reads_xray_hop_settings() {
        let value = serde_json::json!([{"type": "udphop", "settings": {
            "mode": "intervalLocal,intervalRemote", "interval": "10-20",
            "remoteIPs": ["192.0.2.0/30"], "remotePorts": "1000-1001,2000"}}]);
        assert!(compile(value.clone(), false).is_err());
        let hop = compile(value, true).unwrap().hop.unwrap();
        let from: SocketAddr = "192.0.2.1:443".parse().unwrap();
        for _ in 0..50 {
            let to = hop.pick(from);
            assert!(matches!(to.port(), 1000 | 1001 | 2000));
            assert!(
                "192.0.2.0/30"
                    .parse::<ipnet::IpNet>()
                    .unwrap()
                    .contains(&to.ip())
            );
        }
    }

    #[test]
    fn mkcp_original_and_aes128gcm_roundtrip() {
        roundtrip_both_directions(serde_json::json!([{"type": "mkcp-original"}]));
        roundtrip_both_directions(serde_json::json!([{"type": "mkcp-legacy", "settings": {}}]));
        roundtrip_both_directions(serde_json::json!([
            {"type": "mkcp-aes128gcm", "settings": {"password": "kcp-secret-password"}}
        ]));
        roundtrip_both_directions(serde_json::json!([
            {"type": "mkcp-legacy", "settings": {"value": "kcp-legacy-password"}}
        ]));

        // Tampered mkcp-original and mkcp-aes128gcm packets are rejected
        let orig = compile(serde_json::json!([{"type": "mkcp-original"}]), false).unwrap();
        let peer: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let (_, mut wire) = orig.seal_packet(peer, b"secret").unwrap();
        wire[0] ^= 0xff;
        assert!(orig.open_packet(peer, &wire).is_none());

        let aes = compile(
            serde_json::json!([{"type": "mkcp-aes128gcm", "settings": {"password": "pw"}}]),
            false,
        )
        .unwrap();
        let (_, mut wire) = aes.seal_packet(peer, b"secret").unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        assert!(aes.open_packet(peer, &wire).is_none());
    }

    #[test]
    fn all_six_mkcp_headers_roundtrip_and_wire_prefix() {
        let peer: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let cases: &[(&str, serde_json::Value, usize)] = &[
            ("header-srtp", serde_json::json!(null), 4),
            ("header-utp", serde_json::json!(null), 4),
            ("header-wechat", serde_json::json!(null), 13),
            ("header-dtls", serde_json::json!(null), 13),
            ("header-wireguard", serde_json::json!(null), 4),
            ("header-dns", serde_json::json!({"domain": "dns.example.com"}), 12 + 17 + 4),
        ];
        for (kind, settings, expected_hdr_len) in cases {
            let cfg = serde_json::json!([{"type": kind, "settings": settings}]);
            roundtrip_both_directions(cfg.clone());
            let mask = compile(cfg, true).unwrap();
            let (_, wire) = mask.seal_packet(peer, b"DATA").unwrap();
            assert_eq!(wire.len(), expected_hdr_len + 4, "header len mismatch for {kind}");
            if *kind == "header-wireguard" {
                assert_eq!(&wire[..4], &[0x04, 0x00, 0x00, 0x00]);
            } else if *kind == "header-dtls" {
                assert_eq!(&wire[..3], &[23, 254, 253]);
            } else if *kind == "header-wechat" {
                assert_eq!(&wire[..2], &[0xa1, 0x08]);
            }
        }

        // Also test mkcp-legacy header dispatcher for all 6 headers
        for hdr in ["dns", "dtls", "srtp", "utp", "wechat", "wireguard"] {
            roundtrip_both_directions(serde_json::json!([
                {"type": "mkcp-legacy", "settings": {"header": hdr, "value": "example.org"}}
            ]));
        }
    }

    #[test]
    fn udp_header_custom_with_capture_and_reuse() {
        let cfg = serde_json::json!([{
            "type": "header-custom",
            "settings": {
                "mode": "prefix",
                "client": [
                    {"type": "hex", "packet": "cafebabe"},
                    {"rand": 4, "capture": "sid"}
                ],
                "server": [
                    {"type": "str", "packet": "OK"},
                    {"reuse": "sid"}
                ]
            }
        }]);
        roundtrip_both_directions(cfg.clone());

        // Header mismatch is rejected
        let server = compile(cfg, false).unwrap();
        let peer: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert!(server.open_packet(peer, b"wrongheader").is_none());
    }

    #[test]
    fn udp_noise_emits_packets_and_passes_payload() {
        let cfg = serde_json::json!([{
            "type": "noise",
            "settings": {
                "reset": "60-60",
                "noise": [
                    {"type": "str", "packet": "PING"},
                    {"type": "hex", "packet": "01020304"},
                    {"type": "base64", "packet": "aGVsbG8="},
                    {"rand": "8-16"}
                ]
            }
        }]);
        let client = compile(cfg.clone(), true).unwrap();
        let server = compile(cfg, false).unwrap();
        let peer: SocketAddr = "127.0.0.1:7777".parse().unwrap();

        let (noises1, wire1) = client.seal_packet(peer, b"REAL_PAYLOAD").unwrap();
        assert_eq!(noises1.len(), 4);
        assert_eq!(noises1[0], b"PING");
        assert_eq!(noises1[1], &[1, 2, 3, 4]);
        assert_eq!(noises1[2], b"hello");
        assert!((8..=16).contains(&noises1[3].len()));
        assert_eq!(server.open_packet(peer, &wire1).unwrap(), b"REAL_PAYLOAD");

        // Second packet before reset interval emits no noise
        let (noises2, wire2) = client.seal_packet(peer, b"SECOND").unwrap();
        assert!(noises2.is_empty());
        assert_eq!(server.open_packet(peer, &wire2).unwrap(), b"SECOND");
    }

    #[test]
    fn udp_sudoku_xdns_xicmp_xmc_realm_filter_roundtrip() {
        let peer: SocketAddr = "127.0.0.1:8888".parse().unwrap();

        // Sudoku UDP
        roundtrip_both_directions(serde_json::json!([{
            "type": "sudoku",
            "settings": {"password": "udp-sudoku-pw", "ascii": "prefer_entropy", "paddingMin": 5, "paddingMax": 15}
        }]));

        // xdns
        roundtrip_both_directions(serde_json::json!([{
            "type": "xdns",
            "settings": {
                "domains": [{"names": ["tun.example.com"], "labelLimit": 32, "types": [16]}],
                "extraPoll": 1
            }
        }]));

        // xicmp
        roundtrip_both_directions(serde_json::json!([{
            "type": "xicmp",
            "settings": {"dgram": true, "ips": ["127.0.0.1"]}
        }]));

        // xmc UDP
        roundtrip_both_directions(serde_json::json!([{
            "type": "xmc",
            "settings": {"password": "udp-xmc-password"}
        }]));

        // realm UDP (passes app traffic, drops punch control packets)
        let realm_cfg = serde_json::json!([{
            "type": "realm",
            "settings": {
                "url": "realm://tok123@relay.example.com/room1",
                "stunServers": ["stun.l.google.com:19302"]
            }
        }]);
        roundtrip_both_directions(realm_cfg.clone());
        let realm_srv = compile(realm_cfg, false).unwrap();
        let meta = crate::finalmask::realm::PunchMetadata::derive_from_credentials("tok123", "room1");
        let punch = crate::finalmask::realm::encode_punch_packet(
            crate::finalmask::realm::PunchPacketType::Hello,
            &meta,
        )
        .unwrap();
        assert!(realm_srv.open_packet(peer, &punch).is_none());

        // filter UDP
        let filtered = compile(
            serde_json::json!([{"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1/32"]}}]),
            false,
        )
        .unwrap();
        assert_eq!(filtered.open_packet(peer, b"ok").unwrap(), b"ok");
        assert!(
            filtered
                .open_packet("10.0.0.5:1234".parse().unwrap(), b"blocked")
                .is_none()
        );

        // Stacked UDP pipeline: mkcp-aes128gcm + header-dtls + salamander
        roundtrip_both_directions(serde_json::json!([
            {"type": "mkcp-aes128gcm", "settings": {"password": "inner-kcp-password"}},
            {"type": "header-dtls"},
            {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
        ]));
    }
}
