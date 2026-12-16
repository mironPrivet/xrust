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
//!
//! All but `salamander` and `udphop` are per-datagram layers in the crate shared with crust
//! (`xcommon::finalmask::udp`); this module keeps the quinn socket, `salamander`/Gecko and
//! `udphop`.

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

use crate::xhttp_config::Range;
use xcommon::finalmask::udp::{UdpLayer, UdpLayers, UdpOpened};

use xcommon::gecko;

const SALT: usize = gecko::SALAMANDER_SALT_LEN;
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

#[derive(Clone, Default)]
pub struct UdpMask {
    obfs: Option<Obfs>,
    hop: Option<Hop>,
    layers: UdpLayers,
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

    /// Gecko fragmentation next to a non-filter layer is not implemented.
    fn gecko_with_layers(&self) -> bool {
        self.obfs.as_ref().is_some_and(|obfs| obfs.gecko.is_some())
            && self
                .layers
                .layers
                .iter()
                .any(|l| !matches!(l, UdpLayer::Filter(_)))
    }

    pub fn compile(masks: &[Mask], client: bool) -> Result<Self> {
        let mut out = Self::default();
        // Go puts the LAST mask closest to the wire. xrust keeps salamander
        // outside all layers and udphop at the socket, so only those orders
        // are representable; the rest is rejected instead of silently
        // producing a different wire format.
        let mut after_salamander = false;
        let mut after_hop = false;
        for mask in masks {
            // Xray lowercases `type` when loading a mask.
            let kind = mask.kind.to_ascii_lowercase();
            let kind = kind.as_str();
            ensure!(
                !after_hop,
                "udphop must be the last UDP finalmask (as in Xray)"
            );
            ensure!(
                !after_salamander || matches!(kind, "filter" | "udphop"),
                "salamander must be the last UDP finalmask before udphop; {kind} after it is not supported"
            );
            match kind {
                "salamander" => {
                    ensure!(out.obfs.is_none(), "duplicate salamander UDP obfuscation");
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
                    after_salamander = true;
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
                    after_hop = true;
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
                kind => {
                    match UdpLayer::compile(crate::finalmask::CRYPTO, kind, &mask.settings, client)?
                    {
                        Some(layer) => out.layers.layers.push(layer),
                        None => bail!("unsupported UDP finalmask {kind}"),
                    }
                }
            }
        }
        ensure!(
            !out.gecko_with_layers(),
            "salamander packetSize (gecko) cannot be combined with other UDP finalmask layers"
        );
        Ok(out)
    }

    /// Encodes a single UDP payload through all configured layers (and `salamander` if present).
    /// Returns `(noise_packets_to_send_first, encoded_packet)`.
    #[cfg(test)]
    pub fn seal_packet(&self, peer: SocketAddr, payload: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
        seal_packet(self.obfs.as_ref(), &self.layers, peer, payload)
    }

    /// Decodes a single incoming UDP wire datagram through `salamander` and all configured layers
    /// in reverse order. Returns `None` if the packet should be dropped (filter / bad auth / punch).
    #[cfg(test)]
    pub fn open_packet(&self, peer: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        open_packet(self.obfs.as_ref(), &self.layers, peer, wire)
    }

    /// Puts the mask on `socket`. `peer` is the server a client dials, and
    /// `reopen` makes the sockets it hops to.
    pub fn wrap(
        &self,
        socket: std::net::UdpSocket,
        peer: Option<SocketAddr>,
        reopen: impl Fn() -> Result<std::net::UdpSocket> + Send + 'static,
    ) -> Result<Arc<dyn AsyncUdpSocket>> {
        let local = socket.local_addr().ok();
        let inner = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        if self.is_empty() {
            return Ok(inner);
        }
        let mut layers = self.layers.clone();
        for layer in &mut layers.layers {
            if let UdpLayer::HeaderCustom(custom) = layer {
                // The `local_*` / `dst_*` names of header-custom transforms.
                custom.set_local_addr(local);
            }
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
            layers,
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
                        crate::log::warn(
                            "transport/internet/finalmask",
                            &format!("udphop failed: {error:#}"),
                        );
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
        let gecko::Frame {
            msg_id: id,
            index,
            total,
            chunk: data,
        } = gecko::parse_frame(frame)?;
        let key = (from, id);
        // An expired partial must not be completed by a later message reusing the id.
        if self
            .packets
            .get(&key)
            .is_some_and(|p| p.deadline <= Instant::now())
        {
            self.packets.remove(&key);
        }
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
                    deadline: now + gecko::REASSEMBLY_TTL,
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

/// [`UdpMask::seal_packet`] on borrowed parts (the masked socket calls it per packet).
fn seal_packet(
    obfs: Option<&Obfs>,
    layers: &UdpLayers,
    peer: SocketAddr,
    payload: &[u8],
) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let (mut noise_out, mut buf) = layers.seal(peer, payload)?;
    if let Some(obfs) = obfs {
        // Noise and header-custom handshake requests (the datagrams that go
        // first) sit above salamander in the list, so they are obfuscated too.
        for noise in &mut noise_out {
            let mut sealed = Vec::with_capacity(SALT + noise.len());
            obfs.seal(noise, &mut sealed);
            *noise = sealed;
        }
        let mut sealed = Vec::with_capacity(SALT + buf.len());
        obfs.seal(&buf, &mut sealed);
        buf = sealed;
    }
    Ok((noise_out, buf))
}

/// [`UdpMask::open_packet`] on borrowed parts.
#[cfg(test)]
fn open_packet(
    obfs: Option<&Obfs>,
    layers: &UdpLayers,
    peer: SocketAddr,
    wire: &[u8],
) -> Option<Vec<u8>> {
    open_packet_replies(obfs, layers, peer, wire)?.payload
}

/// Like [`open_packet`], also returning what to send back to `peer` (a
/// standalone `header-custom` server's handshake replies, already through
/// salamander). `None` drops the datagram; `payload: None` means it was
/// consumed by a layer (a handshake datagram).
fn open_packet_replies(
    obfs: Option<&Obfs>,
    layers: &UdpLayers,
    peer: SocketAddr,
    wire: &[u8],
) -> Option<UdpOpened> {
    if !layers.permits(peer.ip()) {
        return None;
    }
    let mut opened = if let Some(obfs) = obfs {
        let mut buf = wire.to_vec();
        let len = buf.len();
        let opened = obfs.open(&mut buf, 0, len, 0);
        if opened == 0 {
            return None;
        }
        buf.truncate(opened);
        layers.open_with_replies(peer, &buf)?
    } else {
        layers.open_with_replies(peer, wire)?
    };
    if let Some(obfs) = obfs {
        for reply in &mut opened.replies {
            let mut sealed = Vec::with_capacity(SALT + reply.len());
            obfs.seal(reply, &mut sealed);
            *reply = sealed;
        }
    }
    Some(opened)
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
    layers: UdpLayers,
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
    /// Layers other than a lone filter go through `seal_packet`/`open_packet`;
    /// with gecko only a filter can be present (see `compile`).
    fn layered(&self) -> bool {
        !self.layers.is_empty() && self.obfs.as_ref().is_none_or(|obfs| obfs.gecko.is_none())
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
        if !gecko::is_fragmented(packet) {
            out.clear();
            obfs.seal(packet, out);
            return send(out);
        }
        let count = gecko::chunk_count(random(7));
        let id = self.message.fetch_add(1, Relaxed).wrapping_add(1);
        let mut frame = Vec::new();
        for index in 0..count {
            let chunk = &packet[gecko::chunk_range(packet.len(), count, index)];
            let padding = gecko::pad_len(low, high, chunk.len(), |low, high| {
                low + random((high - low + 1) as u64) as usize
            });
            frame.clear();
            gecko::write_frame(&mut frame, id, index, count, padding, chunk, |pad| {
                let _ = aws_lc_rs::rand::fill(pad);
            });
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
        if !self.layers.permits(meta.addr.ip()) {
            meta.len = 0;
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
                Some(_) if !gecko::is_fragmented(packet) => ready.push(packet.to_vec()),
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

    /// Sends what the layers answered (a `header-custom` handshake reply) to
    /// the peer the datagram came from. Best effort, as any UDP send.
    fn send_replies(&self, from: SocketAddr, replies: &[Vec<u8>]) {
        if replies.is_empty() {
            return;
        }
        let destination = match &self.hop {
            Some(hop) => *hop.now.read().unwrap(),
            None => from,
        };
        let socket = self.sockets.read().unwrap().current.clone();
        for reply in replies {
            let _ = socket.try_send(&Transmit {
                destination,
                ecn: None,
                contents: reply,
                segment_size: None,
                src_ip: None,
            });
        }
    }

    fn unmask_layers(&self, buffer: &mut [u8], meta: &mut RecvMeta) {
        let stride = meta.stride.max(1);
        let mut ready = Vec::new();
        for at in (0..meta.len).step_by(stride) {
            let length = stride.min(meta.len - at);
            let wire = &buffer[at..at + length];
            let Some(opened) =
                open_packet_replies(self.obfs.as_ref(), &self.layers, meta.addr, wire)
            else {
                continue;
            };
            self.send_replies(meta.addr, &opened.replies);
            if let Some(plain) = opened.payload {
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
        // Layer state is keyed by the address quinn dialled (receive is
        // normalised to it), not by the hopped destination.
        let layer_peer = transmit.destination;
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

        if self.layered() {
            for packet in transmit.contents.chunks(segment) {
                let (noises, wire) =
                    seal_packet(self.obfs.as_ref(), &self.layers, layer_peer, packet)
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
            if self.layered() {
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
    fn unrepresentable_layer_orders_are_rejected() {
        let layer = serde_json::json!({"type": "mkcp-aes128gcm", "settings": {"password": "kcp-password-1"}});
        let salamander =
            serde_json::json!({"type": "salamander", "settings": {"password": "salamander-pw"}});
        let gecko = serde_json::json!({"type": "salamander", "settings": {
            "password": "salamander-pw", "packetSize": "400-600"}});
        let hop = serde_json::json!({"type": "udphop", "settings": {
            "mode": "intervalLocal", "interval": "10-20"}});
        // [layer, salamander] is the Xray order; [salamander, layer] is not.
        assert!(compile(serde_json::json!([layer, salamander]), true).is_ok());
        assert!(compile(serde_json::json!([salamander, layer]), true).is_err());
        // udphop must be last; gecko cannot share the list with real layers.
        assert!(compile(serde_json::json!([salamander, hop]), true).is_ok());
        assert!(compile(serde_json::json!([hop, salamander]), true).is_err());
        assert!(compile(serde_json::json!([layer, gecko]), true).is_err());
        assert!(compile(serde_json::json!([gecko]), true).is_ok());
    }

    #[test]
    fn noise_is_obfuscated_when_below_salamander() {
        let mask = compile(
            serde_json::json!([
                {"type": "noise", "settings": {"noise": [{"packet": [1, 2, 3, 4]}]}},
                {"type": "salamander", "settings": {"password": "salamander-pw"}}
            ]),
            true,
        )
        .unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let (noise, _) = mask.seal_packet(peer, b"payload").unwrap();
        assert!(!noise.is_empty());
        // Salt + obfuscated bytes, not the plain packet.
        assert_eq!(noise[0].len(), SALT + 4);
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

    // The masked socket seals and opens through borrowed layers (no copy of
    // the layer list per packet); the wire is the same as `seal_packet`'s.
    #[tokio::test]
    async fn masked_socket_carries_layered_datagrams() {
        let cfg = serde_json::json!([
            {"type": "mkcp-aes128gcm", "settings": {"password": "inner-kcp-password"}},
            {"type": "header-dtls"},
            {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
        ]);
        let client_mask = compile(cfg.clone(), true).unwrap();
        let server_mask = compile(cfg, false).unwrap();
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let plain_b = b.try_clone().unwrap();
        let client = client_mask
            .wrap(a, Some(b_addr), || bail!("no hop"))
            .unwrap();
        let server = server_mask
            .wrap(plain_b.try_clone().unwrap(), None, || bail!("no hop"))
            .unwrap();
        for round in 0..3u8 {
            let payload = vec![round; 900];
            let transmit = Transmit {
                destination: b_addr,
                ecn: None,
                contents: &payload,
                segment_size: None,
                src_ip: None,
            };
            let mut poller = client.clone().create_io_poller();
            loop {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .unwrap();
                match client.try_send(&transmit) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    result => break result.unwrap(),
                }
            }
            let mut storage = vec![0u8; 4096];
            let mut meta = [RecvMeta::default()];
            let count = std::future::poll_fn(|cx| {
                let mut buffers = [IoSliceMut::new(&mut storage)];
                server.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await
            .unwrap();
            assert_eq!(count, 1);
            assert_eq!(meta[0].addr, a_addr);
            assert_eq!(&storage[..meta[0].len], &payload[..]);
        }
        drop(plain_b);
    }

    // The layers themselves are tested in xcommon; this checks the order
    // against salamander and the filter in front of it.
    #[test]
    fn layers_sit_inside_salamander() {
        roundtrip_both_directions(serde_json::json!([
            {"type": "mkcp-aes128gcm", "settings": {"password": "inner-kcp-password"}},
            {"type": "header-dtls"},
            {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
        ]));
        let filtered = compile(
            serde_json::json!([
                {"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1/32"]}},
                {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
            ]),
            false,
        )
        .unwrap();
        let peer: SocketAddr = "127.0.0.1:8888".parse().unwrap();
        let (_, wire) = filtered.seal_packet(peer, b"ok").unwrap();
        assert_eq!(filtered.open_packet(peer, &wire).unwrap(), b"ok");
        assert!(
            filtered
                .open_packet("10.0.0.5:1234".parse().unwrap(), &wire)
                .is_none()
        );
        assert!(compile(serde_json::json!([{"type": "bogus"}]), true).is_err());
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    fn compile(value: serde_json::Value, client: bool) -> Result<UdpMask> {
        let masks: Vec<Mask> = serde_json::from_value(value).unwrap();
        UdpMask::compile(&masks, client)
    }

    fn standalone() -> serde_json::Value {
        serde_json::json!({"type": "header-custom", "settings": {"mode": "standalone",
            "client": [{"type": "hex", "packet": "0102"}],
            "server": [{"type": "str", "packet": "OK"}]}})
    }

    async fn send(socket: &Arc<dyn AsyncUdpSocket>, to: SocketAddr, payload: &[u8]) {
        let transmit = Transmit {
            destination: to,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        };
        let mut poller = socket.clone().create_io_poller();
        loop {
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                .await
                .unwrap();
            match socket.try_send(&transmit) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => break result.unwrap(),
            }
        }
    }

    /// Receives one datagram through a wrapped socket.
    async fn recv_one(socket: &Arc<dyn AsyncUdpSocket>) -> (RecvMeta, Vec<u8>) {
        let mut storage = vec![0u8; 4096];
        let mut meta = [RecvMeta::default()];
        let count = tokio::time::timeout(Duration::from_secs(5), async {
            std::future::poll_fn(|cx| {
                let mut buffers = [IoSliceMut::new(&mut storage)];
                socket.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await
        })
        .await
        .expect("timed out receiving a masked datagram")
        .unwrap();
        assert_eq!(count, 1);
        let len = meta[0].len;
        (meta[0], storage[..len].to_vec())
    }

    /// Datagrams queued on a raw socket, in arrival order.
    fn drain(raw: &std::net::UdpSocket, count: usize) -> Vec<Vec<u8>> {
        raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (0..count)
            .map(|_| {
                let mut buf = [0u8; 2048];
                let n = raw.recv(&mut buf).unwrap();
                buf[..n].to_vec()
            })
            .collect()
    }

    #[tokio::test]
    async fn standalone_header_custom_replies_are_sent_back_by_the_server_socket() {
        for salamander in [false, true] {
            let mut list = vec![standalone()];
            if salamander {
                list.push(serde_json::json!(
                    {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}));
            }
            let server_mask = compile(serde_json::Value::Array(list), false).unwrap();
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let server_addr = sock.local_addr().unwrap();
            let server = server_mask.wrap(sock, None, || bail!("no hop")).unwrap();
            let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let raw_addr = raw.local_addr().unwrap();
            // The handshake request, as the client would put it on the wire.
            let request = [1u8, 2];
            let wire = if salamander {
                let obfs = server_mask.obfs.as_ref().unwrap();
                let mut sealed = Vec::new();
                obfs.seal(&request, &mut sealed);
                sealed
            } else {
                request.to_vec()
            };
            raw.send_to(&wire, server_addr).unwrap();
            let mut storage = vec![0u8; 4096];
            let mut meta = [RecvMeta::default()];
            let count = std::future::poll_fn(|cx| {
                let mut buffers = [IoSliceMut::new(&mut storage)];
                server.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await
            .unwrap();
            // Consumed: nothing for quinn, but the answer is on its way.
            assert_eq!((count, meta[0].len), (1, 0));
            let reply = drain(&raw, 1).remove(0);
            let reply = if salamander {
                let mut buf = reply.clone();
                let n = server_mask
                    .obfs
                    .as_ref()
                    .unwrap()
                    .open(&mut buf, 0, reply.len(), 0);
                buf[..n].to_vec()
            } else {
                reply
            };
            assert_eq!(reply, b"OK", "salamander={salamander}");
            // Payload after it is delivered as it is.
            let wire = if salamander {
                let mut sealed = Vec::new();
                server_mask
                    .obfs
                    .as_ref()
                    .unwrap()
                    .seal(b"data", &mut sealed);
                sealed
            } else {
                b"data".to_vec()
            };
            raw.send_to(&wire, server_addr).unwrap();
            let count = std::future::poll_fn(|cx| {
                let mut buffers = [IoSliceMut::new(&mut storage)];
                server.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await
            .unwrap();
            assert_eq!(count, 1);
            assert_eq!(meta[0].addr, raw_addr);
            assert_eq!(&storage[..meta[0].len], b"data");
        }
    }

    #[tokio::test]
    async fn wrapped_client_sockets_keep_independent_capture_reuse_state() {
        let cfg = serde_json::json!([{"type": "header-custom", "settings": {
            "client": [
                {"type": "hex", "packet": "cafe"},
                {"rand": 16, "capture": "sid"}
            ],
            "server": [{"reuse": "sid"}]
        }}]);
        let client_mask = compile(cfg.clone(), true).unwrap();
        let server_mask = compile(cfg, false).unwrap();

        let server_raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_raw.local_addr().unwrap();
        let server = server_mask
            .wrap(server_raw, None, || bail!("no hop"))
            .unwrap();

        let raw_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let raw_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = raw_a.local_addr().unwrap();
        let addr_b = raw_b.local_addr().unwrap();
        assert_ne!(addr_a, addr_b);
        // Two independent QUIC-style client sockets produced from one mask.
        let a = client_mask
            .wrap(raw_a, Some(server_addr), || bail!("no hop"))
            .unwrap();
        let b = client_mask
            .wrap(raw_b, Some(server_addr), || bail!("no hop"))
            .unwrap();

        // Both connections send before either reads its reply.
        send(&a, server_addr, b"A").await;
        send(&b, server_addr, b"B").await;

        // The listener decodes each datagram using the header it captured for
        // that source. The wrapped clients only see the payload after their own
        // header was verified.
        let (meta_a, payload_a) = recv_one(&server).await;
        let (meta_b, payload_b) = recv_one(&server).await;
        assert_eq!(meta_a.addr, addr_a);
        assert_eq!(meta_b.addr, addr_b);
        assert_eq!(payload_a, b"A");
        assert_eq!(payload_b, b"B");

        // The server answers each source with the identifier it captured on
        // that connection, over the same wrapped listener socket. Each client
        // must still have its own captured identifier to accept the reply.
        send(&server, addr_a, b"ra").await;
        send(&server, addr_b, b"rb").await;
        let (meta, reply_a) = recv_one(&a).await;
        assert_eq!(meta.addr, server_addr);
        let (meta, reply_b) = recv_one(&b).await;
        assert_eq!(meta.addr, server_addr);
        assert_eq!(reply_a, b"ra");
        assert_eq!(reply_b, b"rb");

        // State persists within a socket: its next request still gets a
        // matching reply from the same listener.
        send(&a, server_addr, b"A2").await;
        let (meta, payload_a2) = recv_one(&server).await;
        assert_eq!(meta.addr, addr_a);
        assert_eq!(payload_a2, b"A2");
        send(&server, addr_a, b"ra2").await;
        let (meta, reply_a2) = recv_one(&a).await;
        assert_eq!(meta.addr, server_addr);
        assert_eq!(reply_a2, b"ra2");
    }

    #[tokio::test]
    async fn standalone_wrapped_sockets_keep_independent_pending_handshakes() {
        let client_mask = compile(serde_json::json!([standalone()]), true).unwrap();
        let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let raw_addr = raw.local_addr().unwrap();

        let sock_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let a = client_mask
            .wrap(sock_a, Some(raw_addr), || bail!("no hop"))
            .unwrap();
        send(&a, raw_addr, b"A").await;
        assert_eq!(drain(&raw, 2), vec![vec![1, 2], b"A".to_vec()]);

        // A second wrapped socket must send its own handshake request right
        // away instead of waiting on the first socket's pending entry.
        let sock_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = client_mask
            .wrap(sock_b, Some(raw_addr), || bail!("no hop"))
            .unwrap();
        send(&b, raw_addr, b"B").await;
        assert_eq!(drain(&raw, 2), vec![vec![1, 2], b"B".to_vec()]);

        // The first socket still suppresses an immediate duplicate request.
        send(&a, raw_addr, b"A2").await;
        assert_eq!(drain(&raw, 1), vec![b"A2".to_vec()]);
    }

    #[tokio::test]
    async fn standalone_client_sends_noise_then_request_then_payload() {
        let client_mask = compile(
            serde_json::json!([
                {"type": "noise", "settings": {"noise": [{"packet": [9, 9]}]}},
                standalone(),
                {"type": "salamander", "settings": {"password": "outer-salamander-pw"}}
            ]),
            true,
        )
        .unwrap();
        let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let raw_addr = raw.local_addr().unwrap();
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = client_mask
            .wrap(sock, Some(raw_addr), || bail!("no hop"))
            .unwrap();
        send(&client, raw_addr, b"payload").await;
        let got = drain(&raw, 3);
        let open = |wire: &[u8]| {
            let mut buf = wire.to_vec();
            let n = client_mask
                .obfs
                .as_ref()
                .unwrap()
                .open(&mut buf, 0, wire.len(), 0);
            buf[..n].to_vec()
        };
        // Noise first, then the handshake request, then the payload; all of
        // them obfuscated by the salamander outside the list.
        assert_eq!(open(&got[0]), [9, 9]);
        assert_eq!(open(&got[1]), [1, 2]);
        assert_eq!(open(&got[2]), b"payload");
    }

    #[test]
    fn open_packet_drops_handshakes_and_mixed_case_types_compile() {
        let server = compile(serde_json::json!([standalone()]), false).unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        assert!(server.open_packet(peer, &[1, 2]).is_none());
        assert_eq!(server.open_packet(peer, b"data").unwrap(), b"data");
        let mixed = compile(
            serde_json::json!([
                {"type": "Header-Custom", "settings": {"mode": "standalone",
                    "client": [{"type": "hex", "packet": "0102"}],
                    "server": [{"type": "str", "packet": "OK"}]}},
                {"type": "SALAMANDER", "settings": {"password": "outer-salamander-pw"}}
            ]),
            false,
        )
        .unwrap();
        assert!(mixed.obfs.is_some() && !mixed.layers.is_empty());
    }

    #[test]
    fn lists_without_standalone_header_custom_seal_as_before() {
        let client = compile(
            serde_json::json!([{"type": "header-custom", "settings": {
                "client": [{"type": "hex", "packet": "0102"}],
                "server": [{"type": "hex", "packet": "0304"}]}}]),
            true,
        )
        .unwrap();
        let peer: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let (before, wire) = client.seal_packet(peer, b"x").unwrap();
        assert!(before.is_empty());
        assert_eq!(wire, [1, 2, b'x']);
    }
}
