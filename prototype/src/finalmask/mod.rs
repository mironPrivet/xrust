//! Xray 26.11.9 `finalmask.tcp` pipeline:
//! - `fragment`: `packets: "tlshello"` (TLS handshake record splitting), `""` (all writes),
//!   or `"M-N"` / `"N"` (1-based TCP write index range fragmentation), with `length`/`lengths`,
//!   `delay`/`delays`, and `maxSplit`.
//! - Stacked `Vec<TcpMask>` pipelines (arbitrary ordering and combinations).
//! - Standard TCP masks: `fragment`, `noise`, `header-custom`, `header/http`, `header/dns`,
//!   `filter`, `sudoku`, `realm`, `xmc`.

pub mod realm;
pub mod sudoku;
pub mod udp_codecs;
pub mod xmc;

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ipnet::IpNet;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::xhttp_config::Range;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalMask {
    #[serde(default)]
    tcp: Vec<Mask>,
    #[serde(default)]
    pub udp: Vec<crate::udpmask::Mask>,
    /// For the QUIC transports; the others ignore it, as Xray does.
    #[serde(default, rename = "quicParams")]
    pub quic_params: Option<crate::quic::Params>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mask {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    settings: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FragmentSettings {
    #[serde(default)]
    packets: String,
    #[serde(default)]
    length: Range,
    #[serde(default)]
    delay: Range,
    #[serde(default)]
    lengths: Vec<Range>,
    #[serde(default)]
    delays: Vec<Range>,
    #[serde(default)]
    max_split: Range,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketTarget {
    /// Split TLS ClientHello handshake record (record type 22) into multiple TLS records.
    TlsHello,
    /// Fragment every TCP write.
    All,
    /// Fragment 1-based TCP write indices in `[from, to]`.
    Range { from: usize, to: usize },
}

#[derive(Clone, Debug)]
pub struct FragmentMask {
    pub target: PacketTarget,
    lengths: Vec<Range>,
    delays: Vec<Range>,
    max_split: Range,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoiseSettings {
    #[serde(default)]
    noise: Vec<NoiseItemRaw>,
    #[serde(default)]
    _reset: Range,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoiseItemRaw {
    #[serde(default)]
    rand: Range,
    #[serde(default)]
    rand_range: Option<Range>,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    packet: serde_json::Value,
    #[serde(default)]
    delay: Range,
}

#[derive(Clone, Debug)]
pub struct NoiseItem {
    pub rand_len: Range,
    pub rand_byte_min: u8,
    pub rand_byte_max: u8,
    pub static_bytes: Vec<u8>,
    pub delay: Range,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderCustomSettings {
    #[serde(default)]
    clients: Vec<Vec<CustomTcpItemRaw>>,
    #[serde(default)]
    servers: Vec<Vec<CustomTcpItemRaw>>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomTcpItemRaw {
    #[serde(default)]
    delay: Range,
    #[serde(default)]
    rand: usize,
    #[serde(default)]
    rand_range: Option<Range>,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    packet: serde_json::Value,
}

#[derive(Clone, Debug)]
pub struct CustomTcpItem {
    pub delay: Range,
    pub rand_len: usize,
    pub rand_byte_min: u8,
    pub rand_byte_max: u8,
    pub static_bytes: Vec<u8>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderHttpSettings {
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    method: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderDnsSettings {
    #[serde(default)]
    domain: String,
}

#[derive(Default, Deserialize)]
struct FilterSettings {
    #[serde(default, rename = "blockedSourceIPs")]
    blocked_source_ips: Vec<String>,
    #[serde(default, rename = "allowedSourceIPs")]
    allowed_source_ips: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FilterMask {
    pub blocked: Vec<IpNet>,
    pub allowed: Vec<IpNet>,
}

impl FilterMask {
    pub fn permits(&self, ip: IpAddr) -> bool {
        if self.blocked.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if !self.allowed.is_empty() && !self.allowed.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug)]
pub enum TcpMask {
    Fragment(FragmentMask),
    Noise(Vec<NoiseItem>),
    HeaderCustom {
        clients: Vec<Vec<CustomTcpItem>>,
        servers: Vec<Vec<CustomTcpItem>>,
    },
    HeaderHttp {
        preamble: Vec<u8>,
    },
    HeaderDns {
        preamble: Vec<u8>,
    },
    Filter(FilterMask),
    Sudoku(sudoku::SudokuConfig),
    Realm(realm::RealmConfig),
    Xmc(xmc::XmcConfig),
}

/// Compiled `finalmask.tcp` pipeline supporting stacked masks.
/// Kept as `Fragment` name so existing callers (`config.rs`, `egress.rs`, `tls_stream.rs`, `lib.rs`)
/// remain clean while gaining full pipeline support.
#[derive(Clone, Debug)]
pub struct Fragment {
    pub masks: Vec<TcpMask>,
}

pub(crate) fn parse_ip_net(text: &str) -> Result<IpNet> {
    if let Ok(net) = text.parse::<IpNet>() {
        return Ok(net);
    }
    let ip: IpAddr = text
        .parse()
        .with_context(|| format!("invalid IP/CIDR in finalmask filter: {text:?}"))?;
    Ok(IpNet::from(ip))
}

pub(crate) fn parse_packet_bytes(kind: &str, value: &serde_json::Value) -> Result<Vec<u8>> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    match kind.to_ascii_lowercase().as_str() {
        "" | "array" => {
            if let Some(s) = value.as_str() {
                return Ok(s.as_bytes().to_vec());
            }
            let arr = value
                .as_array()
                .context("expected byte array for finalmask packet")?;
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let n = v.as_u64().context("packet array elements must be bytes")?;
                ensure!(n <= 255, "packet byte out of range");
                out.push(n as u8);
            }
            Ok(out)
        }
        "str" => Ok(value
            .as_str()
            .context("packet type=str expects a JSON string")?
            .as_bytes()
            .to_vec()),
        "hex" => {
            let s = value
                .as_str()
                .context("packet type=hex expects a JSON string")?
                .trim();
            ensure!(s.len() % 2 == 0, "hex packet must have even length");
            let mut out = Vec::with_capacity(s.len() / 2);
            for i in (0..s.len()).step_by(2) {
                out.push(u8::from_str_radix(&s[i..i + 2], 16)?);
            }
            Ok(out)
        }
        "base64" => {
            let s = value
                .as_str()
                .context("packet type=base64 expects a JSON string")?
                .trim();
            STANDARD
                .decode(s)
                .or_else(|_| URL_SAFE_NO_PAD.decode(s))
                .context("invalid base64 packet in finalmask")
        }
        "rand" => Ok(Vec::new()),
        other => bail!("unsupported finalmask packet type {other:?}"),
    }
}

fn parse_packets_spec(packets: &str) -> Result<PacketTarget> {
    let p = packets.trim();
    if p.eq_ignore_ascii_case("tlshello") {
        return Ok(PacketTarget::TlsHello);
    }
    if p.is_empty() {
        return Ok(PacketTarget::All);
    }
    let (from, to) = if let Some((a, b)) = p.split_once('-') {
        (
            a.trim()
                .parse::<usize>()
                .with_context(|| format!("invalid packets range start in {p:?}"))?,
            b.trim()
                .parse::<usize>()
                .with_context(|| format!("invalid packets range end in {p:?}"))?,
        )
    } else {
        let n = p
            .parse::<usize>()
            .with_context(|| format!("invalid packets index {p:?}"))?;
        (n, n)
    };
    ensure!(from > 0, "fragment packets range cannot start at 0");
    ensure!(from <= to, "fragment packets range start > end");
    Ok(PacketTarget::Range { from, to })
}

fn build_dns_preamble(domain: &str) -> Vec<u8> {
    let dom = if domain.is_empty() {
        "www.example.com"
    } else {
        domain
    };
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&[0x00, 0x00]); // length placeholder
    query.extend_from_slice(&[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in dom.trim_end_matches('.').split('.') {
        if !label.is_empty() && label.len() <= 63 {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
    let len = (query.len() - 2) as u16;
    query[..2].copy_from_slice(&len.to_be_bytes());
    query
}

pub(crate) fn fill_random_bytes(len: usize, min_b: u8, max_b: u8) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let mut out = vec![0u8; len];
    let _ = rand::fill(&mut out);
    if min_b > 0 || max_b < 255 {
        let lo = min_b.min(max_b) as u16;
        let hi = min_b.max(max_b) as u16;
        let span = (hi - lo) + 1;
        for b in &mut out {
            *b = (lo + (u16::from(*b) % span)) as u8;
        }
    }
    out
}

impl FinalMask {
    pub fn compile(self) -> Result<Option<Fragment>> {
        ensure!(self.udp.is_empty(), "UDP finalmask needs a QUIC transport");
        if self.tcp.is_empty() {
            return Ok(None);
        }
        let mut masks = Vec::with_capacity(self.tcp.len());
        for mask in self.tcp {
            let compiled = match mask.kind.as_str() {
                "fragment" => {
                    let settings: FragmentSettings = serde_json::from_value(mask.settings)
                        .context("unsupported fragment settings")?;
                    let target = parse_packets_spec(&settings.packets)?;
                    let or_single =
                        |list: Vec<Range>, one| if list.is_empty() { vec![one] } else { list };
                    let lengths = or_single(settings.lengths, settings.length);
                    ensure!(
                        lengths.last().is_some_and(|last| last.from > 0),
                        "fragment length cannot be 0"
                    );
                    TcpMask::Fragment(FragmentMask {
                        target,
                        lengths,
                        delays: or_single(settings.delays, settings.delay),
                        max_split: settings.max_split,
                    })
                }
                "noise" => {
                    let settings: NoiseSettings = serde_json::from_value(mask.settings)
                        .context("unsupported noise settings")?;
                    let mut items = Vec::with_capacity(settings.noise.len());
                    for raw in settings.noise {
                        let static_bytes = parse_packet_bytes(&raw.kind, &raw.packet)?;
                        ensure!(
                            static_bytes.is_empty() || raw.rand.to == 0,
                            "noise item cannot set both packet and rand"
                        );
                        let (min_b, max_b) = match raw.rand_range {
                            Some(r) => {
                                ensure!(r.from <= 255 && r.to <= 255, "invalid noise randRange");
                                (r.from as u8, r.to as u8)
                            }
                            None => (0, 255),
                        };
                        items.push(NoiseItem {
                            rand_len: raw.rand,
                            rand_byte_min: min_b,
                            rand_byte_max: max_b,
                            static_bytes,
                            delay: raw.delay,
                        });
                    }
                    TcpMask::Noise(items)
                }
                "header-custom" => {
                    let settings: HeaderCustomSettings = serde_json::from_value(mask.settings)
                        .context("unsupported header-custom settings")?;
                    let convert =
                        |seqs: Vec<Vec<CustomTcpItemRaw>>| -> Result<Vec<Vec<CustomTcpItem>>> {
                            seqs.into_iter()
                                .map(|seq| {
                                    seq.into_iter()
                                        .map(|raw| {
                                            let static_bytes =
                                                parse_packet_bytes(&raw.kind, &raw.packet)?;
                                            let (min_b, max_b) = match raw.rand_range {
                                                Some(r) => {
                                                    ensure!(
                                                        r.from <= 255 && r.to <= 255,
                                                        "invalid header-custom randRange"
                                                    );
                                                    (r.from as u8, r.to as u8)
                                                }
                                                None => (0, 255),
                                            };
                                            Ok(CustomTcpItem {
                                                delay: raw.delay,
                                                rand_len: raw.rand,
                                                rand_byte_min: min_b,
                                                rand_byte_max: max_b,
                                                static_bytes,
                                            })
                                        })
                                        .collect()
                                })
                                .collect()
                        };
                    TcpMask::HeaderCustom {
                        clients: convert(settings.clients)?,
                        servers: convert(settings.servers)?,
                    }
                }
                "header/http" => {
                    let settings: HeaderHttpSettings = if mask.settings.is_null() {
                        HeaderHttpSettings::default()
                    } else {
                        serde_json::from_value(mask.settings)
                            .context("unsupported header/http settings")?
                    };
                    let method = if settings.method.is_empty() {
                        "GET"
                    } else {
                        &settings.method
                    };
                    let path = if settings.path.is_empty() {
                        "/"
                    } else {
                        &settings.path
                    };
                    let host = if settings.host.is_empty() {
                        "www.example.com"
                    } else {
                        &settings.host
                    };
                    let preamble = format!(
                        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n"
                    )
                    .into_bytes();
                    TcpMask::HeaderHttp { preamble }
                }
                "header/dns" => {
                    let settings: HeaderDnsSettings = if mask.settings.is_null() {
                        HeaderDnsSettings::default()
                    } else {
                        serde_json::from_value(mask.settings)
                            .context("unsupported header/dns settings")?
                    };
                    TcpMask::HeaderDns {
                        preamble: build_dns_preamble(&settings.domain),
                    }
                }
                "filter" => {
                    let settings: FilterSettings = serde_json::from_value(mask.settings)
                        .context("unsupported filter settings")?;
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
                    TcpMask::Filter(FilterMask { blocked, allowed })
                }
                "sudoku" => {
                    let settings: sudoku::SudokuSettings = if mask.settings.is_null() {
                        sudoku::SudokuSettings::default()
                    } else {
                        serde_json::from_value(mask.settings)
                            .context("unsupported sudoku settings")?
                    };
                    TcpMask::Sudoku(sudoku::SudokuConfig::from_settings(settings)?)
                }
                "realm" => {
                    let settings: realm::RealmSettings = serde_json::from_value(mask.settings)
                        .context("unsupported realm settings")?;
                    TcpMask::Realm(realm::RealmConfig::from_settings(settings)?)
                }
                "xmc" => {
                    let settings: xmc::XmcSettings = serde_json::from_value(mask.settings)
                        .context("unsupported xmc settings")?;
                    TcpMask::Xmc(xmc::XmcConfig::from_settings(settings, true)?)
                }
                other => bail!("unsupported finalmask type {other}"),
            };
            masks.push(compiled);
        }
        Ok(Some(Fragment { masks }))
    }
}

impl FragmentMask {
    /// Cuts the TLS handshake record at the start of `first` into records; `None`
    /// when there is no such record. Also returns what follows it.
    pub fn records<'a>(&self, first: &'a [u8]) -> Option<(Vec<Vec<u8>>, &'a [u8])> {
        if first.len() <= 5 || first[0] != 22 {
            return None;
        }
        let end = 5 + usize::from(u16::from_be_bytes([first[3], first[4]]));
        let data = first.get(5..end)?;
        let limit = self.max_split.random();
        let mut records = Vec::new();
        let mut from = 0;
        loop {
            let range = self.lengths[records.len().min(self.lengths.len() - 1)];
            let mut to = from + range.random();
            if to > data.len() || limit > 0 && records.len() + 1 >= limit {
                to = data.len();
            }
            let mut record = first[..3].to_vec();
            record.extend_from_slice(&((to - from) as u16).to_be_bytes());
            record.extend_from_slice(&data[from..to]);
            records.push(record);
            from = to;
            if from == data.len() {
                return Some((records, &first[end..]));
            }
        }
    }

    /// Splits a raw TCP payload buffer into chunks according to `lengths` and `max_split`.
    pub fn split_raw<'a>(&self, data: &'a [u8]) -> Vec<(&'a [u8], Duration)> {
        if data.is_empty() {
            return Vec::new();
        }
        let limit = self.max_split.random();
        let mut chunks = Vec::new();
        let mut from = 0;
        loop {
            let idx = chunks.len();
            let range = self.lengths[idx.min(self.lengths.len() - 1)];
            let mut to = from + range.random().max(1);
            if to > data.len() || (limit > 0 && idx + 1 >= limit) {
                to = data.len();
            }
            let delay_range = self.delays[idx.min(self.delays.len() - 1)];
            let delay = if delay_range.to > 0 {
                Duration::from_millis(delay_range.random() as u64)
            } else {
                Duration::ZERO
            };
            chunks.push((&data[from..to], delay));
            from = to;
            if from >= data.len() {
                return chunks;
            }
        }
    }

    pub fn applies_to_write(&self, write_index: usize) -> bool {
        match self.target {
            PacketTarget::TlsHello => write_index == 1,
            PacketTarget::All => true,
            PacketTarget::Range { from, to } => (from..=to).contains(&write_index),
        }
    }

    async fn write_tls_hello(
        &self,
        socket: &mut (impl AsyncWrite + Unpin),
        first: &[u8],
    ) -> io::Result<()> {
        let Some((records, rest)) = self.records(first) else {
            return socket.write_all(first).await;
        };
        if self.delays.len() == 1 && self.delays[0].to == 0 {
            socket.write_all(&records.concat()).await?;
        } else {
            for (index, record) in records.iter().enumerate() {
                socket.write_all(record).await?;
                socket.flush().await?;
                let delay = self.delays[index.min(self.delays.len() - 1)];
                if delay.to > 0 {
                    tokio::time::sleep(Duration::from_millis(delay.random() as u64)).await;
                }
            }
        }
        socket.write_all(rest).await?;
        socket.flush().await
    }

    async fn write_raw_fragmented(
        &self,
        socket: &mut (impl AsyncWrite + Unpin),
        data: &[u8],
    ) -> io::Result<()> {
        for (chunk, delay) in self.split_raw(data) {
            socket.write_all(chunk).await?;
            socket.flush().await?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        Ok(())
    }
}

impl Fragment {
    /// Returns true if any mask in this pipeline only applies to TLS/REALITY handshakes.
    pub fn requires_tls(&self) -> bool {
        self.masks.iter().any(|m| {
            matches!(
                m,
                TcpMask::Fragment(FragmentMask {
                    target: PacketTarget::TlsHello,
                    ..
                })
            )
        })
    }

    /// Returns true if the pipeline needs a stream-level `MaskedTcpStream` wrapper
    /// (for multi-packet fragmentation `"M-N"` / `""`, bidirectional masks like `sudoku`/`realm`/`xmc`,
    /// or stacked masks).
    pub fn needs_stream_wrapper(&self) -> bool {
        self.masks.len() > 1
            || self.masks.iter().any(|m| {
                !matches!(
                    m,
                    TcpMask::Fragment(FragmentMask {
                        target: PacketTarget::TlsHello,
                        ..
                    }) | TcpMask::Filter(_)
                )
            })
    }

    /// Checks whether all `Filter` masks in the pipeline permit `peer_ip`.
    pub fn permits_peer(&self, peer_ip: IpAddr) -> bool {
        self.masks.iter().all(|m| match m {
            TcpMask::Filter(f) => f.permits(peer_ip),
            _ => true,
        })
    }

    /// Emits any preamble masks (`noise`, `header-custom`, `header/http`, `header/dns`, `realm`)
    /// onto `socket` before the first application payload.
    pub async fn emit_preambles(
        &self,
        socket: &mut (impl AsyncWrite + Unpin),
        is_server: bool,
    ) -> io::Result<()> {
        for mask in &self.masks {
            match mask {
                TcpMask::Noise(items) => {
                    for item in items {
                        let bytes = if !item.static_bytes.is_empty() {
                            item.static_bytes.clone()
                        } else {
                            let len = item.rand_len.random();
                            fill_random_bytes(len, item.rand_byte_min, item.rand_byte_max)
                        };
                        if !bytes.is_empty() {
                            socket.write_all(&bytes).await?;
                            socket.flush().await?;
                        }
                        if item.delay.to > 0 {
                            tokio::time::sleep(Duration::from_millis(item.delay.random() as u64))
                                .await;
                        }
                    }
                }
                TcpMask::HeaderCustom { clients, servers } => {
                    let seqs = if is_server { servers } else { clients };
                    for seq in seqs {
                        for item in seq {
                            let bytes = if !item.static_bytes.is_empty() {
                                item.static_bytes.clone()
                            } else {
                                fill_random_bytes(
                                    item.rand_len,
                                    item.rand_byte_min,
                                    item.rand_byte_max,
                                )
                            };
                            if !bytes.is_empty() {
                                socket.write_all(&bytes).await?;
                                socket.flush().await?;
                            }
                            if item.delay.to > 0 {
                                tokio::time::sleep(Duration::from_millis(
                                    item.delay.random() as u64,
                                ))
                                .await;
                            }
                        }
                    }
                }
                TcpMask::HeaderHttp { preamble } | TcpMask::HeaderDns { preamble } => {
                    if !is_server && !preamble.is_empty() {
                        socket.write_all(preamble).await?;
                        socket.flush().await?;
                    }
                }
                TcpMask::Realm(cfg) => {
                    let ty = if is_server {
                        realm::PunchPacketType::Ack
                    } else {
                        realm::PunchPacketType::Hello
                    };
                    let pkt = cfg
                        .encode_tcp_punch(ty)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    socket.write_all(&pkt).await?;
                    socket.flush().await?;
                }
                TcpMask::Fragment(_) | TcpMask::Filter(_) | TcpMask::Sudoku(_) | TcpMask::Xmc(_) => {
                }
            }
        }
        Ok(())
    }

    /// Writes the first bytes of a connection through the compiled TCP finalmask pipeline.
    pub async fn write(
        &self,
        socket: &mut (impl AsyncWrite + Unpin),
        first: &[u8],
    ) -> io::Result<()> {
        self.emit_preambles(socket, false).await?;
        for mask in &self.masks {
            if let TcpMask::Fragment(frag) = mask {
                if frag.applies_to_write(1) {
                    return match frag.target {
                        PacketTarget::TlsHello => frag.write_tls_hello(socket, first).await,
                        PacketTarget::All | PacketTarget::Range { .. } => {
                            frag.write_raw_fragmented(socket, first).await
                        }
                    };
                }
            }
        }
        socket.write_all(first).await?;
        socket.flush().await
    }

    /// Wraps a bidirectional stream with per-write and per-read TCP finalmask processing
    /// (supporting `sudoku`, `realm`, `xmc`, `packets: "1-3"` / `"M-N"` / `""`, and stacked masks).
    pub fn wrap<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self: &Arc<Self>,
        inner: S,
        is_server: bool,
    ) -> MaskedTcpStream<S> {
        let mut codecs = Vec::new();
        for mask in &self.masks {
            match mask {
                TcpMask::Sudoku(cfg) => {
                    codecs.push(StreamCodec::Sudoku(cfg.new_tcp_state(is_server)));
                }
                TcpMask::Realm(cfg) => {
                    codecs.push(StreamCodec::Realm(realm::RealmTcpState::new(
                        cfg.clone(),
                        is_server,
                    )));
                }
                TcpMask::Xmc(cfg) => {
                    if let Ok(state) = xmc::XmcTcpState::new(cfg.clone(), is_server) {
                        codecs.push(StreamCodec::Xmc(state));
                    }
                }
                TcpMask::HeaderCustom { clients, servers } => {
                    let expected_in = if is_server { clients } else { servers };
                    let expected_len: usize = expected_in
                        .iter()
                        .flat_map(|seq| seq.iter())
                        .map(|item| {
                            if !item.static_bytes.is_empty() {
                                item.static_bytes.len()
                            } else {
                                item.rand_len
                            }
                        })
                        .sum();
                    if expected_len > 0 {
                        codecs.push(StreamCodec::StripPrefix {
                            remaining: expected_len,
                        });
                    }
                }
                _ => {}
            }
        }

        MaskedTcpStream {
            inner,
            pipeline: self.clone(),
            is_server,
            preamble_sent: false,
            write_count: 0,
            queue: Vec::new(),
            sleep: None,
            pending_write_len: None,
            codecs,
            read_decoded: Vec::new(),
            read_pos: 0,
            read_scratch: vec![0u8; 16 * 1024],
        }
    }
}

#[derive(Debug)]
enum StreamCodec {
    Sudoku(sudoku::SudokuTcpState),
    Realm(realm::RealmTcpState),
    Xmc(xmc::XmcTcpState),
    StripPrefix { remaining: usize },
}

/// Stream wrapper applying a stacked `finalmask.tcp` pipeline across reads and writes.
pub struct MaskedTcpStream<S> {
    inner: S,
    pipeline: Arc<Fragment>,
    is_server: bool,
    preamble_sent: bool,
    write_count: usize,
    /// Queued `(chunk, offset, delay_after)` segments waiting to be flushed to `inner`.
    queue: Vec<(Vec<u8>, usize, Duration)>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Length of the in-flight `poll_write` buffer currently draining from `queue`.
    pending_write_len: Option<usize>,
    /// Bidirectional stream codecs (applied in forward order on write, reverse order on read).
    codecs: Vec<StreamCodec>,
    read_decoded: Vec<u8>,
    read_pos: usize,
    read_scratch: Vec<u8>,
}

impl<S: AsyncRead + Unpin> AsyncRead for MaskedTcpStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.codecs.is_empty() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            if this.read_pos < this.read_decoded.len() {
                let avail = &this.read_decoded[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos >= this.read_decoded.len() {
                    this.read_decoded.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            let mut read_buf = ReadBuf::new(&mut this.read_scratch);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read_buf))?;
            let n = read_buf.filled().len();
            if n == 0 {
                return Poll::Ready(Ok(()));
            }

            // Decode through codecs in reverse order (outermost wire layer first).
            let mut cur = this.read_scratch[..n].to_vec();
            for codec in this.codecs.iter_mut().rev() {
                let mut next = Vec::with_capacity(cur.len());
                let res = match codec {
                    StreamCodec::Sudoku(s) => s.decode_read(&cur, &mut next),
                    StreamCodec::Realm(r) => r.decode_read(&cur, &mut next),
                    StreamCodec::Xmc(x) => x.decode_read(&cur, &mut next),
                    StreamCodec::StripPrefix { remaining } => {
                        if *remaining == 0 {
                            next.extend_from_slice(&cur);
                        } else if cur.len() <= *remaining {
                            *remaining -= cur.len();
                        } else {
                            next.extend_from_slice(&cur[*remaining..]);
                            *remaining = 0;
                        }
                        Ok(())
                    }
                };
                if let Err(err) = res {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        err.to_string(),
                    )));
                }
                cur = next;
                if cur.is_empty() {
                    break;
                }
            }
            if !cur.is_empty() {
                this.read_decoded.extend_from_slice(&cur);
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> MaskedTcpStream<S> {
    fn enqueue_preambles(&mut self) -> io::Result<()> {
        if self.preamble_sent {
            return Ok(());
        }
        self.preamble_sent = true;
        for mask in &self.pipeline.masks {
            match mask {
                TcpMask::Noise(items) => {
                    for item in items {
                        let bytes = if !item.static_bytes.is_empty() {
                            item.static_bytes.clone()
                        } else {
                            fill_random_bytes(
                                item.rand_len.random(),
                                item.rand_byte_min,
                                item.rand_byte_max,
                            )
                        };
                        let delay = if item.delay.to > 0 {
                            Duration::from_millis(item.delay.random() as u64)
                        } else {
                            Duration::ZERO
                        };
                        if !bytes.is_empty() || !delay.is_zero() {
                            self.queue.push((bytes, 0, delay));
                        }
                    }
                }
                TcpMask::HeaderCustom { clients, servers } => {
                    let seqs = if self.is_server { servers } else { clients };
                    for seq in seqs {
                        for item in seq {
                            let bytes = if !item.static_bytes.is_empty() {
                                item.static_bytes.clone()
                            } else {
                                fill_random_bytes(
                                    item.rand_len,
                                    item.rand_byte_min,
                                    item.rand_byte_max,
                                )
                            };
                            let delay = if item.delay.to > 0 {
                                Duration::from_millis(item.delay.random() as u64)
                            } else {
                                Duration::ZERO
                            };
                            if !bytes.is_empty() || !delay.is_zero() {
                                self.queue.push((bytes, 0, delay));
                            }
                        }
                    }
                }
                TcpMask::HeaderHttp { preamble } | TcpMask::HeaderDns { preamble } => {
                    if !self.is_server && !preamble.is_empty() {
                        self.queue.push((preamble.clone(), 0, Duration::ZERO));
                    }
                }
                TcpMask::Fragment(_)
                | TcpMask::Filter(_)
                | TcpMask::Sudoku(_)
                | TcpMask::Realm(_)
                | TcpMask::Xmc(_) => {}
            }
        }
        Ok(())
    }

    fn encode_payload(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        let mut data = buf.to_vec();
        for codec in &mut self.codecs {
            data = match codec {
                StreamCodec::Sudoku(s) => s.encode_write(&data),
                StreamCodec::Realm(r) => {
                    let mut out = Vec::new();
                    if let Some(punch) = r
                        .take_outgoing_punch()
                        .map_err(|e| io::Error::other(e.to_string()))?
                    {
                        out.extend_from_slice(&punch);
                    }
                    out.extend_from_slice(&data);
                    out
                }
                StreamCodec::Xmc(x) => x.encode_write(&data),
                StreamCodec::StripPrefix { .. } => data,
            };
        }
        Ok(data)
    }

    fn poll_drain(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(sleep) = &mut self.sleep {
                ready!(sleep.as_mut().poll(cx));
                self.sleep = None;
            }
            let Some((bytes, pos, delay)) = self.queue.first_mut() else {
                return Poll::Ready(Ok(()));
            };
            while *pos < bytes.len() {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &bytes[*pos..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte in MaskedTcpStream",
                    )));
                }
                *pos += n;
            }
            let d = *delay;
            self.queue.remove(0);
            if !d.is_zero() {
                self.sleep = Some(Box::pin(tokio::time::sleep(d)));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MaskedTcpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(len) = self.pending_write_len {
            ready!(self.poll_drain(cx))?;
            self.pending_write_len = None;
            return Poll::Ready(Ok(len));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain(cx))?;
        self.enqueue_preambles()?;
        self.write_count += 1;
        let count = self.write_count;

        let encoded = if self.codecs.is_empty() {
            None
        } else {
            Some(self.encode_payload(buf)?)
        };
        let wire_buf: &[u8] = encoded.as_deref().unwrap_or(buf);

        let mut handled = false;
        let masks = self.pipeline.masks.clone();
        for mask in &masks {
            if let TcpMask::Fragment(frag) = mask {
                if frag.applies_to_write(count) {
                    match frag.target {
                        PacketTarget::TlsHello => {
                            if let Some((records, rest)) = frag.records(wire_buf) {
                                if frag.delays.len() == 1 && frag.delays[0].to == 0 {
                                    self.queue.push((records.concat(), 0, Duration::ZERO));
                                } else {
                                    for (idx, rec) in records.into_iter().enumerate() {
                                        let dr = frag.delays[idx.min(frag.delays.len() - 1)];
                                        let d = if dr.to > 0 {
                                            Duration::from_millis(dr.random() as u64)
                                        } else {
                                            Duration::ZERO
                                        };
                                        self.queue.push((rec, 0, d));
                                    }
                                }
                                if !rest.is_empty() {
                                    self.queue.push((rest.to_vec(), 0, Duration::ZERO));
                                }
                                handled = true;
                                break;
                            }
                        }
                        PacketTarget::All | PacketTarget::Range { .. } => {
                            for (chunk, delay) in frag.split_raw(wire_buf) {
                                self.queue.push((chunk.to_vec(), 0, delay));
                            }
                            handled = true;
                            break;
                        }
                    }
                }
            }
        }

        if !handled {
            if self.queue.is_empty() && encoded.is_none() {
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
            self.queue.push((wire_buf.to_vec(), 0, Duration::ZERO));
        }

        match self.poll_drain(cx)? {
            Poll::Ready(()) => Poll::Ready(Ok(buf.len())),
            Poll::Pending => {
                self.pending_write_len = Some(buf.len());
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn fragment(settings: serde_json::Value) -> Fragment {
        let mask: FinalMask = serde_json::from_value(
            serde_json::json!({"tcp": [{"type": "fragment", "settings": settings}]}),
        )
        .unwrap();
        mask.compile().unwrap().unwrap()
    }

    #[test]
    fn splits_the_first_record_within_the_limits() {
        let pipeline = fragment(serde_json::json!(
            {"packets": "tlshello", "length": "100-200", "delay": "10-20", "maxSplit": "3-6"}));
        let TcpMask::Fragment(ref frag) = pipeline.masks[0] else {
            panic!("expected fragment mask");
        };
        let body: Vec<u8> = (0..1000).map(|i| i as u8).collect();
        let mut first = vec![22, 3, 1, 3, 232];
        first.extend(&body);
        first.extend([20, 3, 3, 0, 1, 1]);
        let (records, rest) = frag.records(&first).unwrap();
        assert!((3..=6).contains(&records.len()), "{}", records.len());
        assert!(
            records[..records.len() - 1]
                .iter()
                .all(|r| (105..=205).contains(&r.len()))
        );
        assert!(records.iter().all(|record| record[..3] == [22, 3, 1]));
        let joined: Vec<u8> = records
            .iter()
            .flat_map(|record| record[5..].to_vec())
            .collect();
        assert_eq!(joined, body);
        assert_eq!(rest, [20, 3, 3, 0, 1, 1]);
        assert!(frag.records(b"GET / HTTP/1.1").is_none());
    }

    #[test]
    fn packets_range_and_validation() {
        let f = fragment(serde_json::json!({"packets": "1-3", "length": "10-20"}));
        let TcpMask::Fragment(ref fm) = f.masks[0] else {
            panic!();
        };
        assert_eq!(fm.target, PacketTarget::Range { from: 1, to: 3 });
        assert!(fm.applies_to_write(1));
        assert!(fm.applies_to_write(2));
        assert!(fm.applies_to_write(3));
        assert!(!fm.applies_to_write(4));

        for bad in ["0-3", "3-1", "abc"] {
            let mask: FinalMask = serde_json::from_value(serde_json::json!({
                "tcp": [{"type": "fragment", "settings": {"packets": bad, "length": "10-20"}}]
            }))
            .unwrap();
            assert!(mask.compile().is_err(), "expected error for packets={bad:?}");
        }
    }

    #[test]
    fn unknown_masks_are_refused() {
        let mask: FinalMask =
            serde_json::from_value(serde_json::json!({"tcp": [{"type": "unknown-mask"}]})).unwrap();
        assert!(mask.compile().is_err());
    }

    #[tokio::test]
    async fn stacked_tcp_finalmasks_noise_http_and_packet_range_fragment() {
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [
                {"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1/32"]}},
                {"type": "noise", "settings": {"noise": [{"type": "str", "packet": "NOISE!"}]}},
                {"type": "header/http", "settings": {"host": "cdn.example", "path": "/api"}},
                {"type": "fragment", "settings": {"packets": "1-2", "length": "5-5", "delay": "0-0"}}
            ]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());
        assert_eq!(pipeline.masks.len(), 4);
        assert!(pipeline.permits_peer("127.0.0.1".parse().unwrap()));
        assert!(!pipeline.permits_peer("10.0.0.1".parse().unwrap()));

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut masked = pipeline.wrap(client_io, false);

        let writer = async {
            masked.write_all(b"0123456789").await.unwrap();
            masked.flush().await.unwrap();
            masked.write_all(b"abcdefghij").await.unwrap();
            masked.flush().await.unwrap();
            masked.write_all(b"THIRD_UNSPLIT").await.unwrap();
            masked.flush().await.unwrap();
            masked.shutdown().await.unwrap();
        };
        let reader = async {
            let mut all = Vec::new();
            server_io.read_to_end(&mut all).await.unwrap();
            all
        };
        let (_, received) = tokio::join!(writer, reader);
        let expected_http = b"GET /api HTTP/1.1\r\nHost: cdn.example\r\nConnection: keep-alive\r\n\r\n";
        let mut expected = Vec::new();
        expected.extend_from_slice(b"NOISE!");
        expected.extend_from_slice(expected_http);
        expected.extend_from_slice(b"0123456789abcdefghijTHIRD_UNSPLIT");
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn header_dns_and_header_custom_emit_valid_wire_bytes() {
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [
                {"type": "header/dns", "settings": {"domain": "test.example"}},
                {"type": "header-custom", "settings": {
                    "clients": [[{"type": "hex", "packet": "deadbeef"}]]
                }}
            ]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());
        let mut out = Vec::new();
        pipeline.write(&mut out, b"PAYLOAD").await.unwrap();
        let dns_len = u16::from_be_bytes([out[0], out[1]]) as usize;
        assert!(dns_len > 12);
        assert_eq!(&out[2 + dns_len..2 + dns_len + 4], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(&out[2 + dns_len + 4..], b"PAYLOAD");
    }

    #[tokio::test]
    async fn sudoku_tcp_bidirectional_roundtrip_all_layouts() {
        let configs = vec![
            serde_json::json!({"password": "test-password", "ascii": "prefer_entropy", "paddingMin": 10, "paddingMax": 25}),
            serde_json::json!({"password": "ascii-password", "ascii": "prefer_ascii", "paddingMin": 5, "paddingMax": 15}),
            serde_json::json!({"password": "custom-password", "customTable": "xpxvvpvv", "paddingMin": 0, "paddingMax": 10}),
            serde_json::json!({"password": "multi-password", "customTables": ["xpxvvpvv", "xxppvvvv"], "paddingMin": 5, "paddingMax": 20}),
        ];

        for settings in configs {
            let mask: FinalMask = serde_json::from_value(serde_json::json!({
                "tcp": [{"type": "sudoku", "settings": settings}]
            }))
            .unwrap();
            let pipeline = Arc::new(mask.compile().unwrap().unwrap());

            let (client_io, server_io) = tokio::io::duplex(65536);
            let mut client = pipeline.wrap(client_io, false);
            let mut server = pipeline.wrap(server_io, true);

            let c2s_msg: Vec<u8> = (0..512).map(|i| (i * 37 + 13) as u8).collect();
            let s2c_msg: Vec<u8> = (0..777).map(|i| (i * 53 + 7) as u8).collect();

            let c2s_expected = c2s_msg.clone();
            let s2c_expected = s2c_msg.clone();

            let client_task = async move {
                client.write_all(&c2s_msg).await.unwrap();
                client.flush().await.unwrap();
                let mut got = vec![0u8; s2c_expected.len()];
                client.read_exact(&mut got).await.unwrap();
                assert_eq!(got, s2c_expected);
            };
            let server_task = async move {
                let mut got = vec![0u8; c2s_expected.len()];
                server.read_exact(&mut got).await.unwrap();
                assert_eq!(got, c2s_expected);
                server.write_all(&s2c_msg).await.unwrap();
                server.flush().await.unwrap();
            };
            tokio::join!(client_task, server_task);
        }
    }

    #[tokio::test]
    async fn realm_tcp_bidirectional_roundtrip_and_punch_codec() {
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [{
                "type": "realm",
                "settings": {
                    "url": "realm://my-secret-token@relay.example.com:8443/room-42",
                    "stunServers": ["stun.l.google.com:19302"],
                    "ipMode": "v4"
                }
            }]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());
        let TcpMask::Realm(ref cfg) = pipeline.masks[0] else {
            panic!("expected realm mask");
        };
        assert_eq!(cfg.scheme, "https");
        assert_eq!(cfg.host, "relay.example.com");
        assert_eq!(cfg.port, 8443);
        assert_eq!(cfg.token, "my-secret-token");
        assert_eq!(cfg.id, "room-42");

        // Direct Go-compatible punch packet encode/decode
        let wire = realm::encode_punch_packet(realm::PunchPacketType::Hello, &cfg.meta).unwrap();
        let decoded = realm::decode_punch_packet(&wire, &cfg.meta).unwrap();
        assert_eq!(decoded.packet_type, realm::PunchPacketType::Hello);

        // Bidirectional TCP loopback roundtrip
        let (client_io, server_io) = tokio::io::duplex(16384);
        let mut client = pipeline.wrap(client_io, false);
        let mut server = pipeline.wrap(server_io, true);

        let c_task = async move {
            client.write_all(b"hello-from-realm-client").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 23];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello-from-realm-server");
        };
        let s_task = async move {
            let mut got = [0u8; 23];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello-from-realm-client");
            server.write_all(b"hello-from-realm-server").await.unwrap();
            server.flush().await.unwrap();
        };
        tokio::join!(c_task, s_task);
    }

    #[tokio::test]
    async fn xmc_tcp_bidirectional_roundtrip_and_cfb8() {
        // Test AES-128-CFB8 directly
        let key = [0x42u8; 16];
        let iv = [0x24u8; 16];
        let mut enc = xmc::Aes128Cfb8::new_encrypt(&key, &iv);
        let mut dec = xmc::Aes128Cfb8::new_decrypt(&key, &iv);
        let mut data = b"Minecraft 26.1.2 protocol 775 CFB8 stream test!".to_vec();
        let orig = data.clone();
        enc.apply(&mut data);
        assert_ne!(data, orig);
        dec.apply(&mut data);
        assert_eq!(data, orig);

        // Full XMC TCP JSON config + bidirectional loopback roundtrip
        let mask: FinalMask = serde_json::from_value(serde_json::json!({
            "tcp": [{
                "type": "xmc",
                "settings": {
                    "hostname": "mc.example.com",
                    "password": "mc-shared-password",
                    "profiles": [{
                        "username": "Steve_01",
                        "uuid": "550e8400-e29b-41d4-a716-446655440000",
                        "texturesValue": "eyJ0ZXh0dXJlcyI6e319",
                        "texturesSignature": "c2lnbmF0dXJl"
                    }]
                }
            }]
        }))
        .unwrap();
        let pipeline = Arc::new(mask.compile().unwrap().unwrap());

        let (client_io, server_io) = tokio::io::duplex(16384);
        let mut client = pipeline.wrap(client_io, false);
        let mut server = pipeline.wrap(server_io, true);

        let c_task = async move {
            client.write_all(b"xmc-client-payload-12345").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 24];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"xmc-server-payload-67890");
        };
        let s_task = async move {
            let mut got = [0u8; 24];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"xmc-client-payload-12345");
            server.write_all(b"xmc-server-payload-67890").await.unwrap();
            server.flush().await.unwrap();
        };
        tokio::join!(c_task, s_task);
    }
}
