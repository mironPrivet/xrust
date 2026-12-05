use std::hash::Hasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::client::ClientHelloProfile;
use rustls::client::danger::{
    HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
    VerifiedIdentity,
};
use rustls::crypto::{
    Identity, SignatureScheme, WebPkiSupportedAlgorithms, verify_tls12_signature,
    verify_tls13_signature,
};
use rustls::error::CertificateError;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientSide};
use serde::Deserialize;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use uuid::Uuid;

use crate::address::{self, HappyEyeballs, Strategy};
use crate::backend::Tunnel;
use crate::quic::Congestion;
use crate::routing::{Host, Router, Target, validate_domain};
use crate::tls_stream::TlsStream;
use crate::transport::{self, GrpcSettings, Transport, WsSettings};
use crate::vless::{VISION_FLOW, put_target};
use crate::xhttp_client;
use crate::xhttp_link::{self, Link, Version};

#[derive(Deserialize)]
pub struct Outbound {
    pub tag: String,
    pub protocol: String,
    #[serde(default)]
    pub settings: serde_json::Value,
    #[serde(rename = "streamSettings", default)]
    pub stream: serde_json::Value,
    #[serde(rename = "sendThrough", default)]
    pub send_through: Option<IpAddr>,
    #[serde(default)]
    pub mux: Option<MuxSettings>,
    #[serde(rename = "targetStrategy", default)]
    pub _target_strategy: Option<String>,
    #[serde(rename = "proxySettings", default)]
    pub _proxy_settings: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuxSettings {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    _concurrency: i32,
    #[serde(default)]
    _xudp_concurrency: i32,
    #[serde(default, rename = "xudpProxyUDP443")]
    _xudp_proxy_udp443: String,
}

#[derive(Clone, Default)]
pub struct DnsOutbound {
    pub _network: String,
    pub address: Option<IpAddr>,
    pub port: u16,
    pub non_ip_query: String,
    pub block_types: Vec<u16>,
}

impl DnsOutbound {
    fn compile(settings: serde_json::Value) -> Result<Self> {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Raw {
            #[serde(default, alias = "rewriteNetwork")]
            network: String,
            #[serde(default, alias = "rewriteAddress")]
            address: String,
            #[serde(default, alias = "rewritePort")]
            port: u16,
            #[serde(default, rename = "nonIPQuery")]
            non_ip_query: String,
            #[serde(default)]
            block_types: Vec<u16>,
            #[serde(default)]
            _user_level: u32,
        }
        let raw: Raw = if settings.is_null() {
            Raw::default()
        } else {
            serde_json::from_value(settings).context("invalid dns outbound settings")?
        };
        let address = if raw.address.is_empty() {
            None
        } else {
            Some(
                raw.address
                    .parse::<IpAddr>()
                    .with_context(|| format!("invalid dns outbound address: {}", raw.address))?,
            )
        };
        Ok(Self {
            _network: raw.network.to_ascii_lowercase(),
            address,
            port: if raw.port == 0 { 53 } else { raw.port },
            non_ip_query: if raw.non_ip_query.is_empty() {
                "drop".into()
            } else {
                raw.non_ip_query.to_ascii_lowercase()
            },
            block_types: raw.block_types,
        })
    }

    pub fn blocks_type(&self, qtype: u16) -> bool {
        self.block_types.contains(&qtype)
    }

    pub fn forward_addr(&self) -> Option<SocketAddr> {
        self.address.map(|ip| SocketAddr::new(ip, self.port))
    }
}

#[derive(Clone)]
pub enum Egress {
    Direct(Direct),
    Block,
    BlockHttp,
    Loopback(String),
    Dns(DnsOutbound),
    Http(HttpProxy),
    Socks(SocksProxy),
    Vless(VlessProxy),
    Shadowsocks(crate::shadowsocks::Remote),
    Hysteria(crate::hysteria_out::Outbound),
}

impl Egress {
    pub fn reset_connections(&self) {
        if let Self::Vless(vless) = self {
            vless.transport.reset_connections();
            vless.reset_fingerprint_fallback();
            if let Some(dl) = &vless.download {
                dl.transport.reset_connections();
                dl.reset_fingerprint_fallback();
            }
        }
    }

    pub fn dialer_proxy(&self) -> Option<&str> {
        match self {
            Self::Direct(direct) => direct.dialer_proxy(),
            Self::Vless(vless) => vless.dialer_proxy(),
            _ => None,
        }
    }

    pub fn compile(outbound: Outbound) -> Result<Self> {
        if let Some(name) = crate::retired::named(&outbound.protocol) {
            bail!("{}", crate::retired::message(name));
        }
        let settings = outbound.settings;
        let stream = outbound.stream;
        if outbound.mux.is_some_and(|mux| mux.enabled) {
            eprintln!(
                "outbound {}: mux is not implemented, tunnels are not multiplexed",
                outbound.tag
            );
        }
        let empty = |value: &serde_json::Value| {
            value.is_null() || value.as_object().is_some_and(|v| v.is_empty())
        };
        ensure!(
            matches!(outbound.protocol.as_str(), "vless" | "freedom" | "hysteria")
                || empty(&stream),
            "unsupported outbound stream settings"
        );
        ensure!(
            outbound.send_through.is_none() || outbound.protocol == "freedom",
            "sendThrough is supported only for freedom outbound"
        );
        Ok(match outbound.protocol.as_str() {
            "freedom" | "direct" => Self::Direct(Direct::compile(settings, stream, outbound.send_through)?),
            "blackhole" | "block" => {
                if empty(&settings) {
                    Self::Block
                } else {
                    match settings.pointer("/response/type").and_then(|v| v.as_str()) {
                        None | Some("none") => Self::Block,
                        Some("http") => Self::BlockHttp,
                        Some(other) => bail!("unsupported blackhole response type: {other}"),
                    }
                }
            }
            "loopback" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct LoopbackSettings {
                    inbound_tag: String,
                }
                let lb: LoopbackSettings =
                    serde_json::from_value(settings).context("invalid loopback outbound settings")?;
                ensure!(!lb.inbound_tag.is_empty(), "loopback inboundTag is empty");
                Self::Loopback(lb.inbound_tag)
            }
            "dns" => Self::Dns(DnsOutbound::compile(settings)?),
            "http" => {
                let proxy: HttpSettings = serde_json::from_value(settings)?;
                Self::Http(only(proxy.servers, "HTTP server")?)
            }
            "socks" => {
                let server = if settings.get("servers").is_some() {
                    only(
                        serde_json::from_value::<SocksSettings>(settings)?.servers,
                        "SOCKS server",
                    )?
                } else {
                    serde_json::from_value(settings)?
                };
                Self::Socks(SocksProxy::from_config(server)?)
            }
            "vless" => Self::Vless(VlessProxy::compile(settings, stream)?),
            "shadowsocks" => Self::Shadowsocks(crate::shadowsocks::Remote::parse(settings)?),
            "hysteria" => Self::Hysteria(hysteria(settings, stream)?),
            _ => bail!("unsupported native outbound {}", outbound.protocol),
        })
    }
}
/// Xray also takes one server written directly into `settings`.
fn nested_vless(mut settings: serde_json::Value) -> serde_json::Value {
    let Some(flat) = settings
        .as_object_mut()
        .filter(|object| object.contains_key("address") && !object.contains_key("vnext"))
    else {
        return settings;
    };
    let address = flat.remove("address");
    let port = flat.remove("port");
    let user = std::mem::take(flat);
    serde_json::json!({"vnext": [{"address": address, "port": port, "users": [user]}]})
}

fn parse_redirect(text: &str) -> Result<(Option<Host>, u16)> {
    let text = text.trim();
    let (host_str, port_str) = if let Some(rest) = text.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .context("invalid IPv6 redirect format; expected [addr]:port")?;
        (h, p)
    } else if let Some((h, p)) = text.rsplit_once(':') {
        (h, p)
    } else {
        bail!("invalid freedom redirect {text:?}; expected host:port or :port");
    };
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid redirect port in {text:?}"))?;
    let host = if host_str.is_empty() {
        None
    } else if let Ok(ip) = host_str.parse::<IpAddr>() {
        Some(Host::Ip(ip))
    } else {
        validate_domain(host_str)?;
        Some(Host::Name(host_str.to_owned()))
    };
    Ok((host, port))
}

fn only<T>(mut items: Vec<T>, description: &str) -> Result<T> {
    ensure!(items.len() == 1, "expected one {description}");
    Ok(items.pop().unwrap())
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FreedomFragmentConfig {
    #[serde(default)]
    packets: String,
    #[serde(default)]
    length: crate::xhttp_config::Range,
    #[serde(default, alias = "delay")]
    interval: crate::xhttp_config::Range,
    #[serde(default)]
    max_split: crate::xhttp_config::Range,
}

#[derive(Clone, Debug)]
pub struct FreedomFragment {
    tls_hello: bool,
    from_packet: usize,
    to_packet: usize,
    length: crate::xhttp_config::Range,
    interval: crate::xhttp_config::Range,
    max_split: crate::xhttp_config::Range,
}

impl FreedomFragment {
    fn compile(cfg: FreedomFragmentConfig) -> Result<Self> {
        let (tls_hello, from_packet, to_packet) =
            if cfg.packets.eq_ignore_ascii_case("tlshello") || cfg.packets.is_empty() {
                (true, 1, 1)
            } else {
                let (a, b) = cfg
                    .packets
                    .split_once('-')
                    .unwrap_or((&cfg.packets, &cfg.packets));
                let from: usize = a.parse().context("invalid freedom fragment packets")?;
                let to: usize = b.parse().context("invalid freedom fragment packets")?;
                ensure!(
                    from >= 1 && from <= to,
                    "invalid freedom fragment packet range"
                );
                (false, from, to)
            };
        ensure!(cfg.length.from > 0, "freedom fragment length cannot be 0");
        Ok(Self {
            tls_hello,
            from_packet,
            to_packet,
            length: cfg.length,
            interval: cfg.interval,
            max_split: cfg.max_split,
        })
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoiseConfig {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    packet: String,
    #[serde(default)]
    delay: crate::xhttp_config::Range,
    #[serde(default)]
    apply_to: String,
}

#[derive(Clone)]
enum NoisePayload {
    Rand(crate::xhttp_config::Range),
    Fixed(Vec<u8>),
}

#[derive(Clone)]
pub struct Noise {
    payload: NoisePayload,
    delay: crate::xhttp_config::Range,
    apply_to: String,
}

impl Noise {
    fn compile(cfg: NoiseConfig) -> Result<Self> {
        let payload = match cfg.kind.to_ascii_lowercase().as_str() {
            "" | "rand" => {
                let range: crate::xhttp_config::Range = if cfg.packet.is_empty() {
                    serde_json::from_value(serde_json::json!("10-20"))?
                } else {
                    serde_json::from_value(serde_json::Value::String(cfg.packet))?
                };
                NoisePayload::Rand(range)
            }
            "str" => NoisePayload::Fixed(cfg.packet.into_bytes()),
            "base64" => {
                let bytes = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    cfg.packet.trim(),
                )
                .or_else(|_| {
                    base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        cfg.packet.trim(),
                    )
                })
                .context("invalid noise base64 packet")?;
                NoisePayload::Fixed(bytes)
            }
            other => bail!("unsupported freedom noise type {other:?}"),
        };
        let apply_to = cfg.apply_to.to_ascii_lowercase();
        ensure!(
            matches!(apply_to.as_str(), "" | "ip" | "ipv4" | "ipv6"),
            "unsupported noise applyTo {apply_to:?}"
        );
        Ok(Self {
            payload,
            delay: cfg.delay,
            apply_to,
        })
    }

    fn matches(&self, addr: SocketAddr) -> bool {
        match self.apply_to.as_str() {
            "" | "ip" => true,
            "ipv4" => addr.is_ipv4(),
            "ipv6" => addr.is_ipv6(),
            _ => false,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        match &self.payload {
            NoisePayload::Fixed(data) => data.clone(),
            NoisePayload::Rand(range) => {
                let len = range.random().max(1);
                let mut buf = vec![0u8; len];
                let _ = aws_lc_rs::rand::fill(&mut buf);
                buf
            }
        }
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Direct {
    #[serde(default, alias = "domainStrategy")]
    pub target_strategy: Strategy,
    #[serde(default)]
    pub final_rules: Vec<FinalRule>,
    #[serde(default)]
    redirect: String,
    #[serde(default)]
    user_level: u32,
    #[serde(default)]
    fragment: Option<FreedomFragmentConfig>,
    #[serde(default)]
    noises: Vec<NoiseConfig>,
    #[serde(skip)]
    redirect_host: Option<Host>,
    #[serde(skip)]
    redirect_port: u16,
    #[serde(skip)]
    compiled_fragment: Option<FreedomFragment>,
    #[serde(skip)]
    compiled_noises: Vec<Noise>,
    #[serde(skip)]
    sockopt: OutboundSockopt,
    #[serde(skip)]
    send_through: Option<IpAddr>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DirectStream {
    #[serde(default)]
    network: String,
    #[serde(default)]
    security: String,
    #[serde(default)]
    sockopt: OutboundSockopt,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalRule {
    pub action: String,
    pub ip: Vec<ipnet::IpNet>,
    pub port: String,
}

impl Direct {
    fn compile(
        settings: serde_json::Value,
        stream: serde_json::Value,
        send_through: Option<IpAddr>,
    ) -> Result<Self> {
        let mut direct: Self = if settings.is_null() {
            Self::default()
        } else {
            serde_json::from_value(settings)?
        };
        let stream: DirectStream = if stream.is_null() {
            DirectStream::default()
        } else {
            serde_json::from_value(stream)?
        };
        ensure!(
            matches!(stream.network.as_str(), "" | "raw" | "tcp")
                && matches!(stream.security.as_str(), "" | "none"),
            "unsupported freedom transport"
        );
        direct.compiled_fragment = direct
            .fragment
            .take()
            .map(FreedomFragment::compile)
            .transpose()?;
        direct.compiled_noises = std::mem::take(&mut direct.noises)
            .into_iter()
            .map(Noise::compile)
            .collect::<Result<Vec<_>>>()?;
        stream.sockopt.validate()?;
        direct.sockopt = stream.sockopt;
        let _ = direct.user_level;
        if !direct.redirect.is_empty() {
            let (host, port) = parse_redirect(&direct.redirect)?;
            direct.redirect_host = host;
            direct.redirect_port = port;
        }
        ensure!(
            send_through.is_none_or(|ip| !ip.is_unspecified()),
            "sendThrough must name a specific source IP"
        );
        direct.send_through = send_through;
        Ok(direct)
    }

    pub fn fragment(&self) -> Option<&FreedomFragment> {
        self.compiled_fragment.as_ref()
    }

    pub fn dialer_proxy(&self) -> Option<&str> {
        (!self.sockopt.dialer_proxy.is_empty()).then_some(self.sockopt.dialer_proxy.as_str())
    }

    pub async fn addresses(
        &self,
        router: &Router,
        target: &Target,
        allow_private: bool,
    ) -> Result<Vec<SocketAddr>> {
        let redirected;
        let effective = if self.redirect_host.is_some() || self.redirect_port != 0 {
            redirected = Target {
                host: self
                    .redirect_host
                    .clone()
                    .unwrap_or_else(|| target.host.clone()),
                port: if self.redirect_port != 0 {
                    self.redirect_port
                } else {
                    target.port
                },
            };
            &redirected
        } else {
            target
        };
        let strategy = if self.sockopt.domain_strategy.resolves() {
            self.sockopt.domain_strategy
        } else {
            self.target_strategy
        };
        let mut addresses = router.resolve_as(effective, strategy).await?;
        addresses.retain(|address| {
            let matched = self.final_rules.iter().find(|rule| {
                rule.ip
                    .iter()
                    .any(|network| network.contains(&address.ip()))
                    && rule.port.split(',').any(|port| {
                        let (first, last) = port.split_once('-').unwrap_or((port, port));
                        first
                            .parse::<u16>()
                            .ok()
                            .zip(last.parse::<u16>().ok())
                            .is_some_and(|(first, last)| (first..=last).contains(&address.port()))
                    })
            });
            match matched {
                Some(rule) => rule.action == "allow",
                None => allow_private || !private_address(address.ip()),
            }
        });
        ensure!(!addresses.is_empty(), "destination not permitted");
        Ok(addresses)
    }

    pub async fn connect(&self, addresses: &[SocketAddr]) -> Result<TcpStream> {
        let mut options = self.sockopt.connect_options();
        options.bind = self.send_through;
        let filtered;
        let targets = if let Some(source) = self.send_through {
            filtered = addresses
                .iter()
                .copied()
                .filter(|addr| addr.is_ipv4() == source.is_ipv4())
                .collect::<Vec<_>>();
            ensure!(
                !filtered.is_empty(),
                "no destination matching sendThrough address family"
            );
            filtered.as_slice()
        } else {
            addresses
        };
        let socket = address::connect(targets, self.sockopt.happy_eyeballs, &options).await?;
        self.sockopt.apply_tcp(&socket)?;
        Ok(socket)
    }

    pub async fn udp_socket(&self, address: SocketAddr) -> Result<UdpSocket> {
        let source = match self.send_through {
            Some(source) if source.is_ipv4() != address.is_ipv4() => {
                bail!("UDP destination does not match sendThrough address family")
            }
            Some(source) => source,
            None if address.is_ipv4() => std::net::Ipv4Addr::UNSPECIFIED.into(),
            None => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        let socket = crate::address::bind_udp(SocketAddr::new(source, 0)).await?;
        socket.connect(address).await?;
        for noise in &self.compiled_noises {
            if noise.matches(address) {
                let data = noise.bytes();
                let _ = socket.send(&data).await;
                let delay = noise.delay.random();
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay as u64)).await;
                }
            }
        }
        Ok(socket)
    }
}

/// Wraps a `TcpStream` to apply `freedom.settings.fragment` on outgoing writes.
pub struct FragmentedStream {
    stream: TcpStream,
    fragment: FreedomFragment,
    packet_index: usize,
    pending_chunks: std::collections::VecDeque<(Vec<u8>, u64)>,
    written: usize,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl FragmentedStream {
    pub fn new(stream: TcpStream, fragment: FreedomFragment) -> Self {
        Self {
            stream,
            fragment,
            packet_index: 0,
            pending_chunks: std::collections::VecDeque::new(),
            written: 0,
            sleep: None,
        }
    }

    fn split_payload(&self, buf: &[u8]) -> Option<Vec<(Vec<u8>, u64)>> {
        if self.fragment.tls_hello {
            if buf.len() <= 5 || buf[0] != 22 {
                return None;
            }
            let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            let data = buf.get(5..end)?;
            let limit = self.fragment.max_split.random();
            let mut out = Vec::new();
            let mut from = 0;
            while from < data.len() {
                let mut to = from + self.fragment.length.random();
                if to > data.len() || (limit > 0 && out.len() + 1 >= limit) {
                    to = data.len();
                }
                let mut record = buf[..3].to_vec();
                record.extend_from_slice(&((to - from) as u16).to_be_bytes());
                record.extend_from_slice(&data[from..to]);
                let delay = if to < data.len() {
                    self.fragment.interval.random() as u64
                } else {
                    0
                };
                out.push((record, delay));
                from = to;
            }
            if end < buf.len() {
                out.push((buf[end..].to_vec(), 0));
            }
            Some(out)
        } else {
            let limit = self.fragment.max_split.random();
            let mut out = Vec::new();
            let mut from = 0;
            while from < buf.len() {
                let mut to = from + self.fragment.length.random();
                if to > buf.len() || (limit > 0 && out.len() + 1 >= limit) {
                    to = buf.len();
                }
                let delay = if to < buf.len() {
                    self.fragment.interval.random() as u64
                } else {
                    0
                };
                out.push((buf[from..to].to_vec(), delay));
                from = to;
            }
            Some(out)
        }
    }

    fn poll_drain(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::Poll;
        use tokio::io::AsyncWrite;
        loop {
            if let Some(sleep) = self.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => self.sleep = None,
                }
            }
            let Some((chunk, delay)) = self.pending_chunks.front() else {
                return Poll::Ready(Ok(()));
            };
            let rest = &chunk[self.written..];
            match Pin::new(&mut self.stream).poll_write(cx, rest) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write zero on fragmented stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.written += n;
                    if self.written >= chunk.len() {
                        let delay_ms = *delay;
                        self.pending_chunks.pop_front();
                        self.written = 0;
                        if delay_ms > 0 {
                            self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(
                                delay_ms,
                            ))));
                        }
                    }
                }
            }
        }
    }
}

impl tokio::io::AsyncRead for FragmentedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for FragmentedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::pin::Pin;
        use std::task::Poll;
        if !self.pending_chunks.is_empty() || self.sleep.is_some() {
            match self.poll_drain(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
        }
        self.packet_index += 1;
        if self.packet_index >= self.fragment.from_packet
            && self.packet_index <= self.fragment.to_packet
            && let Some(chunks) = self.split_payload(buf)
        {
            self.pending_chunks.extend(chunks);
            let _ = self.poll_drain(cx);
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::Poll;
        match self.poll_drain(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::Poll;
        match self.poll_drain(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.stream).poll_shutdown(cx),
        }
    }
}
fn private_address(address: IpAddr) -> bool {
    // Xray's default Freedom policy for VLESS inbounds.
    static PRIVATE: LazyLock<Vec<ipnet::IpNet>> = LazyLock::new(|| {
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.88.99.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/3",
            "::/127",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ]
        .iter()
        .map(|value| value.parse().expect("fixed CIDR"))
        .collect()
    });
    let ip = match address {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    };
    PRIVATE.iter().any(|range| range.contains(&ip))
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    address: String,
    port: u16,
}

impl Endpoint {
    fn target(&self) -> Target {
        let host = self
            .address
            .parse()
            .map_or_else(|_| Host::Name(self.address.clone()), Host::Ip);
        Target {
            host,
            port: self.port,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SocksUserConfig {
    #[serde(default)]
    user: String,
    #[serde(default)]
    pass: String,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SocksServerConfig {
    address: String,
    port: u16,
    #[serde(default)]
    users: Vec<SocksUserConfig>,
    #[serde(default)]
    user: String,
    #[serde(default)]
    pass: String,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SocksSettings {
    servers: Vec<SocksServerConfig>,
}

#[derive(Clone)]
pub struct SocksProxy {
    address: String,
    port: u16,
    auth: Option<(String, String)>,
}

impl SocksProxy {
    fn from_config(config: SocksServerConfig) -> Result<Self> {
        let _ = (config.level, config.email);
        ensure!(config.port != 0, "invalid SOCKS server port");
        let auth = if !config.users.is_empty() {
            let entry = only(config.users, "SOCKS user")?;
            let _ = (entry.level, entry.email);
            (!entry.user.is_empty() || !entry.pass.is_empty()).then_some((entry.user, entry.pass))
        } else if !config.user.is_empty() || !config.pass.is_empty() {
            Some((config.user, config.pass))
        } else {
            None
        };
        if let Some((user, pass)) = &auth {
            ensure!(
                user.len() <= 255 && pass.len() <= 255,
                "SOCKS credentials exceed 255 bytes"
            );
        }
        Ok(Self {
            address: config.address,
            port: config.port,
            auth,
        })
    }

    pub async fn socks_request(&self, command: u8, target: &Target) -> Result<(TcpStream, Target)> {
        let mut stream =
            crate::nodelay(crate::address::connect_tcp_host(self.address.as_str(), self.port).await?)?;
        if let Some((user, pass)) = &self.auth {
            stream.write_all(&[5, 2, 0, 2]).await?;
            let mut hello = [0; 2];
            stream.read_exact(&mut hello).await?;
            ensure!(hello[0] == 5, "SOCKS proxy returned unexpected version");
            match hello[1] {
                0 => {}
                2 => {
                    let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
                    auth.push(1);
                    auth.push(user.len() as u8);
                    auth.extend_from_slice(user.as_bytes());
                    auth.push(pass.len() as u8);
                    auth.extend_from_slice(pass.as_bytes());
                    stream.write_all(&auth).await?;
                    let mut auth_reply = [0; 2];
                    stream.read_exact(&mut auth_reply).await?;
                    ensure!(auth_reply[1] == 0, "SOCKS username/password rejected");
                }
                _ => bail!("SOCKS proxy rejected authentication"),
            }
        } else {
            stream.write_all(&[5, 1, 0]).await?;
            let mut hello = [0; 2];
            stream.read_exact(&mut hello).await?;
            ensure!(hello == [5, 0], "SOCKS proxy rejected authentication");
        }
        let mut request = vec![5, command, 0];
        put_socks_target(&mut request, target)?;
        stream.write_all(&request).await?;
        let mut reply = [0; 3];
        stream.read_exact(&mut reply).await?;
        ensure!(reply == [5, 0, 0], "SOCKS proxy rejected the request");
        let mut bound = read_socks_target(&mut stream).await?;
        if matches!(bound.host, Host::Ip(ip) if ip.is_unspecified()) {
            bound.host = Host::Ip(stream.peer_addr()?.ip());
        }
        Ok((stream, bound))
    }
}

pub fn put_socks_target(buf: &mut Vec<u8>, target: &Target) -> Result<()> {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            buf.push(1);
            buf.extend(ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            buf.push(4);
            buf.extend(ip.octets());
        }
        Host::Name(name) => {
            buf.extend([3, u8::try_from(name.len())?]);
            buf.extend(name.as_bytes());
        }
    }
    buf.extend(target.port.to_be_bytes());
    Ok(())
}

pub async fn read_socks_target(input: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let host = match input.read_u8().await? {
        1 => Host::Ip(IpAddr::from(input.read_u32().await?.to_be_bytes())),
        4 => Host::Ip(IpAddr::from(input.read_u128().await?.to_be_bytes())),
        3 => {
            let mut bytes = vec![0; usize::from(input.read_u8().await?)];
            input.read_exact(&mut bytes).await?;
            let name = std::str::from_utf8(&bytes)?;
            validate_domain(name)?;
            Host::Name(name.to_ascii_lowercase())
        }
        _ => bail!("invalid SOCKS address"),
    };
    Ok(Target {
        host,
        port: input.read_u16().await?,
    })
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProxy {
    address: String,
    port: u16,
    #[serde(default)]
    users: Vec<HttpUser>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpUser {
    user: String,
    pass: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpSettings {
    servers: Vec<HttpProxy>,
}

impl HttpProxy {
    pub async fn connect(&self, target: &Target) -> Result<TcpStream> {
        if let Host::Name(name) = &target.host {
            validate_domain(name)?;
        }
        let authority = target.authority();
        let mut stream =
            crate::nodelay(crate::address::connect_tcp_host(self.address.as_str(), self.port).await?)?;
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(user) = self.users.first() {
            let credentials = STANDARD.encode(format!("{}:{}", user.user, user.pass));
            request.push_str(&format!("Proxy-Authorization: Basic {credentials}\r\n"));
        }
        stream.write_all((request + "\r\n").as_bytes()).await?;
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            ensure!(headers.len() < 16 * 1024, "oversized HTTP CONNECT response");
            headers.push(stream.read_u8().await?);
        }
        let status = std::str::from_utf8(&headers)?
            .lines()
            .next()
            .and_then(|line| line.split_ascii_whitespace().nth(1));
        ensure!(status == Some("200"), "HTTP proxy rejected CONNECT");
        Ok(stream)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HysteriaSettings {
    version: u8,
    address: String,
    port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HysteriaStream {
    network: String,
    security: String,
    tls_settings: CascadeTls,
    hysteria_settings: HysteriaTransport,
    finalmask: Option<crate::finalmask::FinalMask>,
    #[serde(default)]
    sockopt: OutboundSockopt,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HysteriaTransport {
    #[serde(default)]
    version: u8,
    auth: String,
    /// The server ends idle UDP sessions; a client has nothing to do with it.
    #[serde(default, rename = "udpIdleTimeout")]
    _udp_idle_timeout: u64,
}

fn hysteria(
    settings: serde_json::Value,
    stream: serde_json::Value,
) -> Result<crate::hysteria_out::Outbound> {
    let settings: HysteriaSettings = serde_json::from_value(settings)?;
    let stream: HysteriaStream =
        serde_json::from_value(stream).context("unsupported Hysteria outbound")?;
    ensure!(
        settings.version == 2 && matches!(stream.hysteria_settings.version, 0 | 2),
        "only Hysteria version 2 is supported"
    );
    ensure!(
        stream.network == "hysteria" && stream.security == "tls",
        "Hysteria needs the hysteria transport with TLS"
    );
    stream.sockopt.validate()?;
    let tls = stream.tls_settings;
    ensure!(!tls.allow_insecure, "allowInsecure is not supported");
    let finalmask = stream.finalmask.unwrap_or_default();
    ensure!(
        !settings.address.is_empty() && settings.port != 0,
        "Hysteria server missing"
    );
    let host = settings
        .address
        .parse()
        .map(Host::Ip)
        .unwrap_or_else(|_| Host::Name(settings.address.clone()));
    crate::hysteria_out::Outbound::new(crate::hysteria_out::Settings {
        server: Target {
            host,
            port: settings.port,
        },
        name: tls.server_name.unwrap_or(settings.address),
        auth: stream.hysteria_settings.auth,
        crypto: crate::quic::client_crypto(
            parse_pins(&tls.pinned_peer_cert_sha256)?,
            system_certificates,
            b"h3",
        )?,
        params: finalmask.quic_params.unwrap_or_default(),
        mask: crate::udpmask::UdpMask::compile(&finalmask.udp, true)?,
        mark: stream.sockopt.mark,
        strategy: stream.sockopt.domain_strategy,
    })
}

#[derive(Clone)]
pub struct VlessProxy {
    /// XHTTP without TLS speaks HTTP/1.1 rather than h2c.
    plain_http1: bool,
    /// The server XHTTP downloads from, when it is not this one.
    download: Option<Arc<VlessProxy>>,
    endpoint: Endpoint,
    pub id: Uuid,
    pub vision: bool,
    security: VlessSecurity,
    sockopt: OutboundSockopt,
    transport: Transport,
    fragment: Option<Arc<crate::finalmask::Fragment>>,
    /// Set when the transport speaks HTTP/3.
    quic: Option<quinn::ClientConfig>,
    udp_mask: crate::udpmask::UdpMask,
}

/// Tracks per-outbound fallback from the XRUST Fresh fingerprint pack to the
/// Xray-compatible pack when a server/target rejects the Fresh ClientHello.
const FINGERPRINT_FALLBACK_TTL_SECS: u64 = 10 * 60;

static FALLBACK_EPOCH: std::sync::LazyLock<std::time::Instant> =
    std::sync::LazyLock::new(std::time::Instant::now);

#[derive(Clone, Default)]
struct FingerprintFallback {
    until_secs: Arc<AtomicU64>,
}

impl FingerprintFallback {
    fn now_secs() -> u64 {
        FALLBACK_EPOCH.elapsed().as_secs() + 1
    }

    fn use_xray(&self) -> bool {
        let until = self.until_secs.load(std::sync::atomic::Ordering::Relaxed);
        until != 0 && Self::now_secs() < until
    }

    fn activate(&self) {
        self.until_secs.store(
            Self::now_secs().saturating_add(FINGERPRINT_FALLBACK_TTL_SECS),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    fn reset(&self) {
        self.until_secs.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

#[derive(Clone)]
enum VlessSecurity {
    Plain,
    Tls {
        /// Primary TLS config (XRUST Fresh pack when dual-pack is active).
        config: Arc<ClientConfig>,
        /// Optional Xray-compatible fallback config used when the server rejects Fresh.
        fallback: Option<Arc<ClientConfig>>,
        fallback_state: FingerprintFallback,
        name: ServerName<'static>,
        reality: bool,
        /// `alpn` as written.
        alpn: Vec<String>,
    },
}

pub enum VlessStream {
    Plain(TcpStream),
    Tls(TlsStream<ClientSide>),
    /// TLS/REALITY over a chained `dialerProxy` stream.
    TlsBoxed(TlsStream<ClientSide, Box<dyn Tunnel>>),
    /// A stream inside WebSocket, gRPC or XHTTP.
    Wrapped(Box<dyn Tunnel>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VlessSettings {
    vnext: Vec<VlessServer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VlessServer {
    address: String,
    port: u16,
    users: Vec<VlessUser>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VlessUser {
    id: UuidValue,
    encryption: String,
    #[serde(default)]
    flow: String,
    // Policy levels, account labels and VMess leftovers change nothing here.
    #[serde(default, rename = "level")]
    _level: u32,
    #[serde(default, rename = "email")]
    _email: String,
    #[serde(default, rename = "security")]
    _security: String,
    #[serde(default, rename = "alterId")]
    _alter_id: u32,
    #[serde(default, rename = "testseed")]
    _testseed: Vec<u32>,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct UuidValue(String);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CascadeStream {
    network: String,
    #[serde(default)]
    security: String,
    tls_settings: Option<CascadeTls>,
    reality_settings: Option<CascadeReality>,
    #[serde(alias = "rawSettings")]
    tcp_settings: Option<RawSettings>,
    ws_settings: Option<WsSettings>,
    httpupgrade_settings: Option<crate::httpupgrade::Settings>,
    grpc_settings: Option<GrpcSettings>,
    #[serde(alias = "splithttpSettings")]
    xhttp_settings: Option<serde_json::Value>,
    #[serde(default)]
    sockopt: OutboundSockopt,
    finalmask: Option<crate::finalmask::FinalMask>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSettings {
    header: Option<RawHeader>,
}

#[derive(Deserialize)]
struct RawHeader {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CascadeTls {
    #[serde(default)]
    server_name: Option<String>,
    /// Without pins the system's root certificates decide.
    #[serde(default)]
    pinned_peer_cert_sha256: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    alpn: Vec<String>,
    #[serde(default)]
    min_version: String,
    #[serde(default)]
    max_version: String,
    /// Accepted only when false: certificates are always checked.
    #[serde(default)]
    allow_insecure: bool,
    #[serde(default, rename = "enableSessionResumption")]
    _enable_session_resumption: bool,
    #[serde(default, rename = "useSystemCA")]
    _use_system_ca: bool,
    #[serde(default, rename = "disableSystemRoot")]
    _disable_system_root: bool,
    #[serde(default, rename = "verifyPeerCertInNames")]
    _verify_peer_cert_in_names: Vec<String>,
    #[serde(default, rename = "verifyPeerCertByName")]
    _verify_peer_cert_by_name: String,
    #[serde(default, rename = "certificates")]
    _certificates: Vec<serde_json::Value>,
    #[serde(default, rename = "cipherSuites")]
    _cipher_suites: String,
    #[serde(default, rename = "masterKeyLog")]
    _master_key_log: String,
    #[serde(default, rename = "rejectUnknownSni")]
    _reject_unknown_sni: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CascadeReality {
    #[serde(default)]
    server_name: String,
    #[serde(alias = "password")]
    public_key: String,
    #[serde(default)]
    short_id: String,
    #[serde(default)]
    fingerprint: String,
    /// Where Xray crawls after a failed verification; nothing is crawled here.
    #[serde(default, rename = "spiderX")]
    _spider_x: String,
    #[serde(default)]
    show: bool,
    #[serde(default)]
    mldsa65_verify: String,
    // TLS options that REALITY does not use.
    #[serde(default, rename = "allowInsecure")]
    _allow_insecure: bool,
    #[serde(default, rename = "alpn")]
    _alpn: Vec<String>,
    #[serde(default, rename = "masterKeyLog")]
    _master_key_log: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OutboundSockopt {
    // Accepted for Xray config compatibility; Nagle is always off, as in Go.
    #[serde(default, rename = "tcpNoDelay")]
    _tcp_no_delay: bool,
    // Keep ordinary TCP connect and allow the field for Xray config compatibility.
    #[serde(default, rename = "tcpFastOpen")]
    _tcp_fast_open: bool,
    #[serde(default)]
    tcp_keep_alive_idle: u64,
    #[serde(default)]
    tcp_keep_alive_interval: u64,
    #[serde(default)]
    domain_strategy: Strategy,
    #[serde(default)]
    happy_eyeballs: Option<HappyEyeballs>,
    #[serde(default)]
    mark: u32,
    #[serde(default)]
    tcp_max_seg: u32,
    #[serde(default)]
    tcp_user_timeout: u64,
    #[serde(default, rename = "tcpcongestion", alias = "tcpCongestion")]
    tcp_congestion: String,
    #[serde(default)]
    dialer_proxy: String,
    /// These settings are the download's too (XHTTP `downloadSettings`).
    #[serde(default)]
    penetrate: bool,
    #[serde(default, rename = "tproxy")]
    _tproxy: String,
    #[serde(default, rename = "interface")]
    _interface: String,
    #[serde(default, rename = "v6only")]
    _v6only: bool,
    #[serde(default, rename = "tcpMptcp")]
    _tcp_mptcp: bool,
    #[serde(default, rename = "tcpWindowClamp")]
    _tcp_window_clamp: i32,
}

impl OutboundSockopt {
    fn validate(&self) -> Result<()> {
        Ok(())
    }

    fn connect_options(&self) -> address::Options {
        address::Options {
            max_segment: self.tcp_max_seg,
            user_timeout_ms: self.tcp_user_timeout,
            congestion: self.tcp_congestion.clone(),
            bind: None,
        }
    }

    fn apply_tcp(&self, socket: &TcpStream) -> Result<()> {
        socket.set_nodelay(true)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.mark != 0 {
            SockRef::from(socket).set_mark(self.mark)?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = self.mark;
        if self.tcp_keep_alive_idle != 0 || self.tcp_keep_alive_interval != 0 {
            let mut settings = TcpKeepalive::new();
            if self.tcp_keep_alive_idle != 0 {
                settings = settings.with_time(Duration::from_secs(self.tcp_keep_alive_idle));
            }
            if self.tcp_keep_alive_interval != 0 {
                settings =
                    settings.with_interval(Duration::from_secs(self.tcp_keep_alive_interval));
            }
            SockRef::from(socket).set_tcp_keepalive(&settings)?;
        }
        Ok(())
    }
}

impl VlessProxy {
    fn compile(settings: serde_json::Value, stream: serde_json::Value) -> Result<Self> {
        let settings: VlessSettings = serde_json::from_value(nested_vless(settings))?;
        let stream: CascadeStream = serde_json::from_value(stream)?;
        stream.sockopt.validate()?;
        ensure!(
            stream
                .tcp_settings
                .as_ref()
                .and_then(|raw| raw.header.as_ref())
                .is_none_or(|header| header.kind == "none"),
            "raw transport headers are not supported"
        );
        let server = only(settings.vnext, "VLESS server")?;
        let user = only(server.users, "VLESS account")?;
        ensure!(
            user.encryption == "none"
                && matches!(
                    user.flow.as_str(),
                    "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
                ),
            "unsupported VLESS cascade account"
        );
        let vision = !user.flow.is_empty();
        let mut pins = Vec::new();
        // Requests name the TLS server unless the transport sets its own host.
        let default_host = stream
            .tls_settings
            .as_ref()
            .and_then(|tls| tls.server_name.clone())
            .or_else(|| {
                let reality = stream.reality_settings.as_ref()?;
                Some(reality.server_name.clone())
            })
            .unwrap_or_else(|| server.address.clone());
        let transport = Transport::compile(
            &stream.network,
            &default_host,
            stream.ws_settings,
            stream.grpc_settings,
            stream.xhttp_settings,
            stream.httpupgrade_settings,
        )?;
        ensure!(
            !vision || matches!(transport, Transport::Raw),
            "Vision works only over a raw transport"
        );
        let mut plain_http1 = false;
        let mut security = match stream.security.as_str() {
            "" | "none" => {
                // Plain XHTTP has no handshake to negotiate in: `alpn` alone
                // chooses between h2c and HTTP/1.1.
                if matches!(transport, Transport::Xhttp { .. })
                    && let Some(tls) = &stream.tls_settings
                {
                    plain_http1 = tls.plain_http1()?;
                } else {
                    ensure!(
                        stream.tls_settings.is_none(),
                        "security settings on a plain VLESS cascade"
                    );
                }
                ensure!(
                    stream.reality_settings.is_none(),
                    "security settings on a plain VLESS cascade"
                );
                ensure!(
                    !vision,
                    "Vision requires TLS or REALITY on the VLESS cascade"
                );
                VlessSecurity::Plain
            }
            "tls" => {
                ensure!(
                    stream.reality_settings.is_none(),
                    "REALITY settings on a TLS cascade"
                );
                let tls = stream
                    .tls_settings
                    .context("missing TLS settings for VLESS cascade")?;
                pins = parse_pins(&tls.pinned_peer_cert_sha256)?;
                tls.compile(&server.address)?
            }
            "reality" => {
                // Xray ignores tlsSettings when security is "reality".
                stream
                    .reality_settings
                    .context("missing REALITY settings for VLESS cascade")?
                    .compile()?
            }
            _ => bail!("unsupported VLESS cascade security"),
        };
        if let VlessSecurity::Tls {
            config,
            fallback,
            reality,
            alpn,
            ..
        } = &mut security
        {
            // A WebSocket upgrade is HTTP/1.1 whatever is written.
            let upgrades = matches!(
                transport,
                Transport::WebSocket { .. } | Transport::HttpUpgrade { .. }
            );
            let protocols: Vec<_> = if *reality || alpn.is_empty() || upgrades {
                transport.alpn().iter().map(|&p| p.into()).collect()
            } else {
                alpn.iter().map(|p| p.as_bytes().to_vec().into()).collect()
            };
            let configure = |cfg: &mut Arc<ClientConfig>| -> Result<()> {
                let cfg = Arc::get_mut(cfg).context("outbound TLS configuration is shared")?;
                cfg.alpn_protocols = protocols.clone();
                // Every connection starts afresh, as with uTLS. rustls would otherwise offer
                // only the key share of the group the server picked last time, dropping
                // X25519MLKEM768, which a Go REALITY server requires.
                cfg.resumption = rustls::client::Resumption::disabled();
                Ok(())
            };
            configure(config)?;
            if let Some(fb) = fallback.as_mut() {
                configure(fb)?;
            }
        }
        let finalmask = stream.finalmask.unwrap_or_default();
        let mut finalmask = finalmask;
        let mut udp_mask = Default::default();
        let quic = match &security {
            VlessSecurity::Tls {
                reality: false,
                alpn,
                ..
            } if matches!(transport, Transport::Xhttp { .. })
                && xhttp_link::version(false, Some(alpn)) == Version::H3 =>
            {
                udp_mask =
                    crate::udpmask::UdpMask::compile(&std::mem::take(&mut finalmask.udp), true)?;
                Some(h3_client(
                    pins,
                    &finalmask.quic_params.clone().unwrap_or_default(),
                )?)
            }
            _ => None,
        };
        let download = match &transport {
            Transport::Xhttp { config, .. } => match &config.download {
                Some(settings) => {
                    let mut download = Self::compile_download(settings.clone(), &user.id.0)
                        .context("downloadSettings")?;
                    if stream.sockopt.penetrate {
                        download.sockopt = stream.sockopt.clone();
                    }
                    Some(Arc::new(download))
                }
                None => None,
            },
            _ => None,
        };
        Ok(Self {
            plain_http1,
            download,
            quic,
            udp_mask,
            transport,
            endpoint: Endpoint {
                address: server.address,
                port: server.port,
            },
            id: Uuid::parse_str(&user.id.0)?,
            vision,
            security,
            sockopt: stream.sockopt,
            fragment: Some(finalmask)
                .map(crate::finalmask::FinalMask::compile)
                .transpose()?
                .flatten()
                .map(Arc::new),
        })
    }

    /// `downloadSettings`: a stream configuration with a server of its own.
    fn compile_download(mut stream: serde_json::Value, id: &str) -> Result<Self> {
        let fields = stream.as_object_mut().context("not an object")?;
        let address = fields.remove("address").context("missing address")?;
        let port = fields.remove("port").context("missing port")?;
        if let Some(method) = fields.remove("method") {
            fields.insert("network".into(), method);
        }
        let network = fields.get("network").and_then(|network| network.as_str());
        ensure!(
            matches!(network, Some("xhttp" | "splithttp")),
            "network must be xhttp"
        );
        let settings = serde_json::json!({"vnext": [{
            "address": address,
            "port": port,
            "users": [{"id": id, "encryption": "none"}],
        }]});
        let download = Self::compile(settings, stream)?;
        ensure!(download.download.is_none(), "nested downloadSettings");
        Ok(download)
    }

    #[cfg(test)]
    pub fn tls_client(&self) -> Option<Arc<ClientConfig>> {
        match &self.security {
            VlessSecurity::Tls { config, .. } => Some(config.clone()),
            VlessSecurity::Plain => None,
        }
    }

    /// Connects and sends the request. With Vision the request is returned instead,
    /// to leave in one packet with the first padded frame.
    pub async fn open(
        &self,
        router: &Router,
        target: &Target,
        command: u8,
    ) -> Result<(VlessStream, Vec<u8>)> {
        let mut stream = self.connect(router).await?;
        let mut request = vec![0];
        request.extend(self.id.as_bytes());
        if self.vision {
            request.push(VISION_FLOW.len() as u8);
            request.extend_from_slice(VISION_FLOW);
        } else {
            request.push(0);
        }
        request.push(command);
        if command != 3 {
            put_target(&mut request, target);
        }
        if self.vision {
            return Ok((stream, request));
        }
        let writer: &mut dyn Tunnel = match &mut stream {
            VlessStream::Plain(socket) => socket,
            VlessStream::Tls(tls) => tls,
            VlessStream::TlsBoxed(tls) => tls,
            VlessStream::Wrapped(tunnel) => tunnel,
        };
        writer.write_all(&request).await?;
        writer.flush().await?;
        Ok((stream, Vec::new()))
    }
}

impl VlessProxy {
    async fn tcp(&self, router: &Router) -> Result<TcpStream> {
        let addresses = router
            .resolve_as(&self.endpoint.target(), self.sockopt.domain_strategy)
            .await?;
        let options = self.sockopt.connect_options();
        let socket = address::connect(&addresses, self.sockopt.happy_eyeballs, &options).await?;
        self.sockopt.apply_tcp(&socket)?;
        Ok(socket)
    }

    pub fn reset_fingerprint_fallback(&self) {
        if let VlessSecurity::Tls { fallback_state, .. } = &self.security {
            fallback_state.reset();
        }
    }

    /// Runs a TLS/REALITY handshake using the Fresh pack first, transparently falling back
    /// to the Xray-compatible pack if the server rejects the Fresh ClientHello.
    async fn handshake_with_fallback<S, F, Fut>(
        &self,
        mut open_socket: F,
    ) -> Result<TlsStream<ClientSide, S>>
    where
        S: Tunnel + 'static,
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<S>>,
    {
        let VlessSecurity::Tls {
            config,
            fallback,
            fallback_state,
            name,
            ..
        } = &self.security
        else {
            bail!("TLS handshake requested on plain outbound");
        };
        let fragment = self.fragment.as_deref();
        if let Some(xray_cfg) = fallback {
            if fallback_state.use_xray() {
                let socket = open_socket().await?;
                return TlsStream::connect_masked(socket, xray_cfg.clone(), name.clone(), fragment)
                    .await
                    .map_err(anyhow::Error::from);
            }
            let socket = open_socket().await?;
            match TlsStream::connect_masked(socket, config.clone(), name.clone(), fragment).await {
                Ok(stream) => Ok(stream),
                Err(fresh_err) => {
                    let retry_socket = open_socket().await?;
                    match TlsStream::connect_masked(
                        retry_socket,
                        xray_cfg.clone(),
                        name.clone(),
                        fragment,
                    )
                    .await
                    {
                        Ok(stream) => {
                            fallback_state.activate();
                            crate::log::emit(
                                crate::log::Level::Info,
                                &format!(
                                    "fingerprint fallback: {} rejected fresh pack ({fresh_err:#}), switched to xray pack",
                                    self.endpoint.address
                                ),
                            );
                            Ok(stream)
                        }
                        Err(_) => Err(fresh_err.into()),
                    }
                }
            }
        } else {
            let socket = open_socket().await?;
            TlsStream::connect_masked(socket, config.clone(), name.clone(), fragment)
                .await
                .map_err(anyhow::Error::from)
        }
    }

    /// The TCP connection with its security layer, boxed for a transport.
    async fn secured(&self, router: &Router) -> Result<Box<dyn Tunnel>> {
        if let Some(proxy_tag) = self.dialer_proxy() {
            let target = self.endpoint.target();
            match &self.security {
                VlessSecurity::Plain => crate::backend::dial_tag(router, proxy_tag, &target).await,
                VlessSecurity::Tls { .. } => Ok(Box::new(
                    self.handshake_with_fallback(|| {
                        crate::backend::dial_tag(router, proxy_tag, &target)
                    })
                    .await?,
                )),
            }
        } else {
            match &self.security {
                VlessSecurity::Plain => Ok(Box::new(self.tcp(router).await?)),
                VlessSecurity::Tls { .. } => Ok(Box::new(
                    self.handshake_with_fallback(|| self.tcp(router)).await?,
                )),
            }
        }
    }

    pub fn dialer_proxy(&self) -> Option<&str> {
        (!self.sockopt.dialer_proxy.is_empty()).then_some(self.sockopt.dialer_proxy.as_str())
    }

    /// Dials more connections after the router is out of reach.
    async fn dialer(&self, router: &Router) -> Result<xhttp_link::Dial> {
        let addresses = router
            .resolve_as(&self.endpoint.target(), self.sockopt.domain_strategy)
            .await?;
        let proxy = Arc::new((self.clone(), addresses));
        Ok(Arc::new(move || {
            let proxy = proxy.clone();
            Box::pin(async move {
                let (proxy, addresses) = &*proxy;
                let dial_tcp = || async {
                    let options = proxy.sockopt.connect_options();
                    let socket =
                        address::connect(addresses, proxy.sockopt.happy_eyeballs, &options).await?;
                    proxy.sockopt.apply_tcp(&socket)?;
                    Ok::<_, anyhow::Error>(socket)
                };
                match &proxy.security {
                    VlessSecurity::Plain => Ok(Box::new(dial_tcp().await?) as Box<dyn Tunnel>),
                    VlessSecurity::Tls { .. } => Ok(Box::new(
                        proxy.handshake_with_fallback(dial_tcp).await?,
                    ) as Box<dyn Tunnel>),
                }
            })
        }))
    }

    /// A new QUIC connection carrying HTTP/3.
    async fn quic_link(&self, router: &Router) -> Result<Link> {
        let (Some(quic), VlessSecurity::Tls { name, .. }) = (&self.quic, &self.security) else {
            bail!("HTTP/3 needs TLS");
        };
        let addresses = router
            .resolve_as(&self.endpoint.target(), self.sockopt.domain_strategy)
            .await?;
        let mark = self.sockopt.mark;
        let mut failure = None;
        for address in addresses {
            let attempt = tokio::time::timeout(
                crate::CONNECT_TIMEOUT,
                crate::quic::connect(address, &name.to_str(), quic.clone(), &self.udp_mask, mark),
            )
            .await;
            match attempt {
                Ok(Ok(connection)) => return xhttp_link::h3(connection).await,
                Ok(Err(error)) => failure = Some(error),
                Err(elapsed) => failure = Some(elapsed.into()),
            }
        }
        Err(failure.context("no address for the server")?)
    }

    fn http_version(&self) -> xhttp_link::Version {
        match &self.security {
            VlessSecurity::Plain if self.plain_http1 => Version::H1,
            VlessSecurity::Plain => xhttp_link::version(false, None),
            VlessSecurity::Tls { reality, alpn, .. } => xhttp_link::version(*reality, Some(alpn)),
        }
    }

    /// A connection to carry XHTTP requests, and the pool's count of it.
    async fn xhttp_link(&self, router: &Router) -> Result<(Link, Option<transport::Lease>)> {
        let Transport::Xhttp {
            config, pool, idle, ..
        } = &self.transport
        else {
            bail!("not an XHTTP transport");
        };
        Ok(match self.http_version() {
            Version::H1 => {
                let dial = self.dialer(router).await?;
                let idle = idle.clone();
                (Link::H1 { dial, idle }, None)
            }
            version => {
                let keep_alive = config.xmux.keep_alive();
                let (link, lease) = pool
                    .get(|| async move {
                        Ok(if version == Version::H3 {
                            self.quic_link(router).await?
                        } else {
                            let dial = self.dialer(router).await?;
                            let io = dial().await?;
                            pool.redial_with(dial);
                            let builder = transport::xhttp_builder();
                            Link::H2(transport::connect_h2(io, builder, keep_alive).await?)
                        })
                    })
                    .await?;
                (link, Some(lease))
            }
        })
    }

    /// What XHTTP requests to this server name.
    fn xhttp_target(&self) -> Result<xhttp_client::Target<'_>> {
        let Transport::Xhttp {
            config, authority, ..
        } = &self.transport
        else {
            bail!("not an XHTTP transport");
        };
        Ok(xhttp_client::Target {
            config,
            scheme: match self.security {
                VlessSecurity::Plain => "http",
                VlessSecurity::Tls { .. } => "https",
            },
            authority,
            agent: transport::BROWSER,
        })
    }

    /// A fresh byte stream to the server, ready for the VLESS request.
    async fn connect(&self, router: &Router) -> Result<VlessStream> {
        let secure = !matches!(self.security, VlessSecurity::Plain);
        let scheme = if secure { "https" } else { "http" };
        Ok(match &self.transport {
            Transport::Raw => {
                if let Some(proxy_tag) = self.dialer_proxy() {
                    let target = self.endpoint.target();
                    match &self.security {
                        VlessSecurity::Plain => VlessStream::Wrapped(
                            crate::backend::dial_tag(router, proxy_tag, &target).await?,
                        ),
                        VlessSecurity::Tls { .. } => VlessStream::TlsBoxed(
                            self.handshake_with_fallback(|| {
                                crate::backend::dial_tag(router, proxy_tag, &target)
                            })
                            .await?,
                        ),
                    }
                } else {
                    match &self.security {
                        VlessSecurity::Plain => VlessStream::Plain(self.tcp(router).await?),
                        VlessSecurity::Tls { .. } => VlessStream::Tls(
                            self.handshake_with_fallback(|| self.tcp(router)).await?,
                        ),
                    }
                }
            }
            Transport::WebSocket {
                path,
                host,
                headers,
            } => {
                let io = self.secured(router).await?;
                VlessStream::Wrapped(Box::new(
                    transport::websocket(io, path, host, headers, secure).await?,
                ))
            }
            Transport::HttpUpgrade { settings, host } => {
                let io = self.secured(router).await?;
                let stream =
                    crate::httpupgrade::connect(io, settings, host, transport::BROWSER).await?;
                VlessStream::Wrapped(Box::new(stream))
            }
            Transport::Grpc {
                path,
                multi,
                authority,
                user_agent,
                keepalive,
                shared,
            } => {
                let (sender, arrived) = {
                    // One connection for every stream, as grpc-go; the lock also
                    // keeps a burst of tunnels from dialling one each.
                    let mut shared = shared.lock().await;
                    let alive = match shared.as_ref() {
                        Some((sender, arrived)) => sender
                            .clone()
                            .ready()
                            .await
                            .ok()
                            .map(|sender| (sender, arrived.clone())),
                        None => None,
                    };
                    match alive {
                        Some(alive) => alive,
                        None => {
                            let io = self.secured(router).await?;
                            let (sender, arrived) = transport::connect_grpc(io, *keepalive).await?;
                            *shared = Some((sender.clone(), arrived.clone()));
                            (sender, arrived)
                        }
                    }
                };
                VlessStream::Wrapped(Box::new(
                    transport::grpc_tunnel(
                        sender, arrived, scheme, authority, path, user_agent, *multi,
                    )
                    .await?,
                ))
            }
            Transport::Xhttp { config, .. } => {
                let (link, lease) = self.xhttp_link(router).await?;
                let reality = matches!(self.security, VlessSecurity::Tls { reality: true, .. });
                let target = self.xhttp_target()?;
                let mut mode = xhttp_client::mode(&config.mode, reality);
                let separate = match &self.download {
                    Some(download) => {
                        // Two requests, so REALITY's one-request mode will not do.
                        if mode == xhttp_client::Mode::StreamOne {
                            mode = xhttp_client::Mode::StreamUp;
                        }
                        let (link, lease) = download.xhttp_link(router).await?;
                        Some(xhttp_client::Down {
                            link,
                            lease,
                            target: download.xhttp_target()?,
                        })
                    }
                    None => None,
                };
                VlessStream::Wrapped(Box::new(
                    xhttp_client::tunnel(link, lease, &target, mode, separate).await?,
                ))
            }
        })
    }
}

impl CascadeTls {
    /// `tlsSettings` without TLS: nothing but `alpn` can mean anything.
    fn plain_http1(&self) -> Result<bool> {
        ensure!(
            self.server_name.is_none()
                && self.pinned_peer_cert_sha256.is_empty()
                && self.fingerprint.is_empty()
                && self.min_version.is_empty()
                && self.max_version.is_empty()
                && !self.allow_insecure,
            "security settings on a plain VLESS cascade"
        );
        match self.alpn.as_slice() {
            [] => Ok(false),
            [only] if only == "h2" => Ok(false),
            [only] if only == "http/1.1" => Ok(true),
            _ => bail!("without TLS, alpn can only be h2 or http/1.1"),
        }
    }

    fn compile(self, address: &str) -> Result<VlessSecurity> {
        ensure!(!self.allow_insecure, "allowInsecure is not supported");
        let name = ServerName::try_from(self.server_name.unwrap_or_else(|| address.to_owned()))?;
        let pins = parse_pins(&self.pinned_peer_cert_sha256)?;
        let provider = Arc::new(crate::config::tls_provider(
            &self.min_version,
            &self.max_version,
        )?);
        let algorithms = provider.signature_verification_algorithms;
        let build_tls = |profile: Option<ClientHelloProfile>| -> Result<Arc<ClientConfig>> {
            let builder = ClientConfig::builder(provider.clone());
            let mut tls = if pins.is_empty() {
                builder
                    .with_root_certificates(crate::dns::system_roots_arc()?)
                    .with_no_client_auth()?
            } else {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(Pins {
                        pins: pins.clone(),
                        algorithms,
                    }))
                    .with_no_client_auth()?
            };
            if let Some(profile) = profile {
                tls.client_hello_profile = profile;
            }
            Ok(Arc::new(tls))
        };
        let (primary_profile, fallback_profile) =
            match parse_client_hello_profiles(&self.fingerprint, false)? {
                Some((primary, fallback)) => (Some(primary), fallback),
                None => (None, None),
            };
        let config = build_tls(primary_profile)?;
        let fallback = fallback_profile.map(|p| build_tls(Some(p))).transpose()?;
        Ok(VlessSecurity::Tls {
            config,
            fallback,
            fallback_state: FingerprintFallback::default(),
            name,
            reality: false,
            alpn: self.alpn,
        })
    }
}

fn parse_pins(text: &str) -> Result<Vec<[u8; 32]>> {
    text.split(',')
        .filter(|text| !text.is_empty())
        .map(|text| {
            ensure!(
                text.len() == 64 && text.is_ascii(),
                "invalid pinned certificate digest"
            );
            let mut pin = [0; 32];
            for (index, byte) in pin.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)?;
            }
            Ok(pin)
        })
        .collect::<Result<Vec<_>>>()
}

/// Xray's H3 client: BBR, no idle drop for five minutes, a ping every ten seconds.
fn h3_client(pins: Vec<[u8; 32]>, params: &crate::quic::Params) -> Result<quinn::ClientConfig> {
    let congestion = params.congestion(Congestion::Bbr)?;
    ensure!(
        congestion != Congestion::Brutal,
        "XHTTP/3 takes force-brutal, not brutal"
    );
    let defaults = crate::quic::Defaults {
        stream_window: 6 << 20,
        connection_window: 15 << 20,
        idle: 300,
        keep_alive: if cfg!(any(target_os = "android", target_os = "ios")) {
            0
        } else {
            10
        },
        streams: 100,
    };
    let rate = Arc::new(AtomicU64::new(params.up()?));
    let transport = params.transport(&defaults, congestion, rate)?;
    let crypto = crate::quic::client_crypto(pins, system_certificates, b"h3")?;
    let mut config = quinn::ClientConfig::new(crypto);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Resolves a configured fingerprint name into `(primary_profile, optional_xray_fallback)`.
///
/// Standard browser names (`chrome`, `firefox`, `safari`, `edge`, `ios`, `android`, `random`,
/// and empty REALITY default) use the XRUST Fresh 2026 pack first and automatically fall back
/// to the Xray-compatible pack if the server rejects the Fresh ClientHello.
fn parse_client_hello_profiles(
    fingerprint: &str,
    for_reality: bool,
) -> Result<Option<(ClientHelloProfile, Option<ClientHelloProfile>)>> {
    let lower = fingerprint.trim().to_ascii_lowercase();
    let pair = match lower.as_str() {
        "" => {
            return Ok(for_reality
                .then_some((ClientHelloProfile::ChromeFresh, Some(ClientHelloProfile::Chrome))));
        }
        "chrome" | "android" | "360" | "qq" | "fresh" | "xrust" | "chrome_fresh" => {
            (ClientHelloProfile::ChromeFresh, Some(ClientHelloProfile::Chrome))
        }
        "firefox" | "firefox_fresh" => (
            ClientHelloProfile::FirefoxFresh,
            Some(ClientHelloProfile::Firefox148),
        ),
        "safari" | "ios" | "safari_fresh" => (
            ClientHelloProfile::SafariFresh,
            Some(ClientHelloProfile::Safari),
        ),
        "edge" | "edge_fresh" => (ClientHelloProfile::EdgeFresh, Some(ClientHelloProfile::Edge)),
        "random" | "randomized" | "randomizednoalpn" => {
            const CHOICES: [ClientHelloProfile; 4] = [
                ClientHelloProfile::ChromeFresh,
                ClientHelloProfile::FirefoxFresh,
                ClientHelloProfile::SafariFresh,
                ClientHelloProfile::EdgeFresh,
            ];
            let mut byte = [0u8; 1];
            let _ = aws_lc_rs::rand::fill(&mut byte);
            let fresh = CHOICES[(byte[0] as usize) % CHOICES.len()];
            (fresh, Some(fresh.xray_fallback()))
        }
        // Explicit Xray-compat pinned profiles (no fallback needed).
        "xray_chrome" | "hellochrome_155" | "hellochrome_133" | "hellochrome_131"
        | "hellochrome_120" | "hello360_11_0" | "helloqq_11_1" => {
            (ClientHelloProfile::Chrome, None)
        }
        "xray_firefox" | "hellofirefox_148" => (ClientHelloProfile::Firefox148, None),
        "hellofirefox_120" => (ClientHelloProfile::Firefox, None),
        "xray_safari" | "hellosafari_26_3" | "helloios_14" | "helloios_13" => {
            (ClientHelloProfile::Safari, None)
        }
        "xray_edge" | "helloedge_106" => (ClientHelloProfile::Edge, None),
        other => bail!("unsupported TLS/REALITY fingerprint: {other}"),
    };
    Ok(Some(pair))
}

impl CascadeReality {
    fn compile(self) -> Result<VlessSecurity> {
        let (primary_profile, fallback_profile) =
            parse_client_hello_profiles(&self.fingerprint, true)?
                .unwrap_or((ClientHelloProfile::ChromeFresh, Some(ClientHelloProfile::Chrome)));
        let _ = self.show;
        let mldsa65_verify = if self.mldsa65_verify.is_empty() {
            None
        } else {
            let decoded = base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &self.mldsa65_verify,
            )
            .context("invalid mldsa65Verify")?;
            ensure!(decoded.len() == 1952, "invalid mldsa65Verify length");
            Some(decoded)
        };
        let enable_sni = !self.server_name.is_empty();
        let name = if enable_sni {
            validate_domain(&self.server_name)?;
            ServerName::try_from(self.server_name)?
        } else {
            ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into())
        };
        let version = [
            env!("CARGO_PKG_VERSION_MAJOR").parse()?,
            env!("CARGO_PKG_VERSION_MINOR").parse()?,
            env!("CARGO_PKG_VERSION_PATCH").parse()?,
        ];
        let mut session = rustls_aws_lc_rs::reality::RealitySessionIdConfig::from_xray_fields(
            version,
            &self.short_id,
            &self.public_key,
        )?;
        if let Some(verify_key) = mldsa65_verify {
            session = session.with_mldsa65_verify(verify_key);
        }
        let build_reality = |profile: ClientHelloProfile| -> Result<Arc<ClientConfig>> {
            let mut cfg =
                session.build_browser_client_config(profile, rustls::RootCertStore::empty())?;
            cfg.enable_sni = enable_sni;
            cfg.alpn_protocols = vec![b"h2".as_slice().into(), b"http/1.1".as_slice().into()];
            Ok(Arc::new(cfg))
        };
        let config = build_reality(primary_profile)?;
        let fallback = fallback_profile.map(build_reality).transpose()?;
        Ok(VlessSecurity::Tls {
            config,
            fallback,
            fallback_state: FingerprintFallback::default(),
            name,
            reality: true,
            alpn: Vec::new(),
        })
    }
}

/// The roots Go reads on Linux/Android; SSL_CERT_FILE / SSL_CERT_DIR override them.
fn system_certificates() -> Result<Vec<CertificateDer<'static>>> {
    crate::dns::system_certificates()
}

#[derive(Debug)]
struct Pins {
    pins: Vec<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerVerifier for Pins {
    fn verify_identity<'a>(
        &self,
        server: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, rustls::Error> {
        if let Identity::X509(cert) = server.identity {
            let hash = digest(&SHA256, cert.end_entity.as_ref());
            if self.pins.iter().any(|pin| hash.as_ref() == pin) {
                return Ok(VerifiedIdentity::assertion(server.identity.clone()));
            }
        }
        Err(CertificateError::ApplicationVerificationFailure.into())
    }

    fn verify_tls12_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(input, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(input, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
    fn request_ocsp_response(&self) -> bool {
        false
    }
    fn hash_config(&self, hasher: &mut dyn Hasher) {
        for pin in &self.pins {
            hasher.write(pin);
        }
    }
}

#[cfg(test)]
mod send_through_tests {
    use serde_json::json;

    use super::*;
    use tokio::net::{TcpListener, UdpSocket};

    // Go (and therefore Xray) enables TCP_NODELAY on every TCP connection.
    #[tokio::test]
    async fn dialed_tcp_disables_nagle_by_default() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct =
            Direct::compile(serde_json::Value::Null, serde_json::Value::Null, None).unwrap();
        let stream = direct
            .connect(&[listener.local_addr().unwrap()])
            .await
            .unwrap();
        assert!(stream.nodelay().unwrap());
    }

    #[test]
    fn socks_outbound_accepts_both_xray_forms_and_auth() {
        for settings in [
            json!({"servers": [{"address": "127.0.0.1", "port": 1080}]}),
            json!({"address": "127.0.0.1", "port": 1080}),
            json!({"address": "127.0.0.1", "port": 1080, "user": "u", "pass": "p", "level": 1, "email": "u@t"}),
            json!({"servers": [{"address": "127.0.0.1", "port": 1080, "users": [{"user": "u", "pass": "p"}]}]}),
        ] {
            let outbound: Outbound = serde_json::from_value(
                json!({"tag": "s", "protocol": "socks", "settings": settings}),
            )
            .unwrap();
            assert!(matches!(Egress::compile(outbound), Ok(Egress::Socks(_))));
        }
        let overlong: Outbound = serde_json::from_value(json!({
            "tag": "s",
            "protocol": "socks",
            "settings": {"address": "127.0.0.1", "port": 1080, "user": "x".repeat(256), "pass": "p"}
        }))
        .unwrap();
        assert!(Egress::compile(overlong).is_err());
    }

    fn direct(source: &str) -> Direct {
        Direct::compile(
            serde_json::Value::Null,
            serde_json::Value::Null,
            Some(source.parse().unwrap()),
        )
        .unwrap()
    }

    fn vless_reality(fingerprint: &str, key_field: &str) -> Result<VlessProxy> {
        let mut reality = json!({
            "serverName": "example.com",
            "shortId": "0102030405060708",
            "fingerprint": fingerprint,
            "spiderX": "/"
        });
        reality[key_field] = json!("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI");
        VlessProxy::compile(
            json!({"vnext": [{
                "address": "192.0.2.1",
                "port": 443,
                "users": [{
                    "id": "ff207bb7-09ae-41ee-9a93-1da42158174c",
                    "encryption": "none",
                    "flow": "xtls-rprx-vision"
                }]
            }]}),
            json!({
                "network": "tcp",
                "security": "reality",
                "realitySettings": reality
            }),
        )
    }

    #[test]
    fn accepts_remnawave_vless_reality_outbound_with_firefox() {
        for key_field in ["publicKey", "password"] {
            let outbound = vless_reality("firefox", key_field).unwrap();
            assert!(outbound.vision);
            let VlessSecurity::Tls {
                config,
                fallback,
                reality,
                ..
            } = outbound.security
            else {
                panic!("expected REALITY TLS security");
            };
            assert!(reality);
            assert_eq!(config.client_hello_profile, ClientHelloProfile::FirefoxFresh);
            assert_eq!(
                fallback.expect("xray fallback").client_hello_profile,
                ClientHelloProfile::Firefox148
            );
        }
    }

    #[test]
    fn rejects_non_firefox_or_mismatched_reality_settings() {
        assert!(vless_reality("netscape", "publicKey").is_err());
        assert!(
            VlessProxy::compile(
                json!({"vnext": [{
                    "address": "192.0.2.1",
                    "port": 443,
                    "users": [{
                        "id": "ff207bb7-09ae-41ee-9a93-1da42158174c",
                        "encryption": "none"
                    }]
                }]}),
                json!({
                    "network": "tcp",
                    "security": "tls",
                    "realitySettings": {
                        "serverName": "example.com",
                        "publicKey": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
                        "fingerprint": "firefox"
                    }
                })
            )
            .is_err()
        );
    }

    #[test]
    fn parses_remnawave_freedom_use_ipv4() {
        let outbound: Outbound = serde_json::from_str(
            r#"{"tag":"DIRECT","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}"#,
        )
        .unwrap();
        let Egress::Direct(direct) = Egress::compile(outbound).unwrap() else {
            panic!("expected freedom outbound");
        };
        assert_eq!(direct.target_strategy, Strategy::parse("UseIPv4").unwrap());
    }

    // What RUVDS and Poland profiles carry for Xray.
    #[test]
    fn loads_panel_socket_options() {
        for outbound in [
            r#"{"tag":"DIRECT6","protocol":"freedom",
                "streamSettings":{"sockopt":{"domainStrategy":"ForceIPv6"}}}"#,
            r#"{"tag":"Finland","protocol":"vless","settings":{"vnext":[{"address":"a.test",
                "port":443,"users":[{"id":"00000000-0000-0000-0000-000000000001",
                "encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls",
                "xhttpSettings":{"path":"/x","mode":"stream-up",
                    "extra":{"maxConcurrency":16,"hMaxRequestTimes":600}},
                "tlsSettings":{"serverName":"a.test","enableSessionResumption":true,
                    "useSystemCA":true},
                "sockopt":{"domainStrategy":"UseIP","happyEyeballs":{"tryDelayMs":250}}}}"#,
        ] {
            Egress::compile(serde_json::from_str(outbound).unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn tcp_uses_requested_source_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = direct("127.0.0.2").connect(&[address]).await.unwrap();
        let (_, peer) = listener.accept().await.unwrap();
        assert_eq!(
            client.local_addr().unwrap().ip(),
            "127.0.0.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(peer.ip(), "127.0.0.2".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn tcp_never_falls_back_when_source_is_unavailable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        assert!(direct("192.0.2.254").connect(&[address]).await.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn udp_uses_requested_source_address() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = direct("127.0.0.2")
            .udp_socket(listener.local_addr().unwrap())
            .await
            .unwrap();
        client.send(b"test").await.unwrap();
        let mut bytes = [0; 4];
        let (_, peer) = listener.recv_from(&mut bytes).await.unwrap();
        assert_eq!(peer.ip(), "127.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(&bytes, b"test");
    }

    #[tokio::test]
    async fn udp_never_falls_back_when_source_is_unavailable() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(
            direct("192.0.2.254")
                .udp_socket(listener.local_addr().unwrap())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn tcp_never_falls_back_to_other_address_family() {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        assert!(
            direct("127.0.0.2")
                .connect(&[listener.local_addr().unwrap()])
                .await
                .is_err()
        );
    }

    #[test]
    fn parses_send_through_from_xray_outbound() {
        let outbound: Outbound = serde_json::from_str(
            r#"{"tag":"DIRECT","protocol":"freedom","sendThrough":"127.0.0.2"}"#,
        )
        .unwrap();
        assert!(matches!(
            Egress::compile(outbound).unwrap(),
            Egress::Direct(Direct {
                send_through: Some(IpAddr::V4(_)),
                ..
            })
        ));
    }

    #[test]
    fn rejects_send_through_on_unimplemented_outbound() {
        let outbound: Outbound = serde_json::from_str(
            r#"{"tag":"PROXY","protocol":"http","sendThrough":"127.0.0.2","settings":{"servers":[{"address":"127.0.0.1","port":8080}]}}"#,
        )
        .unwrap();
        assert!(Egress::compile(outbound).is_err());
    }

    #[test]
    fn rejects_unspecified_source_instead_of_falling_back() {
        assert!(
            Direct::compile(
                serde_json::Value::Null,
                serde_json::Value::Null,
                Some("0.0.0.0".parse().unwrap())
            )
            .is_err()
        );
    }

    #[test]
    fn dual_fingerprint_packs_pair_fresh_with_xray_fallback() {
        assert_eq!(
            parse_client_hello_profiles("chrome", true).unwrap(),
            Some((ClientHelloProfile::ChromeFresh, Some(ClientHelloProfile::Chrome)))
        );
        assert_eq!(
            parse_client_hello_profiles("firefox", true).unwrap(),
            Some((
                ClientHelloProfile::FirefoxFresh,
                Some(ClientHelloProfile::Firefox148)
            ))
        );
        assert_eq!(
            parse_client_hello_profiles("safari", true).unwrap(),
            Some((ClientHelloProfile::SafariFresh, Some(ClientHelloProfile::Safari)))
        );
        assert_eq!(
            parse_client_hello_profiles("edge", true).unwrap(),
            Some((ClientHelloProfile::EdgeFresh, Some(ClientHelloProfile::Edge)))
        );
        assert_eq!(
            parse_client_hello_profiles("", true).unwrap(),
            Some((ClientHelloProfile::ChromeFresh, Some(ClientHelloProfile::Chrome)))
        );
        // Pinned Xray profiles do not override into Fresh.
        assert_eq!(
            parse_client_hello_profiles("xray_chrome", true).unwrap(),
            Some((ClientHelloProfile::Chrome, None))
        );
        assert_eq!(
            parse_client_hello_profiles("hellofirefox_148", true).unwrap(),
            Some((ClientHelloProfile::Firefox148, None))
        );
    }

    #[tokio::test]
    async fn fresh_fingerprint_falls_back_to_xray_on_server_rejection() {
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt;

        let certified = rcgen::generate_simple_self_signed(vec!["fallback.test".to_owned()]).unwrap();
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::from_pem_slice(certified.signing_key.serialize_pem().as_bytes())
            .unwrap();
        let pin_hex: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert_der.as_ref())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let identity = Arc::new(rustls::crypto::Identity::from_cert_chain(vec![cert_der]).unwrap());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
                .with_no_client_auth()
                .with_single_cert(identity, key_der)
                .unwrap(),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = attempts.clone();

        // Mock server: inspects the raw ClientHello; rejects any ClientHello that contains
        // GREASE ECH (0xfe0d, emitted by ChromeFresh), and completes TLS for Xray Chrome.
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cfg = server_cfg.clone();
                let attempts_srv = attempts_srv.clone();
                tokio::spawn(async move {
                    attempts_srv.fetch_add(1, Ordering::Relaxed);
                    let mut peek = [0u8; 4096];
                    let Ok(n) = sock.peek(&mut peek).await else {
                        return;
                    };
                    // Detect GREASE ECH extension type (0xfe, 0x0d) in ClientHello.
                    let has_ech = peek[..n].windows(2).any(|w| w == [0xfe, 0x0d]);
                    if has_ech {
                        // Simulate server/target rejecting the Fresh ClientHello.
                        let _ = sock.shutdown().await;
                        return;
                    }
                    let Ok(mut tls) = TlsStream::accept(sock, cfg, Vec::new()).await else {
                        return;
                    };
                    let mut buf = [0u8; 16];
                    let _ = tls.read(&mut buf).await;
                });
            }
        });

        let proxy = VlessProxy::compile(
            json!({"vnext": [{
                "address": "127.0.0.1",
                "port": addr.port(),
                "users": [{
                    "id": "ff207bb7-09ae-41ee-9a93-1da42158174c",
                    "encryption": "none"
                }]
            }]}),
            json!({
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "fallback.test",
                    "fingerprint": "chrome",
                    "pinnedPeerCertSha256": pin_hex
                }
            }),
        )
        .unwrap();

        // 1st tunnel: tries ChromeFresh -> rejected by server -> retries with Xray Chrome -> succeeds!
        let _tls1 = proxy
            .handshake_with_fallback(|| async { Ok(TcpStream::connect(addr).await?) })
            .await
            .expect("first tunnel should succeed via Xray fallback");
        assert_eq!(attempts.load(Ordering::Relaxed), 2);

        // 2nd tunnel: fallback is cached -> goes straight to Xray Chrome in 1 attempt!
        let _tls2 = proxy
            .handshake_with_fallback(|| async { Ok(TcpStream::connect(addr).await?) })
            .await
            .expect("second tunnel should use cached Xray fallback directly");
        assert_eq!(attempts.load(Ordering::Relaxed), 3);

        // After reset (e.g. network change): probes Fresh again (2 attempts: Fresh rejected + Xray ok).
        proxy.reset_fingerprint_fallback();
        let _tls3 = proxy
            .handshake_with_fallback(|| async { Ok(TcpStream::connect(addr).await?) })
            .await
            .expect("after reset should probe Fresh then fall back to Xray");
        assert_eq!(attempts.load(Ordering::Relaxed), 5);

        server_task.abort();
    }
}
