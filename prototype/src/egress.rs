use std::collections::HashMap;
use std::hash::Hasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, OnceLock};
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
use crate::vless::put_target;
use crate::xhttp_client;
use crate::xhttp_link::{self, Link, Version};

/// How long a shared gRPC connection may take to accept a stream before it is redialled.
const GRPC_READY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
pub struct Outbound {
    /// Optional in Xray; the first outbound is the default whatever it is called.
    #[serde(default)]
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
    pub(crate) smux: Option<crate::smux::Settings>,
    #[serde(rename = "targetStrategy", default)]
    pub _target_strategy: Option<String>,
    #[serde(rename = "proxySettings", default)]
    pub _proxy_settings: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuxSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "maxInnerConns")]
    pub concurrency: i32,
    #[serde(default, alias = "xudpMaxInnerConns")]
    pub xudp_concurrency: i32,
    #[serde(default, rename = "xudpProxyUDP443")]
    pub xudp_proxy_udp443: String,
    #[serde(default)]
    pub max_reuse_times: i32,
    #[serde(default)]
    pub xudp_max_reuse_times: i32,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VlessMultiplexSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, alias = "concurrency")]
    pub max_inner_conns: i32,
    #[serde(default, alias = "xudpConcurrency")]
    pub xudp_max_inner_conns: i32,
    #[serde(default, rename = "xudpProxyUDP443")]
    pub xudp_proxy_udp443: String,
    #[serde(default)]
    pub max_reuse_times: i32,
    #[serde(default)]
    pub xudp_max_reuse_times: i32,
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
    WireGuard(crate::wireguard::Outbound),
    AnyTls(AnyTlsProxy),
    Tuic(crate::tuic::TuicOutbound),
    Masque(crate::masque::MasqueOutbound),
    ShadowTls(crate::shadowtls::ShadowTlsOutbound),
    Naive(crate::naive::NaiveOutbound),
    Mieru(crate::mieru::MieruOutbound),
    ShadowQuic(crate::shadowquic::ShadowQuicOutbound),
    ReversePortal(Arc<crate::reverse::Portal>),
}

impl Egress {
    pub fn reset_connections(&self) {
        match self {
            Self::Vless(vless) => {
                vless.transport.reset_connections();
                if let Some(dl) = &vless.download {
                    dl.transport.reset_connections();
                }
                if let Some(mux) = &vless.mux {
                    mux.reset_connections();
                }
                if let Some(smux) = &vless.smux {
                    smux.reset_connections();
                }
            }
            Self::Hysteria(h) => h.reset_connections(),
            Self::WireGuard(wg) => wg.reset_connections(),
            Self::AnyTls(anytls) => anytls.reset_connections(),
            Self::Tuic(tuic) => tuic.reset_connections(),
            Self::Masque(masque) => masque.reset_connections(),
            Self::ShadowQuic(sq) => sq.reset_connections(),
            Self::ShadowTls(_) | Self::Naive(_) | Self::Mieru(_) => {}
            Self::ReversePortal(portal) => portal.reset_connections(),
            _ => {}
        }
    }

    /// Fast Rebind handler for network / route / IP changes: evicts stale TCP
    /// pools, attempts QUIC socket rebind (closing on failure), and rebinds
    /// WireGuard UDP sockets with immediate keepalive / re-handshake.
    pub fn on_network_changed(&self) {
        match self {
            Self::Vless(vless) => {
                vless.transport.on_network_changed();
                if let Some(dl) = &vless.download {
                    dl.transport.on_network_changed();
                }
                if let Some(mux) = &vless.mux {
                    mux.reset_connections();
                }
                if let Some(smux) = &vless.smux {
                    smux.reset_connections();
                }
            }
            Self::Hysteria(h) => h.on_network_changed(),
            Self::WireGuard(wg) => wg.rebind(),
            Self::AnyTls(anytls) => anytls.reset_connections(),
            Self::Tuic(tuic) => tuic.on_network_changed(),
            Self::Masque(masque) => masque.on_network_changed(),
            Self::ShadowQuic(sq) => sq.on_network_changed(),
            Self::ShadowTls(_) | Self::Naive(_) | Self::Mieru(_) => {}
            Self::ReversePortal(portal) => portal.reset_connections(),
            _ => {}
        }
    }

    pub fn dialer_proxy(&self) -> Option<&str> {
        match self {
            Self::Direct(direct) => direct.dialer_proxy(),
            Self::Vless(vless) => vless.dialer_proxy(),
            _ => None,
        }
    }

    pub fn protocol_type(&self) -> &'static str {
        match self {
            Self::Direct(_) => "xray.proxy.freedom.Config",
            Self::Block | Self::BlockHttp => "xray.proxy.blackhole.Config",
            Self::Loopback(_) => "xray.proxy.loopback.Config",
            Self::Dns(_) => "xray.proxy.dns.Config",
            Self::Http(_) => "xray.proxy.http.ClientConfig",
            Self::Socks(_) => "xray.proxy.socks.ClientConfig",
            Self::Vless(_) => "xray.proxy.vless.outbound.Config",
            Self::Shadowsocks(_) => "xray.proxy.shadowsocks.ClientConfig",
            Self::Hysteria(_) => "xray.proxy.hysteria.ClientConfig",
            Self::WireGuard(_) => "xray.proxy.wireguard.DeviceConfig",
            Self::AnyTls(_) => "xray.proxy.anytls.ClientConfig",
            Self::Tuic(_) => "xray.proxy.tuic.ClientConfig",
            Self::Masque(_) => "xray.proxy.masque.ClientConfig",
            Self::ShadowTls(_) => "xray.proxy.shadowtls.ClientConfig",
            Self::Naive(_) => "xray.proxy.naive.ClientConfig",
            Self::Mieru(_) => "xray.proxy.mieru.ClientConfig",
            Self::ShadowQuic(_) => "xray.proxy.shadowquic.ClientConfig",
            Self::ReversePortal(_) => "xray.app.reverse.PortalConfig",
        }
    }

    pub fn compile(outbound: Outbound) -> Result<Self> {
        if let Some(name) = crate::retired::named(&outbound.protocol) {
            bail!("{}", crate::retired::message(name));
        }
        // Xray: `proxySettings` was removed in favour of sockopt.dialerProxy.
        ensure!(
            outbound._proxy_settings.is_none(),
            "outbound \"proxySettings\" was removed; use \"streamSettings.sockopt.dialerProxy\""
        );
        let target_strategy = match outbound._target_strategy.as_deref() {
            Some(name) => Strategy::parse(name)
                .with_context(|| format!("unsupported target domain strategy: {name}"))?,
            None => Strategy::default(),
        };
        let settings = outbound.settings;
        let stream = outbound.stream;
        let mux = outbound.mux;
        let smux = outbound
            .smux
            .map(crate::smux::Settings::compile)
            .transpose()?
            .flatten();
        if smux.is_some() {
            ensure!(
                matches!(
                    outbound.protocol.as_str(),
                    "vless" | "shadowsocks" | "socks" | "http"
                ),
                "smux requires a proxy outbound (vless, shadowsocks, socks, http)"
            );
            ensure!(
                !mux.as_ref().is_some_and(|m| m.enabled),
                "smux conflicts with enabled mux"
            );
        }
        let empty = |value: &serde_json::Value| {
            value.is_null() || value.as_object().is_some_and(|v| v.is_empty())
        };
        ensure!(
            matches!(
                outbound.protocol.as_str(),
                "vless"
                    | "freedom"
                    | "hysteria"
                    | "hysteria2"
                    | "wireguard"
                    | "socks"
                    | "http"
                    | "anytls"
            ) || empty(&stream),
            "unsupported outbound stream settings"
        );
        ensure!(
            outbound.send_through.is_none_or(|ip| !ip.is_unspecified()),
            "sendThrough must be a specific local IP address"
        );
        Ok(match outbound.protocol.as_str() {
            "freedom" | "direct" => {
                let mut direct = Direct::compile(settings, stream, outbound.send_through)?;
                // Xray migrates outbound.targetStrategy into sockopt.domainStrategy,
                // where it overrides the freedom setting.
                if target_strategy.resolves() {
                    direct.sockopt.domain_strategy = target_strategy;
                }
                Self::Direct(direct)
            }
            "blackhole" | "block" => {
                crate::log::warn(
                    "infra/conf",
                    "[Warning] The feature \"blackhole\" outbound is deprecated. Please use \"freedom\" outbound with a blocking \"firewall\" rule instead.",
                );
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
                let lb: LoopbackSettings = serde_json::from_value(settings)
                    .context("invalid loopback outbound settings")?;
                ensure!(!lb.inbound_tag.is_empty(), "loopback inboundTag is empty");
                Self::Loopback(lb.inbound_tag)
            }
            "dns" => Self::Dns(DnsOutbound::compile(settings)?),
            "http" => {
                if settings.get("servers").is_some() {
                    crate::log::warn(
                        "infra/conf",
                        "[Warning] The feature HTTP outbound \"settings.servers\" is deprecated. Please use flat \"settings\" (\"address\", \"port\", ... directly in \"settings\") instead.",
                    );
                }
                let proxy: HttpSettings = serde_json::from_value(settings)?;
                let server = proxy.into_server()?;
                let mut stream = proxy_stream(&outbound.tag, stream, &server.address, true)?;
                stream.sockopt.bind = outbound.send_through;
                Self::Http(server.with_stream(stream))
            }
            "socks" => {
                let server = if settings.get("servers").is_some() {
                    crate::log::warn(
                        "infra/conf",
                        "[Warning] The feature SOCKS outbound \"settings.servers\" is deprecated. Please use flat \"settings\" (\"address\", \"port\", ... directly in \"settings\") instead.",
                    );
                    only(
                        serde_json::from_value::<SocksSettings>(settings)?.servers,
                        "SOCKS server",
                    )?
                } else {
                    serde_json::from_value(settings)?
                };
                let mut stream = proxy_stream(&outbound.tag, stream, &server.address, false)?;
                stream.sockopt.bind = outbound.send_through;
                Self::Socks(SocksProxy::from_config(server)?.with_stream(stream))
            }
            "vless" => {
                let stream = if stream.is_null() {
                    serde_json::json!({"network":"raw"})
                } else {
                    stream
                };
                let mut proxy = VlessProxy::compile(settings, stream, mux)?.with_tag(outbound.tag);
                proxy.sockopt.bind = outbound.send_through;
                if let Some(dl) = proxy.download.as_mut().and_then(Arc::get_mut) {
                    dl.sockopt.bind = outbound.send_through;
                }
                if smux.is_some() {
                    ensure!(proxy.mux.is_none(), "smux conflicts with enabled mux");
                    ensure!(
                        matches!(proxy.transport, Transport::Raw) && proxy.encryption.is_none(),
                        "smux requires raw VLESS with encryption none"
                    );
                    ensure!(
                        !proxy
                            .fragment
                            .as_deref()
                            .is_some_and(crate::finalmask::Fragment::has_proxy_protocol),
                        "smux conflicts with finalmask proxy-protocol: a shared carrier cannot preserve each client's source address"
                    );
                }
                proxy.smux = smux;
                Self::Vless(proxy)
            }
            "shadowsocks" => {
                if settings.get("servers").is_some() {
                    crate::log::warn(
                        "infra/conf",
                        "[Warning] The feature Shadowsocks outbound \"settings.servers\" is deprecated. Please use flat \"settings\" (\"address\", \"port\", ... directly in \"settings\") instead.",
                    );
                }
                Self::Shadowsocks(crate::shadowsocks::Remote::parse(settings)?)
            }
            "hysteria" | "hysteria2" => Self::Hysteria(hysteria(settings, stream)?),
            "wireguard" => Self::WireGuard(crate::wireguard::Outbound::parse(settings)?),
            "anytls" => Self::AnyTls(AnyTlsProxy::compile(
                &outbound.tag,
                settings,
                stream,
                outbound.send_through,
            )?),
            "tuic" | "tuic5" => {
                let config: crate::tuic::TuicOutboundConfig =
                    serde_json::from_value(settings).context("invalid tuic outbound settings")?;
                Self::Tuic(crate::tuic::TuicOutbound::new(config)?)
            }
            "masque" => {
                let config: crate::masque::MasqueOutboundConfig =
                    serde_json::from_value(settings).context("invalid masque outbound settings")?;
                Self::Masque(crate::masque::MasqueOutbound::new(config)?)
            }
            "shadowtls" => {
                let config: crate::shadowtls::ShadowTlsOutboundConfig =
                    serde_json::from_value(settings)
                        .context("invalid shadowtls outbound settings")?;
                ensure!(
                    !config.server.is_empty(),
                    "shadowtls outbound server is empty"
                );
                ensure!(config.port != 0, "shadowtls outbound port must be non-zero");
                Self::ShadowTls(crate::shadowtls::ShadowTlsOutbound::new(config))
            }
            "naive" => {
                let config: crate::naive::NaiveOutboundConfig =
                    serde_json::from_value(settings).context("invalid naive outbound settings")?;
                ensure!(!config.server.is_empty(), "naive outbound server is empty");
                ensure!(config.port != 0, "naive outbound port must be non-zero");
                Self::Naive(crate::naive::NaiveOutbound::new(config))
            }
            "mieru" => {
                let config: crate::mieru::MieruOutboundConfig =
                    serde_json::from_value(settings).context("invalid mieru outbound settings")?;
                ensure!(!config.server.is_empty(), "mieru outbound server is empty");
                ensure!(config.port != 0, "mieru outbound port must be non-zero");
                Self::Mieru(crate::mieru::MieruOutbound::new(config))
            }
            "shadowquic" => {
                let config: crate::shadowquic::ShadowQuicOutboundConfig =
                    serde_json::from_value(settings)
                        .context("invalid shadowquic outbound settings")?;
                Self::ShadowQuic(crate::shadowquic::ShadowQuicOutbound::new(config)?)
            }
            _ => bail!("unsupported native outbound {}", outbound.protocol),
        })
    }
}
/// `streamSettings` of a socks/http outbound.
///
/// Xray applies the security layer and `sockopt` to the connection to the
/// proxy server. Transport fields beyond raw TCP are reported when they cannot
/// be applied.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProxyStream {
    #[serde(default)]
    sockopt: OutboundSockopt,
    #[serde(default)]
    security: String,
    #[serde(default)]
    network: String,
    // Kept as values: Xray ignores them unless `security` asks for them.
    tls_settings: Option<serde_json::Value>,
    reality_settings: Option<serde_json::Value>,
}

struct ProxyConnection {
    sockopt: OutboundSockopt,
    security: VlessSecurity,
}

fn proxy_stream(
    tag: &str,
    stream: serde_json::Value,
    address: &str,
    http1_only: bool,
) -> Result<ProxyConnection> {
    if stream.is_null() || stream.as_object().is_some_and(|object| object.is_empty()) {
        return Ok(ProxyConnection {
            sockopt: OutboundSockopt::default(),
            security: VlessSecurity::Plain,
        });
    }
    let mut parsed: ProxyStream = serde_json::from_value(stream)
        .with_context(|| format!("invalid socks/http stream settings for outbound {tag}"))?;
    parsed.sockopt.validate()?;
    if !matches!(
        parsed.network.to_ascii_lowercase().as_str(),
        "" | "tcp" | "raw"
    ) {
        crate::log::warn(
            "infra/conf",
            &format!(
                "outbound {tag}: streamSettings.network={} is not applied to socks/http outbounds",
                parsed.network
            ),
        );
    }
    let mut security = match parsed.security.to_ascii_lowercase().as_str() {
        "" | "none" => VlessSecurity::Plain,
        "tls" => {
            let mut tls: CascadeTls = serde_json::from_value(
                parsed
                    .tls_settings
                    .take()
                    .unwrap_or_else(|| serde_json::json!({})),
            )
            .with_context(|| format!("unsupported TLS settings for outbound {tag}"))?;
            if http1_only {
                if !tls.alpn.is_empty() && tls.alpn != ["http/1.1"] {
                    crate::log::warn(
                        "infra/conf",
                        &format!(
                            "outbound {tag}: alpn {:?} is narrowed to http/1.1 for the HTTP proxy",
                            tls.alpn
                        ),
                    );
                }
                tls.alpn = vec!["http/1.1".into()];
            }
            tls.compile(address)?
        }
        "reality" => serde_json::from_value::<CascadeReality>(
            parsed
                .reality_settings
                .take()
                .context("missing REALITY settings for socks/http outbound")?,
        )
        .with_context(|| format!("unsupported REALITY settings for outbound {tag}"))?
        .compile()?,
        other => bail!("unsupported socks/http outbound security {other}"),
    };
    if let VlessSecurity::Tls {
        config,
        reality,
        alpn,
        ..
    } = &mut security
        && let Some(config) = Arc::get_mut(config)
    {
        config.alpn_protocols = alpn
            .iter()
            .map(|text| text.as_bytes().to_vec().into())
            .collect();
        if parsed.sockopt.ktls && !*reality {
            crate::ktls::warn_if_kernel_unsupported("outbound TLS");
            config.enable_secret_extraction = true;
        }
    }
    if parsed.sockopt.domain_strategy.resolves() || !parsed.sockopt.dialer_proxy.is_empty() {
        crate::log::warn(
            "infra/conf",
            &format!(
                "outbound {tag}: streamSettings.sockopt domainStrategy/dialerProxy are not applied to socks/http outbounds"
            ),
        );
    }
    Ok(ProxyConnection {
        sockopt: parsed.sockopt,
        security,
    })
}

/// The connection to a proxy server with its configured security layer.
async fn connect_proxy(
    host: &str,
    port: u16,
    sockopt: &OutboundSockopt,
    security: &VlessSecurity,
) -> Result<(Box<dyn Tunnel>, SocketAddr)> {
    let tcp = connect_sockopt(host, port, sockopt).await?;
    let peer = tcp.peer_addr()?;
    let stream: Box<dyn Tunnel> = match security {
        VlessSecurity::Plain => Box::new(tcp),
        VlessSecurity::Tls {
            config,
            name,
            reality,
            ech_resolver,
            require_mlkem,
            ..
        } => {
            let tls_config = match ech_resolver {
                Some(resolver) => resolver.resolve_config(config).await?,
                None => config.clone(),
            };
            let mut tls = TlsStream::connect_masked(tcp, tls_config, name.clone(), None).await?;
            if *require_mlkem
                && tls.negotiated_key_exchange_group()
                    != Some(rustls::crypto::kx::NamedGroup::X25519MLKEM768)
            {
                bail!(
                    "outbound requires X25519MLKEM768 key exchange, but peer negotiated a classical group"
                );
            }
            if sockopt.ktls && !*reality {
                tls.try_activate_ktls();
            }
            Box::new(tls)
        }
    };
    Ok((stream, peer))
}

/// Connect to a proxy server, honouring the outbound `sockopt` the same way a
/// freedom outbound does: connect options first, then socket options.
async fn connect_sockopt(host: &str, port: u16, sockopt: &OutboundSockopt) -> Result<TcpStream> {
    const PROXY_DNS_TTL: Duration = Duration::from_secs(30);
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return sockopt.connect_tcp(&[addr]).await;
    }
    static CACHE: OnceLock<
        std::sync::RwLock<HashMap<String, (tokio::time::Instant, Arc<[IpAddr]>)>>,
    > = OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    let now = tokio::time::Instant::now();
    let cached_ips = {
        let guard = cache.read().unwrap();
        guard
            .get(host)
            .filter(|(expires, _)| now < *expires)
            .map(|(_, ips)| Arc::clone(ips))
    };
    if let Some(ips) = cached_ips {
        if ips.len() <= 8 {
            let mut stack = [SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0); 8];
            for (dst, &ip) in stack.iter_mut().zip(ips.iter()) {
                *dst = SocketAddr::new(ip, port);
            }
            return sockopt.connect_tcp(&stack[..ips.len()]).await;
        }
        let addrs: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
        return sockopt.connect_tcp(&addrs).await;
    }
    let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}:{port}"))?
        .collect();
    if !resolved.is_empty() {
        let ips: Arc<[IpAddr]> = resolved.iter().map(SocketAddr::ip).collect();
        let mut guard = cache.write().unwrap();
        if guard.len() > 256 {
            guard.retain(|_, (exp, _)| *exp > now);
        }
        guard.insert(host.to_owned(), (now + PROXY_DNS_TTL, ips));
    }
    sockopt.connect_tcp(&resolved).await
}

/// Outbound AnyTLS client with session pooling, `sockopt` (`sendThrough`), and TLS settings.
#[derive(Clone)]
pub struct AnyTlsProxy {
    pool: Arc<crate::anytls::AnyTlsClientPool>,
    sockopt: OutboundSockopt,
    security: VlessSecurity,
}

impl AnyTlsProxy {
    fn compile(
        tag: &str,
        settings: serde_json::Value,
        stream: serde_json::Value,
        send_through: Option<IpAddr>,
    ) -> Result<Self> {
        let config: crate::anytls::AnyTlsOutboundConfig =
            serde_json::from_value(settings).context("invalid anytls outbound settings")?;
        ensure!(!config.server.is_empty(), "anytls outbound server is empty");
        ensure!(config.port != 0, "anytls outbound port must be non-zero");
        let mut conn = proxy_stream(tag, stream, &config.server, false)?;
        conn.sockopt.bind = send_through;
        Ok(Self {
            pool: Arc::new(crate::anytls::AnyTlsClientPool::new(config)),
            sockopt: conn.sockopt,
            security: conn.security,
        })
    }

    pub fn config(&self) -> &crate::anytls::AnyTlsOutboundConfig {
        self.pool.config()
    }

    pub async fn connect(&self, target: &Target) -> Result<Box<dyn Tunnel>> {
        let stream = self
            .pool
            .open_stream(target, || async {
                let config = self.pool.config();
                let (stream, _peer) =
                    connect_proxy(&config.server, config.port, &self.sockopt, &self.security)
                        .await?;
                Ok(stream)
            })
            .await?;
        Ok(Box::new(stream))
    }

    pub fn reset_connections(&self) {
        self.pool.cleanup_idle();
    }
}

/// Xray also takes one server written directly into `settings`.
fn nested_vless(mut settings: serde_json::Value) -> serde_json::Value {
    if settings.get("vnext").is_some() {
        crate::log::warn(
            "infra/conf",
            "[Warning] The feature VLESS outbound \"settings.vnext\" is deprecated. Please use flat \"settings\" (\"address\", \"port\", ... directly in \"settings\") instead.",
        );
        return settings;
    }
    let Some(flat) = settings
        .as_object_mut()
        .filter(|object| object.contains_key("address"))
    else {
        return settings;
    };
    let address = flat.remove("address");
    let port = flat.remove("port");
    let multiplex = flat.remove("multiplex");
    let user = std::mem::take(flat);
    let mut out = serde_json::Map::new();
    out.insert(
        "vnext".into(),
        serde_json::json!([{"address": address, "port": port, "users": [user]}]),
    );
    if let Some(multiplex) = multiplex {
        out.insert("multiplex".into(), multiplex);
    }
    serde_json::Value::Object(out)
}

fn decode_hex(text: &str) -> Result<Vec<u8>> {
    ensure!(
        text.len() % 2 == 0 && text.is_ascii(),
        "invalid noise hex packet"
    );
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).context("invalid noise hex packet"))
        .collect()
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
        let (tls_hello, from_packet, to_packet) = if cfg.packets.eq_ignore_ascii_case("tlshello") {
            (true, 1, 1)
        } else if cfg.packets.is_empty() {
            // Xray: empty `packets` is TCP segmentation of every write.
            (false, 1, usize::MAX)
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
            "hex" => NoisePayload::Fixed(decode_hex(cfg.packet.trim())?),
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
            matches!(apply_to.as_str(), "" | "ip" | "all" | "ipv4" | "ipv6"),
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
            "" | "ip" | "all" => true,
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
    #[serde(default, alias = "firewall")]
    pub final_rules: Vec<FinalRule>,
    #[serde(default)]
    redirect: String,
    #[serde(default)]
    user_level: u32,
    #[serde(default)]
    proxy_protocol: Option<u32>,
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
pub(crate) struct DirectStream {
    #[serde(default)]
    network: String,
    #[serde(default)]
    security: String,
    #[serde(default)]
    sockopt: OutboundSockopt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallReply {
    None,
    Http,
    Custom(Vec<u8>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FirewallReplyConfig {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    custom_response_data: String,
}

impl TryFrom<FirewallReplyConfig> for FirewallReply {
    type Error = anyhow::Error;

    fn try_from(cfg: FirewallReplyConfig) -> Result<Self> {
        match cfg.kind.to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "http" => Ok(Self::Http),
            "custom" => {
                let bytes = STANDARD
                    .decode(cfg.custom_response_data.trim())
                    .or_else(|_| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(cfg.custom_response_data.trim())
                    })
                    .context("invalid firewall reply customResponseData base64")?;
                Ok(Self::Custom(bytes))
            }
            other => bail!("unsupported firewall reply type: {other}"),
        }
    }
}

const FINAL_NET_TCP: u8 = 1 << 0;
const FINAL_NET_UDP: u8 = 1 << 1;
const FINAL_NET_UNIX: u8 = 1 << 2;

#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "FinalRuleConfig")]
pub struct FinalRule {
    /// Lower-cased `allow` or `block`.
    pub action: String,
    /// Pre-compiled action bit (`action == "allow"`).
    allow: bool,
    /// Empty matches every address, as in Xray.
    pub ip: Vec<ipnet::IpNet>,
    /// Empty matches every port; otherwise `80,443,1000-2000`.
    pub port: String,
    /// Pre-compiled inclusive port ranges (empty means match all ports).
    port_ranges: Vec<(u16, u16)>,
    /// Empty matches every network; this core's freedom dials only TCP here.
    pub network: Vec<String>,
    /// Pre-compiled network bitmask (0 means match all networks).
    network_mask: u8,
    /// Optional reply for `block` rules (`none`, `http`, or `custom`).
    pub reply: Option<FirewallReply>,
}

/// `firewall[]` / `finalRules[]` as written; `delay`, `logLevel` and `blockDelay` are accepted
/// for Xray compatibility and have no effect here.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FinalRuleConfig {
    action: String,
    #[serde(default)]
    network: Option<serde_json::Value>,
    #[serde(default)]
    port: Option<serde_json::Value>,
    #[serde(default)]
    ip: Option<Vec<String>>,
    #[serde(default)]
    delay: Option<serde_json::Value>,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(default)]
    block_delay: Option<serde_json::Value>,
    #[serde(default)]
    reply: Option<FirewallReplyConfig>,
}

impl TryFrom<FinalRuleConfig> for FinalRule {
    type Error = anyhow::Error;

    fn try_from(cfg: FinalRuleConfig) -> Result<Self> {
        let action = cfg.action.to_ascii_lowercase();
        ensure!(
            matches!(action.as_str(), "allow" | "block"),
            "unknown finalRules action: {}",
            cfg.action
        );
        ensure!(
            action == "block"
                || (cfg.delay.is_none()
                    && cfg.block_delay.is_none()
                    && cfg.reply.is_none()
                    && cfg.log_level.as_deref().is_none_or(str::is_empty)),
            "delay, reply and logLevel are only supported for block firewall rules"
        );
        let reply = cfg.reply.map(FirewallReply::try_from).transpose()?;
        let network = match cfg.network {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::String(text)) => split_list(&text),
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .flat_map(|item| split_list(item.as_str().unwrap_or_default()))
                .collect(),
            Some(_) => bail!("invalid finalRules network"),
        };
        let mut network_mask = 0u8;
        for name in &network {
            match name.as_str() {
                "tcp" => network_mask |= FINAL_NET_TCP,
                "udp" => network_mask |= FINAL_NET_UDP,
                "unix" => network_mask |= FINAL_NET_UNIX,
                _ => bail!("unknown finalRules network {name:?}"),
            }
        }
        let port = match cfg.port {
            None | Some(serde_json::Value::Null) => String::new(),
            Some(serde_json::Value::String(text)) => text,
            Some(serde_json::Value::Number(number)) => number.to_string(),
            Some(_) => bail!("invalid finalRules port"),
        };
        let port_ranges = if port.trim().is_empty() {
            Vec::new()
        } else {
            let mut ranges = Vec::new();
            for entry in port.split(',') {
                let entry = entry.trim();
                let (first, last) = entry.split_once('-').unwrap_or((entry, entry));
                if let (Ok(first), Ok(last)) =
                    (first.trim().parse::<u16>(), last.trim().parse::<u16>())
                {
                    ranges.push((first, last));
                }
            }
            ranges
        };
        let mut ip = Vec::new();
        for item in cfg.ip.unwrap_or_default() {
            let item = item.trim();
            let net = match item.parse::<ipnet::IpNet>() {
                Ok(net) => net,
                Err(_) => item
                    .parse::<IpAddr>()
                    .map(ipnet::IpNet::from)
                    .with_context(|| format!("unsupported finalRules ip {item:?}"))?,
            };
            ip.push(net);
        }
        let allow = action == "allow";
        Ok(Self {
            action,
            allow,
            ip,
            port,
            port_ranges,
            network,
            network_mask,
            reply,
        })
    }
}

fn split_list(text: &str) -> Vec<String> {
    text.split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
        .collect()
}

impl FinalRule {
    /// Xray `FinalRule.Apply` for the given network (`"tcp"` or `"udp"`):
    /// empty fields match everything.
    pub(crate) fn matches(&self, network: &str, address: SocketAddr) -> bool {
        let net_ok = if self.network_mask == 0 {
            true
        } else if network.eq_ignore_ascii_case("tcp") {
            (self.network_mask & FINAL_NET_TCP) != 0
        } else if network.eq_ignore_ascii_case("udp") {
            (self.network_mask & FINAL_NET_UDP) != 0
        } else if network.eq_ignore_ascii_case("unix") {
            (self.network_mask & FINAL_NET_UNIX) != 0
        } else {
            false
        };
        let port_ok = if self.port.trim().is_empty() {
            true
        } else {
            let p = address.port();
            self.port_ranges
                .iter()
                .any(|&(first, last)| first <= p && p <= last)
        };
        net_ok
            && port_ok
            && (self.ip.is_empty() || self.ip.iter().any(|net| net.contains(&address.ip())))
    }

    #[cfg(test)]
    fn matches_tcp(&self, address: SocketAddr) -> bool {
        self.matches("tcp", address)
    }
}

impl Direct {
    fn compile(
        settings: serde_json::Value,
        stream: serde_json::Value,
        send_through: Option<IpAddr>,
    ) -> Result<Self> {
        if settings.get("finalRules").is_some() {
            crate::log::warn(
                "infra/conf",
                "[Warning] The feature freedom \"settings.finalRules\" is deprecated. Please use \"firewall\" instead.",
            );
        }
        let mut direct: Self = if settings.is_null() {
            Self::default()
        } else {
            serde_json::from_value(settings)?
        };
        if direct.proxy_protocol.is_some() {
            crate::log::warn(
                "infra/conf",
                "[Warning] The feature freedom \"settings.proxyProtocol\" is deprecated. Please use \"finalmask.tcp\" with \"proxy-protocol\" instead.",
            );
        }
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
        self.addresses_prefetched_for_network(router, target, allow_private, None, "tcp")
            .await
    }

    pub async fn addresses_for_network(
        &self,
        router: &Router,
        target: &Target,
        allow_private: bool,
        network: &str,
    ) -> Result<Vec<SocketAddr>> {
        self.addresses_prefetched_for_network(router, target, allow_private, None, network)
            .await
    }

    /// Whether dialing `target` asks the system resolver for exactly its name,
    /// the lookup routing does without a `dns` section: no redirect, AsIs.
    fn dials_by_system_name(&self, target: &Target) -> bool {
        self.redirect_host.is_none()
            && self.redirect_port == 0
            && !self.sockopt.domain_strategy.resolves()
            && !self.target_strategy.resolves()
            && matches!(target.host, Host::Name(_))
    }

    /// Like [`Self::addresses`]; `prefetched` is the system resolver's answer for
    /// `target` that routing already has, dialed when this outbound would ask the
    /// same resolver for the same name ([`Self::dials_by_system_name`]).
    #[cfg(test)]
    pub async fn addresses_prefetched(
        &self,
        router: &Router,
        target: &Target,
        allow_private: bool,
        prefetched: Option<&[IpAddr]>,
    ) -> Result<Vec<SocketAddr>> {
        self.addresses_prefetched_for_network(router, target, allow_private, prefetched, "tcp")
            .await
    }

    pub async fn addresses_prefetched_for_network(
        &self,
        router: &Router,
        target: &Target,
        allow_private: bool,
        prefetched: Option<&[IpAddr]>,
        network: &str,
    ) -> Result<Vec<SocketAddr>> {
        if let Some(ips) = prefetched
            && self.dials_by_system_name(target)
        {
            let addresses = ips
                .iter()
                .map(|ip| SocketAddr::new(*ip, target.port))
                .collect();
            return self.permitted(addresses, allow_private, network);
        }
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
        let addresses = router.resolve_as(effective, strategy).await?;
        self.permitted(addresses, allow_private, network)
    }

    fn permitted(
        &self,
        mut addresses: Vec<SocketAddr>,
        allow_private: bool,
        network: &str,
    ) -> Result<Vec<SocketAddr>> {
        addresses.retain(|address| {
            let matched = self
                .final_rules
                .iter()
                .find(|rule| rule.matches(network, *address));
            match matched {
                Some(rule) => rule.allow,
                None => allow_private || !private_address(address.ip()),
            }
        });
        ensure!(!addresses.is_empty(), "destination not permitted");
        Ok(addresses)
    }

    pub fn dial_options(&self) -> address::Options {
        let mut options = self.sockopt.connect_options();
        options.bind = self.send_through;
        options
    }

    pub async fn connect(&self, addresses: &[SocketAddr]) -> Result<TcpStream> {
        let options = self.dial_options();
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

    /// Opens an unconnected UDP socket bound to `sendThrough` (or unspecified)
    /// so full-cone NAT replies from any remote IP/port are accepted.
    pub async fn udp_socket(&self, address: SocketAddr) -> Result<UdpSocket> {
        let source = match self.send_through {
            Some(source) if source.is_ipv4() != address.is_ipv4() => {
                bail!("UDP destination does not match sendThrough address family")
            }
            Some(source) => source,
            None if address.is_ipv4() => std::net::Ipv4Addr::UNSPECIFIED.into(),
            None => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        let socket = crate::address::bind_udp_with(
            SocketAddr::new(source, 0),
            self.sockopt.mark,
            &self.sockopt.interface,
        )
        .await?;
        for noise in &self.compiled_noises {
            if noise.matches(address) {
                let data = noise.bytes();
                let _ = socket.send_to(&data, address).await;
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
    pending_buf: Vec<u8>,
    pending_chunks: std::collections::VecDeque<(usize, usize, u64)>,
    written: usize,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    sleep_active: bool,
    /// Length to report once the queued chunks of the current write are sent.
    ack: Option<usize>,
}

impl FragmentedStream {
    pub fn new(stream: TcpStream, fragment: FreedomFragment) -> Self {
        Self {
            stream,
            fragment,
            packet_index: 0,
            pending_buf: Vec::new(),
            pending_chunks: std::collections::VecDeque::new(),
            written: 0,
            sleep: None,
            sleep_active: false,
            ack: None,
        }
    }

    #[cfg(test)]
    fn split_payload(&mut self, buf: &[u8]) -> Option<Vec<(Vec<u8>, u64)>> {
        if !self.split_payload_into(buf) {
            return None;
        }
        Some(
            self.pending_chunks
                .iter()
                .map(|&(start, end, delay)| (self.pending_buf[start..end].to_vec(), delay))
                .collect(),
        )
    }

    fn split_payload_into(&mut self, buf: &[u8]) -> bool {
        self.pending_buf.clear();
        self.pending_chunks.clear();
        if self.fragment.tls_hello {
            if buf.len() <= 5 || buf[0] != 22 {
                return false;
            }
            let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            let Some(data) = buf.get(5..end) else {
                return false;
            };
            let limit = self.fragment.max_split.random();
            let mut count = 0usize;
            let mut from = 0;
            let coalesced = self.fragment.interval.to == 0;
            let join_start = self.pending_buf.len();
            while from < data.len() {
                let mut to = from + self.fragment.length.random();
                if to > data.len() || (limit > 0 && count + 1 >= limit) {
                    to = data.len();
                }
                let start = self.pending_buf.len();
                self.pending_buf.extend_from_slice(&buf[..3]);
                self.pending_buf
                    .extend_from_slice(&((to - from) as u16).to_be_bytes());
                self.pending_buf.extend_from_slice(&data[from..to]);
                let rec_end = self.pending_buf.len();
                count += 1;
                if !coalesced {
                    let delay = if to < data.len() {
                        self.fragment.interval.random() as u64
                    } else {
                        0
                    };
                    self.pending_chunks.push_back((start, rec_end, delay));
                }
                from = to;
            }
            if coalesced && self.pending_buf.len() > join_start {
                self.pending_chunks
                    .push_back((join_start, self.pending_buf.len(), 0));
            }
            if end < buf.len() {
                let tail_start = self.pending_buf.len();
                self.pending_buf.extend_from_slice(&buf[end..]);
                self.pending_chunks
                    .push_back((tail_start, self.pending_buf.len(), 0));
            }
            true
        } else {
            let limit = self.fragment.max_split.random();
            self.pending_buf.extend_from_slice(buf);
            let mut from = 0;
            while from < buf.len() {
                let mut to = from + self.fragment.length.random();
                if to > buf.len() || (limit > 0 && self.pending_chunks.len() + 1 >= limit) {
                    to = buf.len();
                }
                let delay = if to < buf.len() {
                    self.fragment.interval.random() as u64
                } else {
                    0
                };
                self.pending_chunks.push_back((from, to, delay));
                from = to;
            }
            true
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
            if self.sleep_active
                && let Some(sleep) = self.sleep.as_mut()
            {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => self.sleep_active = false,
                }
            }
            let Some(&(start, end, delay)) = self.pending_chunks.front() else {
                if self.pending_buf.capacity() > 0 && self.packet_index > self.fragment.to_packet {
                    self.pending_buf = Vec::new();
                    self.sleep = None;
                }
                return Poll::Ready(Ok(()));
            };
            let rest = &self.pending_buf[start + self.written..end];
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
                    if start + self.written >= end {
                        self.pending_chunks.pop_front();
                        self.written = 0;
                        if delay > 0 {
                            let deadline =
                                tokio::time::Instant::now() + Duration::from_millis(delay);
                            match self.sleep.as_mut() {
                                Some(s) => s.as_mut().reset(deadline),
                                None => {
                                    self.sleep = Some(Box::pin(tokio::time::sleep_until(deadline)))
                                }
                            }
                            self.sleep_active = true;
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
        if !self.pending_chunks.is_empty() || self.sleep_active {
            match self.poll_drain(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    self.ack = None;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {}
            }
        }
        // The caller retries the same buffer until the fragments are on the wire.
        if let Some(len) = self.ack.take() {
            return Poll::Ready(Ok(len));
        }
        self.packet_index += 1;
        if self.packet_index >= self.fragment.from_packet
            && self.packet_index <= self.fragment.to_packet
            && self.split_payload_into(buf)
        {
            self.ack = Some(buf.len());
            return match self.poll_drain(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(err)) => {
                    self.ack = None;
                    Poll::Ready(Err(err))
                }
                Poll::Ready(Ok(())) => Poll::Ready(Ok(self.ack.take().unwrap_or(buf.len()))),
            };
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::pin::Pin;
        if self.packet_index >= self.fragment.to_packet
            && self.pending_chunks.is_empty()
            && !self.sleep_active
            && self.ack.is_none()
        {
            if self.pending_buf.capacity() > 0 {
                self.pending_buf = Vec::new();
                self.sleep = None;
            }
            return Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        }
        let first = bufs
            .iter()
            .find(|b| !b.is_empty())
            .map_or(&[][..], |b| &**b);
        self.poll_write(cx, first)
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
#[inline]
fn private_address(address: IpAddr) -> bool {
    // Xray's default Freedom policy for VLESS inbounds (direct bitmask checks).
    let ip = match address {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    };
    match ip {
        IpAddr::V4(v4) => {
            let v = u32::from(v4);
            let hi8 = v >> 24;
            let hi16 = v >> 16;
            let hi24 = v >> 8;
            hi8 == 0 // 0.0.0.0/8
                || hi8 == 10 // 10.0.0.0/8
                || (v & 0xffc0_0000) == 0x6440_0000 // 100.64.0.0/10
                || hi8 == 127 // 127.0.0.0/8
                || hi16 == 0xa9fe // 169.254.0.0/16
                || (v & 0xfff0_0000) == 0xac10_0000 // 172.16.0.0/12
                || hi24 == 0xc00000 // 192.0.0.0/24
                || hi24 == 0xc00002 // 192.0.2.0/24
                || hi24 == 0xc05863 // 192.88.99.0/24
                || hi16 == 0xc0a8 // 192.168.0.0/16
                || (v & 0xfffe_0000) == 0xc612_0000 // 198.18.0.0/15
                || hi24 == 0xc63364 // 198.51.100.0/24
                || hi24 == 0xcb0071 // 203.0.113.0/24
                || (v >> 29) == 0b111 // 224.0.0.0/3
        }
        IpAddr::V6(v6) => {
            let v = u128::from(v6);
            (v >> 1) == 0 // ::/127
                || (v >> 32) == 0x0064_ff9b_0000_0000_0000_0000 // 64:ff9b::/96
                || (v >> 80) == 0x0064_ff9b_0001 // 64:ff9b:1::/48
                || (v >> 64) == 0x0100_0000_0000_0000 // 100::/64
                || (v >> 64) == 0x0100_0000_0000_0001 // 100:0:0:1::/64
                || (v >> 96) == 0x2001_0000 // 2001::/32
                || (v >> 80) == 0x2001_0002_0000 // 2001:2::/48
                || (v >> 96) == 0x2001_0003 // 2001:3::/32
                || (v >> 100) == 0x2001_002 // 2001:20::/28
                || (v >> 100) == 0x2001_003 // 2001:30::/28
                || (v >> 96) == 0x2001_0db8 // 2001:db8::/32
                || (v >> 112) == 0x2002 // 2002::/16
                || (v >> 108) == 0x3fff_0 // 3fff::/20
                || (v >> 112) == 0x5f00 // 5f00::/16
                || (v >> 121) == 0x7e // fc00::/7
                || (v >> 118) == 0x3fa // fe80::/10
                || (v >> 120) == 0xff // ff00::/8
        }
    }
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
pub(crate) struct SocksServerConfig {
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
pub(crate) struct SocksSettings {
    servers: Vec<SocksServerConfig>,
}

#[derive(Clone)]
pub struct SocksProxy {
    address: String,
    port: u16,
    auth: Option<(String, String)>,
    sockopt: OutboundSockopt,
    security: VlessSecurity,
}

impl SocksProxy {
    fn with_stream(mut self, stream: ProxyConnection) -> Self {
        self.sockopt = stream.sockopt;
        self.security = stream.security;
        self
    }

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
            sockopt: OutboundSockopt::default(),
            security: VlessSecurity::Plain,
        })
    }

    async fn open(&self, command: u8, target: &Target) -> Result<(Box<dyn Tunnel>, Target)> {
        let (mut boxed, peer) =
            connect_proxy(&self.address, self.port, &self.sockopt, &self.security).await?;
        let stream = &mut *boxed;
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
        let mut request = Vec::with_capacity(32);
        request.extend_from_slice(&[5, command, 0]);
        put_socks_target(&mut request, target)?;
        stream.write_all(&request).await?;
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await?;
        ensure!(reply[..3] == [5, 0, 0], "SOCKS proxy rejected the request");
        let mut bound = read_socks_target_with_atyp(stream, reply[3]).await?;
        if matches!(bound.host, Host::Ip(ip) if ip.is_unspecified()) {
            bound.host = Host::Ip(peer.ip());
        }
        Ok((boxed, bound))
    }

    pub async fn socks_connect(&self, target: &Target) -> Result<Box<dyn Tunnel>> {
        Ok(self.open(1, target).await?.0)
    }

    /// The control connection and the relay address for UDP associate.
    pub async fn socks_udp_associate(&self) -> Result<(Box<dyn Tunnel>, Target)> {
        let any = Target {
            host: Host::Ip(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            port: 0,
        };
        self.open(3, &any).await
    }

    /// A UDP socket to the relay, carrying this outbound's `sockopt`.
    pub async fn udp_socket(&self, address: SocketAddr) -> Result<Arc<UdpSocket>> {
        let socket = self.sockopt.bind_udp(address).await?;
        socket.connect(address).await?;
        Ok(Arc::new(socket))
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

pub async fn read_socks_target(input: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Target> {
    let atyp = input.read_u8().await?;
    read_socks_target_with_atyp(input, atyp).await
}

async fn read_socks_target_with_atyp(
    input: &mut (impl AsyncRead + Unpin + ?Sized),
    atyp: u8,
) -> Result<Target> {
    match atyp {
        1 => {
            let mut buf = [0u8; 6];
            input.read_exact(&mut buf).await?;
            Ok(Target {
                host: Host::Ip(IpAddr::from([buf[0], buf[1], buf[2], buf[3]])),
                port: u16::from_be_bytes([buf[4], buf[5]]),
            })
        }
        4 => {
            let mut buf = [0u8; 18];
            input.read_exact(&mut buf).await?;
            let ip: [u8; 16] = buf[..16].try_into().unwrap();
            Ok(Target {
                host: Host::Ip(IpAddr::from(ip)),
                port: u16::from_be_bytes([buf[16], buf[17]]),
            })
        }
        3 => {
            let len = usize::from(input.read_u8().await?);
            let mut buf = [0u8; 258];
            input.read_exact(&mut buf[..len + 2]).await?;
            let name = std::str::from_utf8(&buf[..len])?;
            validate_domain(name)?;
            Ok(Target {
                host: Host::Name(name.to_ascii_lowercase()),
                port: u16::from_be_bytes([buf[len], buf[len + 1]]),
            })
        }
        _ => bail!("invalid SOCKS address"),
    }
}

struct PrefixedTunnel {
    prefix: Vec<u8>,
    pos: usize,
    inner: Box<dyn Tunnel>,
}

impl tokio::io::AsyncRead for PrefixedTunnel {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.pos += take;
            if self.pos >= self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedTunnel {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProxy {
    address: String,
    port: u16,
    #[serde(default)]
    users: Vec<HttpUser>,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(skip)]
    compiled_headers: Arc<str>,
    #[serde(skip)]
    sockopt: OutboundSockopt,
    #[serde(skip)]
    security: VlessSecurity,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpUser {
    user: String,
    pass: String,
}

/// Xray writes one server flat into `settings`; older profiles nest `servers`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HttpSettings {
    #[serde(default)]
    servers: Vec<HttpProxy>,
    #[serde(default)]
    address: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    user: String,
    #[serde(default)]
    pass: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default, rename = "level")]
    _level: u32,
    #[serde(default, rename = "email")]
    _email: String,
}

impl HttpSettings {
    fn into_server(self) -> Result<HttpProxy> {
        let mut server = if !self.servers.is_empty() {
            let mut server = only(self.servers, "HTTP server")?;
            if !self.headers.is_empty() {
                server.headers = self.headers;
            }
            server
        } else {
            ensure!(
                !self.address.is_empty() && self.port != 0,
                "HTTP server missing"
            );
            let users = if self.user.is_empty() && self.pass.is_empty() {
                Vec::new()
            } else {
                vec![HttpUser {
                    user: self.user,
                    pass: self.pass,
                }]
            };
            HttpProxy {
                address: self.address,
                port: self.port,
                users,
                headers: self.headers,
                compiled_headers: Arc::from(""),
                sockopt: OutboundSockopt::default(),
                security: VlessSecurity::Plain,
            }
        };
        server.compile_headers()?;
        Ok(server)
    }
}

impl HttpProxy {
    fn compile_headers(&mut self) -> Result<()> {
        use std::fmt::Write as _;
        let has_proxy_auth = self
            .headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case("proxy-authorization"));
        let mut static_headers = String::new();
        if let Some(user) = self.users.first()
            && !has_proxy_auth
        {
            let credentials = STANDARD.encode(format!("{}:{}", user.user, user.pass));
            let _ = write!(
                static_headers,
                "Proxy-Authorization: Basic {credentials}\r\n"
            );
        }
        for (name, value) in &self.headers {
            ensure!(
                !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
                "HTTP proxy header contains a line break"
            );
            if name.eq_ignore_ascii_case("host") {
                continue;
            }
            let _ = write!(static_headers, "{name}: {value}\r\n");
        }
        static_headers.push_str("\r\n");
        self.compiled_headers = Arc::from(static_headers);
        Ok(())
    }

    fn with_stream(mut self, stream: ProxyConnection) -> Self {
        self.sockopt = stream.sockopt;
        self.security = stream.security;
        self
    }

    pub async fn connect(&self, target: &Target) -> Result<Box<dyn Tunnel>> {
        use std::fmt::Write as _;
        if let Host::Name(name) = &target.host {
            validate_domain(name)?;
        }
        let authority = target.authority();
        let (mut boxed, _) =
            connect_proxy(&self.address, self.port, &self.sockopt, &self.security).await?;
        let stream = &mut *boxed;
        // As Xray (Go's `Request.Write`): `Host` is always the CONNECT target and
        // a `Host` entry in `headers` is dropped.
        let mut request =
            String::with_capacity(32 + authority.len() * 2 + self.compiled_headers.len());
        let _ = write!(
            request,
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
        );
        if !self.compiled_headers.is_empty() {
            request.push_str(&self.compiled_headers);
        } else {
            let has_proxy_auth = self
                .headers
                .keys()
                .any(|key| key.eq_ignore_ascii_case("proxy-authorization"));
            if let Some(user) = self.users.first()
                && !has_proxy_auth
            {
                let credentials = STANDARD.encode(format!("{}:{}", user.user, user.pass));
                let _ = write!(request, "Proxy-Authorization: Basic {credentials}\r\n");
            }
            for (name, value) in &self.headers {
                ensure!(
                    !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
                    "HTTP proxy header contains a line break"
                );
                if name.eq_ignore_ascii_case("host") {
                    continue;
                }
                let _ = write!(request, "{name}: {value}\r\n");
            }
            request.push_str("\r\n");
        }
        stream.write_all(request.as_bytes()).await?;
        let mut stack_buf = [0u8; 1024];
        let mut filled = 0usize;
        let mut overflow: Option<Vec<u8>> = None;
        let mut scan_from = 0usize;
        let header_end = loop {
            let n = if let Some(buf) = overflow.as_mut() {
                let start = buf.len();
                let room = (16 * 1024 - start).min(1024);
                ensure!(room > 0, "oversized HTTP CONNECT response");
                buf.resize(start + room, 0);
                let n = stream.read(&mut buf[start..]).await?;
                buf.truncate(start + n);
                n
            } else {
                let n = stream.read(&mut stack_buf[filled..]).await?;
                filled += n;
                n
            };
            ensure!(n != 0, "unexpected EOF reading HTTP CONNECT response");
            let data: &[u8] = overflow.as_deref().unwrap_or(&stack_buf[..filled]);
            if let Some(pos) = data[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                break scan_from + pos + 4;
            }
            scan_from = data.len().saturating_sub(3);
            if overflow.is_none() && filled == stack_buf.len() {
                let mut v = Vec::with_capacity(2048);
                v.extend_from_slice(&stack_buf[..filled]);
                overflow = Some(v);
            }
        };
        let data: &[u8] = overflow.as_deref().unwrap_or(&stack_buf[..filled]);
        let status = std::str::from_utf8(&data[..header_end])?
            .lines()
            .next()
            .and_then(|line| line.split_ascii_whitespace().nth(1));
        ensure!(status == Some("200"), "HTTP proxy rejected CONNECT");
        if data.len() > header_end {
            let prefix = data[header_end..].to_vec();
            return Ok(Box::new(PrefixedTunnel {
                prefix,
                pos: 0,
                inner: boxed,
            }));
        }
        Ok(boxed)
    }
}

fn default_hysteria_version() -> u8 {
    2
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HysteriaSettings {
    #[serde(default = "default_hysteria_version")]
    version: u8,
    address: String,
    port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HysteriaStream {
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
        matches!(stream.network.as_str(), "hysteria" | "hysteria2") && stream.security == "tls",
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
    let quic_params = finalmask.quic_params.unwrap_or_default();
    let quic_profile =
        crate::quic::resolve_quic_profile(&tls.fingerprint, quic_params.disable_chrome_parrot)?;
    let alpn = quic_profile
        .and_then(|p| p.spec().alpn.first().copied())
        .unwrap_or(b"h3");
    crate::hysteria_out::Outbound::new(crate::hysteria_out::Settings {
        server: Target {
            host,
            port: settings.port,
        },
        name: tls
            .server_name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(settings.address),
        auth: stream.hysteria_settings.auth,
        crypto: crate::quic::client_crypto(
            parse_pins(&tls.pinned_peer_cert_sha256)?,
            system_certificates,
            alpn,
        )?,
        params: quic_params,
        fingerprint: quic_profile,
        mask: crate::udpmask::UdpMask::compile(&finalmask.udp, true)?,
        mark: stream.sockopt.mark,
        device: stream.sockopt.interface,
        strategy: stream.sockopt.domain_strategy,
    })
}

#[derive(Clone)]
pub struct VlessProxy {
    /// Outbound tag from configuration (used to key per-node In-Band Hints).
    pub tag: String,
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
    mux: Option<crate::mux::MuxClient>,
    pub(crate) smux: Option<Arc<crate::smux::Client>>,
    pub(crate) reverse_tag: Option<String>,
    encryption: Option<Arc<crate::vless_enc::ClientInstance>>,
}

#[derive(Clone, Default)]
enum VlessSecurity {
    #[default]
    Plain,
    Tls {
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        reality: bool,
        require_mlkem: bool,
        /// `alpn` as written.
        alpn: Vec<String>,
        ech_resolver: Option<Arc<EchResolver>>,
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
pub(crate) struct VlessSettings {
    vnext: Vec<VlessServer>,
    #[serde(default)]
    multiplex: Option<VlessMultiplexSettings>,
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
pub(crate) struct OutboundVlessReverse {
    tag: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VlessUser {
    id: UuidValue,
    encryption: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    reverse: Option<OutboundVlessReverse>,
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

fn default_raw_network() -> String {
    "raw".to_owned()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CascadeStream {
    #[serde(default = "default_raw_network")]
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
pub(crate) struct CascadeTls {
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
    #[serde(default)]
    ech_config_list: String,
    #[serde(default)]
    ech_force_query: String,
    #[serde(default, rename = "echSockopt")]
    _ech_sockopt: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CascadeReality {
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
    #[serde(default)]
    require_mlkem: bool,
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
    #[serde(default, rename = "tcpCongestion")]
    tcp_congestion: String,
    #[serde(default, rename = "tcpcongestion")]
    tcp_congestion_lower: String,
    #[serde(default)]
    dialer_proxy: String,
    /// These settings are the download's too (XHTTP `downloadSettings`).
    #[serde(default)]
    penetrate: bool,
    #[serde(default, rename = "tproxy")]
    _tproxy: String,
    /// Pins the outbound sockets to a device (`SO_BINDTODEVICE`), e.g. a WARP tunnel.
    #[serde(default)]
    interface: String,
    #[serde(default, rename = "v6only")]
    _v6only: bool,
    #[serde(default, rename = "tcpMptcp")]
    _tcp_mptcp: bool,
    #[serde(default, rename = "tcpWindowClamp")]
    _tcp_window_clamp: i32,
    /// Opt-in Linux Kernel TLS (kTLS) offload for non-Vision, non-REALITY TLS outbounds.
    #[serde(default)]
    ktls: bool,
    #[serde(default)]
    custom_sockopt: Vec<crate::config::CustomSockoptConfig>,
    #[serde(skip)]
    bind: Option<IpAddr>,
}

impl OutboundSockopt {
    fn validate(&self) -> Result<()> {
        if self._tcp_fast_open {
            crate::log::warn(
                "transport/internet/sockopt",
                "outbound sockopt.tcpFastOpen is not supported and will be ignored",
            );
        }
        if !self._tproxy.is_empty() {
            crate::log::warn(
                "transport/internet/sockopt",
                "outbound sockopt.tproxy is not supported and will be ignored",
            );
        }
        if self._v6only {
            crate::log::warn(
                "transport/internet/sockopt",
                "outbound sockopt.v6only is not supported and will be ignored",
            );
        }
        if self._tcp_mptcp {
            crate::log::warn(
                "transport/internet/sockopt",
                "outbound sockopt.tcpMptcp is not supported and will be ignored",
            );
        }
        if self._tcp_window_clamp != 0 {
            crate::log::warn(
                "transport/internet/sockopt",
                "outbound sockopt.tcpWindowClamp is not supported and will be ignored",
            );
        }
        // The device is bound when sockets are made, not here: a tunnel that is
        // down at start-up fails its own connections, not the whole config.
        address::check_device(&self.interface)
    }

    fn connect_options(&self) -> address::Options {
        address::Options {
            max_segment: self.tcp_max_seg,
            user_timeout_ms: self.tcp_user_timeout,
            congestion: if self.tcp_congestion_lower.is_empty() {
                self.tcp_congestion.clone()
            } else {
                self.tcp_congestion_lower.clone()
            },
            bind: self.bind,
            device: self.interface.clone(),
            mark: self.mark,
        }
    }

    async fn connect_tcp(&self, addresses: &[SocketAddr]) -> Result<TcpStream> {
        let options = self.connect_options();
        let filtered;
        let targets = if let Some(source) = self.bind {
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
        let socket = address::connect(targets, self.happy_eyeballs, &options).await?;
        self.apply_tcp(&socket)?;
        Ok(socket)
    }

    async fn bind_udp(&self, address: SocketAddr) -> Result<UdpSocket> {
        let source = match self.bind {
            Some(source) if source.is_ipv4() != address.is_ipv4() => {
                bail!("UDP destination does not match sendThrough address family")
            }
            Some(source) => source,
            None if address.is_ipv4() => std::net::Ipv4Addr::UNSPECIFIED.into(),
            None => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        let socket =
            crate::address::bind_udp_with(SocketAddr::new(source, 0), self.mark, &self.interface)
                .await?;
        #[cfg(unix)]
        if !self.custom_sockopt.is_empty() {
            use std::os::fd::AsRawFd;
            crate::address::tolerate(
                crate::config::SocketOptions::apply_custom_sockopt_fd(
                    &self.custom_sockopt,
                    socket.as_raw_fd(),
                ),
                "customSockopt",
            );
        }
        Ok(socket)
    }

    fn apply_tcp(&self, socket: &TcpStream) -> Result<()> {
        socket.set_nodelay(true)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let one: libc::c_int = 1;
            unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_QUICKACK,
                    (&raw const one).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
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
        #[cfg(unix)]
        if !self.custom_sockopt.is_empty() {
            use std::os::fd::AsRawFd;
            crate::address::tolerate(
                crate::config::SocketOptions::apply_custom_sockopt_fd(
                    &self.custom_sockopt,
                    socket.as_raw_fd(),
                ),
                "customSockopt",
            );
        }
        Ok(())
    }
}

impl VlessProxy {
    fn compile(
        settings: serde_json::Value,
        stream: serde_json::Value,
        mux: Option<MuxSettings>,
    ) -> Result<Self> {
        let settings: VlessSettings = serde_json::from_value(nested_vless(settings))?;
        let stream: CascadeStream = if stream.is_null() {
            serde_json::from_value(serde_json::json!({}))?
        } else {
            serde_json::from_value(stream)?
        };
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
        if let Some(reverse) = &user.reverse {
            ensure!(
                !reverse.tag.trim().is_empty(),
                "VLESS reverse.tag cannot be empty"
            );
        }
        let encryption = crate::vless_enc::ClientInstance::parse(&user.encryption)?;
        ensure!(
            matches!(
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
            .and_then(|tls| tls.server_name.as_deref())
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .or_else(|| {
                let reality = stream.reality_settings.as_ref()?;
                let name = reality.server_name.trim();
                (!name.is_empty()).then_some(name)
            })
            .map(str::to_owned)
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
        // XHTTP opens its own connections after the router is out of reach, so a
        // chained dialer would be silently bypassed: refuse the profile instead.
        ensure!(
            stream.sockopt.dialer_proxy.is_empty() || !matches!(transport, Transport::Xhttp { .. }),
            "sockopt.dialerProxy is not supported with the XHTTP transport"
        );
        let mut plain_http1 = false;
        let mut tls_fingerprint = String::new();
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
                tls_fingerprint = tls.fingerprint.clone();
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
            reality,
            alpn,
            ..
        } = &mut security
        {
            // Honor explicit ALPN overrides (e.g. ["h2", "http/1.1"] on WS/HTTPUpgrade)
            // instead of forcing h1-only ALPN; fall back to transport default when empty.
            let protocols: Vec<_> = if *reality || alpn.is_empty() {
                transport.alpn().iter().map(|&p| p.into()).collect()
            } else {
                alpn.iter().map(|p| p.as_bytes().to_vec().into()).collect()
            };
            let cfg = Arc::get_mut(config).context("outbound TLS configuration is shared")?;
            cfg.alpn_protocols = protocols;
            // Every connection starts afresh, as with uTLS. rustls would otherwise offer
            // only the key share of the group the server picked last time, dropping
            // X25519MLKEM768, which a Go REALITY server requires.
            cfg.resumption = rustls::client::Resumption::disabled();
            if stream.sockopt.ktls && !*reality && !vision {
                crate::ktls::warn_if_kernel_unsupported("outbound TLS");
                cfg.enable_secret_extraction = true;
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
                    &tls_fingerprint,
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
        let mux = if let Some(m) = settings.multiplex {
            crate::mux::MuxConfig::compile_multiplex(
                m.enabled,
                m.max_inner_conns,
                m.xudp_max_inner_conns,
                &m.xudp_proxy_udp443,
                m.max_reuse_times,
                m.xudp_max_reuse_times,
            )?
            .map(crate::mux::MuxClient::new)
        } else {
            match mux {
                Some(m) => {
                    ensure!(
                        m.max_reuse_times >= 0,
                        "mux maxReuseTimes must not be negative: {}",
                        m.max_reuse_times
                    );
                    ensure!(
                        m.xudp_max_reuse_times >= 0,
                        "mux xudpMaxReuseTimes must not be negative: {}",
                        m.xudp_max_reuse_times
                    );
                    crate::mux::MuxConfig::compile(
                        m.enabled,
                        m.concurrency,
                        m.xudp_concurrency,
                        &m.xudp_proxy_udp443,
                    )?
                    .map(|mut cfg| {
                        if m.max_reuse_times > 0 {
                            cfg.tcp_max_reuse = m.max_reuse_times as usize;
                        }
                        if m.xudp_max_reuse_times > 0 {
                            cfg.xudp_max_reuse = m.xudp_max_reuse_times as usize;
                        }
                        crate::mux::MuxClient::new(cfg)
                    })
                }
                None => None,
            }
        };
        if mux.is_some() && matches!(transport, Transport::Xhttp { .. }) {
            crate::log::warn(
                "infra/conf",
                "ATTENTION: Using VLESS Multiplex over XHTTP XMUX",
            );
        }
        Ok(Self {
            tag: String::new(),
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
            mux,
            smux: None,
            reverse_tag: user.reverse.map(|r| r.tag),
            encryption,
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
        let settings = serde_json::json!({
            "address": address,
            "port": port,
            "id": id,
            "encryption": "none",
        });
        let download = Self::compile(settings, stream, None)?;
        ensure!(download.download.is_none(), "nested downloadSettings");
        Ok(download)
    }

    fn with_tag(mut self, tag: String) -> Self {
        self.tag = tag;
        self
    }

    #[cfg(test)]
    pub fn tls_client(&self) -> Option<Arc<ClientConfig>> {
        match &self.security {
            VlessSecurity::Tls { config, .. } => Some(config.clone()),
            VlessSecurity::Plain => None,
        }
    }

    pub fn mux(&self) -> Option<&crate::mux::MuxClient> {
        self.mux.as_ref()
    }

    /// Opens a VLESS Mux (command 0x03) transport stream with VLESS response header
    /// stripping (and Vision framing if configured) applied, ready for Mux frames.
    #[allow(dead_code)]
    pub async fn open_mux_transport(&self, router: &Router) -> Result<Box<dyn Tunnel>> {
        self.open_mux_transport_with_source(router, None).await
    }

    pub async fn open_mux_transport_with_source(
        &self,
        router: &Router,
        source: Option<SocketAddr>,
    ) -> Result<Box<dyn Tunnel>> {
        let mux_target = Target {
            host: Host::Name("sp.mux.cool".into()),
            port: 666,
        };
        self.open_tunnel(router, &mux_target, 3, source).await
    }

    // Keep the full VLESS/TLS dial future off the pool and relay stacks.
    pub(crate) fn open_smux_transport<'a>(
        &'a self,
        router: &'a Router,
        source: Option<SocketAddr>,
    ) -> futures_util::future::BoxFuture<
        'a,
        Result<(Box<dyn Tunnel>, Option<crate::smux::CarrierSocket>)>,
    > {
        Box::pin(async move {
            let (stream, header) = self
                .open_raw_with_source(router, &crate::smux::carrier_target(), 1, source, true)
                .await?;
            let socket = if self.smux.as_ref().is_some_and(|c| c.needs_socket()) {
                let tcp = match &stream {
                    VlessStream::Plain(socket) => socket,
                    VlessStream::Tls(tls) => tls.tcp_socket(),
                    _ => bail!("TCP Brutal requires a dedicated TCP transport"),
                };
                Some(Arc::new(crate::splice::dup_socket(tcp)?))
            } else {
                None
            };
            Ok((self.relay_stream(router, stream, header), socket))
        })
    }

    pub(crate) async fn open_tunnel(
        &self,
        router: &Router,
        target: &Target,
        command: u8,
        source: Option<SocketAddr>,
    ) -> Result<Box<dyn Tunnel>> {
        let (stream, header) = self
            .open_raw_with_source(router, target, command, source, true)
            .await?;
        Ok(self.relay_stream(router, stream, header))
    }

    fn relay_stream(
        &self,
        router: &Router,
        stream: VlessStream,
        header: Vec<u8>,
    ) -> Box<dyn Tunnel> {
        let hint_sink = router.hint_sink(&self.tag);
        match stream {
            VlessStream::Plain(s) => Box::new(crate::backend::RelayTcp::with_hints_and_header(
                s, hint_sink, header,
            )),
            VlessStream::Tls(s) if self.vision => Box::new(crate::backend::vision_cascade(
                s, self.id, header, hint_sink,
            )),
            VlessStream::TlsBoxed(s) if self.vision => Box::new(crate::backend::vision_cascade(
                s, self.id, header, hint_sink,
            )),
            VlessStream::Tls(s) => Box::new(crate::backend::RelayTcp::with_hints_and_header(
                s, hint_sink, header,
            )),
            VlessStream::TlsBoxed(s) => Box::new(crate::backend::RelayTcp::with_hints_and_header(
                s, hint_sink, header,
            )),
            VlessStream::Wrapped(s) => Box::new(crate::backend::RelayTcp::with_hints_and_header(
                s, hint_sink, header,
            )),
        }
    }

    /// Connects and sends the request. With Vision the request is returned instead,
    /// to leave in one packet with the first padded frame.
    #[allow(dead_code)]
    pub async fn open(
        &self,
        router: &Router,
        target: &Target,
        command: u8,
    ) -> Result<(VlessStream, Vec<u8>)> {
        self.open_with_source(router, target, command, None).await
    }

    pub async fn open_with_source(
        &self,
        router: &Router,
        target: &Target,
        command: u8,
        source: Option<SocketAddr>,
    ) -> Result<(VlessStream, Vec<u8>)> {
        self.open_raw_with_source(router, target, command, source, self.vision)
            .await
    }

    async fn open_raw_with_source(
        &self,
        router: &Router,
        target: &Target,
        command: u8,
        source: Option<SocketAddr>,
        defer_header: bool,
    ) -> Result<(VlessStream, Vec<u8>)> {
        ensure!(
            (command == 4) == self.reverse_tag.is_some(),
            "VLESS reverse account requires Rvs"
        );
        let mut stream = self.connect_with_source(router, source).await?;
        let mut request = Vec::with_capacity(64);
        request.push(0);
        request.extend(self.id.as_bytes());
        let flow = if self.vision {
            crate::state::VISION
        } else {
            ""
        };
        let hint_cap = if router.hints_enabled() {
            crate::hints::CAP_V1
        } else {
            0
        };
        let addons_len_pos = request.len();
        request.push(0);
        crate::hints::encode_request_addons_into(&mut request, flow, hint_cap);
        request[addons_len_pos] = (request.len() - addons_len_pos - 1) as u8;
        request.push(command);
        if !matches!(command, 3 | 4) {
            put_target(&mut request, target);
        }
        if defer_header {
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
        self.sockopt.connect_tcp(&addresses).await
    }

    fn check_mlkem<S>(&self, stream: &TlsStream<ClientSide, S>) -> Result<()> {
        if let VlessSecurity::Tls {
            require_mlkem: true,
            ..
        } = &self.security
        {
            ensure!(
                stream.negotiated_key_exchange_group()
                    == Some(rustls::crypto::kx::NamedGroup::X25519MLKEM768),
                "REALITY server did not negotiate X25519MLKEM768 (requireMlkem is enabled)"
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub async fn handshake_for_test<S>(&self, socket: S) -> Result<TlsStream<ClientSide, S>>
    where
        S: Tunnel + 'static,
    {
        self.handshake(socket).await
    }

    /// Runs a TLS/REALITY handshake over `socket`.
    async fn handshake<S>(&self, socket: S) -> Result<TlsStream<ClientSide, S>>
    where
        S: Tunnel + 'static,
    {
        let VlessSecurity::Tls {
            config,
            name,
            ech_resolver,
            ..
        } = &self.security
        else {
            bail!("TLS handshake requested on plain outbound");
        };
        let tls_config = match ech_resolver {
            Some(resolver) => resolver.resolve_config(config).await?,
            None => config.clone(),
        };
        let mut stream =
            TlsStream::connect_masked(socket, tls_config, name.clone(), self.fragment.as_deref())
                .await
                .map_err(anyhow::Error::from)?;
        self.check_mlkem(&stream)?;
        if self.sockopt.ktls
            && !self.vision
            && matches!(self.security, VlessSecurity::Tls { reality: false, .. })
            && let Some(tcp_tls) =
                (&mut stream as &mut dyn std::any::Any).downcast_mut::<TlsStream<ClientSide>>()
        {
            tcp_tls.try_activate_ktls();
        }
        Ok(stream)
    }

    /// The TCP connection with its security layer, boxed for a transport.
    async fn secured(&self, router: &Router) -> Result<Box<dyn Tunnel>> {
        if let Some(proxy_tag) = self.dialer_proxy() {
            let target = self.endpoint.target();
            match &self.security {
                VlessSecurity::Plain => crate::backend::dial_tag(router, proxy_tag, &target).await,
                VlessSecurity::Tls { .. } => {
                    let socket = crate::backend::dial_tag(router, proxy_tag, &target).await?;
                    Ok(Box::new(self.handshake(socket).await?))
                }
            }
        } else {
            match &self.security {
                VlessSecurity::Plain => Ok(Box::new(self.tcp(router).await?)),
                VlessSecurity::Tls { .. } => {
                    let socket = self.tcp(router).await?;
                    Ok(Box::new(self.handshake(socket).await?))
                }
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
                let socket = proxy.sockopt.connect_tcp(addresses).await?;
                match &proxy.security {
                    VlessSecurity::Plain => Ok(Box::new(socket) as Box<dyn Tunnel>),
                    VlessSecurity::Tls { .. } => {
                        Ok(Box::new(proxy.handshake(socket).await?) as Box<dyn Tunnel>)
                    }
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
        let device = self.sockopt.interface.as_str();
        let mut failure = None;
        for address in addresses {
            let attempt = tokio::time::timeout(
                Duration::from_secs(16),
                crate::quic::connect_with_endpoint(
                    address,
                    &name.to_str(),
                    quic.clone(),
                    &self.udp_mask,
                    mark,
                    device,
                ),
            )
            .await;
            match attempt {
                Ok(Ok((connection, endpoint))) => {
                    return xhttp_link::h3_with_endpoint(connection, Some(endpoint)).await;
                }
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
                let has_idle = !idle.lock().unwrap().is_empty();
                let dial = if has_idle && let Some(cached) = pool.cached_dial() {
                    cached
                } else {
                    let dial = self.dialer(router).await?;
                    pool.redial_with(dial.clone());
                    dial
                };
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
                            pool.redial_with(dial.clone());
                            Link::h2(dial, keep_alive).await?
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
    async fn connect_with_source(
        &self,
        router: &Router,
        source: Option<SocketAddr>,
    ) -> Result<VlessStream> {
        let stream = self.connect_transport(router, source).await?;
        let Some(enc) = &self.encryption else {
            return Ok(stream);
        };
        let boxed: Box<dyn Tunnel> = match stream {
            VlessStream::Plain(s) => Box::new(s),
            VlessStream::Tls(s) => Box::new(s),
            VlessStream::TlsBoxed(s) => Box::new(s),
            VlessStream::Wrapped(s) => s,
        };
        let encrypted = enc.handshake(boxed).await?;
        Ok(VlessStream::Wrapped(Box::new(encrypted)))
    }

    async fn connect_transport(
        &self,
        router: &Router,
        source: Option<SocketAddr>,
    ) -> Result<VlessStream> {
        let secure = !matches!(self.security, VlessSecurity::Plain);
        Ok(match &self.transport {
            Transport::Raw => {
                if let Some(proxy_tag) = self.dialer_proxy() {
                    let target = self.endpoint.target();
                    match &self.security {
                        VlessSecurity::Plain => VlessStream::Wrapped(
                            crate::backend::dial_tag(router, proxy_tag, &target).await?,
                        ),
                        VlessSecurity::Tls { .. } => {
                            let socket =
                                crate::backend::dial_tag(router, proxy_tag, &target).await?;
                            VlessStream::TlsBoxed(self.handshake(socket).await?)
                        }
                    }
                } else {
                    match &self.security {
                        VlessSecurity::Plain => {
                            let socket = self.tcp(router).await?;
                            if let Some(mask) = &self.fragment {
                                if mask.needs_stream_wrapper() {
                                    VlessStream::Wrapped(Box::new(
                                        mask.wrap_tcp_with_source(socket, false, source),
                                    ))
                                } else {
                                    VlessStream::Plain(socket)
                                }
                            } else {
                                VlessStream::Plain(socket)
                            }
                        }
                        VlessSecurity::Tls {
                            config,
                            name,
                            ech_resolver,
                            ..
                        } => {
                            let socket = self.tcp(router).await?;
                            if let Some(mask) = &self.fragment {
                                if mask.needs_stream_wrapper() {
                                    let tls_config = match ech_resolver {
                                        Some(resolver) => resolver.resolve_config(config).await?,
                                        None => config.clone(),
                                    };
                                    let wrapped: Box<dyn Tunnel> =
                                        Box::new(mask.wrap_tcp_with_source(socket, false, source));
                                    let stream =
                                        TlsStream::connect(wrapped, tls_config, name.clone())
                                            .await
                                            .map_err(anyhow::Error::from)?;
                                    self.check_mlkem(&stream)?;
                                    VlessStream::TlsBoxed(stream)
                                } else {
                                    VlessStream::Tls(self.handshake(socket).await?)
                                }
                            } else {
                                VlessStream::Tls(self.handshake(socket).await?)
                            }
                        }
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
                    crate::httpupgrade::connect_boxed(io, settings, host, transport::BROWSER)
                        .await?;
                VlessStream::Wrapped(Box::new(stream))
            }
            Transport::Grpc {
                http_uri,
                https_uri,
                multi,
                user_agent,
                keepalive,
                initial_window,
                generation,
                next_conn_id,
                shared,
                dial_lock,
            } => {
                let (sender, arrived) = {
                    // Snapshot candidate under std::sync::RwLock so healthy concurrent
                    // gRPC stream opens never serialize on an async Mutex.
                    let current_gen = generation.load(std::sync::atomic::Ordering::Relaxed);
                    let candidate = {
                        let guard = shared.read().unwrap();
                        match guard.as_ref() {
                            Some((epoch, conn_id, sender, arrived)) if *epoch == current_gen => {
                                Some((*conn_id, sender.clone(), arrived.clone()))
                            }
                            _ => None,
                        }
                    };
                    let mut failed_conn_id: Option<u64> = None;
                    let alive = match candidate {
                        Some((conn_id, sender, arrived)) => {
                            match tokio::time::timeout(GRPC_READY_TIMEOUT, sender.ready()).await {
                                Ok(Ok(sender)) => Some((sender, arrived)),
                                _ => {
                                    failed_conn_id = Some(conn_id);
                                    None
                                }
                            }
                        }
                        None => None,
                    };
                    match alive {
                        Some(alive) => alive,
                        None => {
                            let _dial_guard = dial_lock.lock().await;
                            let dial_gen = generation.load(std::sync::atomic::Ordering::Relaxed);
                            let retry_candidate = {
                                let guard = shared.read().unwrap();
                                match guard.as_ref() {
                                    Some((epoch, conn_id, sender, arrived))
                                        if *epoch == dial_gen
                                            && failed_conn_id != Some(*conn_id) =>
                                    {
                                        Some((sender.clone(), arrived.clone()))
                                    }
                                    _ => None,
                                }
                            };
                            let retry_existing = match retry_candidate {
                                Some((sender, arrived)) => {
                                    tokio::time::timeout(GRPC_READY_TIMEOUT, sender.ready())
                                        .await
                                        .ok()
                                        .and_then(Result::ok)
                                        .map(|sender| (sender, arrived))
                                }
                                None => None,
                            };
                            match retry_existing {
                                Some(alive) => alive,
                                None => {
                                    let io = self.secured(router).await?;
                                    let (sender, arrived) =
                                        transport::connect_grpc(io, *keepalive, *initial_window)
                                            .await?;
                                    if generation.load(std::sync::atomic::Ordering::Relaxed)
                                        == dial_gen
                                    {
                                        let conn_id = next_conn_id
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                                            .wrapping_add(1);
                                        *shared.write().unwrap() = Some((
                                            dial_gen,
                                            conn_id,
                                            sender.clone(),
                                            arrived.clone(),
                                        ));
                                    }
                                    (sender, arrived)
                                }
                            }
                        }
                    }
                };
                let uri = if secure { https_uri } else { http_uri }.clone();
                VlessStream::Wrapped(Box::new(
                    transport::grpc_tunnel_prepared(
                        sender,
                        arrived,
                        uri,
                        user_agent.clone(),
                        *multi,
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
                && self.ech_config_list.is_empty()
                && self.ech_force_query.is_empty()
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
        ensure!(
            !self._disable_system_root,
            "outbound tlsSettings.disableSystemRoot is not supported (custom CA certificates are not enforced)"
        );
        if !self._verify_peer_cert_by_name.is_empty() || !self._verify_peer_cert_in_names.is_empty()
        {
            crate::log::warn(
                "transport/internet/tls",
                "outbound tlsSettings.verifyPeerCertByName is not supported and will be ignored",
            );
        }
        if !self._certificates.is_empty() {
            crate::log::warn(
                "transport/internet/tls",
                "outbound tlsSettings.certificates is not supported and will be ignored",
            );
        }
        if !self._cipher_suites.is_empty() {
            crate::log::warn(
                "transport/internet/tls",
                "outbound tlsSettings.cipherSuites is not enforced by rustls and will be ignored",
            );
        }
        if !self._master_key_log.is_empty() {
            crate::log::warn(
                "transport/internet/tls",
                "outbound tlsSettings.masterKeyLog is not supported and will be ignored",
            );
        }
        let server_name_str = self
            .server_name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| address.to_owned());
        let name = ServerName::try_from(server_name_str.clone())?;
        let pins = parse_pins(&self.pinned_peer_cert_sha256)?;
        let profile = parse_client_hello_profile(&self.fingerprint, false)?;
        let mut provider = crate::config::tls_provider(&self.min_version, &self.max_version)?;
        if profile.is_some_and(|p| !p.offers_mlkem()) {
            let filtered: Vec<_> = provider
                .kx_groups
                .iter()
                .copied()
                .filter(|g| g.name() != rustls::crypto::kx::NamedGroup::X25519MLKEM768)
                .collect();
            provider.kx_groups = std::borrow::Cow::Owned(filtered);
        }
        let provider = Arc::new(provider);
        let ech_force = EchForceQuery::parse(&self.ech_force_query)?;
        let (static_ech, ech_resolver) = parse_ech_setting(
            &self.ech_config_list,
            &server_name_str,
            ech_force,
            provider.clone(),
            pins.clone(),
            profile,
        )?;
        let mut tls = build_tls_client_config(provider, &pins, profile, static_ech)?;
        if let Some(profile) = profile {
            tls.client_hello_profile = profile;
        }
        Ok(VlessSecurity::Tls {
            config: Arc::new(tls),
            name,
            reality: false,
            require_mlkem: false,
            alpn: self.alpn,
            ech_resolver,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EchForceQuery {
    None,
    Half,
    Full,
}

impl EchForceQuery {
    fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "half" => Ok(Self::Half),
            "full" => Ok(Self::Full),
            other => bail!("unsupported echForceQuery: {other}"),
        }
    }
}

#[derive(Clone)]
enum EchDnsServer {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    DoH(String),
}

struct EchCacheEntry {
    config: Arc<ClientConfig>,
    expires_at: tokio::time::Instant,
}

struct EchResolver {
    query_name: String,
    dns_server: EchDnsServer,
    force: EchForceQuery,
    provider: Arc<rustls::crypto::CryptoProvider>,
    pins: Vec<[u8; 32]>,
    profile: Option<ClientHelloProfile>,
    cache: tokio::sync::RwLock<Option<EchCacheEntry>>,
}

impl EchResolver {
    async fn resolve_config(&self, fallback: &Arc<ClientConfig>) -> Result<Arc<ClientConfig>> {
        {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.as_ref()
                && tokio::time::Instant::now() < entry.expires_at
            {
                return Ok(entry.config.clone());
            }
        }
        // Hold the write lock across the DNS refresh to coalesce concurrent
        // lookups and prevent a cache stampede on cold or expired entries.
        let mut guard = self.cache.write().await;
        if let Some(entry) = guard.as_ref()
            && tokio::time::Instant::now() < entry.expires_at
        {
            return Ok(entry.config.clone());
        }
        let query = build_https_rr_query(&self.query_name)?;
        let response = match &self.dns_server {
            EchDnsServer::Udp(addr) => query_ech_udp(*addr, &query).await,
            EchDnsServer::Tcp(addr) => query_ech_tcp(*addr, &query).await,
            EchDnsServer::DoH(url) => query_ech_doh(url, &query).await,
        };
        let resolved = match response {
            Ok(resp) => parse_https_rr_ech(&resp),
            Err(err) => {
                if self.force == EchForceQuery::Full {
                    return Err(err).context("ECH DNS HTTPS RR query failed");
                }
                None
            }
        };
        let Some((ech_bytes, ttl)) = resolved else {
            if self.force == EchForceQuery::Full {
                bail!("no ECHConfigList found in HTTPS RR for {}", self.query_name);
            }
            return Ok(fallback.clone());
        };
        let ech_cfg = rustls::client::EchConfig::new(
            rustls::pki_types::EchConfigListBytes::from(ech_bytes),
            rustls_aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )
        .map_err(|e| anyhow::anyhow!("invalid ECHConfigList from DNS HTTPS RR: {e}"))?;
        let mut tls = build_tls_client_config(
            self.provider.clone(),
            &self.pins,
            self.profile,
            Some(rustls::client::EchMode::Enable(ech_cfg)),
        )?;
        tls.alpn_protocols = fallback.alpn_protocols.clone();
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_secret_extraction = fallback.enable_secret_extraction;
        let arc = Arc::new(tls);
        let ttl_secs = u64::from(ttl).clamp(60, 3600);
        *guard = Some(EchCacheEntry {
            config: arc.clone(),
            expires_at: tokio::time::Instant::now() + Duration::from_secs(ttl_secs),
        });
        Ok(arc)
    }
}

fn build_tls_client_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
    pins: &[[u8; 32]],
    profile: Option<ClientHelloProfile>,
    ech_mode: Option<rustls::client::EchMode>,
) -> Result<ClientConfig> {
    let provider = if ech_mode.is_some() && !provider.tls12_cipher_suites.is_empty() {
        let mut p = (*provider).clone();
        p.tls12_cipher_suites = std::borrow::Cow::Borrowed(&[]);
        Arc::new(p)
    } else {
        provider
    };
    let algorithms = provider.signature_verification_algorithms;
    let mut builder = ClientConfig::builder(provider);
    if let Some(mode) = ech_mode {
        builder = builder.with_ech(mode);
    }
    let mut tls = if pins.is_empty() {
        builder
            .with_root_certificates(crate::dns::system_roots_arc()?)
            .with_no_client_auth()?
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pins {
                pins: pins.to_vec(),
                algorithms,
            }))
            .with_no_client_auth()?
    };
    if let Some(profile) = profile {
        tls.client_hello_profile = profile;
    }
    Ok(tls)
}

fn parse_ech_config_list_b64(encoded: &str) -> Result<rustls::client::EchConfig> {
    let trimmed = encoded.trim();
    ensure!(!trimmed.is_empty(), "empty echConfigList");
    let bytes = STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .context("invalid base64 in echConfigList")?;
    rustls::client::EchConfig::new(
        rustls::pki_types::EchConfigListBytes::from(bytes),
        rustls_aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .map_err(|e| anyhow::anyhow!("invalid ECHConfigList: {e}"))
}

fn grease_ech_mode() -> Result<rustls::client::EchMode> {
    let mut key = vec![0u8; 32];
    aws_lc_rs::rand::fill(&mut key).map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
    let cfg = rustls::client::EchGreaseConfig::new(
        rustls_aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128,
        rustls::crypto::hpke::HpkePublicKey(key),
    );
    Ok(rustls::client::EchMode::Grease(cfg))
}

fn parse_ech_dns_server(url: &str) -> Result<EchDnsServer> {
    if url.starts_with("https://") {
        Ok(EchDnsServer::DoH(url.to_owned()))
    } else if let Some(rest) = url.strip_prefix("udp://") {
        let addr = parse_dns_host_port(rest, 53)?;
        Ok(EchDnsServer::Udp(addr))
    } else if let Some(rest) = url.strip_prefix("tcp://") {
        let addr = parse_dns_host_port(rest, 53)?;
        Ok(EchDnsServer::Tcp(addr))
    } else {
        bail!("unsupported ECH DNS server URL: {url}")
    }
}

fn parse_dns_host_port(text: &str, default_port: u16) -> Result<SocketAddr> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let ip: IpAddr = text
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .with_context(|| format!("invalid ECH DNS server address: {text}"))?;
    Ok(SocketAddr::new(ip, default_port))
}

fn parse_ech_setting(
    spec: &str,
    default_sni: &str,
    force: EchForceQuery,
    provider: Arc<rustls::crypto::CryptoProvider>,
    pins: Vec<[u8; 32]>,
    profile: Option<ClientHelloProfile>,
) -> Result<(Option<rustls::client::EchMode>, Option<Arc<EchResolver>>)> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Ok((None, None));
    }
    if spec.eq_ignore_ascii_case("grease") {
        return Ok((Some(grease_ech_mode()?), None));
    }
    if spec.contains("://") {
        let (query_name, server_url) = if let Some((dom, url)) = spec.split_once('+') {
            let q = if dom.is_empty() {
                default_sni.to_owned()
            } else {
                validate_domain(dom)?;
                dom.to_owned()
            };
            (q, url)
        } else {
            (default_sni.to_owned(), spec)
        };
        let dns_server = parse_ech_dns_server(server_url)?;
        return Ok((
            None,
            Some(Arc::new(EchResolver {
                query_name,
                dns_server,
                force,
                provider,
                pins,
                profile,
                cache: tokio::sync::RwLock::new(None),
            })),
        ));
    }
    // Static base64-encoded ECHConfigList
    let ech = parse_ech_config_list_b64(spec)?;
    Ok((Some(rustls::client::EchMode::Enable(ech)), None))
}

/// Builds a minimal DNS wire query for QTYPE=65 (HTTPS), QCLASS=1 (IN).
fn build_https_rr_query(domain: &str) -> Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(64);
    let mut txid = [0u8; 2];
    let _ = aws_lc_rs::rand::fill(&mut txid);
    msg.extend_from_slice(&txid);
    msg.extend_from_slice(&[0x01, 0x00]); // RD=1
    msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QDCOUNT=1
    for label in domain.trim_end_matches('.').split('.') {
        ensure!(!label.is_empty() && label.len() <= 63, "invalid DNS label");
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0); // root label
    msg.extend_from_slice(&65u16.to_be_bytes()); // QTYPE = HTTPS (65)
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Ok(msg)
}

/// Extracts the first `ech` SvcParam (key=5) and its TTL from a DNS wire response containing HTTPS (type 65) RRs.
fn parse_https_rr_ech(packet: &[u8]) -> Option<(Vec<u8>, u32)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;

    let skip_name = |buf: &[u8], mut i: usize| -> Option<usize> {
        let mut jumps = 0;
        loop {
            let len = *buf.get(i)?;
            if len == 0 {
                return Some(i + 1);
            }
            if len & 0xC0 == 0xC0 {
                buf.get(i + 1)?;
                return Some(i + 2);
            }
            i += 1 + usize::from(len);
            jumps += 1;
            if jumps > 128 || i > buf.len() {
                return None;
            }
        }
    };

    for _ in 0..qdcount {
        pos = skip_name(packet, pos)?;
        pos = pos.checked_add(4)?;
        if pos > packet.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        pos = skip_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > packet.len() {
            return None;
        }
        let rdata = &packet[pos..pos + rdlength];
        pos += rdlength;
        if rtype == 65 && rdata.len() >= 3 {
            // RDATA: SvcPriority (2 bytes), TargetName (wire domain name), SvcParams...
            let mut rp = 2usize;
            while let Some(&l) = rdata.get(rp) {
                if l == 0 {
                    rp += 1;
                    break;
                }
                rp += 1 + usize::from(l);
            }
            while rp + 4 <= rdata.len() {
                let key = u16::from_be_bytes([rdata[rp], rdata[rp + 1]]);
                let val_len = u16::from_be_bytes([rdata[rp + 2], rdata[rp + 3]]) as usize;
                rp += 4;
                if rp + val_len > rdata.len() {
                    break;
                }
                if key == 5 && val_len > 0 {
                    return Some((rdata[rp..rp + val_len].to_vec(), ttl));
                }
                rp += val_len;
            }
        }
    }
    None
}

async fn query_ech_udp(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(addr).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf)).await??;
    buf.truncate(n);
    ensure!(
        buf.len() >= 2 && query.len() >= 2 && buf[..2] == query[..2],
        "ECH DNS response id mismatch"
    );
    Ok(buf)
}

async fn query_ech_tcp(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await??;
    let len = u16::try_from(query.len())?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;
    let mut rlen = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut rlen)).await??;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await??;
    Ok(buf)
}

async fn query_ech_doh(url: &str, query: &[u8]) -> Result<Vec<u8>> {
    let rest = url
        .strip_prefix("https://")
        .context("DoH URL must start with https://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/dns-query"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if !h.contains(']') && p.parse::<u16>().is_ok() {
            (h, p.parse::<u16>()?)
        } else {
            (authority, 443)
        }
    } else {
        (authority, 443)
    };
    let tcp =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, port))).await??;
    let provider = Arc::new(crate::config::tls_provider("", "")?);
    let tls_cfg = Arc::new(
        ClientConfig::builder(provider)
            .with_root_certificates(crate::dns::system_roots_arc()?)
            .with_no_client_auth()?,
    );
    let sni = ServerName::try_from(host.to_owned())?;
    let mut tls = TlsStream::connect(tcp, tls_cfg, sni).await?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    tls.write_all(req.as_bytes()).await?;
    tls.write_all(query).await?;
    tls.flush().await?;
    let mut resp = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        (&mut tls).take(64 * 1024).read_to_end(&mut resp),
    )
    .await??;
    parse_doh_response(&resp)
}

/// The DNS message of a `Connection: close` DoH reply: 200 only, chunked decoded.
fn parse_doh_response(resp: &[u8]) -> Result<Vec<u8>> {
    let sep = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("malformed DoH HTTP response")?;
    let head = String::from_utf8_lossy(&resp[..sep]).to_ascii_lowercase();
    let status = head.lines().next().unwrap_or_default();
    ensure!(
        status.split_whitespace().nth(1) == Some("200"),
        "DoH server answered {status:?}"
    );
    let body = &resp[sep + 4..];
    if !head.contains("transfer-encoding: chunked") {
        return Ok(body.to_vec());
    }
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let eol = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .context("malformed chunked DoH body")?;
        let size = std::str::from_utf8(&rest[..eol])?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = usize::from_str_radix(size, 16).context("malformed chunk size")?;
        rest = &rest[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        ensure!(rest.len() >= size, "truncated chunked DoH body");
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).unwrap_or_default();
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
fn h3_client(
    pins: Vec<[u8; 32]>,
    params: &crate::quic::Params,
    fingerprint: &str,
) -> Result<quinn::ClientConfig> {
    let congestion = params.congestion(Congestion::Bbr)?;
    ensure!(
        congestion != Congestion::Brutal,
        "XHTTP/3 takes force-brutal, not brutal"
    );
    let defaults = crate::quic::Defaults {
        stream_window: 6 << 20,
        connection_window: 15 << 20,
        idle: 300,
        keep_alive: if cfg!(target_os = "android") { 0 } else { 10 },
        streams: 100,
    };
    let rate = Arc::new(AtomicU64::new(params.up()?));
    let profile = crate::quic::resolve_quic_profile(fingerprint, params.disable_chrome_parrot)?;
    let transport = params.transport_with_profile(&defaults, congestion, rate, profile)?;
    let alpn = profile
        .and_then(|p| p.spec().alpn.first().copied())
        .unwrap_or(b"h3");
    let crypto = crate::quic::client_crypto(pins, system_certificates, alpn)?;
    let mut config = quinn::ClientConfig::new(crypto);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Resolves a configured fingerprint name into a `ClientHelloProfile`.
///
/// Default/generic names always resolve to the latest browser profiles
/// (`Chrome`, `Firefox`, `Safari`, `Edge`). Older Xray/uTLS fingerprints
/// (including pre-ML-KEM profiles) are only selected when explicitly configured.
fn parse_client_hello_profile(
    fingerprint: &str,
    for_reality: bool,
) -> Result<Option<ClientHelloProfile>> {
    let lower = fingerprint.trim().to_ascii_lowercase();
    let profile = match lower.as_str() {
        "" => return Ok(for_reality.then_some(ClientHelloProfile::Chrome)),
        "chrome" | "android" | "xrust" => ClientHelloProfile::Chrome,
        "firefox" => ClientHelloProfile::Firefox,
        "safari" | "ios" | "hellosafari_26_3" => ClientHelloProfile::Safari,
        "edge" => ClientHelloProfile::Edge,
        "random" | "randomized" | "randomizednoalpn" => {
            // Prefer modern PQ-capable browser profiles over legacy profiles.
            const CHOICES: [ClientHelloProfile; 3] = [
                ClientHelloProfile::Chrome,
                ClientHelloProfile::Firefox,
                ClientHelloProfile::Safari,
            ];
            let mut byte = [0u8; 1];
            let _ = aws_lc_rs::rand::fill(&mut byte);
            CHOICES[(byte[0] as usize) % CHOICES.len()]
        }
        "xray_chrome" | "chrome133" | "hellochrome_133" | "chrome_133" | "chrome131"
        | "hellochrome_131" | "chrome155" | "hellochrome_155" => ClientHelloProfile::XrayChrome,
        "xray_firefox" | "firefox148" | "hellofirefox_148" | "firefox_148" => {
            ClientHelloProfile::XrayFirefox
        }
        "chrome120" | "hellochrome_120" | "chrome_120" => ClientHelloProfile::Chrome120,
        "firefox120" | "hellofirefox_120" | "firefox_120" => ClientHelloProfile::Firefox120,
        "safari16" | "hellosafari_16_0" | "safari_16_0" | "safari16_0" | "xray_safari" => {
            ClientHelloProfile::Safari16
        }
        "ios14" | "helloios_14" | "ios_14" | "ios13" | "helloios_13" | "xray_ios" => {
            ClientHelloProfile::Ios14
        }
        "edge85" | "helloedge_85" | "edge_85" | "edge106" | "helloedge_106" | "edge_106"
        | "xray_edge" | "360" | "360_11" | "hello360_11_0" | "xray_360" | "qq" | "qq11"
        | "helloqq_11_1" | "xray_qq" => ClientHelloProfile::Edge85,
        other => bail!("unsupported TLS/REALITY fingerprint: {other}"),
    };
    Ok(Some(profile))
}

impl CascadeReality {
    fn compile(self) -> Result<VlessSecurity> {
        let profile = parse_client_hello_profile(&self.fingerprint, true)?
            .unwrap_or(ClientHelloProfile::Chrome);
        if self.require_mlkem {
            ensure!(
                profile.offers_mlkem(),
                "REALITY fingerprint {:?} does not support ML-KEM-768 (requireMlkem is enabled)",
                self.fingerprint
            );
        }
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
        let mut cfg =
            session.build_browser_client_config(profile, rustls::RootCertStore::empty())?;
        cfg.enable_sni = enable_sni;
        cfg.alpn_protocols = vec![b"h2".as_slice().into(), b"http/1.1".as_slice().into()];
        Ok(VlessSecurity::Tls {
            config: Arc::new(cfg),
            name,
            reality: true,
            require_mlkem: self.require_mlkem,
            alpn: Vec::new(),
            ech_resolver: None,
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

    #[tokio::test]
    async fn outbound_sockopt_applies_custom_sockopt_to_tcp_and_udp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sockopt: OutboundSockopt = serde_json::from_value(json!({
            "customSockopt": [
                {
                    "level": "SOL_SOCKET",
                    "opt": "SO_KEEPALIVE",
                    "value": "1",
                    "type": "int"
                }
            ]
        }))
        .unwrap();
        assert_eq!(sockopt.custom_sockopt.len(), 1);
        let stream = connect_sockopt("127.0.0.1", listener.local_addr().unwrap().port(), &sockopt)
            .await
            .unwrap();
        assert!(stream.nodelay().unwrap());
        let udp = sockopt
            .bind_udp("127.0.0.1:1".parse().unwrap())
            .await
            .unwrap();
        assert!(udp.local_addr().unwrap().port() > 0);
    }

    #[test]
    fn socks_outbound_accepts_stream_sockopt() {
        let outbound: Outbound = serde_json::from_value(json!({
            "tag": "s",
            "protocol": "socks",
            "settings": {"address": "127.0.0.1", "port": 1080},
            "streamSettings": {"sockopt": {"tcpKeepAliveIdle": 100}}
        }))
        .unwrap();
        assert!(matches!(Egress::compile(outbound), Ok(Egress::Socks(_))));
    }

    #[tokio::test]
    async fn socks_outbound_applies_sockopt_to_the_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sockopt: OutboundSockopt =
            serde_json::from_value(json!({"tcpKeepAliveIdle": 60, "tcpKeepAliveInterval": 10}))
                .unwrap();
        let stream = connect_sockopt("127.0.0.1", listener.local_addr().unwrap().port(), &sockopt)
            .await
            .unwrap();
        assert!(stream.nodelay().unwrap());
        assert!(SockRef::from(&stream).keepalive().unwrap());
    }

    #[tokio::test]
    async fn socks_outbound_speaks_tls_when_configured() {
        use rustls::ServerConfig as RustlsServerConfig;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let certified = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
        let identity = Arc::new(Identity::from_cert_chain(vec![cert_der.clone()]).unwrap());
        let server_tls = Arc::new(
            RustlsServerConfig::builder(provider)
                .with_no_client_auth()
                .with_single_cert(identity, key_der)
                .unwrap(),
        );
        let pin: String = digest(&SHA256, cert_der.as_ref())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = TlsStream::accept_masked(socket, server_tls, Vec::new(), None)
                .await
                .unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 1]);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });

        let outbound: Outbound = serde_json::from_value(json!({
            "tag": "s",
            "protocol": "socks",
            "settings": {"address": "127.0.0.1", "port": port},
            "streamSettings": {"security": "tls",
                "tlsSettings": {"serverName": "proxy.test", "pinnedPeerCertSha256": pin}}
        }))
        .unwrap();
        let Egress::Socks(proxy) = Egress::compile(outbound).unwrap() else {
            panic!("expected socks egress");
        };
        let target = Target {
            host: Host::Ip("127.0.0.1".parse().unwrap()),
            port: 9,
        };
        let mut stream = proxy.socks_connect(&target).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        server.await.unwrap();
    }

    #[test]
    fn http_outbound_narrows_alpn_to_http1() {
        let outbound: Outbound = serde_json::from_value(json!({
            "tag": "h",
            "protocol": "http",
            "settings": {"address": "127.0.0.1", "port": 8080},
            "streamSettings": {"security": "tls",
                "tlsSettings": {"serverName": "a.test", "alpn": ["h2"]}}
        }))
        .unwrap();
        let Egress::Http(proxy) = Egress::compile(outbound).unwrap() else {
            panic!("expected http egress");
        };
        let VlessSecurity::Tls { config, .. } = &proxy.security else {
            panic!("expected TLS");
        };
        assert_eq!(
            config
                .alpn_protocols
                .iter()
                .map(|proto| proto.as_ref().to_vec())
                .collect::<Vec<_>>(),
            vec![b"http/1.1".to_vec()]
        );
    }

    #[tokio::test]
    async fn http_outbound_takes_flat_settings_and_sends_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            let text = String::from_utf8(request).unwrap();
            assert!(text.starts_with("CONNECT "), "{text}");
            assert!(text.contains("x-test: 1"), "{text}");
            assert!(text.contains("Proxy-Authorization: Basic "), "{text}");
            // As Xray: `Host` stays the CONNECT target, a configured one is dropped.
            assert_eq!(
                text.to_ascii_lowercase().matches("host:").count(),
                1,
                "{text}"
            );
            assert!(text.contains("Host: 127.0.0.1:9"), "{text}");
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });

        let outbound: Outbound = serde_json::from_value(json!({
            "tag": "h",
            "protocol": "http",
            "settings": {"address": "127.0.0.1", "port": port,
                "user": "u", "pass": "p", "headers": {"x-test": "1", "Host": "other.test"}}
        }))
        .unwrap();
        let Egress::Http(proxy) = Egress::compile(outbound).unwrap() else {
            panic!("expected http egress");
        };
        let target = Target {
            host: Host::Ip("127.0.0.1".parse().unwrap()),
            port: 9,
        };
        let _stream = proxy.connect(&target).await.unwrap();
        server.await.unwrap();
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
            None,
        )
    }

    #[test]
    fn accepts_remnawave_vless_reality_outbound_with_firefox() {
        for key_field in ["publicKey", "password"] {
            let outbound = vless_reality("firefox", key_field).unwrap();
            assert!(outbound.vision);
            let VlessSecurity::Tls {
                config, reality, ..
            } = outbound.security
            else {
                panic!("expected REALITY TLS security");
            };
            assert!(reality);
            assert_eq!(config.client_hello_profile, ClientHelloProfile::Firefox);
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
                }),
                None,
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
        client
            .send_to(b"test", listener.local_addr().unwrap())
            .await
            .unwrap();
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

    fn direct_on(device: &str) -> Direct {
        Direct::compile(
            serde_json::Value::Null,
            json!({"sockopt": {"interface": device, "tcpFastOpen": true}}),
            None,
        )
        .unwrap()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn sockopt_interface_pins_tcp_and_udp_to_the_device() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outbound = direct_on("lo");
        let stream = outbound
            .connect(&[listener.local_addr().unwrap()])
            .await
            .unwrap();
        assert_eq!(
            SockRef::from(&stream).device().unwrap().as_deref(),
            Some(&b"lo"[..])
        );

        let udp_listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = outbound
            .udp_socket(udp_listener.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(
            SockRef::from(&socket).device().unwrap().as_deref(),
            Some(&b"lo"[..])
        );
        socket
            .send_to(b"test", udp_listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut bytes = [0; 4];
        udp_listener.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"test");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn sockopt_interface_never_falls_back_to_the_default_route() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outbound = direct_on("nosuchdev0");
        assert!(
            outbound
                .connect(&[listener.local_addr().unwrap()])
                .await
                .is_err()
        );
        assert!(
            outbound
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
    fn accepts_send_through_on_non_freedom_outbounds() {
        let http: Outbound = serde_json::from_str(
            r#"{"tag":"HTTP","protocol":"http","sendThrough":"127.0.0.2","settings":{"address":"127.0.0.1","port":8080}}"#,
        )
        .unwrap();
        let Egress::Http(http) = Egress::compile(http).unwrap() else {
            panic!("expected http egress");
        };
        assert_eq!(http.sockopt.bind, Some("127.0.0.2".parse().unwrap()));

        let socks: Outbound = serde_json::from_str(
            r#"{"tag":"SOCKS","protocol":"socks","sendThrough":"127.0.0.3","settings":{"address":"127.0.0.1","port":1080}}"#,
        )
        .unwrap();
        let Egress::Socks(socks) = Egress::compile(socks).unwrap() else {
            panic!("expected socks egress");
        };
        assert_eq!(socks.sockopt.bind, Some("127.0.0.3".parse().unwrap()));

        let vless: Outbound = serde_json::from_str(
            r#"{"tag":"VLESS","protocol":"vless","sendThrough":"127.0.0.4","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-0000-0000-000000000001","encryption":"none"}}"#,
        )
        .unwrap();
        let Egress::Vless(vless) = Egress::compile(vless).unwrap() else {
            panic!("expected vless egress");
        };
        assert_eq!(vless.sockopt.bind, Some("127.0.0.4".parse().unwrap()));

        let ss: Outbound = serde_json::from_str(
            r#"{"tag":"SS","protocol":"shadowsocks","sendThrough":"127.0.0.5","settings":{"address":"127.0.0.1","port":8388,"method":"aes-256-gcm","password":"secret"}}"#,
        )
        .unwrap();
        assert!(matches!(
            Egress::compile(ss).unwrap(),
            Egress::Shadowsocks(_)
        ));
    }

    #[test]
    fn accepts_mux_on_non_vless_outbounds() {
        let ss_mux: Outbound = serde_json::from_str(
            r#"{"tag":"SS-MUX","protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":8388,"method":"aes-256-gcm","password":"secret"},"mux":{"enabled":true,"concurrency":8}}"#,
        )
        .unwrap();
        assert!(matches!(
            Egress::compile(ss_mux).unwrap(),
            Egress::Shadowsocks(_)
        ));

        let ss_smux: Outbound = serde_json::from_str(
            r#"{"tag":"SS-SMUX","protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":8388,"method":"aes-256-gcm","password":"secret"},"smux":{"enabled":true,"protocol":"smux"}}"#,
        )
        .unwrap();
        assert!(matches!(
            Egress::compile(ss_smux).unwrap(),
            Egress::Shadowsocks(_)
        ));
    }

    #[test]
    fn parses_anytls_and_tuic_outbounds() {
        let anytls: Outbound = serde_json::from_str(
            r#"{"tag":"ANYTLS","protocol":"anytls","sendThrough":"127.0.0.6","settings":{"server":"127.0.0.1","port":8443,"password":"secret"}}"#,
        )
        .unwrap();
        let Egress::AnyTls(proxy) = Egress::compile(anytls).unwrap() else {
            panic!("expected anytls egress");
        };
        assert_eq!(proxy.config().server, "127.0.0.1");
        assert_eq!(proxy.config().port, 8443);
        assert_eq!(proxy.sockopt.bind, Some("127.0.0.6".parse().unwrap()));

        let tuic: Outbound = serde_json::from_str(
            r#"{"tag":"TUIC","protocol":"tuic","settings":{"server":"127.0.0.1","port":8444,"uuid":"00000000-0000-0000-0000-000000000002","password":"secret"}}"#,
        )
        .unwrap();
        assert!(matches!(Egress::compile(tuic).unwrap(), Egress::Tuic(_)));

        let tuic5: Outbound = serde_json::from_str(
            r#"{"tag":"TUIC5","protocol":"tuic5","settings":{"server":"127.0.0.1","port":8445,"uuid":"00000000-0000-0000-0000-000000000002","password":"secret"}}"#,
        )
        .unwrap();
        assert!(matches!(Egress::compile(tuic5).unwrap(), Egress::Tuic(_)));
    }

    #[test]
    fn parses_shadowtls_naive_mieru_and_shadowquic_outbounds() {
        let shadowtls: Outbound = serde_json::from_str(
            r#"{"tag":"STLS","protocol":"shadowtls","settings":{"server":"127.0.0.1","port":8443,"password":"secret","serverName":"example.com"}}"#,
        )
        .unwrap();
        assert!(matches!(
            Egress::compile(shadowtls).unwrap(),
            Egress::ShadowTls(_)
        ));

        let naive: Outbound = serde_json::from_str(
            r#"{"tag":"NAIVE","protocol":"naive","settings":{"server":"127.0.0.1","port":8444,"username":"u","password":"p","transport":"h2"}}"#,
        )
        .unwrap();
        assert!(matches!(Egress::compile(naive).unwrap(), Egress::Naive(_)));

        let mieru: Outbound = serde_json::from_str(
            r#"{"tag":"MIERU","protocol":"mieru","settings":{"server":"127.0.0.1","port":8445,"username":"u","password":"p","transport":"tcp"}}"#,
        )
        .unwrap();
        assert!(matches!(Egress::compile(mieru).unwrap(), Egress::Mieru(_)));

        let shadowquic: Outbound = serde_json::from_str(
            r#"{"tag":"SQUIC","protocol":"shadowquic","settings":{"server":"127.0.0.1","port":8446,"username":"u","password":"p","serverName":"example.com"}}"#,
        )
        .unwrap();
        assert!(matches!(
            Egress::compile(shadowquic).unwrap(),
            Egress::ShadowQuic(_)
        ));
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
    fn fingerprint_names_map_to_browser_profiles() {
        // Defaults always resolve to latest profiles with ML-KEM.
        assert_eq!(
            parse_client_hello_profile("chrome", true).unwrap(),
            Some(ClientHelloProfile::Chrome)
        );
        assert_eq!(
            parse_client_hello_profile("firefox", true).unwrap(),
            Some(ClientHelloProfile::Firefox)
        );
        assert_eq!(
            parse_client_hello_profile("safari", true).unwrap(),
            Some(ClientHelloProfile::Safari)
        );
        assert_eq!(
            parse_client_hello_profile("ios", true).unwrap(),
            Some(ClientHelloProfile::Safari)
        );
        assert_eq!(
            parse_client_hello_profile("edge", true).unwrap(),
            Some(ClientHelloProfile::Edge)
        );
        assert_eq!(
            parse_client_hello_profile("", true).unwrap(),
            Some(ClientHelloProfile::Chrome)
        );
        assert!(ClientHelloProfile::Chrome.offers_mlkem());
        assert!(ClientHelloProfile::Firefox.offers_mlkem());
        assert!(ClientHelloProfile::Safari.offers_mlkem());
        assert!(ClientHelloProfile::Edge.offers_mlkem());

        // Explicit Xray PQ profiles keep ML-KEM.
        assert_eq!(
            parse_client_hello_profile("xray_chrome", true).unwrap(),
            Some(ClientHelloProfile::XrayChrome)
        );
        assert_eq!(
            parse_client_hello_profile("hellofirefox_148", true).unwrap(),
            Some(ClientHelloProfile::XrayFirefox)
        );
        assert!(ClientHelloProfile::XrayChrome.offers_mlkem());
        assert!(ClientHelloProfile::XrayFirefox.offers_mlkem());

        // Explicit legacy Xray profiles omit ML-KEM.
        assert_eq!(
            parse_client_hello_profile("chrome120", true).unwrap(),
            Some(ClientHelloProfile::Chrome120)
        );
        assert_eq!(
            parse_client_hello_profile("hellochrome_120", true).unwrap(),
            Some(ClientHelloProfile::Chrome120)
        );
        assert_eq!(
            parse_client_hello_profile("firefox120", true).unwrap(),
            Some(ClientHelloProfile::Firefox120)
        );
        assert_eq!(
            parse_client_hello_profile("safari16", true).unwrap(),
            Some(ClientHelloProfile::Safari16)
        );
        assert_eq!(
            parse_client_hello_profile("ios14", true).unwrap(),
            Some(ClientHelloProfile::Ios14)
        );
        assert_eq!(
            parse_client_hello_profile("edge106", true).unwrap(),
            Some(ClientHelloProfile::Edge85)
        );
        assert_eq!(
            parse_client_hello_profile("360", true).unwrap(),
            Some(ClientHelloProfile::Edge85)
        );
        assert_eq!(
            parse_client_hello_profile("qq", true).unwrap(),
            Some(ClientHelloProfile::Edge85)
        );
        for legacy in [
            ClientHelloProfile::Chrome120,
            ClientHelloProfile::Firefox120,
            ClientHelloProfile::Safari16,
            ClientHelloProfile::Ios14,
            ClientHelloProfile::Edge85,
        ] {
            assert!(!legacy.offers_mlkem());
        }
    }

    #[test]
    fn reality_require_mlkem_enforces_mlkem_fingerprints_on_outbound() {
        let build = |fp: &str, require_mlkem: Option<bool>| -> Result<VlessProxy> {
            let mut reality = serde_json::json!({
                "serverName": "example.test",
                "shortId": "01",
                "fingerprint": fp,
                "publicKey": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
            });
            if let Some(flag) = require_mlkem {
                reality["requireMlkem"] = serde_json::json!(flag);
            }
            let outbound = serde_json::from_value(serde_json::json!({
                "tag": "p",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{
                    "id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"}]}]},
                "streamSettings": {"network": "raw", "security": "reality", "realitySettings": reality}
            }))
            .unwrap();
            let Egress::Vless(proxy) = Egress::compile(outbound)? else {
                panic!("expected VLESS outbound");
            };
            Ok(proxy)
        };

        // Omitted defaults to requireMlkem = false, allowing legacy non-ML-KEM fingerprints.
        let default_legacy = build("chrome120", None).unwrap();
        assert!(matches!(
            default_legacy.security,
            VlessSecurity::Tls {
                reality: true,
                require_mlkem: false,
                ..
            }
        ));
        assert!(build("safari16", Some(false)).is_ok());

        // requireMlkem = true rejects all legacy non-ML-KEM fingerprints.
        for non_pq in [
            "chrome120",
            "firefox120",
            "safari16",
            "ios14",
            "edge85",
            "edge106",
            "360",
            "qq",
        ] {
            let err = build(non_pq, Some(true))
                .err()
                .unwrap_or_else(|| panic!("expected {non_pq} to fail when requireMlkem=true"));
            assert!(
                err.to_string().contains("ML-KEM-768"),
                "unexpected error for {non_pq}: {err}"
            );
        }

        // requireMlkem = true accepts all ML-KEM-capable fingerprints (including empty and random).
        for pq in [
            "",
            "chrome",
            "firefox",
            "safari",
            "ios",
            "edge",
            "xray_chrome",
            "xray_firefox",
            "random",
            "randomized",
            "randomizednoalpn",
        ] {
            let proxy = build(pq, Some(true)).unwrap_or_else(|e| {
                panic!("expected {pq:?} to succeed with requireMlkem=true: {e}")
            });
            assert!(matches!(
                proxy.security,
                VlessSecurity::Tls {
                    reality: true,
                    require_mlkem: true,
                    ..
                }
            ));
        }

        // Repeated random selections always choose modern PQ-capable profiles
        // (Chrome, Firefox, Safari) rather than legacy profiles.
        for name in ["random", "randomized", "randomizednoalpn"] {
            for _ in 0..32 {
                let p = parse_client_hello_profile(name, true).unwrap().unwrap();
                assert!(p.offers_mlkem());
                assert!(matches!(
                    p,
                    ClientHelloProfile::Chrome
                        | ClientHelloProfile::Firefox
                        | ClientHelloProfile::Safari
                ));
            }
        }
    }

    /// Builds a valid RFC 9849 ECHConfigList wire payload (version 0xfe0d, X25519 + HKDF-SHA256 + AES-128-GCM).
    fn sample_ech_config_list(public_name: &str) -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(0x42); // config_id
        contents.extend_from_slice(&0x0020u16.to_be_bytes()); // KEM: DHKEM(X25519, HKDF-SHA256)
        contents.extend_from_slice(&32u16.to_be_bytes()); // public_key len
        contents.extend_from_slice(&[0x11u8; 32]); // X25519 public key
        contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len (1 suite = 4 bytes)
        contents.extend_from_slice(&0x0001u16.to_be_bytes()); // KDF: HKDF-SHA256
        contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AEAD: AES-128-GCM
        contents.push(64); // maximum_name_length
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name.as_bytes());
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions len

        let mut cfg = Vec::new();
        cfg.extend_from_slice(&0xfe0du16.to_be_bytes()); // version
        cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        cfg.extend_from_slice(&contents);

        let mut list = Vec::new();
        list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        list.extend_from_slice(&cfg);
        list
    }

    /// Extracts all TLS extension types and SNI from a raw TLS ClientHello record.
    fn parse_client_hello_exts(record: &[u8]) -> (Vec<u16>, Option<String>) {
        assert_eq!(record[0], 22, "expected TLS handshake record");
        let hs = &record[5..];
        assert_eq!(hs[0], 1, "expected ClientHello");
        let mut p = 4 + 2 + 32; // handshake header + legacy_version + random
        let sid_len = hs[p] as usize;
        p += 1 + sid_len;
        let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2 + cs_len;
        let comp_len = hs[p] as usize;
        p += 1 + comp_len;
        let exts_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2;
        let end = p + exts_len;
        let mut types = Vec::new();
        let mut sni = None;
        while p + 4 <= end {
            let ext_type = u16::from_be_bytes([hs[p], hs[p + 1]]);
            let ext_len = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
            p += 4;
            types.push(ext_type);
            if ext_type == 0 && ext_len >= 5 {
                let name_len = u16::from_be_bytes([hs[p + 3], hs[p + 4]]) as usize;
                sni = String::from_utf8(hs[p + 5..p + 5 + name_len].to_vec()).ok();
            }
            p += ext_len;
        }
        (types, sni)
    }

    #[test]
    fn ech_static_config_emits_real_ech_extension_and_outer_sni() {
        let ech_bytes = sample_ech_config_list("public.outer.example");
        let ech_b64 = STANDARD.encode(&ech_bytes);
        let proxy = VlessProxy::compile(
            json!({"vnext": [{
                "address": "192.0.2.1",
                "port": 443,
                "users": [{"id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"}]
            }]}),
            json!({
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "secret.inner.example",
                    "echConfigList": ech_b64,
                    "fingerprint": "chrome"
                }
            }),
            None,
        )
        .unwrap();
        let tls_cfg = proxy.tls_client().unwrap();
        let mut wire = Vec::new();
        let _conn = tls_cfg
            .connect(
                ServerName::try_from("secret.inner.example")
                    .unwrap()
                    .to_owned(),
            )
            .build(&mut wire)
            .unwrap();
        let (exts, outer_sni) = parse_client_hello_exts(&wire);
        assert!(
            exts.contains(&0xfe0d),
            "expected ECH extension 0xfe0d in ClientHello, got {exts:?}"
        );
        assert_eq!(outer_sni.as_deref(), Some("public.outer.example"));
    }

    #[test]
    fn ech_grease_emits_ech_extension() {
        let proxy = VlessProxy::compile(
            json!({"vnext": [{
                "address": "192.0.2.1",
                "port": 443,
                "users": [{"id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"}]
            }]}),
            json!({
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.com",
                    "echConfigList": "grease"
                }
            }),
            None,
        )
        .unwrap();
        let tls_cfg = proxy.tls_client().unwrap();
        let mut wire = Vec::new();
        let _conn = tls_cfg
            .connect(ServerName::try_from("example.com").unwrap().to_owned())
            .build(&mut wire)
            .unwrap();
        let (exts, outer_sni) = parse_client_hello_exts(&wire);
        assert!(
            exts.contains(&0xfe0d),
            "expected GREASE ECH extension 0xfe0d"
        );
        assert_eq!(outer_sni.as_deref(), Some("example.com"));
    }

    #[test]
    fn ech_rejects_invalid_config_list_and_force_query() {
        for bad in ["!!!not-base64!!!", "AA==", "AAAA"] {
            assert!(
                parse_ech_config_list_b64(bad).is_err(),
                "expected error for invalid echConfigList {bad:?}"
            );
        }
        assert!(EchForceQuery::parse("invalid").is_err());
        assert_eq!(EchForceQuery::parse("full").unwrap(), EchForceQuery::Full);
        assert_eq!(EchForceQuery::parse("half").unwrap(), EchForceQuery::Half);
    }

    #[tokio::test]
    async fn ech_dns_https_rr_lookup_parses_and_caches() {
        let ech_bytes = sample_ech_config_list("doh.public.example");
        // Spawn a mock UDP DNS server returning an HTTPS (type 65) RR with SvcParamKey 5 (ech).
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let ech_reply = ech_bytes.clone();
        tokio::spawn(async move {
            let mut req = [0u8; 512];
            if let Ok((n, peer)) = dns_sock.recv_from(&mut req).await {
                let mut resp = Vec::new();
                resp.extend_from_slice(&req[..2]); // TXID
                resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&req[12..n]); // echo question
                // Answer: pointer to name at offset 12 (0xc0, 0x0c)
                resp.extend_from_slice(&[0xc0, 0x0c]);
                resp.extend_from_slice(&65u16.to_be_bytes()); // TYPE = HTTPS
                resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
                resp.extend_from_slice(&300u32.to_be_bytes()); // TTL = 300s
                // RDATA: priority=1, target="." (0x00), SvcParam key=5, len, ech_bytes
                let mut rdata = vec![0x00, 0x01, 0x00];
                rdata.extend_from_slice(&5u16.to_be_bytes());
                rdata.extend_from_slice(&(ech_reply.len() as u16).to_be_bytes());
                rdata.extend_from_slice(&ech_reply);
                resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                resp.extend_from_slice(&rdata);
                let _ = dns_sock.send_to(&resp, peer).await;
            }
        });

        let proxy = VlessProxy::compile(
            json!({"vnext": [{
                "address": "192.0.2.1",
                "port": 443,
                "users": [{"id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"}]
            }]}),
            json!({
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "secret.example.com",
                    "echConfigList": format!("secret.example.com+udp://{dns_addr}"),
                    "echForceQuery": "full"
                }
            }),
            None,
        )
        .unwrap();

        let VlessSecurity::Tls {
            config,
            ech_resolver,
            ..
        } = &proxy.security
        else {
            panic!("expected TLS security");
        };
        let resolver = ech_resolver
            .as_ref()
            .expect("expected dynamic ECH resolver");
        let resolved1 = resolver.resolve_config(config).await.unwrap();
        // Second call must hit the cache (mock server only answered once).
        let resolved2 = resolver.resolve_config(config).await.unwrap();
        assert!(Arc::ptr_eq(&resolved1, &resolved2));

        let mut wire = Vec::new();
        let _conn = resolved1
            .connect(
                ServerName::try_from("secret.example.com")
                    .unwrap()
                    .to_owned(),
            )
            .build(&mut wire)
            .unwrap();
        let (exts, outer_sni) = parse_client_hello_exts(&wire);
        assert!(exts.contains(&0xfe0d));
        assert_eq!(outer_sni.as_deref(), Some("doh.public.example"));
    }

    fn freedom_with(settings: serde_json::Value) -> Direct {
        let outbound: Outbound = serde_json::from_value(
            json!({"tag": "d", "protocol": "freedom", "settings": settings}),
        )
        .unwrap();
        let Egress::Direct(direct) = Egress::compile(outbound).unwrap() else {
            panic!("expected freedom");
        };
        direct
    }

    #[test]
    fn final_rules_empty_fields_match_everything() {
        let direct = freedom_with(json!({"finalRules": [
            {"action": "block", "port": "25"},
            {"action": "block", "ip": ["10.0.0.0/8"]},
            {"action": "block", "port": 8080, "network": "tcp", "delay": "10-20",
             "logLevel": "none", "blockDelay": 5},
            {"action": "allow", "ip": ["192.168.1.1"], "port": "1-1000,8443"},
        ]}));
        let hit = |s: &str| {
            let addr: SocketAddr = s.parse().unwrap();
            direct
                .final_rules
                .iter()
                .find(|rule| rule.matches_tcp(addr))
                .map(|rule| rule.action.as_str())
        };
        assert_eq!(hit("8.8.8.8:25"), Some("block"));
        assert_eq!(hit("10.1.1.1:443"), Some("block"));
        assert_eq!(hit("8.8.8.8:8080"), Some("block"));
        assert_eq!(hit("8.8.8.8:443"), None);
        assert_eq!(hit("192.168.1.1:8443"), Some("allow"));
        // A rule restricted to UDP never matches TCP, and matches UDP.
        let udp = FinalRule::try_from(
            serde_json::from_value::<FinalRuleConfig>(
                json!({"action": "block", "network": ["udp"]}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!udp.matches_tcp("1.1.1.1:53".parse().unwrap()));
        assert!(udp.matches("udp", "1.1.1.1:53".parse().unwrap()));
        assert!(!udp.matches("tcp", "1.1.1.1:53".parse().unwrap()));
    }

    #[tokio::test]
    async fn final_rules_network_udp_blocks_udp_only() {
        let direct = freedom_with(json!({
            "firewall": [
                {"action": "block", "network": "udp", "port": "53"},
                {"action": "block", "network": "tcp", "port": "25"},
            ]
        }));
        let router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            Vec::new(),
            None,
            None,
        )
        .unwrap();
        let dns_target = Target {
            host: Host::Ip("1.1.1.1".parse().unwrap()),
            port: 53,
        };
        assert!(
            direct
                .addresses_for_network(&router, &dns_target, true, "udp")
                .await
                .is_err()
        );
        assert!(
            direct
                .addresses_for_network(&router, &dns_target, true, "tcp")
                .await
                .is_ok()
        );
        let smtp_target = Target {
            host: Host::Ip("1.1.1.1".parse().unwrap()),
            port: 25,
        };
        assert!(
            direct
                .addresses_for_network(&router, &smtp_target, true, "tcp")
                .await
                .is_err()
        );
        assert!(
            direct
                .addresses_for_network(&router, &smtp_target, true, "udp")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn freedom_udp_socket_is_full_cone_unconnected() {
        let direct = freedom_with(json!({}));
        let dest = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = direct.udp_socket(dest.local_addr().unwrap()).await.unwrap();
        let local = sock.local_addr().unwrap();

        sock.send_to(b"ping", dest.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = dest.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(from.port(), local.port());

        // Reply from a different port (full-cone NAT behavior) must be received.
        other_peer.send_to(b"pong", from).await.unwrap();
        let (n, reply_from) = sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(reply_from, other_peer.local_addr().unwrap());
    }

    #[tokio::test]
    async fn final_rules_block_port_only_rule_rejects_destination() {
        let direct = freedom_with(json!({"finalRules": [{"action": "block", "port": "25"}]}));
        let router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            Vec::new(),
            None,
            None,
        )
        .unwrap();
        let target = Target {
            host: Host::Ip("8.8.8.8".parse().unwrap()),
            port: 25,
        };
        assert!(direct.addresses(&router, &target, true).await.is_err());
        let target = Target {
            host: Host::Ip("8.8.8.8".parse().unwrap()),
            port: 443,
        };
        assert!(direct.addresses(&router, &target, true).await.is_ok());
    }

    #[tokio::test]
    async fn prefetched_answer_is_dialed_only_where_freedom_would_ask_the_same() {
        let router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            Vec::new(),
            None,
            None,
        )
        .unwrap();
        // A name the system resolver cannot answer: only a reused answer dials it.
        let target = Target {
            host: Host::Name("prefetch.invalid".into()),
            port: 443,
        };
        let prefetched: [IpAddr; 2] = ["203.0.114.7".parse().unwrap(), "10.0.0.1".parse().unwrap()];
        let direct = freedom_with(json!({}));
        let addresses = direct
            .addresses_prefetched(&router, &target, false, Some(&prefetched))
            .await
            .unwrap();
        // The private-network guard and final rules still apply.
        assert_eq!(
            addresses,
            ["203.0.114.7:443".parse::<SocketAddr>().unwrap()]
        );
        let blocked =
            freedom_with(json!({"finalRules": [{"action": "block", "ip": ["203.0.114.0/24"]}]}));
        assert!(
            blocked
                .addresses_prefetched(&router, &target, false, Some(&prefetched))
                .await
                .is_err()
        );
        // A redirect or a resolving strategy asks its own question.
        for settings in [
            json!({"redirect": "127.0.0.1:9"}),
            json!({"domainStrategy": "UseIPv4"}),
        ] {
            let direct = freedom_with(settings);
            let addresses = direct
                .addresses_prefetched(&router, &target, true, Some(&prefetched))
                .await;
            assert!(
                addresses
                    .as_deref()
                    .is_ok_and(|a| a.iter().all(|a| a.ip() != prefetched[0]))
                    || addresses.is_err()
            );
        }
        // An address target is dialed as written.
        let ip_target = Target {
            host: Host::Ip("198.51.100.1".parse().unwrap()),
            port: 80,
        };
        assert_eq!(
            direct
                .addresses_prefetched(&router, &ip_target, true, Some(&prefetched))
                .await
                .unwrap(),
            ["198.51.100.1:80".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn final_rules_reject_bad_input() {
        for rule in [
            json!({"action": "deny"}),
            json!({"action": "allow", "delay": 5}),
            json!({"action": "block", "network": "icmp"}),
            json!({"action": "block", "ip": ["geoip:cn"]}),
        ] {
            assert!(
                serde_json::from_value::<FinalRule>(rule).is_err(),
                "should be rejected"
            );
        }
    }

    #[test]
    fn fragment_empty_packets_segments_every_write() {
        let all = FreedomFragment::compile(FreedomFragmentConfig {
            length: serde_json::from_value(json!("1-2")).unwrap(),
            ..Default::default()
        })
        .unwrap();
        assert!(!all.tls_hello);
        assert_eq!((all.from_packet, all.to_packet), (1, usize::MAX));
        let hello = FreedomFragment::compile(FreedomFragmentConfig {
            packets: "tlsHello".into(),
            length: serde_json::from_value(json!("1-2")).unwrap(),
            ..Default::default()
        })
        .unwrap();
        assert!(hello.tls_hello);
    }

    #[tokio::test]
    async fn fragmented_stream_joins_hello_without_interval_and_acks_after_drain() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let fragment = FreedomFragment::compile(FreedomFragmentConfig {
            packets: "tlshello".into(),
            length: serde_json::from_value(json!("3")).unwrap(),
            ..Default::default()
        })
        .unwrap();
        let mut hello = vec![22, 3, 1, 0, 12];
        hello.extend_from_slice(&[7; 12]);
        let chunks =
            FragmentedStream::new(TcpStream::connect(addr).await.unwrap(), fragment.clone())
                .split_payload(&hello)
                .unwrap();
        // interval 0: one joined write holding four records (5 + 3 bytes each).
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].0.len(), 4 * 8);
        let mut stream = FragmentedStream::new(client, fragment);
        assert_eq!(stream.write(&hello).await.unwrap(), hello.len());
        stream.flush().await.unwrap();
        let mut got = vec![0u8; 32];
        tokio::io::AsyncReadExt::read_exact(&mut server, &mut got)
            .await
            .unwrap();
        assert_eq!(&got[..5], &[22, 3, 1, 0, 3]);
    }

    #[test]
    fn noise_accepts_hex_and_apply_to_all() {
        let noise = Noise::compile(NoiseConfig {
            kind: "hex".into(),
            packet: "dead BEEF".replace(' ', ""),
            delay: Default::default(),
            apply_to: "all".into(),
        })
        .unwrap();
        assert_eq!(noise.bytes(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(noise.matches("[::1]:53".parse().unwrap()));
        assert!(
            Noise::compile(NoiseConfig {
                kind: "hex".into(),
                packet: "xyz".into(),
                delay: Default::default(),
                apply_to: String::new(),
            })
            .is_err()
        );
    }

    #[test]
    fn proxy_settings_is_removed_and_target_strategy_overrides_freedom() {
        let removed: Outbound = serde_json::from_value(
            json!({"tag": "a", "protocol": "freedom", "proxySettings": {"tag": "b"}}),
        )
        .unwrap();
        assert!(Egress::compile(removed).is_err());
        let bad: Outbound = serde_json::from_value(
            json!({"tag": "a", "protocol": "freedom", "targetStrategy": "Nope"}),
        )
        .unwrap();
        assert!(Egress::compile(bad).is_err());
        let outbound: Outbound = serde_json::from_value(json!({
            "tag": "a", "protocol": "freedom", "targetStrategy": "UseIPv4",
            "streamSettings": {"sockopt": {"domainStrategy": "UseIPv6"}}
        }))
        .unwrap();
        let Egress::Direct(direct) = Egress::compile(outbound).unwrap() else {
            panic!("expected freedom");
        };
        assert_eq!(
            direct.sockopt.domain_strategy,
            Strategy::parse("UseIPv4").unwrap()
        );
    }

    #[test]
    fn dialer_proxy_with_xhttp_fails_closed() {
        let outbound = |network: &str| -> Outbound {
            serde_json::from_value(json!({"tag":"x","protocol":"vless",
                "settings":{"vnext":[{"address":"a.test","port":443,"users":[
                    {"id":"00000000-0000-0000-0000-000000000001","encryption":"none"}]}]},
                "streamSettings":{"network":network,"security":"tls",
                    "tlsSettings":{"serverName":"a.test"},
                    "sockopt":{"dialerProxy":"hop"}}}))
            .unwrap()
        };
        let err = Egress::compile(outbound("xhttp")).err().unwrap();
        assert!(format!("{err:#}").contains("dialerProxy"));
        assert!(Egress::compile(outbound("ws")).is_ok());
    }

    #[test]
    fn sockopt_interface_is_accepted_and_checked() {
        let compile = |name: &str| {
            let outbound: Outbound = serde_json::from_value(json!({"tag":"d","protocol":"freedom",
                "streamSettings":{"sockopt":{"interface":name,"mark":7}}}))
            .unwrap();
            Egress::compile(outbound)
        };
        let Egress::Direct(direct) = compile("warp").unwrap() else {
            panic!("expected freedom egress");
        };
        assert_eq!(direct.sockopt.interface, "warp");
        assert_eq!(direct.sockopt.connect_options().device, "warp");
        assert_eq!(direct.sockopt.connect_options().mark, 7);
        // A device that does not exist yet is not a config error.
        assert!(compile("nosuchdev0").is_ok());
        assert!(compile("a-name-over-15-bytes").is_err());
        assert!(compile("bad name").is_err());
        assert!(compile("a/b").is_err());
    }

    #[test]
    fn private_addresses_include_xray_ipv6_ranges() {
        for ip in [
            "64:ff9b::a00:1",
            "2002::1",
            "2001::1",
            "2001:db8::1",
            "5f00::1",
        ] {
            assert!(private_address(ip.parse().unwrap()), "{ip}");
        }
        assert!(!private_address("2606:4700::1111".parse().unwrap()));
    }

    #[test]
    fn doh_response_parses_status_and_chunks() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(parse_doh_response(plain).unwrap(), b"abc");
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n";
        assert_eq!(parse_doh_response(chunked).unwrap(), b"abc");
        assert!(parse_doh_response(b"HTTP/1.1 502 Bad Gateway\r\n\r\nabc").is_err());
    }

    #[test]
    fn blackhole_and_block_outbounds_still_compile() {
        let bh: Outbound = serde_json::from_value(json!({
            "tag": "bh",
            "protocol": "blackhole",
            "settings": {"response": {"type": "http"}}
        }))
        .unwrap();
        assert!(matches!(Egress::compile(bh).unwrap(), Egress::BlockHttp));

        let blk: Outbound = serde_json::from_value(json!({
            "tag": "blk",
            "protocol": "block"
        }))
        .unwrap();
        assert!(matches!(Egress::compile(blk).unwrap(), Egress::Block));
    }

    #[test]
    fn freedom_firewall_reply_and_proxy_protocol() {
        let outbound: Outbound = serde_json::from_value(json!({
            "tag": "direct",
            "protocol": "freedom",
            "settings": {
                "proxyProtocol": 1,
                "firewall": [
                    {"action": "block", "port": 80, "reply": {"type": "http"}},
                    {"action": "block", "port": 443, "reply": {"type": "custom", "customResponseData": "SGVsbG8="}},
                    {"action": "block", "port": 25, "reply": {"type": "none"}},
                    {"action": "allow"}
                ]
            }
        }))
        .unwrap();
        let Egress::Direct(direct) = Egress::compile(outbound).unwrap() else {
            panic!("expected freedom egress");
        };
        assert_eq!(direct.final_rules.len(), 4);
        assert_eq!(direct.final_rules[0].reply, Some(FirewallReply::Http));
        assert_eq!(
            direct.final_rules[1].reply,
            Some(FirewallReply::Custom(b"Hello".to_vec()))
        );
        assert_eq!(direct.final_rules[2].reply, Some(FirewallReply::None));
        assert_eq!(direct.final_rules[3].reply, None);

        // `reply` on `allow` rule must be rejected.
        let bad_allow: Outbound = serde_json::from_value(json!({
            "tag": "bad",
            "protocol": "freedom",
            "settings": {
                "firewall": [{"action": "allow", "reply": {"type": "http"}}]
            }
        }))
        .unwrap();
        assert!(Egress::compile(bad_allow).is_err());

        // Invalid base64 in `customResponseData` must be rejected.
        let bad_b64: Outbound = serde_json::from_value(json!({
            "tag": "bad-b64",
            "protocol": "freedom",
            "settings": {
                "firewall": [{"action": "block", "reply": {"type": "custom", "customResponseData": "!!!not-base64!!!"}}]
            }
        }))
        .unwrap();
        assert!(Egress::compile(bad_b64).is_err());
    }

    #[test]
    fn outbounds_support_both_flat_and_legacy_vnext_servers() {
        // VLESS flat & legacy vnext
        let vless_flat: Outbound = serde_json::from_value(json!({
            "tag": "vless-flat",
            "protocol": "vless",
            "settings": {
                "address": "example.com",
                "port": 443,
                "id": "00000000-0000-0000-0000-000000000001",
                "encryption": "none",
                "level": 0,
                "email": "a@b.c"
            },
            "streamSettings": {"network": "raw", "security": "none"}
        }))
        .unwrap();
        assert!(matches!(
            Egress::compile(vless_flat).unwrap(),
            Egress::Vless(_)
        ));

        let vless_vnext: Outbound = serde_json::from_value(json!({
            "tag": "vless-vnext",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "example.com",
                    "port": 443,
                    "users": [{"id": "00000000-0000-0000-0000-000000000001", "encryption": "none"}]
                }]
            },
            "streamSettings": {"network": "raw", "security": "none"}
        }))
        .unwrap();
        assert!(matches!(
            Egress::compile(vless_vnext).unwrap(),
            Egress::Vless(_)
        ));

        // Shadowsocks flat & legacy servers
        let ss_flat: Outbound = serde_json::from_value(json!({
            "tag": "ss-flat",
            "protocol": "shadowsocks",
            "settings": {
                "address": "example.com",
                "port": 8388,
                "method": "chacha20-ietf-poly1305",
                "password": "secret"
            }
        }))
        .unwrap();
        assert!(matches!(
            Egress::compile(ss_flat).unwrap(),
            Egress::Shadowsocks(_)
        ));

        let ss_servers: Outbound = serde_json::from_value(json!({
            "tag": "ss-servers",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": "example.com",
                    "port": 8388,
                    "method": "chacha20-ietf-poly1305",
                    "password": "secret"
                }]
            }
        }))
        .unwrap();
        assert!(matches!(
            Egress::compile(ss_servers).unwrap(),
            Egress::Shadowsocks(_)
        ));

        // SOCKS flat & legacy servers
        let socks_flat: Outbound = serde_json::from_value(json!({
            "tag": "socks-flat",
            "protocol": "socks",
            "settings": {"address": "127.0.0.1", "port": 1080, "user": "u", "pass": "p"}
        }))
        .unwrap();
        assert!(matches!(
            Egress::compile(socks_flat).unwrap(),
            Egress::Socks(_)
        ));

        let socks_servers: Outbound = serde_json::from_value(json!({
            "tag": "socks-servers",
            "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}
        }))
        .unwrap();
        assert!(matches!(
            Egress::compile(socks_servers).unwrap(),
            Egress::Socks(_)
        ));

        // HTTP flat & legacy servers
        let http_flat: Outbound = serde_json::from_value(json!({
            "tag": "http-flat",
            "protocol": "http",
            "settings": {"address": "127.0.0.1", "port": 8080, "user": "u", "pass": "p"}
        }))
        .unwrap();
        assert!(matches!(
            Egress::compile(http_flat).unwrap(),
            Egress::Http(_)
        ));

        let http_servers: Outbound = serde_json::from_value(json!({
            "tag": "http-servers",
            "protocol": "http",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 8080}]}
        }))
        .unwrap();
        assert!(matches!(
            Egress::compile(http_servers).unwrap(),
            Egress::Http(_)
        ));
    }

    #[test]
    fn vless_settings_multiplex_config_and_validation() {
        let flat_mux: Outbound = serde_json::from_value(json!({
            "tag": "vless-mux",
            "protocol": "vless",
            "settings": {
                "address": "example.com",
                "port": 443,
                "id": "00000000-0000-0000-0000-000000000001",
                "encryption": "none",
                "multiplex": {
                    "maxInnerConns": 4,
                    "xudpMaxInnerConns": 8,
                    "xudpProxyUDP443": "allow",
                    "maxReuseTimes": 512,
                    "xudpMaxReuseTimes": 256
                }
            },
            "streamSettings": {"network": "raw", "security": "none"}
        }))
        .unwrap();
        let Egress::Vless(proxy) = Egress::compile(flat_mux).unwrap() else {
            panic!("expected vless egress");
        };
        let mux = proxy.mux().expect("multiplex should be enabled");
        assert!(mux.tcp_enabled());
        assert!(mux.xudp_enabled());
        assert_eq!(mux.udp443(), crate::mux::Udp443Policy::Allow);

        // Aliases `concurrency` and `xudpConcurrency` + default xudpProxyUDP443="reject"
        let alias_mux: Outbound = serde_json::from_value(json!({
            "tag": "vless-mux-alias",
            "protocol": "vless",
            "settings": {
                "address": "example.com",
                "port": 443,
                "id": "00000000-0000-0000-0000-000000000001",
                "encryption": "none",
                "multiplex": {
                    "concurrency": 6,
                    "xudpConcurrency": 12
                }
            },
            "streamSettings": {"network": "xhttp", "security": "none"}
        }))
        .unwrap();
        let Egress::Vless(proxy) = Egress::compile(alias_mux).unwrap() else {
            panic!("expected vless egress");
        };
        let mux = proxy.mux().expect("multiplex should be enabled");
        assert_eq!(mux.udp443(), crate::mux::Udp443Policy::Reject);

        // Negative values must be rejected.
        for bad_field in [
            json!({"maxInnerConns": -1}),
            json!({"xudpMaxInnerConns": -2}),
            json!({"maxReuseTimes": -1}),
            json!({"xudpMaxReuseTimes": -5}),
        ] {
            let bad: Outbound = serde_json::from_value(json!({
                "tag": "vless-mux-bad",
                "protocol": "vless",
                "settings": {
                    "address": "example.com",
                    "port": 443,
                    "id": "00000000-0000-0000-0000-000000000001",
                    "encryption": "none",
                    "multiplex": bad_field
                },
                "streamSettings": {"network": "raw", "security": "none"}
            }))
            .unwrap();
            assert!(
                Egress::compile(bad).is_err(),
                "expected error for {bad_field}"
            );
        }
    }

    #[test]
    fn outbound_sockopt_ktls_enables_secret_extraction_only_for_non_vision_tls() {
        let non_vision_tls: Outbound = serde_json::from_value(json!({
            "tag": "vless-tls-ktls",
            "protocol": "vless",
            "settings": {
                "address": "example.com",
                "port": 443,
                "id": "00000000-0000-0000-0000-000000000001",
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.com",
                    "pinnedPeerCertSha256": "0000000000000000000000000000000000000000000000000000000000000000"
                },
                "sockopt": { "ktls": true }
            }
        }))
        .unwrap();
        let Egress::Vless(proxy) = Egress::compile(non_vision_tls).unwrap() else {
            panic!("expected vless egress");
        };
        assert!(
            proxy.tls_client().unwrap().enable_secret_extraction,
            "non-Vision TLS outbound with sockopt.ktls must enable secret extraction"
        );

        let vision_tls: Outbound = serde_json::from_value(json!({
            "tag": "vless-vision-ktls",
            "protocol": "vless",
            "settings": {
                "address": "example.com",
                "port": 443,
                "id": "00000000-0000-0000-0000-000000000001",
                "encryption": "none",
                "flow": "xtls-rprx-vision"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.com",
                    "pinnedPeerCertSha256": "0000000000000000000000000000000000000000000000000000000000000000"
                },
                "sockopt": { "ktls": true }
            }
        }))
        .unwrap();
        let Egress::Vless(vision_proxy) = Egress::compile(vision_tls).unwrap() else {
            panic!("expected vless egress");
        };
        assert!(
            !vision_proxy.tls_client().unwrap().enable_secret_extraction,
            "Vision TLS outbound MUST NEVER enable kTLS secret extraction"
        );

        let default_tls: Outbound = serde_json::from_value(json!({
            "tag": "vless-tls-default",
            "protocol": "vless",
            "settings": {
                "address": "example.com",
                "port": 443,
                "id": "00000000-0000-0000-0000-000000000001",
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.com",
                    "pinnedPeerCertSha256": "0000000000000000000000000000000000000000000000000000000000000000"
                }
            }
        }))
        .unwrap();
        let Egress::Vless(default_proxy) = Egress::compile(default_tls).unwrap() else {
            panic!("expected vless egress");
        };
        assert!(!default_proxy.tls_client().unwrap().enable_secret_extraction);
    }
}
