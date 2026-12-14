//! What the QUIC transports share: Xray's `quicParams`, certificates, Brutal
//! and the UDP socket.

use std::any::Any;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use quinn::congestion::{Controller, ControllerFactory, NewRenoConfig};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls as tls;
use serde::Deserialize;

use crate::bbr::{BbrConfig, Profile};
use crate::udpmask::UdpMask;
use tls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use tls::server::{ClientHello, ResolvesServerCert};
use tls::sign::CertifiedKey;
use xcommon::quic_fingerprint::{QuicProfile, QuicProfileSpec};

/// Xray's `finalmask.quicParams`.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Params {
    pub congestion: String,
    pub bbr_profile: String,
    pub brutal_up: String,
    pub brutal_down: String,
    pub brutal_disable_loss_compensation: bool,
    pub init_stream_receive_window: u64,
    pub max_stream_receive_window: u64,
    pub init_connection_receive_window: u64,
    pub max_connection_receive_window: u64,
    pub max_idle_timeout: u64,
    pub keep_alive_period: u64,
    pub max_incoming_streams: u32,
    #[serde(rename = "disablePathMTUDiscovery")]
    pub disable_path_mtu_discovery: bool,
    #[serde(rename = "disableGSO")]
    pub disable_gso: bool,
    pub disable_chrome_parrot: bool,
    pub disable_stateless_reset: bool,
    pub debug: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Congestion {
    Reno,
    Bbr,
    /// Brutal when both ends name a bandwidth, BBR otherwise.
    Brutal,
    ForceBrutal,
}

/// What a transport uses where `quicParams` is silent.
pub struct Defaults {
    pub stream_window: u64,
    pub connection_window: u64,
    pub idle: u64,
    pub keep_alive: u64,
    pub streams: u32,
}

impl Params {
    pub fn up(&self) -> Result<u64> {
        bandwidth(&self.brutal_up)
    }

    pub fn down(&self) -> Result<u64> {
        bandwidth(&self.brutal_down)
    }

    /// `unnamed` stands for an empty `congestion`.
    pub fn congestion(&self, unnamed: Congestion) -> Result<Congestion> {
        Ok(match self.congestion.to_ascii_lowercase().as_str() {
            "" => unnamed,
            "reno" => Congestion::Reno,
            "bbr" => Congestion::Bbr,
            "brutal" => Congestion::Brutal,
            "force-brutal" => {
                ensure!(self.up()? != 0, "force-brutal requires brutalUp");
                Congestion::ForceBrutal
            }
            other => bail!("unsupported congestion {other}"),
        })
    }

    /// Xray's `QuicParamsConfig.Build` checks.
    pub fn validate(&self) -> Result<()> {
        let (up, down) = (self.up()?, self.down()?);
        ensure!(
            up == 0 || up >= 65536,
            "brutalUp must be at least 65536 bytes per second"
        );
        ensure!(
            down == 0 || down >= 65536,
            "brutalDown must be at least 65536 bytes per second"
        );
        for (name, window) in [
            ("initStreamReceiveWindow", self.init_stream_receive_window),
            ("maxStreamReceiveWindow", self.max_stream_receive_window),
            (
                "initConnectionReceiveWindow",
                self.init_connection_receive_window,
            ),
            (
                "maxConnectionReceiveWindow",
                self.max_connection_receive_window,
            ),
        ] {
            ensure!(
                window == 0 || window >= 16384,
                "{name} must be at least 16384"
            );
        }
        ensure!(
            self.max_idle_timeout == 0 || (4..=120).contains(&self.max_idle_timeout),
            "maxIdleTimeout must be between 4 and 120"
        );
        ensure!(
            self.keep_alive_period == 0 || (2..=60).contains(&self.keep_alive_period),
            "keepAlivePeriod must be between 2 and 60"
        );
        ensure!(
            self.max_incoming_streams == 0 || self.max_incoming_streams >= 8,
            "maxIncomingStreams must be at least 8"
        );
        Ok(())
    }

    /// `rate` is Brutal's, in bytes per second; 0 leaves it to BBR.
    pub fn transport(
        &self,
        defaults: &Defaults,
        congestion: Congestion,
        rate: Arc<AtomicU64>,
    ) -> Result<quinn::TransportConfig> {
        self.validate()?;
        let or = |value: u64, default: u64| if value == 0 { default } else { value };
        // quinn does not grow its windows, so the largest allowed is used.
        let stream_window = or(
            self.max_stream_receive_window
                .max(self.init_stream_receive_window),
            defaults.stream_window,
        );
        let connection_window = or(
            self.max_connection_receive_window
                .max(self.init_connection_receive_window),
            defaults.connection_window,
        );
        let mut transport = quinn::TransportConfig::default();
        transport
            .stream_receive_window(quinn::VarInt::from_u64(stream_window)?)
            .receive_window(quinn::VarInt::from_u64(connection_window)?)
            .send_window(connection_window)
            .max_idle_timeout(Some(
                Duration::from_secs(or(self.max_idle_timeout, defaults.idle)).try_into()?,
            ))
            .max_concurrent_bidi_streams(
                or(
                    u64::from(self.max_incoming_streams),
                    u64::from(defaults.streams),
                )
                .try_into()?,
            )
            .datagram_receive_buffer_size(Some(2 << 20))
            .datagram_send_buffer_size(2 << 20)
            .enable_segmentation_offload(!self.disable_gso);
        let keep_alive = or(self.keep_alive_period, defaults.keep_alive);
        if keep_alive != 0 {
            transport.keep_alive_interval(Some(Duration::from_secs(keep_alive)));
        }
        if self.disable_path_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        let profile = Profile::parse(&self.bbr_profile)?;
        match congestion {
            Congestion::Reno => {
                transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()))
            }
            Congestion::Bbr => {
                transport.congestion_controller_factory(Arc::new(BbrConfig(profile)))
            }
            Congestion::Brutal | Congestion::ForceBrutal => transport
                .congestion_controller_factory(Arc::new(BrutalConfig {
                    rate,
                    profile,
                    compensate: !self.brutal_disable_loss_compensation,
                })),
        };
        Ok(transport)
    }

    /// Build a `quinn::TransportConfig` and apply a browser QUIC fingerprint profile
    /// when enabled (`!self.disable_chrome_parrot` or an explicit profile is given).
    pub fn transport_with_profile(
        &self,
        defaults: &Defaults,
        congestion: Congestion,
        rate: Arc<AtomicU64>,
        profile: Option<QuicProfile>,
    ) -> Result<quinn::TransportConfig> {
        let mut transport = self.transport(defaults, congestion, rate)?;
        if let Some(profile) = profile {
            apply_quic_profile(&mut transport, profile.spec(), self)?;
        }
        Ok(transport)
    }
}

/// Resolve a configured TLS/QUIC fingerprint name into a browser [`QuicProfile`].
///
/// When `disable_chrome_parrot` is true and `fingerprint` is empty, returns `Ok(None)`.
pub fn resolve_quic_profile(
    fingerprint: &str,
    disable_chrome_parrot: bool,
) -> Result<Option<QuicProfile>> {
    let trimmed = fingerprint.trim();
    if trimmed.is_empty() && disable_chrome_parrot {
        return Ok(None);
    }
    let profile = QuicProfile::resolve(trimmed, || {
        let mut b = [0u8; 1];
        let _ = aws_lc_rs::rand::fill(&mut b);
        b[0]
    })
    .with_context(|| format!("unsupported QUIC/HTTP3 fingerprint: {trimmed}"))?;
    Ok(Some(profile))
}

/// Apply a browser [`QuicProfileSpec`] onto a `quinn::TransportConfig`.
///
/// Explicit non-zero overrides in `params` take precedence over the profile's
/// flow-control / idle-timeout defaults; transport-parameter ordering, GREASE,
/// padding, UDP payload limit, CID limit, and `min_ack_delay` suppression come
/// from the browser profile.
pub fn apply_quic_profile(
    transport: &mut quinn::TransportConfig,
    spec: &QuicProfileSpec,
    params: &Params,
) -> Result<()> {
    transport.initial_mtu(spec.initial_padding_len);
    let stream_overridden =
        params.init_stream_receive_window != 0 || params.max_stream_receive_window != 0;
    let conn_overridden =
        params.init_connection_receive_window != 0 || params.max_connection_receive_window != 0;
    if !conn_overridden {
        transport
            .receive_window(quinn::VarInt::from_u64(spec.initial_max_data)?)
            .send_window(spec.initial_max_data);
    }
    if !stream_overridden {
        transport.stream_receive_window(quinn::VarInt::from_u64(
            spec.initial_max_stream_data_bidi_local,
        )?);
    }
    if params.max_idle_timeout == 0 {
        transport.max_idle_timeout(Some(
            Duration::from_millis(spec.max_idle_timeout_ms).try_into()?,
        ));
    }
    if params.max_incoming_streams == 0 {
        transport
            .max_concurrent_bidi_streams(quinn::VarInt::from_u64(spec.initial_max_streams_bidi)?);
    }
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u64(spec.initial_max_streams_uni)?);

    let tp_profile = quinn_proto::TransportParametersProfile {
        initial_padding_len: Some(spec.initial_padding_len),
        initial_max_stream_data_bidi_local: (!stream_overridden)
            .then(|| quinn::VarInt::from_u64(spec.initial_max_stream_data_bidi_local))
            .transpose()?,
        initial_max_stream_data_bidi_remote: (!stream_overridden)
            .then(|| quinn::VarInt::from_u64(spec.initial_max_stream_data_bidi_remote))
            .transpose()?,
        initial_max_stream_data_uni: (!stream_overridden)
            .then(|| quinn::VarInt::from_u64(spec.initial_max_stream_data_uni))
            .transpose()?,
        max_udp_payload_size: Some(quinn::VarInt::from_u64(spec.max_udp_payload_size)?),
        ack_delay_exponent: Some(quinn::VarInt::from_u64(spec.ack_delay_exponent)?),
        max_ack_delay: Some(quinn::VarInt::from_u64(spec.max_ack_delay_ms)?),
        active_connection_id_limit: Some(quinn::VarInt::from_u64(spec.active_connection_id_limit)?),
        disable_active_migration: Some(spec.disable_active_migration),
        max_datagram_frame_size: Some(
            spec.max_datagram_frame_size
                .map(quinn::VarInt::from_u64)
                .transpose()?,
        ),
        grease_quic_bit: Some(spec.grease_quic_bit),
        grease_transport_parameter: spec.grease_transport_parameter,
        min_ack_delay: Some(
            spec.min_ack_delay_us
                .map(quinn::VarInt::from_u64)
                .transpose()?,
        ),
        shuffle_order: spec.shuffle_transport_parameters,
        parameter_order: spec.parameter_order.iter().map(|id| id.wire_id()).collect(),
    };
    transport.transport_parameters_profile(Some(tp_profile));
    Ok(())
}

/// Xray's bandwidth strings ("100 mbps"), in bytes per second.
pub fn bandwidth(text: &str) -> Result<u64> {
    let text = text.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Ok(0);
    }
    let split = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let value: f64 = text[..split].parse().context("invalid bandwidth")?;
    let unit: u64 = match text[split..].trim() {
        "" | "b" | "bps" => 1,
        // Xray's infra/conf Bandwidth.Bps: binary multiples.
        "k" | "kb" | "kbps" => 1 << 10,
        "m" | "mb" | "mbps" => 1 << 20,
        "g" | "gb" | "gbps" => 1 << 30,
        "t" | "tb" | "tbps" => 1 << 40,
        _ => bail!("unsupported bandwidth unit"),
    };
    Ok((value * unit as f64) as u64 / 8)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    pub certificate: Option<Vec<String>>,
    pub certificate_file: Option<PathBuf>,
    pub key: Option<Vec<String>>,
    pub key_file: Option<PathBuf>,
    #[serde(default)]
    pub ocsp_stapling: u64,
    #[serde(default)]
    pub one_time_loading: bool,
}

/// One certificate, reread from its files as a renewal replaces them.
#[derive(Debug)]
pub struct Certificates {
    source: Certificate,
    current: RwLock<(Instant, Arc<CertifiedKey>)>,
    /// One handshake at a time rereads the files, outside of the `current` lock.
    reloading: std::sync::atomic::AtomicBool,
    /// After a failed reload the next attempt waits until then (not a whole period).
    retry_at: std::sync::Mutex<Option<Instant>>,
    reject_unknown_sni: bool,
}

/// How soon a failed certificate reload is tried again.
const RELOAD_RETRY: Duration = Duration::from_secs(10);

impl Certificates {
    fn load(source: &Certificate) -> Result<Arc<CertifiedKey>> {
        let pem = |inline: &Option<Vec<String>>, path: &Option<PathBuf>| match (inline, path) {
            (Some(lines), None) => Ok(lines.join("\n").into_bytes()),
            (None, Some(path)) => std::fs::read(path).context("read inbound TLS PEM file"),
            _ => bail!("expected exactly one source for inbound TLS PEM"),
        };
        let chain =
            CertificateDer::pem_slice_iter(&pem(&source.certificate, &source.certificate_file)?)
                .collect::<std::result::Result<Vec<_>, _>>()
                .context("invalid inbound TLS certificate PEM")?;
        ensure!(!chain.is_empty(), "missing inbound TLS certificate");
        let key = PrivateKeyDer::from_pem_slice(&pem(&source.key, &source.key_file)?)
            .context("invalid inbound TLS key PEM")?;
        let key = tls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
        Ok(Arc::new(CertifiedKey::new(chain, key)))
    }

    pub fn new(source: Certificate, reject_unknown_sni: bool) -> Result<Self> {
        let loaded = Self::load(&source)?;
        Ok(Self {
            source,
            current: RwLock::new((Instant::now(), loaded)),
            reloading: std::sync::atomic::AtomicBool::new(false),
            retry_at: std::sync::Mutex::new(None),
            reject_unknown_sni,
        })
    }

    /// The certificate to serve, reread from its files when its period is up.
    /// The files are read without holding the lock, so handshakes never wait on
    /// disk; a failed reload keeps the old certificate and is retried soon
    /// instead of a whole period later.
    fn current_key(&self) -> Arc<CertifiedKey> {
        use std::sync::atomic::Ordering;
        let period = Duration::from_secs(match self.source.ocsp_stapling {
            0 => 3600,
            seconds => seconds,
        });
        let (since, key) = self.current.read().unwrap().clone();
        if self.source.one_time_loading || since.elapsed() < period {
            return key;
        }
        if self
            .retry_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|at| Instant::now() < at)
        {
            return key;
        }
        if self
            .reloading
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return key;
        }
        let loaded = Self::load(&self.source);
        let key = match loaded {
            Ok(loaded) => {
                *self.current.write().unwrap() = (Instant::now(), loaded.clone());
                *self.retry_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
                loaded
            }
            Err(error) => {
                crate::log::error(
                    "transport/internet/tls",
                    &format!("certificate reload failed: {error:#}"),
                );
                *self.retry_at.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(Instant::now() + RELOAD_RETRY);
                key
            }
        };
        self.reloading.store(false, Ordering::Release);
        key
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let key = self.current_key();
        if self.reject_unknown_sni {
            let name = ServerName::try_from(hello.server_name()?.to_owned()).ok()?;
            let leaf = tls::server::ParsedCertificate::try_from(key.cert.first()?).ok()?;
            tls::client::verify_server_name(&leaf, &name).ok()?;
        }
        Some(key)
    }
}

fn provider() -> Arc<tls::crypto::CryptoProvider> {
    Arc::new(tls::crypto::aws_lc_rs::default_provider())
}

pub fn server_config(
    certificates: Arc<Certificates>,
    alpn: &[u8],
    transport: quinn::TransportConfig,
) -> Result<quinn::ServerConfig> {
    let mut crypto = tls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&tls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(certificates);
    crypto.alpn_protocols = vec![alpn.to_vec()];
    crypto.max_early_data_size = 0;
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Certificates pinned by their SHA-256 stand in for the system's roots.
#[derive(Debug)]
struct Pins {
    pins: Vec<[u8; 32]>,
    algorithms: tls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pins {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, tls::Error> {
        let pinned = std::iter::once(end_entity)
            .chain(intermediates)
            .any(|certificate| {
                let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, certificate);
                self.pins.iter().any(|pin| pin[..] == *digest.as_ref())
            });
        match pinned {
            true => Ok(ServerCertVerified::assertion()),
            false => Err(tls::Error::InvalidCertificate(
                tls::CertificateError::ApplicationVerificationFailure,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &tls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, tls::Error> {
        tls::crypto::verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &tls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, tls::Error> {
        tls::crypto::verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<tls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// TLS for a QUIC client; without `pins` the given roots decide.
pub fn client_crypto(
    pins: Vec<[u8; 32]>,
    roots: impl FnOnce() -> Result<Vec<CertificateDer<'static>>>,
    alpn: &[u8],
) -> Result<Arc<QuicClientConfig>> {
    let provider = provider();
    let algorithms = provider.signature_verification_algorithms;
    let builder = tls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tls::version::TLS13])?;
    let mut config = if pins.is_empty() {
        let mut store = tls::RootCertStore::empty();
        store.add_parsable_certificates(roots()?);
        builder.with_root_certificates(store).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pins { pins, algorithms }))
            .with_no_client_auth()
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(QuicClientConfig::try_from(config)?))
}

/// A UDP socket with room for bursts; an unspecified address takes both families.
pub fn socket(address: SocketAddr) -> Result<std::net::UdpSocket> {
    socket_with_v6only(address, false)
}

/// As [`socket`], but honouring an explicit IPv6-only listener. A config that
/// names `0.0.0.0` keeps accepting IPv4 even when `v6only` is set.
pub fn socket_with_v6only(mut address: SocketAddr, v6only: bool) -> Result<std::net::UdpSocket> {
    let ipv4_wildcard = address.is_ipv4() && address.ip().is_unspecified();
    if ipv4_wildcard && address.port() != 0 {
        address = SocketAddr::from((Ipv6Addr::UNSPECIFIED, address.port()));
    }
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    #[cfg(unix)]
    if address.port() == 0 && crate::address::has_fd_protector() {
        use std::os::fd::AsRawFd;
        crate::address::protect_raw_fd(socket.as_raw_fd())?;
    }
    if address.is_ipv6() && address.ip().is_unspecified() {
        socket.set_only_v6(!ipv4_wildcard && v6only)?;
    }
    // The kernel caps these at net.core.{r,w}mem_max.
    let _ = socket.set_recv_buffer_size(8 << 20);
    let _ = socket.set_send_buffer_size(8 << 20);
    socket.bind(&address.into())?;
    Ok(socket.into())
}

/// `quic::listen` with the inbound `sockopt` applied to the UDP socket.
pub fn listen_with(
    address: SocketAddr,
    config: quinn::ServerConfig,
    mask: &UdpMask,
    mark: u32,
    device: &str,
    v6only: bool,
) -> Result<quinn::Endpoint> {
    let socket = socket_with_v6only(address, v6only)?;
    crate::address::apply_socket_options(&socket, mark, device)?;
    let socket = mask.wrap(socket, None, || bail!("a listener does not hop"))?;
    Ok(quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?)
}

/// A QUIC client endpoint that can rebind its underlying UDP socket on network
/// change (Wi-Fi <-> LTE handover) to trigger QUIC connection migration.
#[derive(Clone)]
pub struct RebindableEndpoint {
    endpoint: quinn::Endpoint,
    remote: SocketAddr,
    mask: UdpMask,
    mark: u32,
    device: String,
}

impl RebindableEndpoint {
    #[cfg(test)]
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Binds a fresh UDP socket (preserving `SO_MARK`, the bound interface,
    /// `fd_protector`, and any configured `UdpMask`) and switches the QUIC
    /// endpoint onto it.
    pub fn rebind(&self) -> Result<()> {
        let local = match self.remote {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        let mark = self.mark;
        let device = self.device.clone();
        let open = move || {
            let socket = socket(local)?;
            crate::address::apply_socket_options(&socket, mark, &device)?;
            Ok(socket)
        };
        let wrapped = self.mask.wrap(open()?, Some(self.remote), open)?;
        self.endpoint.rebind_abstract(wrapped)?;
        Ok(())
    }
}

/// A connection from a socket of its own, returning both the connection and a
/// handle capable of rebinding the underlying UDP socket on network changes.
pub async fn connect_with_endpoint(
    address: SocketAddr,
    name: &str,
    config: quinn::ClientConfig,
    mask: &UdpMask,
    mark: u32,
    device: &str,
) -> Result<(quinn::Connection, RebindableEndpoint)> {
    let local = match address {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let bound_device = device.to_owned();
    let open_device = bound_device.clone();
    let open = move || {
        let socket = socket(local)?;
        crate::address::apply_socket_options(&socket, mark, &open_device)?;
        Ok(socket)
    };
    let socket = mask.wrap(open()?, Some(address), open)?;
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let connection = endpoint.connect_with(config, address, name)?.await?;
    let handle = RebindableEndpoint {
        endpoint,
        remote: address,
        mask: mask.clone(),
        mark,
        device: bound_device,
    };
    Ok((connection, handle))
}

/// A connection from a socket of its own, as Xray dials; `mark` as in `sockopt`.
#[cfg(test)]
pub async fn connect(
    address: SocketAddr,
    name: &str,
    config: quinn::ClientConfig,
    mask: &UdpMask,
    mark: u32,
    device: &str,
) -> Result<quinn::Connection> {
    let (connection, _endpoint) =
        connect_with_endpoint(address, name, config, mask, mark, device).await?;
    Ok(connection)
}

/// Loss is judged over this many one-second slots.
const SLOTS: usize = 5;
/// Fewer packets than this say nothing about the loss rate.
const MIN_SAMPLES: u64 = 50;
/// What is lost is made up for only down to this share delivered.
const MIN_ACK_RATE: f64 = 0.8;

/// Hysteria's Brutal, as Xray has it: sends at the agreed rate, raised by what
/// has recently been lost, with two bandwidth-delay products allowed in flight.
struct BrutalConfig {
    rate: Arc<AtomicU64>,
    /// BBR's, which runs the connection while no rate is agreed.
    profile: Profile,
    compensate: bool,
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal {
            rate: self.rate.clone(),
            bbr: Arc::new(BbrConfig(self.profile)).build(now, mtu),
            compensate: self.compensate,
            rtt: Duration::ZERO,
            mtu: u64::from(mtu),
            losses: Losses::new(now),
        })
    }
}

/// Packets delivered and lost, second by second.
#[derive(Clone)]
struct Losses {
    start: Instant,
    slots: [(u64, u64, u64); SLOTS],
    /// The share delivered, within `MIN_ACK_RATE..=1`.
    ack_rate: f64,
}

impl Losses {
    fn new(start: Instant) -> Self {
        Self {
            start,
            slots: [(u64::MAX, 0, 0); SLOTS],
            ack_rate: 1.0,
        }
    }

    fn add(&mut self, now: Instant, acked: u64, lost: u64) {
        let second = now.saturating_duration_since(self.start).as_secs();
        let slot = &mut self.slots[second as usize % SLOTS];
        if slot.0 != second {
            *slot = (second, 0, 0);
        }
        slot.1 += acked;
        slot.2 += lost;
        let (mut acked, mut lost) = (0, 0);
        for &(then, good, bad) in &self.slots {
            if then != u64::MAX && then + SLOTS as u64 >= second {
                acked += good;
                lost += bad;
            }
        }
        self.ack_rate = if acked + lost < MIN_SAMPLES {
            1.0
        } else {
            (acked as f64 / (acked + lost) as f64).max(MIN_ACK_RATE)
        };
    }
}

struct Brutal {
    /// Bytes per second; 0 leaves the connection to BBR.
    rate: Arc<AtomicU64>,
    bbr: Box<dyn Controller>,
    /// Whether recent losses raise the rate.
    compensate: bool,
    /// Zero until the first acknowledgement.
    rtt: Duration,
    mtu: u64,
    losses: Losses,
}

impl Brutal {
    /// Bytes sent in one round trip at the compensated rate, if Brutal is on.
    fn per_round_trip(&self) -> Option<u64> {
        let rate = self.rate.load(Relaxed);
        (rate != 0 && !self.rtt.is_zero()).then(|| {
            let delivered = if self.compensate {
                self.losses.ack_rate
            } else {
                1.0
            };
            (rate as f64 * self.rtt.as_secs_f64() / delivered) as u64
        })
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        self.bbr.on_sent(now, bytes, last);
    }

    fn on_packet_sent(&mut self, now: Instant, number: u64, bytes: u64, in_flight_before: u64) {
        self.bbr
            .on_packet_sent(now, number, bytes, in_flight_before);
    }

    fn on_packet_acked(&mut self, number: u64, bytes: u64) {
        self.bbr.on_packet_acked(number, bytes);
    }

    fn on_packet_lost(&mut self, number: u64, bytes: u64) {
        self.bbr.on_packet_lost(number, bytes);
    }

    fn on_event_end(&mut self, now: Instant, in_flight: u64, rtt: &quinn_proto::RttEstimator) {
        self.bbr.on_event_end(now, in_flight, rtt);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.rtt = rtt.get();
        self.losses.add(now, 1, 0);
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest: Option<u64>,
    ) {
        self.bbr.on_end_acks(now, in_flight, app_limited, largest);
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        self.losses.add(now, 0, lost.div_ceil(self.mtu.max(1)));
        self.bbr.on_congestion_event(now, sent, persistent, lost);
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = u64::from(mtu);
        self.bbr.on_mtu_update(mtu);
    }

    fn window(&self) -> u64 {
        match self.per_round_trip() {
            // Go's cwnd floor is one datagram; two keep quinn able to send.
            Some(bytes) => bytes.saturating_mul(2).max(2 * self.mtu),
            None => self.bbr.window(),
        }
    }

    fn pacing_window(&self) -> u64 {
        match self.per_round_trip() {
            // quinn paces at 5/4 of this per round trip.
            Some(bytes) => (bytes / 5 * 4).max(self.mtu),
            None => self.bbr.pacing_window(),
        }
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: self.rate.clone(),
            bbr: self.bbr.clone_box(),
            compensate: self.compensate,
            rtt: self.rtt,
            mtu: self.mtu,
            losses: self.losses.clone(),
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_certificate_reload_is_retried_soon_and_keeps_the_old_key() {
        let dir = std::env::temp_dir().join(format!("xrust-quic-cert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_path, key_path) = (dir.join("c.pem"), dir.join("k.pem"));
        let generated =
            rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        std::fs::write(&cert_path, generated.cert.pem()).unwrap();
        std::fs::write(&key_path, generated.signing_key.serialize_pem()).unwrap();
        let source = Certificate {
            certificate: None,
            certificate_file: Some(cert_path.clone()),
            key: None,
            key_file: Some(key_path),
            ocsp_stapling: 1,
            one_time_loading: false,
        };
        let certs = Certificates::new(source, false).unwrap();
        let first = certs.current_key();
        // Make the held certificate stale, then break the file.
        certs.current.write().unwrap().0 = Instant::now() - Duration::from_secs(5);
        std::fs::write(&cert_path, b"-----BEGIN CERTIFICATE-----\ntruncated").unwrap();
        let after_failure = certs.current_key();
        assert!(Arc::ptr_eq(&first, &after_failure), "old key is kept");
        assert!(
            certs.current.read().unwrap().0.elapsed() >= Duration::from_secs(5),
            "a failed reload must not postpone the next one by a period"
        );
        // Repair the file and let the retry window pass.
        std::fs::write(&cert_path, generated.cert.pem()).unwrap();
        *certs.retry_at.lock().unwrap() = Some(Instant::now() - Duration::from_secs(1));
        let reloaded = certs.current_key();
        std::fs::remove_dir_all(&dir).ok();
        assert!(!Arc::ptr_eq(&first, &reloaded), "reloaded on the next tick");
    }

    #[test]
    fn brutal_makes_up_for_recent_loss_only_so_far() {
        let start = Instant::now();
        let mut losses = Losses::new(start);
        losses.add(start, 10, 30);
        assert_eq!(losses.ack_rate, 1.0, "too few packets to judge");
        losses.add(start, 80, 0);
        assert_eq!(losses.ack_rate, 0.8, "90 of 120 is capped");
        let later = start + Duration::from_secs(10);
        losses.add(later, 95, 5);
        assert_eq!(losses.ack_rate, 0.95, "old slots are forgotten");
    }

    #[test]
    fn brutal_floor_does_not_exceed_configured_rate() {
        let mut brutal = Brutal {
            rate: Arc::new(AtomicU64::new(125_000)),
            bbr: Arc::new(BbrConfig(Profile::Standard)).build(Instant::now(), 1200),
            compensate: false,
            rtt: Duration::from_millis(50),
            mtu: 1200,
            losses: Losses::new(Instant::now()),
        };
        // 125 kB/s * 50 ms = 6250 B per round trip: paced at 5/4 of 5000.
        assert_eq!(brutal.pacing_window(), 5000);
        assert_eq!(brutal.window(), 12_500);
        brutal.rate.store(u64::MAX / 8, Relaxed);
        brutal.rtt = Duration::from_secs(60);
        assert_eq!(brutal.window(), u64::MAX, "no overflow");
    }

    #[test]
    fn validates_quic_params_like_xray() {
        let ok = |json: &str| serde_json::from_str::<Params>(json).unwrap().validate();
        assert!(ok("{}").is_ok());
        assert!(ok(r#"{"brutalUp":"100 mbps","maxIdleTimeout":30}"#).is_ok());
        // Go: uint64(1*1)/8 == 0, i.e. "unset", so a bare "1" is not an error.
        assert!(ok(r#"{"brutalUp":"1"}"#).is_ok());
        assert!(ok(r#"{"brutalUp":"100 kbps"}"#).is_err());
        assert!(ok(r#"{"brutalDown":"1 kbps"}"#).is_err());
        assert!(ok(r#"{"maxStreamReceiveWindow":100}"#).is_err());
        assert!(ok(r#"{"maxIdleTimeout":1}"#).is_err());
        assert!(ok(r#"{"maxIdleTimeout":121}"#).is_err());
        assert!(ok(r#"{"keepAlivePeriod":1}"#).is_err());
        assert!(ok(r#"{"maxIncomingStreams":7}"#).is_err());
        let params: Params = serde_json::from_str(r#"{"congestion":"BBR"}"#).unwrap();
        assert_eq!(
            params.congestion(Congestion::Reno).unwrap(),
            Congestion::Bbr
        );
    }

    #[test]
    fn reads_xray_bandwidths() {
        assert_eq!(bandwidth("100 mbps").unwrap(), 13_107_200);
        assert_eq!(bandwidth("1g").unwrap(), 134_217_728);
        assert_eq!(bandwidth("8 kbps").unwrap(), 1024);
        assert_eq!(bandwidth("8t").unwrap(), 1 << 40);
        assert_eq!(bandwidth("").unwrap(), 0);
        assert!(bandwidth("fast").is_err());
    }

    fn read_varint(buf: &[u8], pos: &mut usize) -> u64 {
        let first = buf[*pos];
        let len = 1usize << (first >> 6);
        let mut val = u64::from(first & 0x3f);
        for i in 1..len {
            val = (val << 8) | u64::from(buf[*pos + i]);
        }
        *pos += len;
        val
    }

    fn parse_quic_initial_client_hello_and_tp(
        datagram: &[u8],
    ) -> (u32, Vec<Vec<u8>>, Vec<(u64, Vec<u8>)>) {
        // Long header: flags(1), version(4), dcid_len(1), dcid, scid_len(1), scid
        assert!(datagram[0] & 0x80 != 0, "expected QUIC long header");
        let version = u32::from_be_bytes(datagram[1..5].try_into().unwrap());
        let mut pos = 5;
        let dcid_len = datagram[pos] as usize;
        pos += 1;
        let dcid = &datagram[pos..pos + dcid_len];
        pos += dcid_len;
        let scid_len = datagram[pos] as usize;
        pos += 1 + scid_len;
        let token_len = read_varint(datagram, &mut pos) as usize;
        pos += token_len;
        let payload_len = read_varint(datagram, &mut pos) as usize;
        let pn_offset = pos;

        // Decrypt QUIC v1 Initial packet using RFC 9001 keys.
        let suite = tls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap();
        let keys = suite.keys(dcid, tls::Side::Server, tls::quic::Version::V1);
        let mut pkt = datagram[..pn_offset + payload_len].to_vec();
        let (header, rest) = pkt.split_at_mut(pn_offset);
        let (first_and_pn, after_pn) = rest.split_at_mut(4);
        let sample = &after_pn[..keys.remote.header.sample_len()];
        keys.remote
            .header
            .decrypt_in_place(sample, &mut header[0], first_and_pn)
            .unwrap();
        let pn_len = ((header[0] & 0x03) + 1) as usize;
        let mut pn: u64 = 0;
        for &b in &rest[..pn_len] {
            pn = (pn << 8) | u64::from(b);
        }
        let mut aad = header.to_vec();
        aad.extend_from_slice(&rest[..pn_len]);
        let mut payload = rest[pn_len..].to_vec();
        let plaintext = keys
            .remote
            .packet
            .decrypt_in_place(pn, &aad, &mut payload)
            .unwrap()
            .to_vec();

        // Extract CRYPTO frame payload (type 0x06).
        let mut fpos = 0;
        let mut crypto_bytes = Vec::new();
        while fpos < plaintext.len() {
            let ftype = read_varint(&plaintext, &mut fpos);
            match ftype {
                0x00 => continue, // PADDING
                0x06 => {
                    let _offset = read_varint(&plaintext, &mut fpos);
                    let len = read_varint(&plaintext, &mut fpos) as usize;
                    crypto_bytes.extend_from_slice(&plaintext[fpos..fpos + len]);
                    fpos += len;
                }
                other => panic!("unexpected frame type in Initial: {other:#x}"),
            }
        }

        // Parse TLS ClientHello handshake message (type 0x01).
        assert_eq!(crypto_bytes[0], 0x01, "expected ClientHello");
        let mut cpos = 4 + 2 + 32; // header + legacy_version + random
        let sid_len = crypto_bytes[cpos] as usize;
        cpos += 1 + sid_len;
        let cs_len = u16::from_be_bytes([crypto_bytes[cpos], crypto_bytes[cpos + 1]]) as usize;
        cpos += 2 + cs_len;
        let comp_len = crypto_bytes[cpos] as usize;
        cpos += 1 + comp_len;
        let exts_len = u16::from_be_bytes([crypto_bytes[cpos], crypto_bytes[cpos + 1]]) as usize;
        cpos += 2;
        let exts_end = cpos + exts_len;

        let mut alpns = Vec::new();
        let mut tps = Vec::new();
        while cpos + 4 <= exts_end {
            let etype = u16::from_be_bytes([crypto_bytes[cpos], crypto_bytes[cpos + 1]]);
            let elen =
                u16::from_be_bytes([crypto_bytes[cpos + 2], crypto_bytes[cpos + 3]]) as usize;
            cpos += 4;
            let edata = &crypto_bytes[cpos..cpos + elen];
            cpos += elen;
            if etype == 0x0010 {
                // ALPN
                let mut ap = 2;
                while ap < edata.len() {
                    let l = edata[ap] as usize;
                    ap += 1;
                    alpns.push(edata[ap..ap + l].to_vec());
                    ap += l;
                }
            } else if etype == 0x0039 {
                // quic_transport_parameters
                let mut tp_pos = 0;
                while tp_pos < edata.len() {
                    let id = read_varint(edata, &mut tp_pos);
                    let len = read_varint(edata, &mut tp_pos) as usize;
                    tps.push((id, edata[tp_pos..tp_pos + len].to_vec()));
                    tp_pos += len;
                }
            }
        }
        (version, alpns, tps)
    }

    #[test]
    fn captured_quic_initial_matches_all_browser_profiles() {
        let defaults = Defaults {
            stream_window: 6 << 20,
            connection_window: 15 << 20,
            idle: 30,
            keep_alive: 0,
            streams: 100,
        };
        for profile in QuicProfile::ALL {
            let spec = profile.spec();
            let params = Params::default();
            let transport = params
                .transport_with_profile(
                    &defaults,
                    Congestion::Bbr,
                    Arc::new(AtomicU64::new(0)),
                    Some(profile),
                )
                .unwrap();

            let mut tls_cfg = tls::ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&tls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Pins {
                    pins: vec![[0u8; 32]],
                    algorithms: provider().signature_verification_algorithms,
                }))
                .with_no_client_auth();
            tls_cfg.alpn_protocols = spec.alpn.iter().map(|a| a.to_vec()).collect();
            let quic_crypto = Arc::new(QuicClientConfig::try_from(tls_cfg).unwrap());

            let mut client_cfg = quinn_proto::ClientConfig::new(quic_crypto);
            client_cfg.transport_config(Arc::new(transport));

            let mut endpoint = quinn_proto::Endpoint::new(
                Arc::new(quinn_proto::EndpointConfig::default()),
                None,
                true,
                None,
            );
            let now = Instant::now();
            let (_handle, mut conn) = endpoint
                .connect(
                    now,
                    client_cfg,
                    "127.0.0.1:443".parse().unwrap(),
                    "example.com",
                )
                .unwrap();

            let mut buf = Vec::with_capacity(2048);
            let transmit = conn
                .poll_transmit(now, 1, &mut buf)
                .expect("expected Initial packet");
            let datagram = &buf[..transmit.size];

            // 1. Initial datagram padding matches browser profile.
            assert_eq!(
                datagram.len(),
                usize::from(spec.initial_padding_len),
                "profile {:?}: initial padding length mismatch",
                profile
            );

            // 2. Decrypt Initial packet and parse QUIC version, ALPN, and transport parameters.
            let (version, alpns, tps) = parse_quic_initial_client_hello_and_tp(datagram);
            assert_eq!(version, spec.version, "profile {:?}: version", profile);
            let expected_alpn: Vec<Vec<u8>> = spec.alpn.iter().map(|a| a.to_vec()).collect();
            assert_eq!(alpns, expected_alpn, "profile {:?}: ALPN", profile);

            // 3. Check presence/values of transport parameters.
            let decode_u64 = |id: u64| -> Option<u64> {
                tps.iter().find(|(k, _)| *k == id).map(|(_, v)| {
                    let mut p = 0;
                    read_varint(v, &mut p)
                })
            };
            assert_eq!(decode_u64(0x0001), Some(spec.max_idle_timeout_ms));
            assert_eq!(decode_u64(0x0004), Some(spec.initial_max_data));
            assert_eq!(
                decode_u64(0x0005),
                Some(spec.initial_max_stream_data_bidi_local)
            );
            assert_eq!(
                decode_u64(0x0006),
                Some(spec.initial_max_stream_data_bidi_remote)
            );
            assert_eq!(decode_u64(0x0007), Some(spec.initial_max_stream_data_uni));
            assert_eq!(decode_u64(0x0008), Some(spec.initial_max_streams_bidi));
            assert_eq!(decode_u64(0x0009), Some(spec.initial_max_streams_uni));
            if spec.max_udp_payload_size != 65527 {
                assert_eq!(decode_u64(0x0003), Some(spec.max_udp_payload_size));
            } else {
                assert_eq!(decode_u64(0x0003), None);
            }
            if spec.active_connection_id_limit != 2 {
                assert_eq!(decode_u64(0x000e), Some(spec.active_connection_id_limit));
            } else {
                assert_eq!(decode_u64(0x000e), None);
            }
            assert_eq!(decode_u64(0x0020), spec.max_datagram_frame_size);
            assert_eq!(
                tps.iter().any(|(k, _)| *k == 0x2ab2),
                spec.grease_quic_bit,
                "profile {:?}: grease_quic_bit",
                profile
            );
            // quinn's draft-07 min_ack_delay (0xff04de1a) must be omitted when spec has None.
            assert_eq!(
                decode_u64(0xff04_de1a),
                spec.min_ack_delay_us,
                "profile {:?}: min_ack_delay",
                profile
            );
            // GREASE transport parameter (id % 31 == 27).
            let has_grease_tp = tps.iter().any(|(k, _)| *k % 31 == 27);
            assert_eq!(
                has_grease_tp, spec.grease_transport_parameter,
                "profile {:?}: grease_transport_parameter",
                profile
            );

            // 4. For deterministic profiles (Firefox, Safari), verify exact wire order!
            if !spec.shuffle_transport_parameters {
                let actual_ids: Vec<u64> = tps.iter().map(|(k, _)| *k).collect();
                let expected_ids: Vec<u64> = spec
                    .parameter_order
                    .iter()
                    .filter_map(|p| p.wire_id())
                    .collect();
                assert_eq!(
                    actual_ids, expected_ids,
                    "profile {:?}: deterministic wire order mismatch",
                    profile
                );
            }
        }
    }
}
