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
        Ok(match self.congestion.as_str() {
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

    /// `rate` is Brutal's, in bytes per second; 0 leaves it to BBR.
    pub fn transport(
        &self,
        defaults: &Defaults,
        congestion: Congestion,
        rate: Arc<AtomicU64>,
    ) -> Result<quinn::TransportConfig> {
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
        "k" | "kb" | "kbps" => 1000,
        "m" | "mb" | "mbps" => 1_000_000,
        "g" | "gb" | "gbps" => 1_000_000_000,
        "t" | "tb" | "tbps" => 1_000_000_000_000,
        _ => bail!("unsupported bandwidth unit"),
    };
    Ok((value * unit as f64) as u64 / 8)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
    reject_unknown_sni: bool,
}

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
            reject_unknown_sni,
        })
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let period = Duration::from_secs(match self.source.ocsp_stapling {
            0 => 3600,
            seconds => seconds,
        });
        let (since, mut key) = self.current.read().unwrap().clone();
        if !self.source.one_time_loading && since.elapsed() >= period {
            let mut current = self.current.write().unwrap();
            if current.0 == since {
                current.0 = Instant::now();
                match Self::load(&self.source) {
                    Ok(loaded) => current.1 = loaded,
                    Err(error) => eprintln!("certificate reload failed: {error:#}"),
                }
            }
            key = current.1.clone();
        }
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
pub fn socket(mut address: SocketAddr) -> Result<std::net::UdpSocket> {
    if address.is_ipv4() && address.ip().is_unspecified() && address.port() != 0 {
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
        socket.set_only_v6(false)?;
    }
    // The kernel caps these at net.core.{r,w}mem_max.
    let _ = socket.set_recv_buffer_size(8 << 20);
    let _ = socket.set_send_buffer_size(8 << 20);
    socket.bind(&address.into())?;
    Ok(socket.into())
}

pub fn listen(
    address: SocketAddr,
    config: quinn::ServerConfig,
    mask: &UdpMask,
) -> Result<quinn::Endpoint> {
    let socket = mask.wrap(socket(address)?, None, || bail!("a listener does not hop"))?;
    Ok(quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?)
}

/// A connection from a socket of its own, as Xray dials; `mark` as in `sockopt`.
pub async fn connect(
    address: SocketAddr,
    name: &str,
    config: quinn::ClientConfig,
    mask: &UdpMask,
    mark: u32,
) -> Result<quinn::Connection> {
    let local = match address {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let open = move || {
        let socket = socket(local)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if mark != 0 {
            socket2::SockRef::from(&socket).set_mark(mark)?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = mark;
        Ok(socket)
    };
    let socket = mask.wrap(open()?, Some(address), open)?;
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    // The endpoint lives for as long as its connection does.
    Ok(endpoint.connect_with(config, address, name)?.await?)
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
            Some(bytes) => (2 * bytes).max(10 * self.mtu),
            None => self.bbr.window(),
        }
    }

    fn pacing_window(&self) -> u64 {
        match self.per_round_trip() {
            // quinn paces at 5/4 of this per round trip.
            Some(bytes) => (bytes / 5 * 4).max(10 * self.mtu),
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
    fn reads_xray_bandwidths() {
        assert_eq!(bandwidth("100 mbps").unwrap(), 12_500_000);
        assert_eq!(bandwidth("1g").unwrap(), 125_000_000);
        assert_eq!(bandwidth("").unwrap(), 0);
        assert!(bandwidth("fast").is_err());
    }
}
