//! Linux Kernel TLS (kTLS) offload (`SOL_TLS` / `TLS_TX` / `TLS_RX`).
//!
//! Provides Linux `<linux/tls.h>` ABI crypto-info structs for AES-128-GCM,
//! AES-256-GCM, and ChaCha20-Poly1305, runtime kernel capability probing
//! (`/proc/sys/net/ipv4/tcp_available_ulp` + `TCP_ULP` `setsockopt` probe),
//! socket installation helpers, and a zero-copy `splice(2)` relay path when
//! both TX and RX are offloaded — with automatic graceful fallback to
//! userspace TLS on non-Linux targets or unsupported kernels.

use std::fmt;
use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering, compiler_fence};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Linux `SOL_TLS` socket option level (`<linux/socket.h>`).
pub const SOL_TLS: i32 = 282;
/// Install TX crypto keys (`<linux/tls.h>`).
pub const TLS_TX: i32 = 1;
/// Install RX crypto keys (`<linux/tls.h>`).
pub const TLS_RX: i32 = 2;
/// Enable zero-copy sendfile/splice on kTLS TX sockets (`<linux/tls.h>`, Linux >= 5.19).
pub const TLS_TX_ZEROCOPY_RO: i32 = 3;
/// Linux `TCP_ULP` socket option (`<netinet/tcp.h>`).
pub const TCP_ULP: i32 = 31;

/// TLS 1.2 wire version (`<linux/tls.h>`).
pub const TLS_1_2_VERSION: u16 = 0x0303;
/// TLS 1.3 wire version (`<linux/tls.h>`).
pub const TLS_1_3_VERSION: u16 = 0x0304;

/// `TLS_CIPHER_AES_GCM_128` (`<linux/tls.h>`).
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
/// `TLS_CIPHER_AES_GCM_256` (`<linux/tls.h>`).
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
/// `TLS_CIPHER_CHACHA20_POLY1305` (`<linux/tls.h>`).
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

/// Common header for Linux `struct tls_crypto_info`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsCryptoInfo {
    pub version: u16,
    pub cipher_type: u16,
}

fn zeroize_slice(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` is a valid, aligned mutable reference to initialized memory.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
}

/// Linux `struct tls12_crypto_info_aes_gcm_128`.
#[repr(C)]
#[derive(Clone, PartialEq, Eq)]
pub struct Tls12CryptoInfoAesGcm128 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

impl fmt::Debug for Tls12CryptoInfoAesGcm128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12CryptoInfoAesGcm128")
            .field("version", &self.info.version)
            .field("cipher_type", &self.info.cipher_type)
            .field("iv", &"[REDACTED]")
            .field("key", &"[REDACTED]")
            .field("salt", &"[REDACTED]")
            .field("rec_seq", &self.rec_seq)
            .finish()
    }
}

impl Drop for Tls12CryptoInfoAesGcm128 {
    fn drop(&mut self) {
        zeroize_slice(&mut self.key);
        zeroize_slice(&mut self.iv);
        zeroize_slice(&mut self.salt);
        zeroize_slice(&mut self.rec_seq);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Linux `struct tls12_crypto_info_aes_gcm_256`.
#[repr(C)]
#[derive(Clone, PartialEq, Eq)]
pub struct Tls12CryptoInfoAesGcm256 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

impl fmt::Debug for Tls12CryptoInfoAesGcm256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12CryptoInfoAesGcm256")
            .field("version", &self.info.version)
            .field("cipher_type", &self.info.cipher_type)
            .field("iv", &"[REDACTED]")
            .field("key", &"[REDACTED]")
            .field("salt", &"[REDACTED]")
            .field("rec_seq", &self.rec_seq)
            .finish()
    }
}

impl Drop for Tls12CryptoInfoAesGcm256 {
    fn drop(&mut self) {
        zeroize_slice(&mut self.key);
        zeroize_slice(&mut self.iv);
        zeroize_slice(&mut self.salt);
        zeroize_slice(&mut self.rec_seq);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Linux `struct tls12_crypto_info_chacha20_poly1305`.
#[repr(C)]
#[derive(Clone, PartialEq, Eq)]
pub struct Tls12CryptoInfoChacha20Poly1305 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 12],
    pub key: [u8; 32],
    pub salt: [u8; 0],
    pub rec_seq: [u8; 8],
}

impl fmt::Debug for Tls12CryptoInfoChacha20Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12CryptoInfoChacha20Poly1305")
            .field("version", &self.info.version)
            .field("cipher_type", &self.info.cipher_type)
            .field("iv", &"[REDACTED]")
            .field("key", &"[REDACTED]")
            .field("salt", &"[REDACTED]")
            .field("rec_seq", &self.rec_seq)
            .finish()
    }
}

impl Drop for Tls12CryptoInfoChacha20Poly1305 {
    fn drop(&mut self) {
        zeroize_slice(&mut self.key);
        zeroize_slice(&mut self.iv);
        zeroize_slice(&mut self.salt);
        zeroize_slice(&mut self.rec_seq);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Safe Rust representation of kTLS cipher parameters for a single direction.
#[derive(Clone, PartialEq, Eq)]
pub enum KtlsCryptoInfo {
    AesGcm128(Tls12CryptoInfoAesGcm128),
    AesGcm256(Tls12CryptoInfoAesGcm256),
    ChaCha20Poly1305(Tls12CryptoInfoChacha20Poly1305),
}

impl fmt::Debug for KtlsCryptoInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AesGcm128(inner) => f.debug_tuple("AesGcm128").field(inner).finish(),
            Self::AesGcm256(inner) => f.debug_tuple("AesGcm256").field(inner).finish(),
            Self::ChaCha20Poly1305(inner) => {
                f.debug_tuple("ChaCha20Poly1305").field(inner).finish()
            }
        }
    }
}

impl KtlsCryptoInfo {
    /// Constructs AES-128-GCM kTLS parameters.
    pub const fn aes_gcm_128(
        version: u16,
        key: [u8; 16],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> Self {
        Self::AesGcm128(Tls12CryptoInfoAesGcm128 {
            info: TlsCryptoInfo {
                version,
                cipher_type: TLS_CIPHER_AES_GCM_128,
            },
            iv,
            key,
            salt,
            rec_seq,
        })
    }

    /// Constructs AES-256-GCM kTLS parameters.
    pub const fn aes_gcm_256(
        version: u16,
        key: [u8; 32],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> Self {
        Self::AesGcm256(Tls12CryptoInfoAesGcm256 {
            info: TlsCryptoInfo {
                version,
                cipher_type: TLS_CIPHER_AES_GCM_256,
            },
            iv,
            key,
            salt,
            rec_seq,
        })
    }

    /// Constructs ChaCha20-Poly1305 kTLS parameters.
    pub const fn chacha20_poly1305(
        version: u16,
        key: [u8; 32],
        iv: [u8; 12],
        rec_seq: [u8; 8],
    ) -> Self {
        Self::ChaCha20Poly1305(Tls12CryptoInfoChacha20Poly1305 {
            info: TlsCryptoInfo {
                version,
                cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
            },
            iv,
            key,
            salt: [],
            rec_seq,
        })
    }

    /// Returns the `TLS_CIPHER_*` constant for this key material.
    pub const fn cipher_type(&self) -> u16 {
        match self {
            Self::AesGcm128(_) => TLS_CIPHER_AES_GCM_128,
            Self::AesGcm256(_) => TLS_CIPHER_AES_GCM_256,
            Self::ChaCha20Poly1305(_) => TLS_CIPHER_CHACHA20_POLY1305,
        }
    }
}

/// Result of probing the host kernel for kTLS support.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KtlsProbeResult {
    /// Whether the kernel `tls` ULP can be attached to TCP sockets.
    pub supported: bool,
    /// Whether `"tls"` appeared in `/proc/sys/net/ipv4/tcp_available_ulp`.
    pub ulp_listed: bool,
}

impl KtlsProbeResult {
    /// Returns `true` when the kernel supports attaching the `tls` ULP.
    pub const fn is_available(self) -> bool {
        self.supported
    }
}

/// Current kTLS offload state on a TCP socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KtlsState {
    /// kTLS is not active; use userspace TLS.
    #[default]
    Inactive,
    /// kTLS is active for the indicated directions.
    Active { tx: bool, rx: bool },
}

impl KtlsState {
    /// Returns `true` when both TX and RX are offloaded to the kernel,
    /// enabling zero-copy `splice(2)` between two sockets.
    pub const fn is_bidirectional(self) -> bool {
        matches!(self, Self::Active { tx: true, rx: true })
    }
}

/// Which data-plane path handled a [`copy_ktls_or_fallback`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPath {
    /// Kernel-to-kernel zero-copy `splice(2)` over kTLS sockets.
    KtlsSplice,
    /// Userspace fallback copy.
    UserspaceFallback,
}

/// Probes the host kernel for kTLS availability (uncached).
pub fn probe_kernel_support() -> KtlsProbeResult {
    imp::probe_kernel_support()
}

/// Returns `true` if the host kernel supports kTLS (cached).
pub fn kernel_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| probe_kernel_support().supported)
}

/// Attempts to configure kTLS on `stream` with optional TX and RX keys.
///
/// Returns `Ok(KtlsState::Inactive)` when kTLS is unsupported on the current
/// OS/kernel or rejected by the socket, allowing callers to fall back cleanly
/// to userspace TLS without failing the connection.
pub fn configure_ktls(
    stream: &TcpStream,
    tx: Option<&KtlsCryptoInfo>,
    rx: Option<&KtlsCryptoInfo>,
) -> io::Result<KtlsState> {
    if tx.is_none() && rx.is_none() {
        return Ok(KtlsState::Inactive);
    }
    if !kernel_supported() {
        return Ok(KtlsState::Inactive);
    }
    imp::configure_ktls(stream, tx, rx)
}

/// Returns `true` if `version` and `cipher_suite` are supported by Linux kTLS
/// (`TLS 1.2` / `TLS 1.3` with `AES-128-GCM`, `AES-256-GCM`, or `ChaCha20-Poly1305`).
pub fn is_supported_version_and_cipher(
    version: rustls::enums::ProtocolVersion,
    cipher_suite: rustls::SupportedCipherSuite,
) -> bool {
    cipher_support_bit(version, cipher_suite).is_some()
}

/// Maps a supported `(ProtocolVersion, SupportedCipherSuite)` pair to a bit in
/// `UNSUPPORTED_CIPHER_MASK` (`{TLS1.2, TLS1.3} x {AES128, AES256, ChaCha20}`).
fn cipher_support_bit(
    version: rustls::enums::ProtocolVersion,
    cipher_suite: rustls::SupportedCipherSuite,
) -> Option<u8> {
    let ver_shift = match version {
        rustls::enums::ProtocolVersion::TLSv1_2 => 0u8,
        rustls::enums::ProtocolVersion::TLSv1_3 => 3u8,
        _ => return None,
    };
    use rustls::crypto::CipherSuite;
    let cipher_idx = match cipher_suite.suite() {
        CipherSuite::TLS13_AES_128_GCM_SHA256
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        | CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 => 0u8,
        CipherSuite::TLS13_AES_256_GCM_SHA384
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        | CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 => 1u8,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        | CipherSuite::TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 2u8,
        _ => return None,
    };
    Some(1u8 << (ver_shift + cipher_idx))
}

/// Latched bitmask of `(version, cipher)` pairs that the running kernel rejected
/// at `setsockopt(SOL_TLS, ...)` time, preventing subsequent connections from
/// consuming `rustls::Connection` for an unsupported kernel cipher.
static UNSUPPORTED_CIPHER_MASK: AtomicU8 = AtomicU8::new(0);

/// Returns the cached bitmask of `(TLS1.2/TLS1.3) x (AES128/AES256/ChaCha20)`
/// combinations that the running kernel rejected during the one-time loopback
/// bidirectional (`TLS_TX` + `TLS_RX`) probe.
fn probed_unsupported_cipher_mask() -> u8 {
    static PROBED_UNSUPPORTED_MASK: OnceLock<u8> = OnceLock::new();
    *PROBED_UNSUPPORTED_MASK.get_or_init(imp::probe_unsupported_cipher_mask)
}

pub(crate) fn is_cipher_usable_on_kernel(
    version: rustls::enums::ProtocolVersion,
    cipher_suite: rustls::SupportedCipherSuite,
) -> bool {
    let Some(bit) = cipher_support_bit(version, cipher_suite) else {
        return false;
    };
    let unsupported =
        probed_unsupported_cipher_mask() | UNSUPPORTED_CIPHER_MASK.load(Ordering::Relaxed);
    (unsupported & bit) == 0
}

pub(crate) fn latch_cipher_unsupported(
    version: rustls::enums::ProtocolVersion,
    cipher_suite: rustls::SupportedCipherSuite,
) {
    if let Some(bit) = cipher_support_bit(version, cipher_suite) {
        UNSUPPORTED_CIPHER_MASK.fetch_or(bit, Ordering::Relaxed);
    }
}

/// Converts `rustls` traffic secrets for a single direction into Linux kTLS
/// crypto parameters.
///
/// Returns `None` for unsupported protocol versions or cipher suites.
pub fn crypto_info_from_traffic_secrets(
    version: rustls::enums::ProtocolVersion,
    seq: u64,
    secrets: &rustls::ConnectionTrafficSecrets,
) -> Option<KtlsCryptoInfo> {
    let wire_version = match version {
        rustls::enums::ProtocolVersion::TLSv1_2 => TLS_1_2_VERSION,
        rustls::enums::ProtocolVersion::TLSv1_3 => TLS_1_3_VERSION,
        _ => return None,
    };
    let rec_seq = seq.to_be_bytes();
    match secrets {
        rustls::ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let key_bytes: [u8; 16] = key.as_ref().try_into().ok()?;
            let iv_bytes = iv.as_ref();
            if iv_bytes.len() != 12 {
                return None;
            }
            let salt: [u8; 4] = iv_bytes[..4].try_into().ok()?;
            let explicit_iv: [u8; 8] = iv_bytes[4..12].try_into().ok()?;
            Some(KtlsCryptoInfo::aes_gcm_128(
                wire_version,
                key_bytes,
                explicit_iv,
                salt,
                rec_seq,
            ))
        }
        rustls::ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let key_bytes: [u8; 32] = key.as_ref().try_into().ok()?;
            let iv_bytes = iv.as_ref();
            if iv_bytes.len() != 12 {
                return None;
            }
            let salt: [u8; 4] = iv_bytes[..4].try_into().ok()?;
            let explicit_iv: [u8; 8] = iv_bytes[4..12].try_into().ok()?;
            Some(KtlsCryptoInfo::aes_gcm_256(
                wire_version,
                key_bytes,
                explicit_iv,
                salt,
                rec_seq,
            ))
        }
        rustls::ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let key_bytes: [u8; 32] = key.as_ref().try_into().ok()?;
            let iv_bytes: [u8; 12] = iv.as_ref().try_into().ok()?;
            Some(KtlsCryptoInfo::chacha20_poly1305(
                wire_version,
                key_bytes,
                iv_bytes,
                rec_seq,
            ))
        }
        _ => None,
    }
}

/// Attempts to configure kTLS on `stream` from secrets extracted via
/// `rustls::Connection::dangerous_extract_secrets`.
///
/// Returns `Ok(KtlsState::Inactive)` when the kernel does not support kTLS or
/// the negotiated version/cipher cannot be offloaded.
pub fn try_enable_ktls_from_secrets(
    stream: &TcpStream,
    version: rustls::enums::ProtocolVersion,
    secrets: rustls::ExtractedSecrets,
) -> io::Result<KtlsState> {
    if !kernel_supported() {
        return Ok(KtlsState::Inactive);
    }
    let (tx_seq, tx_secrets) = secrets.tx;
    let (rx_seq, rx_secrets) = secrets.rx;
    let tx = crypto_info_from_traffic_secrets(version, tx_seq, &tx_secrets);
    let rx = crypto_info_from_traffic_secrets(version, rx_seq, &rx_secrets);
    if tx.is_none() || rx.is_none() {
        return Ok(KtlsState::Inactive);
    }
    configure_ktls(stream, tx.as_ref(), rx.as_ref())
}

/// Logs a one-time warning when `sockopt.ktls: true` is configured on a host
/// where the kernel does not support kTLS.
pub fn warn_if_kernel_unsupported(context: &str) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !kernel_supported() && !WARNED.swap(true, Ordering::Relaxed) {
        crate::log::warn(
            "transport/internet/tls",
            &format!(
                "sockopt.ktls is enabled for {context}, but host kernel does not support kTLS; falling back to userspace TLS"
            ),
        );
    }
}

/// Relays traffic bidirectionally between `a` and `b` using zero-copy
/// `splice(2)` when `ktls_state` is bidirectionally active and `splice` is
/// enabled; otherwise falls back to userspace copy with idle-timeout enforcement.
///
/// Returns `(path, a_to_b_bytes, b_to_a_bytes)`. On the [`RelayPath::KtlsSplice`]
/// path, `crate::splice::copy_tcp` does not report byte counts so `(0, 0)` is returned.
pub async fn copy_ktls_or_fallback(
    a: &mut TcpStream,
    b: &mut TcpStream,
    ktls_state: KtlsState,
    idle: Duration,
) -> io::Result<(RelayPath, u64, u64)> {
    if ktls_state.is_bidirectional() && crate::splice::enabled() {
        crate::splice::copy_tcp(a, b, idle).await?;
        return Ok((RelayPath::KtlsSplice, 0, 0));
    }

    let progress = crate::half_close::Progress::default();
    let a_to_b = AtomicU64::new(0);
    let b_to_a = AtomicU64::new(0);
    let (mut a_read, mut a_write) = a.split();
    let (mut b_read, mut b_write) = b.split();

    let up_progress = progress.clone();
    let up = async {
        let n = crate::half_close::copy_progress(&mut a_read, &mut b_write, up_progress).await?;
        a_to_b.store(n, Ordering::Relaxed);
        b_write.shutdown().await
    };
    let down_progress = progress.clone();
    let down = async {
        let n = crate::half_close::copy_progress(&mut b_read, &mut a_write, down_progress).await?;
        b_to_a.store(n, Ordering::Relaxed);
        a_write.shutdown().await
    };

    crate::half_close::until_idle(
        crate::half_close::join(up, down, progress.clone()),
        progress,
        idle,
    )
    .await?;

    Ok((
        RelayPath::UserspaceFallback,
        a_to_b.load(Ordering::Relaxed),
        b_to_a.load(Ordering::Relaxed),
    ))
}

/// Generic userspace TLS fallback relay for arbitrary `AsyncRead + AsyncWrite`
/// streams.
pub async fn copy_userspace_fallback<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(a, b).await
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::mem;
    use std::os::fd::{AsRawFd, RawFd};

    use tokio::net::TcpStream;

    use super::{
        KtlsCryptoInfo, KtlsProbeResult, KtlsState, SOL_TLS, TCP_ULP, TLS_1_2_VERSION,
        TLS_1_3_VERSION, TLS_RX, TLS_TX, TLS_TX_ZEROCOPY_RO, Tls12CryptoInfoAesGcm128,
        Tls12CryptoInfoAesGcm256, Tls12CryptoInfoChacha20Poly1305,
    };

    const ULP_SYSCTL_PATH: &str = "/proc/sys/net/ipv4/tcp_available_ulp";

    fn check_proc_ulp() -> bool {
        std::fs::read_to_string(ULP_SYSCTL_PATH)
            .map(|content| content.split_whitespace().any(|tok| tok == "tls"))
            .unwrap_or(false)
    }

    fn attach_tls_ulp(fd: RawFd) -> io::Result<()> {
        let ulp = b"tls\0";
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_ULP,
                ulp.as_ptr().cast::<libc::c_void>(),
                (ulp.len() - 1) as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_tls_crypto(fd: RawFd, direction: libc::c_int, info: &KtlsCryptoInfo) -> io::Result<()> {
        let (ptr, len) = match info {
            KtlsCryptoInfo::AesGcm128(c) => (
                (c as *const Tls12CryptoInfoAesGcm128).cast::<libc::c_void>(),
                mem::size_of::<Tls12CryptoInfoAesGcm128>(),
            ),
            KtlsCryptoInfo::AesGcm256(c) => (
                (c as *const Tls12CryptoInfoAesGcm256).cast::<libc::c_void>(),
                mem::size_of::<Tls12CryptoInfoAesGcm256>(),
            ),
            KtlsCryptoInfo::ChaCha20Poly1305(c) => (
                (c as *const Tls12CryptoInfoChacha20Poly1305).cast::<libc::c_void>(),
                mem::size_of::<Tls12CryptoInfoChacha20Poly1305>(),
            ),
        };
        let ret = unsafe { libc::setsockopt(fd, SOL_TLS, direction, ptr, len as libc::socklen_t) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn is_ktls_unsupported_err(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(
                libc::ENOENT
                    | libc::ENOPROTOOPT
                    | libc::EOPNOTSUPP
                    | libc::EPROTONOSUPPORT
                    | libc::EINVAL
                    | libc::EPERM
                    | libc::EACCES
                    | libc::ENOTCONN
            )
        )
    }

    fn probe_pair_bidirectional(
        listener: &std::net::TcpListener,
        addr: std::net::SocketAddr,
        info: &KtlsCryptoInfo,
    ) -> Option<bool> {
        let client = std::net::TcpStream::connect(addr).ok()?;
        let (_server, _) = listener.accept().ok()?;
        let fd = client.as_raw_fd();
        if let Err(err) = attach_tls_ulp(fd) {
            return Some(!is_ktls_unsupported_err(&err));
        }
        if let Err(err) = set_tls_crypto(fd, TLS_TX, info) {
            return Some(!is_ktls_unsupported_err(&err));
        }
        if let Err(err) = set_tls_crypto(fd, TLS_RX, info) {
            return Some(!is_ktls_unsupported_err(&err));
        }
        Some(true)
    }

    pub fn probe_unsupported_cipher_mask() -> u8 {
        if !super::kernel_supported() {
            return 0b0011_1111;
        }
        let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0")
            .or_else(|_| std::net::TcpListener::bind("[::1]:0"))
        else {
            return 0;
        };
        let Ok(addr) = listener.local_addr() else {
            return 0;
        };

        let probes: [(u8, KtlsCryptoInfo); 6] = [
            (
                1 << 0,
                KtlsCryptoInfo::aes_gcm_128(
                    TLS_1_2_VERSION,
                    [0x11; 16],
                    [0x22; 8],
                    [0x33; 4],
                    [0; 8],
                ),
            ),
            (
                1 << 1,
                KtlsCryptoInfo::aes_gcm_256(
                    TLS_1_2_VERSION,
                    [0x11; 32],
                    [0x22; 8],
                    [0x33; 4],
                    [0; 8],
                ),
            ),
            (
                1 << 2,
                KtlsCryptoInfo::chacha20_poly1305(TLS_1_2_VERSION, [0x11; 32], [0x22; 12], [0; 8]),
            ),
            (
                1 << 3,
                KtlsCryptoInfo::aes_gcm_128(
                    TLS_1_3_VERSION,
                    [0x11; 16],
                    [0x22; 8],
                    [0x33; 4],
                    [0; 8],
                ),
            ),
            (
                1 << 4,
                KtlsCryptoInfo::aes_gcm_256(
                    TLS_1_3_VERSION,
                    [0x11; 32],
                    [0x22; 8],
                    [0x33; 4],
                    [0; 8],
                ),
            ),
            (
                1 << 5,
                KtlsCryptoInfo::chacha20_poly1305(TLS_1_3_VERSION, [0x11; 32], [0x22; 12], [0; 8]),
            ),
        ];

        let mut unsupported = 0u8;
        for (bit, info) in &probes {
            if probe_pair_bidirectional(&listener, addr, info) == Some(false) {
                unsupported |= *bit;
            }
        }
        unsupported
    }

    pub fn probe_kernel_support() -> KtlsProbeResult {
        let ulp_listed = check_proc_ulp();
        // Also verify via setsockopt on a fresh TCP socket when possible.
        // Note: unconnected TCP sockets may return ENOTCONN even when the
        // `tls` ULP module is loaded; ENOENT/ENOPROTOOPT means unavailable.
        let sock_supported = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map(|s| match attach_tls_ulp(s.as_raw_fd()) {
            Ok(()) => true,
            Err(err) => err.raw_os_error() == Some(libc::ENOTCONN),
        })
        .unwrap_or(false);

        KtlsProbeResult {
            supported: ulp_listed || sock_supported,
            ulp_listed,
        }
    }

    pub fn configure_ktls(
        stream: &TcpStream,
        tx: Option<&KtlsCryptoInfo>,
        rx: Option<&KtlsCryptoInfo>,
    ) -> io::Result<KtlsState> {
        let fd = stream.as_raw_fd();
        if let Err(err) = attach_tls_ulp(fd) {
            if is_ktls_unsupported_err(&err) {
                return Ok(KtlsState::Inactive);
            }
            return Err(err);
        }

        let mut tx_ok = false;
        if let Some(tx_info) = tx {
            match set_tls_crypto(fd, TLS_TX, tx_info) {
                Ok(()) => {
                    tx_ok = true;
                    // Best-effort zero-copy TX (Linux >= 5.19); ignore errors on older kernels.
                    let enable: libc::c_int = 1;
                    let _ = unsafe {
                        libc::setsockopt(
                            fd,
                            SOL_TLS,
                            TLS_TX_ZEROCOPY_RO,
                            (&enable as *const libc::c_int).cast::<libc::c_void>(),
                            mem::size_of::<libc::c_int>() as libc::socklen_t,
                        )
                    };
                }
                Err(err) if is_ktls_unsupported_err(&err) => return Ok(KtlsState::Inactive),
                Err(err) => return Err(err),
            }
        }

        let mut rx_ok = false;
        if let Some(rx_info) = rx {
            match set_tls_crypto(fd, TLS_RX, rx_info) {
                Ok(()) => rx_ok = true,
                Err(err) if is_ktls_unsupported_err(&err) => {
                    return Ok(if tx_ok {
                        KtlsState::Active {
                            tx: true,
                            rx: false,
                        }
                    } else {
                        KtlsState::Inactive
                    });
                }
                Err(err) => return Err(err),
            }
        }

        if tx_ok || rx_ok {
            Ok(KtlsState::Active {
                tx: tx_ok,
                rx: rx_ok,
            })
        } else {
            Ok(KtlsState::Inactive)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;

    use tokio::net::TcpStream;

    use super::{KtlsCryptoInfo, KtlsProbeResult, KtlsState};

    pub fn probe_kernel_support() -> KtlsProbeResult {
        KtlsProbeResult {
            supported: false,
            ulp_listed: false,
        }
    }

    pub fn probe_unsupported_cipher_mask() -> u8 {
        0
    }

    pub fn configure_ktls(
        _stream: &TcpStream,
        _tx: Option<&KtlsCryptoInfo>,
        _rx: Option<&KtlsCryptoInfo>,
    ) -> io::Result<KtlsState> {
        Ok(KtlsState::Inactive)
    }
}

#[cfg(test)]
mod tests {
    use std::mem;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn crypto_info_abi_layouts_match_linux_headers() {
        assert_eq!(mem::size_of::<TlsCryptoInfo>(), 4);
        assert_eq!(
            mem::size_of::<Tls12CryptoInfoAesGcm128>(),
            4 + 8 + 16 + 4 + 8
        );
        assert_eq!(
            mem::size_of::<Tls12CryptoInfoAesGcm256>(),
            4 + 8 + 32 + 4 + 8
        );
        assert_eq!(
            mem::size_of::<Tls12CryptoInfoChacha20Poly1305>(),
            4 + 12 + 32 + 8
        );

        let c128 = KtlsCryptoInfo::aes_gcm_128(TLS_1_3_VERSION, [1; 16], [2; 8], [3; 4], [4; 8]);
        assert_eq!(c128.cipher_type(), TLS_CIPHER_AES_GCM_128);

        let c256 = KtlsCryptoInfo::aes_gcm_256(TLS_1_3_VERSION, [5; 32], [6; 8], [7; 4], [8; 8]);
        assert_eq!(c256.cipher_type(), TLS_CIPHER_AES_GCM_256);

        let chacha = KtlsCryptoInfo::chacha20_poly1305(TLS_1_3_VERSION, [9; 32], [10; 12], [11; 8]);
        assert_eq!(chacha.cipher_type(), TLS_CIPHER_CHACHA20_POLY1305);
    }

    #[test]
    fn probe_completes_gracefully_on_current_platform() {
        let probe = probe_kernel_support();
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!probe.supported);
            assert!(!probe.ulp_listed);
        }
        assert!(!KtlsState::Inactive.is_bidirectional());
        assert!(
            !KtlsState::Active {
                tx: true,
                rx: false
            }
            .is_bidirectional()
        );
        assert!(KtlsState::Active { tx: true, rx: true }.is_bidirectional());
    }

    #[tokio::test]
    async fn inactive_ktls_falls_back_to_userspace_relay() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let (mut client, (mut relay_a, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;
        let (mut relay_b, (mut origin, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;

        let relay = tokio::spawn(async move {
            copy_ktls_or_fallback(
                &mut relay_a,
                &mut relay_b,
                KtlsState::Inactive,
                Duration::from_secs(5),
            )
            .await
        });

        let c_task = tokio::spawn(async move {
            client.write_all(b"hello ktls fallback").await?;
            client.shutdown().await?;
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await?;
            assert_eq!(buf, b"reply from origin");
            Ok::<_, io::Error>(())
        });
        let o_task = tokio::spawn(async move {
            origin.write_all(b"reply from origin").await?;
            origin.shutdown().await?;
            let mut buf = Vec::new();
            origin.read_to_end(&mut buf).await?;
            assert_eq!(buf, b"hello ktls fallback");
            Ok::<_, io::Error>(())
        });

        let result = relay.await.unwrap()?;
        c_task.await.unwrap()?;
        o_task.await.unwrap()?;
        assert_eq!(result, (RelayPath::UserspaceFallback, 19, 17));
        Ok(())
    }

    #[tokio::test]
    async fn userspace_fallback_enforces_idle_timeout() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let (_client, (mut relay_a, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;
        let (mut relay_b, (_origin, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;

        let err = copy_ktls_or_fallback(
            &mut relay_a,
            &mut relay_b,
            KtlsState::Inactive,
            Duration::from_millis(100),
        )
        .await
        .expect_err("stalled userspace fallback relay must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        Ok(())
    }

    #[test]
    fn crypto_info_debug_redacts_secrets() {
        let infos = [
            KtlsCryptoInfo::aes_gcm_128(
                TLS_1_3_VERSION,
                [0xAB; 16],
                [0xCD; 8],
                [0xEF; 4],
                [0, 0, 0, 0, 0, 0, 0, 1],
            ),
            KtlsCryptoInfo::aes_gcm_256(
                TLS_1_3_VERSION,
                [0xAB; 32],
                [0xCD; 8],
                [0xEF; 4],
                [0, 0, 0, 0, 0, 0, 0, 2],
            ),
            KtlsCryptoInfo::chacha20_poly1305(
                TLS_1_3_VERSION,
                [0xAB; 32],
                [0xCD; 12],
                [0, 0, 0, 0, 0, 0, 0, 3],
            ),
        ];

        for info in &infos {
            let formatted = format!("{info:?}");
            assert!(
                formatted.contains("[REDACTED]"),
                "expected redacted marker in {formatted}"
            );
            let lower = formatted.to_ascii_lowercase();
            for forbidden in ["171", "205", "239", "ab", "cd", "ef"] {
                assert!(
                    !lower.contains(forbidden),
                    "secret byte representation {forbidden:?} leaked in {formatted}"
                );
            }
        }
    }

    #[test]
    fn crypto_info_from_traffic_secrets_maps_supported_ciphers() {
        use rustls::crypto::cipher::{AeadKey, Iv};

        let iv_bytes = [
            0x01, 0x02, 0x03, 0x04, // salt
            0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, // explicit iv
        ];

        let aes128 = rustls::ConnectionTrafficSecrets::Aes128Gcm {
            key: AeadKey::from([0x11; 16]),
            iv: Iv::from(iv_bytes),
        };
        let mapped_128 =
            crypto_info_from_traffic_secrets(rustls::enums::ProtocolVersion::TLSv1_3, 42, &aes128)
                .expect("TLS 1.3 AES-128-GCM should map");
        match mapped_128 {
            KtlsCryptoInfo::AesGcm128(c) => {
                assert_eq!(c.info.version, TLS_1_3_VERSION);
                assert_eq!(c.info.cipher_type, TLS_CIPHER_AES_GCM_128);
                assert_eq!(c.key, [0x11; 16]);
                assert_eq!(c.salt, [0x01, 0x02, 0x03, 0x04]);
                assert_eq!(c.iv, [0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c]);
                assert_eq!(c.rec_seq, 42u64.to_be_bytes());
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let aes256 = rustls::ConnectionTrafficSecrets::Aes256Gcm {
            key: AeadKey::from([0x22; 32]),
            iv: Iv::from(iv_bytes),
        };
        let mapped_256 =
            crypto_info_from_traffic_secrets(rustls::enums::ProtocolVersion::TLSv1_2, 7, &aes256)
                .expect("TLS 1.2 AES-256-GCM should map");
        match mapped_256 {
            KtlsCryptoInfo::AesGcm256(c) => {
                assert_eq!(c.info.version, TLS_1_2_VERSION);
                assert_eq!(c.info.cipher_type, TLS_CIPHER_AES_GCM_256);
                assert_eq!(c.key, [0x22; 32]);
                assert_eq!(c.salt, [0x01, 0x02, 0x03, 0x04]);
                assert_eq!(c.iv, [0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c]);
                assert_eq!(c.rec_seq, 7u64.to_be_bytes());
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let chacha = rustls::ConnectionTrafficSecrets::Chacha20Poly1305 {
            key: AeadKey::from([0x33; 32]),
            iv: Iv::from(iv_bytes),
        };
        let mapped_chacha =
            crypto_info_from_traffic_secrets(rustls::enums::ProtocolVersion::TLSv1_3, 99, &chacha)
                .expect("TLS 1.3 ChaCha20-Poly1305 should map");
        match mapped_chacha {
            KtlsCryptoInfo::ChaCha20Poly1305(c) => {
                assert_eq!(c.info.version, TLS_1_3_VERSION);
                assert_eq!(c.info.cipher_type, TLS_CIPHER_CHACHA20_POLY1305);
                assert_eq!(c.key, [0x33; 32]);
                assert_eq!(c.iv, iv_bytes);
                assert_eq!(c.rec_seq, 99u64.to_be_bytes());
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        assert!(
            crypto_info_from_traffic_secrets(rustls::enums::ProtocolVersion::TLSv1_1, 0, &aes128)
                .is_none()
        );
    }

    #[test]
    fn sockopt_ktls_toggle_defaults_false_and_parses_opt_in() {
        let default_opts: crate::config::SocketOptions = serde_json::from_str("{}").unwrap();
        assert!(!default_opts.ktls);

        let enabled_opts: crate::config::SocketOptions =
            serde_json::from_str(r#"{"ktls": true}"#).unwrap();
        assert!(enabled_opts.ktls);
    }

    #[test]
    fn supported_version_and_cipher_classification() {
        let probe = probe_kernel_support();
        assert_eq!(probe.is_available(), probe.supported);

        for &suite in rustls_aws_lc_rs::DEFAULT_TLS13_CIPHER_SUITES {
            let supported = rustls::SupportedCipherSuite::Tls13(suite);
            assert!(is_supported_version_and_cipher(
                rustls::enums::ProtocolVersion::TLSv1_3,
                supported,
            ));
            assert!(!is_supported_version_and_cipher(
                rustls::enums::ProtocolVersion::TLSv1_1,
                supported,
            ));
        }
        for &suite in rustls_aws_lc_rs::DEFAULT_TLS12_CIPHER_SUITES {
            let supported = rustls::SupportedCipherSuite::Tls12(suite);
            assert!(is_supported_version_and_cipher(
                rustls::enums::ProtocolVersion::TLSv1_2,
                supported,
            ));
        }
    }

    #[test]
    fn tls_tx_zerocopy_ro_and_cipher_usability_bitmask() {
        use rustls::crypto::CipherSuite;

        assert_eq!(TLS_TX_ZEROCOPY_RO, 3);

        let find_tls12 = |target: CipherSuite| {
            rustls_aws_lc_rs::DEFAULT_TLS12_CIPHER_SUITES
                .iter()
                .copied()
                .map(rustls::SupportedCipherSuite::Tls12)
                .find(|s| s.suite() == target)
                .expect("TLS 1.2 cipher suite present")
        };
        let find_tls13 = |target: CipherSuite| {
            rustls_aws_lc_rs::DEFAULT_TLS13_CIPHER_SUITES
                .iter()
                .copied()
                .map(rustls::SupportedCipherSuite::Tls13)
                .find(|s| s.suite() == target)
                .expect("TLS 1.3 cipher suite present")
        };

        let tls12_aes128 = find_tls12(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        let tls12_aes256 = find_tls12(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
        let tls12_chacha = find_tls12(CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
        let tls13_aes128 = find_tls13(CipherSuite::TLS13_AES_128_GCM_SHA256);
        let tls13_aes256 = find_tls13(CipherSuite::TLS13_AES_256_GCM_SHA384);
        let tls13_chacha = find_tls13(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);

        assert_eq!(
            cipher_support_bit(rustls::enums::ProtocolVersion::TLSv1_2, tls12_aes128),
            Some(1 << 0)
        );
        assert_eq!(
            cipher_support_bit(rustls::enums::ProtocolVersion::TLSv1_2, tls12_aes256),
            Some(1 << 1)
        );
        assert_eq!(
            cipher_support_bit(rustls::enums::ProtocolVersion::TLSv1_2, tls12_chacha),
            Some(1 << 2)
        );
        assert_eq!(
            cipher_support_bit(rustls::enums::ProtocolVersion::TLSv1_3, tls13_aes128),
            Some(1 << 3)
        );
        assert_eq!(
            cipher_support_bit(rustls::enums::ProtocolVersion::TLSv1_3, tls13_aes256),
            Some(1 << 4)
        );
        assert_eq!(
            cipher_support_bit(rustls::enums::ProtocolVersion::TLSv1_3, tls13_chacha),
            Some(1 << 5)
        );
        assert_eq!(
            cipher_support_bit(rustls::enums::ProtocolVersion::TLSv1_1, tls13_aes128),
            None
        );
        assert!(!is_cipher_usable_on_kernel(
            rustls::enums::ProtocolVersion::TLSv1_1,
            tls13_aes128
        ));

        let probed = probed_unsupported_cipher_mask();
        #[cfg(not(target_os = "linux"))]
        assert_eq!(probed, 0);
        assert_eq!(probed & !0b0011_1111, 0);

        let bit =
            cipher_support_bit(rustls::enums::ProtocolVersion::TLSv1_2, tls12_chacha).unwrap();
        if (probed & bit) == 0 {
            let prev = UNSUPPORTED_CIPHER_MASK.load(Ordering::Relaxed);
            assert!(is_cipher_usable_on_kernel(
                rustls::enums::ProtocolVersion::TLSv1_2,
                tls12_chacha
            ));
            latch_cipher_unsupported(rustls::enums::ProtocolVersion::TLSv1_2, tls12_chacha);
            assert!(!is_cipher_usable_on_kernel(
                rustls::enums::ProtocolVersion::TLSv1_2,
                tls12_chacha
            ));
            if (prev & bit) == 0 {
                UNSUPPORTED_CIPHER_MASK.fetch_and(!bit, Ordering::Relaxed);
            }
        }
    }
}
