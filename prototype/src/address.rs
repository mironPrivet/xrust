//! Which of a name's addresses an outbound may dial, and in what order: Xray's
//! `domainStrategy` and `happyEyeballs`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use futures_util::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Deserializer};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// Optional callback invoked on newly created outbound sockets before `connect`/`bind`
/// (e.g. Android `VpnService.protect(fd)` so core traffic bypasses the TUN device).
pub type FdProtector = extern "C" fn(i32) -> bool;

static FD_PROTECTOR: AtomicPtr<()> = AtomicPtr::new(std::ptr::null_mut());

/// Registers (or clears) the global outbound socket protector callback.
pub fn set_fd_protector(protector: Option<FdProtector>) {
    let ptr = protector.map_or(std::ptr::null_mut(), |f| f as *mut ());
    FD_PROTECTOR.store(ptr, Ordering::Release);
}

#[inline]
pub fn has_fd_protector() -> bool {
    !FD_PROTECTOR.load(Ordering::Acquire).is_null()
}

/// Calls the registered outbound socket protector on a Unix file descriptor.
#[cfg(unix)]
#[inline]
pub fn protect_raw_fd(fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
    let ptr = FD_PROTECTOR.load(Ordering::Acquire);
    if ptr.is_null() {
        return Ok(());
    }
    // SAFETY: `ptr` was stored from a valid `FdProtector` function pointer in `set_fd_protector`.
    let func: FdProtector = unsafe { std::mem::transmute(ptr) };
    if func(fd as i32) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("fd protector rejected fd {fd}"),
        ))
    }
}

#[cfg(not(unix))]
#[inline]
pub fn protect_raw_fd(_fd: i32) -> std::io::Result<()> {
    Ok(())
}

/// Connects a TCP stream to `address` with outbound socket options applied.
pub async fn connect_tcp_with(
    address: SocketAddr,
    options: &Options,
) -> std::io::Result<TcpStream> {
    if let Some(source) = options.bind
        && source.is_ipv4() != address.is_ipv4()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination does not match sendThrough address family",
        ));
    }
    dial(address, options).await
}

/// Connects a TCP stream to the first reachable `(address, options)` pair.
pub async fn connect_tcp_any_with(targets: &[(SocketAddr, Options)]) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    for (addr, options) in targets {
        match connect_tcp_with(*addr, options).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "no addresses to connect")
    }))
}

/// Connects a TCP stream to `address`, invoking the FD protector if registered.
pub async fn connect_tcp(address: SocketAddr) -> std::io::Result<TcpStream> {
    if !has_fd_protector() {
        return TcpStream::connect(address).await;
    }
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        protect_raw_fd(socket.as_raw_fd())?;
    }
    socket.connect(address).await
}

/// Connects a TCP stream to the first reachable address in `addresses`, invoking
/// the FD protector if registered.
pub async fn connect_tcp_any(addresses: &[SocketAddr]) -> std::io::Result<TcpStream> {
    if !has_fd_protector() {
        return TcpStream::connect(addresses).await;
    }
    let mut last_err = None;
    for &addr in addresses {
        match connect_tcp(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "no addresses to connect")
    }))
}

/// Connects a TCP stream to a host:port, resolving via the OS and invoking the FD
/// protector if registered.
pub async fn connect_tcp_host(host: &str, port: u16) -> std::io::Result<TcpStream> {
    if !has_fd_protector() {
        return TcpStream::connect((host, port)).await;
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    connect_tcp_any(&addrs).await
}

/// Binds an outbound UDP socket, invoking the FD protector if registered.
pub async fn bind_udp(bind: SocketAddr) -> std::io::Result<UdpSocket> {
    bind_udp_with(bind, 0, "").await
}

/// Binds an outbound UDP socket with `sockopt.mark` and `sockopt.interface`
/// applied before `bind`, where the kernel still lets them pick the route.
pub async fn bind_udp_with(
    bind: SocketAddr,
    mark: u32,
    device: &str,
) -> std::io::Result<UdpSocket> {
    #[cfg(not(target_os = "linux"))]
    if mark == 0 && device.is_empty() && !has_fd_protector() {
        return UdpSocket::bind(bind).await;
    }
    let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if has_fd_protector() {
            protect_raw_fd(socket.as_raw_fd())?;
        }
    }
    bind_device(SockRef::from(&socket), device)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if mark != 0 {
        tolerate(SockRef::from(&socket).set_mark(mark), "mark");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = mark;
    let _ = crate::udp_offload::configure_udp_socket(
        &socket,
        &crate::udp_offload::UdpOffloadConfig::gso_only(),
    );
    socket.set_nonblocking(true)?;
    socket.bind(&bind.into())?;
    UdpSocket::from_std(socket.into())
}

/// Binds a UDP socket used by an inbound listener (SOCKS UDP ASSOCIATE). The
/// outbound FD protector is not applied: this socket only carries datagrams
/// between the local application and the inbound relay.
pub fn bind_inbound_udp(
    bind: SocketAddr,
    options: &crate::config::SocketOptions,
) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP))?;
    if bind.is_ipv6() {
        tolerate(socket.set_only_v6(options.v6only), "v6only");
    }
    apply_udp_socket_options(&socket, options)?;
    let _ = crate::udp_offload::configure_udp_socket(
        &socket,
        &crate::udp_offload::UdpOffloadConfig::gso_only(),
    );
    socket.set_nonblocking(true)?;
    socket.bind(&bind.into())?;
    UdpSocket::from_std(socket.into())
}

/// Xray logs a socket option it cannot set (`failed to apply socket options`)
/// and keeps the connection; only `sockopt.interface` is a hard failure, since
/// traffic must not leave through another device.
pub fn tolerate(result: std::io::Result<()>, option: &str) {
    if let Err(error) = result {
        crate::log::warn(
            "transport/internet",
            &format!("failed to apply socket option {option}: {error}"),
        );
    }
}

/// Applies outbound-style socket options to a `socket2` socket before
/// `bind`/`connect`. `interface` is fatal; `mark` is warning-only.
pub fn apply_socket2_options(socket: &Socket, mark: u32, device: &str) -> std::io::Result<()> {
    bind_device(SockRef::from(socket), device)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if mark != 0 {
        tolerate(SockRef::from(socket).set_mark(mark), "mark");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = mark;
    Ok(())
}

/// Applies inbound `sockopt` to a TCP listener socket before `bind`.
pub fn apply_tcp_listener_options(
    socket: &Socket,
    options: &crate::config::SocketOptions,
) -> std::io::Result<()> {
    let mark = u32::try_from(options.mark).unwrap_or(0);
    apply_socket2_options(socket, mark, &options.interface)?;
    #[cfg(target_os = "linux")]
    if !options.tcp_congestion().is_empty() {
        tolerate(
            SockRef::from(socket).set_tcp_congestion(options.tcp_congestion().as_bytes()),
            "tcpCongestion",
        );
    }
    if !options.custom_sockopt.is_empty() {
        tolerate(options.apply_to_socket(socket), "customSockopt");
    }
    Ok(())
}

/// Applies inbound `sockopt` to a UDP socket before `bind`.
pub fn apply_udp_socket_options(
    socket: &Socket,
    options: &crate::config::SocketOptions,
) -> std::io::Result<()> {
    let mark = u32::try_from(options.mark).unwrap_or(0);
    apply_socket2_options(socket, mark, &options.interface)?;
    if !options.custom_sockopt.is_empty() {
        tolerate(options.apply_to_socket(socket), "customSockopt");
    }
    Ok(())
}

/// Longest interface name Linux accepts (`IFNAMSIZ` is 16 including the NUL).
pub const MAX_DEVICE_NAME: usize = 15;

/// Checks `sockopt.interface` when the config is compiled. Where the device
/// cannot be bound the outbound is refused rather than sent over the default
/// route, which would silently change the exit address.
pub fn check_device(name: &str) -> Result<()> {
    if name.is_empty() {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        ensure!(
            name.len() <= MAX_DEVICE_NAME
                && !name.bytes().any(|byte| byte == 0 || byte == b'/')
                && !name.chars().any(char::is_whitespace),
            "invalid sockopt.interface {name:?}"
        );
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    bail!("sockopt.interface is only supported on Linux and Android")
}

/// Pins a socket to a network device (`SO_BINDTODEVICE`); empty means no pin.
/// Failure is an error: the traffic must not leave through another interface.
pub fn bind_device(socket: SockRef<'_>, name: &str) -> std::io::Result<()> {
    if name.is_empty() {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        socket.bind_device(Some(name.as_bytes())).map_err(|error| {
            std::io::Error::new(error.kind(), format!("bind to interface {name}: {error}"))
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = socket;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "sockopt.interface is only supported on Linux and Android",
        ))
    }
}

/// Binds an outbound UDP socket pinned to `device` (empty: none).
pub async fn bind_udp_device(bind: SocketAddr, device: &str) -> std::io::Result<UdpSocket> {
    bind_udp_with(bind, 0, device).await
}

/// Applies `mark` and the bound interface to an already opened UDP socket,
/// such as a QUIC listener before the endpoint starts.
pub fn apply_socket_options(
    socket: &std::net::UdpSocket,
    mark: u32,
    device: &str,
) -> std::io::Result<()> {
    bind_device(SockRef::from(socket), device)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if mark != 0 {
        tolerate(SockRef::from(socket).set_mark(mark), "mark");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = mark;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn holds(self, address: &SocketAddr) -> bool {
        address.is_ipv4() == (self == Self::V4)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Strategy {
    /// Set at all: the core's DNS resolves the name.
    resolves: bool,
    /// Fail where no address fits, instead of dialling as if nothing was asked.
    force: bool,
    prefer: Option<Family>,
    fallback: Option<Family>,
}

impl Strategy {
    pub fn parse(name: &str) -> Result<Self> {
        use Family::{V4, V6};
        let name = name.to_ascii_lowercase();
        if matches!(name.as_str(), "" | "asis") {
            return Ok(Self::default());
        }
        let (force, rest) = if let Some(rest) = name.strip_prefix("forceip") {
            (true, rest)
        } else if let Some(rest) = name.strip_prefix("useip") {
            (false, rest)
        } else {
            bail!("unsupported domain strategy {name}");
        };
        let (prefer, fallback) = match rest {
            "" => (None, None),
            "v4" => (Some(V4), None),
            "v6" => (Some(V6), None),
            "v4v6" => (Some(V4), Some(V6)),
            "v6v4" => (Some(V6), Some(V4)),
            _ => bail!("unsupported domain strategy {name}"),
        };
        Ok(Self {
            resolves: true,
            force,
            prefer,
            fallback,
        })
    }

    pub fn resolves(self) -> bool {
        self.resolves
    }

    pub fn forces(self) -> bool {
        self.force
    }

    /// No IPv6 address would be used, so none need be asked for.
    pub fn ipv4_only(self) -> bool {
        self.prefer == Some(Family::V4) && self.fallback.is_none()
    }

    /// The addresses of a name that may be dialled.
    pub fn select(self, mut addresses: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
        let Some(prefer) = self.prefer else {
            ensure!(!addresses.is_empty(), "no address for the name");
            return Ok(addresses);
        };
        if addresses.iter().any(|address| prefer.holds(address)) {
            addresses.retain(|address| prefer.holds(address));
            return Ok(addresses);
        }
        if let Some(fallback) = self.fallback
            && addresses.iter().any(|address| fallback.holds(address))
        {
            addresses.retain(|address| fallback.holds(address));
            return Ok(addresses);
        }
        if !self.force && !addresses.is_empty() {
            return Ok(addresses);
        }
        bail!("no address of the family asked for")
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HappyEyeballs {
    #[serde(rename = "prioritizeIPv6")]
    pub prioritize_ipv6: bool,
    pub try_delay_ms: u64,
    pub interleave: u32,
    pub max_concurrent_try: u32,
}

impl Default for HappyEyeballs {
    fn default() -> Self {
        Self {
            prioritize_ipv6: false,
            try_delay_ms: 0,
            interleave: 1,
            max_concurrent_try: 4,
        }
    }
}

impl HappyEyeballs {
    fn races(&self) -> bool {
        self.try_delay_ms != 0 && self.max_concurrent_try != 0
    }

    /// RFC 8305's alternation, `interleave` addresses of one family at a time.
    fn order(&self, addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let has_v4 = addresses.iter().any(SocketAddr::is_ipv4);
        let has_v6 = addresses.iter().any(SocketAddr::is_ipv6);
        if !has_v4 || !has_v6 {
            return addresses.to_vec();
        }
        let mut ordered = Vec::with_capacity(addresses.len());
        let run = (self.interleave.max(1)) as usize;
        let first_is_v4 = !self.prioritize_ipv6;
        let mut i1 = 0usize;
        let mut i2 = 0usize;
        let n = addresses.len();
        loop {
            let mut pushed = false;
            let mut taken = 0;
            while i1 < n && taken < run {
                if addresses[i1].is_ipv4() == first_is_v4 {
                    ordered.push(addresses[i1]);
                    taken += 1;
                    pushed = true;
                }
                i1 += 1;
            }
            let mut taken = 0;
            while i2 < n && taken < run {
                if addresses[i2].is_ipv4() != first_is_v4 {
                    ordered.push(addresses[i2]);
                    taken += 1;
                    pushed = true;
                }
                i2 += 1;
            }
            if !pushed {
                return ordered;
            }
        }
    }
}

/// Options that only take effect when set before connecting, as Xray sets them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub max_segment: u32,
    pub user_timeout_ms: u64,
    pub congestion: String,
    pub bind: Option<std::net::IpAddr>,
    /// `sockopt.interface`: `SO_BINDTODEVICE` before the socket connects.
    pub device: String,
    /// `sockopt.mark`: set before the socket connects so policy routing sees it.
    pub mark: u32,
}

impl Options {
    fn is_default(&self) -> bool {
        self.max_segment == 0
            && self.user_timeout_ms == 0
            && self.congestion.is_empty()
            && self.bind.is_none()
            && self.device.is_empty()
            && self.mark == 0
    }
}

async fn dial(address: SocketAddr, options: &Options) -> std::io::Result<TcpStream> {
    if options.is_default() && !has_fd_protector() {
        return TcpStream::connect(address).await;
    }
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(unix)]
    if has_fd_protector() {
        use std::os::fd::AsRawFd;
        protect_raw_fd(socket.as_raw_fd())?;
    }
    // Before `bind`/`connect`, so the route lookup already sees the device
    // and the mark.
    bind_device(SockRef::from(&socket), &options.device)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if options.mark != 0 {
        tolerate(SockRef::from(&socket).set_mark(options.mark), "mark");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = options.mark;
    if let Some(source) = options.bind {
        socket.bind(SocketAddr::new(source, 0))?;
    }
    let raw = SockRef::from(&socket);
    #[cfg(unix)]
    if options.max_segment != 0 {
        raw.set_tcp_mss(options.max_segment)?;
    }
    #[cfg(not(unix))]
    let _ = raw;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if options.user_timeout_ms != 0 {
        raw.set_tcp_user_timeout(Some(Duration::from_millis(options.user_timeout_ms)))?;
    }
    #[cfg(target_os = "linux")]
    if !options.congestion.is_empty() {
        tolerate(
            raw.set_tcp_congestion(options.congestion.as_bytes()),
            "tcpCongestion",
        );
    }
    socket.connect(address).await
}

/// Upper bound for one connection attempt (Xray `system_dialer.go`: 16 s).
const DIAL_TIMEOUT: Duration = Duration::from_secs(16);

async fn dial_bounded(address: SocketAddr, options: &Options) -> std::io::Result<TcpStream> {
    dial_within(DIAL_TIMEOUT, address, options).await
}

async fn dial_within(
    limit: Duration,
    address: SocketAddr,
    options: &Options,
) -> std::io::Result<TcpStream> {
    tokio::time::timeout(limit, dial(address, options))
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

/// Share of the remaining dial budget for the next of `remaining` addresses
/// (Go `net.Dialer`: each address gets `left / remaining`, so a silent first
/// address cannot eat the whole budget).
fn attempt_budget(left: Duration, remaining: usize) -> Duration {
    left / u32::try_from(remaining.max(1)).unwrap_or(u32::MAX)
}

/// A TCP connection to one of `addresses`, raced where `happy` asks for it and
/// tried in turn otherwise.
pub async fn connect(
    addresses: &[SocketAddr],
    happy: Option<HappyEyeballs>,
    options: &Options,
) -> Result<TcpStream> {
    let Some(happy) = happy.filter(|happy| happy.races() && addresses.len() > 1) else {
        match addresses {
            [] => bail!("no address to dial"),
            [address] => {
                return dial_within(DIAL_TIMEOUT, *address, options)
                    .await
                    .map_err(Into::into);
            }
            _ => {}
        }
        let mut failure = None;
        let deadline = tokio::time::Instant::now() + DIAL_TIMEOUT;
        for (index, &address) in addresses.iter().enumerate() {
            let left = if index == 0 {
                DIAL_TIMEOUT
            } else {
                deadline.saturating_duration_since(tokio::time::Instant::now())
            };
            let share = attempt_budget(left, addresses.len() - index);
            match dial_within(share, address, options).await {
                Ok(stream) => return Ok(stream),
                Err(error) => failure = Some(error),
            }
        }
        return match failure {
            Some(error) => Err(error.into()),
            None => bail!("no address to dial"),
        };
    };
    let mut left = happy.order(addresses).into_iter();
    let delay = Duration::from_millis(happy.try_delay_ms);
    let mut tries = FuturesUnordered::new();
    let mut failure = None;
    loop {
        if tries.len() < happy.max_concurrent_try as usize
            && let Some(address) = left.next()
        {
            tries.push(dial_bounded(address, options));
        }
        let more = left.len() != 0 && tries.len() < happy.max_concurrent_try as usize;
        tokio::select! {
            done = tries.next() => match done {
                Some(Ok(stream)) => return Ok(stream),
                Some(Err(error)) => failure = Some(error),
                None => match failure.take() {
                    Some(error) => return Err(error.into()),
                    None => bail!("no address to dial"),
                },
            },
            () = tokio::time::sleep(delay), if more => {}
        }
    }
}

/// `domainStrategy` written in a configuration.
impl<'de> Deserialize<'de> for Strategy {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(input)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses(list: &[&str]) -> Vec<SocketAddr> {
        list.iter()
            .map(|ip| SocketAddr::new(ip.parse().unwrap(), 443))
            .collect()
    }

    #[test]
    fn strategies_choose_families_as_xray() {
        let both = addresses(&["::1", "127.0.0.1"]);
        let four = addresses(&["127.0.0.1"]);
        let six = addresses(&["::1"]);
        let select = |name: &str, from: &[SocketAddr]| {
            Strategy::parse(name).unwrap().select(from.to_vec()).ok()
        };
        assert_eq!(select("UseIP", &both), Some(both.clone()));
        assert_eq!(select("ForceIPv6", &both), Some(six.clone()));
        assert_eq!(select("ForceIPv6", &four), None);
        assert_eq!(select("useipv6", &four), Some(four.clone()));
        assert_eq!(select("ForceIPv6v4", &four), Some(four.clone()));
        assert_eq!(select("ForceIPv4v6", &both), Some(four.clone()));
        assert!(!Strategy::parse("AsIs").unwrap().resolves());
        assert!(Strategy::parse("UseIPv4").unwrap().ipv4_only());
        assert!(!Strategy::parse("UseIPv4v6").unwrap().ipv4_only());
        assert!(Strategy::parse("ForceIPv5").is_err());
    }

    #[test]
    fn families_alternate_by_interleave() {
        let from = addresses(&["10.0.0.1", "10.0.0.2", "10.0.0.3", "fd00::1", "fd00::2"]);
        let order = |prioritize_ipv6, interleave| {
            let happy = HappyEyeballs {
                prioritize_ipv6,
                interleave,
                ..Default::default()
            };
            happy
                .order(&from)
                .iter()
                .map(|address| address.ip().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(
            order(false, 1),
            "10.0.0.1 fd00::1 10.0.0.2 fd00::2 10.0.0.3"
        );
        assert_eq!(order(true, 2), "fd00::1 fd00::2 10.0.0.1 10.0.0.2 10.0.0.3");
    }

    #[tokio::test]
    async fn a_race_gets_past_a_refusing_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        // A port just released refuses connections.
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let happy = HappyEyeballs {
            // Long enough that only the refusal can have moved it on.
            try_delay_ms: 60_000,
            ..Default::default()
        };
        let raced = tokio::time::timeout(
            Duration::from_secs(2),
            connect(&[dead, live], Some(happy), &Options::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(raced.peer_addr().unwrap(), live);
    }

    #[test]
    fn each_address_gets_a_share_of_the_dial_budget() {
        assert_eq!(
            attempt_budget(Duration::from_secs(16), 4),
            Duration::from_secs(4)
        );
        assert_eq!(
            attempt_budget(Duration::from_secs(16), 1),
            Duration::from_secs(16)
        );
        assert_eq!(
            attempt_budget(Duration::from_secs(16), 0),
            Duration::from_secs(16)
        );
    }

    // As Xray (`failed to apply socket options` is logged, the connection goes
    // on): a mark or congestion control the host refuses must not fail dialing.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unusable_mark_or_congestion_control_does_not_fail_the_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let options = Options {
            congestion: "no-such-algorithm".into(),
            ..Options::default()
        };
        connect(&[address], None, &options).await.unwrap();
        // 0xffff_fffe needs CAP_NET_ADMIN; unprivileged runs hit the tolerated path.
        bind_udp_with("127.0.0.1:0".parse().unwrap(), 0xffff_fffe, "")
            .await
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unusable_interface_still_fails_the_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let options = Options {
            device: "nonexist0".into(),
            ..Options::default()
        };
        assert!(
            connect(&[listener.local_addr().unwrap()], None, &options)
                .await
                .is_err()
        );
        assert!(
            bind_udp_with("127.0.0.1:0".parse().unwrap(), 0, "nonexist0")
                .await
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn inbound_udp_socket_options_fail_on_an_unusable_interface() {
        let mut options = crate::config::SocketOptions::default();
        options.interface = "nonexist0".into();
        assert!(
            bind_inbound_udp("127.0.0.1:0".parse().unwrap(), &options).is_err(),
            "an unknown interface must fail before bind"
        );
        assert!(bind_inbound_udp("127.0.0.1:0".parse().unwrap(), &Default::default()).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_listener_options_apply_interface_and_tolerate_mark() {
        let socket = Socket::new(
            Domain::for_address("127.0.0.1:0".parse().unwrap()),
            Type::STREAM,
            Some(Protocol::TCP),
        )
        .unwrap();
        let mut options = crate::config::SocketOptions::default();
        options.interface = "lo".into();
        options.mark = 1;
        apply_tcp_listener_options(&socket, &options).unwrap();
        socket
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
    }
}
