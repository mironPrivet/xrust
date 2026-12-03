//! Which of a name's addresses an outbound may dial, and in what order: Xray's
//! `domainStrategy` and `happyEyeballs`.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Deserializer};
use socket2::SockRef;
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinSet;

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
    pub fn select(self, addresses: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
        let Some(prefer) = self.prefer else {
            ensure!(!addresses.is_empty(), "no address for the name");
            return Ok(addresses);
        };
        let of = |family: Family| {
            addresses
                .iter()
                .copied()
                .filter(|address| family.holds(address))
                .collect::<Vec<_>>()
        };
        let mut chosen = of(prefer);
        if chosen.is_empty() {
            chosen = self.fallback.map(of).unwrap_or_default();
        }
        if chosen.is_empty() && !self.force {
            chosen = addresses;
        }
        ensure!(!chosen.is_empty(), "no address of the family asked for");
        Ok(chosen)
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
        let (v4, v6): (Vec<SocketAddr>, Vec<SocketAddr>) =
            addresses.iter().partition(|address| address.is_ipv4());
        if v4.is_empty() || v6.is_empty() {
            return addresses.to_vec();
        }
        let (first, second) = if self.prioritize_ipv6 {
            (v6, v4)
        } else {
            (v4, v6)
        };
        let run = (self.interleave.max(1)) as usize;
        let (mut first, mut second) = (first.chunks(run), second.chunks(run));
        let mut ordered = Vec::with_capacity(addresses.len());
        loop {
            let (a, b) = (first.next(), second.next());
            if a.is_none() && b.is_none() {
                return ordered;
            }
            ordered.extend(a.into_iter().chain(b).flatten());
        }
    }
}

/// Options that only take effect when set before connecting, as Xray sets them.
#[derive(Clone, Default)]
pub struct Options {
    pub max_segment: u32,
    pub user_timeout_ms: u64,
    pub congestion: String,
    pub bind: Option<std::net::IpAddr>,
}

impl Options {
    fn is_default(&self) -> bool {
        self.max_segment == 0
            && self.user_timeout_ms == 0
            && self.congestion.is_empty()
            && self.bind.is_none()
    }
}

async fn dial(address: SocketAddr, options: Options) -> std::io::Result<TcpStream> {
    if options.is_default() {
        return TcpStream::connect(address).await;
    }
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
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
        raw.set_tcp_congestion(options.congestion.as_bytes())?;
    }
    socket.connect(address).await
}

/// A TCP connection to one of `addresses`, raced where `happy` asks for it and
/// tried in turn otherwise.
pub async fn connect(
    addresses: &[SocketAddr],
    happy: Option<HappyEyeballs>,
    options: &Options,
) -> Result<TcpStream> {
    let Some(happy) = happy.filter(|happy| happy.races() && addresses.len() > 1) else {
        let mut failure = None;
        for &address in addresses {
            match dial(address, options.clone()).await {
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
    let mut tries = JoinSet::new();
    let mut failure = None;
    loop {
        if tries.len() < happy.max_concurrent_try as usize {
            if let Some(address) = left.next() {
                tries.spawn(dial(address, options.clone()));
            }
        }
        let more = left.len() != 0 && tries.len() < happy.max_concurrent_try as usize;
        tokio::select! {
            done = tries.join_next() => match done {
                Some(done) => match done? {
                    // Dropping the set cancels the other attempts.
                    Ok(stream) => return Ok(stream),
                    Err(error) => failure = Some(error),
                },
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
}
