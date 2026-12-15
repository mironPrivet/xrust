//! Xray `finalmask.quicParams`, `finalmask.udp[type=udphop]` and mask-list
//! validation, as pure data: parsing from `serde_json::Value`, the checks of
//! Xray's `infra/conf/transport_finalmask.go` and the defaults its transports
//! apply. No I/O, no randomness (callers pass random values in).
//!
//! Source of truth: `QuicParamsConfig.Build`, `Bandwidth.Bps`, `UDPHop.Build`,
//! `PortList`/`Int32Range` and the `tcpmaskLoader`/`udpmaskLoader` tables, plus
//! `finalmask.go` (`HandleDial`/`HandleListen` position rules).
//!
//! How Go's JSON decoding is matched (`from_value`): object keys match
//! case-insensitively, `null` is a no-op, unknown keys are ignored. That last
//! point means Go silently drops a typo, and also drops `quicParams.udpHop`
//! (documented, but not a field of Go's `QuicParamsConfig` in the reference
//! tree). `from_value_strict` rejects unknown keys instead.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use serde_json::{Map, Value};

/// Which end of a connection a mask list is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// An outbound (dialing) side.
    Client,
    /// An inbound (listening) side.
    Server,
}

// ---------------------------------------------------------------------------
// JSON helpers (Go `encoding/json` behaviour)
// ---------------------------------------------------------------------------

/// Objects as Go decodes them into a struct: keys folded onto `known`
/// (exact first, then ASCII case-insensitive), `null` values dropped.
/// Returns the known fields and the keys that matched none.
fn object_fields<'a>(
    value: &'a Value,
    what: &str,
    known: &[&'static str],
) -> Result<(BTreeMap<&'static str, &'a Value>, Vec<&'a str>), String> {
    let map: Option<&Map<String, Value>> = match value {
        Value::Null => None,
        Value::Object(map) => Some(map),
        _ => return Err(format!("{what} must be an object")),
    };
    let mut fields = BTreeMap::new();
    let mut unknown = Vec::new();
    for (key, v) in map.into_iter().flatten() {
        let name = known
            .iter()
            .find(|k| **k == key)
            .or_else(|| known.iter().find(|k| k.eq_ignore_ascii_case(key)));
        match name {
            Some(name) => {
                if !v.is_null() {
                    fields.insert(*name, v);
                }
            }
            None => unknown.push(key.as_str()),
        }
    }
    Ok((fields, unknown))
}

fn reject_unknown(what: &str, strict: bool, unknown: &[&str]) -> Result<(), String> {
    match unknown.first() {
        Some(key) if strict => Err(format!("unknown field {key:?} in {what}")),
        _ => Ok(()),
    }
}

type Fields<'a> = BTreeMap<&'static str, &'a Value>;

fn field_bool(fields: &Fields<'_>, name: &str) -> Result<bool, String> {
    match fields.get(name) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{name} must be a boolean")),
    }
}

fn field_u64(fields: &Fields<'_>, name: &str) -> Result<u64, String> {
    match fields.get(name) {
        None => Ok(0),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("{name} must be a non-negative integer")),
        Some(_) => Err(format!("{name} must be a non-negative integer")),
    }
}

fn field_i64(fields: &Fields<'_>, name: &str) -> Result<i64, String> {
    match fields.get(name) {
        None => Ok(0),
        Some(Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| format!("{name} must be an integer")),
        Some(_) => Err(format!("{name} must be an integer")),
    }
}

fn field_string<'a>(fields: &Fields<'a>, name: &str) -> Result<&'a str, String> {
    match fields.get(name) {
        None => Ok(""),
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(format!("{name} must be a string")),
    }
}

/// Go's `strconv.ParseUint(s, 10, 32)`: digits only, no sign, no spaces.
fn parse_uint32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Go's `strconv.Atoi` (decimal, optional sign, no spaces), narrowed to i32.
fn atoi32(s: &str) -> Option<i32> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

// ---------------------------------------------------------------------------
// Int32Range
// ---------------------------------------------------------------------------

/// Xray's `Int32Range` as `(from, to)` with `from <= to` (Go's `.From`/`.To`):
/// a JSON integer, or a string `"5"`, `"5-10"`, `"-3-7"`, `""` (= 0).
pub fn parse_int32_range(value: &Value) -> Result<(i32, i32), String> {
    let bad = || "invalid integer range, expected a string like \"1-2\" or an integer".to_string();
    let (left, right) = match value {
        Value::Null => (0, 0),
        Value::Number(n) => {
            let n = n
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(bad)?;
            (n, n)
        }
        Value::String(s) => parse_range_string(s).ok_or_else(bad)?,
        _ => return Err(bad()),
    };
    Ok((left.min(right), left.max(right)))
}

/// Go's `ParseRangeString`: `"114"`, `"114-514"`, `"-114-514"`, `"-1919--810"`, `""`.
fn parse_range_string(s: &str) -> Option<(i32, i32)> {
    if let Some(n) = atoi32(s) {
        return Some((n, n));
    }
    if s.is_empty() {
        return Some((0, 0));
    }
    let (a, b) = if let Some(rest) = s.strip_prefix('-') {
        // Split at the second dash; fewer than two dashes is one token.
        let at = rest.find('-')? + 1;
        (&s[..at], &s[at + 1..])
    } else {
        s.split_once('-')?
    };
    Some((atoi32(a)?, atoi32(b)?))
}

// ---------------------------------------------------------------------------
// Bandwidth
// ---------------------------------------------------------------------------

/// Xray's `Bandwidth`: `"1000000"`, `"100kb"`, `"20 mb"`, `"100 mbps"`, `"1g"`,
/// `"1 tbps"`; case-insensitive, spaces around the unit allowed, no unit = bps.
///
/// Units are decimal (k = 1000, m = 10^6, g = 10^9, t = 10^12) and the number
/// is **bits** per second, but [`Bandwidth::bps`] returns **bytes** per second
/// (`bits / 8`, truncated), exactly like Go's `Bandwidth.Bps()` whatever its
/// name says. `100 mbps` is 12_500_000. Go's quicParams checks (>= 65536) apply
/// to that byte rate, so the smallest non-zero setting is 524288 bits/s,
/// not the 65535 bps the documentation states.
///
/// Go declares `Bandwidth` as a string, so a JSON number fails there; this
/// parser also takes a non-negative JSON number (read as a bare bps count).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bandwidth(pub String);

impl Bandwidth {
    /// Reads a JSON string or number (`null` is empty).
    pub fn from_value(value: &Value) -> Result<Self, String> {
        match value {
            Value::Null => Ok(Self::default()),
            Value::String(s) => Ok(Self(s.clone())),
            Value::Number(n) if n.as_u64().is_some() || n.as_f64().is_some_and(|f| f >= 0.0) => {
                Ok(Self(n.to_string()))
            }
            _ => Err("bandwidth must be a string or a non-negative number".into()),
        }
    }

    /// Go's `Bps()`: bytes per second, 0 for an empty string.
    pub fn bps(&self) -> Result<u64, String> {
        parse_bandwidth(&self.0)
    }

    /// Same as [`Bandwidth::bps`], under a name that says what it is.
    pub fn bytes_per_second(&self) -> Result<u64, String> {
        self.bps()
    }
}

/// Go's `Bandwidth.Bps()` on a string. See [`Bandwidth`].
pub fn parse_bandwidth(text: &str) -> Result<u64, String> {
    let s = text.trim().to_lowercase();
    if s.is_empty() {
        return Ok(0);
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (number, unit) = (&s[..split], s[split..].trim());
    let value: f64 = number
        .parse()
        .map_err(|_| format!("invalid bandwidth number {number:?}"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("bandwidth number out of range: {number:?}"));
    }
    let multiplier: u64 = match unit {
        "" | "b" | "bps" => 1,
        "k" | "kb" | "kbps" => 1_000,
        "m" | "mb" | "mbps" => 1_000_000,
        "g" | "gb" | "gbps" => 1_000_000_000,
        "t" | "tb" | "tbps" => 1_000_000_000_000,
        _ => return Err(format!("unsupported unit: {unit}")),
    };
    // Go divides the bit rate by 8 into a u64. A float-to-int cast would
    // saturate on overflow (2^64 and +inf both become u64::MAX); refuse any
    // non-finite product or byte rate outside 0..2^64 instead.
    let bits_per_second = value * multiplier as f64;
    if !bits_per_second.is_finite() {
        return Err(format!("bandwidth out of range: {text:?}"));
    }
    let bytes_per_second = bits_per_second / 8.0;
    if !bytes_per_second.is_finite() || bytes_per_second >= u64::MAX as f64 {
        return Err(format!("bandwidth out of range: {text:?}"));
    }
    Ok(bytes_per_second as u64)
}

// ---------------------------------------------------------------------------
// PortList
// ---------------------------------------------------------------------------

/// Xray's `PortList`: `1234`, `"1234"`, `"1145-1919"`, `"11,13,15-17"`.
///
/// Differences from Go, all stricter: a range must have `from <= to` (Go keeps
/// an inverted range in a list and then expands it to nothing), port 0 is
/// refused, a numeric port above 65535 is refused (Go lets it through), and
/// `env:` names are refused (no environment here). The JSON number 0 and an
/// empty string give an empty list, as in Go.
/// Maximum number of ports a `PortList` may expand to, counting overlapping
/// ranges more than once exactly like [`PortList::len`]. A list beyond this
/// is refused at parse time instead of producing a huge `Vec<u16>` later.
pub const MAX_EXPANDED_PORTS: u64 = u16::MAX as u64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortList {
    /// Inclusive `(from, to)` ranges in the order written.
    pub ranges: Vec<(u16, u16)>,
}

impl PortList {
    pub fn from_value(value: &Value) -> Result<Self, String> {
        match value {
            Value::Null => Ok(Self::default()),
            Value::String(s) => Self::parse(s),
            Value::Number(n) => match n.as_u64() {
                Some(0) => Ok(Self::default()),
                Some(p) => Ok(Self {
                    ranges: vec![(port(p, &n.to_string())?, port(p, &n.to_string())?)],
                }),
                None => Err(format!("invalid port: {n}")),
            },
            _ => Err(format!("invalid port: {value}")),
        }
    }

    /// `"1234"`, `"1145-1919"`, `"11,13,15-17"`; empty pieces are skipped.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut ranges = Vec::new();
        let mut total: u64 = 0;
        for piece in text.split(',') {
            let piece = piece.trim();
            if piece.is_empty() {
                continue;
            }
            if piece.contains("env:") {
                return Err(format!(
                    "invalid port range: {piece} (env: is not supported)"
                ));
            }
            let range = match piece.split_once('-') {
                Some((a, b)) => {
                    let one = |s: &str| {
                        parse_uint32(s)
                            .ok_or_else(|| format!("invalid port range: {piece}"))
                            .and_then(|n| port(u64::from(n), piece))
                    };
                    let (from, to) = (one(a)?, one(b)?);
                    if from > to {
                        return Err(format!("invalid port range {from} -> {to}"));
                    }
                    (from, to)
                }
                None => {
                    // Go reads a lone port as a JSON integer: no leading zeros.
                    let p = parse_uint32(piece)
                        .filter(|_| piece == "0" || !piece.starts_with('0'))
                        .ok_or_else(|| format!("invalid port: {piece}"))?;
                    let p = port(u64::from(p), piece)?;
                    (p, p)
                }
            };
            let count = u64::from(range.1) - u64::from(range.0) + 1;
            total = total.checked_add(count).ok_or_else(|| {
                format!("port list exceeds maximum of {MAX_EXPANDED_PORTS} expanded ports")
            })?;
            if total > MAX_EXPANDED_PORTS {
                return Err(format!(
                    "port list expands to {total} ports; maximum is {MAX_EXPANDED_PORTS}"
                ));
            }
            ranges.push(range);
        }
        Ok(Self { ranges })
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Number of ports, counting overlaps twice (what Go's expanded list has).
    pub fn len(&self) -> u64 {
        self.ranges.iter().fold(0u64, |total, (a, b)| {
            total.saturating_add(u64::from(*b) - u64::from(*a) + 1)
        })
    }

    /// Every port in order, like Go's `PortList.Ports()`.
    ///
    /// Parsed lists are bounded by [`MAX_EXPANDED_PORTS`]. A manually built
    /// `PortList` over that limit panics here rather than attempting the
    /// allocation; [`PortList::pick`] and [`PortList::contains`] never expand.
    pub fn ports(&self) -> Vec<u16> {
        let total = self.len();
        assert!(
            total <= MAX_EXPANDED_PORTS,
            "port list of {total} entries exceeds maximum of {MAX_EXPANDED_PORTS}"
        );
        let mut out = Vec::with_capacity(total as usize);
        for &(from, to) in &self.ranges {
            out.extend(from..=to);
        }
        out
    }

    /// The `rng % len()`-th port of [`PortList::ports`], without expanding it;
    /// `None` for an empty list.
    pub fn pick(&self, rng: u64) -> Option<u16> {
        let total = self.len();
        if total == 0 {
            return None;
        }
        let mut index = rng % total;
        for &(a, b) in &self.ranges {
            let size = u64::from(b) - u64::from(a) + 1;
            if index < size {
                return Some(a + index as u16);
            }
            index -= size;
        }
        None
    }

    pub fn contains(&self, p: u16) -> bool {
        self.ranges.iter().any(|&(a, b)| a <= p && p <= b)
    }
}

impl fmt::Display for PortList {
    /// Go's `PortList.String()`: `"11,13,15-17"`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (a, b)) in self.ranges.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            if a == b {
                write!(f, "{a}")?;
            } else {
                write!(f, "{a}-{b}")?;
            }
        }
        Ok(())
    }
}

fn port(n: u64, text: &str) -> Result<u16, String> {
    match u16::try_from(n) {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(format!("invalid port: {text}")),
    }
}

// ---------------------------------------------------------------------------
// quicParams
// ---------------------------------------------------------------------------

/// `quicParams.congestion` (lower-cased, as Go does; `""` is [`None`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Congestion {
    Reno,
    Bbr,
    /// Rate negotiated with the peer (Hysteria `Hysteria-CC-RX`), BBR when
    /// there is none; see [`QuicParams::negotiate_brutal`].
    Brutal,
    /// Always `brutalUp`, no negotiation.
    ForceBrutal,
}

impl Congestion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reno => "reno",
            Self::Bbr => "bbr",
            Self::Brutal => "brutal",
            Self::ForceBrutal => "force-brutal",
        }
    }
}

/// `quicParams.bbrProfile` (`""` is [`BbrProfile::Standard`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BbrProfile {
    Conservative,
    #[default]
    Standard,
    Aggressive,
}

impl BbrProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Conservative => "conservative",
            Self::Standard => "standard",
            Self::Aggressive => "aggressive",
        }
    }
}

/// The QUIC transports that read `quicParams`, which decide its defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicTransport {
    /// Hysteria 2: default congestion `brutal`.
    Hysteria,
    /// XHTTP over HTTP/3 (`splithttp`): default `bbr`, `brutal` refused.
    XhttpH3,
    /// MASQUE over HTTP/3: default `bbr`, `brutal` runs as `bbr`.
    Masque,
}

/// `quicParams.udpHop` (documented by Xray; the reference tree's
/// `QuicParamsConfig` has no such field, see the module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicUdpHop {
    pub ports: PortList,
    /// Seconds, at least 5, 30 when not given.
    pub interval_secs: u64,
}

/// Xray's `finalmask.quicParams`, validated like `QuicParamsConfig.Build`.
///
/// `brutal_up` / `brutal_down` are **bytes** per second (see [`Bandwidth`]).
/// Zero means "not set" everywhere; `max_idle_timeout` and
/// `keep_alive_period` are seconds as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicParams {
    pub congestion: Option<Congestion>,
    pub bbr_profile: BbrProfile,
    pub debug: bool,
    pub brutal_up: u64,
    pub brutal_down: u64,
    pub brutal_disable_loss_compensation: bool,
    pub udp_hop: Option<QuicUdpHop>,
    pub init_stream_receive_window: u64,
    pub max_stream_receive_window: u64,
    pub init_connection_receive_window: u64,
    pub max_connection_receive_window: u64,
    pub max_idle_timeout: u64,
    pub keep_alive_period: u64,
    pub disable_path_mtu_discovery: bool,
    pub disable_chrome_parrot: bool,
    pub disable_gso: bool,
    pub max_incoming_streams: u64,
    pub disable_stateless_reset: bool,
}

impl Default for QuicParams {
    fn default() -> Self {
        Self {
            congestion: None,
            bbr_profile: BbrProfile::Standard,
            debug: false,
            brutal_up: 0,
            brutal_down: 0,
            brutal_disable_loss_compensation: false,
            udp_hop: None,
            init_stream_receive_window: 0,
            max_stream_receive_window: 0,
            init_connection_receive_window: 0,
            max_connection_receive_window: 0,
            max_idle_timeout: 0,
            keep_alive_period: 0,
            disable_path_mtu_discovery: false,
            disable_chrome_parrot: false,
            disable_gso: false,
            max_incoming_streams: 0,
            disable_stateless_reset: false,
        }
    }
}

const QUIC_KEYS: &[&str] = &[
    "congestion",
    "debug",
    "bbrProfile",
    "brutalUp",
    "brutalDown",
    "brutalDisableLossCompensation",
    "udpHop",
    "initStreamReceiveWindow",
    "maxStreamReceiveWindow",
    "initConnectionReceiveWindow",
    "maxConnectionReceiveWindow",
    "maxIdleTimeout",
    "keepAlivePeriod",
    "disablePathMTUDiscovery",
    "disableChromeParrot",
    "disableGSO",
    "maxIncomingStreams",
    "disableStatelessReset",
];

/// Resolved values for one transport and role, as the Go transport code
/// applies them (see [`QuicParams::resolve`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicResolved {
    pub congestion: Congestion,
    pub bbr_profile: BbrProfile,
    pub debug: bool,
    pub brutal_up: u64,
    pub brutal_down: u64,
    pub brutal_disable_loss_compensation: bool,
    pub init_stream_receive_window: u64,
    pub max_stream_receive_window: u64,
    pub init_connection_receive_window: u64,
    pub max_connection_receive_window: u64,
    pub max_idle_timeout_secs: u64,
    /// `None`: no keep-alive.
    pub keep_alive_secs: Option<u64>,
    /// quic-go semantics already applied: `-1` is "none", never 0.
    pub max_incoming_streams: i64,
    /// Browser-shaped ClientHello and transport parameters; quic-go then
    /// pins the idle timeout, initial windows and stream limit to Chrome's.
    pub chrome_parrot: bool,
    pub disable_path_mtu_discovery: bool,
    pub disable_gso: bool,
    pub disable_stateless_reset: bool,
}

/// Chrome's values, which quic-go's `populateConfig` forces when
/// `ChromeParrot` is on.
const CHROME_INIT_STREAM: u64 = 6_291_456;
const CHROME_INIT_CONN: u64 = 15_728_640;
const CHROME_IDLE_SECS: u64 = 30;
const CHROME_STREAMS: i64 = 100;
/// `net.QuicgoH3KeepAlivePeriod`.
pub const QUICGO_H3_KEEP_ALIVE_SECS: u64 = 10;
/// `net.ConnIdleTimeout`, the XHTTP/3 client's idle timeout when unset.
pub const CONN_IDLE_TIMEOUT_SECS: u64 = 300;

fn nz(value: u64, default: u64) -> u64 {
    if value == 0 {
        default
    } else {
        value
    }
}

impl QuicParams {
    /// Reads `quicParams` the way Go decodes and builds it: keys match
    /// case-insensitively, `null` is "all defaults", **unknown keys are
    /// ignored** (Go's `encoding/json` does that), then `Build`'s checks run in
    /// Go's order with Go's messages.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        Self::parse(value, false)
    }

    /// Like [`QuicParams::from_value`] but an unknown key is an error, which
    /// catches typos Go would swallow. xrust's earlier `quic::Params` did this.
    pub fn from_value_strict(value: &Value) -> Result<Self, String> {
        Self::parse(value, true)
    }

    /// The keys of `value` that are not `quicParams` fields (what
    /// [`QuicParams::from_value`] drops silently), for a warning.
    pub fn unknown_fields(value: &Value) -> Vec<String> {
        match object_fields(value, "quicParams", QUIC_KEYS) {
            Ok((_, unknown)) => unknown.into_iter().map(str::to_owned).collect(),
            Err(_) => Vec::new(),
        }
    }

    fn parse(value: &Value, strict: bool) -> Result<Self, String> {
        let (f, unknown) = object_fields(value, "quicParams", QUIC_KEYS)?;
        reject_unknown("quicParams", strict, &unknown)?;

        // Decoding (Go's json.Unmarshal) comes first, Build after.
        let congestion_text = field_string(&f, "congestion")?.to_lowercase();
        let debug = field_bool(&f, "debug")?;
        let profile_text = field_string(&f, "bbrProfile")?.to_lowercase();
        let bandwidth = |name: &str| match f.get(name) {
            None => Ok(Bandwidth::default()),
            Some(v) => Bandwidth::from_value(v).map_err(|e| format!("{name}: {e}")),
        };
        let (up_raw, down_raw) = (bandwidth("brutalUp")?, bandwidth("brutalDown")?);
        let loss = field_bool(&f, "brutalDisableLossCompensation")?;
        let init_stream = field_u64(&f, "initStreamReceiveWindow")?;
        let max_stream = field_u64(&f, "maxStreamReceiveWindow")?;
        let init_conn = field_u64(&f, "initConnectionReceiveWindow")?;
        let max_conn = field_u64(&f, "maxConnectionReceiveWindow")?;
        let idle = field_i64(&f, "maxIdleTimeout")?;
        let keep_alive = field_i64(&f, "keepAlivePeriod")?;
        let no_pmtud = field_bool(&f, "disablePathMTUDiscovery")?;
        let no_chrome = field_bool(&f, "disableChromeParrot")?;
        let no_gso = field_bool(&f, "disableGSO")?;
        let streams = field_i64(&f, "maxIncomingStreams")?;
        let no_reset = field_bool(&f, "disableStatelessReset")?;
        let udp_hop = match f.get("udpHop") {
            None => None,
            Some(v) => Some(QuicUdpHop::from_value(v, strict)?),
        };

        // QuicParamsConfig.Build, in order.
        let bbr_profile = match profile_text.as_str() {
            "" | "standard" => BbrProfile::Standard,
            "conservative" => BbrProfile::Conservative,
            "aggressive" => BbrProfile::Aggressive,
            _ => return Err("unknown bbr profile".into()),
        };
        let up = up_raw.bps()?;
        let down = down_raw.bps()?;
        if up > 0 && up < 65536 {
            return Err("BrutalUp must be at least 65536 bytes per second".into());
        }
        if down > 0 && down < 65536 {
            return Err("BrutalDown must be at least 65536 bytes per second".into());
        }
        let congestion = match congestion_text.as_str() {
            "" => None,
            "brutal" => Some(Congestion::Brutal),
            "reno" => Some(Congestion::Reno),
            "bbr" => Some(Congestion::Bbr),
            "force-brutal" => {
                if up == 0 {
                    return Err("force-brutal requires up".into());
                }
                Some(Congestion::ForceBrutal)
            }
            other => {
                return Err(format!(
                    "unknown congestion control: {other}, valid values: reno, bbr, brutal, force-brutal"
                ))
            }
        };
        for (name, window) in [
            ("InitStreamReceiveWindow", init_stream),
            ("MaxStreamReceiveWindow", max_stream),
            ("InitConnectionReceiveWindow", init_conn),
            ("MaxConnectionReceiveWindow", max_conn),
        ] {
            if window > 0 && window < 16384 {
                return Err(format!("{name} must be at least 16384"));
            }
        }
        if idle != 0 && !(4..=120).contains(&idle) {
            return Err("MaxIdleTimeout must be between 4 and 120".into());
        }
        if keep_alive != 0 && !(2..=60).contains(&keep_alive) {
            return Err("KeepAlivePeriod must be between 2 and 60".into());
        }
        if streams != 0 && streams < 8 {
            return Err("MaxIncomingStreams must be at least 8".into());
        }

        Ok(Self {
            congestion,
            bbr_profile,
            debug,
            brutal_up: up,
            brutal_down: down,
            brutal_disable_loss_compensation: loss,
            udp_hop,
            init_stream_receive_window: init_stream,
            max_stream_receive_window: max_stream,
            init_connection_receive_window: init_conn,
            max_connection_receive_window: max_conn,
            max_idle_timeout: idle as u64,
            keep_alive_period: keep_alive as u64,
            disable_path_mtu_discovery: no_pmtud,
            disable_chrome_parrot: no_chrome,
            disable_gso: no_gso,
            max_incoming_streams: streams as u64,
            disable_stateless_reset: no_reset,
        })
    }

    /// The congestion control `transport` runs for these params: the default
    /// when unset (Hysteria `brutal`, others `bbr`), and the transport's own
    /// rules for the rest. Errors where Go refuses at config or dial time:
    /// `brutal` over XHTTP/3 ("use force-brutal, bbr or reno"); `brutal` over
    /// MASQUE is accepted and runs as BBR.
    pub fn congestion_for(&self, transport: QuicTransport) -> Result<Congestion, String> {
        Ok(match (transport, self.congestion) {
            (QuicTransport::Hysteria, None) => Congestion::Brutal,
            (_, None) => Congestion::Bbr,
            (QuicTransport::XhttpH3, Some(Congestion::Brutal)) => {
                return Err(
                    r#"XHTTP: "brutal" is for Hysteria, use "force-brutal", "bbr" or "reno""#
                        .into(),
                )
            }
            (QuicTransport::Masque, Some(Congestion::Brutal)) => Congestion::Bbr,
            (_, Some(c)) => c,
        })
    }

    /// Hysteria's brutal negotiation for congestion `brutal` (or unset):
    /// the rate in bytes per second, or `None` for BBR.
    ///
    /// Client (`Client`): `brutalUp`, 0 means BBR, capped by the server's
    /// `Hysteria-CC-RX` when that is non-zero. Server: the client's rate,
    /// 0 means BBR, capped by the server's own `brutalUp` when non-zero.
    pub fn negotiate_brutal(&self, role: Role, remote_rx: u64) -> Option<u64> {
        let rate = match role {
            Role::Client => match (self.brutal_up, remote_rx) {
                (0, _) => return None,
                (up, 0) => up,
                (up, rx) => up.min(rx),
            },
            Role::Server => match (remote_rx, self.brutal_up) {
                (0, _) => return None,
                (rx, 0) => rx,
                (rx, up) => rx.min(up),
            },
        };
        Some(rate)
    }

    /// Everything with Xray's defaults filled in for `transport` on `role`:
    /// windows (Hysteria 8 MiB stream / 20 MiB connection; the others
    /// quic-go's 2 / 6 MiB stream, 3 / 15 MiB connection), idle timeout (30 s;
    /// 300 s for the XHTTP/3 client), keep-alive, stream limit and Chrome
    /// parrot, including what Chrome parrot then overrides.
    pub fn resolve(&self, transport: QuicTransport, role: Role) -> Result<QuicResolved, String> {
        use QuicTransport::{Hysteria, Masque, XhttpH3};
        let congestion = self.congestion_for(transport)?;
        let (is, ms, ic, mc) = match transport {
            Hysteria => (8_388_608, 8_388_608, 8_388_608 * 5 / 2, 8_388_608 * 5 / 2),
            _ => (2_097_152, 6_291_456, 3_145_728, 15_728_640),
        };
        let mut init_stream = nz(self.init_stream_receive_window, is);
        let mut max_stream = nz(self.max_stream_receive_window, ms);
        let mut init_conn = nz(self.init_connection_receive_window, ic);
        let mut max_conn = nz(self.max_connection_receive_window, mc);

        let mut idle = if self.max_idle_timeout != 0 {
            self.max_idle_timeout
        } else if transport == XhttpH3 && role == Role::Client {
            CONN_IDLE_TIMEOUT_SECS
        } else {
            30
        };
        let param_keep_alive = (self.keep_alive_period != 0).then_some(self.keep_alive_period);
        let keep_alive_secs = match (transport, role) {
            (Hysteria, Role::Client) | (Masque, Role::Server) => param_keep_alive,
            (Hysteria, Role::Server) | (XhttpH3, Role::Server) => None,
            (XhttpH3 | Masque, Role::Client) => {
                param_keep_alive.or(Some(QUICGO_H3_KEEP_ALIVE_SECS))
            }
        };
        let mut streams: i64 = match (transport, role) {
            (Hysteria, Role::Server) => nz(self.max_incoming_streams, 1024) as i64,
            (Masque, Role::Client) => -1,
            (XhttpH3, Role::Client) if self.max_incoming_streams == 0 => -1,
            _ => nz(self.max_incoming_streams, 100) as i64,
        };
        let chrome_parrot = !self.disable_chrome_parrot
            && role == Role::Client
            && matches!(transport, Hysteria | XhttpH3);
        if chrome_parrot {
            idle = CHROME_IDLE_SECS;
            init_stream = CHROME_INIT_STREAM;
            init_conn = CHROME_INIT_CONN;
            streams = CHROME_STREAMS;
            max_stream = max_stream.max(init_stream);
            max_conn = max_conn.max(init_conn);
        }

        Ok(QuicResolved {
            congestion,
            bbr_profile: self.bbr_profile,
            debug: self.debug,
            brutal_up: self.brutal_up,
            brutal_down: self.brutal_down,
            brutal_disable_loss_compensation: self.brutal_disable_loss_compensation,
            init_stream_receive_window: init_stream,
            max_stream_receive_window: max_stream,
            init_connection_receive_window: init_conn,
            max_connection_receive_window: max_conn,
            max_idle_timeout_secs: idle,
            keep_alive_secs,
            max_incoming_streams: streams,
            chrome_parrot,
            disable_path_mtu_discovery: self.disable_path_mtu_discovery,
            disable_gso: self.disable_gso,
            disable_stateless_reset: self.disable_stateless_reset,
        })
    }
}

impl QuicUdpHop {
    fn from_value(value: &Value, strict: bool) -> Result<Self, String> {
        let (f, unknown) = object_fields(value, "udpHop", &["ports", "interval"])?;
        reject_unknown("udpHop", strict, &unknown)?;
        let ports = match f.get("ports") {
            None => PortList::default(),
            Some(v) => PortList::from_value(v).map_err(|e| format!("udpHop ports: {e}"))?,
        };
        if ports.is_empty() {
            return Err("udpHop requires ports".into());
        }
        let interval = match f.get("interval") {
            None => 0,
            Some(Value::Number(n)) => n
                .as_i64()
                .ok_or_else(|| "udpHop interval must be an integer".to_string())?,
            Some(Value::String(s)) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| "udpHop interval must be an integer".to_string())?,
            Some(_) => return Err("udpHop interval must be an integer".into()),
        };
        let interval = if interval == 0 { 30 } else { interval };
        if interval < 5 {
            return Err("udpHop interval must be at least 5".into());
        }
        Ok(Self {
            ports,
            interval_secs: interval as u64,
        })
    }
}

// ---------------------------------------------------------------------------
// udphop
// ---------------------------------------------------------------------------

/// `finalmask.udp[type=udphop].settings`, built like Go's `UDPHop.Build`.
///
/// Go keeps `remoteIPs` / `remotePorts` whatever the mode, and only the
/// `remote` / `remoteOnce` modes read them; [`UdpHopSettings::rewrites_remote`]
/// says whether they apply. Differences from Go, all stricter: a port range
/// must be ordered and ports are 1..=65535 (see [`PortList`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpHopSettings {
    /// `intervalLocal`: open a new local socket every interval.
    pub local: bool,
    /// `intervalRemote`: pick a new remote IP/port every interval.
    pub remote: bool,
    /// `perConnRemote`: pick the remote IP/port once, at dial time.
    pub remote_once: bool,
    /// Seconds, `interval_min <= interval_max`, `interval_min >= 5`.
    pub interval_min: u64,
    pub interval_max: u64,
    /// `remoteIPs` as prefixes (a single IP is a /32 or /128). A prefix keeps
    /// the address as written, like Go's `netip.Prefix`.
    pub remote_ips: Vec<IpNet>,
    pub remote_ports: PortList,
}

impl UdpHopSettings {
    /// Go's decoding plus `UDPHop.Build`. Keys match case-insensitively and
    /// unknown keys are ignored, as in Go.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        Self::parse(value, false)
    }

    /// Like [`UdpHopSettings::from_value`], rejecting unknown keys.
    pub fn from_value_strict(value: &Value) -> Result<Self, String> {
        Self::parse(value, true)
    }

    fn parse(value: &Value, strict: bool) -> Result<Self, String> {
        let (f, unknown) = object_fields(
            value,
            "udphop settings",
            &["mode", "interval", "remoteIPs", "remotePorts"],
        )?;
        reject_unknown("udphop settings", strict, &unknown)?;
        let mode = field_string(&f, "mode")?;
        let interval = match f.get("interval") {
            None => (0, 0),
            Some(v) => parse_int32_range(v)?,
        };
        let ips: Vec<&str> = match f.get("remoteIPs") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| v.as_str().ok_or("remoteIPs must be strings"))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("remoteIPs must be an array of strings".into()),
        };
        let remote_ports = match f.get("remotePorts") {
            None => PortList::default(),
            Some(v) => PortList::from_value(v).map_err(|e| format!("remotePorts: {e}"))?,
        };

        // UDPHop.Build. The mode is split on commas and not trimmed, so
        // "intervalLocal, intervalRemote" fails on " intervalremote".
        let (mut local, mut remote, mut remote_once) = (false, false, false);
        for mode in mode.split(',') {
            match mode.to_lowercase().as_str() {
                "intervallocal" => local = true,
                "intervalremote" => remote = true,
                "perconnremote" => remote_once = true,
                _ => return Err(format!("invalid mode {mode}")),
            }
        }
        let remote_ips = ips
            .into_iter()
            .map(|text| {
                text.parse::<IpNet>()
                    .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| format!("invalid ip {text}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (mut from, mut to) = interval;
        if from == 0 && to == 0 {
            (from, to) = (30, 30);
        }
        if from < 5 {
            return Err("interval must be at least 5".into());
        }
        Ok(Self {
            local,
            remote,
            remote_once,
            interval_min: from as u64,
            interval_max: to as u64,
            remote_ips,
            remote_ports,
        })
    }

    /// Whether `remoteIPs` / `remotePorts` are used at all.
    pub fn rewrites_remote(&self) -> bool {
        self.remote || self.remote_once
    }

    /// Every remote port in order (Go's `RemotePorts` list); empty when
    /// unset, which leaves the dialled port alone.
    pub fn ports(&self) -> Vec<u16> {
        self.remote_ports.ports()
    }

    /// Seconds until the next hop: `interval_min + rng % (max - min + 1)`,
    /// uniform in `[min, max]` like `crypto.RandBetween(min, max+1)`.
    pub fn next_interval_secs(&self, rng: u64) -> u64 {
        self.interval_min + rng % (self.interval_max - self.interval_min + 1)
    }

    /// The next hop port: the `rng % n`-th of the port list, `None` when no
    /// `remotePorts` were given (keep the current port).
    pub fn pick_port(&self, rng: u64) -> Option<u16> {
        self.remote_ports.pick(rng)
    }

    /// The next hop address: prefix number `select % len` of `remoteIPs`,
    /// with its host bits taken from `host_bits` (Go's `randPrefix`: the
    /// prefix bits stay, the rest is random). `None` without `remoteIPs`.
    pub fn pick_ip(&self, select: u64, host_bits: u128) -> Option<IpAddr> {
        if self.remote_ips.is_empty() {
            return None;
        }
        let prefix = &self.remote_ips[(select % self.remote_ips.len() as u64) as usize];
        Some(random_in_prefix(prefix, host_bits))
    }
}

/// An address of `net` with the bits past the prefix replaced from `random`
/// (low bits used); the address itself for a single IP.
pub fn random_in_prefix(net: &IpNet, random: u128) -> IpAddr {
    match net {
        IpNet::V4(n) => {
            let host = !u32::from(n.netmask());
            let bits = (u32::from(n.addr()) & !host) | (random as u32 & host);
            IpAddr::V4(Ipv4Addr::from(bits))
        }
        IpNet::V6(n) => {
            let host = !u128::from(n.netmask());
            let bits = (u128::from(n.addr()) & !host) | (random & host);
            IpAddr::V6(Ipv6Addr::from(bits))
        }
    }
}

// ---------------------------------------------------------------------------
// Mask lists
// ---------------------------------------------------------------------------

/// Which of `finalmask.tcp` / `finalmask.udp` an error is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskList {
    Tcp,
    Udp,
}

/// A bad entry of a mask list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskError {
    pub list: MaskList,
    /// Position in the list as written.
    pub index: usize,
    /// The entry's `type` lower-cased, `""` when it has none.
    pub kind: String,
    pub message: String,
}

impl fmt::Display for MaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let list = match self.list {
            MaskList::Tcp => "tcp",
            MaskList::Udp => "udp",
        };
        write!(f, "finalmask.{list}[{}]", self.index)?;
        if !self.kind.is_empty() {
            write!(f, " ({})", self.kind)?;
        }
        write!(f, ": {}", self.message)
    }
}

impl std::error::Error for MaskError {}

impl From<MaskError> for String {
    fn from(e: MaskError) -> String {
        e.to_string()
    }
}

/// Which rule set [`validate_masks_for`] applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskCompat {
    /// What Go Xray's config loader and `FinalMask` accept: its mask tables
    /// and the `HandleDial` / `HandleListen` position rules.
    Xray,
    /// [`MaskCompat::Xray`] plus xrust's own masks, and the orders its socket
    /// layering can represent (one `salamander`, then only `filter`, then
    /// `udphop` last), which Go does not require.
    Xrust,
}

const GO_TCP: &[&str] = &[
    "filter",
    "header-custom",
    "proxy-protocol",
    "fragment",
    "sudoku",
    "xmc",
];
const XRUST_TCP: &[&str] = &["noise", "header/http", "header/dns", "realm"];
const GO_UDP: &[&str] = &[
    "filter",
    "header-custom",
    "mkcp-legacy",
    "noise",
    "salamander",
    "sudoku",
    "xdns",
    "xicmp",
    "realm",
    "udphop",
];
const XRUST_UDP: &[&str] = &[
    "mkcp-original",
    "mkcp-aes128gcm",
    "header-srtp",
    "header-utp",
    "header-wechat",
    "header-dtls",
    "header-wireguard",
    "header-dns",
    "xmc",
];

/// `validate_masks_for` with [`MaskCompat::Xrust`].
pub fn validate_masks(tcp: &[Value], udp: &[Value], role: Role) -> Result<(), MaskError> {
    validate_masks_for(tcp, udp, role, MaskCompat::Xrust)
}

/// Checks both lists of a `finalmask`: every entry an object whose `type`
/// (case-insensitive, as Go lowercases it) is known for that list, `settings`
/// absent, `null` or an object, plus the position rules. Settings contents are
/// not validated here, except `udphop` (via [`UdpHopSettings`]) and
/// `salamander`, which this module owns.
///
/// Position rules, `udp` (the last entry is closest to the wire):
/// - `udphop` is for the client only (Go: "udphop: client only") and, like
///   `xicmp`, must be the last entry on the client (Go: "incorrect index");
///   `xicmp` must also be last on the server. Go's check is on the position
///   alone: `[udphop, xicmp]` and `[xicmp, udphop]` both fail.
/// - [`MaskCompat::Xrust`] only: at most one `salamander`, at most one
///   `udphop`, and after a `salamander` nothing but `filter` and `udphop`;
///   a gecko `salamander` (`packetSize` set) takes no layer but `filter`.
///
/// `tcp` has no position rules in Go (no mask there is dial/listen-bound).
/// `fragment` may repeat; Go and xrust both allow it. `filter` is accepted
/// anywhere and on either role (it only acts on inbounds; the docs advise
/// making it the last entry).
pub fn validate_masks_for(
    tcp: &[Value],
    udp: &[Value],
    role: Role,
    compat: MaskCompat,
) -> Result<(), MaskError> {
    let xrust = compat == MaskCompat::Xrust;
    let types = |list: MaskList| -> Result<Vec<String>, MaskError> {
        let (items, go, extra) = match list {
            MaskList::Tcp => (tcp, GO_TCP, XRUST_TCP),
            MaskList::Udp => (udp, GO_UDP, XRUST_UDP),
        };
        let mut out = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let err = |kind: &str, message: String| MaskError {
                list,
                index,
                kind: kind.to_owned(),
                message,
            };
            let Value::Object(map) = item else {
                return Err(err("", "mask must be an object".into()));
            };
            let kind = match map.get("type") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.to_lowercase(),
                Some(_) => return Err(err("", "type must be a string".into())),
            };
            if !go.contains(&kind.as_str()) && !(xrust && extra.contains(&kind.as_str())) {
                return Err(err(&kind, format!("unknown config id: {kind}")));
            }
            match map.get("settings") {
                None | Some(Value::Null | Value::Object(_)) => {}
                Some(_) => return Err(err(&kind, "settings must be an object".into())),
            }
            out.push(kind);
        }
        Ok(out)
    };
    types(MaskList::Tcp)?;
    let udp_kinds = types(MaskList::Udp)?;

    let err = |index: usize, message: &str| MaskError {
        list: MaskList::Udp,
        index,
        kind: udp_kinds[index].clone(),
        message: message.to_owned(),
    };
    let settings = |index: usize| udp[index].get("settings").unwrap_or(&Value::Null);
    let last = udp.len().saturating_sub(1);
    let mut salamander: Option<usize> = None;
    let mut hop: Option<usize> = None;
    let mut gecko: Option<usize> = None;
    for (index, kind) in udp_kinds.iter().enumerate() {
        match kind.as_str() {
            "udphop" => {
                if role == Role::Server {
                    return Err(err(index, "udphop: client only"));
                }
                if index != last {
                    return Err(err(
                        index,
                        "incorrect index: udphop must be the last UDP finalmask",
                    ));
                }
                if xrust && hop.is_some() {
                    return Err(err(index, "duplicate udphop"));
                }
                hop = Some(index);
                UdpHopSettings::from_value(settings(index)).map_err(|m| err(index, &m))?;
            }
            "xicmp" if index != last => {
                return Err(err(
                    index,
                    "incorrect index: xicmp must be the last UDP finalmask",
                ));
            }
            "salamander" => {
                if xrust && salamander.is_some() {
                    return Err(err(index, "duplicate salamander UDP obfuscation"));
                }
                salamander = Some(index);
                let packet_size = check_salamander(settings(index)).map_err(|m| err(index, &m))?;
                if packet_size {
                    gecko = Some(index);
                }
            }
            _ => {}
        }
        if xrust {
            if let Some(s) = salamander.filter(|s| *s < index) {
                if !matches!(kind.as_str(), "filter" | "udphop") {
                    return Err(err(
                        index,
                        &format!(
                            "{kind} after salamander (entry {s}) is not supported: salamander must be the last UDP finalmask before udphop"
                        ),
                    ));
                }
            }
        }
    }
    if xrust {
        if let Some(g) = gecko {
            if let Some(index) = udp_kinds
                .iter()
                .position(|k| !matches!(k.as_str(), "filter" | "salamander" | "udphop"))
            {
                return Err(err(
                    index,
                    &format!(
                        "salamander packetSize (gecko, entry {g}) cannot be combined with other UDP finalmask layers"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Go's `Salamander.Build` (gecko size) and the obfuscator's PSK length.
/// Returns whether `packetSize` selects gecko.
fn check_salamander(settings: &Value) -> Result<bool, String> {
    let (f, _) = object_fields(settings, "salamander settings", &["password", "packetSize"])?;
    let password = field_string(&f, "password")?;
    let (from, to) = match f.get("packetSize") {
        None => (0, 0),
        Some(v) => parse_int32_range(v)?,
    };
    let gecko = to > 0;
    if gecko && (from <= 0 || to > 2048) {
        return Err("gecko: invalid min/max packet size".into());
    }
    if password.len() < 4 {
        return Err("PSK must be at least 4 bytes".into());
    }
    Ok(gecko)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn q(v: Value) -> Result<QuicParams, String> {
        QuicParams::from_value(&v)
    }

    // -- Bandwidth ---------------------------------------------------------

    #[test]
    fn bandwidth_table() {
        // Go: uint64(number * unit) / 8, decimal units, result in BYTES/s.
        let ok: &[(&str, u64)] = &[
            ("", 0),
            ("   ", 0),
            ("0", 0),
            ("0 mbps", 0),
            ("1", 0), // 1 bit / 8 truncates to 0 = "unset"
            ("7", 0),
            ("8", 1),
            ("1000000", 125_000),
            ("100kb", 12_500),
            ("100 kb", 12_500),
            ("100KB", 12_500),
            ("100 Kbps", 12_500),
            ("20 mb", 2_500_000),
            ("20mb", 2_500_000),
            ("100 mbps", 12_500_000),
            ("100 MBPS", 12_500_000),
            ("  100 mbps  ", 12_500_000),
            ("1g", 125_000_000),
            ("1 gb", 125_000_000),
            ("1 gbps", 125_000_000),
            ("1 tbps", 125_000_000_000),
            ("1t", 125_000_000_000),
            ("1b", 0),
            ("16b", 2),
            ("1.5mbps", 187_500),
            (".5mbps", 62_500),
            ("5.", 0),
            ("524288", 65_536),
            ("524287", 65_535),
            ("10 mbps", 1_250_000),
        ];
        for (text, want) in ok {
            assert_eq!(parse_bandwidth(text).as_ref(), Ok(want), "{text:?}");
        }
        for text in [
            "fast", "mbps", "-1", "1 xb", "1 mbit", "1.2.3", ".", "1e3", "1 m b", "1_000",
        ] {
            assert!(parse_bandwidth(text).is_err(), "{text:?}");
        }
        assert_eq!(parse_bandwidth("1 xb").unwrap_err(), "unsupported unit: xb");
    }

    #[test]
    fn bandwidth_from_json_string_or_number() {
        assert_eq!(
            Bandwidth::from_value(&json!("10 mbps")).unwrap().bps(),
            Ok(1_250_000)
        );
        assert_eq!(
            Bandwidth::from_value(&json!(1000000)).unwrap().bps(),
            Ok(125_000)
        );
        assert_eq!(Bandwidth::from_value(&json!(0)).unwrap().bps(), Ok(0));
        assert_eq!(Bandwidth::from_value(&json!(null)).unwrap().bps(), Ok(0));
        assert!(Bandwidth::from_value(&json!(-5)).is_err());
        assert!(Bandwidth::from_value(&json!(true)).is_err());
        assert!(Bandwidth::from_value(&json!(["1"])).is_err());
    }

    #[test]
    fn bandwidth_rejects_non_finite_and_out_of_range_values() {
        // Huge decimal literals used to parse to +inf and cast/saturate.
        let long_nines = "9".repeat(400);
        let large_ones = "1".repeat(309);
        let large_nines = "9".repeat(309);
        for text in [
            long_nines.as_str(),
            large_ones.as_str(),
            large_nines.as_str(),
            "inf",
            "infinity",
            "nan",
            "NaN mbps",
            "+1 mbps",
            "--1",
            "1e400",
            "1e400 mbps",
            // Finite product, but bytes/s would be >= 2^64 and the old cast
            // saturated to u64::MAX. 2^67 bits/s = 2^64 bytes/s.
            "147573952589676412928",
            "147573952589676412928 bps",
            "147573952.589676412928 tbps",
            "18446744073709551615 tbps",
            "999999999999999999999999999999999999 gbps",
        ] {
            let error = parse_bandwidth(text).unwrap_err();
            assert!(
                error.contains("out of range")
                    || error.contains("invalid bandwidth number")
                    || error.contains("unsupported unit"),
                "{text:?}: {error}"
            );
        }
        assert!(Bandwidth::from_value(&json!("1e999"))
            .unwrap()
            .bps()
            .is_err());
        // Finite large values below the ceiling still parse through f64.
        assert_eq!(parse_bandwidth("18446744073709551616"), Ok(1u64 << 61)); // 2^64 bits/s = 2^61 bytes/s
        assert_eq!(parse_bandwidth("100 mbps"), Ok(12_500_000));
        assert_eq!(parse_bandwidth("8 bps"), Ok(1));
    }

    // -- quicParams --------------------------------------------------------

    #[test]
    fn quic_params_defaults() {
        let p = q(json!({})).unwrap();
        assert_eq!(p, QuicParams::default());
        assert_eq!(q(json!(null)).unwrap(), QuicParams::default());
        assert_eq!(p.bbr_profile, BbrProfile::Standard);
        assert_eq!(p.congestion, None);
    }

    #[test]
    fn quic_params_valid_full_document() {
        let p = q(json!({
            "congestion": "BBR", "bbrProfile": "Aggressive", "debug": true,
            "brutalUp": "100 mbps", "brutalDown": "20 mb",
            "brutalDisableLossCompensation": true,
            "udpHop": {"ports": "20000-50000,443", "interval": 10},
            "initStreamReceiveWindow": 16384, "maxStreamReceiveWindow": 8388608,
            "initConnectionReceiveWindow": 20971520, "maxConnectionReceiveWindow": 20971520,
            "maxIdleTimeout": 120, "keepAlivePeriod": 2,
            "disablePathMTUDiscovery": true, "disableChromeParrot": true,
            "disableGSO": true, "maxIncomingStreams": 8, "disableStatelessReset": true
        }))
        .unwrap();
        assert_eq!(p.congestion, Some(Congestion::Bbr));
        assert_eq!(p.bbr_profile, BbrProfile::Aggressive);
        assert!(p.debug && p.brutal_disable_loss_compensation);
        assert_eq!((p.brutal_up, p.brutal_down), (12_500_000, 2_500_000));
        let hop = p.udp_hop.unwrap();
        assert_eq!(hop.interval_secs, 10);
        assert_eq!(hop.ports.ranges, [(20000, 50000), (443, 443)]);
        assert_eq!(p.init_stream_receive_window, 16384);
        assert_eq!(p.max_idle_timeout, 120);
        assert_eq!(p.keep_alive_period, 2);
        assert_eq!(p.max_incoming_streams, 8);
        assert!(p.disable_path_mtu_discovery && p.disable_chrome_parrot);
        assert!(p.disable_gso && p.disable_stateless_reset);
    }

    #[test]
    fn quic_params_errors_like_go_build() {
        let err = |v: Value| q(v).unwrap_err();
        assert_eq!(err(json!({"bbrProfile": "turbo"})), "unknown bbr profile");
        assert_eq!(
            err(json!({"brutalUp": "100 kbps"})),
            "BrutalUp must be at least 65536 bytes per second"
        );
        assert_eq!(
            err(json!({"brutalDown": "1 kbps"})),
            "BrutalDown must be at least 65536 bytes per second"
        );
        assert_eq!(err(json!({"brutalUp": "1 xb"})), "unsupported unit: xb");
        assert_eq!(
            err(json!({"congestion": "cubic"})),
            "unknown congestion control: cubic, valid values: reno, bbr, brutal, force-brutal"
        );
        assert_eq!(
            err(json!({"congestion": "force-brutal"})),
            "force-brutal requires up"
        );
        assert_eq!(
            err(json!({"congestion": "force-brutal", "brutalDown": "10 mbps"})),
            "force-brutal requires up"
        );
        for (key, msg) in [
            ("initStreamReceiveWindow", "InitStreamReceiveWindow"),
            ("maxStreamReceiveWindow", "MaxStreamReceiveWindow"),
            ("initConnectionReceiveWindow", "InitConnectionReceiveWindow"),
            ("maxConnectionReceiveWindow", "MaxConnectionReceiveWindow"),
        ] {
            assert_eq!(
                err(json!({ key: 16383 })),
                format!("{msg} must be at least 16384")
            );
            assert!(q(json!({ key: 16384 })).is_ok());
            assert!(q(json!({ key: 0 })).is_ok());
        }
        for v in [1, 3, 121, -1] {
            assert_eq!(
                err(json!({"maxIdleTimeout": v})),
                "MaxIdleTimeout must be between 4 and 120"
            );
        }
        assert!(q(json!({"maxIdleTimeout": 4})).is_ok());
        for v in [1, 61, -2] {
            assert_eq!(
                err(json!({"keepAlivePeriod": v})),
                "KeepAlivePeriod must be between 2 and 60"
            );
        }
        assert!(q(json!({"keepAlivePeriod": 60})).is_ok());
        for v in [1, 7, -1] {
            assert_eq!(
                err(json!({"maxIncomingStreams": v})),
                "MaxIncomingStreams must be at least 8"
            );
        }
        // Order: bbrProfile, then up/down, then congestion, windows, idle...
        assert_eq!(
            err(json!({"bbrProfile": "x", "congestion": "x"})),
            "unknown bbr profile"
        );
        assert_eq!(
            err(json!({"congestion": "x", "maxIdleTimeout": 1})),
            "unknown congestion control: x, valid values: reno, bbr, brutal, force-brutal"
        );
    }

    #[test]
    fn quic_params_one_bit_is_unset_like_go() {
        // Go: "1" is 1/8 = 0 bytes, i.e. unset, not an error; so is "7".
        assert_eq!(q(json!({"brutalUp": "1"})).unwrap().brutal_up, 0);
        // ...which makes force-brutal fail with it.
        assert!(q(json!({"congestion": "force-brutal", "brutalUp": "7"})).is_err());
        // 65535 bytes/s is refused, 65536 accepted.
        assert!(q(json!({"brutalUp": "524287"})).is_err());
        assert_eq!(q(json!({"brutalUp": "524288"})).unwrap().brutal_up, 65_536);
    }

    #[test]
    fn quic_params_case_rules() {
        assert_eq!(
            q(json!({"congestion": "Force-Brutal", "brutalUp": "10 mbps"}))
                .unwrap()
                .congestion,
            Some(Congestion::ForceBrutal)
        );
        assert_eq!(
            q(json!({"congestion": "RENO"})).unwrap().congestion,
            Some(Congestion::Reno)
        );
        assert_eq!(
            q(json!({"bbrProfile": "CONSERVATIVE"}))
                .unwrap()
                .bbr_profile,
            BbrProfile::Conservative
        );
        assert_eq!(
            q(json!({"bbrProfile": "Standard"})).unwrap().bbr_profile,
            BbrProfile::Standard
        );
        // Go's JSON keys match case-insensitively.
        assert_eq!(
            q(json!({"MAXIDLETIMEOUT": 50})).unwrap().max_idle_timeout,
            50
        );
        assert!(
            q(json!({"disablePathMtuDiscovery": true}))
                .unwrap()
                .disable_path_mtu_discovery
        );
        assert!(q(json!({"disableGso": true})).unwrap().disable_gso);
        assert_eq!(Congestion::ForceBrutal.as_str(), "force-brutal");
        assert_eq!(BbrProfile::Aggressive.as_str(), "aggressive");
    }

    #[test]
    fn quic_params_type_errors() {
        for v in [
            json!({"debug": "yes"}),
            json!({"congestion": 1}),
            json!({"bbrProfile": true}),
            json!({"initStreamReceiveWindow": -1}),
            json!({"initStreamReceiveWindow": 1.5}),
            json!({"initStreamReceiveWindow": "16384"}),
            json!({"maxIdleTimeout": "30"}),
            json!({"maxIdleTimeout": 30.5}),
            json!({"brutalUp": true}),
            json!({"brutalUp": -1}),
            json!([]),
            json!("x"),
        ] {
            assert!(q(v.clone()).is_err(), "{v}");
        }
    }

    #[test]
    fn quic_params_unknown_fields() {
        let v = json!({"congestion": "bbr", "bogus": 1, "maxIdleTimeOut2": 5});
        // Go ignores unknown keys; strict mode rejects them.
        assert!(QuicParams::from_value(&v).is_ok());
        let e = QuicParams::from_value_strict(&v).unwrap_err();
        assert!(
            e.contains("unknown field") && e.contains("quicParams"),
            "{e}"
        );
        let mut unknown = QuicParams::unknown_fields(&v);
        unknown.sort();
        assert_eq!(unknown, ["bogus", "maxIdleTimeOut2"]);
        assert!(QuicParams::from_value_strict(&json!({"udpHop": {"ports": "1", "x": 1}})).is_err());
        assert!(QuicParams::from_value(&json!({"udpHop": {"ports": "1", "x": 1}})).is_ok());
    }

    #[test]
    fn quic_udp_hop() {
        let hop = |v: Value| q(json!({ "udpHop": v })).map(|p| p.udp_hop.unwrap());
        assert_eq!(hop(json!({"ports": "1234"})).unwrap().interval_secs, 30);
        assert_eq!(
            hop(json!({"ports": "1234", "interval": 0}))
                .unwrap()
                .interval_secs,
            30
        );
        assert_eq!(
            hop(json!({"ports": 1234, "interval": 5}))
                .unwrap()
                .ports
                .ranges,
            [(1234, 1234)]
        );
        assert_eq!(
            hop(json!({"ports": "1145-1919"})).unwrap().ports.ranges,
            [(1145, 1919)]
        );
        assert_eq!(
            hop(json!({"ports": "11,13,15-17"})).unwrap().ports.ports(),
            [11, 13, 15, 16, 17]
        );
        assert_eq!(
            hop(json!({"ports": "1", "interval": "7"}))
                .unwrap()
                .interval_secs,
            7
        );
        assert!(hop(json!({"ports": "1234", "interval": 4})).is_err());
        assert!(hop(json!({"ports": "1234", "interval": -1})).is_err());
        assert!(hop(json!({"ports": "1234", "interval": 1.5})).is_err());
        assert!(hop(json!({"interval": 30})).is_err()); // no ports
        assert!(hop(json!({"ports": "70000"})).is_err());
        assert!(hop(json!({"ports": "20-10"})).is_err());
        assert!(hop(json!({"ports": "a-b"})).is_err());
        assert!(hop(json!("1234")).is_err());
    }

    #[test]
    fn quic_resolved_defaults_per_transport() {
        use QuicTransport::{Hysteria, Masque, XhttpH3};
        let p = QuicParams::default();
        assert_eq!(p.congestion_for(Hysteria), Ok(Congestion::Brutal));
        assert_eq!(p.congestion_for(XhttpH3), Ok(Congestion::Bbr));
        assert_eq!(p.congestion_for(Masque), Ok(Congestion::Bbr));
        let brutal = q(json!({"congestion": "brutal"})).unwrap();
        assert!(brutal
            .congestion_for(XhttpH3)
            .unwrap_err()
            .contains("force-brutal"));
        assert_eq!(brutal.congestion_for(Masque), Ok(Congestion::Bbr));
        assert_eq!(brutal.congestion_for(Hysteria), Ok(Congestion::Brutal));
        let force = q(json!({"congestion": "force-brutal", "brutalUp": "10 mbps"})).unwrap();
        assert_eq!(force.congestion_for(XhttpH3), Ok(Congestion::ForceBrutal));

        let h = p.resolve(Hysteria, Role::Server).unwrap();
        assert_eq!(h.max_idle_timeout_secs, 30);
        assert_eq!(h.init_stream_receive_window, 8_388_608);
        assert_eq!(h.max_stream_receive_window, 8_388_608);
        assert_eq!(h.init_connection_receive_window, 20_971_520);
        assert_eq!(h.max_incoming_streams, 1024);
        assert_eq!(h.keep_alive_secs, None);
        assert!(!h.chrome_parrot);
        assert_eq!(h.bbr_profile, BbrProfile::Standard);

        // The Hysteria client parrots Chrome; Chrome pins idle, windows, streams.
        let c = p.resolve(Hysteria, Role::Client).unwrap();
        assert!(c.chrome_parrot);
        assert_eq!(
            (
                c.max_idle_timeout_secs,
                c.init_stream_receive_window,
                c.init_connection_receive_window
            ),
            (30, 6_291_456, 15_728_640)
        );
        assert_eq!(c.max_stream_receive_window, 8_388_608);
        assert_eq!(c.max_incoming_streams, 100);
        let no_parrot = q(json!({"disableChromeParrot": true})).unwrap();
        assert!(
            !no_parrot
                .resolve(Hysteria, Role::Client)
                .unwrap()
                .chrome_parrot
        );

        let x = p.resolve(XhttpH3, Role::Client).unwrap();
        assert_eq!(x.keep_alive_secs, Some(10));
        assert_eq!(x.max_idle_timeout_secs, 30); // chrome parrot pins it
        let x = no_parrot.resolve(XhttpH3, Role::Client).unwrap();
        assert_eq!(x.max_idle_timeout_secs, 300);
        assert_eq!(x.max_incoming_streams, -1);
        assert_eq!(x.init_stream_receive_window, 2_097_152);
        assert_eq!(x.max_connection_receive_window, 15_728_640);
        let xs = p.resolve(XhttpH3, Role::Server).unwrap();
        assert_eq!(
            (xs.max_idle_timeout_secs, xs.max_incoming_streams),
            (30, 100)
        );

        let m = p.resolve(Masque, Role::Client).unwrap();
        assert_eq!(
            (m.max_incoming_streams, m.keep_alive_secs, m.chrome_parrot),
            (-1, Some(10), false)
        );
        let tuned =
            q(json!({"maxIdleTimeout": 60, "keepAlivePeriod": 5, "maxIncomingStreams": 50}))
                .unwrap();
        let m = tuned.resolve(Masque, Role::Server).unwrap();
        assert_eq!(
            (
                m.max_idle_timeout_secs,
                m.keep_alive_secs,
                m.max_incoming_streams
            ),
            (60, Some(5), 50)
        );
    }

    #[test]
    fn brutal_negotiation() {
        let p = q(json!({"brutalUp": "100 mbps"})).unwrap(); // 12_500_000 B/s
        assert_eq!(p.negotiate_brutal(Role::Client, 0), Some(12_500_000));
        assert_eq!(p.negotiate_brutal(Role::Client, 1_000_000), Some(1_000_000));
        assert_eq!(
            p.negotiate_brutal(Role::Client, 99_000_000),
            Some(12_500_000)
        );
        assert_eq!(
            QuicParams::default().negotiate_brutal(Role::Client, 5),
            None
        );
        assert_eq!(p.negotiate_brutal(Role::Server, 0), None);
        assert_eq!(p.negotiate_brutal(Role::Server, 1_000_000), Some(1_000_000));
        assert_eq!(
            p.negotiate_brutal(Role::Server, 99_000_000),
            Some(12_500_000)
        );
        assert_eq!(
            QuicParams::default().negotiate_brutal(Role::Server, 7),
            Some(7)
        );
    }

    // -- Int32Range / PortList ---------------------------------------------

    #[test]
    fn int32_range_like_go() {
        let r = |v: Value| parse_int32_range(&v);
        assert_eq!(r(json!(5)), Ok((5, 5)));
        assert_eq!(r(json!("5")), Ok((5, 5)));
        assert_eq!(r(json!("5-10")), Ok((5, 10)));
        assert_eq!(r(json!("10-5")), Ok((5, 10))); // From/To are ordered
        assert_eq!(r(json!("")), Ok((0, 0)));
        assert_eq!(r(json!("-3-7")), Ok((-3, 7)));
        assert_eq!(r(json!("-9--4")), Ok((-9, -4)));
        assert_eq!(r(json!(-1)), Ok((-1, -1)));
        assert!(r(json!("a")).is_err());
        assert!(r(json!("1-")).is_err());
        assert!(r(json!("1-2-3")).is_err());
        assert!(r(json!(1.5)).is_err());
        assert!(r(json!(3_000_000_000u64)).is_err());
        assert!(r(json!(true)).is_err());
    }

    #[test]
    fn port_list_table() {
        type Case<'a> = (Value, &'a [(u16, u16)], &'a str);
        let ok: &[Case<'_>] = &[
            (json!(1234), &[(1234, 1234)], "1234"),
            (json!("1234"), &[(1234, 1234)], "1234"),
            (json!("1145-1919"), &[(1145, 1919)], "1145-1919"),
            (
                json!("11,13,15-17"),
                &[(11, 11), (13, 13), (15, 17)],
                "11,13,15-17",
            ),
            (
                json!(" 11 , 13 ,, 15-17 "),
                &[(11, 11), (13, 13), (15, 17)],
                "11,13,15-17",
            ),
            (
                json!("443,20000-50000"),
                &[(443, 443), (20000, 50000)],
                "443,20000-50000",
            ),
            (json!(""), &[], ""),
            (json!(0), &[], ""),
            (json!(null), &[], ""),
            (json!("65535"), &[(65535, 65535)], "65535"),
            (json!("5-5"), &[(5, 5)], "5"),
        ];
        for (v, ranges, text) in ok {
            let list = PortList::from_value(v).unwrap_or_else(|e| panic!("{v}: {e}"));
            assert_eq!(list.ranges, *ranges, "{v}");
            assert_eq!(list.to_string(), *text, "{v}");
        }
        for v in [
            json!("65536"),
            json!(65536),
            json!(70000),
            json!(-1),
            json!("70000-80000"),
            json!("1-90000"),
            json!("700-600"),
            json!("abc"),
            json!("1-"),
            json!("-5"),
            json!("1,x"),
            json!("0"),
            json!("0-10"),
            json!("env:PORT"),
            json!("0123"),
            json!(1.5),
            json!([1]),
            json!(true),
        ] {
            assert!(PortList::from_value(&v).is_err(), "{v}");
        }
    }

    #[test]
    fn port_list_expand_and_pick() {
        let list = PortList::parse("11,13,15-17").unwrap();
        assert_eq!(list.len(), 5);
        assert_eq!(list.ports(), [11, 13, 15, 16, 17]);
        for (i, want) in list.ports().into_iter().enumerate() {
            assert_eq!(list.pick(i as u64), Some(want));
            assert_eq!(list.pick(i as u64 + 5 * 3), Some(want));
        }
        assert!(list.contains(16) && !list.contains(14));
        assert_eq!(PortList::default().pick(9), None);
        // Large ranges are not expanded to pick.
        assert_eq!(PortList::parse("1-65535").unwrap().pick(65534), Some(65535));
    }

    #[test]
    fn port_list_refuses_configs_that_expand_beyond_the_limit() {
        // Every duplicate full range used to repeat 65535 entries per copy.
        let huge = "1-65535,".repeat(50) + "1-65535";
        let error = PortList::parse(&huge).unwrap_err();
        assert!(error.contains("maximum"), "{error}");
        assert!(PortList::parse(&format!("1-65535,{}", huge)).is_err());
        // Count includes overlaps: full range plus one more is over.
        let error = PortList::parse("1-65535,1").unwrap_err();
        assert!(error.contains("65536"), "{error}");
        // Exactly the whole port space is still accepted and pickable without
        // expanding the list.
        let full = PortList::parse("1-65535").unwrap();
        assert_eq!(full.len(), MAX_EXPANDED_PORTS);
        assert_eq!(full.pick(0), Some(1));
        assert_eq!(full.pick(65534), Some(65535));
        assert_eq!(full.pick(65535), Some(1));
        assert!(full.contains(1) && full.contains(65535));
        // Ordinary overlapping lists under the cap keep working.
        let list = PortList::parse("1-1024,1,100-200").unwrap();
        assert_eq!(list.len(), 1024 + 1 + 101);
        assert_eq!(list.ports().len(), list.len() as usize);
        assert_eq!(list.pick(1024), Some(1));
        assert!(list.contains(150));
        // UdpHop uses the same validated representation for remotePorts.
        let error = UdpHopSettings::from_value(&json!({
            "mode": "intervalRemote",
            "remotePorts": "1-65535,1-65535"
        }))
        .unwrap_err();
        assert!(error.contains("remotePorts"), "{error}");
        let hop = hop(json!({
            "mode": "intervalRemote",
            "remotePorts": "1-65535,1"
        }));
        assert!(hop.unwrap_err().contains("remotePorts"));
        // A manually built over-cap value is refused before allocation.
        let manual = PortList {
            ranges: vec![(1, 65535), (1, 65535)],
        };
        assert!(std::panic::catch_unwind(|| manual.ports()).is_err());
    }

    // -- udphop ------------------------------------------------------------

    fn hop(v: Value) -> Result<UdpHopSettings, String> {
        UdpHopSettings::from_value(&v)
    }

    #[test]
    fn udphop_modes() {
        let s = hop(json!({"mode": "intervalLocal"})).unwrap();
        assert!(s.local && !s.remote && !s.remote_once);
        let s = hop(json!({"mode": "IntervalLocal,intervalremote"})).unwrap();
        assert!(s.local && s.remote && !s.remote_once);
        let s = hop(json!({"mode": "PERCONNREMOTE"})).unwrap();
        assert!(!s.local && !s.remote && s.remote_once && s.rewrites_remote());
        assert!(!hop(json!({"mode": "intervallocal"}))
            .unwrap()
            .rewrites_remote());
        for bad in [
            "",
            "foo",
            "intervallocal,",
            "intervallocal, intervalremote",
            "interval",
        ] {
            let e = hop(json!({ "mode": bad })).unwrap_err();
            assert!(e.starts_with("invalid mode"), "{bad:?}: {e}");
        }
        // No mode key: Go splits "" into one empty mode and fails.
        assert!(hop(json!({})).is_err());
        assert!(hop(json!(null)).is_err());
        assert!(hop(json!({"mode": 1})).is_err());
        assert!(hop(json!("intervallocal")).is_err());
    }

    #[test]
    fn udphop_interval() {
        let i = |v: Value| {
            hop(json!({"mode": "intervallocal", "interval": v}))
                .map(|s| (s.interval_min, s.interval_max))
        };
        assert_eq!(
            hop(json!({"mode": "intervallocal"})).map(|s| (s.interval_min, s.interval_max)),
            Ok((30, 30))
        );
        assert_eq!(i(json!(0)), Ok((30, 30)));
        assert_eq!(i(json!("")), Ok((30, 30)));
        assert_eq!(i(json!(5)), Ok((5, 5)));
        assert_eq!(i(json!("5-10")), Ok((5, 10)));
        assert_eq!(i(json!("10-5")), Ok((5, 10)));
        assert_eq!(i(json!("30")), Ok((30, 30)));
        assert_eq!(i(json!(4)).unwrap_err(), "interval must be at least 5");
        assert!(i(json!("4-10")).is_err());
        assert!(i(json!(-1)).is_err());
        assert!(i(json!("x")).is_err());
        // "0-10" has From 0 and To 10: not the default, below 5.
        assert!(i(json!("0-10")).is_err());
    }

    #[test]
    fn udphop_remote_ips_and_ports() {
        let s = hop(json!({
            "mode": "intervalremote,perconnremote",
            "remoteIPs": ["10.0.0.0/24", "1.2.3.4", "2001:db8::/32", "::1"],
            "remotePorts": "20000-50000,443"
        }))
        .unwrap();
        let ips: Vec<String> = s.remote_ips.iter().map(|n| n.to_string()).collect();
        assert_eq!(
            ips,
            ["10.0.0.0/24", "1.2.3.4/32", "2001:db8::/32", "::1/128"]
        );
        assert_eq!(s.remote_ports.ranges, [(20000, 50000), (443, 443)]);
        assert_eq!(s.ports().len(), 30002);
        let s = hop(json!({"mode": "perconnremote", "remotePorts": 443})).unwrap();
        assert_eq!(s.ports(), [443]);
        for bad in [
            "nope",
            "1.2.3",
            "10.0.0.0/33",
            "1.2.3.4/",
            "300.1.1.1",
            "::g",
        ] {
            let e = hop(json!({"mode": "perconnremote", "remoteIPs": [bad]})).unwrap_err();
            assert_eq!(e, format!("invalid ip {bad}"));
        }
        assert!(hop(json!({"mode": "perconnremote", "remoteIPs": "1.2.3.4"})).is_err());
        assert!(hop(json!({"mode": "perconnremote", "remoteIPs": [1]})).is_err());
        assert!(hop(json!({"mode": "perconnremote", "remotePorts": "70000"})).is_err());
        assert!(hop(json!({"mode": "perconnremote", "remotePorts": "9-1"})).is_err());
        // Go keeps a host-bit prefix as written.
        let s = hop(json!({"mode": "perconnremote", "remoteIPs": ["10.1.2.3/8"]})).unwrap();
        assert_eq!(s.remote_ips[0].to_string(), "10.1.2.3/8");
    }

    #[test]
    fn udphop_unknown_keys() {
        let v = json!({"mode": "intervallocal", "bogus": 1, "REMOTEPORTS": "5"});
        let s = UdpHopSettings::from_value(&v).unwrap();
        assert_eq!(s.ports(), [5]); // keys fold case like Go
        assert!(UdpHopSettings::from_value_strict(&v).is_err());
    }

    #[test]
    fn udphop_picks_are_deterministic() {
        let s = hop(json!({
            "mode": "intervalremote", "interval": "5-10",
            "remoteIPs": ["10.0.0.0/30", "192.168.1.7"],
            "remotePorts": "100-102,200"
        }))
        .unwrap();
        let picks: Vec<_> = (0..8).map(|r| s.pick_port(r)).collect();
        assert_eq!(
            picks,
            [
                Some(100),
                Some(101),
                Some(102),
                Some(200),
                Some(100),
                Some(101),
                Some(102),
                Some(200)
            ]
        );
        assert_eq!(
            (0..6).map(|r| s.next_interval_secs(r)).collect::<Vec<_>>(),
            [5, 6, 7, 8, 9, 10]
        );
        assert_eq!(s.next_interval_secs(6), 5);
        // /30 keeps its first 30 bits, the host bits come from the random value.
        assert_eq!(s.pick_ip(0, 0), Some("10.0.0.0".parse().unwrap()));
        assert_eq!(s.pick_ip(0, 0xff), Some("10.0.0.3".parse().unwrap()));
        assert_eq!(s.pick_ip(2, 0xff), Some("10.0.0.3".parse().unwrap()));
        // A single IP stays itself.
        assert_eq!(
            s.pick_ip(1, u128::MAX),
            Some("192.168.1.7".parse().unwrap())
        );
        let none = hop(json!({"mode": "intervallocal"})).unwrap();
        assert_eq!((none.pick_port(1), none.pick_ip(1, 1)), (None, None));
        let v6 = hop(json!({"mode": "perconnremote", "remoteIPs": ["2001:db8::/120"]})).unwrap();
        assert_eq!(v6.pick_ip(0, 0x1ff), Some("2001:db8::ff".parse().unwrap()));
        let all = random_in_prefix(&"0.0.0.0/0".parse().unwrap(), 0x0102_0304);
        assert_eq!(all, "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    // -- mask lists --------------------------------------------------------

    fn m(kind: &str) -> Value {
        json!({"type": kind})
    }

    fn salamander(extra: Value) -> Value {
        let mut settings = json!({"password": "pass"});
        settings
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().cloned().unwrap());
        json!({"type": "salamander", "settings": settings})
    }

    fn hop_mask() -> Value {
        json!({"type": "udphop", "settings": {"mode": "intervallocal", "interval": 5}})
    }

    fn check(tcp: &[Value], udp: &[Value], role: Role) -> Result<(), MaskError> {
        validate_masks(tcp, udp, role)
    }

    #[test]
    fn mask_types_known_per_list() {
        for kind in [
            "filter",
            "header-custom",
            "proxy-protocol",
            "fragment",
            "sudoku",
            "xmc",
            "noise",
            "header/http",
            "header/dns",
            "realm",
            "FRAGMENT",
        ] {
            assert!(check(&[m(kind)], &[], Role::Client).is_ok(), "tcp {kind}");
        }
        for kind in [
            "filter",
            "header-custom",
            "mkcp-legacy",
            "mkcp-original",
            "mkcp-aes128gcm",
            "header-srtp",
            "header-utp",
            "header-wechat",
            "header-dtls",
            "header-wireguard",
            "header-dns",
            "noise",
            "sudoku",
            "xdns",
            "xicmp",
            "realm",
            "xmc",
            "Noise",
        ] {
            assert!(check(&[], &[m(kind)], Role::Server).is_ok(), "udp {kind}");
        }
        // Per list: salamander/udphop are UDP-only, fragment/proxy-protocol TCP-only.
        for kind in ["salamander", "udphop", "mkcp-legacy", "xdns", "bogus", ""] {
            let e = check(&[m(kind)], &[], Role::Client).unwrap_err();
            assert_eq!((e.list, e.index), (MaskList::Tcp, 0), "{kind}");
            assert!(e.message.starts_with("unknown config id"), "{e}");
        }
        for kind in ["fragment", "proxy-protocol", "header/http", "bogus"] {
            let e = check(&[], &[m(kind)], Role::Client).unwrap_err();
            assert_eq!((e.list, e.index), (MaskList::Udp, 0), "{kind}");
        }
        // The Go-only table is narrower.
        assert!(validate_masks_for(&[m("noise")], &[], Role::Client, MaskCompat::Xray).is_err());
        assert!(
            validate_masks_for(&[], &[m("header-srtp")], Role::Client, MaskCompat::Xray).is_err()
        );
        assert!(validate_masks_for(
            &[m("fragment")],
            &[m("noise")],
            Role::Client,
            MaskCompat::Xray
        )
        .is_ok());
    }

    #[test]
    fn mask_shape_errors_carry_the_index() {
        let e = check(
            &[m("fragment"), m("filter"), json!({"type": "nope"})],
            &[],
            Role::Client,
        )
        .unwrap_err();
        assert_eq!(
            (e.list, e.index, e.kind.as_str()),
            (MaskList::Tcp, 2, "nope")
        );
        assert_eq!(
            e.to_string(),
            "finalmask.tcp[2] (nope): unknown config id: nope"
        );
        let e = check(&[], &[m("noise"), json!(5)], Role::Client).unwrap_err();
        assert_eq!((e.list, e.index), (MaskList::Udp, 1));
        assert!(e.message.contains("object"));
        assert!(check(&[], &[json!({"type": 5})], Role::Client).is_err());
        assert!(check(&[json!({"settings": {}})], &[], Role::Client).is_err()); // no type
        for settings in [json!([]), json!("x"), json!(1)] {
            let e = check(
                &[],
                &[json!({"type": "noise", "settings": settings})],
                Role::Client,
            )
            .unwrap_err();
            assert_eq!(e.message, "settings must be an object");
        }
        assert!(check(
            &[],
            &[json!({"type": "noise", "settings": null})],
            Role::Client
        )
        .is_ok());
        assert!(check(&[], &[json!({"type": "noise"})], Role::Client).is_ok());
        // TCP is checked before UDP.
        let e = check(&[m("x")], &[m("y")], Role::Client).unwrap_err();
        assert_eq!(e.list, MaskList::Tcp);
    }

    #[test]
    fn udphop_position_and_role() {
        assert!(check(&[], &[hop_mask()], Role::Client).is_ok());
        assert!(check(&[], &[salamander(json!({})), hop_mask()], Role::Client).is_ok());
        assert!(check(
            &[],
            &[m("noise"), salamander(json!({})), hop_mask()],
            Role::Client
        )
        .is_ok());
        let e = check(&[], &[hop_mask()], Role::Server).unwrap_err();
        assert_eq!(e.message, "udphop: client only");
        let e = check(&[], &[hop_mask(), m("noise")], Role::Client).unwrap_err();
        assert_eq!((e.index, e.kind.as_str()), (0, "udphop"));
        assert!(e.message.starts_with("incorrect index"));
        let e = check(&[], &[hop_mask(), hop_mask()], Role::Client).unwrap_err();
        assert!(e.message.starts_with("incorrect index"));
        // Bad settings are reported against the entry.
        let bad = json!({"type": "udphop", "settings": {"mode": "x"}});
        let e = check(&[], &[m("noise"), bad], Role::Client).unwrap_err();
        assert_eq!(e.index, 1);
        assert_eq!(e.message, "invalid mode x");
        let low = json!({"type": "udphop", "settings": {"mode": "intervallocal", "interval": 2}});
        assert_eq!(
            check(&[], &[low], Role::Client).unwrap_err().message,
            "interval must be at least 5"
        );
        // udphop without settings: mode "" is invalid, as in Go.
        assert!(check(&[], &[m("udphop")], Role::Client).is_err());
        // Go alone has no duplicate rule for it beyond position; two are
        // impossible (both would have to be last), xrust says so explicitly.
        assert!(validate_masks_for(
            &[],
            &[hop_mask(), hop_mask()],
            Role::Client,
            MaskCompat::Xray
        )
        .is_err());
    }

    #[test]
    fn xicmp_must_be_last() {
        assert!(check(&[], &[m("noise"), m("xicmp")], Role::Server).is_ok());
        assert!(check(&[], &[m("xicmp")], Role::Client).is_ok());
        let e = check(&[], &[m("xicmp"), m("noise")], Role::Client).unwrap_err();
        assert!(e.message.starts_with("incorrect index"), "{e}");
        assert!(check(&[], &[m("xicmp"), hop_mask()], Role::Client).is_err());
        assert!(check(&[], &[hop_mask(), m("xicmp")], Role::Client).is_err());
    }

    #[test]
    fn salamander_rules() {
        let sal = || salamander(json!({}));
        assert!(check(&[], &[sal()], Role::Server).is_ok());
        assert!(check(&[], &[m("noise"), sal()], Role::Server).is_ok());
        assert!(check(&[], &[sal(), m("filter")], Role::Server).is_ok());
        assert!(check(&[], &[sal(), m("filter"), hop_mask()], Role::Client).is_ok());
        // Layers after it cannot be represented by xrust's socket layering.
        for kind in ["noise", "header-srtp", "mkcp-original", "sudoku"] {
            let e = check(&[], &[sal(), m(kind)], Role::Server).unwrap_err();
            assert_eq!((e.index, e.kind.as_str()), (1, kind));
            assert!(e.message.contains("after salamander"), "{e}");
            // Go orders nothing here; its table just does not know xrust's own types.
            let go = validate_masks_for(&[], &[sal(), m(kind)], Role::Server, MaskCompat::Xray);
            assert_eq!(go.is_ok(), matches!(kind, "noise" | "sudoku"), "{kind}");
        }
        let e = check(&[], &[sal(), sal()], Role::Server).unwrap_err();
        assert_eq!(e.index, 1);
        assert_eq!(e.message, "duplicate salamander UDP obfuscation");
        assert!(validate_masks_for(&[], &[sal(), sal()], Role::Server, MaskCompat::Xray).is_ok());
        // Password and gecko size.
        let short = json!({"type": "salamander", "settings": {"password": "abc"}});
        assert_eq!(
            check(&[], &[short], Role::Server).unwrap_err().message,
            "PSK must be at least 4 bytes"
        );
        assert!(check(&[], &[m("salamander")], Role::Server).is_err());
        let gecko = |size: Value| salamander(json!({"packetSize": size}));
        assert!(check(&[], &[gecko(json!("100-1200"))], Role::Server).is_ok());
        assert!(check(&[], &[gecko(json!(1200))], Role::Server).is_ok());
        assert!(check(&[], &[gecko(json!("0"))], Role::Server).is_ok());
        for bad in [json!("0-100"), json!("100-2049"), json!("x"), json!(-5)] {
            let r = check(&[], &[gecko(bad.clone())], Role::Server);
            assert!(r.is_ok() == (bad == json!(-5)), "{bad}: {r:?}");
        }
        assert_eq!(
            check(&[], &[gecko(json!("0-100"))], Role::Server)
                .unwrap_err()
                .message,
            "gecko: invalid min/max packet size"
        );
        // Gecko takes no other layer, filter and udphop excepted.
        let e = check(&[], &[m("noise"), gecko(json!("100-200"))], Role::Server).unwrap_err();
        assert!(e.message.contains("gecko"), "{e}");
        assert!(check(
            &[],
            &[m("filter"), gecko(json!("100-200")), hop_mask()],
            Role::Client
        )
        .is_ok());
    }

    #[test]
    fn tcp_lists() {
        // Go has no position rules for TCP masks; fragment may repeat.
        let tcp = [
            m("filter"),
            m("fragment"),
            m("noise"),
            m("fragment"),
            m("sudoku"),
            m("header-custom"),
        ];
        assert!(check(&tcp, &[], Role::Client).is_ok());
        assert!(check(&tcp, &[], Role::Server).is_ok());
        assert!(check(&[m("proxy-protocol"), m("fragment")], &[], Role::Client).is_ok());
        // A TCP list does not take udp-only types, and vice versa.
        assert!(check(&[m("xicmp")], &[], Role::Client).is_err());
        assert!(check(&[], &[m("fragment")], Role::Client).is_err());
        // Empty lists are fine.
        assert!(check(&[], &[], Role::Client).is_ok());
    }

    #[test]
    fn mask_list_from_documentation_shapes() {
        let udp = json!([
            {"type": "noise", "settings": {"noise": [{"rand": "50-100"}]}},
            {"type": "salamander", "settings": {"password": "p4ssword"}},
            {"type": "udphop", "settings": {
                "mode": "intervallocal,intervalremote", "interval": "5-10",
                "remoteIPs": ["10.0.0.0/24"], "remotePorts": "20000-50000"}}
        ]);
        let udp = udp.as_array().unwrap();
        assert!(check(&[], udp, Role::Client).is_ok());
        let e = check(&[], udp, Role::Server).unwrap_err();
        assert_eq!((e.index, e.kind.as_str()), (2, "udphop"));
        assert_eq!(
            e.to_string(),
            "finalmask.udp[2] (udphop): udphop: client only"
        );
    }
}
