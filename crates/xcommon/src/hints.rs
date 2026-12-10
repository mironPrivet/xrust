//! In-Band Node Overload Hints: compact wire codec, capability negotiation,
//! composite load calculation, and combined ping + overload scoring.
//!
//! Shared verbatim between `xrust` (server & client) and `crust` (client) so
//! both cores speak the exact same backward-compatible protocol and apply the
//! same scoring math.
//!
//! # Wire Format (VLESS v0 Protobuf Addons)
//!
//! VLESS v0 carries a length-prefixed Protobuf `Addons` message in both the
//! request header and the response header:
//!
//! - **Request `Addons`** (client → server):
//!   - Field 1 (`0x0a`, string): `Flow` (e.g. `"xtls-rprx-vision"`).
//!   - Field 2 (`0x12`, bytes): `Seed` (standard Xray-core field, skipped).
//!   - Field 14 (`0x70`, varint): `hints_cap`. Value `1` ([`CAP_V1`]) advertises
//!     support for In-Band Hints v1. Standard Go Xray-core ignores unknown
//!     protobuf fields via `proto.Unmarshal`, so a hint-capable client connects
//!     to a stock Xray server with zero errors.
//! - **Response `Addons`** (server → client):
//!   - When the client did not advertise `hints_cap >= 1`, the server MUST send
//!     empty response addons (`[0x00, 0x00]`), remaining 100% byte-identical to
//!     stock Xray-core.
//!   - When `hints_cap >= 1`, the server MAY embed Field 15 (`0x7a`, bytes,
//!     length 8) carrying an 8-byte v1 [`NodeHint`] frame (total response addons
//!     = 10 bytes, total VLESS response header = 12 bytes).
//!
//! ## V1 Frame Layout (8 bytes inside Protobuf field 15)
//!
//! | Offset | Size | Field | Meaning |
//! | --- | --- | --- | --- |
//! | 0 | 1 | `version_flags` | High nibble = version (`1`); low nibble = flags (`FLAG_*`) |
//! | 1 | 1 | `composite_load` | Composite overload score (`0` = idle, `255` = saturated) |
//! | 2 | 1 | `bw_util` | Bandwidth/channel utilization (`0..=255`, valid if `FLAG_BANDWIDTH_KNOWN`) |
//! | 3 | 1 | `cpu_util` | CPU utilization (`0..=255`) |
//! | 4 | 1 | `mem_util` | RAM / memory pressure (`0..=255`) |
//! | 5 | 1 | `conn_util` | Active connections / socket pressure (`0..=255`) |
//! | 6 | 1 | `ttl_secs` | Suggested cache TTL in seconds (`0` → [`DEFAULT_TTL_SECS`]) |
//! | 7 | 1 | `seq` | Monotonic wrapping sequence number |

use std::fmt;
use std::time::Duration;

/// Capability version 1 advertised in VLESS request `Addons` field 14.
pub const CAP_V1: u8 = 1;

/// Wire frame version stored in the high nibble of byte 0.
pub const HINT_VERSION_1: u8 = 1;

/// Exact byte length of a v1 binary hint frame.
pub const HINT_FRAME_V1_LEN: usize = 8;

/// Exact byte length of protobuf-wrapped v1 response addons (`[0x7a, 0x08, <8 bytes>]`).
pub const RESPONSE_ADDONS_V1_LEN: usize = 10;

/// Default hint TTL when `ttl_secs == 0`.
pub const DEFAULT_TTL_SECS: u8 = 15;

/// Protobuf field numbers inside VLESS `Addons`.
pub const PROTO_FIELD_FLOW: u32 = 1;
pub const PROTO_FIELD_SEED: u32 = 2;
pub const PROTO_FIELD_HINTS_CAP: u32 = 14;
pub const PROTO_FIELD_HINTS_PAYLOAD: u32 = 15;

/// Node is shutting down or draining; avoid routing new sessions to it.
pub const FLAG_DRAINING: u8 = 0x01;
/// Node is actively overloaded (channel or hardware saturation).
pub const FLAG_OVERLOADED: u8 = 0x02;
/// `bw_util` reflects measured utilization against a configured link capacity.
pub const FLAG_BANDWIDTH_KNOWN: u8 = 0x04;

/// Mask of defined v1 flag bits in the low nibble of byte 0.
const KNOWN_FLAGS_MASK: u8 = FLAG_DRAINING | FLAG_OVERLOADED | FLAG_BANDWIDTH_KNOWN;

/// Errors returned by the protobuf addons or hint frame decoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintError {
    Truncated,
    InvalidVarint,
    InvalidWireType(u8),
    InvalidUtf8,
    UnsupportedVersion(u8),
    InvalidFrameLength(usize),
}

impl fmt::Display for HintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated protobuf/hint buffer"),
            Self::InvalidVarint => f.write_str("malformed protobuf varint"),
            Self::InvalidWireType(wt) => write!(f, "unsupported protobuf wire type {wt}"),
            Self::InvalidUtf8 => f.write_str("VLESS Flow addon is not valid UTF-8"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported hint frame version {v}"),
            Self::InvalidFrameLength(n) => write!(f, "invalid hint frame length {n}"),
        }
    }
}

impl std::error::Error for HintError {}

/// Decoded VLESS request `Addons`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RequestAddons<'a> {
    pub flow: &'a str,
    pub hint_cap: u8,
}

/// Compact server overload hint piggybacked in VLESS response `Addons`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NodeHint {
    pub flags: u8,
    pub composite_load: u8,
    pub bw_util: u8,
    pub cpu_util: u8,
    pub mem_util: u8,
    pub conn_util: u8,
    pub ttl_secs: u8,
    pub seq: u8,
}

impl NodeHint {
    /// Builds a [`NodeHint`] from normalized utilization ratios (`0.0..=1.0`).
    ///
    /// Combines both **bandwidth/channel utilization** (when known) and
    /// **hardware utilization** (CPU, RAM, active connections) using a
    /// max-blended composite so saturation in *either* dimension surfaces
    /// immediately.
    pub fn from_metrics(
        bw_util: Option<f32>,
        cpu_util: f32,
        mem_util: f32,
        conn_util: f32,
        draining: bool,
        ttl_secs: u8,
        seq: u8,
    ) -> Self {
        let cpu = clamp01(cpu_util);
        let mem = clamp01(mem_util);
        let conn = clamp01(conn_util);

        // Hardware overload: blend worst single bottleneck (65%) with weighted average (35%).
        let hw_max = cpu.max(mem).max(conn);
        let hw_avg = 0.50 * cpu + 0.30 * mem + 0.20 * conn;
        let hw = clamp01(0.65 * hw_max + 0.35 * hw_avg);

        let (bw_u8, bw_known, composite_f) = match bw_util {
            Some(raw_bw) => {
                let bw = clamp01(raw_bw);
                let comp_max = bw.max(hw);
                let comp_avg = 0.50 * bw + 0.50 * hw;
                let comp = clamp01(0.65 * comp_max + 0.35 * comp_avg);
                (ratio_to_u8(bw), true, comp)
            }
            None => (0, false, hw),
        };

        let overloaded = composite_f >= 0.85
            || bw_util.is_some_and(|b| b >= 0.90)
            || cpu >= 0.90
            || mem >= 0.90
            || conn >= 0.95;

        let mut flags = 0u8;
        if draining {
            flags |= FLAG_DRAINING;
        }
        if overloaded {
            flags |= FLAG_OVERLOADED;
        }
        if bw_known {
            flags |= FLAG_BANDWIDTH_KNOWN;
        }

        Self {
            flags,
            composite_load: ratio_to_u8(composite_f),
            bw_util: bw_u8,
            cpu_util: ratio_to_u8(cpu),
            mem_util: ratio_to_u8(mem),
            conn_util: ratio_to_u8(conn),
            ttl_secs: if ttl_secs == 0 {
                DEFAULT_TTL_SECS
            } else {
                ttl_secs
            },
            seq,
        }
    }

    #[inline]
    pub fn is_draining(&self) -> bool {
        self.flags & FLAG_DRAINING != 0
    }

    #[inline]
    pub fn is_overloaded(&self) -> bool {
        self.flags & FLAG_OVERLOADED != 0
    }

    #[inline]
    pub fn has_bandwidth(&self) -> bool {
        self.flags & FLAG_BANDWIDTH_KNOWN != 0
    }

    #[inline]
    pub fn ttl(&self) -> Duration {
        let secs = if self.ttl_secs == 0 {
            DEFAULT_TTL_SECS
        } else {
            self.ttl_secs
        };
        Duration::from_secs(u64::from(secs))
    }

    #[inline]
    pub fn load_ratio(&self) -> f64 {
        f64::from(self.composite_load) / 255.0
    }

    /// Encodes this hint into the 8-byte v1 binary frame.
    #[inline]
    pub fn encode_frame(&self) -> [u8; HINT_FRAME_V1_LEN] {
        [
            (HINT_VERSION_1 << 4) | (self.flags & 0x0f),
            self.composite_load,
            self.bw_util,
            self.cpu_util,
            self.mem_util,
            self.conn_util,
            self.ttl_secs,
            self.seq,
        ]
    }

    /// Decodes an 8-byte (or longer, forward-compatible) v1 binary frame.
    pub fn decode_frame(buf: &[u8]) -> Result<Self, HintError> {
        if buf.len() < HINT_FRAME_V1_LEN {
            return Err(HintError::InvalidFrameLength(buf.len()));
        }
        let version = buf[0] >> 4;
        if version != HINT_VERSION_1 {
            return Err(HintError::UnsupportedVersion(version));
        }
        Ok(Self {
            flags: buf[0] & KNOWN_FLAGS_MASK,
            composite_load: buf[1],
            bw_util: buf[2],
            cpu_util: buf[3],
            mem_util: buf[4],
            conn_util: buf[5],
            ttl_secs: buf[6],
            seq: buf[7],
        })
    }

    /// Packs the 8-byte wire frame into a `u64` for lock-free atomic storage.
    #[inline]
    pub fn to_u64(&self) -> u64 {
        u64::from_le_bytes(self.encode_frame())
    }

    /// Unpacks a `u64` previously produced by [`Self::to_u64`].
    #[inline]
    pub fn from_u64(raw: u64) -> Self {
        let bytes = raw.to_le_bytes();
        Self {
            flags: bytes[0] & KNOWN_FLAGS_MASK,
            composite_load: bytes[1],
            bw_util: bytes[2],
            cpu_util: bytes[3],
            mem_util: bytes[4],
            conn_util: bytes[5],
            ttl_secs: bytes[6],
            seq: bytes[7],
        }
    }
}

/// Encodes VLESS request `Addons` protobuf bytes.
///
/// - When `flow.is_empty()` and `hint_cap == 0`, returns an empty `Vec`.
/// - When `hint_cap == 0` and `flow == "xtls-rprx-vision"`, returns the exact
///   18-byte `b"\x0a\x10xtls-rprx-vision"` used by stock Xray-core.
/// - When `hint_cap != 0`, appends field 14 (`0x70`, varint `hint_cap`).
pub fn encode_request_addons(flow: &str, hint_cap: u8) -> Vec<u8> {
    let cap =
        (if flow.is_empty() { 0 } else { 2 + flow.len() }) + if hint_cap == 0 { 0 } else { 2 };
    let mut out = Vec::with_capacity(cap);
    if !flow.is_empty() {
        out.push(((PROTO_FIELD_FLOW as u8) << 3) | 2);
        push_varint(&mut out, flow.len() as u64);
        out.extend_from_slice(flow.as_bytes());
    }
    if hint_cap != 0 {
        out.push((PROTO_FIELD_HINTS_CAP as u8) << 3);
        push_varint(&mut out, u64::from(hint_cap));
    }
    out
}

/// Decodes VLESS request `Addons` protobuf bytes.
///
/// Extracts `Flow` (field 1) and `hints_cap` (field 14), skipping any other
/// valid protobuf fields (such as Xray's `Seed` field 2). Returns an error on
/// malformed or truncated protobuf wire data.
pub fn decode_request_addons(buf: &[u8]) -> Result<RequestAddons<'_>, HintError> {
    let mut pos = 0;
    let mut flow = "";
    let mut hint_cap = 0u8;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_number = u32::try_from(tag >> 3).map_err(|_| HintError::InvalidVarint)?;
        let wire_type = (tag & 0x07) as u8;
        match (field_number, wire_type) {
            (PROTO_FIELD_FLOW, 2) => {
                let bytes = read_len_delimited(buf, &mut pos)?;
                flow = std::str::from_utf8(bytes).map_err(|_| HintError::InvalidUtf8)?;
            }
            (PROTO_FIELD_HINTS_CAP, 0) => {
                let val = read_varint(buf, &mut pos)?;
                hint_cap = val.min(u64::from(u8::MAX)) as u8;
            }
            (_, wt) => skip_field(buf, &mut pos, wt)?,
        }
    }

    Ok(RequestAddons { flow, hint_cap })
}

/// Encodes a [`NodeHint`] as VLESS response `Addons` protobuf bytes
/// (field 15, length-delimited, 8-byte v1 frame).
#[inline]
pub fn encode_response_addons(hint: &NodeHint) -> [u8; RESPONSE_ADDONS_V1_LEN] {
    let frame = hint.encode_frame();
    [
        ((PROTO_FIELD_HINTS_PAYLOAD as u8) << 3) | 2,
        HINT_FRAME_V1_LEN as u8,
        frame[0],
        frame[1],
        frame[2],
        frame[3],
        frame[4],
        frame[5],
        frame[6],
        frame[7],
    ]
}

/// Decodes VLESS response `Addons` protobuf bytes.
///
/// Returns `Ok(None)` when `buf` is empty (standard Xray server) or does not
/// contain field 15. Unknown protobuf fields are skipped cleanly.
pub fn decode_response_addons(buf: &[u8]) -> Result<Option<NodeHint>, HintError> {
    if buf.is_empty() {
        return Ok(None);
    }
    let mut pos = 0;
    let mut hint = None;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_number = u32::try_from(tag >> 3).map_err(|_| HintError::InvalidVarint)?;
        let wire_type = (tag & 0x07) as u8;
        match (field_number, wire_type) {
            (PROTO_FIELD_HINTS_PAYLOAD, 2) => {
                let bytes = read_len_delimited(buf, &mut pos)?;
                hint = Some(NodeHint::decode_frame(bytes)?);
            }
            (_, wt) => skip_field(buf, &mut pos, wt)?,
        }
    }
    Ok(hint)
}

/// Computes the freshness decay factor (`0.0..=1.0`) for a cached hint.
///
/// - `age <= ttl`: full weight (`1.0`).
/// - `ttl < age < 2 * ttl`: linear decay from `1.0` down to `0.0`.
/// - `age >= 2 * ttl`: expired (`0.0`).
pub fn hint_decay(age: Duration, ttl: Duration) -> f64 {
    if ttl.is_zero() {
        return 0.0;
    }
    if age <= ttl {
        return 1.0;
    }
    let ttl_s = ttl.as_secs_f64();
    let over_s = age.saturating_sub(ttl).as_secs_f64();
    if over_s >= ttl_s {
        0.0
    } else {
        (1.0 - over_s / ttl_s).clamp(0.0, 1.0)
    }
}

/// Combines measured ping RTT (`measured_rtt_ms`) with a server [`NodeHint`]
/// and its freshness `decay` (`0.0..=1.0`) into an effective latency in ms.
///
/// Design invariants:
/// - **Ping is never discarded:** when the node is lightly loaded, effective
///   delay stays close to `measured_rtt_ms` so lower-ping nodes still win.
/// - **Overload shifts traffic decisively:** as `composite_load` rises above
///   ~50%, a quadratic multiplicative + additive penalty overtakes moderate
///   ping differences so new sessions move to healthier nodes.
/// - **Draining nodes** receive a large penalty (`+10_000 ms * decay`) so they
///   are avoided whenever any healthy alternative exists.
/// - **Zero decay** (`decay <= 0.0`) returns `measured_rtt_ms` unchanged.
pub fn effective_delay_ms(measured_rtt_ms: f64, hint: &NodeHint, decay: f64) -> f64 {
    if !measured_rtt_ms.is_finite() || measured_rtt_ms < 0.0 {
        return measured_rtt_ms;
    }
    let decay = decay.clamp(0.0, 1.0);
    if decay == 0.0 {
        return measured_rtt_ms;
    }
    let load = (hint.load_ratio() * decay).clamp(0.0, 1.0);
    let load_sq = load * load;
    let penalty_factor = load_sq * 3.0;
    let additive_ms = load_sq * 300.0;
    let overloaded_ms = if hint.is_overloaded() {
        200.0 * decay
    } else {
        0.0
    };
    let draining_ms = if hint.is_draining() {
        10_000.0 * decay
    } else {
        0.0
    };
    measured_rtt_ms * (1.0 + penalty_factor) + additive_ms + overloaded_ms + draining_ms
}

/// Convenience wrapper around [`effective_delay_ms`] operating on [`Duration`].
pub fn effective_delay(measured_rtt: Duration, hint: &NodeHint, decay: f64) -> Duration {
    let ms = effective_delay_ms(measured_rtt.as_secs_f64() * 1000.0, hint, decay);
    if !ms.is_finite() || ms <= 0.0 {
        return Duration::ZERO;
    }
    let nanos = ms * 1_000_000.0;
    if nanos >= u64::MAX as f64 {
        Duration::from_nanos(u64::MAX)
    } else {
        Duration::from_nanos(nanos as u64)
    }
}

/// Parses a human-readable link bandwidth string into bits per second (`bps`).
///
/// Accepts case-insensitive forms such as `"1Gbit"`, `"100Mbit"`, `"500Mbps"`,
/// `"2.5Gbps"`, `"1000Kbit"`, `"125MB/s"`, or a plain integer (bits/sec).
pub fn parse_bandwidth_bps(input: &str) -> Option<u64> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(split);
    if num_part.is_empty() {
        return None;
    }
    let value: f64 = num_part.parse().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let unit_raw = unit_part.trim();
    // `Mb/s` is megabits, `MB/s` megabytes: the case of the final `b`/`B` decides.
    let bits_per_second = unit_raw.ends_with("b/s");
    let unit = unit_raw.to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "kb/s" if bits_per_second => 1_000.0,
        "mb/s" if bits_per_second => 1_000_000.0,
        "gb/s" if bits_per_second => 1_000_000_000.0,
        "" | "b" | "bps" | "bit" | "bits" | "bit/s" => 1.0,
        "k" | "kbit" | "kbps" | "kbit/s" => 1_000.0,
        "m" | "mbit" | "mbps" | "mbit/s" => 1_000_000.0,
        "g" | "gbit" | "gbps" | "gbit/s" => 1_000_000_000.0,
        "t" | "tbit" | "tbps" | "tbit/s" => 1_000_000_000_000.0,
        "kb/s" | "kbytes/s" => 8_000.0,
        "mb/s" | "mbytes/s" => 8_000_000.0,
        "gb/s" | "gbytes/s" => 8_000_000_000.0,
        _ => return None,
    };
    let bps = value * mult;
    if !bps.is_finite() || bps <= 0.0 || bps >= u64::MAX as f64 {
        return None;
    }
    Some(bps.round() as u64)
}

#[inline]
fn clamp01(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

#[inline]
fn ratio_to_u8(v: f32) -> u8 {
    (clamp01(v) * 255.0).round() as u8
}

fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, HintError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err(HintError::Truncated);
        }
        let byte = buf[*pos];
        *pos += 1;
        if shift >= 64 || (shift == 63 && byte > 1) {
            return Err(HintError::InvalidVarint);
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], HintError> {
    let len = usize::try_from(read_varint(buf, pos)?).map_err(|_| HintError::Truncated)?;
    let end = pos.checked_add(len).ok_or(HintError::Truncated)?;
    if end > buf.len() {
        return Err(HintError::Truncated);
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u8) -> Result<(), HintError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            let end = pos.checked_add(8).ok_or(HintError::Truncated)?;
            if end > buf.len() {
                return Err(HintError::Truncated);
            }
            *pos = end;
            Ok(())
        }
        2 => {
            let _ = read_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            let end = pos.checked_add(4).ok_or(HintError::Truncated)?;
            if end > buf.len() {
                return Err(HintError::Truncated);
            }
            *pos = end;
            Ok(())
        }
        other => Err(HintError::InvalidWireType(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_addons_wire_compat() {
        // Standard plain VLESS (no flow, no hints) -> empty.
        assert!(encode_request_addons("", 0).is_empty());
        assert_eq!(
            decode_request_addons(&[]).unwrap(),
            RequestAddons {
                flow: "",
                hint_cap: 0,
            }
        );

        // Standard Vision VLESS -> exact stock Xray bytes.
        let vision = encode_request_addons("xtls-rprx-vision", 0);
        assert_eq!(vision, b"\x0a\x10xtls-rprx-vision");
        assert_eq!(
            decode_request_addons(&vision).unwrap(),
            RequestAddons {
                flow: "xtls-rprx-vision",
                hint_cap: 0,
            }
        );

        // Plain VLESS with hints v1 -> 2 bytes [0x70, 0x01].
        let plain_hints = encode_request_addons("", CAP_V1);
        assert_eq!(plain_hints, &[0x70, 0x01]);
        assert_eq!(
            decode_request_addons(&plain_hints).unwrap(),
            RequestAddons {
                flow: "",
                hint_cap: CAP_V1,
            }
        );

        // Vision VLESS with hints v1 -> 20 bytes.
        let vision_hints = encode_request_addons("xtls-rprx-vision", CAP_V1);
        assert_eq!(vision_hints.len(), 20);
        assert_eq!(
            decode_request_addons(&vision_hints).unwrap(),
            RequestAddons {
                flow: "xtls-rprx-vision",
                hint_cap: CAP_V1,
            }
        );

        // Unknown protobuf field (e.g. Xray Seed field 2 = 0x12 0x04 "seed") is skipped cleanly.
        let mut with_seed = encode_request_addons("xtls-rprx-vision", CAP_V1);
        with_seed.extend_from_slice(&[0x12, 0x04, b's', b'e', b'e', b'd']);
        assert_eq!(
            decode_request_addons(&with_seed).unwrap(),
            RequestAddons {
                flow: "xtls-rprx-vision",
                hint_cap: CAP_V1,
            }
        );

        // Malformed protobuf rejected.
        assert!(decode_request_addons(&[0x0a, 0x10, b'a']).is_err());
        assert!(decode_request_addons(&[0x0b]).is_err()); // wire type 3 (group)
    }

    #[test]
    fn response_addons_round_trip_and_atomic_pack() {
        assert_eq!(decode_response_addons(&[]).unwrap(), None);

        let hint = NodeHint::from_metrics(Some(0.75), 0.40, 0.30, 0.20, false, 20, 42);
        assert!(hint.has_bandwidth());
        assert!(!hint.is_draining());
        assert_eq!(hint.ttl_secs, 20);
        assert_eq!(hint.seq, 42);

        let wire = encode_response_addons(&hint);
        assert_eq!(wire.len(), RESPONSE_ADDONS_V1_LEN);
        assert_eq!(wire[0], 0x7a);
        assert_eq!(wire[1], 8);
        assert_eq!(decode_response_addons(&wire).unwrap(), Some(hint));

        // Atomic u64 round-trip.
        let packed = hint.to_u64();
        assert_eq!(NodeHint::from_u64(packed), hint);

        // Unknown fields alongside field 15 are ignored.
        let mut extended = vec![0x08, 0x01]; // field 1 varint = 1
        extended.extend_from_slice(&wire);
        assert_eq!(decode_response_addons(&extended).unwrap(), Some(hint));

        // Unsupported version rejected.
        let mut bad = wire;
        bad[2] = 0x20; // version 2
        assert_eq!(
            decode_response_addons(&bad),
            Err(HintError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn composite_load_reflects_both_bandwidth_and_hardware() {
        let idle = NodeHint::from_metrics(Some(0.05), 0.05, 0.10, 0.02, false, 15, 1);
        assert!(idle.composite_load < 30);
        assert!(!idle.is_overloaded());

        // Hardware CPU saturation alone triggers high composite & overloaded flag.
        let cpu_hot = NodeHint::from_metrics(Some(0.10), 0.95, 0.20, 0.10, false, 15, 2);
        assert!(
            cpu_hot.composite_load >= 170,
            "got {}",
            cpu_hot.composite_load
        );
        assert!(cpu_hot.is_overloaded());

        // Hardware RAM saturation alone triggers high composite & overloaded flag.
        let mem_hot = NodeHint::from_metrics(Some(0.10), 0.15, 0.95, 0.10, false, 15, 3);
        assert!(
            mem_hot.composite_load >= 150,
            "got {}",
            mem_hot.composite_load
        );
        assert!(mem_hot.is_overloaded());

        // Bandwidth saturation alone triggers high composite & overloaded flag.
        let bw_hot = NodeHint::from_metrics(Some(0.95), 0.10, 0.15, 0.10, false, 15, 4);
        assert!(
            bw_hot.composite_load >= 190,
            "got {}",
            bw_hot.composite_load
        );
        assert!(bw_hot.is_overloaded());
        assert!(bw_hot.has_bandwidth());

        // Hardware-only (bandwidth unknown) works cleanly.
        let hw_only = NodeHint::from_metrics(None, 0.92, 0.30, 0.20, false, 15, 5);
        assert!(!hw_only.has_bandwidth());
        assert!(hw_only.is_overloaded());
        assert!(hw_only.composite_load >= 190);
    }

    #[test]
    fn scoring_combines_ping_and_overload() {
        let light_a = NodeHint::from_metrics(Some(0.15), 0.15, 0.15, 0.10, false, 15, 1);
        let light_b = NodeHint::from_metrics(Some(0.05), 0.05, 0.05, 0.05, false, 15, 1);

        // Both healthy: lower ping (30ms) beats higher ping (150ms).
        let score_a = effective_delay_ms(30.0, &light_a, 1.0);
        let score_b = effective_delay_ms(150.0, &light_b, 1.0);
        assert!(score_a < score_b, "score_a={score_a} score_b={score_b}");

        // Node A overloaded (90% CPU/BW), Node B healthy with 2x ping (60ms vs 30ms):
        // Node B must win decisively.
        let hot_a = NodeHint::from_metrics(Some(0.92), 0.90, 0.40, 0.30, false, 15, 2);
        let score_hot_a = effective_delay_ms(30.0, &hot_a, 1.0);
        let score_healthy_b = effective_delay_ms(60.0, &light_b, 1.0);
        assert!(
            score_healthy_b < score_hot_a,
            "healthy_b={score_healthy_b} hot_a={score_hot_a}"
        );

        // Decay smoothly returns to raw ping.
        assert_eq!(
            hint_decay(Duration::from_secs(5), Duration::from_secs(15)),
            1.0
        );
        assert!(
            (hint_decay(Duration::from_secs(22), Duration::from_secs(15)) - (8.0 / 15.0)).abs()
                < 1e-6
        );
        assert_eq!(
            hint_decay(Duration::from_secs(30), Duration::from_secs(15)),
            0.0
        );
        assert_eq!(effective_delay_ms(30.0, &hot_a, 0.0), 30.0);

        // Draining node is strongly penalized.
        let draining = NodeHint::from_metrics(Some(0.05), 0.05, 0.05, 0.05, true, 15, 3);
        assert!(effective_delay_ms(10.0, &draining, 1.0) > 5_000.0);
    }

    #[test]
    fn parse_bandwidth_formats() {
        assert_eq!(parse_bandwidth_bps("1Gbit"), Some(1_000_000_000));
        assert_eq!(parse_bandwidth_bps("250Mbit"), Some(250_000_000));
        assert_eq!(parse_bandwidth_bps("100Mbps"), Some(100_000_000));
        assert_eq!(parse_bandwidth_bps("2.5Gbps"), Some(2_500_000_000));
        assert_eq!(parse_bandwidth_bps("100MB/s"), Some(800_000_000));
        assert_eq!(parse_bandwidth_bps("100Mb/s"), Some(100_000_000));
        assert_eq!(parse_bandwidth_bps("1Gb/s"), Some(1_000_000_000));
        assert_eq!(parse_bandwidth_bps("500Kbit"), Some(500_000));
        assert_eq!(parse_bandwidth_bps(""), None);
        assert_eq!(parse_bandwidth_bps("0Mbit"), None);
        assert_eq!(parse_bandwidth_bps("-10Mbit"), None);
        assert_eq!(parse_bandwidth_bps("100bogus"), None);
    }
}
