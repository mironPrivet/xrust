//! `header-custom` item specs and the expression evaluator, ported from Xray.
//!
//! Sans-IO: this module only parses the JSON item lists
//! (`infra/conf/transport_finalmask.go`: `TCPItem`, `UDPItem`,
//! `CustomTransform`) and evaluates items and transforms
//! (`transport/internet/finalmask/header/custom/evaluator.go`). The TCP and
//! UDP wrappers that send, read and match are separate.
//!
//! Where this differs from Go, on purpose:
//! - Go has no limits. Here a value, a `rand`, a `pad` target and all saved
//!   variables together are bounded ([`MAX_VALUE_BYTES`], [`MAX_VARS`],
//!   [`MAX_VARS_BYTES`]) and a transform nests at most [`MAX_EXPR_DEPTH`]
//!   deep, so a hostile config cannot exhaust memory or the stack.
//! - Go's `slice` computes `offset+length` with wrapping; a wrapped sum
//!   panics there, here it is "slice out of bounds".
//! - Go matches JSON keys case-insensitively and reports decode errors in
//!   `encoding/json`'s words; here keys are the exact camelCase names and the
//!   messages are our own.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use serde_json::Value;

use super::{fill_random_bytes, CryptoRef};

/// Longest value: one item, a `rand`, a `pad` target, a `concat` result.
pub const MAX_VALUE_BYTES: usize = 1 << 20;
/// Most distinct variables a context holds.
pub const MAX_VARS: usize = 256;
/// Most bytes all variables of a context hold together.
pub const MAX_VARS_BYTES: usize = 1 << 20;
/// Deepest nesting of `transform` inside `transform`.
pub const MAX_EXPR_DEPTH: usize = 32;
/// Most entries a [`StateStore`] keeps.
pub const MAX_STATE_ENTRIES: usize = 4096;
/// Go's `newStateStore(5 * time.Second)`.
pub const STATE_TTL: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------- values

/// What an expression yields: bytes or an unsigned number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalValue {
    Bytes(Vec<u8>),
    U64(u64),
}

impl EvalValue {
    pub fn into_bytes(self) -> Result<Vec<u8>, String> {
        match self {
            Self::Bytes(b) => Ok(b),
            Self::U64(_) => Err("expr value is not bytes".into()),
        }
    }

    pub fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::U64(n) => Ok(*n),
            Self::Bytes(_) => Err("expr value is not u64".into()),
        }
    }
}

/// Captured variables (`capture` / `reuse`), bounded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vars {
    map: HashMap<String, Vec<u8>>,
    total: usize,
}

impl Vars {
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.map.get(name).map(Vec::as_slice)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total
    }

    /// Stores (or replaces) `name`, within the count and size limits.
    pub fn set(&mut self, name: &str, value: &[u8]) -> Result<(), String> {
        let old = self.map.get(name).map_or(0, Vec::len);
        if old == 0 && !self.map.contains_key(name) && self.map.len() >= MAX_VARS {
            return Err("too many variables".into());
        }
        if self.total - old + value.len() > MAX_VARS_BYTES {
            return Err("variables too large".into());
        }
        self.total = self.total - old + value.len();
        self.map.insert(name.to_owned(), value.to_vec());
        Ok(())
    }

    /// Variable name to byte length (Go's `sizeMapFromEvalContext`).
    pub fn sizes(&self) -> HashMap<String, usize> {
        self.map.iter().map(|(k, v)| (k.clone(), v.len())).collect()
    }
}

/// Variables and metadata an expression is evaluated against.
#[derive(Clone, Debug, Default)]
pub struct EvalCtx {
    pub vars: Vars,
    pub metadata: HashMap<String, u64>,
}

impl EvalCtx {
    pub fn new() -> Self {
        Self::default()
    }

    /// Go's `newEvalContextWithAddrs`: `local_port`/`dst_port_u16` and
    /// `remote_port`/`src_port_u16` always; the `*_ip4_u32` names only for an
    /// IPv4 (or IPv4-mapped) address.
    pub fn with_addrs(local: Option<SocketAddr>, remote: Option<SocketAddr>) -> Self {
        let mut ctx = Self::new();
        for (prefix, alias, addr) in [("local", "dst", local), ("remote", "src", remote)] {
            let Some(addr) = addr else { continue };
            let port = u64::from(addr.port());
            ctx.metadata.insert(format!("{prefix}_port"), port);
            ctx.metadata.insert(format!("{alias}_port_u16"), port);
            let v4 = match addr.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(ip) => ip.to_ipv4_mapped(),
            };
            if let Some(ip) = v4 {
                let n = u64::from(u32::from(ip));
                ctx.metadata.insert(format!("{prefix}_ip4_u32"), n);
                ctx.metadata.insert(format!("{alias}_ip4_u32"), n);
            }
        }
        ctx
    }

    /// A context that starts from saved variables.
    pub fn with_vars(vars: Vars) -> Self {
        Self {
            vars,
            metadata: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct StateEntry {
    vars: Vars,
    expires: Instant,
    stamp: u64,
}

/// Per-connection variables kept between the packets and handshakes of one
/// peer (Go's `stateStore`, keyed by an address string). The caller passes
/// the clock. Go never purges; here the store is capped. Expiry and eviction
/// use a generation queue, so inserting a new peer is O(1) amortized rather
/// than a scan of every saved entry.
#[derive(Clone, Debug)]
pub struct StateStore {
    ttl: Duration,
    entries: HashMap<String, StateEntry>,
    order: VecDeque<(String, u64)>,
    next_stamp: u64,
}

impl Default for StateStore {
    fn default() -> Self {
        Self::new(STATE_TTL)
    }
}

impl StateStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_stamp: 0,
        }
    }

    fn maybe_compact(&mut self) {
        let limit = self.entries.len().saturating_mul(2).max(64);
        if self.order.len() <= limit {
            return;
        }
        let mut live: Vec<(u64, String)> = self
            .entries
            .iter()
            .map(|(key, entry)| (entry.stamp, key.clone()))
            .collect();
        live.sort_unstable_by_key(|(stamp, _)| *stamp);
        self.order = live.into_iter().map(|(stamp, key)| (key, stamp)).collect();
    }

    /// Drops expired records from the oldest end of the generation queue.
    fn purge_expired(&mut self, now: Instant) {
        while let Some((key, stamp)) = self.order.front() {
            match self.entries.get(key) {
                Some(entry) if entry.stamp == *stamp => {
                    if now <= entry.expires {
                        break;
                    }
                    let key = self.order.pop_front().map(|(key, _)| key);
                    if let Some(key) = key {
                        self.entries.remove(&key);
                    }
                }
                _ => {
                    self.order.pop_front();
                }
            }
        }
    }

    fn evict_oldest(&mut self) {
        while let Some((key, stamp)) = self.order.pop_front() {
            if self
                .entries
                .get(&key)
                .is_some_and(|entry| entry.stamp == stamp)
            {
                self.entries.remove(&key);
                return;
            }
        }
        if let Some(key) = self.entries.keys().next().cloned() {
            self.entries.remove(&key);
        }
    }

    /// A copy of the variables for `key`; an expired entry is dropped.
    pub fn get(&mut self, key: &str, now: Instant) -> Option<Vars> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| now > entry.expires);
        if expired {
            self.entries.remove(key);
            self.maybe_compact();
            return None;
        }
        self.entries.get(key).map(|entry| entry.vars.clone())
    }

    pub fn set(&mut self, key: &str, vars: &Vars, now: Instant) {
        // Refresh a live entry in place; an expired one is replaced as new.
        let live = self
            .entries
            .get(key)
            .is_some_and(|entry| now <= entry.expires);
        if live {
            let stamp = self.next_stamp.wrapping_add(1);
            self.next_stamp = stamp;
            if let Some(entry) = self.entries.get_mut(key) {
                entry.vars = vars.clone();
                entry.expires = now + self.ttl;
                entry.stamp = stamp;
            }
            self.order.push_back((key.to_owned(), stamp));
            self.maybe_compact();
            return;
        }
        self.entries.remove(key);
        // Like Go's store, expired records may linger until accessed or the
        // cap is reached; only a full store pays for a cleanup/eviction pass.
        if self.entries.len() >= MAX_STATE_ENTRIES {
            self.purge_expired(now);
            if self.entries.len() >= MAX_STATE_ENTRIES {
                self.evict_oldest();
            }
        }
        let stamp = self.next_stamp.wrapping_add(1);
        self.next_stamp = stamp;
        self.entries.insert(
            key.to_owned(),
            StateEntry {
                vars: vars.clone(),
                expires: now + self.ttl,
                stamp,
            },
        );
        self.order.push_back((key.to_owned(), stamp));
        self.maybe_compact();
    }

    /// Whether `key` has a live entry (no copy of the variables); an expired
    /// entry is dropped.
    pub fn contains(&mut self, key: &str, now: Instant) -> bool {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| now > entry.expires);
        if expired {
            self.entries.remove(key);
            self.maybe_compact();
            return false;
        }
        self.entries.contains_key(key)
    }

    /// Drops the entry for `key`.
    pub fn remove(&mut self, key: &str) {
        self.entries.remove(key);
        self.maybe_compact();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ----------------------------------------------------------- expressions

/// A `transform`: `{"op": ..., "args": [...]}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expr {
    pub op: String,
    pub args: Vec<ExprArg>,
}

/// One argument of a transform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExprArg {
    /// `{"bytes": ..., "type": ...}`
    Bytes(Vec<u8>),
    /// `{"u64": n}`
    U64(u64),
    /// `{"reuse": "name"}`: a captured variable.
    Var(String),
    /// `{"metadata": "name"}`
    Metadata(String),
    /// `{"transform": {...}}`
    Expr(Expr),
}

impl Expr {
    /// Go's `buildCustomTransform` for a non-null JSON value.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        Self::build(value, 1)
    }

    fn build(value: &Value, depth: usize) -> Result<Self, String> {
        if depth > MAX_EXPR_DEPTH {
            return Err("transform nested too deeply".into());
        }
        let obj = as_object(value, "transform")?;
        let op = get_string(obj, "op")?;
        if op.is_empty() {
            return Err("transform op is required".into());
        }
        let args = match obj.get("args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => a.iter().collect(),
            Some(_) => return Err("field args: expected array".into()),
        };
        if args.is_empty() {
            return Err("transform args are required".into());
        }
        let args = args
            .into_iter()
            .map(|a| ExprArg::build(a, depth))
            .collect::<Result<_, _>>()?;
        Ok(Self { op, args })
    }

    /// Go's `evaluateExpr`.
    pub fn eval(&self, ctx: &mut EvalCtx) -> Result<EvalValue, String> {
        let args = &self.args;
        match self.op.as_str() {
            "concat" => {
                let mut out = Vec::new();
                for arg in args {
                    out.extend(arg.eval(ctx)?.into_bytes()?);
                    if out.len() > MAX_VALUE_BYTES {
                        return Err("value too large".into());
                    }
                }
                Ok(EvalValue::Bytes(out))
            }
            "slice" => {
                let [source, offset, length] = eval_n::<3>(args, "slice expects 3 args", ctx)?;
                let source = source.into_bytes()?;
                let offset = offset.as_u64()?;
                let length = length.as_u64()?;
                let end = offset
                    .checked_add(length)
                    .filter(|end| *end <= source.len() as u64)
                    .ok_or("slice out of bounds")?;
                Ok(EvalValue::Bytes(
                    source[offset as usize..end as usize].to_vec(),
                ))
            }
            "xor16" => xor(args, 0xFFFF, "xor16 overflow", ctx),
            "xor32" => xor(args, 0xFFFF_FFFF, "xor32 overflow", ctx),
            "be16" => pack(args, "be16", 2, false, ctx),
            "be32" => pack(args, "be32", 4, false, ctx),
            "le16" => pack(args, "le16", 2, true, ctx),
            "le32" => pack(args, "le32", 4, true, ctx),
            "le64" => pack(args, "le64", 8, true, ctx),
            "pad" => {
                let [source, target, fill] = eval_n::<3>(args, "pad expects 3 args", ctx)?;
                let source = source.into_bytes()?;
                let target = target.as_u64()?;
                let fill = fill.into_bytes()?;
                if fill.is_empty() {
                    return Err("pad fill must not be empty".into());
                }
                if target < source.len() as u64 {
                    return Err("pad target shorter than source".into());
                }
                if target > MAX_VALUE_BYTES as u64 {
                    return Err("pad target too large".into());
                }
                let target = target as usize;
                let mut out = source;
                while out.len() < target {
                    let take = fill.len().min(target - out.len());
                    out.extend_from_slice(&fill[..take]);
                }
                Ok(EvalValue::Bytes(out))
            }
            "truncate" => {
                let [source, length] = eval_n::<2>(args, "truncate expects 2 args", ctx)?;
                let mut source = source.into_bytes()?;
                let length = length.as_u64()?;
                if length > source.len() as u64 {
                    return Err("truncate out of bounds".into());
                }
                source.truncate(length as usize);
                Ok(EvalValue::Bytes(source))
            }
            "add" => binary(args, "add expects 2 args", ctx, |l, r| {
                l.checked_add(r).ok_or_else(|| "add overflow".to_string())
            }),
            "sub" => binary(args, "sub expects 2 args", ctx, |l, r| {
                l.checked_sub(r).ok_or_else(|| "sub underflow".to_string())
            }),
            "and" => binary(args, "and expects 2 args", ctx, |l, r| Ok(l & r)),
            "or" => binary(args, "or expects 2 args", ctx, |l, r| Ok(l | r)),
            "shl" => shift(args, "shl expects 2 args", ctx, |v, s| {
                if v > u64::MAX >> s {
                    return Err("shl overflow".into());
                }
                Ok(v << s)
            }),
            "shr" => shift(args, "shr expects 2 args", ctx, |v, s| Ok(v >> s)),
            other => Err(format!("unsupported expr op: {other}")),
        }
    }

    /// Go's `measureExpr`: the byte length without evaluating.
    pub fn measure(&self, sizes: &HashMap<String, usize>) -> Result<usize, String> {
        let literal = |i: usize, what: &str| match self.args[i] {
            ExprArg::U64(n) => cap_size(n),
            _ => Err(format!("{what} length must be u64")),
        };
        match self.op.as_str() {
            "concat" => self.args.iter().try_fold(0usize, |total, arg| {
                cap_size(total as u64 + arg.measure(sizes)? as u64)
            }),
            "slice" => {
                if self.args.len() != 3 {
                    return Err("slice expects 3 args".into());
                }
                literal(2, "slice")
            }
            "be16" | "le16" => Ok(2),
            "be32" | "le32" => Ok(4),
            "le64" => Ok(8),
            "pad" => {
                if self.args.len() != 3 {
                    return Err("pad expects 3 args".into());
                }
                literal(1, "pad")
            }
            "truncate" => {
                if self.args.len() != 2 {
                    return Err("truncate expects 2 args".into());
                }
                literal(1, "truncate")
            }
            other => Err(format!("expr size is not bytes for op: {other}")),
        }
    }
}

impl ExprArg {
    /// Go's `buildCustomTransformArg`: exactly one of `bytes`, `u64`,
    /// `reuse`, `metadata`, `transform`.
    fn build(value: &Value, depth: usize) -> Result<Self, String> {
        // A JSON `null` decodes to an empty Go struct: no value set.
        let obj = as_object(value, "transform arg")?;
        let kind = get_string(obj, "type")?;
        let bytes = obj.get("bytes");
        let u64v = match obj.get("u64") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or("field u64: expected unsigned integer")?),
        };
        let reuse = get_string(obj, "reuse")?;
        let metadata = get_string(obj, "metadata")?;
        let transform = obj.get("transform").filter(|v| !v.is_null());

        let kinds = usize::from(bytes.is_some())
            + usize::from(u64v.is_some())
            + usize::from(!reuse.is_empty())
            + usize::from(!metadata.is_empty())
            + usize::from(transform.is_some());
        if kinds != 1 {
            return Err("transform arg must set exactly one value".into());
        }
        if bytes.is_some() {
            return Ok(Self::Bytes(parse_byte_slice(&kind, bytes)?));
        }
        if let Some(n) = u64v {
            return Ok(Self::U64(n));
        }
        if !reuse.is_empty() {
            validate_var_name(&reuse)?;
            return Ok(Self::Var(reuse));
        }
        if !metadata.is_empty() {
            return Ok(Self::Metadata(metadata));
        }
        let nested = transform.expect("one kind is set");
        Ok(Self::Expr(Expr::build(nested, depth + 1)?))
    }

    /// Go's `evaluateExprArg`.
    pub fn eval(&self, ctx: &mut EvalCtx) -> Result<EvalValue, String> {
        match self {
            Self::Bytes(b) => Ok(EvalValue::Bytes(b.clone())),
            Self::U64(n) => Ok(EvalValue::U64(*n)),
            Self::Var(name) => match ctx.vars.get(name) {
                Some(v) => Ok(EvalValue::Bytes(v.to_vec())),
                None => Err(format!("unknown variable: {name}")),
            },
            Self::Metadata(name) => match ctx.metadata.get(name) {
                Some(n) => Ok(EvalValue::U64(*n)),
                None => Err(format!("unknown metadata: {name}")),
            },
            Self::Expr(e) => e.eval(ctx),
        }
    }

    fn measure(&self, sizes: &HashMap<String, usize>) -> Result<usize, String> {
        match self {
            Self::Bytes(b) => Ok(b.len()),
            Self::U64(_) => Err("u64 arg has no byte width".into()),
            Self::Var(name) => sizes
                .get(name)
                .copied()
                .ok_or_else(|| format!("unknown variable: {name}")),
            Self::Metadata(name) => Err(format!("metadata not implemented: {name}")),
            Self::Expr(e) => e.measure(sizes),
        }
    }
}

/// A measured length, within [`MAX_VALUE_BYTES`] (Go would allocate it).
fn cap_size(n: u64) -> Result<usize, String> {
    if n > MAX_VALUE_BYTES as u64 {
        return Err("size out of range".into());
    }
    Ok(n as usize)
}

/// Evaluates all of `args` first (so an argument error beats a type error,
/// as in Go), after checking the count.
fn eval_n<const N: usize>(
    args: &[ExprArg],
    count_err: &str,
    ctx: &mut EvalCtx,
) -> Result<[EvalValue; N], String> {
    if args.len() != N {
        return Err(count_err.into());
    }
    let mut out = Vec::with_capacity(N);
    for arg in args {
        out.push(arg.eval(ctx)?);
    }
    out.try_into().map_err(|_| count_err.to_string())
}

fn binary(
    args: &[ExprArg],
    count_err: &str,
    ctx: &mut EvalCtx,
    op: impl FnOnce(u64, u64) -> Result<u64, String>,
) -> Result<EvalValue, String> {
    let [l, r] = eval_n::<2>(args, count_err, ctx)?;
    op(l.as_u64()?, r.as_u64()?).map(EvalValue::U64)
}

fn shift(
    args: &[ExprArg],
    count_err: &str,
    ctx: &mut EvalCtx,
    op: impl FnOnce(u64, u32) -> Result<u64, String>,
) -> Result<EvalValue, String> {
    let [v, s] = eval_n::<2>(args, count_err, ctx)?;
    let (v, s) = (v.as_u64()?, s.as_u64()?);
    if s >= 64 {
        return Err("shift out of range".into());
    }
    op(v, s as u32).map(EvalValue::U64)
}

fn xor(
    args: &[ExprArg],
    mask: u64,
    overflow: &str,
    ctx: &mut EvalCtx,
) -> Result<EvalValue, String> {
    let [l, r] = eval_n::<2>(args, "xor expects 2 args", ctx)?;
    let (l, r) = (l.as_u64()?, r.as_u64()?);
    if l > mask || r > mask {
        return Err(overflow.into());
    }
    Ok(EvalValue::U64((l ^ r) & mask))
}

fn pack(
    args: &[ExprArg],
    name: &str,
    width: usize,
    little: bool,
    ctx: &mut EvalCtx,
) -> Result<EvalValue, String> {
    if args.len() != 1 {
        return Err(format!("{name} expects 1 arg"));
    }
    let n = args[0].eval(ctx)?.as_u64()?;
    if width < 8 && n >> (width * 8) != 0 {
        return Err(format!("{name} overflow"));
    }
    let bytes = if little {
        n.to_le_bytes()[..width].to_vec()
    } else {
        n.to_be_bytes()[8 - width..].to_vec()
    };
    Ok(EvalValue::Bytes(bytes))
}

// ----------------------------------------------------------------- items

/// How a `packet` is written (`type`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PacketKind {
    /// `""` or `"array"`: a byte array (or a base64 string, as Go's JSON).
    #[default]
    Array,
    Str,
    Hex,
    Base64,
}

/// One `header-custom` item: `clients`/`servers`/`errors` entry of TCP or
/// `client`/`server` entry of UDP. At most one of `rand`, `packet`, `reuse`,
/// `transform` is set; `capture` stores the item's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomItem {
    /// `delay` in milliseconds (TCP only; `(0, 0)` for UDP).
    pub delay: (i64, i64),
    /// `rand`: number of random bytes (> 0 means this kind).
    pub rand: i32,
    /// `randRange`; `None` is all bytes, see [`CustomItem::rand_bounds`].
    pub rand_range: Option<(u8, u8)>,
    pub kind: PacketKind,
    pub packet: Vec<u8>,
    pub capture: String,
    pub reuse: String,
    pub transform: Option<Expr>,
}

/// An item's JSON fields as decoded, before validation and build.
struct Raw<'a> {
    delay: (i64, i64),
    rand: i32,
    rand_range: Option<(i64, i64)>,
    capture: String,
    kind: String,
    reuse: String,
    packet: Option<&'a Value>,
    transform: Option<&'a Value>,
}

impl<'a> Raw<'a> {
    fn decode(value: &'a Value, tcp: bool) -> Result<Self, String> {
        // `null` is an empty item; `Value::get` on it finds nothing.
        let obj = as_object(value, "item")?;
        let range = |key: &str| match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => parse_int32_range(v).map(Some),
        };
        let rand = match obj.get("rand") {
            None | Some(Value::Null) => 0,
            Some(v) => v
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or("field rand: expected int32")?,
        };
        Ok(Self {
            delay: if tcp {
                range("delay")?.unwrap_or((0, 0))
            } else {
                (0, 0)
            },
            rand,
            rand_range: range("randRange")?,
            capture: get_string(obj, "capture")?,
            kind: get_string(obj, "type")?,
            reuse: get_string(obj, "reuse")?,
            // A present `null` still counts, as `json.RawMessage("null")`.
            packet: obj.get("packet"),
            transform: obj.get("transform").filter(|v| !v.is_null()),
        })
    }

    /// Go's `validateCustomItemSpec`.
    fn validate(&self) -> Result<(), String> {
        validate_var_name(&self.capture)?;
        validate_var_name(&self.reuse)?;
        let kinds = usize::from(self.packet.is_some())
            + usize::from(self.rand > 0)
            + usize::from(!self.reuse.is_empty())
            + usize::from(self.transform.is_some());
        if kinds > 1 || (kinds == 0 && !self.capture.is_empty()) {
            return Err("exactly one item kind must be set".into());
        }
        Ok(())
    }

    fn build(self) -> Result<CustomItem, String> {
        let rand_range = match self.rand_range {
            None => None,
            Some((from, to)) => {
                if from < 0 || to > 255 {
                    return Err("invalid randRange".into());
                }
                Some((from as u8, to as u8))
            }
        };
        if usize::try_from(self.rand).is_ok_and(|n| n > MAX_VALUE_BYTES) {
            return Err("rand too large".into());
        }
        let (kind, packet) = parse_packet(&self.kind, self.packet)?;
        let transform = self.transform.map(Expr::from_value).transpose()?;
        Ok(CustomItem {
            delay: self.delay,
            rand: self.rand,
            rand_range,
            kind,
            packet,
            capture: self.capture,
            reuse: self.reuse,
            transform,
        })
    }
}

impl CustomItem {
    /// Parses and validates one item as Go's `Build` does: `tcp` selects the
    /// TCP item (with `delay`) or the UDP item.
    pub fn from_value(value: &Value, tcp: bool) -> Result<Self, String> {
        let raw = Raw::decode(value, tcp)?;
        raw.validate()?;
        raw.build()
    }

    /// Parses a JSON array of items. As in Go, all items are decoded, then
    /// all validated, then all built, so the first error is the same.
    pub fn list_from_value(value: &Value, tcp: bool) -> Result<Vec<Self>, String> {
        let items = match value {
            Value::Null => return Ok(Vec::new()),
            Value::Array(a) => a,
            _ => return Err("expected an array of items".into()),
        };
        let raws = items
            .iter()
            .map(|v| Raw::decode(v, tcp))
            .collect::<Result<Vec<_>, _>>()?;
        raws.iter().try_for_each(Raw::validate)?;
        raws.into_iter().map(Raw::build).collect()
    }

    /// `randRange` with the Go default `0..=255`.
    pub fn rand_bounds(&self) -> (u8, u8) {
        self.rand_range.unwrap_or((0, 255))
    }

    /// Go's `evaluateItem`: the bytes this item puts on the wire; a
    /// `capture` is stored in the context.
    pub fn evaluate(&self, ctx: &mut EvalCtx, crypto: CryptoRef) -> Result<Vec<u8>, String> {
        let value = if self.rand > 0 {
            let (lo, hi) = self.rand_bounds();
            fill_random_bytes(crypto, self.rand as usize, lo, hi)
        } else if !self.packet.is_empty() {
            self.packet.clone()
        } else if !self.reuse.is_empty() {
            match ctx.vars.get(&self.reuse) {
                Some(v) => v.to_vec(),
                None => return Err(format!("unknown variable: {}", self.reuse)),
            }
        } else if let Some(expr) = &self.transform {
            expr.eval(ctx)?.into_bytes()?
        } else {
            Vec::new()
        };
        if !self.capture.is_empty() {
            ctx.vars.set(&self.capture, &value)?;
        }
        Ok(value)
    }

    /// Go's `measureItem`: the item's byte length given the sizes of the
    /// variables so far; a `capture` records its size.
    pub fn measure(&self, sizes: &mut HashMap<String, usize>) -> Result<usize, String> {
        let size = if self.rand > 0 {
            self.rand as usize
        } else if !self.packet.is_empty() {
            self.packet.len()
        } else if !self.reuse.is_empty() {
            *sizes
                .get(&self.reuse)
                .ok_or_else(|| format!("unknown variable: {}", self.reuse))?
        } else if let Some(expr) = &self.transform {
            expr.measure(sizes)?
        } else {
            0
        };
        let size = cap_size(size as u64)?;
        if !self.capture.is_empty() {
            sizes.insert(self.capture.clone(), size);
        }
        Ok(size)
    }
}

/// Evaluates items in order and concatenates them (Go's
/// `evaluateUDPItemsWithContext` / `evaluateTCPSequence`).
pub fn evaluate_items(
    items: &[CustomItem],
    ctx: &mut EvalCtx,
    crypto: CryptoRef,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for item in items {
        out.extend(item.evaluate(ctx, crypto)?);
    }
    Ok(out)
}

/// Go's `measureUDPItemsWithFallback`: total length of `items`, starting
/// from the variable sizes in `fallback`.
pub fn measure_items(
    items: &[CustomItem],
    fallback: &HashMap<String, usize>,
) -> Result<usize, String> {
    let mut sizes = fallback.clone();
    items.iter().try_fold(0usize, |total, item| {
        cap_size(total as u64 + item.measure(&mut sizes)? as u64)
    })
}

// --------------------------------------------------------------- parsing

/// Checks that `value` decodes as a Go struct: an object, or `null` (all
/// fields absent). Fields are then read with `Value::get`.
fn as_object<'a>(value: &'a Value, what: &str) -> Result<&'a Value, String> {
    if value.is_object() || value.is_null() {
        Ok(value)
    } else {
        Err(format!("{what}: expected a JSON object"))
    }
}

/// A string field; absent and `null` are the empty string.
fn get_string(obj: &Value, key: &str) -> Result<String, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("field {key}: expected string")),
    }
}

/// Go's `validateCustomVarName`: empty or `^[A-Za-z_][A-Za-z0-9_]*$`.
pub fn validate_var_name(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let ok = match chars.next() {
        None => true,
        Some(c) => {
            (c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
    };
    if ok {
        Ok(())
    } else {
        Err("invalid variable name".into())
    }
}

/// Go's `Int32Range` (`"1-2"`, `"-5--1"`, `""` or a plain integer), ordered
/// so that `from <= to`.
pub fn parse_int32_range(value: &Value) -> Result<(i64, i64), String> {
    let bad = || {
        "Invalid integer range, expected either string of form \"1-2\" or plain integer."
            .to_string()
    };
    // Go: `strconv.Atoi` (64-bit), then `int32(...)` truncates.
    let int32 = |s: &str| s.parse::<i64>().ok().map(|n| i64::from(n as i32));
    let (a, b) = match value {
        Value::Number(n) => {
            let n = n
                .as_i64()
                .filter(|n| i32::try_from(*n).is_ok())
                .ok_or_else(bad)?;
            (n, n)
        }
        Value::String(s) if s.is_empty() => (0, 0),
        Value::String(s) => {
            if let Some(n) = int32(s) {
                (n, n)
            } else {
                // A leading "-" belongs to the first number.
                let parts: Vec<&str> = if s.starts_with('-') {
                    let p: Vec<&str> = s.splitn(3, '-').collect();
                    if p.len() < 3 {
                        vec![s]
                    } else {
                        let first = &s[..1 + p[1].len()];
                        vec![first, p[2]]
                    }
                } else {
                    s.splitn(2, '-').collect()
                };
                match parts.as_slice() {
                    [l, r] => int32(l).zip(int32(r)).ok_or_else(bad)?,
                    _ => return Err(bad()),
                }
            }
        }
        _ => return Err(bad()),
    };
    Ok((a.min(b), a.max(b)))
}

const GO_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    // Go skips \r and \n.
    let clean: String = text.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
    GO_BASE64
        .decode(clean)
        .map_err(|_| "illegal base64 data in packet".to_string())
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let invalid = || "encoding/hex: invalid byte in packet".to_string();
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2).filter(|p| p.len() == 2) {
        let hi = nibble(pair[0]).ok_or_else(invalid)?;
        let lo = nibble(pair[1]).ok_or_else(invalid)?;
        out.push(hi << 4 | lo);
    }
    if bytes.len() % 2 == 1 {
        if nibble(bytes[bytes.len() - 1]).is_none() {
            return Err(invalid());
        }
        return Err("encoding/hex: odd length hex string".into());
    }
    Ok(out)
}

/// The packet kind of a `type` string (case-insensitive).
fn packet_kind(kind: &str) -> Result<PacketKind, String> {
    match kind.to_lowercase().as_str() {
        "" | "array" => Ok(PacketKind::Array),
        "str" => Ok(PacketKind::Str),
        "hex" => Ok(PacketKind::Hex),
        "base64" => Ok(PacketKind::Base64),
        _ => Err("unknown type".into()),
    }
}

/// Go's `PraseByteSlice`: `data` is the raw `packet`/`bytes` field (absent
/// is `None`, JSON `null` is the empty packet).
pub fn parse_byte_slice(kind: &str, data: Option<&Value>) -> Result<Vec<u8>, String> {
    parse_packet(kind, data).map(|(_, bytes)| bytes)
}

fn parse_packet(kind: &str, data: Option<&Value>) -> Result<(PacketKind, Vec<u8>), String> {
    let kind = packet_kind(kind)?;
    let text = |v: &Value| match v {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        _ => Err("packet: expected a JSON string".to_string()),
    };
    let bytes = match (kind, data) {
        (PacketKind::Array, None | Some(Value::Null)) => Vec::new(),
        (PacketKind::Array, Some(Value::String(s))) => decode_base64(s)?,
        (PacketKind::Array, Some(Value::Array(items))) => items
            .iter()
            .map(|v| match v {
                Value::Null => Ok(0),
                v => v
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| "packet array elements must be bytes".to_string()),
            })
            .collect::<Result<_, _>>()?,
        (PacketKind::Array, Some(_)) => return Err("packet: expected a byte array".into()),
        (_, None) => return Err("unexpected end of JSON input".into()),
        (PacketKind::Str, Some(v)) => text(v)?.into_bytes(),
        (PacketKind::Hex, Some(v)) => decode_hex(&text(v)?)?,
        (PacketKind::Base64, Some(v)) => decode_base64(&text(v)?)?,
    };
    Ok((kind, bytes))
}

#[cfg(test)]
mod tests {
    use super::super::test_crypto::CRYPTO;
    use super::*;
    use serde_json::json;

    fn u(n: u64) -> Value {
        json!({"u64": n})
    }

    fn b(bytes: &[u8]) -> Value {
        json!({"bytes": bytes})
    }

    fn t(op: &str, args: Vec<Value>) -> Value {
        json!({"op": op, "args": args})
    }

    fn sub(op: &str, args: Vec<Value>) -> Value {
        json!({"transform": t(op, args)})
    }

    fn eval_ctx(v: Value, ctx: &mut EvalCtx) -> Result<EvalValue, String> {
        Expr::from_value(&v)?.eval(ctx)
    }

    fn eval(v: Value) -> Result<EvalValue, String> {
        eval_ctx(v, &mut EvalCtx::new())
    }

    fn bytes(v: Value) -> Vec<u8> {
        eval(v).unwrap().into_bytes().unwrap()
    }

    fn num(v: Value) -> u64 {
        eval(v).unwrap().as_u64().unwrap()
    }

    fn err(v: Value) -> String {
        eval(v).unwrap_err()
    }

    // ---- ops: happy paths

    #[test]
    fn concat_preserves_order() {
        // Go: TestEvaluatorConcatPreservesOrder
        let v = t("concat", vec![b(b"ab"), b(b"cd"), b(b"ef")]);
        assert_eq!(bytes(v), b"abcdef");
    }

    #[test]
    fn concat_of_one_and_of_values() {
        assert_eq!(bytes(t("concat", vec![b(&[])])), b"");
        assert_eq!(
            bytes(t("concat", vec![sub("be16", vec![u(1)]), b(&[9])])),
            [0, 1, 9]
        );
    }

    #[test]
    fn slice_returns_window() {
        // Go: TestEvaluatorSliceReturnsWindow
        assert_eq!(
            bytes(t("slice", vec![b(&[1, 2, 3, 4]), u(1), u(2)])),
            [2, 3]
        );
        assert_eq!(
            bytes(t("slice", vec![b(&[1, 2, 3, 4]), u(4), u(0)])),
            [0u8; 0]
        );
        assert_eq!(
            bytes(t("slice", vec![b(&[1, 2, 3, 4]), u(0), u(4)])),
            [1, 2, 3, 4]
        );
    }

    #[test]
    fn xor_and_pack() {
        // Go: TestEvaluatorBeXorProducesExpectedBytes
        let x = sub("xor16", vec![u(0x1234), u(0xFFFF)]);
        assert_eq!(bytes(t("be16", vec![x])), [0xED, 0xCB]);
        assert_eq!(num(t("xor16", vec![u(0xF0F0), u(0x0FF0)])), 0xFF00);
        assert_eq!(
            num(t("xor32", vec![u(0xFFFF_FFFF), u(0x0F0F_0F0F)])),
            0xF0F0_F0F0
        );
        assert_eq!(bytes(t("be32", vec![u(0x0102_0304)])), [1, 2, 3, 4]);
        assert_eq!(bytes(t("be16", vec![u(0xFFFF)])), [0xFF, 0xFF]);
        assert_eq!(bytes(t("le32", vec![u(0xFFFF_FFFF)])), [0xFF; 4]);
    }

    #[test]
    fn little_endian_packs() {
        // Go: TestEvaluatorLittleEndianProducesExpectedBytes
        let v = t(
            "concat",
            vec![
                sub("le16", vec![u(0x1234)]),
                sub("le32", vec![u(0xA1B2_C3D4)]),
                sub("le64", vec![u(0x0102_0304_0506_0708)]),
            ],
        );
        assert_eq!(
            bytes(v),
            [0x34, 0x12, 0xD4, 0xC3, 0xB2, 0xA1, 8, 7, 6, 5, 4, 3, 2, 1]
        );
        assert_eq!(bytes(t("le64", vec![u(u64::MAX)])), [0xFF; 8]);
    }

    #[test]
    fn pad_and_truncate_shape_bytes() {
        // Go: TestEvaluatorPadAndTruncateShapeBytes
        let v = t(
            "concat",
            vec![
                sub("pad", vec![b(&[0xAA, 0xBB]), u(5), b(&[0xCC, 0xDD])]),
                sub("truncate", vec![b(&[1, 2, 3, 4]), u(2)]),
            ],
        );
        assert_eq!(bytes(v), [0xAA, 0xBB, 0xCC, 0xDD, 0xCC, 1, 2]);
        // Target equal to the source length is a copy; fill longer than gap.
        assert_eq!(bytes(t("pad", vec![b(&[1]), u(1), b(&[9])])), [1]);
        assert_eq!(bytes(t("pad", vec![b(&[]), u(3), b(&[7, 8])])), [7, 8, 7]);
        assert_eq!(bytes(t("truncate", vec![b(&[1, 2]), u(0)])), [0u8; 0]);
        assert_eq!(bytes(t("truncate", vec![b(&[1, 2]), u(2)])), [1, 2]);
    }

    #[test]
    fn arithmetic_and_bitwise() {
        // Go: TestEvaluatorArithmeticAndBitwiseProduceExpectedBytes
        assert_eq!(num(t("add", vec![u(1), u(2)])), 3);
        assert_eq!(num(t("sub", vec![u(10), u(3)])), 7);
        assert_eq!(num(t("and", vec![u(0xF0F0), u(0x0FF0)])), 0x00F0);
        assert_eq!(num(t("or", vec![u(0xF0F0), u(0x0FF0)])), 0xFFF0);
        assert_eq!(num(t("shl", vec![u(1), u(8)])), 256);
        assert_eq!(num(t("shr", vec![u(0x80), u(7)])), 1);
        let v = t(
            "or",
            vec![
                sub("shl", vec![u(1), u(8)]),
                sub("shr", vec![u(0x80), u(7)]),
            ],
        );
        assert_eq!(bytes(t("be16", vec![json!({"transform": v})])), [1, 1]);
    }

    #[test]
    fn numeric_edges() {
        assert_eq!(num(t("add", vec![u(u64::MAX), u(0)])), u64::MAX);
        assert_eq!(num(t("sub", vec![u(5), u(5)])), 0);
        assert_eq!(num(t("shl", vec![u(1), u(63)])), 1 << 63);
        assert_eq!(num(t("shl", vec![u(0), u(63)])), 0);
        assert_eq!(num(t("shl", vec![u(u64::MAX >> 4), u(4)])), !0xFu64);
        assert_eq!(num(t("shr", vec![u(u64::MAX), u(63)])), 1);
        assert_eq!(num(t("shr", vec![u(7), u(0)])), 7);
        assert_eq!(num(t("and", vec![u(u64::MAX), u(u64::MAX)])), u64::MAX);
    }

    // ---- ops: errors

    #[test]
    fn slice_errors() {
        let e = |a, o, l| err(t("slice", vec![b(a), u(o), u(l)]));
        assert_eq!(e(&[1, 2], 1, 2), "slice out of bounds");
        assert_eq!(e(&[1, 2], 3, 0), "slice out of bounds");
        // Go wraps offset+length and then panics; here it is an error.
        assert_eq!(e(&[1, 2], u64::MAX, 2), "slice out of bounds");
        assert_eq!(err(t("slice", vec![b(&[1]), u(0)])), "slice expects 3 args");
        assert_eq!(
            err(t("slice", vec![u(0), u(0), u(0)])),
            "expr value is not bytes"
        );
        assert_eq!(
            err(t("slice", vec![b(&[1]), b(&[0]), u(0)])),
            "expr value is not u64"
        );
        assert_eq!(
            err(t("slice", vec![b(&[1]), u(0), b(&[0])])),
            "expr value is not u64"
        );
    }

    #[test]
    fn overflow_and_underflow() {
        assert_eq!(err(t("add", vec![u(u64::MAX), u(1)])), "add overflow");
        assert_eq!(err(t("sub", vec![u(1), u(2)])), "sub underflow");
        assert_eq!(err(t("shl", vec![u(2), u(63)])), "shl overflow");
        assert_eq!(err(t("shl", vec![u(1 << 63), u(1)])), "shl overflow");
        assert_eq!(err(t("xor16", vec![u(0x1_0000), u(0)])), "xor16 overflow");
        assert_eq!(err(t("xor16", vec![u(0), u(0x1_0000)])), "xor16 overflow");
        assert_eq!(
            err(t("xor32", vec![u(0x1_0000_0000), u(0)])),
            "xor32 overflow"
        );
        assert_eq!(err(t("be16", vec![u(0x1_0000)])), "be16 overflow");
        assert_eq!(err(t("le16", vec![u(0x1_0000)])), "le16 overflow");
        assert_eq!(err(t("be32", vec![u(0x1_0000_0000)])), "be32 overflow");
        assert_eq!(err(t("le32", vec![u(0x1_0000_0000)])), "le32 overflow");
    }

    #[test]
    fn shifts_at_or_past_width() {
        assert_eq!(err(t("shl", vec![u(1), u(64)])), "shift out of range");
        assert_eq!(err(t("shr", vec![u(1), u(64)])), "shift out of range");
        assert_eq!(err(t("shl", vec![u(0), u(100)])), "shift out of range");
        assert_eq!(err(t("shr", vec![u(1), u(u64::MAX)])), "shift out of range");
    }

    #[test]
    fn pad_and_truncate_errors() {
        assert_eq!(
            err(t("pad", vec![b(&[1]), u(4), b(&[])])),
            "pad fill must not be empty"
        );
        assert_eq!(
            err(t("pad", vec![b(&[1, 2, 3]), u(2), b(&[0])])),
            "pad target shorter than source"
        );
        assert_eq!(
            err(t(
                "pad",
                vec![b(&[1]), u(MAX_VALUE_BYTES as u64 + 1), b(&[0])]
            )),
            "pad target too large"
        );
        assert_eq!(
            bytes(t("pad", vec![b(&[]), u(MAX_VALUE_BYTES as u64), b(&[0])])).len(),
            MAX_VALUE_BYTES
        );
        assert_eq!(err(t("pad", vec![b(&[1]), u(4)])), "pad expects 3 args");
        assert_eq!(
            err(t("truncate", vec![b(&[1, 2]), u(3)])),
            "truncate out of bounds"
        );
        assert_eq!(
            err(t("truncate", vec![b(&[1, 2])])),
            "truncate expects 2 args"
        );
        assert_eq!(
            err(t("truncate", vec![u(1), u(1)])),
            "expr value is not bytes"
        );
    }

    #[test]
    fn concat_size_limit() {
        let big = vec![0u8; MAX_VALUE_BYTES / 2 + 1];
        assert_eq!(err(t("concat", vec![b(&big), b(&big)])), "value too large");
    }

    #[test]
    fn arg_counts_and_types() {
        // Go: TestEvaluatorRejectsInvalidArgType
        assert_eq!(err(t("be16", vec![b(&[1])])), "expr value is not u64");
        assert_eq!(err(t("be16", vec![u(1), u(2)])), "be16 expects 1 arg");
        assert_eq!(err(t("le64", vec![u(1), u(2)])), "le64 expects 1 arg");
        assert_eq!(err(t("add", vec![u(1)])), "add expects 2 args");
        assert_eq!(err(t("sub", vec![u(1), u(2), u(3)])), "sub expects 2 args");
        assert_eq!(err(t("and", vec![u(1)])), "and expects 2 args");
        assert_eq!(err(t("or", vec![u(1)])), "or expects 2 args");
        assert_eq!(err(t("shl", vec![u(1)])), "shl expects 2 args");
        assert_eq!(err(t("shr", vec![u(1)])), "shr expects 2 args");
        assert_eq!(err(t("xor16", vec![u(1)])), "xor expects 2 args");
        assert_eq!(
            err(t("xor32", vec![u(1), u(2), u(3)])),
            "xor expects 2 args"
        );
        assert_eq!(err(t("add", vec![b(&[1]), u(1)])), "expr value is not u64");
        assert_eq!(err(t("add", vec![u(1), b(&[1])])), "expr value is not u64");
        assert_eq!(
            err(t("concat", vec![b(&[1]), u(1)])),
            "expr value is not bytes"
        );
    }

    #[test]
    fn unknown_op() {
        assert_eq!(err(t("nop", vec![u(1)])), "unsupported expr op: nop");
        // Case matters.
        assert_eq!(
            err(t("Concat", vec![b(&[1])])),
            "unsupported expr op: Concat"
        );
    }

    #[test]
    fn arg_error_beats_type_error() {
        // Go evaluates every arg before it looks at types.
        assert_eq!(
            err(t("add", vec![b(&[1]), json!({"reuse": "nope"})])),
            "unknown variable: nope"
        );
    }

    // ---- variables and metadata

    #[test]
    fn variables_and_metadata() {
        let mut ctx = EvalCtx::new();
        ctx.vars.set("txid", &[1, 2, 3]).unwrap();
        ctx.metadata.insert("m".into(), 7);
        let v = eval_ctx(
            t(
                "concat",
                vec![
                    json!({"reuse": "txid"}),
                    sub("be16", vec![json!({"metadata": "m"})]),
                ],
            ),
            &mut ctx,
        )
        .unwrap();
        assert_eq!(v, EvalValue::Bytes(vec![1, 2, 3, 0, 7]));
        let e = eval_ctx(t("concat", vec![json!({"reuse": "x"})]), &mut ctx).unwrap_err();
        assert_eq!(e, "unknown variable: x");
        let e = eval_ctx(t("be16", vec![json!({"metadata": "nope"})]), &mut ctx).unwrap_err();
        assert_eq!(e, "unknown metadata: nope");
        // A variable is bytes, never a number; metadata is a number.
        let e = eval_ctx(t("be16", vec![json!({"reuse": "txid"})]), &mut ctx).unwrap_err();
        assert_eq!(e, "expr value is not u64");
        let e = eval_ctx(t("concat", vec![json!({"metadata": "m"})]), &mut ctx).unwrap_err();
        assert_eq!(e, "expr value is not bytes");
    }

    fn addr(s: &str) -> Option<SocketAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn metadata_aliases() {
        // Go: TestMetadataAliasesExposeSrcAndDstNames / ...DstNames
        let mut ctx = EvalCtx::with_addrs(addr("10.0.0.1:3478"), addr("203.0.113.9:54321"));
        let src = t(
            "concat",
            vec![
                sub("be16", vec![json!({"metadata": "src_port_u16"})]),
                sub("be32", vec![json!({"metadata": "src_ip4_u32"})]),
            ],
        );
        assert_eq!(
            eval_ctx(src, &mut ctx).unwrap(),
            EvalValue::Bytes(vec![0xD4, 0x31, 203, 0, 113, 9])
        );
        let dst = t(
            "concat",
            vec![
                sub("be16", vec![json!({"metadata": "dst_port_u16"})]),
                sub("be32", vec![json!({"metadata": "dst_ip4_u32"})]),
            ],
        );
        assert_eq!(
            eval_ctx(dst, &mut ctx).unwrap(),
            EvalValue::Bytes(vec![0x0D, 0x96, 10, 0, 0, 1])
        );
        let mut names: Vec<_> = ctx.metadata.keys().cloned().collect();
        names.sort();
        assert_eq!(
            names,
            [
                "dst_ip4_u32",
                "dst_port_u16",
                "local_ip4_u32",
                "local_port",
                "remote_ip4_u32",
                "remote_port",
                "src_ip4_u32",
                "src_port_u16"
            ]
        );
        assert_eq!(ctx.metadata["remote_port"], 54321);
        assert_eq!(ctx.metadata["local_port"], 3478);
    }

    #[test]
    fn metadata_ipv6_and_missing() {
        // IPv6: ports only (Go's To4() is nil), but v4-mapped counts as v4.
        let ctx = EvalCtx::with_addrs(addr("[2001:db8::1]:1"), addr("[::ffff:1.2.3.4]:2"));
        assert_eq!(ctx.metadata["local_port"], 1);
        assert!(!ctx.metadata.contains_key("local_ip4_u32"));
        assert_eq!(ctx.metadata["remote_ip4_u32"], 0x0102_0304);
        let ctx = EvalCtx::with_addrs(None, None);
        assert!(ctx.metadata.is_empty());
        let ctx = EvalCtx::with_addrs(None, addr("1.2.3.4:5"));
        assert!(!ctx.metadata.contains_key("local_port"));
        assert_eq!(ctx.metadata["src_port_u16"], 5);
    }

    #[test]
    fn vars_are_bounded() {
        let mut vars = Vars::default();
        for i in 0..MAX_VARS {
            vars.set(&format!("v{i}"), &[1]).unwrap();
        }
        assert_eq!(vars.set("extra", &[1]).unwrap_err(), "too many variables");
        // Replacing an existing one is fine and accounts the size.
        vars.set("v0", &[1, 2, 3]).unwrap();
        assert_eq!(vars.total_bytes(), MAX_VARS + 2);
        assert_eq!(vars.get("v0"), Some(&[1u8, 2, 3][..]));
        vars.set("v0", &[]).unwrap();
        assert_eq!(vars.total_bytes(), MAX_VARS - 1);
        assert_eq!(vars.len(), MAX_VARS);

        let mut vars = Vars::default();
        vars.set("a", &vec![0; MAX_VARS_BYTES]).unwrap();
        assert_eq!(vars.set("b", &[0]).unwrap_err(), "variables too large");
        vars.set("a", &vec![1; MAX_VARS_BYTES]).unwrap();
        vars.set("a", &[]).unwrap();
        vars.set("b", &[0]).unwrap();
        assert_eq!(vars.sizes()["a"], 0);
        assert!(!vars.is_empty());
    }

    // ---- nesting

    fn nested(depth: usize) -> Value {
        let mut v = t("be16", vec![u(1)]);
        for _ in 1..depth {
            v = t("concat", vec![json!({"transform": v})]);
        }
        v
    }

    #[test]
    fn nesting_depth_limit() {
        assert!(Expr::from_value(&nested(MAX_EXPR_DEPTH)).is_ok());
        assert_eq!(
            Expr::from_value(&nested(MAX_EXPR_DEPTH + 1)).unwrap_err(),
            "transform nested too deeply"
        );
        assert_eq!(bytes(nested(MAX_EXPR_DEPTH)), [0, 1]);
    }

    // ---- transform JSON

    #[test]
    fn transform_json_errors() {
        let e = |v: Value| Expr::from_value(&v).unwrap_err();
        assert_eq!(e(json!({"args": [u(1)]})), "transform op is required");
        assert_eq!(e(json!({"op": ""})), "transform op is required");
        assert_eq!(e(json!({"op": "add"})), "transform args are required");
        assert_eq!(
            e(json!({"op": "add", "args": []})),
            "transform args are required"
        );
        let one = "transform arg must set exactly one value";
        assert_eq!(e(t("add", vec![json!({})])), one);
        assert_eq!(e(t("add", vec![json!(null)])), one);
        assert_eq!(e(t("add", vec![json!({"u64": 1, "reuse": "a"})])), one);
        assert_eq!(e(t("add", vec![json!({"u64": 1, "metadata": "a"})])), one);
        assert_eq!(e(t("add", vec![json!({"bytes": [1], "u64": 1})])), one);
        assert_eq!(
            e(t(
                "add",
                vec![json!({"reuse": "a", "transform": t("be16", vec![u(1)])})]
            )),
            one
        );
        assert_eq!(
            e(t("add", vec![json!({"reuse": "1a"})])),
            "invalid variable name"
        );
        // An empty string is "not set".
        assert_eq!(e(t("add", vec![json!({"reuse": ""})])), one);
        // Errors inside a nested transform.
        assert_eq!(
            e(t("add", vec![json!({"transform": {"op": "x"}})])),
            "transform args are required"
        );
        assert!(e(json!([1])).contains("expected a JSON object"));
        assert!(e(json!({"op": 1, "args": [u(1)]})).contains("expected string"));
        assert!(e(json!({"op": "add", "args": 1})).contains("expected array"));
        assert!(e(t("add", vec![json!({"u64": -1})])).contains("u64"));
        assert!(e(t("add", vec![json!({"u64": "1"})])).contains("u64"));
        assert!(e(t("add", vec![json!(1)])).contains("expected a JSON object"));
    }

    #[test]
    fn transform_arg_forms() {
        let expr = Expr::from_value(&t(
            "concat",
            vec![
                json!({"bytes": "6869", "type": "hex"}),
                json!({"bytes": "hi", "type": "str"}),
                json!({"bytes": "aGk=", "type": "base64"}),
                json!({"bytes": [104, 105]}),
                json!({"bytes": [], "type": "array"}),
                json!({"reuse": "r"}),
                json!({"metadata": "m"}),
                json!({"u64": 0}),
                sub("be16", vec![u(1)]),
            ],
        ))
        .unwrap();
        assert_eq!(expr.args[0], ExprArg::Bytes(b"hi".to_vec()));
        assert_eq!(expr.args[1], ExprArg::Bytes(b"hi".to_vec()));
        assert_eq!(expr.args[2], ExprArg::Bytes(b"hi".to_vec()));
        assert_eq!(expr.args[3], ExprArg::Bytes(b"hi".to_vec()));
        // `bytes: []` is non-empty JSON, so it counts as the one value.
        assert_eq!(expr.args[4], ExprArg::Bytes(vec![]));
        assert_eq!(expr.args[5], ExprArg::Var("r".into()));
        assert_eq!(expr.args[6], ExprArg::Metadata("m".into()));
        assert_eq!(expr.args[7], ExprArg::U64(0));
        assert!(matches!(expr.args[8], ExprArg::Expr(_)));
        // Type names are case-insensitive; a bad type is an error.
        assert!(Expr::from_value(&t("x", vec![json!({"bytes": "00", "type": "HEX"})])).is_ok());
        assert_eq!(
            Expr::from_value(&t("x", vec![json!({"bytes": "00", "type": "bin"})])).unwrap_err(),
            "unknown type"
        );
    }

    // ---- packet decoding

    fn pkt(kind: &str, v: Value) -> Result<Vec<u8>, String> {
        parse_byte_slice(kind, Some(&v))
    }

    #[test]
    fn packet_types() {
        assert_eq!(pkt("", json!([1, 2, 255])).unwrap(), [1, 2, 255]);
        assert_eq!(pkt("array", json!([])).unwrap(), [0u8; 0]);
        assert_eq!(pkt("ARRAY", json!([0])).unwrap(), [0]);
        // Go decodes a JSON string into []byte as base64.
        assert_eq!(pkt("", json!("aGk=")).unwrap(), b"hi");
        assert!(pkt("", json!("a")).is_err());
        assert!(pkt("", json!([256])).is_err());
        assert!(pkt("", json!([-1])).is_err());
        assert!(pkt("", json!({})).is_err());
        assert_eq!(pkt("str", json!("héllo")).unwrap(), "héllo".as_bytes());
        assert_eq!(pkt("hex", json!("dEad00")).unwrap(), [0xde, 0xad, 0]);
        assert_eq!(pkt("hex", json!("")).unwrap(), [0u8; 0]);
        assert_eq!(
            pkt("hex", json!("abc")).unwrap_err(),
            "encoding/hex: odd length hex string"
        );
        assert!(pkt("hex", json!("zz"))
            .unwrap_err()
            .contains("invalid byte"));
        assert!(pkt("hex", json!("gg1"))
            .unwrap_err()
            .contains("invalid byte"));
        assert_eq!(pkt("base64", json!("aGk=")).unwrap(), b"hi");
        assert_eq!(pkt("base64", json!("")).unwrap(), [0u8; 0]);
        assert_eq!(pkt("base64", json!("aG\nk=")).unwrap(), b"hi");
        assert!(pkt("base64", json!("aGk")).is_err());
        assert!(pkt("base64", json!("aGk-")).is_err());
        assert!(pkt("base64", json!("a-_=")).is_err());
        assert!(pkt("str", json!([1])).is_err());
        assert!(pkt("hex", json!(1)).is_err());
        assert_eq!(pkt("rand", json!("x")).unwrap_err(), "unknown type");
        // Absent: nothing for an array, an error for the others.
        assert_eq!(parse_byte_slice("", None).unwrap(), [0u8; 0]);
        assert!(parse_byte_slice("hex", None).is_err());
        // null decodes to the zero value.
        assert_eq!(pkt("str", Value::Null).unwrap(), [0u8; 0]);
        assert_eq!(pkt("", Value::Null).unwrap(), [0u8; 0]);
    }

    // ---- ranges

    #[test]
    fn int32_ranges() {
        let r = |v: Value| parse_int32_range(&v);
        assert_eq!(r(json!(5)).unwrap(), (5, 5));
        assert_eq!(r(json!(-5)).unwrap(), (-5, -5));
        assert_eq!(r(json!("")).unwrap(), (0, 0));
        assert_eq!(r(json!("7")).unwrap(), (7, 7));
        assert_eq!(r(json!("10-20")).unwrap(), (10, 20));
        assert_eq!(r(json!("20-10")).unwrap(), (10, 20));
        assert_eq!(r(json!("-5-10")).unwrap(), (-5, 10));
        assert_eq!(r(json!("-20--10")).unwrap(), (-20, -10));
        assert_eq!(r(json!("-10--20")).unwrap(), (-20, -10));
        assert!(r(json!("a")).is_err());
        assert!(r(json!("1-")).is_err());
        assert!(r(json!("-")).is_err());
        assert!(r(json!("1-2-3")).is_err());
        assert!(r(json!(1.5)).is_err());
        assert!(r(json!(4_294_967_296u64)).is_err());
        assert!(r(json!([1])).is_err());
        assert!(r(json!(true)).is_err());
    }

    // ---- item spec validation

    fn item(v: Value) -> Result<CustomItem, String> {
        CustomItem::from_value(&v, true)
    }

    fn uitem(v: Value) -> Result<CustomItem, String> {
        CustomItem::from_value(&v, false)
    }

    #[test]
    fn item_kind_exclusion_table() {
        let one = "exactly one item kind must be set";
        let tr = t("be16", vec![u(1)]);
        let cases: Vec<(Value, Result<(), &str>)> = vec![
            (json!({}), Ok(())),
            (json!({"rand": 4}), Ok(())),
            (json!({"rand": 0}), Ok(())),
            (json!({"rand": -3}), Ok(())),
            (json!({"packet": [1]}), Ok(())),
            (json!({"packet": []}), Ok(())),
            (json!({"reuse": "a"}), Ok(())),
            (json!({"transform": tr}), Ok(())),
            (json!({"rand": 4, "capture": "a"}), Ok(())),
            (json!({"packet": [1], "capture": "a"}), Ok(())),
            (json!({"reuse": "a", "capture": "b"}), Ok(())),
            (json!({"reuse": "a", "capture": "a"}), Ok(())),
            (json!({"transform": tr, "capture": "a"}), Ok(())),
            (json!({"capture": "a"}), Err(one)),
            (json!({"rand": 0, "capture": "a"}), Err(one)),
            (json!({"rand": 4, "packet": [1]}), Err(one)),
            (json!({"rand": 4, "reuse": "a"}), Err(one)),
            (json!({"rand": 4, "transform": tr}), Err(one)),
            (json!({"packet": [1], "reuse": "a"}), Err(one)),
            (json!({"packet": [1], "transform": tr}), Err(one)),
            (json!({"reuse": "a", "transform": tr}), Err(one)),
            (json!({"packet": [], "rand": 1}), Err(one)),
            (
                json!({"capture": "1a", "rand": 1}),
                Err("invalid variable name"),
            ),
            (
                json!({"capture": "a-b", "rand": 1}),
                Err("invalid variable name"),
            ),
            (
                json!({"capture": "a b", "rand": 1}),
                Err("invalid variable name"),
            ),
            (
                json!({"capture": "é", "rand": 1}),
                Err("invalid variable name"),
            ),
            (json!({"reuse": "a.b"}), Err("invalid variable name")),
            (json!({"reuse": "9"}), Err("invalid variable name")),
            // The name check comes before the kind check.
            (
                json!({"capture": "!", "rand": 1, "reuse": "a"}),
                Err("invalid variable name"),
            ),
            (json!({"capture": "_x9", "rand": 1}), Ok(())),
            (json!({"capture": "Z", "rand": 1}), Ok(())),
        ];
        for (v, want) in cases {
            for tcp in [true, false] {
                let got = CustomItem::from_value(&v, tcp).map(|_| ());
                assert_eq!(got, want.map_err(String::from), "{v} tcp={tcp}");
            }
        }
    }

    #[test]
    fn null_packet_counts_as_a_kind() {
        // `json.RawMessage` keeps a literal null, so len(packet) > 0.
        assert_eq!(
            item(json!({"packet": null, "rand": 1})).unwrap_err(),
            "exactly one item kind must be set"
        );
        assert!(item(json!({"packet": null})).is_ok());
        assert!(item(json!({"transform": null, "rand": 1})).is_ok());
    }

    #[test]
    fn var_names() {
        for ok in ["", "a", "_", "A_9", "__init__", "x1y2"] {
            assert!(validate_var_name(ok).is_ok(), "{ok}");
        }
        for bad in ["1", "a-b", " a", "a ", "a\n", "a.b", "é", "a\u{0}", "-"] {
            assert_eq!(
                validate_var_name(bad).unwrap_err(),
                "invalid variable name",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn item_fields() {
        let i = item(json!({"delay": "10-20", "rand": 5, "randRange": "65-90", "capture": "id"}))
            .unwrap();
        assert_eq!(i.delay, (10, 20));
        assert_eq!(i.rand, 5);
        assert_eq!(i.rand_range, Some((65, 90)));
        assert_eq!(i.rand_bounds(), (65, 90));
        assert_eq!(i.capture, "id");
        // UDP ignores `delay`.
        assert_eq!(
            uitem(json!({"delay": 100, "rand": 1})).unwrap().delay,
            (0, 0)
        );
        // Defaults.
        let i = item(json!({"packet": [1, 2], "delay": 7})).unwrap();
        assert_eq!(i.delay, (7, 7));
        assert_eq!(i.rand_range, None);
        assert_eq!(i.rand_bounds(), (0, 255));
        assert_eq!(i.packet, [1, 2]);
        assert_eq!(i.kind, PacketKind::Array);
        let i = item(json!({"packet": "ab", "type": "STR"})).unwrap();
        assert_eq!((i.kind, i.packet), (PacketKind::Str, b"ab".to_vec()));
        let i = item(json!({"packet": "0aFF", "type": "hex"})).unwrap();
        assert_eq!((i.kind, i.packet), (PacketKind::Hex, vec![0x0a, 0xff]));
        let i = item(json!({"packet": "AP8=", "type": "base64"})).unwrap();
        assert_eq!((i.kind, i.packet), (PacketKind::Base64, vec![0, 255]));
        let i = item(json!({"reuse": "x"})).unwrap();
        assert_eq!(i.reuse, "x");
        let i = item(json!({"transform": t("be16", vec![u(1)])})).unwrap();
        assert!(i.transform.is_some());
        // Descending delay is reordered like Int32Range.
        assert_eq!(item(json!({"delay": "9-3"})).unwrap().delay, (3, 9));
        // null item = empty item; `null` everywhere is the zero value.
        assert!(item(Value::Null).is_ok());
        assert!(item(json!({"randRange": null, "delay": null, "rand": null})).is_ok());
    }

    #[test]
    fn item_range_and_field_errors() {
        let e = |v: Value| item(v).unwrap_err();
        assert_eq!(
            e(json!({"rand": 1, "randRange": "-1-5"})),
            "invalid randRange"
        );
        assert_eq!(e(json!({"rand": 1, "randRange": 256})), "invalid randRange");
        assert_eq!(
            e(json!({"rand": 1, "randRange": "0-256"})),
            "invalid randRange"
        );
        assert_eq!(
            e(json!({"rand": 1, "randRange": "300-400"})),
            "invalid randRange"
        );
        // randRange is checked even when rand is not used (Go checks all).
        assert_eq!(
            e(json!({"packet": [1], "randRange": 999})),
            "invalid randRange"
        );
        assert!(item(json!({"rand": 1, "randRange": "0-255"})).is_ok());
        assert!(item(json!({"rand": 1, "randRange": 0})).is_ok());
        assert!(item(json!({"rand": 1, "randRange": 255})).is_ok());
        assert!(e(json!({"rand": 1, "randRange": "x"})).contains("Invalid integer range"));
        assert!(e(json!({"delay": "x"})).contains("Invalid integer range"));
        assert!(e(json!({"rand": "1"})).contains("rand"));
        assert!(e(json!({"rand": 1.5})).contains("rand"));
        assert!(e(json!({"rand": 4_294_967_296u64})).contains("rand"));
        assert!(e(json!({"capture": 1})).contains("expected string"));
        assert!(e(json!([1])).contains("expected a JSON object"));
        assert_eq!(
            e(json!({"rand": (MAX_VALUE_BYTES + 1) as u64})),
            "rand too large"
        );
        assert!(item(json!({"rand": MAX_VALUE_BYTES as u64})).is_ok());
        // Packet and transform errors.
        assert_eq!(e(json!({"packet": "00", "type": "bin"})), "unknown type");
        assert!(e(json!({"packet": "zz", "type": "hex"})).contains("hex"));
        assert!(e(json!({"packet": [300]})).contains("bytes"));
        assert_eq!(
            e(json!({"transform": {"op": "x"}})),
            "transform args are required"
        );
        assert_eq!(
            e(json!({"transform": {"args": [u(1)]}})),
            "transform op is required"
        );
    }

    #[test]
    fn list_from_value_orders_errors_like_go() {
        // Validation of every item runs before any is built.
        let v = json!([{"packet": "00", "type": "bin"}, {"capture": "a"}]);
        assert_eq!(
            CustomItem::list_from_value(&v, true).unwrap_err(),
            "exactly one item kind must be set"
        );
        let v = json!([{"rand": 1, "randRange": 999}, {"packet": "00", "type": "bin"}]);
        assert_eq!(
            CustomItem::list_from_value(&v, false).unwrap_err(),
            "invalid randRange"
        );
        assert_eq!(
            CustomItem::list_from_value(&Value::Null, true).unwrap(),
            vec![]
        );
        assert_eq!(
            CustomItem::list_from_value(&json!([{"rand": 2}, {"reuse": "a"}]), true)
                .unwrap()
                .len(),
            2
        );
        assert!(CustomItem::list_from_value(&json!({}), true).is_err());
    }

    // ---- item evaluation

    #[test]
    fn capture_and_reuse_within_packet() {
        // Go: TestEvaluatorSaveAndReuseWithinPacket
        let items = CustomItem::list_from_value(
            &json!([{"rand": 4, "randRange": "42-42", "capture": "txid"}, {"reuse": "txid"}]),
            false,
        )
        .unwrap();
        let mut ctx = EvalCtx::new();
        let out = evaluate_items(&items, &mut ctx, &CRYPTO).unwrap();
        assert_eq!(out, [0x2A; 8]);
        assert_eq!(ctx.vars.get("txid"), Some(&[0x2A; 4][..]));
    }

    #[test]
    fn item_evaluation_kinds() {
        let mut ctx = EvalCtx::new();
        let run = |ctx: &mut EvalCtx, v: Value| item(v).unwrap().evaluate(ctx, &CRYPTO);
        assert_eq!(run(&mut ctx, json!({})).unwrap(), [0u8; 0]);
        assert_eq!(
            run(
                &mut ctx,
                json!({"packet": "hi", "type": "str", "capture": "p"})
            )
            .unwrap(),
            b"hi"
        );
        assert_eq!(ctx.vars.get("p"), Some(&b"hi"[..]));
        assert_eq!(run(&mut ctx, json!({"reuse": "p"})).unwrap(), b"hi");
        assert_eq!(
            run(&mut ctx, json!({"reuse": "none"})).unwrap_err(),
            "unknown variable: none"
        );
        let r = run(&mut ctx, json!({"rand": 64, "randRange": "97-99"})).unwrap();
        assert_eq!(r.len(), 64);
        assert!(r.iter().all(|b| (97..=99).contains(b)));
        let r = run(&mut ctx, json!({"rand": 300})).unwrap();
        assert_eq!(r.len(), 300);
        // A transform must yield bytes.
        assert_eq!(
            run(&mut ctx, json!({"transform": t("add", vec![u(1), u(1)])})).unwrap_err(),
            "expr value is not bytes"
        );
        assert_eq!(
            run(
                &mut ctx,
                json!({"transform": t("be16", vec![u(9)]), "capture": "n"})
            )
            .unwrap(),
            [0, 9]
        );
        assert_eq!(ctx.vars.get("n"), Some(&[0u8, 9][..]));
        // Capture bound errors surface.
        let mut ctx = EvalCtx::new();
        ctx.vars.set("a", &vec![0; MAX_VARS_BYTES]).unwrap();
        assert_eq!(
            run(&mut ctx, json!({"rand": 1, "capture": "b"})).unwrap_err(),
            "variables too large"
        );
    }

    #[test]
    fn empty_packet_item_is_empty() {
        // Go: len(packet) > 0 is the test, so `packet: []` writes nothing.
        let mut ctx = EvalCtx::new();
        assert_eq!(
            item(json!({"packet": []}))
                .unwrap()
                .evaluate(&mut ctx, &CRYPTO)
                .unwrap(),
            [0u8; 0]
        );
    }

    #[test]
    fn metadata_in_item_transform() {
        let items = CustomItem::list_from_value(
            &json!([{"transform": t("be16", vec![json!({"metadata": "remote_port"})])},
                    {"transform": t("be16", vec![json!({"metadata": "local_port"})])}]),
            true,
        )
        .unwrap();
        let mut ctx = EvalCtx::with_addrs(addr("127.0.0.1:443"), addr("127.0.0.1:50000"));
        assert_eq!(
            evaluate_items(&items, &mut ctx, &CRYPTO).unwrap(),
            [0xC3, 0x50, 0x01, 0xBB]
        );
        let e = evaluate_items(&items, &mut EvalCtx::new(), &CRYPTO).unwrap_err();
        assert_eq!(e, "unknown metadata: remote_port");
    }

    // ---- measure

    #[test]
    fn measure_pad_and_truncate() {
        // Go: TestMeasureUDPItemsSupportsPadAndTruncate
        let items = CustomItem::list_from_value(
            &json!([
                {"transform": t("pad", vec![b(&[0xAA]), u(4), b(&[0])])},
                {"transform": t("truncate", vec![b(&[1, 2, 3, 4]), u(3)])}
            ]),
            false,
        )
        .unwrap();
        assert_eq!(measure_items(&items, &HashMap::new()), Ok(7));
    }

    #[test]
    fn measure_kinds_and_errors() {
        let sizes = |v: Value, fallback: &[(&str, usize)]| {
            let items = CustomItem::list_from_value(&v, true).unwrap();
            let f = fallback.iter().map(|(k, n)| (k.to_string(), *n)).collect();
            measure_items(&items, &f)
        };
        assert_eq!(
            sizes(json!([{"rand": 5}, {"packet": [1, 2]}, {}]), &[]),
            Ok(7)
        );
        assert_eq!(
            sizes(json!([{"rand": 3, "capture": "a"}, {"reuse": "a"}]), &[]),
            Ok(6)
        );
        assert_eq!(sizes(json!([{"reuse": "a"}]), &[("a", 9)]), Ok(9));
        assert_eq!(
            sizes(json!([{"reuse": "a"}]), &[]),
            Err("unknown variable: a".into())
        );
        let m = |tr: Value| sizes(json!([{"transform": tr}]), &[("v", 3)]);
        assert_eq!(
            m(t(
                "concat",
                vec![b(&[1]), json!({"reuse": "v"}), sub("le64", vec![u(1)])]
            )),
            Ok(12)
        );
        assert_eq!(m(t("be16", vec![json!({"metadata": "x"})])), Ok(2));
        assert_eq!(m(t("be32", vec![u(1)])), Ok(4));
        assert_eq!(m(t("le16", vec![u(1)])), Ok(2));
        assert_eq!(m(t("le32", vec![u(1)])), Ok(4));
        assert_eq!(
            m(t("slice", vec![json!({"reuse": "v"}), u(0), u(2)])),
            Ok(2)
        );
        assert_eq!(
            m(t("slice", vec![b(&[1]), u(0), json!({"reuse": "v"})])),
            Err("slice length must be u64".into())
        );
        assert_eq!(
            m(t("slice", vec![b(&[1])])),
            Err("slice expects 3 args".into())
        );
        assert_eq!(m(t("pad", vec![b(&[1]), u(8), b(&[1])])), Ok(8));
        assert_eq!(
            m(t(
                "pad",
                vec![b(&[1]), sub("add", vec![u(1), u(1)]), b(&[1])]
            )),
            Err("pad length must be u64".into())
        );
        assert_eq!(m(t("pad", vec![b(&[1])])), Err("pad expects 3 args".into()));
        assert_eq!(m(t("truncate", vec![b(&[1, 2]), u(1)])), Ok(1));
        assert_eq!(
            m(t("truncate", vec![b(&[1, 2]), json!({"metadata": "x"})])),
            Err("truncate length must be u64".into())
        );
        assert_eq!(
            m(t("truncate", vec![b(&[1])])),
            Err("truncate expects 2 args".into())
        );
        assert_eq!(
            m(t("add", vec![u(1), u(2)])),
            Err("expr size is not bytes for op: add".into())
        );
        assert_eq!(
            m(t("concat", vec![u(1)])),
            Err("u64 arg has no byte width".into())
        );
        assert_eq!(
            m(t("concat", vec![json!({"metadata": "x"})])),
            Err("metadata not implemented: x".into())
        );
        assert_eq!(
            m(t("concat", vec![json!({"reuse": "zz"})])),
            Err("unknown variable: zz".into())
        );
        assert_eq!(
            m(t(
                "slice",
                vec![b(&[1]), u(0), u(MAX_VALUE_BYTES as u64 + 1)]
            )),
            Err("size out of range".into())
        );
        assert_eq!(
            sizes(json!([{"rand": MAX_VALUE_BYTES as u64}, {"rand": 1}]), &[]),
            Err("size out of range".into())
        );
    }

    // ---- state store

    #[test]
    fn state_store_isolates_and_expires() {
        // Go: TestStateStoreIsolatesKeys / TestStateStoreExpiresEntries
        let t0 = Instant::now();
        let mut store = StateStore::new(Duration::from_millis(10));
        let mut a = Vars::default();
        a.set("txid", &[1]).unwrap();
        let mut b = Vars::default();
        b.set("txid", &[2]).unwrap();
        store.set("a", &a, t0);
        store.set("b", &b, t0);
        assert_eq!(store.get("a", t0).unwrap().get("txid"), Some(&[1u8][..]));
        assert_eq!(store.get("b", t0).unwrap().get("txid"), Some(&[2u8][..]));
        assert!(store.get("c", t0).is_none());
        // A returned copy is detached from the store.
        let mut copy = store.get("a", t0).unwrap();
        copy.set("txid", &[9]).unwrap();
        assert_eq!(store.get("a", t0).unwrap().get("txid"), Some(&[1u8][..]));
        let later = t0 + Duration::from_millis(20);
        assert!(store.get("a", later).is_none());
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
    }

    #[test]
    fn state_store_is_capped() {
        let t0 = Instant::now();
        let mut store = StateStore::default();
        let vars = Vars::default();
        for i in 0..MAX_STATE_ENTRIES + 10 {
            store.set(
                &format!("k{i}"),
                &vars,
                t0 + Duration::from_micros(i as u64),
            );
        }
        assert_eq!(store.len(), MAX_STATE_ENTRIES);
        // The oldest were evicted, the newest are there.
        assert!(store.get("k0", t0).is_none());
        assert!(store
            .get(&format!("k{}", MAX_STATE_ENTRIES + 9), t0)
            .is_some());
        // Expired entries go first.
        let later = t0 + STATE_TTL * 2;
        store.set("fresh", &vars, later);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn handshake_state_flows_between_contexts() {
        // Go: TestStateUDPResponseReusesPriorCapturedValues, sans sockets.
        let client = CustomItem::list_from_value(
            &json!([{"rand": 2, "randRange": "42-42", "capture": "txid"}]),
            false,
        )
        .unwrap();
        let server = CustomItem::list_from_value(&json!([{"reuse": "txid"}]), false).unwrap();
        let now = Instant::now();
        let mut store = StateStore::default();
        let mut ctx = EvalCtx::new();
        assert_eq!(
            evaluate_items(&client, &mut ctx, &CRYPTO).unwrap(),
            [0x2A; 2]
        );
        store.set("peer", &ctx.vars, now);
        let mut ctx = EvalCtx::with_vars(store.get("peer", now).unwrap());
        assert_eq!(
            evaluate_items(&server, &mut ctx, &CRYPTO).unwrap(),
            [0x2A; 2]
        );
        // Without the state the reuse fails.
        let e = evaluate_items(&server, &mut EvalCtx::new(), &CRYPTO).unwrap_err();
        assert_eq!(e, "unknown variable: txid");
    }

    #[test]
    fn full_item_json_roundtrip() {
        // A STUN-like binding request: type, length, cookie, txid.
        let items = CustomItem::list_from_value(
            &json!([
                {"packet": "0001", "type": "hex"},
                {"transform": t("be16", vec![sub("add", vec![u(0), u(0)])]), "capture": "len"},
                {"packet": "2112a442", "type": "hex"},
                {"rand": 12, "capture": "txid"},
                {"transform": t("concat", vec![
                    sub("slice", vec![json!({"reuse": "txid"}), u(0), u(4)]),
                    sub("pad", vec![json!({"reuse": "len"}), u(4), b(&[0xEE])]),
                ])}
            ]),
            false,
        )
        .unwrap();
        let mut ctx = EvalCtx::new();
        let out = evaluate_items(&items, &mut ctx, &CRYPTO).unwrap();
        assert_eq!(out.len(), 2 + 2 + 4 + 12 + 4 + 4);
        assert_eq!(&out[..8], [0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&out[8..12], &out[20..24]);
        assert_eq!(&out[24..], [0, 0, 0xEE, 0xEE]);
        assert_eq!(measure_items(&items, &HashMap::new()), Ok(out.len()));
    }
}
