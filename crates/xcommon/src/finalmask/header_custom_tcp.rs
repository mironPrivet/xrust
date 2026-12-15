//! TCP `header-custom` handshake as a sans-IO engine (Go's `tcp.go`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::header_custom::{CustomItem, EvalCtx, StateStore};
use super::{rand_u64, CryptoRef};

/// The one failure message, as in Go.
const AUTH_FAILED: &str = "header auth failed";

/// `clients` / `servers` / `errors`: each a list of item sequences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TcpHeaderConfig {
    pub clients: Vec<Vec<CustomItem>>,
    pub servers: Vec<Vec<CustomItem>>,
    pub errors: Vec<Vec<CustomItem>>,
}

/// What the caller does next.
///
/// `Write(chunks)`: write each chunk's bytes in order, then sleep that
/// chunk's `Duration` AFTER it (the Go `delay` before an item flushes the
/// bytes merged so far and then sleeps). A chunk may be empty only to carry
/// a delay with nothing to flush before it. `NeedRead(n)`: exactly `n` more
/// bytes are needed for the next item; feed any amount, see `feed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Write(Vec<(Vec<u8>, Duration)>),
    NeedRead(usize),
    Done,
    Failed(String),
}

enum Poll {
    Idle,
    Need(usize),
    Failed,
}

#[derive(Clone, Copy, Debug)]
struct Phase {
    servers: bool,
    idx: usize,
}

#[derive(Debug)]
pub struct TcpHeaderEngine {
    cfg: Arc<TcpHeaderConfig>,
    server: bool,
    crypto: CryptoRef,
    key: String,
    ctx: EvalCtx,
    phases: Vec<Phase>,
    pos: usize,
    item: usize,
    need: Option<usize>,
    buf: Vec<u8>,
    out: Option<Vec<(Vec<u8>, Duration)>>,
    err: Option<String>,
}

impl TcpHeaderConfig {
    /// Parses `{ "clients": [[item..]..], "servers": .., "errors": .. }`.
    /// `null` (or a missing key) is an empty list.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        match value {
            Value::Null => return Ok(Self::default()),
            Value::Object(_) => {}
            _ => return Err("expected an object".into()),
        }
        Ok(Self {
            clients: sequences(value.get("clients"), "clients")?,
            servers: sequences(value.get("servers"), "servers")?,
            errors: sequences(value.get("errors"), "errors")?,
        })
    }
}

fn sequences(value: Option<&Value>, what: &str) -> Result<Vec<Vec<CustomItem>>, String> {
    let list = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err(format!("{what}: expected an array of sequences")),
    };
    list.iter()
        .map(|seq| CustomItem::list_from_value(seq, true))
        .collect()
}

impl TcpHeaderEngine {
    pub fn new(
        cfg: &TcpHeaderConfig,
        server: bool,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
        crypto: CryptoRef,
    ) -> Self {
        // Phase `idx` is `clients[idx]` or `servers[idx]`: the client writes
        // clients and reads servers, the server the reverse (a server
        // phase's `write` is `servers`).
        let (nc, ns) = (cfg.clients.len(), cfg.servers.len());
        let mut phases = Vec::new();
        let mut j = 0;
        for i in 0..nc {
            phases.push(Phase {
                servers: false,
                idx: i,
            });
            if j < ns {
                phases.push(Phase {
                    servers: true,
                    idx: j,
                });
                j += 1;
            }
        }
        phases.extend((j..ns).map(|k| Phase {
            servers: true,
            idx: k,
        }));
        Self {
            cfg: Arc::new(cfg.clone()),
            server,
            crypto,
            key: state_key(local, remote),
            ctx: EvalCtx::with_addrs(local, remote),
            phases,
            pos: 0,
            item: 0,
            need: None,
            buf: Vec::new(),
            out: None,
            err: None,
        }
    }
    /// The next thing to do. After `Write` the caller writes and calls
    /// `next` again; after `NeedRead(n)` it reads and calls [`Self::feed`].
    /// `Failed` and `Done` are terminal (a queued `errors[i]` write comes
    /// out first, then `Failed`).
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Step {
        if let Some(w) = self.out.take() {
            return Step::Write(w);
        }
        self.drive()
    }

    fn fail(&mut self) {
        self.err.get_or_insert_with(|| AUTH_FAILED.to_owned());
    }

    fn failed_step(&self) -> Step {
        Step::Failed(self.err.clone().unwrap_or_else(|| AUTH_FAILED.to_owned()))
    }

    /// Client EOF/timeout/IO error while a read is pending: a server queues
    /// `errors[i]` (as for a mismatch) and fails; a client just fails.
    pub fn read_failed(&mut self) {
        self.mismatch();
    }

    fn mismatch(&mut self) {
        if self.err.is_some() {
            return;
        }
        let ph = self.phases.get(self.pos).copied();
        let cfg = Arc::clone(&self.cfg);
        if let Some(ph) = ph.filter(|p| self.server && !p.servers) {
            if let Some(seq) = cfg.errors.get(ph.idx) {
                let (chunks, _) = write_items(seq, &mut self.ctx, self.crypto);
                if !chunks.is_empty() {
                    self.out = Some(chunks);
                }
            }
        }
        self.fail();
    }

    fn drive(&mut self) -> Step {
        loop {
            if self.err.is_some() {
                return self.failed_step();
            }
            match self.poll_read() {
                Poll::Need(n) => return Step::NeedRead(n),
                Poll::Failed => {
                    if let Some(w) = self.out.take() {
                        return Step::Write(w);
                    }
                    continue;
                }
                Poll::Idle => {}
            }
            let Some(&ph) = self.phases.get(self.pos) else {
                return Step::Done;
            };
            self.pos += 1;
            let cfg = Arc::clone(&self.cfg);
            let list = if ph.servers {
                &cfg.servers
            } else {
                &cfg.clients
            };
            let (chunks, ok) = write_items(&list[ph.idx], &mut self.ctx, self.crypto);
            if !ok {
                self.fail();
            }
            if !chunks.is_empty() {
                return Step::Write(chunks);
            }
        }
    }

    /// Advances over finished read items; reports what a read still needs.
    fn poll_read(&mut self) -> Poll {
        loop {
            if self.err.is_some() {
                return Poll::Failed;
            }
            let Some(&ph) = self.phases.get(self.pos) else {
                return Poll::Idle;
            };
            if ph.servers == self.server {
                return Poll::Idle;
            }
            let cfg = Arc::clone(&self.cfg);
            let list = if ph.servers {
                &cfg.servers
            } else {
                &cfg.clients
            };
            let items = &list[ph.idx];
            let Some(item) = items.get(self.item) else {
                self.item = 0;
                self.pos += 1;
                continue;
            };
            let need = match self.need {
                Some(n) => n,
                None => {
                    let mut sizes = self.ctx.vars.sizes();
                    match item.measure(&mut sizes) {
                        Ok(n) => {
                            self.need = Some(n);
                            self.buf.clear();
                            n
                        }
                        Err(_) => {
                            self.mismatch();
                            return Poll::Failed;
                        }
                    }
                }
            };
            if self.buf.len() < need {
                return Poll::Need(need - self.buf.len());
            }
            let ok = check_item(item, &mut self.ctx, &self.buf);
            self.need = None;
            self.buf.clear();
            if !ok {
                self.mismatch();
                return Poll::Failed;
            }
            self.item += 1;
        }
    }

    /// Gives received bytes to the engine; returns how many it consumed
    /// (`0..=data.len()`, any split of the stream works). It takes only what
    /// the current item still needs, so once the handshake is complete (or a
    /// write is due, see [`Self::next`]) the rest is left to the caller.
    /// A mismatch is not an error here: it shows up as `next()` (a queued
    /// `errors[i]` write, then `Failed`). `Err` only after a failure.
    pub fn feed(&mut self, data: &[u8]) -> Result<usize, String> {
        if let Some(e) = &self.err {
            return Err(e.clone());
        }
        if self.out.is_some() {
            return Ok(0);
        }
        let mut used = 0;
        if let Poll::Need(n) = self.poll_read() {
            used = n.min(data.len());
            self.buf.extend_from_slice(&data[..used]);
            self.poll_read();
        }
        Ok(used)
    }

    /// All phases finished without error and nothing is left to write.
    pub fn is_done(&self) -> bool {
        self.err.is_none() && self.out.is_none() && self.pos >= self.phases.len()
    }
    /// An error was recorded (an `errors[i]` write may still be pending:
    /// keep calling [`Self::next`] until it returns `Failed`).
    pub fn is_failed(&self) -> bool {
        self.err.is_some()
    }
    /// Starts from the variables saved for `local|remote` by an earlier
    /// handshake, if the entry is alive. Call before the first `next`.
    pub fn load_state(&mut self, store: &mut StateStore, now: Instant) {
        if let Some(vars) = store.get(&self.key, now) {
            self.ctx.vars = vars;
        }
    }

    /// Saves the variables under `local|remote` (TTL is the store's), but
    /// only after a successful handshake, as Go does.
    pub fn store_state(&self, store: &mut StateStore, now: Instant) {
        if self.is_done() {
            store.set(&self.key, &self.ctx.vars, now);
        }
    }
}

fn state_key(local: Option<SocketAddr>, remote: Option<SocketAddr>) -> String {
    let f = |a: Option<SocketAddr>| a.map(|a| a.to_string()).unwrap_or_default();
    format!("{}|{}", f(local), f(remote))
}

/// Go's `writeSequenceWithContext`: items merge into one chunk; an item with
/// `delay.max > 0` first flushes the merged bytes, then the sleep (reported
/// as that chunk's delay-after, added to the previous chunk's if nothing is
/// merged) comes before the item's bytes. `false` if an item failed; the
/// chunks flushed before it are still returned.
fn write_items(
    items: &[CustomItem],
    ctx: &mut EvalCtx,
    crypto: CryptoRef,
) -> (Vec<(Vec<u8>, Duration)>, bool) {
    let mut chunks: Vec<(Vec<u8>, Duration)> = Vec::new();
    let mut merged: Vec<u8> = Vec::new();
    for item in items {
        if item.delay.1 > 0 {
            let d = rand_delay(item.delay, crypto);
            if merged.is_empty() {
                match chunks.last_mut() {
                    Some(last) => last.1 = last.1.saturating_add(d),
                    None => chunks.push((Vec::new(), d)),
                }
            } else {
                chunks.push((std::mem::take(&mut merged), d));
            }
        }
        match item.evaluate(ctx, crypto) {
            Ok(b) => merged.extend_from_slice(&b),
            Err(_) => return (chunks, false),
        }
    }
    if !merged.is_empty() {
        chunks.push((merged, Duration::ZERO));
    }
    (chunks, true)
}

/// Go's `crypto.RandBetween(min, max)` in milliseconds (negative is 0).
fn rand_delay((a, b): (i64, i64), crypto: CryptoRef) -> Duration {
    let (from, to) = if a > b { (b, a) } else { (a, b) };
    let span = to.saturating_sub(from);
    let ms = if span <= 1 {
        from
    } else {
        from.saturating_add((rand_u64(crypto) % span as u64) as i64)
    };
    Duration::from_millis(ms.max(0) as u64)
}

/// Go's `readSequenceWithContext` per item: compare `got` with what the item
/// stands for, then apply `capture`.
fn check_item(item: &CustomItem, ctx: &mut EvalCtx, got: &[u8]) -> bool {
    if item.rand > 0 {
    } else if !item.packet.is_empty() {
        if item.packet != got {
            return false;
        }
    } else if !item.reuse.is_empty() {
        if ctx.vars.get(&item.reuse) != Some(got) {
            return false;
        }
    } else if let Some(expr) = &item.transform {
        match expr.eval(ctx).and_then(|v| v.into_bytes()) {
            Ok(want) if want == got => {}
            _ => return false,
        }
    }
    item.capture.is_empty() || ctx.vars.set(&item.capture, got).is_ok()
}

#[cfg(test)]
mod tests {
    use super::super::header_custom::{MAX_VALUE_BYTES as MAX_NEED, STATE_TTL};
    use super::super::test_crypto::CRYPTO;
    use super::*;
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr};

    fn cfg(v: Value) -> TcpHeaderConfig {
        TcpHeaderConfig::from_value(&v).unwrap()
    }

    fn addr(last: u8, port: u16) -> Option<SocketAddr> {
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)),
            port,
        ))
    }

    fn pair(c: &TcpHeaderConfig) -> (TcpHeaderEngine, TcpHeaderEngine) {
        (
            TcpHeaderEngine::new(c, false, addr(1, 40000), addr(2, 443), &CRYPTO),
            TcpHeaderEngine::new(c, true, addr(2, 443), addr(1, 40000), &CRYPTO),
        )
    }

    /// Everything one engine emits until it blocks: writes, or `None`.
    #[derive(Debug, PartialEq, Eq)]
    enum Out {
        Wrote(Vec<(Vec<u8>, Duration)>),
        Blocked,
        Done,
        Failed(String),
    }

    fn poll(e: &mut TcpHeaderEngine) -> Out {
        match e.next() {
            Step::Write(w) => Out::Wrote(w),
            Step::NeedRead(_) => Out::Blocked,
            Step::Done => Out::Done,
            Step::Failed(m) => Out::Failed(m),
        }
    }

    /// One side's turn: drain its writes onto `out_wire`, then feed it from
    /// `in_wire` while it needs bytes. Returns progress.
    fn turn(
        e: &mut TcpHeaderEngine,
        last: &mut Out,
        in_wire: &mut Vec<u8>,
        out_wire: &mut Vec<u8>,
        wrote: &mut Vec<u8>,
        chunk: usize,
    ) -> bool {
        let mut progress = false;
        if matches!(last, Out::Done | Out::Failed(_)) {
            return false;
        }
        loop {
            *last = poll(e);
            let Out::Wrote(chunks) = &*last else { break };
            for (b, _) in chunks {
                out_wire.extend_from_slice(b);
                wrote.extend_from_slice(b);
            }
            progress = true;
        }
        if matches!(last, Out::Blocked) && !in_wire.is_empty() {
            let n = chunk.min(in_wire.len());
            let used = e.feed(&in_wire[..n]).unwrap();
            in_wire.drain(..used);
            progress |= used > 0;
        }
        progress
    }

    /// Pumps two engines against each other; `chunk` bounds each feed.
    /// Returns the bytes each side wrote and both final steps.
    fn pump(
        c: &mut TcpHeaderEngine,
        s: &mut TcpHeaderEngine,
        chunk: usize,
    ) -> (Vec<u8>, Vec<u8>, Out, Out) {
        let (mut to_s, mut to_c) = (Vec::new(), Vec::new());
        let (mut wc, mut ws) = (Vec::new(), Vec::new());
        let (mut oc, mut os) = (Out::Blocked, Out::Blocked);
        for _ in 0..100_000 {
            let a = turn(c, &mut oc, &mut to_c, &mut to_s, &mut wc, chunk);
            let b = turn(s, &mut os, &mut to_s, &mut to_c, &mut ws, chunk);
            if !a && !b {
                break;
            }
        }
        (wc, ws, oc, os)
    }

    fn pk(bytes: &[u8]) -> Value {
        json!({"packet": bytes})
    }

    fn ok(c: &TcpHeaderConfig, chunk: usize) -> (Vec<u8>, Vec<u8>) {
        let (mut ce, mut se) = pair(c);
        let (wc, ws, oc, os) = pump(&mut ce, &mut se, chunk);
        assert_eq!((oc, os), (Out::Done, Out::Done));
        assert!(ce.is_done() && se.is_done());
        assert!(!ce.is_failed() && !se.is_failed());
        (wc, ws)
    }

    #[test]
    fn wire_example_single_round() {
        // Hand-derived: client sends "GET" (47 45 54), server answers 0x05 0x06.
        let c = cfg(json!({"clients": [[pk(&[0x47, 0x45]), pk(&[0x54])]],
                           "servers": [[pk(&[5, 6])]]}));
        let (mut ce, mut se) = pair(&c);
        assert_eq!(
            ce.next(),
            Step::Write(vec![(vec![0x47, 0x45, 0x54], Duration::ZERO)])
        );
        assert_eq!(ce.next(), Step::NeedRead(2));
        assert_eq!(se.next(), Step::NeedRead(2));
        assert_eq!(se.feed(&[0x47]).unwrap(), 1);
        assert_eq!(se.next(), Step::NeedRead(1));
        assert_eq!(se.feed(&[0x45]).unwrap(), 1);
        assert_eq!(se.next(), Step::NeedRead(1));
        assert_eq!(se.feed(&[0x54, 0xAA]).unwrap(), 1);
        assert_eq!(se.next(), Step::Write(vec![(vec![5, 6], Duration::ZERO)]));
        assert_eq!(se.next(), Step::Done);
        assert_eq!(ce.feed(&[5, 6, 7]).unwrap(), 2);
        assert_eq!(ce.next(), Step::Done);
        assert_eq!(ce.feed(&[1]).unwrap(), 0);
    }

    #[test]
    fn multi_round_interleaves() {
        let c = cfg(json!({
            "clients": [[pk(b"A1")], [pk(b"B22")]],
            "servers": [[pk(b"X")], [pk(b"Y3")]]}));
        let (wc, ws) = ok(&c, 64);
        assert_eq!(wc, b"A1B22");
        assert_eq!(ws, b"XY3");
        // The order on the wire is c, s, c, s: a server must not write Y3
        // before B22 arrived.
        let (_, mut se) = pair(&c);
        assert_eq!(se.next(), Step::NeedRead(2));
        se.feed(b"A1").unwrap();
        assert_eq!(
            se.next(),
            Step::Write(vec![(b"X".to_vec(), Duration::ZERO)])
        );
        assert_eq!(se.next(), Step::NeedRead(3));
    }

    #[test]
    fn unequal_counts() {
        let more_clients = cfg(json!({
            "clients": [[pk(b"a")], [pk(b"b")], [pk(b"c")]],
            "servers": [[pk(b"X")]]}));
        assert_eq!(ok(&more_clients, 64), (b"abc".to_vec(), b"X".to_vec()));
        let more_servers = cfg(json!({
            "clients": [[pk(b"a")]],
            "servers": [[pk(b"X")], [pk(b"Y")], [pk(b"Z")]]}));
        assert_eq!(ok(&more_servers, 64), (b"a".to_vec(), b"XYZ".to_vec()));
        let servers_only = cfg(json!({"servers": [[pk(b"hi")]]}));
        assert_eq!(ok(&servers_only, 1), (vec![], b"hi".to_vec()));
        let clients_only = cfg(json!({"clients": [[pk(b"hi")]]}));
        assert_eq!(ok(&clients_only, 1), (b"hi".to_vec(), vec![]));
    }

    fn expr(op: &str, args: Vec<Value>) -> Value {
        json!({"transform": {"op": op, "args": args}})
    }

    #[test]
    fn capture_reuse_across_rounds() {
        let c = cfg(json!({
            "clients": [[{"rand": 4, "capture": "r"}], [{"reuse": "r"}]],
            "servers": [[{"reuse": "r"}], [{"packet": [9]}]]}));
        let (wc, ws) = ok(&c, 3);
        assert_eq!(wc.len(), 8);
        assert_eq!(wc[..4], wc[4..]);
        assert_eq!(ws[..4], wc[..4]);
        assert_eq!(ws[4], 9);
    }

    #[test]
    fn expr_items() {
        // be16 of a constant, and a slice of a saved variable; the server
        // evaluates the same expressions and compares.
        let c = cfg(json!({
            "clients": [[{"rand": 4, "capture": "r"}],
                        [expr("be16", vec![json!({"u64": 0x01BB})]),
                         expr("slice", vec![json!({"reuse": "r"}), json!({"u64": 1}),
                                            json!({"u64": 2})])]],
            "servers": [[{"packet": [1]}]]}));
        let (wc, _) = ok(&c, 1);
        assert_eq!(wc[4..6], [0x01, 0xBB]);
        assert_eq!(wc[6..], wc[1..3]);
        // A wrong expression result is a mismatch on the server.
        let (mut ce, mut se) = pair(&c);
        let mut wire = Vec::new();
        for _ in 0..2 {
            if let Step::Write(w) = ce.next() {
                wire.extend(w.into_iter().flat_map(|(b, _)| b));
            }
            if ce.next() == Step::NeedRead(1) {
                break;
            }
        }
        assert_eq!(se.next(), Step::NeedRead(4));
        let n = se.feed(&wire).unwrap();
        assert_eq!(n, 4);
        assert_eq!(se.next(), Step::Write(vec![(vec![1], Duration::ZERO)]));
        assert_eq!(se.next(), Step::NeedRead(2));
        se.feed(&[0x01, 0xBC]).unwrap();
        assert_eq!(se.next(), Step::Failed(AUTH_FAILED.into()));
    }

    #[test]
    fn metadata_is_local_relative() {
        // Client local port 40000 = 0x9C40 (Go's dst_port = local).
        let c = cfg(json!({"clients": [[expr("be16",
            vec![json!({"metadata": "dst_port_u16"})])]]}));
        let (mut ce, _) = pair(&c);
        assert_eq!(
            ce.next(),
            Step::Write(vec![(vec![0x9C, 0x40], Duration::ZERO)])
        );
    }

    #[test]
    fn rand_matches_by_length_only() {
        let c = cfg(json!({"clients": [[{"rand": 5}]]}));
        let (mut ce, mut se) = pair(&c);
        assert_eq!(se.next(), Step::NeedRead(5));
        assert_eq!(se.feed(&[0xFF; 9]).unwrap(), 5);
        assert_eq!(se.next(), Step::Done);
        let (wc, _, _, _) = pump(
            &mut ce,
            &mut TcpHeaderEngine::new(&c, true, None, None, &CRYPTO),
            64,
        );
        assert_eq!(wc.len(), 5);
    }

    #[test]
    fn server_mismatch_writes_error_then_fails() {
        let c = cfg(json!({
            "clients": [[pk(b"ab")], [pk(b"cd")]],
            "servers": [[pk(b"X")]],
            "errors": [[pk(b"E0")], [pk(b"E1"), pk(b"!")]]}));
        // Mismatch in round 0.
        let (_, mut se) = pair(&c);
        assert_eq!(se.feed(b"aX").unwrap(), 2);
        assert!(se.is_failed());
        assert_eq!(
            se.next(),
            Step::Write(vec![(b"E0".to_vec(), Duration::ZERO)])
        );
        assert_eq!(se.next(), Step::Failed(AUTH_FAILED.into()));
        assert_eq!(se.next(), Step::Failed(AUTH_FAILED.into()));
        assert!(se.feed(b"x").is_err());
        // Mismatch in round 1 (after the server wrote X).
        let (_, mut se) = pair(&c);
        se.feed(b"ab").unwrap();
        assert_eq!(
            se.next(),
            Step::Write(vec![(b"X".to_vec(), Duration::ZERO)])
        );
        se.feed(b"cX").unwrap();
        assert_eq!(
            se.next(),
            Step::Write(vec![(b"E1!".to_vec(), Duration::ZERO)])
        );
        assert_eq!(se.next(), Step::Failed(AUTH_FAILED.into()));
        // No errors[i] for the round: no write, just Failed.
        let c2 = cfg(json!({"clients": [[pk(b"ab")]]}));
        let (_, mut se) = pair(&c2);
        se.feed(b"zz").unwrap();
        assert_eq!(se.next(), Step::Failed(AUTH_FAILED.into()));
        // A client that fails to match writes nothing.
        let (mut ce, _) = pair(&cfg(json!({"servers": [[pk(b"ab")]]})));
        assert_eq!(ce.next(), Step::NeedRead(2));
        ce.feed(b"ax").unwrap();
        assert_eq!(ce.next(), Step::Failed(AUTH_FAILED.into()));
    }

    #[test]
    fn read_failed_acts_like_mismatch() {
        let c = cfg(json!({"clients": [[pk(b"ab")]], "errors": [[pk(b"E")]]}));
        let (mut ce, mut se) = pair(&c);
        assert_eq!(se.next(), Step::NeedRead(2));
        se.read_failed();
        assert_eq!(
            se.next(),
            Step::Write(vec![(b"E".to_vec(), Duration::ZERO)])
        );
        assert_eq!(se.next(), Step::Failed(AUTH_FAILED.into()));
        ce.read_failed();
        assert_eq!(ce.next(), Step::Failed(AUTH_FAILED.into()));
    }

    #[test]
    fn byte_by_byte_and_odd_splits() {
        let c = cfg(json!({
            "clients": [[pk(b"hello"), {"rand": 3, "capture": "r"}], [{"reuse": "r"}]],
            "servers": [[pk(b"wor")], [{"reuse": "r"}, pk(b"ld")]]}));
        let whole = ok(&c, 1 << 16);
        for chunk in [1, 2, 3, 5, 7] {
            let (wc, ws) = ok(&c, chunk);
            assert_eq!(wc.len(), whole.0.len());
            assert_eq!(&wc[..5], b"hello");
            assert_eq!(wc[5..8], wc[8..]);
            assert_eq!(&ws[..3], b"wor");
            assert_eq!(ws[3..6], wc[5..8]);
            assert_eq!(&ws[6..], b"ld");
        }
    }

    #[test]
    fn trailing_bytes_not_consumed() {
        let c = cfg(json!({"clients": [[pk(b"ab")]], "servers": [[pk(b"c")]]}));
        let (mut ce, mut se) = pair(&c);
        assert_eq!(se.feed(b"abPAYLOAD").unwrap(), 2);
        // The write is due: nothing more is taken until it was fetched.
        assert_eq!(se.feed(b"PAYLOAD").unwrap(), 0);
        assert!(matches!(se.next(), Step::Write(_)));
        assert_eq!(se.feed(b"PAYLOAD").unwrap(), 0);
        assert_eq!(se.next(), Step::Done);
        assert!(se.is_done());
        assert_eq!(se.feed(b"PAYLOAD").unwrap(), 0);
        let _ = ce.next();
        assert_eq!(ce.feed(b"cPAY").unwrap(), 1);
        assert_eq!(ce.next(), Step::Done);
        assert_eq!(ce.feed(b"PAY").unwrap(), 0);
    }

    #[test]
    fn state_reused_by_second_connection() {
        let first = cfg(json!({
            "clients": [[{"rand": 4, "capture": "k"}]],
            "servers": [[{"reuse": "k"}]]}));
        let second = cfg(json!({
            "clients": [[{"reuse": "k"}]],
            "servers": [[{"reuse": "k"}]]}));
        let (mut cs, mut ss) = (StateStore::default(), StateStore::default());
        let t0 = Instant::now();
        let (mut ce, mut se) = pair(&first);
        // store before completion is a no-op
        ce.store_state(&mut cs, t0);
        assert!(cs.is_empty());
        let (wc, _, _, _) = pump(&mut ce, &mut se, 64);
        ce.store_state(&mut cs, t0);
        se.store_state(&mut ss, t0);
        assert_eq!((cs.len(), ss.len()), (1, 1));
        assert!(cs.contains("10.0.0.1:40000|10.0.0.2:443", t0));
        assert!(ss.contains("10.0.0.2:443|10.0.0.1:40000", t0));
        // Same endpoints again, state loaded: `reuse` finds the variable.
        let (mut ce, mut se) = pair(&second);
        ce.load_state(&mut cs, t0);
        se.load_state(&mut ss, t0);
        let (wc2, ws2, oc, os) = pump(&mut ce, &mut se, 64);
        assert_eq!((oc, os), (Out::Done, Out::Done));
        assert_eq!((wc2, ws2), (wc.clone(), wc));
        // Without the state (or after the TTL) the variable is unknown.
        let (mut ce, mut se) = pair(&second);
        ce.load_state(&mut cs, t0 + STATE_TTL + Duration::from_secs(1));
        assert_eq!(ce.next(), Step::Failed(AUTH_FAILED.into()));
        se.load_state(&mut StateStore::default(), t0);
        assert_eq!(se.next(), Step::Failed(AUTH_FAILED.into()));
    }

    #[test]
    fn delays_are_reported_after_their_chunk() {
        let c = cfg(json!({"clients": [[
            pk(b"a"), {"packet": [98], "delay": 7},
            pk(b"c"), {"packet": [100], "delay": "3-3"}, {"packet": [101], "delay": 0}]]}));
        let (mut ce, _) = pair(&c);
        let ms = Duration::from_millis;
        assert_eq!(
            ce.next(),
            Step::Write(vec![
                (b"a".to_vec(), ms(7)),
                (b"bc".to_vec(), ms(3)),
                (b"de".to_vec(), Duration::ZERO)
            ])
        );
        // A leading delay has nothing to flush: an empty chunk carries it.
        let c = cfg(json!({"clients": [[{"packet": [1], "delay": "4-4"}]]}));
        let (mut ce, _) = pair(&c);
        assert_eq!(
            ce.next(),
            Step::Write(vec![(vec![], ms(4)), (vec![1], Duration::ZERO)])
        );
        // A random delay stays inside its range.
        let c = cfg(json!({"clients": [[{"packet": [1], "delay": "10-20"}]]}));
        for _ in 0..50 {
            let (mut ce, _) = pair(&c);
            let Step::Write(w) = ce.next() else { panic!() };
            assert!(w[0].1 >= ms(10) && w[0].1 <= ms(20));
        }
    }

    #[test]
    fn null_and_missing_lists() {
        for v in [
            json!(null),
            json!({}),
            json!({"clients": null, "servers": null, "errors": null}),
        ] {
            let c = cfg(v);
            assert_eq!(c, TcpHeaderConfig::default());
            let (mut ce, mut se) = pair(&c);
            assert_eq!(ce.next(), Step::Done);
            assert_eq!(se.next(), Step::Done);
            assert!(ce.is_done() && se.is_done());
            assert_eq!(ce.feed(b"x").unwrap(), 0);
        }
        assert!(TcpHeaderConfig::from_value(&json!([1])).is_err());
        assert!(TcpHeaderConfig::from_value(&json!({"clients": {}})).is_err());
        assert!(
            TcpHeaderConfig::from_value(&json!({"clients": [[{"rand": 1, "packet": [1]}]]}))
                .is_err()
        );
    }

    #[test]
    fn hostile_input_never_panics() {
        let c = cfg(json!({
            "clients": [[pk(b"ab"), {"rand": 3, "capture": "r"}],
                        [{"reuse": "r"}, expr("be16", vec![json!({"u64": 258})])]],
            "servers": [[{"reuse": "r"}], [{"rand": 2}]],
            "errors": [[pk(b"E")], [{"rand": 4}]]}));
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..400 {
            for server in [false, true] {
                let mut e = TcpHeaderEngine::new(&c, server, addr(1, 1), addr(2, 2), &CRYPTO);
                let mut fed = 0usize;
                for _ in 0..200 {
                    match e.next() {
                        Step::Done | Step::Failed(_) => break,
                        Step::Write(_) => {}
                        Step::NeedRead(n) => {
                            assert!(n > 0 && n <= MAX_NEED);
                            let len = (rnd() % 6) as usize;
                            let mut data: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
                            if round % 3 == 0 && len >= 2 {
                                data[0] = b'a';
                                data[1] = b'b';
                            }
                            let used = e.feed(&data).unwrap();
                            assert!(used <= data.len());
                            fed += used;
                        }
                    }
                }
                assert!(fed <= 200 * 6);
                e.read_failed();
                let _ = e.next();
                let _ = e.feed(b"xyz");
            }
        }
    }

    #[test]
    fn hostile_config_is_bounded() {
        // A huge rand is refused at parse time; the largest one is the cap.
        assert!(
            TcpHeaderConfig::from_value(&json!({"clients": [[{"rand": 2_000_000_000}]]})).is_err()
        );
        let c = cfg(json!({"clients": [[{"rand": MAX_NEED}]]}));
        let mut se = TcpHeaderEngine::new(&c, true, None, None, &CRYPTO);
        assert_eq!(se.next(), Step::NeedRead(MAX_NEED));
        assert_eq!(se.feed(&[0; 10]).unwrap(), 10);
        assert_eq!(se.next(), Step::NeedRead(MAX_NEED - 10));
        // An unknown variable is a failure for both sides, not a panic.
        let c = cfg(json!({"clients": [[{"reuse": "nope"}]], "servers": [[{"reuse": "nope"}]]}));
        let (mut ce, mut se) = pair(&c);
        assert_eq!(ce.next(), Step::Failed(AUTH_FAILED.into()));
        assert_eq!(se.next(), Step::Failed(AUTH_FAILED.into()));
    }
}
