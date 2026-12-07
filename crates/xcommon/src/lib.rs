//! Primitives shared by the two proxy cores, xrust (Xray-compatible) and
//! crust (mihomo-compatible).
//!
//! Each core used to carry its own copy of these pieces, and the copies had
//! drifted (`RandBetween` was inclusive in one core and did not order its
//! bounds in the other; Go does neither).
//!
//! | Module | What | Used by |
//! | --- | --- | --- |
//! | [`ip_set`] | Coalesced IPv4/IPv6 interval sets for GeoIP / CIDR rules | xrust `routing.rs`; crust `meow-rules` (re-exported as `meow_rules::ip_set`) |
//! | [`blake3_ctx`] | Go-compatible BLAKE3 `DeriveKey` over a byte context | VLESS Encryption in both |
//! | [`vless_enc`] | VLESS Encryption record framing, `ParsePadding`, `CreatPadding`, Go `RandBetween` | VLESS Encryption in both |
//! | [`gecko`] | Gecko (Salamander + handshake fragmentation) frame format and sizes | xrust `udpmask.rs`; crust `hysteria2/obfs.rs` |
//! | [`finalmask`] | `finalmask` TCP masks (sans-IO session) and UDP layers, with their settings | xrust `finalmask/`, `udpmask.rs`; crust `meow-transport` `finalmask`, `hysteria2` |
//! | [`quic_fingerprint`] | Browser QUIC / HTTP/3 Initial transport parameter profiles (generated from `fingerprints/profiles.json`) | xrust `quic.rs`, `egress.rs`, `hysteria_out.rs`; crust `xhttp_h3.rs`, `hysteria2/` |
//! | [`hints`] | In-Band node overload hints wire codec (VLESS Protobuf Addons), composite load calculation, and ping+load scoring | xrust `hints.rs`, `balancer.rs`, `lib.rs`, `backend.rs`; crust (TASK-1.5c) |
//!
//! Rules for what goes in:
//!
//! - No async runtime, TLS stack or crypto backend. Randomness comes in as a
//!   closure, so each core keeps its own CSPRNG (aws-lc in xrust, `rand` in
//!   crust); `finalmask` takes its RNG, SHA-256 and AES through
//!   [`finalmask::Crypto`] the same way.
//! - Dependencies are ones both lockfiles already have: `ipnet`, and for
//!   `finalmask` `serde`, `serde_json` and `base64`.
//! - Edition 2021, MSRV 1.88: crust pins rustc 1.98, xrust 1.99.
//! - The crate has its own empty `[workspace]`: in both repositories it is a
//!   path dependency, not a workspace member. Test it standalone with
//!   `cargo test --manifest-path crates/xcommon/Cargo.toml`.
//!
//! # One source, two copies
//!
//! The canonical copy is `xrust/XRUST/crates/xcommon`; crust holds a
//! byte-identical copy at `crates/xcommon`. Edit only the canonical copy,
//! then run `python3 crates/xcommon/sync.py --write` from xrust and commit in
//! both repositories. `python3 crates/xcommon/sync.py --check` (from either
//! repository) exits non-zero on any difference; it needs both checkouts,
//! so CI in either repository cannot run it: run it before every build or
//! rollout of either core. Repository paths default to
//! `/mnt/data/rwvpn/xrust/XRUST` and `/home/miron/crust/src`; override them
//! with `--xrust` / `--crust` or `XRUST_DIR` / `CRUST_DIR`.

#![forbid(unsafe_code)]

pub mod blake3_ctx;
pub mod finalmask;
pub mod gecko;
pub mod hints;
pub mod ip_set;
pub mod quic_fingerprint;
pub mod vless_enc;
