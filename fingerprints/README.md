# Unified Browser Fingerprint Profiles (`XRUST` & `CRUST`)

`profiles.json` is the single source of truth for all TLS / REALITY ClientHello and QUIC Initial / HTTP/3 browser fingerprints shared by:

- **XRUST** (`/mnt/data/rwvpn/xrust/XRUST`): `prototype/src/{egress.rs,quic.rs,xhttp_link.rs,hysteria_out.rs}` + `reality-rs/rustls/src/client/{config.rs,hs.rs}` + `crates/xcommon/src/quic_fp.rs`
- **CRUST** (`/home/miron/crust/src`): `crates/meow-transport/src/reality_hello.rs` + `crates/meow-proxy/src/{xhttp_h3.rs,hysteria2/}` + `crates/xcommon/src/quic_fp.rs`

Default names (`chrome`, `firefox`, `safari`, `ios`, `edge`, `random`, `""`) always resolve to the **latest** custom browser captures (all with `X25519MLKEM768`). Older Xray/uTLS fingerprints (including non-ML-KEM profiles) are only selected when explicitly named.

## Commands

```sh
# 1. Verify 100% parity between profiles.json, xrust, and crust (exits non-zero on any drift)
python3 fingerprints/sync_fingerprints.py --check

# 2. Generate ready-to-use Rust profile tables/snippets from profiles.json
python3 fingerprints/sync_fingerprints.py --generate-rust crust
python3 fingerprints/sync_fingerprints.py --generate-rust xrust
python3 fingerprints/sync_fingerprints.py --generate-rust quic > crates/xcommon/src/quic_fp.rs
python3 fingerprints/sync_fingerprints.py --generate-rust both

# 3. Print a Markdown summary table of all profiles & aliases (for README.md)
python3 fingerprints/sync_fingerprints.py --summary
```

You can also pass explicit repo paths with `--xrust <path>` and `--crust <path>`.

## Updating or Adding a Browser Fingerprint

1. Edit `fingerprints/profiles.json` (update the existing profile or add a new entry with its exact TLS ClientHello parameters: `cipher_suites`, `supported_groups`, `key_shares`, `signature_algorithms`, `supported_versions`, `extensions`, `cert_compression`, `alps`, `grease_ech`, `delegated_credentials`, `record_size_limit`, `padding`, `grease`, `offers_mlkem`, `aliases`).
2. Mirror `fingerprints/` between `XRUST` and `CRUST` so both repositories hold identical `profiles.json`, `sync_fingerprints.py`, and `README.md`.
3. Run `python3 fingerprints/sync_fingerprints.py --generate-rust both` to generate the updated Rust tables and match arms.
4. Apply the generated updates to:
   - `crust`: `crates/meow-transport/src/reality_hello.rs`
   - `xrust`: `prototype/src/egress.rs` and `reality-rs/rustls/src/client/{config.rs,hs.rs}` (and regenerate `prototype/reality-xray.patch`)
5. Run `python3 fingerprints/sync_fingerprints.py --check` to verify zero drift, then run each core's test suite.
