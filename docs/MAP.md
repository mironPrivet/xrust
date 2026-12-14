# Карта репозитория XRUST

Рабочий код один: crate `xrust` в `prototype/` (+ общий `crates/xcommon`). Всё остальное вспомогательное.

## Что где лежит
| Путь | Что это |
| --- | --- |
| `prototype/` | Ядро (бинарник `xrust` и lib/cdylib). Свой `[workspace]`, в корне репо Cargo-воркспейса нет. |
| `prototype/src/` | Исходники ядра (см. группы ниже). |
| `prototype/proto/`, `build.rs` | gRPC-схемы API (handler/stats/router/log/reload/reflection), генерация через tonic. |
| `prototype/abi_tests/` | Go-тесты паритета с Xray-core через C ABI (`src/abi.rs`); `go.mod` закрепляет эталонную версию Xray-core. |
| `prototype/compat/` | Инвентарь совместимости (`inventory.json`) и дифференциальные фикстуры конфигов (`fixtures/`), см. [СОВМЕСТИМОСТЬ.md](СОВМЕСТИМОСТЬ.md). |
| `prototype/test_*.py` | Интеграционные тесты (interop с Xray, Remnawave, ноды); нужны Docker/Xray, в `cargo test` не входят. |
| `prototype/reality-xray.patch` | Патч для ручной сборки `reality-rs` (используют `install.py`, `build-release.bat`, CI). |
| `crates/xcommon/` | Код, общий с ядром crust: IP-наборы, finalmask, VLESS Encryption, Gecko, QUIC-отпечатки. Свой `[workspace]`; копия в crust сверяется `sync.py --check`. |
| `fingerprints/` | `profiles.json` и генератор `sync_fingerprints.py` (пишет `crates/xcommon/src/quic_fingerprint.rs`). |
| `vendor/` | Патченные h3, quinn, quinn-proto (`[patch.crates-io]` в `prototype/Cargo.toml`), см. `vendor/README.md`. |
| `deploy/` | systemd-юниты и патч панели Remnawave (`patch-remnawave-xrust.sh`). |
| `install.py`, `build-release.bat` | Установка на ноду Remnawave и релизная сборка. `tests/test_installer.py` тестирует установщик. |
| `licenses/reality-rs/` | Лицензии зависимости reality-rs. |
| `docs/` | Русские руководства (установка, протоколы, проверки), бенчмарки. |

`rustls` и `rustls-aws-lc-rs` берутся Cargo с GitHub (`mironPrivet/reality-rs`, rev закреплён); локальный `reality-rs/` в репо не входит (в `.gitignore`).

## Сборка и тесты (из `prototype/`)
```sh
export PATH=$HOME/.local/go/bin:$HOME/.cargo/bin:$PATH
cd prototype
cargo build --release --offline          # бинарник: target/release/xrust
cargo test --offline --lib               # юнит-тесты, включая compat_tests (фикстуры и инвентарь)
cargo build --offline && cd abi_tests && go test -count=1 ./...   # Go ABI-тесты и фикстуры против эталона Xray (в CI: job xray-compat)
cargo test --manifest-path ../crates/xcommon/Cargo.toml          # общий crate
python3 -m unittest discover -s tests    # из корня: установщик
```
`target/` и `target-musl/` (по несколько ГБ) в git не входят; не чистить без нужды: пересборка 6+ минут.

## Модули `prototype/src` (по темам)
- Точки входа: `main.rs` (CLI), `lib.rs` (запуск, рантайм), `embed.rs` (встраивание), `abi.rs` (C ABI), `cli.rs`/`cli_api.rs`/`cli_tls.rs` (подкоманды), `api.rs` (gRPC), `reload.rs`.
- Конфиг и состояние: `config.rs`, `state.rs` (пользователи, динамические inbound), `retired.rs` (отвергаемые протоколы), `hints.rs`, `log.rs`.
- Маршрутизация: `routing.rs`, `go_router.rs`, `domain_trie.rs`, `geodata.rs`, `balancer.rs`, `sniff.rs`, `tblocker.rs`.
- DNS и сеть: `dns.rs`, `fakedns.rs`, `net_monitor.rs`, `tun.rs`, `dokodemo.rs`.
- Конвейер и выходы: `inbound_pipeline.rs`, `client.rs`, `egress.rs` (outbound, отпечатки ClientHello), `backend.rs`, `fallback*.rs`, `proxy_protocol.rs`, `reverse.rs`.
- VLESS/Vision/mux: `vless.rs`, `vless_enc.rs`, `vision.rs`, `mux.rs`, `address.rs`.
- REALITY/TLS: `mimic.rs`, `tls_stream.rs`, `cert_reload.rs`.
- Транспорты: `ws.rs`, `grpc.rs`, `httpupgrade.rs`, `xhttp*.rs`, `transport.rs` (клиентская сторона WS/gRPC/XHTTP), `bdp.rs`, `half_close.rs`, `splice.rs`.
- Hysteria 2 / QUIC: `hysteria.rs`, `hysteria_out.rs`, `quic.rs`, `bbr.rs`, `masquerade.rs`.
- Shadowsocks: `shadowsocks.rs`, `ss2022.rs`. WireGuard: `wireguard/` (noise, стек smoltcp).
- UDP и маскировка: `udp.rs`, `udpmask.rs`, `finalmask/`, `shaper.rs` (лимит скорости).
- Метрики и события: `metrics.rs`, `webhook.rs`.
- Тесты внутри `src/`: `*_tests.rs`, `wireguard/tests.rs`; `compat_tests.rs` — фикстуры совместимости с Xray-core.

## Что убрано из репозитория и почему
Всё доступно в git-истории (до чистки: коммит `5e61abb`).
- `src/`, корневые `Cargo.toml`/`Cargo.lock`, `crates/rr-{crypto,linux,session}`: прежнее ядро xrust 2.4.1; бинарник его не использует.
- `tools/` (`cargo dev`), `fuzz/`, `benches/`, `benchmarks/`, `tests/*.rs`, `examples/`, `deny.toml`, `.config/`, `.cargo/`: инструменты и проверки только того ядра.
- `docs/en/`, `docs/adr/`, `docs/zh-CN/`: документация того ядра (adr и zh-CN убраны владельцем).
- Устаревшие ссылки на `cargo dev`, `docs/en`, ADR в `AGENTS.md`, `CONTRIBUTING.md` относятся к нему.
