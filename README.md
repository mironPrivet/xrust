# XRUST

Прокси-ядро на Rust для узлов Remnawave: замена бинарника Xray в Remnanode, совместимая с JSON-конфигурацией Xray.

## Возможности

- VLESS: RAW/TCP, Vision, WebSocket, gRPC, XHTTP, HTTPUpgrade; REALITY и TLS.
- Shadowsocks, Hysteria 2, входы SOCKS и HTTP.
- Маршрутизация, DNS, sniffing, управление пользователями и статистика по gRPC, как ожидает Remnanode.

VMess и Trojan не поддерживаются. Перед включением клиентов проверьте свой профиль на тестовом узле.

## Сборка

```sh
git clone https://github.com/mironPrivet/xrust.git
cd xrust
git clone https://github.com/ssrlive/reality-rs.git
git -C reality-rs checkout --detach e71b6c20b0860d9fa9589862e81fa8869ed4fa7a
git -C reality-rs apply --recount --ignore-space-change --ignore-whitespace ../prototype/reality-xray.patch
cd prototype && cargo build --locked --release
```

Бинарник: `prototype/target/release/xrust`.

## Установка в Remnanode

Смонтируйте бинарник вместо Xray и перезапустите контейнер:

```yaml
services:
  remnanode:
    volumes:
      - /absolute/path/to/xrust:/usr/local/bin/xray:ro
```

```sh
docker compose up -d --no-deps remnanode
```

Для отката уберите монтирование и повторите команду.

## Лицензия

MPL-2.0 (`LICENSE`). Лицензии зависимостей сохранены в `LICENSE-MIT`, `LICENSE-APACHE`, `licenses/` и `vendor/`.
