# XRUST

Прокси-ядро на Rust для узлов Remnawave: замена бинарника Xray в Remnanode, совместимая с JSON-конфигурацией Xray.

## Возможности

- **VLESS**: RAW/TCP, Vision, WebSocket, gRPC, XHTTP (H1/H2/H3), HTTPUpgrade; REALITY (`minClientVer`/`maxClientVer`, `mldsa65Seed` и клиентский `mldsa65Verify`, пустой SNI) и TLS (`minVersion`/`maxVersion`, fallback с префиксным `path`).
- **Shadowsocks / SS 2022, Hysteria 2, входы SOCKS / HTTP / Mixed**, исходящие каскады через `sockopt.dialerProxy`, `freedom.fragment` и `freedom.noises`.
- **Маршрутизация и балансировщики**: `random`, `roundRobin`, `leastPing`, `leastLoad`, `observatory`, `burstObservatory`, gRPC `HandlerService` / `StatsService` / `RoutingService` (`RemoveRule`, `GetBalancerInfo`, `OverrideBalancerTarget`).
- **DNS**: UDP, DoT, DoH (с пулом соединений), `hosts`, `expectIPs` / `unexpectedIPs`, `clientIp` (EDNS0 ECS), `serveStale` / `serveExpiredTTL`.
- **Sniffing**: TLS, HTTP, QUIC, BitTorrent (TCP handshake, HTTP-трекеры `info_hash=`, UDP uTP/DHT/BEP-15 трекеры), `domainsExcluded`.
- **Контроль версии конфига**: корневой блок `"version": { "min", "max" }` и Xray-совместимый CLI (`run`, `-c`/`-config`, `-test`, `version`/`-version`/`-v`).
- **Встроенный `tblocker`** и **per-inbound переопределение логов** (см. ниже).

VMess и Trojan не поддерживаются. Перед включением клиентов проверьте свой профиль на тестовом узле.

---

## Дополнительный функционал XRUST

### 1. Встроенный `tblocker` в правилах маршрутизации (`routing.rules[]`)

Любое правило маршрутизации (например, по `protocol: ["bittorrent"]` или доменам трекеров) поддерживает дополнительные поля в стиле Xray:

- `action` — строка через запятую или массив действий:
  - `blockTraffic` — заблокировать соединение (можно не указывать `outboundTag`);
  - `banIP` — временно забанить IP клиента (новые TCP-подключения отбрасываются сразу на `accept()` до TLS/REALITY-хендшейка);
  - `banUser` — временно забанить пользователя по `email`/UUID и мгновенно разорвать все его текущие активные соединения (включая уже открытые шифрованные MSE/PE потоки) без удаления аккаунта.
- `ipBanDuration` — длительность бана IP (поддерживаются `s`, `m`, `h`, `d` и составные формы вроде `"1h30m"`, `"1d12h"`; по умолчанию `"30m"`).
- `userBanDuration` — длительность бана пользователя (`s`, `m`, `h`, `d`; по умолчанию `"30m"`).

```json
{
  "routing": {
    "rules": [
      {
        "type": "field",
        "protocol": ["bittorrent"],
        "outboundTag": "TORRENT",
        "action": "blockTraffic,banIP,banUser",
        "ipBanDuration": "30m",
        "userBanDuration": "2h"
      }
    ]
  }
}
```

### 2. Логирование с переопределением по тегам инбаундов (`log.inbounds[]`)

Помимо стандартных полей Xray (`access`, `error`, `loglevel` / `logLevel`, `dnsLog`, `maskAddress`), секция `log` поддерживает массив `inbounds` для индивидуальной настройки конкретных инбаундов:

- `inboundTag` — массив тегов (`["1", "2"]`) или строка через запятую (`"1,2"`);
- `access`, `error`, `loglevel`, `maskAddress` — опциональные переопределения (`"none"`, `"stdout"`, `"stderr"` или путь к файлу). Неуказанные поля наследуются от глобального `log`.

Инбаунды, не попавшие ни в одно правило `log.inbounds`, логируются по глобальным настройкам (пустые `access`/`error` внутри блока `log` пишут в `stdout`/`stderr`, как в Xray, и видны в `docker exec remnanode xlogs`).

```json
{
  "log": {
    "access": "none",
    "error": "",
    "loglevel": "warning",
    "maskAddress": "half",
    "inbounds": [
      {
        "inboundTag": ["1", "2"],
        "access": "/var/log/remnanode/access-12.log",
        "maskAddress": "none"
      },
      {
        "inboundTag": "3",
        "access": "stdout",
        "maskAddress": "quarter"
      }
    ]
  }
}
```

---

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
