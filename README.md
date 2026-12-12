# XRUST

Прокси-ядро на Rust, совместимое с Xray-core по JSON-конфигу и CLI.

Карта репозитория, сборка и тесты: [docs/MAP.md](docs/MAP.md).

## Что добавлено сверх Xray-core

### Производительность и оптимизации

- Оптимизирована работа с TLS, HTTP/2 (XHTTP/gRPC), WebSocket, `splice(2)` и буферами — кратно меньшее потребление RAM (13–30 MiB против 49–162 MiB у Go Xray), меньше нагрузка на CPU и выше скорость установки соединений (`conn/s`). Подробные замеры и расшифровка метрик: [бенчмарки xrust v36 vs Go Xray](docs/BENCHMARKS.md).
- Протоколы **VMess** и **Trojan** намеренно не поддерживаются (убраны для упрощения и оптимизации ядра).

### Отпечатки TLS / REALITY (`fingerprint`)

По умолчанию для стандартных значений (`chrome`, `firefox`, `safari`, `ios`, `edge`, `random` или пустого поля) всегда используется **последний отпечаток указанного браузера**, снятый напрямую с актуальной версии этого браузера.

**Кастомные отпечатки (сделаны нами, используются по умолчанию):**

| `fingerprint` | Браузер | ML-KEM |
| --- | --- | --- |
| `chrome`, `android`, `xrust`, `""` | Chrome 156 | Да |
| `firefox` | Firefox 161 | Да |
| `safari`, `ios`, `hellosafari_26_3` | Safari 27.2 / iOS 18.7 | Да |
| `edge` | Chromium / Edge 156 | Да |
| `random`, `randomized`, `randomizednoalpn` | Случайный из 4 профилей выше | Да |

**Старые отпечатки из Xray (работают, только если указать их явно в панели):**

| `fingerprint` | Профиль | ML-KEM |
| --- | --- | --- |
| `xray_chrome`, `chrome133`, `hellochrome_133`, `chrome_133`, `chrome131`, `hellochrome_131`, `chrome155`, `hellochrome_155` | Chrome 133 | Да |
| `xray_firefox`, `firefox148`, `hellofirefox_148`, `firefox_148` | Firefox 148 | Да |
| `chrome120`, `hellochrome_120`, `chrome_120` | Chrome 120 | Нет |
| `firefox120`, `hellofirefox_120`, `firefox_120` | Firefox 120 | Нет |
| `safari16`, `hellosafari_16_0`, `safari_16_0`, `safari16_0`, `xray_safari` | Safari 16.0 | Нет |
| `ios14`, `helloios_14`, `ios_14`, `ios13`, `helloios_13`, `xray_ios` | iOS 14 | Нет |
| `edge85`, `helloedge_85`, `edge_85`, `edge106`, `helloedge_106`, `edge_106`, `xray_edge`, `360`, `360_11`, `hello360_11_0`, `xray_360`, `qq`, `qq11`, `helloqq_11_1`, `xray_qq` | Edge 85 / 106 / 360 / QQ | Нет |

### Требование постквантового ML-KEM-768 (`realitySettings.requireMlkem`)

Булева настройка `requireMlkem` (по умолчанию `false`) внутри `streamSettings.realitySettings` (поддерживается и на сервере, и на клиенте):

- `false` (по умолчанию) — принимаются как постквантовые отпечатки/клиенты с `X25519MLKEM768`, так и классические (`X25519` без ML-KEM).
- `true` — строгое требование `X25519MLKEM768`:
  - **На сервере:** клиенты без валидного `X25519MLKEM768` `key_share` в `ClientHello` не проходят REALITY и прозрачно перенаправляются в `dest`/`target` fallback (без утечки факта наличия прокси).
  - **На клиенте:** запрещаются отпечатки без ML-KEM (например, `chrome120`, `safari16`, `edge85`) без тихого отката, а также разрывается соединение, если сервер не согласовал `X25519MLKEM768`.

```json
{
  "streamSettings": {
    "network": "raw",
    "security": "reality",
    "realitySettings": {
      "requireMlkem": true
    }
  }
}
```

### Встроенный `tblocker` (`routing.rules[]`)

В любое правило маршрутизации можно добавить блокировку и временный бан:

- `action` — `blockTraffic`, `banIP`, `banUser` (массивом или строкой через запятую).
- `ipBanDuration` / `userBanDuration` — длительность бана (`s`, `m`, `h`, `d`, например `"1h30m"`; по умолчанию `"30m"`).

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

### Ограничение скорости на пользователя (`speedLimit`)

Лимит общий на все TCP- и UDP-соединения одного пользователя (по `email`, без него по UUID). Скачивание и отдача считаются раздельно: `"50Mbit"` даёт до 50 Мбит/с в каждую сторону.

| Поле | Что ограничивает |
| --- | --- |
| `speedLimit` | оба направления |
| `uplinkSpeedLimit` | отдачу (от клиента), перекрывает `speedLimit` |
| `downlinkSpeedLimit` | скачивание (к клиенту), перекрывает `speedLimit` |
| `speedBurst` | объём, который можно передать рывком сверх темпа (`"2MB"`, `"4MiB"`); по умолчанию 1/10 секунды трафика, от 16 КиБ до 4 МиБ |

Единицы скорости: `Kbit`, `Mbit`, `Gbit` (или `Kbps`, `Mbps`, `Gbps`) — это биты; `KB/s`, `MB/s`, `MiB/s` — байты (регистр важен). `"0"` — без лимита. Число без единицы — ошибка конфига.

#### Remnawave: один лимит на всех

Задайте лимит в профиле конфигурации, **только в `policy.levels."0"`**:

```json
{
  "policy": {
    "levels": {
      "0": {
        "speedLimit": "100Mbit"
      }
    }
  }
}
```

Каждый пользователь получает свои 100 Мбит/с на каждой ноде с этим профилем. Remnanode переписывает секцию `policy` и оставляет из неё только уровень `0`, поэтому `policy.speedLimit` и другие уровни из панели до ядра не доходят. Разные лимиты разным пользователям через панель задать нельзя: все добавляются с уровнем `0`.

Чтобы редактор панели не ругался на эти поля, поставьте [патч панели](#патч-панели-remnawave).

#### Standalone: разные лимиты

Уровни задаются в `policy.levels`, личный лимит — прямо у VLESS-клиента (фрагмент конфига):

```json
{
  "policy": {
    "levels": {
      "0": { "speedLimit": "50Mbit" },
      "1": { "downlinkSpeedLimit": "300Mbit", "uplinkSpeedLimit": "100Mbit" }
    }
  },
  "inbounds": [
    {
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "11111111-1111-1111-1111-111111111111", "email": "basic" },
          { "id": "22222222-2222-2222-2222-222222222222", "email": "plus", "level": 1 },
          { "id": "33333333-3333-3333-3333-333333333333", "email": "admin", "speedLimit": "0" }
        ]
      }
    }
  ]
}
```

Приоритет: поля клиента → его уровень → уровень `0` → общий `policy.speedLimit` (действует, только если у уровня `0` лимита нет). Уровень без лимита наследует лимит по умолчанию, поэтому снять ограничение с отдельного пользователя можно только через `"speedLimit": "0"` у самого клиента.

На Linux для Vision и прямого TCP лимит работает поверх `splice(2)` (без копирования данных через процесс); на XHTTP, gRPC, WebSocket и Hysteria 2 `splice` не применяется независимо от лимита.

### Логирование по инбаундам (`log.inbounds[]`)

В секции `log` можно задать отдельные настройки для нужных `inboundTag` (`access`, `error`, `loglevel`, `maskAddress`). Всё неуказанное наследуется от общего `log`.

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
        "access": "/var/log/xrust/access-12.log",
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

## Патч панели Remnawave

Необязательный шаг — панель сохранит конфиг и так, если нажать **«Всё равно сохранить»**. Патч [`deploy/patch-remnawave-xrust.sh`](deploy/patch-remnawave-xrust.sh) добавляет в редактор и WASM-валидатор панели поддержку расширений `xrust` (`tblocker`, `log.inbounds[]`, `version`, `hints`, `realitySettings.requireMlkem`, ограничение скорости и соединений на пользователя `speedLimit`/`speedBurst`/`maxConnectionsPerUser`, нативный `tun`-инбаунд и `mixed`, `sockopt.trustedProxyProtocolSources`, дополнительные маски `finalmask`, `observatory.probeURL` и `reverse`) без перезапуска контейнера и умеет настраивать автопатчинг при обновлениях.

```sh
curl -fsSL https://raw.githubusercontent.com/mironPrivet/xrust/main/deploy/patch-remnawave-xrust.sh -o /tmp/patch-remnawave-xrust.sh && sh /tmp/patch-remnawave-xrust.sh; rm -f /tmp/patch-remnawave-xrust.sh
```

Чтобы откатить автопатчинг, удалите `docker-compose.override.yml` в папке панели и выполните `docker compose up -d`.

## Сборка

```sh
git clone https://github.com/mironPrivet/xrust.git
cd xrust
git clone https://github.com/ssrlive/reality-rs.git
git -C reality-rs checkout --detach e71b6c20b0860d9fa9589862e81fa8869ed4fa7a
git -C reality-rs apply --recount --ignore-space-change --ignore-whitespace ../prototype/reality-xray.patch
cd prototype && cargo build --locked --release
```

Бинарник появится в `prototype/target/release/xrust`.

### Версия и номер билда

Версия крейта следует за Xray (`26.11.10`) и между релизами не меняется, поэтому ядро
дополнительно несёт номер билда. `build.rs` берёт его из `XRUST_BUILD`, а если переменной нет, то из
`git describe --tags --match 'v[0-9]*' --dirty`: `v41` на теге, `v41-20-g37cc219` через 20 коммитов после него,
`-dirty` при незакоммиченных правках. Для сборки из архива без `.git` задайте `XRUST_BUILD=v42` явно, иначе
билд будет `unknown`. В CI нужны теги: `actions/checkout` с `fetch-depth: 0`.

```text
$ xrust version
XRUST Core 26.11.10 (build v41) (Xray-core compatible, Rust native core) 37cc219 (rustc 1.99.1 linux/amd64)
```

Первая строка нужна Remnawave Node: он выделяет из неё `26.11.10` и показывает как версию ядра.

## Запуск

### Standalone

```sh
./xrust run -c config.json
./xrust -test -c config.json
```

### Remnanode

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

## Лицензия

MPL-2.0 (`LICENSE`).
