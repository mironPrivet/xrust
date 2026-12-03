# XRUST

Прокси-ядро на Rust для узлов Remnawave — замена бинарника Xray в Remnanode с совместимостью по JSON-конфигурации.

## Возможности

- **Протоколы**: VLESS (RAW/TCP, Vision, WebSocket, gRPC, XHTTP H1/H2/H3, HTTPUpgrade; REALITY и TLS), Shadowsocks / SS 2022, Hysteria 2, SOCKS / HTTP / Mixed.
- **Маршрутизация и балансировка**: правила Xray, балансировщики (`random`, `roundRobin`, `leastPing`, `leastLoad`), каскады (`dialerProxy`), `fragment` и `noises`.
- **DNS и Sniffing**: UDP, DoT, DoH; сниффинг TLS, HTTP, QUIC и BitTorrent.
- **Дополнительно**: встроенный `tblocker` и настройка логов по инбаундам.

VMess и Trojan не поддерживаются. Перед переводом пользователей проверьте профиль на тестовом узле.

---

## Дополнительный функционал

### Встроенный `tblocker` (`routing.rules[]`)

Любое правило маршрутизации (например, по `protocol: ["bittorrent"]` или доменам трекеров) поддерживает дополнительные поля:

- `action` — строка через запятую или массив действий:
  - `blockTraffic` — заблокировать соединение (`outboundTag` можно не указывать);
  - `banIP` — временно забанить IP клиента (новые подключения отбрасываются на этапе `accept()`);
  - `banUser` — временно забанить пользователя и мгновенно разорвать все его активные соединения без удаления аккаунта.
- `ipBanDuration` — длительность бана IP (`s`, `m`, `h`, `d` и составные формы вроде `"1h30m"`, `"1d12h"`; по умолчанию `"30m"`).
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

### Логирование по тегам инбаундов (`log.inbounds[]`)

Помимо стандартных полей `log` (`access`, `error`, `loglevel`, `dnsLog`, `maskAddress`), поддерживается массив `inbounds` для индивидуальных настроек:

- `inboundTag` — массив тегов (`["1", "2"]`) или строка через запятую (`"1,2"`);
- `access`, `error`, `loglevel`, `maskAddress` — опциональные переопределения (`"none"`, `"stdout"`, `"stderr"` или путь к файлу). Неуказанные поля наследуются от глобального `log`.

Инбаунды, не попавшие ни в одно правило, логируются по глобальным настройкам (пустые `access`/`error` пишут в `stdout`/`stderr` и видны в `docker exec remnanode xlogs`).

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

## Патч панели Remnawave

> **Необязательный, но рекомендуемый шаг.** Бэкенд Remnawave пропускает новые поля без изменений — на чистой панели можно проигнорировать ошибки редактора и нажать **«Всё равно сохранить»**. С патчем редактор начинает понимать поля XRUST, подсказывать их при вводе и проверять синтаксис до отправки конфига на ноды.

Скрипт [`deploy/patch-remnawave-xrust.sh`](deploy/patch-remnawave-xrust.sh):
- добавляет поддержку `tblocker` (включая `blockTraffic` без `outboundTag`) и `log.inbounds[]` в редактор и валидатор панели;
- применяет патч к работающему контейнеру без перезапуска;
- при необходимости настраивает автопатчинг при каждом обновлении панели через `docker-compose.override.yml` (оригинальный `docker-compose.yml` не изменяется; при несовместимом обновлении панели ассеты автоматически откатываются к стоковым).

Запуск на сервере с панелью:

```sh
curl -fsSL https://raw.githubusercontent.com/mironPrivet/xrust/main/deploy/patch-remnawave-xrust.sh -o /tmp/patch-remnawave-xrust.sh && sh /tmp/patch-remnawave-xrust.sh; rm -f /tmp/patch-remnawave-xrust.sh
```

Для отката автопатчинга удалите `docker-compose.override.yml` в папке панели и выполните `docker compose up -d`.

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
