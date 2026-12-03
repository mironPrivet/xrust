# XRUST

Прокси-ядро на Rust — форк оригинального Xray-core (Go), совместимый по JSON-конфигурации и CLI.

## Возможности

Поддерживаются основные возможности оригинального Xray-core, плюс несколько дополнительных фич ниже.

VMess и Trojan не поддерживаются — перед выкаткой на прод лучше проверить свой конфиг на тестовом сервере.

---

## Дополнительный функционал

### Встроенный `tblocker` (`routing.rules[]`)

В любое правило маршрутизации (например, по `protocol: ["bittorrent"]` или доменам трекеров) можно добавить:

- `action` — строка через запятую или массив:
  - `blockTraffic` — заблокировать соединение (`outboundTag` можно не указывать);
  - `banIP` — временно забанить IP клиента (новые подключения сбрасываются сразу на `accept()`);
  - `banUser` — временно забанить пользователя и сразу разорвать все его активные соединения без удаления аккаунта.
- `ipBanDuration` — срок бана IP (`s`, `m`, `h`, `d` и составные значения вроде `"1h30m"`, `"1d12h"`; по умолчанию `"30m"`).
- `userBanDuration` — срок бана пользователя (`s`, `m`, `h`, `d`; по умолчанию `"30m"`).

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

Помимо стандартных полей `log` (`access`, `error`, `loglevel`, `dnsLog`, `maskAddress`), в секции `log` можно задать массив `inbounds` с отдельными настройками для нужных инбаундов:

- `inboundTag` — массив тегов (`["1", "2"]`) или строка через запятую (`"1,2"`);
- `access`, `error`, `loglevel`, `maskAddress` — необязательные переопределения (`"none"`, `"stdout"`, `"stderr"` или путь к файлу). Всё, что не указано, наследуется от общего `log`.

Остальные инбаунды логируются по общим настройкам (пустые `access`/`error` пишут в `stdout`/`stderr`).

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

> Шаг необязательный — бэкенд Remnawave и так пропустит конфиг, на чистой панели достаточно нажать **«Всё равно сохранить»**. Но патч лучше поставить: редактор перестанет подсвечивать ошибки, появятся подсказки и проверка синтаксиса до отправки конфига на ноды.

Скрипт [`deploy/patch-remnawave-xrust.sh`](deploy/patch-remnawave-xrust.sh):
- добавляет `tblocker` (включая `blockTraffic` без `outboundTag`) и `log.inbounds[]` в редактор и валидатор панели;
- патчит работающий контейнер без перезапуска;
- умеет настраивать автопатчинг при обновлениях панели через `docker-compose.override.yml` (сам `docker-compose.yml` не трогает; если обновление сломает патч, панель сама откатится на стоковые ассеты).

Запуск на сервере с панелью:

```sh
curl -fsSL https://raw.githubusercontent.com/mironPrivet/xrust/main/deploy/patch-remnawave-xrust.sh -o /tmp/patch-remnawave-xrust.sh && sh /tmp/patch-remnawave-xrust.sh; rm -f /tmp/patch-remnawave-xrust.sh
```

Откат автопатчинга: удалите `docker-compose.override.yml` в папке панели и выполните `docker compose up -d`.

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

Готовый бинарник: `prototype/target/release/xrust`.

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

Для отката уберите монтирование и повторите команду.

## Лицензия

MPL-2.0 (`LICENSE`). Лицензии зависимостей сохранены в `LICENSE-MIT`, `LICENSE-APACHE`, `licenses/` и `vendor/`.
