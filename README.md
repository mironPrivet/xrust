# XRUST

Прокси-ядро на Rust — форк оригинального Xray-core (Go), совместимый по JSON-конфигурации и CLI.

## Возможности

Поддерживаются основные возможности оригинального Xray-core, плюс несколько дополнительных фич ниже. VMess и Trojan не поддерживаются.


---

## Дополнительный функционал

### TLS / REALITY отпечатки (`fingerprint`)

По умолчанию для стандартных имён (`chrome`, `firefox`, `safari`, `ios`, `edge`, `random`, а также если `fingerprint` не указан) **всегда используется ластовый отпечаток указанного браузера, снятый напрямую с последней версии этого браузера** (с поддержкой постквантового `X25519MLKEM768`).

**Кастомные отпечатки (сняты и собраны нами напрямую с ластовых браузеров — используются по умолчанию):**

| Значение `fingerprint` | Профиль (кастомный) | ML-KEM (`X25519MLKEM768`) |
| --- | --- | --- |
| `chrome`, `android`, `xrust`, `""` | **Chrome 156** (GREASE `sig_alg`, ML-DSA, ALPS `0x44cd`, GREASE ECH 176 B, перестановка расширений) | Да |
| `firefox` | **Firefox 161** (3 key share, `session_ticket`, delegated credentials, `record_size_limit`, GREASE ECH 240 B) | Да |
| `safari`, `ios`, `hellosafari_26_3` | **Safari 27.2 / iOS 18.7** (порядок шифров Apple, Zlib) | Да |
| `edge` | **Chromium / Edge 156** (ML-DSA, ALPS `0x44cd`, GREASE ECH 176 B, перестановка расширений) | Да |
| `random`, `randomized`, `randomizednoalpn` | Случайный выбор **только** среди 4 ластовых кастомных профилей выше | Да |

**Старые отпечатки из Xray / uTLS (включаются только при явном указании в панели / конфиге):**

| Значение `fingerprint` | Профиль (Xray / uTLS) | ML-KEM (`X25519MLKEM768`) |
| --- | --- | --- |
| `xray_chrome`, `chrome133`, `hellochrome_133`, `chrome_133`, `chrome131`, `hellochrome_131`, `chrome155`, `hellochrome_155` | Xray Chrome 133 | Да |
| `xray_firefox`, `firefox148`, `hellofirefox_148`, `firefox_148` | Xray Firefox 148 | Да |
| `chrome120`, `hellochrome_120`, `chrome_120` | Chrome 120 | Нет (только `X25519`) |
| `firefox120`, `hellofirefox_120`, `firefox_120` | Firefox 120 | Нет (только `X25519`) |
| `safari16`, `hellosafari_16_0`, `safari_16_0`, `safari16_0`, `xray_safari` | Safari 16.0 | Нет (только `X25519`) |
| `ios14`, `helloios_14`, `ios_14`, `ios13`, `helloios_13`, `xray_ios` | iOS 14 | Нет (только `X25519`) |
| `edge85`, `helloedge_85`, `edge_85`, `edge106`, `helloedge_106`, `edge_106`, `xray_edge`, `360`, `360_11`, `hello360_11_0`, `xray_360`, `qq`, `qq11`, `helloqq_11_1`, `xray_qq` | Edge 85 / 106 / 360 / QQ | Нет (только `X25519`) |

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
