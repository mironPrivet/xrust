# План: совместимость конфигов после v41

Статус: **реализовано в локальной ветке**, PR ещё не создан.
База: `roadmap` = v41 (`4a0ba6d`).
Ветка: `fix/config-compat-followup` (локальная, не запушена).

## Контекст

PR #13 закрыт автором без merge. Часть фиксов уже влита в v41:

- `sockopt` у socks/http outbound;
- `clientsDefaults.flow`;
- логи XHTTP/Hysteria/inbound-пайплайна через общий логгер;
- установщик принимает `remnawave/node:3.4.x` и `latest`;
- SIGPIPE и интеграционный тест.

Не влито и остаётся полезным:

- `sockopt.tcpcongestion` в нижнем регистре;
- плоские Hysteria-поля `masq*`;
- пустой `tlsSettings.serverName`;
- TLS/REALITY для socks/http outbound;
- применение inbound `sockopt` к listening-сокету.

Дифференциальная матрица из 128 конфигов против Xray 26.11.9: 89 оба принимают,
13 оба отвергают, **25 принимает только Xray**, 1 принимает только xrust.
Часть расхождений не связана с PR #13 и перечислена в конце как отдельные кандидаты.

## Принципы

- Каждый фикс подтверждается тестом на поведение, а не удалением проверки.
- Не дублировать то, что уже есть в v41.
- В текстах PR, issue, CHANGELOG и этом файле нет реальных адресов, доменов,
  UUID, имён нод и профилей. Для тестов используются только вымышленные значения.
- Ноды остаются на v41 до отдельного решения о деплое.

## Планируемые коммиты

### 1. `fix(prototype): accept Xray config spellings` — `4738356`

Изменения:

- `SocketOptions.tcp_congestion`: alias `tcpcongestion` (Go сопоставляет имена
  JSON-полей без учёта регистра). Это разблокирует реальные профили панели.
- `HysteriaSettings`: поля `masqType`, `masqFile`, `masqUrl`, `masqUrlRewriteHost`,
  `masqUrlXForwarded`, `masqUrlInsecure`, `masqString`, `masqStringHeaders`,
  `masqStringStatusCode` маппятся в существующий `masquerade`.
- `CascadeTls::compile` и Hysteria outbound: пустой или пробельный `serverName`
  трактуется как отсутствующий и заменяется адресом сервера.

Файлы: `prototype/src/config.rs`, `hysteria.rs`, `masquerade.rs`, `egress.rs`.

Тесты:

- panel-compat: inbound с `sockopt.tcpcongestion` загружается;
- Hysteria inbound с `masqType: string`, заголовками и статусом отдаёт нужный
  masquerade;
- outbound с `serverName: ""` и `"   "` компилируется;
- differential `xray -test` / `xrust -test` на тех же конфигах.

### 2. `fix(prototype): carry TLS/REALITY to socks and http outbounds` — `129d977`

Изменения:

- `ProxyStream` читает `security`, `tlsSettings`, `realitySettings` (сейчас только
  `sockopt`, поэтому TLS молча теряется и соединение идёт plaintext).
- Общий `connect_proxy` возвращает `Box<dyn Tunnel>` и адрес прокси.
- SOCKS/HTTP-хендшейк выполняется поверх полученного туннеля; control-соединение
  SOCKS UDP associate тоже остаётся защищённым.
- `sockopt` применяется как раньше.

Файлы: `prototype/src/egress.rs`, `backend.rs`, `udp.rs`, `client.rs`.

Тесты:

- поведенческий: локальный TLS-сервер, socks outbound с `security: tls` и
  пиннингом сертификата, полный SOCKS5-хендшейк и эхо данных поверх TLS;
- HTTP CONNECT поверх TLS;
- plaintext-путь без `security` не меняется;
- регрессия: `sockopt` по-прежнему применяется.

### 3. `fix(prototype): apply inbound sockopt to the listener` — `8b4f6b1`

Изменения:

- до `bind` применяются `tcpCongestion`, `mark`, `interface`, `v6only`.
- Accepted-соединения наследуют настройки listener'а.

Файлы: `prototype/src/lib.rs`.

Тесты:

- конфиг с `v6only` и `tcpCongestion` парсится, слушатель создаётся,
  `getsockopt` подтверждает оба значения;
- конфиг без этих полей сохраняет прежнее поведение.

### 4. `fix(prototype): accept flat HTTP outbound settings and headers` — `e06539f`

Изменения:

- HTTP outbound принимает flat-форму `settings.address`/`port`/`users`, как socks.
- `settings.headers` применяются к CONNECT-запросу.

Файлы: `prototype/src/egress.rs`.

Тесты:

- flat-форма и форма `servers` загружаются;
- headers попадают в запрос CONNECT (локальный тестовый прокси);
- остальные поля сервера не ломают загрузку.

### 5. `docs: describe the v41 follow-up`

- CHANGELOG: короткая запись о каждом поведении.
- Обновление этого плана: что сделано, что перенесено в следующие PR.
- Текст PR без реальных адресов, доменов, UUID, имён нод и профилей.

## Результат

Ветка `fix/config-compat-followup` от `4a0ba6d`:

- `2db2566` docs: план;
- `4738356` config spellings;
- `129d977` TLS/REALITY для socks/http;
- `8b4f6b1` inbound sockopt;
- `e06539f` flat HTTP settings и headers;
- документация (этот файл и CHANGELOG).

Проверки на i3 (Debian 13, rustc 1.99.1):

- `cargo test --locked --release`: **617 passed, 0 failed, 2 ignored**;
- `cargo fmt -p xrust -- --check`: чисто;
- `cargo clippy --locked --all-targets`: только прежние style-предупреждения,
  новых correctness-находок нет;
- дифференциальная матрица: было 89 both OK / 25 Xray-only / 1 xrust-only,
  стало **92 both OK / 22 Xray-only / 1 xrust-only**. Исправлены HTTP outbound
  (flat-форма и headers). `tcpcongestion` и Hysteria `masq*` уже принимались v41,
  но теперь реально применяются; пустой `serverName` проверен отдельным кейсом.

Не проверено: живой деплой этой ветки. Ноды остаются на v41.

## Проверки перед PR

- `cargo test --locked --release` в `prototype`;
- `cargo fmt -p xrust -- --check`;
- `cargo clippy --locked --all-targets`;
- дифференциальная матрица конфигов против Xray 26.11.9;
- после отдельного решения о деплое — проверка на ноде, не в этом PR.

## Кандидаты на следующие PR (не входят в этот)

Из оставшихся 22 расхождений:

- неизвестные поля `xhttpSettings` не должны отвергать конфиг;
- `port` строкой и диапазоном для всех inbound'ов, необязательный `tag`;
- Shadowsocks `settings.users` и per-client `address`/`port`;
- `fragment.settings.interval`;
- неизвестное поле в объекте DNS-сервера;
- routing `attrs` и ссылка на неизвестный outbound;
- `loglevel` с неизвестным значением;
- оставшиеся `eprintln!` в production-путях перевести на общий логгер.

## Что дальше

- Ветка не запушена, PR не создан: ждём отдельного решения.
- Ноды не трогаются: на них остаётся v41.
