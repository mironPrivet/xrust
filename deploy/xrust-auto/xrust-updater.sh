#!/bin/sh
# xrust-updater.sh: сервис xrust-updater в compose (тот же образ, что у remnanode, entrypoint = этот скрипт).
# Раз в XRUST_CHECK_EVERY секунд смотрит последний релиз XRUST на GitHub, скачивает, сверяет sha256,
# проверяет бинарь и кладёт его в очередь "pending". Дальше решает xray-wrapper.sh внутри remnanode:
# испытание на реальном конфиге, повышение до good или откат. Сам updater remnanode не трогает.
#
# Что делает по порядку:
#   1. копирует штатное ядро образа в $D/stock/xray (это конечная точка отката; обновляется вместе с образом);
#   2. создаёт $S/ready (на него смотрит healthcheck, remnanode ждёт его, чтобы стартовать уже с готовым stock);
#   3. цикл: latest release -> тег пропускаем, если уже есть/был bad/выкачан -> скачивание -> sha256 -> `version` -> pending.
#
# Подкоманда: `xrust-updater.sh selftest [тег]` (см. ниже).
#
# Переменные (все необязательные):
#   XRUST_REPO          mironPrivet/xrust
#   XRUST_ASSET         шаблон имени ассета, %TAG% подставляется: xrust-%TAG%-linux-x86_64 (по uname -m)
#   XRUST_CHECK_EVERY   21600 (6 ч; у GitHub API без токена 60 запросов/час на IP)
#   XRUST_KEEP          3, сколько старых бинарей хранить кроме good/prev/pending
#   XRUST_PIN_TAG       если задан, ставится только этот тег (замораживание обновлений)
#   XRUST_PIN_SHA256    эталонный sha256 вместо файла .sha256 из релиза (жёсткая привязка к тегу)
#   XRUST_MAX_BYTES     лимит размера бинаря, по умолчанию 134217728 (128 МиБ)
#   XRUST_RESTART_URL   например https://panel.example/api/nodes/<uuid>/actions/restart: после появления
#   XRUST_RESTART_TOKEN pending дёргается POST панели, чтобы Node заново стартовал ядро через свой startXray
#                       (без этого новый бинарь подхватится при ближайшем штатном старте ядра: рестарт ноды
#                       из панели, смена профиля, перезапуск контейнера)
#   XRUST_GH_TOKEN      токен GitHub (поднимает лимит API), необязательно
#   XRUST_API_BASE      https://api.github.com/repos/<repo> (зеркало или тестовый сервер)
#   XRUST_DL_BASE       https://github.com/<repo>/releases/download
#   XRUST_ONCE=1        один проход и выход (для тестов и cron)
#
# Горячей подмены без рестарта через Node сознательно нет: пользователей, добавленных в Xray через gRPC
# после старта, новое ядро не знает (Node держит их только у себя), они пропали бы до следующего полного старта.
# Целостность: sha256 берётся из того же релиза, поэтому защищает от битой загрузки, но не от
# подмены релиза. Для жёсткой привязки используйте XRUST_PIN_TAG и свой хеш в XRUST_PIN_SHA256.

D=${XRUST_DIR:-/opt/xrust-auto}
REPO=${XRUST_REPO:-mironPrivet/xrust}
EVERY=${XRUST_CHECK_EVERY:-21600}
KEEP=${XRUST_KEEP:-3}
MAXSIZE=${XRUST_MAX_BYTES:-134217728}
S=$D/state

log() { echo "[xrust-updater] $(date -u +%FT%TZ) $*"; }
rd() { [ -r "$1" ] && IFS= read -r _v < "$1" && printf '%s' "$_v"; }
wr() { printf '%s\n' "$2" > "$1.tmp.$$" && mv -f "$1.tmp.$$" "$1"; }

case "$(uname -m)" in
    x86_64) ARCH=x86_64 ;;
    aarch64|arm64) ARCH=aarch64 ;;
    *) ARCH=$(uname -m) ;;
esac
ASSET_TPL=${XRUST_ASSET:-xrust-%TAG%-linux-$ARCH}

API=${XRUST_API_BASE:-https://api.github.com/repos/$REPO}
DL=${XRUST_DL_BASE:-https://github.com/$REPO/releases/download}
FIRST=1

mkdir -p "$D/bin" "$D/bad" "$D/stock" "$S" "$D/tmp" || exit 1

fetch() { # $1 url $2 файл|- ; возвращает код wget
    if [ -n "${XRUST_GH_TOKEN:-}" ] && case "$1" in "$API"/*) true ;; *) false ;; esac; then
        timeout 120 wget -q -T 20 -t 2 --header="Authorization: Bearer $XRUST_GH_TOKEN" \
            --header="Accept: application/vnd.github+json" -O "$2" "$1"
    else
        timeout 300 wget -q -T 20 -t 2 --header="Accept: application/vnd.github+json" -O "$2" "$1"
    fi
}

sync_stock() {
    src=/usr/local/bin/xray
    [ -x "$src" ] || return 0
    if ! cmp -s "$src" "$D/stock/xray" 2>/dev/null; then
        cp "$src" "$D/stock/xray.new" && chmod 755 "$D/stock/xray.new" && mv -f "$D/stock/xray.new" "$D/stock/xray"
        log "штатное ядро образа: $("$D/stock/xray" version 2>/dev/null | head -n 1)"
    fi
}

json_field() { # $1 имя поля, stdin: JSON одной строкой; первое вхождение
    tr -d '\n' | sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"
}

in_use() { # тег закреплён за good/prev/pending
    [ "$1" = "$(rd "$S/good")" ] || [ "$1" = "$(rd "$S/prev")" ] || [ "$1" = "$(rd "$S/pending")" ]
}

prune() {
    # старые бинари: оставляем good/prev/pending/running и KEEP самых свежих по mtime
    n=0
    for f in $(ls -1t "$D/bin" 2>/dev/null); do
        in_use "$f" && continue
        run=$(rd "$S/running"); [ "$D/bin/$f" = "$run" ] && continue
        n=$((n + 1))
        [ "$n" -gt "$KEEP" ] && { rm -f "$D/bin/$f"; log "удалён старый бинарь $f"; }
    done
    find "$D/tmp" -type f -mmin +60 -exec rm -f {} + 2>/dev/null
}

update_once() {
    if [ -n "${XRUST_PIN_TAG:-}" ]; then
        tag=$XRUST_PIN_TAG
        json=$(fetch "$API/releases/tags/$tag" - 2>/dev/null) || { log "не получил релиз $tag"; return 1; }
    else
        json=$(fetch "$API/releases/latest" - 2>/dev/null) || { log "GitHub API недоступен"; return 1; }
        tag=$(printf '%s' "$json" | json_field tag_name)
    fi
    case "$tag" in
        ''|*[!A-Za-z0-9._-]*) log "странный тег '$tag', пропускаю"; return 1 ;;
    esac
    name=$(printf '%s' "$ASSET_TPL" | sed "s/%TAG%/$tag/g")
    base="$DL/$tag"
    flat=$(printf '%s' "$json" | tr -d '\n')
    printf '%s' "$flat" | grep -q "\"name\"[[:space:]]*:[[:space:]]*\"$name\"" || { log "$tag: ассета $name нет в релизе"; return 1; }
    # digest и размер этого ассета из JSON релиза
    api_digest=$(printf '%s' "$flat" | sed -n "s/.*\"name\"[[:space:]]*:[[:space:]]*\"$name\"[^}]*\"digest\"[[:space:]]*:[[:space:]]*\"sha256:\([0-9a-fA-F]\{64\}\)\".*/\1/p" | tr 'A-F' 'a-f')
    api_size=$(printf '%s' "$flat" | sed -n "s/.*\"name\"[[:space:]]*:[[:space:]]*\"$name\"[^}]*\"size\"[[:space:]]*:[[:space:]]*\([0-9]\{1,\}\).*/\1/p")
    [ -n "$api_size" ] && [ "$api_size" -gt "$MAXSIZE" ] && { log "$tag: $api_size байт больше лимита $MAXSIZE"; return 1; }

    # эталонный sha256: XRUST_PIN_SHA256, иначе файл .sha256 из релиза (89 байт), иначе digest из API
    want=${XRUST_PIN_SHA256:-}
    if [ -z "$want" ]; then
        sf=$D/tmp/$name.sha256.$$
        if fetch "$base/$name.sha256" "$sf"; then want=$(cut -d' ' -f1 "$sf" | head -n 1); fi
        rm -f "$sf"
    fi
    want=$(printf '%s' "$want" | tr 'A-F' 'a-f')
    [ -z "$want" ] && want=$api_digest
    case "$want" in
        *[!0-9a-f]*|'') log "$tag: нет корректного эталонного sha256 (ни .sha256, ни digest), не ставлю"; return 1 ;;
    esac
    [ "${#want}" = 64 ] || { log "$tag: эталонный sha256 не 64 символа, не ставлю"; return 1; }
    if [ -n "$api_digest" ] && [ "$api_digest" != "$want" ]; then
        log "$tag: .sha256 ($want) расходится с digest в API ($api_digest), релиз, видимо, перезаливают, проверю в следующий раз"
        return 1
    fi

    # версия = тег + хеш: релиз можно перезалить под тем же тегом, это новая версия
    id=$tag-$(printf '%s' "$want" | cut -c1-12)
    [ -e "$D/bad/$id" ] && { log "$id помечен bad, не ставлю (снять метку: rm $D/bad/$id)"; return 0; }
    for f in "$D"/bin/*; do
        [ -f "$f" ] || continue
        [ "$(sha256sum "$f" | cut -d' ' -f1)" = "$want" ] && return 0
    done

    log "нашёл $tag ($name, sha256 ${want%"${want#????????????}"}...), скачиваю"
    t=$D/tmp/$name.$$
    fetch "$base/$name" "$t" || { log "$tag: скачивание не удалось"; rm -f "$t"; return 1; }
    got=$(sha256sum "$t" | cut -d' ' -f1)
    size=$(wc -c < "$t")
    [ "$size" -gt "$MAXSIZE" ] && { log "$tag: файл $size байт больше лимита"; rm -f "$t"; return 1; }
    if [ "$got" != "$want" ]; then log "$tag: sha256 не совпал (получено $got, ожидалось $want)"; rm -f "$t"; return 1; fi

    chmod 755 "$t"
    ver=$(timeout 5 "$t" version 2>&1 | head -n 1)
    case "$ver" in
        *XRUST*|*Xray*) ;;
        *) log "$id: 'version' вернул '$ver', не ставлю"; : > "$D/bad/$id"; rm -f "$t"; return 1 ;;
    esac
    mv -f "$t" "$D/bin/$id"
    wr "$S/pending" "$id"
    log "$id принят ($ver, sha256 $got), стоит в очереди pending"
    restart_node
    return 0
}

restart_node() {
    [ "$FIRST" = 1 ] && { log "первый проход: нода ещё не стартовала, рестарт не нужен"; return; }
    [ -n "${XRUST_RESTART_URL:-}" ] || { log "активируется при следующем старте ядра (рестарт ноды из панели)"; return; }
    if timeout 30 wget -q -T 20 -O /dev/null --method=POST \
        --header="Authorization: Bearer ${XRUST_RESTART_TOKEN:-}" --header="Content-Type: application/json" \
        --body-data='{"forceRestart":false}' "$XRUST_RESTART_URL"; then
        log "рестарт ядра запрошен через панель"
    else
        log "рестарт через панель не удался, подхватится при следующем старте ядра"
    fi
}

# xrust-updater.sh selftest [тег]: проверка ядра ДО перезапуска ноды (её зовёт install.sh через docker exec).
# `-test` на синтетическом конфиге той же формы, что отдаёт Node (API-inbound REMNAWAVE_API_INBOUND + vless-inbound).
# Код: 0 ядро принято, 1 ядро не принимает конфиг (тег уходит в bad/, pending снимается),
# 2 проверка неинформативна (штатное ядро тот же конфиг не принимает), 3 нечего проверять.
selftest() {
    id=${1:-$(rd "$S/pending")}
    [ -n "$id" ] || id=$(rd "$S/good")
    [ -n "$id" ] && [ -x "$D/bin/$id" ] || { echo "нет ядра для проверки (pending/good пусты)"; return 3; }
    cfg=$D/tmp/selftest.$$.json
    cat > "$cfg" <<'JSON'
{"log":{"loglevel":"none"},"stats":{},
 "api":{"services":["HandlerService","StatsService","RoutingService"],"tag":"REMNAWAVE_API"},
 "policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true,"statsUserOnline":true}},
  "system":{"statsInboundDownlink":true,"statsInboundUplink":true,"statsOutboundDownlink":true,"statsOutboundUplink":true}},
 "inbounds":[{"tag":"REMNAWAVE_API_INBOUND","listen":"@xtls-api-selftest","protocol":"tunnel"},
  {"tag":"selftest-vless","listen":"127.0.0.1","port":18443,"protocol":"vless",
   "settings":{"decryption":"none","clients":[{"id":"00000000-0000-4000-8000-000000000001"}]},
   "streamSettings":{"network":"tcp"}}],
 "outbounds":[{"tag":"DIRECT","protocol":"freedom"},{"tag":"BLOCK","protocol":"blackhole"}],
 "routing":{"rules":[{"inboundTag":["REMNAWAVE_API_INBOUND"],"outboundTag":"REMNAWAVE_API"}]}}
JSON
    if [ ! -x "$D/stock/xray" ] || ! timeout 20 "$D/stock/xray" -test -config "$cfg" >/dev/null 2>&1; then
        echo "штатное ядро не принимает тестовый конфиг, проверка $id неинформативна"; rm -f "$cfg"; return 2
    fi
    if timeout 20 "$D/bin/$id" -test -config "$cfg" > "$D/tmp/selftest.out.$$" 2>&1; then
        echo "$id: -test прошёл ($(head -n 1 "$D/tmp/selftest.out.$$"))"; rm -f "$cfg" "$D/tmp/selftest.out.$$"; return 0
    fi
    echo "$id: -test не прошёл: $(tail -n 1 "$D/tmp/selftest.out.$$" | cut -c1-200)"
    : > "$D/bad/$id"; [ "$(rd "$S/pending")" = "$id" ] && rm -f "$S/pending"
    rm -f "$cfg" "$D/tmp/selftest.out.$$"; return 1
}

case "${1:-}" in
    selftest) selftest "${2:-}"; exit $? ;;
esac

rm -f "$S/ready"
sync_stock
update_once
prune
FIRST=0
wr "$S/ready" "$(date -u +%FT%TZ)"
[ "${XRUST_ONCE:-0}" = 1 ] && exit 0

while :; do
    sleep "$EVERY" &
    wait $!
    update_once
    prune
    sync_stock
done
