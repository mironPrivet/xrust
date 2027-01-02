#!/bin/sh
# xrust-updater.sh: сервис xrust-updater в compose (entrypoint = этот скрипт).
# Раз в XRUST_CHECK_EVERY секунд смотрит последний релиз XRUST на GitHub, качает,
# сверяет sha256, проверяет `version` и кладёт бинарь в bin/ с записью pending.
# Дальше xray-wrapper.sh внутри remnanode: испытание на реальном конфиге, затем
# good/prev или bad. Updater сам remnanode не трогает.
#
# Целостность: node-контейнер НЕ монтирует весь data/ на запись. Только updater
# (и host xrust-apply.sh через selftest) видит bin/, stock/ и trusted/ на запись;
# node получает bin/stock/trusted read-only и пишет лишь state/ и bad/. Каждому
# исполняемому кандидату соответствует $D/trusted/<id> с sha256, записанный
# только updater'ом. И selftest, и wrapper перед запуском перепроверяют sha256.
#
# Состояние: state/pending, good, prev, applied(host-only), recreate(host-only).
# Переходы pending/good/prev сериализуются flock на state/state.lock (короткие
# критические секции); временные файлы создаются с noclobber и не следуют symlink.
#
# Переменные (необязательно):
#   XRUST_REPO, XRUST_ASSET, XRUST_CHECK_EVERY, XRUST_KEEP, XRUST_PIN_TAG,
#   XRUST_PIN_SHA256, XRUST_MAX_BYTES, XRUST_RESTART_URL, XRUST_RESTART_TOKEN,
#   XRUST_GH_TOKEN, XRUST_API_BASE, XRUST_DL_BASE, XRUST_ONCE=1,
#   XRUST_RELEASE_PUBKEY_FILE (optional trusted public-key override for tests/rotation)
#
# Trust: an update is accepted only with either an explicit out-of-band
# XRUST_PIN_SHA256, or a release checksum file whose detached RSA-SHA256
# signature verifies with the pinned XRUST release public key below. The API
# digest and the .sha256 hash from the same GitHub release are cross-checks,
# never trust anchors by themselves.

set -u

D=${XRUST_DIR:-/opt/xrust-auto}
REPO=${XRUST_REPO:-xrustnet/xrust}
if [ "$REPO" = "mironPrivet/xrust" ]; then
    echo "[xrust-updater] $(date -u +%FT%TZ) миграция устаревшего репозитория mironPrivet/xrust -> xrustnet/xrust"
    REPO=xrustnet/xrust
fi
case "$REPO" in
    *..*|*/*/*|*[!A-Za-z0-9_./-]*)
        echo "[xrust-updater] $(date -u +%FT%TZ) некорректный XRUST_REPO: $REPO" >&2
        exit 1 ;;
    */*)
        _owner=${REPO%%/*}; _name=${REPO#*/}
        if [ -z "$_owner" ] || [ -z "$_name" ]; then
            echo "[xrust-updater] $(date -u +%FT%TZ) некорректный XRUST_REPO: $REPO" >&2
            exit 1
        fi ;;
    *)
        echo "[xrust-updater] $(date -u +%FT%TZ) некорректный XRUST_REPO: $REPO" >&2
        exit 1 ;;
esac
EVERY=${XRUST_CHECK_EVERY:-21600}
case "$EVERY" in
    ''|*[!0-9]*) EVERY=21600 ;;
    *) [ "$EVERY" -ge 60 ] && [ "$EVERY" -le 604800 ] || EVERY=21600 ;;
esac
KEEP=${XRUST_KEEP:-3}
MAXSIZE=${XRUST_MAX_BYTES:-134217728}
S=$D/state

# Release signing public key (RSA-3072, SPKI SHA-256 fingerprint
# 7398c2f48c1aad9ef44699fe2b493441c9619db859493e3d52beccde0437c2b2).
# Private key is kept offline; see deploy/sign-xrust-release.sh.
RELEASE_PUBKEY_DEFAULT='-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAsUT0tcie7qoF0CLv/Q1L
4i6djufUX/MANzizyw1T9AjBuwz2+sgOhfWLCKIAQICClkzEROozYLP33CwlAmf3
C7L/wmgliNPvCiOinmaP88G+Lrth8Wm4N5f3gkMR1ryXnY2UhkflrPaSIUDK2poi
XXoIpnusCaL+Mu5QmsQEUcKzSFqtaYyLRkgODnBeHTnTzils7LNWNA1U9TRLlPqf
8RkptP6QsrxPjnuu1SNgOZgnfx0VIIvR27igl2LuX2R8sPxWTq3MLVIqYPcpI8uC
enwCYGWuGonCDSldMixCNZMRWtN1BH/KIYYHPCJs2idaEbOlybo6XINTwV7adye1
c8dXx03qvbsXO9772PnLEoun2dyYxKJlEMZuaqSKYABJhRMMVXyBeGdrHHfjP/Do
JaHR3hJzqP5go4coPQpOh2blNgy8F1JqLIIybtzfM0nxZIgluIX8vV4b8N9cL7uw
w9oCYA/gHNivLH98kEu/Y7k++jX0WljW5rkQpp6bm3X/AgMBAAE=
-----END PUBLIC KEY-----'

log() { echo "[xrust-updater] $(date -u +%FT%TZ) $*"; }
rd() { [ -r "$1" ] && IFS= read -r _v < "$1" && printf '%s' "$_v"; }

valid_id() {
    case "$1" in ''|.*|-*|*..*|*[!A-Za-z0-9._-]*) return 1 ;; esac
    [ "${#1}" -le 128 ]
}

# Atomic replacement; noclobber refuses to open an existing/symlink temp path,
# so a hostile shared-directory entry cannot redirect the write.
wr() {
    _tmp=$1.tmp.$$
    rm -f "$_tmp"
    ( set -C; printf '%s\n' "$2" > "$_tmp" ) || { rm -f "$_tmp"; return 1; }
    mv -f "$_tmp" "$1" || { rm -f "$_tmp"; return 1; }
}

# Returns the file containing the pinned public key. The default key is
# embedded above and materialized only in updater-owned trusted/ (read-only
# from the node container). The env override exists for rotation/tests and is
# controlled by the host compose environment, not by the node container.
release_pubkey_file() {
    if [ -n "${XRUST_RELEASE_PUBKEY_FILE:-}" ]; then
        printf '%s' "$XRUST_RELEASE_PUBKEY_FILE"
        return 0
    fi
    _pub=$D/trusted/release.pub
    wr "$_pub" "$RELEASE_PUBKEY_DEFAULT" || return 1
    printf '%s' "$_pub"
}

verify_release_signature() {
    _checksum=$1
    _sig=$2
    command -v openssl >/dev/null 2>&1 || { log "openssl не найден: проверить подпись релиза невозможно"; return 1; }
    _pub=$(release_pubkey_file) || { log "не удалось подготовить доверенный публичный ключ релиза"; return 1; }
    [ -f "$_pub" ] && [ ! -L "$_pub" ] && [ -r "$_pub" ] || { log "нет доверенного публичного ключа релиза $_pub"; return 1; }
    openssl dgst -sha256 -verify "$_pub" -signature "$_sig" "$_checksum" >/dev/null 2>&1
}

have_flock() { command -v flock >/dev/null 2>&1; }
lock_state() {
    have_flock || return 0
    exec 8<> "$S/state.lock" || return 1
    flock 8 || return 1
}
unlock_state() {
    if have_flock; then
        flock -u 8 2>/dev/null || :
        exec 8>&- 2>/dev/null || :
    fi
}

case "$(uname -m)" in
    x86_64) ARCH=x86_64 ;;
    aarch64|arm64) ARCH=aarch64 ;;
    *) ARCH=$(uname -m) ;;
esac
ASSET_TPL=${XRUST_ASSET:-xrust-%TAG%-linux-$ARCH}

API=${XRUST_API_BASE:-https://api.github.com/repos/$REPO}
DL=${XRUST_DL_BASE:-https://github.com/$REPO/releases/download}
FIRST=1

mkdir -p "$D/bin" "$D/bad" "$D/stock" "$D/trusted" "$S" "$D/tmp" || exit 1

fetch() { # $1 url $2 файл|-
    _url=$1 _out=$2 _is_api=0 _max=300
    case "$_url" in "$API"/*) _is_api=1; _max=120 ;; esac
    if command -v curl >/dev/null 2>&1; then
        set -- -fsSL --connect-timeout 20 --max-time "$_max"
        case "$_url" in https://*) set -- --proto '=https' --tlsv1.2 "$@" ;; esac
        if [ "$_is_api" = 1 ]; then
            set -- "$@" -H "Accept: application/vnd.github+json"
            if [ -n "${XRUST_GH_TOKEN:-}" ]; then
                set -- "$@" -H "Authorization: Bearer $XRUST_GH_TOKEN"
            fi
        fi
        if [ "$_out" = "-" ]; then
            curl "$@" "$_url"
        else
            curl "$@" -o "$_out" "$_url"
        fi
    else
        if [ "$_is_api" = 1 ]; then
            if [ -n "${XRUST_GH_TOKEN:-}" ]; then
                timeout "$_max" wget -q -T 20 -t 2 --header="Authorization: Bearer $XRUST_GH_TOKEN" \
                    --header="Accept: application/vnd.github+json" -O "$_out" "$_url"
            else
                timeout "$_max" wget -q -T 20 -t 2 --header="Accept: application/vnd.github+json" \
                    -O "$_out" "$_url"
            fi
        else
            timeout "$_max" wget -q -T 20 -t 2 -O "$_out" "$_url"
        fi
    fi
}

sync_stock() {
    src=/usr/local/bin/xray
    [ -x "$src" ] || return 0
    if ! cmp -s "$src" "$D/stock/xray" 2>/dev/null; then
        cp "$src" "$D/stock/xray.new" && chmod 755 "$D/stock/xray.new" \
            && mv -f "$D/stock/xray.new" "$D/stock/xray" \
            || { rm -f "$D/stock/xray.new"; return 1; }
        log "стоковый xray обновлён: $("$D/stock/xray" version 2>/dev/null | head -n 1)"
    fi
}

json_field() { # $1 имя поля, stdin: JSON релиза строкой; вывод: первое значение
    tr -d '\n' | awk -v k="\"$1\"" '{
        pos = index($0, k)
        if (pos == 0) exit 1
        rest = substr($0, pos + length(k))
        if (match(rest, /^[[:space:]]*:[[:space:]]*"[^"]*"/)) {
            val = substr(rest, RSTART, RLENGTH)
            sub(/^[[:space:]]*:[[:space:]]*"/, "", val)
            sub(/"$/, "", val)
            print val
        }
    }'
}

# The only accepted checksum for an id is the one updater wrote into trusted/.
trusted_hash() {
    id=$1
    valid_id "$id" || return 1
    f=$D/trusted/$id
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
    want=$(rd "$f")
    want=$(printf '%s' "$want" | tr 'A-F' 'a-f')
    case "$want" in *[!0-9a-f]*|'') return 1 ;; esac
    [ "${#want}" = 64 ] || return 1
    printf '%s' "$want"
}

verified_bin() {
    id=$1
    valid_id "$id" || return 1
    f=$D/bin/$id
    [ -f "$f" ] && [ ! -L "$f" ] && [ -x "$f" ] || return 1
    want=$(trusted_hash "$id") || return 1
    got=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
    [ -n "$got" ] && [ "$got" = "$want" ]
}

in_use() { # тег занят как good/prev/pending
    [ "$1" = "$(rd "$S/good")" ] || [ "$1" = "$(rd "$S/prev")" ] || [ "$1" = "$(rd "$S/pending")" ]
}

# Only the updater's interrupted publication is eligible for recovery.
# Retained binaries are rollback history, not an update queue.
reconcile_pending() {
    lock_state || { log "не удалось взять state/state.lock"; return 1; }
    cur=$(rd "$S/pending")
    if valid_id "$cur" && [ ! -e "$D/bad/$cur" ] && verified_bin "$cur"; then
        rm -f "$D/installing"
        unlock_state
        return 0
    fi
    [ -n "$cur" ] && log "снимаю невалидный/непроверенный pending '$cur'"
    rc=0
    chosen=$(rd "$D/installing")
    if valid_id "$chosen" && [ ! -e "$D/bad/$chosen" ] && ! in_use "$chosen" &&
        [ "$(rd "$S/running")" != "$D/bin/$chosen" ] && verified_bin "$chosen"; then
        if wr "$S/pending" "$chosen"; then
            log "reconcile: $chosen возвращён в очередь pending"
        else
            log "reconcile: не удалось записать pending для $chosen"; rc=1
        fi
    elif [ -n "$cur" ]; then
        rm -f "$S/pending" || rc=1
    fi
    if [ "$rc" = 0 ]; then rm -f "$D/installing" || rc=1; fi
    unlock_state
    return $rc
}

prune() {
    # Храним newest KEEP бинарей, не занятых good/prev/pending/running.
    n=0
    for f in $(ls -1t "$D/bin" 2>/dev/null); do
        in_use "$f" && continue
        [ "$(rd "$D/installing")" = "$f" ] && continue
        run=$(rd "$S/running"); [ "$D/bin/$f" = "$run" ] && continue
        n=$((n + 1))
        [ "$n" -gt "$KEEP" ] && { rm -f "$D/bin/$f"; rm -f "$D/trusted/$f"; log "удалён старый бинарь $f"; }
    done
    find "$D/tmp" -type f -mmin +60 -exec rm -f {} + 2>/dev/null
}

# Verifies and atomically publishes a freshly downloaded binary. Trusted hash is
# written before the binary becomes visible under bin; pending is written last.
install_candidate() {
    id=$1 want=$2 src=$3
    lock_state || { log "$id: не взять state lock"; return 1; }
    if [ -e "$D/bad/$id" ]; then
        unlock_state; rm -f "$src"
        log "$id помечен bad во время загрузки, не ставлю"
        return 0
    fi
    if ! wr "$D/trusted/$id" "$want"; then
        unlock_state; rm -f "$src"
        log "$id: не записать доверенный sha256"
        return 1
    fi
    if ! wr "$D/installing" "$id" || ! mv -f "$src" "$D/bin/$id"; then
        unlock_state; rm -f "$src"
        log "$id: не переместить бинарь в bin"
        return 1
    fi
    chmod 755 "$D/bin/$id" || { unlock_state; log "$id: chmod не удался"; return 1; }
    if ! wr "$S/pending" "$id"; then
        unlock_state
        log "$id: бинарь установлен, но pending не записан; reconcile повторит"
        return 1
    fi
    rm -f "$D/installing"
    unlock_state
    return 0
}

update_once() {
    reconcile_pending || return 1
    if [ -n "${XRUST_PIN_TAG:-}" ]; then
        tag=$XRUST_PIN_TAG
        json=$(fetch "$API/releases/tags/$tag" - 2>/dev/null) || { log "не получил релиз $tag"; return 1; }
    else
        json=$(fetch "$API/releases/latest" - 2>/dev/null) || { log "GitHub API недоступен"; return 1; }
        tag=$(printf '%s' "$json" | json_field tag_name)
    fi
    case "$tag" in
        ''|.*|-*|*..*|*[!A-Za-z0-9._-]*) log "негодный тег '$tag', пропускаю"; return 1 ;;
    esac
    valid_id "$tag" || { log "слишком длинный/негодный тег '$tag', пропускаю"; return 1; }
    name=$(printf '%s' "$ASSET_TPL" | sed "s/%TAG%/$tag/g")
    base="$DL/$tag"
    flat=$(printf '%s' "$json" | tr -d '\n')
    printf '%s' "$flat" | grep -q "\"name\"[[:space:]]*:[[:space:]]*\"$name\"" \
        || { log "$tag: ассета $name нет в релизе"; return 1; }
    api_digest=$(printf '%s' "$flat" | sed -n "s/.*\"name\"[[:space:]]*:[[:space:]]*\"$name\"[^}]*\"digest\"[[:space:]]*:[[:space:]]*\"sha256:\([0-9a-fA-F]\{64\}\)\".*/\1/p" | tr 'A-F' 'a-f')
    api_size=$(printf '%s' "$flat" | sed -n "s/.*\"name\"[[:space:]]*:[[:space:]]*\"$name\"[^}]*\"size\"[[:space:]]*:[[:space:]]*\([0-9]\{1,\}\).*/\1/p")
    [ -n "$api_size" ] && [ "$api_size" -gt "$MAXSIZE" ] && { log "$tag: $api_size больше лимита $MAXSIZE"; return 1; }

    want=$(printf '%s' "${XRUST_PIN_SHA256:-}" | tr 'A-F' 'a-f')
    if [ -n "$want" ]; then
        log "$tag: использую явно закреплённый XRUST_PIN_SHA256"
    else
        # No out-of-band pin: a detached signature over the release's checksum
        # file is mandatory. GitHub's same-release digest/.sha256 without this
        # signature is not a trust anchor.
        sf=$D/tmp/$name.sha256.$$
        sig=$sf.sig
        rm -f "$sf" "$sig"
        if ! fetch "$base/$name.sha256" "$sf" || [ ! -s "$sf" ]; then
            rm -f "$sf" "$sig"
            log "$tag: нет $name.sha256 и не задан XRUST_PIN_SHA256 — обновление не принимаю"
            return 1
        fi
        if ! fetch "$base/$name.sha256.sig" "$sig" || [ ! -s "$sig" ]; then
            rm -f "$sf" "$sig"
            log "$tag: нет подписи $name.sha256.sig и не задан XRUST_PIN_SHA256 — обновление не принимаю"
            return 1
        fi
        cs_size=$(wc -c < "$sf")
        sig_size=$(wc -c < "$sig")
        if [ "$cs_size" -gt 4096 ] || [ "$sig_size" -gt 4096 ]; then
            rm -f "$sf" "$sig"
            log "$tag: недопустимый размер checksum/подписи ($cs_size/$sig_size), не принимаю"
            return 1
        fi
        if ! verify_release_signature "$sf" "$sig"; then
            rm -f "$sf" "$sig"
            log "$tag: подпись $name.sha256.sig недействительна для закреплённого ключа — обновление не принимаю"
            return 1
        fi
        want=$(awk 'NR == 1 { print $1 }' "$sf" | tr 'A-F' 'a-f')
        signed_name=$(awk 'NR == 1 { print $2 }' "$sf")
        rm -f "$sf" "$sig"
        if [ "$signed_name" != "$name" ]; then
            log "$tag: подписанный checksum относится к '$signed_name', а не к '$name' — не принимаю"
            return 1
        fi
        log "$tag: подпись checksum проверена закреплённым ключом XRUST"
    fi
    case "$want" in
        *[!0-9a-f]*|'') log "$tag: нет корректного sha256 (подписанный checksum/XRUST_PIN_SHA256), не ставлю"; return 1 ;;
    esac
    [ "${#want}" = 64 ] || { log "$tag: sha256 не 64 символа, не ставлю"; return 1; }
    if [ -n "$api_digest" ] && [ "$api_digest" != "$want" ]; then
        log "$tag: checksum ($want) расходится с digest API ($api_digest), релиз/зеркало не приняты"
        return 1
    fi

    id=$tag-$(printf '%s' "$want" | cut -c1-12)
    valid_id "$id" || { log "$tag: получен негодный id '$id'"; return 1; }
    [ -e "$D/bad/$id" ] && { log "$id помечен bad, не ставлю (снять: rm $D/bad/$id)"; return 0; }

    # Already downloaded by an earlier pass/version. Re-adopt only if its bytes
    # still match the release hash, then make sure trusted metadata exists.
    if [ -f "$D/bin/$id" ] && [ ! -L "$D/bin/$id" ]; then
        got=$(sha256sum "$D/bin/$id" 2>/dev/null | cut -d' ' -f1)
        if [ "$got" = "$want" ]; then
            lock_state || return 1
            if [ "$(trusted_hash "$id" 2>/dev/null)" != "$want" ] && ! wr "$D/trusted/$id" "$want"; then
                unlock_state; log "$id: не записать trusted sha256"; return 1
            fi
            p=$(rd "$S/pending"); g=$(rd "$S/good"); pr=$(rd "$S/prev"); run=$(rd "$S/running")
            if [ "$p" = "$id" ] || [ "$g" = "$id" ] || [ "$pr" = "$id" ] || [ "$run" = "$D/bin/$id" ]; then
                unlock_state
                return 0
            fi
            if ! wr "$S/pending" "$id"; then
                unlock_state; log "$id: не записать pending"; return 1
            fi
            unlock_state
            log "$id уже в bin и sha256 совпал; возвращён в pending"
            restart_node
            return 0
        fi
    fi

    log "вижу $tag ($name, sha256 ${want%"${want#????????????}"}...), качаю"
    t=$D/tmp/$name.$$
    ( umask 022; fetch "$base/$name" "$t" ) || { log "$tag: скачивание не удалось"; rm -f "$t"; return 1; }
    got=$(sha256sum "$t" | cut -d' ' -f1)
    size=$(wc -c < "$t")
    [ "$size" -gt "$MAXSIZE" ] && { log "$tag: файл $size больше лимита"; rm -f "$t"; return 1; }
    if [ "$got" != "$want" ]; then log "$tag: sha256 не совпал (получен $got, ожидался $want)"; rm -f "$t"; return 1; fi

    chmod 755 "$t"
    ver=$(timeout 5 "$t" version 2>&1 | head -n 1)
    case "$ver" in
        *XRUST*|*Xray*) ;;
        *) log "$id: 'version' выдал '$ver', не ставлю"; wr "$D/bad/$id" "" || :; rm -f "$t"; return 1 ;;
    esac
    install_candidate "$id" "$want" "$t" || return 1
    log "$id принят ($ver, sha256 $got), стоит в pending"
    restart_node
    return 0
}

restart_node() {
    [ "$FIRST" = 1 ] && { log "первый проход: нода сама подхватит, если контейнер запущен/перезапущен"; return; }
    [ -n "${XRUST_RESTART_URL:-}" ] || { log "RESTART_URL не задан (перезапуск делает таймер/оператор)"; return; }
    if command -v curl >/dev/null 2>&1; then
        set -- -fsS --connect-timeout 20 --max-time 30 -X POST \
            -H "Authorization: Bearer ${XRUST_RESTART_TOKEN:-}" \
            -H "Content-Type: application/json" \
            --data '{"forceRestart":false}'
        case "$XRUST_RESTART_URL" in https://*) set -- --proto '=https' --tlsv1.2 "$@" ;; esac
        if curl "$@" -o /dev/null "$XRUST_RESTART_URL"; then
            log "сигнал на перезапуск через панель отправлен"
        else
            log "сигнал перезапуска не ушёл, применю позже по таймеру"
        fi
    elif timeout 30 wget -q -T 20 -O /dev/null --method=POST \
        --header="Authorization: Bearer ${XRUST_RESTART_TOKEN:-}" --header="Content-Type: application/json" \
        --body-data='{"forceRestart":false}' "$XRUST_RESTART_URL"; then
        log "сигнал на перезапуск через панель отправлен"
    else
        log "сигнал перезапуска не ушёл, применю позже по таймеру"
    fi
}

# xrust-updater.sh selftest [тег]: проверка кандидата перед применением.
# Сначала сверяет $D/bin/<id> с trusted sha256 (exec только после проверки),
# затем запускает `-test` с синтетическим конфигом, без Node/сети.
# Коды: 0 принят, 1 не принят (bad/), 2 стенд недостоверен, 3 нет кандидата.
selftest() {
    id=${1:-$(rd "$S/pending")}
    [ -n "$id" ] || id=$(rd "$S/good")
    valid_id "$id" || { echo "некорректный id кандидата"; return 3; }
    [ -f "$D/bin/$id" ] && [ ! -L "$D/bin/$id" ] && [ -x "$D/bin/$id" ] \
        || { echo "нет бинаря $id в bin/"; return 3; }
    if ! verified_bin "$id"; then
        echo "$id: sha256 не совпадает с доверенным $D/trusted/$id"
        if lock_state; then
            wr "$D/bad/$id" "" 2>/dev/null || :
            [ "$(rd "$S/pending")" = "$id" ] && rm -f "$S/pending"
            unlock_state
        fi
        return 1
    fi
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
        echo "стоковый xray не принимает тестовый конфиг, проверка $id недостоверна"; rm -f "$cfg"; return 2
    fi
    if timeout 20 "$D/bin/$id" -test -config "$cfg" > "$D/tmp/selftest.out.$$" 2>&1; then
        echo "$id: -test прошёл ($(head -n 1 "$D/tmp/selftest.out.$$"))"; rm -f "$cfg" "$D/tmp/selftest.out.$$"; return 0
    fi
    echo "$id: -test не прошёл: $(tail -n 1 "$D/tmp/selftest.out.$$" | cut -c1-200)"
    if lock_state; then
        wr "$D/bad/$id" "" || :
        [ "$(rd "$S/pending")" = "$id" ] && rm -f "$S/pending"
        unlock_state
    fi
    rm -f "$cfg" "$D/tmp/selftest.out.$$"; return 1
}

case "${1:-}" in
    selftest) selftest "${2:-}"; exit $? ;;
esac

SLEEP_PID=
trap '[ -n "$SLEEP_PID" ] && kill "$SLEEP_PID" 2>/dev/null; exit 0' TERM INT

rm -f "$S/ready"
sync_stock
last_rc=0
update_once || last_rc=$?
prune
FIRST=0
wr "$S/ready" "$(date -u +%FT%TZ)" || { log "не удалось записать state/ready"; exit 1; }
[ "${XRUST_ONCE:-0}" = 1 ] && exit 0

while :; do
    wait_sec=$EVERY
    if [ "$last_rc" != 0 ] && [ "$wait_sec" -gt 300 ]; then
        wait_sec=300
    fi
    sleep "$wait_sec" &
    SLEEP_PID=$!
    wait "$SLEEP_PID" || :
    SLEEP_PID=
    last_rc=0
    update_once || last_rc=$?
    prune
    sync_stock
done
