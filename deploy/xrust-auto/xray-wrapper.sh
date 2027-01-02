#!/bin/sh
# xray-wrapper.sh: обёртка /usr/local/bin/xray в контейнере remnanode.
# Заменяет оригинальный бинарь через read-only bind mount; rw-core в образе —
# симлинк на /usr/local/bin/xray.
#
# Цепочка запуска: pending -> good -> prev -> stock. Для каждого кандидата
# проверяются: строгий id, отсутствие bad-маркера, обычный исполняемый файл
# (не symlink) в read-only bin/ и sha256, совпадающий с read-only trusted/<id>,
# который пишет только updater. Только после этого выполняется preflight -test
# и запуск. Успешное испытание pending повышает его в good; снятие pending
# выполняется под state-lock и только если там всё ещё именно этот id, чтобы
# не потерять уже опубликованный более новый кандидат.

set -u

D=${XRUST_DIR:-/opt/xrust-auto}
PROBE_API=${XRUST_PROBE_API:-30}
PROBE_OK=${XRUST_PROBE_OK:-60}
PREFLIGHT=${XRUST_PREFLIGHT:-1}
CRASH_MAX=${XRUST_CRASH_MAX:-2}
CRASH_WINDOW=${XRUST_CRASH_WINDOW:-3600}
STOCK=$D/stock/xray
S=$D/state
TRUSTED=$D/trusted

log() { echo "[xrust-wrapper] $*" >&2; }
rd() { [ -r "$1" ] && IFS= read -r _v < "$1" && printf '%s' "$_v"; }

valid_id() {
    case "$1" in ''|.*|-*|*..*|*[!A-Za-z0-9._-]*) return 1 ;; esac
    [ "${#1}" -le 128 ]
}

wr() {
    _tmp=$1.tmp.$$
    rm -f "$_tmp"
    ( set -C; printf '%s\n' "$2" > "$_tmp" ) || { rm -f "$_tmp"; return 1; }
    mv -f "$_tmp" "$1" || { rm -f "$_tmp"; return 1; }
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

trusted_hash() {
    id=$1
    valid_id "$id" || return 1
    f=$TRUSTED/$id
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
    want=$(rd "$f")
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

usable() {
    [ -n "$1" ] && valid_id "$1" || return 1
    [ ! -e "$D/bad/$1" ] || return 1
    verified_bin "$1"
}

is_run=0
for a in "$@"; do
    case "$a" in -config|-c|run|-config=*|-c=*) is_run=1 ;; esac
done

if [ "$is_run" = 0 ]; then
    # Only a verified candidate id under our own bin/ is accepted from the
    # container-writable running marker; otherwise fall back to pending/good.
    b=
    raw=$(rd "$S/running")
    case "$raw" in
        "$D/bin/"*)
            t=${raw#"$D/bin/"}
            usable "$t" && b=$D/bin/$t
            ;;
    esac
    if [ -z "$b" ]; then
        for t in "$(rd "$S/pending")" "$(rd "$S/good")"; do
            usable "$t" && { b=$D/bin/$t; break; }
        done
    fi
    [ -n "$b" ] || b=$STOCK
    [ -x "$b" ] || { echo "xray-wrapper: нет бинаря ядра ($STOCK)" >&2; exit 127; }
    exec "$b" "$@"
fi

mkdir -p "$S" "$D/bad" 2>/dev/null || :
term=0 child= mon= RC=0 OUT=skip
trap 'term=1; [ -n "$child" ] && kill -TERM "$child" 2>/dev/null' TERM INT QUIT
trap 'rm -f "$S/running"' EXIT

api_up() {
    [ -n "${XTLS_API_SOCKET_PATH:-}" ] || return 0
    grep -q "@$XTLS_API_SOCKET_PATH\$" /proc/net/unix 2>/dev/null
}

config_ok() { timeout 20 "$STOCK" -test "$@" >/dev/null 2>&1; }

crashes() { # $1 tag: число падений в окне
    valid_id "$1" || { echo 0; return; }
    [ -r "$S/crash.$1" ] || { echo 0; return; }
    awk -v now="$(date +%s)" -v w="$CRASH_WINDOW" '$1 >= now - w { n++ } END { print n + 0 }' "$S/crash.$1"
}
note_crash() { date +%s >> "$S/crash.$1"; }

mark_bad() { # $1 tag $2 причина
    id=$1
    valid_id "$id" || return 0
    if lock_state; then
        wr "$D/bad/$id" "" || :
        wr "$S/last-failure" "$(date -u +%FT%TZ) $id: $2" || :
        [ "$(rd "$S/pending")" = "$id" ] && rm -f "$S/pending"
        [ "$(rd "$S/good")" = "$id" ] && rm -f "$S/good"
        [ "$(rd "$S/prev")" = "$id" ] && rm -f "$S/prev"
        unlock_state
    fi
    log "$id -> bad: $2"
}

# Фоновый наблюдатель за кандидатом: API-сокет, затем стабильная работа, затем
# повышение. Все изменения state/pending/good/prev — под общим state-lock.
monitor() { # $1 kind $2 tag
    t=0
    while [ "$t" -lt "$PROBE_API" ]; do
        kill -0 "$child" 2>/dev/null || exit 0
        api_up && break
        sleep 1; t=$((t + 1))
    done
    if ! api_up; then
        wr "$S/probe-fail" "" || :
        log "$2: API-сокет не открылся за ${PROBE_API}с, останавливаю"
        kill -TERM "$child" 2>/dev/null
        exit 0
    fi
    while [ "$t" -lt "$PROBE_OK" ]; do
        kill -0 "$child" 2>/dev/null || exit 0
        sleep 1; t=$((t + 1))
    done
    if [ "$1" = cand ]; then
        if lock_state; then
            old=$(rd "$S/good")
            [ -n "$old" ] && [ "$old" != "$2" ] && wr "$S/prev" "$old" && :
            if wr "$S/good" "$2"; then
                # Compare-and-clear under the lock: a newer pending must survive.
                [ "$(rd "$S/pending")" = "$2" ] && rm -f "$S/pending"
                rm -f "$S/crash.$2"
                log "$2: испытание пройдено, теперь good (prev=${old:-нет})"
            else
                log "$2: не удалось записать good; pending оставлен для повтора"
            fi
            unlock_state
        else
            log "$2: не удалось взять state-lock; повышение отложено"
        fi
    fi
    exit 0
}

# $1 kind(cand|good|prev|stock) $2 tag $3 bin, остальное — аргументы ядра.
attempt() {
    kind=$1 tag=$2 bin=$3; shift 3
    OUT=skip
    if [ "$kind" != stock ] && ! usable "$tag"; then
        log "$tag: кандидат отсутствует/bad/не прошёл проверку sha256, пропускаю"
        return
    fi
    if [ "$kind" != stock ] && [ "$PREFLIGHT" = 1 ]; then
        if ! timeout 20 "$bin" -test "$@" >"$S/preflight.err" 2>&1; then
            if config_ok "$@"; then
                mark_bad "$tag" "preflight -test: $(tail -n 1 "$S/preflight.err" | cut -c1-200)"
                return
            fi
            log "$tag: -test не прошёл и с штатным ядром, виноват конфиг, а не бинарь"
        fi
    fi
    rm -f "$S/probe-fail"
    if ! wr "$S/running" "$bin"; then
        log "$tag: не удалось записать state/running, пропускаю"
        return
    fi
    log "старт $kind $tag"
    start=$(date +%s)
    # RemnaNode 3.4.3: s6 посылает SIGKILL через 3 с. Оставляем время на очистку state/running.
    XRUST_DRAIN_TIMEOUT_SECS=${XRUST_DRAIN_TIMEOUT_SECS:-2} setpriv --pdeathsig KILL -- "$bin" "$@" &
    child=$!
    [ "$term" = 1 ] && kill -TERM "$child" 2>/dev/null
    mon=
    if [ "$kind" != stock ]; then monitor "$kind" "$tag" & mon=$!; fi
    while :; do
        wait "$child"; RC=$?
        kill -0 "$child" 2>/dev/null || break
    done
    [ -n "$mon" ] && { kill "$mon" 2>/dev/null; wait "$mon" 2>/dev/null; }
    child=
    up=$(( $(date +%s) - start ))
    if [ "$term" = 1 ]; then OUT=term; return; fi
    if [ "$kind" = stock ]; then OUT=ran; return; fi
    if [ -e "$S/probe-fail" ] || [ "$up" -lt "$PROBE_OK" ]; then
        OUT=early
        if [ "$kind" = cand ]; then
            if config_ok "$@"; then
                mark_bad "$tag" "не прошёл испытание (жил ${up}с, код $RC)"
            else
                log "$tag: упал за ${up}с, но штатное ядро тоже не принимает конфиг, бинарь не виню"
            fi
        elif config_ok "$@"; then
            note_crash "$tag"
            log "$tag: упал за ${up}с (код $RC), падений за окно: $(crashes "$tag")"
        else
            log "$tag: упал за ${up}с, но штатное ядро тоже не принимает конфиг, бинарь не виню"
        fi
    else
        OUT=ran
        note_crash "$tag"
        log "$kind $tag упал после ${up}с работы (код $RC), отдаю код наверх"
    fi
}

seen=" "
for pair in "cand:$(rd "$S/pending")" "good:$(rd "$S/good")" "prev:$(rd "$S/prev")"; do
    kind=${pair%%:*} tag=${pair#*:}
    valid_id "$tag" || continue
    case "$seen" in *" $tag "*) continue ;; esac
    seen="$seen$tag "
    usable "$tag" || continue
    if [ "$kind" != cand ] && [ "$(crashes "$tag")" -ge "$CRASH_MAX" ]; then
        mark_bad "$tag" "$CRASH_MAX падения за ${CRASH_WINDOW}с"
        continue
    fi
    attempt "$kind" "$tag" "$D/bin/$tag" "$@"
    case "$OUT" in
        term) exit "$RC" ;;
        ran) exit "$RC" ;;
    esac
done

[ -x "$STOCK" ] || { log "нет штатного ядра в $STOCK, init-контейнер не отработал?"; exit 127; }
[ "$seen" != " " ] && log "откат на штатное ядро образа"
attempt stock stock "$STOCK" "$@"
exit "$RC"
