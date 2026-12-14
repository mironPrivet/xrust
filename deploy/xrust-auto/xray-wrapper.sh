#!/bin/sh
# xray-wrapper.sh: монтируется поверх /usr/local/bin/xray в контейнере remnanode
# (rw-core в образе - симлинк на него). POSIX sh (dash из образа).
#
# Почему фоллбек здесь, а не в s6: Remnawave Node запускает ядро через `s6-svc -o` (однократно),
# упавшее ядро s6 САМ не поднимает, а Node при старте сверяет pid процесса. Для s6 и Node обёртка
# остаётся ОДНИМ непрерывным процессом, внутри неё ядра сменяют друг друга по цепочке:
#   pending (свежескачанный, на испытании) -> good (проверенный) -> prev (прошлый good) -> stock (ядро из образа)
#
# Испытание pending: preflight `-test` на реальном конфиге ноды, затем API-сокет Remnawave должен
# открыться за XRUST_PROBE_API с и ядро проработать XRUST_PROBE_OK с. Прошло: pending -> good,
# прежний good -> prev. Не прошло: бинарь уходит в bad/, стартует следующий в цепочке.
# Рантайм-краши good/prev считаются; XRUST_CRASH_MAX падений за XRUST_CRASH_WINDOW с = бинарь bad.
# Падение ядра ПОСЛЕ испытания обёртка сама не лечит (конфиг мог потерять пользователей, добавленных
# через API): код выхода отдаётся наверх, как у штатного ядра, дальше рестарт делает панель.
#
# Вызовы без -config (`version` и т.п.) идут в бинарь, который запущен сейчас или запустится первым.

D=${XRUST_DIR:-/opt/xrust-auto}
PROBE_API=${XRUST_PROBE_API:-30}
PROBE_OK=${XRUST_PROBE_OK:-60}
PREFLIGHT=${XRUST_PREFLIGHT:-1}
CRASH_MAX=${XRUST_CRASH_MAX:-2}
CRASH_WINDOW=${XRUST_CRASH_WINDOW:-3600}
STOCK=$D/stock/xray
S=$D/state

log() { echo "[xrust-wrapper] $*" >&2; }
rd() { [ -r "$1" ] && IFS= read -r _v < "$1" && printf '%s' "$_v"; }
wr() { printf '%s\n' "$2" > "$1.tmp.$$" && mv -f "$1.tmp.$$" "$1"; }
binp() { [ -n "$1" ] && [ -x "$D/bin/$1" ] && printf '%s' "$D/bin/$1"; }
usable() { [ -n "$1" ] && [ ! -e "$D/bad/$1" ] && [ -x "$D/bin/$1" ]; }

is_run=0
for a in "$@"; do
    case "$a" in -config|-c|run|-config=*|-c=*) is_run=1 ;; esac
done

if [ "$is_run" = 0 ]; then
    b=$(rd "$S/running")
    if [ ! -x "$b" ]; then
        for t in "$(rd "$S/pending")" "$(rd "$S/good")"; do
            usable "$t" && { b=$D/bin/$t; break; }
        done
    fi
    [ -x "$b" ] || b=$STOCK
    [ -x "$b" ] || { echo "xray-wrapper: нет бинаря ядра ($STOCK)" >&2; exit 127; }
    exec "$b" "$@"
fi

mkdir -p "$S" "$D/bad" 2>/dev/null
term=0 child= mon= RC=0 OUT=
trap 'term=1; [ -n "$child" ] && kill -TERM "$child" 2>/dev/null' TERM INT QUIT
trap 'rm -f "$S/running"' EXIT

api_up() {
    [ -n "${XTLS_API_SOCKET_PATH:-}" ] || return 0
    grep -q "@$XTLS_API_SOCKET_PATH\$" /proc/net/unix 2>/dev/null
}

config_ok() { timeout 20 "$STOCK" -test "$@" >/dev/null 2>&1; }

crashes() { # $1 tag: число падений в окне
    [ -r "$S/crash.$1" ] || { echo 0; return; }
    awk -v now="$(date +%s)" -v w="$CRASH_WINDOW" '$1 >= now - w { n++ } END { print n + 0 }' "$S/crash.$1"
}
note_crash() { date +%s >> "$S/crash.$1"; }

mark_bad() { # $1 tag $2 причина
    : > "$D/bad/$1"
    wr "$S/last-failure" "$(date -u +%FT%TZ) $1: $2"
    [ "$(rd "$S/pending")" = "$1" ] && rm -f "$S/pending"
    [ "$(rd "$S/good")" = "$1" ] && rm -f "$S/good"
    [ "$(rd "$S/prev")" = "$1" ] && rm -f "$S/prev"
    log "$1 -> bad: $2"
}

# фоновый наблюдатель за кандидатом: API-сокет, затем стабильная работа, затем повышение
monitor() { # $1 kind $2 tag
    t=0
    while [ "$t" -lt "$PROBE_API" ]; do
        kill -0 "$child" 2>/dev/null || exit 0
        api_up && break
        sleep 1; t=$((t + 1))
    done
    if ! api_up; then
        : > "$S/probe-fail"
        log "$2: API-сокет не открылся за ${PROBE_API}с, останавливаю"
        kill -TERM "$child" 2>/dev/null
        exit 0
    fi
    while [ "$t" -lt "$PROBE_OK" ]; do
        kill -0 "$child" 2>/dev/null || exit 0
        sleep 1; t=$((t + 1))
    done
    if [ "$1" = cand ]; then
        old=$(rd "$S/good")
        [ -n "$old" ] && [ "$old" != "$2" ] && wr "$S/prev" "$old"
        wr "$S/good" "$2"
        rm -f "$S/pending" "$S/crash.$2"
        log "$2: испытание пройдено, теперь good (prev=${old:-нет})"
    fi
    exit 0
}

# $1 kind(cand|good|prev|stock) $2 tag $3 bin, остальное - аргументы ядра. Итог: OUT=term|early|ran|skip, RC
attempt() {
    kind=$1 tag=$2 bin=$3; shift 3
    OUT=skip
    if [ "$kind" != stock ] && [ "$PREFLIGHT" = 1 ]; then
        if ! timeout 20 "$bin" -test "$@" >"$S/preflight.err" 2>&1; then
            if config_ok "$@"; then
                mark_bad "$tag" "preflight -test: $(tail -n 1 "$S/preflight.err" | cut -c1-200)"
                return
            fi
            log "$tag: -test не прошёл и у штатного ядра, виноват конфиг, а не бинарь"
        fi
    fi
    rm -f "$S/probe-fail"
    wr "$S/running" "$bin"
    log "старт $kind $tag"
    start=$(date +%s)
    setpriv --pdeathsig KILL -- "$bin" "$@" &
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
    case "$seen" in *" $tag "*) continue ;; esac
    [ -n "$tag" ] && seen="$seen$tag "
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
