#!/bin/sh
# xrust-apply.sh: применяет проверенный кандидат на хосте (ставится таймером,
# короче: ставится из install.sh, а не запускается из контейнера).
#
# Запускается от root. Всё, что лежит в data/ (bin, stock, state, bad, trusted),
# доступно контейнерам, поэтому НИ ОДИН файл блокировки, журнала, applied или
# recreate не хранится там. Host-only состояние живёт в $DIR/host (0700):
# apply.lock, apply.log, applied, recreate. Из data/ хост только читает
# pending/good как недоверенные данные: проверяет обычный файл, не symlink,
# и строгий формат id. Запись туда выполняет только updater в контейнере.
#
# Алгоритм: pending -> selftest (docker exec в updater, с проверкой sha256) ->
# перезапуск/пересоздание контейнера -> applied. Флаг recreate снимается только
# после реального изменения контейнера (id/start time), иначе выполняется
# docker restart. applied пишется только после подтверждённого перезапуска.

set -u

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1
# shellcheck disable=SC1091
. "$DIR/policy.conf" || { echo "нет $DIR/policy.conf" >&2; exit 1; }
[ -n "${PROJECT_DIR:-}" ] && [ -d "$PROJECT_DIR" ] || { echo "некорректный PROJECT_DIR в policy.conf" >&2; exit 1; }
[ -n "${SERVICE:-}" ] || { echo "не задан SERVICE в policy.conf" >&2; exit 1; }
[ -n "${UPDATER_SERVICE:-}" ] || { echo "не задан UPDATER_SERVICE в policy.conf" >&2; exit 1; }
COMPOSE_ARGS=${COMPOSE_ARGS:-}
S=$DIR/data/state
HOST=$DIR/host
WAIT=${XRUST_APPLY_WAIT:-240}
FORCE=0
for a in "$@"; do [ "$a" = --force ] && FORCE=1; done

umask 077
[ -L "$HOST" ] && { echo "host-state $HOST is a symlink" >&2; exit 1; }
mkdir -p "$HOST" || exit 1
chmod 700 "$HOST" 2>/dev/null || { echo "cannot secure $HOST" >&2; exit 1; }
[ -L "$HOST/apply.lock" ] && { echo "refusing symlink $HOST/apply.lock" >&2; exit 1; }
exec 9>>"$HOST/apply.lock" || exit 1
command -v flock >/dev/null 2>&1 && { flock -n 9 || exit 0; }

LOG=$HOST/apply.log
log() {
    printf '%s %s\n' "$(date '+%F %T')" "$*" >> "$LOG" 2>/dev/null
    [ -t 1 ] && printf '%s\n' "$*"
    return 0
}

# Only the id grammar produced by xrust-updater is accepted. No slash, dot-dot,
# whitespace, leading dot/dash, or control characters.
valid_id() {
    case "$1" in ''|.*|-*|*..*|*[!A-Za-z0-9._-]*) return 1 ;; esac
    [ "${#1}" -le 128 ]
}

# Reads a small id from a container-writable location without trusting it.
read_state_id() {
    _file=$1
    [ -f "$_file" ] && [ ! -L "$_file" ] || return 1
    _id=
    IFS= read -r _id < "$_file" || [ -n "$_id" ] || return 1
    valid_id "$_id" || return 1
    printf '%s' "$_id"
}

# Atomically writes host-only state. The temporary name is in a 0700 directory
# that is never mounted into a container, and noclobber avoids following any
# pre-existing entry. Failure is reported to the caller, never ignored.
wr_host() {
    _target=$1
    _value=$2
    _tmp="$HOST/.${_target##*/}.tmp.$$"
    rm -f "$_tmp"
    ( set -C; printf '%s\n' "$_value" > "$_tmp" ) || { rm -f "$_tmp"; return 1; }
    mv -f "$_tmp" "$_target" || { rm -f "$_tmp"; return 1; }
}

# shellcheck disable=SC2086
dc() { ( cd "$PROJECT_DIR" && docker compose $COMPOSE_ARGS "$@" ); }
cid() { dc ps -a -q "$1" 2>/dev/null | head -n 1; }
running() { [ -n "$1" ] && [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
identity() { [ -n "$1" ] && docker inspect -f '{{.Id}} {{.State.StartedAt}}' "$1" 2>/dev/null; }

pending=$(read_state_id "$S/pending" || :)
applied=$(read_state_id "$HOST/applied" || :)
recreate=0
[ -f "$HOST/recreate" ] && [ ! -L "$HOST/recreate" ] && recreate=1
if [ "$FORCE" = 0 ] && [ -n "$pending" ] && [ "$applied" = "$pending" ]; then
    log "кандидат $pending уже применялся (host/applied), пропускаю повторный перезапуск (для принудительного повтора: --force)"
    pending=
fi
good=$(read_state_id "$S/good" || :)
# Nothing queued: a fresh install may still need one recreate to attach the
# wrapper. A stale recreate is reconciled with a real restart below.
[ -n "$pending" ] || { [ "$recreate" = 1 ] && [ -n "$good" ]; } || exit 0

upd=$(cid "$UPDATER_SERVICE")
running "$upd" || { log "контейнер $UPDATER_SERVICE не запущен, пропускаю"; exit 1; }

if [ -n "$pending" ]; then
    out=$(docker exec "$upd" sh /xrust-updater.sh selftest "$pending" 2>&1); rc=$?
    case $rc in
        0) log "selftest: $out" ;;
        2) log "selftest недостоверен ($out), это не приговор бинарю" ;;
        1) log "кандидат $pending не прошёл -test, перезапуск не выполняется: $out"; exit 1 ;;
        *) log "selftest не выполнился (код $rc): $out"; exit 1 ;;
    esac
fi

old_good=$(read_state_id "$S/good" || :)
node=$(cid "$SERVICE")
restarted=0
if [ "$recreate" = 1 ] || [ -z "$node" ]; then
    before=$(identity "$node")
    log "создание/пересоздание $SERVICE (подключение обёртки): docker compose up -d $SERVICE"
    if ! dc up -d "$SERVICE" >> "$LOG" 2>&1; then
        log "docker compose up -d не удался, см. $LOG"
        exit 1
    fi
    node=$(cid "$SERVICE")
    after=$(identity "$node")
    if running "$node" && [ -n "$after" ] && [ "$after" != "$before" ]; then
        restarted=1
    else
        # The compose project may already have been recreated by the operator;
        # `up -d` is then a no-op. Do not claim the candidate was applied: do a
        # real restart so the wrapper picks it up and startedAt changes.
        log "compose up не изменил контейнер $SERVICE (уже актуален?), выполняю docker restart"
        before_restart=$(identity "$node")
        if [ -n "$node" ] && docker restart "$node" >> "$LOG" 2>&1 \
            && running "$node" && [ -n "$(identity "$node")" ] \
            && [ "$(identity "$node")" != "$before_restart" ]; then
            restarted=1
        fi
    fi
    if [ "$restarted" = 1 ]; then
        if ! rm -f "$HOST/recreate"; then
            log "не удалось снять $HOST/recreate после перезапуска $SERVICE"
            exit 1
        fi
    fi
else
    before=$(identity "$node")
    log "перезапускаю $SERVICE для применения $pending"
    if ! docker restart "$node" >> "$LOG" 2>&1; then
        log "docker restart не удался"
        exit 1
    fi
    after=$(identity "$node")
    if running "$node" && [ -n "$before" ] && [ -n "$after" ] && [ "$after" != "$before" ]; then
        restarted=1
    fi
fi
if [ "$restarted" != 1 ]; then
    log "перезапуск $SERVICE не подтверждён (контейнер не изменился или не running); applied не записан"
    exit 1
fi

if [ -n "$pending" ]; then
    if ! wr_host "$HOST/applied" "$pending"; then
        log "не удалось атомарно записать $HOST/applied для $pending"
        exit 1
    fi
fi

if [ -z "$pending" ]; then
    log "готово (в очереди ничего не было; контейнер перезапущен, good=${old_good:-нет})"
    exit 0
fi
t=0
while [ "$t" -lt "$WAIT" ]; do
    sleep 5; t=$((t + 5))
    [ "$(read_state_id "$S/pending" || :)" = "$pending" ] || break
done
cur_pending=$(read_state_id "$S/pending" || :)
good=$(read_state_id "$S/good" || :)
if [ "$cur_pending" = "$pending" ]; then
    log "через ${WAIT}с $pending всё ещё не снят с испытания (ещё работает, завис, или конфиг не принят), good=${good:-нет}"
elif [ "$good" = "$pending" ]; then
    log "готово: $pending прошёл испытание и стал good (прежний: ${old_good:-нет})"
    exit 0
else
    # last-failure is container-writable; do not copy its text into the host log.
    log "кандидат $pending снят с испытания без успеха, проверьте причину в state/last-failure. good=${good:-нет}"
fi
exit 1
