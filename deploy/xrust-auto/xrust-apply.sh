#!/bin/sh
# xrust-apply.sh: работает НА ХОСТЕ (его запускает таймер, который ставит install.sh; можно и вручную).
# Применяет ядро из очереди: проверяет pending (`-test`) и перезапускает ноду.
#
# Почему на хосте, а не в updater: перезапуск контейнера требует docker.sock, а updater запускает скачанные
# бинари (`version`, `-test`). Пробросить в него docker.sock значило бы отдать хост любому бинарю из релиза.
#
# Порядок: есть pending -> selftest (`-test` внутри updater) -> не прошёл: ноду НЕ трогаем ->
# прошёл: `docker restart` (или `docker compose up -d`, если обёртка ещё не подключена: флаг state/recreate) ->
# ждём, пока обёртка повысит ядро до good либо откатится; итог в apply.log.
# Один и тот же pending применяется один раз (state/applied), чтобы не крутить перезапуски. Повторить: `--force`.
# Когда запускать (сразу / в HH:MM / вручную), решает install.sh через таймер; сам скрипт время не проверяет.
# Параметры берёт из policy.conf рядом (его пишет install.sh).

DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091
. "$DIR/policy.conf" || { echo "нет $DIR/policy.conf" >&2; exit 1; }
S=$DIR/data/state
LOG=$DIR/apply.log
WAIT=${XRUST_APPLY_WAIT:-240}
FORCE=0
for a in "$@"; do [ "$a" = --force ] && FORCE=1; done

log() { printf '%s %s\n' "$(date '+%F %T')" "$*" >> "$LOG"; [ -t 1 ] && printf '%s\n' "$*"; return 0; }
rd() { [ -r "$1" ] && IFS= read -r _v < "$1" && printf '%s' "$_v"; }
wr() { printf '%s\n' "$2" > "$1.tmp.$$" && mv -f "$1.tmp.$$" "$1"; }
# shellcheck disable=SC2086
dc() { ( cd "$PROJECT_DIR" && docker compose $COMPOSE_ARGS "$@" ); }
cid() { dc ps -a -q "$1" 2>/dev/null | head -n 1; }

mkdir -p "$S" 2>/dev/null
exec 9> "$S/apply.lock"
command -v flock >/dev/null 2>&1 && { flock -n 9 || exit 0; }

pending=$(rd "$S/pending")
if [ "$FORCE" = 0 ] && [ -n "$pending" ] && [ "$(rd "$S/applied")" = "$pending" ]; then pending=; fi
recreate=0; [ -e "$S/recreate" ] && recreate=1
# нечего делать: очереди нет, а пересоздание ради обёртки без готового ядра бессмысленно
[ -n "$pending" ] || { [ "$recreate" = 1 ] && [ -n "$(rd "$S/good")" ]; } || exit 0

upd=$(cid "$UPDATER_SERVICE")
[ -n "$upd" ] && [ "$(docker inspect -f '{{.State.Running}}' "$upd" 2>/dev/null)" = true ] \
    || { log "контейнер $UPDATER_SERVICE не запущен, пропускаю"; exit 0; }

if [ -n "$pending" ]; then
    out=$(docker exec "$upd" sh /xrust-updater.sh selftest "$pending" 2>&1); rc=$?
    case $rc in
        0) log "selftest: $out" ;;
        2) log "selftest неинформативен ($out), решит испытание в обёртке" ;;
        1) log "ядро $pending не прошло -test, нода не перезапускается: $out"; exit 0 ;;
        *) log "selftest не выполнился (код $rc): $out"; exit 0 ;;
    esac
fi

old_good=$(rd "$S/good")
node=$(cid "$SERVICE")
if [ "$recreate" = 1 ] || [ -z "$node" ]; then
    log "создаю/пересоздаю $SERVICE (подключение обёртки): docker compose up -d $SERVICE"
    if dc up -d "$SERVICE" >> "$LOG" 2>&1; then rm -f "$S/recreate"
    else log "docker compose up -d не удался, см. $LOG"; exit 1; fi
else
    log "перезапускаю $SERVICE для применения $pending"
    docker restart "$node" >> "$LOG" 2>&1 || { log "docker restart не удался"; exit 1; }
fi
# метка ставится только после успешного перезапуска, иначе неудачная попытка заблокировала бы повтор
[ -n "$pending" ] && wr "$S/applied" "$pending"

[ -n "$pending" ] || { log "готово (в очереди ядра не было, нода работает на good=${old_good:-штатное})"; exit 0; }
t=0
while [ "$t" -lt "$WAIT" ]; do
    sleep 5; t=$((t + 5))
    [ -e "$S/pending" ] || break
done
good=$(rd "$S/good")
if [ -e "$S/pending" ]; then
    log "через ${WAIT}с $pending всё ещё на испытании (нода, возможно, не получила конфиг от панели), good=$good"
elif [ "$good" = "$pending" ]; then
    log "готово: $pending прошло испытание и стало good (прежнее: ${old_good:-нет})"
else
    log "ВНИМАНИЕ: $pending не прошло испытание, обёртка откатилась. good=$good, причина: $(rd "$S/last-failure")"
fi
exit 0
