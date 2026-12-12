#!/bin/sh
# install.sh: установка xrust-auto (автообновление ядра XRUST с откатом) рядом с официальным compose remnanode.
# ФАЙЛ СОБИРАЕТСЯ из installer.in.sh + xray-wrapper.sh + xrust-updater.sh + xrust-apply.sh скриптом build-installer.sh.
# Править исходники, а не install.sh. Описание схемы: README.md рядом.
#
#   sh install.sh                      найти ноду, задать вопросы, установить
#   sh install.sh --find               только показать найденные установки remnanode
#   sh install.sh --dry-run            показать план и будущий override, ничего не менять
#   sh install.sh --status             состояние ядер и последние строки журнала применения
#   sh install.sh --uninstall          снять схему (override возвращается к исходному)
# Параметры: --dir ПУТЬ  --restart no|now|ЧЧ:ММ  --yes  --repo ВЛАДЕЛЕЦ/РЕПО  --pin-tag ТЕГ
#            --check-every СЕК  --no-schedule  --recreate (с --uninstall)  --purge (с --uninstall)

set -u
XR_VERSION=1
REPO=mironPrivet/xrust
DIR=
RESTART=
YES=0
DRY=0
ACTION=install
PIN=
EVERY=21600
NOSCHED=0
RECREATE=0
PURGE=0

say() { printf '%s\n' "$*"; }
warn() { printf 'ВНИМАНИЕ: %s\n' "$*" >&2; }
die() { printf 'ОШИБКА: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --dir) DIR=${2:-}; shift ;;
        --restart) RESTART=${2:-}; shift ;;
        --yes|-y) YES=1 ;;
        --dry-run) DRY=1 ;;
        --find) ACTION=find ;;
        --status) ACTION=status ;;
        --uninstall) ACTION=uninstall ;;
        --repo) REPO=${2:-}; shift ;;
        --pin-tag) PIN=${2:-}; shift ;;
        --check-every) EVERY=${2:-}; shift ;;
        --no-schedule) NOSCHED=1 ;;
        --recreate) RECREATE=1 ;;
        --purge) PURGE=1 ;;
        -h|--help) sed -n 2,14p "$0"; exit 0 ;;
        *) die "неизвестный параметр: $1 (см. --help)" ;;
    esac
    shift
done

command -v docker >/dev/null 2>&1 || die "docker не найден"
docker compose version >/dev/null 2>&1 || die "нужен docker compose v2 (плагин): 'docker compose version' не работает"
command -v python3 >/dev/null 2>&1 || die "нужен python3 (разбор конфигурации compose)"
docker info >/dev/null 2>&1 || die "docker недоступен для этого пользователя (нужен root или группа docker)"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/xrust-install.XXXXXX") || die "не создать временный каталог"
trap 'rm -rf "$TMP"' EXIT INT TERM

# ---------------------------------------------------------------- ввод с терминала
if [ -t 0 ]; then TTY=/dev/stdin; elif [ -r /dev/tty ]; then TTY=/dev/tty; else TTY=; fi
ask() { # $1 вопрос, $2 значение по умолчанию -> REPLY
    if [ "$YES" = 1 ] || [ -z "$TTY" ]; then REPLY=$2; return; fi
    printf '%s ' "$1" > /dev/stderr
    IFS= read -r REPLY < "$TTY" || REPLY=
    [ -n "$REPLY" ] || REPLY=$2
}
valid_time() { printf '%s' "$1" | grep -Eq '^([01]?[0-9]|2[0-3]):[0-5][0-9]$'; }
norm_time() { h=$(expr "${1%%:*}" + 0); printf '%02d:%s' "$h" "${1##*:}"; }

# ---------------------------------------------------------------- помощник на python
cat > "$TMP/helper.py" <<'PYEOF'
import json, os, subprocess, sys

def compose(d, files, extra):
    cmd = ['docker', 'compose'] + extra + ['--project-directory', d]
    for f in files:
        cmd += ['-f', f]
    cmd += ['config', '--format', 'json']
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        sys.stderr.write(r.stderr)
        sys.exit(3)
    return json.loads(r.stdout)

mode = sys.argv[1]
d, base = sys.argv[2], sys.argv[3]
extra = os.environ.get('XD_EXTRA', '').split()

if mode == 'service':          # какой сервис compose это remnanode
    cfg = compose(d, [base], extra)
    for name, s in cfg['services'].items():
        if 'remnawave/node' in str(s.get('image', '')) and name != 'xrust-updater':
            print(name); sys.exit(0)
    for name in cfg['services']:
        if 'remnanode' in name or name == 'node':
            print(name); sys.exit(0)
    sys.exit(4)

# mode == 'gen': сформировать override
service, updater, old = sys.argv[4], sys.argv[5], sys.argv[6]
mask = os.environ.get('XD_MASK') == '1'
base_cfg = compose(d, [base], extra)
eff_cfg = compose(d, [base] + ([old] if old else []), extra)
bs, es = base_cfg['services'], eff_cfg['services']
if service not in bs:
    sys.stderr.write('в compose нет сервиса %s\n' % service); sys.exit(4)
others = [n for n in es if n not in bs and n != updater]
if others:
    sys.stderr.write('прежний override объявляет свои сервисы (%s); автоматически перенести их нельзя, '
                     'перенесите вручную в другой compose-файл и повторите\n' % ', '.join(others))
    sys.exit(5)
b, e = bs[service], es[service]
allf = [x for x in os.environ.get('XD_ALLFILES', '').split(',') if x]
img_cfg = compose(d, allf, extra) if allf else eff_cfg
OURS = ('/usr/local/bin/xray', '/opt/xrust-auto')
carry, notes = {}, []
for k, v in e.items():
    if k == 'volumes':
        bt = {x.get('target'): x for x in b.get('volumes', [])}
        keep = []
        for x in v:
            t = x.get('target')
            if t in OURS:
                if t not in bt:
                    notes.append('прежний override монтировал %s, заменено схемой xrust-auto' % t)
                continue
            if bt.get(t) != x:
                keep.append(x)
        if keep:
            carry['volumes'] = keep
    elif k == 'depends_on':
        keep = {n: c for n, c in (v or {}).items() if n != updater and (b.get('depends_on') or {}).get(n) != c}
        if keep:
            carry['depends_on'] = keep
    elif b.get(k) == v:
        continue
    elif isinstance(v, dict) and isinstance(b.get(k), dict):
        dd = {kk: vv for kk, vv in v.items() if b[k].get(kk) != vv}
        if dd:
            carry[k] = dd
    else:
        carry[k] = v
for n in notes:
    sys.stderr.write('ЗАМЕЧАНИЕ: %s\n' % n)

def j(v):
    return json.dumps(v, ensure_ascii=False)

img = img_cfg['services'][service].get('image')
out = ['# xrust-auto:managed (создан install.sh, не править руками: повторный запуск install.sh перегенерирует файл)',
       '# Всё, что здесь не указано, берётся из основного compose-файла.',
       'services:', '  %s:' % service]
dep_other = carry.pop('depends_on', {})
vol_other = carry.pop('volumes', [])
for k, v in carry.items():
    if k == 'environment' and mask:
        v = {kk: '***' for kk in v}
    out.append('    %s: %s' % (k, j(v)))
out += ['    depends_on:', '      %s:' % updater, '        condition: service_healthy']
for n, c in dep_other.items():
    out.append('      %s: %s' % (n, j(c)))
out += ['    volumes:',
        '      - ./xrust-auto/xray-wrapper.sh:/usr/local/bin/xray:ro',
        '      - ./xrust-auto/data:/opt/xrust-auto']
for x in vol_other:
    out.append('      - %s' % j(x))
env = {'XRUST_REPO': os.environ['XD_REPO'], 'XRUST_CHECK_EVERY': os.environ['XD_EVERY']}
if os.environ.get('XD_PIN'):
    env['XRUST_PIN_TAG'] = os.environ['XD_PIN']
out += ['', '  %s:' % updater, '    image: %s' % j(img), '    restart: always', '    network_mode: host',
        '    entrypoint: ["/bin/sh", "/xrust-updater.sh"]', '    command: []',
        '    environment: %s' % j(env),
        '    volumes:',
        '      - ./xrust-auto/xrust-updater.sh:/xrust-updater.sh:ro',
        '      - ./xrust-auto/data:/opt/xrust-auto',
        '    healthcheck:',
        '      test: ["CMD", "test", "-f", "/opt/xrust-auto/state/ready"]',
        '      interval: 5s', '      timeout: 3s', '      retries: 60', '      start_period: 5s', '']
print('\n'.join(out))
PYEOF

# ---------------------------------------------------------------- поиск remnanode
is_compose_with_node() { grep -Eq 'remnawave/node|remnanode' "$1" 2>/dev/null; }

first_compose() { # $1 каталог -> путь основного compose-файла
    for n in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do
        [ -f "$1/$n" ] && { printf '%s' "$1/$n"; return 0; }
    done
    return 1
}

find_candidates() { # строки: каталог|источник
    docker ps -a --format '{{.ID}} {{.Image}} {{.Names}}' 2>/dev/null | grep -E 'remnawave/node|remnanode' | grep -v 'xrust-updater' | while read -r id _; do
        wd=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$id" 2>/dev/null)
        svc=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$id" 2>/dev/null)
        [ "$svc" = xrust-updater ] && continue
        [ -n "$wd" ] && [ -d "$wd" ] && printf '%s|docker (контейнер %s)\n' "$wd" "$id"
    done
    for d in /opt/remnanode /opt/remnawave/node /opt/remnawave-node /opt/remnawave/remnanode /opt/rw-node \
             /root/remnanode /root/remnawave-node /root/node /srv/remnanode /srv/remnawave-node \
             /usr/local/remnanode /etc/remnanode /home/*/remnanode /home/*/remnawave-node /var/lib/remnanode; do
        [ -d "$d" ] || continue
        f=$(first_compose "$d") || continue
        is_compose_with_node "$f" && printf '%s|типовой путь\n' "$d"
    done
    find /opt /root /home /srv /usr/local /etc /var/lib -maxdepth 4 \( -name 'docker-compose.y*ml' -o -name 'compose.y*ml' \) \
        -not -name '*override*' -not -path '*/xrust-auto/*' -not -path '*/node_modules/*' 2>/dev/null | while read -r f; do
        is_compose_with_node "$f" && printf '%s|поиск по файлам\n' "$(dirname "$f")"
    done
}

dedup_candidates() { awk -F'|' '!seen[$1]++'; }

# ---------------------------------------------------------------- выбор ноды
pick_dir() {
    if [ -n "$DIR" ]; then
        [ -d "$DIR" ] || die "каталог $DIR не существует"
        DIR=$(cd "$DIR" && pwd); return
    fi
    find_candidates 2>/dev/null | dedup_candidates > "$TMP/cands"
    n=$(wc -l < "$TMP/cands")
    if [ "$n" = 0 ]; then
        say "Автоматически remnanode не найдена."
        ask "Укажите каталог с docker-compose.yml ноды:" ""
        [ -n "$REPLY" ] && [ -d "$REPLY" ] || die "каталог не указан или не существует"
        DIR=$(cd "$REPLY" && pwd); return
    fi
    if [ "$n" = 1 ]; then
        DIR=$(cut -d'|' -f1 "$TMP/cands"); say "Найдена нода: $DIR ($(cut -d'|' -f2 "$TMP/cands"))"; return
    fi
    say "Найдено несколько установок remnanode:"
    i=0; while IFS='|' read -r d src; do i=$((i + 1)); say "  $i) $d ($src)"; done < "$TMP/cands"
    ask "Номер [1-$n]:" 1
    case "$REPLY" in ''|*[!0-9]*) die "нужен номер" ;; esac
    [ "$REPLY" -ge 1 ] && [ "$REPLY" -le "$n" ] || die "нет такого номера"
    DIR=$(sed -n "${REPLY}p" "$TMP/cands" | cut -d'|' -f1)
}

if [ "$ACTION" = find ]; then
    find_candidates 2>/dev/null | dedup_candidates | while IFS='|' read -r d src; do say "$d  ($src)"; done
    exit 0
fi

pick_dir
X=$DIR/xrust-auto
POL=$X/policy.conf

# ---------------------------------------------------------------- состояние установки
installed=0; [ -f "$POL" ] && installed=1
if [ "$installed" = 1 ]; then
    # shellcheck disable=SC1090
    . "$POL"
    SERVICE_P=${SERVICE:-}; COMPOSE_ARGS_P=${COMPOSE_ARGS:-}; OURS_P=${OURS_FILE:-}
fi

label_of() { docker inspect -f "{{index .Config.Labels \"$2\"}}" "$1" 2>/dev/null; }

# контейнер ноды (по меткам compose); пусто, если ещё не создавался
node_container() {
    docker ps -a --filter "label=com.docker.compose.project.working_dir=$DIR" --filter "label=com.docker.compose.service=$1" -q 2>/dev/null | head -n 1
}

BASE=$(first_compose "$DIR") || die "в $DIR нет docker-compose.yml/compose.yml"
PROJECT=
EXTRA=
cid_guess=$(docker ps -a --filter "label=com.docker.compose.project.working_dir=$DIR" -q 2>/dev/null | head -n 1)
[ -n "$cid_guess" ] && PROJECT=$(label_of "$cid_guess" com.docker.compose.project)
[ -n "$PROJECT" ] && EXTRA="-p $PROJECT"
export XD_EXTRA="$EXTRA"

if [ "$installed" = 1 ] && [ -n "${SERVICE_P:-}" ]; then SERVICE=$SERVICE_P
else
    SERVICE=$(python3 "$TMP/helper.py" service "$DIR" "$BASE") || die "не нашёл в $BASE сервис с образом remnawave/node"
fi
UPDATER=xrust-updater

# какие compose-файлы использует проект (метка config_files), чтобы понять, подхватится ли override автоматически
cfiles=
cid=$(node_container "$SERVICE")
[ -n "$cid" ] && cfiles=$(label_of "$cid" com.docker.compose.project.config_files)
prefix=docker-compose; case "$(basename "$BASE")" in compose.*) prefix=compose ;; esac
ext=yml; case "$BASE" in *.yaml) ext=yaml ;; esac
OVR=
for e in yml yaml; do [ -f "$DIR/$prefix.override.$e" ] && OVR=$DIR/$prefix.override.$e; done
STD_OVR=$DIR/$prefix.override.$ext
nonstd=0
if [ -n "$cfiles" ]; then
    for f in $(printf '%s' "$cfiles" | tr ',' ' '); do
        [ "$f" = "$BASE" ] && continue
        [ -n "$OVR" ] && [ "$f" = "$OVR" ] && continue
        case "$f" in */xrust-auto/*|"$DIR/docker-compose.xrust.yml") continue ;; esac
        nonstd=1
    done
fi

MANAGED='# xrust-auto:managed'
ours() { [ -f "$1" ] && head -n 1 "$1" | grep -q 'xrust-auto:managed'; }

if [ "$nonstd" = 1 ]; then
    OURS_FILE=$DIR/docker-compose.xrust.yml
    COMPOSE_ARGS="${EXTRA:+$EXTRA }-f $(printf '%s' "$cfiles" | sed 's/,/ -f /g') -f $OURS_FILE"
    OLD=
    export XD_ALLFILES=$(printf '%s' "$cfiles")
    MODE_NOTE="нестандартный набор compose-файлов ($cfiles): создаю отдельный $OURS_FILE, подключается явным -f"
else
    OURS_FILE=${OVR:-$STD_OVR}
    COMPOSE_ARGS=${EXTRA}
    OLD=
    if [ -n "$OVR" ] && ! ours "$OVR"; then OLD=$OVR
    elif ours "${OVR:-/nonexistent}" && [ -f "$X/orig/override.yml" ]; then OLD=$X/orig/override.yml; fi
    if [ -n "$OLD" ]; then MODE_NOTE="есть прежний override ($(basename "$OLD")): сохраню копию и перенесу из него изменения сервиса $SERVICE"
    else MODE_NOTE="override ещё нет: создаю $(basename "$OURS_FILE")"; fi
fi

# ---------------------------------------------------------------- статус и удаление
dc() { ( cd "$DIR" && docker compose $COMPOSE_ARGS "$@" ); }

if [ "$ACTION" = status ]; then
    [ "$installed" = 1 ] || die "в $DIR xrust-auto не установлен"
    S=$X/data/state
    say "Каталог: $DIR  (сервис $SERVICE)"
    say "Режим применения: ${MODE:-?}${AT:+ в $AT}"
    for f in pending good prev running last-failure; do printf '  %-13s %s\n' "$f" "$(cat "$S/$f" 2>/dev/null || echo -)"; done
    say "  bad:          $(ls "$X/data/bad" 2>/dev/null | tr '\n' ' ')"
    say "Последние строки $X/apply.log:"; tail -n 8 "$X/apply.log" 2>/dev/null | sed 's/^/  /'
    command -v systemctl >/dev/null 2>&1 && systemctl list-timers xrust-apply.timer --no-pager 2>/dev/null | head -n 3
    exit 0
fi

unschedule() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now xrust-apply.timer >/dev/null 2>&1
        rm -f /etc/systemd/system/xrust-apply.timer /etc/systemd/system/xrust-apply.service
        systemctl daemon-reload >/dev/null 2>&1
    fi
    rm -f /etc/cron.d/xrust-apply
}

if [ "$ACTION" = uninstall ]; then
    [ "$installed" = 1 ] || die "в $DIR xrust-auto не установлен"
    say "Снимаю xrust-auto в $DIR"
    [ "$DRY" = 1 ] && { say "(dry-run) остановил бы таймер, удалил $UPDATER, вернул override"; exit 0; }
    unschedule
    dc rm -sf "$UPDATER" >/dev/null 2>&1
    if [ -n "$OLD" ] && [ -f "$X/orig/override.yml" ]; then cp "$X/orig/override.yml" "$OURS_FILE"; say "override восстановлен из $X/orig/override.yml"
    elif [ -f "$OURS_FILE" ] && ours "$OURS_FILE"; then rm -f "$OURS_FILE"; say "удалён $OURS_FILE"
    elif [ -f "$X/orig/override.yml" ]; then cp "$X/orig/override.yml" "$OURS_FILE"; fi
    mounted=0; [ -n "$(node_container "$SERVICE")" ] && docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "$(node_container "$SERVICE")" | grep -q '/opt/xrust-auto' && mounted=1
    if [ "$mounted" = 1 ]; then
        if [ "$RECREATE" = 1 ]; then ans=y; else ask "Нода ещё запущена с обёрткой. Пересоздать её сейчас (перезапуск)? [y/N]" n; ans=$REPLY; fi
        case "$ans" in y|Y|д|Д) dc up -d "$SERVICE" && say "нода пересоздана" ;;
            *) say "Пересоздайте ноду сами, когда удобно: cd $DIR && docker compose ${COMPOSE_ARGS} up -d $SERVICE" ;; esac
    fi
    if [ "$PURGE" = 1 ]; then
        rm -rf "$X" 2>/dev/null
        if [ -e "$X" ]; then warn "не всё удалено в $X (файлы создал контейнер от root): запустите от root или 'sudo rm -rf $X'"
        else say "удалён $X"; fi
    else say "Данные и скрипты оставлены в $X (удалить: --purge)"; fi
    exit 0
fi

# ---------------------------------------------------------------- проверка образа
image=$(docker compose --project-directory "$DIR" ${EXTRA} -f "$BASE" ${OLD:+-f "$OLD"} config --format json 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin)["services"]["'"$SERVICE"'"].get("image",""))')
[ -n "$image" ] || die "не определил образ сервиса $SERVICE"
say "Сервис: $SERVICE, образ: $image"
if ! docker image inspect "$image" >/dev/null 2>&1; then
    warn "образа $image нет локально, нода его ещё не тянула; проверка инструментов будет выполнена после docker pull"
    [ "$DRY" = 1 ] || docker pull "$image" >/dev/null || die "docker pull $image не удался"
fi
if docker image inspect "$image" >/dev/null 2>&1; then
    miss=$(docker run --rm --network none --entrypoint sh "$image" -c 'for b in wget sha256sum timeout setpriv awk grep sed cut tr cmp find date wc head tail mv cp; do command -v $b >/dev/null 2>&1 || printf "%s " $b; done' 2>/dev/null)
    [ -z "$miss" ] || die "в образе $image нет утилит: $miss (проверено на remnawave/node 3.4.3 и 3.4.6)"
    lnk=$(docker run --rm --network none --entrypoint sh "$image" -c 'readlink /usr/local/bin/rw-core' 2>/dev/null)
    [ "$lnk" = /usr/local/bin/xray ] || die "в образе rw-core указывает на '$lnk', а не на /usr/local/bin/xray: схема подмены неприменима"
    arch=$(docker run --rm --network none --entrypoint sh "$image" -c 'uname -m' 2>/dev/null)
    say "Образ проверен (архитектура $arch, нужные утилиты есть, rw-core -> xray)"
fi

# ---------------------------------------------------------------- вопросы про перезапуск
MODE=manual; AT=
if [ -n "$RESTART" ]; then
    case "$RESTART" in
        no|manual) MODE=manual ;;
        now) MODE=now ;;
        *) valid_time "$RESTART" || die "--restart: no, now или ЧЧ:ММ (24 часа)"; MODE=time; AT=$(norm_time "$RESTART") ;;
    esac
elif [ "$YES" = 1 ] || [ -z "$TTY" ]; then
    MODE=manual
else
    ask "Перезапускать ноду автоматически, чтобы применять новое ядро? [y/N]" n
    case "$REPLY" in
        y|Y|д|Д|yes|да)
            say "Когда?"
            say "  1) сразу после установки и теста ядра"
            say "  2) в определённое время (24-часовой формат)"
            while :; do
                ask "Ваш выбор [1/2]:" ""
                case "$REPLY" in
                    1) MODE=now; break ;;
                    2) while :; do
                           ask "Время перезапуска, ЧЧ:ММ (например 04:30), часовой пояс сервера ($(date +%Z)):" ""
                           if valid_time "$REPLY"; then AT=$(norm_time "$REPLY"); MODE=time; break; fi
                           say "Неверный формат, нужно ЧЧ:ММ от 00:00 до 23:59"
                       done; break ;;
                    *) say "Введите 1 или 2" ;;
                esac
            done ;;
        *) MODE=manual ;;
    esac
fi
[ "$NOSCHED" = 1 ] && [ "$MODE" != manual ] && { warn "--no-schedule: таймер не ставлю, режим $MODE превращается в ручной запуск xrust-apply.sh"; }

# ---------------------------------------------------------------- генерация override
export XD_REPO="$REPO" XD_EVERY="$EVERY" XD_PIN="$PIN"
XD_MASK=0 python3 "$TMP/helper.py" gen "$DIR" "$BASE" "$SERVICE" "$UPDATER" "$OLD" > "$TMP/override.yml" || die "не удалось сформировать override"
{ head -n 1 "$TMP/override.yml" | grep -q 'xrust-auto:managed'; } || die "внутренняя ошибка генерации"
XD_MASK=1 python3 "$TMP/helper.py" gen "$DIR" "$BASE" "$SERVICE" "$UPDATER" "$OLD" > "$TMP/override.masked.yml" 2>/dev/null

say ""
say "План:"
say "  каталог:      $DIR"
say "  $MODE_NOTE"
say "  файлы:        $X/{xray-wrapper.sh,xrust-updater.sh,xrust-apply.sh,policy.conf,data/}"
case "$MODE" in
    now)    say "  перезапуск:   автоматически сразу после установки и теста ядра (проверка раз в минуту)" ;;
    time)   say "  перезапуск:   автоматически ежедневно в $AT (время сервера), если в очереди есть проверенное ядро" ;;
    manual) say "  перезапуск:   вручную (скрипт ничего не перезапускает сам)" ;;
esac
say "  ВАЖНО: чтобы обёртка подключилась, контейнер ноды один раз пересоздаётся (кратковременный разрыв)."
say ""
say "Будущий $(basename "$OURS_FILE"):"
sed 's/^/    | /' "$TMP/override.masked.yml"
if [ "$DRY" = 1 ]; then say ""; say "(dry-run) ничего не изменено"; exit 0; fi

if [ "$YES" != 1 ] && [ -n "$TTY" ]; then
    ask "Продолжить установку? [y/N]" n
    case "$REPLY" in y|Y|д|Д) ;; *) die "отменено" ;; esac
fi
[ -w "$DIR" ] || die "нет прав на запись в $DIR (запустите от root)"
avail=$(df -Pk "$DIR" | awk 'NR==2 {print $4}')
[ "${avail:-0}" -gt 512000 ] || die "на разделе с $DIR меньше 500 МБ свободного места"

# ---------------------------------------------------------------- установка
mkdir -p "$X/orig" "$X/data" || die "не создать $X"
if [ -n "$OLD" ] && [ "$OLD" != "$X/orig/override.yml" ]; then
    cp -p "$OLD" "$X/orig/override.yml"; say "копия прежнего override: $X/orig/override.yml"
fi
[ -f "$X/orig/$(basename "$BASE")" ] || cp -p "$BASE" "$X/orig/$(basename "$BASE")"
cp "$OURS_FILE" "$X/orig/last-ours.bak" 2>/dev/null

write_payloads() {
cat > "$X/xray-wrapper.sh" <<'XRUST_PAYLOAD_WRAPPER'
@@WRAPPER@@
XRUST_PAYLOAD_WRAPPER
cat > "$X/xrust-updater.sh" <<'XRUST_PAYLOAD_UPDATER'
@@UPDATER@@
XRUST_PAYLOAD_UPDATER
cat > "$X/xrust-apply.sh" <<'XRUST_PAYLOAD_APPLY'
@@APPLY@@
XRUST_PAYLOAD_APPLY
}
write_payloads
chmod 755 "$X/xray-wrapper.sh" "$X/xrust-updater.sh" "$X/xrust-apply.sh"

cat > "$POL" <<EOF
# создан install.sh (версия $XR_VERSION), читается xrust-apply.sh
PROJECT_DIR=$DIR
COMPOSE_ARGS="$COMPOSE_ARGS"
SERVICE=$SERVICE
UPDATER_SERVICE=$UPDATER
OURS_FILE=$OURS_FILE
MODE=$MODE
AT=$AT
EOF

cp "$TMP/override.yml" "$OURS_FILE.new" || die "не записать $OURS_FILE.new"
if [ -f "$OURS_FILE" ]; then chmod --reference="$OURS_FILE" "$OURS_FILE.new" 2>/dev/null; else chmod 644 "$OURS_FILE.new"; fi
mv -f "$OURS_FILE.new" "$OURS_FILE"
if ! dc config -q >/dev/null 2>"$TMP/cfg.err"; then
    cat "$TMP/cfg.err" >&2
    if [ -f "$X/orig/override.yml" ]; then cp "$X/orig/override.yml" "$OURS_FILE"; else rm -f "$OURS_FILE"; fi
    die "docker compose config не принял новый override, изменения откатил"
fi
say "override записан и проверен: $OURS_FILE"

# нужен ли пересоздание ноды для подключения обёртки
cid=$(node_container "$SERVICE")
mounted=0; [ -n "$cid" ] && docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "$cid" | grep -q '/opt/xrust-auto' && mounted=1
if [ -n "$cid" ] && [ "$mounted" = 0 ]; then : > "$X/data/state/recreate" 2>/dev/null || { mkdir -p "$X/data/state"; : > "$X/data/state/recreate"; }
elif [ -z "$cid" ]; then rm -f "$X/data/state/recreate"; fi
mkdir -p "$X/data/state"

# updater: только он, нода не трогается
say "Запускаю $UPDATER (скачивание и проверка ядра)..."
dc up -d "$UPDATER" >"$TMP/up.log" 2>&1 || { cat "$TMP/up.log" >&2; die "не удалось запустить $UPDATER"; }
ucid=$(dc ps -q "$UPDATER" | head -n 1)
t=0
while [ "$t" -lt 240 ]; do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$ucid" 2>/dev/null)" = healthy ] && break
    sleep 3; t=$((t + 3))
done
if [ "$(docker inspect -f '{{.State.Health.Status}}' "$ucid" 2>/dev/null)" != healthy ]; then
    warn "$UPDATER не стал healthy за 240 с: docker logs $ucid"
fi
docker logs "$ucid" 2>&1 | sed 's/^/  updater: /' | tail -n 5
S=$X/data/state
pend=$(cat "$S/pending" 2>/dev/null)
if [ -n "$pend" ]; then
    out=$(docker exec "$ucid" sh /xrust-updater.sh selftest "$pend" 2>&1); rc=$?
    say "Тест ядра $pend: $out (код $rc)"
    [ "$rc" = 1 ] && warn "ядро не принято, нода применять его не будет"
else
    say "Ядро в очередь пока не попало (GitHub недоступен или нет релиза): updater повторит проверку, см. логи."
fi

# ---------------------------------------------------------------- расписание
schedule() {
    [ "$NOSCHED" = 1 ] && return 0
    unschedule
    [ "$MODE" = manual ] && return 0
    [ "$(id -u)" = 0 ] || { warn "для таймера нужен root: расписание не поставлено, запускайте $X/xrust-apply.sh вручную"; return 0; }
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        cat > /etc/systemd/system/xrust-apply.service <<EOF
[Unit]
Description=XRUST: применить проверенное ядро и перезапустить ноду ($DIR)
After=docker.service

[Service]
Type=oneshot
ExecStart=/bin/sh $X/xrust-apply.sh
EOF
        if [ "$MODE" = now ]; then
            cat > /etc/systemd/system/xrust-apply.timer <<EOF
[Unit]
Description=XRUST: проверка очереди ядер раз в минуту

[Timer]
OnBootSec=3min
OnUnitActiveSec=60s
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
        else
            cat > /etc/systemd/system/xrust-apply.timer <<EOF
[Unit]
Description=XRUST: применение ядра ежедневно в $AT

[Timer]
OnCalendar=*-*-* $AT:00
Persistent=false
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
        fi
        systemctl daemon-reload && systemctl enable --now xrust-apply.timer >/dev/null 2>&1 \
            && say "systemd-таймер xrust-apply.timer включён ($( [ "$MODE" = now ] && echo 'раз в минуту' || echo "ежедневно в $AT"))"
    elif [ -d /etc/cron.d ]; then
        if [ "$MODE" = now ]; then sched='* * * * *'; else sched="${AT#*:} ${AT%%:*} * * *"; fi
        printf '%s root /bin/sh %s/xrust-apply.sh >/dev/null 2>&1\n' "$sched" "$X" > /etc/cron.d/xrust-apply
        say "cron-задача /etc/cron.d/xrust-apply ($sched)"
    else
        warn "нет ни systemd, ни cron.d: расписание не поставлено"
    fi
}
schedule

# ---------------------------------------------------------------- итог
say ""
case "$MODE" in
    now)
        if [ "$NOSCHED" = 1 ]; then say "Запустите: sh $X/xrust-apply.sh"
        else
            say "Применяю сейчас: тест ядра, пересоздание ноды, ожидание испытания (до 4 минут)..."
            sh "$X/xrust-apply.sh"; tail -n 4 "$X/apply.log" 2>/dev/null | sed 's/^/  apply: /'
        fi ;;
    time) say "Ядро будет применено ежедневно в $AT (время сервера), если в очереди будет проверенное ядро. Нода сейчас НЕ перезапускалась." ;;
    manual)
        say "Нода НЕ перезапущена. Чтобы применить ядро, когда вам удобно:"
        if [ -e "$S/recreate" ]; then say "  cd $DIR && docker compose ${COMPOSE_ARGS} up -d $SERVICE      # один раз: пересоздаст ноду с обёрткой"
        else say "  Restart ноды в панели Remnawave или: docker restart \$(cd $DIR && docker compose ${COMPOSE_ARGS} ps -q $SERVICE)"; fi
        say "  либо с проверкой ядра перед перезапуском: sh $X/xrust-apply.sh" ;;
esac
say ""
say "Состояние: sh install.sh --status --dir $DIR   Журнал: $X/apply.log   Снять: sh install.sh --uninstall --dir $DIR"
