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
# Параметры: --dir ПУТЬ  --compose ФАЙЛ[,ФАЙЛ...]  --restart no|now|ЧЧ:ММ  --yes  --repo ВЛАДЕЛЕЦ/РЕПО
#            --pin-tag ТЕГ  --check-every СЕК  --no-schedule  --recreate (с --uninstall)  --purge (с --uninstall)
# --compose нужен, если compose-файл называется нестандартно (stack.yml) или нода собрана из нескольких файлов.
#            Для уже запущенной ноды набор файлов берётся из меток контейнера сам.

set -u
XR_VERSION=1
REPO=mironPrivet/xrust
DIR=
COMPOSE=
CAND_FILE=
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
        --compose|-f) COMPOSE=${2:-}; shift ;;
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
d = sys.argv[2]
files = [x for x in sys.argv[3].split(',') if x]
extra = os.environ.get('XD_EXTRA', '').split()

if mode == 'service':          # какой сервис compose это remnanode
    cfg = compose(d, files, extra)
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
base_cfg = compose(d, files, extra)
eff_cfg = compose(d, files + ([old] if old else []), extra)
bs, es = base_cfg['services'], eff_cfg['services']
if service not in bs:
    sys.stderr.write('в compose нет сервиса %s\n' % service); sys.exit(4)
others = [n for n in es if n not in bs and n != updater]
if others:
    sys.stderr.write('прежний override объявляет свои сервисы (%s); автоматически перенести их нельзя, '
                     'перенесите вручную в другой compose-файл и повторите\n' % ', '.join(others))
    sys.exit(5)
b, e = bs[service], es[service]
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

img = e.get('image')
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
ours() { [ -f "$1" ] && head -n 1 "$1" | grep -q 'xrust-auto:managed'; }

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
    find /opt /root /home /srv /usr/local /etc /var/lib -maxdepth 4 -type f \( -name '*.yml' -o -name '*.yaml' \) -size -512k \
        -not -name '*override*' -not -path '*/xrust-auto/*' -not -path '*/node_modules/*' -not -path '/var/lib/docker/*' \
        -not -path '*/.git/*' -not -ipath '*backup*' -not -ipath '*/.cache/*' 2>/dev/null | while read -r f; do
        is_compose_with_node "$f" && grep -Eq '^[[:space:]]*services:' "$f" 2>/dev/null && printf '%s|поиск по файлам|%s\n' "$(dirname "$f")" "$f"
    done
}

resolve_compose() { # $1 список через запятую (файлы или каталоги) -> абсолютные пути через пробел
    out=
    for f in $(printf '%s' "$1" | tr ',' ' '); do
        if [ -d "$f" ]; then g=$(first_compose "$(cd "$f" && pwd)") || die "в каталоге $f нет compose-файла со стандартным именем"; f=$g
        elif [ "${f#/}" != "$f" ]; then :
        elif [ -n "$DIR" ] && [ -f "$DIR/$f" ]; then f=$DIR/$f
        else f=$PWD/$f; fi
        [ -f "$f" ] || die "нет файла $f"
        case "$f" in *[[:space:]]*) die "пробелы в пути compose-файла не поддерживаются: $f" ;; esac
        out="$out $f"
    done
    printf '%s' "${out# }"
}

dedup_candidates() { awk -F'|' '!seen[$1]++'; }

# ---------------------------------------------------------------- выбор ноды
pick_dir() {
    if [ -n "$DIR" ] && [ -f "$DIR" ]; then COMPOSE=${COMPOSE:-$DIR}; DIR=; fi    # --dir указал на файл
    if [ -z "$DIR" ] && [ -n "$COMPOSE" ]; then
        f1=$(resolve_compose "${COMPOSE%%,*}"); DIR=$(dirname "$f1")
    fi
    if [ -n "$DIR" ]; then
        [ -d "$DIR" ] || die "каталог $DIR не существует"
        DIR=$(cd "$DIR" && pwd); return
    fi
    find_candidates 2>/dev/null | dedup_candidates > "$TMP/cands"
    n=$(wc -l < "$TMP/cands")
    if [ "$n" = 0 ]; then
        say "Автоматически remnanode не найдена."
        ask "Укажите каталог ноды или путь к её compose-файлу:" ""
        [ -n "$REPLY" ] || die "путь не указан"
        if [ -f "$REPLY" ]; then COMPOSE=$REPLY; f1=$(resolve_compose "$REPLY"); DIR=$(dirname "$f1")
        elif [ -d "$REPLY" ]; then DIR=$(cd "$REPLY" && pwd)
        else die "нет такого пути: $REPLY"; fi
        return
    fi
    if [ "$n" = 1 ]; then
        DIR=$(cut -d'|' -f1 "$TMP/cands"); CAND_FILE=$(cut -d'|' -f3 "$TMP/cands")
        say "Найдена нода: $DIR ($(cut -d'|' -f2 "$TMP/cands"))"; return
    fi
    say "Найдено несколько установок remnanode:"
    i=0; while IFS='|' read -r d src fl; do i=$((i + 1)); say "  $i) $d ($src${fl:+, $(basename "$fl")})"; done < "$TMP/cands"
    ask "Номер [1-$n]:" 1
    case "$REPLY" in ''|*[!0-9]*) die "нужен номер" ;; esac
    [ "$REPLY" -ge 1 ] && [ "$REPLY" -le "$n" ] || die "нет такого номера"
    DIR=$(sed -n "${REPLY}p" "$TMP/cands" | cut -d'|' -f1); CAND_FILE=$(sed -n "${REPLY}p" "$TMP/cands" | cut -d'|' -f3)
}

if [ "$ACTION" = find ]; then
    find_candidates 2>/dev/null | dedup_candidates | while IFS='|' read -r d src fl; do say "$d  ($src${fl:+, $(basename "$fl")})"; done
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
    SERVICE_P=${SERVICE:-}; COMPOSE_ARGS_P=${COMPOSE_ARGS:-}; OURS_P=${OURS_FILE:-}; BASEFILES_P=${BASEFILES:-}
fi

label_of() { docker inspect -f "{{index .Config.Labels \"$2\"}}" "$1" 2>/dev/null; }

# контейнер ноды (по меткам compose); пусто, если ещё не создавался
node_container() {
    docker ps -a --filter "label=com.docker.compose.project.working_dir=$DIR" --filter "label=com.docker.compose.service=$1" -q 2>/dev/null | head -n 1
}

PROJECT=
EXTRA=
cid_guess=$(docker ps -a --filter "label=com.docker.compose.project.working_dir=$DIR" -q 2>/dev/null | head -n 1)
[ -n "$cid_guess" ] && PROJECT=$(label_of "$cid_guess" com.docker.compose.project)
[ -n "$PROJECT" ] && EXTRA="-p $PROJECT"
export XD_EXTRA="$EXTRA"

# какие compose-файлы описывают ноду. Приоритет: --compose, метки запущенного контейнера, прежняя установка,
# найденный поиском файл, стандартное имя. Наши собственные файлы (override с меткой xrust-auto:managed) отбрасываются.
BASELIST=; BSRC=
if [ -n "$COMPOSE" ]; then BASELIST=$(resolve_compose "$COMPOSE"); BSRC="параметр --compose"
elif [ -n "$cid_guess" ] && [ -n "$(label_of "$cid_guess" com.docker.compose.project.config_files)" ]; then
    for f in $(label_of "$cid_guess" com.docker.compose.project.config_files | tr ',' ' '); do
        ours "$f" && continue
        [ -f "$f" ] || die "контейнер создан из $f, но этого файла больше нет; укажите наборы файлов явно: --compose ФАЙЛ[,ФАЙЛ]"
        BASELIST="$BASELIST $f"
    done
    BASELIST=${BASELIST# }; BSRC="метки запущенного контейнера"
elif [ "$installed" = 1 ] && [ -n "${BASEFILES_P:-}" ]; then BASELIST=$BASEFILES_P; BSRC="прежняя установка"
elif [ -n "$CAND_FILE" ]; then BASELIST=$CAND_FILE; BSRC="найденный файл"
else
    BASELIST=$(first_compose "$DIR") || die "в $DIR нет compose-файла со стандартным именем (docker-compose.yml, compose.yml): укажите его параметром --compose ФАЙЛ[,ФАЙЛ]"
    BSRC="стандартное имя"
fi
[ -n "$BASELIST" ] || die "не удалось определить compose-файлы ноды: укажите --compose ФАЙЛ[,ФАЙЛ]"

# обычная схема: один файл со стандартным именем (+ его стандартный override, который compose подхватывает сам)
FIRSTF=${BASELIST%% *}
stdbase=$(first_compose "$DIR" 2>/dev/null)
STD=0
if [ -n "$stdbase" ] && [ "$FIRSTF" = "$stdbase" ]; then
    STD=1
    for f in ${BASELIST#"$FIRSTF"}; do
        case "$f" in "$DIR"/docker-compose.override.y*ml|"$DIR"/compose.override.y*ml) ;; *) STD=0 ;; esac
    done
fi
[ "$STD" = 1 ] && BASELIST=$FIRSTF
BASECSV=$(printf '%s' "$BASELIST" | tr ' ' ',')

if [ "$installed" = 1 ] && [ -n "${SERVICE_P:-}" ]; then SERVICE=$SERVICE_P
else
    SERVICE=$(python3 "$TMP/helper.py" service "$DIR" "$BASECSV") || die "не нашёл в compose-файлах ($BASELIST) сервис с образом remnawave/node"
fi
UPDATER=xrust-updater

prefix=docker-compose; case "$(basename "$FIRSTF")" in compose.*) prefix=compose ;; esac
ext=yml; case "$FIRSTF" in *.yaml) ext=yaml ;; esac
OVR=
for e in yml yaml; do [ -f "$DIR/$prefix.override.$e" ] && OVR=$DIR/$prefix.override.$e; done
STD_OVR=$DIR/$prefix.override.$ext

if [ "$STD" = 0 ]; then
    OURS_FILE=$DIR/docker-compose.xrust.yml
    OLD=
    fargs=; for f in $BASELIST; do fargs="$fargs -f $f"; done
    COMPOSE_ARGS="${EXTRA:+$EXTRA }--project-directory $DIR$fargs -f $OURS_FILE"
    MODE_NOTE="нестандартный набор compose-файлов ($BASELIST, источник: $BSRC): создаю отдельный $(basename "$OURS_FILE"), он подключается явным -f"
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
# имя юнита зависит от каталога ноды: несколько нод на одном сервере не мешают друг другу
UNIT=xrust-apply-$(printf '%s' "$DIR" | cksum | cut -d' ' -f1)
unit_is_ours() { # $1 имя юнита: его ExecStart (или строка cron) указывает на НАШ xrust-apply.sh
    grep -qs "$X/xrust-apply.sh" "/etc/systemd/system/$1.service" "/etc/cron.d/$1" 2>/dev/null
}
dc() { ( cd "$DIR" && docker compose $COMPOSE_ARGS "$@" ); }

if [ "$ACTION" = status ]; then
    [ "$installed" = 1 ] || die "в $DIR xrust-auto не установлен"
    S=$X/data/state
    say "Каталог: $DIR  (сервис $SERVICE)"
    say "Режим применения: ${MODE:-?}${AT:+ в $AT}"
    for f in pending good prev running last-failure; do printf '  %-13s %s\n' "$f" "$(cat "$S/$f" 2>/dev/null || echo -)"; done
    say "  bad:          $(ls "$X/data/bad" 2>/dev/null | tr '\n' ' ')"
    say "Последние строки $X/apply.log:"; tail -n 8 "$X/apply.log" 2>/dev/null | sed 's/^/  /'
    for u in "$UNIT" xrust-apply; do unit_is_ours "$u" && { command -v systemctl >/dev/null 2>&1 && systemctl list-timers "$u.timer" --no-pager 2>/dev/null | head -n 3; break; }; done
    exit 0
fi

unschedule() {
    # без root ничего не трогаем: чужие таймеры не наши, а права всё равно не позволят
    [ "$(id -u)" = 0 ] || return 0
    for u in "$UNIT" xrust-apply; do   # xrust-apply: имя из первых версий установщика
        unit_is_ours "$u" || continue
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl disable --now "$u.timer" >/dev/null 2>&1
            rm -f "/etc/systemd/system/$u.timer" "/etc/systemd/system/$u.service"
            systemctl daemon-reload >/dev/null 2>&1
        fi
        rm -f "/etc/cron.d/$u"
    done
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
    [ "$STD" = 0 ] && COMPOSE_ARGS=$(printf '%s' "$COMPOSE_ARGS" | sed "s# -f $OURS_FILE\$##")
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
bargs=; for f in $BASELIST; do bargs="$bargs -f $f"; done
# shellcheck disable=SC2086
image=$(docker compose --project-directory "$DIR" ${EXTRA} $bargs ${OLD:+-f "$OLD"} config --format json 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin)["services"]["'"$SERVICE"'"].get("image",""))')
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
XD_MASK=0 python3 "$TMP/helper.py" gen "$DIR" "$BASECSV" "$SERVICE" "$UPDATER" "$OLD" > "$TMP/override.yml" || die "не удалось сформировать override"
{ head -n 1 "$TMP/override.yml" | grep -q 'xrust-auto:managed'; } || die "внутренняя ошибка генерации"
XD_MASK=1 python3 "$TMP/helper.py" gen "$DIR" "$BASECSV" "$SERVICE" "$UPDATER" "$OLD" > "$TMP/override.masked.yml" 2>/dev/null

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
n=0; for f in $BASELIST; do n=$((n + 1)); [ -f "$X/orig/base$n-$(basename "$f")" ] || cp -p "$f" "$X/orig/base$n-$(basename "$f")"; done
cp "$OURS_FILE" "$X/orig/last-ours.bak" 2>/dev/null

write_payloads() {
cat > "$X/xray-wrapper.sh" <<'XRUST_PAYLOAD_WRAPPER'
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
XRUST_PAYLOAD_WRAPPER
cat > "$X/xrust-updater.sh" <<'XRUST_PAYLOAD_UPDATER'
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
XRUST_PAYLOAD_UPDATER
cat > "$X/xrust-apply.sh" <<'XRUST_PAYLOAD_APPLY'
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
BASEFILES="$BASELIST"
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
# каталог состояния создаём ДО записи флага: `: > файл` в несуществующий каталог в dash завершает весь скрипт
mkdir -p "$X/data/state" "$X/data/bin" "$X/data/bad" "$X/data/stock" "$X/data/tmp" || die "не создать $X/data"
if [ -n "$cid" ] && [ "$mounted" = 0 ]; then : > "$X/data/state/recreate"
elif [ -z "$cid" ]; then rm -f "$X/data/state/recreate"; fi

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
        cat > /etc/systemd/system/$UNIT.service <<EOF
[Unit]
Description=XRUST: применить проверенное ядро и перезапустить ноду ($DIR)
After=docker.service

[Service]
Type=oneshot
ExecStart=/bin/sh $X/xrust-apply.sh
EOF
        if [ "$MODE" = now ]; then
            cat > /etc/systemd/system/$UNIT.timer <<EOF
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
            cat > /etc/systemd/system/$UNIT.timer <<EOF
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
        systemctl daemon-reload && systemctl enable --now $UNIT.timer >/dev/null 2>&1 \
            && say "systemd-таймер $UNIT.timer включён ($( [ "$MODE" = now ] && echo 'раз в минуту' || echo "ежедневно в $AT"))"
    elif [ -d /etc/cron.d ]; then
        if [ "$MODE" = now ]; then sched='* * * * *'; else sched="${AT#*:} ${AT%%:*} * * *"; fi
        printf '%s root /bin/sh %s/xrust-apply.sh >/dev/null 2>&1\n' "$sched" "$X" > /etc/cron.d/$UNIT
        say "cron-задача /etc/cron.d/$UNIT ($sched)"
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
