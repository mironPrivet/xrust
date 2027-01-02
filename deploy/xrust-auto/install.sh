#!/bin/sh
# install.sh: установка xrust-auto (автообновление ядра XRUST с откатом) рядом с официальным compose remnanode.
# ФАЙЛ СОБИРАЕТСЯ из installer.in.sh + xray-wrapper.sh + xrust-updater.sh + xrust-apply.sh скриптом build-installer.sh.
# Править исходники, а не install.sh. Описание схемы: README.md рядом.
#
#   sh install.sh                      найти ноду, задать вопросы, установить
#   sh install.sh --no-auto-update     установить ядро XRUST один раз, без автообновления
#   sh install.sh --enable-auto-update включить автообновление на уже установленной ноде
#   sh install.sh --disable-auto-update отключить автообновление (оставить установленное ядро)
#   sh install.sh --find               только показать найденные установки remnanode
#   sh install.sh --dry-run            показать план и будущий override, ничего не менять
#   sh install.sh --status             состояние ядер и последние строки журнала применения
#   sh install.sh --uninstall          снять схему (override возвращается к исходному)
# Параметры: --dir ПУТЬ  --compose ФАЙЛ[,ФАЙЛ...]  --restart no|now|ЧЧ:ММ  --yes  --repo ВЛАДЕЛЕЦ/РЕПО
#            --pin-tag ТЕГ  --pin-sha256 ХЕШ  --check-every СЕК  --no-schedule
#            --no-auto-update | --disable-auto-update | --enable-auto-update
#            --recreate (с --uninstall)  --purge (с --uninstall)
# --compose нужен, если compose-файл называется нестандартно (stack.yml) или нода собрана из нескольких файлов.
#            Для уже запущенной ноды набор файлов берётся из меток контейнера сам.

set -u
XR_VERSION=2
REPO=xrustnet/xrust
REPO_SET=0
DIR=
COMPOSE=
CAND_FILE=
RESTART=
YES=0
DRY=0
ACTION=install
PIN=
PIN_SHA=
EVERY=21600
NOSCHED=0
RECREATE=0
PURGE=0
AUTO_UPDATE=1
AUTO_UPDATE_SET=0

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
        --repo) REPO=${2:-}; REPO_SET=1; shift ;;
        --pin-tag) PIN=${2:-}; shift ;;
        --pin-sha256) PIN_SHA=${2:-}; shift ;;
        --check-every) EVERY=${2:-}; shift ;;
        --no-schedule) NOSCHED=1 ;;
        --no-auto-update|--disable-auto-update) AUTO_UPDATE=0; AUTO_UPDATE_SET=1 ;;
        --auto-update|--enable-auto-update) AUTO_UPDATE=1; AUTO_UPDATE_SET=1 ;;
        --recreate) RECREATE=1 ;;
        --purge) PURGE=1 ;;
        -h|--help) sed -n 2,19p "$0"; exit 0 ;;
        *) die "неизвестный параметр: $1 (см. --help)" ;;
    esac
    shift
done

valid_repo() {
    case "$1" in
        *..*|*/*/*|*[!A-Za-z0-9_./-]*) return 1 ;;
        */*)
            _o=${1%%/*}; _n=${1#*/}
            [ -n "$_o" ] && [ -n "$_n" ] ;;
        *) return 1 ;;
    esac
}
valid_tag() {
    case "$1" in ''|.*|-*|*..*|*[!A-Za-z0-9._-]*) return 1 ;; esac
    [ "${#1}" -le 128 ]
}
valid_safe_path() {
    case "$1" in *[\;\|\&\$\`\(\)\<\>\"\'\ \\]*) return 1 ;; esac
    case "$1" in *'
'*) return 1 ;; esac
    return 0
}
migrate_repo() {
    if [ "$REPO" = "mironPrivet/xrust" ]; then
        warn "репозиторий mironPrivet/xrust устарел; автоматически переключаю на xrustnet/xrust"
        REPO=xrustnet/xrust
    fi
}

migrate_repo
valid_repo "$REPO" || die "--repo: ожидается ВЛАДЕЛЕЦ/РЕПО из [A-Za-z0-9_.-], получено: '$REPO'"
if [ -n "$PIN" ]; then
    valid_tag "$PIN" || die "--pin-tag: некорректный тег '$PIN'"
fi
case "$EVERY" in
    ''|*[!0-9]*) die "--check-every: ожидается целое число секунд (60..604800), получено: '$EVERY'" ;;
esac
[ "$EVERY" -ge 60 ] && [ "$EVERY" -le 604800 ] || die "--check-every: допустимый диапазон 60..604800 секунд, получено: '$EVERY'"
if [ -n "$DIR" ]; then
    valid_safe_path "$DIR" || die "--dir: недопустимые символы в пути '$DIR'"
fi
if [ -n "$COMPOSE" ]; then
    valid_safe_path "$COMPOSE" || die "--compose: недопустимые символы в '$COMPOSE'"
fi
if [ -n "$RESTART" ]; then
    case "$RESTART" in
        no|manual|now) ;;
        *) printf '%s' "$RESTART" | grep -Eq '^([01]?[0-9]|2[0-3]):[0-5][0-9]$' \
            || die "--restart: ожидается no, manual, now или ЧЧ:ММ (24 часа), получено: '$RESTART'" ;;
    esac
fi
if [ -n "$PIN_SHA" ]; then
    PIN_SHA=$(printf '%s' "$PIN_SHA" | tr 'A-F' 'a-f')
    case "$PIN_SHA" in *[!0-9a-f]*|'') die "--pin-sha256: нужен sha256 из 64 hex-символов" ;; esac
    [ "${#PIN_SHA}" = 64 ] || die "--pin-sha256: нужен sha256 из 64 hex-символов"
fi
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
auto_update = os.environ.get('XD_AUTO_UPDATE', '1') == '1'
dep_cond = 'service_healthy' if auto_update else 'service_completed_successfully'
out += ['    depends_on:', '      %s:' % updater, '        condition: %s' % dep_cond]
for n, c in dep_other.items():
    out.append('      %s: %s' % (n, j(c)))
# The node gets only the data it needs, with executables/checksums read-only.
# The updater owns the full data directory and the host-only state is never
# mounted into either container.
out += ['    volumes:',
        '      - ./xrust-auto/xray-wrapper.sh:/usr/local/bin/xray:ro',
        '      - ./xrust-auto/data/bin:/opt/xrust-auto/bin:ro',
        '      - ./xrust-auto/data/stock:/opt/xrust-auto/stock:ro',
        '      - ./xrust-auto/data/trusted:/opt/xrust-auto/trusted:ro',
        '      - ./xrust-auto/data/state:/opt/xrust-auto/state',
        '      - ./xrust-auto/data/bad:/opt/xrust-auto/bad']
for x in vol_other:
    out.append('      - %s' % j(x))
env = {'XRUST_REPO': os.environ['XD_REPO'], 'XRUST_CHECK_EVERY': os.environ['XD_EVERY']}
if not auto_update:
    env['XRUST_ONCE'] = '1'
if os.environ.get('XD_PIN'):
    env['XRUST_PIN_TAG'] = os.environ['XD_PIN']
if os.environ.get('XD_PIN_SHA'):
    env['XRUST_PIN_SHA256'] = os.environ['XD_PIN_SHA']
out += ['', '  %s:' % updater, '    image: %s' % j(img),
        '    restart: %s' % ('always' if auto_update else '"no"'), '    network_mode: host',
        '    entrypoint: ["/bin/sh", "/xrust-updater.sh"]', '    command: []',
        '    environment: %s' % j(env),
        '    volumes:',
        '      - ./xrust-auto/xrust-updater.sh:/xrust-updater.sh:ro',
        '      - ./xrust-auto/data:/opt/xrust-auto']
if auto_update:
    out += ['    healthcheck:',
            '      test: ["CMD", "test", "-f", "/opt/xrust-auto/state/ready"]',
            '      interval: 5s', '      timeout: 3s', '      retries: 60', '      start_period: 5s']
out.append('')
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
REPO_P=; AUTO_UPDATE_P=
if [ "$installed" = 1 ]; then
    # shellcheck disable=SC1090
    . "$POL"
    SERVICE_P=${SERVICE:-}; COMPOSE_ARGS_P=${COMPOSE_ARGS:-}; OURS_P=${OURS_FILE:-}; BASEFILES_P=${BASEFILES:-}
    REPO_P=${REPO_CONF:-}; AUTO_UPDATE_P=${AUTO_UPDATE_CONF:-}
    if [ "$REPO_SET" = 0 ] && [ -n "$REPO_P" ]; then
        REPO=$REPO_P
        migrate_repo
        valid_repo "$REPO" || REPO=xrustnet/xrust
    fi
    if [ "$AUTO_UPDATE_SET" = 0 ] && [ -n "$AUTO_UPDATE_P" ]; then
        case "$AUTO_UPDATE_P" in 0|1) AUTO_UPDATE=$AUTO_UPDATE_P ;; esac
    fi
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
    grep -Fqs "$X/xrust-apply.sh" "/etc/systemd/system/$1.service" "/etc/cron.d/$1" 2>/dev/null
}
dc() { ( cd "$DIR" && docker compose $COMPOSE_ARGS "$@" ); }

if [ "$ACTION" = status ]; then
    [ "$installed" = 1 ] || die "в $DIR xrust-auto не установлен"
    S=$X/data/state
    H=$X/host
    say "Каталог: $DIR  (сервис $SERVICE)"
    say "Репозиторий: ${REPO}"
    if [ "${AUTO_UPDATE}" = 1 ]; then
        say "Автообновление: включено (проверка каждые ${EVERY}с)"
    else
        say "Автообновление: отключено (только установка; включить: sh install.sh --enable-auto-update --dir $DIR)"
    fi
    say "Режим применения: ${MODE:-?}${AT:+ в $AT}"
    for f in pending good prev running last-failure; do
        v=-
        if [ -f "$S/$f" ] && [ ! -L "$S/$f" ]; then IFS= read -r v < "$S/$f" || :; fi
        [ -n "$v" ] || v=-
        printf '  %-13s %s\n' "$f" "$v"
    done
    printf '  %-13s %s\n' applied "$(cat "$H/applied" 2>/dev/null || echo -)"
    say "  bad:          $(ls "$X/data/bad" 2>/dev/null | tr '\n' ' ')"
    say "Последние строки $H/apply.log:"; tail -n 8 "$H/apply.log" 2>/dev/null | sed 's/^/  /'
    for u in "$UNIT" xrust-apply; do unit_is_ours "$u" && { command -v systemctl >/dev/null 2>&1 && systemctl list-timers "$u.timer" --no-pager 2>/dev/null | head -n 3; break; }; done
    exit 0
fi

unschedule() {
    for u in "$UNIT" xrust-apply; do   # xrust-apply: имя из первых версий установщика
        unit_is_ours "$u" || continue
        [ "$(id -u)" = 0 ] || die "для отключения расписания $u нужен root"
        if grep -Fqs "$X/xrust-apply.sh" "/etc/systemd/system/$u.service"; then
            systemctl disable --now "$u.timer" || die "не отключить $u.timer"
            rm -f "/etc/systemd/system/$u.timer" "/etc/systemd/system/$u.service" || die "не удалить $u"
            systemctl daemon-reload || die "не перечитать юниты systemd"
        fi
        if grep -Fqs "$X/xrust-apply.sh" "/etc/cron.d/$u"; then
            rm -f "/etc/cron.d/$u" || die "не удалить расписание $u"
        fi
    done
}

# Include stopped containers: a later restart still needs their bind mounts.
check_mounts() {
    mounted=0
    ids=$(docker ps -aq --filter "label=com.docker.compose.project.working_dir=$DIR") || die "не получить список контейнеров, оставляю $X"
    for id in $ids; do
        mounts=$(docker inspect -f '{{range .Mounts}}{{.Source}} {{.Destination}} {{end}}' "$id") || die "не проверить тома $id, оставляю $X"
        case " $mounts " in *" $X/"*|*" $X "*|*" /opt/xrust-auto/"*|*" /opt/xrust-auto "*) mounted=1 ;; esac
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
    check_mounts
    if [ "$mounted" = 1 ]; then
        if [ "$RECREATE" = 1 ]; then ans=y; else ask "Нода ещё запущена с обёрткой. Пересоздать её сейчас (перезапуск)? [y/N]" n; ans=$REPLY; fi
        case "$ans" in y|Y|д|Д) dc up -d "$SERVICE" || die "не удалось пересоздать ноду, оставляю $X"
                check_mounts; say "нода пересоздана" ;;
            *) say "Пересоздайте ноду сами, когда удобно: cd $DIR && docker compose ${COMPOSE_ARGS} up -d $SERVICE" ;; esac
    fi
    if [ "$PURGE" = 1 ]; then
        [ "$mounted" = 0 ] || die "контейнер всё ещё использует $X; повторите --uninstall --purge после пересоздания"
        # A bind source can also be used outside this Compose project.
        ids=$(docker ps -aq --no-trunc) || die "не проверить все контейнеры, оставляю $X"
        for id in $ids; do
            sources=$(docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$id") || die "не проверить тома $id, оставляю $X"
            case " $sources " in *" $X/"*|*" $X "*) die "контейнер $id использует $X" ;; esac
        done
        rm -rf "$X" 2>/dev/null
        if [ -e "$X" ]; then die "не всё удалено в $X (файлы создал контейнер от root): запустите от root или 'sudo rm -rf $X'"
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
    miss=$(docker run --rm --network none --entrypoint sh "$image" -c 'for b in wget sha256sum timeout setpriv awk grep sed cut tr cmp find date wc head tail mv cp flock openssl; do command -v $b >/dev/null 2>&1 || printf "%s " $b; done' 2>/dev/null)
    [ -z "$miss" ] || die "в образе $image нет утилит: $miss (проверено на remnawave/node 3.4.3 и 3.4.6)"
    lnk=$(docker run --rm --network none --entrypoint sh "$image" -c 'readlink /usr/local/bin/rw-core' 2>/dev/null)
    [ "$lnk" = /usr/local/bin/xray ] || die "в образе rw-core указывает на '$lnk', а не на /usr/local/bin/xray: схема подмены неприменима"
    arch=$(docker run --rm --network none --entrypoint sh "$image" -c 'uname -m' 2>/dev/null)
    say "Образ проверен (архитектура $arch, нужные утилиты есть, rw-core -> xray)"
fi

# ---------------------------------------------------------------- вопросы про автообновление и перезапуск
if [ "$AUTO_UPDATE_SET" = 0 ] && [ "$YES" != 1 ] && [ -n "$TTY" ]; then
    if [ "$AUTO_UPDATE" = 1 ]; then _au_def=y; _au_hint="[Y/n]"; else _au_def=n; _au_hint="[y/N]"; fi
    ask "Включить автоматическое обновление ядра XRUST? $_au_hint" "$_au_def"
    case "$REPLY" in
        y|Y|д|Д|yes|да) AUTO_UPDATE=1 ;;
        *) AUTO_UPDATE=0 ;;
    esac
fi

MODE=manual; AT=
if [ "$AUTO_UPDATE" = 0 ]; then
    if [ -n "$RESTART" ]; then
        case "$RESTART" in
            no|manual) MODE=manual ;;
            now) MODE=now ;;
            *) warn "--no-auto-update: расписание --restart $RESTART отключено, использую manual"; MODE=manual ;;
        esac
    fi
elif [ -n "$RESTART" ]; then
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
if [ "$NOSCHED" = 1 ] && [ "$MODE" != manual ]; then
    warn "--no-schedule: таймер не ставлю, режим $MODE превращается в ручной запуск xrust-apply.sh"
    MODE=manual; AT=
fi

# ---------------------------------------------------------------- генерация override
export XD_REPO="$REPO" XD_EVERY="$EVERY" XD_PIN="$PIN" XD_PIN_SHA="$PIN_SHA" XD_AUTO_UPDATE="$AUTO_UPDATE"
XD_MASK=0 python3 "$TMP/helper.py" gen "$DIR" "$BASECSV" "$SERVICE" "$UPDATER" "$OLD" > "$TMP/override.yml" || die "не удалось сформировать override"
{ head -n 1 "$TMP/override.yml" | grep -q 'xrust-auto:managed'; } || die "внутренняя ошибка генерации"
XD_MASK=1 python3 "$TMP/helper.py" gen "$DIR" "$BASECSV" "$SERVICE" "$UPDATER" "$OLD" > "$TMP/override.masked.yml" 2>/dev/null

say ""
say "План:"
say "  каталог:      $DIR"
say "  репозиторий:  $REPO"
if [ "$AUTO_UPDATE" = 1 ]; then
    say "  автообновл.:  включено (проверка каждые ${EVERY}с)"
else
    say "  автообновл.:  отключено (однократная установка ядра; включить позже: --enable-auto-update)"
fi
say "  $MODE_NOTE"
say "  файлы:        $X/{xray-wrapper.sh,xrust-updater.sh,xrust-apply.sh,policy.conf,data/}"
case "$MODE" in
    now)    say "  перезапуск:   автоматически сразу после установки и теста ядра$([ "$AUTO_UPDATE" = 1 ] && printf ' (проверка раз в минуту)')" ;;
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
[ -L "$X/host" ] && die "$X/host не должен быть symlink"
mkdir -p "$X/orig" "$X/data" || die "не создать $X"
(umask 077; mkdir -p "$X/host") || die "не создать host-only каталог $X/host"
chmod 700 "$X/host" || die "не выставить права 0700 на $X/host"
if [ -n "$OLD" ] && [ "$OLD" != "$X/orig/override.yml" ]; then
    cp -p "$OLD" "$X/orig/override.yml"; say "копия прежнего override: $X/orig/override.yml"
fi
n=0; for f in $BASELIST; do n=$((n + 1)); [ -f "$X/orig/base$n-$(basename "$f")" ] || cp -p "$f" "$X/orig/base$n-$(basename "$f")"; done
cp "$OURS_FILE" "$X/orig/last-ours.bak" 2>/dev/null

write_payloads() {
cat > "$X/xray-wrapper.sh" <<'XRUST_PAYLOAD_WRAPPER'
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
XRUST_PAYLOAD_WRAPPER
cat > "$X/xrust-updater.sh" <<'XRUST_PAYLOAD_UPDATER'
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
XRUST_PAYLOAD_UPDATER
cat > "$X/xrust-apply.sh" <<'XRUST_PAYLOAD_APPLY'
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
XRUST_PAYLOAD_APPLY
}
write_payloads
chmod 755 "$X/xray-wrapper.sh" "$X/xrust-updater.sh" "$X/xrust-apply.sh"

(umask 022; cat > "$POL.tmp.$$" <<EOF
# создан install.sh (версия $XR_VERSION), читается xrust-apply.sh
PROJECT_DIR=$DIR
COMPOSE_ARGS="$COMPOSE_ARGS"
SERVICE=$SERVICE
UPDATER_SERVICE=$UPDATER
OURS_FILE=$OURS_FILE
BASEFILES="$BASELIST"
REPO_CONF=$REPO
AUTO_UPDATE_CONF=$AUTO_UPDATE
MODE=$MODE
AT=$AT
EOF
) && mv -f "$POL.tmp.$$" "$POL" || { rm -f "$POL.tmp.$$"; die "не записать $POL"; }

cp "$TMP/override.yml" "$OURS_FILE.new" || die "не записать $OURS_FILE.new"
if [ -f "$OURS_FILE" ]; then chmod --reference="$OURS_FILE" "$OURS_FILE.new" 2>/dev/null; else chmod 644 "$OURS_FILE.new"; fi
mv -f "$OURS_FILE.new" "$OURS_FILE"
if ! dc config -q >/dev/null 2>"$TMP/cfg.err"; then
    cat "$TMP/cfg.err" >&2
    if [ -f "$X/orig/override.yml" ]; then cp "$X/orig/override.yml" "$OURS_FILE"; else rm -f "$OURS_FILE"; fi
    die "docker compose config не принял новый override, изменения откатил"
fi
say "override записан и проверен: $OURS_FILE"

# Нужно ли пересоздание ноды: old override монтировал весь data/, новая схема
# монтирует data/trusted read-only и data/bin/stock read-only. Считаем обёртку
# подключённой только если видны все новые точки монтирования.
cid=$(node_container "$SERVICE")
mounted=0
if [ -n "$cid" ]; then
    dests=$(docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "$cid" 2>/dev/null)
    case " $dests " in
        *" /opt/xrust-auto/trusted "*" /opt/xrust-auto/bin "*" /opt/xrust-auto/stock "*) mounted=1 ;;
    esac
fi
# Каталоги данных создаём до запуска updater и до записи host-флага.
mkdir -p "$X/data/state" "$X/data/bin" "$X/data/bad" "$X/data/stock" "$X/data/trusted" "$X/data/tmp" || die "не создать $X/data"
# Убираем legacy-маркеры из container-writable state: авторитетный applied и
# recreate теперь только в host-only $X/host.
rm -f "$X/data/state/recreate" "$X/data/state/applied" "$X/data/state/apply.lock" 2>/dev/null
if [ -n "$cid" ] && [ "$mounted" = 0 ]; then
    (umask 077; : > "$X/host/recreate") || die "не записать $X/host/recreate"
elif [ -z "$cid" ]; then
    rm -f "$X/host/recreate"
fi

# updater: только он, нода не трогается
say "Запускаю $UPDATER (скачивание и проверка ядра)..."
dc up -d "$UPDATER" >"$TMP/up.log" 2>&1 || { cat "$TMP/up.log" >&2; die "не удалось запустить $UPDATER"; }
ucid=$(dc ps -a -q "$UPDATER" | head -n 1)
t=0
if [ "$AUTO_UPDATE" = 1 ]; then
    while [ "$t" -lt 240 ]; do
        [ "$(docker inspect -f '{{.State.Health.Status}}' "$ucid" 2>/dev/null)" = healthy ] && break
        sleep 3; t=$((t + 3))
    done
    if [ "$(docker inspect -f '{{.State.Health.Status}}' "$ucid" 2>/dev/null)" != healthy ]; then
        warn "$UPDATER не стал healthy за 240 с: docker logs $ucid"
    fi
else
    while [ "$t" -lt 240 ]; do
        [ "$(docker inspect -f '{{.State.Status}}' "$ucid" 2>/dev/null)" = exited ] && break
        sleep 3; t=$((t + 3))
    done
    if [ "$(docker inspect -f '{{.State.Status}}' "$ucid" 2>/dev/null)" != exited ]; then
        warn "$UPDATER не завершился за 240 с: docker logs $ucid"
    fi
fi
docker logs "$ucid" 2>&1 | sed 's/^/  updater: /' | tail -n 5
S=$X/data/state
pend=
if [ -f "$S/pending" ] && [ ! -L "$S/pending" ]; then
    IFS= read -r pend < "$S/pending" || :
fi
case "$pend" in ''|.*|-*|*..*|*[!A-Za-z0-9._-]*) pend= ;; esac
if [ -n "$pend" ]; then
    if [ "$AUTO_UPDATE" = 1 ]; then
        out=$(docker exec "$ucid" sh /xrust-updater.sh selftest "$pend" 2>&1); rc=$?
    else
        out=$(dc run --rm --no-deps "$UPDATER" selftest "$pend" 2>&1); rc=$?
    fi
    say "Тест ядра $pend: $out (код $rc)"
    [ "$rc" = 1 ] && warn "ядро не принято, нода применять его не будет"
else
    say "Ядро в очередь пока не попало (GitHub недоступен или нет релиза): $([ "$AUTO_UPDATE" = 1 ] && echo 'updater повторит проверку' || echo 'повторите установку позже'), см. логи."
fi

# ---------------------------------------------------------------- расписание
schedule() {
    unschedule
    [ "$AUTO_UPDATE" = 1 ] || return 0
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
        say "Применяю сейчас: тест ядра, пересоздание ноды, ожидание испытания (до 4 минут)..."
        sh "$X/xrust-apply.sh"; rc=$?
        tail -n 4 "$X/host/apply.log" 2>/dev/null | sed 's/^/  apply: /'
        [ "$rc" = 0 ] || exit "$rc" ;;
    time) say "Ядро будет применено ежедневно в $AT (время сервера), если в очереди будет проверенное ядро. Нода сейчас НЕ перезапускалась." ;;
    manual)
        say "Нода НЕ перезапущена. Чтобы применить ядро, когда вам удобно:"
        if [ -e "$X/host/recreate" ]; then say "  cd $DIR && docker compose ${COMPOSE_ARGS} up -d $SERVICE      # один раз: пересоздаст ноду с обёрткой"
        else say "  Restart ноды в панели Remnawave или: docker restart \$(cd $DIR && docker compose ${COMPOSE_ARGS} ps -q $SERVICE)"; fi
        say "  либо с проверкой ядра перед перезапуском: sh $X/xrust-apply.sh" ;;
esac
say ""
say "Состояние: sh install.sh --status --dir $DIR   Журнал: $X/host/apply.log   Снять: sh install.sh --uninstall --dir $DIR"
