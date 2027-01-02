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
