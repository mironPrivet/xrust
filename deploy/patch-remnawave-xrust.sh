#!/bin/sh
# ==============================================================================
# patch-remnawave-xrust.sh
#
# Interactive & CLI patcher for Remnawave Panel (v3.x / docs.rw) that adds
# XRUST v49 core support to the Monaco config editor and WASM validator:
#   1. Built-in tblocker in routing.rules[]:
#        - action ("blockTraffic", "banIP", "banUser" — string or array)
#        - ipBanDuration  (e.g. "30m", "1h30m", "1d12h"; units s/m/h/d)
#        - userBanDuration (e.g. "2h"; units s/m/h/d)
#        - banScope ("local" | "global") & globalBan ({ url, token, headers, method, body, deduplication })
#        - Allows omitting outboundTag/balancerTag when action has blockTraffic
#   2. Per-inbound logging overrides in log.inbounds[]:
#        - inboundTag (string or string[])
#        - access, error, loglevel/logLevel, maskAddress ("none"|"quarter"|"half"|"full")
#        - log.loglevel alias & log.maskAddress = "none" / ""
#   3. Root version constraint block:
#        - version: { min, max }
#   4. In-band overload hints section:
#        - hints: { enabled, bandwidth, interface, maxConnections, ttl, sampleIntervalMs }
#   5. Post-quantum ML-KEM-768 requirement in realitySettings:
#        - requireMlkem (boolean, default: false)
#   6. Per-client & distributed speed shaping / connection limits in policy / policy.levels[N] / VLESS clients:
#        - speedLimit, uplinkSpeedLimit, downlinkSpeedLimit (e.g. "50Mbit", "250Mbit", "1Gbit", "100Mbps")
#        - speedBurst (e.g. "2MB", "4MiB", "16Mbit")
#        - speedScope ("local" | "global") & speedRedis ({ url, nodeId, keyPrefix, syncIntervalMs, ttlSec })
#        - maxConnectionsPerUser (integer >= 0) & policy.levels alias
#   7. Native TUN inbound settings & mixed inbound protocol:
#        - tunFd, address, autoRoute, packetInfo, udpTimeout, maxTcpSessions, maxUdpSessions
#        - protocol: "mixed"
#   8. Extra transport / routing / DNS / SMUX / API / protocol extensions:
#        - sockopt.trustedProxyProtocolSources (CIDR array), sockopt.customSockopt, sockopt.ktls
#        - tlsSettings.echServerKeys, tlsSettings.acme (built-in ACME), tlsSettings.ktls
#        - finalmask.tcp (filter, realm, header/http, header/dns, noise, proxy-protocol) & finalmask.udp (filter, udphop)
#        - observatory.probeURL alias, legacy reverse: { bridges, portals }, VLESS user/client reverse: { tag }
#        - dns.enableParallelQuery (boolean)
#        - smux on inbounds (brutal-opts, h2muxMaxReadFrameSize) & mux/smux + sendThrough on any outbound
#        - freedom outbound settings.firewall[] (with reply: { type, customResponseData })
#        - new inbound/outbound protocols: anytls, tuic, tuic5, shadowtls, naive, mieru, shadowquic, masque
#        - api: type/mode/protocol ("xray"|"clash"|"rest"|"both"), clash ({ listen, secret, externalUi, corsAllowOrigins })
#        - routing: ruleSet/rule_set/ruleSets, processName/process_name, packageName/package_name, uid, localOS, attrs
#        - top-level: language/lang, probeDefense/probe_defense, autoRedirect/auto_redirect, ioUring/io_uring (incl. send_zc/sendZc), autoRoute/auto_route, proxyGroups, proxyProviders
#   9. Core name in the node list, node card and node details:
#        - versions.xray "26.11.10-xrust.v42" from /api/ responses is shown as
#          "xrust 26.11.10 (v42)" (XHR/fetch wrapper, fail-open); plain Xray
#          versions stay as they are
#        - locales/{en,ru,fa,zh}/remnawave.json: "Xray V." / "Xray Core version"
#          labels become neutral "Core v." / "Core version" (backed up and
#          restored like the other files)
#
# Interactive mode (default when run with no mode flags):
#   sh patch-remnawave-xrust.sh
#
# Non-interactive / CLI modes:
#   sh patch-remnawave-xrust.sh --live                    # Live-patch running container (zero downtime)
#   sh patch-remnawave-xrust.sh --override [DIR]          # Create docker-compose.override.yml (auto-patch on pull)
#   sh patch-remnawave-xrust.sh --entrypoint [CMD...]     # Container entrypoint wrapper (fail-open)
#   sh patch-remnawave-xrust.sh --build [BASE] [TAG]      # Build a patched Docker image
#   sh patch-remnawave-xrust.sh --dir <ASSETS_DIR>        # Patch a local frontend/assets directory
#   sh patch-remnawave-xrust.sh --restore [--dir <DIR>]   # Restore original unpatched files
#   sh patch-remnawave-xrust.sh --status  [--dir <DIR>]   # Check patch status
#
# Options:
#   -c, --container <NAME>   Target Remnawave container (default: auto-detect)
#   -l, --lang <ru|en>       Preselect language for interactive mode
#   --force                  Allow --override to back up and replace a foreign docker-compose.override.yml
#   -h, --help               Show this help
# ==============================================================================
set -eu

ASSETS_IN_CONTAINER="${XRUST_ASSETS_DIR:-/opt/app/frontend/assets}"
ORIG_ENTRYPOINT="${XRUST_ORIG_ENTRYPOINT:-/opt/app/docker-entrypoint.sh}"
CONTAINER=""
LOCAL_DIR=""
MODE="interactive"
LANG_CODE=""
ARG1=""
ARG2=""
FORCE_OVERRIDE=0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

info()  { printf "${CYAN}[xrust-patch]${NC} %s\n" "$*"; }
ok()    { printf "${GREEN}[xrust-patch]${NC} %s\n" "$*"; }
warn()  { printf "${YELLOW}[xrust-patch]${NC} %s\n" "$*"; }
err()   { printf "${RED}[xrust-patch] ERROR:${NC} %s\n" "$*" >&2; exit 1; }

usage() {
    sed -n '2,52p' "$0" | sed 's/^# \{0,1\}//'
}

# ==============================================================================
# CLI argument parsing (handle --entrypoint first to preserve trailing CMD)
# ==============================================================================
if [ "${1:-}" = "--entrypoint" ]; then
    MODE="entrypoint"
    shift
else
    while [ $# -gt 0 ]; do
        case "$1" in
            -c|--container)
                [ $# -ge 2 ] || err "Missing argument for $1"
                CONTAINER="$2"
                shift 2
                ;;
            -l|--lang)
                [ $# -ge 2 ] || err "Missing argument for $1"
                LANG_CODE="$2"
                shift 2
                ;;
            --live)
                MODE="live"
                shift
                ;;
            --persist|--override|--mount)
                MODE="override"
                if [ $# -ge 2 ]; then
                    case "$2" in
                        -*) shift ;;
                        *)  ARG1="$2"; shift 2 ;;
                    esac
                else
                    shift
                fi
                ;;
            --build)
                MODE="build"
                shift
                if [ $# -ge 1 ]; then
                    case "$1" in
                        -*) ;;
                        *)  ARG1="$1"; shift ;;
                    esac
                fi
                if [ $# -ge 1 ]; then
                    case "$1" in
                        -*) ;;
                        *)  ARG2="$1"; shift ;;
                    esac
                fi
                ;;
            --dir)
                [ $# -ge 2 ] || err "Missing argument for $1"
                LOCAL_DIR="$2"
                ARG1="$2"
                if [ "$MODE" = "interactive" ]; then
                    MODE="dir"
                fi
                shift 2
                ;;
            --restore|--unpatch)
                MODE="restore"
                shift
                ;;
            --status)
                MODE="status"
                shift
                ;;
            --force)
                FORCE_OVERRIDE=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                err "Unknown argument: $1 (use --help)"
                ;;
        esac
    done
fi

# ==============================================================================
# Localization helper (RU / EN)
# ==============================================================================
t() {
    key="$1"
    if [ "$LANG_CODE" = "ru" ]; then
        case "$key" in
            banner_title)      printf 'XRUST v49 — Патчер панели Remnawave' ;;
            banner_sub)        printf 'Поддержка всех расширений XRUST v49 в редакторе и WASM-валидаторе' ;;
            select_dir_title)  printf 'Выберите директорию с Remnawave Panel (docker-compose.yml):' ;;
            hint_arrows)       printf '(↑/↓ — выбор, Enter — подтвердить)' ;;
            manual_dir_opt)    printf 'Ввести путь вручную...' ;;
            enter_dir_prompt)  printf 'Введите путь к директории панели (например, /opt/remnawave): ' ;;
            dir_not_found)     printf 'Директория не найдена:' ;;
            no_compose_warn)   printf 'В этой директории не найден docker-compose.yml / compose.yml.' ;;
            use_dir_anyway)    printf 'Всё равно использовать эту директорию?' ;;
            selected_dir)      printf 'Директория панели:' ;;
            detected_ctr)      printf 'Найден контейнер:' ;;
            no_ctr_warn)       printf 'Работающий контейнер Remnawave не найден автоматически.' ;;
            enter_ctr_prompt)  printf 'Введите имя контейнера (Enter — пропустить live-патч): ' ;;
            q_live)            printf 'Пропатчить работающий контейнер в этой сессии (без перезапуска)?' ;;
            q_override)        printf 'Включить автопатчинг при каждом запуске/pull (через docker-compose.override.yml)?' ;;
            nothing_selected)  printf 'Ничего не выбрано. Выход без изменений.' ;;
            existing_ovr_warn) printf 'Файл docker-compose.override.yml уже существует и не был создан этим скриптом.' ;;
            overwrite_ovr_q)   printf 'Создать бэкап (.bak) и перезаписать docker-compose.override.yml?' ;;
            ovr_backed_up)     printf 'Старый override сохранён в:' ;;
            ovr_skipped)       printf 'Создание docker-compose.override.yml пропущено.' ;;
            live_applying)     printf 'Применяю live-патч к контейнеру' ;;
            live_done)         printf 'Live-патч успешно применён (без перезапуска). Обновите панель в браузере (Ctrl+Shift+R).' ;;
            ovr_creating)      printf 'Настраиваю автопатчинг через docker-compose.override.yml...' ;;
            ovr_script_ok)     printf 'Скрипт скопирован:' ;;
            ovr_file_ok)       printf 'Создан override-файл:' ;;
            ovr_orig_untouch)  printf 'Оригинальный docker-compose.yml не изменялся.' ;;
            q_apply_compose)   printf 'Пересоздать контейнер сейчас (docker compose up -d), чтобы сразу активировать override?' ;;
            running_compose)   printf 'Запускаю docker compose up -d...' ;;
            compose_done)      printf 'Контейнер пересоздан с автопатчингом! Обновите браузер (Ctrl+Shift+R).' ;;
            activate_hint)     printf 'Чтобы активировать автопатчинг сейчас или после pull, выполните:' ;;
            rollback_hint)     printf 'Откат в любой момент (если выйдет breaking change):' ;;
            cancelled)         printf 'Отменено пользователем.' ;;
            *)                 printf '%s' "$key" ;;
        esac
    else
        case "$key" in
            banner_title)      printf 'XRUST v49 — Remnawave Panel Patcher' ;;
            banner_sub)        printf 'Adds full XRUST v49 support to Monaco editor & WASM validator' ;;
            select_dir_title)  printf 'Select Remnawave Panel directory (docker-compose.yml):' ;;
            hint_arrows)       printf '(↑/↓ to move, Enter to confirm)' ;;
            manual_dir_opt)    printf 'Enter path manually...' ;;
            enter_dir_prompt)  printf 'Enter panel directory path (e.g. /opt/remnawave): ' ;;
            dir_not_found)     printf 'Directory not found:' ;;
            no_compose_warn)   printf 'No docker-compose.yml / compose.yml found in this directory.' ;;
            use_dir_anyway)    printf 'Use this directory anyway?' ;;
            selected_dir)      printf 'Panel directory:' ;;
            detected_ctr)      printf 'Detected container:' ;;
            no_ctr_warn)       printf 'Could not auto-detect a running Remnawave container.' ;;
            enter_ctr_prompt)  printf 'Enter container name (press Enter to skip live patch): ' ;;
            q_live)            printf 'Patch the running container in this session (zero downtime)?' ;;
            q_override)        printf 'Enable auto-patching on every panel start/pull (via docker-compose.override.yml)?' ;;
            nothing_selected)  printf 'Nothing selected. Exiting without changes.' ;;
            existing_ovr_warn) printf 'docker-compose.override.yml already exists and was not created by this script.' ;;
            overwrite_ovr_q)   printf 'Back it up (.bak) and overwrite docker-compose.override.yml?' ;;
            ovr_backed_up)     printf 'Existing override backed up to:' ;;
            ovr_skipped)       printf 'Skipped creating docker-compose.override.yml.' ;;
            live_applying)     printf 'Applying live patch to container' ;;
            live_done)         printf 'Live patch applied (zero downtime). Hard-refresh your browser (Ctrl+Shift+R).' ;;
            ovr_creating)      printf 'Configuring auto-patch via docker-compose.override.yml...' ;;
            ovr_script_ok)     printf 'Script installed:' ;;
            ovr_file_ok)       printf 'Override created:' ;;
            ovr_orig_untouch)  printf 'Your original docker-compose.yml was NOT modified.' ;;
            q_apply_compose)   printf 'Recreate container now (docker compose up -d) to activate override immediately?' ;;
            running_compose)   printf 'Running docker compose up -d...' ;;
            compose_done)      printf 'Container recreated with auto-patching! Hard-refresh your browser (Ctrl+Shift+R).' ;;
            activate_hint)     printf 'To activate auto-patching now (or after any pull), run:' ;;
            rollback_hint)     printf 'Rollback anytime (in case of breaking changes):' ;;
            cancelled)         printf 'Cancelled by user.' ;;
            *)                 printf '%s' "$key" ;;
        esac
    fi
}

# ==============================================================================
# Interactive TUI helpers (POSIX sh + /dev/tty arrow-key menu)
# ==============================================================================
read_key() {
    rk_old="$(stty -g </dev/tty)"
    trap 'stty "$rk_old" </dev/tty 2>/dev/null; printf "\033[?25h\n" >/dev/tty; exit 130' INT TERM
    stty -echo -icanon min 1 time 0 </dev/tty
    rk_c="$(dd bs=1 count=1 </dev/tty 2>/dev/null || true)"
    rk_esc="$(printf '\033')"
    if [ "$rk_c" = "$rk_esc" ]; then
        stty -echo -icanon min 0 time 1 </dev/tty
        rk_c2="$(dd bs=1 count=1 </dev/tty 2>/dev/null || true)"
        rk_c3="$(dd bs=1 count=1 </dev/tty 2>/dev/null || true)"
        stty "$rk_old" </dev/tty
        case "${rk_c2}${rk_c3}" in
            '[A'|'OA') printf 'UP' ;;
            '[B'|'OB') printf 'DOWN' ;;
            *)         printf 'ESC' ;;
        esac
    else
        stty "$rk_old" </dev/tty
        rk_cr="$(printf '\r')"
        case "$rk_c" in
            ''|"$rk_cr") printf 'ENTER' ;;
            'k'|'K')     printf 'UP' ;;
            'j'|'J')     printf 'DOWN' ;;
            *)           printf '%s' "$rk_c" ;;
        esac
    fi
}

# select_menu <title> <hint> <opt1> <opt2> ...
# Sets MENU_IDX (0-based)
select_menu() {
    sm_title="$1"
    sm_hint="$2"
    shift 2
    sm_count=$#
    sm_sel=0

    printf "\n${BOLD}%s${NC} ${DIM}%s${NC}\n" "$sm_title" "$sm_hint" >/dev/tty
    printf "\033[?25l" >/dev/tty
    trap 'printf "\033[?25h\n" >/dev/tty; exit 130' INT TERM

    sm_first=1
    while true; do
        if [ "$sm_first" -eq 0 ]; then
            printf "\033[%dA" "$sm_count" >/dev/tty
        fi
        sm_first=0

        sm_i=0
        for sm_opt in "$@"; do
            printf "\033[2K\r" >/dev/tty
            if [ "$sm_i" -eq "$sm_sel" ]; then
                printf "  ${CYAN}${BOLD}❯ %s${NC}\n" "$sm_opt" >/dev/tty
            else
                printf "    %s\n" "$sm_opt" >/dev/tty
            fi
            sm_i=$((sm_i + 1))
        done

        sm_key="$(read_key)"
        case "$sm_key" in
            UP)
                if [ "$sm_sel" -gt 0 ]; then
                    sm_sel=$((sm_sel - 1))
                else
                    sm_sel=$((sm_count - 1))
                fi
                ;;
            DOWN)
                if [ "$sm_sel" -lt $((sm_count - 1)) ]; then
                    sm_sel=$((sm_sel + 1))
                else
                    sm_sel=0
                fi
                ;;
            ENTER)
                break
                ;;
        esac
    done

    printf "\033[?25h" >/dev/tty
    trap - INT TERM
    MENU_IDX="$sm_sel"
}

# ask_yn <question> <default: y|n>  -> returns 0 for yes, 1 for no
ask_yn() {
    ay_q="$1"
    ay_def="${2:-y}"
    if [ "$ay_def" = "y" ]; then
        ay_hint="[Y/n]"
    else
        ay_hint="[y/N]"
    fi
    while true; do
        printf "${BOLD}%s${NC} ${DIM}%s${NC} " "$ay_q" "$ay_hint" >/dev/tty
        IFS= read -r ay_ans </dev/tty || ay_ans=""
        case "$ay_ans" in
            '')
                [ "$ay_def" = "y" ] && return 0 || return 1
                ;;
            y|Y|yes|YES|д|Д|да|ДА)
                return 0
                ;;
            n|N|no|NO|н|Н|нет|НЕТ)
                return 1
                ;;
        esac
    done
}

# ==============================================================================
# Auto-detection of Remnawave container & panel directories
# ==============================================================================
has_compose_file() {
    [ -f "$1/docker-compose.yml" ] || [ -f "$1/docker-compose.yaml" ] || \
    [ -f "$1/compose.yml" ] || [ -f "$1/compose.yaml" ]
}

compose_mentions_remnawave() {
    for f in "$1/docker-compose.yml" "$1/docker-compose.yaml" "$1/compose.yml" "$1/compose.yaml"; do
        if [ -f "$f" ] && grep -qi 'remnawave' "$f" 2>/dev/null; then
            return 0
        fi
    done
    return 1
}

canon_dir() {
    (cd "$1" 2>/dev/null && pwd -P) || printf '%s' "$1"
}

# Outputs lines of "PATH|LABEL" for candidate Remnawave directories
discover_panel_dirs() {
    seen="|"

    # 1. Inspect existing Docker containers (running or stopped)
    if command -v docker >/dev/null 2>&1; then
        for cname in $(docker ps -a --format '{{.Names}}\t{{.Image}}' 2>/dev/null | awk '$1 == "remnawave" || $2 ~ /remnawave\/backend/ {print $1}'); do
            wdir="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$cname" 2>/dev/null || true)"
            cstate="$(docker inspect -f '{{.State.Status}}' "$cname" 2>/dev/null || echo "unknown")"
            if [ -n "$wdir" ] && [ -d "$wdir" ]; then
                cdir="$(canon_dir "$wdir")"
                case "$seen" in
                    *"|${cdir}|"*) ;;
                    *)
                        seen="${seen}${cdir}|"
                        printf '%s|%s  [docker: %s, %s]\n' "$cdir" "$cdir" "$cname" "$cstate"
                        ;;
                esac
            fi
        done
    fi

    # 2. Common Remnawave installation paths
    for cand in \
        /opt/remnawave \
        /root/remnawave \
        /srv/remnawave \
        /var/lib/remnawave \
        /etc/remnawave \
        /opt/remnawave-panel \
        /root/remnawave-panel \
        /opt/panel \
        /root/panel \
        /home/*/remnawave \
        "$PWD"
    do
        [ -d "$cand" ] || continue
        has_compose_file "$cand" || continue
        # For generic paths, verify compose file mentions remnawave
        case "$cand" in
            /opt/panel|/root/panel|"$PWD")
                compose_mentions_remnawave "$cand" || continue
                ;;
        esac
        cdir="$(canon_dir "$cand")"
        case "$seen" in
            *"|${cdir}|"*) ;;
            *)
                seen="${seen}${cdir}|"
                printf '%s|%s  [compose found]\n' "$cdir" "$cdir"
                ;;
        esac
    done
}

detect_container_optional() {
    if [ -n "$CONTAINER" ]; then
        docker inspect "$CONTAINER" >/dev/null 2>&1 && return 0
        return 1
    fi
    command -v docker >/dev/null 2>&1 || return 1

    # Try container associated with PANEL_DIR first if set
    if [ -n "${PANEL_DIR:-}" ]; then
        pdir_c="$(canon_dir "$PANEL_DIR")"
        for cname in $(docker ps --format '{{.Names}}\t{{.Image}}' 2>/dev/null | awk '$1 == "remnawave" || $2 ~ /remnawave\/backend/ {print $1}'); do
            wdir="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$cname" 2>/dev/null || true)"
            if [ -n "$wdir" ] && [ "$(canon_dir "$wdir")" = "$pdir_c" ]; then
                CONTAINER="$cname"
                return 0
            fi
        done
    fi

    if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'remnawave'; then
        CONTAINER="remnawave"
        return 0
    fi

    found="$(docker ps --format '{{.Names}}\t{{.Image}}' 2>/dev/null | awk '$2 ~ /remnawave\/backend/ {print $1; exit}')"
    if [ -n "$found" ]; then
        CONTAINER="$found"
        return 0
    fi

    return 1
}

detect_container() {
    detect_container_optional || err "Could not auto-detect running Remnawave container. Pass --container <name>."
}

detect_service_name() {
    # 1. From container label if available
    if [ -n "$CONTAINER" ] && command -v docker >/dev/null 2>&1; then
        svc="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$CONTAINER" 2>/dev/null || true)"
        if [ -n "$svc" ]; then
            printf '%s' "$svc"
            return
        fi
    fi
    # 2. Fallback: parse compose file for service using remnawave/backend
    for f in "$1/docker-compose.yml" "$1/docker-compose.yaml" "$1/compose.yml" "$1/compose.yaml"; do
        if [ -f "$f" ]; then
            svc="$(awk '
                /^services:/ { in_s=1; next }
                in_s && /^[a-zA-Z0-9_-]+:/ { in_s=0 }
                in_s && /^  [a-zA-Z0-9_-]+:/ { cur=$1; sub(/:$/, "", cur) }
                in_s && /image:.*remnawave\/backend/ && cur != "" { print cur; exit }
            ' "$f" 2>/dev/null || true)"
            if [ -n "$svc" ]; then
                printf '%s' "$svc"
                return
            fi
        fi
    done
    printf 'remnawave'
}

# ==============================================================================
# Embedded Node.js patcher (runs inside the Remnawave container via `node -`,
# or locally for --dir / --entrypoint mode — zero extra host dependencies).
# ==============================================================================
emit_node_patcher() {
    cat <<'NODE_EOF'
'use strict';

const fs = require('fs');
const path = require('path');

const mode = process.argv[2];      // apply | restore | status
const assetsDir = process.argv[3]; // e.g. /opt/app/frontend/assets

if (!mode || !assetsDir) {
    console.error('Usage: node - <apply|restore|status> <assetsDir>');
    process.exit(1);
}

const PATCH_MARKER_START = '// === XRUST_PATCH_START v49 ===';
const PATCH_MARKER_END   = '// === XRUST_PATCH_END v49 ===';
const SCHEMA_MARKER_KEY  = 'x-xrust-patched';
const SCHEMA_MARKER_VAL  = 'v49';

const SCHEMA_FILES = ['xray.schema.json', 'xray.schema.cn.json'];
const WASM_EXEC_FILE = 'wasm_exec.js';

// -----------------------------------------------------------------------------
// 1. JSON Schema additions for Monaco Editor (XRUST v45)
// -----------------------------------------------------------------------------
const XRUST_VERSION_SCHEMA = {
    title: 'VersionObject (XRUST / Xray)',
    type: 'object',
    additionalProperties: false,
    description: 'Minimum and maximum core version constraints.',
    markdownDescription: [
        '**XRUST / Xray core version constraint.**',
        '',
        '```json',
        '{',
        '  "version": {',
        '    "min": "26.1.0",',
        '    "max": "27.0.0"',
        '  }',
        '}',
        '```',
    ].join('\n'),
    properties: {
        min: {
            type: 'string',
            pattern: '^[0-9]+(\\.[0-9]+)*$',
            description: 'Minimum core version required to run this config.',
            markdownDescription: 'Minimum core version required (dot-separated integers, e.g. `"26.1.0"`).',
        },
        max: {
            type: 'string',
            pattern: '^[0-9]+(\\.[0-9]+)*$',
            description: 'Maximum core version allowed to run this config.',
            markdownDescription: 'Maximum core version allowed (dot-separated integers, e.g. `"27.0.0"`).',
        },
    },
};

const XRUST_RULE_ACTION_SCHEMA = {
    title: 'XRUST tblocker Action',
    description: 'XRUST built-in tblocker action(s): blockTraffic, banIP, banUser (comma-separated string or array).',
    markdownDescription: [
        '**XRUST built-in `tblocker` action.**',
        '',
        'Comma-separated string or array of actions:',
        '- `blockTraffic` — block the matched connection (`outboundTag` may be omitted);',
        '- `banIP` — temporarily ban client IP right at `accept()` (before TLS/REALITY handshake);',
        '- `banUser` — temporarily ban user by `email`/UUID and immediately drop all active sessions.',
        '',
        '```json',
        '{',
        '  "type": "field",',
        '  "protocol": ["bittorrent"],',
        '  "action": "blockTraffic,banIP,banUser",',
        '  "ipBanDuration": "30m",',
        '  "userBanDuration": "2h"',
        '}',
        '```',
    ].join('\n'),
    anyOf: [
        {
            type: 'string',
            pattern: '^\\s*(blockTraffic|banIP|banUser)(\\s*,\\s*(blockTraffic|banIP|banUser))*\\s*$',
            patternErrorMessage: 'Expected comma-separated values from: blockTraffic, banIP, banUser',
            examples: [
                'blockTraffic',
                'blockTraffic,banIP',
                'blockTraffic,banIP,banUser',
                'banIP,banUser',
            ],
        },
        {
            type: 'array',
            minItems: 1,
            uniqueItems: true,
            items: {
                type: 'string',
                enum: ['blockTraffic', 'banIP', 'banUser'],
            },
        },
    ],
};

const XRUST_IP_BAN_DURATION_SCHEMA = {
    title: 'XRUST IP Ban Duration',
    type: 'string',
    default: '30m',
    pattern: '^([0-9]+[smhdSMHD])+$',
    patternErrorMessage: 'Use positive duration with s, m, h, d units (e.g. "30m", "1h30m", "1d12h")',
    description: 'Duration to ban client IP when action includes banIP (default: "30m").',
    markdownDescription: [
        '**XRUST `tblocker` IP ban duration.** Requires `action`.',
        '',
        'Supports `s`, `m`, `h`, `d` and compound forms like `"1h30m"`, `"1d12h"`. Default: `"30m"`.',
    ].join('\n'),
    examples: ['15m', '30m', '1h', '1h30m', '1d'],
};

const XRUST_USER_BAN_DURATION_SCHEMA = {
    title: 'XRUST User Ban Duration',
    type: 'string',
    default: '30m',
    pattern: '^([0-9]+[smhdSMHD])+$',
    patternErrorMessage: 'Use positive duration with s, m, h, d units (e.g. "30m", "2h", "1d12h")',
    description: 'Duration to ban user when action includes banUser (default: "30m").',
    markdownDescription: [
        '**XRUST `tblocker` user ban duration.** Requires `action`.',
        '',
        'Supports `s`, `m`, `h`, `d` and compound forms like `"2h"`, `"1d12h"`. Default: `"30m"`.',
    ].join('\n'),
    examples: ['30m', '1h', '2h', '12h', '1d'],
};

const XRUST_LOG_LEVEL_SCHEMA = {
    type: 'string',
    enum: ['debug', 'info', 'warning', 'error', 'none'],
    description: 'Log verbosity level: debug, info, warning, error, none.',
    markdownDescription: 'Log verbosity level (`"debug"`, `"info"`, `"warning"`, `"error"`, `"none"`).',
};

const XRUST_MASK_ADDRESS_SCHEMA = {
    type: 'string',
    enum: ['', 'none', 'quarter', 'half', 'full'],
    description: 'IP address masking in logs: "", "none", "quarter", "half", "full".',
    markdownDescription: 'IP address masking in logs (`""`, `"none"`, `"quarter"`, `"half"`, `"full"`).',
};

const XRUST_INBOUND_LOG_OBJECT_SCHEMA = {
    title: 'InboundLogObject (XRUST)',
    type: 'object',
    additionalProperties: false,
    required: ['inboundTag'],
    description: 'XRUST per-inbound log override. Unspecified fields inherit from global log.',
    markdownDescription: [
        '**XRUST per-inbound log override.**',
        '',
        'Unspecified fields inherit from the global `log` section.',
        '',
        '```json',
        '{',
        '  "inboundTag": ["1", "2"],',
        '  "access": "/var/log/remnanode/access-12.log",',
        '  "maskAddress": "none"',
        '}',
        '```',
    ].join('\n'),
    properties: {
        inboundTag: {
            title: 'Inbound Tag(s)',
            description: 'Array of inbound tags or comma-separated string.',
            markdownDescription: 'Array of inbound tags (`["1", "2"]`) or comma-separated string (`"1,2"`).',
            anyOf: [
                { type: 'string', minLength: 1 },
                { type: 'array', minItems: 1, items: { type: 'string', minLength: 1 } },
            ],
        },
        access: {
            type: 'string',
            description: 'Access log target: "none", "stdout", "stderr", or file path.',
            markdownDescription: 'Access log destination: `"none"`, `"stdout"`, `"stderr"`, or a file path.',
        },
        error: {
            type: 'string',
            description: 'Error log target: "none", "stdout", "stderr", or file path.',
            markdownDescription: 'Error log destination: `"none"`, `"stdout"`, `"stderr"`, or a file path.',
        },
        loglevel: XRUST_LOG_LEVEL_SCHEMA,
        logLevel: XRUST_LOG_LEVEL_SCHEMA,
        maskAddress: XRUST_MASK_ADDRESS_SCHEMA,
    },
};

const XRUST_LOG_INBOUNDS_SCHEMA = {
    title: 'Per-Inbound Log Overrides (XRUST)',
    type: 'array',
    description: 'XRUST per-inbound logging overrides.',
    markdownDescription: [
        '**XRUST per-inbound log overrides (`log.inbounds[]`).**',
        '',
        'Override `access`, `error`, `loglevel`, or `maskAddress` for specific inbound tags. Unmatched inbounds inherit global `log` settings.',
    ].join('\n'),
    items: XRUST_INBOUND_LOG_OBJECT_SCHEMA,
};

const XRUST_REQUIRE_MLKEM_SCHEMA = {
    title: 'Require ML-KEM-768 (XRUST)',
    type: 'boolean',
    default: false,
    description: 'Require post-quantum X25519MLKEM768 key exchange for REALITY (default: false).',
    markdownDescription: [
        '**XRUST post-quantum `X25519MLKEM768` enforcement (`realitySettings.requireMlkem`).**',
        '',
        '- `false` (default): accepts both ML-KEM-768 and classical X25519 fingerprints/peers.',
        '- `true`: on server, redirects clients without an `X25519MLKEM768` key share to fallback (`dest`); on client, rejects non-ML-KEM fingerprints and refuses servers that downgrade to classical X25519.',
    ].join('\n'),
};

const XRUST_SPEED_LIMIT_SCHEMA = {
    type: 'string',
    pattern: '^(\\s*|0|[0-9]+(\\.[0-9]+)?\\s*((B|KB|MB|GB|KiB|MiB|GiB)/s|[KkMmGgTt]?([Bb][Ii][Tt][Ss]?|[Bb][Pp][Ss])(/[Ss])?))$',
    patternErrorMessage: 'Use speed with unit (e.g. "50Mbit", "250Mbit", "1Gbit", "100Mbps", "10MB/s") or "0" for unlimited',
    description: 'XRUST per-user speed limit (e.g. "50Mbit", "250Mbit", "1Gbit", "100Mbps", "10MB/s", or "0" for unlimited).',
    markdownDescription: '**XRUST per-user speed limit.** Examples: `"50Mbit"`, `"250Mbit"`, `"1Gbit"`, `"100Mbps"`, `"1.5Gbps"`, `"10MB/s"`, or `"0"` (unlimited). Enforced across all concurrent connections of a single user.',
};

const XRUST_SPEED_BURST_SCHEMA = {
    type: 'string',
    pattern: '^(\\s*|0|[0-9]+(\\.[0-9]+)?(\\s*([Bb]|[KkMmGg][Ii]?[Bb]|[KkMmGg]?[Bb][Ii][Tt][Ss]?))?)$',
    patternErrorMessage: 'Use burst size (e.g. "2MB", "4MiB", "16Mbit", "262144") or "0" for automatic',
    description: 'XRUST per-user speed shaper burst size (e.g. "2MB", "4MiB", "16Mbit", or "0" for automatic).',
    markdownDescription: '**XRUST per-user speed shaper burst size.** Examples: `"2MB"`, `"4MiB"`, `"16Mbit"`, `"262144"`, or `"0"` (automatic).',
};

const XRUST_MAX_CONN_PER_USER_SCHEMA = {
    title: 'Max Connections Per User (XRUST)',
    type: 'integer',
    minimum: 0,
    default: 0,
    description: 'XRUST maximum concurrent connections per user (0 = unlimited).',
    markdownDescription: '**XRUST maximum concurrent connections per user (`maxConnectionsPerUser`).** `0` disables the limit.',
};

const XRUST_HINTS_SCHEMA = {
    title: 'HintsObject (XRUST)',
    type: 'object',
    additionalProperties: false,
    description: 'XRUST in-band node overload hints (channel bandwidth + CPU/RAM/socket load).',
    markdownDescription: [
        '**XRUST in-band overload hints (`hints`).**',
        '',
        'Transparently reports node bandwidth and hardware utilization to compatible `xrust`/`crust` clients for load-aware balancing.',
        '',
        '```json',
        '{',
        '  "hints": {',
        '    "enabled": true,',
        '    "bandwidth": "1Gbit",',
        '    "interface": "eth0",',
        '    "maxConnections": 4096,',
        '    "ttl": 15,',
        '    "sampleIntervalMs": 1000',
        '  }',
        '}',
        '```',
    ].join('\n'),
    properties: {
        enabled: {
            type: 'boolean',
            default: true,
            description: 'Enable in-band overload hints (default: true).',
        },
        bandwidth: {
            type: 'string',
            pattern: '^(\\s*|[0-9]+(\\.[0-9]+)?(\\s*([Bb]|[Bb][Pp][Ss]|[Bb][Ii][Tt][Ss]?|[Bb][Ii][Tt]/[Ss]|[KkMmGgTt]([Bb][Ii][Tt]|[Bb][Pp][Ss]|[Bb][Ii][Tt]/[Ss])?|[KkMmGg]([Bb]|[Bb][Yy][Tt][Ee][Ss])/[Ss]))?)$',
            patternErrorMessage: 'Use positive bandwidth (e.g. "1Gbit", "500Mbps", "100Mbit", "125MB/s") or ""',
            description: 'Configured node link capacity (e.g. "1Gbit", "500Mbps", "100Mbit").',
        },
        interface: {
            type: 'string',
            description: 'Optional Linux network interface name (e.g. "eth0") for /proc/net/dev sampling.',
        },
        maxConnections: {
            type: 'integer',
            minimum: 0,
            default: 4096,
            description: 'Active connection count corresponding to 100% socket utilization (default: 4096).',
        },
        ttl: {
            type: 'integer',
            minimum: 0,
            maximum: 255,
            default: 15,
            description: 'Suggested client cache TTL in seconds (1..255; 0 uses default 15).',
        },
        sampleIntervalMs: {
            type: 'integer',
            minimum: 0,
            default: 1000,
            description: 'Background sampling interval in milliseconds (clamped by core to 200..10000, default: 1000).',
        },
    },
};

const XRUST_REVERSE_SCHEMA = {
    title: 'ReverseObject (XRUST / Xray)',
    type: 'object',
    additionalProperties: false,
    description: 'Reverse proxy bridges and portals configuration.',
    properties: {
        bridges: {
            type: 'array',
            items: {
                type: 'object',
                additionalProperties: false,
                required: ['tag', 'domain'],
                properties: {
                    tag: { type: 'string', minLength: 1 },
                    domain: { type: 'string', minLength: 1 },
                },
            },
        },
        portals: {
            type: 'array',
            items: {
                type: 'object',
                additionalProperties: false,
                required: ['tag', 'domain'],
                properties: {
                    tag: { type: 'string', minLength: 1 },
                    domain: { type: 'string', minLength: 1 },
                },
            },
        },
    },
};

const XRUST_TUN_EXTRA_PROPS = {
    tunFd: {
        type: ['integer', 'null'],
        minimum: -1,
        description: 'XRUST caller-supplied TUN file descriptor (>= 0; -1 or null to open /dev/net/tun).',
    },
    address: {
        description: 'XRUST TUN interface CIDR address(es), e.g. "172.19.0.1/30" or ["172.19.0.1/30", "fdfe:dcba:9876::1/126"].',
        anyOf: [
            { type: 'string' },
            { type: 'array', items: { type: 'string', minLength: 1 } },
        ],
    },
    autoRoute: {
        type: 'boolean',
        default: false,
        description: 'XRUST automatic system routing setup for TUN inbound.',
    },
    packetInfo: {
        type: ['boolean', 'null'],
        description: 'XRUST enable/disable 4-byte TUN packet information header (PI).',
    },
    udpTimeout: {
        type: 'integer',
        minimum: 0,
        default: 120,
        description: 'XRUST TUN UDP session idle timeout in seconds (0 = default 120s).',
    },
    maxTcpSessions: {
        type: 'integer',
        minimum: 0,
        default: 4096,
        description: 'XRUST maximum concurrent TCP sessions in TUN stack (0 = default 4096).',
    },
    maxUdpSessions: {
        type: 'integer',
        minimum: 0,
        default: 4096,
        description: 'XRUST maximum concurrent UDP sessions in TUN stack (0 = default 4096).',
    },
};

const XRUST_TRUSTED_PP_SOURCES_SCHEMA = {
    title: 'Trusted PROXY Protocol Sources (XRUST)',
    type: 'array',
    items: { type: 'string', minLength: 1 },
    description: 'XRUST CIDR allowlist for accepting PROXY protocol headers (e.g. ["127.0.0.1/32", "10.0.0.0/8"]).',
};

const XRUST_BAN_SCOPE_SCHEMA = {
    title: 'XRUST tblocker Ban Scope',
    type: 'string',
    enum: ['local', 'global'],
    default: 'local',
    description: 'Ban scope for tblocker rule: "local" (this node only) or "global" (notify panel/globalBan hook).',
};

const XRUST_GLOBAL_BAN_SCHEMA = {
    title: 'XRUST Global Ban Hook',
    type: 'object',
    additionalProperties: false,
    required: ['url'],
    description: 'HTTP/HTTPS webhook invoked when banScope is "global".',
    properties: {
        url: {
            type: 'string',
            pattern: '^https?://',
            description: 'Target HTTP/HTTPS URL (supports template placeholders).',
        },
        token: {
            type: 'string',
            description: 'Optional Bearer authorization token.',
        },
        headers: {
            type: 'object',
            additionalProperties: { type: 'string' },
            description: 'Optional custom HTTP headers.',
        },
        method: {
            type: 'string',
            enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
            default: 'POST',
            description: 'HTTP method (default: POST).',
        },
        body: {
            type: 'string',
            description: 'Optional custom request body template.',
        },
        deduplication: {
            type: 'integer',
            minimum: 0,
            description: 'Optional deduplication window in seconds.',
        },
    },
};

const XRUST_SPEED_SCOPE_SCHEMA = {
    title: 'XRUST Speed Shaping Scope',
    type: 'string',
    enum: ['local', 'global'],
    default: 'local',
    description: 'Speed shaping scope: "local" (per-node) or "global" (distributed across nodes via Redis).',
};

const XRUST_SPEED_REDIS_SCHEMA = {
    title: 'XRUST Distributed Speed Shaper Redis Config',
    type: 'object',
    additionalProperties: false,
    required: ['url'],
    description: 'Redis connection settings for distributed (speedScope: "global") speed shaping.',
    properties: {
        url: {
            type: 'string',
            pattern: '^rediss?://',
            description: 'Redis URL (redis:// or rediss://).',
        },
        nodeId: {
            type: 'string',
            description: 'Optional unique node identifier in Redis.',
        },
        keyPrefix: {
            type: 'string',
            description: 'Optional Redis key prefix.',
        },
        syncIntervalMs: {
            type: 'integer',
            minimum: 0,
            default: 1000,
            description: 'Sync interval in milliseconds (clamped to 250..10000, default: 1000).',
        },
        ttlSec: {
            type: 'integer',
            minimum: 0,
            description: 'Redis key TTL in seconds.',
        },
    },
};

const XRUST_BRUTAL_OPTS_SCHEMA = {
    title: 'TCP Brutal Options (XRUST)',
    type: 'object',
    additionalProperties: false,
    description: 'TCP Brutal congestion control options for SMUX/H2MUX.',
    properties: {
        enabled: { type: 'boolean', default: false },
        up: { type: 'string', description: 'Uplink rate (e.g. "100Mbps", "50Mbit").' },
        down: { type: 'string', description: 'Downlink rate (e.g. "100Mbps", "50Mbit").' },
    },
};

const XRUST_SMUX_INBOUND_SCHEMA = {
    title: 'SMUX Inbound Settings (XRUST)',
    type: 'object',
    additionalProperties: false,
    description: 'XRUST SMUX/H2MUX inbound settings.',
    properties: {
        'brutal-opts': XRUST_BRUTAL_OPTS_SCHEMA,
        h2muxMaxReadFrameSize: {
            type: 'integer',
            minimum: 0,
            maximum: 16777215,
            default: 0,
            description: 'H2MUX maximum read frame size (0 = default, or 16384..16777215).',
        },
    },
};

const XRUST_SMUX_OUTBOUND_SCHEMA = {
    title: 'SMUX Outbound Settings (XRUST)',
    type: 'object',
    additionalProperties: false,
    description: 'XRUST SMUX/H2MUX outbound multiplexing settings.',
    properties: {
        enabled: { type: 'boolean', default: false },
        protocol: {
            type: 'string',
            enum: ['smux', 'h2mux'],
            default: 'smux',
            description: 'Multiplexing protocol: "smux" or "h2mux".',
        },
        padding: { type: 'boolean', default: false },
        onlyTCP: { type: 'boolean', default: false },
        maxConnections: { type: 'integer', minimum: 0 },
        minStreams: { type: 'integer', minimum: 0 },
        maxStreams: { type: 'integer', minimum: 0 },
        logicalHalfClose: {
            type: 'string',
            enum: ['off', 'auto', 'require'],
            default: 'off',
            description: 'SMUX v2 logical half-close mode: "off", "auto", or "require" (not supported with h2mux).',
        },
        'brutal-opts': XRUST_BRUTAL_OPTS_SCHEMA,
    },
};

const XRUST_VLESS_REVERSE_SCHEMA = {
    title: 'VLESS Reverse Tag (XRUST)',
    type: 'object',
    additionalProperties: false,
    required: ['tag'],
    description: 'VLESS reverse proxy tag.',
    properties: {
        tag: { type: 'string', minLength: 1 },
    },
};

const XRUST_NEW_PROTOCOLS = ['anytls', 'tuic', 'tuic5', 'shadowtls', 'naive', 'mieru', 'shadowquic', 'masque'];

const XRUST_LANGUAGE_SCHEMA = {
    title: 'Core Diagnostic Language (XRUST)',
    type: 'string',
    description: 'XRUST diagnostic/log localization language (e.g. "en", "ru", "zh").',
    examples: ['en', 'ru', 'zh'],
};

const XRUST_PROBE_DEFENSE_SCHEMA = {
    title: 'Active Probing Defense (XRUST)',
    type: 'object',
    additionalProperties: false,
    description: 'XRUST sliding-window active probing defense (IP ban & tarpit).',
    properties: {
        enabled: { type: 'boolean', default: true, description: 'Enable active probing defense (default: true).' },
        maxFailures: { type: 'integer', minimum: 0, default: 10, description: 'Failures within windowSecs before IP ban (default: 10).' },
        windowSecs: { type: 'integer', minimum: 0, default: 60, description: 'Sliding window duration in seconds (default: 60).' },
        banSecs: { type: 'integer', minimum: 0, default: 300, description: 'Temporary IP ban duration in seconds (default: 300).' },
        tarpitMs: { type: 'integer', minimum: 0, default: 0, description: 'Optional tarpit delay in milliseconds (default: 0).' },
        maxEntries: { type: 'integer', minimum: 0, default: 65536, description: 'Maximum tracked IP entries (default: 65536).' },
        webhookUrl: { type: 'string', description: 'Optional webhook URL notified on IP ban.' },
    },
};

const XRUST_IO_URING_SCHEMA = {
    title: 'Linux io_uring Relay Settings (XRUST)',
    description: 'XRUST Linux io_uring zero-copy / registered-buffer TCP relay settings.',
    anyOf: [
        { type: 'boolean' },
        {
            type: 'object',
            additionalProperties: false,
            properties: {
                enabled: { type: 'boolean', default: false, description: 'Enable io_uring relay.' },
                ring_entries: { type: 'integer', minimum: 2, maximum: 4096, default: 64, description: 'SQ/CQ ring entries (power of two, 2..4096).' },
                sqpoll: { type: 'boolean', default: false, description: 'Enable IORING_SETUP_SQPOLL kernel polling.' },
                buf_size: { type: 'integer', minimum: 4096, maximum: 1048576, default: 65536, description: 'Per-buffer size in bytes (4096..1048576).' },
                registered_buffers: { type: 'integer', minimum: 0, maximum: 64, default: 1, description: 'Number of fixed registered buffers (0..64).' },
                send_zc: { type: 'boolean', default: true, description: 'Enable IORING_OP_SEND_ZC zero-copy send on Linux 6.0+ (default: true).' },
                sendZc: { type: 'boolean', default: true, description: 'Alias for send_zc.' },
            },
        },
    ],
};

const XRUST_TLS_ACME_SCHEMA = {
    title: 'Built-in ACME Certificate Management (XRUST)',
    type: 'object',
    additionalProperties: false,
    description: 'XRUST built-in ACME automatic TLS certificate issuance and renewal.',
    properties: {
        enabled: { type: 'boolean', default: false },
        provider: { type: 'string', description: 'ACME provider (e.g. "letsencrypt", "zerossl", "custom").' },
        directoryUrl: { type: 'string', description: 'Custom ACME directory URL.' },
        email: { type: 'string', description: 'ACME account contact email.' },
        renewBeforeDays: { type: 'integer', minimum: 0, description: 'Days before expiry to renew certificate.' },
        challenge: { type: 'string', description: 'ACME challenge type (e.g. "http-01", "dns-01", "tls-alpn-01").' },
        dnsProvider: { type: 'string', description: 'DNS-01 provider name.' },
        apiToken: { type: 'string' },
        apiKey: { type: 'string' },
        apiEmail: { type: 'string' },
        webhookUrl: { type: 'string' },
        eabKid: { type: 'string', description: 'External Account Binding (EAB) Key ID.' },
        eabHmacKey: { type: 'string', description: 'External Account Binding (EAB) HMAC key.' },
        domains: { anyOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }] },
        certDir: { type: 'string', description: 'Directory for storing ACME certificates.' },
        certbotExtraArgs: { type: 'array', items: { type: 'string' } },
    },
};

const XRUST_CUSTOM_SOCKOPT_SCHEMA = {
    title: 'Custom Socket Options (XRUST / Xray)',
    type: 'array',
    description: 'Custom low-level setsockopt() entries.',
    items: {
        type: 'object',
        additionalProperties: false,
        properties: {
            system: { type: 'string', description: 'Target OS (e.g. "linux", "darwin", "windows").' },
            network: { type: 'string', description: 'Network type (e.g. "tcp", "udp").' },
            level: { anyOf: [{ type: 'string' }, { type: 'integer' }] },
            opt: { anyOf: [{ type: 'string' }, { type: 'integer' }] },
            value: { anyOf: [{ type: 'string' }, { type: 'integer' }] },
            type: { type: 'string', enum: ['int', 'str'], description: 'Option value type ("int" or "str").' },
        },
    },
};

const XRUST_KTLS_SCHEMA = {
    title: 'Kernel TLS Offload (XRUST)',
    type: 'boolean',
    default: false,
    description: 'Enable Linux kernel TLS (kTLS) offload when supported by kernel and cipher suite.',
};

const XRUST_RULE_ATTRS_SCHEMA = {
    title: 'HTTP/Protocol Attributes Matcher (XRUST / Xray)',
    type: 'object',
    additionalProperties: { type: 'string' },
    description: 'Match sniffed HTTP/protocol attributes (e.g. { ":method": "GET" }).',
};

const XRUST_API_MODE_SCHEMA = {
    type: 'string',
    enum: ['xray', 'clash', 'rest', 'both'],
    description: 'XRUST API mode/type/protocol: "xray", "clash", "rest", or "both".',
};

const XRUST_API_CLASH_SCHEMA = {
    title: 'Clash API Settings (XRUST)',
    type: 'object',
    additionalProperties: false,
    description: 'XRUST Clash / REST API server settings.',
    properties: {
        listen: { type: 'string', description: 'Listen address (e.g. "127.0.0.1:9090").' },
        secret: { type: 'string', description: 'Optional Bearer secret token.' },
        externalUi: { type: 'string', description: 'Optional path to external UI static assets.' },
        external_ui: { type: 'string', description: 'Alias for externalUi.' },
        'external-ui': { type: 'string', description: 'Alias for externalUi.' },
        corsAllowOrigins: {
            type: 'array',
            items: { type: 'string' },
            description: 'Allowed CORS origins.',
        },
        cors_allow_origins: {
            type: 'array',
            items: { type: 'string' },
            description: 'Alias for corsAllowOrigins.',
        },
        access_control_allow_origin: {
            type: 'array',
            items: { type: 'string' },
            description: 'Alias for corsAllowOrigins.',
        },
    },
};

const XRUST_ECH_SERVER_KEYS_SCHEMA = {
    title: 'ECH Server Keys (XRUST)',
    description: 'Encrypted Client Hello (ECH) server key(s) in PEM/base64 format.',
    anyOf: [
        { type: 'string' },
        { type: 'array', items: { type: 'string' } },
    ],
};

const XRUST_STRING_OR_ARRAY_SCHEMA = {
    anyOf: [
        { type: 'string' },
        { type: 'array', items: { type: 'string' } },
    ],
};

const XRUST_UID_MATCH_SCHEMA = {
    description: 'XRUST Linux UID matcher (integer, string, or array).',
    anyOf: [
        { type: 'integer', minimum: 0 },
        { type: 'string' },
        { type: 'array', items: { anyOf: [{ type: 'integer', minimum: 0 }, { type: 'string' }] } },
    ],
};

const XRUST_RULE_SET_DEF_SCHEMA = {
    title: 'Routing Rule Sets (XRUST)',
    type: 'array',
    description: 'XRUST routing rule-set definitions (local or remote SRS/JSON).',
    items: {
        type: 'object',
        properties: {
            tag: { type: 'string', minLength: 1 },
            type: { type: 'string', enum: ['local', 'remote', 'inline'] },
            format: { type: 'string', enum: ['binary', 'source'] },
            path: { type: 'string' },
            url: { type: 'string' },
            downloadDetour: { type: 'string' },
            updateInterval: { type: 'string' },
        },
    },
};

const XRUST_BOOL_OR_OBJ_SCHEMA = {
    anyOf: [
        { type: 'boolean' },
        { type: 'object' },
    ],
};

const XRUST_FREEDOM_FIREWALL_SCHEMA = {
    title: 'Freedom Firewall Rules (XRUST / Xray)',
    type: 'array',
    description: 'Firewall rules for freedom outbound (replaces deprecated finalRules).',
    items: {
        type: 'object',
        properties: {
            action: { type: 'string', enum: ['allow', 'block'] },
            ip: { type: 'array', items: { type: 'string' } },
            port: { anyOf: [{ type: 'string' }, { type: 'integer' }] },
            network: { anyOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }] },
            delay: { anyOf: [{ type: 'string' }, { type: 'integer' }] },
            blockDelay: { anyOf: [{ type: 'string' }, { type: 'integer' }] },
            logLevel: XRUST_LOG_LEVEL_SCHEMA,
            reply: {
                type: 'object',
                additionalProperties: false,
                properties: {
                    type: { type: 'string', enum: ['none', 'http', 'custom'], default: 'none' },
                    customResponseData: { type: 'string', description: 'Base64-encoded custom response payload.' },
                },
            },
        },
    },
};

function patchXraySchema(schema) {
    const defs = schema.definitions || {};

    // 1. Root definition: add `version`, `hints`, `reverse`, and XRUST top-level fields
    if (typeof schema.$ref === 'string' && schema.$ref.startsWith('#/definitions/')) {
        const rootName = schema.$ref.slice('#/definitions/'.length);
        const rootDef = defs[rootName];
        if (rootDef && rootDef.properties) {
            if (!rootDef.properties.version) {
                rootDef.properties.version = XRUST_VERSION_SCHEMA;
            }
            if (!rootDef.properties.hints) {
                rootDef.properties.hints = XRUST_HINTS_SCHEMA;
            }
            if (!rootDef.properties.reverse) {
                rootDef.properties.reverse = XRUST_REVERSE_SCHEMA;
            }
            for (const topKey of ['autoRedirect', 'auto_redirect', 'autoRoute', 'auto_route']) {
                if (!rootDef.properties[topKey]) {
                    rootDef.properties[topKey] = XRUST_BOOL_OR_OBJ_SCHEMA;
                }
            }
            for (const topKey of ['ioUring', 'io_uring']) {
                if (!rootDef.properties[topKey]) {
                    rootDef.properties[topKey] = XRUST_IO_URING_SCHEMA;
                }
            }
            for (const topKey of ['probeDefense', 'probe_defense']) {
                if (!rootDef.properties[topKey]) {
                    rootDef.properties[topKey] = XRUST_PROBE_DEFENSE_SCHEMA;
                }
            }
            for (const topKey of ['language', 'lang']) {
                if (!rootDef.properties[topKey]) {
                    rootDef.properties[topKey] = XRUST_LANGUAGE_SCHEMA;
                }
            }
            if (!rootDef.properties.proxyGroups) {
                rootDef.properties.proxyGroups = {
                    type: 'array',
                    items: { type: 'object' },
                    description: 'XRUST proxy groups (Clash-compatible selector/urltest/fallback/load-balance).',
                };
            }
            if (!rootDef.properties.proxyProviders) {
                rootDef.properties.proxyProviders = {
                    anyOf: [{ type: 'object' }, { type: 'array', items: { type: 'object' } }],
                    description: 'XRUST proxy providers.',
                };
            }
        }
    }

    // 1b. ApiObject: add `type`, `mode`, `protocol`, `clash`
    const apiObj = defs.ApiObject || defs.APIObject;
    if (apiObj && apiObj.properties) {
        for (const k of ['type', 'mode', 'protocol']) {
            if (!apiObj.properties[k]) {
                apiObj.properties[k] = XRUST_API_MODE_SCHEMA;
            }
        }
        if (!apiObj.properties.clash) {
            apiObj.properties.clash = XRUST_API_CLASH_SCHEMA;
        }
    }

    // 1c. RoutingObject: add `ruleSet` / `rule_set` / `ruleSets`
    if (defs.RoutingObject && defs.RoutingObject.properties) {
        for (const rsKey of ['ruleSet', 'rule_set', 'ruleSets']) {
            if (!defs.RoutingObject.properties[rsKey]) {
                defs.RoutingObject.properties[rsKey] = XRUST_RULE_SET_DEF_SCHEMA;
            }
        }
    }

    // 2. RuleObject (routing rule branch): add tblocker fields + optional `type`
    const ruleObj = defs.RuleObject;
    if (ruleObj) {
        let routingBranch = null;
        if (Array.isArray(ruleObj.anyOf)) {
            routingBranch = ruleObj.anyOf.find(
                (b) => b && b.properties && ('outboundTag' in b.properties || 'balancerTag' in b.properties),
            );
        } else if (ruleObj.properties) {
            routingBranch = ruleObj;
        }

        if (routingBranch && routingBranch.properties) {
            if (!routingBranch.properties.type) {
                routingBranch.properties.type = {
                    type: 'string',
                    enum: ['field'],
                    default: 'field',
                    description: 'Routing rule type (optional, "field").',
                };
            }
            routingBranch.properties.action = XRUST_RULE_ACTION_SCHEMA;
            routingBranch.properties.ipBanDuration = XRUST_IP_BAN_DURATION_SCHEMA;
            routingBranch.properties.userBanDuration = XRUST_USER_BAN_DURATION_SCHEMA;
            routingBranch.properties.banScope = XRUST_BAN_SCOPE_SCHEMA;
            routingBranch.properties.globalBan = XRUST_GLOBAL_BAN_SCHEMA;
            for (const listKey of ['ruleSet', 'rule_set', 'ruleSets', 'processName', 'process_name', 'packageName', 'package_name', 'localOS']) {
                if (!routingBranch.properties[listKey]) {
                    routingBranch.properties[listKey] = XRUST_STRING_OR_ARRAY_SCHEMA;
                }
            }
            if (!routingBranch.properties.attrs) {
                routingBranch.properties.attrs = XRUST_RULE_ATTRS_SCHEMA;
            }
            if (!routingBranch.properties.uid) {
                routingBranch.properties.uid = XRUST_UID_MATCH_SCHEMA;
            }
        }
    }

    // 3. LogObject: add `inbounds`, `loglevel` alias, and allow "none"/"" in `maskAddress`
    const logObj = defs.LogObject;
    if (logObj && logObj.properties) {
        logObj.properties.inbounds = XRUST_LOG_INBOUNDS_SCHEMA;

        if (!logObj.properties.loglevel) {
            logObj.properties.loglevel = logObj.properties.logLevel
                ? JSON.parse(JSON.stringify(logObj.properties.logLevel))
                : XRUST_LOG_LEVEL_SCHEMA;
        }

        if (logObj.properties.maskAddress && Array.isArray(logObj.properties.maskAddress.anyOf)) {
            const existing = new Set(logObj.properties.maskAddress.anyOf.map((x) => x && x.const));
            if (!existing.has('none')) {
                logObj.properties.maskAddress.anyOf.unshift({ const: 'none' });
            }
            if (!existing.has('')) {
                logObj.properties.maskAddress.anyOf.unshift({ const: '' });
            }
        }
    }

    // 4. RealityObject / realitySettings: add `requireMlkem`
    const addRequireMlkem = (node) => {
        if (!node || typeof node !== 'object') return;
        if (node.properties && typeof node.properties === 'object') {
            if (!node.properties.requireMlkem) {
                node.properties.requireMlkem = XRUST_REQUIRE_MLKEM_SCHEMA;
            }
        }
        for (const key of ['anyOf', 'oneOf', 'allOf']) {
            if (Array.isArray(node[key])) {
                for (const branch of node[key]) {
                    if (branch && typeof branch.$ref === 'string' && branch.$ref.startsWith('#/definitions/')) {
                        addRequireMlkem(defs[branch.$ref.slice('#/definitions/'.length)]);
                    } else {
                        addRequireMlkem(branch);
                    }
                }
            }
        }
    };
    for (const [defName, defVal] of Object.entries(defs)) {
        if (/reality/i.test(defName)) {
            addRequireMlkem(defVal);
        }
        if (defVal && defVal.properties && defVal.properties.realitySettings) {
            const rs = defVal.properties.realitySettings;
            if (typeof rs.$ref === 'string' && rs.$ref.startsWith('#/definitions/')) {
                addRequireMlkem(defs[rs.$ref.slice('#/definitions/'.length)]);
            } else {
                addRequireMlkem(rs);
            }
        }
    }

    // 4b. TLSObject / tlsSettings: add `echServerKeys`, `acme`, `ktls`
    const addXrustTlsFields = (node) => {
        if (!node || typeof node !== 'object') return;
        if (node.properties && typeof node.properties === 'object') {
            if (!node.properties.echServerKeys) {
                node.properties.echServerKeys = XRUST_ECH_SERVER_KEYS_SCHEMA;
            }
            if (!node.properties.acme) {
                node.properties.acme = XRUST_TLS_ACME_SCHEMA;
            }
            if (!node.properties.ktls) {
                node.properties.ktls = XRUST_KTLS_SCHEMA;
            }
        }
        for (const key of ['anyOf', 'oneOf', 'allOf']) {
            if (Array.isArray(node[key])) {
                for (const branch of node[key]) {
                    if (branch && typeof branch.$ref === 'string' && branch.$ref.startsWith('#/definitions/')) {
                        addXrustTlsFields(defs[branch.$ref.slice('#/definitions/'.length)]);
                    } else {
                        addXrustTlsFields(branch);
                    }
                }
            }
        }
    };
    for (const [defName, defVal] of Object.entries(defs)) {
        if (/^tls/i.test(defName)) {
            addXrustTlsFields(defVal);
        }
        if (defVal && defVal.properties && defVal.properties.tlsSettings) {
            const ts = defVal.properties.tlsSettings;
            if (typeof ts.$ref === 'string' && ts.$ref.startsWith('#/definitions/')) {
                addXrustTlsFields(defs[ts.$ref.slice('#/definitions/'.length)]);
            } else {
                addXrustTlsFields(ts);
            }
        }
    }

    // 5. PolicyObject & LevelPolicyObject: add `levels` alias, `maxConnectionsPerUser`, and per-client speed shaping fields
    const policyObj = defs.PolicyObject;
    if (policyObj && policyObj.properties) {
        if (!policyObj.properties.levels) {
            policyObj.properties.levels = {
                type: 'object',
                description: 'Per-user-level policy map (standard Xray / XRUST key).',
                additionalProperties: { $ref: '#/definitions/LevelPolicyObject' },
            };
        }
        policyObj.properties.maxConnectionsPerUser = XRUST_MAX_CONN_PER_USER_SCHEMA;
        policyObj.properties.speedLimit = XRUST_SPEED_LIMIT_SCHEMA;
        policyObj.properties.uplinkSpeedLimit = XRUST_SPEED_LIMIT_SCHEMA;
        policyObj.properties.downlinkSpeedLimit = XRUST_SPEED_LIMIT_SCHEMA;
        policyObj.properties.speedBurst = XRUST_SPEED_BURST_SCHEMA;
        policyObj.properties.speedScope = XRUST_SPEED_SCOPE_SCHEMA;
        policyObj.properties.speedRedis = XRUST_SPEED_REDIS_SCHEMA;
    }
    const levelPolicyObj = defs.LevelPolicyObject;
    if (levelPolicyObj && levelPolicyObj.properties) {
        levelPolicyObj.properties.maxConnectionsPerUser = XRUST_MAX_CONN_PER_USER_SCHEMA;
        levelPolicyObj.properties.speedLimit = XRUST_SPEED_LIMIT_SCHEMA;
        levelPolicyObj.properties.uplinkSpeedLimit = XRUST_SPEED_LIMIT_SCHEMA;
        levelPolicyObj.properties.downlinkSpeedLimit = XRUST_SPEED_LIMIT_SCHEMA;
        levelPolicyObj.properties.speedBurst = XRUST_SPEED_BURST_SCHEMA;
    }

    // 6. VLESS Inbound settings (`clients` alias) & VLESS UserObject speed shaping fields
    if (defs.InboundConfigurationObject && Array.isArray(defs.InboundConfigurationObject.anyOf)) {
        for (const branch of defs.InboundConfigurationObject.anyOf) {
            if (!branch || !branch.properties) continue;
            // VLESS inbound branch
            if ('decryption' in branch.properties && 'users' in branch.properties && !branch.properties.clients) {
                branch.properties.clients = JSON.parse(JSON.stringify(branch.properties.users));
            }
            // TUN inbound branch: add XRUST native TUN fields
            if ('mtu' in branch.properties && 'autoSystemRoutingTable' in branch.properties) {
                for (const [k, v] of Object.entries(XRUST_TUN_EXTRA_PROPS)) {
                    if (!branch.properties[k]) {
                        branch.properties[k] = v;
                    }
                }
            }
        }
    }
    if (defs.UserObject && Array.isArray(defs.UserObject.anyOf)) {
        for (const branch of defs.UserObject.anyOf) {
            if (branch && branch.properties && 'id' in branch.properties && 'flow' in branch.properties) {
                branch.properties.speedLimit = XRUST_SPEED_LIMIT_SCHEMA;
                branch.properties.uplinkSpeedLimit = XRUST_SPEED_LIMIT_SCHEMA;
                branch.properties.downlinkSpeedLimit = XRUST_SPEED_LIMIT_SCHEMA;
                branch.properties.speedBurst = XRUST_SPEED_BURST_SCHEMA;
                if (!branch.properties.reverse) {
                    branch.properties.reverse = XRUST_VLESS_REVERSE_SCHEMA;
                }
            }
        }
    }

    // 7. InboundObject: add `mixed` + XRUST protocols and `smux`
    const addProtocolValues = (protoProp, values) => {
        if (!protoProp) return;
        if (Array.isArray(protoProp.anyOf)) {
            const existing = new Set(protoProp.anyOf.map((x) => x && x.const));
            for (const v of values) {
                if (!existing.has(v)) {
                    protoProp.anyOf.push({ const: v });
                    existing.add(v);
                }
            }
        } else if (Array.isArray(protoProp.enum)) {
            const existing = new Set(protoProp.enum);
            for (const v of values) {
                if (!existing.has(v)) {
                    protoProp.enum.push(v);
                    existing.add(v);
                }
            }
        }
    };
    if (defs.InboundObject && defs.InboundObject.properties) {
        addProtocolValues(defs.InboundObject.properties.protocol, ['mixed', ...XRUST_NEW_PROTOCOLS]);
        if (!defs.InboundObject.properties.smux) {
            defs.InboundObject.properties.smux = XRUST_SMUX_INBOUND_SCHEMA;
        }
    }

    // 7b. OutboundObject: add XRUST protocols, `smux`, `sendThrough`, `mux`
    if (defs.OutboundObject && defs.OutboundObject.properties) {
        addProtocolValues(defs.OutboundObject.properties.protocol, XRUST_NEW_PROTOCOLS);
        if (!defs.OutboundObject.properties.smux) {
            defs.OutboundObject.properties.smux = XRUST_SMUX_OUTBOUND_SCHEMA;
        }
        if (!defs.OutboundObject.properties.sendThrough) {
            defs.OutboundObject.properties.sendThrough = {
                type: 'string',
                description: 'Local IP address or interface for outbound connections.',
            };
        }
        if (!defs.OutboundObject.properties.mux) {
            defs.OutboundObject.properties.mux = {
                type: 'object',
                description: 'Multiplexing settings (supported on any outbound in XRUST).',
            };
        }
    }

    // 7c. Freedom OutboundConfigurationObject: add `firewall`
    if (defs.OutboundConfigurationObject && Array.isArray(defs.OutboundConfigurationObject.anyOf)) {
        for (const branch of defs.OutboundConfigurationObject.anyOf) {
            if (!branch || !branch.properties) continue;
            if ('domainStrategy' in branch.properties || 'targetStrategy' in branch.properties || 'redirect' in branch.properties) {
                if (!branch.properties.firewall) {
                    branch.properties.firewall = XRUST_FREEDOM_FIREWALL_SCHEMA;
                }
            }
        }
    }

    // 7d. DnsObject: add `enableParallelQuery`
    if (defs.DnsObject && defs.DnsObject.properties) {
        if (!defs.DnsObject.properties.enableParallelQuery) {
            defs.DnsObject.properties.enableParallelQuery = {
                type: 'boolean',
                default: false,
                description: 'Query DNS servers in parallel and return the first valid response (XRUST / Xray).',
            };
        }
    }

    // 8. SockoptObject: add `trustedProxyProtocolSources`, `customSockopt`, `ktls`
    if (defs.SockoptObject && defs.SockoptObject.properties) {
        if (!defs.SockoptObject.properties.trustedProxyProtocolSources) {
            defs.SockoptObject.properties.trustedProxyProtocolSources = XRUST_TRUSTED_PP_SOURCES_SCHEMA;
        }
        if (!defs.SockoptObject.properties.customSockopt) {
            defs.SockoptObject.properties.customSockopt = XRUST_CUSTOM_SOCKOPT_SCHEMA;
        }
        if (!defs.SockoptObject.properties.ktls) {
            defs.SockoptObject.properties.ktls = XRUST_KTLS_SCHEMA;
        }
    }

    // 9. ObservatoryObject: add `probeURL` alias (matching Xray/XRUST)
    if (defs.ObservatoryObject && defs.ObservatoryObject.properties) {
        if (!defs.ObservatoryObject.properties.probeURL && defs.ObservatoryObject.properties.probeUrl) {
            defs.ObservatoryObject.properties.probeURL = JSON.parse(JSON.stringify(defs.ObservatoryObject.properties.probeUrl));
        }
    }

    schema[SCHEMA_MARKER_KEY] = SCHEMA_MARKER_VAL;
    return schema;
}

// -----------------------------------------------------------------------------
// 2a. Core name in node versions (appended to wasm_exec.js with the validator).
//
// Remnawave Node reports the core version as semver.coerce() of the first line
// of 'rw-core version'. xrust puts its name there as a pre-release, so the
// panel API returns versions.xray = '26.11.10-xrust.v42'. The frontend prints
// that string as is (nodes table, node card, node details); the shim rewrites
// it in /api/ responses to 'xrust 26.11.10 (v42)'. Plain Xray versions
// ('26.11.10') are left alone. Fail-open: any error returns the original data.
//
// wasm_exec.js is a classic script in <head>, so it runs before the module
// bundle creates its axios instance (XHR adapter) or calls fetch.
// No backticks, '${' or backslashes below: this text lives in a template literal.
// -----------------------------------------------------------------------------
const CORE_NAME_SHIM = `
(() => {
    if (globalThis.__XRUST_CORE_NAME_INSTALLED__) return;
    globalThis.__XRUST_CORE_NAME_INSTALLED__ = true;

    const XRUST_VERSION = /^([0-9]+[.][0-9]+[.][0-9]+)-xrust(?:[.]([0-9A-Za-z.-]+))?$/;
    const MAX_DEPTH = 12;

    function prettyCoreVersion(value) {
        if (typeof value !== 'string') return value;
        const m = XRUST_VERSION.exec(value);
        if (!m) return value;
        return 'xrust ' + m[1] + (m[2] ? ' (' + m[2] + ')' : '');
    }

    // Rewrites every { versions: { xray: '...-xrust...' } } in place.
    // Returns the number of rewritten values.
    function rewriteTree(node, depth) {
        if (node === null || typeof node !== 'object' || depth > MAX_DEPTH) return 0;
        let changed = 0;
        if (Array.isArray(node)) {
            for (let i = 0; i < node.length; i++) changed += rewriteTree(node[i], depth + 1);
            return changed;
        }
        const versions = node.versions;
        if (versions && typeof versions === 'object' && typeof versions.xray === 'string') {
            const pretty = prettyCoreVersion(versions.xray);
            if (pretty !== versions.xray) {
                versions.xray = pretty;
                changed++;
            }
        }
        for (const key in node) {
            if (key === 'versions' || !Object.prototype.hasOwnProperty.call(node, key)) continue;
            const child = node[key];
            if (child !== null && typeof child === 'object') changed += rewriteTree(child, depth + 1);
        }
        return changed;
    }

    function isPanelApi(url) {
        try {
            if (!url) return false;
            const u = new URL(String(url), globalThis.location ? globalThis.location.href : undefined);
            if (globalThis.location && u.origin !== globalThis.location.origin) return false;
            return u.pathname.indexOf('/api/') === 0;
        } catch (_) {
            return false;
        }
    }

    // JSON text -> rewritten JSON text, or the same string if nothing to do.
    function rewriteText(text) {
        try {
            if (typeof text !== 'string' || text.indexOf('-xrust') === -1 || text.indexOf('"versions"') === -1) {
                return text;
            }
            const data = JSON.parse(text);
            return rewriteTree(data, 0) > 0 ? JSON.stringify(data) : text;
        } catch (_) {
            return text;
        }
    }

    globalThis.__xrustPrettyCoreVersion = prettyCoreVersion;
    globalThis.__xrustRewriteNodesJson = rewriteText;

    // --- XMLHttpRequest (axios XHR adapter reads responseText) ---------------
    try {
        const XHR = globalThis.XMLHttpRequest;
        const proto = XHR && XHR.prototype;
        const textDesc = proto && Object.getOwnPropertyDescriptor(proto, 'responseText');
        const respDesc = proto && Object.getOwnPropertyDescriptor(proto, 'response');
        const origOpen = proto && proto.open;
        if (proto && typeof origOpen === 'function' && textDesc && typeof textDesc.get === 'function') {
            const urlOf = (xhr) => {
                try {
                    return xhr.__xrustUrl || xhr.responseURL || '';
                } catch (_) {
                    return '';
                }
            };
            const doneOk = (xhr) => {
                try {
                    return xhr.readyState === 4;
                } catch (_) {
                    return false;
                }
            };
            proto.open = function (method, url) {
                try {
                    this.__xrustUrl = url;
                    this.__xrustRaw = undefined;
                    this.__xrustText = undefined;
                } catch (_) { /* fail-open */ }
                return origOpen.apply(this, arguments);
            };
            const rewrittenText = (xhr, raw) => {
                try {
                    if (typeof raw !== 'string' || !doneOk(xhr) || !isPanelApi(urlOf(xhr))) return raw;
                    if (xhr.__xrustRaw === raw) return xhr.__xrustText;
                    const out = rewriteText(raw);
                    xhr.__xrustRaw = raw;
                    xhr.__xrustText = out;
                    return out;
                } catch (_) {
                    return raw;
                }
            };
            Object.defineProperty(proto, 'responseText', {
                configurable: true,
                enumerable: textDesc.enumerable,
                get() {
                    return rewrittenText(this, textDesc.get.call(this));
                },
            });
            if (respDesc && typeof respDesc.get === 'function') {
                Object.defineProperty(proto, 'response', {
                    configurable: true,
                    enumerable: respDesc.enumerable,
                    get() {
                        const raw = respDesc.get.call(this);
                        try {
                            if (typeof raw === 'string') return rewrittenText(this, raw);
                            if (raw && typeof raw === 'object' && this.responseType === 'json'
                                && doneOk(this) && isPanelApi(urlOf(this))) {
                                rewriteTree(raw, 0);
                            }
                        } catch (_) { /* fail-open */ }
                        return raw;
                    },
                });
            }
        }
    } catch (_) { /* fail-open: leave XHR untouched */ }

    // --- fetch ----------------------------------------------------------------
    try {
        const origFetch = globalThis.fetch;
        const NativeResponse = globalThis.Response;
        if (typeof origFetch === 'function' && typeof NativeResponse === 'function' && !origFetch.__xrustWrapped) {
            const wrappedFetch = function (input, init) {
                const pending = origFetch.apply(this, arguments);
                let url = '';
                try {
                    url = typeof input === 'string' ? input : (input && input.url) || String(input);
                } catch (_) {
                    return pending;
                }
                if (!isPanelApi(url)) return pending;
                return pending.then((res) => {
                    try {
                        const type = (res.headers && res.headers.get('content-type')) || '';
                        if (!res.ok || type.indexOf('json') === -1 || res.bodyUsed) return res;
                        return res.clone().text().then((text) => {
                            try {
                                const out = rewriteText(text);
                                if (out === text) return res;
                                const headers = new Headers(res.headers);
                                headers.delete('content-length');
                                headers.delete('content-encoding');
                                const copy = new NativeResponse(out, {
                                    status: res.status,
                                    statusText: res.statusText,
                                    headers,
                                });
                                try {
                                    Object.defineProperty(copy, 'url', { value: res.url });
                                    Object.defineProperty(copy, 'redirected', { value: res.redirected });
                                } catch (_) { /* cosmetic */ }
                                return copy;
                            } catch (_) {
                                return res;
                            }
                        }, () => res);
                    } catch (_) {
                        return res;
                    }
                });
            };
            wrappedFetch.__xrustWrapped = true;
            globalThis.fetch = wrappedFetch;
        }
    } catch (_) { /* fail-open: leave fetch untouched */ }
})();
`;

// -----------------------------------------------------------------------------
// 2b. Neutral core labels in the panel locales (shared by Xray and xrust nodes).
// Only existing keys are replaced; a namespace marker tells status/apply apart.
// -----------------------------------------------------------------------------
const LOCALE_NS_FILE = 'remnawave.json';
const LOCALE_MARKER_KEY = 'x-xrust-patched';
const LOCALE_KEYS = {
    'use-nodes-table-widget.xray-v': {
        en: 'Core v.', ru: 'Ядро v.', fa: 'نسخه هسته', zh: '核心 V.',
    },
    'node-details-card.widget.xray-core-version': {
        en: 'Core version', ru: 'Версия ядра', fa: 'نسخه هسته', zh: '核心版本',
    },
    'node-stats.card.represents-the-uptime-of-the-xray-core': {
        en: 'Represents the uptime of the core', ru: 'Показывает аптайм ядра',
        fa: 'نشان‌دهنده آپتایم هسته', zh: '表示核心的运行时间',
    },
};
const LOCALE_LANGS = ['en', 'ru', 'fa', 'zh'];

// <frontend>/locales next to <frontend>/assets (served as /locales/<lng>/<ns>.json).
function localesDir() {
    if (process.env.XRUST_LOCALES_DIR) return process.env.XRUST_LOCALES_DIR;
    for (const candidate of [path.join(assetsDir, '..', 'locales'), path.join(assetsDir, 'locales')]) {
        if (fs.existsSync(candidate)) return candidate;
    }
    return null;
}

function localeFiles() {
    const dir = localesDir();
    if (!dir) return [];
    return LOCALE_LANGS
        .map((lng) => ({ lng, file: path.join(dir, lng, LOCALE_NS_FILE) }))
        .filter((entry) => fs.existsSync(entry.file));
}

function patchLocale(data, lng) {
    for (const [dotted, values] of Object.entries(LOCALE_KEYS)) {
        const keys = dotted.split('.');
        const leaf = keys.pop();
        let node = data;
        for (const key of keys) {
            node = node && typeof node === 'object' ? node[key] : undefined;
        }
        if (node && typeof node === 'object' && typeof node[leaf] === 'string' && values[lng]) {
            node[leaf] = values[lng];
        }
    }
    data[LOCALE_MARKER_KEY] = SCHEMA_MARKER_VAL;
    return data;
}

// -----------------------------------------------------------------------------
// 2c. Runtime WASM validator wrapper appended to wasm_exec.js
// -----------------------------------------------------------------------------
const WASM_SHIM = `
${PATCH_MARKER_START}
(() => {
    if (globalThis.__XRUST_PATCH_INSTALLED__) return;
    globalThis.__XRUST_PATCH_INSTALLED__ = true;

    const VALID_ACTIONS = new Set(['blocktraffic', 'banip', 'banuser']);
    const VALID_LOG_LEVELS = new Set(['', 'none', 'error', 'warning', 'info', 'debug']);
    const VALID_MASK_ADDR = new Set(['', 'none', 'quarter', 'half', 'full']);
    const VALID_INBOUND_LOG_KEYS = new Set(['inboundTag', 'access', 'error', 'loglevel', 'logLevel', 'maskAddress']);
    const VALID_VERSION_KEYS = new Set(['min', 'max']);
    const VALID_HINTS_KEYS = new Set(['enabled', 'bandwidth', 'interface', 'maxConnections', 'ttl', 'sampleIntervalMs']);
    const VALID_HINTS_BW_UNITS = new Set([
        '', 'b', 'bps', 'bit', 'bits', 'bit/s',
        'k', 'kbit', 'kbps', 'kbit/s',
        'm', 'mbit', 'mbps', 'mbit/s',
        'g', 'gbit', 'gbps', 'gbit/s',
        't', 'tbit', 'tbps', 'tbit/s',
        'kb/s', 'kbytes/s', 'mb/s', 'mbytes/s', 'gb/s', 'gbytes/s',
    ]);
    const VALID_REVERSE_KEYS = new Set(['bridges', 'portals']);
    const VALID_REVERSE_ENTRY_KEYS = new Set(['tag', 'domain']);
    const VALID_UDPHOP_MODES = new Set(['intervallocal', 'intervalremote', 'perconnremote']);
    const XRUST_ONLY_TCP_MASKS = new Set(['filter', 'realm', 'header/http', 'header/dns', 'noise', 'proxy-protocol']);
    const XRUST_ONLY_UDP_MASKS = new Set(['filter', 'udphop']);
    const VALID_BAN_SCOPES = new Set(['local', 'global']);
    const VALID_SPEED_SCOPES = new Set(['local', 'global']);
    const VALID_GLOBAL_BAN_KEYS = new Set(['url', 'token', 'headers', 'method', 'body', 'deduplication']);
    const VALID_SPEED_REDIS_KEYS = new Set(['url', 'nodeId', 'keyPrefix', 'syncIntervalMs', 'ttlSec']);
    const VALID_SMUX_INBOUND_KEYS = new Set(['brutal-opts', 'h2muxMaxReadFrameSize']);
    const VALID_SMUX_OUTBOUND_KEYS = new Set([
        'enabled', 'protocol', 'padding', 'onlyTCP',
        'maxConnections', 'minStreams', 'maxStreams', 'logicalHalfClose', 'brutal-opts',
    ]);
    const VALID_BRUTAL_KEYS = new Set(['enabled', 'up', 'down']);
    const VALID_SMUX_PROTOCOLS = new Set(['', 'smux', 'h2mux']);
    const VALID_HALF_CLOSE_MODES = new Set(['', 'off', 'auto', 'require']);
    const VALID_FIREWALL_REPLY_TYPES = new Set(['', 'none', 'http', 'custom']);
    const XRUST_ONLY_PROTOCOLS = new Set(['anytls', 'tuic', 'tuic5', 'shadowtls', 'naive', 'mieru', 'shadowquic', 'masque']);
    const VALID_API_MODES = new Set(['xray', 'clash', 'rest', 'both']);
    const VALID_API_CLASH_KEYS = new Set([
        'listen', 'secret', 'externalUi', 'external_ui', 'external-ui',
        'corsAllowOrigins', 'cors_allow_origins', 'access_control_allow_origin',
    ]);
    const VALID_PROBE_DEFENSE_KEYS = new Set([
        'enabled', 'maxFailures', 'windowSecs', 'banSecs', 'tarpitMs', 'maxEntries', 'webhookUrl',
    ]);
    const VALID_ACME_KEYS = new Set([
        'enabled', 'provider', 'directoryUrl', 'email', 'renewBeforeDays', 'challenge',
        'dnsProvider', 'apiToken', 'apiKey', 'apiEmail', 'webhookUrl', 'eabKid', 'eabHmacKey',
        'domains', 'certDir', 'certbotExtraArgs',
    ]);
    const VALID_CUSTOM_SOCKOPT_KEYS = new Set(['system', 'network', 'level', 'opt', 'value', 'type']);

    function isPlainObject(v) {
        return v !== null && typeof v === 'object' && !Array.isArray(v);
    }

    function isNonNegInt(v) {
        return typeof v === 'number' && Number.isInteger(v) && v >= 0;
    }

    function isValidIpv4(ip) {
        const parts = ip.split('.');
        if (parts.length !== 4) return false;
        for (const p of parts) {
            if (!/^[0-9]{1,3}$/.test(p)) return false;
            const n = Number(p);
            if (n < 0 || n > 255) return false;
        }
        return true;
    }

    function isValidIpv6(ip) {
        if (!ip || ip.indexOf(':') === -1) return false;
        if (!/^[0-9a-fA-F:.]+$/.test(ip)) return false;
        const halves = ip.split('::');
        if (halves.length > 2) return false;
        const groups = [];
        for (const half of halves) {
            if (!half) continue;
            for (const g of half.split(':')) {
                if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return false;
                groups.push(g);
            }
        }
        return halves.length === 2 ? groups.length < 8 : groups.length === 8;
    }

    function isValidIpOrCidr(str, requirePrefix) {
        if (typeof str !== 'string') return false;
        const s = str.trim();
        if (!s) return false;
        const slash = s.indexOf('/');
        if (slash === -1) {
            if (requirePrefix) return false;
            return isValidIpv4(s) || isValidIpv6(s);
        }
        const addr = s.slice(0, slash);
        const prefixStr = s.slice(slash + 1);
        if (!/^[0-9]{1,3}$/.test(prefixStr)) return false;
        const prefix = Number(prefixStr);
        if (isValidIpv4(addr)) return prefix >= 0 && prefix <= 32;
        if (isValidIpv6(addr)) return prefix >= 0 && prefix <= 128;
        return false;
    }

    function parseStringList(val, fieldName) {
        if (val === undefined || val === null) return { ok: true, items: [] };
        if (typeof val === 'string') {
            if (!val.trim()) return { ok: true, items: [] };
            return { ok: true, items: val.split(',').map((s) => s.trim()).filter(Boolean) };
        }
        if (Array.isArray(val)) {
            for (const item of val) {
                if (typeof item !== 'string') {
                    return { ok: false, error: fieldName + ' must be a string or array of strings' };
                }
            }
            return { ok: true, items: val.map((s) => s.trim()).filter(Boolean) };
        }
        return { ok: false, error: fieldName + ' must be a string or array of strings' };
    }

    function parseBanDuration(text, fieldName) {
        if (typeof text !== 'string') {
            return fieldName + ' must be a string (e.g. "30m", "1h30m", "1d")';
        }
        const trimmed = text.trim();
        if (!trimmed) return null;
        let rest = trimmed;
        let totalSecs = 0;
        const mult = { s: 1, m: 60, h: 3600, d: 86400 };
        while (rest.length > 0) {
            const m = /^([0-9]+)([a-zA-Z]+)/.exec(rest);
            if (!m) {
                return 'invalid ' + fieldName + ': ' + JSON.stringify(text) + ' (use s, m, h, or d)';
            }
            const val = Number(m[1]);
            const unit = m[2].toLowerCase();
            if (!Object.prototype.hasOwnProperty.call(mult, unit)) {
                return 'unsupported unit ' + JSON.stringify(m[2]) + ' in ' + fieldName + '; use s, m, h, or d';
            }
            totalSecs += val * mult[unit];
            rest = rest.slice(m[0].length);
        }
        if (!(totalSecs > 0)) {
            return fieldName + ' must be positive';
        }
        return null;
    }

    function validateVersion(ver) {
        if (ver === undefined || ver === null) return null;
        if (!isPlainObject(ver)) return 'version must be an object { "min", "max" }';
        for (const k of Object.keys(ver)) {
            if (!VALID_VERSION_KEYS.has(k)) {
                return 'unknown field "version.' + k + '"';
            }
            if (typeof ver[k] !== 'string') {
                return 'version.' + k + ' must be a string';
            }
            if (ver[k] !== '' && !/^[0-9]+(\\.[0-9]+)*$/.test(ver[k])) {
                return 'invalid version.' + k + ': ' + JSON.stringify(ver[k]);
            }
        }
        return null;
    }

    function validateHints(hints) {
        if (hints === undefined || hints === null) return null;
        if (!isPlainObject(hints)) return 'hints must be an object';
        for (const k of Object.keys(hints)) {
            if (!VALID_HINTS_KEYS.has(k)) {
                return 'unknown field "hints.' + k + '"';
            }
        }
        if (hints.enabled !== undefined && typeof hints.enabled !== 'boolean') {
            return 'hints.enabled must be a boolean';
        }
        if (hints.bandwidth !== undefined) {
            if (typeof hints.bandwidth !== 'string') {
                return 'hints.bandwidth must be a string';
            }
            const s = hints.bandwidth.trim();
            if (s !== '') {
                const m = /^([0-9]+(?:\\.[0-9]+)?)\\s*([a-zA-Z/]*)$/.exec(s);
                if (!m) {
                    return 'invalid hints.bandwidth: ' + JSON.stringify(hints.bandwidth);
                }
                const num = Number(m[1]);
                if (!Number.isFinite(num) || num <= 0) {
                    return 'hints.bandwidth must be positive: ' + JSON.stringify(hints.bandwidth);
                }
                const unit = m[2].toLowerCase();
                if (!VALID_HINTS_BW_UNITS.has(unit)) {
                    return 'unsupported hints.bandwidth unit: ' + JSON.stringify(m[2]);
                }
            }
        }
        if (hints.interface !== undefined && typeof hints.interface !== 'string') {
            return 'hints.interface must be a string';
        }
        if (hints.maxConnections !== undefined && !isNonNegInt(hints.maxConnections)) {
            return 'hints.maxConnections must be a non-negative integer';
        }
        if (hints.ttl !== undefined) {
            if (!isNonNegInt(hints.ttl) || hints.ttl > 255) {
                return 'hints.ttl must be an integer in 0..255';
            }
        }
        if (hints.sampleIntervalMs !== undefined && !isNonNegInt(hints.sampleIntervalMs)) {
            return 'hints.sampleIntervalMs must be a non-negative integer';
        }
        return null;
    }

    function validateReverse(rev) {
        if (rev === undefined || rev === null) return null;
        if (!isPlainObject(rev)) return 'reverse must be an object';
        for (const k of Object.keys(rev)) {
            if (!VALID_REVERSE_KEYS.has(k)) {
                return 'unknown field "reverse.' + k + '"';
            }
            if (!Array.isArray(rev[k])) {
                return 'reverse.' + k + ' must be an array';
            }
            for (let i = 0; i < rev[k].length; i++) {
                const entry = rev[k][i];
                const prefix = 'reverse.' + k + '[' + i + ']';
                if (!isPlainObject(entry)) return prefix + ' must be an object';
                for (const ek of Object.keys(entry)) {
                    if (!VALID_REVERSE_ENTRY_KEYS.has(ek)) {
                        return 'unknown field "' + prefix + '.' + ek + '"';
                    }
                }
                if (typeof entry.tag !== 'string' || !entry.tag) {
                    return prefix + '.tag must be a non-empty string';
                }
                if (typeof entry.domain !== 'string' || !entry.domain) {
                    return prefix + '.domain must be a non-empty string';
                }
            }
        }
        return null;
    }

    function validateAndSanitizeTunInbound(inb, prefix) {
        if (!isPlainObject(inb.settings)) return null;
        const s = inb.settings;
        if (s.name !== undefined) {
            if (typeof s.name !== 'string' || s.name.trim().length > 15 || s.name.indexOf('\\0') !== -1) {
                return prefix + '.settings.name must be a string <= 15 chars without NUL';
            }
        }
        if (s.mtu !== undefined) {
            if (!isNonNegInt(s.mtu) || s.mtu > 65535 || (s.mtu !== 0 && s.mtu < 576)) {
                return prefix + '.settings.mtu must be 0 or 576..65535';
            }
        }
        if (s.tunFd !== undefined && s.tunFd !== null) {
            if (typeof s.tunFd !== 'number' || !Number.isInteger(s.tunFd) || s.tunFd < -1) {
                return prefix + '.settings.tunFd must be an integer >= -1 or null';
            }
        }
        if (s.address !== undefined && s.address !== null) {
            const parsed = parseStringList(s.address, prefix + '.settings.address');
            if (!parsed.ok) return parsed.error;
            for (const cidr of parsed.items) {
                if (!isValidIpOrCidr(cidr, true)) {
                    return prefix + '.settings.address invalid CIDR: ' + JSON.stringify(cidr);
                }
            }
        }
        if (s.autoRoute !== undefined && typeof s.autoRoute !== 'boolean') {
            return prefix + '.settings.autoRoute must be a boolean';
        }
        if (s.packetInfo !== undefined && s.packetInfo !== null && typeof s.packetInfo !== 'boolean') {
            return prefix + '.settings.packetInfo must be a boolean or null';
        }
        for (const intKey of ['udpTimeout', 'maxTcpSessions', 'maxUdpSessions', 'userLevel']) {
            if (s[intKey] !== undefined && !isNonNegInt(s[intKey])) {
                return prefix + '.settings.' + intKey + ' must be a non-negative integer';
            }
        }
        for (const xrustKey of ['tunFd', 'address', 'autoRoute', 'packetInfo', 'udpTimeout', 'maxTcpSessions', 'maxUdpSessions']) {
            delete s[xrustKey];
        }
        return null;
    }

    function validateXrustFinalMask(mask, isUdp, prefix) {
        const t = typeof mask.type === 'string' ? mask.type : '';
        const s = mask.settings;
        if (t === 'filter') {
            if (s !== undefined && s !== null && !isPlainObject(s)) {
                return prefix + '.settings must be an object';
            }
            if (isPlainObject(s)) {
                for (const key of ['allowedSourceIPs', 'blockedSourceIPs']) {
                    if (s[key] !== undefined) {
                        if (!Array.isArray(s[key])) return prefix + '.settings.' + key + ' must be an array';
                        for (const item of s[key]) {
                            if (!isValidIpOrCidr(item, false)) {
                                return prefix + '.settings.' + key + ' invalid IP/CIDR: ' + JSON.stringify(item);
                            }
                        }
                    }
                }
            }
            return null;
        }
        if (t === 'realm') {
            if (!isPlainObject(s)) return prefix + '.settings is required for realm mask';
            if (typeof s.url !== 'string' || !/^realm(\\+http)?:\\/\\/[^@]+@[^/]+\\/.+/.test(s.url.trim())) {
                return prefix + '.settings.url must be realm://<token>@<host>/<id> or realm+http://<token>@<host>/<id>';
            }
            if (s.stunServers !== undefined && !Array.isArray(s.stunServers)) {
                return prefix + '.settings.stunServers must be an array';
            }
            return null;
        }
        if (t === 'udphop' && isUdp) {
            if (!isPlainObject(s)) return prefix + '.settings is required for udphop mask';
            if (typeof s.mode !== 'string' || !VALID_UDPHOP_MODES.has(s.mode.toLowerCase())) {
                return prefix + '.settings.mode must be intervalLocal, intervalRemote, or perConnRemote';
            }
            return null;
        }
        if (t === 'header/http' || t === 'header/dns' || t === 'noise' || t === 'proxy-protocol') {
            if (s !== undefined && s !== null && !isPlainObject(s)) {
                return prefix + '.settings must be an object';
            }
            if (t === 'proxy-protocol' && isPlainObject(s) && s.version !== undefined) {
                if (s.version !== 1 && s.version !== 2) {
                    return prefix + '.settings.version must be 1 or 2';
                }
            }
            return null;
        }
        return null;
    }

    const SPEED_RE = /^([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z/]+)$/;
    const VALID_SPEED_BIT_UNITS = new Set([
        'bit', 'bits', 'bps', 'kbit', 'kbits', 'kbps',
        'mbit', 'mbits', 'mbps', 'gbit', 'gbits', 'gbps',
        'tbit', 'tbits', 'tbps',
    ]);
    const VALID_SPEED_BYTE_UNITS = new Set([
        'B/s', 'KB/s', 'MB/s', 'GB/s', 'KiB/s', 'MiB/s', 'GiB/s',
    ]);
    const VALID_BURST_UNITS = new Set([
        '', 'b', 'kb', 'mb', 'gb', 'kib', 'mib', 'gib',
        'bit', 'bits', 'kbit', 'kbits', 'mbit', 'mbits', 'gbit', 'gbits',
    ]);

    function validateSpeedString(val, fieldName) {
        if (val === undefined || val === null) return null;
        if (typeof val !== 'string') return fieldName + ' must be a string';
        const s = val.trim();
        if (s === '' || s === '0') return null;
        const m = SPEED_RE.exec(s);
        if (!m) return fieldName + ' invalid speed format: ' + JSON.stringify(val);
        const unit = m[2];
        if (VALID_SPEED_BYTE_UNITS.has(unit)) return null;
        const lower = unit.toLowerCase();
        const norm = lower.endsWith('/s') ? lower.slice(0, -2) : lower;
        if (!VALID_SPEED_BIT_UNITS.has(norm)) {
            return fieldName + ' unsupported speed unit: ' + JSON.stringify(unit);
        }
        return null;
    }

    function validateBurstString(val, fieldName) {
        if (val === undefined || val === null) return null;
        if (typeof val !== 'string') return fieldName + ' must be a string';
        const s = val.trim();
        if (s === '' || s === '0') return null;
        const m = /^([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)$/.exec(s);
        if (!m || !VALID_BURST_UNITS.has(m[2].toLowerCase())) {
            return fieldName + ' invalid speedBurst format: ' + JSON.stringify(val);
        }
        return null;
    }

    function validateAndStripSpeedFields(obj, prefix) {
        if (!isPlainObject(obj)) return null;
        for (const k of ['speedLimit', 'uplinkSpeedLimit', 'downlinkSpeedLimit']) {
            if (obj[k] !== undefined) {
                const err = validateSpeedString(obj[k], prefix + '.' + k);
                if (err) return err;
                delete obj[k];
            }
        }
        if (obj.speedBurst !== undefined) {
            const err = validateBurstString(obj.speedBurst, prefix + '.speedBurst');
            if (err) return err;
            delete obj.speedBurst;
        }
        return null;
    }

    function validateBrutalOpts(opts, prefix) {
        if (opts === undefined || opts === null) return null;
        if (!isPlainObject(opts)) return prefix + ' must be an object';
        for (const k of Object.keys(opts)) {
            if (!VALID_BRUTAL_KEYS.has(k)) return 'unknown field "' + prefix + '.' + k + '"';
        }
        if (opts.enabled !== undefined && typeof opts.enabled !== 'boolean') {
            return prefix + '.enabled must be a boolean';
        }
        if (opts.up !== undefined && typeof opts.up !== 'string') {
            return prefix + '.up must be a string';
        }
        if (opts.down !== undefined && typeof opts.down !== 'string') {
            return prefix + '.down must be a string';
        }
        return null;
    }

    function validateGlobalBan(gb, prefix) {
        if (gb === undefined || gb === null) return null;
        if (!isPlainObject(gb)) return prefix + ' must be an object';
        for (const k of Object.keys(gb)) {
            if (!VALID_GLOBAL_BAN_KEYS.has(k)) return 'unknown field "' + prefix + '.' + k + '"';
        }
        if (typeof gb.url !== 'string' || !/^https?:\\/\\/\\S+$/.test(gb.url.trim())) {
            return prefix + '.url must be a valid http:// or https:// URL';
        }
        if (gb.token !== undefined && typeof gb.token !== 'string') return prefix + '.token must be a string';
        if (gb.headers !== undefined) {
            if (!isPlainObject(gb.headers)) return prefix + '.headers must be an object';
            for (const v of Object.values(gb.headers)) {
                if (typeof v !== 'string') return prefix + '.headers values must be strings';
            }
        }
        if (gb.method !== undefined && typeof gb.method !== 'string') return prefix + '.method must be a string';
        if (gb.body !== undefined && typeof gb.body !== 'string') return prefix + '.body must be a string';
        if (gb.deduplication !== undefined && !isNonNegInt(gb.deduplication)) {
            return prefix + '.deduplication must be a non-negative integer';
        }
        return null;
    }

    function validateSpeedRedis(sr, prefix) {
        if (sr === undefined || sr === null) return null;
        if (!isPlainObject(sr)) return prefix + ' must be an object';
        for (const k of Object.keys(sr)) {
            if (!VALID_SPEED_REDIS_KEYS.has(k)) return 'unknown field "' + prefix + '.' + k + '"';
        }
        if (typeof sr.url !== 'string' || !/^rediss?:\\/\\/\\S+$/.test(sr.url.trim())) {
            return prefix + '.url must be a valid redis:// or rediss:// URL';
        }
        if (sr.nodeId !== undefined && typeof sr.nodeId !== 'string') return prefix + '.nodeId must be a string';
        if (sr.keyPrefix !== undefined && typeof sr.keyPrefix !== 'string') return prefix + '.keyPrefix must be a string';
        if (sr.syncIntervalMs !== undefined && !isNonNegInt(sr.syncIntervalMs)) {
            return prefix + '.syncIntervalMs must be a non-negative integer';
        }
        if (sr.ttlSec !== undefined && !isNonNegInt(sr.ttlSec)) {
            return prefix + '.ttlSec must be a non-negative integer';
        }
        return null;
    }

    function validateProbeDefense(pd, prefix) {
        if (pd === undefined || pd === null) return null;
        if (!isPlainObject(pd)) return prefix + ' must be an object';
        for (const k of Object.keys(pd)) {
            if (!VALID_PROBE_DEFENSE_KEYS.has(k)) return 'unknown field "' + prefix + '.' + k + '"';
        }
        if (pd.enabled !== undefined && typeof pd.enabled !== 'boolean') {
            return prefix + '.enabled must be a boolean';
        }
        for (const intKey of ['maxFailures', 'windowSecs', 'banSecs', 'tarpitMs', 'maxEntries']) {
            if (pd[intKey] !== undefined && !isNonNegInt(pd[intKey])) {
                return prefix + '.' + intKey + ' must be a non-negative integer';
            }
        }
        if (pd.webhookUrl !== undefined && pd.webhookUrl !== null && typeof pd.webhookUrl !== 'string') {
            return prefix + '.webhookUrl must be a string';
        }
        return null;
    }

    function validateTlsAcme(acme, prefix) {
        if (acme === undefined || acme === null) return null;
        if (!isPlainObject(acme)) return prefix + ' must be an object';
        for (const k of Object.keys(acme)) {
            if (!VALID_ACME_KEYS.has(k)) return 'unknown field "' + prefix + '.' + k + '"';
        }
        if (acme.enabled !== undefined && typeof acme.enabled !== 'boolean') {
            return prefix + '.enabled must be a boolean';
        }
        if (acme.renewBeforeDays !== undefined && !isNonNegInt(acme.renewBeforeDays)) {
            return prefix + '.renewBeforeDays must be a non-negative integer';
        }
        if (acme.domains !== undefined && acme.domains !== null) {
            const p = parseStringList(acme.domains, prefix + '.domains');
            if (!p.ok) return p.error;
        }
        if (acme.certbotExtraArgs !== undefined && acme.certbotExtraArgs !== null) {
            if (!Array.isArray(acme.certbotExtraArgs) || acme.certbotExtraArgs.some((x) => typeof x !== 'string')) {
                return prefix + '.certbotExtraArgs must be an array of strings';
            }
        }
        return null;
    }

    function validateCustomSockopt(list, prefix) {
        if (list === undefined || list === null) return null;
        if (!Array.isArray(list)) return prefix + ' must be an array';
        for (let i = 0; i < list.length; i++) {
            const item = list[i];
            const itemPrefix = prefix + '[' + i + ']';
            if (!isPlainObject(item)) return itemPrefix + ' must be an object';
            for (const k of Object.keys(item)) {
                if (!VALID_CUSTOM_SOCKOPT_KEYS.has(k)) return 'unknown field "' + itemPrefix + '.' + k + '"';
            }
        }
        return null;
    }

    function validateAndSanitizeXrust(cfg) {
        if (!isPlainObject(cfg)) return null;

        // 1. version, hints, reverse, and XRUST top-level fields
        const verErr = validateVersion(cfg.version);
        if (verErr) return 'xrust: ' + verErr;
        if (cfg.version !== undefined) delete cfg.version;

        const hintsErr = validateHints(cfg.hints);
        if (hintsErr) return 'xrust: ' + hintsErr;
        if (cfg.hints !== undefined) delete cfg.hints;

        const revErr = validateReverse(cfg.reverse);
        if (revErr) return 'xrust: ' + revErr;
        if (cfg.reverse !== undefined) delete cfg.reverse;

        for (const langKey of ['language', 'lang']) {
            if (cfg[langKey] !== undefined && cfg[langKey] !== null) {
                if (typeof cfg[langKey] !== 'string') {
                    return 'xrust: ' + langKey + ' must be a string';
                }
                delete cfg[langKey];
            }
        }
        for (const pdKey of ['probeDefense', 'probe_defense']) {
            if (cfg[pdKey] !== undefined && cfg[pdKey] !== null) {
                const pdErr = validateProbeDefense(cfg[pdKey], 'xrust: ' + pdKey);
                if (pdErr) return pdErr;
                delete cfg[pdKey];
            }
        }
        for (const topKey of ['autoRedirect', 'auto_redirect', 'ioUring', 'io_uring', 'autoRoute', 'auto_route']) {
            if (cfg[topKey] !== undefined && cfg[topKey] !== null) {
                if (typeof cfg[topKey] !== 'boolean' && !isPlainObject(cfg[topKey])) {
                    return 'xrust: ' + topKey + ' must be a boolean or object';
                }
                delete cfg[topKey];
            }
        }
        if (cfg.proxyGroups !== undefined && cfg.proxyGroups !== null) {
            if (!Array.isArray(cfg.proxyGroups)) {
                return 'xrust: proxyGroups must be an array';
            }
            for (let i = 0; i < cfg.proxyGroups.length; i++) {
                if (!isPlainObject(cfg.proxyGroups[i])) {
                    return 'xrust: proxyGroups[' + i + '] must be an object';
                }
            }
            delete cfg.proxyGroups;
        }
        if (cfg.proxyProviders !== undefined && cfg.proxyProviders !== null) {
            if (!isPlainObject(cfg.proxyProviders) && !Array.isArray(cfg.proxyProviders)) {
                return 'xrust: proxyProviders must be an object or array';
            }
            delete cfg.proxyProviders;
        }

        // 1b. api: type/mode/protocol and clash
        if (isPlainObject(cfg.api)) {
            for (const k of ['type', 'mode', 'protocol']) {
                if (cfg.api[k] !== undefined && cfg.api[k] !== null) {
                    if (typeof cfg.api[k] !== 'string' || !VALID_API_MODES.has(cfg.api[k].toLowerCase())) {
                        return 'xrust: api.' + k + ' must be "xray", "clash", "rest", or "both"';
                    }
                    delete cfg.api[k];
                }
            }
            if (cfg.api.clash !== undefined && cfg.api.clash !== null) {
                if (!isPlainObject(cfg.api.clash)) {
                    return 'xrust: api.clash must be an object';
                }
                for (const k of Object.keys(cfg.api.clash)) {
                    if (!VALID_API_CLASH_KEYS.has(k)) {
                        return 'xrust: unknown field "api.clash.' + k + '"';
                    }
                }
                for (const sk of ['listen', 'secret', 'externalUi', 'external_ui', 'external-ui']) {
                    if (cfg.api.clash[sk] !== undefined && typeof cfg.api.clash[sk] !== 'string') {
                        return 'xrust: api.clash.' + sk + ' must be a string';
                    }
                }
                for (const ak of ['corsAllowOrigins', 'cors_allow_origins', 'access_control_allow_origin']) {
                    if (cfg.api.clash[ak] !== undefined) {
                        if (!Array.isArray(cfg.api.clash[ak])) {
                            return 'xrust: api.clash.' + ak + ' must be an array of strings';
                        }
                        for (let i = 0; i < cfg.api.clash[ak].length; i++) {
                            if (typeof cfg.api.clash[ak][i] !== 'string') {
                                return 'xrust: api.clash.' + ak + '[' + i + '] must be a string';
                            }
                        }
                    }
                }
                delete cfg.api.clash;
            }
        }

        // 2. log.inbounds[] and log.maskAddress = "none"
        if (isPlainObject(cfg.log)) {
            if (cfg.log.inbounds !== undefined) {
                if (!Array.isArray(cfg.log.inbounds)) {
                    return 'xrust: log.inbounds must be an array';
                }
                for (let i = 0; i < cfg.log.inbounds.length; i++) {
                    const entry = cfg.log.inbounds[i];
                    const prefix = 'xrust: log.inbounds[' + i + ']';
                    if (!isPlainObject(entry)) {
                        return prefix + ' must be an object';
                    }
                    for (const k of Object.keys(entry)) {
                        if (!VALID_INBOUND_LOG_KEYS.has(k)) {
                            return prefix + ': unknown field ' + JSON.stringify(k);
                        }
                    }
                    const tags = parseStringList(entry.inboundTag, prefix + '.inboundTag');
                    if (!tags.ok) return tags.error;
                    if (tags.items.length === 0) {
                        return prefix + '.inboundTag is required and must be non-empty';
                    }
                    if (entry.access !== undefined && typeof entry.access !== 'string') {
                        return prefix + '.access must be a string';
                    }
                    if (entry.error !== undefined && typeof entry.error !== 'string') {
                        return prefix + '.error must be a string';
                    }
                    const lvl = entry.loglevel !== undefined ? entry.loglevel : entry.logLevel;
                    if (lvl !== undefined) {
                        if (typeof lvl !== 'string' || !VALID_LOG_LEVELS.has(lvl.toLowerCase())) {
                            return prefix + '.loglevel invalid: ' + JSON.stringify(lvl);
                        }
                    }
                    if (entry.maskAddress !== undefined) {
                        if (typeof entry.maskAddress !== 'string' || !VALID_MASK_ADDR.has(entry.maskAddress.toLowerCase())) {
                            return prefix + '.maskAddress invalid: ' + JSON.stringify(entry.maskAddress);
                        }
                    }
                }
                delete cfg.log.inbounds;
            }
            if (typeof cfg.log.maskAddress === 'string' && cfg.log.maskAddress.toLowerCase() === 'none') {
                cfg.log.maskAddress = '';
            }
        }

        // 3. routing.ruleSet / routing.rule_set / routing.ruleSets & routing.rules[] extensions
        if (isPlainObject(cfg.routing)) {
            for (const rsKey of ['ruleSet', 'rule_set', 'ruleSets']) {
                if (cfg.routing[rsKey] !== undefined && cfg.routing[rsKey] !== null) {
                    if (!Array.isArray(cfg.routing[rsKey])) {
                        return 'xrust: routing.' + rsKey + ' must be an array';
                    }
                    for (let i = 0; i < cfg.routing[rsKey].length; i++) {
                        if (!isPlainObject(cfg.routing[rsKey][i])) {
                            return 'xrust: routing.' + rsKey + '[' + i + '] must be an object';
                        }
                    }
                    delete cfg.routing[rsKey];
                }
            }
        }
        if (isPlainObject(cfg.routing) && Array.isArray(cfg.routing.rules)) {
            let fallbackOutboundTag = 'direct';
            if (Array.isArray(cfg.outbounds)) {
                const firstTagged = cfg.outbounds.find((o) => isPlainObject(o) && typeof o.tag === 'string' && o.tag.length > 0);
                if (firstTagged) fallbackOutboundTag = firstTagged.tag;
            }

            for (let i = 0; i < cfg.routing.rules.length; i++) {
                const rule = cfg.routing.rules[i];
                if (!isPlainObject(rule)) continue;
                const prefix = 'xrust: routing.rules[' + i + ']';

                for (const listField of ['ruleSet', 'rule_set', 'ruleSets', 'processName', 'process_name', 'packageName', 'package_name', 'localOS']) {
                    if (rule[listField] !== undefined && rule[listField] !== null) {
                        const p = parseStringList(rule[listField], prefix + '.' + listField);
                        if (!p.ok) return p.error;
                        delete rule[listField];
                    }
                }
                if (rule.attrs !== undefined && rule.attrs !== null) {
                    if (!isPlainObject(rule.attrs)) {
                        return prefix + '.attrs must be an object';
                    }
                    for (const [ak, av] of Object.entries(rule.attrs)) {
                        if (typeof av !== 'string') {
                            return prefix + '.attrs.' + ak + ' must be a string';
                        }
                    }
                    delete rule.attrs;
                }
                if (rule.uid !== undefined && rule.uid !== null) {
                    const isValidUidItem = (v) => isNonNegInt(v) || typeof v === 'string';
                    if (Array.isArray(rule.uid)) {
                        for (let u = 0; u < rule.uid.length; u++) {
                            if (!isValidUidItem(rule.uid[u])) {
                                return prefix + '.uid[' + u + '] must be a non-negative integer or string';
                            }
                        }
                    } else if (!isValidUidItem(rule.uid)) {
                        return prefix + '.uid must be a non-negative integer, string, or array';
                    }
                    delete rule.uid;
                }

                const hasAction = rule.action !== undefined && rule.action !== null;
                const hasIpDur = rule.ipBanDuration !== undefined && rule.ipBanDuration !== null && rule.ipBanDuration !== '';
                const hasUserDur = rule.userBanDuration !== undefined && rule.userBanDuration !== null && rule.userBanDuration !== '';
                const hasBanScope = rule.banScope !== undefined && rule.banScope !== null;
                const hasGlobalBan = rule.globalBan !== undefined && rule.globalBan !== null;

                if (hasBanScope) {
                    if (typeof rule.banScope !== 'string' || !VALID_BAN_SCOPES.has(rule.banScope.toLowerCase())) {
                        return prefix + '.banScope must be "local" or "global"';
                    }
                    delete rule.banScope;
                }
                if (hasGlobalBan) {
                    const gbErr = validateGlobalBan(rule.globalBan, prefix + '.globalBan');
                    if (gbErr) return gbErr;
                    delete rule.globalBan;
                }

                if (!hasAction && !hasIpDur && !hasUserDur) continue;

                const parsed = parseStringList(rule.action, prefix + '.action');
                if (!parsed.ok) return parsed.error;

                if (parsed.items.length === 0) {
                    if (hasIpDur || hasUserDur) {
                        return prefix + ': ipBanDuration/userBanDuration requires action';
                    }
                } else {
                    let hasBlockTraffic = false;
                    for (const act of parsed.items) {
                        const lower = act.toLowerCase();
                        if (!VALID_ACTIONS.has(lower)) {
                            return prefix + ': unsupported rule action ' + JSON.stringify(act) + '; expected blockTraffic, banIP, or banUser';
                        }
                        if (lower === 'blocktraffic') hasBlockTraffic = true;
                    }
                    if (hasIpDur) {
                        const durErr = parseBanDuration(rule.ipBanDuration, prefix + '.ipBanDuration');
                        if (durErr) return durErr;
                    }
                    if (hasUserDur) {
                        const durErr = parseBanDuration(rule.userBanDuration, prefix + '.userBanDuration');
                        if (durErr) return durErr;
                    }

                    // XRUST allows omitting outboundTag/balancerTag when blockTraffic is set;
                    // supply a temporary outboundTag on the clone so Xray-core WASM Build() passes.
                    if (hasBlockTraffic && !rule.outboundTag && !rule.balancerTag) {
                        rule.outboundTag = fallbackOutboundTag;
                    }
                }

                delete rule.action;
                delete rule.ipBanDuration;
                delete rule.userBanDuration;
            }
        }

        // 4. streamSettings: realitySettings.requireMlkem, tlsSettings.echServerKeys, sockopt.trustedProxyProtocolSources, xrust finalmask layers
        const sanitizeStreamSettings = (stream, pathPrefix) => {
            if (!isPlainObject(stream)) return null;
            if (isPlainObject(stream.realitySettings) && stream.realitySettings.requireMlkem !== undefined) {
                if (typeof stream.realitySettings.requireMlkem !== 'boolean') {
                    return 'xrust: ' + pathPrefix + '.realitySettings.requireMlkem must be a boolean';
                }
                delete stream.realitySettings.requireMlkem;
            }
            if (isPlainObject(stream.tlsSettings)) {
                if (stream.tlsSettings.echServerKeys !== undefined && stream.tlsSettings.echServerKeys !== null) {
                    const echParsed = parseStringList(stream.tlsSettings.echServerKeys, 'xrust: ' + pathPrefix + '.tlsSettings.echServerKeys');
                    if (!echParsed.ok) return echParsed.error;
                    delete stream.tlsSettings.echServerKeys;
                }
                if (stream.tlsSettings.acme !== undefined && stream.tlsSettings.acme !== null) {
                    const acmeErr = validateTlsAcme(stream.tlsSettings.acme, 'xrust: ' + pathPrefix + '.tlsSettings.acme');
                    if (acmeErr) return acmeErr;
                    delete stream.tlsSettings.acme;
                }
                if (stream.tlsSettings.ktls !== undefined && stream.tlsSettings.ktls !== null) {
                    if (typeof stream.tlsSettings.ktls !== 'boolean') {
                        return 'xrust: ' + pathPrefix + '.tlsSettings.ktls must be a boolean';
                    }
                    delete stream.tlsSettings.ktls;
                }
            }
            if (isPlainObject(stream.sockopt)) {
                if (stream.sockopt.trustedProxyProtocolSources !== undefined) {
                    const srcs = stream.sockopt.trustedProxyProtocolSources;
                    if (!Array.isArray(srcs)) {
                        return 'xrust: ' + pathPrefix + '.sockopt.trustedProxyProtocolSources must be an array';
                    }
                    for (let k = 0; k < srcs.length; k++) {
                        if (!isValidIpOrCidr(srcs[k], true)) {
                            return 'xrust: ' + pathPrefix + '.sockopt.trustedProxyProtocolSources[' + k + '] invalid CIDR: ' + JSON.stringify(srcs[k]);
                        }
                    }
                    delete stream.sockopt.trustedProxyProtocolSources;
                }
                if (stream.sockopt.customSockopt !== undefined && stream.sockopt.customSockopt !== null) {
                    const csErr = validateCustomSockopt(stream.sockopt.customSockopt, 'xrust: ' + pathPrefix + '.sockopt.customSockopt');
                    if (csErr) return csErr;
                    delete stream.sockopt.customSockopt;
                }
                if (stream.sockopt.ktls !== undefined && stream.sockopt.ktls !== null) {
                    if (typeof stream.sockopt.ktls !== 'boolean') {
                        return 'xrust: ' + pathPrefix + '.sockopt.ktls must be a boolean';
                    }
                    delete stream.sockopt.ktls;
                }
            }
            if (isPlainObject(stream.finalmask)) {
                if (Array.isArray(stream.finalmask.tcp)) {
                    const kept = [];
                    for (let k = 0; k < stream.finalmask.tcp.length; k++) {
                        const m = stream.finalmask.tcp[k];
                        if (isPlainObject(m) && XRUST_ONLY_TCP_MASKS.has(m.type)) {
                            const mErr = validateXrustFinalMask(m, false, 'xrust: ' + pathPrefix + '.finalmask.tcp[' + k + ']');
                            if (mErr) return mErr;
                        } else {
                            kept.push(m);
                        }
                    }
                    if (kept.length > 0) {
                        stream.finalmask.tcp = kept;
                    } else {
                        delete stream.finalmask.tcp;
                    }
                }
                if (Array.isArray(stream.finalmask.udp)) {
                    const kept = [];
                    for (let k = 0; k < stream.finalmask.udp.length; k++) {
                        const m = stream.finalmask.udp[k];
                        if (isPlainObject(m) && XRUST_ONLY_UDP_MASKS.has(m.type)) {
                            const mErr = validateXrustFinalMask(m, true, 'xrust: ' + pathPrefix + '.finalmask.udp[' + k + ']');
                            if (mErr) return mErr;
                        } else {
                            kept.push(m);
                        }
                    }
                    if (kept.length > 0) {
                        stream.finalmask.udp = kept;
                    } else {
                        delete stream.finalmask.udp;
                    }
                }
                if (Object.keys(stream.finalmask).length === 0) {
                    delete stream.finalmask;
                }
            }
            for (const xhttpKey of ['xhttpSettings', 'splithttpSettings']) {
                const xhttp = stream[xhttpKey];
                if (isPlainObject(xhttp) && isPlainObject(xhttp.downloadSettings)) {
                    const dlErr = sanitizeStreamSettings(
                        xhttp.downloadSettings,
                        pathPrefix + '.' + xhttpKey + '.downloadSettings',
                    );
                    if (dlErr) return dlErr;
                }
            }
            return null;
        };
        for (const section of ['inbounds', 'outbounds']) {
            if (Array.isArray(cfg[section])) {
                for (let i = 0; i < cfg[section].length; i++) {
                    const entry = cfg[section][i];
                    if (isPlainObject(entry) && isPlainObject(entry.streamSettings)) {
                        const err = sanitizeStreamSettings(
                            entry.streamSettings,
                            section + '[' + i + '].streamSettings',
                        );
                        if (err) return err;
                    }
                }
            }
        }

        // 5. policy / policy.levels[N] (maxConnectionsPerUser + speed shaping + speedScope/speedRedis) & dns.enableParallelQuery
        if (isPlainObject(cfg.dns) && cfg.dns.enableParallelQuery !== undefined) {
            if (typeof cfg.dns.enableParallelQuery !== 'boolean') {
                return 'xrust: dns.enableParallelQuery must be a boolean';
            }
            delete cfg.dns.enableParallelQuery;
        }
        if (isPlainObject(cfg.policy)) {
            if (cfg.policy.maxConnectionsPerUser !== undefined) {
                if (!isNonNegInt(cfg.policy.maxConnectionsPerUser)) {
                    return 'xrust: policy.maxConnectionsPerUser must be a non-negative integer';
                }
                delete cfg.policy.maxConnectionsPerUser;
            }
            if (cfg.policy.speedScope !== undefined) {
                if (typeof cfg.policy.speedScope !== 'string' || !VALID_SPEED_SCOPES.has(cfg.policy.speedScope.toLowerCase())) {
                    return 'xrust: policy.speedScope must be "local" or "global"';
                }
                delete cfg.policy.speedScope;
            }
            if (cfg.policy.speedRedis !== undefined) {
                const srErr = validateSpeedRedis(cfg.policy.speedRedis, 'xrust: policy.speedRedis');
                if (srErr) return srErr;
                delete cfg.policy.speedRedis;
            }
            const topErr = validateAndStripSpeedFields(cfg.policy, 'xrust: policy');
            if (topErr) return topErr;
            if (isPlainObject(cfg.policy.levels)) {
                for (const lvlKey of Object.keys(cfg.policy.levels)) {
                    const lvl = cfg.policy.levels[lvlKey];
                    if (isPlainObject(lvl) && lvl.maxConnectionsPerUser !== undefined) {
                        if (!isNonNegInt(lvl.maxConnectionsPerUser)) {
                            return 'xrust: policy.levels.' + lvlKey + '.maxConnectionsPerUser must be a non-negative integer';
                        }
                        delete lvl.maxConnectionsPerUser;
                    }
                    const lvlErr = validateAndStripSpeedFields(
                        lvl,
                        'xrust: policy.levels.' + lvlKey,
                    );
                    if (lvlErr) return lvlErr;
                }
            }
        }
        if (Array.isArray(cfg.inbounds)) {
            for (let i = 0; i < cfg.inbounds.length; i++) {
                const inb = cfg.inbounds[i];
                if (!isPlainObject(inb)) continue;
                if (inb.protocol === 'tun') {
                    const tunErr = validateAndSanitizeTunInbound(inb, 'xrust: inbounds[' + i + ']');
                    if (tunErr) return tunErr;
                }
                if (inb.smux !== undefined && inb.smux !== null) {
                    const smuxPrefix = 'xrust: inbounds[' + i + '].smux';
                    if (!isPlainObject(inb.smux)) return smuxPrefix + ' must be an object';
                    for (const k of Object.keys(inb.smux)) {
                        if (!VALID_SMUX_INBOUND_KEYS.has(k)) return 'unknown field "' + smuxPrefix + '.' + k + '"';
                    }
                    if (inb.smux.h2muxMaxReadFrameSize !== undefined) {
                        const sz = inb.smux.h2muxMaxReadFrameSize;
                        if (!isNonNegInt(sz) || (sz !== 0 && (sz < 16384 || sz > 16777215))) {
                            return smuxPrefix + '.h2muxMaxReadFrameSize must be 0 or 16384..16777215';
                        }
                    }
                    const bErr = validateBrutalOpts(inb.smux['brutal-opts'], smuxPrefix + '.brutal-opts');
                    if (bErr) return bErr;
                    delete inb.smux;
                }
                if (isPlainObject(inb.settings)) {
                    for (const listKey of ['clients', 'users']) {
                        if (Array.isArray(inb.settings[listKey])) {
                            for (let j = 0; j < inb.settings[listKey].length; j++) {
                                const client = inb.settings[listKey][j];
                                const cPrefix = 'xrust: inbounds[' + i + '].settings.' + listKey + '[' + j + ']';
                                const cErr = validateAndStripSpeedFields(client, cPrefix);
                                if (cErr) return cErr;
                                if (isPlainObject(client) && client.reverse !== undefined && client.reverse !== null) {
                                    if (!isPlainObject(client.reverse) || typeof client.reverse.tag !== 'string' || !client.reverse.tag.trim()) {
                                        return cPrefix + '.reverse.tag must be a non-empty string';
                                    }
                                    delete client.reverse;
                                }
                            }
                        }
                    }
                }
                if (typeof inb.protocol === 'string' && XRUST_ONLY_PROTOCOLS.has(inb.protocol.toLowerCase())) {
                    if (inb.settings !== undefined && inb.settings !== null && !isPlainObject(inb.settings)) {
                        return 'xrust: inbounds[' + i + '].settings must be an object';
                    }
                    const stub = { port: 1080, protocol: 'socks', settings: {} };
                    if (typeof inb.tag === 'string' && inb.tag) stub.tag = inb.tag;
                    cfg.inbounds[i] = stub;
                }
            }
        }
        if (Array.isArray(cfg.outbounds)) {
            for (let i = 0; i < cfg.outbounds.length; i++) {
                const out = cfg.outbounds[i];
                if (!isPlainObject(out)) continue;
                const outPrefix = 'xrust: outbounds[' + i + ']';
                if (out.sendThrough !== undefined && out.sendThrough !== null) {
                    if (typeof out.sendThrough !== 'string') {
                        return outPrefix + '.sendThrough must be a string';
                    }
                    delete out.sendThrough;
                }
                if (out.mux !== undefined && out.mux !== null) {
                    if (!isPlainObject(out.mux)) {
                        return outPrefix + '.mux must be an object';
                    }
                    if (out.mux.enabled !== undefined && typeof out.mux.enabled !== 'boolean') {
                        return outPrefix + '.mux.enabled must be a boolean';
                    }
                    if (typeof out.protocol !== 'string' || out.protocol.toLowerCase() !== 'vless') {
                        delete out.mux;
                    }
                }
                if (out.smux !== undefined && out.smux !== null) {
                    const smuxPrefix = outPrefix + '.smux';
                    if (!isPlainObject(out.smux)) return smuxPrefix + ' must be an object';
                    for (const k of Object.keys(out.smux)) {
                        if (!VALID_SMUX_OUTBOUND_KEYS.has(k)) return 'unknown field "' + smuxPrefix + '.' + k + '"';
                    }
                    for (const bKey of ['enabled', 'padding', 'onlyTCP']) {
                        if (out.smux[bKey] !== undefined && typeof out.smux[bKey] !== 'boolean') {
                            return smuxPrefix + '.' + bKey + ' must be a boolean';
                        }
                    }
                    for (const iKey of ['maxConnections', 'minStreams', 'maxStreams']) {
                        if (out.smux[iKey] !== undefined && !isNonNegInt(out.smux[iKey])) {
                            return smuxPrefix + '.' + iKey + ' must be a non-negative integer';
                        }
                    }
                    const proto = typeof out.smux.protocol === 'string' ? out.smux.protocol.toLowerCase() : '';
                    if (out.smux.protocol !== undefined && (typeof out.smux.protocol !== 'string' || !VALID_SMUX_PROTOCOLS.has(proto))) {
                        return smuxPrefix + '.protocol must be "smux" or "h2mux"';
                    }
                    const hc = typeof out.smux.logicalHalfClose === 'string' ? out.smux.logicalHalfClose.toLowerCase() : '';
                    if (out.smux.logicalHalfClose !== undefined && (typeof out.smux.logicalHalfClose !== 'string' || !VALID_HALF_CLOSE_MODES.has(hc))) {
                        return smuxPrefix + '.logicalHalfClose must be "off", "auto", or "require"';
                    }
                    if (proto === 'h2mux' && hc && hc !== 'off') {
                        return smuxPrefix + '.logicalHalfClose is not supported with h2mux';
                    }
                    const bErr = validateBrutalOpts(out.smux['brutal-opts'], smuxPrefix + '.brutal-opts');
                    if (bErr) return bErr;
                    delete out.smux;
                }
                if (out.protocol === 'freedom' && isPlainObject(out.settings) && out.settings.firewall !== undefined) {
                    if (!Array.isArray(out.settings.firewall)) {
                        return outPrefix + '.settings.firewall must be an array';
                    }
                    for (let j = 0; j < out.settings.firewall.length; j++) {
                        const fr = out.settings.firewall[j];
                        const frPrefix = outPrefix + '.settings.firewall[' + j + ']';
                        if (!isPlainObject(fr)) return frPrefix + ' must be an object';
                        if (fr.reply !== undefined && fr.reply !== null) {
                            if (!isPlainObject(fr.reply)) return frPrefix + '.reply must be an object';
                            const rt = typeof fr.reply.type === 'string' ? fr.reply.type.toLowerCase() : '';
                            if (fr.reply.type !== undefined && (typeof fr.reply.type !== 'string' || !VALID_FIREWALL_REPLY_TYPES.has(rt))) {
                                return frPrefix + '.reply.type must be "none", "http", or "custom"';
                            }
                        }
                    }
                    delete out.settings.firewall;
                }
                if (out.protocol === 'vless' && isPlainObject(out.settings) && Array.isArray(out.settings.vnext)) {
                    for (let j = 0; j < out.settings.vnext.length; j++) {
                        const vn = out.settings.vnext[j];
                        if (!isPlainObject(vn) || !Array.isArray(vn.users)) continue;
                        for (let u = 0; u < vn.users.length; u++) {
                            const usr = vn.users[u];
                            if (isPlainObject(usr) && usr.reverse !== undefined && usr.reverse !== null) {
                                if (!isPlainObject(usr.reverse) || typeof usr.reverse.tag !== 'string' || !usr.reverse.tag.trim()) {
                                    return outPrefix + '.settings.vnext[' + j + '].users[' + u + '].reverse.tag must be a non-empty string';
                                }
                                delete usr.reverse;
                            }
                        }
                    }
                }
                if (typeof out.protocol === 'string' && XRUST_ONLY_PROTOCOLS.has(out.protocol.toLowerCase())) {
                    if (out.settings !== undefined && out.settings !== null && !isPlainObject(out.settings)) {
                        return outPrefix + '.settings must be an object';
                    }
                    const stub = { protocol: 'freedom', settings: {} };
                    if (typeof out.tag === 'string' && out.tag) stub.tag = out.tag;
                    cfg.outbounds[i] = stub;
                }
            }
        }

        return null;
    }

    function wrapXrayParseConfig(origFn) {
        if (typeof origFn !== 'function' || origFn.__xrustWrapped) return origFn;
        const wrapped = function (rawJson) {
            if (typeof rawJson !== 'string') {
                return origFn.apply(this, arguments);
            }
            let parsed;
            try {
                parsed = JSON.parse(rawJson);
            } catch (_) {
                return origFn.call(this, rawJson);
            }
            const xrustErr = validateAndSanitizeXrust(parsed);
            if (xrustErr) return xrustErr;
            return origFn.call(this, JSON.stringify(parsed));
        };
        wrapped.__xrustWrapped = true;
        return wrapped;
    }

    let currentParseFn = typeof globalThis.XrayParseConfig === 'function'
        ? wrapXrayParseConfig(globalThis.XrayParseConfig)
        : undefined;

    Object.defineProperty(globalThis, 'XrayParseConfig', {
        configurable: true,
        enumerable: true,
        get() {
            return currentParseFn;
        },
        set(fn) {
            currentParseFn = wrapXrayParseConfig(fn);
        },
    });
})();
${CORE_NAME_SHIM}
${PATCH_MARKER_END}
`;

// -----------------------------------------------------------------------------
// 3. File operations (idempotent backup / apply / restore / status)
// -----------------------------------------------------------------------------
function origPath(filePath) {
    return filePath + '.xrust.orig';
}

function ensureBackup(filePath) {
    const bak = origPath(filePath);
    if (!fs.existsSync(bak)) {
        fs.copyFileSync(filePath, bak);
    }
    return bak;
}

function checkStatus() {
    let allPatched = true;
    for (const name of SCHEMA_FILES) {
        const p = path.join(assetsDir, name);
        if (!fs.existsSync(p)) {
            console.log(`  ${name}: MISSING`);
            allPatched = false;
            continue;
        }
        const data = JSON.parse(fs.readFileSync(p, 'utf8'));
        const patched = data[SCHEMA_MARKER_KEY] === SCHEMA_MARKER_VAL;
        console.log(`  ${name}: ${patched ? 'PATCHED (' + SCHEMA_MARKER_VAL + ')' : 'ORIGINAL'}`);
        if (!patched) allPatched = false;
    }
    const wp = path.join(assetsDir, WASM_EXEC_FILE);
    if (!fs.existsSync(wp)) {
        console.log(`  ${WASM_EXEC_FILE}: MISSING`);
        allPatched = false;
    } else {
        const text = fs.readFileSync(wp, 'utf8');
        const patched = text.includes(PATCH_MARKER_START);
        console.log(`  ${WASM_EXEC_FILE}: ${patched ? 'PATCHED (' + SCHEMA_MARKER_VAL + ')' : 'ORIGINAL'}`);
        if (!patched) allPatched = false;
    }
    // Locales are optional: a panel build without them still gets the version rewrite.
    const locales = localeFiles();
    if (locales.length === 0) {
        console.log(`  locales/*/${LOCALE_NS_FILE}: MISSING (labels not patched)`);
    }
    for (const { lng, file } of locales) {
        let patched = false;
        try {
            patched = JSON.parse(fs.readFileSync(file, 'utf8'))[LOCALE_MARKER_KEY] === SCHEMA_MARKER_VAL;
        } catch (_) { /* unreadable counts as not patched */ }
        console.log(`  locales/${lng}/${LOCALE_NS_FILE}: ${patched ? 'PATCHED (' + SCHEMA_MARKER_VAL + ')' : 'ORIGINAL'}`);
        if (!patched) allPatched = false;
    }
    process.exit(allPatched ? 0 : 2);
}

function restoreFiles() {
    let restored = 0;
    const targets = [...SCHEMA_FILES, WASM_EXEC_FILE].map((name) => ({ name, p: path.join(assetsDir, name) }));
    const dir = localesDir();
    if (dir) {
        for (const lng of LOCALE_LANGS) {
            targets.push({ name: `locales/${lng}/${LOCALE_NS_FILE}`, p: path.join(dir, lng, LOCALE_NS_FILE) });
        }
    }
    for (const { name, p } of targets) {
        const bak = origPath(p);
        if (fs.existsSync(bak)) {
            fs.copyFileSync(bak, p);
            fs.unlinkSync(bak);
            console.log(`  restored ${name}`);
            restored++;
        } else {
            console.log(`  skip ${name} (no backup found)`);
        }
    }
    console.log(`Restored ${restored} file(s).`);
}

function applyPatch() {
    for (const name of SCHEMA_FILES) {
        const p = path.join(assetsDir, name);
        if (!fs.existsSync(p)) {
            console.error(`WARN: ${p} not found, skipping`);
            continue;
        }
        const bak = ensureBackup(p);
        const raw = fs.readFileSync(bak, 'utf8');
        const schema = JSON.parse(raw);
        patchXraySchema(schema);
        fs.writeFileSync(p, JSON.stringify(schema), 'utf8');
        console.log(`  patched ${name}`);
    }

    const wp = path.join(assetsDir, WASM_EXEC_FILE);
    if (!fs.existsSync(wp)) {
        console.error(`ERROR: ${wp} not found`);
        process.exit(1);
    }
    const bak = ensureBackup(wp);
    let js = fs.readFileSync(bak, 'utf8');
    const startIdx = js.search(/\/\/ === XRUST_PATCH_START[^\n]*/);
    if (startIdx !== -1) {
        js = js.slice(0, startIdx).trimEnd();
    }
    fs.writeFileSync(wp, js.trimEnd() + '\n' + WASM_SHIM, 'utf8');
    console.log(`  patched ${WASM_EXEC_FILE}`);

    // Labels are cosmetic: a broken or missing locale never fails the patch.
    const locales = localeFiles();
    if (locales.length === 0) {
        console.error(`WARN: locales/*/${LOCALE_NS_FILE} not found next to ${assetsDir}, labels not patched`);
    }
    for (const { lng, file } of locales) {
        try {
            const bak = ensureBackup(file);
            const data = patchLocale(JSON.parse(fs.readFileSync(bak, 'utf8')), lng);
            fs.writeFileSync(file, JSON.stringify(data, null, 2) + '\n', 'utf8');
            console.log(`  patched locales/${lng}/${LOCALE_NS_FILE}`);
        } catch (e) {
            console.error(`WARN: locales/${lng}/${LOCALE_NS_FILE} not patched: ${e && e.message}`);
        }
    }
}

if (mode === 'status') {
    checkStatus();
} else if (mode === 'restore') {
    restoreFiles();
} else if (mode === 'apply') {
    applyPatch();
} else {
    console.error('Unknown mode: ' + mode);
    process.exit(1);
}
NODE_EOF
}

run_patcher_in_container() {
    action="$1"
    emit_node_patcher | docker exec -i "$CONTAINER" node - "$action" "$ASSETS_IN_CONTAINER"
}

reload_panel_api() {
    # @fastify/static caches fs.stat (Content-Length / ETag) in memory;
    # a graceful PM2 reload of remnawave-api refreshes it with zero downtime.
    if docker exec "$CONTAINER" sh -c 'command -v pm2 >/dev/null 2>&1 && pm2 reload remnawave-api >/dev/null 2>&1'; then
        return 0
    fi
    return 1
}

run_patcher_local() {
    action="$1"
    dir="$2"
    command -v node >/dev/null 2>&1 || err "Local 'node' is required"
    emit_node_patcher | node - "$action" "$dir"
}

install_override_in_dir() {
    target_dir="$1"
    interactive_guard="${2:-0}"

    mkdir -p "$target_dir"
    override_file="${target_dir}/docker-compose.override.yml"
    override_marker="# Generated by patch-remnawave-xrust.sh"

    if [ -f "$override_file" ] && ! grep -qF "$override_marker" "$override_file" 2>/dev/null; then
        if [ "$interactive_guard" -eq 1 ]; then
            warn "$(t existing_ovr_warn)"
            if ! ask_yn "$(t overwrite_ovr_q)" n; then
                warn "$(t ovr_skipped)"
                return 1
            fi
        elif [ "$FORCE_OVERRIDE" -ne 1 ]; then
            warn "$(t existing_ovr_warn)"
            printf '%s\n' "Refusing to replace foreign $override_file without --force. Re-run with --force to back it up and replace it, or merge it manually." >&2
            return 1
        fi
        bak="${override_file}.bak.$(date +%Y%m%d-%H%M%S)"
        cp "$override_file" "$bak"
        info "$(t ovr_backed_up) $bak"
    fi

    script_dest="${target_dir}/patch-remnawave-xrust.sh"
    if [ -f "$0" ]; then
        self_abs="$(canon_dir "$(dirname "$0")")/$(basename "$0")"
        dest_abs="$(canon_dir "$target_dir")/patch-remnawave-xrust.sh"
        if [ "$self_abs" != "$dest_abs" ]; then
            cp "$0" "$script_dest"
            chmod +x "$script_dest"
        fi
    else
        err "Script was piped via stdin; save it to a file first (e.g. curl -fsSL <url> -o patch-remnawave-xrust.sh && sh patch-remnawave-xrust.sh)."
    fi

    service_name="$(detect_service_name "$target_dir")"

    cat > "$override_file" <<EOF
${override_marker}
# Automatically patches fresh Remnawave Panel assets for XRUST v49 on every
# container start and after every 'docker compose pull && docker compose up -d'.
# Fail-open: if a future Remnawave update breaks patching, stock assets are restored automatically.
# Rollback: rm -f docker-compose.override.yml && docker compose up -d
services:
  ${service_name}:
    volumes:
      - ./patch-remnawave-xrust.sh:/usr/local/bin/patch-remnawave-xrust.sh:ro
    entrypoint: ["/bin/sh", "/usr/local/bin/patch-remnawave-xrust.sh", "--entrypoint"]
EOF

    ok "$(t ovr_script_ok) $script_dest"
    ok "$(t ovr_file_ok) $override_file"
    info "$(t ovr_orig_untouch)"
    return 0
}

# ==============================================================================
# Interactive wizard
# ==============================================================================
run_interactive() {
    # Ensure we have a TTY
    if [ ! -r /dev/tty ]; then
        err "Interactive mode requires a terminal (/dev/tty). Use --live, --override, or --help."
    fi

    # 1. Language selection (arrow keys)
    if [ -z "$LANG_CODE" ]; then
        select_menu "Select language / Выберите язык:" "(↑/↓, Enter)" "Русский" "English"
        if [ "$MENU_IDX" -eq 0 ]; then
            LANG_CODE="ru"
        else
            LANG_CODE="en"
        fi
    fi

    printf "\n${CYAN}${BOLD}============================================================${NC}\n" >/dev/tty
    printf "${CYAN}${BOLD}  %s${NC}\n" "$(t banner_title)" >/dev/tty
    printf "${DIM}  %s${NC}\n" "$(t banner_sub)" >/dev/tty
    printf "${CYAN}${BOLD}============================================================${NC}\n" >/dev/tty

    # 2. Panel directory selection (auto-search + manual input)
    PANEL_DIR=""
    discovered="$(discover_panel_dirs || true)"

    while [ -z "$PANEL_DIR" ]; do
        if [ -n "$discovered" ]; then
            # Build positional args for select_menu via temp file to preserve spaces
            tmp_paths="$(mktemp)"
            tmp_labels="$(mktemp)"
            printf '%s\n' "$discovered" | while IFS='|' read -r p lbl; do
                [ -n "$p" ] || continue
                printf '%s\n' "$p" >> "$tmp_paths"
                printf '%s\n' "$lbl" >> "$tmp_labels"
            done

            # Load labels into positional parameters
            set --
            while IFS= read -r lbl; do
                set -- "$@" "$lbl"
            done < "$tmp_labels"
            manual_idx=$#
            set -- "$@" "$(t manual_dir_opt)"

            select_menu "$(t select_dir_title)" "$(t hint_arrows)" "$@"

            if [ "$MENU_IDX" -lt "$manual_idx" ]; then
                target_line=$((MENU_IDX + 1))
                PANEL_DIR="$(sed -n "${target_line}p" "$tmp_paths")"
            fi
            rm -f "$tmp_paths" "$tmp_labels"
        fi

        if [ -z "$PANEL_DIR" ]; then
            printf "\n${BOLD}%s${NC}" "$(t enter_dir_prompt)" >/dev/tty
            IFS= read -r manual_path </dev/tty || manual_path=""
            # Trim surrounding whitespace and trailing slash
            manual_path="$(printf '%s' "$manual_path" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; s#/$##')"
            [ -n "$manual_path" ] || continue
            if [ ! -d "$manual_path" ]; then
                warn "$(t dir_not_found) $manual_path"
                continue
            fi
            if ! has_compose_file "$manual_path"; then
                warn "$(t no_compose_warn)"
                if ! ask_yn "$(t use_dir_anyway)" n; then
                    continue
                fi
            fi
            PANEL_DIR="$(canon_dir "$manual_path")"
        fi
    done

    info "$(t selected_dir) $PANEL_DIR"

    # Detect container for live-patch
    if detect_container_optional; then
        info "$(t detected_ctr) $CONTAINER"
    else
        warn "$(t no_ctr_warn)"
        printf "${BOLD}%s${NC}" "$(t enter_ctr_prompt)" >/dev/tty
        IFS= read -r manual_ctr </dev/tty || manual_ctr=""
        manual_ctr="$(printf '%s' "$manual_ctr" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        if [ -n "$manual_ctr" ]; then
            CONTAINER="$manual_ctr"
        fi
    fi

    printf "\n" >/dev/tty

    # 3. Question 1: Patch running container in this session?
    DO_LIVE=0
    if [ -n "$CONTAINER" ]; then
        if ask_yn "$(t q_live)" y; then
            DO_LIVE=1
        fi
    fi

    # 4. Question 2: Auto-patch on every start / pull via docker-compose.override.yml?
    DO_OVERRIDE=0
    if ask_yn "$(t q_override)" y; then
        DO_OVERRIDE=1
    fi

    if [ "$DO_LIVE" -eq 0 ] && [ "$DO_OVERRIDE" -eq 0 ]; then
        info "$(t nothing_selected)"
        exit 0
    fi

    printf "\n" >/dev/tty

    # 5. Execute chosen actions
    if [ "$DO_LIVE" -eq 1 ]; then
        info "$(t live_applying) '$CONTAINER'..."
        run_patcher_in_container apply
        reload_panel_api || warn "Could not reload remnawave-api via pm2; restart container to flush static cache."
        ok "$(t live_done)"
    fi

    if [ "$DO_OVERRIDE" -eq 1 ]; then
        printf "\n" >/dev/tty
        info "$(t ovr_creating)"
        if install_override_in_dir "$PANEL_DIR" 1; then
            printf "\n" >/dev/tty
            if ask_yn "$(t q_apply_compose)" n; then
                info "$(t running_compose)"
                (cd "$PANEL_DIR" && docker compose up -d)
                ok "$(t compose_done)"
            else
                info "$(t activate_hint)"
                printf "  cd %s && docker compose up -d\n" "$PANEL_DIR"
            fi
            info "$(t rollback_hint)"
            printf "  cd %s && rm -f docker-compose.override.yml && docker compose up -d\n" "$PANEL_DIR"
        fi
    fi
}

# ==============================================================================
# Mode dispatch
# ==============================================================================
case "$MODE" in
    interactive)
        run_interactive
        ;;

    entrypoint)
        info "Auto-patching Remnawave Panel assets for XRUST v49 ($ASSETS_IN_CONTAINER)..."
        if [ -d "$ASSETS_IN_CONTAINER" ]; then
            if run_patcher_local apply "$ASSETS_IN_CONTAINER"; then
                ok "XRUST v49 panel patch applied."
            else
                warn "XRUST patch failed (possible breaking change in Remnawave). Restoring stock assets and continuing..."
                run_patcher_local restore "$ASSETS_IN_CONTAINER" >/dev/null 2>&1 || true
            fi
        else
            warn "Assets dir '$ASSETS_IN_CONTAINER' not found; skipping patch."
        fi
        if [ $# -eq 0 ]; then
            set -- pm2-runtime start ecosystem.config.js --env production
        fi
        exec /bin/sh "$ORIG_ENTRYPOINT" "$@"
        ;;

    dir)
        [ -d "$LOCAL_DIR" ] || err "Directory not found: $LOCAL_DIR"
        info "Patching local assets directory: $LOCAL_DIR"
        run_patcher_local apply "$LOCAL_DIR"
        ok "Done! Local assets patched for XRUST v49."
        ;;

    status)
        if [ -n "$LOCAL_DIR" ]; then
            [ -d "$LOCAL_DIR" ] || err "Directory not found: $LOCAL_DIR"
            info "Checking patch status in local directory '$LOCAL_DIR':"
            if run_patcher_local status "$LOCAL_DIR"; then
                ok "Local assets are patched for XRUST v49."
            else
                warn "Local assets are NOT fully patched."
                exit 2
            fi
        else
            detect_container
            info "Checking patch status in container '$CONTAINER' ($ASSETS_IN_CONTAINER):"
            if run_patcher_in_container status; then
                ok "Panel is patched for XRUST v49."
            else
                warn "Panel is NOT fully patched."
                exit 2
            fi
        fi
        ;;

    restore)
        if [ -n "$LOCAL_DIR" ]; then
            [ -d "$LOCAL_DIR" ] || err "Directory not found: $LOCAL_DIR"
            info "Restoring original unpatched assets in local directory '$LOCAL_DIR'..."
            run_patcher_local restore "$LOCAL_DIR"
            ok "Restored local assets!"
        else
            detect_container
            info "Restoring original unpatched assets in container '$CONTAINER'..."
            run_patcher_in_container restore
            reload_panel_api || warn "Could not reload remnawave-api via pm2; restart container to flush static cache."
            ok "Restored! Hard-refresh your browser (Ctrl+Shift+R)."
        fi
        ;;

    live)
        detect_container
        info "Live-patching container '$CONTAINER' ($ASSETS_IN_CONTAINER)..."
        run_patcher_in_container apply
        reload_panel_api || warn "Could not reload remnawave-api via pm2; restart container to flush static cache."
        ok "Done! Zero-downtime patch applied to '$CONTAINER'."
        info "Hard-refresh the panel in your browser (Ctrl+Shift+R)."
        ;;

    override)
        LANG_CODE="${LANG_CODE:-en}"
        detect_container_optional || true
        compose_dir=""
        if [ -n "$CONTAINER" ]; then
            compose_dir="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$CONTAINER" 2>/dev/null || true)"
        fi
        target_dir="${ARG1:-${compose_dir:-/opt/remnawave}}"
        install_override_in_dir "$target_dir" 0
        if [ -n "$CONTAINER" ]; then
            info "Applying live patch to running container '$CONTAINER'..."
            run_patcher_in_container apply
            reload_panel_api || warn "Could not reload remnawave-api via pm2; restart container to flush static cache."
        fi
        info "Activate auto-patch on every 'docker compose pull' by running:"
        printf "  cd %s && docker compose up -d\n" "$target_dir"
        info "Rollback anytime:"
        printf "  cd %s && rm -f docker-compose.override.yml && docker compose up -d\n" "$target_dir"
        ;;

    build)
        base_image="${ARG1:-remnawave/backend:3}"
        target_tag="${ARG2:-remnawave-xrust:latest}"
        tmp_dir="$(mktemp -d)"
        trap 'rm -rf "$tmp_dir"' EXIT

        emit_node_patcher > "${tmp_dir}/xrust-patch.js"
        cat > "${tmp_dir}/Dockerfile" <<EOF
FROM ${base_image}
COPY xrust-patch.js /tmp/xrust-patch.js
RUN node /tmp/xrust-patch.js apply ${ASSETS_IN_CONTAINER} && rm -f /tmp/xrust-patch.js
EOF

        info "Building patched image '${target_tag}' from '${base_image}'..."
        docker build -t "$target_tag" "$tmp_dir"
        ok "Built image: ${target_tag}"
        info "Set 'image: ${target_tag}' in your docker-compose.yml and run 'docker compose up -d'."
        ;;
esac
