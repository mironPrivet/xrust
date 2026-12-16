#!/bin/sh
# Собирает самодостаточный install.sh из installer.in.sh и трёх скриптов. Запуск: sh build-installer.sh
set -eu
cd "$(dirname "$0")"
for f in installer.in.sh xray-wrapper.sh xrust-updater.sh xrust-apply.sh; do [ -f "$f" ] || { echo "нет $f" >&2; exit 1; }; done
for f in xray-wrapper.sh xrust-updater.sh xrust-apply.sh; do
    for m in XRUST_PAYLOAD_WRAPPER XRUST_PAYLOAD_UPDATER XRUST_PAYLOAD_APPLY; do
        grep -qx "$m" "$f" && { echo "$f содержит маркер $m" >&2; exit 1; }
    done
done
python3 - <<'E'
t = open('installer.in.sh', encoding='utf-8').read()
for key, src in (('WRAPPER', 'xray-wrapper.sh'), ('UPDATER', 'xrust-updater.sh'), ('APPLY', 'xrust-apply.sh')):
    body = open(src, encoding='utf-8').read().rstrip('\n')
    t = t.replace('@@%s@@' % key, body)
open('install.sh', 'w', encoding='utf-8', newline='\n').write(t)
E
chmod 755 install.sh
dash -n install.sh 2>/dev/null || sh -n install.sh
echo "install.sh собран: $(wc -l < install.sh) строк, sha256 $(sha256sum install.sh | cut -c1-16)"
