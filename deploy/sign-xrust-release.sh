#!/bin/sh
# sign-xrust-release.sh: офлайн-подпись релизного артефакта XRUST для xrust-auto.
#
# Создаёт рядом с бинарником:
#   <binary>.sha256      — "<sha256>  <binary name>"
#   <binary>.sha256.sig  — отсоединённая RSA-SHA256 подпись файла .sha256
#
# Приватный ключ НИКОГДА не хранится в репозитории. Путь передаётся через
# --key или XRUST_RELEASE_SIGNING_KEY; публичный ключ, зашитый в
# deploy/xrust-auto/xrust-updater.sh, должен соответствовать этому ключу.
#
# Пример:
#   sh deploy/sign-xrust-release.sh --tag v43 --key /secure/xrust-release.key \
#       dist/xrust-v43-linux-x86_64
#
# Публикация: загрузить в GitHub Release бинарник, .sha256 и .sha256.sig.
# Без валидной подписи (или явного XRUST_PIN_SHA256) updater откажется
# устанавливать обновление.

set -eu

usage() {
    cat <<'EOF'
Usage: sign-xrust-release.sh --tag TAG [--key KEY] [--output-dir DIR] BINARY

  --tag TAG         Release tag the binary belongs to (for example v43).
  --key KEY         RSA private key PEM. Default: $XRUST_RELEASE_SIGNING_KEY.
  --output-dir DIR  Where to write .sha256 and .sha256.sig (default: binary dir).
  BINARY            xrust-<TAG>-linux-<arch> regular executable/artifact.

Optional: XRUST_RELEASE_PUBLIC_KEY=/path/to/release-pub.pem verifies that the
signing key matches the pinned public key before publishing artifacts.
EOF
}

die() { printf 'sign-xrust-release: %s\n' "$*" >&2; exit 1; }

key=${XRUST_RELEASE_SIGNING_KEY:-}
tag=
outdir=
binary=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --key)
            [ "$#" -ge 2 ] || die "--key needs a value"
            key=$2
            shift 2
            ;;
        --tag)
            [ "$#" -ge 2 ] || die "--tag needs a value"
            tag=$2
            shift 2
            ;;
        --output-dir)
            [ "$#" -ge 2 ] || die "--output-dir needs a value"
            outdir=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            die "unknown option: $1"
            ;;
        *)
            [ -z "$binary" ] || die "only one binary can be signed per invocation"
            binary=$1
            shift
            ;;
    esac
done
if [ "$#" -gt 0 ]; then
    [ -z "$binary" ] || die "only one binary can be signed per invocation"
    binary=$1
    shift
    [ "$#" -eq 0 ] || die "unexpected extra arguments"
fi

[ -n "$binary" ] || { usage >&2; exit 2; }
[ -n "$tag" ] || die "--tag is required"
case "$tag" in ''|.*|-*|*..*|*[!A-Za-z0-9._-]*) die "invalid release tag: $tag" ;; esac
[ -n "$key" ] || die "private key missing: pass --key or set XRUST_RELEASE_SIGNING_KEY"
[ -f "$key" ] && [ -r "$key" ] || die "private key is not a readable file"
[ -f "$binary" ] && [ ! -L "$binary" ] || die "binary must be a regular non-symlink file"
command -v openssl >/dev/null 2>&1 || die "openssl is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"

base=$(basename "$binary")
case "$base" in
    "xrust-$tag-linux-"*) ;;
    *) die "binary name '$base' does not match xrust-$tag-linux-<arch>" ;;
esac
outdir=${outdir:-$(dirname "$binary")}
mkdir -p "$outdir" || die "cannot create output directory: $outdir"
checksum="$outdir/$base.sha256"
signature="$checksum.sig"
tmp_checksum="$checksum.tmp.$$"
tmp_signature="$signature.tmp.$$"
tmp_pubkey=
cleanup() {
    rm -f "$tmp_checksum" "$tmp_signature"
    [ -z "$tmp_pubkey" ] || rm -f "$tmp_pubkey"
}
trap cleanup EXIT HUP INT TERM

digest=$(sha256sum "$binary" | awk '{ print $1 }')
case "$digest" in
    *[!0-9a-f]*|'') die "sha256sum returned an invalid digest" ;;
esac
[ "${#digest}" -eq 64 ] || die "sha256sum returned an invalid digest length"
printf '%s  %s\n' "$digest" "$base" > "$tmp_checksum"
openssl dgst -sha256 -sign "$key" -out "$tmp_signature" "$tmp_checksum" \
    || die "openssl signing failed"

# Refuse to emit artifacts that do not verify with the intended public key.
tmp_pubkey=$(mktemp "${TMPDIR:-/tmp}/xrust-release-pub.XXXXXX") || die "mktemp failed"
if [ -n "${XRUST_RELEASE_PUBLIC_KEY:-}" ]; then
    cp "${XRUST_RELEASE_PUBLIC_KEY}" "$tmp_pubkey" || die "cannot read XRUST_RELEASE_PUBLIC_KEY"
else
    openssl pkey -in "$key" -pubout -out "$tmp_pubkey" 2>/dev/null \
        || die "cannot derive public key"
fi
openssl dgst -sha256 -verify "$tmp_pubkey" -signature "$tmp_signature" "$tmp_checksum" >/dev/null 2>&1 \
    || die "generated signature does not verify with the selected public key"
fingerprint=$(openssl pkey -pubin -in "$tmp_pubkey" -outform DER 2>/dev/null \
    | sha256sum | awk '{ print $1 }')

mv -f "$tmp_checksum" "$checksum"
mv -f "$tmp_signature" "$signature"
printf 'signed: %s\n' "$binary"
printf 'sha256: %s\n' "$digest"
printf 'checksum: %s\n' "$checksum"
printf 'signature: %s\n' "$signature"
printf 'public-key-spki-sha256: %s\n' "$fingerprint"
