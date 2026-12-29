#!/usr/bin/env bash
# Offline base-pack key generation. Keep secret material out of xtrace and argv.
set +x
set -euo pipefail
umask 077
die() { echo "$*" >&2; exit 1; }
[[ $# == 1 && -n $1 ]] || die "Usage: bash pmev-keygen.sh OUTPUT.key"
cd -P -- "$(dirname -- "$1")" || exit 1
file="./$(basename -- "$1")"
parent=$PWD
while :; do
    [[ ! -e "$parent/.git" ]] || die "Refusing output inside a Git working tree"
    [[ $parent != / ]] || break
    parent=$(dirname -- "$parent")
done
[[ ! -e $file && ! -L $file ]] || die "Output already exists"

hex() { od -An -v -tx1 | tr -d ' \n'; }
pem=$(openssl genpkey -algorithm ED25519)
# Accept only the exact RFC 8410 PKCS#8 and SPKI encodings.
priv=$(printf '%s\n' "$pem" | openssl pkey -outform DER | hex)
pub=$(printf '%s\n' "$pem" | openssl pkey -pubout -outform DER | hex)
[[ $priv =~ ^302e020100300506032b657004220420[0-9a-f]{64}$ &&
   $pub =~ ^302a300506032b6570032100[0-9a-f]{64}$ ]] ||
    die "Unexpected Ed25519 DER encoding"
# Publish via hard link so a concurrent creator cannot be overwritten.
tmp=$(mktemp ./.pmev-key.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
printf 'pmev-release-key-v1\n%s\n' "${priv:32}" > "$tmp"
ln -T -- "$tmp" "$file"
printf '%s\n' "${pub:24}"
