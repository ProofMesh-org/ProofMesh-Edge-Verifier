#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
key=$dir/test.key
gen() { bash "$here/pmev-keygen.sh" "$1"; }
pub=$(gen "$key")
[[ $(stat -c %a "$key") == 600 ]]
[[ $(head -1 "$key") == pmev-release-key-v1 ]]
[[ $pub =~ ^[0-9a-f]{64}$ ]]
# Reconstruct PKCS#8 independently from the saved seed.
actual=$(python3 - "$key" <<'PY' | openssl pkey -inform DER -pubout -outform DER | od -An -tx1 -v | tr -d ' \n'
import sys
with open(sys.argv[1]) as file:
    _, seed = file.read().splitlines()
assert len(seed) == 64
sys.stdout.buffer.write(bytes.fromhex("302e020100300506032b657004220420" + seed))
PY
)
[[ $actual == "302a300506032b6570032100$pub" ]]
cp "$key" "$dir/copy"
if gen "$key"; then exit 1; fi
cmp "$key" "$dir/copy"
ln -s "$dir/missing" "$dir/link"
if gen "$dir/link"; then exit 1; fi
[[ ! -e $dir/missing ]]
mkdir -p "$dir/repo/.git" "$dir/repo/sub"
if gen "$dir/repo/sub/key"; then exit 1; fi
if command -v pmev-pack >/dev/null; then
    [[ $(pmev-pack public "$key") == "$pub" ]]
fi
echo OK
