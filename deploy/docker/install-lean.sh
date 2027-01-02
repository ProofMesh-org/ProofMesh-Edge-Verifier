#!/bin/sh
set -eu
cd /tools
version=4.36.0
dest=lean-$version
if [ -x "$dest/bin/lean" ] && [ -s "$dest/config.json" ]; then
    exit 0
fi
fetch() {
    curl --fail --silent --show-error --location --retry 3 --proto '=https' --proto-redir '=https' "$1" -o "$2"
}
tmp=$(mktemp -d /tools/.install.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
file=lean-$version-linux.tar.zst
digest=2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb
fetch "https://github.com/leanprover/lean4/releases/download/v$version/$file" "$tmp/$file"
echo "$digest  $tmp/$file" | sha256sum -c -
mkdir "$tmp/tree"
tar --zstd -xf "$tmp/$file" -C "$tmp/tree" --strip-components=1 --no-same-owner
"$tmp/tree/bin/lean" --version | grep -F "version $version,"
fetch https://github.com/ProofMesh-org/pmev-packs-pilot/releases/download/worker-pilot-v0.4.0/worker-config.example.json "$tmp/pilot"
echo "ff232f4facc1f47f8c471d9b412c6be2f03d0c4e00d749950d98326d2b312d31  $tmp/pilot" | sha256sum -c -
jq -e 'select(.server_url=="https://proofmesh.goldbach.tech") |
  del(.update_feed_url,.kproof_export,.p2p) |
  .toolchains={"leanprover/lean4:v4.36.0":"/tools/lean-4.36.0"}' "$tmp/pilot" > "$tmp/tree/config.json"
mv -T "$tmp/tree" "$dest"
