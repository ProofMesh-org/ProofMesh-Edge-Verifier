#!/bin/sh
set -eu

if [ "$(cat /proc/self/attr/current)" != "pmev-worker (enforce)" ]; then
    echo "Load the enforcing pmev-worker AppArmor profile before starting Compose." >&2
    exit 1
fi

# Reuse the existing volume owner when migrating from file-based secrets.
uid=${PMEV_UID:-$(stat -c %u "$HOME")}
gid=${PMEV_GID:-$(stat -c %g "$HOME")}
[ "$uid" != 0 ] || uid=1000
[ "$gid" != 0 ] || gid=1000
for id in "$uid" "$gid"; do
    case "$id" in ''|0*|*[!0-9]*) echo "expected positive numeric UID/GID" >&2; exit 2;; esac
done
case "${1:-}" in
    start|benchmark) ;;
    *) exit 2 ;;
esac

# Only delegate a child of this container's private cgroup. No host mounts.
cg=/sys/fs/cgroup
if [ "$(cat /proc/self/cgroup)" != "0::/" ] || [ ! -w "$cg/cgroup.subtree_control" ]; then
    echo "PMEV needs a writable private cgroup v2 namespace. Use the native worker on unsupported hosts." >&2
    exit 1
fi
limit=$(cat "$cg/memory.max")
if [ "$(cat "$cg/memory.swap.max")" != 0 ] || [ "$limit" = max ]; then
    echo "PMEV requires a finite memory limit and swap disabled." >&2
    exit 1
fi
mkdir "$cg/worker"
echo "$$" > "$cg/worker/cgroup.procs"
echo '+memory +pids' > "$cg/cgroup.subtree_control"
cd "$cg/worker"
chown "$uid:$gid" . cgroup.procs cgroup.threads cgroup.subtree_control
chown "$uid:$gid" "$HOME"
cd "$HOME"
if [ "$1" = start ]; then
    PMEV_WORKER_TOKEN=$(cat /run/secrets/token)
    [ -n "$PMEV_WORKER_TOKEN" ] || { echo "set PMEV_TOKEN in .env" >&2; exit 1; }
    export PMEV_WORKER_TOKEN
fi
umask 077
exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
    pmev-worker "$1" --config /tools/lean-4.36.0/config.json
