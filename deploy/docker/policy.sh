#!/bin/sh
set -eu
case " $* " in
  *" up "*) ;;
  *" metadata "*) echo '{"up":{},"down":{}}'; exit 0 ;;
  *) exit 0 ;;
esac
cd "$(dirname "$0")"
# Load just the reviewed profile. Never pass the worker token to sudo.
if [ "$(id -u)" = 0 ]; then
    exec /usr/sbin/apparmor_parser -r ./pmev-worker.apparmor >&2
fi
exec sudo /usr/sbin/apparmor_parser -r ./pmev-worker.apparmor >&2
