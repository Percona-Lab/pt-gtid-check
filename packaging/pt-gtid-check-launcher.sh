#!/bin/sh
# pt-gtid-check launcher for the Linux bundle: runs the binary built for this machine's architecture.
# The bundle holds this script (as pt-gtid-check) next to pt-gtid-check-linux-amd64 and pt-gtid-check-linux-arm64.
# It may be called through a symlink (e.g. /usr/local/bin/pt-gtid-check), so resolve its real location first.
self=$(readlink -f "$0" 2>/dev/null || echo "$0")
dir=$(dirname "$self")
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "pt-gtid-check: no binary for architecture $(uname -m) (supported: x86_64, aarch64)" >&2; exit 1 ;;
esac
exec "$dir/pt-gtid-check-linux-$arch" "$@"
