#!/usr/bin/env bash
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
MAIN_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SCRIPT_DIR=$(CDPATH= cd -- "$MAIN_DIR/.." && pwd)
[[ "$(uname -s)" == Linux ]] || { echo 'Unsupported operating system.' >&2; exit 1; }
exec bash "$MAIN_DIR/run_all.sh" "$@"
