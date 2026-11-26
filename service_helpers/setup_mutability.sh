#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT_DIR/config/logging.sh"
[[ $EUID -eq 0 ]] || { echo 'Run this helper as root.' >&2; exit 1; }
init_logging
listing=''
trap 'audit_status=$?; [[ -z "$listing" ]] || rm -f -- "$listing"; log "END exit=$audit_status"' EXIT

source "$ROOT_DIR/service_helpers/startup_repair.sh"
# These account databases must remain replaceable by user/group management
# and package tools when they carry immutable or append-only flags.
repair_immutable_files || exit 1
