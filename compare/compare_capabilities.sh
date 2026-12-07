#!/usr/bin/env bash
# File capabilities across /: sudo getcap -r / (run this script as root).
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec python3 "$SCRIPT_DIR/compare_permissions.py" capabilities
