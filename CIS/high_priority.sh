#!/usr/bin/env bash
# High-priority CIS checks only.
#
# The dashboard's High Priority section runs this script; the runner writes
# log/cis_primary_log.txt. The full audit (CIS/cis_check.sh) writes one log per
# section instead: cis_primary_log.txt, cis_lesser_priority_log.txt and
# cis_low_priority_log.txt.
set -uo pipefail

AUDIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

export CIS_TIERS=primary
exec bash "$AUDIT_DIR/cis_check.sh"
