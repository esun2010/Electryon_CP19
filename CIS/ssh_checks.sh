#!/usr/bin/env bash
# Service CIS checks: the SSH server only.
#
# Every service has its own section on the dashboard, so a scenario that does
# not use a service never inspects it. This wrapper narrows the audit to SSH
# and writes its own report:
#     sudo bash CIS/ssh_checks.sh
#     log/cis_service_ssh_log.txt
set -uo pipefail
AUDIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

export CIS_SERVICES=ssh
export CIS_SERVICE_TITLE='SSH Server'
export CIS_SERVICE_LOG=cis_service_ssh_log.txt

exec bash "$AUDIT_DIR/service_cis_checks.sh"
