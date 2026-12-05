#!/usr/bin/env bash
# Service CIS checks: the Apache HTTP Server only.
#
# Every service has its own section on the dashboard, so a scenario that does
# not use a service never inspects it. This wrapper narrows the audit to Apache
# and writes its own report:
#     sudo bash CIS/apache_checks.sh
#     log/cis_service_apache_log.txt
set -uo pipefail
AUDIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

export CIS_SERVICES=apache
export CIS_SERVICE_TITLE='Apache HTTP Server'
export CIS_SERVICE_LOG=cis_service_apache_log.txt

exec bash "$AUDIT_DIR/service_cis_checks.sh"
