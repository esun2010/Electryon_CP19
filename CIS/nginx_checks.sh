#!/usr/bin/env bash
# Service CIS checks: Nginx only.
#
# Every service has its own section on the dashboard, so a scenario that does
# not use a service never inspects it. This wrapper narrows the audit to Nginx
# and writes its own report:
#     sudo bash CIS/nginx_checks.sh
#     log/cis_service_nginx_log.txt
set -uo pipefail
AUDIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

export CIS_SERVICES=nginx
export CIS_SERVICE_TITLE='Nginx'
export CIS_SERVICE_LOG=cis_service_nginx_log.txt

exec bash "$AUDIT_DIR/service_cis_checks.sh"
