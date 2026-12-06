#!/usr/bin/env bash
# Service CIS checks: read-only verification of the SSH, web server and
# database service configuration.
#
# Every check belongs to one service, and every service has its own subsection
# of the report. The report and log are divided into a high-priority and a
# medium-priority section, and each service subsection lists all of its failed
# checks before the ones that passed:
#     sudo bash CIS/service_cis_checks.sh
#     log/cis_service_log.txt
#
# Nothing here changes the system: the checks only read configuration files,
# file ownership, listening state and the database catalog.
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
export LC_ALL=C
hash -r

AUDIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd -- "$AUDIT_DIR/.." && pwd -P)"
LOG_DIR=${CIS_LOG_DIR:-$PROJECT_DIR/log}

(($# == 0)) || {
    printf 'Usage: sudo bash CIS/service_cis_checks.sh\n' >&2
    exit 1
}

source "$AUDIT_DIR/lib.sh"
source "$AUDIT_DIR/service_lib.sh"

PRIORITIES=(high medium)
declare -A PRIORITY_LABEL=([high]='High Priority' [medium]='Medium Priority')

# Every service has its own dashboard section, so a run can skip the services a
# scenario does not use (nginx, for example) and never inspect them at all.
# CIS_SERVICES narrows the run to the requested services.
declare -A SERVICE_KEYS=(
    ['SSH Server']=ssh
    ['SSH Key Security']=ssh
    ['Apache HTTP Server']=apache
    [Nginx]=nginx
    [MariaDB]=mariadb
    [MySQL]=mysql
)
declare -A SERVICE_SELECTED=()
selection=${CIS_SERVICES:-ssh apache nginx mariadb mysql}
selection=${selection//,/ }
for service_name in $selection; do
    case $service_name in
        ssh|apache|nginx|mariadb|mysql) SERVICE_SELECTED[$service_name]=1 ;;
        *)
            printf 'Unknown service: %s (expected ssh, apache, nginx, mariadb or mysql)\n' \
                "$service_name" >&2
            exit 1
            ;;
    esac
done
[[ -n ${SERVICE_SELECTED[*]:-} ]] || {
    printf 'No service was selected\n' >&2
    exit 1
}

# A wrapper names its own report and title; the combined run uses the defaults.
SERVICE_TITLE=${CIS_SERVICE_TITLE:-services}
SERVICE_LOG_NAME=${CIS_SERVICE_LOG:-cis_service_log.txt}
case $SERVICE_LOG_NAME in
    ''|*/*)
        printf 'Invalid service log name: %s\n' "$SERVICE_LOG_NAME" >&2
        exit 1
        ;;
esac

SVC_PRIORITY=()
SVC_SERVICE=()
SVC_ITEM=()
SVC_HANDLER=()

# cis_service_register <priority> <service> <check> <handler>
cis_service_register() {
    local priority=$1 service=$2 item=$3 handler=$4 key
    key=${SERVICE_KEYS[$service]:-}
    if [[ -z $key ]]; then
        printf 'Unknown service name: %s\n' "$service" >&2
        exit 1
    fi
    # A service this run does not cover is registered but never run.
    [[ -n ${SERVICE_SELECTED[$key]:-} ]] || return 0
    case $priority in
        high|medium) ;;
        *)
            printf 'Unknown service check priority: %s\n' "$priority" >&2
            exit 1
            ;;
    esac
    SVC_PRIORITY+=("$priority")
    SVC_SERVICE+=("$service")
    SVC_ITEM+=("$item")
    SVC_HANDLER+=("$handler")
}

SERVICE_MODULES=(
    checks/service_ssh.sh
    checks/service_ssh_keys.sh
    checks/service_apache.sh
    checks/service_nginx.sh
    checks/service_mariadb.sh
    checks/service_mysql.sh
)

LOAD_ERRORS=()
for module in "${SERVICE_MODULES[@]}"; do
    if [[ ! -f $AUDIT_DIR/$module || -L $AUDIT_DIR/$module ]]; then
        LOAD_ERRORS+=("$module is missing|check definitions could not be loaded")
        continue
    fi
    if ! source "$AUDIT_DIR/$module"; then
        LOAD_ERRORS+=("$module could not be loaded|check definitions could not be loaded")
    fi
done

# Keep report lines single-line and readable, whatever a check printed.
clean_text() {
    local text=$1
    text=${text//$'\r'/ }
    text=${text//$'\t'/ }
    text=${text//$'\n'/; }
    text=${text#${text%%[![:space:]]*}}
    text=${text%${text##*[![:space:]]}}
    while [[ $text == *'; ;'* ]]; do
        text=${text//'; ;'/;}
    done
    ((${#text} <= 400)) || text="${text:0:397}..."
    printf '%s\n' "$text"
}

declare -A PRIORITY_COUNT=([high]=0 [medium]=0)
declare -A RESULT_COUNT=([pass]=0 [fail]=0 [skip]=0 [error]=0)
declare -A PRIORITY_PASS=([high]=0 [medium]=0)
declare -A PRIORITY_FAIL=([high]=0 [medium]=0)
declare -A PRIORITY_SKIP=([high]=0 [medium]=0)
declare -A PRIORITY_ERROR=([high]=0 [medium]=0)

if ((${#SVC_ITEM[@]} == 0)); then
    printf 'No service CIS checks were registered\n' >&2
    exit 1
fi

printf 'Service CIS checks (%s): %s checks\n' "$SERVICE_TITLE" "${#SVC_ITEM[@]}"
if ((EUID != 0)); then
    printf 'warning: not running as root; checks that need privileged reads will be reported as [error]\n'
fi

SVC_STATUS=()
SVC_REASON=()

for ((index = 0; index < ${#SVC_ITEM[@]}; index++)); do
    priority=${SVC_PRIORITY[index]}
    service=${SVC_SERVICE[index]}
    item=${SVC_ITEM[index]}
    handler=${SVC_HANDLER[index]}
    PRIORITY_COUNT[$priority]=$(( ${PRIORITY_COUNT[$priority]:-0} + 1 ))
    if ! declare -F "$handler" >/dev/null 2>&1; then
        SVC_STATUS[index]=error
        SVC_REASON[index]="check handler $handler is not defined"
        RESULT_COUNT[error]=$(( ${RESULT_COUNT[error]:-0} + 1 ))
        PRIORITY_ERROR[$priority]=$(( ${PRIORITY_ERROR[$priority]:-0} + 1 ))
        printf '[error] %s: %s - check handler %s is not defined\n' \
            "$service" "$item" "$handler"
        continue
    fi
    # The subshell keeps a check's own failures away from the runner.
    reason=$( ( "$handler" ) </dev/null 2>&1 )
    status=$?
    reason=$(clean_text "$reason")
    case $status in
        0)
            SVC_STATUS[index]=pass
            ;;
        1)
            SVC_STATUS[index]=fail
            [[ -n $reason ]] || reason='the configured value is not the expected one'
            ;;
        3)
            SVC_STATUS[index]=skip
            [[ -n $reason ]] || reason='the service is not present on this system'
            ;;
        *)
            SVC_STATUS[index]=error
            [[ -n $reason ]] || reason="unexpected exit status $status"
            ;;
    esac
    result=${SVC_STATUS[index]}
    SVC_REASON[index]=$reason
    RESULT_COUNT[$result]=$(( ${RESULT_COUNT[$result]:-0} + 1 ))
    case $result in
        pass) PRIORITY_PASS[$priority]=$(( ${PRIORITY_PASS[$priority]:-0} + 1 )) ;;
        fail) PRIORITY_FAIL[$priority]=$(( ${PRIORITY_FAIL[$priority]:-0} + 1 )) ;;
        skip) PRIORITY_SKIP[$priority]=$(( ${PRIORITY_SKIP[$priority]:-0} + 1 )) ;;
        error) PRIORITY_ERROR[$priority]=$(( ${PRIORITY_ERROR[$priority]:-0} + 1 )) ;;
    esac
    if [[ -n $reason ]]; then
        printf '[%s] %s: %s - %s\n' "$result" "$service" "$item" "$reason"
    else
        printf '[%s] %s: %s\n' "$result" "$service" "$item"
    fi
done

# Services in the order their first check was registered, per section.
priority_services() {
    local priority=$1 index service seen=()
    for ((index = 0; index < ${#SVC_ITEM[@]}; index++)); do
        [[ ${SVC_PRIORITY[index]} == "$priority" ]] || continue
        service=${SVC_SERVICE[index]}
        [[ " ${seen[*]} " == *" $service "* ]] && continue
        seen+=("$service")
    done
    ((${#seen[@]})) && printf '%s\n' "${seen[@]}"
    return 0
}

underline() {
    local text=$1 mark=$2
    printf '%*s' "${#text}" '' | tr ' ' "$mark"
    printf '\n'
}

print_result_line() {
    local index=$1
    case ${SVC_STATUS[index]} in
        pass)
            printf '  [pass]  %s\n' "${SVC_ITEM[index]}"
            ;;
        *)
            printf '  [%s] %s - %s\n' "${SVC_STATUS[index]}" \
                "${SVC_ITEM[index]}" "${SVC_REASON[index]}"
            ;;
    esac
}

print_priority_section() {
    local priority=$1 service index status
    local -a services=()
    mapfile -t services < <(priority_services "$priority")
    printf '\n%s\n' "${PRIORITY_LABEL[$priority]}"
    underline "${PRIORITY_LABEL[$priority]}" '='
    for service in "${services[@]}"; do
        printf '\n%s\n' "$service"
        underline "$service" '-'
        # Every service lists its failures first, then its passing checks, so
        # the report never mixes the two into one list.
        for status in fail error skip pass; do
            for ((index = 0; index < ${#SVC_ITEM[@]}; index++)); do
                [[ ${SVC_PRIORITY[index]} == "$priority" ]] || continue
                [[ ${SVC_SERVICE[index]} == "$service" ]] || continue
                [[ ${SVC_STATUS[index]} == "$status" ]] || continue
                print_result_line "$index"
            done
        done
    done
    return 0
}

service_log_path() {
    printf '%s/%s\n' "$LOG_DIR" "$SERVICE_LOG_NAME"
}

# One log for the service checks, divided into a high-priority and a
# medium-priority section with a subsection per service.
write_service_log() {
    local log_file temporary pretty priority index
    log_file=$(service_log_path)
    [[ -d $LOG_DIR ]] || mkdir -p -- "$LOG_DIR" || return 1
    [[ ! -L $log_file && ( ! -e $log_file || -f $log_file ) ]] || {
        printf 'Refusing unsafe log path: %s\n' "$log_file" >&2
        return 1
    }
    temporary=$(mktemp -- "${log_file}.XXXXXX") || return 1
    pretty=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -n 1 | tr -d '"')
    if ! {
        printf 'Service CIS checks: %s\n' "$SERVICE_TITLE"
        printf 'host: %s\n' "$(uname -n 2>/dev/null || printf unknown)"
        printf 'generated: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        printf 'distribution: %s\n' "${pretty:-unknown}"
        printf 'checks: %s (high %s, medium %s)\n' "${#SVC_ITEM[@]}" \
            "${PRIORITY_COUNT[high]}" "${PRIORITY_COUNT[medium]}"
        printf 'passed %s, failed %s, not applicable %s, error %s\n' \
            "${RESULT_COUNT[pass]}" "${RESULT_COUNT[fail]}" \
            "${RESULT_COUNT[skip]}" "${RESULT_COUNT[error]}"
        for priority in "${PRIORITIES[@]}"; do
            print_priority_section "$priority"
        done
        if ((${#LOAD_ERRORS[@]})); then
            printf '\nChecks that could not be loaded\n'
            underline 'Checks that could not be loaded' '-'
            for index in "${!LOAD_ERRORS[@]}"; do
                printf '  [error] %s\n' "${LOAD_ERRORS[index]//|/ - }"
            done
        fi
    } > "$temporary"; then
        rm -f -- "$temporary"
        return 1
    fi
    mv -f -- "$temporary" "$log_file" || {
        rm -f -- "$temporary"
        return 1
    }
    chmod 644 "$log_file"
    # A privileged audit run reports to the person who asked for it: when the
    # script runs under sudo, hand the report and log directory back to them.
    if [[ -n ${SUDO_UID:-} && -n ${SUDO_GID:-} ]]; then
        chown "$SUDO_UID:$SUDO_GID" "$log_file" 2>/dev/null || true
        chown "$SUDO_UID:$SUDO_GID" "$LOG_DIR" 2>/dev/null || true
    fi
    return 0
}

if ! write_service_log; then
    printf 'Could not write the service log: %s\n' "$(service_log_path)" >&2
    exit 1
fi

for priority in "${PRIORITIES[@]}"; do
    [[ ${PRIORITY_COUNT[$priority]} -gt 0 ]] || continue
    printf '\n%s: passed %s, failed %s, not applicable %s, error %s\n' \
        "${PRIORITY_LABEL[$priority]}" \
        "${PRIORITY_PASS[$priority]}" "${PRIORITY_FAIL[$priority]}" \
        "${PRIORITY_SKIP[$priority]}" "${PRIORITY_ERROR[$priority]}"
done
printf '\nlog: %s\n' "$(service_log_path)"
exit 0
