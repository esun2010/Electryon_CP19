#!/usr/bin/env bash
# CIS benchmark check: read-only verification of the hardened configuration.
#
# This audit is deliberately independent of main/run_all.sh. Run it explicitly
# once the hardening pass is finished:
#     sudo bash CIS/cis_check.sh
#
# Categories are grouped in two sections: the primary benchmark items and the
# lesser-priority checks. Each category runs in its own subshell and is
# reported as passed, failed or error, so a category that cannot be validated
# never stops the audit. The run always ends with one log file holding the
# [failed], [passed] and [error] lists of both sections.
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
export LC_ALL=C
hash -r

AUDIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd -- "$AUDIT_DIR/.." && pwd -P)"
LOG_FILE="$PROJECT_DIR/log/cis_check_log.txt"

(($# == 0)) || { printf 'Usage: sudo bash CIS/cis_check.sh\n' >&2; exit 1; }

source "$AUDIT_DIR/lib.sh"

# Primary benchmark categories first, then the lesser-priority checks.
AUDIT_MODULES=(
    primary:checks/pam_auth.sh
    primary:checks/accounts.sh
    primary:checks/files.sh
    primary:checks/network.sh
    primary:checks/hardening.sh
    primary:checks/pam_policy.sh
    lesser:checks/lesser_password.sh
    lesser:checks/lesser_accounts.sh
    lesser:checks/lesser_audit.sh
    lesser:checks/lesser_boot.sh
    lesser:checks/lesser_services.sh
    lesser:checks/lesser_network.sh
    lesser:checks/lesser_pam.sh
)

CIS_TIER=()
CIS_IDS=()
CIS_ITEMS=()
CIS_HANDLERS=()
CIS_ARGUMENTS=()
cis_register() {
    local tier=primary
    case ${1:-} in
        primary|lesser)
            tier=$1
            shift
            ;;
    esac
    CIS_TIER+=("$tier")
    CIS_IDS+=("$1")
    CIS_ITEMS+=("$2")
    CIS_HANDLERS+=("$3")
    shift 3
    # Optional arguments for parameterised checks (mount options, paths).
    CIS_ARGUMENTS+=("$*")
}

RESULT_PASS=()
RESULT_FAIL=()
RESULT_ERROR=()
LESSER_PASS=()
LESSER_FAIL=()
LESSER_ERROR=()

record_result() {
    case $1:$2 in
        primary:pass) RESULT_PASS+=("$3") ;;
        primary:fail) RESULT_FAIL+=("$3") ;;
        primary:error) RESULT_ERROR+=("$3") ;;
        lesser:pass) LESSER_PASS+=("$3") ;;
        lesser:fail) LESSER_FAIL+=("$3") ;;
        lesser:error) LESSER_ERROR+=("$3") ;;
    esac
}

arguments=
handler_arguments=()

for entry in "${AUDIT_MODULES[@]}"; do
    tier=${entry%%:*}
    module=${entry#*:}
    if [[ ! -f $AUDIT_DIR/$module || -L $AUDIT_DIR/$module ]]; then
        record_result "$tier" error "-|$module is missing|check definitions could not be loaded"
        continue
    fi
    if ! source "$AUDIT_DIR/$module"; then
        record_result "$tier" error "-|$module could not be loaded|check definitions could not be loaded"
    fi
done

primary_count=0
lesser_count=0
for tier in "${CIS_TIER[@]}"; do
    if [[ $tier == lesser ]]; then
        lesser_count=$((lesser_count + 1))
    else
        primary_count=$((primary_count + 1))
    fi
done

printf 'CIS benchmark check: %s categories (%s primary, %s lesser-priority)\n' \
    "${#CIS_IDS[@]}" "$primary_count" "$lesser_count"
if ((EUID != 0)); then
    printf 'warning: not running as root; categories needing privileged reads will be reported as [error]\n'
fi

# Keep log lines single-line and readable, whatever a check printed.
clean_text() {
    local text=$1
    text=${text//$'\r'/ }
    text=${text//$'\t'/ }
    text=${text//$'\n'/; }
    text=${text#"${text%%[![:space:]]*}"}
    text=${text%"${text##*[![:space:]]}"}
    while [[ $text == *'; ;'* ]]; do
        text=${text//'; ;'/;}
    done
    ((${#text} <= 300)) || text="${text:0:297}..."
    printf '%s\n' "$text"
}

run_check() {
    local tier=$1 id=$2 item=$3 handler=$4 status reason
    shift 4
    if ! declare -F "$handler" >/dev/null 2>&1; then
        record_result "$tier" error "$id|$item|check handler $handler is not defined"
        printf '[error] %s %s - check handler is not defined\n' "$id" "$item"
        return
    fi
    # The subshell keeps a check's own failures away from the runner.
    reason=$( ( "$handler" "$@" ) </dev/null 2>&1)
    status=$?
    reason=$(clean_text "$reason")
    case $status in
        0)
            record_result "$tier" pass "$id|$item|$reason"
            printf '[pass]  %s %s\n' "$id" "$item"
            ;;
        1)
            record_result "$tier" fail "$id|$item|$reason"
            if [[ -n $reason ]]; then
                printf '[fail]  %s %s - %s\n' "$id" "$item" "$reason"
            else
                printf '[fail]  %s %s\n' "$id" "$item"
            fi
            ;;
        2)
            record_result "$tier" error "$id|$item|${reason:-category could not be validated}"
            printf '[error] %s %s - %s\n' "$id" "$item" "${reason:-category could not be validated}"
            ;;
        *)
            record_result "$tier" error "$id|$item|unexpected exit status $status${reason:+: $reason}"
            printf '[error] %s %s - unexpected exit status %s\n' "$id" "$item" "$status"
            ;;
    esac
}

previous_tier=
for ((index = 0; index < ${#CIS_IDS[@]}; index++)); do
    tier=${CIS_TIER[index]}
    if [[ $tier != "$previous_tier" ]]; then
        if [[ $tier == lesser ]]; then
            printf '\n--- lesser-priority checks ---\n'
        fi
        previous_tier=$tier
    fi
    arguments=${CIS_ARGUMENTS[index]}
    handler_arguments=()
    [[ -z $arguments ]] || read -r -a handler_arguments <<< "$arguments"
    run_check "$tier" "${CIS_IDS[index]}" "${CIS_ITEMS[index]}" \
        "${CIS_HANDLERS[index]}" ${handler_arguments[@]+"${handler_arguments[@]}"}
done

print_section() {
    local title=$1 entry id item reason
    shift
    printf '\n[%s]\n' "$title"
    if (($# == 0)); then
        printf '(none)\n'
        return 0
    fi
    for entry in "$@"; do
        IFS='|' read -r id item reason <<< "$entry"
        if [[ -n $id && $id != - ]]; then
            printf '%s %s\n' "$id" "$item"
        else
            printf '%s\n' "$item"
        fi
        [[ -z $reason ]] || printf '  reason: %s\n' "$reason"
    done
}

write_log() {
    local directory=${LOG_FILE%/*} temporary pretty
    [[ -d $directory ]] || mkdir -p -- "$directory" || return 1
    [[ ! -L $LOG_FILE && ( ! -e $LOG_FILE || -f $LOG_FILE ) ]] || {
        printf 'Refusing unsafe log path: %s\n' "$LOG_FILE" >&2
        return 1
    }
    temporary=$(mktemp -- "${LOG_FILE}.XXXXXX") || return 1
    pretty=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -n 1 | tr -d '"')
    if ! {
        printf 'CIS benchmark check\n'
        printf 'host: %s\n' "$(uname -n 2>/dev/null || printf unknown)"
        printf 'generated: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        printf 'distribution: %s\n' "${pretty:-unknown}"
        printf 'categories: %s primary, %s lesser-priority\n' "$primary_count" "$lesser_count"
        printf 'primary: passed %s, failed %s, error %s\n' \
            "${#RESULT_PASS[@]}" "${#RESULT_FAIL[@]}" "${#RESULT_ERROR[@]}"
        printf 'lesser-priority: passed %s, failed %s, error %s\n' \
            "${#LESSER_PASS[@]}" "${#LESSER_FAIL[@]}" "${#LESSER_ERROR[@]}"
        print_section failed "${RESULT_FAIL[@]}"
        print_section passed "${RESULT_PASS[@]}"
        print_section error "${RESULT_ERROR[@]}"
        printf '\n[lesser-priority checks]\n'
        print_section failed "${LESSER_FAIL[@]}"
        print_section passed "${LESSER_PASS[@]}"
        print_section error "${LESSER_ERROR[@]}"
    } > "$temporary"; then
        rm -f -- "$temporary"
        return 1
    fi
    mv -f -- "$temporary" "$LOG_FILE" || {
        rm -f -- "$temporary"
        return 1
    }
    chmod 644 "$LOG_FILE"
}

if ! write_log; then
    printf 'Could not write the audit log: %s\n' "$LOG_FILE" >&2
    exit 1
fi

printf '\nprimary: passed %s, failed %s, error %s\n' \
    "${#RESULT_PASS[@]}" "${#RESULT_FAIL[@]}" "${#RESULT_ERROR[@]}"
printf 'lesser-priority: passed %s, failed %s, error %s\n' \
    "${#LESSER_PASS[@]}" "${#LESSER_FAIL[@]}" "${#LESSER_ERROR[@]}"
printf 'log: %s\n' "$LOG_FILE"
exit 0
