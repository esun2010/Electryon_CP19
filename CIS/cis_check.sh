#!/usr/bin/env bash
# CIS benchmark check: read-only verification of the hardened configuration.
#
# Three sections: the primary benchmark items, the lesser-priority checks and
# the low-priority checks. Run every section once the hardening pass is done:
#     sudo bash CIS/cis_check.sh
#
# A wrapper may run a single section by setting CIS_TIERS;
# CIS/low_priority.sh does that for the dashboard's Low Priority section.
# Categories are grouped per section, each runs in its own subshell and is
# reported as passed, failed or error, so a category that cannot be validated
# never stops the audit. Every section writes its own log so the reports stay
# short and easy to read:
#     log/cis_primary_log.txt          high-priority benchmark items
#     log/cis_lesser_priority_log.txt  medium-priority checks
#     log/cis_low_priority_log.txt     low-priority checks
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
export LC_ALL=C
hash -r

AUDIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd -- "$AUDIT_DIR/.." && pwd -P)"
LOG_DIR=${CIS_LOG_DIR:-$PROJECT_DIR/log}

(($# == 0)) || { printf 'Usage: sudo bash CIS/cis_check.sh\n' >&2; exit 1; }

source "$AUDIT_DIR/lib.sh"

TIER_ORDER=(primary lesser low)
declare -A TIER_LABEL=([primary]=primary [lesser]=lesser-priority [low]=low-priority)
declare -A TIER_ENABLED=()
for tier in ${CIS_TIERS:-primary lesser low}; do
    case $tier in
        primary|lesser|low) TIER_ENABLED[$tier]=1 ;;
        *)
            printf 'Unknown audit section: %s (expected primary, lesser or low)\n' "$tier" >&2
            exit 1
            ;;
    esac
done
[[ -n ${TIER_ENABLED[primary]:-}${TIER_ENABLED[lesser]:-}${TIER_ENABLED[low]:-} ]] || {
    printf 'No audit section was selected\n' >&2
    exit 1
}

AUDIT_MODULES=(
    primary:checks/kernel_modules.sh
    primary:checks/pam_auth.sh
    primary:checks/accounts.sh
    primary:checks/files.sh
    primary:checks/network.sh
    primary:checks/hardening.sh
    primary:checks/pam_policy.sh
    lesser:checks/lesser_password.sh
    lesser:checks/lesser_accounts.sh
    lesser:checks/lesser_apt.sh
    lesser:checks/lesser_audit.sh
    lesser:checks/lesser_boot.sh
    lesser:checks/lesser_desktop.sh
    lesser:checks/lesser_services.sh
    lesser:checks/lesser_logging.sh
    lesser:checks/lesser_network.sh
    lesser:checks/lesser_pam.sh
    low:checks/low_journal.sh
    low:checks/low_audit.sh
    low:checks/low_mounts.sh
    low:checks/low_banners.sh
    low:checks/low_hardening.sh
)

CIS_TIER=()
CIS_ITEMS=()
CIS_HANDLERS=()
CIS_ARGUMENTS=()
cis_register() {
    local tier=primary
    case ${1:-} in
        primary|lesser|low)
            tier=$1
            shift
            ;;
    esac
    # A section that was not requested is registered but never run.
    [[ -n ${TIER_ENABLED[$tier]:-} ]] || return 0
    CIS_TIER+=("$tier")
    CIS_ITEMS+=("$1")
    CIS_HANDLERS+=("$2")
    shift 2
    # Optional arguments for parameterised checks (mount options, paths).
    CIS_ARGUMENTS+=("$*")
}

declare -A RESULT_PASS=() RESULT_FAIL=() RESULT_ERROR=()
for tier in "${TIER_ORDER[@]}"; do
    RESULT_PASS[$tier]=
    RESULT_FAIL[$tier]=
    RESULT_ERROR[$tier]=
done

record_result() {
    case $2 in
        pass) RESULT_PASS[$1]+="$3"$'\n' ;;
        fail) RESULT_FAIL[$1]+="$3"$'\n' ;;
        error) RESULT_ERROR[$1]+="$3"$'\n' ;;
    esac
}

count_entries() {
    local text=${1:-}
    [[ -n $text ]] || { printf '0\n'; return 0; }
    grep -c . <<< "$text"
}

arguments=
handler_arguments=()

for entry in "${AUDIT_MODULES[@]}"; do
    tier=${entry%%:*}
    module=${entry#*:}
    [[ -n ${TIER_ENABLED[$tier]:-} ]] || continue
    if [[ ! -f $AUDIT_DIR/$module || -L $AUDIT_DIR/$module ]]; then
        record_result "$tier" error "$module is missing|check definitions could not be loaded"
        continue
    fi
    if ! source "$AUDIT_DIR/$module"; then
        record_result "$tier" error "$module could not be loaded|check definitions could not be loaded"
    fi
done

declare -A TIER_TOTAL=()
for tier in "${CIS_TIER[@]}"; do
    TIER_TOTAL[$tier]=$(( ${TIER_TOTAL[$tier]:-0} + 1 ))
done

summary_counts() {
    local tier separator= text=
    for tier in "${TIER_ORDER[@]}"; do
        [[ -n ${TIER_ENABLED[$tier]:-} ]] || continue
        text+="${separator}${TIER_TOTAL[$tier]:-0} ${TIER_LABEL[$tier]}"
        separator=', '
    done
    printf '%s\n' "$text"
}

printf 'CIS benchmark check: %s categories (%s)\n' "${#CIS_ITEMS[@]}" "$(summary_counts)"
if ((EUID != 0)); then
    printf 'warning: not running as root; categories needing privileged reads will be reported as [error]\n'
fi

# Keep log lines single-line and readable, whatever a check printed.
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
    ((${#text} <= 300)) || text="${text:0:297}..."
    printf '%s\n' "$text"
}

run_check() {
    local tier=$1 item=$2 handler=$3 status reason
    shift 3
    if ! declare -F "$handler" >/dev/null 2>&1; then
        record_result "$tier" error "$item|check handler $handler is not defined"
        printf '[error] %s - check handler is not defined\n' "$item"
        return
    fi
    # The subshell keeps a check's own failures away from the runner.
    reason=$( ( "$handler" "$@" ) </dev/null 2>&1)
    status=$?
    reason=$(clean_text "$reason")
    case $status in
        0)
            record_result "$tier" pass "$item|$reason"
            printf '[pass]  %s\n' "$item"
            ;;
        1)
            record_result "$tier" fail "$item|$reason"
            if [[ -n $reason ]]; then
                printf '[fail]  %s - %s\n' "$item" "$reason"
            else
                printf '[fail]  %s\n' "$item"
            fi
            ;;
        2)
            record_result "$tier" error "$item|${reason:-category could not be validated}"
            printf '[error] %s - %s\n' "$item" "${reason:-category could not be validated}"
            ;;
        *)
            record_result "$tier" error "$item|unexpected exit status $status${reason:+: $reason}"
            printf '[error] %s - unexpected exit status %s\n' "$item" "$status"
            ;;
    esac
}

previous_tier=
for ((index = 0; index < ${#CIS_ITEMS[@]}; index++)); do
    tier=${CIS_TIER[index]}
    if [[ $tier != "$previous_tier" ]]; then
        case $tier in
            lesser) printf '\n--- lesser-priority checks ---\n' ;;
            low) printf '\n--- low-priority checks ---\n' ;;
        esac
        previous_tier=$tier
    fi
    arguments=${CIS_ARGUMENTS[index]}
    handler_arguments=()
    [[ -z $arguments ]] || read -r -a handler_arguments <<< "$arguments"
    run_check "$tier" "${CIS_ITEMS[index]}" \
        "${CIS_HANDLERS[index]}" ${handler_arguments[@]+"${handler_arguments[@]}"}
done

print_section() {
    local title=$1 text=${2:-} entry item reason
    printf '\n[%s]\n' "$title"
    if [[ -z $text ]]; then
        printf '(none)\n'
        return 0
    fi
    while IFS= read -r entry; do
        [[ -n $entry ]] || continue
        IFS='|' read -r item reason <<< "$entry"
        printf '%s\n' "$item"
        [[ -z $reason ]] || printf '  reason: %s\n' "$reason"
    done <<< "$text"
}

tier_log_path() {
    local name=
    case $1 in
        primary) name=cis_primary_log.txt ;;
        lesser) name=cis_lesser_priority_log.txt ;;
        low) name=cis_low_priority_log.txt ;;
    esac
    printf '%s/%s\n' "$LOG_DIR" "$name"
}

# One log per section, so each report stays short and to the point.
write_tier_log() {
    local tier=$1 log_file temporary pretty
    log_file=$(tier_log_path "$tier")
    [[ -d $LOG_DIR ]] || mkdir -p -- "$LOG_DIR" || return 1
    [[ ! -L $log_file && ( ! -e $log_file || -f $log_file ) ]] || {
        printf 'Refusing unsafe log path: %s\n' "$log_file" >&2
        return 1
    }
    temporary=$(mktemp -- "${log_file}.XXXXXX") || return 1
    pretty=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -n 1 | tr -d '"')
    if ! {
        printf 'CIS benchmark check: %s\n' "${TIER_LABEL[$tier]}"
        printf 'host: %s\n' "$(uname -n 2>/dev/null || printf unknown)"
        printf 'generated: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        printf 'distribution: %s\n' "${pretty:-unknown}"
        printf 'categories: %s\n' "${TIER_TOTAL[$tier]:-0}"
        printf 'passed %s, failed %s, error %s\n' \
            "$(count_entries "${RESULT_PASS[$tier]}")" \
            "$(count_entries "${RESULT_FAIL[$tier]}")" \
            "$(count_entries "${RESULT_ERROR[$tier]}")"
        print_section failed "${RESULT_FAIL[$tier]}"
        print_section passed "${RESULT_PASS[$tier]}"
        print_section error "${RESULT_ERROR[$tier]}"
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
    # script runs under sudo, hand the report and log directory back to them so
    # they can edit and delete the gitignored files without sudo again.
    if [[ -n ${SUDO_UID:-} && -n ${SUDO_GID:-} ]]; then
        chown "$SUDO_UID:$SUDO_GID" "$log_file" 2>/dev/null || true
        chown "$SUDO_UID:$SUDO_GID" "$LOG_DIR" 2>/dev/null || true
    fi
}

write_failed=0
for tier in "${TIER_ORDER[@]}"; do
    [[ -n ${TIER_ENABLED[$tier]:-} ]] || continue
    write_tier_log "$tier" || {
        printf 'Could not write the %s log: %s\n' "${TIER_LABEL[$tier]}" \
            "$(tier_log_path "$tier")" >&2
        write_failed=1
    }
done
((write_failed == 0)) || exit 1

for tier in "${TIER_ORDER[@]}"; do
    [[ -n ${TIER_ENABLED[$tier]:-} ]] || continue
    printf '\n%s: passed %s, failed %s, error %s\n' "${TIER_LABEL[$tier]}" \
        "$(count_entries "${RESULT_PASS[$tier]}")" \
        "$(count_entries "${RESULT_FAIL[$tier]}")" \
        "$(count_entries "${RESULT_ERROR[$tier]}")"
    printf 'log: %s\n' "$(tier_log_path "$tier")"
done
exit 0
