#!/usr/bin/env bash
# CIS benchmark check: read-only verification of the hardened configuration.
#
# This audit is deliberately independent of main/run_all.sh. Run it explicitly
# once the hardening pass is finished:
#     sudo bash CIS/cis_check.sh
#
# Each category runs in its own subshell and is reported as passed, failed or
# error, so a category that cannot be validated never stops the audit. The run
# always ends with one log file holding the [failed], [passed] and [error]
# sections.
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
export LC_ALL=C
hash -r

AUDIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd -- "$AUDIT_DIR/.." && pwd -P)"
LOG_FILE="$PROJECT_DIR/log/cis_check_log.txt"

(($# == 0)) || { printf 'Usage: sudo bash CIS/cis_check.sh\n' >&2; exit 1; }

source "$AUDIT_DIR/lib.sh"

AUDIT_MODULES=(
    checks/pam_auth.sh
    checks/accounts.sh
    checks/files.sh
    checks/network.sh
    checks/hardening.sh
    checks/pam_policy.sh
)

CIS_IDS=()
CIS_ITEMS=()
CIS_HANDLERS=()
cis_register() {
    CIS_IDS+=("$1")
    CIS_ITEMS+=("$2")
    CIS_HANDLERS+=("$3")
}

RESULT_PASS=()
RESULT_FAIL=()
RESULT_ERROR=()
MODULE_ERRORS=()

for module in "${AUDIT_MODULES[@]}"; do
    if [[ ! -f $AUDIT_DIR/$module || -L $AUDIT_DIR/$module ]]; then
        MODULE_ERRORS+=("$module is missing")
        continue
    fi
    if ! source "$AUDIT_DIR/$module"; then
        MODULE_ERRORS+=("$module could not be loaded")
    fi
done

printf 'CIS benchmark check: %s categories\n' "${#CIS_IDS[@]}"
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
    local id=$1 item=$2 handler=$3 status reason
    if ! declare -F "$handler" >/dev/null 2>&1; then
        RESULT_ERROR+=("$id|$item|check handler $handler is not defined")
        printf '[error] %s %s - check handler is not defined\n' "$id" "$item"
        return
    fi
    # The subshell keeps a check's own failures away from the runner.
    reason=$( ( "$handler" ) </dev/null 2>&1)
    status=$?
    reason=$(clean_text "$reason")
    case $status in
        0)
            RESULT_PASS+=("$id|$item|$reason")
            printf '[pass]  %s %s\n' "$id" "$item"
            ;;
        1)
            RESULT_FAIL+=("$id|$item|$reason")
            if [[ -n $reason ]]; then
                printf '[fail]  %s %s - %s\n' "$id" "$item" "$reason"
            else
                printf '[fail]  %s %s\n' "$id" "$item"
            fi
            ;;
        2)
            RESULT_ERROR+=("$id|$item|${reason:-category could not be validated}")
            printf '[error] %s %s - %s\n' "$id" "$item" "${reason:-category could not be validated}"
            ;;
        *)
            RESULT_ERROR+=("$id|$item|unexpected exit status $status${reason:+: $reason}")
            printf '[error] %s %s - unexpected exit status %s\n' "$id" "$item" "$status"
            ;;
    esac
}

for message in "${MODULE_ERRORS[@]}"; do
    RESULT_ERROR+=("-|$message|check definitions could not be loaded")
    printf '[error] %s\n' "$message"
done

for ((index = 0; index < ${#CIS_IDS[@]}; index++)); do
    run_check "${CIS_IDS[index]}" "${CIS_ITEMS[index]}" "${CIS_HANDLERS[index]}"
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
        printf 'categories: %s passed: %s failed: %s error: %s\n' \
            "${#CIS_IDS[@]}" "${#RESULT_PASS[@]}" "${#RESULT_FAIL[@]}" "${#RESULT_ERROR[@]}"
        print_section failed "${RESULT_FAIL[@]}"
        print_section passed "${RESULT_PASS[@]}"
        print_section error "${RESULT_ERROR[@]}"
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

printf '\npassed: %s  failed: %s  error: %s\n' \
    "${#RESULT_PASS[@]}" "${#RESULT_FAIL[@]}" "${#RESULT_ERROR[@]}"
printf 'log: %s\n' "$LOG_FILE"
exit 0
