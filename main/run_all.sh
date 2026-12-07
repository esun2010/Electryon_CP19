#!/bin/bash
set -uo pipefail
# Repair command lookup before invoking any external command.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
hash -r
if (($#)); then
    echo 'This launcher only supports interactive selection. Run: sudo bash main/run_all.sh' >&2
    exit 1
fi
MAIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_DIR="$(cd "$MAIN_DIR/.." && pwd)"
source "$SCRIPT_DIR/service_helpers/distribution.sh"
load_distribution || exit 1
source "$SCRIPT_DIR/service_helpers/task_paths.sh"
# CyberPatriot scoring tasks.
ORDER=(usr mp3 ker sys pol log per bsvc cpkg ww suid sgid own cap csvc csysd)
declare -A SCRIPT_MAP=(
    [sys]=config/system_hardening.sh
    [ker]=config/kernel.sh
    [log]=config/login.sh
    [per]=config/file_permissions.sh
    [bsvc]=config/basic_services.sh
    [pol]=password_management/pwd_policy.sh
    [usr]=user_management/user_management.sh
    [mp3]=rm_stuff/rm_mp3+.sh
    [cpkg]=compare/compare_pkgs.sh
    [ww]=compare/compare_world_writable.sh
    [suid]=compare/compare_suid.sh
    [sgid]=compare/compare_sgid.sh
    [own]=compare/compare_ownership.sh
    [cap]=compare/compare_capabilities.sh
    [csvc]=compare/compare_services.sh
    [csysd]=compare/compare_systemd_units.sh
)
declare -A DESCRIPTION=(
    [usr]='User Management (then User Cleanup)'
    [mp3]='Media Inventory (then Media Cleanup)'
    [ker]='Kernel Hardening'
    [sys]='System Components'
    [pol]='Password Policy'
    [log]='Guest Login'
    [per]='File Permissions'
    [bsvc]='Basic Services'
    [cpkg]='Package Comparison'
    [ww]='World-Writable Files'
    [suid]='SUID Files'
    [sgid]='SGID Files and Directories'
    [own]='Non-Root Ownership'
    [cap]='File Capabilities'
    [csvc]='Service Comparison'
    [csysd]='Systemd Comparison'
)
resolve_task_paths

# Store task keywords as data, never as executable shell code.
STATE_FILE="$MAIN_DIR/.run_all_status"
[[ ! -L "$STATE_FILE" && ( ! -e "$STATE_FILE" || -f "$STATE_FILE" ) ]] || {
    echo "Refusing unsafe state file: $STATE_FILE" >&2; exit 1;
}
declare -A COMPLETED=()
if [[ -e "$STATE_FILE" ]]; then
    [[ -r "$STATE_FILE" ]] || { echo "Cannot read $STATE_FILE" >&2; exit 1; }
    while IFS= read -r saved_key || [[ -n "$saved_key" ]]; do
        for key in "${ORDER[@]}"; do
            [[ "$saved_key" != "$key" ]] || COMPLETED["$key"]=1
        done
    done < "$STATE_FILE"
fi
save_status() {
    local temporary key
    temporary=$(mktemp "$STATE_FILE.XXXXXX") || return 1
    if ! (
        for key in "${ORDER[@]}"; do
            if [[ -n "${COMPLETED[$key]:-}" ]]; then printf '%s\n' "$key"; fi
        done
    ) > "$temporary" || ! mv -f -- "$temporary" "$STATE_FILE"; then
        rm -f -- "$temporary"
        return 1
    fi
}

declare -A TASK_STATUS=()
for key in "${ORDER[@]}"; do
    TASK_STATUS["$key"]=not_run
    [[ -z "${COMPLETED[$key]:-}" ]] || TASK_STATUS["$key"]=ran
done
show_task_status() {
    local key
    for key in "${ORDER[@]}"; do
        printf '%-8s %-8s %s\n' "$key" "${TASK_STATUS[$key]}" "${DESCRIPTION[$key]}"
    done
}
show_task_status
read -r -p "Enter script keywords, 'auto' to run all, or press Enter to resume: " -a INPUT || {
    echo 'No selection received.' >&2; exit 1;
}
declare -A SELECTED=()
RESUME=0
if ((${#INPUT[@]} == 0)); then
    RESUME=1
    for key in "${ORDER[@]}"; do
        [[ "${TASK_STATUS[$key]}" != not_run ]] || SELECTED["$key"]=1
    done
fi
for key in "${INPUT[@]}"; do
    case "$key" in system_hardening|nss|openssl|grub|selinux|netfilter|iptables|dhclient) key=sys ;; esac
    case "$key" in
        auto|all)
            for item in "${ORDER[@]}"; do
                SELECTED["$item"]=1
            done ;;
        *)
            [[ -n "${SCRIPT_MAP[$key]:-}" ]] || { echo "Unknown task: $key" >&2; exit 1; }
            SELECTED["$key"]=1 ;;
    esac
done
# Package removal is destructive and must never be reachable from this
# launcher, even if it is added to SCRIPT_MAP later. Fail before anything runs.
refuse_denied_script() {
    case ${1##*/} in
        *rm_bad_pkgs*|*bad_pkgs*|*rm_bad_packages*)
            echo "Refusing to run $1 from run_all.sh: package removal must be started explicitly." >&2
            exit 1 ;;
    esac
}
SCRIPTS=()
for key in "${ORDER[@]}"; do
    [[ -n "${SELECTED[$key]:-}" ]] || continue
    script=${SCRIPT_MAP[$key]}
    [[ -f "$SCRIPT_DIR/$script" ]] || { echo "Missing script: $script" >&2; exit 1; }
    refuse_denied_script "$script"
    SCRIPTS+=("$script")
done
printf 'Selected: %s\n' "${SCRIPTS[@]}"
if ((${#SCRIPTS[@]} == 0)); then echo 'No eligible scripts selected.'; exit 0; fi
[[ $(id -u) == 0 ]] || { echo 'Run with sudo: sudo bash main/run_all.sh' >&2; exit 1; }
cd "$SCRIPT_DIR" || exit 1
source "$SCRIPT_DIR/config/logging.sh"
init_logging
# Initial repairs always precede upgrades and selected tasks.
source "$SCRIPT_DIR/service_helpers/startup_repair.sh"
startup_repair || { log "FAILED initial system repairs; tasks stopped"; exit 1; }
backup_package_configuration || exit 1
log "RUN apt-get full-upgrade"
if DEBIAN_FRONTEND=noninteractive apt-get full-upgrade -y -qq; then
    log "PASS apt-get full-upgrade"
else
    status=$?
    log "FAILED apt-get full-upgrade (exit $status)"
    exit "$status"
fi
log "RUN unattended-upgrades installation"
if DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades; then
    log "PASS unattended-upgrades installation"
else
    status=$?
    log "FAILED unattended-upgrades installation (exit $status); continuing"
fi
declare -A RESULTS=()
FAILED=0
for script in "${SCRIPTS[@]}"; do
    for key in "${ORDER[@]}"; do
        [[ "${SCRIPT_MAP[$key]}" != "$script" ]] || break
    done
    # Clear previous success before a rerun so failure or interruption is retryable.
    unset 'COMPLETED[$key]'
    TASK_STATUS["$key"]=not_run
    save_status || { echo "Cannot save task status to $STATE_FILE" >&2; exit 1; }
    log "RUN $script"
    if bash "$SCRIPT_DIR/$script"; then
        RESULTS["$script"]=PASS
        COMPLETED["$key"]=1
        TASK_STATUS["$key"]=ran
        save_status || { echo "Cannot save task status to $STATE_FILE" >&2; exit 1; }
        log "PASS $script"
    else
        status=$?
        RESULTS["$script"]="FAIL (exit $status)"
        log "FAILED $script (exit $status)"
        FAILED=$((FAILED+1))
    fi
done
for script in "${SCRIPTS[@]}"; do printf '%-45s %s\n' "$script" "${RESULTS[$script]}"; done
printf '\nTask status:\n'
show_task_status
((FAILED == 0))
