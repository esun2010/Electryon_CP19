#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
mkdir -p -- "$ROOT_DIR/log"
OUTPUT_FILE="$ROOT_DIR/log/services_log.txt"
REFERENCE_FILE="$SCRIPT_DIR/services/safe_services.txt"
INVENTORY_FILE="$SCRIPT_DIR/services/unsafe_services.txt"

usage() { echo "Usage: $0 (no arguments; uses safe_services, unsafe_services, services_log.txt)" >&2; }
error() { echo "compare_services: $*" >&2; exit 1; }

(( $# == 0 || $# == 2 )) || { usage; exit 2; }
if (( $# == 2 )); then
    REFERENCE_FILE=$1
    INVENTORY_FILE=$2
    OUTPUT_FILE="$(dirname -- "$SCRIPT_DIR")/compare/compare_services.txt"
fi

target_path() {
    local supplied=$1 parent base
    [[ ! -L "$supplied" ]] || return 1
    parent=$(cd -P -- "$(dirname -- "$supplied")" 2>/dev/null && pwd) || return 1
    base=$(basename -- "$supplied")
    [[ "$base" != . && "$base" != / ]] || return 1
    printf '%s/%s\n' "$parent" "$base"
}

[[ -f "$REFERENCE_FILE" && -r "$REFERENCE_FILE" && ! -L "$REFERENCE_FILE" ]] || error "trusted reference must be an existing readable regular file: $REFERENCE_FILE"
for candidate in "$REFERENCE_FILE" "$INVENTORY_FILE" "$OUTPUT_FILE"; do
    [[ ! -e "$candidate" || ( -f "$candidate" && ! -L "$candidate" ) ]] || error "path must be a regular file, not a symlink or special file: $candidate"
done
reference_path=$(target_path "$REFERENCE_FILE") || error "cannot resolve reference path"
inventory_path=$(target_path "$INVENTORY_FILE") || error "inventory parent directory must exist and target must not be a symlink"
output_path=$(target_path "$OUTPUT_FILE") || error "cannot resolve output path"
[[ "$reference_path" != "$inventory_path" && "$reference_path" != "$output_path" && "$inventory_path" != "$output_path" ]] || error "reference, inventory, and findings output must be three different files"
if [[ -e "$INVENTORY_FILE" && "$INVENTORY_FILE" -ef "$REFERENCE_FILE" ]] ||
   [[ -e "$OUTPUT_FILE" && "$OUTPUT_FILE" -ef "$REFERENCE_FILE" ]] ||
   [[ -e "$INVENTORY_FILE" && -e "$OUTPUT_FILE" && "$INVENTORY_FILE" -ef "$OUTPUT_FILE" ]]; then
    error "reference, inventory, and findings output must not refer to the same file"
fi

source "$ROOT_DIR/service_helpers/distribution.sh"
load_distribution || error "could not identify a supported distribution"
case "$CP_DISTRO" in
    ubuntu|debian|mint) command -v systemctl >/dev/null 2>&1 || error "systemctl is required on $CP_DISTRO" ;;
    *) error "unsupported distribution: $CP_DISTRO" ;;
esac

# These scenario services are expected to stay disabled. The scoring client is
# excluded from findings so comparison never flags it for a service change.
case "$CP_DISTRO" in
    debian|ubuntu)
        POLICY_DISABLED=(apache2.service ssh.service sshd.service vsftpd.service cups.service avahi-daemon.service) ;;
    mint)
        POLICY_DISABLED=(apache2.service ssh.service sshd.service vsftpd.service cups.service avahi-daemon.service dovecot.service nginx.service squid.service openvpn.service cups-browsed.service bluetooth.service) ;;
esac
policy_disabled="${POLICY_DISABLED[*]}"
POLICY_ENABLED=()
for unit in "${POLICY_DISABLED[@]}"; do
    unit_state=$(systemctl is-enabled "$unit" 2>/dev/null) || unit_state=''
    [[ "$unit_state" == enabled || "$unit_state" == enabled-runtime ]] && POLICY_ENABLED+=("$unit")
done
policy_enabled="${POLICY_ENABLED[*]}"

inventory_dir=$(dirname -- "$INVENTORY_FILE")
output_dir=$(dirname -- "$OUTPUT_FILE")
inventory_tmp=$(mktemp "$inventory_dir/.compare-services-inventory.XXXXXX") || error "cannot create inventory beside $INVENTORY_FILE"
output_tmp=$(mktemp "$output_dir/.compare-services-output.XXXXXX") || { rm -f -- "$inventory_tmp"; error "cannot create findings beside $OUTPUT_FILE"; }
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/compare-services.XXXXXX") || { rm -f -- "$inventory_tmp" "$output_tmp"; error "cannot create temporary comparison files"; }
cleanup() { rm -f -- "$inventory_tmp" "$output_tmp"; rm -rf -- "$work_dir"; }
trap cleanup EXIT

normalize_name() {
    local name="$1"

    [[ "$name" =~ ^([[:alnum:]_.@+-]|\\x[[:xdigit:]]{2})+(\.service)?$ ]] || return 1
    [[ "$name" == *.service ]] || name+=".service"

    printf '%s\n' "$name"
}

# Accept either the compact boot-state format:
#   ssh.service enabled
# or systemctl list-units table output:
#   ● ssh.service loaded active running - OpenBSD Secure Shell server
# In table format, compare runtime ACTIVE state (active vs inactive); LOAD,
# SUB, JOB, DESCRIPTION, and the leading ● marker are ignored.
declare -A EXPECTED=()
REFERENCE_MODE=""
line_number=0
while IFS= read -r line || [[ -n "$line" ]]; do
    ((line_number += 1))
    line=${line%%#*}
    line="${line#"${line%%[![:space:]]*}"}"
    # systemctl may prefix failed units with a bullet marker.
    line=${line#●}
    line="${line#"${line%%[![:space:]]*}"}"
    read -r name second third _ <<< "$line"
    [[ -z "${name:-}" ]] && continue
    [[ "${name^^}" == UNIT ]] && continue

    case "${third:-}" in
        active|reloading|inactive|failed|activating|deactivating|maintenance|refreshing)
            mode=runtime
            state=${third,,}
            [[ "$state" == active ]] && state=active || state=inactive ;;
        *)
        mode=boot
        state=${second,,}
        [[ "$state" == enabled || "$state" == disabled ]] || error "unrecognized reference line $line_number; expected 'service enabled|disabled' or systemctl list-units output"
            ;;
    esac

    if [[ -n "$REFERENCE_MODE" && "$REFERENCE_MODE" != "$mode" ]]; then
        error "trusted reference mixes boot-state and systemctl list-units formats"
    fi
    REFERENCE_MODE=$mode
    normalized=$(normalize_name "$name") || error "invalid service name on line $line_number: $name"
    if [[ -n "${EXPECTED[$normalized]+present}" && "${EXPECTED[$normalized]}" != "$state" ]]; then
        error "conflicting expected states for $normalized in trusted reference"
    fi
    EXPECTED[$normalized]=$state
done < "$REFERENCE_FILE"
if [[ -z "$REFERENCE_MODE" ]]; then
    if [[ -s "$REFERENCE_FILE" ]]; then error "trusted reference contains no service entries"; fi
    REFERENCE_MODE=boot
fi
for name in "${!EXPECTED[@]}"; do
    printf '%s %s\n' "$name" "${EXPECTED[$name]}"
done | LC_ALL=C sort -k1,1 > "$work_dir/reference.normalized"

raw_inventory="$work_dir/services.raw"
case "$CP_DISTRO" in
    ubuntu|debian|mint)
        if [[ "$REFERENCE_MODE" == runtime ]]; then
            systemctl list-units --type=service --all --no-legend --no-pager > "$raw_inventory" || error "systemctl could not collect service runtime states"
            while IFS= read -r row; do
                row="${row#"${row%%[![:space:]]*}"}"
                row=${row#●}
                row="${row#"${row%%[![:space:]]*}"}"
                read -r unit load_state active_state _ <<< "$row"
                unit=${unit#●}
                [[ "$unit" == *.service && -n "${active_state:-}" ]] || continue
                normalized=$(normalize_name "$unit") || continue
                [[ "${active_state,,}" == active ]] && active_state=active || active_state=inactive
                printf '%s %s\n' "$normalized" "$active_state" >> "$inventory_tmp"
            done < "$raw_inventory"
        else
            systemctl list-unit-files --type=service --no-legend --no-pager > "$raw_inventory" || error "systemctl could not collect service unit-file states"
            while read -r unit unit_state _; do
                [[ "$unit" == *.service && -n "${unit_state:-}" ]] || continue
                normalized=$(normalize_name "$unit") || continue
                unit_state=${unit_state,,}
                printf '%s %s\n' "$normalized" "$unit_state" >> "$inventory_tmp"
            done < "$raw_inventory"
        fi
        ;;
esac

LC_ALL=C sort -k1,1 -k2,2 -u "$inventory_tmp" -o "$inventory_tmp" || error "could not sort the collected service inventory"
awk 'NR > 1 && $1 == previous && $2 != previous_state { exit 1 } { previous=$1; previous_state=$2 }' "$inventory_tmp" || error "conflicting states were returned for a service"
chmod 0644 "$inventory_tmp" || error "cannot set readable permissions on current inventory"
mv -f -- "$inventory_tmp" "$INVENTORY_FILE" || error "cannot write current inventory: $INVENTORY_FILE"
inventory_tmp=''

awk -v policy_disabled="$policy_disabled" -v policy_enabled="$policy_enabled" -v reference_mode="$REFERENCE_MODE" '
    FILENAME == ARGV[1] { expected[$1] = $2; next }
    { current[$1] = $2 }
    BEGIN {
        count=split(policy_disabled, names, " "); for (i=1; i<=count; i++) policy[names[i]]=1
        enabled_count=split(policy_enabled, enabled_names, " "); for (i=1; i<=enabled_count; i++) enabled[enabled_names[i]]=1
    }
    END {
        for (name in current) {
            if (name == "ccsclient.service" || name in policy) continue
            if (!(name in expected)) { print "[extra] " name; continue }
            actual = current[name]
            if (expected[name] ~ /^(active|inactive)$/) {
                if (actual != "active") actual = "inactive"
                if (actual == "active" && expected[name] == "inactive") print "[active] " name
                else if (actual == "inactive" && expected[name] == "active") print "[inactive] " name
            } else {
                if (actual == "enabled-runtime") actual = "enabled"
                if (actual == "disabled-runtime" || actual == "masked" || actual == "masked-runtime") actual = "disabled"
                if (actual != "enabled" && actual != "disabled") actual = "other"
                if (actual == "enabled" && expected[name] == "disabled") print "[enabled] " name
                else if (actual == "disabled" && expected[name] == "enabled") print "[disabled] " name
            }
        }
        for (name in policy) {
            actual=current[name]
            if (reference_mode == "runtime") {
                if (actual == "active") print "[active] " name
            } else if (actual == "enabled" || actual == "enabled-runtime") {
                print "[enabled] " name
            }
        }
        for (name in enabled) print "[enabled] " name
        # Reference-only services are omitted because they are unavailable here.
    }
'  "$work_dir/reference.normalized" "$INVENTORY_FILE" | LC_ALL=C sort > "$output_tmp"

chmod 0644 "$output_tmp" || error "cannot set readable permissions on comparison findings"
mv -f -- "$output_tmp" "$OUTPUT_FILE" || error "cannot write comparison findings: $OUTPUT_FILE"
output_tmp=''
printf 'Service comparison complete for %s. Findings: %s\n' "$CP_DISTRO" "$OUTPUT_FILE"
