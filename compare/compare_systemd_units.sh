#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
mkdir -p -- "$ROOT_DIR/log"
OUTPUT_FILE="$ROOT_DIR/log/systemd_units_log.txt"
UNIT_REFERENCE="$SCRIPT_DIR/systemd_units/safe_systemd_units.txt"
TIMER_REFERENCE="$SCRIPT_DIR/systemd_units/safe_systemd_timers.txt"
UNIT_INVENTORY="$SCRIPT_DIR/systemd_units/unsafe_systemd_units.txt"
TIMER_INVENTORY="$SCRIPT_DIR/systemd_units/unsafe_systemd_timers.txt"

usage() {
    echo "Usage: $0 (no arguments; uses safe_systemd_units, safe_systemd_timers, unsafe_systemd_units, unsafe_systemd_timers, systemd_units_log.txt)" >&2
    echo "       $0 UNIT_REFERENCE TIMER_REFERENCE UNIT_INVENTORY TIMER_INVENTORY" >&2
}
error() { echo "compare_systemd_units: $*" >&2; exit 1; }

(( $# == 0 || $# == 4 )) || { usage; exit 2; }
if (( $# == 4 )); then
    UNIT_REFERENCE=$1
    TIMER_REFERENCE=$2
    UNIT_INVENTORY=$3
    TIMER_INVENTORY=$4
    OUTPUT_FILE="$ROOT_DIR/compare/compare_systemd_units.txt"
fi

# Resolve target paths through their physical parent directories without
# following the target itself. Comparison inputs and outputs may not be links.
target_path() {
    local supplied=$1 parent base
    [[ ! -L "$supplied" ]] || return 1
    parent=$(cd -P -- "$(dirname -- "$supplied")" 2>/dev/null && pwd) || return 1
    base=$(basename -- "$supplied")
    [[ "$base" != . && "$base" != / ]] || return 1
    printf '%s/%s\n' "$parent" "$base"
}

for reference in "$UNIT_REFERENCE" "$TIMER_REFERENCE"; do
    [[ -f "$reference" && -r "$reference" && ! -L "$reference" ]] || error "trusted reference must be an existing readable regular file: $reference"
done
paths=("$UNIT_REFERENCE" "$TIMER_REFERENCE" "$UNIT_INVENTORY" "$TIMER_INVENTORY" "$OUTPUT_FILE")
for candidate in "${paths[@]}"; do
    [[ ! -e "$candidate" || ( -f "$candidate" && ! -L "$candidate" ) ]] || error "path must be a regular file, not a symlink or special file: $candidate"
done
resolved=()
for candidate in "${paths[@]}"; do
    resolved_path=$(target_path "$candidate") || error "cannot resolve path (its parent directory must exist and it must not be a symlink): $candidate"
    resolved+=("$resolved_path")
done
for ((left = 0; left < ${#paths[@]}; left++)); do
    for ((right = left + 1; right < ${#paths[@]}; right++)); do
        [[ "${resolved[left]}" != "${resolved[right]}" ]] ||
            error "references, inventories, and findings output must be five different files"
        if [[ -e "${paths[left]}" && -e "${paths[right]}" ]] && [[ "${paths[left]}" -ef "${paths[right]}" ]]; then
            error "references, inventories, and findings output must not refer to the same file: ${paths[left]}"
        fi
    done
done

# Use the shared detector so Mint follows the project's platform selection
# rules. References hold one systemd unit name per line.
source "$ROOT_DIR/service_helpers/distribution.sh"
load_distribution || error "could not identify a supported distribution"
case "$CP_DISTRO" in
    ubuntu|debian|mint) command -v systemctl >/dev/null 2>&1 || error "systemctl is required on $CP_DISTRO" ;;
    *) error "unsupported distribution: $CP_DISTRO" ;;
esac

unit_inventory_tmp=$(mktemp "$(dirname -- "$UNIT_INVENTORY")/.compare-systemd-units.XXXXXX") || error "cannot create inventory beside $UNIT_INVENTORY"
timer_inventory_tmp=$(mktemp "$(dirname -- "$TIMER_INVENTORY")/.compare-systemd-timers.XXXXXX") || { rm -f -- "$unit_inventory_tmp"; error "cannot create inventory beside $TIMER_INVENTORY"; }
output_tmp=$(mktemp "$(dirname -- "$OUTPUT_FILE")/.compare-systemd-output.XXXXXX") || { rm -f -- "$unit_inventory_tmp" "$timer_inventory_tmp"; error "cannot create findings beside $OUTPUT_FILE"; }
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/compare-systemd-units.XXXXXX") || { rm -f -- "$unit_inventory_tmp" "$timer_inventory_tmp" "$output_tmp"; error "cannot create temporary comparison files"; }
cleanup() { rm -f -- "$unit_inventory_tmp" "$timer_inventory_tmp" "$output_tmp"; rm -rf -- "$work_dir"; }
trap cleanup EXIT

# Accept only plain systemd unit names. Escaped characters are written as
# \xNN, which is how systemctl prints units such as run-vmblock\x2dfuse.mount.
normalize_unit() {
    local name=$1 stripped
    [[ -n "$name" && ${#name} -le 256 ]] || return 1
    [[ "$name" != /* ]] || return 1
    stripped=$(printf '%s' "$name" | sed 's/\\x[0-9A-Fa-f][0-9A-Fa-f]//g') || return 1
    case $stripped in *\\*) return 1 ;; esac
    [[ "$stripped" =~ ^[[:alnum:]_@:.+-]+$ ]] || return 1
    [[ "$stripped" =~ \.(service|socket|target|timer|path|mount|automount|swap|device|slice|scope)$ ]] || return 1
    printf '%s\n' "$name"
}

# Read one unit name per line. Blank lines, comments, indentation and CRLF are
# accepted, and a row pasted from `systemctl list-unit-files` or
# `systemctl list-timers` is reduced to its unit column, so an inventory copied
# straight from systemctl still parses. Timer references must name a .timer unit:
# dates, states and activation targets are never compared.
load_reference() {
    local file=$1 kind=$2 line line_number=0 unit field
    local -a fields=()
    while IFS= read -r line || [[ -n "$line" ]]; do
        ((line_number += 1))
        line=${line//$'\r'/}
        line=${line%%#*}
        [[ -n "${line//[[:space:]]/}" ]] || continue
        # read -a only splits on whitespace; it never expands glob patterns.
        read -r -a fields <<< "$line"
        unit=''
        for field in "${fields[@]}"; do
            [[ "$kind" != timer || "$field" == *.timer ]] || continue
            if normalize_unit "$field" >/dev/null; then
                unit=$field
                break
            fi
        done
        [[ -n "$unit" ]] || error "$file line $line_number: expected a systemd $kind name: $line"
        printf '%s\n' "$unit"
    done < "$file"
}

load_reference "$UNIT_REFERENCE" unit | LC_ALL=C sort -u > "$work_dir/units.reference"
load_reference "$TIMER_REFERENCE" timer | LC_ALL=C sort -u > "$work_dir/timers.reference"

# Section 1: enabled unit files.
systemctl list-unit-files --state=enabled --no-legend --no-pager > "$work_dir/units.raw" ||
    error "systemctl could not collect enabled unit files"
while IFS= read -r line || [[ -n "$line" ]]; do
    read -r unit _ <<< "$line"
    [[ -n "${unit:-}" ]] || continue
    normalize_unit "$unit" >/dev/null || continue
    printf '%s\n' "$unit"
done < "$work_dir/units.raw" | LC_ALL=C sort -u > "$unit_inventory_tmp"

# Section 2: all timers. systemctl list-timers columns shift when a timer has
# no next elapse time, so select the unit column by its .timer suffix.
systemctl list-timers --all --no-legend --no-pager > "$work_dir/timers.raw" ||
    error "systemctl could not collect timers"
awk '
    {
        unit = ""
        for (column = 1; column <= NF; column++) {
            if ($column ~ /\.timer$/) { unit = $column; break }
        }
        if (unit == "") next
        print unit
    }
' "$work_dir/timers.raw" | LC_ALL=C sort -u > "$work_dir/timers.names"
while IFS= read -r unit || [[ -n "$unit" ]]; do
    normalize_unit "$unit" >/dev/null || continue
    printf '%s\n' "$unit"
done < "$work_dir/timers.names" | LC_ALL=C sort -u > "$timer_inventory_tmp"

# The inventories are the freshly collected, normalized current state. Publish
# them only after collection and validation have succeeded.
chmod 0644 "$unit_inventory_tmp" || error "cannot set readable permissions on current unit inventory"
mv -f -- "$unit_inventory_tmp" "$UNIT_INVENTORY" || error "cannot write current unit inventory: $UNIT_INVENTORY"
unit_inventory_tmp=''
chmod 0644 "$timer_inventory_tmp" || error "cannot set readable permissions on current timer inventory"
mv -f -- "$timer_inventory_tmp" "$TIMER_INVENTORY" || error "cannot write current timer inventory: $TIMER_INVENTORY"
timer_inventory_tmp=''

# Report both directions: units present but not trusted, and trusted units that
# are no longer present. Each section sorts by unit name.
compare_lists() {
    local reference=$1 inventory=$2 findings=$3
    awk '
        FILENAME == ARGV[1] { expected[$0] = 1; next }
        { current[$0] = 1 }
        END {
            for (name in current) if (!(name in expected)) print "[extra] " name
            for (name in expected) if (!(name in current)) print "[missing] " name
        }
    ' "$reference" "$inventory" | LC_ALL=C sort -k2,2 -u > "$findings"
}

compare_lists "$work_dir/units.reference" "$UNIT_INVENTORY" "$work_dir/units.findings"
compare_lists "$work_dir/timers.reference" "$TIMER_INVENTORY" "$work_dir/timers.findings"

{
    printf '===== Enabled systemd units (systemctl list-unit-files --state=enabled --no-legend) =====\n'
    cat "$work_dir/units.findings"
    printf '\n===== Systemd timers (systemctl list-timers --all --no-legend; unit names only) =====\n'
    cat "$work_dir/timers.findings"
} > "$output_tmp"

chmod 0644 "$output_tmp" || error "cannot set readable permissions on comparison findings"
mv -f -- "$output_tmp" "$OUTPUT_FILE" || error "cannot write comparison findings: $OUTPUT_FILE"
output_tmp=''

printf 'Systemd comparison complete for %s. Findings: %s\n' "$CP_DISTRO" "$OUTPUT_FILE"
