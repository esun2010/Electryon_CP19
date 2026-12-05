#!/usr/bin/env bash
# Read-only helpers shared by the CIS benchmark checks.
# Nothing here writes to the system: the audit only inspects it.
# shellcheck shell=bash

# Bound every external command so a stuck tool cannot stall the audit.
cis_run() {
    if command -v timeout >/dev/null 2>&1; then
        timeout 180 "$@"
    else
        "$@"
    fi
}

# Last active value of a key in a configuration file. Handles "key = value",
# "key=value" and the "key value" form used by /etc/login.defs.
cis_conf_value() {
    local file=$1 key=$2 value
    [[ -f $file && -r $file ]] || return 1
    value=$(awk -v k="$key" '
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (line ~ ("^" k "[[:space:]]*=")) {
                sub(/^[^=]*=[[:space:]]*/, "", line)
            } else if (line ~ ("^" k "[[:space:]]+")) {
                sub(/^[^[:space:]]+[[:space:]]+/, "", line)
            } else {
                next
            }
            sub(/[[:space:]]+#.*$/, "", line)
            sub(/[[:space:]]+$/, "", line)
            sub(/;$/, "", line)
            sub(/[[:space:]]+$/, "", line)
            v = line
            found = 1
        }
        END {
            if (!found) exit 1
            print v
        }
    ' "$file") || return 1
    value=${value#\"}
    value=${value%\"}
    value=${value#\'}
    value=${value%\'}
    printf '%s\n' "$value"
}

# True when a configuration file contains an active bare flag, such as
# "even_deny_root" in /etc/security/faillock.conf.
cis_conf_flag() {
    local file=$1 key=$2
    [[ -f $file && -r $file ]] || return 1
    awk -v k="$key" '
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (line ~ ("^" k "([[:space:]]|=|$)")) found = 1
        }
        END { exit !found }
    ' "$file"
}

# name:uid:gid:shell for every account in /etc/passwd.
cis_passwd_rows() {
    [[ -r /etc/passwd ]] || return 1
    awk -F: 'NF >= 7 && $1 !~ /^#/ { print $1 ":" $3 ":" $4 ":" $7 }' /etc/passwd
}

# name:gid:members for every group in /etc/group.
cis_group_rows() {
    [[ -r /etc/group ]] || return 1
    awk -F: 'NF >= 4 && $1 !~ /^#/ { print $1 ":" $3 ":" $4 }' /etc/group
}

# name:password-field for every entry in /etc/shadow.
cis_shadow_rows() {
    [[ -r /etc/shadow ]] || return 1
    awk -F: '{ print $1 ":" $2 }' /etc/shadow
}

# Join the first three lines of a list for a one-line message.
cis_preview() {
    awk 'NR == 1 { printf "%s", $0; next }
         NR <= 3 { printf ", %s", $0; next }
         NR == 4 { exit }'
}

# UID_MIN from /etc/login.defs, defaulting to the distribution value.
cis_uid_min() {
    local value
    value=$(cis_conf_value /etc/login.defs UID_MIN) || value=
    [[ $value =~ ^[0-9]+$ ]] || value=1000
    printf '%s\n' "$value"
}

# A shell that cannot be used interactively.
cis_shell_is_invalid() {
    local shell=${1:-}
    [[ -n $shell ]] || return 0
    case $shell in
        */nologin|*/false|*/sync|*/halt|*/shutdown) return 0 ;;
    esac
    return 1
}

# Print the active rules of one PAM service file, expanding @include lines.
cis_pam_stack() {
    local file=$1 depth=${2:-0} line
    ((depth <= 8)) || return 0
    [[ -f $file && -r $file ]] || return 0
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        # A '#' starts a comment at the beginning of a line or after a space.
        [[ $line == *'#'* ]] && line=${line%%#*}
        line=${line#"${line%%[![:space:]]*}"}
        line=${line%"${line##*[![:space:]]}"}
        [[ -n $line ]] || continue
        local -a fields=()
        read -r -a fields <<< "$line"
        ((${#fields[@]})) || continue
        if [[ ${fields[0]} == '@include' ]]; then
            [[ ${#fields[@]} -ge 2 ]] || continue
            cis_pam_stack "/etc/pam.d/${fields[1]}" $((depth + 1))
        else
            printf '%s\n' "$line"
        fi
    done < "$file"
}

# Active rules of a PAM type that reference a module, across service stacks.
cis_pam_rules() {
    local type=$1 module=$2 service
    shift 2
    for service in "$@"; do
        cis_pam_stack "/etc/pam.d/$service"
    done | awk -v t="$type" -v m="$module" '$1 == t && index($0, m) { print }'
}

# Print "<unit> is active|enabled" when any candidate unit is in use.
cis_service_in_use() {
    local unit
    for unit in "$@"; do
        [[ -n $unit ]] || continue
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            printf '%s is active\n' "$unit"
            return 0
        fi
        if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
            printf '%s is enabled\n' "$unit"
            return 0
        fi
    done
    return 1
}

# 0: a port is listening on a non-loopback address, 1: none, 2: cannot tell.
cis_port_listening() {
    local port lines
    command -v ss >/dev/null 2>&1 || return 2
    for port in "$@"; do
        [[ -n $port ]] || continue
        lines=$(cis_run ss -H -lntu "sport = :$port" 2>/dev/null) || return 2
        [[ -n $lines ]] || continue
        if grep -Ev '[[:space:]]127\.|\[::1\]' <<< "$lines" | grep -q .; then
            printf 'port %s is listening\n' "$port"
            return 0
        fi
    done
    return 1
}

# Shared body for the "service not in use" categories.
cis_service_unused() {
    local label=$1 ports=${2:-} units=${3:-} detail status
    detail=$(cis_service_in_use $units)
    if (($? == 0)); then
        printf '%s\n' "$detail"
        return 1
    fi
    if [[ -n $ports ]]; then
        detail=$(cis_port_listening $ports)
        status=$?
        case $status in
            0)
                printf '%s\n' "$detail"
                return 1
                ;;
            2)
                printf 'listening sockets cannot be inspected\n'
                return 2
                ;;
        esac
    fi
    printf '%s is not active, enabled or listening\n' "$label"
    return 0
}

# Local filesystems worth scanning, excluding pseudo filesystems.
cis_local_mounts() {
    local mounts=
    if command -v findmnt >/dev/null 2>&1; then
        mounts=$(findmnt -rn -o TARGET,FSTYPE 2>/dev/null | awk '
            $2 ~ /^(ext2|ext3|ext4|xfs|btrfs|zfs|f2fs|jfs|reiserfs|vfat|exfat|ntfs|ntfs3|overlay)$/ { print $1 }
        ')
    fi
    if [[ -z $mounts ]]; then
        printf '/\n'
    else
        printf '%s\n' "$mounts"
    fi
}

# find(1) over every local filesystem, never crossing into another one twice.
cis_find() {
    local mount
    while IFS= read -r mount; do
        [[ -n $mount ]] || continue
        cis_run find "$mount" -xdev -mindepth 1 "$@" 2>/dev/null
    done < <(cis_local_mounts)
}

# Ownership and mode ceiling for a protected file.
# usage: cis_file_access <path> <forbidden-mode-mask> <allowed groups>
cis_file_access() {
    local path=$1 mask=$2 groups=$3 info mode owner group
    local -a problems=()
    [[ -e $path ]] || { printf '%s is missing\n' "$path"; return 1; }
    [[ -f $path ]] || { printf '%s is not a regular file\n' "$path"; return 2; }
    info=$(stat -L -c '%a %U %G' -- "$path" 2>/dev/null) || {
        printf 'cannot read ownership of %s\n' "$path"
        return 2
    }
    read -r mode owner group <<< "$info"
    [[ $owner == root ]] || problems+=("owner is $owner")
    [[ " $groups " == *" $group "* ]] || problems+=("group is $group")
    if (( (8#$mode & 8#$mask) != 0 )); then
        problems+=("mode is $mode")
    fi
    if ((${#problems[@]})); then
        printf '%s: %s\n' "$path" "${problems[*]}"
        return 1
    fi
    printf '%s is %s %s:%s\n' "$path" "$mode" "$owner" "$group"
    return 0
}

# Installed package status; 0 installed, 1 not installed, 2 cannot tell.
cis_package_installed() {
    local package=$1
    command -v dpkg-query >/dev/null 2>&1 || return 2
    [[ $(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null) == installed ]]
}
