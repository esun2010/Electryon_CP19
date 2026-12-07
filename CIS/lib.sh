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
            # apt.conf also comments with //, which must not become the value.
            sub(/[[:space:]]+\/\/.*$/, "", line)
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

# 0 when a unit can be started at boot: "systemctl is-enabled" reports "alias"
# (exit 0) for a unit name that is only an alternative name of a disabled
# unit, so the state text is what counts, not the exit status.
cis_unit_enabled() {
    local unit=$1 state
    command -v systemctl >/dev/null 2>&1 || return 1
    state=$(systemctl is-enabled "$unit" 2>/dev/null) || state=
    case $state in
        enabled|enabled-runtime|static|indirect|generated) return 0 ;;
    esac
    return 1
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
        if cis_unit_enabled "$unit"; then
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

# Report installed client packages or binaries: 0 absent, 1 present, 2 unknown.
cis_client_absent() {
    local label=$1 binary=$2
    shift 2
    local package
    local -a packages=("$@") found=()
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    for package in "${packages[@]}"; do
        if [[ $(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null) == installed ]]; then
            found+=("$package")
        fi
    done
    if [[ -n $binary ]] && command -v "$binary" >/dev/null 2>&1; then
        found+=("$binary")
    fi
    if ((${#found[@]})); then
        printf 'installed: %s\n' \
            "$(printf '%s\n' "${found[@]}" | sort -u | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
        return 1
    fi
    printf 'no %s package or binary is present\n' "$label"
    return 0
}

# 0 when the installed package already matches the version APT offers.
cis_package_current() {
    local package=$1 installed candidate
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    command -v apt-cache >/dev/null 2>&1 || { printf 'apt-cache is unavailable\n'; return 2; }
    installed=$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null) || {
        printf '%s is not installed\n' "$package"
        return 1
    }
    candidate=$(apt-cache policy "$package" 2>/dev/null | awk '/^ *Candidate:/ { print $2; exit }')
    if [[ -z $candidate || $candidate == '(none)' ]]; then
        printf 'the available version of %s could not be determined\n' "$package"
        return 2
    fi
    if [[ $installed == "$candidate" ]]; then
        printf '%s is up to date (%s)\n' "$package" "$installed"
        return 0
    fi
    printf '%s installed %s, available %s\n' "$package" "$installed" "$candidate"
    return 1
}

# Ownership and mode ceiling for a directory.
cis_dir_access() {
    local path=$1 mask=$2 groups=$3 info mode owner group
    local -a problems=()
    [[ -e $path ]] || { printf '%s is missing\n' "$path"; return 1; }
    [[ -d $path ]] || { printf '%s is not a directory\n' "$path"; return 2; }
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

# Ownership and an explicit list of acceptable modes for a directory.
cis_dir_access_modes() {
    local path=$1 modes=$2 groups=$3 info mode owner group expected
    local -a problems=() allowed=()
    [[ -e $path ]] || { printf '%s is missing\n' "$path"; return 1; }
    [[ -d $path ]] || { printf '%s is not a directory\n' "$path"; return 2; }
    info=$(stat -L -c '%a %U %G' -- "$path" 2>/dev/null) || {
        printf 'cannot read ownership of %s\n' "$path"
        return 2
    }
    read -r mode owner group <<< "$info"
    read -ra allowed <<< "$modes"
    expected=$(printf '%s, ' "${allowed[@]}")
    expected=${expected%, }
    [[ $owner == root ]] || problems+=("owner is $owner")
    [[ " $groups " == *" $group "* ]] || problems+=("group is $group")
    [[ " $modes " == *" $mode "* ]] || problems+=("mode is $mode, expected one of $expected")
    if ((${#problems[@]})); then
        printf '%s: %s\n' "$path" "${problems[*]}"
        return 1
    fi
    printf '%s is %s %s:%s\n' "$path" "$mode" "$owner" "$group"
    return 0
}

# The filesystem actually holding a path and its mount options.
cis_mount_target() {
    findmnt -n -o TARGET --target "$1" 2>/dev/null
}

cis_mount_options() {
    findmnt -n -o OPTIONS --target "$1" 2>/dev/null
}

# 0 when the filesystem holding a path carries a mount option.
cis_check_mount_option() {
    local path=$1 option=$2 options target
    command -v findmnt >/dev/null 2>&1 || { printf 'findmnt is unavailable\n'; return 2; }
    options=$(cis_mount_options "$path") || {
        printf 'cannot read the mount options for %s\n' "$path"
        return 2
    }
    target=$(cis_mount_target "$path") || target=$path
    if [[ ",$options," == *",$option,"* ]]; then
        printf '%s (%s) has %s\n' "$path" "$target" "$option"
        return 0
    fi
    printf '%s (%s) is mounted without %s: %s\n' "$path" "$target" "$option" "$options"
    return 1
}

# Kernel arguments from the running system and the boot configuration.
cis_kernel_arguments() {
    local found=0 line
    if [[ -r /proc/cmdline ]]; then
        tr ' ' '\n' < /proc/cmdline
        found=1
    fi
    if [[ -r /etc/default/grub ]]; then
        while IFS= read -r line; do
            case $line in
                *GRUB_CMDLINE_LINUX=*)
                    line=${line#*GRUB_CMDLINE_LINUX=}
                    line=${line#\"}
                    line=${line%\"}
                    tr ' ' '\n' <<< "$line"
                    found=1
                    ;;
            esac
        done < /etc/default/grub
    fi
    if [[ -r /boot/grub/grub.cfg ]]; then
        awk '/^[[:space:]]*linux[[:space:]]/ { for (i = 2; i <= NF; i++) print $i }' /boot/grub/grub.cfg
        found=1
    fi
    ((found))
}

# Active audit rules. augenrules generates /etc/audit/audit.rules from the
# rules.d drop-ins, so the drop-ins are authoritative whenever any of them has
# content; the generated file is only read when they are all empty (a stale
# generated file must not decide what is configured).
cis_audit_rules() {
    local file rules found=0
    for file in /etc/audit/rules.d/*.rules; do
        [[ -f $file && -r $file ]] || continue
        rules=$(awk '{ line = $0; sub(/#.*/, "", line); if (line ~ /[^[:space:]]/) print line }' "$file")
        [[ -n $rules ]] || continue
        printf '%s\n' "$rules"
        found=1
    done
    ((found)) && return 0
    file=/etc/audit/audit.rules
    [[ -f $file && -r $file ]] || return 0
    awk '{ line = $0; sub(/#.*/, "", line); if (line ~ /[^[:space:]]/) print line }' "$file"
}

# Last umask value configured in the given files.
cis_umask_value() {
    local file line last=
    for file in "$@"; do
        [[ -f $file && -r $file ]] || continue
        while IFS= read -r line; do
            line=${line%%#*}
            [[ $line =~ ^[[:space:]]*umask[[:space:]]+([0-7]{3,4}) ]] || continue
            last=${BASH_REMATCH[1]}
        done < "$file"
    done
    [[ -n $last ]] || return 1
    printf '%s\n' "$last"
}

# Active sudoers lines matching a pattern: 0 found, 1 none, 2 unreadable.
cis_sudoers_lines() {
    local pattern=$1 path line found=0
    [[ -f /etc/sudoers ]] || { printf '/etc/sudoers is missing\n'; return 2; }
    [[ -r /etc/sudoers ]] || { printf '/etc/sudoers is unreadable; run the audit as root\n'; return 2; }
    for path in /etc/sudoers /etc/sudoers.d/*; do
        [[ -f $path ]] || continue
        [[ -r $path ]] || { printf '%s is unreadable; run the audit as root\n' "$path"; return 2; }
        while IFS= read -r line || [[ -n $line ]]; do
            [[ $line =~ ^[[:space:]]*# ]] && continue
            if [[ $line =~ $pattern ]]; then
                printf '%s\n' "$line"
                found=1
            fi
        done < "$path"
    done
    ((found))
}

# 0 when a unit is both active and enabled, with the reason otherwise.
cis_unit_active_enabled() {
    local unit=$1
    systemctl is-active --quiet "$unit" 2>/dev/null || {
        printf '%s is not active\n' "$unit"
        return 1
    }
    cis_unit_enabled "$unit" || {
        printf '%s is not enabled\n' "$unit"
        return 1
    }
    printf '%s is active and enabled\n' "$unit"
    return 0
}

# Numeric sysctl value; 2 when it cannot be read.
cis_sysctl_value() {
    local key=$1 value
    command -v sysctl >/dev/null 2>&1 || { printf 'sysctl is unavailable\n'; return 2; }
    value=$(cis_run sysctl -n "$key" 2>/dev/null) || {
        printf 'cannot read %s\n' "$key"
        return 2
    }
    printf '%s\n' "$value"
}

# Compare one or more key=value sysctl expectations.
cis_sysctl_equals() {
    local -a settings=("$@")
    local setting key expected value status failed=0 report=()
    for setting in "${settings[@]}"; do
        key=${setting%%=*}
        expected=${setting#*=}
        value=$(cis_sysctl_value "$key")
        status=$?
        if ((status != 0)); then
            printf '%s\n' "$value"
            return 2
        fi
        report+=("$key=$value")
        [[ $value == "$expected" ]] || failed=1
    done
    printf '%s\n' "${report[*]}"
    ((failed == 0))
}

# ---------------------------------------------------------------------------
# Kernel module availability, shared by the filesystem and network checks.

# 0 when a module is currently loaded, 1 when it is not.
cis_module_loaded() {
    local normalized=${1//-/_}
    command -v lsmod >/dev/null 2>&1 || return 1
    cis_run lsmod 2>/dev/null |
        awk -v m="$normalized" '$1 == m { found = 1 } END { exit !found }'
}

# True when modprobe reports an "install ... /bin/false" style refusal.
cis_module_refused() {
    case $1 in
        *'/bin/false'*|*'/usr/bin/false'*|*'/bin/true'*|*'/usr/bin/true'*) return 0 ;;
    esac
    return 1
}

# True when the module is compiled into the running kernel, where modprobe
# refuses it silently because there is nothing to load.
cis_module_builtin() {
    local normalized=${1//-/_} file=/lib/modules/$(uname -r)/modules.builtin
    [[ -r $file ]] || return 1
    grep -Eq "/${normalized}\.ko$" "$file"
}

# 0 when the module can never be used, 1 when it can still be loaded.
cis_check_module_unavailable() {
    local module=$1 normalized=${1//-/_} output status detail
    command -v modprobe >/dev/null 2>&1 || { printf 'modprobe is unavailable\n'; return 2; }
    if cis_module_loaded "$module"; then
        printf 'the %s module is loaded\n' "$module"
        return 1
    fi
    # A module compiled into the kernel cannot be loaded or blacklisted away,
    # so its presence in the kernel is not something a blacklist can fix.
    if cis_module_builtin "$module"; then
        printf 'the %s module is compiled into the running kernel and cannot be loaded separately\n' "$module"
        return 0
    fi
    # -n -v shows what would run without loading anything: an insmod line means
    # the module is still loadable, "/bin/false" means modprobe.d refuses it.
    output=$(cis_run modprobe -n -v "$module" 2>&1)
    status=$?
    if cis_module_refused "$output"; then
        printf 'the %s module is refused by modprobe.d\n' "$module"
        return 0
    fi
    if [[ $output == *builtin* ]]; then
        printf 'the %s module is compiled into the running kernel and cannot be loaded separately\n' "$module"
        return 0
    fi
    if ((status != 0)); then
        printf 'the %s module is not present on this system\n' "$module"
        return 0
    fi
    # The dependency insmod lines come first; report the module's own line.
    detail=$(awk -v m="/$normalized.ko" 'index($0, m) { print; exit }' <<< "$output")
    [[ -n $detail ]] || detail=$(awk 'NF { line = $0 } END { print line }' <<< "$output")
    [[ -n $detail ]] || { printf 'modprobe reported nothing for %s\n' "$module"; return 2; }
    printf 'the %s module can still be loaded: %s\n' "$module" "$detail"
    return 1
}

# ---------------------------------------------------------------------------
# Audit rule matchers, shared by the lesser- and low-priority checks.

cis_audit_require() {
    local description=$1 pattern=$2 rules
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    if grep -Eq -- "$pattern" <<< "$rules"; then
        printf '%s is collected\n' "$description"
        return 0
    fi
    printf 'no audit rule collects %s\n' "$description"
    return 1
}

# Report audit rule files that lack a watch on one of the given paths.
# A trailing slash is allowed so "-w /etc/pam.d/ -p wa" satisfies /etc/pam.d.
# A path the system does not have (for example /etc/pam.conf or /etc/network
# on a netplan-only install) cannot be watched, so it is skipped as long as
# another path of the group exists to carry the requirement.
cis_audit_watch() {
    local rules path missing=() wanted=0
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    for path in "$@"; do
        [[ -e $path ]] && wanted=$((wanted + 1))
    done
    for path in "$@"; do
        if [[ ! -e $path ]] && ((wanted > 0)); then
            continue
        fi
        grep -Eq -- "$path/?([^[:alnum:]_.-]|$)" <<< "$rules" || missing+=("$path")
    done
    if ((${#missing[@]})); then
        printf 'no audit watch on %s\n' "${missing[*]}"
        return 1
    fi
    printf 'audit watches cover %s\n' "$*"
    return 0
}

# ---------------------------------------------------------------------------
# Audit daemon configuration, audit execution rules, time synchronization
# and the effective ufw policy.

# 0 when /etc/audit/auditd.conf is present and readable, else the reason.
# Shared so a missing file gives the same result for every audit check.
cis_auditd_conf() {
    [[ -e /etc/audit/auditd.conf ]] || {
        printf '/etc/audit/auditd.conf is missing (auditd is not installed or not configured)\n'
        return 1
    }
    [[ -r /etc/audit/auditd.conf ]] || {
        printf '/etc/audit/auditd.conf is unreadable; run the audit as root\n'
        return 2
    }
    return 0
}

# Paths that the audit rules watch for execution (perm=x or -p x).
cis_audit_exec_paths() {
    cis_audit_rules | awk '
        {
            line = $0
            perm = ""
            if (match(line, /perm[[:space:]]*=[[:space:]]*[^[:space:],]+/)) {
                perm = substr(line, RSTART, RLENGTH)
                sub(/^perm[[:space:]]*=[[:space:]]*/, "", perm)
            } else if (match(line, /-p[[:space:]]+[^[:space:]]+/)) {
                perm = substr(line, RSTART, RLENGTH)
                sub(/^-p[[:space:]]+/, "", perm)
            }
            if (index(perm, "x") == 0) next
            if (match(line, /path[[:space:]]*=[[:space:]]*[^[:space:]]+/)) {
                path = substr(line, RSTART, RLENGTH)
                sub(/^path[[:space:]]*=[[:space:]]*/, "", path)
                print path
            } else if (match(line, /-w[[:space:]]+[^[:space:]]+/)) {
                path = substr(line, RSTART, RLENGTH)
                sub(/^-w[[:space:]]+/, "", path)
                print path
            }
        }
    ' | sed 's|/*$||' | sort -u
}

# Require a rule that watches a path for writes or attribute changes. auditctl
# accepts the path and the permission arguments in either order, so they are
# matched independently on the same rule line.
cis_audit_require_path_perm() {
    local description=$1 pattern=$2 rules
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    if awk -v p="$pattern" '
        $0 !~ p { next }
        /perm[[:space:]]*=[[:space:]]*[^[:space:],]*w/ { found = 1 }
        /-p[[:space:]]+[^[:space:]]*w/ { found = 1 }
        END { exit !found }
    ' <<< "$rules"; then
        printf '%s is collected\n' "$description"
        return 0
    fi
    printf 'no audit rule collects %s\n' "$description"
    return 1
}

# Require an audit rule that watches a binary for execution (perm=x).
cis_audit_exec_rule() {
    local label=$1 binary=$2 path paths
    if ! path=$(command -v "$binary" 2>/dev/null); then
        printf '%s is not installed, so no execution rule is required\n' "$binary"
        return 0
    fi
    paths=$(cis_audit_exec_paths)
    [[ -n $paths ]] || { printf 'no audit rules are configured\n'; return 1; }
    if grep -Fxq -- "$path" <<< "$paths"; then
        printf '%s is watched for execution (%s)\n' "$label" "$path"
        return 0
    fi
    printf 'no audit rule watches %s for execution (%s)\n' "$label" "$path"
    return 1
}

# The time synchronization unit that is currently active, if any.
cis_time_sync_active_unit() {
    local unit
    command -v systemctl >/dev/null 2>&1 || return 1
    for unit in chrony chronyd ntp ntpsec systemd-timesyncd; do
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            printf '%s\n' "$unit"
            return 0
        fi
    done
    return 1
}

# 0 with the active daemon's name when a supported service other than the
# given family (chrony or timesyncd) is providing time synchronization.
cis_time_sync_other_than() {
    local family=$1 unit
    unit=$(cis_time_sync_active_unit) || return 1
    case $family in
        chrony)
            case $unit in
                chrony|chronyd) return 1 ;;
            esac
            ;;
        timesyncd)
            [[ $unit == systemd-timesyncd ]] && return 1
            ;;
    esac
    printf '%s\n' "$unit"
    return 0
}

# The effective default policy line from ufw itself.
# 0 with the "Default: ..." line, 1 when ufw is inactive (nothing is in
# force), 2 when it cannot be determined.
cis_ufw_defaults() {
    local status line
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 2; }
    status=$(cis_run ufw status 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    if ! grep -Eq '^Status:[[:space:]]*active' <<< "$status"; then
        printf 'ufw is inactive, so no default policy is in force\n'
        return 1
    fi
    status=$(cis_run ufw status verbose 2>/dev/null) || status=
    line=$(grep -E '^Default:' <<< "$status" | head -n 1)
    [[ -n $line ]] || {
        printf 'the effective ufw default policy could not be read\n'
        return 2
    }
    printf '%s\n' "$line"
    return 0
}

# Check one direction of the effective ufw default policy, as ufw reports it.
cis_ufw_default_direction() {
    local direction=$1 line policy status
    line=$(cis_ufw_defaults)
    status=$?
    ((status == 0)) || { printf '%s\n' "$line"; return "$status"; }
    policy=$(sed -n "s/.* \([a-z]\+\) ($direction).*/\1/p" <<< "$line" | head -n 1)
    [[ -n $policy ]] || {
        printf 'the %s policy is not reported by ufw status: %s\n' "$direction" "$line"
        return 2
    }
    case $policy in
        deny|reject|disabled)
            printf '%s\n' "$line"
            return 0
            ;;
    esac
    printf '%s (the %s policy is %s)\n' "$line" "$direction" "$policy"
    return 1
}
