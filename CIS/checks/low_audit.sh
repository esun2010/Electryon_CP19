#!/usr/bin/env bash
# Low-priority checks: the remaining audit rules, the permissions of the audit
# logs, configuration and tools, and the integrity of the audit tooling.
# shellcheck shell=bash

# Pass when any of the given paths is watched by an audit rule.
cis_audit_any_watch() {
    local rules path
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    for path in "$@"; do
        if grep -Eq -- "$path/?([^[:alnum:]_.-]|$)" <<< "$rules"; then
            printf 'audit rules watch %s\n' "$path"
            return 0
        fi
    done
    printf 'no audit watch on any of %s\n' "$*"
    return 1
}

# Require every named syscall or errno to appear in the audit rules.
cis_audit_syscalls() {
    local description=$1 rules token
    shift
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    local -a missing=()
    for token in "$@"; do
        grep -Eq "(^|[^[:alnum:]_])${token}([^[:alnum:]_]|$)" <<< "$rules" ||
            missing+=("$token")
    done
    if ((${#missing[@]})); then
        printf 'no audit rule covers %s: %s\n' "$description" "${missing[*]}"
        return 1
    fi
    printf 'audit rules cover %s\n' "$description"
    return 0
}

# Ownership or mode of a set of paths.
# usage: cis_audit_aspect <label> <mode|owner|group> <mask> <paths...>
cis_audit_aspect() {
    local label=$1 aspect=$2 mask=$3 path info mode owner group total=0
    shift 3
    local -a problems=()
    if (($# == 0)); then
        printf 'no %s are present\n' "$label"
        return 1
    fi
    for path in "$@"; do
        if [[ ! -e $path ]]; then
            problems+=("$path is missing")
            continue
        fi
        total=$((total + 1))
        info=$(stat -L -c '%a %U %G' -- "$path" 2>/dev/null) || {
            printf 'cannot read ownership of %s\n' "$path"
            return 2
        }
        read -r mode owner group <<< "$info"
        case $aspect in
            mode) (( (8#$mode & 8#$mask) != 0 )) && problems+=("$path: mode $mode") ;;
            owner) [[ $owner == root ]] || problems+=("$path: owner $owner") ;;
            group) [[ $group == root ]] || problems+=("$path: group $group") ;;
        esac
    done
    if ((${#problems[@]})); then
        printf '%s %s problem(s), for example: %s\n' "$label" "${#problems[@]}" \
            "$(cis_preview <<< "$(printf '%s\n' "${problems[@]}")")"
        return 1
    fi
    printf 'all %s %s are as expected\n' "$total" "$label"
    return 0
}

cis_audit_log_files() {
    local path
    for path in /var/log/audit/*.log; do
        [[ -e $path ]] && printf '%s\n' "$path"
    done
}

cis_audit_config_files() {
    local path
    for path in /etc/audit/auditd.conf /etc/audit/audit.rules /etc/audit/rules.d/*.rules; do
        [[ -e $path ]] && printf '%s\n' "$path"
    done
}

cis_audit_tools() {
    local path
    for path in /sbin/auditctl /sbin/auditd /sbin/aureport /sbin/ausearch \
        /sbin/autrace /sbin/augenrules; do
        [[ -e $path ]] && printf '%s\n' "$path"
    done
}

cis_check_audit_datetime() {
    # clock_adjtime is the third time-change syscall a complete rule set covers,
    # and /etc/localtime must be watched for changes as well.
    cis_audit_syscalls 'the time-change syscalls' \
        adjtimex settimeofday clock_settime clock_adjtime || return 1
    cis_audit_watch /etc/localtime
}

cis_check_audit_network_environment() {
    local rules failure=
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    if ! grep -Eq -- '/etc/network/?([^[:alnum:]_.-]|$)' <<< "$rules"; then
        failure='no audit watch on /etc/network'
    elif ! grep -Eq '(^|[[:space:]])/(usr/)?s?bin/(hostname|domainname)([[:space:]]|$)' <<< "$rules" &&
        ! grep -Eq '(sethostname|setdomainname)' <<< "$rules"; then
        failure='no rule for the sethostname and setdomainname calls'
    fi
    [[ -z $failure ]] || { printf '%s\n' "$failure"; return 1; }
    printf 'network configuration changes are audited\n'
    return 0
}

cis_check_audit_unsuccessful_access() {
    cis_audit_syscalls 'unsuccessful file access attempts' EACCES EPERM
}

# CIS groups the mode, ownership and extended-attribute changes into three
# rules; every syscall in them has to be covered.
cis_check_audit_permission_changes() {
    cis_audit_syscalls 'permission and ownership changes' \
        chmod fchmod fchmodat chown fchown lchown fchownat \
        setxattr lsetxattr fsetxattr removexattr lremovexattr fremovexattr
}

cis_check_audit_mounts() {
    # Only a -S (syscall) rule collects the mount call: a path watch such as
    # -w /usr/bin/mount -p x or a -k mount key does not.
    cis_audit_require 'successful file system mounts' \
        '-S[[:space:]]+[-A-Za-z0-9_,]*mount([[:space:],]|$)'
}

cis_check_audit_sessions() {
    local rules failure=
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    if ! grep -Eq '(/var)?/run/utmp/?([^[:alnum:]_.-]|$)' <<< "$rules"; then
        failure='no audit watch on utmp'
    elif ! grep -Eq '/var/log/wtmp/?([^[:alnum:]_.-]|$)' <<< "$rules"; then
        failure='no audit watch on wtmp'
    elif ! grep -Eq '/var/log/btmp/?([^[:alnum:]_.-]|$)' <<< "$rules"; then
        failure='no audit watch on btmp'
    fi
    [[ -z $failure ]] || { printf '%s\n' "$failure"; return 1; }
    printf 'audit watches cover utmp, wtmp and btmp\n'
    return 0
}

cis_check_audit_deletions() {
    cis_audit_syscalls 'file deletions and renames' unlink unlinkat rename renameat
}

cis_check_audit_mac_policy() {
    cis_audit_any_watch /etc/selinux /etc/apparmor /etc/apparmor.d
}

# CIS audits these commands with an execution rule on the binary itself, so a
# rule set that merely mentions the command name is not enough.
cis_check_audit_chcon() { cis_audit_exec_rule 'chcon usage' chcon; }
cis_check_audit_setfacl() { cis_audit_exec_rule 'setfacl usage' setfacl; }
cis_check_audit_chacl() { cis_audit_exec_rule 'chacl usage' chacl; }
cis_check_audit_usermod() { cis_audit_exec_rule 'usermod usage' usermod; }

cis_check_audit_log_mode() {
    local -a files=()
    mapfile -t files < <(cis_audit_log_files)
    cis_audit_aspect 'audit log files' mode 0137 "${files[@]}"
}

cis_check_audit_log_owner() {
    local -a files=()
    mapfile -t files < <(cis_audit_log_files)
    cis_audit_aspect 'audit log files' owner 0 "${files[@]}"
}

cis_check_audit_log_group() {
    local -a files=()
    mapfile -t files < <(cis_audit_log_files)
    cis_audit_aspect 'audit log files' group 0 "${files[@]}"
}

cis_check_audit_dir_mode() {
    cis_audit_aspect 'audit log directory' mode 0027 /var/log/audit
}

# auditd.conf is required, so all three configuration checks report it with
# the same status and reason when it is missing or unreadable.
cis_check_audit_config_mode() {
    local -a files=()
    cis_auditd_conf || return
    mapfile -t files < <(cis_audit_config_files)
    cis_audit_aspect 'audit configuration files' mode 0137 "${files[@]}"
}

cis_check_audit_config_owner() {
    local -a files=()
    cis_auditd_conf || return
    mapfile -t files < <(cis_audit_config_files)
    cis_audit_aspect 'audit configuration files' owner 0 "${files[@]}"
}

cis_check_audit_config_group() {
    local -a files=()
    cis_auditd_conf || return
    mapfile -t files < <(cis_audit_config_files)
    cis_audit_aspect 'audit configuration files' group 0 "${files[@]}"
}

cis_check_audit_tools_mode() {
    local -a files=()
    mapfile -t files < <(cis_audit_tools)
    cis_audit_aspect 'audit tools' mode 0022 "${files[@]}"
}

cis_check_audit_tools_owner() {
    local -a files=()
    mapfile -t files < <(cis_audit_tools)
    cis_audit_aspect 'audit tools' owner 0 "${files[@]}"
}

cis_check_audit_tools_group() {
    local -a files=()
    mapfile -t files < <(cis_audit_tools)
    cis_audit_aspect 'audit tools' group 0 "${files[@]}"
}

cis_check_aide_installed() {
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    if cis_package_installed aide || cis_package_installed aide-common; then
        if command -v aide >/dev/null 2>&1 || [[ -x /usr/bin/aide.wrapper ]]; then
            printf 'AIDE is installed\n'
            return 0
        fi
        printf 'an AIDE package is installed but no aide command is available\n'
        return 1
    fi
    printf 'AIDE is not installed\n'
    return 1
}

cis_check_aide_schedule() {
    local file found=
    for file in /etc/cron.daily/aide /etc/cron.d/*aide*; do
        [[ -e $file ]] && found="cron job $file"
    done
    if [[ -z $found ]]; then
        for file in /etc/crontab /etc/cron.d/*; do
            [[ -f $file && -r $file ]] || continue
            if grep -Eq '^[^#]*\baide\b' "$file"; then
                found="cron entry in $file"
                break
            fi
        done
    fi
    if [[ -z $found ]] && command -v systemctl >/dev/null 2>&1; then
        for file in dailyaidecheck.timer aidecheck.timer aide-dailyaidecheck.timer; do
            if systemctl is-active --quiet "$file" 2>/dev/null; then
                found="timer $file"
                break
            fi
        done
    fi
    [[ -n $found ]] || { printf 'no scheduled AIDE check is configured\n'; return 1; }
    printf 'filesystem integrity is checked by %s\n' "$found"
    return 0
}

cis_check_aide_audit_tools() {
    local tool file
    local -a configs=() missing=()
    for file in /etc/aide/aide.conf /etc/aide.conf; do
        [[ -f $file && -r $file ]] && configs+=("$file")
    done
    for file in /etc/aide/aide.conf.d/*; do
        [[ -f $file && -r $file ]] && configs+=("$file")
    done
    ((${#configs[@]})) || { printf 'no AIDE configuration file is present\n'; return 1; }
    for tool in auditctl auditd ausearch aureport autrace augenrules; do
        # A commented-out AIDE rule protects nothing, so comments are dropped
        # before the rule text is inspected.
        awk -v t="$tool" '
            { line = $0; sub(/#.*/, "", line) }
            line ~ ("(^|[^[:alnum:]_])" t "([^[:alnum:]_]|$)") { found = 1 }
            END { exit !found }
        ' "${configs[@]}" 2>/dev/null || missing+=("$tool")
    done
    if ((${#missing[@]})); then
        printf 'the AIDE rules do not cover %s\n' "${missing[*]}"
        return 1
    fi
    printf 'the AIDE rules cover every audit tool\n'
    return 0
}

cis_register low 'Date and time modification events collected' cis_check_audit_datetime
cis_register low 'Network environment modification events collected' cis_check_audit_network_environment
cis_register low 'Unsuccessful file access attempts collected' cis_check_audit_unsuccessful_access
cis_register low 'Permission modification events collected' cis_check_audit_permission_changes
cis_register low 'Successful file system mounts collected' cis_check_audit_mounts
cis_register low 'Session initiation information collected' cis_check_audit_sessions
cis_register low 'File deletion events by users collected' cis_check_audit_deletions
cis_register low 'Mandatory Access Control modification events collected' cis_check_audit_mac_policy
cis_register low 'chcon usage collected' cis_check_audit_chcon
cis_register low 'setfacl usage collected' cis_check_audit_setfacl
cis_register low 'chacl usage collected' cis_check_audit_chacl
cis_register low 'usermod usage collected' cis_check_audit_usermod
cis_register low 'Audit log files mode' cis_check_audit_log_mode
cis_register low 'Audit log files owner' cis_check_audit_log_owner
cis_register low 'Audit log files group owner' cis_check_audit_log_group
cis_register low 'Audit log directory mode' cis_check_audit_dir_mode
cis_register low 'Audit configuration files mode' cis_check_audit_config_mode
cis_register low 'Audit configuration files owner' cis_check_audit_config_owner
cis_register low 'Audit configuration files group owner' cis_check_audit_config_group
cis_register low 'Audit tools mode' cis_check_audit_tools_mode
cis_register low 'Audit tools owner' cis_check_audit_tools_owner
cis_register low 'Audit tools group owner' cis_check_audit_tools_group
cis_register low 'AIDE installed' cis_check_aide_installed
cis_register low 'Filesystem integrity regularly checked' cis_check_aide_schedule
cis_register low 'Cryptographic mechanisms protect audit tool integrity' cis_check_aide_audit_tools
