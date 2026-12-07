#!/usr/bin/env bash
# Lesser-priority checks: auditd installation, retention settings, key audit
# rules and the logging services.
# shellcheck shell=bash

# cis_audit_require and cis_audit_watch live in lib.sh.
cis_auditd_value() {
    local key=$1 value
    # cis_auditd_conf gives every auditd.conf consumer the same result when
    # the file is missing or unreadable.
    cis_auditd_conf || return
    value=$(cis_conf_value /etc/audit/auditd.conf "$key") || {
        printf '%s is not set in auditd.conf\n' "$key"
        return 1
    }
    printf '%s\n' "$value"
}

cis_check_auditd_packages() {
    local package missing=()
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    for package in auditd audispd-plugins; do
        cis_package_installed "$package" || missing+=("$package")
    done
    if ((${#missing[@]})); then
        printf 'not installed: %s\n' "${missing[*]}"
        return 1
    fi
    printf 'auditd and audispd-plugins are installed\n'
    return 0
}

cis_check_auditd_service() {
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    cis_unit_active_enabled auditd
}

cis_check_audit_boot() {
    local arguments
    arguments=$(cis_kernel_arguments) || {
        printf 'the kernel command line could not be determined\n'
        return 2
    }
    if grep -qx 'audit=1' <<< "$arguments"; then
        printf 'audit=1 is set for early boot\n'
        return 0
    fi
    printf 'audit=1 is not in the kernel or bootloader arguments\n'
    return 1
}

cis_check_audit_backlog() {
    local arguments value limit
    arguments=$(cis_kernel_arguments) || {
        printf 'the kernel command line could not be determined\n'
        return 2
    }
    value=$(grep -E '^audit_backlog_limit=[0-9]+$' <<< "$arguments" | tail -n 1)
    [[ -n $value ]] || {
        printf 'audit_backlog_limit is not in the kernel or bootloader arguments\n'
        return 1
    }
    limit=${value#*=}
    if ((10#$limit >= 8192)); then
        printf 'audit_backlog_limit=%s\n' "$limit"
        return 0
    fi
    printf 'audit_backlog_limit=%s (expected 8192 or more)\n' "$limit"
    return 1
}

cis_check_audit_log_size() {
    local value status
    value=$(cis_auditd_value max_log_file); status=$?
    if ((status != 0)); then printf '%s\n' "$value"; return "$status"; fi
    [[ $value =~ ^[0-9]+$ ]] || { printf 'max_log_file=%s is not a number\n' "$value"; return 1; }
    if ((10#$value >= 8)); then
        printf 'max_log_file=%s\n' "$value"
        return 0
    fi
    printf 'max_log_file=%s (expected 8 MB or more)\n' "$value"
    return 1
}

cis_check_audit_keep_logs() {
    local value status
    value=$(cis_auditd_value max_log_file_action); status=$?
    if ((status != 0)); then printf '%s\n' "$value"; return "$status"; fi
    if [[ ${value,,} == keep_logs ]]; then
        printf 'max_log_file_action=keep_logs\n'
        return 0
    fi
    printf 'max_log_file_action=%s (expected keep_logs)\n' "$value"
    return 1
}

cis_check_audit_disk_full() {
    local value status
    value=$(cis_auditd_value disk_full_action); status=$?
    if ((status != 0)); then printf '%s\n' "$value"; return "$status"; fi
    case ${value,,} in
        halt|single)
            printf 'disk_full_action=%s\n' "$value"
            return 0
            ;;
    esac
    printf 'disk_full_action=%s (expected halt or single)\n' "$value"
    return 1
}

cis_check_audit_space_left() {
    local value status
    value=$(cis_auditd_value space_left_action); status=$?
    if ((status != 0)); then printf '%s\n' "$value"; return "$status"; fi
    case ${value,,} in
        email|exec)
            printf 'space_left_action=%s\n' "$value"
            return 0
            ;;
    esac
    printf 'space_left_action=%s (expected email or exec)\n' "$value"
    return 1
}

cis_check_audit_sudoers() {
    cis_audit_require_path_perm 'changes to /etc/sudoers' '/etc/sudoers([.]d)?([/[:space:]]|$)'
}

cis_check_audit_user_actions() {
    cis_audit_require 'actions taken as another user' \
        '(euid!=uid|uid!=euid)'
}

cis_check_audit_sudo_log() {
    cis_audit_require_path_perm 'events that modify the sudo log file' 'sudo[.]log([^[:alnum:]_]|$)'
}

# CIS requires one execution rule per SUID/SGID program; a generic execve
# rule does not record which privileged program was run.
cis_check_audit_privileged() {
    local rules paths path
    local -a privileged=() missing=()
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    paths=$(cis_audit_exec_paths)
    mapfile -t privileged < <(
        cis_find -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null | sort -u
    )
    ((${#privileged[@]})) || { printf 'no SUID or SGID executables are present\n'; return 0; }
    for path in "${privileged[@]}"; do
        grep -Fxq -- "$path" <<< "$paths" || missing+=("$path")
    done
    if ((${#missing[@]})); then
        printf '%s of %s privileged executables have no execution rule, for example: %s\n' \
            "${#missing[@]}" "${#privileged[@]}" \
            "$(cis_preview <<< "$(printf '%s\n' "${missing[@]}")")"
        return 1
    fi
    printf 'all %s privileged executables are watched for execution\n' "${#privileged[@]}"
    return 0
}

cis_check_audit_accounts() {
    cis_audit_watch /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/security/opasswd
}

cis_check_audit_group() {
    cis_audit_watch /etc/group
}

cis_check_audit_passwd() {
    cis_audit_watch /etc/passwd
}

cis_check_audit_shadow() {
    cis_audit_watch /etc/shadow /etc/gshadow
}

cis_check_audit_opasswd() {
    cis_audit_watch /etc/security/opasswd
}

cis_check_audit_nsswitch() {
    cis_audit_watch /etc/nsswitch.conf
}

cis_check_audit_pam() {
    cis_audit_watch /etc/pam.conf /etc/pam.d
}

cis_check_audit_hosts() {
    cis_audit_watch /etc/hosts /etc/hostname
}

cis_check_audit_issue() {
    cis_audit_watch /etc/issue /etc/issue.net
}

cis_check_audit_network() {
    cis_audit_watch /etc/network /etc/networks
}

cis_check_audit_hostname_syscalls() {
    cis_audit_require 'changes to the system name' '(sethostname|setdomainname)'
}

cis_check_audit_logins() {
    cis_audit_watch /var/log/lastlog /var/log/faillog /var/log/wtmp /var/log/btmp
}

cis_check_audit_modules() {
    local rules token missing=()
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    for token in init_module finit_module delete_module; do
        grep -Eq "(^|[^[:alnum:]_])$token([^[:alnum:]_]|$)" <<< "$rules" || missing+=("$token")
    done
    if ((${#missing[@]})); then
        printf 'not audited: %s\n' "${missing[*]}"
        return 1
    fi
    printf 'kernel module loading and unloading are audited\n'
    return 0
}

cis_check_audit_immutable() {
    local rules last
    rules=$(cis_audit_rules)
    [[ -n $rules ]] || { printf 'no audit rules are configured\n'; return 1; }
    last=$(awk '$1 == "-e" { value = $2 } END { print value }' <<< "$rules")
    if [[ $last == 2 ]]; then
        printf 'audit rules are immutable (-e 2)\n'
        return 0
    fi
    printf 'the last audit control rule is -e %s (expected -e 2)\n' "${last:-unset}"
    return 1
}

cis_check_journald() {
    local active=no enabled= ok=0
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    if systemctl is-active --quiet systemd-journald.service 2>/dev/null; then
        active=yes
    fi
    enabled=$(systemctl is-enabled systemd-journald.service 2>/dev/null) || enabled=
    case $enabled in
        enabled|enabled-runtime|static|indirect|alias) ok=1 ;;
    esac
    if [[ $active == yes && $ok == 1 ]]; then
        printf 'systemd-journald is active and enabled (%s)\n' "${enabled:-static}"
        return 0
    fi
    printf 'systemd-journald is active=%s enabled=%s\n' "$active" "${enabled:-no}"
    return 1
}

cis_check_logfile_access() {
    local output count
    [[ -d /var/log ]] || { printf '/var/log is missing\n'; return 1; }
    # -perm /MODE matches any of the bits; -perm -MODE would need all of them
    # at once and would miss, for example, a group-writable 0664 log file.
    output=$(cis_run find /var/log -xdev -mindepth 1 -type f \
        \( -perm /0030 -o -perm /0007 \) -print 2>/dev/null)
    if [[ -z $output ]]; then
        printf 'log files are neither group-writable/executable nor open to others\n'
        return 0
    fi
    count=$(grep -c . <<< "$output")
    printf '%s log file(s) with loose permissions, for example: %s\n' \
        "$count" "$(cis_preview <<< "$output")"
    return 1
}

cis_register lesser 'auditd packages installed' cis_check_auditd_packages
cis_register lesser 'auditd service enabled and active' cis_check_auditd_service
cis_register lesser 'Auditing for processes that start before auditd' cis_check_audit_boot
cis_register lesser 'audit_backlog_limit configured' cis_check_audit_backlog
cis_register lesser 'Audit log storage size configured' cis_check_audit_log_size
cis_register lesser 'Audit logs not automatically deleted' cis_check_audit_keep_logs
cis_register lesser 'System disabled when audit logs are full' cis_check_audit_disk_full
cis_register lesser 'System warns when audit logs are low on space' cis_check_audit_space_left
cis_register lesser 'Changes to sudoers collected' cis_check_audit_sudoers
cis_register lesser 'Actions as another user always logged' cis_check_audit_user_actions
cis_register lesser 'Events that modify the sudo log file collected' cis_check_audit_sudo_log
cis_register lesser 'Use of privileged commands collected' cis_check_audit_privileged
cis_register lesser 'Events modifying user/group information collected' cis_check_audit_accounts
cis_register lesser 'Events modifying /etc/group collected' cis_check_audit_group
cis_register lesser 'Events modifying /etc/passwd collected' cis_check_audit_passwd
cis_register lesser 'Events modifying /etc/shadow and /etc/gshadow collected' cis_check_audit_shadow
cis_register lesser 'Events modifying /etc/security/opasswd collected' cis_check_audit_opasswd
cis_register lesser 'Events modifying /etc/nsswitch.conf collected' cis_check_audit_nsswitch
cis_register lesser 'Events modifying /etc/pam.conf and /etc/pam.d collected' cis_check_audit_pam
cis_register lesser 'Events modifying /etc/hosts and /etc/hostname collected' cis_check_audit_hosts
cis_register lesser 'Events modifying /etc/issue and /etc/issue.net collected' cis_check_audit_issue
cis_register lesser 'Events modifying /etc/network and /etc/networks collected' cis_check_audit_network
cis_register lesser 'Events modifying the system hostname collected' cis_check_audit_hostname_syscalls
cis_register lesser 'Login and logout events collected' cis_check_audit_logins
cis_register lesser 'Kernel module loading, unloading and modification collected' cis_check_audit_modules
cis_register lesser 'Audit configuration is immutable' cis_check_audit_immutable
cis_register lesser 'journald service enabled and active' cis_check_journald
cis_register lesser 'Access to all logfiles configured' cis_check_logfile_access
