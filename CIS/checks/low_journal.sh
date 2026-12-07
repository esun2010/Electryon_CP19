#!/usr/bin/env bash
# Low-priority checks: journald settings, the remote journal services,
# systemd-timesyncd and the unused network protocol modules.
# shellcheck shell=bash

# Last value of a journald key across the main file and its drop-ins.
cis_journald_value() {
    local key=$1 file value last=
    for file in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
        [[ -f $file && -r $file ]] || continue
        value=$(cis_conf_value "$file" "$key") && last=$value
    done
    [[ -n $last ]] || return 1
    printf '%s\n' "$last"
}

cis_check_journald_forward() {
    local value
    value=$(cis_journald_value ForwardToSyslog) || value=
    case ${value,,} in
        yes|true)
            printf 'ForwardToSyslog=%s\n' "$value"
            return 0
            ;;
    esac
    printf 'ForwardToSyslog=%s (expected yes)\n' "${value:-unset}"
    return 1
}

cis_check_journald_compress() {
    local value
    value=$(cis_journald_value Compress) || value=
    case ${value,,} in
        yes|true)
            printf 'Compress=%s\n' "$value"
            return 0
            ;;
    esac
    printf 'Compress=%s (expected yes)\n' "${value:-unset}"
    return 1
}

cis_check_journald_storage() {
    local value
    value=$(cis_journald_value Storage) || value=
    case ${value,,} in
        persistent)
            printf 'Storage=%s\n' "$value"
            return 0
            ;;
        auto)
            if [[ -d /var/log/journal ]]; then
                printf 'Storage=auto with /var/log/journal present\n'
                return 0
            fi
            ;;
    esac
    printf 'Storage=%s (expected persistent)\n' "${value:-unset}"
    return 1
}

cis_check_journal_remote_installed() {
    cis_package_installed systemd-journal-remote && {
        printf 'systemd-journal-remote is installed\n'
        return 0
    }
    printf 'systemd-journal-remote is not installed\n'
    return 1
}

cis_check_journal_upload() {
    local detail
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    detail=$(cis_unit_active_enabled systemd-journal-upload) && {
        printf '%s\n' "$detail"
        return 0
    }
    printf '%s\n' "$detail"
    return 1
}

cis_check_journal_remote_service() {
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    if systemctl is-active --quiet systemd-journal-remote 2>/dev/null; then
        printf 'systemd-journal-remote is active\n'
        return 1
    fi
    if systemctl is-enabled --quiet systemd-journal-remote 2>/dev/null; then
        printf 'systemd-journal-remote is enabled\n'
        return 1
    fi
    printf 'the receiving service is not active or enabled\n'
    return 0
}

cis_check_timesyncd_timeserver() {
    local value other
    if other=$(cis_time_sync_other_than timesyncd); then
        printf 'systemd-timesyncd is not in use; %s provides time synchronization\n' "$other"
        return 0
    fi
    [[ -f /etc/systemd/timesyncd.conf ]] || {
        printf '/etc/systemd/timesyncd.conf is missing\n'
        return 1
    }
    value=$(cis_conf_value /etc/systemd/timesyncd.conf NTP) || value=
    [[ -n $value ]] || { printf 'NTP= is not configured\n'; return 1; }
    printf 'NTP=%s\n' "$value"
    return 0
}

cis_check_timesyncd_service() {
    local detail other
    if other=$(cis_time_sync_other_than timesyncd); then
        printf 'systemd-timesyncd is not in use; %s is the active service\n' "$other"
        return 0
    fi
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    detail=$(cis_unit_active_enabled systemd-timesyncd) && {
        printf '%s\n' "$detail"
        return 0
    }
    printf '%s\n' "$detail"
    return 1
}

cis_register low 'journald ForwardToSyslog disabled' cis_check_journald_forward
cis_register low 'journald Compress configured' cis_check_journald_compress
cis_register low 'journald Storage configured' cis_check_journald_storage
cis_register low 'systemd-journal-remote installed' cis_check_journal_remote_installed
cis_register low 'systemd-journal-upload enabled and active' cis_check_journal_upload
cis_register low 'systemd-journal-remote service not in use' cis_check_journal_remote_service
cis_register low 'systemd-timesyncd uses an authorized timeserver' cis_check_timesyncd_timeserver
cis_register low 'systemd-timesyncd enabled and running' cis_check_timesyncd_service
cis_register low 'dccp kernel module is not available' cis_check_module_unavailable dccp
cis_register low 'tipc kernel module is not available' cis_check_module_unavailable tipc
cis_register low 'rds kernel module is not available' cis_check_module_unavailable rds
cis_register low 'sctp kernel module is not available' cis_check_module_unavailable sctp
cis_register low 'atm kernel module is not available' cis_check_module_unavailable atm
cis_register low 'can kernel module is not available' cis_check_module_unavailable can
