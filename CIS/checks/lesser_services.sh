#!/usr/bin/env bash
# Lesser-priority checks: remaining network services and clients, time
# synchronization and the job schedulers.
# shellcheck shell=bash

cis_net_autofs() {
    cis_service_unused 'autofs' '' 'autofs'
}

cis_net_avahi() {
    cis_service_unused 'Avahi daemon' '5353' 'avahi-daemon'
}

cis_net_dnsmasq() {
    cis_service_unused 'dnsmasq' '53' 'dnsmasq'
}

cis_net_openssh() {
    cis_service_unused 'OpenSSH server' '22' 'ssh sshd'
}

cis_net_print() {
    cis_service_unused 'print server' '631' 'cups cups-browsed'
}

cis_net_proxy() {
    cis_service_unused 'web proxy server' '3128 8080' 'squid squid3 tinyproxy privoxy'
}

cis_net_nis_client() {
    cis_client_absent 'NIS client' ypbind nis yp-tools
}

cis_net_talk_client() {
    cis_client_absent 'talk client' talk talk talkd ytalk inetutils-talk
}

cis_net_ldap_client() {
    cis_client_absent 'LDAP client' ldapsearch ldap-utils libnss-ldap libpam-ldap
}

cis_net_ftp_client() {
    cis_client_absent 'FTP client' ftp ftp tnftp inetutils-ftp
}

cis_check_crontab() {
    cis_file_access /etc/crontab 0137 root
}

cis_check_x_server() {
    local detail
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    detail=$(cis_service_in_use gdm3 lightdm sddm xdm)
    if (($? == 0)); then
        printf '%s\n' "$detail"
        return 1
    fi
    detail=$(cis_port_listening 6000)
    if (($? == 0)); then
        printf '%s\n' "$detail"
        return 1
    fi
    if cis_package_installed xserver-xorg-core; then
        printf 'xserver-xorg-core is installed (required on desktops)\n'
        return 1
    fi
    printf 'no X window server is in use\n'
    return 0
}

cis_check_mta_local_only() {
    local value
    if cis_package_installed postfix; then
        [[ -f /etc/postfix/main.cf ]] || { printf '/etc/postfix/main.cf is missing\n'; return 2; }
        value=$(cis_conf_value /etc/postfix/main.cf inet_interfaces) || value=
        case $value in
            loopback-only|localhost)
                printf 'postfix inet_interfaces=%s\n' "$value"
                return 0
                ;;
        esac
        printf 'postfix inet_interfaces=%s (expected loopback-only)\n' "${value:-unset}"
        return 1
    fi
    if cis_package_installed exim4-daemon-light || cis_package_installed exim4-daemon-heavy; then
        [[ -f /etc/exim4/update-exim4.conf.conf ]] || {
            printf '/etc/exim4/update-exim4.conf.conf is missing\n'
            return 2
        }
        value=$(cis_conf_value /etc/exim4/update-exim4.conf.conf dc_local_interfaces) || value=
        if [[ $value == *127.0.0.1* && $value != *0.0.0.0* && $value != *'::'* ]]; then
            printf 'exim4 dc_local_interfaces=%s\n' "$value"
            return 0
        fi
        printf 'exim4 dc_local_interfaces=%s (expected loopback only)\n' "${value:-unset}"
        return 1
    fi
    printf 'no mail transfer agent is installed\n'
    return 0
}

cis_check_time_sync() {
    local unit count=0 active=
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    for unit in chrony chronyd ntp ntpsec systemd-timesyncd; do
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            count=$((count + 1))
            active=$unit
        fi
    done
    case $count in
        0)
            printf 'no time synchronization daemon is active\n'
            return 1
            ;;
        1)
            if systemctl is-enabled --quiet "$active" 2>/dev/null; then
                printf '%s is the only time synchronization daemon and is enabled\n' "$active"
                return 0
            fi
            printf '%s is active but not enabled\n' "$active"
            return 1
            ;;
    esac
    printf '%s time synchronization daemons are active\n' "$count"
    return 1
}

cis_check_cron_service() {
    local unit
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    for unit in cron cronie crond; do
        cis_unit_active_enabled "$unit" && return 0
    done
    printf 'no cron daemon is active and enabled\n'
    return 1
}

cis_check_cron_directory() {
    local path=$1
    [[ -e $path ]] || { printf '%s is not present\n' "$path"; return 0; }
    cis_dir_access "$path" 0077 root
}

cis_check_crontab_binary() {
    local path=/usr/bin/crontab
    [[ -e $path ]] || { printf '%s is not present\n' "$path"; return 0; }
    # Debian-family crontab is setgid crontab so users can edit their own jobs.
    cis_file_access "$path" 0022 'root crontab'
}

cis_check_at_binary() {
    local path=/usr/bin/at
    [[ -e $path ]] || { printf '%s is not installed\n' "$path"; return 0; }
    cis_file_access "$path" 0137 root
}

cis_register lesser 2.1.1 'autofs not in use' cis_net_autofs
cis_register lesser 2.1.2 'Avahi daemon not in use' cis_net_avahi
cis_register lesser 2.1.5 'dnsmasq not in use' cis_net_dnsmasq
cis_register lesser 2.1.11 'OpenSSH server not in use' cis_net_openssh
cis_register lesser 2.1.12 'Print server not in use' cis_net_print
cis_register lesser 2.1.18 'Web proxy server not in use' cis_net_proxy
cis_register lesser 2.1.21 'X window server not in use' cis_check_x_server
cis_register lesser 2.1.22 'Mail transfer agents local-only' cis_check_mta_local_only
cis_register lesser 2.2.1 'NIS client not installed' cis_net_nis_client
cis_register lesser 2.2.3 'talk client not installed' cis_net_talk_client
cis_register lesser 2.2.5 'LDAP client not installed' cis_net_ldap_client
cis_register lesser 2.2.6 'FTP client not installed' cis_net_ftp_client
cis_register lesser 2.3.1.1 'Single time synchronization daemon in use' cis_check_time_sync
cis_register lesser 2.4.1.1 'cron daemon enabled and active' cis_check_cron_service
cis_register lesser 2.4.1.2 'Access to /etc/crontab configured' cis_check_crontab
cis_register lesser 2.4.1.3 'Access to /etc/cron.hourly configured' cis_check_cron_directory /etc/cron.hourly
cis_register lesser 2.4.1.4 'Access to /etc/cron.daily configured' cis_check_cron_directory /etc/cron.daily
cis_register lesser 2.4.1.5 'Access to /etc/cron.weekly configured' cis_check_cron_directory /etc/cron.weekly
cis_register lesser 2.4.1.6 'Access to /etc/cron.monthly configured' cis_check_cron_directory /etc/cron.monthly
cis_register lesser 2.4.1.7 'Access to /etc/cron.yearly configured' cis_check_cron_directory /etc/cron.yearly
cis_register lesser 2.4.1.8 'Access to /etc/cron.d configured' cis_check_cron_directory /etc/cron.d
cis_register lesser 2.4.1.9 'Access to crontab configured' cis_check_crontab_binary
cis_register lesser 2.4.2.1 'Access to at configured' cis_check_at_binary
