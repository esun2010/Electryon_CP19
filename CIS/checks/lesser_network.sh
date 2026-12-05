#!/usr/bin/env bash
# Lesser-priority checks: network kernel parameters, Bluetooth, wireless
# networking and the sudo configuration.
# shellcheck shell=bash

cis_net_bluetooth() {
    cis_service_unused 'Bluetooth service' '' 'bluetooth'
}

cis_check_packet_redirects() {
    cis_sysctl_equals \
        net.ipv4.conf.all.send_redirects=0 \
        net.ipv4.conf.default.send_redirects=0
}

cis_check_bogus_icmp() {
    cis_sysctl_equals net.ipv4.icmp_ignore_bogus_error_responses=1
}

cis_check_broadcast_icmp() {
    cis_sysctl_equals net.ipv4.icmp_echo_ignore_broadcasts=1
}

cis_check_secure_redirects() {
    cis_sysctl_equals \
        net.ipv4.conf.all.secure_redirects=0 \
        net.ipv4.conf.default.secure_redirects=0
}

cis_check_reverse_path() {
    cis_sysctl_equals \
        net.ipv4.conf.all.rp_filter=1 \
        net.ipv4.conf.default.rp_filter=1
}

cis_check_log_martians() {
    cis_sysctl_equals \
        net.ipv4.conf.all.log_martians=1 \
        net.ipv4.conf.default.log_martians=1
}


# CIS looks for wireless interfaces by name in /sys/class/net, so a driver that
# is still loaded shows up even when no wireless connection is configured.
cis_check_wireless() {
    local device
    local -a found=()
    [[ -d /sys/class/net ]] || { printf '/sys/class/net is unavailable\n'; return 2; }
    for device in /sys/class/net/*; do
        [[ -e $device ]] || continue
        if [[ -d $device/wireless || -d $device/phy80211 ]]; then
            found+=("${device##*/}")
        fi
    done
    if ((${#found[@]})); then
        printf 'wireless interface(s) present: %s\n' "${found[*]}"
        return 1
    fi
    printf 'no wireless interfaces are present\n'
    return 0
}

# A wireless interface that is administratively up exposes the host to radio
# traffic even when no connection is configured.
cis_check_wireless_enabled() {
    local device state up=()
    [[ -d /sys/class/net ]] || { printf '/sys/class/net is unavailable\n'; return 2; }
    command -v ip >/dev/null 2>&1 || { printf 'ip is unavailable\n'; return 2; }
    for device in /sys/class/net/*; do
        [[ -d $device/wireless || -d $device/phy80211 ]] || continue
        state=$(cis_run ip -o link show "${device##*/}" 2>/dev/null) || state=
        [[ $state == *'state UP'* ]] && up+=("${device##*/}")
    done
    if ((${#up[@]})); then
        printf 'wireless interface(s) enabled: %s\n' "${up[*]}"
        return 1
    fi
    printf 'no wireless interface is enabled\n'
    return 0
}

cis_check_wireless_services() {
    local units
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    units=$(systemctl list-units --type=service --state=active --no-legend \
        'wpa_supplicant*' 2>/dev/null | awk '{ print $1 }')
    if [[ -n $units ]]; then
        printf 'wireless service(s) active: %s\n' "$(cis_preview <<< "$units")"
        return 1
    fi
    printf 'no wireless service is active\n'
    return 0
}

cis_check_sudo_installed() {
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    if cis_package_installed sudo; then
        printf 'sudo is installed\n'
        return 0
    fi
    printf 'sudo is not installed\n'
    return 1
}

cis_check_sudo_pty() {
    local lines status
    lines=$(cis_sudoers_lines '^[[:space:]]*Defaults.*use_pty'); status=$?
    if ((status == 2)); then printf '%s\n' "$lines"; return 2; fi
    if ((status == 0)); then
        printf 'sudo runs commands with use_pty\n'
        return 0
    fi
    printf 'sudoers does not set use_pty\n'
    return 1
}

cis_check_sudo_logfile() {
    local lines status path
    lines=$(cis_sudoers_lines '^[[:space:]]*Defaults.*logfile='); status=$?
    if ((status == 2)); then printf '%s\n' "$lines"; return 2; fi
    if ((status != 0)); then
        printf 'sudoers does not configure a sudo log file\n'
        return 1
    fi
    path=$(sed -n 's/.*logfile="\{0,1\}\([^",]*\).*/\1/p' <<< "$lines" | tail -n 1)
    [[ -n $path ]] || { printf 'the sudo log file path could not be read\n'; return 2; }
    if [[ -f $path ]]; then
        printf 'sudo logs to %s\n' "$path"
        return 0
    fi
    printf 'the configured sudo log file %s does not exist\n' "$path"
    return 1
}

# sudo asks for the password again after 5 minutes by default, so an unset
# value is already inside the 15 minute limit; a negative value never expires.
cis_check_sudo_timeout() {
    local lines status value
    lines=$(cis_sudoers_lines '^[[:space:]]*Defaults.*timestamp_timeout='); status=$?
    if ((status == 2)); then printf '%s\n' "$lines"; return 2; fi
    if ((status != 0)); then
        printf 'timestamp_timeout is not configured; sudo uses its 5 minute default\n'
        return 0
    fi
    value=$(grep -oE 'timestamp_timeout=-?[0-9]+' <<< "$lines" | tail -n 1 | sed 's/.*=//')
    [[ -n $value ]] || { printf 'the sudo authentication timeout could not be read\n'; return 2; }
    if [[ $value == -* ]]; then
        printf 'sudo timestamp_timeout=%s (the timestamp never expires)\n' "$value"
        return 1
    fi
    if ((10#$value <= 15)); then
        printf 'sudo timestamp_timeout=%s (configured)\n' "$value"
        return 0
    fi
    printf 'sudo timestamp_timeout=%s (expected 15 minutes or less)\n' "$value"
    return 1
}

cis_register lesser 'Bluetooth services not in use' cis_net_bluetooth
cis_register lesser 'Wireless interfaces disabled' cis_check_wireless
cis_register lesser 'Packet redirect sending disabled' cis_check_packet_redirects
cis_register lesser 'Bogus ICMP responses ignored' cis_check_bogus_icmp
cis_register lesser 'Broadcast ICMP requests ignored' cis_check_broadcast_icmp
cis_register lesser 'Secure ICMP redirects not accepted' cis_check_secure_redirects
cis_register lesser 'Reverse path filtering enabled' cis_check_reverse_path
cis_register lesser 'Suspicious packets logged' cis_check_log_martians
cis_register lesser 'Wireless interfaces enabled' cis_check_wireless_enabled
cis_register lesser 'Unnecessary wireless services not active' cis_check_wireless_services
cis_register lesser 'sudo installed' cis_check_sudo_installed
cis_register lesser 'sudo commands use pty' cis_check_sudo_pty
cis_register lesser 'sudo log file exists' cis_check_sudo_logfile
cis_register lesser 'sudo authentication timeout configured' cis_check_sudo_timeout
