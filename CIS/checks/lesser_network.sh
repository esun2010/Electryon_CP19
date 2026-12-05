#!/usr/bin/env bash
# Lesser-priority checks: network kernel parameters, Bluetooth, the ufw routed
# policy and the sudo configuration.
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

cis_check_ipv6_ra() {
    cis_sysctl_equals \
        net.ipv6.conf.all.accept_ra=0 \
        net.ipv6.conf.default.accept_ra=0
}

cis_check_ufw_routed() {
    local status line policy
    if command -v ufw >/dev/null 2>&1; then
        status=$(cis_run ufw status verbose 2>/dev/null) || status=
        line=$(grep -E '^Default:' <<< "$status" | head -n 1)
        if [[ -n $line ]]; then
            if [[ $line == *'(deny (routed)'* || $line == *'(reject (routed)'* ||
                  $line == *'(disabled (routed)'* ]]; then
                printf '%s\n' "$line"
                return 0
            fi
            printf '%s\n' "$line"
            return 1
        fi
    fi
    # ufw only prints its defaults while active; fall back to its policy file.
    policy=$(cis_conf_value /etc/default/ufw DEFAULT_FORWARD_POLICY) || {
        printf 'the ufw default routed policy could not be determined\n'
        return 2
    }
    case ${policy^^} in
        DROP|REJECT)
            printf 'DEFAULT_FORWARD_POLICY=%s\n' "$policy"
            return 0
            ;;
    esac
    printf 'DEFAULT_FORWARD_POLICY=%s\n' "$policy"
    return 1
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

cis_check_sudo_timeout() {
    local lines status value
    lines=$(cis_sudoers_lines '^[[:space:]]*Defaults.*timestamp_timeout='); status=$?
    if ((status == 2)); then printf '%s\n' "$lines"; return 2; fi
    if ((status != 0)); then
        printf 'sudoers does not set timestamp_timeout (sudo defaults to 5 minutes)\n'
        return 1
    fi
    value=$(grep -oE 'timestamp_timeout=[0-9]+' <<< "$lines" | tail -n 1 | sed 's/.*=//')
    [[ -n $value ]] || { printf 'the sudo authentication timeout could not be read\n'; return 2; }
    if ((10#$value <= 15)); then
        printf 'sudo timestamp_timeout=%s\n' "$value"
        return 0
    fi
    printf 'sudo timestamp_timeout=%s (expected 15 minutes or less)\n' "$value"
    return 1
}

cis_register lesser 3.1.2 'Bluetooth services not in use' cis_net_bluetooth
cis_register lesser 3.3.2 'Packet redirect sending disabled' cis_check_packet_redirects
cis_register lesser 3.3.3 'Bogus ICMP responses ignored' cis_check_bogus_icmp
cis_register lesser 3.3.4 'Broadcast ICMP requests ignored' cis_check_broadcast_icmp
cis_register lesser 3.3.6 'Secure ICMP redirects not accepted' cis_check_secure_redirects
cis_register lesser 3.3.7 'Reverse path filtering enabled' cis_check_reverse_path
cis_register lesser 3.3.9 'Suspicious packets logged' cis_check_log_martians
cis_register lesser 3.3.11 'IPv6 router advertisements not accepted' cis_check_ipv6_ra
cis_register lesser 4.1.4 'ufw default routed configured' cis_check_ufw_routed
cis_register lesser 5.1.1 'sudo installed' cis_check_sudo_installed
cis_register lesser 5.1.2 'sudo commands use pty' cis_check_sudo_pty
cis_register lesser 5.1.3 'sudo log file exists' cis_check_sudo_logfile
cis_register lesser 5.1.6 'sudo authentication timeout configured' cis_check_sudo_timeout
