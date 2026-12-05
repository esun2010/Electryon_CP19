#!/usr/bin/env bash
# Low-priority checks: leftover hardening details (prelink, crash reporting)
# and the single firewall configuration utility.
# shellcheck shell=bash

cis_check_prelink() {
    local package
    if command -v prelink >/dev/null 2>&1; then
        printf 'the prelink command is present\n'
        return 1
    fi
    for package in prelink execstack; do
        if cis_package_installed "$package"; then
            printf '%s is installed\n' "$package"
            return 1
        fi
    done
    printf 'prelink is not installed\n'
    return 0
}

cis_check_error_reporting() {
    local value
    if ! cis_package_installed apport; then
        printf 'apport is not installed\n'
        return 0
    fi
    value=$(cis_conf_value /etc/default/apport enabled) || value=
    case ${value,,} in
        0|false)
            if systemctl is-active --quiet apport 2>/dev/null; then
                printf 'automatic error reporting is off in /etc/default/apport but apport is active\n'
                return 1
            fi
            printf 'apport is installed and disabled (enabled=%s)\n' "$value"
            return 0
            ;;
    esac
    printf 'automatic error reporting is enabled (enabled=%s)\n' "${value:-unset}"
    return 1
}

cis_check_firewall_utility() {
    if cis_package_installed gufw; then
        printf 'gufw is installed alongside ufw\n'
        return 1
    fi
    printf 'gufw is not installed\n'
    return 0
}

cis_register low 'prelink not installed' cis_check_prelink
cis_register low 'Automatic error reporting configured' cis_check_error_reporting
cis_register low 'gufw not installed' cis_check_firewall_utility
