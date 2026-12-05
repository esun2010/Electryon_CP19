#!/usr/bin/env bash
# Firewall, privilege escalation, kernel parameters, updates and memory
# protection checks.
# shellcheck shell=bash

cis_check_ufw_enabled() {
    local status
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 1; }
    status=$(cis_run ufw status 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    if grep -Eq '^Status:[[:space:]]*active' <<< "$status"; then
        printf 'ufw is active\n'
        return 0
    fi
    printf 'ufw is inactive\n'
    return 1
}

cis_check_ufw_default_incoming() {
    local status line policy
    if command -v ufw >/dev/null 2>&1; then
        status=$(cis_run ufw status verbose 2>/dev/null) || status=
        line=$(grep -E '^Default:' <<< "$status" | head -n 1)
        if [[ -n $line ]]; then
            if [[ $line =~ ^Default:[[:space:]]*(deny|reject)[[:space:]]*\(incoming\) ]]; then
                printf '%s\n' "$line"
                return 0
            fi
            printf '%s\n' "$line"
            return 1
        fi
    fi
    # ufw only prints its defaults while active; fall back to its policy file.
    policy=$(cis_conf_value /etc/default/ufw DEFAULT_INPUT_POLICY) || {
        printf 'the ufw default incoming policy could not be determined\n'
        return 2
    }
    case ${policy^^} in
        DROP|REJECT)
            printf 'DEFAULT_INPUT_POLICY=%s\n' "$policy"
            return 0
            ;;
    esac
    printf 'DEFAULT_INPUT_POLICY=%s\n' "$policy"
    return 1
}

# Read the active lines of every sudoers file, following the sudoers comment
# rule (a '#' only comments out the whole line).
cis_sudoers_scan() {
    local pattern=$1 path line files
    local -a hits=()
    files=$(for path in /etc/sudoers /etc/sudoers.d/*; do
        [[ -e $path ]] || continue
        [[ -f $path ]] || { printf 'UNSAFE:%s\n' "$path"; continue; }
        printf '%s\n' "$path"
    done) || return 2
    while IFS= read -r path; do
        [[ -n $path ]] || continue
        case $path in
            UNSAFE:*)
                printf '%s is not a regular file\n' "${path#UNSAFE:}"
                return 2
                ;;
        esac
        [[ -r $path ]] || {
            printf '%s is unreadable; run the audit as root\n' "$path"
            return 2
        }
        while IFS= read -r line || [[ -n $line ]]; do
            [[ $line =~ ^[[:space:]]*# ]] && continue
            [[ $line =~ $pattern ]] && hits+=("$path")
        done < "$path"
    done <<< "$files"
    ((${#hits[@]})) || return 1
    printf '%s\n' "$(printf '%s ' "${hits[@]}" | sed 's/ $//')"
    return 0
}

cis_check_sudo_no_nopasswd() {
    local hits status
    hits=$(cis_sudoers_scan '(^|[[:space:]])NOPASSWD[[:space:]]*:'); status=$?
    ((status == 2)) && { printf '%s\n' "$hits"; return 2; }
    ((status == 0)) && {
        printf 'NOPASSWD rules found in %s\n' "$hits"
        return 1
    }
    printf 'no passwordless sudo rules are configured\n'
    return 0
}

cis_check_sudo_reauth() {
    local hits status
    hits=$(cis_sudoers_scan '!authenticate'); status=$?
    ((status == 2)) && { printf '%s\n' "$hits"; return 2; }
    ((status == 0)) && {
        printf '!authenticate disables re-authentication in %s\n' "$hits"
        return 1
    }
    printf 'sudo re-authentication is not disabled\n'
    return 0
}

cis_check_su_restricted() {
    local rules rule found=0
    [[ -f /etc/pam.d/su ]] || { printf '/etc/pam.d/su is missing\n'; return 2; }
    rules=$(cis_pam_rules auth pam_wheel.so su)
    if [[ -z $rules ]]; then
        printf 'pam_wheel is not required for su\n'
        return 1
    fi
    while IFS= read -r rule; do
        [[ -n $rule ]] || continue
        [[ $rule =~ (^|[[:space:]])use_uid([[:space:]]|$) ]] && found=1
    done <<< "$rules"
    ((found)) && { printf 'su is restricted to the pam_wheel group\n'; return 0; }
    printf 'pam_wheel.so is present without use_uid\n'
    return 1
}

cis_sysctl_value() {
    local key=$1 value
    command -v sysctl >/dev/null 2>&1 || { printf 'sysctl is unavailable\n'; return 2; }
    value=$(cis_run sysctl -n "$key" 2>/dev/null) || {
        printf 'cannot read %s\n' "$key"
        return 2
    }
    printf '%s\n' "$value"
}

cis_sysctl_equals() {
    local -a settings=("$@")
    local setting key expected value status report=() failed=0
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

cis_check_ip_forwarding() {
    cis_sysctl_equals net.ipv4.ip_forward=0
}

cis_check_icmp_redirects() {
    cis_sysctl_equals \
        net.ipv4.conf.all.accept_redirects=0 \
        net.ipv4.conf.default.accept_redirects=0
}

cis_check_source_routing() {
    cis_sysctl_equals \
        net.ipv4.conf.all.accept_source_route=0 \
        net.ipv4.conf.default.accept_source_route=0
}

cis_check_syn_cookies() {
    cis_sysctl_equals net.ipv4.tcp_syncookies=1
}

cis_check_auto_updates() {
    local dir=/etc/apt/apt.conf.d file value update= unattended=
    local -a problems=()
    [[ -d $dir ]] || { printf '%s is missing\n' "$dir"; return 2; }
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    for file in "$dir"/*; do
        [[ -f $file ]] || continue
        value=$(cis_conf_value "$file" 'APT::Periodic::Update-Package-Lists') && update=$value
        value=$(cis_conf_value "$file" 'APT::Periodic::Unattended-Upgrade') && unattended=$value
    done
    if [[ ! $update =~ ^[0-9]+$ ]] || ((10#$update < 1)); then
        problems+=("Update-Package-Lists=${update:-unset}")
    fi
    if [[ ! $unattended =~ ^[0-9]+$ ]] || ((10#$unattended < 1)); then
        problems+=("Unattended-Upgrade=${unattended:-unset}")
    fi
    cis_package_installed unattended-upgrades ||
        problems+=('unattended-upgrades is not installed')
    if ((${#problems[@]})); then
        printf '%s\n' "${problems[*]}"
        return 1
    fi
    printf 'Update-Package-Lists=%s Unattended-Upgrade=%s\n' "$update" "$unattended"
    return 0
}

cis_check_apparmor_installed() {
    local package
    local -a missing=()
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    for package in apparmor apparmor-utils; do
        cis_package_installed "$package" || missing+=("$package")
    done
    if ((${#missing[@]})); then
        printf 'not installed: %s\n' "${missing[*]}"
        return 1
    fi
    printf 'apparmor and apparmor-utils are installed\n'
    return 0
}

cis_apparmor_status() {
    local command_name output status
    for command_name in aa-status apparmor_status; do
        if command -v "$command_name" >/dev/null 2>&1; then
            # Capture stderr too: a refused profile read is a real reason.
            output=$(cis_run "$command_name" 2>&1)
            status=$?
            printf '%s\n' "$output"
            return $status
        fi
    done
    printf 'aa-status is not installed\n'
    return 2
}

cis_apparmor_count() {
    local output=$1 pattern=$2 value
    value=$(sed -n "s/^\([0-9][0-9]*\) ${pattern}\$/\1/p" <<< "$output" | head -n 1)
    [[ $value =~ ^[0-9]+$ ]] || value=0
    printf '%s\n' "$value"
}

cis_check_apparmor_profiles_enabled() {
    local output loaded
    if ! output=$(cis_apparmor_status); then
        printf 'AppArmor profile state could not be read: %s\n' "$(tr '\n' ' ' <<< "$output")"
        return 2
    fi
    if ! grep -q '^apparmor module is loaded' <<< "$output"; then
        printf 'the AppArmor kernel module is not loaded\n'
        return 1
    fi
    loaded=$(cis_apparmor_count "$output" 'profiles are loaded\.')
    if ((loaded > 0)); then
        printf '%s profiles are loaded\n' "$loaded"
        return 0
    fi
    printf 'no AppArmor profiles are loaded\n'
    return 1
}

cis_check_apparmor_profiles_enforcing() {
    local output enforce complain
    if ! output=$(cis_apparmor_status); then
        printf 'AppArmor profile state could not be read: %s\n' "$(tr '\n' ' ' <<< "$output")"
        return 2
    fi
    if ! grep -q '^apparmor module is loaded' <<< "$output"; then
        printf 'the AppArmor kernel module is not loaded\n'
        return 1
    fi
    enforce=$(cis_apparmor_count "$output" 'profiles are in enforce mode\.')
    complain=$(cis_apparmor_count "$output" 'profiles are in complain mode\.')
    if ((enforce > 0 && complain == 0)); then
        printf '%s profiles enforcing, 0 in complain mode\n' "$enforce"
        return 0
    fi
    printf '%s profiles enforcing, %s in complain mode\n' "$enforce" "$complain"
    return 1
}

cis_check_randomize_va_space() {
    cis_sysctl_equals kernel.randomize_va_space=2
}

cis_register 4.1.2 'ufw service enabled' cis_check_ufw_enabled
cis_register 4.1.3 'ufw default incoming configured' cis_check_ufw_default_incoming
cis_register 5.1.4 'Users must provide a password for privilege escalation' cis_check_sudo_no_nopasswd
cis_register 5.1.5 'Re-authentication not disabled globally' cis_check_sudo_reauth
cis_register 5.1.7 'Access to su restricted' cis_check_su_restricted
cis_register 3.3.1 'IP forwarding disabled' cis_check_ip_forwarding
cis_register 3.3.5 'ICMP redirects not accepted' cis_check_icmp_redirects
cis_register 3.3.8 'Source routed packets not accepted' cis_check_source_routing
cis_register 3.3.10 'TCP SYN cookies enabled' cis_check_syn_cookies
cis_register 1.2.2.2 'Automatic updates configured' cis_check_auto_updates
cis_register 1.3.1.1 'AppArmor packages installed' cis_check_apparmor_installed
cis_register 1.3.1.3 'AppArmor profiles not disabled' cis_check_apparmor_profiles_enabled
cis_register 1.3.1.4 'AppArmor profiles enforcing' cis_check_apparmor_profiles_enforcing
cis_register 1.5.1 'randomize_va_space configured' cis_check_randomize_va_space
