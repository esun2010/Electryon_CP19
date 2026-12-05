#!/usr/bin/env bash
# PAM profile selection and the account lockout / password strength settings.
# shellcheck shell=bash

cis_pam_module_active() {
    local type=$1 module=$2 service=$3 label=$4
    local rules
    [[ -f /etc/pam.d/$service ]] || {
        printf '/etc/pam.d/%s is missing\n' "$service"
        return 2
    }
    rules=$(cis_pam_rules "$type" "$module" "$service")
    if [[ -n $rules ]]; then
        printf '%s is active in /etc/pam.d/%s\n' "$label" "$service"
        return 0
    fi
    printf '%s is not active in /etc/pam.d/%s\n' "$label" "$service"
    return 1
}

cis_check_pam_unix_enabled() {
    cis_pam_module_active auth pam_unix.so common-auth pam_unix
}

cis_check_pam_faillock_enabled() {
    cis_pam_module_active auth pam_faillock.so common-auth pam_faillock
}

cis_check_pam_pwquality_enabled() {
    cis_pam_module_active password pam_pwquality.so common-password pam_pwquality
}

cis_check_pam_pwhistory_enabled() {
    cis_pam_module_active password pam_pwhistory.so common-password pam_pwhistory
}

# Effective faillock option: the config file first, then module arguments.
cis_faillock_value() {
    local key=$1 value last=
    local rules rule
    if value=$(cis_conf_value /etc/security/faillock.conf "$key"); then
        last=$value
    fi
    rules=$(cis_pam_rules auth pam_faillock.so common-auth)
    while IFS= read -r rule; do
        [[ -n $rule ]] || continue
        if [[ $rule =~ [[:space:]]${key}=([^[:space:]]+) ]]; then
            last=${BASH_REMATCH[1]}
        fi
    done <<< "$rules"
    [[ -n $last ]] || return 1
    printf '%s\n' "$last"
}

cis_faillock_flag() {
    local key=$1 rules
    cis_conf_flag /etc/security/faillock.conf "$key" && return 0
    rules=$(cis_pam_rules auth pam_faillock.so common-auth)
    grep -Eq "(^|[[:space:]])${key}([[:space:]]|$)" <<< "$rules"
}

cis_check_faillock_deny() {
    local value
    value=$(cis_faillock_value deny) || {
        printf 'faillock deny is not configured\n'
        return 1
    }
    [[ $value =~ ^[0-9]+$ ]] || { printf 'faillock deny=%s is not a number\n' "$value"; return 1; }
    ((10#$value >= 1 && 10#$value <= 5)) && {
        printf 'faillock deny=%s\n' "$value"
        return 0
    }
    printf 'faillock deny=%s (expected 1 to 5)\n' "$value"
    return 1
}

cis_check_faillock_unlock_time() {
    local value
    value=$(cis_faillock_value unlock_time) || {
        printf 'faillock unlock_time is not configured\n'
        return 1
    }
    [[ $value =~ ^[0-9]+$ ]] || { printf 'faillock unlock_time=%s is not a number\n' "$value"; return 1; }
    ((10#$value <= 900)) && {
        printf 'faillock unlock_time=%s\n' "$value"
        return 0
    }
    printf 'faillock unlock_time=%s (expected 900 seconds or less)\n' "$value"
    return 1
}

cis_check_faillock_root() {
    cis_faillock_flag even_deny_root && {
        printf 'faillock applies to root\n'
        return 0
    }
    printf 'faillock does not include root (even_deny_root)\n'
    return 1
}

cis_check_pwquality_minlen() {
    local value problems=()
    [[ -f /etc/security/pwquality.conf ]] || {
        printf '/etc/security/pwquality.conf is missing\n'
        return 1
    }
    value=$(cis_conf_value /etc/security/pwquality.conf minlen) || {
        printf 'minlen is not set in pwquality.conf\n'
        return 1
    }
    [[ $value =~ ^[0-9]+$ ]] || { printf 'minlen=%s is not a number\n' "$value"; return 1; }
    ((10#$value >= 14)) && {
        printf 'pwquality minlen=%s\n' "$value"
        return 0
    }
    problems+=("minlen=$value (expected 14 or more)")
    printf '%s\n' "${problems[*]}"
    return 1
}

cis_check_pwquality_dictcheck() {
    local value
    [[ -f /etc/security/pwquality.conf ]] || {
        printf '/etc/security/pwquality.conf is missing\n'
        return 1
    }
    value=$(cis_conf_value /etc/security/pwquality.conf dictcheck) || {
        printf 'dictionary checking is not enabled in pwquality.conf\n'
        return 1
    }
    [[ $value =~ ^[0-9]+$ ]] || { printf 'dictcheck=%s is not a number\n' "$value"; return 1; }
    ((10#$value != 0)) && {
        printf 'pwquality dictcheck=%s\n' "$value"
        return 0
    }
    printf 'pwquality dictionary checking is disabled\n'
    return 1
}

cis_check_pwquality_enforcing() {
    local value
    [[ -f /etc/security/pwquality.conf ]] || {
        printf '/etc/security/pwquality.conf is missing\n'
        return 1
    }
    if ! value=$(cis_conf_value /etc/security/pwquality.conf enforcing); then
        # pwquality is enforcing unless it is explicitly switched off.
        printf 'pwquality enforcement uses its enabled default\n'
        return 0
    fi
    [[ $value =~ ^[0-9]+$ ]] || { printf 'enforcing=%s is not a number\n' "$value"; return 1; }
    ((10#$value != 0)) && {
        printf 'pwquality enforcing=%s\n' "$value"
        return 0
    }
    printf 'password quality checking is advisory (enforcing=0)\n'
    return 1
}

cis_register 5.2.2.1 'pam_unix module is enabled' cis_check_pam_unix_enabled
cis_register 5.2.2.2 'pam_faillock module enabled' cis_check_pam_faillock_enabled
cis_register 5.2.2.3 'pam_pwquality module enabled' cis_check_pam_pwquality_enabled
cis_register 5.2.2.4 'pam_pwhistory module enabled' cis_check_pam_pwhistory_enabled
cis_register 5.2.3.1.1 'Password failed attempts lockout configured' cis_check_faillock_deny
cis_register 5.2.3.1.2 'Password unlock time configured' cis_check_faillock_unlock_time
cis_register 5.2.3.1.3 'Failed attempts lockout includes root' cis_check_faillock_root
cis_register 5.2.3.2.2 'Minimum password length configured' cis_check_pwquality_minlen
cis_register 5.2.3.2.6 'Password dictionary check enabled' cis_check_pwquality_dictcheck
cis_register 5.2.3.2.7 'Password quality checking enforced' cis_check_pwquality_enforcing
