#!/usr/bin/env bash
# Lesser-priority checks: PAM package currency, password quality settings and
# password history options.
# shellcheck shell=bash

cis_pwquality_number() {
    local key=$1 min=$2 max=$3 value
    [[ -f /etc/security/pwquality.conf ]] || {
        printf '/etc/security/pwquality.conf is missing\n'
        return 2
    }
    value=$(cis_conf_value /etc/security/pwquality.conf "$key") || {
        printf '%s is not set in pwquality.conf\n' "$key"
        return 1
    }
    [[ $value =~ ^[0-9]+$ ]] || { printf '%s=%s is not a number\n' "$key" "$value"; return 1; }
    if ((10#$value >= min && 10#$value <= max)); then
        printf 'pwquality %s=%s\n' "$key" "$value"
        return 0
    fi
    printf 'pwquality %s=%s (expected %s to %s)\n' "$key" "$value" "$min" "$max"
    return 1
}

cis_check_pwquality_difok() {
    cis_pwquality_number difok 2 999
}

cis_check_pwquality_repeat() {
    cis_pwquality_number maxrepeat 1 3
}

cis_check_pwquality_sequence() {
    cis_pwquality_number maxsequence 1 3
}

cis_check_pwquality_root() {
    local rules
    rules=$(cis_pam_rules password pam_pwquality.so common-password)
    [[ -n $rules ]] || { printf 'pam_pwquality is not in the password stack\n'; return 1; }
    if grep -Eq '(^|[[:space:]])enforce_for_root([[:space:]]|$)' <<< "$rules"; then
        printf 'password quality rules apply to root\n'
        return 0
    fi
    printf 'pam_pwquality does not include enforce_for_root\n'
    return 1
}

cis_check_pwhistory_remember() {
    local rules value
    rules=$(cis_pam_rules password pam_pwhistory.so common-password)
    [[ -n $rules ]] || { printf 'pam_pwhistory is not in the password stack\n'; return 1; }
    value=$(grep -oE '(^|[[:space:]])remember=[0-9]+' <<< "$rules" | tail -n 1 | sed 's/.*remember=//')
    [[ -n $value ]] || { printf 'pam_pwhistory does not set remember\n'; return 1; }
    if ((10#$value >= 5)); then
        printf 'password history remembers %s passwords\n' "$value"
        return 0
    fi
    printf 'pam_pwhistory remember=%s (expected 5 or more)\n' "$value"
    return 1
}

cis_check_pwhistory_root() {
    local rules
    rules=$(cis_pam_rules password pam_pwhistory.so common-password)
    [[ -n $rules ]] || { printf 'pam_pwhistory is not in the password stack\n'; return 1; }
    if grep -Eq '(^|[[:space:]])enforce_for_root([[:space:]]|$)' <<< "$rules"; then
        printf 'password history rules apply to root\n'
        return 0
    fi
    printf 'pam_pwhistory does not include enforce_for_root\n'
    return 1
}

cis_register lesser 5.2.1.1 'Latest version of pam installed' cis_package_current libpam0g
cis_register lesser 5.2.1.2 'Latest version of libpam-modules installed' cis_package_current libpam-modules
cis_register lesser 5.2.1.3 'Latest version of libpam-pwquality installed' cis_package_current libpam-pwquality
cis_register lesser 5.2.3.2.1 'Password number of changed characters configured' cis_check_pwquality_difok
cis_register lesser 5.2.3.2.4 'Password same consecutive characters configured' cis_check_pwquality_repeat
cis_register lesser 5.2.3.2.5 'Password maximum sequential characters configured' cis_check_pwquality_sequence
cis_register lesser 5.2.3.2.8 'Password quality enforced for root' cis_check_pwquality_root
cis_register lesser 5.2.3.3.1 'Password history remember configured' cis_check_pwhistory_remember
cis_register lesser 5.2.3.3.2 'Password history enforced for root' cis_check_pwhistory_root
