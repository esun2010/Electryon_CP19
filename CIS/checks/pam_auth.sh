#!/usr/bin/env bash
# PAM authentication options: pam_pwhistory and pam_unix in the common stack.
# shellcheck shell=bash

cis_pam_pwhistory_use_authtok() {
    local rules rule found=0
    [[ -f /etc/pam.d/common-password ]] || {
        printf '/etc/pam.d/common-password is missing\n'
        return 2
    }
    rules=$(cis_pam_rules password pam_pwhistory.so common-password)
    if [[ -z $rules ]]; then
        printf 'pam_pwhistory is not in the password stack\n'
        return 1
    fi
    while IFS= read -r rule; do
        [[ -n $rule ]] || continue
        [[ $rule =~ (^|[[:space:]])use_authtok([[:space:]]|$) ]] && found=1
    done <<< "$rules"
    ((found)) && { printf 'pam_pwhistory is called with use_authtok\n'; return 0; }
    printf 'pam_pwhistory is called without use_authtok\n'
    return 1
}

cis_pam_unix_no_nullok() {
    local rules
    [[ -f /etc/pam.d/common-auth ]] || {
        printf '/etc/pam.d/common-auth is missing\n'
        return 2
    }
    rules=$(cis_pam_rules auth pam_unix.so common-auth)
    if [[ -z $rules ]]; then
        printf 'pam_unix is not in the auth stack\n'
        return 1
    fi
    if grep -Eq '(^|[[:space:]])nullok(_secure)?([[:space:]]|$)' <<< "$rules"; then
        printf 'nullok is enabled for pam_unix in /etc/pam.d/common-auth\n'
        return 1
    fi
    printf 'pam_unix authentication does not accept blank passwords\n'
    return 0
}

cis_pam_unix_strong_hash() {
    local rules
    [[ -f /etc/pam.d/common-password ]] || {
        printf '/etc/pam.d/common-password is missing\n'
        return 2
    }
    rules=$(cis_pam_rules password pam_unix.so common-password)
    if [[ -z $rules ]]; then
        printf 'pam_unix is not in the password stack\n'
        return 1
    fi
    if grep -Eq '(^|[[:space:]])(yescrypt|sha512)([[:space:]]|$)' <<< "$rules"; then
        printf 'pam_unix stores passwords with a strong algorithm\n'
        return 0
    fi
    printf 'pam_unix is not configured for yescrypt or sha512\n'
    return 1
}

cis_pam_unix_use_authtok() {
    local rules rule found=0
    [[ -f /etc/pam.d/common-password ]] || {
        printf '/etc/pam.d/common-password is missing\n'
        return 2
    }
    rules=$(cis_pam_rules password pam_unix.so common-password)
    if [[ -z $rules ]]; then
        printf 'pam_unix is not in the password stack\n'
        return 1
    fi
    while IFS= read -r rule; do
        [[ -n $rule ]] || continue
        [[ $rule =~ (^|[[:space:]])use_authtok([[:space:]]|$) ]] && found=1
    done <<< "$rules"
    ((found)) && { printf 'pam_unix is called with use_authtok\n'; return 0; }
    printf 'pam_unix is called without use_authtok\n'
    return 1
}

cis_register 5.2.3.3.3 'pam_pwhistory includes use_authtok' cis_pam_pwhistory_use_authtok
cis_register 5.2.3.4.1 'pam_unix does not include nullok' cis_pam_unix_no_nullok
cis_register 5.2.3.4.3 'pam_unix uses a strong hashing algorithm' cis_pam_unix_strong_hash
cis_register 5.2.3.4.4 'pam_unix includes use_authtok' cis_pam_unix_use_authtok
