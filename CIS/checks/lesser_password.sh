#!/usr/bin/env bash
# Lesser-priority checks: password expiry and the default user environment.
# shellcheck shell=bash

cis_login_defs_range() {
    local key=$1 min=$2 max=$3 value
    value=$(cis_conf_value /etc/login.defs "$key") || {
        printf '%s is not set in /etc/login.defs\n' "$key"
        return 1
    }
    [[ $value =~ ^[0-9]+$ ]] || { printf '%s=%s is not a number\n' "$key" "$value"; return 1; }
    if ((10#$value >= min && 10#$value <= max)); then
        printf '%s=%s\n' "$key" "$value"
        return 0
    fi
    printf '%s=%s (expected %s to %s)\n' "$key" "$value" "$min" "$max"
    return 1
}

cis_check_pam_unix_no_remember() {
    local rules
    [[ -f /etc/pam.d/common-password ]] || {
        printf '/etc/pam.d/common-password is missing\n'
        return 2
    }
    rules=$(cis_pam_rules password pam_unix.so common-password)
    [[ -n $rules ]] || { printf 'pam_unix is not in the password stack\n'; return 1; }
    if grep -Eq '(^|[[:space:]])remember[[:space:]]*=[[:space:]]*[0-9]+' <<< "$rules"; then
        printf 'pam_unix carries password history (remember=); pam_pwhistory should own it\n'
        return 1
    fi
    printf 'pam_unix does not carry password history\n'
    return 0
}

cis_check_password_expiry() {
    cis_login_defs_range PASS_MAX_DAYS 1 365
}

cis_check_password_warning() {
    cis_login_defs_range PASS_WARN_AGE 7 999
}

cis_check_inactive_lock() {
    cis_login_defs_range INACTIVE 1 30
}

cis_check_password_change_dates() {
    local bad today
    [[ -r /etc/shadow ]] || { printf 'cannot read /etc/shadow\n'; return 2; }
    today=$(( $(date -u +%s) / 86400 ))
    bad=$(awk -F: -v today="$today" '$3 ~ /^[0-9]+$/ && $3 + 0 > today { print $1 }' /etc/shadow)
    if [[ -z $bad ]]; then
        printf 'no password was last changed in the future\n'
        return 0
    fi
    printf 'future last-change dates: %s\n' "$(cis_preview <<< "$bad")"
    return 1
}

cis_check_root_umask() {
    local value
    # A root login shell reads /etc/profile (which sources profile.d), the
    # system bashrc and only then the root dot files, so the last umask in that
    # order is the one that takes effect.
    value=$(cis_umask_value /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh \
        /root/.bash_profile /root/.profile /root/.bashrc) || {
        printf 'no umask is configured for root\n'
        return 1
    }
    if (( (8#$value & 8#027) == 8#027 )); then
        printf 'root umask is %s\n' "$value"
        return 0
    fi
    printf 'root umask is %s (expected 027 or more restrictive)\n' "$value"
    return 1
}

cis_check_nologin_not_listed() {
    [[ -r /etc/shells ]] || { printf '/etc/shells is unreadable\n'; return 2; }
    if grep -Eq '(^|/)nologin[[:space:]]*$' /etc/shells; then
        printf 'nologin is listed in /etc/shells\n'
        return 1
    fi
    printf 'nologin is not listed in /etc/shells\n'
    return 0
}

cis_check_shell_timeout() {
    local file line last=
    for file in /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh; do
        [[ -f $file && -r $file ]] || continue
        while IFS= read -r line; do
            line=${line%%#*}
            [[ $line =~ (^|[[:space:]])TMOUT=([0-9]+) ]] || continue
            last=${BASH_REMATCH[2]}
        done < "$file"
    done
    [[ -n $last ]] || { printf 'TMOUT is not configured for login shells\n'; return 1; }
    if ((10#$last > 0 && 10#$last <= 900)); then
        printf 'TMOUT=%s\n' "$last"
        return 0
    fi
    printf 'TMOUT=%s (expected 1 to 900 seconds)\n' "$last"
    return 1
}

cis_check_default_umask() {
    local value
    value=$(cis_umask_value /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh) ||
        value=$(cis_conf_value /etc/login.defs UMASK) ||
        { printf 'no default user umask is configured\n'; return 1; }
    if (( (8#$value & 8#027) == 8#027 )); then
        printf 'default user umask is %s\n' "$value"
        return 0
    fi
    printf 'default user umask is %s (expected 027 or more restrictive)\n' "$value"
    return 1
}

cis_register lesser 'pam_unix does not include remember' cis_check_pam_unix_no_remember
cis_register lesser 'Password expiration configured' cis_check_password_expiry
cis_register lesser 'Password expiration warning days' cis_check_password_warning
cis_register lesser 'Inactive password lock configured' cis_check_inactive_lock
cis_register lesser "All users' last password change date is in the past" cis_check_password_change_dates
cis_register lesser 'Root user umask configured' cis_check_root_umask
cis_register lesser 'nologin not listed in /etc/shells' cis_check_nologin_not_listed
cis_register lesser 'Default user shell timeout configured' cis_check_shell_timeout
cis_register lesser 'Default user umask configured' cis_check_default_umask
