#!/usr/bin/env bash
# Root password lock shared by password-policy and guest-login remediation.
ROOT_ACCOUNT_HELPER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

lock_root_password() {
    local status
    status=$(LC_ALL=C passwd -S root 2>/dev/null) || { log 'FAILED checking root password status'; return 1; }
    if [[ "$(awk '{print $2}' <<< "$status")" == L ]]; then
        log 'Root password is already locked'
        return 0
    fi
    backup_account_databases || return 1
    if ! passwd -l root; then
        log 'FAILED locking the root password'
        return 1
    fi
    status=$(LC_ALL=C passwd -S root 2>/dev/null) || { log 'FAILED verifying root password lock'; return 1; }
    [[ "$(awk '{print $2}' <<< "$status")" == L ]] || { log 'FAILED verifying root password lock'; return 1; }
    log 'LOCKED root password; authorized sudo administration remains available'
}
