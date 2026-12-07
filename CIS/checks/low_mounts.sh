#!/usr/bin/env bash
# Low-priority checks: the mount options of the optional separate partitions.
# A path that is not on its own partition has nothing to configure, so the
# check passes and says so.
# shellcheck shell=bash

cis_check_mount_option_separate() {
    local path=$1 option=$2 target
    command -v findmnt >/dev/null 2>&1 || { printf 'findmnt is unavailable\n'; return 2; }
    if [[ ! -e $path ]]; then
        printf '%s is not present\n' "$path"
        return 0
    fi
    target=$(cis_mount_target "$path") || target=$path
    # The path must be its own mount point. A path that only lives on an
    # enclosing partition (including /) inherits that partition's options and
    # has nothing of its own to configure.
    if [[ ${target%/} != "${path%/}" ]]; then
        printf '%s is not a separate partition\n' "$path"
        return 0
    fi
    cis_check_mount_option "$path" "$option"
}

cis_register low 'nodev on /home' cis_check_mount_option_separate /home nodev
cis_register low 'nosuid on /home' cis_check_mount_option_separate /home nosuid
cis_register low 'nodev on /var' cis_check_mount_option_separate /var nodev
cis_register low 'nosuid on /var' cis_check_mount_option_separate /var nosuid
cis_register low 'nodev on /var/log' cis_check_mount_option_separate /var/log nodev
cis_register low 'nosuid on /var/log' cis_check_mount_option_separate /var/log nosuid
cis_register low 'noexec on /var/log' cis_check_mount_option_separate /var/log noexec
cis_register low 'nodev on /var/log/audit' cis_check_mount_option_separate /var/log/audit nodev
cis_register low 'nosuid on /var/log/audit' cis_check_mount_option_separate /var/log/audit nosuid
cis_register low 'noexec on /var/log/audit' cis_check_mount_option_separate /var/log/audit noexec
