#!/usr/bin/env bash
# Critical account-database permissions and filesystem ownership checks.
# shellcheck shell=bash

cis_check_etc_passwd_access() {
    cis_file_access /etc/passwd 0133 root
}

cis_check_etc_group_access() {
    cis_file_access /etc/group 0133 root
}

cis_check_etc_shadow_access() {
    cis_file_access /etc/shadow 0137 'root shadow'
}

cis_check_etc_gshadow_access() {
    cis_file_access /etc/gshadow 0137 'root shadow'
}

cis_check_world_writable() {
    local output count
    output=$(cis_find \( -type f -perm -0002 \) -print -o \
        \( -type d -perm -0002 ! -perm -1000 \) -print)
    if [[ -z $output ]]; then
        printf 'no world-writable files or non-sticky directories\n'
        return 0
    fi
    count=$(grep -c . <<< "$output")
    printf '%s world-writable path(s), for example: %s\n' \
        "$count" "$(cis_preview <<< "$output")"
    return 1
}

cis_check_orphan_files() {
    local output count
    output=$(cis_find \( -nouser -o -nogroup \) -print)
    if [[ -z $output ]]; then
        printf 'no files or directories without an owner or group\n'
        return 0
    fi
    count=$(grep -c . <<< "$output")
    printf '%s unowned path(s), for example: %s\n' \
        "$count" "$(cis_preview <<< "$output")"
    return 1
}

cis_register 7.1.1 '/etc/passwd access' cis_check_etc_passwd_access
cis_register 7.1.3 '/etc/group access' cis_check_etc_group_access
cis_register 7.1.5 '/etc/shadow access' cis_check_etc_shadow_access
cis_register 7.1.7 '/etc/gshadow access' cis_check_etc_gshadow_access
cis_register 7.1.11 'World writable files and directories secured' cis_check_world_writable
cis_register 7.1.12 'No files or directories without an owner and group' cis_check_orphan_files
