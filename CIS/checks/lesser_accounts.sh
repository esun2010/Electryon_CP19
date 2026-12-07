#!/usr/bin/env bash
# Lesser-priority checks: backup account files and the remaining account
# database checks.
# shellcheck shell=bash

cis_check_passwd_backup() {
    cis_file_access /etc/passwd- 0133 root
}

cis_check_group_backup() {
    cis_file_access /etc/group- 0133 root
}

cis_check_shadow_backup() {
    cis_file_access /etc/shadow- 0137 'root shadow'
}

cis_check_gshadow_backup() {
    cis_file_access /etc/gshadow- 0137 'root shadow'
}

cis_check_shells_access() {
    cis_file_access /etc/shells 0133 root
}

cis_check_opasswd_access() {
    # The file only exists once a password history entry is written, so there
    # is nothing to protect on an image that has never reused a password.
    [[ -e /etc/security/opasswd ]] || {
        printf '/etc/security/opasswd is not present\n'
        return 0
    }
    cis_file_access /etc/security/opasswd 0177 root
}

cis_check_duplicate_gids() {
    local rows name gid members
    local -A seen=()
    local -a duplicates=()
    rows=$(cis_group_rows) || { printf '/etc/group is unreadable\n'; return 2; }
    while IFS=: read -r name gid members; do
        [[ -n $name && $gid =~ ^[0-9]+$ ]] || continue
        if [[ -n ${seen[$gid]:-} ]]; then
            duplicates+=("$gid (${seen[$gid]}, $name)")
        else
            seen[$gid]=$name
        fi
    done <<< "$rows"
    if ((${#duplicates[@]} == 0)); then
        printf 'all GIDs are unique\n'
        return 0
    fi
    printf 'duplicate GIDs: %s\n' "${duplicates[*]}"
    return 1
}

cis_check_duplicate_user_names() {
    local rows name uid gid shell
    local -A seen=()
    local -a duplicates=()
    rows=$(cis_passwd_rows) || { printf '/etc/passwd is unreadable\n'; return 2; }
    while IFS=: read -r name uid gid shell; do
        [[ -n $name ]] || continue
        if [[ -n ${seen[$name]:-} ]]; then
            duplicates+=("$name")
        else
            seen[$name]=1
        fi
    done <<< "$rows"
    if ((${#duplicates[@]} == 0)); then
        printf 'all user names are unique\n'
        return 0
    fi
    printf 'duplicate user names: %s\n' "${duplicates[*]}"
    return 1
}

cis_check_duplicate_group_names() {
    local rows name gid members
    local -A seen=()
    local -a duplicates=()
    rows=$(cis_group_rows) || { printf '/etc/group is unreadable\n'; return 2; }
    while IFS=: read -r name gid members; do
        [[ -n $name ]] || continue
        if [[ -n ${seen[$name]:-} ]]; then
            duplicates+=("$name")
        else
            seen[$name]=1
        fi
    done <<< "$rows"
    if ((${#duplicates[@]} == 0)); then
        printf 'all group names are unique\n'
        return 0
    fi
    printf 'duplicate group names: %s\n' "${duplicates[*]}"
    return 1
}

cis_check_home_directories() {
    local rows name uid home shell uid_min numeric mode owner
    local -a problems=()
    [[ -r /etc/passwd ]] || { printf '/etc/passwd is unreadable\n'; return 2; }
    rows=$(awk -F: 'NF >= 7 && $1 !~ /^#/ { print $1 ":" $3 ":" $6 ":" $7 }' /etc/passwd)
    uid_min=$(cis_uid_min)
    while IFS=: read -r name uid home shell; do
        [[ -n $name && $uid =~ ^[0-9]+$ ]] || continue
        numeric=$((10#$uid))
        ((numeric >= uid_min && numeric < 65534)) || continue
        cis_shell_is_invalid "$shell" && continue
        if [[ ! -d $home ]]; then
            problems+=("$name has no home directory ($home)")
            continue
        fi
        owner=$(stat -L -c '%U' -- "$home" 2>/dev/null) || continue
        [[ $owner == "$name" ]] || problems+=("$home is owned by $owner")
        mode=$(stat -L -c '%a' -- "$home" 2>/dev/null) || continue
        if (( (8#$mode & 8#027) != 0 )); then
            problems+=("$home mode is $mode")
        fi
    done <<< "$rows"
    if ((${#problems[@]} == 0)); then
        printf 'interactive users have owned home directories with restrictive modes\n'
        return 0
    fi
    printf '%s\n' "${problems[*]}"
    return 1
}

cis_register lesser '/etc/passwd- access' cis_check_passwd_backup
cis_register lesser '/etc/group- access' cis_check_group_backup
cis_register lesser '/etc/shadow- access' cis_check_shadow_backup
cis_register lesser '/etc/gshadow- access' cis_check_gshadow_backup
cis_register lesser '/etc/shells access' cis_check_shells_access
cis_register lesser '/etc/security/opasswd access' cis_check_opasswd_access
cis_register lesser 'No duplicate GIDs' cis_check_duplicate_gids
cis_register lesser 'No duplicate user names' cis_check_duplicate_user_names
cis_register lesser 'No duplicate group names' cis_check_duplicate_group_names
cis_register lesser 'Local interactive user home directories configured' cis_check_home_directories
