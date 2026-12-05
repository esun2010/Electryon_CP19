#!/usr/bin/env bash
# Password hashing defaults, root/system account integrity, and the account
# database checks in /etc/passwd, /etc/shadow and /etc/group.
# shellcheck shell=bash

cis_check_strong_hash_default() {
    local value
    value=$(cis_conf_value /etc/login.defs ENCRYPT_METHOD) || {
        printf 'ENCRYPT_METHOD is not set in /etc/login.defs\n'
        return 1
    }
    case ${value^^} in
        YESCRYPT|SHA512)
            printf 'ENCRYPT_METHOD=%s\n' "$value"
            return 0
            ;;
    esac
    printf 'ENCRYPT_METHOD=%s is not YESCRYPT or SHA512\n' "$value"
    return 1
}

cis_check_uid_zero_only_root() {
    local rows name uid gid shell numeric
    local -a zero=()
    rows=$(cis_passwd_rows) || { printf '/etc/passwd is unreadable\n'; return 2; }
    while IFS=: read -r name uid gid shell; do
        [[ -n $name && $uid =~ ^[0-9]+$ ]] || continue
        numeric=$((10#$uid))
        ((numeric == 0)) && zero+=("$name")
    done <<< "$rows"
    if ((${#zero[@]} == 1)) && [[ ${zero[0]} == root ]]; then
        printf 'root is the only UID 0 account\n'
        return 0
    fi
    printf 'UID 0 accounts: %s\n' "${zero[*]:-none}"
    return 1
}

cis_check_gid_zero_only_root() {
    local rows name uid gid shell numeric
    local -a zero=()
    rows=$(cis_passwd_rows) || { printf '/etc/passwd is unreadable\n'; return 2; }
    while IFS=: read -r name uid gid shell; do
        [[ -n $name && $gid =~ ^[0-9]+$ ]] || continue
        numeric=$((10#$gid))
        ((numeric == 0)) && zero+=("$name")
    done <<< "$rows"
    if ((${#zero[@]} == 1)) && [[ ${zero[0]} == root ]]; then
        printf 'root is the only account with primary group 0\n'
        return 0
    fi
    printf 'primary group 0 accounts: %s\n' "${zero[*]:-none}"
    return 1
}

cis_check_gid_zero_group() {
    local rows name gid members numeric
    local -a zero=()
    rows=$(cis_group_rows) || { printf '/etc/group is unreadable\n'; return 2; }
    while IFS=: read -r name gid members; do
        [[ -n $name && $gid =~ ^[0-9]+$ ]] || continue
        numeric=$((10#$gid))
        ((numeric == 0)) && zero+=("$name")
    done <<< "$rows"
    if ((${#zero[@]} == 1)) && [[ ${zero[0]} == root ]]; then
        printf 'root is the only group with GID 0\n'
        return 0
    fi
    printf 'GID 0 groups: %s\n' "${zero[*]:-none}"
    return 1
}

cis_check_root_access() {
    local rows field found=0
    rows=$(cis_shadow_rows) || { printf 'cannot read /etc/shadow\n'; return 2; }
    while IFS=: read -r name field; do
        [[ $name == root ]] || continue
        found=1
        if [[ -z $field ]]; then
            printf 'root has an empty password field\n'
            return 1
        fi
        if [[ $field == '!'* || $field == '*'* ]]; then
            printf 'root is locked\n'
            return 0
        fi
        if [[ $field =~ ^\$(y|6|2[aby])\$ ]]; then
            printf 'root has a strong password hash\n'
            return 0
        fi
        printf 'root password uses a weak or unrecognised format\n'
        return 1
    done <<< "$rows"
    ((found)) || { printf 'root has no /etc/shadow entry\n'; return 1; }
}

cis_check_root_path() {
    local -a sources=(
        /etc/environment /etc/profile /etc/bash.bashrc
        /root/.bashrc /root/.profile /root/.bash_profile
        /etc/profile.d/*.sh
    )
    local file line value entry mode
    local -a entries=() problems=()
    local seen=0
    for file in "${sources[@]}"; do
        [[ -f $file && -r $file ]] || continue
        while IFS= read -r line; do
            line=${line#"${line%%[![:space:]]*}"}
            [[ $line =~ ^(export[[:space:]]+)?PATH= ]] || continue
            value=${line#*=}
            value=${value%%#*}
            value=${value%\"}
            value=${value#\"}
            value=${value%\'}
            value=${value#\'}
            IFS=: read -r -a entries <<< "$value"
            for entry in "${entries[@]}"; do
                seen=$((seen + 1))
                # An unexpanded variable cannot be judged from here.
                [[ $entry == *'$'* ]] && continue
                if [[ -z $entry ]]; then
                    problems+=("empty entry in $file means the current directory")
                    continue
                fi
                if [[ $entry == '.' ]]; then
                    problems+=("'.' in $file")
                    continue
                fi
                if [[ $entry != /* ]]; then
                    problems+=("relative entry '$entry' in $file")
                    continue
                fi
                if [[ ! -d $entry ]]; then
                    problems+=("$entry from $file is not a directory")
                    continue
                fi
                # Follow symlinks: the directory that is actually used counts.
                mode=$(stat -L -c '%a' -- "$entry" 2>/dev/null) || continue
                if (( (8#$mode & 8#022) != 0 )); then
                    problems+=("$entry is writable by group or other")
                fi
            done
        done < "$file"
    done
    ((seen)) || { printf 'no PATH assignment for root could be found\n'; return 2; }
    if ((${#problems[@]})); then
        printf '%s\n' "${problems[*]}"
        return 1
    fi
    printf 'root PATH entries are absolute, existing and not group/other writable\n'
    return 0
}

cis_check_system_account_shells() {
    local rows name uid gid shell uid_min numeric
    local -a offenders=()
    rows=$(cis_passwd_rows) || { printf '/etc/passwd is unreadable\n'; return 2; }
    uid_min=$(cis_uid_min)
    while IFS=: read -r name uid gid shell; do
        [[ -n $name && $uid =~ ^[0-9]+$ ]] || continue
        numeric=$((10#$uid))
        ((numeric > 0 && numeric < uid_min)) || continue
        cis_shell_is_invalid "$shell" && continue
        offenders+=("$name ($shell)")
    done <<< "$rows"
    if ((${#offenders[@]} == 0)); then
        printf 'system accounts have no valid login shell\n'
        return 0
    fi
    printf 'system accounts with a login shell: %s\n' "${offenders[*]}"
    return 1
}

cis_check_shell_less_accounts_locked() {
    local rows shadow_rows name uid gid shell sname sfield field
    local -A fields=()
    local -a offenders=()
    rows=$(cis_passwd_rows) || { printf '/etc/passwd is unreadable\n'; return 2; }
    shadow_rows=$(cis_shadow_rows) || { printf 'cannot read /etc/shadow\n'; return 2; }
    while IFS=: read -r sname sfield; do
        [[ -n $sname ]] && fields[$sname]=$sfield
    done <<< "$shadow_rows"
    while IFS=: read -r name uid gid shell; do
        [[ -n $name && $name != root ]] || continue
        cis_shell_is_invalid "$shell" || continue
        if [[ -z ${fields[$name]+set} ]]; then
            offenders+=("$name (no shadow entry)")
            continue
        fi
        field=${fields[$name]}
        if [[ -z $field ]]; then
            offenders+=("$name (empty password)")
        elif [[ $field != '!'* && $field != '*'* ]]; then
            offenders+=("$name (unlocked)")
        fi
    done <<< "$rows"
    if ((${#offenders[@]} == 0)); then
        printf 'accounts without a valid login shell are locked\n'
        return 0
    fi
    printf 'unlocked accounts without a login shell: %s\n' "${offenders[*]}"
    return 1
}

cis_check_shadowed_passwords() {
    local bad
    [[ -r /etc/passwd ]] || { printf '/etc/passwd is unreadable\n'; return 2; }
    bad=$(awk -F: 'NF >= 7 && $1 !~ /^#/ && $2 != "x" { print $1 ":" $2 }' /etc/passwd)
    if [[ -z $bad ]]; then
        printf 'all account passwords are shadowed\n'
        return 0
    fi
    printf 'passwords stored in /etc/passwd: %s\n' "$(cis_preview <<< "$bad")"
    return 1
}

cis_check_shadow_fields_not_empty() {
    local bad
    [[ -r /etc/shadow ]] || { printf 'cannot read /etc/shadow\n'; return 2; }
    bad=$(awk -F: '$2 == "" { print $1 }' /etc/shadow)
    if [[ -z $bad ]]; then
        printf 'no /etc/shadow password field is empty\n'
        return 0
    fi
    printf 'accounts with an empty password field: %s\n' "$(cis_preview <<< "$bad")"
    return 1
}

cis_check_passwd_groups_exist() {
    local rows name uid gid shell gname group_gid members
    local -A known=()
    local -a missing=()
    rows=$(cis_passwd_rows) || { printf '/etc/passwd is unreadable\n'; return 2; }
    local group_rows
    group_rows=$(cis_group_rows) || { printf '/etc/group is unreadable\n'; return 2; }
    while IFS=: read -r gname group_gid members; do
        [[ -n $group_gid ]] && known[$group_gid]=1
    done <<< "$group_rows"
    while IFS=: read -r name uid gid shell; do
        [[ -n $name && -n $gid ]] || continue
        [[ -n ${known[$gid]:-} ]] || missing+=("$name:$gid")
    done <<< "$rows"
    if ((${#missing[@]} == 0)); then
        printf 'every account group exists in /etc/group\n'
        return 0
    fi
    printf 'accounts with a missing group: %s\n' "${missing[*]}"
    return 1
}

cis_check_shadow_group_empty() {
    local rows gname gid members found=0
    rows=$(cis_group_rows) || { printf '/etc/group is unreadable\n'; return 2; }
    while IFS=: read -r gname gid members; do
        [[ $gname == shadow ]] || continue
        found=1
        if [[ -n $members ]]; then
            printf 'shadow group members: %s\n' "$members"
            return 1
        fi
    done <<< "$rows"
    ((found)) || { printf 'no shadow group exists\n'; return 0; }
    printf 'the shadow group has no members\n'
    return 0
}

cis_check_duplicate_uids() {
    local rows name uid gid shell
    local -A seen=()
    local -a duplicates=()
    rows=$(cis_passwd_rows) || { printf '/etc/passwd is unreadable\n'; return 2; }
    while IFS=: read -r name uid gid shell; do
        [[ -n $name && $uid =~ ^[0-9]+$ ]] || continue
        if [[ -n ${seen[$uid]:-} ]]; then
            duplicates+=("$uid (${seen[$uid]}, $name)")
        else
            seen[$uid]=$name
        fi
    done <<< "$rows"
    if ((${#duplicates[@]} == 0)); then
        printf 'all UIDs are unique\n'
        return 0
    fi
    printf 'duplicate UIDs: %s\n' "${duplicates[*]}"
    return 1
}

cis_register 5.3.1.4 'Strong password hashing algorithm configured' cis_check_strong_hash_default
cis_register 5.3.2.1 'Root is the only UID 0 account' cis_check_uid_zero_only_root
cis_register 5.3.2.2 'Root is the only GID 0 account' cis_check_gid_zero_only_root
cis_register 5.3.2.3 'Group root is the only GID 0 group' cis_check_gid_zero_group
cis_register 5.3.2.4 'Root account access is controlled' cis_check_root_access
cis_register 5.3.2.5 'Root path integrity' cis_check_root_path
cis_register 5.3.2.7 'System accounts have no valid login shell' cis_check_system_account_shells
cis_register 5.3.2.8 'Accounts without a valid login shell are locked' cis_check_shell_less_accounts_locked
cis_register 7.2.1 'Accounts in /etc/passwd use shadowed passwords' cis_check_shadowed_passwords
cis_register 7.2.2 '/etc/shadow password fields are not empty' cis_check_shadow_fields_not_empty
cis_register 7.2.3 'All groups in /etc/passwd exist in /etc/group' cis_check_passwd_groups_exist
cis_register 7.2.4 'Shadow group is empty' cis_check_shadow_group_empty
cis_register 7.2.5 'No duplicate UIDs' cis_check_duplicate_uids
