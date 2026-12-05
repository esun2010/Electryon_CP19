#!/usr/bin/env bash
# Lesser-priority checks: APT configuration and the permissions of the
# repository configuration directories and files.
# shellcheck shell=bash

cis_check_weak_dependencies() {
    local dir=/etc/apt/apt.conf.d file value
    local recommends= suggests=
    local -a problems=()
    [[ -d $dir ]] || { printf '%s is missing\n' "$dir"; return 2; }
    for file in "$dir"/*; do
        [[ -f $file ]] || continue
        value=$(cis_conf_value "$file" APT::Install-Recommends) && recommends=$value
        value=$(cis_conf_value "$file" APT::Install-Suggests) && suggests=$value
    done
    case ${recommends,,} in
        false|0) ;;
        *) problems+=("Install-Recommends=${recommends:-unset}") ;;
    esac
    case ${suggests,,} in
        false|0) ;;
        *) problems+=("Install-Suggests=${suggests:-unset}") ;;
    esac
    if ((${#problems[@]})); then
        printf 'weak dependencies are installed: %s\n' "${problems[*]}"
        return 1
    fi
    printf 'Install-Recommends=%s Install-Suggests=%s\n' "$recommends" "$suggests"
    return 0
}

# A repository directory missing altogether has nothing to protect.
cis_apt_dir_access() {
    local path=$1
    [[ -e $path ]] || { printf '%s is not present\n' "$path"; return 0; }
    cis_dir_access "$path" 0022 root
}

# Ownership and mode of every file directly inside a repository directory.
# usage: cis_apt_file_access <directory> <forbidden-mode-mask> <expected-mode>
cis_apt_file_access() {
    local dir=$1 mask=$2 expected=$3 path info mode owner group
    local -a problems=() files=()
    [[ -d $dir ]] || { printf '%s is not present\n' "$dir"; return 0; }
    while IFS= read -r path; do
        [[ -n $path ]] || continue
        files+=("$path")
        info=$(stat -L -c '%a %U %G' -- "$path" 2>/dev/null) || {
            printf 'cannot read ownership of %s\n' "$path"
            return 2
        }
        read -r mode owner group <<< "$info"
        if [[ $owner != root || $group != root ]]; then
            problems+=("$path: $owner:$group")
        elif (( (8#$mode & 8#$mask) != 0 )); then
            problems+=("$path: mode $mode")
        fi
    done < <(cis_run find "$dir" -mindepth 1 -maxdepth 1 -type f -print 2>/dev/null | sort)
    if ((${#problems[@]})); then
        printf '%s of %s file(s) in %s are too permissive, for example: %s\n' \
            "${#problems[@]}" "${#files[@]}" "$dir" \
            "$(cis_preview <<< "$(printf '%s\n' "${problems[@]}")")"
        return 1
    fi
    printf '%s file(s) in %s are root-owned and %s or more restrictive\n' \
        "${#files[@]}" "$dir" "$expected"
    return 0
}

cis_register lesser 'Weak dependencies configured' cis_check_weak_dependencies
cis_register lesser 'Access to /etc/apt/trusted.gpg.d configured' \
    cis_apt_dir_access /etc/apt/trusted.gpg.d
cis_register lesser 'Access to /etc/apt/auth.conf.d configured' \
    cis_apt_dir_access /etc/apt/auth.conf.d
cis_register lesser 'Access to files in /etc/apt/auth.conf.d configured' \
    cis_apt_file_access /etc/apt/auth.conf.d 0137 0640
cis_register lesser 'Access to /usr/share/keyrings configured' \
    cis_apt_dir_access /usr/share/keyrings
cis_register lesser 'Access to /etc/apt/sources.list.d configured' \
    cis_apt_dir_access /etc/apt/sources.list.d
cis_register lesser 'Access to files in /etc/apt/sources.list.d configured' \
    cis_apt_file_access /etc/apt/sources.list.d 0133 0644
