#!/usr/bin/env bash
# Service CIS checks: SSH host keys and authorized_keys security.
# Only metadata is inspected: ownership, modes, key type and size from
# "ssh-keygen -l", never the contents of a private key.
# shellcheck shell=bash

cis_svc_ssh_host_keys() {
    local key
    for key in /etc/ssh/ssh_host_*_key; do
        [[ -f $key ]] && printf '%s\n' "$key"
    done
}

cis_svc_ssh_key_gate() {
    cis_ssh_present
}

cis_svc_ssh_host_key_permissions() {
    local key mode owner group problems=() inspected=0
    cis_svc_ssh_key_gate || return $?
    local -a keys=()
    mapfile -t keys < <(cis_svc_ssh_host_keys)
    if ((${#keys[@]} == 0)); then
        printf 'no SSH host private keys are present\n'
        return 3
    fi
    for key in "${keys[@]}"; do
        inspected=$((inspected + 1))
        if ! read -r mode owner group <<< "$(stat -L -c '%a %U %G' -- "$key" 2>/dev/null)"; then
            problems+=("$key cannot be inspected")
            continue
        fi
        [[ $owner == root ]] || problems+=("$key is owned by $owner")
        [[ $group == root ]] || problems+=("$key belongs to group $group")
        if (( (8#$mode & 8#077) != 0 )); then
            problems+=("$key has mode $mode")
        fi
    done
    if ((${#problems[@]})); then
        printf '%s\n' "${problems[@]}"
        return 1
    fi
    printf '%s host private key(s) are root-owned with mode 600 or stricter\n' "$inspected"
    return 0
}

cis_svc_ssh_host_key_types() {
    local key line bits type problems=() inspected=0
    cis_svc_ssh_key_gate || return $?
    command -v ssh-keygen >/dev/null 2>&1 || {
        printf 'ssh-keygen is unavailable\n'
        return 2
    }
    local -a keys=()
    mapfile -t keys < <(cis_svc_ssh_host_keys)
    for key in "${keys[@]}"; do
        if ! line=$(cis_run ssh-keygen -l -f "$key" 2>/dev/null); then
            problems+=("$key could not be inspected")
            continue
        fi
        bits=${line%% *}
        type=$(sed -n 's/.*(\(.*\))$/\1/p' <<< "$line")
        [[ -n $bits && -n $type ]] || {
            problems+=("$key has no readable type or size")
            continue
        }
        inspected=$((inspected + 1))
        case $type in
            ED25519) ;;
            RSA)
                if ((10#$bits < 3072)); then
                    problems+=("$key is RSA with $bits bits (needs 3072 or more)")
                fi
                ;;
            *)
                problems+=("$key is $type (only Ed25519 or RSA 3072+ are accepted)")
                ;;
        esac
    done
    ((inspected > 0)) || {
        printf 'no SSH host keys could be inspected\n'
        return 3
    }
    if ((${#problems[@]})); then
        printf '%s\n' "${problems[@]}"
        return 1
    fi
    printf '%s host key(s) use Ed25519 or RSA 3072 bits or larger\n' "$inspected"
    return 0
}

cis_svc_ssh_authorized_keys() {
    local file dir mode owner group expected problems=() account home inspected=0
    local -a files=()
    cis_svc_ssh_key_gate || return $?
    [[ -f /root/.ssh/authorized_keys ]] && files+=(/root/.ssh/authorized_keys)
    for file in /etc/ssh/authorized_keys.d/*; do
        [[ -f $file ]] && files+=("$file")
    done
    while IFS=: read -r account home; do
        [[ -n $account && -n $home ]] || continue
        [[ -f $home/.ssh/authorized_keys ]] && files+=("$home/.ssh/authorized_keys")
    done < <(cis_home_directories)
    if ((${#files[@]} == 0)); then
        printf 'no authorized_keys files are present\n'
        return 0
    fi
    for file in "${files[@]}"; do
        inspected=$((inspected + 1))
        dir=$(dirname -- "$file")
        if ! read -r mode owner group <<< "$(stat -L -c '%a %U %G' -- "$file" 2>/dev/null)"; then
            problems+=("$file cannot be inspected")
            continue
        fi
        expected=$(stat -L -c '%U' -- "$dir" 2>/dev/null) || expected=root
        [[ $owner == "$expected" ]] || problems+=("$file is owned by $owner (expected $expected)")
        if (( (8#$mode & 8#022) != 0 )); then
            problems+=("$file has mode $mode and is writable by group or other users")
        fi
        if ! read -r mode owner group <<< "$(stat -L -c '%a %U %G' -- "$dir" 2>/dev/null)"; then
            continue
        fi
        if (( (8#$mode & 8#022) != 0 )); then
            problems+=("$dir has mode $mode and is writable by group or other users")
        fi
    done
    if ((${#problems[@]})); then
        printf '%s\n' "${problems[@]}"
        return 1
    fi
    printf '%s authorized_keys file(s) have appropriate ownership and permissions\n' "$inspected"
    return 0
}

cis_svc_ssh_unexpected_keys() {
    local output
    cis_svc_ssh_key_gate || return $?
    output=$(cis_run find /root /home -xdev -maxdepth 3 -type f \
        \( \( -name 'id_*' ! -name '*.pub' \) -o -name '*.pem' \
        -o -name '*.key' -o -name '*.ppk' \) \
        -perm /0077 -printf '%p (%u:%g, mode %m)\n' 2>/dev/null)
    if [[ -n $output ]]; then
        printf 'private key files readable by group or other users: %s\n' \
            "$(cis_preview <<< "$output")"
        return 1
    fi
    printf 'no unexpectedly accessible SSH private key files were found\n'
    return 0
}

cis_service_register high 'SSH Key Security' 'Host private keys have appropriate ownership and permissions' \
    cis_svc_ssh_host_key_permissions
cis_service_register high 'SSH Key Security' 'Host key types and sizes are Ed25519 or RSA 3072 bits or greater' \
    cis_svc_ssh_host_key_types
cis_service_register high 'SSH Key Security' 'authorized_keys files have appropriate ownership and permissions' \
    cis_svc_ssh_authorized_keys
cis_service_register high 'SSH Key Security' 'Unexpected SSH key files with insecure permissions flagged' \
    cis_svc_ssh_unexpected_keys
