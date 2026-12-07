#!/usr/bin/env bash
# Lesser-priority checks: AppArmor at boot, the bootloader, process hardening
# and the temporary directory mount options.
# shellcheck shell=bash

cis_check_apparmor_bootloader() {
    local arguments
    arguments=$(cis_kernel_arguments) || {
        printf 'the kernel command line could not be determined\n'
        return 2
    }
    if grep -qx 'apparmor=1' <<< "$arguments" && grep -qx 'security=apparmor' <<< "$arguments"; then
        printf 'apparmor=1 and security=apparmor are set at boot\n'
        return 0
    fi
    printf 'the boot arguments do not set apparmor=1 and security=apparmor\n'
    return 1
}

cis_check_bootloader_password() {
    local file found=0
    for file in /boot/grub/grub.cfg /boot/grub/user.cfg; do
        [[ -f $file && -r $file ]] || continue
        if grep -Eq '^[[:space:]]*(set[[:space:]]+)?superusers=|password_pbkdf2' "$file"; then
            found=1
        fi
    done
    if ((found)); then
        printf 'a bootloader password is configured\n'
        return 0
    fi
    printf 'no bootloader password is configured\n'
    return 1
}

cis_check_bootloader_access() {
    cis_file_access /boot/grub/grub.cfg 0137 root
}

cis_check_ptrace_scope() {
    local value status
    value=$(cis_sysctl_value kernel.yama.ptrace_scope); status=$?
    if ((status != 0)); then printf '%s\n' "$value"; return 2; fi
    [[ $value =~ ^[0-9]+$ ]] || { printf 'kernel.yama.ptrace_scope=%s\n' "$value"; return 1; }
    if ((10#$value >= 1)); then
        printf 'kernel.yama.ptrace_scope=%s\n' "$value"
        return 0
    fi
    printf 'kernel.yama.ptrace_scope=%s (expected 1 or more)\n' "$value"
    return 1
}

cis_check_suid_dumpable() {
    cis_sysctl_equals fs.suid_dumpable=0
}

cis_check_core_dumps() {
    local file line found=0
    for file in /etc/security/limits.conf /etc/security/limits.d/*.conf; do
        [[ -f $file && -r $file ]] || continue
        while IFS= read -r line; do
            line=${line%%#*}
            if [[ $line =~ ^[[:space:]]*\*?[[:space:]]*hard[[:space:]]+core[[:space:]]+0([[:space:]]|$) ]]; then
                found=1
            fi
        done < "$file"
    done
    if ((found)); then
        printf 'core dumps are restricted to size 0\n'
        return 0
    fi
    printf 'no "hard core 0" limit is configured\n'
    return 1
}

# Last value of a systemd-coredump key across the main file and its drop-ins.
cis_coredump_value() {
    local key=$1 file value last=
    for file in /etc/systemd/coredump.conf /etc/systemd/coredump.conf.d/*.conf; do
        [[ -f $file && -r $file ]] || continue
        value=$(cis_conf_value "$file" "$key") && last=$value
    done
    [[ -n $last ]] || return 1
    printf '%s\n' "$last"
}

cis_check_coredump_storage() {
    local value
    if ! cis_package_installed systemd-coredump; then
        printf 'systemd-coredump is not installed\n'
        return 0
    fi
    value=$(cis_coredump_value Storage) || value=
    case ${value,,} in
        none|journal|journal+console|none+console)
            printf 'Storage=%s\n' "$value"
            return 0
            ;;
    esac
    printf 'Storage=%s (expected none or journal)\n' "${value:-unset}"
    return 1
}

# Convert a systemd size suffix to bytes; 1 when the value is not a size.
cis_size_bytes() {
    local value=$1 number suffix multiplier
    [[ $value =~ ^([0-9]+)([KMGT]?)$ ]] || return 1
    number=$((10#${BASH_REMATCH[1]}))
    suffix=${BASH_REMATCH[2]}
    case $suffix in
        K) multiplier=1024 ;;
        M) multiplier=1048576 ;;
        G) multiplier=1073741824 ;;
        T) multiplier=1099511627776 ;;
        *) multiplier=1 ;;
    esac
    printf '%s\n' $((number * multiplier))
}

cis_check_coredump_process_size() {
    local value bytes
    if ! cis_package_installed systemd-coredump; then
        printf 'systemd-coredump is not installed\n'
        return 0
    fi
    value=$(cis_coredump_value ProcessSizeMax) || value=
    [[ -n $value ]] || { printf 'ProcessSizeMax is not set\n'; return 1; }
    bytes=$(cis_size_bytes "$value") || {
        printf 'ProcessSizeMax=%s is not a size\n' "$value"
        return 1
    }
    if ((bytes <= 2147483648)); then
        printf 'ProcessSizeMax=%s\n' "$value"
        return 0
    fi
    printf 'ProcessSizeMax=%s (expected 0 or 2G at most)\n' "$value"
    return 1
}

# /var/tmp is hardened only when it is its own partition. A path that lives on
# an enclosing partition inherits that partition's options, so grading them
# here would report the root filesystem under the name /var/tmp.
cis_check_var_tmp_option() {
    local option=$1 target
    command -v findmnt >/dev/null 2>&1 || { printf 'findmnt is unavailable\n'; return 2; }
    target=$(cis_mount_target /var/tmp) || target=/var/tmp
    if [[ ${target%/} != /var/tmp ]]; then
        printf '/var/tmp is not a separate partition\n'
        return 0
    fi
    cis_check_mount_option /var/tmp "$option"
}

cis_check_dev_shm_type() {
    local target type
    command -v findmnt >/dev/null 2>&1 || { printf 'findmnt is unavailable\n'; return 2; }
    read -r target type <<< "$(findmnt -n -o TARGET,FSTYPE --target /dev/shm 2>/dev/null)" ||
        { printf 'cannot inspect /dev/shm\n'; return 2; }
    # CIS accepts either a tmpfs mount or a separate partition.
    if [[ $target == /dev/shm ]]; then
        if [[ $type == tmpfs ]]; then
            printf '/dev/shm is a separate tmpfs mount\n'
        else
            printf '/dev/shm is a separate %s partition\n' "${type:-mount}"
        fi
        return 0
    fi
    printf '/dev/shm is not a separate mount (resolved to %s %s)\n' "${target:-?}" "${type:-?}"
    return 1
}

cis_register lesser 'AppArmor enabled in the bootloader configuration' cis_check_apparmor_bootloader
cis_register lesser 'Bootloader password set' cis_check_bootloader_password
cis_register lesser 'Access to bootloader config configured' cis_check_bootloader_access
cis_register lesser 'ptrace_scope configured' cis_check_ptrace_scope
cis_register lesser 'suid_dumpable configured' cis_check_suid_dumpable
cis_register lesser 'Core file size configured' cis_check_core_dumps
cis_register lesser 'systemd-coredump Storage configured' cis_check_coredump_storage
cis_register lesser 'systemd-coredump ProcessSizeMax configured' cis_check_coredump_process_size
cis_register lesser 'nodev on /tmp' cis_check_mount_option /tmp nodev
cis_register lesser 'nosuid on /tmp' cis_check_mount_option /tmp nosuid
cis_register lesser 'noexec on /tmp' cis_check_mount_option /tmp noexec
cis_register lesser '/dev/shm is tmpfs or a separate partition' cis_check_dev_shm_type
cis_register lesser 'nodev on /dev/shm' cis_check_mount_option /dev/shm nodev
cis_register lesser 'nosuid on /dev/shm' cis_check_mount_option /dev/shm nosuid
cis_register lesser 'noexec on /dev/shm' cis_check_mount_option /dev/shm noexec
cis_register lesser 'nodev on /var/tmp' cis_check_var_tmp_option nodev
cis_register lesser 'nosuid on /var/tmp' cis_check_var_tmp_option nosuid
cis_register lesser 'noexec on /var/tmp' cis_check_var_tmp_option noexec
