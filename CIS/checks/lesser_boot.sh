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

cis_check_dev_shm_type() {
    local target type
    command -v findmnt >/dev/null 2>&1 || { printf 'findmnt is unavailable\n'; return 2; }
    read -r target type <<< "$(findmnt -n -o TARGET,FSTYPE --target /dev/shm 2>/dev/null)" ||
        { printf 'cannot inspect /dev/shm\n'; return 2; }
    if [[ $target == /dev/shm && $type == tmpfs ]]; then
        printf '/dev/shm is a separate tmpfs mount\n'
        return 0
    fi
    printf '/dev/shm is not a separate tmpfs mount (resolved to %s %s)\n' "${target:-?}" "${type:-?}"
    return 1
}

cis_register lesser 1.3.1.2 'AppArmor enabled in the bootloader configuration' cis_check_apparmor_bootloader
cis_register lesser 1.4.1 'Bootloader password set' cis_check_bootloader_password
cis_register lesser 1.4.2 'Access to bootloader config configured' cis_check_bootloader_access
cis_register lesser 1.5.2 'ptrace_scope configured' cis_check_ptrace_scope
cis_register lesser 1.5.3 'suid_dumpable configured' cis_check_suid_dumpable
cis_register lesser 1.5.4 'Core file size configured' cis_check_core_dumps
cis_register lesser 1.1.2.1.2 'nodev on /tmp' cis_check_mount_option /tmp nodev
cis_register lesser 1.1.2.1.3 'nosuid on /tmp' cis_check_mount_option /tmp nosuid
cis_register lesser 1.1.2.1.4 'noexec on /tmp' cis_check_mount_option /tmp noexec
cis_register lesser 1.1.2.2.1 '/dev/shm is tmpfs or a separate partition' cis_check_dev_shm_type
cis_register lesser 1.1.2.2.2 'nodev on /dev/shm' cis_check_mount_option /dev/shm nodev
cis_register lesser 1.1.2.2.3 'nosuid on /dev/shm' cis_check_mount_option /dev/shm nosuid
cis_register lesser 1.1.2.2.4 'noexec on /dev/shm' cis_check_mount_option /dev/shm noexec
cis_register lesser 1.1.2.5.2 'nodev on /var/tmp' cis_check_mount_option /var/tmp nodev
cis_register lesser 1.1.2.5.3 'nosuid on /var/tmp' cis_check_mount_option /var/tmp nosuid
cis_register lesser 1.1.2.5.4 'noexec on /var/tmp' cis_check_mount_option /var/tmp noexec
