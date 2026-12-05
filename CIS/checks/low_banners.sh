#!/usr/bin/env bash
# Low-priority checks: the login warning banners and their permissions.
# shellcheck shell=bash

# A banner must exist and must not disclose the system or kernel version.
cis_banner_text() {
    local path=$1 content
    [[ -e $path ]] || { printf '%s is missing\n' "$path"; return 1; }
    [[ -f $path && -r $path ]] || { printf '%s cannot be read\n' "$path"; return 2; }
    content=$(cat -- "$path" 2>/dev/null) || { printf '%s cannot be read\n' "$path"; return 2; }
    [[ -n ${content//[[:space:]]/} ]] || { printf '%s is empty\n' "$path"; return 1; }
    # \m \r \s \v expand to the machine, release, system and kernel version.
    if grep -Eq '\\[mrsv]|\b(Ubuntu|Debian|Linux)\b|kernel' <<< "$content"; then
        printf '%s discloses system information: %s\n' "$path" \
            "$(awk 'NF { print; exit }' <<< "$content")"
        return 1
    fi
    printf '%s does not disclose system information\n' "$path"
    return 0
}

cis_check_motd_text() { cis_banner_text /etc/motd; }
cis_check_issue_text() { cis_banner_text /etc/issue; }
cis_check_issue_net_text() { cis_banner_text /etc/issue.net; }
cis_check_motd_access() { cis_file_access /etc/motd 0133 root; }
cis_check_issue_access() { cis_file_access /etc/issue 0133 root; }
cis_check_issue_net_access() { cis_file_access /etc/issue.net 0133 root; }

cis_register low '/etc/motd configured' cis_check_motd_text
cis_register low '/etc/issue configured' cis_check_issue_text
cis_register low '/etc/issue.net configured' cis_check_issue_net_text
cis_register low 'Access to /etc/motd configured' cis_check_motd_access
cis_register low 'Access to /etc/issue configured' cis_check_issue_access
cis_register low 'Access to /etc/issue.net configured' cis_check_issue_net_access
