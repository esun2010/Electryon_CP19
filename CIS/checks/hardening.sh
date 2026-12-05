#!/usr/bin/env bash
# Firewall, privilege escalation, kernel parameters, updates and memory
# protection checks.
# shellcheck shell=bash

cis_check_ufw_enabled() {
    local status
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 1; }
    status=$(cis_run ufw status 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    if grep -Eq '^Status:[[:space:]]*active' <<< "$status"; then
        printf 'ufw is active\n'
        return 0
    fi
    printf 'ufw is inactive\n'
    return 1
}

cis_check_ufw_installed() {
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    if cis_package_installed ufw; then
        printf 'ufw is installed\n'
        return 0
    fi
    printf 'ufw is not installed\n'
    return 1
}

# iptables-persistent restores its own saved ruleset and competes with ufw.
cis_check_ufw_conflict() {
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    if ! cis_package_installed ufw; then
        printf 'ufw is not installed, so iptables-persistent does not conflict with it\n'
        return 0
    fi
    if cis_package_installed iptables-persistent; then
        printf 'iptables-persistent is installed alongside ufw\n'
        return 1
    fi
    printf 'iptables-persistent is not installed\n'
    return 0
}

cis_check_ufw_default_incoming() {
    cis_ufw_default_direction incoming
}

cis_check_ufw_default_outgoing() {
    cis_ufw_default_direction outgoing
}

# The loopback rules CIS expects: allow traffic on lo, allow it back out on lo,
# and deny the loopback networks arriving on any other interface.
cis_check_ufw_loopback() {
    local status value ipv6=0
    local -a missing=()
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 2; }
    status=$(cis_run ufw status verbose 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    grep -Eq '^Status:[[:space:]]*active' <<< "$status" || {
        printf 'ufw is inactive, so no loopback rules are in force\n'
        return 1
    }
    grep -Eq 'on lo[[:space:]]+ALLOW IN' <<< "$status" || missing+=('allow in on lo')
    grep -Eq 'ALLOW OUT[[:space:]]+Anywhere[[:space:]]+on lo' <<< "$status" ||
        missing+=('allow out on lo')
    grep -Eq 'DENY IN[[:space:]]+127\.0\.0\.0/8' <<< "$status" ||
        missing+=('deny in from 127.0.0.0/8')
    value=$(cis_sysctl_value net.ipv6.conf.all.disable_ipv6) || value=1
    [[ $value == 0 ]] && ipv6=1
    if ((ipv6)); then
        grep -Eq 'DENY IN[[:space:]]+::1' <<< "$status" || missing+=('deny in from ::1')
        grep -Eq 'ALLOW OUT[[:space:]]+Anywhere \(v6\)[[:space:]]+on lo' <<< "$status" ||
            missing+=('allow out on lo (v6)')
    fi
    if ((${#missing[@]})); then
        printf 'loopback rules missing: %s\n' "${missing[*]}"
        return 1
    fi
    printf 'ufw allows loopback traffic on lo and denies it on other interfaces\n'
    return 0
}

# Ports that the ufw rules allow, as numbers.
cis_ufw_allowed_ports() {
    local status=$1 token port
    while IFS= read -r token; do
        [[ -n $token ]] || continue
        if [[ $token =~ ^[0-9]+(/[a-z]+)?$ ]]; then
            printf '%s\n' "${token%%/*}"
            continue
        fi
        if [[ $token =~ ^[0-9]+(,[0-9]+)+(/[a-z]+)?$ ]]; then
            tr ',' '\n' <<< "${token%%/*}"
            continue
        fi
        port=$(getent services "${token,,}" 2>/dev/null |
            awk 'NR == 1 { print $2 }' | cut -d/ -f1)
        [[ -n $port ]] && printf '%s\n' "$port"
    done < <(grep -E '(^|[[:space:]])ALLOW([[:space:]]|$)' <<< "$status" |
        awk '{ print $1 }' | sort -u)
}

cis_check_ufw_open_ports() {
    local status allowed ports port count=0
    local -a missing=()
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 2; }
    command -v ss >/dev/null 2>&1 || { printf 'ss is unavailable\n'; return 2; }
    status=$(cis_run ufw status 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    grep -Eq '^Status:[[:space:]]*active' <<< "$status" || {
        printf 'ufw is inactive, so no rules govern the open ports\n'
        return 1
    }
    allowed=$(cis_ufw_allowed_ports "$status")
    ports=$(cis_run ss -H -lnut 2>/dev/null | awk '
        {
            proto = $1
            for (i = 1; i <= NF; i++) {
                if ($i !~ /:[0-9]+$/) continue
                address = $i
                port = $i
                sub(/:[0-9]+$/, "", address)
                sub(/.*:/, "", port)
                if (address ~ /^127\./ || address == "::1" || address == "[::1]") continue
                # UDP client sockets bind an ephemeral port and need no rule;
                # only service ports concern the firewall.
                if (proto == "udp" && port + 0 >= 32768) continue
                print port
            }
        }' | sort -un)
    for port in $ports; do
        count=$((count + 1))
        grep -Fxq -- "$port" <<< "$allowed" || missing+=("$port")
    done
    if ((${#missing[@]})); then
        printf '%s of %s listening port(s) on non-loopback addresses have no ufw rule: %s\n' \
            "${#missing[@]}" "$count" "${missing[*]}"
        return 1
    fi
    printf 'every one of the %s listening port(s) has a ufw rule\n' "$count"
    return 0
}

cis_check_ufw_routed() {
    cis_ufw_default_direction routed
}

# ufw's IPv6 support is a toggle in /etc/default/ufw; with it off, every IPv6
# packet bypasses the firewall rules.
cis_check_ufw_ipv6() {
    local file=/etc/default/ufw value status
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 1; }
    [[ -r $file ]] || { printf '%s is missing\n' "$file"; return 2; }
    value=$(cis_conf_value "$file" IPV6) || value=
    if [[ ${value,,} != yes ]]; then
        printf 'IPV6 is %s in %s\n' "${value:-unset}" "$file"
        return 1
    fi
    status=$(cis_run ufw status verbose 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    if grep -Eq '^Status:[[:space:]]*active' <<< "$status" && ! grep -q '(v6)' <<< "$status"; then
        printf 'ufw IPv6 support is enabled but no IPv6 rules are in force\n'
        return 1
    fi
    printf 'ufw IPv6 support is enabled\n'
    return 0
}

# Being active is not the same as having rules: the default policies alone let
# every inbound connection the host allows through the firewall unfiltered.
cis_check_ufw_rules() {
    local status rules
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 1; }
    status=$(cis_run ufw status numbered 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    grep -Eq '^Status:[[:space:]]*active' <<< "$status" || {
        printf 'ufw is inactive\n'
        return 1
    }
    rules=$(grep -E '^\[[[:space:]]*[0-9]+\]' <<< "$status")
    if [[ -z $rules ]]; then
        printf 'ufw is active but no rules are configured\n'
        return 1
    fi
    printf '%s ufw rule(s) are in force\n' "$(grep -c . <<< "$rules")"
    return 0
}

# A rule that allows every source to every port defeats the default policy.
cis_check_ufw_permissive_rules() {
    local status offenders
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 1; }
    status=$(cis_run ufw status 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    grep -Eq '^Status:[[:space:]]*active' <<< "$status" || {
        printf 'ufw is inactive\n'
        return 1
    }
    offenders=$(awk '
        $2 == "ALLOW" || $2 == "LIMIT" {
            if ($1 != "Anywhere") next
            rest = ""
            for (i = 3; i <= NF; i++) if ($i != "(v6)") rest = rest " " $i
            gsub(/^[[:space:]]+/, "", rest)
            gsub(/[[:space:]]+$/, "", rest)
            if (rest == "" || rest == "Anywhere") print
        }' <<< "$status")
    if [[ -n $offenders ]]; then
        printf 'rules allow every source to every port: %s\n' "$(cis_preview <<< "$offenders")"
        return 1
    fi
    printf 'no rule allows every source to every port\n'
    return 0
}

# An IPv6-enabled host needs IPv6 rules; IPv4-only coverage leaves every IPv6
# connection unfiltered.
cis_check_ufw_coverage() {
    local status value ipv6_rules
    command -v ufw >/dev/null 2>&1 || { printf 'ufw is not installed\n'; return 1; }
    status=$(cis_run ufw status 2>/dev/null) || {
        printf 'ufw status could not be read\n'
        return 2
    }
    grep -Eq '^Status:[[:space:]]*active' <<< "$status" || {
        printf 'ufw is inactive\n'
        return 1
    }
    value=$(cis_sysctl_value net.ipv6.conf.all.disable_ipv6) || value=
    if [[ $value == 1 ]]; then
        printf 'IPv6 is disabled, so IPv4 rules cover the host\n'
        return 0
    fi
    ipv6_rules=$(grep -c '(v6)' <<< "$status")
    if [[ ${ipv6_rules:-0} == 0 ]]; then
        printf 'IPv6 is enabled but ufw has no IPv6 rules\n'
        return 1
    fi
    printf 'ufw enforces rules for IPv4 and IPv6\n'
    return 0
}

# Read the active lines of every sudoers file, following the sudoers comment
# rule (a '#' only comments out the whole line).
cis_sudoers_scan() {
    local pattern=$1 path line files
    local -a hits=()
    files=$(for path in /etc/sudoers /etc/sudoers.d/*; do
        [[ -e $path ]] || continue
        [[ -f $path ]] || { printf 'UNSAFE:%s\n' "$path"; continue; }
        printf '%s\n' "$path"
    done) || return 2
    while IFS= read -r path; do
        [[ -n $path ]] || continue
        case $path in
            UNSAFE:*)
                printf '%s is not a regular file\n' "${path#UNSAFE:}"
                return 2
                ;;
        esac
        [[ -r $path ]] || {
            printf '%s is unreadable; run the audit as root\n' "$path"
            return 2
        }
        while IFS= read -r line || [[ -n $line ]]; do
            [[ $line =~ ^[[:space:]]*# ]] && continue
            [[ $line =~ $pattern ]] && hits+=("$path")
        done < "$path"
    done <<< "$files"
    ((${#hits[@]})) || return 1
    printf '%s\n' "$(printf '%s ' "${hits[@]}" | sed 's/ $//')"
    return 0
}

cis_check_sudo_no_nopasswd() {
    local hits status
    hits=$(cis_sudoers_scan '(^|[[:space:]])NOPASSWD[[:space:]]*:'); status=$?
    ((status == 2)) && { printf '%s\n' "$hits"; return 2; }
    ((status == 0)) && {
        printf 'NOPASSWD rules found in %s\n' "$hits"
        return 1
    }
    printf 'no passwordless sudo rules are configured\n'
    return 0
}

cis_check_sudo_reauth() {
    local hits status
    hits=$(cis_sudoers_scan '!authenticate'); status=$?
    ((status == 2)) && { printf '%s\n' "$hits"; return 2; }
    ((status == 0)) && {
        printf '!authenticate disables re-authentication in %s\n' "$hits"
        return 1
    }
    printf 'sudo re-authentication is not disabled\n'
    return 0
}

# CIS requires pam_wheel with use_uid for su and a group whose members are the
# only accounts allowed to use it; use_uid alone says nothing about that group.
cis_check_su_restricted() {
    local rules rule options group=wheel entry members use_uid=0 deny=0
    [[ -f /etc/pam.d/su ]] || { printf '/etc/pam.d/su is missing\n'; return 2; }
    rules=$(cis_pam_rules auth pam_wheel.so su)
    if [[ -z $rules ]]; then
        printf 'pam_wheel is not required for su\n'
        return 1
    fi
    while IFS= read -r rule; do
        [[ -n $rule ]] || continue
        options=${rule#*pam_wheel.so}
        [[ $options =~ (^|[[:space:]])use_uid([[:space:]]|$) ]] && use_uid=1
        [[ $options =~ (^|[[:space:]])deny([[:space:]]|$) ]] && deny=1
        if [[ $options =~ [[:space:]]group=([^[:space:]]+) ]]; then
            group=${BASH_REMATCH[1]}
        fi
    done <<< "$rules"
    if ((deny)); then
        printf 'pam_wheel is configured with deny, which inverts the restriction\n'
        return 1
    fi
    if ((!use_uid)); then
        printf 'pam_wheel.so is present without use_uid\n'
        return 1
    fi
    entry=$(getent group "$group" 2>/dev/null) ||
        entry=$(awk -F: -v g="$group" '$1 == g { print; exit }' /etc/group 2>/dev/null)
    if [[ -z $entry ]]; then
        printf 'pam_wheel restricts su to group %s, which does not exist\n' "$group"
        return 1
    fi
    members=${entry#*:*:*:}
    if [[ -z $members ]]; then
        printf 'su is restricted to group %s, which has no members (only root may use su)\n' "$group"
        return 0
    fi
    printf 'su is restricted to group %s (members: %s)\n' "$group" "$members"
    return 0
}

cis_check_ip_forwarding() {
    cis_sysctl_equals net.ipv4.ip_forward=0
}

cis_check_icmp_redirects() {
    cis_sysctl_equals \
        net.ipv4.conf.all.accept_redirects=0 \
        net.ipv4.conf.default.accept_redirects=0
}

cis_check_source_routing() {
    cis_sysctl_equals \
        net.ipv4.conf.all.accept_source_route=0 \
        net.ipv4.conf.default.accept_source_route=0
}

cis_check_ipv6_forwarding() {
    cis_sysctl_equals \
        net.ipv6.conf.all.forwarding=0 \
        net.ipv6.conf.default.forwarding=0
}

# Router advertisements and redirects are only needed on an IPv6 router; a
# host that is not one should accept neither.
cis_check_ipv6_ra_redirects() {
    cis_sysctl_equals \
        net.ipv6.conf.all.accept_ra=0 \
        net.ipv6.conf.default.accept_ra=0 \
        net.ipv6.conf.all.accept_redirects=0 \
        net.ipv6.conf.default.accept_redirects=0
}

cis_check_ipv6_source_routing() {
    cis_sysctl_equals \
        net.ipv6.conf.all.accept_source_route=0 \
        net.ipv6.conf.default.accept_source_route=0
}

# Autoconfiguration and the router advertisement parameters, unless IPv6 is
# disabled outright.
cis_check_ipv6_kernel_params() {
    local value
    value=$(cis_sysctl_value net.ipv6.conf.all.disable_ipv6) || value=
    if [[ $value == 1 ]]; then
        printf 'IPv6 is disabled on this host\n'
        return 0
    fi
    cis_sysctl_equals \
        net.ipv6.conf.all.autoconf=0 \
        net.ipv6.conf.default.autoconf=0 \
        net.ipv6.conf.all.accept_ra_defrtr=0 \
        net.ipv6.conf.all.accept_ra_pinfo=0
}

cis_check_syn_cookies() {
    cis_sysctl_equals net.ipv4.tcp_syncookies=1
}

cis_check_auto_updates() {
    local dir=/etc/apt/apt.conf.d file value update= unattended=
    local -a problems=()
    [[ -d $dir ]] || { printf '%s is missing\n' "$dir"; return 2; }
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    for file in "$dir"/*; do
        [[ -f $file ]] || continue
        value=$(cis_conf_value "$file" 'APT::Periodic::Update-Package-Lists') && update=$value
        value=$(cis_conf_value "$file" 'APT::Periodic::Unattended-Upgrade') && unattended=$value
    done
    if [[ ! $update =~ ^[0-9]+$ ]] || ((10#$update < 1)); then
        problems+=("Update-Package-Lists=${update:-unset}")
    fi
    if [[ ! $unattended =~ ^[0-9]+$ ]] || ((10#$unattended < 1)); then
        problems+=("Unattended-Upgrade=${unattended:-unset}")
    fi
    cis_package_installed unattended-upgrades ||
        problems+=('unattended-upgrades is not installed')
    if ((${#problems[@]})); then
        printf '%s\n' "${problems[*]}"
        return 1
    fi
    printf 'Update-Package-Lists=%s Unattended-Upgrade=%s\n' "$update" "$unattended"
    return 0
}

# True when a Signed-By value names an existing, non-empty keyring or carries
# an inline armored key.
cis_apt_keyring_ok() {
    local value=$1 path
    case $value in
        *'BEGIN PGP PUBLIC KEY BLOCK'*) return 0 ;;
    esac
    for path in ${value//,/ }; do
        [[ $path == /* ]] || return 1
        [[ -s $path ]] || return 1
    done
    return 0
}

# 0 when every configured APT source associates its own usable signing key.
cis_check_apt_signed_by() {
    local path line options keyring
    local -a list_files=() source_files=() entries=() problems=()
    for path in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
        [[ -f $path ]] || continue
        [[ -r $path ]] || { printf '%s is unreadable; run the audit as root\n' "$path"; return 2; }
        list_files+=("$path")
    done
    for path in /etc/apt/sources.list.d/*.sources; do
        [[ -f $path ]] || continue
        [[ -r $path ]] || { printf '%s is unreadable; run the audit as root\n' "$path"; return 2; }
        source_files+=("$path")
    done
    # One-line "deb [options] uri suite components" entries.
    for path in "${list_files[@]}"; do
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line%%#*}
            line=${line#"${line%%[![:space:]]*}"}
            line=${line%"${line##*[![:space:]]}"}
            [[ $line =~ ^(deb|deb-src)[[:space:]] ]] || continue
            case $line in
                *cdrom:*|*file:*) continue ;;
            esac
            entries+=("$line")
            if [[ $line =~ ^(deb|deb-src)[[:space:]]+\[([^]]*)\] ]]; then
                options=${BASH_REMATCH[2]}
                if [[ $options =~ (^|[[:space:]])signed-by=([^][[:space:]]+) ]]; then
                    keyring=${BASH_REMATCH[2]}
                    if cis_apt_keyring_ok "$keyring"; then
                        continue
                    fi
                    problems+=("$path: signed-by keyring $keyring is missing or empty")
                    continue
                fi
            fi
            problems+=("$path: $line")
        done < "$path"
    done
    # Deb822 stanzas: Types/URIs/a Signed-By field per source.
    for path in "${source_files[@]}"; do
        while IFS=$'\t' read -r types uris signed; do
            [[ $types == *deb* ]] || continue
            case $uris in
                *cdrom:*|*file:*) continue ;;
            esac
            entries+=("$types $uris")
            if [[ -z $signed ]]; then
                problems+=("$path: $types $uris")
            elif ! cis_apt_keyring_ok "$signed"; then
                problems+=("$path: Signed-By $signed is missing or empty")
            fi
        done < <(awk '
            function flush() {
                if (types != "") print types "\t" uris "\t" signed
                types = ""; uris = ""; signed = ""
            }
            /^[[:space:]]*$/ { flush(); next }
            {
                line = $0
                sub(/#.*/, "", line)
                colon = index(line, ":")
                if (colon == 0) next
                key = tolower(substr(line, 1, colon - 1))
                value = substr(line, colon + 1)
                sub(/^[[:space:]]+/, "", value)
                sub(/[[:space:]]+$/, "", value)
                if (key == "types") types = value
                else if (key == "uris") uris = value
                else if (key == "signed-by") signed = value
            }
            END { flush() }
        ' "$path")
    done
    ((${#entries[@]})) || { printf 'no APT sources are configured\n'; return 1; }
    if ((${#problems[@]})); then
        printf '%s of %s APT sources have no usable Signed-By, for example: %s\n' \
            "${#problems[@]}" "${#entries[@]}" "$(cis_preview <<< "$(printf '%s\n' "${problems[@]}")")"
        return 1
    fi
    printf 'all %s APT sources use Signed-By\n' "${#entries[@]}"
    return 0
}

cis_check_apparmor_installed() {
    local package
    local -a missing=()
    command -v dpkg-query >/dev/null 2>&1 || { printf 'dpkg-query is unavailable\n'; return 2; }
    for package in apparmor apparmor-utils; do
        cis_package_installed "$package" || missing+=("$package")
    done
    if ((${#missing[@]})); then
        printf 'not installed: %s\n' "${missing[*]}"
        return 1
    fi
    printf 'apparmor and apparmor-utils are installed\n'
    return 0
}

cis_apparmor_status() {
    local command_name output status
    for command_name in aa-status apparmor_status; do
        if command -v "$command_name" >/dev/null 2>&1; then
            # Capture stderr too: a refused profile read is a real reason.
            output=$(cis_run "$command_name" 2>&1)
            status=$?
            printf '%s\n' "$output"
            return $status
        fi
    done
    printf 'aa-status is not installed\n'
    return 2
}

cis_apparmor_count() {
    local output=$1 pattern=$2 value
    value=$(sed -n "s/^\([0-9][0-9]*\) ${pattern}\$/\1/p" <<< "$output" | head -n 1)
    [[ $value =~ ^[0-9]+$ ]] || value=0
    printf '%s\n' "$value"
}

cis_check_apparmor_profiles_enabled() {
    local output loaded
    if ! output=$(cis_apparmor_status); then
        printf 'AppArmor profile state could not be read: %s\n' "$(tr '\n' ' ' <<< "$output")"
        return 2
    fi
    if ! grep -q '^apparmor module is loaded' <<< "$output"; then
        printf 'the AppArmor kernel module is not loaded\n'
        return 1
    fi
    loaded=$(cis_apparmor_count "$output" 'profiles are loaded\.')
    if ((loaded > 0)); then
        printf '%s profiles are loaded\n' "$loaded"
        return 0
    fi
    printf 'no AppArmor profiles are loaded\n'
    return 1
}

cis_check_apparmor_profiles_enforcing() {
    local output loaded enforce complain kill unconfined
    if ! output=$(cis_apparmor_status); then
        printf 'AppArmor profile state could not be read: %s\n' "$(tr '\n' ' ' <<< "$output")"
        return 2
    fi
    if ! grep -q '^apparmor module is loaded' <<< "$output"; then
        printf 'the AppArmor kernel module is not loaded\n'
        return 1
    fi
    loaded=$(cis_apparmor_count "$output" 'profiles are loaded\.')
    enforce=$(cis_apparmor_count "$output" 'profiles are in enforce mode\.')
    complain=$(cis_apparmor_count "$output" 'profiles are in complain mode\.')
    kill=$(cis_apparmor_count "$output" 'profiles are in kill mode\.')
    unconfined=$(cis_apparmor_count "$output" 'profiles are in unconfined mode\.')
    if ((loaded == 0)); then
        printf 'no AppArmor profiles are loaded\n'
        return 1
    fi
    # Enforcing and complaining profiles both apply a policy to the program;
    # kill and unconfined profiles apply none, so those still fail.
    if ((enforce + complain < loaded)); then
        printf '%s profiles loaded: %s enforcing, %s complaining, %s unconfined, %s in kill mode\n' \
            "$loaded" "$enforce" "$complain" "$unconfined" "$kill"
        return 1
    fi
    printf '%s profiles loaded: %s enforcing, %s in complain mode\n' \
        "$loaded" "$enforce" "$complain"
    return 0
}

# The sysctl confines unprivileged programs without a profile; aa-status also
# names any process that is running unconfined.
cis_check_apparmor_restrict_unprivileged() {
    local value status output unconfined= note=
    value=$(cis_sysctl_value kernel.apparmor_restrict_unprivileged_unconfined)
    status=$?
    if ((status != 0)); then printf '%s\n' "$value"; return 2; fi
    if output=$(cis_apparmor_status 2>/dev/null); then
        unconfined=$(sed -n 's/^\([0-9][0-9]*\) processes are unconfined.*/\1/p' <<< "$output" | head -n 1)
        [[ -n $unconfined ]] && note="; $unconfined unconfined process(es) reported"
    fi
    if [[ $value == 1 ]]; then
        printf 'kernel.apparmor_restrict_unprivileged_unconfined=%s%s\n' "$value" "$note"
        return 0
    fi
    printf 'kernel.apparmor_restrict_unprivileged_unconfined=%s%s\n' "$value" "$note"
    return 1
}

cis_check_randomize_va_space() {
    cis_sysctl_equals kernel.randomize_va_space=2
}

cis_check_protected_hardlinks() {
    cis_sysctl_equals fs.protected_hardlinks=1
}

cis_register 'ufw installed' cis_check_ufw_installed
cis_register 'iptables-persistent not installed with ufw' cis_check_ufw_conflict
cis_register 'ufw service enabled' cis_check_ufw_enabled
cis_register 'ufw default incoming configured' cis_check_ufw_default_incoming
cis_register 'ufw default outgoing configured' cis_check_ufw_default_outgoing
cis_register 'ufw default routed configured' cis_check_ufw_routed
cis_register 'ufw effective rules configured' cis_check_ufw_rules
cis_register 'ufw rules not overly permissive' cis_check_ufw_permissive_rules
cis_register 'ufw IPv4 and IPv6 coverage' cis_check_ufw_coverage
cis_register 'ufw IPv6 policy enabled' cis_check_ufw_ipv6
cis_register 'ufw loopback traffic configured' cis_check_ufw_loopback
cis_register 'ufw firewall rules exist for all open ports' cis_check_ufw_open_ports
cis_register 'Users must provide a password for privilege escalation' cis_check_sudo_no_nopasswd
cis_register 'Re-authentication not disabled globally' cis_check_sudo_reauth
cis_register 'Access to su restricted' cis_check_su_restricted
cis_register 'IP forwarding disabled' cis_check_ip_forwarding
cis_register 'IPv6 forwarding disabled' cis_check_ipv6_forwarding
cis_register 'ICMP redirects not accepted' cis_check_icmp_redirects
cis_register 'IPv6 router advertisements and redirects not accepted' cis_check_ipv6_ra_redirects
cis_register 'Source routed packets not accepted' cis_check_source_routing
cis_register 'IPv6 source routed packets not accepted' cis_check_ipv6_source_routing
cis_register 'IPv6 kernel parameters configured' cis_check_ipv6_kernel_params
cis_register 'TCP SYN cookies enabled' cis_check_syn_cookies
cis_register 'APT sources use the Signed-By option' cis_check_apt_signed_by
cis_register 'Automatic updates configured' cis_check_auto_updates
cis_register 'AppArmor packages installed' cis_check_apparmor_installed
cis_register 'AppArmor profiles not disabled' cis_check_apparmor_profiles_enabled
cis_register 'AppArmor profiles enforcing' cis_check_apparmor_profiles_enforcing
cis_register 'Unprivileged unconfined applications restricted' cis_check_apparmor_restrict_unprivileged
cis_register 'randomize_va_space configured' cis_check_randomize_va_space
cis_register 'protected_hardlinks configured' cis_check_protected_hardlinks
