#!/usr/bin/env bash
# Service CIS checks: OpenSSH server configuration (high and medium priority).
# The checks read the effective configuration through "sshd -T", so included
# files and Match blocks are evaluated the same way the daemon sees them.
# shellcheck shell=bash

cis_svc_ssh_gate() {
    cis_ssh_present
}

# Report algorithms from a configured list that are not in the allow list.
cis_ssh_rejected_algorithms() {
    local label=$1 value=$2 algorithm
    shift 2
    local -a algorithms=() rejected=()
    [[ -n $value ]] || return 0
    IFS=',' read -r -a algorithms <<< "$value"
    for algorithm in "${algorithms[@]}"; do
        [[ -n $algorithm ]] || continue
        [[ " $* " == *" $algorithm "* ]] || rejected+=("$algorithm")
    done
    ((${#rejected[@]})) || return 0
    printf '%s: %s\n' "$label" "${rejected[*]}"
    return 1
}

cis_svc_ssh_permit_root_login() {
    cis_svc_ssh_gate || return $?
    cis_ssh_expect permitrootlogin no
}

cis_svc_ssh_empty_passwords() {
    cis_svc_ssh_gate || return $?
    cis_ssh_expect permitemptypasswords no
}

cis_svc_ssh_user_environment() {
    cis_svc_ssh_gate || return $?
    cis_ssh_expect permituserenvironment no
}

cis_svc_ssh_use_pam() {
    cis_svc_ssh_gate || return $?
    cis_ssh_expect usepam yes
}

cis_svc_ssh_disable_forwarding() {
    local value detail= key forwarded
    cis_svc_ssh_gate || return $?
    value=$(cis_ssh_value disableforwarding) || value=
    if [[ ${value,,} == yes ]]; then
        printf 'DisableForwarding is enabled\n'
        return 0
    fi
    for key in allowtcpforwarding allowagentforwarding allowstreamlocalforwarding gatewayports; do
        forwarded=$(cis_ssh_value "$key") || continue
        [[ -n $forwarded && $forwarded != no ]] || continue
        detail+="$key=$forwarded "
    done
    if [[ -n $detail ]]; then
        printf 'forwarding is available (%s)\n' "${detail% }"
    else
        printf 'DisableForwarding is %s\n' "${value:-not set}"
    fi
    return 1
}

cis_svc_ssh_hostbased_authentication() {
    cis_svc_ssh_gate || return $?
    cis_ssh_expect hostbasedauthentication no
}

cis_svc_ssh_ignore_rhosts() {
    cis_svc_ssh_gate || return $?
    cis_ssh_expect ignorerhosts yes
}

cis_svc_ssh_banner() {
    local value
    cis_svc_ssh_gate || return $?
    value=$(cis_ssh_value banner) || value=
    if [[ -z $value || $value == none ]]; then
        printf 'no Banner file is configured\n'
        return 1
    fi
    if [[ ! -f $value || ! -r $value || ! -s $value ]]; then
        printf 'banner %s is missing, unreadable or empty\n' "$value"
        return 1
    fi
    printf 'banner %s is configured\n' "$value"
    return 0
}

cis_svc_ssh_algorithms() {
    local ciphers kex macs detail problems=() status=0
    cis_svc_ssh_gate || return $?
    ciphers=$(cis_ssh_value ciphers) || ciphers=
    kex=$(cis_ssh_value kexalgorithms) || kex=
    macs=$(cis_ssh_value macs) || macs=
    if [[ -z $ciphers || -z $kex || -z $macs ]]; then
        printf 'the effective cipher, key exchange or MAC list could not be read\n'
        return 2
    fi
    if ! detail=$(cis_ssh_rejected_algorithms 'ciphers' "$ciphers" \
        chacha20-poly1305@openssh.com aes128-ctr aes192-ctr aes256-ctr \
        aes128-gcm@openssh.com aes256-gcm@openssh.com); then
        problems+=("$detail")
        status=1
    fi
    if ! detail=$(cis_ssh_rejected_algorithms 'KexAlgorithms' "$kex" \
        sntrup761x25519-sha512@openssh.com sntrup761x25519-sha512 \
        mlkem768x25519-sha256 mlkem1024nistp384-sha384 \
        curve25519-sha256 curve25519-sha256@libssh.org \
        ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521 \
        diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 \
        diffie-hellman-group18-sha512); then
        problems+=("$detail")
        status=1
    fi
    if ! detail=$(cis_ssh_rejected_algorithms 'MACs' "$macs" \
        hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com \
        umac-128-etm@openssh.com umac-64-etm@openssh.com \
        hmac-sha2-512 hmac-sha2-256); then
        problems+=("$detail")
        status=1
    fi
    if ((status == 0)); then
        printf 'ciphers, key exchange algorithms and MACs are restricted to approved values\n'
        return 0
    fi
    printf '%s\n' "${problems[@]}"
    return 1
}

cis_svc_ssh_client_alive() {
    local interval count
    cis_svc_ssh_gate || return $?
    interval=$(cis_ssh_value clientaliveinterval) || interval=
    count=$(cis_ssh_value clientalivecountmax) || count=
    if [[ $interval =~ ^[0-9]+$ && $count =~ ^[0-9]+$ ]] &&
        ((10#$interval >= 1 && 10#$interval <= 900)) &&
        ((10#$count >= 1 && 10#$count <= 3)); then
        printf 'ClientAliveInterval=%s ClientAliveCountMax=%s\n' "$interval" "$count"
        return 0
    fi
    printf 'ClientAliveInterval=%s ClientAliveCountMax=%s (expected 1-900 and 1-3)\n' \
        "${interval:-unset}" "${count:-unset}"
    return 1
}

cis_svc_ssh_gssapi() {
    cis_svc_ssh_gate || return $?
    cis_ssh_expect gssapiauthentication no
}

cis_svc_ssh_login_grace_time() {
    local value
    cis_svc_ssh_gate || return $?
    value=$(cis_ssh_value logingracetime) || value=
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value >= 1 && 10#$value <= 60)); then
        printf 'LoginGraceTime=%s seconds\n' "$value"
        return 0
    fi
    printf 'LoginGraceTime=%s (expected 1-60 seconds)\n' "${value:-unset}"
    return 1
}

cis_svc_ssh_log_level() {
    local value
    cis_svc_ssh_gate || return $?
    value=$(cis_ssh_value loglevel) || value=
    case ${value,,} in
        info|verbose)
            printf 'LogLevel %s\n' "$value"
            return 0
            ;;
    esac
    printf 'LogLevel is %s (expected INFO or VERBOSE)\n' "${value:-unset}"
    return 1
}

cis_svc_ssh_max_auth_tries() {
    local value
    cis_svc_ssh_gate || return $?
    value=$(cis_ssh_value maxauthtries) || value=
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value >= 1 && 10#$value <= 4)); then
        printf 'MaxAuthTries=%s\n' "$value"
        return 0
    fi
    printf 'MaxAuthTries=%s (expected 4 or fewer)\n' "${value:-unset}"
    return 1
}

cis_svc_ssh_max_sessions() {
    local value
    cis_svc_ssh_gate || return $?
    value=$(cis_ssh_value maxsessions) || value=
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value >= 1 && 10#$value <= 10)); then
        printf 'MaxSessions=%s\n' "$value"
        return 0
    fi
    printf 'MaxSessions=%s (expected 10 or fewer)\n' "${value:-unset}"
    return 1
}

cis_svc_ssh_max_startups() {
    local value last
    cis_svc_ssh_gate || return $?
    value=$(cis_ssh_value maxstartups) || value=
    last=${value##*:}
    if [[ $last =~ ^[0-9]+$ ]] && ((10#$last <= 60)); then
        printf 'MaxStartups %s\n' "$value"
        return 0
    fi
    printf 'MaxStartups %s (expected the unauthenticated limit at or below 60)\n' \
        "${value:-unset}"
    return 1
}

cis_svc_ssh_listen_address() {
    local config addresses
    cis_svc_ssh_gate || return $?
    config=$(cis_ssh_config) || return 2
    addresses=$(awk 'tolower($1) == "listenaddress" { print $2 }' <<< "$config")
    if [[ -z $addresses ]]; then
        printf 'no ListenAddress is set, so sshd listens on every address\n'
        return 0
    fi
    printf 'ListenAddress %s (review this against the intended network)\n' \
        "$(cis_preview <<< "$addresses")"
    return 0
}

cis_svc_ssh_post_quantum() {
    local supported algorithm kex
    cis_svc_ssh_gate || return $?
    command -v ssh >/dev/null 2>&1 || {
        printf 'the ssh client is unavailable\n'
        return 2
    }
    supported=$(cis_run ssh -Q kex 2>/dev/null) || {
        printf 'the supported key exchange algorithms could not be listed\n'
        return 2
    }
    algorithm=$(grep -m 1 -E '^sntrup761x25519-sha512' <<< "$supported")
    if [[ -z $algorithm ]]; then
        printf 'the installed OpenSSH does not offer a post-quantum key exchange\n'
        return 0
    fi
    kex=$(cis_ssh_value kexalgorithms) || kex=
    if [[ ",$kex," == *",$algorithm,"* ]]; then
        printf 'the post-quantum key exchange %s is offered\n' "$algorithm"
        return 0
    fi
    printf 'the installed OpenSSH supports %s but KexAlgorithms is %s\n' \
        "$algorithm" "${kex:-unset}"
    return 1
}

# Medium priority: the access restriction lists and the merged configuration.
cis_svc_ssh_access_limits() {
    local config key value limits=()
    cis_svc_ssh_gate || return $?
    config=$(cis_ssh_config) || return 2
    for key in allowusers allowgroups denyusers denygroups; do
        while IFS= read -r value; do
            [[ -n $value ]] || continue
            limits+=("$key: $value")
        done < <(awk -v k="$key" 'tolower($1) == k {
            sub(/^[^[:space:]]+[[:space:]]*/, "", $0)
            print
        }' <<< "$config")
    done
    if ((${#limits[@]})); then
        printf '%s\n' "${limits[@]}"
        return 0
    fi
    printf 'no AllowUsers, AllowGroups, DenyUsers or DenyGroups restriction is configured\n'
    return 1
}

cis_svc_ssh_effective_config() {
    local binary=/usr/sbin/sshd file selection includes=()
    cis_svc_ssh_gate || return $?
    command -v sshd >/dev/null 2>&1 && binary=$(command -v sshd)
    if [[ -x $binary ]] && cis_run "$binary" -T >/dev/null 2>&1; then
        printf 'sshd -T merged the included files and Match blocks into the effective configuration\n'
        return 0
    fi
    for file in /etc/ssh/sshd_config.d/*.conf; do
        [[ -f $file ]] && includes+=("$file")
    done
    while IFS= read -r file; do
        selection=${file#*[[:space:]]}
        selection=${selection%%[[:space:]]*}
        [[ -n $selection && $selection != none ]] || continue
        [[ $selection == /* ]] || selection=/etc/ssh/$selection
        includes+=("$selection")
    done < <(grep -Ei '^[[:space:]]*Include[[:space:]]+' /etc/ssh/sshd_config 2>/dev/null)
    if ((${#includes[@]})); then
        printf 'the sshd binary could not evaluate the configuration; %s include target(s) are readable\n' \
            "${#includes[@]}"
        return 0
    fi
    printf 'the effective configuration could not be evaluated and no Include files are configured\n'
    return 1
}

# ---------------------------------------------------------------------------
# High priority: SSH server.

cis_service_register high 'SSH Server' 'PermitRootLogin disabled' \
    cis_svc_ssh_permit_root_login
cis_service_register high 'SSH Server' 'PermitEmptyPasswords disabled' \
    cis_svc_ssh_empty_passwords
cis_service_register high 'SSH Server' 'PermitUserEnvironment disabled' \
    cis_svc_ssh_user_environment
cis_service_register high 'SSH Server' 'UsePAM enabled' \
    cis_svc_ssh_use_pam
cis_service_register high 'SSH Server' 'DisableForwarding enabled unless forwarding is required' \
    cis_svc_ssh_disable_forwarding
cis_service_register high 'SSH Server' 'HostbasedAuthentication disabled' \
    cis_svc_ssh_hostbased_authentication
cis_service_register high 'SSH Server' 'IgnoreRhosts enabled' \
    cis_svc_ssh_ignore_rhosts
cis_service_register high 'SSH Server' 'SSH banner configured' \
    cis_svc_ssh_banner
cis_service_register high 'SSH Server' 'Approved modern Ciphers, KexAlgorithms and MACs configured' \
    cis_svc_ssh_algorithms
cis_service_register high 'SSH Server' 'ClientAliveInterval and ClientAliveCountMax configured' \
    cis_svc_ssh_client_alive
cis_service_register high 'SSH Server' 'GSSAPIAuthentication disabled unless required' \
    cis_svc_ssh_gssapi
cis_service_register high 'SSH Server' 'LoginGraceTime configured' \
    cis_svc_ssh_login_grace_time
cis_service_register high 'SSH Server' 'LogLevel configured' \
    cis_svc_ssh_log_level
cis_service_register high 'SSH Server' 'MaxAuthTries configured' \
    cis_svc_ssh_max_auth_tries
cis_service_register high 'SSH Server' 'MaxSessions configured' \
    cis_svc_ssh_max_sessions
cis_service_register high 'SSH Server' 'MaxStartups configured' \
    cis_svc_ssh_max_startups
cis_service_register high 'SSH Server' 'ListenAddress reviewed against the intended network' \
    cis_svc_ssh_listen_address
cis_service_register high 'SSH Server' 'Post-quantum key exchange checked when supported' \
    cis_svc_ssh_post_quantum

# ---------------------------------------------------------------------------
# Medium priority: SSH server.

cis_service_register medium 'SSH Server' 'Access restrictions configured with Allow or Deny lists' \
    cis_svc_ssh_access_limits
cis_service_register medium 'SSH Server' 'Effective configuration including included files evaluated' \
    cis_svc_ssh_effective_config
