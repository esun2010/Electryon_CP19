#!/usr/bin/env bash
# Lesser-priority checks: remaining network services and clients, time
# synchronization and the job schedulers.
# shellcheck shell=bash

cis_net_autofs() {
    cis_service_unused 'autofs' '' 'autofs'
}

cis_net_avahi() {
    cis_service_unused 'Avahi daemon' '5353' 'avahi-daemon'
}

cis_net_dnsmasq() {
    cis_service_unused 'dnsmasq' '53' 'dnsmasq'
}

cis_net_openssh() {
    cis_service_unused 'OpenSSH server' '22' 'ssh sshd'
}

cis_net_print() {
    cis_service_unused 'print server' '631' 'cups cups-browsed'
}

cis_net_proxy() {
    cis_service_unused 'web proxy server' '3128 8080' 'squid squid3 tinyproxy privoxy'
}

cis_net_nis_client() {
    cis_client_absent 'NIS client' ypbind nis yp-tools
}

cis_net_talk_client() {
    cis_client_absent 'talk client' talk talk talkd ytalk inetutils-talk
}

cis_net_ldap_client() {
    cis_client_absent 'LDAP client' ldapsearch ldap-utils libnss-ldap libpam-ldap
}

cis_net_ftp_client() {
    cis_client_absent 'FTP client' ftp ftp tnftp inetutils-ftp
}

cis_check_crontab() {
    cis_file_access /etc/crontab 0137 root
}

# The graphical login screen is expected on these images, so a running
# display manager and an installed X server are not findings. Only an X server
# that accepts remote connections is reported; fixing that leaves the local
# graphical session enabled.
cis_check_x_server() {
    local detail status
    detail=$(cis_port_listening 6000)
    status=$?
    case $status in
        0)
            printf '%s\n' "$detail"
            return 1
            ;;
        2)
            printf 'the X server listening ports could not be inspected\n'
            return 2
            ;;
    esac
    printf 'no X server accepts remote connections on port 6000\n'
    return 0
}

cis_check_mta_local_only() {
    local value
    if cis_package_installed postfix; then
        [[ -f /etc/postfix/main.cf ]] || { printf '/etc/postfix/main.cf is missing\n'; return 2; }
        value=$(cis_conf_value /etc/postfix/main.cf inet_interfaces) || value=
        case $value in
            loopback-only|localhost)
                printf 'postfix inet_interfaces=%s\n' "$value"
                return 0
                ;;
        esac
        printf 'postfix inet_interfaces=%s (expected loopback-only)\n' "${value:-unset}"
        return 1
    fi
    if cis_package_installed exim4-daemon-light || cis_package_installed exim4-daemon-heavy; then
        [[ -f /etc/exim4/update-exim4.conf.conf ]] || {
            printf '/etc/exim4/update-exim4.conf.conf is missing\n'
            return 2
        }
        value=$(cis_conf_value /etc/exim4/update-exim4.conf.conf dc_local_interfaces) || value=
        if [[ $value == *127.0.0.1* && $value != *0.0.0.0* && $value != *'::'* ]]; then
            printf 'exim4 dc_local_interfaces=%s\n' "$value"
            return 0
        fi
        printf 'exim4 dc_local_interfaces=%s (expected loopback only)\n' "${value:-unset}"
        return 1
    fi
    printf 'no mail transfer agent is installed\n'
    return 0
}

cis_check_time_sync() {
    local unit id count=0 active=
    local -A seen=()
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    for unit in chrony chronyd ntp ntpsec systemd-timesyncd; do
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            # chronyd is an alias of chrony, so both names describe one daemon.
            id=$(systemctl show -p Id --value "$unit" 2>/dev/null) || id=$unit
            [[ -n $id ]] || id=$unit
            [[ -n ${seen[$id]:-} ]] && continue
            seen[$id]=1
            count=$((count + 1))
            active=$unit
        fi
    done
    case $count in
        0)
            printf 'no time synchronization daemon is active\n'
            return 1
            ;;
        1)
            if cis_unit_enabled "$active"; then
                printf '%s is the only time synchronization daemon and is enabled\n' "$active"
                return 0
            fi
            printf '%s is active but not enabled\n' "$active"
            return 1
            ;;
    esac
    printf '%s time synchronization daemons are active\n' "$count"
    return 1
}

# Active server/pool/peer lines from the chrony configuration and drop-ins.
cis_chrony_sources() {
    local file line found=0
    for file in /etc/chrony/chrony.conf /etc/chrony/conf.d/*.conf \
        /etc/chrony/sources.d/*.sources; do
        [[ -f $file && -r $file ]] || continue
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line%%#*}
            line=${line#"${line%%[![:space:]]*}"}
            line=${line%"${line##*[![:space:]]}"}
            [[ $line =~ ^(server|pool|peer)[[:space:]] ]] || continue
            printf '%s\n' "$line"
            found=1
        done < "$file"
    done
    ((found))
}

cis_check_chrony_timeserver() {
    local sources other active=
    # chrony's configuration only matters while chrony is the service in use.
    if other=$(cis_time_sync_other_than chrony); then
        printf 'chrony is not in use; %s provides time synchronization\n' "$other"
        return 0
    fi
    active=$(cis_time_sync_active_unit) || active=
    if [[ $active != chrony && $active != chronyd ]] && ! cis_package_installed chrony; then
        printf 'chrony is not installed or in use\n'
        return 1
    fi
    sources=$(cis_chrony_sources) || {
        printf 'chrony has no server, pool or peer configured\n'
        return 1
    }
    printf 'timeservers: %s\n' "$(cis_preview <<< "$sources")"
    return 0
}

cis_check_chrony_user() {
    local pid user other
    if other=$(cis_time_sync_other_than chrony); then
        printf 'chrony is not in use; %s provides time synchronization\n' "$other"
        return 0
    fi
    command -v ps >/dev/null 2>&1 || { printf 'ps is unavailable\n'; return 2; }
    # Ubuntu starts a root chronyd-starter that drops to _chrony, so read the
    # daemon process itself rather than the unit's main PID.
    user=$(ps -eo user=,comm= 2>/dev/null | awk '$2 == "chronyd" { print $1; exit }')
    if [[ -z $user ]] && command -v systemctl >/dev/null 2>&1; then
        pid=$(systemctl show -p MainPID --value chrony 2>/dev/null) || pid=
        [[ $pid =~ ^[1-9][0-9]*$ ]] || pid=$(systemctl show -p MainPID --value chronyd 2>/dev/null) || pid=
        if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
            user=$(ps -o user= -p "$pid" 2>/dev/null | tr -d '[:space:]') || user=
        fi
    fi
    [[ -n $user ]] || { printf 'chrony is not running\n'; return 1; }
    if [[ $user == _chrony ]]; then
        printf 'chronyd runs as %s\n' "$user"
        return 0
    fi
    printf 'chronyd runs as %s (expected _chrony)\n' "$user"
    return 1
}

cis_check_chrony_service() {
    local detail other
    if other=$(cis_time_sync_other_than chrony); then
        printf 'chrony is not in use; %s is the active service\n' "$other"
        return 0
    fi
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    detail=$(cis_unit_active_enabled chrony) && { printf '%s\n' "$detail"; return 0; }
    detail=$(cis_unit_active_enabled chronyd) && { printf '%s\n' "$detail"; return 0; }
    printf '%s\n' "$detail"
    return 1
}

cis_net_telnet_server() {
    local detail status
    detail=$(cis_service_unused 'telnet server' '23' \
        'telnet telnetd inetutils-telnetd telnetd-ssl krb5-telnetd')
    status=$?
    ((status == 0)) || { printf '%s\n' "$detail"; return "$status"; }
    if cis_package_installed telnetd || cis_package_installed inetutils-telnetd; then
        printf 'a telnet server package is installed\n'
        return 1
    fi
    printf '%s\n' "$detail"
    return 0
}

cis_check_cron_service() {
    local unit
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    for unit in cron cronie crond; do
        cis_unit_active_enabled "$unit" && return 0
    done
    printf 'no cron daemon is active and enabled\n'
    return 1
}

cis_check_cron_directory() {
    local path=$1
    [[ -e $path ]] || { printf '%s is not present\n' "$path"; return 0; }
    cis_dir_access "$path" 0077 root
}

cis_check_crontab_binary() {
    local path=/usr/bin/crontab
    [[ -e $path ]] || { printf '%s is not present\n' "$path"; return 0; }
    # Debian-family crontab is setgid crontab so users can edit their own jobs.
    cis_file_access "$path" 0022 'root crontab'
}

cis_check_at_binary() {
    local path=/usr/bin/at
    [[ -e $path ]] || { printf '%s is not installed\n' "$path"; return 0; }
    # Debian-family at is setgid daemon so users can queue their own jobs; only
    # group or other write access is a problem.
    cis_file_access "$path" 0022 'root daemon'
}

cis_register lesser 'autofs not in use' cis_net_autofs
cis_register lesser 'Avahi daemon not in use' cis_net_avahi
cis_register lesser 'dnsmasq not in use' cis_net_dnsmasq
cis_register lesser 'OpenSSH server not in use' cis_net_openssh
cis_register lesser 'Print server not in use' cis_net_print
cis_register lesser 'Web proxy server not in use' cis_net_proxy
cis_register lesser 'X server does not accept remote connections' cis_check_x_server
cis_register lesser 'Mail transfer agents local-only' cis_check_mta_local_only
cis_register lesser 'NIS client not installed' cis_net_nis_client
cis_register lesser 'talk client not installed' cis_net_talk_client
cis_register lesser 'LDAP client not installed' cis_net_ldap_client
cis_register lesser 'FTP client not installed' cis_net_ftp_client
cis_register lesser 'Telnet server services not in use' cis_net_telnet_server
cis_register lesser 'Single time synchronization daemon in use' cis_check_time_sync
cis_register lesser 'chrony uses an authorized timeserver' cis_check_chrony_timeserver
cis_register lesser 'chrony runs as _chrony' cis_check_chrony_user
cis_register lesser 'chrony enabled and running' cis_check_chrony_service
cis_register lesser 'cron daemon enabled and active' cis_check_cron_service
cis_register lesser 'Access to /etc/crontab configured' cis_check_crontab
cis_register lesser 'Access to /etc/cron.hourly configured' cis_check_cron_directory /etc/cron.hourly
cis_register lesser 'Access to /etc/cron.daily configured' cis_check_cron_directory /etc/cron.daily
cis_register lesser 'Access to /etc/cron.weekly configured' cis_check_cron_directory /etc/cron.weekly
cis_register lesser 'Access to /etc/cron.monthly configured' cis_check_cron_directory /etc/cron.monthly
cis_register lesser 'Access to /etc/cron.yearly configured' cis_check_cron_directory /etc/cron.yearly
cis_register lesser 'Access to /etc/cron.d configured' cis_check_cron_directory /etc/cron.d
cis_register lesser 'Access to crontab configured' cis_check_crontab_binary
cis_register lesser 'Access to at configured' cis_check_at_binary
