#!/usr/bin/env bash
# Unneeded network services and insecure network clients.
# shellcheck shell=bash

cis_net_dhcp_server() {
    cis_service_unused 'DHCP server' '67' \
        'isc-dhcp-server isc-dhcp-server6 dhcpd dhcp3-server'
}

cis_net_dns_server() {
    cis_service_unused 'DNS server' '53' 'bind9 named'
}

cis_net_ftp_server() {
    cis_service_unused 'FTP server' '21' \
        'vsftpd proftpd proftpd-basic pure-ftpd pure-ftpd-mysql'
}

cis_net_ldap_server() {
    cis_service_unused 'LDAP server' '389 636' 'slapd'
}

cis_net_message_server() {
    cis_service_unused 'message access server' '143 110 993 995' \
        'dovecot cyrus-imapd cyrus-pop3d courier-imap'
}

cis_net_nfs_server() {
    cis_service_unused 'network file system service' '2049' \
        'nfs-server nfs-kernel-server'
}

cis_net_nis_server() {
    cis_service_unused 'NIS server' '834' 'nis ypserv yppasswdd ypxfrd'
}

cis_net_rpcbind() {
    cis_service_unused 'rpcbind' '111' 'rpcbind rpcbind.socket'
}

cis_net_rsync() {
    cis_service_unused 'rsync service' '873' 'rsync'
}

cis_net_samba() {
    cis_service_unused 'Samba file server' '139 445' 'smbd nmbd samba'
}

cis_net_snmp() {
    cis_service_unused 'SNMP service' '161' 'snmpd'
}

cis_net_tftp() {
    cis_service_unused 'TFTP server' '69' \
        'tftpd-hpa tftpd atftpd in.tftpd'
}

cis_net_web_server() {
    cis_service_unused 'web server' '80 443' 'apache2 httpd nginx lighttpd'
}

cis_net_xinetd() {
    cis_service_unused 'xinetd' '' 'xinetd'
}

cis_client_absent() {
    local label=$1 binary=$2
    shift 2
    local package found=()
    local -a packages=("$@")
    command -v dpkg-query >/dev/null 2>&1 || {
        printf 'dpkg-query is unavailable\n'
        return 2
    }
    for package in "${packages[@]}"; do
        if [[ $(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null) == installed ]]; then
            found+=("$package")
        fi
    done
    if command -v "$binary" >/dev/null 2>&1; then
        found+=("$binary")
    fi
    if ((${#found[@]})); then
        printf 'installed: %s\n' \
            "$(printf '%s\n' "${found[@]}" | sort -u | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
        return 1
    fi
    printf 'no %s package or binary is present\n' "$label"
    return 0
}

cis_net_rsh_client() {
    cis_client_absent 'rsh client' rsh rsh-client rsh-redone-client
}

cis_net_telnet_client() {
    cis_client_absent 'telnet client' telnet telnet telnet-ssl inetutils-telnet
}

cis_register 2.1.3 'DHCP server not in use' cis_net_dhcp_server
cis_register 2.1.4 'DNS server not in use' cis_net_dns_server
cis_register 2.1.6 'FTP server not in use' cis_net_ftp_server
cis_register 2.1.7 'LDAP server not in use' cis_net_ldap_server
cis_register 2.1.8 'Message access server not in use' cis_net_message_server
cis_register 2.1.9 'Network file system services not in use' cis_net_nfs_server
cis_register 2.1.10 'NIS server not in use' cis_net_nis_server
cis_register 2.1.13 'rpcbind not in use' cis_net_rpcbind
cis_register 2.1.14 'rsync not in use' cis_net_rsync
cis_register 2.1.15 'Samba file server not in use' cis_net_samba
cis_register 2.1.16 'SNMP not in use' cis_net_snmp
cis_register 2.1.17 'TFTP server not in use' cis_net_tftp
cis_register 2.1.19 'Web server not in use' cis_net_web_server
cis_register 2.1.20 'xinetd not in use' cis_net_xinetd
cis_register 2.2.2 'rsh client not installed' cis_net_rsh_client
cis_register 2.2.4 'telnet client not installed' cis_net_telnet_client
