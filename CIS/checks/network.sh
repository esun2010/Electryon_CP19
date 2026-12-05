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

cis_net_rsh_client() {
    cis_client_absent 'rsh client' rsh rsh-client rsh-redone-client
}

cis_net_telnet_client() {
    cis_client_absent 'telnet client' telnet telnet telnet-ssl inetutils-telnet
}

cis_register 'DHCP server not in use' cis_net_dhcp_server
cis_register 'DNS server not in use' cis_net_dns_server
cis_register 'FTP server not in use' cis_net_ftp_server
cis_register 'LDAP server not in use' cis_net_ldap_server
cis_register 'Message access server not in use' cis_net_message_server
cis_register 'Network file system services not in use' cis_net_nfs_server
cis_register 'NIS server not in use' cis_net_nis_server
cis_register 'rpcbind not in use' cis_net_rpcbind
cis_register 'rsync not in use' cis_net_rsync
cis_register 'Samba file server not in use' cis_net_samba
cis_register 'SNMP not in use' cis_net_snmp
cis_register 'TFTP server not in use' cis_net_tftp
cis_register 'Web server not in use' cis_net_web_server
cis_register 'xinetd not in use' cis_net_xinetd
cis_register 'rsh client not installed' cis_net_rsh_client
cis_register 'telnet client not installed' cis_net_telnet_client
