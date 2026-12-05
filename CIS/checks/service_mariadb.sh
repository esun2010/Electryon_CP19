#!/usr/bin/env bash
# Service CIS checks: MariaDB configuration (high and medium priority).
# Database catalog checks read the server over the local socket as root and
# never change an account, a grant or a setting.
# shellcheck shell=bash

cis_svc_mariadb_gate() {
    cis_db_present mariadb 'MariaDB'
}

cis_svc_mariadb_query_gate() {
    cis_svc_mariadb_gate || return $?
    cis_db_running || {
        printf 'MariaDB is not running\n'
        return 3
    }
    return 0
}

# Accounts that are part of the server itself rather than application logins.
cis_svc_mariadb_system_accounts() {
    printf "'root','mariadb.sys','mysql.sys','mysql.session','mysql.infoschema','PUBLIC','debian-sys-maint'"
}

# ---------------------------------------------------------------------------
# High priority.

cis_svc_mariadb_anonymous_accounts() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User = '';" \
        'anonymous account(s) remain'
}

cis_svc_mariadb_test_database() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'test';" \
        'test database(s) remain'
}

cis_svc_mariadb_remote_root() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User = 'root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');" \
        'remote root login(s) are allowed'
}

cis_svc_mariadb_root_authentication() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User = 'root' AND (authentication_string = '' OR authentication_string IS NULL) AND plugin NOT IN ('unix_socket', 'auth_socket');" \
        'root account(s) authenticate without a password'
}

cis_svc_mariadb_empty_passwords() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE (authentication_string = '' OR authentication_string IS NULL) AND plugin NOT IN ('unix_socket', 'auth_socket');" \
        'account(s) with an empty password'
}

cis_svc_mariadb_accounts() {
    local rows count
    cis_svc_mariadb_query_gate || return $?
    if ! rows=$(cis_db_rows "SELECT CONCAT(User, '@', Host) FROM mysql.user WHERE User NOT IN ($(cis_svc_mariadb_system_accounts)) ORDER BY 1;"); then
        printf '%s\n' "$rows"
        return 2
    fi
    if [[ -z $rows ]]; then
        printf 'no application database accounts are configured\n'
        return 0
    fi
    count=$(grep -c . <<< "$rows")
    printf '%s account(s) are not part of the server installation: %s\n' \
        "$count" "$(cis_preview <<< "$rows")"
    return 1
}

cis_svc_mariadb_password_validation() {
    local active
    cis_svc_mariadb_query_gate || return $?
    if ! active=$(cis_db_scalar "SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME IN ('validate_password', 'simple_password_check', 'cracklib_password_check', 'password_reuse_check') AND PLUGIN_STATUS = 'ACTIVE';"); then
        printf '%s\n' "$active"
        return 2
    fi
    if [[ ${active:-0} == 0 ]]; then
        printf 'no password validation plugin is active\n'
        return 1
    fi
    printf '%s password validation plugin(s) are active\n' "$active"
    return 0
}

cis_svc_mariadb_bind_address() {
    local value networking
    cis_svc_mariadb_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@bind_address;"); then
        printf '%s\n' "$value"
        return 2
    fi
    case $value in
        127.0.0.1|::1|localhost)
            printf 'bind_address %s\n' "$value"
            return 0
            ;;
        '')
            if ! networking=$(cis_db_scalar "SELECT @@skip_networking;"); then
                printf '%s\n' "$networking"
                return 2
            fi
            if cis_db_flag_on "$networking"; then
                printf 'networking is disabled\n'
                return 0
            fi
            printf 'bind_address is not set, so MariaDB listens on every address\n'
            return 1
            ;;
    esac
    printf 'bind_address is %s (expected a loopback address)\n' "$value"
    return 1
}

cis_svc_mariadb_remote_connections() {
    local value networking
    cis_svc_mariadb_query_gate || return $?
    if ! networking=$(cis_db_scalar "SELECT @@skip_networking;"); then
        printf '%s\n' "$networking"
        return 2
    fi
    if cis_db_flag_on "$networking"; then
        printf 'networking is disabled\n'
        return 0
    fi
    if ! value=$(cis_db_scalar "SELECT @@bind_address;"); then
        printf '%s\n' "$value"
        return 2
    fi
    case $value in
        127.0.0.1|::1|localhost)
            printf 'remote connections are restricted to bind_address %s\n' "$value"
            return 0
            ;;
    esac
    printf 'remote connections are accepted on %s\n' "${value:-every address}"
    return 1
}

cis_svc_mariadb_local_infile() {
    local value
    cis_svc_mariadb_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@local_infile;"); then
        printf '%s\n' "$value"
        return 2
    fi
    if cis_db_flag_on "$value"; then
        printf 'local_infile is enabled\n'
        return 1
    fi
    printf 'local_infile is disabled\n'
    return 0
}

cis_svc_mariadb_symbolic_links() {
    local value
    cis_svc_mariadb_gate || return $?
    value=$(cis_db_config_option symbolic-links) || value=
    if [[ -z $value ]]; then
        printf 'symbolic links are not enabled in the configuration\n'
        return 0
    fi
    if cis_db_flag_on "$value"; then
        printf 'symbolic-links is %s\n' "$value"
        return 1
    fi
    printf 'symbolic-links is disabled\n'
    return 0
}

cis_svc_mariadb_secure_file_priv() {
    local value
    cis_svc_mariadb_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@secure_file_priv;"); then
        printf '%s\n' "$value"
        return 2
    fi
    if [[ -n $value ]]; then
        printf 'secure_file_priv is %s\n' "$value"
        return 0
    fi
    printf 'secure_file_priv is empty, so file import and export are unrestricted\n'
    return 1
}

cis_svc_mariadb_anonymous_privileges() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.db WHERE User = '' AND (Select_priv = 'Y' OR Insert_priv = 'Y' OR Update_priv = 'Y' OR Delete_priv = 'Y' OR Create_priv = 'Y' OR Drop_priv = 'Y' OR Alter_priv = 'Y' OR Grant_priv = 'Y');" \
        'anonymous database privilege grant(s) remain'
}

cis_svc_mariadb_excessive_privileges() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mariadb_system_accounts)) AND Insert_priv = 'Y' AND Update_priv = 'Y' AND Delete_priv = 'Y' AND Create_priv = 'Y' AND Drop_priv = 'Y';" \
        'account(s) hold broad global write privileges'
}

cis_svc_mariadb_process_privilege() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mariadb_system_accounts)) AND Process_priv = 'Y';" \
        'non-administrative account(s) hold the PROCESS privilege'
}

cis_svc_mariadb_file_privilege() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mariadb_system_accounts)) AND File_priv = 'Y';" \
        'non-administrative account(s) hold the FILE privilege'
}

cis_svc_mariadb_grant_option() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mariadb_system_accounts)) AND Grant_priv = 'Y';" \
        'non-administrative account(s) hold GRANT OPTION'
}

cis_svc_mariadb_admin_privileges() {
    cis_svc_mariadb_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mariadb_system_accounts)) AND Super_priv = 'Y';" \
        'non-administrative account(s) hold SUPER privileges'
}

cis_svc_mariadb_config_files() {
    cis_svc_mariadb_gate || return $?
    cis_tree_access /etc/mysql 10
}

cis_svc_mariadb_data_directory() {
    local dir info mode owner group problems=()
    cis_svc_mariadb_query_gate || return $?
    if ! dir=$(cis_db_scalar "SELECT @@datadir;"); then
        printf '%s\n' "$dir"
        return 2
    fi
    [[ -n $dir ]] || {
        printf 'the data directory could not be determined\n'
        return 2
    }
    if ! info=$(stat -L -c '%a %U %G' -- "$dir" 2>/dev/null); then
        printf '%s cannot be inspected\n' "$dir"
        return 2
    fi
    read -r mode owner group <<< "$info"
    [[ $owner == mysql ]] || problems+=("$dir is owned by $owner (expected mysql)")
    [[ $group == mysql ]] || problems+=("$dir belongs to group $group (expected mysql)")
    if (( (8#$mode & 8#022) != 0 )); then
        problems+=("$dir has mode $mode")
    fi
    if ((${#problems[@]})); then
        printf '%s\n' "${problems[@]}"
        return 1
    fi
    printf '%s is owned by mysql and not writable by group or other users\n' "$dir"
    return 0
}

cis_svc_mariadb_logs() {
    cis_svc_mariadb_gate || return $?
    cis_logs_protected /var/log/mysql '*.log'
}

# ---------------------------------------------------------------------------
# Medium priority.

cis_svc_mariadb_sql_mode() {
    local value
    cis_svc_mariadb_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@sql_mode;"); then
        printf '%s\n' "$value"
        return 2
    fi
    if [[ ",$value," == *',STRICT_TRANS_TABLES,'* || ",$value," == *',STRICT_ALL_TABLES,'* ]]; then
        printf 'sql_mode includes a strict mode\n'
        return 0
    fi
    printf 'sql_mode is %s (a strict mode is expected)\n' "${value:-empty}"
    return 1
}

cis_svc_mariadb_error_log() {
    local value
    cis_svc_mariadb_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@log_error;"); then
        printf '%s\n' "$value"
        return 2
    fi
    if [[ -n $value && $value != /dev/null ]]; then
        printf 'error logging goes to %s\n' "$value"
        return 0
    fi
    printf 'error logging is not configured\n'
    return 1
}

cis_svc_mariadb_audit_logging() {
    local available active
    cis_svc_mariadb_query_gate || return $?
    if ! available=$(cis_db_scalar "SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'SERVER_AUDIT';"); then
        printf '%s\n' "$available"
        return 2
    fi
    if [[ ${available:-0} == 0 ]]; then
        printf 'no audit logging plugin is available in this MariaDB build\n'
        return 3
    fi
    if ! active=$(cis_db_scalar "SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'SERVER_AUDIT' AND PLUGIN_STATUS = 'ACTIVE';"); then
        printf '%s\n' "$active"
        return 2
    fi
    if [[ ${active:-0} == 0 ]]; then
        printf 'the SERVER_AUDIT plugin is available but not active\n'
        return 1
    fi
    printf 'the SERVER_AUDIT plugin is active\n'
    return 0
}

cis_svc_mariadb_warning_logging() {
    local value
    cis_svc_mariadb_query_gate || return $?
    if ! value=$(cis_db_variable log_warnings); then
        printf 'the server does not expose a log_warnings setting\n'
        return 3
    fi
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value > 0)); then
        printf 'log_warnings %s\n' "$value"
        return 0
    fi
    printf 'log_warnings is %s (warnings must be logged)\n' "${value:-unset}"
    return 1
}

cis_svc_mariadb_binary_log() {
    local enabled format
    cis_svc_mariadb_query_gate || return $?
    if ! enabled=$(cis_db_scalar "SELECT @@log_bin;"); then
        printf '%s\n' "$enabled"
        return 2
    fi
    if ! format=$(cis_db_scalar "SELECT @@binlog_format;"); then
        printf '%s\n' "$format"
        return 2
    fi
    printf 'log_bin=%s binlog_format=%s; review whether binary logging is required\n' \
        "$enabled" "${format:-unset}"
    return 0
}

cis_svc_mariadb_encryption() {
    local available active
    cis_svc_mariadb_query_gate || return $?
    if ! available=$(cis_db_scalar "SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'file_key_management';"); then
        printf '%s\n' "$available"
        return 2
    fi
    if [[ ${available:-0} == 0 ]]; then
        printf 'no data-at-rest encryption plugin is available in this MariaDB build\n'
        return 3
    fi
    if ! active=$(cis_db_scalar "SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'file_key_management' AND PLUGIN_STATUS = 'ACTIVE';"); then
        printf '%s\n' "$active"
        return 2
    fi
    if [[ ${active:-0} == 0 ]]; then
        printf 'the file_key_management plugin is available but not active\n'
        return 1
    fi
    printf 'the file_key_management plugin is active\n'
    return 0
}

cis_svc_mariadb_tls_versions() {
    local value
    cis_svc_mariadb_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@tls_version;"); then
        printf '%s\n' "$value"
        return 2
    fi
    if [[ ",$value," == *',TLSv1,'* || ",$value," == *',TLSv1.1,'* ]]; then
        printf 'tls_version is %s (TLSv1 and TLSv1.1 are obsolete)\n' "$value"
        return 1
    fi
    printf 'tls_version %s\n' "$value"
    return 0
}

cis_svc_mariadb_unused_accounts() {
    local rows count
    cis_svc_mariadb_query_gate || return $?
    if ! rows=$(cis_db_rows "SELECT CONCAT(User, '@', Host) FROM mysql.user WHERE User NOT IN ($(cis_svc_mariadb_system_accounts)) ORDER BY 1;"); then
        printf '%s\n' "$rows"
        return 2
    fi
    if [[ -z $rows ]]; then
        printf 'no application accounts remain to review\n'
        return 0
    fi
    count=$(grep -c . <<< "$rows")
    printf '%s account(s) need a review for use and lock state: %s\n' \
        "$count" "$(cis_preview <<< "$rows")"
    return 0
}

cis_svc_mariadb_password_policy() {
    local value
    cis_svc_mariadb_query_gate || return $?
    if ! value=$(cis_db_variable default_password_lifetime); then
        printf 'the server does not expose a default password lifetime\n'
        return 3
    fi
    printf 'default_password_lifetime=%s; review it against the account policy\n' "$value"
    return 0
}

cis_svc_mariadb_auth_plugins() {
    local rows
    cis_svc_mariadb_query_gate || return $?
    if ! rows=$(cis_db_rows "SELECT CONCAT(plugin, ': ', COUNT(*)) FROM mysql.user GROUP BY plugin ORDER BY plugin;"); then
        printf '%s\n' "$rows"
        return 2
    fi
    printf 'authentication plugins in use: %s\n' "$(cis_preview <<< "$rows")"
    return 0
}

# ---------------------------------------------------------------------------
# High priority.

cis_service_register high 'MariaDB' 'Anonymous accounts removed' \
    cis_svc_mariadb_anonymous_accounts
cis_service_register high 'MariaDB' 'Test database removed' \
    cis_svc_mariadb_test_database
cis_service_register high 'MariaDB' 'Remote root access disabled' \
    cis_svc_mariadb_remote_root
cis_service_register high 'MariaDB' 'Root account authentication secured' \
    cis_svc_mariadb_root_authentication
cis_service_register high 'MariaDB' 'Empty-password accounts removed' \
    cis_svc_mariadb_empty_passwords
cis_service_register high 'MariaDB' 'Unnecessary database accounts removed' \
    cis_svc_mariadb_accounts
cis_service_register high 'MariaDB' 'Password validation configured' \
    cis_svc_mariadb_password_validation
cis_service_register high 'MariaDB' 'Bound to appropriate interfaces' \
    cis_svc_mariadb_bind_address
cis_service_register high 'MariaDB' 'Remote connections restricted' \
    cis_svc_mariadb_remote_connections
cis_service_register high 'MariaDB' 'local_infile disabled' \
    cis_svc_mariadb_local_infile
cis_service_register high 'MariaDB' 'Symbolic links disabled where supported' \
    cis_svc_mariadb_symbolic_links
cis_service_register high 'MariaDB' 'Secure file import and export directory configured' \
    cis_svc_mariadb_secure_file_priv
cis_service_register high 'MariaDB' 'Anonymous database privileges removed' \
    cis_svc_mariadb_anonymous_privileges
cis_service_register high 'MariaDB' 'Excessive global privileges removed' \
    cis_svc_mariadb_excessive_privileges
cis_service_register high 'MariaDB' 'PROCESS privilege restricted' \
    cis_svc_mariadb_process_privilege
cis_service_register high 'MariaDB' 'FILE privilege restricted' \
    cis_svc_mariadb_file_privilege
cis_service_register high 'MariaDB' 'GRANT OPTION restricted' \
    cis_svc_mariadb_grant_option
cis_service_register high 'MariaDB' 'Administrative privileges restricted' \
    cis_svc_mariadb_admin_privileges
cis_service_register high 'MariaDB' 'Configuration files owned by root and not group or world writable' \
    cis_svc_mariadb_config_files
cis_service_register high 'MariaDB' 'Data directory owned by mysql with restricted permissions' \
    cis_svc_mariadb_data_directory
cis_service_register high 'MariaDB' 'Database logs protected' \
    cis_svc_mariadb_logs

# ---------------------------------------------------------------------------
# Medium priority.

cis_service_register medium 'MariaDB' 'Strict SQL mode configured' \
    cis_svc_mariadb_sql_mode
cis_service_register medium 'MariaDB' 'Error logging enabled' \
    cis_svc_mariadb_error_log
cis_service_register medium 'MariaDB' 'Audit logging enabled where supported' \
    cis_svc_mariadb_audit_logging
cis_service_register medium 'MariaDB' 'Warning logging configured' \
    cis_svc_mariadb_warning_logging
cis_service_register medium 'MariaDB' 'Binary log configuration reviewed' \
    cis_svc_mariadb_binary_log
cis_service_register medium 'MariaDB' 'Data-at-rest encryption enabled where supported and required' \
    cis_svc_mariadb_encryption
cis_service_register medium 'MariaDB' 'TLS versions restricted' \
    cis_svc_mariadb_tls_versions
cis_service_register medium 'MariaDB' 'Unused accounts locked or removed' \
    cis_svc_mariadb_unused_accounts
cis_service_register medium 'MariaDB' 'Password expiration and account policies reviewed' \
    cis_svc_mariadb_password_policy
cis_service_register medium 'MariaDB' 'Database authentication plugins reviewed' \
    cis_svc_mariadb_auth_plugins
