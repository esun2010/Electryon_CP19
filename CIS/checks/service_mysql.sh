#!/usr/bin/env bash
# Service CIS checks: Oracle MySQL configuration (high and medium priority).
# Database catalog checks read the server over the local socket as root and
# never change an account, a grant or a setting.
# shellcheck shell=bash

cis_svc_mysql_gate() {
    cis_db_present mysql 'MySQL'
}

cis_svc_mysql_query_gate() {
    cis_svc_mysql_gate || return $?
    cis_db_running || {
        printf 'MySQL is not running\n'
        return 3
    }
    return 0
}

# Accounts that belong to the server itself rather than application logins.
cis_svc_mysql_system_accounts() {
    printf "'root','mysql.sys','mysql.session','mysql.infoschema','debian-sys-maint'"
}

# ---------------------------------------------------------------------------
# High priority.

cis_svc_mysql_anonymous_accounts() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User = '';" \
        'anonymous account(s) remain'
}

cis_svc_mysql_test_database() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'test';" \
        'test database(s) remain'
}

cis_svc_mysql_remote_root() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User = 'root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');" \
        'remote root login(s) are allowed'
}

cis_svc_mysql_empty_passwords() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE (authentication_string = '' OR authentication_string IS NULL) AND plugin NOT IN ('auth_socket');" \
        'account(s) with an empty password'
}

cis_svc_mysql_password_validation() {
    local active variable
    cis_svc_mysql_query_gate || return $?
    if ! active=$(cis_db_scalar "SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME LIKE 'validate_password%' AND PLUGIN_STATUS = 'ACTIVE';"); then
        printf '%s\n' "$active"
        return 2
    fi
    if [[ ${active:-0} != 0 ]]; then
        printf 'the validate_password component is active\n'
        return 0
    fi
    if variable=$(cis_db_variable validate_password.policy); then
        printf 'validate_password.policy=%s\n' "$variable"
        return 0
    fi
    printf 'the validate_password component is not installed\n'
    return 1
}

cis_svc_mysql_accounts() {
    local rows count
    cis_svc_mysql_query_gate || return $?
    if ! rows=$(cis_db_rows "SELECT CONCAT(User, '@', Host) FROM mysql.user WHERE User NOT IN ($(cis_svc_mysql_system_accounts)) ORDER BY 1;"); then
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

cis_svc_mysql_bind_address() {
    local value networking
    cis_svc_mysql_query_gate || return $?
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
            printf 'bind_address is not set, so MySQL listens on every address\n'
            return 1
            ;;
    esac
    printf 'bind_address is %s (expected a loopback address)\n' "$value"
    return 1
}

cis_svc_mysql_local_infile() {
    local value
    cis_svc_mysql_query_gate || return $?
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

cis_svc_mysql_secure_file_priv() {
    local value
    cis_svc_mysql_query_gate || return $?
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

cis_svc_mysql_symbolic_links() {
    local value
    cis_svc_mysql_gate || return $?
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

cis_svc_mysql_tls() {
    local value bind
    cis_svc_mysql_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@require_secure_transport;"); then
        printf '%s\n' "$value"
        return 2
    fi
    if cis_db_flag_on "$value"; then
        printf 'require_secure_transport is enabled\n'
        return 0
    fi
    if ! bind=$(cis_db_scalar "SELECT @@bind_address;"); then
        printf '%s\n' "$bind"
        return 2
    fi
    case $bind in
        127.0.0.1|::1|localhost)
            printf 'secure transport is not required, but MySQL only listens on %s\n' "$bind"
            return 0
            ;;
    esac
    printf 'secure transport is not required for remote connections\n'
    return 1
}

cis_svc_mysql_excessive_privileges() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mysql_system_accounts)) AND Insert_priv = 'Y' AND Update_priv = 'Y' AND Delete_priv = 'Y' AND Create_priv = 'Y' AND Drop_priv = 'Y';" \
        'account(s) hold broad global write privileges'
}

cis_svc_mysql_file_privilege() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mysql_system_accounts)) AND File_priv = 'Y';" \
        'non-administrative account(s) hold the FILE privilege'
}

cis_svc_mysql_process_privilege() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mysql_system_accounts)) AND Process_priv = 'Y';" \
        'non-administrative account(s) hold the PROCESS privilege'
}

cis_svc_mysql_admin_privileges() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mysql_system_accounts)) AND Super_priv = 'Y';" \
        'non-administrative account(s) hold SUPER or equivalent privileges'
}

cis_svc_mysql_grant_option() {
    cis_svc_mysql_query_gate || return $?
    cis_db_zero_count "SELECT COUNT(*) FROM mysql.user WHERE User NOT IN ($(cis_svc_mysql_system_accounts)) AND Grant_priv = 'Y';" \
        'non-administrative account(s) hold GRANT OPTION'
}

cis_svc_mysql_config_files() {
    cis_svc_mysql_gate || return $?
    cis_tree_access /etc/mysql 10
}

cis_svc_mysql_data_directory() {
    local dir info mode owner group problems=()
    cis_svc_mysql_query_gate || return $?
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

cis_svc_mysql_logs() {
    cis_svc_mysql_gate || return $?
    cis_logs_protected /var/log/mysql '*.log'
}

# ---------------------------------------------------------------------------
# Medium priority.

cis_svc_mysql_error_log() {
    local value
    cis_svc_mysql_query_gate || return $?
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

cis_svc_mysql_general_log() {
    local value
    cis_svc_mysql_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@general_log;"); then
        printf '%s\n' "$value"
        return 2
    fi
    printf 'general_log=%s; review whether full query logging is required\n' "$value"
    return 0
}

cis_svc_mysql_audit_logging() {
    local available active
    cis_svc_mysql_query_gate || return $?
    if ! available=$(cis_db_scalar "SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'audit_log';"); then
        printf '%s\n' "$available"
        return 2
    fi
    if [[ ${available:-0} == 0 ]]; then
        printf 'no audit logging plugin is available in this MySQL build\n'
        return 3
    fi
    if ! active=$(cis_db_scalar "SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'audit_log' AND PLUGIN_STATUS = 'ACTIVE';"); then
        printf '%s\n' "$active"
        return 2
    fi
    if [[ ${active:-0} == 0 ]]; then
        printf 'the audit_log plugin is available but not active\n'
        return 1
    fi
    printf 'the audit_log plugin is active\n'
    return 0
}

cis_svc_mysql_binary_log() {
    local enabled format
    cis_svc_mysql_query_gate || return $?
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

cis_svc_mysql_log_permissions() {
    cis_svc_mysql_gate || return $?
    cis_logs_protected /var/log/mysql '*.log'
}

cis_svc_mysql_sql_mode() {
    local value
    cis_svc_mysql_query_gate || return $?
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

cis_svc_mysql_connection_limits() {
    local value
    cis_svc_mysql_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@max_connections;"); then
        printf '%s\n' "$value"
        return 2
    fi
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value > 0)); then
        printf 'max_connections=%s; review it against the server capacity\n' "$value"
        return 0
    fi
    printf 'max_connections is %s\n' "${value:-unset}"
    return 1
}

cis_svc_mysql_connection_timeout() {
    local value
    cis_svc_mysql_query_gate || return $?
    if ! value=$(cis_db_scalar "SELECT @@wait_timeout;"); then
        printf '%s\n' "$value"
        return 2
    fi
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value >= 1 && 10#$value <= 600)); then
        printf 'wait_timeout=%s\n' "$value"
        return 0
    fi
    printf 'wait_timeout is %s (expected 600 seconds or less)\n' "${value:-unset}"
    return 1
}

cis_svc_mysql_unnecessary_plugins() {
    local rows
    cis_svc_mysql_query_gate || return $?
    if ! rows=$(cis_db_rows "SELECT PLUGIN_NAME FROM information_schema.PLUGINS WHERE PLUGIN_STATUS = 'ACTIVE' AND PLUGIN_NAME IN ('federated', 'archive');"); then
        printf '%s\n' "$rows"
        return 2
    fi
    if [[ -n $rows ]]; then
        printf 'unnecessary plugins are active: %s\n' "$(cis_preview <<< "$rows")"
        return 1
    fi
    printf 'no unnecessary plugin is active\n'
    return 0
}

# ---------------------------------------------------------------------------
# High priority.

cis_service_register high 'MySQL' 'Anonymous accounts removed' \
    cis_svc_mysql_anonymous_accounts
cis_service_register high 'MySQL' 'Test database removed' \
    cis_svc_mysql_test_database
cis_service_register high 'MySQL' 'Remote root access disabled' \
    cis_svc_mysql_remote_root
cis_service_register high 'MySQL' 'Empty-password accounts removed' \
    cis_svc_mysql_empty_passwords
cis_service_register high 'MySQL' 'Password validation configured' \
    cis_svc_mysql_password_validation
cis_service_register high 'MySQL' 'Unnecessary accounts removed' \
    cis_svc_mysql_accounts
cis_service_register high 'MySQL' 'Bound to appropriate interfaces' \
    cis_svc_mysql_bind_address
cis_service_register high 'MySQL' 'local_infile disabled' \
    cis_svc_mysql_local_infile
cis_service_register high 'MySQL' 'secure_file_priv configured' \
    cis_svc_mysql_secure_file_priv
cis_service_register high 'MySQL' 'Symbolic link support disabled' \
    cis_svc_mysql_symbolic_links
cis_service_register high 'MySQL' 'TLS required for remote connections' \
    cis_svc_mysql_tls
cis_service_register high 'MySQL' 'Excessive global privileges removed' \
    cis_svc_mysql_excessive_privileges
cis_service_register high 'MySQL' 'FILE privilege restricted' \
    cis_svc_mysql_file_privilege
cis_service_register high 'MySQL' 'PROCESS privilege restricted' \
    cis_svc_mysql_process_privilege
cis_service_register high 'MySQL' 'SUPER or equivalent administrative privileges restricted' \
    cis_svc_mysql_admin_privileges
cis_service_register high 'MySQL' 'GRANT OPTION restricted' \
    cis_svc_mysql_grant_option
cis_service_register high 'MySQL' 'Configuration files owned by root' \
    cis_svc_mysql_config_files
cis_service_register high 'MySQL' 'Data directory owned by mysql with restricted permissions' \
    cis_svc_mysql_data_directory
cis_service_register high 'MySQL' 'Log files protected' \
    cis_svc_mysql_logs

# ---------------------------------------------------------------------------
# Medium priority.

cis_service_register medium 'MySQL' 'Error logging enabled' \
    cis_svc_mysql_error_log
cis_service_register medium 'MySQL' 'General query logging evaluated' \
    cis_svc_mysql_general_log
cis_service_register medium 'MySQL' 'Audit logging enabled where supported' \
    cis_svc_mysql_audit_logging
cis_service_register medium 'MySQL' 'Binary logging configured appropriately' \
    cis_svc_mysql_binary_log
cis_service_register medium 'MySQL' 'Log file permissions restricted' \
    cis_svc_mysql_log_permissions
cis_service_register medium 'MySQL' 'Strict SQL mode configured' \
    cis_svc_mysql_sql_mode
cis_service_register medium 'MySQL' 'Secure transport required where applicable' \
    cis_svc_mysql_tls
cis_service_register medium 'MySQL' 'Connection limits configured' \
    cis_svc_mysql_connection_limits
cis_service_register medium 'MySQL' 'Connection timeout configured' \
    cis_svc_mysql_connection_timeout
cis_service_register medium 'MySQL' 'Unnecessary plugins disabled' \
    cis_svc_mysql_unnecessary_plugins
