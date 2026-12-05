#!/usr/bin/env bash
# Service CIS checks: Nginx configuration (high and medium priority).
# The checks read the merged configuration through "nginx -T" when the binary
# can evaluate it, and otherwise expand the include directives themselves.
# shellcheck shell=bash

cis_nginx_gate() {
    cis_service_present 'Nginx' nginx nginx /etc/nginx/nginx.conf
}

cis_nginx_config() {
    local binary output
    binary=$(command -v nginx 2>/dev/null) || binary=/usr/sbin/nginx
    if [[ -x $binary ]]; then
        output=$(cis_run "$binary" -T 2>/dev/null) || output=
        if [[ -n $output ]]; then
            printf '%s\n' "$output"
            return 0
        fi
    fi
    [[ -f /etc/nginx/nginx.conf ]] || {
        printf 'no Nginx configuration is present\n' >&2
        return 2
    }
    cis_conf_expand /etc/nginx/nginx.conf
}

cis_nginx_value() {
    local directive=$1 config
    config=$(cis_nginx_config) || return $?
    cis_config_directive "$directive" <<< "$config"
}

# A time value such as 10s, 1m or 60, in seconds.
cis_nginx_seconds() {
    local value=$1 number unit
    value=${value,,}
    number=${value%[smhd]}
    unit=${value#"$number"}
    [[ $number =~ ^[0-9]+$ ]] || return 1
    case $unit in
        '') printf '%s\n' "$number" ;;
        s) printf '%s\n' "$number" ;;
        m) printf '%s\n' "$((10#$number * 60))" ;;
        h) printf '%s\n' "$((10#$number * 3600))" ;;
        d) printf '%s\n' "$((10#$number * 86400))" ;;
        *) return 1 ;;
    esac
}

# A size value such as 1m or 512k, in bytes.
cis_nginx_bytes() {
    local value=$1 number unit
    value=${value,,}
    number=${value%[kmg]}
    unit=${value#"$number"}
    [[ $number =~ ^[0-9]+$ ]] || return 1
    case $unit in
        '') printf '%s\n' "$number" ;;
        k) printf '%s\n' "$((10#$number * 1024))" ;;
        m) printf '%s\n' "$((10#$number * 1024 * 1024))" ;;
        g) printf '%s\n' "$((10#$number * 1024 * 1024 * 1024))" ;;
        *) return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# High priority.

cis_svc_nginx_server_tokens() {
    local value
    cis_nginx_gate || return $?
    value=$(cis_nginx_value server_tokens) || value=
    if [[ ${value,,} == off ]]; then
        printf 'server_tokens off\n'
        return 0
    fi
    printf 'server_tokens is %s (expected off)\n' "${value:-unset, so version disclosure is on}"
    return 1
}

cis_svc_nginx_autoindex() {
    local config offenders
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    offenders=$(cis_config_values autoindex <<< "$config" | grep -vix 'off' || true)
    if [[ -n $offenders ]]; then
        printf 'autoindex is enabled: %s\n' "$(cis_preview <<< "$offenders")"
        return 1
    fi
    printf 'directory listing is disabled everywhere\n'
    return 0
}

cis_svc_nginx_modules() {
    local config loaded version compiled
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    loaded=$(awk 'tolower($1) == "load_module" { print tolower($0) }' <<< "$config" |
        grep -E 'http_(dav|flv|mp4|xslt)|http_v2_module' || true)
    if [[ -n $loaded ]]; then
        printf 'unnecessary modules are loaded: %s\n' "$(cis_preview <<< "$loaded")"
        return 1
    fi
    version=$(cis_run nginx -V 2>&1) || version=
    compiled=$(grep -oE '\-\-with-http_(dav|flv|mp4|xslt)_module' <<< "$version" |
        sort -u | tr '\n' ' ' | sed 's/[[:space:]]*$//')
    if [[ -n $compiled ]]; then
        printf 'no unnecessary module is loaded; the binary also compiles %s\n' "$compiled"
        return 0
    fi
    printf 'no unnecessary Nginx module is loaded\n'
    return 0
}

cis_svc_nginx_default_server() {
    local config count
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    count=$(grep -c -i 'default_server' <<< "$config" || true)
    printf '%s default_server listen directive(s) are configured; review them against the intended sites\n' \
        "${count:-0}"
    return 0
}

cis_svc_nginx_hidden_files() {
    local config
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    if awk '
        { low = tolower($0) }
        low ~ /location[[:space:]]*~[*]?[[:space:]]*\/\\\./ { inblock = 1; body = low; next }
        inblock { body = body " " low }
        inblock && low ~ /}/ {
            if (body ~ /deny[[:space:]]+all/) found = 1
            inblock = 0
        }
        END { exit !found }
    ' <<< "$config"; then
        printf 'a location block denies access to hidden files\n'
        return 0
    fi
    printf 'no location block denies access to hidden files\n'
    return 1
}

cis_svc_nginx_methods() {
    local config
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    if grep -Eqi '^[[:space:]]*limit_except[[:space:]]' <<< "$config"; then
        printf 'request methods are restricted with limit_except\n'
        return 0
    fi
    if grep -Eqi 'request_method' <<< "$config"; then
        printf 'request methods are filtered in the configuration\n'
        return 0
    fi
    printf 'no limit_except block restricts the accepted HTTP methods\n'
    return 1
}

cis_svc_nginx_config_files() {
    cis_nginx_gate || return $?
    cis_tree_access /etc/nginx 10
}

cis_svc_nginx_document_root() {
    local config values path checked=0 bad=0
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    values=$(cis_config_values root <<< "$config" | sort -u)
    [[ -n $values ]] || {
        printf 'no root directive is configured\n'
        return 0
    }
    while IFS= read -r path; do
        [[ -n $path ]] || continue
        [[ $path == '$'* || $path == /dev/* ]] && continue
        [[ -d $path ]] || continue
        checked=$((checked + 1))
        if ! cis_dir_access "$path" 0022 root >/dev/null; then
            printf '%s\n' "$(cis_dir_access "$path" 0022 root)"
            bad=1
        fi
    done <<< "$values"
    ((bad == 0)) || return 1
    if ((checked == 0)); then
        printf 'no existing document root directory could be inspected\n'
        return 3
    fi
    printf '%s document root(s) are root-owned and not writable by group or other users\n' "$checked"
    return 0
}

cis_svc_nginx_logs() {
    cis_nginx_gate || return $?
    cis_logs_protected /var/log/nginx '*.log'
}

cis_svc_nginx_worker_user() {
    local value account
    cis_nginx_gate || return $?
    value=$(cis_nginx_value user) || value=
    value=${value%%;*}
    value=${value%% *}
    if [[ -n $value && $value == root ]]; then
        printf 'the user directive runs workers as root\n'
        return 1
    fi
    if [[ -n $value ]]; then
        printf 'Nginx workers run as %s\n' "$value"
        return 0
    fi
    if account=$(cis_service_account nginx); then
        if [[ $account == root ]]; then
            printf 'Nginx worker processes run as %s\n' "$account"
            return 1
        fi
        printf 'Nginx worker processes run as %s\n' "$account"
        return 0
    fi
    printf 'no user directive is set, so the compiled-in non-root default applies\n'
    return 0
}

cis_svc_nginx_sensitive_locations() {
    local config
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    if grep -Eqi 'location[^{;]*(\\\.(git|svn|htaccess|htpasswd|env))' <<< "$config"; then
        printf 'sensitive dot files have their own location rules\n'
        return 0
    fi
    if grep -Eqi 'location[[:space:]]*~[*]?[[:space:]]*/\\\.' <<< "$config"; then
        printf 'sensitive dot files are covered by the hidden file location rule\n'
        return 0
    fi
    printf 'no location block restricts sensitive dot files\n'
    return 1
}

cis_svc_nginx_directory_access() {
    local config
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    if grep -Eq '^[[:space:]]*(root|alias)[[:space:]]+/[[:space:]]*;' <<< "$config"; then
        printf 'the document root is set to the filesystem root\n'
        return 1
    fi
    if cis_config_values autoindex <<< "$config" | grep -qix 'on'; then
        printf 'directory listing is enabled, which exposes directory contents\n'
        return 1
    fi
    printf 'no document root or directory listing exposes the filesystem\n'
    return 0
}

cis_svc_nginx_hidden_denied() {
    local config body
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    body=$(awk '{ low = tolower($0) }
        low ~ /location[[:space:]]*~[*]?[[:space:]]*\/\\\./ { inblock = 1; block = low }
        inblock { block = block " " low }
        inblock && low ~ /}/ { print block; inblock = 0 }' <<< "$config")
    if [[ -z $body ]]; then
        printf 'no location block matches hidden files, so they follow the site configuration\n'
        return 0
    fi
    if grep -q 'deny all' <<< "$body"; then
        printf 'hidden files are denied by the matching location block\n'
        return 0
    fi
    printf 'the hidden file location block does not deny access\n'
    return 1
}

# ---------------------------------------------------------------------------
# Medium priority.

cis_svc_nginx_header_timeout() {
    local value seconds
    cis_nginx_gate || return $?
    value=$(cis_nginx_value client_header_timeout) || value=
    if [[ -z $value ]]; then
        printf 'client_header_timeout is not configured (the default 60 seconds applies)\n'
        return 1
    fi
    if seconds=$(cis_nginx_seconds "$value") && ((seconds <= 60)); then
        printf 'client_header_timeout %s\n' "$value"
        return 0
    fi
    printf 'client_header_timeout is %s (expected 60 seconds or less)\n' "$value"
    return 1
}

cis_svc_nginx_body_timeout() {
    local value seconds
    cis_nginx_gate || return $?
    value=$(cis_nginx_value client_body_timeout) || value=
    if [[ -z $value ]]; then
        printf 'client_body_timeout is not configured (the default 60 seconds applies)\n'
        return 1
    fi
    if seconds=$(cis_nginx_seconds "$value") && ((seconds <= 60)); then
        printf 'client_body_timeout %s\n' "$value"
        return 0
    fi
    printf 'client_body_timeout is %s (expected 60 seconds or less)\n' "$value"
    return 1
}

cis_svc_nginx_body_size() {
    local value bytes
    cis_nginx_gate || return $?
    value=$(cis_nginx_value client_max_body_size) || value=
    if [[ -z $value ]]; then
        printf 'client_max_body_size is not configured (the default 1m applies)\n'
        return 1
    fi
    if bytes=$(cis_nginx_bytes "$value") && ((bytes > 0 && bytes <= 1048576)); then
        printf 'client_max_body_size %s\n' "$value"
        return 0
    fi
    printf 'client_max_body_size is %s (expected 1m or less)\n' "$value"
    return 1
}

cis_svc_nginx_uri_buffers() {
    local value
    cis_nginx_gate || return $?
    value=$(cis_nginx_value large_client_header_buffers) || value=
    if [[ -n $value ]]; then
        printf 'large_client_header_buffers %s\n' "$value"
        return 0
    fi
    printf 'large_client_header_buffers is not configured (the default applies)\n'
    return 1
}

cis_svc_nginx_connection_limits() {
    local config zones limits
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    zones=$(cis_config_values limit_conn_zone <<< "$config")
    limits=$(cis_config_values limit_conn <<< "$config")
    if [[ -n $zones && -n $limits ]]; then
        printf 'connection limiting is configured: %s\n' "$(cis_preview <<< "$limits")"
        return 0
    fi
    printf 'no limit_conn_zone with a limit_conn rule is configured\n'
    return 1
}

cis_svc_nginx_request_limits() {
    local config zones limits
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    zones=$(cis_config_values limit_req_zone <<< "$config")
    limits=$(cis_config_values limit_req <<< "$config")
    if [[ -n $zones && -n $limits ]]; then
        printf 'request rate limiting is configured: %s\n' "$(cis_preview <<< "$limits")"
        return 0
    fi
    printf 'no limit_req_zone with a limit_req rule is configured\n'
    return 1
}

cis_svc_nginx_access_log() {
    local config values
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    values=$(cis_config_values access_log <<< "$config")
    if [[ -z $values ]] || grep -qix 'off' <<< "$values"; then
        printf 'access logging is disabled\n'
        return 1
    fi
    printf 'access logging is enabled: %s\n' "$(cis_preview <<< "$values")"
    return 0
}

cis_svc_nginx_error_log() {
    local config values
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    values=$(cis_config_values error_log <<< "$config")
    if [[ -z $values ]] || grep -Eq '/dev/null' <<< "$values"; then
        printf 'error logging is disabled\n'
        return 1
    fi
    printf 'error logging is enabled: %s\n' "$(cis_preview <<< "$values")"
    return 0
}

cis_svc_nginx_error_log_level() {
    local config values level
    cis_nginx_gate || return $?
    config=$(cis_nginx_config) || return 2
    values=$(cis_config_values error_log <<< "$config")
    if [[ -z $values ]]; then
        printf 'no error_log directive is set, so the default level error applies\n'
        return 0
    fi
    level=$(awk '{ print $2 }' <<< "$values" | grep -v '^$' | tail -n 1)
    if [[ -z $level ]]; then
        printf 'no explicit error_log level is set, so the default level error applies\n'
        return 0
    fi
    case ${level,,} in
        warn|error|crit|alert|emerg)
            printf 'error_log level %s\n' "$level"
            return 0
            ;;
    esac
    printf 'error_log level is %s (expected warn or more severe)\n' "$level"
    return 1
}

cis_svc_nginx_log_permissions() {
    cis_nginx_gate || return $?
    cis_logs_protected /var/log/nginx '*.log'
}

# ---------------------------------------------------------------------------
# High priority.

cis_service_register high 'Nginx' 'server_tokens disabled' \
    cis_svc_nginx_server_tokens
cis_service_register high 'Nginx' 'autoindex disabled' \
    cis_svc_nginx_autoindex
cis_service_register high 'Nginx' 'Unnecessary Nginx modules disabled' \
    cis_svc_nginx_modules
cis_service_register high 'Nginx' 'Default server configuration reviewed' \
    cis_svc_nginx_default_server
cis_service_register high 'Nginx' 'Hidden files restricted' \
    cis_svc_nginx_hidden_files
cis_service_register high 'Nginx' 'Unnecessary HTTP methods restricted' \
    cis_svc_nginx_methods
cis_service_register high 'Nginx' 'Configuration files owned by root and not group or world writable' \
    cis_svc_nginx_config_files
cis_service_register high 'Nginx' 'Website document root permissions configured securely' \
    cis_svc_nginx_document_root
cis_service_register high 'Nginx' 'Nginx log files protected' \
    cis_svc_nginx_logs
cis_service_register high 'Nginx' 'Nginx worker processes run as a non-root account' \
    cis_svc_nginx_worker_user
cis_service_register high 'Nginx' 'Sensitive locations restricted' \
    cis_svc_nginx_sensitive_locations
cis_service_register high 'Nginx' 'Unnecessary directory access disabled' \
    cis_svc_nginx_directory_access
cis_service_register high 'Nginx' 'Access to hidden files denied' \
    cis_svc_nginx_hidden_denied

# ---------------------------------------------------------------------------
# Medium priority.

cis_service_register medium 'Nginx' 'Client header timeout configured' \
    cis_svc_nginx_header_timeout
cis_service_register medium 'Nginx' 'Client body timeout configured' \
    cis_svc_nginx_body_timeout
cis_service_register medium 'Nginx' 'Maximum client body size configured' \
    cis_svc_nginx_body_size
cis_service_register medium 'Nginx' 'Maximum URI buffer size configured' \
    cis_svc_nginx_uri_buffers
cis_service_register medium 'Nginx' 'Connection limits configured' \
    cis_svc_nginx_connection_limits
cis_service_register medium 'Nginx' 'Request rate limits configured' \
    cis_svc_nginx_request_limits
cis_service_register medium 'Nginx' 'Access logging enabled' \
    cis_svc_nginx_access_log
cis_service_register medium 'Nginx' 'Error logging enabled' \
    cis_svc_nginx_error_log
cis_service_register medium 'Nginx' 'Appropriate error logging level configured' \
    cis_svc_nginx_error_log_level
cis_service_register medium 'Nginx' 'Log file permissions restricted' \
    cis_svc_nginx_log_permissions
