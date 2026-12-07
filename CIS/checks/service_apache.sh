#!/usr/bin/env bash
# Service CIS checks: Apache HTTP Server configuration (high and medium).
# Every check reads the merged configuration, including the conf-enabled,
# mods-enabled and sites-enabled files that apache2.conf includes.
# shellcheck shell=bash

cis_apache_root() {
    local dir
    for dir in /etc/apache2 /etc/httpd; do
        [[ -d $dir ]] && { printf '%s\n' "$dir"; return 0; }
    done
    return 1
}

cis_apache_gate() {
    cis_service_present 'Apache HTTP Server' apache2ctl apache2
}

cis_apache_config() {
    local root file
    root=$(cis_apache_root) || {
        printf 'no Apache configuration directory is present\n' >&2
        return 2
    }
    for file in "$root/apache2.conf" "$root/httpd.conf" "$root/conf/httpd.conf"; do
        if [[ -f $file ]]; then
            cis_conf_expand "$file"
            return 0
        fi
    done
    printf 'no main Apache configuration file was found under %s\n' "$root" >&2
    return 2
}

cis_apache_value() {
    local directive=$1 config
    config=$(cis_apache_config) || return $?
    cis_config_directive "$directive" <<< "$config"
}

# Resolve a value such as ${APACHE_RUN_USER} through /etc/apache2/envvars.
cis_apache_envvar() {
    local name=$1 value
    [[ -f /etc/apache2/envvars ]] || return 1
    value=$(sed -n "s/^[[:space:]]*\(export[[:space:]]\+\)\?$name=//p" \
        /etc/apache2/envvars 2>/dev/null | tail -n 1)
    value=${value#\"}
    value=${value%\"}
    value=${value#\'}
    value=${value%\'}
    [[ -n $value ]] || return 1
    printf '%s\n' "$value"
}

# Resolve ${NAME} and ${NAME:-default} style values from the environment file.
cis_apache_resolve() {
    local value=$1 fallback
    if [[ $value =~ ^\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}$ ]]; then
        fallback=${BASH_REMATCH[3]}
        value=$(cis_apache_envvar "${BASH_REMATCH[1]}") || value=$fallback
    fi
    printf '%s\n' "$value"
}

# ---------------------------------------------------------------------------
# High priority.

cis_svc_apache_server_tokens() {
    local value
    cis_apache_gate || return $?
    value=$(cis_apache_value ServerTokens) || value=
    if [[ ${value,,} == prod ]]; then
        printf 'ServerTokens Prod\n'
        return 0
    fi
    printf 'ServerTokens is %s (expected Prod)\n' "${value:-unset}"
    return 1
}

cis_svc_apache_server_signature() {
    local value
    cis_apache_gate || return $?
    value=$(cis_apache_value ServerSignature) || value=
    if [[ ${value,,} == off ]]; then
        printf 'ServerSignature Off\n'
        return 0
    fi
    printf 'ServerSignature is %s (expected Off)\n' "${value:-unset}"
    return 1
}

cis_svc_apache_directory_listing() {
    local config offenders
    cis_apache_gate || return $?
    config=$(cis_apache_config) || return 2
    # Apache applies Options in order: a bare token list replaces the current
    # value and +Token/-Token add or remove one, so the check grades the last
    # value of every directory block ("Options +Indexes" enables listings just
    # as "Options Indexes" does).
    offenders=$(awk '
        function apply(list,    n, i, parts, token, base, bare) {
            n = split(list, parts, /[[:space:]]+/)
            bare = 0
            for (i = 1; i <= n; i++) {
                token = tolower(parts[i])
                if (token != "" && token !~ /^[+-]/) bare = 1
            }
            if (bare) enabled[depth] = 0
            for (i = 1; i <= n; i++) {
                token = tolower(parts[i])
                base = token
                sub(/^[+-]/, "", base)
                if (base == "all" || base == "indexes") {
                    enabled[depth] = (substr(token, 1, 1) == "-") ? 0 : 1
                }
            }
        }
        {
            line = $0
            sub(/#.*/, "", line)
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "") next
            if (line ~ /^<\//) {
                if (enabled[depth]) {
                    print (context[depth] == "" ? "" : context[depth] " ") last[depth]
                    found = 1
                }
                delete enabled[depth]; delete last[depth]; delete context[depth]
                if (depth > 0) depth--
                next
            }
            if (line ~ /^</) {
                depth++
                context[depth] = line
                next
            }
            if (tolower($1) == "options") {
                sub(/^[^[:space:]]+[[:space:]]*/, "", line)
                apply(line)
                last[depth] = "Options " line
            }
        }
        END {
            if (enabled[depth]) {
                print (context[depth] == "" ? "" : context[depth] " ") last[depth]
                found = 1
            }
            exit(found ? 0 : 1)
        }
    ' <<< "$config")
    if [[ -n $offenders ]]; then
        printf 'directory listing is enabled: %s\n' "$(cis_preview <<< "$offenders")"
        return 1
    fi
    printf 'no Options directive enables directory listings\n'
    return 0
}

cis_svc_apache_trace() {
    local value
    cis_apache_gate || return $?
    value=$(cis_apache_value TraceEnable) || value=
    if [[ ${value,,} == off ]]; then
        printf 'TraceEnable Off\n'
        return 0
    fi
    printf 'TraceEnable is %s (expected Off)\n' "${value:-unset, which enables OPTIONS-driven TRACE}"
    return 1
}

cis_svc_apache_modules() {
    local config risky
    cis_apache_gate || return $?
    config=$(cis_apache_config) || return 2
    risky=$(awk 'tolower($1) == "loadmodule" {
        module = tolower($2)
        if (module ~ /^(autoindex|userdir|cgi|cgid|dav|dav_fs|dav_lock|info)_module$/) print module
    }' <<< "$config" | sort -u)
    if [[ -n $risky ]]; then
        printf 'unnecessary modules are loaded: %s\n' \
            "$(printf '%s' "$risky" | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
        return 1
    fi
    printf 'no autoindex, userdir, cgi, dav or info module is loaded\n'
    return 0
}

cis_svc_apache_welcome_page() {
    local file
    cis_apache_gate || return $?
    for file in /var/www/html/index.html /var/www/html/index.htm; do
        [[ -f $file && -r $file ]] || continue
        if grep -Eqi 'Apache2 (Ubuntu|Debian) Default Page|It works!|Test Page for the Apache' "$file"; then
            printf '%s is the default Apache welcome page\n' "$file"
            return 1
        fi
    done
    printf 'no default Apache welcome page is present\n'
    return 0
}

cis_svc_apache_hidden_files() {
    local config
    cis_apache_gate || return $?
    config=$(cis_apache_config) || return 2
    if awk '
        BEGIN { IGNORECASE = 1 }
        /^[[:space:]]*<FilesMatch[[:space:]]/ { inblock = 1; text = $0; next }
        inblock { text = text " " $0 }
        inblock && /<\/FilesMatch/ {
            if (text ~ /\\\.ht/ && text ~ /Require[[:space:]]+all[[:space:]]+denied/) found = 1
            inblock = 0
        }
        END { exit !found }
    ' <<< "$config"; then
        printf 'hidden .ht files are denied by a FilesMatch block\n'
        return 0
    fi
    if grep -Eqi 'RedirectMatch[[:space:]]+404[[:space:]]+/?' <<< "$config" &&
        grep -Eqi 'RedirectMatch[[:space:]]+404.*\\\.' <<< "$config"; then
        printf 'dot files are redirected to 404\n'
        return 0
    fi
    printf 'no rule denies access to hidden files\n'
    return 1
}

cis_svc_apache_config_files() {
    local root
    cis_apache_gate || return $?
    root=$(cis_apache_root) || { printf 'no Apache configuration directory is present\n'; return 2; }
    cis_tree_access "$root" 10
}

cis_svc_apache_document_root() {
    local root path
    cis_apache_gate || return $?
    root=$(cis_apache_root) || { printf 'no Apache configuration directory is present\n'; return 2; }
    path=$(cis_apache_value DocumentRoot) || path=
    path=${path#\"}
    path=${path%\"}
    [[ -n $path ]] || {
        printf 'DocumentRoot is not configured\n'
        return 1
    }
    path=$(cis_apache_resolve "$path")
    if [[ $path == '${'* ]]; then
        printf 'DocumentRoot uses an unresolved variable: %s\n' "$path"
        return 2
    fi
    cis_dir_access "$path" 0022 root
}

cis_svc_apache_logs() {
    cis_apache_gate || return $?
    cis_logs_protected /var/log/apache2 '*.log'
}

cis_svc_apache_user() {
    local value account
    cis_apache_gate || return $?
    value=$(cis_apache_value User) || value=
    if [[ -n $value ]]; then
        value=$(cis_apache_resolve "$value")
    fi
    if [[ -n $value && $value != root && $value != 0 && $value != '${'* ]]; then
        printf 'Apache runs as %s\n' "$value"
        return 0
    fi
    if ! account=$(cis_service_account apache2 "$value"); then
        printf 'the Apache account could not be determined; Apache is not running\n'
        return 2
    fi
    if [[ $account == root ]]; then
        printf 'Apache worker processes run as %s\n' "$account"
        return 1
    fi
    printf 'Apache worker processes run as %s\n' "$account"
    return 0
}

cis_svc_apache_default_docroot() {
    local config body
    cis_apache_gate || return $?
    config=$(cis_apache_config) || return 2
    body=$(cis_section_body Directory /var/www/ <<< "$config")
    if [[ -z $body ]]; then
        printf 'no <Directory /var/www/> block overrides the default document root\n'
        return 0
    fi
    if grep -Eqi 'Require[[:space:]]+all[[:space:]]+granted' <<< "$body"; then
        printf 'the default document root is granted to every requester\n'
        return 1
    fi
    printf 'the default document root is restricted\n'
    return 0
}

cis_svc_apache_allow_override() {
    local config offenders
    cis_apache_gate || return $?
    config=$(cis_apache_config) || return 2
    offenders=$(awk 'tolower($1) == "allowoverride" && tolower($2) == "all" { print }' <<< "$config")
    if [[ -n $offenders ]]; then
        printf 'directory overrides are allowed: %s\n' "$(cis_preview <<< "$offenders")"
        return 1
    fi
    printf 'AllowOverride is not set to All\n'
    return 0
}

cis_svc_apache_config_dir() {
    local root
    cis_apache_gate || return $?
    root=$(cis_apache_root) || { printf 'no Apache configuration directory is present\n'; return 2; }
    cis_dir_access_modes "$root" '700 740 750 755' root
}

# ---------------------------------------------------------------------------
# Medium priority.

cis_svc_apache_access_log() {
    local config values
    cis_apache_gate || return $?
    config=$(cis_apache_config) || return 2
    values=$(cis_config_values CustomLog <<< "$config")
    [[ -n $values ]] || {
        printf 'no CustomLog directive enables access logging\n'
        return 1
    }
    if grep -Eq '/dev/null([[:space:]]|$)' <<< "$values"; then
        printf 'access logging is disabled for at least one site: %s\n' \
            "$(cis_preview <<< "$values")"
        return 1
    fi
    printf 'access logging is enabled: %s\n' "$(cis_preview <<< "$values")"
    return 0
}

cis_svc_apache_error_log() {
    local value
    cis_apache_gate || return $?
    value=$(cis_apache_value ErrorLog) || value=
    if [[ -n $value && $value != /dev/null ]]; then
        printf 'error logging is enabled: %s\n' "$value"
        return 0
    fi
    printf 'ErrorLog is %s, so error logging is disabled\n' "${value:-unset}"
    return 1
}

cis_svc_apache_log_level() {
    local value
    cis_apache_gate || return $?
    value=$(cis_apache_value LogLevel) || value=
    if [[ -z $value ]]; then
        printf 'LogLevel is not set, so the default level warn applies\n'
        return 0
    fi
    case ${value,,} in
        warn|error|crit|alert|emerg)
            printf 'LogLevel %s\n' "$value"
            return 0
            ;;
    esac
    printf 'LogLevel is %s (expected warn or more severe)\n' "$value"
    return 1
}

cis_svc_apache_timeout() {
    local value
    cis_apache_gate || return $?
    value=$(cis_apache_value Timeout) || value=
    if [[ -z $value ]]; then
        printf 'Timeout is not set, so the default of 60 seconds applies\n'
        return 0
    fi
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value >= 1 && 10#$value <= 60)); then
        printf 'Timeout %s seconds\n' "$value"
        return 0
    fi
    printf 'Timeout is %s (expected 60 seconds or less)\n' "$value"
    return 1
}

cis_svc_apache_keepalive_timeout() {
    local value
    cis_apache_gate || return $?
    value=$(cis_apache_value KeepAliveTimeout) || value=
    if [[ -z $value ]]; then
        printf 'KeepAliveTimeout is not set, so the default of 5 seconds applies\n'
        return 0
    fi
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value >= 1 && 10#$value <= 15)); then
        printf 'KeepAliveTimeout %s seconds\n' "$value"
        return 0
    fi
    printf 'KeepAliveTimeout is %s (expected 15 seconds or less)\n' "$value"
    return 1
}

cis_svc_apache_request_body() {
    local value
    cis_apache_gate || return $?
    value=$(cis_apache_value LimitRequestBody) || value=
    if [[ $value =~ ^[0-9]+$ ]] && ((10#$value > 0)); then
        printf 'LimitRequestBody %s bytes\n' "$value"
        return 0
    fi
    printf 'LimitRequestBody is %s (a positive body size limit is expected)\n' \
        "${value:-unset, which allows unlimited request bodies}"
    return 1
}

cis_svc_apache_methods() {
    local config trace
    cis_apache_gate || return $?
    config=$(cis_apache_config) || return 2
    if grep -Eqi '^[[:space:]]*<Limit(Except)?[[:space:]]' <<< "$config"; then
        printf 'request methods are restricted by Limit or LimitExcept blocks\n'
        return 0
    fi
    trace=$(cis_apache_value TraceEnable) || trace=
    if [[ ${trace,,} == off ]]; then
        printf 'TRACE is disabled with TraceEnable Off\n'
        return 0
    fi
    printf 'no Limit block restricts the accepted HTTP methods\n'
    return 1
}

# ---------------------------------------------------------------------------
# High priority.

cis_service_register high 'Apache HTTP Server' 'ServerTokens configured as Prod' \
    cis_svc_apache_server_tokens
cis_service_register high 'Apache HTTP Server' 'ServerSignature disabled' \
    cis_svc_apache_server_signature
cis_service_register high 'Apache HTTP Server' 'Directory listing disabled' \
    cis_svc_apache_directory_listing
cis_service_register high 'Apache HTTP Server' 'HTTP TRACE method disabled' \
    cis_svc_apache_trace
cis_service_register high 'Apache HTTP Server' 'Unnecessary Apache modules disabled' \
    cis_svc_apache_modules
cis_service_register high 'Apache HTTP Server' 'Default Apache welcome page removed' \
    cis_svc_apache_welcome_page
cis_service_register high 'Apache HTTP Server' 'Access to hidden files restricted' \
    cis_svc_apache_hidden_files
cis_service_register high 'Apache HTTP Server' 'Configuration files owned by root and not group or world writable' \
    cis_svc_apache_config_files
cis_service_register high 'Apache HTTP Server' 'Document root permissions configured securely' \
    cis_svc_apache_document_root
cis_service_register high 'Apache HTTP Server' 'Apache log files protected' \
    cis_svc_apache_logs
cis_service_register high 'Apache HTTP Server' 'Apache service runs as a non-root account' \
    cis_svc_apache_user
cis_service_register high 'Apache HTTP Server' 'Default document root access restricted appropriately' \
    cis_svc_apache_default_docroot
cis_service_register high 'Apache HTTP Server' 'Unnecessary directory overrides disabled' \
    cis_svc_apache_allow_override
cis_service_register high 'Apache HTTP Server' 'Access to the server configuration directory restricted' \
    cis_svc_apache_config_dir

# ---------------------------------------------------------------------------
# Medium priority.

cis_service_register medium 'Apache HTTP Server' 'Access logging enabled' \
    cis_svc_apache_access_log
cis_service_register medium 'Apache HTTP Server' 'Error logging enabled' \
    cis_svc_apache_error_log
cis_service_register medium 'Apache HTTP Server' 'Appropriate logging level configured' \
    cis_svc_apache_log_level
cis_service_register medium 'Apache HTTP Server' 'Request timeout configured' \
    cis_svc_apache_timeout
cis_service_register medium 'Apache HTTP Server' 'KeepAlive timeout configured' \
    cis_svc_apache_keepalive_timeout
cis_service_register medium 'Apache HTTP Server' 'Maximum request body size configured' \
    cis_svc_apache_request_body
cis_service_register medium 'Apache HTTP Server' 'HTTP methods restricted' \
    cis_svc_apache_methods
