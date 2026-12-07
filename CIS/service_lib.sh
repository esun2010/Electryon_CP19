#!/usr/bin/env bash
# Read-only helpers shared by the service CIS checks.
# Nothing here writes to the system, generates keys or prints private key
# material: the audit only inspects what is already configured.
# shellcheck shell=bash

# ---------------------------------------------------------------------------
# Configuration parsing.

# Print a configuration file and everything it includes, following the
# Include, IncludeOptional, include, !include and !includedir directives used
# by Apache, nginx, MySQL and MariaDB.
cis_conf_expand() {
    local file=$1 depth=${2:-0} line trimmed argument include
    ((depth <= 8)) || return 0
    [[ -f $file && -r $file ]] || return 0
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        trimmed=${line#"${line%%[![:space:]]*}"}
        case $trimmed in
            '!includedir '*)
                argument=${trimmed#!includedir }
                argument=${argument%%[[:space:]]*}
                argument=${argument//\"/}
                argument=${argument//\'/}
                for include in "$argument"/*.cnf; do
                    [[ -f $include ]] && cis_conf_expand "$include" $((depth + 1))
                done
                continue
                ;;
            '!include '*)
                argument=${trimmed#!include }
                argument=${argument%%[[:space:]]*}
                argument=${argument//\"/}
                argument=${argument//\'/}
                [[ -f $argument ]] && cis_conf_expand "$argument" $((depth + 1))
                continue
                ;;
        esac
        if [[ $trimmed =~ ^(Include|IncludeOptional|include)[[:space:]]+(.+)$ ]]; then
            argument=${BASH_REMATCH[2]}
            argument=${argument%%[[:space:]]*}
            # Apache accepts a quoted argument: Include "/etc/apache2/*.conf".
            argument=${argument//\"/}
            argument=${argument//\'/}
            [[ -n $argument ]] || continue
            [[ $argument == /* ]] || argument=$(dirname -- "$file")/$argument
            # The expansion is intentional: the directive itself carries globs.
            for include in $argument; do
                [[ -f $include ]] && cis_conf_expand "$include" $((depth + 1))
            done
            continue
        fi
        printf '%s\n' "$line"
    done < "$file"
}

# Last active value of a directive in configuration text read from stdin.
cis_config_directive() {
    local directive=$1
    awk -v d="$directive" '
        BEGIN { target = tolower(d) }
        {
            line = $0
            sub(/#.*/, "", line)
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "" || line ~ /^</) next
            if (tolower($1) != target) next
            sub(/^[^[:space:]]+[[:space:]]*=?[[:space:]]*/, "", line)
            sub(/;[[:space:]]*$/, "", line)
            sub(/[[:space:]]+$/, "", line)
            gsub(/"/, "", line)
            value = line
        }
        END { if (value == "") exit 1; print value }
    '
}

# Every active value of a directive, one per line.
cis_config_values() {
    local directive=$1
    awk -v d="$directive" '
        BEGIN { target = tolower(d) }
        {
            line = $0
            sub(/#.*/, "", line)
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "" || line ~ /^</) next
            if (tolower($1) != target) next
            sub(/^[^[:space:]]+[[:space:]]*=?[[:space:]]*/, "", line)
            sub(/;[[:space:]]*$/, "", line)
            sub(/[[:space:]]+$/, "", line)
            gsub(/"/, "", line)
            print line
        }
    '
}

# Body of one <Section argument> block read from stdin, such as
# "<Directory /var/www/>". The argument may be given with or without its
# trailing slash; an empty argument matches every block of the section.
cis_section_body() {
    local section=$1 argument=${2:-}
    awk -v s="$section" -v a="$argument" '
        BEGIN { target = "<" tolower(s) }
        !inblock && tolower($0) ~ ("^[[:space:]]*" target "([[:space:]>]|$)") {
            rest = $0
            sub("^[[:space:]]*<[^[:space:]>]+[[:space:]]*", "", rest)
            sub(/[[:space:]]*>.*$/, "", rest)
            gsub(/"/, "", rest)
            if (a == "" || rest == a || rest == a "/" || rest "/" == a) inblock = 1
            next
        }
        inblock && tolower($0) ~ ("^[[:space:]]*</" tolower(s) ">") {
            inblock = 0
            next
        }
        inblock { print }
    '
}

# ---------------------------------------------------------------------------
# Presence and filesystem helpers.

# 0 when a service is installed, 3 with a reason when it is not, 2 when that
# cannot be determined.
cis_service_present() {
    local label=$1 binary=${2:-} package=${3:-} config=${4:-}
    if [[ -n $binary ]] && command -v "$binary" >/dev/null 2>&1; then
        return 0
    fi
    if [[ -n $config && -e $config ]]; then
        return 0
    fi
    if [[ -n $package ]]; then
        cis_package_installed "$package"
        case $? in
            0) return 0 ;;
            2)
                printf 'the %s package state could not be determined\n' "$package"
                return 2
                ;;
        esac
    fi
    printf '%s is not installed\n' "$label"
    return 3
}

# Report files under a path that root does not own or that group or other
# users can write. 0 clean, 1 problems, 2 not a directory, 3 missing.
cis_tree_access() {
    local path=$1 maxdepth=${2:-8} output
    [[ -e $path ]] || { printf '%s is missing\n' "$path"; return 3; }
    [[ -d $path ]] || { printf '%s is not a directory\n' "$path"; return 2; }
    # -perm /0022 matches a file or directory writable by group OR other
    # users; -perm -0022 would demand both bits at once.
    output=$(cis_run find "$path" -xdev -maxdepth "$maxdepth" \
        \( -type f -o -type d \) \( ! -user root -o -perm /0022 \) \
        -printf '%p (%u:%g, mode %m)\n' 2>/dev/null)
    if [[ -n $output ]]; then
        printf '%s\n' "$output"
        return 1
    fi
    printf '%s is owned by root and not writable by group or other users\n' "$path"
    return 0
}

# Log files in a directory must not be readable or writable by other users.
# 0 protected, 1 problems, 3 no log files or no directory.
cis_logs_protected() {
    local dir=$1 pattern=$2 output
    [[ -d $dir ]] || { printf '%s is missing\n' "$dir"; return 3; }
    output=$(cis_run find "$dir" -xdev -maxdepth 2 -type f -name "$pattern" \
        -perm /0007 -printf '%p (%u:%g, mode %m)\n' 2>/dev/null)
    if [[ -n $output ]]; then
        printf '%s\n' "$output"
        return 1
    fi
    if ! cis_run find "$dir" -xdev -maxdepth 2 -type f -name "$pattern" \
        -print -quit 2>/dev/null | grep -q .; then
        printf 'no %s log files are present in %s\n' "$pattern" "$dir"
        return 3
    fi
    printf 'the %s log files are not accessible to other users\n' "$pattern"
    return 0
}

# Account a service runs as: the configured user, or the account of a running
# worker process. 0 with the account, 1 when it cannot be determined.
cis_service_account() {
    local comm=$1 configured=${2:-} user
    if [[ -n $configured && $configured != root && $configured != \${* ]]; then
        printf '%s\n' "$configured"
        return 0
    fi
    command -v ps >/dev/null 2>&1 || return 1
    user=$(ps -eo user=,comm= 2>/dev/null | awk -v c="$comm" '$2 == c { print $1; exit }')
    [[ -n $user ]] || return 1
    printf '%s\n' "$user"
}

# Line "account:home" for every login account with a home directory.
cis_home_directories() {
    [[ -r /etc/passwd ]] || return 1
    awk -F: 'NF >= 7 && $3 >= 1000 && $3 < 60000 && $6 ~ /^\// &&
        $6 !~ /^\/(nonexistent|var\/lib|run)/ { print $1 ":" $6 }' /etc/passwd
}

# ---------------------------------------------------------------------------
# OpenSSH effective configuration.

# Effective sshd configuration as "key value" lines, cached for the check.
# sshd -T merges every Include file and every Match block; the file-based
# fallback is only used when the daemon binary cannot evaluate it.
cis_ssh_config() {
    local binary output
    if [[ -n ${CIS_SSH_CONFIG_CACHE+x} ]]; then
        printf '%s\n' "$CIS_SSH_CONFIG_CACHE"
        return 0
    fi
    binary=$(command -v sshd 2>/dev/null) || binary=/usr/sbin/sshd
    output=
    if [[ -x $binary ]]; then
        output=$(cis_run "$binary" -T 2>/dev/null) || output=
    fi
    if [[ -z $output ]]; then
        output=$(cis_conf_expand /etc/ssh/sshd_config 2>/dev/null | awk '
            {
                line = $0
                sub(/#.*/, "", line)
                sub(/^[[:space:]]+/, "", line)
                sub(/[[:space:]]+$/, "", line)
                if (line == "") next
                key = tolower($1)
                if (key == "match" || key == "hostkey") next
                sub(/^[^[:space:]]+[[:space:]]*=?[[:space:]]*/, "", line)
                gsub(/"/, "", line)
                value = tolower(line)
                if (value != "") last[key] = value
            }
            END { for (k in last) print k, last[k] }
        ' | sort)
    fi
    [[ -n $output ]] || {
        printf 'the effective sshd configuration could not be evaluated; run the audit as root\n' >&2
        return 2
    }
    CIS_SSH_CONFIG_CACHE=$output
    printf '%s\n' "$output"
}

# 0 when sshd is installed, 3 with a reason when it is not.
cis_ssh_present() {
    cis_service_present 'OpenSSH server' sshd openssh-server /etc/ssh/sshd_config
}

# Effective value of one sshd keyword, in lower case.
cis_ssh_value() {
    local key=$1 config
    config=$(cis_ssh_config) || return $?
    awk -v k="$key" '
        BEGIN { target = tolower(k) }
        tolower($1) == target {
            sub(/^[^[:space:]]+[[:space:]]*/, "", $0)
            print
            exit
        }
    ' <<< "$config"
}

# Compare one effective sshd keyword with an expected value.
cis_ssh_expect() {
    local key=$1 expected=$2 value
    value=$(cis_ssh_value "$key") || return 2
    if [[ -z $value ]]; then
        printf '%s is not set\n' "$key"
        return 1
    fi
    if [[ $value == "$expected" ]]; then
        printf '%s %s\n' "$key" "$value"
        return 0
    fi
    printf '%s is %s (expected %s)\n' "$key" "$value" "$expected"
    return 1
}

# ---------------------------------------------------------------------------
# MySQL and MariaDB access.

# Print mariadb or mysql: the client used to query the local server.
cis_db_client() {
    local client
    for client in mariadb mysql; do
        if command -v "$client" >/dev/null 2>&1; then
            printf '%s\n' "$client"
            return 0
        fi
    done
    return 1
}

# Print the installed server flavour: mariadb, mysql, or nothing when no
# server is installed (1). 2 when it cannot be determined.
cis_db_flavour() {
    local binary version
    binary=$(command -v mysqld 2>/dev/null) || binary=$(command -v mariadbd 2>/dev/null) || binary=
    if [[ -n $binary ]]; then
        version=$(cis_run "$binary" --version 2>/dev/null) || version=
        case $version in
            *MariaDB*|*mariadb*) printf 'mariadb\n'; return 0 ;;
            '') ;;
            *) printf 'mysql\n'; return 0 ;;
        esac
    fi
    if cis_package_installed mariadb-server; then
        printf 'mariadb\n'
        return 0
    fi
    if cis_package_installed mysql-server; then
        printf 'mysql\n'
        return 0
    fi
    return 1
}

# 0 when the requested flavour is installed, 3 when it is not or the other
# flavour is installed, 2 when that cannot be determined.
cis_db_present() {
    local flavour=$1 label=$2 actual
    actual=$(cis_db_flavour)
    case $? in
        0) ;;
        1) printf '%s is not installed\n' "$label"; return 3 ;;
        *) printf 'the installed database server could not be identified\n'; return 2 ;;
    esac
    if [[ $actual == "$flavour" ]]; then
        return 0
    fi
    printf 'a different database server (%s) is installed\n' "$actual"
    return 3
}

# 0 when a database server process or unit is running.
cis_db_running() {
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -x mysqld >/dev/null 2>&1 && return 0
        pgrep -x mariadbd >/dev/null 2>&1 && return 0
    else
        ps -eo comm= 2>/dev/null | grep -qxE 'mysqld|mariadbd' && return 0
    fi
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl is-active --quiet mariadb 2>/dev/null && return 0
    systemctl is-active --quiet mysql 2>/dev/null && return 0
    return 1
}

# Run one statement over the local socket: 0 with its rows, 2 with the reason
# when the server cannot be queried.
cis_db_query() {
    local sql=$1 client output status
    client=$(cis_db_client) || {
        printf 'no MySQL or MariaDB client is installed\n'
        return 2
    }
    if ((EUID != 0)); then
        printf 'the database can only be queried when the audit runs as root\n'
        return 2
    fi
    output=$(cis_run "$client" --protocol=socket -u root --batch \
        --skip-column-names -e "$sql" 2>&1)
    status=$?
    if ((status != 0)); then
        printf 'the database could not be queried: %s\n' "$(cis_preview <<< "$output")"
        return 2
    fi
    printf '%s\n' "$output"
}

# First column of the first row of a query.
cis_db_scalar() {
    local sql=$1 rows value
    if ! rows=$(cis_db_query "$sql"); then
        printf '%s\n' "$rows"
        return 2
    fi
    [[ -n $rows ]] || { printf '\n'; return 0; }
    value=${rows%%$'\n'*}
    value=${value%%$'\t'*}
    printf '%s\n' "${value//[[:space:]]/}"
}

# Every row of a query, one per line.
cis_db_rows() {
    cis_db_query "$1"
}

# 0 when a database flag such as ON, 1 or YES is enabled.
cis_db_flag_on() {
    case ${1,,} in
        on|1|yes|true) return 0 ;;
    esac
    return 1
}

# Value of one server variable; 1 when the server does not expose it.
cis_db_variable() {
    local name=$1 rows value
    if ! rows=$(cis_db_query "SHOW VARIABLES LIKE '$name';"); then
        printf '%s\n' "$rows"
        return 2
    fi
    [[ -n $rows ]] || return 1
    value=${rows#*$'\t'}
    value=${value%%$'\n'*}
    printf '%s\n' "$value"
}

# A count that must be zero: 0 when it is, 1 with the count otherwise.
cis_db_zero_count() {
    local sql=$1 label=$2 count
    if ! count=$(cis_db_scalar "$sql"); then
        printf '%s\n' "$count"
        return 2
    fi
    if [[ -z $count ]]; then
        printf '%s could not be determined\n' "$label"
        return 2
    fi
    if [[ $count == 0 ]]; then
        printf 'no %s\n' "$label"
        return 0
    fi
    printf '%s %s\n' "$count" "$label"
    return 1
}

# The MySQL and MariaDB configuration text with every include expanded.
cis_db_config_text() {
    local file found=0
    for file in /etc/mysql/my.cnf /etc/my.cnf; do
        [[ -f $file ]] || continue
        cis_conf_expand "$file"
        found=1
    done
    ((found))
}

# Value of a [mysqld] option from the configuration text.
cis_db_config_option() {
    local option=$1 config
    config=$(cis_db_config_text) || return 1
    awk -v o="$option" '
        BEGIN { target = tolower(o); gsub(/_/, "-", target) }
        {
            line = $0
            sub(/#.*/, "", line)
            sub(/;[[:space:]]*$/, "", line)
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line ~ /^\[/) {
                section = tolower(line)
                gsub(/[][[:space:]]/, "", section)
                sub(/-.*$/, "", section)
                next
            }
            if (section != "mysqld" && section != "server" && section != "mariadb" && section != "mariadbd") next
            # The option may be written "key=value", "key = value" or as a
            # bare flag, so the key ends at the first '=' or space.
            key = tolower(line)
            sub(/[[:space:]]*=.*$/, "", key)
            sub(/[[:space:]].*$/, "", key)
            rest = line
            if (sub(/^[^=[:space:]]+[[:space:]]*=[[:space:]]*/, "", rest)) line = rest
            else if (sub(/^[^[:space:]]+[[:space:]]+/, "", rest)) line = rest
            else line = "1"
            gsub(/_/, "-", key)
            if (key == target) value = line
        }
        END { if (value == "") exit 1; print value }
    ' <<< "$config"
}
