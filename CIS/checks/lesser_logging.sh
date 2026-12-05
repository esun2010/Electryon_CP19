#!/usr/bin/env bash
# Lesser-priority checks: rsyslog configuration and service status, log
# destinations, log file ownership and permissions, and log rotation.
# shellcheck shell=bash

cis_rsyslog_present() {
    [[ -f /etc/rsyslog.conf ]] || command -v rsyslogd >/dev/null 2>&1
}

cis_check_rsyslog_service() {
    cis_rsyslog_present || {
        printf 'rsyslog is not installed\n'
        return 0
    }
    command -v systemctl >/dev/null 2>&1 || { printf 'systemctl is unavailable\n'; return 2; }
    cis_unit_active_enabled rsyslog
}

# Active rule lines from the main rsyslog configuration and its drop-ins.
cis_rsyslog_rules() {
    local file
    for file in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
        [[ -f $file && -r $file ]] || continue
        awk '{
            line = $0
            sub(/#.*/, "", line)
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "") next
            if (substr(line, 1, 1) == "$" || substr(line, 1, 1) == ":") next
            print line
        }' "$file"
    done
}

cis_check_rsyslog_rules() {
    local rules destinations
    cis_rsyslog_present || {
        printf 'rsyslog is not installed\n'
        return 0
    }
    rules=$(cis_rsyslog_rules)
    if [[ -z $rules ]]; then
        printf 'no active rsyslog rules are configured\n'
        return 1
    fi
    if ! grep -Eq 'auth(priv)?[^[:space:]]*[[:space:]]+(-?/|@@?)' <<< "$rules"; then
        printf 'no rule records authentication events to a log destination\n'
        return 1
    fi
    destinations=$(grep -oE '(-?/var/log/[^[:space:]]+|@@?[^[:space:]]+)' <<< "$rules" | sort -u)
    printf 'authentication events are logged to %s\n' \
        "$(cis_preview <<< "${destinations:-no file destination}")"
    return 0
}

cis_check_log_permissions() {
    local file info mode owner group problems=() checked=0
    for file in /var/log/auth.log /var/log/syslog /var/log/kern.log; do
        [[ -e $file ]] || continue
        checked=$((checked + 1))
        if ! info=$(stat -L -c '%a %U %G' -- "$file" 2>/dev/null); then
            problems+=("$file cannot be inspected")
            continue
        fi
        read -r mode owner group <<< "$info"
        case $owner in
            root|syslog) ;;
            *) problems+=("$file is owned by $owner") ;;
        esac
        case $group in
            root|adm) ;;
            *) problems+=("$file belongs to group $group") ;;
        esac
        if (( (8#$mode & 8#007) != 0 )); then
            problems+=("$file has mode $mode")
        fi
    done
    if ((checked == 0)); then
        printf 'no rsyslog log files are present\n'
        return 0
    fi
    if ((${#problems[@]})); then
        printf '%s\n' "${problems[@]}"
        return 1
    fi
    printf '%s log file(s) are owned by root or syslog and closed to other users\n' "$checked"
    return 0
}

cis_check_logrotate() {
    local conf=/etc/logrotate.conf value schedule dropins
    [[ -f $conf && -r $conf ]] || { printf '%s is missing\n' "$conf"; return 1; }
    value=$(cis_conf_value "$conf" rotate) || value=
    if [[ ! $value =~ ^[0-9]+$ ]] || ((10#$value < 1)); then
        printf '%s does not set a rotation count\n' "$conf"
        return 1
    fi
    schedule=$(grep -Ev '^[[:space:]]*(#|$)' "$conf" |
        grep -E '^(daily|weekly|monthly|yearly)' | head -n 1) || schedule=
    [[ -n $schedule ]] || {
        printf '%s sets no rotation schedule\n' "$conf"
        return 1
    }
    dropins=$(find /etc/logrotate.d -maxdepth 1 -type f 2>/dev/null | wc -l)
    printf 'log rotation keeps %s old log(s) on a %s schedule with %s drop-in(s)\n' \
        "$value" "$schedule" "${dropins:-0}"
    return 0
}

cis_register lesser 'rsyslog service enabled and active' cis_check_rsyslog_service
cis_register lesser 'rsyslog log destinations configured' cis_check_rsyslog_rules
cis_register lesser 'Log file ownership and permissions configured' cis_check_log_permissions
cis_register lesser 'Log rotation configured' cis_check_logrotate
