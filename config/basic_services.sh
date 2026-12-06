#!/usr/bin/env bash
# Install, unmask and enable the basic services the scenario expects.
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/logging.sh"
source "$SCRIPT_DIR/../service_helpers/distribution.sh"

apt_index_refreshed=0

install_package() {
    local package="$1" status
    status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null) || status=absent
    if [[ "$status" == installed ]]; then
        log "VERIFIED package installed: $package"
        return 0
    fi
    if ((apt_index_refreshed == 0)); then
        log 'RUN apt-get update'
        if DEBIAN_FRONTEND=noninteractive apt-get update; then
            log 'PASS apt-get update'
        else
            log 'FAILED apt-get update; install may still succeed from cached package lists'
        fi
        apt_index_refreshed=1
    fi
    # Package hooks can rewrite configuration, so snapshot /etc first.
    backup_package_configuration || return 1
    log "RUN apt-get install: $package"
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y "$package"; then
        log "FAILED install package: $package"
        return 1
    fi
    status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null) || status=absent
    [[ "$status" == installed ]] || { log "FAILED verify package installation: $package"; return 1; }
    log "PASS install package: $package"
}

unmask_unit() {
    local unit="$1" state
    state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    case "$state" in
        masked|masked-runtime) ;;
        *) log "VERIFIED unit is not masked: $unit (state: ${state:-unknown})"; return 0 ;;
    esac
    log "RUN systemctl unmask $unit (was $state)"
    if ! systemctl unmask "$unit"; then
        log "FAILED systemctl unmask $unit"
        return 1
    fi
    state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    case "$state" in
        masked|masked-runtime) log "FAILED unmask verification: $unit is $state"; return 1 ;;
    esac
    log "PASS systemctl unmask $unit"
}

enable_unit() {
    local unit="$1" state
    log "RUN systemctl enable $unit"
    if ! systemctl enable "$unit"; then
        log "FAILED systemctl enable $unit"
        return 1
    fi
    state=$(systemctl is-enabled "$unit" 2>/dev/null) || state=unknown
    if [[ "$state" != enabled ]]; then
        log "FAILED verify enabled state: $unit is $state"
        return 1
    fi
    log "PASS systemctl enable $unit"
}

configure_service() {
    local package="$1" unit="$2"
    log "RUN basic service: $package"
    install_package "$package" || { log "FAILED basic service: $package"; return 1; }
    unmask_unit "$unit" || { log "FAILED basic service: $package"; return 1; }
    enable_unit "$unit" || { log "FAILED basic service: $package"; return 1; }
    log "PASS basic service: $package ($unit enabled)"
}

basic_services_main() {
    (($# == 0)) || { echo 'This script accepts no arguments.' >&2; return 1; }
    [[ $(id -u) == 0 ]] || { echo 'Run as root.' >&2; return 1; }
    command -v apt-get >/dev/null || { echo 'Requires Debian/Ubuntu with apt-get.' >&2; return 1; }
    command -v systemctl >/dev/null || { echo 'Requires systemd (systemctl).' >&2; return 1; }
    command -v dpkg-query >/dev/null || { echo 'Requires dpkg-query.' >&2; return 1; }
    load_distribution || return 1
    init_logging
    local entry failed=0
    for entry in ufw:ufw.service auditd:auditd.service rsyslog:rsyslog.service; do
        configure_service "${entry%%:*}" "${entry#*:}" || failed=1
    done
    return "$failed"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    basic_services_main "$@"
fi
