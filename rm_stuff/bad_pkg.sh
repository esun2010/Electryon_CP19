#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../config/logging.sh"
[[ $EUID -eq 0 ]] || { echo 'Run this script as root.' >&2; exit 1; }
BAD_PACKAGES=(nmap netcat netcat-openbsd netcat-traditional john hydra medusa ophcrack hashcat wireshark wireshark-common wireshark-qt aisleriot aisleriot-data doona xprobe aircrack-ng kismet telnet rsh-server xinetd tor deluge transmission sqlmap nikto)
for pkg in "${BAD_PACKAGES[@]}"; do
    package_status=$(dpkg-query -W -f='${db:Status-Status}' -- "$pkg" 2>/dev/null) || package_status=absent
    if [[ "$package_status" == installed ]]; then
        plan=$(LC_ALL=C apt-get -s purge -- "$pkg") || { log "FAILED simulating removal of $pkg; package retained"; exit 1; }
        if grep -E '^(Remv|Purg) ' <<< "$plan" | awk '{print $2}' | grep -Eq '^(mint-meta[^/]*|ubuntu-[^/]*|linux-image[^/]*|sudo|openssh-server)$'; then
            log "REFUSED removal of $pkg because its plan removes a protected desktop, kernel, sudo, or SSH package"
            continue
        fi
        log "REMOVING listed package: $pkg"
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -- "$pkg"
    else
        printf 'Not installed: %s\n' "$pkg"
    fi
done
