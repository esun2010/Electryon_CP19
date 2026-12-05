#!/usr/bin/env bash
# Lesser-priority checks: graphical login (GDM) and remote display settings.
# The checks are skipped on systems that do not run GDM.
# shellcheck shell=bash

cis_gdm_present() {
    [[ -d /etc/gdm3 || -d /etc/gdm ]] && return 0
    cis_package_installed gdm3
}

# Last value of a greeter/dconf key across the GDM configuration files.
cis_gdm_value() {
    local key=$1 file value last=
    for file in /etc/gdm3/greeter.dconf-defaults /etc/gdm/greeter.dconf-defaults \
        /etc/dconf/db/gdm.d/*; do
        [[ -f $file && -r $file ]] || continue
        value=$(cis_conf_value "$file" "$key") && last=$value
    done
    [[ -n $last ]] || return 1
    printf '%s\n' "$last"
}

cis_check_gdm_banner() {
    local enabled text
    if ! cis_gdm_present; then
        printf 'GDM is not installed\n'
        return 0
    fi
    enabled=$(cis_gdm_value banner-message-enable) || enabled=
    text=$(cis_gdm_value banner-message-text) || text=
    if [[ ${enabled,,} == true && -n $text ]]; then
        printf 'the GDM login banner is enabled with a message\n'
        return 0
    fi
    printf 'banner-message-enable=%s banner-message-text=%s\n' \
        "${enabled:-unset}" "${text:+set}"
    return 1
}

cis_check_gdm_automount() {
    local automount automount_open
    if ! cis_gdm_present; then
        printf 'GDM is not installed\n'
        return 0
    fi
    automount=$(cis_gdm_value automount) || automount=
    automount_open=$(cis_gdm_value automount-open) || automount_open=
    if [[ ${automount,,} == false && ${automount_open,,} == false ]]; then
        printf 'GDM does not mount removable media automatically\n'
        return 0
    fi
    printf 'automount=%s automount-open=%s\n' \
        "${automount:-unset}" "${automount_open:-unset}"
    return 1
}

# Any display manager configuration that turns XDMCP on.
cis_xdmcp_sources() {
    local file line section= found=0
    for file in /etc/gdm3/custom.conf /etc/gdm/custom.conf \
        /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf \
        /etc/sddm.conf /etc/sddm.conf.d/*.conf; do
        [[ -f $file && -r $file ]] || continue
        section=
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line%%#*}
            line=${line#"${line%%[![:space:]]*}"}
            line=${line%"${line##*[![:space:]]}"}
            [[ -n $line ]] || continue
            if [[ $line =~ ^\[(.*)\]$ ]]; then
                section=${BASH_REMATCH[1]}
                continue
            fi
            case $section:$line in
                xdmcp:Enable*|XDMCPServer:enabled*|XDisplay:Enable*)
                    [[ $line =~ ^[^=]+=[[:space:]]*(true|1)[[:space:]]*$ ]] || continue
                    printf '%s: [%s] %s\n' "$file" "$section" "$line"
                    found=1
                    ;;
            esac
        done < "$file"
    done
    # xdm serves XDMCP unless its port is explicitly disabled.
    if [[ -d /etc/X11/xdm ]]; then
        file=/etc/X11/xdm/xdm-config
        if [[ ! -f $file ]] ||
            ! grep -Eq '^[[:space:]]*DisplayManager\.requestPort:[[:space:]]*0[[:space:]]*$' "$file"; then
            printf '/etc/X11/xdm serves XDMCP (requestPort is not disabled)\n'
            found=1
        fi
    fi
    ((found))
}

cis_check_xdmcp() {
    local configured detail status
    # XDMCP can be offered by any display manager, so the configuration and the
    # listening port decide this, not the presence or absence of GDM.
    configured=$(cis_xdmcp_sources) || configured=
    if [[ -n $configured ]]; then
        printf 'XDMCP is enabled: %s\n' "$(cis_preview <<< "$configured")"
        return 1
    fi
    detail=$(cis_port_listening 177)
    status=$?
    case $status in
        0) printf '%s\n' "$detail"; return 1 ;;
        2) printf 'the XDMCP port could not be inspected\n'; return 2 ;;
    esac
    printf 'no display manager enables XDMCP and port 177 is not listening\n'
    return 0
}

cis_check_xwayland() {
    local file
    if ! cis_gdm_present; then
        printf 'GDM is not installed\n'
        return 0
    fi
    # Any of the accepted ways to turn Xwayland off counts as configured.
    for file in /etc/systemd/system/gdm.service.d/*.conf \
        /etc/systemd/system/gdm3.service.d/*.conf /usr/lib/systemd/system/gdm.service.d/*.conf; do
        [[ -f $file && -r $file ]] || continue
        if grep -Eq '^[[:space:]]*Environment=.*XWAYLAND_ENABLE=0' "$file"; then
            printf 'GDM starts with XWAYLAND_ENABLE=0 (%s)\n' "$file"
            return 0
        fi
    done
    for file in /etc/gdm3/greeter.dconf-defaults /etc/gdm/greeter.dconf-defaults \
        /etc/dconf/db/gdm.d/*; do
        [[ -f $file && -r $file ]] || continue
        if grep -Eq '^[[:space:]]*xwayland[[:space:]]*=[[:space:]]*false' "$file"; then
            printf 'xwayland=false is set in %s\n' "$file"
            return 0
        fi
    done
    for file in /etc/gdm3/custom.conf /etc/gdm/custom.conf; do
        [[ -f $file && -r $file ]] || continue
        if grep -Eq '^[[:space:]]*WaylandEnable[[:space:]]*=[[:space:]]*false' "$file"; then
            printf 'WaylandEnable=false is set in %s\n' "$file"
            return 0
        fi
    done
    printf 'Xwayland is not configured (no XWAYLAND_ENABLE=0 drop-in, xwayland=false or WaylandEnable=false)\n'
    return 1
}

cis_register lesser 'GDM login banner configured' cis_check_gdm_banner
cis_register lesser 'GDM automount configured' cis_check_gdm_automount
cis_register lesser 'XDMCP not enabled' cis_check_xdmcp
cis_register lesser 'Xwayland configured' cis_check_xwayland
