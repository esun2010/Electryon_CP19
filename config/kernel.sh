#!/bin/bash
#check

###############################################################################
# CyberPatriot-safe Linux hardening script (refined, conservative)
###############################################################################

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../config/logging.sh"
source "$SCRIPT_DIR/../service_helpers/authorized_accounts.sh"
source "$SCRIPT_DIR/../service_helpers/config_settings.sh"
source "$SCRIPT_DIR/../service_helpers/distribution.sh"
# /etc/sysctl.conf is read last by "sysctl --system", so a drop-in can be
# overridden there. Edit the authoritative file itself.
SYSCTL_FILE="/etc/sysctl.conf"

# Ensure root
if [[ $EUID -ne 0 ]]; then
    echo "Run this script as root."
    exit 1
fi

init_logging
load_distribution || exit 1

MODPROBE_HARDENING_FILE=/etc/modprobe.d/cyberpatriot-hardening.conf

# The directives are defined here, so hardening never depends on a collected
# baseline file being present.
modprobe_hardening_content() {
    cat <<'CONF'
# Disable unused and removable-media kernel modules.
install dccp /bin/true
install sctp /bin/true
install tipc /bin/true
install cramfs /bin/true
install udf /bin/true
blacklist cramfs
blacklist udf
blacklist freevxfs
install freevxfs /bin/true
blacklist hfs
install hfs /bin/true
blacklist hfsplus
install hfsplus /bin/true
blacklist jffs2
install jffs2 /bin/true
blacklist dccp
blacklist sctp
blacklist rds
install rds /bin/true
blacklist tipc
install usb-storage /bin/true
blacklist firewire-core
blacklist firewire-ohci
blacklist firewire-sbp2
blacklist firewire-net
install firewire-core /bin/true
install firewire-ohci /bin/true
install firewire-sbp2 /bin/true
install firewire-net /bin/true
CONF
}

write_modprobe_hardening_file() {
    local target="$1" temporary
    temporary=$(mktemp "${target}.tmp.XXXXXX") || return 1
    if modprobe_hardening_content > "$temporary" &&
       install -o root -g root -m 644 -- "$temporary" "$target"; then
        rm -f -- "$temporary"
        return 0
    fi
    rm -f -- "$temporary"
    return 1
}

ensure_modprobe_hardening_file() {
    local target=$MODPROBE_HARDENING_FILE
    local directory
    if [[ -e "$target" || -L "$target" ]]; then
        log "Existing $target found; leaving it unchanged."
        return 0
    fi
    directory=$(dirname -- "$target")
    [[ -d "$directory" && ! -L "$directory" ]] || { log "FAILED: $directory is not a usable directory"; return 1; }
    audit_file_change "$target" write_modprobe_hardening_file "$target" || { log "FAILED creating $target"; return 1; }
    log "CREATED $target"
}
ensure_modprobe_hardening_file || exit 1

###############################################################################
# Administrator allowlist: sudoers and polkit
###############################################################################

load_admin_allowlist() {
    local file="$SCRIPT_DIR/../input/authorized_accounts.txt" name uid
    ADMIN_USERS=()
    parse_authorized_accounts "$file" || { log 'FAILED: could not parse authorized_accounts.txt'; return 1; }
    for name in "${!AUTHORIZED_ADMINS[@]}"; do
        # Keep generated sudoers and JavaScript free of injected syntax.
        [[ "$name" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*[$]?$ ]] || {
            log 'FAILED: invalid administrator username in authorized_accounts.txt'; return 1;
        }
        uid=$(id -u -- "$name") || { log "FAILED: account does not exist: $name"; return 1; }
        if [[ "$uid" == 0 ]]; then
            [[ "$name" == root ]] || { log "FAILED: unexpected UID-zero account: $name"; return 1; }
            continue
        fi
        [[ " ${ADMIN_USERS[*]} " == *" $name "* ]] || ADMIN_USERS+=("$name")
    done
    ((${#ADMIN_USERS[@]} > 0)) || {
        log "FAILED: authorized_accounts.txt must contain at least one existing non-root administrator"; return 1;
    }
}

write_admin_sudoers() {
    local user
    cat <<'SUDOERS'
# Managed by main/kernel.sh using input/authorized_accounts.txt.
# Deliberately no include directives: old grants must not bypass the allowlist.
Defaults env_reset
Defaults use_pty
Defaults timestamp_timeout=0
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
root ALL=(ALL:ALL) ALL
SUDOERS
    for user in "${ADMIN_USERS[@]}"; do
        printf '%s ALL=(ALL:ALL) ALL\n' "$user"
    done
}

write_admin_polkit() {
    local user
    cat <<'POLKIT'
// Managed by main/kernel.sh using input/authorized_accounts.txt.
polkit.addAdminRule(function(action, subject) {
    return ["unix-user:root"
POLKIT
    for user in "${ADMIN_USERS[@]}"; do
        printf '        , "unix-user:%s"\n' "$user"
    done
    cat <<'POLKIT'
    ];
});
POLKIT
}

# Write beside the destination, then rename to avoid exposing partial policies.
install_admin_policy() {
    local source="$1" target="$2" mode="$3" temporary
    temporary=$(mktemp "${target}.tmp.XXXXXX") || return 1
    if install -o root -g root -m "$mode" -- "$source" "$temporary" &&
       mv -f -- "$temporary" "$target"; then
        return 0
    fi
    rm -f -- "$temporary"
    return 1
}

configure_admin_access() {
    local sudoers=/etc/sudoers rules_dir=/etc/polkit-1/rules.d
    local rule_name=00-cyberpatriot-admins.rules rule backup file name
    local had_rule=0 failed=0 polkit=0
    rule="$rules_dir/$rule_name"
    load_admin_allowlist || return 1
    command -v visudo >/dev/null || { log "FAILED: visudo is required"; return 1; }
    # Polkit is optional. Without it there is no graphical escalation to
    # restrict, and legacy polkit without the JavaScript backend would ignore
    # the rule file, so skip that rule and still apply the sudo allowlist.
    if command -v pkaction >/dev/null && [[ -d /usr/share/polkit-1/rules.d ]]; then
        polkit=1
    else
        log "NOTE: polkit is absent or lacks JavaScript rules support; skipping the polkit administrator rule"
    fi
    [[ -f "$sudoers" && ! -L "$sudoers" ]] || {
        log "FAILED: unexpected sudoers file layout"; return 1;
    }
    if ((polkit)); then
        [[ ! -L "$rules_dir" && ! -L "$rule" ]] || {
            log "FAILED: unexpected polkit file layout"; return 1
        }
        [[ ! -e "$rule" || -f "$rule" ]] || { log "FAILED: $rule is not a regular file"; return 1; }
    fi
    visudo -c || { log "FAILED: existing sudoers configuration is invalid"; return 1; }
    # Any earlier rule could install an administrator override. Fail for review.
    local LC_ALL=C
    if ((polkit)); then
        for file in "$rules_dir"/*.rules /usr/share/polkit-1/rules.d/*.rules; do
            [[ -e "$file" ]] || continue
            name=${file##*/}
            if [[ "$name" < "$rule_name" ]]; then
                log "FAILED: polkit rule sorts before our allowlist; review $file"; return 1
            fi
        done
    fi
    backup=$(mktemp -d /var/backups/cyberpatriot-admin-access.XXXXXX) || return 1
    chmod 700 "$backup" || return 1
    cp -p -- "$sudoers" "$backup/sudoers" || return 1
    if ((polkit)) && [[ -e "$rule" ]]; then
        cp -p -- "$rule" "$backup/polkit.rules" || return 1
        had_rule=1
    fi
    log "Administrator policy backups: $backup (root-only)"
    write_admin_sudoers > "$backup/new-sudoers" || return 1
    visudo -cf "$backup/new-sudoers" || {
        log "FAILED: generated sudoers did not validate; policies unchanged"; return 1;
    }
    if ((polkit)); then
        write_admin_polkit > "$backup/new-polkit.rules" || return 1
        mkdir -p -- "$rules_dir" || return 1
    fi
    # Backups are retained even after success. Restore both policies on failure.
    audit_file_change "$sudoers" install_admin_policy "$backup/new-sudoers" "$sudoers" 0440 || failed=1
    if ((failed == 0)); then
        visudo -c || failed=1
    fi
    if ((failed == 0 && polkit)); then
        audit_file_change "$rule" install_admin_policy "$backup/new-polkit.rules" "$rule" 0644 || failed=1
    fi
    if ((failed)); then
        log "FAILED configuring administrator access; restoring policies from $backup"
        audit_file_change "$sudoers" install_admin_policy "$backup/sudoers" "$sudoers" 0440 || {
            log "CRITICAL: restore $backup/sudoers to $sudoers manually"; return 1;
        }
        if ((polkit)); then
            if ((had_rule)); then
                audit_file_change "$rule" install_admin_policy "$backup/polkit.rules" "$rule" 0644 || return 1
            else
                audit_file_change "$rule" rm -f -- "$rule" || return 1
            fi
        fi
        visudo -c || log "CRITICAL: restored sudoers failed validation"
        return 1
    fi
    log "Configured sudo administrators: root ${ADMIN_USERS[*]} (sudo requires authentication)"
    log "Existing sudoers includes are now inactive"
    if ((polkit)); then
        log "Configured polkit administrators; polkit reloads rules automatically"
        log "Polkit action rules granting access without administrator authentication remain separate; review local YES rules"
    fi
}

configure_admin_access || exit 1

###############################################################################
# Sysctl hardening (conservative)
###############################################################################

# Forwarding changes reset some IPv4 defaults, so they are listed first.
SYSCTL_SETTINGS=(
    net.ipv4.ip_forward=0
    net.ipv6.conf.all.forwarding=0
    # IPv4 network hardening
    net.ipv4.tcp_syncookies=1
    net.ipv4.conf.all.rp_filter=1
    net.ipv4.conf.default.rp_filter=1
    net.ipv4.conf.all.accept_redirects=0
    net.ipv4.conf.default.accept_redirects=0
    net.ipv4.conf.all.secure_redirects=0
    net.ipv4.conf.default.secure_redirects=0
    net.ipv4.conf.all.accept_source_route=0
    net.ipv4.conf.default.accept_source_route=0
    net.ipv4.conf.all.log_martians=1
    net.ipv4.conf.default.log_martians=1
    net.ipv4.icmp_echo_ignore_broadcasts=1
    net.ipv4.icmp_ignore_bogus_error_responses=1
    net.ipv4.tcp_rfc1337=1
    net.ipv4.conf.all.send_redirects=0
    net.ipv4.conf.default.send_redirects=0
    # IPv6 - light hardening, do NOT disable IPv6
    net.ipv6.conf.all.accept_redirects=0
    net.ipv6.conf.default.accept_redirects=0
    # Kernel info leak / memory protections
    kernel.kptr_restrict=1
    kernel.randomize_va_space=2
    kernel.dmesg_restrict=1
    kernel.yama.ptrace_scope=1
    fs.suid_dumpable=0
    fs.protected_hardlinks=1
    fs.protected_symlinks=1
    kernel.sysrq=0
)

# Update each setting where it already stands in /etc/sysctl.conf, uncommenting
# a shipped example instead of adding a duplicate line further down.
configure_sysctl() {
    local setting key value
    [[ ! -L "$SYSCTL_FILE" && ( ! -e "$SYSCTL_FILE" || -f "$SYSCTL_FILE" ) ]] || {
        log "FAILED: unexpected sysctl configuration layout: $SYSCTL_FILE"; return 1
    }
    (umask 022; touch "$SYSCTL_FILE") || { log "FAILED creating $SYSCTL_FILE"; return 1; }
    for setting in "${SYSCTL_SETTINGS[@]}"; do
        key=${setting%%=*}
        value=${setting#*=}
        set_config_value "$SYSCTL_FILE" "$key" "$value" " = " || return 1
    done
}

# A failed runtime change must not be reported as completed hardening.
apply_sysctl_runtime() {
    local setting key value new
    for setting in "${SYSCTL_SETTINGS[@]}"; do
        key=${setting%%=*}
        value=${setting#*=}
        sysctl -w "$key=$value" >/dev/null 2>&1 || { log "FAILED applying runtime sysctl: $key"; return 1; }
        new=$(sysctl -n "$key") || { log "FAILED reading runtime sysctl: $key"; return 1; }
        [[ "$new" == "$value" ]] || { log "FAILED verifying runtime sysctl: $key (expected $value, got $new)"; return 1; }
        log "VERIFIED runtime sysctl: $key=$new"
    done
}

log "Applying sysctl hardening to $SYSCTL_FILE..."
audit_file_change "$SYSCTL_FILE" configure_sysctl || exit 1
apply_sysctl_runtime || exit 1
log "Sysctl hardening complete."

###############################################################################
# /tmp and /dev/shm hardening
###############################################################################

harden_mountpoint() {
    local path="$1"
    local label="$2"

    log "Hardening $path..."

    if [[ -d "$path" ]]; then
        audit_chmod 1777 "$path" || return 1
    fi

    if mountpoint -q "$path"; then
        local old new
        old=$(findmnt -n -o OPTIONS --target "$path") || old="<unavailable>"
        if mount -o remount,noexec,nosuid,nodev "$path" 2>/dev/null; then
            new=$(findmnt -n -o OPTIONS --target "$path") || return 1
            local required
            for required in noexec nosuid nodev; do
                [[ ",$new," == *",$required,"* ]] || { log "FAILED verifying $path mount option $required"; return 1; }
            done
            log "REMOUNTED $path: $old -> $new"
        else
            log "FAILED remounting $path with noexec,nosuid,nodev"; return 1
        fi
    else
        log "NOTE: $path is not a mountpoint; skipping remount."
    fi
}

write_fstab_entry() {
    local path="$1" fstab="$2"
    local temp
    temp=$(mktemp "${fstab}.XXXXXX") || return 1
    # Preserve ownership and permissions when replacing fstab.
    cp -p -- "$fstab" "$temp" || { rm -f -- "$temp"; return 1; }
    awk -v tgt="$path" '
    $2 == tgt && $1 !~ /^#/ {
        n=split($4, a, ",")
        delete seen
        opts=""
        for (i=1; i<=n; i++) {
            if (!seen[a[i]]++) opts=opts (opts == "" ? "" : ",") a[i]
        }
        n=split("noexec,nosuid,nodev", a, ",")
        for (i=1; i<=n; i++) {
            if (!seen[a[i]]++) opts=opts (opts == "" ? "" : ",") a[i]
        }
        if ($4 != opts) $4=opts
    }
    {print}
    ' "$fstab" > "$temp" && mv -- "$temp" "$fstab" && return 0
    rm -f -- "$temp"
    return 1
}

harden_fstab_entry() {
    local path="$1"
    local fstab="/etc/fstab"

    if grep -qE "^[^#].*\s${path//\//\\/}\s" "$fstab"; then
        audit_file_change "$fstab" write_fstab_entry "$path" "$fstab"
    elif [[ "$path" == /dev/shm ]]; then
        add_shm_fstab_entry() {
            local file="$1" temporary
            temporary=$(mktemp "${file}.XXXXXX") || return 1
            cp -p -- "$file" "$temporary" || { rm -f -- "$temporary"; return 1; }
            printf 'tmpfs /dev/shm tmpfs defaults,noexec,nosuid,nodev 0 0\n' >> "$temporary" || { rm -f -- "$temporary"; return 1; }
            mv -- "$temporary" "$file"
        }
        audit_file_change "$fstab" add_shm_fstab_entry "$fstab"
    else
        log "No explicit $path entry in /etc/fstab; leaving as-is."
    fi
}

harden_mountpoint /tmp "/tmp" || exit 1
harden_fstab_entry /tmp || exit 1

harden_mountpoint /dev/shm "/dev/shm" || exit 1
harden_fstab_entry /dev/shm || exit 1

###############################################################################
# Final log
###############################################################################

log "Hardening script finished. Review $LOG_FILE and test services (SSH, web, DB, etc.)."
echo "[+] Hardening complete. Review logs for settings requiring manual attention."
