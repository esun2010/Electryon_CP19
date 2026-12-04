#!/bin/bash

# Linux Permission Hardening Script
# ---------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../config/logging.sh"
source "$SCRIPT_DIR/../service_helpers/permissions.sh"
source "$SCRIPT_DIR/../service_helpers/path_hardening.sh"

echo "========================================"
echo " Linux Permission Hardening"
echo "========================================"
echo

# Make sure the script is running as root
if [ "$EUID" -ne 0 ]; then
    echo "Please run this script with sudo:"
    echo "sudo $0"
    exit 1
fi

init_logging
mkdir -p "$SCRIPT_DIR/../log" || exit 1
secure_auth_permissions || exit 1
secure_local_login_files || exit 1
secure_vendor_units_and_trust || exit 1
secure_boot_paths || exit 1
secure_service_permissions ssh || exit 1
secure_service_permissions apache2 || exit 1
secure_service_permissions vsftpd || exit 1
secure_service_permissions ufw || exit 1

echo "[+] Configuring important file permissions..."

# Files and their desired permissions
declare -A FILE_PERMS=(
    ["/etc/sudoers"]="440"
    ["/etc/ssh/sshd_config"]="600"
    ["/etc/crontab"]="600"
    ["/etc/fstab"]="644"
    ["/etc/hosts"]="644"
    ["/etc/hostname"]="644"
    ["/etc/passwd"]="644"
    ["/etc/group"]="644"
    ["/etc/shadow"]="640"
    ["/etc/gshadow"]="640"
    ["/etc/passwd-"]="600"
    ["/etc/shadow-"]="640"
    ["/etc/group-"]="600"
    ["/etc/gshadow-"]="640"
    ["/etc/login.defs"]="644"
    ["/etc/security/limits.conf"]="644"
    ["/etc/securetty"]="600"
    ["/etc/shells"]="644"
    ["/etc/environment"]="644"
    ["/etc/profile"]="644"
    ["/etc/bash.bashrc"]="644"
    ["/etc/sysctl.conf"]="644"
    ["/etc/resolv.conf"]="644"
    ["/etc/hosts.allow"]="644"
    ["/etc/hosts.deny"]="644"
    ["/etc/issue"]="644"
    ["/etc/issue.net"]="644"
    ["/etc/cron.allow"]="600"
    ["/etc/at.allow"]="600"
    ["/etc/apt/sources.list"]="644"
    ["/etc/default/grub"]="600"
    ["/boot/grub/grub.cfg"]="600"
    ["/etc/ssh/ssh_config"]="644"
    ["/etc/lightdm/lightdm.conf"]="644"
    ["/var/log/auth.log"]="640"
    ["/var/log/syslog"]="640"
    ["/var/log/wtmp"]="664"
    ["/var/log/btmp"]="660"
    ["/var/log/lastlog"]="664"
)

for FILE in "${!FILE_PERMS[@]}"; do
    if [ -e "$FILE" ]; then
        audit_chmod "${FILE_PERMS[$FILE]}" "$FILE" || exit 1
    fi
done

# Sudo include files need a glob because each regular file shares one policy.
for FILE in /etc/sudoers.d/*; do
    [ -f "$FILE" ] && [ ! -L "$FILE" ] || continue
    audit_chmod 440 "$FILE" || exit 1
done

echo
echo "[+] Configuring important directories..."

# Directory permissions
declare -A DIR_PERMS=(
    ["/etc"]="755"
    ["/root"]="700"
    ["/boot"]="755"
    ["/var/log"]="755"
    ["/tmp"]="1777"
    ["/var/tmp"]="1777"
    ["/etc/cron.d"]="700"
    ["/etc/cron.daily"]="700"
    ["/etc/cron.hourly"]="700"
    ["/etc/cron.weekly"]="700"
    ["/etc/cron.monthly"]="700"
    ["/etc/pam.d"]="755"
    ["/etc/security"]="755"
    ["/etc/apt"]="755"
    ["/etc/apt/sources.list.d"]="755"
    ["/etc/sudoers.d"]="750"
    ["/etc/ssl/private"]="710"
    ["/var/spool/cron/crontabs"]="1730"
    ["/var/mail"]="2775"
    ["/dev/shm"]="1777"
    ["/home"]="755"
    ["/var/www"]="755"
    ["/usr"]="755"
    ["/bin"]="755"
    ["/sbin"]="755"
    ["/lib"]="755"
    
)

declare -A OWNERS=(
    ["/etc/shadow"]="root:shadow"
    ["/etc/shadow-"]="root:shadow"
    ["/etc/gshadow"]="root:shadow"
    ["/etc/gshadow-"]="root:shadow"
    ["/etc/sudoers"]="root:root"
    ["/etc/ssh/sshd_config"]="root:root"
    ["/boot/grub/grub.cfg"]="root:root"
    ["/var/log/auth.log"]="syslog:adm"
    ["/var/log/syslog"]="syslog:adm"
    ["/var/log/wtmp"]="root:utmp"
    ["/var/log/btmp"]="root:utmp"
    ["/etc/ssl/private"]="root:ssl-cert"
    ["/var/spool/cron/crontabs"]="root:crontab"
    ["/var/mail"]="root:mail"
)

for DIR in "${!DIR_PERMS[@]}"; do
    if [ -d "$DIR" ]; then
        case "$DIR" in /etc/cron.d|/etc/cron.daily|/etc/cron.hourly|/etc/cron.weekly|/etc/cron.monthly) chown root:root "$DIR" || exit 1 ;; esac
        audit_chmod "${DIR_PERMS[$DIR]}" "$DIR" || exit 1
    fi
done

echo
echo "[+] Configuring important file and directory owners..."

for OWNER_PATH in "${!OWNERS[@]}"; do
    if [[ -e "$OWNER_PATH" || -L "$OWNER_PATH" ]]; then
        OWNER_SPEC="${OWNERS[$OWNER_PATH]}"
        # Debian-family installations normally use the shadow group; retain
        # the supported root:root ownership where that group is unavailable.
        if [[ "$OWNER_SPEC" == root:shadow ]] && ! getent group shadow >/dev/null; then
            OWNER_SPEC=root:root
        fi
        audit_chown "$OWNER_SPEC" "$OWNER_PATH" || exit 1
    fi
done

echo
echo "[+] Securing user home directories..."

# Set /home/<user> directories to 700
if [ -d /home ]; then
    for HOME_DIR in /home/*; do
        if [ -d "$HOME_DIR" ]; then
            audit_chmod 700 "$HOME_DIR" || exit 1
        fi
    done
fi

echo
echo "========================================"
echo " Permission hardening complete."
echo "========================================"
