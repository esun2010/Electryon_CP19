#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT_DIR/config/logging.sh"
source "$ROOT_DIR/service_helpers/distribution.sh"
source "$ROOT_DIR/service_helpers/permissions.sh"
[[ $EUID -eq 0 ]] || { echo 'Run this service script as root.' >&2; exit 1; }
[[ $(uname -s) == Linux ]] || { echo 'SSH setup script supports Ubuntu, Debian, and Mint.' >&2; exit 1; }
init_logging
load_distribution || exit 1
command -v apt-get >/dev/null && command -v sshd >/dev/null || { log 'FAILED required apt-get/sshd command missing'; exit 1; }
dpkg-query -W -f='${db:Status-Status}' openssh-server 2>/dev/null | grep -qx installed || {
    backup_package_configuration || exit 1
    DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server || exit 1
}
config=/etc/ssh/sshd_config
dropin_dir=/etc/ssh/sshd_config.d
dropin="$dropin_dir/00-cyberpatriot.conf"
[[ -f "$config" && ! -L "$config" && ! -L "$dropin_dir" && ! -L "$dropin" ]] || { log 'FAILED unexpected SSH config layout'; exit 1; }
backup_system_paths "$config" "$dropin_dir" || exit 1
saved_config="$SYSTEM_BACKUP_DIR/files$config"
saved_dropin="$SYSTEM_BACKUP_DIR/files$dropin"
had_dropin=0; [[ ! -f "$dropin" ]] || had_dropin=1
install -d -o root -g root -m 755 "$dropin_dir"
temporary=$(mktemp "$dropin_dir/.00-cyberpatriot.XXXXXX")
trap 'status=$?; rm -f -- "$temporary"; log "END exit=$status"' EXIT
cat > "$temporary" <<'SSH'
# Managed SSH hardening. Loaded before vendor fragments.
PermitRootLogin no
MaxAuthTries 4
PermitEmptyPasswords no
X11Forwarding no
HostbasedAuthentication no
PermitUserEnvironment no
LoginGraceTime 60
SSH
chown root:root "$temporary" && chmod 600 "$temporary" && mv -f -- "$temporary" "$dropin" || exit 1
# Place the include first so its values precede vendor settings and Match blocks.
temporary=$(mktemp /etc/ssh/.sshd_config.XXXXXX)
{ printf 'Include /etc/ssh/sshd_config.d/*.conf\n'; awk '!/^[[:space:]]*Include[[:space:]]+\/etc\/ssh\/sshd_config\.d\/\*\.conf([[:space:]]|$)/' "$config"; } > "$temporary"
chown root:root "$temporary" && chmod 600 "$temporary" && mv -f -- "$temporary" "$config" || exit 1
restore_ssh() {
    cp -p -- "$saved_config" "$config"
    if ((had_dropin)); then cp -p -- "$saved_dropin" "$dropin"; else rm -f -- "$dropin"; fi
}
if ! /usr/sbin/sshd -t; then restore_ssh; log 'FAILED SSH config validation; restored original'; exit 1; fi
effective=$(/usr/sbin/sshd -T) || { restore_ssh; exit 1; }
for setting in 'permitrootlogin no' 'maxauthtries 4' 'permitemptypasswords no' 'x11forwarding no' 'hostbasedauthentication no' 'permituserenvironment no' 'logingracetime 60'; do
    grep -qx "$setting" <<< "$effective" || { restore_ssh; log "FAILED effective SSH setting: $setting"; exit 1; }
done
secure_service_permissions ssh || { restore_ssh; exit 1; }
unit=$(distribution_service_unit ssh) || { restore_ssh; exit 1; }
systemctl enable "$unit" && systemctl reload-or-restart "$unit" || { restore_ssh; exit 1; }
systemctl is-active --quiet "$unit" || { restore_ssh; exit 1; }
log "CONFIGURED and enabled $unit with SSH hardening drop-in"
