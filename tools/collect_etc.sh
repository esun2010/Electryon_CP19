#!/bin/bash

# Collect selected Linux configuration into baseline/etc.

set -u

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo "ERROR: Run this script from inside the Electryon_CP19 repository."
    exit 1
}

source "$REPO_ROOT/service_helpers/distribution.sh"
load_distribution || {
    echo "ERROR: Select the installed Debian, Ubuntu, or Mint distribution before collecting /etc."
    exit 1
}

DEST="$REPO_ROOT/${CP_DISTRO}_etc"
MANIFEST="$DEST/collection_manifest.txt"

mkdir -p "$DEST"

if ! command -v rsync >/dev/null 2>&1; then
    echo "rsync is required. Install it with: sudo apt install rsync"
    exit 1
fi

# Individual configuration files
FILES=(
    /etc/adduser.conf
    /etc/anacrontab
    /etc/ca-certificates.conf
    /etc/crontab
    /etc/deluser.conf
    /etc/environment
    /etc/fstab
    /etc/group
    /etc/host.conf
    /etc/hosts
    /etc/hosts.allow
    /etc/hosts.deny
    /etc/hostname
    /etc/issue
    /etc/issue.net
    /etc/login.defs
    /etc/cron.allow
    /etc/bash.bashrc
    /etc/shells
    /etc/sudoers
    /etc/nftables.conf
    /etc/nsswitch.conf
    /etc/pam.conf
    /etc/profile
    /etc/sysctl.conf
)

# Configuration directories
DIRS=(
    /etc/apparmor
    /etc/apparmor.d
    /etc/apt
    /etc/binfmt.d
    /etc/cron.d
    /etc/cron.daily
    /etc/cron.hourly
    /etc/cron.monthly
    /etc/cron.weekly
    /etc/cron.yearly
    /etc/default
    /etc/depmod.d
    /etc/dpkg
    /etc/environment.d
    /etc/grub.d
    /etc/gdm3
    /etc/lightdm
    /etc/initramfs-tools
    /etc/ld.so.conf.d
    /etc/modprobe.d
    /etc/modules-load.d
    /etc/netplan
    /etc/network
    /etc/pam.d
    /etc/polkit-1
    /etc/profile.d
    /etc/rsyslog.d
    /etc/security
    /etc/sudoers.d
    /etc/systemd
    /etc/tmpfiles.d
    /etc/udev
    /etc/sysctl.d
    /etc/ufw
    /etc/skel
    /etc/samba
)

echo "Collecting configuration from /etc..."
echo "Repository: $REPO_ROOT"

{
    echo "Configuration collection"
    echo "Date: $(date)"
    echo "Hostname: $(hostname)"
    echo
} > "$MANIFEST"

copy_path() {
    local path="$1"
    local relative_path="${path#/}"
    local destination_path="$DEST/$relative_path"

    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        echo "[MISSING] $path" | tee -a "$MANIFEST"
        return
    fi

    # Preserve existing files and directories in the destination. For a
    # directory, rsync skips matching existing contents while still adding
    # any files that have not been collected yet.
    if [ -e "$destination_path" ] || [ -L "$destination_path" ]; then
        if [ -d "$path" ] && [ -d "$destination_path" ]; then
            echo "[EXISTS] $path (copying only missing contents)" | tee -a "$MANIFEST"
        else
            echo "[SKIPPED] $path (already exists in destination)" | tee -a "$MANIFEST"
            return
        fi
    fi

    if sudo rsync -aR \
        --ignore-existing \
        --exclude='*.key' \
        --exclude='*.keyfile' \
        --exclude='*.pem' \
        --exclude='ssh_host_*' \
        --exclude='auth.conf' \
        --exclude='auth.conf.d/' \
        "$path" "$DEST/"; then

        echo "[COPIED] $path" | tee -a "$MANIFEST"
    else
        echo "[ERROR] $path" | tee -a "$MANIFEST"
    fi
}

for path in "${FILES[@]}"; do
    copy_path "$path"
done

for path in "${DIRS[@]}"; do
    copy_path "$path"
done

# Restore ownership to the normal repository user.
sudo chown -R "$(id -u):$(id -g)" "$DEST"

echo
echo "Collection complete."
echo "Output: $DEST"
echo "Manifest: $MANIFEST"
