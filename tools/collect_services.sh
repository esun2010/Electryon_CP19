#!/bin/bash

# Collect selected service configuration from /etc into baseline/services.

set -u

usage() {
    echo "Usage: $0 -db | -sql" >&2
    echo "  -db   Collect /etc/mysql into baseline/services/mariadb" >&2
    echo "  -sql  Collect /etc/mysql into baseline/services/sql" >&2
}

if [[ $# -ne 1 ]]; then
    usage
    exit 2
fi

case "$1" in
    -db) DB_DEST=mariadb ;;
    -sql) DB_DEST=sql ;;
    *) usage; exit 2 ;;
esac

set -u

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo "ERROR: Run this script from inside the Electryon_CP19 repository."
    exit 1
}

DEST="$REPO_ROOT/baseline/services"

if ! command -v rsync >/dev/null 2>&1; then
    echo "rsync is required. Install it with: sudo apt install rsync"
    exit 1
fi

# Service directories are copied into their matching service folder. Extra
# files are stored by their path below /etc, so services can collect config
# from several locations without losing the original layout.
declare -A SERVICE_DIRS=(
    [apache2]="/etc/apache2"
    [ssh]="/etc/ssh"
    [samba]="/etc/samba"
    [ftp]=""
    [nginx]="/etc/nginx"
    [ufw]="/etc/ufw"
)

declare -A SERVICE_FILES=(
    [ssh]="/etc/default/ssh /etc/pam.d/sshd"
    [samba]="/etc/pam.d/samba /etc/default/samba /etc/logrotate.d/samba"
    [ftp]="/etc/vsftpd.conf /etc/ftpusers /etc/vsftpd.user_list /etc/pam.d/vsftpd /etc/default/vsftpd /etc/logrotate.d/vsftpd"
    [ufw]="/etc/default/ufw /etc/logrotate.d/ufw"
)

echo "Collecting service configuration..."
echo "Repository: $REPO_ROOT"
echo "Database destination: $DEST/$DB_DEST"

copy_path() {
    local service="$1" path="$2" destination="$3"

    if [[ ! -e "$path" && ! -L "$path" ]]; then
        echo "[MISSING] $path"
        return
    fi

    if [[ -e "$destination" || -L "$destination" ]]; then
        echo "[SKIPPED] $path (already exists in destination)"
        return
    fi

    mkdir -p "$(dirname "$destination")"
    if sudo rsync -a "$path" "$destination"; then
        echo "[COPIED] $path -> $destination"
    else
        echo "[ERROR] $path"
    fi
}

copy_service_dir() {
    local service="$1" path="$2" destination="${3:-$DEST/$1}"

    if [[ ! -e "$path" && ! -L "$path" ]]; then
        echo "[MISSING] $path"
        return
    fi

    mkdir -p "$(dirname "$destination")" "$destination"
    if sudo rsync -a --ignore-existing "$path/" "$destination/"; then
        echo "[COPIED] $path -> $destination (existing files kept)"
    else
        echo "[ERROR] $path"
    fi
}

for service in apache2 ssh samba ftp nginx ufw; do
    dir="${SERVICE_DIRS[$service]}"
    [[ -z "$dir" ]] || copy_service_dir "$service" "$dir"

    for path in ${SERVICE_FILES[$service]:-}; do
        relative_path="${path#/etc/}"
        copy_path "$service" "$path" "$DEST/$service/$relative_path"
    done
done

# UFW also has executable support files outside /etc; keep their source paths
# beneath the service folder to distinguish them from /etc/ufw configuration.
copy_service_dir ufw /lib/ufw "$DEST/ufw/lib/ufw"
copy_service_dir ufw /usr/lib/ufw "$DEST/ufw/usr/lib/ufw"

# MariaDB and MySQL cannot be installed together in this setup. The selected
# flag determines which service folder receives the shared /etc/mysql config.
copy_service_dir "$DB_DEST" /etc/mysql

sudo chown -R "$(id -u):$(id -g)" "$DEST"

echo
echo "Collection complete."
echo "Output: $DEST"
