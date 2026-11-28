#!/bin/bash

# Collect binaries from the system bin directories into the distro folder.

set -u

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo "ERROR: Run this script from inside the Electryon_CP19 repository."
    exit 1
}

source "$REPO_ROOT/service_helpers/distribution.sh"
load_distribution || {
    echo "ERROR: Select the installed Debian, Ubuntu, or Mint distribution before collecting binaries."
    exit 1
}

DEST="$REPO_ROOT/baseline/${CP_DISTRO}_bin"

mkdir -p "$DEST"

if ! command -v rsync >/dev/null 2>&1; then
    echo "rsync is required. Install it with: sudo apt install rsync"
    exit 1
fi

# Binary directories (stored under baseline/${CP_DISTRO}_bin with the original path preserved)
BIN_DIRS=(
    /bin
    /sbin
    /usr/bin
    /usr/sbin
    /usr/local/bin
    /usr/local/sbin
)

echo "Collecting binaries..."
echo "Repository: $REPO_ROOT"

copy_bin_dir() {
    local path="$1"
    local destination_path="$DEST$path"

    if [ ! -e "$path" ]; then
        echo "[MISSING] $path"
        return
    fi

    mkdir -p "$destination_path"

    # Trailing slashes copy the directory contents (and resolve /bin -> /usr/bin
    # style symlinks) into the matching path under the bin folder.
    if sudo rsync -a "$path/" "$destination_path/"; then
        echo "[COPIED] $path -> $destination_path"
    else
        echo "[ERROR] $path"
    fi
}

for path in "${BIN_DIRS[@]}"; do
    copy_bin_dir "$path"
done

# Restore ownership to the normal repository user.
sudo chown -R "$(id -u):$(id -g)" "$DEST"

echo
echo "Collection complete."
echo "Output: $DEST"
