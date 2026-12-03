#!/usr/bin/env bash
# First pass records paths and identities; second pass acts only on that inventory.
SECOND_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$SECOND_ROOT/service_helpers/second_pass_accounts.sh"

# Shared suffix list keeps the review scan and cleanup whitelist in sync.
MEDIA_EXTENSIONS=(
    .mp3 .flac .m4a .ogg .wav .wma .aac .aif .aiff .au .snd .mid .midi .mp2
    .mpa .mpega .opus .ra .ram .mov .mp4 .avi .mpg .mpeg .flv .wmv .asf .asx
    .wax .wmx .mkv .webm .m4v .3gp .vob .rm .rv .qt .swf .fli .flc .movie .mv
    .zip .tar.gz .deb .iso .rar .7z
)
PROHIBITED_FILES=(.rhosts .netrc .forward)

media_supported_path() {
    local candidate="${1,,}" extension
    for extension in "${MEDIA_EXTENSIONS[@]}"; do
        [[ "$candidate" == *"$extension" ]] && return 0
    done
    return 1
}

media_signature() {
    stat -c '%d:%i:%s:%Y:%Z' -- "$1"
}

prohibited_review() {
    local report="$SECOND_ROOT/log/prohibited_files.txt" inventory path signature name target
    prepare_review_logs "$report" || return 1
    inventory=$(mktemp) || return 1
    for target in /home /root; do
        [[ -d "$target" ]] || continue
        for name in "${PROHIBITED_FILES[@]}"; do
            find -P "$target" -name "$name" -type f -print0 >> "$inventory" || { rm -f "$inventory"; return 1; }
        done
    done
    [[ ! -e /etc/hosts.equiv ]] || printf '%s\0' /etc/hosts.equiv >> "$inventory"
    local temp
    temp=$(mktemp "$report.XXXXXX") || { rm -f "$inventory"; return 1; }
    printf '# Review inventory for prohibited files. NO FILES DELETED.\n# Remove or comment out lines for required files before confirm/delete mode.\n' > "$temp"
    while IFS= read -r -d '' path; do
        [[ "$path" == /home/* || "$path" == /root/* || "$path" == /etc/hosts.equiv ]] || continue
        signature=$(media_signature "$path") || { rm -f "$inventory" "$temp"; return 1; }
        printf '%s\t%s\n' "$signature" "$path" >> "$temp"
        log "FOUND prohibited file: $path"
    done < "$inventory"
    chmod 644 "$temp" && mv "$temp" "$report" || return 1
    rm -f "$inventory"
    log "AUDIT ONLY: prohibited-file inventory written to $report; no files deleted"
}

media_review() {
    local report="$SECOND_ROOT/log/media_files(2).txt" inventory path signature extension
    local -a find_patterns=()
    prepare_review_logs "$report" || return 1
    inventory=$(mktemp) || return 1
    local target=${MEDIA_ROOT:-/}
    target=$(realpath "$target") || return 1
    [[ -d "$target" ]] || return 1
    for extension in "${MEDIA_EXTENSIONS[@]}"; do
        ((${#find_patterns[@]})) && find_patterns+=(-o)
        find_patterns+=(-iname "*$extension")
    done
    prohibited_review || return 1
    # Include local /home partitions, but exclude remote/pseudo filesystems,
    # backups and conventional external mount directories.
    local -a excluded_fs=(-fstype nfs -o -fstype nfs4 -o -fstype cifs -o -fstype fuse.sshfs)
    if ! find -P "$target" \
        \( "${excluded_fs[@]}" -o -path /media -o -path /mnt -o -path /proc -o -path /sys -o -path /dev -o -path /run \
           -o -path /usr -o -path /lib -o -path /lib64 -o -path /opt -o -path /var/lib -o -path /snap -o -path /boot -o -path /etc \
           -o -path /var/backups -o -path "${CP_BACKUP_ROOT:-/var/backups/cyberpatriot}" -o -path /var/db/cyberpatriot -o -name .zfs \) -prune -o \
        -type f \( "${find_patterns[@]}" \) -print0 > "$inventory"; then
        rm -f "$inventory"; log 'FAILED media inventory; previous review log retained'; return 1
    fi
    local temp
    temp=$(mktemp "$report.XXXXXX") || return 1
    printf '# First-pass media inventory for main/run_all_2.sh. NO FILES DELETED.\n# Format: device:inode:size:mtime:ctime<TAB>absolute path\n# Remove or comment out entire lines for required files before running the second pass.\n' > "$temp"
    while IFS= read -r -d '' path; do
        # A plain editable line format cannot safely represent embedded newlines.
        if [[ "$path" == *$'\n'* || "$path" == *$'\r'* ]]; then
            printf '# MANUAL REVIEW unusual filename: %q\n' "$path" >> "$temp"; continue
        fi
        signature=$(media_signature "$path") || { rm -f "$inventory" "$temp"; return 1; }
        printf '%s\t%s\n' "$signature" "$path" >> "$temp"
    done < "$inventory"
    chmod 644 "$temp" && mv "$temp" "$report" || return 1
    rm -f "$inventory"
    log "AUDIT ONLY: media inventory written to $report; no media deleted"
}

media_cleanup() {
    local report="$SECOND_ROOT/log/media_files(2).txt" line signature path current resolved status=0
    [[ -f "$report" && ! -L "$report" ]] || { log 'FAILED: run the first-pass media inventory first'; return 1; }
    local -a paths=() signatures=()
    # Validate the entire review file before deleting any media.
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" && "$line" != \#* ]] || continue
        [[ "$line" == *$'\t'* ]] || return 1
        signature=${line%%$'\t'*}; path=${line#*$'\t'}
        [[ "$signature" =~ ^[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$ && "$path" == /* && "$path" != *$'\r'* ]] || return 1
        case "$path" in /proc/*|/sys/*|/dev/*|/run/*|/usr/*|/lib/*|/lib64/*|/opt/*|/var/lib/*|/snap/*|/boot/*|/etc/*|/var/backups/*|/var/db/cyberpatriot/*) log "FAILED protected media path: $path"; return 1;; esac
        [[ "$path" != "${CP_BACKUP_ROOT:-/var/backups/cyberpatriot}/"* ]] || { log 'FAILED media is inside the backup directory'; return 1; }
        if ! media_supported_path "$path"; then
            case "$path" in /home/*/.rhosts|/home/*/.netrc|/home/*/.forward|/root/.rhosts|/root/.netrc|/root/.forward|/etc/hosts.equiv) ;;
                *) return 1 ;;
            esac
        fi
        case "$path" in /home/*|/root/*|/etc/hosts.equiv) ;;
            *) log "FAILED prohibited path outside allowed locations: $path"; return 1 ;;
        esac
        if [[ ! -e "$path" && ! -L "$path" ]]; then log "ALREADY ABSENT: $path"; continue; fi
        resolved=$(realpath "$path") || return 1
        [[ "$resolved" == "$path" && ! -L "$path" && -f "$path" ]] || { log "FAILED changed/linked path: $path"; return 1; }
        current=$(media_signature "$path") || return 1
        [[ "$current" == "$signature" ]] || { log "FAILED media changed since inventory: $path; rerun the first pass"; return 1; }
        paths+=("$path"); signatures+=("$signature")
    done < "$report"
    if ((${#paths[@]} == 0)); then
        log 'NO CHANGES: no media removals remain in the reviewed log'
        return 0
    fi
    local i
    for ((i=0; i<${#paths[@]}; i++)); do
        path=${paths[i]}
        # Recheck immediately before the backup/removal as well.
        [[ ! -L "$path" && "$(realpath "$path")" == "$path" && "$(media_signature "$path")" == "${signatures[i]}" ]] || return 1
        backup_system_paths "$path" || return 1
        if rm -- "$path"; then log "DELETED reviewed file: $path; backup=$SYSTEM_BACKUP_DIR"
        else log "FAILED deleting reviewed file: $path"; status=1; fi
    done
    return "$status"
}
