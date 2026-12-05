#!/usr/bin/env bash
# Shared local-account audit and explicitly invoked second-pass cleanup.
SECOND_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$SECOND_ROOT/config/logging.sh"
source "$SECOND_ROOT/service_helpers/authorized_accounts.sh"

account_platform_init() {
    [[ $(id -u) == 0 ]] || { echo 'Run as root.' >&2; return 1; }
}

prepare_review_logs() {
    [[ ! -L "$SECOND_ROOT/log" ]] || return 1
    (umask 077; mkdir -p "$SECOND_ROOT/log") || return 1
    local file
    for file in "$@"; do
        [[ ! -L "$file" && ( ! -e "$file" || -f "$file" ) ]] || return 1
    done
}

local_account_records() {
    cat /etc/passwd
}

next_available_account_uid() {
    local minimum=1000 candidate
    if [[ -r /etc/login.defs ]]; then
        candidate=$(awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { value=$2 } END { if (value != "") print value }' /etc/login.defs)
        [[ "$candidate" =~ ^[0-9]+$ ]] && minimum=$candidate
    fi
    candidate=$minimum
    while :; do
        if ! awk -F: -v uid="$candidate" '$3 == uid { found=1 } END { exit !found }' <<< "$ACCOUNT_RECORDS" \
            && ! getent passwd "$candidate" >/dev/null 2>&1; then
            printf '%s\n' "$candidate"
            return 0
        fi
        ((candidate += 1))
    done
}

passwd_metadata() {
    stat -c '%u:%g:%a' /etc/passwd
}

restore_passwd_backup() {
    local backup="$SYSTEM_BACKUP_DIR/files/etc/passwd" temporary
    [[ -f "$backup" && ! -L "$backup" ]] || { log 'FAILED: no safe /etc/passwd backup is available for recovery'; return 1; }
    temporary=$(mktemp /etc/.passwd.restore.XXXXXX) || return 1
    if ! cp -p "$backup" "$temporary" || ! mv -f "$temporary" /etc/passwd; then
        rm -f "$temporary"
        log 'FAILED restoring /etc/passwd from the pre-remediation backup'
        return 1
    fi
    log "RESTORED /etc/passwd from $backup after a failed UID correction"
}

# Primary groups that are safe to assign to a non-root account. GID 0 is the
# root group, so it is never chosen.
next_safe_primary_gid() {
    local name="$1" candidate gid
    for candidate in "$name" users nogroup; do
        getent group "$candidate" >/dev/null 2>&1 || continue
        gid=$(getent group "$candidate" | awk -F: '{ print $3; exit }')
        [[ "$gid" =~ ^[0-9]+$ ]] || continue
        ((gid != 0)) || continue
        printf '%s\n' "$gid"
        return 0
    done
    return 1
}

# vipw runs $EDITOR through the shell, so a wrapper keeps working even when the
# helper lost its execute bit (for example a repository copied from an archive).
vipw_editor_wrapper() {
    local python wrapper
    python=$(command -v python3) || return 1
    wrapper=$(mktemp "${TMPDIR:-/tmp}/cyberpatriot-vipw-editor.XXXXXX") || return 1
    if ! printf '#!/bin/sh\nexec "%s" "%s" "$@"\n' "$python" "$SECOND_ROOT/service_helpers/vipw_uid_editor.py" > "$wrapper" \
        || ! chmod 700 "$wrapper"; then
        rm -f "$wrapper"
        return 1
    fi
    printf '%s\n' "$wrapper"
}

# Fallback for environments where vipw cannot run at all.
correct_identity_with_usermod() {
    local name="$1" uid="$2" gid="$3" group record actual_uid actual_gid
    command -v usermod >/dev/null 2>&1 || return 1
    if [[ -n "$gid" ]]; then
        group=$(getent group "$gid" 2>/dev/null | awk -F: '{ print $1; exit }')
        [[ -n "$group" ]] || return 1
        usermod -u "$uid" -g "$group" "$name" || return 1
    else
        usermod -u "$uid" "$name" || return 1
    fi
    record=$(local_account_records | awk -F: -v name="$name" '$1 == name { print $3 ":" $4; exit }')
    IFS=: read -r actual_uid actual_gid <<< "$record"
    [[ "$actual_uid" == "$uid" ]] || return 1
    [[ -z "$gid" || "$actual_gid" == "$gid" ]]
}

reassign_uid_zero_users() {
    local name uid gid next_uid next_gid wrapper metadata_before metadata_after editor validator
    local -a check
    editor="$SECOND_ROOT/service_helpers/vipw_uid_editor.py"
    validator="$editor"
    [[ -f "$editor" && -r "$editor" ]] || { log "FAILED: vipw editor helper is unavailable: $editor"; return 1; }
    ACCOUNT_RECORDS=$(local_account_records) || return 1
    if ! awk -F: '$3 == 0 && $1 != "root" { found=1 } END { exit !found }' <<< "$ACCOUNT_RECORDS"; then
        log 'Identity audit complete: root is the only UID-zero account'
        return 0
    fi
    command -v vipw >/dev/null 2>&1 || { log 'FAILED: vipw is required to correct non-root UID-zero accounts'; return 1; }
    command -v python3 >/dev/null 2>&1 || { log 'FAILED: python3 is required to validate vipw account changes'; return 1; }
    wrapper=$(vipw_editor_wrapper) || { log 'FAILED creating the vipw editor wrapper'; return 1; }
    metadata_before=$(passwd_metadata) || { rm -f "$wrapper"; log 'FAILED reading /etc/passwd ownership and permissions'; return 1; }
    backup_account_databases || { rm -f "$wrapper"; return 1; }
    local backup_dir="$SYSTEM_BACKUP_DIR"
    while IFS=: read -r name _ uid gid _ _ _; do
        [[ "$name" != root && "$uid" == 0 ]] || continue
        next_uid=$(next_available_account_uid) || {
            rm -f "$wrapper"
            log "FAILED finding an available UID for $name"
            restore_passwd_backup || return 1
            return 1
        }
        next_gid=''
        if [[ "$gid" == 0 ]]; then
            if ! next_gid=$(next_safe_primary_gid "$name"); then
                next_gid=''
                log "WARNING: no non-root primary group is available for $name; its primary GID stays 0"
            fi
        fi
        check=(--validate /etc/passwd --user "$name" --uid "$next_uid")
        [[ -z "$next_gid" ]] || check+=(--gid "$next_gid")
        if ! CP_VIPW_USERNAME="$name" CP_VIPW_UID="$next_uid" CP_VIPW_GID="$next_gid" EDITOR="$wrapper" VISUAL="$wrapper" vipw; then
            log "FAILED vipw correction for non-root UID-zero account $name; retrying with usermod; backup=$backup_dir"
            if ! correct_identity_with_usermod "$name" "$next_uid" "$next_gid"; then
                rm -f "$wrapper"
                log "FAILED correcting $name with vipw or usermod; backup=$backup_dir; change its UID manually with usermod -u <uid> $name"
                restore_passwd_backup || return 1
                return 1
            fi
        fi
        if ! python3 "$validator" "${check[@]}"; then
            rm -f "$wrapper"
            log "FAILED validating /etc/passwd after correcting $name; restoring the pre-remediation backup"
            restore_passwd_backup || return 1
            return 1
        fi
        metadata_after=$(passwd_metadata) || {
            rm -f "$wrapper"
            log 'FAILED reading /etc/passwd metadata after the correction; restoring backup'
            restore_passwd_backup || return 1
            return 1
        }
        if [[ "$metadata_after" != "$metadata_before" ]]; then
            rm -f "$wrapper"
            log "FAILED: the correction changed /etc/passwd ownership or permissions (before=$metadata_before after=$metadata_after); restoring backup"
            restore_passwd_backup || return 1
            return 1
        fi
        UID_ZERO_CHANGES[$name]=$next_uid
        if [[ -n "$next_gid" ]]; then
            log "CORRECTED UID-zero account: $name now uses available UID $next_uid and primary GID $next_gid; username, home, shell, and supplementary groups were preserved; backup=$backup_dir"
        else
            log "CORRECTED UID-zero account: $name now uses available UID $next_uid; username, GID, home, shell, and group memberships were preserved; backup=$backup_dir"
        fi
        ACCOUNT_RECORDS=$(local_account_records) || {
            rm -f "$wrapper"
            log 'FAILED rereading the account database after the correction; restoring backup'
            restore_passwd_backup || return 1
            return 1
        }
    done <<< "$ACCOUNT_RECORDS"
    rm -f "$wrapper"
    if ! python3 "$validator" --validate /etc/passwd --final; then
        log 'FAILED final validation: /etc/passwd is invalid or a non-root UID-zero account remains; restoring the pre-remediation backup'
        restore_passwd_backup || return 1
        return 1
    fi
    ACCOUNT_RECORDS=$(local_account_records) || return 1
}

load_authorized_accounts() {
    parse_authorized_accounts "$SECOND_ROOT/input/authorized_accounts.txt" || return 1
    AUTH_USERS=(); AUTH_ADMINS=()
    local name
    for name in "${!AUTHORIZED_USERS[@]}"; do AUTH_USERS["$name"]=1; done
    for name in "${!AUTHORIZED_ADMINS[@]}"; do AUTH_ADMINS["$name"]=1; done
    local real_admin=0 uid
    for name in "${!AUTH_ADMINS[@]}"; do
        [[ "$name" == root ]] || real_admin=1
        AUTH_USERS["$name"]=1
    done
    ((real_admin)) || { log 'FAILED: list at least one authorized non-root administrator before generating or applying cleanup'; return 1; }
    AUTH_USERS[root]=1; AUTH_ADMINS[root]=1
    for name in "${!AUTH_USERS[@]}"; do
        awk -F: -v name="$name" '$1==name {found=1} END {exit !found}' <<< "$ACCOUNT_RECORDS" || {
            log "FAILED authorized account does not exist locally: $name"; return 1;
        }
        uid=$(awk -F: -v name="$name" '$1==name {print $3; exit}' <<< "$ACCOUNT_RECORDS")
        [[ "$name" == root || "$uid" != 0 ]] || { log "FAILED unexpected authorized UID-zero alias: $name"; return 1; }
    done
}

privileged_group() {
    case "$1" in root|sudo|wheel|admin|docker|lxd|incus-admin|disk) return 0;; *) return 1;; esac
}

# Local sudoers policy: the main file plus its drop-ins. Override only for an
# isolated test.
: "${CP_SUDOERS_FILES:=/etc/sudoers /etc/sudoers.d/*}"

# Administrative privilege comes from a rule that names the account or one of
# its groups. The policy is read as text because asking sudo to list another
# user's privileges exits successfully even when it answers "not allowed", and
# because a wildcard rule covers every account and so cannot be reported as a
# finding about one of them.
has_sudoers_grant() {
    local user="$1" groups="$2" file group specs
    specs="$user"
    for group in $groups; do specs+=",%$group"; done
    for file in $CP_SUDOERS_FILES; do
        [[ -f "$file" && ! -L "$file" ]] || continue
        if awk -v specs="$specs" '
            function trim(text) { sub(/^[[:space:]]+/, "", text); sub(/[[:space:]]+$/, "", text); return text }
            function grants(line,    at, rest, users, wanted, tokens, count, total, i, j, token) {
                line = trim(line)
                if (line == "" || line ~ /^#/) return 0
                # Defaults and alias definitions are not per-account rules.
                if (line ~ /^Defaults([[:space:]:@!>]|$)/) return 0
                if (line ~ /^(User|Runas|Host|Cmnd)_Alias([[:space:]=]|$)/) return 0
                at = index(line, "=")
                if (at < 2) return 0
                # A rule that grants nothing but denies every command is not access.
                rest = trim(substr(line, at + 1))
                if (rest ~ /^(\([^)]*\)[[:space:]]*)?!ALL[[:space:]]*$/) return 0
                # The user list is everything before the trailing host list.
                users = trim(substr(line, 1, at - 1))
                if (users !~ /[[:space:]]/) return 0
                sub(/[[:space:]]+[^[:space:]]+$/, "", users)
                count = split(specs, wanted, ",")
                total = split(users, tokens, ",")
                for (i = 1; i <= total; i++) {
                    token = trim(tokens[i])
                    if (token == "" || token ~ /^!/) continue
                    # A wildcard grants every account; that rule needs its own
                    # review instead of a finding for each account it covers.
                    if (token == "ALL") continue
                    for (j = 1; j <= count; j++) if (token == wanted[j]) return 1
                }
                return 0
            }
            {
                text = $0
                if (substr(text, length(text), 1) == "\\") {
                    buffer = buffer " " substr(text, 1, length(text) - 1)
                    next
                }
                buffer = buffer " " text
                if (grants(buffer)) { found = 1; exit 0 }
                buffer = ""
            }
            END { if (!found) found = grants(buffer); exit (found ? 0 : 1) }
        ' "$file"; then return 0; fi
    done
    return 1
}

has_admin_access() {
    local user="$1" uid="$2" groups group config token
    [[ "$uid" != 0 ]] || return 0
    groups=$(id -nG "$user") || return 2
    for group in $groups; do privileged_group "$group" && return 0; done
    has_sudoers_grant "$user" "$groups" && return 0
    for config in /etc/doas.conf; do
        [[ -f "$config" ]] || continue
        for token in "$user" $groups; do
            if awk -v user="$user" -v token="$token" '
                $1=="permit" {for(i=2;i<=NF;i++) if($i==user || $i==":" token) found=1}
                END {exit !found}' "$config"; then return 0; fi
        done
    done
    return 1
}

# Unsafe identity report. The /etc/passwd and /etc/group snapshots are passed
# in so the findings show the accounts as they were before any UID-0 correction;
# UID_ZERO_CHANGES then annotates each corrected account with its new UID.
write_unsafe_users_report() {
    local target="$1" accounts="$2" groups="$3" temporary name uid
    temporary=$(mktemp "$target.XXXXXX") || return 1
    if ! {
        printf '# Unsafe local accounts: UID 0 accounts, duplicate UIDs, duplicate usernames, duplicate GIDs and duplicate group names.\n'
        printf '# UID 0 accounts (root is expected): username<TAB>UID<TAB>result\n'
        while IFS=: read -r name _ uid _; do
            [[ "$uid" == 0 ]] || continue
            if [[ -n "${UID_ZERO_CHANGES[$name]:-}" ]]; then
                printf '%s\t%s\tchanged to UID %s\n' "$name" "$uid" "${UID_ZERO_CHANGES[$name]}"
            else
                printf '%s\t%s\n' "$name" "$uid"
            fi
        done <<< "$accounts"
        printf '# Duplicate UIDs: UID<TAB>accounts sharing it\n'
        awk -F: '{ names[$3] = names[$3] " " $1; seen[$3]++ }
            END { for (uid in seen) if (seen[uid] > 1) print uid "\t" substr(names[uid], 2) }' <<< "$accounts" | sort -n
        printf '# Duplicate usernames:\n'
        cut -d: -f1 <<< "$accounts" | sort | uniq -d
        printf '# Duplicate GIDs: GID<TAB>groups sharing it\n'
        awk -F: '{ names[$3] = names[$3] " " $1; seen[$3]++ }
            END { for (gid in seen) if (seen[gid] > 1) print gid "\t" substr(names[gid], 2) }' <<< "$groups" | sort -n
        printf '# Duplicate group names:\n'
        cut -d: -f1 <<< "$groups" | sort | uniq -d
    } > "$temporary"; then
        rm -f "$temporary"; return 1
    fi
    chmod 644 "$temporary" || { rm -f "$temporary"; return 1; }
    mv "$temporary" "$target" || { rm -f "$temporary"; return 1; }
}

account_review() {
    local users="$SECOND_ROOT/log/unauth_users(2).txt" admins="$SECOND_ROOT/log/unauth_admins(2).txt"
    local unsafe="$SECOND_ROOT/log/unsafe_users.txt"
    local name uid gid shell status tmp_users tmp_admins found_accounts found_groups correction_status=0
    prepare_review_logs "$users" "$admins" "$unsafe" || return 1
    # Record the unsafe identities before UID-0 accounts are corrected, then
    # rewrite the report so each changed account shows its new UID.
    found_accounts=$(local_account_records) || return 1
    found_groups=$(cat /etc/group) || return 1
    write_unsafe_users_report "$unsafe" "$found_accounts" "$found_groups" || return 1
    if ! reassign_uid_zero_users; then
        correction_status=1
        log 'FAILED: automatic UID-zero correction did not complete; continuing the audit so the affected accounts are still reported'
    fi
    load_authorized_accounts || return 1
    tmp_users=$(mktemp "$users.XXXXXX") || return 1
    tmp_admins=$(mktemp "$admins.XXXXXX") || return 1
    printf '# Second-pass user deletion candidates: username<TAB>UID. Remove or comment out lines to retain accounts.\n' > "$tmp_users"
    printf '# Second-pass administrator revocation candidates: username<TAB>UID. Remove or comment out lines to retain administrator access.\n' > "$tmp_admins"
    while IFS=: read -r name _ uid gid _ _ shell; do
        [[ -n "$name" && "$name" != root ]] || continue
        [[ "$uid" =~ ^[0-9]+$ ]] || return 1
        if [[ -z "${AUTH_USERS[$name]:-}" ]] && { ((uid == 0)) || { ((uid != 65534)) && [[ "$shell" != */nologin && "$shell" != */false && "$shell" != */sync && "$shell" != */halt && "$shell" != */shutdown ]]; }; }; then
            printf '%s\t%s\n' "$name" "$uid" >> "$tmp_users"
        elif [[ -z "${AUTH_ADMINS[$name]:-}" ]]; then
            status=0; has_admin_access "$name" "$uid" || status=$?
            ((status < 2)) || { rm -f "$tmp_users" "$tmp_admins"; return 1; }
            ((status)) || printf '%s\t%s\n' "$name" "$uid" >> "$tmp_admins"
        fi
    done <<< "$ACCOUNT_RECORDS"
    chmod 644 "$tmp_users" "$tmp_admins" || return 1
    mv "$tmp_users" "$users" && mv "$tmp_admins" "$admins" || return 1
    write_unsafe_users_report "$unsafe" "$found_accounts" "$found_groups" || return 1
    if ((correction_status)); then
        log "AUDIT complete with a FAILED UID-zero correction: review $users, $admins and $unsafe, correct any remaining non-root UID 0 account with usermod -u <uid> <name>, then run main/run_all_2.sh"
    else
        log "AUDIT complete: review $users, $admins and $unsafe, then run main/run_all_2.sh; non-root UID-zero accounts, including a root primary group, were corrected automatically when present"
    fi
    return "$correction_status"
}

load_review_candidates() {
    local file="$1" kind="$2" line name uid extra record actual
    [[ -f "$file" && ! -L "$file" ]] || { log "FAILED: run the first-pass $kind audit first"; return 1; }
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" && "$line" != \#* ]] || continue
        read -r name uid extra <<< "$line"
        [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_.-]*\$?$ && "$uid" =~ ^[0-9]+$ && -z "$extra" ]] || {
            log "FAILED invalid review entry in $file"; return 1;
        }
        if [[ "$uid" == 0 ]]; then
            log "REVIEW: skipped UID-zero account from cleanup: $name"
            continue
        fi
        [[ "$name" != root ]] || { log 'REVIEW: skipped root account from cleanup'; continue; }
        if [[ "$kind" == users && -n "${AUTH_USERS[$name]:-}" ]] || [[ "$kind" == admins && -n "${AUTH_ADMINS[$name]:-}" ]]; then
            log "PRESERVED now-authorized account: $name"; continue
        fi
        record=$(awk -F: -v name="$name" '$1==name {print; exit}' <<< "$ACCOUNT_RECORDS")
        [[ -n "$record" ]] || { log "ALREADY ABSENT: $name"; continue; }
        IFS=: read -r _ _ actual _ <<< "$record"
        [[ "$actual" == "$uid" ]] || { log "FAILED account identity changed: $name; rerun the audit"; return 1; }
        [[ "$name" != "${SUDO_USER:-root}" && "$name" != "${DOAS_USER:-root}" ]] || {
            log "FAILED: refusing to alter the account running this cleanup: $name"; return 1;
        }
        if [[ "$kind" == users ]]; then DELETE_USERS["$name"]=$uid
        else REVOKE_ADMINS["$name"]=$uid; fi
    done < "$file"
}

remove_admin_groups() {
    local user="$1" group groups primary keep='' own_group
    primary=$(id -gn "$user") || return 1
    groups=$(id -nG "$user") || return 1
    backup_account_databases || return 1
    if privileged_group "$primary"; then
        own_group="$user"
        if ! getent group "$own_group" >/dev/null; then
            groupadd "$own_group" || return 1
        fi
        privileged_group "$own_group" && { log "FAILED no safe primary group for $user"; return 1; }
        usermod -g "$own_group" "$user" || return 1
    fi
    for group in $groups; do privileged_group "$group" || keep+="${keep:+,}$group"; done
    usermod -G "$keep" "$user" || return 1
    groups=$(id -nG "$user") || return 1
    for group in $groups; do privileged_group "$group" && { log "FAILED privileged group remains for $user"; return 1; }; done
    log "REMOVED privileged group memberships: $user"
}

revoke_local_sudo() {
    local config=/etc/sudoers candidate user previous
    [[ -e "$config" ]] || return 0
    [[ -f "$config" && ! -L "$config" ]] || return 1
    command -v visudo >/dev/null || return 1
    visudo -c || return 1
    candidate=$(mktemp) || return 1
    cp -p "$config" "$candidate" || return 1
    # Last matching command rule wins, including after existing include directives.
    printf '\n# Second-pass administrator revocations\n' >> "$candidate"
    for user in "${!REVOKE_ADMINS[@]}"; do printf '%s ALL=(ALL:ALL) !ALL\n' "$user" >> "$candidate"; done
    visudo -cf "$candidate" || { rm -f "$candidate"; return 1; }
    backup_system_paths "$config" || return 1
    previous="$SYSTEM_BACKUP_DIR/files$config"
    cat "$candidate" > "$config" || return 1
    rm -f "$candidate"
    if ! visudo -c; then cp -p "$previous" "$config"; return 1; fi
    log 'REVOKED local sudo grants for reviewed unauthorized administrators; other grants retained'
}

revoke_local_doas() {
    local config candidate user previous
    for config in /etc/doas.conf; do
        [[ -e "$config" ]] || continue
        [[ -f "$config" && ! -L "$config" ]] || return 1
        command -v doas >/dev/null || return 1
        candidate=$(mktemp) || return 1
        cp -p "$config" "$candidate" || return 1
        printf '\n# Second-pass administrator revocations\n' >> "$candidate"
        for user in "${!REVOKE_ADMINS[@]}"; do printf 'deny %s\n' "$user" >> "$candidate"; done
        doas -C "$candidate" || { rm -f "$candidate"; return 1; }
        backup_system_paths "$config" || return 1
        previous="$SYSTEM_BACKUP_DIR/files$config"
        if ! cat "$candidate" > "$config" || ! doas -C "$config"; then cp -p "$previous" "$config"; rm -f "$candidate"; return 1; fi
        rm -f "$candidate"
        log "REVOKED reviewed users' local doas access: $config"
    done
}

account_cleanup() {
    local user uid status=0
    declare -gA DELETE_USERS=() REVOKE_ADMINS=()
    reassign_uid_zero_users || return 1
    load_authorized_accounts || return 1
    load_review_candidates "$SECOND_ROOT/log/unauth_users(2).txt" users || return 1
    load_review_candidates "$SECOND_ROOT/log/unauth_admins(2).txt" admins || return 1
    # These reviewed lists are the only source of mutation targets. Never
    # regenerate them here or derive a global administrator allowlist from input/.
    if ((${#DELETE_USERS[@]} == 0 && ${#REVOKE_ADMINS[@]} == 0)); then
        log 'NO CHANGES: no user deletions or administrator revocations remain in the reviewed logs'
        return 0
    fi
    # Apply and validate privilege policy before deleting any account.
    if ((${#REVOKE_ADMINS[@]})); then
        revoke_local_sudo || return 1
        revoke_local_doas || return 1
        for user in "${!REVOKE_ADMINS[@]}"; do
            [[ -z "${DELETE_USERS[$user]:-}" ]] || continue
            remove_admin_groups "$user" || return 1
            log "DEMOTED unauthorized administrator: $user; existing sessions must log out"
        done
    fi
    for user in "${!DELETE_USERS[@]}"; do
        backup_account_databases || return 1
        # No -r/-f: keep home files and refuse unsafe forced deletion of active users.
        userdel "$user" || { log "FAILED deleting $user (log out active sessions and retry)"; status=1; continue; }
        if local_account_records | awk -F: -v name="$user" '$1==name {found=1} END {exit !found}'; then
            log "FAILED account still exists: $user"; status=1
        else log "DELETED unauthorized account: $user (home directory retained)"; fi
    done
    return "$status"
}

declare -A AUTH_USERS=() AUTH_ADMINS=()
declare -gA UID_ZERO_CHANGES=()
