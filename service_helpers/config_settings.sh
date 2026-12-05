#!/usr/bin/env bash
# Update one setting in a plain configuration file without moving it.
#
# Scenario files such as /etc/sysctl.conf, login.defs, pwquality.conf and
# faillock.conf already ship settings as commented examples. Appending a new
# value leaves the original line above it, which is both noisy and ambiguous.
# set_config_value() rewrites the first occurrence of the key where it stands,
# uncommenting it when needed, and appends the key only when it is absent.
# Settings whose value is empty (for example "silent" in faillock.conf) are
# written as a bare directive.
set_config_value() {
    # An explicitly empty separator means a bare directive (e.g. "silent").
    local file="$1" key="$2" value="$3" separator="${4- = }" temporary
    [[ -n "$file" && -n "$key" ]] || return 1
    [[ -f "$file" && ! -L "$file" ]] || return 1
    temporary=$(mktemp "${file}.XXXXXX") || return 1
    if ! awk -v key="$key" -v value="$value" -v separator="$separator" '
        BEGIN {
            # Accept only the layout the caller writes: "key = value",
            # "key value", or a bare flag. Prose comments that merely begin
            # with the key (e.g. login.defs "#\tUMASK\t\tDefault ...") are left
            # alone rather than turned into settings.
            if (separator == "") kind="flag"
            else if (index(separator, "=")) kind="equals"
            else kind="space"
        }
        {
            line=$0
            stripped=line
            sub(/^[[:space:]]+/, "", stripped)
            commented=0
            if (substr(stripped, 1, 1) == "#") {
                commented=1
                sub(/^#[[:space:]]*/, "", stripped)
            }
            # The key must be the whole directive name, never a prefix of
            # another setting.
            matches=0
            if (substr(stripped, 1, length(key)) == key) {
                rest=substr(stripped, length(key) + 1)
                if (kind == "equals") {
                    if (rest ~ /^[[:space:]]*=/) matches=1
                } else if (kind == "space") {
                    # One value token, optionally followed by a trailing comment.
                    if (rest ~ /^[[:space:]]+[^[:space:]#]+[[:space:]]*(#.*)?$/) matches=1
                } else if (rest ~ /^[[:space:]]*(#.*)?$/) {
                    matches=1
                }
            }
            if (matches) {
                if (!written) {
                    print (value == "" ? key : key separator value)
                    written=1
                    next
                }
                # Later active duplicates could override the line above.
                if (!commented) next
            }
            print
        }
        END { if (!written) print (value == "" ? key : key separator value) }
    ' "$file" > "$temporary"; then
        rm -f "$temporary"; return 1
    fi
    # Rewrite the original inode so ownership and permissions are preserved.
    cat "$temporary" > "$file" || { rm -f "$temporary"; return 1; }
    rm -f "$temporary"
}
