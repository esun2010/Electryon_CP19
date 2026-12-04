# Verify the mandatory checks after pam-auth-update merges profiles.
# Presence and ordering are checked instead of exact module counts and
# positions, so an extra profile (for example the authsucc reset) or a
# release-specific module order does not fail an otherwise valid stack.
{
    sub(/#.*/, "")
    if ($0 ~ /^[[:space:]]*$/) next
    line = $0
    sub(/^[[:space:]]*/, "", line)
    gsub(/[[:space:]]+/, " ", line)
    sub(/ $/, "", line)
    if ((FILENAME ~ /common-auth$/ && $1 != "auth") ||
        (FILENAME ~ /common-account$/ && $1 != "account") ||
        (FILENAME ~ /common-password$/ && $1 != "password")) bad=1
    if ($1 == "auth") {
        auth++
        if (strict && FILENAME ~ /common-auth$/ && $0 ~ /pam_unix\.so/ && $0 ~ /(^|[[:space:]])nullok(_secure)?([[:space:]]|$)/) bad=1
        if ($0 ~ /pam_faillock\.so/) faillock_auth++
    }
    if ($1 == "account") {
        if ($0 ~ /pam_faillock\.so/) faillock_account++
    }
    if ($1 == "password") {
        password++
        if ($0 ~ /pam_pwquality\.so/) {
            quality++
            quality_line=password
            if (line !~ /^password (requisite|required) pam_pwquality\.so( |$)/) bad=1
            if (strict && line !~ /(^| )enforce_for_root( |$)/) bad=1
            # retry affects prompting only. All policy values must come from the file.
            for (i=4; i<=NF; i++) if ($i !~ /^retry=[1-9][0-9]*$/) bad=1
        }
        if ($0 ~ /pam_pwhistory\.so/) {
            history++
            history_line=password
            if ($0 !~ /remember=5/ || $0 !~ /use_authtok/ || $0 !~ /enforce_for_root/) bad=1
        }
        if ($0 ~ /pam_unix\.so/) unix_line=password
    }
}
END {
    if (!faillock_auth || !faillock_account || !quality || bad) {
        print "PAM policy validation failed: failed-login, password quality, or null-password modules need review" > "/dev/stderr"
        exit 1
    }
    if (unix_line && quality_line >= unix_line) {
        print "PAM policy validation failed: password quality must run before pam_unix" > "/dev/stderr"
        exit 1
    }
    if (strict && (!history || !unix_line || history_line >= unix_line)) {
        print "PAM policy validation failed: password history must run before pam_unix" > "/dev/stderr"
        exit 1
    }
}
