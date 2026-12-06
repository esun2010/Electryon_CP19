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
        (FILENAME ~ /common-password$/ && $1 != "password")) mark_bad()
    if ($1 == "auth") {
        auth++
        if (strict && FILENAME ~ /common-auth$/ && $0 ~ /pam_unix\.so/ && $0 ~ /(^|[[:space:]])nullok(_secure)?([[:space:]]|$)/) mark_bad()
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
            if (line !~ /^password (requisite|required) pam_pwquality\.so( |$)/) mark_bad()
            if (strict && line !~ /(^| )enforce_for_root( |$)/) mark_bad()
            # retry affects prompting only and enforce_for_root is a boolean flag
            # this script adds itself; every other option would be an inline
            # policy value that overrides the setting in the config file.
            for (i=4; i<=NF; i++) if ($i != "enforce_for_root" && $i !~ /^retry=[1-9][0-9]*$/) mark_bad()
        }
        if ($0 ~ /pam_pwhistory\.so/) {
            history++
            history_line=password
            history_remember=""
            for (i=4; i<=NF; i++) if ($i ~ /^remember=[0-9]+$/) history_remember=substr($i, 10)+0
            # The managed stack is created later in this run; only the final
            # strict check may require its exact options and history depth.
            if (strict && (history_remember == "" || history_remember < 10 ||
                $0 !~ /use_authtok/ || $0 !~ /enforce_for_root/)) mark_bad()
        }
        if ($0 ~ /pam_unix\.so/) unix_line=password
    }
}
# Remember the first offending line so the failure can name it.
function mark_bad() {
    if (badline == "") badline = FILENAME ":" FNR ": " $0
    bad = 1
}
END {
    if (!faillock_auth || !faillock_account || !quality || bad) {
        print "PAM policy validation failed: failed-login, password quality, or null-password modules need review" > "/dev/stderr"
        if (!faillock_auth) print "  missing: an auth line for pam_faillock.so in the common-auth stack" > "/dev/stderr"
        if (!faillock_account) print "  missing: an account line for pam_faillock.so in the common-account stack" > "/dev/stderr"
        if (!quality) print "  missing: a password line for pam_pwquality.so in the common-password stack" > "/dev/stderr"
        if (badline != "") print "  rejected: " badline > "/dev/stderr"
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
