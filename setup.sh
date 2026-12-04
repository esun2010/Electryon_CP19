#!/usr/bin/env bash
set -Eeuo pipefail

SKIP_SYSTEM_SETUP=0
while getopts ':a' option; do
    case "$option" in
        a) SKIP_SYSTEM_SETUP=1 ;;
        *) printf 'Usage: %s [-a]\n  -a  Skip system package refresh and Python prerequisite installation.\n' "$0" >&2; exit 2 ;;
    esac
done
shift $((OPTIND - 1))
(( $# == 0 )) || { printf 'Usage: %s [-a]\n' "$0" >&2; exit 2; }

# The dashboard runs as root so scripts, configuration edits and the privileged
# backup helper never depend on cached sudo credentials.
if (( EUID != 0 )); then
    command -v sudo >/dev/null 2>&1 || {
        printf 'Dashboard setup error: root is required and sudo is not installed. Run this script as root.\n' >&2
        exit 1
    }
    elevated_args=()
    (( SKIP_SYSTEM_SETUP )) || elevated_args=(-a)
    preserved_env='CYBERPATRIOT_HOST,CYBERPATRIOT_PORT,DISPLAY,XAUTHORITY,WAYLAND_DISPLAY'
    printf 'Restarting setup with sudo to run the dashboard as root.\n'
    # Keep the port and desktop session so Meld still opens from the root
    # dashboard, and fall back to a plain sudo when the policy refuses it.
    if sudo --preserve-env="$preserved_env" true 2>/dev/null; then
        exec sudo --preserve-env="$preserved_env" bash "$0" ${elevated_args[@]+"${elevated_args[@]}"}
    fi
    exec sudo bash "$0" ${elevated_args[@]+"${elevated_args[@]}"}
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MAIN_DIR="$SCRIPT_DIR/main"
VENV_DIR="$SCRIPT_DIR/.venv"
VENV_PYTHON="$VENV_DIR/bin/python"

fail() {
    printf 'Dashboard setup error: %s\n' "$*" >&2
    exit 1
}

DISTRO=''
if [[ -r "$SCRIPT_DIR/service_helpers/distribution.sh" ]]; then
    DISTRO="$(bash -c 'source "$1"; load_distribution || exit 1; printf "%s" "$CP_DISTRO"' distribution "$SCRIPT_DIR/service_helpers/distribution.sh" 2>/dev/null)" || fail 'Could not detect a supported distribution from input/distribution.txt.'
fi

PRIVILEGE_CMD=''
if (( EUID == 0 )); then
    PRIVILEGE_CMD=''
elif command -v sudo >/dev/null 2>&1; then
    PRIVILEGE_CMD=sudo
elif command -v doas >/dev/null 2>&1; then
    PRIVILEGE_CMD=doas
fi
run_system() {
    if (( EUID == 0 )); then "$@"
    elif [[ -n "$PRIVILEGE_CMD" ]]; then "$PRIVILEGE_CMD" "$@"
    else fail 'System package setup requires root, sudo, or doas.'; fi
}

printf 'Checking protected configuration and package files for blocking immutable flags.\n'
printf 'See SETUP.md for the exact scan paths and permission changes.\n'
if (( EUID == 0 )) || [[ -n "$PRIVILEGE_CMD" ]]; then
    run_system bash "$SCRIPT_DIR/service_helpers/setup_mutability.sh" || fail 'Could not clear blocking immutable/append-only flags from managed configuration paths.'
else
    printf 'No root helper is available; skipped immutable-flag repair for protected system paths.\n' >&2
fi

if (( ! SKIP_SYSTEM_SETUP )); then
    case "$DISTRO" in
        ubuntu|debian|mint)
            command -v apt-get >/dev/null 2>&1 || fail 'apt-get is required for this distribution.'
            printf 'Refreshing APT package metadata.\n'
            run_system apt-get update || fail 'APT metadata refresh failed.'
            printf 'Installing Python prerequisites.\n'
            run_system env DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip || fail 'Python prerequisite installation failed.'
            ;;
        *) fail 'Could not identify a supported distribution.' ;;
    esac
else
    printf 'Skipping system package refresh and Python prerequisite installation (-a).\n'
fi

command -v python3 >/dev/null 2>&1 || fail 'python3 is required to create the project virtual environment.'

if [[ ! -x "$VENV_PYTHON" ]]; then
    printf 'Creating the project virtual environment at %s\n' "$VENV_DIR"
    python3 -m venv "$VENV_DIR" || fail 'Could not create .venv. Install the Python venv component for your distribution and run ./setup.sh again.'
fi

[[ -x "$VENV_PYTHON" ]] || fail "The virtual environment did not create its Python executable: $VENV_PYTHON"
"$VENV_PYTHON" -m pip --version >/dev/null 2>&1 || fail 'pip is unavailable in .venv. Recreate the virtual environment with Python venv support, then run ./setup.sh again.'

printf 'Installing dashboard dependencies from main/requirements.txt\n'
if ! "$VENV_PYTHON" -m pip install --disable-pip-version-check --no-cache-dir --progress-bar off -q -r "$MAIN_DIR/requirements.txt"; then
    fail 'Dependency installation failed. Check the network/package index and run ./setup.sh again. The dashboard was not started.'
fi

"$VENV_PYTHON" -c 'import flask' >/dev/null 2>&1 || fail 'Flask could not be imported from .venv after installation. The dashboard was not started.'

PRIVILEGE_CMD=''
if (( EUID == 0 )); then
    PRIVILEGE_CMD=''
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    PRIVILEGE_CMD=sudo
elif command -v doas >/dev/null 2>&1 && doas -n true 2>/dev/null; then
    PRIVILEGE_CMD=doas
elif command -v pkexec >/dev/null 2>&1; then
    PRIVILEGE_CMD=pkexec
    printf 'Dashboard setup: pkexec is available for graphical authorization prompts.\n'
elif command -v sudo >/dev/null 2>&1; then
    PRIVILEGE_CMD=sudo
    printf 'Dashboard setup: sudo authorization was not obtained; protected operations may fail until privilege access is available.\n' >&2
elif command -v doas >/dev/null 2>&1; then
    PRIVILEGE_CMD=doas
    printf 'Dashboard setup: doas authorization was not obtained; protected operations may fail until privilege access is available.\n' >&2
else
    printf 'Dashboard setup: sudo/doas is unavailable; protected dashboard operations will report permission errors.\n' >&2
fi

privilege_available() {
    if [[ "$PRIVILEGE_CMD" == pkexec ]]; then command -v pkexec >/dev/null 2>&1
    elif [[ -n "$PRIVILEGE_CMD" ]]; then command -v "$PRIVILEGE_CMD" >/dev/null 2>&1
    else return 1; fi
}
run_privileged() {
    if (( EUID == 0 )); then "$@"
    elif [[ "$PRIVILEGE_CMD" == pkexec ]]; then pkexec "$@"
    elif [[ -n "$PRIVILEGE_CMD" ]]; then "$PRIVILEGE_CMD" "$@"
    else return 1; fi
}

if command -v meld >/dev/null 2>&1; then
    printf 'Meld is already installed: %s\n' "$(command -v meld)"
elif [[ "$DISTRO" == ubuntu || "$DISTRO" == debian || "$DISTRO" == mint ]]; then
    if ! command -v apt-get >/dev/null 2>&1; then
        printf 'Meld is unavailable: apt-get was not found. Install Meld manually if this desktop supports it.\n' >&2
    elif ! apt-cache show meld >/dev/null 2>&1; then
        printf 'Meld is unavailable from the configured APT repositories; continuing without it.\n' >&2
    elif (( EUID == 0 )) || privilege_available; then
        if run_privileged apt-get install -y meld; then printf 'Meld installation completed.\n'; else printf 'Meld installation failed; the dashboard will continue without Meld.\n' >&2; fi
    else
        if [[ "$PRIVILEGE_CMD" == doas ]]; then printf 'Meld is available through APT but could not be installed automatically. Install it with: doas apt-get install meld\n' >&2; elif [[ "$PRIVILEGE_CMD" == pkexec ]]; then printf 'Meld is available through APT but could not be installed automatically. Install it with: pkexec apt-get install meld\n' >&2; else printf 'Meld is available through APT but could not be installed automatically. Install it with: sudo apt-get install meld\n' >&2; fi
    fi
else
    printf 'Could not identify a supported distribution using service_helpers/distribution.sh. Skipping Meld installation.\n' >&2
fi

PORT="${CYBERPATRIOT_PORT:-5000}"
[[ "$PORT" =~ ^[0-9]+$ ]] || fail "Invalid CYBERPATRIOT_PORT: $PORT"
PORT_NUMBER=$((10#$PORT))
(( PORT_NUMBER >= 1 && PORT_NUMBER <= 65535 )) || fail "Invalid CYBERPATRIOT_PORT: $PORT (expected 1–65535)"
PORT="$PORT_NUMBER"

if ! "$VENV_PYTHON" - "$PORT" <<'PY'
import socket
import sys

with socket.socket() as probe:
    if probe.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0:
        raise SystemExit(1)
PY
then
    fail "Port $PORT is already in use. A dashboard may already be running; stop it with Ctrl+C before starting another."
fi

cd "$SCRIPT_DIR"
printf 'Starting the dashboard at http://127.0.0.1:%s\n' "$PORT"
if (( EUID == 0 )); then
    exec env CYBERPATRIOT_HOST=127.0.0.1 CYBERPATRIOT_PORT="$PORT" "$VENV_PYTHON" "$MAIN_DIR/run_dashboard.py"
fi
exec env CYBERPATRIOT_HOST=127.0.0.1 "CYBERPATRIOT_PORT=$PORT" "$VENV_PYTHON" "$MAIN_DIR/run_dashboard.py"
