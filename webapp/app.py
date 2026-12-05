#!/usr/bin/env python3
"""Local Flask dashboard for the existing CyberPatriot scripts."""
from __future__ import annotations

import hashlib
import difflib
import glob
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for

ROOT = Path(__file__).resolve().parents[1]
STATE_PATH = ROOT / "main" / ".webapp_state.json"
BACKUP_ROOT = Path(os.environ.get("CYBERPATRIOT_WEB_BACKUP_DIR", Path.home() / ".local/share/cyberpatriot/config-backups")).expanduser()
# Reference copies for the Home Viewer, stored relative to a user's home directory.
HOME_BASELINE_ROOT = ROOT / "baseline" / "home_viewer"
HELPER_PATH = ROOT / "main" / "dashboard_file_ops.py"
STATE_LOCK = threading.RLock()
RUNS: dict[str, dict[str, Any]] = {}
COMPARE_LOCKS: dict[str, threading.Lock] = {}
PASSWORD_POLICY_PAM_FILES = (
    "/etc/pam.d/common-auth",
    "/etc/pam.d/common-account",
    "/etc/pam.d/common-password",
)

app = Flask(__name__, template_folder=str(ROOT / "webapp" / "templates"), static_folder=str(ROOT / "webapp" / "static"))
app.secret_key = os.environ.get("CYBERPATRIOT_FLASK_SECRET", "local-cyberpatriot-dashboard")

# Dashboard order follows the requested task flow.
TASKS = [
    {"id": "usr", "name": "User Management", "script": "user_management/user_management.sh", "logs": ["log/unauth_users(2).txt", "log/unauth_admins(2).txt", "log/unsafe_users.txt"], "edit_lists": [("Edit Authorized Accounts", "input/authorized_accounts.txt"), ("Edit User Candidates", "log/unauth_users(2).txt"), ("Edit Admin Candidates", "log/unauth_admins(2).txt")], "second": {"name": "User Cleanup", "script": "user_management/user_management_2.sh", "logs": ["log/user_management(2).txt"]}},
    {"id": "mp3", "name": "Media Inventory", "script": "rm_stuff/rm_mp3+.sh", "logs": ["log/media_files(2).txt", "log/prohibited_files.txt"], "edit_lists": [("Review Unsafe Files", "log/prohibited_files.txt")], "second": {"name": "Media Cleanup", "script": "rm_stuff/rm_mp3+_2.sh", "logs": ["log/media_cleanup(2).txt"]}},
    {"id": "ker", "name": "Kernel Hardening", "script": "config/kernel.sh", "configs": ["/etc/sysctl.conf", "/etc/sudoers", "/etc/polkit-1/rules.d/00-cyberpatriot-admins.rules", "/etc/fstab"]},
    {"id": "sys", "name": "System Components", "script": "config/system_hardening.sh", "configs": ["/etc/nsswitch.conf", "/etc/ssl/openssl.cnf", "/etc/ssl/private", "/etc/ssl/certs", "/etc/ssl/untrusted", "/etc/default/grub", "/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/loader/entries", "/etc/selinux/config", "/etc/dhcp/dhclient.conf", "/etc/dhcp/dhclient-enter-hooks.d", "/etc/dhcp/dhclient-exit-hooks.d", "/etc/sysctl.conf", "/etc/fstab", "/etc/hosts", "/usr/lib/systemd/system", "/usr/share/ca-certificates", "/etc/pki", "/usr/local/share/ca-certificates", "/etc/rc.d"]},
    {"id": "pol", "name": "Password Policy", "script": "password_management/pwd_policy.sh", "configs": ["/etc/login.defs", "/etc/security/pwquality.conf", "/etc/security/faillock.conf", "/etc/pam.d/common-auth", "/etc/pam.d/common-account", "/etc/pam.d/common-password", "/etc/pam.d/common-session", "/etc/pam.d/common-session-noninteractive", "/usr/share/pam-configs/cyberpatriot-faillock-preauth", "/usr/share/pam-configs/cyberpatriot-faillock-authfail", "/etc/pam.d/passwd", "/etc/apt", "/var/lib/pam", "/etc/shadow"]},
    {"id": "log", "name": "Guest Login", "script": "config/login.sh", "configs": ["/etc/lightdm", "/etc/gdm3", "/etc/sddm.conf", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/passwd-", "/etc/shadow-", "/etc/group-", "/etc/gshadow-"]},
    {"id": "per", "name": "File Permissions", "script": "config/file_permissions.sh", "configs": ["/etc", "/usr/local/etc", "/usr/lib/systemd/system", "/usr/share/ca-certificates", "/etc/pki", "/usr/local/share/ca-certificates", "/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security", "/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/efi/EFI/ubuntu/grub.cfg", "/boot/efi/EFI/centos/grub.cfg", "/boot/efi/EFI/redhat/grub.cfg", "/boot/loader/entries", "/etc/rc.d"]},
    {"id": "cpkg", "name": "Package Comparison", "script": "compare/compare_pkgs.sh", "logs": ["log/pkgs_log.txt"]},
    {"id": "cperm", "name": "Compare Permissions", "scripts": [
        {"name": "World-Writable Files and Directories", "script": "compare/compare_world_writable.sh", "logs": ["log/world_writable_log.txt"], "configs": ["compare/permissions/safe_world_writable.txt"]},
        {"name": "SUID Files", "script": "compare/compare_suid.sh", "logs": ["compare/permissions/unsafe_suid.txt", "log/suid_log.txt"], "configs": ["compare/permissions/safe_suid.txt"]},
        {"name": "SGID Files and Directories", "script": "compare/compare_sgid.sh", "logs": ["compare/permissions/unsafe_sgid.txt", "log/sgid_log.txt"], "configs": ["compare/permissions/safe_sgid.txt"]},
        {"name": "Non-Root Ownership", "script": "compare/compare_ownership.sh", "logs": ["compare/permissions/unsafe_ownership.txt", "log/ownership_log.txt"], "configs": ["compare/permissions/safe_ownership.txt"]},
    ]},
    {"id": "csvc", "name": "Service Comparison", "script": "compare/compare_services.sh", "logs": ["log/services_log.txt"]},
    {"id": "csysd", "name": "Systemd Comparison", "script": "compare/compare_systemd_units.sh", "logs": ["log/systemd_units_log.txt"], "edit_lists": [("Edit Safe Units", "compare/systemd_units/safe_systemd_units.txt"), ("Edit Safe Timers", "compare/systemd_units/safe_systemd_timers.txt")]},
    {"id": "cishigh", "name": "High Priority", "script": "CIS/high_priority.sh", "logs": ["log/cis_primary_log.txt", "log/manual_checks_high_priority.txt"], "group": "CIS Benchmarks", "group_note": "Automated read-only checks for each benchmark tier. Every tier has its own run, report and manual review list."},
    {"id": "cislesser", "name": "Lesser Priority", "script": "CIS/lesser_priority.sh", "logs": ["log/cis_lesser_priority_log.txt", "log/manual_checks_lesser_priority.txt"], "group": "CIS Benchmarks", "group_note": "Automated read-only checks for each benchmark tier. Every tier has its own run, report and manual review list."},
    {"id": "cislow", "name": "Low Priority", "script": "CIS/low_priority.sh", "logs": ["log/cis_low_priority_log.txt", "log/manual_checks_low_priority.txt"], "group": "CIS Benchmarks", "group_note": "Automated read-only checks for each benchmark tier. Every tier has its own run, report and manual review list."},
    {"id": "cissvcssh", "name": "SSH Server CIS Checks", "script": "CIS/ssh_checks.sh", "logs": ["log/cis_service_ssh_log.txt", "log/manual_checks_service_ssh.txt"], "group": "Service CIS Checks", "group_note": "One section per service: run only the services this scenario uses. Each service has its own report and manual review list."},
    {"id": "cissvcapache", "name": "Apache CIS Checks", "script": "CIS/apache_checks.sh", "logs": ["log/cis_service_apache_log.txt", "log/manual_checks_service_apache.txt"], "group": "Service CIS Checks", "group_note": "One section per service: run only the services this scenario uses. Each service has its own report and manual review list."},
    {"id": "cissvcnginx", "name": "Nginx CIS Checks", "script": "CIS/nginx_checks.sh", "logs": ["log/cis_service_nginx_log.txt", "log/manual_checks_service_nginx.txt"], "group": "Service CIS Checks", "group_note": "One section per service: run only the services this scenario uses. Each service has its own report and manual review list."},
    {"id": "cissvcmariadb", "name": "MariaDB CIS Checks", "script": "CIS/mariadb_checks.sh", "logs": ["log/cis_service_mariadb_log.txt", "log/manual_checks_service_mariadb.txt"], "group": "Service CIS Checks", "group_note": "One section per service: run only the services this scenario uses. Each service has its own report and manual review list."},
    {"id": "cissvcmysql", "name": "MySQL CIS Checks", "script": "CIS/mysql_checks.sh", "logs": ["log/cis_service_mysql_log.txt", "log/manual_checks_service_mysql.txt"], "group": "Service CIS Checks", "group_note": "One section per service: run only the services this scenario uses. Each service has its own report and manual review list."},
]


def _declared_log_paths() -> list[str]:
    """Every report file the dashboard links to, in task order."""
    paths: list[str] = []
    for task in TASKS:
        for source in (task, task.get("second", {}), *task.get("scripts", [])):
            for path in source.get("logs", []):
                if path not in paths:
                    paths.append(path)
    return paths


def _ensure_log_file(path: Path) -> bool:
    """Create an empty declared report file; True when it is readable now.

    /log is gitignored, so a fresh checkout has no reports at all. An empty
    file keeps the log links, the log viewer and the log-backed input editors
    working until the script that fills the report has run.
    """
    try:
        if path.is_symlink() or path.is_dir():
            return False
        if not path.exists():
            if path.relative_to(ROOT).as_posix() not in _declared_log_paths():
                return False
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        return path.is_file()
    except (OSError, ValueError):
        return False


def _ensure_log_files() -> None:
    """Create the log directory and every missing declared report file."""
    for relpath in _declared_log_paths():
        _ensure_log_file(ROOT / relpath)

# Every first-pass task runs from Auto-run, including the User Management and
# Media Inventory audits. The reviewed cleanup passes (user_management_2.sh and
# rm_mp3+_2.sh) are never automatic: they act only on downloaded review logs.
# Package removal is never automatic either: it is destructive and must be run
# on purpose. The patterns are matched against the script path so a future
# rm_bad_pkgs.sh in any folder stays excluded. The CIS audits are read-only
# reports, so they stay manual as well.
AUTO_RUN_EXCLUDED_PATTERNS = ("rm_bad_pkgs", "bad_pkgs", "rm_bad_packages", "CIS/")
AUTO_RUN_SCRIPTS = [script for task in TASKS for script in ([task["script"]] if task.get("script") else [entry["script"] for entry in task.get("scripts", [])]) if not any(pattern in script for pattern in AUTO_RUN_EXCLUDED_PATTERNS)]

INPUT_FILES = [
    "input/distribution.txt",
    "compare/pkgs/safe_pkgs.txt",
    "compare/services/safe_services.txt",
    "compare/systemd_units/safe_systemd_units.txt",
    "compare/systemd_units/safe_systemd_timers.txt",
    "compare/permissions/safe_world_writable.txt",
    "compare/permissions/safe_suid.txt",
    "compare/permissions/safe_sgid.txt",
    "compare/permissions/safe_ownership.txt",
]
EDITABLE_INPUT_FILES = INPUT_FILES + [
    "input/authorized_accounts.txt",
    "log/prohibited_files.txt",
    "log/unauth_users(2).txt",
    "log/unauth_admins(2).txt",
]
INPUT_EDITOR_DETAILS = {
    "input/authorized_accounts.txt": ("Authorized Accounts", "Use the Authorized Administrators and Authorized Users headings. Put each administrator username on one line followed by an indented password: value line. Passwords are validated as input but existing scripts use only the usernames."),
    "log/prohibited_files.txt": ("Unsafe File Review", "Review the first-pass inventory. Remove or comment out any files that must be kept before running Media Cleanup. Only listed files under /home, /root, and /etc/hosts.equiv are eligible for removal."),
    "log/unauth_users(2).txt": ("User Deletion Candidates", "Review the accounts that are not authorized users. Remove or comment out a line to keep that account before running User Cleanup."),
    "log/unauth_admins(2).txt": ("Administrator Revocation Candidates", "Review the accounts that keep administrator access without being authorized administrators. Remove or comment out a line to retain that access before running User Cleanup."),
    "compare/pkgs/safe_pkgs.txt": ("Trusted Package Reference", "Add one package name per line. Keep distribution-specific names; comparison results do not determine whether a package is safe."),
    "compare/services/safe_services.txt": ("Trusted Service Reference", "Add one service name and expected boot state per line, such as ssh.service enabled. Allowed states are enabled and disabled. Existing systemctl list-units output is also accepted for runtime comparisons."),
    "compare/systemd_units/safe_systemd_units.txt": ("Trusted Enabled Unit Reference", "Add one unit name per line, such as ssh.service. The comparison reports an enabled unit that is missing here as [extra] and a unit listed here that is not enabled as [missing]. Copying compare/systemd_units/unsafe_systemd_units.txt is a quick way to start."),
    "compare/systemd_units/safe_systemd_timers.txt": ("Trusted Timer Reference", "Add one timer unit per line, such as apt-daily.timer. The comparison reports a timer that is missing here as [extra] and a timer listed here that no longer exists as [missing]. Copying compare/systemd_units/unsafe_systemd_timers.txt is a quick way to start."),
}

AUTHORIZED_ACCOUNTS_FILE = "input/authorized_accounts.txt"


def _authorized_accounts_needs_setup() -> bool:
    """True until the authorized accounts input file contains a real entry."""
    path = ROOT / AUTHORIZED_ACCOUNTS_FILE
    try:
        if path.is_symlink() or not path.is_file():
            return True
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.split("#", 1)[0].strip():
                return False
    except OSError:
        return True
    return True


@app.post("/distribution")
def set_distribution():
    selection = request.form.get("distribution", "")
    if selection not in {"auto", "ubuntu", "debian", "mint"}:
        abort(400)
    path = ROOT / "input" / "distribution.txt"
    path.write_text("# Choose auto to detect, or choose the matching installed distribution.\n" + selection + "\n", encoding="utf-8")
    return redirect(url_for("dashboard"))


def _load_state() -> dict[str, Any]:
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _distribution() -> str:
    command = ["bash", "-c", 'source "$1"; load_distribution || exit 2; printf "%s" "$CP_DISTRO"', "distribution", str(ROOT / "service_helpers" / "distribution.sh")]
    try:
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
        return result.stdout.strip() if result.returncode == 0 else "unsupported"
    except OSError:
        return "unsupported"


BASELINE_DIRS = {
    "etc": {"debian": "debian_etc", "ubuntu": "ubuntu_etc", "mint": "mint_etc"},
    "bin": {"debian": "debian_bin", "mint": "mint_bin"},
}
SERVICE_BASELINES = ("apache2", "ssh", "samba", "ftp", "mariadb", "sql", "nginx", "ufw")


def _baseline_area(area: str | None) -> str:
    if area not in (*BASELINE_DIRS, "serv"):
        abort(404)
    return area


def _service_name(service: str | None) -> str:
    if service not in SERVICE_BASELINES:
        abort(400, "Select a supported service.")
    return service


def _baseline_root(area: str = "etc", service: str | None = None) -> Path:
    area = _baseline_area(area)
    if area == "serv":
        service = _service_name(service)
        path = ROOT / "baseline" / "services" / service
        if not path.is_dir():
            abort(404, f"No {service} service baseline is available.")
        return path
    distro = _distribution()
    folder = BASELINE_DIRS[area].get(distro)
    if not folder:
        if distro in {"debian", "ubuntu", "mint"}:
            abort(404, f"No {distro} {area} baseline is available.")
        abort(400, "Select a supported distribution first.")
    path = ROOT / "baseline" / folder
    if not path.is_dir():
        abort(404, f"No {distro} baseline is available.")
    return path


def _service_vm_path(service: str, rel: str) -> Path:
    service = _service_name(service)
    if service in {"apache2", "nginx", "mariadb", "sql"}:
        root = {"apache2": "/etc/apache2", "nginx": "/etc/nginx", "mariadb": "/etc/mysql", "sql": "/etc/mysql"}[service]
        return Path(root) / rel

    prefixes = {
        "ssh": (("default/", "/etc/default"), ("pam.d/", "/etc/pam.d")),
        "samba": (("default/", "/etc/default"), ("pam.d/", "/etc/pam.d"), ("logrotate.d/", "/etc/logrotate.d")),
        "ftp": (("default/", "/etc/default"), ("pam.d/", "/etc/pam.d"), ("logrotate.d/", "/etc/logrotate.d")),
        "ufw": (("default/", "/etc/default"), ("logrotate.d/", "/etc/logrotate.d"), ("lib/ufw/", "/lib/ufw"), ("usr/lib/ufw/", "/usr/lib/ufw")),
    }
    for prefix, root in prefixes.get(service, ()):
        if rel.startswith(prefix):
            return Path(root) / rel[len(prefix):]
    if service == "ssh":
        return Path("/etc/ssh") / rel
    if service == "samba":
        return Path("/etc/samba") / rel
    if service == "ftp":
        return Path("/etc") / rel
    return Path("/etc/ufw") / rel


def _service_allowed_root(service: str, rel: str) -> Path:
    service = _service_name(service)
    defaults = {"apache2": "/etc/apache2", "nginx": "/etc/nginx", "mariadb": "/etc/mysql", "sql": "/etc/mysql", "ssh": "/etc/ssh", "samba": "/etc/samba", "ftp": "/etc"}
    if service == "ufw":
        roots = (("default/", "/etc/default"), ("logrotate.d/", "/etc/logrotate.d"), ("lib/ufw/", "/lib/ufw"), ("usr/lib/ufw/", "/usr/lib/ufw"))
        for prefix, root in roots:
            if rel.startswith(prefix):
                return Path(root)
    if service in {"ssh", "samba", "ftp"}:
        roots = (("default/", "/etc/default"), ("pam.d/", "/etc/pam.d"), ("logrotate.d/", "/etc/logrotate.d"))
        for prefix, root in roots:
            if rel.startswith(prefix):
                return Path(root)
    return Path(defaults.get(service, "/etc/ufw"))


def _baseline_vm_root(area: str, service: str | None = None) -> Path:
    if area == "serv":
        return _service_vm_path(_service_name(service), "")
    return Path("/etc") if area == "etc" else Path("/")


def _baseline_vm_path(rel: str, area: str = "etc", service: str | None = None) -> Path:
    return _service_vm_path(_service_name(service), rel) if area == "serv" else _baseline_vm_root(area) / rel


def _baseline_path(rel: str, area: str = "etc", service: str | None = None) -> Path:
    if not rel or "\\" in rel:
        abort(400)
    parts = Path(rel).parts
    if any(part in (".", "..") for part in parts) or rel.startswith("/"):
        abort(400)
    base = _baseline_root(area, service)
    path = base.joinpath(*parts)
    if not path.resolve(strict=False).is_relative_to(base.resolve()):
        abort(400)
    return path


def _baseline_extra_file_path(rel: str, area: str = "etc", service: str | None = None) -> Path:
    if not rel or "\\" in rel or rel.startswith("/"):
        abort(400)
    parts = Path(rel).parts
    if len(parts) < 2 or any(part in ("", ".", "..") for part in parts):
        abort(400)

    base = _baseline_root(area, service)
    baseline_parent = base
    vm_parent = _baseline_vm_root(area, service)
    for index, part in enumerate(parts[:-1]):
        baseline_parent = baseline_parent / part
        vm_rel = "/".join(parts[:index + 1])
        vm_parent = _baseline_vm_path(vm_rel, area, service)
        if baseline_parent.is_symlink() or not baseline_parent.is_dir():
            abort(404, "Extra files are only available inside directories included in the baseline.")
        if (area in {"etc", "serv"} and vm_parent.is_symlink()) or not vm_parent.is_dir():
            abort(404)

    baseline_file = base.joinpath(*parts)
    if baseline_file.exists() or baseline_file.is_symlink():
        abort(404, "This path is already part of the baseline.")
    vm_file = _baseline_vm_path(rel, area, service)
    if vm_file.is_symlink() or not vm_file.is_file():
        abort(404, "The extra file is no longer available.")
    if area == "serv":
        allowed_root = _service_allowed_root(_service_name(service), rel)
        if not vm_file.resolve(strict=True).is_relative_to(allowed_root.resolve(strict=True)):
            abort(400)
    elif not vm_file.resolve(strict=True).is_relative_to(_baseline_vm_root(area).resolve(strict=True)):
        abort(400)
    return vm_file


def _baseline_tree(show_extras: bool = True, area: str = "etc", service: str | None = None) -> dict[str, Any]:
    area = _baseline_area(area)
    root = _baseline_root(area, service)
    def walk(directory: Path, rel: str = "") -> list[dict[str, Any]]:
        entries = []
        baseline_items = list(directory.iterdir())
        baseline_names = {item.name for item in baseline_items}
        for item in sorted(baseline_items, key=lambda p: (not p.is_dir(), p.name.casefold())):
            child = f"{rel}/{item.name}".lstrip("/")
            if item.is_symlink():
                baseline_kind = "link"
            elif item.is_dir():
                baseline_kind = "dir"
            else:
                baseline_kind = "file"
            vm = _baseline_vm_path(child, area, service)
            if baseline_kind == "dir":
                children = walk(item, child)
                statuses = sorted({status for node in children for status in node.get("statuses", [])})
                entries.append({"name": item.name, "path": child, "kind": "dir", "children": children, "statuses": statuses})
            else:
                try:
                    if not (vm.exists() or vm.is_symlink()): status = "missing"
                    elif baseline_kind == "link":
                        status = "same" if vm.is_symlink() and os.readlink(item) == os.readlink(vm) else "modified"
                    elif vm.is_symlink() or not vm.is_file(): status = "modified"
                    else: status = "same" if item.read_bytes() == vm.read_bytes() else "modified"
                except OSError:
                    status = "unreadable"
                entries.append({"name": item.name, "path": child, "kind": baseline_kind, "statuses": [] if status == "same" else [status]})
        if show_extras and rel:
            vm_directory = _baseline_vm_path(rel, area, service)
            try:
                if (area == "bin" or not vm_directory.is_symlink()) and vm_directory.is_dir():
                    for item in vm_directory.iterdir():
                        try:
                            if item.name in baseline_names:
                                continue
                            child = f"{rel}/{item.name}"
                            if item.is_symlink():
                                if area == "bin":
                                    entries.append({"name": item.name, "path": child, "kind": "link", "statuses": ["extra"], "extra": True})
                                continue
                            if not item.is_file():
                                continue
                            entries.append({"name": item.name, "path": child, "kind": "file", "statuses": ["extra"], "extra": True})
                        except OSError:
                            continue
            except OSError:
                pass
        entries.sort(key=lambda node: (node["kind"] != "dir", node["name"].casefold()))
        return entries
    return {"distribution": _distribution(), "area": area, "tree": walk(root)}


@app.get("/baselining")
def baselining():
    return redirect(url_for("baseline_etc"))


@app.get("/baseline_etc")
def baseline_etc():
    return render_template("baselining.html", distribution=_distribution(), meld_message="", area="etc", page_title="baseline_etc", vm_root="/etc", supports_extras=True)


@app.get("/baseline_bin")
def baseline_bin():
    return render_template("baselining.html", distribution=_distribution(), meld_message="", area="bin", page_title="baseline_bin", vm_root="/", supports_extras=True)


@app.get("/baseline_serv")
def baseline_serv():
    service = request.args.get("service")
    if service is not None:
        service = _service_name(service)
    return render_template("baselining.html", distribution=_distribution(), meld_message="", area="serv", page_title="baseline_serv", vm_root="", supports_extras=True, service=service, services=SERVICE_BASELINES)


@app.get("/home_viewer")
def home_viewer():
    return render_template("home_viewer.html")


def _home_viewer_roots() -> dict[str, Path]:
    roots = {"root": Path("/root")}
    for account in pwd.getpwall():
        home = Path(account.pw_dir)
        if account.pw_uid >= 1000 and home.is_absolute() and str(home).startswith("/home/"):
            roots[account.pw_name] = home
    return {name: path for name, path in roots.items() if path.is_dir() and not path.is_symlink()}


def _home_baseline_files() -> set[str]:
    """Paths (relative to a home directory) that have a reference copy."""
    root = HOME_BASELINE_ROOT
    if not root.is_dir() or root.is_symlink():
        return set()
    files = set()
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            files.add(path.relative_to(root).as_posix())
    return files


def _home_file_modified(home_root: Path, rel: str, baseline_files: set[str]) -> bool:
    """True only when both the home file and its reference copy exist and differ."""
    if rel not in baseline_files:
        return False
    baseline = HOME_BASELINE_ROOT / rel
    current = home_root / rel
    if baseline.is_symlink() or current.is_symlink():
        return False
    try:
        if not baseline.is_file() or not current.is_file():
            return False
        # Compare the bytes directly: an unreadable file must never be guessed
        # at from its size, and identical files may be large.
        with baseline.open("rb") as reference, current.open("rb") as candidate:
            while True:
                expected = reference.read(65536)
                actual = candidate.read(65536)
                if expected != actual:
                    return True
                if not expected:
                    return False
    except OSError:
        return False


def _home_viewer_walk(directory: Path, root: Path, baseline_files: set[str]) -> list[dict[str, Any]]:
    entries = []
    try:
        children = sorted(directory.iterdir(), key=lambda item: (not item.is_dir(), item.name.casefold()))
    except OSError:
        return entries
    for item in children:
        rel = item.relative_to(root).as_posix()
        if item.is_symlink():
            entries.append({"name": item.name, "path": rel, "kind": "link"})
        elif item.is_dir():
            entries.append({"name": item.name, "path": rel, "kind": "dir", "children": _home_viewer_walk(item, root, baseline_files)})
        elif item.is_file():
            entry = {"name": item.name, "path": rel, "kind": "file"}
            if _home_file_modified(root, rel, baseline_files):
                entry["modified"] = True
            entries.append(entry)
    return entries


@app.get("/api/home-viewer/tree")
def home_viewer_tree_api():
    roots = _home_viewer_roots()
    baseline_files = _home_baseline_files()
    return jsonify({name: _home_viewer_walk(root, root, baseline_files) for name, root in roots.items()})


@app.get("/api/home-viewer/file")
def home_viewer_file_api():
    username, rel = request.args.get("user", ""), request.args.get("path", "")
    root = _home_viewer_roots().get(username)
    if root is None or not rel or rel.startswith("/") or "\\" in rel or any(part in ("", ".", "..") for part in Path(rel).parts): abort(400)
    target = root.joinpath(*Path(rel).parts)
    if target.is_symlink() or not target.is_file() or not target.resolve(strict=True).is_relative_to(root.resolve(strict=True)): abort(404)
    try:
        content = target.read_bytes()
    except OSError as exc:
        return jsonify(error=f"Could not read file: {exc}"), 403
    if b"\0" in content:
        return jsonify(error="Binary files cannot be displayed as text."), 415
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return jsonify(error="This file is not UTF-8 text."), 415
    return jsonify({"user": username, "path": rel, "content": text})


@app.get("/api/baseline")
def baseline_api():
    area = _baseline_area(request.args.get("area", "etc"))
    service = _service_name(request.args.get("service")) if area == "serv" else None
    show_extras = request.args.get("show_extras", "true").lower() in {"1", "true", "yes"}
    return jsonify(_baseline_tree(show_extras=show_extras and area in {"etc", "serv"}, area=area, service=service))


@app.get("/api/baseline/extra-file")
def baseline_extra_file_api():
    area = _baseline_area(request.args.get("area", "etc"))
    service = _service_name(request.args.get("service")) if area == "serv" else None
    rel = request.args.get("path", "")
    vm = _baseline_extra_file_path(rel, area, service)
    try:
        current = vm.read_text(encoding="utf-8", errors="replace")
        digest = hashlib.sha256(current.encode()).hexdigest()
        unreadable = False
    except OSError:
        current = ""
        digest = "unreadable"
        unreadable = True
    return jsonify({"path": rel, "vm_path": str(vm), "current": current, "digest": digest, "unreadable": unreadable})


@app.get("/api/baseline/file")
def baseline_file_api():
    area = _baseline_area(request.args.get("area", "etc"))
    service = _service_name(request.args.get("service")) if area == "serv" else None
    rel = request.args.get("path", "")
    base = _baseline_path(rel, area, service)
    vm = _baseline_vm_path(rel, area, service)
    if base.is_symlink(): abort(400, "Symbolic links are listed but not opened.")
    elif base.is_file(): baseline_bytes = base.read_bytes()
    else: abort(400)
    unreadable = False
    same = False
    try:
        vm_link = vm.is_symlink()
        vm_exists = vm_link or vm.exists()
        vm_file = not vm_link and vm.is_file()
        current_bytes = vm.read_bytes() if vm_file else b""
        same = vm_file and baseline_bytes == current_bytes
    except OSError:
        vm_link = False
        vm_exists = True
        vm_file = False
        current_bytes = b""
        unreadable = True
    binary = b"\0" in baseline_bytes or b"\0" in current_bytes
    if not binary:
        try:
            baseline_text = baseline_bytes.decode("utf-8")
            current_text = current_bytes.decode("utf-8")
        except UnicodeDecodeError:
            binary = True
    if binary:
        baseline_text = "[Binary file — compare with Meld]"
        current_text = "[Binary file — compare with Meld]" if vm_file else ""
    digest = hashlib.sha256(current_bytes).hexdigest() if vm_file else ("unreadable" if unreadable else "missing")
    a, b = baseline_text.splitlines(keepends=True), current_text.splitlines(keepends=True)
    rows = []
    if binary:
        if not same:
            rows.append((1, baseline_text, 1 if vm_file else "", current_text, "modified" if vm_file else "removed"))
    else:
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
            if tag == "equal":
                rows.extend((i + 1, a[i], j + 1, b[j], "same") for i, j in zip(range(i1, i2), range(j1, j2)))
            elif tag == "replace":
                count = max(i2-i1, j2-j1)
                for k in range(count): rows.append((i1+k+1 if i1+k<i2 else "", a[i1+k] if i1+k<i2 else "", j1+k+1 if j1+k<j2 else "", b[j1+k] if j1+k<j2 else "", "modified"))
            elif tag == "delete": rows.extend((i+1, a[i], "", "", "removed") for i in range(i1, i2))
            else: rows.extend(("", "", j+1, b[j], "added") for j in range(j1, j2))
    return jsonify({"path": rel, "vm_path": str(vm), "baseline": baseline_text, "current": current_text, "rows": rows, "same": same and not unreadable, "missing": not vm_exists, "unreadable": unreadable, "digest": digest, "link": base.is_symlink(), "binary": binary})


@app.post("/baselining/meld")
def baseline_meld():
    area = _baseline_area(request.form.get("area", "etc"))
    service = _service_name(request.form.get("service")) if area == "serv" else None
    rel = request.form.get("path", "")
    base = _baseline_path(rel, area, service)
    vm = _baseline_vm_path(rel, area, service)
    try:
        if base.is_symlink() or not base.is_file():
            error = "The selected baseline is not a regular file."
        elif vm.is_symlink() or not vm.is_file():
            error = "The matching VM file is missing or is a symbolic link."
        else:
            error = _launch_meld(base, vm)
    except OSError as exc:
        error = f"The matching VM file could not be checked: {exc}"
    return render_template(
        "baselining.html", distribution=_distribution(), area=area,
        page_title="baseline_bin" if area == "bin" else ("baseline_serv" if area == "serv" else "baseline_etc"),
        vm_root="/" if area == "bin" else ("" if area == "serv" else "/etc"), supports_extras=True,
        service=service, services=SERVICE_BASELINES,
        meld_message=error or "Meld comparison launched.",
    ), 400 if error else 200


@app.post("/api/baseline/save")
def baseline_save_api():
    data = request.get_json(silent=True) or {}
    area = _baseline_area(data.get("area", "etc"))
    service = _service_name(data.get("service")) if area == "serv" else None
    rel, content, expected = data.get("path"), data.get("content"), data.get("digest")
    if not isinstance(content, str) or not isinstance(expected, str): abort(400)
    base = _baseline_path(rel, area, service)
    if base.is_symlink() or not base.is_file(): abort(400)
    vm = _baseline_vm_path(rel, area, service)
    if vm.is_symlink() or (vm.exists() and not vm.is_file()): return jsonify(error="Refusing to write through a symlink or non-file."), 400
    actual = hashlib.sha256(vm.read_bytes()).hexdigest() if vm.is_file() else "missing"
    if actual != expected: return jsonify(error="The VM file changed since it was loaded. Refresh and try again."), 409
    old_stat = vm.stat() if vm.exists() else None
    if not vm.parent.is_dir() or vm.parent.is_symlink(): return jsonify(error="The target directory does not exist or is a symlink."), 400
    temp = vm.with_name(f".{vm.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temp.open("x", encoding="utf-8", newline="") as stream: stream.write(content)
        if old_stat:
            os.chmod(temp, old_stat.st_mode & 0o7777)
            try: os.chown(temp, old_stat.st_uid, old_stat.st_gid)
            except PermissionError: pass
        if vm.is_symlink(): return jsonify(error="Target became a symlink; save cancelled."), 409
        os.replace(temp, vm)
    finally:
        temp.unlink(missing_ok=True)
    return jsonify(ok=True)


@app.post("/api/baseline/create-file")
def baseline_create_file_api():
    data = request.get_json(silent=True) or {}
    area = _baseline_area(data.get("area", "etc"))
    service = _service_name(data.get("service")) if area == "serv" else None
    rel = data.get("path", "")
    base = _baseline_path(rel, area, service)
    vm = _baseline_vm_path(rel, area, service)
    if base.is_symlink() or not base.is_file(): abort(400, "The safe baseline file is unavailable.")
    if vm.is_symlink() or vm.exists(): return jsonify(error="The current VM path already exists; refusing to overwrite it."), 409
    if not vm.parent.is_dir() or vm.parent.is_symlink(): return jsonify(error="The target directory does not exist or is a symlink."), 400
    try:
        with vm.open("xb") as stream:
            stream.write(base.read_bytes())
    except FileExistsError:
        return jsonify(error="The current VM path already exists; refusing to overwrite it."), 409
    except OSError as exc:
        return jsonify(error=f"Could not create the VM file: {exc}"), 400
    return jsonify(ok=True)


def _privilege_prefix() -> list[str]:
    for manager in ("sudo", "doas"):
        executable = shutil.which(manager)
        if not executable:
            continue
        try:
            available = subprocess.run([executable, "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            if available.returncode == 0:
                return [executable, "-n"]
        except OSError:
            continue
    return []


def _helper(*args: str) -> dict[str, Any]:
    try:
        BACKUP_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(BACKUP_ROOT, 0o700)
        privilege = [] if os.geteuid() == 0 else _privilege_prefix()
        if os.geteuid() != 0 and not privilege:
            return {"error": "Non-interactive sudo or doas is not configured. Run dashboard setup with an administrator; no authentication dialog was opened."}
        command = [*privilege, sys.executable, str(HELPER_PATH), "--backup-root", str(BACKUP_ROOT), "--uid", str(os.getuid()), "--gid", str(os.getgid()), *args]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    except OSError as exc:
        return {"error": str(exc)}
    try:
        data = json.loads(result.stdout or "{}")
    except ValueError:
        data = {"error": result.stderr.strip() or "File operation returned invalid output."}
    if result.returncode and not data.get("error"):
        data["error"] = result.stderr.strip() or "Privileged file operation failed; check sudo access and file permissions."
    return data


def _create_backup(paths: list[str], run_id: str, script: str) -> dict[str, Any]:
    response = _helper("backup", "--run-id", run_id, "--script", script, *paths)
    return response.get("backup", response)


def _inspect_backup(backup_id: str) -> list[dict[str, Any]]:
    response = _helper("inspect", "--id", backup_id)
    if isinstance(response, list):
        return response
    return [{"path": "", "status": "error", "error": response.get("error", "Inspection failed")}]


def _save_state(state: dict[str, Any]) -> None:
    temporary = STATE_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(STATE_PATH)


def _status(script_id: str) -> dict[str, Any]:
    with STATE_LOCK:
        saved = _load_state().get("runs", {}).get(script_id)
    current = RUNS.get(script_id)
    if current and current.get("status") == "Running":
        return dict(current)
    if saved:
        return dict(saved)
    return {"status": "Ready", "exit_code": None, "message": "Ready", "run_id": None}


def _resolve_repo_file(relpath: str) -> Path:
    supplied = Path(relpath)
    if supplied.is_absolute():
        with STATE_LOCK:
            state = _load_state()
        known = {item for paths in state.get("modified", {}).values() for item in paths}
        known.update(PASSWORD_POLICY_PAM_FILES)
        if str(supplied) not in known:
            abort(404)
        return supplied
    candidate = (ROOT / supplied).resolve(strict=False)
    try:
        candidate.relative_to(ROOT)
    except ValueError:
        abort(404)
    return candidate


def _is_regular_view_file(relpath: str) -> bool:
    try:
        candidate = _resolve_repo_file(relpath)
        return candidate.is_file() and not candidate.is_symlink()
    except Exception:
        return False


def _write_error_log(run_id: str, output_path: Path, stderr_path: Path | None, exit_code: int) -> str:
    """Write a separate, error-only record for a failed run."""
    error_path = ROOT / "log" / "webapp-runs" / f"{run_id}-errors.log"
    error_path.parent.mkdir(parents=True, exist_ok=True)
    pattern = re.compile(r"\b(failed|failure|error|critical|traceback|exception)\b", re.IGNORECASE)
    with error_path.open("w", encoding="utf-8", errors="replace") as errors:
        if stderr_path and stderr_path.is_file():
            with stderr_path.open("r", encoding="utf-8", errors="replace") as stderr:
                for line in stderr:
                    if line.strip():
                        errors.write(line)
        if output_path.is_file():
            with output_path.open("r", encoding="utf-8", errors="replace") as output:
                for line in output:
                    if pattern.search(line):
                        errors.write(line)
        errors.flush()
        if error_path.stat().st_size == 0:
            errors.write(f"Script exited with status {exit_code}.\n")
    return str(error_path.relative_to(ROOT))


def _file_signature(path: Path) -> str | None:
    try:
        if path.is_symlink():
            return "link:" + os.readlink(path)
        if path.is_file() and not path.is_symlink():
            digest = hashlib.sha256()
            stat = path.stat()
            digest.update(f"{stat.st_mode}:{stat.st_uid}:{stat.st_gid}".encode())
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        if path.is_dir() and not path.is_symlink():
            entries = []
            for item in sorted(path.rglob("*")):
                if item.is_symlink():
                    entries.append((str(item.relative_to(path)), "link", os.readlink(item)))
                elif item.is_file():
                    entries.append((str(item.relative_to(path)), _file_signature(item)))
                elif item.is_dir():
                    stat = item.stat()
                    entries.append((str(item.relative_to(path)), f"dir:{stat.st_mode}:{stat.st_uid}:{stat.st_gid}"))
            return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()
    except OSError:
        return None
    return None


def _files_for_script(script_path: str) -> dict[str, list[str]]:
    task = _task_by_script(script_path)
    logs: list[str] = []
    configs: list[str] = []
    if task:
        if task.get("script") == script_path:
            logs = list(task.get("logs", []))
        elif task.get("second", {}).get("script") == script_path:
            logs = list(task["second"].get("logs", []))
        else:
            entry = next((entry for entry in task.get("scripts", []) if entry["script"] == script_path), None)
            if entry:
                logs = list(entry.get("logs", []))
                configs = list(entry.get("configs", []))
    logs = [path for path in logs if _is_regular_view_file(path)]
    output = _status(script_path).get("output")
    if output and _is_regular_view_file(output):
        logs.append(output)
    run_status = _status(script_path)
    error_output = run_status.get("error_output")
    if run_status.get("status") == "Failed" and error_output and _is_regular_view_file(error_output):
        logs.append(error_output)
    modified = list(configs)
    home_shell_files: set[str] = set()
    if script_path == "config/file_permissions.sh":
        try:
            for user in pwd.getpwall():
                home = Path(user.pw_dir)
                if not home.is_absolute():
                    continue
                home_shell_files.update(str(home / name) for name in (".bashrc", ".profile"))
        except OSError:
            pass
    with STATE_LOCK:
        state = _load_state()
    for path in state.get("modified", {}).get(script_path, []):
        if path in home_shell_files:
            continue
        try:
            if _is_regular_view_file(path):
                modified.append(path)
        except Exception:
            continue
    if script_path == "password_management/pwd_policy.sh":
        for path in PASSWORD_POLICY_PAM_FILES:
            if path not in modified and _is_regular_view_file(path):
                modified.append(path)
    return {"logs": logs, "configs": modified}


def _all_tasks() -> list[dict[str, Any]]:
    # The dashboard is the first page to ask for the reports, so make sure the
    # gitignored log files exist before they are listed or linked.
    _ensure_log_files()
    result = []
    for task in TASKS:
        item = dict(task)
        if item.get("script"):
            item["status"] = _status(item["script"])
            item["files"] = _files_for_script(item["script"])
        else:
            item["status"] = {"status": "Ready", "message": "Ready"}
            item["files"] = {"logs": [], "configs": []}
        item["log_files"] = item["files"]["logs"]
        item["config_files"] = item["files"]["configs"]
        if item.get("scripts"):
            item["script_entries"] = [dict(entry, status=_status(entry["script"]), files=_files_for_script(entry["script"])) for entry in item["scripts"]]
        if item.get("second"):
            item["second"] = dict(item["second"], status=_status(item["second"]["script"]))
            item["second_files"] = _files_for_script(item["second"]["script"])
        result.append(item)
    return result


def _task_by_script(script: str) -> dict[str, Any] | None:
    for task in TASKS:
        if task.get("script") == script or task.get("second", {}).get("script") == script or any(entry["script"] == script for entry in task.get("scripts", [])):
            return task
    return None


def _config_candidates(script: str, task: dict[str, Any] | None) -> list[str]:
    if not task:
        return []
    elif task.get("second", {}).get("script") == script:
        candidates = list(task["second"].get("configs", []))
    else:
        candidates = list(task.get("configs", []))
    if script == "config/file_permissions.sh":
        distro = _distribution()
        login_files = [".bash_profile", ".bashrc", ".bash_login", ".profile", ".zshrc", ".bash_history", ".cshrc", ".login", ".history"]
        try:
            users = pwd.getpwall()
        except OSError:
            users = []
        for user in users:
            if user.pw_uid != 0 and not user.pw_shell.endswith(("/bash", "/zsh", "/sh", "/dash", "/ksh", "/fish", "/csh", "/tcsh")):
                continue
            home = Path(user.pw_dir)
            if user.pw_uid == 0:
                # The dashboard runs unprivileged. Let the privileged backup
                # helper inspect root's known login files instead of stat'ing
                # /root here (which raises PermissionError on normal systems).
                candidates.extend(str(home / name) for name in login_files)
                continue
            try:
                if not home.is_dir() or home.is_symlink():
                    continue
            except OSError:
                continue
            for name in login_files:
                path = home / name
                try:
                    if path.exists() and not path.is_symlink(): candidates.append(str(path))
                except OSError:
                    continue
            ssh = home / ".ssh"
            try:
                if ssh.is_dir() and not ssh.is_symlink():
                    candidates.append(str(ssh))
                    for name in ("authorized_keys", "config", "id_rsa", "id_ed25519"):
                        path = ssh / name
                        if path.exists() and not path.is_symlink(): candidates.append(str(path))
            except OSError:
                continue
        for pattern in ("/usr/lib/*-linux-gnu/security", "/lib/*-linux-gnu/security"):
            candidates.extend(glob.glob(pattern))
    # Directory snapshots cover their descendants, so avoid duplicating those
    # trees as separate backups while keeping standalone files explicit.
    ordered = sorted(set(candidates), key=lambda item: (len(Path(item).parts), item))
    roots: list[Path] = []
    result: list[str] = []
    for raw in ordered:
        path = Path(raw)

        if any(path != parent and parent in path.parents for parent in roots):
            continue

        result.append(raw)

        try:
            if path.is_dir() and not path.is_symlink():
                roots.append(path)
        except OSError:
            continue
    return result


def _execute_script(script: str, run_id: str) -> None:
    if script in {"compare/compare_pkgs.sh", "compare/compare_services.sh", "compare/compare_systemd_units.sh"}:
        lock = COMPARE_LOCKS.setdefault(script, threading.Lock())
        with lock:
            _execute_script_impl(script, run_id)
        return
    _execute_script_impl(script, run_id)


def _execute_script_impl(script: str, run_id: str) -> None:
    task = _task_by_script(script)
    config_candidates = _config_candidates(script, task)
    script_path = ROOT / script
    if not script_path.is_file():
        _finish_run(script, run_id, 127, f"Missing script: {script}", {})
        return
    privilege = [] if os.geteuid() == 0 else _privilege_prefix()
    if os.geteuid() != 0 and not privilege:
        _finish_run(script, run_id, 1, "Non-interactive sudo or doas is not configured. Run dashboard setup with an administrator; no authentication dialog was opened.", {})
        return
    script_entry = next((entry for entry in task.get("scripts", []) if entry["script"] == script), None) if task else None
    script_args = task.get("args", []) if task and task.get("script") == script else task.get("second", {}).get("args", []) if task and task.get("second", {}).get("script") == script else (script_entry or {}).get("args", [])
    command = [*privilege, "bash", str(script_path), *(str(ROOT / value) if not Path(value).is_absolute() else value for value in script_args)]
    output_path = ROOT / "log" / "webapp-runs" / f"{run_id}.log"
    stderr_path = output_path.with_name(f"{run_id}-stderr.tmp")
    try:
        backup = _create_backup(config_candidates, run_id, script) if config_candidates else {"id": None}
        if backup.get("error"):
            _finish_run(script, run_id, 1, f"Backup failed; script was not run: {backup['error']}", {"backup_error": backup["error"]})
            return
        output_path.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
        with output_path.open("ab") as output, stderr_path.open("wb") as errors:
            proc = subprocess.Popen(command, cwd=ROOT, env=env, stdout=output, stderr=errors, start_new_session=True)
            if RUNS.get(script, {}).get("run_id") == run_id:
                RUNS[script].update({"status": "Running", "message": "Running...", "exit_code": None, "pid": proc.pid, "output": str(output_path.relative_to(ROOT))})
            code = proc.wait()
        error_output = _write_error_log(run_id, output_path, stderr_path, code) if code != 0 else None
        if stderr_path.is_file():
            with output_path.open("ab") as output, stderr_path.open("rb") as errors:
                shutil.copyfileobj(errors, output)
        stderr_path.unlink(missing_ok=True)
        changes = _inspect_backup(backup["id"]) if backup.get("id") else []
        changed = [entry["path"] for entry in changes if entry["status"] in ("changed", "created", "deleted")]
        if RUNS.get(script, {}).get("run_id") == run_id:
            with STATE_LOCK:
                state = _load_state()
                state.setdefault("modified", {})[script] = changed
                _save_state(state)
        message = "Ran successfully" if code == 0 else "Failed"
        _finish_run(script, run_id, code, message, {"output": str(output_path.relative_to(ROOT)), "error_output": error_output, "modified": changed, "backup_id": backup["id"], "changes": changes})
    except OSError as exc:
        error_output = _write_error_log(run_id, output_path, stderr_path if stderr_path.exists() else None, 127) if output_path.exists() else None
        if error_output:
            with (ROOT / error_output).open("a", encoding="utf-8") as errors:
                errors.write(f"Failed to launch: {exc}\n")
        stderr_path.unlink(missing_ok=True)
        _finish_run(script, run_id, 127, f"Failed to launch: {exc}", {"error_output": error_output})


def _finish_run(script: str, run_id: str, code: int, message: str, extra: dict[str, Any]) -> None:
    result = {"status": "Ran" if code == 0 else "Failed", "message": message, "exit_code": code, "run_id": run_id, **extra}
    if RUNS.get(script, {}).get("run_id") != run_id:
        return
    with STATE_LOCK:
        state = _load_state()
        state.setdefault("runs", {})[script] = result
        _save_state(state)
    RUNS[script] = result


@app.get("/")
def dashboard():
    aggregate = [name for name in ("main/all_logs.txt", "main/all_logs(2).txt") if _is_regular_view_file(name)]
    distribution_file = ROOT / "input" / "distribution.txt"
    selected_distribution = "auto"
    try:
        selected_distribution = next((line.strip() for line in distribution_file.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")), "auto")
    except OSError:
        pass
    # Open the input editor once per browser session until administrators and
    # users are filled in; User Management and Kernel Hardening need that list.
    if _authorized_accounts_needs_setup() and not session.get("authorized_accounts_prompted"):
        session["authorized_accounts_prompted"] = True
        return redirect(url_for("edit_input", relpath=AUTHORIZED_ACCOUNTS_FILE, required="1"))
    # The manual selector is a fallback: it only appears when automatic
    # detection fails, because the baseline comparisons need a matching distro.
    distribution_error = _distribution() not in {"ubuntu", "debian", "mint"}
    return render_template("dashboard.html", tasks=_all_tasks(), inputs=INPUT_FILES, aggregate=aggregate, selected_distribution=selected_distribution, distribution_error=distribution_error)


@app.post("/run/<path:script>")
def run_script(script: str):
    task = _task_by_script(script)
    if task is None:
        abort(404)
    run_id = f"{int(time.time() * 1000)}-{os.urandom(4).hex()}"
    RUNS[script] = {"status": "Running", "message": "Running...", "exit_code": None, "run_id": run_id}
    worker = threading.Thread(target=_execute_script, args=(script, run_id), daemon=True)
    worker.start()
    return jsonify({"script": script, "run_id": run_id, "status": "Running", "message": "Running..."}), 202


@app.post("/auto-run")
def auto_run():
    run_id = f"{int(time.time() * 1000)}-{os.urandom(4).hex()}"
    RUNS["__auto_run__"] = {"status": "Running", "message": "Running...", "exit_code": None, "run_id": run_id}
    worker = threading.Thread(target=_execute_auto_run, args=(run_id,), daemon=True)
    worker.start()
    return jsonify({"run_id": run_id, "status": "Running", "message": "Auto-run started."}), 202


def _execute_auto_run(run_id: str) -> None:
    output_path = ROOT / "log" / "webapp-runs" / f"auto-{run_id}.log"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    script_run_ids = {script: f"{run_id}-{index}" for index, script in enumerate(AUTO_RUN_SCRIPTS, start=1)}
    for script, script_run_id in script_run_ids.items():
        RUNS[script] = {"status": "Running", "message": "Running from Auto-run...", "exit_code": None, "run_id": script_run_id}
    if RUNS.get("__auto_run__", {}).get("run_id") == run_id:
        RUNS["__auto_run__"]["output"] = str(output_path.relative_to(ROOT))
    results = []
    with output_path.open("a", encoding="utf-8") as output:
        print("Starting eligible scripts sequentially:", file=output, flush=True)
        for script in AUTO_RUN_SCRIPTS:
            print(f"===== {script} =====", file=output, flush=True)
        for script in AUTO_RUN_SCRIPTS:
            try:
                _execute_script(script, script_run_ids[script])
            except Exception as exc:
                _finish_run(script, script_run_ids[script], 1, f"Failed during Auto-run: {exc}", {})
            result = _status(script)
            results.append({"script": script, "status": result["status"], "message": result.get("message", "")})
            print(f"===== {result['status']}: {script}: {result.get('message', '')} =====", file=output, flush=True)
    failed = [item for item in results if item["status"] != "Ran"]
    _finish_run("__auto_run__", run_id, 1 if failed else 0, f"Auto-run complete: {len(failed)} failed out of {len(results)} scripts.", {"output": str(output_path.relative_to(ROOT)), "results": results})


@app.get("/status/<path:script>")
def status(script: str):
    if script == "auto-run":
        data = _status("__auto_run__")
        logs = []
        if data.get("output") and _is_regular_view_file(data["output"]):
            logs.append(data["output"])
        if data.get("status") == "Failed":
            for result in data.get("results", []):
                run = _status(result.get("script", ""))
                error_output = run.get("error_output")
                if run.get("status") == "Failed" and error_output and _is_regular_view_file(error_output):
                    logs.append(error_output)
        data["files"] = {"logs": logs, "configs": []}
        return jsonify(data)
    data = _status(script)
    data["files"] = _files_for_script(script)
    return jsonify(data)


@app.get("/edit/<path:relpath>")
def edit_input(relpath: str):
    if relpath not in EDITABLE_INPUT_FILES:
        abort(404)
    path = _resolve_repo_file(relpath)
    if not path.is_file() or path.is_symlink():
    	return _render_input_editor(
        	relpath,
        	path.name,
        	"",
            "This input file is missing or is not a regular file.",
            404
        )
    try:
        contents = path.read_text(encoding="utf-8")
    except OSError as exc:
        contents = ""
        error = str(exc)
    else:
        error = None
    return _render_input_editor(relpath, path.name, contents, error)


def _render_input_editor(relpath: str, filename: str, contents: str, error: str | None, status_code: int = 200):
    page_title, instructions = INPUT_EDITOR_DETAILS.get(relpath, ("Edit Input File", "Edit the original input file used by the scripts."))
    return render_template(
        "edit.html", relpath=relpath, filename=filename, contents=contents,
        page_title=page_title, instructions=instructions, error=error,
    ), status_code


@app.post("/edit/<path:relpath>")
def save_input(relpath: str):
    if relpath not in EDITABLE_INPUT_FILES:
        abort(404)
    path = _resolve_repo_file(relpath)
    if not path.is_file() or path.is_symlink():
        abort(404)
    content = request.form.get("contents", "")
    try:
        previous = path.read_bytes()
        content = content.replace("\r\n", "\n").replace("\r", "\n")
        newline = "\r\n" if b"\r\n" in previous else "\r" if b"\r" in previous and b"\n" not in previous else "\n"
        if newline != "\n":
            content = content.replace("\n", newline)
        path.write_text(content, encoding="utf-8", newline="")
    except OSError as exc:
        return _render_input_editor(relpath, path.name, content, str(exc), 500)
    return redirect(url_for("edit_input", relpath=relpath, saved="1"))


@app.get("/view")
def view_file():
    relpath = request.args.get("path", "")
    try:
        path = _resolve_repo_file(relpath)
    except Exception:
        candidate = Path(relpath)
        filepath = str(candidate if candidate.is_absolute() else ROOT / candidate)
        return render_template("viewer.html", filename=candidate.name or "File", filepath=filepath, content="", error="This path cannot be read from the dashboard."), 404
    # A declared log may not exist yet on a fresh machine; create it empty so the
    # link the dashboard just rendered still opens.
    if not path.is_file() or path.is_symlink():
        _ensure_log_file(path)
    if not path.is_file() or path.is_symlink():
        return render_template("viewer.html", filename=path.name, filepath=str(path), content="", error="File does not exist or is not a regular file.", service_log=path == ROOT / "log" / "services_log.txt", systemd_log=path == ROOT / "log" / "systemd_units_log.txt"), 404
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return render_template("viewer.html", filename=path.name, filepath=str(path), content="", error=str(exc), service_log=path == ROOT / "log" / "services_log.txt", systemd_log=path == ROOT / "log" / "systemd_units_log.txt"), 404
    return render_template("viewer.html", filename=path.name, filepath=str(path), content=content, error=None, service_log=path == ROOT / "log" / "services_log.txt", systemd_log=path == ROOT / "log" / "systemd_units_log.txt")


@app.get("/api/dashboard")
def dashboard_data():
    return jsonify({"tasks": _all_tasks()})


def _catalog() -> list[dict[str, Any]]:
    try:
        data = json.loads((BACKUP_ROOT / "catalog.json").read_text(encoding="utf-8"))
        return list(reversed(data.get("backups", [])))
    except (OSError, ValueError):
        return []


def _meld_available() -> str | None:
    path = shutil.which("meld")
    return path if path and os.access(path, os.X_OK) else None


def _launch_meld(left: Path, right: Path, directory: bool = False) -> str | None:
    meld = _meld_available()
    if not meld:
        return "Meld is not installed or is not executable. Run ./setup.sh or install Meld for this operating system."
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return "Meld could not open: no graphical desktop session is available to the Flask process (DISPLAY/WAYLAND_DISPLAY is missing)."
    if not left.exists() or not right.exists():
        return "Both comparison paths must exist."
    if left.is_symlink() or right.is_symlink():
        return "Symbolic-link comparison inputs are not supported."
    if directory:
        if not left.is_dir() or not right.is_dir(): return "Directory comparison requires two existing directories."
        if not os.access(left, os.R_OK | os.X_OK) or not os.access(right, os.R_OK | os.X_OK): return "A selected directory is not readable."
    else:
        if not left.is_file() or not right.is_file(): return "File comparison requires two existing regular files."
        if not os.access(left, os.R_OK) or not os.access(right, os.R_OK): return "A selected file is not readable."
    try:
        subprocess.Popen([meld, str(left), str(right)], cwd=ROOT, env=os.environ.copy(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError as exc:
        return f"Could not launch Meld: {exc}"
    return None


def _comparison_page(message: str | None = None, *, code: int = 200):
    return render_template("meld.html", message=message, backups=_catalog(), distribution=_distribution(), meld_installed=bool(_meld_available())), code


@app.get("/meld")
def meld_dashboard():
    return _comparison_page()


def _submitted_path(name: str) -> Path:
    raw = request.form.get(name, "").strip()
    if not raw:
        raise ValueError(f"Choose a path for {name}.")
    path = Path(raw)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Paths must be absolute and must not contain parent traversal.")
    if path.is_symlink():
        raise ValueError("Symbolic-link paths are not supported.")
    try:
        path = path.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"Path does not exist or cannot be resolved: {raw} ({exc})") from None
    return path


@app.post("/meld/compare")
def compare_paths():
    try:
        left, right = _submitted_path("left"), _submitted_path("right")
        kind = request.form.get("kind")
        if kind not in ("files", "directories"): raise ValueError("Choose files or directories.")
        error = _launch_meld(left, right, kind == "directories")
        return _comparison_page(error or "Meld comparison launched.", code=400 if error else 200)
    except ValueError as exc:
        return _comparison_page(str(exc), code=400)


@app.post("/meld/backup")
def create_manual_backup():
    try:
        path = _submitted_path("path")
        if path.is_symlink() or not (path.is_file() or path.is_dir()): raise ValueError("Choose an existing regular file or directory.")
        run_id = f"manual-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        result = _create_backup([str(path)], run_id, "Manual backup")
        if result.get("error"): return _comparison_page(f"Backup failed: {result['error']}", code=500)
        return _comparison_page(f"Backup created: {result['id']} for {path}")
    except ValueError as exc:
        return _comparison_page(str(exc), code=400)


@app.get("/meld/review/<backup_id>")
def review_run(backup_id: str):
    results = _inspect_backup(backup_id)
    if len(results) == 1 and results[0].get("status") == "error": return _comparison_page(results[0].get("error"), code=404)
    record = next((item for item in _catalog() if item["id"] == backup_id), None)
    if record is None:
        return _comparison_page("Backup record is unavailable.", code=404)
    return render_template("backup_review.html", record=record, results=results, message=None)


@app.post("/meld/compare-backup")
def compare_backup():
    backup_id, raw_path = request.form.get("backup_id", ""), request.form.get("path", "")
    result = _helper("stage", "--id", backup_id, "--path", raw_path)
    if result.get("error"): return _comparison_page(f"Could not stage comparison: {result['error']}", code=400)
    error = _launch_meld(Path(result["before"]), Path(result["current"]), bool(result.get("directory")))
    if error: return _comparison_page(error, code=400)
    return _comparison_page(f"Meld comparison launched for {raw_path}.")


@app.post("/meld/restore")
def restore_backup():
    backup_id, raw_path = request.form.get("backup_id", ""), request.form.get("path", "")
    if request.form.get("confirm") != "yes": return _comparison_page("Confirm that restoration will replace the current file contents.", code=400)
    record = next((item for item in _catalog() if item["id"] == backup_id), None)
    if not record or not any(entry["path"] == raw_path and entry["existed"] for entry in record.get("entries", [])):
        return _comparison_page("The selected backup does not contain an original version of that path.", code=404)
    current_backup = _create_backup([raw_path], f"restore-{uuid.uuid4().hex[:8]}", "Pre-restore current version")
    if current_backup.get("error"): return _comparison_page(f"Restore cancelled because the current version could not be backed up: {current_backup['error']}", code=500)
    result = _helper("restore", "--id", backup_id, "--path", raw_path)
    if result.get("error"): return _comparison_page(f"Restore failed: {result['error']}; current version backup: {current_backup['id']}", code=500)
    return _comparison_page(f"Restored {raw_path}. Previous current version backup: {current_backup['id']}.")


if __name__ == "__main__":
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise SystemExit("Run the dashboard as root: sudo ./setup.sh")
    app.run(host=os.environ.get("CYBERPATRIOT_HOST", "127.0.0.1"), port=int(os.environ.get("CYBERPATRIOT_PORT", "5000")), debug=False, threaded=True)
