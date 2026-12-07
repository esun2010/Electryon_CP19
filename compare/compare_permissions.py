#!/usr/bin/env python3
"""Read-only filesystem permission inventory and baseline comparison."""
from __future__ import annotations

import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "compare" / "permissions"

CATEGORIES = {
    "world_writable": ("safe_world_writable.txt", "unsafe_world_writable.txt", "world_writable_log.txt"),
    "suid": ("safe_suid.txt", "unsafe_suid.txt", "suid_log.txt"),
    "sgid": ("safe_sgid.txt", "unsafe_sgid.txt", "sgid_log.txt"),
    "ownership": ("safe_ownership.txt", "unsafe_ownership.txt", "ownership_log.txt"),
    "capabilities": ("safe_capabilities.txt", "unsafe_capabilities.txt", "capabilities_log.txt"),
}
EXCLUDED = {"/proc", "/sys", "/dev", "/run", "/var/run", "/var/lock"}
# getcap prints a capability set as cap_net_raw=ep or cap_a,cap_b=p.
CAPABILITY_RE = re.compile(r"cap_[a-z0-9_]+(?:=[a-z]+)?(?:,cap_[a-z0-9_]+(?:=[a-z]+)?)*")


def normalized(path: str) -> str:
    return os.path.normpath(os.path.abspath(path))


def metadata(category: str, info: os.stat_result) -> str | None:
    mode = info.st_mode
    if category == "world_writable" and mode & stat.S_IWOTH:
        return f"{mode & 0o7777:04o}"
    if category == "suid" and mode & stat.S_ISUID:
        return f"{mode & 0o7777:04o}"
    if category == "sgid" and mode & stat.S_ISGID:
        return f"{mode & 0o7777:04o}"
    if category == "ownership" and (info.st_uid != 0 or info.st_gid != 0):
        return f"{info.st_uid}:{info.st_gid}"
    return None


def load_baseline(path: Path, category: str, errors: list[str]) -> dict[str, str]:
    expected: dict[str, str] = {}
    try:
        rows = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        errors.append(f"cannot read baseline {path}: {exc}")
        return expected
    for number, raw in enumerate(rows, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split("\t")
        if len(fields) != 2 or not fields[0].startswith("/") or not fields[1].strip():
            errors.append(f"invalid baseline row {path}:{number}; expected absolute-path<TAB>metadata")
            continue
        key, value = normalized(fields[0]), fields[1].strip()
        if category == "ownership":
            if not re.fullmatch(r"[0-9]+:[0-9]+", value):
                errors.append(f"invalid ownership metadata {path}:{number}; expected uid:gid")
                continue
            uid, gid = (int(part) for part in value.split(":"))
            value = f"{uid}:{gid}"
        elif category == "capabilities":
            value = re.sub(r"\s+", "", value)
            if not CAPABILITY_RE.fullmatch(value):
                errors.append(
                    f"invalid capability metadata {path}:{number}; expected cap_name[,cap_name]=flags"
                )
                continue
        else:
            if not re.fullmatch(r"[0-7]{3,4}", value):
                errors.append(f"invalid mode metadata {path}:{number}; expected octal mode")
                continue
            value = f"{int(value, 8):04o}"
        if key in expected:
            errors.append(f"duplicate baseline path {key} at {path}:{number}")
        expected[key] = value
    return expected


def dashboard_user_home() -> str | None:
    """Find the interactive user even when Flask itself runs with uid 0."""
    account = None
    for variable in ("SUDO_UID", "PKEXEC_UID"):
        raw_uid = os.environ.get(variable, "")
        if raw_uid.isdigit():
            try:
                account = pwd.getpwuid(int(raw_uid))
                break
            except KeyError:
                pass
    if account is None:
        for variable in ("SUDO_USER", "PKEXEC_USER"):
            name = os.environ.get(variable, "")
            if name:
                try:
                    account = pwd.getpwnam(name)
                    break
                except KeyError:
                    pass
    if account is None and os.geteuid() != 0:
        try:
            account = pwd.getpwuid(os.getuid())
        except KeyError:
            pass
    if account is None:
        try:
            repo_owner = ROOT.stat().st_uid
            if repo_owner != 0:
                account = pwd.getpwuid(repo_owner)
        except (OSError, KeyError):
            pass
    home = account.pw_dir if account is not None else ""
    if not home or not os.path.isabs(home) or normalized(home) == "/":
        return None
    return normalized(home)


def excluded_paths(category: str) -> set[str]:
    paths = set(EXCLUDED)
    if category == "ownership":
        paths.add("/var")
        # Home directories are per-user by design, so their owners never match
        # a system baseline; skip the whole tree for this category.
        paths.add("/home")
        user_home = dashboard_user_home()
        if user_home:
            paths.add(user_home)
    return paths


def path_is_excluded(path: str, excluded: set[str]) -> bool:
    candidate = normalized(path)
    return any(candidate == root or candidate.startswith(root.rstrip("/") + "/") for root in excluded)


def scan(category: str) -> tuple[dict[str, str], list[str]]:
    found: dict[str, str] = {}
    errors: list[str] = []
    try:
        root_info = os.stat("/")
    except OSError as exc:
        return found, [f"cannot stat scan root /: {exc}"]

    excluded = excluded_paths(category)

    def inspect(path: str) -> None:
        if path_is_excluded(path, excluded):
            return
        try:
            info = os.lstat(path)
        except OSError as exc:
            errors.append(f"cannot inspect {path}: {exc}")
            return
        if stat.S_ISLNK(info.st_mode):
            return
        # Do not inspect mounted filesystems or bind mounts outside the root device.
        if info.st_dev != root_info.st_dev or os.path.ismount(path):
            return
        value = metadata(category, info)
        if value is not None:
            found[normalized(path)] = value

    def onerror(exc: OSError) -> None:
        errors.append(f"cannot scan {exc.filename or '/'}: {exc.strerror or exc}")

    inspect("/")
    for current, dirs, files in os.walk("/", topdown=True, followlinks=False, onerror=onerror):
        kept: list[str] = []
        for name in dirs:
            child = os.path.join(current, name)
            if path_is_excluded(child, excluded):
                continue
            try:
                info = os.lstat(child)
            except OSError as exc:
                errors.append(f"cannot inspect {child}: {exc}")
                continue
            if stat.S_ISLNK(info.st_mode) or info.st_dev != root_info.st_dev or os.path.ismount(child):
                continue
            kept.append(name)
            value = metadata(category, info)
            if value is not None:
                found[normalized(child)] = value
        dirs[:] = kept
        for name in files:
            inspect(os.path.join(current, name))
    return found, errors


def scan_capabilities() -> tuple[dict[str, str], list[str]]:
    """Inventory file capabilities the way `getcap -r /` reports them."""
    found: dict[str, str] = {}
    errors: list[str] = []
    if shutil.which("getcap") is None:
        return found, [
            "getcap is not installed; install libcap2-bin to inventory file capabilities"
        ]
    try:
        completed = subprocess.run(
            ["getcap", "-r", "/"], capture_output=True, text=True, check=False
        )
    except OSError as exc:
        return found, [f"cannot run getcap: {exc}"]
    if completed.returncode != 0 and not completed.stdout.strip():
        return found, [f"getcap failed with exit status {completed.returncode}"]
    if os.geteuid() != 0:
        errors.append(
            "capabilities were read without root, so directories that require root were skipped"
        )
    try:
        root_info = os.stat("/")
    except OSError as exc:
        return found, [f"cannot stat scan root /: {exc}"]

    excluded = excluded_paths("capabilities")
    for raw in completed.stdout.splitlines():
        fields = raw.split(None, 1)
        if len(fields) != 2 or not fields[0].startswith("/"):
            continue
        path = normalized(fields[0])
        value = re.sub(r"\s+", "", fields[1])
        if not value or path_is_excluded(path, excluded):
            continue
        try:
            info = os.lstat(path)
        except OSError as exc:
            errors.append(f"cannot inspect {path}: {exc}")
            continue
        # Same rule as the filesystem categories: only the root device is
        # graded, so capabilities inside mounted trees (snap revisions, for
        # example) are left to their own baseline.
        if info.st_dev != root_info.st_dev or os.path.ismount(path):
            continue
        found[path] = value
    return found, errors


def run(category: str) -> int:
    baseline_name, inventory_name, log_name = CATEGORIES[category]
    baseline_path = BASE / baseline_name
    inventory_path = BASE / inventory_name
    log_path = ROOT / "log" / log_name
    errors: list[str] = []
    expected = load_baseline(baseline_path, category, errors)
    ignored = excluded_paths(category)
    expected = {path: value for path, value in expected.items() if not path_is_excluded(path, ignored)}
    if category == "capabilities":
        found, scan_errors = scan_capabilities()
    else:
        found, scan_errors = scan(category)
    errors.extend(scan_errors)
    BASE.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    metadata_label = {"ownership": "uid:gid", "capabilities": "capability set"}.get(
        category, "mode"
    )
    inventory_lines = [f"# path\tmetadata ({metadata_label})"]
    inventory_lines.extend(f"{path}\t{value}" for path, value in sorted(found.items()))
    inventory_path.write_text("\n".join(inventory_lines) + "\n", encoding="utf-8")

    unexpected = [(path, value) for path, value in found.items() if expected.get(path) != value]
    missing = [(path, value) for path, value in expected.items() if found.get(path) != value]
    output = [f"Compare Permissions: {category.replace('_', ' ')}", ""]
    output.append("Unexpected entries:")
    output.extend(f"[unexpected] {path}\t{value}" for path, value in sorted(unexpected))
    if not unexpected:
        output.append("(none)")
    output.extend(("", "Missing or changed expected entries:"))
    output.extend(f"[missing] {path}\t{value}" for path, value in sorted(missing))
    if not missing:
        output.append("(none)")
    output.extend(("", "Errors:"))
    output.extend(f"[error] {item}" for item in errors)
    if not errors:
        output.append("(none)")
    log_path.write_text("\n".join(output) + "\n", encoding="utf-8")
    print(f"{category} audit complete. Inventory: {inventory_path}; findings: {log_path}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in CATEGORIES:
        print(
            "Usage: compare_permissions.py {" + "|".join(CATEGORIES) + "}",
            file=sys.stderr,
        )
        raise SystemExit(2)
    raise SystemExit(run(sys.argv[1]))
