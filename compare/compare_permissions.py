#!/usr/bin/env python3
"""Read-only filesystem permission inventory and baseline comparison."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "compare" / "permissions"

CATEGORIES = {
    "world_writable": ("safe_world_writable.txt", "unsafe_world_writable.txt", "world_writable_log.txt"),
    "suid": ("safe_suid.txt", "unsafe_suid.txt", "suid_log.txt"),
    "sgid": ("safe_sgid.txt", "unsafe_sgid.txt", "sgid_log.txt"),
    "ownership": ("safe_ownership.txt", "unsafe_ownership.txt", "ownership_log.txt"),
}
EXCLUDED = {"/proc", "/sys", "/dev", "/run", "/var/run", "/var/lock"}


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


def load_baseline(path: Path, errors: list[str]) -> dict[str, str]:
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
        if key in expected:
            errors.append(f"duplicate baseline path {key} at {path}:{number}")
        expected[key] = value
    return expected


def scan(category: str) -> tuple[dict[str, str], list[str]]:
    found: dict[str, str] = {}
    errors: list[str] = []
    try:
        root_info = os.stat("/")
    except OSError as exc:
        return found, [f"cannot stat scan root /: {exc}"]

    def inspect(path: str) -> None:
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
            if normalized(child) in EXCLUDED:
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


def run(category: str) -> int:
    baseline_name, inventory_name, log_name = CATEGORIES[category]
    baseline_path = BASE / baseline_name
    inventory_path = BASE / inventory_name
    log_path = ROOT / "log" / log_name
    errors: list[str] = []
    expected = load_baseline(baseline_path, errors)
    found, scan_errors = scan(category)
    errors.extend(scan_errors)
    BASE.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    inventory_lines = [f"# path\tmetadata ({'mode' if category != 'ownership' else 'uid:gid'})"]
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
        print("Usage: compare_permissions.py {world_writable|suid|sgid|ownership}", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(run(sys.argv[1]))
