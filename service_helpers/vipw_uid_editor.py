#!/usr/bin/env python3
"""Minimal editor/validator for UID-only changes made through vipw."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import NoReturn


def fail(message: str) -> NoReturn:
    print(f"vipw UID correction: {message}", file=sys.stderr)
    raise SystemExit(1)


def edit_passwd_temp(path: Path) -> None:
    username = os.environ.get("CP_VIPW_USERNAME", "")
    new_uid = os.environ.get("CP_VIPW_UID", "")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*\$?", username):
        fail("invalid target username")
    if not new_uid.isdecimal() or int(new_uid) <= 0:
        fail("new UID must be a positive integer")

    raw = path.read_bytes()
    lines = raw.splitlines(keepends=True)
    matches = 0
    updated_lines: list[bytes] = []
    for line in lines:
        body = line.rstrip(b"\r\n")
        ending = line[len(body) :]
        fields = body.split(b":")
        if fields and fields[0].decode("utf-8", "surrogateescape") == username:
            matches += 1
            if len(fields) < 7 or fields[2] != b"0":
                fail(f"{username} is missing or no longer has UID 0")
            if any(len(candidate) > 2 and candidate[2] == new_uid.encode() for candidate in (item.rstrip(b"\r\n").split(b":") for item in lines)):
                fail(f"UID {new_uid} is already assigned in the passwd file")
            fields[2] = new_uid.encode("ascii")
            line = b":".join(fields) + ending
        updated_lines.append(line)

    if matches != 1:
        fail(f"expected one passwd entry for {username}, found {matches}")
    path.write_bytes(b"".join(updated_lines))


def validate_passwd(path: Path, username: str = "", expected_uid: str = "", final: bool = False) -> None:
    if username and (not expected_uid.isdecimal() or int(expected_uid) <= 0):
        fail("expected UID must be a positive integer")
    try:
        lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as error:
        fail(f"cannot read {path}: {error}")

    names: set[str] = set()
    uid_counts: dict[str, int] = {}
    root_entries = 0
    target_entries = 0
    for line_number, line in enumerate(lines, start=1):
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7 or not fields[0] or not fields[2].isdecimal() or not fields[3].isdecimal():
            fail(f"invalid passwd record on line {line_number}")
        name, uid = fields[0], fields[2]
        if name in names:
            fail(f"duplicate username {name} in passwd database")
        names.add(name)
        uid_counts[uid] = uid_counts.get(uid, 0) + 1
        if name == "root":
            root_entries += 1
            if uid != "0":
                fail("root no longer has UID 0")
        elif final and uid == "0":
            fail(f"non-root UID-zero account remains: {name}")
        if username and name == username:
            target_entries += 1
            if uid != expected_uid:
                fail(f"{username} has UID {uid}, expected {expected_uid}")

    if root_entries != 1:
        fail(f"expected exactly one root entry, found {root_entries}")
    if username and target_entries != 1:
        fail(f"expected exactly one corrected entry for {username}, found {target_entries}")
    if username and uid_counts.get(expected_uid, 0) != 1:
        fail(f"UID {expected_uid} is not unique after the correction")
    if final and root_entries != 1:
        fail("final validation requires root to be the sole UID-zero account")


def main() -> None:
    if len(sys.argv) == 2:
        edit_passwd_temp(Path(sys.argv[1]))
        return
    if len(sys.argv) == 5 and sys.argv[1] == "--validate":
        validate_passwd(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
        return
    if len(sys.argv) == 3 and sys.argv[1] == "--validate-final":
        validate_passwd(Path(sys.argv[2]), final=True)
        return
    fail("unexpected invocation")


if __name__ == "__main__":
    main()
