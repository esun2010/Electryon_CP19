#!/usr/bin/env python3
"""Minimal editor/validator for UID and primary-GID changes made through vipw."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import NoReturn

NAME_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*\$?")


def fail(message: str) -> NoReturn:
    print(f"vipw identity correction: {message}", file=sys.stderr)
    raise SystemExit(1)


def requested_id(name: str) -> str | None:
    raw = os.environ.get(name, "")
    if raw == "":
        return None
    if not raw.isdecimal() or int(raw) <= 0:
        fail(f"{name} must be a positive integer")
    return raw


def compat_record(fields: list[bytes]) -> bool:
    """NIS/compat entries ('+', '-') are not local account records."""
    return bool(fields) and fields[0][:1] in (b"+", b"-")


def edit_passwd_temp(path: Path) -> None:
    username = os.environ.get("CP_VIPW_USERNAME", "")
    new_uid = requested_id("CP_VIPW_UID")
    new_gid = requested_id("CP_VIPW_GID")
    if not NAME_PATTERN.fullmatch(username):
        fail("invalid target username")
    if new_uid is None and new_gid is None:
        fail("no UID or primary GID change was requested")

    raw = path.read_bytes()
    lines = raw.splitlines(keepends=True)
    matches = 0
    updated: list[bytes] = []
    for line in lines:
        body = line.rstrip(b"\r\n")
        ending = line[len(body):]
        fields = body.split(b":")
        if compat_record(fields):
            updated.append(line)
            continue
        if fields[0].decode("utf-8", "surrogateescape") == username:
            matches += 1
            if len(fields) != 7:
                fail(f"{username} is not a complete passwd record")
            if new_uid is not None:
                if fields[2] != b"0":
                    fail(f"{username} is missing or no longer has UID 0")
                fields[2] = new_uid.encode("ascii")
            if new_gid is not None:
                if fields[3] != b"0":
                    fail(f"{username} is missing or no longer has primary GID 0")
                fields[3] = new_gid.encode("ascii")
            line = b":".join(fields) + ending
        updated.append(line)

    if matches != 1:
        fail(f"expected one passwd entry for {username}, found {matches}")
    if new_uid is not None:
        assigned = 0
        for line in updated:
            fields = line.rstrip(b"\r\n").split(b":")
            if len(fields) == 7 and not compat_record(fields) and fields[2] == new_uid.encode("ascii"):
                assigned += 1
        if assigned != 1:
            fail(f"UID {new_uid} is already assigned in the passwd file")
    path.write_bytes(b"".join(updated))


def validate_passwd(
    path: Path,
    username: str = "",
    expected_uid: str | None = None,
    expected_gid: str | None = None,
    final: bool = False,
) -> None:
    for value in (expected_uid, expected_gid):
        if value is not None and (not value.isdecimal() or int(value) <= 0):
            fail("expected UID and primary GID must be positive integers")
    try:
        raw = path.read_bytes()
    except OSError as error:
        fail(f"cannot read {path}: {error}")

    names: set[str] = set()
    uid_counts: dict[str, int] = {}
    root_entries = 0
    target_entries = 0
    for line_number, raw_line in enumerate(raw.splitlines(), start=1):
        # Real-world account databases carry non-UTF-8 GECOS bytes; keep parsing
        # them instead of refusing to correct the account.
        text = raw_line.decode("utf-8", "surrogateescape")
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        fields = text.split(":")
        if fields[0].startswith(("+", "-")):
            continue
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
            if expected_uid is not None and uid != expected_uid:
                fail(f"{username} has UID {uid}, expected {expected_uid}")
            if expected_gid is not None and fields[3] != expected_gid:
                fail(f"{username} has primary GID {fields[3]}, expected {expected_gid}")

    if root_entries != 1:
        fail(f"expected exactly one root entry, found {root_entries}")
    if username and target_entries != 1:
        fail(f"expected exactly one corrected entry for {username}, found {target_entries}")
    if expected_uid is not None and uid_counts.get(expected_uid, 0) != 1:
        fail(f"UID {expected_uid} is not unique after the correction")


def main() -> None:
    args = sys.argv[1:]
    if len(args) == 1:
        edit_passwd_temp(Path(args[0]))
        return
    if not args or args[0] != "--validate":
        fail("unexpected invocation")
    path = ""
    username = ""
    expected_uid = None
    expected_gid = None
    final = False
    index = 1
    while index < len(args):
        option = args[index]
        if option == "--final":
            final = True
            index += 1
        elif option == "--user" and index + 1 < len(args):
            username = args[index + 1]
            index += 2
        elif option == "--uid" and index + 1 < len(args):
            expected_uid = args[index + 1]
            index += 2
        elif option == "--gid" and index + 1 < len(args):
            expected_gid = args[index + 1]
            index += 2
        elif not path:
            path = option
            index += 1
        else:
            fail(f"unexpected argument: {option}")
    if not path:
        fail("no passwd file was given to validate")
    validate_passwd(Path(path), username, expected_uid, expected_gid, final)


if __name__ == "__main__":
    main()
