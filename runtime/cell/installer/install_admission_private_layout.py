#!/usr/bin/env python3
"""Create or validate the empty Cell admission-private credential directory."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import sys


CANONICAL_BASE = Path("/opt/manufacturing-cell")
DIRECTORY_NAME = "admission-private"


class LayoutError(RuntimeError):
    """The public install layout cannot be safely created or accepted."""


def _mode(value: os.stat_result) -> int:
    return stat.S_IMODE(value.st_mode)


def ensure_layout(
    base: Path = CANONICAL_BASE,
    *,
    root_uid: int = 0,
    root_gid: int = 0,
) -> Path:
    base_flags = os.O_RDONLY | os.O_DIRECTORY
    child_flags = os.O_RDONLY | os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        base_flags |= os.O_NOFOLLOW
        child_flags |= os.O_NOFOLLOW
    try:
        base_fd = os.open(base, base_flags)
    except OSError as error:
        raise LayoutError(f"manufacturing-cell root cannot be opened safely: {error}") from error
    try:
        base_value = os.fstat(base_fd)
        if (
            not stat.S_ISDIR(base_value.st_mode)
            or base_value.st_uid != root_uid
            or base_value.st_gid != root_gid
            or _mode(base_value) != 0o755
        ):
            raise LayoutError("manufacturing-cell root owner/mode mismatch")

        created = False
        try:
            os.mkdir(DIRECTORY_NAME, 0o711, dir_fd=base_fd)
            created = True
        except FileExistsError:
            pass

        path = base / DIRECTORY_NAME
        if os.path.ismount(path):
            raise LayoutError("admission-private must not be a mount point")
        try:
            child_fd = os.open(DIRECTORY_NAME, child_flags, dir_fd=base_fd)
        except OSError as error:
            raise LayoutError(f"admission-private cannot be opened safely: {error}") from error
        try:
            value = os.fstat(child_fd)
            if not stat.S_ISDIR(value.st_mode):
                raise LayoutError("admission-private must be a real directory")
            if not created and (
                value.st_uid != root_uid
                or value.st_gid != root_gid
                or _mode(value) != 0o711
            ):
                raise LayoutError("existing admission-private owner/mode mismatch")
            entries = sorted(os.listdir(child_fd))
            if entries:
                raise LayoutError(
                    "admission-private must be empty during public installation: "
                    + ",".join(entries)
                )
            if created:
                os.fchown(child_fd, root_uid, root_gid)
                os.fchmod(child_fd, 0o711)
                os.fsync(child_fd)
            final = os.fstat(child_fd)
            if (final.st_uid, final.st_gid, _mode(final)) != (root_uid, root_gid, 0o711):
                raise LayoutError("admission-private postcondition mismatch")
        finally:
            os.close(child_fd)
        os.fsync(base_fd)
        return path
    finally:
        os.close(base_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--test-base",
        type=Path,
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args(argv)
    if args.test_base is None:
        if os.geteuid() != 0:
            raise LayoutError("admission-private layout installer must run as root")
        base = CANONICAL_BASE
        uid = gid = 0
    else:
        base = args.test_base.resolve()
        uid = os.geteuid()
        gid = os.getegid()
    path = ensure_layout(base, root_uid=uid, root_gid=gid)
    print(f"ADMISSION_PRIVATE_LAYOUT_READY={path}")
    print("PRIVATE_CREDENTIAL_CREATED=false")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except LayoutError as error:
        print(f"ADMISSION_PRIVATE_LAYOUT_ERROR={error}", file=sys.stderr)
        raise SystemExit(1)
