#!/usr/bin/env python3
"""Transactionally replace the Cell Lease Execution TA normal-world artifact.

This tool is deliberately narrower than a package manager.  It accepts one
reviewed signed TA, preserves the prior file in a root-only transaction, and
publishes the replacement durably.  It never rolls back automatically.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


SCHEMA = "cell_signed_ta_activation/v1"
TA_RELATIVE = Path("lib/optee_armtz/877663a7-e7d8-4e3d-82f9-0c1b078f3075.ta")
STATE_RELATIVE = Path("var/lib/manufacturing-cell")
TRANSACTIONS_RELATIVE = Path("var/lib/manufacturing-cell/ta-activation-transactions")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class ActivationError(RuntimeError):
    """The activation cannot safely proceed."""


def root_identity() -> tuple[int, int]:
    return (0, 0)


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sha256_fd(descriptor: int) -> str:
    digest = hashlib.sha256()
    os.lseek(descriptor, 0, os.SEEK_SET)
    while chunk := os.read(descriptor, 1024 * 1024):
        digest.update(chunk)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return digest.hexdigest()


def open_regular(path: Path) -> int:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    value = os.fstat(descriptor)
    if not stat.S_ISREG(value.st_mode):
        os.close(descriptor)
        raise ActivationError(f"not a regular file: {path}")
    return descriptor


def sha256_path(path: Path) -> str:
    descriptor = open_regular(path)
    try:
        return sha256_fd(descriptor)
    finally:
        os.close(descriptor)


def fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path,
        os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_durable(path: Path, content: bytes, mode: int) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        os.fchmod(descriptor, mode)
        os.fchown(descriptor, 0, 0)
        offset = 0
        while offset < len(content):
            offset += os.write(descriptor, content[offset:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def copy_fd(source: int, destination: Path, mode: int) -> None:
    descriptor = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        os.fchmod(descriptor, mode)
        os.fchown(descriptor, 0, 0)
        os.lseek(source, 0, os.SEEK_SET)
        while chunk := os.read(source, 1024 * 1024):
            offset = 0
            while offset < len(chunk):
                offset += os.write(descriptor, chunk[offset:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def assert_root_directory(path: Path, expected_mode: int) -> os.stat_result:
    value = path.stat(follow_symlinks=False)
    expected_uid, expected_gid = root_identity()
    if (
        not stat.S_ISDIR(value.st_mode)
        or value.st_uid != expected_uid
        or value.st_gid != expected_gid
        or stat.S_IMODE(value.st_mode) != expected_mode
    ):
        raise ActivationError(f"unsafe directory metadata: {path}")
    return value


def ensure_state_directory(target_root: Path) -> Path:
    """Create or security-narrow the shared root-only transaction parent."""

    var = target_root / "var"
    lib = var / "lib"
    assert_root_directory(var, 0o755)
    assert_root_directory(lib, 0o755)
    state = target_root / STATE_RELATIVE
    try:
        state.mkdir(mode=0o700)
    except FileExistsError:
        value = state.stat(follow_symlinks=False)
        expected_uid, expected_gid = root_identity()
        if (
            not stat.S_ISDIR(value.st_mode)
            or value.st_uid != expected_uid
            or value.st_gid != expected_gid
        ):
            raise ActivationError(f"unsafe directory metadata: {state}")
        os.chmod(state, 0o700, follow_symlinks=False)
    os.chown(state, 0, 0, follow_symlinks=False)
    assert_root_directory(state, 0o700)
    fsync_directory(lib)
    return state


def resolve_target_parent(target_root: Path) -> Path:
    lib = target_root / "lib"
    if lib.is_symlink():
        if os.readlink(lib) != "usr/lib":
            raise ActivationError("unexpected /lib symlink")
        assert_root_directory(target_root / "usr", 0o755)
        assert_root_directory(target_root / "usr/lib", 0o755)
        parent = target_root / "usr/lib/optee_armtz"
    else:
        assert_root_directory(lib, 0o755)
        parent = lib / "optee_armtz"
    assert_root_directory(parent, 0o755)
    return parent


def transaction_path(target_root: Path, transaction_id: str) -> Path:
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{7,95}", transaction_id):
        raise ActivationError("invalid transaction ID")
    return target_root / TRANSACTIONS_RELATIVE / transaction_id


def validate_final(target: Path, expected_sha256: str) -> None:
    value = target.stat(follow_symlinks=False)
    expected_uid, expected_gid = root_identity()
    if (
        not stat.S_ISREG(value.st_mode)
        or value.st_uid != expected_uid
        or value.st_gid != expected_gid
        or stat.S_IMODE(value.st_mode) != 0o444
        or sha256_path(target) != expected_sha256
    ):
        raise ActivationError("installed TA identity or metadata mismatch")


def activate(
    *,
    staged_ta: Path,
    expected_sha256: str,
    expected_previous_sha256: str,
    target_root: Path,
    transaction_id: str,
) -> dict[str, object]:
    if os.geteuid() != 0:
        raise ActivationError("root required")
    if not HEX64.fullmatch(expected_sha256) or not HEX64.fullmatch(
        expected_previous_sha256
    ):
        raise ActivationError("invalid SHA-256 input")

    target_root = target_root.resolve(strict=True)
    parent = resolve_target_parent(target_root)
    parent_before = parent.stat(follow_symlinks=False)
    target = parent / TA_RELATIVE.name
    validate_final(target, expected_previous_sha256)

    source = open_regular(staged_ta)
    try:
        if sha256_fd(source) != expected_sha256:
            raise ActivationError("staged TA SHA-256 mismatch")

        state = ensure_state_directory(target_root)
        root = state / "ta-activation-transactions"
        root.mkdir(exist_ok=True, mode=0o700)
        os.chown(root, 0, 0)
        os.chmod(root, 0o700)
        assert_root_directory(root, 0o700)
        transaction = transaction_path(target_root, transaction_id)
        transaction.mkdir(mode=0o700)
        os.chown(transaction, 0, 0)
        os.chmod(transaction, 0o700)
        fsync_directory(root)

        previous = transaction / "previous.ta"
        staged = transaction / "staged.ta"
        journal = transaction / "journal.json"
        current = open_regular(target)
        try:
            copy_fd(current, previous, 0o600)
        finally:
            os.close(current)
        copy_fd(source, staged, 0o444)
        journal_value: dict[str, object] = {
            "schema_version": SCHEMA,
            "transaction_id": transaction_id,
            "state": "staged",
            "previous_sha256": expected_previous_sha256,
            "replacement_sha256": expected_sha256,
            "target": "/" + TA_RELATIVE.as_posix(),
        }
        write_durable(journal, canonical_json(journal_value), 0o600)
        fsync_directory(transaction)

        parent_after = parent.stat(follow_symlinks=False)
        if (parent_after.st_dev, parent_after.st_ino) != (
            parent_before.st_dev,
            parent_before.st_ino,
        ):
            raise ActivationError("TA parent directory changed during activation")
        transaction_fd = os.open(
            transaction,
            os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
        )
        parent_fd = os.open(
            parent,
            os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            os.replace(
                staged.name,
                target.name,
                src_dir_fd=transaction_fd,
                dst_dir_fd=parent_fd,
            )
        finally:
            os.close(parent_fd)
            os.close(transaction_fd)
        validate_final(target, expected_sha256)
        fsync_directory(parent)

        journal_value["state"] = "completed"
        replacement = transaction / "journal.completed.json"
        write_durable(replacement, canonical_json(journal_value), 0o600)
        os.replace(replacement, journal)
        fsync_directory(transaction)
        return {
            "status": "completed",
            "transaction_id": transaction_id,
            "previous_sha256": expected_previous_sha256,
            "replacement_sha256": expected_sha256,
        }
    finally:
        os.close(source)


def inspect(
    *,
    expected_sha256: str,
    expected_previous_sha256: str,
    target_root: Path,
    transaction_id: str,
) -> dict[str, object]:
    if os.geteuid() != 0:
        raise ActivationError("root required")
    target_root = target_root.resolve(strict=True)
    target = resolve_target_parent(target_root) / TA_RELATIVE.name
    transaction = transaction_path(target_root, transaction_id)
    assert_root_directory(transaction, 0o700)
    journal = json.loads((transaction / "journal.json").read_text(encoding="utf-8"))
    expected = {
        "schema_version": SCHEMA,
        "transaction_id": transaction_id,
        "state": "completed",
        "previous_sha256": expected_previous_sha256,
        "replacement_sha256": expected_sha256,
        "target": "/" + TA_RELATIVE.as_posix(),
    }
    if journal != expected:
        raise ActivationError("transaction journal mismatch")
    previous = transaction / "previous.ta"
    previous_value = previous.stat(follow_symlinks=False)
    expected_uid, expected_gid = root_identity()
    if (
        not stat.S_ISREG(previous_value.st_mode)
        or previous_value.st_uid != expected_uid
        or previous_value.st_gid != expected_gid
        or stat.S_IMODE(previous_value.st_mode) != 0o600
        or sha256_path(previous) != expected_previous_sha256
    ):
        raise ActivationError("preserved TA mismatch")
    if (transaction / "staged.ta").exists():
        raise ActivationError("completed transaction retains staged TA")
    validate_final(target, expected_sha256)
    return {"status": "completed", "transaction_id": transaction_id}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--action", required=True, choices=("activate", "inspect"))
    parser.add_argument("--staged-ta", type=Path)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--expected-previous-sha256", required=True)
    parser.add_argument("--target-root", type=Path, default=Path("/"))
    parser.add_argument("--transaction-id", required=True)
    args = parser.parse_args()
    try:
        if args.action == "activate":
            if args.staged_ta is None:
                raise ActivationError("--staged-ta is required for activate")
            result = activate(
                staged_ta=args.staged_ta,
                expected_sha256=args.expected_sha256,
                expected_previous_sha256=args.expected_previous_sha256,
                target_root=args.target_root,
                transaction_id=args.transaction_id,
            )
        else:
            result = inspect(
                expected_sha256=args.expected_sha256,
                expected_previous_sha256=args.expected_previous_sha256,
                target_root=args.target_root,
                transaction_id=args.transaction_id,
            )
    except (ActivationError, FileExistsError, FileNotFoundError, OSError, ValueError):
        print("SIGNED_TA_ACTIVATION_ERROR", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
