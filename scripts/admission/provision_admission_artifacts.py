#!/usr/bin/env python3
"""Durably create or replace one validated Cell admission credential pair."""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
import pwd
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


MANIFEST_SCHEMA = "lab_oem_d3_ceremony_manifest/v1"
JOURNAL_SCHEMA = "cell_admission_artifact_transaction/v1"
CERT_NAME = "device_admission_certificate.json"
WITNESS_NAME = "device_admission_witness.json"
VALIDATOR_RELATIVE = Path("aztec/scripts/validate_device_admission_artifacts.ts")
VALIDATOR_PATH = "/usr/local/lib/nodejs/node-v24.15.0-linux-arm64/bin:/usr/local/bin:/usr/bin:/bin"
HEX64 = frozenset("0123456789abcdef")
MANIFEST_KEYS = {
    "schema_version",
    "ceremony_id",
    "completion_state",
    "session_id_sha256",
    "challenge_request_sha256",
    "capture_sha256",
    "evidence_sha256",
    "measurement_policy_sha256",
    "policy_provenance_sha256",
    "receipt_public_key_sha256",
    "certificate_sha256",
    "witness_transport_sha256",
    "authority_public_key_sha256",
}
JOURNAL_KEYS = {
    "schema_version",
    "ceremony_id",
    "operation",
    "certificate_sha256",
    "witness_sha256",
    "authority_public_key_sha256",
    "manifest_sha256",
    "state",
    "previous_certificate_sha256",
    "previous_witness_sha256",
    "published",
}


class ProvisionError(RuntimeError):
    pass


@dataclass(frozen=True)
class Inputs:
    action: str
    manifest: Path
    certificate: Path
    certificate_sha256: str
    witness: Path
    witness_sha256: str
    authority_public_key_sha256: str
    target_root: Path
    operation: str
    actor_name: str
    actor_uid: int
    actor_gid: int
    root_uid: int
    root_gid: int
    test_mode: bool = False
    fault: str | None = None

    @property
    def filesystem_root(self) -> Path:
        if self.target_root.name != "manufacturing-cell" or self.target_root.parent.name != "opt":
            raise ProvisionError("target root must end in /opt/manufacturing-cell")
        return self.target_root.parent.parent

    @property
    def certificate_dir(self) -> Path:
        return self.target_root / "provisioning"

    @property
    def witness_dir(self) -> Path:
        return self.target_root / "admission-private"

    @property
    def installed_certificate(self) -> Path:
        return self.certificate_dir / CERT_NAME

    @property
    def installed_witness(self) -> Path:
        return self.witness_dir / WITNESS_NAME

    @property
    def validator(self) -> Path:
        return self.target_root / VALIDATOR_RELATIVE

    @property
    def transaction_parent(self) -> Path:
        return self.filesystem_root / "var/lib/manufacturing-cell/admission-transactions"

    @property
    def ceremony_id(self) -> str:
        return load_manifest(self)["ceremony_id"]

    @property
    def manifest_sha256(self) -> str:
        return sha256_path(self.manifest)

    @property
    def transaction(self) -> Path:
        return self.transaction_parent / self.ceremony_id

    @property
    def journal(self) -> Path:
        return self.transaction / "transaction.json"

    @property
    def new_dir(self) -> Path:
        return self.transaction / "new"

    @property
    def previous_dir(self) -> Path:
        return self.transaction / "previous"

    @property
    def certificate_tmp_name(self) -> str:
        return f".admission-{self.ceremony_id}.certificate.tmp"

    @property
    def witness_tmp_name(self) -> str:
        return f".admission-{self.ceremony_id}.witness.tmp"


def mode(value: os.stat_result) -> int:
    return stat.S_IMODE(value.st_mode)


def require_hash(value: str, label: str) -> str:
    if len(value) != 64 or any(character not in HEX64 for character in value):
        raise ProvisionError(f"{label} must be 32-byte lowercase hex")
    return value


def sha256_fd(descriptor: int) -> str:
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return digest.hexdigest()


def sha256_path(path: Path) -> str:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        value = os.fstat(descriptor)
        if not stat.S_ISREG(value.st_mode):
            raise ProvisionError(f"input must be a regular non-symlink file: {path}")
        return sha256_fd(descriptor)
    finally:
        os.close(descriptor)


def lstat_optional(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def assert_directory(path: Path, uid: int, gid: int, expected_mode: int, label: str) -> None:
    value = lstat_optional(path)
    if value is None or not stat.S_ISDIR(value.st_mode) or stat.S_ISLNK(value.st_mode):
        raise ProvisionError(f"{label} must be a real directory")
    if (value.st_uid, value.st_gid, mode(value)) != (uid, gid, expected_mode):
        raise ProvisionError(f"{label} owner/mode mismatch")


def open_directory(path: Path, uid: int, gid: int, expected_mode: int, label: str) -> int:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        raise ProvisionError(f"{label} cannot be opened safely: {error}") from error
    value = os.fstat(descriptor)
    if not stat.S_ISDIR(value.st_mode) or (
        value.st_uid,
        value.st_gid,
        mode(value),
    ) != (uid, gid, expected_mode):
        os.close(descriptor)
        raise ProvisionError(f"{label} descriptor owner/mode mismatch")
    return descriptor


def assert_same_directory(path: Path, descriptor: int, label: str) -> None:
    by_path = path.stat(follow_symlinks=False)
    by_fd = os.fstat(descriptor)
    if not stat.S_ISDIR(by_path.st_mode) or (
        by_path.st_dev,
        by_path.st_ino,
    ) != (by_fd.st_dev, by_fd.st_ino):
        raise ProvisionError(f"{label} was replaced during the transaction")


def rename_noreplace_at(
    source_directory_fd: int,
    source_name: str,
    destination_directory_fd: int,
    destination_name: str,
) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        raise ProvisionError("renameat2(RENAME_NOREPLACE) is unavailable")
    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    result = renameat2(
        source_directory_fd,
        os.fsencode(source_name),
        destination_directory_fd,
        os.fsencode(destination_name),
        1,
    )
    if result != 0:
        error = ctypes.get_errno()
        if error == errno.EXDEV:
            raise ProvisionError("cross-device publication rejected")
        if error == errno.EEXIST:
            raise ProvisionError(f"destination already exists: {destination_name}")
        raise ProvisionError(f"no-clobber rename failed: {os.strerror(error)}")


def assert_file_at(
    directory_fd: int,
    name: str,
    uid: int,
    gid: int,
    expected_mode: int,
    expected_hash: str | None,
    label: str,
) -> str:
    try:
        value = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        raise ProvisionError(f"{label} is absent") from None
    if not stat.S_ISREG(value.st_mode) or stat.S_ISLNK(value.st_mode):
        raise ProvisionError(f"{label} must be a regular non-symlink file")
    if (value.st_uid, value.st_gid, mode(value)) != (uid, gid, expected_mode):
        raise ProvisionError(f"{label} owner/mode mismatch")
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
    try:
        actual = sha256_fd(descriptor)
    finally:
        os.close(descriptor)
    if expected_hash is not None and actual != expected_hash:
        raise ProvisionError(f"{label} SHA-256 mismatch")
    return actual


def load_manifest(inputs: Inputs) -> dict[str, str]:
    try:
        value = json.loads(inputs.manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ProvisionError(f"ceremony manifest is unreadable: {error}") from error
    if not isinstance(value, dict) or set(value) != MANIFEST_KEYS:
        raise ProvisionError("ceremony manifest shape mismatch")
    if not all(isinstance(item, str) for item in value.values()):
        raise ProvisionError("ceremony manifest values must be strings")
    typed = dict(value)
    if typed["schema_version"] != MANIFEST_SCHEMA:
        raise ProvisionError("ceremony manifest schema mismatch")
    if typed["completion_state"] != "validated-for-publication":
        raise ProvisionError("ceremony manifest is not completed and validated")
    for key in MANIFEST_KEYS - {"schema_version", "completion_state"}:
        require_hash(typed[key], f"ceremony manifest {key}")
    if typed["certificate_sha256"] != inputs.certificate_sha256:
        raise ProvisionError("ceremony certificate hash does not match the approved input")
    if typed["witness_transport_sha256"] != inputs.witness_sha256:
        raise ProvisionError("ceremony witness hash does not match the approved input")
    if typed["authority_public_key_sha256"] != inputs.authority_public_key_sha256:
        raise ProvisionError("ceremony authority hash does not match the approved input")
    return typed


def validate_inputs(inputs: Inputs) -> dict[str, str]:
    require_hash(inputs.certificate_sha256, "certificate SHA-256")
    require_hash(inputs.witness_sha256, "witness SHA-256")
    require_hash(inputs.authority_public_key_sha256, "authority public-key SHA-256")
    manifest = load_manifest(inputs)
    if sha256_path(inputs.certificate) != inputs.certificate_sha256:
        raise ProvisionError("certificate input SHA-256 mismatch")
    if sha256_path(inputs.witness) != inputs.witness_sha256:
        raise ProvisionError("witness input SHA-256 mismatch")
    return manifest


def ensure_directory_at(
    parent_fd: int,
    name: str,
    uid: int,
    gid: int,
    expected_mode: int,
    label: str,
) -> int:
    try:
        os.mkdir(name, expected_mode, dir_fd=parent_fd)
        created = True
    except FileExistsError:
        created = False
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    if created:
        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, expected_mode)
        os.fsync(descriptor)
        os.fsync(parent_fd)
    value = os.fstat(descriptor)
    if not stat.S_ISDIR(value.st_mode) or (
        value.st_uid,
        value.st_gid,
        mode(value),
    ) != (uid, gid, expected_mode):
        os.close(descriptor)
        raise ProvisionError(f"{label} owner/mode mismatch")
    return descriptor


def copy_fd_to_new_at(
    source_fd: int,
    destination_directory_fd: int,
    destination_name: str,
    uid: int,
    gid: int,
    destination_mode: int,
) -> None:
    destination_fd = os.open(
        destination_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        destination_mode,
        dir_fd=destination_directory_fd,
    )
    try:
        os.fchown(destination_fd, uid, gid)
        os.fchmod(destination_fd, destination_mode)
        os.lseek(source_fd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(source_fd, 1024 * 1024)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                view = view[os.write(destination_fd, view):]
        os.fsync(destination_fd)
    finally:
        os.close(destination_fd)
    os.fsync(destination_directory_fd)


def copy_path_to_new_at(
    source: Path,
    expected_hash: str,
    destination_directory_fd: int,
    destination_name: str,
    uid: int,
    gid: int,
    destination_mode: int,
) -> None:
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        value = os.fstat(source_fd)
        if not stat.S_ISREG(value.st_mode):
            raise ProvisionError(f"source is not a regular file: {source}")
        if sha256_fd(source_fd) != expected_hash:
            raise ProvisionError(f"source changed before durable copy: {source}")
        copy_fd_to_new_at(
            source_fd,
            destination_directory_fd,
            destination_name,
            uid,
            gid,
            destination_mode,
        )
    finally:
        os.close(source_fd)


def write_json_at(
    directory_fd: int,
    temporary_name: str,
    final_name: str,
    value: dict[str, object],
    uid: int,
    gid: int,
) -> None:
    encoded = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    descriptor = os.open(
        temporary_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=directory_fd,
    )
    try:
        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, 0o600)
        os.write(descriptor, encoded)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(
        temporary_name,
        final_name,
        src_dir_fd=directory_fd,
        dst_dir_fd=directory_fd,
    )
    os.fsync(directory_fd)


def read_journal(inputs: Inputs) -> dict[str, object]:
    try:
        value = json.loads(inputs.journal.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ProvisionError(f"transaction journal is unreadable: {error}") from error
    if not isinstance(value, dict) or set(value) != JOURNAL_KEYS:
        raise ProvisionError("transaction journal shape mismatch")
    if (
        value["schema_version"] != JOURNAL_SCHEMA
        or value["ceremony_id"] != inputs.ceremony_id
        or value["operation"] != inputs.operation
        or value["certificate_sha256"] != inputs.certificate_sha256
        or value["witness_sha256"] != inputs.witness_sha256
        or value["authority_public_key_sha256"] != inputs.authority_public_key_sha256
        or value["manifest_sha256"] != inputs.manifest_sha256
    ):
        raise ProvisionError("transaction journal identity mismatch")
    if value["published"] not in ([], ["certificate"], ["certificate", "witness"]):
        raise ProvisionError("transaction journal publication order mismatch")
    return value


def write_journal(inputs: Inputs, transaction_fd: int, value: dict[str, object]) -> None:
    write_json_at(
        transaction_fd,
        ".transaction.json.tmp",
        "transaction.json",
        value,
        inputs.root_uid,
        inputs.root_gid,
    )


def validator_command(
    inputs: Inputs,
    certificate: Path,
    witness: Path,
    expected_authority: str | None,
) -> list[str]:
    command = [
        "/usr/bin/env",
        f"PATH={VALIDATOR_PATH}",
        "node",
        "--import",
        str(inputs.target_root / "aztec/scripts/lib/disable_wasm.mjs"),
        str(inputs.validator),
        "--device-cert",
        str(certificate),
        "--registration-witness",
        str(witness),
    ]
    if witness == inputs.installed_witness:
        command.append("--root-owned-witness-directory")
    if expected_authority is not None:
        command.extend(["--authority-public-key-sha256", expected_authority])
    if inputs.test_mode:
        return command
    return ["/usr/sbin/runuser", "-u", inputs.actor_name, "--", *command]


def production_validator(
    inputs: Inputs,
    certificate: Path,
    witness: Path,
    expected_authority: str | None,
) -> None:
    if inputs.test_mode:
        return
    assert_directory(inputs.target_root / "aztec", 0, 0, 0o755, "Aztec package directory")
    validator_value = lstat_optional(inputs.validator)
    if validator_value is None or not stat.S_ISREG(validator_value.st_mode):
        raise ProvisionError("canonical admission validator is absent")
    result = subprocess.run(
        validator_command(inputs, certificate, witness, expected_authority),
        cwd=inputs.target_root / "aztec",
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        raise ProvisionError("admission artifact semantic validation failed")


def inspect_target(inputs: Inputs, validator: Callable[[Path, Path, str | None], None]) -> tuple[str, str]:
    validate_inputs(inputs)
    assert_directory(
        inputs.target_root,
        inputs.root_uid,
        inputs.root_gid,
        0o755,
        "manufacturing-cell root",
    )
    assert_directory(
        inputs.certificate_dir,
        inputs.root_uid,
        inputs.root_gid,
        0o755,
        "provisioning directory",
    )
    assert_directory(
        inputs.witness_dir,
        inputs.root_uid,
        inputs.root_gid,
        0o711,
        "admission-private directory",
    )
    if os.path.ismount(inputs.witness_dir):
        raise ProvisionError("admission-private directory must not be a mount point")

    certificate_fd = open_directory(
        inputs.certificate_dir,
        inputs.root_uid,
        inputs.root_gid,
        0o755,
        "provisioning directory",
    )
    witness_fd = open_directory(
        inputs.witness_dir,
        inputs.root_uid,
        inputs.root_gid,
        0o711,
        "admission-private directory",
    )
    try:
        certificate_present = CERT_NAME in os.listdir(certificate_fd)
        witness_present = WITNESS_NAME in os.listdir(witness_fd)
        temporary_names = {
            inputs.certificate_tmp_name,
            inputs.witness_tmp_name,
        }
        temporary_present = bool(
            temporary_names & (set(os.listdir(certificate_fd)) | set(os.listdir(witness_fd)))
        )
        if certificate_present != witness_present:
            return "invalid", "only one installed admission artifact is present"
        if certificate_present:
            assert_file_at(
                certificate_fd,
                CERT_NAME,
                inputs.root_uid,
                inputs.root_gid,
                0o644,
                None,
                "installed certificate",
            )
            assert_file_at(
                witness_fd,
                WITNESS_NAME,
                inputs.actor_uid,
                inputs.actor_gid,
                0o600,
                None,
                "installed witness",
            )
            validator(inputs.installed_certificate, inputs.installed_witness, None)
    finally:
        os.close(certificate_fd)
        os.close(witness_fd)

    if lstat_optional(inputs.transaction) is None:
        if temporary_present:
            return "partial", "recognized publication temporary file is present"
        if inputs.operation == "create" and certificate_present:
            return "invalid", "create requires both final admission paths to be absent"
        if inputs.operation == "replace" and not certificate_present:
            return "invalid", "replace requires an existing admission pair"
        return "ready", f"{inputs.operation} preconditions and new ceremony inputs are valid"
    assert_directory(
        inputs.transaction,
        inputs.root_uid,
        inputs.root_gid,
        0o700,
        "admission transaction",
    )
    journal = read_journal(inputs)
    if journal["state"] != "completed":
        return "partial", f"recognized transaction state: {journal['state']}"
    if temporary_present:
        return "invalid", "completed transaction retains publication temporary files"
    if lstat_optional(inputs.new_dir) is not None:
        return "invalid", "completed transaction retains new-artifact staging"
    certificate_fd = open_directory(
        inputs.certificate_dir,
        inputs.root_uid,
        inputs.root_gid,
        0o755,
        "provisioning directory",
    )
    witness_fd = open_directory(
        inputs.witness_dir,
        inputs.root_uid,
        inputs.root_gid,
        0o711,
        "admission-private directory",
    )
    try:
        assert_file_at(
            certificate_fd,
            CERT_NAME,
            inputs.root_uid,
            inputs.root_gid,
            0o644,
            inputs.certificate_sha256,
            "installed certificate",
        )
        assert_file_at(
            witness_fd,
            WITNESS_NAME,
            inputs.actor_uid,
            inputs.actor_gid,
            0o600,
            inputs.witness_sha256,
            "installed witness",
        )
    finally:
        os.close(certificate_fd)
        os.close(witness_fd)
    validator(
        inputs.installed_certificate,
        inputs.installed_witness,
        inputs.authority_public_key_sha256,
    )
    if inputs.operation == "replace":
        assert_directory(
            inputs.previous_dir,
            inputs.root_uid,
            inputs.root_gid,
            0o700,
            "previous admission pair",
        )
        previous_fd = open_directory(
            inputs.previous_dir,
            inputs.root_uid,
            inputs.root_gid,
            0o700,
            "previous admission pair",
        )
        try:
            assert_file_at(
                previous_fd,
                CERT_NAME,
                inputs.root_uid,
                inputs.root_gid,
                0o600,
                str(journal["previous_certificate_sha256"]),
                "previous certificate",
            )
            assert_file_at(
                previous_fd,
                WITNESS_NAME,
                inputs.root_uid,
                inputs.root_gid,
                0o600,
                str(journal["previous_witness_sha256"]),
                "previous witness",
            )
        finally:
            os.close(previous_fd)
    return "completed", "new pair and durable transaction record are valid"


def create_transaction_directories(inputs: Inputs) -> tuple[int, int, int]:
    filesystem_fd = open_directory(
        inputs.filesystem_root,
        inputs.root_uid,
        inputs.root_gid,
        0o755,
        "filesystem root",
    )
    try:
        var_fd = os.open("var", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=filesystem_fd)
        lib_fd = os.open("lib", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=var_fd)
        manufacturing_fd = ensure_directory_at(
            lib_fd,
            "manufacturing-cell",
            inputs.root_uid,
            inputs.root_gid,
            0o700,
            "manufacturing-cell state directory",
        )
        transaction_parent_fd = ensure_directory_at(
            manufacturing_fd,
            "admission-transactions",
            inputs.root_uid,
            inputs.root_gid,
            0o700,
            "admission transaction parent",
        )
        try:
            os.mkdir(inputs.ceremony_id, 0o700, dir_fd=transaction_parent_fd)
        except FileExistsError as error:
            raise ProvisionError("ceremony transaction already exists") from error
        transaction_fd = os.open(
            inputs.ceremony_id,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=transaction_parent_fd,
        )
        os.fchown(transaction_fd, inputs.root_uid, inputs.root_gid)
        os.fchmod(transaction_fd, 0o700)
        new_fd = ensure_directory_at(
            transaction_fd,
            "new",
            inputs.root_uid,
            inputs.root_gid,
            0o700,
            "new-artifact staging",
        )
        previous_fd = -1
        if inputs.operation == "replace":
            previous_fd = ensure_directory_at(
                transaction_fd,
                "previous",
                inputs.root_uid,
                inputs.root_gid,
                0o700,
                "previous admission pair",
            )
        os.fsync(transaction_fd)
        os.fsync(transaction_parent_fd)
        return transaction_fd, new_fd, previous_fd
    finally:
        for descriptor_name in ("transaction_parent_fd", "manufacturing_fd", "lib_fd", "var_fd"):
            descriptor = locals().get(descriptor_name)
            if isinstance(descriptor, int):
                os.close(descriptor)
        os.close(filesystem_fd)


def fault(inputs: Inputs, point: str) -> None:
    if inputs.fault == point:
        raise ProvisionError(f"injected fault at {point}")


def install(
    inputs: Inputs,
    validator: Callable[[Path, Path, str | None], None],
) -> None:
    state, reason = inspect_target(inputs, validator)
    if state != "ready":
        raise ProvisionError(f"install requires ready state, got {state}: {reason}")
    validator(inputs.certificate, inputs.witness, inputs.authority_public_key_sha256)
    transaction_fd, new_fd, previous_fd = create_transaction_directories(inputs)
    certificate_directory_fd = open_directory(
        inputs.certificate_dir,
        inputs.root_uid,
        inputs.root_gid,
        0o755,
        "provisioning directory",
    )
    witness_directory_fd = open_directory(
        inputs.witness_dir,
        inputs.root_uid,
        inputs.root_gid,
        0o711,
        "admission-private directory",
    )
    try:
        journal: dict[str, object] = {
            "schema_version": JOURNAL_SCHEMA,
            "ceremony_id": inputs.ceremony_id,
            "operation": inputs.operation,
            "certificate_sha256": inputs.certificate_sha256,
            "witness_sha256": inputs.witness_sha256,
            "authority_public_key_sha256": inputs.authority_public_key_sha256,
            "manifest_sha256": inputs.manifest_sha256,
            "state": "staging",
            "previous_certificate_sha256": None,
            "previous_witness_sha256": None,
            "published": [],
        }
        write_journal(inputs, transaction_fd, journal)
        copy_path_to_new_at(
            inputs.manifest,
            inputs.manifest_sha256,
            transaction_fd,
            "ceremony_manifest.json",
            inputs.root_uid,
            inputs.root_gid,
            0o600,
        )
        copy_path_to_new_at(
            inputs.certificate,
            inputs.certificate_sha256,
            new_fd,
            CERT_NAME,
            inputs.root_uid,
            inputs.root_gid,
            0o600,
        )
        copy_path_to_new_at(
            inputs.witness,
            inputs.witness_sha256,
            new_fd,
            WITNESS_NAME,
            inputs.root_uid,
            inputs.root_gid,
            0o600,
        )
        fault(inputs, "after_staging")

        if inputs.operation == "replace":
            old_certificate_hash = assert_file_at(
                certificate_directory_fd,
                CERT_NAME,
                inputs.root_uid,
                inputs.root_gid,
                0o644,
                None,
                "installed certificate",
            )
            old_witness_hash = assert_file_at(
                witness_directory_fd,
                WITNESS_NAME,
                inputs.actor_uid,
                inputs.actor_gid,
                0o600,
                None,
                "installed witness",
            )
            certificate_source_fd = os.open(
                CERT_NAME,
                os.O_RDONLY | os.O_NOFOLLOW,
                dir_fd=certificate_directory_fd,
            )
            witness_source_fd = os.open(
                WITNESS_NAME,
                os.O_RDONLY | os.O_NOFOLLOW,
                dir_fd=witness_directory_fd,
            )
            try:
                copy_fd_to_new_at(
                    certificate_source_fd,
                    previous_fd,
                    CERT_NAME,
                    inputs.root_uid,
                    inputs.root_gid,
                    0o600,
                )
                copy_fd_to_new_at(
                    witness_source_fd,
                    previous_fd,
                    WITNESS_NAME,
                    inputs.root_uid,
                    inputs.root_gid,
                    0o600,
                )
            finally:
                os.close(certificate_source_fd)
                os.close(witness_source_fd)
            journal["previous_certificate_sha256"] = old_certificate_hash
            journal["previous_witness_sha256"] = old_witness_hash

        staged_certificate_fd = os.open(
            CERT_NAME,
            os.O_RDONLY | os.O_NOFOLLOW,
            dir_fd=new_fd,
        )
        staged_witness_fd = os.open(
            WITNESS_NAME,
            os.O_RDONLY | os.O_NOFOLLOW,
            dir_fd=new_fd,
        )
        try:
            copy_fd_to_new_at(
                staged_certificate_fd,
                certificate_directory_fd,
                inputs.certificate_tmp_name,
                inputs.root_uid,
                inputs.root_gid,
                0o644,
            )
            copy_fd_to_new_at(
                staged_witness_fd,
                witness_directory_fd,
                inputs.witness_tmp_name,
                inputs.actor_uid,
                inputs.actor_gid,
                0o600,
            )
        finally:
            os.close(staged_certificate_fd)
            os.close(staged_witness_fd)
        journal["state"] = "prepared"
        write_journal(inputs, transaction_fd, journal)
        fault(inputs, "after_prepared")

        if inputs.operation == "create":
            rename_noreplace_at(
                certificate_directory_fd,
                inputs.certificate_tmp_name,
                certificate_directory_fd,
                CERT_NAME,
            )
        else:
            os.replace(
                inputs.certificate_tmp_name,
                CERT_NAME,
                src_dir_fd=certificate_directory_fd,
                dst_dir_fd=certificate_directory_fd,
            )
        os.fsync(certificate_directory_fd)
        published = journal["published"]
        assert isinstance(published, list)
        published.append("certificate")
        journal["state"] = "certificate_published"
        write_journal(inputs, transaction_fd, journal)
        fault(inputs, "after_certificate")

        if inputs.operation == "create":
            rename_noreplace_at(
                witness_directory_fd,
                inputs.witness_tmp_name,
                witness_directory_fd,
                WITNESS_NAME,
            )
        else:
            os.replace(
                inputs.witness_tmp_name,
                WITNESS_NAME,
                src_dir_fd=witness_directory_fd,
                dst_dir_fd=witness_directory_fd,
            )
        os.fsync(witness_directory_fd)
        published.append("witness")
        journal["state"] = "published"
        write_journal(inputs, transaction_fd, journal)
        fault(inputs, "after_witness")

        assert_same_directory(
            inputs.certificate_dir,
            certificate_directory_fd,
            "provisioning directory",
        )
        assert_same_directory(
            inputs.witness_dir,
            witness_directory_fd,
            "admission-private directory",
        )
        assert_file_at(
            certificate_directory_fd,
            CERT_NAME,
            inputs.root_uid,
            inputs.root_gid,
            0o644,
            inputs.certificate_sha256,
            "installed certificate",
        )
        assert_file_at(
            witness_directory_fd,
            WITNESS_NAME,
            inputs.actor_uid,
            inputs.actor_gid,
            0o600,
            inputs.witness_sha256,
            "installed witness",
        )
        validator(
            inputs.installed_certificate,
            inputs.installed_witness,
            inputs.authority_public_key_sha256,
        )
        fault(inputs, "after_validation")

        os.unlink(CERT_NAME, dir_fd=new_fd)
        os.unlink(WITNESS_NAME, dir_fd=new_fd)
        os.fsync(new_fd)
        os.close(new_fd)
        new_fd = -1
        os.rmdir("new", dir_fd=transaction_fd)
        os.fsync(transaction_fd)
        journal["state"] = "completed"
        write_journal(inputs, transaction_fd, journal)
    finally:
        for descriptor in (
            witness_directory_fd,
            certificate_directory_fd,
            previous_fd,
            new_fd,
            transaction_fd,
        ):
            if descriptor >= 0:
                os.close(descriptor)
    state, reason = inspect_target(inputs, validator)
    if state != "completed":
        raise ProvisionError(f"post-install inspection failed: {state}: {reason}")


def parse_args(argv: list[str] | None = None) -> Inputs:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "install"))
    parser.add_argument("--ceremony-manifest", type=Path, required=True)
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--certificate-sha256", required=True)
    parser.add_argument("--witness", type=Path, required=True)
    parser.add_argument("--witness-sha256", required=True)
    parser.add_argument("--authority-public-key-sha256", required=True)
    parser.add_argument("--target-root", type=Path, required=True)
    parser.add_argument("--operation", choices=("create", "replace"), required=True)
    parser.add_argument("--actor-user", default="jetson")
    parser.add_argument("--test-mode", action="store_true")
    parser.add_argument(
        "--fault",
        choices=(
            "after_staging",
            "after_prepared",
            "after_certificate",
            "after_witness",
            "after_validation",
        ),
    )
    args = parser.parse_args(argv)
    if args.fault is not None and not args.test_mode:
        raise ProvisionError("fault injection is forbidden outside test mode")
    if not args.target_root.is_absolute():
        raise ProvisionError("--target-root must be absolute")
    if args.test_mode:
        actor_uid = os.geteuid()
        actor_gid = os.getegid()
        actor_name = pwd.getpwuid(actor_uid).pw_name
        root_uid = actor_uid
        root_gid = actor_gid
    else:
        if os.geteuid() != 0:
            raise ProvisionError("production provisioner must run as root")
        actor = pwd.getpwnam(args.actor_user)
        actor_uid = actor.pw_uid
        actor_gid = actor.pw_gid
        actor_name = args.actor_user
        root_uid = 0
        root_gid = 0
    return Inputs(
        action=args.action,
        manifest=args.ceremony_manifest.resolve(),
        certificate=args.certificate.resolve(),
        certificate_sha256=require_hash(args.certificate_sha256, "certificate SHA-256"),
        witness=args.witness.resolve(),
        witness_sha256=require_hash(args.witness_sha256, "witness SHA-256"),
        authority_public_key_sha256=require_hash(
            args.authority_public_key_sha256,
            "authority public-key SHA-256",
        ),
        target_root=args.target_root.resolve(),
        operation=args.operation,
        actor_name=actor_name,
        actor_uid=actor_uid,
        actor_gid=actor_gid,
        root_uid=root_uid,
        root_gid=root_gid,
        test_mode=args.test_mode,
        fault=args.fault,
    )


def main(argv: list[str] | None = None) -> int:
    inputs = parse_args(argv)
    validator = lambda certificate, witness, authority: production_validator(
        inputs,
        certificate,
        witness,
        authority,
    )
    if inputs.action == "inspect":
        state, reason = inspect_target(inputs, validator)
        print(f"ADMISSION_PROVISION_STATE={state}")
        print(f"ADMISSION_PROVISION_REASON={reason}")
        print(f"CEREMONY_ID={inputs.ceremony_id}")
        print("PRIVATE_VALUES_LOGGED=false")
        return 0 if state not in {"invalid", "partial"} else 1
    install(inputs, validator)
    print("ADMISSION_PROVISION_COMPLETE")
    print(f"CEREMONY_ID={inputs.ceremony_id}")
    print("PRIVATE_VALUES_LOGGED=false")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ProvisionError) as error:
        print(f"ADMISSION_PROVISION_ERROR={error}", file=sys.stderr)
        raise SystemExit(1)
