from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from scripts.admission import provision_admission_artifacts as provision


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_mode(path: Path, data: bytes, mode: int) -> None:
    path.write_bytes(data)
    path.chmod(mode)


def fixture(
    tmp_path: Path,
    *,
    operation: str,
    old_pair: tuple[bytes, bytes] | None = None,
) -> provision.Inputs:
    tmp_path.mkdir(parents=True, exist_ok=True)
    filesystem_root = tmp_path / "root"
    filesystem_root.mkdir(mode=0o755)
    (filesystem_root / "opt").mkdir(mode=0o755)
    target = filesystem_root / "opt/manufacturing-cell"
    target.mkdir(mode=0o755)
    (target / "provisioning").mkdir(mode=0o755)
    (target / "admission-private").mkdir(mode=0o711)
    (filesystem_root / "var").mkdir(mode=0o755)
    (filesystem_root / "var/lib").mkdir(mode=0o755)

    if old_pair is not None:
        write_mode(
            target / "provisioning/device_admission_certificate.json",
            old_pair[0],
            0o644,
        )
        write_mode(
            target / "admission-private/device_admission_witness.json",
            old_pair[1],
            0o600,
        )

    inputs = tmp_path / "inputs"
    inputs.mkdir(mode=0o700)
    certificate = inputs / "certificate.json"
    witness = inputs / "witness.json"
    write_mode(certificate, b'{"new":"certificate"}\n', 0o600)
    write_mode(witness, b'{"new":"witness"}\n', 0o600)
    authority = "ab" * 32
    manifest = inputs / "ceremony_manifest.json"
    manifest_value = {
        "schema_version": provision.MANIFEST_SCHEMA,
        "ceremony_id": "11" * 32,
        "completion_state": "validated-for-publication",
        "session_id_sha256": "12" * 32,
        "challenge_request_sha256": "13" * 32,
        "capture_sha256": "14" * 32,
        "evidence_sha256": "15" * 32,
        "measurement_policy_sha256": "16" * 32,
        "policy_provenance_sha256": "17" * 32,
        "receipt_public_key_sha256": "18" * 32,
        "certificate_sha256": digest(certificate.read_bytes()),
        "witness_transport_sha256": digest(witness.read_bytes()),
        "authority_public_key_sha256": authority,
    }
    manifest.write_text(json.dumps(manifest_value, indent=2) + "\n", encoding="utf-8")
    manifest.chmod(0o600)
    uid = os.geteuid()
    gid = os.getegid()
    return provision.Inputs(
        action="install",
        manifest=manifest,
        certificate=certificate,
        certificate_sha256=manifest_value["certificate_sha256"],
        witness=witness,
        witness_sha256=manifest_value["witness_transport_sha256"],
        authority_public_key_sha256=authority,
        target_root=target,
        operation=operation,
        actor_name="test",
        actor_uid=uid,
        actor_gid=gid,
        root_uid=uid,
        root_gid=gid,
        test_mode=True,
    )


def no_op_validator(_certificate: Path, _witness: Path, _authority: str | None) -> None:
    return None


def test_create_publishes_pair_and_durable_transaction(tmp_path: Path) -> None:
    inputs = fixture(tmp_path, operation="create")
    provision.install(inputs, no_op_validator)

    assert inputs.installed_certificate.read_bytes() == inputs.certificate.read_bytes()
    assert inputs.installed_witness.read_bytes() == inputs.witness.read_bytes()
    assert inputs.installed_certificate.stat().st_mode & 0o777 == 0o644
    assert inputs.installed_witness.stat().st_mode & 0o777 == 0o600
    assert not inputs.new_dir.exists()
    assert not inputs.previous_dir.exists()
    assert inputs.journal.exists()
    state, reason = provision.inspect_target(inputs, no_op_validator)
    assert (state, reason) == (
        "completed",
        "new pair and durable transaction record are valid",
    )


def test_replace_preserves_previous_pair_root_only(tmp_path: Path) -> None:
    old_certificate = b'{"old":"certificate"}\n'
    old_witness = b'{"old":"witness"}\n'
    inputs = fixture(
        tmp_path,
        operation="replace",
        old_pair=(old_certificate, old_witness),
    )
    provision.install(inputs, no_op_validator)

    previous_certificate = inputs.previous_dir / provision.CERT_NAME
    previous_witness = inputs.previous_dir / provision.WITNESS_NAME
    assert previous_certificate.read_bytes() == old_certificate
    assert previous_witness.read_bytes() == old_witness
    assert previous_certificate.stat().st_mode & 0o777 == 0o600
    assert previous_witness.stat().st_mode & 0o777 == 0o600
    assert inputs.installed_certificate.read_bytes() == inputs.certificate.read_bytes()
    assert inputs.installed_witness.read_bytes() == inputs.witness.read_bytes()
    journal = provision.read_journal(inputs)
    assert journal["previous_certificate_sha256"] == digest(old_certificate)
    assert journal["previous_witness_sha256"] == digest(old_witness)
    assert journal["state"] == "completed"


def test_noncompleted_or_mismatched_manifest_is_rejected(tmp_path: Path) -> None:
    inputs = fixture(tmp_path, operation="create")
    manifest = json.loads(inputs.manifest.read_text(encoding="utf-8"))
    manifest["completion_state"] = "draft"
    inputs.manifest.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(provision.ProvisionError, match="not completed"):
        provision.validate_inputs(inputs)

    manifest["completion_state"] = "validated-for-publication"
    manifest["certificate_sha256"] = "ff" * 32
    inputs.manifest.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(provision.ProvisionError, match="certificate hash"):
        provision.validate_inputs(inputs)


def test_partial_publication_is_inspectable_and_never_auto_rolled_back(
    tmp_path: Path,
) -> None:
    inputs = fixture(
        tmp_path,
        operation="replace",
        old_pair=(b"old certificate", b"old witness"),
    )
    inputs = provision.Inputs(**{**inputs.__dict__, "fault": "after_certificate"})
    with pytest.raises(provision.ProvisionError, match="injected fault"):
        provision.install(inputs, no_op_validator)

    assert inputs.installed_certificate.read_bytes() == inputs.certificate.read_bytes()
    assert inputs.installed_witness.read_bytes() == b"old witness"
    state, reason = provision.inspect_target(inputs, no_op_validator)
    assert state == "partial"
    assert "certificate_published" in reason
    assert inputs.previous_dir.joinpath(provision.CERT_NAME).exists()
    assert inputs.previous_dir.joinpath(provision.WITNESS_NAME).exists()


def test_parent_replacement_during_install_is_detected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inputs = fixture(
        tmp_path,
        operation="replace",
        old_pair=(b"old certificate", b"old witness"),
    )
    original_fault = provision.fault

    def replace_parent(current: provision.Inputs, point: str) -> None:
        if point == "after_prepared":
            displaced = current.target_root / "provisioning-displaced"
            current.certificate_dir.rename(displaced)
            current.certificate_dir.mkdir(mode=0o755)
        original_fault(current, point)

    monkeypatch.setattr(provision, "fault", replace_parent)
    with pytest.raises(provision.ProvisionError, match="was replaced"):
        provision.install(inputs, no_op_validator)
    assert inputs.transaction.exists()
    assert provision.read_journal(inputs)["state"] == "published"


def test_wrong_layout_and_create_replace_modes_fail_closed(tmp_path: Path) -> None:
    create_inputs = fixture(
        tmp_path,
        operation="create",
        old_pair=(b"old certificate", b"old witness"),
    )
    state, reason = provision.inspect_target(create_inputs, no_op_validator)
    assert state == "invalid"
    assert "create requires" in reason

    other = tmp_path / "other"
    replace_inputs = fixture(other, operation="replace")
    state, reason = provision.inspect_target(replace_inputs, no_op_validator)
    assert state == "invalid"
    assert "replace requires" in reason
