from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat

import pytest

from scripts.admission import install_signed_ta_transaction as activation


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def target_root(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    (root / "lib/optee_armtz").mkdir(parents=True)
    (root / "var/lib").mkdir(parents=True)
    for path in (root / "lib", root / "lib/optee_armtz"):
        path.chmod(0o755)
    for path in (root / "var", root / "var/lib"):
        path.chmod(0o755)
    target = root / activation.TA_RELATIVE
    target.write_bytes(b"old signed ta")
    target.chmod(0o444)
    return root


def run_activation(tmp_path: Path) -> tuple[Path, Path, str, str]:
    root = target_root(tmp_path)
    staged = tmp_path / "replacement.ta"
    staged.write_bytes(b"new signed ta")
    old_hash = digest(b"old signed ta")
    new_hash = digest(b"new signed ta")
    result = activation.activate(
        staged_ta=staged,
        expected_sha256=new_hash,
        expected_previous_sha256=old_hash,
        target_root=root,
        transaction_id="task23c0a-test-transaction",
    )
    assert result["status"] == "completed"
    return root, staged, old_hash, new_hash


@pytest.fixture
def pretend_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda *_args: None)
    monkeypatch.setattr(os, "chown", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        activation,
        "root_identity",
        lambda: (os.getuid(), os.getgid()),
    )


def test_activation_preserves_previous_and_inspects(
    tmp_path: Path, pretend_root: None
) -> None:
    root, _staged, old_hash, new_hash = run_activation(tmp_path)

    target = root / activation.TA_RELATIVE
    assert target.read_bytes() == b"new signed ta"
    assert stat.S_IMODE(target.stat().st_mode) == 0o444
    transaction = (
        root
        / activation.TRANSACTIONS_RELATIVE
        / "task23c0a-test-transaction"
    )
    previous = transaction / "previous.ta"
    assert previous.read_bytes() == b"old signed ta"
    assert stat.S_IMODE(previous.stat().st_mode) == 0o600
    assert not (transaction / "staged.ta").exists()
    journal = json.loads((transaction / "journal.json").read_text())
    assert journal["state"] == "completed"
    assert stat.S_IMODE((root / activation.STATE_RELATIVE).stat().st_mode) == 0o700
    assert activation.inspect(
        expected_sha256=new_hash,
        expected_previous_sha256=old_hash,
        target_root=root,
        transaction_id="task23c0a-test-transaction",
    ) == {"status": "completed", "transaction_id": "task23c0a-test-transaction"}


def test_hash_mismatch_precedes_transaction(
    tmp_path: Path, pretend_root: None
) -> None:
    root = target_root(tmp_path)
    staged = tmp_path / "replacement.ta"
    staged.write_bytes(b"wrong")
    with pytest.raises(activation.ActivationError, match="staged TA"):
        activation.activate(
            staged_ta=staged,
            expected_sha256="0" * 64,
            expected_previous_sha256=digest(b"old signed ta"),
            target_root=root,
            transaction_id="task23c0a-test-transaction",
        )
    assert not (root / activation.TRANSACTIONS_RELATIVE).exists()


def test_activation_narrows_existing_shared_state_directory(
    tmp_path: Path, pretend_root: None
) -> None:
    root = target_root(tmp_path)
    state = root / activation.STATE_RELATIVE
    state.mkdir(mode=0o755)
    state.chmod(0o755)
    staged = tmp_path / "replacement.ta"
    staged.write_bytes(b"new signed ta")

    activation.activate(
        staged_ta=staged,
        expected_sha256=digest(b"new signed ta"),
        expected_previous_sha256=digest(b"old signed ta"),
        target_root=root,
        transaction_id="task23c0a-test-transaction",
    )

    assert stat.S_IMODE(state.stat().st_mode) == 0o700


def test_activation_rejects_symlinked_shared_state_directory(
    tmp_path: Path, pretend_root: None
) -> None:
    root = target_root(tmp_path)
    outside = tmp_path / "outside-state"
    outside.mkdir(mode=0o700)
    (root / activation.STATE_RELATIVE).symlink_to(outside)
    staged = tmp_path / "replacement.ta"
    staged.write_bytes(b"new signed ta")

    with pytest.raises(activation.ActivationError, match="unsafe directory metadata"):
        activation.activate(
            staged_ta=staged,
            expected_sha256=digest(b"new signed ta"),
            expected_previous_sha256=digest(b"old signed ta"),
            target_root=root,
            transaction_id="task23c0a-test-transaction",
        )


def test_existing_transaction_fails_closed(
    tmp_path: Path, pretend_root: None
) -> None:
    root, staged, old_hash, new_hash = run_activation(tmp_path)
    with pytest.raises((activation.ActivationError, FileExistsError)):
        activation.activate(
            staged_ta=staged,
            expected_sha256=new_hash,
            expected_previous_sha256=old_hash,
            target_root=root,
            transaction_id="task23c0a-test-transaction",
        )


def test_rejects_unexpected_lib_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    root = tmp_path / "target"
    (root / "usr/lib/optee_armtz").mkdir(parents=True)
    (root / "lib").symlink_to("elsewhere")
    with pytest.raises(activation.ActivationError, match="unexpected /lib"):
        activation.resolve_target_parent(root)
