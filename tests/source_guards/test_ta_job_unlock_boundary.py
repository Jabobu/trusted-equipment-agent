from __future__ import annotations

from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


def read_text(path: str) -> str:
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def _c_function_body(source: str, signature: str) -> str:
    start = source.index(signature)
    end = source.index("\n}\n", start) + 3
    return source[start:end]


def _python_method_body(source: str, marker: str, next_marker: str) -> str:
    start = source.index(marker)
    end = source.index(next_marker, start)
    return source[start:end]


def test_begin_rejects_unfinished_lease_instead_of_force_clearing() -> None:
    """The only TA begin (CMD_PRC_LEASE_BEGIN) refuses while a lease is open."""
    source = read_text("runtime/cell/tee/ta/prc/prc_lease_session.c")
    body = _c_function_body(source, "TEE_Result prc_lease_open(uint32_t pt, TEE_Param p[4])")

    load = body.index("result = prc_state_load(&state);")
    guard = (
        "if ((state.lease_phase != PRC_LEASE_NONE && state.lease_phase != PRC_LEASE_CLOSED)"
        " || state.status != PRC_STATE_IDLE)\n        return TEE_ERROR_BAD_STATE;"
    )
    assert guard in body
    check = body.index(guard)
    # The refusal precedes any mutation of the protected record.
    assert load < check < body.index("state.receipt_sequence = 0;")
    assert check < body.index("prc_state_store(&state)")
    assert "force" not in body.lower()
    assert "prc_state_create" not in body


def test_dispatcher_exposes_no_legacy_begin_or_unlock() -> None:
    source = read_text("runtime/cell/tee/ta/lease_execution_ta.c")
    header = read_text("runtime/cell/tee/ta/include/lease_execution_ta.h")
    dispatcher = _c_function_body(source, "TEE_Result TA_InvokeCommandEntryPoint(")

    assert "case CMD_PRC_LEASE_BEGIN: return prc_lease_open(ptypes, params);" in dispatcher
    assert "case CMD_CLOSE_JOB: return prc_lease_close(ptypes, params);" in dispatcher
    assert "default:\n        return TEE_ERROR_NOT_SUPPORTED;" in dispatcher
    for gone in ("CMD_BEGIN_JOB", "cmd_begin_job", "cmd_close_job", "g_job", "uart", "q9"):
        assert gone not in source, gone
    assert "CMD_BEGIN_JOB" not in header


def test_close_only_terminates_an_active_lease_and_replays_its_terminal() -> None:
    source = read_text("runtime/cell/tee/ta/prc/prc_lease_session.c")
    body = _c_function_body(source, "TEE_Result prc_lease_close(uint32_t pt,TEE_Param p[4])")

    assert "if(s.lease_phase==PRC_LEASE_ACTIVE) {" in body
    # A pending, unconfirmed or awaiting operation cannot be closed over.
    assert ("if(s.status!=PRC_STATE_IDLE && s.status!=PRC_STATE_ACTIVE && s.status!=PRC_STATE_DONE)"
            " return TEE_ERROR_BAD_STATE;") in body
    # After closure only the stored terminal is returned; an abort terminal is not.
    assert "} else if(s.lease_phase!=PRC_LEASE_CLOSED || !all_zero(s.abort_auth_hash,32)) return TEE_ERROR_BAD_STATE;" in body
    assert body.index("r=terminal(&s,0);") < body.index("r=prc_state_store(&s);")


def test_close_job_remains_ta_unilateral_on_client_path() -> None:
    source = read_text("runtime/client/coordinator_client.py")
    body = _python_method_body(
        source,
        "    def close_job(self) -> Receipt:",
        "    def verify_receipt_chain",
    )

    assert 'self._conn.request({"command": "close_job"})' in body
    assert "verify_jetson_sig" in body
    assert "self._receipts.append(receipt)" in body
    assert "_cosign_current" not in body
    assert "confirm_state" not in body


def test_receipt_only_settlement_filters_for_client_cosignature() -> None:
    source = read_text("aztec/apps/client/generate_live_cosig_proof.ts")
    start = source.index("function latestCosignedNonzeroReceiptSequence")
    body = source[start:]

    assert "OFF_CLIENT_COSIG" in body
    assert "Buffer.alloc(64)" in body
    assert "return Math.max(...sequences);" in body
