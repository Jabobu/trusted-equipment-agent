"""Data contract for the local coordinator control socket.

Each connection carries one UTF-8 JSON request line and one reply line.  This
module validates and frames data; socket permissions and operation semantics
belong to the coordinator and manager.

An in-flight operation is {"name": "dispatch", "execution_id": ...} for a
dispatch, or {"name": ...} for another operation.
"""

from __future__ import annotations

import json
import re
from typing import Any


class ControlContractError(ValueError):
    """A control request or reply does not match the wire contract."""


JOB_PHASE_IDLE = "idle"
JOB_PHASE_RECEIPT0_PENDING = "receipt0_pending"
JOB_PHASE_WAITING_FOR_OPEN = "waiting_for_open"
JOB_PHASE_ACTIVE = "job_active"
JOB_PHASE_CLOSING = "job_closing"
JOB_PHASE_CLOSED = "closed"
JOB_PHASE_RETIRED = "retired"
JOB_PHASES = frozenset({JOB_PHASE_IDLE, JOB_PHASE_RECEIPT0_PENDING,
                        JOB_PHASE_WAITING_FOR_OPEN, JOB_PHASE_ACTIVE,
                        JOB_PHASE_CLOSING, JOB_PHASE_CLOSED, JOB_PHASE_RETIRED})

TA_LEASE_NONE = "none"
TA_LEASE_RECEIPT0_PENDING = "receipt0_pending"
TA_LEASE_ACTIVE = "active"
TA_LEASE_CLOSED = "closed"
TA_LEASE_UNKNOWN = "unknown"
TA_LEASE_STATES = frozenset({TA_LEASE_NONE, TA_LEASE_RECEIPT0_PENDING,
                             TA_LEASE_ACTIVE, TA_LEASE_CLOSED, TA_LEASE_UNKNOWN})

TA_PENDING_UNKNOWN = "unknown"
TA_PENDING_STATUSES = frozenset({"pending", "awaiting_customer", "awaiting_abort"})

EXECUTOR_READY = "ready"
EXECUTOR_EXECUTING = "executing"
EXECUTOR_NONE = "none"
EXECUTOR_STATES = frozenset({EXECUTOR_READY, EXECUTOR_EXECUTING, EXECUTOR_NONE})

ERROR_STALE_GENERATION = "stale_generation"
ERROR_DIGEST_MISMATCH = "digest_mismatch"
ERROR_OTHER_LEASE_ACTIVE = "other_lease_active"
ERROR_BEGUN = "begun"
ERROR_NOT_DRAINED = "not_drained"
ERROR_BLOCKED = "blocked"
ERROR_REFUSED = "refused"
ERROR_INVALID_REQUEST = "invalid_request"
ERROR_CODES = frozenset({ERROR_STALE_GENERATION, ERROR_DIGEST_MISMATCH,
                         ERROR_OTHER_LEASE_ACTIVE, ERROR_BEGUN, ERROR_NOT_DRAINED,
                         ERROR_BLOCKED, ERROR_REFUSED, ERROR_INVALID_REQUEST})

OPERATION_DISPATCH = "dispatch"

_OPERATIONS = frozenset({"activate", "observe", "evidence", "drain", "close", "retire"})
CLEANUP_BLOCK_OPERATION_PENDING = "operation_pending_at_restart"
CLEANUP_BLOCKS = frozenset({CLEANUP_BLOCK_OPERATION_PENDING})
_HEX = re.compile(r"^[0-9a-f]+$")


def _object(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise ControlContractError(f"{name} must be an object")
    return value


def _fields(value: dict[str, Any], expected: set[str], name: str) -> None:
    if set(value) != expected:
        raise ControlContractError(f"{name} fields do not match the contract")


def _text(value: Any, name: str) -> None:
    if not isinstance(value, str) or not value:
        raise ControlContractError(f"{name} must be a nonempty string")


def _choice(value: Any, choices: frozenset[str], name: str) -> None:
    if not isinstance(value, str) or value not in choices:
        raise ControlContractError(f"invalid {name}")


def _hex(value: Any, name: str, length: int | None = None) -> None:
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise ControlContractError(f"{name} must be lowercase hexadecimal")
    if length is not None and len(value) != length:
        raise ControlContractError(f"{name} must be {length} hex characters")


def _generation(value: Any) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ControlContractError("generation must be a nonnegative integer")


def _json(value: Any) -> None:
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ControlContractError("value is not JSON data") from exc


def validate_request(value: Any) -> dict[str, Any]:
    """Validate a decoded request and return it unchanged."""
    request = _object(value, "request")
    op = request.get("op")
    if not isinstance(op, str) or op not in _OPERATIONS:
        raise ControlContractError("unknown control operation")
    fields = {"op", "lease_id"}
    if op not in ("observe", "evidence"):
        fields |= {"generation", "action_id", "input_digest"}
    if op == "activate":
        fields |= {"authorization_context", "allowed_scopes", "terms_commitment",
                   "commitment_inputs", "policy_bounds"}
    if op == "drain" and "refuse_confirm" in request:
        fields.add("refuse_confirm")
    _fields(request, fields, "request")
    _hex(request["lease_id"], "lease_id", 64)
    if op not in ("observe", "evidence"):
        _generation(request["generation"])
        _hex(request["action_id"], "action_id")
        _hex(request["input_digest"], "input_digest", 64)
    if op == "drain" and "refuse_confirm" in request and type(request["refuse_confirm"]) is not bool:
        raise ControlContractError("refuse_confirm must be a boolean")
    if op == "activate":
        _object(request["authorization_context"], "authorization_context")
        _object(request["commitment_inputs"], "commitment_inputs")
        _object(request["policy_bounds"], "policy_bounds")
        scopes = request["allowed_scopes"]
        if not isinstance(scopes, list) or any(not isinstance(s, str) or not s for s in scopes):
            raise ControlContractError("allowed_scopes must be an array of scope names")
        if len(set(scopes)) != len(scopes):
            raise ControlContractError("allowed_scopes must not contain duplicates")
        _hex(request["terms_commitment"], "terms_commitment", 64)
    _json(request)
    return request


def validate_reply(value: Any, op: str) -> dict[str, Any]:
    """Validate a decoded reply for the operation that produced it."""
    if not isinstance(op, str) or op not in _OPERATIONS:
        raise ControlContractError("unknown control operation")
    reply = _object(value, "reply")
    if type(reply.get("ok")) is not bool:
        raise ControlContractError("ok must be a boolean")
    if not reply["ok"]:
        _fields(reply, {"ok", "error"}, "reply")
        error = _object(reply["error"], "error")
        _fields(error, {"code", "message"}, "error")
        _choice(error["code"], ERROR_CODES, "error code")
        _text(error["message"], "error message")
    else:
        _fields(reply, {"ok", "result"}, "reply")
        result = _object(reply["result"], "result")
        if op == "activate":
            _fields(result, {"activation_digest"}, "activate result")
            _hex(result["activation_digest"], "activation_digest", 64)
        elif op == "observe":
            _fields(result, {"job_phase", "in_flight_operation", "begin_used",
                             "ta_lease_state", "executor_state", "generation",
                             "last_refusal_reason", "blocked_reason", "customer_idle_seconds",
                             "ta_pending", "cleanup_block"}, "observe result")
            if result["cleanup_block"] is not None:
                _choice(result["cleanup_block"], CLEANUP_BLOCKS, "cleanup_block")
            _choice(result["job_phase"], JOB_PHASES, "job_phase")
            if type(result["begin_used"]) is not bool:
                raise ControlContractError("begin_used must be a boolean")
            if result["generation"] is not None:
                _generation(result["generation"])
            for field in ("last_refusal_reason", "blocked_reason"):
                if result[field] is not None:
                    _text(result[field], field)
            _choice(result["ta_lease_state"], TA_LEASE_STATES, "ta_lease_state")
            _choice(result["executor_state"], EXECUTOR_STATES, "executor_state")
            if result["customer_idle_seconds"] is not None:
                _generation(result["customer_idle_seconds"])
            pending = result["ta_pending"]
            if pending is not None and pending != TA_PENDING_UNKNOWN:
                pending = _object(pending, "ta_pending")
                _fields(pending, {"status", "sequence"}, "ta_pending")
                _choice(pending["status"], TA_PENDING_STATUSES, "ta_pending status")
                if type(pending["sequence"]) is not int or pending["sequence"] < 1:
                    raise ControlContractError("ta_pending sequence must be a positive integer")
            operation = result["in_flight_operation"]
            if operation is not None:
                operation = _object(operation, "in_flight_operation")
                _text(operation.get("name"), "operation name")
                fields = {"name", "execution_id"} if operation["name"] == OPERATION_DISPATCH else {"name"}
                _fields(operation, fields, "in_flight_operation")
                if operation["name"] == OPERATION_DISPATCH:
                    _text(operation["execution_id"], "execution_id")
        elif op == "evidence":
            _fields(result, {"activation", "receipt_events", "receipt_path", "receipt_sha256"},
                    "evidence result")
            _object(result["activation"], "activation")
            events = result["receipt_events"]
            if not isinstance(events, list) or any(not isinstance(e, dict) for e in events):
                raise ControlContractError("receipt_events must be an array of objects")
            path = result["receipt_path"]
            if not isinstance(path, str) or not path.startswith("/"):
                raise ControlContractError("receipt_path must be an absolute path")
            _hex(result["receipt_sha256"], "receipt_sha256", 64)
        elif op == "drain":
            if result.get("status") == "drained":
                _fields(result, {"status"}, "drain result")
            elif result.get("status") == "pending":
                _fields(result, {"status", "outstanding"}, "drain result")
                outstanding = result["outstanding"]
                if not isinstance(outstanding, (str, list, dict)) or not outstanding:
                    raise ControlContractError("pending drain must describe outstanding work")
            else:
                raise ControlContractError("drain status must be drained or pending")
        elif op == "close":
            _fields(result, {"terminal_receipt"}, "close result")
            _hex(result["terminal_receipt"], "terminal_receipt")
        else:
            _fields(result, {"retired"}, "retire result")
            if result["retired"] is not True:
                raise ControlContractError("retired must be true")
    _json(reply)
    return reply


def encode_line(value: dict[str, Any]) -> bytes:
    """Encode one JSON object as a single UTF-8 line."""
    _object(value, "message")
    _json(value)
    return (json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def decode_line(line: bytes) -> dict[str, Any]:
    """Decode exactly one UTF-8 JSON object terminated by a newline."""
    if not isinstance(line, bytes) or not line.endswith(b"\n") or b"\n" in line[:-1]:
        raise ControlContractError("message must be exactly one newline-terminated line")
    try:
        value = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_object,
                           parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ControlContractError("message is not valid UTF-8 JSON") from exc
    return _object(value, "message")
