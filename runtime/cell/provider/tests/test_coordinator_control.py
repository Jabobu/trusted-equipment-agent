import copy

import pytest

from protocol.coordinator_control import (
    ControlContractError,
    ERROR_CODES,
    EXECUTOR_STATES,
    JOB_PHASES,
    TA_LEASE_STATES,
    decode_line,
    encode_line,
    validate_reply,
    validate_request,
)


LEASE = "a" * 64
DIGEST = "b" * 64


def mutation(op):
    return {"op": op, "lease_id": LEASE, "generation": 1,
            "action_id": "12", "input_digest": DIGEST}


def activation():
    return dict(mutation("activate"), authorization_context={"deal_id": LEASE},
                allowed_scopes=["state.read", "job.begin"], terms_commitment=DIGEST,
                commitment_inputs={"registry_root": "root"}, policy_bounds={"version": 1})


@pytest.mark.parametrize("control_request", [
    {"op": "observe", "lease_id": LEASE},
    mutation("drain"), mutation("close"), mutation("retire"), activation(),
])
def test_valid_requests_round_trip(control_request):
    assert validate_request(decode_line(encode_line(control_request))) == control_request


@pytest.mark.parametrize("change", [
    {"op": "other"}, {"lease_id": "z" * 64}, {"lease_id": "a" * 63},
    {"generation": True}, {"generation": -1}, {"action_id": ""},
    {"input_digest": "ff"}, {"unknown": "field"},
])
def test_invalid_requests_are_refused(change):
    request = mutation("drain")
    request.update(change)
    with pytest.raises(ControlContractError):
        validate_request(request)


def test_observe_is_read_only_and_activation_requires_fields():
    with pytest.raises(ControlContractError):
        validate_request(mutation("observe"))
    request = activation()
    del request["policy_bounds"]
    with pytest.raises(ControlContractError):
        validate_request(request)
    request = activation()
    request["allowed_scopes"] = ["job.begin", "job.begin"]
    with pytest.raises(ControlContractError):
        validate_request(request)


OBSERVATION = {"job_phase": "idle", "in_flight_operation": None,
               "begin_used": False, "ta_lease_state": "none", "executor_state": "ready",
               "generation": None, "last_refusal_reason": None, "blocked_reason": None,
               "customer_idle_seconds": None, "ta_pending": None, "cleanup_block": None}


def test_control_values_match_the_agreed_contract():
    assert JOB_PHASES == {'idle', 'receipt0_pending', 'waiting_for_open', 'job_active',
                          'job_closing', 'closed', 'retired'}
    assert TA_LEASE_STATES == {'none', 'receipt0_pending', 'active', 'closed', 'unknown'}
    assert EXECUTOR_STATES == {'ready', 'executing', 'none'}
    assert ERROR_CODES == {'stale_generation', 'digest_mismatch', 'other_lease_active',
                           'begun', 'not_drained', 'blocked', 'refused', 'invalid_request'}


@pytest.mark.parametrize("op,result", [
    ("activate", {"activation_digest": DIGEST}),
    ("observe", OBSERVATION),
    ("drain", {"status": "drained"}),
    ("drain", {"status": "pending", "outstanding": ["dispatch"]}),
    ("close", {"terminal_receipt": "1234"}),
    ("retire", {"retired": True}),
])
def test_success_replies(op, result):
    reply = {"ok": True, "result": result}
    assert validate_reply(decode_line(encode_line(reply)), op) == reply


@pytest.mark.parametrize("code", sorted(ERROR_CODES))
def test_error_replies(code):
    reply = {"ok": False, "error": {"code": code, "message": "refused"}}
    assert validate_reply(reply, "retire") == reply


@pytest.mark.parametrize("op,reply", [
    ("drain", {"ok": True, "result": {"status": "pending"}}),
    ("drain", {"ok": True, "result": {"status": "drained", "outstanding": []}}),
    ("close", {"ok": True, "result": {"terminal_receipt": "not hex"}}),
    ("retire", {"ok": True, "result": {"retired": False}}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, begin_used=1)}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, generation=True)}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, job_phase="active")}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, ta_lease_state=None)}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, executor_state="idle")}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, customer_idle_seconds=-1)}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, customer_idle_seconds=True)}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, ta_pending={"status": "pending", "sequence": 0})}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, ta_pending={"status": "bad", "sequence": 1})}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, in_flight_operation="dispatch")}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, in_flight_operation={})}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, in_flight_operation={"name": "dispatch"})}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, in_flight_operation={"name": "dispatch", "execution_id": ""})}),
    ("observe", {"ok": True, "result": dict(OBSERVATION, in_flight_operation={"name": "begin", "execution_id": "1"})}),
    ("retire", {"ok": False, "error": {"code": "unknown", "message": "error"}}),
    ("retire", {"ok": False, "error": {"code": "begun"}}),
    ("retire", {"ok": 1, "result": {"retired": True}}),
])
def test_invalid_replies(op, reply):
    with pytest.raises(ControlContractError):
        validate_reply(copy.deepcopy(reply), op)


@pytest.mark.parametrize('field,values', [
    ('job_phase', JOB_PHASES), ('ta_lease_state', TA_LEASE_STATES),
    ('executor_state', EXECUTOR_STATES),
])
def test_all_agreed_observation_values_are_valid(field, values):
    for value in values:
        observation = dict(OBSERVATION, **{field: value})
        assert validate_reply({'ok': True, 'result': observation}, 'observe')['result'] == observation


@pytest.mark.parametrize('operation', [None, {'name': 'begin'},
                                       {'name': 'dispatch', 'execution_id': 'execution-1'}])
def test_in_flight_operation_shape(operation):
    observation = dict(OBSERVATION, in_flight_operation=operation)
    assert validate_reply({'ok': True, 'result': observation}, 'observe')['result'] == observation


@pytest.mark.parametrize('pending', [None, 'unknown', *({'status': status, 'sequence': 1}
                         for status in ('pending', 'awaiting_customer', 'awaiting_abort'))])
def test_ta_pending_shape(pending):
    observation = dict(OBSERVATION, ta_pending=pending, customer_idle_seconds=42)
    assert validate_reply({'ok': True, 'result': observation}, 'observe')['result'] == observation


@pytest.mark.parametrize("line", [b'{}', b'{}\n{}\n', b'[]\n', b'{"x":NaN}\n', b'{"op":"x","op":"y"}\n', b'\xff\n'])
def test_bad_framing_or_json(line):
    with pytest.raises(ControlContractError):
        decode_line(line)


EVIDENCE = {"activation": {"status": "active"}, "receipt_events": [{"event": "begin_result"}],
            "receipt_path": "/run/receipts/" + LEASE + ".jsonl", "receipt_sha256": DIGEST}


def test_evidence_request_is_read_only_like_observe():
    assert validate_request({"op": "evidence", "lease_id": LEASE})["op"] == "evidence"
    with pytest.raises(ControlContractError):
        validate_request({"op": "evidence", "lease_id": LEASE, "generation": 1,
                          "action_id": "ab", "input_digest": DIGEST})


def test_evidence_reply_shape():
    assert validate_reply({"ok": True, "result": EVIDENCE}, "evidence")
    for change in ({"receipt_path": "relative.jsonl"}, {"receipt_sha256": "c" * 63},
                   {"receipt_events": [1]}, {"activation": []}):
        with pytest.raises(ControlContractError):
            validate_reply({"ok": True, "result": dict(EVIDENCE, **change)}, "evidence")
    with pytest.raises(ControlContractError):
        validate_reply({"ok": True, "result": dict(EVIDENCE, extra=1)}, "evidence")


def test_cleanup_block_values():
    for value in (None, "operation_pending_at_restart"):
        assert validate_reply({"ok": True, "result": dict(OBSERVATION, cleanup_block=value)}, "observe")
    with pytest.raises(ControlContractError):
        validate_reply({"ok": True, "result": dict(OBSERVATION, cleanup_block="other")}, "observe")
