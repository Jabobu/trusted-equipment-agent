"""Independent customer checks of lease-bound PRC bytes; no helper verdict is trusted."""
from __future__ import annotations

from .lease_policy import static_command


REASONS = ('NONE', 'SENSOR', 'TIMING', 'OUTPUT_LIMIT', 'INITIAL_STATE', 'INITIAL_SLEW',
           'START_EXPIRED', 'CLOCK', 'OVERRUN', 'BACKEND', 'STOP_FAILED', 'STOP_OVERRUN')


def report_status(evidence, command):
    """Reject impossible COMPLETE/partial/invalid-row combinations separately."""
    rows, captured, expected = (evidence[k] for k in ('samples', 'sample_count', 'expected_sample_count'))
    if (type(rows) is not list or type(captured) is not int or type(expected) is not int
            or expected != 1 + len(command['trajectory']) + command['hold_steps']
            or not 0 <= captured <= expected or captured != len(rows)):
        raise ValueError('Inconsistent report counts')
    false_rows = []
    for index, row in enumerate(rows):
        if (type(row) is not list or len(row) != 7 or type(row[6]) is not list
                or len(row[6]) != 8 or any(type(value) is not bool for value in row[6])):
            raise ValueError('Invalid sample validity framing')
        if (any(type(value) is not int or not 0 <= value < 2**64 for value in row[:5])
                or row[0] != index or type(row[5]) is not list or len(row[5]) != 8
                or any(type(value) is not int or not -(2**31) <= value < 2**31 for value in row[5])):
            raise ValueError('Invalid sample scalar/position framing')
        if not all(row[6]):
            false_rows.append(index)
    terminal, partial, reason = (evidence[k] for k in ('terminal_state', 'partial', 'reason'))
    if type(reason) is not str or reason not in REASONS:
        raise ValueError('Unsupported authenticated termination reason')
    if terminal == 'COMPLETE':
        if partial is not False or reason != 'NONE' or captured != expected or false_rows:
            raise ValueError('Inconsistent complete report')
    elif terminal == 'ABORTED':
        if partial is not True or reason == 'NONE' or (false_rows and false_rows != [captured - 1]):
            raise ValueError('Inconsistent partial report')
    else:
        raise ValueError('Unsupported authenticated terminal state')


def verify_leased_pair(*, agreement_raw, signed_intent, expected_job_id, expected_origin,
                       expected_customer_xy, expected_policy, expected_receipt_sequence,
                       expected_binding, runtime_json, hello_raw, binding_raw, command_raw,
                       report_raw, authority_key, evidence_key, checker, protocol, fixture,
                       scene_checker, program, expected_static_sha256):
    """Independently check a v3 lease-bound pair; this does not co-sign or pay.

    The caller reconstructs expected_binding from the trusted scene/profile and
    obtains the expected lease and keys from the authenticated opening. Runtime
    JSON is host provenance and is never treated as attestation.
    """
    from hashlib import sha256
    from protocol.prc.lease import derive_execution_id, verify_intent, verify_scene_binding
    if len(signed_intent) != 402:
        raise ValueError('Invalid signed intent framing')
    intent = verify_intent(signed_intent[:338], signed_intent[338:], agreement_raw,
        job_id=expected_job_id, receipt0_hash=expected_origin, customer_xy=expected_customer_xy,
        policy_fingerprint=expected_policy, receipt_sequence=expected_receipt_sequence)
    hello = protocol.strict_decode(hello_raw, 4096)
    binding = protocol.strict_decode(binding_raw, 4096)
    if protocol.encode(binding) != protocol.encode(expected_binding):
        raise ValueError('Binding differs from independently reconstructed scene')
    if verify_scene_binding(intent, binding, runtime_json, protocol.encode) != binding_raw:
        raise ValueError('Noncanonical scene binding')
    if len(command_raw) > 65536 or len(report_raw) > 262144:
        raise ValueError('Unsupported PRC envelope')
    command = protocol.verify_sign1(command_raw, authority_key)
    static_hash = sha256(protocol.encode(static_command(command))).digest()
    if static_hash != intent['static_command_sha256'] or static_hash != expected_static_sha256:
        raise ValueError('Command differs from intent or admitted profile')
    expected_execution_id = derive_execution_id(signed_intent[:338])
    if (command['execution_id'] != expected_execution_id
            or command['authorization_context_digest'] != intent['binding_sha256']
            or command['boot_id'] != hello['boot_id'] or command['challenge'] != hello['challenge']
            or command['sequence'] != hello['sequence_floor'] + 1
            or not intent['controller_seq_min'] <= command['sequence'] <= intent['controller_seq_max']
            or not 0 < command['expires_ns'] <= min(hello['expires_ns'], intent['max_expiry_ns'])):
        raise ValueError('Command freshness or binding differs from intent and HELLO')
    evidence = fixture.authenticated_evidence(report_raw, evidence_key)
    report_status(evidence, command)
    result = checker.assess_segment(command_raw, report_raw,
        scene_checker.expected_segment(program, intent['operation_index'], binding, hello))
    if result['evidence_validation'] != 'VALID':
        raise ValueError('Independent evidence authentication/binding failed')
    # Authentic evidence may still be DEVIATED/UNKNOWN. The receipt policy in
    # Stage D must explicitly assess this result before any advancing co-sign.
    return result, command, evidence
