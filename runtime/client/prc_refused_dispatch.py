"""Lab-only refusal probes on the customer's own authenticated session.

Each probe offers the TA one signed operation it must refuse, through the
ordinary ``prc_dispatch`` path, after a legitimate ``prc_begin_run`` in the
current job. The TA checks the intent against its active job before it
authorizes anything (``prc_lease_check_intent``), so a refused probe moves
nothing and changes no protected state; the job then closes at sequence 0.

* ``replay``: the customer's own signed intent from an earlier lease (with
  its binding and runtime metadata), offered in the new job. The TA must
  refuse it on the job/origin comparison.
* ``forged``: an intent built for the current job and run exactly as an
  accepted one would be, but signed with a fresh key that is not the
  customer's. The TA must refuse it at its signature check (OP-TEE crypto).
* ``out_of_scope``: after operation A is accepted in an A-only lease
  (``scope_mask == 1``), a valid customer-signed intent for operation B at the
  next receipt sequence. The TA must refuse it at its scope check before
  signing any command.

The coordinator asks the controller for a HELLO before the TA call (no
motion) and stays usable after the refusal (change request E5-4). The helper hides the TA's error code: the expected
reply is the coordinator's generic secure-call failure. Anything else stops
the session without retry. The journal holds the request and reply only.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from runtime.client.prc_response_loss import _json, _write_new, create_journal

REFUSED_ERROR = 'secure call failed; protected state may be pending'

__all__ = ['REFUSED_ERROR', 'create_journal', 'dispatch_expecting_refusal', 'replay_old_intent']


def dispatch_expecting_refusal(client, journal: Path, *, kind: str, signed_intent: bytes, binding: bytes,
                               runtime: bytes, operation_index: int, request_timeout_seconds: float = 240) -> dict:
    from protocol.prc.lease import parse_intent
    if client._job_id is None or client._pending_confirmation is not None or client._pending_prc_abort is not None:
        raise RuntimeError('refusal probe needs an active job with nothing pending')
    if len(signed_intent) != 402 or not 0 < len(binding) <= 4096 or not 0 < len(runtime) <= 65536:
        raise ValueError('Invalid PRC intent or binding')
    intent = parse_intent(signed_intent[:338])
    request = {'command': 'prc_dispatch', 'signed_intent': signed_intent.hex(), 'binding': binding.hex(),
               'runtime': runtime.hex(), 'operation_index': operation_index}
    _write_new(journal / 'probe.json', _json({'kind': kind, 'job_id': client._job_id.hex(),
                                              'intent_job_id': intent['job_id'].hex(),
                                              'operation_index': intent['operation_index'],
                                              'intent_sha256': hashlib.sha256(signed_intent).hexdigest()}))
    _write_new(journal / 'probe-request.json', _json(request))
    response = client._conn.request(request, timeout_seconds=request_timeout_seconds)
    _write_new(journal / 'probe-response.json', _json(response))
    if not (type(response) is dict and response.get('ok') is False and response.get('error') == REFUSED_ERROR):
        raise RuntimeError(f'LAB: the {kind} probe was not refused by the secure call: {response!r:.300}')
    return response


def replay_old_intent(client, journal: Path, old_operation: Path) -> dict:
    """Offer the customer's own earlier signed operation (intent.bin, binding.cbor,
    runtime.json from an earlier lease's PRC work output) in the current job."""
    from protocol.prc.lease import SCENARIOS, parse_intent
    old = Path(old_operation)
    signed = (old / 'intent.bin').read_bytes()
    binding = (old / 'binding.cbor').read_bytes()
    runtime = (old / 'runtime.json').read_bytes()
    if len(signed) != 402:
        raise ValueError('the replayed intent must be a 402-byte signed intent')
    intent = parse_intent(signed[:338])
    if intent['job_id'] == client._job_id:
        raise ValueError('the replayed intent must belong to another job')
    client.prc_begin_run(SCENARIOS[intent['scenario']])
    return dispatch_expecting_refusal(client, journal, kind='replay', signed_intent=signed, binding=binding,
                                      runtime=runtime, operation_index=intent['operation_index'])
