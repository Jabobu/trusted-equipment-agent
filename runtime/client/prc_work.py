"""Execute an explicit leased PRC run on an already authenticated OPEN session."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key

from protocol.prc.lease import SCENARIOS, derive_operation_id, encode_intent, sign
from runtime.cell.coordinator.prc_lease import require_lease_policy
from runtime.prc.common import modules, pinned_scene, trusted_identity_pins, write_new


def _safe_emit(log, event, **fields):
    """Best-effort telemetry: never interrupts a dispatch or its persistence."""
    if log is None:
        return
    try:
        log.emit(event, **fields)
    except Exception as exc:  # noqa: BLE001 - measurement must not change the protocol path
        try:
            print(f'EVENT_LOG_ERROR client: {event}: {type(exc).__name__}: {exc}', file=sys.stderr, flush=True)
        except Exception:  # noqa: BLE001
            pass


def run_prc_work(client, *, spec_path, signed_agreement, customer_private_key_hex, fault_mode=None, fault_recorder=None,
                 response_loss=None, forged_probe_journal=None, out_of_scope_probe_journal=None,
                 leave_operation_pending=False, stop_after_first_operation=False):
    """Require reviewed inputs and save evidence before independent co-signing.

    The OPEN session, agreement and Receipt0 have already been authenticated by
    the distributed opening actor. Runtime metadata is provenance, not attestation.

    ``response_loss`` (lab only): ``{'journal': Path, 'give_up_timeout_seconds':
    float}``. The single operation is dispatched once against a withholding
    coordinator and closed through ``runtime/client/prc_response_loss.py``.

    ``forged_probe_journal`` (lab only): the single operation's intent is built
    exactly as above but signed with a fresh key that is not the customer's,
    and offered once; the TA must refuse it (``prc_refused_dispatch``). Nothing
    moves; the caller then closes the job at sequence 0.

    ``out_of_scope_probe_journal`` (lab only): in an A-only lease
    (``scope_mask == 1``), executes and confirms operation 0 (A), then builds a
    valid customer-signed intent for operation 1 (B) at the next receipt
    sequence and offers it once; the TA must refuse it before signing a
    command. The caller then closes the job at sequence 1.
    """
    spec = json.loads(Path(spec_path).read_bytes())
    fields = {'scene', 'manifest', 'policy', 'runtime_json', 'scenario', 'operations',
              'controller_seq_min', 'controller_seq_max', 'max_expiry_ns', 'output'}
    if type(spec) is not dict or set(spec) != fields:
        raise ValueError('unexpected PRC work spec')
    scenario, operations = spec['scenario'], spec['operations']
    if scenario not in SCENARIOS or type(operations) is not list or operations not in ([0], [0, 1]):
        raise ValueError('only the ordered admitted scene operations are supported')
    if fault_mode is not None and (fault_recorder is None or operations != [0] or
            (fault_mode == 'deviated' and scenario not in ('missed_grasp', 'obstructed')) or
            (fault_mode == 'incomplete' and scenario != 'incomplete') or
            fault_mode not in ('deviated', 'incomplete')):
        raise ValueError('fault mode requires its exact single-operation scenario and recorder')
    if response_loss is not None and (fault_mode is not None or operations != [0]):
        raise ValueError('response-loss mode dispatches exactly one operation and no fault')
    if forged_probe_journal is not None and (fault_mode is not None or response_loss is not None
            or out_of_scope_probe_journal is not None or operations != [0]):
        raise ValueError('the forged-signature probe offers exactly one operation and nothing else')
    if out_of_scope_probe_journal is not None and (fault_mode is not None or response_loss is not None
            or forged_probe_journal is not None or scenario != 'normal' or operations != [0]):
        raise ValueError('the out-of-scope probe runs operation 0 in the normal scenario and then offers operation 1')
    if scenario != 'normal' and operations != [0]:
        raise ValueError('fault scenarios have one operation')
    if (leave_operation_pending or stop_after_first_operation) and (
            operations != [0, 1] or scenario != 'normal' or fault_mode is not None
            or response_loss is not None or forged_probe_journal is not None
            or out_of_scope_probe_journal is not None
            or (leave_operation_pending and stop_after_first_operation)):
        raise ValueError('interrupted work requires exactly two normal operations and no other fault mode')
    if len(signed_agreement) != 216 or any(not (signed_agreement[151] & (1 << i)) for i in operations):
        raise ValueError('work spec exceeds the signed lease scope')
    if out_of_scope_probe_journal is not None and signed_agreement[151] != 1:
        raise ValueError('the out-of-scope probe requires an A-only lease agreement (scope_mask == 1)')
    runtime = Path(spec['runtime_json']).read_bytes()
    runtime_value = json.loads(runtime)
    if type(runtime_value) is not dict or 'runtime_identity' not in runtime_value or len(runtime) > 65536:
        raise ValueError('v3 runtime identity provenance is required')
    root, _ = pinned_scene(spec['scene'], spec['manifest'])
    protocol, _, fixture, scene, _, checker_module = modules()
    pins = trusted_identity_pins(spec['manifest'])
    policy, fingerprint = require_lease_policy(spec['policy'], protocol, fixture, scene,
                                                signed_agreement[119:151].hex(), pins)
    descriptor = policy['descriptor']
    authority = load_der_public_key(descriptor['ta_command_public_der'])
    evidence = load_der_public_key(descriptor['controller_evidence_public_der'])
    checker = checker_module.SceneChecker(authority, evidence, checker_module.load_policy())
    _, program = scene.read_configuration()
    output = Path(spec['output'])
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    nonce = client.prc_begin_run(scenario)
    private = ec.derive_private_key(int(customer_private_key_hex, 16), ec.SECP256R1())
    for index in operations:
        binding = dict(descriptor['static_bindings'][SCENARIOS.index(scenario)][index],
                       run_id=scenario + '-' + nonce.hex(),
                       runtime_metadata_sha256=hashlib.sha256(runtime).hexdigest())
        binding_raw = protocol.encode(binding)
        intent = encode_intent(job_id=client._job_id, receipt0_hash=client._receipt0_hash(),
            customer_xy=signed_agreement[55:119], policy_fingerprint=bytes.fromhex(fingerprint),
            agreement_hash=hashlib.sha256(signed_agreement[:152]).digest(),
            receipt_sequence=client._sequence, operation_id=derive_operation_id(client._job_id, client._receipt0_hash(), client._sequence), run_nonce=nonce,
            scenario=SCENARIOS.index(scenario), operation_index=index,
            static_command_sha256=hashlib.sha256(descriptor['static_commands'][index]).digest(),
            binding_sha256=hashlib.sha256(binding_raw).digest(),
            controller_seq_min=spec['controller_seq_min'], controller_seq_max=spec['controller_seq_max'],
            max_expiry_ns=spec['max_expiry_ns'])
        if forged_probe_journal is not None:
            from runtime.client.prc_refused_dispatch import dispatch_expecting_refusal
            from protocol.prc.lease import verify, verify_intent
            # The body is the one the customer would sign (it passes every check with the
            # customer's signature); only the signature is not the customer's.
            verify_intent(intent, sign(intent, private), signed_agreement[:152], job_id=client._job_id,
                          receipt0_hash=client._receipt0_hash(), customer_xy=signed_agreement[55:119],
                          policy_fingerprint=bytes.fromhex(fingerprint), receipt_sequence=client._sequence)
            forged = intent + sign(intent, ec.generate_private_key(ec.SECP256R1()))
            try:
                verify(intent, forged[338:], signed_agreement[55:119])
            except ValueError:
                pass
            else:
                raise RuntimeError('the forged signature verifies under the customer key')
            operation = output / f'{index:02d}'
            operation.mkdir(mode=0o700)
            write_new(operation / 'forged-intent.bin', forged)
            dispatch_expecting_refusal(client, forged_probe_journal, kind='forged', signed_intent=forged,
                                       binding=binding_raw, runtime=runtime, operation_index=index)
            return False
        signed_intent = intent + sign(intent, private)
        operation = output / f'{index:02d}'
        operation.mkdir(mode=0o700)
        write_new(operation / 'intent.bin', signed_intent)
        write_new(operation / 'runtime.json', runtime)
        write_new(operation / 'binding.cbor', binding_raw)
        log = getattr(client, '_measurement_log', None)
        if response_loss is not None:
            from runtime.client import prc_response_loss as loss
            journal = response_loss['journal']
            # Response-loss spans carry the same operation context as normal dispatch spans.
            span = {'operation_index': index, 'sequence': client._sequence, 'path': 'response_loss'}
            _safe_emit(log, 'client.prc_response_loss_start', **span)
            loss.dispatch_expecting_loss(client, journal, signed_intent=signed_intent, binding=binding_raw,
                                         runtime=runtime, operation_index=index, request_timeout_seconds=240)
            _safe_emit(log, 'client.prc_response_loss_done', **span)
            loss.wait_for_give_up(journal, timeout_seconds=response_loss['give_up_timeout_seconds'])
            _safe_emit(log, 'client.prc_response_loss_give_up', **span)
            if response_loss.get('open_connection') is not None:
                _safe_emit(log, 'client.prc_response_loss_reconnect_start', **span)
                loss.reconnect(client, journal, response_loss['open_connection'])
                _safe_emit(log, 'client.prc_response_loss_reconnect_done', **span)
            _safe_emit(log, 'client.prc_response_loss_abort_start', **span)
            loss.abort_after_loss(client, journal)
            _safe_emit(log, 'client.prc_response_loss_abort_done', **span)
            return True
        _safe_emit(log, 'client.prc_dispatch_start', operation_index=index, sequence=client._sequence)
        response = client.prc_dispatch(signed_intent, binding_raw, runtime, index, request_timeout_seconds=240)
        _safe_emit(log, 'client.prc_dispatch_done', operation_index=index, sequence=client._sequence)
        write_new(operation / 'response.json', json.dumps(response, sort_keys=True).encode() + b'\n')
        if leave_operation_pending and index == 1:
            if response.get('status') != 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE':
                raise RuntimeError('second operation did not reach pending customer acceptance')
            return False
        if fault_mode is not None:
            from protocol.prc.lease import verify_agreement
            from protocol.receipts.client_protocol import pubkey_to_raw
            from runtime.prc.verification import verify_leased_pair
            customer = pubkey_to_raw(client._vk)
            verify_agreement(signed_agreement[:152], signed_agreement[152:], job_id=client._job_id,
                             customer_xy=customer, policy_fingerprint=bytes.fromhex(fingerprint))
            result, _, evidence = verify_leased_pair(
                agreement_raw=signed_agreement[:152], signed_intent=signed_intent,
                expected_job_id=client._job_id, expected_origin=client._receipt0_hash(),
                expected_customer_xy=customer, expected_policy=bytes.fromhex(fingerprint),
                expected_receipt_sequence=client._sequence, expected_binding=binding,
                runtime_json=runtime, hello_raw=bytes.fromhex(response['hello']),
                binding_raw=bytes.fromhex(response['binding']), command_raw=bytes.fromhex(response['command']),
                report_raw=bytes.fromhex(response['report']), authority_key=authority, evidence_key=evidence,
                checker=checker, protocol=protocol, fixture=fixture, scene_checker=checker_module,
                program=program, expected_static_sha256=hashlib.sha256(descriptor['static_commands'][index]).digest())
            expected = (('DEVIATED', 'COMPLETE', False, 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE')
                        if fault_mode == 'deviated' else
                        ('UNKNOWN', 'ABORTED', True, 'AUTHENTICATED_NON_EARNING_PENDING'))
            actual = (result.get('motion_verdict'), evidence.get('terminal_state'),
                      evidence.get('partial'), response.get('status'))
            if result.get('evidence_validation') != 'VALID' or actual != expected:
                raise RuntimeError('authenticated negative evidence does not match the requested fault')
            assessment = (json.dumps({'result': result, 'terminal_state': evidence['terminal_state'],
                                      'partial': evidence['partial']}, sort_keys=True) + '\n').encode()
            fault_recorder.save('independent-assessment.json', assessment)
            fault_recorder.bind_authenticated_evidence(response)
            client.abort_pending_prc(evidence_rejected=True,
                evidence_artifact_hash=hashlib.sha256(bytes.fromhex(response['report'])).digest(),
                verifier_diagnostic_hash=hashlib.sha256(assessment).digest())
            return True
        _safe_emit(log, 'client.prc_verify_and_confirm_start', operation_index=index, sequence=client._sequence)
        receipt = client.prc_verify_and_confirm(response, agreement=signed_agreement,
            signed_intent=signed_intent, expected_policy=bytes.fromhex(fingerprint),
            expected_binding=binding, runtime=runtime, authority_key=authority, evidence_key=evidence,
            checker=checker, protocol=protocol, fixture=fixture, scene_checker=checker_module,
            program=program, expected_static_sha256=hashlib.sha256(descriptor['static_commands'][index]).digest())
        _safe_emit(log, 'client.prc_verify_and_confirm_done', operation_index=index, sequence=client._sequence)
        write_new(operation / 'confirmed-receipt.bin', bytes.fromhex(receipt.to_hex()))
        if stop_after_first_operation:
            return False
    if out_of_scope_probe_journal is not None:
        from runtime.client.prc_refused_dispatch import dispatch_expecting_refusal
        from protocol.prc.lease import verify, verify_intent
        probe_index = 1
        probe_binding = dict(descriptor['static_bindings'][SCENARIOS.index(scenario)][probe_index],
                             run_id=scenario + '-' + nonce.hex(),
                             runtime_metadata_sha256=hashlib.sha256(runtime).hexdigest())
        probe_binding_raw = protocol.encode(probe_binding)
        probe_intent = encode_intent(
            job_id=client._job_id, receipt0_hash=client._receipt0_hash(),
            customer_xy=signed_agreement[55:119], policy_fingerprint=bytes.fromhex(fingerprint),
            agreement_hash=hashlib.sha256(signed_agreement[:152]).digest(),
            receipt_sequence=client._sequence,
            operation_id=derive_operation_id(client._job_id, client._receipt0_hash(), client._sequence),
            run_nonce=nonce, scenario=SCENARIOS.index(scenario), operation_index=probe_index,
            static_command_sha256=hashlib.sha256(descriptor['static_commands'][probe_index]).digest(),
            binding_sha256=hashlib.sha256(probe_binding_raw).digest(),
            controller_seq_min=spec['controller_seq_min'], controller_seq_max=max(spec['controller_seq_max'], 2),
            max_expiry_ns=spec['max_expiry_ns'])
        probe_sig = sign(probe_intent, private)
        # Verify the customer signature itself is valid, and that the lease agreement rejects only scope.
        verify(probe_intent, probe_sig, signed_agreement[55:119])
        try:
            verify_intent(probe_intent, probe_sig, signed_agreement[:152], job_id=client._job_id,
                          receipt0_hash=client._receipt0_hash(), customer_xy=signed_agreement[55:119],
                          policy_fingerprint=bytes.fromhex(fingerprint), receipt_sequence=client._sequence)
        except ValueError as exc:
            if 'scope' not in str(exc).lower():
                raise RuntimeError(f'out-of-scope probe failed an unexpected check: {exc}') from exc
        else:
            raise RuntimeError('out-of-scope probe unexpectedly passed local agreement scope check')
        signed_probe = probe_intent + probe_sig
        probe_op = output / f'{probe_index:02d}'
        probe_op.mkdir(mode=0o700)
        write_new(probe_op / 'out-of-scope-intent.bin', signed_probe)
        dispatch_expecting_refusal(client, out_of_scope_probe_journal, kind='out_of_scope',
                                   signed_intent=signed_probe, binding=probe_binding_raw,
                                   runtime=runtime, operation_index=probe_index)
        return False
