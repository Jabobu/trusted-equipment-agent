"""Keep the live customer/coordinator job session open across the lease opening.

The customer runtime runs this as ``python -m runtime.client.customer.live_session``. It
opens one TLS connection to the Jetson coordinator, begins the lease, keeps
Receipt0 locally, waits for OpenAcceptedNotice through the provider API, and submits work on the
same coordinator session starting at sequence 1.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import logging
import os
import time
from pathlib import Path

from lab.measurement.event_log import EventLog

from ecdsa import NIST256p, SigningKey

from runtime.client.coordinator_client import (
    CoordinatorConnection,
    ManufacturingClient,
    build_tls_context,
)
from protocol.receipts.client_protocol import (
    HASH_SIZE,
    SIG_SIZE,
    VERDICT_ACCEPT,
    ReceiptV2 as Receipt,
    bytes32_to_field,
    field32,
    pubkey_to_hex,
    receipt_v2_full_hash as receipt_full_hash,
    sha256,
    verify_jetson_sig_v2 as verify_jetson_sig,
)

from .common import _hex32
from protocol.opening.open_flow import (
    make_receipt0_ready,
    receipt0_hash_hex,
    verify_open_accepted_notice,
)
from protocol.opening.atomic_protocol import parse_opening_request_v1
from protocol.receipts.platform_attestation import PlatformAttestationEvidence
from protocol.setup.signing import private_key_to_public_key_hex, sign_digest
from protocol.opening.coordinator_auth import (
    SCOPE_JOB_BEGIN,
    SCOPE_JOB_CLOSE,
    SCOPE_JOB_OPEN,
    SCOPE_STATE_READ,
    SCOPE_WORK_SUBMIT,
    build_authorization_context,
)

DEFAULT_COORDINATOR_REQUEST_TIMEOUT_SECONDS = 10.0
DEFAULT_COORDINATOR_BEGIN_JOB_TIMEOUT_SECONDS = 60.0
DEFAULT_COORDINATOR_OPEN_CONFIRM_REQUEST_TIMEOUT_SECONDS = 60.0
DEFAULT_OPEN_CONFIRM_TIMEOUT_SECONDS = 300.0


def _load_prc_agreement(args, job_id: bytes, customer_xy: bytes) -> bytes | None:
    from protocol.prc.lease import verify_agreement
    path = getattr(args, "prc_signed_agreement", None)
    policy = getattr(args, "prc_policy_fingerprint", None)
    scope = getattr(args, "prc_scope_mask", None)
    if path is None and policy is None and scope is None:
        return None
    if path is None or policy is None or scope is None:
        raise ValueError("PRC agreement, expected policy and scope must all be supplied")
    signed = Path(path).read_bytes()
    if len(signed) != 216:
        raise ValueError("invalid signed PRC agreement length")
    policy_bytes = bytes.fromhex(policy)
    if len(policy_bytes) != 32:
        raise ValueError("invalid expected PRC policy fingerprint")
    agreement = verify_agreement(signed[:152], signed[152:], job_id=job_id,
                                 customer_xy=customer_xy, policy_fingerprint=policy_bytes)
    if agreement['scope_mask'] != scope:
        raise ValueError("PRC agreement does not match expected lease scope")
    return signed


def _verify_receipt0(
    receipt: Receipt,
    *,
    deal_id: bytes,
    client_pubkey: bytes,
    jetson_pubkey: bytes,
    prc_agreement: bytes | None = None,
) -> None:
    if not verify_jetson_sig(receipt, jetson_pubkey):
        raise ValueError("receipt-0 TA signature does not verify")
    if receipt.job_id != deal_id:
        raise ValueError("receipt-0 job_id mismatch")
    if receipt.sequence != 0:
        raise ValueError("receipt-0 sequence must be 0")
    if receipt.prev_hash != b"\x00" * HASH_SIZE:
        raise ValueError("receipt-0 prev_hash must be zero")
    if receipt.origin_hash != b"\x00" * HASH_SIZE:
        raise ValueError("receipt-0 origin_hash must be zero")
    if receipt.command_digest != sha256(deal_id + client_pubkey):
        raise ValueError("receipt-0 command_digest mismatch")
    if receipt.policy_verdict != VERDICT_ACCEPT:
        raise ValueError("receipt-0 policy verdict must be ACCEPT")
    if receipt.sensor_digest == b"\x00" * HASH_SIZE:
        raise ValueError("receipt-0 sensor_digest must be nonzero")
    if prc_agreement is not None and receipt.sensor_digest != sha256(prc_agreement[:152]):
        raise ValueError("receipt-0 does not bind the expected PRC agreement")
    if receipt.post_fk_ok:
        raise ValueError("receipt-0 post_fk_ok must be false")


def _low_s_cosign(receipt: Receipt, private_key_hex: str) -> bytes:
    receipt_for_hash = Receipt(
        job_id=receipt.job_id,
        sequence=receipt.sequence,
        prev_hash=receipt.prev_hash,
        command_digest=receipt.command_digest,
        policy_verdict=receipt.policy_verdict,
        sensor_digest=receipt.sensor_digest,
        post_fk_ok=receipt.post_fk_ok,
        timestamp_ms=receipt.timestamp_ms,
        origin_hash=receipt.origin_hash,
        jetson_sig=receipt.jetson_sig,
        client_cosig=b"\x00" * SIG_SIZE,
    )
    return sign_digest(private_key_hex, receipt_full_hash(receipt_for_hash))


def _private_key_hex(value_or_path: str) -> str:
    """A raw key, or a key JSON file (comms key or client authorization key)."""
    path = Path(value_or_path)
    value = value_or_path
    if path.exists():
        data = _read_json(str(path))
        value = (
            data.get("private_key")
            or data.get("privateKey")
            or data.get("client_authorization_private_key")
        )
    if not isinstance(value, str):
        raise ValueError("private key must be raw hex or a key JSON path")
    value = value.removeprefix("0x").strip()
    if len(value) != 64 or value.lower() != value or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("private key must be 32-byte lowercase hex")
    return value
BN254_FIELD_MODULUS = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)


class DurableManufacturingClient(ManufacturingClient):
    """Restore saved acceptance signatures before the existing verifier signs."""

    def _cosign_current(self, **kwargs):
        if hasattr(self._conn, 'saved_confirmation'):
            saved = self._conn.saved_confirmation(self._receipts[-1])
            if saved is not None:
                self._pending_confirmation = (receipt_full_hash(self._receipts[-1]),
                                              bytes.fromhex(saved['client_cosig']))
        return super()._cosign_current(**kwargs)


def _resume_prc_work(client, *, spec_path, signed_agreement, customer_private_key_hex,
                     fault_mode=None, fault_recorder=None, response_loss=None,
                     forged_probe_journal=None, out_of_scope_probe_journal=None):
    """Replay retained normal-work evidence through the existing verifier.

    Only signed intents already saved before a dispatch are reused. A later
    operation that was never dispatched is built from the original run nonce.
    JournalledConnection returns recorded replies or reconciled retained
    results; it never sends a work command whose outcome is uncertain.
    """
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from protocol.prc.lease import SCENARIOS, derive_operation_id, encode_intent, sign
    from runtime.cell.coordinator.prc_lease import require_lease_policy
    from runtime.prc.common import modules, pinned_scene, trusted_identity_pins, write_new

    if any(value is not None for value in (fault_mode, fault_recorder, response_loss, forged_probe_journal,
                                           out_of_scope_probe_journal)):
        raise RuntimeError('blocked: lab_fault_resume_unavailable')
    spec = _read_json(spec_path)
    fields = {'scene', 'manifest', 'policy', 'runtime_json', 'scenario', 'operations',
              'controller_seq_min', 'controller_seq_max', 'max_expiry_ns', 'output'}
    if set(spec) != fields or spec['operations'] not in ([0], [0, 1]) or spec['scenario'] != 'normal':
        raise ValueError('resume requires an admitted normal PRC work specification')
    operations = spec['operations']
    if len(signed_agreement) != 216 or any(not (signed_agreement[151] & (1 << i)) for i in operations):
        raise ValueError('work spec exceeds the signed lease scope')
    runtime = Path(spec['runtime_json']).read_bytes()
    if len(runtime) > 65536 or 'runtime_identity' not in json.loads(runtime):
        raise ValueError('v3 runtime identity provenance is required')
    pinned_scene(spec['scene'], spec['manifest'])
    protocol, _, fixture, scene, _, checker_module = modules()
    pins = trusted_identity_pins(spec['manifest'])
    policy, fingerprint = require_lease_policy(spec['policy'], protocol, fixture, scene,
                                               signed_agreement[119:151].hex(), pins)
    descriptor = policy['descriptor']
    authority = load_der_public_key(descriptor['ta_command_public_der'])
    evidence_key = load_der_public_key(descriptor['controller_evidence_public_der'])
    checker = checker_module.SceneChecker(authority, evidence_key, checker_module.load_policy())
    _, program = scene.read_configuration()
    output = Path(spec['output'])
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    nonce = client.prc_begin_run(spec['scenario'])
    private = ec.derive_private_key(int(customer_private_key_hex, 16), ec.SECP256R1())

    def retain(path, value):
        if path.exists():
            if path.read_bytes() != value:
                raise ValueError(f'retained session artifact changed: {path}')
        else:
            write_new(path, value)

    for index in operations:
        operation = output / f'{index:02d}'
        operation.mkdir(mode=0o700, exist_ok=True)
        binding = dict(descriptor['static_bindings'][SCENARIOS.index('normal')][index],
            run_id='normal-' + nonce.hex(), runtime_metadata_sha256=hashlib.sha256(runtime).hexdigest())
        binding_raw = protocol.encode(binding)
        body = encode_intent(job_id=client._job_id, receipt0_hash=client._receipt0_hash(),
            customer_xy=signed_agreement[55:119], policy_fingerprint=bytes.fromhex(fingerprint),
            agreement_hash=hashlib.sha256(signed_agreement[:152]).digest(), receipt_sequence=client._sequence,
            operation_id=derive_operation_id(client._job_id, client._receipt0_hash(), client._sequence),
            run_nonce=nonce, scenario=SCENARIOS.index('normal'), operation_index=index,
            static_command_sha256=hashlib.sha256(descriptor['static_commands'][index]).digest(),
            binding_sha256=hashlib.sha256(binding_raw).digest(), controller_seq_min=spec['controller_seq_min'],
            controller_seq_max=spec['controller_seq_max'], max_expiry_ns=spec['max_expiry_ns'])
        saved = operation / 'intent.bin'
        if saved.exists():
            signed_intent = saved.read_bytes()
            if len(signed_intent) != 402 or signed_intent[:338] != body:
                raise ValueError('retained work intent differs from the resumed specification')
        else:
            signed_intent = body + sign(body, private)
            retain(saved, signed_intent)
        retain(operation / 'runtime.json', runtime)
        retain(operation / 'binding.cbor', binding_raw)
        response = client.prc_dispatch(signed_intent, binding_raw, runtime, index, request_timeout_seconds=240)
        retain(operation / 'response.json', json.dumps(response, sort_keys=True).encode() + b'\n')
        receipt = client.prc_verify_and_confirm(response, agreement=signed_agreement,
            signed_intent=signed_intent, expected_policy=bytes.fromhex(fingerprint),
            expected_binding=binding, runtime=runtime, authority_key=authority, evidence_key=evidence_key,
            checker=checker, protocol=protocol, fixture=fixture, scene_checker=checker_module,
            program=program, expected_static_sha256=hashlib.sha256(descriptor['static_commands'][index]).digest())
        retain(operation / 'confirmed-receipt.bin', bytes.fromhex(receipt.to_hex()))
    return False


def _perform_customer_open_check(store, args, run, deal_id):
    """Own the initial read-only OPEN check, using the existing customer actor."""
    from runtime.client.customer.lifecycle import actor_stage
    from runtime.client.customer.store import StoreError

    config = _read_json(args.customer_actor_config)
    role_root = Path(config['role_root']).resolve()
    if not store.root.resolve().is_relative_to(role_root):
        raise StoreError('customer state must be inside the mounted role root')
    directory = store.root.resolve() / 'leases' / store.canonical_lease_id(deal_id) / 'open-check'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    capture = directory / 'capture'
    capture.mkdir(mode=0o700, exist_ok=True)
    output = Path(args.open_confirmed_file).resolve() if args.open_confirmed_file else directory / 'OPEN_CONFIRMED.json'
    notice = directory / 'OpenAcceptedNotice.json'
    # The notice was verified against our Receipt0 before this function runs.
    if args.open_accepted_out:
        notice = Path(args.open_accepted_out).resolve()
    else:
        raise StoreError('runtime OPEN check requires a retained OpenAcceptedNotice')
    account = config.get('customer_account', config.get('account'))
    if not account:
        raise StoreError('runtime OPEN check requires the customer wallet account')
    argv = ['--node', '{node}', '--manifest', str(Path(args.manifest).resolve()),
            '--receipt0-ready', str(Path(args.out).resolve()), '--open-accepted-notice', str(notice),
            '--wallet-alias', account['alias'],
            '--expected-cell-comms-pubkey', args.expected_cell_comms_pubkey, '--out', str(output)]
    path = directory / 'actor-spec.json'
    spec = dict(schema='lease_acceptance_actor/v1', actor='apps/client/distributed_client_confirm_open.ts',
        args=argv, capture_dir=str(capture), transactions=0, account=account,
        anchor=config.get('anchor'), seed_capture=None, valid_seconds=300,
        result_out=str(directory / 'actor-result.json'), aztec_dir=str(Path(config['repository']).resolve() / 'aztec'))
    raw = (json.dumps(spec, sort_keys=True) + '\n').encode()
    if path.exists():
        if path.read_bytes() != raw:
            raise StoreError('runtime OPEN check inputs changed')
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
    invocation = {**spec, 'spec_path': str(path),
                  'expected_outputs': [{'path': str(output), 'check': 'json_status:OPEN_CONFIRMED'}]}
    result = actor_stage(store, 'run', deal_id, str(run['run_id']),
        {'spec': invocation, 'config': config, 'timeout_seconds': config.get('timeout_seconds', 900)},
        acquire_lock=False)
    if result.get('status') != 'done':
        raise StoreError('open_confirmation_unknown: ' + str(result.get('reason')))
    args.open_confirmed_file = str(output)


def _env_positive_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise SystemExit(f"{name} must be a positive number") from exc
    if value <= 0:
        raise SystemExit(f"{name} must be a positive number")
    return value


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("CLIENT_LIVE_JOB_SESSION_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(prog="client-live-job-session")
    parser.add_argument("--manifest", required=True)
    parser.add_argument(
        "--client-private-state",
        required=True,
        help="mode-0600 customer state containing the private Channel decryption key",
    )
    parser.add_argument(
        "--opening-package",
        required=True,
        help="verified OpeningPackage.json used for coordinator authentication",
    )
    parser.add_argument("--opening-authorization", required=True)
    parser.add_argument("--init-deposit-notice", required=True)
    parser.add_argument("--expected-client-comms-pubkey", required=True)
    parser.add_argument("--comms-private-key", required=True)
    parser.add_argument("--client-auth-private-key", required=True)
    parser.add_argument("--prc-signed-agreement")
    parser.add_argument("--prc-policy-fingerprint")
    parser.add_argument("--prc-scope-mask", type=int, choices=(1, 2, 3))
    parser.add_argument("--prc-work-spec", help="private reviewed leased PRC run specification JSON")
    parser.add_argument("--lab-only", action="store_true", help="explicitly enable harness-owned fault adapters")
    parser.add_argument("--leave-receipt0-unconfirmed", action="store_true",
                        help="lab only: exit after begin without signing or confirming Receipt0")
    parser.add_argument("--leave-prc-operation-pending", action="store_true",
                        help="lab only: confirm the first operation and leave the second pending")
    parser.add_argument("--stop-after-first-prc-operation", action="store_true",
                        help="lab only: exit after confirming the first of two operations")
    parser.add_argument("--prc-fault-mode", choices=("deviated", "incomplete"), help="explicit authenticated non-earning test and same-session abort")
    parser.add_argument("--prc-response-loss", metavar="JOURNAL_DIR",
                        help="lab only: one dispatch against a withholding coordinator, then the non-earning "
                             "EVIDENCE_UNAVAILABLE abort once JOURNAL_DIR/GIVE_UP_WAITING appears (new owner-only dir)")
    parser.add_argument("--prc-response-loss-give-up-timeout-seconds", type=float, default=1800.0)
    parser.add_argument("--prc-response-loss-reconnect", action="store_true",
                        help="lab only: after the give-up decision, drop the stream and abort on a new "
                             "authenticated connection (the coordinator reattaches it to the open job)")
    parser.add_argument("--prc-replay-intent", metavar="OLD_OPERATION_DIR",
                        help="lab only: after OPEN, begin a run and offer this earlier lease's signed operation "
                             "(intent.bin, binding.cbor, runtime.json) once; the TA must refuse it")
    parser.add_argument("--prc-forged-intent", action="store_true",
                        help="lab only: build the work spec's single operation for this job, sign it with a "
                             "fresh non-customer key and offer it once; the TA must refuse it")
    parser.add_argument("--prc-out-of-scope-intent", action="store_true",
                        help="lab only: in an A-only lease, run operation A, then offer a valid customer-signed "
                             "intent for operation B once; the TA must refuse it before signing a command")
    parser.add_argument("--prc-probe-journal", metavar="JOURNAL_DIR",
                        help="new owner-only directory for --prc-replay-intent / --prc-forged-intent / --prc-out-of-scope-intent")
    parser.add_argument("--host", default=os.environ.get("JETSON_COORD_HOST", "cell.local"))
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--cafile")
    parser.add_argument("--no-verify-tls", action="store_true")
    parser.add_argument(
        "--event-log",
        default=os.environ.get("LEASE_CLIENT_EVENT_LOG"),
        help="Append structured Client timing events to PATH.",
    )
    parser.add_argument(
        "--coordinator-request-timeout-seconds",
        type=float,
        default=_env_positive_float(
            "COORDINATOR_REQUEST_TIMEOUT_SECONDS",
            DEFAULT_COORDINATOR_REQUEST_TIMEOUT_SECONDS,
        ),
        help=(
            "default per-request coordinator socket timeout; "
            "env COORDINATOR_REQUEST_TIMEOUT_SECONDS"
        ),
    )
    parser.add_argument(
        "--coordinator-begin-job-timeout-seconds",
        type=float,
        default=_env_positive_float(
            "COORDINATOR_BEGIN_JOB_TIMEOUT_SECONDS",
            DEFAULT_COORDINATOR_BEGIN_JOB_TIMEOUT_SECONDS,
        ),
        help=(
            "per-request coordinator timeout for begin_job / receipt 0; "
            "env COORDINATOR_BEGIN_JOB_TIMEOUT_SECONDS"
        ),
    )
    parser.add_argument("--out", required=True, help="Receipt0Ready output path")
    parser.add_argument("--receipt-out")
    parser.add_argument("--provider-endpoint", help="cell-signed ProviderEndpoint JSON")
    parser.add_argument("--customer-state-dir", help="customer installation state directory")
    parser.add_argument("--customer-actor-config", help="customer installation configuration for its OPEN chain check")
    parser.add_argument("--resume", action="store_true", help="reconcile the session journal before any command")
    parser.add_argument(
        "--wait-open-accepted",
        action="store_true",
        help="keep this coordinator session open until OpenAcceptedNotice verifies",
    )
    parser.add_argument("--open-accepted-out")
    parser.add_argument(
        "--expected-cell-comms-pubkey",
        required=True,
        help="require OpenAcceptedNotice to be signed by this pinned cell key",
    )
    parser.add_argument("--poll-seconds", type=float, default=10.0)
    parser.add_argument("--max-polls", type=int, default=0)
    parser.add_argument(
        "--heartbeat-seconds",
        type=float,
        default=15.0,
        help="after local OPEN confirmation, check the same coordinator session with get_local_state; 0 disables",
    )
    parser.add_argument(
        "--open-confirmed-file",
        help=(
            "OPEN_CONFIRMED JSON path. Required before work/close/save "
            "mode; when supplied without post-open work, performs a read-only "
            "OPEN confirmation and coordinator cache check."
        ),
    )
    parser.add_argument(
        "--open-confirm-timeout-seconds",
        type=float,
        default=DEFAULT_OPEN_CONFIRM_TIMEOUT_SECONDS,
    )
    parser.add_argument(
        "--coordinator-open-confirm-timeout-seconds",
        type=float,
        default=_env_positive_float(
            "COORDINATOR_OPEN_CONFIRM_REQUEST_TIMEOUT_SECONDS",
            DEFAULT_COORDINATOR_OPEN_CONFIRM_REQUEST_TIMEOUT_SECONDS,
        ),
        help=(
            "per-request coordinator timeout for explicit confirm_open_onchain; "
            "env COORDINATOR_OPEN_CONFIRM_REQUEST_TIMEOUT_SECONDS"
        ),
    )
    parser.add_argument("--close-job", action="store_true")
    parser.add_argument("--save-receipts")
    args = parser.parse_args()
    if (args.prc_fault_mode or args.prc_response_loss or args.prc_replay_intent
            or args.prc_forged_intent or args.prc_out_of_scope_intent
            or args.leave_receipt0_unconfirmed or args.leave_prc_operation_pending
            or args.stop_after_first_prc_operation) and not args.lab_only:
        raise SystemExit('fault adapters require explicit --lab-only')
    if args.leave_receipt0_unconfirmed and (args.resume or args.wait_open_accepted or args.open_confirmed_file
            or args.prc_work_spec or args.close_job or args.save_receipts
            or args.prc_fault_mode or args.prc_response_loss or args.prc_replay_intent
            or args.prc_forged_intent or args.prc_out_of_scope_intent
            or args.leave_prc_operation_pending or args.stop_after_first_prc_operation):
        raise SystemExit('--leave-receipt0-unconfirmed cannot be combined with opening, work or resume')
    if (args.leave_prc_operation_pending or args.stop_after_first_prc_operation) and (
            not args.prc_work_spec or not args.wait_open_accepted or not args.save_receipts
            or args.close_job or args.resume or args.prc_fault_mode or args.prc_response_loss
            or args.prc_replay_intent or args.prc_forged_intent or args.prc_out_of_scope_intent
            or (args.leave_prc_operation_pending and args.stop_after_first_prc_operation)):
        raise SystemExit('interrupted PRC work requires a fresh open session, work spec and capture, without close or other fault modes')
    if args.coordinator_request_timeout_seconds <= 0:
        raise SystemExit("--coordinator-request-timeout-seconds must be positive")
    if args.coordinator_begin_job_timeout_seconds <= 0:
        raise SystemExit("--coordinator-begin-job-timeout-seconds must be positive")
    if args.coordinator_open_confirm_timeout_seconds <= 0:
        raise SystemExit(
            "--coordinator-open-confirm-timeout-seconds must be positive"
        )
    if args.prc_fault_mode and (not args.prc_work_spec or not args.wait_open_accepted or not args.save_receipts):
        raise SystemExit("--prc-fault-mode requires PRC work, accepted opening, and receipt capture")
    if args.prc_response_loss and (not args.prc_work_spec or not args.wait_open_accepted or not args.save_receipts
                                   or args.prc_fault_mode):
        raise SystemExit("--prc-response-loss requires PRC work, accepted opening and receipt capture, and no fault mode")
    probes = bool(args.prc_replay_intent) + bool(args.prc_forged_intent) + bool(args.prc_out_of_scope_intent)
    if probes > 1:
        raise SystemExit("choose one of --prc-replay-intent, --prc-forged-intent and --prc-out-of-scope-intent")
    if probes and (not args.prc_probe_journal or not args.wait_open_accepted or not args.close_job
                   or args.prc_fault_mode or args.prc_response_loss):
        raise SystemExit("a refusal probe requires --prc-probe-journal, accepted opening and --close-job, "
                         "and no fault or response-loss mode")
    if args.prc_replay_intent and args.prc_work_spec:
        raise SystemExit("--prc-replay-intent offers an earlier operation and takes no work spec")
    if (args.prc_forged_intent or args.prc_out_of_scope_intent) and not args.prc_work_spec:
        raise SystemExit("--prc-forged-intent and --prc-out-of-scope-intent require --prc-work-spec")
    if args.prc_probe_journal and not probes:
        raise SystemExit("--prc-probe-journal requires a refusal probe")
    if args.prc_response_loss_reconnect and not args.prc_response_loss:
        raise SystemExit("--prc-response-loss-reconnect requires --prc-response-loss")
    if args.prc_response_loss_give_up_timeout_seconds <= 0:
        raise SystemExit("--prc-response-loss-give-up-timeout-seconds must be positive")
    manifest = _read_json(args.manifest)
    opening_package = _read_json(args.opening_package)
    authorization = _read_json(args.opening_authorization)
    init_notice = _read_json(args.init_deposit_notice)
    run = manifest["run"]
    deal_id = _hex32(run["deal_id_hex"], "deal_id")
    channel_address = _hex32(init_notice["channel_address"], "channel_address")
    channel_instance_hex = _required_channel_instance_hex(manifest)
    channel_decryption_key = _channel_decryption_key(
        args.client_private_state,
        run_id=str(run["run_id"]),
        deal_id=deal_id,
        channel_address=channel_address,
        channel_instance_hex=channel_instance_hex,
    )
    if args.wait_open_accepted and not args.provider_endpoint:
        raise SystemExit("--wait-open-accepted requires --provider-endpoint")
    if args.open_accepted_out and not args.wait_open_accepted:
        raise SystemExit("--open-accepted-out requires --wait-open-accepted")

    comms_private_key = _private_key_hex(args.comms_private_key)
    comms_public_key = private_key_to_public_key_hex(comms_private_key)
    if comms_public_key != args.expected_client_comms_pubkey:
        raise ValueError(
            "client communications key does not match configured expected key"
        )
    client_auth_private_key = (
        comms_private_key
        if args.client_auth_private_key == "same"
        else _private_key_hex(args.client_auth_private_key)
    )
    client_auth_pubkey = private_key_to_public_key_hex(client_auth_private_key)
    opening_request = parse_opening_request_v1(
        bytes.fromhex(str(opening_package["opening_request_hex"]))
    )
    if opening_request.client_authorization_public_key.hex() != client_auth_pubkey:
        raise ValueError("client auth key does not match OpeningRequestV1")
    auth_context = build_authorization_context(
        opening_package,
        authorization,
        init_notice,
        expected_run_id=str(run["run_id"]),
        expected_deal_id=deal_id,
        expected_cell_comms_pubkey=args.expected_cell_comms_pubkey,
        expected_client_comms_pubkey=args.expected_client_comms_pubkey,
        coordinator_certificate_pem=str(
            opening_package["coordinator_tls_cert_pem"]
        ),
    )
    requested_auth_scopes = [SCOPE_JOB_BEGIN, SCOPE_JOB_OPEN]
    if args.resume or (args.wait_open_accepted and args.heartbeat_seconds > 0):
        requested_auth_scopes.append(SCOPE_STATE_READ)
    if args.prc_work_spec or args.prc_replay_intent:
        requested_auth_scopes.append(SCOPE_WORK_SUBMIT)
    if args.close_job:
        requested_auth_scopes.append(SCOPE_JOB_CLOSE)
    if args.prc_fault_mode or args.prc_response_loss:
        from runtime.client.prc_fault_capture import fault_scopes
        requested_auth_scopes = fault_scopes(requested_auth_scopes)
    response_loss = None
    if args.prc_response_loss:
        from runtime.client.prc_response_loss import create_journal
        response_loss = {'journal': create_journal(args.prc_response_loss),
                         'give_up_timeout_seconds': args.prc_response_loss_give_up_timeout_seconds}
    probe_journal = None
    if args.prc_probe_journal:
        from runtime.client.prc_refused_dispatch import create_journal as create_probe_journal
        probe_journal = create_probe_journal(args.prc_probe_journal)

    prc_agreement = _load_prc_agreement(args, bytes.fromhex(deal_id), bytes.fromhex(client_auth_pubkey))
    private_state = _read_json(args.client_private_state)
    _check_prc_opening_terms(manifest, private_state, authorization, args,
                             prc_agreement, bytes.fromhex(deal_id), bytes.fromhex(client_auth_pubkey))
    client_sk = SigningKey.from_string(
        bytes.fromhex(client_auth_private_key), curve=NIST256p
    )
    ctx = build_tls_context(cafile=args.cafile, verify=not args.no_verify_tls)
    with contextlib.ExitStack() as session_resources, CoordinatorConnection(
        args.host,
        args.port,
        ctx,
        request_timeout_seconds=args.coordinator_request_timeout_seconds,
    ) as conn:
        session_store = None
        if args.customer_state_dir:
            from runtime.client.customer.store import CustomerStore
            session_store = session_resources.enter_context(CustomerStore(args.customer_state_dir))
            canonical_id = session_store.canonical_lease_id(deal_id)
            if not session_store.db.execute("SELECT 1 FROM leases WHERE lease_id=?", (canonical_id,)).fetchone():
                session_store.create_lease(deal_id, str(run["run_id"]))
            session_resources.enter_context(session_store.lease_lock(deal_id))
        try:
            auth_result = conn.authenticate(
                auth_context, client_auth_private_key,
                requested_scopes=tuple(requested_auth_scopes))
        except (PermissionError, ConnectionError, RuntimeError):
            if session_store is not None:
                with session_store.db:
                    session_store.db.execute("UPDATE leases SET state=? WHERE lease_id=?",
                        ("blocked: session_unavailable", session_store.canonical_lease_id(deal_id)))
            raise
        if response_loss is not None and args.prc_response_loss_reconnect:
            extra_connections = []

            def open_connection():
                fresh = CoordinatorConnection(args.host, args.port, ctx,
                                              request_timeout_seconds=args.coordinator_request_timeout_seconds)
                fresh.connect()
                extra_connections.append(fresh)
                session_resources.callback(fresh.close)
                fresh.authenticate(auth_context, client_auth_private_key,
                                   requested_scopes=tuple(requested_auth_scopes))
                if hasattr(conn, 'connection'):
                    conn.connection = fresh
                    return conn
                return fresh
            response_loss['open_connection'] = open_connection
        pub_resp = conn.request({"command": "get_pubkey"})
        if not pub_resp.get("ok"):
            raise RuntimeError(f"get_pubkey failed: {pub_resp.get('error')}")
        jetson_pubkey = bytes.fromhex(pub_resp["pubkey"])

        if prc_agreement is not None:
            _require_opening_receipt_key(opening_package, jetson_pubkey)

        if session_store is not None:
            from runtime.client.customer.session import JournalledConnection
            from runtime.client.customer.open_check import repeat_open_check
            conn = JournalledConnection(conn, session_store, deal_id, resume=args.resume,
                open_check=lambda: repeat_open_check(session_store, deal_id,
                    validate=lambda value: _validate_open_confirmation(value,
                        path="repeated chain OPEN check", run_id=run["run_id"], deal_id=deal_id,
                        receipt0_ready=_read_json(args.out))),
                wait_seconds=args.coordinator_request_timeout_seconds)
            if args.resume:
                conn.recover()

        begin_request = {
            "command": "begin_job",
            "message_type": "InitializationRequest",
            "schema_version": "manufacturing_initialization_request/v1",
            "job_id": deal_id,
            "client_pubkey": pubkey_to_hex(client_sk.get_verifying_key()),
            "channel_address": channel_address,
            "channel_instance_hex": channel_instance_hex,
            "channel_decryption_key": channel_decryption_key,
            "lease_terms": _lease_terms(manifest, private_state),
        }
        if prc_agreement is not None:
            begin_request["prc_signed_agreement"] = prc_agreement.hex()
        begin_resp = conn.request(
            begin_request,
            timeout_seconds=args.coordinator_begin_job_timeout_seconds,
        )
        if not begin_resp.get("ok"):
            raise RuntimeError(f"begin_job failed: {begin_resp.get('error')}")
        initialization = begin_resp.get("initialization")
        if not isinstance(initialization, dict):
            raise RuntimeError("Initialization Request was not acknowledged by the Cell")
        if initialization.get("status") != "CHANNEL_KEY_IMPORTED":
            raise RuntimeError("Cell did not confirm Channel key import")
        if _hex32(
            initialization.get("channel_address"),
            "initialization.channel_address",
        ) != channel_address:
            raise RuntimeError("Cell initialized a different Channel")
        expected_instance_sha256 = hashlib.sha256(
            bytes.fromhex(channel_instance_hex)
        ).hexdigest()
        if initialization.get("channel_instance_sha256") != expected_instance_sha256:
            raise RuntimeError("Cell returned a different Channel instance binding")
        if "channel_decryption_key" in initialization:
            raise RuntimeError("Cell response disclosed forbidden Channel key material")

        receipt0 = Receipt.from_hex(begin_resp["receipt"])
        if prc_agreement is not None:
            _verify_prc_opening_receipt(receipt0, prc_agreement,
                job_id=bytes.fromhex(deal_id), customer_xy=bytes.fromhex(client_auth_pubkey),
                policy_fingerprint=bytes.fromhex(args.prc_policy_fingerprint),
                expected_scope_mask=args.prc_scope_mask, receipt_issuer_xy=jetson_pubkey)
        else:
            _verify_receipt0(receipt0, deal_id=bytes.fromhex(deal_id),
                             client_pubkey=bytes.fromhex(client_auth_pubkey), jetson_pubkey=jetson_pubkey)

        if args.leave_receipt0_unconfirmed:
            if args.receipt_out:
                receipt_path = Path(args.receipt_out)
                receipt_path.parent.mkdir(parents=True, exist_ok=True)
                receipt_path.write_text(receipt0.to_hex() + "\n", encoding="utf-8")
            print("RECEIPT0_LEFT_UNCONFIRMED")
            return 0

        cosig = _low_s_cosign(receipt0, client_auth_private_key)
        confirm_payload = {"command": "confirm_state", "client_cosig": cosig.hex()}
        if args.resume and hasattr(conn, "stored_payload"):
            confirm_payload = conn.stored_payload("confirm_state") or confirm_payload
            cosig = bytes.fromhex(confirm_payload["client_cosig"])
        confirm_resp = conn.request(confirm_payload)
        if not confirm_resp.get("ok"):
            raise RuntimeError(f"confirm_state failed: {confirm_resp.get('error')}")
        receipt0.client_cosig = cosig

        receipt0_ready = _write_receipt0_record(
            args=args,
            run=run,
            deal_id=deal_id,
            comms_private_key=comms_private_key,
            client_auth_pubkey=client_auth_pubkey,
            receipt0=receipt0,
            init_notice=init_notice,
        )

        accepted_notice = None
        if args.wait_open_accepted:
            from runtime.client.customer.https import ProviderClient
            provider = ProviderClient(_read_json(args.provider_endpoint),
                args.expected_cell_comms_pubkey, comms_private_key)
            if session_store is not None:
                session_store.record_endpoint(provider.endpoint, args.expected_cell_comms_pubkey, lease_id=deal_id)
            accepted_notice = _wait_for_open_accepted(
                provider_client=provider,
                run_id=run["run_id"],
                deal_id=deal_id,
                receipt0_ready=receipt0_ready,
                conn=conn,
                receipt0=receipt0,
                jetson_pubkey=jetson_pubkey,
                expected_cell_comms_pubkey=args.expected_cell_comms_pubkey,
                poll_seconds=args.poll_seconds,
                max_polls=args.max_polls,
                heartbeat_seconds=args.heartbeat_seconds,
            )
            if args.open_accepted_out:
                _write_json(accepted_notice, args.open_accepted_out)
            elif args.customer_actor_config and session_store is not None:
                notice_path = session_store.root / 'leases' / session_store.canonical_lease_id(deal_id) / 'OpenAcceptedNotice.json'
                _write_json(accepted_notice, str(notice_path))
                args.open_accepted_out = str(notice_path)
            if args.customer_actor_config and session_store is not None:
                _perform_customer_open_check(session_store, args, run, deal_id)

        post_open_work_requested = (
            args.prc_work_spec
            or args.prc_replay_intent
            or args.close_job
            or args.save_receipts
        )
        if args.open_confirmed_file or post_open_work_requested:
            if accepted_notice is None:
                raise SystemExit("open confirmation requires --wait-open-accepted")
            if not args.open_confirmed_file:
                raise SystemExit(
                    "work/close/save requires --open-confirmed-file so motion waits for a local OPEN check"
                )
            _wait_for_open_confirmation(
                args.open_confirmed_file,
                timeout_seconds=args.open_confirm_timeout_seconds,
                poll_seconds=min(args.poll_seconds, 2.0),
                run_id=run["run_id"],
                deal_id=deal_id,
                receipt0_ready=receipt0_ready,
                conn=conn,
                receipt0=receipt0,
                jetson_pubkey=jetson_pubkey,
                heartbeat_seconds=args.heartbeat_seconds,
                coordinator_confirm_timeout_seconds=(
                    args.coordinator_open_confirm_timeout_seconds
                ),
            )
        if post_open_work_requested:
            measurement_log = (
                EventLog(
                    args.event_log,
                    "client",
                    run_id=run["run_id"],
                    lease_id=receipt0_ready.get("channel_address"),
                    channel_address=receipt0_ready.get("channel_address"),
                )
                if args.event_log
                else None
            )
            client = DurableManufacturingClient(
                conn,
                client_sk=client_sk,
                measurement_log=measurement_log,
            )
            client.resume_from_receipt0(
                receipt0,
                jetson_pubkey=jetson_pubkey,
                job_id=bytes.fromhex(deal_id),
            )
            prc_aborted = False
            if args.prc_work_spec:
                if prc_agreement is None:
                    raise ValueError("PRC work requires its bound agreement")
                from runtime.client.prc_work import run_prc_work
                if args.resume:
                    if args.prc_fault_mode or args.prc_response_loss or args.prc_forged_intent or args.prc_out_of_scope_intent:
                        raise RuntimeError("blocked: lab_fault_resume_unavailable")
                    run_prc_work = _resume_prc_work
                recorder = None
                if args.prc_fault_mode:
                    from runtime.client.prc_fault_capture import PrcFaultRecorder
                    recorder = PrcFaultRecorder(conn, Path(_read_json(args.prc_work_spec)['output']))
                    client._conn = recorder
                prc_aborted = bool(run_prc_work(client, spec_path=args.prc_work_spec,
                             signed_agreement=prc_agreement,
                             customer_private_key_hex=client_auth_private_key,
                             fault_mode=args.prc_fault_mode, fault_recorder=recorder,
                             response_loss=response_loss,
                             forged_probe_journal=probe_journal if args.prc_forged_intent else None,
                             out_of_scope_probe_journal=probe_journal if args.prc_out_of_scope_intent else None,
                             **({'leave_operation_pending': args.leave_prc_operation_pending,
                                 'stop_after_first_operation': args.stop_after_first_prc_operation}
                                if not args.resume else {})))
            if args.prc_replay_intent:
                if prc_agreement is None:
                    raise ValueError("the replay probe requires the bound PRC agreement")
                from runtime.client.prc_refused_dispatch import replay_old_intent
                replay_old_intent(client, probe_journal, Path(args.prc_replay_intent))
            if args.close_job and not prc_aborted:
                client.close_job()
            if args.save_receipts:
                client.save_capture(args.save_receipts)
                _augment_live_receipt_capture(
                    args=args,
                    run=run,
                    deal_id=deal_id,
                    receipt0_ready=receipt0_ready,
                    accepted_notice=accepted_notice,
                )

        if session_store is not None:
            canonical = session_store.canonical_lease_id(deal_id)
            state = ('session_closed' if args.close_job or (post_open_work_requested and prc_aborted)
                     else 'session_active')
            with session_store.db:
                session_store.db.execute('UPDATE leases SET state=?,updated_at=CURRENT_TIMESTAMP WHERE lease_id=?',
                                         (state, canonical))
                for value, kind in ((args.out, 'receipt0'), (args.open_accepted_out, 'open_notice'),
                                    (args.open_confirmed_file, 'open_confirmation'),
                                    (args.save_receipts, 'session_receipts')):
                    if value and Path(value).is_file():
                        session_store.db.execute('INSERT OR REPLACE INTO artifacts VALUES(?,?,?,?)',
                            (canonical, str(Path(value).resolve()), _file_sha256(Path(value)), kind))

    print("CLIENT_LIVE_JOB_SESSION_DONE")
    print(f"RUN_ID={run['run_id']}")
    print(f"DEAL_ID={deal_id}")
    print(f"COORDINATOR_AUTH_CONTEXT_HASH={auth_context.context_hash}")
    print(
        "COORDINATOR_AUTH_SCOPES="
        + ",".join(str(scope) for scope in auth_result["granted_scopes"])
    )
    print(f"RECEIPT0_READY_MESSAGE={args.out}")
    if args.wait_open_accepted:
        print(f"OPEN_ACCEPTED_NOTICE={args.open_accepted_out or '<verified>'}")
    return 0


def _augment_live_receipt_capture(
    *,
    args: argparse.Namespace,
    run: dict,
    deal_id: str,
    receipt0_ready: dict,
    accepted_notice: dict | None,
) -> None:
    """Join live_receipts.json to the distributed-open evidence artifacts."""
    capture_path = Path(args.save_receipts)
    capture = _read_json(str(capture_path))

    opening_package_path = _resolve_opening_package_path(args)
    opening_package = _read_json(str(opening_package_path))
    opening_authorization = _read_json(args.opening_authorization)
    init_notice = _read_json(args.init_deposit_notice)
    receipt0_path = Path(args.out)
    receipt0_ready_artifact = _read_json(str(receipt0_path))

    joins = {
        "opening_package": _json_join(
            opening_package_path,
            opening_package,
            (
                "schema_version",
                "message_type",
                "run_id",
                "deal_id",
                "sender_pubkey",
                "signature",
                "registered_cell_leaf",
                "cell_commitment",
                "device_binding_commitment",
                "registry_root",
                "availability_epoch_snapshot",
                "session_receipt_key_hash",
                "opening_request_hash",
                "platform_evidence_hash",
                "cell_commitment_statement_hash",
                "commitment_epoch",
                "chain_context",
                "registry_address",
                "admission_profile_commitment",
            ),
        ),
        "opening_authorization": _json_join(
            Path(args.opening_authorization),
            opening_authorization,
            (
                "schema_version",
                "message_type",
                "run_id",
                "deal_id",
                "sender_pubkey",
                "signature",
                "opening_authorization_digest",
                "opening_authorization_commitment",
                "deal_terms_commitment",
            ),
        ),
        "init_deposit_notice": _json_join(
            Path(args.init_deposit_notice),
            init_notice,
            (
                "schema_version",
                "message_type",
                "run_id",
                "deal_id",
                "sender_pubkey",
                "signature",
                "channel_address",
                "deal_terms_commitment",
                "tx_hash",
            ),
        ),
        "receipt0_ready": _json_join(
            receipt0_path,
            receipt0_ready_artifact,
            (
                "schema_version",
                "message_type",
                "run_id",
                "deal_id",
                "sender_pubkey",
                "signature",
                "channel_address",
                "job_id",
                "receipt_0_hash",
            ),
        ),
    }
    if args.open_accepted_out:
        open_accepted_path = Path(args.open_accepted_out)
        if open_accepted_path.exists():
            joins["open_accepted_notice"] = _json_join(
                open_accepted_path,
                _read_json(str(open_accepted_path)),
                (
                    "schema_version",
                    "message_type",
                    "run_id",
                    "deal_id",
                    "sender_pubkey",
                    "signature",
                    "channel_address",
                    "receipt_0_hash",
                    "tx_hash",
                ),
            )
    if args.open_confirmed_file:
        open_confirmed_path = Path(args.open_confirmed_file)
        if open_confirmed_path.exists():
            joins["open_confirmed"] = _json_join(
                open_confirmed_path,
                _read_json(str(open_confirmed_path)),
                (
                    "status",
                    "run_id",
                    "deal_id",
                    "channel_address",
                    "latest_receipt_hash",
                    "open_tx_hash",
                    "tx_hash",
                ),
            )

    attested_session_key = _attested_session_key_join(capture, opening_package)
    receipt0_hash = _capture_receipt_hash(capture, sequence=0)
    channel_address = _hex32(init_notice.get("channel_address"), "InitDepositNotice.channel_address")
    checks = {
        "opening_package_run_id_matches": opening_package.get("run_id") == run["run_id"],
        "opening_authorization_run_id_matches": opening_authorization.get("run_id") == run["run_id"],
        "init_deposit_notice_run_id_matches": init_notice.get("run_id") == run["run_id"],
        "receipt0_ready_run_id_matches": receipt0_ready.get("run_id") == run["run_id"],
        "job_id_matches_deal_id": _hex32(capture.get("job_id"), "capture.job_id") == deal_id,
        "opening_package_deal_id_matches": _hex32(opening_package.get("deal_id"), "OpeningPackage.deal_id") == deal_id,
        "opening_authorization_deal_id_matches": _hex32(
            opening_authorization.get("deal_id"), "OpeningAuthorization.deal_id"
        ) == deal_id,
        "init_deposit_notice_deal_id_matches": _hex32(
            init_notice.get("deal_id"), "InitDepositNotice.deal_id"
        ) == deal_id,
        "receipt0_ready_deal_id_matches": _hex32(
            receipt0_ready.get("deal_id"), "Receipt0Ready.deal_id"
        ) == deal_id,
        "client_pubkey_matches_opening_request": _normalize_hex(
            capture.get("client_pubkey_hex"), "capture.client_pubkey_hex"
        )
        == parse_opening_request_v1(
            bytes.fromhex(_normalize_hex(
                opening_package.get("opening_request_hex"),
                "OpeningPackage.opening_request_hex",
            ))
        ).client_authorization_public_key.hex(),
        "receipt0_hash_matches_receipt0_ready": receipt0_hash
        == _hex32(receipt0_ready.get("receipt_0_hash"), "Receipt0Ready.receipt_0_hash"),
        "channel_matches_init_and_receipt0_ready": channel_address
        == _hex32(receipt0_ready.get("channel_address"), "Receipt0Ready.channel_address"),
        "session_receipt_key_hash_matches_opening_package": attested_session_key[
            "computed_session_receipt_key_hash"
        ]
        == _hex32(
            opening_package.get("session_receipt_key_hash"),
            "OpeningPackage.session_receipt_key_hash",
        ),
        "attestation_receipt_key_matches_capture": attested_session_key[
            "attestation_receipt_key_matches_capture"
        ],
        "platform_evidence_hash_matches_hex": attested_session_key[
            "platform_evidence_hash_matches_hex"
        ],
    }
    if accepted_notice is not None:
        checks["open_accepted_notice_run_id_matches"] = accepted_notice.get("run_id") == run["run_id"]
        checks["open_accepted_notice_deal_id_matches"] = _hex32(
            accepted_notice.get("deal_id"), "OpenAcceptedNotice.deal_id"
        ) == deal_id
        checks["open_accepted_notice_channel_matches"] = _hex32(
            accepted_notice.get("channel_address"), "OpenAcceptedNotice.channel_address"
        ) == channel_address

    capture["artifact_provenance"] = {
        "schema_version": "live_receipt_artifact_provenance_v0",
        "run_id": run["run_id"],
        "deal_id": deal_id,
        "channel_address": channel_address,
        "joins": joins,
        "attested_session_key": attested_session_key,
        "checks": checks,
    }
    failures = [name for name, passed in checks.items() if passed is False]
    if failures:
        raise RuntimeError(
            "live receipt artifact provenance failed: " + ", ".join(sorted(failures))
        )
    _write_pretty_json(capture, capture_path)


def _resolve_opening_package_path(args: argparse.Namespace) -> Path:
    if args.opening_package:
        path = Path(args.opening_package)
        if not path.exists():
            raise RuntimeError(f"OpeningPackage path does not exist: {path}")
        return path
    for sibling in (
        Path(args.opening_authorization).with_name("OpeningPackage.json"),
        Path(args.init_deposit_notice).with_name("OpeningPackage.json"),
        Path(args.manifest).with_name("OpeningPackage.json"),
    ):
        if sibling.exists():
            return sibling
    raise RuntimeError(
        "--opening-package is required when --save-receipts is used and "
        "OpeningPackage.json cannot be inferred from sibling artifact paths"
    )


def _json_join(path: Path, data: dict, fields: tuple[str, ...]) -> dict:
    join = {
        "path": str(path.resolve()),
        "sha256": _file_sha256(path),
    }
    for field in fields:
        if field in data:
            join[field] = data[field]
    return join


def _require_opening_receipt_key(opening_package: dict, coordinator_key: bytes) -> bytes:
    """Compare get_pubkey to the already authenticated opening evidence before begin."""
    evidence = PlatformAttestationEvidence.from_hex(
        str(opening_package["platform_attestation_evidence_hex"])
    )
    if type(coordinator_key) is not bytes or coordinator_key != evidence.receipt_public_key:
        raise ValueError("coordinator receipt key differs from verified opening evidence")
    return evidence.receipt_public_key


def _verify_prc_opening_receipt(receipt: Receipt, signed_agreement: bytes, *, job_id: bytes,
                                customer_xy: bytes, policy_fingerprint: bytes,
                                expected_scope_mask: int, receipt_issuer_xy: bytes) -> None:
    from protocol.prc.lease import verify_receipt0_for_prc
    verify_receipt0_for_prc(receipt.to_bytes(), signed_agreement[:152], signed_agreement[152:],
                            job_id=job_id, customer_xy=customer_xy, policy_fingerprint=policy_fingerprint,
                            expected_scope_mask=expected_scope_mask, receipt_issuer_xy=receipt_issuer_xy)


def _attested_session_key_join(capture: dict, opening_package: dict) -> dict:
    jetson_pubkey = bytes.fromhex(
        _normalize_hex(capture.get("jetson_pubkey_hex"), "capture.jetson_pubkey_hex")
    )
    if len(jetson_pubkey) != 64:
        raise RuntimeError("capture.jetson_pubkey_hex must be raw x||y P-256 bytes")
    evidence_hex = _normalize_hex(
        opening_package.get("platform_attestation_evidence_hex"),
        "OpeningPackage.platform_attestation_evidence_hex",
    )
    evidence = bytes.fromhex(evidence_hex)
    evidence_hash = hashlib.sha256(evidence).hexdigest()
    expected_hash = _normalize_hex(
        opening_package.get("platform_evidence_hash"),
        "OpeningPackage.platform_evidence_hash",
    )
    attested_pubkey = PlatformAttestationEvidence.from_bytes(evidence).receipt_public_key
    return {
        "jetson_pubkey_hex": jetson_pubkey.hex(),
        "jetson_pubkey_x": jetson_pubkey[:32].hex(),
        "jetson_pubkey_y": jetson_pubkey[32:].hex(),
        "computed_session_receipt_key_hash": field32(
            bytes32_to_field(sha256(jetson_pubkey))
        ).hex(),
        "opening_package_session_receipt_key_hash": _hex32(
            opening_package.get("session_receipt_key_hash"),
            "OpeningPackage.session_receipt_key_hash",
        ),
        "platform_evidence_hash": expected_hash,
        "computed_platform_evidence_hash": evidence_hash,
        "attestation_receipt_key_matches_capture": attested_pubkey == jetson_pubkey,
        "platform_evidence_hash_matches_hex": evidence_hash == expected_hash,
    }


def _capture_receipt_hash(capture: dict, *, sequence: int) -> str:
    for item in capture.get("receipts", []):
        if item.get("sequence") == sequence:
            receipt = Receipt.from_hex(
                _normalize_hex(item.get("receipt_hex"), f"capture.receipts[{sequence}].receipt_hex")
            )
            if sequence == 0:
                return receipt0_hash_hex(receipt.to_hex())
            return receipt_full_hash(receipt).hex()
    raise RuntimeError(f"capture is missing receipt sequence {sequence}")


def _normalize_hex(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise RuntimeError(f"{label} must be a hex string")
    text = value[2:] if value.startswith("0x") else value
    try:
        bytes.fromhex(text)
    except ValueError as exc:
        raise RuntimeError(f"{label} must be hex") from exc
    return text.lower()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_pretty_json(data: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_receipt0_record(
    *,
    args: argparse.Namespace,
    run: dict,
    deal_id: str,
    comms_private_key: str,
    client_auth_pubkey: str,
    receipt0: Receipt,
    init_notice: dict,
) -> dict:
    receipt_hex = receipt0.to_hex()
    message = make_receipt0_ready(
        run_id=run["run_id"],
        deal_id=deal_id,
        comms_private_key_hex=comms_private_key,
        channel_address=_hex32(init_notice["channel_address"], "channel_address"),
        job_id=deal_id,
        client_authorization_pubkey=client_auth_pubkey,
        receipt_0_hex=receipt_hex,
    )

    _write_json(message, args.out)
    if args.receipt_out:
        receipt_path = Path(args.receipt_out)
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(receipt_hex + "\n", encoding="utf-8")

    print("RECEIPT0_READY")
    print(f"RUN_ID={run['run_id']}")
    print(f"DEAL_ID={deal_id}")
    print(f"CHANNEL_ADDRESS={message['channel_address']}")
    print(f"RECEIPT_0_HASH={message['receipt_0_hash']}")
    print(f"CLIENT_AUTHORIZATION_PUBKEY={client_auth_pubkey}")
    print(f"RECEIPT0_READY_MESSAGE={args.out}")
    if args.receipt_out:
        print(f"RECEIPT_0_HEX={args.receipt_out}")
    return message


def _wait_for_open_accepted(
    *,
    provider_client,
    run_id: str,
    deal_id: str,
    receipt0_ready: dict,
    conn: CoordinatorConnection,
    receipt0: Receipt,
    jetson_pubkey: bytes,
    expected_cell_comms_pubkey: str | None,
    poll_seconds: float,
    max_polls: int,
    heartbeat_seconds: float,
) -> dict:
    polls = 0
    last_error = ""
    while True:
        response = provider_client.get_lease(deal_id)
        for message in response.get("messages", []):
            if not isinstance(message, dict):
                continue
            try:
                verify_open_accepted_notice(
                    receipt0_ready,
                    message,
                    expected_run_id=run_id,
                    expected_deal_id=deal_id,
                    expected_sender_pubkey=expected_cell_comms_pubkey,
                )
            except Exception as exc:
                last_error = str(exc)
                continue
            if hasattr(conn, "store"):
                from protocol.setup.messages import message_hash_hex
                encoded = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
                with conn.store.db:
                    conn.store.db.execute("INSERT OR IGNORE INTO provider_messages VALUES(?,?,?,?)",
                        (message_hash_hex(message), conn.store.canonical_lease_id(deal_id), "OpenAcceptedNotice", encoded))
            print("OPEN_ACCEPTED_NOTICE_VERIFIED")
            return message

        polls += 1
        if max_polls and polls >= max_polls:
            suffix = f"; last verification error: {last_error}" if last_error else ""
            raise TimeoutError(f"OpenAcceptedNotice not found after {polls} polls{suffix}")
        time.sleep(poll_seconds)


def _heartbeat_live_session(
    conn: CoordinatorConnection,
    *,
    deal_id: str,
    receipt0: Receipt,
    jetson_pubkey: bytes,
) -> None:
    resp = conn.request({"command": "get_local_state"})
    if not resp.get("ok"):
        raise ConnectionError(f"coordinator heartbeat failed: {resp.get('error')}")
    if resp.get("state") != "JOB_ACTIVE":
        raise ConnectionError(
            f"coordinator heartbeat state is {resp.get('state')}, expected JOB_ACTIVE"
        )
    if resp.get("job_id") != deal_id:
        raise ConnectionError(f"coordinator heartbeat job_id mismatch: {resp.get('job_id')}")
    if resp.get("open_confirmed") is not True:
        raise ConnectionError("coordinator heartbeat missing cached OPEN_CONFIRMED")
    receipt = Receipt.from_hex(resp["receipt"])
    if receipt.to_hex() != receipt0.to_hex():
        raise ConnectionError("coordinator heartbeat receipt differs from confirmed receipt 0")
    if receipt.job_id.hex() != deal_id:
        raise ConnectionError("coordinator heartbeat receipt job_id mismatch")
    if not verify_jetson_sig(receipt, jetson_pubkey):
        raise ConnectionError("coordinator heartbeat receipt has invalid Jetson signature")
    print("COORDINATOR_HEARTBEAT=OK")


def _confirm_coordinator_open_onchain(
    conn: CoordinatorConnection,
    *,
    deal_id: str,
    receipt0_ready: dict,
    timeout_seconds: float,
) -> None:
    resp = conn.request(
        {"command": "confirm_open_onchain"},
        timeout_seconds=timeout_seconds,
    )
    if not resp.get("ok"):
        raise ConnectionError(
            f"coordinator confirm_open_onchain failed: {resp.get('error')}"
        )
    if resp.get("state") != "JOB_ACTIVE":
        raise ConnectionError(
            "coordinator confirm_open_onchain state is "
            f"{resp.get('state')}, expected JOB_ACTIVE"
        )
    if resp.get("job_id") != deal_id:
        raise ConnectionError(
            "coordinator confirm_open_onchain job_id mismatch: "
            f"{resp.get('job_id')}"
        )
    confirmation = resp.get("open_confirmation")
    if not isinstance(confirmation, dict):
        raise ConnectionError("coordinator confirm_open_onchain returned no cache")
    if confirmation.get("job_id") != deal_id:
        raise ConnectionError("coordinator OPEN cache job_id mismatch")
    if _hex32(
        confirmation.get("channel_address"),
        "coordinator.open_confirmation.channel_address",
    ) != _hex32(
        receipt0_ready.get("channel_address"),
        "Receipt0Ready.channel_address",
    ):
        raise ConnectionError("coordinator OPEN cache channel mismatch")
    if _hex32(
        confirmation.get("latest_receipt_hash"),
        "coordinator.open_confirmation.latest_receipt_hash",
    ) != _hex32(
        receipt0_ready.get("receipt_0_hash"),
        "Receipt0Ready.receipt_0_hash",
    ):
        raise ConnectionError("coordinator OPEN cache latest receipt mismatch")
    print(
        "COORDINATOR_OPEN_CONFIRMED=OK "
        f"timeout_seconds={timeout_seconds:g}"
    )


def _wait_for_open_confirmation(
    path: str,
    *,
    timeout_seconds: float,
    poll_seconds: float,
    run_id: str,
    deal_id: str,
    receipt0_ready: dict,
    conn: CoordinatorConnection,
    receipt0: Receipt,
    jetson_pubkey: bytes,
    heartbeat_seconds: float,
    coordinator_confirm_timeout_seconds: float,
) -> None:
    deadline = time.monotonic() + timeout_seconds
    open_path = Path(path)
    while True:
        if open_path.exists():
            data = _read_json(str(open_path))
            _validate_open_confirmation(
                data,
                path=path,
                run_id=run_id,
                deal_id=deal_id,
                receipt0_ready=receipt0_ready,
            )
            _confirm_coordinator_open_onchain(
                conn,
                deal_id=deal_id,
                receipt0_ready=receipt0_ready,
                timeout_seconds=coordinator_confirm_timeout_seconds,
            )
            if not getattr(conn, "resume", False):
                _heartbeat_live_session(
                    conn, deal_id=deal_id, receipt0=receipt0, jetson_pubkey=jetson_pubkey)
            print(f"OPEN_CONFIRMATION_GATE=OK path={path}")
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out waiting for local open confirmation: {path}")

        # The coordinator OPEN check is an explicit command after the local
        # OpenConfirmed artifact appears. Do not heartbeat before then.
        time.sleep(poll_seconds)


def _validate_open_confirmation(
    data: dict,
    *,
    path: str,
    run_id: str,
    deal_id: str,
    receipt0_ready: dict,
) -> None:
    if data.get("status") != "OPEN_CONFIRMED":
        raise RuntimeError(f"{path} does not contain status=OPEN_CONFIRMED")
    if data.get("run_id") != run_id:
        raise RuntimeError(f"{path} run_id does not match live session")
    if _hex32(data.get("deal_id"), "OpenConfirmed.deal_id") != deal_id:
        raise RuntimeError(f"{path} deal_id does not match live session")
    if _hex32(data.get("channel_address"), "OpenConfirmed.channel_address") != _hex32(
        receipt0_ready.get("channel_address"), "Receipt0Ready.channel_address"
    ):
        raise RuntimeError(f"{path} channel_address does not match Receipt0Ready")
    if _hex32(data.get("latest_receipt_hash"), "OpenConfirmed.latest_receipt_hash") != _hex32(
        receipt0_ready.get("receipt_0_hash"), "Receipt0Ready.receipt_0_hash"
    ):
        raise RuntimeError(f"{path} latest_receipt_hash does not match Receipt0Ready")


def _read_json(path: str) -> dict:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _optional_hex(value: object, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    text = value.strip().lower().removeprefix("0x")
    if len(text) == 0:
        raise ValueError(f"{name} must be non-empty hex")
    if len(text) % 2 != 0 or any(c not in "0123456789abcdef" for c in text):
        raise ValueError(f"{name} must be even-length hex")
    return text


def _required_channel_instance_hex(manifest: dict) -> str:
    deployed = manifest.get("deployed")
    deployed = deployed if isinstance(deployed, dict) else {}
    raw = deployed.get("channel_instance_hex")
    if not isinstance(raw, str) or not raw.strip():
        raise SystemExit("live direct-open session requires manifest.deployed.channel_instance_hex")
    channel_instance_hex = _optional_hex(raw, "manifest.deployed.channel_instance_hex")
    if channel_instance_hex is None:
        raise SystemExit("live direct-open session requires manifest.deployed.channel_instance_hex")
    return channel_instance_hex


def _lease_terms(manifest: dict, private_state: dict) -> dict:
    terms = {
        "schema_version": "manufacturing_lease_terms/v1",
        "rules_cid": manifest["deal_terms"]["rules_cid"],
        "escrow_amount": manifest["deal_terms"]["escrow_amount"],
        "max_transitions": manifest["deal_terms"]["max_transitions"],
        "client_address": manifest["parties"]["client_address"],
        "token_address": manifest["deployed"]["token_address"],
    }
    if "prc_lease" in private_state:
        terms["prc"] = private_state["prc_lease"]
    return terms


def _check_prc_opening_terms(manifest: dict, private_state: dict, authorization: dict, args, signed: bytes | None, job_id: bytes, customer_xy: bytes) -> None:
    """Require exact customer-owned predeposit terms before Receipt0 co-signing."""
    from protocol.prc.lease import verify
    marker = manifest.get('execution_profile')
    auth_marker = authorization.get('execution_profile')
    auth_signature = authorization.get('execution_profile_signature')
    record = private_state.get('prc_lease')
    if marker is None and record is None and auth_marker is None and auth_signature is None:
        if signed is not None:
            raise ValueError("PRC agreement is not bound to the opening terms")
        return
    if (marker != 'prc_lease_v1' or auth_marker != marker or not isinstance(auth_signature, str)
            or not isinstance(record, dict) or signed is None):
        raise ValueError("signed PRC opening profile, private terms and agreement are all required")
    terms = bytes.fromhex(_hex32(authorization.get('deal_terms_commitment'), 'deal_terms_commitment'))
    verify(b'PRC-LEASE-PROFILE-V1\0' + job_id + terms, bytes.fromhex(auth_signature), customer_xy)
    expected_fields = {'schema_version', 'signed_agreement_hex', 'policy_fingerprint_hex',
                       'scope_mask', 'original_rules_cid', 'rules_cid'}
    if (set(record) != expected_fields or record['schema_version'] != 'prc_lease_terms_v1'
            or record['signed_agreement_hex'] != signed.hex()
            or record['policy_fingerprint_hex'] != getattr(args, 'prc_policy_fingerprint', None)
            or record['scope_mask'] != getattr(args, 'prc_scope_mask', None)):
        raise ValueError("PRC agreement differs from customer-owned opening terms")


def _channel_decryption_key(
    path: str,
    *,
    run_id: str,
    deal_id: str,
    channel_address: str,
    channel_instance_hex: str,
) -> str:
    private_path = Path(path)
    if private_path.stat().st_mode & 0o077:
        raise ValueError("client private state must not be accessible by group or others")
    private_state = _read_json(path)
    if private_state.get("schema_version") != "client_private_state_v1":
        raise ValueError("unexpected client private-state schema")
    if private_state.get("run_id") != run_id:
        raise ValueError("client private-state run_id does not match the live session")
    if _hex32(private_state.get("deal_id"), "client_private_state.deal_id") != deal_id:
        raise ValueError("client private-state deal_id does not match the live session")
    if _hex32(
        private_state.get("channel_address"),
        "client_private_state.channel_address",
    ) != channel_address:
        raise ValueError("client private-state Channel does not match the live session")
    instance_sha256 = hashlib.sha256(bytes.fromhex(channel_instance_hex)).hexdigest()
    if private_state.get("channel_instance_sha256") != instance_sha256:
        raise ValueError("client private-state Channel instance binding does not match")
    key = _hex32(
        private_state.get("channel_decryption_key"),
        "client_private_state.channel_decryption_key",
    )
    if int(key, 16) == 0 or int(key, 16) >= BN254_FIELD_MODULUS:
        raise ValueError("client private-state Channel key is not a nonzero BN254 field element")
    if private_state.get("channel_key_status") != "READY_FOR_INITIALIZATION_REQUEST":
        raise ValueError("client private-state Channel key is not ready for initialization")
    return key


def _write_json(data: dict, path: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
