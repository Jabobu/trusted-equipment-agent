"""Opening a funded lease: PRC agreement, provider API notices, the customer's live
job session (Receipt0) and the customer's OPEN confirmation.

Order (matches the first real v6 lease, 6 November 2026):

    sign_prc_agreement        (customer, local)  signature on the fixed PRC agreement, before authorize
    export_prc_terms          (customer, local)  the six public PRC terms, after authorize
    post_message              (live)             submit signed messages through the customer runtime
    build_init_deposit_notice (customer, local)  signed InitDepositNotice
    require_services          (local)            controller and coordinator services up, current, idle
    start_customer_session    (customer, live)   one TLS session: begin_job -> Receipt0, waits for OPEN
    confirm_open              (customer, live)   reads OPEN on chain, then releases the session
    finish_customer_session   (customer, live)   session confirms OPEN with the TA and closes the job

The provider manager activates the lease in the coordinator, proves and sends
OPEN and signs the OpenAcceptedNotice; the harness only observes those steps
(``observe_provider``).

The live session is one process that outlives the step that starts it. Its
handle is kept for this harness process in ``SESSIONS``; if the harness stops
while it runs, the step that started it is ``uncertain`` and must be resolved
from the session log.
"""
from __future__ import annotations

import json
import os
import shlex
import time
from pathlib import Path
from typing import Sequence

from ..model import RunContext, Step, StepFailed, Tier
from ..runner import artifact
from . import customer_input, keep_public, read_json, run_id

SESSIONS: dict[str, object] = {}  # run id -> Popen of the live session
TOOLS = 'runtime.client.customer lease protocol-tool'


def _hex(x) -> str:
    return str(x).lower().removeprefix('0x')


def _customer_tool(ctx, argv: Sequence[str]) -> dict:
    """Run a customer-owned protocol helper through the customer runtime."""
    if not argv or len(argv) % 2 != 1:
        raise StepFailed('invalid customer protocol helper arguments')
    options = {}
    for i in range(1, len(argv), 2):
        name = argv[i]
        if not name.startswith('--') or name[2:].replace('-', '_') in options:
            raise StepFailed('invalid customer protocol helper option')
        key = name[2:].replace('-', '_')
        options[key] = int(argv[i + 1]) if key in ('scope_mask', 'rules_cid') else str(argv[i + 1])
    actors = ctx.boundary('actors')
    state = ctx.site.get('customer.state_dir', str(actors.customer_root / 'customer'))
    # Arguments can reference secret material, so the transient file stays in
    # a restricted customer-owned work directory rather than the run evidence.
    wd = actors.customer_workdir(run_id(ctx), 'protocol-' + argv[0])
    args_path = wd / 'arguments.json'
    fd = os.open(args_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as output:
            json.dump(options, output, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())
        r = actors.run_customer_python(['-m', 'runtime.client.customer', '--state-dir', state, 'lease',
                                        'protocol-tool', '--tool', argv[0], '--args-json', str(args_path)], timeout=120)
    finally:
        args_path.unlink(missing_ok=True)
    if not r.ok:
        raise StepFailed(f'{argv[0]} failed: {(r.stderr or r.stdout).strip()[-600:]}')
    return json.loads(r.stdout.strip().splitlines()[-1])


# ------------------------------------------------------------- agreement

def sign_prc_agreement(id: str = 'sign_prc_agreement', *, scope_mask: int = 3) -> Step:
    def run(ctx: RunContext):
        wd = ctx.boundary('actors').customer_workdir(run_id(ctx), id)
        out = wd / 'signed-agreement.bin'
        res = _customer_tool(ctx, ['sign-agreement', '--private-state', ctx.get('customer_private_state'),
                                   '--policy-fingerprint', ctx.site.require('controller.policy_fingerprint'),
                                   '--scope-mask', str(scope_mask), '--out', str(out)])
        return {'prc_signed_agreement': str(out), 'prc_signed_agreement_sha256': res['signed_agreement_sha256']}

    return Step(id, Tier.LOCAL, 'actors', f'Customer signs the fixed PRC lease agreement (scope mask {scope_mask})', run,
                needs=('customer_private_state',), provides=('prc_signed_agreement', 'prc_signed_agreement_sha256'),
                describe=lambda ctx: {'uses': f'{TOOLS} sign-agreement (protocol.prc.lease)', 'sends': 'nothing'})


def export_prc_terms(id: str = 'export_prc_terms', *, scope_mask: int = 3) -> Step:
    def run(ctx: RunContext):
        out = ctx.step_dir / 'prc-lease-terms.json'
        out.unlink(missing_ok=True)  # a rerun of this local step starts over
        _customer_tool(ctx, ['export-terms', '--private-state', ctx.get('customer_private_state'),
                             '--agreement', ctx.get('prc_signed_agreement'),
                             '--authorized-manifest', ctx.get('authorized_manifest')['artifact'],
                             '--authorization', ctx.get('opening_authorization')['artifact'],
                             '--policy-fingerprint', ctx.site.require('controller.policy_fingerprint'),
                             '--scope-mask', str(scope_mask), '--rules-cid', str(ctx.get('rules_cid')), '--out', str(out)])
        return {'prc_lease_terms': artifact(out)}

    return Step(id, Tier.LOCAL, 'actors', 'Export the public PRC terms the cell binds into its open proof', run,
                needs=('customer_private_state', 'prc_signed_agreement', 'authorized_manifest', 'opening_authorization',
                       'rules_cid'),
                provides=('prc_lease_terms',), describe=lambda ctx: {'uses': f'{TOOLS} export-terms', 'sends': 'nothing'})


# ------------------------------------------------------- provider API

def post_message(id: str, *, name: str, message_type: str, from_role: str, run_id_from: str | None = None) -> Step:
    """Submit the signed message through the customer runtime."""
    def run(ctx: RunContext):
        message = read_json(ctx.get(name))
        expected_run = ctx.get(run_id_from) if run_id_from else run_id(ctx)
        if (message.get('message_type'), message.get('from_role'), message.get('run_id')) != (message_type, from_role, expected_run):
            raise StepFailed(f'{name} is not a {message_type} from the {from_role} for this run')
        from .customer_runtime import call_customer_api
        response = call_customer_api(ctx, 'post', deal_id=message['deal_id'], run_id=expected_run,
                                     message_path=ctx.get(name)['artifact'])
        return {f'{id}_request_id': response['request_id']}

    return Step(id, Tier.LIVE, 'actors', f'Submit the signed {message_type} through the customer runtime', run,
                needs=(name,) + ((run_id_from,) if run_id_from else ()), provides=(f'{id}_request_id',),
                describe=lambda ctx: {'posts': name, 'message_type': message_type})


def build_init_deposit_notice(id: str = 'build_init_deposit_notice') -> Step:
    def run(ctx: RunContext):
        out = ctx.step_dir / 'InitDepositNotice.json'
        _customer_tool(ctx, ['init-deposit-notice', '--manifest', ctx.get('deposit_manifest')['artifact'],
                             '--private-key-hex', ctx.site.require('customer.comms_private_key'), '--out', str(out)])
        return {'init_deposit_notice': artifact(out)}

    return Step(id, Tier.LOCAL, 'actors', 'Customer signs the InitDepositNotice for the funded channel', run,
                needs=('deposit_manifest',), provides=('init_deposit_notice',),
                describe=lambda ctx: {'uses': f'{TOOLS} init-deposit-notice', 'sends': 'nothing'})


# --------------------------------------------------------- live session

def start_customer_session(id: str = 'start_customer_session', *, scope_mask: int = 3,
                           ready_timeout: float = 2400, fault: str | None = None,
                           withhold_response: bool = False, work: bool = False,
                           stale_probe: bool = False, forged_probe: bool = False,
                           out_of_scope_probe: bool = False, reconnect: bool = False,
                           close_job: bool = True, leave_unconfirmed: bool = False,
                           leave_pending: bool = False, stop_after_first: bool = False) -> Step:
    """Start the customer's live job session and wait for Receipt0.

    One process for the whole lease: authenticate, begin_job (the coordinator
    imports the channel key and the TA signs Receipt0), retain Receipt0,
    wait for the cell's OpenAcceptedNotice and the OPEN_CONFIRMED file, then
    confirm OPEN with the TA and close the job. With ``work`` the session runs
    the customer-accepted operations in the work spec after OPEN
    (``runtime/client/prc_work.py``: dispatch, verify, co-sign each receipt)
    before it closes the job. This step starts a new session. The customer
    runtime's recovery mode is only for a session with retained evidence.
    """
    probe = ('replay' if stale_probe else 'forged' if forged_probe
             else 'out_of_scope' if out_of_scope_probe else None)

    def run(ctx: RunContext):
        actors, s = ctx.boundary('actors'), ctx.site
        wd = actors.customer_workdir(run_id(ctx), id)
        pkg = read_json(ctx.get('opening_package'))
        cafile = wd / 'coordinator-cert.pem'
        cafile.write_text(str(pkg['coordinator_tls_cert_pem']))
        argv = [
                '--manifest', customer_input(ctx, wd, 'deposit_manifest'),
                '--client-private-state', ctx.get('customer_private_state'),
                '--opening-package', ctx.get('opening_package')['artifact'],
                '--opening-authorization', ctx.get('opening_authorization')['artifact'],
                '--init-deposit-notice', ctx.get('init_deposit_notice')['artifact'],
                '--comms-private-key', s.require('customer.comms_private_key'),
                '--client-auth-private-key', ctx.get('customer_private_state'),
                '--expected-client-comms-pubkey', s.require('customer.comms_public_key'),
                '--expected-cell-comms-pubkey', s.require('cell.comms_public_key'),
                '--host', s.require('ros_link.jetson_ipv4'), '--port', str(s.require('jetson.coordinator_tls_port')),
                '--cafile', str(cafile),
                '--prc-signed-agreement', ctx.get('prc_signed_agreement'),
                '--prc-policy-fingerprint', s.require('controller.policy_fingerprint'), '--prc-scope-mask', str(scope_mask),
                '--out', str(wd / 'Receipt0Ready.json'),
                '--coordinator-request-timeout-seconds', '120', '--coordinator-begin-job-timeout-seconds', '2400',
                '--wait-open-accepted', '--poll-seconds', '10', '--max-polls', '720',
                '--open-accepted-out', str(wd / 'OpenAcceptedNotice.json'),
                '--open-confirmed-file', str(wd / 'OPEN_CONFIRMED.json'),
                '--coordinator-open-confirm-timeout-seconds', '1800', '--open-confirm-timeout-seconds', '1800',
                '--save-receipts', str(wd / 'receipts.json')]
        if probe or withhold_response or fault or leave_unconfirmed or leave_pending or stop_after_first:
            argv += ['--lab-only']
        if leave_unconfirmed:
            # The client stops before it signs Receipt0; no OPEN handshake can follow.
            for option in ('--wait-open-accepted', '--poll-seconds', '--max-polls', '--open-accepted-out',
                           '--open-confirmed-file', '--coordinator-open-confirm-timeout-seconds',
                           '--open-confirm-timeout-seconds', '--save-receipts'):
                index = argv.index(option)
                del argv[index:index + (1 if option == '--wait-open-accepted' else 2)]
            argv += ['--leave-receipt0-unconfirmed', '--receipt-out', str(wd / 'receipt0-unconfirmed.hex')]
        if leave_pending:
            argv += ['--leave-prc-operation-pending']
        if stop_after_first:
            argv += ['--stop-after-first-prc-operation']
        if probe == 'replay':
            # Lab refusal probe (E5-3): the old lease's own signed operation, from the
            # customer's earlier PRC work output, offered once in this job; then close.
            argv += ['--prc-replay-intent', str(Path(ctx.get('prc_work_output')) / '00'),
                     '--prc-probe-journal', str(wd / 'probe-journal'), '--close-job']
        elif probe == 'forged':
            # Lab refusal probe: this job's operation A signed with a
            # fresh non-customer key, offered once; then close.
            argv += ['--prc-work-spec', ctx.get('prc_work_spec')['artifact'], '--prc-forged-intent',
                     '--prc-probe-journal', str(wd / 'probe-journal'), '--close-job']
        elif probe == 'out_of_scope':
            # Lab refusal probe: in an A-only lease, run and confirm A, then
            # offer a valid customer-signed intent for B once; then close at seq 1.
            argv += ['--prc-work-spec', ctx.get('prc_work_spec')['artifact'], '--prc-out-of-scope-intent',
                     '--prc-probe-journal', str(wd / 'probe-journal'), '--close-job']
        elif withhold_response:
            # Lab response loss (change requests E4-1, E4-2): one dispatch against the
            # withholding coordinator; after the lab's exact loss the session waits for
            # the customer's GIVE_UP_WAITING decision (written by pending_abort) and then
            # signs the production EVIDENCE_UNAVAILABLE abort, which closes the job.
            argv += ['--prc-work-spec', ctx.get('prc_work_spec')['artifact'],
                     '--prc-response-loss', str(wd / 'response-loss-journal')]
            if reconnect:
                # E6-3: the customer drops the stream after the loss and aborts on a new one.
                argv += ['--prc-response-loss-reconnect']
        elif fault:
            # The session dispatches one operation after OPEN, rejects its evidence and
            # aborts it without earning; the abort closes the job, so no --close-job.
            argv += ['--prc-work-spec', ctx.get('prc_work_spec')['artifact'], '--prc-fault-mode', fault]
        elif work:
            # Accepted work: each operation is dispatched once, its signed report verified
            # by the customer and its receipt co-signed; then the job is closed.
            argv += ['--prc-work-spec', ctx.get('prc_work_spec')['artifact']]
            if close_job:
                argv += ['--close-job']
        elif close_job:
            argv += ['--close-job']
        if ctx.measure:
            argv += ['--event-log', str(wd / 'client-events.jsonl')]
        work_spec = None
        if '--prc-work-spec' in argv:
            index = argv.index('--prc-work-spec')
            work_spec = argv[index + 1]
            del argv[index:index + 2]
        session_args = wd / 'session-args.json'
        fd = os.open(session_args, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as output:
            json.dump(argv, output)
            output.flush()
            os.fsync(output.fileno())
        state = s.get('customer.state_dir', str(actors.customer_root / 'customer'))
        actor_config = wd / 'customer-actor-config.json'
        fd = os.open(actor_config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as output:
            json.dump({'repository': str(actors.repo), 'role_root': str(actors.customer_root),
                'node_url': actors.node_url, 'toolchain': s.require('workstation.toolchain'),
                'l1_url': s.require('chain.l1_url'), 'fee_payment_mode': s.get('chain.fee_payment_mode', 'sponsored'),
                'anchor': s.get('chain.anchor_block'),
                'timeout_seconds': 900, 'customer_account': s.require('customer.account')}, output, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())
        runtime_argv = ['-m', 'runtime.client.customer', '--state-dir', state, 'lease', 'run',
                        '--lease-id', str(ctx.get('deal_id')).lower().removeprefix('0x'), '--run-id', run_id(ctx),
                        '--operation', 'session', '--session-args', str(session_args),
                        '--actor-config', str(actor_config),
                        '--provider-endpoint', s.require('provider.endpoint_file')]
        if work_spec is not None:
            runtime_argv += ['--work', work_spec]
        log = wd / 'session.log'
        proc = actors.start_customer_python(runtime_argv, log)
        SESSIONS[run_id(ctx)] = proc
        ready = wd / ('receipt0-unconfirmed.hex' if leave_unconfirmed else 'Receipt0Ready.json')
        deadline = time.monotonic() + ready_timeout
        while True:
            if ready.exists() and ready.stat().st_size:
                try:
                    receipt0 = ready.read_text().strip() if leave_unconfirmed else json.loads(ready.read_text())
                    break
                except ValueError:
                    pass
            if proc.poll() is not None:
                raise StepFailed(f'live session exited with {proc.returncode} before Receipt0; see {log}',
                                 side_effect=True, observed={'log': str(log)})
            if time.monotonic() > deadline:
                raise StepFailed(f'no Receipt0 after {ready_timeout}s; the session is still running (pid {proc.pid})',
                                 side_effect=True, observed={'log': str(log), 'pid': proc.pid})
            time.sleep(2)
        if leave_unconfirmed:
            try:
                bytes.fromhex(receipt0)
            except ValueError:
                raise StepFailed('unconfirmed Receipt0 is not hex', side_effect=True) from None
            return {'customer_session': {'pid': proc.pid, 'workdir': str(wd), 'log': str(log)},
                    'unconfirmed_receipt': keep_public(ctx, ready), 'abandonment_started_at': time.time()}
        if receipt0.get('message_type') != 'Receipt0Ready' or receipt0.get('run_id') != run_id(ctx):
            raise StepFailed('Receipt0Ready names a different run', side_effect=True)
        lab = ({'withhold_journal': str(wd / 'response-loss-journal')} if withhold_response else
               {'probe_journal': str(wd / 'probe-journal')} if probe else {})
        return {**lab, 'customer_session': {'pid': proc.pid, 'workdir': str(wd), 'log': str(log)},
                'receipt0_ready': keep_public(ctx, ready),
                'receipt0_field_hash': _hex(receipt0['receipt_0_hash']), 'job_id': _hex(receipt0['job_id'])}

    return Step(id, Tier.LIVE, 'actors', 'Customer live session: begin_job in the TA, retain Receipt0 and wait for OPEN', run,
                needs=('deposit_manifest', 'customer_private_state', 'opening_package', 'opening_authorization',
                       'init_deposit_notice', 'prc_signed_agreement')
                      + (('prc_work_spec',) if fault or work or withhold_response or forged_probe or out_of_scope_probe else ())
                      + (('prc_work_output',) if stale_probe else ()),
                provides=(('customer_session', 'unconfirmed_receipt', 'abandonment_started_at') if leave_unconfirmed else
                          ('customer_session', 'receipt0_ready', 'receipt0_field_hash', 'job_id')
                          + (('withhold_journal',) if withhold_response else ('probe_journal',) if probe else ())),
                describe=lambda ctx: {'uses': 'runtime.client.customer.live_session '
                                              + ('--leave-receipt0-unconfirmed' if leave_unconfirmed else
                                                 '--leave-prc-operation-pending' if leave_pending else
                                                 '--stop-after-first-prc-operation' if stop_after_first else
                                                 '--prc-response-loss' + (' --prc-response-loss-reconnect' if reconnect else '')
                                                 if withhold_response else
                                                 '--prc-replay-intent --close-job' if stale_probe else
                                                 '--prc-forged-intent --close-job' if forged_probe else
                                                 '--prc-out-of-scope-intent --close-job' if out_of_scope_probe else
                                                 f'--prc-fault-mode {fault}' if fault else
                                                 ('--prc-work-spec' + (' --close-job' if close_job else '')) if work else
                                                 ('--close-job' if close_job else 'without --close-job')),
                                      'process': 'stays running until finish_customer_session'})


def finish_customer_session(id: str = 'finish_customer_session', *, timeout: float = 1800) -> Step:
    """Wait for the session to exit, then judge its log and receipts."""
    def act(ctx: RunContext):
        session = ctx.get('customer_session')
        proc = SESSIONS.get(run_id(ctx))
        code = None
        if proc is not None:
            try:
                code = proc.wait(timeout=timeout)
            except Exception:  # noqa: BLE001
                raise StepFailed(f'live session still running after {timeout}s (pid {proc.pid})', side_effect=True,
                                 observed=session) from None
        else:
            # Started by an earlier harness process (a resume): wait for its pid, judge from its log.
            deadline = time.monotonic() + timeout
            while _pid_alive(session['pid']):
                if time.monotonic() > deadline:
                    raise StepFailed(f'live session still running after {timeout}s (pid {session["pid"]})',
                                     side_effect=True, observed=session)
                time.sleep(2)
        return {'exit_code': code}

    def check(ctx: RunContext, evidence):
        session, code = ctx.get('customer_session'), evidence['exit_code']
        log = Path(session['log']).read_text(errors='replace')
        if code not in (0, None) or 'CLIENT_LIVE_JOB_SESSION_DONE' not in log:
            raise StepFailed(f'live session exited with {code}; see {session["log"]}', side_effect=True, observed=session)
        wd = Path(session['workdir'])
        receipts = json.loads((wd / 'receipts.json').read_text())
        # The session log stays in the customer's directory; only its hash is recorded.
        out = {'live_receipts': keep_public(ctx, wd / 'receipts.json'), 'session_log': artifact(Path(session['log'])),
               'live_receipt_count': int(receipts['receipt_count'])}
        return out

    return Step(id, Tier.LIVE, 'actors', 'Wait for the customer session to exit and record its receipts', act,
                needs=('customer_session',), provides=('live_receipts', 'session_log', 'live_receipt_count'),
                check=check)


def _pid_alive(pid: int) -> bool:
    """The recorded customer session is still running (not a reused pid)."""
    from ..teardown import is_ours
    return is_ours(pid, 'customer_session')


def resume_customer_session(id: str = 'resume_customer_session') -> Step:
    """Reconnect the same customer journal after the coordinator restart."""
    def run(ctx: RunContext):
        if ctx.get('first_operations_accepted_sequence') != 1:
            raise StepFailed('resume requires exactly one accepted operation')
        previous = ctx.get('customer_session')
        if _wait_session_exit(ctx, 1) not in (0, None):
            raise StepFailed('the first customer session did not exit successfully')
        if 'CLIENT_LIVE_JOB_SESSION_DONE' not in Path(previous['log']).read_text(errors='replace'):
            raise StepFailed('the first customer session did not report successful completion')
        wd = Path(previous['workdir'])
        args = json.loads((wd / 'session-args.json').read_text())
        flag = '--stop-after-first-prc-operation'
        if args.count(flag) != 1 or '--close-job' in args:
            raise StepFailed('the first customer session was not stopped after one operation')
        args.remove(flag)
        args.append('--close-job')
        actors, site = ctx.boundary('actors'), ctx.site
        resume_wd = actors.customer_workdir(run_id(ctx), id)
        args_path = resume_wd / 'session-args.json'
        fd = os.open(args_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as output:
            json.dump(args, output)
            output.flush()
            os.fsync(output.fileno())
        state = site.get('customer.state_dir', str(actors.customer_root / 'customer'))
        argv = ['-m', 'runtime.client.customer', '--state-dir', state, 'lease', 'run',
                '--lease-id', str(ctx.get('deal_id')).lower().removeprefix('0x'), '--run-id', run_id(ctx),
                '--operation', 'session', '--session-args', str(args_path),
                '--actor-config', str(wd / 'customer-actor-config.json'),
                '--provider-endpoint', site.require('provider.endpoint_file'),
                '--work', ctx.get('prc_work_spec')['artifact'], '--resume']
        log = resume_wd / 'session.log'
        proc = actors.start_customer_python(argv, log)
        SESSIONS[run_id(ctx)] = proc
        return {'customer_session': {'pid': proc.pid, 'workdir': str(wd), 'log': str(log)}}

    return Step(id, Tier.LIVE, 'actors', 'Reconnect the customer and run the second operation', run,
                needs=('customer_session', 'first_operations_accepted_sequence', 'coordinator_restarted',
                       'deal_id', 'prc_work_spec'), provides=('customer_session',),
                describe=lambda ctx: {'uses': 'runtime.client.customer lease run --resume'})


# ------------------------------------------------------------- open

def confirm_open(id: str = 'confirm_open', *, notice_timeout: float = 1800) -> Step:
    """Observe the customer's runtime-owned chain check of OPEN and Receipt0."""
    def run(ctx):
        wd = Path(ctx.get('customer_session')['workdir'])
        notice_path, confirmation_path = wd / 'OpenAcceptedNotice.json', wd / 'OPEN_CONFIRMED.json'
        deadline = time.monotonic() + notice_timeout
        while True:
            try:
                notice = json.loads(notice_path.read_text())
                confirmation = json.loads(confirmation_path.read_text())
                break
            except (OSError, ValueError):
                if time.monotonic() >= deadline:
                    raise StepFailed(f'the customer runtime did not record the OPEN check in {notice_timeout}s',
                                     side_effect=False) from None
                time.sleep(min(2, max(0, deadline - time.monotonic())))
        if notice != read_json(ctx.get('open_accepted_notice')):
            raise StepFailed('the customer runtime received a different OpenAcceptedNotice', side_effect=False)
        if (confirmation.get('status') != 'OPEN_CONFIRMED' or
                _hex(confirmation.get('latest_receipt_hash')) != ctx.get('receipt0_field_hash')):
            raise StepFailed('customer OPEN check did not confirm Receipt0', side_effect=False)
        return {'open_confirmed': keep_public(ctx, confirmation_path, 'OPEN_CONFIRMED.json')}

    return Step(id, Tier.LOCAL, 'actors', 'Observe the customer runtime OPEN check', run,
                needs=('customer_session', 'receipt0_field_hash', 'open_accepted_notice'),
                provides=('open_confirmed',))


# --------------------------------------------------------- PRC operations

FAULT_SCENE = {'deviated': 'obstructed', 'incomplete': 'incomplete'}
# What the session's own verifier must have concluded (runtime/client/prc_work.py).
FAULT_EXPECT = {
    'deviated': {'motion_verdict': 'DEVIATED', 'terminal_state': 'COMPLETE', 'partial': False,
                 'status': 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE', 'proposal': True},
    'incomplete': {'motion_verdict': 'UNKNOWN', 'terminal_state': 'ABORTED', 'partial': True,
                   'status': 'AUTHENTICATED_NON_EARNING_PENDING', 'proposal': False},
}
WORK_EXPIRY_SECONDS = 4 * 3600


def build_prc_work_spec(id: str = 'build_prc_work_spec', *, scenario: str, operations=(0,)) -> Step:
    """The customer's work spec for this lease's operations (runtime/client/prc_work.py).

    Fixed inputs come from the site file; the controller sequence window is
    [1, number of operations] because require_services gave the lease a freshly
    started controller; the expiry is on the workstation's monotonic clock, which
    the controller shares."""
    def run(ctx: RunContext):
        import time as _t
        s = ctx.site
        wd = ctx.boundary('actors').customer_workdir(run_id(ctx), id)
        from ..runner import sha256_file
        for key, pin in (('controller.prc_manifest', 'controller.prc_manifest_sha256'),
                         ('controller.lease_policy', 'controller.lease_policy_sha256')):
            if sha256_file(Path(s.require(key))) != s.require(pin):
                raise StepFailed(f'{key} does not match {pin}')
        # Defence in depth: doctor and the services preflight require this pin before funding.
        runtime_pin = s.get('controller.runtime_json_sha256')
        if runtime_pin and sha256_file(Path(s.require('controller.runtime_json'))) != runtime_pin:
            raise StepFailed('controller.runtime_json does not match controller.runtime_json_sha256')
        spec = {'scene': s.require('controller.scene_checkout'), 'manifest': s.require('controller.prc_manifest'),
                'policy': s.require('controller.lease_policy'), 'runtime_json': s.require('controller.runtime_json'),
                'scenario': scenario, 'operations': list(operations),
                'controller_seq_min': 1, 'controller_seq_max': len(operations),
                'max_expiry_ns': _t.monotonic_ns() + WORK_EXPIRY_SECONDS * 10**9,
                'output': str(wd / 'work-evidence')}
        path = wd / 'prc-work-spec.json'
        path.write_text(json.dumps(spec, indent=2, sort_keys=True) + '\n')
        os.chmod(path, 0o600)
        return {'prc_work_spec': artifact(path), 'prc_work_output': spec['output']}

    return Step(id, Tier.LOCAL, 'actors', f'Customer work spec: scene {scenario!r}, operations {list(operations)}', run,
                needs=('controller_service',), provides=('prc_work_spec', 'prc_work_output'))


def _wait_session_exit(ctx, timeout: float) -> int | None:
    session = ctx.get('customer_session')
    proc = SESSIONS.get(run_id(ctx))
    if proc is not None:
        try:
            return proc.wait(timeout=timeout)
        except Exception:  # noqa: BLE001
            raise StepFailed(f'live session still running after {timeout}s (pid {proc.pid})', side_effect=True,
                             observed=session) from None
    deadline = time.monotonic() + timeout
    while _pid_alive(session['pid']):
        if time.monotonic() > deadline:
            raise StepFailed(f'live session still running after {timeout}s', side_effect=True, observed=session)
        time.sleep(2)
    return None


def verify_fault_operation(id: str = 'run_operations', *, fault: str, timeout: float = 1800) -> Step:
    """Operation A ran with the fault scene; the session independently verified the
    controller's signed report as the expected negative evidence. LIVE: this is
    the step during which the controller moves (released by confirm_open)."""
    want = FAULT_EXPECT[fault]

    def act(ctx: RunContext):
        return {'exit_code': _wait_session_exit(ctx, timeout)}

    def check(ctx: RunContext, evidence):
        code = evidence['exit_code']
        out = Path(ctx.get('prc_work_output'))
        ne = out / 'non-earning-evidence'
        try:
            response = json.loads((out / '00' / 'response.json').read_text())
            assessment = json.loads((ne / 'independent-assessment.json').read_text())
        except (OSError, ValueError) as e:
            log = Path(ctx.get('customer_session')['log']).read_text(errors='replace')[-800:]
            raise StepFailed(f'operation evidence missing ({e}); session exit {code}; log tail: {log}',
                             side_effect=True) from None
        result = assessment['result']
        got = {'motion_verdict': result.get('motion_verdict'), 'terminal_state': assessment.get('terminal_state'),
               'partial': assessment.get('partial'), 'status': response.get('status'),
               'proposal': (ne / 'pending-proposal.bin').exists()}
        if result.get('evidence_validation') != 'VALID' or got != want:
            raise StepFailed(f'operation evidence is not the expected {fault} case: {got}', side_effect=True)
        keep = {}
        for name in ('00/intent.bin', '00/binding.cbor', '00/response.json',
                     'non-earning-evidence/independent-assessment.json', 'non-earning-evidence/pending-statement.json'):
            keep[name] = keep_public(ctx, out / name, name.replace('/', '__'))
        return {f'{id}_evidence': keep, f'{id}_accepted_sequence': 0, f'{id}_receipts': [],
                f'{id}_fault': {'fault': fault, **got}}

    return Step(id, Tier.LIVE, 'controller', f'Operation A in the {FAULT_SCENE[fault]!r} scene: signed report verified as '
                                             f'{want["motion_verdict"]} / {want["terminal_state"]} evidence', act,
                needs=('customer_session', 'open_confirmed', 'prc_work_output'),
                provides=(f'{id}_evidence', f'{id}_accepted_sequence', f'{id}_receipts', f'{id}_fault'), check=check)


def verify_pending_abort(id: str = 'pending_abort', *, fault: str) -> Step:
    """The customer rejected the pending report and the TA closed the job with a
    non-earning terminal receipt and a signed abort acknowledgement. The session
    did this on its own before it exited; this step only judges."""
    def act(ctx: RunContext):
        return {}

    def check(ctx: RunContext, evidence):
        import hashlib
        ne = Path(ctx.get('prc_work_output')) / 'non-earning-evidence'
        try:
            reply = json.loads((ne / 'abort_pending_prc_receipt.response.json').read_text())
            terminal = (ne / 'terminal-receipt.bin').read_bytes()
            ack = (ne / 'abort-acknowledgement.bin').read_bytes()
            auth = (ne / 'abort-authorization.bin').read_bytes()
        except OSError as e:
            raise StepFailed(f'abort evidence missing: {e}', side_effect=True) from None
        if (not reply.get('ok') or reply.get('status') != 'ABORTED_PENDING_AND_CLOSED'
                or reply.get('terminal_receipt_sha256') != hashlib.sha256(terminal).hexdigest()
                or bytes.fromhex(reply.get('q9_abort_ack_v1', '')) != ack or not auth):
            raise StepFailed(f'abort reply does not match its evidence: {reply.get("status")}', side_effect=True)
        keep = {n: keep_public(ctx, ne / n) for n in ('abort-authorization.bin', 'abort_pending_prc_receipt.response.json',
                                                      'terminal-receipt.bin', 'abort-acknowledgement.bin')}
        return {'terminal_receipt': keep['terminal-receipt.bin'], 'abort_ack': keep['abort-acknowledgement.bin'],
                f'{id}_evidence': keep, f'{id}_abandoned_receipt_sha256': reply.get('abandoned_receipt_sha256')}

    return Step(id, Tier.LIVE, 'actors', 'Customer rejection and same-session non-earning abort: terminal receipt and '
                                         'TA acknowledgement', act,
                needs=('run_operations_fault', 'prc_work_output'),
                provides=('terminal_receipt', 'abort_ack', f'{id}_evidence', f'{id}_abandoned_receipt_sha256'),
                check=check)


# ---------------------------------------------------- accepted work (E5)
#
# runtime/client/prc_work.py, unchanged: for each operation in the work spec the
# session signs the intent, dispatches once, verifies the controller's signed
# report against its own policy and co-signs the TA's receipt
# (prc_verify_and_confirm). It writes <output>/<NN>/{intent.bin, runtime.json,
# binding.cbor, response.json, confirmed-receipt.bin}. On a fresh controller
# each operation is one HELLO and one EXECUTE.

PAID_STATUS = 'AUTHENTICATED_PENDING_CUSTOMER_ACCEPTANCE'


def receipt0_sha256(ctx) -> str:
    """The TA's name for Receipt0: sha256 of its 334 bytes (``origin_hash`` and every
    receipt's previous-receipt link). Receipt0Ready's ``receipt_0_hash`` is the
    chain's field-reduced form, used only on chain."""
    raw = bytes.fromhex(read_json(ctx.get('receipt0_ready'))['receipt_0_hex'])
    if len(raw) != 334:
        raise StepFailed(f'Receipt0 has {len(raw)} bytes, expected 334')
    return _sha(raw)


def check_confirmed_receipt(raw: bytes, *, job_id: str, origin_sha256: str, sequence: int, prev: str | None) -> str:
    """A co-signed ReceiptV2 (334 bytes) for this job at ``sequence``, after
    Receipt0, carrying a command and an evidence digest. Returns its sha256."""
    if len(raw) != 334:
        raise _loss(f'receipt {sequence} has {len(raw)} bytes, expected 334')
    seq = int.from_bytes(raw[32:36], 'little')
    checks = {
        'names this job': raw[0:32].hex() == job_id,
        f'is sequence {sequence}': seq == sequence,
        'chains from Receipt0': raw[174:206].hex() == origin_sha256,
        'carries a command digest': any(raw[68:100]),
        'carries an evidence digest': any(raw[101:133]),
        'is co-signed by the customer': any(raw[270:334]),
    }
    if prev is not None:
        checks['follows Receipt0'] = raw[36:68].hex() == prev
    bad = [k for k, ok in checks.items() if not ok]
    if bad:
        raise _loss(f'confirmed receipt {sequence} ' + '; '.join(bad))
    return _sha(raw)


def check_paid_dispatches(controller: dict[str, str], archive: dict[str, str], count: int,
                          *, refused_probe: bool = False) -> dict:
    """Each operation reached the controller once and its report was verified by
    the TA: 2 x count controller requests (HELLO, EXECUTE) and count archive
    operations, each complete with report.cbor and ta-result.bin. When
    ``refused_probe`` is True, one trailing HELLO and one refused archive
    operation (without command.cbor) follow the paid operations."""
    requests = sorted({p.split('/', 1)[0] for p in controller if p.startswith('request-')})
    want_count = 2 * count + (1 if refused_probe else 0)
    want = [f'request-{i:06d}' for i in range(1, want_count + 1)]
    if requests != want:
        raise _loss(f'the controller handled {requests}, expected {want} (one HELLO and one EXECUTE per operation'
                    + (' plus one trailing HELLO for the refused probe)' if refused_probe else ')'))
    ops = sorted({p.split('/', 1)[0] for p in archive})
    want_ops = count + (1 if refused_probe else 0)
    if len(ops) != want_ops or not all(o.startswith('operation-') for o in ops):
        raise _loss(f'the coordinator archive holds {ops}, expected {want_ops} operations')
    paid_ops, probe_ops = [], []
    for op in ops:
        files = {p.split('/', 1)[1] for p in archive if p.startswith(op + '/')}
        if refused_probe and files == PROBE_ARCHIVE_FILES:
            probe_ops.append(op)
            continue
        missing = (ARCHIVE_FILES | ARCHIVE_AFTER_VERIFY) - files
        if missing:
            raise _loss(f'archive {op} misses {sorted(missing)}')
        paid_ops.append(op)
    if len(paid_ops) != count or (refused_probe and len(probe_ops) != 1):
        raise _loss(f'archive split mismatch: {len(paid_ops)} paid, {len(probe_ops)} refused')
    executes = {controller[f'request-{2 * i:06d}/request.cbor'] for i in range(1, count + 1)}
    if executes != {archive[f'{op}/request.cbor'] for op in paid_ops}:
        raise _loss('the EXECUTE requests the controller ran are not the ones the coordinator archived')
    return {'operations': paid_ops, 'commands': sorted(archive[f'{op}/command.cbor'] for op in paid_ops)}


def verify_paid_operations(id: str = 'run_operations', *, count: int = 2, timeout: float = 2400,
                           with_refused_probe: bool = False) -> Step:
    """Operations A and B ran in the normal scene; the customer verified each
    signed report and co-signed each receipt. LIVE: the controller moves during
    this step (released by confirm_open)."""
    def act(ctx: RunContext):
        return {'exit_code': _wait_session_exit(ctx, timeout)}

    def check(ctx: RunContext, evidence):
        code = evidence['exit_code']
        out = Path(ctx.get('prc_work_output'))
        job, origin = ctx.get('job_id'), receipt0_sha256(ctx)
        hashes, keep, prev = [], {}, origin
        for i in range(count):
            op = out / f'{i:02d}'
            try:
                response = json.loads((op / 'response.json').read_text())
                receipt = (op / 'confirmed-receipt.bin').read_bytes()
            except (OSError, ValueError) as e:
                log = Path(ctx.get('customer_session')['log']).read_text(errors='replace')[-800:]
                raise _loss(f'operation {i} has no confirmed receipt ({e}); session exit {code}; log tail: {log}') from None
            if response.get('status') != PAID_STATUS or not response.get('receipt'):
                raise _loss(f'operation {i} status {response.get("status")}, expected {PAID_STATUS} with a receipt')
            hashes.append(check_confirmed_receipt(receipt, job_id=job, origin_sha256=origin, sequence=i + 1,
                                                  prev=prev if i == 0 else None))
            for name in ('intent.bin', 'binding.cbor', 'response.json', 'confirmed-receipt.bin'):
                keep[f'{i:02d}/{name}'] = keep_public(ctx, op / name, f'{i:02d}__{name}')
        coord = ctx.boundary('coordinator')
        archive_root = coord.config(ctx.get('coordinator_service')['name'])['prc_archive']
        archive = _jetson_listing(ctx, archive_root)
        dispatched = check_paid_dispatches(_local_listing(Path(ctx.get('controller_service')['output'])),
                                           archive, count, refused_probe=with_refused_probe)
        return {f'{id}_evidence': keep, f'{id}_accepted_sequence': count, f'{id}_receipts': hashes,
                f'{id}_archive': {'root': archive_root, **dispatched}}

    return Step(id, Tier.LIVE, 'controller', f'Operations {"AB"[:count]} in the normal scene: each signed report verified '
                                             'by the customer, each receipt co-signed', act,
                needs=('customer_session', 'open_confirmed', 'prc_work_output', 'job_id', 'receipt0_ready',
                       'controller_service', 'coordinator_service'),
                provides=(f'{id}_evidence', f'{id}_accepted_sequence', f'{id}_receipts', f'{id}_archive'),
                describe=lambda ctx: {'uses': 'runtime/client/prc_work.py (prc_verify_and_confirm), read only'},
                check=check)


# ------------------------------------------------------ response loss (E4)
#
# The withheld response comes from the TA lab tooling, used unchanged:
# runtime/cell/tee/ta/prc/tests/lab_withhold_response.py. ``WithholdOnce``
# wraps the coordinator's ByteTransport: it forwards the one real EXECUTE to
# /prc/controller/exchange, keeps the controller's response in a private
# observer directory and raises before the executor can ask the TA to verify
# it. The customer session (--prc-response-loss, runtime/client/
# prc_response_loss.py) keeps its one authenticated stream and a journal of
# what it sent and received, and aborts through the production
# abort_pending_prc only after the customer's GIVE_UP_WAITING decision. The
# steps below only read that evidence; they never open the withheld response
# bytes. The command digest the customer signs comes from the TA's protected
# pending statement; the harness checks it against the archive's command.cbor.
#
# Evidence for "pending, no resend":
#   * the controller's own output holds exactly one HELLO and one EXECUTE
#     (request-000001, request-000002) from the moment the lease dispatched
#     until after the abort;
#   * the coordinator's PRC archive holds one operation with request.cbor and
#     response.cbor but no report.cbor or ta-result.bin: the TA never saw it;
#   * the observer's intent and withheld response hashes match both;
#   * the customer received exactly the lab's completed error, and the
#     protected pending statement is status 3 (PENDING) with zero report and
#     proposal digests.
# The recovery is the TA's pending abort with reason EVIDENCE_UNAVAILABLE: a
# terminal receipt with zero command and evidence digests and no customer
# co-signature, at the pending sequence, so nothing can be claimed with it.

LAB_WITHHELD_ERROR = 'LAB: response withheld after possible dispatch; no retry'
ZERO32 = '00' * 32
PRC_PENDING = 3                  # runtime/cell/tee/ta/prc/include/prc_state.h PRC_STATE_PENDING
ABORT_REASON_UNAVAILABLE = 2     # protocol/abort/pending_abort.py Q9_ABORT_REASON_EVIDENCE_UNAVAILABLE
CONTROLLER_REQUESTS = ('request-000001', 'request-000002')   # HELLO, EXECUTE on a fresh controller
ARCHIVE_FILES = {'hello-request.cbor', 'hello.cbor', 'intent.bin', 'binding.cbor', 'runtime.json', 'payload.cbor',
                 'command.cbor', 'request.cbor', 'response.cbor'}
ARCHIVE_AFTER_VERIFY = {'report.cbor', 'ta-result.bin'}      # written only once the TA verified a report
OBSERVER_FILES = {'intent.json', 'withheld-response.cbor', 'withheld-response.sha256'}
GIVE_UP_FILE = 'GIVE_UP_WAITING'   # runtime/client/prc_response_loss.py: the customer stops waiting


def _sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _loss(message: str, *, side_effect: bool = True, **observed) -> StepFailed:
    return StepFailed(message, side_effect=side_effect, observed=observed)


def check_withheld_dispatch(journal: Path) -> dict:
    """The customer sent one dispatch and got back exactly the lab's completed
    error: no report, no proposal, and no abort yet."""
    try:
        dispatch = json.loads((journal / 'dispatch.json').read_text())
        reply = json.loads((journal / 'dispatch-response.json').read_text())
    except (OSError, ValueError) as e:
        raise _loss(f'the customer journal has no completed dispatch ({e}); the loss is not the lab loss') from None
    if dispatch.get('command') != 'prc_dispatch' or dispatch.get('operation_index') != 0:
        raise _loss(f'unexpected dispatch in the journal: {dispatch.get("command")} {dispatch.get("operation_index")}')
    if reply.get('ok') is not False or reply.get('error') != LAB_WITHHELD_ERROR or {'report', 'receipt'} & set(reply):
        raise _loss(f'the dispatch reply is not the lab withheld response: {reply.get("error")!r}')
    early = [n for n in ('pending.json', 'abort-authorization.bin', 'abort-response.json') if (journal / n).exists()]
    if early:
        raise _loss(f'the customer moved on before the pending state was recorded: {early}')
    return {'dispatch_sha256': _sha((journal / 'dispatch.json').read_bytes()), 'error': reply['error']}


def check_single_execute(controller: dict[str, str], archive: dict[str, str], observer: dict[str, str],
                         intent: dict) -> dict:
    """One real EXECUTE reached the controller and its response stopped at the
    coordinator. Each listing maps a relative path to its sha256."""
    requests = sorted({p.split('/', 1)[0] for p in controller if p.startswith('request-')})
    if tuple(requests) != CONTROLLER_REQUESTS:
        raise _loss(f'the controller handled {requests}, expected one HELLO and one EXECUTE')
    for r in CONTROLLER_REQUESTS:
        if not {f'{r}/request.cbor', f'{r}/response.cbor'} <= set(controller):
            raise _loss(f'the controller record {r} is incomplete')
    ops = sorted({p.split('/', 1)[0] for p in archive})
    if len(ops) != 1 or not ops[0].startswith('operation-'):
        raise _loss(f'the coordinator archive holds {ops}, expected exactly one operation')
    files = {p.split('/', 1)[1] for p in archive}
    if ARCHIVE_AFTER_VERIFY & files:
        raise _loss(f'the coordinator verified a report: {sorted(ARCHIVE_AFTER_VERIFY & files)}')
    if not ARCHIVE_FILES <= files:
        raise _loss(f'the coordinator archive misses {sorted(ARCHIVE_FILES - files)}')
    if set(observer) != OBSERVER_FILES:
        raise _loss(f'the withhold observer holds {sorted(observer)}, expected {sorted(OBSERVER_FILES)}')
    op = ops[0]
    execute_request, execute_response = controller['request-000002/request.cbor'], controller['request-000002/response.cbor']
    checks = {
        'HELLO request reached the controller unchanged': controller['request-000001/request.cbor'] == archive[f'{op}/hello-request.cbor'],
        'HELLO response reached the coordinator unchanged': controller['request-000001/response.cbor'] == archive[f'{op}/hello.cbor'],
        'the EXECUTE the controller ran is the one the coordinator sent': execute_request == archive[f'{op}/request.cbor'],
        'the observer recorded that same EXECUTE': intent.get('request_sha256') == execute_request
                                                    and intent.get('purpose') == 'fresh-lab-withhold',
        'the coordinator received the controller response': execute_response == archive[f'{op}/response.cbor'],
        'the observer kept that response': execute_response == observer['withheld-response.cbor'],
    }
    bad = [k for k, ok in checks.items() if not ok]
    if bad:
        raise _loss('withheld-response evidence does not line up: ' + '; '.join(bad))
    return {'operation': op, 'execute_request_sha256': execute_request, 'withheld_response_sha256': execute_response,
            'command_sha256': archive[f'{op}/command.cbor']}


def check_pending_statement(pending: dict, *, job_id: str, origin_sha256: str, command_sha256: str) -> dict:
    """The TA's protected pending statement for a dispatched operation whose
    report it never saw."""
    want = {'status': PRC_PENDING, 'sequence': 1, 'job_id': job_id, 'origin_hash': origin_sha256,
            'previous_confirmed_receipt_hash': origin_sha256, 'command_digest': command_sha256,
            'report_digest': ZERO32, 'pending_receipt_hash': ZERO32}
    bad = {k: pending.get(k) for k, v in want.items() if pending.get(k) != v}
    if bad:
        raise _loss(f'the protected pending state is not the fresh pre-report pending state: {bad}')
    return want


def check_unavailable_abort(*, auth: bytes, reply: dict, terminal: bytes, job_id: str, origin_sha256: str,
                            command_sha256: str) -> dict:
    """The customer's EVIDENCE_UNAVAILABLE authorization and the TA's terminal
    receipt and acknowledgement close the pending operation without earning."""
    import struct
    if len(auth) != 420 or auth[:8] != b'MFGQ9AB1':
        raise _loss('the abort authorization is not a 420-byte pending-abort authorization')
    a = struct.unpack('<8sHHI32s32sIB3s32s32s32s32s32s32s32sQI32s', auth[:356])
    a_job, a_origin, a_seq, a_prev, a_cmd, a_sensor, a_pending, a_evidence, a_diag, a_reason = (
        a[4].hex(), a[5].hex(), a[6], a[9].hex(), a[10].hex(), a[11].hex(), a[12].hex(), a[13].hex(), a[14].hex(), a[17])
    try:
        ack = bytes.fromhex(reply.get('q9_abort_ack_v1', ''))
        replied_terminal = bytes.fromhex(reply.get('terminal_receipt', ''))
    except ValueError:
        raise _loss('the abort reply has malformed hex') from None
    if len(ack) != 320 or ack[:8] != b'MFGQ9AK1':
        raise _loss('the abort acknowledgement is not a 320-byte pending-abort acknowledgement')
    k = struct.unpack('<8sHHI32s32sII32s32s32s32s32sQ', ack[:256])
    if len(terminal) != 334:
        raise _loss(f'the terminal receipt has {len(terminal)} bytes, expected 334')
    t_seq = struct.unpack_from('<I', terminal, 32)[0]
    checks = {
        'authorization reason is EVIDENCE_UNAVAILABLE': a_reason == ABORT_REASON_UNAVAILABLE,
        'authorization names this job and Receipt0': (a_job, a_origin, a_prev) == (job_id, origin_sha256, origin_sha256),
        'authorization is for pending sequence 1 and its command': (a_seq, a_cmd) == (1, command_sha256),
        'authorization carries no report, proposal, evidence or diagnostic': {a_sensor, a_pending, a_evidence, a_diag} == {ZERO32},
        'reply closed the job': reply.get('ok') is True and reply.get('status') == 'ABORTED_PENDING_AND_CLOSED',
        'reply terminal receipt is the verified one': replied_terminal == terminal
                                                      and reply.get('terminal_receipt_sha256') == _sha(terminal),
        'nothing that could earn was abandoned': reply.get('abandoned_receipt_sha256') == ZERO32,
        'terminal receipt names this job at sequence 1 after Receipt0': (terminal[0:32].hex(), t_seq, terminal[36:68].hex(),
                                                                         terminal[174:206].hex()) == (job_id, 1, origin_sha256, origin_sha256),
        'terminal receipt has no command or evidence digest': not any(terminal[68:100]) and not any(terminal[101:133]),
        'terminal receipt has no customer co-signature': not any(terminal[270:334]),
        'acknowledgement matches': (k[4].hex(), k[5].hex(), k[6], k[7], k[8].hex(), k[9].hex(), k[10].hex(), k[11].hex(),
                                    k[12].hex()) == (job_id, origin_sha256, 1, ABORT_REASON_UNAVAILABLE, ZERO32,
                                                     _sha(terminal), origin_sha256, _sha(auth), ZERO32),
    }
    bad = [name for name, ok in checks.items() if not ok]
    if bad:
        raise _loss('the abort is not the non-earning EVIDENCE_UNAVAILABLE closure: ' + '; '.join(bad))
    return {'terminal_receipt_sha256': _sha(terminal), 'abort_ack_sha256': _sha(ack), 'reason': 'EVIDENCE_UNAVAILABLE'}


def _local_listing(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): _sha(p.read_bytes()) for p in sorted(root.rglob('*')) if p.is_file()}


def _jetson_listing(ctx, root: str) -> dict[str, str]:
    """sha256 of every file under ``root`` on the Jetson (read-only)."""
    q = shlex.quote
    r = ctx.boundary('jetson').run(f'cd {q(root)} && find . -type f -print0 | sort -z | xargs -0 -r sha256sum', timeout=60)
    if not r.ok:
        raise _loss(f'cannot list {root} on the Jetson: {r.stderr.strip()[:200]}', side_effect=False)
    out = {}
    for line in r.stdout.splitlines():
        digest, _, path = line.partition('  ')
        out[path.removeprefix('./')] = digest
    return out


def _jetson_json(ctx, path: str) -> dict:
    r = ctx.boundary('jetson').run(['cat', path], timeout=15)
    try:
        return json.loads(r.stdout) if r.ok else {}
    except ValueError:
        return {}


def _loss_evidence(ctx) -> dict:
    """Controller output (workstation), coordinator archive and observer (Jetson)."""
    coord = ctx.boundary('coordinator')
    archive = coord.config(ctx.get('coordinator_service')['name'])['prc_archive']
    observer = ctx.get('withhold_observer')
    return check_single_execute(_local_listing(Path(ctx.get('controller_service')['output'])),
                                _jetson_listing(ctx, archive), _jetson_listing(ctx, observer),
                                _jetson_json(ctx, f'{observer}/intent.json'))


def _wait_file(ctx, path: Path, timeout: float) -> None:
    session = ctx.get('customer_session')
    proc = SESSIONS.get(run_id(ctx))
    deadline = time.monotonic() + timeout
    while not (path.exists() and path.stat().st_size):
        alive = proc.poll() is None if proc is not None else _pid_alive(session['pid'])
        if not alive:
            log = Path(session['log']).read_text(errors='replace')[-800:]
            raise _loss(f'the live session exited before writing {path.name}; log tail: {log}')
        if time.monotonic() > deadline:
            raise _loss(f'no {path.name} after {timeout}s; the session is still running', pid=session['pid'])
        time.sleep(2)


def verify_withheld_operation(id: str = 'run_operations', *, timeout: float = 1800) -> Step:
    """Operation A was dispatched once; the controller ran it and answered, and
    the coordinator kept that answer from the TA. LIVE: the controller moves
    during this step (released by confirm_open). Any failure here comes after a
    possible dispatch, so it is a side effect."""
    def act(ctx: RunContext):
        _wait_file(ctx, Path(ctx.get('withhold_journal')) / 'dispatch-response.json', timeout)
        return {}

    def check(ctx: RunContext, evidence):
        journal = Path(ctx.get('withhold_journal'))
        dispatch = check_withheld_dispatch(journal)
        loss = _loss_evidence(ctx)
        keep = {n: keep_public(ctx, journal / n) for n in ('dispatch.json', 'dispatch-response.json')}
        return {f'{id}_evidence': keep, f'{id}_accepted_sequence': 0, f'{id}_receipts': [],
                f'{id}_withheld': {**dispatch, **loss}}

    return Step(id, Tier.LIVE, 'controller', 'Operation A over ROS 2: the controller answers once and the coordinator '
                                             'withholds the response before TA verification', act,
                needs=('customer_session', 'open_confirmed', 'prc_work_output', 'withhold_journal', 'withhold_observer',
                       'controller_service', 'coordinator_service'),
                provides=(f'{id}_evidence', f'{id}_accepted_sequence', f'{id}_receipts', f'{id}_withheld'),
                describe=lambda ctx: {'uses': 'runtime/cell/tee/ta/prc/tests/lab_withhold_response.py (WithholdOnce), '
                                              'runtime/client/prc_response_loss.py, read only'},
                check=check)


def record_pending(id: str = 'record_pending', *, settle_seconds: float = 30) -> Step:
    """Some time after the loss, nothing was resent and nothing reached the TA:
    the controller still holds one HELLO and one EXECUTE, the archive has no
    report, the customer is still waiting with its one stream, and the job
    is still open in the TA. Reads only; a mismatch is reported as a side effect
    because the lease is open and its operation is pending."""
    def run(ctx: RunContext):
        before = ctx.get('run_operations_withheld')
        time.sleep(settle_seconds)
        journal = Path(ctx.get('withhold_journal'))
        check_withheld_dispatch(journal)
        now = _loss_evidence(ctx)
        if now != {k: before[k] for k in now}:
            raise _loss(f'the loss evidence changed while pending: {before} -> {now}')
        # The TA's own status: a signed command with no verified report (3). Nothing may
        # hold the TEE while the operation is withheld, so "busy" fails too.
        ta = ctx.boundary('tee').ta_job_state()
        if ta['state'] != 'pending' or ta.get('job_id') != ctx.get('job_id'):
            raise _loss(f'the TA is not PENDING for this job ({ta["state"]}: {ta.get("detail")})')
        if ta.get('command_digest') != now['command_sha256']:
            raise _loss(f'the TA pending command {ta.get("command_digest")} is not the archived command '
                        f'{now["command_sha256"]}')
        proc = SESSIONS.get(run_id(ctx))
        session = ctx.get('customer_session')
        if not (proc.poll() is None if proc is not None else _pid_alive(session['pid'])):
            raise _loss('the customer session exited while the operation was pending')
        return {'pending_state': {'controller_requests': list(CONTROLLER_REQUESTS), 'archive_operation': now['operation'],
                                  'report_verified': False, 'resent': False, 'settle_seconds': settle_seconds,
                                  'execute_request_sha256': now['execute_request_sha256'],
                                  'command_sha256': now['command_sha256']}}

    return Step(id, Tier.LOCAL, 'tee', 'Record that the operation stays pending: no resend, no report reached the TA',
                run, needs=('run_operations_withheld', 'withhold_journal', 'withhold_observer', 'customer_session',
                            'controller_service', 'coordinator_service'),
                provides=('pending_state',))


REATTACH_LOG = 'connection reattached to open job'   # runtime/cell/coordinator/server.py (E6-3)


def verify_unavailable_abort(id: str = 'pending_abort', *, timeout: float = 600, reconnect: bool = False) -> Step:
    """The customer gives up waiting (GIVE_UP_WAITING in its journal); its session
    reads the protected pending state, signs a non-earning EVIDENCE_UNAVAILABLE
    abort on its original stream, and the TA closes the job with a terminal
    receipt and acknowledgement. The controller still handled only the one
    EXECUTE. The act is the decision and the wait; everything else is the check."""
    def act(ctx: RunContext):
        journal = Path(ctx.get('withhold_journal'))
        try:
            check_withheld_dispatch(journal)   # nothing was read or signed before the decision
        except StepFailed as e:
            raise StepFailed(str(e), side_effect=False) from None
        (journal / GIVE_UP_FILE).touch(exist_ok=False)
        _wait_file(ctx, journal / 'verified-terminal.bin', timeout)
        return {}

    def check(ctx: RunContext, evidence):
        journal = Path(ctx.get('withhold_journal'))
        try:
            pending = json.loads((journal / 'pending.json').read_text())
            auth = (journal / 'abort-authorization.bin').read_bytes()
            reply = json.loads((journal / 'abort-response.json').read_text())
            terminal = (journal / 'verified-terminal.bin').read_bytes()
        except (OSError, ValueError) as e:
            raise _loss(f'abort evidence missing: {e}') from None
        job, origin = ctx.get('job_id'), receipt0_sha256(ctx)
        command = ctx.get('pending_state')['command_sha256']
        check_pending_statement(pending, job_id=job, origin_sha256=origin, command_sha256=command)
        closed = check_unavailable_abort(auth=auth, reply=reply, terminal=terminal, job_id=job, origin_sha256=origin,
                                         command_sha256=command)
        after = _loss_evidence(ctx)
        if after['execute_request_sha256'] != ctx.get('pending_state')['execute_request_sha256']:
            raise _loss('the controller evidence changed during the abort')
        if reconnect:
            if not (journal / 'reconnected.json').exists():
                raise _loss('the session did not reconnect before the abort')
            log = ctx.get('coordinator_service')['directory'] + '/coordinator.log'
            r = ctx.boundary('jetson').run(['grep', '-c', f'{REATTACH_LOG} {job}', log], timeout=15)
            if not r.ok or int((r.stdout.strip() or '0').splitlines()[-1]) < 1:
                raise _loss(f'the coordinator log does not show the new connection reattaching to job {job}')
            closed = {**closed, 'reconnected': True}
        ack = ctx.step_dir / 'abort-acknowledgement.bin'
        ack.write_bytes(bytes.fromhex(reply['q9_abort_ack_v1']))
        keep = {n: keep_public(ctx, journal / n) for n in ('pending.json', 'abort-authorization.bin',
                                                          'abort-response.json', 'verified-terminal.bin')}
        return {'terminal_receipt': keep['verified-terminal.bin'], 'abort_ack': artifact(ack),
                f'{id}_evidence': keep, f'{id}_abandoned_receipt_sha256': reply['abandoned_receipt_sha256'],
                f'{id}_result': closed}

    return Step(id, Tier.LIVE, 'actors', 'Customer signs an EVIDENCE_UNAVAILABLE abort on its original stream: '
                                         'non-earning terminal receipt and TA acknowledgement', act,
                needs=('pending_state', 'withhold_journal', 'withhold_observer', 'job_id',
                       'receipt0_ready', 'controller_service', 'coordinator_service'),
                provides=('terminal_receipt', 'abort_ack', f'{id}_evidence', f'{id}_abandoned_receipt_sha256',
                          f'{id}_result'), check=check)


# ------------------------------------------------- refusal probes (E5, E6-1)
#
# The customer session offers one signed operation the TA must refuse
# (runtime/client/prc_refused_dispatch.py): the old lease's own intent
# (replay) or this job's intent signed with a key that is not the customer's
# (forged). The coordinator asks the controller for a HELLO, writes the
# intent, binding, runtime and payload to its archive, and calls the TA's
# authorization; the TA refuses before it signs a command
# (prc_lease_check_intent: job/origin, then the signature), so the archive
# has no command.cbor and the controller saw no EXECUTE. The helper hides
# the TA's error code; which check refused follows from what differs.

PROBE_REFUSED_ERROR = 'secure call failed; protected state may be pending'
PROBE_ARCHIVE_FILES = {'hello-request.cbor', 'hello.cbor', 'intent.bin', 'binding.cbor', 'runtime.json', 'payload.cbor'}


def check_refused_probe(*, kind: str, journal: Path, job_id: str, controller: dict[str, str],
                        archive: dict[str, str], old_intent_sha256: str | None = None,
                        prior_paid_count: int = 0) -> dict:
    """The session's probe journal, the coordinator archive and the controller
    output (listings map relative paths to sha256) show one refused offer."""
    try:
        probe = json.loads((journal / 'probe.json').read_text())
        reply = json.loads((journal / 'probe-response.json').read_text())
    except (OSError, ValueError) as e:
        raise StepFailed(f'the probe journal is incomplete: {e}') from None
    requests = sorted({p.split('/', 1)[0] for p in controller if p.startswith('request-')})
    want_requests = [f'request-{i:06d}' for i in range(1, 2 * prior_paid_count + 2)]
    hello_req = f'request-{2 * prior_paid_count + 1:06d}'
    ops = sorted({p.split('/', 1)[0] for p in archive})
    if prior_paid_count == 0:
        op = ops[0] if len(ops) == 1 else None
        files = {p.split('/', 1)[1] for p in archive if '/' in p}
        archive_count_ok = op is not None
    else:
        probe_ops = [o for o in ops if {p.split('/', 1)[1] for p in archive if p.startswith(o + '/')} == PROBE_ARCHIVE_FILES]
        paid_ops = [o for o in ops if o not in probe_ops]
        op = probe_ops[0] if len(probe_ops) == 1 else None
        files = ({p.split('/', 1)[1] for p in archive if p.startswith(op + '/')} if op is not None else set())
        archive_count_ok = (len(ops) == prior_paid_count + 1 and len(probe_ops) == 1
                            and all((ARCHIVE_FILES | ARCHIVE_AFTER_VERIFY) <=
                                    {p.split('/', 1)[1] for p in archive if p.startswith(o + '/')} for o in paid_ops))
    same_job = kind in ('forged', 'out_of_scope')
    checks = {
        f'the session ran the {kind} probe in this job': probe.get('kind') == kind and probe.get('job_id') == job_id,
        'the offered intent names the expected job': (probe.get('intent_job_id') == job_id if same_job
                                                      else probe.get('intent_job_id') not in (None, job_id)),
        'the offered intent is the old lease\'s signed operation': (kind != 'replay'
                                                                   or probe.get('intent_sha256') == old_intent_sha256),
        'the offered intent targets operation B (index 1)': (kind != 'out_of_scope'
                                                             or probe.get('operation_index') == 1),
        'the coordinator replied with the secure-call refusal': reply.get('ok') is False
                                                               and reply.get('error') == PROBE_REFUSED_ERROR,
        ('the controller saw one HELLO and nothing else' if prior_paid_count == 0 else
         'the controller saw one HELLO for the refused probe and no EXECUTE'): requests == want_requests,
        'the coordinator archive holds the expected operation set': archive_count_ok,
        'the TA refused before signing a command (no command.cbor)': files == PROBE_ARCHIVE_FILES,
        'the archived intent is the offered one': op is not None and archive.get(f'{op}/intent.bin') == probe.get('intent_sha256'),
        'the HELLO the TA saw is the controller\'s': op is not None and archive.get(f'{op}/hello.cbor')
                                                     == controller.get(f'{hello_req}/response.cbor'),
    }
    bad = [name for name, ok in checks.items() if not ok]
    if bad:
        raise StepFailed(f'the {kind} probe was not a clean refusal: ' + '; '.join(bad),
                         observed={'probe': probe, 'reply': reply, 'controller': requests, 'archive': sorted(files)})
    return {'kind': kind, 'intent_sha256': probe['intent_sha256'], 'intent_job_id': probe['intent_job_id'],
            'archive_operation': op, 'error': reply['error']}


def verify_refused_probe(id: str, *, kind: str, lease: str | None = None, old_operation_from: str | None = None,
                         result: str, prior_paid_count: int = 0) -> Step:
    """Reads the ``lease`` lease's probe evidence after its session ended."""
    pre = f'{lease}_' if lease else ''

    def run(ctx: RunContext):
        coord = ctx.boundary('coordinator')
        archive = coord.config(ctx.get(f'{pre}coordinator_service')['name'])['prc_archive']
        old = None
        if old_operation_from:
            old = _sha((Path(ctx.get(old_operation_from)) / '00' / 'intent.bin').read_bytes())
        journal = Path(ctx.get(f'{pre}probe_journal'))
        checked = check_refused_probe(kind=kind, journal=journal, job_id=ctx.get(f'{pre}job_id'),
                                      controller=_local_listing(Path(ctx.get(f'{pre}controller_service')['output'])),
                                      archive=_jetson_listing(ctx, archive), old_intent_sha256=old,
                                      prior_paid_count=prior_paid_count)
        keep = {n: keep_public(ctx, journal / n) for n in ('probe.json', 'probe-request.json', 'probe-response.json')}
        return {result: True, f'{id}_evidence': {**keep, **checked}}

    needs = (f'{pre}probe_journal', f'{pre}job_id', f'{pre}coordinator_service', f'{pre}controller_service',
             f'{pre}live_receipts') + ((old_operation_from,) if old_operation_from else ())
    what = ('the old lease\'s signed operation' if kind == 'replay' else
            'valid customer-signed operation B outside the A-only lease scope' if kind == 'out_of_scope' else
            'this job\'s operation under a non-customer key')
    return Step(id, Tier.LOCAL, 'tee', f'The TA refused {what} before any command existed; only a HELLO reached the '
                                       f'controller', run, needs=needs, provides=(result, f'{id}_evidence'))
