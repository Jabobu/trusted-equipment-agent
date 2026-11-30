"""Host-side provider manager. External authorities are injected adapters."""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import asdict
import secrets
import sqlite3

from protocol.coordinator_control import (
    ControlContractError, EXECUTOR_READY, JOB_PHASE_IDLE, JOB_PHASE_RETIRED,
    TA_LEASE_CLOSED, TA_LEASE_NONE, validate_reply,
)

from .admission import prepare_admission
from .chain import ChainReader as AvailabilityProbe
from .interfaces import check_poll_stop
from .retirement import retire_lease
from .store import digest
from .withdrawal import admission_ended, package_withdrawn


def end_unactivated_claim(store, lease_id, reason):
    """End a claim only with no activation record and no slot held by the lease."""
    records = store.records(lease_id)
    slot = store.slot()
    if (admission_ended(records) or
            not any(r['step'] == 'admission_claim' and r['kind'] == 'result' for r in records) or
            any(r['step'] == 'activate' for r in records) or
            (slot and slot['lease_id'] == lease_id)):
        return False
    store.append(lease_id, action_id=secrets.token_hex(16), step='admission_ended', kind='result',
                 input_digest=digest({'reason': reason}), evidence={'reason': reason})
    return True


def reconcile_ended_claim(store, lease_id):
    """End an existing journal's claim whose own pair was last refused after it.

    Only the claimed pair counts: a different pair is refused ("different
    content for deal id") while the claimed one may still be pending.
    Retained refs are content hashes, so the claim's input refs identify it.
    """
    records = store.records(lease_id)
    claims = [r for r in records if r['step'] == 'admission_claim' and r['kind'] == 'result']
    if not claims:
        return
    inputs = claims[0]['evidence'].get('inputs') or {}
    claimed = {'authorization': inputs.get('authorization'), 'notice': inputs.get('notice')}
    pairs = [r for r in records if r['step'] == 'admission_pair' and r['kind'] == 'result'
             and r['sequence'] > claims[0]['sequence'] and r['evidence'].get('inputs') == claimed]
    if pairs and pairs[-1]['evidence']['outcome']['status'] == 'refused':
        end_unactivated_claim(store, lease_id, pairs[-1]['evidence']['outcome']['reason'])


class Blocked(RuntimeError):
    pass


def run_once(ctx, *, current_block, steps):
    """Run one poll with a fresh, poll-scoped Registry observation cache."""
    scope = getattr(getattr(ctx, 'chain', None), 'availability_poll', nullcontext)
    with scope():
        return _run_once(ctx, current_block=current_block, steps=steps)


def _run_once(ctx, *, current_block, steps):
    """Run the supplied provider steps in order; each step owns its journal."""
    outcomes = []
    expiry_unrecorded = False
    for step in steps:
        check_poll_stop(ctx)
        if (step.__name__ in ('issue_packages', 'expire_packages', 'withdraw_packages', 'admit_from_inbox') and
                getattr(ctx.store, 'intake_paused', lambda: False)()):
            continue
        # Issuance and admission decide from recorded expiry. If this poll could not
        # record it, neither runs: an unrecorded expiry must not look like a live
        # package. Withdrawal, settlement and retirement do not depend on it.
        if expiry_unrecorded and step.__name__ in ('issue_packages', 'admit_from_inbox'):
            outcomes.append({'step': step.__name__, 'status': 'blocked', 'reason': 'package expiry not recorded this poll'})
            continue
        try:
            outcomes.extend(step(ctx, current_block=current_block))
        except sqlite3.OperationalError as exc:
            code = getattr(exc, 'sqlite_errorcode', None)
            if code is None:
                message = str(exc).lower()
                busy = message in ('database is locked', 'database table is locked')
                full = message == 'database or disk is full'
            else:
                busy = code & 0xff in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                full = code & 0xff == sqlite3.SQLITE_FULL
            if not busy and not full:
                raise
            reason = 'provider database full' if full else 'provider database busy'
            outcomes.append({'step': step.__name__, 'status': 'blocked', 'reason': reason})
            expiry_unrecorded = expiry_unrecorded or step.__name__ == 'expire_packages'
        except sqlite3.IntegrityError:
            outcomes.append({'step': step.__name__, 'status': 'blocked', 'reason': 'provider database constraint violation'})
            expiry_unrecorded = expiry_unrecorded or step.__name__ == 'expire_packages'
    check_poll_stop(ctx)
    return outcomes


class ProviderManager:
    def __init__(self, store, coordinator, chain, policy, messages=None):
        self.store = store
        self.coordinator = coordinator
        self.chain = chain
        self.policy = policy
        self.messages = messages

    def _append(self, lease_id, action_id, step, kind, input_digest, evidence):
        return self.store.append(lease_id, action_id=action_id, step=step,
                                 kind=kind, input_digest=input_digest, evidence=evidence)

    def _step(self, lease_id, generation, step, fields, check=None):
        op = 'retire' if step == 'retire_after_begin' else step
        payload = {k: v for k, v in fields.items() if k not in ('lease_id', 'generation')}
        input_digest = digest({'op': op, 'lease_id': lease_id, 'generation': generation, **payload})
        records = self.store.records(lease_id)
        # The immutable withdrawal reply can be re-posted independently. It
        # must not fence the termination of a lease whose claim won earlier.
        intents = {r['action_id']: r for r in records if r['kind'] == 'intent'
                   and r['step'] != 'post_package_withdrawal'}
        completed = {r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
        unresolved = [r for a, r in intents.items() if a not in completed]
        if any(r['step'] != step or r['input_digest'] != input_digest for r in unresolved):
            raise Blocked('another step has an unresolved intent')
        matching = [r for r in records if r['step'] == step and r['input_digest'] == input_digest]
        for record in reversed(matching):
            if record['kind'] in ('result', 'resolved'):
                result = record['evidence']['result']
                # A completed pending drain can be checked again.
                if result.get('status') == 'pending':
                    break
                return result
        if unresolved:
            intent = unresolved[-1]
            action_id = intent['action_id']
            if not any(r['action_id'] == action_id and r['kind'] == 'uncertain' for r in records):
                self._append(lease_id, action_id, step, 'uncertain', input_digest, {})
            observation = self.coordinator.observe(lease_id) if check else None
            result = check(observation) if check and isinstance(observation, dict) else None
            if result is None:
                self._append(lease_id, action_id, step, 'blocked', input_digest,
                             {'reason': 'outcome cannot be established'})
                raise Blocked('outcome cannot be established: ' + step)
            self._append(lease_id, action_id, step, 'resolved', input_digest, {'result': result})
            return result
        action_id = secrets.token_hex(16)
        self._append(lease_id, action_id, step, 'intent', input_digest, {})
        request = {'op': op, 'lease_id': lease_id, 'generation': generation,
                   'action_id': action_id, 'input_digest': input_digest, **payload}
        try:
            reply = self.coordinator.request(request)
        except Exception:
            self._append(lease_id, action_id, step, 'uncertain', input_digest, {})
            raise
        try:
            validate_reply(reply, op)
        except ControlContractError as exc:
            self._append(lease_id, action_id, step, 'uncertain', input_digest, {})
            raise Blocked('invalid coordinator reply') from exc
        result = reply.get('result') if reply['ok'] else reply
        if not isinstance(result, dict):
            self._append(lease_id, action_id, step, 'uncertain', input_digest, {})
            raise Blocked('invalid coordinator result')
        self._append(lease_id, action_id, step, 'result', input_digest, {'result': result})
        return result

    def _ready(self, lease_id, epoch):
        slot = self.store.slot()
        if slot is not None and slot['lease_id'] != lease_id:
            return 'slot occupied'
        available = self.chain.available_at_epoch(epoch)
        if available is None:
            # Unknown, not verified unavailable: admit nothing now, read again next poll.
            return {'status': 'pending', 'reason': 'Registry availability unreadable'}
        if available is not True:
            return 'Registry unavailable at expected epoch'
        observed = self.coordinator.observe(lease_id)
        try:
            validate_reply({'ok': True, 'result': observed}, 'observe')
        except ControlContractError:
            return 'coordinator not ready'
        if (not isinstance(observed, dict) or observed.get('job_phase') not in (JOB_PHASE_IDLE, JOB_PHASE_RETIRED)
                or 'in_flight_operation' not in observed or observed['in_flight_operation'] is not None
                or observed.get('begin_used') is not False
                or observed.get('ta_lease_state') not in (TA_LEASE_NONE, TA_LEASE_CLOSED)
                or observed.get('executor_state') != EXECUTOR_READY
                or 'blocked_reason' not in observed or observed['blocked_reason'] is not None
                or 'generation' not in observed
                or (observed['generation'] is not None
                    and (type(observed['generation']) is not int or observed['generation'] < 0))):
            return 'coordinator not ready'
        return observed['generation'] or 0

    def _deadline(self, channel_address):
        try:
            deadline = self.chain.acceptance_deadline(channel_address)
        except Exception:
            return None
        if type(deadline) is not int or deadline < 0:
            return None
        return deadline

    def admit(self, issued, authorization, notice, *, current_block):
        if getattr(self.store, 'intake_paused', lambda: False)():
            return {'status': 'pending', 'reason': 'intake paused'}
        lease_id = issued.expected_deal_id
        records = self.store.records(lease_id)
        if admission_ended(records):
            return {'status': 'refused', 'reason': 'admission ended'}
        if package_withdrawn(records):
            return {'status': 'refused', 'reason': 'package withdrawn'}
        if any(r['step'] == 'package_expired' and r['kind'] == 'result' for r in records):
            return {'status': 'refused', 'reason': 'opening package expired'}
        try:
            if not isinstance(authorization, dict) or not isinstance(notice, dict):
                raise ValueError('admission messages must be JSON objects')
            claim = {'issued': asdict(issued), 'authorization': authorization,
                     'notice': notice, 'policy': asdict(self.policy)}
            claim_digest = digest(claim)
        except (TypeError, ValueError) as exc:
            return {'status': 'refused', 'reason': str(exc)}
        records = self.store.records(lease_id)
        claims = [r for r in records if r['step'] == 'admission_claim' and r['kind'] == 'result']
        if claims:
            if claims[0]['input_digest'] != claim_digest:
                return {'status': 'refused', 'reason': 'different content for deal id'}
            activation = claims[0]['evidence']['activation']
            generation = claims[0]['evidence']['generation']
            results = [r for r in records if r['step'] == 'admission' and r['kind'] == 'result']
            if results:
                return results[-1]['evidence']['result']
        else:
            try:
                activation = prepare_admission(issued, authorization, notice, self.policy)
            except (ValueError, KeyError, TypeError) as exc:
                return {'status': 'refused', 'reason': str(exc)}

        def refuse(reason):
            end_unactivated_claim(self.store, lease_id, reason)
            return {'status': 'refused', 'reason': reason}

        try:
            channel = self.chain.channel_state(activation['authorization_context']['channel_address'])
            window = channel.challenge_window if channel is not None else None
        except Exception:
            window = None
        # An unreadable chain value admits nothing now and is read again on
        # the next poll; the deadline checks below still bound any retry.
        if type(window) is not int or window < 0:
            return {'status': 'pending', 'reason': 'challenge window unavailable'}
        if window < self.policy.min_challenge_window_blocks:
            return refuse('challenge window below policy minimum')
        deadline = self._deadline(activation['authorization_context']['channel_address'])
        if deadline is None:
            return {'status': 'pending', 'reason': 'acceptance deadline unavailable'}
        try:
            timed_out = self.policy.setup_expired(current_block=current_block,
                                                  acceptance_deadline=deadline)
        except ValueError as exc:
            return refuse(str(exc))
        slot = self.store.slot()
        if deadline - current_block <= self.policy.deadline_margin_blocks or timed_out:
            reason = 'setup timeout' if timed_out else 'acceptance deadline margin exhausted'
            if slot and slot['lease_id'] == lease_id:
                return {'status': 'blocked', 'reason': reason}
            return refuse(reason)
        if not claims:
            ready = self._ready(lease_id, issued.package['availability_epoch_snapshot'])
            if isinstance(ready, dict):
                return ready
            if isinstance(ready, str):
                return {'status': 'refused', 'reason': ready}
            generation = ready + 1
            refs = {name: self.store.retain(lease_id, value) for name, value in claim.items()}
            self._append(lease_id, secrets.token_hex(16), 'admission_claim', 'result', claim_digest,
                         {'inputs': refs, 'activation': activation, 'generation': generation})
        if slot is None:
            ready = self._ready(lease_id, issued.package['availability_epoch_snapshot'])
            if isinstance(ready, dict):
                return ready
            if isinstance(ready, str):
                return refuse(ready)
            if ready + 1 != generation:
                return {'status': 'blocked', 'reason': 'coordinator generation changed before reservation'}
        if not self.store.reserve(lease_id):
            return refuse('slot occupied')
        try:
            # The observation contract does not expose the activation digest, so
            # an interrupted activation cannot be established from generation alone.
            result = self._step(lease_id, generation, 'activate', activation)
        except Blocked as exc:
            return {'status': 'blocked', 'reason': str(exc)}
        if result.get('ok') is False:
            outcome = {'status': 'blocked', 'reason': result['error']['code']}
        else:
            outcome = {'status': 'admitted', 'generation': generation, 'activation': result}
        self._append(lease_id, secrets.token_hex(16), 'admission', 'result', claim_digest,
                     {'result': outcome})
        return outcome

    def retire(self, lease_id, generation):
        slot = self.store.slot()
        if slot is None or slot['lease_id'] != lease_id:
            raise Blocked('lease does not hold slot')
        try:
            records = self.store.records(lease_id)
            completed = {r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
            unfinished = [r for r in records if r['kind'] == 'intent' and r['action_id'] not in completed
                          and r['step'] != 'post_package_withdrawal']
            for intent in unfinished:
                if intent['step'] not in ('retire', 'retire_after_begin'):
                    raise Blocked('unresolved intent: ' + intent['step'])
                self._step(lease_id, generation, intent['step'], {},
                           lambda obs: {'retired': True} if (obs.get('job_phase') == JOB_PHASE_RETIRED
                               and obs.get('generation') == generation
                               and obs.get('blocked_reason') is None) else None)
            outcome = retire_lease(lease_id, generation, self.coordinator, self.chain,
                                   lambda step, fields, check: self._step(
                                       lease_id, generation, step, fields, check),
                                   self.store.clear)
        except Blocked as exc:
            outcome = {'status': 'blocked', 'reason': str(exc)}
        if outcome['status'] == 'blocked':
            self._append(lease_id, secrets.token_hex(16), 'retirement', 'blocked',
                         digest({'lease_id': lease_id, 'generation': generation}), outcome)
        return outcome

    def check_setup_timeout(self, issued, generation, *, current_block):
        lease_id = issued.expected_deal_id
        claims = [r for r in self.store.records(lease_id)
                  if r['step'] == 'admission_claim' and r['kind'] == 'result']
        if not claims:
            return {'status': 'blocked', 'reason': 'admission claim unavailable'}
        channel = claims[0]['evidence']['activation']['authorization_context']['channel_address']
        deadline = self._deadline(channel)
        if deadline is None:
            return {'status': 'blocked', 'reason': 'acceptance deadline unavailable'}
        try:
            expired = self.policy.setup_expired(current_block=current_block,
                                                acceptance_deadline=deadline)
        except ValueError as exc:
            return {'status': 'blocked', 'reason': str(exc)}
        if not expired:
            return {'status': 'active'}
        try:
            opened = self.chain.open_status(lease_id)
        except Exception:
            return {'status': 'blocked', 'reason': 'OPEN state unavailable'}
        if opened == 'opened':
            return {'status': 'active'}
        if opened != 'never_opened':
            return {'status': 'blocked', 'reason': 'OPEN state unresolved'}
        return self.retire(lease_id, generation)
