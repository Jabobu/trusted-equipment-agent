"""Owner-scoped, read-time views of the provider's durable decisions."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json

from protocol import provider_api as api


def _records(conn, deal):
    rows = conn.execute('SELECT sequence, record_json, record_sha256 FROM journal WHERE lease_id=? ORDER BY sequence', (deal,))
    result = []
    for sequence, text, digest in rows:
        if sequence != len(result) + 1 or hashlib.sha256(text.encode()).hexdigest() != digest:
            raise ValueError('invalid journal')
        record = json.loads(text)
        if record.get('sequence') != sequence:
            raise ValueError('invalid journal sequence')
        result.append(record)
    return result


def _results(records, step):
    return [r for r in records if r['step'] == step and r['kind'] == 'result']


def _response(delivery_id, status, reason=None, result=None):
    value = {'request_id': delivery_id, 'status': status}
    if reason:
        value['reason'] = reason
    if result is not None:
        value['result'] = result
    return value


def _expired(records):
    # Only the manager's immutable decision makes expiry final. A read-time
    # block observation may later be lower or unavailable.
    return bool(_results(records, 'package_expired'))


def _issuance_block(records):
    """Name a durable block of package issuance, or None while it may still progress.

    Only fixed reasons leave the provider: the actor's own reason can carry paths
    or transaction details. An attestation still running has only its intent; one
    the manager has reconciled after an interruption has a 'blocked' record (the
    actor runner writes one on every later poll), and stays so until an operator
    resolves it (S4). The status stays 'pending': none of these is final.
    """
    if _results(records, 'opening_package'):
        return None
    attempts = {}
    for record in records:
        if record['step'] == 'actor:opening_package':
            attempts.setdefault(record['action_id'], []).append(record['kind'])
    if attempts:
        kinds = list(attempts.values())[-1]
        if 'result' not in kinds and 'resolved' not in kinds and 'blocked' in kinds:
            return 'blocked: host attestation outcome uncertain'
    finished = {r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
    if any(r['kind'] == 'uncertain' and r['action_id'] not in finished and not r['step'].startswith('actor:')
           for r in records):
        return 'blocked: outcome cannot be established'
    return None


def request_status(conn, delivery_id, *, current_block=None, package_lifetime_blocks=None):
    row = conn.execute('SELECT message_type, deal_id, retained_ref, envelope_json FROM inbox WHERE delivery_id=?', (delivery_id,)).fetchone()
    if row is None:
        return None
    message_type, deal, retained_ref, envelope = row
    message = json.loads(envelope)
    records = _records(conn, deal)
    delivery_step = {'OpeningRequest': 'opening_delivery', 'PackageWithdrawal': None,
                     'OpeningAuthorization': 'admission_delivery', 'InitDepositNotice': 'admission_delivery'}[message_type]
    deliveries = [r for r in records if r['kind'] == 'result' and
                  (r['step'] == delivery_step if delivery_step else r['step'] in ('package_withdrawal', 'withdrawal_delivery')) and
                  r['evidence'].get('delivery_id') == delivery_id]
    if not deliveries:
        return _response(delivery_id, 'received')
    delivery = deliveries[0]['evidence']
    ref = delivery.get('message_ref') or retained_ref
    if message_type == 'OpeningRequest':
        decision = delivery.get('decision')
        if decision and decision.get('status') == 'refused':
            return _response(delivery_id, 'refused', decision.get('reason'))
        # A package is this request's result only if the claim was made by this
        # request's sender (the request bytes alone are not an identity).
        claims = _results(records, 'opening_claim')
        if claims and claims[0]['evidence'].get('sender_pubkey') == message['sender_pubkey']:
            for record in _results(records, 'opening_package'):
                issued = record['evidence']['issued']
                if (issued['package']['opening_request_hash'] == message['opening_request_hash'] and
                        issued.get('expected_client_comms_pubkey') == message['sender_pubkey']):
                    return _response(delivery_id, 'issued', result=issued['package'])
        failed = [r for r in _results(records, 'actor:opening_package') if r['evidence'].get('status') == 'failed_nothing_sent']
        if len(failed) >= 3:
            return _response(delivery_id, 'refused', failed[-1]['evidence'].get('reason'))
        if claims and claims[0]['evidence'].get('sender_pubkey') == message['sender_pubkey']:
            blocked = _issuance_block(records)
            if blocked:
                return _response(delivery_id, 'pending', blocked)
        return _response(delivery_id, 'pending', (decision or {}).get('reason') or 'issuing')
    if message_type == 'PackageWithdrawal':
        outcome = delivery.get('outcome', {})
        result = next((r['evidence']['result'] for r in _results(records, 'package_withdrawal')), None)
        status = outcome.get('status', 'pending')
        return _response(delivery_id, status, outcome.get('reason'), result if status != 'ignored' else None)

    # Evaluate the conditions in the shared contract's declared order.
    claims = _results(records, 'admission_claim')
    inputs = claims[0]['evidence']['inputs'] if claims else {}
    included = bool(claims and ref in (inputs.get('authorization'), inputs.get('notice')))
    admissions = _results(records, 'admission')
    admitted = any(r['evidence'].get('result', {}).get('status') == 'admitted' for r in admissions)
    withdrawals = _results(records, 'package_withdrawal')
    withdrawn = any(r['evidence']['result'].get('outcome') == 'withdrawn' for r in withdrawals)
    pairs = [r for r in _results(records, 'admission_pair') if ref in r['evidence'].get('inputs', {}).values()]
    outcomes = [r['evidence']['outcome'] for r in pairs]
    blocked = next((o for o in reversed(outcomes) if o.get('status') == 'blocked'), None)
    if not blocked and admissions and admissions[-1]['evidence'].get('result', {}).get('status') == 'blocked':
        blocked = admissions[-1]['evidence']['result']
    progress_reason = 'blocked: ' + str(blocked.get('reason', 'unknown')) if blocked else 'admission in progress'
    pair_reason = 'awaiting paired message'
    if outcomes:
        outcome = outcomes[-1]
        pair_reason = 'last pairing ' + outcome.get('status', 'pending') + (': ' + outcome['reason'] if outcome.get('reason') else '')
    rules = {
        'claim includes message and admission admitted': (included and admitted, 'admitted', None),
        'claim includes message and admission ended': (included and bool(_results(records, 'admission_ended')), 'refused', 'admission ended'),
        'claim includes message': (included, 'pending', progress_reason),
        'claim excludes message': (bool(claims) and not included, 'not used', 'the lease was claimed with another message'),
        'package withdrawn': (withdrawn, 'refused', 'package withdrawn'),
        'package expired': (_expired(records), 'refused', 'package expired'),
        'no issued package': (not _results(records, 'opening_package'), 'pending', 'awaiting issued package'),
        'otherwise': (True, 'pending', pair_reason),
    }
    for condition, _description in api.ADMISSION_MESSAGE_PRECEDENCE:
        matches, status, reason = rules[condition]
        if matches:
            return _response(delivery_id, status, reason)
    raise ValueError('invalid admission precedence contract')


def _owner(conn, deal, records):
    row = conn.execute('SELECT client_pubkey FROM packages WHERE lease_id=?', (deal,)).fetchone()
    if row and row[0]:
        return row[0]
    claims = _results(records, 'opening_claim')
    if claims:
        return claims[0]['evidence'].get('sender_pubkey')
    row = conn.execute("SELECT sender_pubkey FROM inbox WHERE deal_id=? AND message_type='OpeningRequest' ORDER BY rowid LIMIT 1", (deal,)).fetchone()
    return row[0] if row else None


def lease_response(conn, deal_id, keyid, *, current_block=None, package_lifetime_blocks=None, last_poll=None):
    records = _records(conn, deal_id)
    if _owner(conn, deal_id, records) != keyid:
        return None
    messages = [json.loads(r[0]) for r in conn.execute('SELECT envelope_json FROM outbox WHERE deal_id=? AND recipient_pubkey=? ORDER BY id', (deal_id, keyid))]
    packages = _results(records, 'opening_package')
    withdrawals = _results(records, 'package_withdrawal')
    claims = _results(records, 'admission_claim')
    admissions = _results(records, 'admission')
    package_state = 'issued' if packages else 'pending'
    if withdrawals and withdrawals[0]['evidence']['result'].get('outcome') == 'withdrawn':
        package_state = 'withdrawn'
    elif not claims and _expired(records):
        package_state = 'expired'
    admission_state, reason = 'pending', None
    if admissions:
        outcome = admissions[-1]['evidence']['result']
        admission_state, reason = outcome.get('status', 'pending'), outcome.get('reason')
    if _results(records, 'admission_ended'):
        admission_state, reason = 'refused', 'admission ended'
    slot = conn.execute('SELECT lease_id FROM slot WHERE id=1').fetchone()
    opened = any(m.get('message_type') == 'OpenAcceptedNotice' for m in messages)
    release_seen = bool(_results(records, 'settlement_release_recorded'))
    projection = {'package_state': package_state, 'admission_state': admission_state,
                  'admission_reason': reason, 'slot_held': bool(slot and slot[0] == deal_id),
                  'open_status': 'opened' if opened else 'pending', 'release_seen': release_seen,
                  'as_of': datetime.now(timezone.utc).isoformat(), 'last_poll': last_poll}
    return {'deal_id': deal_id, 'messages': messages, 'projection': projection}


def leases_response(conn, keyid, cursor=None, limit=api.MAX_PAGE_SIZE, *, current_block=None, package_lifetime_blocks=None, last_poll=None):
    if type(limit) is not int or not 1 <= limit <= api.MAX_PAGE_SIZE:
        raise ValueError('invalid page limit')
    if cursor is not None and (not isinstance(cursor, str) or not cursor.isascii() or not cursor.isdigit()):
        raise ValueError('invalid cursor')
    before = int(cursor) if cursor is not None else 9223372036854775807
    rows = conn.execute("SELECT deal_id, MIN(rowid) AS first FROM inbox WHERE message_type='OpeningRequest' GROUP BY deal_id HAVING first < ? ORDER BY first DESC", (before,)).fetchall()
    leases = []
    next_cursor = None
    for deal, first in rows:
        value = lease_response(conn, deal, keyid, current_block=current_block, package_lifetime_blocks=package_lifetime_blocks, last_poll=last_poll)
        if value is None:
            continue
        if len(leases) == limit:
            next_cursor = str(last_first)
            break
        leases.append(value)
        last_first = first
    return {'leases': leases, 'next_cursor': next_cursor}
