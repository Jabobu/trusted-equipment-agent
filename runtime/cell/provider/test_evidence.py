import hashlib
import json
from types import SimpleNamespace

from runtime.cell.provider.evidence import LeaseEvidence
from runtime.cell.provider.store import Store


LEASE = 'ab' * 32
TX = '0x' + '12' * 32


class Chain:
    def __init__(self):
        self.status = 0
        self.latest_receipt_hash = '00' * 32
        self.final_receipt_hash = '00' * 32
        self.settled_sequence = 0
        self.tx_status = 'mined'
        self.availability = True
        self.actors = object()

    def channel_state(self, channel):
        assert channel == 'channel'
        return SimpleNamespace(status=self.status, latest_receipt_hash=self.latest_receipt_hash,
                               final_receipt_hash=self.final_receipt_hash,
                               settled_sequence=self.settled_sequence)

    def available(self, lease):
        return self.availability

    def transaction_status(self, tx):
        assert tx == TX
        return self.tx_status

    def available_at_epoch(self, epoch):
        assert epoch == '9'
        return self.availability

    def current_block(self):
        return 17


def record(store, step, kind, evidence, action='01'):
    store.append(LEASE, action_id=action, step=step, kind=kind,
                 input_digest='00', evidence=evidence)


def test_open_requires_actor_and_channel_evidence(tmp_path):
    with Store(tmp_path) as store:
        chain = Chain()
        wrapped = LeaseEvidence(store, chain)
        assert wrapped.current_block() == 17 and wrapped.actors is chain.actors
        assert wrapped.open_status(LEASE) == 'unresolved'
        record(store, 'admission_claim', 'result', {'activation': {'authorization_context': {'channel_address': 'channel'}}})
        assert wrapped.open_status(LEASE) == 'never_opened'
        chain.status = 1
        assert wrapped.open_status(LEASE) == 'unresolved'
        chain.status = 0
        record(store, 'actor:accept_open', 'intent', {})
        assert wrapped.open_status(LEASE) == 'unresolved'
        record(store, 'actor:accept_open', 'result', {'status': 'done', 'sent': [TX]})
        assert wrapped.open_status(LEASE) == 'unresolved'
        chain.status = 1
        chain.tx_status = 'unknown'
        assert wrapped.open_status(LEASE) == 'unresolved'
        chain.tx_status = 'reverted'
        assert wrapped.open_status(LEASE) == 'unresolved'
        chain.tx_status = 'mined'
        assert wrapped.open_status(LEASE) == 'opened'
        chain.status = 4
        assert wrapped.open_status(LEASE) == 'opened'


def test_unsent_open_can_be_never_opened_but_incomplete_retry_cannot(tmp_path):
    with Store(tmp_path) as store:
        chain = Chain()
        wrapped = LeaseEvidence(store, chain)
        record(store, 'admission_claim', 'result', {'activation': {'authorization_context': {'channel_address': 'channel'}}})
        record(store, 'actor:accept_open', 'intent', {})
        record(store, 'actor:accept_open', 'result', {'status': 'failed_nothing_sent', 'sent': [], 'reason': 'no forward record'})
        assert wrapped.open_status(LEASE) == 'never_opened'
        record(store, 'actor:accept_open', 'intent', {}, action='02')
        assert wrapped.open_status(LEASE) == 'unresolved'


def test_release_requires_recorded_unchanged_output_and_mined_transaction(tmp_path):
    with Store(tmp_path) as store:
        chain = Chain()
        wrapped = LeaseEvidence(store, chain)
        assert wrapped.release_seen(LEASE) is False
        record(store, 'actor:settlement_release', 'intent', {})
        assert wrapped.release_seen(LEASE) is None
        output = store.lease_dir(LEASE) / 'settlement' / 'terminal-released.json'
        output.parent.mkdir()
        output.write_text(json.dumps({'release': {'terminal_release_batch_tx_hash': TX,
                                                 'successor_available_epoch': '9'}}))
        checksum = hashlib.sha256(output.read_bytes()).hexdigest()
        record(store, 'actor:settlement_release', 'result',
               {'status': 'done', 'sent': [TX], 'outputs': {str(output): checksum}})
        chain.tx_status = 'unknown'
        assert wrapped.release_seen(LEASE) is None
        chain.tx_status = 'mined'
        chain.availability = False
        assert wrapped.release_seen(LEASE) is True
        assert wrapped.available(LEASE) is None
        record(store, 'settlement_release_recorded', 'result',
               {'manifest': str(output), 'next_available_epoch': '9', 'tx_hash': TX}, action='02')
        assert wrapped.available(LEASE) is False
        chain.availability = None
        assert wrapped.release_seen(LEASE) is True
        assert wrapped.available(LEASE) is None
        chain.availability = True
        assert wrapped.release_seen(LEASE) is True
        assert wrapped.available(LEASE) is True
        output.write_text(output.read_text() + ' ')
        assert wrapped.release_seen(LEASE) is None


def test_open_forward_hash_not_found_remains_unresolved(tmp_path):
    with Store(tmp_path) as store:
        chain = Chain()
        wrapped = LeaseEvidence(store, chain)
        record(store, 'admission_claim', 'result', {'activation': {'authorization_context': {'channel_address': 'channel'}}})
        record(store, 'actor:accept_open', 'intent', {})
        record(store, 'actor:accept_open', 'result',
               {'status': 'failed_nothing_sent', 'sent': [], 'reason': 'transactions not found'})
        assert wrapped.open_status(LEASE) == 'unresolved'


def test_release_forward_hash_not_found_remains_unresolved(tmp_path):
    with Store(tmp_path) as store:
        wrapped = LeaseEvidence(store, Chain())
        record(store, 'actor:settlement_release', 'intent', {})
        record(store, 'actor:settlement_release', 'result',
               {'status': 'failed_nothing_sent', 'sent': [], 'reason': 'transactions not found'})
        assert wrapped.release_seen(LEASE) is None


def test_finalized_unopened_requires_zero_receipt_and_no_unresolved_open(tmp_path):
    with Store(tmp_path) as store:
        chain = Chain()
        wrapped = LeaseEvidence(store, chain)
        record(store, 'admission_claim', 'result', {'activation': {'authorization_context': {'channel_address': 'channel'}}})
        chain.status = 4
        assert wrapped.open_status(LEASE) == 'never_opened'
        chain.latest_receipt_hash = '01' * 32
        assert wrapped.open_status(LEASE) == 'unresolved'
        chain.latest_receipt_hash = '00' * 32
        chain.final_receipt_hash = '01' * 32
        assert wrapped.open_status(LEASE) == 'unresolved'
        chain.final_receipt_hash = '00' * 32
        chain.settled_sequence = 1
        assert wrapped.open_status(LEASE) == 'unresolved'
        chain.settled_sequence = 0
        record(store, 'actor:accept_open', 'intent', {})
        assert wrapped.open_status(LEASE) == 'unresolved'
        record(store, 'actor:accept_open', 'result', {'status': 'failed_nothing_sent', 'sent': [], 'reason': 'no forward record'})
        # A completed attempt that was definitively not sent does not hold the slot.
        assert wrapped.open_status(LEASE) == 'never_opened'


def test_previous_channel_finalizes_while_next_lease_occupies_cell(tmp_path):
    from runtime.cell.provider.settlement import watch
    from runtime.cell.provider.test_settlement import setup, LEASE as OLD, OTHER

    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    try:
        chain = ctx.chain
        chain.transaction_status = lambda tx: 'mined'
        chain.available_at_epoch = lambda epoch: False
        def append(step, kind, evidence, action):
            ctx.store.append(OLD, action_id=action, step=step, kind=kind,
                             input_digest='00', evidence=evidence)
        append('actor:accept_open', 'intent', {}, 'open')
        append('actor:accept_open', 'result', {'status': 'done', 'sent': [TX]}, 'open')
        output = ctx.store.lease_dir(OLD) / 'settlement' / 'terminal-released.json'
        output.parent.mkdir()
        output.write_text(json.dumps({'release': {'terminal_release_batch_tx_hash': TX,
                                                 'successor_available_epoch': '9'}}))
        append('actor:settlement_release', 'intent', {}, 'release')
        append('actor:settlement_release', 'result', {
            'status': 'done', 'sent': [TX],
            'outputs': {str(output): hashlib.sha256(output.read_bytes()).hexdigest()}}, 'release')
        append('settlement_release_recorded', 'result',
               {'tx_hash': TX, 'next_available_epoch': '9', 'manifest': str(output)}, 'recorded')
        append('settlement_closed_seen', 'result', {'block': 1}, 'closed')
        ctx.store.clear(OLD)
        ctx.store.reserve(OTHER)
        ctx.chain = LeaseEvidence(ctx.store, chain)
        assert ctx.chain.release_seen(OLD) is True
        assert watch(ctx, current_block=100) == [{'lease_id': OLD, 'status': 'watching'}]
        assert [call[1] for call in ctx.actors.calls] == ['settlement_finalize']
        assert ctx.store.slot()['lease_id'] == OTHER
    finally:
        ctx.store.close()
