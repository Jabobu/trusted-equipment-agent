"""Settlement recovery with the real journal-owning actor runner."""
import json
import hashlib
from dataclasses import replace
import os
from pathlib import Path
import signal

import pytest

from runtime.cell.provider.actors import ActorRunner
from runtime.cell.provider import __main__ as service
from runtime.cell.provider.settlement import watch
from runtime.cell.provider.test_settlement import LEASE, setup


class Crash(BaseException):
    pass


def runner_for(ctx, tmp_path, monkeypatch, crash_step, *, release_effects=True, on_wait=None):
    state = tmp_path / 'work/aztec_runtime_state'
    state.mkdir(parents=True)
    runner = ActorRunner(ctx.store, ctx.chain, require_trusted_release=False, release_dir=tmp_path / 'release', cell_run_dir=tmp_path,
                         node_url='http://node', crs_dir=tmp_path / 'crs', docker_socket=tmp_path / 'docker')
    ctx.actors = runner
    ctx.chain.transaction_status = lambda tx: 'mined'
    monkeypatch.setattr(runner, '_stop_group', lambda *args: [])
    monkeypatch.setattr(runner, '_stop_containers', lambda *args: [])
    monkeypatch.setattr('runtime.cell.provider.actors.actor_command', lambda **kw: [str(kw['spec_path'])])
    launches = []
    tx = '0x' + 'a' * 64

    class Process:
        pid = 99999
        returncode = None

        def __init__(self, command, **kwargs):
            self.spec = json.loads(Path(command[-1]).read_text())
            self.name = Path(self.spec['actor']).name
            launches.append(self.name)

        def wait(self, timeout=None):
            spec = self.spec
            args = list(spec['args'])
            for flag, path in spec.get('staged_outputs', {}).items():
                args[args.index(flag) + 1] = path
            if on_wait is not None:
                on_wait(self.name)
            if spec['transactions']:
                Path(spec['capture_dir'], 'tx-01-forward-1.json').write_text(json.dumps({'tx_hash': tx}))
            if 'dispute' in self.name:
                Path(args[args.index('--report-out') + 1]).write_text(json.dumps({
                    'schema_version': 'distributed_dispute_action_report/v1', 'outcome': 'DISPUTED',
                    'dispute_tx_hash': tx, 'manifest_path': args[args.index('--manifest') + 1],
                    'proof_path': args[args.index('--proof') + 1], 'before': {'status': '2', 'settled_sequence': '0'},
                    'after': {'status': '3', 'settled_sequence': '1', 'final_receipt_hash': '0x' + '0' * 63 + '2',
                              'latest_receipt_hash': '0x' + '0' * 64}}))
                channel = getattr(ctx, '_test_channel', 'channel-' + LEASE)
                ctx.chain.states[channel] = replace(ctx.chain.states[channel], status=3, settled_sequence=1)
            elif 'terminal_release.ts' in self.name:
                ctx.chain.released.add(LEASE)
                if release_effects:
                    Path(args[args.index('--out') + 1]).write_text(json.dumps({'release': {
                        'successor_available_epoch': '9', 'terminal_release_batch_tx_hash': tx}}))
                    Path(args[args.index('--private-state') + 1]).write_text(json.dumps({
                        'availability_epoch_snapshot': '9', 'last_terminal_release_batch_tx_hash': tx,
                        'final_mode': 'AVAILABLE'}))
            elif 'generate_live_cosig_proof' in self.name:
                Path(args[args.index('--out') + 1]).write_text(json.dumps({'publicInputs': [
                    '0x' + '0' * 63 + '2', '0x' + LEASE, '0x' + '0' * 63 + '1',
                    '0x' + '0' * 64, '0x' + '0' * 64, '0x' + '0' * 64]}))
            elif 'distributed_client_close_finalize' in self.name:
                Path(args[args.index('--out') + 1]).write_text(json.dumps({
                    'schema_version': 'distributed_deployment_manifest_v1', 'status': 'FINALIZED',
                    'aztec_transactions': [{'label': 'finalize_live', 'tx_hash': tx,
                                            'execution_result': 'success', 'block_number': '41'}],
                    'settlement': {'finalize_tx_hash': tx, 'settled_sequence': '1',
                                   'finalize_actor': {'protocol_role': 'cell', 'wallet_alias': 'cell',
                                                      'caller_address': 'cell'}}}))
            else:
                Path(args[args.index('--out') + 1]).write_text('{}')
            Path(spec['result_out']).write_text(json.dumps({'ok': True, 'sent': [tx] if spec['transactions'] else []}))
            if crash_step in self.name:
                raise Crash()
            self.returncode = 0
            return 0

    monkeypatch.setattr('runtime.cell.provider.actors.subprocess.Popen', Process)
    return launches


def recorded_open_and_release(ctx, runner, tmp_path, prefix='release-'):
    """Supply public, digest-recorded OPEN and package inputs to real guards."""
    channel = '0x' + 'ab' * 32
    assert channel in ctx.chain.states
    ctx._test_channel = channel
    manifest = ctx.store.lease_dir(LEASE) / 'manifest.open.json'
    manifest.write_text(json.dumps({'schema_version': 'distributed_deployment_manifest_v1',
        'status': 'OPEN_ACCEPTED', 'run': {'deal_id_hex': LEASE}, 'deployed': {'channel_address': channel[2:]},
        'deal_terms': {'deal_terms_commitment': ctx.chain.states[channel].deal_terms_commitment}}))
    sha = hashlib.sha256(manifest.read_bytes()).hexdigest()
    ctx.store.append(LEASE, action_id='recorded-open', step='actor:accept_open', kind='result',
                     input_digest=sha, evidence={'status': 'done', 'outputs': {str(manifest): sha}})
    source, dependency = b'{"files":[]}', b'{}'
    source_sha, dep_sha = hashlib.sha256(source).hexdigest(), hashlib.sha256(dependency).hexdigest()
    identity = hashlib.sha256((source_sha + dep_sha).encode()).hexdigest()
    release = tmp_path / (prefix + identity)
    (release / '.package').mkdir(parents=True)
    (release / '.package/source-manifest.json').write_bytes(source)
    (release / '.package/dependency-manifest.json').write_bytes(dependency)
    runner.release = release
    return channel


@pytest.mark.parametrize('prefix', ['release-', 'stage-e-v6-'])
def test_sigterm_during_actor_records_result_without_starting_next_actor(tmp_path, monkeypatch, prefix):
    ctx, _, _, _ = setup(tmp_path, status=2, channel='0x' + 'ab' * 32)
    ctx.chain.current_block = lambda: 10

    def stop_while_proving(name):
        if name == 'generate_live_cosig_proof.ts':
            os.kill(os.getpid(), signal.SIGTERM)

    launches = runner_for(ctx, tmp_path, monkeypatch, 'never-crash', on_wait=stop_while_proving)
    recorded_open_and_release(ctx, ctx.actors, tmp_path, prefix)
    try:
        service.run_loop(ctx, [watch], once=True)
        entries = [r for r in ctx.store.records(LEASE) if r['step'] == 'actor:settlement_proof_1']
        assert [r['kind'] for r in entries] == ['intent', 'result']
        assert entries[-1]['evidence']['status'] == 'done'
        assert launches == ['generate_live_cosig_proof.ts']
        assert not (ctx.store.root / 'status.json').exists()
        outcome = watch(ctx, current_block=11)[0]
        assert outcome['status'] == 'watching', outcome
        assert launches == ['generate_live_cosig_proof.ts', 'distributed_cell_dispute.ts']
    finally:
        ctx.store.close()


@pytest.mark.parametrize('prefix', ['release-', 'stage-e-v6-'])
def test_dispute_crash_reconciles_after_chain_advances(tmp_path, monkeypatch, prefix):
    ctx, _, _, _ = setup(tmp_path, status=2, channel='0x' + 'ab' * 32)
    launches = runner_for(ctx, tmp_path, monkeypatch, 'distributed_cell_dispute')
    recorded_open_and_release(ctx, ctx.actors, tmp_path, prefix)
    try:
        with pytest.raises(Crash):
            watch(ctx, current_block=10)
        outcome = watch(ctx, current_block=11)[0]
        assert outcome['status'] == 'watching', outcome
        assert launches.count('distributed_cell_dispute.ts') == 1
        dispute = [r for r in ctx.store.records(LEASE) if r['step'] == 'actor:settlement_dispute_1']
        assert [r['kind'] for r in dispute] == ['intent', 'result']
        assert dispute[-1]['evidence']['status'] == 'done'
    finally:
        ctx.store.close()


def test_mined_release_without_effects_remains_blocked(tmp_path, monkeypatch):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    launches = runner_for(ctx, tmp_path, monkeypatch, 'distributed_cell_terminal_release', release_effects=False)
    try:
        with pytest.raises(Crash):
            watch(ctx, current_block=10)
        channel = 'channel-' + LEASE
        ctx.chain.states[channel] = replace(ctx.chain.states[channel], status=4)
        for block in (11, 12):
            result = watch(ctx, current_block=block)[0]
            assert result['status'] == 'blocked'
            assert 'effects missing' in result['reason']
        assert launches.count('distributed_cell_terminal_release.ts') == 1
        assert not any(r['step'] == 'settlement_release_recorded' for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


def test_completed_release_is_recorded_once_after_crash(tmp_path, monkeypatch):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    launches = runner_for(ctx, tmp_path, monkeypatch, 'distributed_cell_terminal_release')
    try:
        with pytest.raises(Crash):
            watch(ctx, current_block=10)
        channel = 'channel-' + LEASE
        ctx.chain.states[channel] = replace(ctx.chain.states[channel], status=4)
        assert watch(ctx, current_block=11)[0]['status'] == 'watching'
        assert watch(ctx, current_block=12) == []
        assert launches.count('distributed_cell_terminal_release.ts') == 1
        assert sum(r['step'] == 'settlement_release_recorded' for r in ctx.store.records(LEASE)) == 1
    finally:
        ctx.store.close()


def test_done_release_effects_are_checked_before_recording(tmp_path, monkeypatch):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    launches = runner_for(ctx, tmp_path, monkeypatch, 'never-crash')
    append = ctx.store.append

    def crash_before_record(*args, **kwargs):
        if kwargs.get('step') == 'settlement_release_recorded':
            raise Crash()
        return append(*args, **kwargs)

    monkeypatch.setattr(ctx.store, 'append', crash_before_record)
    try:
        with pytest.raises(Crash):
            watch(ctx, current_block=10)
        monkeypatch.setattr(ctx.store, 'append', append)
        output = ctx.store.lease_dir(LEASE) / 'settlement/terminal-released.json'
        output.write_text(output.read_text() + ' ')
        result = watch(ctx, current_block=11)[0]
        assert result['status'] == 'blocked'
        assert result['reason'] == 'recorded actor effects changed'
        assert launches.count('distributed_cell_terminal_release.ts') == 1
        assert not any(r['step'] == 'settlement_release_recorded' for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()


@pytest.mark.parametrize('prefix', ['release-', 'stage-e-v6-'])
def test_finalize_crash_reconciles_even_after_channel_finalized(tmp_path, monkeypatch, prefix):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1, channel='0x' + 'ab' * 32)
    launches = runner_for(ctx, tmp_path, monkeypatch, 'distributed_client_close_finalize')
    channel = recorded_open_and_release(ctx, ctx.actors, tmp_path, prefix)
    try:
        assert watch(ctx, current_block=10)[0]['status'] == 'watching'
        with pytest.raises(Crash):
            watch(ctx, current_block=16)
        ctx.chain.states[channel] = replace(ctx.chain.states[channel], status=4)
        assert watch(ctx, current_block=17) == []
        assert launches.count('distributed_client_close_finalize.ts') == 1
        entries = [r for r in ctx.store.records(LEASE) if r['step'] == 'actor:settlement_finalize']
        assert [r['kind'] for r in entries] == ['intent', 'result']
        assert entries[-1]['evidence']['status'] == 'done'
    finally:
        ctx.store.close()


def test_chain_release_alone_does_not_create_domain_record(tmp_path, monkeypatch):
    ctx, _, _, _ = setup(tmp_path, terminal=True, status=2, settled=1)
    launches = runner_for(ctx, tmp_path, monkeypatch, 'never-crash')
    ctx.chain.released.add(LEASE)
    work = ctx.store.lease_dir(LEASE) / 'settlement'
    work.mkdir()
    tx = '0x' + 'a' * 64
    (work / 'terminal-released.json').write_text(json.dumps({'release': {
        'successor_available_epoch': '9', 'terminal_release_batch_tx_hash': tx}}))
    Path(ctx.config['private_state']).write_text(json.dumps({
        'availability_epoch_snapshot': '9', 'last_terminal_release_batch_tx_hash': tx, 'final_mode': 'AVAILABLE'}))
    try:
        result = watch(ctx, current_block=10)[0]
        assert result['status'] == 'blocked'
        assert result['reason'] == 'release actor completion not recorded'
        assert not launches
        assert not any(r['step'] == 'settlement_release_recorded' for r in ctx.store.records(LEASE))
    finally:
        ctx.store.close()
