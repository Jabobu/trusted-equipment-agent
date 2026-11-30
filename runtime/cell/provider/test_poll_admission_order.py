"""The service polls admissions before watching a different lease."""
import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

from runtime.cell.provider import __main__ as service
from runtime.cell.provider.admission_step import admit_from_inbox
from runtime.cell.provider.chain import ChainReader
from runtime.cell.provider.evidence import LeaseEvidence
from runtime.cell.provider.interfaces import ActorResult
from runtime.cell.provider.setup_messages import SetupMessageStore
from runtime.cell.provider.store import Store
from runtime.cell.provider.test_admission_step import setup
from runtime.cell.provider.test_settlement import historical_lease


class ProbeActors:
    def __init__(self, old_channel):
        self.old_channel = old_channel
        self.launches = []

    def run(self, lease, step, *, actor, args, **kwargs):
        mode = args[args.index('--mode') + 1] if '--mode' in args else 'availability'
        channel = args[args.index('--channel') + 1] if '--channel' in args else None
        self.launches.append((mode, channel))
        if mode == 'block':
            data = {'block': 12}
        elif mode == 'channel':
            data = {'block': 12, 'status': 2 if channel == self.old_channel else 0,
                    'settled_sequence': 0, 'latest_receipt_hash': '00', 'final_receipt_hash': '00',
                    'challenge_window': 20, 'deal_terms_commitment': '00',
                    'acceptance_deadline_block': 100}
        elif mode == 'transaction':
            data = {'status': 'mined'}
        elif mode == 'availability':
            data = {'available': True, 'availability_epoch': args[args.index('--epoch') + 1],
                    'registry': args[args.index('--registry') + 1],
                    'cell_commitment': args[args.index('--cell-commitment') + 1],
                    'head_number': 12, 'head_after': 12}
        else:
            raise AssertionError(mode)
        Path(args[args.index('--out') + 1]).write_text(json.dumps(data))
        return ActorResult('done')


def test_notice_admission_launches_before_old_lease_watcher(tmp_path, monkeypatch):
    with Store(tmp_path / 'provider') as store:
        ctx, issued, authorization, notice = setup(store)
        old = historical_lease(store, 9001, finalized=False, released=False)
        actors = ProbeActors(old['channel'])
        reader = ChainReader(store, actors, node_url='unused', account={'alias': 'cell'},
                             registry='01', cell_commitment='02')
        ctx.chain = LeaseEvidence(store, reader)
        ctx.actors = actors
        ctx.messages = SetupMessageStore(store)
        ctx.config.update({key: 'unused' for key in service._RUNTIME_PATHS})
        ctx.config.update(poll_seconds=1, store_dir=str(store.root), db_path=str(store.db_path),
                          cell_account={'alias': 'cell'})
        ctx.messages.add_inbox(authorization)
        assert admit_from_inbox(ctx, current_block=11)[0]['status'] == 'pending'
        ctx.messages.add_inbox(notice)
        observations = []
        observe = ctx.coordinator.observe
        request = ctx.coordinator.request
        readiness_at_activation = []
        launches_at_activation = []
        def traced_observe(lease):
            observations.append(lease)
            return observe(lease)
        def traced_request(request_data):
            if request_data['op'] == 'activate':
                readiness_at_activation.append(observations.count(issued.expected_deal_id))
                launches_at_activation.append(len(actors.launches))
            return request(request_data)
        ctx.coordinator.observe = traced_observe
        ctx.coordinator.request = traced_request
        config_file = tmp_path / 'config.json'
        config_file.write_text('{}')
        monkeypatch.setattr(service, 'validate_config', lambda _: ctx.config)
        monkeypatch.setattr(service, 'SqliteStore', lambda *a, **kw: nullcontext(store))
        monkeypatch.setattr(service, 'build_context', lambda *a: ctx)
        monkeypatch.setattr('runtime.cell.provider.api_server.start_api',
                            lambda config: SimpleNamespace(stop=lambda: None))
        service.main(['--config', str(config_file), '--once'])
        status = json.loads((store.root / 'status.json').read_text())
        assert status['outcomes']['admit_from_inbox'][-1]['status'] == 'admitted', status['outcomes']['admit_from_inbox']
        assert store.slot()['lease_id'] == issued.expected_deal_id
        new_channel = '0x' + notice['channel_address'].removeprefix('0x').zfill(64)
        new_reads = [i for i, item in enumerate(actors.launches) if item == ('channel', new_channel)]
        old_reads = [i for i, item in enumerate(actors.launches) if item == ('channel', old['channel'])]
        assert new_reads and old_reads
        assert readiness_at_activation == [2]
        assert launches_at_activation[0] <= old_reads[0]
        assert sum(mode == 'availability' for mode, _ in actors.launches) == 1
        assert new_reads[0] < old_reads[0]
        assert any(mode == 'transaction' for mode, _ in actors.launches[old_reads[0]:])
