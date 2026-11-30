"""The restart trace reconnects the same retained customer session."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from lab.lease_acceptance.model import RunContext, StepFailed
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.steps import session


def test_resume_passes_original_work_and_journal_to_customer_runtime(tmp_path, monkeypatch):
    wd = tmp_path / 'first'
    wd.mkdir()
    original = ['--lab-only', '--stop-after-first-prc-operation', '--out', str(wd / 'Receipt0Ready.json')]
    (wd / 'session-args.json').write_text(json.dumps(original))
    (wd / 'customer-actor-config.json').write_text('{}')
    (wd / 'session.log').write_text('CLIENT_LIVE_JOB_SESSION_DONE\n')
    resume_dir = tmp_path / 'resume'
    resume_dir.mkdir()
    actors = Mock(customer_root=tmp_path)
    actors.customer_workdir.return_value = resume_dir
    actors.start_customer_python.return_value = SimpleNamespace(pid=42)
    site = Site(tmp_path / 'site', {'customer': {'state_dir': '/state'}, 'provider': {'endpoint_file': '/endpoint'}})
    outputs = {'customer_session': {'pid': 41, 'workdir': str(wd), 'log': str(wd / 'session.log')},
               'first_operations_accepted_sequence': 1, 'coordinator_restarted': True, 'deal_id': '0xAB',
               'prc_work_spec': {'artifact': '/work-spec'}}
    ctx = RunContext(site=site, params={}, outputs=outputs, run_dir=tmp_path / 'run', step_dir=tmp_path,
                     boundaries={'actors': actors}, dry_run=False)
    monkeypatch.setattr(session, '_wait_session_exit', lambda ctx, timeout: 0)
    result = session.resume_customer_session().run(ctx)
    argv, log = actors.start_customer_python.call_args.args
    assert argv[:7] == ['-m', 'runtime.client.customer', '--state-dir', '/state', 'lease', 'run', '--lease-id']
    assert argv[argv.index('--lease-id') + 1] == 'ab'
    assert argv[argv.index('--work') + 1] == '/work-spec'
    assert argv[argv.index('--actor-config') + 1] == str(wd / 'customer-actor-config.json')
    assert '--resume' in argv
    resumed = json.loads(Path(argv[argv.index('--session-args') + 1]).read_text())
    assert resumed == ['--lab-only', '--out', str(wd / 'Receipt0Ready.json'), '--close-job']
    assert log == resume_dir / 'session.log'
    assert result['customer_session'] == {'pid': 42, 'workdir': str(wd), 'log': str(log)}
    session.SESSIONS.pop(ctx.run_dir.name, None)


def test_resume_refuses_uninterrupted_or_incomplete_session(tmp_path, monkeypatch):
    wd = tmp_path / 'first'
    wd.mkdir()
    (wd / 'session-args.json').write_text('[]')
    (wd / 'session.log').write_text('CLIENT_LIVE_JOB_SESSION_DONE\n')
    ctx = Mock()
    ctx.get.side_effect = lambda key: {'first_operations_accepted_sequence': 1,
        'customer_session': {'workdir': str(wd), 'log': str(wd / 'session.log')}}[key]
    monkeypatch.setattr(session, '_wait_session_exit', lambda ctx, timeout: 0)
    with pytest.raises(StepFailed, match='not stopped'):
        session.resume_customer_session().run(ctx)
