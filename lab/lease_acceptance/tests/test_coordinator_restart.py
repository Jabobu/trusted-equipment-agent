"""The restart keeps the coordinator instance and does not restart other services."""
from unittest.mock import Mock, patch

import pytest

from lab.lease_acceptance import services
from lab.lease_acceptance.model import StepFailed
from lab.lease_acceptance.steps.coordinator_restart import restart_coordinator


def test_restart_uses_recorded_instance_and_retains_configuration():
    rec = {'name': 'services/c1', 'config': {'prc_archive': '/archive'}, 'container': 'old', 'log': '/log'}
    state = {'coordinator': rec, 'controller': {'pid': 123}, 'manager': {'pid': 456}}
    coordinator = Mock()
    coordinator.stop.return_value = {'holders': [], 'listening': False}
    coordinator.start.return_value = {'container': 'new', 'log': '/log'}
    with patch.object(services, 'load_state', return_value=state), \
         patch.object(services, 'save_state') as save, \
         patch.object(services, 'coordinator_status', return_value={'up': True, 'stale': []}):
        result = services.restart_coordinator(Mock(), {'coordinator': coordinator})
    coordinator.stop.assert_called_once_with('services/c1')
    coordinator.start.assert_called_once_with('services/c1', restart=True)
    assert result['coordinator']['config'] == rec['config']
    assert result['coordinator']['container'] == 'new'
    assert save.call_args.args[1]['controller'] == {'pid': 123}
    assert save.call_args.args[1]['manager'] == {'pid': 456}


def test_restart_refuses_held_tee_without_starting():
    coordinator = Mock()
    coordinator.stop.return_value = {'holders': ['other'], 'listening': False}
    with patch.object(services, 'load_state', return_value={'coordinator': {'name': 'c'}}), \
         patch.object(services, 'coordinator_status', return_value={'up': True}):
        with pytest.raises(services.ServiceError, match='release the TEE'):
            services.restart_coordinator(Mock(), {'coordinator': coordinator})
    coordinator.start.assert_not_called()


def test_step_checks_accepted_sequence_and_instance():
    # require_services' real projection has no configuration (live R3, 15 Nov); the step
    # compares the coordinator's services record before and after the restart.
    projection = {'name': 'c', 'directory': '/d', 'container': 'old', 'source_commit': 'abc'}
    ctx = Mock()
    ctx.get.side_effect = lambda key: {'first_operations_accepted_sequence': 1,
                                       'coordinator_service': projection}[key]
    before = {'name': 'c', 'config': {'tls': 1}, 'container': 'old'}
    with patch.object(services, 'load_state', return_value={'coordinator': before}), \
            patch.object(services, 'restart_coordinator', return_value={
                'stopped': {}, 'coordinator': {'name': 'c', 'config': {'tls': 1}, 'container': 'new'}}):
        evidence = restart_coordinator().run(ctx)
    assert evidence['before'] == before
    out = restart_coordinator().check(ctx, evidence)
    assert out['coordinator_restarted'] is True
    assert out['coordinator_service'] == {**projection, 'container': 'new'}
    for changed in ({'name': 'other'}, {'config': {'tls': 2}}, {'container': 'old'}):
        with pytest.raises(StepFailed, match='changed its instance'):
            restart_coordinator().check(ctx, {'before': before, 'coordinator': {**evidence['coordinator'], **changed}})


def test_restart_scenario_orders_work_and_settlement():
    from lab.lease_acceptance.scenarios import load
    scenario = load('coordinator_restart_after_accepted_work')
    assert not scenario.dependency_problems()
    ids = [step.id for step in scenario.steps]
    order = ('first_operations', 'restart_coordinator', 'resume_customer_session', 'run_operations',
             'settlement_proof', 'finalize_channel')
    assert [ids.index(name) for name in order] == sorted(ids.index(name) for name in order)
    assert scenario.outcome.expectations['settled_sequence'] == 2
