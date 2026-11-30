"""Restart the recorded coordinator between accepted operations."""
from .. import services
from ..model import Step, StepFailed, Tier


def restart_coordinator():
    def run(ctx):
        if ctx.get('first_operations_accepted_sequence') != 1:
            raise StepFailed('coordinator restart requires exactly one accepted operation')
        # Compare against the services record itself: require_services' output is a
        # projection without the coordinator's configuration (live R3, 15 Nov: KeyError).
        before = services.load_state(ctx.site).get('coordinator')
        if not before or 'name' not in before or 'config' not in before:
            raise StepFailed('no recorded coordinator configuration to restart')
        try:
            result = services.restart_coordinator(ctx.site, ctx.boundaries)
        except Exception as exc:  # The stop may have succeeded before a boundary failure.
            raise StepFailed(str(exc), side_effect=True) from exc
        return {**result, 'before': before}

    def check(ctx, evidence):
        before, new = evidence['before'], evidence['coordinator']
        if (new.get('name') != before['name'] or new.get('config') != before['config']
                or new.get('container') == before.get('container')):
            raise StepFailed('coordinator restart changed its instance or configuration, or did not restart',
                             side_effect=True)
        return {'coordinator_service': {**ctx.get('coordinator_service'), 'container': new['container']},
                'coordinator_restarted': True}

    return Step('restart_coordinator', Tier.LIVE, 'jetson',
                'Restart the coordinator with its retained archive; keep the controller running', run,
                needs=('first_operations_accepted_sequence', 'coordinator_service'),
                provides=('coordinator_service', 'coordinator_restarted'), check=check)
