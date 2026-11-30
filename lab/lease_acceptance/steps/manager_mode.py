"""Lab-only manager modes for the two settlement scenarios."""
from ..model import Step, StepFailed, Tier


def configure_manager_step(id='configure_manager', *, lab_settlement_gate=False, short_idle=False):
    def run(ctx):
        from .. import services
        try:
            rec = services.configure_manager(ctx.site, ctx.boundaries, lab_settlement_gate=lab_settlement_gate,
                                             short_idle=short_idle)
        except Exception as e:  # noqa: BLE001 - surface service failures as step failures
            raise StepFailed(f'cannot configure manager lab mode: {e}', side_effect=True) from None
        return {'manager_service': rec}

    return Step(id, Tier.LIVE, 'services', 'Configure the provider manager lab mode', run,
                provides=('manager_service',),
                describe=lambda ctx: {'lab_settlement_gate': lab_settlement_gate, 'short_idle': short_idle})
