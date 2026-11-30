"""Settlement invocations select the configured cell wallet explicitly."""
import pytest

from runtime.cell.provider.settlement import watch
from runtime.cell.provider.test_settlement import LEASE, setup


@pytest.mark.parametrize(('work', 'terminal', 'status', 'settled', 'step'), [
    (True, True, 1, 0, 'settlement_close_channel'),
    (False, True, 1, 0, 'settlement_zero_close'),
    (True, False, 2, 0, 'settlement_dispute_1'),
    (True, False, 2, 1, 'settlement_finalize'),
    (True, True, 2, 1, 'settlement_release'),
])
def test_settlement_actor_uses_configured_wallet_alias(tmp_path, work, terminal, status, settled, step):
    ctx, *_ = setup(tmp_path, work=work, terminal=terminal, status=status, settled=settled)
    ctx.config['cell_account']['alias'] = 'configured-cell'
    try:
        watch(ctx, current_block=1)
        if step == 'settlement_finalize':
            watch(ctx, current_block=7)
        args = next(call[2] for call in ctx.actors.calls if call[1] == step)
        assert args[args.index('--wallet-alias') + 1] == 'configured-cell'
    finally:
        ctx.store.close()
