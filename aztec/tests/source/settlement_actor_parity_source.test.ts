import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const actions = [
    'apps/client/distributed_client_close_finalize.ts',
    'apps/client/distributed_client_zero_work_close.ts',
    'apps/client/distributed_client_zero_work_finalize.ts',
    'apps/cell/distributed_cell_dispute.ts',
];

describe('two-party settlement actor parity', () => {
    it.each(actions)('%s selects and pins one funded-deal party', path => {
        const source = readFileSync(path, 'utf8');
        expect(source).toContain("'--actor-role'");
        expect(source).toContain('parseSettlementActorRole');
        expect(source).toContain('resolveSettlementActor');
        expect(source).toContain('assertSettlementActorAddress(actor, actorAddress)');
        expect(source).toContain('actorRole: actor.role');
        expect(source).toContain('settlementActorMetricFields(actor, actorAddress)');
    });

    it('requires Cell private state only for a Cell dispute caller', () => {
        const source = readFileSync('apps/cell/distributed_cell_dispute.ts', 'utf8');
        expect(source).toContain("args.actorRole === 'cell' && !args.privateState");
        expect(source).toContain("args.actorRole === 'cell' ? privateState?.wallet_alias");
    });

    it.each([
        'apps/client/distributed_client_close_finalize.ts',
        'apps/client/distributed_client_zero_work_finalize.ts',
    ])('%s registers the escrow-token instance for either actor placement', path => {
        const source = readFileSync(path, 'utf8');
        expect(source).toContain("import { TokenContract } from '@aztec-labs/noir-contracts.js/Token'");
        expect(source).toContain("manifest.deployed?.token_address, 'token_address'");
        expect(source).toContain('artifact: TokenContract.artifact');
        expect(source).toContain('token: serializeContractInstanceReport(tokenVerification.report)');
    });
});
