import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { describe, expect, it } from 'vitest';

import {
    assertSettlementActorAddress,
    parseSettlementActorRole,
    resolveSettlementActor,
    settlementActorMetricFields,
} from '../../scripts/lib/settlement_actor.js';

const cell = AztecAddress.fromBigIntUnsafe(11n);
const client = AztecAddress.fromBigIntUnsafe(22n);
const manifest = {
    parties: {
        cell_address: cell.toString(),
        cell_wallet_alias: 'cell-wallet',
        client_address: client.toString(),
        client_wallet_alias: 'client-wallet',
    },
};

describe('settlement actor selection', () => {
    it.each(['cell', 'client'] as const)('selects only the requested deal party: %s', role => {
        const actor = resolveSettlementActor({ role, manifest });
        expect(actor.walletAlias).toBe(`${role}-wallet`);
        expect(actor.expectedAddress.toString()).toBe(manifest.parties[`${role}_address`]);
    });

    it('rejects an unsupported role', () => {
        expect(() => parseSettlementActorRole('provider')).toThrow('--actor-role must be cell or client');
    });

    it('permits an explicit alias but still pins the caller address to the deal', () => {
        const actor = resolveSettlementActor({
            role: 'cell',
            manifest,
            walletAliasOverride: 'imported-cell-wallet',
        });
        expect(actor.walletAlias).toBe('imported-cell-wallet');
        expect(() => assertSettlementActorAddress(actor, client)).toThrow(
            'but the funded deal binds',
        );
    });

    it('records role and caller only after the address binding passes', () => {
        const actor = resolveSettlementActor({ role: 'client', manifest });
        expect(settlementActorMetricFields(actor, client)).toEqual({
            protocol_role: 'client',
            caller_address: client.toString(),
            wallet_alias: 'client-wallet',
        });
    });
});
