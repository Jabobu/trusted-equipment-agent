import { AztecAddress } from '@aztec-labs/aztec.js/addresses';

export type SettlementActorRole = 'cell' | 'client';

export interface SettlementActorIdentity {
    role: SettlementActorRole;
    walletAlias: string;
    expectedAddress: AztecAddress;
}

export function parseSettlementActorRole(
    value: string,
    option = '--actor-role',
): SettlementActorRole {
    if (value === 'cell' || value === 'client') return value;
    throw new Error(`${option} must be cell or client, got ${value}`);
}

/**
 * Resolve one of the two parties already bound into the funded deal.
 *
 * Close, dispute, zero-work close, and post-window finalization are authorized
 * by private Channel records held by either party. Actor placement must
 * therefore select an existing deal party, never an arbitrary wallet alias.
 */
export function resolveSettlementActor(params: {
    role: SettlementActorRole;
    manifest: Record<string, any>;
    walletAliasOverride?: string;
}): SettlementActorIdentity {
    const prefix = params.role === 'cell' ? 'cell' : 'client';
    const alias = params.walletAliasOverride ?? params.manifest.parties?.[`${prefix}_wallet_alias`];
    if (typeof alias !== 'string' || alias.length === 0 || alias.startsWith('PENDING_')) {
        throw new Error(`${params.role} wallet alias missing in manifest`);
    }
    const addressText = params.manifest.parties?.[`${prefix}_address`];
    if (
        typeof addressText !== 'string' ||
        addressText.length === 0 ||
        addressText.startsWith('PENDING_')
    ) {
        throw new Error(`${params.role} address missing in manifest`);
    }
    return {
        role: params.role,
        walletAlias: alias,
        expectedAddress: AztecAddress.fromStringUnsafe(addressText),
    };
}

export function assertSettlementActorAddress(
    actor: SettlementActorIdentity,
    actualAddress: AztecAddress,
): void {
    if (!actualAddress.equals(actor.expectedAddress)) {
        throw new Error(
            `${actor.role} wallet alias resolved to ${actualAddress}, ` +
            `but the funded deal binds ${actor.expectedAddress}`,
        );
    }
}

export function settlementActorMetricFields(
    actor: SettlementActorIdentity,
    actualAddress: AztecAddress,
): Record<string, string> {
    assertSettlementActorAddress(actor, actualAddress);
    return {
        protocol_role: actor.role,
        caller_address: actualAddress.toString(),
        wallet_alias: actor.walletAlias,
    };
}
